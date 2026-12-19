import Foundation
import GRDB
import MailCore
import MailProviders
import MailStore

public struct LoadedThreadContent: Sendable, Equatable {
  public let messages: [Message]
  public let attachments: [Attachment]
  public let inlineCIDDataByMessageId: [String: [String: Data]]

  public init(
    messages: [Message],
    attachments: [Attachment],
    inlineCIDDataByMessageId: [String: [String: Data]]
  ) {
    self.messages = messages
    self.attachments = attachments
    self.inlineCIDDataByMessageId = inlineCIDDataByMessageId
  }
}

public actor SyncEngine {
  private static let maxInlineAttachmentBytes = 25 * 1024 * 1024
  private static let maxBackfillPagesPerFolder = 5
  private static let maxConcurrentInlineDownloads = 4

  private struct DebouncedDraftSave {
    let token: UUID
    let accountId: UUID
    let task: Task<Void, Never>
  }

  private let database: MailDatabase
  private let bodyDiskStore: BodyDiskStore
  private let providers: [MailProviderKind: any MailProvider]
  private let outboxProcessor: OutboxProcessor
  private let tokenManager: TokenManager?
  private let tombstoneTTL: TimeInterval
  private let now: @Sendable () -> Date
  private let sleep: @Sendable (Duration) async throws -> Void
  private let logger = MailLogger(category: "SyncEngine")

  private var onUnreadCountChanged: (@Sendable () async -> Void)?
  private var inFlightSyncs: [UUID: Task<Void, Error>] = [:]
  private var backfillTasks: [UUID: Task<Void, Never>] = [:]
  private var debouncedDraftSaves: [UUID: DebouncedDraftSave] = [:]
  private var removedAccountIds: Set<UUID> = []
  private var authUpdatesTask: Task<Void, Never>?

  public init(
    database: MailDatabase,
    bodyDiskStore: BodyDiskStore,
    providers: [MailProviderKind: any MailProvider],
    outboxProcessor: OutboxProcessor,
    tokenManager: TokenManager? = nil,
    tombstoneTTL: TimeInterval = 10,
    now: @escaping @Sendable () -> Date = { Date() },
    sleep: @escaping @Sendable (Duration) async throws -> Void = { duration in
      try await Task.sleep(for: duration)
    }
  ) {
    self.database = database
    self.bodyDiskStore = bodyDiskStore
    self.providers = providers
    self.outboxProcessor = outboxProcessor
    self.tokenManager = tokenManager
    self.tombstoneTTL = tombstoneTTL
    self.now = now
    self.sleep = sleep
  }

  deinit {
    authUpdatesTask?.cancel()
    for task in inFlightSyncs.values { task.cancel() }
    for task in backfillTasks.values { task.cancel() }
    for save in debouncedDraftSaves.values { save.task.cancel() }
  }

  public func cancelAllWork(for accountId: UUID) {
    removedAccountIds.insert(accountId)
    inFlightSyncs[accountId]?.cancel()
    inFlightSyncs.removeValue(forKey: accountId)
    backfillTasks[accountId]?.cancel()
    backfillTasks.removeValue(forKey: accountId)
    for (draftId, save) in debouncedDraftSaves where save.accountId == accountId {
      save.task.cancel()
      debouncedDraftSaves.removeValue(forKey: draftId)
    }
  }

  public func start(
    onUnreadCountChanged: (@Sendable () async -> Void)? = nil
  ) async {
    self.onUnreadCountChanged = onUnreadCountChanged
    await outboxProcessor.setCallbacks(
      onOutboxDrained: { [weak self] accountId in
        guard let self else { return }
        try? await self.syncAccount(accountId: accountId)
      },
      onUnreadCountChanged: onUnreadCountChanged
    )
    await outboxProcessor.start()

    if let tokenManager, authUpdatesTask == nil {
      let updates = tokenManager.authStateUpdates
      authUpdatesTask = Task { [weak self] in
        for await (accountId, state) in updates {
          if Task.isCancelled { break }
          await self?.handleAuthStateUpdate(accountId: accountId, state: state)
        }
      }
    }
  }

  private func handleAuthStateUpdate(
    accountId: UUID,
    state: AuthState
  ) async {
    let previousAccount = try? await database.writer.read { db in
      try MailDatabase.fetchAccount(id: accountId, in: db)
    }
    let wasPaused = await outboxProcessor.isPaused(accountId: accountId)
    try? await database.updateAuthState(accountId: accountId, authState: state)
    if state == .active, previousAccount?.authState == .needsReauth || wasPaused {
      await outboxProcessor.resumeAfterReauth(accountId: accountId)
    }
  }

  // MARK: - Sync Orchestration

  public func syncAllAccounts() async {
    let accounts = (try? await database.fetchAccounts()) ?? []
    await withTaskGroup(of: Void.self) { group in
      for account in accounts where account.authState == .active {
        group.addTask { [weak self] in
          try? await self?.syncAccount(accountId: account.id)
        }
      }
    }
  }

  public func syncAccount(accountId: UUID) async throws {
    if let existing = inFlightSyncs[accountId] {
      return try await existing.value
    }

    let task = Task<Void, Error> { [self] in
      try await self.performSync(accountId: accountId)
    }
    inFlightSyncs[accountId] = task
    defer {
      inFlightSyncs.removeValue(forKey: accountId)
    }
    try await task.value
  }

  public func persistRemoteSearchMessages(
    _ messages: [Message],
    accountId: UUID
  ) async throws {
    guard !messages.isEmpty, !removedAccountIds.contains(accountId) else { return }
    let currentNow = now()
    try await database.writer.write { db in
      guard try MailDatabase.fetchAccount(id: accountId, in: db) != nil else { return }
      let overlayIds = try OutboxStore.activeOverlayMessageIds(
        accountId: accountId,
        now: currentNow,
        tombstoneTTL: tombstoneTTL,
        in: db
      )
      let merged = try Self.applyOverlayGuard(
        incoming: messages,
        accountId: accountId,
        overlayIds: overlayIds,
        in: db
      )
      try ThreadMaterializer.upsertMessages(merged, in: db)
    }
  }

  private func performSync(accountId: UUID) async throws {
    guard !removedAccountIds.contains(accountId) else { return }
    let account = try await database.writer.read { db in
      try MailDatabase.fetchAccount(id: accountId, in: db)
    }
    guard let account else { return }
    // Pause iOS sync ONLY when iOS authState == .needsReauth (never on Worker pushAuthState).
    guard account.authState == .active else {
      logger.debug(
        "Skipping sync for account \(accountId.uuidString); authState=\(account.authState.rawValue)"
      )
      return
    }
    guard let provider = providers[account.provider] else { return }

    let existingCursors = try await database.writer.read { db -> [SyncCursor] in
      let rows = try Row.fetchAll(
        db,
        sql: "SELECT * FROM sync_cursors WHERE accountId = ?",
        arguments: [accountId.uuidString]
      )
      return rows.map { row in
        SyncCursor(
          accountId: accountId,
          scope: row["scope"],
          cursor: row["cursor"],
          updatedAt: Date(timeIntervalSince1970: row["updatedAt"])
        )
      }
    }

    do {
      if existingCursors.isEmpty {
        try await performInitialSync(account: account, provider: provider)
      } else {
        try await performDeltaSync(
          account: account,
          provider: provider,
          cursors: existingCursors
        )
      }
    } catch MailError.invalidGrant {
      try? await database.updateAuthState(accountId: accountId, authState: .needsReauth)
      await outboxProcessor.pauseForInvalidGrant(accountId: accountId)
      throw MailError.invalidGrant
    }

    await onUnreadCountChanged?()
  }

  private func performInitialSync(
    account: Account,
    provider: any MailProvider
  ) async throws {
    let initial = try await provider.fetchInitialSync(account: account)
    let currentNow = now()

    try await database.writer.write { db in
      let overlayIds = try OutboxStore.activeOverlayMessageIds(
        accountId: account.id,
        now: currentNow,
        tombstoneTTL: tombstoneTTL,
        in: db
      )
      let mergedMessages = try Self.applyOverlayGuard(
        incoming: initial.messages,
        accountId: account.id,
        overlayIds: overlayIds,
        in: db
      )
      try ThreadMaterializer.upsertMessages(
        mergedMessages,
        attachments: initial.attachments,
        in: db
      )
      for cursor in initial.cursors {
        try MailDatabase.upsertCursor(cursor, in: db)
      }
      if let unread = initial.inboxUnreadCount, overlayIds.isEmpty {
        try ThreadMaterializer.reconcileInboxUnreadCount(
          accountId: account.id,
          authoritativeCount: unread,
          in: db
        )
      }
    }

    if let aliases = try? await provider.fetchAliases(account: account) {
      try? await database.replaceAliases(accountId: account.id, aliases: aliases)
    }

    if let remoteDrafts = try? await provider.fetchDrafts(account: account) {
      try? await mergeRemoteDrafts(remoteDrafts, accountId: account.id)
    }

    if account.provider == .gmail {
      scheduleBackgroundFolderBackfill(account: account, provider: provider)
    }
  }

  private func performDeltaSync(
    account: Account,
    provider: any MailProvider,
    cursors: [SyncCursor]
  ) async throws {
    for cursor in cursors {
      var currentCursorValue = cursor.cursor
      var keepPaging = true

      while keepPaging {
        do {
          let page = try await provider.fetchDelta(
            account: account,
            scope: cursor.scope,
            cursor: currentCursorValue
          )
          let currentNow = now()

          try await database.writer.write { db in
            let overlayIds = try OutboxStore.activeOverlayMessageIds(
              accountId: account.id,
              now: currentNow,
              tombstoneTTL: tombstoneTTL,
              in: db
            )

            let mergedUpserts = try Self.applyOverlayGuard(
              incoming: page.upsertedMessages,
              accountId: account.id,
              overlayIds: overlayIds,
              in: db
            )
            if !mergedUpserts.isEmpty || !page.upsertedAttachments.isEmpty {
              try ThreadMaterializer.upsertMessages(
                mergedUpserts,
                attachments: page.upsertedAttachments,
                in: db
              )
            }

            // Handle Graph folder-scoped @removed by clearing ONLY that folder's bit.
            for removal in page.removedFromFolder {
              guard !overlayIds.contains(removal.messageId) else { continue }
              if var existing = try Self.fetchMessage(
                accountId: account.id,
                messageId: removal.messageId,
                in: db
              ) {
                existing.folderFlags.remove(removal.folder)
                try ThreadMaterializer.upsertMessages([existing], in: db)
              }
            }

            let deletableIds = page.removedMessageIds.filter { !overlayIds.contains($0) }
            if !deletableIds.isEmpty {
              try ThreadMaterializer.deleteMessages(
                accountId: account.id,
                messageIds: deletableIds,
                in: db
              )
            }

            try MailDatabase.upsertCursor(
              SyncCursor(
                accountId: account.id,
                scope: cursor.scope,
                cursor: page.nextCursor,
                updatedAt: currentNow
              ),
              in: db
            )

            if let authoritativeUnread = page.authoritativeInboxUnreadCount,
              overlayIds.isEmpty
            {
              try ThreadMaterializer.reconcileInboxUnreadCount(
                accountId: account.id,
                authoritativeCount: authoritativeUnread,
                in: db
              )
            }
          }

          currentCursorValue = page.nextCursor
          keepPaging = page.hasMore
        } catch MailError.cursorExpired(let expiredScope) {
          try await recoverExpiredCursor(
            account: account,
            scope: expiredScope,
            provider: provider
          )
          keepPaging = false
        }
      }
    }

    // After applying all folder deltas in a Graph sync cycle, delete any local message
    // whose folderFlags == [] (0) and that has no active outbox entry (cascading out of messages_fts).
    if account.provider == .graph {
      let currentNow = now()
      try await database.writer.write { db in
        let overlayIds = try OutboxStore.activeOverlayMessageIds(
          accountId: account.id,
          now: currentNow,
          tombstoneTTL: tombstoneTTL,
          in: db
        )
        let emptyFlagIds = try String.fetchAll(
          db,
          sql: """
            SELECT messageId FROM messages
            WHERE accountId = ? AND folderFlags = 0 AND isDraft = 0
            """,
          arguments: [account.id.uuidString]
        )
        let toDelete = emptyFlagIds.filter { !overlayIds.contains($0) }
        if !toDelete.isEmpty {
          try ThreadMaterializer.deleteMessages(
            accountId: account.id,
            messageIds: toDelete,
            in: db
          )
        }
      }
    }

    if let aliases = try? await provider.fetchAliases(account: account) {
      try? await database.replaceAliases(accountId: account.id, aliases: aliases)
    }

    if let remoteDrafts = try? await provider.fetchDrafts(account: account) {
      try? await mergeRemoteDrafts(remoteDrafts, accountId: account.id)
    }
  }

  private func recoverExpiredCursor(
    account: Account,
    scope: String,
    provider: any MailProvider
  ) async throws {
    logger.notice("Recovering expired cursor for account \(account.id.uuidString) scope \(scope)")
    let fresh = try await provider.fetchInitialSync(account: account)
    let currentNow = now()

    try await database.writer.write { db in
      let overlayIds = try OutboxStore.activeOverlayMessageIds(
        accountId: account.id,
        now: currentNow,
        tombstoneTTL: tombstoneTTL,
        in: db
      )

      if scope == "gmail_history" {
        let freshIds = Set(fresh.messages.map(\.messageId))
        let existingInboxIds = try String.fetchAll(
          db,
          sql: """
            SELECT messageId FROM messages
            WHERE accountId = ? AND (folderFlags & ?) != 0 AND isDraft = 0
            """,
          arguments: [account.id.uuidString, FolderFlags.inbox.rawValue]
        )
        for id in existingInboxIds where !freshIds.contains(id) && !overlayIds.contains(id) {
          if var existing = try Self.fetchMessage(accountId: account.id, messageId: id, in: db) {
            existing.folderFlags.remove(.inbox)
            try ThreadMaterializer.upsertMessages([existing], in: db)
          }
        }
        let merged = try Self.applyOverlayGuard(
          incoming: fresh.messages,
          accountId: account.id,
          overlayIds: overlayIds,
          in: db
        )
        try ThreadMaterializer.upsertMessages(merged, attachments: fresh.attachments, in: db)
        if let freshCursor = fresh.cursors.first(where: { $0.scope == scope }) {
          try MailDatabase.upsertCursor(freshCursor, in: db)
        }
        if let unread = fresh.inboxUnreadCount, overlayIds.isEmpty {
          try ThreadMaterializer.reconcileInboxUnreadCount(
            accountId: account.id,
            authoritativeCount: unread,
            in: db
          )
        }
      } else {
        // Graph folder-scoped non-destructive diff: update only messages belonging to `scope`.
        let scopeFlag = GraphProvider.folderFlag(forScope: scope)
        let scopedFreshMessages = fresh.messages.filter { $0.folderFlags.contains(scopeFlag) }
        let freshIds = Set(scopedFreshMessages.map(\.messageId))

        if !scopeFlag.isEmpty {
          let existingScopedIds = try String.fetchAll(
            db,
            sql: """
              SELECT messageId FROM messages
              WHERE accountId = ? AND (folderFlags & ?) != 0 AND isDraft = 0
              """,
            arguments: [account.id.uuidString, scopeFlag.rawValue]
          )
          for id in existingScopedIds where !freshIds.contains(id) && !overlayIds.contains(id) {
            if var existing = try Self.fetchMessage(accountId: account.id, messageId: id, in: db) {
              existing.folderFlags.remove(scopeFlag)
              try ThreadMaterializer.upsertMessages([existing], in: db)
            }
          }
        }

        let merged = try Self.applyOverlayGuard(
          incoming: scopedFreshMessages,
          accountId: account.id,
          overlayIds: overlayIds,
          in: db
        )
        if !merged.isEmpty {
          try ThreadMaterializer.upsertMessages(merged, attachments: fresh.attachments, in: db)
        }
        if let freshCursor = fresh.cursors.first(where: { $0.scope == scope }) {
          try MailDatabase.upsertCursor(freshCursor, in: db)
        }
        if scope == GraphProvider.scopeName(forFolder: "inbox"),
          let unread = fresh.inboxUnreadCount,
          overlayIds.isEmpty
        {
          try ThreadMaterializer.reconcileInboxUnreadCount(
            accountId: account.id,
            authoritativeCount: unread,
            in: db
          )
        }
      }
    }
  }

  private func scheduleBackgroundFolderBackfill(
    account: Account,
    provider: any MailProvider
  ) {
    let accountId = account.id
    guard !removedAccountIds.contains(accountId), backfillTasks[accountId] == nil else { return }
    backfillTasks[accountId] = Task { [weak self] in
      guard let self else { return }
      let folders: [FolderFlags] = [.archive, .trash, .sent]
      for folder in folders {
        if Task.isCancelled { break }
        if await self.isAccountRemoved(accountId) { break }
        var cursor: String?
        var hasMore = true
        var pageCount = 0
        while hasMore && !Task.isCancelled && pageCount < Self.maxBackfillPagesPerFolder {
          pageCount += 1
          let page: FolderBackfillPage
          do {
            page = try await provider.fetchFolderBackfill(
              account: account,
              folder: folder,
              cursor: cursor
            )
          } catch {
            self.logger.notice(
              "Folder backfill failed for account \(accountId.uuidString) folder \(folder.rawValue): \(error.localizedDescription)"
            )
            break
          }
          if Task.isCancelled { break }
          if await self.isAccountRemoved(accountId) { break }
          let currentNow = self.now()
          do {
            try await self.database.writer.write { db in
              guard try MailDatabase.fetchAccount(id: accountId, in: db) != nil else { return }
              let overlayIds = try OutboxStore.activeOverlayMessageIds(
                accountId: accountId,
                now: currentNow,
                tombstoneTTL: self.tombstoneTTL,
                in: db
              )
              let merged = try Self.applyOverlayGuard(
                incoming: page.messages,
                accountId: accountId,
                overlayIds: overlayIds,
                in: db
              )
              try ThreadMaterializer.upsertMessages(
                merged,
                attachments: page.attachments,
                in: db
              )
            }
          } catch {
            self.logger.notice(
              "Folder backfill DB write failed for account \(accountId.uuidString) folder \(folder.rawValue): \(error.localizedDescription)"
            )
            break
          }
          cursor = page.nextCursor
          hasMore = page.hasMore
        }
      }
      await self.clearBackfillTask(accountId: accountId)
    }
  }

  private func isAccountRemoved(_ accountId: UUID) -> Bool {
    removedAccountIds.contains(accountId)
  }

  private func clearBackfillTask(accountId: UUID) {
    backfillTasks.removeValue(forKey: accountId)
  }

  // MARK: - On-Demand Thread Body & Inline CID Hydration

  public func loadThreadContent(
    accountId: UUID,
    threadId: String
  ) async throws -> LoadedThreadContent {
    guard !removedAccountIds.contains(accountId) else {
      throw CancellationError()
    }
    let account = try await database.writer.read { db in
      try MailDatabase.fetchAccount(id: accountId, in: db)
    }
    guard let account, let provider = providers[account.provider] else {
      throw MailError.networkUnavailable
    }

    let fetched = try await provider.fetchThreadMessages(account: account, threadId: threadId)
    guard !removedAccountIds.contains(accountId), !Task.isCancelled else {
      throw CancellationError()
    }

    let messageIds = Array(
      Set(fetched.messages.map(\.messageId) + fetched.attachments.map(\.messageId))
    )
    let existingLocalPaths = try await database.writer.read { db -> [String: String] in
      var map: [String: String] = [:]
      for msgId in messageIds {
        let rows = try MailDatabase.fetchAttachments(
          accountId: accountId,
          messageId: msgId,
          in: db
        )
        for row in rows {
          if let path = row.localFilePath {
            map["\(row.messageId)|\(row.id)"] = path
          }
        }
      }
      return map
    }

    var hydratedMessages: [Message] = []
    hydratedMessages.reserveCapacity(fetched.messages.count)

    for var msg in fetched.messages {
      guard !removedAccountIds.contains(accountId), !Task.isCancelled else {
        throw CancellationError()
      }
      if !msg.bodyText.isEmpty {
        let data = Data(msg.bodyText.utf8)
        let path = try bodyDiskStore.writeBody(accountId: accountId, data: data)
        msg.bodyFilePath = path
      }
      hydratedMessages.append(msg)
    }

    var hydratedAttachments = fetched.attachments
    var inlineCIDDataByMessageId: [String: [String: Data]] = [:]
    var downloadIndices: [Int] = []

    for index in hydratedAttachments.indices {
      var attachment = hydratedAttachments[index]
      if attachment.localFilePath == nil,
        let cachedPath = existingLocalPaths["\(attachment.messageId)|\(attachment.id)"]
      {
        attachment.localFilePath = cachedPath
        hydratedAttachments[index] = attachment
      }

      guard attachment.isInline, attachment.sizeBytes <= Self.maxInlineAttachmentBytes else {
        continue
      }

      var resolvedData: Data?
      if let existingPath = attachment.localFilePath {
        resolvedData = try? bodyDiskStore.readBody(
          accountId: accountId,
          relativePath: existingPath
        )
      }

      if resolvedData == nil, let embedded = attachment.inlineData,
        embedded.count <= Self.maxInlineAttachmentBytes
      {
        guard !removedAccountIds.contains(accountId), !Task.isCancelled else {
          throw CancellationError()
        }
        let path = try bodyDiskStore.writeBody(accountId: accountId, data: embedded)
        attachment.localFilePath = path
        hydratedAttachments[index] = attachment
        resolvedData = embedded
      }

      if let data = resolvedData {
        if let cid = attachment.contentId {
          let normalizedCID = cid.trimmingCharacters(in: CharacterSet(charactersIn: "<>"))
          if !normalizedCID.isEmpty {
            inlineCIDDataByMessageId[attachment.messageId, default: [:]][normalizedCID] = data
          }
        }
      } else {
        downloadIndices.append(index)
      }
    }

    if !downloadIndices.isEmpty {
      let bodyStore = self.bodyDiskStore
      let logger = self.logger
      var downloadedByIndex: [Int: Data] = [:]

      await withTaskGroup(of: (Int, Data?).self) { group in
        var nextPos = 0
        let initialBatch = min(Self.maxConcurrentInlineDownloads, downloadIndices.count)
        for _ in 0..<initialBatch {
          let idx = downloadIndices[nextPos]
          nextPos += 1
          let att = hydratedAttachments[idx]
          group.addTask {
            do {
              let data = try await provider.downloadAttachment(
                account: account,
                messageId: att.messageId,
                attachmentId: att.id
              )
              return (idx, data)
            } catch {
              logger.notice(
                "Inline attachment download failed (messageId=\(att.messageId), attachmentId=\(att.id)): \(error.localizedDescription)"
              )
              return (idx, nil)
            }
          }
        }

        while let (idx, maybeData) = await group.next() {
          if let maybeData {
            downloadedByIndex[idx] = maybeData
          }
          if nextPos < downloadIndices.count, !Task.isCancelled {
            let nextIdx = downloadIndices[nextPos]
            nextPos += 1
            let att = hydratedAttachments[nextIdx]
            group.addTask {
              do {
                let data = try await provider.downloadAttachment(
                  account: account,
                  messageId: att.messageId,
                  attachmentId: att.id
                )
                return (nextIdx, data)
              } catch {
                logger.notice(
                  "Inline attachment download failed (messageId=\(att.messageId), attachmentId=\(att.id)): \(error.localizedDescription)"
                )
                return (nextIdx, nil)
              }
            }
          }
        }
      }

      guard !removedAccountIds.contains(accountId), !Task.isCancelled else {
        throw CancellationError()
      }

      for (idx, downloaded) in downloadedByIndex
      where downloaded.count <= Self.maxInlineAttachmentBytes {
        var attachment = hydratedAttachments[idx]
        let path = try bodyStore.writeBody(accountId: accountId, data: downloaded)
        attachment.localFilePath = path
        hydratedAttachments[idx] = attachment
        if let cid = attachment.contentId {
          let normalizedCID = cid.trimmingCharacters(in: CharacterSet(charactersIn: "<>"))
          if !normalizedCID.isEmpty {
            inlineCIDDataByMessageId[attachment.messageId, default: [:]][normalizedCID] =
              downloaded
          }
        }
      }
    }

    guard !removedAccountIds.contains(accountId), !Task.isCancelled else {
      throw CancellationError()
    }

    let currentNow = now()
    let finalMessages = hydratedMessages
    let finalAttachments = hydratedAttachments
    let guardedMessages = try await database.writer.write { db -> [Message] in
      guard try MailDatabase.fetchAccount(id: accountId, in: db) != nil else {
        return finalMessages
      }
      let overlayIds = try OutboxStore.activeOverlayMessageIds(
        accountId: accountId,
        now: currentNow,
        tombstoneTTL: tombstoneTTL,
        in: db
      )
      let merged = try Self.applyOverlayGuard(
        incoming: finalMessages,
        accountId: accountId,
        overlayIds: overlayIds,
        in: db
      )
      try ThreadMaterializer.upsertMessages(merged, attachments: finalAttachments, in: db)
      return merged
    }

    return LoadedThreadContent(
      messages: guardedMessages,
      attachments: finalAttachments,
      inlineCIDDataByMessageId: inlineCIDDataByMessageId
    )
  }

  // MARK: - Coalesced Draft Sync, Send & Delete

  private func resolveDraftAttachmentPaths(_ draft: Draft) -> Draft {
    var resolved = draft
    resolved.attachmentFilePaths = draft.attachmentFilePaths.map { path in
      if path.hasPrefix("/") {
        return path
      }
      return (try? bodyDiskStore.resolvedURL(forRelativePath: path).path) ?? path
    }
    return resolved
  }

  public func saveDraftDebounced(
    _ draft: Draft,
    delay: Duration = .milliseconds(800)
  ) async throws {
    guard !removedAccountIds.contains(draft.accountId) else { return }
    var localDraft = draft
    localDraft.draftVersion += 1
    localDraft.updatedAt = now()
    let persistedDraft = localDraft

    try await database.writer.write { db in
      guard try MailDatabase.fetchAccount(id: draft.accountId, in: db) != nil else { return }
      try MailDatabase.upsertDraft(persistedDraft, in: db)
    }

    let token = UUID()
    debouncedDraftSaves[draft.localDraftId]?.task.cancel()
    let task = Task { [weak self] in
      guard let self else { return }
      do {
        try await self.sleep(delay)
      } catch {
        return
      }
      if Task.isCancelled { return }
      await self.flushDebouncedDraftSave(localDraftId: draft.localDraftId, token: token)
    }
    debouncedDraftSaves[draft.localDraftId] = DebouncedDraftSave(
      token: token,
      accountId: draft.accountId,
      task: task
    )
  }

  private func flushDebouncedDraftSave(localDraftId: UUID, token: UUID) async {
    defer {
      if debouncedDraftSaves[localDraftId]?.token == token {
        debouncedDraftSaves.removeValue(forKey: localDraftId)
      }
    }
    try? await outboxProcessor.withDraftLock(localDraftId: localDraftId) {
      guard !Task.isCancelled else { return }
      let snapshotAndDeleteCheck = try await self.database.writer.read {
        db -> (Draft?, Bool) in
        let draft = try MailDatabase.fetchDraft(localDraftId: localDraftId, in: db)
        guard let draft else { return (nil, false) }
        let pending = try OutboxStore.fetchPending(
          accountId: draft.accountId,
          targetType: .draft,
          targetId: localDraftId.uuidString,
          in: db
        )
        let hasActiveDelete = pending.contains {
          $0.op == .deleteDraft
            && ($0.state == .queued || $0.state == .inFlight || $0.state == .failed)
        }
        return (draft, hasActiveDelete)
      }
      guard var current = snapshotAndDeleteCheck.0,
        !snapshotAndDeleteCheck.1,
        current.sendState == .editing
      else {
        return
      }
      if await self.isAccountRemoved(current.accountId) {
        return
      }

      let draftAccountId = current.accountId
      let account = try await self.database.writer.read { db in
        try MailDatabase.fetchAccount(id: draftAccountId, in: db)
      }
      guard let account, let provider = self.providers[account.provider] else { return }

      let resolvedDraft = await self.resolveDraftAttachmentPaths(current)
      let saved = try await provider.saveDraft(account: account, draft: resolvedDraft)
      let removedAfterSave = await self.isAccountRemoved(draftAccountId)
      guard !Task.isCancelled, !removedAfterSave else { return }

      current.serverDraftId = saved.serverDraftId
      current.draftVersion = max(current.draftVersion, saved.draftVersion)
      current.updatedAt = saved.updatedAt
      let updated = current
      try await self.database.writer.write { db in
        if let latest = try MailDatabase.fetchDraft(localDraftId: localDraftId, in: db) {
          if latest.sendState == .editing {
            var merged = latest
            merged.serverDraftId = updated.serverDraftId
            merged.draftVersion = max(latest.draftVersion, updated.draftVersion)
            try MailDatabase.upsertDraft(merged, in: db)
          } else if latest.sendState == .queuedToSend,
            latest.serverDraftId == nil,
            let serverDraftId = updated.serverDraftId
          {
            var merged = latest
            merged.serverDraftId = serverDraftId
            try MailDatabase.upsertDraft(merged, in: db)
          }
        }
      }
    }
  }

  public func sendDraft(_ draft: Draft) async throws {
    debouncedDraftSaves[draft.localDraftId]?.task.cancel()
    debouncedDraftSaves.removeValue(forKey: draft.localDraftId)

    var updated = draft
    updated.updatedAt = now()
    let toPersist = updated
    try await database.writer.write { db in
      try MailDatabase.upsertDraft(toPersist, in: db)
    }
    try await outboxProcessor.enqueueDraftSend(
      accountId: draft.accountId,
      localDraftId: draft.localDraftId
    )
  }

  public func deleteDraft(_ draft: Draft) async throws {
    debouncedDraftSaves[draft.localDraftId]?.task.cancel()
    debouncedDraftSaves.removeValue(forKey: draft.localDraftId)

    try await outboxProcessor.enqueueDraftDelete(
      accountId: draft.accountId,
      localDraftId: draft.localDraftId
    )
  }

  @discardableResult
  public func cancelQueuedSend(
    accountId: UUID,
    localDraftId: UUID
  ) async throws -> Bool {
    try await outboxProcessor.cancelQueuedDraftSend(
      accountId: accountId,
      localDraftId: localDraftId
    )
  }

  // MARK: - Helpers

  private func mergeRemoteDrafts(
    _ remoteDrafts: [Draft],
    accountId: UUID
  ) async throws {
    let currentNow = now()
    let activeDebouncedDraftIds = Set(debouncedDraftSaves.keys)
    try await database.writer.write { db in
      let existingLocal = try MailDatabase.fetchDrafts(accountId: accountId, in: db)
      let cutoff = currentNow.addingTimeInterval(-tombstoneTTL).timeIntervalSince1970
      let deleteRows = try Row.fetchAll(
        db,
        sql: """
          SELECT targetId, payloadJson FROM pending_mutations
          WHERE accountId = ?
            AND targetType = 'draft'
            AND op = 'delete_draft'
            AND (
              state IN ('queued', 'in_flight', 'failed')
              OR (state = 'recently_confirmed' AND updatedAt >= ?)
            )
          """,
        arguments: [accountId.uuidString, cutoff]
      )
      var deletedLocalIds: Set<UUID> = []
      var deletedServerIds: Set<String> = []
      for row in deleteRows {
        let targetId: String = row["targetId"]
        if let uuid = UUID(uuidString: targetId) {
          deletedLocalIds.insert(uuid)
        }
        if let serverId: String = row["payloadJson"], !serverId.isEmpty {
          deletedServerIds.insert(serverId)
        }
      }
      for local in existingLocal where deletedLocalIds.contains(local.localDraftId) {
        if let serverId = local.serverDraftId, !serverId.isEmpty {
          deletedServerIds.insert(serverId)
        }
      }

      let byServerId = Dictionary(
        existingLocal.compactMap { draft in
          draft.serverDraftId.map { ($0, draft) }
        },
        uniquingKeysWith: { first, _ in first }
      )
      for remote in remoteDrafts {
        if deletedLocalIds.contains(remote.localDraftId) {
          continue
        }
        if let serverId = remote.serverDraftId, deletedServerIds.contains(serverId) {
          continue
        }
        if let serverId = remote.serverDraftId, let local = byServerId[serverId] {
          if local.sendState == .queuedToSend || local.sendState == .sending {
            continue
          }
          if activeDebouncedDraftIds.contains(local.localDraftId) {
            continue
          }
          let pendingDraftMutations = try OutboxStore.fetchPending(
            accountId: accountId,
            targetType: .draft,
            targetId: local.localDraftId.uuidString,
            in: db
          )
          let hasActiveDraftMutation = pendingDraftMutations.contains {
            $0.state == .queued || $0.state == .inFlight || $0.state == .failed
          }
          if hasActiveDraftMutation {
            continue
          }
          if remote.updatedAt <= local.updatedAt && local.draftVersion > remote.draftVersion {
            continue
          }
          let merged = Draft(
            localDraftId: local.localDraftId,
            serverDraftId: remote.serverDraftId,
            draftVersion: remote.draftVersion,
            sendState: .editing,
            accountId: remote.accountId,
            threadId: remote.threadId,
            replyToMessageId: remote.replyToMessageId,
            inReplyTo: remote.inReplyTo,
            references: remote.references,
            composeAction: remote.composeAction,
            fromAddress: remote.fromAddress,
            to: remote.to,
            cc: remote.cc,
            bcc: remote.bcc,
            subject: remote.subject,
            htmlBody: remote.htmlBody,
            attachmentFilePaths: remote.attachmentFilePaths,
            updatedAt: remote.updatedAt
          )
          try MailDatabase.upsertDraft(merged, in: db)
        } else {
          try MailDatabase.upsertDraft(remote, in: db)
        }
      }
    }
  }

  private static func applyOverlayGuard(
    incoming: [Message],
    accountId: UUID,
    overlayIds: Set<String>,
    in db: Database
  ) throws -> [Message] {
    guard !overlayIds.isEmpty else { return incoming }
    var result: [Message] = []
    result.reserveCapacity(incoming.count)

    for var msg in incoming {
      if overlayIds.contains(msg.messageId),
        let existing = try fetchMessage(accountId: accountId, messageId: msg.messageId, in: db)
      {
        // Preserve optimistic local isRead and folderFlags while overlay is active.
        msg.isRead = existing.isRead
        msg.folderFlags = existing.folderFlags
      }
      result.append(msg)
    }
    return result
  }

  private static func fetchMessage(
    accountId: UUID,
    messageId: String,
    in db: Database
  ) throws -> Message? {
    guard
      let row = try Row.fetchOne(
        db,
        sql: "SELECT * FROM messages WHERE accountId = ? AND messageId = ?",
        arguments: [accountId.uuidString, messageId]
      )
    else {
      return nil
    }
    return Message(
      accountId: accountId,
      messageId: row["messageId"],
      threadId: row["threadId"],
      internetMessageId: row["internetMessageId"],
      fromAddress: row["fromAddress"],
      fromName: row["fromName"],
      toAddresses: decodeJSONArray(row["toAddressesJson"]),
      ccAddresses: decodeJSONArray(row["ccAddressesJson"]),
      date: Date(timeIntervalSince1970: row["date"]),
      isRead: row["isRead"],
      folderFlags: FolderFlags(rawValue: row["folderFlags"]),
      isDraft: row["isDraft"],
      subject: row["subject"],
      snippet: row["snippet"],
      bodyText: row["bodyText"],
      bodyFilePath: row["bodyFilePath"],
      hasAttachments: row["hasAttachments"]
    )
  }

  private static func decodeJSONArray(_ json: String) -> [String] {
    guard let data = json.data(using: .utf8),
      let array = try? JSONDecoder().decode([String].self, from: data)
    else {
      return []
    }
    return array
  }
}
