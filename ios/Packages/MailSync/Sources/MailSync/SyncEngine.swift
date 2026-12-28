import Foundation
import GRDB
import MailCore
import MailProviders
import MailStore
import os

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
  private static let maxGraphInboxVerificationPages = 10
  private static let defaultPushPause: TimeInterval = 60
  private static let maxPushPause: TimeInterval = 15 * 60
  static let graphInboxVerificationScope = "graph_inbox_verified_at"

  private enum SyncKind {
    case full
    /// Message metadata only, for the short time a push gives the app in the background.
    case afterPush
  }

  private struct InFlightSync {
    let number: UInt64
    let kind: SyncKind
    let task: Task<Void, Error>
  }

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
  private let graphInboxReconciliationInterval: TimeInterval
  private let now: @Sendable () -> Date
  private let sleep: @Sendable (Duration) async throws -> Void
  private let logger = MailLogger(category: "SyncEngine")

  private var onUnreadCountChanged: (@Sendable () async -> Void)?
  private var inFlightSyncs: [UUID: InFlightSync] = [:]
  private var lastSyncNumber: UInt64 = 0
  private var lastSuccessfulSyncs: [UUID: UInt64] = [:]
  private var waitingPushes = 0
  /// Calls that currently wait for a sync, their own or a shared one.
  private(set) var waitingCallCount = 0
  private var pushSyncsPausedUntil: [UUID: Date] = [:]
  private var backfillTasks: [UUID: Task<Void, Never>] = [:]
  private var threadLoadTasks: [UUID: [UUID: Task<LoadedThreadContent, Error>]] = [:]
  private var debouncedDraftSaves: [UUID: DebouncedDraftSave] = [:]
  private var removedAccountIds: Set<UUID> = []
  private let removedAccountsLock = OSAllocatedUnfairLock<Set<UUID>>(initialState: [])
  private var authUpdatesTask: Task<Void, Never>?
  internal var authStateProcessedCount: Int = 0

  public var isNetworkConnected: Bool {
    get async {
      await outboxProcessor.isNetworkConnected
    }
  }

  public init(
    database: MailDatabase,
    bodyDiskStore: BodyDiskStore,
    providers: [MailProviderKind: any MailProvider],
    outboxProcessor: OutboxProcessor,
    tokenManager: TokenManager? = nil,
    tombstoneTTL: TimeInterval = 10,
    graphInboxReconciliationInterval: TimeInterval = 3600,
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
    self.graphInboxReconciliationInterval = graphInboxReconciliationInterval
    self.now = now
    self.sleep = sleep
  }

  deinit {
    authUpdatesTask?.cancel()
    for sync in inFlightSyncs.values { sync.task.cancel() }
    for task in backfillTasks.values { task.cancel() }
    for taskMap in threadLoadTasks.values {
      for task in taskMap.values { task.cancel() }
    }
    for save in debouncedDraftSaves.values { save.task.cancel() }
  }

  public func cancelAllWork(for accountId: UUID) {
    removedAccountIds.insert(accountId)
    removedAccountsLock.withLock { _ = $0.insert(accountId) }
    inFlightSyncs.removeValue(forKey: accountId)?.task.cancel()
    backfillTasks[accountId]?.cancel()
    backfillTasks.removeValue(forKey: accountId)
    if let loads = threadLoadTasks.removeValue(forKey: accountId) {
      for task in loads.values { task.cancel() }
    }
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
    authStateProcessedCount += 1
  }

  // MARK: - Sync Orchestration

  /// Returns `true` when every active account synced, or there are none.
  @discardableResult
  public func syncAllAccounts() async -> Bool {
    await syncAllAccounts(kind: .full)
  }

  /// Loads what changed for every active account (for Graph only in the inbox) and returns within
  /// `limit`. Whatever was stored by then stays, and the next sync continues from there. Returns
  /// `true` if all accounts synced.
  @discardableResult
  public func syncAfterPush(limit: Duration) async -> Bool {
    waitingPushes += 1
    defer {
      waitingPushes -= 1
      if waitingPushes == 0 {
        cancelPushSyncs()
      }
    }
    let sleep = self.sleep
    return await withTaskGroup(of: Bool.self) { group in
      group.addTask { await self.syncAllAccounts(kind: .afterPush) }
      group.addTask {
        try? await sleep(limit)
        return false
      }
      let syncedInTime = await group.next() ?? false
      group.cancelAll()
      return syncedInTime
    }
  }

  private func cancelPushSyncs() {
    for (accountId, sync) in inFlightSyncs where sync.kind == .afterPush {
      sync.task.cancel()
      inFlightSyncs.removeValue(forKey: accountId)
    }
  }

  private func syncAllAccounts(kind: SyncKind) async -> Bool {
    let accounts: [Account]
    do {
      accounts = try await database.fetchAccounts()
    } catch {
      logger.error("Could not list accounts to sync: \(error)")
      return false
    }
    return await withTaskGroup(of: Bool.self) { group in
      for account in accounts where account.authState == .active {
        group.addTask { [weak self] in
          guard let self else { return false }
          do {
            try await self.sync(accountId: account.id, kind: kind)
            return true
          } catch {
            return false
          }
        }
      }
      var everyAccountSynced = true
      for await synced in group where !synced {
        everyAccountSynced = false
      }
      return everyAccountSynced
    }
  }

  public func syncAccount(accountId: UUID) async throws {
    try await sync(accountId: accountId, kind: .full)
  }

  /// Runs one sync per account at a time, apart from a cancelled one that is still ending and can no
  /// longer write. A full sync shares a running full sync. A push shares only a sync that started
  /// after the push arrived, because an older one may have asked the server before the new mail was
  /// there. If such a sync has already succeeded, the push needs none.
  private func sync(accountId: UUID, kind: SyncKind) async throws {
    let numberOnArrival = lastSyncNumber
    while let running = inFlightSyncs[accountId] {
      let coversThisCall =
        switch kind {
        case .full: running.kind == .full
        case .afterPush: running.number > numberOnArrival
        }
      if coversThisCall {
        return try await waitForSync(running.task)
      }
      try? await waitForSync(running.task)
      try Task.checkCancellation()
    }
    if kind == .afterPush, lastSuccessfulSyncs[accountId, default: 0] > numberOnArrival {
      return
    }
    try Task.checkCancellation()

    lastSyncNumber += 1
    let number = lastSyncNumber
    let task = Task<Void, Error> { [self] in
      // Removed before the task ends, so that a waiting call never finds a finished sync.
      defer { removeInFlightSync(accountId: accountId, number: number) }
      try await performSync(accountId: accountId, kind: kind)
      lastSuccessfulSyncs[accountId] = number
    }
    inFlightSyncs[accountId] = InFlightSync(number: number, kind: kind, task: task)
    try await waitForSync(task)
  }

  /// Stops waiting at once when the caller is cancelled. The sync itself goes on, because others may
  /// share it and a token refresh inside it must finish.
  private func waitForSync(_ task: Task<Void, Error>) async throws {
    waitingCallCount += 1
    defer { waitingCallCount -= 1 }
    let (results, continuation) = AsyncStream.makeStream(of: Result<Void, any Error>.self)
    Task { continuation.yield(await task.result) }
    for await result in results {
      return try result.get()
    }
    throw CancellationError()
  }

  private func removeInFlightSync(accountId: UUID, number: UInt64) {
    if inFlightSyncs[accountId]?.number == number {
      inFlightSyncs.removeValue(forKey: accountId)
    }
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

  private func performSync(accountId: UUID, kind: SyncKind) async throws {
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

    let deltaCursors = existingCursors.filter { $0.scope != Self.graphInboxVerificationScope }
    let lastInboxVerifiedAt = existingCursors.first(where: {
      $0.scope == Self.graphInboxVerificationScope
    })?.updatedAt

    do {
      if kind == .afterPush {
        try await performPushSync(account: account, provider: provider, cursors: deltaCursors)
      } else if deltaCursors.isEmpty {
        try await performInitialSync(account: account, provider: provider)
      } else {
        try await performDeltaSync(
          account: account,
          provider: provider,
          cursors: deltaCursors,
          lastInboxVerifiedAt: lastInboxVerifiedAt
        )
      }
    } catch MailError.invalidGrant {
      try? await database.updateAuthState(accountId: accountId, authState: .needsReauth)
      await outboxProcessor.pauseForInvalidGrant(accountId: accountId)
      throw MailError.invalidGrant
    }

    // The server answered, so an earlier rate limit is over.
    pushSyncsPausedUntil.removeValue(forKey: accountId)
    await onUnreadCountChanged?()
  }

  /// Skips everything that is slow or carries bodies: first syncs, expired cursors, drafts, aliases
  /// and Graph's other folders. The next full sync does those.
  private func performPushSync(
    account: Account,
    provider: any MailProvider,
    cursors: [SyncCursor]
  ) async throws {
    if let pausedUntil = pushSyncsPausedUntil[account.id] {
      let remaining = pausedUntil.timeIntervalSince(now())
      guard remaining <= 0 else { throw MailError.rateLimited(retryAfter: remaining) }
    }

    let graphInboxScope = GraphProvider.scopeName(forFolder: "inbox")
    for cursor in cursors where account.provider == .gmail || cursor.scope == graphInboxScope {
      var cursorValue = cursor.cursor
      var hasMore = true
      while hasMore {
        try Task.checkCancellation()
        let page: SyncDeltaPage
        do {
          page = try await provider.fetchDeltaPage(
            account: account,
            scope: cursor.scope,
            cursor: cursorValue
          )
        } catch MailError.rateLimited(let retryAfter) {
          let pause = min(max(retryAfter ?? Self.defaultPushPause, 1), Self.maxPushPause)
          pushSyncsPausedUntil[account.id] = now().addingTimeInterval(pause)
          throw MailError.rateLimited(retryAfter: retryAfter)
        }
        try Task.checkCancellation()
        try await storeDeltaPage(page, accountId: account.id, scope: cursor.scope)
        cursorValue = page.nextCursor
        hasMore = page.hasMore
      }
    }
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
      if account.provider == .graph {
        try MailDatabase.upsertCursor(
          SyncCursor(
            accountId: account.id,
            scope: Self.graphInboxVerificationScope,
            cursor: "verified",
            updatedAt: currentNow
          ),
          in: db
        )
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
    cursors: [SyncCursor],
    lastInboxVerifiedAt: Date?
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
          try await storeDeltaPage(page, accountId: account.id, scope: cursor.scope)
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

      // Periodically verify Graph Inbox membership to reconcile Graph's move-out/move-back
      // ImmutableId delta gap without disturbing active optimistic outbox overlays.
      let verificationBaseline =
        lastInboxVerifiedAt
        ?? cursors.first(where: { $0.scope == GraphProvider.scopeName(forFolder: "inbox") })?
        .updatedAt
        ?? cursors.map(\.updatedAt).max()
      if let verificationBaseline {
        if lastInboxVerifiedAt == nil {
          // Persist the baseline so subsequent delta cursor updates do not keep pushing
          // the baseline forward and starving periodic verification.
          try? await database.writer.write { db in
            try MailDatabase.upsertCursor(
              SyncCursor(
                accountId: account.id,
                scope: Self.graphInboxVerificationScope,
                cursor: "baseline",
                updatedAt: verificationBaseline
              ),
              in: db
            )
          }
        }
        if now().timeIntervalSince(verificationBaseline) >= graphInboxReconciliationInterval {
          try? await reconcileGraphInboxMembership(account: account, provider: provider)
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

  /// Stores a page and its cursor in one transaction, so an interrupted sync never skips mail.
  private func storeDeltaPage(
    _ page: SyncDeltaPage,
    accountId: UUID,
    scope: String
  ) async throws {
    let currentNow = now()

    try await database.writer.write { db in
      let overlayIds = try OutboxStore.activeOverlayMessageIds(
        accountId: accountId,
        now: currentNow,
        tombstoneTTL: tombstoneTTL,
        in: db
      )

      let mergedUpserts = try Self.applyOverlayGuard(
        incoming: page.upsertedMessages,
        accountId: accountId,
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

      // Handle Graph folder-scoped @removed by clearing ONLY that folder's bit in one batch.
      let candidateRemovalIds = Array(
        Set(page.removedFromFolder.map(\.messageId)).subtracting(overlayIds)
      )
      if !candidateRemovalIds.isEmpty {
        var existingById = try Self.fetchMessages(
          accountId: accountId,
          messageIds: candidateRemovalIds,
          in: db
        )
        var updatedRemovals: [Message] = []
        for removal in page.removedFromFolder
        where !overlayIds.contains(removal.messageId) {
          if var existing = existingById[removal.messageId] {
            existing.folderFlags.remove(removal.folder)
            existingById[removal.messageId] = existing
          }
        }
        for id in candidateRemovalIds {
          if let updated = existingById[id] {
            updatedRemovals.append(updated)
          }
        }
        if !updatedRemovals.isEmpty {
          try ThreadMaterializer.upsertMessages(updatedRemovals, in: db)
        }
      }

      let deletableIds = page.removedMessageIds.filter { !overlayIds.contains($0) }
      if !deletableIds.isEmpty {
        try ThreadMaterializer.deleteMessages(
          accountId: accountId,
          messageIds: deletableIds,
          in: db
        )
      }

      try MailDatabase.upsertCursor(
        SyncCursor(
          accountId: accountId,
          scope: scope,
          cursor: page.nextCursor,
          updatedAt: currentNow
        ),
        in: db
      )

      if let authoritativeUnread = page.authoritativeInboxUnreadCount,
        overlayIds.isEmpty
      {
        try ThreadMaterializer.reconcileInboxUnreadCount(
          accountId: accountId,
          authoritativeCount: authoritativeUnread,
          in: db
        )
      }
    }
  }

  private func reconcileGraphInboxMembership(
    account: Account,
    provider: any MailProvider
  ) async throws {
    var cursor: String?
    var serverMessages: [Message] = []
    var serverInboxIds = Set<String>()
    var truncated = false

    for pageIndex in 0..<Self.maxGraphInboxVerificationPages {
      guard !removedAccountIds.contains(account.id), !Task.isCancelled else {
        throw CancellationError()
      }
      let page = try await provider.fetchFolderBackfill(
        account: account,
        folder: .inbox,
        cursor: cursor
      )
      for msg in page.messages {
        serverMessages.append(msg)
        serverInboxIds.insert(msg.messageId)
      }
      if !page.hasMore || page.nextCursor == nil {
        break
      }
      cursor = page.nextCursor
      if pageIndex == Self.maxGraphInboxVerificationPages - 1 {
        truncated = true
      }
    }

    guard !removedAccountIds.contains(account.id), !Task.isCancelled else {
      throw CancellationError()
    }

    let currentNow = now()
    let finalServerMessages = serverMessages
    let finalServerInboxIds = serverInboxIds
    let isCompleteSnapshot = !truncated

    try await database.writer.write { db in
      guard try MailDatabase.fetchAccount(id: account.id, in: db) != nil else {
        return
      }
      let overlayIds = try OutboxStore.activeOverlayMessageIds(
        accountId: account.id,
        now: currentNow,
        tombstoneTTL: tombstoneTTL,
        in: db
      )

      if !finalServerMessages.isEmpty {
        let merged = try Self.applyOverlayGuard(
          incoming: finalServerMessages,
          accountId: account.id,
          overlayIds: overlayIds,
          in: db
        )
        // Diff against existing local metadata so unchanged inbox rows avoid unnecessary
        // SQLite writes and thread recomputations.
        let existingById = try Self.fetchMessages(
          accountId: account.id,
          messageIds: merged.map(\.messageId),
          in: db
        )
        let changed = merged.filter { msg in
          guard let existing = existingById[msg.messageId] else { return true }
          return existing.folderFlags != msg.folderFlags
            || existing.isRead != msg.isRead
            || existing.subject != msg.subject
            || existing.snippet != msg.snippet
            || abs(existing.date.timeIntervalSince(msg.date)) > 0.5
        }
        if !changed.isEmpty {
          try ThreadMaterializer.upsertMessages(changed, in: db)
        }
      }

      if isCompleteSnapshot {
        let localInboxIds = try String.fetchAll(
          db,
          sql: """
            SELECT messageId FROM messages
            WHERE accountId = ? AND (folderFlags & ?) != 0 AND isDraft = 0
            """,
          arguments: [account.id.uuidString, FolderFlags.inbox.rawValue]
        )
        let staleIds = localInboxIds.filter {
          !finalServerInboxIds.contains($0) && !overlayIds.contains($0)
        }
        if !staleIds.isEmpty {
          let existingStale = try Self.fetchMessages(
            accountId: account.id,
            messageIds: staleIds,
            in: db
          )
          var demoted: [Message] = []
          var orphanedIds: [String] = []
          for localId in staleIds {
            if var existing = existingStale[localId] {
              existing.folderFlags.remove(.inbox)
              if existing.folderFlags.isEmpty {
                orphanedIds.append(localId)
              } else {
                demoted.append(existing)
              }
            }
          }
          if !demoted.isEmpty {
            try ThreadMaterializer.upsertMessages(demoted, in: db)
          }
          if !orphanedIds.isEmpty {
            try ThreadMaterializer.deleteMessages(
              accountId: account.id,
              messageIds: orphanedIds,
              in: db
            )
          }
        }
      }

      try MailDatabase.upsertCursor(
        SyncCursor(
          accountId: account.id,
          scope: Self.graphInboxVerificationScope,
          cursor: "verified",
          updatedAt: currentNow
        ),
        in: db
      )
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

  public func hydrateThreadMetadata(
    accountId: UUID,
    threadId: String
  ) async throws {
    try ensureAccountActive(accountId)
    let account = try await database.writer.read { db in
      try MailDatabase.fetchAccount(id: accountId, in: db)
    }
    guard let account, let provider = providers[account.provider] else {
      throw MailError.networkUnavailable
    }

    let fetched = try await provider.fetchThreadMessages(account: account, threadId: threadId)
    try ensureAccountActive(accountId)
    _ = try await persistHydratedThread(
      accountId: accountId,
      messages: fetched.messages,
      attachments: fetched.attachments
    )
  }

  public func loadThreadContent(
    accountId: UUID,
    threadId: String
  ) async throws -> LoadedThreadContent {
    try ensureAccountActive(accountId)
    let loadId = UUID()
    let task = Task<LoadedThreadContent, Error> {
      try await self.executeLoadThreadContent(accountId: accountId, threadId: threadId)
    }
    threadLoadTasks[accountId, default: [:]][loadId] = task
    defer {
      threadLoadTasks[accountId]?.removeValue(forKey: loadId)
      if threadLoadTasks[accountId]?.isEmpty == true {
        threadLoadTasks.removeValue(forKey: accountId)
      }
    }
    return try await withTaskCancellationHandler {
      try await task.value
    } onCancel: {
      task.cancel()
    }
  }

  private func executeLoadThreadContent(
    accountId: UUID,
    threadId: String
  ) async throws -> LoadedThreadContent {
    try ensureAccountActive(accountId)
    let account = try await database.writer.read { db in
      try MailDatabase.fetchAccount(id: accountId, in: db)
    }
    guard let account, let provider = providers[account.provider] else {
      throw MailError.networkUnavailable
    }

    let fetched = try await provider.fetchThreadMessages(account: account, threadId: threadId)
    try ensureAccountActive(accountId)

    let messageIds = Array(
      Set(fetched.messages.map(\.messageId) + fetched.attachments.map(\.messageId))
    )
    let existingLocalPaths = try await fetchCachedAttachmentPaths(
      accountId: accountId,
      messageIds: messageIds
    )
    let bodyStore = self.bodyDiskStore
    let removedLock = self.removedAccountsLock
    let hydratedMessages = try await Self.persistMessageBodiesOffActor(
      fetched.messages,
      accountId: accountId,
      bodyDiskStore: bodyStore,
      removedAccountsLock: removedLock
    )
    try ensureAccountActive(accountId)
    var (hydratedAttachments, inlineCIDDataByMessageId, downloadIndices) =
      try await Self.resolveCachedInlineAttachmentsOffActor(
        fetched.attachments,
        accountId: accountId,
        cachedPaths: existingLocalPaths,
        bodyDiskStore: bodyStore,
        removedAccountsLock: removedLock
      )
    try ensureAccountActive(accountId)

    if !downloadIndices.isEmpty {
      let downloadedByIndex = await downloadInlineAttachments(
        hydratedAttachments,
        indices: downloadIndices,
        account: account,
        provider: provider
      )
      try ensureAccountActive(accountId)
      let stored = try await Self.storeDownloadedInlineAttachmentsOffActor(
        downloadedByIndex,
        accountId: accountId,
        attachments: hydratedAttachments,
        inlineCIDDataByMessageId: inlineCIDDataByMessageId,
        bodyDiskStore: bodyStore,
        removedAccountsLock: removedLock
      )
      hydratedAttachments = stored.attachments
      inlineCIDDataByMessageId = stored.inlineCIDDataByMessageId
    }

    try ensureAccountActive(accountId)
    let guardedMessages = try await persistHydratedThread(
      accountId: accountId,
      messages: hydratedMessages,
      attachments: hydratedAttachments
    )

    return LoadedThreadContent(
      messages: guardedMessages,
      attachments: hydratedAttachments,
      inlineCIDDataByMessageId: inlineCIDDataByMessageId
    )
  }

  private func ensureAccountActive(_ accountId: UUID) throws {
    guard !removedAccountIds.contains(accountId), !Task.isCancelled else {
      throw CancellationError()
    }
  }

  private func fetchCachedAttachmentPaths(
    accountId: UUID,
    messageIds: [String]
  ) async throws -> [String: String] {
    guard !messageIds.isEmpty else { return [:] }
    return try await database.writer.read { db -> [String: String] in
      let placeholders = Array(repeating: "?", count: messageIds.count).joined(separator: ", ")
      var args: [any DatabaseValueConvertible] = [accountId.uuidString]
      args.append(contentsOf: messageIds)
      let rows = try Row.fetchAll(
        db,
        sql: """
          SELECT messageId, id, localFilePath FROM attachments
          WHERE accountId = ? AND localFilePath IS NOT NULL AND messageId IN (\(placeholders))
          """,
        arguments: StatementArguments(args)
      )
      var map: [String: String] = [:]
      map.reserveCapacity(rows.count)
      for row in rows {
        let messageId: String = row["messageId"]
        let id: String = row["id"]
        if let path: String = row["localFilePath"] {
          map["\(messageId)|\(id)"] = path
        }
      }
      return map
    }
  }

  private nonisolated static func runCancellableDetachedIO<T: Sendable>(
    _ operation: @escaping @Sendable () throws -> T
  ) async throws -> T {
    let detached = Task.detached(priority: .userInitiated) {
      try operation()
    }
    return try await withTaskCancellationHandler {
      try await detached.value
    } onCancel: {
      detached.cancel()
    }
  }

  private nonisolated static func persistMessageBodiesOffActor(
    _ messages: [Message],
    accountId: UUID,
    bodyDiskStore: BodyDiskStore,
    removedAccountsLock: OSAllocatedUnfairLock<Set<UUID>>
  ) async throws -> [Message] {
    try await runCancellableDetachedIO {
      var hydrated: [Message] = []
      hydrated.reserveCapacity(messages.count)
      for var msg in messages {
        try Task.checkCancellation()
        guard !removedAccountsLock.withLock({ $0.contains(accountId) }) else {
          throw CancellationError()
        }
        if !msg.bodyText.isEmpty {
          let data = Data(msg.bodyText.utf8)
          msg.bodyFilePath = try bodyDiskStore.writeBody(accountId: accountId, data: data)
        }
        hydrated.append(msg)
      }
      return hydrated
    }
  }

  private nonisolated static func resolveCachedInlineAttachmentsOffActor(
    _ attachments: [Attachment],
    accountId: UUID,
    cachedPaths: [String: String],
    bodyDiskStore: BodyDiskStore,
    removedAccountsLock: OSAllocatedUnfairLock<Set<UUID>>
  ) async throws -> (
    attachments: [Attachment],
    inlineCIDDataByMessageId: [String: [String: Data]],
    downloadIndices: [Int]
  ) {
    try await runCancellableDetachedIO {
      var hydratedAttachments = attachments
      var inlineCIDDataByMessageId: [String: [String: Data]] = [:]
      var downloadIndices: [Int] = []

      for index in hydratedAttachments.indices {
        try Task.checkCancellation()
        guard !removedAccountsLock.withLock({ $0.contains(accountId) }) else {
          throw CancellationError()
        }
        var attachment = hydratedAttachments[index]
        if attachment.localFilePath == nil,
          let cachedPath = cachedPaths["\(attachment.messageId)|\(attachment.id)"]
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
          guard !removedAccountsLock.withLock({ $0.contains(accountId) }) else {
            throw CancellationError()
          }
          attachment.localFilePath = try bodyDiskStore.writeBody(
            accountId: accountId,
            data: embedded
          )
          hydratedAttachments[index] = attachment
          resolvedData = embedded
        }

        if let data = resolvedData {
          Self.recordInlineCID(
            attachment: attachment,
            data: data,
            into: &inlineCIDDataByMessageId
          )
        } else {
          downloadIndices.append(index)
        }
      }

      return (hydratedAttachments, inlineCIDDataByMessageId, downloadIndices)
    }
  }

  private func downloadInlineAttachments(
    _ attachments: [Attachment],
    indices: [Int],
    account: Account,
    provider: any MailProvider
  ) async -> [Int: Data] {
    let logger = self.logger
    var downloadedByIndex: [Int: Data] = [:]

    await withTaskGroup(of: (Int, Data?).self) { group in
      var nextPos = 0
      let initialBatch = min(Self.maxConcurrentInlineDownloads, indices.count)

      func enqueueDownload(at index: Int) {
        let att = attachments[index]
        group.addTask {
          do {
            let data = try await provider.downloadAttachment(
              account: account,
              messageId: att.messageId,
              attachmentId: att.id
            )
            return (index, data)
          } catch {
            logger.notice(
              "Inline attachment download failed (messageId=\(att.messageId), attachmentId=\(att.id)): \(error.localizedDescription)"
            )
            return (index, nil)
          }
        }
      }

      for _ in 0..<initialBatch {
        enqueueDownload(at: indices[nextPos])
        nextPos += 1
      }

      while let (idx, maybeData) = await group.next() {
        if let maybeData {
          downloadedByIndex[idx] = maybeData
        }
        if nextPos < indices.count, !Task.isCancelled {
          enqueueDownload(at: indices[nextPos])
          nextPos += 1
        }
      }
    }

    return downloadedByIndex
  }

  private nonisolated static func storeDownloadedInlineAttachmentsOffActor(
    _ downloadedByIndex: [Int: Data],
    accountId: UUID,
    attachments: [Attachment],
    inlineCIDDataByMessageId: [String: [String: Data]],
    bodyDiskStore: BodyDiskStore,
    removedAccountsLock: OSAllocatedUnfairLock<Set<UUID>>
  ) async throws -> (
    attachments: [Attachment],
    inlineCIDDataByMessageId: [String: [String: Data]]
  ) {
    try await runCancellableDetachedIO {
      var updatedAttachments = attachments
      var updatedCIDMap = inlineCIDDataByMessageId
      for (idx, downloaded) in downloadedByIndex
      where downloaded.count <= Self.maxInlineAttachmentBytes {
        try Task.checkCancellation()
        guard !removedAccountsLock.withLock({ $0.contains(accountId) }) else {
          throw CancellationError()
        }
        var attachment = updatedAttachments[idx]
        attachment.localFilePath = try bodyDiskStore.writeBody(
          accountId: accountId,
          data: downloaded
        )
        updatedAttachments[idx] = attachment
        Self.recordInlineCID(
          attachment: attachment,
          data: downloaded,
          into: &updatedCIDMap
        )
      }
      return (updatedAttachments, updatedCIDMap)
    }
  }

  private func persistHydratedThread(
    accountId: UUID,
    messages: [Message],
    attachments: [Attachment]
  ) async throws -> [Message] {
    let currentNow = now()
    return try await database.writer.write { db -> [Message] in
      guard try MailDatabase.fetchAccount(id: accountId, in: db) != nil else {
        return messages
      }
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
      try ThreadMaterializer.upsertMessages(merged, attachments: attachments, in: db)
      return merged
    }
  }

  private static func recordInlineCID(
    attachment: Attachment,
    data: Data,
    into inlineCIDDataByMessageId: inout [String: [String: Data]]
  ) {
    if let cid = attachment.contentId {
      let normalizedCID = cid.trimmingCharacters(in: CharacterSet(charactersIn: "<>"))
      if !normalizedCID.isEmpty {
        inlineCIDDataByMessageId[attachment.messageId, default: [:]][normalizedCID] = data
      }
    }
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

  /// Lets the last edits reach the server when the app leaves the screen.
  public func finishPendingDraftSaves() async {
    for save in Array(debouncedDraftSaves.values) {
      await save.task.value
    }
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

  private static func fetchMessages(
    accountId: UUID,
    messageIds: [String],
    in db: Database
  ) throws -> [String: Message] {
    guard !messageIds.isEmpty else { return [:] }
    let placeholders = Array(repeating: "?", count: messageIds.count).joined(separator: ", ")
    var args: [any DatabaseValueConvertible] = [accountId.uuidString]
    args.append(contentsOf: messageIds)
    let rows = try Row.fetchAll(
      db,
      sql: """
        SELECT * FROM messages
        WHERE accountId = ? AND messageId IN (\(placeholders))
        """,
      arguments: StatementArguments(args)
    )
    var map: [String: Message] = [:]
    map.reserveCapacity(rows.count)
    for row in rows {
      let msg = messageFromRow(row, accountId: accountId)
      map[msg.messageId] = msg
    }
    return map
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
    return messageFromRow(row, accountId: accountId)
  }

  private static func messageFromRow(_ row: Row, accountId: UUID) -> Message {
    Message(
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
