import Foundation
import GRDB
import MailCore
import MailProviders
import MailStore
import Network
import os

public protocol NetworkMonitor: Sendable {
  var isConnected: Bool { get async }
  var connectivityUpdates: AsyncStream<Bool> { get }
}

public final class NWPathNetworkMonitor: NetworkMonitor, Sendable {
  private let monitor: NWPathMonitor
  private let queue: DispatchQueue
  private let state = OSAllocatedUnfairLock<Bool>(initialState: true)
  public let connectivityUpdates: AsyncStream<Bool>
  private let continuation: AsyncStream<Bool>.Continuation

  public init() {
    let monitor = NWPathMonitor()
    let queue = DispatchQueue(label: "com.rookmail.MailSync.networkMonitor")
    let (stream, continuation) = AsyncStream.makeStream(of: Bool.self)
    self.monitor = monitor
    self.queue = queue
    self.connectivityUpdates = stream
    self.continuation = continuation

    monitor.pathUpdateHandler = { [weak self] path in
      let satisfied = path.status == .satisfied
      self?.state.withLock { $0 = satisfied }
      continuation.yield(satisfied)
    }
    monitor.start(queue: queue)
  }

  deinit {
    monitor.cancel()
    continuation.finish()
  }

  public var isConnected: Bool {
    get async {
      state.withLock { $0 }
    }
  }
}

public actor OutboxProcessor {
  private static let terminalFailureCutoff =
    Date.distantFuture.addingTimeInterval(-86_400).timeIntervalSince1970

  private let database: MailDatabase
  private let bodyDiskStore: BodyDiskStore
  private let providers: [MailProviderKind: any MailProvider]
  private let networkMonitor: any NetworkMonitor
  private let now: @Sendable () -> Date
  private let sleep: @Sendable (Duration) async throws -> Void
  private let tombstoneTTL: TimeInterval
  private let logger = MailLogger(category: "OutboxProcessor")

  private var onOutboxDrained: (@Sendable (UUID) async -> Void)?
  private var onUnreadCountChanged: (@Sendable () async -> Void)?

  public var isNetworkConnected: Bool {
    get async {
      await networkMonitor.isConnected
    }
  }

  private var accountTasks: [UUID: Task<Void, Never>] = [:]
  private var backoffSleepTasks: [UUID: Task<Void, Error>] = [:]
  private var needsReschedule: Set<UUID> = []
  private var pausedAccounts: Set<UUID> = []
  private var lockedDraftIds: Set<UUID> = []
  private var draftWaiters: [UUID: [CheckedContinuation<Void, Never>]] = [:]
  private var networkTask: Task<Void, Never>?

  public init(
    database: MailDatabase,
    bodyDiskStore: BodyDiskStore,
    providers: [MailProviderKind: any MailProvider],
    networkMonitor: any NetworkMonitor = NWPathNetworkMonitor(),
    tombstoneTTL: TimeInterval = 10,
    now: @escaping @Sendable () -> Date = { Date() },
    sleep: @escaping @Sendable (Duration) async throws -> Void = { duration in
      try await Task.sleep(for: duration)
    }
  ) {
    self.database = database
    self.bodyDiskStore = bodyDiskStore
    self.providers = providers
    self.networkMonitor = networkMonitor
    self.tombstoneTTL = tombstoneTTL
    self.now = now
    self.sleep = sleep
  }

  deinit {
    networkTask?.cancel()
    for task in backoffSleepTasks.values {
      task.cancel()
    }
    for task in accountTasks.values {
      task.cancel()
    }
  }

  public func setCallbacks(
    onOutboxDrained: (@Sendable (UUID) async -> Void)? = nil,
    onUnreadCountChanged: (@Sendable () async -> Void)? = nil
  ) {
    self.onOutboxDrained = onOutboxDrained
    self.onUnreadCountChanged = onUnreadCountChanged
  }

  public func isPaused(accountId: UUID) -> Bool {
    pausedAccounts.contains(accountId)
  }

  public func start() async {
    guard networkTask == nil else { return }

    // Recover orphaned in_flight rows left by an earlier crash/force-quit
    // before starting any account tasks or network listeners.
    let recoveryNow = now()
    try? await database.writer.write { db in
      try db.execute(
        sql: """
          UPDATE pending_mutations
          SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
          WHERE state = 'in_flight'
          """,
        arguments: [recoveryNow.timeIntervalSince1970]
      )
    }

    let updates = networkMonitor.connectivityUpdates
    networkTask = Task { [weak self] in
      for await connected in updates {
        if Task.isCancelled { break }
        if connected {
          await self?.wakeAllPendingAccounts()
        }
      }
    }
    await wakeAllPendingAccounts()
  }

  // MARK: - Per-Draft Serialization Lock

  public func withDraftLock<T: Sendable>(
    localDraftId: UUID,
    operation: @Sendable () async throws -> T
  ) async throws -> T {
    await acquireDraftLock(localDraftId)
    defer { releaseDraftLock(localDraftId) }
    return try await operation()
  }

  private func acquireDraftLock(_ localDraftId: UUID) async {
    if !lockedDraftIds.contains(localDraftId) {
      lockedDraftIds.insert(localDraftId)
      return
    }
    await withCheckedContinuation { continuation in
      draftWaiters[localDraftId, default: []].append(continuation)
    }
  }

  private func releaseDraftLock(_ localDraftId: UUID) {
    if var waiters = draftWaiters[localDraftId], !waiters.isEmpty {
      let next = waiters.removeFirst()
      if waiters.isEmpty {
        draftWaiters.removeValue(forKey: localDraftId)
      } else {
        draftWaiters[localDraftId] = waiters
      }
      next.resume()
    } else {
      lockedDraftIds.remove(localDraftId)
    }
  }

  // MARK: - Enqueue API

  public func enqueueThreadMutation(
    accountId: UUID,
    threadIds: [String],
    op: MutationOp
  ) async throws {
    guard !threadIds.isEmpty else { return }
    let currentNow = now()

    try await database.writer.write { db in
      let placeholders = Array(repeating: "?", count: threadIds.count).joined(separator: ", ")
      var args: [any DatabaseValueConvertible] = [accountId.uuidString]
      args.append(contentsOf: threadIds)

      // Exclude isDraft == true messages so Gmail batchModify never receives draft IDs.
      let nonDraftIds = try String.fetchAll(
        db,
        sql: """
          SELECT messageId FROM messages
          WHERE accountId = ?
            AND threadId IN (\(placeholders))
            AND isDraft = 0
          ORDER BY date ASC
          """,
        arguments: StatementArguments(args)
      )

      guard !nonDraftIds.isEmpty else { return }

      _ = try ThreadMaterializer.applyOptimisticMutation(
        accountId: accountId,
        messageIds: nonDraftIds,
        op: op,
        in: db
      )

      for messageId in nonDraftIds {
        let mutation = PendingMutation(
          accountId: accountId,
          targetType: .message,
          targetId: messageId,
          op: op,
          createdAt: currentNow,
          updatedAt: currentNow
        )
        try OutboxStore.enqueue(mutation, in: db)
      }
    }

    await onUnreadCountChanged?()
    scheduleProcessing(for: accountId)
  }

  public func enqueueDraftSend(
    accountId: UUID,
    localDraftId: UUID
  ) async throws {
    let currentNow = now()
    try await database.writer.write { db in
      if var draft = try MailDatabase.fetchDraft(localDraftId: localDraftId, in: db) {
        draft.sendState = .queuedToSend
        draft.updatedAt = currentNow
        try MailDatabase.upsertDraft(draft, in: db)
      }
      let mutation = PendingMutation(
        accountId: accountId,
        targetType: .draft,
        targetId: localDraftId.uuidString,
        op: .sendDraft,
        createdAt: currentNow,
        updatedAt: currentNow
      )
      try OutboxStore.enqueue(mutation, in: db)
    }
    scheduleProcessing(for: accountId)
  }

  public func enqueueDraftDelete(
    accountId: UUID,
    localDraftId: UUID
  ) async throws {
    let currentNow = now()
    try await database.writer.write { db in
      let draft = try MailDatabase.fetchDraft(localDraftId: localDraftId, in: db)
      let mutation = PendingMutation(
        accountId: accountId,
        targetType: .draft,
        targetId: localDraftId.uuidString,
        op: .deleteDraft,
        payloadJson: draft?.serverDraftId,
        createdAt: currentNow,
        updatedAt: currentNow
      )
      try OutboxStore.enqueue(mutation, in: db)
      try MailDatabase.deleteDraft(localDraftId: localDraftId, in: db)
    }
    try? bodyDiskStore.deleteDraftAttachments(
      accountId: accountId,
      localDraftId: localDraftId
    )
    scheduleProcessing(for: accountId)
  }

  public func cancelQueuedDraftSend(
    accountId: UUID,
    localDraftId: UUID
  ) async throws -> Bool {
    try await withDraftLock(localDraftId: localDraftId) {
      let currentNow = self.now()
      return try await self.database.writer.write { db in
        let pending = try OutboxStore.fetchPending(
          accountId: accountId,
          targetType: .draft,
          targetId: localDraftId.uuidString,
          in: db
        )
        let inFlight = pending.contains { $0.op == .sendDraft && $0.state == .inFlight }
        if inFlight {
          return false
        }
        try db.execute(
          sql: """
            DELETE FROM pending_mutations
            WHERE accountId = ? AND targetType = 'draft' AND targetId = ? AND op = 'send_draft'
              AND state IN ('queued', 'failed')
            """,
          arguments: [accountId.uuidString, localDraftId.uuidString]
        )
        if var draft = try MailDatabase.fetchDraft(localDraftId: localDraftId, in: db),
          draft.sendState == .queuedToSend
        {
          draft.sendState = .editing
          draft.updatedAt = currentNow
          try MailDatabase.upsertDraft(draft, in: db)
        }
        return true
      }
    }
  }

  public func pauseForInvalidGrant(accountId: UUID) {
    pausedAccounts.insert(accountId)
    backoffSleepTasks[accountId]?.cancel()
    backoffSleepTasks.removeValue(forKey: accountId)
    logger.notice("Paused outbox for account \(accountId.uuidString) due to invalidGrant")
  }

  public func quiesceForBackground() async {
    networkTask?.cancel()
    networkTask = nil
    let sleepTasks = Array(backoffSleepTasks.values)
    backoffSleepTasks.removeAll()
    for task in sleepTasks {
      task.cancel()
    }
    let activeAccountTasks = Array(accountTasks.values)
    accountTasks.removeAll()
    needsReschedule.removeAll()
    for task in activeAccountTasks {
      task.cancel()
    }
    for task in sleepTasks {
      _ = try? await task.value
    }
    for task in activeAccountTasks {
      await task.value
    }
  }

  public func resumeFromForeground() async {
    let recoveryNow = now()
    try? await database.writer.write { db in
      try db.execute(
        sql: """
          UPDATE pending_mutations
          SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
          WHERE state = 'in_flight'
          """,
        arguments: [recoveryNow.timeIntervalSince1970]
      )
      try db.execute(
        sql: """
          UPDATE drafts
          SET sendState = ?, updatedAt = ?
          WHERE sendState = ?
          """,
        arguments: [
          DraftSendState.queuedToSend.rawValue,
          recoveryNow.timeIntervalSince1970,
          DraftSendState.sending.rawValue,
        ]
      )
    }
    if networkTask == nil {
      let updates = networkMonitor.connectivityUpdates
      networkTask = Task { [weak self] in
        for await connected in updates {
          if Task.isCancelled { break }
          if connected {
            await self?.wakeAllPendingAccounts()
          }
        }
      }
    }
    await wakeAllPendingAccounts()
  }

  public func cancelAllWork(for accountId: UUID) {
    pausedAccounts.insert(accountId)
    needsReschedule.remove(accountId)
    backoffSleepTasks[accountId]?.cancel()
    backoffSleepTasks.removeValue(forKey: accountId)
    accountTasks[accountId]?.cancel()
    accountTasks.removeValue(forKey: accountId)
  }

  public func resumeAfterReauth(accountId: UUID) async {
    pausedAccounts.remove(accountId)
    let currentNow = now()
    let hasActiveTask = accountTasks[accountId] != nil
    try? await database.writer.write { db in
      if hasActiveTask {
        try db.execute(
          sql: """
            UPDATE pending_mutations
            SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
            WHERE accountId = ?
              AND state = 'failed'
              AND (nextAttemptAt IS NULL OR nextAttemptAt < ?)
            """,
          arguments: [
            currentNow.timeIntervalSince1970,
            accountId.uuidString,
            Self.terminalFailureCutoff,
          ]
        )
      } else {
        try db.execute(
          sql: """
            UPDATE pending_mutations
            SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
            WHERE accountId = ?
              AND state IN ('in_flight', 'failed')
              AND (nextAttemptAt IS NULL OR nextAttemptAt < ?)
            """,
          arguments: [
            currentNow.timeIntervalSince1970,
            accountId.uuidString,
            Self.terminalFailureCutoff,
          ]
        )
      }
    }
    backoffSleepTasks[accountId]?.cancel()
    backoffSleepTasks.removeValue(forKey: accountId)
    scheduleProcessing(for: accountId)
  }

  public func flushAccount(accountId: UUID) async {
    scheduleProcessing(for: accountId)
    if let task = accountTasks[accountId] {
      await task.value
    }
  }

  public func wakeAllPendingAccounts() async {
    let accountIds: [UUID] =
      (try? await database.writer.read { db in
        let rawIds = try String.fetchAll(
          db,
          sql: """
            SELECT DISTINCT accountId FROM pending_mutations
            WHERE state = 'queued'
              OR (state = 'failed' AND (nextAttemptAt IS NULL OR nextAttemptAt < ?))
            """,
          arguments: [Self.terminalFailureCutoff]
        )
        return rawIds.compactMap(UUID.init(uuidString:))
      }) ?? []

    for accountId in accountIds where !pausedAccounts.contains(accountId) {
      let currentNow = now()
      try? await database.writer.write { db in
        try db.execute(
          sql: """
            UPDATE pending_mutations
            SET nextAttemptAt = NULL, updatedAt = ?
            WHERE accountId = ?
              AND state = 'failed'
              AND (nextAttemptAt IS NULL OR nextAttemptAt < ?)
            """,
          arguments: [
            currentNow.timeIntervalSince1970,
            accountId.uuidString,
            Self.terminalFailureCutoff,
          ]
        )
      }
      backoffSleepTasks[accountId]?.cancel()
      backoffSleepTasks.removeValue(forKey: accountId)
      scheduleProcessing(for: accountId)
    }
  }

  // MARK: - Serial Per-Account Execution

  private func scheduleProcessing(for accountId: UUID) {
    guard !pausedAccounts.contains(accountId) else { return }
    backoffSleepTasks[accountId]?.cancel()
    backoffSleepTasks.removeValue(forKey: accountId)
    if accountTasks[accountId] != nil {
      needsReschedule.insert(accountId)
      return
    }
    let task = Task { [weak self] in
      guard let self else { return }
      await self.runQueueLoop(accountId: accountId)
    }
    accountTasks[accountId] = task
  }

  private func runQueueLoop(accountId: UUID) async {
    defer {
      accountTasks.removeValue(forKey: accountId)
      if !Task.isCancelled && needsReschedule.remove(accountId) != nil {
        scheduleProcessing(for: accountId)
      }
    }

    var processedAny = false

    while !Task.isCancelled {
      needsReschedule.remove(accountId)
      if pausedAccounts.contains(accountId) {
        return
      }

      let account = try? await database.writer.read { db in
        try MailDatabase.fetchAccount(id: accountId, in: db)
      }
      guard let account else { return }
      guard account.authState == .active else {
        pausedAccounts.insert(accountId)
        return
      }
      guard let provider = providers[account.provider] else {
        return
      }

      let currentNow = now()
      _ = try? await database.writer.write { db in
        try OutboxStore.pruneExpiredTombstones(
          olderThan: currentNow.addingTimeInterval(-tombstoneTTL),
          in: db
        )
      }

      let ready =
        (try? await database.writer.read { db in
          try OutboxStore.fetchReadyMutations(
            accountId: accountId,
            now: currentNow,
            in: db
          )
        }) ?? []

      if ready.isEmpty {
        let nextAttempt = try? await database.writer.read { db -> Date? in
          let ts = try Double.fetchOne(
            db,
            sql: """
              SELECT MIN(nextAttemptAt) FROM pending_mutations
              WHERE accountId = ? AND state = 'failed' AND nextAttemptAt IS NOT NULL
              """,
            arguments: [accountId.uuidString]
          )
          return ts.map { Date(timeIntervalSince1970: $0) }
        }

        if let nextAttempt, nextAttempt.timeIntervalSince1970 < Self.terminalFailureCutoff {
          let delaySeconds = max(0.01, nextAttempt.timeIntervalSince(now()))
          let sleepFn = self.sleep
          let sleepTask = Task<Void, Error> {
            try await sleepFn(.milliseconds(Int64(delaySeconds * 1000)))
          }
          backoffSleepTasks[accountId] = sleepTask
          do {
            try await withTaskCancellationHandler {
              try await sleepTask.value
            } onCancel: {
              sleepTask.cancel()
            }
            backoffSleepTasks.removeValue(forKey: accountId)
          } catch {
            backoffSleepTasks.removeValue(forKey: accountId)
            if Task.isCancelled {
              return
            }
            continue
          }
          continue
        } else {
          if processedAny {
            processedAny = false
            await onOutboxDrained?(accountId)
            continue
          }
          if needsReschedule.contains(accountId) {
            continue
          }
          return
        }
      }

      guard await networkMonitor.isConnected else {
        return
      }

      processedAny = true
      let head = ready[0]
      switch head.targetType {
      case .message:
        let batchOp = head.op
        var batch: [PendingMutation] = []
        for item in ready {
          if item.targetType == .message && item.op == batchOp {
            batch.append(item)
          } else {
            break
          }
        }
        await executeMessageBatch(
          account: account,
          provider: provider,
          op: batchOp,
          batch: batch
        )
      case .draft:
        await executeDraftMutation(
          account: account,
          provider: provider,
          mutation: head
        )
      }
    }
  }

  private func executeMessageBatch(
    account: Account,
    provider: any MailProvider,
    op: MutationOp,
    batch: [PendingMutation]
  ) async {
    let ids = batch.map(\.id)
    let startNow = now()
    try? await database.writer.write { db in
      try OutboxStore.markInFlight(ids: ids, now: startNow, in: db)
    }

    let request = BatchMutationRequest(
      accountId: account.id,
      op: op,
      messageIds: batch.map(\.targetId)
    )

    do {
      let result = try await provider.applyBatchMutations(account: account, request: request)
      let doneNow = now()
      let succeededSet = Set(result.succeededIds)
      let succeededMutationIds = batch.filter { succeededSet.contains($0.targetId) }.map(\.id)
      let failuresByMessageId = Dictionary(
        result.failed.map { ($0.messageId, $0.error) },
        uniquingKeysWith: { first, _ in first }
      )

      let hitInvalidGrant = batch.contains { item in
        if !succeededSet.contains(item.targetId),
          case .invalidGrant? = failuresByMessageId[item.targetId]
        {
          return true
        }
        return false
      }

      try await database.writer.write { db in
        if !succeededMutationIds.isEmpty {
          try OutboxStore.markRecentlyConfirmed(
            ids: succeededMutationIds,
            now: doneNow,
            in: db
          )
        }

        if hitInvalidGrant {
          try db.execute(
            sql: "UPDATE accounts SET authState = ? WHERE id = ?",
            arguments: [AuthState.needsReauth.rawValue, account.id.uuidString]
          )
          let remainingIds = batch.filter { !succeededSet.contains($0.targetId) }.map(\.id)
          if !remainingIds.isEmpty {
            let placeholders = Array(repeating: "?", count: remainingIds.count).joined(
              separator: ", "
            )
            var args: [any DatabaseValueConvertible] = [doneNow.timeIntervalSince1970]
            args.append(contentsOf: remainingIds.map(\.uuidString))
            try db.execute(
              sql: """
                UPDATE pending_mutations
                SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
                WHERE id IN (\(placeholders))
                """,
              arguments: StatementArguments(args)
            )
          }
        } else {
          var cancelledMutationIds: [UUID] = []
          for item in batch where !succeededSet.contains(item.targetId) {
            let err = failuresByMessageId[item.targetId] ?? .serverError(500)
            if case .cancelled = err {
              cancelledMutationIds.append(item.id)
              continue
            }
            let nextRetry = item.retryCount + 1
            let delay = Self.retryDelay(for: err, retryCount: nextRetry)
            let nextAttempt = delay.map { doneNow.addingTimeInterval($0) } ?? Date.distantFuture
            try OutboxStore.markFailed(
              id: item.id,
              retryCount: nextRetry,
              nextAttemptAt: nextAttempt,
              now: doneNow,
              in: db
            )
          }
          if !cancelledMutationIds.isEmpty {
            let placeholders = Array(repeating: "?", count: cancelledMutationIds.count).joined(
              separator: ", "
            )
            var args: [any DatabaseValueConvertible] = [doneNow.timeIntervalSince1970]
            args.append(contentsOf: cancelledMutationIds.map(\.uuidString))
            try db.execute(
              sql: """
                UPDATE pending_mutations
                SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
                WHERE id IN (\(placeholders))
                """,
              arguments: StatementArguments(args)
            )
          }
        }
      }

      if hitInvalidGrant {
        pausedAccounts.insert(account.id)
      }
    } catch let error as MailError {
      await handleBatchError(error: error, account: account, batch: batch)
    } catch is CancellationError {
      await handleBatchError(error: .cancelled, account: account, batch: batch)
    } catch {
      await handleBatchError(error: .networkUnavailable, account: account, batch: batch)
    }
  }

  private func handleBatchError(
    error: MailError,
    account: Account,
    batch: [PendingMutation]
  ) async {
    let errNow = now()
    if case .cancelled = error {
      await Task.detached { [database] in
        try? await database.writer.write { db in
          let placeholders = Array(repeating: "?", count: batch.count).joined(separator: ", ")
          var args: [any DatabaseValueConvertible] = [errNow.timeIntervalSince1970]
          args.append(contentsOf: batch.map { $0.id.uuidString })
          try db.execute(
            sql: """
              UPDATE pending_mutations
              SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
              WHERE id IN (\(placeholders))
              """,
            arguments: StatementArguments(args)
          )
        }
      }.value
      return
    }

    if case .invalidGrant = error {
      pausedAccounts.insert(account.id)
      try? await database.writer.write { db in
        try db.execute(
          sql: "UPDATE accounts SET authState = ? WHERE id = ?",
          arguments: [AuthState.needsReauth.rawValue, account.id.uuidString]
        )
        let placeholders = Array(repeating: "?", count: batch.count).joined(separator: ", ")
        var args: [any DatabaseValueConvertible] = [errNow.timeIntervalSince1970]
        args.append(contentsOf: batch.map { $0.id.uuidString })
        try db.execute(
          sql: """
            UPDATE pending_mutations
            SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
            WHERE id IN (\(placeholders))
            """,
          arguments: StatementArguments(args)
        )
      }
      logger.notice("Paused outbox for account \(account.id.uuidString) due to invalidGrant")
      return
    }

    try? await database.writer.write { db in
      for item in batch {
        let nextRetry = item.retryCount + 1
        let delay = Self.retryDelay(for: error, retryCount: nextRetry)
        let nextAttempt = delay.map { errNow.addingTimeInterval($0) } ?? Date.distantFuture
        try OutboxStore.markFailed(
          id: item.id,
          retryCount: nextRetry,
          nextAttemptAt: nextAttempt,
          now: errNow,
          in: db
        )
      }
    }
  }

  nonisolated private func resolveDraftAttachmentPaths(_ draft: Draft) -> Draft {
    var resolved = draft
    resolved.attachmentFilePaths = draft.attachmentFilePaths.map { path in
      if path.hasPrefix("/") {
        return path
      }
      return (try? bodyDiskStore.resolvedURL(forRelativePath: path).path) ?? path
    }
    return resolved
  }

  private func executeDraftMutation(
    account: Account,
    provider: any MailProvider,
    mutation: PendingMutation
  ) async {
    guard let localDraftId = UUID(uuidString: mutation.targetId) else {
      try? await database.writer.write { db in
        try OutboxStore.markRecentlyConfirmed(ids: [mutation.id], now: now(), in: db)
      }
      return
    }

    try? await withDraftLock(localDraftId: localDraftId) {
      let startNow = self.now()
      let claimResult: (claimed: Bool, draft: Draft?) = try await self.database.writer.write {
        db in
        try db.execute(
          sql: """
            UPDATE pending_mutations
            SET state = 'in_flight', updatedAt = ?
            WHERE id = ? AND state IN ('queued', 'failed')
            """,
          arguments: [startNow.timeIntervalSince1970, mutation.id.uuidString]
        )
        guard db.changesCount == 1 else {
          return (false, nil)
        }

        switch mutation.op {
        case .sendDraft:
          guard var draft = try MailDatabase.fetchDraft(localDraftId: localDraftId, in: db),
            draft.sendState == .queuedToSend
          else {
            try OutboxStore.markRecentlyConfirmed(ids: [mutation.id], now: startNow, in: db)
            return (false, nil)
          }
          draft.sendState = .sending
          draft.updatedAt = startNow
          try MailDatabase.upsertDraft(draft, in: db)
          return (true, draft)

        case .deleteDraft:
          return (true, nil)

        default:
          try OutboxStore.markRecentlyConfirmed(ids: [mutation.id], now: startNow, in: db)
          return (false, nil)
        }
      }

      guard claimResult.claimed else { return }

      switch mutation.op {
      case .sendDraft:
        guard var draft = claimResult.draft else { return }

        do {
          // Checkpoint serverDraftId and synced draftVersion to GRDB immediately after
          // server draft creation/update and BEFORE calling sendMessage, preventing
          // duplicate drafts on Graph retry while ensuring unsynced edits are PATCHed.
          let needsGraphSave =
            account.provider == .graph
            && (draft.serverDraftId == nil
              || mutation.payloadJson != "synced_v\(draft.draftVersion)")
          if draft.serverDraftId == nil || needsGraphSave {
            let resolvedForSave = self.resolveDraftAttachmentPaths(draft)
            let saved = try await provider.saveDraft(account: account, draft: resolvedForSave)
            draft.serverDraftId = saved.serverDraftId
            draft.draftVersion = max(draft.draftVersion, saved.draftVersion)
            draft.updatedAt = saved.updatedAt
            let syncedMarker = "synced_v\(draft.draftVersion)"
            let checkpointed = draft
            try await self.database.writer.write { db in
              try MailDatabase.upsertDraft(checkpointed, in: db)
              try db.execute(
                sql: "UPDATE pending_mutations SET payloadJson = ? WHERE id = ?",
                arguments: [syncedMarker, mutation.id.uuidString]
              )
            }
          }

          let resolvedForSend = self.resolveDraftAttachmentPaths(draft)
          _ = try await provider.sendMessage(account: account, draft: resolvedForSend)

          try await self.database.writer.write { db in
            try MailDatabase.deleteDraft(localDraftId: localDraftId, in: db)
            try OutboxStore.markRecentlyConfirmed(ids: [mutation.id], now: self.now(), in: db)
          }
          try? self.bodyDiskStore.deleteDraftAttachments(
            accountId: account.id,
            localDraftId: localDraftId
          )
        } catch let error as MailError {
          await self.handleDraftSendError(
            error: error,
            account: account,
            draft: draft,
            mutation: mutation
          )
        } catch is CancellationError {
          await self.handleDraftSendError(
            error: .cancelled,
            account: account,
            draft: draft,
            mutation: mutation
          )
        } catch {
          await self.handleDraftSendError(
            error: .networkUnavailable,
            account: account,
            draft: draft,
            mutation: mutation
          )
        }

      case .deleteDraft:
        let draft = try await self.database.writer.read { db in
          try MailDatabase.fetchDraft(localDraftId: localDraftId, in: db)
        }
        let serverDraftId = mutation.payloadJson ?? draft?.serverDraftId

        do {
          if let serverDraftId, !serverDraftId.isEmpty {
            try await provider.deleteDraft(account: account, serverDraftId: serverDraftId)
          }
          try await self.database.writer.write { db in
            try MailDatabase.deleteDraft(localDraftId: localDraftId, in: db)
            try OutboxStore.markRecentlyConfirmed(ids: [mutation.id], now: self.now(), in: db)
          }
          try? self.bodyDiskStore.deleteDraftAttachments(
            accountId: account.id,
            localDraftId: localDraftId
          )
        } catch let error as MailError {
          await self.handleDraftDeleteError(
            error: error,
            account: account,
            mutation: mutation
          )
        } catch is CancellationError {
          await self.handleDraftDeleteError(
            error: .cancelled,
            account: account,
            mutation: mutation
          )
        } catch {
          await self.handleDraftDeleteError(
            error: .networkUnavailable,
            account: account,
            mutation: mutation
          )
        }

      default:
        break
      }
    }
  }

  private func handleDraftSendError(
    error: MailError,
    account: Account,
    draft: Draft,
    mutation: PendingMutation
  ) async {
    let errNow = now()
    var updatedDraft = draft
    if case .cancelled = error {
      updatedDraft.sendState = .queuedToSend
      updatedDraft.updatedAt = errNow
      let draftToSave = updatedDraft
      await Task.detached { [database] in
        try? await database.writer.write { db in
          try MailDatabase.upsertDraft(draftToSave, in: db)
          try db.execute(
            sql: """
              UPDATE pending_mutations
              SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
              WHERE id = ?
              """,
            arguments: [errNow.timeIntervalSince1970, mutation.id.uuidString]
          )
        }
      }.value
      return
    }

    if case .invalidGrant = error {
      updatedDraft.sendState = .queuedToSend
      updatedDraft.updatedAt = errNow
      let draftToSave = updatedDraft
      pausedAccounts.insert(account.id)
      try? await database.writer.write { db in
        try MailDatabase.upsertDraft(draftToSave, in: db)
        try db.execute(
          sql: "UPDATE accounts SET authState = ? WHERE id = ?",
          arguments: [AuthState.needsReauth.rawValue, account.id.uuidString]
        )
        try db.execute(
          sql: """
            UPDATE pending_mutations
            SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
            WHERE id = ?
            """,
          arguments: [errNow.timeIntervalSince1970, mutation.id.uuidString]
        )
      }
      return
    }

    let nextRetry = mutation.retryCount + 1
    if let delay = Self.retryDelay(for: error, retryCount: nextRetry) {
      updatedDraft.sendState = .queuedToSend
      updatedDraft.updatedAt = errNow
      let draftToSave = updatedDraft
      try? await database.writer.write { db in
        try MailDatabase.upsertDraft(draftToSave, in: db)
        try OutboxStore.markFailed(
          id: mutation.id,
          retryCount: nextRetry,
          nextAttemptAt: errNow.addingTimeInterval(delay),
          now: errNow,
          in: db
        )
      }
    } else {
      updatedDraft.sendState = .failed
      updatedDraft.updatedAt = errNow
      let draftToSave = updatedDraft
      try? await database.writer.write { db in
        try MailDatabase.upsertDraft(draftToSave, in: db)
        try OutboxStore.markFailed(
          id: mutation.id,
          retryCount: nextRetry,
          nextAttemptAt: Date.distantFuture,
          now: errNow,
          in: db
        )
      }
    }
  }

  private func handleDraftDeleteError(
    error: MailError,
    account: Account,
    mutation: PendingMutation
  ) async {
    let errNow = now()
    if case .cancelled = error {
      await Task.detached { [database] in
        try? await database.writer.write { db in
          try db.execute(
            sql: """
              UPDATE pending_mutations
              SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
              WHERE id = ?
              """,
            arguments: [errNow.timeIntervalSince1970, mutation.id.uuidString]
          )
        }
      }.value
      return
    }

    if case .invalidGrant = error {
      pausedAccounts.insert(account.id)
      try? await database.writer.write { db in
        try db.execute(
          sql: "UPDATE accounts SET authState = ? WHERE id = ?",
          arguments: [AuthState.needsReauth.rawValue, account.id.uuidString]
        )
        try db.execute(
          sql: """
            UPDATE pending_mutations
            SET state = 'queued', nextAttemptAt = NULL, updatedAt = ?
            WHERE id = ?
            """,
          arguments: [errNow.timeIntervalSince1970, mutation.id.uuidString]
        )
      }
      return
    }

    let nextRetry = mutation.retryCount + 1
    let delay = Self.retryDelay(for: error, retryCount: nextRetry)
    let nextAttempt = delay.map { errNow.addingTimeInterval($0) } ?? Date.distantFuture
    try? await database.writer.write { db in
      try OutboxStore.markFailed(
        id: mutation.id,
        retryCount: nextRetry,
        nextAttemptAt: nextAttempt,
        now: errNow,
        in: db
      )
    }
  }

  private static func retryDelay(
    for error: MailError,
    retryCount: Int
  ) -> TimeInterval? {
    guard error.isRetryable else { return nil }
    if case .rateLimited(let retryAfter) = error, let retryAfter, retryAfter > 0 {
      return retryAfter
    }
    let exponent = min(Double(max(0, retryCount - 1)), 8)
    let base = min(300.0, pow(2.0, exponent))
    let jitter = Double.random(in: 0...(max(0.1, base * 0.2)))
    return base + jitter
  }
}
