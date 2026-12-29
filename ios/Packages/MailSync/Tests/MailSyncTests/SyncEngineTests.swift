import Foundation
import GRDB
import MailCore
import MailProviders
import MailStore
import XCTest
import os

@testable import MailSync

final class MockNetworkMonitor: NetworkMonitor, @unchecked Sendable {
  private let lock = NSLock()
  private var _connected: Bool
  let connectivityUpdates: AsyncStream<Bool>
  private let continuation: AsyncStream<Bool>.Continuation

  init(connected: Bool = true) {
    self._connected = connected
    let (stream, continuation) = AsyncStream.makeStream(of: Bool.self)
    self.connectivityUpdates = stream
    self.continuation = continuation
  }

  var isConnected: Bool {
    get async {
      lock.withLock { _connected }
    }
  }

  func setConnected(_ value: Bool) {
    lock.withLock { _connected = value }
    continuation.yield(value)
  }
}

final class MockSyncMailProvider: MailProvider, @unchecked Sendable {
  let kind: MailProviderKind
  private let lock = NSLock()

  var initialSyncHandler: (@Sendable (Account) async throws -> InitialSyncResult)?
  var deltaHandler: (@Sendable (Account, String, String) async throws -> SyncDeltaPage)?
  var backfillHandler:
    (@Sendable (Account, FolderFlags, String?) async throws -> FolderBackfillPage)?
  var threadMessagesHandler:
    (
      @Sendable (Account, String) async throws -> (
        messages: [Message], attachments: [MailCore.Attachment]
      )
    )?
  var batchMutationHandler:
    (@Sendable (Account, BatchMutationRequest) async throws -> BatchMutationResult)?
  var aliasesHandler: (@Sendable (Account) async throws -> [Alias])?
  var draftsHandler: (@Sendable (Account) async throws -> [Draft])?
  var saveDraftHandler: (@Sendable (Account, Draft) async throws -> DraftSaveResult)?
  var deleteDraftHandler: (@Sendable (Account, String) async throws -> Void)?
  var sendMessageHandler: (@Sendable (Account, Draft) async throws -> String)?
  var downloadAttachmentHandler: (@Sendable (Account, String, String) async throws -> Data)?

  var recordedBatchRequests: [BatchMutationRequest] = []
  var recordedSaveDrafts: [Draft] = []
  var recordedSentDrafts: [Draft] = []
  var recordedDeletedDraftIds: [String] = []
  var deltaCallCount = 0
  /// Calls that asked for a single page. They also count in `deltaCallCount`.
  var deltaPageCallCount = 0

  init(kind: MailProviderKind = .gmail) {
    self.kind = kind
  }

  func fetchInitialSync(account: Account) async throws -> InitialSyncResult {
    if let initialSyncHandler {
      return try await initialSyncHandler(account)
    }
    return InitialSyncResult(messages: [], attachments: [], cursors: [], inboxUnreadCount: 0)
  }

  func fetchDelta(
    account: Account,
    scope: String,
    cursor: String
  ) async throws -> SyncDeltaPage {
    lock.withLock { deltaCallCount += 1 }
    if let deltaHandler {
      return try await deltaHandler(account, scope, cursor)
    }
    return SyncDeltaPage(
      upsertedMessages: [],
      upsertedAttachments: [],
      removedMessageIds: [],
      nextCursor: cursor,
      hasMore: false
    )
  }

  func fetchDeltaPage(
    account: Account,
    scope: String,
    cursor: String
  ) async throws -> SyncDeltaPage {
    lock.withLock { deltaPageCallCount += 1 }
    return try await fetchDelta(account: account, scope: scope, cursor: cursor)
  }

  func fetchFolderBackfill(
    account: Account,
    folder: FolderFlags,
    cursor: String?
  ) async throws -> FolderBackfillPage {
    if let backfillHandler {
      return try await backfillHandler(account, folder, cursor)
    }
    return FolderBackfillPage(messages: [], attachments: [], nextCursor: nil, hasMore: false)
  }

  func fetchThreadMessages(
    account: Account,
    threadId: String
  ) async throws -> (messages: [Message], attachments: [MailCore.Attachment]) {
    if let threadMessagesHandler {
      return try await threadMessagesHandler(account, threadId)
    }
    return ([], [])
  }

  func applyBatchMutations(
    account: Account,
    request: BatchMutationRequest
  ) async throws -> BatchMutationResult {
    lock.withLock { recordedBatchRequests.append(request) }
    if let batchMutationHandler {
      return try await batchMutationHandler(account, request)
    }
    return BatchMutationResult(succeededIds: request.messageIds, failed: [])
  }

  func fetchAliases(account: Account) async throws -> [Alias] {
    if let aliasesHandler {
      return try await aliasesHandler(account)
    }
    return []
  }

  func fetchDrafts(account: Account) async throws -> [Draft] {
    if let draftsHandler {
      return try await draftsHandler(account)
    }
    return []
  }

  func saveDraft(account: Account, draft: Draft) async throws -> DraftSaveResult {
    lock.withLock { recordedSaveDrafts.append(draft) }
    if let saveDraftHandler {
      return try await saveDraftHandler(account, draft)
    }
    return DraftSaveResult(
      serverDraftId: draft.serverDraftId ?? "srv-draft-1",
      draftVersion: draft.draftVersion + 1,
      updatedAt: Date()
    )
  }

  func deleteDraft(account: Account, serverDraftId: String) async throws {
    lock.withLock { recordedDeletedDraftIds.append(serverDraftId) }
    if let deleteDraftHandler {
      try await deleteDraftHandler(account, serverDraftId)
    }
  }

  func sendMessage(account: Account, draft: Draft) async throws -> String {
    lock.withLock { recordedSentDrafts.append(draft) }
    if let sendMessageHandler {
      return try await sendMessageHandler(account, draft)
    }
    return draft.serverDraftId ?? "sent-msg-1"
  }

  func searchMessages(
    account: Account,
    query: String,
    includeArchiveAndTrash: Bool
  ) async throws -> SearchResultPage {
    SearchResultPage(threads: [], messages: [], nextPageToken: nil)
  }

  func downloadAttachment(
    account: Account,
    messageId: String,
    attachmentId: String
  ) async throws -> Data {
    if let downloadAttachmentHandler {
      return try await downloadAttachmentHandler(account, messageId, attachmentId)
    }
    return Data()
  }
}

final class MutableTestClock: @unchecked Sendable {
  private let lock = NSLock()
  private var _now: Date

  init(now: Date = Date(timeIntervalSince1970: 1_700_000_000)) {
    self._now = now
  }

  var now: Date {
    lock.withLock { _now }
  }

  func advance(by seconds: TimeInterval) {
    lock.withLock { _now = _now.addingTimeInterval(seconds) }
  }
}

final class SyncEngineTests: XCTestCase {
  private func makeTestEnvironment() throws -> (
    db: MailDatabase,
    bodyStore: BodyDiskStore,
    tempDir: URL
  ) {
    let db = try MailDatabase.openInMemoryQueue()
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("MailSyncTests-\(UUID().uuidString)", isDirectory: true)
    let bodyStore = try BodyDiskStore(rootURL: tempDir)
    return (db, bodyStore, tempDir)
  }

  func testSyncAllAccountsReportsWhetherEveryAccountSynced() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let provider = MockSyncMailProvider(kind: .gmail)
    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )

    let withoutAccounts = await engine.syncAllAccounts()
    XCTAssertTrue(withoutAccounts, "No accounts")

    let healthy = Account(
      provider: .gmail,
      providerSubject: "ok",
      email: "ok@example.com",
      displayName: "OK"
    )
    let failing = Account(
      provider: .gmail,
      providerSubject: "bad",
      email: "bad@example.com",
      displayName: "Bad"
    )
    let paused = Account(
      provider: .gmail,
      providerSubject: "old",
      email: "old@example.com",
      displayName: "Old",
      authState: .needsReauth
    )
    try await env.db.upsertAccount(healthy)
    try await env.db.upsertAccount(paused)

    let failingId = failing.id
    let pausedId = paused.id
    provider.initialSyncHandler = { account in
      if account.id == failingId || account.id == pausedId {
        throw MailError.networkUnavailable
      }
      return InitialSyncResult(messages: [], attachments: [], cursors: [], inboxUnreadCount: 0)
    }

    let allSynced = await engine.syncAllAccounts()
    XCTAssertTrue(allSynced, "Every active account synced; inactive ones do not count")

    try await env.db.upsertAccount(failing)
    let oneFailed = await engine.syncAllAccounts()
    XCTAssertFalse(oneFailed, "One account failed")

    try await env.db.writer.write { db in
      try db.execute(sql: "ALTER TABLE accounts RENAME TO accounts_unreadable")
    }
    let unreadableList = await engine.syncAllAccounts()
    XCTAssertFalse(unreadableList, "The account list could not be read")
  }

  func testOutboxPartialBatchAndReauthPause() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-1",
      email: "user@example.com",
      displayName: "User",
      inboxUnreadCount: 2
    )
    try await env.db.upsertAccount(account)

    let msg1 = Message(
      accountId: account.id,
      messageId: "m1",
      threadId: "t1",
      fromAddress: "a@example.com",
      fromName: "A",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 100),
      isRead: false,
      folderFlags: .inbox,
      isDraft: false,
      subject: "Hello",
      snippet: "Snippet 1"
    )
    let msg2 = Message(
      accountId: account.id,
      messageId: "m2",
      threadId: "t1",
      fromAddress: "b@example.com",
      fromName: "B",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 200),
      isRead: false,
      folderFlags: .inbox,
      isDraft: false,
      subject: "Hello",
      snippet: "Snippet 2"
    )
    let draftMsg = Message(
      accountId: account.id,
      messageId: "m-draft",
      threadId: "t1",
      fromAddress: "user@example.com",
      fromName: "User",
      toAddresses: ["a@example.com"],
      date: Date(timeIntervalSince1970: 300),
      isRead: true,
      folderFlags: .draft,
      isDraft: true,
      subject: "Hello",
      snippet: "Draft"
    )
    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([msg1, msg2, draftMsg], in: db)
    }

    let clock = MutableTestClock()
    let network = MockNetworkMonitor(connected: true)
    let provider = MockSyncMailProvider(kind: .gmail)

    let attemptCount = OSAllocatedUnfairLock<Int>(initialState: 0)
    provider.batchMutationHandler = { _, request in
      let currentAttempt = attemptCount.withLock { state in
        state += 1
        return state
      }
      if currentAttempt == 1 {
        // Partial failure: m1 succeeds, m2 hits 429 rate limit.
        return BatchMutationResult(
          succeededIds: ["m1"],
          failed: [BatchMutationFailure(messageId: "m2", error: .rateLimited(retryAfter: 1))]
        )
      } else if currentAttempt == 2 {
        // Second attempt hits invalidGrant -> pauses account without dropping m2.
        throw MailError.invalidGrant
      } else {
        return BatchMutationResult(succeededIds: request.messageIds, failed: [])
      }
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: network,
      now: { clock.now },
      sleep: { _ in clock.advance(by: 2) }
    )

    try await outbox.enqueueThreadMutation(accountId: account.id, threadIds: ["t1"], op: .archive)
    // Wait deterministically for first and second attempts to settle into .needsReauth pause.
    await outbox.flushAccount(accountId: account.id)

    // Verify isDraft message was NEVER sent to batchModify.
    let allBatchIds = provider.recordedBatchRequests.flatMap(\.messageIds)
    XCTAssertFalse(allBatchIds.contains("m-draft"))
    XCTAssertEqual(provider.recordedBatchRequests.first?.messageIds, ["m1", "m2"])

    // Verify account transitioned to .needsReauth and m1 is recently_confirmed while m2 is preserved as queued.
    let pausedAccount = try await env.db.writer.read { db in
      try MailDatabase.fetchAccount(id: account.id, in: db)
    }
    XCTAssertEqual(pausedAccount?.authState, .needsReauth)

    let m1Pending = try await env.db.writer.read { db in
      try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .message,
        targetId: "m1",
        in: db
      )
    }
    let m2Pending = try await env.db.writer.read { db in
      try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .message,
        targetId: "m2",
        in: db
      )
    }
    XCTAssertEqual(m1Pending.first?.state, .recentlyConfirmed)
    XCTAssertEqual(m2Pending.first?.state, .queued)

    // Re-authenticate and resume.
    try await env.db.updateAuthState(accountId: account.id, authState: .active)
    await outbox.resumeAfterReauth(accountId: account.id)
    await outbox.flushAccount(accountId: account.id)

    let m2After = try await env.db.writer.read { db in
      try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .message,
        targetId: "m2",
        in: db
      )
    }
    XCTAssertEqual(m2After.first?.state, .recentlyConfirmed)
  }

  func testOverlayGuardAndPostDrainConvergence() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-2",
      email: "user@example.com",
      displayName: "User",
      inboxUnreadCount: 1
    )
    try await env.db.upsertAccount(account)

    let msg = Message(
      accountId: account.id,
      messageId: "m1",
      threadId: "t1",
      fromAddress: "a@example.com",
      fromName: "A",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 100),
      isRead: false,
      folderFlags: .inbox,
      subject: "Subject",
      snippet: "Snippet"
    )
    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([msg], in: db)
      try MailDatabase.upsertCursor(
        SyncCursor(accountId: account.id, scope: "gmail_history", cursor: "h1"),
        in: db
      )
      _ = try ThreadMaterializer.applyOptimisticMutation(
        accountId: account.id,
        messageIds: ["m1"],
        op: .archive,
        in: db
      )
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .message,
          targetId: "m1",
          op: .archive,
          state: .recentlyConfirmed,
          createdAt: Date(timeIntervalSince1970: 1000),
          updatedAt: Date(timeIntervalSince1970: 1000)
        ),
        in: db
      )
    }

    let clock = MutableTestClock(now: Date(timeIntervalSince1970: 1005))
    let provider = MockSyncMailProvider(kind: .gmail)
    // Stale server delta still reports m1 in .inbox and unread.
    provider.deltaHandler = { _, _, _ in
      SyncDeltaPage(
        upsertedMessages: [msg],
        upsertedAttachments: [],
        removedMessageIds: [],
        nextCursor: "h2",
        hasMore: false,
        authoritativeInboxUnreadCount: 1
      )
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true),
      now: { clock.now },
      sleep: { _ in }
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox,
      now: { clock.now },
      sleep: { _ in }
    )

    try await engine.syncAccount(accountId: account.id)

    // Overlay guard must preserve .archive (not .inbox) while within 10s tombstone window.
    let protectedMsg = try await env.db.writer.read { db in
      try MailDatabase.fetchThreadMessages(accountId: account.id, threadId: "t1", in: db).first
    }
    XCTAssertEqual(protectedMsg?.folderFlags, .archive)
  }

  func testGraphPermanentDeleteCleanup() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .graph,
      providerSubject: "oid-1",
      email: "user@outlook.com",
      displayName: "Outlook User"
    )
    try await env.db.upsertAccount(account)

    let msg = Message(
      accountId: account.id,
      messageId: "g1",
      threadId: "conv1",
      fromAddress: "sender@example.com",
      fromName: "Sender",
      toAddresses: ["user@outlook.com"],
      date: Date(timeIntervalSince1970: 100),
      isRead: true,
      folderFlags: .inbox,
      subject: "UniqueDeleteToken",
      snippet: "Body",
      bodyText: "UniqueDeleteToken body"
    )
    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([msg], in: db)
      try MailDatabase.upsertCursor(
        SyncCursor(
          accountId: account.id,
          scope: "graph_delta_inbox",
          cursor: "https://graph.microsoft.com/delta1"
        ),
        in: db
      )
    }

    let provider = MockSyncMailProvider(kind: .graph)
    provider.deltaHandler = { _, scope, _ in
      SyncDeltaPage(
        upsertedMessages: [],
        upsertedAttachments: [],
        removedMessageIds: [],
        removedFromFolder: [FolderRemoval(messageId: "g1", folder: .inbox)],
        nextCursor: "https://graph.microsoft.com/delta2",
        hasMore: false
      )
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      outboxProcessor: outbox
    )

    try await engine.syncAccount(accountId: account.id)

    let remaining = try await env.db.writer.read { db in
      try MailDatabase.fetchThreadMessages(accountId: account.id, threadId: "conv1", in: db)
    }
    let ftsHits = try await env.db.writer.read { db in
      try SearchStore.searchThreads(accountId: account.id, query: "UniqueDeleteToken", in: db)
    }
    XCTAssertTrue(remaining.isEmpty)
    XCTAssertTrue(ftsHits.isEmpty)
  }

  func testExpiredCursorRecovery() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-3",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let archiveMsg = Message(
      accountId: account.id,
      messageId: "arch-1",
      threadId: "t-arch",
      fromAddress: "a@example.com",
      fromName: "A",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 50),
      isRead: true,
      folderFlags: .archive,
      subject: "Archived",
      snippet: "Keep me"
    )
    let freshInboxMsg = Message(
      accountId: account.id,
      messageId: "inb-new",
      threadId: "t-new",
      fromAddress: "b@example.com",
      fromName: "B",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 200),
      isRead: false,
      folderFlags: .inbox,
      subject: "Fresh",
      snippet: "New"
    )
    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([archiveMsg], in: db)
      try MailDatabase.upsertCursor(
        SyncCursor(accountId: account.id, scope: "gmail_history", cursor: "expired-h"),
        in: db
      )
    }

    let provider = MockSyncMailProvider(kind: .gmail)
    provider.deltaHandler = { _, scope, _ in
      throw MailError.cursorExpired(scope: scope)
    }
    provider.initialSyncHandler = { _ in
      InitialSyncResult(
        messages: [freshInboxMsg],
        attachments: [],
        cursors: [SyncCursor(accountId: account.id, scope: "gmail_history", cursor: "fresh-h")],
        inboxUnreadCount: 1
      )
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )

    try await engine.syncAccount(accountId: account.id)

    let archiveThreads = try await env.db.writer.read { db in
      try MailDatabase.fetchThreads(
        accountId: account.id,
        folder: .archive,
        sortOrder: .newest,
        in: db
      )
    }
    let inboxThreads = try await env.db.writer.read { db in
      try MailDatabase.fetchThreads(
        accountId: account.id,
        folder: .inbox,
        sortOrder: .newest,
        in: db
      )
    }
    let cursor = try await env.db.writer.read { db in
      try MailDatabase.fetchCursor(accountId: account.id, scope: "gmail_history", in: db)
    }
    XCTAssertEqual(archiveThreads.count, 1)
    XCTAssertEqual(inboxThreads.count, 1)
    XCTAssertEqual(cursor?.cursor, "fresh-h")
  }

  func testAliasAndThreadHydration() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-4",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let provider = MockSyncMailProvider(kind: .gmail)
    provider.initialSyncHandler = { _ in
      InitialSyncResult(
        messages: [],
        attachments: [],
        cursors: [SyncCursor(accountId: account.id, scope: "gmail_history", cursor: "h1")],
        inboxUnreadCount: 0
      )
    }
    provider.aliasesHandler = { _ in
      [
        Alias(
          id: "user@example.com",
          accountId: account.id,
          address: "user@example.com",
          displayName: "User",
          isDefault: true,
          sendSupported: true
        ),
        Alias(
          id: "alias@example.com",
          accountId: account.id,
          address: "alias@example.com",
          displayName: "Alias",
          isDefault: false,
          sendSupported: true
        ),
      ]
    }
    let inlineData = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
    provider.threadMessagesHandler = { _, _ in
      let msg = Message(
        accountId: account.id,
        messageId: "m-hyd",
        threadId: "t-hyd",
        fromAddress: "sender@example.com",
        fromName: "Sender",
        toAddresses: ["user@example.com"],
        date: Date(timeIntervalSince1970: 500),
        isRead: false,
        folderFlags: .inbox,
        subject: "Hydrated",
        snippet: "Hi",
        bodyText: "<p>HydratedBodyToken</p><img src=\"cid:logo1\">",
        hasAttachments: true
      )
      let att = MailCore.Attachment(
        id: "att-1",
        accountId: account.id,
        messageId: "m-hyd",
        contentId: "<logo1>",
        filename: "logo.png",
        mimeType: "image/png",
        sizeBytes: inlineData.count,
        isInline: true
      )
      return ([msg], [att])
    }
    provider.downloadAttachmentHandler = { _, _, _ in inlineData }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )

    try await engine.syncAccount(accountId: account.id)
    let aliases = try await env.db.writer.read { db in
      try MailDatabase.fetchAliases(accountId: account.id, in: db)
    }
    XCTAssertEqual(aliases.count, 2)

    let loaded = try await engine.loadThreadContent(accountId: account.id, threadId: "t-hyd")
    XCTAssertNotNil(loaded.messages.first?.bodyFilePath)
    XCTAssertEqual(loaded.inlineCIDDataByMessageId["m-hyd"]?["logo1"], inlineData)
  }

  func testDraftLifecycleAndCheckpointing() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .graph,
      providerSubject: "oid-draft",
      email: "user@outlook.com",
      displayName: "Outlook"
    )
    try await env.db.upsertAccount(account)

    let provider = MockSyncMailProvider(kind: .graph)
    let sendAttempts = OSAllocatedUnfairLock<Int>(initialState: 0)
    provider.sendMessageHandler = { _, draft in
      let attempt = sendAttempts.withLock { state in
        state += 1
        return state
      }
      if attempt == 1 {
        throw MailError.networkUnavailable
      }
      return draft.serverDraftId ?? "unexpected"
    }

    let (saveStream, saveContinuation) = AsyncStream.makeStream(of: Void.self)
    provider.saveDraftHandler = { _, draft in
      saveContinuation.yield()
      return DraftSaveResult(
        serverDraftId: draft.serverDraftId ?? "srv-draft-1",
        draftVersion: draft.draftVersion + 1,
        updatedAt: Date()
      )
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      networkMonitor: MockNetworkMonitor(connected: true),
      sleep: { _ in }
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      outboxProcessor: outbox,
      sleep: { _ in await Task.yield() }
    )

    let localDraftId = UUID()
    let attachPath = try env.bodyStore.writeDraftAttachment(
      accountId: account.id,
      localDraftId: localDraftId,
      data: Data("attachment".utf8)
    )
    var draft = Draft(
      localDraftId: localDraftId,
      accountId: account.id,
      fromAddress: "user@outlook.com",
      to: ["friend@example.com"],
      subject: "V1",
      htmlBody: "Body 1",
      attachmentFilePaths: [attachPath]
    )

    // Coalesce rapid debounced saves: only final version hits server.
    try await engine.saveDraftDebounced(draft, delay: .milliseconds(20))
    draft.subject = "V2"
    try await engine.saveDraftDebounced(draft, delay: .milliseconds(20))
    var saveIter = saveStream.makeAsyncIterator()
    _ = await saveIter.next()
    // Reset saveDraftHandler so subsequent sendDraft doesn't block or alter recordedSaveDrafts unexpectedly
    provider.saveDraftHandler = nil

    XCTAssertEqual(provider.recordedSaveDrafts.count, 1)
    XCTAssertEqual(provider.recordedSaveDrafts.first?.subject, "V2")

    // Now test checkpointing serverDraftId before sendMessage on a fresh draft without serverDraftId.
    let offlineDraftId = UUID()
    var offlineDraft = Draft(
      localDraftId: offlineDraftId,
      serverDraftId: nil,
      accountId: account.id,
      fromAddress: "user@outlook.com",
      to: ["friend@example.com"],
      subject: "Offline Send",
      htmlBody: "Hello"
    )
    try await engine.sendDraft(offlineDraft)
    await outbox.flushAccount(accountId: account.id)

    // saveDraft should have been called ONLY ONCE because serverDraftId was checkpointed before retry!
    let offlineSaves = provider.recordedSaveDrafts.filter { $0.localDraftId == offlineDraftId }
    XCTAssertEqual(offlineSaves.count, 1)
    XCTAssertNotNil(provider.recordedSentDrafts.last?.serverDraftId)

    // Verify cancelQueuedSend transitions .queuedToSend back to .editing.
    offlineDraft.sendState = .editing
    let cancelableId = UUID()
    let cancelable = Draft(
      localDraftId: cancelableId,
      accountId: account.id,
      fromAddress: "user@outlook.com",
      to: ["x@example.com"],
      subject: "Cancel Me"
    )
    try await env.db.writer.write { db in
      try MailDatabase.upsertDraft(cancelable, in: db)
    }
    // Pause network so it stays queued.
    let offlineNetwork = MockNetworkMonitor(connected: false)
    let pausedOutbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      networkMonitor: offlineNetwork
    )
    try await pausedOutbox.enqueueDraftSend(accountId: account.id, localDraftId: cancelableId)
    let cancelled = try await pausedOutbox.cancelQueuedDraftSend(
      accountId: account.id,
      localDraftId: cancelableId
    )
    let restored = try await env.db.writer.read { db in
      try MailDatabase.fetchDraft(localDraftId: cancelableId, in: db)
    }
    XCTAssertTrue(cancelled)
    XCTAssertEqual(restored?.sendState, .editing)
  }

  func testPushAuthStateIsolation() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-iso",
      email: "user@example.com",
      displayName: "User",
      authState: .active,
      pushAuthState: .needsReauth
    )
    try await env.db.upsertAccount(account)

    let provider = MockSyncMailProvider(kind: .gmail)
    provider.initialSyncHandler = { _ in
      InitialSyncResult(
        messages: [],
        attachments: [],
        cursors: [SyncCursor(accountId: account.id, scope: "gmail_history", cursor: "h-iso")],
        inboxUnreadCount: 0
      )
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )

    try await engine.syncAccount(accountId: account.id)
    let cursor = try await env.db.writer.read { db in
      try MailDatabase.fetchCursor(accountId: account.id, scope: "gmail_history", in: db)
    }
    XCTAssertEqual(cursor?.cursor, "h-iso")
  }

  func testGraphSendDraftWithExistingServerDraftIdPatchesFirst() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .graph,
      providerSubject: "oid-patch",
      email: "user@outlook.com",
      displayName: "Outlook"
    )
    try await env.db.upsertAccount(account)

    let provider = MockSyncMailProvider(kind: .graph)
    let sendAttempts = OSAllocatedUnfairLock<Int>(initialState: 0)
    provider.sendMessageHandler = { _, draft in
      let attempt = sendAttempts.withLock { state in
        state += 1
        return state
      }
      if attempt == 1 {
        throw MailError.networkUnavailable
      }
      return draft.serverDraftId ?? "unexpected"
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      networkMonitor: MockNetworkMonitor(connected: true),
      sleep: { _ in }
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      outboxProcessor: outbox
    )

    let editedDraft = Draft(
      localDraftId: UUID(),
      serverDraftId: "existing-srv-draft-1",
      draftVersion: 3,
      accountId: account.id,
      fromAddress: "user@outlook.com",
      to: ["friend@example.com"],
      subject: "Edited Subject",
      htmlBody: "Edited Body"
    )
    try await engine.sendDraft(editedDraft)
    await outbox.flushAccount(accountId: account.id)

    XCTAssertEqual(provider.recordedSaveDrafts.count, 1)
    XCTAssertEqual(provider.recordedSaveDrafts.first?.serverDraftId, "existing-srv-draft-1")
    XCTAssertEqual(provider.recordedSaveDrafts.first?.htmlBody, "Edited Body")
    XCTAssertEqual(provider.recordedSentDrafts.count, 2)
    XCTAssertEqual(provider.recordedSentDrafts.last?.serverDraftId, "existing-srv-draft-1")
  }

  func testRoutineActiveAuthEventDoesNotDisturbInFlightOrTerminalFailures() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-auth-routine",
      email: "user@example.com",
      displayName: "User",
      authState: .active
    )
    try await env.db.upsertAccount(account)

    let inFlightId = UUID()
    let terminalFailedId = UUID()
    let fixedNow = Date(timeIntervalSince1970: 1_700_000_000)
    try await env.db.writer.write { db in
      try OutboxStore.enqueue(
        PendingMutation(
          id: inFlightId,
          accountId: account.id,
          targetType: .message,
          targetId: "m-inflight",
          op: .archive,
          state: .inFlight,
          createdAt: fixedNow,
          updatedAt: fixedNow
        ),
        in: db
      )
      try db.execute(
        sql: "UPDATE pending_mutations SET state = 'in_flight' WHERE id = ?",
        arguments: [inFlightId.uuidString]
      )
      try OutboxStore.enqueue(
        PendingMutation(
          id: terminalFailedId,
          accountId: account.id,
          targetType: .draft,
          targetId: UUID().uuidString,
          op: .sendDraft,
          state: .failed,
          retryCount: 1,
          nextAttemptAt: Date.distantFuture,
          createdAt: fixedNow,
          updatedAt: fixedNow
        ),
        in: db
      )
      try db.execute(
        sql: "UPDATE pending_mutations SET state = 'failed', nextAttemptAt = ? WHERE id = ?",
        arguments: [Date.distantFuture.timeIntervalSince1970, terminalFailedId.uuidString]
      )
    }

    let keychainStore = KeychainStore(backing: InMemoryKeychainBacking())
    let tokenManager = TokenManager(
      keychainStore: keychainStore
    )

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: MockSyncMailProvider(kind: .gmail)],
      networkMonitor: MockNetworkMonitor(connected: false)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: MockSyncMailProvider(kind: .gmail)],
      outboxProcessor: outbox,
      tokenManager: tokenManager
    )
    // Note: start() recovers orphaned in_flight rows at cold start, so insert in_flight after start()
    // or verify routine .active after setting in_flight.
    await engine.start()
    try await env.db.writer.write { db in
      try db.execute(
        sql: "UPDATE pending_mutations SET state = 'in_flight' WHERE id = ?",
        arguments: [inFlightId.uuidString]
      )
    }

    let bundle = OAuthTokenBundle(
      accessToken: "tok",
      refreshToken: "ref",
      expiresAt: Date().addingTimeInterval(3600),
      providerSubject: account.providerSubject,
      scope: "https://mail.google.com/",
      clientID: "made-up-id"
    )
    let beforeCount = await engine.authStateProcessedCount
    try await tokenManager.storeTokens(bundle, for: account)
    let deadline = Date().addingTimeInterval(2.0)
    while await engine.authStateProcessedCount <= beforeCount && Date() < deadline {
      try await Task.sleep(for: .milliseconds(5))
    }
    let afterCount = await engine.authStateProcessedCount
    XCTAssertGreaterThan(
      afterCount,
      beforeCount,
      "Expected authUpdatesTask to process .active event"
    )

    let inFlightAfter = try await env.db.writer.read { db in
      try String.fetchOne(
        db,
        sql: "SELECT state FROM pending_mutations WHERE id = ?",
        arguments: [inFlightId.uuidString]
      )
    }
    let terminalAfter = try await env.db.writer.read { db -> (String?, Double?) in
      let row = try Row.fetchOne(
        db,
        sql: "SELECT state, nextAttemptAt FROM pending_mutations WHERE id = ?",
        arguments: [terminalFailedId.uuidString]
      )
      return (row?["state"], row?["nextAttemptAt"])
    }
    XCTAssertEqual(inFlightAfter, "in_flight")
    XCTAssertEqual(terminalAfter.0, "failed")
    XCTAssertTrue(
      terminalAfter.1 != nil
        && terminalAfter.1! >= Date.distantFuture.addingTimeInterval(-86_400).timeIntervalSince1970
    )
  }

  func testColdStartSendsADraftThatWasInterrupted() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-interrupted",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)
    let draft = Draft(
      sendState: .sending,
      accountId: account.id,
      composeAction: .new,
      fromAddress: "user@example.com",
      to: ["b@example.com"],
      subject: "Interrupted",
      htmlBody: "<p>Hi</p>"
    )
    try await env.db.writer.write { db in
      try MailDatabase.upsertDraft(draft, in: db)
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .draft,
          targetId: draft.localDraftId.uuidString,
          op: .sendDraft
        ),
        in: db
      )
      try db.execute(sql: "UPDATE pending_mutations SET state = 'in_flight'")
    }

    let provider = MockSyncMailProvider(kind: .gmail)
    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    await outbox.start()
    await outbox.flushAccount(accountId: account.id)

    XCTAssertEqual(provider.recordedSentDrafts.map(\.localDraftId), [draft.localDraftId])
  }

  func testColdStartRecoversOrphanedInFlightRows() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-orphan",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let msg = Message(
      accountId: account.id,
      messageId: "m-orphan",
      threadId: "t-orphan",
      fromAddress: "a@example.com",
      fromName: "A",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 100),
      isRead: false,
      folderFlags: .inbox,
      subject: "Orphan",
      snippet: "Orphan"
    )
    let orphanId = UUID()
    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([msg], in: db)
      try OutboxStore.enqueue(
        PendingMutation(
          id: orphanId,
          accountId: account.id,
          targetType: .message,
          targetId: "m-orphan",
          op: .archive
        ),
        in: db
      )
      try db.execute(
        sql: "UPDATE pending_mutations SET state = 'in_flight' WHERE id = ?",
        arguments: [orphanId.uuidString]
      )
    }

    let provider = MockSyncMailProvider(kind: .gmail)
    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    await outbox.start()
    await outbox.flushAccount(accountId: account.id)

    XCTAssertEqual(provider.recordedBatchRequests.count, 1)
    XCTAssertEqual(provider.recordedBatchRequests.first?.messageIds, ["m-orphan"])
    let pending = try await env.db.writer.read { db in
      try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .message,
        targetId: "m-orphan",
        in: db
      )
    }
    XCTAssertEqual(pending.first?.state, .recentlyConfirmed)
  }

  func testLoadThreadContentReturnsOverlayGuardedMessages() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-thread-overlay",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let localMsg = Message(
      accountId: account.id,
      messageId: "m-ov",
      threadId: "t-ov",
      fromAddress: "a@example.com",
      fromName: "A",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 100),
      isRead: true,
      folderFlags: .archive,
      subject: "Overlay",
      snippet: "Hi"
    )
    let clock = MutableTestClock(now: Date(timeIntervalSince1970: 1000))
    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([localMsg], in: db)
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .message,
          targetId: "m-ov",
          op: .archive,
          state: .queued,
          createdAt: clock.now,
          updatedAt: clock.now
        ),
        in: db
      )
    }

    let provider = MockSyncMailProvider(kind: .gmail)
    // Stale server response still reports unread + .inbox.
    provider.threadMessagesHandler = { _, _ in
      var stale = localMsg
      stale.isRead = false
      stale.folderFlags = .inbox
      stale.bodyText = "<p>Body</p>"
      return ([stale], [])
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true),
      now: { clock.now }
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox,
      now: { clock.now }
    )

    let loaded = try await engine.loadThreadContent(accountId: account.id, threadId: "t-ov")
    XCTAssertEqual(loaded.messages.count, 1)
    XCTAssertEqual(loaded.messages.first?.isRead, true)
    XCTAssertEqual(loaded.messages.first?.folderFlags, .archive)
  }

  func testMergeRemoteDraftsSkipsDeletedDrafts() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-del-draft",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let queuedLocalId = UUID()
    let confirmedLocalId = UUID()
    let clock = MutableTestClock(now: Date(timeIntervalSince1970: 2000))

    try await env.db.writer.write { db in
      try MailDatabase.upsertCursor(
        SyncCursor(accountId: account.id, scope: "gmail_history", cursor: "h1"),
        in: db
      )
      try MailDatabase.upsertDraft(
        Draft(
          localDraftId: queuedLocalId,
          serverDraftId: "srv-del-queued",
          accountId: account.id,
          fromAddress: "user@example.com",
          subject: "Queued Delete"
        ),
        in: db
      )
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .draft,
          targetId: queuedLocalId.uuidString,
          op: .deleteDraft,
          payloadJson: "srv-del-queued",
          state: .queued,
          createdAt: clock.now,
          updatedAt: clock.now
        ),
        in: db
      )
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .draft,
          targetId: confirmedLocalId.uuidString,
          op: .deleteDraft,
          payloadJson: "srv-del-confirmed",
          state: .recentlyConfirmed,
          createdAt: clock.now,
          updatedAt: clock.now
        ),
        in: db
      )
    }

    let provider = MockSyncMailProvider(kind: .gmail)
    provider.draftsHandler = { _ in
      [
        Draft(
          localDraftId: UUID(),
          serverDraftId: "srv-del-queued",
          accountId: account.id,
          fromAddress: "user@example.com",
          subject: "Queued Delete"
        ),
        Draft(
          localDraftId: UUID(),
          serverDraftId: "srv-del-confirmed",
          accountId: account.id,
          fromAddress: "user@example.com",
          subject: "Confirmed Delete"
        ),
      ]
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: false),
      now: { clock.now }
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox,
      now: { clock.now }
    )

    try await engine.syncAccount(accountId: account.id)

    let drafts = try await env.db.writer.read { db in
      try MailDatabase.fetchDrafts(accountId: account.id, in: db)
    }
    XCTAssertFalse(drafts.contains { $0.serverDraftId == "srv-del-confirmed" })
    XCTAssertEqual(drafts.filter { $0.serverDraftId == "srv-del-queued" }.count, 1)
  }

  func testDeleteDraftEndToEnd() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-del-e2e",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let localDraftId = UUID()
    let attachPath = try env.bodyStore.writeDraftAttachment(
      accountId: account.id,
      localDraftId: localDraftId,
      data: Data("attachment".utf8),
      originalFilename: "notes.txt"
    )
    let draft = Draft(
      localDraftId: localDraftId,
      serverDraftId: "srv-draft-del-1",
      accountId: account.id,
      fromAddress: "user@example.com",
      to: ["to@example.com"],
      subject: "Discard Me",
      attachmentFilePaths: [attachPath]
    )
    try await env.db.writer.write { db in
      try MailDatabase.upsertDraft(draft, in: db)
    }

    let provider = MockSyncMailProvider(kind: .gmail)
    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: false)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )

    try await engine.deleteDraft(draft)

    // Local draft row and attachments are removed immediately even while offline.
    let localAfterDelete = try await env.db.writer.read { db in
      try MailDatabase.fetchDraft(localDraftId: localDraftId, in: db)
    }
    XCTAssertNil(localAfterDelete)
    XCTAssertThrowsError(try env.bodyStore.readFile(atRelativePath: attachPath))

    // Once flushed, provider.deleteDraft receives the serverDraftId from payloadJson.
    let onlineOutbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    await onlineOutbox.flushAccount(accountId: account.id)
    XCTAssertEqual(provider.recordedDeletedDraftIds, ["srv-draft-del-1"])
  }

  func testOfflineToOnlineWake() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-wake",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)
    let msg = Message(
      accountId: account.id,
      messageId: "m-wake",
      threadId: "t-wake",
      fromAddress: "a@example.com",
      fromName: "A",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 100),
      isRead: false,
      folderFlags: .inbox,
      subject: "Wake",
      snippet: "Wake"
    )
    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([msg], in: db)
    }

    let network = MockNetworkMonitor(connected: false)
    let provider = MockSyncMailProvider(kind: .gmail)
    let (batchStream, batchContinuation) = AsyncStream.makeStream(of: Void.self)
    provider.batchMutationHandler = { _, req in
      batchContinuation.yield()
      return BatchMutationResult(succeededIds: req.messageIds, failed: [])
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: network
    )
    await outbox.start()
    try await outbox.enqueueThreadMutation(
      accountId: account.id,
      threadIds: ["t-wake"],
      op: .archive
    )
    XCTAssertTrue(provider.recordedBatchRequests.isEmpty)

    network.setConnected(true)
    var iter = batchStream.makeAsyncIterator()
    _ = await iter.next()
    XCTAssertEqual(provider.recordedBatchRequests.count, 1)
    XCTAssertEqual(provider.recordedBatchRequests.first?.messageIds, ["m-wake"])
  }

  func testCancelQueuedDraftSendLockSafety() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-cancel-lock",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let draftId = UUID()
    let draft = Draft(
      localDraftId: draftId,
      serverDraftId: "srv-lock-1",
      sendState: .editing,
      accountId: account.id,
      fromAddress: "user@example.com",
      to: ["to@example.com"],
      subject: "Lock Test"
    )
    try await env.db.writer.write { db in
      try MailDatabase.upsertDraft(draft, in: db)
    }

    let (sendStartedStream, sendStartedCont) = AsyncStream.makeStream(of: Void.self)
    let (releaseSendStream, releaseSendCont) = AsyncStream.makeStream(of: Void.self)

    let provider = MockSyncMailProvider(kind: .gmail)
    provider.sendMessageHandler = { _, _ in
      sendStartedCont.yield()
      var iter = releaseSendStream.makeAsyncIterator()
      _ = await iter.next()
      return "sent-1"
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    try await outbox.enqueueDraftSend(accountId: account.id, localDraftId: draftId)

    var startedIter = sendStartedStream.makeAsyncIterator()
    _ = await startedIter.next()

    // While sendMessage is in-flight holding the draft lock, cancelQueuedDraftSend must wait
    // and then return false (or not revert a sent/sending draft).
    let cancelTask = Task {
      try await outbox.cancelQueuedDraftSend(accountId: account.id, localDraftId: draftId)
    }
    releaseSendCont.yield()
    _ = try await cancelTask.value
    await outbox.flushAccount(accountId: account.id)

    let finalDraft = try await env.db.writer.read { db in
      try MailDatabase.fetchDraft(localDraftId: draftId, in: db)
    }
    XCTAssertNil(finalDraft)
    XCTAssertEqual(provider.recordedSentDrafts.count, 1)
  }

  func testInlineCIDIsolationCacheReuseAnd404Tolerance() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-cid-iso",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let imgA = Data([0x89, 0x50, 0x4E, 0x47, 0x01])
    let imgB = Data([0x89, 0x50, 0x4E, 0x47, 0x02])
    let embeddedData = Data([0x89, 0x50, 0x4E, 0x47, 0x03])
    let downloadCalls = OSAllocatedUnfairLock<[String]>(initialState: [])

    let provider = MockSyncMailProvider(kind: .gmail)
    provider.threadMessagesHandler = { _, _ in
      let m1 = Message(
        accountId: account.id,
        messageId: "m1",
        threadId: "t-cid",
        fromAddress: "a@example.com",
        fromName: "A",
        toAddresses: ["user@example.com"],
        date: Date(timeIntervalSince1970: 100),
        isRead: false,
        folderFlags: .inbox,
        subject: "CID Isolation",
        snippet: "Hi",
        bodyText: "<img src=\"cid:shared\">",
        hasAttachments: true
      )
      let m2 = Message(
        accountId: account.id,
        messageId: "m2",
        threadId: "t-cid",
        fromAddress: "b@example.com",
        fromName: "B",
        toAddresses: ["user@example.com"],
        date: Date(timeIntervalSince1970: 200),
        isRead: false,
        folderFlags: .inbox,
        subject: "CID Isolation",
        snippet: "Re",
        bodyText: "<img src=\"cid:shared\"><img src=\"cid:embedded\"><img src=\"cid:missing\">",
        hasAttachments: true
      )
      let att1 = MailCore.Attachment(
        id: "att-1",
        accountId: account.id,
        messageId: "m1",
        contentId: "shared",
        filename: "a.png",
        mimeType: "image/png",
        sizeBytes: imgA.count,
        isInline: true
      )
      let att2 = MailCore.Attachment(
        id: "att-2",
        accountId: account.id,
        messageId: "m2",
        contentId: "shared",
        filename: "b.png",
        mimeType: "image/png",
        sizeBytes: imgB.count,
        isInline: true
      )
      let attEmbedded = MailCore.Attachment(
        id: "att-emb",
        accountId: account.id,
        messageId: "m2",
        contentId: "embedded",
        filename: "emb.png",
        mimeType: "image/png",
        sizeBytes: embeddedData.count,
        isInline: true,
        inlineData: embeddedData
      )
      let att404 = MailCore.Attachment(
        id: "att-404",
        accountId: account.id,
        messageId: "m2",
        contentId: "missing",
        filename: "missing.png",
        mimeType: "image/png",
        sizeBytes: 100,
        isInline: true
      )
      return ([m1, m2], [att1, att2, attEmbedded, att404])
    }
    provider.downloadAttachmentHandler = { _, msgId, attId in
      downloadCalls.withLock { $0.append("\(msgId)|\(attId)") }
      if attId == "att-1" { return imgA }
      if attId == "att-2" { return imgB }
      throw MailError.serverError(404)
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )

    let first = try await engine.loadThreadContent(accountId: account.id, threadId: "t-cid")
    XCTAssertEqual(first.messages.count, 2)
    XCTAssertEqual(first.inlineCIDDataByMessageId["m1"]?["shared"], imgA)
    XCTAssertEqual(first.inlineCIDDataByMessageId["m2"]?["shared"], imgB)
    XCTAssertEqual(first.inlineCIDDataByMessageId["m2"]?["embedded"], embeddedData)
    XCTAssertNil(first.inlineCIDDataByMessageId["m2"]?["missing"])
    // Embedded attachment must not trigger downloadAttachment.
    XCTAssertFalse(downloadCalls.withLock { $0.contains("m2|att-emb") })

    // Second open: att-1 and att-2 are cached on disk and reused without re-downloading.
    downloadCalls.withLock { $0.removeAll() }
    let second = try await engine.loadThreadContent(accountId: account.id, threadId: "t-cid")
    XCTAssertEqual(second.inlineCIDDataByMessageId["m1"]?["shared"], imgA)
    XCTAssertEqual(second.inlineCIDDataByMessageId["m2"]?["shared"], imgB)
    XCTAssertFalse(downloadCalls.withLock { $0.contains("m1|att-1") })
    XCTAssertFalse(downloadCalls.withLock { $0.contains("m2|att-2") })
  }

  func testPerformSyncInvalidGrantSetsNeedsReauth() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-ig",
      email: "user@example.com",
      displayName: "User",
      authState: .active
    )
    try await env.db.upsertAccount(account)

    let provider = MockSyncMailProvider(kind: .gmail)
    provider.initialSyncHandler = { _ in throw MailError.invalidGrant }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )

    do {
      try await engine.syncAccount(accountId: account.id)
      XCTFail("Expected MailError.invalidGrant to be thrown")
    } catch {
      XCTAssertEqual(error as? MailError, .invalidGrant)
    }
    let updatedAccount = try await env.db.writer.read { db in
      try MailDatabase.fetchAccount(id: account.id, in: db)
    }
    XCTAssertEqual(updatedAccount?.authState, .needsReauth)
    let isPaused = await outbox.isPaused(accountId: account.id)
    XCTAssertTrue(isPaused)
  }

  /// Runs the real token manager and provider against a fake server, because the queue only survives
  /// if the error they pass on is the right one.
  func testQueuedMailAndArchiveSurviveALoginWithoutAUsableIDAndGoOutAfterSignIn() async throws {
    defer { RelayMockURLProtocol.requestHandler = nil }
    for provider in MailProviderKind.allCases {
      for refusal in [nil, "invalid_client", "unauthorized_client"] {
        for isMailFirst in [true, false] {
          try await assertQueueSurvives(
            provider: provider,
            refusal: refusal,
            isMailFirst: isMailFirst
          )
        }
      }
    }
  }

  /// `refusal` is the provider's answer to a refresh, or `nil` for a login without a stored ID.
  private func assertQueueSurvives(
    provider: MailProviderKind,
    refusal: String?,
    isMailFirst: Bool
  ) async throws {
    let context = "\(provider) \(refusal ?? "no ID") mail first: \(isMailFirst)"
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }
    let account = Account(
      provider: provider,
      providerSubject: "sub-queue",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)
    let draft = Draft(
      sendState: .queuedToSend,
      accountId: account.id,
      composeAction: .new,
      fromAddress: account.email,
      to: ["b@example.com"],
      subject: "Queued",
      htmlBody: "<p>Hi</p>"
    )
    let now = Date()
    let mail = PendingMutation(
      accountId: account.id,
      targetType: .draft,
      targetId: draft.localDraftId.uuidString,
      op: .sendDraft,
      createdAt: now.addingTimeInterval(isMailFirst ? -20 : -10)
    )
    let archive = PendingMutation(
      accountId: account.id,
      targetType: .message,
      targetId: "m1",
      op: .archive,
      createdAt: now.addingTimeInterval(isMailFirst ? -10 : -20)
    )
    try await env.db.writer.write { db in
      try MailDatabase.upsertDraft(draft, in: db)
      try OutboxStore.enqueue(mail, in: db)
      try OutboxStore.enqueue(archive, in: db)
    }

    func makeBundle(accessToken: String, clientID: String?, expiresAt: Date) -> OAuthTokenBundle {
      OAuthTokenBundle(
        accessToken: accessToken,
        refreshToken: "rt",
        expiresAt: expiresAt,
        providerSubject: account.providerSubject,
        scope: "openid",
        clientID: clientID
      )
    }
    let keychain = KeychainStore(backing: InMemoryKeychainBacking())
    try keychain.saveTokenBundle(
      makeBundle(
        accessToken: "old-at",
        clientID: refusal == nil ? nil : "old-id",
        expiresAt: refusal == nil ? .distantFuture : .distantPast
      ),
      provider: provider
    )

    let tokenRequests = OSAllocatedUnfairLock(initialState: 0)
    let changes = OSAllocatedUnfairLock<[String]>(initialState: [])
    RelayMockURLProtocol.requestHandler = { request, _ in
      let url = request.url!
      func answer(_ status: Int, _ json: String) -> (HTTPURLResponse, Data) {
        (
          HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!,
          Data(json.utf8)
        )
      }
      if url.path.hasSuffix("/token") {
        tokenRequests.withLock { $0 += 1 }
        return answer(401, #"{"error":"\#(refusal ?? "")"}"#)
      }
      guard request.httpMethod == "POST" else { return answer(500, "{}") }
      let token = request.value(forHTTPHeaderField: "Authorization") ?? ""
      changes.withLock { $0.append("\(url.path) \(token)") }
      if url.path.hasSuffix("/$batch") {
        return answer(200, #"{"responses":[{"id":"1","status":201}]}"#)
      }
      return answer(
        200,
        #"{"id":"server-1","message":{"id":"server-1"},"isDraft":true,"subject":"Queued"}"#
      )
    }

    let configuration = URLSessionConfiguration.ephemeral
    configuration.protocolClasses = [RelayMockURLProtocol.self]
    let session = URLSession(configuration: configuration)
    let tokenManager = TokenManager(keychainStore: keychain, urlSession: session)
    let providers: [MailProviderKind: any MailProvider] = [
      .gmail: GmailProvider(tokenManager: tokenManager, urlSession: session),
      .graph: GraphProvider(tokenManager: tokenManager, urlSession: session),
    ]
    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: providers,
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: providers,
      outboxProcessor: outbox,
      tokenManager: tokenManager
    )
    func mutationStates() async throws -> [MutationState] {
      try await env.db.writer.read { db in
        try [mail, archive].flatMap {
          try OutboxStore.fetchPending(
            accountId: account.id,
            targetType: $0.targetType,
            targetId: $0.targetId,
            in: db
          )
        }.map(\.state)
      }
    }

    await engine.start()
    await outbox.flushAccount(accountId: account.id)

    let queued = try await mutationStates()
    XCTAssertEqual(queued, [.queued, .queued], context)
    let (waitingDraft, waitingAccount) = try await env.db.writer.read { db in
      (
        try MailDatabase.fetchDraft(localDraftId: draft.localDraftId, in: db),
        try MailDatabase.fetchAccount(id: account.id, in: db)
      )
    }
    XCTAssertEqual(waitingDraft?.sendState, .queuedToSend, context)
    XCTAssertEqual(waitingAccount?.authState, .needsReauth, context)
    XCTAssertEqual(changes.withLock { $0 }, [], context)
    XCTAssertEqual(tokenRequests.withLock { $0 }, refusal == nil ? 0 : 1, context)

    try await tokenManager.storeTokens(
      makeBundle(accessToken: "new-at", clientID: "new-id", expiresAt: .distantFuture),
      for: account
    )
    let deadline = Date().addingTimeInterval(20)
    while try await mutationStates() != [.recentlyConfirmed, .recentlyConfirmed], Date() < deadline
    {
      try await Task.sleep(for: .milliseconds(10))
    }

    let confirmed = try await mutationStates()
    XCTAssertEqual(confirmed, [.recentlyConfirmed, .recentlyConfirmed], context)
    let sendPaths =
      provider == .gmail
      ? ["/gmail/v1/users/me/drafts", "/gmail/v1/users/me/drafts/send"]
      : ["/v1.0/me/messages", "/v1.0/me/messages/server-1/send"]
    let archivePaths = [
      provider == .gmail ? "/gmail/v1/users/me/messages/batchModify" : "/v1.0/$batch"
    ]
    let expected = isMailFirst ? sendPaths + archivePaths : archivePaths + sendPaths
    XCTAssertEqual(changes.withLock { $0 }, expected.map { "\($0) Bearer new-at" }, context)
    await outbox.quiesceForBackground()
  }

  func testRelativeDraftAttachmentPathResolution() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-rel-path",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let localDraftId = UUID()
    let relPath = try env.bodyStore.writeDraftAttachment(
      accountId: account.id,
      localDraftId: localDraftId,
      data: Data("hello".utf8),
      originalFilename: "hello.txt"
    )
    XCTAssertFalse(relPath.hasPrefix("/"))

    let draft = Draft(
      localDraftId: localDraftId,
      serverDraftId: "srv-1",
      accountId: account.id,
      fromAddress: "user@example.com",
      to: ["to@example.com"],
      subject: "Rel Path",
      attachmentFilePaths: [relPath]
    )

    let provider = MockSyncMailProvider(kind: .gmail)
    let fileExistedDuringSend = OSAllocatedUnfairLock<Bool>(initialState: false)
    provider.sendMessageHandler = { _, sentDraft in
      if let path = sentDraft.attachmentFilePaths.first {
        fileExistedDuringSend.withLock {
          $0 = FileManager.default.fileExists(atPath: path)
        }
      }
      return "sent-rel-1"
    }
    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )

    try await engine.sendDraft(draft)
    await outbox.flushAccount(accountId: account.id)

    let sent = try XCTUnwrap(provider.recordedSentDrafts.first)
    XCTAssertEqual(sent.attachmentFilePaths.count, 1)
    XCTAssertTrue(sent.attachmentFilePaths[0].hasPrefix("/"))
    XCTAssertTrue(fileExistedDuringSend.withLock { $0 })
  }

  func testPersistRemoteSearchMessages() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-remote-search",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let existing = Message(
      accountId: account.id,
      messageId: "m-search-1",
      threadId: "t-search-1",
      fromAddress: "a@example.com",
      fromName: "A",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 100),
      isRead: true,
      folderFlags: .archive,
      subject: "Existing",
      snippet: "Snippet",
      bodyText: "ExistingBody",
      bodyFilePath: "\(account.id.uuidString)/cached.bin"
    )
    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([existing], in: db)
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .message,
          targetId: "m-search-1",
          op: .archive,
          state: .queued
        ),
        in: db
      )
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: MockSyncMailProvider(kind: .gmail)],
      networkMonitor: MockNetworkMonitor(connected: false)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: MockSyncMailProvider(kind: .gmail)],
      outboxProcessor: outbox
    )

    let remoteStale = Message(
      accountId: account.id,
      messageId: "m-search-1",
      threadId: "t-search-1",
      fromAddress: "a@example.com",
      fromName: "A",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 100),
      isRead: false,
      folderFlags: .inbox,
      subject: "Existing",
      snippet: "Snippet",
      bodyText: ""
    )
    let remoteNew = Message(
      accountId: account.id,
      messageId: "m-search-2",
      threadId: "t-search-2",
      fromAddress: "b@example.com",
      fromName: "B",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 200),
      isRead: false,
      folderFlags: .archive,
      subject: "Remote Search Hit",
      snippet: "Remote hit"
    )

    try await engine.persistRemoteSearchMessages([remoteStale, remoteNew], accountId: account.id)

    let msg1 = try await env.db.writer.read { db in
      try MailDatabase.fetchThreadMessages(accountId: account.id, threadId: "t-search-1", in: db)
        .first
    }
    let msg2 = try await env.db.writer.read { db in
      try MailDatabase.fetchThreadMessages(accountId: account.id, threadId: "t-search-2", in: db)
        .first
    }
    XCTAssertEqual(msg1?.folderFlags, .archive)
    XCTAssertEqual(msg1?.bodyFilePath, "\(account.id.uuidString)/cached.bin")
    XCTAssertEqual(msg2?.subject, "Remote Search Hit")
  }

  func testQuiesceForBackgroundCancellationIsNonTerminalAndResumesCleanly() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-quiesce",
      email: "user@example.com",
      displayName: "User"
    )
    try await env.db.upsertAccount(account)

    let msg = Message(
      accountId: account.id,
      messageId: "m-quiesce-1",
      threadId: "t-quiesce-1",
      fromAddress: "a@example.com",
      fromName: "A",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 100),
      isRead: true,
      folderFlags: .inbox,
      subject: "Quiesce",
      snippet: "Snippet"
    )
    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([msg], in: db)
    }

    let draft = Draft(
      accountId: account.id,
      composeAction: .new,
      fromAddress: "user@example.com",
      to: ["b@example.com"],
      subject: "Draft Quiesce",
      htmlBody: "<p>Hi</p>"
    )
    try await env.db.writer.write { db in
      try MailDatabase.upsertDraft(draft, in: db)
    }

    let batchStarted = AsyncStream<Void>.makeStream()
    let sendStarted = AsyncStream<Void>.makeStream()
    let shouldCancelNext = OSAllocatedUnfairLock(initialState: true)

    let provider = MockSyncMailProvider(kind: .gmail)
    provider.batchMutationHandler = { _, request in
      if shouldCancelNext.withLock({ $0 }) {
        batchStarted.continuation.yield(())
        // Wait until cancelled by quiesceForBackground, or throw MailError.cancelled
        while !Task.isCancelled {
          try? await Task.sleep(for: .milliseconds(5))
        }
        throw MailError.cancelled
      }
      return BatchMutationResult(succeededIds: request.messageIds, failed: [])
    }
    provider.saveDraftHandler = { _, d in
      DraftSaveResult(
        serverDraftId: d.serverDraftId ?? "srv-draft-q",
        draftVersion: d.draftVersion + 1,
        updatedAt: Date()
      )
    }
    provider.sendMessageHandler = { _, d in
      if shouldCancelNext.withLock({ $0 }) {
        sendStarted.continuation.yield(())
        while !Task.isCancelled {
          try? await Task.sleep(for: .milliseconds(5))
        }
        throw MailError.cancelled
      }
      return d.serverDraftId ?? "sent-q"
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    await outbox.start()

    // 1. Enqueue batch mutation, wait for it to enter provider, then quiesceForBackground.
    try await outbox.enqueueThreadMutation(
      accountId: account.id,
      threadIds: ["t-quiesce-1"],
      op: .archive
    )
    for await _ in batchStarted.stream { break }
    await outbox.quiesceForBackground()

    let batchMutationsAfterQuiesce = try await env.db.writer.read { db in
      try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .message,
        targetId: "m-quiesce-1",
        in: db
      )
    }
    XCTAssertEqual(batchMutationsAfterQuiesce.count, 1)
    XCTAssertEqual(batchMutationsAfterQuiesce[0].state, .queued)
    XCTAssertNil(batchMutationsAfterQuiesce[0].nextAttemptAt)
    XCTAssertEqual(batchMutationsAfterQuiesce[0].retryCount, 0)

    // 2. Resume, allow batch to succeed, then test sendDraft interruption.
    shouldCancelNext.withLock { $0 = false }
    await outbox.resumeFromForeground()
    await outbox.flushAccount(accountId: account.id)

    let batchAfterResume = try await env.db.writer.read { db in
      try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .message,
        targetId: "m-quiesce-1",
        in: db
      )
    }
    XCTAssertEqual(batchAfterResume.map(\.state), [.recentlyConfirmed])

    // Now test .sendDraft interruption
    shouldCancelNext.withLock { $0 = true }
    try await outbox.enqueueDraftSend(accountId: account.id, localDraftId: draft.localDraftId)
    for await _ in sendStarted.stream { break }
    await outbox.quiesceForBackground()

    let draftAfterQuiesce = try await env.db.writer.read { db in
      try MailDatabase.fetchDraft(localDraftId: draft.localDraftId, in: db)
    }
    let sendMutAfterQuiesce = try await env.db.writer.read { db in
      try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .draft,
        targetId: draft.localDraftId.uuidString,
        in: db
      )
    }
    XCTAssertEqual(draftAfterQuiesce?.sendState, .queuedToSend)
    XCTAssertEqual(sendMutAfterQuiesce.count, 1)
    XCTAssertEqual(sendMutAfterQuiesce[0].state, .queued)
    XCTAssertNil(sendMutAfterQuiesce[0].nextAttemptAt)
    XCTAssertEqual(sendMutAfterQuiesce[0].retryCount, 0)

    // Resume and verify send completes cleanly
    shouldCancelNext.withLock { $0 = false }
    await outbox.resumeFromForeground()
    await outbox.flushAccount(accountId: account.id)

    let draftAfterResume = try await env.db.writer.read { db in
      try MailDatabase.fetchDraft(localDraftId: draft.localDraftId, in: db)
    }
    XCTAssertNil(draftAfterResume)
    XCTAssertEqual(provider.recordedSentDrafts.count, 2)
  }

  func testRemoteOnlyGraphThreadHydrationAndTriageWithoutMutableIDDuplicates() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .graph,
      providerSubject: "sub-graph-remote",
      email: "user@outlook.com",
      displayName: "Outlook User"
    )
    try await env.db.upsertAccount(account)

    let canonicalMessage = Message(
      accountId: account.id,
      messageId: "imm-graph-100",
      threadId: "conv-remote-100",
      fromAddress: "sender@example.com",
      fromName: "Sender",
      toAddresses: ["user@outlook.com"],
      date: Date(timeIntervalSince1970: 500),
      isRead: false,
      folderFlags: .archive,
      subject: "Remote Graph Thread",
      snippet: "Snippet",
      bodyText: "<p>Full body</p>"
    )

    let provider = MockSyncMailProvider(kind: .graph)
    provider.threadMessagesHandler = { _, threadId in
      XCTAssertEqual(threadId, "conv-remote-100")
      return (messages: [canonicalMessage], attachments: [])
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      outboxProcessor: outbox
    )
    await engine.start()

    // Simulate remote-only Graph search hit: 0 local rows in GRDB before hydration.
    let initialLocalCount = try await env.db.writer.read { db in
      try Int.fetchOne(
        db,
        sql: "SELECT COUNT(*) FROM messages WHERE accountId = ? AND threadId = ?",
        arguments: [account.id.uuidString, "conv-remote-100"]
      )
    }
    XCTAssertEqual(initialLocalCount, 0)

    // Hydrate canonical ImmutableId messages before mutating.
    _ = try await engine.loadThreadContent(accountId: account.id, threadId: "conv-remote-100")
    try await outbox.enqueueThreadMutation(
      accountId: account.id,
      threadIds: ["conv-remote-100"],
      op: .moveToInbox
    )
    await outbox.flushAccount(accountId: account.id)

    let storedMessages = try await env.db.writer.read { db in
      try MailDatabase.fetchThreadMessages(
        accountId: account.id,
        threadId: "conv-remote-100",
        in: db
      )
    }
    XCTAssertEqual(storedMessages.map(\.messageId), ["imm-graph-100"])
    XCTAssertEqual(storedMessages.first?.folderFlags, .inbox)
    XCTAssertEqual(provider.recordedBatchRequests.count, 1)
    XCTAssertEqual(provider.recordedBatchRequests[0].messageIds, ["imm-graph-100"])
    XCTAssertEqual(provider.recordedBatchRequests[0].op, .moveToInbox)
  }

  func testCancelAllWorkCancelsInFlightSyncAndPreventsPostDeleteResurrection() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-cancel",
      email: "cancel@gmail.com",
      displayName: "Cancel Test"
    )
    try await env.db.upsertAccount(account)

    let syncStarted = AsyncStream<Void>.makeStream()
    let releaseFetch = AsyncStream<Void>.makeStream()

    let provider = MockSyncMailProvider(kind: .gmail)
    provider.initialSyncHandler = { acc in
      syncStarted.continuation.yield(())
      for await _ in releaseFetch.stream {
        break
      }
      return InitialSyncResult(
        messages: [
          Message(
            accountId: acc.id,
            messageId: "m-zombie-1",
            threadId: "t-zombie-1",
            fromAddress: "ghost@example.com",
            fromName: "Ghost",
            toAddresses: [acc.email],
            date: Date(),
            isRead: false,
            folderFlags: .inbox,
            subject: "Should not resurrect",
            snippet: "ghost",
            bodyText: "ghost"
          )
        ],
        attachments: [],
        cursors: [SyncCursor(accountId: acc.id, scope: "gmail_history", cursor: "900")],
        inboxUnreadCount: 1
      )
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )
    await engine.start()

    let syncTask = Task {
      try await engine.syncAccount(accountId: account.id)
    }

    for await _ in syncStarted.stream {
      break
    }

    // Cancel all in-flight work and remove account before the network response returns.
    await engine.cancelAllWork(for: account.id)
    await outbox.cancelAllWork(for: account.id)
    try await env.db.deleteAccountAndData(accountId: account.id)
    releaseFetch.continuation.yield(())
    releaseFetch.continuation.finish()

    _ = try? await syncTask.value

    let remainingMessages = try await env.db.writer.read { db in
      try Int.fetchOne(
        db,
        sql: "SELECT COUNT(*) FROM messages WHERE accountId = ?",
        arguments: [account.id.uuidString]
      )
    }
    XCTAssertEqual(remainingMessages, 0)
  }

  func testNonRetryableDraftSendErrorMarksFailedAndStopsRetrying() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let account = Account(
      provider: .gmail,
      providerSubject: "sub-fail-draft",
      email: "faildraft@gmail.com",
      displayName: "Fail Draft"
    )
    try await env.db.upsertAccount(account)

    let sendAttempts = OSAllocatedUnfairLock(initialState: 0)
    let provider = MockSyncMailProvider(kind: .gmail)
    provider.saveDraftHandler = { _, draft in
      DraftSaveResult(
        serverDraftId: "srv-draft-fail",
        draftVersion: draft.draftVersion,
        updatedAt: Date()
      )
    }
    provider.sendMessageHandler = { _, _ in
      sendAttempts.withLock { $0 += 1 }
      throw MailError.serverError(400)
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true),
      sleep: { _ in }
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )
    await engine.start()

    let draft = Draft(
      localDraftId: UUID(),
      accountId: account.id,
      fromAddress: account.email,
      to: ["invalid@example.com"],
      subject: "Bad request draft",
      htmlBody: "<p>Hello</p>"
    )
    try await engine.sendDraft(draft)
    await outbox.flushAccount(accountId: account.id)

    XCTAssertEqual(sendAttempts.withLock { $0 }, 1)

    let persistedDraft = try await env.db.writer.read { db in
      try MailDatabase.fetchDraft(localDraftId: draft.localDraftId, in: db)
    }
    XCTAssertEqual(persistedDraft?.sendState, .failed)

    let pendingNextAttempt: Double? = try await env.db.writer.read { db in
      try Double.fetchOne(
        db,
        sql: "SELECT nextAttemptAt FROM pending_mutations WHERE accountId = ? AND targetId = ?",
        arguments: [account.id.uuidString, draft.localDraftId.uuidString]
      )
    }
    let cutoff = Date.distantFuture.addingTimeInterval(-86_400).timeIntervalSince1970
    XCTAssertGreaterThanOrEqual(pendingNextAttempt ?? 0, cutoff)
  }

  func testGraphPeriodicInboxMembershipReconcilesMoveOutMoveBackAndStaleInboxRows() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let clock = OSAllocatedUnfairLock(initialState: Date(timeIntervalSince1970: 1_700_000_000))
    let account = Account(
      provider: .graph,
      providerSubject: "oid-reconcile",
      email: "reconcile@outlook.com",
      displayName: "Reconcile"
    )
    try await env.db.upsertAccount(account)

    let msgReentered = Message(
      accountId: account.id,
      messageId: "imm-reentered",
      threadId: "conv-1",
      fromAddress: "boss@example.com",
      fromName: "Boss",
      toAddresses: [account.email],
      date: Date(timeIntervalSince1970: 1_700_000_000),
      isRead: false,
      folderFlags: .archive,  // Locally stuck in Archive due to Graph move-out/move-back delta gap
      subject: "Moved back to inbox",
      snippet: "back"
    )
    let msgStaleInbox = Message(
      accountId: account.id,
      messageId: "imm-stale-inbox",
      threadId: "conv-2",
      fromAddress: "news@example.com",
      fromName: "News",
      toAddresses: [account.email],
      date: Date(timeIntervalSince1970: 1_699_999_000),
      isRead: true,
      folderFlags: [.inbox, .archive],  // No longer in server Inbox
      subject: "Stale inbox flag",
      snippet: "stale"
    )

    let initialTime = clock.withLock { $0 }
    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([msgReentered, msgStaleInbox], in: db)
      try MailDatabase.upsertCursor(
        SyncCursor(
          accountId: account.id,
          scope: GraphProvider.scopeName(forFolder: "inbox"),
          cursor: "delta-inbox-1",
          updatedAt: initialTime
        ),
        in: db
      )
    }

    let provider = MockSyncMailProvider(kind: .graph)
    provider.deltaHandler = { _, _, cursor in
      SyncDeltaPage(
        upsertedMessages: [],
        upsertedAttachments: [],
        removedMessageIds: [],
        nextCursor: cursor,
        hasMore: false
      )
    }
    var reenteredServerCopy = msgReentered
    reenteredServerCopy.folderFlags = .inbox
    let serverInboxCopy = reenteredServerCopy
    provider.backfillHandler = { _, folder, _ in
      XCTAssertEqual(folder, .inbox)
      return FolderBackfillPage(
        messages: [serverInboxCopy],
        attachments: [],
        nextCursor: nil,
        hasMore: false
      )
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      networkMonitor: MockNetworkMonitor(connected: true),
      now: { clock.withLock { $0 } }
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      outboxProcessor: outbox,
      graphInboxReconciliationInterval: 600,
      now: { clock.withLock { $0 } }
    )
    await engine.start()

    // Advance past graphInboxReconciliationInterval so periodic Inbox verification runs.
    clock.withLock { $0 = initialTime.addingTimeInterval(601) }
    try await engine.syncAccount(accountId: account.id)

    try await env.db.writer.read { db in
      let reenteredFlags: Int? = try Int.fetchOne(
        db,
        sql: "SELECT folderFlags FROM messages WHERE accountId = ? AND messageId = ?",
        arguments: [account.id.uuidString, "imm-reentered"]
      )
      let staleFlags: Int? = try Int.fetchOne(
        db,
        sql: "SELECT folderFlags FROM messages WHERE accountId = ? AND messageId = ?",
        arguments: [account.id.uuidString, "imm-stale-inbox"]
      )
      XCTAssertEqual(FolderFlags(rawValue: reenteredFlags ?? 0), .inbox)
      XCTAssertEqual(FolderFlags(rawValue: staleFlags ?? 0), .archive)
    }
  }

  func testGraphInboxReconciliationTruncationOrphanOverlayAndIntervalGating() async throws {
    let env = try makeTestEnvironment()
    defer { try? FileManager.default.removeItem(at: env.tempDir) }

    let clock = OSAllocatedUnfairLock(initialState: Date(timeIntervalSince1970: 1_700_000_000))
    let account = Account(
      provider: .graph,
      providerSubject: "oid-reconcile-edges",
      email: "edges@outlook.com",
      displayName: "Edges"
    )
    try await env.db.upsertAccount(account)

    let initialTime = clock.withLock { $0 }
    let orphanInboxOnly = Message(
      accountId: account.id,
      messageId: "imm-orphan",
      threadId: "conv-orphan",
      fromAddress: "old@example.com",
      fromName: "Old",
      toAddresses: [account.email],
      date: initialTime,
      isRead: true,
      folderFlags: .inbox,
      subject: "Orphaned Inbox Only",
      snippet: "orphan"
    )
    let overlayProtected = Message(
      accountId: account.id,
      messageId: "imm-overlay",
      threadId: "conv-overlay",
      fromAddress: "vip@example.com",
      fromName: "VIP",
      toAddresses: [account.email],
      date: initialTime,
      isRead: false,
      folderFlags: .inbox,
      subject: "Overlay Protected",
      snippet: "overlay"
    )

    try await env.db.writer.write { db in
      try ThreadMaterializer.upsertMessages([orphanInboxOnly, overlayProtected], in: db)
      try MailDatabase.upsertCursor(
        SyncCursor(
          accountId: account.id,
          scope: GraphProvider.scopeName(forFolder: "inbox"),
          cursor: "delta-inbox-edge",
          updatedAt: initialTime
        ),
        in: db
      )
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .message,
          targetId: "imm-overlay",
          op: .markRead
        ),
        in: db
      )
    }

    let backfillCalls = OSAllocatedUnfairLock(initialState: 0)
    let truncateMode = OSAllocatedUnfairLock(initialState: true)
    let provider = MockSyncMailProvider(kind: .graph)
    provider.deltaHandler = { _, _, cursor in
      SyncDeltaPage(
        upsertedMessages: [],
        upsertedAttachments: [],
        removedMessageIds: [],
        nextCursor: cursor,
        hasMore: false
      )
    }
    provider.backfillHandler = { _, _, cursor in
      backfillCalls.withLock { $0 += 1 }
      if truncateMode.withLock({ $0 }) {
        let pageNum = Int(cursor ?? "0") ?? 0
        return FolderBackfillPage(
          messages: [],
          attachments: [],
          nextCursor: "\(pageNum + 1)",
          hasMore: true
        )
      }
      return FolderBackfillPage(messages: [], attachments: [], nextCursor: nil, hasMore: false)
    }

    let outbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      networkMonitor: MockNetworkMonitor(connected: false),
      now: { clock.withLock { $0 } }
    )
    let engine = SyncEngine(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.graph: provider],
      outboxProcessor: outbox,
      graphInboxReconciliationInterval: 600,
      now: { clock.withLock { $0 } }
    )
    await engine.start()

    // 1. Before interval elapses: must NOT call fetchFolderBackfill
    clock.withLock { $0 = initialTime.addingTimeInterval(300) }
    try await engine.syncAccount(accountId: account.id)
    XCTAssertEqual(backfillCalls.withLock { $0 }, 0)

    // 2. Truncated snapshot (10 pages all hasMore=true): must NOT delete orphan or overlay rows
    clock.withLock { $0 = initialTime.addingTimeInterval(601) }
    try await engine.syncAccount(accountId: account.id)
    XCTAssertEqual(backfillCalls.withLock { $0 }, 10)
    let countAfterTruncated = try await env.db.writer.read { db in
      try Int.fetchOne(
        db,
        sql: "SELECT COUNT(*) FROM messages WHERE accountId = ?",
        arguments: [account.id.uuidString]
      )
    }
    XCTAssertEqual(countAfterTruncated, 2, "Truncated snapshot must not demote/delete local rows")

    // 3. Immediately after verification, syncing again within interval must NOT re-run backfill
    clock.withLock { $0 = initialTime.addingTimeInterval(700) }
    try await engine.syncAccount(accountId: account.id)
    XCTAssertEqual(backfillCalls.withLock { $0 }, 10)

    // 4. Complete snapshot after interval: orphan inbox-only row deleted, overlay-protected row kept
    truncateMode.withLock { $0 = false }
    clock.withLock { $0 = initialTime.addingTimeInterval(1300) }
    try await engine.syncAccount(accountId: account.id)
    XCTAssertEqual(backfillCalls.withLock { $0 }, 11)

    let remainingIds = try await env.db.writer.read { db in
      try String.fetchAll(
        db,
        sql: "SELECT messageId FROM messages WHERE accountId = ?",
        arguments: [account.id.uuidString]
      )
    }
    XCTAssertEqual(remainingIds, ["imm-overlay"])
  }
}
