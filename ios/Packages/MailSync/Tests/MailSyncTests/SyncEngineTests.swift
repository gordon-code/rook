import Foundation
import GRDB
import MailCore
import MailProviders
import MailStore
import Testing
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

@Suite("SyncEngine & OutboxProcessor Tests")
struct SyncEngineTests {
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

  @Test("Outbox FIFO, isDraft exclusion, partial batch retry, and invalidGrant pause/resume")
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
    #expect(!allBatchIds.contains("m-draft"))
    #expect(provider.recordedBatchRequests.first?.messageIds == ["m1", "m2"])

    // Verify account transitioned to .needsReauth and m1 is recently_confirmed while m2 is preserved as queued.
    let pausedAccount = try await env.db.writer.read { db in
      try MailDatabase.fetchAccount(id: account.id, in: db)
    }
    #expect(pausedAccount?.authState == .needsReauth)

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
    #expect(m1Pending.first?.state == .recentlyConfirmed)
    #expect(m2Pending.first?.state == .queued)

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
    #expect(m2After.first?.state == .recentlyConfirmed)
  }

  @Test("Pending mutation overlay guard protects optimistic state across stale deltas")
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
    #expect(protectedMsg?.folderFlags == .archive)
  }

  @Test("Graph permanent delete removes empty-folderFlags messages from SQLite and FTS5")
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
    #expect(remaining.isEmpty)
    #expect(ftsHits.isEmpty)
  }

  @Test("Per-scope cursorExpired 404/410 recovery preserves unrelated folders and outbox")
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
    #expect(archiveThreads.count == 1)
    #expect(inboxThreads.count == 1)
    #expect(cursor?.cursor == "fresh-h")
  }

  @Test("Alias persistence and on-demand thread body + inline CID hydration")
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
    #expect(aliases.count == 2)

    let loaded = try await engine.loadThreadContent(accountId: account.id, threadId: "t-hyd")
    #expect(loaded.messages.first?.bodyFilePath != nil)
    #expect(loaded.inlineCIDDataByMessageId["m-hyd"]?["logo1"] == inlineData)
  }

  @Test("Coalesced draft save, serverDraftId checkpoint before send, and cancelQueuedSend")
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

    #expect(provider.recordedSaveDrafts.count == 1)
    #expect(provider.recordedSaveDrafts.first?.subject == "V2")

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
    #expect(offlineSaves.count == 1)
    #expect(provider.recordedSentDrafts.last?.serverDraftId != nil)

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
    #expect(cancelled == true)
    #expect(restored?.sendState == .editing)
  }

  @Test("Worker pushAuthState = .needsReauth never pauses iOS sync")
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
    #expect(cursor?.cursor == "h-iso")
  }

  @Test("Graph sendDraft with existing serverDraftId calls saveDraft PATCH before sendMessage")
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

    #expect(provider.recordedSaveDrafts.count == 1)
    #expect(provider.recordedSaveDrafts.first?.serverDraftId == "existing-srv-draft-1")
    #expect(provider.recordedSaveDrafts.first?.htmlBody == "Edited Body")
    #expect(provider.recordedSentDrafts.count == 2)
    #expect(provider.recordedSentDrafts.last?.serverDraftId == "existing-srv-draft-1")
  }

  @Test("Routine .active auth event does not disturb in_flight rows or terminal failed sends")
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
      keychainStore: keychainStore,
      configuration: OAuthClientConfiguration(
        googleIOSClientID: "cid",
        googleIOSRedirectScheme: "com.rook",
        googleWorkerClientID: "wcid",
        microsoftIOSClientID: "mcid",
        microsoftWorkerClientID: "mwcid",
        workerHost: "relay.example.com"
      )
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
      scope: "https://mail.google.com/"
    )
    try await tokenManager.storeTokens(bundle, for: account)
    for _ in 0..<20 {
      await Task.yield()
    }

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
    #expect(inFlightAfter == "in_flight")
    #expect(terminalAfter.0 == "failed")
    #expect(
      terminalAfter.1 != nil
        && terminalAfter.1! >= Date.distantFuture.addingTimeInterval(-86_400).timeIntervalSince1970
    )
  }

  @Test("Cold-start OutboxProcessor.start recovers orphaned in_flight rows")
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

    #expect(provider.recordedBatchRequests.count == 1)
    #expect(provider.recordedBatchRequests.first?.messageIds == ["m-orphan"])
    let pending = try await env.db.writer.read { db in
      try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .message,
        targetId: "m-orphan",
        in: db
      )
    }
    #expect(pending.first?.state == .recentlyConfirmed)
  }

  @Test("loadThreadContent returns overlay-guarded messages")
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
    #expect(loaded.messages.count == 1)
    #expect(loaded.messages.first?.isRead == true)
    #expect(loaded.messages.first?.folderFlags == .archive)
  }

  @Test("mergeRemoteDrafts does not resurrect a draft with an active deleteDraft mutation")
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
    #expect(!drafts.contains { $0.serverDraftId == "srv-del-confirmed" })
    #expect(drafts.filter { $0.serverDraftId == "srv-del-queued" }.count == 1)
  }

  @Test("deleteDraft immediately removes local draft row and deletes server draft via outbox")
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
    #expect(localAfterDelete == nil)
    #expect(throws: Error.self) {
      _ = try env.bodyStore.readFile(atRelativePath: attachPath)
    }

    // Once flushed, provider.deleteDraft receives the serverDraftId from payloadJson.
    let onlineOutbox = OutboxProcessor(
      database: env.db,
      bodyDiskStore: env.bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    await onlineOutbox.flushAccount(accountId: account.id)
    #expect(provider.recordedDeletedDraftIds == ["srv-draft-del-1"])
  }

  @Test("MockNetworkMonitor offline to online transition wakes pending outbox")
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
    #expect(provider.recordedBatchRequests.isEmpty)

    network.setConnected(true)
    var iter = batchStream.makeAsyncIterator()
    _ = await iter.next()
    #expect(provider.recordedBatchRequests.count == 1)
    #expect(provider.recordedBatchRequests.first?.messageIds == ["m-wake"])
  }

  @Test("cancelQueuedDraftSend serializes with withDraftLock during in-flight send")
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
    #expect(finalDraft == nil)
    #expect(provider.recordedSentDrafts.count == 1)
  }

  @Test(
    "loadThreadContent isolates inline CIDs per message, reuses cached files, and tolerates 404"
  )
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
    #expect(first.messages.count == 2)
    #expect(first.inlineCIDDataByMessageId["m1"]?["shared"] == imgA)
    #expect(first.inlineCIDDataByMessageId["m2"]?["shared"] == imgB)
    #expect(first.inlineCIDDataByMessageId["m2"]?["embedded"] == embeddedData)
    #expect(first.inlineCIDDataByMessageId["m2"]?["missing"] == nil)
    // Embedded attachment must not trigger downloadAttachment.
    #expect(!downloadCalls.withLock { $0.contains("m2|att-emb") })

    // Second open: att-1 and att-2 are cached on disk and reused without re-downloading.
    downloadCalls.withLock { $0.removeAll() }
    let second = try await engine.loadThreadContent(accountId: account.id, threadId: "t-cid")
    #expect(second.inlineCIDDataByMessageId["m1"]?["shared"] == imgA)
    #expect(second.inlineCIDDataByMessageId["m2"]?["shared"] == imgB)
    #expect(!downloadCalls.withLock { $0.contains("m1|att-1") })
    #expect(!downloadCalls.withLock { $0.contains("m2|att-2") })
  }

  @Test("performSync catches invalidGrant, sets needsReauth, and pauses outbox")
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

    await #expect(throws: MailError.invalidGrant) {
      try await engine.syncAccount(accountId: account.id)
    }
    let updatedAccount = try await env.db.writer.read { db in
      try MailDatabase.fetchAccount(id: account.id, in: db)
    }
    #expect(updatedAccount?.authState == .needsReauth)
    #expect(await outbox.isPaused(accountId: account.id))
  }

  @Test("Relative BodyDiskStore draft attachment paths are resolved before provider sendMessage")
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
    #expect(!relPath.hasPrefix("/"))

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

    let sent = try #require(provider.recordedSentDrafts.first)
    #expect(sent.attachmentFilePaths.count == 1)
    #expect(sent.attachmentFilePaths[0].hasPrefix("/"))
    #expect(fileExistedDuringSend.withLock { $0 })
  }

  @Test("persistRemoteSearchMessages stores hits with overlay guard without clobbering bodies")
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
    #expect(msg1?.folderFlags == .archive)
    #expect(msg1?.bodyFilePath == "\(account.id.uuidString)/cached.bin")
    #expect(msg2?.subject == "Remote Search Hit")
  }
}
