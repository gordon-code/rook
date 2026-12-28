import Foundation
import GRDB
import MailCore
import MailProviders
import MailStore
import XCTest
import os

@testable import MailSync

/// The time limit that a test ends itself, through the `limit` gate of its environment.
private let shortLimit: Duration = .milliseconds(1)

final class PushSyncTests: XCTestCase {
  private struct Environment {
    let database: MailDatabase
    let provider: MockSyncMailProvider
    let outbox: OutboxProcessor
    let engine: SyncEngine
    let account: Account
    let directory: URL
  }

  /// Holds provider calls until the test releases them, and reports each arrival. No wait is endless,
  /// so a mistake in the app fails a test instead of blocking the whole run.
  private final class Gate: Sendable {
    private struct State {
      var newArrivals = 0
      var permits = 0
      var isOpen = false
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    func pass() async {
      state.withLock { $0.newArrivals += 1 }
      await wait(orFail: "A call was never released") { state in
        if state.isOpen { return true }
        guard state.permits > 0 else { return false }
        state.permits -= 1
        return true
      }
    }

    func waitForArrival() async {
      await wait(orFail: "An expected call never came") { state in
        guard state.newArrivals > 0 else { return false }
        state.newArrivals -= 1
        return true
      }
    }

    func release() { state.withLock { $0.permits += 1 } }

    /// Lets every call through from now on.
    func open() { state.withLock { $0.isOpen = true } }

    /// Ends early when the waiting task is cancelled.
    private func wait(
      orFail message: String,
      until isDone: @Sendable (inout State) -> Bool
    ) async {
      let deadline = ContinuousClock.now + .seconds(20)
      while !state.withLock({ isDone(&$0) }) {
        if Task.isCancelled { return }
        guard ContinuousClock.now < deadline else {
          XCTFail(message)
          return
        }
        try? await Task.sleep(for: .milliseconds(2))
      }
    }
  }

  private static let gmailScope = "gmail_history"

  private func waitUntil(
    _ description: String,
    _ condition: () async throws -> Bool
  ) async throws {
    let deadline = ContinuousClock.now + .seconds(20)
    while try await !condition() {
      guard ContinuousClock.now < deadline else {
        XCTFail("Never happened: \(description)")
        return
      }
      try await Task.sleep(for: .milliseconds(2))
    }
  }

  private func waitForCallers(_ count: Int, in env: Environment) async throws {
    try await waitUntil("\(count) calls wait for a sync") {
      await env.engine.waitingCallCount == count
    }
  }

  private func makeEnvironment(
    kind: MailProviderKind = .gmail,
    cursors: [String: String] = ["gmail_history": "100"],
    now: @escaping @Sendable () -> Date = { Date() },
    limit: Gate? = nil
  ) async throws -> Environment {
    let database = try MailDatabase.openInMemoryQueue()
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent("PushSyncTests-\(UUID().uuidString)", isDirectory: true)
    addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
    let bodyStore = try BodyDiskStore(rootURL: directory)
    let provider = MockSyncMailProvider(kind: kind)
    let outbox = OutboxProcessor(
      database: database,
      bodyDiskStore: bodyStore,
      providers: [kind: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let engine = SyncEngine(
      database: database,
      bodyDiskStore: bodyStore,
      providers: [kind: provider],
      outboxProcessor: outbox,
      now: now,
      sleep: { duration in
        // A short time limit ends when the test says so, not after a real delay.
        if let limit, duration == shortLimit {
          await limit.pass()
        } else {
          try await Task.sleep(for: duration)
        }
      }
    )
    let account = Account(
      provider: kind,
      providerSubject: "push",
      email: "user@example.com",
      displayName: "User"
    )
    try await database.upsertAccount(account)
    for (scope, cursor) in cursors {
      try await database.upsertCursor(
        SyncCursor(accountId: account.id, scope: scope, cursor: cursor)
      )
    }
    return Environment(
      database: database,
      provider: provider,
      outbox: outbox,
      engine: engine,
      account: account,
      directory: directory
    )
  }

  private static func message(_ id: String, accountId: UUID) -> Message {
    Message(
      accountId: accountId,
      messageId: id,
      threadId: "thread-\(id)",
      fromAddress: "a@example.com",
      fromName: "A",
      toAddresses: ["user@example.com"],
      date: Date(timeIntervalSince1970: 100),
      isRead: false,
      folderFlags: .inbox,
      subject: "Subject \(id)",
      snippet: "Snippet \(id)"
    )
  }

  private static func page(
    _ messages: [Message] = [],
    cursor: String,
    hasMore: Bool = false
  ) -> SyncDeltaPage {
    SyncDeltaPage(
      upsertedMessages: messages,
      upsertedAttachments: [],
      removedMessageIds: [],
      nextCursor: cursor,
      hasMore: hasMore
    )
  }

  private func messageIds(_ env: Environment) async throws -> [String] {
    try await env.database.writer.read { db in
      try String.fetchAll(db, sql: "SELECT messageId FROM messages ORDER BY messageId")
    }
  }

  private func cursor(_ env: Environment, scope: String = gmailScope) async throws -> String? {
    let accountId = env.account.id
    return try await env.database.writer.read { db in
      try MailDatabase.fetchCursor(accountId: accountId, scope: scope, in: db)?.cursor
    }
  }

  // MARK: - What a push loads

  func testPushStoresNewMailWithoutDraftsAliasesOrBodies() async throws {
    let env = try await makeEnvironment()
    env.provider.deltaHandler = { account, _, _ in
      Self.page([Self.message("m1", accountId: account.id)], cursor: "101")
    }
    env.provider.draftsHandler = { _ in
      XCTFail("Drafts carry full bodies")
      return []
    }
    env.provider.aliasesHandler = { _ in
      XCTFail("Aliases are not needed for the inbox")
      return []
    }

    let synced = await env.engine.syncAfterPush(limit: .seconds(30))

    XCTAssertTrue(synced)
    XCTAssertEqual(env.provider.deltaPageCallCount, 1, "Page by page, so a backlog progresses")
    let ids = try await messageIds(env)
    XCTAssertEqual(ids, ["m1"])
    let stored = try await cursor(env)
    XCTAssertEqual(stored, "101")
    let files = try FileManager.default.subpathsOfDirectory(atPath: env.directory.path)
    XCTAssertEqual(files, [])
  }

  func testAFullSyncStillReadsTheWholeDelta() async throws {
    let env = try await makeEnvironment()
    try await env.engine.syncAccount(accountId: env.account.id)
    XCTAssertEqual(env.provider.deltaCallCount, 1)
    XCTAssertEqual(env.provider.deltaPageCallCount, 0)
  }

  func testPushSkipsFirstSyncAndExpiredCursorRecovery() async throws {
    let fresh = try await makeEnvironment(cursors: [:])
    fresh.provider.initialSyncHandler = { _ in
      XCTFail("A push must not run the first sync")
      throw MailError.networkUnavailable
    }
    _ = await fresh.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertEqual(fresh.provider.deltaCallCount, 0)

    let expired = try await makeEnvironment()
    expired.provider.initialSyncHandler = { _ in
      XCTFail("A push must not rebuild an expired cursor")
      throw MailError.networkUnavailable
    }
    expired.provider.deltaHandler = { _, scope, _ in throw MailError.cursorExpired(scope: scope) }
    let synced = await expired.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertFalse(synced)
    let stored = try await cursor(expired)
    XCTAssertEqual(stored, "100", "The next foreground sync recovers it")
  }

  func testGraphPushSyncsOnlyTheInboxAndKeepsRowsWithoutAFolder() async throws {
    let inbox = GraphProvider.scopeName(forFolder: "inbox")
    let archive = GraphProvider.scopeName(forFolder: "archive")
    let env = try await makeEnvironment(kind: .graph, cursors: [inbox: "i1", archive: "a1"])
    let accountId = env.account.id
    try await env.database.writer.write { db in
      try ThreadMaterializer.upsertMessages([Self.message("moved", accountId: accountId)], in: db)
    }
    env.provider.backfillHandler = { _, _, _ in
      XCTFail("A push must not verify the whole inbox")
      throw MailError.networkUnavailable
    }
    env.provider.deltaHandler = { _, scope, _ in
      XCTAssertEqual(scope, inbox)
      return SyncDeltaPage(
        upsertedMessages: [],
        upsertedAttachments: [],
        removedMessageIds: [],
        removedFromFolder: [FolderRemoval(messageId: "moved", folder: .inbox)],
        nextCursor: "i2",
        hasMore: false
      )
    }

    let synced = await env.engine.syncAfterPush(limit: .seconds(30))

    XCTAssertTrue(synced)
    XCTAssertEqual(env.provider.deltaCallCount, 1)
    let ids = try await messageIds(env)
    XCTAssertEqual(ids, ["moved"], "Its new folder arrives with the next full sync")
    let inboxThreads = try await env.database.writer.read { db in
      try MailDatabase.fetchThreads(folder: .inbox, sortOrder: .newest, in: db)
    }
    XCTAssertEqual(inboxThreads.count, 0)
    let archiveCursor = try await cursor(env, scope: archive)
    XCTAssertEqual(archiveCursor, "a1")
  }

  func testPushSendsNothingFromTheOutbox() async throws {
    let env = try await makeEnvironment()
    let accountId = env.account.id
    try await env.database.writer.write { db in
      try ThreadMaterializer.upsertMessages([Self.message("m1", accountId: accountId)], in: db)
    }
    await env.outbox.start()
    await env.outbox.quiesceForBackground()
    try await env.outbox.enqueueThreadMutation(
      accountId: accountId,
      threadIds: ["thread-m1"],
      op: .markRead
    )
    // A token refresh in the background can report a paused account as active again.
    await env.outbox.resumeAfterReauth(accountId: accountId)
    _ = await env.engine.syncAfterPush(limit: .seconds(30))
    await env.outbox.flushAccount(accountId: accountId)
    XCTAssertEqual(env.provider.recordedBatchRequests.count, 0)

    await env.outbox.resumeFromForeground()
    await env.outbox.flushAccount(accountId: accountId)
    XCTAssertEqual(env.provider.recordedBatchRequests.count, 1)
  }

  func testPushWithoutAnAccountThatCanSyncAsksNobody() async throws {
    let env = try await makeEnvironment()
    try await env.database.updateAuthState(accountId: env.account.id, authState: .needsReauth)
    let withoutActiveAccount = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertTrue(withoutActiveAccount)

    try await env.database.deleteAccountAndData(accountId: env.account.id)
    let withoutAnyAccount = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertTrue(withoutAnyAccount)
    XCTAssertEqual(env.provider.deltaCallCount, 0)
  }

  // MARK: - Leaving and reopening the app

  func testLeavingDoesNotWaitForAFullSyncThatTheOutboxJoined() async throws {
    let env = try await makeEnvironment()
    let accountId = env.account.id
    try await env.database.writer.write { db in
      try ThreadMaterializer.upsertMessages([Self.message("m1", accountId: accountId)], in: db)
    }
    let gate = Gate()
    env.provider.deltaHandler = { _, _, cursor in
      await gate.pass()
      return Self.page(cursor: cursor)
    }
    await env.engine.start()
    let full = Task { try await env.engine.syncAccount(accountId: accountId) }
    await gate.waitForArrival()
    try await env.outbox.enqueueThreadMutation(
      accountId: accountId,
      threadIds: ["thread-m1"],
      op: .markRead
    )
    try await waitUntil("the first change is sent") {
      env.provider.recordedBatchRequests.count == 1
    }
    try await waitForCallers(2, in: env)

    let started = ContinuousClock.now
    await env.outbox.quiesceForBackground()
    XCTAssertLessThan(ContinuousClock.now - started, .seconds(5))

    await env.outbox.resumeFromForeground()
    try await env.outbox.enqueueThreadMutation(
      accountId: accountId,
      threadIds: ["thread-m1"],
      op: .archive
    )
    try await waitUntil("the second change is sent while the sync still runs") {
      env.provider.recordedBatchRequests.count == 2
    }

    gate.open()
    try await full.value
    await env.outbox.quiesceForBackground()
  }

  func testLeavingFinishesADraftSaveThatIsStillWaiting() async throws {
    let delay = Gate()
    let env = try await makeEnvironment(limit: delay)
    let draft = Draft(
      accountId: env.account.id,
      composeAction: .new,
      fromAddress: "user@example.com",
      to: ["b@example.com"],
      subject: "Last edit",
      htmlBody: "<p>Hi</p>"
    )
    try await env.engine.saveDraftDebounced(draft, delay: shortLimit)
    await delay.waitForArrival()
    XCTAssertEqual(env.provider.recordedSaveDrafts.count, 0)

    delay.release()
    await env.engine.finishPendingDraftSaves()

    XCTAssertEqual(env.provider.recordedSaveDrafts.count, 1)
    let stored = try await env.database.writer.read { db in
      try MailDatabase.fetchDraft(localDraftId: draft.localDraftId, in: db)
    }
    XCTAssertEqual(stored?.serverDraftId, "srv-draft-1")
  }

  // MARK: - Two at once

  func testPushDuringAnOlderFullSyncAsksTheServerAgain() async throws {
    let env = try await makeEnvironment()
    let gate = Gate()
    let calls = OSAllocatedUnfairLock(initialState: 0)
    env.provider.deltaHandler = { account, _, _ in
      let call = calls.withLock { count -> Int in
        count += 1
        return count
      }
      if call == 1 {
        await gate.pass()
        return Self.page(cursor: "101")
      }
      return Self.page([Self.message("new", accountId: account.id)], cursor: "102")
    }

    let accountId = env.account.id
    let full = Task { try await env.engine.syncAccount(accountId: accountId) }
    await gate.waitForArrival()
    let push = Task { await env.engine.syncAfterPush(limit: .seconds(30)) }
    try await waitForCallers(2, in: env)
    XCTAssertEqual(calls.withLock { $0 }, 1, "One sync per account at a time")
    gate.release()

    try await full.value
    let synced = await push.value
    XCTAssertTrue(synced)
    let ids = try await messageIds(env)
    XCTAssertEqual(ids, ["new"])
  }

  /// The mixed priorities let some pushes continue only after the shared sync has already finished.
  /// That depends on timing, so several rounds raise the odds. The result is the same either way.
  func testABurstOfPushesNeedsOnlyOneMoreSync() async throws {
    for round in 0..<20 {
      let env = try await makeEnvironment()
      let gate = Gate()
      let calls = OSAllocatedUnfairLock(initialState: 0)
      env.provider.deltaHandler = { _, _, _ in
        let call = calls.withLock { count -> Int in
          count += 1
          return count
        }
        if call == 1 { await gate.pass() }
        return Self.page(cursor: "10\(call)")
      }

      let first = Task { await env.engine.syncAfterPush(limit: .seconds(30)) }
      await gate.waitForArrival()
      let burst = (0..<20).map { index in
        Task(priority: index.isMultiple(of: 2) ? .high : .low) {
          await env.engine.syncAfterPush(limit: .seconds(30))
        }
      }
      try await waitForCallers(21, in: env)
      gate.release()
      _ = await first.value
      for push in burst {
        // Awaiting a task raises its priority, so this waits for the whole burst first.
        try await waitForCallers(0, in: env)
        let synced = await push.value
        XCTAssertTrue(synced)
      }
      XCTAssertEqual(calls.withLock { $0 }, 2, "Round \(round)")
    }
  }

  func testAPushThatWaitedForAFailedSyncTriesItself() async throws {
    let env = try await makeEnvironment()
    let gate = Gate()
    let calls = OSAllocatedUnfairLock(initialState: 0)
    env.provider.deltaHandler = { _, _, _ in
      let call = calls.withLock { count -> Int in
        count += 1
        return count
      }
      if call == 1 {
        await gate.pass()
        throw MailError.networkUnavailable
      }
      return Self.page(cursor: "10\(call)")
    }

    let first = Task { await env.engine.syncAfterPush(limit: .seconds(30)) }
    await gate.waitForArrival()
    let second = Task { await env.engine.syncAfterPush(limit: .seconds(30)) }
    try await waitForCallers(2, in: env)
    gate.release()

    let firstSynced = await first.value
    let secondSynced = await second.value
    XCTAssertFalse(firstSynced)
    XCTAssertTrue(secondSynced)
    XCTAssertEqual(calls.withLock { $0 }, 2)
  }

  func testAFullSyncWaitsForPushesAndThenRunsCompletely() async throws {
    let env = try await makeEnvironment()
    let gate = Gate()
    let calls = OSAllocatedUnfairLock(initialState: 0)
    let draftFetches = OSAllocatedUnfairLock(initialState: 0)
    env.provider.deltaHandler = { _, _, _ in
      let call = calls.withLock { count -> Int in
        count += 1
        return count
      }
      if call == 1 { await gate.pass() }
      return Self.page(cursor: "10\(call)")
    }
    env.provider.draftsHandler = { _ in
      draftFetches.withLock { $0 += 1 }
      return []
    }

    let accountId = env.account.id
    let push = Task { await env.engine.syncAfterPush(limit: .seconds(30)) }
    await gate.waitForArrival()
    let full = Task { try await env.engine.syncAccount(accountId: accountId) }
    try await waitForCallers(2, in: env)
    let laterPush = Task { await env.engine.syncAfterPush(limit: .seconds(30)) }
    try await waitForCallers(3, in: env)
    gate.release()

    _ = await push.value
    try await full.value
    let laterSynced = await laterPush.value
    XCTAssertTrue(laterSynced)
    XCTAssertEqual(draftFetches.withLock { $0 }, 1, "The full sync did its own work")
  }

  // MARK: - Cut off half-way

  func testTheTimeLimitReturnsOnTimeAndTheNextSyncContinues() async throws {
    let limit = Gate()
    let env = try await makeEnvironment(limit: limit)
    let reachedSecondPage = Gate()
    let isStuck = OSAllocatedUnfairLock(initialState: true)
    env.provider.deltaHandler = { account, _, cursor in
      if cursor == "100" {
        return Self.page([Self.message("m1", accountId: account.id)], cursor: "101", hasMore: true)
      }
      XCTAssertEqual(cursor, "101", "It continues from the last stored page")
      if isStuck.withLock({ $0 }) {
        // Ignores cancellation, like a token refresh that must finish.
        await Task.detached { await reachedSecondPage.pass() }.value
        return Self.page([Self.message("late", accountId: account.id)], cursor: "999")
      }
      return Self.page([Self.message("m2", accountId: account.id)], cursor: "102")
    }

    let push = Task { await env.engine.syncAfterPush(limit: shortLimit) }
    await reachedSecondPage.waitForArrival()
    // Starts only once the cut-off sync has really ended, so it shows what that sync left behind.
    let accountId = env.account.id
    let next = Task { try await env.engine.syncAccount(accountId: accountId) }
    try await waitForCallers(2, in: env)

    let started = ContinuousClock.now
    limit.release()
    let synced = await push.value
    XCTAssertFalse(synced)
    XCTAssertLessThan(ContinuousClock.now - started, .seconds(5))
    var ids = try await messageIds(env)
    XCTAssertEqual(ids, ["m1"])
    var stored = try await cursor(env)
    XCTAssertEqual(stored, "101")

    isStuck.withLock { $0 = false }
    reachedSecondPage.release()
    try await next.value
    ids = try await messageIds(env)
    XCTAssertEqual(ids, ["m1", "m2"])
    stored = try await cursor(env)
    XCTAssertEqual(stored, "102")
  }

  func testOnePushLeavingDoesNotCutOffTheOther() async throws {
    let limit = Gate()
    let env = try await makeEnvironment(limit: limit)
    let older = Gate()
    let shared = Gate()
    let calls = OSAllocatedUnfairLock(initialState: 0)
    let sharedWasCancelled = OSAllocatedUnfairLock(initialState: false)
    env.provider.deltaHandler = { account, _, _ in
      let call = calls.withLock { count -> Int in
        count += 1
        return count
      }
      if call == 1 {
        await older.pass()
        return Self.page(cursor: "101")
      }
      // Detached, so that a wrong cancellation shows up below instead of ending the wait.
      await Task.detached { await shared.pass() }.value
      sharedWasCancelled.withLock { $0 = Task.isCancelled }
      return Self.page([Self.message("m1", accountId: account.id)], cursor: "102")
    }

    // Both pushes arrive during an older sync, so they share the one that follows it.
    let accountId = env.account.id
    let full = Task { try await env.engine.syncAccount(accountId: accountId) }
    await older.waitForArrival()
    let short = Task { await env.engine.syncAfterPush(limit: shortLimit) }
    let long = Task { await env.engine.syncAfterPush(limit: .seconds(30)) }
    try await waitForCallers(3, in: env)
    older.release()
    try await full.value
    await shared.waitForArrival()

    limit.release()
    let shortSynced = await short.value
    XCTAssertFalse(shortSynced)
    shared.release()
    let longSynced = await long.value
    XCTAssertTrue(longSynced)
    XCTAssertFalse(sharedWasCancelled.withLock { $0 })
    XCTAssertEqual(calls.withLock { $0 }, 2)
    let ids = try await messageIds(env)
    XCTAssertEqual(ids, ["m1"])
  }

  func testACancelledCallStartsNoSync() async throws {
    let env = try await makeEnvironment()
    let accountId = env.account.id
    let cancelled = Task {
      withUnsafeCurrentTask { $0?.cancel() }
      try await env.engine.syncAccount(accountId: accountId)
    }
    let result = await cancelled.result
    XCTAssertThrowsError(try result.get()) { XCTAssertTrue($0 is CancellationError) }
    XCTAssertEqual(env.provider.deltaCallCount, 0)
  }

  func testACancelledPushCleansUpAfterItself() async throws {
    let env = try await makeEnvironment()
    let gate = Gate()
    let isHeld = OSAllocatedUnfairLock(initialState: true)
    env.provider.deltaHandler = { account, _, _ in
      if isHeld.withLock({ $0 }) {
        await Task.detached { await gate.pass() }.value
        return Self.page([Self.message("late", accountId: account.id)], cursor: "999")
      }
      return Self.page([Self.message("m1", accountId: account.id)], cursor: "101")
    }

    let push = Task { await env.engine.syncAfterPush(limit: .seconds(30)) }
    await gate.waitForArrival()
    // Starts only once the cancelled sync has really ended, so it shows what that sync left behind.
    let accountId = env.account.id
    let full = Task { try await env.engine.syncAccount(accountId: accountId) }
    try await waitForCallers(2, in: env)

    let started = ContinuousClock.now
    push.cancel()
    let synced = await push.value
    XCTAssertFalse(synced)
    XCTAssertLessThan(ContinuousClock.now - started, .seconds(5))

    isHeld.withLock { $0 = false }
    gate.release()
    try await full.value
    let ids = try await messageIds(env)
    XCTAssertEqual(ids, ["m1"])
    let stored = try await cursor(env)
    XCTAssertEqual(stored, "101")

    let next = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertTrue(next)
  }

  func testRemovingAnAccountDuringAPushStoresNothingMore() async throws {
    let env = try await makeEnvironment()
    let gate = Gate()
    env.provider.deltaHandler = { account, _, _ in
      await Task.detached { await gate.pass() }.value
      return Self.page([Self.message("late", accountId: account.id)], cursor: "999")
    }

    let push = Task { await env.engine.syncAfterPush(limit: .seconds(30)) }
    await gate.waitForArrival()
    await env.engine.cancelAllWork(for: env.account.id)
    gate.release()
    let synced = await push.value
    XCTAssertFalse(synced)
    let ids = try await messageIds(env)
    XCTAssertEqual(ids, [])
    let stored = try await cursor(env)
    XCTAssertEqual(stored, "100")
  }

  func testTheTimeLimitNeverCancelsAFullSync() async throws {
    let limit = Gate()
    let env = try await makeEnvironment(limit: limit)
    let gate = Gate()
    env.provider.deltaHandler = { account, _, _ in
      await gate.pass()
      try Task.checkCancellation()
      return Self.page([Self.message("m1", accountId: account.id)], cursor: "101")
    }

    let accountId = env.account.id
    let full = Task { try await env.engine.syncAccount(accountId: accountId) }
    await gate.waitForArrival()
    let push = Task { await env.engine.syncAfterPush(limit: shortLimit) }
    try await waitForCallers(2, in: env)
    limit.release()
    let synced = await push.value
    XCTAssertFalse(synced)
    gate.release()
    try await full.value
    let ids = try await messageIds(env)
    XCTAssertEqual(ids, ["m1"])
  }

  // MARK: - Errors and rate limits

  func testOneAccountInTroubleDoesNotHoldBackTheOther() async throws {
    let env = try await makeEnvironment()
    let other = Account(
      provider: .gmail,
      providerSubject: "other",
      email: "other@example.com",
      displayName: "Other"
    )
    try await env.database.upsertAccount(other)
    try await env.database.upsertCursor(
      SyncCursor(accountId: other.id, scope: Self.gmailScope, cursor: "500")
    )
    let healthyId = env.account.id
    let calls = OSAllocatedUnfairLock<[UUID: Int]>(initialState: [:])
    env.provider.deltaHandler = { account, _, cursor in
      let call = calls.withLock { counts -> Int in
        counts[account.id, default: 0] += 1
        return counts[account.id]!
      }
      guard account.id == healthyId else { throw MailError.rateLimited(retryAfter: 600) }
      return Self.page([Self.message("m\(call)", accountId: account.id)], cursor: "10\(call)")
    }

    let first = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertFalse(first, "One account failed")
    _ = await env.engine.syncAfterPush(limit: .seconds(30))

    let ids = try await messageIds(env)
    XCTAssertEqual(ids, ["m1", "m2"], "Only the limited account pauses")
    XCTAssertEqual(calls.withLock { $0[other.id] }, 1)
  }

  func testTheTimeLimitKeepsTheAccountThatFinished() async throws {
    let limit = Gate()
    let env = try await makeEnvironment(limit: limit)
    let slow = Account(
      provider: .gmail,
      providerSubject: "slow",
      email: "slow@example.com",
      displayName: "Slow"
    )
    try await env.database.upsertAccount(slow)
    try await env.database.upsertCursor(
      SyncCursor(accountId: slow.id, scope: Self.gmailScope, cursor: "500")
    )
    let slowId = slow.id
    env.provider.deltaHandler = { account, _, _ in
      if account.id == slowId { try await Task.sleep(for: .seconds(60)) }
      return Self.page([Self.message("m1", accountId: account.id)], cursor: "101")
    }

    let push = Task { await env.engine.syncAfterPush(limit: shortLimit) }
    try await waitUntil("the fast account is stored") { try await cursor(env) == "101" }
    limit.release()
    let synced = await push.value
    XCTAssertFalse(synced)
    let ids = try await messageIds(env)
    XCTAssertEqual(ids, ["m1"])
    let stored = try await cursor(env)
    XCTAssertEqual(stored, "101")
  }

  func testARevokedSignInIsReportedOnce() async throws {
    let env = try await makeEnvironment()
    env.provider.deltaHandler = { _, _, _ in throw MailError.invalidGrant }
    let synced = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertFalse(synced)
    let accounts = try await env.database.fetchAccounts()
    XCTAssertEqual(accounts.map(\.authState), [.needsReauth])

    _ = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertEqual(env.provider.deltaCallCount, 1)
  }

  func testALockedKeychainLeavesTheAccountSignedIn() async throws {
    let env = try await makeEnvironment()
    env.provider.deltaHandler = { _, _, _ in
      throw KeychainError.unexpectedStatus(errSecInteractionNotAllowed)
    }
    let synced = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertFalse(synced)
    let accounts = try await env.database.fetchAccounts()
    XCTAssertEqual(accounts.map(\.authState), [.active])
  }

  func testASuccessfulForegroundSyncEndsThePause() async throws {
    let env = try await makeEnvironment()
    let isLimited = OSAllocatedUnfairLock(initialState: true)
    env.provider.deltaHandler = { _, _, cursor in
      if isLimited.withLock({ $0 }) { throw MailError.rateLimited(retryAfter: 600) }
      return Self.page(cursor: cursor)
    }
    _ = await env.engine.syncAfterPush(limit: .seconds(30))
    let paused = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertFalse(paused)
    XCTAssertEqual(env.provider.deltaCallCount, 1)

    isLimited.withLock { $0 = false }
    try await env.engine.syncAccount(accountId: env.account.id)
    let synced = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertTrue(synced)
    XCTAssertEqual(env.provider.deltaCallCount, 3)
  }

  func testAnUnusableRetryAfterStillPausesForASecond() async throws {
    for retryAfter in [0.0, -5.0] {
      let clock = MutableTestClock()
      let env = try await makeEnvironment(now: { clock.now })
      env.provider.deltaHandler = { _, _, _ in throw MailError.rateLimited(retryAfter: retryAfter) }

      _ = await env.engine.syncAfterPush(limit: .seconds(30))
      clock.advance(by: 0.5)
      _ = await env.engine.syncAfterPush(limit: .seconds(30))
      XCTAssertEqual(env.provider.deltaCallCount, 1, "Retry-After \(retryAfter)")
      clock.advance(by: 0.6)
      _ = await env.engine.syncAfterPush(limit: .seconds(30))
      XCTAssertEqual(env.provider.deltaCallCount, 2, "Retry-After \(retryAfter)")
    }
  }

  func testRateLimitPausesPushSyncsButNotTheForeground() async throws {
    let clock = MutableTestClock()
    let env = try await makeEnvironment(now: { clock.now })
    let retryAfter = OSAllocatedUnfairLock<TimeInterval?>(initialState: 120)
    let isLimited = OSAllocatedUnfairLock(initialState: true)
    env.provider.deltaHandler = { _, _, cursor in
      if isLimited.withLock({ $0 }) {
        throw MailError.rateLimited(retryAfter: retryAfter.withLock { $0 })
      }
      return Self.page(cursor: cursor)
    }

    _ = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertEqual(env.provider.deltaCallCount, 1)
    clock.advance(by: 119)
    let paused = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertFalse(paused)
    XCTAssertEqual(env.provider.deltaCallCount, 1)

    _ = try? await env.engine.syncAccount(accountId: env.account.id)
    XCTAssertEqual(env.provider.deltaCallCount, 2, "Opening the app always tries")

    clock.advance(by: 2)
    retryAfter.withLock { $0 = nil }
    _ = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertEqual(env.provider.deltaCallCount, 3)
    clock.advance(by: 59)
    _ = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertEqual(env.provider.deltaCallCount, 3, "60 s without a Retry-After")

    clock.advance(by: 2)
    retryAfter.withLock { $0 = 86_400 }
    _ = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertEqual(env.provider.deltaCallCount, 4)
    clock.advance(by: 901)
    isLimited.withLock { $0 = false }
    let synced = await env.engine.syncAfterPush(limit: .seconds(30))
    XCTAssertTrue(synced, "Never paused for more than 15 minutes")
  }
}
