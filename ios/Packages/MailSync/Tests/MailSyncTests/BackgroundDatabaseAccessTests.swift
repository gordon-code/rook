import Foundation
import GRDB
import MailCore
import MailStore
import XCTest

@testable import MailSync

@MainActor
final class BackgroundDatabaseAccessTests: XCTestCase {
  private var events: [String] = []
  private var quiesceGate: CheckedContinuation<Void, Never>?
  private var holdsQuiesce = false

  override func setUp() async throws {
    events = []
    quiesceGate = nil
    holdsQuiesce = false
  }

  private func makeAccess() -> BackgroundDatabaseAccess {
    BackgroundDatabaseAccess(
      resumeDatabase: { self.events.append("resume") },
      suspendDatabase: { self.events.append("suspend") },
      quiesceOutbox: {
        self.events.append("quiesce")
        if self.holdsQuiesce {
          await withCheckedContinuation { self.quiesceGate = $0 }
        }
      },
      resumeOutbox: { self.events.append("resumeOutbox") }
    )
  }

  private func waitUntil(_ description: String, _ condition: () -> Bool) async {
    let deadline = ContinuousClock.now + .seconds(20)
    while !condition() {
      guard ContinuousClock.now < deadline else {
        XCTFail("Never happened: \(description)")
        return
      }
      await Task.yield()
    }
  }

  private func waitForQuiesceToHold() async {
    await waitUntil("the outbox is stopping") { quiesceGate != nil }
  }

  func testLeavingTheScreenQuiescesThenSuspends() async {
    let access = makeAccess()
    await access.sceneBecameActive().value
    await access.sceneEnteredBackground().value
    XCTAssertEqual(events, ["resume", "resumeOutbox", "quiesce", "suspend"])
  }

  func testWindowInBackgroundResumesAndSuspendsAroundTheWork() async {
    let access = makeAccess()
    await access.withWindow { @MainActor in self.events.append("work") }?.value
    XCTAssertEqual(events, ["resume", "work", "quiesce", "suspend"])
  }

  func testWindowWhileActiveNeverSuspends() async {
    let access = makeAccess()
    await access.sceneBecameActive().value
    await access.withWindow { @MainActor in self.events.append("work") }?.value
    XCTAssertFalse(events.contains("suspend"))
    XCTAssertFalse(events.contains("quiesce"))
  }

  func testOnlyTheLastOverlappingWindowSuspends() async {
    let access = makeAccess()
    let (stream, continuation) = AsyncStream.makeStream(of: Void.self)
    let first = Task { @MainActor in
      await access.withWindow {
        for await _ in stream { break }
      }?.value
    }
    await waitUntil("the first window is open") { !events.isEmpty }

    await access.withWindow {}
    XCTAssertFalse(events.contains("suspend"), "The first window is still open")

    continuation.yield(())
    await first.value
    XCTAssertEqual(events.last, "suspend")
    XCTAssertEqual(events.filter { $0 == "suspend" }.count, 1)
  }

  func testLeavingTheScreenDuringAWindowStopsTheOutboxButKeepsTheDatabase() async {
    let access = makeAccess()
    await access.sceneBecameActive().value
    await access.withWindow { @MainActor in
      await access.sceneEnteredBackground().value
      XCTAssertEqual(self.events.last, "quiesce")
      XCTAssertFalse(self.events.contains("suspend"))
    }?.value
    XCTAssertEqual(events.last, "suspend")
  }

  func testOpeningTheAppDuringAWindowKeepsTheDatabaseAwake() async {
    let access = makeAccess()
    await access.withWindow { @MainActor in
      await access.sceneBecameActive().value
    }
    XCTAssertFalse(events.contains("suspend"))
    XCTAssertEqual(events.last, "resumeOutbox")
  }

  func testReopeningDuringALateQuiesceEndsResumed() async {
    let access = makeAccess()
    await access.sceneBecameActive().value
    holdsQuiesce = true
    let leaving = access.sceneEnteredBackground()
    await waitForQuiesceToHold()
    let returning = access.sceneBecameActive()
    quiesceGate?.resume()
    await leaving.value
    await returning.value
    XCTAssertFalse(events.contains("suspend"))
    XCTAssertEqual(events.last, "resumeOutbox")
  }

  func testWindowOpenedDuringALateQuiesceIsNotCutOff() async {
    let access = makeAccess()
    await access.sceneBecameActive().value
    holdsQuiesce = true
    let leaving = access.sceneEnteredBackground()
    await waitForQuiesceToHold()
    holdsQuiesce = false
    await access.withWindow { @MainActor in
      self.quiesceGate?.resume()
      await leaving.value
      XCTAssertFalse(self.events.contains("suspend"))
    }?.value
    XCTAssertEqual(events.last, "suspend")
  }

  func testAWindowDoesNotWaitForAnOutboxThatIsSlowToStop() async {
    let access = makeAccess()
    await access.sceneBecameActive().value
    holdsQuiesce = true
    let leaving = access.sceneEnteredBackground()
    await waitForQuiesceToHold()

    let suspension = await access.withWindow { @MainActor in self.events.append("work") }
    XCTAssertEqual(events.last, "work", "The window ended while the outbox was still stopping")

    holdsQuiesce = false
    quiesceGate?.resume()
    await leaving.value
    await suspension?.value
    XCTAssertEqual(events.last, "suspend")
  }

  func testExpirySuspendsAtOnceUnlessTheAppIsOnScreen() async {
    let access = makeAccess()
    await access.withWindow { @MainActor in
      access.expire()
      XCTAssertEqual(self.events, ["resume", "suspend"])
    }

    events = []
    await access.sceneBecameActive().value
    access.expire()
    XCTAssertFalse(events.contains("suspend"))
  }

  func testProductionPoolAcceptsWritesOnlyInsideTheWindow() async throws {
    let directory = FileManager.default.temporaryDirectory
      .appendingPathComponent("BackgroundDatabaseAccess-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    XCTAssertFalse(MailDatabase.databaseFileExists(at: directory))
    let database = try MailDatabase.openProductionPool(at: directory)
    XCTAssertTrue(MailDatabase.databaseFileExists(at: directory))

    let access = BackgroundDatabaseAccess(quiesceOutbox: {}, resumeOutbox: {})
    let account = Account(
      provider: .gmail,
      providerSubject: "window",
      email: "user@example.com",
      displayName: "User"
    )
    await access.withWindow {
      do {
        try await database.upsertAccount(account)
      } catch {
        XCTFail("A write inside the window failed: \(error)")
      }
    }?.value
    do {
      try await database.updateAuthState(accountId: account.id, authState: .needsReauth)
      XCTFail("A suspended database accepted a write")
    } catch let error as DatabaseError {
      XCTAssertEqual(error.resultCode, .SQLITE_ABORT)
    }

    await access.sceneBecameActive().value
    try await database.updateAuthState(accountId: account.id, authState: .active)
    let accounts = try await database.fetchAccounts()
    XCTAssertEqual(accounts.map(\.authState), [.active])
  }
}
