import XCTest

@testable import MailSync

final class PushHandlingTests: XCTestCase {
  func testALockedPhoneWithoutADatabaseGetsOnlyTheBadge() {
    let expected: [(unlocked: Bool, database: Bool, access: PushAccess)] = [
      (true, true, .everything),
      (true, false, .everything),
      (false, true, .newMailOnly),
      (false, false, .badgeOnly),
    ]
    for row in expected {
      XCTAssertEqual(
        PushAccess(isProtectedDataAvailable: row.unlocked, databaseExists: row.database),
        row.access,
        "unlocked: \(row.unlocked), database: \(row.database)"
      )
    }
  }

  func testTheBadgeComesFirst() async throws {
    var events: [String] = []
    try await setBadgeThenSync(
      setBadge: { events.append("badge") },
      sync: { events.append("sync") }
    )
    XCTAssertEqual(events, ["badge", "sync"])
  }

  func testMailStillLoadsWhenTheBadgeFails() async {
    var synced = false
    do {
      try await setBadgeThenSync(
        setBadge: { throw CancellationError() },
        sync: { synced = true }
      )
      XCTFail("The badge error was lost")
    } catch {
      XCTAssertTrue(error is CancellationError)
    }
    XCTAssertTrue(synced)
  }
}
