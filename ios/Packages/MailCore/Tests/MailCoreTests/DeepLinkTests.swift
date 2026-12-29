import Foundation
import XCTest

@testable import MailCore

final class DeepLinkTests: XCTestCase {
  func testInboxURLIsAccepted() throws {
    let accepted = [
      "rook://inbox",
      "rook://inbox/",
      "ROOK://INBOX",
      "Rook://Inbox/",
    ]
    for raw in accepted {
      let url = try XCTUnwrap(URL(string: raw), raw)
      XCTAssertEqual(DeepLink(url), .inbox, raw)
    }
  }

  func testOtherURLsAndVariantsAreRejected() throws {
    let rejected = [
      "rook://setup?google=id-1",
      "rook://setup?relay=evil.example",
      "rook://settings",
      "rook://inbox?google=id-1",
      "rook://inbox?",
      "rook://inbox#section",
      "rook://inbox/extra",
      "rook://inbox//",
      "rook://user@inbox",
      "rook://user:@inbox",
      "rook://:pass@inbox",
      "rook://%69nbox",
      "rook://inbox:443",
      "rook:inbox",
      "com.rookmail.rook://oauth/callback?code=abc",
      "com.rookmail.rook://inbox",
      "https://rook.gordoncode.dev/inbox",
      "mailto:alice@example.com",
    ]
    for raw in rejected {
      let url = try XCTUnwrap(URL(string: raw), raw)
      XCTAssertNil(DeepLink(url), raw)
    }
  }
}
