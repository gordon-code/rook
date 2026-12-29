import XCTest

@MainActor
final class SignInIDUITests: XCTestCase {
  private static let hint =
    "Built-in Google IDs only work for the person who published this copy of Rook."
  private var app: XCUIApplication!

  override func setUp() async throws {
    continueAfterFailure = false
    app = XCUIApplication()
  }

  /// See `UITestHarness` for the arguments. `signIns` is what each sign-in page answers in turn; a
  /// page that opens without an answer left shows an error.
  private func launch(
    googleIDs: String? = nil,
    gmailLogin: String? = nil,
    gmailPush: String? = nil,
    isGmailSilent: Bool = false,
    signIns: String = ""
  ) {
    app.launchArguments = ["-UITesting", "-UITestSignIns", signIns]
    if isGmailSilent {
      app.launchArguments += ["-UITestGmail", "silent"]
    }
    if let gmailPush {
      app.launchArguments += ["-UITestGmailPush", gmailPush]
    }
    if let googleIDs {
      app.launchArguments += ["-UITestGoogleIDs", googleIDs]
    }
    if let gmailLogin {
      app.launchArguments += ["-UITestGmailLogin", gmailLogin]
    }
    app.launch()
    XCTAssertTrue(app.cells["thread-row-t-inbox-1"].waitForExistence(timeout: 20))
  }

  private func openSettings() {
    app.buttons["settings-button"].tap()
    XCTAssertTrue(app.buttons["settings-add-account-button"].waitForExistence(timeout: 5))
  }

  private func addGoogleAccount() {
    app.buttons["settings-add-account-button"].tap()
    let google = app.buttons["Google (Gmail / Workspace)"]
    XCTAssertTrue(google.waitForExistence(timeout: 5))
    google.tap()
  }

  /// Waits for a message with this title and text, then taps `button`.
  private func expectAlert(_ title: String, _ text: String, tap button: String = "OK") {
    let alert = app.alerts[title]
    XCTAssertTrue(alert.waitForExistence(timeout: 5), "No alert '\(title)'")
    let message = alert.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", text))
    XCTAssertTrue(message.firstMatch.exists, "'\(title)' lacks '\(text)'")
    alert.buttons[button].tap()
    XCTAssertTrue(alert.waitForNonExistence(timeout: 5))
  }

  /// Waits for the list of IDs and checks how one of them is described.
  private func expectID(_ name: String, _ usage: String) {
    let row = app.buttons["sign-in-id-\(name)"]
    XCTAssertTrue(row.waitForExistence(timeout: 5), "'\(name)' is not listed")
    XCTAssertTrue(row.label.contains(usage), "'\(name)' says '\(row.label)', not '\(usage)'")
  }

  private func pickID(_ name: String) {
    app.buttons["sign-in-id-\(name)"].tap()
  }

  /// The app's own `Info.plist` holds only the placeholders here.
  func testWithoutAnIDTheAppSaysSoAndOpensNoPage() {
    launch()
    openSettings()
    addGoogleAccount()
    expectAlert("No sign-in ID yet", "Rook has no sign-in ID for Google")
  }

  func testOneIDIsUsedWithoutAskingAndExplainedAfterACancel() {
    launch(googleIDs: "work", signIns: "cancelled,refused,signedIn")
    openSettings()

    addGoogleAccount()
    let alert = app.alerts["Not Signed In"]
    XCTAssertTrue(alert.waitForExistence(timeout: 5))
    XCTAssertFalse(alert.buttons["Use Another ID"].exists, "There is no other ID")
    expectAlert("Not Signed In", Self.hint)

    addGoogleAccount()
    expectAlert("Sign-In Failed", "Google doesn't accept this sign-in ID")

    addGoogleAccount()
    XCTAssertTrue(app.staticTexts["dana@gmail.com"].waitForExistence(timeout: 5))
  }

  func testTwoIDsAreListedWithTheirUse() {
    launch(googleIDs: "home,work", signIns: "signedIn")
    openSettings()

    addGoogleAccount()
    expectID("home", "Used by alice@gmail.com")
    expectID("work", "Not used yet")
    XCTAssertLessThan(
      app.buttons["sign-in-id-work"].frame.minY,
      app.buttons["sign-in-id-home"].frame.minY,
      "The unused ID comes first"
    )
    pickID("work")
    XCTAssertTrue(app.staticTexts["dana@gmail.com"].waitForExistence(timeout: 5))

    addGoogleAccount()
    expectID("work", "Used by dana@gmail.com")
    // Closing the list signs in to nothing.
    app.buttons["Cancel"].tap()
    XCTAssertTrue(app.buttons["sign-in-id-work"].waitForNonExistence(timeout: 5))
    XCTAssertFalse(app.alerts.firstMatch.waitForExistence(timeout: 1))
  }

  func testAnotherAccountCanBeAddedWhileTheFirstOneStillLoads() {
    launch(googleIDs: "home,work", isGmailSilent: true, signIns: "signedIn")
    openSettings()
    addGoogleAccount()
    expectID("work", "Not used yet")
    pickID("work")
    XCTAssertTrue(app.staticTexts["dana@gmail.com"].waitForExistence(timeout: 5))

    addGoogleAccount()
    expectID("work", "Used by dana@gmail.com")
  }

  func testSigningInAgainUsesTheOwnIDAndOffersAnotherAfterACancel() {
    launch(googleIDs: "home,work", gmailLogin: "ended", signIns: "cancelled,signedIn")
    app.buttons["Re-auth"].tap()
    expectAlert("Not Signed In", Self.hint, tap: "Use Another ID")
    expectID("home", "Used by alice@gmail.com")
    pickID("work")
    XCTAssertTrue(app.buttons["Re-auth"].waitForNonExistence(timeout: 5))
  }

  func testARefusedIDIsReplacedOnlyBySigningInAsTheSamePerson() {
    launch(googleIDs: "home,work", gmailLogin: "refused", signIns: "stranger,signedIn")
    app.buttons["Re-auth"].tap()
    expectID("home", "Refused by Google")
    pickID("work")

    expectAlert(
      "Sign-In Failed",
      "Signed in as stranger@gmail.com, which does not match alice@gmail.com",
      tap: "Use Another ID"
    )
    // The stranger's sign-in changed nothing.
    expectID("home", "Refused by Google")
    expectID("work", "Not used yet")
    pickID("work")
    XCTAssertTrue(app.buttons["Re-auth"].waitForNonExistence(timeout: 5))

    openSettings()
    XCTAssertTrue(app.staticTexts["alice@gmail.com"].waitForExistence(timeout: 5))
    XCTAssertFalse(app.staticTexts["stranger@gmail.com"].exists)
    addGoogleAccount()
    expectID("work", "Used by alice@gmail.com")
    expectID("home", "Not used yet")
  }

  /// Signing in again to an account with push opens a second page for push. What happens there
  /// says nothing about the mail sign-in.
  func testAFailedPushSignInIsNoFailedMailSignIn() {
    launch(
      googleIDs: "home,work",
      gmailLogin: "ended",
      gmailPush: "ended",
      signIns: "signedIn,failed"
    )
    app.buttons["Re-auth"].tap()
    let alert = app.alerts["Sign-In Incomplete"]
    XCTAssertTrue(alert.waitForExistence(timeout: 5))
    XCTAssertFalse(alert.buttons["Use Another ID"].exists)
    expectAlert("Sign-In Incomplete", "HTTP 500")
    XCTAssertFalse(app.buttons["Re-auth"].exists)
    XCTAssertTrue(app.buttons["Re-authorize"].waitForExistence(timeout: 5))
  }

  func testACancelledPushSignInIsNotReported() {
    launch(
      googleIDs: "home,work",
      gmailLogin: "ended",
      gmailPush: "ended",
      signIns: "signedIn,cancelled"
    )
    app.buttons["Re-auth"].tap()
    XCTAssertTrue(app.buttons["Re-authorize"].waitForExistence(timeout: 5))
    // Enabled again once the whole sign-in is over, so a message would be on screen by then.
    let isOver = expectation(
      for: NSPredicate(format: "isEnabled == true"),
      evaluatedWith: app.buttons["Re-authorize"]
    )
    wait(for: [isOver], timeout: 5)
    XCTAssertFalse(app.alerts.firstMatch.waitForExistence(timeout: 1))
  }

  func testALoginWithoutAnIDAsksWhichOneToUse() {
    launch(googleIDs: "home,work", gmailLogin: "noID", signIns: "signedIn")
    app.buttons["Re-auth"].tap()
    expectID("home", "Not used yet")
    pickID("home")
    XCTAssertTrue(app.buttons["Re-auth"].waitForNonExistence(timeout: 5))
  }
}
