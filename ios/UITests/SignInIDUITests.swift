import XCTest

@MainActor
final class SignInIDUITests: XCTestCase {
  private static let hint =
    "Built-in Google IDs only work for the person who published this copy of Rook."
  /// How long a check waits for the app. A single look at the screen can take over 20 seconds on
  /// GitHub's Macs. A wait ends as soon as its condition holds, so only a failure takes this long.
  private let limit: TimeInterval = 60
  private var app: XCUIApplication!

  override func setUp() async throws {
    continueAfterFailure = false
    app = XCUIApplication()
  }

  /// See `UITestHarness` for the arguments. `signIns` is what each sign-in page answers in turn; a
  /// page that opens without an answer left shows an error.
  private func launch(
    googleIDs: String? = nil,
    savedGoogleIDs: String? = nil,
    microsoftID: String? = nil,
    savedMicrosoftID: String? = nil,
    emptyAccounts: Bool = false,
    gmailLogin: String? = nil,
    gmailPush: String? = nil,
    isGmailSilent: Bool = false,
    isKeychainLocked: Bool = false,
    relayHost: String? = nil,
    enrolledRelay: String? = nil,
    healthyRelays: String? = nil,
    oldRelayUnreachable: Bool = false,
    signIns: String = ""
  ) {
    app.launchArguments = ["-UITesting", "-UITestSignIns", signIns]
    if isKeychainLocked {
      app.launchArguments += ["-UITestKeychain", "locked"]
    }
    if isGmailSilent {
      app.launchArguments += ["-UITestGmail", "silent"]
    }
    if let relayHost {
      app.launchArguments += ["-UITestRelayHost", relayHost]
    }
    if let enrolledRelay {
      app.launchArguments += ["-UITestEnrolledRelay", enrolledRelay]
    }
    if let healthyRelays {
      app.launchArguments += ["-UITestHealthyRelays", healthyRelays]
    }
    if oldRelayUnreachable {
      app.launchArguments += ["-UITestOldRelayUnreachable"]
    }
    if let gmailPush {
      app.launchArguments += ["-UITestGmailPush", gmailPush]
    }
    if let googleIDs {
      app.launchArguments += ["-UITestGoogleIDs", googleIDs]
    }
    if let savedGoogleIDs {
      app.launchArguments += ["-UITestSavedGoogleIDs", savedGoogleIDs]
    }
    if let microsoftID {
      app.launchArguments += ["-UITestMicrosoftID", microsoftID]
    }
    if let savedMicrosoftID {
      app.launchArguments += ["-UITestSavedMicrosoftID", savedMicrosoftID]
    }
    if emptyAccounts {
      app.launchArguments += ["-UITestEmptyAccounts"]
    }
    if let gmailLogin {
      app.launchArguments += ["-UITestGmailLogin", gmailLogin]
    }
    app.launch()
    if emptyAccounts {
      XCTAssertTrue(app.buttons["welcome-sign-in-ids-button"].waitForExistence(timeout: limit))
    } else {
      XCTAssertTrue(app.cells["thread-row-t-inbox-1"].waitForExistence(timeout: limit))
    }
  }

  private func openSettings() {
    app.buttons["settings-button"].tap()
    XCTAssertTrue(app.buttons["settings-add-account-button"].waitForExistence(timeout: limit))
  }

  private func addAccount(_ provider: String) {
    let addButton = app.buttons["settings-add-account-button"]
    // Off until an earlier sign-in is completely over.
    let isReady = expectation(
      for: NSPredicate(format: "isEnabled == true"),
      evaluatedWith: addButton
    )
    wait(for: [isReady], timeout: limit)
    addButton.tap()
    let button = app.buttons[provider]
    XCTAssertTrue(button.waitForExistence(timeout: limit))
    button.tap()
  }

  private func addGoogleAccount() {
    addAccount("Google (Gmail / Workspace)")
  }

  /// Waits for a message with this title and text, then taps `button`.
  private func expectAlert(_ title: String, _ text: String, tap button: String = "OK") {
    let alert = app.alerts[title]
    XCTAssertTrue(alert.waitForExistence(timeout: limit), "No alert '\(title)'")
    let message = alert.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", text))
    XCTAssertTrue(message.firstMatch.exists, "'\(title)' lacks '\(text)'")
    alert.buttons[button].tap()
    XCTAssertTrue(alert.waitForNonExistence(timeout: limit))
  }

  /// Waits for the list of IDs and checks how one of them is described.
  private func expectID(_ name: String, _ usage: String) {
    let row = app.buttons["sign-in-id-\(name)"]
    XCTAssertTrue(row.waitForExistence(timeout: limit), "'\(name)' is not listed")
    for text in [name, "uitest.apps.googleusercontent.com", usage] {
      XCTAssertTrue(row.label.contains(text), "'\(name)' says '\(row.label)', not '\(text)'")
    }
  }

  private func pickID(_ name: String) {
    app.buttons["sign-in-id-\(name)"].tap()
  }

  private func clearAndType(_ text: String, into field: XCUIElement) {
    XCTAssertTrue(field.waitForExistence(timeout: limit))
    field.tap()
    for _ in 0..<3 {
      guard let existing = field.value as? String, !existing.isEmpty,
        existing != field.placeholderValue
      else {
        break
      }
      field.coordinate(withNormalizedOffset: CGVector(dx: 0.99, dy: 0.5)).tap()
      let deletes = String(repeating: XCUIKeyboardKey.delete.rawValue, count: existing.count)
      field.typeText(deletes)
    }
    field.typeText(text)
  }

  /// The app's own `Info.plist` holds only the placeholders here.
  func testWithoutAnIDTheAppSaysSoAndOpensNoPage() {
    launch()
    openSettings()
    addGoogleAccount()
    expectAlert("No sign-in ID yet", "Rook has no sign-in ID for Google")
    addAccount("Microsoft (Outlook.com)")
    expectAlert("No sign-in ID yet", "Rook has no sign-in ID for Microsoft")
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
    XCTAssertTrue(app.staticTexts["dana@example.com"].waitForExistence(timeout: 5))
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
    XCTAssertTrue(app.staticTexts["dana@example.com"].waitForExistence(timeout: 5))

    addGoogleAccount()
    expectID("work", "Used by dana@example.com")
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
    XCTAssertTrue(app.staticTexts["dana@example.com"].waitForExistence(timeout: 5))

    addGoogleAccount()
    expectID("work", "Used by dana@example.com")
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
      "Signed in as stranger@example.com, which does not match alice@gmail.com",
      tap: "Use Another ID"
    )
    // The stranger's sign-in changed nothing.
    expectID("home", "Refused by Google")
    expectID("work", "Not used yet")
    pickID("work")
    XCTAssertTrue(app.buttons["Re-auth"].waitForNonExistence(timeout: 5))

    openSettings()
    XCTAssertTrue(app.staticTexts["alice@gmail.com"].waitForExistence(timeout: 5))
    XCTAssertFalse(app.staticTexts["stranger@example.com"].exists)
    addGoogleAccount()
    expectID("work", "Used by alice@gmail.com")
    expectID("home", "Not used yet")
  }

  /// Signing in again to an account with push opens a second page for push. What happens there
  /// says nothing about the mail sign-in.
  /// Gmail never answers here, because the message must not wait until the mail is loaded.
  func testAFailedPushSignInIsNoFailedMailSignIn() {
    launch(
      googleIDs: "home,work",
      gmailLogin: "ended",
      gmailPush: "ended",
      isGmailSilent: true,
      enrolledRelay: "relay-a.rook.test",
      signIns: "signedIn,failed"
    )
    app.buttons["Re-auth"].tap()
    let alert = app.alerts["Sign-In Incomplete"]
    XCTAssertTrue(alert.waitForExistence(timeout: limit))
    XCTAssertFalse(alert.buttons["Use Another ID"].exists)
    expectAlert("Sign-In Incomplete", "HTTP 500")
    XCTAssertFalse(app.buttons["Re-auth"].exists)
    XCTAssertTrue(app.buttons["Re-authorize"].waitForExistence(timeout: limit))
  }

  func testACancelledPushSignInIsNotReported() {
    launch(
      googleIDs: "home,work",
      gmailLogin: "ended",
      gmailPush: "ended",
      enrolledRelay: "relay-a.rook.test",
      signIns: "signedIn,cancelled"
    )
    app.buttons["Re-auth"].tap()
    XCTAssertTrue(app.buttons["Re-auth"].waitForNonExistence(timeout: limit))
    XCTAssertTrue(app.buttons["Re-authorize"].waitForExistence(timeout: limit))
    // Enabled again once the whole sign-in is over, so a message would be on screen by then.
    let isOver = expectation(
      for: NSPredicate(format: "isEnabled == true"),
      evaluatedWith: app.buttons["Re-authorize"]
    )
    wait(for: [isOver], timeout: limit)
    XCTAssertFalse(app.alerts.firstMatch.waitForExistence(timeout: 1))
  }

  func testMailReauthSkipsPushWhenDeviceIsNotEnrolled() {
    launch(
      googleIDs: "home,work",
      gmailLogin: "ended",
      gmailPush: "ended",
      signIns: "signedIn"
    )
    app.buttons["Re-auth"].tap()
    XCTAssertTrue(app.buttons["Re-auth"].waitForNonExistence(timeout: limit))
    XCTAssertFalse(app.alerts["Sign-In Incomplete"].exists)
    XCTAssertFalse(app.buttons["Re-authorize"].exists)
  }

  func testALoginWithoutAnIDAsksWhichOneToUse() {
    launch(googleIDs: "home,work", gmailLogin: "noID", signIns: "signedIn")
    app.buttons["Re-auth"].tap()
    expectID("home", "Not used yet")
    pickID("home")
    XCTAssertTrue(app.buttons["Re-auth"].waitForNonExistence(timeout: 5))
    // The account has no push, so a second page, for push, would be one too many and show an error.
    XCTAssertFalse(app.alerts.firstMatch.waitForExistence(timeout: 3))
  }

  /// Otherwise the login would look like one without an ID, and Rook would offer another.
  func testAnUnreadableKeychainStopsTheSignIn() {
    launch(googleIDs: "home,work", gmailLogin: "refused", isKeychainLocked: true)
    app.buttons["Re-auth"].tap()
    expectAlert("Sign-In Failed", "The iPhone Keychain failed")
    XCTAssertFalse(app.buttons["sign-in-id-work"].exists)
    XCTAssertTrue(app.buttons["Re-auth"].exists)
  }

  // MARK: - Own Sign-In IDs

  func testWelcomePageValidatesSecretAndRefusedValueAndShowsUnnamedID() {
    launch(emptyAccounts: true, signIns: "signedIn")
    app.buttons["welcome-sign-in-ids-button"].tap()

    let googleField = app.textFields["google-id-input-field"]
    let saveButton = app.buttons["sign-in-ids-save-button"]
    XCTAssertTrue(googleField.waitForExistence(timeout: limit))

    // Refused value disables Save and shows the rule's message.
    clearAndType("not-a-google-id", into: googleField)
    let googleError = app.staticTexts["google-id-error"]
    XCTAssertTrue(googleError.waitForExistence(timeout: limit))
    XCTAssertTrue(googleError.label.contains(".apps.googleusercontent.com"))
    XCTAssertFalse(saveButton.isEnabled)

    // Pasted client secret shows the dedicated secret message and keeps Save disabled.
    let secret = ["GOCSPX", "notarealclientsecret"].joined(separator: "-")
    clearAndType(secret, into: googleField)
    XCTAssertTrue(
      googleError.label.contains("This is a client secret. Rook never needs it."),
      googleError.label
    )
    XCTAssertFalse(saveButton.isEnabled)

    // Add an unnamed Google ID and a named one, then save.
    let unnamedID = ["555111", "own.apps.googleusercontent.com"].joined(separator: "-")
    let namedID = ["555222", "own.apps.googleusercontent.com"].joined(separator: "-")
    clearAndType(unnamedID, into: googleField)
    let addGoogleButton = app.buttons["add-google-id-button"]
    XCTAssertTrue(addGoogleButton.isEnabled)
    addGoogleButton.tap()

    clearAndType(namedID, into: googleField)
    clearAndType("work", into: app.textFields["google-name-input-field"])
    addGoogleButton.tap()

    XCTAssertTrue(saveButton.isEnabled)
    saveButton.tap()
    XCTAssertTrue(saveButton.waitForNonExistence(timeout: limit))

    // Taking effect at once: Add Account on welcome page offers both IDs, including the unnamed one.
    app.buttons["add-account-button"].tap()
    let googleChoice = app.buttons["Google (Gmail / Workspace)"]
    XCTAssertTrue(googleChoice.waitForExistence(timeout: limit))
    googleChoice.tap()

    let unnamedRow = app.buttons["sign-in-id-\(unnamedID)"]
    XCTAssertTrue(unnamedRow.waitForExistence(timeout: limit))
    XCTAssertTrue(unnamedRow.label.contains(unnamedID))
    XCTAssertTrue(unnamedRow.label.contains("Not used yet"))
    XCTAssertTrue(app.buttons["sign-in-id-work"].exists)
    unnamedRow.tap()

    XCTAssertTrue(app.buttons["settings-button"].waitForExistence(timeout: limit))
  }

  func testSettingsSignInIDsManagesBuiltInEnteredAndMicrosoftIDs() {
    launch(googleIDs: "home", microsoftID: "built-in")
    openSettings()
    app.buttons["settings-sign-in-ids-link"].tap()

    let existingNote = app.staticTexts["sign-in-ids-existing-accounts-note"]
    XCTAssertTrue(existingNote.waitForExistence(timeout: limit))
    XCTAssertEqual(
      existingNote.label,
      "Existing accounts keep working with their current ID. New sign-ins use the new one."
    )

    // Built-in Google and Microsoft IDs are marked "Built in" on their own rows and cannot be removed.
    let builtInGoogle = ["123456", "uitest.apps.googleusercontent.com"].joined(separator: "-")
    let builtInGoogleRow = app.otherElements["google-id-row-\(builtInGoogle)"]
    XCTAssertTrue(builtInGoogleRow.waitForExistence(timeout: limit))
    XCTAssertTrue(
      builtInGoogleRow.staticTexts.matching(NSPredicate(format: "label CONTAINS %@", "Built in"))
        .firstMatch.exists
    )
    XCTAssertFalse(app.buttons["remove-google-id-\(builtInGoogle)"].exists)

    let builtInMicrosoftRow = app.staticTexts["microsoft-built-in-row"]
    XCTAssertTrue(builtInMicrosoftRow.waitForExistence(timeout: limit))
    XCTAssertTrue(builtInMicrosoftRow.label.contains("Built in"))

    // Adding a duplicate of the built-in Google ID is refused.
    let googleField = app.textFields["google-id-input-field"]
    clearAndType(builtInGoogle, into: googleField)
    let googleError = app.staticTexts["google-id-error"]
    XCTAssertTrue(googleError.waitForExistence(timeout: limit))
    XCTAssertTrue(googleError.label.contains("already listed"))
    XCTAssertFalse(app.buttons["sign-in-ids-save-button"].isEnabled)

    // Add an entered Google ID and remove it (unused -> no confirmation needed).
    let enteredID = ["666111", "own.apps.googleusercontent.com"].joined(separator: "-")
    clearAndType(enteredID, into: googleField)
    clearAndType("extra", into: app.textFields["google-name-input-field"])
    app.buttons["add-google-id-button"].tap()

    let removeExtra = app.buttons["remove-google-id-\(enteredID)"]
    XCTAssertTrue(removeExtra.waitForExistence(timeout: limit))
    removeExtra.tap()
    XCTAssertTrue(removeExtra.waitForNonExistence(timeout: limit))

    // Microsoft field accepts a custom ID, offers "Use built-in", and persists when saved.
    let customMS = "b2c3d4e5-0000-4000-8000-00000000bcde"
    let msField = app.textFields["microsoft-id-input-field"]
    clearAndType(customMS, into: msField)
    let useBuiltIn = app.buttons["microsoft-use-built-in-button"]
    XCTAssertTrue(useBuiltIn.waitForExistence(timeout: limit))
    useBuiltIn.tap()
    XCTAssertTrue(useBuiltIn.waitForNonExistence(timeout: limit))
    clearAndType(customMS, into: msField)

    app.buttons["sign-in-ids-save-button"].tap()
    XCTAssertTrue(app.buttons["settings-add-account-button"].waitForExistence(timeout: limit))

    // Reopening Sign-In IDs confirms the custom Microsoft ID persisted.
    app.buttons["settings-sign-in-ids-link"].tap()
    XCTAssertTrue(msField.waitForExistence(timeout: limit))
    XCTAssertEqual(msField.value as? String, customMS)
  }

  func testRemovingInUseGoogleIDConfirmsNamingTheAccount() {
    launch(savedGoogleIDs: "home")
    openSettings()
    app.buttons["settings-sign-in-ids-link"].tap()

    let homeID = ["123456", "uitest.apps.googleusercontent.com"].joined(separator: "-")
    let removeHome = app.buttons["remove-google-id-\(homeID)"]
    XCTAssertTrue(removeHome.waitForExistence(timeout: limit))
    removeHome.tap()

    expectAlert("Remove sign-in ID?", "alice@gmail.com", tap: "Cancel")
    XCTAssertTrue(removeHome.exists)

    removeHome.tap()
    expectAlert("Remove sign-in ID?", "alice@gmail.com", tap: "Remove")
    XCTAssertTrue(removeHome.waitForNonExistence(timeout: limit))

    app.buttons["sign-in-ids-save-button"].tap()
    XCTAssertTrue(app.buttons["settings-add-account-button"].waitForExistence(timeout: limit))

    // Reopening Sign-In IDs confirms the removal persisted.
    app.buttons["settings-sign-in-ids-link"].tap()
    XCTAssertTrue(app.textFields["google-id-input-field"].waitForExistence(timeout: limit))
    XCTAssertFalse(app.buttons["remove-google-id-\(homeID)"].exists)
  }

  func testRemovingInUseMicrosoftIDConfirmsNamingTheAccount() {
    launch(microsoftID: "built-in", savedMicrosoftID: "custom")
    openSettings()
    app.buttons["settings-sign-in-ids-link"].tap()

    let useBuiltIn = app.buttons["microsoft-use-built-in-button"]
    XCTAssertTrue(useBuiltIn.waitForExistence(timeout: limit))
    useBuiltIn.tap()

    app.buttons["sign-in-ids-save-button"].tap()
    expectAlert("Remove sign-in ID?", "bob@outlook.com", tap: "Cancel")
    XCTAssertTrue(app.buttons["sign-in-ids-save-button"].exists)

    app.buttons["sign-in-ids-save-button"].tap()
    expectAlert("Remove sign-in ID?", "bob@outlook.com", tap: "Remove")
    XCTAssertTrue(app.buttons["settings-add-account-button"].waitForExistence(timeout: limit))

    app.buttons["settings-sign-in-ids-link"].tap()
    XCTAssertTrue(app.textFields["microsoft-id-input-field"].waitForExistence(timeout: limit))
    XCTAssertFalse(app.buttons["microsoft-use-built-in-button"].exists)
  }

  func testCancellingSignInIDsSheetDiscardsUnsavedEdits() {
    launch(emptyAccounts: true)
    app.buttons["welcome-sign-in-ids-button"].tap()

    let googleField = app.textFields["google-id-input-field"]
    XCTAssertTrue(googleField.waitForExistence(timeout: limit))
    let enteredID = ["777111", "own.apps.googleusercontent.com"].joined(separator: "-")
    clearAndType(enteredID, into: googleField)
    app.buttons["add-google-id-button"].tap()
    XCTAssertTrue(app.buttons["remove-google-id-\(enteredID)"].waitForExistence(timeout: limit))

    app.buttons["sign-in-ids-cancel-button"].tap()
    XCTAssertTrue(app.buttons["welcome-sign-in-ids-button"].waitForExistence(timeout: limit))

    app.buttons["welcome-sign-in-ids-button"].tap()
    XCTAssertTrue(googleField.waitForExistence(timeout: limit))
    XCTAssertFalse(app.buttons["remove-google-id-\(enteredID)"].exists)
  }

  func testNoIDAndHintAlertsOpenSignInIDs() {
    launch()
    openSettings()
    addGoogleAccount()
    expectAlert(
      "No sign-in ID yet",
      "Rook has no sign-in ID for Google",
      tap: "Use My Own Sign-In IDs"
    )
    XCTAssertTrue(app.navigationBars["Sign-In IDs"].waitForExistence(timeout: limit))

    app.terminate()
    launch(googleIDs: "work", signIns: "cancelled")
    openSettings()
    addGoogleAccount()
    expectAlert("Not Signed In", Self.hint, tap: "Use My Own Sign-In IDs")
    XCTAssertTrue(app.navigationBars["Sign-In IDs"].waitForExistence(timeout: limit))
  }

  func testLockedKeychainPreventsEditingSignInIDs() {
    launch(savedGoogleIDs: "home", isKeychainLocked: true)
    openSettings()
    app.buttons["settings-sign-in-ids-link"].tap()
    XCTAssertTrue(app.staticTexts["Could Not Load Sign-In IDs"].waitForExistence(timeout: limit))
    XCTAssertTrue(app.buttons["sign-in-ids-retry-button"].exists)
    XCTAssertFalse(app.buttons["sign-in-ids-save-button"].isEnabled)
    let homeID = ["123456", "uitest.apps.googleusercontent.com"].joined(separator: "-")
    XCTAssertFalse(app.buttons["remove-google-id-\(homeID)"].exists)
  }

  // MARK: - Relay Address

  private func scrollToElement(_ element: XCUIElement, maxSwipes: Int = 6) {
    for _ in 0..<maxSwipes where !element.exists || !element.isHittable {
      app.swipeUp()
    }
  }

  func testRelayAddressRefusesBadAndUnreachableHostThenSavesHealthyHost() {
    launch(
      relayHost: "relay-a.rook.test",
      healthyRelays: "relay-b.rook.test"
    )
    openSettings()
    app.buttons["settings-sign-in-ids-link"].tap()
    XCTAssertTrue(app.navigationBars["Sign-In IDs"].waitForExistence(timeout: limit))

    let relayField = app.textFields["relay-address-input-field"]
    scrollToElement(relayField)
    XCTAssertTrue(relayField.waitForExistence(timeout: limit))

    // Format refusal disables Save and shows error.
    relayField.tap()
    relayField.typeText("http://relay-b.rook.test")
    let errorLabel = app.staticTexts["relay-address-error"]
    XCTAssertTrue(errorLabel.waitForExistence(timeout: limit))
    XCTAssertFalse(app.buttons["sign-in-ids-save-button"].isEnabled)

    // Unreachable host fails /health check with "No Rook relay answered at this address."
    relayField.tap()
    relayField.press(forDuration: 1.0)
    if app.menuItems["Select All"].waitForExistence(timeout: 2) {
      app.menuItems["Select All"].tap()
      relayField.typeText("down.rook.test")
    } else {
      let deleteString = String(repeating: XCUIKeyboardKey.delete.rawValue, count: 30)
      relayField.typeText(deleteString + "down.rook.test")
    }
    let saveButton = app.buttons["sign-in-ids-save-button"]
    XCTAssertTrue(saveButton.isEnabled)
    saveButton.tap()

    let healthError = app.staticTexts["relay-address-error"]
    XCTAssertTrue(healthError.waitForExistence(timeout: limit))
    XCTAssertTrue(healthError.label.contains("No Rook relay answered at this address."))

    // Healthy host passes /health check and saves.
    relayField.tap()
    let clear = String(repeating: XCUIKeyboardKey.delete.rawValue, count: 20)
    relayField.typeText(clear + "relay-b.rook.test")
    saveButton.tap()
    XCTAssertTrue(app.buttons["settings-sign-in-ids-link"].waitForExistence(timeout: limit))
  }

  func testBuiltInRelayChangeWhileEnrolledShowsReconnectNoticeAndHandlesUnreachableOldRelay() {
    launch(
      relayHost: "relay-new.rook.test",
      enrolledRelay: "relay-old.rook.test",
      healthyRelays: "relay-new.rook.test",
      oldRelayUnreachable: true
    )
    openSettings()

    let notice = app.staticTexts["settings-relay-changed-notice"]
    scrollToElement(notice)
    XCTAssertTrue(notice.waitForExistence(timeout: limit))
    XCTAssertTrue(notice.label.contains("Relay address changed. Reconnect to use the new relay."))

    // Scroll back up to Sign-In IDs and switch to the new built-in relay.
    let signInIDsLink = app.buttons["settings-sign-in-ids-link"]
    for _ in 0..<6 where !signInIDsLink.isHittable {
      app.swipeDown()
    }
    signInIDsLink.tap()
    XCTAssertTrue(app.navigationBars["Sign-In IDs"].waitForExistence(timeout: limit))

    let switchButton = app.buttons["relay-switch-to-built-in-button"]
    scrollToElement(switchButton)
    XCTAssertTrue(switchButton.waitForExistence(timeout: limit))
    switchButton.tap()

    expectAlert(
      "Change relay address?",
      "Push notifications will stop and must be set up again",
      tap: "Change Relay"
    )
    expectAlert(
      "Could Not Reach Old Relay",
      "30 more days",
      tap: "Remove from This iPhone Only"
    )

    // Back in Settings: no longer enrolled, notice is gone.
    XCTAssertTrue(app.buttons["settings-sign-in-ids-link"].waitForExistence(timeout: limit))
    XCTAssertFalse(app.staticTexts["settings-relay-changed-notice"].exists)
  }
}
