import XCTest

@MainActor
final class RookUITests: XCTestCase {
  private var app: XCUIApplication!

  override func setUp() async throws {
    continueAfterFailure = false
    app = XCUIApplication()
    app.launchArguments = ["-UITesting"]
    app.launch()
  }

  /// How long a check waits for the app. A single look at the screen can take over 20 seconds on
  /// GitHub's Macs. A wait ends as soon as its condition holds, so only a failure takes this long.
  private let limit: TimeInterval = 60

  private func waitForInboxReady() {
    let firstRow = app.cells["thread-row-t-inbox-1"]
    XCTAssertTrue(firstRow.waitForExistence(timeout: limit), "Inbox did not load seeded threads")
  }

  // MARK: - Flow 1: Zero-Jump Multi-Select Under Live Background Sync

  func testFlow1MultiSelectStabilityUnderBackgroundSync() {
    waitForInboxReady()

    let avatar1 = app.buttons["thread-avatar-t-inbox-1"]
    let avatar2 = app.buttons["thread-avatar-t-inbox-2"]
    let avatar3 = app.buttons["thread-avatar-t-inbox-3"]
    XCTAssertTrue(avatar1.waitForExistence(timeout: limit))

    avatar1.tap()
    avatar2.tap()
    avatar3.tap()

    XCTAssertTrue(app.staticTexts["3 selected"].waitForExistence(timeout: limit))

    let syncTrigger = app.buttons["uitest-trigger-background-sync"]
    XCTAssertTrue(syncTrigger.waitForExistence(timeout: limit))
    syncTrigger.tap()

    // 2 newer threads inserted at top, unread flipped on t-inbox-1, selection count remains 3
    XCTAssertTrue(app.cells["thread-row-t-sync-new-1"].waitForExistence(timeout: limit))
    XCTAssertTrue(app.staticTexts["3 selected"].exists)
    XCTAssertTrue(app.cells["thread-row-t-inbox-1"].exists)
  }

  // MARK: - Flow 2: Swipe Archive & Configurable Auto-Advance (.older, .newer, .backToList)

  func testFlow2SwipeArchiveAndConfigurableAutoAdvance() {
    waitForInboxReady()

    // 1. Default auto-advance is .older: open t-inbox-2 -> Archive -> advances to t-inbox-3
    app.cells["thread-row-t-inbox-2"].tap()
    assertMessageOpens("Plain Text Update")

    app.buttons["thread-archive-button"].tap()
    assertMessageOpens("Design Review")

    // 2. Switch auto-advance to .newer in Settings
    // Navigate back if compact, or tap settings button
    if !app.buttons["settings-button"].exists {
      app.navigationBars.buttons.element(boundBy: 0).tap()
    }
    openSettings()
    let autoAdvancePicker = app.buttons["settings-auto-advance-picker"]
    XCTAssertTrue(scrollUntilHittable(autoAdvancePicker, direction: .up))
    let settingsDone = app.buttons["settings-done-button"]
    choose(app.buttons["Newer Message"], from: autoAdvancePicker, thenUse: settingsDone)
    settingsDone.tap()

    // Open t-inbox-3 ("Design Review") -> Archive -> advances to .newer (t-inbox-1 "Light Mode Newsletter")
    app.cells["thread-row-t-inbox-3"].tap()
    assertMessageOpens("Design Review")
    app.buttons["thread-archive-button"].tap()
    assertMessageOpens("Light Mode Newsletter")

    // 3. Switch auto-advance to .backToList
    if !app.buttons["settings-button"].exists {
      app.navigationBars.buttons.element(boundBy: 0).tap()
    }
    openSettings()
    XCTAssertTrue(scrollUntilHittable(autoAdvancePicker, direction: .up))
    choose(app.buttons["Back to List"], from: autoAdvancePicker, thenUse: settingsDone)
    settingsDone.tap()

    app.cells["thread-row-t-inbox-1"].tap()
    assertMessageOpens("Light Mode Newsletter")
    app.buttons["thread-archive-button"].tap()
    XCTAssertTrue(app.cells["thread-row-t-inbox-4"].waitForExistence(timeout: limit))

    // 4. Swipe Archive on t-inbox-4
    let row4 = app.cells["thread-row-t-inbox-4"]
    row4.swipeLeft()
    let swipeArchive = app.buttons["Archive"]
    XCTAssertTrue(swipeArchive.waitForExistence(timeout: limit))
    swipeArchive.tap()
    XCTAssertTrue(app.cells["thread-row-t-inbox-4"].waitForNonExistence(timeout: limit))
  }

  // MARK: - Flow 3: Hybrid Search Across Archive & Trash + Move to Inbox

  func testFlow3HybridSearchArchiveTrashAndMoveToInbox() {
    waitForInboxReady()

    let searchField = app.searchFields["Search mail"]
    XCTAssertTrue(searchField.waitForExistence(timeout: limit))
    searchField.tap()
    searchField.typeText("Quarterly")

    let archiveHit = app.cells["thread-row-t-archive-1"]
    XCTAssertTrue(archiveHit.waitForExistence(timeout: limit))
    archiveHit.tap()

    let moveToInboxBtn = app.buttons["thread-move-to-inbox-button"]
    XCTAssertTrue(moveToInboxBtn.waitForExistence(timeout: limit))
    moveToInboxBtn.tap()

    // Navigate back to list if still in detail
    if !app.searchFields["Search mail"].exists {
      app.navigationBars.buttons.element(boundBy: 0).tap()
    }
    XCTAssertTrue(searchField.waitForExistence(timeout: limit))
    searchField.tap()
    if let existingText = searchField.value as? String,
      !existingText.isEmpty && existingText != "Search mail"
    {
      let clearButton = searchField.buttons.firstMatch
      if clearButton.exists {
        clearButton.tap()
      } else {
        let deleteString = String(
          repeating: XCUIKeyboardKey.delete.rawValue,
          count: existingText.count
        )
        searchField.typeText(deleteString)
      }
    }
    searchField.typeText("Receipt")

    let trashHit = app.cells["thread-row-t-trash-1"]
    XCTAssertTrue(trashHit.waitForExistence(timeout: limit))
  }

  // MARK: - Flow 4: Compose, From Picker, Sample Attachment, Draft Save/Reopen & Send

  func testFlow4ComposeFromSwitchAttachDraftAndSend() {
    waitForInboxReady()

    app.buttons["compose-button"].tap()

    let fromPicker = app.buttons["compose-from-picker"]
    XCTAssertTrue(fromPicker.waitForExistence(timeout: limit))
    let workAlias = app.buttons.matching(
      NSPredicate(format: "label CONTAINS 'alice+work@gmail.com'")
    ).firstMatch
    let toField = app.textFields["compose-to-field"]
    choose(workAlias, from: fromPicker, thenUse: toField)
    XCTAssertTrue(fromPickerShowing("alice+work@gmail.com").waitForExistence(timeout: limit))
    toField.tap()
    toField.typeText("recipient@example.com")

    let showBccBtn = app.buttons["compose-show-bcc-button"]
    XCTAssertTrue(showBccBtn.waitForExistence(timeout: limit))
    showBccBtn.tap()
    let bccField = app.textFields["compose-bcc-field"]
    XCTAssertTrue(bccField.waitForExistence(timeout: limit))
    bccField.tap()
    bccField.typeText("bcc-audit@example.com")

    let subjectField = app.textFields["compose-subject-field"]
    subjectField.tap()
    subjectField.typeText("UI Test Draft")

    let bodyEditor = app.textViews["compose-body-editor"]
    bodyEditor.tap()
    bodyEditor.typeText("Draft body content")

    let sampleAttachBtn = app.buttons["compose-attach-sample-button"]
    XCTAssertTrue(scrollUntilHittable(sampleAttachBtn, direction: .up))
    sampleAttachBtn.tap()
    XCTAssertTrue(app.staticTexts["sample-report.pdf"].waitForExistence(timeout: limit))

    // Scroll back to top of Compose form so From picker is hittable after keyboard/attachment scroll,
    // then switch From: across accounts (Gmail -> Outlook.com) to verify cross-account attachment migration.
    XCTAssertTrue(scrollUntilHittable(fromPicker, direction: .down))
    let outlookAccount = app.buttons.matching(
      NSPredicate(format: "label CONTAINS 'bob@outlook.com'")
    ).firstMatch
    choose(outlookAccount, from: fromPicker, thenUse: fromPickerShowing("bob@outlook.com"))
    XCTAssertTrue(scrollUntilHittable(app.staticTexts["sample-report.pdf"], direction: .up))

    let folderSwitcher = app.buttons["folder-switcher-menu"]
    choose(
      app.buttons["compose-save-close-button"],
      from: app.buttons["compose-close-menu"],
      thenUse: folderSwitcher
    )

    // Switch to Drafts folder and reopen draft
    let draftText = app.staticTexts["UI Test Draft"]
    choose(app.buttons["Drafts"], from: folderSwitcher, thenUse: draftText)
    draftText.tap()

    // Verify Bcc recipient persisted across draft save/reopen
    let reopenedBcc = app.textFields["compose-bcc-field"]
    XCTAssertTrue(reopenedBcc.waitForExistence(timeout: limit))
    XCTAssertEqual(reopenedBcc.value as? String, "bcc-audit@example.com")

    let sendBtn = app.buttons["compose-send-button"]
    XCTAssertTrue(sendBtn.waitForExistence(timeout: limit))
    XCTAssertTrue(sendBtn.isEnabled)
    sendBtn.tap()

    XCTAssertTrue(sendBtn.waitForNonExistence(timeout: limit))
    XCTAssertTrue(app.staticTexts["UI Test Draft"].waitForNonExistence(timeout: limit))
  }

  // MARK: - Flow 5: HTML Dark Mode, Light Mode Toggle & Remote Image Banner Override

  func testFlow5DarkModeToggleAndRemoteImageOverride() {
    waitForInboxReady()

    app.cells["thread-row-t-inbox-1"].tap()

    let lightModeBtn = app.buttons["toggle-light-mode-button"]
    XCTAssertTrue(lightModeBtn.waitForExistence(timeout: limit))
    lightModeBtn.tap()

    // Toggling switches button label to "View in Dark Mode"
    XCTAssertTrue(app.buttons["View in Dark Mode"].waitForExistence(timeout: limit))

    // Remote image banner override is shown because 1x1 tracking pixel was blocked
    let loadRemoteBtn = app.buttons["load-remote-images-button"]
    XCTAssertTrue(loadRemoteBtn.waitForExistence(timeout: limit))
    loadRemoteBtn.tap()

    // After overriding for this message, the banner disappears
    XCTAssertTrue(loadRemoteBtn.waitForNonExistence(timeout: limit))
  }

  // MARK: - Flow 6: Full Message Load Failure & Retry

  func testFlow6FailedMessageLoadShowsReasonAndRetries() {
    waitForInboxReady()

    app.cells["thread-row-t-inbox-6"].tap()

    let retryButton = app.buttons["thread-retry-load-button"]
    XCTAssertTrue(retryButton.waitForExistence(timeout: limit))
    let reason = app.staticTexts.matching(
      NSPredicate(format: "label CONTAINS 'HTTP 500'")
    ).firstMatch
    XCTAssertTrue(reason.exists)

    retryButton.tap()

    let fullBody = app.webViews.staticTexts.matching(
      NSPredicate(format: "label CONTAINS 'full itinerary follows'")
    ).firstMatch
    XCTAssertTrue(
      fullBody.waitForExistence(timeout: limit),
      "The retry did not show the full message: \(app.debugDescription)"
    )
    XCTAssertFalse(retryButton.exists)
  }

  // MARK: - Flow 7: Bark Push Settings

  func testFlow7BarkPushSettingsRenderAndGenerateKey() {
    waitForInboxReady()
    openSettings()

    // Listed top to bottom, so each one is reached by scrolling further down.
    let controls = [
      app.secureTextFields["settings-enroll-secret-field"],
      app.buttons["settings-bark-add-button"],
      app.secureTextFields["settings-bark-e2ee-key-field"],
      app.buttons["settings-bark-e2ee-reveal-toggle"],
      app.buttons["settings-bark-generate-key-button"],
      app.buttons["settings-bark-delivery-picker"],
      app.buttons["settings-bark-save-button"],
      app.buttons["settings-bark-test-button"],
    ]
    for control in controls {
      XCTAssertTrue(scrollUntilHittable(control, direction: .up), "\(control) is not reachable")
      // Checked while on screen, because the list drops rows that scroll away.
      if control.identifier == "settings-bark-add-button" {
        XCTAssertFalse(control.isEnabled, "No address yet")
        XCTAssertTrue(app.staticTexts["Save Bark Settings first to get the address."].exists)
      }
    }
    XCTAssertFalse(app.buttons["settings-bark-save-button"].isEnabled, "No key yet")
    XCTAssertFalse(app.buttons["settings-bark-test-button"].isEnabled, "Not enrolled")

    let generate = app.buttons["settings-bark-generate-key-button"]
    XCTAssertTrue(scrollUntilHittable(generate, direction: .down))
    generate.tap()

    let revealedKey = app.textFields["settings-bark-e2ee-key-field"]
    XCTAssertTrue(revealedKey.waitForExistence(timeout: limit))
    let unsavedKey = revealedKey.value as? String
    XCTAssertEqual(unsavedKey?.count, 32)
    XCTAssertTrue(app.staticTexts["Not saved yet"].exists)

    // Settings disappears while another screen covers it. The unsaved key must still be there.
    let licences = app.buttons["settings-licences-link"]
    XCTAssertTrue(scrollUntilHittable(licences, direction: .up, maxSwipes: 8))
    licences.tap()
    let licencesBar = app.navigationBars["Licences"]
    XCTAssertTrue(licencesBar.waitForExistence(timeout: limit))
    licencesBar.buttons.element(boundBy: 0).tap()
    XCTAssertTrue(licencesBar.waitForNonExistence(timeout: limit))
    XCTAssertTrue(scrollUntilHittable(revealedKey, direction: .down, maxSwipes: 8))
    XCTAssertEqual(revealedKey.value as? String, unsavedKey)
  }

  // MARK: - Flow 8: App Version & Licences

  func testFlow8AboutShowsVersionAndLicences() {
    waitForInboxReady()
    openSettings()

    let licences = app.buttons["settings-licences-link"]
    XCTAssertTrue(scrollUntilHittable(licences, direction: .up, maxSwipes: 8))
    let version = app.staticTexts["settings-version"]
    XCTAssertTrue(version.exists)
    XCTAssertNotNil(version.label.wholeMatch(of: /Version \d+(\.\d+)*/), version.label)

    licences.tap()
    XCTAssertTrue(app.navigationBars["Licences"].waitForExistence(timeout: limit))
    XCTAssertTrue(app.staticTexts["GRDB.swift"].waitForExistence(timeout: limit))
    let swiftSoupCopyright = app.staticTexts.matching(
      NSPredicate(format: "label CONTAINS 'Nabil Chatbi'")
    ).firstMatch
    for _ in 0..<5 {
      if swiftSoupCopyright.waitForExistence(timeout: 1) { break }
      app.swipeUp(velocity: .slow)
    }
    XCTAssertTrue(swiftSoupCopyright.waitForExistence(timeout: limit))

    app.navigationBars["Licences"].buttons.element(boundBy: 0).tap()
    XCTAssertTrue(licences.waitForExistence(timeout: limit))
  }

  private func openSettings(line: UInt = #line) {
    let settingsButton = app.buttons["settings-button"]
    assertBecomesHittable(settingsButton, "Settings button did not become hittable", line: line)
    settingsButton.tap()
    XCTAssertTrue(
      app.buttons["settings-done-button"].waitForExistence(timeout: limit),
      line: line
    )
  }

  /// Checks the subject inside the opened message, because the list shows the same subjects.
  private func assertMessageOpens(_ subject: String, line: UInt = #line) {
    let openSubject = app.staticTexts.matching(identifier: "thread-detail-subject")
      .matching(NSPredicate(format: "label == %@", subject)).firstMatch
    XCTAssertTrue(
      openSubject.waitForExistence(timeout: limit),
      "'\(subject)' did not open: \(app.debugDescription)",
      line: line
    )
  }

  private func fromPickerShowing(_ address: String) -> XCUIElement {
    app.buttons.matching(identifier: "compose-from-picker")
      .matching(NSPredicate(format: "label CONTAINS %@", address)).firstMatch
  }

  /// Opens a menu and chooses an option, then waits until `next` can be tapped, which an open menu
  /// prevents.
  private func choose(
    _ option: XCUIElement,
    from menu: XCUIElement,
    thenUse next: XCUIElement,
    line: UInt = #line
  ) {
    menu.tap()
    assertBecomesHittable(option, "The menu did not offer the option", line: line)
    option.tap()
    assertBecomesHittable(next, "The next element could not be used after the choice", line: line)
  }

  private func assertBecomesHittable(_ element: XCUIElement, _ problem: String, line: UInt) {
    let hittable = XCTNSPredicateExpectation(
      predicate: NSPredicate(format: "exists == true AND hittable == true"),
      object: element
    )
    let result = XCTWaiter.wait(for: [hittable], timeout: limit)
    XCTAssertEqual(result, .completed, "\(problem): \(app.debugDescription)", line: line)
  }

  private enum ScrollDirection {
    case up
    case down
  }

  private func scrollUntilHittable(
    _ element: XCUIElement,
    direction: ScrollDirection,
    maxSwipes: Int = 5
  ) -> Bool {
    if element.waitForExistence(timeout: 2), element.isHittable {
      return true
    }
    let collectionCount = app.collectionViews.count
    let container: XCUIElement =
      collectionCount > 0
      ? app.collectionViews.element(boundBy: collectionCount - 1)
      : app!
    for _ in 0..<maxSwipes {
      switch direction {
      case .up:
        container.swipeUp()
      case .down:
        container.swipeDown()
      }
      if element.waitForExistence(timeout: 1), element.isHittable {
        return true
      }
    }
    return element.exists && element.isHittable
  }
}
