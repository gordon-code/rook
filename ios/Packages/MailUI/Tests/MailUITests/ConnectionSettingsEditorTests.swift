import Foundation
import MailCore
import XCTest

@testable import MailUI

@MainActor
final class ConnectionSettingsEditorTests: XCTestCase {
  private var defaults: UserDefaults!
  private var suiteName: String!

  private static func googleID(_ number: Int) -> String {
    ["\(100_000 + number)", "editor.apps.googleusercontent.com"].joined(separator: "-")
  }

  private let builtInGoogle = googleID(1)
  private let ownGoogle1 = googleID(2)
  private let ownGoogle2 = googleID(3)
  private let builtInMicrosoft = "a1b2c3d4-0000-4000-8000-00000000abcd"
  private let ownMicrosoft = "b2c3d4e5-0000-4000-8000-00000000bcde"

  override func setUp() async throws {
    try await super.setUp()
    suiteName = "ConnectionSettingsEditorTests.\(UUID().uuidString)"
    defaults = UserDefaults(suiteName: suiteName)
  }

  override func tearDown() async throws {
    defaults.removePersistentDomain(forName: suiteName)
    try await super.tearDown()
  }

  private func builtIn(
    google: String = "",
    microsoft: String = ""
  ) -> BuiltInConnectionSettings {
    BuiltInConnectionSettings(infoDictionary: [
      "GOOGLE_IOS_CLIENT_IDS": google,
      "MICROSOFT_IOS_CLIENT_ID": microsoft,
    ])
  }

  func testBuiltInGoogleIDsAreMarkedAndCannotBeRemoved() throws {
    let snapshot = ConnectionSettingsSnapshot(
      builtIn: builtIn(google: "home=\(builtInGoogle)"),
      saved: SavedConnectionSettings(googleIDs: [
        try GoogleSignInID(builtInGoogle, name: "overridden"),
        try GoogleSignInID(ownGoogle1, name: "work"),
        try GoogleSignInID(ownGoogle1, name: "duplicate"),
      ]),
      hasAccounts: true,
      logins: [
        AccountLoginID(
          email: "alice@example.com",
          provider: .gmail,
          clientID: LoginClientID(id: builtInGoogle, isRefused: false)
        )
      ]
    )
    let editor = ConnectionSettingsEditor(snapshot: snapshot)

    XCTAssertEqual(editor.googleRows.map(\.id), [ownGoogle1, builtInGoogle])
    XCTAssertEqual(editor.googleRows.map(\.isBuiltIn), [false, true])
    XCTAssertEqual(editor.googleRows.map(\.name), ["work", "home"])
    XCTAssertEqual(editor.googleRows[1].usedBy, ["alice@example.com"])

    // Attempting to remove a built-in ID does nothing.
    editor.requestRemoveGoogleID(builtInGoogle)
    XCTAssertNil(editor.pendingRemoval)
    XCTAssertEqual(editor.googleRows.map(\.id), [ownGoogle1, builtInGoogle])
  }

  func testValidationRefusesBadValuesSecretsAndDuplicates() throws {
    let snapshot = ConnectionSettingsSnapshot(
      builtIn: builtIn(google: "home=\(builtInGoogle)", microsoft: builtInMicrosoft),
      saved: SavedConnectionSettings(googleIDs: [try GoogleSignInID(ownGoogle1)]),
      hasAccounts: false,
      logins: []
    )
    let editor = ConnectionSettingsEditor(snapshot: snapshot)
    XCTAssertTrue(editor.canSave)

    // Pasted client secret in Google field
    editor.newGoogleIDText = ["GOCSPX", "notarealclientsecret"].joined(separator: "-")
    XCTAssertEqual(editor.googleInputError, ConnectionValueError.clientSecret.localizedDescription)
    XCTAssertFalse(editor.canAddGoogleID)
    XCTAssertFalse(editor.canSave)
    XCTAssertFalse(editor.save(to: defaults))
    XCTAssertEqual(SavedConnectionSettings.load(from: defaults), SavedConnectionSettings())

    // Microsoft ID in Google field
    editor.newGoogleIDText = ownMicrosoft
    XCTAssertEqual(
      editor.googleInputError,
      ConnectionValueError.microsoftIDInWrongField.localizedDescription
    )
    XCTAssertFalse(editor.canSave)

    // Duplicate of built-in Google ID
    editor.newGoogleIDText = builtInGoogle.uppercased()
    XCTAssertEqual(editor.googleInputError, "This sign-in ID is already listed.")
    XCTAssertFalse(editor.canSave)

    // Duplicate of already-entered Google ID
    editor.newGoogleIDText = ownGoogle1
    XCTAssertEqual(editor.googleInputError, "This sign-in ID is already listed.")
    XCTAssertFalse(editor.canSave)

    // Name without ID
    editor.newGoogleIDText = ""
    editor.newGoogleNameText = "work"
    XCTAssertEqual(editor.googleInputError, ConnectionValueError.empty.localizedDescription)
    XCTAssertFalse(editor.canSave)

    // Valid ID with invalid name
    editor.newGoogleIDText = ownGoogle2
    editor.newGoogleNameText = "me@example.com"
    XCTAssertEqual(editor.googleInputError, ConnectionValueError.invalidName.localizedDescription)
    XCTAssertFalse(editor.canSave)

    // Clear Google inputs; now check Microsoft field
    editor.newGoogleIDText = ""
    editor.newGoogleNameText = ""
    XCTAssertTrue(editor.canSave)

    editor.microsoftIDText = ["GOCSPX", "notarealclientsecret"].joined(separator: "-")
    XCTAssertEqual(editor.microsoftError, ConnectionValueError.clientSecret.localizedDescription)
    XCTAssertFalse(editor.canSave)

    editor.microsoftIDText = ownGoogle2
    XCTAssertEqual(
      editor.microsoftError,
      ConnectionValueError.googleIDInWrongField.localizedDescription
    )
    XCTAssertFalse(editor.canSave)

    editor.microsoftIDText = builtInMicrosoft.uppercased()
    XCTAssertEqual(editor.microsoftError, "This sign-in ID is already listed.")
    XCTAssertFalse(editor.canSave)
    XCTAssertFalse(editor.save(to: defaults))
    XCTAssertEqual(SavedConnectionSettings.load(from: defaults), SavedConnectionSettings())
  }

  func testAddingAndSavingPreservesRelayAddressAndIncludesPendingGoogleID() throws {
    var existing = SavedConnectionSettings(relayAddress: try RelayAddress("relay.rook.test"))
    existing.save(to: defaults)

    let snapshot = ConnectionSettingsSnapshot(
      builtIn: builtIn(),
      saved: SavedConnectionSettings.load(from: defaults),
      hasAccounts: false,
      logins: []
    )
    let editor = ConnectionSettingsEditor(snapshot: snapshot)

    // Add one via Add button, leave a second valid one in the field when tapping Save.
    editor.newGoogleIDText = ownGoogle1
    editor.newGoogleNameText = "personal"
    XCTAssertTrue(editor.canAddGoogleID)
    editor.addPendingGoogleID()
    XCTAssertEqual(editor.newGoogleIDText, "")
    XCTAssertEqual(editor.newGoogleNameText, "")

    editor.newGoogleIDText = ownGoogle2
    editor.microsoftIDText = ownMicrosoft
    XCTAssertTrue(editor.canSave)
    XCTAssertTrue(editor.save(to: defaults))

    let reloaded = SavedConnectionSettings.load(from: defaults)
    XCTAssertEqual(reloaded.googleIDs.map(\.id), [ownGoogle1, ownGoogle2])
    XCTAssertEqual(reloaded.googleIDs.map(\.name), ["personal", nil])
    XCTAssertEqual(reloaded.microsoftID?.id, ownMicrosoft)
    XCTAssertEqual(reloaded.relayAddress?.host, "relay.rook.test")
  }

  func testRemovingUsedGoogleIDRequiresConfirmationNamingAccount() throws {
    let snapshot = ConnectionSettingsSnapshot(
      builtIn: builtIn(),
      saved: SavedConnectionSettings(googleIDs: [
        try GoogleSignInID(ownGoogle1, name: "used"),
        try GoogleSignInID(ownGoogle2, name: "unused"),
      ]),
      hasAccounts: true,
      logins: [
        AccountLoginID(
          email: "alice@example.com",
          provider: .gmail,
          clientID: LoginClientID(id: ownGoogle1, isRefused: false)
        )
      ]
    )
    let editor = ConnectionSettingsEditor(snapshot: snapshot)

    // Unused ID removes immediately without confirmation.
    editor.requestRemoveGoogleID(ownGoogle2)
    XCTAssertNil(editor.pendingRemoval)
    XCTAssertEqual(editor.googleRows.map(\.id), [ownGoogle1])

    // Used ID asks for confirmation naming the account.
    editor.requestRemoveGoogleID(ownGoogle1)
    XCTAssertEqual(
      editor.pendingRemoval,
      .googleID(id: ownGoogle1, usedBy: ["alice@example.com"])
    )
    XCTAssertEqual(
      editor.pendingRemoval?.message,
      "alice@example.com uses this ID and will keep working with it. New sign-ins won't offer it."
    )
    XCTAssertEqual(
      ConnectionSettingsEditor.RemovalConfirmation
        .googleID(id: ownGoogle1, usedBy: ["alice@example.com", "carol@example.com"]).message,
      "alice@example.com and carol@example.com use this ID and will keep working with it. New sign-ins won't offer it."
    )
    XCTAssertEqual(editor.googleRows.map(\.id), [ownGoogle1])

    editor.confirmPendingGoogleRemoval()
    XCTAssertNil(editor.pendingRemoval)
    XCTAssertEqual(editor.googleRows, [])
  }

  func testMicrosoftUseBuiltInAndRemovalConfirmation() throws {
    var saved = SavedConnectionSettings(microsoftID: try MicrosoftSignInID(ownMicrosoft))
    saved.save(to: defaults)

    let snapshot = ConnectionSettingsSnapshot(
      builtIn: builtIn(microsoft: builtInMicrosoft),
      saved: SavedConnectionSettings.load(from: defaults),
      hasAccounts: true,
      logins: [
        AccountLoginID(
          email: "bob@example.com",
          provider: .graph,
          clientID: LoginClientID(id: ownMicrosoft, isRefused: false)
        )
      ]
    )
    let editor = ConnectionSettingsEditor(snapshot: snapshot)
    XCTAssertTrue(editor.canUseBuiltInMicrosoft)

    // Saving without changing the in-use custom Microsoft ID does not ask for confirmation.
    XCTAssertTrue(editor.save(to: defaults))
    XCTAssertNil(editor.pendingRemoval)

    editor.useBuiltInMicrosoftID()
    XCTAssertEqual(editor.microsoftIDText, "")
    XCTAssertFalse(editor.canUseBuiltInMicrosoft)

    // First save asks for confirmation because bob@example.com uses the old custom Microsoft ID.
    XCTAssertFalse(editor.save(to: defaults))
    XCTAssertEqual(editor.pendingRemoval, .microsoftID(usedBy: ["bob@example.com"]))
    XCTAssertEqual(SavedConnectionSettings.load(from: defaults).microsoftID?.id, ownMicrosoft)

    // Confirmed save clears the custom Microsoft ID so the built-in one takes effect.
    XCTAssertTrue(editor.save(to: defaults, confirmedMicrosoftRemoval: true))
    XCTAssertNil(SavedConnectionSettings.load(from: defaults).microsoftID)

    // Replacing an in-use custom Microsoft ID with a different custom ID also asks for confirmation.
    let otherMicrosoft = "c3d4e5f6-0000-4000-8000-00000000cdef"
    var replaceSaved = SavedConnectionSettings(microsoftID: try MicrosoftSignInID(ownMicrosoft))
    replaceSaved.save(to: defaults)
    let replaceEditor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtIn(microsoft: builtInMicrosoft),
        saved: SavedConnectionSettings.load(from: defaults),
        hasAccounts: true,
        logins: [
          AccountLoginID(
            email: "bob@example.com",
            provider: .graph,
            clientID: LoginClientID(id: ownMicrosoft, isRefused: false)
          )
        ]
      )
    )
    replaceEditor.microsoftIDText = otherMicrosoft
    XCTAssertFalse(replaceEditor.save(to: defaults))
    XCTAssertEqual(replaceEditor.pendingRemoval, .microsoftID(usedBy: ["bob@example.com"]))
    XCTAssertTrue(replaceEditor.save(to: defaults, confirmedMicrosoftRemoval: true))
    XCTAssertEqual(SavedConnectionSettings.load(from: defaults).microsoftID?.id, otherMicrosoft)

    // Clearing an unused custom Microsoft ID saves immediately without confirmation.
    var unusedSaved = SavedConnectionSettings(microsoftID: try MicrosoftSignInID(ownMicrosoft))
    unusedSaved.save(to: defaults)
    let unusedEditor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtIn(microsoft: builtInMicrosoft),
        saved: SavedConnectionSettings.load(from: defaults),
        hasAccounts: true,
        logins: []
      )
    )
    unusedEditor.useBuiltInMicrosoftID()
    XCTAssertTrue(unusedEditor.save(to: defaults))
    XCTAssertNil(unusedEditor.pendingRemoval)
    XCTAssertNil(SavedConnectionSettings.load(from: defaults).microsoftID)

    // A saved Microsoft ID that matches the built-in one opens clean and saves without prompting.
    let sameAsBuiltIn = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtIn(microsoft: builtInMicrosoft),
        saved: SavedConnectionSettings(microsoftID: try MicrosoftSignInID(builtInMicrosoft)),
        hasAccounts: true,
        logins: [
          AccountLoginID(
            email: "bob@example.com",
            provider: .graph,
            clientID: LoginClientID(id: builtInMicrosoft, isRefused: false)
          )
        ]
      )
    )
    XCTAssertEqual(sameAsBuiltIn.microsoftIDText, "")
    XCTAssertTrue(sameAsBuiltIn.canSave)
    XCTAssertTrue(sameAsBuiltIn.save(to: defaults))
    XCTAssertNil(sameAsBuiltIn.pendingRemoval)

    // Without a built-in Microsoft ID, "Use built-in" is never offered.
    let noBuiltIn = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtIn(),
        saved: SavedConnectionSettings(),
        hasAccounts: false,
        logins: []
      )
    )
    noBuiltIn.microsoftIDText = ownMicrosoft
    XCTAssertFalse(noBuiltIn.canUseBuiltInMicrosoft)
  }

  func testUnreadableSettingsWarningClearsAfterSave() throws {
    defaults.set(Data("not json".utf8), forKey: "com.rookmail.Rook.connectionSettings.v1")
    let loaded = SavedConnectionSettings.load(from: defaults)
    XCTAssertTrue(loaded.hasUnreadableValues)

    let editor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtIn(),
        saved: loaded,
        hasAccounts: false,
        logins: []
      )
    )
    XCTAssertTrue(editor.hasUnreadableValues)
    XCTAssertTrue(editor.save(to: defaults))
    XCTAssertFalse(editor.hasUnreadableValues)
    XCTAssertFalse(SavedConnectionSettings.load(from: defaults).hasUnreadableValues)
  }

  func testInvisibleOnlyInputCountsAsEmpty() throws {
    let editor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtIn(microsoft: builtInMicrosoft),
        saved: SavedConnectionSettings(),
        hasAccounts: false,
        logins: []
      )
    )

    for invisible in ["\u{200B}", "\u{FEFF}", "\u{200E}", "\u{00AD}", " \u{FEFF}\n\u{200B} "] {
      editor.newGoogleIDText = invisible
      editor.newGoogleNameText = invisible
      XCTAssertEqual(editor.googleInputValidation, .empty, invisible)
      XCTAssertNil(editor.googleInputError)
      XCTAssertFalse(editor.canAddGoogleID)

      editor.microsoftIDText = invisible
      XCTAssertEqual(editor.microsoftValidation, .empty, invisible)
      XCTAssertNil(editor.microsoftError)
      XCTAssertFalse(editor.canUseBuiltInMicrosoft)
      XCTAssertTrue(editor.canSave)
    }

    // Leading/trailing invisible characters on a valid name are trimmed cleanly.
    editor.newGoogleIDText = "\u{FEFF}\(ownGoogle1)\u{200B}"
    editor.newGoogleNameText = "\u{200E}home\u{FEFF}"
    editor.microsoftIDText = ""
    XCTAssertTrue(editor.canAddGoogleID)
    editor.addPendingGoogleID()
    XCTAssertEqual(editor.googleRows.first?.id, ownGoogle1)
    XCTAssertEqual(editor.googleRows.first?.name, "home")
  }

  func testPendingGoogleIDIsSavedAfterConfirmingMicrosoftRemoval() throws {
    var saved = SavedConnectionSettings(microsoftID: try MicrosoftSignInID(ownMicrosoft))
    saved.save(to: defaults)

    let editor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtIn(microsoft: builtInMicrosoft),
        saved: SavedConnectionSettings.load(from: defaults),
        hasAccounts: true,
        logins: [
          AccountLoginID(
            email: "bob@example.com",
            provider: .graph,
            clientID: LoginClientID(id: ownMicrosoft, isRefused: false)
          )
        ]
      )
    )

    editor.newGoogleIDText = ownGoogle1
    editor.newGoogleNameText = "pending"
    editor.useBuiltInMicrosoftID()

    // First save pauses for Microsoft removal confirmation and persists neither change.
    XCTAssertFalse(editor.save(to: defaults))
    XCTAssertEqual(editor.pendingRemoval, .microsoftID(usedBy: ["bob@example.com"]))
    let unchanged = SavedConnectionSettings.load(from: defaults)
    XCTAssertEqual(unchanged.googleIDs, [])
    XCTAssertEqual(unchanged.microsoftID?.id, ownMicrosoft)

    // Confirming persists both the cleared Microsoft ID and the pending Google ID.
    XCTAssertTrue(editor.save(to: defaults, confirmedMicrosoftRemoval: true))
    let updated = SavedConnectionSettings.load(from: defaults)
    XCTAssertEqual(updated.googleIDs.map(\.id), [ownGoogle1])
    XCTAssertEqual(updated.googleIDs.map(\.name), ["pending"])
    XCTAssertNil(updated.microsoftID)
  }

  func testRefusedLoginMarksRowAsRefused() throws {
    let editor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtIn(google: "home=\(builtInGoogle)", microsoft: builtInMicrosoft),
        saved: SavedConnectionSettings(googleIDs: [try GoogleSignInID(ownGoogle1, name: "own")]),
        hasAccounts: true,
        logins: [
          AccountLoginID(
            email: "alice@example.com",
            provider: .gmail,
            clientID: LoginClientID(id: ownGoogle1, isRefused: true)
          ),
          AccountLoginID(
            email: "bob@example.com",
            provider: .graph,
            clientID: LoginClientID(id: builtInMicrosoft, isRefused: true)
          ),
        ]
      )
    )

    XCTAssertEqual(editor.googleRows.first?.isRefused, true)
    XCTAssertEqual(editor.googleRows.first?.usedBy, ["alice@example.com"])
    XCTAssertEqual(editor.googleRows.last?.isRefused, false)
    XCTAssertEqual(editor.builtInMicrosoftOption?.isRefused, true)
    XCTAssertEqual(editor.builtInMicrosoftOption?.usedBy, ["bob@example.com"])
  }

  // MARK: - Relay Address

  private func builtInWithRelay(
    _ host: String? = nil
  ) -> BuiltInConnectionSettings {
    BuiltInConnectionSettings(infoDictionary: host.map { ["WORKER_HOST": $0] } ?? [:])
  }

  func testRelayValidationRefusesBadHostsAndChecksHealthBeforeSaving() async throws {
    let editor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtInWithRelay("relay-a.rook.test"),
        saved: SavedConnectionSettings(),
        hasAccounts: false,
        logins: []
      )
    )

    editor.relayAddressText = "http://relay-b.rook.test"
    XCTAssertEqual(editor.relayError, ConnectionValueError.unencryptedRelay.localizedDescription)
    XCTAssertFalse(editor.canSave)

    editor.relayAddressText = "relay-b.rook.test"
    XCTAssertNil(editor.relayError)
    XCTAssertTrue(editor.canSave)

    // Unhealthy relay fails health check and does not save.
    let failingActions = RelaySwitchActions(
      onCheckHealth: { _ in throw URLError(.cannotFindHost) }
    )
    let savedUnhealthy = await editor.save(to: defaults, relayActions: failingActions)
    XCTAssertFalse(savedUnhealthy)
    XCTAssertEqual(editor.relayError, "No Rook relay answered at this address.")
    XCTAssertNil(SavedConnectionSettings.load(from: defaults).relayAddress)

    // Editing text clears the health error; healthy relay prepares & saves.
    editor.relayAddressText = "https://RELAY-B.ROOK.TEST/"
    XCTAssertNil(editor.relayHealthError)
    var events: [String] = []
    let healthyActions = RelaySwitchActions(
      onCheckHealth: { host in
        await MainActor.run { events.append("health:\(host)") }
      },
      onPrepareRelayChange: { host in
        await MainActor.run { events.append("prepare:\(host ?? "nil")") }
      }
    )
    let savedHealthy = await editor.save(to: defaults, relayActions: healthyActions)
    XCTAssertTrue(savedHealthy)
    XCTAssertEqual(events, ["health:relay-b.rook.test", "prepare:relay-b.rook.test"])
    XCTAssertEqual(
      SavedConnectionSettings.load(from: defaults).relayAddress?.host,
      "relay-b.rook.test"
    )
  }

  func testRelayChangeBlockedWhileFlowIsRunning() async throws {
    let editor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtInWithRelay("relay-a.rook.test"),
        saved: SavedConnectionSettings(),
        hasAccounts: false,
        logins: []
      )
    )
    editor.relayAddressText = "relay-b.rook.test"

    var healthCalled = false
    let busyActions = RelaySwitchActions(
      isFlowRunning: { true },
      onCheckHealth: { _ in
        await MainActor.run { healthCalled = true }
      }
    )
    let saved = await editor.save(to: defaults, relayActions: busyActions)
    XCTAssertFalse(saved)
    XCTAssertFalse(healthCalled)
    XCTAssertNotNil(editor.relayError)
    XCTAssertNil(SavedConnectionSettings.load(from: defaults).relayAddress)
  }

  func testRelaySwitchWhileEnrolledConfirmsUnregistersThenSavesInOrder() async throws {
    let editor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtInWithRelay("relay-a.rook.test"),
        saved: SavedConnectionSettings(),
        hasAccounts: true,
        logins: [],
        enrolledRelayHost: "relay-a.rook.test"
      )
    )
    editor.relayAddressText = "relay-b.rook.test"

    var steps: [String] = []
    let suite = self.suiteName!
    let actions = RelaySwitchActions(
      onCheckHealth: { host in
        await MainActor.run { steps.append("health:\(host)") }
      },
      onUnregisterOldRelay: {
        await MainActor.run {
          // New address must NOT be saved before unregistering the old relay.
          let currentDefaults = UserDefaults(suiteName: suite)!
          XCTAssertNil(SavedConnectionSettings.load(from: currentDefaults).relayAddress)
          steps.append("unregister")
        }
      }
    )

    // First tap checks health and asks for confirmation without unregistering or saving.
    let firstSave = await editor.save(to: defaults, relayActions: actions)
    XCTAssertFalse(firstSave)
    XCTAssertEqual(steps, ["health:relay-b.rook.test"])
    XCTAssertEqual(editor.pendingRelaySwitch?.oldHost, "relay-a.rook.test")
    XCTAssertEqual(editor.pendingRelaySwitch?.newHost, "relay-b.rook.test")
    XCTAssertNil(SavedConnectionSettings.load(from: defaults).relayAddress)

    // Confirmed tap unregisters old relay and then saves the new address.
    let confirmedSave = await editor.save(
      to: defaults,
      relayActions: actions,
      confirmedRelaySwitch: true
    )
    XCTAssertTrue(confirmedSave)
    XCTAssertEqual(steps, ["health:relay-b.rook.test", "health:relay-b.rook.test", "unregister"])
    XCTAssertNil(editor.enrolledRelayHost)
    XCTAssertEqual(
      SavedConnectionSettings.load(from: defaults).relayAddress?.host,
      "relay-b.rook.test"
    )
  }

  func testRelaySwitchWhenOldRelayUnreachableOffersRetryAndLocalForget() async throws {
    let editor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtInWithRelay("relay-a.rook.test"),
        saved: SavedConnectionSettings(),
        hasAccounts: true,
        logins: [],
        enrolledRelayHost: "relay-a.rook.test"
      )
    )
    editor.relayAddressText = "relay-b.rook.test"

    var forgotLocally = false
    let suite = self.suiteName!
    let actions = RelaySwitchActions(
      onCheckHealth: { _ in },
      onUnregisterOldRelay: { throw URLError(.cannotConnectToHost) },
      onForgetOldRelayLocally: {
        await MainActor.run {
          let currentDefaults = UserDefaults(suiteName: suite)!
          XCTAssertNil(SavedConnectionSettings.load(from: currentDefaults).relayAddress)
          forgotLocally = true
        }
      }
    )

    // Confirmed switch fails because old relay is unreachable: nothing cleared, nothing saved.
    let confirmed = await editor.save(
      to: defaults,
      relayActions: actions,
      confirmedRelaySwitch: true
    )
    XCTAssertFalse(confirmed)
    XCTAssertNotNil(editor.unreachableOldRelay)
    XCTAssertTrue(editor.unreachableOldRelay?.message.contains("30 more days") == true)
    XCTAssertEqual(editor.enrolledRelayHost, "relay-a.rook.test")
    XCTAssertNil(SavedConnectionSettings.load(from: defaults).relayAddress)

    // Choosing "Remove from This iPhone Only" forgets locally and saves the new address.
    let forced = await editor.forgetOldRelayLocallyAndSave(to: defaults, relayActions: actions)
    XCTAssertTrue(forced)
    XCTAssertTrue(forgotLocally)
    XCTAssertNil(editor.enrolledRelayHost)
    XCTAssertNil(editor.unreachableOldRelay)
    XCTAssertEqual(
      SavedConnectionSettings.load(from: defaults).relayAddress?.host,
      "relay-b.rook.test"
    )
  }

  func testBuiltInRelayUpdateWhileEnrolledDoesNotAutoSwitchAndOffersReconnect() async throws {
    let editor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtInWithRelay("relay-new.rook.test"),
        saved: SavedConnectionSettings(),
        hasAccounts: true,
        logins: [],
        enrolledRelayHost: "relay-old.rook.test"
      )
    )

    XCTAssertTrue(editor.hasBuiltInRelayUpdate)
    XCTAssertFalse(editor.isRelayChanging, "Saving unrelated IDs must not switch relay")

    // Saving an unrelated Google ID succeeds without touching the relay enrollment.
    editor.newGoogleIDText = ownGoogle1
    var healthCalled = false
    let actions = RelaySwitchActions(
      onCheckHealth: { _ in await MainActor.run { healthCalled = true } }
    )
    let savedID = await editor.save(to: defaults, relayActions: actions)
    XCTAssertTrue(savedID)
    XCTAssertFalse(healthCalled)
    XCTAssertEqual(editor.enrolledRelayHost, "relay-old.rook.test")

    // Requesting reconnect while another field is invalid does not arm wantsReconnectToBuiltIn.
    editor.newGoogleIDText = "not-a-valid-google-id"
    XCTAssertFalse(editor.canSave)
    editor.requestReconnectToBuiltInRelay()
    XCTAssertFalse(editor.isRelayChanging)
    editor.newGoogleIDText = ""
    XCTAssertTrue(editor.canSave)

    // A failed /health during built-in reconnect disarms wantsReconnectToBuiltIn so a later
    // unrelated sign-in ID save succeeds without re-attempting the relay switch.
    let failingHealthActions = RelaySwitchActions(
      onCheckHealth: { _ in throw URLError(.cannotConnectToHost) }
    )
    editor.requestReconnectToBuiltInRelay()
    XCTAssertTrue(editor.isRelayChanging)
    let failedReconnect = await editor.save(to: defaults, relayActions: failingHealthActions)
    XCTAssertFalse(failedReconnect)
    XCTAssertEqual(editor.relayHealthError, "No Rook relay answered at this address.")
    XCTAssertFalse(editor.isRelayChanging)
    editor.newGoogleIDText = ""
    let savedAfterHealthFailure = await editor.save(
      to: defaults,
      relayActions: failingHealthActions
    )
    XCTAssertTrue(savedAfterHealthFailure)
    XCTAssertEqual(editor.enrolledRelayHost, "relay-old.rook.test")

    // Requesting reconnect switches to the new built-in relay via the normal enrolled flow.
    editor.requestReconnectToBuiltInRelay()
    XCTAssertTrue(editor.isRelayChanging)
    let reconnectAttempt = await editor.save(to: defaults, relayActions: actions)
    XCTAssertFalse(reconnectAttempt)
    XCTAssertTrue(healthCalled)
    XCTAssertEqual(editor.pendingRelaySwitch?.oldHost, "relay-old.rook.test")
    XCTAssertEqual(editor.pendingRelaySwitch?.newHost, "relay-new.rook.test")

    // Cancelling the built-in reconnect disarms wantsReconnectToBuiltIn so a later ID save works.
    editor.cancelRelaySwitch()
    XCTAssertFalse(editor.isRelayChanging)
    XCTAssertNil(editor.pendingRelaySwitch)
    healthCalled = false
    editor.newGoogleIDText = ownGoogle2
    let savedAfterCancel = await editor.save(to: defaults, relayActions: actions)
    XCTAssertTrue(savedAfterCancel)
    XCTAssertFalse(healthCalled)
    XCTAssertEqual(editor.enrolledRelayHost, "relay-old.rook.test")
  }

  func testRelaySwitchRetryAndErrorDistinctionAndMidSwitchResume() async throws {
    let editor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtInWithRelay("relay-a.rook.test"),
        saved: SavedConnectionSettings(),
        hasAccounts: true,
        logins: [],
        enrolledRelayHost: "relay-a.rook.test"
      )
    )
    editor.relayAddressText = "relay-b.rook.test"

    // 1. flowInProgress and localCleanupFailed do NOT present "Could Not Reach Old Relay".
    let flowActions = RelaySwitchActions(
      onCheckHealth: { _ in },
      onUnregisterOldRelay: { throw RelaySwitchError.flowInProgress }
    )
    let flowSaved = await editor.save(
      to: defaults,
      relayActions: flowActions,
      confirmedRelaySwitch: true
    )
    XCTAssertFalse(flowSaved)
    XCTAssertNil(editor.unreachableOldRelay)
    XCTAssertTrue(editor.relayHealthError?.contains("Wait for the current relay setup") == true)

    let cleanupActions = RelaySwitchActions(
      onCheckHealth: { _ in },
      onUnregisterOldRelay: { throw RelaySwitchError.localCleanupFailed("Keychain locked") }
    )
    let cleanupSaved = await editor.save(
      to: defaults,
      relayActions: cleanupActions,
      confirmedRelaySwitch: true
    )
    XCTAssertFalse(cleanupSaved)
    XCTAssertNil(editor.unreachableOldRelay)
    XCTAssertEqual(editor.relayHealthError, "Keychain locked")

    // 2. Failing onForgetOldRelayLocally preserves enrolledRelayHost and does not persist.
    let failingForgetActions = RelaySwitchActions(
      onCheckHealth: { _ in },
      onUnregisterOldRelay: { throw URLError(.cannotConnectToHost) },
      onForgetOldRelayLocally: { throw RelaySwitchError.localCleanupFailed("Cannot clear key") }
    )
    let firstTry = await editor.save(
      to: defaults,
      relayActions: failingForgetActions,
      confirmedRelaySwitch: true
    )
    XCTAssertFalse(firstTry)
    XCTAssertNotNil(editor.unreachableOldRelay)

    let failedForget = await editor.forgetOldRelayLocallyAndSave(
      to: defaults,
      relayActions: failingForgetActions
    )
    XCTAssertFalse(failedForget)
    XCTAssertEqual(editor.enrolledRelayHost, "relay-a.rook.test")
    XCTAssertEqual(editor.relayHealthError, "Cannot clear key")
    XCTAssertNil(SavedConnectionSettings.load(from: defaults).relayAddress)

    // 3. "Try Again" succeeds once the old relay becomes reachable.
    let retryActions = RelaySwitchActions(
      onCheckHealth: { _ in },
      onUnregisterOldRelay: {}
    )
    let retried = await editor.save(
      to: defaults,
      relayActions: retryActions,
      confirmedRelaySwitch: true
    )
    XCTAssertTrue(retried)
    XCTAssertNil(editor.relayHealthError)
    XCTAssertNil(editor.enrolledRelayHost)
    XCTAssertEqual(
      SavedConnectionSettings.load(from: defaults).relayAddress?.host,
      "relay-b.rook.test"
    )

    // 4. Mid-switch restart (app killed after unregister, before persist): re-opening unenrolled
    //    on the old saved host lets the user save the new healthy host cleanly.
    var oldSaved = SavedConnectionSettings(relayAddress: try RelayAddress("relay-a.rook.test"))
    oldSaved.save(to: defaults)
    XCTAssertEqual(
      SavedConnectionSettings.load(from: defaults).relayAddress?.host,
      "relay-a.rook.test"
    )
    var checkedResumeHost: String?
    var preparedResumeHost: String?
    let resumeActions = RelaySwitchActions(
      onCheckHealth: { host in await MainActor.run { checkedResumeHost = host } },
      onPrepareRelayChange: { host in await MainActor.run { preparedResumeHost = host } }
    )
    let resumedEditor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtInWithRelay("relay-a.rook.test"),
        saved: SavedConnectionSettings.load(from: defaults),
        hasAccounts: true,
        logins: [],
        enrolledRelayHost: nil
      )
    )
    resumedEditor.relayAddressText = "relay-b.rook.test"
    let resumed = await resumedEditor.save(to: defaults, relayActions: resumeActions)
    XCTAssertTrue(resumed)
    XCTAssertEqual(checkedResumeHost, "relay-b.rook.test")
    XCTAssertEqual(preparedResumeHost, "relay-b.rook.test")
    XCTAssertEqual(
      SavedConnectionSettings.load(from: defaults).relayAddress?.host,
      "relay-b.rook.test"
    )
  }

  func testBarkRelayStateRespectsUnreadableSavedSettings() throws {
    let builtIn = builtInWithRelay("relay-built-in.rook.test")
    defaults.set(Data("not json".utf8), forKey: "com.rookmail.Rook.connectionSettings.v1")
    let unreadableSaved = SavedConnectionSettings.load(from: defaults)
    XCTAssertTrue(unreadableSaved.hasUnreadableValues)

    // Unenrolled with unreadable saved settings: never purge Bark keys on fallback.
    let unenrolled = BarkSettingsSnapshot.resolveRelayState(
      enrolledHost: nil,
      saved: unreadableSaved,
      builtIn: builtIn
    )
    XCTAssertEqual(unenrolled.activeHost, "relay-built-in.rook.test")
    XCTAssertFalse(unenrolled.canPurge)
    XCTAssertFalse(unenrolled.hasRelayAddressMismatch)

    // Enrolled with unreadable saved settings: suppress mismatch notice, keep enrolled host.
    let enrolled = BarkSettingsSnapshot.resolveRelayState(
      enrolledHost: "relay-old.rook.test",
      saved: unreadableSaved,
      builtIn: builtIn
    )
    XCTAssertEqual(enrolled.activeHost, "relay-old.rook.test")
    XCTAssertTrue(enrolled.canPurge)
    XCTAssertFalse(enrolled.hasRelayAddressMismatch)

    // ConnectionSettingsEditor also suppresses built-in relay update & reconnect when unreadable.
    let unreadableEditor = ConnectionSettingsEditor(
      snapshot: ConnectionSettingsSnapshot(
        builtIn: builtIn,
        saved: unreadableSaved,
        hasAccounts: true,
        logins: [],
        enrolledRelayHost: "relay-old.rook.test"
      )
    )
    XCTAssertFalse(unreadableEditor.hasBuiltInRelayUpdate)
    unreadableEditor.requestReconnectToBuiltInRelay()
    XCTAssertFalse(unreadableEditor.isRelayChanging)

    // Enrolled with readable newer built-in address: show mismatch notice.
    let readable = BarkSettingsSnapshot.resolveRelayState(
      enrolledHost: "relay-old.rook.test",
      saved: SavedConnectionSettings(),
      builtIn: builtIn
    )
    XCTAssertEqual(readable.activeHost, "relay-old.rook.test")
    XCTAssertTrue(readable.canPurge)
    XCTAssertTrue(readable.hasRelayAddressMismatch)
  }
}
