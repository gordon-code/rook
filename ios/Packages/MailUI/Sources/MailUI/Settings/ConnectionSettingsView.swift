import Foundation
import MailCore
import SwiftUI

/// A stored login's client ID for one account, used to show which account uses each ID.
public struct AccountLoginID: Hashable, Sendable {
  public let email: String
  public let provider: MailProviderKind
  public let clientID: LoginClientID

  public init(email: String, provider: MailProviderKind, clientID: LoginClientID) {
    self.email = email
    self.provider = provider
    self.clientID = clientID
  }
}

/// Everything the Sign-in IDs and Relay screen needs when it opens.
public struct ConnectionSettingsSnapshot: Equatable, Sendable {
  public let builtIn: BuiltInConnectionSettings
  public let saved: SavedConnectionSettings
  public let hasAccounts: Bool
  public let logins: [AccountLoginID]
  public let enrolledRelayHost: String?
  public let isRelayFlowRunning: Bool

  public init(
    builtIn: BuiltInConnectionSettings,
    saved: SavedConnectionSettings,
    hasAccounts: Bool,
    logins: [AccountLoginID],
    enrolledRelayHost: String? = nil,
    isRelayFlowRunning: Bool = false
  ) {
    self.builtIn = builtIn
    self.saved = saved
    self.hasAccounts = hasAccounts
    self.logins = logins
    self.enrolledRelayHost = enrolledRelayHost
    self.isRelayFlowRunning = isRelayFlowRunning
  }
}

/// Distinguishes non-network failures during relay switching from an unreachable old relay.
public enum RelaySwitchError: Error, LocalizedError, Equatable, Sendable {
  case flowInProgress
  case localCleanupFailed(String)

  public var errorDescription: String? {
    switch self {
    case .flowInProgress:
      return "Wait for the current relay setup to finish before changing the relay address."
    case .localCleanupFailed(let message):
      return message
    }
  }
}

/// Relay-switching callbacks injected from the app layer.
public struct RelaySwitchActions: Sendable {
  public let isFlowRunning: @Sendable () async -> Bool
  public let onCheckHealth: @Sendable (_ host: String) async throws -> Void
  public let onPrepareRelayChange: @Sendable (_ newHost: String?) async -> Void
  public let onUnregisterOldRelay: @Sendable () async throws -> Void
  public let onForgetOldRelayLocally: @Sendable () async throws -> Void

  public init(
    isFlowRunning: @escaping @Sendable () async -> Bool = { false },
    onCheckHealth: @escaping @Sendable (_ host: String) async throws -> Void = { _ in },
    onPrepareRelayChange: @escaping @Sendable (_ newHost: String?) async -> Void = { _ in },
    onUnregisterOldRelay: @escaping @Sendable () async throws -> Void = {},
    onForgetOldRelayLocally: @escaping @Sendable () async throws -> Void = {}
  ) {
    self.isFlowRunning = isFlowRunning
    self.onCheckHealth = onCheckHealth
    self.onPrepareRelayChange = onPrepareRelayChange
    self.onUnregisterOldRelay = onUnregisterOldRelay
    self.onForgetOldRelayLocally = onForgetOldRelayLocally
  }

  public static let noop = RelaySwitchActions()
}

/// Holds draft edits and validation rules for the Sign-in IDs and Relay screen.
@MainActor
@Observable
final class ConnectionSettingsEditor {
  enum FieldValidation<Value: Equatable>: Equatable {
    case empty
    case valid(Value)
    case invalid(String)
  }

  enum RemovalConfirmation: Equatable {
    case googleID(id: String, usedBy: [String])
    case microsoftID(usedBy: [String])

    var usedBy: [String] {
      switch self {
      case .googleID(_, let usedBy), .microsoftID(let usedBy):
        return usedBy
      }
    }

    var message: String {
      let names = usedBy.formatted(.list(type: .and))
      let verb = usedBy.count == 1 ? "uses" : "use"
      return "\(names) \(verb) this ID and will keep working with it. New sign-ins won't offer it."
    }
  }

  struct RelaySwitchConfirmation: Equatable {
    let oldHost: String
    let newHost: String?

    var message: String {
      if let newHost {
        return
          "Push notifications will stop and must be set up again on \(newHost). This iPhone will be unregistered from \(oldHost)."
      }
      return
        "Push notifications will stop and must be set up again. This iPhone will be unregistered from \(oldHost)."
    }
  }

  struct UnreachableOldRelayPrompt: Equatable {
    let oldHost: String
    let newHost: String?

    var message: String {
      "The old relay (\(oldHost)) could not be reached. It can still read mail metadata for up to 30 more days. You can remove Rook's access in your Google or Microsoft account right away."
    }
  }

  let builtIn: BuiltInConnectionSettings
  private(set) var saved: SavedConnectionSettings
  let hasAccounts: Bool
  let logins: [AccountLoginID]
  private(set) var enrolledRelayHost: String?
  let isRelayFlowRunning: Bool

  private(set) var enteredGoogleIDs: [GoogleSignInID]
  var newGoogleIDText: String = ""
  var newGoogleNameText: String = ""
  var microsoftIDText: String
  var relayAddressText: String {
    didSet {
      if relayAddressText != oldValue {
        relayHealthError = nil
        wantsReconnectToBuiltIn = false
      }
    }
  }
  var relayHealthError: String?
  private(set) var isCheckingRelay = false
  var pendingRemoval: RemovalConfirmation?
  var pendingRelaySwitch: RelaySwitchConfirmation?
  var unreachableOldRelay: UnreachableOldRelayPrompt?
  private let initialRelayAddressText: String
  private var wantsReconnectToBuiltIn = false

  init(snapshot: ConnectionSettingsSnapshot) {
    self.builtIn = snapshot.builtIn
    self.saved = snapshot.saved
    self.hasAccounts = snapshot.hasAccounts
    self.logins = snapshot.logins
    self.enrolledRelayHost = snapshot.enrolledRelayHost
    self.isRelayFlowRunning = snapshot.isRelayFlowRunning

    let builtInGoogleSet = Set(snapshot.builtIn.googleIDs.map(\.id))
    var seen = Set<String>()
    self.enteredGoogleIDs = snapshot.saved.googleIDs.filter { entry in
      !builtInGoogleSet.contains(entry.id) && seen.insert(entry.id).inserted
    }

    if let savedMS = snapshot.saved.microsoftID, savedMS != snapshot.builtIn.microsoftID {
      self.microsoftIDText = savedMS.id
    } else {
      self.microsoftIDText = ""
    }

    let initialRelay: String
    if let savedRelay = snapshot.saved.relayAddress, savedRelay != snapshot.builtIn.relayAddress {
      initialRelay = savedRelay.host
    } else {
      initialRelay = ""
    }
    self.relayAddressText = initialRelay
    self.initialRelayAddressText = initialRelay
  }

  var hasUnreadableValues: Bool {
    saved.hasUnreadableValues
  }

  var googleRows: [SignInIDOption] {
    let entered = enteredGoogleIDs.map {
      makeOption(id: $0.id, name: $0.name, provider: .gmail, isBuiltIn: false)
    }
    let builtIns = builtIn.googleIDs.map {
      makeOption(id: $0.id, name: $0.name, provider: .gmail, isBuiltIn: true)
    }
    return entered + builtIns
  }

  var builtInMicrosoftOption: SignInIDOption? {
    builtIn.microsoftID.map { makeOption(id: $0.id, provider: .graph, isBuiltIn: true) }
  }

  var googleInputValidation: FieldValidation<GoogleSignInID> {
    let idEmpty = SavedConnectionSettings.trimmingEdgeCharacters(newGoogleIDText).isEmpty
    let trimmedName = SavedConnectionSettings.trimmingEdgeCharacters(newGoogleNameText)
    if idEmpty && trimmedName.isEmpty {
      return .empty
    }
    do {
      let parsed = try GoogleSignInID(
        newGoogleIDText,
        name: trimmedName.isEmpty ? nil : trimmedName
      )
      let alreadyListed =
        enteredGoogleIDs.contains { $0.id == parsed.id }
        || builtIn.googleIDs.contains { $0.id == parsed.id }
      if alreadyListed {
        return .invalid("This sign-in ID is already listed.")
      }
      return .valid(parsed)
    } catch {
      return .invalid(error.localizedDescription)
    }
  }

  var googleInputError: String? {
    if case .invalid(let message) = googleInputValidation { return message }
    return nil
  }

  var canAddGoogleID: Bool {
    if case .valid = googleInputValidation { return true }
    return false
  }

  var microsoftValidation: FieldValidation<MicrosoftSignInID> {
    if SavedConnectionSettings.trimmingEdgeCharacters(microsoftIDText).isEmpty {
      return .empty
    }
    do {
      let parsed = try MicrosoftSignInID(microsoftIDText)
      if builtIn.microsoftID?.id == parsed.id {
        return .invalid("This sign-in ID is already listed.")
      }
      return .valid(parsed)
    } catch {
      return .invalid(error.localizedDescription)
    }
  }

  var microsoftError: String? {
    if case .invalid(let message) = microsoftValidation { return message }
    return nil
  }

  var canUseBuiltInMicrosoft: Bool {
    builtIn.microsoftID != nil
      && !SavedConnectionSettings.trimmingEdgeCharacters(microsoftIDText).isEmpty
  }

  var relayValidation: FieldValidation<RelayAddress> {
    if SavedConnectionSettings.trimmingEdgeCharacters(relayAddressText).isEmpty {
      return .empty
    }
    do {
      return .valid(try RelayAddress(relayAddressText))
    } catch {
      return .invalid(error.localizedDescription)
    }
  }

  var relayFormatError: String? {
    if case .invalid(let message) = relayValidation { return message }
    return nil
  }

  var relayError: String? {
    relayFormatError ?? relayHealthError
  }

  var canUseBuiltInRelay: Bool {
    builtIn.relayAddress != nil
      && !SavedConnectionSettings.trimmingEdgeCharacters(relayAddressText).isEmpty
  }

  /// True when the phone is enrolled on an older relay and the app's built-in relay changed.
  var hasBuiltInRelayUpdate: Bool {
    guard let enrolledRelayHost,
      !saved.hasUnreadableValues,
      saved.relayAddress == nil,
      let builtInHost = builtIn.relayAddress?.host
    else {
      return false
    }
    return builtInHost != enrolledRelayHost
  }

  /// The relay address that would take effect after saving.
  var targetRelayAddress: RelayAddress? {
    switch relayValidation {
    case .valid(let parsed):
      return parsed
    case .empty:
      return builtIn.relayAddress
    case .invalid:
      return nil
    }
  }

  /// The relay host currently in use before saving.
  var currentActiveRelayHost: String? {
    enrolledRelayHost ?? saved.relayAddress?.host ?? builtIn.relayAddress?.host
  }

  /// True when saving would switch Rook to a different relay host (or clear the relay).
  var isRelayChanging: Bool {
    if wantsReconnectToBuiltIn {
      return hasBuiltInRelayUpdate
    }
    let editedRelayField =
      SavedConnectionSettings.trimmingEdgeCharacters(relayAddressText)
      != SavedConnectionSettings.trimmingEdgeCharacters(initialRelayAddressText)
    guard editedRelayField else { return false }
    return targetRelayAddress?.host != currentActiveRelayHost
  }

  var canSave: Bool {
    googleInputError == nil && microsoftError == nil && relayFormatError == nil && !isCheckingRelay
  }

  func addPendingGoogleID() {
    guard case .valid(let parsed) = googleInputValidation else { return }
    enteredGoogleIDs.append(parsed)
    newGoogleIDText = ""
    newGoogleNameText = ""
  }

  func requestRemoveGoogleID(_ id: String) {
    guard enteredGoogleIDs.contains(where: { $0.id == id }) else { return }
    let usedBy = logins(for: id, provider: .gmail).map(\.email)
    if !usedBy.isEmpty {
      pendingRemoval = .googleID(id: id, usedBy: usedBy)
    } else {
      enteredGoogleIDs.removeAll { $0.id == id }
    }
  }

  func confirmPendingGoogleRemoval() {
    guard case .googleID(let id, _) = pendingRemoval else { return }
    enteredGoogleIDs.removeAll { $0.id == id }
    pendingRemoval = nil
  }

  func useBuiltInMicrosoftID() {
    microsoftIDText = ""
  }

  func useBuiltInRelayAddress() {
    relayAddressText = ""
    relayHealthError = nil
  }

  private static let flowInProgressMessage =
    "Wait for the current relay setup to finish before changing the relay address."

  func requestReconnectToBuiltInRelay() {
    guard hasBuiltInRelayUpdate else { return }
    relayAddressText = ""
    relayHealthError = nil
    wantsReconnectToBuiltIn = true
  }

  func cancelRelaySwitch() {
    pendingRelaySwitch = nil
    unreachableOldRelay = nil
    wantsReconnectToBuiltIn = false
  }

  /// Saves synchronously when the relay address is not changing. Kept for tests that only edit IDs.
  @discardableResult
  func save(
    to defaults: UserDefaults = .standard,
    confirmedMicrosoftRemoval: Bool = false
  ) -> Bool {
    guard canSave, !isRelayChanging else { return false }
    guard let prepared = prepareIDSave(confirmedMicrosoftRemoval: confirmedMicrosoftRemoval) else {
      return false
    }
    persist(
      to: defaults,
      googleIDs: prepared.googleIDs,
      microsoftID: prepared.microsoftID,
      relayAddress: resolvedSavedRelayAddress(preservingWhenUnchanged: true, defaults: defaults)
    )
    return true
  }

  /// Full save path: checks `/health` and handles enrolled relay switching when the relay changes.
  @discardableResult
  func save(
    to defaults: UserDefaults = .standard,
    relayActions: RelaySwitchActions,
    confirmedMicrosoftRemoval: Bool = false,
    confirmedRelaySwitch: Bool = false
  ) async -> Bool {
    guard canSave else { return false }
    guard let prepared = prepareIDSave(confirmedMicrosoftRemoval: confirmedMicrosoftRemoval) else {
      return false
    }

    guard isRelayChanging else {
      persist(
        to: defaults,
        googleIDs: prepared.googleIDs,
        microsoftID: prepared.microsoftID,
        relayAddress: resolvedSavedRelayAddress(preservingWhenUnchanged: true, defaults: defaults)
      )
      return true
    }

    if await relayActions.isFlowRunning() {
      relayHealthError = Self.flowInProgressMessage
      return false
    }

    if let newHost = targetRelayAddress?.host {
      isCheckingRelay = true
      defer { isCheckingRelay = false }
      do {
        try await relayActions.onCheckHealth(newHost)
      } catch {
        relayHealthError = "No Rook relay answered at this address."
        return false
      }
    }

    if let enrolledHost = enrolledRelayHost {
      if !confirmedRelaySwitch {
        pendingRelaySwitch = RelaySwitchConfirmation(
          oldHost: enrolledHost,
          newHost: targetRelayAddress?.host
        )
        return false
      }
      pendingRelaySwitch = nil

      if await relayActions.isFlowRunning() {
        relayHealthError = Self.flowInProgressMessage
        return false
      }

      isCheckingRelay = true
      defer { isCheckingRelay = false }
      do {
        try await relayActions.onUnregisterOldRelay()
      } catch RelaySwitchError.flowInProgress {
        relayHealthError = Self.flowInProgressMessage
        return false
      } catch RelaySwitchError.localCleanupFailed(let message) {
        relayHealthError = message
        return false
      } catch {
        unreachableOldRelay = UnreachableOldRelayPrompt(
          oldHost: enrolledHost,
          newHost: targetRelayAddress?.host
        )
        return false
      }

      enrolledRelayHost = nil
      wantsReconnectToBuiltIn = false
      persist(
        to: defaults,
        googleIDs: prepared.googleIDs,
        microsoftID: prepared.microsoftID,
        relayAddress: resolvedSavedRelayAddress(preservingWhenUnchanged: false, defaults: defaults)
      )
      return true
    }

    await relayActions.onPrepareRelayChange(targetRelayAddress?.host)
    persist(
      to: defaults,
      googleIDs: prepared.googleIDs,
      microsoftID: prepared.microsoftID,
      relayAddress: resolvedSavedRelayAddress(preservingWhenUnchanged: false, defaults: defaults)
    )
    return true
  }

  /// Completes a relay switch by forgetting the old enrollment locally when the old relay cannot
  /// be reached.
  @discardableResult
  func forgetOldRelayLocallyAndSave(
    to defaults: UserDefaults = .standard,
    relayActions: RelaySwitchActions
  ) async -> Bool {
    guard enrolledRelayHost != nil else { return false }
    guard let prepared = prepareIDSave(confirmedMicrosoftRemoval: true) else { return false }

    if await relayActions.isFlowRunning() {
      relayHealthError = Self.flowInProgressMessage
      unreachableOldRelay = nil
      return false
    }

    isCheckingRelay = true
    defer { isCheckingRelay = false }
    do {
      try await relayActions.onForgetOldRelayLocally()
    } catch {
      relayHealthError = error.localizedDescription
      return false
    }

    unreachableOldRelay = nil
    enrolledRelayHost = nil
    wantsReconnectToBuiltIn = false
    persist(
      to: defaults,
      googleIDs: prepared.googleIDs,
      microsoftID: prepared.microsoftID,
      relayAddress: resolvedSavedRelayAddress(preservingWhenUnchanged: false, defaults: defaults)
    )
    return true
  }

  private func prepareIDSave(
    confirmedMicrosoftRemoval: Bool
  ) -> (googleIDs: [GoogleSignInID], microsoftID: MicrosoftSignInID?)? {
    let finalMicrosoftID: MicrosoftSignInID?
    switch microsoftValidation {
    case .empty:
      finalMicrosoftID = nil
    case .valid(let parsed):
      finalMicrosoftID = parsed
    case .invalid:
      return nil
    }

    if !confirmedMicrosoftRemoval,
      let oldMS = saved.microsoftID,
      oldMS != builtIn.microsoftID,
      finalMicrosoftID?.id != oldMS.id
    {
      let usedBy = logins(for: oldMS.id, provider: .graph).map(\.email)
      if !usedBy.isEmpty {
        pendingRemoval = .microsoftID(usedBy: usedBy)
        return nil
      }
    }

    var finalGoogleIDs = enteredGoogleIDs
    if case .valid(let pending) = googleInputValidation {
      finalGoogleIDs.append(pending)
    }
    return (finalGoogleIDs, finalMicrosoftID)
  }

  private func resolvedSavedRelayAddress(
    preservingWhenUnchanged: Bool,
    defaults: UserDefaults
  ) -> RelayAddress? {
    if preservingWhenUnchanged {
      let editedRelayField =
        SavedConnectionSettings.trimmingEdgeCharacters(relayAddressText)
        != SavedConnectionSettings.trimmingEdgeCharacters(initialRelayAddressText)
      if !editedRelayField {
        return SavedConnectionSettings.load(from: defaults).relayAddress
      }
    }
    switch relayValidation {
    case .empty, .invalid:
      return nil
    case .valid(let parsed):
      return parsed == builtIn.relayAddress ? nil : parsed
    }
  }

  private func persist(
    to defaults: UserDefaults,
    googleIDs: [GoogleSignInID],
    microsoftID: MicrosoftSignInID?,
    relayAddress: RelayAddress?
  ) {
    var updated = SavedConnectionSettings.load(from: defaults)
    updated.googleIDs = googleIDs
    updated.microsoftID = microsoftID
    updated.relayAddress = relayAddress
    updated.save(to: defaults)

    saved = updated
    enteredGoogleIDs = googleIDs
    newGoogleIDText = ""
    newGoogleNameText = ""
    pendingRemoval = nil
    pendingRelaySwitch = nil
    unreachableOldRelay = nil
  }

  private func logins(for id: String, provider: MailProviderKind) -> [AccountLoginID] {
    logins.filter { $0.provider == provider && $0.clientID.id == id }
  }

  private func makeOption(
    id: String,
    name: String? = nil,
    provider: MailProviderKind,
    isBuiltIn: Bool
  ) -> SignInIDOption {
    let providerLogins =
      logins
      .filter { $0.provider == provider }
      .map { (email: $0.email, clientID: $0.clientID) }
    return SignInIDOption(
      id: id,
      name: name,
      isBuiltIn: isBuiltIn,
      matching: providerLogins
    )
  }
}

/// Lets the user view built-in sign-in IDs and relay address, and configure their own.
public struct ConnectionSettingsView: View {
  private let onLoadSnapshot: @Sendable () async throws -> ConnectionSettingsSnapshot
  private let relayActions: RelaySwitchActions
  private let onDismiss: (() -> Void)?

  @Environment(\.dismiss) private var dismiss
  @Environment(\.dynamicTypeSize) private var dynamicTypeSize
  @State private var editor: ConnectionSettingsEditor?
  @State private var loadError: String?

  public init(
    onLoadSnapshot: @escaping @Sendable () async throws -> ConnectionSettingsSnapshot,
    relayActions: RelaySwitchActions = .noop,
    onDismiss: (() -> Void)? = nil
  ) {
    self.onLoadSnapshot = onLoadSnapshot
    self.relayActions = relayActions
    self.onDismiss = onDismiss
  }

  public var body: some View {
    Group {
      if let editor {
        editorForm(editor)
      } else if let loadError {
        ContentUnavailableView {
          Label("Could Not Load Sign-In IDs", systemImage: "exclamationmark.triangle")
        } description: {
          Text(loadError)
        } actions: {
          Button("Try Again") {
            Task { await loadFreshSnapshot() }
          }
          .accessibilityIdentifier("sign-in-ids-retry-button")
        }
      } else {
        ProgressView("Loading Sign-In IDs...")
      }
    }
    .navigationTitle("Sign-In IDs")
    .navigationBarTitleDisplayMode(.inline)
    .toolbar {
      if let onDismiss {
        ToolbarItem(placement: .cancellationAction) {
          Button("Cancel", action: onDismiss)
            .accessibilityIdentifier("sign-in-ids-cancel-button")
        }
      }
      ToolbarItem(placement: .confirmationAction) {
        Button("Save") {
          guard let editor else { return }
          Task {
            if await editor.save(relayActions: relayActions) {
              closeScreen()
            }
          }
        }
        .disabled(editor?.canSave != true)
        .accessibilityIdentifier("sign-in-ids-save-button")
      }
    }
    .task {
      await loadFreshSnapshot()
    }
  }

  @ViewBuilder
  private func editorForm(_ editor: ConnectionSettingsEditor) -> some View {
    Form {
      if editor.hasUnreadableValues {
        Section {
          Label(
            "Some previously saved connection settings could not be read. Saving here will replace them.",
            systemImage: "exclamationmark.triangle.fill"
          )
          .font(.footnote)
          .foregroundStyle(.orange)
          .accessibilityIdentifier("sign-in-ids-unreadable-warning")
        }
      }

      if editor.hasAccounts {
        Section {
          Text(
            "Existing accounts keep working with their current ID. New sign-ins use the new one."
          )
          .font(.footnote)
          .foregroundStyle(.secondary)
          .accessibilityIdentifier("sign-in-ids-existing-accounts-note")
        }
      }

      googleSection(editor)
      microsoftSection(editor)
      relaySection(editor)
    }
    .alert(
      "Remove sign-in ID?",
      isPresented: Binding(
        get: { editor.pendingRemoval != nil },
        set: { if !$0 { editor.pendingRemoval = nil } }
      ),
      presenting: editor.pendingRemoval
    ) { confirmation in
      Button("Remove", role: .destructive) {
        switch confirmation {
        case .googleID:
          editor.confirmPendingGoogleRemoval()
        case .microsoftID:
          Task {
            if await editor.save(
              relayActions: relayActions,
              confirmedMicrosoftRemoval: true
            ) {
              closeScreen()
            }
          }
        }
      }
      Button("Cancel", role: .cancel) {
        editor.pendingRemoval = nil
      }
    } message: { confirmation in
      Text(confirmation.message)
    }
    .alert(
      "Change relay address?",
      isPresented: Binding(
        get: { editor.pendingRelaySwitch != nil },
        set: { if !$0 { editor.pendingRelaySwitch = nil } }
      ),
      presenting: editor.pendingRelaySwitch
    ) { _ in
      Button("Change Relay", role: .destructive) {
        Task {
          if await editor.save(
            relayActions: relayActions,
            confirmedMicrosoftRemoval: true,
            confirmedRelaySwitch: true
          ) {
            closeScreen()
          }
        }
      }
      Button("Cancel", role: .cancel) {
        editor.cancelRelaySwitch()
      }
    } message: { confirmation in
      Text(confirmation.message)
    }
    .alert(
      "Could Not Reach Old Relay",
      isPresented: Binding(
        get: { editor.unreachableOldRelay != nil },
        set: { if !$0 { editor.unreachableOldRelay = nil } }
      ),
      presenting: editor.unreachableOldRelay
    ) { _ in
      Button("Try Again") {
        Task {
          if await editor.save(
            relayActions: relayActions,
            confirmedMicrosoftRemoval: true,
            confirmedRelaySwitch: true
          ) {
            closeScreen()
          }
        }
      }
      Button("Remove from This iPhone Only", role: .destructive) {
        Task {
          if await editor.forgetOldRelayLocallyAndSave(relayActions: relayActions) {
            closeScreen()
          }
        }
      }
      Button("Cancel", role: .cancel) {
        editor.cancelRelaySwitch()
      }
    } message: { prompt in
      Text(prompt.message)
    }
  }

  @ViewBuilder
  private func googleSection(_ editor: ConnectionSettingsEditor) -> some View {
    @Bindable var editor = editor
    Section {
      ForEach(editor.googleRows) { option in
        HStack(alignment: .top, spacing: 8) {
          SignInIDOptionRow(
            option: option,
            providerName: MailProviderKind.gmail.companyName,
            showsFullID: true,
            showsBuiltInBadge: true
          )
          Spacer()
          if !option.isBuiltIn {
            Button(role: .destructive) {
              editor.requestRemoveGoogleID(option.id)
            } label: {
              Image(systemName: "trash")
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("Remove \(option.name ?? option.id)")
            .accessibilityIdentifier("remove-google-id-\(option.id)")
          }
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("google-id-row-\(option.id)")
      }

      VStack(alignment: .leading, spacing: 8) {
        idInputRow(
          title: "Google sign-in ID",
          text: $editor.newGoogleIDText,
          fieldID: "google-id-input-field",
          pasteID: "google-id-paste-button",
          pasteLabel: "Paste Google sign-in ID",
          error: editor.googleInputError
        )

        TextField("Optional name (e.g. home, work)", text: $editor.newGoogleNameText)
          .textInputAutocapitalization(.never)
          .autocorrectionDisabled()
          .accessibilityIdentifier("google-name-input-field")

        if let error = editor.googleInputError {
          Label(error, systemImage: "exclamationmark.circle.fill")
            .font(.footnote)
            .foregroundStyle(.red)
            .accessibilityIdentifier("google-id-error")
        }

        Button {
          editor.addPendingGoogleID()
        } label: {
          Label("Add Google ID", systemImage: "plus.circle")
        }
        .buttonStyle(.borderless)
        .disabled(!editor.canAddGoogleID)
        .accessibilityIdentifier("add-google-id-button")
      }
      .padding(.vertical, 4)
    } header: {
      Text("Google")
    } footer: {
      Text("Enter your iOS OAuth client ID ending in .apps.googleusercontent.com.")
    }
  }

  @ViewBuilder
  private func microsoftSection(_ editor: ConnectionSettingsEditor) -> some View {
    @Bindable var editor = editor
    Section {
      if let builtInOption = editor.builtInMicrosoftOption {
        SignInIDOptionRow(
          option: builtInOption,
          providerName: MailProviderKind.graph.companyName,
          showsFullID: true,
          showsBuiltInBadge: true
        )
        .accessibilityIdentifier("microsoft-built-in-row")
      }

      VStack(alignment: .leading, spacing: 8) {
        idInputRow(
          title: "Microsoft sign-in ID",
          text: $editor.microsoftIDText,
          fieldID: "microsoft-id-input-field",
          pasteID: "microsoft-id-paste-button",
          pasteLabel: "Paste Microsoft sign-in ID",
          error: editor.microsoftError
        )

        if let error = editor.microsoftError {
          Label(error, systemImage: "exclamationmark.circle.fill")
            .font(.footnote)
            .foregroundStyle(.red)
            .accessibilityIdentifier("microsoft-id-error")
        }

        if editor.canUseBuiltInMicrosoft {
          Button("Use built-in") {
            editor.useBuiltInMicrosoftID()
          }
          .buttonStyle(.borderless)
          .accessibilityIdentifier("microsoft-use-built-in-button")
        }
      }
      .padding(.vertical, 4)
    } header: {
      Text("Microsoft")
    } footer: {
      Text("Enter your Application (client) ID from Microsoft Entra.")
    }
  }

  @ViewBuilder
  private func relaySection(_ editor: ConnectionSettingsEditor) -> some View {
    @Bindable var editor = editor
    Section {
      if let enrolledHost = editor.enrolledRelayHost {
        VStack(alignment: .leading, spacing: 2) {
          Text("Enrolled relay")
            .font(.caption)
            .foregroundStyle(.secondary)
          Text(verbatim: enrolledHost)
            .font(.footnote.monospaced())
            .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("relay-enrolled-host")
      }

      if let builtInRelay = editor.builtIn.relayAddress {
        Group {
          if dynamicTypeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: 4) {
              Text(verbatim: builtInRelay.host)
                .font(.footnote.monospaced())
                .fixedSize(horizontal: false, vertical: true)
              Text("Built in")
                .font(.caption2.weight(.medium))
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(.secondary.opacity(0.15), in: Capsule())
            }
          } else {
            HStack(spacing: 6) {
              Text(verbatim: builtInRelay.host)
                .font(.footnote.monospaced())
                .fixedSize(horizontal: false, vertical: true)
              Text("Built in")
                .font(.caption2.weight(.medium))
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(.secondary.opacity(0.15), in: Capsule())
            }
          }
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("relay-built-in-row")
      }

      if editor.hasBuiltInRelayUpdate, let builtInHost = editor.builtIn.relayAddress?.host {
        VStack(alignment: .leading, spacing: 6) {
          Label(
            "Relay address changed. Reconnect to use the new relay.",
            systemImage: "exclamationmark.triangle.fill"
          )
          .font(.footnote)
          .foregroundStyle(.orange)
          .accessibilityIdentifier("relay-update-notice")

          Button("Switch to \(builtInHost)") {
            editor.requestReconnectToBuiltInRelay()
            Task {
              if await editor.save(relayActions: relayActions) {
                closeScreen()
              }
            }
          }
          .buttonStyle(.borderless)
          .disabled(editor.isCheckingRelay || editor.isRelayFlowRunning)
          .accessibilityIdentifier("relay-switch-to-built-in-button")
        }
      }

      VStack(alignment: .leading, spacing: 8) {
        idInputRow(
          title: "Relay host name",
          text: $editor.relayAddressText,
          fieldID: "relay-address-input-field",
          pasteID: "relay-address-paste-button",
          pasteLabel: "Paste relay address",
          error: editor.relayError
        )
        .disabled(editor.isCheckingRelay || editor.isRelayFlowRunning)

        if editor.isCheckingRelay {
          HStack(spacing: 6) {
            ProgressView()
              .controlSize(.small)
            Text("Checking relay...")
              .font(.footnote)
              .foregroundStyle(.secondary)
          }
        }

        if let error = editor.relayError {
          Label(error, systemImage: "exclamationmark.circle.fill")
            .font(.footnote)
            .foregroundStyle(.red)
            .accessibilityIdentifier("relay-address-error")
        }

        if editor.canUseBuiltInRelay {
          Button("Use built-in") {
            editor.useBuiltInRelayAddress()
          }
          .buttonStyle(.borderless)
          .disabled(editor.isCheckingRelay || editor.isRelayFlowRunning)
          .accessibilityIdentifier("relay-use-built-in-button")
        }
      }
      .padding(.vertical, 4)
    } header: {
      Text("Push Relay")
    } footer: {
      Text(
        "Enter your relay's host name, without a path or port. Rook checks that a relay answers before saving."
      )
    }
  }

  @ViewBuilder
  private func idInputRow(
    title: String,
    text: Binding<String>,
    fieldID: String,
    pasteID: String,
    pasteLabel: String,
    error: String?
  ) -> some View {
    let field = TextField(title, text: text)
      .textInputAutocapitalization(.never)
      .autocorrectionDisabled()
      .font(.footnote.monospaced())
      .accessibilityHint(error ?? "")
      .accessibilityIdentifier(fieldID)
      .onChange(of: error) { _, newValue in
        if let newValue {
          AccessibilityNotification.Announcement(newValue).post()
        }
      }

    let pasteButton = PasteButton(payloadType: String.self) { items in
      if let pasted = items.first {
        text.wrappedValue = pasted
      }
    }
    .labelStyle(.titleOnly)
    .accessibilityLabel(pasteLabel)
    .accessibilityIdentifier(pasteID)

    if dynamicTypeSize.isAccessibilitySize {
      VStack(alignment: .leading, spacing: 8) {
        field
        pasteButton
      }
    } else {
      HStack(spacing: 8) {
        field
        pasteButton
      }
    }
  }

  private func loadFreshSnapshot() async {
    do {
      let snapshot = try await onLoadSnapshot()
      editor = ConnectionSettingsEditor(snapshot: snapshot)
      loadError = nil
    } catch {
      guard !Task.isCancelled else { return }
      loadError = error.localizedDescription
    }
  }

  private func closeScreen() {
    if let onDismiss {
      onDismiss()
    } else {
      dismiss()
    }
  }
}
