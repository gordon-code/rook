import Combine
import GRDB
import MailCore
import MailStore
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Derived relay state for Bark settings: active host, whether passive purging is safe, and
/// whether an enrolled device is behind a newer effective relay address.
public struct BarkRelayState: Sendable, Equatable {
  public let activeHost: String?
  public let canPurge: Bool
  public let hasRelayAddressMismatch: Bool

  public init(activeHost: String?, canPurge: Bool, hasRelayAddressMismatch: Bool) {
    self.activeHost = activeHost
    self.canPurge = canPurge
    self.hasRelayAddressMismatch = hasRelayAddressMismatch
  }
}

/// What Settings shows about Bark push.
public struct BarkSettingsSnapshot: Sendable, Equatable {
  public let isDeviceRegistered: Bool
  public let hasSavedCredentials: Bool
  public let barkAddress: URL?
  public let e2eeKey: String?
  public let notice: PushNotice?
  public let relayHost: String?
  public let hasRelayAddressMismatch: Bool

  public static func resolveRelayState(
    enrolledHost: String?,
    saved: SavedConnectionSettings,
    builtIn: BuiltInConnectionSettings
  ) -> BarkRelayState {
    let effective = EffectiveConnectionSettings(saved: saved, builtIn: builtIn)
    let activeHost = enrolledHost ?? effective.relayAddress?.host
    // When not enrolled and saved settings could not be read, the effective host may only be a
    // fallback to the built-in one; never purge Bark keys in that state.
    let canPurge = enrolledHost != nil || !effective.hasUnreadableValues
    let hasRelayAddressMismatch: Bool =
      if let enrolledHost,
        !effective.hasUnreadableValues,
        let effectiveHost = effective.relayAddress?.host
      {
        effectiveHost != enrolledHost
      } else {
        false
      }
    return BarkRelayState(
      activeHost: activeHost,
      canPurge: canPurge,
      hasRelayAddressMismatch: hasRelayAddressMismatch
    )
  }

  public init(
    isDeviceRegistered: Bool,
    hasSavedCredentials: Bool,
    barkAddress: URL?,
    e2eeKey: String?,
    notice: PushNotice?,
    relayHost: String? = nil,
    hasRelayAddressMismatch: Bool = false
  ) {
    self.isDeviceRegistered = isDeviceRegistered
    self.hasSavedCredentials = hasSavedCredentials
    self.barkAddress = barkAddress
    self.e2eeKey = e2eeKey
    self.notice = notice
    self.relayHost = relayHost
    self.hasRelayAddressMismatch = hasRelayAddressMismatch
  }
}

public struct SettingsActions: Sendable {
  public let signIn: SignInActions
  public let onRemoveAccount: @Sendable (Account) async throws -> Void
  public let onTogglePushBadges:
    @Sendable (_ enable: Bool, _ accounts: [Account]) async throws -> Void
  public let onFinishPushBadgeSetup: @Sendable (Account) async throws -> Void
  public let onLoadBarkSnapshot: @Sendable () -> BarkSettingsSnapshot
  public let onGenerateBarkE2EEKey: @Sendable () throws -> String
  public let onSaveBarkPush:
    @Sendable (_ enrollSecret: String?, _ e2eeKey: String, _ deliveryMode: BarkDeliveryMode)
      async throws -> Void
  public let onSendTestBarkPush: @Sendable () async throws -> Void
  public let onUnregisterDevice: @Sendable () async throws -> Void

  public init(
    signIn: SignInActions,
    onRemoveAccount: @escaping @Sendable (Account) async throws -> Void,
    onTogglePushBadges:
      @escaping @Sendable (_ enable: Bool, _ accounts: [Account]) async throws -> Void,
    onFinishPushBadgeSetup: @escaping @Sendable (Account) async throws -> Void,
    onLoadBarkSnapshot: @escaping @Sendable () -> BarkSettingsSnapshot,
    onGenerateBarkE2EEKey: @escaping @Sendable () throws -> String,
    onSaveBarkPush:
      @escaping @Sendable (
        _ enrollSecret: String?, _ e2eeKey: String, _ deliveryMode: BarkDeliveryMode
      ) async throws -> Void,
    onSendTestBarkPush: @escaping @Sendable () async throws -> Void,
    onUnregisterDevice: @escaping @Sendable () async throws -> Void
  ) {
    self.signIn = signIn
    self.onRemoveAccount = onRemoveAccount
    self.onTogglePushBadges = onTogglePushBadges
    self.onFinishPushBadgeSetup = onFinishPushBadgeSetup
    self.onLoadBarkSnapshot = onLoadBarkSnapshot
    self.onGenerateBarkE2EEKey = onGenerateBarkE2EEKey
    self.onSaveBarkPush = onSaveBarkPush
    self.onSendTestBarkPush = onSendTestBarkPush
    self.onUnregisterDevice = onUnregisterDevice
  }
}

/// The outcome shown under the Bark buttons.
private struct BarkMessage {
  let text: String
  var isFailure = false
}

public struct SettingsView: View {
  private let database: MailDatabase
  private let actions: SettingsActions
  private let onDismiss: () -> Void

  @Environment(\.scenePhase) private var scenePhase
  @State private var accounts: [Account] = []
  @State private var appSettings: AppSettings = AppSettings.load()
  @State private var accountsObservation: AnyDatabaseCancellable?
  @State private var isUpdatingPushBadges: Bool = false
  @State private var showAddAccountDialog: Bool = false
  @State private var showSignInIDs: Bool = false
  @State private var signInFlow: SignInFlow
  @State private var accountPendingRemoval: Account?
  @State private var errorMessage: String?

  @Environment(\.openURL) private var openURL
  @State private var barkSnapshot: BarkSettingsSnapshot?
  /// Held only while this screen is open, and cleared once the device is enrolled.
  @State private var enrollSecret: String = ""
  @State private var e2eeKey: String = ""
  @State private var e2eeKeyRelayHost: String?
  @State private var isE2EEKeyRevealed: Bool = false
  @State private var barkDeliveryModeInput: BarkDeliveryMode = .passive
  @State private var isSavingBark: Bool = false
  @State private var isUnregistering: Bool = false
  @State private var barkMessage: BarkMessage?
  @State private var isConfirmingKeyReplacement: Bool = false
  @State private var isConfirmingUnregister: Bool = false

  public init(
    database: MailDatabase,
    actions: SettingsActions,
    onDismiss: @escaping () -> Void
  ) {
    self.database = database
    self.actions = actions
    _signInFlow = State(initialValue: SignInFlow(actions: actions.signIn))
    self.onDismiss = onDismiss
  }

  private var incompletePushAccounts: [Account] {
    guard appSettings.pushBadgesEnabled else { return [] }
    return accounts.filter { $0.pushAuthState == .disabled }
  }

  public var body: some View {
    NavigationStack {
      Form {
        if !incompletePushAccounts.isEmpty {
          Section {
            ForEach(incompletePushAccounts) { account in
              VStack(alignment: .leading, spacing: 8) {
                Label(
                  "Finish Push Badge setup for \(account.email)",
                  systemImage: "bell.badge.fill"
                )
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.orange)

                HStack(spacing: 10) {
                  Button("Retry Setup") {
                    Task {
                      await finishPushSetup(for: account)
                    }
                  }
                  .buttonStyle(.borderedProminent)
                  .controlSize(.small)

                  Button("Disable Push", role: .destructive) {
                    Task {
                      await togglePushBadges(false)
                    }
                  }
                  .buttonStyle(.bordered)
                  .controlSize(.small)
                }
              }
              .padding(.vertical, 4)
            }
          }
        }

        Section("Accounts") {
          ForEach(accounts) { account in
            HStack {
              VStack(alignment: .leading, spacing: 2) {
                Text(account.email)
                  .font(.body)
                Text(accountSubtitle(account))
                  .font(.caption)
                  .foregroundStyle(.secondary)
              }
              Spacer()
              Button(role: .destructive) {
                accountPendingRemoval = account
              } label: {
                Image(systemName: "trash")
              }
              .buttonStyle(.borderless)
              .accessibilityIdentifier("remove-account-\(account.email)")
            }
          }

          Button {
            showAddAccountDialog = true
          } label: {
            Label("Add Account", systemImage: "plus.circle")
          }
          .disabled(signInFlow.isRunning)
          .accessibilityIdentifier("settings-add-account-button")

          NavigationLink {
            ConnectionSettingsView(
              onLoadSnapshot: actions.signIn.onLoadConnectionSettings,
              relayActions: actions.signIn.relaySwitch
            )
          } label: {
            Label("Sign-In IDs", systemImage: "key")
          }
          .accessibilityIdentifier("settings-sign-in-ids-link")
        }

        Section {
          Toggle(
            isOn: Binding(
              get: { appSettings.pushBadgesEnabled },
              set: { newValue in
                Task {
                  await togglePushBadges(newValue)
                }
              }
            )
          ) {
            HStack {
              Text("Immediate Push Badges")
              if isUpdatingPushBadges {
                Spacer()
                ProgressView()
                  .controlSize(.small)
              }
            }
          }
          .disabled(isUpdatingPushBadges || (accounts.isEmpty && !appSettings.pushBadgesEnabled))
          .accessibilityIdentifier("settings-push-badges-toggle")
        } header: {
          Text("Notifications")
        } footer: {
          Text(
            "Rook's relay sends your unread count, encrypted and with no email content, to the Bark app. On iOS 27 or later, a Shortcuts automation can set it as Rook's own icon badge."
          )
        }

        barkSection

        Section("Triage & Reading") {
          Picker("Auto-Advance", selection: $appSettings.autoAdvanceDirection) {
            Text("Older Message").tag(AutoAdvanceDirection.older)
            Text("Newer Message").tag(AutoAdvanceDirection.newer)
            Text("Back to List").tag(AutoAdvanceDirection.backToList)
          }
          .accessibilityIdentifier("settings-auto-advance-picker")

          Picker("Leading Swipe", selection: $appSettings.swipeConfig.leading) {
            Text("Mark Read / Unread").tag(SwipeAction.toggleRead)
            Text("Archive").tag(SwipeAction.archive)
            Text("Delete").tag(SwipeAction.delete)
          }
          .accessibilityIdentifier("settings-leading-swipe-picker")

          Picker(
            "Primary Trailing Swipe",
            selection: Binding(
              get: { appSettings.swipeConfig.trailing.first ?? .archive },
              set: { newPrimary in
                let secondary: SwipeAction = newPrimary == .delete ? .archive : .delete
                appSettings.swipeConfig.trailing = [newPrimary, secondary]
              }
            )
          ) {
            Text("Archive").tag(SwipeAction.archive)
            Text("Delete").tag(SwipeAction.delete)
            Text("Mark Read / Unread").tag(SwipeAction.toggleRead)
          }
          .accessibilityIdentifier("settings-trailing-swipe-picker")
        }

        Section {
          Picker("Remote Images", selection: $appSettings.remoteImagePolicy) {
            Text("Block All").tag(RemoteImagePolicy.blockAll)
            Text("Block Trackers & Pixels").tag(RemoteImagePolicy.smartTrackersAndPixels)
            Text("Load All").tag(RemoteImagePolicy.loadAll)
          }
          .accessibilityIdentifier("settings-remote-image-picker")
        } header: {
          Text("Privacy")
        } footer: {
          Text(
            "Block Trackers & Pixels strips 1x1 tracking pixels and known open-tracking URLs while preserving regular images."
          )
        }

        aboutSection
      }
      .navigationTitle("Settings")
      .navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .confirmationAction) {
          Button("Done", action: onDismiss)
            .accessibilityIdentifier("settings-done-button")
        }
      }
      .onAppear {
        let isFirstAppearance = barkSnapshot == nil
        let previousRelayHost = e2eeKeyRelayHost
        refreshPushState()
        // Later appearances must not discard a generated key that is not saved yet, unless the
        // relay address changed (a key from another relay must never be reused).
        if isFirstAppearance {
          e2eeKey = barkSnapshot?.e2eeKey ?? ""
          e2eeKeyRelayHost = barkSnapshot?.relayHost
          barkDeliveryModeInput = appSettings.barkDeliveryMode
        } else if barkSnapshot?.relayHost != previousRelayHost {
          e2eeKey = barkSnapshot?.e2eeKey ?? ""
          e2eeKeyRelayHost = barkSnapshot?.relayHost
          isE2EEKeyRevealed = false
        }
        startAccountsObservation()
      }
      .onChange(of: scenePhase) { _, newPhase in
        // Suspending the database in the middle of an update ends an observation for good. Behind
        // another screen none is running, and one started there would outlive Settings.
        if newPhase == .active, accountsObservation != nil {
          startAccountsObservation()
        }
      }
      .onDisappear {
        accountsObservation?.cancel()
        accountsObservation = nil
      }
      // Sync and relay replies change push settings while this screen is open. Only the saved
      // state is re-read, so typed values stay as they are unless the relay host itself changed.
      .onReceive(
        NotificationCenter.default.publisher(for: UserDefaults.didChangeNotification)
          .receive(on: DispatchQueue.main)
      ) { _ in
        // The first appearance loads the snapshot itself, along with the editable values.
        guard barkSnapshot != nil else { return }
        let previousRelayHost = e2eeKeyRelayHost
        refreshPushState()
        if barkSnapshot?.relayHost != previousRelayHost {
          e2eeKey = barkSnapshot?.e2eeKey ?? ""
          e2eeKeyRelayHost = barkSnapshot?.relayHost
          isE2EEKeyRevealed = false
        }
      }
      .onChange(of: appSettings.autoAdvanceDirection) { _, newValue in
        var latest = AppSettings.load()
        latest.autoAdvanceDirection = newValue
        latest.save()
      }
      .onChange(of: appSettings.swipeConfig) { _, newValue in
        var latest = AppSettings.load()
        latest.swipeConfig = newValue
        latest.save()
      }
      .onChange(of: appSettings.remoteImagePolicy) { _, newValue in
        var latest = AppSettings.load()
        latest.remoteImagePolicy = newValue
        latest.save()
      }
      .confirmationDialog(
        "Add Account",
        isPresented: $showAddAccountDialog,
        titleVisibility: .visible
      ) {
        Button("Google (Gmail / Workspace)") {
          Task { await signInFlow.start(.newAccount(.gmail)) }
        }
        Button("Microsoft (Outlook.com)") {
          Task { await signInFlow.start(.newAccount(.graph)) }
        }
        Button("Cancel", role: .cancel) {}
      }
      .signInFlow(signInFlow) {
        showSignInIDs = true
      }
      .navigationDestination(isPresented: $showSignInIDs) {
        ConnectionSettingsView(
          onLoadSnapshot: actions.signIn.onLoadConnectionSettings,
          relayActions: actions.signIn.relaySwitch
        )
      }
      .onChange(of: signInFlow.isRunning) { _, isRunning in
        if !isRunning {
          refreshPushState()
        }
      }
      .alert(
        "Remove Account?",
        isPresented: Binding(
          get: { accountPendingRemoval != nil },
          set: { if !$0 { accountPendingRemoval = nil } }
        ),
        presenting: accountPendingRemoval
      ) { account in
        Button("Remove", role: .destructive) {
          accountPendingRemoval = nil
          Task { await removeAccount(account) }
        }
        Button("Cancel", role: .cancel) {
          accountPendingRemoval = nil
        }
      } message: { account in
        Text(
          "This will sign out \(account.email), revoke tokens, and delete cached mail on this device."
        )
      }
      .alert(
        "Settings Error",
        isPresented: Binding(
          get: { errorMessage != nil },
          set: { if !$0 { errorMessage = nil } }
        )
      ) {
        Button("OK", role: .cancel) { errorMessage = nil }
      } message: {
        Text(errorMessage ?? "")
      }
    }
  }

  // MARK: - About

  private var aboutSection: some View {
    Section("About") {
      Text("Version \(appVersion)")
        .accessibilityIdentifier("settings-version")
      NavigationLink("Licences") {
        LicencesView()
      }
      .accessibilityIdentifier("settings-licences-link")
    }
  }

  private var appVersion: String {
    Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "unknown"
  }

  // MARK: - Bark Push

  private var savedE2EEKey: String {
    barkSnapshot?.e2eeKey ?? ""
  }

  /// The address is only usable once this iPhone is enrolled and the relay has the setup.
  private var availableBarkAddress: URL? {
    barkSnapshot?.isDeviceRegistered == true ? barkSnapshot?.barkAddress : nil
  }

  private var unsavedCaption: some View {
    Text("Not saved yet")
      .font(.caption)
      .foregroundStyle(.orange)
  }

  private var barkSection: some View {
    Section {
      if barkSnapshot?.hasRelayAddressMismatch == true {
        Label(
          "Relay address changed. Reconnect to use the new relay.",
          systemImage: "exclamationmark.triangle.fill"
        )
        .font(.subheadline)
        .foregroundStyle(.orange)
        .accessibilityIdentifier("settings-relay-changed-notice")
      }

      if let notice = barkSnapshot?.notice {
        Label(noticeText(notice), systemImage: "exclamationmark.triangle.fill")
          .font(.subheadline)
          .foregroundStyle(.orange)
          .accessibilityIdentifier("settings-push-notice")
      }

      enrollmentRows
      barkServerRows
      barkKeyRows

      Picker("Alert Style", selection: $barkDeliveryModeInput) {
        Text("Silent / Badge Sync").tag(BarkDeliveryMode.passive)
        Text("Banner on New Mail").tag(BarkDeliveryMode.active)
      }
      .accessibilityIdentifier("settings-bark-delivery-picker")
      if barkDeliveryModeInput != appSettings.barkDeliveryMode {
        unsavedCaption
      }

      barkActionRows
    } header: {
      Text("Bark Push")
    } footer: {
      Text(
        "In Bark's Server List, delete api.day.app before you allow notifications. Keep this address private."
      )
    }
  }

  @ViewBuilder
  private var enrollmentRows: some View {
    let isRegistered = barkSnapshot?.isDeviceRegistered ?? false
    Label(
      isRegistered ? "Device enrolled" : "Not enrolled",
      systemImage: isRegistered ? "checkmark.seal.fill" : "seal"
    )
    .foregroundStyle(isRegistered ? .green : .secondary)
    .accessibilityIdentifier("settings-bark-status")

    if !isRegistered {
      SecureField("Relay Enrollment Secret", text: $enrollSecret)
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        .accessibilityIdentifier("settings-enroll-secret-field")
    }
  }

  @ViewBuilder
  private var barkServerRows: some View {
    Button {
      addToBark()
    } label: {
      Label("Add to Bark", systemImage: "plus.app")
    }
    .disabled(availableBarkAddress == nil)
    .accessibilityIdentifier("settings-bark-add-button")

    Button {
      if let address = availableBarkAddress {
        copyBriefly(address.absoluteString)
      }
    } label: {
      Label("Copy Bark Address", systemImage: "doc.on.doc")
    }
    .disabled(availableBarkAddress == nil)
    .accessibilityIdentifier("settings-bark-copy-address-button")

    if availableBarkAddress == nil {
      Text("Save Bark Settings first to get the address.")
        .font(.caption)
        .foregroundStyle(.secondary)
    }
  }

  @ViewBuilder
  private var barkKeyRows: some View {
    VStack(alignment: .leading, spacing: 4) {
      HStack {
        Group {
          if isE2EEKeyRevealed {
            TextField("Encryption Key", text: $e2eeKey)
              .font(.system(.footnote, design: .monospaced))
          } else {
            SecureField("Encryption Key", text: $e2eeKey)
          }
        }
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        .accessibilityIdentifier("settings-bark-e2ee-key-field")

        Button {
          isE2EEKeyRevealed.toggle()
        } label: {
          Image(systemName: isE2EEKeyRevealed ? "eye.slash" : "eye")
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(isE2EEKeyRevealed ? "Hide Key" : "Show Key")
        .accessibilityIdentifier("settings-bark-e2ee-reveal-toggle")
      }
      if e2eeKey != savedE2EEKey {
        unsavedCaption
      }
    }

    Button {
      if savedE2EEKey.isEmpty {
        generateKey()
      } else {
        isConfirmingKeyReplacement = true
      }
    } label: {
      Label("Generate", systemImage: "key")
    }
    .accessibilityIdentifier("settings-bark-generate-key-button")
    .confirmationDialog(
      "Replace the encryption key?",
      isPresented: $isConfirmingKeyReplacement,
      titleVisibility: .visible
    ) {
      Button("Replace Key", role: .destructive) { generateKey() }
      Button("Cancel", role: .cancel) {}
    } message: {
      Text(
        "Notifications will show Decryption Failed until you save here and paste the new key into Bark."
      )
    }

    Button {
      copyBriefly(e2eeKey)
    } label: {
      Label("Copy Key (60s)", systemImage: "doc.on.clipboard")
    }
    .disabled(e2eeKey.isEmpty)
    .accessibilityIdentifier("settings-bark-copy-key-button")
  }

  @ViewBuilder
  private var barkActionRows: some View {
    Button {
      Task { await saveBarkSettings() }
    } label: {
      HStack {
        Text("Save Bark Settings")
        if isSavingBark {
          Spacer()
          ProgressView()
            .controlSize(.small)
        }
      }
    }
    .disabled(isSavingBark || isUnregistering || e2eeKey.isEmpty)
    .accessibilityIdentifier("settings-bark-save-button")

    Button("Send Test Push") {
      Task { await sendTestPush() }
    }
    .disabled(
      !(barkSnapshot?.hasSavedCredentials == true && barkSnapshot?.isDeviceRegistered == true)
    )
    .accessibilityIdentifier("settings-bark-test-button")

    if let barkMessage {
      Text(barkMessage.text)
        .font(.footnote)
        .foregroundStyle(barkMessage.isFailure ? Color.red : Color.secondary)
        .accessibilityIdentifier("settings-bark-message")
    }

    if barkSnapshot?.isDeviceRegistered == true {
      Button("Unregister Device", role: .destructive) {
        isConfirmingUnregister = true
      }
      .disabled(isSavingBark || isUnregistering)
      .accessibilityIdentifier("settings-bark-unregister-button")
      .confirmationDialog(
        "Unregister this iPhone?",
        isPresented: $isConfirmingUnregister,
        titleVisibility: .visible
      ) {
        Button("Unregister Device", role: .destructive) {
          Task { await unregisterDevice() }
        }
        Button("Cancel", role: .cancel) {}
      } message: {
        Text(
          "Push turns off and the relay deletes this iPhone and its accounts. The saved Bark address and key are deleted from this iPhone, so you must replace the old server entry in Bark."
        )
      }
    }
  }

  private func noticeText(_ notice: PushNotice) -> String {
    switch notice {
    case .barkNeedsSetup:
      "Push is not set up on the relay. Tap Save Bark Settings, then open Bark once."
    case .deviceRemoved:
      "This iPhone was removed from the relay, usually after 30 days without opening Rook. Enter the enrollment secret and tap Save, then turn on Immediate Push Badges and sign in to each account again. Then open Bark once."
    }
  }

  /// Re-reads what a push action may have changed, whether or not it succeeded.
  private func refreshPushState() {
    appSettings = AppSettings.load()
    barkSnapshot = actions.onLoadBarkSnapshot()
  }

  /// Keeps a secret on this iPhone's clipboard for one minute only.
  private func copyBriefly(_ value: String) {
    UIPasteboard.general.setItems(
      [[UTType.utf8PlainText.identifier: value]],
      options: [.expirationDate: Date().addingTimeInterval(60), .localOnly: true]
    )
  }

  private func addToBark() {
    let unreserved = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
    guard
      let address = barkSnapshot?.barkAddress?.absoluteString
        .addingPercentEncoding(withAllowedCharacters: unreserved),
      let url = URL(string: "bark://addServer?address=\(address)")
    else {
      return
    }
    openURL(url) { accepted in
      if !accepted {
        errorMessage = "Install Bark first."
      }
    }
  }

  private func generateKey() {
    do {
      e2eeKey = try actions.onGenerateBarkE2EEKey()
      e2eeKeyRelayHost = barkSnapshot?.relayHost
      isE2EEKeyRevealed = true
    } catch {
      errorMessage = error.localizedDescription
    }
  }

  private func saveBarkSettings() async {
    isSavingBark = true
    barkMessage = nil
    defer { isSavingBark = false }
    do {
      try await actions.onSaveBarkPush(
        enrollSecret.isEmpty ? nil : enrollSecret,
        e2eeKey,
        barkDeliveryModeInput
      )
      enrollSecret = ""
      refreshPushState()
      barkMessage = BarkMessage(
        text: appSettings.pushBadgesEnabled
          ? "Saved." : "Saved. Now turn on Immediate Push Badges."
      )
    } catch {
      refreshPushState()
      // Enrollment can succeed before a later step fails, and then the secret is spent.
      if barkSnapshot?.isDeviceRegistered == true {
        enrollSecret = ""
      }
      showBarkFailure(error)
    }
  }

  private func sendTestPush() async {
    barkMessage = nil
    do {
      try await actions.onSendTestBarkPush()
      barkMessage = BarkMessage(text: "Test push sent.")
    } catch {
      showBarkFailure(error)
    }
    refreshPushState()
  }

  private func showBarkFailure(_ error: any Error) {
    let text = error.localizedDescription
    barkMessage = BarkMessage(text: text, isFailure: true)
    AccessibilityNotification.Announcement(text).post()
  }

  private func unregisterDevice() async {
    isUnregistering = true
    barkMessage = nil
    defer { isUnregistering = false }
    do {
      try await actions.onUnregisterDevice()
      refreshPushState()
      e2eeKey = savedE2EEKey
      isE2EEKeyRevealed = false
    } catch {
      refreshPushState()
      errorMessage = error.localizedDescription
    }
  }

  private func accountSubtitle(_ account: Account) -> String {
    let providerName = account.provider == .gmail ? "Google" : "Outlook.com"
    let pushText: String
    switch account.pushAuthState {
    case .active: pushText = "Push active"
    case .needsReauth: pushText = "Push needs re-auth"
    case .disabled: pushText = "Push off"
    }
    return "\(providerName) · \(pushText)"
  }

  private func startAccountsObservation() {
    let observation = ValueObservation.tracking { db in
      try MailDatabase.fetchAccounts(in: db)
    }
    accountsObservation = observation.start(
      in: database.writer,
      onError: { _ in },
      onChange: { updated in
        accounts = updated
      }
    )
  }

  private func togglePushBadges(_ enable: Bool) async {
    isUpdatingPushBadges = true
    defer { isUpdatingPushBadges = false }
    do {
      try await actions.onTogglePushBadges(enable, accounts)
    } catch MailError.cancelled {
      errorMessage = "Push badge setup was cancelled. All changes were rolled back."
    } catch {
      errorMessage = error.localizedDescription
    }
    refreshPushState()
  }

  private func finishPushSetup(for account: Account) async {
    isUpdatingPushBadges = true
    defer { isUpdatingPushBadges = false }
    do {
      try await actions.onFinishPushBadgeSetup(account)
    } catch MailError.cancelled {
      // User dismissed OAuth sheet
    } catch {
      errorMessage = error.localizedDescription
    }
    refreshPushState()
  }

  private func removeAccount(_ account: Account) async {
    do {
      try await actions.onRemoveAccount(account)
    } catch {
      errorMessage = error.localizedDescription
    }
    refreshPushState()
  }
}

/// Shows the licence texts of the software Rook contains, from the app's `ThirdPartyNotices.txt`.
private struct LicencesView: View {
  private static let headingPrefix = "== "

  /// One view per paragraph, because a single text this long can be too tall to draw.
  @State private var paragraphs: [String] = []

  var body: some View {
    ScrollView {
      LazyVStack(alignment: .leading, spacing: 12) {
        ForEach(Array(paragraphs.enumerated()), id: \.offset) { _, paragraph in
          if paragraph.hasPrefix(Self.headingPrefix) {
            Text(verbatim: String(paragraph.dropFirst(Self.headingPrefix.count)))
              .font(.headline)
              .padding(.top, 12)
              .accessibilityAddTraits(.isHeader)
          } else {
            Text(verbatim: paragraph)
              .font(.footnote)
              .textSelection(.enabled)
          }
        }
      }
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding()
    }
    .navigationTitle("Licences")
    .navigationBarTitleDisplayMode(.inline)
    .onAppear { paragraphs = Self.loadParagraphs() }
  }

  private static func loadParagraphs() -> [String] {
    guard
      let url = Bundle.main.url(forResource: "ThirdPartyNotices", withExtension: "txt"),
      let text = try? String(contentsOf: url, encoding: .utf8)
    else {
      return ["The licence texts are missing from this copy of Rook."]
    }
    return text.trimmingCharacters(in: .newlines).components(separatedBy: "\n\n")
  }
}
