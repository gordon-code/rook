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

/// Everything the Sign-in IDs screen needs when it opens.
public struct ConnectionSettingsSnapshot: Equatable, Sendable {
  public let builtIn: BuiltInConnectionSettings
  public let saved: SavedConnectionSettings
  public let hasAccounts: Bool
  public let logins: [AccountLoginID]

  public init(
    builtIn: BuiltInConnectionSettings,
    saved: SavedConnectionSettings,
    hasAccounts: Bool,
    logins: [AccountLoginID]
  ) {
    self.builtIn = builtIn
    self.saved = saved
    self.hasAccounts = hasAccounts
    self.logins = logins
  }
}

/// Holds draft edits and validation rules for the Sign-in IDs screen.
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

  let builtIn: BuiltInConnectionSettings
  private(set) var saved: SavedConnectionSettings
  let hasAccounts: Bool
  let logins: [AccountLoginID]

  private(set) var enteredGoogleIDs: [GoogleSignInID]
  var newGoogleIDText: String = ""
  var newGoogleNameText: String = ""
  var microsoftIDText: String
  var pendingRemoval: RemovalConfirmation?

  init(snapshot: ConnectionSettingsSnapshot) {
    self.builtIn = snapshot.builtIn
    self.saved = snapshot.saved
    self.hasAccounts = snapshot.hasAccounts
    self.logins = snapshot.logins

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

  var canSave: Bool {
    googleInputError == nil && microsoftError == nil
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

  /// Saves to `defaults`. Returns `false` if validation fails or if removing an in-use Microsoft
  /// ID needs confirmation first.
  @discardableResult
  func save(
    to defaults: UserDefaults = .standard,
    confirmedMicrosoftRemoval: Bool = false
  ) -> Bool {
    guard canSave else { return false }

    let finalMicrosoftID: MicrosoftSignInID?
    switch microsoftValidation {
    case .empty:
      finalMicrosoftID = nil
    case .valid(let parsed):
      finalMicrosoftID = parsed
    case .invalid:
      return false
    }

    if !confirmedMicrosoftRemoval,
      let oldMS = saved.microsoftID,
      oldMS != builtIn.microsoftID,
      finalMicrosoftID?.id != oldMS.id
    {
      let usedBy = logins(for: oldMS.id, provider: .graph).map(\.email)
      if !usedBy.isEmpty {
        pendingRemoval = .microsoftID(usedBy: usedBy)
        return false
      }
    }

    var finalGoogleIDs = enteredGoogleIDs
    if case .valid(let pending) = googleInputValidation {
      finalGoogleIDs.append(pending)
    }

    var updated = SavedConnectionSettings.load(from: defaults)
    updated.googleIDs = finalGoogleIDs
    updated.microsoftID = finalMicrosoftID
    updated.save(to: defaults)

    saved = updated
    enteredGoogleIDs = finalGoogleIDs
    newGoogleIDText = ""
    newGoogleNameText = ""
    pendingRemoval = nil
    return true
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

/// Lets the user view built-in sign-in IDs and add or remove their own Google and Microsoft IDs.
public struct ConnectionSettingsView: View {
  private let onLoadSnapshot: @Sendable () async throws -> ConnectionSettingsSnapshot
  private let onDismiss: (() -> Void)?

  @Environment(\.dismiss) private var dismiss
  @Environment(\.dynamicTypeSize) private var dynamicTypeSize
  @State private var editor: ConnectionSettingsEditor?
  @State private var loadError: String?

  public init(
    onLoadSnapshot: @escaping @Sendable () async throws -> ConnectionSettingsSnapshot,
    onDismiss: (() -> Void)? = nil
  ) {
    self.onLoadSnapshot = onLoadSnapshot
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
          if editor.save() {
            closeScreen()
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
          if editor.save(confirmedMicrosoftRemoval: true) {
            closeScreen()
          }
        }
      }
      Button("Cancel", role: .cancel) {
        editor.pendingRemoval = nil
      }
    } message: { confirmation in
      Text(confirmation.message)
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
