import GRDB
import MailCore
import MailStore
import SwiftUI

public struct SettingsActions: Sendable {
  public let onAddAccount: @Sendable (MailProviderKind) async throws -> Void
  public let onRemoveAccount: @Sendable (Account) async throws -> Void
  public let onTogglePushBadges:
    @Sendable (_ enable: Bool, _ accounts: [Account]) async throws -> Void
  public let onFinishPushBadgeSetup: @Sendable (Account) async throws -> Void

  public init(
    onAddAccount: @escaping @Sendable (MailProviderKind) async throws -> Void,
    onRemoveAccount: @escaping @Sendable (Account) async throws -> Void,
    onTogglePushBadges:
      @escaping @Sendable (_ enable: Bool, _ accounts: [Account]) async throws -> Void,
    onFinishPushBadgeSetup: @escaping @Sendable (Account) async throws -> Void
  ) {
    self.onAddAccount = onAddAccount
    self.onRemoveAccount = onRemoveAccount
    self.onTogglePushBadges = onTogglePushBadges
    self.onFinishPushBadgeSetup = onFinishPushBadgeSetup
  }
}

public struct SettingsView: View {
  private let database: MailDatabase
  private let actions: SettingsActions
  private let onDismiss: () -> Void

  @State private var accounts: [Account] = []
  @State private var appSettings: AppSettings = AppSettings.load()
  @State private var accountsObservation: AnyDatabaseCancellable?
  @State private var isUpdatingPushBadges: Bool = false
  @State private var showAddAccountDialog: Bool = false
  @State private var accountPendingRemoval: Account?
  @State private var errorMessage: String?

  public init(
    database: MailDatabase,
    actions: SettingsActions,
    onDismiss: @escaping () -> Void
  ) {
    self.database = database
    self.actions = actions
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
          .accessibilityIdentifier("settings-add-account-button")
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
            "When enabled, a metadata-only push relay updates your app icon badge immediately without storing email bodies or subjects."
          )
        }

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
        appSettings = AppSettings.load()
        startAccountsObservation()
      }
      .onDisappear {
        accountsObservation?.cancel()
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
          Task { await addAccount(provider: .gmail) }
        }
        Button("Microsoft (Outlook.com)") {
          Task { await addAccount(provider: .graph) }
        }
        Button("Cancel", role: .cancel) {}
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
      appSettings = AppSettings.load()
    } catch MailError.cancelled {
      appSettings = AppSettings.load()
      errorMessage = "Push badge setup was cancelled. All changes were rolled back."
    } catch {
      appSettings = AppSettings.load()
      errorMessage = error.localizedDescription
    }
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
  }

  private func addAccount(provider: MailProviderKind) async {
    do {
      try await actions.onAddAccount(provider)
    } catch MailError.cancelled {
      // User dismissed OAuth sheet
    } catch {
      errorMessage = error.localizedDescription
    }
  }

  private func removeAccount(_ account: Account) async {
    do {
      try await actions.onRemoveAccount(account)
    } catch {
      errorMessage = error.localizedDescription
    }
  }
}
