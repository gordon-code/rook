import GRDB
import MailCore
import MailRenderer
import MailStore
import MailSync
import SwiftUI

public typealias AutoAdvanceCallback =
  @MainActor (_ threadID: ThreadRowID, _ op: MutationOp) -> Void

public enum InboxFolder: String, CaseIterable, Identifiable, Sendable {
  case inbox
  case archive
  case trash
  case drafts
  case sent

  public var id: String { rawValue }

  public var title: String {
    switch self {
    case .inbox: return "Inbox"
    case .archive: return "Archive"
    case .trash: return "Trash"
    case .drafts: return "Drafts"
    case .sent: return "Sent"
    }
  }

  public var systemImage: String {
    switch self {
    case .inbox: return "tray"
    case .archive: return "archivebox"
    case .trash: return "trash"
    case .drafts: return "doc.text"
    case .sent: return "paperplane"
    }
  }

  public var folderFlags: FolderFlags {
    switch self {
    case .inbox: return .inbox
    case .archive: return .archive
    case .trash: return .trash
    case .drafts: return .draft
    case .sent: return .sent
    }
  }
}

public struct InboxActions: Sendable {
  public let signIn: SignInActions
  public let onReauthPushBadges: @Sendable (Account) async throws -> Void
  public let isPushDeviceRegistered: @Sendable () -> Bool
  public let onSearchRemote:
    @Sendable (_ query: String, _ includeArchiveAndTrash: Bool) async -> [ThreadSummary]
  public let onSyncNow: @Sendable () async -> Void
  public let onRemoveAccount: @Sendable (Account) async throws -> Void
  public let onDownloadAttachment: @Sendable (Attachment) async throws -> Data
  public let onDebugTriggerSync: (@Sendable () async -> Void)?

  public init(
    signIn: SignInActions,
    onReauthPushBadges: @escaping @Sendable (Account) async throws -> Void,
    isPushDeviceRegistered: @escaping @Sendable () -> Bool = { true },
    onSearchRemote:
      @escaping @Sendable (_ query: String, _ includeArchiveAndTrash: Bool) async -> [ThreadSummary],
    onSyncNow: @escaping @Sendable () async -> Void,
    onRemoveAccount: @escaping @Sendable (Account) async throws -> Void,
    onDownloadAttachment: @escaping @Sendable (Attachment) async throws -> Data = { _ in
      throw MailError.networkUnavailable
    },
    onDebugTriggerSync: (@Sendable () async -> Void)? = nil
  ) {
    self.signIn = signIn
    self.onReauthPushBadges = onReauthPushBadges
    self.isPushDeviceRegistered = isPushDeviceRegistered
    self.onSearchRemote = onSearchRemote
    self.onSyncNow = onSyncNow
    self.onRemoveAccount = onRemoveAccount
    self.onDownloadAttachment = onDownloadAttachment
    self.onDebugTriggerSync = onDebugTriggerSync
  }
}

public struct InboxScreen<DetailView: View, ComposeSheetView: View, SettingsSheetView: View>: View {
  private let database: MailDatabase
  private let syncEngine: SyncEngine
  private let outboxProcessor: OutboxProcessor
  @Bindable private var selectionStore: SelectionStore
  private let actions: InboxActions
  private let detailContent:
    (
      ThreadSummary,
      FolderFlags,
      AppSettings,
      @escaping AutoAdvanceCallback,
      @escaping (ComposeContext) -> Void
    ) -> DetailView
  private let composeSheet: (ComposeContext, @escaping () -> Void) -> ComposeSheetView
  private let settingsSheet: (@escaping () -> Void) -> SettingsSheetView

  @Environment(\.scenePhase) private var scenePhase
  @State private var accounts: [Account] = []
  @State private var threads: [ThreadSummary] = []
  @State private var drafts: [Draft] = []
  @State private var selectedAccountId: UUID?
  @State private var selectedFolder: InboxFolder = .inbox
  @State private var selectedThread: ThreadSummary?
  @State private var preferredColumn: NavigationSplitViewColumn = .content
  @State private var appSettings: AppSettings = AppSettings.load()

  @State private var searchQuery: String = ""
  @State private var includeArchiveAndTrash: Bool = true
  @State private var searchResults: [ThreadSummary] = []
  @State private var isSearchingRemote: Bool = false
  @State private var searchTask: Task<Void, Never>?

  @State private var showAddAccountSheet: Bool = false
  @State private var showSignInIDsSheet: Bool = false
  @State private var activeComposeContext: ComposeContext?
  @State private var showSettingsSheet: Bool = false
  @State private var queuedDraftPendingCancel: Draft?
  @State private var errorAlertMessage: String?
  @State private var isAdminPolicyAlertPresented: Bool = false
  @State private var signInFlow: SignInFlow
  @State private var isPushReauthInFlight: Bool = false

  @State private var accountsObservation: AnyDatabaseCancellable?
  @State private var threadsObservation: AnyDatabaseCancellable?
  @State private var draftsObservation: AnyDatabaseCancellable?
  @State private var isPushDeviceRegistered = false

  public init(
    database: MailDatabase,
    syncEngine: SyncEngine,
    outboxProcessor: OutboxProcessor,
    selectionStore: SelectionStore,
    actions: InboxActions,
    @ViewBuilder detailContent:
      @escaping (
        ThreadSummary,
        FolderFlags,
        AppSettings,
        @escaping AutoAdvanceCallback,
        @escaping (ComposeContext) -> Void
      ) -> DetailView,
    @ViewBuilder composeSheet: @escaping (ComposeContext, @escaping () -> Void) -> ComposeSheetView,
    @ViewBuilder settingsSheet: @escaping (@escaping () -> Void) -> SettingsSheetView
  ) {
    self.database = database
    self.syncEngine = syncEngine
    self.outboxProcessor = outboxProcessor
    self.selectionStore = selectionStore
    self.actions = actions
    _signInFlow = State(initialValue: SignInFlow(actions: actions.signIn))
    self.detailContent = detailContent
    self.composeSheet = composeSheet
    self.settingsSheet = settingsSheet
  }

  private var trimmedSearchQuery: String {
    searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
  }

  private var isSearchActive: Bool {
    !trimmedSearchQuery.isEmpty
  }

  private var displayedThreads: [ThreadSummary] {
    isSearchActive ? searchResults : threads
  }

  private var showBatchMoveToInbox: Bool {
    selectedFolder == .archive || selectedFolder == .trash || isSearchActive
  }

  private var navigationTitle: String {
    if let accountId = selectedAccountId,
      let account = accounts.first(where: { $0.id == accountId })
    {
      return "\(selectedFolder.title) · \(account.email)"
    }
    return selectedFolder == .inbox ? "Unified Inbox" : selectedFolder.title
  }

  public var body: some View {
    alertsAndSheetsApplied
  }

  @ViewBuilder
  private var splitViewContent: some View {
    NavigationSplitView(preferredCompactColumn: $preferredColumn) {
      sidebarContent
        .navigationTitle("Rook")
    } content: {
      listColumnContent
        .navigationTitle(navigationTitle)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
          listToolbarContent
        }
    } detail: {
      detailColumnContent
    }
  }

  @ViewBuilder
  private var detailColumnContent: some View {
    if let selectedThread {
      detailContent(
        selectedThread,
        selectedFolder.folderFlags,
        appSettings,
        { threadRowID, op in
          performSingleThreadMutation(threadRowID: threadRowID, op: op)
        },
        { composeContext in
          activeComposeContext = composeContext
        }
      )
      .id(selectedThread.id)
    } else {
      ContentUnavailableView(
        "Select a Message",
        systemImage: "envelope",
        description: Text("Choose a conversation to read.")
      )
    }
  }

  @ViewBuilder
  private var lifecycleApplied: some View {
    splitViewContent
      .onChange(of: selectedThread) { _, newThread in
        preferredColumn = newThread == nil ? .content : .detail
      }
      .searchable(text: $searchQuery, prompt: "Search mail")
      .onAppear {
        appSettings = AppSettings.load()
        startAccountsObservation()
        restartThreadsObservation()
        restartDraftsObservation()
      }
      .onChange(of: scenePhase) { _, newPhase in
        // Suspending the database in the middle of an update ends an observation for good.
        guard newPhase == .active else { return }
        startAccountsObservation()
        restartThreadsObservation()
        restartDraftsObservation()
      }
      .onDisappear {
        accountsObservation?.cancel()
        threadsObservation?.cancel()
        draftsObservation?.cancel()
        searchTask?.cancel()
      }
      .onChange(of: selectedAccountId) { _, _ in
        selectedThread = nil
        preferredColumn = .content
        selectionStore.clear()
        restartThreadsObservation()
        restartDraftsObservation()
        if isSearchActive {
          triggerSearch(query: trimmedSearchQuery)
        }
      }
      .onChange(of: selectedFolder) { _, _ in
        selectedThread = nil
        preferredColumn = .content
        selectionStore.clear()
        restartThreadsObservation()
      }
      .onChange(of: appSettings.sortOrder) { _, newOrder in
        var updated = AppSettings.load()
        updated.sortOrder = newOrder
        updated.save()
        restartThreadsObservation()
      }
      .onChange(of: searchQuery) { oldValue, newValue in
        let wasActive = !oldValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let isNowActive = !trimmed.isEmpty
        if wasActive != isNowActive {
          selectionStore.clear()
        }
        if trimmed.isEmpty {
          searchTask?.cancel()
          searchResults = []
          isSearchingRemote = false
        } else {
          triggerSearch(query: trimmed)
        }
      }
      .onChange(of: accounts) { _, _ in
        refreshPushDeviceRegistration()
      }
      .onChange(of: includeArchiveAndTrash) { _, _ in
        if isSearchActive {
          selectionStore.clear()
          triggerSearch(query: trimmedSearchQuery)
        }
      }
  }

  @ViewBuilder
  private var alertsAndSheetsApplied: some View {
    lifecycleApplied
      .sheet(item: $activeComposeContext) { composeContext in
        composeSheet(composeContext) {
          activeComposeContext = nil
        }
      }
      .sheet(
        isPresented: $showSettingsSheet,
        onDismiss: {
          appSettings = AppSettings.load()
          refreshPushDeviceRegistration()
        }
      ) {
        settingsSheet {
          showSettingsSheet = false
          appSettings = AppSettings.load()
          refreshPushDeviceRegistration()
        }
      }
      .sheet(
        isPresented: $showSignInIDsSheet,
        onDismiss: {
          refreshPushDeviceRegistration()
        }
      ) {
        NavigationStack {
          ConnectionSettingsView(
            onLoadSnapshot: actions.signIn.onLoadConnectionSettings,
            relayActions: actions.signIn.relaySwitch
          ) {
            showSignInIDsSheet = false
          }
        }
      }
      .confirmationDialog(
        "Add Account",
        isPresented: $showAddAccountSheet,
        titleVisibility: .visible
      ) {
        Button("Google (Gmail / Workspace)") {
          Task { await signIn(.newAccount(.gmail)) }
        }
        Button("Microsoft (Outlook.com)") {
          Task { await signIn(.newAccount(.graph)) }
        }
        Button("Cancel", role: .cancel) {}
      }
      .signInFlow(signInFlow) {
        showSignInIDsSheet = true
      }
      .alert(
        "Google Workspace Admin Approval Required",
        isPresented: $isAdminPolicyAlertPresented
      ) {
        Button("OK", role: .cancel) {}
      } message: {
        Text(
          "Your Google Workspace administrator blocked access (`admin_policy_enforced`). Allowlist both Rook iOS and Rook Push Relay OAuth Client IDs in Google Workspace Admin Console → Security → API Controls → App Access Control."
        )
      }
      .alert(
        "Error",
        isPresented: Binding(
          get: { errorAlertMessage != nil },
          set: { if !$0 { errorAlertMessage = nil } }
        )
      ) {
        Button("OK", role: .cancel) { errorAlertMessage = nil }
      } message: {
        Text(errorAlertMessage ?? "")
      }
      .alert(
        "Cancel Queued Send?",
        isPresented: Binding(
          get: { queuedDraftPendingCancel != nil },
          set: { if !$0 { queuedDraftPendingCancel = nil } }
        ),
        presenting: queuedDraftPendingCancel
      ) { draft in
        Button("Edit Draft", role: .destructive) {
          queuedDraftPendingCancel = nil
          Task {
            await cancelQueuedSendAndEdit(draft)
          }
        }
        Button("Keep Queued", role: .cancel) {
          queuedDraftPendingCancel = nil
        }
      } message: { _ in
        Text("This message is queued to send. Editing it will cancel the queued send.")
      }
  }

  // MARK: - Sidebar

  private var sidebarContent: some View {
    List {
      Section("Folders") {
        ForEach(InboxFolder.allCases) { folder in
          Button {
            selectedFolder = folder
            preferredColumn = .content
          } label: {
            Label(folder.title, systemImage: folder.systemImage)
              .fontWeight(selectedFolder == folder ? .semibold : .regular)
          }
          .accessibilityIdentifier("folder-\(folder.rawValue)")
        }
      }

      Section("Accounts") {
        Button {
          selectedAccountId = nil
          preferredColumn = .content
        } label: {
          HStack {
            Label("All Accounts", systemImage: "tray.2")
            Spacer()
            if selectedAccountId == nil {
              Image(systemName: "checkmark")
                .foregroundStyle(.tint)
            }
          }
        }

        ForEach(accounts) { account in
          Button {
            selectedAccountId = account.id
            preferredColumn = .content
          } label: {
            HStack {
              VStack(alignment: .leading, spacing: 2) {
                Text(account.email)
                  .lineLimit(1)
                if account.inboxUnreadCount > 0 {
                  Text("\(account.inboxUnreadCount) unread")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
              }
              Spacer()
              if selectedAccountId == account.id {
                Image(systemName: "checkmark")
                  .foregroundStyle(.tint)
              }
            }
          }
        }
      }
    }
  }

  // MARK: - List Column

  @ViewBuilder
  private var listColumnContent: some View {
    if accounts.isEmpty {
      ContentUnavailableView {
        Label("Welcome to Rook", systemImage: "envelope.fill")
      } description: {
        Text(
          "Connect a Gmail, Google Workspace, or Outlook.com account to start syncing your mail."
        )
      } actions: {
        Button("Add Account") {
          showAddAccountSheet = true
        }
        .buttonStyle(.borderedProminent)
        .accessibilityIdentifier("add-account-button")

        Button("Use My Own Sign-In IDs") {
          showSignInIDsSheet = true
        }
        .buttonStyle(.bordered)
        .accessibilityIdentifier("welcome-sign-in-ids-button")
      }
    } else {
      VStack(spacing: 0) {
        reauthBanners

        if isSearchActive {
          searchOptionsBar
        }

        if selectedFolder == .drafts && !isSearchActive {
          draftsListView
        } else {
          MessageListViewRepresentable(
            threads: displayedThreads,
            selectedIDs: selectionStore.selectedIDs,
            swipeConfig: appSettings.swipeConfig,
            autoAdvanceDirection: appSettings.autoAdvanceDirection,
            currentFolder: selectedFolder.folderFlags,
            showFolderBadges: isSearchActive || selectedFolder != .inbox,
            onSelectThread: { thread in
              selectedThread = thread
            },
            onToggleSelection: { rowID in
              selectionStore.toggle(rowID)
            },
            onSwipeAction: { result in
              handleSwipeResult(result)
            },
            onRefresh: {
              await actions.onSyncNow()
            }
          )
        }

        if !selectionStore.selectedIDs.isEmpty {
          batchActionToolbar
        }
      }
    }
  }

  // MARK: - Re-auth Banners

  private var isSigningIn: Bool {
    signInFlow.isRunning || isPushReauthInFlight
  }

  private func refreshPushDeviceRegistration() {
    let hasPushReauthCandidate = accounts.contains {
      $0.authState == .active && $0.pushAuthState == .needsReauth
    }
    isPushDeviceRegistered = hasPushReauthCandidate && actions.isPushDeviceRegistered()
  }

  @ViewBuilder
  private var reauthBanners: some View {
    let iosReauthAccounts = accounts.filter { $0.authState == .needsReauth }
    let pushReauthAccounts =
      isPushDeviceRegistered
      ? accounts.filter { $0.authState == .active && $0.pushAuthState == .needsReauth }
      : []

    ForEach(iosReauthAccounts) { account in
      HStack(spacing: 8) {
        Image(systemName: "exclamationmark.triangle.fill")
          .foregroundStyle(.orange)
        Text("Sign-in expired for \(account.email)")
          .font(.footnote)
          .lineLimit(2)
        Spacer()
        Button("Re-auth") {
          Task { await signIn(.again(account)) }
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.small)
        .disabled(isSigningIn)
      }
      .padding(.horizontal, 12)
      .padding(.vertical, 8)
      .background(Color.orange.opacity(0.12))
    }

    ForEach(pushReauthAccounts) { account in
      HStack(spacing: 8) {
        Image(systemName: "bell.slash.fill")
          .foregroundStyle(.yellow)
        Text("Push Badges paused for \(account.email) — Re-authorize")
          .font(.footnote)
          .lineLimit(2)
        Spacer()
        Button("Re-authorize") {
          Task {
            await reauthPushBadges(for: account)
          }
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .disabled(isSigningIn)
      }
      .padding(.horizontal, 12)
      .padding(.vertical, 8)
      .background(Color.yellow.opacity(0.12))
    }
  }

  private var searchOptionsBar: some View {
    HStack {
      Toggle("Include Archive & Trash", isOn: $includeArchiveAndTrash)
        .toggleStyle(.button)
        .controlSize(.small)
        .accessibilityIdentifier("search-include-archive-trash-toggle")
      Spacer()
      if isSearchingRemote {
        ProgressView()
          .controlSize(.small)
      }
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 6)
    .background(Color(uiColor: .secondarySystemBackground))
  }

  // MARK: - Drafts List

  private var draftsListView: some View {
    List(drafts) { draft in
      Button {
        if draft.sendState == .queuedToSend {
          queuedDraftPendingCancel = draft
        } else if draft.sendState != .sending {
          activeComposeContext = .existingDraft(draft)
        }
      } label: {
        HStack {
          VStack(alignment: .leading, spacing: 4) {
            Text(draft.to.isEmpty ? "(No Recipients)" : draft.to.joined(separator: ", "))
              .font(.headline)
              .lineLimit(1)
            Text(draft.subject.isEmpty ? "(No Subject)" : draft.subject)
              .font(.subheadline)
              .lineLimit(1)
          }
          Spacer()
          draftStateBadge(for: draft.sendState)
        }
      }
      .buttonStyle(.plain)
      .disabled(draft.sendState == .sending)
      .accessibilityIdentifier("draft-row-\(draft.localDraftId.uuidString)")
    }
    .listStyle(.plain)
    .overlay {
      if drafts.isEmpty {
        ContentUnavailableView(
          "No Drafts",
          systemImage: "doc.text",
          description: Text("Drafts you compose or save will appear here.")
        )
      }
    }
  }

  @ViewBuilder
  private func draftStateBadge(for state: DraftSendState) -> some View {
    switch state {
    case .editing:
      Text("Draft")
        .font(.caption2)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(Color.secondary.opacity(0.15), in: Capsule())
    case .queuedToSend:
      Text("Queued — will send when online")
        .font(.caption2)
        .foregroundStyle(.orange)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(Color.orange.opacity(0.15), in: Capsule())
    case .sending:
      HStack(spacing: 4) {
        ProgressView()
          .controlSize(.mini)
        Text("Sending")
          .font(.caption2)
      }
      .foregroundStyle(.tint)
      .padding(.horizontal, 6)
      .padding(.vertical, 2)
      .background(.tint.opacity(0.15), in: Capsule())
    case .failed:
      Text("Failed")
        .font(.caption2)
        .foregroundStyle(.red)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(Color.red.opacity(0.15), in: Capsule())
    }
  }

  // MARK: - Batch Toolbar

  private var batchActionToolbar: some View {
    let selectedThreads = displayedThreads.filter { selectionStore.selectedIDs.contains($0.id) }
    let hasUnread = selectedThreads.contains { $0.unreadCount > 0 }

    return HStack(spacing: 16) {
      Button {
        performBatchMutation(op: hasUnread ? .markRead : .markUnread)
      } label: {
        Label(
          hasUnread ? "Read" : "Unread",
          systemImage: hasUnread ? "envelope.open" : "envelope.badge"
        )
        .labelStyle(.iconOnly)
      }
      .accessibilityIdentifier("batch-toggle-read-button")

      if showBatchMoveToInbox {
        Button {
          performBatchMutation(op: .moveToInbox)
        } label: {
          Label("Move to Inbox", systemImage: "tray.and.arrow.down")
            .labelStyle(.iconOnly)
        }
        .accessibilityIdentifier("batch-move-to-inbox-button")
      }

      if selectedFolder != .archive {
        Button {
          performBatchMutation(op: .archive)
        } label: {
          Label("Archive", systemImage: "archivebox")
            .labelStyle(.iconOnly)
        }
        .accessibilityIdentifier("batch-archive-button")
      }

      Button(role: .destructive) {
        performBatchMutation(op: .delete)
      } label: {
        Label("Delete", systemImage: "trash")
          .labelStyle(.iconOnly)
      }
      .accessibilityIdentifier("batch-delete-button")

      Spacer()

      Text("\(selectionStore.selectedIDs.count) selected")
        .font(.footnote)
        .foregroundStyle(.secondary)

      Button("Clear") {
        selectionStore.clear()
      }
      .font(.footnote)
      .accessibilityIdentifier("batch-clear-selection-button")
    }
    .padding(.horizontal, 16)
    .padding(.vertical, 10)
    .background(.bar)
    .overlay(alignment: .top) {
      Divider()
    }
  }

  // MARK: - Toolbar

  @ToolbarContentBuilder
  private var listToolbarContent: some ToolbarContent {
    ToolbarItem(placement: .topBarLeading) {
      Menu {
        Picker("Folder", selection: $selectedFolder) {
          ForEach(InboxFolder.allCases) { folder in
            Label(folder.title, systemImage: folder.systemImage).tag(folder)
          }
        }
        if !accounts.isEmpty {
          Divider()
          Button("All Accounts") { selectedAccountId = nil }
          ForEach(accounts) { account in
            Button(account.email) { selectedAccountId = account.id }
          }
        }
      } label: {
        Image(systemName: selectedFolder.systemImage)
      }
      .accessibilityIdentifier("folder-switcher-menu")
    }

    ToolbarItemGroup(placement: .topBarTrailing) {
      Menu {
        Picker("Sort Order", selection: $appSettings.sortOrder) {
          Text("Newest First").tag(SortOrder.newest)
          Text("Oldest First").tag(SortOrder.oldest)
          Text("Unread First").tag(SortOrder.unreadFirst)
          Text("Sender").tag(SortOrder.sender)
        }
      } label: {
        Image(systemName: "arrow.up.arrow.down")
      }
      .accessibilityIdentifier("sort-order-menu")

      if let onDebugTriggerSync = actions.onDebugTriggerSync {
        Button {
          Task { await onDebugTriggerSync() }
        } label: {
          Image(systemName: "arrow.triangle.2.circlepath")
        }
        .accessibilityIdentifier("uitest-trigger-background-sync")
      }

      Button {
        activeComposeContext = .new
      } label: {
        Image(systemName: "square.and.pencil")
      }
      .disabled(accounts.isEmpty)
      .accessibilityIdentifier("compose-button")

      Button {
        showSettingsSheet = true
      } label: {
        Image(systemName: "gearshape")
      }
      .accessibilityIdentifier("settings-button")
    }
  }

  // MARK: - GRDB Observations

  private func startAccountsObservation() {
    let observation = ValueObservation.tracking { db in
      try MailDatabase.fetchAccounts(in: db)
    }
    accountsObservation = observation.start(
      in: database.writer,
      onError: { _ in },
      onChange: { updated in
        accounts = updated
        let activeIDs = Set(updated.map(\.id))
        if let currentAccountId = selectedAccountId, !activeIDs.contains(currentAccountId) {
          selectedAccountId = nil
        }
        if let currentThread = selectedThread, !activeIDs.contains(currentThread.accountId) {
          selectedThread = nil
        }
      }
    )
  }

  private func restartThreadsObservation() {
    threadsObservation?.cancel()
    guard selectedFolder != .drafts else {
      threads = []
      return
    }
    let accountId = selectedAccountId
    let folder = selectedFolder.folderFlags
    let sortOrder = appSettings.sortOrder

    let observation = ValueObservation.tracking { db in
      try MailDatabase.fetchThreads(
        accountId: accountId,
        folder: folder,
        sortOrder: sortOrder,
        limit: 200,
        in: db
      )
    }
    threadsObservation = observation.start(
      in: database.writer,
      onError: { _ in },
      onChange: { updated in
        threads = updated
        if !isSearchActive {
          selectionStore.pruneMissing(from: Set(updated.map(\.id)))
        }
      }
    )
  }

  private func restartDraftsObservation() {
    draftsObservation?.cancel()
    let accountId = selectedAccountId
    let observation = ValueObservation.tracking { db -> [Draft] in
      if let accountId {
        return try MailDatabase.fetchDrafts(accountId: accountId, in: db)
      }
      let allAccounts = try MailDatabase.fetchAccounts(in: db)
      var collected: [Draft] = []
      for account in allAccounts {
        collected.append(contentsOf: try MailDatabase.fetchDrafts(accountId: account.id, in: db))
      }
      return collected.sorted { $0.updatedAt > $1.updatedAt }
    }
    draftsObservation = observation.start(
      in: database.writer,
      onError: { _ in },
      onChange: { updated in
        drafts = updated
      }
    )
  }

  // MARK: - Hybrid Search

  private func triggerSearch(query: String) {
    searchTask?.cancel()
    let accountId = selectedAccountId
    let includeArchiveTrash = includeArchiveAndTrash

    searchTask = Task {
      try? await Task.sleep(for: .milliseconds(300))
      guard !Task.isCancelled else { return }

      let localHits =
        (try? await database.writer.read { db in
          try SearchStore.searchThreads(
            accountId: accountId,
            query: query,
            includeArchiveAndTrash: includeArchiveTrash,
            limit: 50,
            in: db
          )
        }) ?? []

      guard !Task.isCancelled else { return }

      searchResults = localHits
      selectionStore.pruneMissing(from: Set(localHits.map(\.id)))
      isSearchingRemote = true

      let remoteHits = await actions.onSearchRemote(query, includeArchiveTrash)
      guard !Task.isCancelled else { return }

      let freshLocalHits =
        (try? await database.writer.read { db in
          try SearchStore.searchThreads(
            accountId: accountId,
            query: query,
            includeArchiveAndTrash: includeArchiveTrash,
            limit: 50,
            in: db
          )
        }) ?? []

      guard !Task.isCancelled else { return }

      isSearchingRemote = false
      let filteredRemote =
        accountId == nil ? remoteHits : remoteHits.filter { $0.accountId == accountId }
      let merged = mergeSearchResults(local: freshLocalHits, remote: filteredRemote)
      searchResults = merged
      selectionStore.pruneMissing(from: Set(merged.map(\.id)))
    }
  }

  // MARK: - Mutations & Auto-Advance

  private func handleSwipeResult(_ result: ThreadListSwipeResult) {
    switch result {
    case .toggleRead(let rowID, let markRead):
      enqueueMutation(
        accountId: rowID.accountId,
        threadIDs: [rowID.threadId],
        op: markRead ? .markRead : .markUnread
      )

    case .archive(let rowID, let nextTarget):
      enqueueMutation(accountId: rowID.accountId, threadIDs: [rowID.threadId], op: .archive)
      advanceSelectionIfNeeded(removed: [rowID], nextTarget: nextTarget)

    case .delete(let rowID, let nextTarget):
      enqueueMutation(accountId: rowID.accountId, threadIDs: [rowID.threadId], op: .delete)
      advanceSelectionIfNeeded(removed: [rowID], nextTarget: nextTarget)

    case .moveToInbox(let rowID, let nextTarget):
      enqueueMutation(accountId: rowID.accountId, threadIDs: [rowID.threadId], op: .moveToInbox)
      advanceSelectionIfNeeded(removed: [rowID], nextTarget: nextTarget)
    }
  }

  private func performSingleThreadMutation(threadRowID: ThreadRowID, op: MutationOp) {
    let isRemoval = op == .archive || op == .delete || op == .moveToInbox
    let nextTarget: ThreadRowID? =
      isRemoval
      ? resolveAutoAdvanceTarget(
        currentIDs: displayedThreads.map(\.id),
        removing: [threadRowID],
        direction: appSettings.autoAdvanceDirection
      )
      : selectedThread?.id

    enqueueMutation(accountId: threadRowID.accountId, threadIDs: [threadRowID.threadId], op: op)
    if isRemoval {
      advanceSelectionIfNeeded(removed: [threadRowID], nextTarget: nextTarget)
    }
  }

  private func performBatchMutation(op: MutationOp) {
    let selected = selectionStore.selectedIDs
    guard !selected.isEmpty else { return }

    let isRemoval = op == .archive || op == .delete || op == .moveToInbox
    let nextTarget: ThreadRowID? =
      isRemoval
      ? resolveAutoAdvanceTarget(
        currentIDs: displayedThreads.map(\.id),
        removing: selected,
        direction: appSettings.autoAdvanceDirection
      )
      : selectedThread?.id

    let grouped = Dictionary(grouping: selected, by: \.accountId)
    for (accountId, rowIDs) in grouped {
      enqueueMutation(accountId: accountId, threadIDs: rowIDs.map(\.threadId), op: op)
    }

    selectionStore.clear()
    if isRemoval {
      advanceSelectionIfNeeded(removed: selected, nextTarget: nextTarget)
    }
  }

  private func advanceSelectionIfNeeded(removed: Set<ThreadRowID>, nextTarget: ThreadRowID?) {
    guard let current = selectedThread, removed.contains(current.id) else { return }
    if let nextTarget {
      selectedThread = displayedThreads.first(where: { $0.id == nextTarget })
    } else {
      selectedThread = nil
    }
  }

  private func enqueueMutation(accountId: UUID, threadIDs: [String], op: MutationOp) {
    let rowIDs = Set(threadIDs.map { ThreadRowID(accountId: accountId, threadId: $0) })
    let previousSearchResults = isSearchActive ? searchResults : []
    if isSearchActive {
      searchResults = applyOptimisticMutation(
        to: searchResults,
        threadRowIDs: rowIDs,
        op: op,
        includeArchiveAndTrash: includeArchiveAndTrash
      )
      selectionStore.pruneMissing(from: Set(searchResults.map(\.id)))
    }

    let activeQuery = isSearchActive ? trimmedSearchQuery : nil
    let searchAccountId = selectedAccountId
    let includeArchiveTrash = includeArchiveAndTrash

    Task {
      let hydratedThreadIDs: Set<String> =
        (try? await database.writer.read { db in
          guard !threadIDs.isEmpty else { return Set<String>() }
          let placeholders = Array(repeating: "?", count: threadIDs.count).joined(separator: ", ")
          var args: [any DatabaseValueConvertible] = [accountId.uuidString]
          args.append(contentsOf: threadIDs)
          let rows = try String.fetchAll(
            db,
            sql: """
              SELECT DISTINCT threadId FROM messages
              WHERE accountId = ? AND isDraft = 0 AND threadId IN (\(placeholders))
              """,
            arguments: StatementArguments(args)
          )
          return Set(rows)
        }) ?? []

      let missingThreadIDs = threadIDs.filter { !hydratedThreadIDs.contains($0) }
      var failedThreadIDs = Set<String>()
      if !missingThreadIDs.isEmpty {
        let maxConcurrentHydrations = 4
        await withTaskGroup(of: (String, Bool).self) { group in
          var nextIdx = 0
          let initialBatch = min(maxConcurrentHydrations, missingThreadIDs.count)
          for _ in 0..<initialBatch {
            let tid = missingThreadIDs[nextIdx]
            nextIdx += 1
            group.addTask {
              do {
                try await syncEngine.hydrateThreadMetadata(accountId: accountId, threadId: tid)
                return (tid, true)
              } catch {
                return (tid, false)
              }
            }
          }
          while let (tid, succeeded) = await group.next() {
            if !succeeded {
              failedThreadIDs.insert(tid)
            }
            if nextIdx < missingThreadIDs.count {
              let nextTid = missingThreadIDs[nextIdx]
              nextIdx += 1
              group.addTask {
                do {
                  try await syncEngine.hydrateThreadMetadata(
                    accountId: accountId,
                    threadId: nextTid
                  )
                  return (nextTid, true)
                } catch {
                  return (nextTid, false)
                }
              }
            }
          }
        }
      }
      let readyThreadIDs = threadIDs.filter { !failedThreadIDs.contains($0) }
      if !readyThreadIDs.isEmpty {
        try? await outboxProcessor.enqueueThreadMutation(
          accountId: accountId,
          threadIds: readyThreadIDs,
          op: op
        )
      }
      if !failedThreadIDs.isEmpty {
        let failedRowIDs = Set(
          failedThreadIDs.map { ThreadRowID(accountId: accountId, threadId: $0) }
        )
        if let activeQuery, activeQuery == trimmedSearchQuery,
          searchAccountId == selectedAccountId,
          includeArchiveTrash == includeArchiveAndTrash
        {
          let restored = previousSearchResults.filter { failedRowIDs.contains($0.id) }
          if !restored.isEmpty {
            let withoutFailed = searchResults.filter { !failedRowIDs.contains($0.id) }
            searchResults = mergeSearchResults(local: withoutFailed, remote: restored)
          }
        }
        errorAlertMessage =
          "Could not sync \(failedThreadIDs.count) message thread(s) before applying action. Please try again."
      }
      if let activeQuery, activeQuery == trimmedSearchQuery {
        let freshLocal =
          (try? await database.writer.read { db in
            try SearchStore.searchThreads(
              accountId: searchAccountId,
              query: activeQuery,
              includeArchiveAndTrash: includeArchiveTrash,
              limit: 50,
              in: db
            )
          }) ?? []
        guard activeQuery == trimmedSearchQuery,
          searchAccountId == selectedAccountId,
          includeArchiveTrash == includeArchiveAndTrash
        else { return }
        let refreshed = mergeSearchResults(local: freshLocal, remote: searchResults)
        searchResults = refreshed
        selectionStore.pruneMissing(from: Set(refreshed.map(\.id)))
      }
    }
  }

  private func cancelQueuedSendAndEdit(_ draft: Draft) async {
    do {
      let cancelled = try await syncEngine.cancelQueuedSend(
        accountId: draft.accountId,
        localDraftId: draft.localDraftId
      )
      guard cancelled else {
        errorAlertMessage = "This message is already sending and cannot be edited."
        return
      }
      let refreshedDraft =
        try await database.writer.read { db in
          try MailDatabase.fetchDraft(localDraftId: draft.localDraftId, in: db)
        } ?? draft
      activeComposeContext = .existingDraft(refreshedDraft)
    } catch {
      errorAlertMessage = error.localizedDescription
    }
  }

  private func signIn(_ request: SignInRequest) async {
    guard !isSigningIn else { return }
    await signInFlow.start(request)
  }

  private func reauthPushBadges(for account: Account) async {
    guard !isSigningIn else { return }
    isPushReauthInFlight = true
    defer { isPushReauthInFlight = false }
    do {
      try await actions.onReauthPushBadges(account)
    } catch MailError.cancelled {
      // User dismissed ASWebAuthenticationSession
    } catch MailError.adminPolicyEnforced {
      isAdminPolicyAlertPresented = true
    } catch {
      errorAlertMessage = error.localizedDescription
    }
  }
}

// MARK: - Default Full App Wiring

extension InboxScreen
where
  DetailView == ThreadDetailView, ComposeSheetView == ComposeView, SettingsSheetView == SettingsView
{
  public init(
    database: MailDatabase,
    syncEngine: SyncEngine,
    outboxProcessor: OutboxProcessor,
    bodyDiskStore: BodyDiskStore,
    selectionStore: SelectionStore,
    actions: InboxActions,
    settingsActions: SettingsActions,
    onAttachSampleFixture: (() -> (filename: String, data: Data)?)? = nil
  ) {
    self.init(
      database: database,
      syncEngine: syncEngine,
      outboxProcessor: outboxProcessor,
      selectionStore: selectionStore,
      actions: actions,
      detailContent: { thread, folder, settings, onAction, onCompose in
        ThreadDetailView(
          thread: thread,
          currentFolder: folder,
          database: database,
          syncEngine: syncEngine,
          outboxProcessor: outboxProcessor,
          bodyDiskStore: bodyDiskStore,
          webViewPool: .shared,
          appSettings: settings,
          onAction: onAction,
          onComposeAction: onCompose,
          onDownloadAttachment: actions.onDownloadAttachment
        )
      },
      composeSheet: { composeContext, onDismiss in
        ComposeView(
          context: composeContext,
          database: database,
          syncEngine: syncEngine,
          bodyDiskStore: bodyDiskStore,
          onAttachSampleFixture: onAttachSampleFixture,
          onDismiss: onDismiss
        )
      },
      settingsSheet: { onDismiss in
        SettingsView(
          database: database,
          actions: settingsActions,
          onDismiss: onDismiss
        )
      }
    )
  }
}
