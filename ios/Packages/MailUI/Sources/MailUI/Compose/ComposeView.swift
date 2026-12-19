import GRDB
import MailCore
import MailRenderer
import MailStore
import MailSync
import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

// MARK: - Pure Testable Helpers

public func shouldShowQueuedSendBanner(
  isNetworkConnected: Bool,
  authState: AuthState?
) -> Bool {
  !isNetworkConnected || authState == .needsReauth
}

public func defaultReplyFromAddress(
  account: Account,
  aliases: [Alias],
  originalRecipients: [String]
) -> String {
  let normalizedRecipients = Set(
    originalRecipients.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
  )
  if let matched = aliases.first(where: {
    $0.sendSupported
      && normalizedRecipients.contains(
        $0.address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      )
  }) {
    return matched.address
  }
  if let defaultSupported = aliases.first(where: { $0.isDefault && $0.sendSupported }) {
    return defaultSupported.address
  }
  if let firstSupported = aliases.first(where: { $0.sendSupported }) {
    return firstSupported.address
  }
  return account.email
}

public func deduplicatedReplyAllRecipients(
  to: [String],
  cc: [String],
  selfAddresses: [String]
) -> (to: [String], cc: [String]) {
  let selfSet = Set(
    selfAddresses.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
      .filter { !$0.isEmpty }
  )
  var seen = selfSet
  var resultTo: [String] = []
  var resultCc: [String] = []

  for raw in to {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    let normalized = trimmed.lowercased()
    guard !trimmed.isEmpty, seen.insert(normalized).inserted else { continue }
    resultTo.append(trimmed)
  }

  for raw in cc {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    let normalized = trimmed.lowercased()
    guard !trimmed.isEmpty, seen.insert(normalized).inserted else { continue }
    resultCc.append(trimmed)
  }

  return (to: resultTo, cc: resultCc)
}

public func validateAttachmentSize(
  existingBytes: Int,
  addingBytes: Int,
  maxBytes: Int = 25 * 1024 * 1024
) -> Bool {
  existingBytes >= 0 && addingBytes >= 0 && (existingBytes + addingBytes) <= maxBytes
}

public func stripHTMLForPlainEditor(_ html: String) -> String {
  guard !html.isEmpty else { return "" }
  return
    html
    .replacingOccurrences(
      of: "<br\\s*/?>",
      with: "\n",
      options: [.regularExpression, .caseInsensitive]
    )
    .replacingOccurrences(
      of: "</(p|div)>",
      with: "\n",
      options: [.regularExpression, .caseInsensitive]
    )
    .replacingOccurrences(of: "<[^>]+>", with: "", options: .regularExpression)
    .replacingOccurrences(of: "&amp;", with: "&")
    .replacingOccurrences(of: "&lt;", with: "<")
    .replacingOccurrences(of: "&gt;", with: ">")
    .replacingOccurrences(of: "&quot;", with: "\"")
    .replacingOccurrences(of: "&#39;", with: "'")
    .trimmingCharacters(in: .whitespacesAndNewlines)
}

public func composeForwardState(
  message: Message,
  bodyDiskStore: BodyDiskStore
) -> (bodyText: String, threadId: String?) {
  var originalBody = ""
  if let bodyPath = message.bodyFilePath,
    let data = try? bodyDiskStore.readBody(accountId: message.accountId, relativePath: bodyPath),
    let raw = String(data: data, encoding: .utf8),
    !raw.isEmpty
  {
    originalBody = stripHTMLForPlainEditor(raw)
  }
  if originalBody.isEmpty, !message.bodyText.isEmpty {
    originalBody = stripHTMLForPlainEditor(message.bodyText)
  }
  if originalBody.isEmpty {
    originalBody = message.snippet
  }

  let bodyText =
    "\n\n---------- Forwarded message ----------\nFrom: \(message.fromAddress)\nSubject: \(message.subject)\n\n\(originalBody)"
  return (bodyText: bodyText, threadId: nil)
}

// MARK: - Compose Context & Attachment Item

public enum ComposeContext: Sendable, Identifiable {
  case new
  case reply(ThreadSummary, Message)
  case replyAll(ThreadSummary, Message)
  case forward(ThreadSummary, Message)
  case existingDraft(Draft)
  case mailto(MailtoDraft)

  public var id: String {
    switch self {
    case .new:
      return "new"
    case .reply(let thread, let msg):
      return "reply-\(thread.accountId.uuidString)-\(msg.messageId)"
    case .replyAll(let thread, let msg):
      return "replyAll-\(thread.accountId.uuidString)-\(msg.messageId)"
    case .forward(let thread, let msg):
      return "forward-\(thread.accountId.uuidString)-\(msg.messageId)"
    case .existingDraft(let draft):
      return "draft-\(draft.localDraftId.uuidString)"
    case .mailto(let mailto):
      return "mailto-\(mailto.to.joined(separator: ","))-\(mailto.subject)"
    }
  }
}

private struct DraftAttachmentItem: Identifiable, Equatable {
  let id: String
  let relativePath: String
  let displayName: String
  let sizeBytes: Int
}

private struct FromOption: Identifiable, Hashable {
  let accountId: UUID
  let address: String
  let displayName: String
  let sendSupported: Bool

  var id: String {
    "\(accountId.uuidString)|\(address.lowercased())"
  }
}

// MARK: - ComposeView

public struct ComposeView: View {
  private let context: ComposeContext
  private let database: MailDatabase
  private let syncEngine: SyncEngine
  private let bodyDiskStore: BodyDiskStore
  private let onAttachSampleFixture: (() -> (filename: String, data: Data)?)?
  private let onDismiss: () -> Void

  @State private var accounts: [Account] = []
  @State private var aliasesByAccount: [UUID: [Alias]] = [:]
  @State private var fromOptions: [FromOption] = []

  @State private var localDraftId: UUID = UUID()
  @State private var serverDraftId: String?
  @State private var draftVersion: Int = 0
  @State private var sendState: DraftSendState = .editing
  @State private var selectedAccountId: UUID = UUID()
  @State private var fromAddress: String = ""
  @State private var toText: String = ""
  @State private var ccText: String = ""
  @State private var bccText: String = ""
  @State private var showCcField: Bool = false
  @State private var showBccField: Bool = false
  @State private var subject: String = ""
  @State private var bodyText: String = ""
  @State private var threadId: String?
  @State private var replyToMessageId: String?
  @State private var inReplyTo: String?
  @State private var referencesHeader: String?
  @State private var composeAction: ComposeAction = .new

  @State private var attachments: [DraftAttachmentItem] = []
  @State private var selectedPhotoItems: [PhotosPickerItem] = []
  @State private var showDocumentPicker: Bool = false
  @State private var isInitialized: Bool = false
  @State private var isSending: Bool = false
  @State private var hasUnsavedChanges: Bool = false
  @State private var autoSaveTask: Task<Void, Never>?
  @State private var statusBanner: String?
  @State private var errorMessage: String?

  public init(
    context: ComposeContext,
    database: MailDatabase,
    syncEngine: SyncEngine,
    bodyDiskStore: BodyDiskStore,
    onAttachSampleFixture: (() -> (filename: String, data: Data)?)? = nil,
    onDismiss: @escaping () -> Void
  ) {
    self.context = context
    self.database = database
    self.syncEngine = syncEngine
    self.bodyDiskStore = bodyDiskStore
    self.onAttachSampleFixture = onAttachSampleFixture
    self.onDismiss = onDismiss
  }

  private var totalAttachmentBytes: Int {
    attachments.reduce(0) { $0 + $1.sizeBytes }
  }

  private var selectedAccount: Account? {
    accounts.first(where: { $0.id == selectedAccountId })
  }

  private var canSend: Bool {
    let hasRecipient =
      !parseAddresses(toText).isEmpty
      || !parseAddresses(ccText).isEmpty
      || !parseAddresses(bccText).isEmpty
    return hasRecipient && !fromAddress.isEmpty && !isSending
  }

  public var body: some View {
    NavigationStack {
      Form {
        if let statusBanner {
          Section {
            Label(statusBanner, systemImage: "clock.badge.exclamationmark")
              .foregroundStyle(.orange)
              .accessibilityIdentifier("compose-queued-banner")
          }
        }

        if let errorMessage {
          Section {
            Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
              .foregroundStyle(.red)
              .accessibilityIdentifier("compose-error-banner")
          }
        }

        Section {
          fromPickerRow

          HStack {
            Text("To:")
              .foregroundStyle(.secondary)
            TextField("recipient@example.com", text: $toText)
              .textInputAutocapitalization(.never)
              .keyboardType(.emailAddress)
              .autocorrectionDisabled()
              .accessibilityIdentifier("compose-to-field")
            if !showCcField {
              Button("Cc") {
                showCcField = true
              }
              .font(.caption)
              .buttonStyle(.bordered)
              .controlSize(.mini)
            }
            if !showBccField {
              Button("Bcc") {
                showBccField = true
              }
              .font(.caption)
              .buttonStyle(.bordered)
              .controlSize(.mini)
              .accessibilityIdentifier("compose-show-bcc-button")
            }
          }

          if showCcField {
            HStack {
              Text("Cc:")
                .foregroundStyle(.secondary)
              TextField("cc@example.com", text: $ccText)
                .textInputAutocapitalization(.never)
                .keyboardType(.emailAddress)
                .autocorrectionDisabled()
                .accessibilityIdentifier("compose-cc-field")
            }
          }

          if showBccField {
            HStack {
              Text("Bcc:")
                .foregroundStyle(.secondary)
              TextField("bcc@example.com", text: $bccText)
                .textInputAutocapitalization(.never)
                .keyboardType(.emailAddress)
                .autocorrectionDisabled()
                .accessibilityIdentifier("compose-bcc-field")
            }
          }

          HStack {
            Text("Subject:")
              .foregroundStyle(.secondary)
            TextField("Subject", text: $subject)
              .accessibilityIdentifier("compose-subject-field")
          }
        }

        Section("Message") {
          TextEditor(text: $bodyText)
            .frame(minHeight: 180)
            .accessibilityIdentifier("compose-body-editor")
        }

        Section("Attachments") {
          if !attachments.isEmpty {
            ForEach(attachments) { item in
              HStack {
                Image(systemName: "paperclip")
                  .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 2) {
                  Text(item.displayName)
                    .font(.subheadline)
                    .lineLimit(1)
                  Text(
                    ByteCountFormatter.string(
                      fromByteCount: Int64(item.sizeBytes),
                      countStyle: .file
                    )
                  )
                  .font(.caption2)
                  .foregroundStyle(.secondary)
                }
                Spacer()
                Button(role: .destructive) {
                  removeAttachment(item)
                } label: {
                  Image(systemName: "xmark.circle.fill")
                }
                .buttonStyle(.plain)
              }
              .accessibilityIdentifier("compose-attachment-\(item.displayName)")
            }
          }

          HStack(spacing: 12) {
            PhotosPicker(
              selection: $selectedPhotoItems,
              matching: .images
            ) {
              Label("Photo", systemImage: "photo")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button {
              showDocumentPicker = true
            } label: {
              Label("File", systemImage: "doc")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            if let onAttachSampleFixture {
              Button {
                if let fixture = onAttachSampleFixture() {
                  attachBytes(fixture.data, filename: fixture.filename)
                }
              } label: {
                Label("Sample", systemImage: "paperclip.badge.ellipsis")
              }
              .buttonStyle(.bordered)
              .controlSize(.small)
              .accessibilityIdentifier("compose-attach-sample-button")
            }
          }
        }
      }
      .navigationTitle(navigationTitle)
      .navigationBarTitleDisplayMode(.inline)
      .interactiveDismissDisabled(hasUnsavedChanges)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) {
          Menu("Close") {
            Button("Save & Close") {
              Task {
                await saveImmediately()
                onDismiss()
              }
            }
            .accessibilityIdentifier("compose-save-close-button")

            Button("Discard Draft", role: .destructive) {
              Task {
                await discardDraft()
              }
            }
            .accessibilityIdentifier("compose-discard-button")
          }
          .accessibilityIdentifier("compose-close-menu")
        }

        ToolbarItem(placement: .confirmationAction) {
          Button {
            Task {
              await send()
            }
          } label: {
            if isSending {
              ProgressView()
            } else {
              Text("Send")
            }
          }
          .disabled(!canSend)
          .accessibilityIdentifier("compose-send-button")
        }
      }
      .task {
        await loadInitialState()
      }
      .onChange(of: toText) { _, _ in scheduleAutoSave() }
      .onChange(of: ccText) { _, _ in scheduleAutoSave() }
      .onChange(of: bccText) { _, _ in scheduleAutoSave() }
      .onChange(of: subject) { _, _ in scheduleAutoSave() }
      .onChange(of: bodyText) { _, _ in scheduleAutoSave() }
      .onChange(of: fromAddress) { _, _ in scheduleAutoSave() }
      .onChange(of: selectedPhotoItems) { _, newItems in
        guard !newItems.isEmpty else { return }
        Task {
          await importPhotos(newItems)
          selectedPhotoItems = []
        }
      }
      .sheet(isPresented: $showDocumentPicker) {
        DocumentPickerSheet(
          onPick: { urls in
            showDocumentPicker = false
            importDocuments(urls)
          },
          onCancel: {
            showDocumentPicker = false
          }
        )
      }
    }
  }

  private var navigationTitle: String {
    switch composeAction {
    case .new: return "New Message"
    case .reply: return "Reply"
    case .replyAll: return "Reply All"
    case .forward: return "Forward"
    }
  }

  private var fromPickerRow: some View {
    let currentKey = "\(selectedAccountId.uuidString)|\(fromAddress.lowercased())"
    let selectionBinding = Binding<String>(
      get: { currentKey },
      set: { newKey in
        guard let option = fromOptions.first(where: { $0.id == newKey }),
          option.sendSupported
        else { return }
        if option.accountId != selectedAccountId {
          switchAccount(to: option)
        } else {
          fromAddress = option.address
        }
      }
    )

    return Picker("From:", selection: selectionBinding) {
      ForEach(fromOptions) { option in
        if option.sendSupported {
          Text(
            option.displayName.isEmpty
              ? option.address : "\(option.displayName) <\(option.address)>"
          )
          .tag(option.id)
        } else {
          Text("\(option.address) (Send unsupported)")
            .foregroundStyle(.secondary)
            .tag(option.id)
        }
      }
    }
    .accessibilityIdentifier("compose-from-picker")
  }

  // MARK: - Initialization

  private func loadInitialState() async {
    guard !isInitialized else { return }

    let loaded = try? await database.writer.read { db -> ([Account], [UUID: [Alias]]) in
      let allAccounts = try MailDatabase.fetchAccounts(in: db)
      var aliasMap: [UUID: [Alias]] = [:]
      for account in allAccounts {
        aliasMap[account.id] = try MailDatabase.fetchAliases(accountId: account.id, in: db)
      }
      return (allAccounts, aliasMap)
    }

    let allAccounts = loaded?.0 ?? []
    let aliasMap = loaded?.1 ?? [:]
    accounts = allAccounts
    aliasesByAccount = aliasMap
    fromOptions = buildFromOptions(accounts: allAccounts, aliasesByAccount: aliasMap)

    switch context {
    case .new:
      composeAction = .new
      if let first = allAccounts.first {
        selectedAccountId = first.id
        fromAddress = defaultReplyFromAddress(
          account: first,
          aliases: aliasMap[first.id] ?? [],
          originalRecipients: []
        )
      }

    case .reply(let thread, let message):
      composeAction = .reply
      threadId = thread.threadId
      replyToMessageId = message.messageId
      inReplyTo = message.internetMessageId
      referencesHeader = [message.internetMessageId].compactMap { $0 }.joined(separator: " ")
      if let account = allAccounts.first(where: { $0.id == thread.accountId }) {
        selectedAccountId = account.id
        fromAddress = defaultReplyFromAddress(
          account: account,
          aliases: aliasMap[account.id] ?? [],
          originalRecipients: message.toAddresses + message.ccAddresses
        )
      }
      toText = message.fromAddress
      subject =
        message.subject.lowercased().hasPrefix("re:") ? message.subject : "Re: \(message.subject)"

    case .replyAll(let thread, let message):
      composeAction = .replyAll
      threadId = thread.threadId
      replyToMessageId = message.messageId
      inReplyTo = message.internetMessageId
      referencesHeader = [message.internetMessageId].compactMap { $0 }.joined(separator: " ")
      if let account = allAccounts.first(where: { $0.id == thread.accountId }) {
        selectedAccountId = account.id
        let accountAliases = aliasMap[account.id] ?? []
        fromAddress = defaultReplyFromAddress(
          account: account,
          aliases: accountAliases,
          originalRecipients: message.toAddresses + message.ccAddresses
        )
        let selfAddrs = [account.email] + accountAliases.map(\.address)
        let deduped = deduplicatedReplyAllRecipients(
          to: [message.fromAddress] + message.toAddresses,
          cc: message.ccAddresses,
          selfAddresses: selfAddrs
        )
        toText = deduped.to.joined(separator: ", ")
        ccText = deduped.cc.joined(separator: ", ")
        showCcField = !deduped.cc.isEmpty
      }
      subject =
        message.subject.lowercased().hasPrefix("re:") ? message.subject : "Re: \(message.subject)"

    case .forward(let thread, let message):
      composeAction = .forward
      replyToMessageId = message.messageId
      if let account = allAccounts.first(where: { $0.id == thread.accountId }) {
        selectedAccountId = account.id
        fromAddress = defaultReplyFromAddress(
          account: account,
          aliases: aliasMap[account.id] ?? [],
          originalRecipients: []
        )
      }
      subject =
        message.subject.lowercased().hasPrefix("fwd:") ? message.subject : "Fwd: \(message.subject)"
      let forwardState = composeForwardState(message: message, bodyDiskStore: bodyDiskStore)
      threadId = forwardState.threadId
      bodyText = forwardState.bodyText

    case .existingDraft(let draft):
      localDraftId = draft.localDraftId
      serverDraftId = draft.serverDraftId
      draftVersion = draft.draftVersion
      // Reopening a failed draft returns it to .editing so subsequent edits sync cleanly.
      sendState = draft.sendState == .failed ? .editing : draft.sendState
      selectedAccountId = draft.accountId
      fromAddress = draft.fromAddress
      toText = draft.to.joined(separator: ", ")
      ccText = draft.cc.joined(separator: ", ")
      bccText = draft.bcc.joined(separator: ", ")
      showCcField = !draft.cc.isEmpty
      showBccField = !draft.bcc.isEmpty
      subject = draft.subject
      bodyText = stripHTMLForPlainEditor(draft.htmlBody)
      threadId = draft.threadId
      replyToMessageId = draft.replyToMessageId
      inReplyTo = draft.inReplyTo
      referencesHeader = draft.references
      composeAction = draft.composeAction
      attachments = draft.attachmentFilePaths.map { path in
        let size = (try? bodyDiskStore.readFile(atRelativePath: path).count) ?? 0
        let displayName = BodyDiskStore.displayFilename(forRelativePath: path)
        return DraftAttachmentItem(
          id: path,
          relativePath: path,
          displayName: displayName,
          sizeBytes: size
        )
      }

    case .mailto(let mailto):
      composeAction = .new
      if let first = allAccounts.first {
        selectedAccountId = first.id
        fromAddress = defaultReplyFromAddress(
          account: first,
          aliases: aliasMap[first.id] ?? [],
          originalRecipients: []
        )
      }
      toText = mailto.to.joined(separator: ", ")
      ccText = mailto.cc.joined(separator: ", ")
      bccText = mailto.bcc.joined(separator: ", ")
      showCcField = !mailto.cc.isEmpty
      showBccField = !mailto.bcc.isEmpty
      subject = mailto.subject
      bodyText = mailto.body
    }

    isInitialized = true
  }

  private func buildFromOptions(
    accounts: [Account],
    aliasesByAccount: [UUID: [Alias]]
  ) -> [FromOption] {
    var options: [FromOption] = []
    for account in accounts {
      let aliases = aliasesByAccount[account.id] ?? []
      if aliases.isEmpty {
        options.append(
          FromOption(
            accountId: account.id,
            address: account.email,
            displayName: account.displayName,
            sendSupported: true
          )
        )
      } else {
        for alias in aliases {
          options.append(
            FromOption(
              accountId: account.id,
              address: alias.address,
              displayName: alias.displayName,
              sendSupported: alias.sendSupported
            )
          )
        }
      }
    }
    return options
  }

  // MARK: - Draft Persistence & Send

  private func currentDraftSnapshot() -> Draft {
    let htmlBody = HTMLSanitizer().wrapPlainTextAsHTML(bodyText)
    return Draft(
      localDraftId: localDraftId,
      serverDraftId: serverDraftId,
      draftVersion: draftVersion,
      sendState: sendState,
      accountId: selectedAccountId,
      threadId: threadId,
      replyToMessageId: replyToMessageId,
      inReplyTo: inReplyTo,
      references: referencesHeader,
      composeAction: composeAction,
      fromAddress: fromAddress,
      to: parseAddresses(toText),
      cc: parseAddresses(ccText),
      bcc: parseAddresses(bccText),
      subject: subject,
      htmlBody: htmlBody,
      attachmentFilePaths: attachments.map(\.relativePath),
      updatedAt: Date()
    )
  }

  private func switchAccount(to option: FromOption) {
    autoSaveTask?.cancel()
    autoSaveTask = nil

    let oldAccountId = selectedAccountId
    let oldLocalDraftId = localDraftId
    let oldAttachments = attachments
    let oldFromAddress = fromAddress

    let newLocalDraftId = UUID()
    localDraftId = newLocalDraftId
    serverDraftId = nil
    draftVersion = 0
    threadId = nil
    replyToMessageId = nil
    inReplyTo = nil
    referencesHeader = nil
    composeAction = .new
    selectedAccountId = option.accountId
    fromAddress = option.address

    var migratedAttachments: [DraftAttachmentItem] = []
    for item in oldAttachments {
      if let data = try? bodyDiskStore.readFile(atRelativePath: item.relativePath),
        let newPath = try? bodyDiskStore.writeDraftAttachment(
          accountId: option.accountId,
          localDraftId: newLocalDraftId,
          data: data,
          originalFilename: item.displayName
        )
      {
        migratedAttachments.append(
          DraftAttachmentItem(
            id: newPath,
            relativePath: newPath,
            displayName: item.displayName,
            sizeBytes: data.count
          )
        )
      }
    }
    attachments = migratedAttachments

    Task {
      if let persistedOldDraft = try? await database.writer.read({ db in
        try MailDatabase.fetchDraft(localDraftId: oldLocalDraftId, in: db)
      }) {
        try? await syncEngine.deleteDraft(persistedOldDraft)
      }
      try? bodyDiskStore.deleteDraftAttachments(
        accountId: oldAccountId,
        localDraftId: oldLocalDraftId
      )
    }

    if oldFromAddress == option.address {
      scheduleAutoSave()
    }
  }

  private func refreshPersistedServerDraftIdIfNeeded() async {
    guard serverDraftId == nil else { return }
    let id = localDraftId
    let accountId = selectedAccountId
    if let persisted = try? await database.writer.read({ db in
      try MailDatabase.fetchDraft(localDraftId: id, in: db)
    }),
      persisted.accountId == accountId,
      let persistedServerId = persisted.serverDraftId
    {
      serverDraftId = persistedServerId
    }
  }

  private func scheduleAutoSave() {
    guard isInitialized else { return }
    hasUnsavedChanges = true
    draftVersion += 1
    autoSaveTask?.cancel()
    autoSaveTask = Task {
      await refreshPersistedServerDraftIdIfNeeded()
      guard !Task.isCancelled else { return }
      let draft = currentDraftSnapshot()
      try? await syncEngine.saveDraftDebounced(draft)
    }
  }

  private func saveImmediately() async {
    guard isInitialized else { return }
    autoSaveTask?.cancel()
    autoSaveTask = nil
    hasUnsavedChanges = false
    draftVersion += 1
    await refreshPersistedServerDraftIdIfNeeded()
    let draft = currentDraftSnapshot()
    try? await syncEngine.saveDraftDebounced(draft, delay: .milliseconds(10))
  }

  private func discardDraft() async {
    autoSaveTask?.cancel()
    autoSaveTask = nil
    hasUnsavedChanges = false
    await refreshPersistedServerDraftIdIfNeeded()
    let draft = currentDraftSnapshot()
    try? await syncEngine.deleteDraft(draft)
    try? bodyDiskStore.deleteDraftAttachments(
      accountId: selectedAccountId,
      localDraftId: localDraftId
    )
    onDismiss()
  }

  private func send() async {
    guard canSend else { return }
    autoSaveTask?.cancel()
    autoSaveTask = nil
    hasUnsavedChanges = false
    isSending = true
    errorMessage = nil
    defer { isSending = false }

    await refreshPersistedServerDraftIdIfNeeded()
    let draft = currentDraftSnapshot()
    do {
      let isOffline = !(await syncEngine.isNetworkConnected)
      try await syncEngine.sendDraft(draft)
      if shouldShowQueuedSendBanner(
        isNetworkConnected: !isOffline,
        authState: selectedAccount?.authState
      ) {
        statusBanner = "Queued — will send when online"
        try? await Task.sleep(for: .milliseconds(300))
      }
      onDismiss()
    } catch {
      errorMessage = error.localizedDescription
    }
  }

  // MARK: - Attachments

  private func importPhotos(_ items: [PhotosPickerItem]) async {
    for item in items {
      if let data = try? await item.loadTransferable(type: Data.self) {
        attachBytes(data, filename: "photo-\(UUID().uuidString.prefix(6)).jpg")
      }
    }
  }

  private func importDocuments(_ urls: [URL]) {
    for url in urls {
      let didAccess = url.startAccessingSecurityScopedResource()
      defer {
        if didAccess { url.stopAccessingSecurityScopedResource() }
      }
      do {
        let data = try Data(contentsOf: url)
        attachBytes(data, filename: url.lastPathComponent)
      } catch {
        errorMessage = "Could not read selected file: \(error.localizedDescription)"
      }
    }
  }

  private func attachBytes(_ data: Data, filename: String) {
    guard validateAttachmentSize(existingBytes: totalAttachmentBytes, addingBytes: data.count)
    else {
      errorMessage = "Attachments exceed the 25 MB total limit."
      return
    }
    do {
      let cleanName = AttachmentSecurity.sanitizeDisplayFilename(filename)
      let relativePath = try bodyDiskStore.writeDraftAttachment(
        accountId: selectedAccountId,
        localDraftId: localDraftId,
        data: data,
        originalFilename: cleanName
      )
      attachments.append(
        DraftAttachmentItem(
          id: relativePath,
          relativePath: relativePath,
          displayName: cleanName,
          sizeBytes: data.count
        )
      )
      errorMessage = nil
      scheduleAutoSave()
    } catch {
      errorMessage = "Failed to store attachment: \(error.localizedDescription)"
    }
  }

  private func removeAttachment(_ item: DraftAttachmentItem) {
    attachments.removeAll { $0.id == item.id }
    try? bodyDiskStore.deleteFile(atRelativePath: item.relativePath)
    scheduleAutoSave()
  }

  // MARK: - String Helpers

  private func parseAddresses(_ raw: String) -> [String] {
    raw
      .split(separator: ",")
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
      .filter { !$0.isEmpty }
  }
}

// MARK: - UIDocumentPickerViewController Wrapper

private struct DocumentPickerSheet: UIViewControllerRepresentable {
  let onPick: ([URL]) -> Void
  let onCancel: () -> Void

  func makeCoordinator() -> Coordinator {
    Coordinator(onPick: onPick, onCancel: onCancel)
  }

  func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
    let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
    picker.allowsMultipleSelection = true
    picker.delegate = context.coordinator
    return picker
  }

  func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context)
  {}

  final class Coordinator: NSObject, UIDocumentPickerDelegate {
    let onPick: ([URL]) -> Void
    let onCancel: () -> Void

    init(onPick: @escaping ([URL]) -> Void, onCancel: @escaping () -> Void) {
      self.onPick = onPick
      self.onCancel = onCancel
    }

    func documentPicker(
      _ controller: UIDocumentPickerViewController,
      didPickDocumentsAt urls: [URL]
    ) {
      onPick(urls)
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
      onCancel()
    }
  }
}
