import GRDB
import MailCore
import MailRenderer
import MailStore
import MailSync
import SafariServices
import SwiftUI
import UIKit
import WebKit

public struct ThreadDetailView: View {
  private let thread: ThreadSummary
  private let currentFolder: FolderFlags
  private let database: MailDatabase
  private let syncEngine: SyncEngine
  private let outboxProcessor: OutboxProcessor
  private let bodyDiskStore: BodyDiskStore
  private let webViewPool: WKWebViewPool
  private let appSettings: AppSettings
  private let onAction: AutoAdvanceCallback
  private let onComposeAction: (ComposeContext) -> Void
  private let onDownloadAttachment: @Sendable (Attachment) async throws -> Data

  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.scenePhase) private var scenePhase

  @State private var messages: [Message] = []
  @State private var attachmentsByMessageId: [String: [Attachment]] = [:]
  @State private var htmlByMessageId: [String: String] = [:]
  @State private var inlineCIDDataByMessageId: [String: [String: Data]] = [:]
  @State private var renderNonceByMessageId: [String: String] = [:]
  @State private var expandedMessageIds: Set<String> = []
  @State private var forcedLightMessageIds: Set<String> = []
  @State private var allowRemoteImagesMessageIds: Set<String> = []
  @State private var blockedImageCountByMessageId: [String: Int] = [:]
  @State private var isLoadingContent: Bool = false
  @State private var loadErrorMessage: String?
  @State private var loadAttempt: Int = 0

  @State private var safariURL: IdentifiableURL?
  @State private var pendingWarningURL: URL?
  @State private var attachmentCoordinator: AttachmentPreviewCoordinator

  public init(
    thread: ThreadSummary,
    currentFolder: FolderFlags = .inbox,
    database: MailDatabase,
    syncEngine: SyncEngine,
    outboxProcessor: OutboxProcessor,
    bodyDiskStore: BodyDiskStore,
    webViewPool: WKWebViewPool = .shared,
    appSettings: AppSettings = AppSettings.load(),
    onAction: @escaping AutoAdvanceCallback,
    onComposeAction: @escaping (ComposeContext) -> Void,
    onDownloadAttachment: @escaping @Sendable (Attachment) async throws -> Data
  ) {
    self.thread = thread
    self.currentFolder = currentFolder
    self.database = database
    self.syncEngine = syncEngine
    self.outboxProcessor = outboxProcessor
    self.bodyDiskStore = bodyDiskStore
    self.webViewPool = webViewPool
    self.appSettings = appSettings
    self.onAction = onAction
    self.onComposeAction = onComposeAction
    self.onDownloadAttachment = onDownloadAttachment
    self._attachmentCoordinator = State(
      initialValue: AttachmentPreviewCoordinator(onDownloadAttachment: onDownloadAttachment)
    )
  }

  private var showMoveToInbox: Bool {
    currentFolder == .archive
      || currentFolder == .trash
      || thread.folderFlags.contains(.archive)
      || thread.folderFlags.contains(.trash)
  }

  private var latestMessage: Message? {
    messages.last
  }

  public var body: some View {
    ScrollView {
      LazyVStack(alignment: .leading, spacing: 12) {
        headerSection

        if isLoadingContent && messages.isEmpty {
          ProgressView("Loading conversation...")
            .frame(maxWidth: .infinity, alignment: .center)
            .padding(.vertical, 32)
        } else if let loadErrorMessage, messages.isEmpty {
          ContentUnavailableView {
            Label("Unable to Load Thread", systemImage: "exclamationmark.triangle")
          } description: {
            Text(loadErrorMessage)
          } actions: {
            retryButton
          }
        } else {
          if hasMissingBody {
            if let loadErrorMessage {
              missingBodyBanner(loadErrorMessage)
            } else if isLoadingContent, loadAttempt > 0 {
              ProgressView("Loading full message...")
                .frame(maxWidth: .infinity, alignment: .center)
                .padding(12)
            }
          }
          ForEach(messages, id: \.messageId) { message in
            messageCard(for: message)
          }
        }
      }
      .padding()
    }
    .navigationTitle(thread.subject.isEmpty ? "(No Subject)" : thread.subject)
    .navigationBarTitleDisplayMode(.inline)
    .toolbar {
      toolbarContent
    }
    .task(id: LoadRequest(threadId: thread.id, attempt: loadAttempt)) {
      await loadThread()
    }
    .onDisappear {
      attachmentCoordinator.dismissPreview()
    }
    .onChange(of: scenePhase) { _, newPhase in
      if newPhase == .background {
        attachmentCoordinator.cancelActiveDownload()
        attachmentCoordinator.dismissPreview()
      }
    }
    .sheet(item: $safariURL) { item in
      SafariView(url: item.url)
        .ignoresSafeArea()
    }
    .sheet(
      item: Binding(
        get: { attachmentCoordinator.previewedAttachment },
        set: { newValue in
          if newValue == nil {
            attachmentCoordinator.dismissPreview()
          }
        }
      )
    ) { previewed in
      QuickLookPreviewView(previewed: previewed) {
        attachmentCoordinator.dismissPreview()
      }
    }
    .alert(
      "Potentially Deceptive Link",
      isPresented: Binding(
        get: { pendingWarningURL != nil },
        set: { if !$0 { pendingWarningURL = nil } }
      ),
      presenting: pendingWarningURL
    ) { url in
      Button("Open Anyway", role: .destructive) {
        pendingWarningURL = nil
        safariURL = IdentifiableURL(url: url)
      }
      Button("Cancel", role: .cancel) {
        pendingWarningURL = nil
      }
    } message: { url in
      Text(
        "The link destination (\(url.host ?? url.absoluteString)) does not match its visible text or uses internationalized characters. Open only if you trust this destination."
      )
    }
    .alert(
      "Open Potentially Unsafe File?",
      isPresented: Binding(
        get: { attachmentCoordinator.pendingDangerousAttachment != nil },
        set: { if !$0 { attachmentCoordinator.cancelDangerousAttachment() } }
      ),
      presenting: attachmentCoordinator.pendingDangerousAttachment
    ) { _ in
      Button("Preview Anyway", role: .destructive) {
        attachmentCoordinator.confirmDangerousAttachment()
      }
      Button("Cancel", role: .cancel) {
        attachmentCoordinator.cancelDangerousAttachment()
      }
    } message: { attachment in
      let cleanTitle = AttachmentSecurity.sanitizeDisplayFilename(attachment.filename)
      Text(
        "\"\(cleanTitle)\" is a potentially active or configuration file type (\(attachment.mimeType)). Verify the sender before previewing."
      )
    }
    .alert(
      "Attachment Download Failed",
      isPresented: Binding(
        get: { attachmentCoordinator.downloadError != nil },
        set: {
          if !$0 {
            attachmentCoordinator.downloadError = nil
            attachmentCoordinator.failedAttachment = nil
          }
        }
      )
    ) {
      Button("Retry") {
        attachmentCoordinator.retryFailedDownload()
      }
      Button("Cancel", role: .cancel) {
        attachmentCoordinator.downloadError = nil
        attachmentCoordinator.failedAttachment = nil
      }
    } message: {
      Text(attachmentCoordinator.downloadError?.localizedDescription ?? "Unknown error")
    }
  }

  // MARK: - Header & Toolbar

  private var hasMissingBody: Bool {
    messages.contains { $0.bodyFilePath == nil && $0.bodyText.isEmpty }
  }

  private func missingBodyBanner(_ detail: String) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      Label("Couldn't load the full message", systemImage: "exclamationmark.triangle")
        .font(.subheadline.weight(.semibold))
      Text("Showing a short preview. \(detail)")
        .font(.caption)
        .foregroundStyle(.secondary)
        .textSelection(.enabled)
      retryButton
        .controlSize(.small)
    }
    .padding(12)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(
      Color(uiColor: .secondarySystemGroupedBackground),
      in: RoundedRectangle(cornerRadius: 12)
    )
    .accessibilityElement(children: .contain)
    .accessibilityIdentifier("thread-missing-body-banner")
  }

  private var retryButton: some View {
    Button("Try Again") {
      loadAttempt += 1
    }
    .buttonStyle(.bordered)
    .accessibilityIdentifier("thread-retry-load-button")
  }

  private var headerSection: some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(thread.subject.isEmpty ? "(No Subject)" : thread.subject)
        .font(.title3.weight(.semibold))
        .accessibilityIdentifier("thread-detail-subject")
      Text(
        "\(max(messages.count, thread.messageCount)) message\(max(messages.count, thread.messageCount) == 1 ? "" : "s")"
      )
      .font(.caption)
      .foregroundStyle(.secondary)
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  @ToolbarContentBuilder
  private var toolbarContent: some ToolbarContent {
    ToolbarItemGroup(placement: .topBarTrailing) {
      if showMoveToInbox {
        Button {
          onAction(thread.id, .moveToInbox)
        } label: {
          Label("Move to Inbox", systemImage: "tray.and.arrow.down")
        }
        .accessibilityIdentifier("thread-move-to-inbox-button")
      }

      if currentFolder != .archive {
        Button {
          onAction(thread.id, .archive)
        } label: {
          Label("Archive", systemImage: "archivebox")
        }
        .accessibilityIdentifier("thread-archive-button")
      }

      Button(role: .destructive) {
        onAction(thread.id, .delete)
      } label: {
        Label("Delete", systemImage: "trash")
      }
      .accessibilityIdentifier("thread-delete-button")

      Menu {
        Button {
          onAction(thread.id, .markUnread)
        } label: {
          Label("Mark Unread", systemImage: "envelope.badge")
        }
        .accessibilityIdentifier("thread-mark-unread-button")

        if let latest = latestMessage {
          Button {
            onComposeAction(.reply(thread, latest))
          } label: {
            Label("Reply", systemImage: "arrowshape.turn.up.left")
          }
          .accessibilityIdentifier("thread-reply-button")

          Button {
            onComposeAction(.replyAll(thread, latest))
          } label: {
            Label("Reply All", systemImage: "arrowshape.turn.up.left.2")
          }
          .accessibilityIdentifier("thread-reply-all-button")

          Button {
            onComposeAction(.forward(thread, latest))
          } label: {
            Label("Forward", systemImage: "arrowshape.turn.up.right")
          }
          .accessibilityIdentifier("thread-forward-button")
        }
      } label: {
        Image(systemName: "ellipsis.circle")
          .accessibilityLabel("More actions")
      }
      .accessibilityLabel("More actions")
      .accessibilityIdentifier("thread-more-actions-menu")
    }
  }

  // MARK: - Message Card

  @ViewBuilder
  private func messageCard(for message: Message) -> some View {
    let isExpanded = expandedMessageIds.contains(message.messageId)
    let isForcedLight = forcedLightMessageIds.contains(message.messageId)
    let allowRemoteImages = allowRemoteImagesMessageIds.contains(message.messageId)
    let blockedCount = blockedImageCountByMessageId[message.messageId] ?? 0
    let downloadable = AttachmentSecurity.downloadableAttachments(
      from: attachmentsByMessageId[message.messageId] ?? []
    )

    VStack(alignment: .leading, spacing: 8) {
      Button {
        withAnimation(.easeInOut(duration: 0.15)) {
          if isExpanded {
            expandedMessageIds.remove(message.messageId)
          } else {
            expandedMessageIds.insert(message.messageId)
          }
        }
      } label: {
        HStack(alignment: .top, spacing: 10) {
          Circle()
            .fill(Color.secondary.opacity(0.2))
            .frame(width: 34, height: 34)
            .overlay {
              Text(
                String(
                  (message.fromName.isEmpty ? message.fromAddress : message.fromName).prefix(1)
                ).uppercased()
              )
              .font(.subheadline.weight(.semibold))
            }

          VStack(alignment: .leading, spacing: 2) {
            HStack {
              Text(message.fromName.isEmpty ? message.fromAddress : message.fromName)
                .font(.subheadline.weight(.semibold))
                .lineLimit(1)
              Spacer()
              Text(message.date.formatted(date: .abbreviated, time: .shortened))
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            if isExpanded {
              Text("To: \(message.toAddresses.joined(separator: ", "))")
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            } else {
              Text(message.snippet.isEmpty ? " " : message.snippet)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)
            }
          }
        }
      }
      .buttonStyle(.plain)
      .accessibilityIdentifier("message-header-\(message.messageId)")

      if isExpanded {
        let isPrimaryExpanded =
          message.messageId
          == messages.first(where: { expandedMessageIds.contains($0.messageId) })?.messageId
        let lightModeButtonId =
          isPrimaryExpanded
          ? "toggle-light-mode-button"
          : "toggle-light-mode-button-\(message.messageId)"
        let remoteImagesButtonId =
          isPrimaryExpanded
          ? "load-remote-images-button"
          : "load-remote-images-button-\(message.messageId)"

        HStack(spacing: 8) {
          if colorScheme == .dark || isForcedLight {
            Button {
              if isForcedLight {
                forcedLightMessageIds.remove(message.messageId)
              } else {
                forcedLightMessageIds.insert(message.messageId)
              }
            } label: {
              Label(
                isForcedLight ? "View in Dark Mode" : "View in Light Mode",
                systemImage: isForcedLight ? "moon.fill" : "sun.max"
              )
              .font(.caption)
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
            .accessibilityIdentifier(lightModeButtonId)
          }

          if !allowRemoteImages && (blockedCount > 0 || appSettings.remoteImagePolicy == .blockAll)
          {
            Button {
              allowRemoteImagesMessageIds.insert(message.messageId)
            } label: {
              Label("Load Remote Images", systemImage: "photo")
                .font(.caption)
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
            .accessibilityIdentifier(remoteImagesButtonId)
          }

          Spacer()

          Button {
            onComposeAction(.reply(thread, message))
          } label: {
            Image(systemName: "arrowshape.turn.up.left")
              .accessibilityLabel("Reply")
          }
          .buttonStyle(.borderless)
          .controlSize(.small)
          .accessibilityLabel("Reply")
        }

        if !downloadable.isEmpty {
          ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
              ForEach(downloadable) { attachment in
                Button {
                  attachmentCoordinator.open(attachment)
                } label: {
                  HStack(spacing: 6) {
                    Image(systemName: "paperclip")
                    Text(AttachmentSecurity.sanitizeDisplayFilename(attachment.filename))
                      .lineLimit(1)
                  }
                  .font(.caption)
                  .padding(.horizontal, 10)
                  .padding(.vertical, 6)
                  .background(Color(uiColor: .secondarySystemBackground), in: Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("attachment-chip-\(attachment.id)")
              }
            }
          }
        }

        MessageWebViewRepresentable(
          rawHTML: htmlByMessageId[message.messageId] ?? "",
          policy: appSettings.remoteImagePolicy,
          messageNonce: renderNonceByMessageId[message.messageId] ?? message.messageId,
          inlineAttachments: inlineCIDDataByMessageId[message.messageId] ?? [:],
          isForcedLight: isForcedLight,
          allowRemoteImagesOverride: allowRemoteImages,
          webViewPool: webViewPool,
          onLoadFinished: { sanitized in
            blockedImageCountByMessageId[message.messageId] = sanitized.blockedImageCount
          },
          onLinkDecision: handleLinkDecision
        )
        .accessibilityIdentifier("message-webview-\(message.messageId)")
      }
    }
    .padding(12)
    .background(
      Color(uiColor: .secondarySystemGroupedBackground),
      in: RoundedRectangle(cornerRadius: 12)
    )
  }

  // MARK: - Loading & Helpers

  private func loadThread() async {
    messages = []
    attachmentsByMessageId = [:]
    htmlByMessageId = [:]
    inlineCIDDataByMessageId = [:]
    renderNonceByMessageId = [:]
    expandedMessageIds = []
    forcedLightMessageIds = []
    allowRemoteImagesMessageIds = []
    blockedImageCountByMessageId = [:]
    pendingWarningURL = nil
    safariURL = nil
    attachmentCoordinator.dismissPreview()

    isLoadingContent = true
    loadErrorMessage = nil
    defer { isLoadingContent = false }

    let store = bodyDiskStore

    // 1. Render immediately from local GRDB + BodyDiskStore off MainActor if already cached.
    if let local = try? await database.writer.read({ db -> ([Message], [String: [Attachment]]) in
      let msgs = try MailDatabase.fetchThreadMessages(
        accountId: thread.accountId,
        threadId: thread.threadId,
        in: db
      )
      var attMap: [String: [Attachment]] = [:]
      for msg in msgs {
        attMap[msg.messageId] = try MailDatabase.fetchAttachments(
          accountId: thread.accountId,
          messageId: msg.messageId,
          in: db
        )
      }
      return (msgs, attMap)
    }) {
      let prepared = await Task.detached(priority: .userInitiated) {
        let htmlMap = Self.buildHTMLMap(messages: local.0, bodyDiskStore: store)
        var cidMap: [String: [String: Data]] = [:]
        for (msgId, atts) in local.1 {
          for att in atts where att.isInline {
            guard let path = att.localFilePath,
              let cid = att.contentId?.trimmingCharacters(in: CharacterSet(charactersIn: "<>")),
              !cid.isEmpty,
              let data = try? store.readBody(accountId: att.accountId, relativePath: path)
            else { continue }
            cidMap[msgId, default: [:]][cid] = data
          }
        }
        return (htmlMap, cidMap)
      }.value

      if !Task.isCancelled {
        applyLoadedMessages(
          local.0,
          attachments: local.1,
          htmlMap: prepared.0,
          inlineDataByMessageId: prepared.1
        )
      }
    }

    // 2. Mark unread messages in the opened thread read via single batched OutboxProcessor mutation.
    if thread.unreadCount > 0 {
      try? await outboxProcessor.enqueueThreadMutation(
        accountId: thread.accountId,
        threadIds: [thread.threadId],
        op: .markRead
      )
    }

    // 3. Hydrate HTML bodies & inline cid: attachments via SyncEngine.
    do {
      let content = try await syncEngine.loadThreadContent(
        accountId: thread.accountId,
        threadId: thread.threadId
      )
      var grouped: [String: [Attachment]] = [:]
      for att in content.attachments {
        grouped[att.messageId, default: []].append(att)
      }
      let htmlMap = await Task.detached(priority: .userInitiated) {
        Self.buildHTMLMap(messages: content.messages, bodyDiskStore: store)
      }.value
      if !Task.isCancelled {
        applyLoadedMessages(
          content.messages,
          attachments: grouped,
          htmlMap: htmlMap,
          inlineDataByMessageId: content.inlineCIDDataByMessageId
        )
      }
    } catch {
      if !Task.isCancelled, !(error is CancellationError) {
        loadErrorMessage = Self.loadErrorDescription(for: error)
      }
    }
  }

  /// Replaces error text that describes queued changes or raw decoding details.
  private static func loadErrorDescription(for error: Error) -> String {
    switch error as? MailError {
    case .networkUnavailable:
      return "Check your internet connection and try again."
    case .decodingError:
      return "Rook couldn't read the mail server's response."
    default:
      return error.localizedDescription
    }
  }

  private func applyLoadedMessages(
    _ loadedMessages: [Message],
    attachments: [String: [Attachment]],
    htmlMap: [String: String],
    inlineDataByMessageId: [String: [String: Data]]
  ) {
    messages = loadedMessages
    attachmentsByMessageId = attachments
    htmlByMessageId = htmlMap
    if !inlineDataByMessageId.isEmpty {
      inlineCIDDataByMessageId = inlineDataByMessageId
    }
    for msg in loadedMessages where renderNonceByMessageId[msg.messageId] == nil {
      renderNonceByMessageId[msg.messageId] = UUID().uuidString.lowercased()
    }
    var expanded = Set(loadedMessages.filter { !$0.isRead }.map(\.messageId))
    if let last = loadedMessages.last {
      expanded.insert(last.messageId)
    }
    if expandedMessageIds.isEmpty {
      expandedMessageIds = expanded
    }
  }

  nonisolated private static func buildHTMLMap(
    messages: [Message],
    bodyDiskStore: BodyDiskStore
  ) -> [String: String] {
    let sanitizer = HTMLSanitizer()
    var map: [String: String] = [:]
    map.reserveCapacity(messages.count)
    for message in messages {
      map[message.messageId] = resolveHTML(
        for: message,
        bodyDiskStore: bodyDiskStore,
        sanitizer: sanitizer
      )
    }
    return map
  }

  nonisolated private static func resolveHTML(
    for message: Message,
    bodyDiskStore: BodyDiskStore,
    sanitizer: HTMLSanitizer
  ) -> String {
    var rawText = ""
    if let path = message.bodyFilePath,
      let data = try? bodyDiskStore.readBody(accountId: message.accountId, relativePath: path),
      let decoded = String(data: data, encoding: .utf8)
    {
      rawText = decoded
    } else {
      rawText = message.bodyText
    }

    if rawText.isEmpty {
      rawText = message.snippet
    }

    let lower = rawText.lowercased()
    let looksLikeHTML =
      lower.contains("<html")
      || lower.contains("<body")
      || lower.contains("<div")
      || lower.contains("<p")
      || lower.contains("<table")
      || lower.contains("<br")
      || lower.contains("<pre")

    if looksLikeHTML {
      return rawText
    }
    return sanitizer.wrapPlainTextAsHTML(rawText)
  }

  private func handleLinkDecision(_ decision: LinkDecision) {
    switch decision {
    case .openExternal(let url, let requiresWarning):
      if requiresWarning {
        pendingWarningURL = url
      } else {
        safariURL = IdentifiableURL(url: url)
      }
    case .openMailto(let mailtoDraft):
      onComposeAction(.mailto(mailtoDraft))
    case .blocked:
      break
    }
  }
}

// MARK: - PooledWebView SwiftUI Wrapper

private struct MessageWebViewRepresentable: View {
  let rawHTML: String
  let policy: RemoteImagePolicy
  let messageNonce: String
  let inlineAttachments: [String: Data]
  let isForcedLight: Bool
  let allowRemoteImagesOverride: Bool
  let webViewPool: WKWebViewPool
  let onLoadFinished: (SanitizedHTML) -> Void
  let onLinkDecision: (LinkDecision) -> Void

  @State private var height: CGFloat = 120
  @State private var checkedOut: PooledWebView?

  var body: some View {
    PooledWebViewHost(
      pooled: checkedOut,
      rawHTML: rawHTML,
      policy: policy,
      messageNonce: messageNonce,
      inlineAttachments: inlineAttachments,
      isForcedLight: isForcedLight,
      allowRemoteImagesOverride: allowRemoteImagesOverride,
      onHeightChange: { newHeight in
        height = max(60, newHeight)
      },
      onLoadFinished: onLoadFinished,
      onLinkDecision: onLinkDecision
    )
    .frame(height: height)
    .task(id: messageNonce) {
      if let previous = checkedOut {
        checkedOut = nil
        await webViewPool.returnWebView(previous)
      }
      let pooled = await webViewPool.checkout()
      if Task.isCancelled {
        await webViewPool.returnWebView(pooled)
        return
      }
      checkedOut = pooled
    }
    .onDisappear {
      if let pooled = checkedOut {
        checkedOut = nil
        Task {
          await webViewPool.returnWebView(pooled)
        }
      }
    }
  }
}

private struct PooledWebViewHost: UIViewRepresentable {
  final class Coordinator {
    var lastLoadSignature: String = ""
    var lastForcedLight: Bool?
    var loadTask: Task<Void, Never>?
  }

  let pooled: PooledWebView?
  let rawHTML: String
  let policy: RemoteImagePolicy
  let messageNonce: String
  let inlineAttachments: [String: Data]
  let isForcedLight: Bool
  let allowRemoteImagesOverride: Bool
  let onHeightChange: (CGFloat) -> Void
  let onLoadFinished: (SanitizedHTML) -> Void
  let onLinkDecision: (LinkDecision) -> Void

  func makeCoordinator() -> Coordinator {
    Coordinator()
  }

  func makeUIView(context: Context) -> UIView {
    let container = UIView(frame: .zero)
    container.backgroundColor = .clear
    return container
  }

  func updateUIView(_ uiView: UIView, context: Context) {
    guard let pooled else { return }

    if pooled.webView.superview !== uiView {
      for subview in uiView.subviews {
        subview.removeFromSuperview()
      }
      pooled.webView.frame = uiView.bounds
      pooled.webView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
      uiView.addSubview(pooled.webView)
    }

    pooled.onHeightChange = onHeightChange
    pooled.onLoadFinished = onLoadFinished
    pooled.onLinkActivated = onLinkDecision

    let cidSignature = inlineAttachments.keys.sorted()
      .map { "\($0):\(inlineAttachments[$0]?.count ?? 0)" }
      .joined(separator: ",")
    let signature =
      "\(messageNonce)|\(policy.rawValue)|\(allowRemoteImagesOverride)|\(rawHTML.hashValue)|\(cidSignature)"
    if context.coordinator.lastLoadSignature != signature {
      context.coordinator.lastLoadSignature = signature
      context.coordinator.lastForcedLight = isForcedLight
      context.coordinator.loadTask?.cancel()
      context.coordinator.loadTask = Task {
        guard !Task.isCancelled else { return }
        _ = await pooled.load(
          rawHTML: rawHTML,
          policy: policy,
          messageNonce: messageNonce,
          inlineAttachments: inlineAttachments,
          isForcedLight: isForcedLight,
          allowRemoteImagesOverride: allowRemoteImagesOverride
        )
      }
    } else if context.coordinator.lastForcedLight != isForcedLight {
      context.coordinator.lastForcedLight = isForcedLight
      pooled.setForcedLightMode(isForcedLight)
    }
  }

  static func dismantleUIView(_ uiView: UIView, coordinator: Coordinator) {
    coordinator.loadTask?.cancel()
    coordinator.loadTask = nil
  }
}

/// Identifies one load, so switching threads or retrying cancels the load in progress.
private struct LoadRequest: Hashable {
  let threadId: ThreadSummary.ID
  let attempt: Int
}

private struct IdentifiableURL: Identifiable {
  let id = UUID()
  let url: URL
}

private struct SafariView: UIViewControllerRepresentable {
  let url: URL

  func makeUIViewController(context: Context) -> SFSafariViewController {
    SFSafariViewController(url: url)
  }

  func updateUIViewController(_ uiViewController: SFSafariViewController, context: Context) {}
}
