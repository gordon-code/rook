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

  @State private var messages: [Message] = []
  @State private var attachmentsByMessageId: [String: [Attachment]] = [:]
  @State private var inlineCIDData: [String: Data] = [:]
  @State private var expandedMessageIds: Set<String> = []
  @State private var forcedLightMessageIds: Set<String> = []
  @State private var allowRemoteImagesMessageIds: Set<String> = []
  @State private var blockedImageCountByMessageId: [String: Int] = [:]
  @State private var isLoadingContent: Bool = false
  @State private var loadErrorMessage: String?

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
          ContentUnavailableView(
            "Unable to Load Thread",
            systemImage: "exclamationmark.triangle",
            description: Text(loadErrorMessage)
          )
        } else {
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
    .task(id: thread.id) {
      await loadThread()
    }
    .onDisappear {
      attachmentCoordinator.dismissPreview()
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
      }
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
        HStack(spacing: 8) {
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
          .accessibilityIdentifier("toggle-light-mode-button")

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
            .accessibilityIdentifier("load-remote-images-button")
          }

          Spacer()

          Button {
            onComposeAction(.reply(thread, message))
          } label: {
            Image(systemName: "arrowshape.turn.up.left")
          }
          .buttonStyle(.borderless)
          .controlSize(.small)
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
          rawHTML: resolveHTML(for: message),
          policy: appSettings.remoteImagePolicy,
          messageNonce: "\(message.accountId.uuidString)-\(message.messageId)",
          inlineAttachments: inlineCIDData,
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
    inlineCIDData = [:]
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

    // 1. Render immediately from local GRDB if already cached.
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
      applyLoadedMessages(local.0, attachments: local.1, inlineData: [:])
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
      applyLoadedMessages(content.messages, attachments: grouped, inlineData: content.inlineCIDData)
    } catch {
      if messages.isEmpty {
        loadErrorMessage = error.localizedDescription
      }
    }
  }

  private func applyLoadedMessages(
    _ loadedMessages: [Message],
    attachments: [String: [Attachment]],
    inlineData: [String: Data]
  ) {
    messages = loadedMessages
    attachmentsByMessageId = attachments
    if !inlineData.isEmpty {
      inlineCIDData = inlineData
    }
    var expanded = Set(loadedMessages.filter { !$0.isRead }.map(\.messageId))
    if let last = loadedMessages.last {
      expanded.insert(last.messageId)
    }
    if expandedMessageIds.isEmpty {
      expandedMessageIds = expanded
    }
  }

  private func resolveHTML(for message: Message) -> String {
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
    return HTMLSanitizer().wrapPlainTextAsHTML(rawText)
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
      Task {
        _ = await pooled.load(
          rawHTML: rawHTML,
          policy: policy,
          messageNonce: messageNonce,
          inlineAttachments: inlineAttachments,
          isForcedLight: isForcedLight,
          allowRemoteImagesOverride: allowRemoteImagesOverride
        )
      }
    } else {
      pooled.setForcedLightMode(isForcedLight)
    }
  }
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
