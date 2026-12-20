import Foundation
import MailCore
import Observation
import QuickLook
import SwiftUI
import UIKit

// MARK: - Pure Testable Helpers

public enum AttachmentSecurity {
  public static let maxAttachmentBytes = 25 * 1024 * 1024

  private static let dangerousExtensions: Set<String> = [
    "mobileconfig",
    "html",
    "htm",
    "svg",
    "webarchive",
    "shortcut",
    "ics",
  ]

  private static let dangerousMIMETypes: Set<String> = [
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "application/x-apple-aspen-config",
    "application/x-webarchive",
    "text/calendar",
  ]

  private static let allowlistedTempExtensions: Set<String> = [
    "pdf", "png", "jpg", "jpeg", "gif", "webp", "heic", "heif",
    "txt", "csv", "json", "xml", "rtf", "md",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "zip", "mp3", "mp4", "mov", "m4a", "wav",
    "ics", "html", "htm", "svg", "mobileconfig", "webarchive", "shortcut",
  ]

  /// Strips path separators (`/`, `\`), `..`, null bytes, ASCII control chars,
  /// and the full Unicode bidirectional override/isolate set
  /// (`U+202A–U+202E`, `U+2066–U+2069`, `U+200E–U+200F`, `U+061C`).
  public static func sanitizeDisplayFilename(_ raw: String) -> String {
    var cleaned =
      raw
      .replacingOccurrences(of: "/", with: "")
      .replacingOccurrences(of: "\\", with: "")
      .replacingOccurrences(of: "..", with: "")
      .replacingOccurrences(of: "\0", with: "")

    var scalars = String.UnicodeScalarView()
    for scalar in cleaned.unicodeScalars {
      let value = scalar.value
      // Strip ASCII control characters (0x00...0x1F, 0x7F)
      if value <= 0x1F || value == 0x7F {
        continue
      }
      // Strip Unicode bidirectional overrides, embeddings, isolates, and marks
      if (0x202A...0x202E).contains(value)
        || (0x2066...0x2069).contains(value)
        || value == 0x200E
        || value == 0x200F
        || value == 0x061C
      {
        continue
      }
      scalars.append(scalar)
    }

    cleaned = String(scalars).trimmingCharacters(in: .whitespacesAndNewlines)
    while cleaned.hasPrefix(".") {
      cleaned.removeFirst()
    }
    return cleaned.isEmpty ? "attachment" : cleaned
  }

  public static func isDangerousAttachment(filename: String, mimeType: String) -> Bool {
    let sanitized = sanitizeDisplayFilename(filename)
    let ext = (sanitized as NSString).pathExtension.lowercased()
    if dangerousExtensions.contains(ext) {
      return true
    }
    let normalizedMIME =
      mimeType
      .split(separator: ";")
      .first?
      .trimmingCharacters(in: .whitespacesAndNewlines)
      .lowercased() ?? ""
    return dangerousMIMETypes.contains(normalizedMIME)
  }

  public static func downloadableAttachments(from attachments: [Attachment]) -> [Attachment] {
    attachments.filter { !$0.isInline }
  }

  public static func safeTempExtension(for filename: String) -> String {
    let sanitized = sanitizeDisplayFilename(filename)
    let ext = (sanitized as NSString).pathExtension.lowercased()
    guard !ext.isEmpty, allowlistedTempExtensions.contains(ext) else {
      return "bin"
    }
    return ext
  }
}

public struct PreviewedAttachment: Identifiable, Equatable, Sendable {
  public let id: String
  public let attachment: Attachment
  public let fileURL: URL
  public let displayTitle: String

  public init(attachment: Attachment, fileURL: URL, displayTitle: String) {
    self.id = "\(attachment.accountId.uuidString)-\(attachment.messageId)-\(attachment.id)"
    self.attachment = attachment
    self.fileURL = fileURL
    self.displayTitle = displayTitle
  }
}

public enum AttachmentPreviewError: LocalizedError, Sendable, Equatable {
  case fileTooLarge
  case downloadFailed(String)
  case storageFailed(String)

  public var errorDescription: String? {
    switch self {
    case .fileTooLarge:
      return "This attachment exceeds the 25 MB preview limit."
    case .downloadFailed(let message):
      return "Failed to download attachment: \(message)"
    case .storageFailed(let message):
      return "Failed to prepare attachment preview: \(message)"
    }
  }
}

// MARK: - Coordinator

@MainActor
@Observable
public final class AttachmentPreviewCoordinator {
  public static var tempAttachmentsDirectory: URL {
    FileManager.default.temporaryDirectory.appendingPathComponent(
      "attachments",
      isDirectory: true
    )
  }

  public var previewedAttachment: PreviewedAttachment?
  public var pendingDangerousAttachment: Attachment?
  public var isDownloading: Bool = false
  public var downloadError: AttachmentPreviewError?
  public var failedAttachment: Attachment?

  private let onDownloadAttachment: @Sendable (Attachment) async throws -> Data
  private let tempDirectory: URL
  private var activeDownloadTask: Task<Void, Never>?

  public init(
    tempDirectory: URL = AttachmentPreviewCoordinator.tempAttachmentsDirectory,
    onDownloadAttachment: @escaping @Sendable (Attachment) async throws -> Data
  ) {
    self.tempDirectory = tempDirectory
    self.onDownloadAttachment = onDownloadAttachment
  }

  public func open(_ attachment: Attachment) {
    guard !attachment.isInline else { return }
    if AttachmentSecurity.isDangerousAttachment(
      filename: attachment.filename,
      mimeType: attachment.mimeType
    ) {
      pendingDangerousAttachment = attachment
    } else {
      cancelActiveDownload()
      activeDownloadTask = Task {
        await downloadAndPreview(attachment)
      }
    }
  }

  public func confirmDangerousAttachment() {
    guard let attachment = pendingDangerousAttachment else { return }
    pendingDangerousAttachment = nil
    cancelActiveDownload()
    activeDownloadTask = Task {
      await downloadAndPreview(attachment)
    }
  }

  public func cancelDangerousAttachment() {
    pendingDangerousAttachment = nil
  }

  public func retryFailedDownload() {
    guard let attachment = failedAttachment else { return }
    downloadError = nil
    failedAttachment = nil
    cancelActiveDownload()
    activeDownloadTask = Task {
      await downloadAndPreview(attachment)
    }
  }

  public func cancelActiveDownload() {
    activeDownloadTask?.cancel()
    activeDownloadTask = nil
    isDownloading = false
  }

  public func dismissPreview() {
    cancelActiveDownload()
    if let current = previewedAttachment {
      try? FileManager.default.removeItem(at: current.fileURL)
      previewedAttachment = nil
    }
    Self.sweepTemporaryAttachments(in: tempDirectory)
  }

  public static func sweepTemporaryAttachments(
    in directory: URL = AttachmentPreviewCoordinator.tempAttachmentsDirectory
  ) {
    let fm = FileManager.default
    guard fm.fileExists(atPath: directory.path) else { return }
    if let items = try? fm.contentsOfDirectory(
      at: directory,
      includingPropertiesForKeys: nil
    ) {
      for item in items {
        try? fm.removeItem(at: item)
      }
    }
  }

  private func downloadAndPreview(_ attachment: Attachment) async {
    guard attachment.sizeBytes <= AttachmentSecurity.maxAttachmentBytes else {
      downloadError = .fileTooLarge
      failedAttachment = attachment
      return
    }

    isDownloading = true
    downloadError = nil
    failedAttachment = nil
    defer { isDownloading = false }

    let data: Data
    do {
      data = try await onDownloadAttachment(attachment)
    } catch is CancellationError {
      return
    } catch {
      if Task.isCancelled { return }
      downloadError = .downloadFailed(error.localizedDescription)
      failedAttachment = attachment
      return
    }

    guard !Task.isCancelled else { return }

    guard data.count <= AttachmentSecurity.maxAttachmentBytes else {
      downloadError = .fileTooLarge
      failedAttachment = attachment
      return
    }

    do {
      let fileURL = try writeProtectedTempFile(
        data: data,
        filename: attachment.filename
      )
      guard !Task.isCancelled else {
        try? FileManager.default.removeItem(at: fileURL)
        return
      }
      let title = AttachmentSecurity.sanitizeDisplayFilename(attachment.filename)
      previewedAttachment = PreviewedAttachment(
        attachment: attachment,
        fileURL: fileURL,
        displayTitle: title
      )
    } catch {
      downloadError = .storageFailed(error.localizedDescription)
      failedAttachment = attachment
    }
  }

  private func writeProtectedTempFile(data: Data, filename: String) throws -> URL {
    let fm = FileManager.default
    try fm.createDirectory(
      at: tempDirectory,
      withIntermediateDirectories: true,
      attributes: [.protectionKey: FileProtectionType.complete]
    )
    try fm.setAttributes(
      [.protectionKey: FileProtectionType.complete],
      ofItemAtPath: tempDirectory.path
    )
    var mutableDir = tempDirectory
    var dirValues = URLResourceValues()
    dirValues.isExcludedFromBackup = true
    try mutableDir.setResourceValues(dirValues)

    let ext = AttachmentSecurity.safeTempExtension(for: filename)
    let fileURL = tempDirectory.appendingPathComponent(
      "\(UUID().uuidString).\(ext)",
      isDirectory: false
    )
    try data.write(to: fileURL, options: [.atomic, .completeFileProtection])
    var mutableFile = fileURL
    var fileValues = URLResourceValues()
    fileValues.isExcludedFromBackup = true
    try mutableFile.setResourceValues(fileValues)
    return fileURL
  }
}

// MARK: - QLPreviewController Wrapper

public struct QuickLookPreviewView: UIViewControllerRepresentable {
  public let previewed: PreviewedAttachment
  public let onDismiss: () -> Void

  public init(previewed: PreviewedAttachment, onDismiss: @escaping () -> Void) {
    self.previewed = previewed
    self.onDismiss = onDismiss
  }

  public func makeCoordinator() -> Coordinator {
    Coordinator(previewed: previewed, onDismiss: onDismiss)
  }

  public func makeUIViewController(context: Context) -> UINavigationController {
    let controller = QLPreviewController()
    controller.dataSource = context.coordinator
    controller.delegate = context.coordinator
    controller.navigationItem.leftBarButtonItem = UIBarButtonItem(
      barButtonSystemItem: .done,
      target: context.coordinator,
      action: #selector(Coordinator.doneTapped)
    )
    let nav = UINavigationController(rootViewController: controller)
    return nav
  }

  public func updateUIViewController(_ uiViewController: UINavigationController, context: Context) {
    context.coordinator.previewed = previewed
    if let ql = uiViewController.viewControllers.first as? QLPreviewController {
      ql.reloadData()
    }
  }

  @MainActor
  public final class Coordinator: NSObject, @MainActor QLPreviewControllerDataSource,
    @MainActor QLPreviewControllerDelegate
  {
    var previewed: PreviewedAttachment
    let onDismiss: () -> Void

    init(previewed: PreviewedAttachment, onDismiss: @escaping () -> Void) {
      self.previewed = previewed
      self.onDismiss = onDismiss
    }

    @objc func doneTapped() {
      onDismiss()
    }

    public func numberOfPreviewItems(in controller: QLPreviewController) -> Int {
      1
    }

    public func previewController(
      _ controller: QLPreviewController,
      previewItemAt index: Int
    ) -> any QLPreviewItem {
      PreviewItemBox(url: previewed.fileURL, title: previewed.displayTitle)
    }

    public func previewControllerDidDismiss(_ controller: QLPreviewController) {
      onDismiss()
    }
  }
}

private final class PreviewItemBox: NSObject, QLPreviewItem {
  let previewItemURL: URL?
  let previewItemTitle: String?

  init(url: URL, title: String) {
    self.previewItemURL = url
    self.previewItemTitle = title
    super.init()
  }
}
