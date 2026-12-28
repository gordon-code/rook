import Foundation
import MailCore

public enum BodyDiskStoreError: Error, LocalizedError, Sendable, Equatable {
  case invalidPathSegment
  case pathOutsideRoot

  public var errorDescription: String? {
    switch self {
    case .invalidPathSegment:
      return "The message storage path is invalid."
    case .pathOutsideRoot:
      return "The message storage path is outside Rook's mail folder."
    }
  }
}

public struct BodyDiskStore: Sendable {
  public let rootURL: URL

  /// Pass `preparesDirectory: false` while the iPhone is locked, because the folder has complete
  /// protection, and call `prepareDirectory()` once it is unlocked.
  public init(rootURL: URL? = nil, preparesDirectory: Bool = true) throws {
    if let rootURL {
      self.rootURL = rootURL.standardizedFileURL
    } else {
      let appSupport = try FileManager.default.url(
        for: .applicationSupportDirectory,
        in: .userDomainMask,
        appropriateFor: nil,
        create: true
      )
      self.rootURL =
        appSupport.appendingPathComponent(
          "MailBodies",
          isDirectory: true
        ).standardizedFileURL
    }
    if preparesDirectory {
      try prepareDirectory()
    }
  }

  public func prepareDirectory() throws {
    try ensureProtectedDirectory(rootURL)
  }

  public func writeBody(
    accountId: UUID,
    data: Data
  ) throws -> String {
    let accountSegment = try validateSegment(accountId.uuidString)
    let hash = data.sha256Hex()
    let filename = "\(hash).bin"
    let accountDir = rootURL.appendingPathComponent(accountSegment, isDirectory: true)
    let fileURL = accountDir.appendingPathComponent(filename, isDirectory: false)
    try verifyInsideRoot(fileURL)

    // Content-addressed: skip redundant directory/atomic write when identical payload already exists
    if FileManager.default.fileExists(atPath: fileURL.path) {
      return "\(accountSegment)/\(filename)"
    }

    try ensureProtectedDirectory(accountDir)
    try writeProtectedFile(data, to: fileURL)

    return "\(accountSegment)/\(filename)"
  }

  public func readBody(
    accountId: UUID,
    relativePath: String
  ) throws -> Data {
    let accountSegment = try validateSegment(accountId.uuidString)
    let parts = relativePath.split(separator: "/", omittingEmptySubsequences: false).map(
      String.init
    )
    guard parts.count == 2, parts[0] == accountSegment else {
      throw BodyDiskStoreError.invalidPathSegment
    }
    _ = try validateSegment(parts[1])
    let fileURL =
      rootURL
      .appendingPathComponent(parts[0], isDirectory: true)
      .appendingPathComponent(parts[1], isDirectory: false)
    try verifyInsideRoot(fileURL)
    return try Data(contentsOf: fileURL)
  }

  public func writeDraftAttachment(
    accountId: UUID,
    localDraftId: UUID,
    data: Data,
    fileExtension: String = "bin",
    originalFilename: String? = nil
  ) throws -> String {
    let accountSegment = try validateSegment(accountId.uuidString)
    let draftSegment = try validateSegment(localDraftId.uuidString)
    let filename: String
    if let originalFilename {
      let sanitized = Self.sanitizeAttachmentFilename(originalFilename)
      filename = try validateSegment("\(UUID().uuidString)__\(sanitized)")
    } else {
      let sanitizedExt = Self.sanitizeFileExtension(fileExtension)
      filename = try validateSegment("\(UUID().uuidString).\(sanitizedExt)")
    }

    let draftDir =
      rootURL
      .appendingPathComponent(accountSegment, isDirectory: true)
      .appendingPathComponent("drafts", isDirectory: true)
      .appendingPathComponent(draftSegment, isDirectory: true)
    let fileURL = draftDir.appendingPathComponent(filename, isDirectory: false)
    try verifyInsideRoot(fileURL)
    try ensureProtectedDirectory(draftDir)
    try writeProtectedFile(data, to: fileURL)

    return "\(accountSegment)/drafts/\(draftSegment)/\(filename)"
  }

  public static func displayFilename(forRelativePath relativePath: String) -> String {
    let lastComponent = (relativePath as NSString).lastPathComponent
    guard let range = lastComponent.range(of: "__") else {
      return lastComponent
    }
    let prefix = String(lastComponent[..<range.lowerBound])
    let suffix = String(lastComponent[range.upperBound...])
    if UUID(uuidString: prefix) != nil, !suffix.isEmpty {
      return suffix
    }
    return lastComponent
  }

  public func readFile(atRelativePath relativePath: String) throws -> Data {
    let fileURL = try resolvedURL(forRelativePath: relativePath)
    return try Data(contentsOf: fileURL)
  }

  public func deleteFile(atRelativePath relativePath: String) throws {
    let fileURL = try resolvedURL(forRelativePath: relativePath)
    if FileManager.default.fileExists(atPath: fileURL.path) {
      try FileManager.default.removeItem(at: fileURL)
    }
  }

  public func deleteDraftAttachments(
    accountId: UUID,
    localDraftId: UUID
  ) throws {
    let accountSegment = try validateSegment(accountId.uuidString)
    let draftSegment = try validateSegment(localDraftId.uuidString)
    let draftDir =
      rootURL
      .appendingPathComponent(accountSegment, isDirectory: true)
      .appendingPathComponent("drafts", isDirectory: true)
      .appendingPathComponent(draftSegment, isDirectory: true)
    try verifyInsideRoot(draftDir)
    if FileManager.default.fileExists(atPath: draftDir.path) {
      try FileManager.default.removeItem(at: draftDir)
    }
  }

  public func purgeAccount(accountId: UUID) throws {
    let accountSegment = try validateSegment(accountId.uuidString)
    let accountDir = rootURL.appendingPathComponent(accountSegment, isDirectory: true)
    try verifyInsideRoot(accountDir)
    if FileManager.default.fileExists(atPath: accountDir.path) {
      try FileManager.default.removeItem(at: accountDir)
    }
  }

  // MARK: - Path Validation & File Protection

  public func resolvedURL(forRelativePath relativePath: String) throws -> URL {
    let segments =
      relativePath
      .split(separator: "/", omittingEmptySubsequences: false)
      .map(String.init)
    guard segments.count >= 2 else {
      throw BodyDiskStoreError.invalidPathSegment
    }
    var current = rootURL
    for (index, segment) in segments.enumerated() {
      let validated = try validateSegment(segment)
      let isDir = index < segments.count - 1
      current = current.appendingPathComponent(validated, isDirectory: isDir)
    }
    try verifyInsideRoot(current)
    return current
  }

  private static func sanitizeAttachmentFilename(_ raw: String) -> String {
    var scalars = String.UnicodeScalarView()
    for scalar in raw.unicodeScalars {
      if scalar.value < 0x20 || scalar.value == 0x7F {
        continue
      }
      if scalar == "/" || scalar == "\\" || scalar == "\0" {
        continue
      }
      scalars.append(scalar)
    }
    var cleaned = String(scalars)
      .replacingOccurrences(of: "..", with: "")
      .replacingOccurrences(of: "%2f", with: "", options: .caseInsensitive)
      .replacingOccurrences(of: "%5c", with: "", options: .caseInsensitive)
      .replacingOccurrences(of: "%00", with: "", options: .caseInsensitive)
      .trimmingCharacters(in: .whitespacesAndNewlines)
    if cleaned.isEmpty || cleaned == "." {
      cleaned = "attachment"
    }
    return cleaned
  }

  private static func sanitizeFileExtension(_ raw: String) -> String {
    let trimmed = raw.trimmingCharacters(in: CharacterSet(charactersIn: ". \t\r\n"))
    var scalars = String.UnicodeScalarView()
    for scalar in trimmed.unicodeScalars {
      let isAlphaNum =
        (scalar.value >= 0x30 && scalar.value <= 0x39)
        || (scalar.value >= 0x41 && scalar.value <= 0x5A)
        || (scalar.value >= 0x61 && scalar.value <= 0x7A)
      if isAlphaNum {
        scalars.append(scalar)
      }
    }
    let result = String(scalars)
    return result.isEmpty ? "bin" : result
  }

  private func validateSegment(_ segment: String) throws -> String {
    guard !segment.isEmpty else {
      throw BodyDiskStoreError.invalidPathSegment
    }
    let lower = segment.lowercased()
    if segment == "."
      || segment == ".."
      || segment.contains("/")
      || segment.contains("\\")
      || segment.contains("..")
      || segment.contains("\0")
      || lower.contains("%2f")
      || lower.contains("%5c")
      || lower.contains("%00")
    {
      throw BodyDiskStoreError.invalidPathSegment
    }
    return segment
  }

  private func verifyInsideRoot(_ url: URL) throws {
    let rootPath = try Self.canonicalPath(of: rootURL)
    let targetPath = try Self.canonicalPath(of: url)
    let prefix = rootPath.hasSuffix("/") ? rootPath : rootPath + "/"
    guard targetPath.hasPrefix(prefix) else {
      throw BodyDiskStoreError.pathOutsideRoot
    }
  }

  /// Resolves symlinks in the deepest existing ancestor, then appends the remaining components.
  /// Foundation maps `/private/var` to `/var` only for paths that exist, so resolving a
  /// not-yet-written file directly yields a different prefix than its existing root.
  private static func canonicalPath(of url: URL) throws -> String {
    var ancestor = url.standardizedFileURL
    var missingComponents: [String] = []
    // `attributesOfItem` does not follow a trailing symlink, so dangling links count as existing.
    while ancestor.path != "/",
      (try? FileManager.default.attributesOfItem(atPath: ancestor.path)) == nil
    {
      missingComponents.append(ancestor.lastPathComponent)
      ancestor.deleteLastPathComponent()
    }
    // `fileExists` follows symlinks, so this rejects links whose destination can't be resolved.
    guard FileManager.default.fileExists(atPath: ancestor.path) else {
      throw BodyDiskStoreError.pathOutsideRoot
    }
    var resolved = ancestor.resolvingSymlinksInPath().standardizedFileURL
    for component in missingComponents.reversed() {
      resolved.appendPathComponent(component)
    }
    return resolved.path
  }

  private func ensureProtectedDirectory(_ dirURL: URL) throws {
    try FileManager.default.createDirectory(
      at: dirURL,
      withIntermediateDirectories: true,
      attributes: [
        .protectionKey: FileProtectionType.complete
      ]
    )
    try FileManager.default.setAttributes(
      [.protectionKey: FileProtectionType.complete],
      ofItemAtPath: dirURL.path
    )
    var mutableURL = dirURL
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try mutableURL.setResourceValues(values)
  }

  private func writeProtectedFile(
    _ data: Data,
    to fileURL: URL
  ) throws {
    try data.write(to: fileURL, options: [.atomic, .completeFileProtection])
    var mutableURL = fileURL
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try mutableURL.setResourceValues(values)
  }
}
