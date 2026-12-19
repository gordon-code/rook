import Foundation
import WebKit

public struct CIDResolvedResource: Sendable, Equatable {
  public let data: Data
  public let mimeType: String

  public init(data: Data, mimeType: String) {
    self.data = data
    self.mimeType = mimeType
  }
}

public enum CIDResolutionError: Error, Sendable, Equatable {
  case invalidURL
  case notFound
  case payloadTooLarge
  case unsupportedContentType
}

public final class CIDSchemeHandler: NSObject, WKURLSchemeHandler, @unchecked Sendable {
  public nonisolated static let scheme = "mail-cid"
  public nonisolated static let maxDecodedByteCount = 25 * 1024 * 1024

  private nonisolated(unsafe) let lock = NSLock()
  private nonisolated(unsafe) var attachmentsByNonce: [String: [String: Data]] = [:]

  public nonisolated override init() {
    super.init()
  }

  public nonisolated func registerAttachments(
    _ attachments: [String: Data],
    forMessageNonce nonce: String
  ) {
    let normalizedNonce = Self.normalizeNonce(nonce)
    var normalizedMap: [String: Data] = [:]
    normalizedMap.reserveCapacity(attachments.count)
    for (cid, data) in attachments {
      let key = Self.normalizeContentID(cid)
      if !key.isEmpty {
        normalizedMap[key] = data
      }
    }

    lock.lock()
    attachmentsByNonce[normalizedNonce] = normalizedMap
    lock.unlock()
  }

  public nonisolated func revokeMessageNonce(_ nonce: String) {
    let normalizedNonce = Self.normalizeNonce(nonce)
    lock.lock()
    attachmentsByNonce.removeValue(forKey: normalizedNonce)
    lock.unlock()
  }

  public nonisolated func revokeAll() {
    lock.lock()
    attachmentsByNonce.removeAll()
    lock.unlock()
  }

  public nonisolated func resolve(url: URL) -> Result<CIDResolvedResource, CIDResolutionError> {
    guard url.scheme?.lowercased() == Self.scheme,
      let host = url.host?.lowercased(),
      !host.isEmpty
    else {
      return .failure(.invalidURL)
    }

    var rawPath = url.path(percentEncoded: true)
    if rawPath.hasPrefix("/") {
      rawPath.removeFirst()
    }
    guard !rawPath.isEmpty else {
      return .failure(.invalidURL)
    }
    let decodedCID = rawPath.removingPercentEncoding ?? rawPath
    let normalizedCID = Self.normalizeContentID(decodedCID)

    lock.lock()
    let messageMap = attachmentsByNonce[host]
    let data = messageMap?[normalizedCID]
    lock.unlock()

    guard let data else {
      return .failure(.notFound)
    }

    guard data.count <= Self.maxDecodedByteCount else {
      return .failure(.payloadTooLarge)
    }

    guard let mimeType = Self.detectRasterMIMEType(from: data) else {
      return .failure(.unsupportedContentType)
    }

    return .success(CIDResolvedResource(data: data, mimeType: mimeType))
  }

  public func webView(
    _ webView: WKWebView,
    start urlSchemeTask: any WKURLSchemeTask
  ) {
    guard let url = urlSchemeTask.request.url else {
      urlSchemeTask.didFailWithError(URLError(.badURL))
      return
    }

    switch resolve(url: url) {
    case .success(let resolved):
      let headers: [String: String] = [
        "Content-Type": resolved.mimeType,
        "Content-Length": "\(resolved.data.count)",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'",
      ]
      guard
        let response = HTTPURLResponse(
          url: url,
          statusCode: 200,
          httpVersion: "HTTP/1.1",
          headerFields: headers
        )
      else {
        urlSchemeTask.didFailWithError(URLError(.unknown))
        return
      }
      urlSchemeTask.didReceive(response)
      urlSchemeTask.didReceive(resolved.data)
      urlSchemeTask.didFinish()

    case .failure(let error):
      switch error {
      case .invalidURL:
        urlSchemeTask.didFailWithError(URLError(.badURL))
      case .notFound:
        urlSchemeTask.didFailWithError(URLError(.fileDoesNotExist))
      case .payloadTooLarge:
        urlSchemeTask.didFailWithError(URLError(.dataLengthExceedsMaximum))
      case .unsupportedContentType:
        urlSchemeTask.didFailWithError(URLError(.cannotDecodeRawData))
      }
    }
  }

  public func webView(
    _ webView: WKWebView,
    stop urlSchemeTask: any WKURLSchemeTask
  ) {
    // Synchronous in-memory resolution; nothing to cancel.
  }

  public nonisolated static func detectRasterMIMEType(from data: Data) -> String? {
    let count = data.count
    guard count >= 3 else { return nil }

    let bytes = [UInt8](data.prefix(16))

    // PNG: 89 50 4E 47 0D 0A 1A 0A
    if count >= 8,
      bytes[0] == 0x89, bytes[1] == 0x50, bytes[2] == 0x4E, bytes[3] == 0x47,
      bytes[4] == 0x0D, bytes[5] == 0x0A, bytes[6] == 0x1A, bytes[7] == 0x0A
    {
      return "image/png"
    }

    // JPEG: FF D8 FF
    if bytes[0] == 0xFF, bytes[1] == 0xD8, bytes[2] == 0xFF {
      return "image/jpeg"
    }

    // GIF: GIF87a or GIF89a
    if count >= 6,
      bytes[0] == 0x47, bytes[1] == 0x49, bytes[2] == 0x46, bytes[3] == 0x38,
      bytes[4] == 0x37 || bytes[4] == 0x39, bytes[5] == 0x61
    {
      return "image/gif"
    }

    // WebP: RIFF....WEBP
    if count >= 12,
      bytes[0] == 0x52, bytes[1] == 0x49, bytes[2] == 0x46, bytes[3] == 0x46,
      bytes[8] == 0x57, bytes[9] == 0x45, bytes[10] == 0x42, bytes[11] == 0x50
    {
      return "image/webp"
    }

    // HEIC / HEIF: offset 4..7 == "ftyp" and brand in heic/heix/mif1/msf1
    if count >= 12,
      bytes[4] == 0x66, bytes[5] == 0x74, bytes[6] == 0x79, bytes[7] == 0x70
    {
      let brandBytes = Data(bytes[8..<12])
      if let brand = String(data: brandBytes, encoding: .ascii),
        brand == "heic" || brand == "heix" || brand == "mif1" || brand == "msf1"
      {
        return "image/heic"
      }
    }

    return nil
  }

  public nonisolated static func normalizeNonce(_ nonce: String) -> String {
    let cleaned = nonce.lowercased().filter {
      $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-")
    }
    return cleaned.isEmpty ? "0" : cleaned
  }

  private nonisolated static func normalizeContentID(_ cid: String) -> String {
    cid.trimmingCharacters(in: CharacterSet(charactersIn: "<> \t\r\n")).lowercased()
  }
}
