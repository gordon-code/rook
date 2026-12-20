import Foundation
import MailCore
import Security

public enum MIMEError: Error, Sendable, Equatable {
  case invalidFromAddress
  case invalidRecipientAddress(String)
  case randomGenerationFailed(OSStatus)
  case attachmentTooLarge
}

public struct MIMEAttachment: Sendable, Hashable {
  public let filename: String
  public let mimeType: String
  public let data: Data
  public let contentId: String?
  public let isInline: Bool

  public init(
    filename: String,
    mimeType: String,
    data: Data,
    contentId: String? = nil,
    isInline: Bool = false
  ) {
    self.filename = filename
    self.mimeType = mimeType
    self.data = data
    self.contentId = contentId
    self.isInline = isInline
  }
}

public struct MIMEMessageInput: Sendable, Hashable {
  public let fromAddress: String
  public let fromDisplayName: String?
  public let to: [String]
  public let cc: [String]
  public let bcc: [String]
  public let subject: String
  public let plainTextBody: String?
  public let htmlBody: String
  public let inReplyTo: String?
  public let references: String?
  public let attachments: [MIMEAttachment]
  public let date: Date
  public let messageId: String?

  public init(
    fromAddress: String,
    fromDisplayName: String? = nil,
    to: [String],
    cc: [String] = [],
    bcc: [String] = [],
    subject: String,
    plainTextBody: String? = nil,
    htmlBody: String,
    inReplyTo: String? = nil,
    references: String? = nil,
    attachments: [MIMEAttachment] = [],
    date: Date = Date(),
    messageId: String? = nil
  ) {
    self.fromAddress = fromAddress
    self.fromDisplayName = fromDisplayName
    self.to = to
    self.cc = cc
    self.bcc = bcc
    self.subject = subject
    self.plainTextBody = plainTextBody
    self.htmlBody = htmlBody
    self.inReplyTo = inReplyTo
    self.references = references
    self.attachments = attachments
    self.date = date
    self.messageId = messageId
  }
}

public enum MIMEBuilder {
  public static let maxTotalPayloadBytes = 25 * 1024 * 1024

  private static let mimeTypeRegex = try! NSRegularExpression(
    pattern: #"^[a-zA-Z0-9!#$&^_.+-]+/[a-zA-Z0-9!#$&^_.+-]+$"#
  )
  private static let messageIDTokenRegex = try! NSRegularExpression(
    pattern: #"\A<[\x21-\x3B\x3D\x3F\x41-\x7E]+@[\x21-\x3B\x3D\x3F\x41-\x7E]+>\z"#
  )
  private static let emailAddrRegex = try! NSRegularExpression(
    pattern: #"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"#
  )

  public static func buildRawData(
    from draft: Draft,
    fromDisplayName: String? = nil,
    attachments: [MIMEAttachment] = [],
    date: Date = Date(),
    messageId: String? = nil
  ) throws -> Data {
    let input = MIMEMessageInput(
      fromAddress: draft.fromAddress,
      fromDisplayName: fromDisplayName,
      to: draft.to,
      cc: draft.cc,
      bcc: draft.bcc,
      subject: draft.subject,
      htmlBody: draft.htmlBody,
      inReplyTo: draft.inReplyTo,
      references: draft.references,
      attachments: attachments,
      date: date,
      messageId: messageId
    )
    return try buildRawData(input)
  }

  public static func buildBase64URL(
    from draft: Draft,
    fromDisplayName: String? = nil,
    attachments: [MIMEAttachment] = [],
    date: Date = Date(),
    messageId: String? = nil
  ) throws -> String {
    try buildRawData(
      from: draft,
      fromDisplayName: fromDisplayName,
      attachments: attachments,
      date: date,
      messageId: messageId
    ).base64URLEncodedString()
  }

  public static func buildRawData(_ input: MIMEMessageInput) throws -> Data {
    guard let validFrom = validateEmailAddress(input.fromAddress) else {
      throw MIMEError.invalidFromAddress
    }

    let validTo = try input.to.map { raw -> String in
      guard let addr = validateEmailAddress(raw) else {
        throw MIMEError.invalidRecipientAddress(raw)
      }
      return addr
    }
    let validCc = try input.cc.map { raw -> String in
      guard let addr = validateEmailAddress(raw) else {
        throw MIMEError.invalidRecipientAddress(raw)
      }
      return addr
    }
    let validBcc = try input.bcc.map { raw -> String in
      guard let addr = validateEmailAddress(raw) else {
        throw MIMEError.invalidRecipientAddress(raw)
      }
      return addr
    }

    var headers: [String] = []
    if let displayName = input.fromDisplayName,
      !stripHeaderControls(displayName).trimmingCharacters(in: .whitespaces).isEmpty
    {
      let encodedName = encodeRFC2047DisplayName(displayName)
      headers.append("From: \(encodedName) <\(validFrom)>")
    } else {
      headers.append("From: \(validFrom)")
    }

    if !validTo.isEmpty {
      headers.append("To: \(validTo.joined(separator: ", "))")
    }
    if !validCc.isEmpty {
      headers.append("Cc: \(validCc.joined(separator: ", "))")
    }
    if !validBcc.isEmpty {
      headers.append("Bcc: \(validBcc.joined(separator: ", "))")
    }

    if let validInReplyTo = validateMessageIDList(input.inReplyTo) {
      headers.append("In-Reply-To: \(validInReplyTo)")
    }
    if let validReferences = validateMessageIDList(input.references) {
      headers.append("References: \(validReferences)")
    }

    let encodedSubject = encodeRFC2047HeaderValue(input.subject)
    headers.append("Subject: \(encodedSubject)")
    headers.append("Date: \(formatRFC5322Date(input.date))")

    let domain = validFrom.split(separator: "@", maxSplits: 1).last.map(String.init) ?? "rook.local"
    let resolvedMessageId =
      validateSingleMessageID(input.messageId)
      ?? "<\(UUID().uuidString.lowercased())@\(domain)>"
    headers.append("Message-ID: \(resolvedMessageId)")
    headers.append("MIME-Version: 1.0")

    let altBoundary = try randomBoundary(prefix: "alt")
    let plainText = input.plainTextBody ?? stripHTMLToPlainText(input.htmlBody)

    var alternativeBody = ""
    alternativeBody += "Content-Type: multipart/alternative; boundary=\"\(altBoundary)\"\r\n\r\n"

    alternativeBody += "--\(altBoundary)\r\n"
    alternativeBody += "Content-Type: text/plain; charset=\"UTF-8\"\r\n"
    alternativeBody += "Content-Transfer-Encoding: base64\r\n\r\n"
    alternativeBody += wrapBase64(Data(plainText.utf8))
    alternativeBody += "\r\n"

    alternativeBody += "--\(altBoundary)\r\n"
    alternativeBody += "Content-Type: text/html; charset=\"UTF-8\"\r\n"
    alternativeBody += "Content-Transfer-Encoding: base64\r\n\r\n"
    alternativeBody += wrapBase64(Data(input.htmlBody.utf8))
    alternativeBody += "\r\n"
    alternativeBody += "--\(altBoundary)--\r\n"

    var rawMessage = headers.joined(separator: "\r\n") + "\r\n"

    if input.attachments.isEmpty {
      rawMessage += alternativeBody
    } else {
      let mixedBoundary = try randomBoundary(prefix: "mix")
      rawMessage += "Content-Type: multipart/mixed; boundary=\"\(mixedBoundary)\"\r\n\r\n"
      rawMessage += "--\(mixedBoundary)\r\n"
      rawMessage += alternativeBody

      for attachment in input.attachments {
        let safeMime = sanitizeMIMEType(attachment.mimeType)
        let safeFilename = sanitizeFilename(attachment.filename)
        let rfc2231Name = encodeRFC2231Value(safeFilename)
        let asciiFallback = asciiQuotedFilename(safeFilename)
        let disposition = attachment.isInline ? "inline" : "attachment"

        rawMessage += "--\(mixedBoundary)\r\n"
        rawMessage += "Content-Type: \(safeMime); name=\"\(asciiFallback)\"\r\n"
        rawMessage += "Content-Transfer-Encoding: base64\r\n"
        rawMessage +=
          "Content-Disposition: \(disposition); filename=\"\(asciiFallback)\"; filename*=UTF-8''\(rfc2231Name)\r\n"
        if attachment.isInline, let cid = sanitizeContentID(attachment.contentId) {
          rawMessage += "Content-ID: <\(cid)>\r\n"
        }
        rawMessage += "\r\n"
        rawMessage += wrapBase64(attachment.data)
        rawMessage += "\r\n"
      }

      rawMessage += "--\(mixedBoundary)--\r\n"
    }

    let data = Data(rawMessage.utf8)
    guard data.count <= maxTotalPayloadBytes else {
      throw MIMEError.attachmentTooLarge
    }
    return data
  }

  public static func buildBase64URL(_ input: MIMEMessageInput) throws -> String {
    try buildRawData(input).base64URLEncodedString()
  }

  // MARK: - Sanitization & Validation Helpers

  public static func stripHeaderControls(_ value: String) -> String {
    var scalars = String.UnicodeScalarView()
    scalars.reserveCapacity(value.unicodeScalars.count)
    for scalar in value.unicodeScalars {
      if scalar == "\r" || scalar == "\n" || scalar == "\0" {
        continue
      }
      if scalar.value < 0x20 && scalar != "\t" {
        continue
      }
      if scalar.value == 0x7F {
        continue
      }
      scalars.append(scalar)
    }
    return String(scalars)
  }

  public static func validateEmailAddress(_ raw: String) -> String? {
    let cleaned = stripHeaderControls(raw).trimmingCharacters(in: .whitespacesAndNewlines)
    guard !cleaned.isEmpty, cleaned.count <= 320 else {
      return nil
    }
    let range = NSRange(cleaned.startIndex..<cleaned.endIndex, in: cleaned)
    guard emailAddrRegex.firstMatch(in: cleaned, range: range) != nil else {
      return nil
    }
    return cleaned
  }

  public static func validateMessageIDList(_ raw: String?) -> String? {
    guard let raw else { return nil }
    var cleanedScalars = String.UnicodeScalarView()
    cleanedScalars.reserveCapacity(raw.unicodeScalars.count)
    for scalar in raw.unicodeScalars {
      if scalar == "\0" || scalar.value == 0x7F {
        continue
      }
      if scalar.value < 0x20 && scalar != "\t" && scalar != "\r" && scalar != "\n" {
        continue
      }
      cleanedScalars.append(scalar)
    }
    let cleaned = String(cleanedScalars)
    let tokens = cleaned.components(separatedBy: .whitespacesAndNewlines).filter { !$0.isEmpty }
    let valid = tokens.filter { token in
      let range = NSRange(token.startIndex..<token.endIndex, in: token)
      return messageIDTokenRegex.firstMatch(in: token, range: range) != nil
    }
    return valid.isEmpty ? nil : valid.joined(separator: " ")
  }

  private static func validateSingleMessageID(_ raw: String?) -> String? {
    guard let raw else { return nil }
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    let range = NSRange(trimmed.startIndex..<trimmed.endIndex, in: trimmed)
    guard messageIDTokenRegex.firstMatch(in: trimmed, range: range) != nil else {
      return nil
    }
    return trimmed
  }

  public static func sanitizeMIMEType(_ raw: String) -> String {
    let cleaned = stripHeaderControls(raw).trimmingCharacters(in: .whitespacesAndNewlines)
    let range = NSRange(cleaned.startIndex..<cleaned.endIndex, in: cleaned)
    if mimeTypeRegex.firstMatch(in: cleaned, range: range) != nil {
      return cleaned.lowercased()
    }
    return "application/octet-stream"
  }

  public static func sanitizeFilename(_ raw: String) -> String {
    var scalars = String.UnicodeScalarView()
    for scalar in raw.unicodeScalars {
      if scalar.value < 0x20 || scalar.value == 0x7F {
        continue
      }
      if scalar == "\"" || scalar == "\\" || scalar == ";" || scalar == "/" {
        continue
      }
      scalars.append(scalar)
    }
    let trimmed = String(scalars).trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? "attachment" : trimmed
  }

  private static func sanitizeContentID(_ raw: String?) -> String? {
    guard let raw else { return nil }
    let cleaned = stripHeaderControls(raw)
      .trimmingCharacters(in: CharacterSet(charactersIn: "<> \t"))
      .replacingOccurrences(of: "<", with: "")
      .replacingOccurrences(of: ">", with: "")
    return cleaned.isEmpty ? nil : cleaned
  }

  public static func encodeRFC2047HeaderValue(_ raw: String) -> String {
    let cleaned = stripHeaderControls(raw)
    guard !cleaned.isEmpty else { return "" }
    let isPurePrintableASCII = cleaned.unicodeScalars.allSatisfy {
      $0.value >= 0x20 && $0.value <= 0x7E
    }
    if isPurePrintableASCII && !cleaned.contains("=?") {
      return cleaned
    }
    return encodeRFC2047Words(cleaned)
  }

  private static func encodeRFC2047DisplayName(_ raw: String) -> String {
    let cleaned = stripHeaderControls(raw).trimmingCharacters(in: .whitespacesAndNewlines)
    let isPurePrintableASCII = cleaned.unicodeScalars.allSatisfy {
      $0.value >= 0x20 && $0.value <= 0x7E
    }
    if isPurePrintableASCII && !cleaned.contains("=?") {
      let escaped =
        cleaned
        .replacingOccurrences(of: "\\", with: "")
        .replacingOccurrences(of: "\"", with: "")
      return "\"\(escaped)\""
    }
    return encodeRFC2047Words(cleaned)
  }

  private static func encodeRFC2047Words(_ text: String) -> String {
    // Split into <= 30-byte UTF-8 chunks so each encoded-word stays <= 75 chars:
    // =?UTF-8?B?<40 chars>?= is 52 chars.
    var words: [String] = []
    var current = Data()
    for char in text {
      let charData = Data(String(char).utf8)
      if !current.isEmpty && current.count + charData.count > 30 {
        words.append("=?UTF-8?B?\(current.base64EncodedString())?=")
        current = Data()
      }
      current.append(charData)
    }
    if !current.isEmpty {
      words.append("=?UTF-8?B?\(current.base64EncodedString())?=")
    }
    return words.joined(separator: "\r\n ")
  }

  private static func encodeRFC2231Value(_ value: String) -> String {
    let allowed = CharacterSet(
      charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$&+-.^_`|~"
    )
    return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? "attachment"
  }

  private static func asciiQuotedFilename(_ filename: String) -> String {
    let asciiScalars = filename.unicodeScalars.map { scalar -> UnicodeScalar in
      if scalar.value >= 0x20 && scalar.value <= 0x7E {
        return scalar
      }
      return "_"
    }
    return String(String.UnicodeScalarView(asciiScalars))
  }

  private static func randomBoundary(prefix: String) throws -> String {
    var bytes = [UInt8](repeating: 0, count: 16)
    let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    guard status == errSecSuccess else {
      throw MIMEError.randomGenerationFailed(status)
    }
    let hex = bytes.map { String(format: "%02x", $0) }.joined()
    return "----=_Rook_\(prefix)_\(hex)"
  }

  private static func wrapBase64(_ data: Data) -> String {
    let base64 = data.base64EncodedString()
    guard !base64.isEmpty else { return "" }
    var lines: [String] = []
    lines.reserveCapacity((base64.count / 76) + 1)
    var index = base64.startIndex
    while index < base64.endIndex {
      let nextIndex =
        base64.index(index, offsetBy: 76, limitedBy: base64.endIndex) ?? base64.endIndex
      lines.append(String(base64[index..<nextIndex]))
      index = nextIndex
    }
    return lines.joined(separator: "\r\n") + "\r\n"
  }

  private static func formatRFC5322Date(_ date: Date) -> String {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(secondsFromGMT: 0)
    formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss Z"
    return formatter.string(from: date)
  }

  private static func stripHTMLToPlainText(_ html: String) -> String {
    var text =
      html
      .replacingOccurrences(of: "<br\\s*/?>", with: "\n", options: .regularExpression)
      .replacingOccurrences(of: "</p>", with: "\n\n", options: .caseInsensitive)
      .replacingOccurrences(of: "<[^>]+>", with: "", options: .regularExpression)
    text =
      text
      .replacingOccurrences(of: "&nbsp;", with: " ")
      .replacingOccurrences(of: "&amp;", with: "&")
      .replacingOccurrences(of: "&lt;", with: "<")
      .replacingOccurrences(of: "&gt;", with: ">")
      .replacingOccurrences(of: "&quot;", with: "\"")
    return text.trimmingCharacters(in: .whitespacesAndNewlines)
  }
}
