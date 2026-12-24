import Foundation
import os

public struct MailLogger: Sendable {
  private let logger: Logger

  public init(
    subsystem: String = "com.rookmail.Rook",
    category: String
  ) {
    self.logger = Logger(
      subsystem: subsystem,
      category: category
    )
  }

  public func debug(_ message: String) {
    let redacted = Self.redact(message)
    logger.debug("\(redacted, privacy: .private)")
  }

  public func info(_ message: String) {
    let redacted = Self.redact(message)
    logger.info("\(redacted, privacy: .private)")
  }

  public func notice(_ message: String) {
    let redacted = Self.redact(message)
    logger.notice("\(redacted, privacy: .private)")
  }

  public func error(_ message: String) {
    let redacted = Self.redact(message)
    logger.error("\(redacted, privacy: .private)")
  }

  public func fault(_ message: String) {
    let redacted = Self.redact(message)
    logger.fault("\(redacted, privacy: .private)")
  }

  private static let redactionRules: [(regex: NSRegularExpression, template: String)] = {
    let specs: [(String, String)] = [
      // Strip URL query strings
      (#"\?[^\s"'<>]+"#, "?[REDACTED]"),
      // Strip URL fragments
      (#"#[^\s"'<>]+"#, "#[REDACTED]"),
      // Strip the secret segment of a Bark address
      (#"/bark/[^/\s"'<>?#]+"#, "/bark/[REDACTED]"),
      // Strip Authorization / X-Signature headers & JSON fields (Basic, Bearer, or raw)
      (
        #"(?i)(authorization["']?\s*[=:]\s*["']?(?:(?:bearer|basic)\s+)?)[^\s&"',;\}]+"#,
        "$1[REDACTED]"
      ),
      (
        #"(?i)(x-signature["']?\s*[=:]\s*["']?)[^\s&"',;\}]+"#,
        "$1[REDACTED]"
      ),
      (#"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"#, "$1[REDACTED]"),
      // Strip sensitive key=value or key:value pairs (including JSON)
      (
        #"(?i)((?:access_token|accessToken|refresh_token|refreshToken|id_token|idToken|authCode|auth_code|codeVerifier|code_verifier|clientState|client_state|apns_token|apnsToken|password|secret|device_key|deviceKey|address_key|addressKey|bark_e2ee_key|barkE2eeKey|e2ee_key|e2eeKey|encryption_key|encryptionKey|ciphertext|enroll_secret|enrollSecret|enroll_proof|enrollProof|key_pop_signature|keyPopSignature)["']?\s*[=:]\s*["']?)[^\s&"',;\}]+"#,
        "$1[REDACTED]"
      ),
      // Strip email addresses
      (#"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"#, "[REDACTED_EMAIL]"),
    ]
    return specs.compactMap { pattern, template in
      guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
      return (regex, template)
    }
  }()

  public static func redact(_ message: String) -> String {
    var result = message

    for (regex, template) in redactionRules {
      let range = NSRange(result.startIndex..<result.endIndex, in: result)
      result = regex.stringByReplacingMatches(
        in: result,
        options: [],
        range: range,
        withTemplate: template
      )
    }

    return result
  }
}
