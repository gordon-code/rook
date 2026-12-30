import Foundation

/// Non-secret Worker client IDs read from `Info.plist`. `BuiltInConnectionSettings` reads
/// the mail sign-in IDs and built-in relay host.
public struct OAuthConfig: Sendable, Equatable {
  /// URL scheme that OAuth callbacks come back on.
  public static let oauthCallbackScheme = "com.rookmail.rook"

  public let googleWorkerClientID: String
  public let microsoftWorkerClientID: String
  public let oauthCallbackScheme: String

  public init(
    googleWorkerClientID: String,
    microsoftWorkerClientID: String,
    oauthCallbackScheme: String = Self.oauthCallbackScheme
  ) {
    self.googleWorkerClientID = googleWorkerClientID
    self.microsoftWorkerClientID = microsoftWorkerClientID
    self.oauthCallbackScheme = oauthCallbackScheme
  }

  public static func fromMainBundle(bundle: Bundle = .main) throws -> OAuthConfig {
    guard let info = bundle.infoDictionary else {
      throw ConfigError.missingInfoDictionary
    }

    func stringValue(_ key: String) throws -> String {
      guard
        let value = info[key] as? String,
        !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
      else {
        throw ConfigError.missingKey(key)
      }
      return value
    }

    return OAuthConfig(
      googleWorkerClientID: try stringValue("GOOGLE_WORKER_CLIENT_ID"),
      microsoftWorkerClientID: try stringValue("MICROSOFT_WORKER_CLIENT_ID")
    )
  }

  public enum ConfigError: Error, Sendable, Equatable {
    case missingInfoDictionary
    case missingKey(String)
  }
}
