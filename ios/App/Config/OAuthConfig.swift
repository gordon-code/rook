import Foundation

/// Non-secret Worker relay configuration read from `Info.plist`. `BuiltInConnectionSettings` reads
/// the client IDs for mail access.
public struct OAuthConfig: Sendable, Equatable {
  /// URL scheme that OAuth callbacks come back on.
  public static let oauthCallbackScheme = "com.rookmail.rook"

  public let googleWorkerClientID: String
  public let microsoftWorkerClientID: String
  public let workerHost: String
  public let workerBaseURL: URL
  public let oauthCallbackScheme: String

  public init(
    googleWorkerClientID: String,
    microsoftWorkerClientID: String,
    workerHost: String,
    workerBaseURL: URL,
    oauthCallbackScheme: String = Self.oauthCallbackScheme
  ) {
    self.googleWorkerClientID = googleWorkerClientID
    self.microsoftWorkerClientID = microsoftWorkerClientID
    self.workerHost = workerHost
    self.workerBaseURL = workerBaseURL
    self.oauthCallbackScheme = oauthCallbackScheme
  }

  public var microsoftIOSRedirectURI: URL {
    URL(string: "\(oauthCallbackScheme)://oauth/microsoft/ios")!
  }

  public var googleWorkerRedirectURI: URL {
    workerBaseURL.appendingPathComponent("oauth/google/worker")
  }

  public var microsoftWorkerRedirectURI: URL {
    workerBaseURL.appendingPathComponent("oauth/microsoft/worker")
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

    let workerHost = try stringValue("WORKER_HOST")
    let workerBaseURLString = try stringValue("WORKER_BASE_URL")
    guard
      let workerBaseURL = URL(string: workerBaseURLString),
      workerBaseURL.scheme == "https",
      workerBaseURL.host == workerHost
    else {
      throw ConfigError.invalidWorkerBaseURL(workerBaseURLString)
    }

    return OAuthConfig(
      googleWorkerClientID: try stringValue("GOOGLE_WORKER_CLIENT_ID"),
      microsoftWorkerClientID: try stringValue("MICROSOFT_WORKER_CLIENT_ID"),
      workerHost: workerHost,
      workerBaseURL: workerBaseURL
    )
  }

  public enum ConfigError: Error, Sendable, Equatable {
    case missingInfoDictionary
    case missingKey(String)
    case invalidWorkerBaseURL(String)
  }
}
