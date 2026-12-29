import Foundation

/// A URL that Rook accepts when opened from another app.
///
/// Only `rook://inbox` (with at most a trailing `/`, and no query, fragment, port, or user info)
/// is accepted. Every other URL — including setup links or OAuth callbacks — is ignored so no link
/// can alter app settings.
public enum DeepLink: Equatable, Sendable {
  case inbox

  public init?(_ url: URL) {
    guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
      components.scheme?.lowercased() == "rook",
      components.percentEncodedHost?.lowercased() == "inbox",
      components.user == nil,
      components.port == nil,
      components.path.isEmpty || components.path == "/",
      components.query == nil,
      components.fragment == nil
    else {
      return nil
    }
    self = .inbox
  }
}
