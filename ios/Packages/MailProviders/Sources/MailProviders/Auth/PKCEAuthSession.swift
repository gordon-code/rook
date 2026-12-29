import AuthenticationServices
import Foundation
import MailCore
import Security
import UIKit
import os

/// What is the same for every sign-in. The client ID for mail access is passed to `signIn`.
public struct OAuthClientConfiguration: Sendable, Equatable {
  public let googleWorkerClientID: String
  public let microsoftWorkerClientID: String
  public let workerHost: String
  public let oauthCallbackScheme: String

  public init(
    googleWorkerClientID: String,
    microsoftWorkerClientID: String,
    workerHost: String,
    oauthCallbackScheme: String = "com.rookmail.rook"
  ) {
    self.googleWorkerClientID = googleWorkerClientID
    self.microsoftWorkerClientID = microsoftWorkerClientID
    self.workerHost = workerHost
    self.oauthCallbackScheme = oauthCallbackScheme
  }

  public var microsoftIOSRedirectURI: String {
    "\(oauthCallbackScheme)://oauth/microsoft/ios"
  }

  public var googleWorkerRedirectURI: String {
    "https://\(workerHost)/oauth/google/worker"
  }

  public var microsoftWorkerRedirectURI: String {
    "https://\(workerHost)/oauth/microsoft/worker"
  }
}

public enum OAuthSignInIntent: Sendable, Equatable {
  case addAccount
  case reauth(loginHint: String)
}

public struct PKCEParameters: Sendable, Equatable {
  public let codeVerifier: String
  public let codeChallenge: String
  public let codeChallengeMethod: String
  public let state: String
  public let nonce: String

  public init(
    codeVerifier: String,
    codeChallenge: String,
    codeChallengeMethod: String = "S256",
    state: String,
    nonce: String
  ) throws {
    guard codeChallengeMethod == "S256" else {
      throw AuthError.unsupportedPKCEMethod(codeChallengeMethod)
    }
    self.codeVerifier = codeVerifier
    self.codeChallenge = codeChallenge
    self.codeChallengeMethod = codeChallengeMethod
    self.state = state
    self.nonce = nonce
  }
}

public struct VerifiedOIDCClaims: Sendable, Equatable {
  public let issuer: String
  public let audience: String
  public let subject: String
  public let email: String
  public let name: String?
  public let nonce: String
  public let expiresAt: Date

  public init(
    issuer: String,
    audience: String,
    subject: String,
    email: String,
    name: String?,
    nonce: String,
    expiresAt: Date
  ) {
    self.issuer = issuer
    self.audience = audience
    self.subject = subject
    self.email = email
    self.name = name
    self.nonce = nonce
    self.expiresAt = expiresAt
  }
}

public struct OAuthSignInResult: Sendable, Equatable {
  public let provider: MailProviderKind
  public let tokenBundle: OAuthTokenBundle
  public let claims: VerifiedOIDCClaims

  public init(
    provider: MailProviderKind,
    tokenBundle: OAuthTokenBundle,
    claims: VerifiedOIDCClaims
  ) {
    self.provider = provider
    self.tokenBundle = tokenBundle
    self.claims = claims
  }
}

public struct WorkerMetadataAuthHandoff: Sendable, Equatable {
  public let authCode: String
  public let codeVerifier: String
  public let redirectURI: String

  public init(
    authCode: String,
    codeVerifier: String,
    redirectURI: String
  ) {
    self.authCode = authCode
    self.codeVerifier = codeVerifier
    self.redirectURI = redirectURI
  }
}

public enum AuthError: Error, Sendable, Equatable {
  case randomGenerationFailed(OSStatus)
  case unsupportedPKCEMethod(String)
  case invalidAuthorizationURL
  case invalidCallbackRoute
  case stateMismatch
  case missingAuthorizationCode
  case authorizationError(String)
  case missingRefreshToken
  case missingIDToken
  case invalidIDToken(String)
}

public protocol WebAuthSessionPresenting: Sendable {
  @MainActor
  func authenticate(
    url: URL,
    callback: ASWebAuthenticationSession.Callback,
    prefersEphemeralWebBrowserSession: Bool
  ) async throws -> URL
}

@MainActor
public final class SystemWebAuthSessionPresenter:
  NSObject,
  WebAuthSessionPresenting,
  ASWebAuthenticationPresentationContextProviding
{
  private var activeSession: ASWebAuthenticationSession?

  public nonisolated override init() {
    super.init()
  }

  public func authenticate(
    url: URL,
    callback: ASWebAuthenticationSession.Callback,
    prefersEphemeralWebBrowserSession: Bool
  ) async throws -> URL {
    defer { activeSession = nil }
    return try await withCheckedThrowingContinuation { continuation in
      let hasResumed = OSAllocatedUnfairLock(initialState: false)
      let resumeOnce: @Sendable (Result<URL, Error>) -> Void = { result in
        let shouldResume = hasResumed.withLock { resumed -> Bool in
          if resumed { return false }
          resumed = true
          return true
        }
        guard shouldResume else { return }
        continuation.resume(with: result)
      }

      let session = ASWebAuthenticationSession(
        url: url,
        callback: callback
      ) { callbackURL, error in
        if let error {
          let nsError = error as NSError
          if nsError.domain == ASWebAuthenticationSessionError.errorDomain,
            nsError.code == ASWebAuthenticationSessionError.canceledLogin.rawValue
          {
            resumeOnce(.failure(MailError.cancelled))
          } else {
            resumeOnce(.failure(error))
          }
          return
        }
        guard let callbackURL else {
          resumeOnce(.failure(AuthError.missingAuthorizationCode))
          return
        }
        resumeOnce(.success(callbackURL))
      }
      session.presentationContextProvider = self
      session.prefersEphemeralWebBrowserSession = prefersEphemeralWebBrowserSession
      activeSession = session
      if !session.start() {
        resumeOnce(.failure(AuthError.invalidAuthorizationURL))
      }
    }
  }

  public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
    let scenes = UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
    if let window = scenes.flatMap(\.windows).first(where: \.isKeyWindow) {
      return window
    }
    if let scene = scenes.first {
      return UIWindow(windowScene: scene)
    }
    return ASPresentationAnchor()
  }
}

public final class PKCEAuthSession: Sendable {
  public static let microsoftConsumerIssuer =
    "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"

  public static let googleIssuers: Set<String> = [
    "https://accounts.google.com",
    "accounts.google.com",
  ]

  public static let googleIOSScopes =
    "https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/gmail.send openid email"
  public static let googleWorkerScopes =
    "https://www.googleapis.com/auth/gmail.metadata openid email"
  public static let microsoftIOSScopes =
    "Mail.ReadWrite Mail.Send User.Read offline_access openid profile email"
  public static let microsoftWorkerScopes =
    "Mail.ReadBasic offline_access openid profile email"

  private let configuration: OAuthClientConfiguration
  private let presenter: any WebAuthSessionPresenting
  private let urlSession: URLSession
  private let prefersEphemeralWebBrowserSession: Bool
  private let now: @Sendable () -> Date
  private let logger = MailLogger(category: "PKCEAuthSession")

  public init(
    configuration: OAuthClientConfiguration,
    presenter: any WebAuthSessionPresenting = SystemWebAuthSessionPresenter(),
    urlSession: URLSession = URLSession(
      configuration: .ephemeral,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    ),
    prefersEphemeralWebBrowserSession: Bool = false,
    now: @escaping @Sendable () -> Date = { Date() }
  ) {
    self.configuration = configuration
    self.presenter = presenter
    self.urlSession = urlSession
    self.prefersEphemeralWebBrowserSession = prefersEphemeralWebBrowserSession
    self.now = now
  }

  // MARK: - PKCE & Constant-Time Helpers

  public static func generatePKCEParameters() throws -> PKCEParameters {
    let verifier = try randomBase64URLString(byteCount: 32)
    let state = try randomBase64URLString(byteCount: 32)
    let nonce = try randomBase64URLString(byteCount: 32)
    let challenge = Data(verifier.utf8).sha256Data().base64URLEncodedString()
    return try PKCEParameters(
      codeVerifier: verifier,
      codeChallenge: challenge,
      codeChallengeMethod: "S256",
      state: state,
      nonce: nonce
    )
  }

  public static func validatePKCEMethod(_ method: String) throws {
    guard method == "S256" else {
      throw AuthError.unsupportedPKCEMethod(method)
    }
  }

  public static func constantTimeEqual(
    _ lhs: String,
    _ rhs: String
  ) -> Bool {
    let a = Array(lhs.utf8)
    let b = Array(rhs.utf8)
    let maxCount = max(a.count, b.count)
    var diff: UInt8 = a.count == b.count ? 0 : 1
    for i in 0..<maxCount {
      let byteA = i < a.count ? a[i] : 0
      let byteB = i < b.count ? b[i] : 0
      diff |= byteA ^ byteB
    }
    return diff == 0
  }

  private static func randomBase64URLString(byteCount: Int) throws -> String {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
    guard status == errSecSuccess else {
      throw AuthError.randomGenerationFailed(status)
    }
    return Data(bytes).base64URLEncodedString()
  }

  // MARK: - Mode 1: Default iOS Full-Access Sign-In

  /// The result holds `clientID` next to the tokens, because only that ID can refresh them.
  public func signIn(
    provider: MailProviderKind,
    clientID: String,
    intent: OAuthSignInIntent = .addAccount
  ) async throws -> OAuthSignInResult {
    let pkce = try Self.generatePKCEParameters()
    let authRequest = try buildIOSAuthorizationRequest(
      provider: provider,
      clientID: clientID,
      intent: intent,
      pkce: pkce
    )

    let callbackURL = try await presenter.authenticate(
      url: authRequest.url,
      callback: authRequest.callback,
      prefersEphemeralWebBrowserSession: prefersEphemeralWebBrowserSession
    )

    let code: String
    do {
      code = try extractAndValidateAuthorizationCode(
        from: callbackURL,
        expectedState: pkce.state,
        expectedScheme: authRequest.expectedCallbackScheme,
        expectedHost: authRequest.expectedCallbackHost,
        expectedPath: authRequest.expectedCallbackPath
      )
    } catch AuthError.authorizationError(let reason)
      where Self.refusedClientIDErrors.contains(reason)
    {
      throw MailError.signInIDRefused(provider)
    }

    return try await exchangeCodeForIOSTokens(
      provider: provider,
      code: code,
      codeVerifier: pkce.codeVerifier,
      redirectURI: authRequest.redirectURI,
      clientID: authRequest.clientID,
      expectedNonce: pkce.nonce
    )
  }

  // MARK: - Mode 2: Opt-In Worker Metadata-Only Consent

  public func requestWorkerMetadataConsent(
    provider: MailProviderKind,
    loginHint: String
  ) async throws -> WorkerMetadataAuthHandoff {
    let pkce = try Self.generatePKCEParameters()
    let authRequest = try buildWorkerMetadataAuthorizationRequest(
      provider: provider,
      loginHint: loginHint,
      pkce: pkce
    )

    let callbackURL = try await presenter.authenticate(
      url: authRequest.url,
      callback: authRequest.callback,
      prefersEphemeralWebBrowserSession: prefersEphemeralWebBrowserSession
    )

    let code = try extractAndValidateAuthorizationCode(
      from: callbackURL,
      expectedState: pkce.state,
      expectedScheme: authRequest.expectedCallbackScheme,
      expectedHost: authRequest.expectedCallbackHost,
      expectedPath: authRequest.expectedCallbackPath
    )

    return WorkerMetadataAuthHandoff(
      authCode: code,
      codeVerifier: pkce.codeVerifier,
      redirectURI: authRequest.redirectURI
    )
  }

  // MARK: - Authorization URL Builders

  struct AuthorizationRequest {
    let url: URL
    let callback: ASWebAuthenticationSession.Callback
    let redirectURI: String
    let clientID: String
    let expectedCallbackScheme: String
    let expectedCallbackHost: String?
    let expectedCallbackPath: String
  }

  func buildIOSAuthorizationRequest(
    provider: MailProviderKind,
    clientID: String,
    intent: OAuthSignInIntent,
    pkce: PKCEParameters
  ) throws -> AuthorizationRequest {
    try Self.validatePKCEMethod(pkce.codeChallengeMethod)

    switch provider {
    case .gmail:
      let signInID = try GoogleSignInID(clientID)
      let redirectURI = "\(signInID.callbackScheme):/oauth2redirect"
      var items: [URLQueryItem] = [
        URLQueryItem(name: "client_id", value: signInID.id),
        URLQueryItem(name: "redirect_uri", value: redirectURI),
        URLQueryItem(name: "response_type", value: "code"),
        URLQueryItem(name: "scope", value: Self.googleIOSScopes),
        URLQueryItem(name: "code_challenge", value: pkce.codeChallenge),
        URLQueryItem(name: "code_challenge_method", value: "S256"),
        URLQueryItem(name: "state", value: pkce.state),
        URLQueryItem(name: "nonce", value: pkce.nonce),
        URLQueryItem(name: "access_type", value: "offline"),
        URLQueryItem(name: "include_granted_scopes", value: "false"),
      ]
      switch intent {
      case .addAccount:
        items.append(URLQueryItem(name: "prompt", value: "select_account consent"))
      case .reauth(let loginHint):
        items.append(URLQueryItem(name: "prompt", value: "consent"))
        items.append(URLQueryItem(name: "login_hint", value: loginHint))
      }
      let url = try buildURL(
        base: "https://accounts.google.com/o/oauth2/v2/auth",
        queryItems: items
      )
      return AuthorizationRequest(
        url: url,
        callback: .customScheme(signInID.callbackScheme),
        redirectURI: redirectURI,
        clientID: signInID.id,
        expectedCallbackScheme: signInID.callbackScheme,
        expectedCallbackHost: nil,
        expectedCallbackPath: "/oauth2redirect"
      )

    case .graph:
      let signInID = try MicrosoftSignInID(clientID)
      let redirectURI = configuration.microsoftIOSRedirectURI
      var items: [URLQueryItem] = [
        URLQueryItem(name: "client_id", value: signInID.id),
        URLQueryItem(name: "redirect_uri", value: redirectURI),
        URLQueryItem(name: "response_type", value: "code"),
        URLQueryItem(name: "scope", value: Self.microsoftIOSScopes),
        URLQueryItem(name: "code_challenge", value: pkce.codeChallenge),
        URLQueryItem(name: "code_challenge_method", value: "S256"),
        URLQueryItem(name: "state", value: pkce.state),
        URLQueryItem(name: "nonce", value: pkce.nonce),
      ]
      switch intent {
      case .addAccount:
        items.append(URLQueryItem(name: "prompt", value: "select_account"))
      case .reauth(let loginHint):
        items.append(URLQueryItem(name: "login_hint", value: loginHint))
      }
      let url = try buildURL(
        base: "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize",
        queryItems: items
      )
      return AuthorizationRequest(
        url: url,
        callback: .customScheme(configuration.oauthCallbackScheme),
        redirectURI: redirectURI,
        clientID: signInID.id,
        expectedCallbackScheme: configuration.oauthCallbackScheme,
        expectedCallbackHost: "oauth",
        expectedCallbackPath: "/microsoft/ios"
      )
    }
  }

  func buildWorkerMetadataAuthorizationRequest(
    provider: MailProviderKind,
    loginHint: String,
    pkce: PKCEParameters
  ) throws -> AuthorizationRequest {
    try Self.validatePKCEMethod(pkce.codeChallengeMethod)

    switch provider {
    case .gmail:
      let redirectURI = configuration.googleWorkerRedirectURI
      let items: [URLQueryItem] = [
        URLQueryItem(name: "client_id", value: configuration.googleWorkerClientID),
        URLQueryItem(name: "redirect_uri", value: redirectURI),
        URLQueryItem(name: "response_type", value: "code"),
        URLQueryItem(name: "scope", value: Self.googleWorkerScopes),
        URLQueryItem(name: "code_challenge", value: pkce.codeChallenge),
        URLQueryItem(name: "code_challenge_method", value: "S256"),
        URLQueryItem(name: "state", value: pkce.state),
        URLQueryItem(name: "nonce", value: pkce.nonce),
        URLQueryItem(name: "access_type", value: "offline"),
        URLQueryItem(name: "include_granted_scopes", value: "false"),
        URLQueryItem(name: "prompt", value: "consent"),
        URLQueryItem(name: "login_hint", value: loginHint),
      ]
      let url = try buildURL(
        base: "https://accounts.google.com/o/oauth2/v2/auth",
        queryItems: items
      )
      return AuthorizationRequest(
        url: url,
        callback: .customScheme(configuration.oauthCallbackScheme),
        redirectURI: redirectURI,
        clientID: configuration.googleWorkerClientID,
        expectedCallbackScheme: configuration.oauthCallbackScheme,
        expectedCallbackHost: "oauth",
        expectedCallbackPath: "/google/worker"
      )

    case .graph:
      let redirectURI = configuration.microsoftWorkerRedirectURI
      let items: [URLQueryItem] = [
        URLQueryItem(name: "client_id", value: configuration.microsoftWorkerClientID),
        URLQueryItem(name: "redirect_uri", value: redirectURI),
        URLQueryItem(name: "response_type", value: "code"),
        URLQueryItem(name: "scope", value: Self.microsoftWorkerScopes),
        URLQueryItem(name: "code_challenge", value: pkce.codeChallenge),
        URLQueryItem(name: "code_challenge_method", value: "S256"),
        URLQueryItem(name: "state", value: pkce.state),
        URLQueryItem(name: "nonce", value: pkce.nonce),
        URLQueryItem(name: "login_hint", value: loginHint),
      ]
      let url = try buildURL(
        base: "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize",
        queryItems: items
      )
      return AuthorizationRequest(
        url: url,
        callback: .customScheme(configuration.oauthCallbackScheme),
        redirectURI: redirectURI,
        clientID: configuration.microsoftWorkerClientID,
        expectedCallbackScheme: configuration.oauthCallbackScheme,
        expectedCallbackHost: "oauth",
        expectedCallbackPath: "/microsoft/worker"
      )
    }
  }

  private func buildURL(
    base: String,
    queryItems: [URLQueryItem]
  ) throws -> URL {
    guard var components = URLComponents(string: base) else {
      throw AuthError.invalidAuthorizationURL
    }
    components.queryItems = queryItems
    guard let url = components.url else {
      throw AuthError.invalidAuthorizationURL
    }
    return url
  }

  // MARK: - Callback Parsing & Token Exchange

  /// When `expectedScheme` is given, the callback must arrive on exactly that scheme, host and path.
  public func extractAndValidateAuthorizationCode(
    from callbackURL: URL,
    expectedState: String,
    expectedScheme: String? = nil,
    expectedHost: String? = nil,
    expectedPath: String? = nil
  ) throws -> String {
    guard let components = URLComponents(url: callbackURL, resolvingAgainstBaseURL: false) else {
      throw AuthError.missingAuthorizationCode
    }
    if let expectedScheme {
      let host = components.host?.isEmpty == true ? nil : components.host?.lowercased()
      let pathMatches = expectedPath.map { components.path == $0 } ?? true
      guard components.scheme?.lowercased() == expectedScheme.lowercased(),
        host == expectedHost?.lowercased(),
        pathMatches
      else {
        logger.error("OAuth callback arrived on an unexpected route")
        throw AuthError.invalidCallbackRoute
      }
    }
    let queryItems = components.queryItems ?? []
    for name in ["state", "code", "error"] where queryItems.filter({ $0.name == name }).count > 1 {
      logger.error("OAuth callback repeated a parameter")
      throw AuthError.invalidCallbackRoute
    }
    let params = Dictionary(
      queryItems.compactMap { item in
        item.value.map { (item.name, $0) }
      },
      uniquingKeysWith: { first, _ in first }
    )

    guard let returnedState = params["state"],
      Self.constantTimeEqual(returnedState, expectedState)
    else {
      logger.error("OAuth callback state mismatch")
      throw AuthError.stateMismatch
    }

    if let errorCode = params["error"] {
      if errorCode == "admin_policy_enforced" {
        throw MailError.adminPolicyEnforced
      }
      if errorCode == "access_denied" {
        throw MailError.cancelled
      }
      throw AuthError.authorizationError(errorCode)
    }

    guard let code = params["code"], !code.isEmpty else {
      throw AuthError.missingAuthorizationCode
    }
    return code
  }

  private func exchangeCodeForIOSTokens(
    provider: MailProviderKind,
    code: String,
    codeVerifier: String,
    redirectURI: String,
    clientID: String,
    expectedNonce: String
  ) async throws -> OAuthSignInResult {
    let tokenEndpoint: URL
    switch provider {
    case .gmail:
      tokenEndpoint = URL(string: "https://oauth2.googleapis.com/token")!
    case .graph:
      tokenEndpoint = URL(string: "https://login.microsoftonline.com/consumers/oauth2/v2.0/token")!
    }

    var request = URLRequest(url: tokenEndpoint)
    request.httpMethod = "POST"
    request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    request.httpBody = Self.formURLEncodedBody([
      ("grant_type", "authorization_code"),
      ("code", code),
      ("redirect_uri", redirectURI),
      ("client_id", clientID),
      ("code_verifier", codeVerifier),
    ])

    let (data, response) = try await urlSession.data(for: request)
    guard let httpResponse = response as? HTTPURLResponse else {
      throw MailError.networkUnavailable
    }

    if httpResponse.statusCode != 200 {
      throw Self.mapOAuthTokenError(
        statusCode: httpResponse.statusCode,
        data: data,
        provider: provider
      )
    }

    let tokenResponse = try JSONDecoder().decode(OAuthTokenResponse.self, from: data)
    guard let refreshToken = tokenResponse.refreshToken, !refreshToken.isEmpty else {
      logger.error("OAuth token response missing refresh_token")
      throw AuthError.missingRefreshToken
    }
    guard let idToken = tokenResponse.idToken, !idToken.isEmpty else {
      throw AuthError.missingIDToken
    }

    let claims = try validateIDToken(
      idToken,
      provider: provider,
      expectedAudience: clientID,
      expectedNonce: expectedNonce
    )

    let expiresIn = TimeInterval(tokenResponse.expiresIn ?? 3600)
    let bundle = OAuthTokenBundle(
      accessToken: tokenResponse.accessToken,
      refreshToken: refreshToken,
      expiresAt: now().addingTimeInterval(expiresIn),
      providerSubject: claims.subject,
      scope: tokenResponse.scope ?? "",
      clientID: clientID
    )
    return OAuthSignInResult(
      provider: provider,
      tokenBundle: bundle,
      claims: claims
    )
  }

  // MARK: - OIDC ID Token Validation

  public func validateIDToken(
    _ idToken: String,
    provider: MailProviderKind,
    expectedAudience: String,
    expectedNonce: String
  ) throws -> VerifiedOIDCClaims {
    let segments = idToken.split(separator: ".", omittingEmptySubsequences: false)
    guard segments.count == 3,
      let payloadData = Data(base64URLEncoded: String(segments[1]))
    else {
      throw AuthError.invalidIDToken("malformed JWT")
    }

    let payload = try JSONDecoder().decode(OIDCIDTokenPayload.self, from: payloadData)

    switch provider {
    case .gmail:
      guard Self.googleIssuers.contains(payload.iss) else {
        throw AuthError.invalidIDToken("unexpected Google issuer")
      }
      guard payload.emailVerified == true else {
        throw AuthError.invalidIDToken("Google email not verified")
      }
    case .graph:
      guard payload.iss == Self.microsoftConsumerIssuer else {
        throw AuthError.invalidIDToken("unexpected Microsoft issuer")
      }
    }

    guard payload.aud == expectedAudience else {
      throw AuthError.invalidIDToken("audience mismatch")
    }

    let expiresAt = Date(timeIntervalSince1970: payload.exp)
    guard expiresAt > now() else {
      throw AuthError.invalidIDToken("token expired")
    }

    guard let tokenNonce = payload.nonce,
      Self.constantTimeEqual(tokenNonce, expectedNonce)
    else {
      throw AuthError.invalidIDToken("nonce mismatch")
    }

    let subject: String
    switch provider {
    case .gmail:
      guard let sub = payload.sub, !sub.isEmpty else {
        throw AuthError.invalidIDToken("missing Google sub")
      }
      subject = sub
    case .graph:
      guard let oid = payload.oid, !oid.isEmpty else {
        throw AuthError.invalidIDToken("missing Microsoft oid")
      }
      subject = oid.lowercased()
    }

    let rawEmail = payload.email ?? payload.preferredUsername
    guard let email = rawEmail?.trimmingCharacters(in: .whitespacesAndNewlines),
      !email.isEmpty
    else {
      throw AuthError.invalidIDToken("missing email claim")
    }

    return VerifiedOIDCClaims(
      issuer: payload.iss,
      audience: payload.aud,
      subject: subject,
      email: email,
      name: payload.name,
      nonce: tokenNonce,
      expiresAt: expiresAt
    )
  }

  private static let refusedClientIDErrors: Set<String> = [
    "invalid_client", "unauthorized_client", "deleted_client", "disabled_client",
  ]

  static func mapOAuthTokenError(
    statusCode: Int,
    data: Data,
    provider: MailProviderKind
  ) -> Error {
    if let errPayload = try? JSONDecoder().decode(OAuthErrorResponse.self, from: data) {
      if refusedClientIDErrors.contains(errPayload.error) {
        return MailError.signInIDRefused(provider)
      }
      if errPayload.error == "admin_policy_enforced" {
        return MailError.adminPolicyEnforced
      }
      if statusCode == 400 && errPayload.error == "invalid_grant" {
        return MailError.invalidGrant
      }
    }
    if statusCode == 429 {
      return MailError.rateLimited(retryAfter: nil)
    }
    return MailError.serverError(statusCode)
  }

  private static let rfc3986Unreserved = CharacterSet(
    charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
  )

  static func formURLEncodedBody(_ pairs: [(String, String)]) -> Data {
    let encoded = pairs.map { key, value in
      let encodedKey = key.addingPercentEncoding(withAllowedCharacters: rfc3986Unreserved) ?? key
      let encodedValue =
        value.addingPercentEncoding(withAllowedCharacters: rfc3986Unreserved) ?? value
      return "\(encodedKey)=\(encodedValue)"
    }.joined(separator: "&")
    return Data(encoded.utf8)
  }
}

struct OAuthTokenResponse: Decodable {
  let accessToken: String
  let refreshToken: String?
  let expiresIn: Int?
  let idToken: String?
  let scope: String?

  enum CodingKeys: String, CodingKey {
    case accessToken = "access_token"
    case refreshToken = "refresh_token"
    case expiresIn = "expires_in"
    case idToken = "id_token"
    case scope
  }
}

struct OAuthErrorResponse: Decodable {
  let error: String
  let errorDescription: String?

  enum CodingKeys: String, CodingKey {
    case error
    case errorDescription = "error_description"
  }
}

struct OIDCIDTokenPayload: Decodable {
  let iss: String
  let aud: String
  let exp: TimeInterval
  let nonce: String?
  let sub: String?
  let oid: String?
  let email: String?
  let preferredUsername: String?
  let emailVerified: Bool?
  let name: String?

  enum CodingKeys: String, CodingKey {
    case iss
    case aud
    case exp
    case nonce
    case sub
    case oid
    case email
    case preferredUsername = "preferred_username"
    case emailVerified = "email_verified"
    case name
  }
}
