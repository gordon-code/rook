import Foundation
import MailCore

/// The user signed in again, but as somebody else.
public struct WrongAccountError: LocalizedError, Equatable {
  public let signedInAs: String
  public let expected: String

  public var errorDescription: String? {
    "Signed in as \(signedInAs), which does not match \(expected). Please sign in with the original account."
  }
}

public actor TokenManager {
  public nonisolated let authStateUpdates: AsyncStream<(UUID, AuthState)>

  private let authStateContinuation: AsyncStream<(UUID, AuthState)>.Continuation
  private let keychainStore: KeychainStore
  private let urlSession: URLSession
  private let now: @Sendable () -> Date
  private let refreshLeeway: TimeInterval
  private let logger = MailLogger(category: "TokenManager")

  private var inFlightRefreshes: [UUID: (id: UUID, task: Task<OAuthTokenBundle, Error>)] = [:]
  private var accountGenerations: [UUID: UInt64] = [:]

  public init(
    keychainStore: KeychainStore,
    urlSession: URLSession = URLSession(
      configuration: .ephemeral,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    ),
    refreshLeeway: TimeInterval = 60,
    now: @escaping @Sendable () -> Date = { Date() }
  ) {
    self.keychainStore = keychainStore
    self.urlSession = urlSession
    self.refreshLeeway = refreshLeeway
    self.now = now
    let (stream, continuation) = AsyncStream.makeStream(of: (UUID, AuthState).self)
    self.authStateUpdates = stream
    self.authStateContinuation = continuation
  }

  deinit {
    authStateContinuation.finish()
  }

  public func storeTokens(
    _ bundle: OAuthTokenBundle,
    for account: Account
  ) throws {
    discardRunningRefresh(for: account)
    try keychainStore.saveTokenBundle(bundle, provider: account.provider)
    authStateContinuation.yield((account.id, .active))
  }

  /// The stored client ID, also after the login has ended, or `nil` if there is none.
  public func loginClientID(for account: Account) throws -> LoginClientID? {
    let bundle: OAuthTokenBundle?
    do {
      bundle = try loadBundle(for: account)
    } catch is DecodingError {
      // An unreadable record must not block the sign-in that replaces it.
      return nil
    }
    guard let bundle, let id = bundle.clientID, !id.isEmpty else { return nil }
    return LoginClientID(id: id, isRefused: bundle.isClientIDRefused == true)
  }

  /// Replaces the login of an existing account, together with its client ID. Stores nothing if the
  /// sign-in belongs to somebody else.
  public func replaceLogin(of account: Account, with result: OAuthSignInResult) throws {
    guard result.claims.subject == account.providerSubject else {
      throw WrongAccountError(signedInAs: result.claims.email, expected: account.email)
    }
    try storeTokens(result.tokenBundle, for: account)
  }

  /// The stored client IDs of those accounts that have one.
  public func loginClientIDs(
    of accounts: [Account]
  ) throws -> [(account: Account, clientID: LoginClientID)] {
    try accounts.compactMap { account in
      try loginClientID(for: account).map { (account, $0) }
    }
  }

  public func validAccessToken(for account: Account) async throws -> String {
    if let existing = inFlightRefreshes[account.id] {
      let bundle = try await existing.task.value
      return bundle.accessToken
    }

    let (bundle, _) = try loadUsableLogin(for: account)
    if bundle.expiresAt > now().addingTimeInterval(refreshLeeway) {
      return bundle.accessToken
    }

    let refreshed = try await refreshToken(for: account)
    return refreshed.accessToken
  }

  public func refreshToken(for account: Account) async throws -> OAuthTokenBundle {
    if let existing = inFlightRefreshes[account.id] {
      return try await existing.task.value
    }

    let invocationID = UUID()
    let expectedGeneration = accountGenerations[account.id, default: 0]
    let task = Task<OAuthTokenBundle, Error> { [self] in
      try await self.performRefresh(for: account, expectedGeneration: expectedGeneration)
    }
    inFlightRefreshes[account.id] = (id: invocationID, task: task)
    defer {
      if inFlightRefreshes[account.id]?.id == invocationID {
        inFlightRefreshes.removeValue(forKey: account.id)
      }
    }
    return try await task.value
  }

  public func revokeAndClear(account: Account) async throws {
    discardRunningRefresh(for: account)

    let existingBundle = try loadBundle(for: account)

    if account.provider == .gmail, let bundle = existingBundle {
      let tokenToRevoke = bundle.refreshToken.isEmpty ? bundle.accessToken : bundle.refreshToken
      if !tokenToRevoke.isEmpty {
        do {
          try await revokeGoogleToken(tokenToRevoke)
        } catch {
          logger.notice(
            "Best-effort Google token revocation failed for account \(account.id.uuidString): \(String(describing: error))"
          )
        }
      }
    }

    // A refresh that started during the revocation would write the record back.
    discardRunningRefresh(for: account)
    try keychainStore.deleteTokenBundle(
      provider: account.provider,
      providerSubject: account.providerSubject
    )
    authStateContinuation.yield((account.id, .signedOut))
  }

  // MARK: - Private

  /// Whatever a running refresh still receives no longer changes the stored record.
  private func discardRunningRefresh(for account: Account) {
    accountGenerations[account.id, default: 0] &+= 1
    inFlightRefreshes.removeValue(forKey: account.id)?.task.cancel()
  }

  private func loadBundle(for account: Account) throws -> OAuthTokenBundle? {
    try keychainStore.loadTokenBundle(
      provider: account.provider,
      providerSubject: account.providerSubject
    )
  }

  /// Asks for a new sign-in if the stored record can't be refreshed. A failed read, as on a locked
  /// iPhone, says nothing about the login and is only passed on.
  private func loadUsableLogin(
    for account: Account
  ) throws -> (bundle: OAuthTokenBundle, clientID: String) {
    guard let bundle = try loadBundle(for: account), let clientID = bundle.usableClientID else {
      throw endLogin(of: account)
    }
    return (bundle, clientID)
  }

  /// Always `.invalidGrant`: only that error pauses the outbox and brings queued work back after
  /// the next sign-in. `remains` replaces the stored record.
  private func endLogin(
    of account: Account,
    remains: OAuthTokenBundle? = nil
  ) -> MailError {
    if let remains {
      do {
        try keychainStore.saveTokenBundle(remains, provider: account.provider)
      } catch {
        logger.error("Could not update an ended login: \(error)")
      }
    }
    authStateContinuation.yield((account.id, .needsReauth))
    return .invalidGrant
  }

  private func performRefresh(
    for account: Account,
    expectedGeneration: UInt64
  ) async throws -> OAuthTokenBundle {
    try Task.checkCancellation()
    guard accountGenerations[account.id, default: 0] == expectedGeneration else {
      throw CancellationError()
    }

    let (currentBundle, clientID) = try loadUsableLogin(for: account)

    let endpoint: URL
    switch account.provider {
    case .gmail:
      endpoint = URL(string: "https://oauth2.googleapis.com/token")!
    case .graph:
      endpoint = URL(string: "https://login.microsoftonline.com/consumers/oauth2/v2.0/token")!
    }

    var request = URLRequest(url: endpoint)
    request.httpMethod = "POST"
    request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    request.httpBody = PKCEAuthSession.formURLEncodedBody([
      ("grant_type", "refresh_token"),
      ("refresh_token", currentBundle.refreshToken),
      ("client_id", clientID),
    ])

    let (data, response) = try await urlSession.data(for: request)
    try Task.checkCancellation()
    guard accountGenerations[account.id, default: 0] == expectedGeneration else {
      throw CancellationError()
    }

    guard let httpResponse = response as? HTTPURLResponse else {
      throw MailError.networkUnavailable
    }

    if httpResponse.statusCode != 200 {
      let mappedError = PKCEAuthSession.mapOAuthTokenError(
        statusCode: httpResponse.statusCode,
        data: data,
        provider: account.provider
      )
      switch mappedError {
      case MailError.invalidGrant:
        logger.notice(
          "Terminal invalid_grant during token refresh for account \(account.id.uuidString); erasing dead tokens"
        )
        throw endLogin(of: account, remains: currentBundle.withoutTokens())
      case MailError.signInIDRefused:
        logger.notice(
          "Client ID refused during token refresh for account \(account.id.uuidString); keeping tokens"
        )
        throw endLogin(of: account, remains: currentBundle.withRefusedClientID())
      default:
        break
      }
      if httpResponse.statusCode == 429 {
        let retryAfter = httpResponse.value(forHTTPHeaderField: "Retry-After")
          .flatMap(TimeInterval.init)
        throw MailError.rateLimited(retryAfter: retryAfter)
      }
      throw mappedError
    }

    let tokenResponse = try JSONDecoder().decode(OAuthTokenResponse.self, from: data)
    let newRefreshToken: String
    if let rotated = tokenResponse.refreshToken, !rotated.isEmpty {
      newRefreshToken = rotated
    } else {
      newRefreshToken = currentBundle.refreshToken
    }

    let expiresIn = TimeInterval(tokenResponse.expiresIn ?? 3600)
    let updatedBundle = OAuthTokenBundle(
      accessToken: tokenResponse.accessToken,
      refreshToken: newRefreshToken,
      expiresAt: now().addingTimeInterval(expiresIn),
      providerSubject: currentBundle.providerSubject,
      scope: tokenResponse.scope ?? currentBundle.scope,
      clientID: clientID
    )

    // Atomically persist rotated refresh token before discarding the previous token.
    try Task.checkCancellation()
    guard accountGenerations[account.id, default: 0] == expectedGeneration else {
      throw CancellationError()
    }
    try keychainStore.saveTokenBundle(updatedBundle, provider: account.provider)
    authStateContinuation.yield((account.id, .active))
    return updatedBundle
  }

  private func revokeGoogleToken(_ token: String) async throws {
    var request = URLRequest(url: URL(string: "https://oauth2.googleapis.com/revoke")!)
    request.httpMethod = "POST"
    request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    request.httpBody = PKCEAuthSession.formURLEncodedBody([("token", token)])

    let (_, response) = try await urlSession.data(for: request)
    guard let httpResponse = response as? HTTPURLResponse else {
      throw MailError.networkUnavailable
    }
    // Google returns 200 on success and 400 invalid_token if already revoked.
    guard httpResponse.statusCode == 200 || httpResponse.statusCode == 400 else {
      throw MailError.serverError(httpResponse.statusCode)
    }
  }
}
