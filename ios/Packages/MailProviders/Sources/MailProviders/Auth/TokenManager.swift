import Foundation
import MailCore

public actor TokenManager {
  public nonisolated let authStateUpdates: AsyncStream<(UUID, AuthState)>

  private let authStateContinuation: AsyncStream<(UUID, AuthState)>.Continuation
  private let keychainStore: KeychainStore
  private let configuration: OAuthClientConfiguration
  private let urlSession: URLSession
  private let now: @Sendable () -> Date
  private let refreshLeeway: TimeInterval
  private let logger = MailLogger(category: "TokenManager")

  private var inFlightRefreshes: [UUID: (id: UUID, task: Task<OAuthTokenBundle, Error>)] = [:]
  private var accountGenerations: [UUID: UInt64] = [:]

  public init(
    keychainStore: KeychainStore,
    configuration: OAuthClientConfiguration,
    urlSession: URLSession = URLSession(
      configuration: .ephemeral,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    ),
    refreshLeeway: TimeInterval = 60,
    now: @escaping @Sendable () -> Date = { Date() }
  ) {
    self.keychainStore = keychainStore
    self.configuration = configuration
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
    accountGenerations[account.id, default: 0] &+= 1
    if let existing = inFlightRefreshes.removeValue(forKey: account.id) {
      existing.task.cancel()
    }
    try keychainStore.saveTokenBundle(bundle, provider: account.provider)
    authStateContinuation.yield((account.id, .active))
  }

  public func validAccessToken(for account: Account) async throws -> String {
    if let existing = inFlightRefreshes[account.id] {
      let bundle = try await existing.task.value
      return bundle.accessToken
    }

    guard
      let bundle = try keychainStore.loadTokenBundle(
        provider: account.provider,
        providerSubject: account.providerSubject
      )
    else {
      authStateContinuation.yield((account.id, .needsReauth))
      throw MailError.invalidGrant
    }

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
    accountGenerations[account.id, default: 0] &+= 1
    // Cancel any in-flight refresh for this account
    if let existing = inFlightRefreshes.removeValue(forKey: account.id) {
      existing.task.cancel()
    }

    let existingBundle = try keychainStore.loadTokenBundle(
      provider: account.provider,
      providerSubject: account.providerSubject
    )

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

    try keychainStore.deleteTokenBundle(
      provider: account.provider,
      providerSubject: account.providerSubject
    )
    authStateContinuation.yield((account.id, .signedOut))
  }

  // MARK: - Private

  private func performRefresh(
    for account: Account,
    expectedGeneration: UInt64
  ) async throws -> OAuthTokenBundle {
    try Task.checkCancellation()
    guard accountGenerations[account.id, default: 0] == expectedGeneration else {
      throw CancellationError()
    }

    guard
      let currentBundle = try keychainStore.loadTokenBundle(
        provider: account.provider,
        providerSubject: account.providerSubject
      )
    else {
      authStateContinuation.yield((account.id, .needsReauth))
      throw MailError.invalidGrant
    }

    let endpoint: URL
    let clientID: String
    switch account.provider {
    case .gmail:
      endpoint = URL(string: "https://oauth2.googleapis.com/token")!
      clientID = configuration.googleIOSClientID
    case .graph:
      endpoint = URL(string: "https://login.microsoftonline.com/consumers/oauth2/v2.0/token")!
      clientID = configuration.microsoftIOSClientID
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
        data: data
      )
      if case MailError.invalidGrant = mappedError {
        logger.notice(
          "Terminal invalid_grant during token refresh for account \(account.id.uuidString); purging dead token"
        )
        try? keychainStore.deleteTokenBundle(
          provider: account.provider,
          providerSubject: account.providerSubject
        )
        authStateContinuation.yield((account.id, .needsReauth))
        throw MailError.invalidGrant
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
      scope: tokenResponse.scope ?? currentBundle.scope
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
