import Foundation
import MailCore
import MailStore

public enum RelayClientError: Error, Sendable, Equatable {
  case invalidResponse
  case httpError(Int)
  case subjectMismatch
  case registrationConflict
}

private struct ChallengeResponse: Decodable {
  let challenge: String
  let expiresAt: Int
}

private struct RegisterDeviceRequest: Encodable {
  let attestation: String
  let keyId: String
  let challenge: String
  let devicePublicKeyJwk: P256PublicKeyJWK

  enum CodingKeys: String, CodingKey {
    case attestation
    case keyId = "key_id"
    case challenge
    case devicePublicKeyJwk = "device_public_key_jwk"
  }
}

private struct RegisterDeviceResponse: Decodable {
  let deviceId: String
}

private struct UpdateAPNsTokenRequest: Encodable {
  let apnsToken: String

  enum CodingKeys: String, CodingKey {
    case apnsToken = "apns_token"
  }
}

private struct AccountStatusItem: Decodable {
  let accountId: String
  let status: String
}

private struct AccountStatusesResponse: Decodable {
  let accounts: [AccountStatusItem]
}

private struct EnablePushBadgesRequest: Encodable {
  let accountId: String
  let provider: String
  let expectedProviderSubject: String
  let authCode: String
  let codeVerifier: String
  let redirectUri: String
}

private struct EnablePushBadgesResponse: Decodable {
  let accountId: String
  let providerSubject: String
  let normalizedEmail: String
}

public actor RelayClient {
  private let baseURL: URL
  private let deviceSigner: DeviceSigner
  private let database: MailDatabase
  private let syncEngine: SyncEngine
  private let urlSession: URLSession
  private let settingsProvider: @Sendable () -> AppSettings
  private let now: @Sendable () -> Date
  private let logger = MailLogger(category: "RelayClient")

  private var pendingAPNsToken: String?
  private var inFlightAPNsFlush: Task<Void, Error>?
  private var inFlightRegistration: Task<String, Error>?
  private var inFlightHintSyncs: [UUID: Task<Void, Never>] = [:]
  private var recentHintTimestamps: [String: Date] = [:]
  private let hintDeduplicationWindow: TimeInterval

  public init(
    baseURL: URL,
    deviceSigner: DeviceSigner,
    database: MailDatabase,
    syncEngine: SyncEngine,
    urlSession: URLSession = URLSession(
      configuration: .ephemeral,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    ),
    settingsProvider: @escaping @Sendable () -> AppSettings = { AppSettings.load() },
    hintDeduplicationWindow: TimeInterval = 2.0,
    now: @escaping @Sendable () -> Date = { Date() }
  ) {
    self.baseURL = baseURL
    self.deviceSigner = deviceSigner
    self.database = database
    self.syncEngine = syncEngine
    self.urlSession = urlSession
    self.settingsProvider = settingsProvider
    self.hintDeduplicationWindow = hintDeduplicationWindow
    self.now = now
  }

  // MARK: - Device Registration (App Attest + P-256 JWK Binding)

  @discardableResult
  public func ensureDeviceRegistered() async throws -> String {
    if let existing = try deviceSigner.loadDeviceId(), !existing.isEmpty {
      return existing
    }
    if let inFlight = inFlightRegistration {
      return try await inFlight.value
    }

    let task = Task<String, Error> { [self] in
      try await self.performDeviceRegistration()
    }
    inFlightRegistration = task
    defer { inFlightRegistration = nil }
    return try await task.value
  }

  private func performDeviceRegistration() async throws -> String {
    do {
      return try await attemptDeviceRegistration(forceRotateKey: false)
    } catch RelayClientError.registrationConflict {
      // HTTP 409 due to a previously burned attest_key_id: rotate to a fresh App Attest key and retry once.
      return try await attemptDeviceRegistration(forceRotateKey: true)
    }
  }

  private func attemptDeviceRegistration(forceRotateKey: Bool) async throws -> String {
    let challengeURL = baseURL.appendingPathComponent("v1/devices/challenge")
    var challengeReq = URLRequest(url: challengeURL)
    challengeReq.httpMethod = "GET"

    let (challengeData, challengeResp) = try await urlSession.data(for: challengeReq)
    guard let challengeHTTP = challengeResp as? HTTPURLResponse else {
      throw RelayClientError.invalidResponse
    }
    guard challengeHTTP.statusCode == 200 else {
      throw RelayClientError.httpError(challengeHTTP.statusCode)
    }
    let challengePayload = try JSONDecoder().decode(ChallengeResponse.self, from: challengeData)

    let attestPayload = try await deviceSigner.attest(
      challenge: challengePayload.challenge,
      forceRotateKey: forceRotateKey
    )
    let jwk = try deviceSigner.publicKeyJWK()

    let registerBody = try JSONEncoder().encode(
      RegisterDeviceRequest(
        attestation: attestPayload.attestation,
        keyId: attestPayload.keyId,
        challenge: challengePayload.challenge,
        devicePublicKeyJwk: jwk
      )
    )

    let registerURL = baseURL.appendingPathComponent("v1/devices/register")
    var registerReq = URLRequest(url: registerURL)
    registerReq.httpMethod = "POST"
    registerReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
    registerReq.httpBody = registerBody

    let (registerData, registerResp) = try await urlSession.data(for: registerReq)
    guard let registerHTTP = registerResp as? HTTPURLResponse else {
      throw RelayClientError.invalidResponse
    }
    if registerHTTP.statusCode == 409 {
      throw RelayClientError.registrationConflict
    }
    guard (200...201).contains(registerHTTP.statusCode) else {
      throw RelayClientError.httpError(registerHTTP.statusCode)
    }

    let decoded = try JSONDecoder().decode(RegisterDeviceResponse.self, from: registerData)
    try deviceSigner.saveDeviceId(decoded.deviceId)
    return decoded.deviceId
  }

  // MARK: - APNs Token Management

  public func updateAPNsToken(_ tokenData: Data) async throws {
    let hexToken = tokenData.map { String(format: "%02x", $0) }.joined()
    pendingAPNsToken = hexToken
    try await flushPendingAPNsTokenIfNeeded()
  }

  public func flushPendingAPNsTokenIfNeeded() async throws {
    if let inFlight = inFlightAPNsFlush {
      return try await inFlight.value
    }
    let task = Task<Void, Error> { [self] in
      try await self.performAPNsTokenFlushLoop()
    }
    inFlightAPNsFlush = task
    defer { inFlightAPNsFlush = nil }
    try await task.value
  }

  private func performAPNsTokenFlushLoop() async throws {
    while let hexToken = pendingAPNsToken, !hexToken.isEmpty {
      guard settingsProvider().pushBadgesEnabled else { return }
      guard let deviceId = try deviceSigner.loadDeviceId(), !deviceId.isEmpty else { return }

      let tokenBeingSent = hexToken
      let url = baseURL.appendingPathComponent("v1/devices/me/apns-token")
      let bodyData = try JSONEncoder().encode(UpdateAPNsTokenRequest(apnsToken: tokenBeingSent))

      var req = URLRequest(url: url)
      req.httpMethod = "PUT"
      req.setValue("application/json", forHTTPHeaderField: "Content-Type")
      let signed = try deviceSigner.signRequest(req, bodyData: bodyData)

      let (_, resp) = try await urlSession.data(for: signed)
      guard let http = resp as? HTTPURLResponse else {
        throw RelayClientError.invalidResponse
      }
      guard http.statusCode == 200 else {
        throw RelayClientError.httpError(http.statusCode)
      }
      if pendingAPNsToken == tokenBeingSent {
        pendingAPNsToken = nil
      }
    }
  }

  // MARK: - Account Push Registration & Status

  public func fetchAccountStatuses() async throws {
    guard settingsProvider().pushBadgesEnabled else { return }
    guard let deviceId = try deviceSigner.loadDeviceId(), !deviceId.isEmpty else { return }

    let url = baseURL.appendingPathComponent("v1/accounts/status")
    var req = URLRequest(url: url)
    req.httpMethod = "GET"
    let signed = try deviceSigner.signRequest(req)

    let (data, resp) = try await urlSession.data(for: signed)
    guard let http = resp as? HTTPURLResponse else {
      throw RelayClientError.invalidResponse
    }
    guard http.statusCode == 200 else {
      throw RelayClientError.httpError(http.statusCode)
    }

    let decoded = try JSONDecoder().decode(AccountStatusesResponse.self, from: data)
    var returnedAccountIds = Set<UUID>()
    for item in decoded.accounts {
      guard let accountId = UUID(uuidString: item.accountId) else { continue }
      returnedAccountIds.insert(accountId)
      let pushState: PushAuthState = item.status == "reauth_required" ? .needsReauth : .active
      // Update pushAuthState strictly without touching iOS Account.authState.
      try await database.updatePushAuthState(accountId: accountId, pushAuthState: pushState)
    }

    // Reconcile any locally active push-enrolled account missing from Worker state
    // (e.g., after a >14-day notification pause triggered Worker uninstall teardown).
    let localAccounts = try await database.fetchAccounts()
    for local in localAccounts
    where local.pushAuthState == .active && !returnedAccountIds.contains(local.id) {
      try await database.updatePushAuthState(accountId: local.id, pushAuthState: .needsReauth)
    }
  }

  public func enablePushBadges(
    account: Account,
    metadataAuthCode: String,
    codeVerifier: String,
    redirectURI: String
  ) async throws {
    _ = try await ensureDeviceRegistered()

    let url = baseURL.appendingPathComponent("v1/accounts")
    let payload = EnablePushBadgesRequest(
      accountId: account.id.uuidString,
      provider: account.provider.rawValue,
      expectedProviderSubject: account.providerSubject,
      authCode: metadataAuthCode,
      codeVerifier: codeVerifier,
      redirectUri: redirectURI
    )
    let bodyData = try JSONEncoder().encode(payload)

    var req = URLRequest(url: url)
    req.httpMethod = "POST"
    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
    let signed = try deviceSigner.signRequest(req, bodyData: bodyData)

    let (data, resp) = try await urlSession.data(for: signed)
    guard let http = resp as? HTTPURLResponse else {
      throw RelayClientError.invalidResponse
    }
    guard http.statusCode == 200 else {
      throw RelayClientError.httpError(http.statusCode)
    }

    let decoded = try JSONDecoder().decode(EnablePushBadgesResponse.self, from: data)
    guard decoded.providerSubject == account.providerSubject else {
      throw RelayClientError.subjectMismatch
    }

    try await database.updatePushAuthState(accountId: account.id, pushAuthState: .active)
  }

  public func disablePushBadges(accountId: UUID) async throws {
    guard let deviceId = try deviceSigner.loadDeviceId(), !deviceId.isEmpty else {
      try await database.updatePushAuthState(accountId: accountId, pushAuthState: .disabled)
      return
    }

    let encodedId = try URLPathSegment.encode(accountId.uuidString)
    let url = baseURL.appendingPathComponent("v1/accounts/\(encodedId)")
    var req = URLRequest(url: url)
    req.httpMethod = "DELETE"
    let signed = try deviceSigner.signRequest(req)

    let (_, resp) = try await urlSession.data(for: signed)
    guard let http = resp as? HTTPURLResponse else {
      throw RelayClientError.invalidResponse
    }
    guard http.statusCode == 200 || http.statusCode == 404 else {
      throw RelayClientError.httpError(http.statusCode)
    }

    try await database.updatePushAuthState(accountId: accountId, pushAuthState: .disabled)
  }

  // MARK: - Foreground Push Hint Routing

  public func handleForegroundPushHint(accountHash: String?) async {
    guard let accountHash = accountHash?.lowercased(), !accountHash.isEmpty else {
      return
    }

    let currentNow = now()
    if let lastSeen = recentHintTimestamps[accountHash],
      currentNow.timeIntervalSince(lastSeen) < hintDeduplicationWindow
    {
      return
    }
    recentHintTimestamps[accountHash] = currentNow

    let accounts = (try? await database.fetchAccounts()) ?? []
    guard let matchingAccount = accounts.first(where: { $0.accountHash == accountHash }) else {
      logger.debug("No local account matched foreground push accountHash")
      return
    }

    if inFlightHintSyncs[matchingAccount.id] != nil {
      return
    }

    let task = Task { [weak self] in
      guard let self else { return }
      try? await self.syncEngine.syncAccount(accountId: matchingAccount.id)
      await self.clearHintSync(accountId: matchingAccount.id)
    }
    inFlightHintSyncs[matchingAccount.id] = task
    await task.value
  }

  private func clearHintSync(accountId: UUID) {
    inFlightHintSyncs.removeValue(forKey: accountId)
  }
}
