import Foundation
import MailCore
import MailStore

public enum RelayClientError: Error, Sendable, Equatable {
  case invalidResponse
  case httpError(Int)
  case subjectMismatch
  case registrationConflict
  case enrollmentSecretRequired
  case barkNotConfigured
  case barkNotConnected
  case barkNeedsReconnect
  case deviceNotRecognized
  case enrollmentRejected
  case enrollmentClosed
  case deviceLimitReached
  case rateLimited
  case pushKeyRejected
  case barkConfigRejected
}

extension RelayClientError: LocalizedError {
  public var errorDescription: String? {
    switch self {
    case .invalidResponse:
      "The relay sent an unreadable reply. Check your connection and try again."
    case .httpError(let status):
      "The relay answered with HTTP \(status). Try again in a few minutes."
    case .subjectMismatch:
      "You signed in to a different account. Try again and choose the matching account."
    case .registrationConflict:
      "The relay already knows this iPhone's key. Save again to use a new one."
    case .enrollmentSecretRequired:
      "This iPhone is not enrolled. Enter the enrollment secret in Settings and save Bark settings."
    case .barkNotConfigured:
      "Bark is not set up on the relay. Tap Save Bark Settings, then try again."
    case .barkNotConnected:
      "Bark is not connected yet. Tap Add to Bark, allow notifications in Bark, then try again."
    case .barkNeedsReconnect:
      "Open Bark once, then try again."
    case .deviceNotRecognized:
      "The relay no longer recognizes this iPhone. Enter the enrollment secret and save again."
    case .enrollmentRejected:
      "The relay rejected the enrollment secret. Check it and try again."
    case .enrollmentClosed:
      "The relay is not accepting new devices. The relay's owner must turn enrollment on and set its enrollment secret."
    case .deviceLimitReached:
      "The relay has reached its device limit. Revoke an old device or raise the limit."
    case .rateLimited:
      "Too many requests. Wait a minute and try again."
    case .pushKeyRejected:
      "Apple rejected the relay's push key. Update the key by following the setup guide."
    case .barkConfigRejected:
      "The relay rejected the Bark settings. Check the encryption key, tap Save Bark Settings, then try again."
    }
  }
}

private struct ChallengeResponse: Decodable {
  let challenge: String
  let expiresAt: Int
}

private struct RegisterDeviceRequest: Encodable {
  let challenge: String
  let devicePublicKeyJwk: P256PublicKeyJWK
  let enrollProof: String
  let keyPopSignature: String

  enum CodingKeys: String, CodingKey {
    case challenge
    case devicePublicKeyJwk = "device_public_key_jwk"
    case enrollProof = "enroll_proof"
    case keyPopSignature = "key_pop_signature"
  }
}

private struct RegisterDeviceResponse: Decodable {
  let deviceId: String

  enum CodingKeys: String, CodingKey {
    case deviceId = "device_id"
  }
}

private struct BarkConfigRequest: Encodable {
  let addressKey: String
  let e2eeKey: String
  let deliveryMode: BarkDeliveryMode

  enum CodingKeys: String, CodingKey {
    case addressKey = "address_key"
    case e2eeKey = "e2ee_key"
    case deliveryMode = "delivery_mode"
  }
}

private struct ErrorResponse: Decodable {
  let error: String
}

private struct AccountStatusItem: Decodable {
  let accountId: String
  let status: String
}

private struct AccountStatusesResponse: Decodable {
  let accounts: [AccountStatusItem]
  let barkConfigured: Bool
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
  private let urlSession: URLSession
  private let settingsProvider: @Sendable () -> AppSettings
  private let onDeviceRemoved: @Sendable () -> Void
  private let logger = MailLogger(category: "RelayClient")

  private var inFlightRegistration: Task<String, Error>?

  public init(
    baseURL: URL,
    deviceSigner: DeviceSigner,
    database: MailDatabase,
    urlSession: URLSession = URLSession(
      configuration: .ephemeral,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    ),
    settingsProvider: @escaping @Sendable () -> AppSettings = { AppSettings.load() },
    onDeviceRemoved: @escaping @Sendable () -> Void = {
      var settings = AppSettings.load()
      settings.pushBadgesEnabled = false
      settings.pushNotice = .deviceRemoved
      settings.save()
    }
  ) {
    self.baseURL = baseURL
    self.deviceSigner = deviceSigner
    self.database = database
    self.urlSession = urlSession
    self.settingsProvider = settingsProvider
    self.onDeviceRemoved = onDeviceRemoved
  }

  // MARK: - Device Registration (Enrollment Secret + P-256 Proof of Possession)

  public nonisolated func isDeviceRegistered() -> Bool {
    (try? deviceSigner.loadDeviceId()).map { !$0.isEmpty } ?? false
  }

  /// Returns the saved device ID, or enrolls with `enrollSecret`. The secret is never stored.
  @discardableResult
  public func ensureDeviceRegistered(enrollSecret: String? = nil) async throws -> String {
    if let existing = try deviceSigner.loadDeviceId(), !existing.isEmpty {
      return existing
    }
    if let inFlight = inFlightRegistration {
      return try await inFlight.value
    }
    guard
      let secret = enrollSecret?.trimmingCharacters(in: .whitespacesAndNewlines),
      !secret.isEmpty
    else {
      throw RelayClientError.enrollmentSecretRequired
    }

    let task = Task<String, Error> { [self] in
      try await self.performDeviceRegistration(enrollSecret: secret)
    }
    inFlightRegistration = task
    defer { inFlightRegistration = nil }
    return try await task.value
  }

  private func performDeviceRegistration(enrollSecret: String) async throws -> String {
    do {
      return try await attemptDeviceRegistration(
        enrollSecret: enrollSecret,
        forceRotateKey: false
      )
    } catch RelayClientError.registrationConflict {
      // The relay already has this key: enroll once more with a fresh one.
      return try await attemptDeviceRegistration(enrollSecret: enrollSecret, forceRotateKey: true)
    }
  }

  private func attemptDeviceRegistration(
    enrollSecret: String,
    forceRotateKey: Bool
  ) async throws -> String {
    let challengeReq = makeRequest("GET", "v1/devices/challenge")
    let (challengeData, challengeHTTP) = try await send(challengeReq)
    guard challengeHTTP.statusCode == 200 else {
      throw Self.enrollmentError(status: challengeHTTP.statusCode, data: challengeData)
    }
    let challenge = try JSONDecoder().decode(ChallengeResponse.self, from: challengeData).challenge

    let proof = try deviceSigner.signEnrollmentProof(
      challenge: challenge,
      enrollSecret: enrollSecret,
      forceRotateKey: forceRotateKey
    )

    var registerReq = makeRequest("POST", "v1/devices/register")
    registerReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
    registerReq.httpBody = try JSONEncoder().encode(
      RegisterDeviceRequest(
        challenge: challenge,
        devicePublicKeyJwk: proof.publicKeyJWK,
        enrollProof: proof.enrollProof,
        keyPopSignature: proof.keyPopSignature
      )
    )

    let (registerData, registerHTTP) = try await send(registerReq)
    if registerHTTP.statusCode == 409 {
      throw RelayClientError.registrationConflict
    }
    guard (200...201).contains(registerHTTP.statusCode) else {
      throw Self.enrollmentError(status: registerHTTP.statusCode, data: registerData)
    }

    let decoded = try JSONDecoder().decode(RegisterDeviceResponse.self, from: registerData)
    try deviceSigner.saveDeviceId(decoded.deviceId)
    return decoded.deviceId
  }

  private static func enrollmentError(status: Int, data: Data) -> RelayClientError {
    switch (status, errorCode(in: data)) {
    case (401, _): .enrollmentRejected
    case (403, "device_limit_reached"): .deviceLimitReached
    case (403, "enrollment_disabled"), (503, _): .enrollmentClosed
    case (429, _): .rateLimited
    default: .httpError(status)
    }
  }

  // MARK: - Requests

  private func makeRequest(_ method: String, _ path: String) -> URLRequest {
    var request = URLRequest(url: baseURL.appendingPathComponent(path))
    request.httpMethod = method
    return request
  }

  private func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let (data, response) = try await urlSession.data(for: request)
    guard let http = response as? HTTPURLResponse else {
      throw RelayClientError.invalidResponse
    }
    return (data, http)
  }

  /// Every signed request goes through here, so a removed device is cleaned up by whichever
  /// request learns of it first.
  private func sendSigned(
    _ request: URLRequest,
    body: Data = Data()
  ) async throws -> (Data, HTTPURLResponse) {
    var request = request
    if !body.isEmpty {
      request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    }
    let signed = try deviceSigner.signRequest(request, bodyData: body)
    let (data, http) = try await send(signed)
    if http.statusCode == 401, Self.errorCode(in: data) == "unknown_device" {
      await forgetRemovedDevice(signedAs: signed.value(forHTTPHeaderField: "X-Device-Id"))
      throw RelayClientError.deviceNotRecognized
    }
    return (data, http)
  }

  private static func errorCode(in data: Data) -> String? {
    (try? JSONDecoder().decode(ErrorResponse.self, from: data))?.error
  }

  private func forgetRemovedDevice(signedAs deviceId: String?) async {
    // A late reply for an earlier identity must not wipe the current one. No suspension point
    // separates this check from the wipe, so concurrent replies clean up only once.
    guard let current = try? deviceSigner.loadDeviceId(), current == deviceId else { return }
    do {
      try deviceSigner.clearSavedDeviceIdentity()
    } catch {
      logger.error("Could not clear the removed device identity: \(error)")
    }
    await disableAllAccountPush()
    onDeviceRemoved()
  }

  private func disableAllAccountPush() async {
    do {
      for account in try await database.fetchAccounts() {
        try await database.updatePushAuthState(accountId: account.id, pushAuthState: .disabled)
      }
    } catch {
      logger.error("Could not reset account push state: \(error)")
    }
  }

  // MARK: - Bark & Device Lifecycle

  public func saveBarkConfig(
    addressKey: String,
    e2eeKey: String,
    deliveryMode: BarkDeliveryMode
  ) async throws {
    let body = try JSONEncoder().encode(
      BarkConfigRequest(addressKey: addressKey, e2eeKey: e2eeKey, deliveryMode: deliveryMode)
    )
    let (data, http) = try await sendSigned(makeRequest("PUT", "v1/devices/me/bark"), body: body)
    guard !(200...299).contains(http.statusCode) else { return }
    switch (http.statusCode, Self.errorCode(in: data)) {
    case (400, "invalid_bark_config"): throw RelayClientError.barkConfigRejected
    default: throw RelayClientError.httpError(http.statusCode)
    }
  }

  public func clearBarkConfig() async throws {
    guard isDeviceRegistered() else { return }
    do {
      let (_, http) = try await sendSigned(makeRequest("DELETE", "v1/devices/me/bark"))
      guard http.statusCode == 200 else {
        throw RelayClientError.httpError(http.statusCode)
      }
    } catch RelayClientError.deviceNotRecognized {
      // The relay holds nothing for a device it does not know.
    }
  }

  public func sendTestBarkPush() async throws {
    let (data, http) = try await sendSigned(makeRequest("POST", "v1/devices/me/bark/test"))
    guard !(200...299).contains(http.statusCode) else { return }
    switch (http.statusCode, Self.errorCode(in: data)) {
    case (400, "not_connected"): throw RelayClientError.barkNotConnected
    case (400, "not_configured"): throw RelayClientError.barkNotConfigured
    case (400, "invalid_config"): throw RelayClientError.barkConfigRejected
    case (422, _): throw RelayClientError.barkNeedsReconnect
    case (429, _): throw RelayClientError.rateLimited
    case (502, "push_key_rejected"): throw RelayClientError.pushKeyRejected
    default: throw RelayClientError.httpError(http.statusCode)
    }
  }

  public func unregisterDevice() async throws {
    let deviceId = try deviceSigner.loadDeviceId()
    if let deviceId, !deviceId.isEmpty {
      do {
        let (_, http) = try await sendSigned(makeRequest("DELETE", "v1/devices/me"))
        guard http.statusCode == 200 else {
          throw RelayClientError.httpError(http.statusCode)
        }
      } catch RelayClientError.deviceNotRecognized {
        // Already removed on the relay.
      }
    }
    // An identity enrolled while the request was in flight must survive it.
    guard try deviceSigner.loadDeviceId() == deviceId else { return }
    try deviceSigner.clearSavedDeviceIdentity()
    await disableAllAccountPush()
  }

  // MARK: - Account Push Registration & Status

  /// Returns whether the relay holds a Bark setup, or `nil` when no request was made.
  @discardableResult
  public func fetchAccountStatuses() async throws -> Bool? {
    guard settingsProvider().pushBadgesEnabled, isDeviceRegistered() else { return nil }

    let decoded = try await loadAccountStatuses()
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
    await removeUnknownAccounts(from: decoded, localAccounts: localAccounts)
    return decoded.barkConfigured
  }

  /// Removes accounts the relay still holds but this iPhone no longer has, because their removal
  /// never reached it. They would keep counting toward the badge and block adding the same mailbox
  /// again. Best effort: the next status check tries again.
  public func removeUnknownAccounts() async {
    guard isDeviceRegistered() else { return }
    do {
      let statuses = try await loadAccountStatuses()
      let localAccounts = try await database.fetchAccounts()
      await removeUnknownAccounts(from: statuses, localAccounts: localAccounts)
    } catch {
      logger.error("Could not check the relay for removed accounts: \(error)")
    }
  }

  private func removeUnknownAccounts(
    from statuses: AccountStatusesResponse,
    localAccounts: [Account]
  ) async {
    let localIds = Set(localAccounts.map(\.id))
    for item in statuses.accounts {
      guard let accountId = UUID(uuidString: item.accountId), !localIds.contains(accountId) else {
        continue
      }
      do {
        try await disablePushBadges(accountId: accountId)
      } catch {
        logger.error("Could not remove a deleted account from the relay: \(error)")
      }
    }
  }

  private func loadAccountStatuses() async throws -> AccountStatusesResponse {
    let (data, http) = try await sendSigned(makeRequest("GET", "v1/accounts/status"))
    guard http.statusCode == 200 else {
      throw RelayClientError.httpError(http.statusCode)
    }
    return try JSONDecoder().decode(AccountStatusesResponse.self, from: data)
  }

  public func enablePushBadges(
    account: Account,
    metadataAuthCode: String,
    codeVerifier: String,
    redirectURI: String
  ) async throws {
    _ = try await ensureDeviceRegistered()

    let payload = EnablePushBadgesRequest(
      accountId: account.id.uuidString,
      provider: account.provider.rawValue,
      expectedProviderSubject: account.providerSubject,
      authCode: metadataAuthCode,
      codeVerifier: codeVerifier,
      redirectUri: redirectURI
    )
    let body = try JSONEncoder().encode(payload)
    let (data, http) = try await sendSigned(makeRequest("POST", "v1/accounts"), body: body)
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
    guard isDeviceRegistered() else {
      try await database.updatePushAuthState(accountId: accountId, pushAuthState: .disabled)
      return
    }

    let encodedId = try URLPathSegment.encode(accountId.uuidString)
    do {
      let (_, http) = try await sendSigned(makeRequest("DELETE", "v1/accounts/\(encodedId)"))
      guard http.statusCode == 200 || http.statusCode == 404 else {
        throw RelayClientError.httpError(http.statusCode)
      }
    } catch RelayClientError.deviceNotRecognized {
      // A removed device has no accounts on the relay, so push is already off.
    }

    try await database.updatePushAuthState(accountId: accountId, pushAuthState: .disabled)
  }
}
