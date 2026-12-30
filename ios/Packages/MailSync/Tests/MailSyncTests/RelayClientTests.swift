import CryptoKit
import Foundation
import MailCore
import MailProviders
import MailStore
import XCTest
import os

@testable import MailSync

final class RelayMockURLProtocol: URLProtocol, @unchecked Sendable {
  nonisolated(unsafe) static var requestHandler:
    ((URLRequest, Data?) throws -> (HTTPURLResponse, Data))?

  override class func canInit(with request: URLRequest) -> Bool { true }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  override func startLoading() {
    guard let handler = Self.requestHandler else {
      client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
      return
    }
    let bodyData = readBody(from: request)
    do {
      let (response, data) = try handler(request, bodyData)
      client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
      client?.urlProtocol(self, didLoad: data)
      client?.urlProtocolDidFinishLoading(self)
    } catch {
      client?.urlProtocol(self, didFailWithError: error)
    }
  }

  override func stopLoading() {}

  private func readBody(from request: URLRequest) -> Data? {
    if let body = request.httpBody {
      return body
    }
    guard let stream = request.httpBodyStream else { return nil }
    stream.open()
    defer { stream.close() }
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: 4096)
    while stream.hasBytesAvailable {
      let read = stream.read(&buffer, maxLength: buffer.count)
      if read > 0 {
        data.append(buffer, count: read)
      } else {
        break
      }
    }
    return data
  }
}

private struct RecordedRequest: Sendable {
  let method: String
  let host: String
  let path: String
  let body: Data?
  let isSigned: Bool

  var route: String { "\(method) \(path)" }

  var json: [String: Any] {
    guard let body else { return [:] }
    return (try? JSONSerialization.jsonObject(with: body) as? [String: Any]) ?? [:]
  }
}

private struct RelayEnvironment {
  let client: RelayClient
  let signer: DeviceSigner
  let keychain: InMemoryKeychainBacking
  let database: MailDatabase
  let account: Account
  let removals: OSAllocatedUnfairLock<Int>
  let configuredRelay: OSAllocatedUnfairLock<RelayAddress?>
}

final class RelayClientTests: XCTestCase {
  private static let relayA = "relay-a.rook.test"
  private static let relayB = "relay-b.rook.test"
  private let recorded = OSAllocatedUnfairLock<[RecordedRequest]>(initialState: [])

  override func tearDown() {
    RelayMockURLProtocol.requestHandler = nil
    super.tearDown()
  }

  private func makeSession() -> URLSession {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [RelayMockURLProtocol.self]
    return URLSession(
      configuration: config,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    )
  }

  /// A client with one locally push-enrolled account.
  private func makeEnvironment(
    deviceId: String? = "dev-1",
    enrolledHost: String = RelayClientTests.relayA,
    configuredHost: String? = RelayClientTests.relayA,
    pushEnabled: Bool = true
  ) async throws -> RelayEnvironment {
    let database = try MailDatabase.openInMemoryQueue()
    let account = Account(
      provider: .gmail,
      providerSubject: "google-sub-42",
      email: "user@example.com",
      displayName: "User",
      pushAuthState: .active
    )
    try await database.upsertAccount(account)

    let keychain = InMemoryKeychainBacking()
    let signer = DeviceSigner(
      keyBacking: InMemoryDeviceKeyBacking(),
      keychainBacking: keychain
    )
    if let deviceId {
      try signer.saveEnrollment(DeviceEnrollment(deviceId: deviceId, relayHost: enrolledHost))
    }

    let configuredRelay = OSAllocatedUnfairLock<RelayAddress?>(
      initialState: try configuredHost.map { try RelayAddress($0) }
    )
    let removals = OSAllocatedUnfairLock<Int>(initialState: 0)
    let client = RelayClient(
      relayAddressProvider: { configuredRelay.withLock { $0 } },
      deviceSigner: signer,
      database: database,
      urlSession: makeSession(),
      settingsProvider: { AppSettings(pushBadgesEnabled: pushEnabled) },
      onDeviceRemoved: { removals.withLock { $0 += 1 } }
    )
    return RelayEnvironment(
      client: client,
      signer: signer,
      keychain: keychain,
      database: database,
      account: account,
      removals: removals,
      configuredRelay: configuredRelay
    )
  }

  /// Records every request and answers with whatever `respond` returns.
  private func serve(_ respond: @escaping (RecordedRequest) -> (Int, String)) {
    let recorded = self.recorded
    RelayMockURLProtocol.requestHandler = { request, body in
      let entry = RecordedRequest(
        method: request.httpMethod ?? "GET",
        host: request.url?.host?.lowercased() ?? "",
        path: request.url?.path ?? "",
        body: body,
        isSigned: request.value(forHTTPHeaderField: "X-Signature") != nil
      )
      recorded.withLock { $0.append(entry) }
      let (status, json) = respond(entry)
      let response = HTTPURLResponse(
        url: request.url!,
        statusCode: status,
        httpVersion: nil,
        headerFields: ["Content-Type": "application/json"]
      )!
      return (response, Data(json.utf8))
    }
  }

  private var requests: [RecordedRequest] {
    recorded.withLock { $0 }
  }

  private func pushState(_ env: RelayEnvironment) async throws -> PushAuthState? {
    try await env.database.fetchAccounts().first { $0.id == env.account.id }?.pushAuthState
  }

  private func assertThrows(
    _ expected: RelayClientError,
    file: StaticString = #filePath,
    line: UInt = #line,
    _ operation: () async throws -> Void
  ) async {
    do {
      try await operation()
      XCTFail("Expected \(expected)", file: file, line: line)
    } catch {
      XCTAssertEqual(error as? RelayClientError, expected, "\(error)", file: file, line: line)
    }
  }

  // MARK: - Request Signing

  func testCanonicalJWKAndP256Signature() throws {
    let privateKey = P256.Signing.PrivateKey()
    let keyBacking = InMemoryDeviceKeyBacking(privateKey: privateKey)
    let keychain = InMemoryKeychainBacking()
    let fixedNow = Date(timeIntervalSince1970: 1_700_000_123)

    let signer = DeviceSigner(
      keyBacking: keyBacking,
      keychainBacking: keychain,
      now: { fixedNow }
    )
    try signer.saveEnrollment(DeviceEnrollment(deviceId: "device-uuid-123", relayHost: Self.relayA))

    let canonicalJWK = try signer.canonicalPublicKeyJwk()
    XCTAssertTrue(canonicalJWK.hasPrefix(#"{"crv":"P-256","kty":"EC","x":""#))
    XCTAssertFalse(canonicalJWK.contains(" "))

    let body = Data(#"{"address_key":"abcd"}"#.utf8)
    var req = URLRequest(
      url: URL(string: "https://\(Self.relayA)/v1/devices/me/bark?ignored=1")!
    )
    req.httpMethod = "POST"
    let signed = try signer.signRequest(req, bodyData: body)

    let deviceId = try XCTUnwrap(signed.value(forHTTPHeaderField: "X-Device-Id"))
    let timestamp = try XCTUnwrap(signed.value(forHTTPHeaderField: "X-Timestamp"))
    let nonce = try XCTUnwrap(signed.value(forHTTPHeaderField: "X-Nonce"))
    let sigB64Url = try XCTUnwrap(signed.value(forHTTPHeaderField: "X-Signature"))

    XCTAssertEqual(deviceId, "device-uuid-123")
    XCTAssertEqual(timestamp, "1700000123")
    XCTAssertEqual(nonce.count, 32)

    let sigBytes = try XCTUnwrap(Data(base64URLEncoded: sigB64Url))
    XCTAssertEqual(sigBytes.count, 64)

    let canonicalMessage = [
      "POST",
      "/v1/devices/me/bark",
      deviceId,
      body.sha256Hex(),
      timestamp,
      nonce,
    ].joined(separator: "\n")

    let signature = try P256.Signing.ECDSASignature(rawRepresentation: sigBytes)
    XCTAssertTrue(
      privateKey.publicKey.isValidSignature(signature, for: Data(canonicalMessage.utf8))
    )
  }

  func testSignRequestHashesRequestHTTPBodyWhenBodyDataEmpty() throws {
    let privateKey = P256.Signing.PrivateKey()
    let keyBacking = InMemoryDeviceKeyBacking(privateKey: privateKey)
    let keychain = InMemoryKeychainBacking()
    let fixedNow = Date(timeIntervalSince1970: 1_700_000_456)

    let signer = DeviceSigner(
      keyBacking: keyBacking,
      keychainBacking: keychain,
      now: { fixedNow }
    )
    try signer.saveEnrollment(
      DeviceEnrollment(deviceId: "device-uuid-httpbody", relayHost: Self.relayA)
    )

    let body = Data(#"{"accountId":"acc-1"}"#.utf8)
    var req = URLRequest(url: URL(string: "https://\(Self.relayA)/v1/accounts")!)
    req.httpMethod = "POST"
    req.httpBody = body

    let signed = try signer.signRequest(req)
    XCTAssertEqual(signed.httpBody, body)

    let timestamp = try XCTUnwrap(signed.value(forHTTPHeaderField: "X-Timestamp"))
    let nonce = try XCTUnwrap(signed.value(forHTTPHeaderField: "X-Nonce"))
    let sigB64Url = try XCTUnwrap(signed.value(forHTTPHeaderField: "X-Signature"))
    let sigBytes = try XCTUnwrap(Data(base64URLEncoded: sigB64Url))

    let canonicalMessage = [
      "POST",
      "/v1/accounts",
      "device-uuid-httpbody",
      body.sha256Hex(),
      timestamp,
      nonce,
    ].joined(separator: "\n")

    let signature = try P256.Signing.ECDSASignature(rawRepresentation: sigBytes)
    XCTAssertTrue(
      privateKey.publicKey.isValidSignature(signature, for: Data(canonicalMessage.utf8))
    )
  }

  // MARK: - Enrollment Proof & Device Identity

  private func verifyProof(
    _ enrollProof: String,
    popSignature: String,
    jwk: P256PublicKeyJWK,
    challenge: String,
    secret: String,
    file: StaticString = #filePath,
    line: UInt = #line
  ) throws {
    let proof = try XCTUnwrap(Data(base64URLEncoded: enrollProof), file: file, line: line)
    XCTAssertEqual(proof.count, 32, file: file, line: line)
    XCTAssertTrue(
      HMAC<SHA256>.isValidAuthenticationCode(
        proof,
        authenticating: Data("\(challenge)|\(jwk.canonicalJSON)".utf8),
        using: SymmetricKey(data: Data(secret.utf8))
      ),
      "HMAC does not match",
      file: file,
      line: line
    )

    let signatureBytes = try XCTUnwrap(
      Data(base64URLEncoded: popSignature),
      file: file,
      line: line
    )
    XCTAssertEqual(signatureBytes.count, 64, file: file, line: line)
    let x = try XCTUnwrap(Data(base64URLEncoded: jwk.x), file: file, line: line)
    let y = try XCTUnwrap(Data(base64URLEncoded: jwk.y), file: file, line: line)
    let publicKey = try P256.Signing.PublicKey(rawRepresentation: x + y)
    let message = "REGISTER\n/v1/devices/register\n\(challenge)\n\(jwk.canonicalJSON)"
    XCTAssertTrue(
      publicKey.isValidSignature(
        try P256.Signing.ECDSASignature(rawRepresentation: signatureBytes),
        for: Data(message.utf8)
      ),
      "Proof-of-possession signature does not verify",
      file: file,
      line: line
    )
  }

  func testEnrollmentProofSignsChallengeWithSecretAndDeviceKey() throws {
    let signer = DeviceSigner(
      keyBacking: InMemoryDeviceKeyBacking(),
      keychainBacking: InMemoryKeychainBacking()
    )

    let proof = try signer.signEnrollmentProof(challenge: "chal-1", enrollSecret: "  s3cret \n")
    XCTAssertEqual(proof.publicKeyJWK, try signer.publicKeyJWK())
    try verifyProof(
      proof.enrollProof,
      popSignature: proof.keyPopSignature,
      jwk: proof.publicKeyJWK,
      challenge: "chal-1",
      secret: "s3cret"
    )

    let rotated = try signer.signEnrollmentProof(
      challenge: "chal-1",
      enrollSecret: "s3cret",
      forceRotateKey: true
    )
    XCTAssertNotEqual(rotated.publicKeyJWK, proof.publicKeyJWK)

    for blank in ["", " \n "] {
      XCTAssertThrowsError(
        try signer.signEnrollmentProof(challenge: "chal-1", enrollSecret: blank)
      ) {
        XCTAssertEqual($0 as? DeviceSignerError, .invalidEnrollSecret)
      }
    }
  }

  func testClearSavedDeviceIdentityRemovesDeviceIdAndKey() throws {
    let signer = DeviceSigner(
      keyBacking: InMemoryDeviceKeyBacking(),
      keychainBacking: InMemoryKeychainBacking()
    )
    try signer.saveEnrollment(DeviceEnrollment(deviceId: "dev-1", relayHost: Self.relayA))
    let oldKey = try signer.publicKeyJWK()

    try signer.clearSavedDeviceIdentity()

    XCTAssertNil(try signer.loadDeviceId())
    XCTAssertNotEqual(try signer.publicKeyJWK(), oldKey)
  }

  // MARK: - Registration

  private static let challengeReply = #"{"challenge":"chal-1","expiresAt":1700000300}"#

  func testRegistrationSendsProofAndSavesDeviceId() async throws {
    let env = try await makeEnvironment(deviceId: nil)
    serve { request in
      request.path == "/v1/devices/challenge"
        ? (200, Self.challengeReply) : (201, #"{"device_id":"srv-dev-99"}"#)
    }
    XCTAssertFalse(env.client.isDeviceRegistered())

    let deviceId = try await env.client.ensureDeviceRegistered(enrollSecret: "enroll-secret")

    XCTAssertEqual(deviceId, "srv-dev-99")
    XCTAssertEqual(try env.signer.loadDeviceId(), "srv-dev-99")
    XCTAssertTrue(env.client.isDeviceRegistered())
    XCTAssertEqual(
      requests.map(\.route),
      ["GET /v1/devices/challenge", "POST /v1/devices/register"]
    )

    let register = try XCTUnwrap(requests.last)
    let body = register.json
    XCTAssertEqual(
      Set(body.keys),
      ["challenge", "device_public_key_jwk", "enroll_proof", "key_pop_signature"]
    )
    XCTAssertEqual(body["challenge"] as? String, "chal-1")
    let jwk = try XCTUnwrap(body["device_public_key_jwk"] as? [String: String])
    XCTAssertEqual(Set(jwk.keys), ["crv", "kty", "x", "y"])
    try verifyProof(
      try XCTUnwrap(body["enroll_proof"] as? String),
      popSignature: try XCTUnwrap(body["key_pop_signature"] as? String),
      jwk: P256PublicKeyJWK(x: jwk["x"] ?? "", y: jwk["y"] ?? ""),
      challenge: "chal-1",
      secret: "enroll-secret"
    )
    XCTAssertFalse(
      String(decoding: register.body ?? Data(), as: UTF8.self).contains("enroll-secret")
    )

    // Already enrolled: no secret and no network needed.
    let again = try await env.client.ensureDeviceRegistered()
    XCTAssertEqual(again, "srv-dev-99")
    XCTAssertEqual(requests.count, 2)
  }

  func testRegistrationRetriesConflictOnceWithRotatedKey() async throws {
    let env = try await makeEnvironment(deviceId: nil)
    let attempts = OSAllocatedUnfairLock<Int>(initialState: 0)
    serve { request in
      if request.path == "/v1/devices/challenge" { return (200, Self.challengeReply) }
      let attempt = attempts.withLock { count in
        count += 1
        return count
      }
      return attempt == 1
        ? (409, #"{"error":"device_already_registered"}"#) : (201, #"{"device_id":"srv-2"}"#)
    }

    let deviceId = try await env.client.ensureDeviceRegistered(enrollSecret: "s")

    XCTAssertEqual(deviceId, "srv-2")
    let keys = requests.filter { $0.path == "/v1/devices/register" }.map {
      $0.json["device_public_key_jwk"] as? [String: String]
    }
    XCTAssertEqual(keys.count, 2)
    XCTAssertNotEqual(keys.first, keys.last)
  }

  func testRegistrationGivesUpAfterSecondConflict() async throws {
    let env = try await makeEnvironment(deviceId: nil)
    serve { request in
      request.path == "/v1/devices/challenge"
        ? (200, Self.challengeReply) : (409, #"{"error":"device_already_registered"}"#)
    }

    await assertThrows(.registrationConflict) {
      _ = try await env.client.ensureDeviceRegistered(enrollSecret: "s")
    }
    XCTAssertEqual(requests.filter { $0.path == "/v1/devices/register" }.count, 2)
    XCTAssertFalse(env.client.isDeviceRegistered())
  }

  func testRegistrationRequiresSecretWhenUnregistered() async throws {
    let env = try await makeEnvironment(deviceId: nil)
    serve { _ in (500, "{}") }

    for secret in [nil, "", "   "] {
      await assertThrows(.enrollmentSecretRequired) {
        _ = try await env.client.ensureDeviceRegistered(enrollSecret: secret)
      }
    }
    XCTAssertTrue(requests.isEmpty)
  }

  func testEnrollmentErrorMapping() async throws {
    let challengeFailures: [(Int, String, RelayClientError)] = [
      (403, "enrollment_disabled", .enrollmentClosed),
      (503, "enrollment_not_configured", .enrollmentClosed),
      (429, "rate_limited", .rateLimited),
      (500, "internal_error", .httpError(500)),
    ]
    let registerFailures: [(Int, String, RelayClientError)] = [
      (401, "invalid_enroll_proof", .enrollmentRejected),
      (401, "invalid_challenge", .enrollmentRejected),
      (403, "device_limit_reached", .deviceLimitReached),
      (403, "enrollment_disabled", .enrollmentClosed),
      (503, "enrollment_not_configured", .enrollmentClosed),
      (429, "rate_limited", .rateLimited),
      (400, "invalid_request", .httpError(400)),
    ]

    let cases =
      challengeFailures.map { ("/v1/devices/challenge", $0) }
      + registerFailures.map { ("/v1/devices/register", $0) }
    for (failingPath, (status, code, expected)) in cases {
      let env = try await makeEnvironment(deviceId: nil)
      serve { request in
        if request.path == failingPath { return (status, #"{"error":"\#(code)"}"#) }
        return (200, Self.challengeReply)
      }
      await assertThrows(expected) {
        _ = try await env.client.ensureDeviceRegistered(enrollSecret: "s")
      }
      XCTAssertFalse(env.client.isDeviceRegistered())
    }
  }

  // MARK: - Bark Endpoints

  func testSaveBarkConfigSendsSignedPut() async throws {
    let env = try await makeEnvironment()
    serve { _ in (200, #"{"ok":true}"#) }

    try await env.client.saveBarkConfig(
      addressKey: "address-1",
      e2eeKey: "key-1",
      deliveryMode: .active
    )

    let request = try XCTUnwrap(requests.first)
    XCTAssertEqual(request.route, "PUT /v1/devices/me/bark")
    XCTAssertTrue(request.isSigned)
    XCTAssertEqual(
      request.json as? [String: String],
      ["address_key": "address-1", "e2ee_key": "key-1", "delivery_mode": "active"]
    )

    let failures: [(String, RelayClientError)] = [
      ("invalid_bark_config", .barkConfigRejected),
      ("invalid_json", .httpError(400)),
    ]
    for (code, expected) in failures {
      serve { _ in (400, #"{"error":"\#(code)"}"#) }
      await assertThrows(expected) {
        try await env.client.saveBarkConfig(
          addressKey: "address-1",
          e2eeKey: "key-1",
          deliveryMode: .passive
        )
      }
    }
  }

  func testClearBarkConfigSendsSignedDelete() async throws {
    let env = try await makeEnvironment()
    serve { _ in (200, #"{"ok":true}"#) }
    try await env.client.clearBarkConfig()
    XCTAssertEqual(requests.map(\.route), ["DELETE /v1/devices/me/bark"])
    XCTAssertEqual(requests.first?.isSigned, true)

    serve { _ in (503, #"{"error":"service_unavailable"}"#) }
    await assertThrows(.httpError(503)) {
      try await env.client.clearBarkConfig()
    }

    serve { _ in (401, #"{"error":"unknown_device"}"#) }
    try await env.client.clearBarkConfig()
    XCTAssertFalse(env.client.isDeviceRegistered())

    // Unregistered: nothing to clear and nothing sent.
    let sent = requests.count
    try await env.client.clearBarkConfig()
    XCTAssertEqual(requests.count, sent)
  }

  func testSendTestBarkPushMapsRelayErrors() async throws {
    let env = try await makeEnvironment()
    serve { _ in (200, #"{"ok":true}"#) }
    try await env.client.sendTestBarkPush()
    XCTAssertEqual(requests.map(\.route), ["POST /v1/devices/me/bark/test"])
    XCTAssertEqual(requests.first?.isSigned, true)

    let failures: [(Int, String, RelayClientError)] = [
      (400, "not_configured", .barkNotConfigured),
      (400, "not_connected", .barkNotConnected),
      (400, "invalid_config", .barkConfigRejected),
      (422, "invalid_device_token", .barkNeedsReconnect),
      (429, "rate_limited", .rateLimited),
      (502, "push_key_rejected", .pushKeyRejected),
      (502, "upstream_error", .httpError(502)),
      (504, "timeout", .httpError(504)),
    ]
    for (status, code, expected) in failures {
      serve { _ in (status, #"{"error":"\#(code)"}"#) }
      await assertThrows(expected) {
        try await env.client.sendTestBarkPush()
      }
    }
    XCTAssertTrue(env.client.isDeviceRegistered())
  }

  // MARK: - Unregistering & Removed Devices

  func testUnregisterDeviceClearsIdentityAndAccountPush() async throws {
    for (status, reply) in [(200, #"{"ok":true}"#), (401, #"{"error":"unknown_device"}"#)] {
      let env = try await makeEnvironment()
      let oldKey = try env.signer.publicKeyJWK()
      serve { _ in (status, reply) }

      try await env.client.unregisterDevice()

      XCTAssertEqual(requests.last?.route, "DELETE /v1/devices/me")
      XCTAssertEqual(requests.last?.isSigned, true)
      XCTAssertNil(try env.signer.loadDeviceId(), "status \(status)")
      XCTAssertNotEqual(try env.signer.publicKeyJWK(), oldKey, "status \(status)")
      let state = try await pushState(env)
      XCTAssertEqual(state, .disabled, "status \(status)")
    }
  }

  func testUnregisterDeviceKeepsIdentityOnOtherErrors() async throws {
    let failures: [(Int, String)] = [(401, "invalid_signature"), (503, "service_unavailable")]
    for (status, code) in failures {
      let env = try await makeEnvironment()
      serve { _ in (status, #"{"error":"\#(code)"}"#) }

      await assertThrows(.httpError(status)) {
        try await env.client.unregisterDevice()
      }

      XCTAssertEqual(try env.signer.loadDeviceId(), "dev-1")
      let state = try await pushState(env)
      XCTAssertEqual(state, .active)
      XCTAssertEqual(env.removals.withLock { $0 }, 0)
    }
  }

  func testUnregisterDeviceKeepsAnIdentityEnrolledWhileInFlight() async throws {
    let env = try await makeEnvironment()
    let signer = env.signer
    let key = try signer.publicKeyJWK()
    serve { _ in
      try? signer.saveEnrollment(DeviceEnrollment(deviceId: "dev-2", relayHost: Self.relayA))
      return (200, #"{"ok":true}"#)
    }

    try await env.client.unregisterDevice()

    XCTAssertEqual(try signer.loadDeviceId(), "dev-2")
    XCTAssertEqual(try signer.publicKeyJWK(), key)
    let state = try await pushState(env)
    XCTAssertEqual(state, .active)
  }

  func testUnknownDeviceCleansUpOnceWhicheverRequestSeesIt() async throws {
    let operations: [(String, @Sendable (RelayClient, Account) async throws -> Void)] = [
      (
        "save",
        { client, _ in
          try await client.saveBarkConfig(addressKey: "a", e2eeKey: "k", deliveryMode: .passive)
        }
      ),
      ("test", { client, _ in try await client.sendTestBarkPush() }),
      (
        "enable",
        { client, account in
          try await client.enablePushBadges(
            account: account,
            metadataAuthCode: "c",
            codeVerifier: "v",
            redirectURI: "https://\(Self.relayA)/oauth/google/worker"
          )
        }
      ),
      ("status", { client, _ in try await client.fetchAccountStatuses() }),
    ]

    for (name, operation) in operations {
      let env = try await makeEnvironment()
      serve { _ in (401, #"{"error":"unknown_device"}"#) }

      await assertThrows(.deviceNotRecognized) {
        try await operation(env.client, env.account)
      }

      XCTAssertEqual(env.removals.withLock { $0 }, 1, name)
      XCTAssertNil(try env.signer.loadDeviceId(), name)
      let state = try await pushState(env)
      XCTAssertEqual(state, .disabled, name)
    }
  }

  func testConcurrentUnknownDeviceRepliesCleanUpOnce() async throws {
    let env = try await makeEnvironment()
    serve { _ in (401, #"{"error":"unknown_device"}"#) }
    let client = env.client

    async let first: Void = client.sendTestBarkPush()
    async let second: Bool? = client.fetchAccountStatuses()
    _ = try? await first
    _ = try? await second

    XCTAssertEqual(env.removals.withLock { $0 }, 1)
  }

  func testLateUnknownDeviceReplyAfterReenrollmentKeepsNewIdentity() async throws {
    let env = try await makeEnvironment()
    let signer = env.signer
    serve { _ in
      // The device enrolls again while the old identity's request is still in flight.
      try? signer.saveEnrollment(DeviceEnrollment(deviceId: "dev-2", relayHost: Self.relayA))
      return (401, #"{"error":"unknown_device"}"#)
    }

    await assertThrows(.deviceNotRecognized) {
      try await env.client.sendTestBarkPush()
    }

    XCTAssertEqual(try env.signer.loadDeviceId(), "dev-2")
    XCTAssertEqual(env.removals.withLock { $0 }, 0)
    let state = try await pushState(env)
    XCTAssertEqual(state, .active)
  }

  func testDisablePushBadgesSucceedsOnRemovedDevice() async throws {
    let env = try await makeEnvironment()
    serve { _ in (401, #"{"error":"unknown_device"}"#) }

    try await env.client.disablePushBadges(accountId: env.account.id)

    let state = try await pushState(env)
    XCTAssertEqual(state, .disabled)
    XCTAssertEqual(env.removals.withLock { $0 }, 1)
  }

  func testDefaultDeviceRemovedHandlerTurnsPushOffWithNotice() async throws {
    let original = AppSettings.load()
    defer { original.save() }
    AppSettings(pushBadgesEnabled: true).save()

    let database = try MailDatabase.openInMemoryQueue()
    let signer = DeviceSigner(
      keyBacking: InMemoryDeviceKeyBacking(),
      keychainBacking: InMemoryKeychainBacking()
    )
    try signer.saveEnrollment(DeviceEnrollment(deviceId: "dev-1", relayHost: Self.relayA))
    let relay = try RelayAddress(Self.relayA)
    let client = RelayClient(
      relayAddressProvider: { relay },
      deviceSigner: signer,
      database: database,
      urlSession: makeSession()
    )
    serve { _ in (401, #"{"error":"unknown_device"}"#) }

    await assertThrows(.deviceNotRecognized) {
      try await client.sendTestBarkPush()
    }

    XCTAssertFalse(AppSettings.load().pushBadgesEnabled)
    XCTAssertEqual(AppSettings.load().pushNotice, .deviceRemoved)
  }

  // MARK: - Account Endpoints

  func testAccountEndpointsAndStatusReconciliation() async throws {
    let env = try await makeEnvironment()
    let account = env.account
    try await env.database.updatePushAuthState(accountId: account.id, pushAuthState: .disabled)

    serve { request in
      switch request.route {
      case "POST /v1/accounts":
        (
          200,
          #"{"accountId":"\#(account.id.uuidString)","providerSubject":"google-sub-42","normalizedEmail":"user@example.com"}"#
        )
      case "GET /v1/accounts/status":
        (
          200,
          #"{"accounts":[{"accountId":"\#(account.id.uuidString)","status":"reauth_required"}],"barkConfigured":true}"#
        )
      case "DELETE /v1/accounts/\(account.id.uuidString)":
        (200, #"{"ok":true}"#)
      default:
        (404, "{}")
      }
    }

    try await env.client.enablePushBadges(
      account: account,
      metadataAuthCode: "test-auth-code",
      codeVerifier: "test-verifier",
      redirectURI: "https://\(Self.relayA)/oauth/google/worker"
    )
    var state = try await pushState(env)
    XCTAssertEqual(state, .active)
    let enable = try XCTUnwrap(requests.first)
    XCTAssertEqual(
      enable.json as? [String: String],
      [
        "accountId": account.id.uuidString,
        "provider": "gmail",
        "expectedProviderSubject": "google-sub-42",
        "authCode": "test-auth-code",
        "codeVerifier": "test-verifier",
        "redirectUri": "https://\(Self.relayA)/oauth/google/worker",
      ]
    )

    let configured = try await env.client.fetchAccountStatuses()
    XCTAssertEqual(configured, true)
    state = try await pushState(env)
    XCTAssertEqual(state, .needsReauth)
    let authState = try await env.database.fetchAccounts().first?.authState
    XCTAssertEqual(authState, .active)

    try await env.client.disablePushBadges(accountId: account.id)
    state = try await pushState(env)
    XCTAssertEqual(state, .disabled)

    // A locally active account the relay no longer lists needs to consent again.
    try await env.database.updatePushAuthState(accountId: account.id, pushAuthState: .active)
    serve { _ in (200, #"{"accounts":[],"barkConfigured":false}"#) }
    let afterTeardown = try await env.client.fetchAccountStatuses()
    XCTAssertEqual(afterTeardown, false)
    state = try await pushState(env)
    XCTAssertEqual(state, .needsReauth)
  }

  func testAccountsDeletedOnThisPhoneAreRemovedFromTheRelay() async throws {
    let env = try await makeEnvironment()
    let known = env.account.id.uuidString
    let deleted = UUID().uuidString
    serve { request in
      guard request.route == "GET /v1/accounts/status" else { return (200, #"{"ok":true}"#) }
      return (
        200,
        #"{"accounts":[{"accountId":"\#(known)","status":"active"},{"accountId":"\#(deleted)","status":"active"}],"barkConfigured":true}"#
      )
    }

    _ = try await env.client.fetchAccountStatuses()
    await env.client.removeUnknownAccounts()

    let check = ["GET /v1/accounts/status", "DELETE /v1/accounts/\(deleted)"]
    XCTAssertEqual(requests.map(\.route), check + check)
    let state = try await pushState(env)
    XCTAssertEqual(state, .active)
  }

  func testFailedRemovalOfADeletedAccountDoesNotFailTheStatusCheck() async throws {
    let env = try await makeEnvironment()
    let deleted = UUID().uuidString
    serve { request in
      request.route == "GET /v1/accounts/status"
        ? (
          200,
          #"{"accounts":[{"accountId":"\#(deleted)","status":"active"}],"barkConfigured":true}"#
        ) : (503, "{}")
    }

    let configured = try await env.client.fetchAccountStatuses()

    XCTAssertEqual(configured, true)
    XCTAssertEqual(requests.last?.route, "DELETE /v1/accounts/\(deleted)")
  }

  func testFetchAccountStatusesSkipsWhenPushIsOffOrUnregistered() async throws {
    serve { _ in (500, "{}") }
    let pushOff = try await makeEnvironment(pushEnabled: false)
    let unregistered = try await makeEnvironment(deviceId: nil)

    let offResult = try await pushOff.client.fetchAccountStatuses()
    let unregisteredResult = try await unregistered.client.fetchAccountStatuses()

    XCTAssertNil(offResult)
    XCTAssertNil(unregisteredResult)
    XCTAssertTrue(requests.isEmpty)
  }

  // MARK: - Push Toggle Order

  private static let toggleAccounts = ["a", "b"].map { name in
    Account(
      provider: .gmail,
      providerSubject: name,
      email: "\(name)@example.com",
      displayName: name
    )
  }

  /// A toggle that records each step, failing those named in `failing` with the given status.
  private func makeToggle(
    log: OSAllocatedUnfairLock<[String]>,
    failing: [String: Int] = [:]
  ) -> PushBadgeToggle {
    let step: @Sendable (String) throws -> Void = { name in
      log.withLock { $0.append(name) }
      if let status = failing[name] { throw RelayClientError.httpError(status) }
    }
    return PushBadgeToggle(
      sendBarkConfig: { try step("send config") },
      clearBarkConfig: { try step("clear config") },
      enroll: { try step("enroll \($0.providerSubject)") },
      disenroll: { try step("remove \($0.providerSubject)") },
      setEnabled: { enabled in log.withLock { $0.append("enabled \(enabled)") } }
    )
  }

  func testTogglingPushOffThenOnSendsTheConfigBeforeAnyAccount() async throws {
    let log = OSAllocatedUnfairLock<[String]>(initialState: [])
    let toggle = makeToggle(log: log)

    try await toggle.disable(accounts: Self.toggleAccounts)
    try await toggle.enable(accounts: Self.toggleAccounts)

    XCTAssertEqual(
      log.withLock { $0 },
      [
        "clear config", "remove a", "remove b", "enabled false",
        "send config", "enroll a", "enroll b", "enabled true",
      ]
    )
  }

  func testTurningPushOffClearsTheConfigBeforeRemovingAccounts() async throws {
    let log = OSAllocatedUnfairLock<[String]>(initialState: [])

    // Clearing is best effort: the accounts are still removed when it fails.
    try await makeToggle(log: log, failing: ["clear config": 500])
      .disable(accounts: Self.toggleAccounts)

    XCTAssertEqual(
      log.withLock { $0 },
      ["clear config", "remove a", "remove b", "enabled false"]
    )
  }

  func testTurningPushOffFinishesAfterClearingAndRethrowsTheFirstError() async throws {
    let log = OSAllocatedUnfairLock<[String]>(initialState: [])
    let toggle = makeToggle(log: log, failing: ["remove a": 502, "remove b": 503])

    await assertThrows(.httpError(502)) {
      try await toggle.disable(accounts: Self.toggleAccounts)
    }

    XCTAssertEqual(
      log.withLock { $0 },
      ["clear config", "remove a", "remove b", "enabled false"]
    )
  }

  func testTurningPushOffStaysOnWhenClearingAndRemovingBothFail() async throws {
    let log = OSAllocatedUnfairLock<[String]>(initialState: [])
    let toggle = makeToggle(log: log, failing: ["clear config": 500, "remove a": 502])

    await assertThrows(.httpError(502)) {
      try await toggle.disable(accounts: Self.toggleAccounts)
    }

    XCTAssertEqual(log.withLock { $0 }, ["clear config", "remove a"])
  }

  func testFailedEnrollmentRollsBackAndRethrows() async throws {
    let log = OSAllocatedUnfairLock<[String]>(initialState: [])
    let toggle = makeToggle(log: log, failing: ["enroll b": 500])

    await assertThrows(.httpError(500)) {
      try await toggle.enable(accounts: Self.toggleAccounts)
    }

    XCTAssertEqual(
      log.withLock { $0 },
      [
        "send config", "enroll a", "enroll b",
        "clear config", "remove a", "remove b", "enabled false",
      ]
    )
  }

  func testFailedConfigSendEnrollsNothing() async throws {
    let log = OSAllocatedUnfairLock<[String]>(initialState: [])
    let toggle = makeToggle(log: log, failing: ["send config": 500])

    await assertThrows(.httpError(500)) {
      try await toggle.enable(accounts: Self.toggleAccounts)
    }

    XCTAssertEqual(log.withLock { $0 }, ["send config", "clear config", "enabled false"])
  }

  // MARK: - Error Text

  func testEveryErrorHasItsOwnReadableDescription() {
    let errors: [any Error] = [
      RelayClientError.invalidResponse,
      RelayClientError.httpError(500),
      RelayClientError.subjectMismatch,
      RelayClientError.registrationConflict,
      RelayClientError.enrollmentSecretRequired,
      RelayClientError.barkNotConfigured,
      RelayClientError.barkNotConnected,
      RelayClientError.barkNeedsReconnect,
      RelayClientError.deviceNotRecognized,
      RelayClientError.enrollmentRejected,
      RelayClientError.enrollmentClosed,
      RelayClientError.deviceLimitReached,
      RelayClientError.rateLimited,
      RelayClientError.pushKeyRejected,
      RelayClientError.barkConfigRejected,
      RelayClientError.relayNotConfigured,
      RelayClientError.relayUnreachable,
      RelayClientError.flowInProgress,
      RelayClientError.barkKeyBelongsToOtherRelay,
      RelayClientError.relayHostChanged,
      DeviceSignerError.keyGenerationFailed(-1),
      DeviceSignerError.keyExtractionFailed,
      DeviceSignerError.signingFailed,
      DeviceSignerError.deviceNotRegistered,
      DeviceSignerError.randomGenerationFailed,
      DeviceSignerError.invalidEnrollSecret,
      DeviceSignerError.invalidRelayHost,
      DeviceSignerError.relayHostMismatch,
    ]
    var descriptions: Set<String> = []
    for error in errors {
      let description = error.localizedDescription
      XCTAssertFalse(description.contains("MailSync"), "\(error): \(description)")
      XCTAssertTrue(description.hasSuffix("."), "\(error): \(description)")
      descriptions.insert(description)
    }
    XCTAssertEqual(descriptions.count, errors.count)
    XCTAssertEqual(
      RelayClientError.pushKeyRejected.localizedDescription,
      "Apple rejected the relay's push key. Update the key by following the setup guide."
    )
    XCTAssertEqual(
      RelayClientError.barkConfigRejected.localizedDescription,
      "The relay rejected the Bark settings. Check the encryption key, tap Save Bark Settings, then try again."
    )
    XCTAssertEqual(
      RelayClientError.relayUnreachable.localizedDescription,
      "No Rook relay answered at this address."
    )
  }

  // MARK: - Relay Isolation & Switching

  func testOldEnrollmentWithoutHostCountsAsNotEnrolledAndIsCleared() async throws {
    let legacyPayloads: [Data] = [
      Data("old-bare-device-id".utf8),
      Data(#"{"deviceId":"old-json-no-host"}"#.utf8),
      Data(#"{"deviceId":"old-json-empty-host","relayHost":""}"#.utf8),
    ]
    for payload in legacyPayloads {
      let env = try await makeEnvironment(deviceId: nil)
      let oldKey = try env.signer.publicKeyJWK()
      try env.keychain.write(
        payload,
        service: KeychainStore.defaultService,
        account: "rook.device_id.v1",
        accessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
        synchronizable: false
      )
      serve { _ in (500, "{}") }

      XCTAssertFalse(env.client.isDeviceRegistered())
      XCTAssertNil(try env.signer.loadEnrollment())
      XCTAssertNil(
        try env.keychain.read(service: KeychainStore.defaultService, account: "rook.device_id.v1")
      )
      XCTAssertNotEqual(try env.signer.publicKeyJWK(), oldKey)
      let statuses = try await env.client.fetchAccountStatuses()
      XCTAssertNil(statuses)
      XCTAssertTrue(requests.isEmpty, "Old enrollment without a host must never send any request")
    }
  }

  func testLockedKeychainDoesNotClearValidEnrollment() async throws {
    let env = try await makeEnvironment(deviceId: "dev-1", enrolledHost: Self.relayA)
    env.keychain.setLocked(true)

    XCTAssertThrowsError(try env.signer.loadEnrollment())

    env.keychain.setLocked(false)
    XCTAssertEqual(
      try env.signer.loadEnrollment(),
      DeviceEnrollment(deviceId: "dev-1", relayHost: Self.relayA)
    )
  }

  func testSignRequestRefusesDifferentRelayHost() throws {
    let signer = DeviceSigner(
      keyBacking: InMemoryDeviceKeyBacking(),
      keychainBacking: InMemoryKeychainBacking()
    )
    try signer.saveEnrollment(DeviceEnrollment(deviceId: "dev-1", relayHost: Self.relayA))

    var wrongHostReq = URLRequest(url: URL(string: "https://\(Self.relayB)/v1/devices/me")!)
    wrongHostReq.httpMethod = "DELETE"
    XCTAssertThrowsError(try signer.signRequest(wrongHostReq)) { error in
      XCTAssertEqual(error as? DeviceSignerError, .relayHostMismatch)
    }

    var httpReq = URLRequest(url: URL(string: "http://\(Self.relayA)/v1/devices/me")!)
    httpReq.httpMethod = "DELETE"
    XCTAssertThrowsError(try signer.signRequest(httpReq)) { error in
      XCTAssertEqual(error as? DeviceSignerError, .relayHostMismatch)
    }
  }

  func testEnrolledRequestsAlwaysGoToEnrolledHostEvenWhenSettingsChange() async throws {
    let env = try await makeEnvironment(
      deviceId: "dev-1",
      enrolledHost: Self.relayA,
      configuredHost: Self.relayB
    )
    serve { request in
      switch request.route {
      case "GET /v1/accounts/status":
        (200, #"{"accounts":[],"barkConfigured":true}"#)
      default:
        (200, #"{"ok":true}"#)
      }
    }

    try await env.client.saveBarkConfig(addressKey: "a", e2eeKey: "k", deliveryMode: .passive)
    try await env.client.sendTestBarkPush()
    _ = try await env.client.fetchAccountStatuses()
    try await env.client.unregisterDevice()

    XCTAssertFalse(requests.isEmpty)
    XCTAssertTrue(
      requests.allSatisfy { $0.host == Self.relayA },
      "Every enrolled request must go to \(Self.relayA), got: \(requests.map(\.host))"
    )
  }

  func testEnrollmentPinsHostWhenAddressChangesBetweenChallengeAndRegister() async throws {
    let env = try await makeEnvironment(
      deviceId: nil,
      configuredHost: Self.relayA
    )
    let configuredRelay = env.configuredRelay
    let relayB = try RelayAddress(Self.relayB)
    let challengeReached = expectation(description: "challenge reached")
    let allowChallengeReply = DispatchSemaphore(value: 0)

    let recorded = self.recorded
    RelayMockURLProtocol.requestHandler = { request, body in
      let entry = RecordedRequest(
        method: request.httpMethod ?? "GET",
        host: request.url?.host?.lowercased() ?? "",
        path: request.url?.path ?? "",
        body: body,
        isSigned: request.value(forHTTPHeaderField: "X-Signature") != nil
      )
      recorded.withLock { $0.append(entry) }

      if entry.path == "/v1/devices/challenge" {
        challengeReached.fulfill()
        // Wait while the test mutates settings and checks `hasActiveFlow`.
        allowChallengeReply.wait()
        let response = HTTPURLResponse(
          url: request.url!,
          statusCode: 200,
          httpVersion: nil,
          headerFields: ["Content-Type": "application/json"]
        )!
        return (response, Data(Self.challengeReply.utf8))
      }
      let response = HTTPURLResponse(
        url: request.url!,
        statusCode: 201,
        httpVersion: nil,
        headerFields: ["Content-Type": "application/json"]
      )!
      return (response, Data(#"{"device_id":"dev-pinned"}"#.utf8))
    }

    let enrollTask = Task {
      try await env.client.ensureDeviceRegistered(enrollSecret: "enroll-secret")
    }

    await fulfillment(of: [challengeReached], timeout: 5)
    // While the enrollment flow is paused between challenge and register:
    let flowActive = await env.client.hasActiveFlow
    XCTAssertTrue(flowActive, "Relay flow must be marked active while enrolling")
    await assertThrows(.flowInProgress) {
      try await env.client.unregisterDevice()
    }
    await assertThrows(.flowInProgress) {
      try await env.client.forgetDeviceLocally()
    }

    // Mutate the configured relay address mid-flow to relay B.
    configuredRelay.withLock { $0 = relayB }
    allowChallengeReply.signal()

    let deviceId = try await enrollTask.value
    XCTAssertEqual(deviceId, "dev-pinned")
    XCTAssertEqual(
      try env.signer.loadEnrollment(),
      DeviceEnrollment(deviceId: "dev-pinned", relayHost: Self.relayA)
    )
    XCTAssertEqual(requests.map(\.host), [Self.relayA, Self.relayA])
    let flowAfter = await env.client.hasActiveFlow
    XCTAssertFalse(flowAfter)
  }

  func testEnablePushBadgesRejectsRedirectURIForAnotherRelay() async throws {
    let env = try await makeEnvironment(deviceId: "dev-1", enrolledHost: Self.relayA)
    serve { _ in (200, "{}") }

    await assertThrows(.relayHostChanged) {
      try await env.client.enablePushBadges(
        account: env.account,
        metadataAuthCode: "code",
        codeVerifier: "verifier",
        redirectURI: "https://\(Self.relayB)/oauth/google/worker",
        expectedRelayHost: Self.relayA
      )
    }
    XCTAssertTrue(requests.isEmpty)
  }

  func testCheckHealthRequiresStatusOkAndNumericAPI() async throws {
    let env = try await makeEnvironment(deviceId: nil)

    serve { _ in (200, #"{"status":"ok","api":2}"#) }
    try await env.client.checkHealth(host: Self.relayB)
    XCTAssertEqual(requests.last?.host, Self.relayB)
    XCTAssertEqual(requests.last?.route, "GET /health")

    let invalidReplies: [(Int, String)] = [
      (200, #"{"status":"ok"}"#),
      (200, #"{"status":"ok","api":"2"}"#),
      (200, #"{"status":"ok","api":0}"#),
      (200, #"{"status":"degraded","api":2}"#),
      (301, ""),
      (302, ""),
      (307, ""),
      (404, #"{"error":"not_found"}"#),
      (500, #"{"status":"ok","api":2}"#),
      (200, "not-json"),
    ]
    for (status, body) in invalidReplies {
      serve { _ in (status, body) }
      await assertThrows(.relayUnreachable) {
        try await env.client.checkHealth(host: Self.relayB)
      }
    }

    // Cross-host 302 redirect with a Location header must be blocked and never followed.
    let relayA = Self.relayA
    let relayB = Self.relayB
    let redirectedHosts = OSAllocatedUnfairLock<[String]>(initialState: [])
    RelayMockURLProtocol.requestHandler = { request, _ in
      let host = request.url?.host ?? ""
      redirectedHosts.withLock { $0.append(host) }
      if host == relayB {
        let response = HTTPURLResponse(
          url: request.url!,
          statusCode: 302,
          httpVersion: nil,
          headerFields: ["Location": "https://\(relayA)/health"]
        )!
        return (response, Data())
      }
      let response = HTTPURLResponse(
        url: request.url!,
        statusCode: 200,
        httpVersion: nil,
        headerFields: ["Content-Type": "application/json"]
      )!
      return (response, Data(#"{"status":"ok","api":2}"#.utf8))
    }
    await assertThrows(.relayUnreachable) {
      try await env.client.checkHealth(host: Self.relayB)
    }
    XCTAssertEqual(redirectedHosts.withLock { $0 }, [relayB])

    // Network error maps to relayUnreachable.
    RelayMockURLProtocol.requestHandler = { _, _ in
      throw URLError(.cannotConnectToHost)
    }
    await assertThrows(.relayUnreachable) {
      try await env.client.checkHealth(host: Self.relayB)
    }
  }

  func testForgetDeviceLocallyClearsIdentityAndPushWithoutNetwork() async throws {
    let env = try await makeEnvironment(deviceId: "dev-1", enrolledHost: Self.relayA)
    let oldKey = try env.signer.publicKeyJWK()
    serve { _ in (500, "{}") }

    try await env.client.forgetDeviceLocally()

    XCTAssertTrue(requests.isEmpty, "Local forget must not contact the unreachable old relay")
    XCTAssertNil(try env.signer.loadEnrollment())
    XCTAssertNotEqual(try env.signer.publicKeyJWK(), oldKey)
    let state = try await pushState(env)
    XCTAssertEqual(state, .disabled)
  }

  func testUnknownDeviceThenAddressChangeRefusesOldBarkKeyOnFirstAndSecondSave() async throws {
    let env = try await makeEnvironment(
      deviceId: "dev-a",
      enrolledHost: Self.relayA,
      configuredHost: Self.relayA
    )
    let keychainStore = KeychainStore(backing: env.keychain, service: KeychainStore.defaultService)
    let oldAddressKey = try KeychainStore.generateBarkAddressKey()
    let oldE2EEKey = try KeychainStore.generateBarkE2EEKey()
    try keychainStore.saveBarkCredentials(
      BarkCredentials(addressKey: oldAddressKey, e2eeKey: oldE2EEKey, relayHost: Self.relayA)
    )

    // 1. Relay A answers unknown_device -> clears only device ID, Bark credentials remain.
    serve { _ in (401, #"{"error":"unknown_device"}"#) }
    await assertThrows(.deviceNotRecognized) {
      try await env.client.sendTestBarkPush()
    }
    XCTAssertNil(try env.signer.loadEnrollment())
    XCTAssertEqual(keychainStore.loadBarkCredentials()?.relayHost, Self.relayA)

    // 2. Address changes to relay B -> Bark credentials for relay A are purged and retired.
    env.configuredRelay.withLock { $0 = try? RelayAddress(Self.relayB) }
    let (loaded, purged) = keychainStore.loadOrPurgeBarkCredentials(
      forRelayHost: Self.relayB,
      canPurge: true
    )
    XCTAssertNil(loaded)
    XCTAssertEqual(purged?.e2eeKey, oldE2EEKey)
    XCTAssertEqual(purged?.relayHost, Self.relayA)
    if let purged {
      env.client.recordRetiredBarkKey(purged.e2eeKey, fromRelayHost: purged.relayHost)
    }

    // 3. Enroll on relay B.
    serve { request in
      switch request.path {
      case "/v1/devices/challenge":
        (200, Self.challengeReply)
      case "/v1/devices/register":
        (201, #"{"device_id":"dev-b"}"#)
      default:
        (200, #"{"ok":true}"#)
      }
    }
    _ = try await env.client.ensureDeviceRegistered(enrollSecret: "secret-b")
    XCTAssertEqual(env.client.enrolledRelayHost(), Self.relayB)

    // 4. First AND second save attempts with the old key are refused; relay B never receives it.
    let newAddressKey = try KeychainStore.generateBarkAddressKey()
    for attempt in 1...2 {
      await assertThrows(.barkKeyBelongsToOtherRelay) {
        try await env.client.saveBarkConfig(
          addressKey: newAddressKey,
          e2eeKey: oldE2EEKey,
          deliveryMode: .passive,
          expectedRelayHost: Self.relayB
        )
      }
      let barkPuts = requests.filter { $0.route == "PUT /v1/devices/me/bark" }
      XCTAssertTrue(barkPuts.isEmpty, "Attempt \(attempt) must not send old key to relay B")
    }

    // 5. A newly generated key succeeds on relay B.
    let freshKey = try KeychainStore.generateBarkE2EEKey()
    try await env.client.saveBarkConfig(
      addressKey: newAddressKey,
      e2eeKey: freshKey,
      deliveryMode: .passive,
      expectedRelayHost: Self.relayB
    )
    let barkPut = try XCTUnwrap(requests.last)
    XCTAssertEqual(barkPut.host, Self.relayB)
    XCTAssertEqual(barkPut.route, "PUT /v1/devices/me/bark")
    XCTAssertEqual(barkPut.json["e2ee_key"] as? String, freshKey)
  }

  func testDeviceSignerRejectsInvalidEnrollmentAndClearsUnnormalizedHost() throws {
    let keychain = InMemoryKeychainBacking()
    let signer = DeviceSigner(
      keyBacking: InMemoryDeviceKeyBacking(),
      keychainBacking: keychain
    )

    XCTAssertThrowsError(
      try signer.saveEnrollment(DeviceEnrollment(deviceId: "", relayHost: Self.relayA))
    ) { error in
      XCTAssertEqual(error as? DeviceSignerError, .invalidRelayHost)
    }
    XCTAssertThrowsError(
      try signer.saveEnrollment(DeviceEnrollment(deviceId: "dev-1", relayHost: "not a host"))
    ) { error in
      XCTAssertEqual(error as? DeviceSignerError, .invalidRelayHost)
    }
    XCTAssertThrowsError(
      try signer.saveEnrollment(
        DeviceEnrollment(deviceId: "dev-1", relayHost: "relay.example.com")
      )
    ) { error in
      XCTAssertEqual(error as? DeviceSignerError, .invalidRelayHost)
    }

    // Valid uppercase host is normalized to lowercase on save.
    try signer.saveEnrollment(
      DeviceEnrollment(deviceId: "dev-1", relayHost: "RELAY-A.ROOK.TEST")
    )
    XCTAssertEqual(try signer.loadEnrollment()?.relayHost, Self.relayA)

    // Stored record with uppercase (unnormalized) relayHost or empty deviceId is cleared as invalid.
    let invalidStoredRecords = [
      Data(#"{"deviceId":"dev-1","relayHost":"RELAY-A.ROOK.TEST"}"#.utf8),
      Data(#"{"deviceId":"","relayHost":"relay-a.rook.test"}"#.utf8),
    ]
    for payload in invalidStoredRecords {
      try keychain.write(
        payload,
        service: KeychainStore.defaultService,
        account: "rook.device_id.v1",
        accessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
        synchronizable: false
      )
      XCTAssertNil(try signer.loadEnrollment())
      XCTAssertNil(
        try keychain.read(
          service: KeychainStore.defaultService,
          account: "rook.device_id.v1"
        )
      )
    }
  }

  func testConcurrentEnsureDeviceRegisteredRejectsDifferentPinnedHost() async throws {
    let env = try await makeEnvironment(deviceId: nil, configuredHost: Self.relayA)
    let relayA = Self.relayA
    let relayB = Self.relayB
    let challengeEntered = expectation(description: "first registration entered challenge")
    let allowChallenge = DispatchSemaphore(value: 0)
    let challengeReply = Self.challengeReply

    RelayMockURLProtocol.requestHandler = { request, body in
      let host = request.url?.host ?? ""
      let path = request.url?.path ?? ""
      if path == "/v1/devices/challenge" {
        challengeEntered.fulfill()
        allowChallenge.wait()
        let response = HTTPURLResponse(
          url: request.url!,
          statusCode: 200,
          httpVersion: nil,
          headerFields: nil
        )!
        return (response, Data(challengeReply.utf8))
      }
      XCTAssertEqual(host, relayA)
      let response = HTTPURLResponse(
        url: request.url!,
        statusCode: 201,
        httpVersion: nil,
        headerFields: nil
      )!
      return (response, Data(#"{"device_id":"dev-a"}"#.utf8))
    }

    let first = Task {
      try await env.client.ensureDeviceRegistered(enrollSecret: "secret-a", pinnedHost: relayA)
    }
    await fulfillment(of: [challengeEntered], timeout: 5)

    await assertThrows(.relayHostChanged) {
      _ = try await env.client.ensureDeviceRegistered(enrollSecret: "secret-b", pinnedHost: relayB)
    }

    allowChallenge.signal()
    let deviceId = try await first.value
    XCTAssertEqual(deviceId, "dev-a")
  }

  func testUnregisterDeviceBlocksConcurrentFlowsWhileInFlight() async throws {
    let env = try await makeEnvironment(deviceId: "dev-1", enrolledHost: Self.relayA)
    let deleteEntered = expectation(description: "unregister DELETE entered")
    let allowDelete = DispatchSemaphore(value: 0)

    RelayMockURLProtocol.requestHandler = { request, _ in
      if request.httpMethod == "DELETE", request.url?.path == "/v1/devices/me" {
        deleteEntered.fulfill()
        allowDelete.wait()
      }
      let response = HTTPURLResponse(
        url: request.url!,
        statusCode: 200,
        httpVersion: nil,
        headerFields: nil
      )!
      return (response, Data(#"{"ok":true}"#.utf8))
    }

    let unregisterTask = Task {
      try await env.client.unregisterDevice()
    }
    await fulfillment(of: [deleteEntered], timeout: 5)

    let flowRunning = await env.client.hasActiveFlow
    XCTAssertTrue(flowRunning)
    await assertThrows(.flowInProgress) {
      _ = try await env.client.withActiveFlow { host in host }
    }

    allowDelete.signal()
    try await unregisterTask.value
    let flowStillRunning = await env.client.hasActiveFlow
    XCTAssertFalse(flowStillRunning)
    XCTAssertNil(try env.signer.loadEnrollment())
  }
}
