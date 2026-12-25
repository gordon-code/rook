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
  let database: MailDatabase
  let account: Account
  let removals: OSAllocatedUnfairLock<Int>
}

final class RelayClientTests: XCTestCase {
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

    let signer = DeviceSigner(
      keyBacking: InMemoryDeviceKeyBacking(),
      keychainBacking: InMemoryKeychainBacking()
    )
    if let deviceId {
      try signer.saveDeviceId(deviceId)
    }

    let removals = OSAllocatedUnfairLock<Int>(initialState: 0)
    let client = RelayClient(
      baseURL: URL(string: "https://relay.example.com")!,
      deviceSigner: signer,
      database: database,
      urlSession: makeSession(),
      settingsProvider: { AppSettings(pushBadgesEnabled: pushEnabled) },
      onDeviceRemoved: { removals.withLock { $0 += 1 } }
    )
    return RelayEnvironment(
      client: client,
      signer: signer,
      database: database,
      account: account,
      removals: removals
    )
  }

  /// Records every request and answers with whatever `respond` returns.
  private func serve(_ respond: @escaping (RecordedRequest) -> (Int, String)) {
    let recorded = self.recorded
    RelayMockURLProtocol.requestHandler = { request, body in
      let entry = RecordedRequest(
        method: request.httpMethod ?? "GET",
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
    try signer.saveDeviceId("device-uuid-123")

    let canonicalJWK = try signer.canonicalPublicKeyJwk()
    XCTAssertTrue(canonicalJWK.hasPrefix(#"{"crv":"P-256","kty":"EC","x":""#))
    XCTAssertFalse(canonicalJWK.contains(" "))

    let body = Data(#"{"address_key":"abcd"}"#.utf8)
    var req = URLRequest(
      url: URL(string: "https://relay.example.com/v1/devices/me/bark?ignored=1")!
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
    try signer.saveDeviceId("device-uuid-httpbody")

    let body = Data(#"{"accountId":"acc-1"}"#.utf8)
    var req = URLRequest(url: URL(string: "https://relay.example.com/v1/accounts")!)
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
    try signer.saveDeviceId("dev-1")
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
      try? signer.saveDeviceId("dev-2")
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
            redirectURI: "r"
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
      try? signer.saveDeviceId("dev-2")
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
    try signer.saveDeviceId("dev-1")
    let client = RelayClient(
      baseURL: URL(string: "https://relay.example.com")!,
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
      redirectURI: "https://relay.example.com/oauth/google/worker"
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
        "redirectUri": "https://relay.example.com/oauth/google/worker",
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
      DeviceSignerError.keyGenerationFailed(-1),
      DeviceSignerError.keyExtractionFailed,
      DeviceSignerError.signingFailed,
      DeviceSignerError.deviceNotRegistered,
      DeviceSignerError.randomGenerationFailed,
      DeviceSignerError.invalidEnrollSecret,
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
  }
}
