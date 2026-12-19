import CryptoKit
import Foundation
import MailCore
import MailProviders
import MailStore
import Testing
import os

@testable import MailSync

final class MockAppAttestBacking: AppAttestBacking, @unchecked Sendable {
  private let lock = NSLock()
  var capturedChallenges: [String] = []
  var capturedCanonicalJWKs: [String] = []
  var rotateFlags: [Bool] = []
  private var counter = 0

  func attest(
    challenge: String,
    canonicalPublicKeyJwk: String,
    forceRotateKey: Bool
  ) async throws -> AppAttestPayload {
    let idx = lock.withLock {
      capturedChallenges.append(challenge)
      capturedCanonicalJWKs.append(canonicalPublicKeyJwk)
      rotateFlags.append(forceRotateKey)
      counter += 1
      return counter
    }
    let clientDataHash = Data("\(challenge)|\(canonicalPublicKeyJwk)".utf8).sha256Data()
    return AppAttestPayload(
      keyId: "attest-key-\(idx)",
      attestation: clientDataHash.base64EncodedString()
    )
  }
}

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

@Suite("DeviceSigner & RelayClient Tests", .serialized)
struct RelayClientTests {
  private func makeSession() -> URLSession {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [RelayMockURLProtocol.self]
    return URLSession(
      configuration: config,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    )
  }

  @Test("RFC 7638 canonicalPublicKeyJwk and P-256 IEEE P1363 signature verification")
  func testCanonicalJWKAndP256Signature() throws {
    let privateKey = P256.Signing.PrivateKey()
    let keyBacking = InMemoryDeviceKeyBacking(privateKey: privateKey)
    let keychain = InMemoryKeychainBacking()
    let fixedNow = Date(timeIntervalSince1970: 1_700_000_123)

    let signer = DeviceSigner(
      keyBacking: keyBacking,
      appAttestBacking: MockAppAttestBacking(),
      keychainBacking: keychain,
      now: { fixedNow }
    )
    try signer.saveDeviceId("device-uuid-123")

    let canonicalJWK = try signer.canonicalPublicKeyJwk()
    #expect(canonicalJWK.hasPrefix(#"{"crv":"P-256","kty":"EC","x":""#))
    #expect(!canonicalJWK.contains(" "))

    let body = Data(#"{"apns_token":"abcd"}"#.utf8)
    var req = URLRequest(
      url: URL(string: "https://relay.example.com/v1/devices/me/apns-token?ignored=1")!
    )
    req.httpMethod = "POST"
    let signed = try signer.signRequest(req, bodyData: body)

    let deviceId = try #require(signed.value(forHTTPHeaderField: "X-Device-Id"))
    let timestamp = try #require(signed.value(forHTTPHeaderField: "X-Timestamp"))
    let nonce = try #require(signed.value(forHTTPHeaderField: "X-Nonce"))
    let sigB64Url = try #require(signed.value(forHTTPHeaderField: "X-Signature"))

    #expect(deviceId == "device-uuid-123")
    #expect(timestamp == "1700000123")
    #expect(nonce.count == 32)

    let sigBytes = try #require(Data(base64URLEncoded: sigB64Url))
    #expect(sigBytes.count == 64)

    let canonicalMessage = [
      "POST",
      "/v1/devices/me/apns-token",
      deviceId,
      body.sha256Hex(),
      timestamp,
      nonce,
    ].joined(separator: "\n")

    let signature = try P256.Signing.ECDSASignature(rawRepresentation: sigBytes)
    #expect(privateKey.publicKey.isValidSignature(signature, for: Data(canonicalMessage.utf8)))
  }

  @Test("signRequest hashes request.httpBody when bodyData defaults to empty")
  func testSignRequestHashesRequestHTTPBodyWhenBodyDataEmpty() throws {
    let privateKey = P256.Signing.PrivateKey()
    let keyBacking = InMemoryDeviceKeyBacking(privateKey: privateKey)
    let keychain = InMemoryKeychainBacking()
    let fixedNow = Date(timeIntervalSince1970: 1_700_000_456)

    let signer = DeviceSigner(
      keyBacking: keyBacking,
      appAttestBacking: MockAppAttestBacking(),
      keychainBacking: keychain,
      now: { fixedNow }
    )
    try signer.saveDeviceId("device-uuid-httpbody")

    let body = Data(#"{"accountId":"acc-1"}"#.utf8)
    var req = URLRequest(url: URL(string: "https://relay.example.com/v1/accounts")!)
    req.httpMethod = "POST"
    req.httpBody = body

    let signed = try signer.signRequest(req)
    #expect(signed.httpBody == body)

    let timestamp = try #require(signed.value(forHTTPHeaderField: "X-Timestamp"))
    let nonce = try #require(signed.value(forHTTPHeaderField: "X-Nonce"))
    let sigB64Url = try #require(signed.value(forHTTPHeaderField: "X-Signature"))
    let sigBytes = try #require(Data(base64URLEncoded: sigB64Url))

    let canonicalMessage = [
      "POST",
      "/v1/accounts",
      "device-uuid-httpbody",
      body.sha256Hex(),
      timestamp,
      nonce,
    ].joined(separator: "\n")

    let signature = try P256.Signing.ECDSASignature(rawRepresentation: sigBytes)
    #expect(privateKey.publicKey.isValidSignature(signature, for: Data(canonicalMessage.utf8)))
  }

  @Test("ensureDeviceRegistered retries on 409, persists deviceId, and gates APNs flush")
  func testRegistration409RetryAndAPNsGating() async throws {
    let db = try MailDatabase.openInMemoryQueue()
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("RelayTests-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let bodyStore = try BodyDiskStore(rootURL: tempDir)

    let outbox = OutboxProcessor(
      database: db,
      bodyDiskStore: bodyStore,
      providers: [:],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let syncEngine = SyncEngine(
      database: db,
      bodyDiskStore: bodyStore,
      providers: [:],
      outboxProcessor: outbox
    )

    let attestBacking = MockAppAttestBacking()
    let signer = DeviceSigner(
      keyBacking: InMemoryDeviceKeyBacking(),
      appAttestBacking: attestBacking,
      keychainBacking: InMemoryKeychainBacking()
    )

    let pushEnabled = OSAllocatedUnfairLock<Bool>(initialState: false)

    let client = RelayClient(
      baseURL: URL(string: "https://relay.example.com")!,
      deviceSigner: signer,
      database: db,
      syncEngine: syncEngine,
      urlSession: makeSession(),
      settingsProvider: {
        let enabled = pushEnabled.withLock { $0 }
        return AppSettings(pushBadgesEnabled: enabled)
      }
    )

    struct MockCounters: Sendable {
      var registerAttempts = 0
      var apnsPutCount = 0
      var recordedPaths: [String] = []
      var capturedKeyIds: [String] = []
      var capturedJWKs: [[String: String]] = []
    }
    let counters = OSAllocatedUnfairLock<MockCounters>(initialState: MockCounters())

    RelayMockURLProtocol.requestHandler = { req, body in
      let path = req.url?.path ?? ""
      counters.withLock { $0.recordedPaths.append("\(req.httpMethod ?? "GET") \(path)") }

      if path == "/v1/devices/challenge" {
        let json = #"{"challenge":"chal-1","expiresAt":1700000300}"#
        let resp = HTTPURLResponse(
          url: req.url!,
          statusCode: 200,
          httpVersion: nil,
          headerFields: nil
        )!
        return (resp, Data(json.utf8))
      }

      if path == "/v1/devices/register" {
        let bodyObj = try JSONSerialization.jsonObject(with: body ?? Data()) as? [String: Any]
        #expect(bodyObj?["apns_token"] == nil)

        let keyId = bodyObj?["key_id"] as? String ?? ""
        let jwk = bodyObj?["device_public_key_jwk"] as? [String: String] ?? [:]

        let attempt = counters.withLock { state in
          state.registerAttempts += 1
          state.capturedKeyIds.append(keyId)
          state.capturedJWKs.append(jwk)
          return state.registerAttempts
        }
        if attempt == 1 {
          let resp = HTTPURLResponse(
            url: req.url!,
            statusCode: 409,
            httpVersion: nil,
            headerFields: nil
          )!
          return (resp, Data(#"{"error":"key_already_registered"}"#.utf8))
        }
        let resp = HTTPURLResponse(
          url: req.url!,
          statusCode: 201,
          httpVersion: nil,
          headerFields: nil
        )!
        return (resp, Data(#"{"deviceId":"srv-dev-99"}"#.utf8))
      }

      if path == "/v1/devices/me/apns-token" {
        let bodyObj = try JSONSerialization.jsonObject(with: body ?? Data()) as? [String: Any]
        #expect(bodyObj?["apns_token"] as? String == "01020304")
        counters.withLock { $0.apnsPutCount += 1 }
        let resp = HTTPURLResponse(
          url: req.url!,
          statusCode: 200,
          httpVersion: nil,
          headerFields: nil
        )!
        return (resp, Data(#"{"ok":true}"#.utf8))
      }

      let resp = HTTPURLResponse(
        url: req.url!,
        statusCode: 404,
        httpVersion: nil,
        headerFields: nil
      )!
      return (resp, Data())
    }

    // Token arrives while pushBadgesEnabled == false -> must NOT contact Worker.
    try await client.updateAPNsToken(Data([0x01, 0x02, 0x03, 0x04]))
    #expect(counters.withLock { $0.apnsPutCount } == 0)

    // Register device -> 409 triggers rotate + retry of BOTH App Attest key_id and P-256 JWK.
    let deviceId = try await client.ensureDeviceRegistered()
    #expect(deviceId == "srv-dev-99")
    #expect(try signer.loadDeviceId() == "srv-dev-99")
    #expect(attestBacking.rotateFlags == [false, true])
    let captured = counters.withLock { ($0.capturedKeyIds, $0.capturedJWKs) }
    #expect(captured.0.count == 2)
    #expect(captured.0[0] != captured.0[1])
    #expect(captured.1.count == 2)
    #expect(captured.1[0] != captured.1[1])

    // Commit pushBadgesEnabled = true -> flushPendingAPNsTokenIfNeeded sends PUT.
    pushEnabled.withLock { $0 = true }
    try await client.flushPendingAPNsTokenIfNeeded()
    #expect(counters.withLock { $0.apnsPutCount } == 1)
  }

  @Test("Account push registration, status polling, disable, and foreground accountHash routing")
  func testAccountEndpointsAndPushHintRouting() async throws {
    let db = try MailDatabase.openInMemoryQueue()
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("RelayAcctTests-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let bodyStore = try BodyDiskStore(rootURL: tempDir)

    let account = Account(
      provider: .gmail,
      providerSubject: "google-sub-42",
      email: "user@example.com",
      displayName: "User"
    )
    try await db.upsertAccount(account)

    let provider = MockSyncMailProvider(kind: .gmail)
    provider.initialSyncHandler = { _ in
      InitialSyncResult(
        messages: [],
        attachments: [],
        cursors: [SyncCursor(accountId: account.id, scope: "gmail_history", cursor: "h-push")],
        inboxUnreadCount: 0
      )
    }

    let outbox = OutboxProcessor(
      database: db,
      bodyDiskStore: bodyStore,
      providers: [.gmail: provider],
      networkMonitor: MockNetworkMonitor(connected: true)
    )
    let syncEngine = SyncEngine(
      database: db,
      bodyDiskStore: bodyStore,
      providers: [.gmail: provider],
      outboxProcessor: outbox
    )

    let signer = DeviceSigner(
      keyBacking: InMemoryDeviceKeyBacking(),
      appAttestBacking: MockAppAttestBacking(),
      keychainBacking: InMemoryKeychainBacking()
    )
    try signer.saveDeviceId("dev-1")

    let clock = MutableTestClock()
    let client = RelayClient(
      baseURL: URL(string: "https://relay.example.com")!,
      deviceSigner: signer,
      database: db,
      syncEngine: syncEngine,
      urlSession: makeSession(),
      settingsProvider: { AppSettings(pushBadgesEnabled: true) },
      hintDeduplicationWindow: 5.0,
      now: { clock.now }
    )

    RelayMockURLProtocol.requestHandler = { req, body in
      let path = req.url?.path ?? ""
      if path == "/v1/accounts", req.httpMethod == "POST" {
        let obj = try JSONSerialization.jsonObject(with: body ?? Data()) as? [String: Any]
        #expect(obj?["accountId"] as? String == account.id.uuidString)
        #expect(obj?["provider"] as? String == "gmail")
        #expect(obj?["expectedProviderSubject"] as? String == "google-sub-42")
        #expect(obj?["authCode"] as? String == "test-auth-code")
        #expect(obj?["codeVerifier"] as? String == "test-verifier")
        #expect(obj?["redirectUri"] as? String == "https://relay.example.com/oauth/google/worker")

        let resp = HTTPURLResponse(
          url: req.url!,
          statusCode: 200,
          httpVersion: nil,
          headerFields: nil
        )!
        let json = """
          {"accountId":"\(account.id.uuidString)","providerSubject":"google-sub-42","normalizedEmail":"user@example.com"}
          """
        return (resp, Data(json.utf8))
      }

      if path == "/v1/accounts/status", req.httpMethod == "GET" {
        let resp = HTTPURLResponse(
          url: req.url!,
          statusCode: 200,
          httpVersion: nil,
          headerFields: nil
        )!
        let json = """
          {"accounts":[{"accountId":"\(account.id.uuidString)","status":"reauth_required"}]}
          """
        return (resp, Data(json.utf8))
      }

      if path == "/v1/accounts/\(account.id.uuidString)", req.httpMethod == "DELETE" {
        let resp = HTTPURLResponse(
          url: req.url!,
          statusCode: 200,
          httpVersion: nil,
          headerFields: nil
        )!
        return (resp, Data(#"{"ok":true}"#.utf8))
      }

      let resp = HTTPURLResponse(
        url: req.url!,
        statusCode: 404,
        httpVersion: nil,
        headerFields: nil
      )!
      return (resp, Data())
    }

    try await client.enablePushBadges(
      account: account,
      metadataAuthCode: "test-auth-code",
      codeVerifier: "test-verifier",
      redirectURI: "https://relay.example.com/oauth/google/worker"
    )
    var updated = try await db.writer.read { db in
      try MailDatabase.fetchAccount(id: account.id, in: db)
    }
    #expect(updated?.pushAuthState == .active)

    try await client.fetchAccountStatuses()
    updated = try await db.writer.read { db in
      try MailDatabase.fetchAccount(id: account.id, in: db)
    }
    #expect(updated?.pushAuthState == .needsReauth)
    #expect(updated?.authState == .active)

    // Foreground push hint with matching accountHash triggers single deduplicated sync.
    let expectedHash = Account.computeAccountHash(
      provider: .gmail,
      providerSubject: "google-sub-42"
    )
    await client.handleForegroundPushHint(accountHash: expectedHash)
    await client.handleForegroundPushHint(accountHash: expectedHash)

    let cursor = try await db.writer.read { db in
      try MailDatabase.fetchCursor(accountId: account.id, scope: "gmail_history", in: db)
    }
    #expect(cursor?.cursor == "h-push")

    try await client.disablePushBadges(accountId: account.id)
    updated = try await db.writer.read { db in
      try MailDatabase.fetchAccount(id: account.id, in: db)
    }
    #expect(updated?.pushAuthState == .disabled)
  }
}
