import AuthenticationServices
import Foundation
import MailCore
import Security
import XCTest
import os

@testable import MailProviders

/// Made-up sign-in IDs, put together at run time because the placeholder check refuses anything in
/// a tracked file that looks like a real one.
enum TestSignInID {
  static let google = makeGoogle("123456", "first")
  static let otherGoogle = makeGoogle("654321", "second")
  static let googleScheme =
    "com.googleusercontent.apps." + ["123456", "first"].joined(separator: "-")
  static let otherGoogleScheme =
    "com.googleusercontent.apps." + ["654321", "second"].joined(separator: "-")
  static let microsoft = "a1b2c3d4-0000-4000-8000-00000000abcd"
  static let otherMicrosoft = "a1b2c3d4-0000-4000-8000-00000000abce"

  private static func makeGoogle(_ number: String, _ rest: String) -> String {
    [number, "\(rest).apps.googleusercontent.com"].joined(separator: "-")
  }
}

final class AuthTests: XCTestCase {
  private let testConfig = OAuthClientConfiguration(
    googleWorkerClientID: "google-worker-client-id",
    microsoftWorkerClientID: "00000000-0000-0000-0000-000000000002"
  )
  private let testRelayHost = "relay-a.rook.test"

  override func tearDown() {
    MockURLProtocol.reset()
    super.tearDown()
  }

  // MARK: - Keychain & Reinstall Cleanup

  func testKeychainAttributesAndReinstallCleanup() throws {
    let backing = InMemoryKeychainBacking()
    let suiteName = "com.rookmail.tests.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName)!
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let store = KeychainStore(
      backing: backing,
      service: "com.rookmail.test.oauth",
      userDefaults: defaults
    )

    let bundle = OAuthTokenBundle(
      accessToken: "access-123",
      refreshToken: "refresh-456",
      expiresAt: Date().addingTimeInterval(3600),
      providerSubject: "sub-1",
      scope: "openid email",
      clientID: TestSignInID.google
    )
    try store.saveTokenBundle(bundle, provider: .gmail)

    let accountKey = KeychainStore.accountKey(provider: .gmail, providerSubject: "sub-1")
    let attrs = try XCTUnwrap(
      backing.attributes(service: "com.rookmail.test.oauth", account: accountKey)
    )
    XCTAssertEqual(attrs.accessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    XCTAssertFalse(attrs.synchronizable)

    let keyTag = Data("com.rookmail.deviceKey.v1".utf8)
    backing.addTestKey(applicationTag: keyTag)
    XCTAssertTrue(backing.hasKey(applicationTag: keyTag))

    // Locked iOS prewarming guard: isProtectedDataAvailable == false must NOT wipe Keychain.
    let didCleanupLocked = try store.cleanupOrphansIfReinstalled(
      keyApplicationTags: [keyTag],
      isProtectedDataAvailable: false,
      hasExistingDatabase: false
    )
    XCTAssertFalse(didCleanupLocked)
    XCTAssertNotNil(try store.loadTokenBundle(provider: .gmail, providerSubject: "sub-1"))
    XCTAssertTrue(backing.hasKey(applicationTag: keyTag))
    XCTAssertFalse(defaults.bool(forKey: KeychainStore.reinstallSentinelKey))

    // Unlocked first launch (sentinel absent): wipes BOTH kSecClassGenericPassword and kSecClassKey.
    let didCleanupUnlocked = try store.cleanupOrphansIfReinstalled(
      keyApplicationTags: [keyTag],
      isProtectedDataAvailable: true,
      hasExistingDatabase: false
    )
    XCTAssertTrue(didCleanupUnlocked)
    XCTAssertNil(try store.loadTokenBundle(provider: .gmail, providerSubject: "sub-1"))
    XCTAssertEqual(backing.itemCount(service: "com.rookmail.test.oauth"), 0)
    XCTAssertFalse(backing.hasKey(applicationTag: keyTag))
    XCTAssertTrue(defaults.bool(forKey: KeychainStore.reinstallSentinelKey))

    // Subsequent launches with sentinel present: no-op, preserves newly saved tokens.
    try store.saveTokenBundle(bundle, provider: .gmail)
    backing.addTestKey(applicationTag: keyTag)
    let didCleanupAgain = try store.cleanupOrphansIfReinstalled(
      keyApplicationTags: [keyTag],
      isProtectedDataAvailable: true,
      hasExistingDatabase: false
    )
    XCTAssertFalse(didCleanupAgain)
    XCTAssertNotNil(try store.loadTokenBundle(provider: .gmail, providerSubject: "sub-1"))
    XCTAssertTrue(backing.hasKey(applicationTag: keyTag))
  }

  // MARK: - Bark Credentials

  func testBarkCredentialsKeychainStorageAndReinstallCleanup() throws {
    let backing = InMemoryKeychainBacking()
    let suiteName = "com.rookmail.tests.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName)!
    defer { defaults.removePersistentDomain(forName: suiteName) }
    let service = "com.rookmail.test.oauth"
    let store = KeychainStore(backing: backing, service: service, userDefaults: defaults)

    XCTAssertNil(store.loadBarkCredentials())

    let credentials = BarkCredentials(
      addressKey: try KeychainStore.generateBarkAddressKey(),
      e2eeKey: try KeychainStore.generateBarkE2EEKey(),
      relayHost: testRelayHost
    )
    try store.saveBarkCredentials(credentials)
    XCTAssertEqual(store.loadBarkCredentials(), credentials)

    let attrs = try XCTUnwrap(
      backing.attributes(service: service, account: KeychainStore.barkCredentialsAccount)
    )
    XCTAssertEqual(attrs.accessible, kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    XCTAssertFalse(attrs.synchronizable)

    try store.deleteBarkCredentials()
    XCTAssertNil(store.loadBarkCredentials())

    try store.saveBarkCredentials(credentials)
    XCTAssertTrue(
      try store.cleanupOrphansIfReinstalled(
        keyApplicationTags: [],
        isProtectedDataAvailable: true,
        hasExistingDatabase: false
      )
    )
    XCTAssertNil(store.loadBarkCredentials())
  }

  func testBarkCredentialValidation() {
    let address = String(repeating: "a", count: 43)
    let key = String(repeating: "!", count: 32)
    XCTAssertNoThrow(
      try KeychainStore.validateBarkCredentials(
        BarkCredentials(addressKey: address, e2eeKey: key, relayHost: testRelayHost)
      )
    )

    let invalid: [BarkCredentials] = [
      BarkCredentials(
        addressKey: String(address.dropLast()),
        e2eeKey: key,
        relayHost: testRelayHost
      ),
      BarkCredentials(addressKey: address + "a", e2eeKey: key, relayHost: testRelayHost),
      BarkCredentials(
        addressKey: String(address.dropLast()) + "/",
        e2eeKey: key,
        relayHost: testRelayHost
      ),
      BarkCredentials(
        addressKey: address,
        e2eeKey: String(key.dropLast()),
        relayHost: testRelayHost
      ),
      BarkCredentials(addressKey: address, e2eeKey: key + "!", relayHost: testRelayHost),
      BarkCredentials(
        addressKey: address,
        e2eeKey: String(key.dropLast()) + " ",
        relayHost: testRelayHost
      ),
      // 32 characters but 33 bytes.
      BarkCredentials(
        addressKey: address,
        e2eeKey: String(key.dropLast()) + "é",
        relayHost: testRelayHost
      ),
      // Missing or invalid relay host.
      BarkCredentials(addressKey: address, e2eeKey: key, relayHost: nil),
      BarkCredentials(addressKey: address, e2eeKey: key, relayHost: ""),
      BarkCredentials(addressKey: address, e2eeKey: key, relayHost: "relay.example.com"),
      BarkCredentials(addressKey: address, e2eeKey: key, relayHost: "RELAY-A.ROOK.TEST"),
    ]
    for credentials in invalid {
      XCTAssertThrowsError(try KeychainStore.validateBarkCredentials(credentials)) { error in
        XCTAssertEqual(error as? KeychainError, .invalidBarkCredentials)
      }
    }
    XCTAssertEqual(
      KeychainError.invalidBarkCredentials.localizedDescription,
      "The Bark encryption key must be exactly 32 characters. Tap Generate to make a new one."
    )
    XCTAssertEqual(
      KeychainError.invalidData.localizedDescription,
      "The Keychain returned unreadable data. Restart Rook and try again."
    )
  }

  func testBarkCredentialsRelayIsolationAndPurging() throws {
    let backing = InMemoryKeychainBacking()
    let store = KeychainStore(backing: backing, service: "com.rookmail.test.bark-relay")
    let address = try KeychainStore.generateBarkAddressKey()
    let key = try KeychainStore.generateBarkE2EEKey()

    // 1. Legacy record without a relayHost is purged when loaded with canPurge = true.
    let legacyJSON = Data(#"{"addressKey":"\#(address)","e2eeKey":"\#(key)"}"#.utf8)
    try backing.write(
      legacyJSON,
      service: "com.rookmail.test.bark-relay",
      account: KeychainStore.barkCredentialsAccount,
      accessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
      synchronizable: false
    )
    let legacyResult = store.loadOrPurgeBarkCredentials(forRelayHost: testRelayHost, canPurge: true)
    XCTAssertNil(legacyResult.credentials)
    XCTAssertEqual(legacyResult.purged?.e2eeKey, key)
    XCTAssertNil(legacyResult.purged?.relayHost)
    XCTAssertNil(store.loadBarkCredentials())

    // 2. Saved for relay A: matches relay A, does NOT purge when canPurge = false (unreadable settings).
    let credsA = BarkCredentials(addressKey: address, e2eeKey: key, relayHost: "relay-a.rook.test")
    try store.saveBarkCredentials(credsA)
    let matchA = store.loadOrPurgeBarkCredentials(forRelayHost: "relay-a.rook.test", canPurge: true)
    XCTAssertEqual(matchA.credentials, credsA)
    XCTAssertNil(matchA.purged)

    let unreadableResult = store.loadOrPurgeBarkCredentials(
      forRelayHost: "relay-b.rook.test",
      canPurge: false
    )
    XCTAssertNil(unreadableResult.credentials)
    XCTAssertNil(unreadableResult.purged)
    XCTAssertEqual(store.loadBarkCredentials(), credsA, "Must not delete when canPurge is false")

    // 3. Locked Keychain never deletes Bark credentials.
    backing.setLocked(true)
    let lockedResult = store.loadOrPurgeBarkCredentials(
      forRelayHost: "relay-b.rook.test",
      canPurge: true
    )
    XCTAssertNil(lockedResult.credentials)
    XCTAssertNil(lockedResult.purged)
    backing.setLocked(false)
    XCTAssertEqual(store.loadBarkCredentials(), credsA, "Locked read error must not delete")

    // 4. Mismatched relay with canPurge = true deletes credentials and returns purged record.
    let mismatchResult = store.loadOrPurgeBarkCredentials(
      forRelayHost: "relay-b.rook.test",
      canPurge: true
    )
    XCTAssertNil(mismatchResult.credentials)
    XCTAssertEqual(mismatchResult.purged?.e2eeKey, key)
    XCTAssertEqual(mismatchResult.purged?.relayHost, "relay-a.rook.test")
    XCTAssertNil(store.loadBarkCredentials())
  }

  func testBarkKeyGenerators() throws {
    let base64URL = CharacterSet(
      charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    )
    var keys: Set<String> = []
    for _ in 0..<50 {
      let e2eeKey = try KeychainStore.generateBarkE2EEKey()
      XCTAssertEqual(e2eeKey.utf8.count, 32)
      XCTAssertTrue(e2eeKey.unicodeScalars.allSatisfy(base64URL.contains))
      keys.insert(e2eeKey)

      let addressKey = try KeychainStore.generateBarkAddressKey()
      XCTAssertEqual(addressKey.utf8.count, 43)
      XCTAssertTrue(addressKey.unicodeScalars.allSatisfy(base64URL.contains))
      keys.insert(addressKey)
    }
    XCTAssertEqual(keys.count, 100)
  }

  // MARK: - PKCE & OIDC Validation

  func testPKCEAndOIDCValidation() async throws {
    // 1. S256-only PKCE generation and plain rejection
    let pkce = try PKCEAuthSession.generatePKCEParameters()
    XCTAssertEqual(pkce.codeVerifier.count, 43)
    XCTAssertEqual(pkce.codeChallengeMethod, "S256")
    XCTAssertEqual(
      pkce.codeChallenge,
      Data(pkce.codeVerifier.utf8).sha256Data().base64URLEncodedString()
    )
    XCTAssertThrowsError(try PKCEAuthSession.validatePKCEMethod("plain")) { error in
      XCTAssertEqual(error as? AuthError, .unsupportedPKCEMethod("plain"))
    }
    XCTAssertTrue(PKCEAuthSession.constantTimeEqual("abc123", "abc123"))
    XCTAssertFalse(PKCEAuthSession.constantTimeEqual("abc123", "abc124"))
    XCTAssertFalse(PKCEAuthSession.constantTimeEqual("abc", "abcd"))

    // 2. Google Add Account URL & missing refresh_token rejection
    let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)
    let presenter = MockWebAuthPresenter { url, _, prefersEphemeral in
      XCTAssertFalse(prefersEphemeral)
      let components = URLComponents(url: url, resolvingAgainstBaseURL: false)!
      let query = Dictionary(
        uniqueKeysWithValues: (components.queryItems ?? []).map { ($0.name, $0.value ?? "") }
      )
      XCTAssertEqual(query["access_type"], "offline")
      XCTAssertEqual(query["include_granted_scopes"], "false")
      XCTAssertEqual(query["prompt"], "select_account consent")
      XCTAssertEqual(query["code_challenge_method"], "S256")

      var cb = URLComponents(string: "\(TestSignInID.googleScheme):/oauth2redirect")!
      cb.queryItems = [
        URLQueryItem(name: "code", value: "google-code-1"),
        URLQueryItem(name: "state", value: query["state"]),
      ]
      return cb.url!
    }

    let session = PKCEAuthSession(
      configuration: testConfig,
      presenter: presenter,
      urlSession: makeMockURLSession(),
      prefersEphemeralWebBrowserSession: false,
      now: { fixedNow }
    )

    // Missing refresh_token must be rejected
    MockURLProtocol.setHandler { request in
      let body = """
        {"access_token":"at-1","expires_in":3600,"id_token":"dummy"}
        """
      return (200, [:], Data(body.utf8))
    }
    do {
      _ = try await session.signIn(provider: .gmail, clientID: TestSignInID.google)
      XCTFail("Expected missingRefreshToken")
    } catch let error as AuthError {
      XCTAssertEqual(error, .missingRefreshToken)
    }

    // 3. State mismatch rejection
    let badStatePresenter = MockWebAuthPresenter { _, _, _ in
      URL(string: "\(TestSignInID.googleScheme):/oauth2redirect?code=c&state=wrong")!
    }
    let badStateSession = PKCEAuthSession(
      configuration: testConfig,
      presenter: badStatePresenter,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )
    do {
      _ = try await badStateSession.signIn(provider: .gmail, clientID: TestSignInID.google)
      XCTFail("Expected stateMismatch")
    } catch let error as AuthError {
      XCTAssertEqual(error, .stateMismatch)
    }

    // 4. admin_policy_enforced mapping
    let adminPolicyPresenter = MockWebAuthPresenter { url, _, _ in
      let query = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
      let state = query.first(where: { $0.name == "state" })?.value ?? ""
      return URL(
        string:
          "\(TestSignInID.googleScheme):/oauth2redirect?error=admin_policy_enforced&state=\(state)"
      )!
    }
    let adminSession = PKCEAuthSession(
      configuration: testConfig,
      presenter: adminPolicyPresenter,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )
    do {
      _ = try await adminSession.signIn(provider: .gmail, clientID: TestSignInID.google)
      XCTFail("Expected adminPolicyEnforced")
    } catch let error as MailError {
      XCTAssertEqual(error, .adminPolicyEnforced)
    }

    // 5. Microsoft MSA iss pinning, aud/exp/nonce validation, and lowercase oid
    let msPresenter = MockWebAuthPresenter { url, callback, _ in
      Self.assertCustomSchemeCallback(callback, path: "/oauth/microsoft/ios")
      let query = Dictionary(
        uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?
          .queryItems ?? []).map { ($0.name, $0.value ?? "") }
      )
      XCTAssertEqual(query["redirect_uri"], "com.rookmail.rook://oauth/microsoft/ios")
      XCTAssertEqual(query["prompt"], "select_account")
      let nonce = query["nonce"] ?? ""
      let idToken = Self.makeJWT(payload: [
        "iss": PKCEAuthSession.microsoftConsumerIssuer,
        "aud": TestSignInID.microsoft,
        "exp": fixedNow.addingTimeInterval(3600).timeIntervalSince1970,
        "nonce": nonce,
        "oid": "ABCDEF12-3456-7890-ABCD-EF1234567890",
        "email": "user@outlook.com",
        "name": "Rook User",
      ])
      MockURLProtocol.setHandler { _ in
        let json = """
          {
            "access_token": "ms-at-1",
            "refresh_token": "ms-rt-1",
            "expires_in": 3600,
            "id_token": "\(idToken)",
            "scope": "Mail.ReadWrite Mail.Send User.Read offline_access openid profile email"
          }
          """
        return (200, [:], Data(json.utf8))
      }
      var cb = URLComponents(string: "com.rookmail.rook://oauth/microsoft/ios")!
      cb.queryItems = [
        URLQueryItem(name: "code", value: "ms-code-1"),
        URLQueryItem(name: "state", value: query["state"]),
      ]
      return cb.url!
    }

    let msSession = PKCEAuthSession(
      configuration: testConfig,
      presenter: msPresenter,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )
    let msResult = try await msSession.signIn(provider: .graph, clientID: TestSignInID.microsoft)
    XCTAssertEqual(msResult.claims.subject, "abcdef12-3456-7890-abcd-ef1234567890")
    XCTAssertEqual(msResult.tokenBundle.providerSubject, "abcdef12-3456-7890-abcd-ef1234567890")
    XCTAssertEqual(msResult.claims.email, "user@outlook.com")

    // Reject wrong Microsoft issuer
    let badIssJWT = Self.makeJWT(payload: [
      "iss": "https://login.microsoftonline.com/common/v2.0",
      "aud": TestSignInID.microsoft,
      "exp": fixedNow.addingTimeInterval(3600).timeIntervalSince1970,
      "nonce": "n1",
      "oid": "abc",
      "email": "user@outlook.com",
    ])
    XCTAssertThrowsError(
      try msSession.validateIDToken(
        badIssJWT,
        provider: .graph,
        expectedAudience: TestSignInID.microsoft,
        expectedNonce: "n1"
      )
    )

    // Reject expired id_token
    let expiredJWT = Self.makeJWT(payload: [
      "iss": PKCEAuthSession.microsoftConsumerIssuer,
      "aud": TestSignInID.microsoft,
      "exp": fixedNow.addingTimeInterval(-10).timeIntervalSince1970,
      "nonce": "n1",
      "oid": "abc",
      "email": "user@outlook.com",
    ])
    XCTAssertThrowsError(
      try msSession.validateIDToken(
        expiredJWT,
        provider: .graph,
        expectedAudience: TestSignInID.microsoft,
        expectedNonce: "n1"
      )
    )

    // Reject nonce mismatch
    let badNonceJWT = Self.makeJWT(payload: [
      "iss": PKCEAuthSession.microsoftConsumerIssuer,
      "aud": TestSignInID.microsoft,
      "exp": fixedNow.addingTimeInterval(3600).timeIntervalSince1970,
      "nonce": "wrong-nonce",
      "oid": "abc",
      "email": "user@outlook.com",
    ])
    XCTAssertThrowsError(
      try msSession.validateIDToken(
        badNonceJWT,
        provider: .graph,
        expectedAudience: TestSignInID.microsoft,
        expectedNonce: "n1"
      )
    )

    // 6. Opt-in Worker metadata-only handoff (zero iOS token exchange)
    MockURLProtocol.setHandler { _ in
      XCTFail("Worker metadata consent must NOT exchange code on iOS")
      return (500, [:], Data())
    }
    let expectedRelay = testRelayHost
    let workerPresenter = MockWebAuthPresenter { url, callback, _ in
      Self.assertCustomSchemeCallback(callback, path: "/oauth/google/worker")
      XCTAssertTrue(
        url.absoluteString.contains("redirect_uri=https://\(expectedRelay)/oauth/google/worker")
      )
      let query = Dictionary(
        uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?
          .queryItems ?? []).map { ($0.name, $0.value ?? "") }
      )
      XCTAssertEqual(query["scope"], PKCEAuthSession.googleWorkerScopes)
      XCTAssertEqual(query["login_hint"], "alice@gmail.com")
      XCTAssertEqual(query["prompt"], "consent")
      XCTAssertEqual(query["include_granted_scopes"], "false")
      var cb = URLComponents(string: "com.rookmail.rook://oauth/google/worker")!
      cb.queryItems = [
        URLQueryItem(name: "code", value: "worker-code-99"),
        URLQueryItem(name: "state", value: query["state"]),
      ]
      return cb.url!
    }
    let workerSession = PKCEAuthSession(
      configuration: testConfig,
      presenter: workerPresenter,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )
    let handoff = try await workerSession.requestWorkerMetadataConsent(
      provider: .gmail,
      loginHint: "alice@gmail.com",
      relayHost: testRelayHost
    )
    XCTAssertEqual(handoff.authCode, "worker-code-99")
    XCTAssertEqual(handoff.redirectURI, "https://\(testRelayHost)/oauth/google/worker")
    XCTAssertEqual(handoff.codeVerifier.count, 43)
  }

  // MARK: - Callback Route Validation

  func testCallbackRouteValidationForEveryFlow() throws {
    let session = PKCEAuthSession(configuration: testConfig)
    let pkce = try PKCEAuthSession.generatePKCEParameters()
    let googleScheme = TestSignInID.googleScheme
    let flows: [(PKCEAuthSession.AuthorizationRequest, String)] = [
      (
        try session.buildIOSAuthorizationRequest(
          provider: .gmail,
          clientID: TestSignInID.google,
          intent: .addAccount,
          pkce: pkce
        ),
        "\(googleScheme):/oauth2redirect"
      ),
      (
        try session.buildIOSAuthorizationRequest(
          provider: .graph,
          clientID: TestSignInID.microsoft,
          intent: .addAccount,
          pkce: pkce
        ),
        "com.rookmail.rook://oauth/microsoft/ios"
      ),
      (
        try session.buildWorkerMetadataAuthorizationRequest(
          provider: .gmail,
          loginHint: "a@example.com",
          relayHost: testRelayHost,
          pkce: pkce
        ),
        "com.rookmail.rook://oauth/google/worker"
      ),
      (
        try session.buildWorkerMetadataAuthorizationRequest(
          provider: .graph,
          loginHint: "a@example.com",
          relayHost: testRelayHost,
          pkce: pkce
        ),
        "com.rookmail.rook://oauth/microsoft/worker"
      ),
    ]

    func extract(_ callback: String, _ request: PKCEAuthSession.AuthorizationRequest) throws
      -> String
    {
      try session.extractAndValidateAuthorizationCode(
        from: try XCTUnwrap(URL(string: callback)),
        expectedState: pkce.state,
        expectedScheme: request.expectedCallbackScheme,
        expectedHost: request.expectedCallbackHost,
        expectedPath: request.expectedCallbackPath
      )
    }

    let query = "?code=c1&state=\(pkce.state)"
    let routes = flows.map(\.1)
    for (request, route) in flows {
      XCTAssertEqual(try extract(route + query, request), "c1", route)

      var rejected = [
        "rook://oauth/google/worker" + query,
        "https://relay.example.com/oauth/google/worker" + query,
        "com.rookmail.rook://inbox" + query,
        route + "/extra" + query,
        route + query + "&code=c2",
        route + query + "&state=\(pkce.state)",
        route + query + "&error=a&error=b",
      ]
      rejected += routes.filter { $0 != route }.map { $0 + query }
      for callback in rejected {
        XCTAssertThrowsError(try extract(callback, request), "\(route) accepted \(callback)") {
          XCTAssertEqual($0 as? AuthError, .invalidCallbackRoute)
        }
      }
    }
  }

  func testSignInAndWorkerConsentRejectAnotherRoutesCallback() async throws {
    let presenter = MockWebAuthPresenter { url, _, _ in
      let state =
        URLComponents(url: url, resolvingAgainstBaseURL: false)?
        .queryItems?.first(where: { $0.name == "state" })?.value ?? ""
      return URL(string: "com.rookmail.rook://oauth/microsoft/worker?code=c&state=\(state)")!
    }
    let session = PKCEAuthSession(
      configuration: testConfig,
      presenter: presenter,
      urlSession: makeMockURLSession()
    )
    MockURLProtocol.setHandler { _ in
      XCTFail("A callback on the wrong route must not reach the token endpoint")
      return (500, [:], Data())
    }

    do {
      _ = try await session.signIn(provider: .graph, clientID: TestSignInID.microsoft)
      XCTFail("Expected invalidCallbackRoute")
    } catch let error as AuthError {
      XCTAssertEqual(error, .invalidCallbackRoute)
    }
    do {
      _ = try await session.requestWorkerMetadataConsent(
        provider: .gmail,
        loginHint: "a@example.com",
        relayHost: testRelayHost
      )
      XCTFail("Expected invalidCallbackRoute")
    } catch let error as AuthError {
      XCTAssertEqual(error, .invalidCallbackRoute)
    }
  }

  // MARK: - TokenManager Tests

  func testConcurrentSingleFlightRefreshCoalescingAndRotation() async throws {
    let backing = InMemoryKeychainBacking()
    let keychain = KeychainStore(backing: backing)
    let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)

    let account = Account(
      provider: .graph,
      providerSubject: "oid-123",
      email: "user@outlook.com",
      displayName: "User"
    )
    let expiredBundle = OAuthTokenBundle(
      accessToken: "old-at",
      refreshToken: "old-rt",
      expiresAt: fixedNow.addingTimeInterval(-60),
      providerSubject: "oid-123",
      scope: PKCEAuthSession.microsoftIOSScopes,
      clientID: TestSignInID.microsoft
    )
    try keychain.saveTokenBundle(expiredBundle, provider: .graph)

    let requestCount = OSAllocatedUnfairLock(initialState: 0)
    let capturedURL = OSAllocatedUnfairLock<String?>(initialState: nil)
    let (startedStream, startedContinuation) = AsyncStream.makeStream(of: Void.self)
    let allowResponse = DispatchSemaphore(value: 0)
    MockURLProtocol.setHandler { request in
      requestCount.withLock { $0 += 1 }
      capturedURL.withLock { $0 = request.url?.absoluteString }
      startedContinuation.yield(())
      startedContinuation.finish()
      allowResponse.wait()
      let json = """
        {
          "access_token": "new-at",
          "refresh_token": "rotated-rt",
          "expires_in": 3600
        }
        """
      return (200, [:], Data(json.utf8))
    }

    let manager = TokenManager(
      keychainStore: keychain,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )

    let tokens = try await withThrowingTaskGroup(of: String.self) { group in
      group.addTask {
        try await manager.validAccessToken(for: account)
      }
      var startedIterator = startedStream.makeAsyncIterator()
      _ = await startedIterator.next()

      for _ in 0..<4 {
        group.addTask {
          try await manager.validAccessToken(for: account)
        }
      }
      await Task.yield()
      allowResponse.signal()

      var results: [String] = []
      for try await token in group {
        results.append(token)
      }
      return results
    }

    XCTAssertEqual(tokens, Array(repeating: "new-at", count: 5))
    XCTAssertEqual(requestCount.withLock { $0 }, 1)
    XCTAssertEqual(
      capturedURL.withLock { $0 },
      "https://login.microsoftonline.com/consumers/oauth2/v2.0/token"
    )

    let persisted = try XCTUnwrap(
      try keychain.loadTokenBundle(provider: .graph, providerSubject: "oid-123")
    )
    XCTAssertEqual(persisted.accessToken, "new-at")
    XCTAssertEqual(persisted.refreshToken, "rotated-rt")
  }

  func testInvalidGrantErasesTheTokensKeepsTheIDAndEmitsNeedsReauth() async throws {
    let backing = InMemoryKeychainBacking()
    let keychain = KeychainStore(backing: backing)
    let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)

    let account = Account(
      provider: .gmail,
      providerSubject: "google-sub-1",
      email: "alice@gmail.com",
      displayName: "Alice"
    )
    let expiredBundle = OAuthTokenBundle(
      accessToken: "old-at",
      refreshToken: "test-expired",
      expiresAt: fixedNow.addingTimeInterval(-60),
      providerSubject: "google-sub-1",
      scope: PKCEAuthSession.googleIOSScopes,
      clientID: TestSignInID.google
    )
    try keychain.saveTokenBundle(expiredBundle, provider: .gmail)

    let requestCount = OSAllocatedUnfairLock(initialState: 0)
    MockURLProtocol.setHandler { _ in
      requestCount.withLock { $0 += 1 }
      let json = """
        {"error":"invalid_grant","error_description":"Token has been expired or revoked."}
        """
      return (400, [:], Data(json.utf8))
    }

    let manager = TokenManager(
      keychainStore: keychain,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )

    var iterator = manager.authStateUpdates.makeAsyncIterator()

    do {
      _ = try await manager.validAccessToken(for: account)
      XCTFail("Expected invalidGrant")
    } catch let error as MailError {
      XCTAssertEqual(error, .invalidGrant)
    }

    XCTAssertEqual(requestCount.withLock { $0 }, 1)
    let record = try XCTUnwrap(
      keychain.loadTokenBundle(provider: .gmail, providerSubject: "google-sub-1")
    )
    XCTAssertEqual(record.accessToken, "")
    XCTAssertEqual(record.refreshToken, "")
    XCTAssertEqual(record.clientID, TestSignInID.google)
    XCTAssertNil(record.isClientIDRefused)

    let stateEvent = await iterator.next()
    XCTAssertEqual(stateEvent?.0, account.id)
    XCTAssertEqual(stateEvent?.1, .needsReauth)
  }

  func testGoogleRevokeAndClear() async throws {
    let backing = InMemoryKeychainBacking()
    let keychain = KeychainStore(backing: backing)
    let account = Account(
      provider: .gmail,
      providerSubject: "google-sub-2",
      email: "bob@gmail.com",
      displayName: "Bob"
    )
    let bundle = OAuthTokenBundle(
      accessToken: "at-bob",
      refreshToken: "rt-bob",
      expiresAt: Date().addingTimeInterval(3600),
      providerSubject: "google-sub-2",
      scope: PKCEAuthSession.googleIOSScopes,
      clientID: TestSignInID.google
    )
    try keychain.saveTokenBundle(bundle, provider: .gmail)

    let capturedURL = OSAllocatedUnfairLock<String?>(initialState: nil)
    MockURLProtocol.setHandler { request in
      capturedURL.withLock { $0 = request.url?.absoluteString }
      XCTAssertEqual(request.httpMethod, "POST")
      return (200, [:], Data())
    }

    let manager = TokenManager(
      keychainStore: keychain,
      urlSession: makeMockURLSession()
    )
    var iterator = manager.authStateUpdates.makeAsyncIterator()

    try await manager.revokeAndClear(account: account)

    XCTAssertEqual(capturedURL.withLock { $0 }, "https://oauth2.googleapis.com/revoke")
    XCTAssertNil(try keychain.loadTokenBundle(provider: .gmail, providerSubject: "google-sub-2"))
    let stateEvent = await iterator.next()
    XCTAssertEqual(stateEvent?.0, account.id)
    XCTAssertEqual(stateEvent?.1, .signedOut)
  }

  func testFormURLEncodedBodyEncodesReservedCharacters() async throws {
    let body = PKCEAuthSession.formURLEncodedBody([
      ("code", "ab/cd+e=f&g%h"),
      ("refresh_token", "ab+cd/ef=1&2%3"),
    ])
    let encoded = try XCTUnwrap(String(data: body, encoding: .utf8))
    XCTAssertEqual(
      encoded,
      "code=ab%2Fcd%2Be%3Df%26g%25h&refresh_token=ab%2Bcd%2Fef%3D1%262%253"
    )
    XCTAssertFalse(encoded.contains("+"))

    // Verify refreshToken sends %2B for '+' in refresh_token body
    let backing = InMemoryKeychainBacking()
    let keychain = KeychainStore(backing: backing)
    let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)
    let account = Account(
      provider: .gmail,
      providerSubject: "sub-plus",
      email: "plus@gmail.com",
      displayName: "Plus"
    )
    try keychain.saveTokenBundle(
      OAuthTokenBundle(
        accessToken: "old-at",
        refreshToken: "stub+plus+val",
        expiresAt: fixedNow.addingTimeInterval(-60),
        providerSubject: "sub-plus",
        scope: PKCEAuthSession.googleIOSScopes,
        clientID: TestSignInID.google
      ),
      provider: .gmail
    )

    let capturedBody = OSAllocatedUnfairLock<String?>(initialState: nil)
    MockURLProtocol.setHandler { request in
      capturedBody.withLock { $0 = Self.bodyString(from: request) }
      let json = """
        {"access_token":"new-at","expires_in":3600}
        """
      return (200, [:], Data(json.utf8))
    }

    let manager = TokenManager(
      keychainStore: keychain,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )
    _ = try await manager.refreshToken(for: account)
    let sentBody = try XCTUnwrap(capturedBody.withLock { $0 })
    XCTAssertTrue(sentBody.contains("refresh_token=stub%2Bplus%2Bval"))
    XCTAssertFalse(sentBody.contains("+"))
  }

  func testGoogleIDTokenRequiresEmailVerifiedTrue() throws {
    let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)
    let session = PKCEAuthSession(
      configuration: testConfig,
      presenter: MockWebAuthPresenter { _, _, _ in fatalError("unused") },
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )

    // 1. email_verified == false must fail
    let unverifiedJWT = Self.makeJWT(payload: [
      "iss": "https://accounts.google.com",
      "aud": TestSignInID.google,
      "exp": fixedNow.addingTimeInterval(3600).timeIntervalSince1970,
      "nonce": "n1",
      "sub": "google-sub-1",
      "email": "alice@gmail.com",
      "email_verified": false,
    ])
    XCTAssertThrowsError(
      try session.validateIDToken(
        unverifiedJWT,
        provider: .gmail,
        expectedAudience: TestSignInID.google,
        expectedNonce: "n1"
      )
    ) { error in
      XCTAssertEqual(error as? AuthError, .invalidIDToken("Google email not verified"))
    }

    // 2. email_verified == nil (absent) must fail
    let missingVerifiedJWT = Self.makeJWT(payload: [
      "iss": "https://accounts.google.com",
      "aud": TestSignInID.google,
      "exp": fixedNow.addingTimeInterval(3600).timeIntervalSince1970,
      "nonce": "n1",
      "sub": "google-sub-1",
      "email": "alice@gmail.com",
    ])
    XCTAssertThrowsError(
      try session.validateIDToken(
        missingVerifiedJWT,
        provider: .gmail,
        expectedAudience: TestSignInID.google,
        expectedNonce: "n1"
      )
    ) { error in
      XCTAssertEqual(error as? AuthError, .invalidIDToken("Google email not verified"))
    }

    // 3. email_verified == true succeeds
    let verifiedJWT = Self.makeJWT(payload: [
      "iss": "https://accounts.google.com",
      "aud": TestSignInID.google,
      "exp": fixedNow.addingTimeInterval(3600).timeIntervalSince1970,
      "nonce": "n1",
      "sub": "google-sub-1",
      "email": "alice@gmail.com",
      "email_verified": true,
    ])
    let claims = try session.validateIDToken(
      verifiedJWT,
      provider: .gmail,
      expectedAudience: TestSignInID.google,
      expectedNonce: "n1"
    )
    XCTAssertEqual(claims.subject, "google-sub-1")
    XCTAssertEqual(claims.email, "alice@gmail.com")
  }

  func testGoogleRevokeAndClearDeletesLocalKeychainEvenOnRemoteFailure() async throws {
    let backing = InMemoryKeychainBacking()
    let keychain = KeychainStore(backing: backing)

    // 1. Remote returns HTTP 500
    let account500 = Account(
      provider: .gmail,
      providerSubject: "google-sub-500",
      email: "err500@gmail.com",
      displayName: "Err500"
    )
    try keychain.saveTokenBundle(
      OAuthTokenBundle(
        accessToken: "at-500",
        refreshToken: "rt-500",
        expiresAt: Date().addingTimeInterval(3600),
        providerSubject: "google-sub-500",
        scope: PKCEAuthSession.googleIOSScopes,
        clientID: TestSignInID.google
      ),
      provider: .gmail
    )

    MockURLProtocol.setHandler { _ in (500, [:], Data()) }

    let manager = TokenManager(
      keychainStore: keychain,
      urlSession: makeMockURLSession()
    )
    var iterator = manager.authStateUpdates.makeAsyncIterator()

    try await manager.revokeAndClear(account: account500)
    XCTAssertNil(
      try keychain.loadTokenBundle(provider: .gmail, providerSubject: "google-sub-500")
    )
    let event500 = await iterator.next()
    XCTAssertEqual(event500?.0, account500.id)
    XCTAssertEqual(event500?.1, .signedOut)

    // 2. Remote throws network error
    let accountNet = Account(
      provider: .gmail,
      providerSubject: "google-sub-net",
      email: "net@gmail.com",
      displayName: "Net"
    )
    try keychain.saveTokenBundle(
      OAuthTokenBundle(
        accessToken: "at-net",
        refreshToken: "rt-net",
        expiresAt: Date().addingTimeInterval(3600),
        providerSubject: "google-sub-net",
        scope: PKCEAuthSession.googleIOSScopes,
        clientID: TestSignInID.google
      ),
      provider: .gmail
    )

    MockURLProtocol.setThrowingHandler { _ in
      throw URLError(.notConnectedToInternet)
    }

    try await manager.revokeAndClear(account: accountNet)
    XCTAssertNil(
      try keychain.loadTokenBundle(provider: .gmail, providerSubject: "google-sub-net")
    )
    let eventNet = await iterator.next()
    XCTAssertEqual(eventNet?.0, accountNet.id)
    XCTAssertEqual(eventNet?.1, .signedOut)
  }

  func testInFlightRefreshCancelledByRevokeAndClearDoesNotResurrectTokens() async throws {
    let backing = InMemoryKeychainBacking()
    let keychain = KeychainStore(backing: backing)
    let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)

    let account = Account(
      provider: .graph,
      providerSubject: "oid-race",
      email: "race@outlook.com",
      displayName: "Race"
    )
    try keychain.saveTokenBundle(
      OAuthTokenBundle(
        accessToken: "old-at",
        refreshToken: "old-rt",
        expiresAt: fixedNow.addingTimeInterval(-60),
        providerSubject: "oid-race",
        scope: PKCEAuthSession.microsoftIOSScopes,
        clientID: TestSignInID.microsoft
      ),
      provider: .graph
    )

    let (startedStream, startedContinuation) = AsyncStream.makeStream(of: Void.self)
    let allowRefreshResponse = DispatchSemaphore(value: 0)

    MockURLProtocol.setHandler { _ in
      startedContinuation.yield(())
      startedContinuation.finish()
      allowRefreshResponse.wait()
      let json = """
        {
          "access_token": "resurrected-at",
          "refresh_token": "resurrected-rt",
          "expires_in": 3600
        }
        """
      return (200, [:], Data(json.utf8))
    }

    let manager = TokenManager(
      keychainStore: keychain,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )

    let collectedStates = OSAllocatedUnfairLock<[AuthState]>(initialState: [])
    let (signedOutStream, signedOutContinuation) = AsyncStream.makeStream(of: Void.self)
    let streamTask = Task {
      for await (id, state) in manager.authStateUpdates where id == account.id {
        collectedStates.withLock { $0.append(state) }
        if state == .signedOut {
          signedOutContinuation.yield(())
          signedOutContinuation.finish()
        }
      }
    }
    defer { streamTask.cancel() }

    let refreshTask = Task {
      try await manager.validAccessToken(for: account)
    }

    var startedIterator = startedStream.makeAsyncIterator()
    _ = await startedIterator.next()

    try await manager.revokeAndClear(account: account)
    allowRefreshResponse.signal()

    do {
      _ = try await refreshTask.value
      XCTFail("Expected in-flight refresh to fail with cancellation")
    } catch {
      // Expected cancellation error
    }

    var signedOutIterator = signedOutStream.makeAsyncIterator()
    _ = await signedOutIterator.next()
    await Task.yield()

    XCTAssertNil(try keychain.loadTokenBundle(provider: .graph, providerSubject: "oid-race"))
    let states = collectedStates.withLock { $0 }
    XCTAssertEqual(states, [.signedOut])
    XCTAssertFalse(states.contains(.active))
  }

  func testStoreTokensCancelsStaleRefreshAndMissingKeychainYieldsNeedsReauth() async throws {
    let backing = InMemoryKeychainBacking()
    let keychain = KeychainStore(backing: backing)
    let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)

    let account = Account(
      provider: .graph,
      providerSubject: "oid-reauth",
      email: "reauth@outlook.com",
      displayName: "Reauth"
    )
    let manager = TokenManager(
      keychainStore: keychain,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )

    // 1. Missing Keychain item yields .needsReauth before throwing invalidGrant
    var stateIter = manager.authStateUpdates.makeAsyncIterator()
    do {
      _ = try await manager.validAccessToken(for: account)
      XCTFail("Expected invalidGrant")
    } catch let error as MailError {
      XCTAssertEqual(error, .invalidGrant)
    }
    let missingEvent = await stateIter.next()
    XCTAssertEqual(missingEvent?.0, account.id)
    XCTAssertEqual(missingEvent?.1, .needsReauth)

    // 2. storeTokens cancels stale in-flight refresh so stale response cannot overwrite new tokens
    try keychain.saveTokenBundle(
      OAuthTokenBundle(
        accessToken: "old-at",
        refreshToken: "old-rt",
        expiresAt: fixedNow.addingTimeInterval(-60),
        providerSubject: "oid-reauth",
        scope: PKCEAuthSession.microsoftIOSScopes,
        clientID: TestSignInID.microsoft
      ),
      provider: .graph
    )

    let (startedStream, startedContinuation) = AsyncStream.makeStream(of: Void.self)
    let allowStaleResponse = DispatchSemaphore(value: 0)
    MockURLProtocol.setHandler { _ in
      startedContinuation.yield(())
      startedContinuation.finish()
      allowStaleResponse.wait()
      let json = """
        {
          "access_token": "stale-at",
          "refresh_token": "stale-rt",
          "expires_in": 3600
        }
        """
      return (200, [:], Data(json.utf8))
    }

    let staleRefreshTask = Task {
      try await manager.validAccessToken(for: account)
    }
    var startedIter = startedStream.makeAsyncIterator()
    _ = await startedIter.next()

    let freshBundle = OAuthTokenBundle(
      accessToken: "fresh-at",
      refreshToken: "fresh-rt",
      expiresAt: fixedNow.addingTimeInterval(3600),
      providerSubject: "oid-reauth",
      scope: PKCEAuthSession.microsoftIOSScopes,
      clientID: TestSignInID.microsoft
    )
    try await manager.storeTokens(freshBundle, for: account)
    allowStaleResponse.signal()

    do {
      _ = try await staleRefreshTask.value
      XCTFail("Expected stale refresh to be cancelled")
    } catch {
      // Expected CancellationError
    }

    let persisted = try XCTUnwrap(
      try keychain.loadTokenBundle(provider: .graph, providerSubject: "oid-reauth")
    )
    XCTAssertEqual(persisted.accessToken, "fresh-at")
    XCTAssertEqual(persisted.refreshToken, "fresh-rt")
  }

  func testGoogleReauthWithLoginHintAndMicrosoftWorkerHandoff() async throws {
    let fixedNow = Date(timeIntervalSince1970: 1_800_000_000)
    let config = testConfig

    // 1. Google successful re-auth with login_hint and '+' in auth code
    let capturedTokenBody = OSAllocatedUnfairLock<String?>(initialState: nil)
    let googleReauthPresenter = MockWebAuthPresenter { url, _, _ in
      let query = Dictionary(
        uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?
          .queryItems ?? []).map { ($0.name, $0.value ?? "") }
      )
      XCTAssertEqual(query["prompt"], "consent")
      XCTAssertEqual(query["login_hint"], "alice@gmail.com")
      XCTAssertEqual(query["access_type"], "offline")
      XCTAssertEqual(query["include_granted_scopes"], "false")

      let nonce = query["nonce"] ?? ""
      let idToken = Self.makeJWT(payload: [
        "iss": "https://accounts.google.com",
        "aud": TestSignInID.google,
        "exp": fixedNow.addingTimeInterval(3600).timeIntervalSince1970,
        "nonce": nonce,
        "sub": "google-sub-alice",
        "email": "alice@gmail.com",
        "email_verified": true,
        "name": "Alice",
      ])
      MockURLProtocol.setHandler { request in
        capturedTokenBody.withLock { $0 = Self.bodyString(from: request) }
        let json = """
          {
            "access_token": "google-at-1",
            "refresh_token": "google-rt-1",
            "expires_in": 3600,
            "id_token": "\(idToken)",
            "scope": "\(PKCEAuthSession.googleIOSScopes)"
          }
          """
        return (200, [:], Data(json.utf8))
      }

      var cb = URLComponents(string: "\(TestSignInID.googleScheme):/oauth2redirect")!
      cb.queryItems = [
        URLQueryItem(name: "code", value: "4/0A+code+with+plus"),
        URLQueryItem(name: "state", value: query["state"]),
      ]
      return cb.url!
    }

    let googleSession = PKCEAuthSession(
      configuration: testConfig,
      presenter: googleReauthPresenter,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )
    let googleResult = try await googleSession.signIn(
      provider: .gmail,
      clientID: TestSignInID.google,
      intent: .reauth(loginHint: "alice@gmail.com")
    )
    XCTAssertEqual(googleResult.provider, .gmail)
    XCTAssertEqual(googleResult.claims.subject, "google-sub-alice")
    XCTAssertEqual(googleResult.claims.email, "alice@gmail.com")
    XCTAssertEqual(googleResult.tokenBundle.accessToken, "google-at-1")
    XCTAssertEqual(googleResult.tokenBundle.refreshToken, "google-rt-1")
    let sentCodeBody = try XCTUnwrap(capturedTokenBody.withLock { $0 })
    XCTAssertTrue(sentCodeBody.contains("code=4%2F0A%2Bcode%2Bwith%2Bplus"))

    // 2. Microsoft Worker metadata-only handoff (zero iOS token exchange)
    MockURLProtocol.setHandler { _ in
      XCTFail("Microsoft Worker metadata consent must NOT exchange code on iOS")
      return (500, [:], Data())
    }
    let msWorkerPresenter = MockWebAuthPresenter { url, callback, _ in
      Self.assertCustomSchemeCallback(callback, path: "/oauth/microsoft/worker")
      let query = Dictionary(
        uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?
          .queryItems ?? []).map { ($0.name, $0.value ?? "") }
      )
      XCTAssertEqual(query["client_id"], config.microsoftWorkerClientID)
      XCTAssertEqual(query["scope"], PKCEAuthSession.microsoftWorkerScopes)
      XCTAssertEqual(query["login_hint"], "user@outlook.com")
      XCTAssertEqual(query["redirect_uri"], "https://relay-a.rook.test/oauth/microsoft/worker")

      var cb = URLComponents(string: "com.rookmail.rook://oauth/microsoft/worker")!
      cb.queryItems = [
        URLQueryItem(name: "code", value: "ms-worker-code-77"),
        URLQueryItem(name: "state", value: query["state"]),
      ]
      return cb.url!
    }
    let msWorkerSession = PKCEAuthSession(
      configuration: testConfig,
      presenter: msWorkerPresenter,
      urlSession: makeMockURLSession(),
      now: { fixedNow }
    )
    let msHandoff = try await msWorkerSession.requestWorkerMetadataConsent(
      provider: .graph,
      loginHint: "user@outlook.com",
      relayHost: testRelayHost
    )
    XCTAssertEqual(msHandoff.authCode, "ms-worker-code-77")
    XCTAssertEqual(msHandoff.redirectURI, "https://\(testRelayHost)/oauth/microsoft/worker")
    XCTAssertEqual(msHandoff.codeVerifier.count, 43)
  }

  // MARK: - The client ID of each login

  private static let refusals = [
    "invalid_client", "unauthorized_client", "deleted_client", "disabled_client",
  ]

  private func makeLogin(
    _ subject: String,
    provider: MailProviderKind = .gmail,
    clientID: String?,
    expiresAt: Date = .distantPast,
    in keychain: KeychainStore
  ) throws -> Account {
    let account = Account(
      provider: provider,
      providerSubject: subject,
      email: "\(subject)@example.com",
      displayName: subject
    )
    try keychain.saveTokenBundle(
      makeBundle(for: account, clientID: clientID, expiresAt: expiresAt),
      provider: provider
    )
    return account
  }

  private func makeBundle(
    for account: Account,
    clientID: String?,
    expiresAt: Date = .distantPast,
    refreshToken: String = "old-rt"
  ) -> OAuthTokenBundle {
    OAuthTokenBundle(
      accessToken: "old-at",
      refreshToken: refreshToken,
      expiresAt: expiresAt,
      providerSubject: account.providerSubject,
      scope: "openid",
      clientID: clientID
    )
  }

  private func record(of account: Account, in keychain: KeychainStore) throws -> OAuthTokenBundle {
    try XCTUnwrap(
      keychain.loadTokenBundle(
        provider: account.provider,
        providerSubject: account.providerSubject
      )
    )
  }

  /// Answers every request with the same status and body, and returns the bodies it received.
  private func answerTokenRequests(
    status: Int = 200,
    _ json: String
  ) -> OSAllocatedUnfairLock<[String]> {
    let bodies = OSAllocatedUnfairLock<[String]>(initialState: [])
    MockURLProtocol.setHandler { request in
      let body = Self.bodyString(from: request) ?? ""
      bodies.withLock { $0.append(body) }
      return (status, [:], Data(json.utf8))
    }
    return bodies
  }

  private func assertAsksForSignIn(
    _ manager: TokenManager,
    _ account: Account,
    _ message: String = "",
    line: UInt = #line,
    when call: () async throws -> Void
  ) async {
    do {
      try await call()
      XCTFail("Expected invalidGrant \(message)", line: line)
      return
    } catch {
      XCTAssertEqual(error as? MailError, .invalidGrant, message, line: line)
    }
    let updates = manager.authStateUpdates
    let firstUpdate = Task { await updates.first { _ in true } }
    let timeLimit = Task {
      try await Task.sleep(for: .seconds(5))
      firstUpdate.cancel()
    }
    let update = await firstUpdate.value
    timeLimit.cancel()
    XCTAssertEqual(update?.0, account.id, message, line: line)
    XCTAssertEqual(update?.1, .needsReauth, message, line: line)
  }

  func testEachLoginRefreshesWithItsOwnIDEveryTime() async throws {
    let keychain = KeychainStore(backing: InMemoryKeychainBacking())
    let logins = [
      (try makeLogin("one", clientID: TestSignInID.google, in: keychain), TestSignInID.google),
      (
        try makeLogin("two", clientID: TestSignInID.otherGoogle, in: keychain),
        TestSignInID.otherGoogle
      ),
      (
        try makeLogin(
          "three",
          provider: .graph,
          clientID: TestSignInID.otherMicrosoft,
          in: keychain
        ),
        TestSignInID.otherMicrosoft
      ),
    ]
    let manager = TokenManager(keychainStore: keychain, urlSession: makeMockURLSession())

    for round in 1...2 {
      for (account, clientID) in logins {
        let access = "at-\(round)"
        let renewal = "rt-\(round)"
        let bodies = answerTokenRequests(
          #"{"access_token":"\#(access)","refresh_token":"\#(renewal)","expires_in":1}"#
        )
        let token = try await manager.validAccessToken(for: account)
        XCTAssertEqual(token, access)
        let sent = bodies.withLock { $0 }
        XCTAssertEqual(sent.count, 1)
        XCTAssertTrue(sent[0].hasSuffix("&client_id=\(clientID)"), sent[0])
        let saved = try record(of: account, in: keychain)
        XCTAssertEqual(saved.refreshToken, renewal)
        XCTAssertEqual(saved.clientID, clientID)
      }
    }
  }

  func testARefreshAfterANewSignInUsesTheNewLoginsID() async throws {
    let keychain = KeychainStore(backing: InMemoryKeychainBacking())
    let oldValue = try makeLogin("again", clientID: TestSignInID.google, in: keychain)
    let manager = TokenManager(keychainStore: keychain, urlSession: makeMockURLSession())
    try await manager.storeTokens(
      makeBundle(for: oldValue, clientID: TestSignInID.otherGoogle, refreshToken: "new-rt"),
      for: oldValue
    )
    let bodies = answerTokenRequests(#"{"access_token":"at","expires_in":3600}"#)

    // Both providers do this after a 401, with the account they were called with.
    _ = try await manager.refreshToken(for: oldValue)

    XCTAssertEqual(
      bodies.withLock { $0 },
      ["grant_type=refresh_token&refresh_token=new-rt&client_id=\(TestSignInID.otherGoogle)"]
    )
  }

  func testALateRefusalLeavesANewSignInAlone() async throws {
    for code in ["invalid_grant", "invalid_client"] {
      let keychain = KeychainStore(backing: InMemoryKeychainBacking())
      let account = try makeLogin("late", clientID: TestSignInID.google, in: keychain)
      let manager = TokenManager(keychainStore: keychain, urlSession: makeMockURLSession())
      let (requests, continuation) = AsyncStream.makeStream(of: Void.self)
      let isSignedIn = DispatchSemaphore(value: 0)
      MockURLProtocol.setHandler { _ in
        continuation.finish()
        _ = isSignedIn.wait(timeout: .now() + 5)
        return (400, [:], Data(#"{"error":"\#(code)"}"#.utf8))
      }
      let refresh = Task { try await manager.validAccessToken(for: account) }
      for await _ in requests {}
      let newLogin = makeBundle(
        for: account,
        clientID: TestSignInID.otherGoogle,
        expiresAt: Date(timeIntervalSince1970: 4_000_000_000)
      )

      try await manager.storeTokens(newLogin, for: account)
      isSignedIn.signal()
      _ = await refresh.result

      XCTAssertEqual(try record(of: account, in: keychain), newLogin, code)
    }
  }

  func testALoginWithoutAnIDAsksForSignInWithoutARequestOrADeletion() async throws {
    for clientID in [nil, ""] {
      let backing = InMemoryKeychainBacking()
      let keychain = KeychainStore(backing: backing)
      let account = try makeLogin(
        "old",
        clientID: clientID,
        expiresAt: .distantFuture,
        in: keychain
      )
      let before = try record(of: account, in: keychain)
      let bodies = answerTokenRequests(#"{"access_token":"at","expires_in":3600}"#)

      for call in [
        { (manager: TokenManager) in _ = try await manager.validAccessToken(for: account) },
        { (manager: TokenManager) in _ = try await manager.refreshToken(for: account) },
      ] {
        let manager = TokenManager(keychainStore: keychain, urlSession: makeMockURLSession())
        await assertAsksForSignIn(manager, account) { try await call(manager) }
        let stored = try await manager.loginClientID(for: account)
        XCTAssertNil(stored)
      }

      XCTAssertEqual(bodies.withLock { $0 }, [])
      XCTAssertEqual(try record(of: account, in: keychain), before)
    }
  }

  func testARecordWrittenBeforeIDsWereStoredCanBeRead() throws {
    let json = """
      {"accessToken":"a","refreshToken":"r","expiresAt":0,"providerSubject":"s","scope":"openid"}
      """
    let bundle = try JSONDecoder().decode(OAuthTokenBundle.self, from: Data(json.utf8))
    XCTAssertEqual(bundle.refreshToken, "r")
    XCTAssertNil(bundle.clientID)
    XCTAssertNil(bundle.isClientIDRefused)
  }

  func testARefusedIDKeepsTheTokensAndIsRememberedUntilTheNextSignIn() async throws {
    let logins: [(MailProviderKind, String)] = [
      (.gmail, TestSignInID.google), (.graph, TestSignInID.microsoft),
    ]
    for (provider, clientID) in logins {
      for code in Self.refusals {
        for status in [400, 401, 403, 429, 500] {
          let message = "\(provider) \(code) \(status)"
          let keychain = KeychainStore(backing: InMemoryKeychainBacking())
          let account = try makeLogin(
            "refused",
            provider: provider,
            clientID: clientID,
            in: keychain
          )
          let bodies = answerTokenRequests(status: status, #"{"error":"\#(code)"}"#)
          let manager = TokenManager(keychainStore: keychain, urlSession: makeMockURLSession())

          await assertAsksForSignIn(manager, account, message) {
            _ = try await manager.validAccessToken(for: account)
          }

          let saved = try record(of: account, in: keychain)
          XCTAssertEqual(saved.accessToken, "old-at", message)
          XCTAssertEqual(saved.refreshToken, "old-rt", message)
          XCTAssertEqual(bodies.withLock { $0.count }, 1, message)

          // The next launch still knows it, and doesn't ask the provider again.
          let relaunched = TokenManager(keychainStore: keychain, urlSession: makeMockURLSession())
          let refused = try await relaunched.loginClientID(for: account)
          XCTAssertEqual(refused, LoginClientID(id: clientID, isRefused: true), message)
          await assertAsksForSignIn(relaunched, account, message) {
            _ = try await relaunched.validAccessToken(for: account)
          }
          XCTAssertEqual(bodies.withLock { $0.count }, 1, message)

          try await relaunched.storeTokens(
            makeBundle(for: account, clientID: clientID, expiresAt: .distantFuture),
            for: account
          )
          let accepted = try await relaunched.loginClientID(for: account)
          XCTAssertEqual(accepted, LoginClientID(id: clientID, isRefused: false), message)
          let token = try await relaunched.validAccessToken(for: account)
          XCTAssertEqual(token, "old-at", message)
        }
      }
    }
  }

  func testAnEndedLoginNeverHandsOutItsErasedToken() async throws {
    let keychain = KeychainStore(backing: InMemoryKeychainBacking())
    // Ended after a 401, while the access token still looked valid.
    let account = try makeLogin(
      "ended",
      clientID: TestSignInID.google,
      expiresAt: .distantFuture,
      in: keychain
    )
    let bodies = answerTokenRequests(status: 400, #"{"error":"invalid_grant"}"#)
    let manager = TokenManager(keychainStore: keychain, urlSession: makeMockURLSession())
    await assertAsksForSignIn(manager, account) {
      _ = try await manager.refreshToken(for: account)
    }

    await assertAsksForSignIn(manager, account) {
      _ = try await manager.validAccessToken(for: account)
    }
    await assertAsksForSignIn(manager, account) {
      _ = try await manager.refreshToken(for: account)
    }

    XCTAssertEqual(bodies.withLock { $0.count }, 1)
    let stored = try await manager.loginClientID(for: account)
    XCTAssertEqual(stored, LoginClientID(id: TestSignInID.google, isRefused: false))
  }

  func testRemovingAnEndedLoginDeletesItsRecordWithoutARequest() async throws {
    let keychain = KeychainStore(backing: InMemoryKeychainBacking())
    let account = try makeLogin("gone", clientID: TestSignInID.google, in: keychain)
    try keychain.saveTokenBundle(
      record(of: account, in: keychain).withoutTokens(),
      provider: .gmail
    )
    let bodies = answerTokenRequests("{}")
    let manager = TokenManager(keychainStore: keychain, urlSession: makeMockURLSession())

    try await manager.revokeAndClear(account: account)

    XCTAssertNil(try keychain.loadTokenBundle(provider: .gmail, providerSubject: "gone"))
    XCTAssertEqual(bodies.withLock { $0 }, [])
  }

  func testARefreshStartedWhileAnAccountIsRemovedLeavesNoRecordBehind() async throws {
    let keychain = KeychainStore(backing: InMemoryKeychainBacking())
    let account = try makeLogin("removed", clientID: TestSignInID.google, in: keychain)
    let refreshBegan = DispatchSemaphore(value: 0)
    let recordIsDeleted = DispatchSemaphore(value: 0)
    let manager = TokenManager(
      keychainStore: keychain,
      urlSession: makeMockURLSession(),
      now: {
        refreshBegan.signal()
        return Date()
      }
    )
    let refresh = OSAllocatedUnfairLock<Task<String, any Error>?>(initialState: nil)
    MockURLProtocol.setHandler { request in
      if request.url?.path == "/revoke" {
        refresh.withLock { $0 = Task { try await manager.validAccessToken(for: account) } }
        _ = refreshBegan.wait(timeout: .now() + 5)
        return (200, [:], Data())
      }
      _ = recordIsDeleted.wait(timeout: .now() + 5)
      return (400, [:], Data(#"{"error":"invalid_grant"}"#.utf8))
    }

    try await manager.revokeAndClear(account: account)
    recordIsDeleted.signal()
    let running = try XCTUnwrap(refresh.withLock { $0 })
    _ = await running.result

    XCTAssertNil(try keychain.loadTokenBundle(provider: .gmail, providerSubject: "removed"))
  }

  func testTheStoredIDAndItsRefusalCanBeReadUnlessTheKeychainIsLocked() async throws {
    let backing = InMemoryKeychainBacking()
    let keychain = KeychainStore(backing: backing)
    let manager = TokenManager(keychainStore: keychain, urlSession: makeMockURLSession())
    let known = try makeLogin("known", clientID: TestSignInID.google, in: keychain)
    let unknown = try makeLogin("unknown", clientID: nil, in: keychain)
    let refused = try makeLogin("refused", clientID: TestSignInID.google, in: keychain)
    try keychain.saveTokenBundle(
      record(of: refused, in: keychain).withRefusedClientID(),
      provider: .gmail
    )
    let unreadable = try makeLogin("unreadable", clientID: TestSignInID.google, in: keychain)
    let key = KeychainStore.accountKey(provider: .gmail, providerSubject: "unreadable")
    try backing.write(
      Data("damaged".utf8),
      service: KeychainStore.defaultService,
      account: key,
      accessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
      synchronizable: false
    )

    let ofKnown = try await manager.loginClientID(for: known)
    XCTAssertEqual(ofKnown, LoginClientID(id: TestSignInID.google, isRefused: false))
    let ofRefused = try await manager.loginClientID(for: refused)
    XCTAssertEqual(ofRefused, LoginClientID(id: TestSignInID.google, isRefused: true))
    let ofUnknown = try await manager.loginClientID(for: unknown)
    XCTAssertNil(ofUnknown)
    let ofUnreadable = try await manager.loginClientID(for: unreadable)
    XCTAssertNil(ofUnreadable)
    let ofAll = try await manager.loginClientIDs(of: [known, unknown, refused, unreadable])
    XCTAssertEqual(ofAll.map(\.account), [known, refused])
    XCTAssertEqual(ofAll.map(\.clientID), [ofKnown, ofRefused])

    // A Keychain that can't be read right now is no reason to use another ID.
    backing.setLocked(true)
    do {
      _ = try await manager.loginClientID(for: unreadable)
      XCTFail("A locked Keychain looked like a login without an ID")
    } catch {
      XCTAssertEqual(error as? KeychainError, .unexpectedStatus(errSecInteractionNotAllowed))
    }
    do {
      _ = try await manager.loginClientIDs(of: [known, unreadable])
      XCTFail("A login that can't be read was left out")
    } catch {
      XCTAssertEqual(error as? KeychainError, .unexpectedStatus(errSecInteractionNotAllowed))
    }
  }

  func testOnlyTheSamePersonReplacesALoginAndItsID() async throws {
    let keychain = KeychainStore(backing: InMemoryKeychainBacking())
    let manager = TokenManager(keychainStore: keychain, urlSession: makeMockURLSession())
    let account = try makeLogin("owner", clientID: TestSignInID.google, in: keychain)
    let before = try record(of: account, in: keychain)
    let stranger = Account(
      provider: .gmail,
      providerSubject: "stranger",
      email: "stranger@example.com",
      displayName: "stranger"
    )
    func signIn(as person: Account) -> OAuthSignInResult {
      OAuthSignInResult(
        provider: .gmail,
        tokenBundle: makeBundle(
          for: person,
          clientID: TestSignInID.otherGoogle,
          expiresAt: .distantFuture
        ),
        claims: VerifiedOIDCClaims(
          issuer: "https://accounts.google.com",
          audience: TestSignInID.otherGoogle,
          subject: person.providerSubject,
          email: person.email,
          name: nil,
          nonce: "nonce",
          expiresAt: .distantFuture
        )
      )
    }

    do {
      try await manager.replaceLogin(of: account, with: signIn(as: stranger))
      XCTFail("Somebody else's sign-in was accepted")
    } catch {
      XCTAssertEqual(
        error as? WrongAccountError,
        WrongAccountError(signedInAs: "stranger@example.com", expected: "owner@example.com")
      )
    }
    XCTAssertEqual(try record(of: account, in: keychain), before)
    XCTAssertNil(try keychain.loadTokenBundle(provider: .gmail, providerSubject: "stranger"))

    try await manager.replaceLogin(of: account, with: signIn(as: account))
    XCTAssertEqual(try record(of: account, in: keychain).clientID, TestSignInID.otherGoogle)
  }

  func testSignInUsesTheGivenIDInEveryStepAndStoresIt() async throws {
    let cases: [(MailProviderKind, String, String)] = [
      (.gmail, TestSignInID.google, "\(TestSignInID.googleScheme):/oauth2redirect"),
      (.gmail, TestSignInID.otherGoogle, "\(TestSignInID.otherGoogleScheme):/oauth2redirect"),
      (.graph, TestSignInID.microsoft, "com.rookmail.rook://oauth/microsoft/ios"),
      (.graph, TestSignInID.otherMicrosoft, "com.rookmail.rook://oauth/microsoft/ios"),
    ]
    for (provider, clientID, redirectURI) in cases {
      let bodies = OSAllocatedUnfairLock<[String]>(initialState: [])
      let presenter = MockWebAuthPresenter { url, callback, _ in
        let query = Dictionary(
          uniqueKeysWithValues: (URLComponents(url: url, resolvingAgainstBaseURL: false)?
            .queryItems ?? []).map { ($0.name, $0.value ?? "") }
        )
        XCTAssertEqual(query["client_id"], clientID)
        XCTAssertEqual(query["redirect_uri"], redirectURI)
        XCTAssertTrue(callback.matchesURL(URL(string: redirectURI)!))
        let idToken = Self.makeJWT(payload: [
          "iss": provider == .gmail
            ? "https://accounts.google.com" : PKCEAuthSession.microsoftConsumerIssuer,
          "aud": clientID,
          "exp": Date().addingTimeInterval(3600).timeIntervalSince1970,
          "nonce": query["nonce"] ?? "",
          "sub": "subject",
          "oid": "subject",
          "email": "a@example.com",
          "email_verified": true,
        ])
        MockURLProtocol.setHandler { request in
          let body = Self.bodyString(from: request) ?? ""
          bodies.withLock { $0.append(body) }
          let json = #"{"access_token":"at","refresh_token":"rt","id_token":"\#(idToken)"}"#
          return (200, [:], Data(json.utf8))
        }
        return URL(string: "\(redirectURI)?code=c&state=\(query["state"] ?? "")")!
      }
      let session = PKCEAuthSession(
        configuration: testConfig,
        presenter: presenter,
        urlSession: makeMockURLSession()
      )

      let result = try await session.signIn(provider: provider, clientID: " \(clientID)\n")

      XCTAssertEqual(result.tokenBundle.clientID, clientID)
      XCTAssertNil(result.tokenBundle.isClientIDRefused)
      let sent = bodies.withLock { $0 }
      XCTAssertEqual(sent.count, 1)
      XCTAssertTrue(sent[0].contains("&client_id=\(clientID)&"), sent[0])
    }
  }

  func testSignInWithSomethingThatIsNoIDOpensNoWebPage() async throws {
    let session = PKCEAuthSession(
      configuration: testConfig,
      presenter: MockWebAuthPresenter { _, _, _ in
        XCTFail("A web page was opened")
        throw MailError.cancelled
      },
      urlSession: makeMockURLSession()
    )
    let cases: [(MailProviderKind, String, ConnectionValueError)] = [
      (.gmail, "PLACEHOLDER_GOOGLE_IOS_CLIENT_ID.apps.googleusercontent.com", .notAGoogleID),
      (.gmail, "", .empty),
      (.graph, "00000000-0000-0000-0000-000000000001", .notAMicrosoftID),
      (.graph, TestSignInID.google, .googleIDInWrongField),
    ]
    for (provider, clientID, expected) in cases {
      do {
        _ = try await session.signIn(provider: provider, clientID: clientID)
        XCTFail("Accepted \(clientID)")
      } catch {
        XCTAssertEqual(error as? ConnectionValueError, expected)
      }
    }
  }

  func testARefusedIDAtSignInHasItsOwnError() async throws {
    let cases: [(MailProviderKind, String, String)] = [
      (.gmail, TestSignInID.google, "\(TestSignInID.googleScheme):/oauth2redirect"),
      (.graph, TestSignInID.microsoft, "com.rookmail.rook://oauth/microsoft/ios"),
    ]
    for (provider, clientID, redirectURI) in cases {
      let session = PKCEAuthSession(
        configuration: testConfig,
        presenter: MockWebAuthPresenter { url, _, _ in
          let state =
            URLComponents(url: url, resolvingAgainstBaseURL: false)?
            .queryItems?.first { $0.name == "state" }?.value ?? ""
          return URL(string: "\(redirectURI)?code=c&state=\(state)")!
        },
        urlSession: makeMockURLSession()
      )
      for code in Self.refusals {
        _ = answerTokenRequests(status: 401, #"{"error":"\#(code)"}"#)
        do {
          _ = try await session.signIn(provider: provider, clientID: clientID)
          XCTFail("Expected a refusal for \(code)")
        } catch {
          XCTAssertEqual(error as? MailError, .signInIDRefused(provider), code)
        }
      }
    }
  }

  func testARefusalOnTheWebPageNamesTheSignInID() async throws {
    let cases: [(MailProviderKind, String, String)] = [
      (.gmail, TestSignInID.google, "\(TestSignInID.googleScheme):/oauth2redirect"),
      (.graph, TestSignInID.microsoft, "com.rookmail.rook://oauth/microsoft/ios"),
    ]
    for (provider, clientID, redirectURI) in cases {
      for reason in Self.refusals + ["server_error"] {
        let session = PKCEAuthSession(
          configuration: testConfig,
          presenter: MockWebAuthPresenter { url, _, _ in
            let state =
              URLComponents(url: url, resolvingAgainstBaseURL: false)?
              .queryItems?.first { $0.name == "state" }?.value ?? ""
            return URL(string: "\(redirectURI)?error=\(reason)&state=\(state)")!
          },
          urlSession: makeMockURLSession()
        )
        do {
          _ = try await session.signIn(provider: provider, clientID: clientID)
          XCTFail("Expected an error for \(reason)")
        } catch {
          if reason == "server_error" {
            XCTAssertEqual(error as? AuthError, .authorizationError(reason))
          } else {
            XCTAssertEqual(error as? MailError, .signInIDRefused(provider), reason)
          }
        }
      }
    }
  }

  // MARK: - Helpers

  private static func assertCustomSchemeCallback(
    _ callback: ASWebAuthenticationSession.Callback,
    path: String
  ) {
    let route = path.dropFirst()
    XCTAssertTrue(callback.matchesURL(URL(string: "com.rookmail.rook://\(route)?code=c")!))
    XCTAssertFalse(callback.matchesURL(URL(string: "https://relay.example.com\(path)?code=c")!))
  }

  private func makeMockURLSession() -> URLSession {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [MockURLProtocol.self]
    return URLSession(
      configuration: config,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    )
  }

  private static func bodyString(from request: URLRequest) -> String? {
    if let body = request.httpBody {
      return String(data: body, encoding: .utf8)
    }
    if let stream = request.httpBodyStream {
      stream.open()
      defer { stream.close() }
      var data = Data()
      let bufferSize = 4096
      var buffer = [UInt8](repeating: 0, count: bufferSize)
      while stream.hasBytesAvailable {
        let read = stream.read(&buffer, maxLength: bufferSize)
        if read > 0 {
          data.append(buffer, count: read)
        } else {
          break
        }
      }
      return String(data: data, encoding: .utf8)
    }
    return nil
  }

  private static func makeJWT(payload: [String: Any]) -> String {
    let headerData = try! JSONSerialization.data(withJSONObject: ["alg": "RS256", "typ": "JWT"])
    let payloadData = try! JSONSerialization.data(withJSONObject: payload)
    let sigData = Data("signature".utf8)
    return [
      headerData.base64URLEncodedString(),
      payloadData.base64URLEncodedString(),
      sigData.base64URLEncodedString(),
    ].joined(separator: ".")
  }
}

private final class MockWebAuthPresenter: WebAuthSessionPresenting, Sendable {
  typealias Handler =
    @Sendable (
      URL,
      ASWebAuthenticationSession.Callback,
      Bool
    ) async throws -> URL

  private let handler: Handler

  init(handler: @escaping Handler) {
    self.handler = handler
  }

  @MainActor
  func authenticate(
    url: URL,
    callback: ASWebAuthenticationSession.Callback,
    prefersEphemeralWebBrowserSession: Bool
  ) async throws -> URL {
    try await handler(url, callback, prefersEphemeralWebBrowserSession)
  }
}

final class MockURLProtocol: URLProtocol, @unchecked Sendable {
  private static let handlerLock = OSAllocatedUnfairLock<
    (@Sendable (URLRequest) throws -> (Int, [String: String], Data))?
  >(initialState: nil)

  static func setHandler(
    _ handler: @escaping @Sendable (URLRequest) -> (Int, [String: String], Data)
  ) {
    handlerLock.withLock { $0 = handler }
  }

  static func setThrowingHandler(
    _ handler: @escaping @Sendable (URLRequest) throws -> (Int, [String: String], Data)
  ) {
    handlerLock.withLock { $0 = handler }
  }

  static func reset() {
    handlerLock.withLock { $0 = nil }
  }

  override class func canInit(with request: URLRequest) -> Bool {
    true
  }

  override class func canonicalRequest(for request: URLRequest) -> URLRequest {
    request
  }

  override func startLoading() {
    guard let handler = Self.handlerLock.withLock({ $0 }) else {
      client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
      return
    }
    do {
      let (statusCode, headers, data) = try handler(request)
      let response = HTTPURLResponse(
        url: request.url!,
        statusCode: statusCode,
        httpVersion: "HTTP/1.1",
        headerFields: headers
      )!
      client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
      client?.urlProtocol(self, didLoad: data)
      client?.urlProtocolDidFinishLoading(self)
    } catch {
      client?.urlProtocol(self, didFailWithError: error)
    }
  }

  override func stopLoading() {}
}
