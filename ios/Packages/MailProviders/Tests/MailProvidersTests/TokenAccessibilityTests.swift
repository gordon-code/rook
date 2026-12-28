import Foundation
import MailCore
import Security
import XCTest
import os

@testable import MailProviders

final class TokenAccessibilityTests: XCTestCase {
  private static let service = "com.rookmail.test.oauth"
  private static let whenUnlocked = kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
  private static let afterFirstUnlock = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String

  private let testConfig = OAuthClientConfiguration(
    googleIOSClientID: "google-ios-client-id",
    googleIOSRedirectScheme: "com.googleusercontent.apps.google-ios-client-id",
    googleWorkerClientID: "google-worker-client-id",
    microsoftIOSClientID: "00000000-0000-0000-0000-000000000001",
    microsoftWorkerClientID: "00000000-0000-0000-0000-000000000002",
    workerHost: "relay.example.com"
  )

  /// Fails the protection change for chosen items, and counts every write and delete.
  private final class FlakyBacking: KeychainBacking, Sendable {
    let inner = InMemoryKeychainBacking()
    let failingAccounts: Set<String>
    let failsDeletes = OSAllocatedUnfairLock(initialState: false)
    let writesAndDeletes = OSAllocatedUnfairLock(initialState: 0)

    init(failingAccounts: Set<String>) { self.failingAccounts = failingAccounts }

    func read(service: String, account: String) throws -> Data? {
      try inner.read(service: service, account: account)
    }

    func write(
      _ data: Data,
      service: String,
      account: String,
      accessible: String,
      synchronizable: Bool
    ) throws {
      writesAndDeletes.withLock { $0 += 1 }
      try inner.write(
        data,
        service: service,
        account: account,
        accessible: accessible,
        synchronizable: synchronizable
      )
    }

    func updateAccessibility(service: String, account: String, accessible: String) throws {
      if failingAccounts.contains(account) {
        throw KeychainError.unexpectedStatus(errSecInteractionNotAllowed)
      }
      try inner.updateAccessibility(service: service, account: account, accessible: accessible)
    }

    func delete(service: String, account: String) throws {
      writesAndDeletes.withLock { $0 += 1 }
      try inner.delete(service: service, account: account)
    }

    func deleteAllGenericPasswords(service: String) throws {
      writesAndDeletes.withLock { $0 += 1 }
      if failsDeletes.withLock({ $0 }) {
        throw KeychainError.unexpectedStatus(errSecInternalError)
      }
      try inner.deleteAllGenericPasswords(service: service)
    }

    func deleteKey(applicationTag: Data) throws {
      try inner.deleteKey(applicationTag: applicationTag)
    }
  }

  override func tearDown() {
    MockURLProtocol.reset()
    super.tearDown()
  }

  private func makeMockURLSession() -> URLSession {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.protocolClasses = [MockURLProtocol.self]
    return URLSession(configuration: configuration)
  }

  private func makeAccount(
    _ subject: String,
    provider: MailProviderKind = .gmail
  ) -> Account {
    Account(
      provider: provider,
      providerSubject: subject,
      email: "\(subject)@example.com",
      displayName: subject
    )
  }

  private func key(_ account: Account) -> String {
    KeychainStore.accountKey(
      provider: account.provider,
      providerSubject: account.providerSubject
    )
  }

  /// Stores a token readable only while the iPhone is unlocked, as an earlier Rook build did.
  private func storeOldToken(
    for account: Account,
    expiresAt: Date = .distantFuture,
    in backing: any KeychainBacking
  ) throws -> Data {
    let subject = account.providerSubject
    let data = try JSONEncoder().encode(
      OAuthTokenBundle(
        accessToken: "old-at",
        refreshToken: "old-rt",
        expiresAt: expiresAt,
        providerSubject: subject,
        scope: "openid"
      )
    )
    try backing.write(
      data,
      service: Self.service,
      account: key(account),
      accessible: Self.whenUnlocked,
      synchronizable: false
    )
    return data
  }

  // MARK: - Moving tokens that are already on the phone

  func testMoveChangesOnlyTheProtectionOfTokens() throws {
    let backing = FlakyBacking(failingAccounts: [])
    let store = KeychainStore(backing: backing, service: Self.service)
    let account = makeAccount("moved")
    let bytes = try storeOldToken(for: account, in: backing)
    try store.saveBarkCredentials(
      BarkCredentials(
        addressKey: try KeychainStore.generateBarkAddressKey(),
        e2eeKey: try KeychainStore.generateBarkE2EEKey()
      )
    )
    try backing.write(
      Data("device".utf8),
      service: Self.service,
      account: "rook.device_id.v1",
      accessible: Self.whenUnlocked,
      synchronizable: false
    )
    let writesBefore = backing.writesAndDeletes.withLock { $0 }

    XCTAssertTrue(store.migrateTokenAccessibility(for: [account, makeAccount("signed-out")]))

    let attributes = try XCTUnwrap(
      backing.inner.attributes(service: Self.service, account: key(account))
    )
    XCTAssertEqual(attributes.accessible, Self.afterFirstUnlock)
    XCTAssertFalse(attributes.synchronizable)
    XCTAssertEqual(try backing.read(service: Self.service, account: key(account)), bytes)
    XCTAssertEqual(backing.writesAndDeletes.withLock { $0 }, writesBefore)
    for other in [KeychainStore.barkCredentialsAccount, "rook.device_id.v1"] {
      XCTAssertEqual(
        backing.inner.attributes(service: Self.service, account: other)?.accessible,
        Self.whenUnlocked
      )
    }
    XCTAssertTrue(store.migrateTokenAccessibility(for: [account]), "Safe to repeat")
  }

  func testAFailedMoveKeepsTheTokenAndStillMovesTheOthers() throws {
    let stuck = makeAccount("stuck")
    let other = makeAccount("other", provider: .graph)
    let backing = FlakyBacking(failingAccounts: [key(stuck)])
    let store = KeychainStore(backing: backing, service: Self.service)
    _ = try storeOldToken(for: stuck, in: backing)
    _ = try storeOldToken(for: other, in: backing)

    XCTAssertFalse(store.migrateTokenAccessibility(for: [stuck, other]))

    XCTAssertEqual(
      try store.loadTokenBundle(provider: .gmail, providerSubject: "stuck")?.refreshToken,
      "old-rt"
    )
    XCTAssertEqual(
      backing.inner.attributes(service: Self.service, account: key(other))?.accessible,
      Self.afterFirstUnlock
    )
  }

  func testOnlyTheTwoDeviceBoundClassesAreAccepted() {
    let rejected = [
      kSecAttrAccessibleAfterFirstUnlock,
      kSecAttrAccessibleWhenUnlocked,
      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
    ]
    for backing in [SecurityKeychainBacking(), InMemoryKeychainBacking()] as [any KeychainBacking] {
      for accessible in rejected {
        XCTAssertThrowsError(
          try backing.write(
            Data(),
            service: Self.service,
            account: "a",
            accessible: accessible as String,
            synchronizable: false
          )
        ) { XCTAssertEqual($0 as? KeychainError, .invalidAttribute) }
        XCTAssertThrowsError(
          try backing.updateAccessibility(
            service: Self.service,
            account: "a",
            accessible: accessible as String
          )
        ) { XCTAssertEqual($0 as? KeychainError, .invalidAttribute) }
      }
      XCTAssertThrowsError(
        try backing.write(
          Data(),
          service: Self.service,
          account: "a",
          accessible: Self.afterFirstUnlock,
          synchronizable: true
        )
      ) { XCTAssertEqual($0 as? KeychainError, .invalidAttribute) }
    }
  }

  // MARK: - Locked phone

  func testAnUnmovedTokenOnALockedPhoneNeitherSignsOutNorDeletes() async throws {
    let backing = InMemoryKeychainBacking()
    let store = KeychainStore(backing: backing, service: Self.service)
    let account = makeAccount("locked")
    let bytes = try storeOldToken(for: account, in: backing)
    let manager = TokenManager(
      keychainStore: store,
      configuration: testConfig,
      urlSession: makeMockURLSession()
    )

    backing.setLocked(true)
    do {
      _ = try await manager.validAccessToken(for: account)
      XCTFail("A locked item was readable")
    } catch {
      XCTAssertEqual(
        error as? KeychainError,
        .unexpectedStatus(errSecInteractionNotAllowed)
      )
    }
    XCTAssertFalse(store.migrateTokenAccessibility(for: [account]))

    backing.setLocked(false)
    XCTAssertEqual(try backing.read(service: Self.service, account: key(account)), bytes)
    XCTAssertTrue(store.migrateTokenAccessibility(for: [account]))
    backing.setLocked(true)
    let token = try await manager.validAccessToken(for: account)
    XCTAssertEqual(token, "old-at")

    // The first event ever sent is this sign-in, so the locked read reported nothing.
    let bundle = try XCTUnwrap(store.loadTokenBundle(provider: .gmail, providerSubject: "locked"))
    try await manager.storeTokens(bundle, for: account)
    let reported = expectation(description: "The sign-in is reported")
    let updates = manager.authStateUpdates
    let listener = Task {
      for await (_, state) in updates {
        XCTAssertEqual(state, .active)
        reported.fulfill()
        break
      }
    }
    await fulfillment(of: [reported], timeout: 20)
    listener.cancel()
  }

  func testARefreshOnALockedPhoneStoresTheRotatedToken() async throws {
    let backing = InMemoryKeychainBacking()
    let store = KeychainStore(backing: backing, service: Self.service)
    let account = makeAccount("rotate", provider: .graph)
    _ = try storeOldToken(for: account, expiresAt: .distantPast, in: backing)
    XCTAssertTrue(store.migrateTokenAccessibility(for: [account]))
    backing.setLocked(true)
    MockURLProtocol.setHandler { _ in
      let json = #"{"access_token":"at-new","refresh_token":"rt-new","expires_in":3600}"#
      return (200, [:], Data(json.utf8))
    }
    let manager = TokenManager(
      keychainStore: store,
      configuration: testConfig,
      urlSession: makeMockURLSession()
    )

    let token = try await manager.validAccessToken(for: account)

    XCTAssertEqual(token, "at-new")
    XCTAssertEqual(
      try store.loadTokenBundle(provider: .graph, providerSubject: "rotate")?.refreshToken,
      "rt-new"
    )
    XCTAssertEqual(
      backing.attributes(service: Self.service, account: key(account))?.accessible,
      Self.afterFirstUnlock
    )
  }

  // MARK: - Reinstall cleanup

  func testAFailedCleanupRunsAgain() throws {
    let suiteName = "com.rookmail.tests.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName)!
    defer { defaults.removePersistentDomain(forName: suiteName) }
    let backing = FlakyBacking(failingAccounts: [])
    let store = KeychainStore(backing: backing, service: Self.service, userDefaults: defaults)
    _ = try storeOldToken(for: makeAccount("orphan"), in: backing)

    backing.failsDeletes.withLock { $0 = true }
    XCTAssertThrowsError(
      try store.cleanupOrphansIfReinstalled(
        keyApplicationTags: [],
        isProtectedDataAvailable: true,
        hasExistingDatabase: false
      )
    )
    XCTAssertFalse(defaults.bool(forKey: KeychainStore.reinstallSentinelKey))

    backing.failsDeletes.withLock { $0 = false }
    XCTAssertTrue(
      try store.cleanupOrphansIfReinstalled(
        keyApplicationTags: [],
        isProtectedDataAvailable: true,
        hasExistingDatabase: false
      )
    )
    XCTAssertNil(try store.loadTokenBundle(provider: .gmail, providerSubject: "orphan"))
  }

  func testAnExistingDatabaseIsNeverAReinstall() throws {
    let suiteName = "com.rookmail.tests.\(UUID().uuidString)"
    let defaults = UserDefaults(suiteName: suiteName)!
    defer { defaults.removePersistentDomain(forName: suiteName) }
    let backing = InMemoryKeychainBacking()
    let store = KeychainStore(backing: backing, service: Self.service, userDefaults: defaults)
    let account = makeAccount("kept")
    _ = try storeOldToken(for: account, in: backing)

    // The marker can read as missing in a process that started before the first unlock.
    XCTAssertFalse(
      try store.cleanupOrphansIfReinstalled(
        keyApplicationTags: [],
        isProtectedDataAvailable: true,
        hasExistingDatabase: true
      )
    )
    XCTAssertNotNil(try store.loadTokenBundle(provider: .gmail, providerSubject: "kept"))
    XCTAssertFalse(defaults.bool(forKey: KeychainStore.reinstallSentinelKey))

    XCTAssertTrue(
      try store.cleanupOrphansIfReinstalled(
        keyApplicationTags: [],
        isProtectedDataAvailable: true,
        hasExistingDatabase: false
      )
    )
    XCTAssertNil(try store.loadTokenBundle(provider: .gmail, providerSubject: "kept"))
  }
}
