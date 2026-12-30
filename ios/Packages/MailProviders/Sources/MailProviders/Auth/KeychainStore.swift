import Foundation
import MailCore
import Security
import os

/// One login: its tokens and the client ID they were issued to. They are only valid together, so they
/// are stored as one Keychain item.
public struct OAuthTokenBundle: Codable, Sendable, Equatable {
  public let accessToken: String
  public let refreshToken: String
  public let expiresAt: Date
  public let providerSubject: String
  public let scope: String
  /// The client ID that every refresh must use. Missing in logins made before Rook stored it.
  public let clientID: String?
  /// `true` once the provider refused `clientID` during a refresh.
  public let isClientIDRefused: Bool?

  /// `clientID` has no default value, so that no copy of a login can lose it unnoticed.
  public init(
    accessToken: String,
    refreshToken: String,
    expiresAt: Date,
    providerSubject: String,
    scope: String,
    clientID: String?,
    isClientIDRefused: Bool? = nil
  ) {
    self.accessToken = accessToken
    self.refreshToken = refreshToken
    self.expiresAt = expiresAt
    self.providerSubject = providerSubject
    self.scope = scope
    self.clientID = clientID
    self.isClientIDRefused = isClientIDRefused
  }

  /// The client ID to refresh with, or `nil` if this record counts as no login.
  var usableClientID: String? {
    guard let clientID, !clientID.isEmpty, !refreshToken.isEmpty, isClientIDRefused != true else {
      return nil
    }
    return clientID
  }

  /// What remains of a login that the provider ended.
  func withoutTokens() -> OAuthTokenBundle {
    OAuthTokenBundle(
      accessToken: "",
      refreshToken: "",
      expiresAt: expiresAt,
      providerSubject: providerSubject,
      scope: scope,
      clientID: clientID
    )
  }

  func withRefusedClientID() -> OAuthTokenBundle {
    OAuthTokenBundle(
      accessToken: accessToken,
      refreshToken: refreshToken,
      expiresAt: expiresAt,
      providerSubject: providerSubject,
      scope: scope,
      clientID: clientID,
      isClientIDRefused: true
    )
  }
}

public enum KeychainError: Error, Sendable, Equatable {
  case unexpectedStatus(OSStatus)
  case invalidData
  case invalidAttribute
  case invalidBarkCredentials
}

extension KeychainError: LocalizedError {
  public var errorDescription: String? {
    switch self {
    case .unexpectedStatus(let status):
      "The iPhone Keychain failed (status \(status)). Unlock the iPhone and try again."
    case .invalidData:
      "The Keychain returned unreadable data. Restart Rook and try again."
    case .invalidAttribute:
      "The Keychain item could not be stored with the required protection. Restart Rook and try again."
    case .invalidBarkCredentials:
      "The Bark encryption key must be exactly 32 characters. Tap Generate to make a new one."
    }
  }
}

/// The two secrets the Bark app shares with the relay, bound to the relay host they belong to.
public struct BarkCredentials: Codable, Sendable, Equatable {
  public let addressKey: String
  public let e2eeKey: String
  /// Lowercase relay host this Bark setup belongs to. Missing in records from earlier builds.
  public let relayHost: String?

  /// `relayHost` has no default value, so no caller can save credentials without binding a relay.
  public init(addressKey: String, e2eeKey: String, relayHost: String?) {
    self.addressKey = addressKey
    self.e2eeKey = e2eeKey
    self.relayHost = relayHost
  }
}

public struct KeychainItemAttributes: Sendable, Equatable {
  public let service: String
  public let account: String
  public let accessible: String
  public let synchronizable: Bool

  public init(
    service: String,
    account: String,
    accessible: String,
    synchronizable: Bool
  ) {
    self.service = service
    self.account = account
    self.accessible = accessible
    self.synchronizable = synchronizable
  }
}

public protocol KeychainBacking: Sendable {
  func read(
    service: String,
    account: String
  ) throws -> Data?

  func write(
    _ data: Data,
    service: String,
    account: String,
    accessible: String,
    synchronizable: Bool
  ) throws

  /// Changes when an item can be read, without touching its value. Does nothing if it is missing.
  func updateAccessibility(
    service: String,
    account: String,
    accessible: String
  ) throws

  func delete(
    service: String,
    account: String
  ) throws

  func deleteAllGenericPasswords(service: String) throws

  func deleteKey(applicationTag: Data) throws
}

extension KeychainBacking {
  /// Items never leave this device, so only two protection classes are allowed.
  static func validate(accessible: String) throws {
    guard
      accessible == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
        || accessible == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String
    else {
      throw KeychainError.invalidAttribute
    }
  }
}

public final class SecurityKeychainBacking: KeychainBacking, Sendable {
  public init() {}

  private static func itemQuery(service: String, account: String) -> [CFString: Any] {
    [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: service,
      kSecAttrAccount: account,
      kSecAttrSynchronizable: kCFBooleanFalse as Any,
    ]
  }

  public func read(
    service: String,
    account: String
  ) throws -> Data? {
    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: service,
      kSecAttrAccount: account,
      kSecAttrSynchronizable: kCFBooleanFalse as Any,
      kSecReturnData: kCFBooleanTrue as Any,
      kSecMatchLimit: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
      return nil
    }
    guard status == errSecSuccess else {
      throw KeychainError.unexpectedStatus(status)
    }
    guard let data = item as? Data else {
      throw KeychainError.invalidData
    }
    return data
  }

  public func write(
    _ data: Data,
    service: String,
    account: String,
    accessible: String,
    synchronizable: Bool
  ) throws {
    try Self.validate(accessible: accessible)
    guard !synchronizable else { throw KeychainError.invalidAttribute }

    let query = Self.itemQuery(service: service, account: account)

    let attributesToUpdate: [CFString: Any] = [
      kSecValueData: data,
      kSecAttrAccessible: accessible,
      kSecAttrSynchronizable: kCFBooleanFalse as Any,
    ]

    let updateStatus = SecItemUpdate(query as CFDictionary, attributesToUpdate as CFDictionary)
    if updateStatus == errSecSuccess {
      return
    }
    guard updateStatus == errSecItemNotFound else {
      throw KeychainError.unexpectedStatus(updateStatus)
    }

    var addQuery = query
    addQuery[kSecValueData] = data
    addQuery[kSecAttrAccessible] = accessible
    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    guard addStatus == errSecSuccess else {
      throw KeychainError.unexpectedStatus(addStatus)
    }
  }

  public func updateAccessibility(
    service: String,
    account: String,
    accessible: String
  ) throws {
    try Self.validate(accessible: accessible)
    let query = Self.itemQuery(service: service, account: account)
    let status = SecItemUpdate(
      query as CFDictionary,
      [kSecAttrAccessible: accessible] as CFDictionary
    )
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw KeychainError.unexpectedStatus(status)
    }
  }

  public func delete(
    service: String,
    account: String
  ) throws {
    let query = Self.itemQuery(service: service, account: account)
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw KeychainError.unexpectedStatus(status)
    }
  }

  public func deleteAllGenericPasswords(service: String) throws {
    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: service,
      kSecAttrSynchronizable: kSecAttrSynchronizableAny,
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw KeychainError.unexpectedStatus(status)
    }
  }

  public func deleteKey(applicationTag: Data) throws {
    let query: [CFString: Any] = [
      kSecClass: kSecClassKey,
      kSecAttrApplicationTag: applicationTag,
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw KeychainError.unexpectedStatus(status)
    }
  }
}

public final class InMemoryKeychainBacking: KeychainBacking, Sendable {
  private struct StorageKey: Hashable, Sendable {
    let service: String
    let account: String
  }

  private struct StoredItem: Sendable {
    let data: Data
    let attributes: KeychainItemAttributes
  }

  private struct State: Sendable {
    var items: [StorageKey: StoredItem] = [:]
    var keys: [Data: Data] = [:]
    var isLocked = false

    func readableItem(_ key: StorageKey) throws -> StoredItem? {
      guard let item = items[key] else { return nil }
      if isLocked,
        item.attributes.accessible == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
      {
        throw KeychainError.unexpectedStatus(errSecInteractionNotAllowed)
      }
      return item
    }
  }

  private let lock = OSAllocatedUnfairLock(initialState: State())

  public init() {}

  /// Acts like an iPhone locked after its first unlock.
  public func setLocked(_ isLocked: Bool) {
    lock.withLock { $0.isLocked = isLocked }
  }

  public func read(
    service: String,
    account: String
  ) throws -> Data? {
    let key = StorageKey(service: service, account: account)
    return try lock.withLock { try $0.readableItem(key)?.data }
  }

  public func write(
    _ data: Data,
    service: String,
    account: String,
    accessible: String,
    synchronizable: Bool
  ) throws {
    try Self.validate(accessible: accessible)
    guard !synchronizable else { throw KeychainError.invalidAttribute }
    let key = StorageKey(service: service, account: account)
    let attrs = KeychainItemAttributes(
      service: service,
      account: account,
      accessible: accessible,
      synchronizable: synchronizable
    )
    try lock.withLock {
      // A locked iPhone cannot replace an item that needs it unlocked.
      _ = try $0.readableItem(key)
      $0.items[key] = StoredItem(data: data, attributes: attrs)
    }
  }

  public func updateAccessibility(
    service: String,
    account: String,
    accessible: String
  ) throws {
    try Self.validate(accessible: accessible)
    let key = StorageKey(service: service, account: account)
    try lock.withLock {
      guard let item = try $0.readableItem(key) else { return }
      $0.items[key] = StoredItem(
        data: item.data,
        attributes: KeychainItemAttributes(
          service: service,
          account: account,
          accessible: accessible,
          synchronizable: item.attributes.synchronizable
        )
      )
    }
  }

  public func delete(
    service: String,
    account: String
  ) throws {
    let key = StorageKey(service: service, account: account)
    lock.withLock {
      _ = $0.items.removeValue(forKey: key)
    }
  }

  public func deleteAllGenericPasswords(service: String) throws {
    lock.withLock { state in
      state.items = state.items.filter { $0.key.service != service }
    }
  }

  public func deleteKey(applicationTag: Data) throws {
    lock.withLock { state in
      _ = state.keys.removeValue(forKey: applicationTag)
    }
  }

  public func attributes(
    service: String,
    account: String
  ) -> KeychainItemAttributes? {
    let key = StorageKey(service: service, account: account)
    return lock.withLock { $0.items[key]?.attributes }
  }

  public func itemCount(service: String) -> Int {
    lock.withLock { state in
      state.items.keys.filter { $0.service == service }.count
    }
  }

  public func addTestKey(
    applicationTag: Data,
    keyData: Data = Data([0x01, 0x02, 0x03])
  ) {
    lock.withLock { state in
      state.keys[applicationTag] = keyData
    }
  }

  public func hasKey(applicationTag: Data) -> Bool {
    lock.withLock { $0.keys[applicationTag] != nil }
  }
}

public final class KeychainStore: Sendable {
  public static let defaultService = "com.rookmail.Rook.oauth"
  public static let reinstallSentinelKey = "com.rookmail.Rook.keychainInitialized.v1"
  public static let barkCredentialsAccount = "rook.bark_credentials.v1"

  private let backing: any KeychainBacking
  private let service: String
  private nonisolated(unsafe) let userDefaults: UserDefaults
  private let logger = MailLogger(category: "KeychainStore")
  private let encoder = JSONEncoder()
  private let decoder = JSONDecoder()

  public init(
    backing: any KeychainBacking = SecurityKeychainBacking(),
    service: String = KeychainStore.defaultService,
    userDefaults: UserDefaults = .standard
  ) {
    self.backing = backing
    self.service = service
    self.userDefaults = userDefaults
  }

  public static func accountKey(
    provider: MailProviderKind,
    providerSubject: String
  ) -> String {
    "\(provider.rawValue):\(providerSubject)"
  }

  /// Readable while the iPhone is locked, once it was unlocked after a restart, so that a push can
  /// load new mail. Every other Rook item is readable only while the iPhone is unlocked.
  private static let tokenAccessibility =
    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String

  public func saveTokenBundle(
    _ bundle: OAuthTokenBundle,
    provider: MailProviderKind
  ) throws {
    let data = try encoder.encode(bundle)
    let account = Self.accountKey(
      provider: provider,
      providerSubject: bundle.providerSubject
    )
    try backing.write(
      data,
      service: service,
      account: account,
      accessible: Self.tokenAccessibility,
      synchronizable: false
    )
  }

  /// Makes tokens stored by earlier builds readable after the first unlock. Needs an unlocked
  /// iPhone. A token that cannot be changed stays as it was, so this is safe to repeat.
  /// Returns `false` if any token was left unchanged by an error.
  @discardableResult
  public func migrateTokenAccessibility(for accounts: [Account]) -> Bool {
    var succeeded = true
    for account in accounts {
      do {
        try backing.updateAccessibility(
          service: service,
          account: Self.accountKey(
            provider: account.provider,
            providerSubject: account.providerSubject
          ),
          accessible: Self.tokenAccessibility
        )
      } catch {
        succeeded = false
        logger.error("Could not change the protection of a sign-in token: \(error)")
      }
    }
    return succeeded
  }

  public func loadTokenBundle(
    provider: MailProviderKind,
    providerSubject: String
  ) throws -> OAuthTokenBundle? {
    let account = Self.accountKey(
      provider: provider,
      providerSubject: providerSubject
    )
    guard let data = try backing.read(service: service, account: account) else {
      return nil
    }
    return try decoder.decode(OAuthTokenBundle.self, from: data)
  }

  public func deleteTokenBundle(
    provider: MailProviderKind,
    providerSubject: String
  ) throws {
    let account = Self.accountKey(
      provider: provider,
      providerSubject: providerSubject
    )
    try backing.delete(service: service, account: account)
  }

  // MARK: - Bark Credentials

  public static func validateBarkCredentials(_ credentials: BarkCredentials) throws {
    let address = credentials.addressKey.utf8
    let isBase64URL: (UInt8) -> Bool = { byte in
      (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte)
        || (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(byte)
        || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
        || byte == UInt8(ascii: "-") || byte == UInt8(ascii: "_")
    }
    let key = credentials.e2eeKey.utf8
    // Bark reads the key as 32 bytes of printable ASCII.
    let printableASCII: ClosedRange<UInt8> = 0x21...0x7E
    guard address.count == 43, address.allSatisfy(isBase64URL),
      key.count == 32, key.allSatisfy(printableASCII.contains),
      let host = credentials.relayHost,
      let normalizedHost = try? RelayAddress(host),
      normalizedHost.host == host
    else {
      throw KeychainError.invalidBarkCredentials
    }
  }

  public static func generateBarkE2EEKey() throws -> String {
    try randomBase64URL(byteCount: 24)
  }

  public static func generateBarkAddressKey() throws -> String {
    try randomBase64URL(byteCount: 32)
  }

  private static func randomBase64URL(byteCount: Int) throws -> String {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
    guard status == errSecSuccess else {
      throw KeychainError.unexpectedStatus(status)
    }
    return Data(bytes).base64URLEncodedString()
  }

  public func saveBarkCredentials(_ credentials: BarkCredentials) throws {
    try Self.validateBarkCredentials(credentials)
    try backing.write(
      try encoder.encode(credentials),
      service: service,
      account: Self.barkCredentialsAccount,
      accessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
      synchronizable: false
    )
  }

  public func loadBarkCredentials() -> BarkCredentials? {
    do {
      guard
        let data = try backing.read(service: service, account: Self.barkCredentialsAccount)
      else {
        return nil
      }
      return try decoder.decode(BarkCredentials.self, from: data)
    } catch {
      logger.error("Could not read Bark credentials: \(error)")
      return nil
    }
  }

  /// Returns saved Bark credentials only when they carry a valid relay host matching `expectedHost`.
  /// When saved credentials have no host or belong to a different host and `canPurge` is `true`,
  /// deletes them from the Keychain and returns the purged record so callers can refuse to reuse
  /// its `e2eeKey` on another relay. Never deletes on a Keychain read error (e.g. while locked).
  public func loadOrPurgeBarkCredentials(
    forRelayHost expectedHost: String?,
    canPurge: Bool = true
  ) -> (credentials: BarkCredentials?, purged: BarkCredentials?) {
    let data: Data?
    do {
      data = try backing.read(service: service, account: Self.barkCredentialsAccount)
    } catch {
      logger.error("Could not read Bark credentials: \(error)")
      return (nil, nil)
    }
    guard let data else { return (nil, nil) }

    guard let decoded = try? decoder.decode(BarkCredentials.self, from: data) else {
      if canPurge {
        try? deleteBarkCredentials()
      }
      return (nil, nil)
    }

    if let host = decoded.relayHost,
      let normalized = try? RelayAddress(host),
      normalized.host == host,
      let expectedHost,
      host == expectedHost
    {
      return (decoded, nil)
    }

    if canPurge {
      try? deleteBarkCredentials()
      return (nil, decoded)
    }
    return (nil, nil)
  }

  public func deleteBarkCredentials() throws {
    try backing.delete(service: service, account: Self.barkCredentialsAccount)
  }

  /// Synchronous launch-time reinstall orphan cleanup.
  /// Guarded strictly by `isProtectedDataAvailable == true` to prevent false-positive Keychain wipes
  /// during locked iOS prewarming when UserDefaults/Keychain may be unavailable.
  /// A reinstall always removes the database, so an existing one also prevents a wipe: UserDefaults
  /// can read as empty in a process that started before the first unlock.
  @discardableResult
  public func cleanupOrphansIfReinstalled(
    keyApplicationTags: [Data],
    isProtectedDataAvailable: Bool,
    hasExistingDatabase: Bool
  ) throws -> Bool {
    guard isProtectedDataAvailable else {
      logger.debug("Skipping Keychain reinstall cleanup while protected data is unavailable")
      return false
    }

    if hasExistingDatabase || userDefaults.bool(forKey: Self.reinstallSentinelKey) {
      return false
    }

    try backing.deleteAllGenericPasswords(service: service)
    for tag in keyApplicationTags {
      try backing.deleteKey(applicationTag: tag)
    }
    userDefaults.set(true, forKey: Self.reinstallSentinelKey)
    logger.info("Completed reinstall Keychain orphan cleanup")
    return true
  }
}
