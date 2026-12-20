import Foundation
import MailCore
import Security
import os

public struct OAuthTokenBundle: Codable, Sendable, Equatable {
  public let accessToken: String
  public let refreshToken: String
  public let expiresAt: Date
  public let providerSubject: String
  public let scope: String

  public init(
    accessToken: String,
    refreshToken: String,
    expiresAt: Date,
    providerSubject: String,
    scope: String
  ) {
    self.accessToken = accessToken
    self.refreshToken = refreshToken
    self.expiresAt = expiresAt
    self.providerSubject = providerSubject
    self.scope = scope
  }
}

public enum KeychainError: Error, Sendable, Equatable {
  case unexpectedStatus(OSStatus)
  case invalidData
  case invalidAttribute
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

  func delete(
    service: String,
    account: String
  ) throws

  func deleteAllGenericPasswords(service: String) throws

  func deleteKey(applicationTag: Data) throws
}

public final class SecurityKeychainBacking: KeychainBacking, Sendable {
  public init() {}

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
    guard accessible == (kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String),
      synchronizable == false
    else {
      throw KeychainError.invalidAttribute
    }

    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: service,
      kSecAttrAccount: account,
      kSecAttrSynchronizable: kCFBooleanFalse as Any,
    ]

    let attributesToUpdate: [CFString: Any] = [
      kSecValueData: data,
      kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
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
    addQuery[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    guard addStatus == errSecSuccess else {
      throw KeychainError.unexpectedStatus(addStatus)
    }
  }

  public func delete(
    service: String,
    account: String
  ) throws {
    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: service,
      kSecAttrAccount: account,
      kSecAttrSynchronizable: kCFBooleanFalse as Any,
    ]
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
  }

  private let lock = OSAllocatedUnfairLock(initialState: State())

  public init() {}

  public func read(
    service: String,
    account: String
  ) throws -> Data? {
    let key = StorageKey(service: service, account: account)
    return lock.withLock { $0.items[key]?.data }
  }

  public func write(
    _ data: Data,
    service: String,
    account: String,
    accessible: String,
    synchronizable: Bool
  ) throws {
    let key = StorageKey(service: service, account: account)
    let attrs = KeychainItemAttributes(
      service: service,
      account: account,
      accessible: accessible,
      synchronizable: synchronizable
    )
    lock.withLock {
      $0.items[key] = StoredItem(data: data, attributes: attrs)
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
      accessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
      synchronizable: false
    )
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

  /// Synchronous launch-time reinstall orphan cleanup.
  /// Guarded strictly by `isProtectedDataAvailable == true` to prevent false-positive Keychain wipes
  /// during locked iOS prewarming when UserDefaults/Keychain may be unavailable.
  @discardableResult
  public func cleanupOrphansIfReinstalled(
    keyApplicationTags: [Data],
    isProtectedDataAvailable: Bool
  ) throws -> Bool {
    guard isProtectedDataAvailable else {
      logger.debug("Skipping Keychain reinstall cleanup while protected data is unavailable")
      return false
    }

    if userDefaults.bool(forKey: Self.reinstallSentinelKey) {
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
