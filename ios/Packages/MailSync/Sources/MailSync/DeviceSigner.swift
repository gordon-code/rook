import CryptoKit
import Foundation
import MailCore
import MailProviders
import Security
import os

public enum DeviceSignerError: Error, Sendable, Equatable {
  case keyGenerationFailed(OSStatus)
  case keyExtractionFailed
  case signingFailed
  case deviceNotRegistered
  case randomGenerationFailed
  case invalidEnrollSecret
  case invalidRelayHost
  case relayHostMismatch
}

extension DeviceSignerError: LocalizedError {
  public var errorDescription: String? {
    switch self {
    case .keyGenerationFailed(let status):
      "This iPhone could not create its signing key (status \(status)). Unlock it and try again."
    case .keyExtractionFailed:
      "This iPhone could not read its signing key. Restart Rook and try again."
    case .signingFailed:
      "This iPhone could not sign the request. Unlock it and try again."
    case .deviceNotRegistered:
      "This iPhone is not enrolled. Enter the enrollment secret in Settings and save again."
    case .randomGenerationFailed:
      "This iPhone could not generate a random value. Restart Rook and try again."
    case .invalidEnrollSecret:
      "The enrollment secret is empty. Enter the relay's secret and try again."
    case .invalidRelayHost:
      "The relay address is not valid. Check the relay address in Settings."
    case .relayHostMismatch:
      "This request does not match the enrolled relay."
    }
  }
}

/// The device ID and the relay host it was enrolled with, stored in one Keychain item so they
/// can never drift apart.
public struct DeviceEnrollment: Codable, Sendable, Equatable {
  public let deviceId: String
  public let relayHost: String

  public init(deviceId: String, relayHost: String) {
    self.deviceId = deviceId
    self.relayHost = relayHost
  }
}

public struct P256PublicKeyJWK: Codable, Sendable, Equatable {
  public let crv: String
  public let kty: String
  public let x: String
  public let y: String

  public init(
    x: String,
    y: String
  ) {
    self.crv = "P-256"
    self.kty = "EC"
    self.x = x
    self.y = y
  }

  public var canonicalJSON: String {
    #"{"crv":"\#(crv)","kty":"\#(kty)","x":"\#(x)","y":"\#(y)"}"#
  }
}

/// What a device sends to prove it knows the enrollment secret and holds its signing key.
public struct EnrollmentProof: Sendable, Equatable {
  public let publicKeyJWK: P256PublicKeyJWK
  public let enrollProof: String
  public let keyPopSignature: String

  public init(
    publicKeyJWK: P256PublicKeyJWK,
    enrollProof: String,
    keyPopSignature: String
  ) {
    self.publicKeyJWK = publicKeyJWK
    self.enrollProof = enrollProof
    self.keyPopSignature = keyPopSignature
  }
}

public protocol DeviceKeyBacking: Sendable {
  func publicKeyJWK() throws -> P256PublicKeyJWK
  func signRawP1363(_ message: Data) throws -> Data
  func rotateKey() throws
  func deleteKey() throws
}

public final class InMemoryDeviceKeyBacking: DeviceKeyBacking, Sendable {
  private let lock: OSAllocatedUnfairLock<P256.Signing.PrivateKey?>

  public init(privateKey: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) {
    lock = OSAllocatedUnfairLock(initialState: privateKey)
  }

  private func currentKey() -> P256.Signing.PrivateKey {
    lock.withLock { stored in
      if let stored { return stored }
      let created = P256.Signing.PrivateKey()
      stored = created
      return created
    }
  }

  public func publicKeyJWK() throws -> P256PublicKeyJWK {
    let raw = currentKey().publicKey.rawRepresentation
    guard raw.count == 64 else {
      throw DeviceSignerError.keyExtractionFailed
    }
    let x = raw.prefix(32).base64URLEncodedString()
    let y = raw.suffix(32).base64URLEncodedString()
    return P256PublicKeyJWK(x: x, y: y)
  }

  public func signRawP1363(_ message: Data) throws -> Data {
    try currentKey().signature(for: message).rawRepresentation
  }

  public func rotateKey() throws {
    lock.withLock { $0 = P256.Signing.PrivateKey() }
  }

  public func deleteKey() throws {
    lock.withLock { $0 = nil }
  }
}

public final class SecureEnclaveKeyBacking: DeviceKeyBacking, Sendable {
  private let applicationTag: Data
  private let lock = OSAllocatedUnfairLock<Void>(initialState: ())

  public init(applicationTag: Data = DeviceSigner.keyApplicationTag) {
    self.applicationTag = applicationTag
  }

  public func publicKeyJWK() throws -> P256PublicKeyJWK {
    try lock.withLock {
      let privateKey = try loadOrCreatePrivateKey()
      guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
        throw DeviceSignerError.keyExtractionFailed
      }
      var error: Unmanaged<CFError>?
      guard let external = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
        throw DeviceSignerError.keyExtractionFailed
      }
      // Uncompressed ANSI X9.63 P-256 point: 0x04 || X(32) || Y(32)
      guard external.count == 65, external[0] == 0x04 else {
        throw DeviceSignerError.keyExtractionFailed
      }
      let x = external[1..<33].base64URLEncodedString()
      let y = external[33..<65].base64URLEncodedString()
      return P256PublicKeyJWK(x: x, y: y)
    }
  }

  public func signRawP1363(_ message: Data) throws -> Data {
    try lock.withLock {
      let privateKey = try loadOrCreatePrivateKey()
      var error: Unmanaged<CFError>?
      guard
        let derSignature = SecKeyCreateSignature(
          privateKey,
          .ecdsaSignatureMessageX962SHA256,
          message as CFData,
          &error
        ) as Data?
      else {
        throw DeviceSignerError.signingFailed
      }
      let parsed = try P256.Signing.ECDSASignature(derRepresentation: derSignature)
      return parsed.rawRepresentation
    }
  }

  public func rotateKey() throws {
    try lock.withLock {
      let deleteQuery: [CFString: Any] = [
        kSecClass: kSecClassKey,
        kSecAttrApplicationTag: applicationTag,
      ]
      SecItemDelete(deleteQuery as CFDictionary)
      _ = try createPrivateKey()
    }
  }

  public func deleteKey() throws {
    try lock.withLock {
      let deleteQuery: [CFString: Any] = [
        kSecClass: kSecClassKey,
        kSecAttrApplicationTag: applicationTag,
      ]
      let status = SecItemDelete(deleteQuery as CFDictionary)
      guard status == errSecSuccess || status == errSecItemNotFound else {
        throw DeviceSignerError.keyGenerationFailed(status)
      }
    }
  }

  private func loadOrCreatePrivateKey() throws -> SecKey {
    let query: [CFString: Any] = [
      kSecClass: kSecClassKey,
      kSecAttrApplicationTag: applicationTag,
      kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef: true,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecSuccess, let key = item {
      // swiftlint:disable:next force_cast
      return key as! SecKey
    }
    guard status == errSecItemNotFound else {
      throw DeviceSignerError.keyGenerationFailed(status)
    }
    return try createPrivateKey()
  }

  private func createPrivateKey() throws -> SecKey {
    #if targetEnvironment(simulator)
      let attributes: [CFString: Any] = [
        kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits: 256,
        kSecPrivateKeyAttrs: [
          kSecAttrIsPermanent: true,
          kSecAttrApplicationTag: applicationTag,
          kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ] as [CFString: Any],
      ]
    #else
      var accessError: Unmanaged<CFError>?
      guard
        let accessControl = SecAccessControlCreateWithFlags(
          nil,
          kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
          .privateKeyUsage,
          &accessError
        )
      else {
        throw DeviceSignerError.keyGenerationFailed(errSecParam)
      }
      let attributes: [CFString: Any] = [
        kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits: 256,
        kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
        kSecPrivateKeyAttrs: [
          kSecAttrIsPermanent: true,
          kSecAttrApplicationTag: applicationTag,
          kSecAttrAccessControl: accessControl,
        ] as [CFString: Any],
      ]
    #endif

    var error: Unmanaged<CFError>?
    guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
      throw DeviceSignerError.keyGenerationFailed(errSecParam)
    }
    return privateKey
  }
}

public final class DeviceSigner: Sendable {
  public static let keyApplicationTag: Data = Data("com.rookmail.Rook.deviceSigningKey.v1".utf8)
  private static let deviceIdAccount = "rook.device_id.v1"

  private let keyBacking: any DeviceKeyBacking
  private let keychainBacking: any KeychainBacking
  private let keychainService: String
  private let now: @Sendable () -> Date

  public init(
    keyBacking: any DeviceKeyBacking = SecureEnclaveKeyBacking(),
    keychainBacking: any KeychainBacking = SecurityKeychainBacking(),
    keychainService: String = KeychainStore.defaultService,
    now: @escaping @Sendable () -> Date = { Date() }
  ) {
    self.keyBacking = keyBacking
    self.keychainBacking = keychainBacking
    self.keychainService = keychainService
    self.now = now
  }

  /// Returns the saved enrollment when it carries both a device ID and a valid relay host.
  /// An old enrollment without a host (such as a bare device ID from an earlier build) is cleared
  /// and treated as not enrolled. A Keychain read error propagates without clearing anything.
  public func loadEnrollment() throws -> DeviceEnrollment? {
    guard
      let data = try keychainBacking.read(service: keychainService, account: Self.deviceIdAccount)
    else {
      return nil
    }
    if let decoded = try? JSONDecoder().decode(DeviceEnrollment.self, from: data),
      !decoded.deviceId.isEmpty,
      let validHost = try? RelayAddress(decoded.relayHost),
      validHost.host == decoded.relayHost
    {
      return decoded
    }
    try? clearSavedDeviceIdentity()
    return nil
  }

  public func loadDeviceId() throws -> String? {
    try loadEnrollment()?.deviceId
  }

  public func saveEnrollment(_ enrollment: DeviceEnrollment) throws {
    guard !enrollment.deviceId.isEmpty,
      let validHost = try? RelayAddress(enrollment.relayHost)
    else {
      throw DeviceSignerError.invalidRelayHost
    }
    let normalized = DeviceEnrollment(deviceId: enrollment.deviceId, relayHost: validHost.host)
    let data = try JSONEncoder().encode(normalized)
    try keychainBacking.write(
      data,
      service: keychainService,
      account: Self.deviceIdAccount,
      accessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
      synchronizable: false
    )
  }

  public func clearDeviceId() throws {
    try keychainBacking.delete(service: keychainService, account: Self.deviceIdAccount)
  }

  public func publicKeyJWK() throws -> P256PublicKeyJWK {
    try keyBacking.publicKeyJWK()
  }

  public func canonicalPublicKeyJwk() throws -> String {
    try keyBacking.publicKeyJWK().canonicalJSON
  }

  public func clearSavedDeviceIdentity() throws {
    try clearDeviceId()
    try keyBacking.deleteKey()
  }

  /// Builds the registration proof for `challenge`. The secret is only used here and is never stored.
  public func signEnrollmentProof(
    challenge: String,
    enrollSecret: String,
    forceRotateKey: Bool = false
  ) throws -> EnrollmentProof {
    let secret = enrollSecret.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !secret.isEmpty else {
      throw DeviceSignerError.invalidEnrollSecret
    }
    if forceRotateKey {
      try keyBacking.rotateKey()
    }
    let jwk = try keyBacking.publicKeyJWK()

    let proof = HMAC<SHA256>.authenticationCode(
      for: Data("\(challenge)|\(jwk.canonicalJSON)".utf8),
      using: SymmetricKey(data: Data(secret.utf8))
    )
    let popMessage = "REGISTER\n/v1/devices/register\n\(challenge)\n\(jwk.canonicalJSON)"
    let signature = try keyBacking.signRawP1363(Data(popMessage.utf8))

    return EnrollmentProof(
      publicKeyJWK: jwk,
      enrollProof: Data(proof).base64URLEncodedString(),
      keyPopSignature: signature.base64URLEncodedString()
    )
  }

  public func signRequest(
    _ request: URLRequest,
    bodyData: Data = Data()
  ) throws -> URLRequest {
    guard let enrollment = try loadEnrollment() else {
      throw DeviceSignerError.deviceNotRegistered
    }
    guard let url = request.url else {
      throw DeviceSignerError.signingFailed
    }
    guard url.scheme?.lowercased() == "https",
      url.host?.lowercased() == enrollment.relayHost
    else {
      throw DeviceSignerError.relayHostMismatch
    }
    let deviceId = enrollment.deviceId

    let effectiveBody = bodyData.isEmpty ? (request.httpBody ?? Data()) : bodyData
    let method = (request.httpMethod ?? "GET").uppercased()
    let pathname = url.path.isEmpty ? "/" : url.path
    let timestamp = String(Int64(now().timeIntervalSince1970))
    let nonce = try generateHexNonce(byteCount: 16)
    let bodyDigestHex = effectiveBody.sha256Hex()

    // Canonical string: METHOD\nPATHNAME\nDEVICE_ID\nLOWERCASE_HEX_SHA256(BODY)\nTIMESTAMP\nNONCE
    let canonicalMessage = [
      method,
      pathname,
      deviceId,
      bodyDigestHex,
      timestamp,
      nonce,
    ].joined(separator: "\n")

    let rawSignature = try keyBacking.signRawP1363(Data(canonicalMessage.utf8))
    let signatureB64Url = rawSignature.base64URLEncodedString()

    var signed = request
    signed.httpBody = effectiveBody.isEmpty ? request.httpBody : effectiveBody
    signed.setValue(deviceId, forHTTPHeaderField: "X-Device-Id")
    signed.setValue(timestamp, forHTTPHeaderField: "X-Timestamp")
    signed.setValue(nonce, forHTTPHeaderField: "X-Nonce")
    signed.setValue(signatureB64Url, forHTTPHeaderField: "X-Signature")
    return signed
  }

  private func generateHexNonce(byteCount: Int) throws -> String {
    var bytes = [UInt8](repeating: 0, count: byteCount)
    let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
    guard status == errSecSuccess else {
      throw DeviceSignerError.randomGenerationFailed
    }
    return bytes.map { String(format: "%02x", $0) }.joined()
  }
}
