import CryptoKit
import DeviceCheck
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
  case appAttestUnsupported
  case randomGenerationFailed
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

public struct AppAttestPayload: Sendable, Equatable {
  public let keyId: String
  public let attestation: String

  public init(
    keyId: String,
    attestation: String
  ) {
    self.keyId = keyId
    self.attestation = attestation
  }
}

public protocol DeviceKeyBacking: Sendable {
  func publicKeyJWK() throws -> P256PublicKeyJWK
  func signRawP1363(_ message: Data) throws -> Data
  func rotateKey() throws
}

public protocol AppAttestBacking: Sendable {
  func attest(
    challenge: String,
    canonicalPublicKeyJwk: String,
    forceRotateKey: Bool
  ) async throws -> AppAttestPayload
}

public final class InMemoryDeviceKeyBacking: DeviceKeyBacking, Sendable {
  private let lock = OSAllocatedUnfairLock<P256.Signing.PrivateKey>(
    initialState: P256.Signing.PrivateKey()
  )

  public init(privateKey: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) {
    lock.withLock { $0 = privateKey }
  }

  public func publicKeyJWK() throws -> P256PublicKeyJWK {
    let raw = lock.withLock { $0.publicKey.rawRepresentation }
    guard raw.count == 64 else {
      throw DeviceSignerError.keyExtractionFailed
    }
    let x = raw.prefix(32).base64URLEncodedString()
    let y = raw.suffix(32).base64URLEncodedString()
    return P256PublicKeyJWK(x: x, y: y)
  }

  public func signRawP1363(_ message: Data) throws -> Data {
    let key = lock.withLock { $0 }
    let signature = try key.signature(for: message)
    return signature.rawRepresentation
  }

  public func rotateKey() throws {
    lock.withLock { $0 = P256.Signing.PrivateKey() }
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

public final class DefaultAppAttestBacking: AppAttestBacking, Sendable {
  private let keychainBacking: any KeychainBacking
  private let service: String
  private static let attestKeyIdAccount = "rook.app_attest_key_id.v1"

  public init(
    keychainBacking: any KeychainBacking = SecurityKeychainBacking(),
    service: String = KeychainStore.defaultService
  ) {
    self.keychainBacking = keychainBacking
    self.service = service
  }

  public func attest(
    challenge: String,
    canonicalPublicKeyJwk: String,
    forceRotateKey: Bool
  ) async throws -> AppAttestPayload {
    let clientDataHash = Data("\(challenge)|\(canonicalPublicKeyJwk)".utf8).sha256Data()

    #if DEBUG && targetEnvironment(simulator)
      if !DCAppAttestService.shared.isSupported {
        let keyId: String
        if !forceRotateKey,
          let existingData = try? keychainBacking.read(
            service: service,
            account: Self.attestKeyIdAccount
          ),
          let existing = String(data: existingData, encoding: .utf8),
          !existing.isEmpty
        {
          keyId = existing
        } else {
          var bytes = [UInt8](repeating: 0, count: 32)
          _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
          keyId = Data(bytes).base64EncodedString()
          try? keychainBacking.write(
            Data(keyId.utf8),
            service: service,
            account: Self.attestKeyIdAccount,
            accessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
            synchronizable: false
          )
        }
        let devPayload = Data("simulator-dev-attest:\(clientDataHash.sha256Hex())".utf8)
          .base64EncodedString()
        return AppAttestPayload(keyId: keyId, attestation: devPayload)
      }
    #endif

    guard DCAppAttestService.shared.isSupported else {
      throw DeviceSignerError.appAttestUnsupported
    }

    let keyId: String
    if !forceRotateKey,
      let existingData = try? keychainBacking.read(
        service: service,
        account: Self.attestKeyIdAccount
      ),
      let existing = String(data: existingData, encoding: .utf8),
      !existing.isEmpty
    {
      keyId = existing
    } else {
      keyId = try await DCAppAttestService.shared.generateKey()
      try? keychainBacking.write(
        Data(keyId.utf8),
        service: service,
        account: Self.attestKeyIdAccount,
        accessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
        synchronizable: false
      )
    }

    let attestationData = try await DCAppAttestService.shared.attestKey(
      keyId,
      clientDataHash: clientDataHash
    )
    return AppAttestPayload(
      keyId: keyId,
      attestation: attestationData.base64EncodedString()
    )
  }
}

public final class DeviceSigner: Sendable {
  public static let keyApplicationTag: Data = Data("com.rookmail.Rook.deviceSigningKey.v1".utf8)
  private static let deviceIdAccount = "rook.device_id.v1"

  private let keyBacking: any DeviceKeyBacking
  private let appAttestBacking: any AppAttestBacking
  private let keychainBacking: any KeychainBacking
  private let keychainService: String
  private let now: @Sendable () -> Date

  public init(
    keyBacking: any DeviceKeyBacking = SecureEnclaveKeyBacking(),
    appAttestBacking: any AppAttestBacking = DefaultAppAttestBacking(),
    keychainBacking: any KeychainBacking = SecurityKeychainBacking(),
    keychainService: String = KeychainStore.defaultService,
    now: @escaping @Sendable () -> Date = { Date() }
  ) {
    self.keyBacking = keyBacking
    self.appAttestBacking = appAttestBacking
    self.keychainBacking = keychainBacking
    self.keychainService = keychainService
    self.now = now
  }

  public func loadDeviceId() throws -> String? {
    guard
      let data = try keychainBacking.read(service: keychainService, account: Self.deviceIdAccount)
    else {
      return nil
    }
    return String(data: data, encoding: .utf8)
  }

  public func saveDeviceId(_ deviceId: String) throws {
    try keychainBacking.write(
      Data(deviceId.utf8),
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

  public func attest(
    challenge: String,
    forceRotateKey: Bool = false
  ) async throws -> AppAttestPayload {
    if forceRotateKey {
      try keyBacking.rotateKey()
    }
    let canonical = try canonicalPublicKeyJwk()
    return try await appAttestBacking.attest(
      challenge: challenge,
      canonicalPublicKeyJwk: canonical,
      forceRotateKey: forceRotateKey
    )
  }

  public func signRequest(
    _ request: URLRequest,
    bodyData: Data = Data()
  ) throws -> URLRequest {
    guard let deviceId = try loadDeviceId(), !deviceId.isEmpty else {
      throw DeviceSignerError.deviceNotRegistered
    }
    guard let url = request.url else {
      throw DeviceSignerError.signingFailed
    }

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
