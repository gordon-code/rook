import Foundation

/// Why a sign-in ID or relay address was refused. The description is shown under its field.
public enum ConnectionValueError: Error, LocalizedError, Hashable, Sendable, CaseIterable {
  case empty
  case clientSecret
  case googleIDInWrongField
  case microsoftIDInWrongField
  case notAGoogleID
  case invalidName
  case notAMicrosoftID
  case unencryptedRelay
  case moreThanAHostName
  case notAHostName
  case notAPublicHost
  case exampleRelay

  public var errorDescription: String? {
    switch self {
    case .empty:
      return "Enter a value."
    case .clientSecret:
      return "This is a client secret. Rook never needs it."
    case .googleIDInWrongField:
      return "This is a Google sign-in ID. It belongs in the Google field."
    case .microsoftIDInWrongField:
      return "This looks like a Microsoft sign-in ID. It belongs in the Microsoft field."
    case .notAGoogleID:
      return "A Google sign-in ID starts with numbers and ends with .apps.googleusercontent.com."
    case .invalidName:
      return "Use 1 to 20 letters from A to Z, digits, spaces or hyphens for the name."
    case .notAMicrosoftID:
      return "Enter the Application (client) ID: five groups of digits and letters from a to f."
    case .unencryptedRelay:
      return "Rook only uses encrypted connections. Enter the address without http://."
    case .moreThanAHostName:
      return "Enter only the host name, without a port, path or user name."
    case .notAHostName:
      return "Enter a full host name with only letters from A to Z, digits, hyphens and dots, "
        + "such as rook-relay.example.com."
    case .notAPublicHost:
      return "Enter a public host name, not an IP address or a name from a local network."
    case .exampleRelay:
      return "This is only an example. Enter the address of your own relay."
    }
  }
}

/// A Google client ID that Rook can sign in with, with an optional name.
///
/// To find out whether two entries are the same Google ID, compare `id`. Comparing whole values
/// also compares the names, so the same ID under another name counts as different.
public struct GoogleSignInID: Hashable, Sendable {
  private static let suffix = ".apps.googleusercontent.com"

  /// Always lowercase.
  public let id: String
  /// Tells several IDs apart in a list. It has no effect on sign-in.
  public let name: String?

  /// The URL scheme on which Google returns to the app.
  public var callbackScheme: String {
    "com.googleusercontent.apps.\(id.dropLast(Self.suffix.count))"
  }

  public init(_ text: String, name: String? = nil) throws(ConnectionValueError) {
    let id = try normalized(text)
    guard !isUUID(id) else { throw .microsoftIDInWrongField }
    guard id.wholeMatch(of: /[0-9]{6,}-[a-z0-9]+\.apps\.googleusercontent\.com/) != nil else {
      throw .notAGoogleID
    }
    let name = name.map(SavedConnectionSettings.trimmingEdgeCharacters)
    // ASCII only, so that a build script can check the same rule.
    if let name, name.wholeMatch(of: /[A-Za-z0-9 \-]{1,20}/) == nil {
      throw .invalidName
    }
    self.id = id
    self.name = name
  }

  /// Reads a list such as `home=<ID>,<ID>`. A bad entry is skipped and the others stay.
  public static func parseList(_ text: String) -> [GoogleSignInID] {
    let entries = text.split(separator: ",").compactMap { entry -> GoogleSignInID? in
      let parts = entry.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
      guard parts.count == 2 else { return try? GoogleSignInID(String(entry)) }
      return try? GoogleSignInID(String(parts[1]), name: String(parts[0]))
    }
    return withoutDuplicates(entries)
  }

  /// Keeps the first entry for each ID, whatever its name.
  fileprivate static func withoutDuplicates(_ entries: [GoogleSignInID]) -> [GoogleSignInID] {
    var seen = Set<String>()
    return entries.filter { seen.insert($0.id).inserted }
  }

  /// Whether normalized text ends like a Google ID, which a field for another value refuses with
  /// a message of its own.
  fileprivate static func looksLikeGoogleID(_ text: some StringProtocol) -> Bool {
    text.hasSuffix(suffix)
  }
}

/// A Microsoft application (client) ID that Rook can sign in with.
public struct MicrosoftSignInID: Hashable, Sendable {
  /// Always lowercase, so two IDs can be compared directly.
  public let id: String

  public init(_ text: String) throws(ConnectionValueError) {
    let id = try normalized(text)
    guard !GoogleSignInID.looksLikeGoogleID(id) else { throw .googleIDInWrongField }
    let isPlaceholder = id.wholeMatch(of: /0{8}-0{4}-0{4}-0{4}-0{11}[0-9]/) != nil
    guard isUUID(id), !isPlaceholder else { throw .notAMicrosoftID }
    self.id = id
  }
}

/// The host name of a push relay. Rook always reaches it over HTTPS on the standard port.
public struct RelayAddress: Hashable, Sendable {
  /// Always lowercase, because it is compared and becomes part of a redirect address.
  public let host: String

  /// Takes a host name or `https://host`, with at most a slash after the second form.
  /// The text is checked directly and never goes through a URL parser, which could read it
  /// differently from the code that connects.
  public init(_ text: String) throws(ConnectionValueError) {
    let text = try normalized(text)
    guard !text.hasPrefix("http://") else { throw .unencryptedRelay }

    var host = Substring(text)
    if host.hasPrefix("https://") {
      host = host.dropFirst("https://".count)
      if host.hasSuffix("/") { host = host.dropLast() }
    }

    guard !GoogleSignInID.looksLikeGoogleID(host) else { throw .googleIDInWrongField }
    let isIPv6 = host.hasPrefix("[") || host.wholeMatch(of: /[0-9a-f.]*(:[0-9a-f.]*){2,}/) != nil
    guard !isIPv6 else { throw .notAPublicHost }
    guard !host.utf8.contains(where: { ":/?#@".utf8.contains($0) }) else {
      throw .moreThanAHostName
    }
    guard host.utf8.count <= 253,
      host.wholeMatch(of: /[a-z0-9.\-]+/) != nil
    else { throw .notAHostName }

    let labels = host.split(separator: ".", omittingEmptySubsequences: false)
    guard !Self.isAddressOrLocalName(labels) else { throw .notAPublicHost }
    let labelsAreValid = labels.allSatisfy { label in
      (1...63).contains(label.count) && !label.hasPrefix("-") && !label.hasSuffix("-")
    }
    guard labels.count >= 2, labelsAreValid else { throw .notAHostName }
    guard labels.suffix(2) != ["example", "com"] else { throw .exampleRelay }

    self.host = String(host)
  }

  /// Endings that are reserved, or widely used, for names that only work inside a network. This
  /// catches mistakes. It can't catch a public name that points to a private address.
  private static let localEndings: Set<String> = [
    "arpa", "corp", "home", "internal", "intranet", "lan", "local", "localdomain", "localhost",
    "private",
  ]

  private static func isAddressOrLocalName(_ labels: [Substring]) -> Bool {
    guard let last = labels.last, !last.isEmpty else { return false }
    // URL parsers read a host as an IPv4 address when its last label is a number, and `0x`
    // starts a hexadecimal one.
    if last.allSatisfy(\.isNumber) || last.hasPrefix("0x") { return true }
    return localEndings.contains(String(last)) || labels.suffix(2) == ["fritz", "box"]
  }
}

/// The values this copy of Rook was built with. A placeholder counts as not set.
public struct BuiltInConnectionSettings: Hashable, Sendable {
  public let googleIDs: [GoogleSignInID]
  public let microsoftID: MicrosoftSignInID?
  public let relayAddress: RelayAddress?

  public init(
    googleIDs: [GoogleSignInID] = [],
    microsoftID: MicrosoftSignInID? = nil,
    relayAddress: RelayAddress? = nil
  ) {
    self.googleIDs = googleIDs
    self.microsoftID = microsoftID
    self.relayAddress = relayAddress
  }

  public init(infoDictionary: [String: Any]) {
    func text(_ key: String) -> String { infoDictionary[key] as? String ?? "" }
    self.init(
      googleIDs: GoogleSignInID.parseList(text("GOOGLE_IOS_CLIENT_IDS")),
      microsoftID: try? MicrosoftSignInID(text("MICROSOFT_IOS_CLIENT_ID")),
      relayAddress: try? RelayAddress(text("WORKER_HOST"))
    )
  }

  public init(bundle: Bundle) {
    self.init(infoDictionary: bundle.infoDictionary ?? [:])
  }
}

/// What the user entered in the app. None of it is secret.
public struct SavedConnectionSettings: Codable, Hashable, Sendable {
  public var googleIDs: [GoogleSignInID]
  public var microsoftID: MicrosoftSignInID?
  public var relayAddress: RelayAddress?
  /// True when something was stored but could not be read or was refused, so a value missing
  /// here may still be one the user entered. Nothing may be deleted because it is missing.
  public private(set) var hasUnreadableValues = false

  private enum CodingKeys: String, CodingKey {
    case googleIDs
    case microsoftID
    case relayAddress
  }

  private static let defaultsKey = "com.rookmail.Rook.connectionSettings.v1"

  public init(
    googleIDs: [GoogleSignInID] = [],
    microsoftID: MicrosoftSignInID? = nil,
    relayAddress: RelayAddress? = nil
  ) {
    self.googleIDs = googleIDs
    self.microsoftID = microsoftID
    self.relayAddress = relayAddress
  }

  /// Checks every value again. One that fails is ignored and the others stay.
  public init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let ids = try container.decodeIfPresent(
      Readable<[Readable<GoogleSignInID>]>.self,
      forKey: .googleIDs
    )
    let microsoft = try container.decodeIfPresent(
      Readable<MicrosoftSignInID>.self,
      forKey: .microsoftID
    )
    let relay = try container.decodeIfPresent(Readable<RelayAddress>.self, forKey: .relayAddress)

    self.init(
      googleIDs: ids?.value?.compactMap(\.value) ?? [],
      microsoftID: microsoft?.value,
      relayAddress: relay?.value
    )
    hasUnreadableValues =
      ids?.isUnreadable == true || ids?.value?.contains(where: \.isUnreadable) == true
      || microsoft?.isUnreadable == true || relay?.isUnreadable == true
  }

  /// Never changes what is stored. Before the first unlock after a restart, stored settings can
  /// look as if they were never saved, so an empty result is no reason to delete anything.
  public static func load(from defaults: UserDefaults = .standard) -> SavedConnectionSettings {
    guard let stored = defaults.object(forKey: defaultsKey) else {
      return SavedConnectionSettings()
    }
    guard let data = stored as? Data,
      let decoded = try? JSONDecoder().decode(SavedConnectionSettings.self, from: data)
    else {
      var unreadable = SavedConnectionSettings()
      unreadable.hasUnreadableValues = true
      return unreadable
    }
    return decoded
  }

  /// Replaces everything stored, including values that could not be read.
  public mutating func save(to defaults: UserDefaults = .standard) {
    if let data = try? JSONEncoder().encode(self) {
      defaults.set(data, forKey: Self.defaultsKey)
      hasUnreadableValues = false
    }
  }

  /// Removes all saved connection settings from `defaults`.
  public static func clear(in defaults: UserDefaults = .standard) {
    defaults.removeObject(forKey: defaultsKey)
  }

  /// Trims outer whitespace, newlines, and invisible format characters (such as BOM, direction
  /// marks, soft hyphen, and zero-width space).
  public static func trimmingEdgeCharacters(_ text: String) -> String {
    let scalars = text.unicodeScalars
    var start = scalars.startIndex
    var end = scalars.endIndex
    while start < end, isTrimmableEdgeScalar(scalars[start]) {
      start = scalars.index(after: start)
    }
    while end > start {
      let before = scalars.index(before: end)
      guard isTrimmableEdgeScalar(scalars[before]) else { break }
      end = before
    }
    return String(scalars[start..<end])
  }
}

/// What a new sign-in or enrollment uses: the user's values first, then the built-in ones.
public struct EffectiveConnectionSettings: Hashable, Sendable {
  public let googleIDs: [GoogleSignInID]
  public let microsoftID: MicrosoftSignInID?
  public let relayAddress: RelayAddress?
  /// True when a value here may only be a fallback for one the user entered, because that one
  /// could not be read. Such a fallback is no reason to delete anything or to change relays.
  public let hasUnreadableValues: Bool

  public init(saved: SavedConnectionSettings, builtIn: BuiltInConnectionSettings) {
    googleIDs = GoogleSignInID.withoutDuplicates(saved.googleIDs + builtIn.googleIDs)
    microsoftID = saved.microsoftID ?? builtIn.microsoftID
    relayAddress = saved.relayAddress ?? builtIn.relayAddress
    hasUnreadableValues = saved.hasUnreadableValues
  }
}

// MARK: - Stored form

extension GoogleSignInID: Codable {
  private enum CodingKeys: String, CodingKey {
    case id
    case name
  }

  public init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    try self.init(
      container.decode(String.self, forKey: .id),
      name: container.decodeIfPresent(String.self, forKey: .name)
    )
  }
}

extension MicrosoftSignInID: Codable {
  public init(from decoder: Decoder) throws {
    try self.init(decoder.singleValueContainer().decode(String.self))
  }

  public func encode(to encoder: Encoder) throws {
    var container = encoder.singleValueContainer()
    try container.encode(id)
  }
}

extension RelayAddress: Codable {
  public init(from decoder: Decoder) throws {
    try self.init(decoder.singleValueContainer().decode(String.self))
  }

  public func encode(to encoder: Encoder) throws {
    var container = encoder.singleValueContainer()
    try container.encode(host)
  }
}

/// Holds nil for a stored value that can't be read, instead of failing everything around it.
private struct Readable<Value: Decodable>: Decodable {
  let value: Value?
  var isUnreadable: Bool { value == nil }

  init(from decoder: Decoder) throws {
    value = try? Value(from: decoder)
  }
}

// MARK: - Shared checks

/// Trims outer whitespace and invisible format characters (such as direction marks, BOM, and soft
/// hyphen) and lowercases. Text with a non-ASCII character inside keeps its case, because some of
/// those lowercase to an ASCII letter and would pass the checks after it.
private func normalized(_ text: String) throws(ConnectionValueError) -> String {
  let trimmed = SavedConnectionSettings.trimmingEdgeCharacters(text)
  guard !trimmed.isEmpty else { throw .empty }
  let lowercased = trimmed.lowercased()
  guard !lowercased.hasPrefix("gocspx-") else { throw .clientSecret }
  return trimmed.utf8.allSatisfy { $0 < 0x80 } ? lowercased : trimmed
}

private func isTrimmableEdgeScalar(_ scalar: Unicode.Scalar) -> Bool {
  CharacterSet.whitespacesAndNewlines.contains(scalar)
    || scalar.properties.isDefaultIgnorableCodePoint
}

private func isUUID(_ text: String) -> Bool {
  text.wholeMatch(of: /[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/) != nil
}
