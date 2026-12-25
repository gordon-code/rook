import Foundation

public enum SortOrder: String, Codable, Hashable, Sendable, CaseIterable {
  case newest = "newest"
  case oldest = "oldest"
  case unreadFirst = "unread_first"
  case sender = "sender"
}

public enum AutoAdvanceDirection: String, Codable, Hashable, Sendable, CaseIterable {
  case older = "older"
  case newer = "newer"
  case backToList = "back_to_list"
}

public enum SwipeAction: String, Codable, Hashable, Sendable, CaseIterable {
  case toggleRead = "toggle_read"
  case archive = "archive"
  case delete = "delete"
}

public struct SwipeConfig: Codable, Hashable, Sendable {
  public var leading: SwipeAction
  public var trailing: [SwipeAction]

  public static let `default` = SwipeConfig(
    leading: .toggleRead,
    trailing: [.archive, .delete]
  )

  public init(
    leading: SwipeAction,
    trailing: [SwipeAction]
  ) {
    self.leading = leading
    self.trailing = trailing
  }
}

public enum RemoteImagePolicy: String, Codable, Hashable, Sendable, CaseIterable {
  case blockAll = "block_all"
  case smartTrackersAndPixels = "smart_trackers_and_pixels"
  case loadAll = "load_all"
}

public enum AuthState: String, Codable, Hashable, Sendable {
  case active = "active"
  case needsReauth = "needs_reauth"
  case signedOut = "signed_out"
}

public enum PushAuthState: String, Codable, Hashable, Sendable {
  case disabled = "disabled"
  case active = "active"
  case needsReauth = "needs_reauth"
}

public enum BarkDeliveryMode: String, Codable, Hashable, Sendable, CaseIterable {
  case passive = "passive"
  case active = "active"
}

/// Why push stopped, so Settings can explain it.
public enum PushNotice: String, Codable, Hashable, Sendable {
  case barkNeedsSetup
  case deviceRemoved
}

public struct AppSettings: Codable, Hashable, Sendable {
  public var pushBadgesEnabled: Bool
  public var sortOrder: SortOrder
  public var autoAdvanceDirection: AutoAdvanceDirection
  public var swipeConfig: SwipeConfig
  public var remoteImagePolicy: RemoteImagePolicy
  public var barkDeliveryMode: BarkDeliveryMode
  public var pushNotice: PushNotice?

  private static let defaultsKey = "com.rookmail.appSettings.v1"

  public init(
    pushBadgesEnabled: Bool = false,
    sortOrder: SortOrder = .newest,
    autoAdvanceDirection: AutoAdvanceDirection = .older,
    swipeConfig: SwipeConfig = .default,
    remoteImagePolicy: RemoteImagePolicy = .smartTrackersAndPixels,
    barkDeliveryMode: BarkDeliveryMode = .passive,
    pushNotice: PushNotice? = nil
  ) {
    self.pushBadgesEnabled = pushBadgesEnabled
    self.sortOrder = sortOrder
    self.autoAdvanceDirection = autoAdvanceDirection
    self.swipeConfig = swipeConfig
    self.remoteImagePolicy = remoteImagePolicy
    self.barkDeliveryMode = barkDeliveryMode
    self.pushNotice = pushNotice
  }

  /// Every property is optional on disk, so settings saved by an earlier build keep their values.
  public init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)
    let defaults = AppSettings()
    pushBadgesEnabled =
      try container.decodeIfPresent(Bool.self, forKey: .pushBadgesEnabled)
      ?? defaults.pushBadgesEnabled
    sortOrder =
      try container.decodeIfPresent(SortOrder.self, forKey: .sortOrder) ?? defaults.sortOrder
    autoAdvanceDirection =
      try container.decodeIfPresent(AutoAdvanceDirection.self, forKey: .autoAdvanceDirection)
      ?? defaults.autoAdvanceDirection
    swipeConfig =
      try container.decodeIfPresent(SwipeConfig.self, forKey: .swipeConfig) ?? defaults.swipeConfig
    remoteImagePolicy =
      try container.decodeIfPresent(RemoteImagePolicy.self, forKey: .remoteImagePolicy)
      ?? defaults.remoteImagePolicy
    barkDeliveryMode =
      try container.decodeIfPresent(BarkDeliveryMode.self, forKey: .barkDeliveryMode)
      ?? defaults.barkDeliveryMode
    // An unknown notice is dropped rather than resetting every preference.
    pushNotice = try? container.decodeIfPresent(PushNotice.self, forKey: .pushNotice)
  }

  public static func load(from defaults: UserDefaults = .standard) -> AppSettings {
    guard let data = defaults.data(forKey: defaultsKey),
      let decoded = try? JSONDecoder().decode(AppSettings.self, from: data)
    else {
      return AppSettings()
    }
    return decoded
  }

  public func save(to defaults: UserDefaults = .standard) {
    if let data = try? JSONEncoder().encode(self) {
      defaults.set(data, forKey: Self.defaultsKey)
    }
  }
}
