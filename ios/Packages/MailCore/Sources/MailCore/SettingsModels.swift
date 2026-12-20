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

public struct AppSettings: Codable, Hashable, Sendable {
  public var pushBadgesEnabled: Bool
  public var sortOrder: SortOrder
  public var autoAdvanceDirection: AutoAdvanceDirection
  public var swipeConfig: SwipeConfig
  public var remoteImagePolicy: RemoteImagePolicy

  private static let defaultsKey = "com.rookmail.appSettings.v1"

  public init(
    pushBadgesEnabled: Bool = false,
    sortOrder: SortOrder = .newest,
    autoAdvanceDirection: AutoAdvanceDirection = .older,
    swipeConfig: SwipeConfig = .default,
    remoteImagePolicy: RemoteImagePolicy = .smartTrackersAndPixels
  ) {
    self.pushBadgesEnabled = pushBadgesEnabled
    self.sortOrder = sortOrder
    self.autoAdvanceDirection = autoAdvanceDirection
    self.swipeConfig = swipeConfig
    self.remoteImagePolicy = remoteImagePolicy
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
