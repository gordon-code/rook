import AppIntents
import MailCore
import MailSync
import UserNotifications

/// Sets the app icon badge from the body of a Bark notification, for a Shortcuts automation, and then
/// loads the new mail. It can run while the iPhone is locked.
struct UpdateBadgeIntent: AppIntent {
  static var title: LocalizedStringResource { "Update Rook Unread Badge" }

  static var description: IntentDescription {
    "Updates Rook's Home Screen unread badge count from a Bark notification body and loads new mail, without opening Rook."
  }

  @available(iOS 26.0, *)
  static var supportedModes: IntentModes { .background }

  @Parameter(
    title: "Notification Text",
    description: "Bark notification body (e.g. 'Rook unread: 3') or integer unread count."
  )
  var notificationText: String

  func perform() async throws -> some IntentResult {
    // Other Bark notifications change nothing.
    guard let count = BadgeCountParser.parseUnreadCount(from: notificationText) else {
      return .result()
    }
    try await setBadgeThenSync(
      setBadge: { try await UNUserNotificationCenter.current().setBadgeCount(count) },
      sync: { await AppRuntime.shared.syncAfterPush() }
    )
    return .result()
  }
}
