import AppIntents
import MailCore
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
    // The badge comes first, so a slow network never delays it. If it fails, the mail still loads.
    let badge = await Self.setBadge(count)
    await AppRuntime.shared.syncAfterPush()
    try badge.get()
    return .result()
  }

  private static func setBadge(_ count: Int) async -> Result<Void, any Error> {
    do {
      return .success(try await UNUserNotificationCenter.current().setBadgeCount(count))
    } catch {
      return .failure(error)
    }
  }
}
