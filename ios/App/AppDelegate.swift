import MailUI
import UIKit
import UserNotifications

@MainActor
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
  func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
  ) -> Bool {
    let center = UNUserNotificationCenter.current()
    center.delegate = self

    Task {
      _ = try? await center.requestAuthorization(options: [.badge])
    }

    return true
  }

  func applicationWillTerminate(_ application: UIApplication) {
    AttachmentPreviewCoordinator.sweepTemporaryAttachments()
  }
}
