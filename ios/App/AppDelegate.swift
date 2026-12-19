import MailCore
import MailSync
import MailUI
import UIKit
import UserNotifications

@MainActor
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
  private var pendingDeviceToken: Data?

  var relayClient: RelayClient? {
    didSet {
      guard let relayClient, let token = pendingDeviceToken else { return }
      pendingDeviceToken = nil
      Task {
        try? await relayClient.updateAPNsToken(token)
      }
    }
  }

  func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
  ) -> Bool {
    let center = UNUserNotificationCenter.current()
    center.delegate = self

    Task {
      _ = try? await center.requestAuthorization(options: [.badge])
    }

    if AppSettings.load().pushBadgesEnabled {
      application.registerForRemoteNotifications()
    }

    return true
  }

  func application(
    _ application: UIApplication,
    didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
  ) {
    guard let relayClient else {
      pendingDeviceToken = deviceToken
      return
    }
    Task {
      try? await relayClient.updateAPNsToken(deviceToken)
    }
  }

  func application(
    _ application: UIApplication,
    didFailToRegisterForRemoteNotificationsWithError error: Error
  ) {
    _ = error
  }

  func application(
    _ application: UIApplication,
    didReceiveRemoteNotification userInfo: [AnyHashable: Any],
    fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
  ) {
    guard application.applicationState == .active && application.isProtectedDataAvailable else {
      completionHandler(.noData)
      return
    }

    let accountHash = userInfo["a"] as? String
    guard let relayClient else {
      completionHandler(.noData)
      return
    }

    Task {
      await relayClient.handleForegroundPushHint(accountHash: accountHash)
      completionHandler(accountHash == nil ? .noData : .newData)
    }
  }

  func applicationWillTerminate(_ application: UIApplication) {
    AttachmentPreviewCoordinator.sweepTemporaryAttachments()
  }

  nonisolated func userNotificationCenter(
    _ center: UNUserNotificationCenter,
    willPresent notification: UNNotification
  ) async -> UNNotificationPresentationOptions {
    let accountHash = notification.request.content.userInfo["a"] as? String
    await MainActor.run {
      guard let relayClient = self.relayClient else { return }
      Task {
        await relayClient.handleForegroundPushHint(accountHash: accountHash)
      }
    }
    return [.badge]
  }
}
