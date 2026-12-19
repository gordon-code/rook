import SwiftUI

@main
struct MailApp: App {
  @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

  var body: some Scene {
    WindowGroup {
      ContentUnavailableView(
        "Rook",
        systemImage: "envelope.fill",
        description: Text("Email client scaffold ready.")
      )
    }
  }
}
