import GRDB
import MailCore
import MailProviders
import MailStore
import MailSync
import SwiftUI
import UIKit
import UserNotifications

@MainActor
private final class AppRuntime: ObservableObject {
  let database: MailDatabase
  let keychainStore: KeychainStore
  private(set) var bodyDiskStore: BodyDiskStore?
  private(set) var tokenManager: TokenManager?
  private(set) var outboxProcessor: OutboxProcessor?
  private(set) var syncEngine: SyncEngine?
  private(set) var deviceSigner: DeviceSigner?
  private(set) var relayClient: RelayClient?

  private var isProtectedDataReady = false
  private var isSceneActive = false
  private weak var appDelegate: AppDelegate?
  private var protectedDataObserver: NSObjectProtocol?
  private var badgeObservationCancellable: AnyDatabaseCancellable?
  private var foregroundTimerTask: Task<Void, Never>?

  init() {
    let keychainStore = KeychainStore()
    self.keychainStore = keychainStore

    let appSupport = FileManager.default.urls(
      for: .applicationSupportDirectory,
      in: .userDomainMask
    ).first!
    let dbDir = appSupport.appendingPathComponent("RookDatabase", isDirectory: true)
    self.database = try! MailDatabase.openProductionPool(at: dbDir)

    if UIApplication.shared.isProtectedDataAvailable {
      completeProtectedDataSetup()
    } else {
      protectedDataObserver = NotificationCenter.default.addObserver(
        forName: UIApplication.protectedDataDidBecomeAvailableNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in
        MainActor.assumeIsolated {
          guard let self, UIApplication.shared.isProtectedDataAvailable else { return }
          self.completeProtectedDataSetup()
          if let observer = self.protectedDataObserver {
            NotificationCenter.default.removeObserver(observer)
            self.protectedDataObserver = nil
          }
        }
      }
    }

    startBadgeObservation()
  }

  func attach(appDelegate: AppDelegate) {
    self.appDelegate = appDelegate
    if let relayClient {
      appDelegate.relayClient = relayClient
    }
  }

  private func completeProtectedDataSetup() {
    guard !isProtectedDataReady, UIApplication.shared.isProtectedDataAvailable else { return }

    _ = try? keychainStore.cleanupOrphansIfReinstalled(
      keyApplicationTags: [DeviceSigner.keyApplicationTag],
      isProtectedDataAvailable: true
    )

    let bodyDiskStore = try! BodyDiskStore()
    let oauthConfig = try? OAuthConfig.fromMainBundle()
    let clientConfig = OAuthClientConfiguration(
      googleIOSClientID: oauthConfig?.googleIOSClientID ?? "",
      googleIOSRedirectScheme: oauthConfig?.googleIOSRedirectScheme ?? "",
      googleWorkerClientID: oauthConfig?.googleWorkerClientID ?? "",
      microsoftIOSClientID: oauthConfig?.microsoftIOSClientID ?? "",
      microsoftWorkerClientID: oauthConfig?.microsoftWorkerClientID ?? "",
      workerHost: oauthConfig?.workerHost ?? "dev-relay.example.com"
    )
    let tokenManager = TokenManager(
      keychainStore: keychainStore,
      configuration: clientConfig
    )
    let providers: [MailProviderKind: any MailProvider] = [
      .gmail: GmailProvider(tokenManager: tokenManager),
      .graph: GraphProvider(tokenManager: tokenManager),
    ]

    let outboxProcessor = OutboxProcessor(
      database: database,
      bodyDiskStore: bodyDiskStore,
      providers: providers
    )
    let syncEngine = SyncEngine(
      database: database,
      bodyDiskStore: bodyDiskStore,
      providers: providers,
      outboxProcessor: outboxProcessor,
      tokenManager: tokenManager
    )
    let deviceSigner = DeviceSigner()
    let relayURL = oauthConfig?.workerBaseURL ?? URL(string: "https://dev-relay.example.com")!
    let relayClient = RelayClient(
      baseURL: relayURL,
      deviceSigner: deviceSigner,
      database: database,
      syncEngine: syncEngine
    )

    self.bodyDiskStore = bodyDiskStore
    self.tokenManager = tokenManager
    self.outboxProcessor = outboxProcessor
    self.syncEngine = syncEngine
    self.deviceSigner = deviceSigner
    self.relayClient = relayClient
    self.isProtectedDataReady = true

    appDelegate?.relayClient = relayClient

    Task {
      await syncEngine.start()
    }

    if isSceneActive {
      startForegroundSyncLoop()
    }
  }

  private func startBadgeObservation() {
    let observation = ValueObservation.tracking { db -> Int in
      try Int.fetchOne(
        db,
        sql: "SELECT COALESCE(SUM(inboxUnreadCount), 0) FROM accounts"
      ) ?? 0
    }
    badgeObservationCancellable = observation.start(
      in: database.writer,
      onError: { _ in },
      onChange: { totalUnread in
        Task {
          try? await UNUserNotificationCenter.current().setBadgeCount(max(0, totalUnread))
        }
      }
    )
  }

  func handleScenePhaseChange(_ phase: ScenePhase) {
    switch phase {
    case .active:
      isSceneActive = true
      NotificationCenter.default.post(name: Database.resumeNotification, object: nil)
      startForegroundSyncLoop()
    case .background:
      isSceneActive = false
      stopForegroundSyncLoop()
      NotificationCenter.default.post(name: Database.suspendNotification, object: nil)
    case .inactive:
      break
    @unknown default:
      break
    }
  }

  private func startForegroundSyncLoop() {
    guard isProtectedDataReady, let syncEngine, let relayClient else { return }
    foregroundTimerTask?.cancel()
    foregroundTimerTask = Task { [weak self] in
      guard let self else { return }
      if AppSettings.load().pushBadgesEnabled {
        try? await relayClient.fetchAccountStatuses()
      }
      await syncEngine.syncAllAccounts()

      while !Task.isCancelled {
        let intervalSeconds: UInt64 = AppSettings.load().pushBadgesEnabled ? 120 : 60
        try? await Task.sleep(for: .seconds(intervalSeconds))
        if Task.isCancelled { break }
        await syncEngine.syncAllAccounts()
      }
    }
  }

  private func stopForegroundSyncLoop() {
    foregroundTimerTask?.cancel()
    foregroundTimerTask = nil
  }
}

@main
struct MailApp: App {
  @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
  @StateObject private var runtime = AppRuntime()
  @Environment(\.scenePhase) private var scenePhase

  var body: some Scene {
    WindowGroup {
      ContentUnavailableView(
        "Rook",
        systemImage: "envelope.fill",
        description: Text("Email client scaffold ready.")
      )
      .onAppear {
        runtime.attach(appDelegate: appDelegate)
      }
      .onChange(of: scenePhase) { _, newPhase in
        runtime.handleScenePhaseChange(newPhase)
      }
    }
  }
}
