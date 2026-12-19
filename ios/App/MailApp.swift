import GRDB
import MailCore
import MailProviders
import MailStore
import MailSync
import MailUI
import SwiftUI
import UIKit
import UserNotifications

@MainActor
private final class AppRuntime: ObservableObject {
  let database: MailDatabase
  let keychainStore: KeychainStore
  let selectionStore = SelectionStore()

  private(set) var bodyDiskStore: BodyDiskStore?
  private(set) var tokenManager: TokenManager?
  private(set) var pkceAuthSession: PKCEAuthSession?
  private(set) var providers: [MailProviderKind: any MailProvider] = [:]
  private(set) var outboxProcessor: OutboxProcessor?
  private(set) var syncEngine: SyncEngine?
  private(set) var deviceSigner: DeviceSigner?
  private(set) var relayClient: RelayClient?

  @Published private(set) var isProtectedDataReady = false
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
    let pkceAuthSession = PKCEAuthSession(configuration: clientConfig)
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
    self.pkceAuthSession = pkceAuthSession
    self.providers = providers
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

  func makeInboxActions() -> InboxActions {
    let database = self.database
    let pkceAuthSession = self.pkceAuthSession
    let tokenManager = self.tokenManager
    let outboxProcessor = self.outboxProcessor
    let syncEngine = self.syncEngine
    let relayClient = self.relayClient
    let bodyDiskStore = self.bodyDiskStore
    let providers = self.providers

    return InboxActions(
      onAddAccount: { providerKind in
        guard let pkceAuthSession, let tokenManager, let syncEngine else { return }
        let result = try await pkceAuthSession.signIn(
          provider: providerKind,
          intent: .addAccount
        )
        let existingAccounts = try await database.fetchAccounts()
        let existing = existingAccounts.first {
          $0.provider == providerKind && $0.providerSubject == result.claims.subject
        }
        let account = Account(
          id: existing?.id ?? UUID(),
          provider: providerKind,
          providerSubject: result.claims.subject,
          email: result.claims.email,
          displayName: result.claims.name ?? result.claims.email,
          authState: .active,
          pushAuthState: existing?.pushAuthState ?? .disabled,
          inboxUnreadCount: existing?.inboxUnreadCount ?? 0,
          createdAt: existing?.createdAt ?? Date()
        )
        try await tokenManager.storeTokens(result.tokenBundle, for: account)
        try await database.upsertAccount(account)

        if AppSettings.load().pushBadgesEnabled, let relayClient {
          _ = try? await relayClient.ensureDeviceRegistered()
          if let handoff = try? await pkceAuthSession.requestWorkerMetadataConsent(
            provider: providerKind,
            loginHint: account.email
          ) {
            try? await relayClient.enablePushBadges(
              account: account,
              metadataAuthCode: handoff.authCode,
              codeVerifier: handoff.codeVerifier,
              redirectURI: handoff.redirectURI
            )
          }
        }

        try? await syncEngine.syncAccount(accountId: account.id)
      },
      onReauthAccount: { account in
        guard let pkceAuthSession, let tokenManager, let syncEngine else { return }
        let result = try await pkceAuthSession.signIn(
          provider: account.provider,
          intent: .reauth(loginHint: account.email)
        )
        guard result.claims.subject == account.providerSubject else {
          throw NSError(
            domain: "MailApp.Reauth",
            code: 1,
            userInfo: [
              NSLocalizedDescriptionKey:
                "Signed in as \(result.claims.email), which does not match \(account.email). Please sign in with the original account."
            ]
          )
        }
        try await tokenManager.storeTokens(result.tokenBundle, for: account)
        try await database.updateAuthState(accountId: account.id, authState: .active)
        await outboxProcessor?.resumeAfterReauth(accountId: account.id)

        if account.pushAuthState == .needsReauth, let relayClient {
          do {
            let handoff = try await pkceAuthSession.requestWorkerMetadataConsent(
              provider: account.provider,
              loginHint: account.email
            )
            try await relayClient.enablePushBadges(
              account: account,
              metadataAuthCode: handoff.authCode,
              codeVerifier: handoff.codeVerifier,
              redirectURI: handoff.redirectURI
            )
          } catch MailError.cancelled {
            // Optional secondary push re-auth cancelled; proceed to sync mail.
          } catch {
            try? await syncEngine.syncAccount(accountId: account.id)
            throw error
          }
        }

        try? await syncEngine.syncAccount(accountId: account.id)
      },
      onReauthPushBadges: { account in
        guard let pkceAuthSession, let relayClient else { return }
        let handoff = try await pkceAuthSession.requestWorkerMetadataConsent(
          provider: account.provider,
          loginHint: account.email
        )
        try await relayClient.enablePushBadges(
          account: account,
          metadataAuthCode: handoff.authCode,
          codeVerifier: handoff.codeVerifier,
          redirectURI: handoff.redirectURI
        )
      },
      onSearchRemote: { query, includeArchiveAndTrash in
        let accounts = (try? await database.fetchAccounts()) ?? []
        let activeAccounts = accounts.filter { $0.authState == .active }
        return await withTaskGroup(of: [ThreadSummary].self) { group in
          for account in activeAccounts {
            guard let provider = providers[account.provider] else { continue }
            group.addTask {
              (try? await provider.searchMessages(
                account: account,
                query: query,
                includeArchiveAndTrash: includeArchiveAndTrash
              ).threads) ?? []
            }
          }
          var allHits: [ThreadSummary] = []
          for await hits in group {
            allHits.append(contentsOf: hits)
          }
          return allHits
        }
      },
      onSyncNow: {
        await syncEngine?.syncAllAccounts()
      },
      onRemoveAccount: { account in
        if account.pushAuthState != .disabled, let relayClient {
          try? await relayClient.disablePushBadges(accountId: account.id)
        }
        if let tokenManager {
          try? await tokenManager.revokeAndClear(account: account)
        }
        try await database.deleteAccountAndData(accountId: account.id)
        try? bodyDiskStore?.purgeAccount(accountId: account.id)
      }
    )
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
      Group {
        if runtime.isProtectedDataReady,
          let syncEngine = runtime.syncEngine,
          let outboxProcessor = runtime.outboxProcessor
        {
          InboxScreen(
            database: runtime.database,
            syncEngine: syncEngine,
            outboxProcessor: outboxProcessor,
            selectionStore: runtime.selectionStore,
            actions: runtime.makeInboxActions()
          )
        } else {
          ProgressView("Unlocking Mail...")
        }
      }
      .onAppear {
        runtime.attach(appDelegate: appDelegate)
      }
      .onChange(of: scenePhase) { _, newPhase in
        runtime.handleScenePhaseChange(newPhase)
      }
    }
  }
}
