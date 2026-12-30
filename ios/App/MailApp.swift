import GRDB
import MailCore
import MailProviders
import MailRenderer
import MailStore
import MailSync
import MailUI
import SwiftUI
import UIKit
import UserNotifications

/// One per process, shared by the app's window and `UpdateBadgeIntent`. A push can launch the app
/// without a window.
@MainActor
final class AppRuntime: ObservableObject {
  static let shared = AppRuntime()

  /// iOS gives an intent about 30 seconds. This leaves time to launch and to finish cleanly.
  private static let pushSyncLimit: Duration = .seconds(15)

  private(set) var database: MailDatabase?
  let keychainStore: KeychainStore
  let selectionStore = SelectionStore()

  private(set) var bodyDiskStore: BodyDiskStore?
  private(set) var tokenManager: TokenManager?
  private(set) var pkceAuthSession: PKCEAuthSession?
  private(set) var providers: [MailProviderKind: any MailProvider] = [:]
  private(set) var outboxProcessor: OutboxProcessor?
  private(set) var syncEngine: SyncEngine?
  private(set) var relayClient: RelayClient?
  /// Only for signing in and as the built-in relay fallback. Each login refreshes with the ID
  /// stored in it, and each enrollment uses the relay host stored with its device ID.
  private let builtInSettings: BuiltInConnectionSettings

  @Published private(set) var isProtectedDataReady = false
  @Published private(set) var startupError: String?
  private var didStartSetup = false
  private var didStartEngine = false
  private var protectedDataObserver: NSObjectProtocol?
  private var willTerminateObserver: NSObjectProtocol?
  private var badgeObservationCancellable: AnyDatabaseCancellable?
  private var foregroundTimerTask: Task<Void, Never>?
  private var customBodiesDir: URL?
  private let logger = MailLogger(category: "AppRuntime")
  private lazy var databaseAccess: BackgroundDatabaseAccess = makeDatabaseAccess()

  private init() {
    #if DEBUG
      builtInSettings =
        UITestHarness.builtInSettings ?? BuiltInConnectionSettings(bundle: .main)
    #else
      builtInSettings = BuiltInConnectionSettings(bundle: .main)
    #endif

    // Unconditionally sweep orphaned temp attachment previews on every launch (SEC-03/SEC-05).
    AttachmentPreviewCoordinator.sweepTemporaryAttachments()
    willTerminateObserver = NotificationCenter.default.addObserver(
      forName: UIApplication.willTerminateNotification,
      object: nil,
      queue: .main
    ) { _ in
      MainActor.assumeIsolated {
        AttachmentPreviewCoordinator.sweepTemporaryAttachments()
      }
    }

    #if DEBUG
      if UITestHarness.isActive {
        self.keychainStore = KeychainStore(backing: UITestHarness.keychainBacking)
        UITestHarness.resetAppSettings()
        let dirs = UITestHarness.prepareCleanDirectories()
        self.customBodiesDir = dirs.bodiesDir
        do {
          self.database = try MailDatabase.openProductionPool(at: dirs.dbDir)
        } catch {
          self.startupError = error.localizedDescription
          return
        }
        completeProtectedDataSetup()
        return
      }
    #endif

    self.keychainStore = KeychainStore()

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
  }

  /// Completes the launch once the iPhone is unlocked. Only here may Rook clean up after a reinstall
  /// or use what is readable only while unlocked: mail bodies, Bark credentials and the relay key.
  private func completeProtectedDataSetup() {
    guard !isProtectedDataReady, !didStartSetup else { return }
    #if DEBUG
      let isUITesting = UITestHarness.isActive
    #else
      let isUITesting = false
    #endif

    if !isUITesting {
      guard UIApplication.shared.isProtectedDataAvailable else { return }
    }
    didStartSetup = true
    startupError = nil

    do {
      if !isUITesting {
        let directory = try Self.databaseDirectory()
        // A failure stops the launch before a database exists, so the next one cleans up again.
        try keychainStore.cleanupOrphansIfReinstalled(
          keyApplicationTags: [DeviceSigner.keyApplicationTag],
          isProtectedDataAvailable: true,
          hasExistingDatabase: MailDatabase.databaseFileExists(at: directory)
        )
      }
      try buildServicesIfNeeded()
      try bodyDiskStore?.prepareDirectory()
    } catch {
      self.startupError = error.localizedDescription
      didStartSetup = false
      return
    }

    #if DEBUG
      if isUITesting, let database, let bodyDiskStore, let tokenManager {
        Task {
          try? await UITestHarness.seedFixtures(
            database: database,
            bodyDiskStore: bodyDiskStore,
            tokenManager: tokenManager,
            keychainStore: keychainStore
          )
          await self.startEngineAndOutbox()
          self.isProtectedDataReady = true
          self.startForegroundSyncLoop()
        }
        return
      }
    #endif

    do {
      let accounts = try database?.writer.read { try MailDatabase.fetchAccounts(in: $0) }
      keychainStore.migrateTokenAccessibility(for: accounts ?? [])
    } catch {
      logger.error("Could not list accounts to update their sign-in tokens: \(error)")
    }
    self.isProtectedDataReady = true

    if databaseAccess.isSceneActive {
      databaseAccess.sceneBecameActive()
      startForegroundSyncLoop()
    }
  }

  /// Opens the database and builds the services without reading anything that needs an unlocked
  /// iPhone.
  private func buildServicesIfNeeded() throws {
    guard syncEngine == nil else { return }
    #if DEBUG
      let isUITesting = UITestHarness.isActive
    #endif

    let database =
      try self.database ?? MailDatabase.openProductionPool(at: Self.databaseDirectory())
    let bodyDiskStore = try BodyDiskStore(rootURL: customBodiesDir, preparesDirectory: false)

    let oauthConfig = try? OAuthConfig.fromMainBundle()
    let clientConfig = OAuthClientConfiguration(
      googleWorkerClientID: oauthConfig?.googleWorkerClientID ?? "",
      microsoftWorkerClientID: oauthConfig?.microsoftWorkerClientID ?? "",
      oauthCallbackScheme: oauthConfig?.oauthCallbackScheme ?? OAuthConfig.oauthCallbackScheme
    )

    let session: URLSession
    #if DEBUG
      if isUITesting {
        session = UITestHarness.makeMockURLSession()
      } else {
        session = URLSession(
          configuration: .ephemeral,
          delegate: RedirectBlockingSessionDelegate(),
          delegateQueue: nil
        )
      }
    #else
      session = URLSession(
        configuration: .ephemeral,
        delegate: RedirectBlockingSessionDelegate(),
        delegateQueue: nil
      )
    #endif

    let tokenManager = TokenManager(
      keychainStore: keychainStore,
      urlSession: session
    )
    let presenter: any WebAuthSessionPresenting
    #if DEBUG
      presenter = isUITesting ? UITestWebAuthPresenter() : SystemWebAuthSessionPresenter()
    #else
      presenter = SystemWebAuthSessionPresenter()
    #endif
    let pkceAuthSession = PKCEAuthSession(
      configuration: clientConfig,
      presenter: presenter,
      urlSession: session
    )
    let providers: [MailProviderKind: any MailProvider] = [
      .gmail: GmailProvider(tokenManager: tokenManager, urlSession: session),
      .graph: GraphProvider(tokenManager: tokenManager, urlSession: session),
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
    #if DEBUG
      // UI tests must neither read nor leave device identities in the simulator Keychain.
      let deviceSigner =
        isUITesting
        ? DeviceSigner(
          keyBacking: InMemoryDeviceKeyBacking(),
          keychainBacking: UITestHarness.deviceKeychainBacking
        )
        : DeviceSigner()
    #else
      let deviceSigner = DeviceSigner()
    #endif
    let builtIn = self.builtInSettings
    let relayClient = RelayClient(
      relayAddressProvider: {
        EffectiveConnectionSettings(
          saved: SavedConnectionSettings.load(),
          builtIn: builtIn
        ).relayAddress
      },
      deviceSigner: deviceSigner,
      database: database,
      urlSession: session
    )

    self.database = database
    self.bodyDiskStore = bodyDiskStore
    self.tokenManager = tokenManager
    self.pkceAuthSession = pkceAuthSession
    self.providers = providers
    self.outboxProcessor = outboxProcessor
    self.syncEngine = syncEngine
    self.relayClient = relayClient
  }

  private func makeDatabaseAccess() -> BackgroundDatabaseAccess {
    BackgroundDatabaseAccess(
      quiesceOutbox: { [weak self] in await self?.outboxProcessor?.quiesceForBackground() },
      resumeOutbox: { [weak self] in await self?.startEngineAndOutbox() }
    )
  }

  /// Runs only while the app is on screen, so the outbox sends nothing from a locked iPhone.
  private func startEngineAndOutbox() async {
    guard didStartSetup, let syncEngine else { return }
    if didStartEngine {
      await outboxProcessor?.resumeFromForeground()
    } else {
      didStartEngine = true
      await syncEngine.start()
    }
  }

  // MARK: - Push

  /// Loads new mail after a push, also while the iPhone is locked. Returns within a fixed time and
  /// reports no error, because opening Rook syncs again anyway.
  func syncAfterPush() async {
    #if DEBUG
      if UITestHarness.isActive { return }
    #endif
    guard prepareForPushSync(), let syncEngine else { return }

    let endBackgroundTask = beginBackgroundTask()
    let limit = Self.pushSyncLimit
    let suspension = await databaseAccess.withWindow {
      await syncEngine.syncAfterPush(limit: limit)
    }
    // The database can be suspended after the intent has returned.
    Task {
      await suspension?.value
      endBackgroundTask()
    }
  }

  /// Asks iOS to keep the app running until the returned closure is called. If iOS ends that early,
  /// the database is suspended first.
  private func beginBackgroundTask() -> () -> Void {
    var backgroundTask = UIBackgroundTaskIdentifier.invalid
    let end = {
      if backgroundTask != .invalid {
        UIApplication.shared.endBackgroundTask(backgroundTask)
        backgroundTask = .invalid
      }
    }
    backgroundTask = UIApplication.shared.beginBackgroundTask { [databaseAccess] in
      databaseAccess.expire()
      end()
    }
    return end
  }

  private func prepareForPushSync() -> Bool {
    do {
      let access = PushAccess(
        isProtectedDataAvailable: UIApplication.shared.isProtectedDataAvailable,
        databaseExists: MailDatabase.databaseFileExists(at: try Self.databaseDirectory())
      )
      switch access {
      case .everything:
        completeProtectedDataSetup()
        return isProtectedDataReady
      case .newMailOnly:
        try buildServicesIfNeeded()
        return true
      case .badgeOnly:
        return false
      }
    } catch {
      // Expected after a restart until the first unlock. The unlocked launch tries again.
      logger.notice("No sync for this push: \(error)")
      return false
    }
  }

  private static func databaseDirectory() throws -> URL {
    guard
      let appSupport = FileManager.default.urls(
        for: .applicationSupportDirectory,
        in: .userDomainMask
      ).first
    else {
      throw CocoaError(
        .fileNoSuchFile,
        userInfo: [NSLocalizedDescriptionKey: "Application Support directory unavailable."]
      )
    }
    return appSupport.appendingPathComponent("RookDatabase", isDirectory: true)
  }

  // MARK: - Deep Links

  /// Handles `rook://inbox` only. OAuth callbacks and every other URL are ignored, and URLs are
  /// never logged.
  func handleOpenURL(_ url: URL) {
    guard DeepLink(url) == .inbox,
      isProtectedDataReady,
      let syncEngine
    else {
      return
    }
    Task {
      await syncEngine.syncAllAccounts()
    }
  }

  // MARK: - Actions

  private func makeSignInActions(database: MailDatabase) -> SignInActions {
    let builtInSettings = self.builtInSettings
    let pkceAuthSession = self.pkceAuthSession
    let tokenManager = self.tokenManager
    let outboxProcessor = self.outboxProcessor
    let syncEngine = self.syncEngine
    let relayClient = self.relayClient
    let keychainStore = self.keychainStore

    let relaySwitch = RelaySwitchActions(
      isFlowRunning: {
        await relayClient?.hasActiveFlow ?? false
      },
      onCheckHealth: { host in
        guard let relayClient else { throw RelayClientError.relayUnreachable }
        try await relayClient.checkHealth(host: host)
      },
      onPrepareRelayChange: { newHost in
        let previous = keychainStore.loadBarkCredentials()
        let (_, purgedKey) = keychainStore.loadOrPurgeBarkCredentials(
          forRelayHost: newHost,
          canPurge: true
        )
        if let purgedKey {
          await relayClient?.recordRetiredBarkKey(purgedKey, fromRelayHost: previous?.relayHost)
        }
      },
      onUnregisterOldRelay: {
        guard let relayClient else { throw MailError.networkUnavailable }
        let previous = keychainStore.loadBarkCredentials()
        try await relayClient.unregisterDevice()
        if let previous {
          await relayClient.recordRetiredBarkKey(
            previous.e2eeKey,
            fromRelayHost: previous.relayHost
          )
        }
        try keychainStore.deleteBarkCredentials()
        var settings = AppSettings.load()
        settings.pushBadgesEnabled = false
        settings.pushNotice = nil
        settings.save()
      },
      onForgetOldRelayLocally: {
        guard let relayClient else { throw MailError.networkUnavailable }
        let previous = keychainStore.loadBarkCredentials()
        try await relayClient.forgetDeviceLocally()
        if let previous {
          await relayClient.recordRetiredBarkKey(
            previous.e2eeKey,
            fromRelayHost: previous.relayHost
          )
        }
        try keychainStore.deleteBarkCredentials()
        var settings = AppSettings.load()
        settings.pushBadgesEnabled = false
        settings.pushNotice = nil
        settings.save()
      }
    )

    return SignInActions(
      onLoadIDs: { request in
        let accounts = try await database.fetchAccounts()
          .filter { $0.provider == request.provider }
        return SignInIDs(
          for: request,
          saved: SavedConnectionSettings.load(),
          builtIn: builtInSettings,
          // An unreadable Keychain ends the sign-in here, so it can't look like a missing ID.
          logins: try await tokenManager?.loginClientIDs(of: accounts) ?? []
        )
      },
      onSignIn: { request, clientID in
        guard let pkceAuthSession, let tokenManager, let syncEngine else { return nil }
        switch request {
        case .newAccount(let provider):
          return try await Self.performAddAccount(
            providerKind: provider,
            clientID: clientID,
            database: database,
            pkceAuthSession: pkceAuthSession,
            tokenManager: tokenManager,
            syncEngine: syncEngine,
            relayClient: relayClient
          )
        case .again(let account):
          return try await Self.performSignInAgain(
            to: account,
            clientID: clientID,
            database: database,
            pkceAuthSession: pkceAuthSession,
            tokenManager: tokenManager,
            syncEngine: syncEngine,
            outboxProcessor: outboxProcessor,
            relayClient: relayClient
          )
        }
      },
      onLoadConnectionSettings: {
        let accounts = try await database.fetchAccounts()
        let rawLogins = try await tokenManager?.loginClientIDs(of: accounts) ?? []
        let logins = rawLogins.map {
          AccountLoginID(
            email: $0.account.email,
            provider: $0.account.provider,
            clientID: $0.clientID
          )
        }
        return ConnectionSettingsSnapshot(
          builtIn: builtInSettings,
          saved: SavedConnectionSettings.load(),
          hasAccounts: !accounts.isEmpty,
          logins: logins,
          enrolledRelayHost: relayClient?.enrolledRelayHost(),
          isRelayFlowRunning: await relayClient?.hasActiveFlow ?? false
        )
      },
      relaySwitch: relaySwitch
    )
  }

  func makeInboxActions(database: MailDatabase) -> InboxActions {
    let pkceAuthSession = self.pkceAuthSession
    let tokenManager = self.tokenManager
    let outboxProcessor = self.outboxProcessor
    let syncEngine = self.syncEngine
    let relayClient = self.relayClient
    let bodyDiskStore = self.bodyDiskStore
    let providers = self.providers

    let debugTrigger: (@Sendable () async -> Void)?
    #if DEBUG
      if UITestHarness.isActive {
        debugTrigger = {
          await UITestHarness.triggerBackgroundSync(database: database)
        }
      } else {
        debugTrigger = nil
      }
    #else
      debugTrigger = nil
    #endif

    return InboxActions(
      signIn: makeSignInActions(database: database),
      onReauthPushBadges: { account in
        try await Self.enrollPushBadges(
          for: account,
          pkceAuthSession: pkceAuthSession,
          relayClient: relayClient
        )
      },
      onSearchRemote: { query, includeArchiveAndTrash in
        let accounts = (try? await database.fetchAccounts()) ?? []
        let activeAccounts = accounts.filter { $0.authState == .active }
        return await withTaskGroup(of: [ThreadSummary].self) { group in
          for account in activeAccounts {
            guard let provider = providers[account.provider] else { continue }
            group.addTask {
              do {
                let page = try await provider.searchMessages(
                  account: account,
                  query: query,
                  includeArchiveAndTrash: includeArchiveAndTrash
                )
                if account.provider == .gmail {
                  try? await syncEngine?.persistRemoteSearchMessages(
                    page.messages,
                    accountId: account.id
                  )
                }
                return page.threads
              } catch {
                return []
              }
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
        try await Self.performRemoveAccount(
          account: account,
          database: database,
          syncEngine: syncEngine,
          outboxProcessor: outboxProcessor,
          tokenManager: tokenManager,
          relayClient: relayClient,
          bodyDiskStore: bodyDiskStore
        )
      },
      onDownloadAttachment: { attachment in
        let account = try await database.writer.read { db in
          try MailDatabase.fetchAccount(id: attachment.accountId, in: db)
        }
        guard let account, let provider = providers[account.provider] else {
          throw MailError.networkUnavailable
        }
        return try await provider.downloadAttachment(
          account: account,
          messageId: attachment.messageId,
          attachmentId: attachment.id
        )
      },
      onDebugTriggerSync: debugTrigger
    )
  }

  func makeSettingsActions(database: MailDatabase) -> SettingsActions {
    let pkceAuthSession = self.pkceAuthSession
    let tokenManager = self.tokenManager
    let outboxProcessor = self.outboxProcessor
    let syncEngine = self.syncEngine
    let relayClient = self.relayClient
    let bodyDiskStore = self.bodyDiskStore
    let keychainStore = self.keychainStore
    let builtInSettings = self.builtInSettings
    let loadBarkSnapshot: @Sendable () -> BarkSettingsSnapshot = {
      Self.barkSnapshot(
        relayClient: relayClient,
        keychainStore: keychainStore,
        builtInSettings: builtInSettings
      )
    }

    return SettingsActions(
      signIn: makeSignInActions(database: database),
      onRemoveAccount: { account in
        try await Self.performRemoveAccount(
          account: account,
          database: database,
          syncEngine: syncEngine,
          outboxProcessor: outboxProcessor,
          tokenManager: tokenManager,
          relayClient: relayClient,
          bodyDiskStore: bodyDiskStore
        )
      },
      onTogglePushBadges: { enable, accounts in
        guard let pkceAuthSession, let relayClient else { return }
        let toggle = PushBadgeToggle(
          sendBarkConfig: {
            guard let enrolledHost = relayClient.enrolledRelayHost() else {
              throw RelayClientError.barkNotConfigured
            }
            let (credentials, purgedKey) = keychainStore.loadOrPurgeBarkCredentials(
              forRelayHost: enrolledHost,
              canPurge: true
            )
            if let purgedKey {
              await relayClient.recordRetiredBarkKey(purgedKey, fromRelayHost: nil)
            }
            guard let credentials else {
              throw RelayClientError.barkNotConfigured
            }
            try await relayClient.saveBarkConfig(
              addressKey: credentials.addressKey,
              e2eeKey: credentials.e2eeKey,
              deliveryMode: AppSettings.load().barkDeliveryMode,
              expectedRelayHost: enrolledHost
            )
            var settings = AppSettings.load()
            settings.pushNotice = nil
            settings.save()
          },
          clearBarkConfig: {
            try await relayClient.clearBarkConfig()
          },
          enroll: { account in
            try await Self.enrollPushBadges(
              for: account,
              pkceAuthSession: pkceAuthSession,
              relayClient: relayClient
            )
          },
          disenroll: { account in
            try await relayClient.disablePushBadges(accountId: account.id)
          },
          setEnabled: { enabled in
            var settings = AppSettings.load()
            settings.pushBadgesEnabled = enabled
            settings.save()
          }
        )

        if enable {
          // Checked before any permission prompt or OAuth sheet appears.
          guard let enrolledHost = relayClient.enrolledRelayHost() else {
            throw RelayClientError.barkNotConfigured
          }
          let (credentials, purgedKey) = keychainStore.loadOrPurgeBarkCredentials(
            forRelayHost: enrolledHost,
            canPurge: true
          )
          if let purgedKey {
            await relayClient.recordRetiredBarkKey(purgedKey, fromRelayHost: nil)
          }
          guard credentials != nil else {
            throw RelayClientError.barkNotConfigured
          }
          _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.badge])
          try await toggle.enable(accounts: accounts)
        } else {
          try await toggle.disable(accounts: accounts.filter { $0.pushAuthState != .disabled })
        }
      },
      onFinishPushBadgeSetup: { account in
        try await Self.enrollPushBadges(
          for: account,
          pkceAuthSession: pkceAuthSession,
          relayClient: relayClient
        )
      },
      onLoadBarkSnapshot: loadBarkSnapshot,
      onGenerateBarkE2EEKey: {
        try KeychainStore.generateBarkE2EEKey()
      },
      onSaveBarkPush: { enrollSecret, e2eeKey, deliveryMode in
        guard let relayClient else { throw MailError.networkUnavailable }
        try await relayClient.withActiveFlow { relayHost in
          let previous = keychainStore.loadBarkCredentials()
          let addressKey: String
          if let previous {
            if previous.relayHost == relayHost {
              addressKey = previous.addressKey
            } else {
              await relayClient.recordRetiredBarkKey(
                previous.e2eeKey,
                fromRelayHost: previous.relayHost
              )
              try? keychainStore.deleteBarkCredentials()
              if e2eeKey == previous.e2eeKey {
                throw RelayClientError.barkKeyBelongsToOtherRelay
              }
              addressKey = try KeychainStore.generateBarkAddressKey()
            }
          } else {
            addressKey = try KeychainStore.generateBarkAddressKey()
          }
          try await relayClient.verifyBarkKeyAllowed(e2eeKey, forRelayHost: relayHost)
          // Checked first, so a mistyped key never spends an enrollment.
          let credentials = BarkCredentials(
            addressKey: addressKey,
            e2eeKey: e2eeKey,
            relayHost: relayHost
          )
          try KeychainStore.validateBarkCredentials(credentials)
          try await relayClient.ensureDeviceRegistered(
            enrollSecret: enrollSecret,
            pinnedHost: relayHost
          )
          if !AppSettings.load().pushBadgesEnabled {
            // Accounts left over from an incomplete switch-off would start pushing again.
            for account in try await database.fetchAccounts()
            where account.pushAuthState != .disabled {
              try await relayClient.disablePushBadges(accountId: account.id)
            }
          }
          try await relayClient.saveBarkConfig(
            addressKey: credentials.addressKey,
            e2eeKey: credentials.e2eeKey,
            deliveryMode: deliveryMode,
            expectedRelayHost: relayHost
          )
          // Stored only once the relay has them, so what counts as saved matches the relay.
          try keychainStore.saveBarkCredentials(credentials)
          var settings = AppSettings.load()
          settings.barkDeliveryMode = deliveryMode
          settings.pushNotice = nil
          settings.save()
        }
      },
      onSendTestBarkPush: {
        guard let relayClient else { throw MailError.networkUnavailable }
        try await relayClient.sendTestBarkPush()
      },
      onUnregisterDevice: {
        guard let relayClient else { throw MailError.networkUnavailable }
        let previous = keychainStore.loadBarkCredentials()
        try await relayClient.unregisterDevice()
        if let previous {
          await relayClient.recordRetiredBarkKey(
            previous.e2eeKey,
            fromRelayHost: previous.relayHost
          )
        }
        try keychainStore.deleteBarkCredentials()
        var settings = AppSettings.load()
        settings.pushBadgesEnabled = false
        // The owner removed the device on purpose, so there is nothing to explain.
        settings.pushNotice = nil
        settings.save()
      }
    )
  }

  private nonisolated static func barkSnapshot(
    relayClient: RelayClient?,
    keychainStore: KeychainStore,
    builtInSettings: BuiltInConnectionSettings
  ) -> BarkSettingsSnapshot {
    let enrolledHost = relayClient?.enrolledRelayHost()
    let saved = SavedConnectionSettings.load()
    let effective = EffectiveConnectionSettings(saved: saved, builtIn: builtInSettings)
    let activeHost = enrolledHost ?? effective.relayAddress?.host

    // When not enrolled and saved settings could not be read, the effective host may only be a
    // fallback to the built-in one; never purge Bark keys in that state.
    let canPurge = enrolledHost != nil || !effective.hasUnreadableValues
    let previous = keychainStore.loadBarkCredentials()
    let (credentials, purgedKey) = keychainStore.loadOrPurgeBarkCredentials(
      forRelayHost: activeHost,
      canPurge: canPurge
    )
    if let purgedKey {
      let oldHost = previous?.relayHost
      Task {
        await relayClient?.recordRetiredBarkKey(purgedKey, fromRelayHost: oldHost)
      }
    }

    let address: URL? =
      if let enrolledHost, let credentials {
        URL(string: "https://\(enrolledHost)")?
          .appendingPathComponent("bark")
          .appendingPathComponent(credentials.addressKey)
      } else {
        nil
      }

    let hasRelayAddressMismatch: Bool =
      if let enrolledHost,
        !effective.hasUnreadableValues,
        let effectiveHost = effective.relayAddress?.host
      {
        effectiveHost != enrolledHost
      } else {
        false
      }

    return BarkSettingsSnapshot(
      isDeviceRegistered: enrolledHost != nil,
      hasSavedCredentials: credentials != nil,
      barkAddress: address,
      e2eeKey: credentials?.e2eeKey,
      notice: AppSettings.load().pushNotice,
      relayHost: activeHost,
      hasRelayAddressMismatch: hasRelayAddressMismatch
    )
  }

  /// Returns the error if an account that Rook already has got its new login but could not be
  /// updated. A failed push setup is not an error here: Settings offers to finish it.
  private static func performAddAccount(
    providerKind: MailProviderKind,
    clientID: String,
    database: MailDatabase,
    pkceAuthSession: PKCEAuthSession,
    tokenManager: TokenManager,
    syncEngine: SyncEngine,
    relayClient: RelayClient?
  ) async throws -> (any Error)? {
    let result = try await pkceAuthSession.signIn(
      provider: providerKind,
      clientID: clientID,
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
    do {
      try await database.upsertAccount(account)
    } catch {
      guard existing != nil else { throw error }
      return error
    }

    if AppSettings.load().pushBadgesEnabled, let relayClient {
      do {
        _ = try await relayClient.ensureDeviceRegistered()
        try await enrollPushBadges(
          for: account,
          pkceAuthSession: pkceAuthSession,
          relayClient: relayClient
        )
      } catch {
        // Leave pushAuthState = .disabled so Settings surfaces the persistent Finish Push Badge Setup banner.
        try? await database.updatePushAuthState(accountId: account.id, pushAuthState: .disabled)
      }
    }

    // The sign-in is done, and loading a mailbox can take long.
    Task { try? await syncEngine.syncAccount(accountId: account.id) }
    return nil
  }

  /// Returns the error if the new login is saved but updating the account, or signing in to push
  /// again, fails.
  private static func performSignInAgain(
    to account: Account,
    clientID: String,
    database: MailDatabase,
    pkceAuthSession: PKCEAuthSession,
    tokenManager: TokenManager,
    syncEngine: SyncEngine,
    outboxProcessor: OutboxProcessor?,
    relayClient: RelayClient?
  ) async throws -> (any Error)? {
    let result = try await pkceAuthSession.signIn(
      provider: account.provider,
      clientID: clientID,
      intent: .reauth(loginHint: account.email)
    )
    try await tokenManager.replaceLogin(of: account, with: result)
    do {
      try await database.updateAuthState(accountId: account.id, authState: .active)
    } catch {
      return error
    }
    await outboxProcessor?.resumeAfterReauth(accountId: account.id)

    var pushError: (any Error)?
    if account.pushAuthState == .needsReauth, let relayClient, relayClient.isDeviceRegistered() {
      do {
        try await relayClient.withActiveFlow { relayHost in
          let handoff = try await pkceAuthSession.requestWorkerMetadataConsent(
            provider: account.provider,
            loginHint: account.email,
            relayHost: relayHost
          )
          try await relayClient.enablePushBadges(
            account: account,
            metadataAuthCode: handoff.authCode,
            codeVerifier: handoff.codeVerifier,
            redirectURI: handoff.redirectURI,
            expectedRelayHost: relayHost
          )
        }
      } catch MailError.cancelled {
        // Push is optional, so there is nothing to report.
      } catch {
        pushError = error
      }
    }

    // The sign-in is done, and loading a mailbox can take long.
    Task { try? await syncEngine.syncAccount(accountId: account.id) }
    return pushError
  }

  private static func enrollPushBadges(
    for account: Account,
    pkceAuthSession: PKCEAuthSession?,
    relayClient: RelayClient?
  ) async throws {
    guard let pkceAuthSession, let relayClient else { return }
    try await relayClient.withActiveFlow { relayHost in
      _ = try await relayClient.ensureDeviceRegistered(pinnedHost: relayHost)
      // The relay refuses a mailbox it still holds under a deleted account.
      await relayClient.removeUnknownAccounts()
      let handoff = try await pkceAuthSession.requestWorkerMetadataConsent(
        provider: account.provider,
        loginHint: account.email,
        relayHost: relayHost
      )
      try await relayClient.enablePushBadges(
        account: account,
        metadataAuthCode: handoff.authCode,
        codeVerifier: handoff.codeVerifier,
        redirectURI: handoff.redirectURI,
        expectedRelayHost: relayHost
      )
    }
  }

  private static func performRemoveAccount(
    account: Account,
    database: MailDatabase,
    syncEngine: SyncEngine?,
    outboxProcessor: OutboxProcessor?,
    tokenManager: TokenManager?,
    relayClient: RelayClient?,
    bodyDiskStore: BodyDiskStore?
  ) async throws {
    await syncEngine?.cancelAllWork(for: account.id)
    await outboxProcessor?.cancelAllWork(for: account.id)
    if account.pushAuthState != .disabled, let relayClient {
      try? await relayClient.disablePushBadges(accountId: account.id)
    }
    if let tokenManager {
      try? await tokenManager.revokeAndClear(account: account)
    }
    try await database.deleteAccountAndData(accountId: account.id)
    try? bodyDiskStore?.purgeAccount(accountId: account.id)
    await MainActor.run {
      AttachmentPreviewCoordinator.sweepTemporaryAttachments()
    }
    await WKWebViewPool.shared.clearAll()
  }

  // MARK: - Badge & Scene Lifecycle

  /// Mirrors the local unread count onto the app icon while the app is on screen.
  private func startBadgeObservation() {
    guard databaseAccess.isSceneActive, isProtectedDataReady, badgeObservationCancellable == nil,
      let database
    else {
      return
    }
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
      // A launch while locked may not have seen the unlock notification yet.
      completeProtectedDataSetup()
      databaseAccess.sceneBecameActive()
      startForegroundSyncLoop()
    case .background:
      stopForegroundSyncLoop()
      // A background wake must not replace a pushed badge with a stale local count.
      badgeObservationCancellable = nil
      AttachmentPreviewCoordinator.sweepTemporaryAttachments()
      let endBackgroundTask = beginBackgroundTask()
      let suspension = databaseAccess.sceneEnteredBackground()
      let syncEngine = self.syncEngine
      Task {
        // Drafts are saved now, so that no save is left to run during a later push.
        await databaseAccess.withWindow { await syncEngine?.finishPendingDraftSaves() }?.value
        await suspension.value
        endBackgroundTask()
      }
    case .inactive:
      break
    @unknown default:
      break
    }
  }

  private func startForegroundSyncLoop() {
    guard databaseAccess.isSceneActive, isProtectedDataReady, let syncEngine, let relayClient
    else {
      return
    }
    #if DEBUG
      if UITestHarness.isActive {
        startBadgeObservation()
        return
      }
    #endif

    // With push on, the icon may hold a fresher count than the database until a full sync.
    if !AppSettings.load().pushBadgesEnabled {
      startBadgeObservation()
    }

    foregroundTimerTask?.cancel()
    foregroundTimerTask = Task { [weak self] in
      guard self != nil else { return }
      if AppSettings.load().pushBadgesEnabled {
        await Self.refreshRelayStatus(relayClient)
      }

      while !Task.isCancelled {
        let everyAccountSynced = await syncEngine.syncAllAccounts()
        if Task.isCancelled { break }
        if !AppSettings.load().pushBadgesEnabled {
          self?.startBadgeObservation()
        } else if everyAccountSynced {
          // A full sync skips accounts that need re-auth, so their stored counts may be stale.
          let accounts = try? await self?.database?.fetchAccounts()
          if Task.isCancelled { break }
          if let accounts, !accounts.contains(where: { $0.authState == .needsReauth }) {
            self?.startBadgeObservation()
          }
        }
        let intervalSeconds: UInt64 = AppSettings.load().pushBadgesEnabled ? 120 : 60
        try? await Task.sleep(for: .seconds(intervalSeconds))
      }
    }
  }

  /// Also the regular contact that keeps the relay from retiring this device.
  private static func refreshRelayStatus(_ relayClient: RelayClient) async {
    // A removed device is handled inside `RelayClient`; other failures change nothing.
    guard let barkConfigured = try? await relayClient.fetchAccountStatuses() else { return }
    var settings = AppSettings.load()
    if !barkConfigured {
      settings.pushNotice = .barkNeedsSetup
    } else if settings.pushNotice == .barkNeedsSetup {
      settings.pushNotice = nil
    }
    settings.save()
  }

  private func stopForegroundSyncLoop() {
    foregroundTimerTask?.cancel()
    foregroundTimerTask = nil
  }
}

@main
struct MailApp: App {
  @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
  @StateObject private var runtime = AppRuntime.shared
  @Environment(\.scenePhase) private var scenePhase

  var body: some Scene {
    WindowGroup {
      rootView
        .onOpenURL { url in
          runtime.handleOpenURL(url)
        }
        .onChange(of: scenePhase) { _, newPhase in
          runtime.handleScenePhaseChange(newPhase)
        }
    }
  }

  @ViewBuilder
  private var rootView: some View {
    #if DEBUG
      if UITestHarness.isActive {
        mainContent
          .preferredColorScheme(.dark)
      } else {
        mainContent
      }
    #else
      mainContent
    #endif
  }

  @ViewBuilder
  private var mainContent: some View {
    if let startupError = runtime.startupError {
      ContentUnavailableView(
        "Unable to Start Mail",
        systemImage: "exclamationmark.triangle",
        description: Text(startupError)
      )
    } else if runtime.isProtectedDataReady,
      let database = runtime.database,
      let syncEngine = runtime.syncEngine,
      let outboxProcessor = runtime.outboxProcessor,
      let bodyDiskStore = runtime.bodyDiskStore
    {
      let sampleFixture: (() -> (filename: String, data: Data)?)? = {
        #if DEBUG
          return UITestHarness.isActive ? { UITestHarness.sampleAttachmentFixture() } : nil
        #else
          return nil
        #endif
      }()

      InboxScreen(
        database: database,
        syncEngine: syncEngine,
        outboxProcessor: outboxProcessor,
        bodyDiskStore: bodyDiskStore,
        selectionStore: runtime.selectionStore,
        actions: runtime.makeInboxActions(database: database),
        settingsActions: runtime.makeSettingsActions(database: database),
        onAttachSampleFixture: sampleFixture
      )
    } else {
      ProgressView("Unlocking Mail...")
    }
  }
}
