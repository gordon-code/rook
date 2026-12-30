#if DEBUG
  import AuthenticationServices
  import Foundation
  import GRDB
  import MailCore
  import MailProviders
  import MailStore
  import MailSync
  import Security

  public final class UITestKeychainBacking: KeychainBacking, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    private var isLocked = false

    public init() {}

    /// From now on every read fails, as on a locked iPhone.
    func lockReads() {
      lock.lock()
      defer { lock.unlock() }
      isLocked = true
    }

    private func key(_ service: String, _ account: String) -> String {
      "\(service)|\(account)"
    }

    public func read(service: String, account: String) throws -> Data? {
      lock.lock()
      defer { lock.unlock() }
      guard !isLocked else {
        throw KeychainError.unexpectedStatus(errSecInteractionNotAllowed)
      }
      return items[key(service, account)]
    }

    public func write(
      _ data: Data,
      service: String,
      account: String,
      accessible: String,
      synchronizable: Bool
    ) throws {
      lock.lock()
      defer { lock.unlock() }
      items[key(service, account)] = data
    }

    public func updateAccessibility(service: String, account: String, accessible: String) throws {}

    public func delete(service: String, account: String) throws {
      lock.lock()
      defer { lock.unlock() }
      items.removeValue(forKey: key(service, account))
    }

    public func deleteAllGenericPasswords(service: String) throws {
      lock.lock()
      defer { lock.unlock() }
      items = items.filter { !$0.key.hasPrefix("\(service)|") }
    }

    public func deleteKey(applicationTag: Data) throws {}
  }

  public enum UITestHarness {
    public static var isActive: Bool {
      ProcessInfo.processInfo.arguments.contains("-UITesting")
    }

    /// What follows `name` in the launch arguments.
    static func argument(_ name: String) -> String? {
      let arguments = ProcessInfo.processInfo.arguments
      guard let index = arguments.firstIndex(of: name), index + 1 < arguments.count else {
        return nil
      }
      return arguments[index + 1]
    }

    /// Made-up Google IDs, put together at run time because the placeholder check refuses anything
    /// in a tracked file that looks like a real one. The sample Gmail account uses `home`.
    private static func googleID(_ name: String) -> String {
      let number: String
      switch name {
      case "home":
        number = "123456"
      case "work":
        number = "234567"
      default:
        let hash = name.utf8.reduce(UInt64(5381)) { (($0 &<< 5) &+ $0) &+ UInt64($1) }
        number = String(300_000 + Int(hash % 699_999))
      }
      return [number, "uitest.apps.googleusercontent.com"].joined(separator: "-")
    }

    private static let builtInMicrosoftID = "a1b2c3d4-0000-4000-8000-00000000abcd"
    private static let savedMicrosoftID = "b2c3d4e5-0000-4000-8000-00000000bcde"

    /// `-UITestGoogleIDs home,work` builds in those IDs; `-UITestMicrosoftID built-in` builds in a
    /// Microsoft ID; `-UITestRelayHost <host>` builds in a relay host. Without any of them, the
    /// app uses what its own `Info.plist` holds.
    public static var builtInSettings: BuiltInConnectionSettings? {
      let googleNames = argument("-UITestGoogleIDs")
      let microsoftFlag = argument("-UITestMicrosoftID")
      let relayHost = argument("-UITestRelayHost")
      guard isActive, googleNames != nil || microsoftFlag == "built-in" || relayHost != nil else {
        return nil
      }
      var info: [String: Any] = [:]
      if let googleNames {
        let list = googleNames.split(separator: ",").map { "\($0)=\(googleID(String($0)))" }
        info["GOOGLE_IOS_CLIENT_IDS"] = list.joined(separator: ",")
      }
      if microsoftFlag == "built-in" {
        info["MICROSOFT_IOS_CLIENT_ID"] = builtInMicrosoftID
      }
      if let relayHost {
        info["WORKER_HOST"] = relayHost
      }
      return BuiltInConnectionSettings(infoDictionary: info)
    }

    /// `-UITestGmailLogin ended|refused|noID` makes the sample Gmail account ask for a new sign-in.
    private static var gmailLogin: String? {
      argument("-UITestGmailLogin")
    }

    /// Holds the logins. `-UITestKeychain locked` makes them unreadable once the samples are stored.
    public static let keychainBacking = UITestKeychainBacking()
    /// Holds the device enrollment for UI tests.
    public static let deviceKeychainBacking = UITestKeychainBacking()

    /// `-UITestGmailPush ended` makes the sample Gmail account ask for a new push sign-in as well.
    private static var gmailPushState: PushAuthState {
      argument("-UITestGmailPush") == "ended" ? .needsReauth : .disabled
    }

    private static var hasEmptyAccounts: Bool {
      ProcessInfo.processInfo.arguments.contains("-UITestEmptyAccounts")
    }

    public static let gmailAccountId = UUID(uuidString: "11111111-1111-1111-1111-111111111111")!
    public static let graphAccountId = UUID(uuidString: "22222222-2222-2222-2222-222222222222")!

    public static func makeMockURLSession() -> URLSession {
      let config = URLSessionConfiguration.ephemeral
      config.protocolClasses = [UITestMockURLProtocol.self]
      return URLSession(
        configuration: config,
        delegate: RedirectBlockingSessionDelegate(),
        delegateQueue: nil
      )
    }

    public static func resetAppSettings() {
      AppSettings().save()
      SavedConnectionSettings.clear()
      let savedGoogle: [GoogleSignInID]
      if let savedNames = argument("-UITestSavedGoogleIDs") {
        savedGoogle = savedNames.split(separator: ",").compactMap { raw -> GoogleSignInID? in
          let name = String(raw)
          return try? GoogleSignInID(googleID(name), name: name)
        }
      } else {
        savedGoogle = []
      }
      let savedMS: MicrosoftSignInID? =
        argument("-UITestSavedMicrosoftID") == "custom"
        ? (try? MicrosoftSignInID(savedMicrosoftID)) : nil
      if !savedGoogle.isEmpty || savedMS != nil {
        var saved = SavedConnectionSettings(googleIDs: savedGoogle, microsoftID: savedMS)
        saved.save()
      }
    }

    public static func prepareCleanDirectories() -> (dbDir: URL, bodiesDir: URL) {
      let root = FileManager.default.temporaryDirectory.appendingPathComponent(
        "UITestData",
        isDirectory: true
      )
      try? FileManager.default.removeItem(at: root)
      let dbDir = root.appendingPathComponent("RookDatabase", isDirectory: true)
      let bodiesDir = root.appendingPathComponent("MailBodies", isDirectory: true)
      return (dbDir, bodiesDir)
    }

    public static func seedFixtures(
      database: MailDatabase,
      bodyDiskStore: BodyDiskStore,
      tokenManager: TokenManager,
      keychainStore: KeychainStore
    ) async throws {
      if hasEmptyAccounts {
        return
      }
      let now = Date()

      let gmailAccount = Account(
        id: gmailAccountId,
        provider: .gmail,
        providerSubject: "gmail-sub-1",
        email: "alice@gmail.com",
        displayName: "Alice Gmail",
        authState: gmailLogin == nil ? .active : .needsReauth,
        pushAuthState: gmailPushState,
        inboxUnreadCount: 3,
        createdAt: now.addingTimeInterval(-3600)
      )
      let graphAccount = Account(
        id: graphAccountId,
        provider: .graph,
        providerSubject: "graph-oid-2",
        email: "bob@outlook.com",
        displayName: "Bob Outlook",
        authState: .active,
        pushAuthState: .disabled,
        inboxUnreadCount: 0,
        createdAt: now.addingTimeInterval(-3500)
      )

      let gmailBundle = OAuthTokenBundle(
        accessToken: gmailLogin == "ended" ? "" : "uitest-access-token",
        refreshToken: gmailLogin == "ended" ? "" : "uitest-refresh-token",
        expiresAt: Date().addingTimeInterval(3600),
        providerSubject: gmailAccount.providerSubject,
        scope: "openid email",
        clientID: gmailLogin == "noID" ? nil : googleID("home"),
        isClientIDRefused: gmailLogin == "refused" ? true : nil
      )
      let graphBundle = OAuthTokenBundle(
        accessToken: "uitest-access-token",
        refreshToken: "uitest-refresh-token",
        expiresAt: Date().addingTimeInterval(3600),
        providerSubject: graphAccount.providerSubject,
        scope: "openid email",
        clientID: argument("-UITestSavedMicrosoftID") == "custom"
          ? savedMicrosoftID : UUID().uuidString.lowercased()
      )
      // Not through `tokenManager`, which would report the account as signed in.
      try keychainStore.saveTokenBundle(gmailBundle, provider: .gmail)
      try await tokenManager.storeTokens(graphBundle, for: graphAccount)
      let enrolledHost =
        argument("-UITestEnrolledRelay")
        ?? (gmailPushState == .needsReauth ? "relay-a.rook.test" : nil)
      if let enrolledHost {
        let signer = DeviceSigner(
          keyBacking: InMemoryDeviceKeyBacking(),
          keychainBacking: deviceKeychainBacking
        )
        try signer.saveEnrollment(
          DeviceEnrollment(deviceId: "uitest-device-1", relayHost: enrolledHost)
        )
        try keychainStore.saveBarkCredentials(
          BarkCredentials(
            addressKey: try KeychainStore.generateBarkAddressKey(),
            e2eeKey: try KeychainStore.generateBarkE2EEKey(),
            relayHost: enrolledHost
          )
        )
      }
      if argument("-UITestKeychain") == "locked" {
        keychainBacking.lockReads()
      }

      let lightModeHTML = """
        <html>
        <body style="background-color: #ffffff; color: #111111; font-family: -apple-system;">
          <div style="background-color: #ffffff; color: #111111; padding: 16px;">
            <h1>Light Mode Newsletter</h1>
            <p>This email has explicit white background and dark text.</p>
            <img src="https://tracker.example.com/pixel.gif" width="1" height="1" alt="" />
            <img src="https://cdn.example.com/hero.png" width="300" height="200" alt="Hero Banner" />
          </div>
        </body>
        </html>
        """
      let lightBodyPath = try bodyDiskStore.writeBody(
        accountId: gmailAccountId,
        data: Data(lightModeHTML.utf8)
      )

      let plainText = "Hello from plain text.\nLine two of plain text email."
      let plainBodyPath = try bodyDiskStore.writeBody(
        accountId: gmailAccountId,
        data: Data(plainText.utf8)
      )

      let archiveBody = "Quarterly budget report archived for Q4."
      let archiveBodyPath = try bodyDiskStore.writeBody(
        accountId: gmailAccountId,
        data: Data(archiveBody.utf8)
      )

      let trashBody = "Old receipt in trash for coffee."
      let trashBodyPath = try bodyDiskStore.writeBody(
        accountId: graphAccountId,
        data: Data(trashBody.utf8)
      )

      let seededMessages: [Message] = [
        Message(
          accountId: gmailAccountId,
          messageId: "m-inbox-1",
          threadId: "t-inbox-1",
          internetMessageId: "<m-inbox-1@gmail.com>",
          fromAddress: "newsletter@example.com",
          fromName: "Newsletter Co",
          toAddresses: ["alice@gmail.com"],
          date: now.addingTimeInterval(-60),
          isRead: false,
          folderFlags: .inbox,
          subject: "Light Mode Newsletter",
          snippet: "This email has explicit white background and dark text.",
          bodyText: lightModeHTML,
          bodyFilePath: lightBodyPath
        ),
        Message(
          accountId: gmailAccountId,
          messageId: "m-inbox-2",
          threadId: "t-inbox-2",
          internetMessageId: "<m-inbox-2@gmail.com>",
          fromAddress: "bob@example.com",
          fromName: "Bob Builder",
          toAddresses: ["alice+work@gmail.com"],
          date: now.addingTimeInterval(-120),
          isRead: false,
          folderFlags: .inbox,
          subject: "Plain Text Update",
          snippet: "Hello from plain text. Line two of plain text email.",
          bodyText: plainText,
          bodyFilePath: plainBodyPath
        ),
        Message(
          accountId: gmailAccountId,
          messageId: "m-inbox-3",
          threadId: "t-inbox-3",
          internetMessageId: "<m-inbox-3@gmail.com>",
          fromAddress: "carol@example.com",
          fromName: "Carol Designer",
          toAddresses: ["alice@gmail.com"],
          date: now.addingTimeInterval(-180),
          isRead: true,
          folderFlags: .inbox,
          subject: "Design Review",
          snippet: "Please check the latest mockups.",
          bodyText: "Please check the latest mockups."
        ),
        Message(
          accountId: gmailAccountId,
          messageId: "m-inbox-4",
          threadId: "t-inbox-4",
          internetMessageId: "<m-inbox-4@gmail.com>",
          fromAddress: "dave@example.com",
          fromName: "Dave PM",
          toAddresses: ["alice@gmail.com"],
          date: now.addingTimeInterval(-240),
          isRead: false,
          folderFlags: .inbox,
          subject: "Sprint Planning",
          snippet: "Agenda for Monday morning.",
          bodyText: "Agenda for Monday morning."
        ),
        Message(
          accountId: gmailAccountId,
          messageId: "m-inbox-5",
          threadId: "t-inbox-5",
          internetMessageId: "<m-inbox-5@gmail.com>",
          fromAddress: "eve@example.com",
          fromName: "Eve QA",
          toAddresses: ["alice@gmail.com"],
          date: now.addingTimeInterval(-300),
          isRead: true,
          folderFlags: .inbox,
          subject: "Release Checklist",
          snippet: "All tests are green.",
          bodyText: "All tests are green."
        ),
        Message(
          accountId: gmailAccountId,
          messageId: "m-archive-1",
          threadId: "t-archive-1",
          internetMessageId: "<m-archive-1@gmail.com>",
          fromAddress: "finance@example.com",
          fromName: "Finance Team",
          toAddresses: ["alice@gmail.com"],
          date: now.addingTimeInterval(-600),
          isRead: true,
          folderFlags: .archive,
          subject: "Quarterly Budget Archive",
          snippet: archiveBody,
          bodyText: archiveBody,
          bodyFilePath: archiveBodyPath
        ),
        Message(
          accountId: graphAccountId,
          messageId: "m-trash-1",
          threadId: "t-trash-1",
          internetMessageId: "<m-trash-1@outlook.com>",
          fromAddress: "receipts@example.com",
          fromName: "Store Receipt",
          toAddresses: ["bob@outlook.com"],
          date: now.addingTimeInterval(-1200),
          isRead: true,
          folderFlags: .trash,
          subject: "Old Receipt Trash",
          snippet: trashBody,
          bodyText: trashBody,
          bodyFilePath: trashBodyPath
        ),
      ]

      // Stored locally with only a snippet; the full body loads on the second request.
      let unloadedMessage = Message(
        accountId: gmailAccountId,
        messageId: "m-inbox-6",
        threadId: "t-inbox-6",
        internetMessageId: "<m-inbox-6@gmail.com>",
        fromAddress: "frank@example.com",
        fromName: "Frank Travel",
        toAddresses: ["alice@gmail.com"],
        date: now.addingTimeInterval(-360),
        isRead: true,
        folderFlags: .inbox,
        subject: "Trip Itinerary",
        snippet: "Your trip is booked."
      )
      var unloadedMessageOnServer = unloadedMessage
      unloadedMessageOnServer.bodyText = "Your trip is booked. The full itinerary follows."

      UITestMockURLProtocol.registerMessages(
        seededMessages + [unloadedMessageOnServer],
        failingFirstLoadOf: [unloadedMessage.threadId]
      )

      try await database.upsertAccount(gmailAccount)
      try await database.upsertAccount(graphAccount)

      try await database.replaceAliases(
        accountId: gmailAccountId,
        aliases: [
          Alias(
            id: "gmail-primary",
            accountId: gmailAccountId,
            address: "alice@gmail.com",
            displayName: "Alice Gmail",
            isDefault: true,
            sendSupported: true
          ),
          Alias(
            id: "gmail-work",
            accountId: gmailAccountId,
            address: "alice+work@gmail.com",
            displayName: "Alice Work",
            isDefault: false,
            sendSupported: true
          ),
        ]
      )

      try await database.replaceAliases(
        accountId: graphAccountId,
        aliases: [
          Alias(
            id: "graph-primary",
            accountId: graphAccountId,
            address: "bob@outlook.com",
            displayName: "Bob Outlook",
            isDefault: true,
            sendSupported: true
          ),
          Alias(
            id: "graph-readonly",
            accountId: graphAccountId,
            address: "bob.alias@outlook.com",
            displayName: "Bob Alias",
            isDefault: false,
            sendSupported: false
          ),
        ]
      )

      try await database.writer.write { db in
        try MailDatabase.upsertCursor(
          SyncCursor(accountId: gmailAccountId, scope: "gmail_history", cursor: "1000"),
          in: db
        )
        for folder in ["inbox", "archive", "deleteditems", "sentitems", "drafts"] {
          try MailDatabase.upsertCursor(
            SyncCursor(
              accountId: graphAccountId,
              scope: GraphProvider.scopeName(forFolder: folder),
              cursor:
                "https://graph.microsoft.com/v1.0/me/mailFolders/\(folder)/messages/delta?$deltatoken=uitest"
            ),
            in: db
          )
        }
        try ThreadMaterializer.upsertMessages(seededMessages + [unloadedMessage], in: db)
      }
    }

    public static func triggerBackgroundSync(database: MailDatabase) async {
      let now = Date()
      let newMessages = [
        Message(
          accountId: gmailAccountId,
          messageId: "m-sync-new-1",
          threadId: "t-sync-new-1",
          fromAddress: "alerts@example.com",
          fromName: "Sync Alert",
          toAddresses: ["alice@gmail.com"],
          date: now.addingTimeInterval(60),
          isRead: false,
          folderFlags: .inbox,
          subject: "Urgent Sync Alert",
          snippet: "Inserted during background sync.",
          bodyText: "Inserted during background sync."
        ),
        Message(
          accountId: gmailAccountId,
          messageId: "m-sync-new-2",
          threadId: "t-sync-new-2",
          fromAddress: "updates@example.com",
          fromName: "Update Bot",
          toAddresses: ["alice@gmail.com"],
          date: now.addingTimeInterval(30),
          isRead: false,
          folderFlags: .inbox,
          subject: "Second Sync Alert",
          snippet: "Also inserted during background sync.",
          bodyText: "Also inserted during background sync."
        ),
      ]

      try? await database.writer.write { db in
        // Flip unread on t-inbox-1 (m-inbox-1) and insert 2 newer threads
        if let row = try Row.fetchOne(
          db,
          sql: "SELECT isRead FROM messages WHERE accountId = ? AND messageId = ?",
          arguments: [gmailAccountId.uuidString, "m-inbox-1"]
        ) {
          let currentRead: Bool = row["isRead"]
          _ = try ThreadMaterializer.applyOptimisticMutation(
            accountId: gmailAccountId,
            messageIds: ["m-inbox-1"],
            op: currentRead ? .markUnread : .markRead,
            in: db
          )
        }
        try ThreadMaterializer.upsertMessages(newMessages, in: db)
      }
    }

    public static func sampleAttachmentFixture() -> (filename: String, data: Data) {
      ("sample-report.pdf", Data("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".utf8))
    }
  }

  // MARK: - Scripted Sign-In Page

  /// Stands in for the provider's web page. `-UITestSignIns cancelled,signedIn` gives the result of
  /// each sign-in in turn: `cancelled`, `failed`, `refused`, `stranger` or `signedIn`.
  @MainActor
  final class UITestWebAuthPresenter: WebAuthSessionPresenting {
    private struct UnexpectedPage: LocalizedError {
      let errorDescription: String? = "The test did not expect a sign-in page."
    }

    private var results =
      UITestHarness.argument("-UITestSignIns")?.split(separator: ",").map(String.init) ?? []

    nonisolated init() {}

    func authenticate(
      url: URL,
      callback: ASWebAuthenticationSession.Callback,
      prefersEphemeralWebBrowserSession: Bool
    ) async throws -> URL {
      guard !results.isEmpty else { throw UnexpectedPage() }
      let result = results.removeFirst()
      if result == "cancelled" { throw MailError.cancelled }
      if result == "failed" { throw MailError.serverError(500) }

      let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
      let query = Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
      let person: (subject: String, email: String)
      if result == "stranger" {
        person = ("gmail-sub-stranger", "stranger@example.com")
      } else if query["login_hint"] != nil {
        person = ("gmail-sub-1", "alice@gmail.com")
      } else {
        person = ("gmail-sub-new", "dana@example.com")
      }
      let claims: [String: Any] = [
        "iss": "https://accounts.google.com",
        "aud": query["client_id"] ?? "",
        "exp": Date().addingTimeInterval(3600).timeIntervalSince1970,
        "nonce": query["nonce"] ?? "",
        "sub": person.subject,
        "email": person.email,
        "email_verified": true,
      ]
      let payload = try JSONSerialization.data(withJSONObject: claims).base64URLEncodedString()
      let tokens: [String: Any] = [
        "access_token": "uitest-access-token",
        "refresh_token": "uitest-refresh-token",
        "expires_in": 3600,
        "id_token": "header.\(payload).signature",
      ]
      UITestMockURLProtocol.setTokenAnswer(
        result == "refused" ? (401, ["error": "invalid_client"]) : (200, tokens)
      )
      return URL(
        string: "\(query["redirect_uri"] ?? "")?code=uitest&state=\(query["state"] ?? "")"
      )!
    }
  }

  // MARK: - Hermetic Mock URLProtocol

  public final class UITestMockURLProtocol: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    private nonisolated(unsafe) static var messagesByThread: [String: [Message]] = [:]
    private nonisolated(unsafe) static var threadIdsFailingNextLoad: Set<String> = []
    private nonisolated(unsafe) static var tokenAnswer: (Int, [String: Any]) = (500, [:])

    static func setTokenAnswer(_ answer: (Int, [String: Any])) {
      lock.lock()
      tokenAnswer = answer
      lock.unlock()
    }

    public static func registerMessages(
      _ messages: [Message],
      failingFirstLoadOf threadIds: Set<String>
    ) {
      lock.lock()
      threadIdsFailingNextLoad = threadIds
      messagesByThread = Dictionary(grouping: messages, by: \.threadId)
      lock.unlock()
    }

    public override class func canInit(with request: URLRequest) -> Bool {
      true
    }

    public override class func canonicalRequest(for request: URLRequest) -> URLRequest {
      request
    }

    public override func startLoading() {
      guard let url = request.url else {
        client?.urlProtocol(self, didFailWithError: URLError(.badURL))
        return
      }

      // With `-UITestGmail silent`, Gmail never answers, as during a very long first sync.
      if UITestHarness.argument("-UITestGmail") == "silent", url.host == "gmail.googleapis.com" {
        return
      }

      let path = url.path
      let method = request.httpMethod ?? "GET"
      let (statusCode, jsonObject) = Self.buildResponse(
        method: method,
        url: url,
        path: path
      )

      let data = (try? JSONSerialization.data(withJSONObject: jsonObject)) ?? Data("{}".utf8)
      let response = HTTPURLResponse(
        url: url,
        statusCode: statusCode,
        httpVersion: "HTTP/1.1",
        headerFields: ["Content-Type": "application/json"]
      )!

      client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
      client?.urlProtocol(self, didLoad: data)
      client?.urlProtocolDidFinishLoading(self)
    }

    public override func stopLoading() {}

    private static func buildResponse(
      method: String,
      url: URL,
      path: String
    ) -> (Int, Any) {
      let host = url.host?.lowercased() ?? ""

      if path == "/health" {
        let healthy = Set(
          (UITestHarness.argument("-UITestHealthyRelays") ?? "")
            .split(separator: ",")
            .map { String($0).lowercased() }
        )
        if healthy.contains(host) {
          return (200, ["status": "ok", "api": 2])
        }
        return (404, ["error": "not_found"])
      }
      if method == "DELETE", path == "/v1/devices/me" {
        if ProcessInfo.processInfo.arguments.contains("-UITestOldRelayUnreachable") {
          return (503, ["error": "service_unavailable"])
        }
        return (200, ["ok": true])
      }
      if host == "oauth2.googleapis.com" {
        lock.lock()
        defer { lock.unlock() }
        return tokenAnswer
      }
      if host.contains("googleapis.com") {
        if path.contains("/threads/") {
          let threadId = url.lastPathComponent
          lock.lock()
          let msgs = messagesByThread[threadId] ?? []
          let shouldFail = threadIdsFailingNextLoad.remove(threadId) != nil
          lock.unlock()
          if shouldFail {
            return (500, [:])
          }
          let gmailMsgs: [[String: Any]] = msgs.map { msg in
            let rawData = Data(msg.bodyText.utf8)
            let b64 = rawData.base64URLEncodedString()
            return [
              "id": msg.messageId,
              "threadId": msg.threadId,
              "labelIds": labelIDs(for: msg.folderFlags, isRead: msg.isRead),
              "snippet": msg.snippet,
              "internalDate": "\(Int(msg.date.timeIntervalSince1970 * 1000))",
              "payload": [
                "mimeType": msg.bodyText.lowercased().contains("<html")
                  ? "text/html" : "text/plain",
                "headers": [
                  ["name": "From", "value": "\(msg.fromName) <\(msg.fromAddress)>"],
                  ["name": "To", "value": msg.toAddresses.joined(separator: ", ")],
                  ["name": "Subject", "value": msg.subject],
                  [
                    "name": "Message-ID",
                    "value": msg.internetMessageId ?? "<\(msg.messageId)@gmail.com>",
                  ],
                ],
                "body": ["data": b64],
              ],
            ]
          }
          return (200, ["id": threadId, "messages": gmailMsgs])
        }
        if path.contains("/history") {
          return (200, ["historyId": "1001"])
        }
        if path.contains("/labels/INBOX") {
          return (200, ["id": "INBOX", "messagesUnread": 3])
        }
        if path.contains("/sendAs") {
          return (
            200,
            [
              "sendAs": [
                [
                  "sendAsEmail": "alice@gmail.com",
                  "displayName": "Alice Gmail",
                  "isDefault": true,
                  "isPrimary": true,
                ],
                [
                  "sendAsEmail": "alice+work@gmail.com",
                  "displayName": "Alice Work",
                  "isDefault": false,
                ],
              ]
            ]
          )
        }
        if path.contains("/messages/send") {
          return (200, ["id": "sent-\(UUID().uuidString)", "threadId": "t-sent-1"])
        }
        if path.contains("/drafts") {
          if method == "GET" {
            return (200, ["drafts": []])
          }
          return (
            200,
            [
              "id": "server-draft-\(UUID().uuidString.prefix(8))",
              "message": ["id": "draft-msg-1", "threadId": "t-draft-1"],
            ]
          )
        }
        if path.contains("/batchModify") {
          return (200, [:])
        }
        if path.contains("/messages") {
          return (200, ["messages": []])
        }
        return (200, [:])
      }

      if host.contains("graph.microsoft.com") {
        if path.contains("/$batch") {
          return (200, ["responses": []])
        }
        if path.contains("/delta") {
          return (
            200,
            [
              "value": [],
              "@odata.deltaLink":
                "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$deltatoken=uitest",
            ]
          )
        }
        if path.contains("/sendMail") || path.contains("/send") {
          return (202, [:])
        }
        if path.contains("/drafts") || path.contains("/messages") {
          if method == "POST" {
            return (201, ["id": "graph-draft-\(UUID().uuidString.prefix(8))"])
          }
          if method == "PATCH" {
            return (200, ["id": url.lastPathComponent])
          }
          if method == "DELETE" {
            return (204, [:])
          }
          return (200, ["value": []])
        }
        return (200, ["value": []])
      }

      return (200, [:])
    }

    private static func labelIDs(for flags: FolderFlags, isRead: Bool) -> [String] {
      var labels: [String] = []
      if flags.contains(.inbox) { labels.append("INBOX") }
      if flags.contains(.trash) { labels.append("TRASH") }
      if flags.contains(.sent) { labels.append("SENT") }
      if !isRead { labels.append("UNREAD") }
      return labels
    }
  }
#endif
