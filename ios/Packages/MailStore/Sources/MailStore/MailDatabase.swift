import Foundation
import GRDB
import MailCore

public final class MailDatabase: Sendable {
  public let writer: any DatabaseWriter

  public init(writer: any DatabaseWriter) {
    self.writer = writer
  }

  private static func databaseURL(in directoryURL: URL) -> URL {
    directoryURL.appendingPathComponent("rook.sqlite")
  }

  /// Works before the first unlock too, when the database itself cannot be read.
  public static func databaseFileExists(at directoryURL: URL) -> Bool {
    FileManager.default.fileExists(atPath: databaseURL(in: directoryURL).path)
  }

  public static func openProductionPool(at directoryURL: URL) throws -> MailDatabase {
    let fileManager = FileManager.default
    try fileManager.createDirectory(
      at: directoryURL,
      withIntermediateDirectories: true,
      attributes: [
        .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication
      ]
    )
    try fileManager.setAttributes(
      [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
      ofItemAtPath: directoryURL.path
    )

    var dirURL = directoryURL
    var resourceValues = URLResourceValues()
    resourceValues.isExcludedFromBackup = true
    try dirURL.setResourceValues(resourceValues)

    let dbURL = databaseURL(in: directoryURL)
    var config = Configuration()
    config.observesSuspensionNotifications = true
    config.prepareDatabase { db in
      try db.execute(sql: "PRAGMA recursive_triggers = ON")
      try db.execute(sql: "PRAGMA secure_delete = ON")
    }

    let pool = try DatabasePool(
      path: dbURL.path,
      configuration: config
    )
    try migrator.migrate(pool)
    return MailDatabase(writer: pool)
  }

  public static func openInMemoryQueue() throws -> MailDatabase {
    var config = Configuration()
    config.prepareDatabase { db in
      try db.execute(sql: "PRAGMA recursive_triggers = ON")
      try db.execute(sql: "PRAGMA secure_delete = ON")
    }
    let queue = try DatabaseQueue(configuration: config)
    try migrator.migrate(queue)
    return MailDatabase(writer: queue)
  }

  public static var migrator: DatabaseMigrator {
    var migrator = DatabaseMigrator()

    migrator.registerMigration("v1") { db in
      try db.create(table: "accounts") { t in
        t.column("id", .text).primaryKey().notNull()
        t.column("provider", .text).notNull()
        t.column("providerSubject", .text).notNull()
        t.column("email", .text).notNull()
        t.column("displayName", .text).notNull()
        t.column("authState", .text).notNull()
        t.column("pushAuthState", .text).notNull()
        t.column("inboxUnreadCount", .integer).notNull().defaults(to: 0)
        t.column("createdAt", .double).notNull()
        t.uniqueKey(["provider", "providerSubject"])
      }

      try db.create(table: "sync_cursors") { t in
        t.column("accountId", .text)
          .notNull()
          .references("accounts", onDelete: .cascade)
        t.column("scope", .text).notNull()
        t.column("cursor", .text).notNull()
        t.column("updatedAt", .double).notNull()
        t.primaryKey(["accountId", "scope"])
      }

      try db.create(table: "aliases") { t in
        t.column("id", .text).notNull()
        t.column("accountId", .text)
          .notNull()
          .references("accounts", onDelete: .cascade)
        t.column("address", .text).notNull()
        t.column("displayName", .text).notNull()
        t.column("isDefault", .boolean).notNull()
        t.column("sendSupported", .boolean).notNull()
        t.primaryKey(["accountId", "id"])
      }

      try db.create(table: "threads") { t in
        t.column("accountId", .text)
          .notNull()
          .references("accounts", onDelete: .cascade)
        t.column("threadId", .text).notNull()
        t.column("subject", .text).notNull()
        t.column("snippet", .text).notNull()
        t.column("lastMessageDate", .double).notNull()
        t.column("sendersJson", .text).notNull()
        t.column("sortSender", .text).notNull()
        t.column("unreadCount", .integer).notNull().defaults(to: 0)
        t.column("messageCount", .integer).notNull().defaults(to: 0)
        t.column("folderFlags", .integer).notNull().defaults(to: 0)
        t.column("hasAttachments", .boolean).notNull().defaults(to: false)
        t.primaryKey(["accountId", "threadId"])
      }

      try db.execute(
        sql: """
          CREATE INDEX idx_threads_inbox_newest
          ON threads(lastMessageDate DESC, accountId, threadId)
          WHERE (folderFlags & 1) != 0
          """
      )
      try db.execute(
        sql: """
          CREATE INDEX idx_threads_inbox_oldest
          ON threads(lastMessageDate ASC, accountId, threadId)
          WHERE (folderFlags & 1) != 0
          """
      )
      try db.execute(
        sql: """
          CREATE INDEX idx_threads_inbox_unread
          ON threads((unreadCount > 0) DESC, lastMessageDate DESC, accountId, threadId)
          WHERE (folderFlags & 1) != 0
          """
      )
      try db.execute(
        sql: """
          CREATE INDEX idx_threads_inbox_sender
          ON threads(sortSender COLLATE NOCASE ASC, lastMessageDate DESC, accountId, threadId)
          WHERE (folderFlags & 1) != 0
          """
      )
      try db.execute(
        sql: """
          CREATE INDEX idx_threads_archive_newest
          ON threads(lastMessageDate DESC, accountId, threadId)
          WHERE (folderFlags & 2) != 0
          """
      )
      try db.execute(
        sql: """
          CREATE INDEX idx_threads_trash_newest
          ON threads(lastMessageDate DESC, accountId, threadId)
          WHERE (folderFlags & 4) != 0
          """
      )
      try db.execute(
        sql: """
          CREATE INDEX idx_threads_sent_newest
          ON threads(lastMessageDate DESC, accountId, threadId)
          WHERE (folderFlags & 8) != 0
          """
      )

      try db.create(table: "messages") { t in
        t.column("accountId", .text)
          .notNull()
          .references("accounts", onDelete: .cascade)
        t.column("messageId", .text).notNull()
        t.column("threadId", .text).notNull()
        t.column("internetMessageId", .text)
        t.column("fromAddress", .text).notNull()
        t.column("fromName", .text).notNull()
        t.column("toAddressesJson", .text).notNull()
        t.column("ccAddressesJson", .text).notNull()
        t.column("date", .double).notNull()
        t.column("isRead", .boolean).notNull()
        t.column("folderFlags", .integer).notNull()
        t.column("isDraft", .boolean).notNull()
        t.column("subject", .text).notNull()
        t.column("snippet", .text).notNull()
        t.column("bodyText", .text).notNull()
        t.column("bodyFilePath", .text)
        t.column("hasAttachments", .boolean).notNull()
        t.uniqueKey(["accountId", "messageId"])
      }

      try db.execute(
        sql: """
          CREATE INDEX idx_messages_account_thread_date
          ON messages(accountId, threadId, date ASC)
          """
      )

      try db.create(table: "attachments") { t in
        t.column("id", .text).notNull()
        t.column("accountId", .text)
          .notNull()
          .references("accounts", onDelete: .cascade)
        t.column("messageId", .text).notNull()
        t.column("contentId", .text)
        t.column("filename", .text).notNull()
        t.column("mimeType", .text).notNull()
        t.column("sizeBytes", .integer).notNull()
        t.column("isInline", .boolean).notNull()
        t.column("localFilePath", .text)
        t.primaryKey(["accountId", "messageId", "id"])
      }

      try db.create(table: "drafts") { t in
        t.column("localDraftId", .text).primaryKey().notNull()
        t.column("serverDraftId", .text)
        t.column("draftVersion", .integer).notNull().defaults(to: 1)
        t.column("sendState", .text).notNull()
        t.column("accountId", .text)
          .notNull()
          .references("accounts", onDelete: .cascade)
        t.column("threadId", .text)
        t.column("replyToMessageId", .text)
        t.column("inReplyTo", .text)
        t.column("referencesHeader", .text)
        t.column("composeAction", .text).notNull()
        t.column("fromAddress", .text).notNull()
        t.column("toJson", .text).notNull()
        t.column("ccJson", .text).notNull()
        t.column("bccJson", .text).notNull()
        t.column("subject", .text).notNull()
        t.column("htmlBody", .text).notNull()
        t.column("attachmentFilePathsJson", .text).notNull()
        t.column("updatedAt", .double).notNull()
      }

      try db.execute(
        sql: """
          CREATE INDEX IF NOT EXISTS idx_drafts_account_updated
          ON drafts(accountId, updatedAt DESC)
          """
      )

      try db.create(table: "pending_mutations") { t in
        t.column("id", .text).primaryKey().notNull()
        t.column("accountId", .text)
          .notNull()
          .references("accounts", onDelete: .cascade)
        t.column("targetType", .text).notNull()
        t.column("targetId", .text).notNull()
        t.column("op", .text).notNull()
        t.column("payloadJson", .text)
        t.column("idempotencyKey", .text).notNull()
        t.column("state", .text).notNull()
        t.column("retryCount", .integer).notNull().defaults(to: 0)
        t.column("nextAttemptAt", .double)
        t.column("createdAt", .double).notNull()
        t.column("updatedAt", .double).notNull()
      }

      try db.execute(
        sql: """
          CREATE INDEX IF NOT EXISTS idx_pending_mutations_account_state_created
          ON pending_mutations(accountId, state, createdAt)
          """
      )

      try db.execute(
        sql: """
          CREATE INDEX IF NOT EXISTS idx_pending_mutations_state_updated
          ON pending_mutations(state, updatedAt)
          """
      )

      try db.execute(
        sql: """
          CREATE INDEX IF NOT EXISTS idx_pending_mutations_account_target
          ON pending_mutations(accountId, targetType, targetId, createdAt)
          """
      )

      try db.execute(
        sql: """
          CREATE VIRTUAL TABLE messages_fts USING fts5(
            subject,
            fromAddress,
            toAddressesJson,
            bodyText,
            content='messages',
            content_rowid='rowid'
          )
          """
      )

      try db.execute(
        sql: """
          CREATE TRIGGER messages_ai AFTER INSERT ON messages BEGIN
            INSERT INTO messages_fts(rowid, subject, fromAddress, toAddressesJson, bodyText)
            VALUES (new.rowid, new.subject, new.fromAddress, new.toAddressesJson, new.bodyText);
          END
          """
      )

      try db.execute(
        sql: """
          CREATE TRIGGER messages_ad AFTER DELETE ON messages BEGIN
            INSERT INTO messages_fts(messages_fts, rowid, subject, fromAddress, toAddressesJson, bodyText)
            VALUES ('delete', old.rowid, old.subject, old.fromAddress, old.toAddressesJson, old.bodyText);
          END
          """
      )

      try db.execute(
        sql: """
          CREATE TRIGGER messages_au AFTER UPDATE OF subject, fromAddress, toAddressesJson, bodyText ON messages BEGIN
            INSERT INTO messages_fts(messages_fts, rowid, subject, fromAddress, toAddressesJson, bodyText)
            VALUES ('delete', old.rowid, old.subject, old.fromAddress, old.toAddressesJson, old.bodyText);
            INSERT INTO messages_fts(rowid, subject, fromAddress, toAddressesJson, bodyText)
            VALUES (new.rowid, new.subject, new.fromAddress, new.toAddressesJson, new.bodyText);
          END
          """
      )
    }

    return migrator
  }

  // MARK: - Account CRUD

  public func upsertAccount(_ account: Account) async throws {
    try await writer.write { db in
      try Self.upsertAccount(account, in: db)
    }
  }

  public static func upsertAccount(
    _ account: Account,
    in db: Database
  ) throws {
    try db.execute(
      sql: """
        INSERT INTO accounts (
          id, provider, providerSubject, email, displayName,
          authState, pushAuthState, inboxUnreadCount, createdAt
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(provider, providerSubject) DO UPDATE SET
          email = excluded.email,
          displayName = excluded.displayName,
          authState = excluded.authState,
          pushAuthState = excluded.pushAuthState,
          inboxUnreadCount = excluded.inboxUnreadCount
        """,
      arguments: [
        account.id.uuidString,
        account.provider.rawValue,
        account.providerSubject,
        account.email,
        account.displayName,
        account.authState.rawValue,
        account.pushAuthState.rawValue,
        account.inboxUnreadCount,
        account.createdAt.timeIntervalSince1970,
      ]
    )
  }

  public func fetchAccounts() async throws -> [Account] {
    try await writer.read { db in
      try Self.fetchAccounts(in: db)
    }
  }

  public static func fetchAccounts(in db: Database) throws -> [Account] {
    let rows = try Row.fetchAll(
      db,
      sql: "SELECT * FROM accounts ORDER BY createdAt ASC"
    )
    return rows.compactMap(Self.decodeAccount)
  }

  public static func fetchAccount(
    id: UUID,
    in db: Database
  ) throws -> Account? {
    guard
      let row = try Row.fetchOne(
        db,
        sql: "SELECT * FROM accounts WHERE id = ?",
        arguments: [id.uuidString]
      )
    else {
      return nil
    }
    return Self.decodeAccount(row)
  }

  public func updateAuthState(
    accountId: UUID,
    authState: AuthState
  ) async throws {
    try await writer.write { db in
      try db.execute(
        sql: "UPDATE accounts SET authState = ? WHERE id = ?",
        arguments: [authState.rawValue, accountId.uuidString]
      )
    }
  }

  public func updatePushAuthState(
    accountId: UUID,
    pushAuthState: PushAuthState
  ) async throws {
    try await writer.write { db in
      try db.execute(
        sql: "UPDATE accounts SET pushAuthState = ? WHERE id = ?",
        arguments: [pushAuthState.rawValue, accountId.uuidString]
      )
    }
  }

  public func deleteAccountAndData(accountId: UUID) async throws {
    try await writer.write { db in
      try db.execute(
        sql: "DELETE FROM accounts WHERE id = ?",
        arguments: [accountId.uuidString]
      )
    }
  }

  // MARK: - SyncCursor CRUD

  public func upsertCursor(_ cursor: SyncCursor) async throws {
    try await writer.write { db in
      try Self.upsertCursor(cursor, in: db)
    }
  }

  public static func upsertCursor(
    _ cursor: SyncCursor,
    in db: Database
  ) throws {
    try db.execute(
      sql: """
        INSERT INTO sync_cursors (accountId, scope, cursor, updatedAt)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(accountId, scope) DO UPDATE SET
          cursor = excluded.cursor,
          updatedAt = excluded.updatedAt
        """,
      arguments: [
        cursor.accountId.uuidString,
        cursor.scope,
        cursor.cursor,
        cursor.updatedAt.timeIntervalSince1970,
      ]
    )
  }

  public static func fetchCursor(
    accountId: UUID,
    scope: String,
    in db: Database
  ) throws -> SyncCursor? {
    guard
      let row = try Row.fetchOne(
        db,
        sql: "SELECT * FROM sync_cursors WHERE accountId = ? AND scope = ?",
        arguments: [accountId.uuidString, scope]
      )
    else {
      return nil
    }
    return SyncCursor(
      accountId: accountId,
      scope: row["scope"],
      cursor: row["cursor"],
      updatedAt: Date(timeIntervalSince1970: row["updatedAt"])
    )
  }

  // MARK: - Aliases CRUD

  public func replaceAliases(
    accountId: UUID,
    aliases: [Alias]
  ) async throws {
    try await writer.write { db in
      try db.execute(
        sql: "DELETE FROM aliases WHERE accountId = ?",
        arguments: [accountId.uuidString]
      )
      for alias in aliases {
        try db.execute(
          sql: """
            INSERT INTO aliases (id, accountId, address, displayName, isDefault, sendSupported)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
          arguments: [
            alias.id,
            accountId.uuidString,
            alias.address,
            alias.displayName,
            alias.isDefault,
            alias.sendSupported,
          ]
        )
      }
    }
  }

  public static func fetchAliases(
    accountId: UUID,
    in db: Database
  ) throws -> [Alias] {
    let rows = try Row.fetchAll(
      db,
      sql: "SELECT * FROM aliases WHERE accountId = ? ORDER BY isDefault DESC, address ASC",
      arguments: [accountId.uuidString]
    )
    return rows.compactMap { row in
      guard let uuid = UUID(uuidString: row["accountId"]) else { return nil }
      return Alias(
        id: row["id"],
        accountId: uuid,
        address: row["address"],
        displayName: row["displayName"],
        isDefault: row["isDefault"],
        sendSupported: row["sendSupported"]
      )
    }
  }

  // MARK: - Threads & Messages Queries

  public static func fetchThreads(
    accountId: UUID? = nil,
    folder: FolderFlags,
    sortOrder: MailCore.SortOrder,
    limit: Int = 200,
    in db: Database
  ) throws -> [ThreadSummary] {
    var whereClauses: [String] = []
    var arguments: [any DatabaseValueConvertible] = []

    switch folder {
    case .inbox:
      whereClauses.append("(folderFlags & 1) != 0")
    case .archive:
      whereClauses.append("(folderFlags & 2) != 0")
    case .trash:
      whereClauses.append("(folderFlags & 4) != 0")
    case .sent:
      whereClauses.append("(folderFlags & 8) != 0")
    case .draft:
      whereClauses.append("(folderFlags & 16) != 0")
    default:
      whereClauses.append("(folderFlags & ?) != 0")
      arguments.append(folder.rawValue)
    }

    if let accountId {
      whereClauses.append("accountId = ?")
      arguments.append(accountId.uuidString)
    }

    let orderClause: String
    switch sortOrder {
    case .newest:
      orderClause = "lastMessageDate DESC, accountId ASC, threadId ASC"
    case .oldest:
      orderClause = "lastMessageDate ASC, accountId ASC, threadId ASC"
    case .unreadFirst:
      orderClause = "(unreadCount > 0) DESC, lastMessageDate DESC, accountId ASC, threadId ASC"
    case .sender:
      orderClause =
        "sortSender COLLATE NOCASE ASC, lastMessageDate DESC, accountId ASC, threadId ASC"
    }

    arguments.append(limit)
    let sql = """
      SELECT * FROM threads
      WHERE \(whereClauses.joined(separator: " AND "))
      ORDER BY \(orderClause)
      LIMIT ?
      """
    let rows = try Row.fetchAll(db, sql: sql, arguments: StatementArguments(arguments))
    return rows.compactMap(Self.decodeThreadSummary)
  }

  public struct ThreadMessageMetadata: Sendable {
    public let fromAddress: String
    public let fromName: String
    public let date: Date
    public let isRead: Bool
    public let folderFlags: FolderFlags
    public let isDraft: Bool
    public let subject: String
    public let snippet: String
    public let hasAttachments: Bool
  }

  public static func fetchThreadMessagesMetadata(
    accountId: UUID,
    threadId: String,
    in db: Database
  ) throws -> [ThreadMessageMetadata] {
    let rows = try Row.fetchAll(
      db,
      sql: """
        SELECT fromAddress, fromName, date, isRead, folderFlags, isDraft, subject, snippet, hasAttachments
        FROM messages
        WHERE accountId = ? AND threadId = ?
        ORDER BY date ASC
        """,
      arguments: [accountId.uuidString, threadId]
    )
    return rows.map { row in
      ThreadMessageMetadata(
        fromAddress: row["fromAddress"],
        fromName: row["fromName"],
        date: Date(timeIntervalSince1970: row["date"]),
        isRead: row["isRead"],
        folderFlags: FolderFlags(rawValue: row["folderFlags"]),
        isDraft: row["isDraft"],
        subject: row["subject"],
        snippet: row["snippet"],
        hasAttachments: row["hasAttachments"]
      )
    }
  }

  public static func fetchThreadMessages(
    accountId: UUID,
    threadId: String,
    in db: Database
  ) throws -> [Message] {
    let rows = try Row.fetchAll(
      db,
      sql: """
        SELECT * FROM messages
        WHERE accountId = ? AND threadId = ?
        ORDER BY date ASC
        """,
      arguments: [accountId.uuidString, threadId]
    )
    return rows.compactMap(Self.decodeMessage)
  }

  public static func fetchAttachments(
    accountId: UUID,
    messageId: String,
    in db: Database
  ) throws -> [Attachment] {
    let rows = try Row.fetchAll(
      db,
      sql: "SELECT * FROM attachments WHERE accountId = ? AND messageId = ?",
      arguments: [accountId.uuidString, messageId]
    )
    return rows.compactMap { row in
      guard let uuid = UUID(uuidString: row["accountId"]) else { return nil }
      return Attachment(
        id: row["id"],
        accountId: uuid,
        messageId: row["messageId"],
        contentId: row["contentId"],
        filename: row["filename"],
        mimeType: row["mimeType"],
        sizeBytes: row["sizeBytes"],
        isInline: row["isInline"],
        localFilePath: row["localFilePath"]
      )
    }
  }

  // MARK: - Drafts CRUD

  public static func upsertDraft(
    _ draft: Draft,
    in db: Database
  ) throws {
    try db.execute(
      sql: """
        INSERT INTO drafts (
          localDraftId, serverDraftId, draftVersion, sendState, accountId,
          threadId, replyToMessageId, inReplyTo, referencesHeader, composeAction,
          fromAddress, toJson, ccJson, bccJson, subject, htmlBody,
          attachmentFilePathsJson, updatedAt
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(localDraftId) DO UPDATE SET
          serverDraftId = COALESCE(excluded.serverDraftId, drafts.serverDraftId),
          draftVersion = excluded.draftVersion,
          sendState = excluded.sendState,
          threadId = excluded.threadId,
          replyToMessageId = excluded.replyToMessageId,
          inReplyTo = excluded.inReplyTo,
          referencesHeader = excluded.referencesHeader,
          composeAction = excluded.composeAction,
          fromAddress = excluded.fromAddress,
          toJson = excluded.toJson,
          ccJson = excluded.ccJson,
          bccJson = excluded.bccJson,
          subject = excluded.subject,
          htmlBody = excluded.htmlBody,
          attachmentFilePathsJson = excluded.attachmentFilePathsJson,
          updatedAt = excluded.updatedAt
        """,
      arguments: [
        draft.localDraftId.uuidString,
        draft.serverDraftId,
        draft.draftVersion,
        draft.sendState.rawValue,
        draft.accountId.uuidString,
        draft.threadId,
        draft.replyToMessageId,
        draft.inReplyTo,
        draft.references,
        draft.composeAction.rawValue,
        draft.fromAddress,
        Self.encodeStringArray(draft.to),
        Self.encodeStringArray(draft.cc),
        Self.encodeStringArray(draft.bcc),
        draft.subject,
        draft.htmlBody,
        Self.encodeStringArray(draft.attachmentFilePaths),
        draft.updatedAt.timeIntervalSince1970,
      ]
    )
  }

  public static func fetchDraft(
    localDraftId: UUID,
    in db: Database
  ) throws -> Draft? {
    guard
      let row = try Row.fetchOne(
        db,
        sql: "SELECT * FROM drafts WHERE localDraftId = ?",
        arguments: [localDraftId.uuidString]
      )
    else {
      return nil
    }
    return Self.decodeDraft(row)
  }

  public static func fetchDrafts(
    accountId: UUID,
    in db: Database
  ) throws -> [Draft] {
    let rows = try Row.fetchAll(
      db,
      sql: "SELECT * FROM drafts WHERE accountId = ? ORDER BY updatedAt DESC",
      arguments: [accountId.uuidString]
    )
    return rows.compactMap(Self.decodeDraft)
  }

  public static func deleteDraft(
    localDraftId: UUID,
    in db: Database
  ) throws {
    try db.execute(
      sql: "DELETE FROM drafts WHERE localDraftId = ?",
      arguments: [localDraftId.uuidString]
    )
  }

  // MARK: - Row Decoders & JSON Helpers

  static func encodeStringArray(_ array: [String]) -> String {
    guard let data = try? JSONEncoder().encode(array),
      let json = String(data: data, encoding: .utf8)
    else {
      return "[]"
    }
    return json
  }

  static func decodeStringArray(_ json: String) -> [String] {
    guard let data = json.data(using: .utf8),
      let array = try? JSONDecoder().decode([String].self, from: data)
    else {
      return []
    }
    return array
  }

  static func decodeAccount(_ row: Row) -> Account? {
    guard let id = UUID(uuidString: row["id"]),
      let provider = MailProviderKind(rawValue: row["provider"]),
      let authState = AuthState(rawValue: row["authState"]),
      let pushAuthState = PushAuthState(rawValue: row["pushAuthState"])
    else {
      return nil
    }
    return Account(
      id: id,
      provider: provider,
      providerSubject: row["providerSubject"],
      email: row["email"],
      displayName: row["displayName"],
      authState: authState,
      pushAuthState: pushAuthState,
      inboxUnreadCount: row["inboxUnreadCount"],
      createdAt: Date(timeIntervalSince1970: row["createdAt"])
    )
  }

  static func decodeThreadSummary(_ row: Row) -> ThreadSummary? {
    guard let accountId = UUID(uuidString: row["accountId"]) else {
      return nil
    }
    return ThreadSummary(
      accountId: accountId,
      threadId: row["threadId"],
      subject: row["subject"],
      snippet: row["snippet"],
      lastMessageDate: Date(timeIntervalSince1970: row["lastMessageDate"]),
      sendersJson: row["sendersJson"],
      sortSender: row["sortSender"],
      unreadCount: row["unreadCount"],
      messageCount: row["messageCount"],
      folderFlags: FolderFlags(rawValue: row["folderFlags"]),
      hasAttachments: row["hasAttachments"]
    )
  }

  static func decodeMessage(_ row: Row) -> Message? {
    guard let accountId = UUID(uuidString: row["accountId"]) else {
      return nil
    }
    return Message(
      accountId: accountId,
      messageId: row["messageId"],
      threadId: row["threadId"],
      internetMessageId: row["internetMessageId"],
      fromAddress: row["fromAddress"],
      fromName: row["fromName"],
      toAddresses: Self.decodeStringArray(row["toAddressesJson"]),
      ccAddresses: Self.decodeStringArray(row["ccAddressesJson"]),
      date: Date(timeIntervalSince1970: row["date"]),
      isRead: row["isRead"],
      folderFlags: FolderFlags(rawValue: row["folderFlags"]),
      isDraft: row["isDraft"],
      subject: row["subject"],
      snippet: row["snippet"],
      bodyText: row["bodyText"],
      bodyFilePath: row["bodyFilePath"],
      hasAttachments: row["hasAttachments"]
    )
  }

  static func decodeDraft(_ row: Row) -> Draft? {
    guard let localDraftId = UUID(uuidString: row["localDraftId"]),
      let accountId = UUID(uuidString: row["accountId"]),
      let sendState = DraftSendState(rawValue: row["sendState"]),
      let composeAction = ComposeAction(rawValue: row["composeAction"])
    else {
      return nil
    }
    return Draft(
      localDraftId: localDraftId,
      serverDraftId: row["serverDraftId"],
      draftVersion: row["draftVersion"],
      sendState: sendState,
      accountId: accountId,
      threadId: row["threadId"],
      replyToMessageId: row["replyToMessageId"],
      inReplyTo: row["inReplyTo"],
      references: row["referencesHeader"],
      composeAction: composeAction,
      fromAddress: row["fromAddress"],
      to: Self.decodeStringArray(row["toJson"]),
      cc: Self.decodeStringArray(row["ccJson"]),
      bcc: Self.decodeStringArray(row["bccJson"]),
      subject: row["subject"],
      htmlBody: row["htmlBody"],
      attachmentFilePaths: Self.decodeStringArray(row["attachmentFilePathsJson"]),
      updatedAt: Date(timeIntervalSince1970: row["updatedAt"])
    )
  }
}
