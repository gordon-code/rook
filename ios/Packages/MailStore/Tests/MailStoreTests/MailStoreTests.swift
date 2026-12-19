import Foundation
import GRDB
import MailCore
import Testing

@testable import MailStore

@Suite("MailStoreTests")
struct MailStoreTests {
  @Test("Migrations run cleanly and production pool sets backup exclusion and protection")
  func testMigrationsRunCleanly() throws {
    let mailDB = try MailDatabase.openInMemoryQueue()
    try mailDB.writer.read { db in
      let recursiveTriggers = try Int.fetchOne(db, sql: "PRAGMA recursive_triggers")
      let secureDelete = try Int.fetchOne(db, sql: "PRAGMA secure_delete")
      #expect(recursiveTriggers == 1)
      #expect(secureDelete == 1)
      #expect(try db.tableExists("accounts"))
      #expect(try db.tableExists("sync_cursors"))
      #expect(try db.tableExists("aliases"))
      #expect(try db.tableExists("threads"))
      #expect(try db.tableExists("messages"))
      #expect(try db.tableExists("attachments"))
      #expect(try db.tableExists("drafts"))
      #expect(try db.tableExists("pending_mutations"))
      #expect(try db.tableExists("messages_fts"))
    }

    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("MailDBProdTest-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    // Pre-create directory without protection to verify existing directories are also updated.
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    _ = try MailDatabase.openProductionPool(at: tempDir)

    let values = try tempDir.resourceValues(forKeys: [.isExcludedFromBackupKey])
    #expect(values.isExcludedFromBackup == true)
    let attrs = try FileManager.default.attributesOfItem(atPath: tempDir.path)
    if let protection = attrs[.protectionKey] as? FileProtectionType {
      #expect(protection == .completeUntilFirstUserAuthentication)
    }
  }

  @Test("ON CONFLICT DO UPDATE preserves full FTS5 content-table integrity")
  func testFTS5Integrity() throws {
    let mailDB = try MailDatabase.openInMemoryQueue()
    let account = Account(
      provider: .gmail,
      providerSubject: "sub-1",
      email: "alice@example.com",
      displayName: "Alice"
    )
    try mailDB.writer.write { db in
      try MailDatabase.upsertAccount(account, in: db)
      let msg = Message(
        accountId: account.id,
        messageId: "m1",
        threadId: "t1",
        fromAddress: "bob@example.com",
        fromName: "Bob",
        toAddresses: ["alice@example.com", "carol@example.com"],
        date: Date(),
        isRead: false,
        folderFlags: .inbox,
        subject: "Quarterly Budget",
        snippet: "See attached",
        bodyText: "Initial body text"
      )
      try ThreadMaterializer.upsertMessages([msg], in: db)

      let updated = Message(
        accountId: account.id,
        messageId: "m1",
        threadId: "t1",
        fromAddress: "bob@example.com",
        fromName: "Bob",
        toAddresses: ["alice@example.com", "dave@example.com"],
        date: msg.date,
        isRead: false,
        folderFlags: .inbox,
        subject: "Quarterly Budget",
        snippet: "See attached",
        bodyText: "Updated body text with invoice"
      )
      try ThreadMaterializer.upsertMessages([updated], in: db)

      // Full content-table integrity check against messages_fts + messages
      try db.execute(
        sql: "INSERT INTO messages_fts(messages_fts, rank) VALUES('integrity-check', 1)"
      )

      let hits = try SearchStore.searchThreads(query: "invoice", in: db)
      #expect(hits.count == 1)
      #expect(hits.first?.threadId == "t1")

      let recipientHits = try SearchStore.searchThreads(query: "dave", in: db)
      #expect(recipientHits.count == 1)

      let staleRecipientHits = try SearchStore.searchThreads(query: "carol", in: db)
      #expect(staleRecipientHits.isEmpty)
    }
  }

  @Test("fetchThreads supports all 4 SortOrders and uses partial indexes")
  func testSortOrdersAndQueryPlans() throws {
    let mailDB = try MailDatabase.openInMemoryQueue()
    let account = Account(
      provider: .gmail,
      providerSubject: "sub-sort",
      email: "alice@example.com",
      displayName: "Alice"
    )
    try mailDB.writer.write { db in
      try MailDatabase.upsertAccount(account, in: db)
      let messages = [
        Message(
          accountId: account.id,
          messageId: "m1",
          threadId: "t1",
          fromAddress: "charlie@example.com",
          fromName: "Charlie",
          toAddresses: ["alice@example.com"],
          date: Date(timeIntervalSince1970: 100),
          isRead: false,
          folderFlags: .inbox,
          subject: "Oldest Unread",
          snippet: ""
        ),
        Message(
          accountId: account.id,
          messageId: "m2",
          threadId: "t2",
          fromAddress: "alice@example.com",
          fromName: "alice",
          toAddresses: ["alice@example.com"],
          date: Date(timeIntervalSince1970: 200),
          isRead: true,
          folderFlags: .inbox,
          subject: "Middle Read",
          snippet: ""
        ),
        Message(
          accountId: account.id,
          messageId: "m3",
          threadId: "t3",
          fromAddress: "bob@example.com",
          fromName: "Bob",
          toAddresses: ["alice@example.com"],
          date: Date(timeIntervalSince1970: 300),
          isRead: false,
          folderFlags: .inbox,
          subject: "Newest Unread",
          snippet: ""
        ),
      ]
      try ThreadMaterializer.upsertMessages(messages, in: db)

      #expect(
        try MailDatabase.fetchThreads(folder: .inbox, sortOrder: .newest, in: db).map(\.threadId)
          == ["t3", "t2", "t1"]
      )
      #expect(
        try MailDatabase.fetchThreads(folder: .inbox, sortOrder: .oldest, in: db).map(\.threadId)
          == ["t1", "t2", "t3"]
      )
      #expect(
        try MailDatabase.fetchThreads(folder: .inbox, sortOrder: .unreadFirst, in: db)
          .map(\.threadId) == ["t3", "t1", "t2"]
      )
      #expect(
        try MailDatabase.fetchThreads(folder: .inbox, sortOrder: .sender, in: db).map(\.threadId)
          == ["t2", "t3", "t1"]
      )

      let planChecks: [(String, String)] = [
        (
          "lastMessageDate DESC, accountId ASC, threadId ASC",
          "idx_threads_inbox_newest"
        ),
        (
          "lastMessageDate ASC, accountId ASC, threadId ASC",
          "idx_threads_inbox_oldest"
        ),
        (
          "(unreadCount > 0) DESC, lastMessageDate DESC, accountId ASC, threadId ASC",
          "idx_threads_inbox_unread"
        ),
        (
          "sortSender COLLATE NOCASE ASC, lastMessageDate DESC, accountId ASC, threadId ASC",
          "idx_threads_inbox_sender"
        ),
      ]

      for (orderClause, expectedIndex) in planChecks {
        let rows = try Row.fetchAll(
          db,
          sql: """
            EXPLAIN QUERY PLAN
            SELECT * FROM threads
            WHERE (folderFlags & 1) != 0
            ORDER BY \(orderClause)
            LIMIT 200
            """
        )
        let details = rows.map { ($0["detail"] as String?) ?? "" }.joined(separator: " | ")
        #expect(details.contains(expectedIndex))
        #expect(!details.contains("USE TEMP B-TREE FOR ORDER BY"))
      }
    }
  }

  @Test("FTS5 search spans folders and sanitizes NUL bytes, operators, and hyphens")
  func testSearchSanitizationAndFolders() throws {
    let mailDB = try MailDatabase.openInMemoryQueue()
    let account = Account(
      provider: .graph,
      providerSubject: "sub-search",
      email: "alice@example.com",
      displayName: "Alice"
    )
    try mailDB.writer.write { db in
      try MailDatabase.upsertAccount(account, in: db)
      let messages = [
        Message(
          accountId: account.id,
          messageId: "m-inbox",
          threadId: "t-inbox",
          fromAddress: "bob@example.com",
          fromName: "Bob",
          toAddresses: ["alice@example.com"],
          date: Date(timeIntervalSince1970: 100),
          isRead: true,
          folderFlags: .inbox,
          subject: "Follow-up on Q4-2026 plan",
          snippet: "",
          bodyText: "Please review follow-up notes."
        ),
        Message(
          accountId: account.id,
          messageId: "m-archive",
          threadId: "t-archive",
          fromAddress: "carol@example.com",
          fromName: "Carol",
          toAddresses: ["alice@example.com"],
          date: Date(timeIntervalSince1970: 200),
          isRead: true,
          folderFlags: .archive,
          subject: "Archived roadmap",
          snippet: "",
          bodyText: "Follow-up archived item."
        ),
        Message(
          accountId: account.id,
          messageId: "m-trash",
          threadId: "t-trash",
          fromAddress: "dave@example.com",
          fromName: "Dave",
          toAddresses: ["alice@example.com"],
          date: Date(timeIntervalSince1970: 300),
          isRead: true,
          folderFlags: .trash,
          subject: "Trashed follow-up",
          snippet: "",
          bodyText: "Trashed item."
        ),
      ]
      try ThreadMaterializer.upsertMessages(messages, in: db)

      #expect(SearchStore.sanitizeFTSQuery("follow-up") == "\"follow\"* AND \"up\"*")
      #expect(SearchStore.sanitizeFTSQuery("hello\0world") == "\"hello\"* AND \"world\"*")
      #expect(SearchStore.sanitizeFTSQuery("foo AND OR NOT NEAR *\"():") == "\"foo\"*")
      #expect(SearchStore.sanitizeFTSQuery("\0---***") == "")

      let allFolders = try SearchStore.searchThreads(
        query: "follow-up",
        includeArchiveAndTrash: true,
        in: db
      )
      #expect(Set(allFolders.map(\.threadId)) == ["t-inbox", "t-archive", "t-trash"])

      let inboxOnly = try SearchStore.searchThreads(
        query: "follow-up",
        includeArchiveAndTrash: false,
        in: db
      )
      #expect(inboxOnly.map(\.threadId) == ["t-inbox"])

      let sanitizedSpecial = try SearchStore.searchThreads(
        query: "Q4-2026\0 AND OR \"(*):",
        includeArchiveAndTrash: true,
        in: db
      )
      #expect(sanitizedSpecial.map(\.threadId) == ["t-inbox"])
    }
  }

  @Test("OutboxStore coalesces mutations and enforces 10s tombstone window")
  func testOutboxStoreCoalescingAndTombstones() throws {
    let mailDB = try MailDatabase.openInMemoryQueue()
    let account = Account(
      provider: .gmail,
      providerSubject: "sub-outbox",
      email: "alice@example.com",
      displayName: "Alice"
    )
    let t0 = Date(timeIntervalSince1970: 1_000)

    try mailDB.writer.write { db in
      try MailDatabase.upsertAccount(account, in: db)

      let m1 = PendingMutation(
        accountId: account.id,
        targetType: .message,
        targetId: "msg-1",
        op: .markRead,
        createdAt: t0,
        updatedAt: t0
      )
      let m2 = PendingMutation(
        accountId: account.id,
        targetType: .message,
        targetId: "msg-1",
        op: .markUnread,
        createdAt: t0.addingTimeInterval(1),
        updatedAt: t0.addingTimeInterval(1)
      )
      try OutboxStore.enqueue(m1, in: db)
      try OutboxStore.enqueue(m2, in: db)

      let pending1 = try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .message,
        targetId: "msg-1",
        in: db
      )
      #expect(pending1.map(\.op) == [.markUnread])

      // archive -> moveToInbox -> delete
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .message,
          targetId: "msg-2",
          op: .archive,
          createdAt: t0,
          updatedAt: t0
        ),
        in: db
      )
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .message,
          targetId: "msg-2",
          op: .moveToInbox,
          createdAt: t0.addingTimeInterval(1),
          updatedAt: t0.addingTimeInterval(1)
        ),
        in: db
      )
      let pending2AfterInbox = try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .message,
        targetId: "msg-2",
        in: db
      )
      #expect(pending2AfterInbox.map(\.op) == [.moveToInbox])

      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .message,
          targetId: "msg-2",
          op: .delete,
          createdAt: t0.addingTimeInterval(2),
          updatedAt: t0.addingTimeInterval(2)
        ),
        in: db
      )
      let pending2AfterDelete = try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .message,
        targetId: "msg-2",
        in: db
      )
      #expect(pending2AfterDelete.map(\.op) == [.delete])

      // Draft coalescing
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .draft,
          targetId: "draft-1",
          op: .sendDraft,
          createdAt: t0,
          updatedAt: t0
        ),
        in: db
      )
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: account.id,
          targetType: .draft,
          targetId: "draft-1",
          op: .deleteDraft,
          createdAt: t0.addingTimeInterval(1),
          updatedAt: t0.addingTimeInterval(1)
        ),
        in: db
      )
      let draftPending = try OutboxStore.fetchPending(
        accountId: account.id,
        targetType: .draft,
        targetId: "draft-1",
        in: db
      )
      #expect(draftPending.map(\.op) == [.deleteDraft])

      // Tombstone 10s overlay window & pruning
      let ready = try OutboxStore.fetchReadyMutations(
        accountId: account.id,
        now: t0.addingTimeInterval(5),
        in: db
      )
      let msg1Ids = ready.filter { $0.targetId == "msg-1" }.map(\.id)
      try OutboxStore.markInFlight(ids: msg1Ids, now: t0, in: db)
      try OutboxStore.markRecentlyConfirmed(ids: msg1Ids, now: t0, in: db)

      let overlayAt9s = try OutboxStore.activeOverlayMessageIds(
        accountId: account.id,
        now: t0.addingTimeInterval(9),
        in: db
      )
      #expect(overlayAt9s.contains("msg-1"))
      #expect(overlayAt9s.contains("msg-2"))

      let overlayAt11s = try OutboxStore.activeOverlayMessageIds(
        accountId: account.id,
        now: t0.addingTimeInterval(11),
        in: db
      )
      #expect(!overlayAt11s.contains("msg-1"))
      #expect(overlayAt11s.contains("msg-2"))

      let pruned = try OutboxStore.pruneExpiredTombstones(
        olderThan: t0.addingTimeInterval(10),
        in: db
      )
      #expect(pruned == 1)
    }
  }

  @Test("BodyDiskStore enforces protection, backup exclusion, traversal rejection, and purge")
  func testBodyDiskStore() throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("MailStoreTests-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let store = try BodyDiskStore(rootURL: tempRoot)
    let accountId = UUID()
    let draftId = UUID()

    let relPath = try store.writeBody(accountId: accountId, data: Data("<p>Hi</p>".utf8))
    let readBack = try store.readBody(accountId: accountId, relativePath: relPath)
    #expect(String(data: readBack, encoding: .utf8) == "<p>Hi</p>")

    let fileURL = tempRoot.appendingPathComponent(relPath)
    let resourceValues = try fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
    #expect(resourceValues.isExcludedFromBackup == true)
    let attrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
    if let protection = attrs[.protectionKey] as? FileProtectionType {
      #expect(protection == .complete)
    }

    // Draft attachment write, read, and cleanup
    let draftRelPath = try store.writeDraftAttachment(
      accountId: accountId,
      localDraftId: draftId,
      data: Data("attachment-bytes".utf8)
    )
    let draftBytes = try store.readFile(atRelativePath: draftRelPath)
    #expect(String(data: draftBytes, encoding: .utf8) == "attachment-bytes")

    try store.deleteDraftAttachments(accountId: accountId, localDraftId: draftId)
    let draftFileURL = tempRoot.appendingPathComponent(draftRelPath)
    #expect(!FileManager.default.fileExists(atPath: draftFileURL.path))

    // Reject single-segment relative paths and traversal attempts
    #expect(throws: BodyDiskStoreError.invalidPathSegment) {
      try store.deleteFile(atRelativePath: accountId.uuidString)
    }
    #expect(throws: BodyDiskStoreError.invalidPathSegment) {
      _ = try store.readFile(atRelativePath: "\(accountId.uuidString)/../etc/passwd")
    }
    #expect(throws: BodyDiskStoreError.invalidPathSegment) {
      _ = try store.readBody(accountId: accountId, relativePath: "\(accountId.uuidString)/..")
    }

    // Account directory still intact after rejected single-segment deleteFile
    let accountDirURL = tempRoot.appendingPathComponent(accountId.uuidString)
    #expect(FileManager.default.fileExists(atPath: accountDirURL.path))

    try store.purgeAccount(accountId: accountId)
    #expect(
      !FileManager.default.fileExists(
        atPath: tempRoot.appendingPathComponent(accountId.uuidString).path
      )
    )
  }
}
