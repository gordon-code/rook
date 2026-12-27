import Foundation
import GRDB
import MailCore
import XCTest

@testable import MailStore

final class MailStoreTests: XCTestCase {
  func testMigrationsRunCleanly() throws {
    let mailDB = try MailDatabase.openInMemoryQueue()
    try mailDB.writer.read { db in
      let recursiveTriggers = try Int.fetchOne(db, sql: "PRAGMA recursive_triggers")
      let secureDelete = try Int.fetchOne(db, sql: "PRAGMA secure_delete")
      XCTAssertEqual(recursiveTriggers, 1)
      XCTAssertEqual(secureDelete, 1)
      XCTAssertTrue(try db.tableExists("accounts"))
      XCTAssertTrue(try db.tableExists("sync_cursors"))
      XCTAssertTrue(try db.tableExists("aliases"))
      XCTAssertTrue(try db.tableExists("threads"))
      XCTAssertTrue(try db.tableExists("messages"))
      XCTAssertTrue(try db.tableExists("attachments"))
      XCTAssertTrue(try db.tableExists("drafts"))
      XCTAssertTrue(try db.tableExists("pending_mutations"))
      XCTAssertTrue(try db.tableExists("messages_fts"))
    }

    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("MailDBProdTest-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    // Pre-create directory without protection to verify existing directories are also updated.
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    _ = try MailDatabase.openProductionPool(at: tempDir)

    let values = try tempDir.resourceValues(forKeys: [.isExcludedFromBackupKey])
    XCTAssertEqual(values.isExcludedFromBackup, true)
    let attrs = try FileManager.default.attributesOfItem(atPath: tempDir.path)
    if let protection = attrs[.protectionKey] as? FileProtectionType {
      XCTAssertEqual(protection, .completeUntilFirstUserAuthentication)
    }
  }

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
      XCTAssertEqual(hits.count, 1)
      XCTAssertEqual(hits.first?.threadId, "t1")

      let recipientHits = try SearchStore.searchThreads(query: "dave", in: db)
      XCTAssertEqual(recipientHits.count, 1)

      let staleRecipientHits = try SearchStore.searchThreads(query: "carol", in: db)
      XCTAssertTrue(staleRecipientHits.isEmpty)
    }
  }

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

      XCTAssertEqual(
        try MailDatabase.fetchThreads(folder: .inbox, sortOrder: .newest, in: db).map(\.threadId),
        ["t3", "t2", "t1"]
      )
      XCTAssertEqual(
        try MailDatabase.fetchThreads(folder: .inbox, sortOrder: .oldest, in: db).map(\.threadId),
        ["t1", "t2", "t3"]
      )
      XCTAssertEqual(
        try MailDatabase.fetchThreads(folder: .inbox, sortOrder: .unreadFirst, in: db)
          .map(\.threadId),
        ["t3", "t1", "t2"]
      )
      XCTAssertEqual(
        try MailDatabase.fetchThreads(folder: .inbox, sortOrder: .sender, in: db).map(\.threadId),
        ["t2", "t3", "t1"]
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
        XCTAssertTrue(details.contains(expectedIndex))
        XCTAssertFalse(details.contains("USE TEMP B-TREE FOR ORDER BY"))
      }
    }
  }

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

      XCTAssertEqual(SearchStore.sanitizeFTSQuery("follow-up"), "\"follow\"* AND \"up\"*")
      XCTAssertEqual(SearchStore.sanitizeFTSQuery("hello\0world"), "\"hello\"* AND \"world\"*")
      XCTAssertEqual(SearchStore.sanitizeFTSQuery("foo AND OR NOT NEAR *\"():"), "\"foo\"*")
      XCTAssertEqual(SearchStore.sanitizeFTSQuery("\0---***"), "")

      let allFolders = try SearchStore.searchThreads(
        query: "follow-up",
        includeArchiveAndTrash: true,
        in: db
      )
      XCTAssertEqual(Set(allFolders.map(\.threadId)), ["t-inbox", "t-archive", "t-trash"])

      let inboxOnly = try SearchStore.searchThreads(
        query: "follow-up",
        includeArchiveAndTrash: false,
        in: db
      )
      XCTAssertEqual(inboxOnly.map(\.threadId), ["t-inbox"])

      let sanitizedSpecial = try SearchStore.searchThreads(
        query: "Q4-2026\0 AND OR \"(*):",
        includeArchiveAndTrash: true,
        in: db
      )
      XCTAssertEqual(sanitizedSpecial.map(\.threadId), ["t-inbox"])
    }
  }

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
      XCTAssertEqual(pending1.map(\.op), [.markUnread])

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
      XCTAssertEqual(pending2AfterInbox.map(\.op), [.moveToInbox])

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
      XCTAssertEqual(pending2AfterDelete.map(\.op), [.delete])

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
      XCTAssertEqual(draftPending.map(\.op), [.deleteDraft])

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
      XCTAssertTrue(overlayAt9s.contains("msg-1"))
      XCTAssertTrue(overlayAt9s.contains("msg-2"))

      let overlayAt11s = try OutboxStore.activeOverlayMessageIds(
        accountId: account.id,
        now: t0.addingTimeInterval(11),
        in: db
      )
      XCTAssertFalse(overlayAt11s.contains("msg-1"))
      XCTAssertTrue(overlayAt11s.contains("msg-2"))

      let pruned = try OutboxStore.pruneExpiredTombstones(
        olderThan: t0.addingTimeInterval(10),
        in: db
      )
      XCTAssertEqual(pruned, 1)
    }
  }

  func testBodyFolderIsNotTouchedUntilItIsPrepared() throws {
    let root = FileManager.default.temporaryDirectory
      .appendingPathComponent("BodyFolder-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: root) }

    let store = try BodyDiskStore(rootURL: root, preparesDirectory: false)
    XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))

    try store.prepareDirectory()
    try store.prepareDirectory()
    var isDirectory: ObjCBool = false
    XCTAssertTrue(FileManager.default.fileExists(atPath: root.path, isDirectory: &isDirectory))
    XCTAssertTrue(isDirectory.boolValue)
    let isExcluded = try root.resourceValues(forKeys: [.isExcludedFromBackupKey])
    XCTAssertEqual(isExcluded.isExcludedFromBackup, true)

    let accountId = UUID()
    let path = try store.writeBody(accountId: accountId, data: Data("body".utf8))
    XCTAssertEqual(try store.readBody(accountId: accountId, relativePath: path), Data("body".utf8))
  }

  func testBodyDiskStore() throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("MailStoreTests-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let store = try BodyDiskStore(rootURL: tempRoot)
    let accountId = UUID()
    let draftId = UUID()

    let relPath = try store.writeBody(accountId: accountId, data: Data("<p>Hi</p>".utf8))
    let readBack = try store.readBody(accountId: accountId, relativePath: relPath)
    XCTAssertEqual(String(data: readBack, encoding: .utf8), "<p>Hi</p>")

    let fileURL = tempRoot.appendingPathComponent(relPath)
    let resourceValues = try fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
    XCTAssertEqual(resourceValues.isExcludedFromBackup, true)
    let attrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
    if let protection = attrs[.protectionKey] as? FileProtectionType {
      XCTAssertEqual(protection, .complete)
    }

    // Draft attachment write, read, and cleanup
    let draftRelPath = try store.writeDraftAttachment(
      accountId: accountId,
      localDraftId: draftId,
      data: Data("attachment-bytes".utf8)
    )
    let draftBytes = try store.readFile(atRelativePath: draftRelPath)
    XCTAssertEqual(String(data: draftBytes, encoding: .utf8), "attachment-bytes")

    try store.deleteDraftAttachments(accountId: accountId, localDraftId: draftId)
    let draftFileURL = tempRoot.appendingPathComponent(draftRelPath)
    XCTAssertFalse(FileManager.default.fileExists(atPath: draftFileURL.path))

    // Reject single-segment relative paths and traversal attempts
    XCTAssertThrowsError(try store.deleteFile(atRelativePath: accountId.uuidString)) { error in
      XCTAssertEqual(error as? BodyDiskStoreError, .invalidPathSegment)
    }
    XCTAssertThrowsError(
      try store.readFile(atRelativePath: "\(accountId.uuidString)/../etc/passwd")
    ) { error in
      XCTAssertEqual(error as? BodyDiskStoreError, .invalidPathSegment)
    }
    XCTAssertThrowsError(
      try store.readBody(accountId: accountId, relativePath: "\(accountId.uuidString)/..")
    ) { error in
      XCTAssertEqual(error as? BodyDiskStoreError, .invalidPathSegment)
    }

    // Account directory still intact after rejected single-segment deleteFile
    let accountDirURL = tempRoot.appendingPathComponent(accountId.uuidString)
    XCTAssertTrue(FileManager.default.fileExists(atPath: accountDirURL.path))

    try store.purgeAccount(accountId: accountId)
    XCTAssertFalse(
      FileManager.default.fileExists(
        atPath: tempRoot.appendingPathComponent(accountId.uuidString).path
      )
    )
  }

  func testDraftUpsertCoalesceAndDisplayFilenameRoundTrip() throws {
    let mailDB = try MailDatabase.openInMemoryQueue()
    let account = Account(
      provider: .gmail,
      providerSubject: "sub-draft",
      email: "alice@example.com",
      displayName: "Alice"
    )
    let draftId = UUID()

    try mailDB.writer.write { db in
      try MailDatabase.upsertAccount(account, in: db)

      let initial = Draft(
        localDraftId: draftId,
        serverDraftId: "srv-draft-42",
        draftVersion: 1,
        accountId: account.id,
        fromAddress: "alice@example.com",
        subject: "Initial"
      )
      try MailDatabase.upsertDraft(initial, in: db)

      // Stale snapshot with nil serverDraftId must NOT wipe persisted serverDraftId
      let staleSnapshot = Draft(
        localDraftId: draftId,
        serverDraftId: nil,
        draftVersion: 2,
        accountId: account.id,
        fromAddress: "alice@example.com",
        subject: "Edited locally"
      )
      try MailDatabase.upsertDraft(staleSnapshot, in: db)

      let fetched = try MailDatabase.fetchDraft(localDraftId: draftId, in: db)
      XCTAssertEqual(fetched?.serverDraftId, "srv-draft-42")
      XCTAssertEqual(fetched?.subject, "Edited locally")
      XCTAssertEqual(fetched?.draftVersion, 2)
    }

    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("MailStoreFilename-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let store = try BodyDiskStore(rootURL: tempRoot)
    let relPath = try store.writeDraftAttachment(
      accountId: account.id,
      localDraftId: draftId,
      data: Data("pdf-bytes".utf8),
      originalFilename: "../report__v2.pdf"
    )
    XCTAssertEqual(BodyDiskStore.displayFilename(forRelativePath: relPath), "report__v2.pdf")
    XCTAssertEqual(
      BodyDiskStore.displayFilename(forRelativePath: "acc/drafts/d1/plain__name.txt"),
      "plain__name.txt"
    )

    let resolved = try store.resolvedURL(forRelativePath: relPath)
    XCTAssertTrue(FileManager.default.fileExists(atPath: resolved.path))
  }

  func testDeleteAccountAndDataCascadesAllChildTablesAndPreservesSibling() async throws {
    let mailDB = try MailDatabase.openInMemoryQueue()
    let accountA = Account(
      provider: .gmail,
      providerSubject: "sub-del-a",
      email: "del-a@example.com",
      displayName: "Delete A"
    )
    let accountB = Account(
      provider: .graph,
      providerSubject: "sub-del-b",
      email: "keep-b@example.com",
      displayName: "Keep B"
    )

    try await mailDB.upsertAccount(accountA)
    try await mailDB.upsertAccount(accountB)
    try await mailDB.replaceAliases(
      accountId: accountA.id,
      aliases: [
        Alias(
          id: "alias-a",
          accountId: accountA.id,
          address: accountA.email,
          displayName: "Delete A",
          isDefault: true,
          sendSupported: true
        )
      ]
    )
    try await mailDB.replaceAliases(
      accountId: accountB.id,
      aliases: [
        Alias(
          id: "alias-b",
          accountId: accountB.id,
          address: accountB.email,
          displayName: "Keep B",
          isDefault: true,
          sendSupported: true
        )
      ]
    )

    try await mailDB.writer.write { db in
      try MailDatabase.upsertCursor(
        SyncCursor(accountId: accountA.id, scope: "gmail_history", cursor: "100"),
        in: db
      )
      try MailDatabase.upsertCursor(
        SyncCursor(accountId: accountB.id, scope: "inbox", cursor: "delta-b"),
        in: db
      )

      let msgA = Message(
        accountId: accountA.id,
        messageId: "msg-a-1",
        threadId: "thr-a-1",
        fromAddress: "sender@example.com",
        fromName: "Sender",
        toAddresses: [accountA.email],
        date: Date(timeIntervalSince1970: 1_700_000_000),
        isRead: false,
        folderFlags: .inbox,
        subject: "UniqueDeleteTokenAlpha",
        snippet: "alpha",
        bodyText: "UniqueDeleteTokenAlpha body",
        hasAttachments: true
      )
      let msgB = Message(
        accountId: accountB.id,
        messageId: "msg-b-1",
        threadId: "thr-b-1",
        fromAddress: "sender@example.com",
        fromName: "Sender",
        toAddresses: [accountB.email],
        date: Date(timeIntervalSince1970: 1_700_000_010),
        isRead: false,
        folderFlags: .inbox,
        subject: "UniqueKeepTokenBeta",
        snippet: "beta",
        bodyText: "UniqueKeepTokenBeta body"
      )
      try ThreadMaterializer.upsertMessages(
        [msgA],
        attachments: [
          Attachment(
            id: "att-a-1",
            accountId: accountA.id,
            messageId: "msg-a-1",
            filename: "doc.pdf",
            mimeType: "application/pdf",
            sizeBytes: 128,
            isInline: false
          )
        ],
        in: db
      )
      try ThreadMaterializer.upsertMessages([msgB], in: db)

      try MailDatabase.upsertDraft(
        Draft(accountId: accountA.id, fromAddress: accountA.email, subject: "Draft A"),
        in: db
      )
      try OutboxStore.enqueue(
        PendingMutation(
          accountId: accountA.id,
          targetType: .message,
          targetId: "msg-a-1",
          op: .archive
        ),
        in: db
      )
    }

    try await mailDB.deleteAccountAndData(accountId: accountA.id)

    try await mailDB.writer.read { db in
      let idA = accountA.id.uuidString
      for table in [
        "messages", "threads", "attachments", "drafts", "aliases", "sync_cursors",
        "pending_mutations",
      ] {
        let count =
          try Int.fetchOne(
            db,
            sql: "SELECT COUNT(*) FROM \(table) WHERE accountId = ?",
            arguments: [idA]
          )
          ?? -1
        XCTAssertEqual(count, 0, "Expected 0 rows in \(table) for deleted account")
      }

      let ftsDeleted = try SearchStore.searchThreads(
        accountId: nil,
        query: "UniqueDeleteTokenAlpha",
        includeArchiveAndTrash: true,
        in: db
      )
      XCTAssertTrue(ftsDeleted.isEmpty, "Deleted account text must be removed from FTS5")

      let ftsKept = try SearchStore.searchThreads(
        accountId: nil,
        query: "UniqueKeepTokenBeta",
        includeArchiveAndTrash: true,
        in: db
      )
      XCTAssertEqual(ftsKept.count, 1)
      XCTAssertEqual(ftsKept.first?.accountId, accountB.id)
    }

    try await mailDB.writer.write { db in
      try db.execute(sql: "INSERT INTO messages_fts(messages_fts) VALUES('integrity-check')")
    }
  }

  func testBodyDiskStoreWriteBodySkipsRedundantWriteWhenCached() throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("MailStoreCacheHit-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let store = try BodyDiskStore(rootURL: tempRoot)
    let accountId = UUID()
    let payload = Data("<html><body>Cached body</body></html>".utf8)

    let firstRel = try store.writeBody(accountId: accountId, data: payload)
    let fileURL = try store.resolvedURL(forRelativePath: firstRel)
    let sentinelDate = Date(timeIntervalSince1970: 1_600_000_000)
    try FileManager.default.setAttributes(
      [.modificationDate: sentinelDate],
      ofItemAtPath: fileURL.path
    )

    let secondRel = try store.writeBody(accountId: accountId, data: payload)
    XCTAssertEqual(secondRel, firstRel)

    let attrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
    let modDate = attrs[.modificationDate] as? Date
    XCTAssertEqual(modDate, sentinelDate, "writeBody should skip rewriting already-cached content")
  }

  func testBodyDiskStoreWritesOnFirstLaunchUnderPrivateVar() throws {
    // iOS app containers live under /var, a symlink to /private/var.
    let base = URL(fileURLWithPath: "/private/var/tmp", isDirectory: true)
      .appendingPathComponent("MailStorePrivateVar-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: base) }

    let store = try BodyDiskStore(
      rootURL: base.appendingPathComponent("MailBodies", isDirectory: true)
    )
    let accountId = UUID()
    let payload = Data("<p>Hello</p>".utf8)

    let relPath = try store.writeBody(accountId: accountId, data: payload)
    XCTAssertEqual(try store.readBody(accountId: accountId, relativePath: relPath), payload)
  }

  func testBodyDiskStoreRejectsAccountFolderSymlinkedOutsideRoot() throws {
    let base = FileManager.default.temporaryDirectory
      .appendingPathComponent("MailStoreSymlinkEscape-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: base) }

    let store = try BodyDiskStore(
      rootURL: base.appendingPathComponent("MailBodies", isDirectory: true)
    )
    let outside = base.appendingPathComponent("Outside", isDirectory: true)
    try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
    let accountId = UUID()
    try FileManager.default.createSymbolicLink(
      at: store.rootURL.appendingPathComponent(accountId.uuidString),
      withDestinationURL: outside
    )

    XCTAssertThrowsError(try store.writeBody(accountId: accountId, data: Data("x".utf8))) {
      XCTAssertEqual($0 as? BodyDiskStoreError, .pathOutsideRoot)
    }
    XCTAssertThrowsError(
      try store.writeDraftAttachment(
        accountId: accountId,
        localDraftId: UUID(),
        data: Data("x".utf8)
      )
    ) {
      XCTAssertEqual($0 as? BodyDiskStoreError, .pathOutsideRoot)
    }
    XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: outside.path), [])
  }

  func testBodyDiskStoreRejectsSymlinksToMissingTargetsOutsideRoot() throws {
    let base = FileManager.default.temporaryDirectory
      .appendingPathComponent("MailStoreDanglingLink-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: base) }

    let store = try BodyDiskStore(
      rootURL: base.appendingPathComponent("MailBodies", isDirectory: true)
    )
    let accountId = UUID()
    let accountDir = store.rootURL.appendingPathComponent(accountId.uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: accountDir, withIntermediateDirectories: true)
    for link in ["file.bin", "folder"] {
      try FileManager.default.createSymbolicLink(
        at: accountDir.appendingPathComponent(link),
        withDestinationURL: base.appendingPathComponent("Missing-\(link)")
      )
    }

    for path in ["file.bin", "folder/nested.bin"] {
      XCTAssertThrowsError(
        try store.resolvedURL(forRelativePath: "\(accountId.uuidString)/\(path)"),
        path
      ) {
        XCTAssertEqual($0 as? BodyDiskStoreError, .pathOutsideRoot)
      }
    }
  }

  func testBodyDiskStoreRejectsSiblingFolderAndParentTraversal() throws {
    let base = FileManager.default.temporaryDirectory
      .appendingPathComponent("MailStoreSibling-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: base) }

    let store = try BodyDiskStore(
      rootURL: base.appendingPathComponent("MailBodies", isDirectory: true)
    )
    // Shares the root's name as a string prefix without being inside it.
    let sibling = base.appendingPathComponent("MailBodies-Other", isDirectory: true)
    try FileManager.default.createDirectory(at: sibling, withIntermediateDirectories: true)
    let accountId = UUID()
    try FileManager.default.createSymbolicLink(
      at: store.rootURL.appendingPathComponent(accountId.uuidString),
      withDestinationURL: sibling
    )

    XCTAssertThrowsError(
      try store.resolvedURL(forRelativePath: "\(accountId.uuidString)/file.bin")
    ) {
      XCTAssertEqual($0 as? BodyDiskStoreError, .pathOutsideRoot)
    }
    XCTAssertThrowsError(
      try store.resolvedURL(forRelativePath: "\(accountId.uuidString)/../../file.bin")
    ) {
      XCTAssertEqual($0 as? BodyDiskStoreError, .invalidPathSegment)
    }
  }
}
