import Foundation
import GRDB
import MailCore

public enum ThreadMaterializer {
  public static func upsertMessages(
    _ messages: [Message],
    attachments: [Attachment] = [],
    in db: Database
  ) throws {
    var affectedThreads = Set<ThreadRowID>()

    for message in messages {
      try db.execute(
        sql: """
          INSERT INTO messages (
            accountId, messageId, threadId, internetMessageId,
            fromAddress, fromName, toAddressesJson, ccAddressesJson,
            date, isRead, folderFlags, isDraft,
            subject, snippet, bodyText, bodyFilePath, hasAttachments
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(accountId, messageId) DO UPDATE SET
            threadId = excluded.threadId,
            internetMessageId = excluded.internetMessageId,
            fromAddress = excluded.fromAddress,
            fromName = excluded.fromName,
            toAddressesJson = excluded.toAddressesJson,
            ccAddressesJson = excluded.ccAddressesJson,
            date = excluded.date,
            isRead = excluded.isRead,
            folderFlags = excluded.folderFlags,
            isDraft = excluded.isDraft,
            subject = excluded.subject,
            snippet = excluded.snippet,
            bodyText = CASE
              WHEN excluded.bodyText != '' THEN excluded.bodyText
              ELSE messages.bodyText
            END,
            bodyFilePath = COALESCE(excluded.bodyFilePath, messages.bodyFilePath),
            hasAttachments = excluded.hasAttachments
          """,
        arguments: [
          message.accountId.uuidString,
          message.messageId,
          message.threadId,
          message.internetMessageId,
          message.fromAddress,
          message.fromName,
          MailDatabase.encodeStringArray(message.toAddresses),
          MailDatabase.encodeStringArray(message.ccAddresses),
          message.date.timeIntervalSince1970,
          message.isRead,
          message.folderFlags.rawValue,
          message.isDraft,
          message.subject,
          message.snippet,
          message.bodyText,
          message.bodyFilePath,
          message.hasAttachments,
        ]
      )
      affectedThreads.insert(
        ThreadRowID(
          accountId: message.accountId,
          threadId: message.threadId
        )
      )
    }

    for attachment in attachments {
      try db.execute(
        sql: """
          INSERT INTO attachments (
            id, accountId, messageId, contentId, filename,
            mimeType, sizeBytes, isInline, localFilePath
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(accountId, messageId, id) DO UPDATE SET
            contentId = excluded.contentId,
            filename = excluded.filename,
            mimeType = excluded.mimeType,
            sizeBytes = excluded.sizeBytes,
            isInline = excluded.isInline,
            localFilePath = COALESCE(excluded.localFilePath, attachments.localFilePath)
          """,
        arguments: [
          attachment.id,
          attachment.accountId.uuidString,
          attachment.messageId,
          attachment.contentId,
          attachment.filename,
          attachment.mimeType,
          attachment.sizeBytes,
          attachment.isInline,
          attachment.localFilePath,
        ]
      )
    }

    for threadID in affectedThreads {
      try recomputeThread(
        accountId: threadID.accountId,
        threadId: threadID.threadId,
        in: db
      )
    }
  }

  public static func deleteMessages(
    accountId: UUID,
    messageIds: [String],
    in db: Database
  ) throws {
    guard !messageIds.isEmpty else { return }
    var affectedThreadIds = Set<String>()
    for messageId in messageIds {
      if let threadId = try String.fetchOne(
        db,
        sql: "SELECT threadId FROM messages WHERE accountId = ? AND messageId = ?",
        arguments: [accountId.uuidString, messageId]
      ) {
        affectedThreadIds.insert(threadId)
      }
      try db.execute(
        sql: "DELETE FROM attachments WHERE accountId = ? AND messageId = ?",
        arguments: [accountId.uuidString, messageId]
      )
      try db.execute(
        sql: "DELETE FROM messages WHERE accountId = ? AND messageId = ?",
        arguments: [accountId.uuidString, messageId]
      )
    }
    for threadId in affectedThreadIds {
      try recomputeThread(
        accountId: accountId,
        threadId: threadId,
        in: db
      )
    }
  }

  @discardableResult
  public static func applyOptimisticMutation(
    accountId: UUID,
    messageIds: [String],
    op: MutationOp,
    in db: Database
  ) throws -> Int {
    guard !messageIds.isEmpty else { return 0 }
    var inboxUnreadDelta = 0
    var affectedThreadIds = Set<String>()

    for messageId in messageIds {
      guard
        let row = try Row.fetchOne(
          db,
          sql: """
            SELECT threadId, isRead, folderFlags, isDraft
            FROM messages
            WHERE accountId = ? AND messageId = ?
            """,
          arguments: [accountId.uuidString, messageId]
        )
      else {
        continue
      }
      let isDraft: Bool = row["isDraft"]
      if isDraft { continue }

      let threadId: String = row["threadId"]
      let oldIsRead: Bool = row["isRead"]
      let oldFlags = FolderFlags(rawValue: row["folderFlags"])
      let wasUnreadInbox = !oldIsRead && oldFlags.contains(.inbox)

      var newIsRead = oldIsRead
      var newFlags = oldFlags

      switch op {
      case .markRead:
        newIsRead = true
      case .markUnread:
        newIsRead = false
      case .archive:
        newFlags.remove(.inbox)
        newFlags.remove(.trash)
        newFlags.insert(.archive)
      case .delete:
        newFlags.remove(.inbox)
        newFlags.remove(.archive)
        newFlags.insert(.trash)
      case .moveToInbox:
        newFlags.remove(.archive)
        newFlags.remove(.trash)
        newFlags.insert(.inbox)
      case .sendDraft, .deleteDraft:
        continue
      }

      let isUnreadInbox = !newIsRead && newFlags.contains(.inbox)
      if wasUnreadInbox && !isUnreadInbox {
        inboxUnreadDelta -= 1
      } else if !wasUnreadInbox && isUnreadInbox {
        inboxUnreadDelta += 1
      }

      try db.execute(
        sql: """
          UPDATE messages
          SET isRead = ?, folderFlags = ?
          WHERE accountId = ? AND messageId = ?
          """,
        arguments: [
          newIsRead,
          newFlags.rawValue,
          accountId.uuidString,
          messageId,
        ]
      )
      affectedThreadIds.insert(threadId)
    }

    for threadId in affectedThreadIds {
      try recomputeThread(
        accountId: accountId,
        threadId: threadId,
        in: db
      )
    }

    if inboxUnreadDelta != 0 {
      try db.execute(
        sql: """
          UPDATE accounts
          SET inboxUnreadCount = MAX(0, inboxUnreadCount + ?)
          WHERE id = ?
          """,
        arguments: [inboxUnreadDelta, accountId.uuidString]
      )
    }

    return inboxUnreadDelta
  }

  public static func reconcileInboxUnreadCount(
    accountId: UUID,
    authoritativeCount: Int,
    in db: Database
  ) throws {
    try db.execute(
      sql: "UPDATE accounts SET inboxUnreadCount = ? WHERE id = ?",
      arguments: [max(0, authoritativeCount), accountId.uuidString]
    )
  }

  public static func recomputeThread(
    accountId: UUID,
    threadId: String,
    in db: Database
  ) throws {
    let messages = try MailDatabase.fetchThreadMessagesMetadata(
      accountId: accountId,
      threadId: threadId,
      in: db
    )
    guard !messages.isEmpty else {
      try db.execute(
        sql: "DELETE FROM threads WHERE accountId = ? AND threadId = ?",
        arguments: [accountId.uuidString, threadId]
      )
      return
    }

    let nonDrafts = messages.filter { !$0.isDraft }
    let activeMessages = nonDrafts.isEmpty ? messages : nonDrafts
    let latest = activeMessages.max { $0.date < $1.date } ?? messages[messages.count - 1]

    var combinedFlags: FolderFlags = []
    var unreadCount = 0
    var hasAttachments = false
    var seenAddresses = Set<String>()
    var senders: [SenderInfo] = []

    for msg in activeMessages.reversed() {
      combinedFlags.formUnion(msg.folderFlags)
      if !msg.isDraft && !msg.isRead {
        unreadCount += 1
      }
      if msg.hasAttachments {
        hasAttachments = true
      }
      let normalizedAddr = msg.fromAddress.lowercased()
      if !normalizedAddr.isEmpty && seenAddresses.insert(normalizedAddr).inserted {
        senders.append(
          SenderInfo(
            name: msg.fromName.isEmpty ? msg.fromAddress : msg.fromName,
            address: msg.fromAddress
          )
        )
      }
    }

    let sendersJson: String
    if let data = try? JSONEncoder().encode(senders),
      let encoded = String(data: data, encoding: .utf8)
    {
      sendersJson = encoded
    } else {
      sendersJson = "[]"
    }

    let sortSender =
      latest.fromName.isEmpty
      ? latest.fromAddress
      : latest.fromName

    try db.execute(
      sql: """
        INSERT INTO threads (
          accountId, threadId, subject, snippet, lastMessageDate,
          sendersJson, sortSender, unreadCount, messageCount,
          folderFlags, hasAttachments
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(accountId, threadId) DO UPDATE SET
          subject = excluded.subject,
          snippet = excluded.snippet,
          lastMessageDate = excluded.lastMessageDate,
          sendersJson = excluded.sendersJson,
          sortSender = excluded.sortSender,
          unreadCount = excluded.unreadCount,
          messageCount = excluded.messageCount,
          folderFlags = excluded.folderFlags,
          hasAttachments = excluded.hasAttachments
        """,
      arguments: [
        accountId.uuidString,
        threadId,
        latest.subject,
        latest.snippet,
        latest.date.timeIntervalSince1970,
        sendersJson,
        sortSender,
        unreadCount,
        activeMessages.count,
        combinedFlags.rawValue,
        hasAttachments,
      ]
    )
  }
}
