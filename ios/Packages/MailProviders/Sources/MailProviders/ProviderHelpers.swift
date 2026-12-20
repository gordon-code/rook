import Foundation
import MailCore

enum ProviderHelpers {
  static func synthesizeThreadSummaries(
    from messages: [Message],
    accountId: UUID
  ) -> [ThreadSummary] {
    let grouped = Dictionary(grouping: messages, by: \.threadId)
    return grouped.values.compactMap { threadMessages in
      let sorted = threadMessages.sorted { $0.date < $1.date }
      guard let latest = sorted.last else { return nil }
      var flags: FolderFlags = []
      var unread = 0
      var hasAttachments = false
      var senders: [SenderInfo] = []
      var seenSenders = Set<String>()

      for msg in sorted {
        flags.formUnion(msg.folderFlags)
        if !msg.isRead { unread += 1 }
        if msg.hasAttachments { hasAttachments = true }
        let key = msg.fromAddress.lowercased()
        if !key.isEmpty, seenSenders.insert(key).inserted {
          senders.append(SenderInfo(name: msg.fromName, address: msg.fromAddress))
        }
      }
      let sendersJson =
        (try? String(data: JSONEncoder().encode(senders), encoding: .utf8)) ?? "[]"
      let sortSender = latest.fromName.isEmpty ? latest.fromAddress : latest.fromName

      return ThreadSummary(
        accountId: accountId,
        threadId: latest.threadId,
        subject: latest.subject,
        snippet: latest.snippet,
        lastMessageDate: latest.date,
        sendersJson: sendersJson,
        sortSender: sortSender,
        unreadCount: unread,
        messageCount: sorted.count,
        folderFlags: flags,
        hasAttachments: hasAttachments
      )
    }.sorted(by: .newest)
  }

  static func cleanAttachmentFilename(from url: URL) -> String {
    let name = url.lastPathComponent
    guard let range = name.range(of: "__") else {
      return name
    }
    let prefix = String(name[..<range.lowerBound])
    let suffix = String(name[range.upperBound...])
    if UUID(uuidString: prefix) != nil, !suffix.isEmpty {
      return suffix
    }
    return name
  }

  static func loadLocalAttachment(at path: String) throws -> (filename: String, data: Data) {
    guard path.hasPrefix("/") else {
      throw MailError.decodingError("Unresolved relative draft attachment path: \(path)")
    }
    let fileURL = URL(fileURLWithPath: path)
    let data: Data
    do {
      data = try Data(contentsOf: fileURL)
    } catch {
      throw MailError.decodingError(
        "Missing or unreadable draft attachment: \(fileURL.lastPathComponent)"
      )
    }
    return (filename: cleanAttachmentFilename(from: fileURL), data: data)
  }
}
