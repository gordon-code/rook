import Foundation
import GRDB
import MailCore

public enum SearchStore {
  public static func sanitizeFTSQuery(_ raw: String) -> String {
    let ftsKeywords: Set<String> = ["AND", "OR", "NOT", "NEAR"]
    var separatorSet = CharacterSet.whitespacesAndNewlines
    separatorSet.formUnion(.controlCharacters)
    separatorSet.formUnion(.punctuationCharacters)
    separatorSet.formUnion(.symbols)

    let tokens =
      raw
      .components(separatedBy: separatorSet)
      .filter { !$0.isEmpty && !ftsKeywords.contains($0.uppercased()) }

    guard !tokens.isEmpty else {
      return ""
    }

    return
      tokens
      .map { "\"\($0)\"*" }
      .joined(separator: " AND ")
  }

  public static func searchThreads(
    accountId: UUID? = nil,
    query: String,
    includeArchiveAndTrash: Bool = true,
    limit: Int = 50,
    in db: Database
  ) throws -> [ThreadSummary] {
    let ftsQuery = sanitizeFTSQuery(query)
    guard !ftsQuery.isEmpty else {
      return []
    }

    let folderMask: Int =
      includeArchiveAndTrash
      ? (FolderFlags.inbox.rawValue | FolderFlags.archive.rawValue | FolderFlags.trash.rawValue)
      : FolderFlags.inbox.rawValue

    var whereClauses = [
      "messages_fts MATCH ?",
      "(t.folderFlags & ?) != 0",
    ]
    var arguments: [any DatabaseValueConvertible] = [ftsQuery, folderMask]

    if let accountId {
      whereClauses.append("t.accountId = ?")
      arguments.append(accountId.uuidString)
    }

    arguments.append(limit)

    let sql = """
      WITH fts_hits AS MATERIALIZED (
        SELECT rowid, bm25(messages_fts) AS score
        FROM messages_fts
        WHERE \(whereClauses.first ?? "messages_fts MATCH ?")
      )
      SELECT t.*
      FROM threads t
      JOIN (
        SELECT m.accountId, m.threadId, MIN(fts_hits.score) AS bestRank
        FROM fts_hits
        JOIN messages m ON m.rowid = fts_hits.rowid
        GROUP BY m.accountId, m.threadId
      ) grouped ON grouped.accountId = t.accountId AND grouped.threadId = t.threadId
      WHERE \(whereClauses.dropFirst().joined(separator: " AND "))
      ORDER BY grouped.bestRank ASC, t.lastMessageDate DESC
      LIMIT ?
      """

    let rows = try Row.fetchAll(db, sql: sql, arguments: StatementArguments(arguments))
    return rows.compactMap(MailDatabase.decodeThreadSummary)
  }
}
