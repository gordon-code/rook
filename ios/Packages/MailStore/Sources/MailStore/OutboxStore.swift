import Foundation
import GRDB
import MailCore

public enum OutboxStore {
  public static func enqueue(
    _ mutation: PendingMutation,
    in db: Database
  ) throws {
    let existing = try fetchPending(
      accountId: mutation.accountId,
      targetType: mutation.targetType,
      targetId: mutation.targetId,
      in: db
    )
    let activeQueued = existing.filter { $0.state == .queued || $0.state == .failed }
    let merged = PendingMutation.coalesceQueue(activeQueued, incoming: mutation)

    for item in activeQueued {
      try db.execute(
        sql: "DELETE FROM pending_mutations WHERE id = ?",
        arguments: [item.id.uuidString]
      )
    }

    for item in merged {
      try insert(item, in: db)
    }
  }

  public static func fetchPending(
    accountId: UUID,
    targetType: MutationTargetType,
    targetId: String,
    in db: Database
  ) throws -> [PendingMutation] {
    let rows = try Row.fetchAll(
      db,
      sql: """
        SELECT * FROM pending_mutations
        WHERE accountId = ? AND targetType = ? AND targetId = ?
        ORDER BY createdAt ASC
        """,
      arguments: [accountId.uuidString, targetType.rawValue, targetId]
    )
    return rows.compactMap(decodeMutation)
  }

  public static func fetchReadyMutations(
    accountId: UUID,
    now: Date = Date(),
    in db: Database
  ) throws -> [PendingMutation] {
    let rows = try Row.fetchAll(
      db,
      sql: """
        SELECT * FROM pending_mutations
        WHERE accountId = ?
          AND (state = 'queued' OR state = 'failed')
          AND (nextAttemptAt IS NULL OR nextAttemptAt <= ?)
        ORDER BY createdAt ASC
        """,
      arguments: [accountId.uuidString, now.timeIntervalSince1970]
    )
    return rows.compactMap(decodeMutation)
  }

  public static func markInFlight(
    ids: [UUID],
    now: Date = Date(),
    in db: Database
  ) throws {
    try updateState(ids: ids, state: .inFlight, now: now, in: db)
  }

  public static func markRecentlyConfirmed(
    ids: [UUID],
    now: Date = Date(),
    in db: Database
  ) throws {
    try updateState(ids: ids, state: .recentlyConfirmed, now: now, in: db)
  }

  public static func markFailed(
    id: UUID,
    retryCount: Int,
    nextAttemptAt: Date,
    now: Date = Date(),
    in db: Database
  ) throws {
    try db.execute(
      sql: """
        UPDATE pending_mutations
        SET state = 'failed', retryCount = ?, nextAttemptAt = ?, updatedAt = ?
        WHERE id = ?
        """,
      arguments: [
        retryCount,
        nextAttemptAt.timeIntervalSince1970,
        now.timeIntervalSince1970,
        id.uuidString,
      ]
    )
  }

  public static func activeOverlayMessageIds(
    accountId: UUID,
    now: Date = Date(),
    tombstoneTTL: TimeInterval = 10,
    in db: Database
  ) throws -> Set<String> {
    let cutoff = now.addingTimeInterval(-tombstoneTTL).timeIntervalSince1970
    let ids = try String.fetchAll(
      db,
      sql: """
        SELECT DISTINCT targetId FROM pending_mutations
        WHERE accountId = ?
          AND targetType = 'message'
          AND (
            state IN ('queued', 'in_flight', 'failed')
            OR (state = 'recently_confirmed' AND updatedAt >= ?)
          )
        """,
      arguments: [accountId.uuidString, cutoff]
    )
    return Set(ids)
  }

  @discardableResult
  public static func pruneExpiredTombstones(
    olderThan cutoff: Date,
    in db: Database
  ) throws -> Int {
    try db.execute(
      sql: """
        DELETE FROM pending_mutations
        WHERE state = 'recently_confirmed' AND updatedAt < ?
        """,
      arguments: [cutoff.timeIntervalSince1970]
    )
    return db.changesCount
  }

  // MARK: - Private Helpers

  private static func insert(
    _ mutation: PendingMutation,
    in db: Database
  ) throws {
    try db.execute(
      sql: """
        INSERT INTO pending_mutations (
          id, accountId, targetType, targetId, op, payloadJson,
          idempotencyKey, state, retryCount, nextAttemptAt, createdAt, updatedAt
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
      arguments: [
        mutation.id.uuidString,
        mutation.accountId.uuidString,
        mutation.targetType.rawValue,
        mutation.targetId,
        mutation.op.rawValue,
        mutation.payloadJson,
        mutation.idempotencyKey,
        mutation.state.rawValue,
        mutation.retryCount,
        mutation.nextAttemptAt?.timeIntervalSince1970,
        mutation.createdAt.timeIntervalSince1970,
        mutation.updatedAt.timeIntervalSince1970,
      ]
    )
  }

  private static func updateState(
    ids: [UUID],
    state: MutationState,
    now: Date,
    in db: Database
  ) throws {
    guard !ids.isEmpty else { return }
    let placeholders = Array(repeating: "?", count: ids.count).joined(separator: ", ")
    var args: [any DatabaseValueConvertible] = [
      state.rawValue,
      now.timeIntervalSince1970,
    ]
    args.append(contentsOf: ids.map(\.uuidString))
    try db.execute(
      sql: """
        UPDATE pending_mutations
        SET state = ?, updatedAt = ?
        WHERE id IN (\(placeholders))
        """,
      arguments: StatementArguments(args)
    )
  }

  private static func decodeMutation(_ row: Row) -> PendingMutation? {
    guard let id = UUID(uuidString: row["id"]),
      let accountId = UUID(uuidString: row["accountId"]),
      let targetType = MutationTargetType(rawValue: row["targetType"]),
      let op = MutationOp(rawValue: row["op"]),
      let state = MutationState(rawValue: row["state"])
    else {
      return nil
    }
    let nextAttempt: Double? = row["nextAttemptAt"]
    return PendingMutation(
      id: id,
      accountId: accountId,
      targetType: targetType,
      targetId: row["targetId"],
      op: op,
      payloadJson: row["payloadJson"],
      idempotencyKey: row["idempotencyKey"],
      state: state,
      retryCount: row["retryCount"],
      nextAttemptAt: nextAttempt.map { Date(timeIntervalSince1970: $0) },
      createdAt: Date(timeIntervalSince1970: row["createdAt"]),
      updatedAt: Date(timeIntervalSince1970: row["updatedAt"])
    )
  }
}
