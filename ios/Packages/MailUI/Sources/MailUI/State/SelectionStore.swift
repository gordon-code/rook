import Foundation
import MailCore
import Observation

@MainActor
@Observable
public final class SelectionStore {
  public private(set) var selectedIDs: Set<ThreadRowID>

  public init(selectedIDs: Set<ThreadRowID> = []) {
    self.selectedIDs = selectedIDs
  }

  public func isSelected(_ id: ThreadRowID) -> Bool {
    selectedIDs.contains(id)
  }

  public func toggle(_ id: ThreadRowID) {
    if selectedIDs.contains(id) {
      selectedIDs.remove(id)
    } else {
      selectedIDs.insert(id)
    }
  }

  public func select(_ id: ThreadRowID) {
    selectedIDs.insert(id)
  }

  public func deselect(_ id: ThreadRowID) {
    selectedIDs.remove(id)
  }

  public func clear() {
    selectedIDs.removeAll()
  }

  /// Prunes only rows actually removed from the current visible folder set;
  /// rows that are updated or reordered remain selected.
  public func pruneMissing(from visibleIDs: Set<ThreadRowID>) {
    selectedIDs.formIntersection(visibleIDs)
  }
}

/// Resolves the next thread to display after removing `removedIDs` from `currentIDs`,
/// respecting the user's current list order and `AutoAdvanceDirection`.
public func resolveAutoAdvanceTarget(
  currentIDs: [ThreadRowID],
  removing removedIDs: Set<ThreadRowID>,
  direction: AutoAdvanceDirection
) -> ThreadRowID? {
  guard direction != .backToList, !currentIDs.isEmpty, !removedIDs.isEmpty else {
    return nil
  }

  guard let firstRemovedIndex = currentIDs.firstIndex(where: { removedIDs.contains($0) }) else {
    return nil
  }

  let remaining = currentIDs.filter { !removedIDs.contains($0) }
  guard !remaining.isEmpty else {
    return nil
  }

  switch direction {
  case .backToList:
    return nil

  case .older:
    // Advance forward in list order (toward higher indices); if removing the tail,
    // fall back to the nearest surviving item before the removed range.
    if let nextAfter = currentIDs[firstRemovedIndex...].first(where: { !removedIDs.contains($0) }) {
      return nextAfter
    }
    return currentIDs[..<firstRemovedIndex].last(where: { !removedIDs.contains($0) })

  case .newer:
    // Advance backward in list order (toward lower indices); if removing the head,
    // fall back to the nearest surviving item after the removed range.
    if let prevBefore = currentIDs[..<firstRemovedIndex].last(where: { !removedIDs.contains($0) }) {
      return prevBefore
    }
    return currentIDs[firstRemovedIndex...].first(where: { !removedIDs.contains($0) })
  }
}

/// Merges local FTS5 hits with remote search hits, deduplicating by `ThreadRowID`.
/// Prefers materialized local state when both match and preserves Inbox/Archive/Trash
/// folder flags on remote-only hits.
public func mergeSearchResults(
  local: [ThreadSummary],
  remote: [ThreadSummary]
) -> [ThreadSummary] {
  var seen: Set<ThreadRowID> = []
  var merged: [ThreadSummary] = []
  merged.reserveCapacity(local.count + remote.count)

  for thread in local where seen.insert(thread.id).inserted {
    merged.append(thread)
  }

  for thread in remote where seen.insert(thread.id).inserted {
    merged.append(thread)
  }

  return merged
}

/// Applies an optimistic mutation to an in-memory thread list (e.g. hybrid search results)
/// so UI state updates immediately before background FTS/sync reconciliation completes.
public func applyOptimisticMutation(
  to threads: [ThreadSummary],
  threadRowIDs: Set<ThreadRowID>,
  op: MutationOp,
  includeArchiveAndTrash: Bool
) -> [ThreadSummary] {
  threads.compactMap { thread in
    guard threadRowIDs.contains(thread.id) else {
      return thread
    }

    switch op {
    case .markRead:
      return ThreadSummary(
        accountId: thread.accountId,
        threadId: thread.threadId,
        subject: thread.subject,
        snippet: thread.snippet,
        lastMessageDate: thread.lastMessageDate,
        sendersJson: thread.sendersJson,
        sortSender: thread.sortSender,
        unreadCount: 0,
        messageCount: thread.messageCount,
        folderFlags: thread.folderFlags,
        hasAttachments: thread.hasAttachments
      )

    case .markUnread:
      return ThreadSummary(
        accountId: thread.accountId,
        threadId: thread.threadId,
        subject: thread.subject,
        snippet: thread.snippet,
        lastMessageDate: thread.lastMessageDate,
        sendersJson: thread.sendersJson,
        sortSender: thread.sortSender,
        unreadCount: max(1, thread.unreadCount),
        messageCount: thread.messageCount,
        folderFlags: thread.folderFlags,
        hasAttachments: thread.hasAttachments
      )

    case .archive:
      guard includeArchiveAndTrash else { return nil }
      var flags = thread.folderFlags
      flags.remove([.inbox, .trash])
      flags.insert(.archive)
      return ThreadSummary(
        accountId: thread.accountId,
        threadId: thread.threadId,
        subject: thread.subject,
        snippet: thread.snippet,
        lastMessageDate: thread.lastMessageDate,
        sendersJson: thread.sendersJson,
        sortSender: thread.sortSender,
        unreadCount: thread.unreadCount,
        messageCount: thread.messageCount,
        folderFlags: flags,
        hasAttachments: thread.hasAttachments
      )

    case .delete:
      guard includeArchiveAndTrash else { return nil }
      var flags = thread.folderFlags
      flags.remove([.inbox, .archive])
      flags.insert(.trash)
      return ThreadSummary(
        accountId: thread.accountId,
        threadId: thread.threadId,
        subject: thread.subject,
        snippet: thread.snippet,
        lastMessageDate: thread.lastMessageDate,
        sendersJson: thread.sendersJson,
        sortSender: thread.sortSender,
        unreadCount: thread.unreadCount,
        messageCount: thread.messageCount,
        folderFlags: flags,
        hasAttachments: thread.hasAttachments
      )

    case .moveToInbox:
      var flags = thread.folderFlags
      flags.remove([.archive, .trash])
      flags.insert(.inbox)
      return ThreadSummary(
        accountId: thread.accountId,
        threadId: thread.threadId,
        subject: thread.subject,
        snippet: thread.snippet,
        lastMessageDate: thread.lastMessageDate,
        sendersJson: thread.sendersJson,
        sortSender: thread.sortSender,
        unreadCount: thread.unreadCount,
        messageCount: thread.messageCount,
        folderFlags: flags,
        hasAttachments: thread.hasAttachments
      )

    case .sendDraft, .deleteDraft:
      return thread
    }
  }
}
