import MailCore
import XCTest

@testable import MailUI

@MainActor
final class AutoAdvanceAndSelectionTests: XCTestCase {
  private let accountA = UUID(uuidString: "11111111-1111-1111-1111-111111111111")!
  private let accountB = UUID(uuidString: "22222222-2222-2222-2222-222222222222")!

  private func makeThread(
    accountId: UUID? = nil,
    id: String,
    subject: String = "Subject",
    snippet: String = "Snippet",
    date: Date = Date(),
    sender: String = "Alice",
    unreadCount: Int = 1,
    folderFlags: FolderFlags = .inbox
  ) -> ThreadSummary {
    ThreadSummary(
      accountId: accountId ?? accountA,
      threadId: id,
      subject: subject,
      snippet: snippet,
      lastMessageDate: date,
      sendersJson: "[]",
      sortSender: sender,
      unreadCount: unreadCount,
      messageCount: 1,
      folderFlags: folderFlags,
      hasAttachments: false
    )
  }

  func testSelectionStoreStabilityUnderBackgroundSync() {
    let store = SelectionStore()
    let id1 = ThreadRowID(accountId: accountA, threadId: "t1")
    let id2 = ThreadRowID(accountId: accountA, threadId: "t2")
    let id3 = ThreadRowID(accountId: accountA, threadId: "t3")
    let idNew1 = ThreadRowID(accountId: accountA, threadId: "t0")

    store.toggle(id1)
    store.toggle(id2)
    XCTAssertEqual(store.selectedIDs, [id1, id2])

    // Simulated background sync inserts idNew1, flips unread on id1/id2, keeps id3:
    // pruneMissing must preserve id1 and id2.
    let visibleAfterInsertAndUpdate: Set<ThreadRowID> = [idNew1, id1, id2, id3]
    store.pruneMissing(from: visibleAfterInsertAndUpdate)
    XCTAssertEqual(store.selectedIDs, [id1, id2])

    // Simulated background sync removes id2 from Inbox (e.g., archived elsewhere):
    // only id2 is pruned, id1 remains selected.
    let visibleAfterRemoval: Set<ThreadRowID> = [idNew1, id1, id3]
    store.pruneMissing(from: visibleAfterRemoval)
    XCTAssertEqual(store.selectedIDs, [id1])

    store.clear()
    XCTAssertTrue(store.selectedIDs.isEmpty)
  }

  func testResolveAutoAdvanceTargetBoundaries() {
    let a = ThreadRowID(accountId: accountA, threadId: "a")
    let b = ThreadRowID(accountId: accountA, threadId: "b")
    let c = ThreadRowID(accountId: accountA, threadId: "c")
    let d = ThreadRowID(accountId: accountA, threadId: "d")
    let list = [a, b, c, d]

    // .backToList always returns nil
    XCTAssertNil(resolveAutoAdvanceTarget(currentIDs: list, removing: [b], direction: .backToList))

    // First row
    XCTAssertEqual(
      resolveAutoAdvanceTarget(currentIDs: list, removing: [a], direction: .older),
      b
    )
    XCTAssertEqual(
      resolveAutoAdvanceTarget(currentIDs: list, removing: [a], direction: .newer),
      b
    )

    // Middle row
    XCTAssertEqual(
      resolveAutoAdvanceTarget(currentIDs: list, removing: [b], direction: .older),
      c
    )
    XCTAssertEqual(
      resolveAutoAdvanceTarget(currentIDs: list, removing: [b], direction: .newer),
      a
    )

    // Last row
    XCTAssertEqual(
      resolveAutoAdvanceTarget(currentIDs: list, removing: [d], direction: .older),
      c
    )
    XCTAssertEqual(
      resolveAutoAdvanceTarget(currentIDs: list, removing: [d], direction: .newer),
      c
    )

    // Only row
    XCTAssertNil(resolveAutoAdvanceTarget(currentIDs: [a], removing: [a], direction: .older))
    XCTAssertNil(resolveAutoAdvanceTarget(currentIDs: [a], removing: [a], direction: .newer))

    // Multi-row removal
    XCTAssertEqual(
      resolveAutoAdvanceTarget(currentIDs: list, removing: [b, c], direction: .older),
      d
    )
    XCTAssertEqual(
      resolveAutoAdvanceTarget(currentIDs: list, removing: [b, c], direction: .newer),
      a
    )
    XCTAssertEqual(
      resolveAutoAdvanceTarget(currentIDs: list, removing: [c, d], direction: .older),
      b
    )
    XCTAssertEqual(
      resolveAutoAdvanceTarget(currentIDs: list, removing: [a, b], direction: .newer),
      c
    )

    // Custom SortOrder (.sender) respects current ordered IDs
    let senderSorted = [
      makeThread(id: "t1", sender: "Zoe"),
      makeThread(id: "t2", sender: "Amy"),
      makeThread(id: "t3", sender: "Bob"),
    ].sorted(by: .sender).map(\.id)
    XCTAssertEqual(senderSorted.map(\.threadId), ["t2", "t3", "t1"])
    XCTAssertEqual(
      resolveAutoAdvanceTarget(
        currentIDs: senderSorted,
        removing: [ThreadRowID(accountId: accountA, threadId: "t3")],
        direction: .older
      )?.threadId,
      "t1"
    )
  }

  func testDiffableSnapshotAndReconfigureItemsStability() {
    let controller = MessageListViewController()
    controller.loadViewIfNeeded()

    let baseDate = Date(timeIntervalSince1970: 1_700_000_000)
    let t1 = makeThread(id: "t1", date: baseDate, unreadCount: 1)
    let t2 = makeThread(id: "t2", date: baseDate.addingTimeInterval(-60), unreadCount: 0)

    controller.applyThreads([t1, t2], selectedIDs: [t1.id], animated: false)
    XCTAssertEqual(controller.currentSnapshotItemIdentifiers, [t1.id, t2.id])
    XCTAssertTrue(controller.lastReconfiguredIDs.isEmpty)

    // Background sync inserts 2 newer rows (tNew1, tNew2) and flips unread on selected t1
    let tNew1 = makeThread(id: "tNew1", date: baseDate.addingTimeInterval(120), unreadCount: 1)
    let tNew2 = makeThread(id: "tNew2", date: baseDate.addingTimeInterval(60), unreadCount: 1)
    let t1Updated = makeThread(id: "t1", date: baseDate, unreadCount: 0)

    let selectionStore = SelectionStore(selectedIDs: [t1.id])
    let updatedList = [tNew1, tNew2, t1Updated, t2]
    selectionStore.pruneMissing(from: Set(updatedList.map(\.id)))

    controller.applyThreads(updatedList, selectedIDs: selectionStore.selectedIDs, animated: false)

    XCTAssertEqual(
      controller.currentSnapshotItemIdentifiers,
      [tNew1.id, tNew2.id, t1.id, t2.id]
    )
    // Only t1 changed; t2 was unchanged, tNew1/tNew2 are new inserts
    XCTAssertEqual(controller.lastReconfiguredIDs, [t1.id])
    // Selection remains intact
    XCTAssertEqual(selectionStore.selectedIDs, [t1.id])
  }

  func testHybridSearchMergeAndDeduplication() {
    let localInbox = makeThread(
      accountId: accountA,
      id: "t-shared",
      subject: "Local Materialized Subject",
      snippet: "Local optimistic snippet",
      unreadCount: 0,
      folderFlags: .inbox
    )
    let localArchive = makeThread(
      accountId: accountA,
      id: "t-local-archive",
      subject: "Archived Local",
      folderFlags: .archive
    )

    let remoteDuplicate = makeThread(
      accountId: accountA,
      id: "t-shared",
      subject: "Stale Remote Subject",
      snippet: "Remote snippet",
      unreadCount: 2,
      folderFlags: .inbox
    )
    let remoteArchiveOnly = makeThread(
      accountId: accountB,
      id: "t-remote-archive",
      subject: "Remote Archive Hit",
      folderFlags: .archive
    )
    let remoteTrashOnly = makeThread(
      accountId: accountB,
      id: "t-remote-trash",
      subject: "Remote Trash Hit",
      folderFlags: .trash
    )

    let merged = mergeSearchResults(
      local: [localInbox, localArchive],
      remote: [remoteDuplicate, remoteArchiveOnly, remoteTrashOnly]
    )

    XCTAssertEqual(merged.count, 4)
    XCTAssertEqual(merged[0].id, localInbox.id)
    // Prefers materialized local state when both match
    XCTAssertEqual(merged[0].subject, "Local Materialized Subject")
    XCTAssertEqual(merged[0].unreadCount, 0)

    XCTAssertEqual(merged[1].id, localArchive.id)
    XCTAssertEqual(merged[1].folderFlags, .archive)

    // Preserves Archive and Trash folder flags on remote-only hits
    XCTAssertEqual(merged[2].id, remoteArchiveOnly.id)
    XCTAssertEqual(merged[2].folderFlags, .archive)

    XCTAssertEqual(merged[3].id, remoteTrashOnly.id)
    XCTAssertEqual(merged[3].folderFlags, .trash)
  }

  func testApplyThreadsShowFolderBadgesFlipAndNoOpMemoization() {
    let controller = MessageListViewController()
    controller.loadViewIfNeeded()

    let baseDate = Date(timeIntervalSince1970: 1_700_000_000)
    let t1 = makeThread(id: "t1", date: baseDate, unreadCount: 1, folderFlags: .inbox)
    let t2 = makeThread(
      id: "t2",
      date: baseDate.addingTimeInterval(-60),
      unreadCount: 0,
      folderFlags: .archive
    )

    controller.showFolderBadges = false
    controller.applyThreads([t1, t2], selectedIDs: [t1.id], animated: false)
    XCTAssertEqual(controller.currentSnapshotItemIdentifiers, [t1.id, t2.id])
    XCTAssertTrue(controller.lastReconfiguredIDs.isEmpty)

    // Repeated identical call must be a complete no-op (zero reconfigured IDs)
    controller.applyThreads([t1, t2], selectedIDs: [t1.id], animated: false)
    XCTAssertTrue(controller.lastReconfiguredIDs.isEmpty)

    // Flipping showFolderBadges must reconfigure all surviving IDs
    controller.showFolderBadges = true
    controller.applyThreads([t1, t2], selectedIDs: [t1.id], animated: false)
    XCTAssertEqual(controller.lastReconfiguredIDs, [t1.id, t2.id])

    // Subsequent identical call with showFolderBadges == true is again a no-op
    controller.applyThreads([t1, t2], selectedIDs: [t1.id], animated: false)
    XCTAssertTrue(controller.lastReconfiguredIDs.isEmpty)
  }

  func testSearchSelectionPruningAndOptimisticMutation() {
    let inboxThread = makeThread(id: "t-inbox", unreadCount: 1, folderFlags: .inbox)
    let remoteHit = makeThread(id: "t-remote", unreadCount: 1, folderFlags: .archive)
    let secondInbox = makeThread(id: "t-second", unreadCount: 0, folderFlags: .inbox)

    let store = SelectionStore()
    store.select(inboxThread.id)
    store.select(remoteHit.id)
    XCTAssertEqual(store.selectedIDs, [inboxThread.id, remoteHit.id])

    // Optimistic markRead updates unreadCount in place
    let afterRead = applyOptimisticMutation(
      to: [inboxThread, remoteHit, secondInbox],
      threadRowIDs: [inboxThread.id],
      op: .markRead,
      includeArchiveAndTrash: true
    )
    XCTAssertEqual(afterRead.first(where: { $0.id == inboxThread.id })?.unreadCount, 0)

    // Optimistic archive with includeArchiveAndTrash == false removes row and prunes selection
    let afterArchiveExcluded = applyOptimisticMutation(
      to: afterRead,
      threadRowIDs: [inboxThread.id],
      op: .archive,
      includeArchiveAndTrash: false
    )
    XCTAssertFalse(afterArchiveExcluded.contains(where: { $0.id == inboxThread.id }))
    store.pruneMissing(from: Set(afterArchiveExcluded.map(\.id)))
    XCTAssertEqual(store.selectedIDs, [remoteHit.id])

    // Optimistic archive with includeArchiveAndTrash == true updates folderFlags in place
    let afterArchiveIncluded = applyOptimisticMutation(
      to: afterRead,
      threadRowIDs: [inboxThread.id],
      op: .archive,
      includeArchiveAndTrash: true
    )
    XCTAssertEqual(
      afterArchiveIncluded.first(where: { $0.id == inboxThread.id })?.folderFlags,
      .archive
    )

    // Exiting search prunes remote-only hits back to Inbox threads
    let inboxThreads = [inboxThread, secondInbox]
    store.pruneMissing(from: Set(inboxThreads.map(\.id)))
    XCTAssertTrue(store.selectedIDs.isEmpty)
  }
}
