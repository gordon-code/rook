import MailCore
import MailStore
import XCTest
import os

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

  func testAttachmentSanitizationAndFiltering() {
    // 1. Path separators, traversal, null bytes, ASCII controls, and full Unicode bidi set
    let malicious =
      "../..\\invoice\0\u{0007}\u{202E}gpj.\u{2066}exe\u{2069}\u{200E}\u{200F}\u{061C}.pdf"
    let sanitized = AttachmentSecurity.sanitizeDisplayFilename(malicious)
    XCTAssertFalse(sanitized.contains("/"))
    XCTAssertFalse(sanitized.contains("\\"))
    XCTAssertFalse(sanitized.contains(".."))
    XCTAssertFalse(sanitized.contains("\0"))
    XCTAssertFalse(sanitized.unicodeScalars.contains { $0.value <= 0x1F || $0.value == 0x7F })
    XCTAssertFalse(
      sanitized.unicodeScalars.contains {
        (0x202A...0x202E).contains($0.value)
          || (0x2066...0x2069).contains($0.value)
          || $0.value == 0x200E
          || $0.value == 0x200F
          || $0.value == 0x061C
      }
    )
    XCTAssertEqual(sanitized, "invoicegpj.exe.pdf")

    // Empty / all-control fallback
    XCTAssertEqual(AttachmentSecurity.sanitizeDisplayFilename("../../\u{202E}"), "attachment")

    // 2. Dangerous extension & MIME classification
    for ext in ["mobileconfig", "html", "htm", "svg", "webarchive", "shortcut", "ics"] {
      XCTAssertTrue(
        AttachmentSecurity.isDangerousAttachment(
          filename: "file.\(ext)",
          mimeType: "application/octet-stream"
        ),
        "Expected .\(ext) to be classified dangerous"
      )
    }
    XCTAssertTrue(
      AttachmentSecurity.isDangerousAttachment(filename: "doc.bin", mimeType: "image/svg+xml")
    )
    XCTAssertFalse(
      AttachmentSecurity.isDangerousAttachment(filename: "report.pdf", mimeType: "application/pdf")
    )
    XCTAssertFalse(
      AttachmentSecurity.isDangerousAttachment(filename: "archive.zip", mimeType: "application/zip")
    )

    // 3. Temp extension allowlist & .bin fallback
    XCTAssertEqual(AttachmentSecurity.safeTempExtension(for: "report.PDF"), "pdf")
    XCTAssertEqual(AttachmentSecurity.safeTempExtension(for: "payload.exe"), "bin")
    XCTAssertEqual(AttachmentSecurity.safeTempExtension(for: "noext"), "bin")

    // 4. Inline cid: vs downloadable attachment filtering
    let inlineCID = Attachment(
      id: "att-inline",
      accountId: accountA,
      messageId: "m1",
      contentId: "logo@cid",
      filename: "logo.png",
      mimeType: "image/png",
      sizeBytes: 1024,
      isInline: true
    )
    let regular = Attachment(
      id: "att-pdf",
      accountId: accountA,
      messageId: "m1",
      contentId: nil,
      filename: "statement.pdf",
      mimeType: "application/pdf",
      sizeBytes: 4096,
      isInline: false
    )
    let downloadable = AttachmentSecurity.downloadableAttachments(from: [inlineCID, regular])
    XCTAssertEqual(downloadable.map(\.id), ["att-pdf"])
  }

  func testComposeAliasSelectionReplyAllDedupAndAttachmentCap() {
    let account = Account(
      id: accountA,
      provider: .graph,
      providerSubject: "sub-1",
      email: "primary@outlook.com",
      displayName: "Primary"
    )
    let aliases = [
      Alias(
        id: "a1",
        accountId: accountA,
        address: "primary@outlook.com",
        displayName: "Primary",
        isDefault: true,
        sendSupported: true
      ),
      Alias(
        id: "a2",
        accountId: accountA,
        address: "work@outlook.com",
        displayName: "Work",
        isDefault: false,
        sendSupported: true
      ),
      Alias(
        id: "a3",
        accountId: accountA,
        address: "readonly-alias@outlook.com",
        displayName: "ReadOnly",
        isDefault: false,
        sendSupported: false
      ),
    ]

    // Selects addressed supported alias case-insensitively
    XCTAssertEqual(
      defaultReplyFromAddress(
        account: account,
        aliases: aliases,
        originalRecipients: ["other@example.com", "WORK@OUTLOOK.COM"]
      ),
      "work@outlook.com"
    )

    // Ignores unsupported Outlook.com alias and falls back to default supported alias
    XCTAssertEqual(
      defaultReplyFromAddress(
        account: account,
        aliases: aliases,
        originalRecipients: ["readonly-alias@outlook.com"]
      ),
      "primary@outlook.com"
    )

    // Reply-All strips self primary & all aliases case-insensitively and deduplicates To/Cc
    let deduped = deduplicatedReplyAllRecipients(
      to: [
        "Sender@Example.com", "PRIMARY@outlook.com", "colleague@example.com", "sender@example.com",
      ],
      cc: [
        "work@OUTLOOK.COM", "colleague@example.com", "cc-person@example.com",
        "readonly-alias@outlook.com",
      ],
      selfAddresses: ["primary@outlook.com"] + aliases.map(\.address)
    )
    XCTAssertEqual(deduped.to, ["Sender@Example.com", "colleague@example.com"])
    XCTAssertEqual(deduped.cc, ["cc-person@example.com"])

    // 25 MB attachment size enforcement
    let limit = 25 * 1024 * 1024
    XCTAssertTrue(validateAttachmentSize(existingBytes: limit - 1024, addingBytes: 1024))
    XCTAssertFalse(validateAttachmentSize(existingBytes: limit - 1024, addingBytes: 1025))
    XCTAssertFalse(validateAttachmentSize(existingBytes: 0, addingBytes: limit + 1))
  }

  func testAttachmentPreviewCoordinatorDangerousGateProtectionAndCleanup() async throws {
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("AttachmentPreviewCoordTest-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let downloadCount = OSAllocatedUnfairLock<Int>(initialState: 0)
    let coordinator = AttachmentPreviewCoordinator(tempDirectory: tempDir) { att in
      let currentCount = downloadCount.withLock { state -> Int in
        state += 1
        return state
      }
      if att.id == "att-big-body" {
        return Data(count: AttachmentSecurity.maxAttachmentBytes + 1)
      }
      if att.id == "att-flaky" && currentCount == 1 {
        throw MailError.networkUnavailable
      }
      return Data("preview-bytes".utf8)
    }

    // 1. Dangerous attachment triggers confirmation gate without downloading first.
    let dangerous = Attachment(
      id: "att-danger",
      accountId: accountA,
      messageId: "m1",
      filename: "profile.mobileconfig",
      mimeType: "application/x-apple-aspen-config",
      sizeBytes: 128,
      isInline: false
    )
    coordinator.open(dangerous)
    XCTAssertEqual(coordinator.pendingDangerousAttachment?.id, "att-danger")
    XCTAssertEqual(downloadCount.withLock { $0 }, 0)

    coordinator.cancelDangerousAttachment()
    XCTAssertNil(coordinator.pendingDangerousAttachment)
    XCTAssertEqual(downloadCount.withLock { $0 }, 0)

    @MainActor
    func waitUntil(timeoutSeconds: TimeInterval = 2.0, condition: () -> Bool) async {
      let deadline = Date().addingTimeInterval(timeoutSeconds)
      while !condition() && Date() < deadline {
        try? await Task.sleep(for: .milliseconds(10))
      }
    }

    // Confirming dangerous attachment downloads, writes protected temp file, and sets preview.
    coordinator.open(dangerous)
    coordinator.confirmDangerousAttachment()
    await waitUntil { coordinator.previewedAttachment != nil }
    let previewed = try XCTUnwrap(coordinator.previewedAttachment)
    XCTAssertEqual(previewed.attachment.id, "att-danger")
    XCTAssertTrue(FileManager.default.fileExists(atPath: previewed.fileURL.path))

    let resourceValues = try previewed.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
    XCTAssertEqual(resourceValues.isExcludedFromBackup, true)
    let attrs = try FileManager.default.attributesOfItem(atPath: previewed.fileURL.path)
    if let protection = attrs[.protectionKey] as? FileProtectionType {
      XCTAssertEqual(protection, .complete)
    }

    // dismissPreview removes the temp file and sweeps directory.
    coordinator.dismissPreview()
    XCTAssertNil(coordinator.previewedAttachment)
    XCTAssertFalse(FileManager.default.fileExists(atPath: previewed.fileURL.path))

    // 2. > 25 MB metadata rejection (does not invoke download).
    let prevCount = downloadCount.withLock { $0 }
    let tooBigMeta = Attachment(
      id: "att-big-meta",
      accountId: accountA,
      messageId: "m1",
      filename: "huge.pdf",
      mimeType: "application/pdf",
      sizeBytes: AttachmentSecurity.maxAttachmentBytes + 1,
      isInline: false
    )
    coordinator.open(tooBigMeta)
    await waitUntil { coordinator.downloadError != nil }
    XCTAssertEqual(coordinator.downloadError, .fileTooLarge)
    XCTAssertEqual(downloadCount.withLock { $0 }, prevCount)

    // 3. > 25 MB downloaded payload rejection.
    let tooBigBody = Attachment(
      id: "att-big-body",
      accountId: accountA,
      messageId: "m1",
      filename: "deceptive.pdf",
      mimeType: "application/pdf",
      sizeBytes: 100,
      isInline: false
    )
    coordinator.open(tooBigBody)
    await waitUntil {
      coordinator.downloadError == .fileTooLarge
        && coordinator.failedAttachment?.id == "att-big-body"
    }
    XCTAssertEqual(coordinator.downloadError, .fileTooLarge)
    XCTAssertEqual(coordinator.failedAttachment?.id, "att-big-body")

    // 4. Failed download + retryFailedDownload succeeds on second attempt.
    downloadCount.withLock { $0 = 0 }
    coordinator.downloadError = nil
    coordinator.failedAttachment = nil
    let flaky = Attachment(
      id: "att-flaky",
      accountId: accountA,
      messageId: "m1",
      filename: "invoice.pdf",
      mimeType: "application/pdf",
      sizeBytes: 64,
      isInline: false
    )
    coordinator.open(flaky)
    await waitUntil { coordinator.failedAttachment?.id == "att-flaky" }
    XCTAssertNotNil(coordinator.downloadError)
    XCTAssertEqual(coordinator.failedAttachment?.id, "att-flaky")

    coordinator.retryFailedDownload()
    await waitUntil { coordinator.previewedAttachment?.attachment.id == "att-flaky" }
    XCTAssertNil(coordinator.downloadError)
    XCTAssertEqual(coordinator.previewedAttachment?.attachment.id, "att-flaky")

    // 5. sweepTemporaryAttachments clears orphaned files.
    let orphan = tempDir.appendingPathComponent("orphan.bin")
    try Data("orphan".utf8).write(to: orphan)
    XCTAssertTrue(FileManager.default.fileExists(atPath: orphan.path))
    AttachmentPreviewCoordinator.sweepTemporaryAttachments(in: tempDir)
    XCTAssertFalse(FileManager.default.fileExists(atPath: orphan.path))
  }

  func testComposeForwardBodyPreservesOriginalBodyAndClearsThreadId() throws {
    let tempDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("ComposeForwardTest-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let bodyStore = try BodyDiskStore(rootURL: tempDir)
    let html = "<p>Hello <b>team</b>,</p><p>See attached &amp; review.</p>"
    let bodyPath = try bodyStore.writeBody(accountId: accountA, data: Data(html.utf8))

    let diskBackedMsg = Message(
      accountId: accountA,
      messageId: "m-fwd-1",
      threadId: "t-orig-1",
      fromAddress: "sender@example.com",
      fromName: "Sender",
      toAddresses: ["me@example.com"],
      date: Date(),
      isRead: true,
      folderFlags: .inbox,
      subject: "Quarterly Report",
      snippet: "Fallback snippet",
      bodyText: "Fallback bodyText",
      bodyFilePath: bodyPath
    )

    let fromDisk = composeForwardState(message: diskBackedMsg, bodyDiskStore: bodyStore)
    XCTAssertNil(fromDisk.threadId)
    XCTAssertTrue(fromDisk.bodyText.contains("---------- Forwarded message ----------"))
    XCTAssertTrue(fromDisk.bodyText.contains("From: sender@example.com"))
    XCTAssertTrue(fromDisk.bodyText.contains("Subject: Quarterly Report"))
    XCTAssertTrue(fromDisk.bodyText.contains("Hello team,\nSee attached & review."))

    // Fallback to bodyText when no bodyFilePath exists
    let bodyTextMsg = Message(
      accountId: accountA,
      messageId: "m-fwd-2",
      threadId: "t-orig-2",
      fromAddress: "sender@example.com",
      fromName: "Sender",
      toAddresses: ["me@example.com"],
      date: Date(),
      isRead: true,
      folderFlags: .inbox,
      subject: "Inline Body",
      snippet: "Fallback snippet",
      bodyText: "Plain inline body",
      bodyFilePath: nil
    )
    let fromBodyText = composeForwardState(message: bodyTextMsg, bodyDiskStore: bodyStore)
    XCTAssertNil(fromBodyText.threadId)
    XCTAssertTrue(fromBodyText.bodyText.contains("Plain inline body"))

    // Fallback to snippet when both bodyFilePath and bodyText are empty
    let snippetMsg = Message(
      accountId: accountA,
      messageId: "m-fwd-3",
      threadId: "t-orig-3",
      fromAddress: "sender@example.com",
      fromName: "Sender",
      toAddresses: ["me@example.com"],
      date: Date(),
      isRead: true,
      folderFlags: .inbox,
      subject: "Snippet Only",
      snippet: "Only snippet available",
      bodyText: "",
      bodyFilePath: nil
    )
    let fromSnippet = composeForwardState(message: snippetMsg, bodyDiskStore: bodyStore)
    XCTAssertNil(fromSnippet.threadId)
    XCTAssertTrue(fromSnippet.bodyText.contains("Only snippet available"))
  }

  func testShouldShowQueuedSendBannerOfflineAndNeedsReauth() {
    XCTAssertTrue(shouldShowQueuedSendBanner(isNetworkConnected: false, authState: .active))
    XCTAssertTrue(shouldShowQueuedSendBanner(isNetworkConnected: true, authState: .needsReauth))
    XCTAssertTrue(shouldShowQueuedSendBanner(isNetworkConnected: false, authState: .needsReauth))
    XCTAssertFalse(shouldShowQueuedSendBanner(isNetworkConnected: true, authState: .active))
    XCTAssertFalse(shouldShowQueuedSendBanner(isNetworkConnected: true, authState: nil))
  }
}
