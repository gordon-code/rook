import Foundation
import XCTest

@testable import MailCore

final class ModelsTests: XCTestCase {
  func testProviderRawValues() {
    XCTAssertEqual(MailProviderKind.gmail.rawValue, "gmail")
    XCTAssertEqual(MailProviderKind.graph.rawValue, "graph")
  }

  func testFolderFlagsBitmask() {
    let flags: FolderFlags = [.inbox, .archive]
    XCTAssertTrue(flags.contains(.inbox))
    XCTAssertTrue(flags.contains(.archive))
    XCTAssertFalse(flags.contains(.trash))
    XCTAssertEqual(FolderFlags.inbox.rawValue, 1)
    XCTAssertEqual(FolderFlags.archive.rawValue, 2)
    XCTAssertEqual(FolderFlags.trash.rawValue, 4)
    XCTAssertEqual(FolderFlags.sent.rawValue, 8)
    XCTAssertEqual(FolderFlags.draft.rawValue, 16)
  }

  func testAccountIndependentAuthStates() {
    var account = Account(
      provider: .gmail,
      providerSubject: "sub-123",
      email: "alice@example.com",
      displayName: "Alice",
      authState: .active,
      pushAuthState: .needsReauth
    )
    XCTAssertEqual(account.authState, .active)
    XCTAssertEqual(account.pushAuthState, .needsReauth)

    account.authState = .needsReauth
    account.pushAuthState = .active
    XCTAssertEqual(account.authState, .needsReauth)
    XCTAssertEqual(account.pushAuthState, .active)
  }

  func testDraftFields() {
    let accountId = UUID()
    let draft = Draft(
      serverDraftId: "srv-1",
      draftVersion: 3,
      sendState: .queuedToSend,
      accountId: accountId,
      threadId: "t-1",
      replyToMessageId: "m-0",
      inReplyTo: "<msg0@example.com>",
      references: "<root@example.com> <msg0@example.com>",
      composeAction: .replyAll,
      fromAddress: "alice@example.com",
      to: ["bob@example.com"],
      cc: ["carol@example.com"],
      bcc: ["dave@example.com"],
      subject: "Re: Project",
      htmlBody: "<p>Hello</p>",
      attachmentFilePaths: ["acc/drafts/d1/file.bin"]
    )
    XCTAssertEqual(draft.id, draft.localDraftId)
    XCTAssertEqual(draft.sendState, .queuedToSend)
    XCTAssertEqual(draft.composeAction, .replyAll)
    XCTAssertEqual(draft.draftVersion, 3)
    XCTAssertEqual(draft.inReplyTo, "<msg0@example.com>")
    XCTAssertEqual(draft.references, "<root@example.com> <msg0@example.com>")
    XCTAssertEqual(draft.attachmentFilePaths, ["acc/drafts/d1/file.bin"])
  }

  func testAttachmentInlineDataAndCodable() throws {
    let accountId = UUID()
    let attDefault = Attachment(
      id: "att-1",
      accountId: accountId,
      messageId: "m-1",
      filename: "doc.pdf",
      mimeType: "application/pdf",
      sizeBytes: 12,
      isInline: false
    )
    XCTAssertNil(attDefault.inlineData)

    let attInline = Attachment(
      id: "att-2",
      accountId: accountId,
      messageId: "m-1",
      contentId: "cid-1",
      filename: "logo.png",
      mimeType: "image/png",
      sizeBytes: 4,
      isInline: true,
      inlineData: Data([1, 2, 3, 4])
    )
    XCTAssertEqual(attInline.inlineData, Data([1, 2, 3, 4]))

    let encoded = try JSONEncoder().encode(attInline)
    let decoded = try JSONDecoder().decode(Attachment.self, from: encoded)
    XCTAssertEqual(decoded.id, "att-2")
    XCTAssertEqual(decoded.contentId, "cid-1")
    XCTAssertNil(decoded.inlineData)
  }

  func testThreadRowIDIdentity() {
    let acc1 = UUID()
    let acc2 = UUID()
    let row1 = ThreadRowID(accountId: acc1, threadId: "shared-thread")
    let row2 = ThreadRowID(accountId: acc2, threadId: "shared-thread")
    let row1Dup = ThreadRowID(accountId: acc1, threadId: "shared-thread")
    XCTAssertNotEqual(row1, row2)
    XCTAssertEqual(row1, row1Dup)
    XCTAssertEqual(Set([row1, row2, row1Dup]).count, 2)
  }

  func testThreadSummarySortComparators() {
    let acc = UUID()
    let t1 = ThreadSummary(
      accountId: acc,
      threadId: "t1",
      subject: "Oldest Unread",
      snippet: "",
      lastMessageDate: Date(timeIntervalSince1970: 100),
      sendersJson: "[]",
      sortSender: "Charlie",
      unreadCount: 2,
      messageCount: 2,
      folderFlags: .inbox,
      hasAttachments: false
    )
    let t2 = ThreadSummary(
      accountId: acc,
      threadId: "t2",
      subject: "Middle Read",
      snippet: "",
      lastMessageDate: Date(timeIntervalSince1970: 200),
      sendersJson: "[]",
      sortSender: "alice",
      unreadCount: 0,
      messageCount: 1,
      folderFlags: .inbox,
      hasAttachments: false
    )
    let t3 = ThreadSummary(
      accountId: acc,
      threadId: "t3",
      subject: "Newest Unread",
      snippet: "",
      lastMessageDate: Date(timeIntervalSince1970: 300),
      sendersJson: "[]",
      sortSender: "Bob",
      unreadCount: 1,
      messageCount: 1,
      folderFlags: .inbox,
      hasAttachments: false
    )

    let all = [t1, t2, t3]
    XCTAssertEqual(all.sorted(by: .newest).map(\.threadId), ["t3", "t2", "t1"])
    XCTAssertEqual(all.sorted(by: .oldest).map(\.threadId), ["t1", "t2", "t3"])
    XCTAssertEqual(all.sorted(by: .unreadFirst).map(\.threadId), ["t3", "t1", "t2"])
    XCTAssertEqual(all.sorted(by: .sender).map(\.threadId), ["t2", "t3", "t1"])
  }

  func testMutationCoalescing() {
    let accountId = UUID()
    func makeMessageOp(_ op: MutationOp, state: MutationState = .queued) -> PendingMutation {
      PendingMutation(
        accountId: accountId,
        targetType: .message,
        targetId: "msg-1",
        op: op,
        state: state
      )
    }

    let readToUnread = PendingMutation.coalesce(
      existing: makeMessageOp(.markRead),
      incoming: makeMessageOp(.markUnread)
    )
    XCTAssertEqual(readToUnread.map(\.op), [.markUnread])

    let archiveToInbox = PendingMutation.coalesce(
      existing: makeMessageOp(.archive),
      incoming: makeMessageOp(.moveToInbox)
    )
    XCTAssertEqual(archiveToInbox.map(\.op), [.moveToInbox])

    let deleteToInbox = PendingMutation.coalesce(
      existing: makeMessageOp(.delete),
      incoming: makeMessageOp(.moveToInbox)
    )
    XCTAssertEqual(deleteToInbox.map(\.op), [.moveToInbox])

    let readToDelete = PendingMutation.coalesce(
      existing: makeMessageOp(.markRead),
      incoming: makeMessageOp(.delete)
    )
    XCTAssertEqual(readToDelete.map(\.op), [.delete])

    let deleteToRead = PendingMutation.coalesce(
      existing: makeMessageOp(.delete),
      incoming: makeMessageOp(.markRead)
    )
    XCTAssertEqual(deleteToRead.map(\.op), [.delete])

    // In-flight mutations are never coalesced
    let inFlightPreserved = PendingMutation.coalesce(
      existing: makeMessageOp(.archive, state: .inFlight),
      incoming: makeMessageOp(.moveToInbox)
    )
    XCTAssertEqual(inFlightPreserved.count, 2)

    // Draft ops
    let sendDraft = PendingMutation(
      accountId: accountId,
      targetType: .draft,
      targetId: "d-1",
      op: .sendDraft
    )
    let deleteDraft = PendingMutation(
      accountId: accountId,
      targetType: .draft,
      targetId: "d-1",
      op: .deleteDraft
    )
    XCTAssertEqual(
      PendingMutation.coalesce(existing: sendDraft, incoming: deleteDraft).map(\.op),
      [.deleteDraft]
    )
    XCTAssertEqual(
      PendingMutation.coalesce(existing: deleteDraft, incoming: sendDraft).map(\.op),
      [.deleteDraft]
    )
  }

  func testMailErrorRetryability() {
    XCTAssertTrue(MailError.rateLimited(retryAfter: 5).isRetryable)
    XCTAssertTrue(MailError.networkUnavailable.isRetryable)
    XCTAssertTrue(MailError.serverError(503).isRetryable)
    XCTAssertTrue(MailError.serverError(408).isRetryable)
    XCTAssertTrue(MailError.serverError(424).isRetryable)
    XCTAssertTrue(MailError.serverError(429).isRetryable)

    XCTAssertFalse(MailError.invalidGrant.isRetryable)
    XCTAssertFalse(MailError.signInIDRefused(.gmail).isRetryable)
    XCTAssertFalse(MailError.adminPolicyEnforced.isRetryable)
    XCTAssertFalse(MailError.cursorExpired(scope: "inbox").isRetryable)
    XCTAssertFalse(MailError.sendAsDenied.isRetryable)
    XCTAssertFalse(MailError.serverError(400).isRetryable)
    XCTAssertFalse(MailError.decodingError("bad").isRetryable)
    XCTAssertFalse(MailError.invalidURL("bad").isRetryable)
    XCTAssertFalse(MailError.attachmentTooLarge.isRetryable)
    XCTAssertFalse(MailError.cancelled.isRetryable)
  }

  func testMailErrorLocalizedDescriptions() {
    let adminDescription = MailError.adminPolicyEnforced.localizedDescription
    XCTAssertTrue(adminDescription.contains("Google Workspace"))
    XCTAssertTrue(adminDescription.contains("App access control"))
    XCTAssertTrue(adminDescription.contains("Rook iOS"))
    XCTAssertTrue(adminDescription.contains("Rook Push Relay"))

    XCTAssertEqual(
      MailError.signInIDRefused(.gmail).localizedDescription,
      "Google doesn't accept this sign-in ID. Choose another one."
    )
    XCTAssertEqual(
      MailError.signInIDRefused(.graph).localizedDescription,
      "Microsoft doesn't accept this sign-in ID. Choose another one."
    )

    let allCases: [MailError] = [
      .invalidGrant,
      .adminPolicyEnforced,
      .cursorExpired(scope: "inbox"),
      .rateLimited(retryAfter: 12),
      .rateLimited(retryAfter: nil),
      .networkUnavailable,
      .sendAsDenied,
      .serverError(503),
      .decodingError("bad json"),
      .invalidURL("https://bad"),
      .attachmentTooLarge,
      .cancelled,
    ]
    for err in allCases {
      XCTAssertFalse(err.localizedDescription.isEmpty)
      XCTAssertNotNil(err.errorDescription)
    }
  }

  func testBase64URLAndSHA256() {
    let payload = Data([0xFB, 0xFF, 0x00, 0x3F])
    let encoded = payload.base64URLEncodedString()
    XCTAssertFalse(encoded.contains("+"))
    XCTAssertFalse(encoded.contains("/"))
    XCTAssertFalse(encoded.contains("="))
    XCTAssertEqual(Data(base64URLEncoded: encoded), payload)
    XCTAssertNil(Data(base64URLEncoded: "a"))
    XCTAssertEqual("abc".sha256Hex().count, 64)
  }

  func testURLPathSegmentEncoding() throws {
    XCTAssertEqual(try URLPathSegment.encode("msg-123_abc.~"), "msg-123_abc.~")
    XCTAssertEqual(try URLPathSegment.encode("hello world"), "hello%20world")
    XCTAssertEqual(try URLPathSegment.encode("café"), "caf%C3%A9")

    XCTAssertThrowsError(try URLPathSegment.encode("")) { error in
      XCTAssertEqual(error as? URLPathValidationError, .emptySegment)
    }
    for bad in [".", "..", "a/b", "a\\b", "a..b", "a\0b", "%2f", "%2F", "%5c", "%00"] {
      XCTAssertThrowsError(try URLPathSegment.encode(bad)) { error in
        XCTAssertEqual(error as? URLPathValidationError, .invalidCharacters)
      }
    }
  }

  func testLoggerRedaction() {
    let raw =
      "GET https://example.com/oauth?code=secret123 Bearer abc.def.ghi alice@example.com"
    let redacted = MailLogger.redact(raw)
    XCTAssertFalse(redacted.contains("secret123"))
    XCTAssertFalse(redacted.contains("abc.def.ghi"))
    XCTAssertFalse(redacted.contains("alice@example.com"))
    XCTAssertTrue(redacted.contains("?[REDACTED]"))
    XCTAssertTrue(redacted.contains("[REDACTED_EMAIL]"))

    let jsonPayload =
      #"{"authCode": "secret-code", "apns_token": "deadbeef", "accessToken": "tok1", "refreshToken": "tok2", "idToken": "tok3", "apnsToken": "tok4"}"#
    let redactedJSON = MailLogger.redact(jsonPayload)
    XCTAssertFalse(redactedJSON.contains("secret-code"))
    XCTAssertFalse(redactedJSON.contains("deadbeef"))
    XCTAssertFalse(redactedJSON.contains("tok1"))
    XCTAssertFalse(redactedJSON.contains("tok2"))
    XCTAssertFalse(redactedJSON.contains("tok3"))
    XCTAssertFalse(redactedJSON.contains("tok4"))
    XCTAssertTrue(redactedJSON.hasSuffix("}"))

    let headers = "Authorization: Basic dXNlcjpwYXNz X-Signature: sig999"
    let redactedHeaders = MailLogger.redact(headers)
    XCTAssertFalse(redactedHeaders.contains("dXNlcjpwYXNz"))
    XCTAssertFalse(redactedHeaders.contains("sig999"))
    XCTAssertTrue(redactedHeaders.contains("Authorization: Basic [REDACTED]"))
    XCTAssertTrue(redactedHeaders.contains("X-Signature: [REDACTED]"))
  }

  func testLoggerRedactsBarkAndEnrollmentSecrets() {
    let keys = [
      "device_key", "deviceKey", "address_key", "addressKey", "bark_e2ee_key", "barkE2eeKey",
      "e2ee_key", "e2eeKey", "encryption_key", "encryptionKey", "ciphertext", "enroll_secret",
      "enrollSecret", "enroll_proof", "enrollProof", "key_pop_signature", "keyPopSignature",
    ]
    for key in keys {
      let redacted = MailLogger.redact("{\"\(key)\": \"s3cr3t-value\"}")
      XCTAssertFalse(redacted.contains("s3cr3t-value"), "\(key) was not redacted")
      XCTAssertEqual(redacted, "{\"\(key)\": \"[REDACTED]\"}")
    }

    let fragment = MailLogger.redact("open https://example.com/setup#enroll-abc123 now")
    XCTAssertEqual(fragment, "open https://example.com/setup#[REDACTED] now")

    let address = MailLogger.redact("GET https://relay.example.com/bark/aB3_x-secretKey/register")
    XCTAssertEqual(address, "GET https://relay.example.com/bark/[REDACTED]/register")
  }

  func testBadgeCountParser() {
    // The relay's side of this text is asserted in worker/test/barkClient.test.ts.
    XCTAssertEqual(BadgeCountParser.parseUnreadCount(from: "Rook unread: 3"), 3)
    XCTAssertEqual(BadgeCountParser.parseUnreadCount(from: "Rook unread: 5"), 5)
    XCTAssertEqual(BadgeCountParser.parseUnreadCount(from: "Rook unread: 0"), 0)
    XCTAssertEqual(BadgeCountParser.parseUnreadCount(from: "  rook UNREAD:12\n"), 12)
    XCTAssertEqual(BadgeCountParser.parseUnreadCount(from: "42"), 42)
    XCTAssertEqual(BadgeCountParser.parseUnreadCount(from: "999999"), 99_999)
    XCTAssertEqual(
      BadgeCountParser.parseUnreadCount(from: "Rook unread: 99999999999999999999999"),
      99_999
    )
    XCTAssertNil(BadgeCountParser.parseUnreadCount(from: "-3"))
    XCTAssertNil(BadgeCountParser.parseUnreadCount(from: "Your 2FA code is 123456"))
    XCTAssertNil(BadgeCountParser.parseUnreadCount(from: "Rook unread: 5 and more"))
    XCTAssertNil(BadgeCountParser.parseUnreadCount(from: "Rook unread:"))
    XCTAssertNil(BadgeCountParser.parseUnreadCount(from: "\u{0663}"))
    XCTAssertNil(BadgeCountParser.parseUnreadCount(from: ""))
  }

  func testAppSettingsDecodesSettingsWithoutPushFields() throws {
    let legacy = """
      {"pushBadgesEnabled":true,"sortOrder":"sender","autoAdvanceDirection":"newer",
       "swipeConfig":{"leading":"archive","trailing":["delete"]},"remoteImagePolicy":"block_all"}
      """
    let decoded = try JSONDecoder().decode(AppSettings.self, from: Data(legacy.utf8))
    XCTAssertEqual(
      decoded,
      AppSettings(
        pushBadgesEnabled: true,
        sortOrder: .sender,
        autoAdvanceDirection: .newer,
        swipeConfig: SwipeConfig(leading: .archive, trailing: [.delete]),
        remoteImagePolicy: .blockAll,
        barkDeliveryMode: .passive,
        pushNotice: nil
      )
    )

    let unknownNotice = try JSONDecoder().decode(
      AppSettings.self,
      from: Data(#"{"sortOrder":"oldest","pushNotice":"somethingNew"}"#.utf8)
    )
    XCTAssertNil(unknownNotice.pushNotice)
    XCTAssertEqual(unknownNotice.sortOrder, .oldest)

    let current = AppSettings(barkDeliveryMode: .active, pushNotice: .deviceRemoved)
    let roundTripped = try JSONDecoder().decode(
      AppSettings.self,
      from: JSONEncoder().encode(current)
    )
    XCTAssertEqual(roundTripped, current)
  }
}
