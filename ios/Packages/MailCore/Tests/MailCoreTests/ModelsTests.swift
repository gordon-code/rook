import Foundation
import Testing

@testable import MailCore

@Suite("ModelsTests")
struct ModelsTests {
  @Test("MailProviderKind canonical wire raw values")
  func providerRawValues() {
    #expect(MailProviderKind.gmail.rawValue == "gmail")
    #expect(MailProviderKind.graph.rawValue == "graph")
  }

  @Test("FolderFlags OptionSet bitmask")
  func folderFlagsBitmask() {
    let flags: FolderFlags = [.inbox, .archive]
    #expect(flags.contains(.inbox))
    #expect(flags.contains(.archive))
    #expect(!flags.contains(.trash))
    #expect(FolderFlags.inbox.rawValue == 1)
    #expect(FolderFlags.archive.rawValue == 2)
    #expect(FolderFlags.trash.rawValue == 4)
    #expect(FolderFlags.sent.rawValue == 8)
    #expect(FolderFlags.draft.rawValue == 16)
  }

  @Test("Account tracks authState and pushAuthState independently")
  func accountIndependentAuthStates() {
    var account = Account(
      provider: .gmail,
      providerSubject: "sub-123",
      email: "alice@example.com",
      displayName: "Alice",
      authState: .active,
      pushAuthState: .needsReauth
    )
    #expect(account.authState == .active)
    #expect(account.pushAuthState == .needsReauth)

    account.authState = .needsReauth
    account.pushAuthState = .active
    #expect(account.authState == .needsReauth)
    #expect(account.pushAuthState == .active)
    #expect(account.accountHash.count == 16)
    #expect(
      account.accountHash
        == Account.computeAccountHash(provider: .gmail, providerSubject: "sub-123")
    )
  }

  @Test("Draft preserves threading and sendState fields")
  func draftFields() {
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
    #expect(draft.id == draft.localDraftId)
    #expect(draft.sendState == .queuedToSend)
    #expect(draft.composeAction == .replyAll)
    #expect(draft.draftVersion == 3)
    #expect(draft.inReplyTo == "<msg0@example.com>")
    #expect(draft.references == "<root@example.com> <msg0@example.com>")
    #expect(draft.attachmentFilePaths == ["acc/drafts/d1/file.bin"])
  }

  @Test("ThreadRowID distinguishes same threadId across different accounts")
  func threadRowIDIdentity() {
    let acc1 = UUID()
    let acc2 = UUID()
    let row1 = ThreadRowID(accountId: acc1, threadId: "shared-thread")
    let row2 = ThreadRowID(accountId: acc2, threadId: "shared-thread")
    let row1Dup = ThreadRowID(accountId: acc1, threadId: "shared-thread")
    #expect(row1 != row2)
    #expect(row1 == row1Dup)
    #expect(Set([row1, row2, row1Dup]).count == 2)
  }

  @Test("ThreadSummary sort comparators for all 4 SortOrders")
  func threadSummarySortComparators() {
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
    #expect(all.sorted(by: .newest).map(\.threadId) == ["t3", "t2", "t1"])
    #expect(all.sorted(by: .oldest).map(\.threadId) == ["t1", "t2", "t3"])
    #expect(all.sorted(by: .unreadFirst).map(\.threadId) == ["t3", "t1", "t2"])
    #expect(all.sorted(by: .sender).map(\.threadId) == ["t2", "t3", "t1"])
  }

  @Test("PendingMutation coalescing precedence for messages and drafts")
  func mutationCoalescing() {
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
    #expect(readToUnread.map(\.op) == [.markUnread])

    let archiveToInbox = PendingMutation.coalesce(
      existing: makeMessageOp(.archive),
      incoming: makeMessageOp(.moveToInbox)
    )
    #expect(archiveToInbox.map(\.op) == [.moveToInbox])

    let deleteToInbox = PendingMutation.coalesce(
      existing: makeMessageOp(.delete),
      incoming: makeMessageOp(.moveToInbox)
    )
    #expect(deleteToInbox.map(\.op) == [.moveToInbox])

    let readToDelete = PendingMutation.coalesce(
      existing: makeMessageOp(.markRead),
      incoming: makeMessageOp(.delete)
    )
    #expect(readToDelete.map(\.op) == [.delete])

    let deleteToRead = PendingMutation.coalesce(
      existing: makeMessageOp(.delete),
      incoming: makeMessageOp(.markRead)
    )
    #expect(deleteToRead.map(\.op) == [.delete])

    // In-flight mutations are never coalesced
    let inFlightPreserved = PendingMutation.coalesce(
      existing: makeMessageOp(.archive, state: .inFlight),
      incoming: makeMessageOp(.moveToInbox)
    )
    #expect(inFlightPreserved.count == 2)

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
    #expect(
      PendingMutation.coalesce(existing: sendDraft, incoming: deleteDraft).map(\.op)
        == [.deleteDraft]
    )
    #expect(
      PendingMutation.coalesce(existing: deleteDraft, incoming: sendDraft).map(\.op)
        == [.deleteDraft]
    )
  }

  @Test("MailError retryability classification")
  func mailErrorRetryability() {
    #expect(MailError.rateLimited(retryAfter: 5).isRetryable)
    #expect(MailError.networkUnavailable.isRetryable)
    #expect(MailError.serverError(503).isRetryable)
    #expect(MailError.serverError(408).isRetryable)
    #expect(MailError.serverError(424).isRetryable)
    #expect(MailError.serverError(429).isRetryable)

    #expect(!MailError.invalidGrant.isRetryable)
    #expect(!MailError.adminPolicyEnforced.isRetryable)
    #expect(!MailError.cursorExpired(scope: "inbox").isRetryable)
    #expect(!MailError.sendAsDenied.isRetryable)
    #expect(!MailError.serverError(400).isRetryable)
    #expect(!MailError.decodingError("bad").isRetryable)
    #expect(!MailError.invalidURL("bad").isRetryable)
    #expect(!MailError.attachmentTooLarge.isRetryable)
    #expect(!MailError.cancelled.isRetryable)
  }

  @Test("Base64URL and SHA-256 helpers round-trip")
  func base64URLAndSHA256() {
    let payload = Data([0xFB, 0xFF, 0x00, 0x3F])
    let encoded = payload.base64URLEncodedString()
    #expect(!encoded.contains("+"))
    #expect(!encoded.contains("/"))
    #expect(!encoded.contains("="))
    #expect(Data(base64URLEncoded: encoded) == payload)
    #expect(Data(base64URLEncoded: "a") == nil)
    #expect("abc".sha256Hex().count == 64)
  }

  @Test("URLPathSegment.encode rejects traversal and percent-encodes non-ASCII")
  func urlPathSegmentEncoding() throws {
    #expect(try URLPathSegment.encode("msg-123_abc.~") == "msg-123_abc.~")
    #expect(try URLPathSegment.encode("hello world") == "hello%20world")
    #expect(try URLPathSegment.encode("café") == "caf%C3%A9")

    #expect(throws: URLPathValidationError.emptySegment) {
      _ = try URLPathSegment.encode("")
    }
    for bad in [".", "..", "a/b", "a\\b", "a..b", "a\0b", "%2f", "%2F", "%5c", "%00"] {
      #expect(throws: URLPathValidationError.invalidCharacters) {
        _ = try URLPathSegment.encode(bad)
      }
    }
  }

  @Test("MailLogger redacts query strings, JSON secrets, headers, and emails")
  func loggerRedaction() {
    let raw =
      "GET https://example.com/oauth?code=secret123 Bearer abc.def.ghi alice@example.com"
    let redacted = MailLogger.redact(raw)
    #expect(!redacted.contains("secret123"))
    #expect(!redacted.contains("abc.def.ghi"))
    #expect(!redacted.contains("alice@example.com"))
    #expect(redacted.contains("?[REDACTED]"))
    #expect(redacted.contains("[REDACTED_EMAIL]"))

    let jsonPayload =
      #"{"authCode": "secret-code", "apns_token": "deadbeef", "accessToken": "tok1", "refreshToken": "tok2", "idToken": "tok3", "apnsToken": "tok4"}"#
    let redactedJSON = MailLogger.redact(jsonPayload)
    #expect(!redactedJSON.contains("secret-code"))
    #expect(!redactedJSON.contains("deadbeef"))
    #expect(!redactedJSON.contains("tok1"))
    #expect(!redactedJSON.contains("tok2"))
    #expect(!redactedJSON.contains("tok3"))
    #expect(!redactedJSON.contains("tok4"))
    #expect(redactedJSON.hasSuffix("}"))

    let headers = "Authorization: Basic dXNlcjpwYXNz X-Signature: sig999"
    let redactedHeaders = MailLogger.redact(headers)
    #expect(!redactedHeaders.contains("dXNlcjpwYXNz"))
    #expect(!redactedHeaders.contains("sig999"))
    #expect(redactedHeaders.contains("Authorization: Basic [REDACTED]"))
    #expect(redactedHeaders.contains("X-Signature: [REDACTED]"))
  }
}
