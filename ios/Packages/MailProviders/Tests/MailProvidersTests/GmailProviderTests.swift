import Foundation
import MailCore
import XCTest
import os

@testable import MailProviders

final class GmailProviderTests: XCTestCase {
  private let testConfig = OAuthClientConfiguration(
    googleIOSClientID: "google-ios-client-id",
    googleIOSRedirectScheme: "com.googleusercontent.apps.google-ios-client-id",
    googleWorkerClientID: "google-worker-client-id",
    microsoftIOSClientID: "00000000-0000-0000-0000-000000000001",
    microsoftWorkerClientID: "00000000-0000-0000-0000-000000000002",
    workerHost: "relay.example.com"
  )

  override func tearDown() {
    GmailMockURLProtocol.reset()
    super.tearDown()
  }

  // MARK: - MIMEBuilder & Header Injection

  func testMIMEBuilderAndHeaderInjection() throws {
    let attachmentBytes = Data(repeating: 0x41, count: 120)
    let input = MIMEMessageInput(
      fromAddress: "alias@example.com",
      fromDisplayName: "Jörg \r\nBcc: evil@attacker.test\0Müller",
      to: ["bob@example.com"],
      cc: ["carol@example.com"],
      bcc: ["hidden@example.com"],
      subject: "Café \r\nX-Injected: pwned\0 Invitation",
      plainTextBody: "Hello plain",
      htmlBody: "<p>Hello <b>HTML</b></p>",
      inReplyTo: "<valid-1@mail.example.com> invalid-token <bad\nid@x>",
      references: "<ref-1@mail.example.com> not_valid <ref-2@mail.example.com>",
      attachments: [
        MIMEAttachment(
          filename: "../../evil\";\r\nname=\"pwn.exe",
          mimeType: "text/plain\r\nX-Evil: 1",
          data: attachmentBytes
        ),
        MIMEAttachment(
          filename: "résumé.pdf",
          mimeType: "application/pdf",
          data: Data("pdf-data".utf8)
        ),
      ],
      date: Date(timeIntervalSince1970: 1_800_000_000),
      messageId: "<msg-123@example.com>"
    )

    let rawData1 = try MIMEBuilder.buildRawData(input)
    let rawData2 = try MIMEBuilder.buildRawData(input)
    let rawString1 = try XCTUnwrap(String(data: rawData1, encoding: .utf8))
    let rawString2 = try XCTUnwrap(String(data: rawData2, encoding: .utf8))

    // No CRLF/null header injection
    XCTAssertFalse(rawString1.contains("\r\nBcc: evil@attacker.test"))
    XCTAssertFalse(rawString1.contains("\r\nX-Injected: pwned"))
    XCTAssertFalse(rawString1.contains("\r\nX-Evil: 1"))
    XCTAssertFalse(rawString1.contains("\0"))

    // Explicit From: alias and RFC 2047 UTF-8 encoding
    XCTAssertTrue(rawString1.contains("From: =?UTF-8?B?"))
    XCTAssertTrue(rawString1.contains("<alias@example.com>"))
    XCTAssertTrue(rawString1.contains("Subject: =?UTF-8?B?"))
    XCTAssertTrue(rawString1.contains("To: bob@example.com\r\n"))
    XCTAssertTrue(rawString1.contains("Cc: carol@example.com\r\n"))
    XCTAssertTrue(rawString1.contains("Bcc: hidden@example.com\r\n"))
    XCTAssertTrue(rawString1.contains("Message-ID: <msg-123@example.com>\r\n"))

    // Validated In-Reply-To / References
    XCTAssertTrue(rawString1.contains("In-Reply-To: <valid-1@mail.example.com>\r\n"))
    XCTAssertTrue(
      rawString1.contains("References: <ref-1@mail.example.com> <ref-2@mail.example.com>\r\n")
    )
    XCTAssertFalse(rawString1.contains("invalid-token"))
    XCTAssertFalse(rawString1.contains("not_valid"))

    // Multipart structure & random 128-bit boundaries
    XCTAssertTrue(rawString1.contains("Content-Type: multipart/mixed;"))
    XCTAssertTrue(rawString1.contains("Content-Type: multipart/alternative;"))
    XCTAssertNotEqual(rawString1, rawString2)

    // Attachment sanitization, MIME type allowlist fallback, RFC 2231, 76-char Base64
    XCTAssertTrue(rawString1.contains("Content-Type: application/octet-stream;"))
    XCTAssertTrue(rawString1.contains("Content-Type: application/pdf;"))
    XCTAssertTrue(rawString1.contains("filename*=UTF-8''r%C3%A9sum%C3%A9.pdf"))
    let base64Line = String(repeating: "QUFB", count: 19)  // 76 chars
    XCTAssertTrue(rawString1.contains("\(base64Line)\r\n"))

    // Base64URL encoding decodes to valid UTF-8 RFC 5322 bytes
    let b64u = try MIMEBuilder.buildBase64URL(input)
    let decodedB64 = try XCTUnwrap(Data(base64URLEncoded: b64u))
    XCTAssertEqual(decodedB64.count, rawData1.count)

    // Invalid recipient address throws
    let badInput = MIMEMessageInput(
      fromAddress: "alias@example.com",
      to: ["not an email"],
      subject: "Hi",
      htmlBody: "<p>Hi</p>"
    )
    XCTAssertThrowsError(try MIMEBuilder.buildRawData(badInput))
  }

  // MARK: - Delta Pagination & 404 Cursor Expiry

  func testGmailDeltaPaginationAndCursorExpiry() async throws {
    let (provider, account) = try makeGmailProvider()
    let seenPages = OSAllocatedUnfairLock<[String]>(initialState: [])

    GmailMockURLProtocol.setHandler { request in
      let url = request.url!
      let path = url.path
      let query = url.query ?? ""
      seenPages.withLock { $0.append("\(path)?\(query)") }

      if path == "/gmail/v1/users/me/history" {
        if query.contains("startHistoryId=expired-cursor") {
          return (404, [:], Data(#"{"error":{"code":404}}"#.utf8))
        }
        if !query.contains("pageToken=page-2") {
          let json = """
            {
              "history": [
                {"messagesAdded": [{"message": {"id": "m1", "threadId": "t1"}}]}
              ],
              "nextPageToken": "page-2",
              "historyId": "200"
            }
            """
          return (200, [:], Data(json.utf8))
        } else {
          let json = """
            {
              "history": [
                {"messagesDeleted": [{"message": {"id": "m-del", "threadId": "t2"}}]}
              ],
              "historyId": "205"
            }
            """
          return (200, [:], Data(json.utf8))
        }
      }

      if path == "/gmail/v1/users/me/labels/INBOX" {
        return (200, [:], Data(#"{"id":"INBOX","messagesUnread":7}"#.utf8))
      }

      if path == "/gmail/v1/users/me/messages/m1" {
        let json = """
          {
            "id": "m1",
            "threadId": "t1",
            "labelIds": ["INBOX", "UNREAD"],
            "snippet": "Hello",
            "internalDate": "1800000000000",
            "payload": {
              "headers": [
                {"name": "From", "value": "Alice <alice@example.com>"},
                {"name": "To", "value": "user@gmail.com"},
                {"name": "Subject", "value": "Delta Test"}
              ]
            }
          }
          """
        return (200, [:], Data(json.utf8))
      }

      return (404, [:], Data())
    }

    let delta = try await provider.fetchDelta(
      account: account,
      scope: "gmail_history",
      cursor: "100"
    )
    XCTAssertEqual(delta.nextCursor, "205")
    XCTAssertFalse(delta.hasMore)
    XCTAssertEqual(delta.authoritativeInboxUnreadCount, 7)
    XCTAssertEqual(delta.upsertedMessages.map(\.messageId), ["m1"])
    XCTAssertEqual(delta.removedMessageIds, ["m-del"])

    do {
      _ = try await provider.fetchDelta(
        account: account,
        scope: "gmail_history",
        cursor: "expired-cursor"
      )
      XCTFail("Expected cursorExpired")
    } catch let error as MailError {
      XCTAssertEqual(error, .cursorExpired(scope: "gmail_history"))
    }
  }

  // MARK: - One History Page at a Time

  func testDeltaPageStopsAfterEachHistoryPage() async throws {
    let (provider, account) = try makeGmailProvider()
    let requests = OSAllocatedUnfairLock<[String]>(initialState: [])

    GmailMockURLProtocol.setHandler { request in
      let path = request.url!.path
      let query = request.url!.query ?? ""
      requests.withLock { $0.append(path) }
      if path == "/gmail/v1/users/me/history" {
        if query.contains("startHistoryId=100"), !query.contains("pageToken") {
          return (200, [:], Data(#"{"nextPageToken": "after-empty", "historyId": "200"}"#.utf8))
        }
        if query.contains("startHistoryId=100"), query.contains("pageToken=after-empty") {
          let json = """
            {
              "history": [
                {"id": "110", "messagesAdded": [{"message": {"id": "m1", "threadId": "t1"}}]},
                {"id": "120", "messagesDeleted": [{"message": {"id": "gone", "threadId": "t2"}}]}
              ],
              "nextPageToken": "page-2",
              "historyId": "200"
            }
            """
          return (200, [:], Data(json.utf8))
        }
        XCTAssertFalse(query.contains("pageToken"))
        if query.contains("startHistoryId=120") {
          let json = """
            {
              "history": [
                {"id": "130", "labelsAdded": [{"message": {"id": "purged", "threadId": "t3"}}]}
              ],
              "historyId": "200"
            }
            """
          return (200, [:], Data(json.utf8))
        }
        if query.contains("startHistoryId=no-id") {
          let json = #"{"history": [{}], "nextPageToken": "n", "historyId": "200"}"#
          return (200, [:], Data(json.utf8))
        }
        if query.contains("startHistoryId=stuck") {
          let json = #"{"history": [{"id": "stuck"}], "nextPageToken": "n", "historyId": "200"}"#
          return (200, [:], Data(json.utf8))
        }
        return (404, [:], Data())
      }
      if path == "/gmail/v1/users/me/labels/INBOX" {
        return (200, [:], Data(#"{"id":"INBOX","messagesUnread":7}"#.utf8))
      }
      if path == "/gmail/v1/users/me/messages/m1" {
        XCTAssertTrue(query.contains("format=metadata"))
        let json = #"{"id":"m1","threadId":"t1","labelIds":["INBOX","UNREAD"],"snippet":"Hi"}"#
        return (200, [:], Data(json.utf8))
      }
      return (404, [:], Data())
    }

    let first = try await provider.fetchDeltaPage(
      account: account,
      scope: "gmail_history",
      cursor: "100"
    )
    XCTAssertEqual(first.upsertedMessages.map(\.messageId), ["m1"])
    XCTAssertEqual(first.removedMessageIds, ["gone"])
    XCTAssertEqual(first.nextCursor, "120", "The last record on this page")
    XCTAssertTrue(first.hasMore)
    XCTAssertNil(first.authoritativeInboxUnreadCount, "Only right once every page is in")
    XCTAssertFalse(requests.withLock { $0 }.contains("/gmail/v1/users/me/labels/INBOX"))

    let last = try await provider.fetchDeltaPage(
      account: account,
      scope: "gmail_history",
      cursor: first.nextCursor
    )
    XCTAssertEqual(last.removedMessageIds, ["purged"])
    XCTAssertEqual(last.nextCursor, "200")
    XCTAssertFalse(last.hasMore)
    XCTAssertEqual(last.authoritativeInboxUnreadCount, 7)

    for cursor in ["stuck", "no-id"] {
      let page = try await provider.fetchDeltaPage(
        account: account,
        scope: "gmail_history",
        cursor: cursor
      )
      XCTAssertEqual(page.nextCursor, cursor)
      XCTAssertFalse(page.hasMore, "A page that does not advance must not repeat forever")
    }

    do {
      _ = try await provider.fetchDeltaPage(
        account: account,
        scope: "gmail_history",
        cursor: "expired"
      )
      XCTFail("Expected cursorExpired")
    } catch let error as MailError {
      XCTAssertEqual(error, .cursorExpired(scope: "gmail_history"))
    }
  }

  // MARK: - Batch Modify Fallback, MoveToInbox, Rate Limit & SendAs

  func testBatchModifyFallbackAndMoveToInbox() async throws {
    let (provider, account) = try makeGmailProvider()
    let capturedMoveBody = OSAllocatedUnfairLock<String?>(initialState: nil)

    GmailMockURLProtocol.setHandler { request in
      let path = request.url!.path
      if path == "/gmail/v1/users/me/messages/batchModify" {
        let bodyStr = Self.bodyString(from: request) ?? ""
        if bodyStr.contains(#""addLabelIds":["INBOX"]"#)
          && bodyStr.contains(#""removeLabelIds":["TRASH"]"#)
        {
          capturedMoveBody.withLock { $0 = bodyStr }
          return (204, [:], Data())
        }
        return (400, [:], Data(#"{"error":{"code":400}}"#.utf8))
      }
      if path == "/gmail/v1/users/me/messages/m-ok/modify" {
        return (200, [:], Data(#"{"id":"m-ok"}"#.utf8))
      }
      if path == "/gmail/v1/users/me/messages/m-purged/modify" {
        return (404, [:], Data(#"{"error":{"code":404}}"#.utf8))
      }
      if path == "/gmail/v1/users/me/messages/m-429/modify" {
        return (429, ["Retry-After": "12"], Data())
      }
      return (500, [:], Data())
    }

    // 1. 400 fallback: m-ok succeeds, m-purged (404) treated as terminal/succeeded, m-429 fails
    let result = try await provider.applyBatchMutations(
      account: account,
      request: BatchMutationRequest(
        accountId: account.id,
        op: .archive,
        messageIds: ["m-ok", "m-purged", "m-429"]
      )
    )
    XCTAssertEqual(result.succeededIds, ["m-ok", "m-purged"])
    XCTAssertEqual(
      result.failed,
      [BatchMutationFailure(messageId: "m-429", error: .rateLimited(retryAfter: 12))]
    )

    // 2. .moveToInbox adds INBOX and removes TRASH
    let moveResult = try await provider.applyBatchMutations(
      account: account,
      request: BatchMutationRequest(
        accountId: account.id,
        op: .moveToInbox,
        messageIds: ["m-move"]
      )
    )
    XCTAssertEqual(moveResult.succeededIds, ["m-move"])
    let moveBody = try XCTUnwrap(capturedMoveBody.withLock { $0 })
    XCTAssertTrue(moveBody.contains(#""addLabelIds":["INBOX"]"#))
    XCTAssertTrue(moveBody.contains(#""removeLabelIds":["TRASH"]"#))
  }

  // MARK: - Send-As Aliases & >4 MB Multipart Upload

  func testSendAsAliasesAndLargeMultipartUpload() async throws {
    let (provider, account) = try makeGmailProvider()
    let seenRequests = OSAllocatedUnfairLock<
      [(method: String, path: String, query: String, body: String)]
    >(
      initialState: []
    )

    GmailMockURLProtocol.setHandler { request in
      let url = request.url!
      let bodyStr = Self.bodyString(from: request) ?? ""
      seenRequests.withLock {
        $0.append((request.httpMethod ?? "GET", url.path, url.query ?? "", bodyStr))
      }

      if url.path == "/gmail/v1/users/me/settings/sendAs" {
        let json = """
          {
            "sendAs": [
              {"sendAsEmail": "user@gmail.com", "displayName": "Main", "isPrimary": true, "isDefault": true, "verificationStatus": "accepted"},
              {"sendAsEmail": "alias@gmail.com", "displayName": "Alias", "isPrimary": false, "isDefault": false, "verificationStatus": "accepted"},
              {"sendAsEmail": "pending@gmail.com", "displayName": "Pending", "verificationStatus": "pending"}
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }

      if url.path == "/upload/gmail/v1/users/me/drafts" {
        return (200, [:], Data(#"{"id":"srv-draft-1"}"#.utf8))
      }
      if url.path == "/upload/gmail/v1/users/me/drafts/srv-draft-1" {
        return (200, [:], Data(#"{"id":"srv-draft-1"}"#.utf8))
      }
      if url.path == "/upload/gmail/v1/users/me/messages/send" {
        return (200, [:], Data(#"{"id":"sent-msg-1","threadId":"thread-99"}"#.utf8))
      }
      if url.path == "/gmail/v1/users/me/drafts/srv-draft-1" && request.httpMethod == "DELETE" {
        return (204, [:], Data())
      }
      if url.path == "/gmail/v1/users/me/messages/send" {
        return (403, [:], Data(#"{"error":{"message":"SendAs denied"}}"#.utf8))
      }

      return (404, [:], Data())
    }

    // 1. Verified aliases only
    let aliases = try await provider.fetchAliases(account: account)
    XCTAssertEqual(aliases.map(\.address), ["user@gmail.com", "alias@gmail.com"])
    XCTAssertTrue(aliases.allSatisfy(\.sendSupported))

    // 2. >4 MB attachment triggers uploadType=multipart preserving threadId & deleting prior draft
    let tempFile = FileManager.default.temporaryDirectory.appendingPathComponent(
      "large-\(UUID().uuidString).bin"
    )
    try Data(repeating: 0x5A, count: 4_300_000).write(to: tempFile)
    defer { try? FileManager.default.removeItem(at: tempFile) }

    var draft = Draft(
      accountId: account.id,
      threadId: "thread-99",
      fromAddress: "alias@gmail.com",
      to: ["bob@example.com"],
      subject: "Large reply",
      htmlBody: "<p>Big file</p>",
      attachmentFilePaths: [tempFile.path]
    )

    let created = try await provider.saveDraft(account: account, draft: draft)
    XCTAssertEqual(created.serverDraftId, "srv-draft-1")

    draft.serverDraftId = created.serverDraftId
    _ = try await provider.saveDraft(account: account, draft: draft)

    let sentId = try await provider.sendMessage(account: account, draft: draft)
    XCTAssertEqual(sentId, "sent-msg-1")

    let recorded = seenRequests.withLock { $0 }
    let createUpload = try XCTUnwrap(
      recorded.first { $0.method == "POST" && $0.path == "/upload/gmail/v1/users/me/drafts" }
    )
    XCTAssertEqual(createUpload.query, "uploadType=multipart")
    XCTAssertTrue(createUpload.body.contains(#""threadId":"thread-99""#))

    let updateUpload = try XCTUnwrap(
      recorded.first {
        $0.method == "PUT" && $0.path == "/upload/gmail/v1/users/me/drafts/srv-draft-1"
      }
    )
    XCTAssertEqual(updateUpload.query, "uploadType=multipart")
    XCTAssertTrue(updateUpload.body.contains(#""threadId":"thread-99""#))

    let sendUpload = try XCTUnwrap(
      recorded.first { $0.method == "POST" && $0.path == "/upload/gmail/v1/users/me/messages/send" }
    )
    XCTAssertEqual(sendUpload.query, "uploadType=multipart")
    XCTAssertTrue(sendUpload.body.contains(#""threadId":"thread-99""#))
    XCTAssertTrue(
      recorded.contains {
        $0.method == "DELETE" && $0.path == "/gmail/v1/users/me/drafts/srv-draft-1"
      }
    )

    // 3. 403 send-as mapped to MailError.sendAsDenied
    let smallDraft = Draft(
      accountId: account.id,
      fromAddress: "unverified@example.com",
      to: ["bob@example.com"],
      subject: "Denied",
      htmlBody: "<p>No</p>"
    )
    do {
      _ = try await provider.sendMessage(account: account, draft: smallDraft)
      XCTFail("Expected sendAsDenied")
    } catch let error as MailError {
      XCTAssertEqual(error, .sendAsDenied)
    }
  }

  // MARK: - Path Segment Encoding & Search with Spam/Trash

  func testPathSegmentEncodingAndSearchWithSpamTrash() async throws {
    let (provider, account) = try makeGmailProvider()

    // Reject path traversal / slash in provider IDs
    do {
      _ = try await provider.fetchThreadMessages(account: account, threadId: "../evil")
      XCTFail("Expected invalidURL")
    } catch let error as MailError {
      XCTAssertEqual(error, .invalidURL("../evil"))
    }
    do {
      _ = try await provider.downloadAttachment(
        account: account,
        messageId: "m1",
        attachmentId: "a/b"
      )
      XCTFail("Expected invalidURL")
    } catch let error as MailError {
      XCTAssertEqual(error, .invalidURL("a/b"))
    }

    let seenSearchQuery = OSAllocatedUnfairLock<String?>(initialState: nil)
    GmailMockURLProtocol.setHandler { request in
      let url = request.url!
      if url.path == "/gmail/v1/users/me/messages" {
        seenSearchQuery.withLock { $0 = url.query }
        return (200, [:], Data(#"{"messages":[{"id":"hit-1","threadId":"th-1"}]}"#.utf8))
      }
      if url.path == "/gmail/v1/users/me/messages/hit-1" {
        let json = """
          {
            "id": "hit-1",
            "threadId": "th-1",
            "labelIds": ["TRASH"],
            "snippet": "Trashed hit",
            "internalDate": "1800000000000",
            "payload": {
              "headers": [
                {"name": "From", "value": "Sender <s@example.com>"},
                {"name": "Subject", "value": "Found in Trash"}
              ]
            }
          }
          """
        return (200, [:], Data(json.utf8))
      }
      return (404, [:], Data())
    }

    let page = try await provider.searchMessages(
      account: account,
      query: "invoice",
      includeArchiveAndTrash: true
    )
    let searchQuery = try XCTUnwrap(seenSearchQuery.withLock { $0 })
    XCTAssertTrue(searchQuery.contains("includeSpamTrash=true"))
    XCTAssertEqual(page.threads.count, 1)
    XCTAssertTrue(page.threads[0].folderFlags.contains(.trash))
  }

  // MARK: - Regression Tests

  func testMIMEBuilderHardeningTrailingNewlinesFoldedReferencesAndTrailingBackslash() throws {
    let input = MIMEMessageInput(
      fromAddress: "user@example.com",
      fromDisplayName: "Alice\\",
      to: ["bob@example.com"],
      subject: "Re: Threading",
      htmlBody: "<p>Hello</p>",
      inReplyTo: "<parent@mail.example.com>\r\n",
      references:
        "<ref-1@mail.example.com>\r\n <ref-2@mail.example.com>\r\nBcc: evil@attacker.test",
      date: Date(timeIntervalSince1970: 1_800_000_000),
      messageId: "<msg-1\n@example.com>"
    )

    let rawData = try MIMEBuilder.buildRawData(input)
    let raw = try XCTUnwrap(String(data: rawData, encoding: .utf8))

    // Trailing backslash stripped so closing quote cannot be escaped
    XCTAssertTrue(raw.contains("From: \"Alice\" <user@example.com>\r\n"))
    XCTAssertFalse(raw.contains("From: \"Alice\\\""))

    // Trailing \r\n in In-Reply-To does not emit a blank line (premature header termination)
    XCTAssertTrue(raw.contains("In-Reply-To: <parent@mail.example.com>\r\nReferences:"))
    XCTAssertFalse(raw.contains("In-Reply-To: <parent@mail.example.com>\r\n\r\n"))

    // Folded multi-line References preserved, injected Bcc token stripped
    XCTAssertTrue(
      raw.contains("References: <ref-1@mail.example.com> <ref-2@mail.example.com>\r\n")
    )
    XCTAssertFalse(raw.contains("evil@attacker.test"))

    // Invalid Message-ID with newline is rejected and replaced with generated ID
    XCTAssertFalse(raw.contains("<msg-1\n@example.com>"))
  }

  func testGmailBase64IDSingleEncodingAnd401RefreshRetry() async throws {
    let (provider, account) = try makeGmailProvider()
    let seenURLs = OSAllocatedUnfairLock<[String]>(initialState: [])
    let authAttempts = OSAllocatedUnfairLock<Int>(initialState: 0)

    GmailMockURLProtocol.setHandler { request in
      let url = request.url!
      if url.host == "oauth2.googleapis.com" {
        let tokenJSON = """
          {
            "access_token": "refreshed-gmail-token",
            "expires_in": 3600,
            "token_type": "Bearer"
          }
          """
        return (200, [:], Data(tokenJSON.utf8))
      }

      seenURLs.withLock { $0.append(url.absoluteString) }
      let attempt = authAttempts.withLock { count -> Int in
        count += 1
        return count
      }
      if attempt == 1 {
        return (401, [:], Data())
      }
      XCTAssertEqual(
        request.value(forHTTPHeaderField: "Authorization"),
        "Bearer refreshed-gmail-token"
      )
      let payload = Data("hello".utf8).base64URLEncodedString()
      return (200, [:], Data(#"{"size":5,"data":"\#(payload)"}"#.utf8))
    }

    let data = try await provider.downloadAttachment(
      account: account,
      messageId: "msg+1=2",
      attachmentId: "AAkALg=="
    )
    XCTAssertEqual(String(data: data, encoding: .utf8), "hello")

    let recorded = seenURLs.withLock { $0 }
    XCTAssertEqual(recorded.count, 2)
    XCTAssertTrue(recorded[0].contains("msg%2B1%3D2"))
    XCTAssertTrue(recorded[0].contains("AAkALg%3D%3D"))
    XCTAssertFalse(recorded[0].contains("%253D"))
    XCTAssertFalse(recorded[0].contains("%252B"))
  }

  func testGmail403RateLimitExceededMapsToRateLimitedAndBatchRethrowsInvalidGrant() async throws {
    let (provider, account) = try makeGmailProvider()

    GmailMockURLProtocol.setHandler { request in
      let path = request.url!.path
      if path == "/gmail/v1/users/me/messages/send" {
        let body = """
          {
            "error": {
              "code": 403,
              "message": "User-rate limit exceeded.",
              "errors": [{"domain": "usageLimits", "reason": "userRateLimitExceeded"}]
            }
          }
          """
        return (403, ["Retry-After": "15"], Data(body.utf8))
      }
      if path == "/gmail/v1/users/me/messages/batchModify" {
        return (401, [:], Data())
      }
      if request.url!.host == "oauth2.googleapis.com" {
        return (400, [:], Data(#"{"error":"invalid_grant"}"#.utf8))
      }
      return (404, [:], Data())
    }

    let draft = Draft(
      accountId: account.id,
      fromAddress: "user@gmail.com",
      to: ["bob@example.com"],
      subject: "Rate limit",
      htmlBody: "<p>Hi</p>"
    )
    do {
      _ = try await provider.sendMessage(account: account, draft: draft)
      XCTFail("Expected rateLimited")
    } catch let error as MailError {
      XCTAssertEqual(error, .rateLimited(retryAfter: 15))
    }

    do {
      _ = try await provider.applyBatchMutations(
        account: account,
        request: BatchMutationRequest(
          accountId: account.id,
          op: .archive,
          messageIds: ["m1", "m2"]
        )
      )
      XCTFail("Expected invalidGrant")
    } catch let error as MailError {
      XCTAssertEqual(error, .invalidGrant)
    }
  }

  func testArchiveRemovesTrashSearchScopesInbox404ThreadAndMIMEBodyFallbacks() async throws {
    let (provider, account) = try makeGmailProvider()
    let archiveBody = OSAllocatedUnfairLock<String?>(initialState: nil)
    let searchQuery = OSAllocatedUnfairLock<String?>(initialState: nil)

    // Windows-1252 smart quote/euro bytes: 0x93 "Hello" 0x94 + 0x80 (€)
    let cp1252Data = Data([0x93, 0x48, 0x69, 0x94, 0x20, 0x80])
    let cp1252B64 = cp1252Data.base64URLEncodedString()
    let inlineImgB64 = Data([0x89, 0x50, 0x4E, 0x47]).base64URLEncodedString()

    GmailMockURLProtocol.setHandler { request in
      let url = request.url!
      let path = url.path

      if path == "/gmail/v1/users/me/messages/batchModify" {
        archiveBody.withLock { $0 = Self.bodyString(from: request) }
        return (204, [:], Data())
      }
      if path == "/gmail/v1/users/me/messages" {
        searchQuery.withLock { $0 = url.query }
        return (200, [:], Data(#"{"messages":[]}"#.utf8))
      }
      if path == "/gmail/v1/users/me/threads" {
        return (200, [:], Data(#"{"threads":[{"id":"t-ok"},{"id":"t-404"}]}"#.utf8))
      }
      if path == "/gmail/v1/users/me/threads/t-404" {
        return (404, [:], Data(#"{"error":{"code":404}}"#.utf8))
      }
      if path == "/gmail/v1/users/me/threads/t-ok" {
        let json = """
          {
            "id": "t-ok",
            "messages": [
              {
                "id": "m-ok",
                "threadId": "t-ok",
                "labelIds": ["INBOX"],
                "internalDate": "1800000000000",
                "payload": {
                  "mimeType": "multipart/mixed",
                  "headers": [
                    {"name": "From", "value": "Alice <alice@example.com>"},
                    {"name": "To", "value": "\\"Doe, John\\" <john@example.com>, \\"Smith, Jane\\" <jane@example.com>"},
                    {"name": "Subject", "value": "CP1252 + Inline"}
                  ],
                  "parts": [
                    {
                      "mimeType": "text/plain",
                      "body": {"data": "\(cp1252B64)"}
                    },
                    {
                      "mimeType": "image/png",
                      "filename": "pixel.png",
                      "headers": [
                        {"name": "Content-Disposition", "value": "inline"},
                        {"name": "Content-ID", "value": "<cid-pixel>"}
                      ],
                      "body": {"size": 4, "data": "\(inlineImgB64)"}
                    }
                  ]
                }
              }
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }
      if path == "/gmail/v1/users/me/labels/INBOX" {
        return (200, [:], Data(#"{"id":"INBOX","messagesUnread":1}"#.utf8))
      }
      if path == "/gmail/v1/users/me/profile" {
        return (200, [:], Data(#"{"historyId":"500"}"#.utf8))
      }
      return (404, [:], Data())
    }

    // 1. Archive removes both INBOX and TRASH
    let archiveResult = try await provider.applyBatchMutations(
      account: account,
      request: BatchMutationRequest(accountId: account.id, op: .archive, messageIds: ["m1"])
    )
    XCTAssertEqual(archiveResult.succeededIds, ["m1"])
    let archStr = try XCTUnwrap(archiveBody.withLock { $0 })
    XCTAssertTrue(archStr.contains(#""removeLabelIds":["INBOX","TRASH"]"#))

    // 2. Search with includeArchiveAndTrash == false scopes to in:inbox
    _ = try await provider.searchMessages(
      account: account,
      query: "budget",
      includeArchiveAndTrash: false
    )
    let q = try XCTUnwrap(searchQuery.withLock { $0 }?.removingPercentEncoding)
    XCTAssertTrue(q.contains("q=in:inbox budget"))
    XCTAssertFalse(q.contains("includeSpamTrash"))

    // 3. Initial sync tolerates 404 thread and parses quoted-comma addresses
    let initial = try await provider.fetchInitialSync(account: account)
    XCTAssertEqual(initial.messages.count, 1)
    XCTAssertEqual(initial.messages[0].toAddresses, ["john@example.com", "jane@example.com"])

    // 4. fetchThreadMessages decodes Windows-1252 body and embedded inlineData
    let full = try await provider.fetchThreadMessages(account: account, threadId: "t-ok")
    XCTAssertEqual(full.messages[0].bodyText, "\u{201C}Hi\u{201D} \u{20AC}")
    XCTAssertEqual(full.attachments.count, 1)
    XCTAssertEqual(full.attachments[0].inlineData, Data([0x89, 0x50, 0x4E, 0x47]))
    XCTAssertEqual(full.attachments[0].contentId, "cid-pixel")

    // 5. Unresolved relative draft attachment path throws decodingError (non-retryable)
    let badDraft = Draft(
      accountId: account.id,
      fromAddress: "user@gmail.com",
      to: ["bob@example.com"],
      subject: "Bad Path",
      htmlBody: "<p>Hi</p>",
      attachmentFilePaths: ["relative/path/file.bin"]
    )
    do {
      _ = try await provider.sendMessage(account: account, draft: badDraft)
      XCTFail("Expected decodingError for unresolved relative path")
    } catch let error as MailError {
      if case .decodingError = error {
        XCTAssertFalse(error.isRetryable)
      } else {
        XCTFail("Expected decodingError, got \(error)")
      }
    }
  }

  // MARK: - Helpers

  private func makeGmailProvider() throws -> (GmailProvider, Account) {
    let keychain = KeychainStore(backing: InMemoryKeychainBacking())
    let account = Account(
      provider: .gmail,
      providerSubject: "google-sub-1",
      email: "user@gmail.com",
      displayName: "Test User"
    )
    try keychain.saveTokenBundle(
      OAuthTokenBundle(
        accessToken: "stub-access-token",
        refreshToken: "stub-refresh-token",
        expiresAt: Date().addingTimeInterval(3600),
        providerSubject: "google-sub-1",
        scope: PKCEAuthSession.googleIOSScopes
      ),
      provider: .gmail
    )

    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [GmailMockURLProtocol.self]
    let session = URLSession(
      configuration: config,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    )
    let tokenManager = TokenManager(
      keychainStore: keychain,
      configuration: testConfig,
      urlSession: session
    )
    return (GmailProvider(tokenManager: tokenManager, urlSession: session), account)
  }

  private static func bodyString(from request: URLRequest) -> String? {
    if let body = request.httpBody {
      return String(data: body, encoding: .utf8)
    }
    if let stream = request.httpBodyStream {
      stream.open()
      defer { stream.close() }
      var data = Data()
      var buffer = [UInt8](repeating: 0, count: 4096)
      while stream.hasBytesAvailable {
        let read = stream.read(&buffer, maxLength: buffer.count)
        if read > 0 {
          data.append(buffer, count: read)
        } else {
          break
        }
      }
      return String(data: data, encoding: .utf8)
    }
    return nil
  }
}

private final class GmailMockURLProtocol: URLProtocol, @unchecked Sendable {
  private static let handlerLock = OSAllocatedUnfairLock<
    (@Sendable (URLRequest) throws -> (Int, [String: String], Data))?
  >(initialState: nil)

  static func setHandler(
    _ handler: @escaping @Sendable (URLRequest) throws -> (Int, [String: String], Data)
  ) {
    handlerLock.withLock { $0 = handler }
  }

  static func reset() {
    handlerLock.withLock { $0 = nil }
  }

  override class func canInit(with request: URLRequest) -> Bool { true }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

  override func startLoading() {
    guard let handler = Self.handlerLock.withLock({ $0 }) else {
      client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
      return
    }
    do {
      let (status, headers, data) = try handler(request)
      let response = HTTPURLResponse(
        url: request.url!,
        statusCode: status,
        httpVersion: "HTTP/1.1",
        headerFields: headers
      )!
      client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
      client?.urlProtocol(self, didLoad: data)
      client?.urlProtocolDidFinishLoading(self)
    } catch {
      client?.urlProtocol(self, didFailWithError: error)
    }
  }

  override func stopLoading() {}
}
