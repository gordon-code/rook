import Foundation
import MailCore
import XCTest
import os

@testable import MailProviders

final class GraphProviderTests: XCTestCase {
  private let testConfig = OAuthClientConfiguration(
    googleIOSClientID: "google-ios-client-id",
    googleIOSRedirectScheme: "com.googleusercontent.apps.google-ios-client-id",
    googleWorkerClientID: "google-worker-client-id",
    microsoftIOSClientID: "00000000-0000-0000-0000-000000000001",
    microsoftWorkerClientID: "00000000-0000-0000-0000-000000000002",
    workerHost: "relay.example.com"
  )

  override func tearDown() {
    GraphMockURLProtocol.reset()
    super.tearDown()
  }

  // MARK: - URL Allowlists & Path Segment Encoding

  func testURLAllowlistsAndPathSegmentEncoding() async throws {
    // @odata.nextLink / @odata.deltaLink must strictly be https://graph.microsoft.com/
    XCTAssertNoThrow(
      try GraphProvider.validateGraphPaginationURL(
        "https://graph.microsoft.com/v1.0/me/messages/delta?$skiptoken=abc"
      )
    )
    for badURL in [
      "https://evil.example.com/v1.0/me/messages",
      "http://graph.microsoft.com/v1.0/me/messages",
      "https://user@graph.microsoft.com/v1.0/me/messages",
      "https://graph.microsoft.com:8443/v1.0/me/messages",
      "https://graph.microsoft.com.evil.com/v1.0/me/messages",
    ] {
      XCTAssertThrowsError(try GraphProvider.validateGraphPaginationURL(badURL)) { error in
        XCTAssertEqual(error as? MailError, .invalidURL(badURL))
      }
    }

    // createUploadSession uploadUrl allowlist
    XCTAssertNoThrow(
      try GraphProvider.validateMicrosoftUploadURL(
        "https://outlook.office.com/api/v2.0/me/upload/123"
      )
    )
    XCTAssertNoThrow(
      try GraphProvider.validateMicrosoftUploadURL(
        "https://outlook.office365.com/api/v2.0/upload/123"
      )
    )
    XCTAssertNoThrow(
      try GraphProvider.validateMicrosoftUploadURL("https://upload.live.com/session/1")
    )
    for badUpload in [
      "https://attacker.example/upload",
      "http://outlook.office.com/upload",
      "https://user:pass@outlook.office.com/upload",
      "https://outlook.office.com:9000/upload",
    ] {
      XCTAssertThrowsError(try GraphProvider.validateMicrosoftUploadURL(badUpload))
    }

    let (provider, account) = try makeGraphProvider()
    do {
      try await provider.deleteDraft(account: account, serverDraftId: "../evil")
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
  }

  // MARK: - Initial Sync, Archive 404, Per-Folder Delta & 410 Expiry

  func testInitialSyncArchive404AndPerFolderDeltaSemantics() async throws {
    let (provider, account) = try makeGraphProvider()
    let preferHeaders = OSAllocatedUnfairLock<[String?]>(initialState: [])

    GraphMockURLProtocol.setHandler { request in
      let url = request.url!
      preferHeaders.withLock { $0.append(request.value(forHTTPHeaderField: "Prefer")) }

      if url.path == "/v1.0/me/mailFolders/delta" {
        let json = """
          {
            "value": [
              {"id": "folder-inbox", "displayName": "Inbox", "unreadItemCount": 4},
              {"id": "folder-archive", "displayName": "Archive", "unreadItemCount": 0},
              {"id": "folder-trash", "displayName": "Deleted Items", "unreadItemCount": 0},
              {"id": "folder-sent", "displayName": "Sent Items", "unreadItemCount": 0},
              {"id": "folder-drafts", "displayName": "Drafts", "unreadItemCount": 0}
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }

      if url.path == "/v1.0/me/mailFolders/folder-archive/messages/delta" {
        return (404, [:], Data(#"{"error":{"code":"ErrorItemNotFound"}}"#.utf8))
      }

      if url.query?.contains("deltatoken=inbox-1") == true {
        let json = """
          {
            "value": [
              {"id": "imm-1", "@removed": {"reason": "changed"}}
            ],
            "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/mailFolders/folder-inbox/messages/delta?$deltatoken=inbox-2"
          }
          """
        return (200, [:], Data(json.utf8))
      }

      if url.query?.contains("deltatoken=expired") == true {
        return (410, [:], Data(#"{"error":{"code":"SyncStateNotFound"}}"#.utf8))
      }

      if url.path.hasPrefix("/v1.0/me/mailFolders/folder-") && url.path.hasSuffix("/messages/delta")
      {
        let folderPart = url.path.components(separatedBy: "/")[4]
        let isInbox = folderPart == "folder-inbox"
        let json: String
        if isInbox {
          json = """
            {
              "value": [
                {
                  "id": "imm-1",
                  "conversationId": "conv-1",
                  "isRead": false,
                  "subject": "Welcome",
                  "from": {"emailAddress": {"name": "Alice", "address": "alice@example.com"}},
                  "receivedDateTime": "2026-12-01T10:00:00Z",
                  "bodyPreview": "Hi"
                }
              ],
              "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/mailFolders/folder-inbox/messages/delta?$deltatoken=inbox-1"
            }
            """
        } else {
          json = """
            {
              "value": [],
              "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/mailFolders/\(folderPart)/messages/delta?$deltatoken=tok"
            }
            """
        }
        return (200, [:], Data(json.utf8))
      }

      if url.path == "/v1.0/me/mailFolders/inbox" {
        return (200, [:], Data(#"{"id":"folder-inbox","unreadItemCount":3}"#.utf8))
      }

      return (404, [:], Data())
    }

    let initial = try await provider.fetchInitialSync(account: account)
    XCTAssertEqual(initial.inboxUnreadCount, 4)
    XCTAssertEqual(initial.messages.map(\.messageId), ["imm-1"])
    // Archive 404 is treated gracefully; remaining 4 folders produce cursors
    XCTAssertEqual(initial.cursors.count, 4)
    XCTAssertFalse(initial.cursors.contains { $0.scope == "graph_delta_archive" })
    XCTAssertTrue(preferHeaders.withLock { $0 }.allSatisfy { $0 == "IdType=\"ImmutableId\"" })

    // @removed emits folder-bit removal for inbox only
    let inboxCursor = try XCTUnwrap(
      initial.cursors.first { $0.scope == "graph_delta_inbox" }
    )
    let delta = try await provider.fetchDelta(
      account: account,
      scope: "graph_delta_inbox",
      cursor: inboxCursor.cursor
    )
    XCTAssertTrue(delta.removedMessageIds.isEmpty)
    XCTAssertEqual(
      delta.removedFromFolder,
      [FolderRemoval(messageId: "imm-1", folder: .inbox)]
    )
    XCTAssertEqual(delta.authoritativeInboxUnreadCount, 3)

    // 410 Gone maps to MailError.cursorExpired
    do {
      _ = try await provider.fetchDelta(
        account: account,
        scope: "graph_delta_inbox",
        cursor:
          "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$deltatoken=expired"
      )
      XCTFail("Expected cursorExpired")
    } catch let error as MailError {
      XCTAssertEqual(error, .cursorExpired(scope: "graph_delta_inbox"))
    }
  }

  // MARK: - Thread Messages: OData Escaping, No $orderby & Attachments

  func testFetchThreadMessagesODataEscapingAndAttachments() async throws {
    let (provider, account) = try makeGraphProvider()
    let capturedQuery = OSAllocatedUnfairLock<String?>(initialState: nil)

    GraphMockURLProtocol.setHandler { request in
      let url = request.url!
      capturedQuery.withLock { $0 = url.query }
      XCTAssertEqual(request.value(forHTTPHeaderField: "Prefer"), "IdType=\"ImmutableId\"")

      let json = """
        {
          "value": [
            {
              "id": "m-later",
              "conversationId": "conv'quoted",
              "receivedDateTime": "2026-12-01T12:00:00Z",
              "subject": "Re: Hi",
              "body": {"contentType": "html", "content": "<p>Later</p>"},
              "attachments": []
            },
            {
              "id": "m-earlier",
              "conversationId": "conv'quoted",
              "receivedDateTime": "2026-12-01T10:00:00Z",
              "subject": "Hi",
              "body": {"contentType": "html", "content": "<p>Earlier</p>"},
              "attachments": [
                {
                  "id": "att-1",
                  "name": "logo.png",
                  "contentType": "image/png",
                  "size": 1024,
                  "isInline": true,
                  "contentId": "<cid-logo-1>"
                }
              ]
            }
          ]
        }
        """
      return (200, [:], Data(json.utf8))
    }

    let result = try await provider.fetchThreadMessages(
      account: account,
      threadId: "conv'quoted"
    )
    let query = try XCTUnwrap(capturedQuery.withLock { $0 }?.removingPercentEncoding)
    XCTAssertTrue(query.contains("conversationId eq 'conv''quoted'"))
    XCTAssertFalse(query.contains("$orderby"))
    XCTAssertTrue(query.contains("microsoft.graph.fileAttachment/contentId"))

    // Sorted client-side ascending by receivedDateTime
    XCTAssertEqual(result.messages.map(\.messageId), ["m-earlier", "m-later"])
    XCTAssertEqual(result.attachments.count, 1)
    XCTAssertEqual(result.attachments[0].contentId, "cid-logo-1")
    XCTAssertTrue(result.attachments[0].isInline)
  }

  // MARK: - $batch Chunking, Prefer Inside Sub-Requests, 429/424 & MoveToInbox

  func testBatchChunkingConcurrencyAndPartialRetry() async throws {
    let (provider, account) = try makeGraphProvider()
    let batchBodies = OSAllocatedUnfairLock<[Data]>(initialState: [])

    GraphMockURLProtocol.setHandler { request in
      XCTAssertEqual(request.url!.path, "/v1.0/$batch")
      XCTAssertEqual(request.value(forHTTPHeaderField: "Prefer"), "IdType=\"ImmutableId\"")
      let data = Self.bodyData(from: request) ?? Data()
      batchBodies.withLock { $0.append(data) }

      let decoded = try JSONSerialization.jsonObject(with: data) as! [String: Any]
      let reqs = decoded["requests"] as! [[String: Any]]

      var responses: [[String: Any]] = []
      for req in reqs {
        let id = req["id"] as! String
        let headers = req["headers"] as! [String: String]
        XCTAssertEqual(headers["Prefer"], "IdType=\"ImmutableId\"")

        if id == "1" {
          responses.append([
            "id": id,
            "status": 429,
            "headers": ["Retry-After": "5"],
          ])
        } else if id == "5" {
          responses.append(["id": id, "status": 424])
        } else {
          responses.append(["id": id, "status": 200])
        }
      }
      let respData = try JSONSerialization.data(withJSONObject: ["responses": responses])
      return (200, [:], respData)
    }

    let ids = (1...22).map { "msg-\($0)" }
    let result = try await provider.applyBatchMutations(
      account: account,
      request: BatchMutationRequest(
        accountId: account.id,
        op: .moveToInbox,
        messageIds: ids
      )
    )

    // 22 IDs -> 2 $batch requests (20 + 2)
    let bodies = batchBodies.withLock { $0 }
    XCTAssertEqual(bodies.count, 2)

    let firstBatch = try JSONSerialization.jsonObject(with: bodies[0]) as! [String: Any]
    let firstReqs = firstBatch["requests"] as! [[String: Any]]
    XCTAssertEqual(firstReqs.count, 20)
    // Request 5 dependsOn ["1"] for 4-concurrent MailboxConcurrency limit
    XCTAssertEqual(firstReqs[4]["dependsOn"] as? [String], ["1"])
    XCTAssertEqual(firstReqs[0]["url"] as? String, "/me/messages/msg-1/move")
    let bodyObj = firstReqs[0]["body"] as? [String: String]
    XCTAssertEqual(bodyObj?["destinationId"], "inbox")

    // id 1 (429), id 5 (424) in batch 1, plus id 1 (429) in batch 2
    XCTAssertEqual(result.failed.count, 3)
    XCTAssertTrue(
      result.failed.contains(
        BatchMutationFailure(messageId: "msg-1", error: .rateLimited(retryAfter: 5))
      )
    )
    XCTAssertTrue(
      result.failed.contains(
        BatchMutationFailure(messageId: "msg-5", error: .serverError(424))
      )
    )
    XCTAssertEqual(result.succeededIds.count, 19)
  }

  // MARK: - CreateReply / CreateForward & UploadSession Without Authorization Header

  func testCreateReplyDraftsAndUploadSessionWithoutAuth() async throws {
    let (provider, account) = try makeGraphProvider()
    let uploadAuthHeader = OSAllocatedUnfairLock<String?>(initialState: "sentinel")
    let seenPaths = OSAllocatedUnfairLock<[String]>(initialState: [])

    GraphMockURLProtocol.setHandler { request in
      let url = request.url!
      seenPaths.withLock { $0.append("\(request.httpMethod ?? "GET") \(url.absoluteString)") }

      if url.host == "outlook.office.com" {
        uploadAuthHeader.withLock { $0 = request.value(forHTTPHeaderField: "Authorization") }
        return (201, [:], Data())
      }

      if url.path == "/v1.0/me/messages/orig-1/createReplyAll" {
        return (201, [:], Data(#"{"id":"draft-reply-1"}"#.utf8))
      }
      if url.path == "/v1.0/me/messages/draft-reply-1" && request.httpMethod == "PATCH" {
        return (200, [:], Data(#"{"id":"draft-reply-1"}"#.utf8))
      }
      if url.path == "/v1.0/me/messages/draft-reply-1/attachments/createUploadSession" {
        return (
          200, [:],
          Data(#"{"uploadUrl":"https://outlook.office.com/api/v2.0/upload/session-9"}"#.utf8)
        )
      }
      if url.path == "/v1.0/me/messages/draft-reply-1/send" {
        return (202, [:], Data())
      }
      return (404, [:], Data())
    }

    let largeFile = FileManager.default.temporaryDirectory.appendingPathComponent(
      "graph-large-\(UUID().uuidString).bin"
    )
    try Data(repeating: 0x42, count: 3_500_000).write(to: largeFile)
    defer { try? FileManager.default.removeItem(at: largeFile) }

    var draft = Draft(
      accountId: account.id,
      threadId: "conv-1",
      replyToMessageId: "orig-1",
      composeAction: .replyAll,
      fromAddress: "user@outlook.com",
      to: ["bob@example.com"],
      subject: "Re: Project",
      htmlBody: "<p>Attached</p>",
      attachmentFilePaths: [largeFile.path]
    )

    let saved = try await provider.saveDraft(account: account, draft: draft)
    XCTAssertEqual(saved.serverDraftId, "draft-reply-1")
    XCTAssertNil(uploadAuthHeader.withLock { $0 })

    draft.serverDraftId = saved.serverDraftId
    let sentId = try await provider.sendMessage(account: account, draft: draft)
    XCTAssertEqual(sentId, "draft-reply-1")
  }

  // MARK: - Parallel Search Dedup & Aliases

  func testParallelSearchDeduplicationAndAliases() async throws {
    let (provider, account) = try makeGraphProvider(secondaryAliasSendSupported: false)
    let searchPreferHeaders = OSAllocatedUnfairLock<[String?]>(initialState: [])

    GraphMockURLProtocol.setHandler { request in
      let url = request.url!
      if url.query?.contains("$search") == true {
        searchPreferHeaders.withLock { $0.append(request.value(forHTTPHeaderField: "Prefer")) }
      }

      if url.path == "/v1.0/me/messages" {
        let json = """
          {
            "value": [
              {
                "id": "m-inbox",
                "conversationId": "conv-shared",
                "isRead": false,
                "subject": "Invoice",
                "from": {"emailAddress": {"name": "Alice", "address": "alice@example.com"}},
                "receivedDateTime": "2026-12-01T10:00:00Z",
                "bodyPreview": "Inbox copy"
              }
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }

      if url.path == "/v1.0/me/mailFolders/deleteditems/messages" {
        let json = """
          {
            "value": [
              {
                "id": "m-trash",
                "conversationId": "conv-shared",
                "isRead": true,
                "subject": "Invoice",
                "from": {"emailAddress": {"name": "Alice", "address": "alice@example.com"}},
                "receivedDateTime": "2026-12-01T09:00:00Z",
                "bodyPreview": "Trash copy"
              }
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }

      if url.path == "/v1.0/me" {
        return (
          200, [:],
          Data(#"{"mail":"user@outlook.com","displayName":"Outlook User"}"#.utf8)
        )
      }

      if url.path == "/beta/me/profile/emails" {
        let json = """
          {
            "value": [
              {"address": "user@outlook.com", "displayName": "Outlook User"},
              {"address": "alias@outlook.com", "displayName": "Alias"}
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }

      return (404, [:], Data())
    }

    let searchPage = try await provider.searchMessages(
      account: account,
      query: "in\"voice\\\n",
      includeArchiveAndTrash: true
    )
    // Prefer: IdType="ImmutableId" MUST be omitted on $search
    let prefers = searchPreferHeaders.withLock { $0 }
    XCTAssertEqual(prefers.count, 2)
    XCTAssertTrue(prefers.allSatisfy { $0 == nil })

    // Deduplicated at thread level by conversationId
    XCTAssertEqual(searchPage.threads.count, 1)
    XCTAssertEqual(searchPage.threads[0].threadId, "conv-shared")
    XCTAssertEqual(searchPage.threads[0].messageCount, 2)

    // Escaped search query strips control chars and escapes quotes/backslashes
    XCTAssertEqual(GraphProvider.escapeSearchQuery("a\"b\\c\r\n\0"), "a\\\"b\\\\c")

    // Aliases: primary sendSupported=true, secondary sendSupported=false
    let aliases = try await provider.fetchAliases(account: account)
    XCTAssertEqual(aliases.count, 2)
    XCTAssertTrue(aliases[0].isDefault)
    XCTAssertTrue(aliases[0].sendSupported)
    XCTAssertFalse(aliases[1].isDefault)
    XCTAssertFalse(aliases[1].sendSupported)
  }

  // MARK: - Regression Tests

  func testGraphBase64IDSingleEncodingAnd401RefreshRetry() async throws {
    let (provider, account) = try makeGraphProvider()
    let seenURLs = OSAllocatedUnfairLock<[String]>(initialState: [])
    let authAttempts = OSAllocatedUnfairLock<Int>(initialState: 0)

    GraphMockURLProtocol.setHandler { request in
      let url = request.url!
      if url.host == "login.microsoftonline.com" {
        let tokenJSON = """
          {
            "access_token": "refreshed-graph-token",
            "refresh_token": "rotated-graph-refresh",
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
        "Bearer refreshed-graph-token"
      )
      return (200, [:], Data("attachment-bytes".utf8))
    }

    let data = try await provider.downloadAttachment(
      account: account,
      messageId: "AAkALg==",
      attachmentId: "att+1=2"
    )
    XCTAssertEqual(String(data: data, encoding: .utf8), "attachment-bytes")

    let recorded = seenURLs.withLock { $0 }
    XCTAssertEqual(recorded.count, 2)
    XCTAssertTrue(recorded[0].contains("AAkALg%3D%3D"))
    XCTAssertTrue(recorded[0].contains("att%2B1%3D2"))
    XCTAssertFalse(recorded[0].contains("%253D"))
    XCTAssertFalse(recorded[0].contains("%252B"))
  }

  func testThreadMessagesPaginationFolderFlagsAndLocalizedUnreadFallback() async throws {
    let (provider, account) = try makeGraphProvider()
    let seenThreadQueries = OSAllocatedUnfairLock<[String]>(initialState: [])

    GraphMockURLProtocol.setHandler { request in
      let url = request.url!
      if url.path == "/v1.0/me/mailFolders/delta" {
        // Non-English localized displayName so inboxUnread is nil from delta
        let json = """
          {
            "value": [
              {"id": "folder-posteingang", "displayName": "Posteingang", "unreadItemCount": 9}
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }
      if url.path == "/v1.0/me/mailFolders/inbox" {
        return (200, [:], Data(#"{"id":"folder-posteingang","unreadItemCount":9}"#.utf8))
      }
      if url.path == "/v1.0/me/mailFolders/archive" {
        return (200, [:], Data(#"{"id":"folder-archiv"}"#.utf8))
      }
      if url.path == "/v1.0/me/mailFolders/deleteditems" {
        return (200, [:], Data(#"{"id":"folder-geloescht"}"#.utf8))
      }
      if url.path == "/v1.0/me/mailFolders/sentitems" {
        return (200, [:], Data(#"{"id":"folder-gesendet"}"#.utf8))
      }
      if url.path == "/v1.0/me/mailFolders/drafts" {
        return (200, [:], Data(#"{"id":"folder-entwuerfe"}"#.utf8))
      }

      if url.path == "/v1.0/me/messages" {
        let query = url.query ?? ""
        seenThreadQueries.withLock { $0.append(query) }
        if query.contains("$skiptoken=page2") {
          let json = """
            {
              "value": [
                {
                  "id": "m-page2",
                  "conversationId": "conv-paged",
                  "parentFolderId": "folder-gesendet",
                  "receivedDateTime": "2026-12-01T12:00:00Z",
                  "subject": "Re: Paged"
                }
              ]
            }
            """
          return (200, [:], Data(json.utf8))
        } else {
          let json = """
            {
              "value": [
                {
                  "id": "m-page1",
                  "conversationId": "conv-paged",
                  "parentFolderId": "folder-posteingang",
                  "receivedDateTime": "2026-12-01T10:00:00Z",
                  "subject": "Paged"
                }
              ],
              "@odata.nextLink": "https://graph.microsoft.com/v1.0/me/messages?$skiptoken=page2"
            }
            """
          return (200, [:], Data(json.utf8))
        }
      }

      return (200, [:], Data(#"{"value":[]}"#.utf8))
    }

    let initial = try await provider.fetchInitialSync(account: account)
    XCTAssertEqual(initial.inboxUnreadCount, 9)

    let thread = try await provider.fetchThreadMessages(account: account, threadId: "conv-paged")
    XCTAssertEqual(thread.messages.count, 2)
    XCTAssertEqual(thread.messages[0].messageId, "m-page1")
    XCTAssertEqual(thread.messages[0].folderFlags, .inbox)
    XCTAssertEqual(thread.messages[1].messageId, "m-page2")
    XCTAssertEqual(thread.messages[1].folderFlags, .sent)

    let firstQuery = try XCTUnwrap(seenThreadQueries.withLock { $0.first }?.removingPercentEncoding)
    XCTAssertTrue(firstQuery.contains("$top=50"))
  }

  func testSaveDraftPatchReconcilesAttachmentsUploadContentTypeAndFromAlias() async throws {
    let (provider, account) = try makeGraphProvider(secondaryAliasSendSupported: true)
    let capturedPatchBody = OSAllocatedUnfairLock<String?>(initialState: nil)
    let deletedAttachmentIds = OSAllocatedUnfairLock<[String]>(initialState: [])
    let uploadedNames = OSAllocatedUnfairLock<[String]>(initialState: [])
    let uploadPutContentType = OSAllocatedUnfairLock<String?>(initialState: nil)

    let keepFile = FileManager.default.temporaryDirectory.appendingPathComponent(
      "keep-\(UUID().uuidString).txt"
    )
    let keepData = Data("keep-content".utf8)
    try keepData.write(to: keepFile)
    defer { try? FileManager.default.removeItem(at: keepFile) }

    let newLargeFile = FileManager.default.temporaryDirectory.appendingPathComponent(
      "newlarge-\(UUID().uuidString).bin"
    )
    try Data(repeating: 0x33, count: 3_200_000).write(to: newLargeFile)
    defer { try? FileManager.default.removeItem(at: newLargeFile) }

    GraphMockURLProtocol.setHandler { request in
      let url = request.url!
      if url.host == "outlook.office.com" {
        uploadPutContentType.withLock { $0 = request.value(forHTTPHeaderField: "Content-Type") }
        return (201, [:], Data())
      }
      if url.path == "/v1.0/me/messages/draft-1" && request.httpMethod == "PATCH" {
        capturedPatchBody.withLock {
          $0 = Self.bodyData(from: request).flatMap { String(data: $0, encoding: .utf8) }
        }
        return (200, [:], Data(#"{"id":"draft-1"}"#.utf8))
      }
      if url.path == "/v1.0/me/messages/draft-1/attachments" && request.httpMethod == "GET" {
        let json = """
          {
            "value": [
              {"id": "att-keep", "name": "\(keepFile.lastPathComponent)", "size": \(keepData.count)},
              {"id": "att-stale", "name": "removed.txt", "size": 50}
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }
      if url.path == "/v1.0/me/messages/draft-1/attachments/att-stale"
        && request.httpMethod == "DELETE"
      {
        deletedAttachmentIds.withLock { $0.append("att-stale") }
        return (204, [:], Data())
      }
      if url.path == "/v1.0/me/messages/draft-1/attachments" && request.httpMethod == "POST" {
        if let body = Self.bodyData(from: request),
          let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
          let name = obj["name"] as? String
        {
          uploadedNames.withLock { $0.append(name) }
        }
        return (201, [:], Data())
      }
      if url.path == "/v1.0/me/messages/draft-1/attachments/createUploadSession" {
        if let body = Self.bodyData(from: request),
          let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
          let item = obj["attachmentItem"] as? [String: Any],
          let name = item["name"] as? String
        {
          uploadedNames.withLock { $0.append(name) }
        }
        return (
          200, [:],
          Data(#"{"uploadUrl":"https://outlook.office.com/api/v2.0/upload/session-patch"}"#.utf8)
        )
      }
      return (404, [:], Data())
    }

    let draft = Draft(
      serverDraftId: "draft-1",
      accountId: account.id,
      fromAddress: "alias@outlook.com",
      to: ["bob@example.com"],
      subject: "Updated",
      htmlBody: "<p>Body</p>",
      attachmentFilePaths: [keepFile.path, newLargeFile.path]
    )
    _ = try await provider.saveDraft(account: account, draft: draft)

    let patchBody = try XCTUnwrap(capturedPatchBody.withLock { $0 })
    XCTAssertTrue(patchBody.contains(#""address":"alias@outlook.com""#))
    XCTAssertEqual(deletedAttachmentIds.withLock { $0 }, ["att-stale"])
    XCTAssertEqual(uploadedNames.withLock { $0 }, [newLargeFile.lastPathComponent])
    XCTAssertEqual(uploadPutContentType.withLock { $0 }, "application/octet-stream")
  }

  func testBatchLowercaseRetryAfter401SubresponseAndPartialChunkFailure() async throws {
    let (provider, account) = try makeGraphProvider()
    let batchCallCount = OSAllocatedUnfairLock<Int>(initialState: 0)

    GraphMockURLProtocol.setHandler { request in
      let count = batchCallCount.withLock { c -> Int in
        c += 1
        return c
      }
      if count == 2 {
        return (503, [:], Data())
      }
      let data = Self.bodyData(from: request) ?? Data()
      let decoded = try JSONSerialization.jsonObject(with: data) as! [String: Any]
      let reqs = decoded["requests"] as! [[String: Any]]
      var responses: [[String: Any]] = []
      for req in reqs {
        let id = req["id"] as! String
        if id == "1" {
          responses.append(["id": id, "status": 429, "headers": ["retry-after": "7"]])
        } else if id == "2" {
          responses.append(["id": id, "status": 401])
        } else {
          responses.append(["id": id, "status": 200])
        }
      }
      let respData = try JSONSerialization.data(withJSONObject: ["responses": responses])
      return (200, [:], respData)
    }

    let ids = (1...22).map { "msg-\($0)" }
    let result = try await provider.applyBatchMutations(
      account: account,
      request: BatchMutationRequest(accountId: account.id, op: .archive, messageIds: ids)
    )

    // Chunk 1: 18 succeeded, msg-1 -> rateLimited(7), msg-2 -> invalidGrant
    // Chunk 2: 503 -> msg-21 & msg-22 recorded in failed without losing Chunk 1's 18 succeededIds
    XCTAssertEqual(result.succeededIds.count, 18)
    XCTAssertTrue(
      result.failed.contains(
        BatchMutationFailure(messageId: "msg-1", error: .rateLimited(retryAfter: 7))
      )
    )
    XCTAssertTrue(
      result.failed.contains(BatchMutationFailure(messageId: "msg-2", error: .invalidGrant))
    )
    XCTAssertTrue(
      result.failed.contains(BatchMutationFailure(messageId: "msg-21", error: .serverError(503)))
    )
    XCTAssertTrue(
      result.failed.contains(
        BatchMutationFailure(messageId: "msg-22", error: .serverError(503))
      )
    )
  }

  func testUploadChunkSizeAlignmentInboxScopedSearchAndNonInboxInitialPageCap() async throws {
    // 1. uploadChunkSize must be an exact multiple of 320 KiB
    XCTAssertEqual(GraphProvider.uploadChunkSize % (320 * 1024), 0)

    let (provider, account) = try makeGraphProvider()
    let seenPaths = OSAllocatedUnfairLock<[String]>(initialState: [])
    let sentDeltaPages = OSAllocatedUnfairLock<Int>(initialState: 0)

    GraphMockURLProtocol.setHandler { request in
      let url = request.url!
      seenPaths.withLock { $0.append(url.path) }

      if url.path == "/v1.0/me/mailFolders/inbox/messages" {
        return (200, [:], Data(#"{"value":[]}"#.utf8))
      }
      if url.path == "/v1.0/me/mailFolders/delta" {
        let json = """
          {
            "value": [
              {"id": "folder-inbox", "displayName": "Inbox", "unreadItemCount": 0},
              {"id": "folder-sent", "displayName": "Sent Items", "unreadItemCount": 0}
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }
      if url.path == "/v1.0/me/mailFolders/folder-sent/messages/delta" {
        let page = sentDeltaPages.withLock { count -> Int in
          count += 1
          return count
        }
        let json = """
          {
            "value": [],
            "@odata.nextLink": "https://graph.microsoft.com/v1.0/me/mailFolders/folder-sent/messages/delta?$skiptoken=sent-\(page + 1)"
          }
          """
        return (200, [:], Data(json.utf8))
      }
      if url.path.hasSuffix("/messages/delta") {
        let json = """
          {
            "value": [],
            "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta?$deltatoken=done"
          }
          """
        return (200, [:], Data(json.utf8))
      }
      return (404, [:], Data())
    }

    // 2. includeArchiveAndTrash == false queries /v1.0/me/mailFolders/inbox/messages
    _ = try await provider.searchMessages(
      account: account,
      query: "quarterly",
      includeArchiveAndTrash: false
    )
    XCTAssertTrue(seenPaths.withLock { $0 }.contains("/v1.0/me/mailFolders/inbox/messages"))

    // 3. Initial sync caps non-inbox folder delta pages at 2 and preserves nextLink cursor
    let initial = try await provider.fetchInitialSync(account: account)
    XCTAssertEqual(sentDeltaPages.withLock { $0 }, 2)
    let sentCursor = try XCTUnwrap(
      initial.cursors.first { $0.scope == "graph_delta_sentitems" }
    )
    XCTAssertTrue(sentCursor.cursor.contains("skiptoken=sent-3"))
  }

  // MARK: - Helpers

  func testSearchResolvesMutableFolderFlagsAndInboxFallback() async throws {
    let (provider, account) = try makeGraphProvider()
    let preferHeadersByPath = OSAllocatedUnfairLock<[String: String?]>(initialState: [:])

    GraphMockURLProtocol.setHandler { request in
      let url = request.url!
      let prefer = request.value(forHTTPHeaderField: "Prefer")
      preferHeadersByPath.withLock { $0[url.path] = prefer }

      if url.path == "/v1.0/me/mailFolders" {
        let json = """
          {
            "value": [
              {"id": "mut-inbox", "displayName": "Inbox"},
              {"id": "mut-archive", "displayName": "Archive"},
              {"id": "mut-sent", "displayName": "Sent Items"},
              {"id": "mut-trash", "displayName": "Deleted Items"}
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }

      if url.path == "/v1.0/me/messages" {
        let json = """
          {
            "value": [
              {
                "id": "mut-msg-inbox",
                "conversationId": "conv-inbox",
                "parentFolderId": "mut-inbox",
                "isRead": false,
                "subject": "Inbox Hit",
                "from": {"emailAddress": {"name": "A", "address": "a@example.com"}},
                "receivedDateTime": "2026-12-01T10:00:00Z",
                "bodyPreview": "In inbox"
              },
              {
                "id": "mut-msg-archive",
                "conversationId": "conv-archive",
                "parentFolderId": "mut-archive",
                "isRead": true,
                "subject": "Archive Hit",
                "from": {"emailAddress": {"name": "B", "address": "b@example.com"}},
                "receivedDateTime": "2026-12-01T11:00:00Z",
                "bodyPreview": "In archive"
              },
              {
                "id": "mut-msg-sent",
                "conversationId": "conv-sent",
                "parentFolderId": "mut-sent",
                "isRead": true,
                "subject": "Sent Hit",
                "from": {"emailAddress": {"name": "C", "address": "c@example.com"}},
                "receivedDateTime": "2026-12-01T12:00:00Z",
                "bodyPreview": "In sent"
              }
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }

      if url.path == "/v1.0/me/mailFolders/deleteditems/messages" {
        let json = """
          {
            "value": [
              {
                "id": "mut-msg-trash",
                "conversationId": "conv-trash",
                "parentFolderId": "mut-trash",
                "isRead": true,
                "subject": "Trash Hit",
                "from": {"emailAddress": {"name": "D", "address": "d@example.com"}},
                "receivedDateTime": "2026-12-01T13:00:00Z",
                "bodyPreview": "In trash"
              }
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }

      if url.path == "/v1.0/me/mailFolders/inbox/messages" {
        let json = """
          {
            "value": [
              {
                "id": "mut-msg-inbox-only",
                "conversationId": "conv-inbox-only",
                "parentFolderId": "unknown-parent",
                "isRead": false,
                "subject": "Inbox Only Hit",
                "from": {"emailAddress": {"name": "E", "address": "e@example.com"}},
                "receivedDateTime": "2026-12-01T14:00:00Z",
                "bodyPreview": "Inbox only"
              }
            ]
          }
          """
        return (200, [:], Data(json.utf8))
      }

      return (404, [:], Data())
    }

    let allResult = try await provider.searchMessages(
      account: account,
      query: "hit",
      includeArchiveAndTrash: true
    )
    let byThread = Dictionary(uniqueKeysWithValues: allResult.threads.map { ($0.threadId, $0) })
    XCTAssertEqual(byThread["conv-inbox"]?.folderFlags, .inbox)
    XCTAssertEqual(byThread["conv-archive"]?.folderFlags, .archive)
    XCTAssertEqual(byThread["conv-sent"]?.folderFlags, .sent)
    XCTAssertEqual(byThread["conv-trash"]?.folderFlags, .trash)

    let headersSnapshot = preferHeadersByPath.withLock { $0 }
    XCTAssertNil(headersSnapshot["/v1.0/me/mailFolders"] ?? "unexpected")
    XCTAssertNil(headersSnapshot["/v1.0/me/messages"] ?? "unexpected")

    let inboxOnlyResult = try await provider.searchMessages(
      account: account,
      query: "hit",
      includeArchiveAndTrash: false
    )
    XCTAssertEqual(inboxOnlyResult.threads.count, 1)
    XCTAssertEqual(inboxOnlyResult.threads[0].threadId, "conv-inbox-only")
    XCTAssertEqual(inboxOnlyResult.threads[0].folderFlags, .inbox)
  }

  private func makeGraphProvider(
    secondaryAliasSendSupported: Bool = false
  ) throws -> (GraphProvider, Account) {
    let keychain = KeychainStore(backing: InMemoryKeychainBacking())
    let account = Account(
      provider: .graph,
      providerSubject: "oid-123",
      email: "user@outlook.com",
      displayName: "Outlook User"
    )
    try keychain.saveTokenBundle(
      OAuthTokenBundle(
        accessToken: "stub-access-token",
        refreshToken: "stub-refresh-token",
        expiresAt: Date().addingTimeInterval(3600),
        providerSubject: "oid-123",
        scope: PKCEAuthSession.microsoftIOSScopes
      ),
      provider: .graph
    )

    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [GraphMockURLProtocol.self]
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
    return (
      GraphProvider(
        tokenManager: tokenManager,
        urlSession: session,
        secondaryAliasSendSupported: secondaryAliasSendSupported
      ),
      account
    )
  }

  private static func bodyData(from request: URLRequest) -> Data? {
    if let body = request.httpBody {
      return body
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
      return data
    }
    return nil
  }
}

private final class GraphMockURLProtocol: URLProtocol, @unchecked Sendable {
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
