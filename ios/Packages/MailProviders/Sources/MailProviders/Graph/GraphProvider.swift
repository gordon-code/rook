import Foundation
import MailCore
import os

public final class GraphProvider: MailProvider, Sendable {
  public let kind: MailProviderKind = .graph

  private static let threeMegabytes = 3 * 1024 * 1024
  private static let maxAttachmentBytes = 25 * 1024 * 1024
  static let uploadChunkSize = 10 * 320 * 1024
  private static let maxNonInboxInitialPages = 2
  private static let maxBatchSize = 20
  private static let maxMailboxConcurrency = 4

  private static let deltaSelectFields =
    "id,conversationId,parentFolderId,isRead,subject,from,toRecipients,ccRecipients,receivedDateTime,hasAttachments,bodyPreview,isDraft"
  private static let threadSelectFields =
    "id,conversationId,internetMessageId,parentFolderId,isRead,subject,from,toRecipients,ccRecipients,receivedDateTime,hasAttachments,bodyPreview,body,isDraft"
  private static let trackedFolders: [(name: String, flag: FolderFlags)] = [
    ("inbox", .inbox),
    ("archive", .archive),
    ("deleteditems", .trash),
    ("sentitems", .sent),
    ("drafts", .draft),
  ]
  private static let allowedUploadHostSuffixes = [
    "microsoft.com",
    "office.com",
    "office365.com",
    "live.com",
  ]

  private let tokenManager: TokenManager
  private let urlSession: URLSession
  private let secondaryAliasSendSupported: Bool
  private let baseURL: URL
  private let folderFlagsById = OSAllocatedUnfairLock<[UUID: [String: FolderFlags]]>(
    initialState: [:]
  )
  private let mutableFolderFlagsById = OSAllocatedUnfairLock<[UUID: [String: FolderFlags]]>(
    initialState: [:]
  )
  private let logger = MailLogger(category: "GraphProvider")

  public init(
    tokenManager: TokenManager,
    urlSession: URLSession = URLSession(
      configuration: .ephemeral,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    ),
    secondaryAliasSendSupported: Bool = false,
    baseURL: URL = URL(string: "https://graph.microsoft.com")!
  ) {
    self.tokenManager = tokenManager
    self.urlSession = urlSession
    self.secondaryAliasSendSupported = secondaryAliasSendSupported
    self.baseURL = baseURL
  }

  // MARK: - URL Validation

  public static func validateGraphPaginationURL(_ urlString: String) throws -> URL {
    guard let components = URLComponents(string: urlString),
      components.scheme?.lowercased() == "https",
      components.host?.lowercased() == "graph.microsoft.com",
      components.port == nil,
      components.user == nil,
      components.password == nil,
      let url = components.url
    else {
      throw MailError.invalidURL(urlString)
    }
    return url
  }

  public static func validateMicrosoftUploadURL(_ urlString: String) throws -> URL {
    guard let components = URLComponents(string: urlString),
      components.scheme?.lowercased() == "https",
      let host = components.host?.lowercased(),
      !host.isEmpty,
      components.port == nil,
      components.user == nil,
      components.password == nil,
      allowedUploadHostSuffixes.contains(where: { suffix in
        host == suffix || host.hasSuffix(".\(suffix)")
      }),
      let url = components.url
    else {
      throw MailError.invalidURL(urlString)
    }
    return url
  }

  // MARK: - Initial Sync & Delta

  public func fetchInitialSync(account: Account) async throws -> InitialSyncResult {
    let folderInfo = try await fetchFoldersDelta(account: account)

    var allMessages: [Message] = []
    var cursors: [SyncCursor] = []

    for folder in Self.trackedFolders {
      let folderId = folderInfo.folderIdsByWellKnownName[folder.name] ?? folder.name
      let encodedFolderId = try encodeSegment(folderId)
      var nextURL: URL? = try buildRESTURL(
        path: "/v1.0/me/mailFolders/\(encodedFolderId)/messages/delta",
        queryItems: [URLQueryItem(name: "$select", value: Self.deltaSelectFields)]
      )
      var finalDeltaLink: String?
      let maxPages = folder.name == "inbox" ? Int.max : Self.maxNonInboxInitialPages
      var pageCount = 0

      while let currentURL = nextURL, pageCount < maxPages {
        pageCount += 1
        let data: Data
        do {
          data = try await performAuthorizedRequest(
            account: account,
            url: currentURL,
            includeImmutableIdPrefer: true
          )
        } catch MailError.serverError(404) where folder.name == "archive" {
          // Personal Outlook.com accounts without an archive folder return 404 ErrorItemNotFound.
          nextURL = nil
          finalDeltaLink = nil
          break
        }

        let page = try decode(GraphDeltaResponse.self, from: data)
        let pageMessages = (page.value ?? []).compactMap { item -> Message? in
          guard item.removed == nil else { return nil }
          return parseGraphMessage(item, accountId: account.id, fallbackFolder: folder.flag)
        }
        allMessages.append(contentsOf: pageMessages)

        if let next = page.odataNextLink {
          let validatedNext = try Self.validateGraphPaginationURL(next)
          if pageCount < maxPages {
            nextURL = validatedNext
          } else {
            nextURL = nil
            finalDeltaLink = next
          }
        } else {
          nextURL = nil
          if let delta = page.odataDeltaLink {
            _ = try Self.validateGraphPaginationURL(delta)
            finalDeltaLink = delta
          }
        }
      }

      if let finalDeltaLink {
        cursors.append(
          SyncCursor(
            accountId: account.id,
            scope: Self.scopeName(forFolder: folder.name),
            cursor: finalDeltaLink
          )
        )
      }
    }

    return InitialSyncResult(
      messages: allMessages,
      attachments: [],
      cursors: cursors,
      inboxUnreadCount: folderInfo.inboxUnreadCount
    )
  }

  public func fetchDelta(
    account: Account,
    scope: String,
    cursor: String
  ) async throws -> SyncDeltaPage {
    let url = try Self.validateGraphPaginationURL(cursor)
    let folderFlag = Self.folderFlag(forScope: scope)

    let data: Data
    do {
      data = try await performAuthorizedRequest(
        account: account,
        url: url,
        includeImmutableIdPrefer: true
      )
    } catch MailError.serverError(410) {
      throw MailError.cursorExpired(scope: scope)
    }

    let page = try decode(GraphDeltaResponse.self, from: data)
    var upserted: [Message] = []
    var removedFromFolder: [FolderRemoval] = []

    for item in page.value ?? [] {
      if item.removed != nil {
        removedFromFolder.append(FolderRemoval(messageId: item.id, folder: folderFlag))
      } else {
        upserted.append(parseGraphMessage(item, accountId: account.id, fallbackFolder: folderFlag))
      }
    }

    let nextCursor: String
    let hasMore: Bool
    if let nextLink = page.odataNextLink {
      _ = try Self.validateGraphPaginationURL(nextLink)
      nextCursor = nextLink
      hasMore = true
    } else if let deltaLink = page.odataDeltaLink {
      _ = try Self.validateGraphPaginationURL(deltaLink)
      nextCursor = deltaLink
      hasMore = false
    } else {
      nextCursor = cursor
      hasMore = false
    }

    var inboxUnreadCount: Int?
    if !hasMore && scope == Self.scopeName(forFolder: "inbox") {
      inboxUnreadCount = try? await fetchInboxUnreadCount(account: account)
    }

    return SyncDeltaPage(
      upsertedMessages: upserted,
      upsertedAttachments: [],
      removedMessageIds: [],
      removedFromFolder: removedFromFolder,
      nextCursor: nextCursor,
      hasMore: hasMore,
      authoritativeInboxUnreadCount: inboxUnreadCount
    )
  }

  public func fetchFolderBackfill(
    account: Account,
    folder: FolderFlags,
    cursor: String?
  ) async throws -> FolderBackfillPage {
    let folderName = Self.wellKnownFolderName(for: folder)
    let url: URL
    if let cursor, !cursor.isEmpty {
      url = try Self.validateGraphPaginationURL(cursor)
    } else {
      let encodedFolder = try encodeSegment(folderName)
      url = try buildRESTURL(
        path: "/v1.0/me/mailFolders/\(encodedFolder)/messages",
        queryItems: [
          URLQueryItem(name: "$select", value: Self.deltaSelectFields),
          URLQueryItem(name: "$top", value: "50"),
        ]
      )
    }

    let data: Data
    do {
      data = try await performAuthorizedRequest(
        account: account,
        url: url,
        includeImmutableIdPrefer: true
      )
    } catch MailError.serverError(404) where folderName == "archive" {
      return FolderBackfillPage(messages: [], attachments: [], nextCursor: nil, hasMore: false)
    }

    let page = try decode(GraphDeltaResponse.self, from: data)
    let messages = (page.value ?? []).map {
      parseGraphMessage($0, accountId: account.id, fallbackFolder: folder)
    }
    if let nextLink = page.odataNextLink {
      _ = try Self.validateGraphPaginationURL(nextLink)
    }

    return FolderBackfillPage(
      messages: messages,
      attachments: [],
      nextCursor: page.odataNextLink,
      hasMore: page.odataNextLink != nil
    )
  }

  // MARK: - Thread Messages

  public func fetchThreadMessages(
    account: Account,
    threadId: String
  ) async throws -> (messages: [Message], attachments: [Attachment]) {
    let escapedThreadId = threadId.replacingOccurrences(of: "'", with: "''")
    let filter = "conversationId eq '\(escapedThreadId)'"
    let expand =
      "attachments($select=id,name,contentType,size,isInline,microsoft.graph.fileAttachment/contentId)"

    // Never pass $orderby with $filter=conversationId; Graph rejects it with InefficientFilter.
    var nextURL: URL? = try buildRESTURL(
      path: "/v1.0/me/messages",
      queryItems: [
        URLQueryItem(name: "$filter", value: filter),
        URLQueryItem(name: "$select", value: Self.threadSelectFields),
        URLQueryItem(name: "$expand", value: expand),
        URLQueryItem(name: "$top", value: "50"),
      ]
    )

    var allItems: [GraphMessageItem] = []
    while let currentURL = nextURL {
      let data = try await performAuthorizedRequest(
        account: account,
        url: currentURL,
        includeImmutableIdPrefer: true
      )
      let response = try decode(GraphDeltaResponse.self, from: data)
      allItems.append(contentsOf: response.value ?? [])

      if let next = response.odataNextLink {
        nextURL = try Self.validateGraphPaginationURL(next)
      } else {
        nextURL = nil
      }
    }

    await ensureFolderCacheLoaded(for: account, items: allItems)

    var messages: [Message] = []
    var attachments: [Attachment] = []

    for item in allItems {
      let msg = parseGraphMessage(item, accountId: account.id, fallbackFolder: [])
      messages.append(msg)

      for att in item.attachments ?? [] {
        attachments.append(
          Attachment(
            id: att.id,
            accountId: account.id,
            messageId: item.id,
            contentId: att.contentId?.trimmingCharacters(in: CharacterSet(charactersIn: "<> \t")),
            filename: att.name ?? "attachment",
            mimeType: att.contentType ?? "application/octet-stream",
            sizeBytes: att.size ?? 0,
            isInline: att.isInline ?? false
          )
        )
      }
    }

    // Sort client-side by receivedDateTime ascending.
    messages.sort { $0.date < $1.date }
    return (messages: messages, attachments: attachments)
  }

  // MARK: - Batch Mutations

  public func applyBatchMutations(
    account: Account,
    request: BatchMutationRequest
  ) async throws -> BatchMutationResult {
    guard !request.messageIds.isEmpty else {
      return BatchMutationResult(succeededIds: [], failed: [])
    }

    var succeededIds: [String] = []
    var failed: [BatchMutationFailure] = []

    let chunks = stride(from: 0, to: request.messageIds.count, by: Self.maxBatchSize).map {
      Array(request.messageIds[$0..<min($0 + Self.maxBatchSize, request.messageIds.count)])
    }

    for chunk in chunks {
      var subRequests: [GraphBatchSubRequest] = []
      var idMap: [String: String] = [:]

      for (index, messageId) in chunk.enumerated() {
        let subId = String(index + 1)
        idMap[subId] = messageId
        let encodedMsgId = try encodeSegment(messageId)
        let dependsOn: [String]? =
          index >= Self.maxMailboxConcurrency
          ? [String(index + 1 - Self.maxMailboxConcurrency)]
          : nil

        let (method, urlPath, body) = try subRequestSpec(
          op: request.op,
          encodedMessageId: encodedMsgId
        )
        subRequests.append(
          GraphBatchSubRequest(
            id: subId,
            method: method,
            url: urlPath,
            headers: [
              "Content-Type": "application/json",
              "Prefer": "IdType=\"ImmutableId\"",
            ],
            body: body,
            dependsOn: dependsOn
          )
        )
      }

      let batchPayload = GraphBatchRequest(requests: subRequests)
      let batchBody = try JSONEncoder().encode(batchPayload)
      let url = try buildRESTURL(path: "/v1.0/$batch")

      let data: Data
      do {
        data = try await performAuthorizedRequest(
          account: account,
          method: "POST",
          url: url,
          body: batchBody,
          includeImmutableIdPrefer: true
        )
      } catch MailError.invalidGrant {
        throw MailError.invalidGrant
      } catch MailError.cancelled {
        throw MailError.cancelled
      } catch let error as MailError {
        failed.append(contentsOf: chunk.map { BatchMutationFailure(messageId: $0, error: error) })
        continue
      } catch {
        failed.append(
          contentsOf: chunk.map { BatchMutationFailure(messageId: $0, error: .networkUnavailable) }
        )
        continue
      }

      let batchResponse = try decode(GraphBatchResponse.self, from: data)

      for subResp in batchResponse.responses {
        guard let messageId = idMap[subResp.id] else { continue }
        switch subResp.status {
        case 200...299, 404:
          succeededIds.append(messageId)
        case 401:
          failed.append(BatchMutationFailure(messageId: messageId, error: .invalidGrant))
        case 429:
          let retryAfter = subResp.headers?.first {
            $0.key.caseInsensitiveCompare("Retry-After") == .orderedSame
          }.flatMap { TimeInterval($0.value) }
          failed.append(
            BatchMutationFailure(messageId: messageId, error: .rateLimited(retryAfter: retryAfter))
          )
        default:
          failed.append(
            BatchMutationFailure(messageId: messageId, error: .serverError(subResp.status))
          )
        }
      }
    }

    return BatchMutationResult(succeededIds: succeededIds, failed: failed)
  }

  private func subRequestSpec(
    op: MutationOp,
    encodedMessageId: String
  ) throws -> (method: String, url: String, body: GraphAnyCodable) {
    switch op {
    case .archive:
      return (
        "POST", "/me/messages/\(encodedMessageId)/move",
        .object(["destinationId": .string("archive")])
      )
    case .delete:
      return (
        "POST", "/me/messages/\(encodedMessageId)/move",
        .object(["destinationId": .string("deleteditems")])
      )
    case .moveToInbox:
      return (
        "POST", "/me/messages/\(encodedMessageId)/move",
        .object(["destinationId": .string("inbox")])
      )
    case .markRead:
      return ("PATCH", "/me/messages/\(encodedMessageId)", .object(["isRead": .bool(true)]))
    case .markUnread:
      return ("PATCH", "/me/messages/\(encodedMessageId)", .object(["isRead": .bool(false)]))
    case .sendDraft, .deleteDraft:
      throw MailError.serverError(400)
    }
  }

  // MARK: - Aliases

  public func fetchAliases(account: Account) async throws -> [Alias] {
    let meURL = try buildRESTURL(
      path: "/v1.0/me",
      queryItems: [URLQueryItem(name: "$select", value: "mail,userPrincipalName,displayName")]
    )
    let meData = try await performAuthorizedRequest(
      account: account,
      url: meURL,
      includeImmutableIdPrefer: true
    )
    let me = try decode(GraphMeResponse.self, from: meData)
    let primaryAddress = (me.mail ?? me.userPrincipalName ?? account.email).trimmingCharacters(
      in: .whitespacesAndNewlines
    )

    var aliases: [Alias] = []
    if !primaryAddress.isEmpty {
      aliases.append(
        Alias(
          id: primaryAddress.lowercased(),
          accountId: account.id,
          address: primaryAddress,
          displayName: me.displayName ?? account.displayName,
          isDefault: true,
          sendSupported: true
        )
      )
    }

    // Best-effort secondary alias discovery via /beta/me/profile/emails.
    if let betaURL = try? buildRESTURL(path: "/beta/me/profile/emails"),
      let betaData = try? await performAuthorizedRequest(
        account: account,
        url: betaURL,
        includeImmutableIdPrefer: true
      ),
      let betaResponse = try? decode(GraphBetaEmailsResponse.self, from: betaData)
    {
      var seen = Set(aliases.map { $0.address.lowercased() })
      for entry in betaResponse.value ?? [] {
        let addr = (entry.address ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !addr.isEmpty, seen.insert(addr.lowercased()).inserted else { continue }
        aliases.append(
          Alias(
            id: addr.lowercased(),
            accountId: account.id,
            address: addr,
            displayName: entry.displayName ?? me.displayName ?? "",
            isDefault: false,
            sendSupported: secondaryAliasSendSupported
          )
        )
      }
    }

    return aliases
  }

  // MARK: - Drafts & Sending

  public func fetchDrafts(account: Account) async throws -> [Draft] {
    let url = try buildRESTURL(
      path: "/v1.0/me/mailFolders/drafts/messages",
      queryItems: [
        URLQueryItem(name: "$select", value: Self.threadSelectFields),
        URLQueryItem(name: "$top", value: "50"),
      ]
    )
    let data = try await performAuthorizedRequest(
      account: account,
      url: url,
      includeImmutableIdPrefer: true
    )
    let response = try decode(GraphDeltaResponse.self, from: data)
    return (response.value ?? []).map { item in
      let date = Self.parseISO8601Date(item.receivedDateTime) ?? Date()
      let fromAddr = item.from?.emailAddress?.address ?? account.email
      return Draft(
        serverDraftId: item.id,
        draftVersion: 1,
        sendState: .editing,
        accountId: account.id,
        threadId: item.conversationId,
        replyToMessageId: nil,
        inReplyTo: nil,
        references: nil,
        composeAction: .new,
        fromAddress: fromAddr.isEmpty ? account.email : fromAddr,
        to: (item.toRecipients ?? []).compactMap { $0.emailAddress?.address },
        cc: (item.ccRecipients ?? []).compactMap { $0.emailAddress?.address },
        bcc: [],
        subject: item.subject ?? "",
        htmlBody: item.body?.content ?? item.bodyPreview ?? "",
        attachmentFilePaths: [],
        updatedAt: date
      )
    }
  }

  public func saveDraft(
    account: Account,
    draft: Draft
  ) async throws -> DraftSaveResult {
    let draftId: String
    let fromRecipient: GraphRecipient?
    if secondaryAliasSendSupported,
      !draft.fromAddress.isEmpty,
      draft.fromAddress.caseInsensitiveCompare(account.email) != .orderedSame
    {
      fromRecipient = GraphRecipient(
        emailAddress: GraphEmailAddress(name: nil, address: draft.fromAddress)
      )
    } else {
      fromRecipient = nil
    }

    let patchPayload = GraphDraftPatchRequest(
      from: fromRecipient,
      subject: draft.subject,
      body: GraphItemBody(contentType: "html", content: draft.htmlBody),
      toRecipients: draft.to.map {
        GraphRecipient(emailAddress: GraphEmailAddress(name: nil, address: $0))
      },
      ccRecipients: draft.cc.map {
        GraphRecipient(emailAddress: GraphEmailAddress(name: nil, address: $0))
      },
      bccRecipients: draft.bcc.map {
        GraphRecipient(emailAddress: GraphEmailAddress(name: nil, address: $0))
      },
      isDraft: nil
    )

    let isExistingDraft = draft.serverDraftId != nil
    if let existingId = draft.serverDraftId {
      let encodedId = try encodeSegment(existingId)
      let url = try buildRESTURL(path: "/v1.0/me/messages/\(encodedId)")
      let body = try JSONEncoder().encode(patchPayload)
      let data = try await performAuthorizedRequest(
        account: account,
        method: "PATCH",
        url: url,
        body: body,
        includeImmutableIdPrefer: true
      )
      let updated = try decode(GraphMessageItem.self, from: data)
      draftId = updated.id
    } else if draft.composeAction != .new, let replyToId = draft.replyToMessageId {
      let encodedReplyId = try encodeSegment(replyToId)
      let actionPath: String
      switch draft.composeAction {
      case .reply: actionPath = "createReply"
      case .replyAll: actionPath = "createReplyAll"
      case .forward: actionPath = "createForward"
      case .new: actionPath = "createReply"
      }

      let createURL = try buildRESTURL(path: "/v1.0/me/messages/\(encodedReplyId)/\(actionPath)")
      let createData = try await performAuthorizedRequest(
        account: account,
        method: "POST",
        url: createURL,
        body: Data("{}".utf8),
        includeImmutableIdPrefer: true
      )
      let created = try decode(GraphMessageItem.self, from: createData)
      let encodedCreatedId = try encodeSegment(created.id)
      let patchURL = try buildRESTURL(path: "/v1.0/me/messages/\(encodedCreatedId)")
      let patchData = try await performAuthorizedRequest(
        account: account,
        method: "PATCH",
        url: patchURL,
        body: try JSONEncoder().encode(patchPayload),
        includeImmutableIdPrefer: true
      )
      let patched = try decode(GraphMessageItem.self, from: patchData)
      draftId = patched.id
    } else {
      let createPayload = GraphDraftPatchRequest(
        from: fromRecipient,
        subject: draft.subject,
        body: GraphItemBody(contentType: "html", content: draft.htmlBody),
        toRecipients: draft.to.map {
          GraphRecipient(emailAddress: GraphEmailAddress(name: nil, address: $0))
        },
        ccRecipients: draft.cc.map {
          GraphRecipient(emailAddress: GraphEmailAddress(name: nil, address: $0))
        },
        bccRecipients: draft.bcc.map {
          GraphRecipient(emailAddress: GraphEmailAddress(name: nil, address: $0))
        },
        isDraft: true
      )
      let url = try buildRESTURL(path: "/v1.0/me/messages")
      let data = try await performAuthorizedRequest(
        account: account,
        method: "POST",
        url: url,
        body: try JSONEncoder().encode(createPayload),
        includeImmutableIdPrefer: true
      )
      let created = try decode(GraphMessageItem.self, from: data)
      draftId = created.id
    }

    if isExistingDraft {
      try await reconcileDraftAttachments(
        account: account,
        draftId: draftId,
        paths: draft.attachmentFilePaths
      )
    } else {
      try await uploadDraftAttachments(
        account: account,
        draftId: draftId,
        paths: draft.attachmentFilePaths
      )
    }

    return DraftSaveResult(
      serverDraftId: draftId,
      draftVersion: draft.draftVersion + 1,
      updatedAt: Date()
    )
  }

  public func deleteDraft(
    account: Account,
    serverDraftId: String
  ) async throws {
    let encodedId = try encodeSegment(serverDraftId)
    let url = try buildRESTURL(path: "/v1.0/me/messages/\(encodedId)")
    do {
      _ = try await performAuthorizedRequest(
        account: account,
        method: "DELETE",
        url: url,
        includeImmutableIdPrefer: true
      )
    } catch MailError.serverError(404) {
      return
    }
  }

  public func sendMessage(
    account: Account,
    draft: Draft
  ) async throws -> String {
    let targetDraftId: String
    if let existingId = draft.serverDraftId {
      targetDraftId = existingId
    } else {
      let saved = try await saveDraft(account: account, draft: draft)
      targetDraftId = saved.serverDraftId
    }

    let encodedId = try encodeSegment(targetDraftId)
    let url = try buildRESTURL(path: "/v1.0/me/messages/\(encodedId)/send")
    _ = try await performAuthorizedRequest(
      account: account,
      method: "POST",
      url: url,
      body: Data(),
      includeImmutableIdPrefer: true
    )
    return targetDraftId
  }

  // MARK: - Search & Attachments

  public func searchMessages(
    account: Account,
    query: String,
    includeArchiveAndTrash: Bool
  ) async throws -> SearchResultPage {
    let escaped = Self.escapeSearchQuery(query)
    let searchValue = "\"\(escaped)\""

    let mainPath =
      includeArchiveAndTrash
      ? "/v1.0/me/messages"
      : "/v1.0/me/mailFolders/inbox/messages"
    let mainURL = try buildRESTURL(
      path: mainPath,
      queryItems: [
        URLQueryItem(name: "$search", value: searchValue),
        URLQueryItem(name: "$select", value: Self.deltaSelectFields),
        URLQueryItem(name: "$top", value: "25"),
      ]
    )

    // OMIT Prefer: IdType="ImmutableId" on $search queries!
    async let mainSearchData = performAuthorizedRequest(
      account: account,
      url: mainURL,
      includeImmutableIdPrefer: false
    )

    var allMessages: [Message] = []
    if includeArchiveAndTrash {
      let deletedURL = try buildRESTURL(
        path: "/v1.0/me/mailFolders/deleteditems/messages",
        queryItems: [
          URLQueryItem(name: "$search", value: searchValue),
          URLQueryItem(name: "$select", value: Self.deltaSelectFields),
          URLQueryItem(name: "$top", value: "25"),
        ]
      )
      async let deletedSearchData = performAuthorizedRequest(
        account: account,
        url: deletedURL,
        includeImmutableIdPrefer: false
      )
      let (mainData, deletedData) = try await (mainSearchData, deletedSearchData)
      let mainResp = try decode(GraphDeltaResponse.self, from: mainData)
      let delResp = try decode(GraphDeltaResponse.self, from: deletedData)

      await ensureMutableFolderCacheLoaded(for: account, items: mainResp.value ?? [])

      allMessages.append(
        contentsOf: (mainResp.value ?? []).map {
          parseGraphMessage(
            $0,
            accountId: account.id,
            fallbackFolder: [],
            useMutableFolderCache: true
          )
        }
      )
      allMessages.append(
        contentsOf: (delResp.value ?? []).map {
          parseGraphMessage(
            $0,
            accountId: account.id,
            fallbackFolder: .trash,
            useMutableFolderCache: true
          )
        }
      )
    } else {
      let mainData = try await mainSearchData
      let mainResp = try decode(GraphDeltaResponse.self, from: mainData)
      allMessages.append(
        contentsOf: (mainResp.value ?? []).map {
          parseGraphMessage(
            $0,
            accountId: account.id,
            fallbackFolder: .inbox,
            useMutableFolderCache: true
          )
        }
      )
    }

    // Deduplicate messages by messageId, then synthesize deduplicated ThreadSummary by conversationId (ThreadRowID).
    var seenMsgIds = Set<String>()
    let dedupedMessages = allMessages.filter { seenMsgIds.insert($0.messageId).inserted }
    let threads = synthesizeThreadSummaries(from: dedupedMessages, accountId: account.id)

    return SearchResultPage(
      threads: threads,
      messages: dedupedMessages,
      nextPageToken: nil
    )
  }

  public func downloadAttachment(
    account: Account,
    messageId: String,
    attachmentId: String
  ) async throws -> Data {
    let encodedMessageId = try encodeSegment(messageId)
    let encodedAttachmentId = try encodeSegment(attachmentId)
    let url = try buildRESTURL(
      path: "/v1.0/me/messages/\(encodedMessageId)/attachments/\(encodedAttachmentId)/$value"
    )
    let data = try await performAuthorizedRequest(
      account: account,
      url: url,
      includeImmutableIdPrefer: true
    )
    guard data.count <= Self.maxAttachmentBytes else {
      throw MailError.attachmentTooLarge
    }
    return data
  }

  // MARK: - Attachment Upload Helpers

  private func reconcileDraftAttachments(
    account: Account,
    draftId: String,
    paths: [String]
  ) async throws {
    let encodedDraftId = try encodeSegment(draftId)
    let listURL = try buildRESTURL(
      path: "/v1.0/me/messages/\(encodedDraftId)/attachments",
      queryItems: [URLQueryItem(name: "$select", value: "id,name,size")]
    )
    let listData = try await performAuthorizedRequest(
      account: account,
      url: listURL,
      includeImmutableIdPrefer: true
    )
    let existingList = try decode(GraphAttachmentListResponse.self, from: listData)
    let existingAttachments = existingList.value ?? []

    var totalBytes = 0
    var localEntries: [(filename: String, data: Data)] = []
    for path in paths {
      let entry = try Self.loadLocalAttachment(at: path)
      totalBytes += entry.data.count
      guard totalBytes <= Self.maxAttachmentBytes else {
        throw MailError.attachmentTooLarge
      }
      localEntries.append(entry)
    }

    var matchedIndices = Set<Int>()
    for existing in existingAttachments {
      if let matchIndex = localEntries.indices.first(where: { idx in
        !matchedIndices.contains(idx)
          && localEntries[idx].filename == existing.name
          && localEntries[idx].data.count == existing.size
      }) {
        matchedIndices.insert(matchIndex)
      } else {
        let encodedAttId = try encodeSegment(existing.id)
        let deleteURL = try buildRESTURL(
          path: "/v1.0/me/messages/\(encodedDraftId)/attachments/\(encodedAttId)"
        )
        do {
          _ = try await performAuthorizedRequest(
            account: account,
            method: "DELETE",
            url: deleteURL,
            includeImmutableIdPrefer: true
          )
        } catch MailError.serverError(404) {
          continue
        }
      }
    }

    let missingEntries = localEntries.enumerated()
      .filter { !matchedIndices.contains($0.offset) }
      .map(\.element)
    for entry in missingEntries {
      try await uploadSingleAttachment(
        account: account,
        encodedDraftId: encodedDraftId,
        filename: entry.filename,
        fileData: entry.data
      )
    }
  }

  private func uploadDraftAttachments(
    account: Account,
    draftId: String,
    paths: [String]
  ) async throws {
    guard !paths.isEmpty else { return }
    let encodedDraftId = try encodeSegment(draftId)
    var totalBytes = 0

    for path in paths {
      let entry = try Self.loadLocalAttachment(at: path)
      totalBytes += entry.data.count
      guard totalBytes <= Self.maxAttachmentBytes else {
        throw MailError.attachmentTooLarge
      }

      try await uploadSingleAttachment(
        account: account,
        encodedDraftId: encodedDraftId,
        filename: entry.filename,
        fileData: entry.data
      )
    }
  }

  private static func loadLocalAttachment(at path: String) throws -> (filename: String, data: Data)
  {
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

  private static func cleanAttachmentFilename(from url: URL) -> String {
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

  private func uploadSingleAttachment(
    account: Account,
    encodedDraftId: String,
    filename: String,
    fileData: Data
  ) async throws {
    if fileData.count <= Self.threeMegabytes {
      let payload = GraphInlineFileAttachmentRequest(
        odataType: "#microsoft.graph.fileAttachment",
        name: filename,
        contentType: "application/octet-stream",
        contentBytes: fileData.base64EncodedString()
      )
      let url = try buildRESTURL(path: "/v1.0/me/messages/\(encodedDraftId)/attachments")
      _ = try await performAuthorizedRequest(
        account: account,
        method: "POST",
        url: url,
        body: try JSONEncoder().encode(payload),
        includeImmutableIdPrefer: true
      )
    } else {
      let sessionReq = GraphCreateUploadSessionRequest(
        attachmentItem: GraphAttachmentItem(
          attachmentType: "file",
          name: filename,
          size: fileData.count
        )
      )
      let sessionURL = try buildRESTURL(
        path: "/v1.0/me/messages/\(encodedDraftId)/attachments/createUploadSession"
      )
      let sessionData = try await performAuthorizedRequest(
        account: account,
        method: "POST",
        url: sessionURL,
        body: try JSONEncoder().encode(sessionReq),
        includeImmutableIdPrefer: true
      )
      let session = try decode(GraphUploadSessionResponse.self, from: sessionData)
      let uploadURL = try Self.validateMicrosoftUploadURL(session.uploadUrl)

      var offset = 0
      while offset < fileData.count {
        let end = min(offset + Self.uploadChunkSize, fileData.count)
        let chunk = fileData.subdata(in: offset..<end)
        var putReq = URLRequest(url: uploadURL)
        putReq.httpMethod = "PUT"
        // NEVER attach Authorization header to uploadUrl requests!
        putReq.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        putReq.setValue(
          "bytes \(offset)-\(end - 1)/\(fileData.count)",
          forHTTPHeaderField: "Content-Range"
        )
        putReq.setValue("\(chunk.count)", forHTTPHeaderField: "Content-Length")
        putReq.httpBody = chunk

        let (_, response): (Data, URLResponse)
        do {
          (_, response) = try await urlSession.data(for: putReq)
        } catch is CancellationError {
          throw MailError.cancelled
        } catch {
          throw MailError.networkUnavailable
        }
        guard let httpResp = response as? HTTPURLResponse else {
          throw MailError.networkUnavailable
        }
        guard (200...299).contains(httpResp.statusCode) else {
          throw MailError.serverError(httpResp.statusCode)
        }
        offset = end
      }
    }
  }

  // MARK: - Folder & Networking Helpers

  private struct FolderDeltaResult {
    let folderIdsByWellKnownName: [String: String]
    let inboxUnreadCount: Int?
  }

  private func fetchFoldersDelta(account: Account) async throws -> FolderDeltaResult {
    var nextURL: URL? = try buildRESTURL(
      path: "/v1.0/me/mailFolders/delta",
      queryItems: [URLQueryItem(name: "$select", value: "id,displayName,unreadItemCount")]
    )
    var mapping: [String: String] = [:]
    var flagsById: [String: FolderFlags] = [:]
    var inboxUnread: Int?

    while let url = nextURL {
      let data = try await performAuthorizedRequest(
        account: account,
        url: url,
        includeImmutableIdPrefer: true
      )
      let response = try decode(GraphFolderDeltaResponse.self, from: data)
      for folder in response.value ?? [] {
        let lowerName = (folder.displayName ?? "").lowercased()
        switch lowerName {
        case "inbox":
          mapping["inbox"] = folder.id
          flagsById[folder.id] = .inbox
          inboxUnread = folder.unreadItemCount
        case "archive":
          mapping["archive"] = folder.id
          flagsById[folder.id] = .archive
        case "deleted items", "deleteditems", "trash":
          mapping["deleteditems"] = folder.id
          flagsById[folder.id] = .trash
        case "sent items", "sentitems", "sent":
          mapping["sentitems"] = folder.id
          flagsById[folder.id] = .sent
        case "drafts":
          mapping["drafts"] = folder.id
          flagsById[folder.id] = .draft
        default:
          break
        }
      }

      if let next = response.odataNextLink {
        nextURL = try Self.validateGraphPaginationURL(next)
      } else {
        nextURL = nil
      }
    }

    if !flagsById.isEmpty {
      let snapshotFlags = flagsById
      folderFlagsById.withLock { cache in
        var accountMap = cache[account.id, default: [:]]
        for (id, flag) in snapshotFlags {
          accountMap[id] = flag
        }
        cache[account.id] = accountMap
      }
    }

    if inboxUnread == nil {
      inboxUnread = try? await fetchInboxUnreadCount(account: account)
    }

    return FolderDeltaResult(folderIdsByWellKnownName: mapping, inboxUnreadCount: inboxUnread)
  }

  private func cachedFolderFlags(
    accountId: UUID,
    folderId: String,
    useMutableFolderCache: Bool = false
  ) -> FolderFlags? {
    if useMutableFolderCache {
      return mutableFolderFlagsById.withLock { $0[accountId]?[folderId] }
    }
    return folderFlagsById.withLock { $0[accountId]?[folderId] }
  }

  private static func folderFlag(forDisplayName displayName: String?) -> FolderFlags? {
    switch (displayName ?? "").lowercased() {
    case "inbox":
      return .inbox
    case "archive":
      return .archive
    case "deleted items", "deleteditems", "trash":
      return .trash
    case "sent items", "sentitems", "sent":
      return .sent
    case "drafts":
      return .draft
    default:
      return nil
    }
  }

  private func ensureMutableFolderCacheLoaded(
    for account: Account,
    items: [GraphMessageItem]
  ) async {
    let hasUncachedParent = items.contains { item in
      guard let parentId = item.parentFolderId, !parentId.isEmpty else { return false }
      return cachedFolderFlags(
        accountId: account.id,
        folderId: parentId,
        useMutableFolderCache: true
      ) == nil
    }
    guard hasUncachedParent else { return }

    var nextURL: URL? = try? buildRESTURL(
      path: "/v1.0/me/mailFolders",
      queryItems: [URLQueryItem(name: "$select", value: "id,displayName")]
    )
    var discovered: [String: FolderFlags] = [:]

    while let url = nextURL {
      guard
        let data = try? await performAuthorizedRequest(
          account: account,
          url: url,
          includeImmutableIdPrefer: false
        ),
        let response = try? decode(GraphFolderDeltaResponse.self, from: data)
      else {
        break
      }
      for folder in response.value ?? [] {
        if let flag = Self.folderFlag(forDisplayName: folder.displayName) {
          discovered[folder.id] = flag
        }
      }
      if let next = response.odataNextLink {
        nextURL = try? Self.validateGraphPaginationURL(next)
      } else {
        nextURL = nil
      }
    }

    if !discovered.isEmpty {
      let snapshot = discovered
      mutableFolderFlagsById.withLock { cache in
        var accountMap = cache[account.id, default: [:]]
        for (id, flag) in snapshot {
          accountMap[id] = flag
        }
        cache[account.id] = accountMap
      }
    }

    let stillUncached = items.contains { item in
      guard let parentId = item.parentFolderId, !parentId.isEmpty else { return false }
      return cachedFolderFlags(
        accountId: account.id,
        folderId: parentId,
        useMutableFolderCache: true
      ) == nil
    }
    guard stillUncached else { return }

    for folder in Self.trackedFolders {
      guard let encodedName = try? encodeSegment(folder.name),
        let url = try? buildRESTURL(
          path: "/v1.0/me/mailFolders/\(encodedName)",
          queryItems: [URLQueryItem(name: "$select", value: "id")]
        ),
        let data = try? await performAuthorizedRequest(
          account: account,
          url: url,
          includeImmutableIdPrefer: false
        ),
        let item = try? decode(GraphFolderItem.self, from: data)
      else {
        continue
      }
      mutableFolderFlagsById.withLock { cache in
        var accountMap = cache[account.id, default: [:]]
        accountMap[item.id] = folder.flag
        cache[account.id] = accountMap
      }
    }
  }

  private func ensureFolderCacheLoaded(for account: Account, items: [GraphMessageItem]) async {
    let hasUncachedParent = items.contains { item in
      guard let parentId = item.parentFolderId, !parentId.isEmpty else { return false }
      return cachedFolderFlags(accountId: account.id, folderId: parentId) == nil
    }
    guard hasUncachedParent else { return }

    _ = try? await fetchFoldersDelta(account: account)

    let stillUncached = items.contains { item in
      guard let parentId = item.parentFolderId, !parentId.isEmpty else { return false }
      return cachedFolderFlags(accountId: account.id, folderId: parentId) == nil
    }
    guard stillUncached else { return }

    // Best-effort well-known folder ID resolution for localized mailboxes.
    for folder in Self.trackedFolders {
      guard let encodedName = try? encodeSegment(folder.name),
        let url = try? buildRESTURL(
          path: "/v1.0/me/mailFolders/\(encodedName)",
          queryItems: [URLQueryItem(name: "$select", value: "id")]
        ),
        let data = try? await performAuthorizedRequest(
          account: account,
          url: url,
          includeImmutableIdPrefer: true
        ),
        let item = try? decode(GraphFolderItem.self, from: data)
      else {
        continue
      }
      folderFlagsById.withLock { cache in
        var accountMap = cache[account.id, default: [:]]
        accountMap[item.id] = folder.flag
        cache[account.id] = accountMap
      }
    }
  }

  private func fetchInboxUnreadCount(account: Account) async throws -> Int? {
    let url = try buildRESTURL(
      path: "/v1.0/me/mailFolders/inbox",
      queryItems: [URLQueryItem(name: "$select", value: "unreadItemCount")]
    )
    let data = try await performAuthorizedRequest(
      account: account,
      url: url,
      includeImmutableIdPrefer: true
    )
    let folder = try decode(GraphFolderItem.self, from: data)
    return folder.unreadItemCount
  }

  private func performAuthorizedRequest(
    account: Account,
    method: String = "GET",
    url: URL,
    body: Data? = nil,
    includeImmutableIdPrefer: Bool,
    hasRetriedAuth: Bool = false
  ) async throws -> Data {
    let accessToken = try await tokenManager.validAccessToken(for: account)
    var request = URLRequest(url: url)
    request.httpMethod = method
    request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
    if includeImmutableIdPrefer {
      request.setValue("IdType=\"ImmutableId\"", forHTTPHeaderField: "Prefer")
    }
    if let body {
      request.httpBody = body
      request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    }

    let (data, response): (Data, URLResponse)
    do {
      (data, response) = try await urlSession.data(for: request)
    } catch is CancellationError {
      throw MailError.cancelled
    } catch {
      throw MailError.networkUnavailable
    }

    guard let httpResponse = response as? HTTPURLResponse else {
      throw MailError.networkUnavailable
    }

    switch httpResponse.statusCode {
    case 200...299:
      return data
    case 401:
      if !hasRetriedAuth {
        _ = try await tokenManager.refreshToken(for: account)
        return try await performAuthorizedRequest(
          account: account,
          method: method,
          url: url,
          body: body,
          includeImmutableIdPrefer: includeImmutableIdPrefer,
          hasRetriedAuth: true
        )
      }
      throw MailError.invalidGrant
    case 429:
      let retryAfter = httpResponse.value(forHTTPHeaderField: "Retry-After")
        .flatMap(TimeInterval.init)
      throw MailError.rateLimited(retryAfter: retryAfter)
    default:
      throw MailError.serverError(httpResponse.statusCode)
    }
  }

  private func buildRESTURL(
    path: String,
    queryItems: [URLQueryItem] = []
  ) throws -> URL {
    var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false)
    components?.percentEncodedPath = path
    if !queryItems.isEmpty {
      components?.queryItems = queryItems
    }
    guard let url = components?.url else {
      throw MailError.invalidURL(path)
    }
    return url
  }

  private func encodeSegment(_ segment: String) throws -> String {
    do {
      return try URLPathSegment.encode(segment)
    } catch {
      throw MailError.invalidURL(segment)
    }
  }

  private func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
    do {
      return try JSONDecoder().decode(type, from: data)
    } catch {
      throw MailError.decodingError(String(describing: error))
    }
  }

  // MARK: - Parsing & Mapping Helpers

  private func parseGraphMessage(
    _ item: GraphMessageItem,
    accountId: UUID,
    fallbackFolder: FolderFlags,
    useMutableFolderCache: Bool = false
  ) -> Message {
    let fromAddr = item.from?.emailAddress?.address ?? ""
    let fromName = item.from?.emailAddress?.name ?? ""
    let toAddrs = (item.toRecipients ?? []).compactMap { $0.emailAddress?.address }
    let ccAddrs = (item.ccRecipients ?? []).compactMap { $0.emailAddress?.address }
    let date = Self.parseISO8601Date(item.receivedDateTime) ?? Date(timeIntervalSince1970: 0)
    let bodyContent = item.body?.content ?? ""

    let resolvedFolder: FolderFlags
    if !fallbackFolder.isEmpty {
      resolvedFolder = fallbackFolder
    } else if let parentId = item.parentFolderId,
      let cached = cachedFolderFlags(
        accountId: accountId,
        folderId: parentId,
        useMutableFolderCache: useMutableFolderCache
      )
    {
      resolvedFolder = cached
    } else {
      resolvedFolder = fallbackFolder
    }

    return Message(
      accountId: accountId,
      messageId: item.id,
      threadId: item.conversationId ?? item.id,
      internetMessageId: item.internetMessageId,
      fromAddress: fromAddr,
      fromName: fromName,
      toAddresses: toAddrs,
      ccAddresses: ccAddrs,
      date: date,
      isRead: item.isRead ?? true,
      folderFlags: resolvedFolder,
      isDraft: item.isDraft ?? (resolvedFolder == .draft),
      subject: item.subject ?? "",
      snippet: item.bodyPreview ?? "",
      bodyText: bodyContent,
      bodyFilePath: nil,
      hasAttachments: item.hasAttachments ?? false
    )
  }

  private func synthesizeThreadSummaries(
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

  public static func scopeName(forFolder folderName: String) -> String {
    "graph_delta_\(folderName)"
  }

  public static func folderFlag(forScope scope: String) -> FolderFlags {
    switch scope {
    case "graph_delta_inbox": return .inbox
    case "graph_delta_archive": return .archive
    case "graph_delta_deleteditems": return .trash
    case "graph_delta_sentitems": return .sent
    case "graph_delta_drafts": return .draft
    default: return []
    }
  }

  private static func wellKnownFolderName(for folder: FolderFlags) -> String {
    if folder.contains(.trash) { return "deleteditems" }
    if folder.contains(.archive) { return "archive" }
    if folder.contains(.sent) { return "sentitems" }
    if folder.contains(.draft) { return "drafts" }
    return "inbox"
  }

  public static func escapeSearchQuery(_ query: String) -> String {
    var result = ""
    result.reserveCapacity(query.count)
    for scalar in query.unicodeScalars {
      if scalar.value < 0x20 || scalar.value == 0x7F {
        continue
      }
      if scalar == "\\" || scalar == "\"" {
        result.append("\\")
      }
      result.unicodeScalars.append(scalar)
    }
    return result
  }

  private static func parseISO8601Date(_ raw: String?) -> Date? {
    guard let raw, !raw.isEmpty else { return nil }
    let fractional = ISO8601DateFormatter()
    fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let date = fractional.date(from: raw) {
      return date
    }
    let basic = ISO8601DateFormatter()
    basic.formatOptions = [.withInternetDateTime]
    return basic.date(from: raw)
  }
}

// MARK: - Graph Wire Models

private struct GraphFolderDeltaResponse: Decodable {
  let value: [GraphFolderItem]?
  let odataNextLink: String?

  enum CodingKeys: String, CodingKey {
    case value
    case odataNextLink = "@odata.nextLink"
  }
}

private struct GraphFolderItem: Decodable {
  let id: String
  let displayName: String?
  let unreadItemCount: Int?
}

private struct GraphDeltaResponse: Decodable {
  let value: [GraphMessageItem]?
  let odataNextLink: String?
  let odataDeltaLink: String?

  enum CodingKeys: String, CodingKey {
    case value
    case odataNextLink = "@odata.nextLink"
    case odataDeltaLink = "@odata.deltaLink"
  }
}

private struct GraphMessageItem: Decodable {
  let id: String
  let conversationId: String?
  let internetMessageId: String?
  let parentFolderId: String?
  let isRead: Bool?
  let subject: String?
  let from: GraphRecipient?
  let toRecipients: [GraphRecipient]?
  let ccRecipients: [GraphRecipient]?
  let receivedDateTime: String?
  let hasAttachments: Bool?
  let bodyPreview: String?
  let body: GraphItemBody?
  let isDraft: Bool?
  let attachments: [GraphAttachment]?
  let removed: GraphRemovedMarker?

  enum CodingKeys: String, CodingKey {
    case id, conversationId, internetMessageId, parentFolderId, isRead, subject
    case from, toRecipients, ccRecipients, receivedDateTime, hasAttachments
    case bodyPreview, body, isDraft, attachments
    case removed = "@removed"
  }
}

private struct GraphRemovedMarker: Decodable {
  let reason: String?
}

private struct GraphRecipient: Codable {
  let emailAddress: GraphEmailAddress?
}

private struct GraphEmailAddress: Codable {
  let name: String?
  let address: String?
}

private struct GraphItemBody: Codable {
  let contentType: String?
  let content: String?
}

private struct GraphAttachment: Decodable {
  let id: String
  let name: String?
  let contentType: String?
  let size: Int?
  let isInline: Bool?
  let contentId: String?
}

private struct GraphBatchRequest: Encodable {
  let requests: [GraphBatchSubRequest]
}

private struct GraphBatchSubRequest: Encodable {
  let id: String
  let method: String
  let url: String
  let headers: [String: String]
  let body: GraphAnyCodable
  let dependsOn: [String]?
}

private struct GraphBatchResponse: Decodable {
  let responses: [GraphBatchSubResponse]
}

private struct GraphBatchSubResponse: Decodable {
  let id: String
  let status: Int
  let headers: [String: String]?
}

private enum GraphAnyCodable: Encodable {
  case string(String)
  case bool(Bool)
  case object([String: GraphAnyCodable])

  func encode(to encoder: Encoder) throws {
    var container = encoder.singleValueContainer()
    switch self {
    case .string(let s): try container.encode(s)
    case .bool(let b): try container.encode(b)
    case .object(let dict): try container.encode(dict)
    }
  }
}

private struct GraphMeResponse: Decodable {
  let mail: String?
  let userPrincipalName: String?
  let displayName: String?
}

private struct GraphBetaEmailsResponse: Decodable {
  let value: [GraphBetaEmailEntry]?
}

private struct GraphBetaEmailEntry: Decodable {
  let address: String?
  let displayName: String?
}

private struct GraphDraftPatchRequest: Encodable {
  let from: GraphRecipient?
  let subject: String
  let body: GraphItemBody
  let toRecipients: [GraphRecipient]
  let ccRecipients: [GraphRecipient]
  let bccRecipients: [GraphRecipient]
  let isDraft: Bool?
}

private struct GraphAttachmentListResponse: Decodable {
  let value: [GraphAttachmentSummary]?
}

private struct GraphAttachmentSummary: Decodable {
  let id: String
  let name: String?
  let size: Int?
}

private struct GraphInlineFileAttachmentRequest: Encodable {
  let odataType: String
  let name: String
  let contentType: String
  let contentBytes: String

  enum CodingKeys: String, CodingKey {
    case odataType = "@odata.type"
    case name, contentType, contentBytes
  }
}

private struct GraphCreateUploadSessionRequest: Encodable {
  let attachmentItem: GraphAttachmentItem
}

private struct GraphAttachmentItem: Encodable {
  let attachmentType: String
  let name: String
  let size: Int
}

private struct GraphUploadSessionResponse: Decodable {
  let uploadUrl: String
}
