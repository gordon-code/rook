import Foundation
import MailCore
import Security

public final class GmailProvider: MailProvider, Sendable {
  public let kind: MailProviderKind = .gmail

  private static let fourMegabytes = 4 * 1024 * 1024
  private static let maxAttachmentBytes = 25 * 1024 * 1024
  private static let maxConcurrentHydrations = 8
  private static let historyPageSize = 25

  private let tokenManager: TokenManager
  private let urlSession: URLSession
  private let baseURL: URL
  private let logger = MailLogger(category: "GmailProvider")

  public init(
    tokenManager: TokenManager,
    urlSession: URLSession = URLSession(
      configuration: .ephemeral,
      delegate: RedirectBlockingSessionDelegate(),
      delegateQueue: nil
    ),
    baseURL: URL = URL(string: "https://gmail.googleapis.com")!
  ) {
    self.tokenManager = tokenManager
    self.urlSession = urlSession
    self.baseURL = baseURL
  }

  // MARK: - Initial Sync & Backfill

  public func fetchInitialSync(account: Account) async throws -> InitialSyncResult {
    async let threadsListData = performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/threads",
      queryItems: [
        URLQueryItem(name: "labelIds", value: "INBOX"),
        URLQueryItem(name: "maxResults", value: "200"),
      ]
    )
    async let inboxLabelData = performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/labels/INBOX"
    )
    async let profileData = performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/profile"
    )

    let (threadsData, labelData, profData) = try await (
      threadsListData, inboxLabelData, profileData
    )
    let listResponse = try decode(GmailThreadListResponse.self, from: threadsData)
    let labelResponse = try decode(GmailLabelResponse.self, from: labelData)
    let profileResponse = try decode(GmailProfileResponse.self, from: profData)

    let threadStubs = listResponse.threads ?? []
    let messages = try await hydrateThreadsMetadata(
      account: account,
      threadIds: threadStubs.map(\.id)
    )

    let cursor = SyncCursor(
      accountId: account.id,
      scope: "gmail_history",
      cursor: profileResponse.historyId
    )
    return InitialSyncResult(
      messages: messages,
      attachments: [],
      cursors: [cursor],
      inboxUnreadCount: labelResponse.messagesUnread
    )
  }

  public func fetchFolderBackfill(
    account: Account,
    folder: FolderFlags,
    cursor: String?
  ) async throws -> FolderBackfillPage {
    let query: String
    if folder.contains(.trash) {
      query = "in:trash"
    } else if folder.contains(.sent) {
      query = "in:sent"
    } else if folder.contains(.draft) {
      query = "in:draft"
    } else if folder.contains(.archive) {
      query = "-in:inbox -in:trash -in:spam -in:sent"
    } else {
      query = "in:inbox"
    }

    var queryItems = [
      URLQueryItem(name: "q", value: query),
      URLQueryItem(name: "maxResults", value: "50"),
    ]
    if folder.contains(.trash) {
      queryItems.append(URLQueryItem(name: "includeSpamTrash", value: "true"))
    }
    if let cursor, !cursor.isEmpty {
      queryItems.append(URLQueryItem(name: "pageToken", value: cursor))
    }

    let data = try await performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/messages",
      queryItems: queryItems
    )
    let listResponse = try decode(GmailMessageListResponse.self, from: data)
    let messageIds = (listResponse.messages ?? []).map(\.id)
    let messages = try await hydrateMessagesMetadata(account: account, messageIds: messageIds)

    return FolderBackfillPage(
      messages: messages,
      attachments: [],
      nextCursor: listResponse.nextPageToken,
      hasMore: listResponse.nextPageToken != nil
    )
  }

  // MARK: - Delta Sync

  public func fetchDelta(
    account: Account,
    scope: String,
    cursor: String
  ) async throws -> SyncDeltaPage {
    var allRecords: [GmailHistoryRecord] = []
    var latestHistoryId = cursor
    var pageToken: String? = nil

    repeat {
      let response = try await fetchHistory(
        account: account,
        scope: scope,
        cursor: cursor,
        pageToken: pageToken,
        maxResults: 100
      )
      if let records = response.history {
        allRecords.append(contentsOf: records)
      }
      if let hid = response.historyId {
        latestHistoryId = hid
      }
      pageToken = response.nextPageToken
    } while pageToken != nil

    let inboxUnreadCount = try await fetchInboxUnreadCount(account: account)
    return try await buildDeltaPage(
      account: account,
      records: allRecords,
      nextCursor: latestHistoryId,
      hasMore: false,
      inboxUnreadCount: inboxUnreadCount
    )
  }

  /// One page of history. While more pages wait, the cursor is this page's last record, which Gmail
  /// accepts as a starting point like any other history ID.
  public func fetchDeltaPage(
    account: Account,
    scope: String,
    cursor: String
  ) async throws -> SyncDeltaPage {
    var response: GmailHistoryListResponse
    var records: [GmailHistoryRecord]
    var pageToken: String? = nil
    // A page can be empty even though more follow.
    repeat {
      response = try await fetchHistory(
        account: account,
        scope: scope,
        cursor: cursor,
        pageToken: pageToken,
        maxResults: Self.historyPageSize
      )
      records = response.history ?? []
      pageToken = response.nextPageToken
    } while records.isEmpty && pageToken != nil

    if response.nextPageToken != nil {
      let lastRecordId = records.last?.id ?? cursor
      return try await buildDeltaPage(
        account: account,
        records: records,
        nextCursor: lastRecordId,
        hasMore: lastRecordId != cursor,
        inboxUnreadCount: nil
      )
    }

    let inboxUnreadCount = try await fetchInboxUnreadCount(account: account)
    return try await buildDeltaPage(
      account: account,
      records: records,
      nextCursor: response.historyId ?? cursor,
      hasMore: false,
      inboxUnreadCount: inboxUnreadCount
    )
  }

  private func fetchHistory(
    account: Account,
    scope: String,
    cursor: String,
    pageToken: String?,
    maxResults: Int
  ) async throws -> GmailHistoryListResponse {
    var queryItems = [
      URLQueryItem(name: "startHistoryId", value: cursor),
      URLQueryItem(name: "historyTypes", value: "messageAdded"),
      URLQueryItem(name: "historyTypes", value: "messageDeleted"),
      URLQueryItem(name: "historyTypes", value: "labelAdded"),
      URLQueryItem(name: "historyTypes", value: "labelRemoved"),
      URLQueryItem(name: "maxResults", value: String(maxResults)),
    ]
    if let pageToken {
      queryItems.append(URLQueryItem(name: "pageToken", value: pageToken))
    }

    let data: Data
    do {
      data = try await performAuthorizedRequest(
        account: account,
        path: "/gmail/v1/users/me/history",
        queryItems: queryItems
      )
    } catch MailError.serverError(404) {
      throw MailError.cursorExpired(scope: scope)
    }
    return try decode(GmailHistoryListResponse.self, from: data)
  }

  private func fetchInboxUnreadCount(account: Account) async throws -> Int? {
    let data = try await performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/labels/INBOX"
    )
    return try decode(GmailLabelResponse.self, from: data).messagesUnread
  }

  private func buildDeltaPage(
    account: Account,
    records: [GmailHistoryRecord],
    nextCursor: String,
    hasMore: Bool,
    inboxUnreadCount: Int?
  ) async throws -> SyncDeltaPage {
    var deletedIds = Set<String>()
    var changedIds = Set<String>()

    for record in records {
      for item in record.messagesAdded ?? [] {
        deletedIds.remove(item.message.id)
        changedIds.insert(item.message.id)
      }
      for item in record.labelsAdded ?? [] {
        if !deletedIds.contains(item.message.id) {
          changedIds.insert(item.message.id)
        }
      }
      for item in record.labelsRemoved ?? [] {
        if !deletedIds.contains(item.message.id) {
          changedIds.insert(item.message.id)
        }
      }
      for item in record.messagesDeleted ?? [] {
        changedIds.remove(item.message.id)
        deletedIds.insert(item.message.id)
      }
    }

    let (hydratedMessages, missingIds) = try await hydrateMessagesMetadataAllowing404(
      account: account,
      messageIds: Array(changedIds)
    )
    deletedIds.formUnion(missingIds)

    return SyncDeltaPage(
      upsertedMessages: hydratedMessages,
      upsertedAttachments: [],
      removedMessageIds: Array(deletedIds).sorted(),
      removedFromFolder: [],
      nextCursor: nextCursor,
      hasMore: hasMore,
      authoritativeInboxUnreadCount: inboxUnreadCount
    )
  }

  // MARK: - Thread Messages

  public func fetchThreadMessages(
    account: Account,
    threadId: String
  ) async throws -> (messages: [Message], attachments: [Attachment]) {
    let encodedThreadId = try encodeSegment(threadId)
    let data = try await performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/threads/\(encodedThreadId)",
      queryItems: [URLQueryItem(name: "format", value: "full")]
    )
    let thread = try decode(GmailThreadResponse.self, from: data)
    let gmailMessages = thread.messages ?? []

    var messages: [Message] = []
    var attachments: [Attachment] = []

    for gm in gmailMessages {
      let parsed = parseFullMessage(gm, accountId: account.id)
      messages.append(parsed.message)
      attachments.append(contentsOf: parsed.attachments)
    }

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

    let (addLabels, removeLabels) = labelsForMutation(request.op)
    var succeededIds: [String] = []
    var failed: [BatchMutationFailure] = []

    let chunks = stride(from: 0, to: request.messageIds.count, by: 1_000).map {
      Array(request.messageIds[$0..<min($0 + 1_000, request.messageIds.count)])
    }

    for chunk in chunks {
      let payload = GmailBatchModifyRequest(
        ids: chunk,
        addLabelIds: addLabels,
        removeLabelIds: removeLabels
      )
      let body = try JSONEncoder().encode(payload)

      do {
        _ = try await performAuthorizedRequest(
          account: account,
          method: "POST",
          path: "/gmail/v1/users/me/messages/batchModify",
          body: body
        )
        succeededIds.append(contentsOf: chunk)
      } catch MailError.serverError(400), MailError.serverError(404) {
        let fallback = try await fallbackIndividualModifies(
          account: account,
          messageIds: chunk,
          addLabels: addLabels,
          removeLabels: removeLabels
        )
        succeededIds.append(contentsOf: fallback.succeededIds)
        failed.append(contentsOf: fallback.failed)
      } catch MailError.invalidGrant {
        throw MailError.invalidGrant
      } catch MailError.cancelled {
        throw MailError.cancelled
      } catch let error as MailError {
        failed.append(contentsOf: chunk.map { BatchMutationFailure(messageId: $0, error: error) })
      }
    }

    return BatchMutationResult(succeededIds: succeededIds, failed: failed)
  }

  private func fallbackIndividualModifies(
    account: Account,
    messageIds: [String],
    addLabels: [String],
    removeLabels: [String]
  ) async throws -> BatchMutationResult {
    var succeededIds: [String] = []
    var failed: [BatchMutationFailure] = []
    let payload = GmailModifyRequest(
      addLabelIds: addLabels,
      removeLabelIds: removeLabels
    )
    let body = (try? JSONEncoder().encode(payload)) ?? Data()

    for messageId in messageIds {
      do {
        let encodedId = try encodeSegment(messageId)
        _ = try await performAuthorizedRequest(
          account: account,
          method: "POST",
          path: "/gmail/v1/users/me/messages/\(encodedId)/modify",
          body: body
        )
        succeededIds.append(messageId)
      } catch MailError.invalidGrant {
        throw MailError.invalidGrant
      } catch MailError.cancelled {
        throw MailError.cancelled
      } catch MailError.serverError(404) {
        // Per-message 404 means the message is already purged/absent on Gmail;
        // treat as terminal/succeeded so one purged ID never wedges the FIFO outbox.
        succeededIds.append(messageId)
      } catch let error as MailError {
        failed.append(BatchMutationFailure(messageId: messageId, error: error))
      } catch {
        failed.append(BatchMutationFailure(messageId: messageId, error: .networkUnavailable))
      }
    }

    return BatchMutationResult(succeededIds: succeededIds, failed: failed)
  }

  // MARK: - Aliases

  public func fetchAliases(account: Account) async throws -> [Alias] {
    let data = try await performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/settings/sendAs"
    )
    let response = try decode(GmailSendAsListResponse.self, from: data)
    let entries = response.sendAs ?? []

    return entries.compactMap { entry in
      let status = entry.verificationStatus?.lowercased()
      let isVerified = (status == nil && entry.isPrimary == true) || status == "accepted"
      guard isVerified else { return nil }
      return Alias(
        id: entry.sendAsEmail,
        accountId: account.id,
        address: entry.sendAsEmail,
        displayName: entry.displayName ?? "",
        isDefault: entry.isDefault ?? entry.isPrimary ?? false,
        sendSupported: true
      )
    }
  }

  // MARK: - Drafts & Sending

  public func fetchDrafts(account: Account) async throws -> [Draft] {
    let data = try await performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/drafts"
    )
    let listResponse = try decode(GmailDraftListResponse.self, from: data)
    let stubs = listResponse.drafts ?? []
    guard !stubs.isEmpty else { return [] }

    return try await withThrowingTaskGroup(of: Draft?.self) { group in
      var drafts: [Draft] = []
      var iterator = stubs.makeIterator()

      for _ in 0..<Self.maxConcurrentHydrations {
        if let stub = iterator.next() {
          group.addTask { try await self.fetchSingleDraft(account: account, draftId: stub.id) }
        }
      }

      while let draft = try await group.next() {
        if let draft {
          drafts.append(draft)
        }
        if let stub = iterator.next() {
          group.addTask { try await self.fetchSingleDraft(account: account, draftId: stub.id) }
        }
      }
      return drafts.sorted { $0.updatedAt > $1.updatedAt }
    }
  }

  public func saveDraft(
    account: Account,
    draft: Draft
  ) async throws -> DraftSaveResult {
    let attachments = try loadDraftAttachments(from: draft.attachmentFilePaths)
    let rawData = try buildMIMEData(account: account, draft: draft, attachments: attachments)

    let data: Data
    if rawData.count <= Self.fourMegabytes {
      let bodyPayload = GmailDraftWriteRequest(
        message: GmailDraftWriteMessage(
          raw: rawData.base64URLEncodedString(),
          threadId: draft.threadId
        )
      )
      let body = try JSONEncoder().encode(bodyPayload)
      if let serverDraftId = draft.serverDraftId {
        let encodedId = try encodeSegment(serverDraftId)
        data = try await performAuthorizedRequest(
          account: account,
          method: "PUT",
          path: "/gmail/v1/users/me/drafts/\(encodedId)",
          body: body,
          isSendOrDraftContext: true
        )
      } else {
        data = try await performAuthorizedRequest(
          account: account,
          method: "POST",
          path: "/gmail/v1/users/me/drafts",
          body: body,
          isSendOrDraftContext: true
        )
      }
    } else {
      let metadata = GmailDraftUploadMetadata(
        message: draft.threadId.map { GmailThreadMetadata(threadId: $0) }
      )
      let metadataJSON = try JSONEncoder().encode(metadata)
      let boundary = try randomMultipartBoundary()
      let multipartBody = buildMultipartRelatedBody(
        metadataJSON: metadataJSON,
        rfc822Data: rawData,
        boundary: boundary
      )

      if let serverDraftId = draft.serverDraftId {
        let encodedId = try encodeSegment(serverDraftId)
        data = try await performAuthorizedRequest(
          account: account,
          method: "PUT",
          path: "/upload/gmail/v1/users/me/drafts/\(encodedId)",
          queryItems: [URLQueryItem(name: "uploadType", value: "multipart")],
          contentType: "multipart/related; boundary=\"\(boundary)\"",
          body: multipartBody,
          isSendOrDraftContext: true
        )
      } else {
        data = try await performAuthorizedRequest(
          account: account,
          method: "POST",
          path: "/upload/gmail/v1/users/me/drafts",
          queryItems: [URLQueryItem(name: "uploadType", value: "multipart")],
          contentType: "multipart/related; boundary=\"\(boundary)\"",
          body: multipartBody,
          isSendOrDraftContext: true
        )
      }
    }

    let response = try decode(GmailDraftResponse.self, from: data)
    return DraftSaveResult(
      serverDraftId: response.id,
      draftVersion: draft.draftVersion + 1,
      updatedAt: Date()
    )
  }

  public func deleteDraft(
    account: Account,
    serverDraftId: String
  ) async throws {
    let encodedId = try encodeSegment(serverDraftId)
    do {
      _ = try await performAuthorizedRequest(
        account: account,
        method: "DELETE",
        path: "/gmail/v1/users/me/drafts/\(encodedId)"
      )
    } catch MailError.serverError(404) {
      return
    }
  }

  public func sendMessage(
    account: Account,
    draft: Draft
  ) async throws -> String {
    let attachments = try loadDraftAttachments(from: draft.attachmentFilePaths)
    let rawData = try buildMIMEData(account: account, draft: draft, attachments: attachments)

    let data: Data
    if rawData.count <= Self.fourMegabytes {
      let rawString = rawData.base64URLEncodedString()
      if let serverDraftId = draft.serverDraftId {
        let payload = GmailDraftSendRequest(
          id: serverDraftId,
          message: GmailDraftWriteMessage(
            raw: rawString,
            threadId: draft.threadId
          )
        )
        let body = try JSONEncoder().encode(payload)
        data = try await performAuthorizedRequest(
          account: account,
          method: "POST",
          path: "/gmail/v1/users/me/drafts/send",
          body: body,
          isSendOrDraftContext: true
        )
      } else {
        let payload = GmailDraftWriteMessage(
          raw: rawString,
          threadId: draft.threadId
        )
        let body = try JSONEncoder().encode(payload)
        data = try await performAuthorizedRequest(
          account: account,
          method: "POST",
          path: "/gmail/v1/users/me/messages/send",
          body: body,
          isSendOrDraftContext: true
        )
      }
    } else {
      let metadataJSON: Data
      if let threadId = draft.threadId {
        metadataJSON = try JSONEncoder().encode(GmailThreadMetadata(threadId: threadId))
      } else {
        metadataJSON = Data("{}".utf8)
      }
      let boundary = try randomMultipartBoundary()
      let multipartBody = buildMultipartRelatedBody(
        metadataJSON: metadataJSON,
        rfc822Data: rawData,
        boundary: boundary
      )
      data = try await performAuthorizedRequest(
        account: account,
        method: "POST",
        path: "/upload/gmail/v1/users/me/messages/send",
        queryItems: [URLQueryItem(name: "uploadType", value: "multipart")],
        contentType: "multipart/related; boundary=\"\(boundary)\"",
        body: multipartBody,
        isSendOrDraftContext: true
      )

      if let priorDraftId = draft.serverDraftId {
        try? await deleteDraft(account: account, serverDraftId: priorDraftId)
      }
    }

    let sentMessage = try decode(GmailMessageStub.self, from: data)
    return sentMessage.id
  }

  // MARK: - Search & Attachments

  public func searchMessages(
    account: Account,
    query: String,
    includeArchiveAndTrash: Bool
  ) async throws -> SearchResultPage {
    let trimmedQuery = query.trimmingCharacters(in: .whitespacesAndNewlines)
    let effectiveQuery: String
    if !includeArchiveAndTrash,
      trimmedQuery.range(
        of: #"(?:^|\s)(?:in|label):"#,
        options: [.regularExpression, .caseInsensitive]
      ) == nil
    {
      effectiveQuery = trimmedQuery.isEmpty ? "in:inbox" : "in:inbox \(trimmedQuery)"
    } else {
      effectiveQuery = query
    }

    var queryItems = [
      URLQueryItem(name: "q", value: effectiveQuery),
      URLQueryItem(name: "maxResults", value: "25"),
    ]
    if includeArchiveAndTrash {
      queryItems.append(URLQueryItem(name: "includeSpamTrash", value: "true"))
    }

    let data = try await performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/messages",
      queryItems: queryItems
    )
    let listResponse = try decode(GmailMessageListResponse.self, from: data)
    let ids = Array((listResponse.messages ?? []).prefix(25)).map(\.id)
    let messages = try await hydrateMessagesMetadata(account: account, messageIds: ids)
    let threads = ProviderHelpers.synthesizeThreadSummaries(from: messages, accountId: account.id)

    return SearchResultPage(
      threads: threads,
      messages: messages,
      nextPageToken: listResponse.nextPageToken
    )
  }

  public func downloadAttachment(
    account: Account,
    messageId: String,
    attachmentId: String
  ) async throws -> Data {
    let encodedMessageId = try encodeSegment(messageId)
    let encodedAttachmentId = try encodeSegment(attachmentId)
    let data = try await performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/messages/\(encodedMessageId)/attachments/\(encodedAttachmentId)"
    )
    let response = try decode(GmailAttachmentBodyResponse.self, from: data)
    guard let rawString = response.data, let decoded = Data(base64URLEncoded: rawString) else {
      throw MailError.decodingError("Invalid base64url attachment payload")
    }
    guard decoded.count <= Self.maxAttachmentBytes else {
      throw MailError.attachmentTooLarge
    }
    return decoded
  }

  // MARK: - Networking

  private func performAuthorizedRequest(
    account: Account,
    method: String = "GET",
    path: String,
    queryItems: [URLQueryItem] = [],
    contentType: String? = "application/json",
    body: Data? = nil,
    isSendOrDraftContext: Bool = false,
    hasRetriedAuth: Bool = false
  ) async throws -> Data {
    var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false)
    components?.percentEncodedPath = path
    if !queryItems.isEmpty {
      components?.queryItems = queryItems
    }
    guard let url = components?.url else {
      throw MailError.invalidURL(path)
    }

    let accessToken = try await tokenManager.validAccessToken(for: account)
    var request = URLRequest(url: url)
    request.httpMethod = method
    request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
    if let body {
      request.httpBody = body
      if let contentType {
        request.setValue(contentType, forHTTPHeaderField: "Content-Type")
      }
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
          path: path,
          queryItems: queryItems,
          contentType: contentType,
          body: body,
          isSendOrDraftContext: isSendOrDraftContext,
          hasRetriedAuth: true
        )
      }
      throw MailError.invalidGrant
    case 403:
      if isRateLimit403(data: data) {
        let retryAfter = httpResponse.value(forHTTPHeaderField: "Retry-After")
          .flatMap(TimeInterval.init)
        throw MailError.rateLimited(retryAfter: retryAfter)
      }
      if isSendOrDraftContext || isSendAsError(data: data) {
        throw MailError.sendAsDenied
      }
      throw MailError.serverError(403)
    case 429:
      let retryAfter = httpResponse.value(forHTTPHeaderField: "Retry-After")
        .flatMap(TimeInterval.init)
      throw MailError.rateLimited(retryAfter: retryAfter)
    default:
      throw MailError.serverError(httpResponse.statusCode)
    }
  }

  private func isRateLimit403(data: Data) -> Bool {
    if let envelope = try? JSONDecoder().decode(GmailErrorEnvelope.self, from: data),
      let reasons = envelope.error?.errors?.compactMap(\.reason),
      reasons.contains(where: { $0 == "rateLimitExceeded" || $0 == "userRateLimitExceeded" })
    {
      return true
    }
    guard let text = String(data: data, encoding: .utf8) else { return false }
    return text.contains("rateLimitExceeded") || text.contains("userRateLimitExceeded")
  }

  private func isSendAsError(data: Data) -> Bool {
    guard let text = String(data: data, encoding: .utf8)?.lowercased() else { return false }
    return text.contains("sendas") || text.contains("send-as") || text.contains("from header")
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

  // MARK: - Hydration Helpers

  private func hydrateThreadsMetadata(
    account: Account,
    threadIds: [String]
  ) async throws -> [Message] {
    guard !threadIds.isEmpty else { return [] }
    return try await withThrowingTaskGroup(of: [Message].self) { group in
      var allMessages: [Message] = []
      var iterator = threadIds.makeIterator()

      for _ in 0..<Self.maxConcurrentHydrations {
        if let tid = iterator.next() {
          group.addTask {
            do {
              return try await self.fetchThreadMetadata(account: account, threadId: tid)
            } catch MailError.serverError(404) {
              return []
            }
          }
        }
      }

      while let threadMessages = try await group.next() {
        allMessages.append(contentsOf: threadMessages)
        if let tid = iterator.next() {
          group.addTask {
            do {
              return try await self.fetchThreadMetadata(account: account, threadId: tid)
            } catch MailError.serverError(404) {
              return []
            }
          }
        }
      }
      return allMessages
    }
  }

  private func fetchThreadMetadata(account: Account, threadId: String) async throws -> [Message] {
    let encodedId = try encodeSegment(threadId)
    let data = try await performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/threads/\(encodedId)",
      queryItems: [
        URLQueryItem(name: "format", value: "metadata"),
        URLQueryItem(name: "metadataHeaders", value: "From"),
        URLQueryItem(name: "metadataHeaders", value: "To"),
        URLQueryItem(name: "metadataHeaders", value: "Cc"),
        URLQueryItem(name: "metadataHeaders", value: "Subject"),
        URLQueryItem(name: "metadataHeaders", value: "Date"),
        URLQueryItem(name: "metadataHeaders", value: "Message-ID"),
      ]
    )
    let thread = try decode(GmailThreadResponse.self, from: data)
    return (thread.messages ?? []).map { parseMetadataMessage($0, accountId: account.id) }
  }

  private func hydrateMessagesMetadata(
    account: Account,
    messageIds: [String]
  ) async throws -> [Message] {
    let (messages, _) = try await hydrateMessagesMetadataAllowing404(
      account: account,
      messageIds: messageIds
    )
    return messages
  }

  private func hydrateMessagesMetadataAllowing404(
    account: Account,
    messageIds: [String]
  ) async throws -> (messages: [Message], missingIds: [String]) {
    guard !messageIds.isEmpty else { return ([], []) }

    enum HydrationResult: Sendable {
      case message(Message)
      case missing(String)
    }

    return try await withThrowingTaskGroup(of: HydrationResult.self) { group in
      var messages: [Message] = []
      var missing: [String] = []
      var iterator = messageIds.makeIterator()

      func enqueue(_ mid: String) {
        group.addTask {
          do {
            let msg = try await self.fetchSingleMessageMetadata(account: account, messageId: mid)
            return .message(msg)
          } catch MailError.serverError(404) {
            return .missing(mid)
          }
        }
      }

      for _ in 0..<Self.maxConcurrentHydrations {
        if let mid = iterator.next() {
          enqueue(mid)
        }
      }

      while let result = try await group.next() {
        switch result {
        case .message(let msg):
          messages.append(msg)
        case .missing(let mid):
          missing.append(mid)
        }
        if let mid = iterator.next() {
          enqueue(mid)
        }
      }

      return (messages, missing)
    }
  }

  private func fetchSingleMessageMetadata(
    account: Account,
    messageId: String
  ) async throws -> Message {
    let encodedId = try encodeSegment(messageId)
    let data = try await performAuthorizedRequest(
      account: account,
      path: "/gmail/v1/users/me/messages/\(encodedId)",
      queryItems: [
        URLQueryItem(name: "format", value: "metadata"),
        URLQueryItem(name: "metadataHeaders", value: "From"),
        URLQueryItem(name: "metadataHeaders", value: "To"),
        URLQueryItem(name: "metadataHeaders", value: "Cc"),
        URLQueryItem(name: "metadataHeaders", value: "Subject"),
        URLQueryItem(name: "metadataHeaders", value: "Date"),
        URLQueryItem(name: "metadataHeaders", value: "Message-ID"),
      ]
    )
    let msg = try decode(GmailMessageResponse.self, from: data)
    return parseMetadataMessage(msg, accountId: account.id)
  }

  private func fetchSingleDraft(account: Account, draftId: String) async throws -> Draft? {
    let encodedId = try encodeSegment(draftId)
    let data: Data
    do {
      data = try await performAuthorizedRequest(
        account: account,
        path: "/gmail/v1/users/me/drafts/\(encodedId)",
        queryItems: [URLQueryItem(name: "format", value: "full")]
      )
    } catch MailError.serverError(404) {
      return nil
    }
    let response = try decode(GmailDraftResponse.self, from: data)
    guard let gm = response.message else { return nil }

    let headers = headerDictionary(from: gm.payload?.headers)
    let fromParsed = Self.parseSingleAddress(headers["from"] ?? account.email)
    let toAddrs = Self.parseAddressList(headers["to"] ?? "")
    let ccAddrs = Self.parseAddressList(headers["cc"] ?? "")
    let bccAddrs = Self.parseAddressList(headers["bcc"] ?? "")
    let parsedBodies = extractBodiesAndAttachments(
      payload: gm.payload,
      accountId: account.id,
      messageId: gm.id
    )
    let body = parsedBodies.htmlBody ?? parsedBodies.plainBody ?? ""
    let date = Self.parseDate(internalDateMs: gm.internalDate, headerDate: headers["date"])

    return Draft(
      serverDraftId: response.id,
      draftVersion: 1,
      sendState: .editing,
      accountId: account.id,
      threadId: gm.threadId,
      replyToMessageId: nil,
      inReplyTo: headers["in-reply-to"],
      references: headers["references"],
      composeAction: .new,
      fromAddress: fromParsed.address.isEmpty ? account.email : fromParsed.address,
      to: toAddrs,
      cc: ccAddrs,
      bcc: bccAddrs,
      subject: headers["subject"] ?? "",
      htmlBody: body,
      attachmentFilePaths: [],
      updatedAt: date
    )
  }

  // MARK: - Parsing Helpers

  private func parseMetadataMessage(_ gm: GmailMessageResponse, accountId: UUID) -> Message {
    let headers = headerDictionary(from: gm.payload?.headers)
    let fromParsed = Self.parseSingleAddress(headers["from"] ?? "")
    let toAddrs = Self.parseAddressList(headers["to"] ?? "")
    let ccAddrs = Self.parseAddressList(headers["cc"] ?? "")
    let labels = Set(gm.labelIds ?? [])
    let folderFlags = folderFlags(from: labels)
    let isRead = !labels.contains("UNREAD")
    let isDraft = labels.contains("DRAFT")
    let date = Self.parseDate(internalDateMs: gm.internalDate, headerDate: headers["date"])
    let hasAtt = hasAttachmentParts(gm.payload)

    return Message(
      accountId: accountId,
      messageId: gm.id,
      threadId: gm.threadId ?? gm.id,
      internetMessageId: headers["message-id"],
      fromAddress: fromParsed.address,
      fromName: fromParsed.name,
      toAddresses: toAddrs,
      ccAddresses: ccAddrs,
      date: date,
      isRead: isRead,
      folderFlags: folderFlags,
      isDraft: isDraft,
      subject: headers["subject"] ?? "",
      snippet: gm.snippet ?? "",
      bodyText: "",
      bodyFilePath: nil,
      hasAttachments: hasAtt
    )
  }

  private func parseFullMessage(
    _ gm: GmailMessageResponse,
    accountId: UUID
  ) -> (message: Message, attachments: [Attachment]) {
    var msg = parseMetadataMessage(gm, accountId: accountId)
    let extracted = extractBodiesAndAttachments(
      payload: gm.payload,
      accountId: accountId,
      messageId: gm.id
    )
    msg.bodyText = extracted.htmlBody ?? extracted.plainBody ?? ""
    let hasAttachments = msg.hasAttachments || !extracted.attachments.isEmpty
    let finalMsg = Message(
      accountId: msg.accountId,
      messageId: msg.messageId,
      threadId: msg.threadId,
      internetMessageId: msg.internetMessageId,
      fromAddress: msg.fromAddress,
      fromName: msg.fromName,
      toAddresses: msg.toAddresses,
      ccAddresses: msg.ccAddresses,
      date: msg.date,
      isRead: msg.isRead,
      folderFlags: msg.folderFlags,
      isDraft: msg.isDraft,
      subject: msg.subject,
      snippet: msg.snippet,
      bodyText: msg.bodyText,
      bodyFilePath: msg.bodyFilePath,
      hasAttachments: hasAttachments
    )
    return (finalMsg, extracted.attachments)
  }

  private struct ExtractedMIMEContent {
    var plainBody: String?
    var htmlBody: String?
    var attachments: [Attachment] = []
  }

  private func extractBodiesAndAttachments(
    payload: GmailMessagePart?,
    accountId: UUID,
    messageId: String
  ) -> ExtractedMIMEContent {
    var result = ExtractedMIMEContent()
    guard let payload else { return result }

    func visit(_ part: GmailMessagePart) {
      let mime = (part.mimeType ?? "").lowercased()
      let headers = headerDictionary(from: part.headers)
      let disposition = (headers["content-disposition"] ?? "").lowercased()
      let contentId = headers["content-id"]?
        .trimmingCharacters(in: CharacterSet(charactersIn: "<> \t"))
      let filename = part.filename ?? ""

      let isAttachment =
        !filename.isEmpty
        || part.body?.attachmentId != nil
        || disposition.hasPrefix("attachment")
        || (disposition.hasPrefix("inline") && contentId != nil)

      if isAttachment, !mime.hasPrefix("multipart/") {
        let inlinePayload: Data?
        if part.body?.attachmentId == nil,
          let rawData = part.body?.data,
          !rawData.isEmpty
        {
          inlinePayload = Data(base64URLEncoded: rawData)
        } else {
          inlinePayload = nil
        }
        let attachmentId =
          part.body?.attachmentId
          ?? contentId
          ?? "inline-\(messageId)-\(result.attachments.count)"
        let resolvedName = filename.isEmpty ? (contentId ?? "attachment") : filename
        let isInline =
          disposition.hasPrefix("inline")
          || (contentId != nil && !disposition.hasPrefix("attachment"))
        result.attachments.append(
          Attachment(
            id: attachmentId,
            accountId: accountId,
            messageId: messageId,
            contentId: contentId,
            filename: resolvedName,
            mimeType: mime.isEmpty ? "application/octet-stream" : mime,
            sizeBytes: part.body?.size ?? inlinePayload?.count ?? 0,
            isInline: isInline,
            inlineData: inlinePayload
          )
        )
      } else if mime == "text/html", let encoded = part.body?.data,
        let decoded = Data(base64URLEncoded: encoded)
      {
        if result.htmlBody == nil {
          result.htmlBody = Self.decodeTextData(decoded)
        }
      } else if mime == "text/plain", let encoded = part.body?.data,
        let decoded = Data(base64URLEncoded: encoded)
      {
        if result.plainBody == nil {
          result.plainBody = Self.decodeTextData(decoded)
        }
      }

      for child in part.parts ?? [] {
        visit(child)
      }
    }

    visit(payload)
    return result
  }

  private func hasAttachmentParts(_ payload: GmailMessagePart?) -> Bool {
    guard let payload else { return false }
    if let filename = payload.filename, !filename.isEmpty {
      return true
    }
    if payload.body?.attachmentId != nil {
      return true
    }
    return (payload.parts ?? []).contains(where: hasAttachmentParts)
  }

  private func folderFlags(from labels: Set<String>) -> FolderFlags {
    var flags: FolderFlags = []
    if labels.contains("INBOX") { flags.insert(.inbox) }
    if labels.contains("TRASH") { flags.insert(.trash) }
    if labels.contains("SENT") { flags.insert(.sent) }
    if labels.contains("DRAFT") { flags.insert(.draft) }
    if !labels.contains("INBOX")
      && !labels.contains("TRASH")
      && !labels.contains("SPAM")
      && !labels.contains("SENT")
      && !labels.contains("DRAFT")
    {
      flags.insert(.archive)
    }
    return flags
  }

  private func labelsForMutation(_ op: MutationOp) -> (add: [String], remove: [String]) {
    switch op {
    case .archive:
      return ([], ["INBOX", "TRASH"])
    case .delete:
      return (["TRASH"], ["INBOX"])
    case .moveToInbox:
      return (["INBOX"], ["TRASH"])
    case .markRead:
      return ([], ["UNREAD"])
    case .markUnread:
      return (["UNREAD"], [])
    case .sendDraft, .deleteDraft:
      return ([], [])
    }
  }

  private func headerDictionary(from headers: [GmailHeader]?) -> [String: String] {
    var dict: [String: String] = [:]
    for header in headers ?? [] {
      let key = header.name.lowercased()
      if dict[key] == nil {
        dict[key] = header.value
      }
    }
    return dict
  }

  private func loadDraftAttachments(from paths: [String]) throws -> [MIMEAttachment] {
    var totalBytes = 0
    return try paths.map { path in
      let entry = try ProviderHelpers.loadLocalAttachment(at: path)
      totalBytes += entry.data.count
      guard totalBytes <= Self.maxAttachmentBytes else {
        throw MailError.attachmentTooLarge
      }
      return MIMEAttachment(
        filename: entry.filename,
        mimeType: "application/octet-stream",
        data: entry.data
      )
    }
  }

  private static func decodeTextData(_ data: Data) -> String {
    if let utf8 = String(data: data, encoding: .utf8) {
      return utf8
    }
    if let cp1252 = String(data: data, encoding: .windowsCP1252) {
      return cp1252
    }
    if let latin1 = String(data: data, encoding: .isoLatin1) {
      return latin1
    }
    return String(decoding: data, as: UTF8.self)
  }

  private func buildMIMEData(
    account: Account,
    draft: Draft,
    attachments: [MIMEAttachment]
  ) throws -> Data {
    let fromAddr = draft.fromAddress.isEmpty ? account.email : draft.fromAddress
    let displayName =
      fromAddr.caseInsensitiveCompare(account.email) == .orderedSame
      ? account.displayName
      : nil
    let updatedDraft = Draft(
      localDraftId: draft.localDraftId,
      serverDraftId: draft.serverDraftId,
      draftVersion: draft.draftVersion,
      sendState: draft.sendState,
      accountId: draft.accountId,
      threadId: draft.threadId,
      replyToMessageId: draft.replyToMessageId,
      inReplyTo: draft.inReplyTo,
      references: draft.references,
      composeAction: draft.composeAction,
      fromAddress: fromAddr,
      to: draft.to,
      cc: draft.cc,
      bcc: draft.bcc,
      subject: draft.subject,
      htmlBody: draft.htmlBody,
      attachmentFilePaths: draft.attachmentFilePaths,
      updatedAt: draft.updatedAt
    )
    do {
      return try MIMEBuilder.buildRawData(
        from: updatedDraft,
        fromDisplayName: displayName,
        attachments: attachments
      )
    } catch MIMEError.attachmentTooLarge {
      throw MailError.attachmentTooLarge
    } catch {
      logger.error("MIME build failed for account \(account.id.uuidString)")
      throw MailError.decodingError("MIME encoding failed")
    }
  }

  private func buildMultipartRelatedBody(
    metadataJSON: Data,
    rfc822Data: Data,
    boundary: String
  ) -> Data {
    var body = Data()
    body.append(Data("--\(boundary)\r\n".utf8))
    body.append(Data("Content-Type: application/json; charset=UTF-8\r\n\r\n".utf8))
    body.append(metadataJSON)
    body.append(Data("\r\n--\(boundary)\r\n".utf8))
    body.append(Data("Content-Type: message/rfc822\r\n\r\n".utf8))
    body.append(rfc822Data)
    body.append(Data("\r\n--\(boundary)--\r\n".utf8))
    return body
  }

  private func randomMultipartBoundary() throws -> String {
    var bytes = [UInt8](repeating: 0, count: 16)
    let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    guard status == errSecSuccess else {
      throw MailError.serverError(500)
    }
    return "rook_upload_" + bytes.map { String(format: "%02x", $0) }.joined()
  }

  static func parseSingleAddress(_ raw: String) -> (name: String, address: String) {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if let ltIndex = trimmed.lastIndex(of: "<"),
      let gtIndex = trimmed.lastIndex(of: ">"),
      ltIndex < gtIndex
    {
      let name = String(trimmed[..<ltIndex])
        .trimmingCharacters(in: .whitespacesAndNewlines)
        .trimmingCharacters(in: CharacterSet(charactersIn: "\""))
      let addr = String(trimmed[trimmed.index(after: ltIndex)..<gtIndex])
        .trimmingCharacters(in: .whitespacesAndNewlines)
      return (name, addr)
    }
    return ("", trimmed)
  }

  static func parseAddressList(_ raw: String) -> [String] {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return [] }

    var parts: [String] = []
    var current = ""
    var inQuotes = false
    var angleDepth = 0
    var escaped = false

    for ch in trimmed {
      if escaped {
        current.append(ch)
        escaped = false
        continue
      }
      if ch == "\\" && inQuotes {
        current.append(ch)
        escaped = true
        continue
      }
      if ch == "\"" {
        inQuotes.toggle()
        current.append(ch)
        continue
      }
      if !inQuotes {
        if ch == "<" {
          angleDepth += 1
        } else if ch == ">" && angleDepth > 0 {
          angleDepth -= 1
        } else if ch == "," && angleDepth == 0 {
          parts.append(current)
          current = ""
          continue
        }
      }
      current.append(ch)
    }
    if !current.isEmpty {
      parts.append(current)
    }

    return
      parts
      .map { parseSingleAddress($0).address }
      .filter { !$0.isEmpty }
  }

  static func parseDate(internalDateMs: String?, headerDate: String?) -> Date {
    if let internalDateMs, let ms = Double(internalDateMs) {
      return Date(timeIntervalSince1970: ms / 1000.0)
    }
    if let headerDate {
      let formatter = DateFormatter()
      formatter.locale = Locale(identifier: "en_US_POSIX")
      for format in [
        "EEE, dd MMM yyyy HH:mm:ss Z",
        "dd MMM yyyy HH:mm:ss Z",
        "EEE, d MMM yyyy HH:mm:ss Z",
      ] {
        formatter.dateFormat = format
        if let parsed = formatter.date(from: headerDate) {
          return parsed
        }
      }
    }
    return Date(timeIntervalSince1970: 0)
  }
}

// MARK: - Gmail Wire Models

private struct GmailThreadListResponse: Decodable {
  let threads: [GmailThreadStub]?
  let nextPageToken: String?
}

private struct GmailThreadStub: Decodable {
  let id: String
}

private struct GmailThreadResponse: Decodable {
  let id: String
  let messages: [GmailMessageResponse]?
}

private struct GmailMessageListResponse: Decodable {
  let messages: [GmailMessageStub]?
  let nextPageToken: String?
}

private struct GmailMessageStub: Decodable {
  let id: String
  let threadId: String?
}

private struct GmailMessageResponse: Decodable {
  let id: String
  let threadId: String?
  let labelIds: [String]?
  let snippet: String?
  let internalDate: String?
  let payload: GmailMessagePart?
}

private struct GmailMessagePart: Decodable {
  let mimeType: String?
  let filename: String?
  let headers: [GmailHeader]?
  let body: GmailMessagePartBody?
  let parts: [GmailMessagePart]?
}

private struct GmailHeader: Decodable {
  let name: String
  let value: String
}

private struct GmailMessagePartBody: Decodable {
  let attachmentId: String?
  let size: Int?
  let data: String?
}

private struct GmailLabelResponse: Decodable {
  let id: String
  let messagesUnread: Int?
}

private struct GmailProfileResponse: Decodable {
  let emailAddress: String?
  let historyId: String
}

private struct GmailHistoryListResponse: Decodable {
  let history: [GmailHistoryRecord]?
  let nextPageToken: String?
  let historyId: String?
}

private struct GmailHistoryRecord: Decodable {
  let id: String?
  let messagesAdded: [GmailHistoryMessageItem]?
  let messagesDeleted: [GmailHistoryMessageItem]?
  let labelsAdded: [GmailHistoryLabelItem]?
  let labelsRemoved: [GmailHistoryLabelItem]?
}

private struct GmailHistoryMessageItem: Decodable {
  let message: GmailMessageStub
}

private struct GmailHistoryLabelItem: Decodable {
  let message: GmailMessageStub
}

private struct GmailBatchModifyRequest: Encodable {
  let ids: [String]
  let addLabelIds: [String]
  let removeLabelIds: [String]
}

private struct GmailModifyRequest: Encodable {
  let addLabelIds: [String]
  let removeLabelIds: [String]
}

private struct GmailSendAsListResponse: Decodable {
  let sendAs: [GmailSendAsEntry]?
}

private struct GmailSendAsEntry: Decodable {
  let sendAsEmail: String
  let displayName: String?
  let isDefault: Bool?
  let isPrimary: Bool?
  let verificationStatus: String?
}

private struct GmailDraftListResponse: Decodable {
  let drafts: [GmailDraftStub]?
}

private struct GmailDraftStub: Decodable {
  let id: String
}

private struct GmailDraftResponse: Decodable {
  let id: String
  let message: GmailMessageResponse?
}

private struct GmailDraftWriteRequest: Encodable {
  let message: GmailDraftWriteMessage
}

private struct GmailDraftWriteMessage: Encodable {
  let raw: String
  let threadId: String?
}

private struct GmailDraftSendRequest: Encodable {
  let id: String
  let message: GmailDraftWriteMessage
}

private struct GmailThreadMetadata: Encodable {
  let threadId: String
}

private struct GmailDraftUploadMetadata: Encodable {
  let message: GmailThreadMetadata?
}

private struct GmailAttachmentBodyResponse: Decodable {
  let size: Int?
  let data: String?
}

private struct GmailErrorEnvelope: Decodable {
  let error: GmailErrorBody?
}

private struct GmailErrorBody: Decodable {
  let errors: [GmailErrorDetail]?
}

private struct GmailErrorDetail: Decodable {
  let reason: String?
}
