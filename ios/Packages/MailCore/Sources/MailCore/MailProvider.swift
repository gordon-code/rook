import Foundation

public enum MailError: Error, LocalizedError, Sendable, Hashable {
  case invalidGrant
  /// The provider refused the client ID at sign-in. A refused refresh is `.invalidGrant` instead.
  case signInIDRefused(MailProviderKind)
  case adminPolicyEnforced
  case cursorExpired(scope: String)
  case rateLimited(retryAfter: TimeInterval?)
  case networkUnavailable
  case sendAsDenied
  case serverError(Int)
  case decodingError(String)
  case invalidURL(String)
  case attachmentTooLarge
  case cancelled

  public var errorDescription: String? {
    switch self {
    case .invalidGrant:
      return "Your sign-in session expired or was revoked. Please re-authenticate your account."
    case .signInIDRefused(let provider):
      let name =
        switch provider {
        case .gmail: "Google"
        case .graph: "Microsoft"
        }
      return "\(name) doesn't accept this sign-in ID. Choose another one."
    case .adminPolicyEnforced:
      return
        "Your Google Workspace administrator blocked access (admin_policy_enforced). Allowlist both the Rook iOS and Rook Push Relay OAuth Client IDs in Google Workspace Admin Console under Security > Access and data control > API controls > App access control."
    case .cursorExpired(let scope):
      return "Sync cursor expired for \(scope). A full resync is required."
    case .rateLimited(let retryAfter):
      if let retryAfter, retryAfter > 0 {
        return "Rate limited by mail provider. Try again in \(Int(ceil(retryAfter))) seconds."
      }
      return "Rate limited by mail provider. Please try again shortly."
    case .networkUnavailable:
      return "Network connection is unavailable. Changes will retry when online."
    case .sendAsDenied:
      return "Sending from this alias is not permitted by your mail provider."
    case .serverError(let statusCode):
      return "The mail server returned an error (HTTP \(statusCode))."
    case .decodingError(let detail):
      return "Unable to read server response: \(detail)"
    case .invalidURL(let urlString):
      return "Invalid server URL: \(urlString)"
    case .attachmentTooLarge:
      return "Attachment exceeds the 25 MB size limit."
    case .cancelled:
      return "The operation was cancelled."
    }
  }

  public var isRetryable: Bool {
    switch self {
    case .rateLimited, .networkUnavailable:
      return true
    case .serverError(let statusCode):
      return statusCode >= 500 || statusCode == 408 || statusCode == 424 || statusCode == 429
    case .invalidGrant,
      .signInIDRefused,
      .adminPolicyEnforced,
      .cursorExpired,
      .sendAsDenied,
      .decodingError,
      .invalidURL,
      .attachmentTooLarge,
      .cancelled:
      return false
    }
  }
}

public struct InitialSyncResult: Sendable, Hashable {
  public let messages: [Message]
  public let attachments: [Attachment]
  public let cursors: [SyncCursor]
  public let inboxUnreadCount: Int?

  public init(
    messages: [Message],
    attachments: [Attachment],
    cursors: [SyncCursor],
    inboxUnreadCount: Int?
  ) {
    self.messages = messages
    self.attachments = attachments
    self.cursors = cursors
    self.inboxUnreadCount = inboxUnreadCount
  }
}

public struct FolderRemoval: Sendable, Hashable {
  public let messageId: String
  public let folder: FolderFlags

  public init(
    messageId: String,
    folder: FolderFlags
  ) {
    self.messageId = messageId
    self.folder = folder
  }
}

public struct SyncDeltaPage: Sendable, Hashable {
  public let upsertedMessages: [Message]
  public let upsertedAttachments: [Attachment]
  public let removedMessageIds: [String]
  public let removedFromFolder: [FolderRemoval]
  public let nextCursor: String
  public let hasMore: Bool
  public let authoritativeInboxUnreadCount: Int?

  public init(
    upsertedMessages: [Message],
    upsertedAttachments: [Attachment],
    removedMessageIds: [String],
    removedFromFolder: [FolderRemoval] = [],
    nextCursor: String,
    hasMore: Bool,
    authoritativeInboxUnreadCount: Int? = nil
  ) {
    self.upsertedMessages = upsertedMessages
    self.upsertedAttachments = upsertedAttachments
    self.removedMessageIds = removedMessageIds
    self.removedFromFolder = removedFromFolder
    self.nextCursor = nextCursor
    self.hasMore = hasMore
    self.authoritativeInboxUnreadCount = authoritativeInboxUnreadCount
  }
}

public struct FolderBackfillPage: Sendable, Hashable {
  public let messages: [Message]
  public let attachments: [Attachment]
  public let nextCursor: String?
  public let hasMore: Bool

  public init(
    messages: [Message],
    attachments: [Attachment],
    nextCursor: String?,
    hasMore: Bool
  ) {
    self.messages = messages
    self.attachments = attachments
    self.nextCursor = nextCursor
    self.hasMore = hasMore
  }
}

public struct BatchMutationRequest: Sendable, Hashable {
  public let accountId: UUID
  public let op: MutationOp
  public let messageIds: [String]

  public init(
    accountId: UUID,
    op: MutationOp,
    messageIds: [String]
  ) {
    self.accountId = accountId
    self.op = op
    self.messageIds = messageIds
  }
}

public struct BatchMutationFailure: Sendable, Hashable {
  public let messageId: String
  public let error: MailError

  public init(
    messageId: String,
    error: MailError
  ) {
    self.messageId = messageId
    self.error = error
  }
}

public struct BatchMutationResult: Sendable, Hashable {
  public let succeededIds: [String]
  public let failed: [BatchMutationFailure]

  public init(
    succeededIds: [String],
    failed: [BatchMutationFailure]
  ) {
    self.succeededIds = succeededIds
    self.failed = failed
  }
}

public struct SearchResultPage: Sendable, Hashable {
  public let threads: [ThreadSummary]
  public let messages: [Message]
  public let nextPageToken: String?

  public init(
    threads: [ThreadSummary],
    messages: [Message],
    nextPageToken: String?
  ) {
    self.threads = threads
    self.messages = messages
    self.nextPageToken = nextPageToken
  }
}

public struct DraftSaveResult: Sendable, Hashable {
  public let serverDraftId: String
  public let draftVersion: Int
  public let updatedAt: Date

  public init(
    serverDraftId: String,
    draftVersion: Int,
    updatedAt: Date
  ) {
    self.serverDraftId = serverDraftId
    self.draftVersion = draftVersion
    self.updatedAt = updatedAt
  }
}

public protocol MailProvider: Sendable {
  var kind: MailProviderKind { get }

  func fetchInitialSync(account: Account) async throws -> InitialSyncResult

  func fetchDelta(
    account: Account,
    scope: String,
    cursor: String
  ) async throws -> SyncDeltaPage

  /// Like `fetchDelta`, but returns as soon as there is a page whose cursor can be stored, so that
  /// work with little time keeps what it already has.
  func fetchDeltaPage(
    account: Account,
    scope: String,
    cursor: String
  ) async throws -> SyncDeltaPage

  func fetchFolderBackfill(
    account: Account,
    folder: FolderFlags,
    cursor: String?
  ) async throws -> FolderBackfillPage

  func fetchThreadMessages(
    account: Account,
    threadId: String
  ) async throws -> (messages: [Message], attachments: [Attachment])

  func applyBatchMutations(
    account: Account,
    request: BatchMutationRequest
  ) async throws -> BatchMutationResult

  func fetchAliases(account: Account) async throws -> [Alias]

  func fetchDrafts(account: Account) async throws -> [Draft]

  func saveDraft(
    account: Account,
    draft: Draft
  ) async throws -> DraftSaveResult

  func deleteDraft(
    account: Account,
    serverDraftId: String
  ) async throws

  func sendMessage(
    account: Account,
    draft: Draft
  ) async throws -> String

  func searchMessages(
    account: Account,
    query: String,
    includeArchiveAndTrash: Bool
  ) async throws -> SearchResultPage

  func downloadAttachment(
    account: Account,
    messageId: String,
    attachmentId: String
  ) async throws -> Data
}

extension MailProvider {
  public func fetchDeltaPage(
    account: Account,
    scope: String,
    cursor: String
  ) async throws -> SyncDeltaPage {
    try await fetchDelta(account: account, scope: scope, cursor: cursor)
  }
}
