import CryptoKit
import Foundation

public enum MailProviderKind: String, Codable, Hashable, Sendable, CaseIterable {
  case gmail = "gmail"
  case graph = "graph"
}

public struct FolderFlags: OptionSet, Codable, Hashable, Sendable {
  public let rawValue: Int

  public init(rawValue: Int) {
    self.rawValue = rawValue
  }

  public static let inbox = FolderFlags(rawValue: 1 << 0)
  public static let archive = FolderFlags(rawValue: 1 << 1)
  public static let trash = FolderFlags(rawValue: 1 << 2)
  public static let sent = FolderFlags(rawValue: 1 << 3)
  public static let draft = FolderFlags(rawValue: 1 << 4)
}

public struct Account: Codable, Hashable, Sendable, Identifiable {
  public let id: UUID
  public let provider: MailProviderKind
  public let providerSubject: String
  public let email: String
  public let displayName: String
  public var authState: AuthState
  public var pushAuthState: PushAuthState
  public var inboxUnreadCount: Int
  public let createdAt: Date

  public init(
    id: UUID = UUID(),
    provider: MailProviderKind,
    providerSubject: String,
    email: String,
    displayName: String,
    authState: AuthState = .active,
    pushAuthState: PushAuthState = .disabled,
    inboxUnreadCount: Int = 0,
    createdAt: Date = Date()
  ) {
    self.id = id
    self.provider = provider
    self.providerSubject = providerSubject
    self.email = email
    self.displayName = displayName
    self.authState = authState
    self.pushAuthState = pushAuthState
    self.inboxUnreadCount = inboxUnreadCount
    self.createdAt = createdAt
  }

  public var accountHash: String {
    Self.computeAccountHash(
      provider: provider,
      providerSubject: providerSubject
    )
  }

  public static func computeAccountHash(
    provider: MailProviderKind,
    providerSubject: String
  ) -> String {
    let input = "\(provider.rawValue)|\(providerSubject)"
    return String(input.sha256Hex().prefix(16))
  }
}

public struct SyncCursor: Codable, Hashable, Sendable {
  public let accountId: UUID
  public let scope: String
  public var cursor: String
  public var updatedAt: Date

  public init(
    accountId: UUID,
    scope: String,
    cursor: String,
    updatedAt: Date = Date()
  ) {
    self.accountId = accountId
    self.scope = scope
    self.cursor = cursor
    self.updatedAt = updatedAt
  }
}

public struct Alias: Codable, Hashable, Sendable, Identifiable {
  public let id: String
  public let accountId: UUID
  public let address: String
  public let displayName: String
  public let isDefault: Bool
  public let sendSupported: Bool

  public init(
    id: String,
    accountId: UUID,
    address: String,
    displayName: String,
    isDefault: Bool,
    sendSupported: Bool
  ) {
    self.id = id
    self.accountId = accountId
    self.address = address
    self.displayName = displayName
    self.isDefault = isDefault
    self.sendSupported = sendSupported
  }
}

public struct ThreadRowID: Codable, Hashable, Sendable {
  public let accountId: UUID
  public let threadId: String

  public init(
    accountId: UUID,
    threadId: String
  ) {
    self.accountId = accountId
    self.threadId = threadId
  }
}

public struct SenderInfo: Codable, Hashable, Sendable {
  public let name: String
  public let address: String

  public init(
    name: String,
    address: String
  ) {
    self.name = name
    self.address = address
  }
}

public struct ThreadSummary: Codable, Hashable, Sendable, Identifiable {
  public let accountId: UUID
  public let threadId: String
  public let subject: String
  public let snippet: String
  public let lastMessageDate: Date
  public let sendersJson: String
  public let sortSender: String
  public let unreadCount: Int
  public let messageCount: Int
  public let folderFlags: FolderFlags
  public let hasAttachments: Bool

  public var id: ThreadRowID {
    ThreadRowID(
      accountId: accountId,
      threadId: threadId
    )
  }

  public init(
    accountId: UUID,
    threadId: String,
    subject: String,
    snippet: String,
    lastMessageDate: Date,
    sendersJson: String,
    sortSender: String,
    unreadCount: Int,
    messageCount: Int,
    folderFlags: FolderFlags,
    hasAttachments: Bool
  ) {
    self.accountId = accountId
    self.threadId = threadId
    self.subject = subject
    self.snippet = snippet
    self.lastMessageDate = lastMessageDate
    self.sendersJson = sendersJson
    self.sortSender = sortSender
    self.unreadCount = unreadCount
    self.messageCount = messageCount
    self.folderFlags = folderFlags
    self.hasAttachments = hasAttachments
  }

  public static func compare(
    _ lhs: ThreadSummary,
    _ rhs: ThreadSummary,
    order: SortOrder
  ) -> Bool {
    switch order {
    case .newest:
      if lhs.lastMessageDate != rhs.lastMessageDate {
        return lhs.lastMessageDate > rhs.lastMessageDate
      }
    case .oldest:
      if lhs.lastMessageDate != rhs.lastMessageDate {
        return lhs.lastMessageDate < rhs.lastMessageDate
      }
    case .unreadFirst:
      let lhsUnread = lhs.unreadCount > 0
      let rhsUnread = rhs.unreadCount > 0
      if lhsUnread != rhsUnread {
        return lhsUnread
      }
      if lhs.lastMessageDate != rhs.lastMessageDate {
        return lhs.lastMessageDate > rhs.lastMessageDate
      }
    case .sender:
      let cmp = lhs.sortSender.localizedCaseInsensitiveCompare(rhs.sortSender)
      if cmp != .orderedSame {
        return cmp == .orderedAscending
      }
      if lhs.lastMessageDate != rhs.lastMessageDate {
        return lhs.lastMessageDate > rhs.lastMessageDate
      }
    }
    if lhs.accountId != rhs.accountId {
      return lhs.accountId.uuidString < rhs.accountId.uuidString
    }
    return lhs.threadId < rhs.threadId
  }
}

extension Array where Element == ThreadSummary {
  public func sorted(by order: SortOrder) -> [ThreadSummary] {
    sorted { ThreadSummary.compare($0, $1, order: order) }
  }
}

public struct Message: Codable, Hashable, Sendable {
  public let accountId: UUID
  public let messageId: String
  public let threadId: String
  public let internetMessageId: String?
  public let fromAddress: String
  public let fromName: String
  public let toAddresses: [String]
  public let ccAddresses: [String]
  public let date: Date
  public var isRead: Bool
  public var folderFlags: FolderFlags
  public let isDraft: Bool
  public let subject: String
  public let snippet: String
  public var bodyText: String
  public var bodyFilePath: String?
  public let hasAttachments: Bool

  public init(
    accountId: UUID,
    messageId: String,
    threadId: String,
    internetMessageId: String? = nil,
    fromAddress: String,
    fromName: String,
    toAddresses: [String],
    ccAddresses: [String] = [],
    date: Date,
    isRead: Bool,
    folderFlags: FolderFlags,
    isDraft: Bool = false,
    subject: String,
    snippet: String,
    bodyText: String = "",
    bodyFilePath: String? = nil,
    hasAttachments: Bool = false
  ) {
    self.accountId = accountId
    self.messageId = messageId
    self.threadId = threadId
    self.internetMessageId = internetMessageId
    self.fromAddress = fromAddress
    self.fromName = fromName
    self.toAddresses = toAddresses
    self.ccAddresses = ccAddresses
    self.date = date
    self.isRead = isRead
    self.folderFlags = folderFlags
    self.isDraft = isDraft
    self.subject = subject
    self.snippet = snippet
    self.bodyText = bodyText
    self.bodyFilePath = bodyFilePath
    self.hasAttachments = hasAttachments
  }
}

public struct Attachment: Codable, Hashable, Sendable, Identifiable {
  public let id: String
  public let accountId: UUID
  public let messageId: String
  public let contentId: String?
  public let filename: String
  public let mimeType: String
  public let sizeBytes: Int
  public let isInline: Bool
  public var localFilePath: String?
  public var inlineData: Data?

  enum CodingKeys: String, CodingKey {
    case id
    case accountId
    case messageId
    case contentId
    case filename
    case mimeType
    case sizeBytes
    case isInline
    case localFilePath
  }

  public init(
    id: String,
    accountId: UUID,
    messageId: String,
    contentId: String? = nil,
    filename: String,
    mimeType: String,
    sizeBytes: Int,
    isInline: Bool,
    localFilePath: String? = nil,
    inlineData: Data? = nil
  ) {
    self.id = id
    self.accountId = accountId
    self.messageId = messageId
    self.contentId = contentId
    self.filename = filename
    self.mimeType = mimeType
    self.sizeBytes = sizeBytes
    self.isInline = isInline
    self.localFilePath = localFilePath
    self.inlineData = inlineData
  }
}

public enum DraftSendState: String, Codable, Hashable, Sendable {
  case editing = "editing"
  case queuedToSend = "queued_to_send"
  case sending = "sending"
  case failed = "failed"
}

public enum ComposeAction: String, Codable, Hashable, Sendable {
  case new = "new"
  case reply = "reply"
  case replyAll = "reply_all"
  case forward = "forward"
}

public struct Draft: Codable, Hashable, Sendable, Identifiable {
  public let localDraftId: UUID
  public var serverDraftId: String?
  public var draftVersion: Int
  public var sendState: DraftSendState
  public let accountId: UUID
  public var threadId: String?
  public var replyToMessageId: String?
  public var inReplyTo: String?
  public var references: String?
  public var composeAction: ComposeAction
  public var fromAddress: String
  public var to: [String]
  public var cc: [String]
  public var bcc: [String]
  public var subject: String
  public var htmlBody: String
  public var attachmentFilePaths: [String]
  public var updatedAt: Date

  public var id: UUID { localDraftId }

  public init(
    localDraftId: UUID = UUID(),
    serverDraftId: String? = nil,
    draftVersion: Int = 1,
    sendState: DraftSendState = .editing,
    accountId: UUID,
    threadId: String? = nil,
    replyToMessageId: String? = nil,
    inReplyTo: String? = nil,
    references: String? = nil,
    composeAction: ComposeAction = .new,
    fromAddress: String,
    to: [String] = [],
    cc: [String] = [],
    bcc: [String] = [],
    subject: String = "",
    htmlBody: String = "",
    attachmentFilePaths: [String] = [],
    updatedAt: Date = Date()
  ) {
    self.localDraftId = localDraftId
    self.serverDraftId = serverDraftId
    self.draftVersion = draftVersion
    self.sendState = sendState
    self.accountId = accountId
    self.threadId = threadId
    self.replyToMessageId = replyToMessageId
    self.inReplyTo = inReplyTo
    self.references = references
    self.composeAction = composeAction
    self.fromAddress = fromAddress
    self.to = to
    self.cc = cc
    self.bcc = bcc
    self.subject = subject
    self.htmlBody = htmlBody
    self.attachmentFilePaths = attachmentFilePaths
    self.updatedAt = updatedAt
  }
}

public enum MutationTargetType: String, Codable, Hashable, Sendable {
  case message = "message"
  case draft = "draft"
}

public enum MutationOp: String, Codable, Hashable, Sendable {
  case markRead = "mark_read"
  case markUnread = "mark_unread"
  case archive = "archive"
  case delete = "delete"
  case moveToInbox = "move_to_inbox"
  case sendDraft = "send_draft"
  case deleteDraft = "delete_draft"
}

public enum MutationState: String, Codable, Hashable, Sendable {
  case queued = "queued"
  case inFlight = "in_flight"
  case recentlyConfirmed = "recently_confirmed"
  case failed = "failed"
}

public struct PendingMutation: Codable, Hashable, Sendable, Identifiable {
  public let id: UUID
  public let accountId: UUID
  public let targetType: MutationTargetType
  public let targetId: String
  public let op: MutationOp
  public let payloadJson: String?
  public let idempotencyKey: String
  public var state: MutationState
  public var retryCount: Int
  public var nextAttemptAt: Date?
  public let createdAt: Date
  public var updatedAt: Date

  public init(
    id: UUID = UUID(),
    accountId: UUID,
    targetType: MutationTargetType,
    targetId: String,
    op: MutationOp,
    payloadJson: String? = nil,
    idempotencyKey: String = UUID().uuidString,
    state: MutationState = .queued,
    retryCount: Int = 0,
    nextAttemptAt: Date? = nil,
    createdAt: Date = Date(),
    updatedAt: Date = Date()
  ) {
    self.id = id
    self.accountId = accountId
    self.targetType = targetType
    self.targetId = targetId
    self.op = op
    self.payloadJson = payloadJson
    self.idempotencyKey = idempotencyKey
    self.state = state
    self.retryCount = retryCount
    self.nextAttemptAt = nextAttemptAt
    self.createdAt = createdAt
    self.updatedAt = updatedAt
  }

  public static func coalesce(
    existing: PendingMutation,
    incoming: PendingMutation
  ) -> [PendingMutation] {
    guard existing.accountId == incoming.accountId,
      existing.targetType == incoming.targetType,
      existing.targetId == incoming.targetId,
      existing.state == .queued || existing.state == .failed
    else {
      return [existing, incoming]
    }

    switch (existing.targetType, existing.op, incoming.op) {
    case (.message, _, .delete):
      return [incoming]
    case (.message, .delete, .moveToInbox):
      return [incoming]
    case (.message, .delete, _):
      return [existing]
    case (.message, .markRead, .markUnread),
      (.message, .markUnread, .markRead),
      (.message, .markRead, .markRead),
      (.message, .markUnread, .markUnread):
      return [incoming]
    case (.message, .archive, .moveToInbox),
      (.message, .moveToInbox, .archive),
      (.message, .archive, .archive),
      (.message, .moveToInbox, .moveToInbox):
      return [incoming]
    case (.draft, _, .deleteDraft):
      return [incoming]
    case (.draft, .deleteDraft, .sendDraft):
      return [existing]
    case (.draft, .sendDraft, .sendDraft):
      return [incoming]
    default:
      return [existing, incoming]
    }
  }

  public static func coalesceQueue(
    _ queue: [PendingMutation],
    incoming: PendingMutation
  ) -> [PendingMutation] {
    var result: [PendingMutation] = []
    var currentIncoming: PendingMutation? = incoming

    for item in queue {
      guard let pending = currentIncoming else {
        result.append(item)
        continue
      }
      if item.accountId == pending.accountId,
        item.targetType == pending.targetType,
        item.targetId == pending.targetId,
        item.state == .queued || item.state == .failed
      {
        let merged = coalesce(
          existing: item,
          incoming: pending
        )
        if merged.count == 1, let single = merged.first {
          if single.id == item.id {
            result.append(single)
            currentIncoming = nil
          } else {
            currentIncoming = single
          }
        } else {
          result.append(item)
        }
      } else {
        result.append(item)
      }
    }

    if let remaining = currentIncoming {
      result.append(remaining)
    }
    return result
  }
}

// MARK: - Shared Pure Helpers (RED-01 & RED-02)

extension Data {
  public func base64URLEncodedString() -> String {
    base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  public init?(base64URLEncoded string: String) {
    var base64 =
      string
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    let remainder = base64.count % 4
    if remainder == 1 {
      return nil
    }
    if remainder > 0 {
      base64.append(String(repeating: "=", count: 4 - remainder))
    }
    self.init(base64Encoded: base64)
  }

  public func sha256Data() -> Data {
    Data(SHA256.hash(data: self))
  }

  public func sha256Hex() -> String {
    SHA256.hash(data: self)
      .map { String(format: "%02x", $0) }
      .joined()
  }
}

extension String {
  public func sha256Data() -> Data {
    Data(utf8).sha256Data()
  }

  public func sha256Hex() -> String {
    Data(utf8).sha256Hex()
  }
}

public enum URLPathValidationError: Error, Sendable, Equatable {
  case emptySegment
  case invalidCharacters
}

public enum URLPathSegment {
  private static let allowedCharacters = CharacterSet(
    charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
  )

  public static func encode(_ segment: String) throws -> String {
    guard !segment.isEmpty else {
      throw URLPathValidationError.emptySegment
    }
    let lower = segment.lowercased()
    if segment == "."
      || segment.contains("/")
      || segment.contains("\\")
      || segment.contains("..")
      || segment.contains("\0")
      || lower.contains("%2f")
      || lower.contains("%5c")
      || lower.contains("%00")
    {
      throw URLPathValidationError.invalidCharacters
    }
    guard let encoded = segment.addingPercentEncoding(withAllowedCharacters: allowedCharacters)
    else {
      throw URLPathValidationError.invalidCharacters
    }
    return encoded
  }
}

public final class RedirectBlockingSessionDelegate: NSObject, URLSessionTaskDelegate, Sendable {
  public override init() {
    super.init()
  }

  public func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    guard let originalURL = task.originalRequest?.url ?? response.url,
      let targetURL = request.url,
      let originalScheme = originalURL.scheme?.lowercased(),
      let targetScheme = targetURL.scheme?.lowercased(),
      let originalHost = originalURL.host?.lowercased(),
      let targetHost = targetURL.host?.lowercased(),
      originalScheme == targetScheme,
      originalHost == targetHost,
      originalURL.port == targetURL.port
    else {
      completionHandler(nil)
      return
    }

    var sanitized = request
    sanitized.setValue(nil, forHTTPHeaderField: "Authorization")
    sanitized.setValue(nil, forHTTPHeaderField: "X-Signature")
    completionHandler(sanitized)
  }
}
