import Foundation

/// The client ID an account's login was made with.
public struct LoginClientID: Hashable, Sendable {
  public let id: String
  /// The provider refused this ID during a refresh. Only a new sign-in clears this.
  public let isRefused: Bool

  public init(id: String, isRefused: Bool) {
    self.id = id
    self.isRefused = isRefused
  }
}

/// What a mail sign-in is for.
public enum SignInRequest: Hashable, Sendable {
  case newAccount(MailProviderKind)
  case again(Account)

  public var provider: MailProviderKind {
    switch self {
    case .newAccount(let provider): provider
    case .again(let account): account.provider
    }
  }
}

/// A sign-in ID as shown in the list to choose from.
public struct SignInIDOption: Identifiable, Hashable, Sendable {
  public let id: String
  public let name: String?
  public let isBuiltIn: Bool
  /// The provider refused this ID for a login that was made with it.
  public let isRefused: Bool
  /// Addresses of the accounts whose login was made with this ID.
  public let usedBy: [String]

  public init(id: String, name: String?, isBuiltIn: Bool, isRefused: Bool, usedBy: [String]) {
    self.id = id
    self.name = name
    self.isBuiltIn = isBuiltIn
    self.isRefused = isRefused
    self.usedBy = usedBy
  }

  public init(
    id: String,
    name: String? = nil,
    isBuiltIn: Bool,
    matching logins: [(email: String, clientID: LoginClientID)]
  ) {
    let users = logins.filter { $0.clientID.id == id }
    self.init(
      id: id,
      name: name,
      isBuiltIn: isBuiltIn,
      isRefused: users.contains { $0.clientID.isRefused },
      usedBy: users.map(\.email)
    )
  }
}

/// The IDs offered for one sign-in, and which ID to use.
public struct SignInIDs: Hashable, Sendable {
  public enum Choice: Hashable, Sendable {
    case use(String)
    case ask
    case noID
  }

  /// Unused ones first.
  public let options: [SignInIDOption]
  public let choice: Choice

  public init(options: [SignInIDOption], choice: Choice) {
    self.options = options
    self.choice = choice
  }

  /// `logins` holds the stored ID of every account that has one.
  public init(
    for request: SignInRequest,
    saved: SavedConnectionSettings,
    builtIn: BuiltInConnectionSettings,
    logins: [(account: Account, clientID: LoginClientID)]
  ) {
    let effective = EffectiveConnectionSettings(saved: saved, builtIn: builtIn)
    let providerLogins = logins.filter { $0.account.provider == request.provider }
    let matchingLogins = providerLogins.map { (email: $0.account.email, clientID: $0.clientID) }

    func option(id: String, name: String?, isBuiltIn: Bool) -> SignInIDOption {
      SignInIDOption(id: id, name: name, isBuiltIn: isBuiltIn, matching: matchingLogins)
    }

    let listed: [SignInIDOption]
    switch request.provider {
    case .gmail:
      listed = effective.googleIDs.map { entry in
        // For an ID that is both entered and built in, `effective` holds the entered name.
        let builtInEntry = builtIn.googleIDs.first { $0.id == entry.id }
        return option(
          id: entry.id,
          name: builtInEntry?.name ?? entry.name,
          isBuiltIn: builtInEntry != nil
        )
      }
    case .graph:
      listed = [effective.microsoftID].compactMap { $0 }.map { entry in
        option(id: entry.id, name: nil, isBuiltIn: entry == builtIn.microsoftID)
      }
    }
    options = listed.filter(\.usedBy.isEmpty) + listed.filter { !$0.usedBy.isEmpty }

    var stored: LoginClientID?
    if case .again(let account) = request {
      stored = providerLogins.first { $0.account.id == account.id }?.clientID
    }
    // A working ID that is not listed still beats having none, and the list may lack one that
    // could not be read.
    let mayUseUnlisted = listed.isEmpty || effective.hasUnreadableValues
    if let stored, !stored.isRefused,
      mayUseUnlisted || listed.contains(where: { $0.id == stored.id })
    {
      choice = .use(stored.id)
    } else if listed.isEmpty {
      choice = .noID
    } else if stored == nil, listed.count == 1 {
      choice = .use(listed[0].id)
    } else {
      // Asks even about a single ID if the account's own one was refused or is not listed.
      choice = .ask
    }
  }
}
