/// What a push may use, depending on the state of the iPhone.
public enum PushAccess: Sendable {
  /// The iPhone is unlocked, so the launch can be completed first.
  case everything
  /// Locked, but this installation has a database: only what new mail needs.
  case newMailOnly
  /// Locked and without a database, so there is no account yet. An earlier installation may have left
  /// sign-ins in the Keychain, which only an unlocked launch can remove.
  case badgeOnly

  public init(isProtectedDataAvailable: Bool, databaseExists: Bool) {
    if isProtectedDataAvailable {
      self = .everything
    } else {
      self = databaseExists ? .newMailOnly : .badgeOnly
    }
  }
}

/// The badge comes first, so a slow network never delays it. If it fails, the mail still loads.
public func setBadgeThenSync(
  setBadge: () async throws -> Void,
  sync: () async -> Void
) async throws {
  var badgeError: (any Error)?
  do {
    try await setBadge()
  } catch {
    badgeError = error
  }
  await sync()
  if let badgeError { throw badgeError }
}
