import MailCore

/// The order of steps for turning push badges on and off.
public struct PushBadgeToggle: Sendable {
  private let sendBarkConfig: @Sendable () async throws -> Void
  private let clearBarkConfig: @Sendable () async throws -> Void
  private let enroll: @Sendable (Account) async throws -> Void
  private let disenroll: @Sendable (Account) async throws -> Void
  private let setEnabled: @Sendable (Bool) -> Void

  public init(
    sendBarkConfig: @escaping @Sendable () async throws -> Void,
    clearBarkConfig: @escaping @Sendable () async throws -> Void,
    enroll: @escaping @Sendable (Account) async throws -> Void,
    disenroll: @escaping @Sendable (Account) async throws -> Void,
    setEnabled: @escaping @Sendable (Bool) -> Void
  ) {
    self.sendBarkConfig = sendBarkConfig
    self.clearBarkConfig = clearBarkConfig
    self.enroll = enroll
    self.disenroll = disenroll
    self.setEnabled = setEnabled
  }

  /// The relay gets the Bark setup before any account, because turning push off removed it and
  /// accounts without it are torn down. A failure undoes everything, so accounts never end up
  /// half enrolled and overwriting each other's badge. That includes the account that failed: the
  /// relay may have enrolled it even though its reply was lost.
  public func enable(accounts: [Account]) async throws {
    var attempted: [Account] = []
    do {
      try await sendBarkConfig()
      for account in accounts {
        attempted.append(account)
        try await enroll(account)
      }
      setEnabled(true)
    } catch {
      try? await clearBarkConfig()
      for account in attempted {
        try? await disenroll(account)
      }
      setEnabled(false)
      throw error
    }
  }

  /// The Bark setup goes first: removing an account pushes a new count, which would blank the badge.
  /// Once it is gone nothing can be pushed, so push turns off even if an account cannot be removed;
  /// the first such error is still thrown. While the setup remains, the first error stops the steps.
  public func disable(accounts: [Account]) async throws {
    var isCleared = true
    do {
      try await clearBarkConfig()
    } catch {
      isCleared = false
    }
    var firstError: (any Error)?
    for account in accounts {
      do {
        try await disenroll(account)
      } catch {
        guard isCleared else { throw error }
        firstError = firstError ?? error
      }
    }
    setEnabled(false)
    if let firstError { throw firstError }
  }
}
