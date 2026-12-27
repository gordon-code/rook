import Foundation
import GRDB

/// Decides when the database may take locks. iOS can end an app that is suspended while it holds one,
/// so the database is suspended whenever the app is off screen and no background work needs it.
@MainActor
public final class BackgroundDatabaseAccess {
  private let resumeDatabase: @MainActor () -> Void
  private let suspendDatabase: @MainActor () -> Void
  private let quiesceOutbox: @MainActor () async -> Void
  private let resumeOutbox: @MainActor () async -> Void

  public private(set) var isSceneActive = false
  private var openWindows = 0
  /// Outbox changes run one after another, so a late quiesce cannot undo a newer resume.
  private var lastTransition: Task<Void, Never>?

  public convenience init(
    quiesceOutbox: @escaping @MainActor () async -> Void,
    resumeOutbox: @escaping @MainActor () async -> Void
  ) {
    self.init(
      resumeDatabase: {
        NotificationCenter.default.post(name: Database.resumeNotification, object: nil)
      },
      suspendDatabase: {
        NotificationCenter.default.post(name: Database.suspendNotification, object: nil)
      },
      quiesceOutbox: quiesceOutbox,
      resumeOutbox: resumeOutbox
    )
  }

  init(
    resumeDatabase: @escaping @MainActor () -> Void,
    suspendDatabase: @escaping @MainActor () -> Void,
    quiesceOutbox: @escaping @MainActor () async -> Void,
    resumeOutbox: @escaping @MainActor () async -> Void
  ) {
    self.resumeDatabase = resumeDatabase
    self.suspendDatabase = suspendDatabase
    self.quiesceOutbox = quiesceOutbox
    self.resumeOutbox = resumeOutbox
  }

  @discardableResult
  public func sceneBecameActive() -> Task<Void, Never> {
    isSceneActive = true
    resumeDatabase()
    return enqueue { [self] in
      guard isSceneActive else { return }
      await resumeOutbox()
    }
  }

  @discardableResult
  public func sceneEnteredBackground() -> Task<Void, Never> {
    isSceneActive = false
    return suspendWhenIdle()
  }

  /// Keeps the database usable while `work` runs, also when the app is off screen. Returns the
  /// suspension that follows, if any. It can take longer than `work`, because it waits for the outbox.
  @discardableResult
  public func withWindow(_ work: @Sendable () async -> Void) async -> Task<Void, Never>? {
    openWindows += 1
    resumeDatabase()
    await work()
    openWindows -= 1
    guard !isSceneActive, openWindows == 0 else { return nil }
    return suspendWhenIdle()
  }

  /// Call when iOS takes the background time back. Unfinished writes are rolled back.
  public func expire() {
    if !isSceneActive {
      suspendDatabase()
    }
  }

  private func suspendWhenIdle() -> Task<Void, Never> {
    enqueue { [self] in
      guard !isSceneActive else { return }
      await quiesceOutbox()
      if !isSceneActive, openWindows == 0 {
        suspendDatabase()
      }
    }
  }

  private func enqueue(_ step: @escaping @MainActor () async -> Void) -> Task<Void, Never> {
    let previous = lastTransition
    let task = Task {
      await previous?.value
      await step()
    }
    lastTransition = task
    return task
  }
}
