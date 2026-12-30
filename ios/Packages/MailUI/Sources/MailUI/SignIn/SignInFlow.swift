import MailCore
import SwiftUI

public struct SignInActions: Sendable {
  /// Reads the current settings and logins each time.
  public let onLoadIDs: @Sendable (SignInRequest) async throws -> SignInIDs
  /// Throws if the sign-in did not work. Returns an error to show although the login is saved.
  public let onSignIn: @Sendable (SignInRequest, _ clientID: String) async throws -> (any Error)?
  /// Loads the current built-in and saved settings plus account login IDs for the Sign-in IDs screen.
  public let onLoadConnectionSettings: @Sendable () async throws -> ConnectionSettingsSnapshot
  /// Relay health-check and switching callbacks for the Push Relay section.
  public let relaySwitch: RelaySwitchActions

  public init(
    onLoadIDs: @escaping @Sendable (SignInRequest) async throws -> SignInIDs,
    onSignIn:
      @escaping @Sendable (SignInRequest, _ clientID: String) async throws -> (any Error)?,
    onLoadConnectionSettings: @escaping @Sendable () async throws -> ConnectionSettingsSnapshot = {
      ConnectionSettingsSnapshot(
        builtIn: BuiltInConnectionSettings(),
        saved: SavedConnectionSettings.load(),
        hasAccounts: false,
        logins: []
      )
    },
    relaySwitch: RelaySwitchActions = .noop
  ) {
    self.onLoadIDs = onLoadIDs
    self.onSignIn = onSignIn
    self.onLoadConnectionSettings = onLoadConnectionSettings
    self.relaySwitch = relaySwitch
  }
}

/// Signs in to a mail account: picks the sign-in ID or asks for it, and offers another one if the
/// sign-in fails. Show its list and messages with `signInFlow(_:onOpenSignInIDs:)`.
@MainActor
@Observable
final class SignInFlow {
  struct Question: Identifiable {
    let id = UUID()
    let request: SignInRequest
    let options: [SignInIDOption]
  }

  struct Problem: Equatable {
    let title: String
    let message: String
    /// Set if the user can try another ID.
    var otherIDsFor: SignInRequest?
    /// Set if the alert should offer opening the Sign-in IDs screen.
    var canOpenSignInIDs: Bool = false
  }

  private(set) var isRunning = false
  var question: Question?
  var problem: Problem?

  private let actions: SignInActions
  private var picked: (question: Question, option: SignInIDOption)?

  init(actions: SignInActions) {
    self.actions = actions
  }

  func start(_ request: SignInRequest) async {
    await run(request, alwaysAsks: false)
  }

  func chooseAnotherID(for request: SignInRequest) async {
    await run(request, alwaysAsks: true)
  }

  /// Closes the list. The sign-in starts in `signInWithAnswer`, once the list is gone, because iOS
  /// can't open the web page on top of a closing sheet.
  func answer(_ question: Question, with option: SignInIDOption) {
    picked = (question, option)
    self.question = nil
  }

  func signInWithAnswer() async {
    guard let (question, option) = picked else { return }
    picked = nil
    guard !isRunning else { return }
    isRunning = true
    defer { isRunning = false }
    await signIn(question.request, clientID: option.id, options: question.options)
  }

  private func run(_ request: SignInRequest, alwaysAsks: Bool) async {
    guard !isRunning else { return }
    isRunning = true
    defer { isRunning = false }

    let ids: SignInIDs
    do {
      ids = try await actions.onLoadIDs(request)
    } catch {
      problem = Problem(title: "Sign-In Failed", message: error.localizedDescription)
      return
    }
    switch ids.choice {
    case .noID:
      problem = Problem(
        title: "No sign-in ID yet",
        message:
          "Rook has no sign-in ID for \(request.provider.companyName), so it can't open the sign-in page.",
        canOpenSignInIDs: true
      )
    case .use(let clientID) where !alwaysAsks:
      await signIn(request, clientID: clientID, options: ids.options)
    case .ask, .use:
      question = Question(request: request, options: ids.options)
    }
  }

  private func signIn(
    _ request: SignInRequest,
    clientID: String,
    options: [SignInIDOption]
  ) async {
    do {
      if let laterError = try await actions.onSignIn(request, clientID) {
        problem = Problem(
          title: "Sign-In Incomplete",
          message: "You are signed in, but a later step failed. \(laterError.localizedDescription)"
        )
      }
    } catch {
      let hasOtherIDs = options.contains { $0.id != clientID }
      let isBuiltInGoogleID =
        request.provider == .gmail && options.contains { $0.id == clientID && $0.isBuiltIn }
      let isRefused = error as? MailError == .signInIDRefused(request.provider)
      let isCancelled = error as? MailError == .cancelled
      guard !isCancelled || hasOtherIDs || isBuiltInGoogleID else { return }

      var message: [String] = []
      if !isCancelled {
        message.append(error.localizedDescription)
      }
      if isBuiltInGoogleID {
        // Google shows some refusals only on its own page. Those look like a cancelled sign-in.
        message.append(
          "Built-in Google IDs only work for the person who published this copy of Rook."
        )
      }
      problem = Problem(
        title: isCancelled ? "Not Signed In" : "Sign-In Failed",
        message: message.joined(separator: "\n\n"),
        otherIDsFor: hasOtherIDs ? request : nil,
        canOpenSignInIDs: isBuiltInGoogleID || isRefused
      )
    }
  }
}

extension View {
  /// Shows the list of sign-in IDs and the messages of `flow`.
  func signInFlow(
    _ flow: SignInFlow,
    onOpenSignInIDs: @escaping () -> Void
  ) -> some View {
    modifier(SignInFlowPresentation(flow: flow, onOpenSignInIDs: onOpenSignInIDs))
  }
}

private struct SignInFlowPresentation: ViewModifier {
  @Bindable var flow: SignInFlow
  let onOpenSignInIDs: () -> Void

  func body(content: Content) -> some View {
    content
      .sheet(
        item: $flow.question,
        onDismiss: {
          Task { await flow.signInWithAnswer() }
        }
      ) { question in
        SignInIDList(question: question) { option in
          flow.answer(question, with: option)
        }
      }
      .alert(
        flow.problem?.title ?? "",
        isPresented: Binding(
          get: { flow.problem != nil },
          set: { if !$0 { flow.problem = nil } }
        ),
        presenting: flow.problem
      ) { problem in
        if let request = problem.otherIDsFor {
          Button("Use Another ID") {
            Task { await flow.chooseAnotherID(for: request) }
          }
        }
        if problem.canOpenSignInIDs {
          Button("Use My Own Sign-In IDs") {
            onOpenSignInIDs()
          }
        }
        Button("OK", role: .cancel) {}
      } message: { problem in
        Text(problem.message)
      }
  }
}

struct SignInIDOptionRow: View {
  let option: SignInIDOption
  let providerName: String
  var showsFullID: Bool = false
  var showsBuiltInBadge: Bool = false

  @Environment(\.dynamicTypeSize) private var dynamicTypeSize

  var body: some View {
    VStack(alignment: .leading, spacing: 2) {
      if option.name != nil || (showsBuiltInBadge && option.isBuiltIn) {
        if dynamicTypeSize.isAccessibilitySize {
          VStack(alignment: .leading, spacing: 4) {
            headerContent
          }
        } else {
          HStack(spacing: 6) {
            headerContent
          }
        }
      }
      if showsFullID {
        Text(option.id)
          .font(.footnote.monospaced())
          .fixedSize(horizontal: false, vertical: true)
      } else {
        Text(option.id)
          .font(.footnote)
          .lineLimit(1)
          .truncationMode(.middle)
      }
      Text(usage)
        .font(.footnote)
        .foregroundStyle(.secondary)
    }
    .accessibilityElement(children: .combine)
  }

  @ViewBuilder
  private var headerContent: some View {
    if let name = option.name {
      Text(name)
        .font(.headline)
    }
    if showsBuiltInBadge && option.isBuiltIn {
      Text("Built in")
        .font(.caption2)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(Color.secondary.opacity(0.15), in: Capsule())
    }
  }

  private var usage: String {
    let base =
      option.usedBy.isEmpty
      ? "Not used yet" : "Used by \(option.usedBy.formatted(.list(type: .and)))"
    return option.isRefused ? "\(base). Refused by \(providerName)." : base
  }
}

private struct SignInIDList: View {
  let question: SignInFlow.Question
  let onPick: (SignInIDOption) -> Void

  @Environment(\.dismiss) private var dismiss

  private var provider: String {
    question.request.provider.companyName
  }

  private var heading: String {
    switch question.request {
    case .newAccount: "Choose the ID that was made for the account you want to add."
    case .again(let account): "Choose an ID to sign in to \(account.email)."
    }
  }

  var body: some View {
    NavigationStack {
      List {
        Section {
          ForEach(question.options) { option in
            Button {
              onPick(option)
            } label: {
              SignInIDOptionRow(option: option, providerName: provider)
            }
            .tint(.primary)
            .accessibilityIdentifier("sign-in-id-\(option.name ?? option.id)")
          }
        } header: {
          Text(heading)
            .textCase(nil)
        }
      }
      .navigationTitle("\(provider) Sign-In ID")
      .navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) {
          Button("Cancel") { dismiss() }
        }
      }
    }
    .presentationDetents([.medium, .large])
  }
}
