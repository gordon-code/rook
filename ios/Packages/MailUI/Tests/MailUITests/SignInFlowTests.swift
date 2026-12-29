import MailCore
import XCTest
import os

@testable import MailUI

@MainActor
final class SignInFlowTests: XCTestCase {
  private static let hint =
    "Built-in Google IDs only work for the person who published this copy of Rook."
  private let request = SignInRequest.newAccount(.gmail)
  private let account = Account(
    provider: .gmail,
    providerSubject: "subject",
    email: "a@example.com",
    displayName: "A"
  )

  /// Answers with the given results in turn and remembers which IDs were used.
  private final class FakeSignIn: Sendable {
    enum Result {
      case works
      case fails(any Error)
      case worksButPushFails(any Error)
    }
    private let state: OSAllocatedUnfairLock<(results: [Result], usedIDs: [String])>
    let ids: SignInIDs

    init(_ ids: SignInIDs, _ results: Result...) {
      self.ids = ids
      state = OSAllocatedUnfairLock(initialState: (results, []))
    }

    var usedIDs: [String] { state.withLock { $0.usedIDs } }

    var actions: SignInActions {
      SignInActions(
        onLoadIDs: { _ in self.ids },
        onSignIn: { _, clientID in
          let result = self.state.withLock { state in
            state.usedIDs.append(clientID)
            return state.results.removeFirst()
          }
          switch result {
          case .works: return nil
          case .fails(let error): throw error
          case .worksButPushFails(let error): return error
          }
        }
      )
    }
  }

  private func option(_ id: String, isBuiltIn: Bool = true) -> SignInIDOption {
    SignInIDOption(id: id, name: nil, isBuiltIn: isBuiltIn, isRefused: false, usedBy: [])
  }

  func testWithoutAnIDItSaysSoAndStartsNoSignIn() async {
    let signIn = FakeSignIn(SignInIDs(options: [], choice: .noID))
    let flow = SignInFlow(actions: signIn.actions)
    for (provider, name) in [(MailProviderKind.gmail, "Google"), (.graph, "Microsoft")] {
      await flow.start(.newAccount(provider))
      XCTAssertEqual(flow.problem?.title, "No sign-in ID yet")
      XCTAssertTrue(flow.problem?.message.contains(name) == true)
      XCTAssertNil(flow.problem?.otherIDsFor)
    }
    XCTAssertEqual(signIn.usedIDs, [])
    XCTAssertNil(flow.question)
  }

  func testAKnownIDIsUsedWithoutAsking() async {
    let signIn = FakeSignIn(SignInIDs(options: [option("one")], choice: .use("one")), .works)
    let flow = SignInFlow(actions: signIn.actions)
    await flow.start(request)
    XCTAssertEqual(signIn.usedIDs, ["one"])
    XCTAssertNil(flow.question)
    XCTAssertNil(flow.problem)
    XCTAssertFalse(flow.isRunning)
  }

  func testTheAnswerIsUsedOnceTheListIsClosed() async throws {
    let options = [option("one"), option("two")]
    let signIn = FakeSignIn(SignInIDs(options: options, choice: .ask), .works)
    let flow = SignInFlow(actions: signIn.actions)
    await flow.start(request)
    let question = try XCTUnwrap(flow.question)
    XCTAssertEqual(question.options, options)

    flow.answer(question, with: options[1])
    XCTAssertNil(flow.question)
    XCTAssertEqual(signIn.usedIDs, [])
    await flow.signInWithAnswer()
    XCTAssertEqual(signIn.usedIDs, ["two"])
    // Closing a list without an answer must not repeat the last one.
    await flow.signInWithAnswer()
    XCTAssertEqual(signIn.usedIDs, ["two"])
  }

  func testAFailedSignInOffersTheOtherIDs() async throws {
    let options = [option("one"), option("two")]
    for error in [MailError.cancelled, .signInIDRefused(.gmail)] {
      let signIn = FakeSignIn(SignInIDs(options: options, choice: .use("one")), .fails(error))
      let flow = SignInFlow(actions: signIn.actions)
      await flow.start(.again(account))

      let other = try XCTUnwrap(flow.problem?.otherIDsFor)
      XCTAssertEqual(other, .again(account))
      await flow.chooseAnotherID(for: other)
      XCTAssertEqual(flow.question?.options, options)
      XCTAssertEqual(flow.question?.request, .again(account))
      XCTAssertEqual(signIn.usedIDs, ["one"])
    }
  }

  func testTheHintFollowsABuiltInGoogleIDOnly() async {
    let refusal = MailError.signInIDRefused(.gmail)
    let refused = refusal.localizedDescription
    let cases: [(MailProviderKind, Bool, MailError, SignInFlow.Problem?)] = [
      (.gmail, true, .cancelled, .init(title: "Not Signed In", message: Self.hint)),
      (
        .gmail, true, refusal,
        .init(title: "Sign-In Failed", message: "\(refused)\n\n\(Self.hint)")
      ),
      (.gmail, false, .cancelled, nil),
      (.gmail, false, refusal, .init(title: "Sign-In Failed", message: refused)),
      (.graph, true, .cancelled, nil),
      (.graph, true, refusal, .init(title: "Sign-In Failed", message: refused)),
    ]
    for (provider, isBuiltIn, error, expected) in cases {
      let ids = SignInIDs(options: [option("one", isBuiltIn: isBuiltIn)], choice: .use("one"))
      let flow = SignInFlow(actions: FakeSignIn(ids, .fails(error)).actions)
      await flow.start(.newAccount(provider))
      XCTAssertEqual(flow.problem, expected, "\(provider) \(isBuiltIn) \(error)")
    }
  }

  func testTheHintDependsOnTheIDThatWasTried() async throws {
    let options = [option("entered", isBuiltIn: false), option("built-in")]
    let signIn = FakeSignIn(
      SignInIDs(options: options, choice: .ask),
      .fails(MailError.cancelled),
      .fails(MailError.cancelled)
    )
    let flow = SignInFlow(actions: signIn.actions)
    for (option, message) in zip(options, ["", Self.hint]) {
      await flow.start(request)
      flow.answer(try XCTUnwrap(flow.question), with: option)
      await flow.signInWithAnswer()
      XCTAssertEqual(
        flow.problem,
        .init(title: "Not Signed In", message: message, otherIDsFor: request)
      )
    }
  }

  func testALaterErrorIsNoFailedSignIn() async {
    let ids = SignInIDs(options: [option("one"), option("two")], choice: .use("one"))
    let signIn = FakeSignIn(ids, .worksButPushFails(MailError.serverError(502)))
    let flow = SignInFlow(actions: signIn.actions)
    await flow.start(.again(account))
    XCTAssertEqual(
      flow.problem,
      .init(
        title: "Sign-In Incomplete",
        message: "You are signed in, but a later step failed. "
          + MailError.serverError(502).localizedDescription
      )
    )
  }

  func testUnreadableLoginsStopTheSignIn() async {
    let flow = SignInFlow(
      actions: SignInActions(
        onLoadIDs: { _ in throw MailError.networkUnavailable },
        onSignIn: { _, _ in
          XCTFail("A sign-in started")
          return nil
        }
      )
    )
    await flow.start(request)
    XCTAssertEqual(
      flow.problem,
      .init(
        title: "Sign-In Failed",
        message: MailError.networkUnavailable.localizedDescription
      )
    )
  }

  func testASecondSignInWaitsForTheFirst() async {
    let (gate, open) = AsyncStream.makeStream(of: Void.self)
    let (began, begin) = AsyncStream.makeStream(of: Void.self)
    let count = OSAllocatedUnfairLock(initialState: 0)
    let ids = SignInIDs(options: [option("one")], choice: .use("one"))
    let flow = SignInFlow(
      actions: SignInActions(
        onLoadIDs: { _ in ids },
        onSignIn: { _, _ in
          count.withLock { $0 += 1 }
          begin.finish()
          for await _ in gate {}
          return nil
        }
      )
    )
    let first = Task { await flow.start(request) }
    for await _ in began {}
    XCTAssertTrue(flow.isRunning)
    let second = Task { await flow.start(request) }
    // Both end only after this, so a second sign-in would be counted.
    Task { open.finish() }
    await first.value
    await second.value
    XCTAssertEqual(count.withLock { $0 }, 1)
  }
}
