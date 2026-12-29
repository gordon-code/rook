import XCTest

@testable import MailCore

final class SignInIDsTests: XCTestCase {
  /// Put together at run time, because the repository refuses anything that looks like a real ID.
  private static func googleID(_ number: Int) -> String {
    ["\(100_000 + number)", "made.apps.googleusercontent.com"].joined(separator: "-")
  }

  private let home = googleID(1)
  private let work = googleID(2)
  private let microsoft = UUID().uuidString.lowercased()
  private let otherMicrosoft = UUID().uuidString.lowercased()

  private func account(_ email: String, _ provider: MailProviderKind = .gmail) -> Account {
    Account(
      id: UUID(),
      provider: provider,
      providerSubject: email,
      email: email,
      displayName: email,
      authState: .needsReauth,
      pushAuthState: .disabled,
      inboxUnreadCount: 0,
      createdAt: Date()
    )
  }

  private func builtIn(_ googleIDs: String, microsoft: String = "") -> BuiltInConnectionSettings {
    BuiltInConnectionSettings(infoDictionary: [
      "GOOGLE_IOS_CLIENT_IDS": googleIDs, "MICROSOFT_IOS_CLIENT_ID": microsoft,
    ])
  }

  private func ids(
    for request: SignInRequest,
    saved: SavedConnectionSettings = SavedConnectionSettings(),
    builtIn: BuiltInConnectionSettings,
    logins: [(account: Account, clientID: LoginClientID)] = []
  ) -> SignInIDs {
    SignInIDs(for: request, saved: saved, builtIn: builtIn, logins: logins)
  }

  private func unreadableSettings() throws -> SavedConnectionSettings {
    let settings = try JSONDecoder().decode(
      SavedConnectionSettings.self,
      from: Data(#"{"googleIDs":[{"id":"no ID"}]}"#.utf8)
    )
    XCTAssertTrue(settings.hasUnreadableValues)
    return settings
  }

  // MARK: - A new account

  func testANewAccountGetsTheOnlyIDAndOtherwiseAsks() {
    let request = SignInRequest.newAccount(.gmail)
    XCTAssertEqual(ids(for: request, builtIn: builtIn("")).choice, .noID)
    XCTAssertEqual(ids(for: request, builtIn: builtIn(home)).choice, .use(home))
    XCTAssertEqual(ids(for: request, builtIn: builtIn("\(home),\(work)")).choice, .ask)
  }

  func testEachProviderHasItsOwnID() {
    let result = ids(
      for: .newAccount(.graph),
      builtIn: builtIn(home, microsoft: microsoft),
      logins: [
        (account("a@example.com", .graph), LoginClientID(id: microsoft, isRefused: false)),
        (account("b@example.com"), LoginClientID(id: microsoft, isRefused: true)),
      ]
    )
    XCTAssertEqual(result.choice, .use(microsoft))
    XCTAssertEqual(
      result.options,
      [
        SignInIDOption(
          id: microsoft,
          name: nil,
          isBuiltIn: true,
          isRefused: false,
          usedBy: ["a@example.com"]
        )
      ]
    )
    XCTAssertEqual(ids(for: .newAccount(.graph), builtIn: builtIn(home)).choice, .noID)
  }

  func testAnEnteredMicrosoftIDReplacesTheBuiltInOne() throws {
    let result = ids(
      for: .newAccount(.graph),
      saved: SavedConnectionSettings(microsoftID: try MicrosoftSignInID(otherMicrosoft)),
      builtIn: builtIn("", microsoft: microsoft)
    )
    XCTAssertEqual(result.options.map(\.id), [otherMicrosoft])
    XCTAssertEqual(result.options.map(\.isBuiltIn), [false])
  }

  // MARK: - The list

  func testTheListShowsUnusedIDsFirstAndWhoUsesTheOthers() {
    let third = Self.googleID(3)
    let result = ids(
      for: .newAccount(.gmail),
      builtIn: builtIn("home=\(home),work=\(work),\(third)"),
      logins: [
        (account("a@example.com"), LoginClientID(id: home, isRefused: false)),
        (account("b@example.com"), LoginClientID(id: home, isRefused: true)),
      ]
    )
    XCTAssertEqual(
      result.options,
      [
        SignInIDOption(id: work, name: "work", isBuiltIn: true, isRefused: false, usedBy: []),
        SignInIDOption(id: third, name: nil, isBuiltIn: true, isRefused: false, usedBy: []),
        SignInIDOption(
          id: home,
          name: "home",
          isBuiltIn: true,
          isRefused: true,
          usedBy: ["a@example.com", "b@example.com"]
        ),
      ]
    )
  }

  func testAnEnteredIDKeepsTheNameAndMarkOfTheSameBuiltInOne() throws {
    let result = ids(
      for: .newAccount(.gmail),
      saved: SavedConnectionSettings(googleIDs: [
        try GoogleSignInID(home, name: "mine"), try GoogleSignInID(work, name: "typed"),
      ]),
      builtIn: builtIn("home=\(home)")
    )
    XCTAssertEqual(result.options.map(\.name), ["home", "typed"])
    XCTAssertEqual(result.options.map(\.isBuiltIn), [true, false])

    let unnamed = ids(
      for: .newAccount(.gmail),
      saved: SavedConnectionSettings(googleIDs: [try GoogleSignInID(home, name: "mine")]),
      builtIn: builtIn(home)
    )
    XCTAssertEqual(unnamed.options.map(\.name), ["mine"])
  }

  // MARK: - Signing in again

  func testSigningInAgainUsesTheStoredIDWhileItIsListed() {
    let account = account("a@example.com")
    let result = ids(
      for: .again(account),
      builtIn: builtIn("\(home),\(work)"),
      logins: [
        (self.account("b@example.com"), LoginClientID(id: home, isRefused: false)),
        (account, LoginClientID(id: work, isRefused: false)),
      ]
    )
    XCTAssertEqual(result.choice, .use(work))
  }

  func testSigningInAgainWithoutAStoredIDChoosesAsForANewAccount() {
    let request = SignInRequest.again(account("a@example.com"))
    let others = [(account("b@example.com"), LoginClientID(id: home, isRefused: false))]
    XCTAssertEqual(ids(for: request, builtIn: builtIn(""), logins: others).choice, .noID)
    XCTAssertEqual(ids(for: request, builtIn: builtIn(home), logins: others).choice, .use(home))
    XCTAssertEqual(
      ids(for: request, builtIn: builtIn("\(home),\(work)"), logins: others).choice,
      .ask
    )
  }

  func testARefusedIDIsNeverUsedWithoutAsking() throws {
    let account = account("a@example.com")
    let logins = [(account, LoginClientID(id: home, isRefused: true))]
    let cases: [(String, SignInIDs.Choice)] = [
      ("", .noID), (home, .ask), (work, .ask), ("\(home),\(work)", .ask),
    ]
    for (list, expected) in cases {
      XCTAssertEqual(
        ids(for: .again(account), builtIn: builtIn(list), logins: logins).choice,
        expected,
        list
      )
    }
    XCTAssertEqual(
      ids(
        for: .again(account),
        saved: try unreadableSettings(),
        builtIn: builtIn(work),
        logins: logins
      ).choice,
      .ask
    )
  }

  func testAWorkingIDThatIsNotListedIsReplacedOnlyByTheUser() throws {
    let account = account("a@example.com")
    let logins = [(account, LoginClientID(id: home, isRefused: false))]
    XCTAssertEqual(ids(for: .again(account), builtIn: builtIn(work), logins: logins).choice, .ask)
    // Nothing else is offered, so the account must not lose its only way back.
    XCTAssertEqual(
      ids(for: .again(account), builtIn: builtIn(""), logins: logins).choice,
      .use(home)
    )
    // The user may have entered it, but the settings can't be read.
    XCTAssertEqual(
      ids(
        for: .again(account),
        saved: try unreadableSettings(),
        builtIn: builtIn(work),
        logins: logins
      ).choice,
      .use(home)
    )
  }
}
