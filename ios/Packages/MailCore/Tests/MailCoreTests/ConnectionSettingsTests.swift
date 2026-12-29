import Foundation
import XCTest

@testable import MailCore

/// Made-up Google IDs are put together at run time, because `check-placeholders.sh` refuses
/// anything in a tracked file that looks like a real one.
private func googleID(_ number: String = "123456", _ rest: String = "abc123") -> String {
  "\(number)-\(rest).apps.googleusercontent.com"
}

private let microsoftID = "a1b2c3d4-0000-4000-8000-00000000abcd"
private let otherMicrosoftID = "a1b2c3d4-0000-4000-8000-00000000abce"

final class ConnectionSettingsTests: XCTestCase {
  private var defaults: UserDefaults!
  private var suiteName: String!

  override func setUp() {
    super.setUp()
    suiteName = "ConnectionSettingsTests.\(UUID().uuidString)"
    defaults = UserDefaults(suiteName: suiteName)
  }

  override func tearDown() {
    defaults.removePersistentDomain(forName: suiteName)
    super.tearDown()
  }

  // MARK: - Google ID

  func testGoogleIDAccepted() throws {
    XCTAssertEqual(try GoogleSignInID(googleID()).id, googleID())
    XCTAssertEqual(
      try GoogleSignInID(googleID("1234567890123", "a")).id,
      googleID("1234567890123", "a")
    )
    XCTAssertNil(try GoogleSignInID(googleID()).name)
  }

  func testGoogleIDIsTrimmedAndStoredInLowercase() throws {
    XCTAssertEqual(try GoogleSignInID(" \n\t\(googleID())\r\n").id, googleID())
    XCTAssertEqual(try GoogleSignInID(googleID().uppercased()).id, googleID())
    // Invisible characters copied from web pages are stripped from the edges only.
    for edge in ["\u{FEFF}", "\u{200E}", "\u{200F}", "\u{00AD}", "\u{200B}"] {
      XCTAssertEqual(try GoogleSignInID("\(edge)\(googleID())\(edge)").id, googleID())
      XCTAssertEqual(try MicrosoftSignInID("\(edge)\(microsoftID)\(edge)").id, microsoftID)
      XCTAssertEqual(try RelayAddress("\(edge)relay.rook.test\(edge)").host, "relay.rook.test")
    }
  }

  func testGoogleCallbackSchemeIsDerived() throws {
    XCTAssertEqual(
      try GoogleSignInID(googleID("987654", "XyZ9")).callbackScheme,
      ["com.googleusercontent.apps", "987654-xyz9"].joined(separator: ".")
    )
  }

  func testGoogleIDRefused() {
    let id = googleID()
    let refused = [
      googleID("12345"),
      googleID("", "abc"),
      googleID("12345a"),
      googleID("123456", ""),
      googleID("123456", "ab-c"),
      googleID("123456", "ab_c"),
      googleID("123456", "ab.c"),
      googleID("123456", "ab c"),
      googleID("123456", "ab\nc"),
      "123456abc.apps.googleusercontent.com",
      "123456-abc",
      "x" + id,
      "https://" + id,
      id + ".",
      id + "/",
      id + ".example.com",
      id.replacingOccurrences(of: ".apps.", with: "xappsx"),
      "PLACEHOLDER_GOOGLE_IOS_CLIENT_ID.apps.googleusercontent.com",
      // Characters that look like, or fold to, the allowed ones.
      googleID("12345\u{0666}"),
      googleID("12345\u{FF16}"),
      googleID("123456", "\u{0430}bc"),
      googleID("123456", "\u{212A}bc"),
      googleID("123456", "abc\u{0301}"),
      googleID("123456", "ab\u{200B}c"),
    ]
    for text in refused {
      assertRefused(.notAGoogleID, text) { try GoogleSignInID($0) }
    }
  }

  func testGoogleNameRule() throws {
    for name in ["a", "home", "Work 2", "my-mail", String(repeating: "a", count: 20)] {
      XCTAssertEqual(try GoogleSignInID(googleID(), name: name).name, name)
    }
    XCTAssertEqual(try GoogleSignInID(googleID(), name: " home ").name, "home")

    for name in [
      "", " ", String(repeating: "a", count: 21), "me@example.com", "a=b", "a.b", "a\nb", "ä",
    ] {
      assertRefused(.invalidName, name) { try GoogleSignInID(googleID(), name: $0) }
    }
  }

  // MARK: - Microsoft ID

  func testMicrosoftIDAccepted() throws {
    XCTAssertEqual(try MicrosoftSignInID(microsoftID).id, microsoftID)
    XCTAssertEqual(try MicrosoftSignInID(" \(microsoftID.uppercased())\n").id, microsoftID)
  }

  func testMicrosoftIDRefused() {
    let placeholders = (0...9).map { "00000000-0000-0000-0000-00000000000\($0)" }
    let refused =
      placeholders + [
        "a1b2c3d4",
        microsoftID.replacingOccurrences(of: "-", with: ""),
        "{\(microsoftID)}",
        microsoftID + "0",
        String(microsoftID.dropLast()),
        String(microsoftID.dropLast()) + "g",
        String(microsoftID.dropLast()) + "\u{FF11}",
        // Cyrillic homoglyph ('а' U+0430) and interior invisible character.
        "\u{0430}1b2c3d4-0000-4000-8000-00000000abcd",
        "a1b2c3d4-0000-\u{200B}4000-8000-00000000abcd",
        "a1b2c3d-40000-4000-8000-00000000abcd",
      ]
    for text in refused {
      assertRefused(.notAMicrosoftID, text) { try MicrosoftSignInID($0) }
    }
  }

  // MARK: - Relay address

  func testRelayAddressAccepted() throws {
    let accepted = [
      "relay.rook.test": "relay.rook.test",
      "https://relay.rook.test": "relay.rook.test",
      "https://relay.rook.test/": "relay.rook.test",
      " HTTPS://Relay.Rook.TEST/\n": "relay.rook.test",
      "a.b": "a.b",
      "rook-relay.name.workers.dev": "rook-relay.name.workers.dev",
      "1.relay.test": "1.relay.test",
      "relay.test1": "relay.test1",
      "relay.1a": "relay.1a",
      "relay.box": "relay.box",
      "xn--rly-1na.test": "xn--rly-1na.test",
      // Only the named hosts and what is below them are refused, not every similar name.
      "notexample.com": "notexample.com",
      "example.com.relay.test": "example.com.relay.test",
      "local.relay.test": "local.relay.test",
      "mylocal.test": "mylocal.test",
      "relay.localnet": "relay.localnet",
    ]
    for (text, host) in accepted {
      XCTAssertEqual(try RelayAddress(text).host, host, text)
    }
  }

  func testRelayAddressLengthLimits() throws {
    let label = String(repeating: "a", count: 63)
    let longest = [label, label, label, String(repeating: "a", count: 61)].joined(separator: ".")
    XCTAssertEqual(longest.count, 253)
    XCTAssertEqual(try RelayAddress(longest).host, longest)
    assertRefused(.notAHostName, longest + "a") { try RelayAddress($0) }
    assertRefused(.notAHostName, label + "a.test") { try RelayAddress($0) }
  }

  func testRelayAddressRefusesUnencryptedConnections() {
    for text in ["http://relay.rook.test", "HTTP://relay.rook.test/"] {
      assertRefused(.unencryptedRelay, text) { try RelayAddress($0) }
    }
  }

  func testRelayAddressRefusesEverythingBesidesTheHost() {
    let refused = [
      "relay.rook.test:443",
      "https://relay.rook.test:8443/",
      "relay.rook.test:",
      "https://relay.rook.test/health",
      "https://relay.rook.test//",
      "relay.rook.test/",
      "https:///relay.rook.test",
      "https://relay.rook.test?x=1",
      "https://relay.rook.test/?",
      "https://relay.rook.test#x",
      "https://user@relay.rook.test",
      "https://user:@relay.rook.test",
      "https://relay.rook.test@other.test",
      "https://https://relay.rook.test",
      "ftp://relay.rook.test",
      "//relay.rook.test",
      "https\u{FF1A}//relay.test",
      "relay.test:443:80",
      // Only hexadecimal letters, but one colon doesn't make it an IPv6 address.
      "ace.fade:443",
    ]
    for text in refused {
      assertRefused(.moreThanAHostName, text) { try RelayAddress($0) }
    }
  }

  func testRelayAddressRefusesInvalidHostNames() {
    let refused = [
      "https://",
      "relay",
      "relay.",
      ".relay.test",
      "relay..test",
      "relay.test.",
      "-relay.test",
      "relay-.test",
      "relay.-test",
      "rel_ay.test",
      "rel ay.test",
      "relay\n.test",
      "relay%2Etest",
      "relay\\.test",
      // Characters that look like, or fold to, the allowed ones.
      "r\u{0435}lay.test",
      "\u{212A}elay.test",
      "relay\u{3002}test",
      "relay\u{FF0E}test",
      "relay\u{2024}test",
      "relay\u{2044}x.test",
      "relay\u{00AD}.test",
      "relay\u{200B}.test",
      "relay\u{0301}.test",
      "relay\u{202E}.test",
      "relay\0.test",
    ]
    for text in refused {
      assertRefused(.notAHostName, text) { try RelayAddress($0) }
    }
  }

  func testRelayAddressRefusesIPAddressesAndLocalNames() {
    let refused = [
      "192.168.1.1",
      "https://8.8.8.8/",
      "127.1",
      "2130706433",
      "relay.test.1",
      "0x7f.0.0.0x1",
      "127.0.0.0x",
      "0x7f000001",
      "[::1]",
      "https://[fe80::1]/",
      "::1",
      "fe80::1",
      "2001:db8::192.0.2.1",
      "localhost",
      "relay.localhost",
      "relay.local",
      "RELAY.LOCAL",
      "relay.internal",
      "relay.lan",
      "relay.home",
      "relay.home.arpa",
      "1.1.168.192.in-addr.arpa",
      "relay.localdomain",
      "relay.intranet",
      "relay.corp",
      "relay.private",
      "relay.fritz.box",
      "fritz.box",
    ]
    for text in refused {
      assertRefused(.notAPublicHost, text) { try RelayAddress($0) }
    }
  }

  func testRelayAddressRefusesExampleHosts() {
    for text in ["example.com", "relay.example.com", "https://Dev-Relay.Example.com/"] {
      assertRefused(.exampleRelay, text) { try RelayAddress($0) }
    }
  }

  func testExampleHostInTheMessageIsItselfRefused() throws {
    let message = ConnectionValueError.notAHostName.localizedDescription
    let host = try XCTUnwrap(message.split(separator: " ").last).dropLast()
    assertRefused(.exampleRelay, String(host)) { try RelayAddress($0) }
  }

  // MARK: - Mix-ups

  func testEmptyValuesAreRefused() {
    for text in [
      "", " \n\t", "\u{200B}", "\u{FEFF}", "\u{200E}", "\u{00AD}", " \u{FEFF}\n\u{200B} ",
    ] {
      assertRefused(.empty, text) { try GoogleSignInID($0) }
      assertRefused(.empty, text) { try MicrosoftSignInID($0) }
      assertRefused(.empty, text) { try RelayAddress($0) }
    }
  }

  func testClientSecretHasItsOwnMessage() {
    for text in [
      "GOCSPX-" + "made-up",
      " GOCSPX-",
      "\u{FEFF}GOCSPX-" + "made-up",
      "GOCSPX-a\u{2026}",
    ] {
      assertRefused(.clientSecret, text) { try GoogleSignInID($0) }
      assertRefused(.clientSecret, text) { try MicrosoftSignInID($0) }
      assertRefused(.clientSecret, text) { try RelayAddress($0) }
    }
    XCTAssertEqual(
      ConnectionValueError.clientSecret.localizedDescription,
      "This is a client secret. Rook never needs it."
    )
  }

  func testIDsInTheWrongFieldHaveTheirOwnMessage() {
    assertRefused(.googleIDInWrongField, googleID()) { try MicrosoftSignInID($0) }
    for text in [googleID(), "https://\(googleID())", "https://\(googleID())/"] {
      assertRefused(.googleIDInWrongField, text) { try RelayAddress($0) }
    }
    assertRefused(.microsoftIDInWrongField, microsoftID) { try GoogleSignInID($0) }
    assertRefused(.microsoftIDInWrongField, microsoftID.uppercased()) { try GoogleSignInID($0) }
  }

  func testEveryRefusalHasADifferentMessage() {
    let messages = ConnectionValueError.allCases.map(\.localizedDescription)
    XCTAssertEqual(Set(messages).count, ConnectionValueError.allCases.count)
    for (error, message) in zip(ConnectionValueError.allCases, messages) {
      XCTAssertEqual(message, error.errorDescription)
    }
  }

  // MARK: - Built-in values

  func testBuiltInListKeepsOrderAndNames() {
    let list = GoogleSignInID.parseList(
      "home=\(googleID("111111")), \(googleID("222222")) ,Work 2 = \(googleID("333333"))"
    )
    XCTAssertEqual(list.map(\.id), [googleID("111111"), googleID("222222"), googleID("333333")])
    XCTAssertEqual(list.map(\.name), ["home", nil, "Work 2"])
  }

  func testBuiltInListDropsDuplicates() {
    let list = GoogleSignInID.parseList(
      "home=\(googleID()),work=\(googleID().uppercased()),\(googleID())"
    )
    XCTAssertEqual(list, [try GoogleSignInID(googleID(), name: "home")])
  }

  func testBuiltInListSkipsOnlyBadEntries() {
    let good = googleID("222222")
    let bad = [
      "", "home=", "=\(googleID())", "me@example.com=\(googleID())", "a=b=\(googleID())",
      "PLACEHOLDER_GOOGLE_IOS_CLIENT_ID.apps.googleusercontent.com", microsoftID,
    ]
    for entry in bad {
      XCTAssertEqual(GoogleSignInID.parseList("\(entry),\(good)").map(\.id), [good], entry)
      XCTAssertEqual(GoogleSignInID.parseList("\(good),\(entry)").map(\.id), [good], entry)
    }
    XCTAssertEqual(GoogleSignInID.parseList(""), [])
  }

  func testBuiltInSettingsFromInfoDictionary() {
    let builtIn = BuiltInConnectionSettings(infoDictionary: [
      "GOOGLE_IOS_CLIENT_IDS": "home=\(googleID())",
      "MICROSOFT_IOS_CLIENT_ID": microsoftID,
      "WORKER_HOST": "relay.rook.test",
    ])
    XCTAssertEqual(builtIn.googleIDs.map(\.id), [googleID()])
    XCTAssertEqual(builtIn.microsoftID?.id, microsoftID)
    XCTAssertEqual(builtIn.relayAddress?.host, "relay.rook.test")
  }

  func testBuiltInPlaceholdersCountAsNotSet() {
    let notSet: [[String: Any]] = [
      [:],
      [
        "GOOGLE_IOS_CLIENT_IDS": "PLACEHOLDER_GOOGLE_IOS_CLIENT_ID.apps.googleusercontent.com",
        "MICROSOFT_IOS_CLIENT_ID": "00000000-0000-0000-0000-000000000001",
        "WORKER_HOST": "dev-relay.example.com",
      ],
      [
        "GOOGLE_IOS_CLIENT_IDS": "$(GOOGLE_IOS_CLIENT_IDS)",
        "MICROSOFT_IOS_CLIENT_ID": "",
        "WORKER_HOST": "$(WORKER_HOST)",
      ],
      ["GOOGLE_IOS_CLIENT_IDS": 1, "MICROSOFT_IOS_CLIENT_ID": [microsoftID], "WORKER_HOST": true],
    ]
    for dictionary in notSet {
      XCTAssertEqual(
        BuiltInConnectionSettings(infoDictionary: dictionary),
        BuiltInConnectionSettings()
      )
    }
  }

  // MARK: - Effective values

  func testEffectiveGoogleIDsAreEnteredThenBuiltInWithoutDuplicates() throws {
    let effective = EffectiveConnectionSettings(
      saved: SavedConnectionSettings(googleIDs: [
        try GoogleSignInID(googleID("333333")), try GoogleSignInID(googleID("111111")),
        try GoogleSignInID(googleID("333333")),
      ]),
      builtIn: BuiltInConnectionSettings(googleIDs: [
        try GoogleSignInID(googleID("111111"), name: "home"),
        try GoogleSignInID(googleID("222222"), name: "work"),
      ])
    )
    XCTAssertEqual(
      effective.googleIDs.map(\.id),
      [googleID("333333"), googleID("111111"), googleID("222222")]
    )
  }

  func testEffectiveSingleValuesPreferEnteredThenBuiltInThenNone() throws {
    let saved = SavedConnectionSettings(
      microsoftID: try MicrosoftSignInID(microsoftID),
      relayAddress: try RelayAddress("mine.rook.test")
    )
    let builtIn = BuiltInConnectionSettings(
      microsoftID: try MicrosoftSignInID(otherMicrosoftID),
      relayAddress: try RelayAddress("built-in.rook.test")
    )

    let entered = EffectiveConnectionSettings(saved: saved, builtIn: builtIn)
    XCTAssertEqual(entered.microsoftID, saved.microsoftID)
    XCTAssertEqual(entered.relayAddress, saved.relayAddress)

    let fallback = EffectiveConnectionSettings(saved: SavedConnectionSettings(), builtIn: builtIn)
    XCTAssertEqual(fallback.microsoftID, builtIn.microsoftID)
    XCTAssertEqual(fallback.relayAddress, builtIn.relayAddress)

    let none = EffectiveConnectionSettings(
      saved: SavedConnectionSettings(),
      builtIn: BuiltInConnectionSettings()
    )
    XCTAssertEqual(none.googleIDs, [])
    XCTAssertNil(none.microsoftID)
    XCTAssertNil(none.relayAddress)
  }

  func testEffectiveSettingsTellWhenAFallbackReplacesAnUnreadableValue() throws {
    let builtIn = BuiltInConnectionSettings(relayAddress: try RelayAddress("built-in.rook.test"))
    store(#"{"relayAddress": "relay.local"}"#)
    let fallback = EffectiveConnectionSettings(
      saved: SavedConnectionSettings.load(from: defaults),
      builtIn: builtIn
    )
    XCTAssertEqual(fallback.relayAddress, builtIn.relayAddress)
    XCTAssertTrue(fallback.hasUnreadableValues)

    let plain = EffectiveConnectionSettings(saved: SavedConnectionSettings(), builtIn: builtIn)
    XCTAssertFalse(plain.hasUnreadableValues)
  }

  // MARK: - Storage

  private let storageKey = "com.rookmail.Rook.connectionSettings.v1"

  func testSavedSettingsRoundTripUnderTheirOwnKey() throws {
    var settings = SavedConnectionSettings(
      googleIDs: [
        try GoogleSignInID(googleID("111111"), name: "home"),
        try GoogleSignInID(googleID("222222")),
      ],
      microsoftID: try MicrosoftSignInID(microsoftID),
      relayAddress: try RelayAddress("relay.rook.test")
    )
    settings.save(to: defaults)
    XCTAssertNotNil(defaults.data(forKey: storageKey))
    XCTAssertEqual(SavedConnectionSettings.load(from: defaults), settings)
    XCTAssertEqual(AppSettings.load(from: defaults), AppSettings())

    var empty = SavedConnectionSettings()
    empty.save(to: defaults)
    XCTAssertEqual(SavedConnectionSettings.load(from: defaults), empty)

    SavedConnectionSettings.clear(in: defaults)
    XCTAssertNil(defaults.object(forKey: storageKey))
    XCTAssertEqual(SavedConnectionSettings.load(from: defaults), SavedConnectionSettings())
  }

  func testSavingReplacesUnreadableValues() throws {
    store(#"{"microsoftID": "x", "relayAddress": "relay.local"}"#)
    var settings = SavedConnectionSettings.load(from: defaults)
    XCTAssertTrue(settings.hasUnreadableValues)

    settings.relayAddress = try RelayAddress("relay.rook.test")
    XCTAssertTrue(settings.hasUnreadableValues)
    settings.save(to: defaults)
    XCTAssertFalse(settings.hasUnreadableValues)
    XCTAssertEqual(SavedConnectionSettings.load(from: defaults), settings)
    XCTAssertEqual(settings.relayAddress?.host, "relay.rook.test")
  }

  func testStoredFormat() throws {
    store(
      """
      {"googleIDs": [{"id": "\(googleID())", "name": "home"}, {"id": "\(googleID("222222"))"}],
       "microsoftID": "\(microsoftID)", "relayAddress": "relay.rook.test"}
      """
    )
    XCTAssertEqual(
      SavedConnectionSettings.load(from: defaults),
      SavedConnectionSettings(
        googleIDs: [
          try GoogleSignInID(googleID(), name: "home"), try GoogleSignInID(googleID("222222")),
        ],
        microsoftID: try MicrosoftSignInID(microsoftID),
        relayAddress: try RelayAddress("relay.rook.test")
      )
    )
  }

  func testStoredValuesAreCheckedAgainAndOnlyBadOnesIgnored() throws {
    store(
      """
      {"googleIDs": [{"id": "nonsense"}, 7, {"id": "\(googleID("222222"))"}, null,
                     {"id": "\(googleID("333333"))", "name": "me@example.com"}],
       "microsoftID": "00000000-0000-0000-0000-000000000001",
       "relayAddress": "relay.rook.test"}
      """
    )
    let stored = defaults.data(forKey: storageKey)
    var settings = SavedConnectionSettings.load(from: defaults)
    XCTAssertEqual(defaults.data(forKey: storageKey), stored)
    XCTAssertEqual(settings.googleIDs.map(\.id), [googleID("222222")])
    XCTAssertNil(settings.microsoftID)
    XCTAssertEqual(settings.relayAddress?.host, "relay.rook.test")

    store(
      """
      {"googleIDs": "\(googleID())", "microsoftID": "\(microsoftID)",
       "relayAddress": "http://relay.rook.test"}
      """
    )
    settings = SavedConnectionSettings.load(from: defaults)
    XCTAssertEqual(settings.googleIDs, [])
    XCTAssertEqual(settings.microsoftID?.id, microsoftID)
    XCTAssertNil(settings.relayAddress)
  }

  func testLoadingUnreadableSettingsGivesNoneAndLeavesTheStoredValueAlone() {
    XCTAssertEqual(SavedConnectionSettings.load(from: defaults), SavedConnectionSettings())
    XCTAssertNil(defaults.object(forKey: storageKey))

    for unreadable in [Data("not JSON".utf8) as NSData, "a string" as NSString] as [NSObject] {
      defaults.set(unreadable, forKey: storageKey)
      let settings = SavedConnectionSettings.load(from: defaults)
      XCTAssertEqual(settings.googleIDs, [])
      XCTAssertNil(settings.microsoftID)
      XCTAssertNil(settings.relayAddress)
      XCTAssertTrue(settings.hasUnreadableValues)
      XCTAssertEqual(defaults.object(forKey: storageKey) as? NSObject, unreadable)
    }
  }

  func testUnreadableValuesAreReported() {
    let readable = [
      "{}",
      #"{"googleIDs": [], "microsoftID": null, "relayAddress": "relay.rook.test"}"#,
    ]
    for json in readable {
      store(json)
      XCTAssertFalse(SavedConnectionSettings.load(from: defaults).hasUnreadableValues, json)
    }

    let unreadable = [
      #"{"googleIDs": "x"}"#, #"{"googleIDs": [{"id": "x"}]}"#, #"{"microsoftID": "x"}"#,
      #"{"relayAddress": "relay.local"}"#, #"{"relayAddress": {"host": "relay.rook.test"}}"#,
    ]
    for json in unreadable {
      store(json)
      XCTAssertTrue(SavedConnectionSettings.load(from: defaults).hasUnreadableValues, json)
    }
  }

  // MARK: - Helpers

  private func store(_ json: String) {
    defaults.set(Data(json.utf8), forKey: storageKey)
  }

  private func assertRefused<Value>(
    _ expected: ConnectionValueError,
    _ text: String,
    file: StaticString = #filePath,
    line: UInt = #line,
    _ make: (String) throws -> Value
  ) {
    XCTAssertThrowsError(try make(text), text.debugDescription, file: file, line: line) { error in
      XCTAssertEqual(
        error as? ConnectionValueError,
        expected,
        text.debugDescription,
        file: file,
        line: line
      )
    }
  }
}
