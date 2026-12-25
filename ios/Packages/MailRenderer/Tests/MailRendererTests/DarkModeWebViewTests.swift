import Foundation
import MailCore
import UIKit
import WebKit
import XCTest

@testable import MailRenderer

@MainActor
final class DarkModeWebViewTests: XCTestCase {
  /// Puts the web view on screen. WebKit gives the process of an off-screen web view background
  /// priority, and on a busy machine it can then take minutes to load or purge a page.
  private func makeHostWindow(
    containing webView: WKWebView,
    userInterfaceStyle: UIUserInterfaceStyle = .dark
  ) -> UIWindow {
    let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 375, height: 667))
    window.overrideUserInterfaceStyle = userInterfaceStyle
    webView.frame = window.bounds
    window.addSubview(webView)
    window.isHidden = false
    window.layoutIfNeeded()
    return window
  }

  private func loadAndWait(
    _ pooled: PooledWebView,
    rawHTML: String,
    policy: RemoteImagePolicy,
    messageNonce: String,
    inlineAttachments: [String: Data] = [:]
  ) async -> SanitizedHTML {
    var sanitizedResult: SanitizedHTML?
    await withCheckedContinuation { continuation in
      var resumed = false
      pooled.onLoadFinished = { sanitized in
        sanitizedResult = sanitized
        if !resumed {
          resumed = true
          continuation.resume()
        }
      }
      Task {
        _ = await pooled.load(
          rawHTML: rawHTML,
          policy: policy,
          messageNonce: messageNonce,
          inlineAttachments: inlineAttachments
        )
      }
    }
    return sanitizedResult
      ?? SanitizedHTML(html: "", blockedImageCount: 0, hasNativeDarkMode: false)
  }

  private func evalDefaultClient(_ webView: WKWebView, _ script: String) async throws -> Any? {
    try await webView.evaluateJavaScript(script, in: nil, contentWorld: .defaultClient)
  }

  private func waitUntil(
    timeout: Duration = .seconds(2),
    pollInterval: Duration = .milliseconds(10),
    condition: () async throws -> Bool
  ) async throws -> Bool {
    let deadline = ContinuousClock.now + timeout
    while ContinuousClock.now < deadline {
      if try await condition() {
        return true
      }
      try await Task.sleep(for: pollInterval)
    }
    return try await condition()
  }

  private static func contrastRatio(rgb1: [Double], rgb2: [Double]) -> Double {
    func lum(_ c: [Double]) -> Double {
      func lin(_ v: Double) -> Double {
        let s = v / 255.0
        return s <= 0.03928 ? s / 12.92 : pow((s + 0.055) / 1.055, 2.4)
      }
      return 0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2])
    }
    let l1 = lum(rgb1)
    let l2 = lum(rgb2)
    let lighter = max(l1, l2)
    let darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)
  }

  func testTier1DarkModeContrastAndToggle() async throws {
    let pool = WKWebViewPool(maxIdleCount: 2)
    let pooled = await pool.checkout()
    let window = makeHostWindow(containing: pooled.webView)
    defer { window.isHidden = true }

    let rawHTML = """
      <body bgcolor="#ffffff">
        <div id="box" style="color: #000000; background-color: #ffffff;">Readable Text</div>
      </body>
      """

    _ = await loadAndWait(pooled, rawHTML: rawHTML, policy: .blockAll, messageNonce: "t1")

    let darkReady = try await waitUntil {
      let flag =
        try await self.evalDefaultClient(
          pooled.webView,
          "document.documentElement.classList.contains('data-mail-dark');"
        ) as? Bool
      return flag == true
    }
    XCTAssertTrue(darkReady)

    let darkResult =
      try await evalDefaultClient(
        pooled.webView,
        """
        (function() {
          var el = document.getElementById('box');
          var cs = window.getComputedStyle(el);
          return [cs.color, cs.backgroundColor, document.documentElement.classList.contains('data-mail-dark')];
        })();
        """
      ) as? [Any]

    let darkText = (darkResult?[0] as? String) ?? ""
    let darkBg = (darkResult?[1] as? String) ?? ""
    let hasDarkClass = (darkResult?[2] as? Bool) ?? false

    XCTAssertTrue(hasDarkClass)
    let textRGB = Self.parseRGBString(darkText)
    let bgRGB = Self.parseRGBString(darkBg)
    XCTAssertNotNil(textRGB)
    XCTAssertNotNil(bgRGB)
    if let textRGB, let bgRGB {
      XCTAssertGreaterThanOrEqual(Self.contrastRatio(rgb1: textRGB, rgb2: bgRGB), 4.5)
    }

    // Toggle Light Mode instantaneously without reload
    pooled.setForcedLightMode(true)
    let lightRestored = try await waitUntil {
      let flag =
        try await self.evalDefaultClient(
          pooled.webView,
          "document.documentElement.classList.contains('data-mail-dark');"
        ) as? Bool
      return flag == false
    }
    XCTAssertTrue(lightRestored)

    let lightResult =
      try await evalDefaultClient(
        pooled.webView,
        """
        (function() {
          var el = document.getElementById('box');
          var cs = window.getComputedStyle(el);
          return [cs.color, cs.backgroundColor, document.documentElement.classList.contains('data-mail-dark')];
        })();
        """
      ) as? [Any]

    let restoredText = (lightResult?[0] as? String) ?? ""
    let restoredBg = (lightResult?[1] as? String) ?? ""
    let stillHasDarkClass = (lightResult?[2] as? Bool) ?? true

    XCTAssertFalse(stillHasDarkClass)
    XCTAssertTrue(restoredText.contains("0, 0, 0"))
    XCTAssertTrue(restoredBg.contains("255, 255, 255"))

    await pool.returnWebView(pooled)
  }

  func testTier0NativeDarkModeAndLightToggle() async throws {
    let pool = WKWebViewPool(maxIdleCount: 2)
    let pooled = await pool.checkout()
    let window = makeHostWindow(containing: pooled.webView)
    defer { window.isHidden = true }

    let rawHTML = """
      <head>
        <meta name="color-scheme" content="light dark">
        <style>
          @media (prefers-color-scheme: dark) {
            body { background-color: #101010; color: #eeeeee; }
          }
        </style>
      </head>
      <body><p>Native Dark</p></body>
      """

    let sanitized = await loadAndWait(
      pooled,
      rawHTML: rawHTML,
      policy: .blockAll,
      messageNonce: "t0"
    )

    XCTAssertTrue(sanitized.hasNativeDarkMode)
    let jsNativeFlag =
      try await evalDefaultClient(pooled.webView, "window.__rookHasNativeDarkMode;") as? Bool
    XCTAssertEqual(jsNativeFlag, true)
    let hasForcedClass =
      try await evalDefaultClient(
        pooled.webView,
        "document.documentElement.classList.contains('data-mail-dark');"
      ) as? Bool
    XCTAssertEqual(hasForcedClass, false)

    pooled.setForcedLightMode(true)
    XCTAssertEqual(pooled.webView.overrideUserInterfaceStyle, .light)

    pooled.setForcedLightMode(false)
    XCTAssertEqual(pooled.webView.overrideUserInterfaceStyle, .unspecified)

    await pool.returnWebView(pooled)
  }

  func testImageFiltersTableScalingAndScriptBlocking() async throws {
    let pool = WKWebViewPool(maxIdleCount: 2)
    let pooled = await pool.checkout()
    let window = makeHostWindow(containing: pooled.webView)
    defer { window.isHidden = true }

    let pngData = Data(
      base64Encoded:
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
    )!

    let rawHTML = """
      <script>window.__pwned = true;</script>
      <img id="pic" src="cid:dot1">
      <table id="wide" width="600" style="width:600px;"><tr><td>Wide Cell</td></tr></table>
      """

    _ = await loadAndWait(
      pooled,
      rawHTML: rawHTML,
      policy: .blockAll,
      messageNonce: "Upper-Case-Nonce",
      inlineAttachments: ["dot1": pngData]
    )

    let checkScript = """
      (function() {
        var img = document.getElementById('pic');
        var imgFilter = window.getComputedStyle(img).filter;
        var rect = document.getElementById('wide').getBoundingClientRect();
        var docClientW = document.documentElement.clientWidth;
        var docScrollW = document.documentElement.scrollWidth;
        return [
          window.__pwned === undefined,
          imgFilter === 'none' || imgFilter === '',
          img.complete && img.naturalWidth === 1,
          rect.width <= docClientW + 1,
          docScrollW <= docClientW + 1
        ];
      })();
      """

    let ready = try await waitUntil {
      let checks = try await self.evalDefaultClient(pooled.webView, checkScript) as? [Bool]
      return checks == [true, true, true, true, true]
    }
    XCTAssertTrue(ready)

    await pool.returnWebView(pooled)
  }

  func testUIDelegateInterceptsCreateWebView() async {
    let pool = WKWebViewPool(maxIdleCount: 2)
    let pooled = await pool.checkout()

    var captured: LinkDecision?
    pooled.onLinkActivated = { decision in
      captured = decision
    }

    let request = URLRequest(url: URL(string: "https://xn--pple-43d.com/verify")!)
    let action = FakeNavigationAction(request: request)
    let created = pooled.webView(
      pooled.webView,
      createWebViewWith: WKWebViewConfiguration(),
      for: action,
      windowFeatures: WKWindowFeatures()
    )

    XCTAssertNil(created)
    XCTAssertEqual(
      captured,
      .openExternal(URL(string: "https://xn--pple-43d.com/verify")!, requiresWarning: true)
    )

    await pool.returnWebView(pooled)
  }

  func testPoolOverflowAndRecycleCleanup() async {
    let pool = WKWebViewPool(maxIdleCount: 3)
    pool.prewarm(count: 2)
    XCTAssertEqual(pool.idleCount, 2)

    var checkedOut: [PooledWebView] = []
    for _ in 0..<5 {
      checkedOut.append(await pool.checkout())
    }
    XCTAssertEqual(pool.activeCount, 5)
    XCTAssertEqual(pool.idleCount, 0)

    let pngData = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00])
    let first = checkedOut[0]
    let window = makeHostWindow(containing: first.webView)
    defer { window.isHidden = true }
    _ = await first.load(
      rawHTML: "<img src='cid:a'>",
      policy: .blockAll,
      messageNonce: "msg-a",
      inlineAttachments: ["a": pngData],
      isForcedLight: true,
      allowRemoteImagesOverride: true
    )

    for item in checkedOut {
      await pool.returnWebView(item)
    }
    XCTAssertEqual(pool.activeCount, 0)
    XCTAssertEqual(pool.idleCount, 3)
    XCTAssertEqual(first.webView.overrideUserInterfaceStyle, .unspecified)
    XCTAssertEqual(
      first.cidHandler.resolve(url: URL(string: "mail-cid://msg-a/a")!),
      .failure(.notFound)
    )
    XCTAssertNil(first.activeContentRuleListIdentifier)
  }

  func testTier1RespectsLightModeAndPreservesBackgroundImage() async throws {
    let pool = WKWebViewPool(maxIdleCount: 2)

    // 1. Light Mode: Tier 1 must NOT invert colors
    let lightPooled = await pool.checkout()
    let lightWindow = makeHostWindow(containing: lightPooled.webView, userInterfaceStyle: .light)
    defer { lightWindow.isHidden = true }

    let rawHTML = """
      <body bgcolor="#ffffff">
        <div id="box" style="color: #000000; background-color: #ffffff;">Light Mode Text</div>
        <div id="hero" style="color: #111111; background-color: #eeeeee; background-image: linear-gradient(#eee, #ccc);">Hero</div>
      </body>
      """

    _ = await loadAndWait(lightPooled, rawHTML: rawHTML, policy: .blockAll, messageNonce: "lm1")
    let lightHasDarkClass =
      try await evalDefaultClient(
        lightPooled.webView,
        "document.documentElement.classList.contains('data-mail-dark');"
      ) as? Bool
    XCTAssertEqual(lightHasDarkClass, false)
    let lightBoxBg =
      try await evalDefaultClient(
        lightPooled.webView,
        "window.getComputedStyle(document.getElementById('box')).backgroundColor;"
      ) as? String
    XCTAssertEqual(lightBoxBg?.contains("255, 255, 255"), true)
    await pool.returnWebView(lightPooled)

    // 2. Dark Mode: Tier 1 activates on #box, but preserves #hero with background-image
    let darkPooled = await pool.checkout()
    let darkWindow = makeHostWindow(containing: darkPooled.webView, userInterfaceStyle: .dark)
    defer { darkWindow.isHidden = true }

    _ = await loadAndWait(darkPooled, rawHTML: rawHTML, policy: .blockAll, messageNonce: "dm1")
    let darkReady = try await waitUntil {
      let flag =
        try await self.evalDefaultClient(
          darkPooled.webView,
          "document.documentElement.classList.contains('data-mail-dark');"
        ) as? Bool
      return flag == true
    }
    XCTAssertTrue(darkReady)

    let darkChecks =
      try await evalDefaultClient(
        darkPooled.webView,
        """
        (function() {
          var hero = document.getElementById('hero');
          var heroCs = window.getComputedStyle(hero);
          var boxCs = window.getComputedStyle(document.getElementById('box'));
          return [
            document.documentElement.classList.contains('data-mail-dark'),
            boxCs.backgroundColor,
            heroCs.color,
            heroCs.backgroundColor
          ];
        })();
        """
      ) as? [Any]

    XCTAssertEqual(darkChecks?[0] as? Bool, true)
    XCTAssertTrue(((darkChecks?[1] as? String) ?? "").contains("28, 28, 30"))
    XCTAssertTrue(((darkChecks?[2] as? String) ?? "").contains("17, 17, 17"))
    XCTAssertTrue(((darkChecks?[3] as? String) ?? "").contains("238, 238, 238"))

    await pool.returnWebView(darkPooled)
  }

  func testPoolDeduplicatesDoubleReturn() async {
    let pool = WKWebViewPool(maxIdleCount: 3)
    let p1 = await pool.checkout()
    let p2 = await pool.checkout()
    XCTAssertEqual(pool.activeCount, 2)
    XCTAssertEqual(pool.idleCount, 0)

    await pool.returnWebView(p1)
    await pool.returnWebView(p1)
    XCTAssertEqual(pool.activeCount, 1)
    XCTAssertEqual(pool.idleCount, 1)

    await pool.returnWebView(p2)
    XCTAssertEqual(pool.activeCount, 0)
    XCTAssertEqual(pool.idleCount, 2)
  }

  func testClearAllRevokesCIDNoncesAndResetsCheckedOutWebViewWithoutCorruptingActiveCount() async {
    let pool = WKWebViewPool(maxIdleCount: 3)
    pool.prewarm(count: 1)
    let idlePeer = await pool.checkout()
    await pool.returnWebView(idlePeer)
    XCTAssertEqual(pool.idleCount, 1)

    let active = await pool.checkout()
    let second = await pool.checkout()
    XCTAssertEqual(pool.activeCount, 2)
    let window = makeHostWindow(containing: active.webView)
    defer { window.isHidden = true }

    let pngData = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00])
    _ = await active.load(
      rawHTML: "<img src='cid:secret'>",
      policy: .blockAll,
      messageNonce: "active-nonce",
      inlineAttachments: ["secret": pngData],
      isForcedLight: true
    )

    let preClear = active.cidHandler.resolve(url: URL(string: "mail-cid://active-nonce/secret")!)
    XCTAssertEqual(try? preClear.get().mimeType, "image/png")

    await pool.clearAll()

    // Active count must remain 2 while checked-out instances are still held by callers
    XCTAssertEqual(pool.activeCount, 2)
    XCTAssertEqual(pool.idleCount, 0)
    // Checked-out instance was reset: CID nonces revoked, style/rules cleared
    XCTAssertEqual(
      active.cidHandler.resolve(url: URL(string: "mail-cid://active-nonce/secret")!),
      .failure(.notFound)
    )
    XCTAssertEqual(active.webView.overrideUserInterfaceStyle, .unspecified)
    XCTAssertNil(active.activeContentRuleListIdentifier)
    // Every pooled web view keeps its own non-persistent store, so nothing reaches disk
    XCTAssertFalse(active.webView.configuration.websiteDataStore.isPersistent)
    XCTAssertFalse(second.webView.configuration.websiteDataStore.isPersistent)

    // Returning both checked-out instances brings activeCount cleanly back to 0
    await pool.returnWebView(active)
    await pool.returnWebView(second)
    XCTAssertEqual(pool.activeCount, 0)
    XCTAssertEqual(pool.idleCount, 2)
  }

  func testReturningWebViewPurgesSiteDataAfterEveryLoad() async throws {
    let pool = WKWebViewPool(maxIdleCount: 1)
    let cookie = try XCTUnwrap(
      HTTPCookie(properties: [
        .name: "tracker", .value: "1", .domain: "example.com", .path: "/",
      ])
    )

    // The second round reuses a web view whose previous content was already purged
    for round in 1...2 {
      let pooled = await pool.checkout()
      let window = makeHostWindow(containing: pooled.webView)
      defer { window.isHidden = true }
      _ = await pooled.load(
        rawHTML: "<p>Hello</p>",
        policy: .blockAll,
        messageNonce: "round-\(round)"
      )
      let cookieStore = pooled.webView.configuration.websiteDataStore.httpCookieStore
      await cookieStore.setCookie(cookie)
      let cookiesBefore = await cookieStore.allCookies()
      XCTAssertEqual(cookiesBefore.count, 1, "round \(round)")

      await pool.returnWebView(pooled)
      let cookiesAfter = await cookieStore.allCookies()
      XCTAssertTrue(cookiesAfter.isEmpty, "round \(round)")
    }
  }

  func testLoadDuringPendingPurgeIsPurgedByNextReset() async throws {
    let pooled = PooledWebView()
    let window = makeHostWindow(containing: pooled.webView)
    defer { window.isHidden = true }
    _ = await pooled.load(rawHTML: "<p>First</p>", policy: .blockAll, messageNonce: "first")

    // The load starts once the reset has suspended, so the reset must not mark it as purged
    let reset = Task { await pooled.resetForPool() }
    await Task.yield()
    _ = await pooled.load(rawHTML: "<p>Second</p>", policy: .blockAll, messageNonce: "second")
    await reset.value

    let cookie = try XCTUnwrap(
      HTTPCookie(properties: [
        .name: "tracker", .value: "1", .domain: "example.com", .path: "/",
      ])
    )
    let cookieStore = pooled.webView.configuration.websiteDataStore.httpCookieStore
    await cookieStore.setCookie(cookie)

    await pooled.resetForPool()
    let cookiesAfter = await cookieStore.allCookies()
    XCTAssertTrue(cookiesAfter.isEmpty)
  }

  private static func parseRGBString(_ str: String) -> [Double]? {
    guard let start = str.firstIndex(of: "("),
      let end = str.lastIndex(of: ")")
    else { return nil }
    let inner = str[str.index(after: start)..<end]
    let parts = inner.split(separator: ",").compactMap {
      Double($0.trimmingCharacters(in: .whitespaces))
    }
    guard parts.count >= 3 else { return nil }
    return Array(parts.prefix(3))
  }
}

private final class FakeNavigationAction: WKNavigationAction {
  private let _request: URLRequest

  init(request: URLRequest) {
    self._request = request
    super.init()
  }

  override var request: URLRequest {
    _request
  }
}
