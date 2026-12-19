import Foundation
import MailCore
import Testing
import UIKit
import WebKit

@testable import MailRenderer

@Suite("DarkMode & WKWebViewPool Offscreen Integration Tests")
@MainActor
struct DarkModeWebViewTests {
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
    try? await Task.sleep(for: .milliseconds(100))
    return sanitizedResult
      ?? SanitizedHTML(html: "", blockedImageCount: 0, hasNativeDarkMode: false)
  }

  private func evalDefaultClient(_ webView: WKWebView, _ script: String) async throws -> Any? {
    try await webView.evaluateJavaScript(script, in: nil, contentWorld: .defaultClient)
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

  @Test(
    "Tier 1 dark mode remaps inline light styles and bgcolor to WCAG AA >= 4.5:1 and restores on Light Mode toggle"
  )
  func tier1DarkModeContrastAndToggle() async throws {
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

    #expect(hasDarkClass == true)
    let textRGB = Self.parseRGBString(darkText)
    let bgRGB = Self.parseRGBString(darkBg)
    #expect(textRGB != nil && bgRGB != nil)
    if let textRGB, let bgRGB {
      #expect(Self.contrastRatio(rgb1: textRGB, rgb2: bgRGB) >= 4.5)
    }

    // Toggle Light Mode instantaneously without reload
    pooled.setForcedLightMode(true)
    try? await Task.sleep(for: .milliseconds(30))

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

    #expect(stillHasDarkClass == false)
    #expect(restoredText.contains("0, 0, 0"))
    #expect(restoredBg.contains("255, 255, 255"))

    await pool.returnWebView(pooled)
  }

  @Test(
    "Tier 0 preserves native @media (prefers-color-scheme: dark) emails and toggles overrideUserInterfaceStyle"
  )
  func tier0NativeDarkModeAndLightToggle() async throws {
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

    #expect(sanitized.hasNativeDarkMode == true)
    let jsNativeFlag =
      try await evalDefaultClient(pooled.webView, "window.__rookHasNativeDarkMode;") as? Bool
    #expect(jsNativeFlag == true)
    let hasForcedClass =
      try await evalDefaultClient(
        pooled.webView,
        "document.documentElement.classList.contains('data-mail-dark');"
      ) as? Bool
    #expect(hasForcedClass == false)

    pooled.setForcedLightMode(true)
    #expect(pooled.webView.overrideUserInterfaceStyle == .light)

    pooled.setForcedLightMode(false)
    #expect(pooled.webView.overrideUserInterfaceStyle == .unspecified)

    await pool.returnWebView(pooled)
  }

  @Test("Leaves <img> filters untouched, scales 600px tables, and blocks <script> execution")
  func imageFiltersTableScalingAndScriptBlocking() async throws {
    let pool = WKWebViewPool(maxIdleCount: 2)
    let pooled = await pool.checkout()
    let window = makeHostWindow(containing: pooled.webView)
    defer { window.isHidden = true }

    // 1x1 transparent PNG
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

    // Wait briefly for CID image decode + layout measure
    try? await Task.sleep(for: .milliseconds(100))

    let checks =
      try await evalDefaultClient(
        pooled.webView,
        """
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
      ) as? [Bool]

    #expect(checks == [true, true, true, true, true])

    await pool.returnWebView(pooled)
  }

  @Test("WKUIDelegate intercepts target=_blank links and returns nil")
  func uiDelegateInterceptsCreateWebView() async {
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

    #expect(created == nil)
    #expect(
      captured
        == .openExternal(URL(string: "https://xn--pple-43d.com/verify")!, requiresWarning: true)
    )

    await pool.returnWebView(pooled)
  }

  @Test("Pool recycle cleans up rule lists/CIDs and allocates overflow beyond 3 instances")
  func poolOverflowAndRecycleCleanup() async {
    let pool = WKWebViewPool(maxIdleCount: 3)
    pool.prewarm(count: 2)
    #expect(pool.idleCount == 2)

    var checkedOut: [PooledWebView] = []
    for _ in 0..<5 {
      checkedOut.append(await pool.checkout())
    }
    #expect(pool.activeCount == 5)
    #expect(pool.idleCount == 0)

    let pngData = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00])
    let first = checkedOut[0]
    _ = await first.load(
      rawHTML: "<img src='cid:a'>",
      policy: .blockAll,
      messageNonce: "msg-a",
      inlineAttachments: ["a": pngData],
      isForcedLight: true,
      allowRemoteImagesOverride: true
    )

    // Return all 5; pool caps idle at 3 and evicts overflow
    for item in checkedOut {
      await pool.returnWebView(item)
    }
    #expect(pool.activeCount == 0)
    #expect(pool.idleCount == 3)
    #expect(first.webView.overrideUserInterfaceStyle == .unspecified)
    #expect(
      first.cidHandler.resolve(url: URL(string: "mail-cid://msg-a/a")!) == .failure(.notFound)
    )
    #expect(first.activeContentRuleListIdentifier == nil)
  }

  @Test("Tier 1 dark mode respects Light Mode and preserves elements with CSS background-image")
  func tier1RespectsLightModeAndPreservesBackgroundImage() async throws {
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
    #expect(lightHasDarkClass == false)
    let lightBoxBg =
      try await evalDefaultClient(
        lightPooled.webView,
        "window.getComputedStyle(document.getElementById('box')).backgroundColor;"
      ) as? String
    #expect(lightBoxBg?.contains("255, 255, 255") == true)
    await pool.returnWebView(lightPooled)

    // 2. Dark Mode: Tier 1 activates on #box, but preserves #hero with background-image
    let darkPooled = await pool.checkout()
    let darkWindow = makeHostWindow(containing: darkPooled.webView, userInterfaceStyle: .dark)
    defer { darkWindow.isHidden = true }

    _ = await loadAndWait(darkPooled, rawHTML: rawHTML, policy: .blockAll, messageNonce: "dm1")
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

    #expect((darkChecks?[0] as? Bool) == true)
    #expect(((darkChecks?[1] as? String) ?? "").contains("28, 28, 30"))
    #expect(((darkChecks?[2] as? String) ?? "").contains("17, 17, 17"))
    #expect(((darkChecks?[3] as? String) ?? "").contains("238, 238, 238"))

    await pool.returnWebView(darkPooled)
  }

  @Test("WKWebViewPool.returnWebView deduplicates double-returns")
  func poolDeduplicatesDoubleReturn() async {
    let pool = WKWebViewPool(maxIdleCount: 3)
    let p1 = await pool.checkout()
    let p2 = await pool.checkout()
    #expect(pool.activeCount == 2)
    #expect(pool.idleCount == 0)

    await pool.returnWebView(p1)
    await pool.returnWebView(p1)
    #expect(pool.activeCount == 1)
    #expect(pool.idleCount == 1)

    await pool.returnWebView(p2)
    #expect(pool.activeCount == 0)
    #expect(pool.idleCount == 2)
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
