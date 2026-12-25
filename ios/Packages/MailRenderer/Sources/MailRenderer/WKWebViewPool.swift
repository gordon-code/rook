import Foundation
import MailCore
import UIKit
import WebKit

public struct MailtoDraft: Sendable, Equatable {
  public let to: [String]
  public let cc: [String]
  public let bcc: [String]
  public let subject: String
  public let body: String

  public init(
    to: [String] = [],
    cc: [String] = [],
    bcc: [String] = [],
    subject: String = "",
    body: String = ""
  ) {
    self.to = to
    self.cc = cc
    self.bcc = bcc
    self.subject = subject
    self.body = body
  }

  public static func parse(from url: URL) -> MailtoDraft? {
    guard url.scheme?.lowercased() == "mailto" else { return nil }
    guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
      return nil
    }

    var toList = splitAddresses(components.path)
    var ccList: [String] = []
    var bccList: [String] = []
    var subject = ""
    var body = ""

    for item in components.queryItems ?? [] {
      let key = item.name.lowercased()
      let rawValue = stripHeaderInjectionChars(item.value ?? "")
      switch key {
      case "to":
        toList.append(contentsOf: splitAddresses(rawValue))
      case "cc":
        ccList.append(contentsOf: splitAddresses(rawValue))
      case "bcc":
        bccList.append(contentsOf: splitAddresses(rawValue))
      case "subject":
        if subject.isEmpty {
          subject = rawValue
        }
      case "body":
        if body.isEmpty {
          body = rawValue
        }
      default:
        // Strictly ignore attach, from, x-*, and any other non-allowlisted parameters
        break
      }
    }

    return MailtoDraft(
      to: toList,
      cc: ccList,
      bcc: bccList,
      subject: subject,
      body: body
    )
  }

  private static func splitAddresses(_ raw: String) -> [String] {
    stripHeaderInjectionChars(raw)
      .split(separator: ",")
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
      .filter { !$0.isEmpty }
  }

  private static func stripHeaderInjectionChars(_ value: String) -> String {
    value.replacingOccurrences(of: "\r", with: "")
      .replacingOccurrences(of: "\n", with: "")
      .replacingOccurrences(of: "\0", with: "")
  }
}

public enum LinkDecision: Sendable, Equatable {
  case openExternal(URL, requiresWarning: Bool)
  case openMailto(MailtoDraft)
  case blocked
}

public enum LinkGuard {
  public static func evaluate(_ url: URL, visibleText: String? = nil) -> LinkDecision {
    guard let scheme = url.scheme?.lowercased() else {
      return .blocked
    }

    if scheme == "mailto" {
      if let draft = MailtoDraft.parse(from: url) {
        return .openMailto(draft)
      }
      return .blocked
    }

    guard scheme == "https" || scheme == "http" else {
      return .blocked
    }

    guard let host = url.host?.lowercased(), !host.isEmpty else {
      return .blocked
    }

    var requiresWarning = false

    // Detect punycode or non-ASCII IDN homographs
    if host.contains("xn--") || !host.allSatisfy({ $0.isASCII }) {
      requiresWarning = true
    }

    // Detect mismatched visible-URL vs href host
    if !requiresWarning, let visibleText, let visibleHost = extractVisibleHost(from: visibleText) {
      let normalizedActual = stripWWW(host)
      let normalizedVisible = stripWWW(visibleHost.lowercased())
      if normalizedActual != normalizedVisible {
        requiresWarning = true
      }
    }

    return .openExternal(url, requiresWarning: requiresWarning)
  }

  private static func stripWWW(_ host: String) -> String {
    host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
  }

  private static func extractVisibleHost(from text: String) -> String? {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, !trimmed.contains(" ") else { return nil }

    let candidate: String
    if trimmed.lowercased().hasPrefix("http://") || trimmed.lowercased().hasPrefix("https://") {
      candidate = trimmed
    } else if trimmed.lowercased().hasPrefix("www.") {
      candidate = "https://\(trimmed)"
    } else if trimmed.contains(".") && !trimmed.contains("@") {
      candidate = "https://\(trimmed)"
    } else {
      return nil
    }

    guard let parsed = URL(string: candidate),
      let host = parsed.host,
      host.contains(".")
    else {
      return nil
    }
    return host
  }
}

@MainActor
public final class PooledWebView: NSObject, WKNavigationDelegate, WKUIDelegate {
  public let webView: WKWebView
  public let cidHandler: CIDSchemeHandler

  public var onHeightChange: ((CGFloat) -> Void)?
  public var onLinkActivated: ((LinkDecision) -> Void)?
  public var onLoadFinished: ((SanitizedHTML) -> Void)?
  public private(set) var activeContentRuleListIdentifier: String?

  private let sanitizer = HTMLSanitizer()
  private let ruleListStore: TrackerRuleListStore
  private var activeMessageNonce: String?
  private var currentSanitized: SanitizedHTML?
  private var currentForcedLight = false
  private var lastReportedHeight: CGFloat = 0
  private var lastClickedLinkText: String?
  private var loadGeneration: UInt64 = 0
  private var isResettingToBlank = false
  private var activeNavigation: WKNavigation?
  /// True from the first `load` until a purge completes with no newer `load` or reset.
  private var holdsContent = false

  public init(
    cidHandler: CIDSchemeHandler = CIDSchemeHandler(),
    ruleListStore: TrackerRuleListStore = .shared
  ) {
    self.cidHandler = cidHandler
    self.ruleListStore = ruleListStore

    let configuration = WKWebViewConfiguration()
    configuration.websiteDataStore = WKWebsiteDataStore.nonPersistent()
    configuration.defaultWebpagePreferences.allowsContentJavaScript = false
    configuration.setURLSchemeHandler(cidHandler, forURLScheme: CIDSchemeHandler.scheme)

    let controller = configuration.userContentController
    controller.addUserScript(DarkModeScript.makeUserScript())
    controller.addUserScript(Self.makeLayoutUserScript())

    let webView = WKWebView(frame: .zero, configuration: configuration)
    webView.scrollView.isScrollEnabled = false
    webView.scrollView.bounces = false
    webView.isOpaque = false
    webView.backgroundColor = .clear
    self.webView = webView

    super.init()

    let proxy = WeakScriptMessageProxy(target: self)
    controller.add(proxy, contentWorld: .defaultClient, name: Self.layoutMessageName)
    controller.add(proxy, contentWorld: .defaultClient, name: Self.linkClickMessageName)

    webView.navigationDelegate = self
    webView.uiDelegate = self
  }

  public func load(
    rawHTML: String,
    policy: RemoteImagePolicy,
    messageNonce: String,
    inlineAttachments: [String: Data] = [:],
    isForcedLight: Bool = false,
    allowRemoteImagesOverride: Bool = false
  ) async -> SanitizedHTML {
    loadGeneration &+= 1
    let generation = loadGeneration
    holdsContent = true

    if let previous = activeMessageNonce {
      cidHandler.revokeMessageNonce(previous)
    }

    let normalizedNonce = CIDSchemeHandler.normalizeNonce(messageNonce)
    activeMessageNonce = normalizedNonce
    currentForcedLight = isForcedLight
    lastReportedHeight = 0
    lastClickedLinkText = nil
    isResettingToBlank = false
    activeNavigation = nil

    if !inlineAttachments.isEmpty {
      cidHandler.registerAttachments(inlineAttachments, forMessageNonce: normalizedNonce)
    }

    let effectivePolicy: RemoteImagePolicy = allowRemoteImagesOverride ? .loadAll : policy
    let sanitizer = self.sanitizer
    let sanitized = await Task.detached(priority: .userInitiated) {
      sanitizer.sanitize(
        rawHTML,
        policy: policy,
        messageNonce: normalizedNonce,
        allowRemoteImagesOverride: allowRemoteImagesOverride
      )
    }.value

    guard !Task.isCancelled, generation == loadGeneration else {
      return sanitized
    }
    currentSanitized = sanitized

    webView.overrideUserInterfaceStyle = isForcedLight ? .light : .unspecified

    let controller = webView.configuration.userContentController
    controller.removeAllContentRuleLists()
    activeContentRuleListIdentifier = nil
    if let ruleList = try? await ruleListStore.ruleList(for: effectivePolicy),
      generation == loadGeneration
    {
      controller.add(ruleList)
      activeContentRuleListIdentifier = ruleList.identifier
    }

    guard generation == loadGeneration else {
      return sanitized
    }

    activeNavigation = webView.loadHTMLString(sanitized.html, baseURL: nil)
    return sanitized
  }

  public func setForcedLightMode(_ isForcedLight: Bool) {
    currentForcedLight = isForcedLight
    webView.overrideUserInterfaceStyle = isForcedLight ? .light : .unspecified
    let js =
      "window.__rookSetForceDarkMode && window.__rookSetForceDarkMode(\(isForcedLight ? "false" : "true"));"
    webView.evaluateJavaScript(js, in: nil, in: .defaultClient) { _ in }
  }

  public func resetForPool() async {
    loadGeneration &+= 1
    onHeightChange = nil
    onLinkActivated = nil
    onLoadFinished = nil
    currentSanitized = nil
    currentForcedLight = false
    lastReportedHeight = 0
    lastClickedLinkText = nil
    activeNavigation = nil

    if let nonce = activeMessageNonce {
      cidHandler.revokeMessageNonce(nonce)
      activeMessageNonce = nil
    }

    webView.overrideUserInterfaceStyle = .unspecified
    webView.configuration.userContentController.removeAllContentRuleLists()
    activeContentRuleListIdentifier = nil

    // With nothing loaded since the last purge there is no content or site data to remove.
    // WebKit suspends the process of an idle web view, and a purge waits for that process.
    guard holdsContent else {
      return
    }
    let generation = loadGeneration

    webView.stopLoading()
    isResettingToBlank = true
    if let blankURL = URL(string: "about:blank") {
      webView.load(URLRequest(url: blankURL))
    }

    let dataStore = webView.configuration.websiteDataStore
    let types = WKWebsiteDataStore.allWebsiteDataTypes()
    await dataStore.removeData(ofTypes: types, modifiedSince: .distantPast)
    if generation == loadGeneration {
      holdsContent = false
    }
  }

  // MARK: - WKNavigationDelegate

  public func webView(
    _ webView: WKWebView,
    decidePolicyFor navigationAction: WKNavigationAction,
    preferences: WKWebpagePreferences
  ) async -> (WKNavigationActionPolicy, WKWebpagePreferences) {
    preferences.allowsContentJavaScript = false

    guard let url = navigationAction.request.url else {
      return (.cancel, preferences)
    }

    if url.absoluteString == "about:blank" && navigationAction.navigationType == .other {
      return (.allow, preferences)
    }

    if navigationAction.navigationType == .linkActivated {
      let decision = LinkGuard.evaluate(url, visibleText: lastClickedLinkText)
      lastClickedLinkText = nil
      onLinkActivated?(decision)
      return (.cancel, preferences)
    }

    return (.cancel, preferences)
  }

  public func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    if isResettingToBlank {
      isResettingToBlank = false
      return
    }
    guard let activeNavigation, navigation === activeNavigation else {
      return
    }
    if currentForcedLight {
      setForcedLightMode(true)
    }
    webView.evaluateJavaScript(
      "window.__rookMeasureAndScale && window.__rookMeasureAndScale();",
      in: nil,
      in: .defaultClient
    ) { _ in }
    if let currentSanitized {
      onLoadFinished?(currentSanitized)
    }
  }

  // MARK: - WKUIDelegate

  public func webView(
    _ webView: WKWebView,
    createWebViewWith configuration: WKWebViewConfiguration,
    for navigationAction: WKNavigationAction,
    windowFeatures: WKWindowFeatures
  ) -> WKWebView? {
    if let url = navigationAction.request.url {
      let decision = LinkGuard.evaluate(url, visibleText: lastClickedLinkText)
      lastClickedLinkText = nil
      onLinkActivated?(decision)
    }
    return nil
  }

  // MARK: - Script Message Handling

  fileprivate func handleScriptMessage(_ message: WKScriptMessage) {
    if message.name == Self.layoutMessageName {
      if let number = message.body as? NSNumber {
        let rawHeight = CGFloat(number.doubleValue)
        let clamped = min(max(rawHeight, 0), 50_000)
        if abs(clamped - lastReportedHeight) >= 2.0 {
          lastReportedHeight = clamped
          onHeightChange?(clamped)
        }
      }
    } else if message.name == Self.linkClickMessageName {
      if let text = message.body as? String {
        lastClickedLinkText = text
      }
    }
  }

  // MARK: - Layout & Link Click Script

  private static let layoutMessageName = "rookLayout"
  private static let linkClickMessageName = "rookLinkClick"

  private static func makeLayoutUserScript() -> WKUserScript {
    let source = #"""
      (function() {
        'use strict';
        var timer = null;

        function scaleWideTables() {
          var body = document.body;
          if (!(body instanceof HTMLElement)) return;
          var vw = document.documentElement ? document.documentElement.clientWidth : window.innerWidth;
          if (!vw || vw <= 0) return;

          var tables = document.querySelectorAll('table');
          for (var i = 0; i < tables.length; i++) {
            var tbl = tables[i];
            if (!(tbl instanceof HTMLElement)) continue;
            tbl.style.transform = '';
            tbl.style.transformOrigin = '';
            var sw = tbl.scrollWidth;
            if (sw > vw) {
              var scale = Math.min(1, vw / sw);
              tbl.style.transformOrigin = 'top left';
              tbl.style.transform = 'scale(' + scale + ')';
            }
          }
          if (document.documentElement instanceof HTMLElement) {
            document.documentElement.style.overflowX = 'hidden';
          }
          body.style.overflowX = 'hidden';
        }

        function reportHeight() {
          var body = document.body;
          var docEl = document.documentElement;
          if (!(body instanceof HTMLElement) || !(docEl instanceof HTMLElement)) return;
          var h = Math.max(body.scrollHeight, docEl.scrollHeight);
          if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.rookLayout) {
            window.webkit.messageHandlers.rookLayout.postMessage(h);
          }
        }

        function scheduleMeasure() {
          if (timer !== null) {
            clearTimeout(timer);
          }
          timer = setTimeout(function() {
            timer = null;
            scaleWideTables();
            reportHeight();
          }, 50);
        }

        window.__rookMeasureAndScale = function() {
          scaleWideTables();
          reportHeight();
        };

        if (typeof ResizeObserver !== 'undefined' && document.body instanceof HTMLElement) {
          var ro = new ResizeObserver(function() {
            scheduleMeasure();
          });
          ro.observe(document.body);
        }

        document.addEventListener('click', function(evt) {
          var target = evt.target;
          while (target && !(target instanceof HTMLAnchorElement)) {
            target = target.parentNode;
          }
          if (target instanceof HTMLAnchorElement) {
            var txt = (target.textContent || '').trim();
            if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.rookLinkClick) {
              window.webkit.messageHandlers.rookLinkClick.postMessage(txt);
            }
          }
        }, true);
      })();
      """#
    return WKUserScript(
      source: source,
      injectionTime: .atDocumentEnd,
      forMainFrameOnly: true,
      in: .defaultClient
    )
  }
}

private final class WeakScriptMessageProxy: NSObject, WKScriptMessageHandler {
  private weak var target: PooledWebView?

  init(target: PooledWebView) {
    self.target = target
    super.init()
  }

  func userContentController(
    _ userContentController: WKUserContentController,
    didReceive message: WKScriptMessage
  ) {
    target?.handleScriptMessage(message)
  }
}

private final class WeakPooledWebViewBox {
  weak var value: PooledWebView?

  init(_ value: PooledWebView) {
    self.value = value
  }
}

@MainActor
public final class WKWebViewPool {
  public static let shared = WKWebViewPool()

  public let maxIdleCount: Int
  private var idlePool: [PooledWebView] = []
  private var checkedOutBoxes: [ObjectIdentifier: WeakPooledWebViewBox] = [:]
  private var checkedOutCount = 0

  public init(maxIdleCount: Int = 3) {
    self.maxIdleCount = max(1, maxIdleCount)
  }

  public var idleCount: Int {
    idlePool.count
  }

  public var activeCount: Int {
    checkedOutCount
  }

  public func prewarm(count: Int = 2) {
    let target = min(count, maxIdleCount)
    while idlePool.count < target {
      idlePool.append(PooledWebView())
    }
  }

  public func checkout() async -> PooledWebView {
    let instance: PooledWebView
    if let reused = idlePool.popLast() {
      instance = reused
    } else {
      instance = PooledWebView()
    }
    checkedOutBoxes[ObjectIdentifier(instance)] = WeakPooledWebViewBox(instance)
    checkedOutCount += 1
    return instance
  }

  public func returnWebView(_ pooled: PooledWebView) async {
    guard !idlePool.contains(where: { $0 === pooled }) else {
      return
    }
    let id = ObjectIdentifier(pooled)
    guard checkedOutBoxes.removeValue(forKey: id) != nil else {
      return
    }
    checkedOutCount = max(0, checkedOutCount - 1)
    await pooled.resetForPool()
    if idlePool.count < maxIdleCount && !idlePool.contains(where: { $0 === pooled }) {
      idlePool.append(pooled)
    }
  }

  public func clearAll() async {
    let idleToReset = idlePool
    idlePool.removeAll()

    var activeToReset: [PooledWebView] = []
    for (id, box) in checkedOutBoxes {
      if let instance = box.value {
        activeToReset.append(instance)
      } else {
        checkedOutBoxes.removeValue(forKey: id)
        checkedOutCount = max(0, checkedOutCount - 1)
      }
    }

    for pooled in idleToReset {
      await pooled.resetForPool()
    }
    for pooled in activeToReset {
      await pooled.resetForPool()
    }
  }
}
