import Foundation
import MailCore
import XCTest

@testable import MailRenderer

final class HTMLSanitizerTests: XCTestCase {
  private let sanitizer = HTMLSanitizer()

  func testStripsXSSAndUnsafeAttributes() {
    let raw = """
      <html>
      <head>
        <meta http-equiv="refresh" content="0;url=https://evil.example">
        <meta http-equiv="Content-Security-Policy" content="default-src *">
        <base href="https://evil.example/">
        <link rel="stylesheet" href="https://evil.example/a.css">
        <script>window.__xss = true;</script>
      </head>
      <body background="https://evil.example/bg.png">
        <div onclick="alert(1)" data-mail-dark-applied="1" data-mail-orig-bg="red">Hello</div>
        <iframe src="https://evil.example"></iframe>
        <object data="https://evil.example/x.swf"></object>
        <embed src="https://evil.example/x.swf">
        <form action="https://evil.example/steal"><input type="text"><button>Go</button></form>
        <audio src="https://evil.example/a.mp3"><source src="https://evil.example/a.mp3"></audio>
        <video src="https://evil.example/v.mp4"></video>
        <a href="javascript:alert(1)" target="_blank">Bad Link</a>
        <a href="vbscript:msgbox(1)">VB</a>
        <a href="data:text/html,<script>alert(1)</script>">Data Link</a>
        <a href="https://example.com/safe" target="_blank">Safe Link</a>
        <img src="https://example.com/pic.png" srcset="https://evil.example/2x.png 2x" lowsrc="https://evil.example/low.png">
      </body>
      </html>
      """

    let result = sanitizer.sanitize(raw, policy: .loadAll, messageNonce: "ABC-123")
    let html = result.html

    XCTAssertFalse(html.contains("<script"))
    XCTAssertFalse(html.contains("<iframe"))
    XCTAssertFalse(html.contains("<object"))
    XCTAssertFalse(html.contains("<embed"))
    XCTAssertFalse(html.contains("<form"))
    XCTAssertFalse(html.contains("<input"))
    XCTAssertFalse(html.contains("<button"))
    XCTAssertFalse(html.contains("<base"))
    XCTAssertFalse(html.contains("<link"))
    XCTAssertFalse(html.contains("<audio"))
    XCTAssertFalse(html.contains("<video"))
    XCTAssertFalse(html.contains("<source"))
    XCTAssertFalse(html.contains("onclick"))
    XCTAssertFalse(html.contains("data-mail-"))
    XCTAssertFalse(html.contains("javascript:"))
    XCTAssertFalse(html.contains("vbscript:"))
    XCTAssertFalse(html.contains("data:text/html"))
    XCTAssertFalse(html.contains("target="))
    XCTAssertFalse(html.contains("srcset="))
    XCTAssertFalse(html.contains("lowsrc="))
    XCTAssertFalse(html.contains("background="))
    XCTAssertFalse(html.contains("http-equiv=\"refresh\""))
    XCTAssertTrue(html.contains("https://example.com/safe"))
    XCTAssertTrue(html.contains("https://example.com/pic.png"))
  }

  func testStripsActiveSVGAndSVGDataURI() {
    let raw = """
      <svg viewBox="0 0 100 100" href="https://evil.example/x">
        <foreignObject><body onload="alert(1)"></body></foreignObject>
        <use xlink:href="https://evil.example/sprite.svg#icon"></use>
        <image href="https://evil.example/track.png"></image>
        <feImage href="https://evil.example/track2.png"></feImage>
        <animate attributeName="x" from="0" to="10"></animate>
        <set attributeName="fill" to="red"></set>
        <circle cx="50" cy="50" r="40" fill="green"></circle>
      </svg>
      <img src="data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=">
      <div style="background-image: url('data:image/svg+xml,<svg></svg>')">Text</div>
      """

    let result = sanitizer.sanitize(raw, policy: .loadAll, messageNonce: "nonce1")
    let html = result.html

    XCTAssertFalse(html.contains("foreignobject"))
    XCTAssertFalse(html.contains("foreignObject"))
    XCTAssertFalse(html.contains("<use"))
    XCTAssertFalse(html.contains("<image"))
    XCTAssertFalse(html.contains("feimage"))
    XCTAssertFalse(html.contains("feImage"))
    XCTAssertFalse(html.contains("<animate"))
    XCTAssertFalse(html.contains("<set"))
    XCTAssertFalse(html.contains("xlink:href"))
    XCTAssertFalse(html.contains("data:image/svg+xml"))
    XCTAssertTrue(html.contains("<circle"))
  }

  func testHardensCSSCommentsEscapesAndBreakout() {
    let raw = """
      <style>
        @import url("https://evil.example/evil.css");
        @font-face { font-family: "Tracker"; src: url("https://evil.example/font.woff2"); }
        .overlay { position: /*obfuscated*/ fixed; z-index: 9999; color: red; }
        .escaped { p\\6fsition: absolute; background-image: \\75\\72\\6c(javascript:alert(1)); }
        .breakout { color: blue; } </style><script>alert(2)</script><style>
        .tracker { display: none; background-image: url("https://track.example/pixel.png"); }
      </style>
      <div style="position:/*x*/fixed; z-index: 100; \\75\\72\\6c(https://evil.example/a); color: black;">Hi</div>
      """

    let result = sanitizer.sanitize(raw, policy: .smartTrackersAndPixels, messageNonce: "n1")
    let html = result.html

    XCTAssertFalse(html.contains("@import"))
    XCTAssertFalse(html.contains("@font-face"))
    XCTAssertFalse(html.contains("fixed"))
    XCTAssertFalse(html.contains("absolute"))
    XCTAssertFalse(html.contains("z-index"))
    XCTAssertFalse(html.contains("javascript:"))
    XCTAssertFalse(html.contains("alert(2)"))
    XCTAssertFalse(html.contains("track.example/pixel.png"))
    XCTAssertTrue(html.contains("color: red"))
    XCTAssertTrue(html.contains("color: black"))
  }

  func testInjectsFirstChildCSPAndPreservesColorScheme() {
    let raw = """
      <html>
      <head>
        <meta name="color-scheme" content="light dark">
        <meta name="supported-color-schemes" content="light dark; javascript:alert(1)">
      </head>
      <body><p>Body</p></body>
      </html>
      """

    let blockResult = sanitizer.sanitize(raw, policy: .blockAll, messageNonce: "n1")
    let headStart = blockResult.html.range(of: "<head>")!.upperBound
    let afterHead = blockResult.html[headStart...].trimmingCharacters(in: .whitespacesAndNewlines)

    XCTAssertTrue(afterHead.hasPrefix("<meta http-equiv=\"Content-Security-Policy\""))
    XCTAssertTrue(blockResult.html.contains("font-src 'none'"))
    XCTAssertTrue(blockResult.html.contains("script-src 'none'"))
    XCTAssertTrue(blockResult.html.contains("img-src mail-cid: data:;"))
    XCTAssertTrue(blockResult.html.contains("<meta name=\"color-scheme\" content=\"light dark\">"))
    XCTAssertFalse(blockResult.html.contains("supported-color-schemes"))
    XCTAssertTrue(blockResult.hasNativeDarkMode)

    let smartResult = sanitizer.sanitize(raw, policy: .smartTrackersAndPixels, messageNonce: "n1")
    XCTAssertTrue(smartResult.html.contains("img-src https: mail-cid: data:;"))
  }

  func testStripsTrackingPixelsAndCountsBlockedImages() {
    let raw = """
      <img src="https://example.com/pixel1.png" width="1" height="1">
      <img src="https://example.com/pixel2.png" style="width: 3px; height: 3px;">
      <img src="https://example.com/pixel3.png" style="display: none;">
      <img src="https://example.com/pixel4.png" style="opacity: 0;">
      <img src="https://example.com/photo.jpg" width="300" height="200">
      <img src="cid:INLINE-1@example.com" width="100" height="100">
      """

    let smart = sanitizer.sanitize(
      raw,
      policy: .smartTrackersAndPixels,
      messageNonce: "UPPER-Nonce"
    )
    XCTAssertEqual(smart.blockedImageCount, 4)
    XCTAssertFalse(smart.html.contains("pixel1.png"))
    XCTAssertFalse(smart.html.contains("pixel2.png"))
    XCTAssertFalse(smart.html.contains("pixel3.png"))
    XCTAssertFalse(smart.html.contains("pixel4.png"))
    XCTAssertTrue(smart.html.contains("https://example.com/photo.jpg"))
    XCTAssertTrue(smart.html.contains("mail-cid://upper-nonce/INLINE-1@example.com"))

    let blocked = sanitizer.sanitize(raw, policy: .blockAll, messageNonce: "UPPER-Nonce")
    XCTAssertEqual(blocked.blockedImageCount, 5)
    XCTAssertFalse(blocked.html.contains("https://example.com/photo.jpg"))
    XCTAssertTrue(blocked.html.contains("mail-cid://upper-nonce/INLINE-1@example.com"))
  }

  func testRewritesCIDAndStripsUntrustedMailCID() {
    let raw = """
      <img src="cid:<logo+1@Rook.Mail>">
      <img src="mail-cid://other-nonce/secret.png">
      """
    let result = sanitizer.sanitize(raw, policy: .blockAll, messageNonce: "AbCdEf")
    XCTAssertTrue(result.html.contains("mail-cid://abcdef/logo+1@Rook.Mail"))
    XCTAssertFalse(result.html.contains("other-nonce"))
  }

  func testWrapsPlainTextSafely() {
    let wrapped = sanitizer.wrapPlainTextAsHTML("Hello <script> & \"world\"")
    XCTAssertTrue(wrapped.contains("<pre "))
    XCTAssertTrue(wrapped.contains("&lt;script&gt; &amp; &quot;world&quot;"))
    XCTAssertFalse(wrapped.contains("<script>"))
  }

  func testCIDSchemeHandlerMagicBytesAndLimits() {
    let handler = CIDSchemeHandler()
    let pngBytes = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00])
    let jpegBytes = Data([0xFF, 0xD8, 0xFF, 0xE0])
    let gifBytes = Data("GIF89a...".utf8)
    let webpBytes = Data("RIFF\u{00}\u{00}\u{00}\u{00}WEBP".utf8)
    let heicBytes = Data([0x00, 0x00, 0x00, 0x18] + Array("ftypheic".utf8))
    let svgBytes = Data("<svg xmlns='http://www.w3.org/2000/svg'></svg>".utf8)
    let htmlBytes = Data("<html><body>xss</body></html>".utf8)

    handler.registerAttachments(
      [
        "img.png": pngBytes,
        "img.jpg": jpegBytes,
        "img.gif": gifBytes,
        "img.webp": webpBytes,
        "img.heic": heicBytes,
        "bad.svg": svgBytes,
        "bad.html": htmlBytes,
      ],
      forMessageNonce: "Nonce-1"
    )

    let pngRes = handler.resolve(url: URL(string: "mail-cid://nonce-1/img.png")!)
    XCTAssertEqual(try? pngRes.get().mimeType, "image/png")

    let jpegRes = handler.resolve(url: URL(string: "mail-cid://nonce-1/img.jpg")!)
    XCTAssertEqual(try? jpegRes.get().mimeType, "image/jpeg")

    let gifRes = handler.resolve(url: URL(string: "mail-cid://nonce-1/img.gif")!)
    XCTAssertEqual(try? gifRes.get().mimeType, "image/gif")

    let webpRes = handler.resolve(url: URL(string: "mail-cid://nonce-1/img.webp")!)
    XCTAssertEqual(try? webpRes.get().mimeType, "image/webp")

    let heicRes = handler.resolve(url: URL(string: "mail-cid://nonce-1/img.heic")!)
    XCTAssertEqual(try? heicRes.get().mimeType, "image/heic")

    XCTAssertEqual(
      handler.resolve(url: URL(string: "mail-cid://nonce-1/bad.svg")!),
      .failure(.unsupportedContentType)
    )
    XCTAssertEqual(
      handler.resolve(url: URL(string: "mail-cid://nonce-1/bad.html")!),
      .failure(.unsupportedContentType)
    )
    XCTAssertEqual(
      handler.resolve(url: URL(string: "mail-cid://wrong-nonce/img.png")!),
      .failure(.notFound)
    )

    let oversized =
      Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
      + Data(repeating: 0, count: CIDSchemeHandler.maxDecodedByteCount)
    handler.registerAttachments(["big.png": oversized], forMessageNonce: "nonce-1")
    XCTAssertEqual(
      handler.resolve(url: URL(string: "mail-cid://nonce-1/big.png")!),
      .failure(.payloadTooLarge)
    )
  }

  @MainActor
  func testTrackerRuleListsCompile() async throws {
    let store = TrackerRuleListStore()
    let blockAll = try await store.ruleList(for: .blockAll)
    XCTAssertNotNil(blockAll)

    let smart = try await store.ruleList(for: .smartTrackersAndPixels)
    XCTAssertNotNil(smart)

    let loadAll = try await store.ruleList(for: .loadAll)
    XCTAssertNil(loadAll)
  }

  func testLinkGuardAndMailtoSanitization() {
    XCTAssertEqual(LinkGuard.evaluate(URL(string: "javascript:alert(1)")!), .blocked)
    XCTAssertEqual(LinkGuard.evaluate(URL(string: "file:///etc/passwd")!), .blocked)
    XCTAssertEqual(LinkGuard.evaluate(URL(string: "shortcuts://run-shortcut")!), .blocked)

    let punycode = LinkGuard.evaluate(URL(string: "https://xn--pple-43d.com/login")!)
    XCTAssertEqual(
      punycode,
      .openExternal(URL(string: "https://xn--pple-43d.com/login")!, requiresWarning: true)
    )

    let mismatch = LinkGuard.evaluate(
      URL(string: "https://phishing.example/login")!,
      visibleText: "https://bank.example.com"
    )
    XCTAssertEqual(
      mismatch,
      .openExternal(URL(string: "https://phishing.example/login")!, requiresWarning: true)
    )

    let clean = LinkGuard.evaluate(
      URL(string: "https://www.example.com/path")!,
      visibleText: "https://example.com/other"
    )
    XCTAssertEqual(
      clean,
      .openExternal(URL(string: "https://www.example.com/path")!, requiresWarning: false)
    )

    let mailtoURL = URL(
      string:
        "mailto:alice@example.com?cc=bob@example.com&subject=Hello%0D%0ABcc:evil@example.com&body=Hi&attach=/etc/passwd&from=spoof@example.com&x-custom=1"
    )!
    let mailtoDecision = LinkGuard.evaluate(mailtoURL)
    XCTAssertEqual(
      mailtoDecision,
      .openMailto(
        MailtoDraft(
          to: ["alice@example.com"],
          cc: ["bob@example.com"],
          bcc: [],
          subject: "HelloBcc:evil@example.com",
          body: "Hi"
        )
      )
    )
  }

  func testNeutralizesStyleBreakoutsDoubleEscapesAndPropertyFusion() {
    let raw = """
      <style>
        .a { color: red; } </st</\\73tyleyle><script>alert(1)</script><style>
        .b { color: green; } </st@import x;yle><img src=x onerror=alert(2)><style>
        .c { p\\\\6fsition: fixed; \\5c 62ehavior: url(https://evil.example/b.htc); }
        .d { posz-index:1;ition: fixed; @impz-index:1;ort url(https://evil.example/e.css); color: blue; }
      </style>
      <div style="p\\\\6fsition: fixed; posz-index:1;ition: fixed; color: navy;">Box</div>
      """

    let result = sanitizer.sanitize(raw, policy: .smartTrackersAndPixels, messageNonce: "n1")
    let html = result.html

    let styleRegex = try! NSRegularExpression(pattern: #"(?is)<style>(.*?)</style>"#)
    let nsHTML = html as NSString
    let matches = styleRegex.matches(
      in: html,
      range: NSRange(location: 0, length: nsHTML.length)
    )
    XCTAssertFalse(matches.isEmpty)
    for match in matches {
      let cssText = nsHTML.substring(with: match.range(at: 1))
      XCTAssertFalse(cssText.contains("<"))
      XCTAssertFalse(cssText.contains("\\"))
    }

    XCTAssertFalse(html.contains("<script"))
    XCTAssertFalse(html.contains("<img"))
    XCTAssertFalse(html.contains("position: fixed"))
    XCTAssertFalse(html.contains("behavior:"))
    XCTAssertFalse(html.contains("@import"))
    XCTAssertTrue(html.contains("color: blue"))
    XCTAssertTrue(html.contains("color: navy"))
  }

  func testStripsImportantPixelsAndHiddenMaskContentURLs() {
    let raw = """
      <style>
        .px { width: 1px !important; opacity: 0 !important; content: url("https://track.example/c.png"); mask-image: url("https://track.example/m.png"); -webkit-mask-image: url("https://track.example/wm.png"); }
      </style>
      <img src="https://track.example/px.png" style="width: 1px !important; opacity: 0 !important;">
      """

    let result = sanitizer.sanitize(raw, policy: .smartTrackersAndPixels, messageNonce: "n1")
    XCTAssertEqual(result.blockedImageCount, 1)
    XCTAssertFalse(result.html.contains("track.example/px.png"))
    XCTAssertFalse(result.html.contains("track.example/c.png"))
    XCTAssertFalse(result.html.contains("track.example/m.png"))
    XCTAssertFalse(result.html.contains("track.example/wm.png"))
  }

  func testNeutralizesDisallowedImageSetCalls() {
    let raw = """
      <style>
        .svgset { background-image: image-set("data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=" 1x); }
        .cidset { background-image: -webkit-image-set("mail-cid://other-nonce/secret.png" 1x); }
        .hidden { display: none; background-image: image-set("https://tracker.example/open" 1x); }
        .tiny { width: 1px; background-image: -webkit-image-set(url("https://tracker.example/nested") 1x, "https://tracker.example/bare" 2x); }
        .hero { background-image: image-set("https://example.com/hero.png" 1x, "https://example.com/hero@2x.png" 2x); }
        .raster { background-image: image-set("data:image/png;base64,iVBORw0KGgo=" 1x); }
      </style>
      <div style="width: 1px; background-image: image-set('https://tracker.example/inline-open' 1x);"></div>
      """

    let blockAll = sanitizer.sanitize(raw, policy: .blockAll, messageNonce: "n1")
    XCTAssertFalse(blockAll.html.contains("data:image/svg+xml"))
    XCTAssertFalse(blockAll.html.contains("mail-cid://other-nonce"))
    XCTAssertFalse(blockAll.html.contains("tracker.example/open"))
    XCTAssertFalse(blockAll.html.contains("tracker.example/nested"))
    XCTAssertFalse(blockAll.html.contains("tracker.example/bare"))
    XCTAssertFalse(blockAll.html.contains("tracker.example/inline-open"))
    XCTAssertFalse(blockAll.html.contains("example.com/hero.png"))
    XCTAssertTrue(blockAll.html.contains("data:image/png;base64,iVBORw0KGgo="))

    let smart = sanitizer.sanitize(raw, policy: .smartTrackersAndPixels, messageNonce: "n1")
    XCTAssertFalse(smart.html.contains("data:image/svg+xml"))
    XCTAssertFalse(smart.html.contains("mail-cid://other-nonce"))
    XCTAssertFalse(smart.html.contains("tracker.example/open"))
    XCTAssertFalse(smart.html.contains("tracker.example/nested"))
    XCTAssertFalse(smart.html.contains("tracker.example/bare"))
    XCTAssertFalse(smart.html.contains("tracker.example/inline-open"))
    XCTAssertTrue(smart.html.contains("example.com/hero.png"))
    XCTAssertTrue(smart.html.contains("example.com/hero@2x.png"))
    XCTAssertTrue(smart.html.contains("data:image/png;base64,iVBORw0KGgo="))
  }

  func testResolvesNonAlphanumericNonceAndPercentCID() {
    let rawNonce = "acct_1:msg_2"
    let rawCID = "logo%20v1.png"
    let pngBytes = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x01, 0x02])

    let sanitized = sanitizer.sanitize(
      "<img src=\"cid:\(rawCID)\">",
      policy: .blockAll,
      messageNonce: rawNonce
    )

    let urlRegex = try! NSRegularExpression(pattern: #"mail-cid://[^"'\s>]+"#)
    let nsHTML = sanitized.html as NSString
    let match = urlRegex.firstMatch(
      in: sanitized.html,
      range: NSRange(location: 0, length: nsHTML.length)
    )
    XCTAssertNotNil(match)
    let rewrittenURLString = nsHTML.substring(with: match!.range)
    let rewrittenURL = URL(string: rewrittenURLString)!

    let handler = CIDSchemeHandler()
    handler.registerAttachments([rawCID: pngBytes], forMessageNonce: rawNonce)

    let resolved = handler.resolve(url: rewrittenURL)
    XCTAssertEqual(try? resolved.get(), CIDResolvedResource(data: pngBytes, mimeType: "image/png"))
  }

  func testNestedImageSetDoesNotCrashAndStripsDisallowedURIs() {
    let raw = """
      <style>
        .nested { background-image: image-set(image-set("http://attacker.example/a" 1x) 1x); }
        .nested-webkit { background-image: -webkit-image-set(image-set(url("http://attacker.example/b") 1x) 2x); }
      </style>
      <div style="background-image: image-set(image-set('http://attacker.example/inline' 1x) 1x);">Hi</div>
      """

    for policy in [RemoteImagePolicy.blockAll, .smartTrackersAndPixels, .loadAll] {
      let result = sanitizer.sanitize(raw, policy: policy, messageNonce: "n-nested")
      XCTAssertFalse(result.html.contains("attacker.example/a"))
      XCTAssertFalse(result.html.contains("attacker.example/b"))
      XCTAssertFalse(result.html.contains("attacker.example/inline"))
    }
  }

  func testHiddenRuleWithBraceInsideCSSStringStillStripsTracker() {
    let raw = """
      <style>
        .trick { content: "}"; width: 1px; height: 1px; opacity: 0; background-image: url("https://tracker.example/escaped-brace"); }
        @media screen {
          .media-trick { content: '}'; display: none; background-image: image-set("https://tracker.example/media-brace" 1x); }
        }
        .safe { content: "}"; width: 100px; height: 100px; background-image: url("https://cdn.example/banner.png"); }
      </style>
      <div class="trick"></div>
      <div class="media-trick"></div>
      <div class="safe"></div>
      """

    let smart = sanitizer.sanitize(raw, policy: .smartTrackersAndPixels, messageNonce: "n-brace")
    XCTAssertFalse(smart.html.contains("tracker.example/escaped-brace"))
    XCTAssertFalse(smart.html.contains("tracker.example/media-brace"))
    XCTAssertTrue(smart.html.contains("cdn.example/banner.png"))
  }

  func testDisallowedPositionVarAndStickyAreStrippedWhileStaticAndRelativeSurvive() {
    let raw = """
      <style>
        .var-overlay { --p: fixed; position: var(--p); color: #111; }
        .sticky-bar { position: sticky !important; color: #222; }
        .ok-rel { position: relative; background-position: center; }
        .ok-static { position: static !important; }
      </style>
      <div style="--x: absolute; position: var(--x); padding: 4px;">Body</div>
      """

    let result = sanitizer.sanitize(raw, policy: .smartTrackersAndPixels, messageNonce: "n-pos")
    XCTAssertFalse(result.html.contains("position: var(--p)"))
    XCTAssertFalse(result.html.contains("position: var(--x)"))
    XCTAssertFalse(result.html.contains("position: sticky"))
    XCTAssertTrue(result.html.contains("position: relative"))
    XCTAssertTrue(result.html.contains("background-position: center"))
    XCTAssertTrue(result.html.contains("position: static"))
  }

  func testUnclosedCSSBlockAtEOFAndUnclosedQuoteBeforeNewlineStillStripHiddenTrackers() {
    let eofUnclosed = """
      <style>.t { opacity: 0; background-image: url("https://tracker.example/eof-unclosed")</style>
      <div class="t"></div>
      """
    let eofResult = sanitizer.sanitize(
      eofUnclosed,
      policy: .smartTrackersAndPixels,
      messageNonce: "n-eof"
    )
    XCTAssertFalse(eofResult.html.contains("tracker.example/eof-unclosed"))

    let unclosedQuote = """
      <style>
        .q {
          content: "unclosed-line
          display: none;
          background-image: url("https://tracker.example/unclosed-quote");
        }
      </style>
      <div class="q"></div>
      """
    let quoteResult = sanitizer.sanitize(
      unclosedQuote,
      policy: .smartTrackersAndPixels,
      messageNonce: "n-quote"
    )
    XCTAssertFalse(quoteResult.html.contains("tracker.example/unclosed-quote"))
  }

  func testCombiningMarksCSSNestingEOFUnclosedURLAndUppercaseImageSetAreBlocked() {
    // 1. Combining mark (U+0301) inside CSS comment and string literal
    let combiningCSS = """
      <style>
        .cm-pos { pos/*\u{0301}*/ition: fixed; z-index/*\u{0301}*/: 9999; }
        .cm-hide { display/*\u{0301}*/: none; background-image: url("https://tracker.example/cm-hide"); }
        .cm-brace { content: "\u{0301}}"; width: 1px; height: 1px; background-image: url("https://tracker.example/cm-brace"); }
      </style>
      """
    let cmResult = sanitizer.sanitize(
      combiningCSS,
      policy: .smartTrackersAndPixels,
      messageNonce: "n-cm"
    )
    XCTAssertFalse(cmResult.html.lowercased().contains("position: fixed"))
    XCTAssertFalse(cmResult.html.lowercased().contains("z-index"))
    XCTAssertFalse(cmResult.html.contains("tracker.example/cm-hide"))
    XCTAssertFalse(cmResult.html.contains("tracker.example/cm-brace"))

    // 2. CSS Nesting Level 1 (& {}) inside a hidden tracking rule
    let nestedCSS = """
      <style>
        .nest { width: 1px; height: 1px; opacity: 0; background-image: url("https://tracker.example/nested-rule"); & {} }
      </style>
      """
    let nestedResult = sanitizer.sanitize(
      nestedCSS,
      policy: .smartTrackersAndPixels,
      messageNonce: "n-nest"
    )
    XCTAssertFalse(nestedResult.html.contains("tracker.example/nested-rule"))

    // 3. EOF-unclosed url( and image-set("data:image/svg+xml,...
    let unclosedURL =
      "<div style=\"width:1px;height:1px;background-image:url(https://tracker.example/eof-url\"></div>"
    let unclosedURLResult = sanitizer.sanitize(
      unclosedURL,
      policy: .smartTrackersAndPixels,
      messageNonce: "n-eof-url"
    )
    XCTAssertFalse(unclosedURLResult.html.contains("tracker.example/eof-url"))

    let unclosedSVGImageSet =
      "<div style='background-image: IMAGE-SET(\"data:image/svg+xml,<svg/>'></div>"
    let unclosedSVGResult = sanitizer.sanitize(
      unclosedSVGImageSet,
      policy: .blockAll,
      messageNonce: "n-eof-svg"
    )
    XCTAssertFalse(unclosedSVGResult.html.contains("data:image/svg+xml"))
  }

  func testUnclosedNestedCSSBlockDoesNotCrashAndDecoyURLInStringDoesNotBypass() {
    // 1. Unclosed nested block at EOF must not produce overlapping ranges or crash
    let unclosedNested =
      "<style>@media screen { .p { display: none; background: url(\"https://tracker.example/unclosed-nest.gif\")</style>"
    let nestResult = sanitizer.sanitize(
      unclosedNested,
      policy: .smartTrackersAndPixels,
      messageNonce: "n-unclosed-nest"
    )
    XCTAssertFalse(nestResult.html.contains("tracker.example/unclosed-nest.gif"))

    // 2. Decoy url(...) inside a CSS string literal must not swallow subsequent rules
    let decoyStringCSS = """
      <style>
      .a { content: "url('data:image/png,x'"; }
      .b { background-image: url("data:image/svg+xml,<svg/>"); }
      </style>
      """
    for policy in [RemoteImagePolicy.blockAll, .smartTrackersAndPixels, .loadAll] {
      let result = sanitizer.sanitize(decoyStringCSS, policy: policy, messageNonce: "n-decoy")
      XCTAssertFalse(result.html.contains("data:image/svg+xml"))
    }
  }
}
