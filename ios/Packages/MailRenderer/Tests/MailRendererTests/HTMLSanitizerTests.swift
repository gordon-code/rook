import Foundation
import MailCore
import Testing

@testable import MailRenderer

@Suite("HTMLSanitizer, CIDSchemeHandler, TrackerRuleList, and LinkGuard Tests")
struct HTMLSanitizerTests {
  private let sanitizer = HTMLSanitizer()

  @Test("Strips dangerous tags, event handlers, untrusted data-mail-* and unsafe URI schemes")
  func stripsXSSAndUnsafeAttributes() {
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

    #expect(!html.contains("<script"))
    #expect(!html.contains("<iframe"))
    #expect(!html.contains("<object"))
    #expect(!html.contains("<embed"))
    #expect(!html.contains("<form"))
    #expect(!html.contains("<input"))
    #expect(!html.contains("<button"))
    #expect(!html.contains("<base"))
    #expect(!html.contains("<link"))
    #expect(!html.contains("<audio"))
    #expect(!html.contains("<video"))
    #expect(!html.contains("<source"))
    #expect(!html.contains("onclick"))
    #expect(!html.contains("data-mail-"))
    #expect(!html.contains("javascript:"))
    #expect(!html.contains("vbscript:"))
    #expect(!html.contains("data:text/html"))
    #expect(!html.contains("target="))
    #expect(!html.contains("srcset="))
    #expect(!html.contains("lowsrc="))
    #expect(!html.contains("background="))
    #expect(!html.contains("http-equiv=\"refresh\""))
    #expect(html.contains("https://example.com/safe"))
    #expect(html.contains("https://example.com/pic.png"))
  }

  @Test("Strips active SVG elements, SVG hrefs, and data:image/svg+xml")
  func stripsActiveSVGAndSVGDataURI() {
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

    #expect(!html.contains("foreignobject"))
    #expect(!html.contains("foreignObject"))
    #expect(!html.contains("<use"))
    #expect(!html.contains("<image"))
    #expect(!html.contains("feimage"))
    #expect(!html.contains("feImage"))
    #expect(!html.contains("<animate"))
    #expect(!html.contains("<set"))
    #expect(!html.contains("xlink:href"))
    #expect(!html.contains("data:image/svg+xml"))
    #expect(html.contains("<circle"))
  }

  @Test(
    "Hardens CSS against comments, backslash escapes, @import, @font-face, and </style breakout"
  )
  func hardensCSSCommentsEscapesAndBreakout() {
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

    #expect(!html.contains("@import"))
    #expect(!html.contains("@font-face"))
    #expect(!html.contains("fixed"))
    #expect(!html.contains("absolute"))
    #expect(!html.contains("z-index"))
    #expect(!html.contains("javascript:"))
    #expect(!html.contains("alert(2)"))
    #expect(!html.contains("track.example/pixel.png"))
    #expect(html.contains("color: red"))
    #expect(html.contains("color: black"))
  }

  @Test(
    "Places strict app-owned CSP meta as first child of <head> and preserves validated color-scheme"
  )
  func injectsFirstChildCSPAndPreservesColorScheme() {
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

    #expect(afterHead.hasPrefix("<meta http-equiv=\"Content-Security-Policy\""))
    #expect(blockResult.html.contains("font-src 'none'"))
    #expect(blockResult.html.contains("script-src 'none'"))
    #expect(blockResult.html.contains("img-src mail-cid: data:;"))
    #expect(blockResult.html.contains("<meta name=\"color-scheme\" content=\"light dark\">"))
    #expect(!blockResult.html.contains("supported-color-schemes"))
    #expect(blockResult.hasNativeDarkMode == true)

    let smartResult = sanitizer.sanitize(raw, policy: .smartTrackersAndPixels, messageNonce: "n1")
    #expect(smartResult.html.contains("img-src https: mail-cid: data:;"))
  }

  @Test(
    "Strips <=3px and hidden tracking pixels under smartTrackersAndPixels and all remote images under blockAll"
  )
  func stripsTrackingPixelsAndCountsBlockedImages() {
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
    #expect(smart.blockedImageCount == 4)
    #expect(!smart.html.contains("pixel1.png"))
    #expect(!smart.html.contains("pixel2.png"))
    #expect(!smart.html.contains("pixel3.png"))
    #expect(!smart.html.contains("pixel4.png"))
    #expect(smart.html.contains("https://example.com/photo.jpg"))
    #expect(smart.html.contains("mail-cid://upper-nonce/INLINE-1@example.com"))

    let blocked = sanitizer.sanitize(raw, policy: .blockAll, messageNonce: "UPPER-Nonce")
    #expect(blocked.blockedImageCount == 5)
    #expect(!blocked.html.contains("https://example.com/photo.jpg"))
    #expect(blocked.html.contains("mail-cid://upper-nonce/INLINE-1@example.com"))
  }

  @Test("Rewrites cid: to lowercase mail-cid:// and strips pre-existing mail-cid://")
  func rewritesCIDAndStripsUntrustedMailCID() {
    let raw = """
      <img src="cid:<logo+1@Rook.Mail>">
      <img src="mail-cid://other-nonce/secret.png">
      """
    let result = sanitizer.sanitize(raw, policy: .blockAll, messageNonce: "AbCdEf")
    #expect(result.html.contains("mail-cid://abcdef/logo+1@Rook.Mail"))
    #expect(!result.html.contains("other-nonce"))
  }

  @Test("wrapPlainTextAsHTML escapes HTML entities inside <pre>")
  func wrapsPlainTextSafely() {
    let wrapped = sanitizer.wrapPlainTextAsHTML("Hello <script> & \"world\"")
    #expect(wrapped.contains("<pre "))
    #expect(wrapped.contains("&lt;script&gt; &amp; &quot;world&quot;"))
    #expect(!wrapped.contains("<script>"))
  }

  @Test("CIDSchemeHandler validates raster magic bytes, nonces, and 25 MB limit")
  func cidSchemeHandlerMagicBytesAndLimits() {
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
    #expect((try? pngRes.get().mimeType) == "image/png")

    let jpegRes = handler.resolve(url: URL(string: "mail-cid://nonce-1/img.jpg")!)
    #expect((try? jpegRes.get().mimeType) == "image/jpeg")

    let gifRes = handler.resolve(url: URL(string: "mail-cid://nonce-1/img.gif")!)
    #expect((try? gifRes.get().mimeType) == "image/gif")

    let webpRes = handler.resolve(url: URL(string: "mail-cid://nonce-1/img.webp")!)
    #expect((try? webpRes.get().mimeType) == "image/webp")

    let heicRes = handler.resolve(url: URL(string: "mail-cid://nonce-1/img.heic")!)
    #expect((try? heicRes.get().mimeType) == "image/heic")

    #expect(
      handler.resolve(url: URL(string: "mail-cid://nonce-1/bad.svg")!)
        == .failure(.unsupportedContentType)
    )
    #expect(
      handler.resolve(url: URL(string: "mail-cid://nonce-1/bad.html")!)
        == .failure(.unsupportedContentType)
    )
    #expect(
      handler.resolve(url: URL(string: "mail-cid://wrong-nonce/img.png")!) == .failure(.notFound)
    )

    let oversized =
      Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
      + Data(repeating: 0, count: CIDSchemeHandler.maxDecodedByteCount)
    handler.registerAttachments(["big.png": oversized], forMessageNonce: "nonce-1")
    #expect(
      handler.resolve(url: URL(string: "mail-cid://nonce-1/big.png")!) == .failure(.payloadTooLarge)
    )
  }

  @Test("TrackerRuleListStore compiles WKContentRuleList for blockAll and smartTrackersAndPixels")
  @MainActor
  func trackerRuleListsCompile() async throws {
    let store = TrackerRuleListStore()
    let blockAll = try await store.ruleList(for: .blockAll)
    #expect(blockAll != nil)

    let smart = try await store.ruleList(for: .smartTrackersAndPixels)
    #expect(smart != nil)

    let loadAll = try await store.ruleList(for: .loadAll)
    #expect(loadAll == nil)
  }

  @Test("LinkGuard detects IDN homographs, visible host mismatch, and sanitizes mailto:")
  func linkGuardAndMailtoSanitization() {
    #expect(LinkGuard.evaluate(URL(string: "javascript:alert(1)")!) == .blocked)
    #expect(LinkGuard.evaluate(URL(string: "file:///etc/passwd")!) == .blocked)
    #expect(LinkGuard.evaluate(URL(string: "shortcuts://run-shortcut")!) == .blocked)

    let punycode = LinkGuard.evaluate(URL(string: "https://xn--pple-43d.com/login")!)
    #expect(
      punycode
        == .openExternal(URL(string: "https://xn--pple-43d.com/login")!, requiresWarning: true)
    )

    let mismatch = LinkGuard.evaluate(
      URL(string: "https://phishing.example/login")!,
      visibleText: "https://bank.example.com"
    )
    #expect(
      mismatch
        == .openExternal(URL(string: "https://phishing.example/login")!, requiresWarning: true)
    )

    let clean = LinkGuard.evaluate(
      URL(string: "https://www.example.com/path")!,
      visibleText: "https://example.com/other"
    )
    #expect(
      clean == .openExternal(URL(string: "https://www.example.com/path")!, requiresWarning: false)
    )

    let mailtoURL = URL(
      string:
        "mailto:alice@example.com?cc=bob@example.com&subject=Hello%0D%0ABcc:evil@example.com&body=Hi&attach=/etc/passwd&from=spoof@example.com&x-custom=1"
    )!
    let mailtoDecision = LinkGuard.evaluate(mailtoURL)
    #expect(
      mailtoDecision
        == .openMailto(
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

  @Test(
    "Neutralizes nested </style> breakouts, double-backslash escapes, and property-fusion bypasses"
  )
  func neutralizesStyleBreakoutsDoubleEscapesAndPropertyFusion() {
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

    // Extract every <style>...</style> block and verify zero raw '<' and zero raw '\' inside
    let styleRegex = try! NSRegularExpression(pattern: #"(?is)<style>(.*?)</style>"#)
    let nsHTML = html as NSString
    let matches = styleRegex.matches(
      in: html,
      range: NSRange(location: 0, length: nsHTML.length)
    )
    #expect(!matches.isEmpty)
    for match in matches {
      let cssText = nsHTML.substring(with: match.range(at: 1))
      #expect(!cssText.contains("<"))
      #expect(!cssText.contains("\\"))
    }

    #expect(!html.contains("<script"))
    #expect(!html.contains("<img"))
    #expect(!html.contains("position: fixed"))
    #expect(!html.contains("behavior:"))
    #expect(!html.contains("@import"))
    #expect(html.contains("color: blue"))
    #expect(html.contains("color: navy"))
  }

  @Test(
    "Strips !important tracking pixels and hidden content/mask-image URLs under smartTrackersAndPixels"
  )
  func stripsImportantPixelsAndHiddenMaskContentURLs() {
    let raw = """
      <style>
        .px { width: 1px !important; opacity: 0 !important; content: url("https://track.example/c.png"); mask-image: url("https://track.example/m.png"); -webkit-mask-image: url("https://track.example/wm.png"); }
      </style>
      <img src="https://track.example/px.png" style="width: 1px !important; opacity: 0 !important;">
      """

    let result = sanitizer.sanitize(raw, policy: .smartTrackersAndPixels, messageNonce: "n1")
    #expect(result.blockedImageCount == 1)
    #expect(!result.html.contains("track.example/px.png"))
    #expect(!result.html.contains("track.example/c.png"))
    #expect(!result.html.contains("track.example/m.png"))
    #expect(!result.html.contains("track.example/wm.png"))
  }

  @Test("Resolves non-alphanumeric messageNonce and CID containing literal % end-to-end")
  func resolvesNonAlphanumericNonceAndPercentCID() {
    let rawNonce = "acct_1:msg_2"
    let rawCID = "logo%20v1.png"
    let pngBytes = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x01, 0x02])

    let sanitized = sanitizer.sanitize(
      "<img src=\"cid:\(rawCID)\">",
      policy: .blockAll,
      messageNonce: rawNonce
    )

    // Extract the rewritten mail-cid:// URL from sanitized HTML
    let urlRegex = try! NSRegularExpression(pattern: #"mail-cid://[^"'\s>]+"#)
    let nsHTML = sanitized.html as NSString
    let match = urlRegex.firstMatch(
      in: sanitized.html,
      range: NSRange(location: 0, length: nsHTML.length)
    )
    #expect(match != nil)
    let rewrittenURLString = nsHTML.substring(with: match!.range)
    let rewrittenURL = URL(string: rewrittenURLString)!

    let handler = CIDSchemeHandler()
    handler.registerAttachments([rawCID: pngBytes], forMessageNonce: rawNonce)

    let resolved = handler.resolve(url: rewrittenURL)
    #expect((try? resolved.get()) == CIDResolvedResource(data: pngBytes, mimeType: "image/png"))
  }
}
