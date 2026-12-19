import Foundation
import MailCore
import SwiftSoup

public struct SanitizedHTML: Sendable, Equatable {
  public let html: String
  public let blockedImageCount: Int
  public let hasNativeDarkMode: Bool

  public init(
    html: String,
    blockedImageCount: Int,
    hasNativeDarkMode: Bool
  ) {
    self.html = html
    self.blockedImageCount = blockedImageCount
    self.hasNativeDarkMode = hasNativeDarkMode
  }
}

public struct HTMLSanitizer: Sendable {
  public init() {}

  public func sanitize(
    _ rawHTML: String,
    policy: RemoteImagePolicy,
    messageNonce: String,
    allowRemoteImagesOverride: Bool = false
  ) -> SanitizedHTML {
    let effectivePolicy: RemoteImagePolicy = allowRemoteImagesOverride ? .loadAll : policy
    let normalizedNonce = CIDSchemeHandler.normalizeNonce(messageNonce)

    let document: Document
    do {
      document = try SwiftSoup.parse(rawHTML)
    } catch {
      return Self.buildShell(
        bodyHTML: "",
        styles: [],
        colorSchemeMetas: [],
        policy: effectivePolicy,
        blockedImageCount: 0,
        hasNativeDarkMode: false
      )
    }

    var blockedImageCount = 0
    var hasNativeDarkMode = false
    var collectedStyles: [String] = []
    var collectedColorSchemeMetas: [(name: String, content: String)] = []

    if let head = document.head() {
      sanitizeSubtree(
        root: head,
        inSVG: false,
        policy: effectivePolicy,
        messageNonce: normalizedNonce,
        blockedImageCount: &blockedImageCount,
        hasNativeDarkMode: &hasNativeDarkMode,
        collectedStyles: &collectedStyles,
        collectedColorSchemeMetas: &collectedColorSchemeMetas
      )
    }

    if let body = document.body() {
      sanitizeSubtree(
        root: body,
        inSVG: false,
        policy: effectivePolicy,
        messageNonce: normalizedNonce,
        blockedImageCount: &blockedImageCount,
        hasNativeDarkMode: &hasNativeDarkMode,
        collectedStyles: &collectedStyles,
        collectedColorSchemeMetas: &collectedColorSchemeMetas
      )
    }

    let bodyHTML = (try? document.body()?.html()) ?? ""

    return Self.buildShell(
      bodyHTML: bodyHTML,
      styles: collectedStyles,
      colorSchemeMetas: collectedColorSchemeMetas,
      policy: effectivePolicy,
      blockedImageCount: blockedImageCount,
      hasNativeDarkMode: hasNativeDarkMode
    )
  }

  public func wrapPlainTextAsHTML(_ plainText: String) -> String {
    let escaped = Self.escapeHTMLEntities(plainText)
    return """
      <pre style="white-space: pre-wrap; word-wrap: break-word; font-family: -apple-system, sans-serif;">\(escaped)</pre>
      """
  }

  // MARK: - Subtree Sanitization

  private func sanitizeSubtree(
    root: Element,
    inSVG: Bool,
    policy: RemoteImagePolicy,
    messageNonce: String,
    blockedImageCount: inout Int,
    hasNativeDarkMode: inout Bool,
    collectedStyles: inout [String],
    collectedColorSchemeMetas: inout [(name: String, content: String)]
  ) {
    let children = root.children().array()
    for child in children {
      let tag = child.tagName().lowercased()

      if Self.removedSubtreeTags.contains(tag) {
        try? child.remove()
        continue
      }

      if tag == "meta" {
        if let metaInfo = Self.validatedColorSchemeMeta(child) {
          if !collectedColorSchemeMetas.contains(where: { $0.name == metaInfo.name }) {
            collectedColorSchemeMetas.append(metaInfo)
          }
          if metaInfo.content.lowercased().contains("dark") {
            hasNativeDarkMode = true
          }
        }
        try? child.remove()
        continue
      }

      if tag == "style" {
        let rawCSS = child.data()
        let result = Self.sanitizeStylesheet(rawCSS, policy: policy)
        if result.hasDarkMedia {
          hasNativeDarkMode = true
        }
        if !result.css.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
          collectedStyles.append(result.css)
        }
        try? child.remove()
        continue
      }

      let childInSVG = inSVG || tag == "svg"
      let isSVGElement = childInSVG && Self.svgAllowedTags.contains(tag)
      let isHTMLAllowed = !childInSVG && Self.htmlAllowedTags.contains(tag)

      if !isSVGElement && !isHTMLAllowed {
        // Recurse into children first, then unwrap unknown container tag
        sanitizeSubtree(
          root: child,
          inSVG: childInSVG,
          policy: policy,
          messageNonce: messageNonce,
          blockedImageCount: &blockedImageCount,
          hasNativeDarkMode: &hasNativeDarkMode,
          collectedStyles: &collectedStyles,
          collectedColorSchemeMetas: &collectedColorSchemeMetas
        )
        _ = try? child.unwrap()
        continue
      }

      // If <img>, check pixel/policy blocking before attribute scrubbing
      if tag == "img" {
        let shouldStrip = sanitizeImageElement(
          child,
          policy: policy,
          messageNonce: messageNonce,
          blockedImageCount: &blockedImageCount
        )
        if shouldStrip {
          try? child.remove()
          continue
        }
      }

      sanitizeAttributes(
        of: child,
        tag: tag,
        isSVG: isSVGElement,
        policy: policy
      )

      sanitizeSubtree(
        root: child,
        inSVG: childInSVG,
        policy: policy,
        messageNonce: messageNonce,
        blockedImageCount: &blockedImageCount,
        hasNativeDarkMode: &hasNativeDarkMode,
        collectedStyles: &collectedStyles,
        collectedColorSchemeMetas: &collectedColorSchemeMetas
      )
    }
  }

  private func sanitizeImageElement(
    _ element: Element,
    policy: RemoteImagePolicy,
    messageNonce: String,
    blockedImageCount: inout Int
  ) -> Bool {
    guard let rawSrc = try? element.attr("src") else {
      return true
    }

    guard let rewrittenSrc = Self.sanitizeImageSource(rawSrc, messageNonce: messageNonce) else {
      return true
    }

    let isRemoteHTTPS = rewrittenSrc.lowercased().hasPrefix("https://")
    if isRemoteHTTPS {
      switch policy {
      case .blockAll:
        blockedImageCount += 1
        return true
      case .smartTrackersAndPixels:
        if Self.isTrackingPixelOrHiddenImage(element) {
          blockedImageCount += 1
          return true
        }
      case .loadAll:
        break
      }
    }

    try? element.attr("src", rewrittenSrc)
    return false
  }

  private func sanitizeAttributes(
    of element: Element,
    tag: String,
    isSVG: Bool,
    policy: RemoteImagePolicy
  ) {
    guard let attributes = element.getAttributes()?.asList() else {
      return
    }

    for attribute in attributes {
      let rawKey = attribute.getKey()
      let key = rawKey.lowercased()
      let value = attribute.getValue()

      if key.hasPrefix("on")
        || key.hasPrefix("data-mail-")
        || Self.alwaysStrippedAttributes.contains(key)
      {
        try? element.removeAttr(rawKey)
        continue
      }

      if isSVG {
        if key == "href" || key == "xlink:href" || key == "src" {
          try? element.removeAttr(rawKey)
          continue
        }
        if key == "style" {
          let cleanedStyle = Self.sanitizeInlineCSS(value, policy: policy)
          if cleanedStyle.isEmpty {
            try? element.removeAttr(rawKey)
          } else {
            try? element.attr(rawKey, cleanedStyle)
          }
          continue
        }
        if !Self.svgAllowedAttributes.contains(key) {
          try? element.removeAttr(rawKey)
        }
        continue
      }

      if tag == "a" && key == "href" {
        if let safeHref = Self.sanitizeAnchorURI(value) {
          try? element.attr(rawKey, safeHref)
        } else {
          try? element.removeAttr(rawKey)
        }
        continue
      }

      if tag == "img" && key == "src" {
        // Already validated and rewritten in sanitizeImageElement
        continue
      }

      if key == "style" {
        let cleanedStyle = Self.sanitizeInlineCSS(value, policy: policy)
        if cleanedStyle.isEmpty {
          try? element.removeAttr(rawKey)
        } else {
          try? element.attr(rawKey, cleanedStyle)
        }
        continue
      }

      let tagSpecific = Self.tagAllowedAttributes[tag] ?? []
      if !Self.globalAllowedAttributes.contains(key) && !tagSpecific.contains(key) {
        try? element.removeAttr(rawKey)
      }
    }
  }

  // MARK: - URI Validation

  private static func sanitizeAnchorURI(_ raw: String) -> String? {
    let cleaned = stripControlCharacters(raw).trimmingCharacters(in: .whitespacesAndNewlines)
    guard !cleaned.isEmpty else { return nil }
    if cleaned.hasPrefix("#") {
      return cleaned
    }
    guard let colonIdx = cleaned.firstIndex(of: ":") else {
      return nil
    }
    let scheme = cleaned[..<colonIdx].lowercased()
    guard scheme == "https" || scheme == "http" || scheme == "mailto" else {
      return nil
    }
    return cleaned
  }

  private static func sanitizeImageSource(_ raw: String, messageNonce: String) -> String? {
    let cleaned = stripControlCharacters(raw).trimmingCharacters(in: .whitespacesAndNewlines)
    guard !cleaned.isEmpty else { return nil }

    let lower = cleaned.lowercased()
    if lower.hasPrefix("cid:") {
      let rawCID = String(cleaned.dropFirst(4))
        .trimmingCharacters(in: CharacterSet(charactersIn: "<> \t\r\n"))
      guard !rawCID.isEmpty else { return nil }
      var allowed = CharacterSet.urlPathAllowed
      allowed.remove(charactersIn: "/")
      let encodedCID = rawCID.addingPercentEncoding(withAllowedCharacters: allowed) ?? rawCID
      return "mail-cid://\(messageNonce)/\(encodedCID)"
    }

    if lower.hasPrefix("https://") {
      return cleaned
    }

    if lower.hasPrefix("data:") {
      if isSafeRasterDataURI(lower) {
        return cleaned
      }
      return nil
    }

    // Reject http:, mail-cid: (untrusted pre-existing), javascript:, vbscript:, file:, blob:, etc.
    return nil
  }

  private static func isSafeRasterDataURI(_ lowercasedURI: String) -> Bool {
    // Allow only raster PNG, JPEG, GIF, WebP with base64 or safe payload
    let allowedPrefixes = [
      "data:image/png;",
      "data:image/png,",
      "data:image/jpeg;",
      "data:image/jpeg,",
      "data:image/jpg;",
      "data:image/jpg,",
      "data:image/gif;",
      "data:image/gif,",
      "data:image/webp;",
      "data:image/webp,",
    ]
    return allowedPrefixes.contains { lowercasedURI.hasPrefix($0) }
  }

  // MARK: - Tracking Pixel Detection

  private static func isTrackingPixelOrHiddenImage(_ element: Element) -> Bool {
    if let widthAttr = try? element.attr("width"),
      let px = parseDimensionInPixels(widthAttr),
      px <= 3.0
    {
      return true
    }
    if let heightAttr = try? element.attr("height"),
      let px = parseDimensionInPixels(heightAttr),
      px <= 3.0
    {
      return true
    }

    if let styleAttr = try? element.attr("style"), !styleAttr.isEmpty {
      let normalized = normalizeCSS(styleAttr).lowercased()
      if containsHiddenOrTinyCSS(normalized) {
        return true
      }
    }
    return false
  }

  private static func parseDimensionInPixels(_ raw: String) -> Double? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !trimmed.isEmpty, !trimmed.hasSuffix("%") else { return nil }
    let numeric = trimmed.hasSuffix("px") ? String(trimmed.dropLast(2)) : trimmed
    return Double(numeric.trimmingCharacters(in: .whitespacesAndNewlines))
  }

  private static func containsHiddenOrTinyCSS(_ normalizedLowerCSS: String) -> Bool {
    let nsRange = NSRange(
      normalizedLowerCSS.startIndex..<normalizedLowerCSS.endIndex,
      in: normalizedLowerCSS
    )
    for regex in Self.hiddenCSSRegexes {
      if regex.firstMatch(in: normalizedLowerCSS, range: nsRange) != nil {
        return true
      }
    }

    let matches = Self.tinyDimensionCSSRegex.matches(in: normalizedLowerCSS, range: nsRange)
    for match in matches {
      if let valRange = Range(match.range(at: 1), in: normalizedLowerCSS),
        let val = Double(normalizedLowerCSS[valRange]),
        val <= 3.0
      {
        return true
      }
    }
    return false
  }

  // MARK: - CSS Hardening

  static func normalizeCSS(_ raw: String) -> String {
    guard raw.contains("/*") || raw.contains("\\") else {
      return raw
    }
    var result = raw
    for _ in 0..<8 {
      let next = stripCSSComments(decodeCSSBackslashEscapes(stripCSSComments(result)))
      if next == result {
        break
      }
      result = next
    }
    if result.contains("\\") {
      result = result.replacingOccurrences(of: "\\", with: "")
    }
    return result
  }

  private static func stripCSSComments(_ input: String) -> String {
    var output = ""
    output.reserveCapacity(input.count)
    var index = input.startIndex
    while index < input.endIndex {
      let next = input.index(after: index)
      if input[index] == "/" && next < input.endIndex && input[next] == "*" {
        var search = input.index(after: next)
        var closed = false
        while search < input.endIndex {
          let afterSearch = input.index(after: search)
          if input[search] == "*" && afterSearch < input.endIndex && input[afterSearch] == "/" {
            index = input.index(after: afterSearch)
            closed = true
            break
          }
          search = afterSearch
        }
        if !closed {
          break
        }
      } else {
        output.append(input[index])
        index = next
      }
    }
    return output
  }

  private static func decodeCSSBackslashEscapes(_ input: String) -> String {
    var output = ""
    output.reserveCapacity(input.count)
    var index = input.startIndex

    while index < input.endIndex {
      let ch = input[index]
      if ch == "\\" {
        let next = input.index(after: index)
        guard next < input.endIndex else {
          break
        }
        if input[next] == "\n" || input[next] == "\r" {
          index = input.index(after: next)
          continue
        }

        // Collect up to 6 hex digits
        var hexEnd = next
        var hexCount = 0
        while hexEnd < input.endIndex && hexCount < 6 && input[hexEnd].isHexDigit {
          hexEnd = input.index(after: hexEnd)
          hexCount += 1
        }

        if hexCount > 0 {
          let hexStr = String(input[next..<hexEnd])
          if let codePoint = UInt32(hexStr, radix: 16),
            codePoint > 0,
            let scalar = UnicodeScalar(codePoint)
          {
            output.append(Character(scalar))
          }
          // Consume optional single trailing whitespace after hex escape
          if hexEnd < input.endIndex
            && (input[hexEnd] == " " || input[hexEnd] == "\t" || input[hexEnd] == "\n"
              || input[hexEnd] == "\r")
          {
            index = input.index(after: hexEnd)
          } else {
            index = hexEnd
          }
        } else {
          output.append(input[next])
          index = input.index(after: next)
        }
      } else {
        output.append(ch)
        index = input.index(after: index)
      }
    }
    return output
  }

  static func sanitizeStylesheet(
    _ rawCSS: String,
    policy: RemoteImagePolicy
  ) -> (css: String, hasDarkMedia: Bool) {
    var css = normalizeCSS(rawCSS)

    let hasDarkMedia =
      Self.darkMediaRegex.firstMatch(
        in: css,
        range: NSRange(css.startIndex..<css.endIndex, in: css)
      ) != nil

    // Strip @import, @font-face, and dangerous properties in a bounded fixed-point loop
    // using non-fusing separators so stripped declarations cannot fuse into forbidden ones.
    for _ in 0..<8 {
      let prev = css
      css = replacingRegex(in: css, regex: Self.atImportRegex, with: "; ")
      css = replacingRegex(in: css, regex: Self.atFontFaceRegex, with: " ")
      css = stripDangerousCSSProperties(css)
      if css == prev {
        break
      }
    }

    // Sanitize url(...) values
    css = sanitizeCSSURLs(css, policy: policy, isRuleHiddenOrTiny: false)

    // Under .smartTrackersAndPixels, also strip CSS image URLs inside hidden or <= 3px rules
    if policy == .smartTrackersAndPixels {
      css = stripHiddenRuleCSSImages(css)
    }

    // Prevent </style> breakout inside <style> text at the very end after all transformations
    if css.contains("<") {
      for _ in 0..<8 {
        let prev = css
        css = replacingRegex(in: css, regex: Self.closingStyleTagRegex, with: " ")
        if css == prev {
          break
        }
      }
      css = css.replacingOccurrences(of: "<", with: "")
    }

    return (css.trimmingCharacters(in: .whitespacesAndNewlines), hasDarkMedia)
  }

  static func sanitizeInlineCSS(_ rawStyle: String, policy: RemoteImagePolicy) -> String {
    var css = normalizeCSS(rawStyle)
    css = stripDangerousCSSProperties(css)

    if css.localizedCaseInsensitiveContains("url")
      || css.localizedCaseInsensitiveContains("image-set")
    {
      let hiddenOrTiny =
        policy == .smartTrackersAndPixels && containsHiddenOrTinyCSS(css.lowercased())
      css = sanitizeCSSURLs(css, policy: policy, isRuleHiddenOrTiny: hiddenOrTiny)
    }

    if css.contains("<") {
      for _ in 0..<8 {
        let prev = css
        css = replacingRegex(in: css, regex: Self.closingStyleTagRegex, with: " ")
        if css == prev {
          break
        }
      }
      css = css.replacingOccurrences(of: "<", with: "")
    }

    return css.trimmingCharacters(in: .whitespacesAndNewlines)
  }

  private static func stripDangerousCSSProperties(_ css: String) -> String {
    var result = css
    for _ in 0..<8 {
      let prev = result
      result = replacingRegex(
        in: result,
        regex: Self.disallowedPositionRegex,
        with: "$1 "
      )
      result = replacingRegex(
        in: result,
        regex: Self.zIndexRegex,
        with: "$1 "
      )
      result = replacingRegex(
        in: result,
        regex: Self.behaviorRegex,
        with: "$1 "
      )
      result = replacingRegex(
        in: result,
        regex: Self.expressionRegex,
        with: " none "
      )
      if result == prev {
        break
      }
    }
    return result
  }

  private static func sanitizeCSSURLs(
    _ css: String,
    policy: RemoteImagePolicy,
    isRuleHiddenOrTiny: Bool
  ) -> String {
    let afterImageSets = sanitizeCSSImageSets(
      css,
      policy: policy,
      isRuleHiddenOrTiny: isRuleHiddenOrTiny
    )

    let nsString = afterImageSets as NSString
    let matches = Self.cssURLRegex.matches(
      in: afterImageSets,
      range: NSRange(location: 0, length: nsString.length)
    )
    guard !matches.isEmpty else { return afterImageSets }

    var output = afterImageSets as NSString
    for match in matches.reversed() {
      let urlRange = match.range(at: 2)
      let rawURL = nsString.substring(with: urlRange)
      if !isAllowedCSSImageURI(rawURL, policy: policy, isRuleHiddenOrTiny: isRuleHiddenOrTiny) {
        output = output.replacingCharacters(in: match.range, with: "none") as NSString
      }
    }
    return output as String
  }

  private static func sanitizeCSSImageSets(
    _ css: String,
    policy: RemoteImagePolicy,
    isRuleHiddenOrTiny: Bool
  ) -> String {
    let nsString = css as NSString
    let matches = Self.imageSetStartRegex.matches(
      in: css,
      range: NSRange(location: 0, length: nsString.length)
    )
    guard !matches.isEmpty else { return css }

    var rangesToReplace: [NSRange] = []
    var lastReplacedEnd = css.startIndex
    for match in matches {
      guard let matchRange = Range(match.range, in: css) else { continue }
      let callStart = matchRange.lowerBound
      if callStart < lastReplacedEnd {
        continue
      }
      let afterOpenParen = matchRange.upperBound

      var idx = afterOpenParen
      var depth = 1
      var activeQuote: Character?
      while idx < css.endIndex && depth > 0 {
        let ch = css[idx]
        if let quote = activeQuote {
          if ch == quote {
            activeQuote = nil
          }
        } else {
          if ch == "\"" || ch == "'" {
            activeQuote = ch
          } else if ch == "(" {
            depth += 1
          } else if ch == ")" {
            depth -= 1
            if depth == 0 {
              break
            }
          }
        }
        idx = css.index(after: idx)
      }

      let callEnd = idx < css.endIndex ? css.index(after: idx) : css.endIndex
      let innerEnd = idx < css.endIndex ? idx : css.endIndex
      let inner = String(css[afterOpenParen..<innerEnd])

      if isImageSetDisallowed(
        inner,
        policy: policy,
        isRuleHiddenOrTiny: isRuleHiddenOrTiny
      ) {
        rangesToReplace.append(NSRange(callStart..<callEnd, in: css))
        lastReplacedEnd = callEnd
      }
    }

    guard !rangesToReplace.isEmpty else { return css }

    var output = css as NSString
    for range in rangesToReplace.reversed() {
      output = output.replacingCharacters(in: range, with: "none") as NSString
    }
    return output as String
  }

  private static func isImageSetDisallowed(
    _ inner: String,
    policy: RemoteImagePolicy,
    isRuleHiddenOrTiny: Bool
  ) -> Bool {
    if isRuleHiddenOrTiny {
      return true
    }

    // Validate any nested url(...) arguments inside image-set(...)
    let nsInner = inner as NSString
    let urlMatches = Self.cssURLRegex.matches(
      in: inner,
      range: NSRange(location: 0, length: nsInner.length)
    )
    for match in urlMatches {
      let rawURL = nsInner.substring(with: match.range(at: 2))
      if !isAllowedCSSImageURI(rawURL, policy: policy, isRuleHiddenOrTiny: false) {
        return true
      }
    }

    // Strip url(...) and type(...) calls so only bare string arguments remain
    var bareOnly = replacingRegex(in: inner, regex: Self.cssURLRegex, with: " ")
    bareOnly = replacingRegex(in: bareOnly, regex: Self.cssTypeCallRegex, with: " ")

    let nsBare = bareOnly as NSString
    let quotedMatches = Self.quotedStringRegex.matches(
      in: bareOnly,
      range: NSRange(location: 0, length: nsBare.length)
    )
    for match in quotedMatches {
      let rawURI = nsBare.substring(with: match.range(at: 2))
      if !isAllowedCSSImageURI(rawURI, policy: policy, isRuleHiddenOrTiny: false) {
        return true
      }
    }

    return false
  }

  private static func isAllowedCSSImageURI(
    _ rawURI: String,
    policy: RemoteImagePolicy,
    isRuleHiddenOrTiny: Bool
  ) -> Bool {
    if isRuleHiddenOrTiny {
      return false
    }
    let cleaned = stripControlCharacters(rawURI).trimmingCharacters(in: .whitespacesAndNewlines)
    let lower = cleaned.lowercased()
    if lower.hasPrefix("https://") {
      return policy != .blockAll
    }
    if lower.hasPrefix("data:") {
      return isSafeRasterDataURI(lower)
    }
    return false
  }

  private static func stripHiddenRuleCSSImages(_ css: String) -> String {
    // Quote-aware scanner extracting innermost declaration blocks so CSS string literals
    // containing '}' (e.g. content: "}") cannot prematurely close a rule block, unescaped
    // newlines terminate bad-string tokens per CSS Syntax Level 3, and unclosed blocks at
    // EOF are auto-closed just as WebKit parses them.
    var blockRanges: [Range<String.Index>] = []
    var braceStack: [(bodyStart: String.Index, hasNestedBlock: Bool)] = []
    var activeQuote: Character?
    var idx = css.startIndex

    while idx < css.endIndex {
      let ch = css[idx]
      if let quote = activeQuote {
        if ch == quote || ch == "\n" || ch == "\r" || ch == "\u{000C}" {
          activeQuote = nil
        }
      } else {
        if ch == "\"" || ch == "'" {
          activeQuote = ch
        } else if ch == "{" {
          if !braceStack.isEmpty {
            braceStack[braceStack.count - 1].hasNestedBlock = true
          }
          braceStack.append((bodyStart: css.index(after: idx), hasNestedBlock: false))
        } else if ch == "}" {
          if let frame = braceStack.popLast(), !frame.hasNestedBlock {
            blockRanges.append(frame.bodyStart..<idx)
          }
        }
      }
      idx = css.index(after: idx)
    }

    while let frame = braceStack.popLast() {
      if !frame.hasNestedBlock {
        blockRanges.append(frame.bodyStart..<css.endIndex)
      }
    }

    guard !blockRanges.isEmpty else { return css }

    var output = css as NSString
    for blockRange in blockRanges.reversed() {
      let nsRange = NSRange(blockRange, in: css)
      let body = (css as NSString).substring(with: nsRange)
      if containsHiddenOrTinyCSS(body.lowercased()) {
        let strippedBody = sanitizeCSSURLs(
          body,
          policy: .smartTrackersAndPixels,
          isRuleHiddenOrTiny: true
        )
        output = output.replacingCharacters(in: nsRange, with: strippedBody) as NSString
      }
    }
    return output as String
  }

  // MARK: - Meta & Shell Construction

  private static func validatedColorSchemeMeta(_ element: Element) -> (
    name: String, content: String
  )? {
    guard
      let name = (try? element.attr("name"))?.trimmingCharacters(in: .whitespacesAndNewlines)
        .lowercased(),
      name == "color-scheme" || name == "supported-color-schemes",
      let content = (try? element.attr("content"))?.trimmingCharacters(in: .whitespacesAndNewlines),
      !content.isEmpty
    else {
      return nil
    }

    guard
      Self.colorSchemeContentRegex.firstMatch(
        in: content,
        range: NSRange(content.startIndex..<content.endIndex, in: content)
      ) != nil
    else {
      return nil
    }
    return (name, content)
  }

  private static func buildShell(
    bodyHTML: String,
    styles: [String],
    colorSchemeMetas: [(name: String, content: String)],
    policy: RemoteImagePolicy,
    blockedImageCount: Int,
    hasNativeDarkMode: Bool
  ) -> SanitizedHTML {
    let imgSrc: String
    switch policy {
    case .blockAll:
      imgSrc = "mail-cid: data:"
    case .smartTrackersAndPixels, .loadAll:
      imgSrc = "https: mail-cid: data:"
    }

    let csp =
      "default-src 'none'; script-src 'none'; font-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'; img-src \(imgSrc);"

    var headParts: [String] = []
    headParts.append("<meta http-equiv=\"Content-Security-Policy\" content=\"\(csp)\">")
    headParts.append(
      "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0, maximum-scale=5.0\">"
    )

    for meta in colorSchemeMetas {
      headParts.append(
        "<meta name=\"\(escapeHTMLEntities(meta.name))\" content=\"\(escapeHTMLEntities(meta.content))\">"
      )
    }

    for style in styles {
      headParts.append("<style>\(style)</style>")
    }

    let shell = """
      <!DOCTYPE html>
      <html>
      <head>
      \(headParts.joined(separator: "\n"))
      </head>
      <body>
      \(bodyHTML)
      </body>
      </html>
      """

    return SanitizedHTML(
      html: shell,
      blockedImageCount: blockedImageCount,
      hasNativeDarkMode: hasNativeDarkMode
    )
  }

  // MARK: - Utilities

  private static func stripControlCharacters(_ input: String) -> String {
    String(
      input.unicodeScalars.filter { scalar in
        scalar.value >= 0x20 && scalar.value != 0x7F
      }
    )
  }

  private static func escapeHTMLEntities(_ input: String) -> String {
    var out = ""
    out.reserveCapacity(input.count)
    for ch in input {
      switch ch {
      case "&": out.append("&amp;")
      case "<": out.append("&lt;")
      case ">": out.append("&gt;")
      case "\"": out.append("&quot;")
      case "'": out.append("&#39;")
      default: out.append(ch)
      }
    }
    return out
  }

  private static func replacingRegex(
    in input: String,
    regex: NSRegularExpression,
    with template: String
  ) -> String {
    let range = NSRange(input.startIndex..<input.endIndex, in: input)
    return regex.stringByReplacingMatches(in: input, range: range, withTemplate: template)
  }

  // MARK: - Precompiled Regexes

  private static func compileRegex(_ pattern: String) -> NSRegularExpression {
    // Compile-time constant patterns validated by unit tests.
    // swift-format-ignore
    return try! NSRegularExpression(pattern: pattern)
  }

  private static let hiddenCSSRegexes: [NSRegularExpression] = [
    compileRegex(#"(?:^|[;\s{])display\s*:\s*none(?:\s*!\s*important)?(?:\s*;|\s*$|\s*\})"#),
    compileRegex(#"(?:^|[;\s{])visibility\s*:\s*hidden(?:\s*!\s*important)?(?:\s*;|\s*$|\s*\})"#),
    compileRegex(#"(?:^|[;\s{])opacity\s*:\s*0(?:\.0+)?(?:\s*!\s*important)?(?:\s*;|\s*$|\s*\})"#),
    compileRegex(#"(?:^|[;\s{])max-height\s*:\s*0(?:px)?(?:\s*!\s*important)?(?:\s*;|\s*$|\s*\})"#),
  ]

  private static let tinyDimensionCSSRegex = compileRegex(
    #"(?:^|[;\s{])(?:width|height|max-width|max-height)\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*(?:px)?(?:\s*!\s*important)?(?:\s*;|\s*$|\s*\})"#
  )
  private static let darkMediaRegex = compileRegex(
    #"(?i)@media[^{]*prefers-color-scheme\s*:\s*dark"#
  )
  private static let atImportRegex = compileRegex(#"(?i)@import\b[^;]*(?:;|$)"#)
  private static let atFontFaceRegex = compileRegex(#"(?is)@font-face\s*\{[^}]*\}"#)
  private static let closingStyleTagRegex = compileRegex(#"(?i)<\s*/\s*style"#)
  private static let disallowedPositionRegex = compileRegex(
    #"(?i)((?:^|[;\s{]))position\s*:(?!\s*(?:static|relative)(?:\s*!\s*important)?\s*(?:;|\}|$))[^;\}]+;?"#
  )
  private static let zIndexRegex = compileRegex(#"(?i)((?:^|[;\s{]))z-index\s*:[^;\}]+;?"#)
  private static let behaviorRegex = compileRegex(#"(?i)((?:^|[;\s{]))behavior\s*:[^;\}]+;?"#)
  private static let expressionRegex = compileRegex(#"(?i)expression\s*\([^)]*\)"#)
  private static let cssURLRegex = compileRegex(#"(?i)url\s*\(\s*(['"]?)(.*?)\1\s*\)"#)
  private static let imageSetStartRegex = compileRegex(#"(?i)(?:-webkit-)?image-set\s*\("#)
  private static let cssTypeCallRegex = compileRegex(#"(?i)type\s*\(\s*(['"]?).*?\1\s*\)"#)
  private static let quotedStringRegex = compileRegex(#"(['"])(.*?)\1"#)
  private static let colorSchemeContentRegex = compileRegex(#"^(?i)(?:light|dark|only|\s)+$"#)

  // MARK: - Allowlists

  private static let removedSubtreeTags: Set<String> = [
    "script", "iframe", "object", "embed", "applet",
    "form", "input", "textarea", "button", "select", "option", "optgroup", "fieldset", "label",
    "base", "link", "audio", "video", "source", "track",
    "frame", "frameset", "portal", "slot", "template",
    "foreignobject", "use", "image", "feimage",
    "animate", "animatemotion", "animatetransform", "set", "discard",
    "handler", "listener", "noscript", "title",
  ]

  private static let htmlAllowedTags: Set<String> = [
    "html", "head", "body",
    "div", "span", "p", "br", "hr", "pre", "blockquote", "address",
    "article", "aside", "footer", "header", "main", "nav", "section",
    "details", "summary", "figure", "figcaption", "center",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "b", "strong", "i", "em", "u", "s", "strike", "del", "ins",
    "sub", "sup", "small", "big", "mark", "code", "kbd", "samp", "var", "tt", "font",
    "abbr", "cite", "q", "dfn", "time", "wbr",
    "ul", "ol", "li", "dl", "dt", "dd",
    "table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption", "colgroup", "col",
    "a", "img", "picture",
  ]

  private static let svgAllowedTags: Set<String> = [
    "svg", "g", "path", "circle", "rect", "line", "polyline", "polygon", "ellipse",
    "defs", "lineargradient", "radialgradient", "stop", "desc",
    "tspan", "text", "clippath", "mask", "pattern",
  ]

  private static let alwaysStrippedAttributes: Set<String> = [
    "target", "srcset", "lowsrc", "background", "formaction", "xlink:href", "autofocus",
  ]

  private static let globalAllowedAttributes: Set<String> = [
    "id", "class", "title", "dir", "lang", "style",
    "align", "valign", "width", "height", "bgcolor", "color",
    "border", "cellpadding", "cellspacing", "colspan", "rowspan",
    "scope", "headers", "span", "start", "type",
    "role", "aria-label", "aria-hidden", "aria-describedby",
  ]

  private static let tagAllowedAttributes: [String: Set<String>] = [
    "a": ["href", "name"],
    "img": ["src", "alt", "width", "height", "border", "align"],
    "font": ["color", "face", "size"],
  ]

  private static let svgAllowedAttributes: Set<String> = [
    "viewbox", "xmlns", "width", "height", "fill", "stroke", "stroke-width",
    "stroke-linecap", "stroke-linejoin", "d", "cx", "cy", "r", "rx", "ry",
    "x", "y", "x1", "y1", "x2", "y2", "points", "transform", "opacity",
    "fill-opacity", "stroke-opacity", "offset", "stop-color", "stop-opacity",
    "gradientunits", "gradienttransform", "preserveaspectratio", "clip-path",
    "clip-rule", "fill-rule", "id", "class", "aria-hidden", "aria-label", "role",
  ]
}
