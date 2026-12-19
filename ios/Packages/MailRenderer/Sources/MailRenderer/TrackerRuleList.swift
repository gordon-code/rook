import Foundation
import MailCore
import WebKit

@MainActor
public final class TrackerRuleListStore {
  public static let shared = TrackerRuleListStore()

  private var cachedRuleLists: [RemoteImagePolicy: WKContentRuleList] = [:]

  public init() {}

  public static func identifier(for policy: RemoteImagePolicy) -> String? {
    switch policy {
    case .blockAll:
      return "com.rookmail.trackerRules.blockAll.v1"
    case .smartTrackersAndPixels:
      return "com.rookmail.trackerRules.smartTrackers.v1"
    case .loadAll:
      return nil
    }
  }

  public static func ruleListJSON(for policy: RemoteImagePolicy) -> String? {
    switch policy {
    case .blockAll:
      return """
        [
          {
            "trigger": {
              "url-filter": "^https?://",
              "resource-type": ["image", "style-sheet", "font", "media", "script", "raw", "popup", "other"]
            },
            "action": {
              "type": "block"
            }
          }
        ]
        """
    case .smartTrackersAndPixels:
      let patterns = [
        "^https?://([^/]+\\.)?sendgrid\\.net/wf/open",
        "^https?://([^/]+\\.)?list-manage\\.com/track/open",
        "^https?://([^/]+\\.)?mailchi\\.mp/track",
        "^https?://([^/]+\\.)?open\\.substack\\.com/",
        "^https?://([^/]+\\.)?hubspotlinks\\.com/",
        "^https?://([^/]+\\.)?mailtrack\\.io/",
        "^https?://.*/pixel",
        "^https?://.*/spacer\\.gif",
      ]
      let rules = patterns.map { pattern in
        """
          {
            "trigger": {
              "url-filter": "\(escapeJSON(pattern))",
              "resource-type": ["image", "style-sheet", "font", "media", "raw", "other"]
            },
            "action": {
              "type": "block"
            }
          }
        """
      }
      return "[\n\(rules.joined(separator: ",\n"))\n]"
    case .loadAll:
      return nil
    }
  }

  public func ruleList(for policy: RemoteImagePolicy) async throws -> WKContentRuleList? {
    if let cached = cachedRuleLists[policy] {
      return cached
    }
    guard let identifier = Self.identifier(for: policy),
      let json = Self.ruleListJSON(for: policy),
      let store = WKContentRuleListStore.default()
    else {
      return nil
    }

    if let existing = try? await store.contentRuleList(forIdentifier: identifier) {
      cachedRuleLists[policy] = existing
      return existing
    }

    let compiled = try await store.compileContentRuleList(
      forIdentifier: identifier,
      encodedContentRuleList: json
    )
    if let compiled {
      cachedRuleLists[policy] = compiled
    }
    return compiled
  }

  private static func escapeJSON(_ value: String) -> String {
    value
      .replacingOccurrences(of: "\\", with: "\\\\")
      .replacingOccurrences(of: "\"", with: "\\\"")
  }
}
