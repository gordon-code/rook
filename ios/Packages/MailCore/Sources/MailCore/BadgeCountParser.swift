import Foundation

/// Reads the unread count out of the body of a Bark notification.
public enum BadgeCountParser: Sendable {
  public static let maxBadgeCount = 99_999

  private static let bodyPrefix = "rook unread:"

  /// Accepts `Rook unread: <digits>` or bare digits. Anything else returns `nil`, so unrelated
  /// notifications never change the badge.
  public static func parseUnreadCount(from input: String) -> Int? {
    var digits = Substring(input.trimmingCharacters(in: .whitespacesAndNewlines))
    if digits.lowercased().hasPrefix(bodyPrefix) {
      digits = digits.dropFirst(bodyPrefix.count).drop(while: \.isWhitespace)
    }
    let asciiDigits = UInt8(ascii: "0")...UInt8(ascii: "9")
    guard !digits.isEmpty, digits.utf8.allSatisfy(asciiDigits.contains) else { return nil }
    // A run of digits too long for `Int` is still a count, just a very large one.
    guard let parsed = Int(digits) else { return maxBadgeCount }
    return min(parsed, maxBadgeCount)
  }
}
