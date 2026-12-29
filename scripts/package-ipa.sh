#!/usr/bin/env bash
# Builds Rook for iPhone without signing and packs it as an IPA that SideStore can sign.
#
# Usage: package-ipa.sh <version> <output.ipa>
#   <version> is MAJOR.MINOR.PATCH. It becomes both the version and the build number.
#
# Values to build in, each from the environment. An empty or missing one leaves its placeholder,
# which works neither for signing in nor as a relay. Everyone who has the IPA can read them.
#   ROOK_GOOGLE_IOS_CLIENT_IDS    <ID>,<ID> or <name>=<ID>,<name>=<ID>
#   ROOK_MICROSOFT_IOS_CLIENT_ID  <ID>
#   ROOK_RELAY_HOST               the relay's host name, without https://
#
# Also writes the debug symbols next to it: Rook.dSYM.zip for Rook.ipa. The program in the IPA has
# none, so a crash report can only be read with that file.
#
# Never reuses the products of an earlier build. Check the result with verify-ipa.sh.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

fail() {
  echo "error: $*" >&2
  exit 1
}

if [[ $# -ne 2 ]]; then
  echo "usage: scripts/package-ipa.sh <version> <output.ipa>" >&2
  exit 2
fi
VERSION="$1"
OUTPUT="$2"
[[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  fail "the version must be MAJOR.MINOR.PATCH without leading zeros"
[[ "$OUTPUT" == *.ipa ]] || fail "the output file must end in .ipa"

# ---- Values to build in ----

# The app gives no reason if a built-in value is useless, so these checks refuse at least everything
# that ConnectionSettings.swift does. The messages never repeat a value, because it could be a secret
# that was pasted by mistake.
SETTINGS=()

check_google_ids() {
  local LC_ALL=C rest="$1," entry id seen="," number=0
  # Letters, digits, spaces and hyphens, but no space at either end.
  local name='[A-Za-z0-9-]([A-Za-z0-9 -]{0,18}[A-Za-z0-9-])?'
  while [[ -n "$rest" ]]; do
    entry="${rest%%,*}"
    rest="${rest#*,}"
    number=$((number + 1))
    [[ "$entry" =~ ^($name=)?[0-9]{6,}-[a-z0-9]+\.apps\.googleusercontent\.com$ ]] ||
      fail "ROOK_GOOGLE_IOS_CLIENT_IDS: entry $number must be a Google client ID, or a name of 1 to 20 letters, digits, spaces or hyphens, then = and the ID"
    id="${entry#*=}"
    [[ "$seen" != *",$id,"* ]] || fail "ROOK_GOOGLE_IOS_CLIENT_IDS: entry $number repeats an ID"
    seen+="$id,"
  done
}

check_microsoft_id() {
  local LC_ALL=C
  [[ "$1" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ && "$1" != 00000000-0000-0000-0000-* ]] ||
    fail "ROOK_MICROSOFT_IOS_CLIENT_ID must be an application (client) ID in lowercase"
}

check_relay_host() {
  local LC_ALL=C label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
  # The last part starts with a letter, so an IP address is refused too.
  [[ ${#1} -le 253 && "$1" =~ ^($label\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]] ||
    fail "ROOK_RELAY_HOST must be a host name in lowercase, without https:// or a path"
  case ".$1" in
    .gocspx-*) fail "ROOK_RELAY_HOST looks like a Google client secret, which must never be built in" ;;
    *.apps.googleusercontent.com)
      fail "ROOK_RELAY_HOST is a Google client ID, which belongs in ROOK_GOOGLE_IOS_CLIENT_IDS"
      ;;
    *.example.com | *.fritz.box | *.arpa | *.corp | *.home | *.internal | *.intranet | *.lan | \
      *.local | *.localdomain | *.localhost | *.private)
      fail "ROOK_RELAY_HOST must be a public host name"
      ;;
  esac
}

if [[ -n "${ROOK_GOOGLE_IOS_CLIENT_IDS:-}" ]]; then
  check_google_ids "$ROOK_GOOGLE_IOS_CLIENT_IDS"
  SETTINGS+=(GOOGLE_IOS_CLIENT_IDS="$ROOK_GOOGLE_IOS_CLIENT_IDS")
fi
if [[ -n "${ROOK_MICROSOFT_IOS_CLIENT_ID:-}" ]]; then
  check_microsoft_id "$ROOK_MICROSOFT_IOS_CLIENT_ID"
  SETTINGS+=(MICROSOFT_IOS_CLIENT_ID="$ROOK_MICROSOFT_IOS_CLIENT_ID")
fi
if [[ -n "${ROOK_RELAY_HOST:-}" ]]; then
  check_relay_host "$ROOK_RELAY_HOST"
  SETTINGS+=(WORKER_HOST="$ROOK_RELAY_HOST")
fi

mkdir -p "$(dirname "$OUTPUT")"
OUTPUT="$(cd "$(dirname "$OUTPUT")" && pwd)/$(basename "$OUTPUT")"
SYMBOLS="${OUTPUT%.ipa}.dSYM.zip"
# zip would add to an existing file, and a failed build must not leave an old one behind.
rm -f "$OUTPUT" "$SYMBOLS"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> Generating Xcode project"
xcodegen generate --spec "$REPO_ROOT/ios/project.yml"
swiftpm_dir="$REPO_ROOT/ios/Rook.xcodeproj/project.xcworkspace/xcshareddata/swiftpm"
mkdir -p "$swiftpm_dir"
cp "$REPO_ROOT/ios/Packages/MailUI/Package.resolved" "$swiftpm_dir/Package.resolved"

echo "==> Building Rook $VERSION"
xcodebuild build \
  -project "$REPO_ROOT/ios/Rook.xcodeproj" \
  -scheme Rook \
  -configuration Release \
  -sdk iphoneos \
  -destination "generic/platform=iOS" \
  -derivedDataPath "$WORK/DerivedData" \
  -disableAutomaticPackageResolution \
  CODE_SIGNING_ALLOWED=NO \
  MARKETING_VERSION="$VERSION" \
  CURRENT_PROJECT_VERSION="$VERSION" \
  ${SETTINGS[@]+"${SETTINGS[@]}"}

echo "==> Packing $OUTPUT"
mkdir "$WORK/Payload"
cp -R "$WORK/DerivedData/Build/Products/Release-iphoneos/Rook.app" "$WORK/Payload/"
cp -R "$WORK/DerivedData/Build/Products/Release-iphoneos/Rook.app.dSYM" "$WORK/"
cd "$WORK"
# Drops the debug symbols, and Swift and local names too. The symbol file keeps all of them.
xcrun strip -STx Payload/Rook.app/Rook
# The ID that ties a crash report to its symbols.
program_id="$(xcrun dwarfdump --uuid Payload/Rook.app/Rook | cut -d ' ' -f 2)"
symbols_id="$(xcrun dwarfdump --uuid Rook.app.dSYM | cut -d ' ' -f 2)"
[[ -n "$program_id" && "$program_id" == "$symbols_id" ]] ||
  fail "the debug symbols do not belong to the program"
# A build without debug information still delivers a symbol file, but one that explains nothing.
sections="$(xcrun size -m Rook.app.dSYM/Contents/Resources/DWARF/Rook)"
[[ "$sections" == *"Section __debug_line:"* ]] || fail "the debug symbols have no line numbers"
# The symbols come first, so that no IPA is ever left without them.
COPYFILE_DISABLE=1 zip -qrX "$SYMBOLS" Rook.app.dSYM
# SideStore refuses an IPA with macOS ._ files as an invalid format.
COPYFILE_DISABLE=1 zip -qrX "$OUTPUT" Payload -x '*/._*' '*.DS_Store'

echo "==> Packed $OUTPUT"
