#!/usr/bin/env bash
# Builds Rook for iPhone without signing and packs it as an IPA that SideStore can sign.
#
# Usage: package-ipa.sh <version> <output.ipa>
#   <version> is MAJOR.MINOR.PATCH. It becomes both the version and the build number.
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
  CURRENT_PROJECT_VERSION="$VERSION"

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
