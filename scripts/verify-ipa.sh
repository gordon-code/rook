#!/usr/bin/env bash
# Checks a finished IPA against what SideStore and the SideStore source expect of Rook, then writes
# rook-release.json next to it. Looks only at the file, never at the project it was built from.
#
# Usage: verify-ipa.sh <ipa> <version>
#   <version> is MAJOR.MINOR.PATCH and must be both the version and the build number.
#
# Needs macOS with Xcode (codesign, nm, plutil, vtool).
set -euo pipefail

BUNDLE_ID="com.rookmail.Rook"
MIN_OS_VERSION="18.0"
APP="Payload/Rook.app"
SHORTCUT="UpdateBadgeIntent"

fail() {
  echo "error: $*" >&2
  exit 1
}

if [[ $# -ne 2 ]]; then
  echo "usage: scripts/verify-ipa.sh <ipa> <version>" >&2
  exit 2
fi
IPA="$1"
VERSION="$2"
[[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
  fail "the version must be MAJOR.MINOR.PATCH without leading zeros"
[[ -f "$IPA" ]] || fail "$IPA does not exist"
IPA="$(cd "$(dirname "$IPA")" && pwd)/$(basename "$IPA")"

MANIFEST="$(dirname "$IPA")/rook-release.json"
# A refused IPA must not sit next to the description of an earlier one.
rm -f "$MANIFEST"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---- Entries ----

entries="$(unzip -Z1 "$IPA" 2>/dev/null)" || fail "$IPA is not a readable IPA"
while IFS= read -r entry; do
  case "/$entry" in
    */._* | */.DS_Store) fail "macOS metadata in the IPA: $entry" ;;
    */../* | */..) fail "path outside the app in the IPA: $entry" ;;
    *.mobileprovision) fail "provisioning profile in the IPA: $entry" ;;
    /Payload/ | "/$APP/"*) ;;
    *) fail "unexpected entry in the IPA: $entry" ;;
  esac
done <<<"$entries"

unzip -q "$IPA" -d "$WORK" </dev/null 2>/dev/null || fail "$IPA can't be unpacked"
cd "$WORK"

# ---- Info.plist ----

expect_value() {
  local key="$1" expected="$2" actual
  actual="$(plutil -extract "$key" raw -expect string -o - "$APP/Info.plist" 2>/dev/null)" ||
    fail "Info.plist has no text value for $key"
  [[ "$actual" == "$expected" ]] || fail "$key is '$actual', expected '$expected'"
}
expect_value CFBundleIdentifier "$BUNDLE_ID"
expect_value CFBundleShortVersionString "$VERSION"
expect_value CFBundleVersion "$VERSION"
expect_value MinimumOSVersion "$MIN_OS_VERSION"
expect_value CFBundleExecutable Rook

# The source promises SideStore an app without permissions.
plists="$(find "$APP" -name Info.plist)"
while IFS= read -r plist; do
  xml="$(plutil -convert xml1 -o - "$plist" 2>/dev/null)" || fail "$plist can't be read"
  if [[ "$xml" =~ \<key\>([^\<]*UsageDescription[^\<]*)\</key\> ]]; then
    fail "$plist asks for a permission: ${BASH_REMATCH[1]}"
  fi
done <<<"$plists"

# ---- Programs ----

# A Simulator build says IOSSIMULATOR here.
build="$(vtool -show-build "$APP/Rook" 2>/dev/null)" || fail "$APP/Rook is not a program"
[[ "$build" == *"platform IOS"$'\n'* ]] || fail "$APP/Rook is not built for iPhone"
[[ -x "$APP/Rook" ]] || fail "$APP/Rook is not executable"
# OSO entries name the files the program was built from, with their full paths.
symbols="$(nm -ap "$APP/Rook")"
[[ "$symbols" != *" OSO "* ]] || fail "$APP/Rook still has debug symbols"
files="$(find "$APP" -type f)"
while IFS= read -r file; do
  if entitlements="$(codesign --display --entitlements - --xml "$file" 2>"$WORK/codesign.log")"; then
    [[ -z "$entitlements" ]] || fail "$file has entitlements"
  else
    # codesign says this about unsigned programs, damaged signatures and files that are no program.
    grep -q "code object is not signed at all" "$WORK/codesign.log" ||
      fail "the signature of $file can't be read: $(<"$WORK/codesign.log")"
  fi
done <<<"$files"

# ---- Badge shortcut ----

# Shortcuts finds the action that sets the badge through this file.
grep -qs "$SHORTCUT" "$APP/Metadata.appintents/extract.actionsdata" ||
  fail "the badge shortcut is missing from Metadata.appintents"

# ---- Description for the release ----

size="$(stat -f %z "$IPA")"
sha256="$(shasum -a 256 "$IPA")"
cat >"$MANIFEST" <<JSON
{
  "version": "$VERSION",
  "buildVersion": "$VERSION",
  "minOSVersion": "$MIN_OS_VERSION",
  "size": $size,
  "sha256": "${sha256%% *}"
}
JSON
echo "$IPA is a good build of Rook $VERSION"
