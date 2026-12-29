#!/usr/bin/env bash
# Checks that verify-ipa.sh accepts a good IPA and refuses damaged copies of it, each for the right
# reason. Also checks how package-ipa.sh handles its arguments, files and built-in values, with
# stand-ins for the build tools. Needs macOS with Xcode and jq.
#
# Usage: verify-ipa.test.sh <good.ipa> <version>
#   <good.ipa> comes from package-ipa.sh, <version> is the one it was built with.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: scripts/verify-ipa.test.sh <good.ipa> <version>" >&2
  exit 2
fi
SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GOOD_IPA="$1"
VERSION="$2"
OTHER_VERSION="${VERSION}1"
# Only the tests below decide what is built in.
unset ROOK_GOOGLE_IOS_CLIENT_IDS ROOK_MICROSOFT_IOS_CLIENT_ID ROOK_RELAY_HOST

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/good" "$WORK/out"
unzip -q "$GOOD_IPA" -d "$WORK/good"

IPA="$WORK/out/Rook-$VERSION.ipa"
MANIFEST="$WORK/out/rook-release.json"
APP="Payload/Rook.app"
PLIST="$APP/Info.plist"
FAILURES=0

record_failure() {
  echo "not ok - $1" >&2
  echo "$2" >&2
  FAILURES=$((FAILURES + 1))
}

# expect_refusal NAME REASON COMMAND...: COMMAND must exit 1 and print exactly "error: REASON".
expect_refusal() {
  local name="$1" reason="$2" output status=0
  shift 2
  output="$("$@" 2>&1)" || status=$?
  if [[ "$status" -ne 1 || "$output" != "error: $reason" ]]; then
    record_failure "$name" "expected exit 1 and 'error: $reason', got exit $status and: $output"
  elif [[ -e "$MANIFEST" ]]; then
    record_failure "$name" "a refused IPA left a rook-release.json behind"
  else
    echo "ok - $name"
  fi
}

# refuses NAME REASON COMMAND...: runs COMMAND inside an unpacked copy of the good IPA, packs the
# copy again and expects verify-ipa.sh to refuse it.
refuses() {
  local name="$1" reason="$2"
  shift 2
  rm -rf "$WORK/case" "$IPA"
  cp -Rc "$WORK/good" "$WORK/case"
  (cd "$WORK/case" && "$@")
  # pack_with has packed the IPA already.
  [[ -e "$IPA" ]] || (cd "$WORK/case" && zip -qr0 "$IPA" .)
  # Left over from an earlier build; a refusal must not leave it next to the refused file.
  touch "$MANIFEST"
  expect_refusal "$name" "$reason" "$SCRIPTS/verify-ipa.sh" "$IPA" "$VERSION"
}

# pack_with OLD NEW: packs the IPA and replaces OLD inside the finished file. Both need the same length.
pack_with() {
  rm -f "$WORK/plain.zip"
  zip -qr0 "$WORK/plain.zip" .
  LC_ALL=C sed "s|$1|$2|g" "$WORK/plain.zip" >"$IPA"
}

# add_outside_path STAND_IN ENTRY: zip cleans up paths with "..", so it packs a stand-in.
add_outside_path() {
  touch "$APP/$1"
  pack_with "Rook.app/$1" "Rook.app/$2"
}

sign_with_entitlement() {
  plutil -create xml1 "$WORK/test.entitlements"
  plutil -insert get-task-allow -bool true "$WORK/test.entitlements"
  codesign --sign - --entitlements "$WORK/test.entitlements" "$1" 2>/dev/null
}

add_library_with_entitlement() {
  mkdir "$APP/Frameworks"
  cp "$APP/Rook" "$APP/Frameworks/Extra.dylib"
  sign_with_entitlement "$APP/Frameworks/Extra.dylib"
}

add_extension_with_usage_key() {
  mkdir -p "$APP/PlugIns/Extra.appex"
  plutil -create xml1 "$APP/PlugIns/Extra.appex/Info.plist"
  plutil -insert NSCameraUsageDescription -string "x" "$APP/PlugIns/Extra.appex/Info.plist"
}

add_loose_file() { touch "$1"; }
add_second_app() { cp -Rc "$APP" Payload/Other.app; }
rename_app() { mv "$APP" Payload/Other.app; }
drop_program() { rm "$APP/Rook"; }
replace_program() { cp "$PLIST" "$APP/Rook"; }
mark_as_simulator_build() {
  vtool -set-build-version iossim 18.0 18.0 -replace -output "$WORK/simulator" "$APP/Rook"
  mv "$WORK/simulator" "$APP/Rook"
}
# replace_with_new_build -g|-g0: builds a small program with or without debug information, and its
# symbols in $WORK/program.dSYM.
replace_with_new_build() {
  local compile=(xcrun --sdk iphoneos clang -arch arm64 -mios-version-min=18.0)
  echo "int main(void) { return 0; }" >"$WORK/program.c"
  "${compile[@]}" "$1" -c -o "$WORK/program.o" "$WORK/program.c"
  "${compile[@]}" -o "$WORK/program" "$WORK/program.o"
  xcrun dsymutil -o "$WORK/program.dSYM" "$WORK/program" 2>/dev/null
  cp "$WORK/program" "$APP/Rook"
}
add_broken_plist() {
  mkdir "$APP/Extra.bundle"
  echo "{" >"$APP/Extra.bundle/Info.plist"
}
drop_plist() { rm "$PLIST"; }
drop_shortcut() { rm -r "$APP/Metadata.appintents"; }
replace_shortcut() { echo '{"actions": {"OtherIntent": {}}}' >"$APP/Metadata.appintents/extract.actionsdata"; }
set_value() { plutil -replace "$1" "$2" "$3" "$PLIST"; }

# ---- A good build ----

cp "$GOOD_IPA" "$IPA"
# With a relative path, because the script changes its folder on the way.
if output="$(cd "$WORK/out" && "$SCRIPTS/verify-ipa.sh" "Rook-$VERSION.ipa" "$VERSION" 2>&1)"; then
  size="$(stat -f %z "$IPA")"
  sha256="$(shasum -a 256 "$IPA")"
  expected="$(jq -n --arg version "$VERSION" --arg sha256 "${sha256%% *}" --argjson size "$size" \
    '{version: $version, buildVersion: $version, minOSVersion: "18.0", size: $size, sha256: $sha256}')"
  if [[ "$(jq . "$MANIFEST")" == "$expected" ]]; then
    echo "ok - accepts a good build and describes it"
  else
    record_failure "accepts a good build and describes it" "unexpected rook-release.json: $(<"$MANIFEST")"
  fi
else
  record_failure "accepts a good build and describes it" "$output"
fi

# ---- Damaged copies ----

refuses "another version" \
  "CFBundleShortVersionString is '$OTHER_VERSION', expected '$VERSION'" \
  set_value CFBundleShortVersionString -string "$OTHER_VERSION"
refuses "another build number" \
  "CFBundleVersion is '$OTHER_VERSION', expected '$VERSION'" \
  set_value CFBundleVersion -string "$OTHER_VERSION"
refuses "a version that is not text" \
  "Info.plist has no text value for CFBundleVersion" \
  set_value CFBundleVersion -integer 1
refuses "a missing Info.plist" "Info.plist has no text value for CFBundleIdentifier" drop_plist
refuses "an unreadable Info.plist" "$APP/Extra.bundle/Info.plist can't be read" add_broken_plist
refuses "another bundle ID" \
  "CFBundleIdentifier is 'com.rookmail.rook', expected 'com.rookmail.Rook'" \
  set_value CFBundleIdentifier -string com.rookmail.rook
refuses "another minimum iOS version" \
  "MinimumOSVersion is '26.0', expected '18.0'" \
  set_value MinimumOSVersion -string 26.0
refuses "another program name" \
  "CFBundleExecutable is 'Other', expected 'Rook'" \
  set_value CFBundleExecutable -string Other
refuses "a usage description" \
  "$PLIST asks for a permission: NSCameraUsageDescription" \
  set_value NSCameraUsageDescription -string "x"
refuses "a usage description in an extension" \
  "$APP/PlugIns/Extra.appex/Info.plist asks for a permission: NSCameraUsageDescription" \
  add_extension_with_usage_key
refuses "a macOS ._ file" "macOS metadata in the IPA: $APP/._x" add_loose_file "$APP/._x"
refuses "a .DS_Store file" "macOS metadata in the IPA: $APP/.DS_Store" add_loose_file "$APP/.DS_Store"
refuses "a file next to the app" "unexpected entry in the IPA: Payload/x" add_loose_file Payload/x
refuses "a file next to Payload" "unexpected entry in the IPA: x" add_loose_file x
refuses "a path outside the app" "path outside the app in the IPA: $APP/../../x" \
  add_outside_path aa_aa_x ../../x
refuses "a path that ends in .." "path outside the app in the IPA: $APP/.." add_outside_path aa ..
refuses "a damaged file" "$IPA can't be unpacked" pack_with "APPL????" "APPL!!!!"
refuses "a second app" "unexpected entry in the IPA: Payload/Other.app/" add_second_app
refuses "an app with another name" "unexpected entry in the IPA: Payload/Other.app/" rename_app
refuses "a provisioning profile" \
  "provisioning profile in the IPA: $APP/embedded.mobileprovision" \
  add_loose_file "$APP/embedded.mobileprovision"
refuses "a provisioning profile with another name" \
  "provisioning profile in the IPA: $APP/Other.mobileprovision" \
  add_loose_file "$APP/Other.mobileprovision"
refuses "an entitlement" "$APP/Rook has entitlements" sign_with_entitlement "$APP/Rook"
refuses "an entitlement in a library" \
  "$APP/Frameworks/Extra.dylib has entitlements" add_library_with_entitlement
# Damaging a signature does not make codesign report another error, so a stand-in has to.
mkdir "$WORK/bin"
cat >"$WORK/bin/codesign" <<'STAND_IN'
#!/bin/sh
case "$*" in
  */Rook) echo "some other error" >&2 ;;
  *) echo "code object is not signed at all" >&2 ;;
esac
exit 1
STAND_IN
chmod +x "$WORK/bin/codesign"
PATH="$WORK/bin:$PATH" refuses "an unreadable signature" \
  "the signature of $APP/Rook can't be read: some other error" true
refuses "a missing program" "$APP/Rook is not a program" drop_program
refuses "a program that is none" "$APP/Rook is not a program" replace_program
refuses "a Simulator build" "$APP/Rook is not built for iPhone" mark_as_simulator_build
refuses "a program that is not executable" "$APP/Rook is not executable" chmod a-x "$APP/Rook"
refuses "a program with debug symbols" "$APP/Rook still has debug symbols" \
  replace_with_new_build -g
refuses "a missing badge shortcut" "the badge shortcut is missing from Metadata.appintents" drop_shortcut
refuses "another shortcut" "the badge shortcut is missing from Metadata.appintents" replace_shortcut

touch "$IPA.txt" "$MANIFEST"
expect_refusal "a file that is no archive" "$IPA.txt is not a readable IPA" \
  "$SCRIPTS/verify-ipa.sh" "$IPA.txt" "$VERSION"

expect_refusal "a missing file" "$WORK/out/None.ipa does not exist" \
  "$SCRIPTS/verify-ipa.sh" "$WORK/out/None.ipa" "$VERSION"

# ---- Versions ----

for version in "" 1 1.2 1.2.3.4 v1.2.3 01.2.3 1.02.3 1.2.03 1.2.3-beta "1.2.3 " $'1.2.3\n4'; do
  reason="the version must be MAJOR.MINOR.PATCH without leading zeros"
  expect_refusal "verify-ipa.sh with version '$version'" "$reason" \
    "$SCRIPTS/verify-ipa.sh" "$GOOD_IPA" "$version"
  expect_refusal "package-ipa.sh with version '$version'" "$reason" \
    "$SCRIPTS/package-ipa.sh" "$version" "$WORK/out/Never.ipa"
done
# These are valid, so the refusal comes from comparing them with the IPA.
cp "$GOOD_IPA" "$IPA"
for version in 0.0.0 10.20.30; do
  expect_refusal "verify-ipa.sh with version '$version'" \
    "CFBundleShortVersionString is '$VERSION', expected '$version'" \
    "$SCRIPTS/verify-ipa.sh" "$IPA" "$version"
done
expect_refusal "package-ipa.sh with another file ending" "the output file must end in .ipa" \
  "$SCRIPTS/package-ipa.sh" 1.2.3 "$WORK/out/Never.zip"

# ---- Values to build in ----

# Made up, and put together here because check-placeholders.sh refuses anything that looks like a
# real ID in a tracked file.
GOOGLE_ID="123456""-abc9.apps.googleusercontent.com"
OTHER_GOOGLE_ID="654321""-def.apps.googleusercontent.com"
MICROSOFT_ID="a1b2c3d4""-0000-4000-8000-00000000abcd"

# refuses_value VARIABLE REASON VALUE...: package-ipa.sh must refuse each VALUE of VARIABLE.
refuses_value() {
  local variable="$1" reason="$2" value
  shift 2
  for value in "$@"; do
    expect_refusal "package-ipa.sh with $variable '$value'" "$variable$reason" \
      env "$variable=$value" "$SCRIPTS/package-ipa.sh" 1.2.3 "$WORK/out/Never.ipa"
  done
}
google_reason() {
  echo ": entry $1 must be a Google client ID, or a name of 1 to 20 letters, digits, spaces or hyphens, then = and the ID"
}
refuses_value ROOK_GOOGLE_IOS_CLIENT_IDS "$(google_reason 1)" \
  " " , ",$GOOGLE_ID" "=$GOOGLE_ID" " =$GOOGLE_ID" "me@example.com=$GOOGLE_ID" "home=work=$GOOGLE_ID" \
  "123456789012345678901=$GOOGLE_ID" "zu Häuse=$GOOGLE_ID" " home=$GOOGLE_ID" "home =$GOOGLE_ID" \
  "home= $GOOGLE_ID" "home=" "GOCSPX-abc" "$MICROSOFT_ID" \
  "12345""-abc.apps.googleusercontent.com" "123456""-Abc.apps.googleusercontent.com" \
  "123456""-.apps.googleusercontent.com" "123456""-abc-apps.googleusercontent.com" \
  "x$GOOGLE_ID" "$GOOGLE_ID.example.com" "$GOOGLE_ID"$'\n' "$GOOGLE_ID;$OTHER_GOOGLE_ID" \
  'PLACEHOLDER_GOOGLE_IOS_CLIENT_ID.apps.googleusercontent.com' "\$(WORKER_HOST)"
refuses_value ROOK_GOOGLE_IOS_CLIENT_IDS "$(google_reason 2)" \
  "$GOOGLE_ID," "$GOOGLE_ID,,$OTHER_GOOGLE_ID" "$GOOGLE_ID, $OTHER_GOOGLE_ID" "home=$GOOGLE_ID,work"
refuses_value ROOK_GOOGLE_IOS_CLIENT_IDS ": entry 3 repeats an ID" \
  "home=$GOOGLE_ID,$OTHER_GOOGLE_ID,work=$GOOGLE_ID"
refuses_value ROOK_MICROSOFT_IOS_CLIENT_ID " must be an application (client) ID in lowercase" \
  " " abc "$GOOGLE_ID" "A1B2C3D4""-0000-4000-8000-00000000abcd" "${MICROSOFT_ID}0" "0$MICROSOFT_ID" \
  "$MICROSOFT_ID"$'\n' 00000000-0000-0000-0000-000000000001
long_label="$(printf 'a%.0s' {1..64})"
# 255 characters, although each part is short enough.
long_name="$(printf 'abcdefg.%.0s' {1..31})rook.eu"
refuses_value ROOK_RELAY_HOST " must be a host name in lowercase, without https:// or a path" \
  " " relay https://relay.rook.test relay.rook.test/ relay.rook.test:443 me@relay.rook.test \
  Relay.rook.test relay..test .rook.test relay.rook.test. -relay.rook.test relay-.rook.test \
  relay.rook.-test relay.rook.test- "relay rook.test" "relay_1.rook.test" 192.168.1.1 relay.0x7f \
  relay.rook.1 "$long_label.rook.test" "rook.$long_label" "$long_name" relay.rook.test$'\n' "\$(HOME).test"
refuses_value ROOK_RELAY_HOST " is a Google client ID, which belongs in ROOK_GOOGLE_IOS_CLIENT_IDS" \
  "$GOOGLE_ID"
refuses_value ROOK_RELAY_HOST " looks like a Google client secret, which must never be built in" \
  gocspx-relay.rook.test
refuses_value ROOK_RELAY_HOST " must be a public host name" \
  example.com relay.example.com rook.fritz.box fritz.box rook.arpa rook.corp rook.home rook.internal \
  rook.intranet rook.lan rook.local rook.localdomain rook.localhost rook.private

# A misspelled name in the workflow would silently build an app without the value.
for variable in ROOK_GOOGLE_IOS_CLIENT_IDS ROOK_MICROSOFT_IOS_CLIENT_ID ROOK_RELAY_HOST; do
  if grep -qF "$variable: \${{ vars.$variable }}" "$SCRIPTS/../.github/workflows/build-ipa.yml"; then
    echo "ok - build-ipa.yml passes $variable"
  else
    record_failure "build-ipa.yml passes $variable" "no such line"
  fi
done

# ---- Packing ----

# The stand-in build insists on the settings that no finished IPA shows. It delivers the good app with
# a program that still has debug symbols, plus two files that must not be packed.
mkdir "$WORK/built"
cp -Rc "$WORK/good/Payload" "$WORK/built/"
(cd "$WORK/built" && replace_with_new_build -g)
mkdir "$WORK/tools"
cat >"$WORK/tools/xcodebuild" <<'STAND_IN'
#!/bin/sh
[ -z "$BUILD_FAILS" ] || exit 65
for setting; do
  case "$setting" in GOOGLE_* | MICROSOFT_* | WORKER_*) echo "$setting" ;; esac
done >"$BUILT_IN"
for setting in "-configuration Release" "-disableAutomaticPackageResolution"; do
  case " $* " in
    *" $setting "*) ;;
    *) echo "xcodebuild was called without $setting" >&2; exit 1 ;;
  esac
done
while [ "$1" != "-derivedDataPath" ]; do shift; done
products="$2/Build/Products/Release-iphoneos"
mkdir -p "$products"
cp -R "$BUILT_APP" "$products/"
touch "$products/Rook.app/._x" "$products/Rook.app/.DS_Store"
mkdir -p "$products/Rook.app.dSYM/Contents/Resources/DWARF"
cp "$BUILT_SYMBOLS" "$products/Rook.app.dSYM/Contents/Resources/DWARF/Rook"
STAND_IN
printf '#!/bin/sh\n' >"$WORK/tools/xcodegen"
chmod +x "$WORK/tools/xcodebuild" "$WORK/tools/xcodegen"

PACKED="$WORK/out/new folder/Rook.ipa"
SYMBOLS="$WORK/out/new folder/Rook.dSYM.zip"
# package [BUILD_FAILS [BUILT_SYMBOLS]]
package() {
  (cd "$WORK/out" && PATH="$WORK/tools:$PATH" BUILT_APP="$WORK/built/$APP" BUILD_FAILS="${1:-}" \
    BUILT_IN="$WORK/built-in" \
    BUILT_SYMBOLS="${2:-$WORK/program.dSYM/Contents/Resources/DWARF/program}" \
    "$SCRIPTS/package-ipa.sh" "$VERSION" "new folder/Rook.ipa") >"$WORK/package.log" 2>&1
}
expect_good_files() {
  if package && [[ "$(unzip -Z1 "$PACKED" | sort)" == "$(unzip -Z1 "$GOOD_IPA" | sort)" ]] &&
    [[ "$(unzip -Z1 "$SYMBOLS" | grep -v '/$')" == "Rook.app.dSYM/Contents/Resources/DWARF/Rook" ]] &&
    unzip -p "$PACKED" "$APP/Rook" >"$WORK/packed" && [[ "$(nm -ap "$WORK/packed")" != *" OSO "* ]]; then
    echo "ok - $1"
  else
    record_failure "$1" "$(<"$WORK/package.log")"
  fi
}
expect_good_files "package-ipa.sh packs only the app without debug symbols, into a new folder"
zip -qj "$PACKED" "$IPA"
zip -qj "$SYMBOLS" "$IPA"
expect_good_files "package-ipa.sh replaces earlier files"
# builds_in NAME [SETTING...]: packs again; exactly these settings must reach the build.
builds_in() {
  local name="$1" expected=""
  shift
  [[ $# -eq 0 ]] || expected="$(printf '%s\n' "$@")"
  if package && [[ "$(<"$WORK/built-in")" == "$expected" ]]; then
    echo "ok - $name"
  else
    record_failure "$name" "$(<"$WORK/built-in") $(<"$WORK/package.log")"
  fi
}
builds_in "package-ipa.sh leaves the placeholders without values"
ROOK_GOOGLE_IOS_CLIENT_IDS="" ROOK_MICROSOFT_IOS_CLIENT_ID="" ROOK_RELAY_HOST="" \
  builds_in "package-ipa.sh leaves the placeholders for empty values"
for ids in "$GOOGLE_ID" "home=$GOOGLE_ID" "$GOOGLE_ID,$OTHER_GOOGLE_ID" \
  "my Phone-2=$GOOGLE_ID,x=$OTHER_GOOGLE_ID" "12345678901234567890=$GOOGLE_ID"; do
  ROOK_GOOGLE_IOS_CLIENT_IDS="$ids" builds_in "package-ipa.sh builds in '$ids'" \
    "GOOGLE_IOS_CLIENT_IDS=$ids"
done
ROOK_MICROSOFT_IOS_CLIENT_ID="$MICROSOFT_ID" builds_in "package-ipa.sh builds in a Microsoft ID" \
  "MICROSOFT_IOS_CLIENT_ID=$MICROSOFT_ID"
for host in relay.rook.test a.eu rook-relay.my-name.workers.dev xn--rk-fkaa.xn--p1ai example.com.eu; do
  ROOK_RELAY_HOST="$host" builds_in "package-ipa.sh builds in '$host'" "WORKER_HOST=$host"
done
# expect_no_ipa NAME LAST_LINE [PACKAGE_ARGUMENT...]: packing must fail right after printing LAST_LINE
# and leave no IPA.
expect_no_ipa() {
  local name="$1" last_line="$2"
  shift 2
  if package "$@" || [[ -e "$PACKED" || "$(tail -n 1 "$WORK/package.log")" != "$last_line" ]]; then
    record_failure "$name" "$(<"$WORK/package.log")"
  else
    echo "ok - $name"
  fi
}
expect_no_ipa "package-ipa.sh leaves no IPA after a failed build" "==> Building Rook $VERSION" fails
[[ ! -e "$SYMBOLS" ]] || record_failure "package-ipa.sh leaves no symbols after a failed build" "$SYMBOLS"
expect_no_ipa "package-ipa.sh refuses the symbols of another program" \
  "error: the debug symbols do not belong to the program" "" /bin/ls
mkdir "$WORK/broken"
cat >"$WORK/broken/zip" <<'STAND_IN'
#!/bin/sh
case "$*" in *.dSYM.zip*) echo "no symbols today"; exit 15 ;; esac
exec /usr/bin/zip "$@"
STAND_IN
chmod +x "$WORK/broken/zip"
PATH="$WORK/broken:$PATH" expect_no_ipa "package-ipa.sh leaves no IPA without its symbols" \
  "no symbols today"
(cd "$WORK/built" && replace_with_new_build -g0)
expect_no_ipa "package-ipa.sh refuses symbols without line numbers" \
  "error: the debug symbols have no line numbers"

if [[ "$FAILURES" -gt 0 ]]; then
  echo "$FAILURES checks failed" >&2
  exit 1
fi
echo "All checks passed"
