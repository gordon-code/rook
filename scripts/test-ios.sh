#!/usr/bin/env bash
# Builds the Rook scheme once and runs the package and UI tests from that build.
#
# Usage:
#   test-ios.sh                          build once, then run unit tests, then UI tests
#   test-ios.sh --unit-only              run every test except RookUITests
#   test-ios.sh --ui-only                run RookUITests
#   test-ios.sh <Package> [-only-testing:<Package>Tests[/Class[/test]]]...
#   test-ios.sh UITests [-only-testing:RookUITests[/Class[/test]]]...
#
# Environment:
#   SIM_UDID           Simulator to use. Otherwise the newest iOS 18+ iPhone is picked. Parallel
#                      worktrees must each set a different one. A Simulator this script had to
#                      boot is shut down on exit; one that was already booted is left running.
#   SPM_CACHE_PATH     Directory for cloned Swift packages (-clonedSourcePackagesDirPath).
#   DERIVED_DATA_PATH  Directory for build products (-derivedDataPath).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PROJECT_SPEC="$REPO_ROOT/ios/project.yml"
PACKAGES_DIR="$REPO_ROOT/ios/Packages"
UI_SUITE="RookUITests"

# Prints the name of every package that has a test target, one per line.
list_packages() {
  local dir
  for dir in "$PACKAGES_DIR"/*/; do
    dir="${dir%/}"
    if [[ -d "$dir/Tests/$(basename "$dir")Tests" ]]; then
      basename "$dir"
    fi
  done
}

usage() {
  {
    echo "usage: scripts/test-ios.sh [--unit-only | --ui-only]"
    echo "       scripts/test-ios.sh <Package> [-only-testing:<Package>Tests[/...]]..."
    echo "       scripts/test-ios.sh UITests [-only-testing:${UI_SUITE}[/...]]..."
    echo "packages: $(list_packages | tr '\n' ' ')"
  } >&2
  exit 1
}

fail() {
  echo "error: $*" >&2
  exit 1
}

# Every test target under ios/Packages must be listed in the scheme, or its tests would be
# skipped without any sign of it.
check_scheme_covers_test_targets() {
  local dir package target
  for dir in "$PACKAGES_DIR"/*/Tests/*/; do
    [[ -d "$dir" ]] || continue
    dir="${dir%/}"
    target="$(basename "$dir")"
    package="$(basename "$(dirname "$(dirname "$dir")")")"
    if ! grep -Eq "^[[:space:]]*-[[:space:]]+package:[[:space:]]+${package}/${target}[[:space:]]*\$" \
      "$PROJECT_SPEC"; then
      fail "ios/project.yml schemes.Rook.test.targets lacks '- package: ${package}/${target}'"
    fi
  done
}

# The workspace resolves packages from one Package.resolved, so every package must agree with
# the one that pins the most (MailUI).
check_package_pins_agree() {
  [[ -f "$PACKAGES_DIR/MailUI/Package.resolved" ]] ||
    fail "ios/Packages/MailUI/Package.resolved is missing"
  /usr/bin/python3 - "$PACKAGES_DIR" <<'PYTHON' || exit 1
import glob
import json
import os
import sys

packages_dir = sys.argv[1]


def load(path):
    with open(path) as handle:
        data = json.load(handle)
    if "pins" not in data:
        print(f"error: {path} has no pins list", file=sys.stderr)
        sys.exit(1)
    return {
        pin["identity"]: (
            pin.get("location"),
            pin["state"].get("revision"),
            pin["state"].get("version"),
        )
        for pin in data["pins"]
    }


reference = load(os.path.join(packages_dir, "MailUI", "Package.resolved"))
bad = False
for path in sorted(glob.glob(os.path.join(packages_dir, "*", "Package.resolved"))):
    name = os.path.relpath(path, os.path.dirname(os.path.dirname(packages_dir)))
    for identity, pin in load(path).items():
        if identity not in reference:
            print(f"error: {name} pins {identity}, which MailUI does not", file=sys.stderr)
            bad = True
        elif pin != reference[identity]:
            print(f"error: {name} pins {identity} differently from MailUI", file=sys.stderr)
            bad = True
sys.exit(1 if bad else 0)
PYTHON
}

resolve_simulator_udid() {
  local udid
  udid="$(
    xcrun simctl list devices available -j | /usr/bin/python3 -c '
import json, re, sys
data = json.load(sys.stdin)
candidates = []
for runtime, devices in data.get("devices", {}).items():
    m = re.search(r"iOS-(\d+)-(\d+)", runtime)
    if not m:
        continue
    major = int(m.group(1))
    minor = int(m.group(2))
    if major < 18:
        continue
    for d in devices:
        if d.get("isAvailable") and "iPhone" in d.get("name", ""):
            candidates.append(((major, minor), d.get("name", ""), d["udid"]))
candidates.sort(key=lambda x: (-x[0][0], -x[0][1], x[1]))
if candidates:
    print(candidates[0][2])
'
  )"

  if [[ -z "$udid" ]]; then
    echo "error: no available iOS 18+ iPhone Simulator found." >&2
    echo "Install an iOS Simulator runtime with: xcodebuild -downloadPlatform iOS" >&2
    exit 1
  fi
  echo "$udid"
}

# xcodebuild ACTION [ARG...]: one place for the flags every invocation shares.
xcode() {
  local action="$1"
  shift
  local extra=()
  if [[ -n "${DERIVED_DATA_PATH:-}" ]]; then
    extra+=(-derivedDataPath "$DERIVED_DATA_PATH")
  fi
  if [[ -n "${SPM_CACHE_PATH:-}" ]]; then
    extra+=(-clonedSourcePackagesDirPath "$SPM_CACHE_PATH")
  fi
  xcodebuild "$action" \
    -project "$REPO_ROOT/ios/Rook.xcodeproj" \
    -scheme Rook \
    -destination "id=$SIM_UDID" \
    -disableAutomaticPackageResolution \
    ${extra[@]+"${extra[@]}"} \
    CODE_SIGNING_ALLOWED=NO \
    "$@"
}

# Waits until the Simulator has finished booting. The limit is generous, because a first boot on
# GitHub's Macs takes minutes.
wait_for_simulator() {
  echo "==> Waiting for Simulator $SIM_UDID"
  /usr/bin/perl -e 'alarm shift; exec @ARGV' 600 xcrun simctl bootstatus "$SIM_UDID" -b ||
    fail "Simulator $SIM_UDID did not finish booting"
}

SHUTDOWN_ON_EXIT=0
cleanup() {
  local status=$?
  if [[ "$SHUTDOWN_ON_EXIT" -eq 1 ]]; then
    xcrun simctl shutdown "$SIM_UDID" >/dev/null 2>&1 || true
  fi
  exit "$status"
}

# ---- Arguments: validated before any Simulator or Xcode work ----

MODE="all"
SUITE=""
SELECTORS=()

if [[ $# -ge 1 ]]; then
  case "$1" in
    --unit-only)
      [[ $# -eq 1 ]] || usage
      MODE="unit"
      ;;
    --ui-only)
      [[ $# -eq 1 ]] || usage
      MODE="suite"
      SUITE="$UI_SUITE"
      ;;
    UITests)
      MODE="suite"
      SUITE="$UI_SUITE"
      shift
      SELECTORS=("$@")
      ;;
    -*)
      usage
      ;;
    *)
      package="$1"
      [[ "$package" =~ ^[A-Za-z0-9_-]+$ ]] || fail "invalid package name '$package'"
      [[ -d "$PACKAGES_DIR/$package/Tests/${package}Tests" ]] || {
        echo "error: unknown package '$package'" >&2
        usage
      }
      MODE="suite"
      SUITE="${package}Tests"
      shift
      SELECTORS=("$@")
      ;;
  esac
fi

for selector in ${SELECTORS[@]+"${SELECTORS[@]}"}; do
  case "$selector" in
    "-only-testing:$SUITE" | "-only-testing:$SUITE/"*) ;;
    *) fail "'$selector' is not a -only-testing selector for $SUITE" ;;
  esac
done
if [[ "$MODE" == "suite" && ${#SELECTORS[@]} -eq 0 ]]; then
  SELECTORS=("-only-testing:$SUITE")
fi

check_scheme_covers_test_targets
check_package_pins_agree

# ---- Simulator ----

if [[ -z "${SIM_UDID:-}" ]]; then
  SIM_UDID="$(resolve_simulator_udid)"
fi
# simctl also accepts "booted" and "all", which could shut down another worktree's Simulator.
[[ "$SIM_UDID" =~ ^[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}$ ]] ||
  fail "SIM_UDID must be a Simulator UDID in capitals, as 'xcrun simctl list devices' prints it"
booted_devices="$(xcrun simctl list devices booted)"
if [[ "$booted_devices" != *"$SIM_UDID"* ]]; then
  SHUTDOWN_ON_EXIT=1
fi
trap cleanup EXIT
# Booting now overlaps the boot with the build, so less of it is left when the first test starts.
if [[ "$SHUTDOWN_ON_EXIT" -eq 1 ]]; then
  xcrun simctl boot "$SIM_UDID"
fi

# ---- Project ----

echo "==> Generating Xcode project"
xcodegen generate --spec "$PROJECT_SPEC"
swiftpm_dir="$REPO_ROOT/ios/Rook.xcodeproj/project.xcworkspace/xcshareddata/swiftpm"
mkdir -p "$swiftpm_dir"
cp "$PACKAGES_DIR/MailUI/Package.resolved" "$swiftpm_dir/Package.resolved"

# ---- Tests ----

echo "==> Building"
xcode build-for-testing
wait_for_simulator

echo "==> Running tests on Simulator $SIM_UDID"
case "$MODE" in
  all)
    xcode test-without-building -skip-testing:"$UI_SUITE"
    xcode test-without-building -only-testing:"$UI_SUITE"
    ;;
  unit)
    xcode test-without-building -skip-testing:"$UI_SUITE"
    ;;
  suite)
    xcode test-without-building "${SELECTORS[@]}"
    ;;
esac

echo "==> iOS verification completed successfully"
