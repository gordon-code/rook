#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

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

run_mailcore_tests() {
  local filter_arg=("$@")
  echo "==> Running MailCore swift test"
  swift test --package-path "$REPO_ROOT/ios/Packages/MailCore" ${filter_arg[@]+"${filter_arg[@]}"}
}

run_package_tests() {
  local pkg="$1"
  local sim_udid="$2"
  shift 2
  local pkg_dir="$REPO_ROOT/ios/Packages/$pkg"
  if [[ ! -d "$pkg_dir" ]]; then
    echo "error: package not found at $pkg_dir" >&2
    exit 1
  fi
  echo "==> Running xcodebuild test for package: $pkg (simulator $sim_udid)"
  (
    cd "$pkg_dir"
    xcodebuild test \
      -scheme "$pkg" \
      -destination "id=$sim_udid" \
      CODE_SIGNING_ALLOWED=NO \
      "$@"
  )
}

run_ui_tests() {
  local sim_udid="$1"
  shift
  local args=("$@")
  if [[ ${#args[@]} -eq 0 ]]; then
    args=("-only-testing:RookUITests")
  fi
  echo "==> Generating Xcode project and running RookUITests (simulator $sim_udid)"
  xcodegen generate --spec "$REPO_ROOT/ios/project.yml"
  xcodebuild test \
    -project "$REPO_ROOT/ios/Rook.xcodeproj" \
    -scheme Rook \
    -destination "id=$sim_udid" \
    CODE_SIGNING_ALLOWED=NO \
    "${args[@]}"
}

SIM_UDID="$(resolve_simulator_udid)"

if [[ $# -ge 1 ]]; then
  TARGET="$1"
  shift
  if [[ "$TARGET" == "UITests" ]]; then
    run_ui_tests "$SIM_UDID" "$@"
  elif [[ "$TARGET" == "MailCore" ]]; then
    filter_args=()
    for arg in "$@"; do
      if [[ "$arg" == -only-testing:* ]]; then
        selector="${arg#-only-testing:}"
        # Strip leading target name if present (Target/Class/method -> Class/method)
        selector="${selector#*/}"
        selector="${selector//\//.}"
        filter_args+=("--filter" "$selector")
      else
        filter_args+=("$arg")
      fi
    done
    run_mailcore_tests ${filter_args[@]+"${filter_args[@]}"}
  else
    run_package_tests "$TARGET" "$SIM_UDID" "$@"
  fi
  exit 0
fi

echo "==> Generating Xcode project"
xcodegen generate --spec "$REPO_ROOT/ios/project.yml"

echo "==> Building Rook app for iOS Simulator ($SIM_UDID)"
xcodebuild \
  -project "$REPO_ROOT/ios/Rook.xcodeproj" \
  -scheme Rook \
  -destination "id=$SIM_UDID" \
  CODE_SIGNING_ALLOWED=NO \
  build

if [[ -f "$REPO_ROOT/ios/Packages/MailCore/Package.swift" ]]; then
  run_mailcore_tests
fi

if [[ -d "$REPO_ROOT/ios/Packages" ]]; then
  for pkg_dir in "$REPO_ROOT/ios/Packages"/*; do
    [[ -d "$pkg_dir" ]] || continue
    pkg_name="$(basename "$pkg_dir")"
    [[ "$pkg_name" == "MailCore" ]] && continue
    if [[ -d "$pkg_dir/Tests" ]]; then
      run_package_tests "$pkg_name" "$SIM_UDID"
    fi
  done
fi

if [[ -f "$REPO_ROOT/ios/UITests/RookUITests.swift" ]]; then
  run_ui_tests "$SIM_UDID"
fi

echo "==> iOS verification completed successfully"
