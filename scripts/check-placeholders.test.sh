#!/usr/bin/env bash
# Verifies that scripts/check-placeholders.sh accepts the tracked repo and fails on each rule
# violation. Uses temporary git copies so nothing in the working tree is modified.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if command -v uv >/dev/null; then
  PYTHON=(uv run --no-project --quiet --python ">=3.11" python3)
else
  PYTHON=(python3)
fi

FAILURES=0

# Build test values from parts so this test script itself satisfies check-placeholders.sh.
FAKE_GOOGLE_ID="123456""-""testclient.apps.googleusercontent.com"
FAKE_UUID="11111111""-2222-3333-4444-555555555555"

make_copy() {
  local dest="$1"
  rm -rf "$dest"
  mkdir -p "$dest/scripts" "$dest/ios/App" "$dest/worker" "$dest/docs"
  cp "$REPO_ROOT/scripts/check-placeholders.sh" "$dest/scripts/"
  cp "$REPO_ROOT/scripts/block-secret-files.sh" "$dest/scripts/"
  cp "$REPO_ROOT/ios/project.yml" "$dest/ios/"
  cp "$REPO_ROOT/ios/App/Info.plist" "$dest/ios/App/"
  cp "$REPO_ROOT/worker/wrangler.toml" "$dest/worker/"
  (
    cd "$dest"
    git init -q
    git add scripts ios worker
  )
}

expect_pass() {
  local name="$1" dir="$2" output status=0
  output="$(cd "$dir" && ./scripts/check-placeholders.sh 2>&1)" || status=$?
  if [[ "$status" -ne 0 ]]; then
    echo "not ok - $name (exit $status): $output" >&2
    FAILURES=$((FAILURES + 1))
  else
    echo "ok - $name"
  fi
}

expect_fail() {
  local name="$1" pattern="$2" dir="$3" output status=0
  output="$(cd "$dir" && ./scripts/check-placeholders.sh 2>&1)" || status=$?
  if [[ "$status" -eq 0 ]]; then
    echo "not ok - $name: expected failure, got exit 0" >&2
    FAILURES=$((FAILURES + 1))
  elif [[ "$output" != *"$pattern"* ]]; then
    echo "not ok - $name: expected '$pattern' in output, got: $output" >&2
    FAILURES=$((FAILURES + 1))
  else
    echo "ok - $name"
  fi
}

# 1. Baseline passes.
make_copy "$WORK/base"
expect_pass "baseline tracked files pass" "$WORK/base"

# 2. Real Google client ID in ios/project.yml.
make_copy "$WORK/google-id"
"${PYTHON[@]}" -c "
from pathlib import Path
p = Path('$WORK/google-id/ios/project.yml')
p.write_text(p.read_text().replace('PLACEHOLDER_GOOGLE_IOS_CLIENT_ID.apps.googleusercontent.com', '$FAKE_GOOGLE_ID'))
"
expect_fail "rejects real Google ID in project.yml" "contains a real Google client ID" "$WORK/google-id"

# 3. Real UUID in ios/project.yml.
make_copy "$WORK/ms-uuid"
"${PYTHON[@]}" -c "
from pathlib import Path
p = Path('$WORK/ms-uuid/ios/project.yml')
p.write_text(p.read_text().replace('00000000-0000-0000-0000-000000000001', '$FAKE_UUID'))
"
expect_fail "rejects non-placeholder UUID in project.yml" "contains a non-placeholder UUID" "$WORK/ms-uuid"

# 4. Real WORKER_HOST in ios/project.yml.
make_copy "$WORK/worker-host"
"${PYTHON[@]}" -c "
from pathlib import Path
p = Path('$WORK/worker-host/ios/project.yml')
p.write_text(p.read_text().replace('relay.example.com', 'real-relay.rook.test'))
"
expect_fail "rejects non-placeholder WORKER_HOST in project.yml" "must be an example.com placeholder host" "$WORK/worker-host"

# 5. Forbidden WORKER_BASE_URL in ios/project.yml.
make_copy "$WORK/worker-base-url-yml"
"${PYTHON[@]}" -c "
from pathlib import Path
p = Path('$WORK/worker-base-url-yml/ios/project.yml')
p.write_text(p.read_text().replace('WORKER_HOST: \"\$(WORKER_HOST)\"', 'WORKER_HOST: \"\$(WORKER_HOST)\"\n        WORKER_BASE_URL: \"https://\$(WORKER_HOST)\"'))
"
expect_fail "rejects WORKER_BASE_URL in project.yml" "must not be set in the tracked file" "$WORK/worker-base-url-yml"

# 6. Forbidden WORKER_BASE_URL in ios/App/Info.plist.
make_copy "$WORK/worker-base-url-plist"
"${PYTHON[@]}" -c "
from pathlib import Path
p = Path('$WORK/worker-base-url-plist/ios/App/Info.plist')
p.write_text(p.read_text().replace('<key>WORKER_HOST</key>', '<key>WORKER_BASE_URL</key>\n\t<string>https://\$(WORKER_HOST)</string>\n\t<key>WORKER_HOST</key>'))
"
expect_fail "rejects WORKER_BASE_URL in Info.plist" "must not be set in the tracked file" "$WORK/worker-base-url-plist"

# 7. Missing required WORKER_HOST in Info.plist.
make_copy "$WORK/missing-worker-host"
"${PYTHON[@]}" -c "
from pathlib import Path
p = Path('$WORK/missing-worker-host/ios/App/Info.plist')
p.write_text(p.read_text().replace('\t<key>WORKER_HOST</key>\n\t<string>\$(WORKER_HOST)</string>\n', ''))
"
expect_fail "rejects missing WORKER_HOST in Info.plist" "missing WORKER_HOST" "$WORK/missing-worker-host"

# 8. Unexpected URL scheme in Info.plist.
make_copy "$WORK/bad-scheme"
"${PYTHON[@]}" -c "
from pathlib import Path
p = Path('$WORK/bad-scheme/ios/App/Info.plist')
p.write_text(p.read_text().replace('<string>rook</string>', '<string>com.evil.scheme</string>'))
"
expect_fail "rejects unexpected URL scheme in Info.plist" "unexpected URL scheme" "$WORK/bad-scheme"

# 9. Real host in worker/wrangler.toml.
make_copy "$WORK/wrangler-host"
"${PYTHON[@]}" -c "
from pathlib import Path
p = Path('$WORK/wrangler-host/worker/wrangler.toml')
p.write_text(p.read_text().replace('https://relay.example.com', 'https://real-relay.rook.test'))
"
expect_fail "rejects real host in wrangler.toml" "contains a non-placeholder host" "$WORK/wrangler-host"

# 10. Forbidden secret key in worker/wrangler.toml.
make_copy "$WORK/wrangler-secret"
"${PYTHON[@]}" -c "
from pathlib import Path
p = Path('$WORK/wrangler-secret/worker/wrangler.toml')
p.write_text(p.read_text() + '\nENROLL_SECRET = \"not-allowed\"\n')
"
expect_fail "rejects ENROLL_SECRET in wrangler.toml" "must not be in the tracked file" "$WORK/wrangler-secret"

# 11. Entitlements file present.
make_copy "$WORK/entitlements"
mkdir -p "$WORK/entitlements/ios/App/Entitlements"
touch "$WORK/entitlements/ios/App/Entitlements/Rook.entitlements"
expect_fail "rejects Rook.entitlements file" "must not exist" "$WORK/entitlements"

# 12. Real Google ID in a tracked markdown doc.
make_copy "$WORK/doc-leak"
printf 'Leak: %s\n' "$FAKE_GOOGLE_ID" > "$WORK/doc-leak/docs/sample.md"
(cd "$WORK/doc-leak" && git add docs/sample.md)
expect_fail "rejects real Google ID in tracked doc" "contains a real Google client ID" "$WORK/doc-leak"

if [[ "$FAILURES" -gt 0 ]]; then
  echo "$FAILURES check(s) failed" >&2
  exit 1
fi
echo "All check-placeholders tests passed"
