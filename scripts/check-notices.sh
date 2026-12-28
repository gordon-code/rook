#!/usr/bin/env bash
# Fails when a Swift package the app ships has no section in the third-party notices.
#
# Every package identity in ios/Packages/*/Package.resolved needs a "== <identity>" heading,
# in any case, with more than a link below it. Copy the text from the pinned revision's licence
# file, with each paragraph on one line so that it wraps on a phone. Add a section for any code
# by others that the package carries in its own sources; this script can't see that.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if command -v uv >/dev/null; then
  python=(uv run --no-project --quiet --python ">=3.11" python3)
else
  python=(python3)
fi

"${python[@]}" - <<'PYTHON'
import json
import sys
from pathlib import Path

NOTICES = Path("ios/App/Resources/ThirdPartyNotices.txt")

# Read the way the app's licence screen reads it: a heading is a paragraph of its own, and
# Windows line endings are not converted, so they fail here as they would there.
sections: dict[str, bool] = {}
heading = None
for paragraph in NOTICES.read_bytes().decode("utf-8").strip("\n").split("\n\n"):
    if paragraph.startswith("== ") and "\n" not in paragraph:
        heading = paragraph.removeprefix("== ").lower()
        sections[heading] = False
    elif "\n== " in f"\n{paragraph}":
        sys.exit(f"error: {NOTICES}: put exactly one blank line around the heading in {paragraph[:80]!r}")
    elif heading is not None and paragraph.strip() and not paragraph.strip().startswith("https://"):
        sections[heading] = True

resolved = sorted(Path("ios/Packages").glob("*/Package.resolved"))
if not resolved:
    sys.exit("error: no Package.resolved under ios/Packages")

missing = [
    f"{path}: {pin['identity']}"
    for path in resolved
    for pin in json.loads(path.read_text(encoding="utf-8"))["pins"]
    if not sections.get(pin["identity"].lower())
]
if missing:
    print(f"{NOTICES} has no licence text for:", file=sys.stderr)
    for entry in missing:
        print(f"  {entry}", file=sys.stderr)
    sys.exit(1)
PYTHON

echo "Third-party notice checks passed"
