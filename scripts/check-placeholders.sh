#!/usr/bin/env bash
# Fails when tracked configuration holds a real deployment value instead of a placeholder.
# Needs Ruby (YAML) and Python 3.11+ (TOML, plist); uses only their standard libraries.
#
# Rules apply wherever a key appears, so adding or removing unrelated keys needs no change
# here. Keys in the REQUIRED_* lists must also be present.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

project_yml="ios/project.yml"
wrangler_toml="worker/wrangler.toml"
info_plist="ios/App/Info.plist"
entitlements="ios/App/Entitlements/Rook.entitlements"

if command -v uv >/dev/null; then
  python=(uv run --no-project --quiet --python ">=3.11" python3)
else
  python=(python3)
fi

project_json="$(ruby -ryaml -rjson -e 'puts JSON.generate(YAML.safe_load(File.read(ARGV[0])))' "$project_yml")"

PROJECT_JSON="$project_json" "${python[@]}" - \
  "$project_yml" "$wrangler_toml" "$info_plist" "$entitlements" <<'PYTHON'
import json
import os
import plistlib
import re
import subprocess
import sys
import tomllib
from pathlib import Path

project_path, wrangler_path, info_path, entitlements_path = sys.argv[1:]

HOSTS = {"dev-relay.example.com", "relay.example.com"}
URL_HOSTS = HOSTS | {"api.push.apple.com"}
UUIDS = {f"00000000-0000-0000-0000-00000000000{n}" for n in range(3)}
# Microsoft's shared tenant for personal accounts; the same for every app.
PUBLIC_UUIDS = {"9188040d-6c67-4c5b-b112-36a304b66dad"}
URL_SCHEMES = {"com.rookmail.rook", "rook"}

PLACEHOLDERS = {
    "GOOGLE_IOS_CLIENT_IDS": "PLACEHOLDER_GOOGLE_IOS_CLIENT_ID.apps.googleusercontent.com",
    "GOOGLE_WORKER_CLIENT_ID": "PLACEHOLDER_GOOGLE_WORKER_CLIENT_ID.apps.googleusercontent.com",
    "MICROSOFT_IOS_CLIENT_ID": "00000000-0000-0000-0000-000000000001",
    "MICROSOFT_WORKER_CLIENT_ID": "00000000-0000-0000-0000-000000000002",
    # The Bark app's published push identifiers and Apple's production host. They are public
    # and the same for every deployment, so they are required as they are.
    "APNS_HOST": "https://api.push.apple.com",
    "APNS_KEY_ID": "LH4T9V5U4R",
    "APNS_TEAM_ID": "5U8LBRXG3A",
    "APNS_BUNDLE_ID": "me.fin.bark",
}
GOOGLE_CLOUD_KEYS = {"PUBSUB_PUSH_SA_EMAIL", "PUBSUB_SUBSCRIPTION_NAME", "GMAIL_PUBSUB_TOPIC"}

IOS_IDS = [key for key in PLACEHOLDERS if not key.startswith("APNS_")]
REQUIRED_IOS = [*IOS_IDS, "WORKER_HOST"]
REQUIRED_WORKER = [
    "GOOGLE_WORKER_CLIENT_ID",
    "MICROSOFT_WORKER_CLIENT_ID",
    "WORKER_BASE_URL",
    "APNS_HOST",
    "APNS_KEY_ID",
    "APNS_TEAM_ID",
    "APNS_BUNDLE_ID",
]

FORBIDDEN_IOS = {
    "configFiles",
    "include",
    "DEVELOPMENT_TEAM",
    "DevelopmentTeam",
    "entitlements",
    "PROVISIONING_PROFILE",
    "PROVISIONING_PROFILE_SPECIFIER",
    "WORKER_BASE_URL",
}
FORBIDDEN_WORKER = re.compile(
    r"^(account_id|zone_id|zone_name|routes?|custom_domain|APNS_AUTH_KEY|ENROLL_SECRET"
    r"|TOKEN_ENCRYPTION_KEY_V\d+|WEBHOOK_LOOKUP_HMAC_KEY|(GOOGLE|MICROSOFT)_WORKER_CLIENT_SECRET)$"
)

UUID = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.IGNORECASE)
GOOGLE_CLIENT = re.compile(r"\b\d{6,}-[a-z0-9]+(?=\.apps\.googleusercontent\.com)|(?<=apps\.)\d{6,}-")
HEX_ID = re.compile(r"^[0-9a-f]{32}$", re.IGNORECASE)
BARE_HOST = re.compile(r"^(?!com\.rookmail\.)[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$", re.IGNORECASE)
TEAM_PREFIX = re.compile(r"^[A-Z0-9]{10}\.")
URL_HOST = re.compile(r"https?://([^/\s\"']+)")

errors: list[str] = []


def walk(node, path=()):
    """Yields (path, key, scalar) for every scalar, using the nearest mapping key."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield from walk(value, (*path, str(key)))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk(value, (*path, index))
    else:
        key = next((part for part in reversed(path) if isinstance(part, str)), "")
        yield path, re.sub(r"\[.*\]$", "", key), node


def all_keys(node, path=()):
    if isinstance(node, dict):
        for key, value in node.items():
            yield (*path, str(key)), re.sub(r"\[.*\]$", "", str(key)), value
            yield from all_keys(value, (*path, str(key)))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from all_keys(value, (*path, index))


def check_common(source, data):
    def fail(path, message):
        errors.append(f"{source}: {'.'.join(map(str, path))}: {message}")

    for path, key, value in walk(data):
        text = str(value)
        if key in PLACEHOLDERS:
            # The APNS_ values reach the Worker as written, so a variable would not be expanded.
            allowed = {PLACEHOLDERS[key]}
            if not key.startswith("APNS_"):
                allowed.add(f"$({key})")
            if text not in allowed:
                fail(path, "must stay on its placeholder")
        if key == "WORKER_HOST" and text not in HOSTS | {"$(WORKER_HOST)"}:
            fail(path, "must be an example.com placeholder host")
        if key in GOOGLE_CLOUD_KEYS and "placeholder-project" not in text:
            fail(path, "must use placeholder-project")
        if key == "CFBundleURLSchemes" and text not in URL_SCHEMES:
            fail(path, "unexpected URL scheme")
        if any(match.lower() not in UUIDS for match in UUID.findall(text)):
            fail(path, "contains a non-placeholder UUID")
        if GOOGLE_CLIENT.search(text):
            fail(path, "contains a real Google client ID")
        if TEAM_PREFIX.match(text):
            fail(path, "starts with an Apple team ID")
        if path[0] != "packages":
            for host in URL_HOST.findall(text):
                if host != "$(WORKER_HOST)" and host not in URL_HOSTS:
                    fail(path, "contains a non-placeholder host")


def require(source, data, keys):
    present = {key for _, key, _ in all_keys(data)}
    for key in keys:
        if key not in present:
            errors.append(f"{source}: missing {key}")


project = json.loads(os.environ["PROJECT_JSON"])
check_common(project_path, project)
require(f"{project_path} settings", project.get("settings", {}), REQUIRED_IOS)
if project.get("options", {}).get("bundleIdPrefix") != "com.rookmail":
    errors.append(f"{project_path}: options.bundleIdPrefix must be com.rookmail")
for path, key, value in all_keys(project):
    where = f"{project_path}: {'.'.join(map(str, path))}"
    if key in FORBIDDEN_IOS:
        errors.append(f"{where}: must not be set in the tracked file")
    if key == "CODE_SIGN_IDENTITY" and value:
        errors.append(f"{where}: must not name a signing identity")
    if key == "PRODUCT_BUNDLE_IDENTIFIER" and not str(value).startswith("com.rookmail."):
        errors.append(f"{where}: must start with com.rookmail.")

with open(info_path, "rb") as handle:
    info = plistlib.load(handle)
check_common(info_path, info)
require(info_path, info, REQUIRED_IOS)
for path, key, value in walk(info):
    if key in FORBIDDEN_IOS:
        errors.append(f"{info_path}: {'.'.join(map(str, path))}: must not be set in the tracked file")
    if key in REQUIRED_IOS and value != f"$({key})":
        errors.append(f"{info_path}: {'.'.join(map(str, path))}: must be $({key})")

if Path(entitlements_path).exists():
    errors.append(f"{entitlements_path}: must not exist")

with open(wrangler_path, "rb") as handle:
    wrangler = tomllib.load(handle)
check_common(wrangler_path, wrangler)
for path, key, value in walk(wrangler):
    # A bundle ID, although it reads like a hostname.
    if key == "APNS_BUNDLE_ID" and value == PLACEHOLDERS[key]:
        continue
    if isinstance(value, str) and (HEX_ID.match(value) or BARE_HOST.match(value)) and value not in HOSTS:
        errors.append(f"{wrangler_path}: {'.'.join(map(str, path))}: looks like a real ID or hostname")
for path, key, value in all_keys(wrangler):
    where = f"{wrangler_path}: {'.'.join(map(str, path))}"
    if FORBIDDEN_WORKER.match(key):
        errors.append(f"{where}: must not be in the tracked file")
    if key == "database_id" and value not in UUIDS:
        errors.append(f"{where}: must be a placeholder UUID")
scopes = {"top level": wrangler, **{f"env.{k}": v for k, v in wrangler.get("env", {}).items()}}
for name, scope in scopes.items():
    # Invocation logs and traces record request URLs, and Bark's carry the key and push token.
    if name == "top level" or "observability" in scope:
        observability = scope.get("observability", {})
        if observability.get("logs", {}).get("invocation_logs") is not False:
            errors.append(f"{wrangler_path} {name}: observability.logs.invocation_logs must be false")
        if "traces" in observability:
            errors.append(f"{wrangler_path} {name}: observability.traces must not be set")
    require(f"{wrangler_path} {name}", scope.get("vars", {}), REQUIRED_WORKER)
    for database in scope.get("d1_databases", []) or [{}]:
        if "database_id" not in database:
            errors.append(f"{wrangler_path} {name}: missing d1_databases database_id")

# Comments and other files are read as plain text.
CONFIG_OR_DOC = re.compile(r"(\.(md|toml|ya?ml|jsonc?|plist|entitlements|xcconfig)$)")
tracked = subprocess.run(
    ["git", "ls-files", "-z"], check=True, capture_output=True, text=True
).stdout.split("\0")
for name in filter(None, tracked):
    path = Path(name)
    if not path.is_file():
        continue
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError:
        continue
    for number, line in enumerate(lines, 1):
        if GOOGLE_CLIENT.search(line):
            errors.append(f"{name}:{number}: contains a real Google client ID")
        if CONFIG_OR_DOC.search(name) and any(
            match.lower() not in UUIDS | PUBLIC_UUIDS for match in UUID.findall(line)
        ):
            errors.append(f"{name}:{number}: contains a non-placeholder UUID")
        if name == wrangler_path and any(host not in URL_HOSTS for host in URL_HOST.findall(line)):
            errors.append(f"{name}:{number}: contains a non-placeholder host")

if errors:
    print("Tracked configuration holds non-placeholder values:", file=sys.stderr)
    for error in dict.fromkeys(errors):
        print(f"  {error}", file=sys.stderr)
    print("Keep real values in ios/Local.xcconfig.local or worker/wrangler.local.toml.", file=sys.stderr)
    sys.exit(1)
PYTHON

./scripts/block-secret-files.sh
echo "Placeholder checks passed"
