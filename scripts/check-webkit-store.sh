#!/usr/bin/env bash
# Fails when Swift code could give a web view a persistent or shared website data store.
#
# Message bodies render in web views that must keep every cookie, cache and storage entry in
# memory only. WKWebViewPool is the one place allowed to create a web view or a configuration;
# every web view it builds gets its own non-persistent store. The scan flattens each file's
# whitespace first, so a call split over two lines still matches. A bare WKWebView type name is
# fine; creating one is not.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

POOL="ios/Packages/MailRenderer/Sources/MailRenderer/WKWebViewPool.swift"

# Forbidden in every Swift file under ios/: the shared default store and any persistent store.
EVERYWHERE=(
  "the shared default data store|(WKWebsiteDataStore|websiteDataStore) *(= *)?\\. *default([^[:alnum:]_]|\$)"
  "a data store created directly|WKWebsiteDataStore *(\\. *init *)?\\("
)

# Forbidden in app and package sources other than the pool: touching a configuration or data
# store at all, and creating a web view.
OUTSIDE_POOL=(
  "a web view configuration or data store|WKWebViewConfiguration|WKWebsiteDataStore"
  "a web view created directly|WKWebView *(\\. *init *)?\\("
  "a web view created with .init|: *WKWebView *= *\\. *init"
  "a web view subclass|class +[A-Za-z0-9_]+ *: *WKWebView([^[:alnum:]_]|\$)"
  "a web view returned with .init|-> *WKWebView *[?!]? *\\{ *(return +)?\\. *init"
  "a SwiftUI web view or page|(^|[^[:alnum:]_])(WebView|WebPage) *(\\. *(init|Configuration) *)?\\("
)

violations=0

# scan FILE RULE...: prints every match of each "description|pattern" rule and counts it.
scan() {
  local file="$1"
  shift
  local flat rule description pattern matches status
  flat="$(LC_ALL=C tr '[:space:]' ' ' <"$file")"
  for rule in "$@"; do
    description="${rule%%|*}"
    pattern="${rule#*|}"
    status=0
    matches="$(LC_ALL=C grep -Eo -e "$pattern" <<<"$flat")" || status=$?
    case "$status" in
      0)
        while IFS= read -r match; do
          echo "$file: $description: $match" >&2
          violations=$((violations + 1))
        done <<<"$matches"
        ;;
      1) ;;
      *)
        echo "error: grep failed (status $status) on $file" >&2
        exit 2
        ;;
    esac
  done
}

files="$(git -c core.quotePath=false ls-files -- 'ios/*.swift')"
if [[ -z "$files" ]]; then
  echo "error: no tracked Swift files under ios/" >&2
  exit 2
fi

while IFS= read -r file; do
  [[ -f "$file" ]] || continue
  scan "$file" "${EVERYWHERE[@]}"
  case "$file" in
    "$POOL") ;;
    ios/App/* | ios/Packages/*/Sources/*) scan "$file" "${OUTSIDE_POOL[@]}" ;;
  esac
done <<<"$files"

if [[ "$violations" -gt 0 ]]; then
  echo "Web views must use a non-persistent data store created in $POOL." >&2
  exit 1
fi
echo "WebKit store checks passed"
