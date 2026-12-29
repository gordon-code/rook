#!/usr/bin/env bash
# Rejects file names that hold keys, signing assets or local deployment values.
# Usage: block-secret-files.sh [file...]   (no arguments: every tracked file)
set -euo pipefail
shopt -s nocasematch

if [[ $# -eq 0 ]]; then
  tracked="$(git -c core.quotePath=false ls-files)"
  while IFS= read -r file; do
    set -- "$@" "$file"
  done <<<"$tracked"
fi

status=0
for file in "$@"; do
  blocked=false
  case "${file##*/}" in
    .env.example) ;;
    *.p8* | *.p12* | *.pfx | *.pem | *.key | *.mobileprovision | *.ipa | *.dSYM* | \
      *.xcconfig | *.xcconfig.* | client_secret* | client_*.plist | \
      GoogleService-Info.plist | ExportOptions*.plist | \
      .dev.vars* | .env | .env.* | .envrc)
      blocked=true
      ;;
  esac
  case "$file" in
    ios/Rook.xcodeproj/* | *.dSYM/*) blocked=true ;;
    worker/wrangler.toml) ;;
    wrangler*.toml | wrangler*.json* | */wrangler*.toml | */wrangler*.json*) blocked=true ;;
  esac
  if [[ "$blocked" == true ]]; then
    echo "Blocked secret or local-only file: $file" >&2
    status=1
  fi
done
exit "$status"
