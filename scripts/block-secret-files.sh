#!/usr/bin/env bash
# Rejects file names that hold keys, signing assets or local deployment values.
# Usage: block-secret-files.sh [file...]   (no arguments: every tracked file)
set -euo pipefail
shopt -s nocasematch

if [[ $# -eq 0 ]]; then
  files=()
  while IFS= read -r -d '' file; do
    files+=("$file")
  done < <(git ls-files -z)
  set -- ${files[@]+"${files[@]}"}
fi

status=0
for file in "$@"; do
  blocked=false
  case "${file##*/}" in
    .env.example) ;;
    *.p8 | *.p12 | *.pfx | *.pem | *.key | *.mobileprovision | \
      *.xcconfig.local | wrangler.local.toml | wrangler.*.local.toml | \
      .dev.vars* | .env | .env.*)
      blocked=true
      ;;
  esac
  case "$file" in
    ios/Rook.xcodeproj/*) blocked=true ;;
  esac
  if [[ "$blocked" == true ]]; then
    echo "Blocked secret or local-only file: $file" >&2
    status=1
  fi
done
exit "$status"
