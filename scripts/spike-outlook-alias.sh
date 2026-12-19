#!/usr/bin/env bash
set -euo pipefail

# Non-blocking verification spike for personal Outlook.com alias discovery and Graph sendMail behavior.
# Usage:
#   GRAPH_ACCESS_TOKEN="<oauth_access_token>" \
#   TEST_TO_EMAIL="recipient@example.com" \
#   ./scripts/spike-outlook-alias.sh [--send-alias <alias_email>]

if [[ -z "${GRAPH_ACCESS_TOKEN:-}" ]]; then
  echo "error: GRAPH_ACCESS_TOKEN env var is required (Mail.Read Mail.Send User.Read)." >&2
  exit 1
fi

SEND_ALIAS=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --send-alias)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "error: --send-alias requires a non-empty email address argument." >&2
        echo "Usage: GRAPH_ACCESS_TOKEN=\"...\" TEST_TO_EMAIL=\"...\" $0 [--send-alias <alias_email>]" >&2
        exit 1
      fi
      SEND_ALIAS="$2"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

echo "==> 1. Fetching /v1.0/me"
curl -sS -H "Authorization: Bearer $GRAPH_ACCESS_TOKEN" \
  "https://graph.microsoft.com/v1.0/me?\$select=id,mail,userPrincipalName,displayName"
echo ""

echo "==> 2. Fetching /beta/me/profile/emails (best-effort alias discovery)"
curl -sS -w "\nHTTP_STATUS:%{http_code}\n" \
  -H "Authorization: Bearer $GRAPH_ACCESS_TOKEN" \
  "https://graph.microsoft.com/beta/me/profile/emails"
echo ""

if [[ -n "$SEND_ALIAS" ]]; then
  if [[ -z "${TEST_TO_EMAIL:-}" ]]; then
    echo "error: TEST_TO_EMAIL is required when --send-alias is set." >&2
    exit 1
  fi
  echo "==> 3. Testing /v1.0/me/sendMail with from=$SEND_ALIAS"
  payload="$(/usr/bin/python3 -c '
import json, os, sys
print(json.dumps({
  "message": {
    "subject": "Rook Outlook.com Alias Spike",
    "body": {"contentType": "Text", "content": "Testing alias From preservation on personal Outlook.com."},
    "from": {"emailAddress": {"address": sys.argv[1]}},
    "toRecipients": [{"emailAddress": {"address": sys.argv[2]}}],
  },
  "saveToSentItems": False,
}))
' "$SEND_ALIAS" "$TEST_TO_EMAIL")"

  curl -sS -w "\nHTTP_STATUS:%{http_code}\n" \
    -X POST \
    -H "Authorization: Bearer $GRAPH_ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "$payload" \
    "https://graph.microsoft.com/v1.0/me/sendMail"
  echo ""
  echo "Check the received message headers at $TEST_TO_EMAIL to verify whether From: preserved $SEND_ALIAS or was rewritten to the primary address."
fi
