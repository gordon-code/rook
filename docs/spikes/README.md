# Pre-TestFlight Platform Verification Spikes

These verification spikes validate external platform behaviors that cannot be fully simulated locally. Complete them before shipping TestFlight builds.

## 1. Deployed Cloudflare Worker → APNs HTTP/2 Egress (`fetch()` & `UserRelayDO.alarm()`)

Local `workerd` / `wrangler dev` lacks an HTTP/2 client (`cloudflare/workerd#4841`), so APNs HTTP/2 transport **must** be verified on a deployed Cloudflare Worker before TestFlight.

### Procedure

1. Provision `dev` Worker secrets (`APNS_AUTH_KEY`, `TOKEN_ENCRYPTION_KEY_V1`, `WEBHOOK_LOOKUP_HMAC_KEY`, `GOOGLE_WORKER_CLIENT_SECRET`, `MICROSOFT_WORKER_CLIENT_SECRET`) and deploy:
   ```bash
   npx --prefix worker wrangler deploy -c worker/wrangler.local.toml --env dev
   ```
2. **Verify `fetch()` path**: Enroll a physical iOS device running a `Debug` build (`APS_ENVIRONMENT = development`, `APNS_HOST = https://api.sandbox.push.apple.com`), enable Immediate Push Badges, and verify `PUT /v1/devices/me/apns-token` triggers an immediate APNs `200` response and updates the app icon badge.
3. **Verify `UserRelayDO.alarm()` path**: Send a test email to the enrolled account while the app is force-quit, allow the Worker webhook + `UserRelayDO.alarm()` debounce/renewal path to fire, and confirm `api.sandbox.push.apple.com` returns `200` (check `npx --prefix worker wrangler tail -c worker/wrangler.local.toml --env dev` for zero HTTP/2 protocol or header errors).
4. Repeat on `--env prod` (`https://api.push.apple.com`) with a TestFlight (`Release`) build before external distribution.

## 2. Physical Device iOS 18+ Badge-Only Push & Foreground `"a"` Routing

1. **Force-quit badge update**: With the app terminated on a physical iOS 18+ device, send an email to an enrolled account and verify the SpringBoard app icon badge updates without showing a visible banner/sound (`{"aps":{"badge":N},"a":"<accountHash>"}`).
2. **Foreground `"a"` routing**: With the app in the foreground, send an email and verify `UNUserNotificationCenterDelegate.userNotificationCenter(_:willPresent:)` and/or `UIApplicationDelegate.application(_:didReceiveRemoteNotification:fetchCompletionHandler:)` receives the `"a"` account hash and triggers an immediate delta sync for that account without duplicating UI alerts.

## 3. Personal Outlook.com Alias Discovery & `sendMail` Behavior

Personal Outlook.com accounts sometimes expose secondary aliases via `/beta/me/profile/emails`, and Graph `sendMail` may rewrite `from:` to the primary address depending on account configuration.

Run the non-blocking spike script with a delegated Graph token (`Mail.Read`, `Mail.Send`, `User.Read`):

```bash
GRAPH_ACCESS_TOKEN="<token>" \
TEST_TO_EMAIL="recipient@example.com" \
./scripts/spike-outlook-alias.sh --send-alias "alias@outlook.com"
```

Record whether `/beta/me/profile/emails` returns the alias and whether the received message preserves the `From:` header. Rook isolates this behind per-alias `sendSupported` configuration in `Alias`.
