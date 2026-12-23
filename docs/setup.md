# Rook Setup & Operations Guide

## Keep Real Values Out of Git

`ios/project.yml` and `worker/wrangler.toml` are public and hold only placeholders. The pre-commit hooks reject real client IDs, hostnames, team IDs, database IDs and key files. Put real values in two gitignored files instead:

**iOS: `ios/Local.xcconfig.local`**

```text
GOOGLE_IOS_CLIENT_ID = <your iOS client ID>
GOOGLE_IOS_REDIRECT_SCHEME = <your reversed iOS client ID>
GOOGLE_WORKER_CLIENT_ID = <your Worker client ID>
MICROSOFT_IOS_CLIENT_ID = <your iOS app ID>
MICROSOFT_WORKER_CLIENT_ID = <your Worker app ID>
WORKER_HOST[config=Debug] = <your dev Worker hostname, without https://>
WORKER_HOST[config=Release] = <your prod Worker hostname, without https://>
DEVELOPMENT_TEAM = <your Apple team ID, for device builds>
```

Pass it to every build. Its values override the project's:

```bash
xcodegen generate --spec ios/project.yml
xcodebuild -project ios/Rook.xcodeproj -scheme Rook -xcconfig ios/Local.xcconfig.local ...
```

`xcodegen generate` rewrites `ios/Rook.xcodeproj`, so settings changed in the Xcode window are lost the next time it runs.

**Worker: `worker/wrangler.local.toml`**

```bash
cp worker/wrangler.toml worker/wrangler.local.toml
```

Edit the copy and pass `-c worker/wrangler.local.toml` to every `wrangler` command that touches your Cloudflare account. Upload secrets with `wrangler secret put`; never write them in either file.

Leave `ALLOW_SIMULATOR_ATTEST_BYPASS` at `"false"` in both files. With it on, a deployed `dev` Worker accepts devices that have not passed App Attest. To send unattested requests to a Worker on your own machine, turn it on for that session only (the app itself needs an HTTPS relay, which `wrangler dev` does not serve by default):

```bash
npx --prefix worker wrangler dev -c worker/wrangler.toml --env dev --var ALLOW_SIMULATOR_ATTEST_BYPASS:true
```

## 1. OAuth Client Provisioning

Rook strictly separates **iOS full-access OAuth clients** (public PKCE, tokens stored only in iOS Keychain) from **Worker metadata-only OAuth clients** (confidential Web clients used only when the user opts into Immediate Push Badges).

### Google (Gmail & Google Workspace)

1. **iOS Native Client (Full Access — iOS App Only)**
   - Create an **iOS** OAuth 2.0 Client ID in your primary GCP project.
   - Set the iOS bundle ID (`com.rookmail.Rook` or your chosen bundle ID).
   - Copy the client ID into `GOOGLE_IOS_CLIENT_ID` and its reversed form into `GOOGLE_IOS_REDIRECT_SCHEME` in `ios/Local.xcconfig.local`.
   - Uses `.customScheme` PKCE (`ASWebAuthenticationSession`); no client secret is issued or used.

2. **Worker Metadata Client (Separate GCP Project — Confidential Web)**
   - Create a **separate GCP project** for the Cloudflare Worker relay so its OAuth consent screen and scopes (`gmail.metadata`, `openid`, `email`) are isolated from the iOS app's full-access grant.
   - Create a **Web application** OAuth 2.0 Client ID with authorized redirect URI:
     - Dev: `https://dev-relay.example.com/oauth/google/worker`
     - Prod: `https://relay.example.com/oauth/google/worker`
   - Set `GOOGLE_WORKER_CLIENT_ID` in `ios/Local.xcconfig.local` and `worker/wrangler.local.toml`, and upload `GOOGLE_WORKER_CLIENT_SECRET` via `wrangler secret put`.

3. **Google Workspace Admin Console Allowlisting**
   - For Google Workspace accounts, an administrator must allowlist **both** Client IDs (`GOOGLE_IOS_CLIENT_ID` and `GOOGLE_WORKER_CLIENT_ID`) under:
     `Security > Access and data control > API controls > App access control`
   - If deploying solely for a single Google Workspace org, you may mark the GCP OAuth app as **Internal** instead of publishing for external verification.

### Microsoft (Personal Outlook.com / Entra ID)

1. **iOS Public Client (`Mobile and desktop applications`)**
   - Register an app in Microsoft Entra ID (`Personal Microsoft accounts` / `consumers` or multi-tenant + personal).
   - Under **Authentication > Platform configurations**, add **Mobile and desktop applications** (NOT **Web**) and add the custom `https://` Universal Link redirect URI:
     - Dev: `https://dev-relay.example.com/oauth/microsoft/ios`
     - Prod: `https://relay.example.com/oauth/microsoft/ios`
   - **Warning:** Do **NOT** register the iOS client under the **Web** platform. Entra ID rejects public PKCE token exchanges on Web-platform registrations with `AADSTS7000218` (`The request body must contain the following parameter: 'client_assertion' or 'client_secret'`).
   - Set `MICROSOFT_IOS_CLIENT_ID` in `ios/Local.xcconfig.local`.

2. **Worker Metadata Client (Separate Entra ID Confidential Web App)**
   - Register a second Entra ID app for the Worker relay with **Web** platform redirect URI:
     - Dev: `https://dev-relay.example.com/oauth/microsoft/worker`
     - Prod: `https://relay.example.com/oauth/microsoft/worker`
   - Set `MICROSOFT_WORKER_CLIENT_ID` in `ios/Local.xcconfig.local` and `worker/wrangler.local.toml`.
   - Generate a client secret (`MICROSOFT_WORKER_CLIENT_SECRET`) and upload it via `wrangler secret put`.
   - Worker requests only `Mail.ReadBasic`, `offline_access`, `openid`, `profile`, `email`.
   - Ensure `webcredentials:<WORKER_HOST>` is in `ios/App/Entitlements/Rook.entitlements` and the Worker serves `GET /.well-known/apple-app-site-association` with HTTP 200 JSON (zero redirects) so `ASWebAuthenticationSession.Callback.https` Universal Links resolve cleanly.

## 2. Google Pub/Sub OIDC Push

1. Create a Pub/Sub topic (`GMAIL_PUBSUB_TOPIC`) and grant `gmail-api-push@system.gserviceaccount.com` the `Pub/Sub Publisher` role on the topic.
2. Create a dedicated push Service Account (`PUBSUB_PUSH_SA_EMAIL`) and configure a push subscription (`PUBSUB_SUBSCRIPTION_NAME`) targeting `https://<WORKER_HOST>/webhooks/gmail` with **Enable authentication** checked:
   - Service account: `PUBSUB_PUSH_SA_EMAIL`
   - Audience: `GMAIL_WEBHOOK_AUDIENCE` (`https://<WORKER_HOST>/webhooks/gmail`)

## 3. Apple App Attest & APNs

- **Debug builds** (`ios/project.yml` `Debug` config): `APS_ENVIRONMENT = development`, `APP_ATTEST_ENVIRONMENT = development`, `WORKER_HOST = dev-relay.example.com`.
- **Release / TestFlight builds** (`ios/project.yml` `Release` config): `APS_ENVIRONMENT = production`, `APP_ATTEST_ENVIRONMENT = production`, `WORKER_HOST = relay.example.com`. Apple enforces production App Attest and `api.push.apple.com` on TestFlight builds.
- Create an APNs Auth Key (`.p8`) in the Apple Developer portal; record `APNS_KEY_ID` and `APNS_TEAM_ID` in `worker/wrangler.local.toml`. Never commit `.p8` files to git.

## 4. Cloudflare D1 Database & Migrations

Create the `dev` and `prod` D1 databases, record their `database_id` values in `worker/wrangler.local.toml` (`[[d1_databases]]`, `[[env.dev.d1_databases]]`, `[[env.prod.d1_databases]]`), and apply `worker/migrations/0001_initial.sql` (creates `device_public_keys`, `attest_challenges` + `idx_attest_challenges_expires`, `webhook_routes` + `idx_webhook_routes_lookup` + `idx_webhook_routes_status_renewal`, `replay_nonces` + `idx_replay_nonces_expires`, and `cron_state`):

```bash
npx --prefix worker wrangler d1 create rook-relay-dev -c worker/wrangler.local.toml
npx --prefix worker wrangler d1 create rook-relay-prod -c worker/wrangler.local.toml

npx --prefix worker wrangler d1 migrations apply rook-relay-dev -c worker/wrangler.local.toml --remote --env dev
npx --prefix worker wrangler d1 migrations apply rook-relay-prod -c worker/wrangler.local.toml --remote --env prod
```

## 5. Cloudflare Worker Secrets

Upload all secrets per environment (`--env dev` or `--env prod`) from the repo root using `-c worker/wrangler.local.toml`:

```bash
npx --prefix worker wrangler secret put APNS_AUTH_KEY -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put TOKEN_ENCRYPTION_KEY_V1 -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put WEBHOOK_LOOKUP_HMAC_KEY -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put GOOGLE_WORKER_CLIENT_SECRET -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put MICROSOFT_WORKER_CLIENT_SECRET -c worker/wrangler.local.toml --env prod
```

- `APNS_AUTH_KEY`: Contents of the Apple APNs `.p8` private key.
- `TOKEN_ENCRYPTION_KEY_V1`: 32-byte random key (Base64 or 64-char hex) for AES-256-GCM refresh-token encryption.
- `WEBHOOK_LOOKUP_HMAC_KEY`: 32-byte random key for keyed HMAC-SHA256 email lookup hashes in D1/DO.

## 6. Key Rotation Runbooks

### Rotating the APNs `.p8` Key

1. Generate a new APNs `.p8` key in the Apple Developer portal (do not revoke the old key yet).
2. Update `APNS_KEY_ID` in `worker/wrangler.local.toml` for the target environment and deploy, OR update `APNS_AUTH_KEY` via `npx --prefix worker wrangler secret put APNS_AUTH_KEY -c worker/wrangler.local.toml --env prod` immediately alongside the `APNS_KEY_ID` deploy.
3. Verify badge pushes succeed (see `docs/spikes/README.md`).
4. Revoke the old `.p8` key in the Apple Developer portal.

### Rotating `TOKEN_ENCRYPTION_KEY_V1` → `TOKEN_ENCRYPTION_KEY_V2`

1. Generate a new 32-byte key and upload it as `TOKEN_ENCRYPTION_KEY_V2` via `npx --prefix worker wrangler secret put TOKEN_ENCRYPTION_KEY_V2 -c worker/wrangler.local.toml --env prod` while keeping `TOKEN_ENCRYPTION_KEY_V1` present.
2. Deploy the Worker update that encrypts new/refreshed tokens under `key_version = 2` while decrypting existing rows using `key_version` (`1` or `2`).
3. Allow active `UserRelayDO` instances to re-encrypt on refresh/cron, or trigger a background re-encryption sweep across `UserRelayDO` records.
4. Once zero rows remain on `key_version = 1`, delete `TOKEN_ENCRYPTION_KEY_V1` via `npx --prefix worker wrangler secret delete TOKEN_ENCRYPTION_KEY_V1 -c worker/wrangler.local.toml --env prod`.
