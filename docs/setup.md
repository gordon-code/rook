# Rook Setup & Operations Guide

Reference and runbooks for running Rook. For a first installation, follow the [install guide](bark-install-guide.md).

## Keep Real Values Out of Git

`ios/project.yml` and `worker/wrangler.toml` are public and hold only placeholders. The pre-commit hooks reject real client IDs, hostnames, team IDs, database IDs and key files. Put real values in two gitignored files instead:

**iOS: `ios/Local.xcconfig.local`**

```text
GOOGLE_IOS_CLIENT_IDS = <your iOS client IDs, see below>
GOOGLE_WORKER_CLIENT_ID = <your Worker client ID>
MICROSOFT_IOS_CLIENT_ID = <your iOS app ID>
MICROSOFT_WORKER_CLIENT_ID = <your Worker app ID>
WORKER_HOST[config=Debug] = <your dev Worker hostname, without https://>
WORKER_HOST[config=Release] = <your prod Worker hostname, without https://>
DEVELOPMENT_TEAM = <your Apple team ID, for device builds>
```

`GOOGLE_IOS_CLIENT_IDS` takes one ID or several, separated by commas. Give each a short name to tell them apart when you sign in: `home=<ID>,work=<ID>`. A name has 1 to 20 letters from A to Z, digits, spaces or hyphens. Don't use an email address: everyone who has the app file can read it. Rook skips an entry it can't read, so if an ID is missing from its list, check the spelling. Without any ID, Rook says **No sign-in ID yet** when you add an account.

Pass the file to every build. Its values override the project's:

```bash
xcodegen generate --spec ios/project.yml
xcodebuild -project ios/Rook.xcodeproj -scheme Rook -xcconfig ios/Local.xcconfig.local ...
```

`xcodegen generate` rewrites `ios/Rook.xcodeproj`, so settings changed in the Xcode window are lost the next time it runs. Builds made from the Xcode window do not read this file; see Path A in the [install guide](bark-install-guide.md#path-a-xcode).

**Worker: `worker/wrangler.local.toml`**

```bash
cp worker/wrangler.toml worker/wrangler.local.toml
```

Edit the copy and pass `-c worker/wrangler.local.toml` to every `wrangler` command that touches your Cloudflare account. Upload secrets with `wrangler secret put`; never write them in either file.

## 1. OAuth Client Provisioning

Rook strictly separates **iOS full-access OAuth clients** (public PKCE, tokens stored only in iOS Keychain) from **Worker metadata-only OAuth clients** (confidential Web clients used only when the user opts into Immediate Push Badges).

### Google (Gmail & Google Workspace)

1. **iOS Native Client (Full Access, iOS App Only)**
   - Create an **iOS** OAuth 2.0 Client ID in your primary GCP project.
   - Set the iOS bundle ID (`com.rookmail.Rook` or your chosen bundle ID).
   - Add the client ID to `GOOGLE_IOS_CLIENT_IDS`. Rook derives the callback scheme (the reversed client ID) from it.
   - Uses `.customScheme` PKCE (`ASWebAuthenticationSession`); no client secret is issued or used.

2. **Worker Metadata Client (Separate GCP Project, Confidential Web)**
   - Create a **separate GCP project** for the relay so its OAuth consent screen and scopes (`gmail.metadata`, `openid`, `email`) are isolated from the iOS app's full-access grant.
   - Create a **Web application** OAuth 2.0 Client ID with authorized redirect URI `https://<WORKER_HOST>/oauth/google/worker`.
   - Set `GOOGLE_WORKER_CLIENT_ID` in both local files and upload `GOOGLE_WORKER_CLIENT_SECRET` via `wrangler secret put`.

3. **Google Workspace Admin Console Allowlisting**
   - For Google Workspace accounts, an administrator must allowlist **both** Client IDs (the one from `GOOGLE_IOS_CLIENT_IDS` that the account uses, and `GOOGLE_WORKER_CLIENT_ID`) under:
     `Security > Access and data control > API controls > App access control`

Set both projects to user type **External** and publishing status **In production**. In **Testing**, Google ends refresh tokens after 7 days.

### Microsoft (Personal Outlook.com)

Both apps use supported account types that include personal Microsoft accounts.

1. **iOS Public Client**
   - Under **Authentication**, add the **Mobile and desktop applications** platform (NOT **Web**) with the custom redirect URI `com.rookmail.rook://oauth/microsoft/ios`.
   - On a **Web** platform registration, Entra ID rejects the public PKCE token exchange with `AADSTS7000218` (`The request body must contain the following parameter: 'client_assertion' or 'client_secret'`).
   - Set `MICROSOFT_IOS_CLIENT_ID`.

2. **Worker Metadata Client (Separate Confidential Web App)**
   - Register a second app with the **Web** platform redirect URI `https://<WORKER_HOST>/oauth/microsoft/worker`.
   - Set `MICROSOFT_WORKER_CLIENT_ID` in both local files.
   - Generate a client secret and upload it as `MICROSOFT_WORKER_CLIENT_SECRET` via `wrangler secret put`.
   - The relay requests only `Mail.ReadBasic`, `offline_access`, `openid`, `profile`, `email`.

The Worker redirect addresses answer with a `302` to `com.rookmail.rook://oauth/<google|microsoft>/worker`, forwarding only `state` and `code` or `error`.

## 2. Google Pub/Sub OIDC Push

In the Worker's GCP project:

1. Create a Pub/Sub topic (`GMAIL_PUBSUB_TOPIC`) and grant `gmail-api-push@system.gserviceaccount.com` the `Pub/Sub Publisher` role on the topic.
2. Create a dedicated push Service Account (`PUBSUB_PUSH_SA_EMAIL`) and configure a push subscription (`PUBSUB_SUBSCRIPTION_NAME`) targeting `https://<WORKER_HOST>/webhooks/gmail` with **Enable authentication** checked:
   - Service account: `PUBSUB_PUSH_SA_EMAIL`
   - Audience: `GMAIL_WEBHOOK_AUDIENCE` (`https://<WORKER_HOST>/webhooks/gmail`)

## 3. Worker Configuration

Variables, set per environment in `worker/wrangler.local.toml` (`[vars]`, `[env.dev.vars]`, `[env.prod.vars]`):

| Variable | Meaning |
| --- | --- |
| `APNS_HOST`, `APNS_KEY_ID`, `APNS_TEAM_ID`, `APNS_BUNDLE_ID` | Where and as whom the relay pushes. They are Bark's public identifiers (bundle `me.fin.bark`); leave them as committed unless Bark's key changes |
| `MAX_ENROLLED_DEVICES` | Cap on devices that are not revoked. Default 5 |
| `ENROLLMENT_ENABLED` | `"false"` refuses new devices. Enrolled devices keep working |
| `WORKER_BASE_URL`, `GMAIL_WEBHOOK_AUDIENCE` | The relay's own address and Gmail webhook URL |
| `PUBSUB_PUSH_SA_EMAIL`, `PUBSUB_SUBSCRIPTION_NAME`, `GMAIL_PUBSUB_TOPIC` | Pub/Sub identities; the last two are full `projects/...` names |
| `GOOGLE_WORKER_CLIENT_ID`, `MICROSOFT_WORKER_CLIENT_ID` | Worker OAuth clients |
| `ALLOWED_GOOGLE_REDIRECT_URI`, `ALLOWED_MICROSOFT_REDIRECT_URI` | The only redirect addresses accepted at account enrollment |

A variable change takes effect at the next `wrangler deploy`.

### API level

The relay and the app share one number line. The relay reports its own level. The app's level is the relay level it was written for.

| Request | Who may ask | Answer |
| --- | --- | --- |
| `GET /health` | anyone | `status` and `api`, the relay's level |
| `GET /v1/relay` | enrolled devices, signed | `api`; `min_api`, the lowest app level the relay serves; `google_client_id` and `microsoft_client_id`, the relay's own sign-in IDs. An ID is `null` while it is empty or still a placeholder, or while its client secret is not uploaded |

The relay's two constants are in `worker/src/relayInfo.ts`:

- **`RELAY_API_LEVEL`** is the relay's own level. It goes up by one when the relay offers something new to the app: a route, a field, or a changed text in the badge push that `UpdateBadgeIntent` reads (`Rook unread: 3`).
- **`MIN_APP_API_LEVEL`** is what `min_api` reports. It goes up only when older apps must stop. It is never higher than `RELAY_API_LEVEL`, so a change that stops older apps raises both, even if it only removes something. The relay only reports it and does not refuse older apps.

Relay changes are additive: the relay keeps serving older apps. Routes, fields and texts that an app at `MIN_APP_API_LEVEL` or above uses keep working and keep their meaning. This matters most for the badge text: every phone gets the same one, and an app that can't read it leaves its badge unchanged without an error. If a new text can't be read by older apps, `MIN_APP_API_LEVEL` has to go up too.

## 4. iOS Build Settings

`WORKER_HOST` differs per configuration (`Debug`, `Release`). Xcode's **Run** builds `Debug`; an archive or a `-configuration Release` build uses `Release`. The app needs no paid Apple capability, so a free Apple ID can sign it.

The version and the build number come from `MARKETING_VERSION` and `CURRENT_PROJECT_VERSION`. `ios/project.yml` keeps them at `0.0.0` and `0`, so a build without a real version is easy to spot.

### Build an unsigned IPA

SideStore signs Rook on the phone, so the file it gets is not signed. On a Mac with Xcode and XcodeGen:

```bash
./scripts/package-ipa.sh 0.0.1 .build/ipa/Rook-0.0.1.ipa
./scripts/verify-ipa.sh .build/ipa/Rook-0.0.1.ipa 0.0.1
```

- `package-ipa.sh` takes a version like `1.2.3`, without leading zeros, and uses it as the build number too. It does not read `ios/Local.xcconfig.local`. The script regenerates `ios/Rook.xcodeproj`, so if you also build from Xcode, choose your team there again.
- `package-ipa.sh` builds in the sign-in IDs and the relay address from these environment variables. CI fills them from the repository variables of the same name:

  | Variable | Value |
  | --- | --- |
  | `ROOK_GOOGLE_IOS_CLIENT_IDS` | One or more Google IDs, written as in `GOOGLE_IOS_CLIENT_IDS` above, but in lowercase except for the names, without spaces around the commas or `=`, and each ID only once |
  | `ROOK_MICROSOFT_IOS_CLIENT_ID` | The Microsoft app ID, in lowercase |
  | `ROOK_RELAY_HOST` | The relay's host name, in lowercase and without `https://` |

  The script stops at a value it can't use. **Everyone who has the IPA can read these values**, so never put a client secret there. GitHub also shows them in the public build log, even if the script stops: replace a secret that got in by mistake. An empty or missing variable leaves the placeholder. An app without sign-in IDs can't add an account. The relay's own IDs for push (`GOOGLE_WORKER_CLIENT_ID`, `MICROSOFT_WORKER_CLIENT_ID`) can't be set this way; for an app that has them too, follow Path B in the [install guide](bark-install-guide.md#path-b-sidestore).
- An IPA you install replaces the Rook on the phone, with all its built-in values. Accounts you are signed in to keep the ID they were made with.
- `package-ipa.sh` also writes `Rook-0.0.1.dSYM.zip` next to the IPA. To keep the download small, the app has no debug symbols, so a crash report can only be read together with this file from the same build. Keep it as long as anyone uses that build; running the script again with the same file name deletes both files first, even if the new build then fails. It holds file paths from your Mac, including your user name, so don't share it.
- `verify-ipa.sh` reads only the finished file. It fails if the version, the bundle ID or the minimum iOS version is wrong, if the program is not built for iPhone, if the program still has debug symbols, if the badge shortcut is missing, or if the file holds an entitlement, a permission text, a provisioning profile or hidden macOS files. If all is well, it writes `rook-release.json` next to the IPA, with the version, size and SHA-256 that the SideStore source needs.

After changing either script, build the IPA again and run `scripts/verify-ipa.test.sh <ipa> <version>`: it damages copies of a good IPA and expects each one to be refused, and it checks how `package-ipa.sh` handles its arguments, files and built-in values. CI builds the IPA the same way; see `candidate.yml` in the [README](../README.md#ci-workflows).

## 5. Cloudflare D1 Database & Migrations

Create the `dev` and `prod` D1 databases, record their `database_id` values in `worker/wrangler.local.toml` (`[[d1_databases]]`, `[[env.dev.d1_databases]]`, `[[env.prod.d1_databases]]`), and apply `worker/migrations/0001_initial.sql`:

```bash
npx --prefix worker wrangler d1 create rook-relay-dev -c worker/wrangler.local.toml
npx --prefix worker wrangler d1 create rook-relay-prod -c worker/wrangler.local.toml

npx --prefix worker wrangler d1 migrations apply rook-relay-dev -c worker/wrangler.local.toml --env dev --remote
npx --prefix worker wrangler d1 migrations apply rook-relay-prod -c worker/wrangler.local.toml --env prod --remote
```

## 6. Cloudflare Worker Secrets

Upload secrets per environment (`--env dev` or `--env prod`) from the repo root:

```bash
npx --prefix worker wrangler secret put ENROLL_SECRET -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put TOKEN_ENCRYPTION_KEY_V1 -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put WEBHOOK_LOOKUP_HMAC_KEY -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put GOOGLE_WORKER_CLIENT_SECRET -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put MICROSOFT_WORKER_CLIENT_SECRET -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put APNS_AUTH_KEY -c worker/wrangler.local.toml --env prod < <path to Bark's .p8 file>
```

- `APNS_AUTH_KEY`: the push key that Bark's developer publishes with each [`Finb/bark-server` release](https://github.com/Finb/bark-server/releases/latest). Keep the file outside the repository.
- `ENROLL_SECRET`: at least 32 characters (`openssl rand -base64 32`). A device needs it once, to register. Without it, or if it is shorter, registration answers `503`.
- `TOKEN_ENCRYPTION_KEY_V1`: 32-byte random key (Base64 or 64-character hex) for AES-256-GCM encryption of refresh tokens and the Bark setup.
- `WEBHOOK_LOOKUP_HMAC_KEY`: 32-byte random key for keyed HMAC-SHA256 lookup hashes (mail addresses, Bark addresses and push tokens).

## 7. Device Lifecycle

- A device registers once with `ENROLL_SECRET` and then signs every request with its own P-256 key.
- A daily cron (03:00 UTC) removes devices that are revoked or have sent no signed request for 30 days. Removal stops their watches and deletes their tokens, routes and device row.
- A newer registration of the same phone (same Bark address or push token) retires the older one at once.
- If the Bark setup is cleared after repeated rejected pushes and not restored within 14 days, the relay removes that device's mail accounts. The device stays registered.

### Lost phone or full device list

List devices:

```bash
npx --prefix worker wrangler d1 execute rook-relay-prod -c worker/wrangler.local.toml --env prod --remote --command "SELECT device_id, datetime(created_at,'unixepoch') AS created, datetime(last_seen_at,'unixepoch') AS last_seen, revoked_at FROM device_public_keys"
```

Revoke one:

```bash
npx --prefix worker wrangler d1 execute rook-relay-prod -c worker/wrangler.local.toml --env prod --remote --command "UPDATE device_public_keys SET revoked_at = unixepoch() WHERE device_id = '<id>'"
```

Revoking blocks the device and frees its place at once. The next daily cron wipes its tokens. To cut mail access immediately, also remove the relay app's access in the Google or Microsoft account (this affects every device that uses that account).

**Never `DELETE` the row by hand.** That leaves its mail tokens in the Durable Object. Changing `ENROLL_SECRET` affects only new registrations.

## 8. Key Rotation Runbooks

### Bark's push key

Needed when Bark's developer replaces the published key: every badge stops, a test push says Apple rejected the key, and the log shows `push_key_rejected`.

1. Download the new `.p8` from the newest [`Finb/bark-server` release](https://github.com/Finb/bark-server/releases/latest). The file name is `AuthKey_<Key ID>_<Team ID>.p8`.
2. Put the Key ID in `APNS_KEY_ID` and the Team ID in `APNS_TEAM_ID` in `worker/wrangler.local.toml`.
3. Upload it and deploy:
   ```bash
   npx --prefix worker wrangler secret put APNS_AUTH_KEY -c worker/wrangler.local.toml --env prod < <path to the new .p8 file>
   npx --prefix worker wrangler deploy -c worker/wrangler.local.toml --env prod
   ```
4. The relay keeps its Apple sign-in token for 45 minutes. If you replaced a wrong key without a new Key ID, wait up to 45 minutes.
5. In Rook, tap **Send Test Push**.

### `ENROLL_SECRET`

```bash
npx --prefix worker wrangler secret put ENROLL_SECRET -c worker/wrangler.local.toml --env prod
```

Enrolled devices are not affected. To remove one, see [Lost phone or full device list](#lost-phone-or-full-device-list).

### Bark address or encryption key

**Encryption key only:** in Rook tap **Generate** > **Replace Key**, then **Save Bark Settings**, then **Copy Key (60s)**. Paste it into Bark's **Encryption Settings**, tap **Done**, and tap **Send Test Push** in Rook. Bark shows **Decryption Failed** between the save and the paste.

**Leaked Bark address:**

1. In Rook tap **Unregister Device**. This removes the device and its accounts from the relay and deletes the saved address and key.
2. Enter the enrollment secret, tap **Generate**, then **Save Bark Settings**. Rook makes a new address.
3. Tap **Add to Bark**, then delete the old address from Bark's **Server List**.
4. Give Bark the new encryption key, send a test push, turn on **Immediate Push Badges** and sign in to each account again.

### `WEBHOOK_LOOKUP_HMAC_KEY`

Upload the new key with `wrangler secret put`. Then, on each phone:

1. In Rook tap **Save Bark Settings**, then open Bark. Until you do, Bark's registration answers `404`.
2. Switch **Immediate Push Badges** off and on. Gmail notifications are matched through this key, so each account has to sign in again.

### `TOKEN_ENCRYPTION_KEY_V1` → `TOKEN_ENCRYPTION_KEY_V2`

1. Generate a new 32-byte key, save a copy, and upload it while keeping `TOKEN_ENCRYPTION_KEY_V1` present:
   ```bash
   npx --prefix worker wrangler secret put TOKEN_ENCRYPTION_KEY_V2 -c worker/wrangler.local.toml --env prod
   ```
2. New writes now use version 2. The daily cron re-encrypts stored refresh tokens, `enc_bark_config` and `enc_bark_token`.
3. Wait for several daily runs and check the log for `token_key_reencrypt_failed` and `bark_key_reencrypt_failed`. No command counts the rows still on version 1, so keep the old key if in doubt.
4. Then delete it:
   ```bash
   npx --prefix worker wrangler secret delete TOKEN_ENCRYPTION_KEY_V1 -c worker/wrangler.local.toml --env prod
   ```
   Anything still encrypted with it becomes unreadable: in Rook tap **Save Bark Settings**, open Bark once, then sign in to push again for each account.

### Microsoft or Google client secret

Create a new secret in the Entra or Google console, upload it with `wrangler secret put` (`MICROSOFT_WORKER_CLIENT_SECRET` or `GOOGLE_WORKER_CLIENT_SECRET`), check that push still updates, then delete the old one. Microsoft secrets expire after 24 months at most.
