# Rook Install Guide

This guide takes you from nothing to Rook on your iPhone with push badges. Work through the parts in order.

## Overview

Rook is a mail app for iPhone. It reads and sends mail on its own. Push badges need two more things: your own small server (the *relay*, a Cloudflare Worker) and the free [Bark](https://apps.apple.com/app/id1403753865) app, which receives the pushes.

```text
Gmail  ──> Google Pub/Sub ──┐
                            ├──> your relay (Cloudflare Worker) ──> Apple ──> Bark (decrypts)
Outlook ──> Graph webhook ──┘                                                    │
                                                  iOS 27+: Shortcuts automation ─┘
                                                              │
                                                  Red badge on Rook's icon
```

The relay counts unread mail. It never downloads or stores message content. It encrypts the count before it leaves, so Apple sees only when a push happens and how big it is.

### What it costs

| Item | Cost | Notes |
| --- | --- | --- |
| Apple ID (no paid developer program) | $0 | The app stops opening after 7 days until you sign it again |
| SideStore or Xcode | $0 | Two ways to sign, see Part 4 |
| Google OAuth apps | $0 | Unverified, for your own use, at most 100 users. No verification and no security assessment |
| Google Pub/Sub | $0 up to 10 GiB a month | Google asks you to enable billing, which needs a payment card |
| Cloudflare Workers, D1, Durable Objects | $0 | Within the Workers Free plan limits |
| Bark app | $0 | |
| Microsoft app registrations (only for Outlook.com) | $0 | Signing up for Azure asks for a phone number and a credit or debit card |

### What you need

- A Mac with Xcode 26 or later
- [Homebrew](https://brew.sh), Node.js 22 or later, and XcodeGen
- A free Apple ID
- An iPhone with iOS 18 or later. The badge on Rook's own icon needs iOS 27 or later
- A free [Cloudflare account](https://dash.cloudflare.com/sign-up)
- A Google account. A personal Microsoft account only if you use Outlook.com

### How to read the commands

Run commands in Terminal (zsh), from the top folder of the repository, unless a step says otherwise. Replace everything in `<angle brackets>` with your own value. Never commit your own values to git.

## Part 0: Choose your Worker address and bundle ID

Parts 1 and 2 need the relay's address before the relay exists, so choose it now.

1. Get the code and install the tools:

   ```bash
   git clone https://github.com/gordon-code/rook.git
   cd rook
   brew install node xcodegen
   npm --prefix worker ci
   ```

2. Sign in to Cloudflare. A browser window opens.

   ```bash
   npx --prefix worker wrangler login
   ```

3. In the Cloudflare dashboard, open **Workers & Pages** and find **Your subdomain**. It ends in `.workers.dev`. Select **Change** if you want a different one.
4. Your Worker address (`<WORKER_HOST>` in this guide) is:

   ```text
   rook-relay-prod.<your-subdomain>.workers.dev
   ```

5. Choose a bundle ID (`<BUNDLE_ID>`), the app's unique name on your phone. Part 4 explains the two install paths.
   - Path A (Xcode): `com.<yourname>.Rook`
   - Path B (SideStore): `com.rookmail.Rook`

> **Check before continuing**
> - [ ] `npm --prefix worker ci` finished without errors
> - [ ] `npx --prefix worker wrangler whoami` shows your Cloudflare account
> - [ ] You wrote down `<WORKER_HOST>` and `<BUNDLE_ID>`

## Part 1: Google Cloud

You make two separate projects in the [Google Cloud console](https://console.cloud.google.com). One is for the app, which gets full mail access. The other is for the relay, which can only read message metadata. Keeping them apart keeps those permissions apart.

### Project 1: the iPhone app

1. Create a project, for example `rook-ios`.
2. Search the console for **Gmail API** and click **Enable**.
3. Search for **Google Auth Platform** and click **Get started**. Enter an app name and your support email. For **Audience** choose **External**. Add your contact email, accept the terms and create.
4. Open **Clients** > **Create client**. Application type **iOS**. Bundle ID: `<BUNDLE_ID>`. Create it.
5. Write down the **client ID**, like `<numbers-and-letters>.apps.googleusercontent.com`.
6. Open **Audience** and click **Publish app**, then confirm.

### Project 2: the relay

1. Create a second project, for example `rook-relay`. Write down its **project ID** (`<PROJECT_ID>`) and **project number** (`<PROJECT_NUMBER>`), both shown on the project dashboard.
2. Open **Billing** and link a billing account to this project. Pub/Sub requires it. Your use should stay inside the free 10 GiB a month.
3. Enable **Gmail API** and **Cloud Pub/Sub API**.
4. Set up **Google Auth Platform** as in Project 1, audience **External**.
5. **Clients** > **Create client** > **Web application**. Under **Authorized redirect URIs** add exactly:

   ```text
   https://<WORKER_HOST>/oauth/google/worker
   ```

   Create it and copy the **client ID** and **client secret** now. Google does not show the secret again.
6. Open **Audience** and click **Publish app**, then confirm.

> ⚠️ **Publish both apps.** Each must say **In production** on its Audience page. Never leave one in **Testing**: Google then ends your sign-in after 7 days. You do not submit anything for verification.

### Pub/Sub (in Project 2)

Gmail tells Pub/Sub about new mail, and Pub/Sub tells your relay.

1. **Pub/Sub** > **Topics** > **Create topic**. Topic ID: `rook-gmail-events`. Create it. (A default pull subscription may be created too. It does no harm.)
2. Open the topic. In the info panel (**Show info panel** if it is hidden), **Permissions** tab > **Add principal**:
   - Principal: `gmail-api-push@system.gserviceaccount.com`
   - Role: **Pub/Sub Publisher**
3. **IAM & Admin** > **Service Accounts** > **Create service account**. Name it `rook-pubsub`. It needs no roles. Its email is `rook-pubsub@<PROJECT_ID>.iam.gserviceaccount.com`.
4. **Pub/Sub** > **Subscriptions** > **Create subscription**:

   | Field | Value |
   | --- | --- |
   | Subscription ID | `rook-gmail-push` |
   | Topic | `rook-gmail-events` |
   | Delivery type | **Push** |
   | Endpoint URL | `https://<WORKER_HOST>/webhooks/gmail` |
   | Enable authentication | checked, service account `rook-pubsub@...` |
   | Audience | `https://<WORKER_HOST>/webhooks/gmail` |
   | Expiration period | **Never expire** |

5. On the **IAM** page, make sure `service-<PROJECT_NUMBER>@gcp-sa-pubsub.iam.gserviceaccount.com` has **Service Account Token Creator**. If the console offers a **Grant** button for it, click it.

The relay is not running yet, so this subscription cannot deliver. That is fine.

### The "unverified app" screen

The first time you sign in with each project, Google shows a warning that it has not verified the app. This is your own app. Click **Advanced**, then **Go to (your app) (unsafe)**. You see it once for mail in Part 4 and once for push in Part 5.

**Google Workspace accounts:** your administrator must allow both client IDs under **Security** > **Access and data control** > **API controls** > **App access control**.

> **Check before continuing**
> - [ ] Both projects show **External** and **In production**
> - [ ] You have: iOS client ID, web client ID, web client secret
> - [ ] The topic lists `gmail-api-push@system.gserviceaccount.com` as **Pub/Sub Publisher**
> - [ ] The push subscription has your endpoint, audience and service account

## Part 2: Microsoft (only for Outlook.com)

Skip this part if you only use Google accounts.

Microsoft lets you register apps only inside a *directory*. A personal Microsoft account gets one by [signing up for Azure](https://azure.microsoft.com/en-us/pricing/purchase-options/azure-account). Sign-up asks for a phone number and a credit or debit card, and may place a temporary $1 hold on the card.

Then open the [Microsoft Entra admin center](https://entra.microsoft.com).

### App 1: the iPhone app

1. **Entra ID** > **App registrations** > **New registration**. Name `Rook iOS`. Supported account types: **Personal accounts only**. **Register**.
2. Write down the **Application (client) ID**.
3. **Authentication** > **Add Redirect URI** > **Mobile and desktop applications**. Enter this custom redirect URI and click **Configure**:

   ```text
   com.rookmail.rook://oauth/microsoft/ios
   ```

> ⚠️ Choose **Mobile and desktop applications**. Do not choose **Web** (sign-in fails with `AADSTS7000218`) or **iOS / macOS** (that tile makes a different address).

### App 2: the relay

1. Register a second app, `Rook Relay`, **Personal accounts only**. Write down its **Application (client) ID**.
2. **Authentication** > **Add Redirect URI** > **Web**:

   ```text
   https://<WORKER_HOST>/oauth/microsoft/worker
   ```

3. **Certificates & secrets** > **Client secrets** > **New client secret**. Choose an expiry (24 months at most). **Add**.
4. Copy the secret's **Value**, not its **Secret ID**. It is shown only once. Note the expiry date; [setup.md](setup.md#microsoft-or-google-client-secret) explains how to replace it.

> **Check before continuing**
> - [ ] App 1 lists `com.rookmail.rook://oauth/microsoft/ios` under **Mobile and desktop applications**
> - [ ] App 2 lists your `https://.../oauth/microsoft/worker` address under **Web**
> - [ ] You have: both application IDs and App 2's secret **Value**

## Part 3: Deploy the relay

### Make your own config file

```bash
cp worker/wrangler.toml worker/wrangler.local.toml
```

Git ignores `worker/wrangler.local.toml`. Put your values only there, and always pass it with `-c`.

### Make three random keys

```bash
openssl rand -hex 32      # TOKEN_ENCRYPTION_KEY_V1
openssl rand -hex 32      # WEBHOOK_LOOKUP_HMAC_KEY
openssl rand -base64 32   # ENROLL_SECRET
```

Save all three in a password manager. Cloudflare never shows a secret again. You type `ENROLL_SECRET` into Rook in Part 5.

### Create the database

```bash
npx --prefix worker wrangler d1 create rook-relay-prod -c worker/wrangler.local.toml
```

If Wrangler offers to add the database to your config file, answer **no**. Copy the `database_id` it prints into the `[[env.prod.d1_databases]]` block of `worker/wrangler.local.toml`, replacing the placeholder. Then create the tables:

```bash
npx --prefix worker wrangler d1 migrations apply rook-relay-prod -c worker/wrangler.local.toml --env prod --remote
```

Confirm when asked. You should see `0001_initial.sql` applied.

### Fill in your values

In `worker/wrangler.local.toml`, edit the `[env.prod.vars]` block:

| Name | Value |
| --- | --- |
| `WORKER_BASE_URL` | `https://<WORKER_HOST>` |
| `GMAIL_WEBHOOK_AUDIENCE` | `https://<WORKER_HOST>/webhooks/gmail` |
| `PUBSUB_PUSH_SA_EMAIL` | `rook-pubsub@<PROJECT_ID>.iam.gserviceaccount.com` |
| `PUBSUB_SUBSCRIPTION_NAME` | `projects/<PROJECT_ID>/subscriptions/rook-gmail-push` |
| `GMAIL_PUBSUB_TOPIC` | `projects/<PROJECT_ID>/topics/rook-gmail-events` |
| `GOOGLE_WORKER_CLIENT_ID` | web client ID from Project 2 |
| `MICROSOFT_WORKER_CLIENT_ID` | App 2's application ID (leave as is without Outlook.com) |
| `ALLOWED_GOOGLE_REDIRECT_URI` | `https://<WORKER_HOST>/oauth/google/worker` |
| `ALLOWED_MICROSOFT_REDIRECT_URI` | `https://<WORKER_HOST>/oauth/microsoft/worker` |
| `MAX_ENROLLED_DEVICES` | how many phones may register (default `"5"`) |
| `ENROLLMENT_ENABLED` | `"true"` for now |

Do not change the four `APNS_*` values. They are the public identifiers of the Bark app's push key.

### Get Bark's push key

Bark's developer publishes the key that lets your own server push to the Bark app. Open the [latest `Finb/bark-server` release](https://github.com/Finb/bark-server/releases/latest) and download `AuthKey_LH4T9V5U4R_5U8LBRXG3A.p8`. Leave it outside the repository, for example in `~/Downloads`.

### Upload the secrets

Each command asks you to paste one value. The first one also asks whether to create a new Worker: answer **yes**.

```bash
npx --prefix worker wrangler secret put ENROLL_SECRET -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put TOKEN_ENCRYPTION_KEY_V1 -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put WEBHOOK_LOOKUP_HMAC_KEY -c worker/wrangler.local.toml --env prod
npx --prefix worker wrangler secret put GOOGLE_WORKER_CLIENT_SECRET -c worker/wrangler.local.toml --env prod
```

Only with Outlook.com:

```bash
npx --prefix worker wrangler secret put MICROSOFT_WORKER_CLIENT_SECRET -c worker/wrangler.local.toml --env prod
```

The push key has several lines, so feed it in from the file instead of pasting:

```bash
npx --prefix worker wrangler secret put APNS_AUTH_KEY -c worker/wrangler.local.toml --env prod < ~/Downloads/AuthKey_LH4T9V5U4R_5U8LBRXG3A.p8
```

### Deploy

```bash
npx --prefix worker wrangler deploy -c worker/wrangler.local.toml --env prod
curl -s https://<WORKER_HOST>/health
```

The second command prints:

```json
{"status":"ok","api":2}
```

`api` is the relay's [API level](setup.md#api-level). A newer relay can show a higher number.

For extra safety, after your phone is registered (Part 5), set `ENROLLMENT_ENABLED = "false"` in `[env.prod.vars]` and deploy again. No new phone can register until you set it back.

> **Check before continuing**
> - [ ] `/health` returns `"status":"ok"` and an `api` number
> - [ ] The deploy output shows the address you wrote down as `<WORKER_HOST>`
> - [ ] `npx --prefix worker wrangler secret list -c worker/wrangler.local.toml --env prod` lists every secret you uploaded

## Part 4: Put Rook on your iPhone

**Pick one path and stay with it.** An Xcode build and a SideStore build are two separate apps with separate mail data and separate saved keys, and both claim the same links.

Apple's limits for a free Apple ID:

- A build works for 7 days.
- At most 3 such apps on the phone at once (SideStore is one of them).
- At most 10 new App IDs in 7 days.

| | Path A: Xcode | Path B: SideStore |
| --- | --- | --- |
| Renewing every 7 days | Connect to the Mac and press Run | On the phone, no Mac |
| Bundle ID | `com.<yourname>.Rook` | `com.rookmail.Rook` |

### Path A: Xcode

1. In Xcode, **Settings** > **Accounts**, add your Apple ID.
2. Edit your copy of `ios/project.yml`. **Do not commit these changes.** (`git restore ios/project.yml` undoes them.)
   - `bundleIdPrefix`: change `com.rookmail` to `com.<yourname>`. Without this, Apple can answer *Failed to register bundle identifier*.
   - Under `settings` > `base`: `GOOGLE_IOS_CLIENT_IDS`, `GOOGLE_WORKER_CLIENT_ID`, and for Outlook.com `MICROSOFT_IOS_CLIENT_ID` and `MICROSOFT_WORKER_CLIENT_ID`.
   - Under `settings` > `configs`: `WORKER_HOST` for **both** `Debug` and `Release`, set to `<WORKER_HOST>` without `https://`.

   The sign-in addresses that start with `com.rookmail.rook://` do not depend on the bundle ID. Leave them alone.
3. Generate and open the project:

   ```bash
   xcodegen generate --spec ios/project.yml
   open ios/Rook.xcodeproj
   ```

4. Select the **Rook** target > **Signing & Capabilities**. Turn on **Automatically manage signing** and choose your **Personal Team**. Rook needs no paid capability.
5. Connect your iPhone, select it as the run destination and press **Run**.
6. On the iPhone, when asked:
   - **Settings** > **Privacy & Security** > **Developer Mode**: turn it on and restart.
   - **Settings** > **General** > **VPN & Device Management**: trust your Apple ID.
7. Open Rook. When it asks to send notifications (it only uses them for the badge), tap **Allow**.

Run `xcodegen generate` again only after changing `ios/project.yml`. It rewrites the Xcode project, so choose your team again.

### Path B: SideStore

SideStore signs the app on the phone itself and renews it without a Mac. You need a computer once.

**Build the app file**

1. Create `ios/Local.xcconfig.local` (git ignores it):

   ```text
   GOOGLE_IOS_CLIENT_IDS = <iOS client ID>
   GOOGLE_WORKER_CLIENT_ID = <web client ID>
   MICROSOFT_IOS_CLIENT_ID = <App 1 ID>
   MICROSOFT_WORKER_CLIENT_ID = <App 2 ID>
   WORKER_HOST[config=Release] = <WORKER_HOST>
   ```

   Without Outlook.com, leave out the two `MICROSOFT_` lines. `WORKER_HOST` has no `https://`.
2. Build without signing, then pack the app into an `.ipa` file. (Xcode cannot export one with a free Apple ID.)

   ```bash
   xcodegen generate --spec ios/project.yml
   xcodebuild -project ios/Rook.xcodeproj -scheme Rook -configuration Release -sdk iphoneos -derivedDataPath hack/builds/sidestore -xcconfig ios/Local.xcconfig.local CODE_SIGNING_ALLOWED=NO
   ```

   The build ends with `** BUILD SUCCEEDED **`. Then:

   ```bash
   rm -rf hack/builds/sidestore/Payload hack/builds/Rook.ipa
   mkdir -p hack/builds/sidestore/Payload
   cp -R hack/builds/sidestore/Build/Products/Release-iphoneos/Rook.app hack/builds/sidestore/Payload/
   cd hack/builds/sidestore
   COPYFILE_DISABLE=1 zip -qrX ../Rook.ipa Payload -x '*/._*' '*.DS_Store'
   cd ../../..
   ```

   Use exactly this `zip` command. Finder and `ditto` add hidden `._` files, and SideStore then says the app is in an invalid format.

**Install SideStore (once)**

The current steps are in the [SideStore documentation](https://docs.sidestore.io/docs/installation/prerequisites). In short:

1. On the iPhone, install **LocalDevVPN** from the App Store, open it and connect.
2. On the Mac, install [iloader](https://iloader.app). Connect the iPhone by cable, sign in with your Apple ID, select the iPhone and choose **Install SideStore (Stable)**.
3. On the iPhone, trust your Apple ID under **Settings** > **General** > **VPN & Device Management**, then turn on **Developer Mode** under **Privacy & Security**.
4. With LocalDevVPN connected and on Wi-Fi, open SideStore, sign in, open **My Apps** and tap the **7 DAYS** counter next to SideStore.

Keep `<BUNDLE_ID>` as `com.rookmail.Rook`: SideStore adds your team ID itself. Changing the ID later installs a second, empty Rook.

**Install Rook**

1. Send `hack/builds/Rook.ipa` to the iPhone (AirDrop, then save to **Files**).
2. Connect LocalDevVPN, open SideStore > **My Apps**, tap **+** and pick `Rook.ipa`.
3. Open Rook. When it asks to send notifications (it only uses them for the badge), tap **Allow**.

**Renew**

Set a reminder every 5 days: connect to Wi-Fi and LocalDevVPN, open SideStore > **My Apps** and refresh Rook by tapping its days counter. SideStore also tries to refresh in the background, but do not rely on that alone.

### Add your mail account

Open Rook, tap **Add Account**, and choose **Google (Gmail / Workspace)** or **Microsoft (Outlook.com)**.

You can build in several Google client IDs, for example one per Google account: set `GOOGLE_IOS_CLIENT_IDS` to `home=<ID>,work=<ID>`. The names are only labels, see [Keep Real Values Out of Git](setup.md#keep-real-values-out-of-git). Rook then asks which ID to use and shows which account already uses one. Each account stays with the ID it signed in with. When it has to sign in again, Rook uses that ID. If the ID was refused, or is missing while others are built in, Rook asks which one to use. If a sign-in is cancelled or fails and there is another ID, tap **Use Another ID**.

You can also add or manage your own Google and Microsoft sign-in IDs directly in Rook without rebuilding the app: open **Settings** > **Sign-In IDs**, or tap **Use My Own Sign-In IDs** on the welcome screen or when a sign-in ID is missing or refused. Built-in IDs are marked **Built in** and cannot be removed; your own IDs can be added (with an optional name for Google) and removed. For Microsoft, tap **Use built-in** and then **Save** to switch back if a built-in ID is present. Existing accounts keep working with their current ID, and new sign-ins use your updated list right away. Sign-in IDs are not secrets; never paste a `GOCSPX-` client secret.

> **Check before continuing**
> - [ ] Rook opens and shows your mail
> - [ ] You know when the 7 days end and how you will renew

## Part 5: Install Bark and connect encryption

**Keep this order.** The relay must know your Bark address before Bark connects, and Bark's built-in server must be gone before you allow notifications.

In Rook, open Settings (the gear icon) and find the section **Bark Push**.

If you did not build your own relay host into the app (or want to point Rook at another relay), open **Settings** > **Sign-In IDs** and enter your relay's host name under **Push Relay** (without a path or port). Rook checks `GET /health` on the relay before saving. While this iPhone is enrolled, Rook keeps using the relay it was enrolled with; switching to another relay unregisters this iPhone from the old relay, clears its device key and Bark keys, and turns push off until you enroll on the new relay. If the old relay cannot be reached, Rook offers **Remove from This iPhone Only** and reminds you that the old relay can still read mail metadata for up to 30 days until you revoke access in your Google or Microsoft account. If an app update changes the built-in relay while you are enrolled, Rook stays on your current relay and shows a notice to reconnect when you are ready.

1. **Save the setup in Rook**
   - Paste your `ENROLL_SECRET` into **Relay Enrollment Secret**. Rook uses it once and never stores it.
   - Tap **Generate** to make the encryption key.
   - **Alert Style**: **Silent / Badge Sync** for the badge on Rook's icon (iOS 27+), or **Banner on New Mail** (iOS 18 to 26).
   - Tap **Save Bark Settings**. You should see **Device enrolled** and **Saved. Now turn on Immediate Push Badges.**
2. **Install Bark** ([App Store](https://apps.apple.com/app/id1403753865), version 1.6.6 or later) and open it. **Do not tap "Notifications Disabled" yet.**
3. In Rook tap **Add to Bark**. Bark opens and says **Server added successfully.**
4. In Bark, open **Server List**, tap **api.day.app**, then **Delete Server**, then **Confirm**. Only your relay must be left. That server belongs to Bark's developer and would otherwise receive your phone's push address.
5. Now tap **Notifications Disabled** and **Allow**. When asked about **Critical Alerts**, choose **Don't Allow**. (Bark then shows **Critical Alerts Disabled**. Leave it.)
6. **Give Bark the key**
   - In Rook tap **Copy Key (60s)**. The clipboard empties after one minute.
   - In Bark open **Push Encryption** > **Encryption Settings**. Set the algorithm to **AES256** and the mode to **GCM** (padding becomes `noPadding`; there is no IV field). Paste the 32-character key and tap **Done**.
7. In Rook tap **Send Test Push**. Rook says **Test push sent.** and a notification arrives that reads **Rook test push — encryption verified!**
8. Turn on **Immediate Push Badges** (section **Notifications**). The switch needs at least one mail account. Rook opens a second sign-in for each account. This one lets the relay read message metadata only.

> **Check before continuing**
> - [ ] Bark's **Server List** shows only your relay
> - [ ] The test notification shows readable text, not **Decryption Failed**
> - [ ] **Immediate Push Badges** is on and each account says **Push active**

## Part 6: Show the badge

### iOS 27 or later: on Rook's own icon

A Shortcuts automation reads Bark's notification and sets Rook's badge. Rook then spends up to 15 seconds loading the new mail (sender, subject and preview), so it is already there when you open the app. This also works while the iPhone is locked. The full message still loads when you open it.

**1. Rook's notification settings.** iOS **Settings** > **Notifications** > **Rook**: **Allow Notifications** on, **Badges** on.

**2. The automation.** In the **Shortcuts** app: **Automation** > **+** > **Notification**.

| Setting | Value |
| --- | --- |
| **When I receive a notification from** | **Bark** |
| **Title contains** | `Rook` |
| **Automation** | on |
| **Notify** | off |

Add the action **Update Rook Unread Badge**. Set **Notification Text** to the notification's **Body**.

Then open the shortcut's info (**ⓘ**) > **Privacy** and turn on **Allow Running When Locked**. If the same screen lists apps under **Allow this shortcut to access content from the following apps.**, turn on **Rook**.

**3. Bark's notification settings.** iOS **Settings** > **Notifications** > **Bark**:

| Setting | Value |
| --- | --- |
| **Allow Notifications** | on |
| **Notification Center** | **on** |
| **Lock Screen** | off |
| **Banners** | off |
| **Sounds** | off |
| **Badges** | **on** |
| **Show Previews** | **Always** |
| **Critical Alerts** | off |

Do **not** turn on **Require Face ID** for Bark.

- **Notification Center must stay on.** With it off, the badge never updates, even with Bark's badges on.
- **Badges must stay on** so that the relay can remove its own notification about 5 seconds after each update. Bark's icon shows a 1 for that moment.
- That removal clears **all** of Bark's notifications, including ones from other services you use with Bark.

Move Bark to the App Library if you do not want its icon on your Home Screen.

> ⚠️ With this setup, nothing tells you when it stops working. If the automation is off, or Rook's 7-day signature has ended, you simply see no new badge. Open Rook now and then.

### iOS 18 to 26: on Bark's icon

These versions have no notification trigger in Shortcuts.

- In Rook, set **Alert Style** to **Banner on New Mail** and tap **Save Bark Settings**.
- Keep Bark's banners, sounds and badges on.
- You get a banner when the unread count goes up. Tapping it opens Rook (`rook://inbox`), which syncs right away. The unread number is on Bark's icon.
- When unread reaches zero, all of Bark's notifications are cleared, including ones from other services.

> **Check before continuing**
> - [ ] Send yourself an email from another account, then lock the phone
> - [ ] iOS 27+: Rook's icon shows the new unread number
> - [ ] iOS 18 to 26: a banner arrives, and tapping it opens Rook

## Everyday use

- Open Rook at least once a month with push on. The relay removes a phone it has not heard from for 30 days. With push switched off, Rook does not contact the relay at all.
- Switching **Immediate Push Badges** off removes the Bark setup and your accounts from the relay. Switching it on again restores them, with a new sign-in per account.
- If Apple rejects your phone's push address at least 3 times over a day or more, the relay clears the Bark setup. Rook then says so, and tapping **Save Bark Settings** and opening Bark repairs it. Left for 14 days, the relay also removes your accounts.
- Once a day the relay recounts and sends the badge again, which repairs a missed update.
- Deleting your relay in Bark's **Server List** disconnects push.

## Part 7: Troubleshooting

To watch the relay's log while you try something:

```bash
npx --prefix worker wrangler tail -c worker/wrangler.local.toml --env prod
```

This live output shows request addresses, **including your secret Bark address**. Do not share it.

| What you see | Cause | Fix |
| --- | --- | --- |
| Bark shows **Decryption Failed** | Bark's key differs from Rook's, or wrong algorithm or mode | In Rook tap **Save Bark Settings**, then **Copy Key (60s)**. In Bark set **AES256** / **GCM**, paste, **Done**. **Send Test Push** |
| You replaced the key with **Generate** | The new key must be saved in both places | Same as above |
| **The relay rejected the enrollment secret.** (401) | Wrong or changed secret | Paste `ENROLL_SECRET` again. If lost, upload a new one (Part 3) |
| **The relay is not accepting new devices.** (403 or 503) | Enrollment is off, or `ENROLL_SECRET` is missing or shorter than 32 characters | Set `ENROLLMENT_ENABLED` to `"true"`, deploy, register, set it back. Check the secret was uploaded |
| **The relay has reached its device limit.** (`device_limit_reached`) | All device places are used | [Lost phone or full device list](setup.md#lost-phone-or-full-device-list) |
| **The relay rejected the Bark settings.** | The encryption key is not valid | Tap **Generate**, then **Save Bark Settings**, and give Bark the new key |
| **Too many requests.** | Rate limit | Wait a minute |
| **Install Bark first.** | Bark is missing | Install Bark, tap **Add to Bark** again |
| Bark says **Server address is invalid.** | The address was typed or copied incompletely | Use **Add to Bark**, or **Copy Bark Address** and paste all of it |
| **Bark is not connected yet.** | Bark has not registered with the relay | **Save Bark Settings** first, then **Add to Bark**, allow notifications in Bark and open Bark once |
| **Open Bark once, then try again.** | Apple rejected the old push address | Open Bark, then retry |
| **Push is not set up on the relay.** | The relay has no Bark setup or no push address | Tap **Save Bark Settings**, then open Bark once |
| **Apple rejected the relay's push key.**, or all badges stop and the log shows `push_key_rejected` | Missing or wrong `APNS_AUTH_KEY`, or Bark's published key changed | [Replace the push key](setup.md#barks-push-key). Wait up to 45 minutes before testing |
| **The relay answered with HTTP 400.** when turning push on | Wrong client secret or redirect address, or the sign-in code was refused | Upload the client secret again, and check the redirect addresses in the console and in `worker/wrangler.local.toml`. The relay's log has the reason: see [Why turning push on failed](#why-turning-push-on-failed) |
| **The relay answered with HTTP 403.** when turning push on | The mail permission was not allowed at sign-in. The log shows `oauth_scope_violation` | Tap **Retry Setup** or **Re-authorize** and allow everything the sign-in page asks for |
| **The relay answered with HTTP 409.** when turning push on | You signed in to another mailbox than the one in Rook, or the relay already has this mailbox | Tap **Retry Setup** or **Re-authorize** and choose the same mailbox |
| **The relay answered with HTTP 502.** when turning push on | A client secret is missing, or the mail watch could not start | Check that the client secrets are uploaded, `GMAIL_PUBSUB_TOPIC`, the Publisher role and that the Gmail API is enabled in Project 2. The relay's log has the reason: see [Why turning push on failed](#why-turning-push-on-failed) |
| **Finish Push Badge setup for …** | A sign-in was cancelled or failed | Tap **Retry Setup** |
| **Push Badges paused for … — Re-authorize** | The relay's sign-in expired | Tap **Re-authorize** |
| Google sign-in stops working after 7 days | An app was left in **Testing** | **Publish app** in both projects, then sign in again |
| **No sign-in ID yet** | Rook has no client ID for Google or Microsoft, or it can't read the one it has | Tap **Use My Own Sign-In IDs** (or open **Settings** > **Sign-In IDs**) to enter your own ID, or set `GOOGLE_IOS_CLIENT_IDS` / `MICROSOFT_IOS_CLIENT_ID` (Part 4) and build again |
| **Built-in Google IDs only work for the person who published this copy of Rook.** | Rook shows this after every cancelled or failed sign-in with a built-in Google ID, because it can't see Google's reason | If you cancelled, try again. If Google refused the account, tap **Use Another ID** if Rook offers it, or tap **Use My Own Sign-In IDs** to enter your own ID |
| **Google doesn't accept this sign-in ID.** | The client ID was deleted or switched off | Tap **Use Another ID** if Rook offers it, or tap **Use My Own Sign-In IDs** to enter a new client ID (Part 1) |
| `AADSTS7000218` or **Microsoft doesn't accept this sign-in ID.** at Microsoft sign-in | App 1 uses the **Web** platform, or it was deleted | Move the redirect URI to **Mobile and desktop applications**, or register App 1 again (Part 2) and enter the new ID under **Settings** > **Sign-In IDs** |
| SideStore: **invalid format** | Hidden `._` files in the `.ipa` | Pack it again with the `zip` command in Part 4 |
| **Failed to register bundle identifier** (Xcode) | The bundle ID is taken | Change `bundleIdPrefix` (Path A, step 2), and use the same ID in the Google iOS client |
| Rook no longer opens | The 7-day signature ended | Path A: press **Run** again. Path B: refresh in SideStore |
| Badge does not change while locked (iOS 27+) | Automation or settings | Check **Allow Running When Locked**, **Notification Center** on, **Require Face ID** off, **Automation** on |
| The badge changes, but the new mail appears only after opening Rook | Rook has not been opened since it was installed or updated, the iPhone has not been unlocked since a restart, or the network was slow | Unlock the iPhone and open Rook once. After that, new mail loads with the next push |
| **"Open in Rook?"** appears after tapping a notification | iOS asks before one app opens another | Tap **Open** |
| Badge is wrong or stuck | A missed update | Open Rook, or wait for the daily re-send |
| **This iPhone was removed from the relay** | Usually 30 days without contact | Enter the enrollment secret, tap **Save Bark Settings**, open Bark once, turn on **Immediate Push Badges** and sign in to each account |
| No sign of new mail at all | Automation, signature or push setup | Check the automation, then that Rook still opens, then **Send Test Push** |

### Why turning push on failed

For HTTP 400 and 502, the relay's log has a line with `"event":"push_setup_failed"`. It names the `provider` (`gmail` or `graph`, which is Outlook), the `step`, the `reason` and, if the failure came from the provider's answer, its HTTP status as `providerStatus`. It holds no address, token or ID.

| `reason` | Meaning | Fix |
| --- | --- | --- |
| `webhook_check_failed` | Microsoft tried to reach the relay and got no valid answer | Check `WORKER_BASE_URL`. Then look for a firewall or bot rule in front of the relay, for example in Cloudflare's **Security Events**: Microsoft's request has no user agent |
| `topic_check_failed` | Google could not use the Pub/Sub topic | Check `GMAIL_PUBSUB_TOPIC` and the Publisher role |
| `api_disabled` | The Gmail API is off | Enable it in Project 2 |
| `not_configured` | `GMAIL_PUBSUB_TOPIC` or `WORKER_BASE_URL` is empty | Set it in `worker/wrangler.local.toml` and deploy |
| `already_exists` | Microsoft still has a subscription for this mailbox | If another iPhone gets push for this mailbox, turn push off there first. Otherwise try again, and if it stays, wait up to 4 days, until the old one ends |
| `invalid_grant` | The provider refused the sign-in code | Tap **Retry Setup** or **Re-authorize**. If it stays, check the redirect address |
| `rate_limited`, `provider_error`, `no_answer`, `invalid_response` | The provider was busy, down or unreachable | Try again later |
| `google_token_exchange_failed`, `microsoft_token_exchange_failed` | The provider refused the relay's sign-in | `providerStatus` 401 usually means a wrong client secret, 400 a wrong redirect address. For 429 or 500 and above, try again later |
| `google_oauth_not_configured`, `microsoft_oauth_not_configured` | The relay's client ID or client secret is missing | Set both (Part 3), then deploy |
| `invalid_redirect_uri` | The app and the relay use different redirect addresses | Compare them with `worker/wrangler.local.toml` |
| `unexpected` | Usually a missing or wrong setting | Check that all secrets are uploaded and that `APNS_HOST` is unchanged |
| Anything else | A rarer cause | Look at `step` and, if there is one, `providerStatus` |

A line with `"event":"provider_cleanup_failed"` means the relay could not remove something it no longer needs, such as an old subscription. By itself it does not stop push, but an old Outlook subscription can lead to `already_exists`.

## Safety notes

- **Treat your Bark address like a password.** Bark's example links contain it, so never share them or a screenshot of them. Anyone who has the address can:
  - send your badge updates to another phone (they see only encrypted text);
  - silently stop your pushes by registering a different or dead push address. Left unnoticed for a day or more, this clears the setup, and the relay removes your accounts 14 days later;
  - with an older phone's push address as well, remove that older phone from the relay.

  If it leaked, follow [Bark address or encryption key](setup.md#bark-address-or-encryption-key).
- **A notification in Bark is never proof that Rook sent it.** Bark's push key is public and Bark also shows unencrypted pushes.
- **Never type a password into a page opened from a Bark notification.**
- **Rook's mail sign-ins can be used while the iPhone is locked**, from the first unlock after a restart. Loading mail after a push needs this. They stay on this iPhone and are never in a backup that another device can use. Rook's mail database has the same protection. It holds the list, previews, addresses, attachment names, the searchable text of mails you opened, and your drafts. Downloaded message files and attachments, the Bark key and the relay key are readable only while the iPhone is unlocked.
- Keep your `ENROLL_SECRET` and client IDs private. Sign-in returns through a custom link that iOS does not tie to one app, so a malicious app that knows your Microsoft app ID could start its own sign-in and, if you complete it, get your mail.
- **Before you delete Rook for good, remove each mail account in Rook, then tap Unregister Device** (section **Bark Push**). iOS can keep an app's sign-ins after the app is deleted, and the relay otherwise keeps access to your mail metadata until it removes the phone after 30 days.
