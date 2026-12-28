# Platform Verification Spikes

These spikes validate external platform behaviors that cannot be fully simulated locally. Run the release checks before release.

## Results: Bark badge chain (iOS 27.2)

These were run with a small test app signed with a free Apple ID, Bark 1.6.6 (AES256 / GCM / noPadding), and a private `bark-server` 2.4.1 or pushes sent straight to Apple with Bark's published key. Rook's relay and the Rook app were not part of them.

| Check | Result |
| --- | --- |
| Shortcuts automation on a Bark notification runs an app intent that sets the badge, phone unlocked and locked | Pass |
| Same value twice, a burst of three values, and `0` clearing the badge | Pass |
| Automation runs after more than 30 minutes locked, on battery | Pass |
| Bark with **Notification Center** off (with or without **Badges**) | The automation does not run |
| Removing Bark's notification with a background delete push | Unreliable: worked twice shortly after Bark had been opened, failed 8 of 8 in an unattended run on cellular |
| One update carrying Bark badge `0` | Does not remove the notification |
| An update with Bark badge `1`, then the same one with `0` five seconds later | Removes all of Bark's notifications, phone in use and locked (4 of 4). The automation ran once per pair |
| Apple accepts pushes signed with Bark's published key, topic `me.fin.bark`, sent from a Mac | Pass |
| Secure Enclave key on a free Apple ID | Created and used. Failed with `-25308` when iOS launched the app for an automation while locked, because the key is readable only when unlocked |
| `.ipa` zipped with macOS `._*` files | SideStore rejects it as an invalid format |

iOS labels used: trigger **When I receive a notification from** Bark with **Title contains** `Rook`, **Automation** on, **Notify** off; the action's text input set to the notification's **Body**; and in the shortcut's info under **Privacy**, **Allow Running When Locked** on.

Not tested: a delay shorter than 5 seconds, a phone that is offline when both pushes are sent, Low Power Mode, and Bark force-quit.

## Release checks

### 1. Deployed relay without a phone

Local `workerd` / `wrangler dev` lacks an HTTP/2 client (`cloudflare/workerd#4841`), so pushes to Apple **must** be verified on a deployed Worker. Run this before any other release check.

`scripts/smoke-relay.mjs` plays a phone (Node 22 or later, no packages). It enrolls a test device, has the relay push to a made-up token, judges Apple's answer and removes the device again. Put only the relay's `ENROLL_SECRET` in a private file outside the repository, and delete the file afterwards. The relay needs a free device place.

Set up the relay with [Part 0](../bark-install-guide.md#part-0-choose-your-worker-address-and-bundle-id) and [Part 3](../bark-install-guide.md#part-3-deploy-the-relay) of the install guide. This check needs no Google or Microsoft account: leave the Pub/Sub, Google and Microsoft values as they are and skip the two client secrets. On the first deploy, prove once that a pass really means Apple accepted the push key:

1. Before you deploy, put a wrong `APNS_KEY_ID` (10 other letters and digits) in `[env.prod.vars]` in `worker/wrangler.local.toml`. This is the one time to change an `APNS_*` value on purpose. Then deploy.
2. This must pass:
   ```bash
   node scripts/smoke-relay.mjs https://<WORKER_HOST> --secret-file <path> --expect-key-rejected
   ```
3. Put the right `APNS_KEY_ID` back, deploy, and wait 5 minutes.

Then run the normal test. Repeat it after later deploys, again after 5 minutes:

```bash
node scripts/smoke-relay.mjs https://<WORKER_HOST> --secret-file <path>
```

The relay can go on using old values for a while, and the result is then about those:

- **5 minutes after a deploy or a changed secret, unless the relay was never used before.** Cloudflare lets a running Durable Object [keep its old version](https://developers.cloudflare.com/durable-objects/deployments/durable-objects-code-updates/) that long. Wait before you run the script.
- **45 minutes after a new `APNS_AUTH_KEY` or `APNS_TEAM_ID` without a new `APNS_KEY_ID`.** The relay keeps its Apple sign-in token that long per Key ID.

| Exit code | Meaning |
| --- | --- |
| 0 | Passed. In the normal test: Apple accepted the push key and refused only the made-up token. Whether real pushes arrive, with the right `APNS_HOST` and `APNS_BUNDLE_ID`, only check 2 shows |
| 1 | A step failed, or the test device may be left on the relay. The message says which. If a device may be left, it also says how to revoke it |
| 2 | Wrong usage |
| 3 | The push key was rejected. The relay also answers this when it can't read `APNS_AUTH_KEY` and never asked Apple, so step 2 alone proves nothing: the normal test has to pass too |
| 4 | The relay can't reach Apple. A local relay with a readable `APNS_AUTH_KEY` always ends here |
| 5 | Apple gave another answer. Look for `bark_push_failed` in the relay log |
| 6 | The push key was accepted, but `--expect-key-rejected` was given |

The script reports whether the relay's Google and Microsoft sign-in IDs are set. "Set" means that the ID and its secret exist, not that sign-in works.

The normal test needs open enrollment. After you close it with `ENROLLMENT_ENABLED = "false"` and deploy, this checks that the relay runs and refuses new devices. It needs no secret:

```bash
node scripts/smoke-relay.mjs https://<WORKER_HOST> --expect-closed
```

### 2. Deployed relay → Bark

1. Follow the [install guide](../bark-install-guide.md) for everything check 1 left out: Part 1, Part 2 for Outlook.com, their values and secrets in Part 3, a new deploy, then Part 4.
2. Connect Bark through **Add to Bark** (an address with a path).
3. Tap **Send Test Push** and confirm the notification arrives decrypted.

This shows that Workers can reach Apple's push service, that Bark's published key works, and that the payload matches `bark-server`'s. If you change the push key first, mind the waiting times in check 1.

### 3. Real Rook build and real mail

With the automation set up:

- A new message raises Rook's badge with the phone locked, also after a long idle.
- Reading the mail on a computer clears the badge. Rook shows no startup error, and no stale local count overwrites the badge.
- Let the automation launch Rook while the phone is locked, then unlock, open Rook and confirm it loads.
- The Bark entry disappears a few seconds after a badge update, locked and unlocked.
- **Mail after a push:** after installing an update, open Rook once. Lock the phone, send yourself a mail and wait for the badge. Turn on Airplane Mode, then open Rook: the mail is already in the list.
- The same after a restart: before the first unlock only the badge may change. After unlocking once and locking again, new mail loads. No account asks for a new sign-in.
- Send three mails a few seconds apart with the phone locked. The badge follows each one without a long delay, and all three are in the list.
- **Release gate:** put the phone in Airplane Mode, cause a badge change, then reconnect. The badge itself must update, not only the notification.

### 4. Personal Outlook.com

Personal Outlook.com accounts sometimes expose secondary aliases via `/beta/me/profile/emails`, and Graph `sendMail` may rewrite `from:` to the primary address depending on account configuration.

Run the non-blocking spike script with a delegated Graph token (`Mail.Read`, `Mail.Send`, `User.Read`):

```bash
GRAPH_ACCESS_TOKEN="<token>" \
TEST_TO_EMAIL="recipient@example.com" \
./scripts/spike-outlook-alias.sh --send-alias "alias@outlook.com"
```

Record whether `/beta/me/profile/emails` returns the alias and whether the received message preserves the `From:` header. Rook isolates this behind per-alias `sendSupported` configuration in `Alias`.

On a build signed with a free Apple ID, also confirm that sign-in completes through `com.rookmail.rook://oauth/microsoft/ios`, and that turning on push completes through the relay's `302` redirect.
