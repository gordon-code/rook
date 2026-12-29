# Rook

Rook is an iOS 18+ email client (`ios/`) paired with your own Cloudflare Worker push-badge relay (`worker/`), supporting OAuth-only Gmail, Google Workspace, and Personal Outlook.com accounts. It builds and runs with a free Apple ID: push badges arrive as end-to-end encrypted notifications in the free [Bark](https://apps.apple.com/app/id1403753865) app, and on iOS 27 or later a Shortcuts automation puts the count on Rook's own icon.

**New here? Start with the [install guide](docs/bark-install-guide.md).**

## Architecture

- **`ios/`**: Swift 6 iOS 18+ app (`Rook`) generated from `ios/project.yml` via XcodeGen, structured around six local Swift packages (`MailCore`, `MailStore`, `MailProviders`, `MailSync`, `MailRenderer`, `MailUI`) plus the `RookUITests` XCUITest target. Local persistence uses GRDB WAL + FTS5 and per-account encrypted disk storage. The app registers with the relay using an enrollment secret and proof of possession of its Secure Enclave P-256 key, then signs every request with that key.
- **`worker/`**: Cloudflare Worker (`rook-relay`) with D1 (`DB`), SQLite-backed Durable Objects (`UserRelayDO` per device, `ApnsAuthDO` singleton for caching the Apple push token), and rate limiting (`ENROLL_RATE_LIMITER`). It acts as the Bark app's server and sends AES-256-GCM encrypted unread counts to Apple for Bark. It reads mail metadata only and stores zero plaintext email content or addresses.

## Local Development

### iOS

```bash
# Generate Rook.xcodeproj, build once, then run all package tests followed by the UI tests
./scripts/test-ios.sh

# Run only the package tests, or only the UI tests
./scripts/test-ios.sh --unit-only
./scripts/test-ios.sh --ui-only

# Run one package or the UI suite, optionally narrowed with -only-testing selectors
./scripts/test-ios.sh MailStore -only-testing:MailStoreTests/MailStoreTests/testMigrationsRunCleanly
./scripts/test-ios.sh UITests

# Lint Swift formatting
swift format lint --strict --recursive ios/
```

The script picks the newest iOS 18+ iPhone Simulator, or the one in `SIM_UDID`. It shuts down a Simulator it had to boot and leaves one that was already running alone. Parallel worktrees must each set a different `SIM_UDID`. `SPM_CACHE_PATH` and `DERIVED_DATA_PATH` move the cloned packages and the build products.

### Cloudflare Worker

```bash
npm --prefix worker install
npm --prefix worker run typecheck
npm --prefix worker run lint
npm --prefix worker test
node --test scripts/smoke-relay.test.mjs
```

### Unsigned IPA

`scripts/package-ipa.sh` makes the Release build that SideStore signs on the phone, and `scripts/verify-ipa.sh` checks the finished file. See [Build an unsigned IPA](docs/setup.md#build-an-unsigned-ipa).

### SideStore Source

`scripts/build-source.mjs` builds the file that SideStore reads to install and update Rook. It combines the store text in `release/source/listing.json` with every published GitHub release tagged `vX.Y.Z`; drafts and pre-releases are left out. If anything about a release does not add up, it writes nothing. It needs Node.js 24.2 or later.

```bash
node --test scripts/build-source.test.mjs

# Build the site from the current releases into a new folder
node scripts/build-source.mjs --out .build/source
```

The source's address is `https://rook.gordoncode.dev/source.json`. SideStore recognizes a source only by its address, so it must never change. The domain is not connected to GitHub Pages yet, so do not share the address before it answers.

### Pre-commit Hooks

Install [prek](https://github.com/j178/prek), [uv](https://docs.astral.sh/uv/) and betterleaks (`brew install betterleaks`), then run `prek install`. `prek.toml` runs `swift format` first, then these read-only checks:

- `swift format lint`, and Worker `typecheck` + `lint`
- `check-webkit-store`: rejects Swift code that could give a web view a persistent or shared website data store
- `check-notices`: rejects a Swift package dependency without its licence text in `ios/App/Resources/ThirdPartyNotices.txt`, which the app shows under **Settings → Licences**
- `block-secret-files`: rejects key files, signing assets and local config files by name
- `block-secret-patterns` and `betterleaks`: scan file contents and staged changes for secrets, fully offline
- `check-placeholders`: rejects real deployment values in tracked config; see [Keep Real Values Out of Git](docs/setup.md#keep-real-values-out-of-git)

## CI Workflows

The three CI workflows run on pushes to `main`, on pull requests to `main`, and on demand; Security CI also covers pull requests to other branches. A pull request can merge into `main` only when it is up to date and three gate jobs pass: `security`, `ios`, and `worker`. Each gate reports a result even when its checks are skipped. After retargeting a pull request to `main`, push to it or close and reopen it so the gates run.

GitHub cancels a macOS job that gets no runner within about 15 minutes, which fails the `ios` gate. If a macOS job was cancelled before any step ran, use **Re-run failed jobs**.

- **`.github/workflows/security-ci.yml`** (gate `security`): Runs on every PR; repeats the secret, placeholder, WebKit store and licence text checks from `prek.toml` over all tracked files and the PR's commits.
- **`.github/workflows/worker-ci.yml`** (gate `worker`): A `changes` job skips the checks on a pull request that touches nothing under `worker/`, `scripts/smoke-relay*.mjs`, or this workflow; otherwise `worker-checks` runs `npm ci`, `typecheck`, `lint`, `test`, and the tests of `scripts/smoke-relay.mjs` on `ubuntu-latest`.
- **`.github/workflows/ios-ci.yml`** (gate `ios`): A `changes` job skips the iOS jobs on a pull request that touches nothing under `ios/`, `scripts/test-ios.sh`, `.swift-format`, or this workflow. Otherwise `swift-format` lints in a Swift container on Linux while `ios-unit-tests` and `ios-ui-tests` run in parallel on `macos-26`, each through `./scripts/test-ios.sh`.
- **`.github/workflows/candidate.yml`** (no gate): Builds an IPA to try on a phone before a release. Start it by hand on `main`; it refuses any other branch. The version is `0.0.<run number>`, below every release. The app holds the sign-in IDs and the relay address from the repository variables `ROOK_GOOGLE_IOS_CLIENT_IDS`, `ROOK_MICROSOFT_IOS_CLIENT_ID` and `ROOK_RELAY_HOST`; see [Build an unsigned IPA](docs/setup.md#build-an-unsigned-ipa). Without the sign-in IDs it can't add an account. It never holds the relay's IDs for push, so it can't turn push on for an account. It replaces the Rook on the phone, so don't install it over one you use if the IDs are missing, if you still want to turn on push there, or if that phone uses another relay than `ROOK_RELAY_HOST`. The IPA and `rook-release.json` stay in the run's `rook-ipa` artifact for 14 days, and the debug symbols in `rook-symbols`. Download both if you install it: without the symbols, a crash report can't be read. On a pull request that touches the packaging, it makes and checks the same build but keeps nothing.
- **`.github/workflows/build-ipa.yml`** (no gate): The build that `candidate.yml` calls: `scripts/package-ipa.sh`, then `scripts/verify-ipa.sh`, on `macos-26` and without a cache. It also fails if `ios/App/Info.plist` does not match `ios/project.yml`. On a pull request it runs `scripts/verify-ipa.test.sh` too.
- **`.github/workflows/source.yml`** (no gate): Tests `scripts/build-source.mjs` and builds the SideStore source. On `main` it then publishes the result to GitHub Pages. It runs when the store text, the script or the workflow changes, and on demand. If `vX.Y.Z` tags exist but every release is missing, a draft or a pre-release, it refuses to publish an empty app list, because phones with Rook would lose their update source. If a release is still on its way, start a new run afterwards; to publish the empty list on purpose, start it with `allow_empty`. A failed run leaves the published site as it was. Start a new run then, too: re-running the old one could publish an outdated list.

## Documentation

- [Install Guide](docs/bark-install-guide.md)
- [Cloud & OAuth Setup + Secret Rotation Runbooks](docs/setup.md)
- [Platform Verification Spikes](docs/spikes/README.md)

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
