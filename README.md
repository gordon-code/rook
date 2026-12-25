# Rook

Rook is an iOS 18+ email client (`ios/`) paired with your own Cloudflare Worker push-badge relay (`worker/`), supporting OAuth-only Gmail, Google Workspace, and Personal Outlook.com accounts. It builds and runs with a free Apple ID: push badges arrive as end-to-end encrypted notifications in the free [Bark](https://apps.apple.com/app/id1403753865) app, and on iOS 27 or later a Shortcuts automation puts the count on Rook's own icon.

**New here? Start with the [install guide](docs/bark-install-guide.md).**

## Architecture

- **`ios/`**: Swift 6 iOS 18+ app (`Rook`) generated from `ios/project.yml` via XcodeGen, structured around six local Swift packages (`MailCore`, `MailStore`, `MailProviders`, `MailSync`, `MailRenderer`, `MailUI`) plus the `RookUITests` XCUITest target. Local persistence uses GRDB WAL + FTS5 and per-account encrypted disk storage. The app registers with the relay using an enrollment secret and proof of possession of its Secure Enclave P-256 key, then signs every request with that key.
- **`worker/`**: Cloudflare Worker (`rook-relay`) with D1 (`DB`), SQLite-backed Durable Objects (`UserRelayDO` per device, `ApnsAuthDO` singleton for caching the Apple push token), and rate limiting (`ENROLL_RATE_LIMITER`). It acts as the Bark app's server and sends AES-256-GCM encrypted unread counts to Apple for Bark. It reads mail metadata only and stores zero plaintext email content or addresses.

## Local Development

### iOS

```bash
# Generate Rook.xcodeproj and run full Simulator build + package tests
./scripts/test-ios.sh

# Run a targeted package or UI test suite
./scripts/test-ios.sh MailStore -only-testing:MailStoreTests/MailStoreTests/testMigrationsRunCleanly
./scripts/test-ios.sh UITests

# Lint Swift formatting
swift format lint --strict --recursive ios/
```

### Cloudflare Worker

```bash
npm --prefix worker install
npm --prefix worker run typecheck
npm --prefix worker run lint
npm --prefix worker test
```

### Pre-commit Hooks

Install [prek](https://github.com/j178/prek), [uv](https://docs.astral.sh/uv/) and betterleaks (`brew install betterleaks`), then run `prek install`. `prek.toml` runs `swift format` first, then these read-only checks:

- `swift format lint`, and Worker `typecheck` + `lint`
- `block-secret-files`: rejects key files, signing assets and local config files by name
- `block-secret-patterns` and `betterleaks`: scan file contents and staged changes for secrets, fully offline
- `check-placeholders`: rejects real deployment values in tracked config; see [Keep Real Values Out of Git](docs/setup.md#keep-real-values-out-of-git)

## CI Workflows

- **`.github/workflows/security-ci.yml`**: Runs on every PR; repeats the secret and placeholder checks from `prek.toml` over all tracked files and the PR's commits.
- **`.github/workflows/worker-ci.yml`**: Path-filtered on `worker/**`; runs `npm ci`, `typecheck`, `lint`, and `test` on `ubuntu-latest`.
- **`.github/workflows/ios-ci.yml`**: Path-filtered on `ios/**`, `scripts/test-ios.sh`, and `.swift-format`; selects the newest installed Xcode (26+) on `macos-26`, runs `swift format lint --strict --recursive ios/`, and runs `./scripts/test-ios.sh`.

## Documentation

- [Install Guide](docs/bark-install-guide.md)
- [Cloud & OAuth Setup + Secret Rotation Runbooks](docs/setup.md)
- [Platform Verification Spikes](docs/spikes/README.md)

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
