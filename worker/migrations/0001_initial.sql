-- Initial D1 schema for Rook Cloudflare Worker Push Relay
-- Zero plaintext email addresses are stored in D1.

CREATE TABLE IF NOT EXISTS device_public_keys (
  device_id TEXT PRIMARY KEY,
  public_key_jwk TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  bark_key_lookup TEXT,
  bark_token_lookup TEXT,
  revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_device_public_keys_bark
  ON device_public_keys (bark_key_lookup);

CREATE INDEX IF NOT EXISTS idx_device_public_keys_bark_token
  ON device_public_keys (bark_token_lookup);

CREATE TABLE IF NOT EXISTS attest_challenges (
  challenge TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attest_challenges_expires
  ON attest_challenges (expires_at);

CREATE TABLE IF NOT EXISTS webhook_routes (
  device_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  lookup_key TEXT NOT NULL,
  client_state_hash TEXT,
  next_renewal_at INTEGER,
  status TEXT NOT NULL,
  PRIMARY KEY (device_id, account_id)
);

CREATE INDEX IF NOT EXISTS idx_webhook_routes_lookup
  ON webhook_routes (provider, lookup_key);

CREATE INDEX IF NOT EXISTS idx_webhook_routes_status_renewal
  ON webhook_routes (status, next_renewal_at);

CREATE TABLE IF NOT EXISTS replay_nonces (
  device_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (device_id, nonce)
);

CREATE INDEX IF NOT EXISTS idx_replay_nonces_expires
  ON replay_nonces (expires_at);

CREATE TABLE IF NOT EXISTS cron_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
