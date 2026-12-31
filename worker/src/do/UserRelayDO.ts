import { DurableObject } from "cloudflare:workers";
import { APNS_TOKEN_REGEX, HttpBarkClient, type PushClient } from "../bark/client";
import {
  apnsTokenHashPrefix,
  computeBarkLookup,
  computeWebhookLookupKey,
  decryptBarkConfig,
  decryptBarkToken,
  decryptRefreshToken,
  encryptBarkConfig,
  encryptBarkToken,
  encryptRefreshToken,
  logSecurityEvent,
} from "../crypto";
import {
  describeFailure,
  type FailureReason,
  logCleanupFailure,
  logSetupFailure,
  ProviderRequestError,
  type SetupStep,
} from "../providers/failure";
import {
  exchangeGoogleAuthCode,
  fetchGmailUnreadCount,
  InvalidGrantError,
  OAuthValidationError,
  refreshGoogleAccessToken,
  revokeGoogleToken,
  ScopeViolationError,
  startGmailWatch,
  stopGmailWatch,
} from "../providers/gmail";
import {
  createGraphSubscription,
  deleteGraphSubscription,
  exchangeMicrosoftAuthCode,
  fetchGraphUnreadCount,
  GraphSubscriptionNotFoundError,
  refreshMicrosoftAccessToken,
  renewGraphSubscription,
} from "../providers/graph";
import type {
  AccountSeedInput,
  AccountStatus,
  AccountStatusDTO,
  BarkConfig,
  Env,
  GraphLifecycleEvent,
  ProviderKind,
  PushSendResult,
  RegisterAccountInput,
  RegisterAccountResult,
} from "../types";

const DEBOUNCE_MS = 400;
const RENEWAL_LEAD_SECONDS = 86_400; // 24 hours before expiry
const RENEWAL_RETRY_BACKOFF_SECONDS = 900; // 15 minutes retry floor on failed/unconfigured renewal
// When an account's watch is due for renewal: at the regular time or at a pending retry, whichever is
// earlier. A retry set once the regular time had passed counts alone, or it would be due at once.
const RENEWAL_DUE_SQL = `CASE
  WHEN renewal_retry_after - ${String(RENEWAL_RETRY_BACKOFF_SECONDS)} >= watch_expires_at - ${String(RENEWAL_LEAD_SECONDS)}
  THEN renewal_retry_after
  ELSE MIN(COALESCE(renewal_retry_after, watch_expires_at), watch_expires_at - ${String(RENEWAL_LEAD_SECONDS)})
END`;
const REFRESH_RETRY_MS = 900_000; // 15 minutes base backoff until a failed webhook refresh runs again
const MAX_REFRESH_RETRIES = 6; // 15m -> 30m -> 1h -> 2h -> 4h -> 8h, then wait for cron or next webhook
const UNINSTALL_GRACE_SECONDS = 14 * 86_400; // 14 days
// Gap between a silent badge push and the push that clears its notification.
const BARK_CLEAR_DELAY_MS = 5_000;
// The setup is cleared only after this many rejections of the push token, spread over this long.
const BARK_REJECTIONS_BEFORE_CLEAR = 3;
const BARK_REJECTION_SPAN_SECONDS = 86_400;
const ACCOUNT_ID_REGEX = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * Like Promise.all, but waits for both, so that both failures are logged before the answer.
 * `undoFirst` runs when only the second one failed.
 */
async function allSettledOrThrow<A, B>(
  first: Promise<A>,
  second: Promise<B>,
  undoFirst?: (value: A) => Promise<void>,
): Promise<[A, B]> {
  const [a, b] = await Promise.allSettled([first, second]);
  if (a.status === "fulfilled" && b.status === "rejected") {
    await undoFirst?.(a.value);
  }
  return Promise.all([first, second]);
}

export type AccountRow = {
  account_id: string;
  provider: ProviderKind;
  provider_subject: string;
  lookup_key: string;
  enc_refresh_token: string;
  key_version: number;
  unread_count: number;
  last_history_id: string | null;
  debounce_due_at: number | null;
  refresh_retry_count: number;
  watch_expires_at: number | null;
  renewal_retry_after: number | null;
  subscription_id: string | null;
  client_state_hash: string | null;
  status: AccountStatus;
};

type DeviceStateRow = {
  id: number;
  device_id: string | null;
  enc_bark_config: string | null;
  bark_key_version: number | null;
  enc_bark_token: string | null;
  bark_token_key_version: number | null;
  bark_key_lookup: string | null;
  bark_clear_due_at: number | null;
  bark_cleared_at: number | null;
  bark_reject_count: number;
  bark_first_rejected_at: number | null;
  retired_at: number | null;
  last_sent_badge: number | null;
};

export type BarkTestResult = PushSendResult | { status: "not_configured" | "not_connected" };

export interface ProviderHooks {
  refreshUnreadCount?: (account: AccountRow) => Promise<number | null>;
  renewAccountWatch?: (account: AccountRow) => Promise<{
    watchExpiresAt: number;
    lookupKey?: string | null;
    subscriptionId?: string | null;
    clientStateHash?: string | null;
  } | null>;
  teardownAccount?: (account: AccountRow, options?: { skipGmailStop?: boolean }) => Promise<void>;
}

export class UserRelayDO extends DurableObject<Env> {
  private readonly sql: SqlStorage;
  private readonly accountOpChains = new Map<string, Promise<void>>();
  private pushChain: Promise<void> = Promise.resolve();
  private tokenChain: Promise<void> = Promise.resolve();
  private pushClientOverride: PushClient | null = null;
  private providerHooks: ProviderHooks = {};
  private deviceIdCache: string | null = null;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.ensureSchema();
    this.persistDeviceId();
  }

  private ensureSchema(): void {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS accounts (
        account_id TEXT PRIMARY KEY,
        provider TEXT NOT NULL,
        provider_subject TEXT NOT NULL,
        lookup_key TEXT NOT NULL,
        enc_refresh_token TEXT NOT NULL,
        key_version INTEGER NOT NULL,
        unread_count INTEGER NOT NULL DEFAULT 0,
        last_history_id TEXT,
        debounce_due_at INTEGER,
        refresh_retry_count INTEGER NOT NULL DEFAULT 0,
        watch_expires_at INTEGER,
        renewal_retry_after INTEGER,
        subscription_id TEXT,
        client_state_hash TEXT,
        status TEXT NOT NULL,
        UNIQUE(provider, provider_subject)
      );

      CREATE TABLE IF NOT EXISTS device_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        device_id TEXT,
        enc_bark_config TEXT,
        bark_key_version INTEGER,
        enc_bark_token TEXT,
        bark_token_key_version INTEGER,
        bark_key_lookup TEXT,
        bark_clear_due_at INTEGER,
        bark_cleared_at INTEGER,
        bark_reject_count INTEGER NOT NULL DEFAULT 0,
        bark_first_rejected_at INTEGER,
        retired_at INTEGER,
        last_sent_badge INTEGER
      );

      INSERT OR IGNORE INTO device_state (id) VALUES (1);
    `);

    const accountCols = this.sql
      .exec<{ name: string }>("PRAGMA table_info(accounts)")
      .toArray();
    if (!accountCols.some((col) => col.name === "refresh_retry_count")) {
      this.sql.exec(
        "ALTER TABLE accounts ADD COLUMN refresh_retry_count INTEGER NOT NULL DEFAULT 0",
      );
    }
  }

  private persistDeviceId(deviceId?: string): void {
    const resolved = deviceId?.trim() || this.ctx.id.name?.trim();
    if (!resolved) {
      return;
    }
    this.deviceIdCache = resolved;
    this.sql.exec(
      "UPDATE device_state SET device_id = ? WHERE id = 1 AND (device_id IS NULL OR device_id != ?)",
      resolved,
      resolved,
    );
  }

  setPushClientForTest(client: PushClient | null): void {
    this.pushClientOverride = client;
  }

  setProviderHooksForTest(hooks: ProviderHooks): void {
    this.providerHooks = hooks;
  }

  setDeviceIdForTest(deviceId: string): void {
    this.persistDeviceId(deviceId);
  }

  private getPushClient(): PushClient {
    return this.pushClientOverride ?? new HttpBarkClient(this.env);
  }

  private getDeviceId(): string {
    if (this.deviceIdCache) {
      return this.deviceIdCache;
    }
    const row = this.sql
      .exec<{ device_id: string | null }>(
        "SELECT device_id FROM device_state WHERE id = 1",
      )
      .toArray()[0];
    if (row?.device_id) {
      this.deviceIdCache = row.device_id;
      return row.device_id;
    }
    const name = this.ctx.id.name;
    if (name && name.length > 0) {
      this.persistDeviceId(name);
      return name;
    }
    return this.ctx.id.toString();
  }

  getDeviceState(): DeviceStateRow {
    // ensureSchema() seeds the single row
    return this.sql.exec<DeviceStateRow>("SELECT * FROM device_state WHERE id = 1").one();
  }

  private isRetired(): boolean {
    return this.getDeviceState().retired_at !== null;
  }

  private countAccounts(where = "1 = 1", ...bindings: number[]): number {
    return this.sql
      .exec<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM accounts WHERE ${where}`, ...bindings)
      .one().cnt;
  }

  getAccountForTest(accountId: string): AccountRow | null {
    const row = this.sql
      .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", accountId)
      .toArray()[0];
    return row ?? null;
  }

  computeTotalBadge(): number {
    const row = this.sql
      .exec<{ total: number }>(
        "SELECT COALESCE(SUM(unread_count), 0) AS total FROM accounts WHERE status IN ('active', 'reauth_required')",
      )
      .one();
    return Math.max(0, row.total);
  }

  listAccountStatuses(): AccountStatusDTO[] {
    const rows = this.sql
      .exec<{ account_id: string; status: AccountStatus }>(
        "SELECT account_id, status FROM accounts ORDER BY account_id ASC",
      )
      .toArray();
    return rows.map((r) => ({
      accountId: r.account_id,
      status: r.status,
    }));
  }

  getDeviceStatus(): { accounts: AccountStatusDTO[]; barkConfigured: boolean } {
    const state = this.getDeviceState();
    return {
      accounts: this.listAccountStatuses(),
      barkConfigured: state.enc_bark_config !== null && state.enc_bark_token !== null,
    };
  }

  seedAccountForTest(input: AccountSeedInput): void {
    this.sql.exec(
      `INSERT INTO accounts (
        account_id, provider, provider_subject, lookup_key,
        enc_refresh_token, key_version, unread_count, last_history_id,
        debounce_due_at, watch_expires_at, subscription_id, client_state_hash, status
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(account_id) DO UPDATE SET
        provider = excluded.provider,
        provider_subject = excluded.provider_subject,
        lookup_key = excluded.lookup_key,
        enc_refresh_token = excluded.enc_refresh_token,
        key_version = excluded.key_version,
        unread_count = excluded.unread_count,
        last_history_id = excluded.last_history_id,
        debounce_due_at = excluded.debounce_due_at,
        watch_expires_at = excluded.watch_expires_at,
        subscription_id = excluded.subscription_id,
        client_state_hash = excluded.client_state_hash,
        status = excluded.status`,
      input.accountId,
      input.provider,
      input.providerSubject,
      input.lookupKey,
      input.encRefreshToken,
      input.keyVersion,
      input.unreadCount,
      input.lastHistoryId ?? null,
      input.debounceDueAt ?? null,
      input.watchExpiresAt ?? null,
      input.subscriptionId ?? null,
      input.clientStateHash ?? null,
      input.status ?? "active",
    );
  }

  private async upsertD1Route(account: AccountRow): Promise<void> {
    if (this.isRetired()) {
      return;
    }
    const deviceId = this.getDeviceId();
    await this.env.DB.prepare(
      `INSERT INTO webhook_routes (
        device_id, account_id, provider, lookup_key, client_state_hash, next_renewal_at, status
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(device_id, account_id) DO UPDATE SET
        provider = excluded.provider,
        lookup_key = excluded.lookup_key,
        client_state_hash = excluded.client_state_hash,
        next_renewal_at = excluded.next_renewal_at,
        status = excluded.status`,
    )
      .bind(
        deviceId,
        account.account_id,
        account.provider,
        account.lookup_key,
        account.client_state_hash,
        account.status === "active" ? account.watch_expires_at : null,
        account.status,
      )
      .run();
  }

  async syncRoutesToD1(): Promise<number> {
    const deviceId = this.getDeviceId();

    interface D1RouteRow {
      account_id: string;
      provider: string;
      lookup_key: string;
      client_state_hash: string | null;
      next_renewal_at: number | null;
      status: string;
    }

    // Fetch D1 state BEFORE reading DO SQLite so concurrent RPCs cannot interleave
    // between snapshotting DO state and building D1 batch statements.
    const d1Rows = await this.env.DB.prepare(
      "SELECT account_id, provider, lookup_key, client_state_hash, next_renewal_at, status FROM webhook_routes WHERE device_id = ?",
    )
      .bind(deviceId)
      .all<D1RouteRow>();

    // A retired device keeps no routes
    const doAccounts = this.isRetired()
      ? []
      : this.sql.exec<AccountRow>("SELECT * FROM accounts").toArray();
    const doAccountIds = new Set(doAccounts.map((a) => a.account_id));

    const existingByAccountId = new Map<string, D1RouteRow>();
    for (const row of d1Rows.results) {
      existingByAccountId.set(row.account_id, row);
    }

    const statements: D1PreparedStatement[] = [];
    const upsertStmt = this.env.DB.prepare(
      `INSERT INTO webhook_routes (
        device_id, account_id, provider, lookup_key, client_state_hash, next_renewal_at, status
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(device_id, account_id) DO UPDATE SET
        provider = excluded.provider,
        lookup_key = excluded.lookup_key,
        client_state_hash = excluded.client_state_hash,
        next_renewal_at = excluded.next_renewal_at,
        status = excluded.status`,
    );

    for (const acct of doAccounts) {
      const nextRenewalAt = acct.status === "active" ? acct.watch_expires_at : null;
      const existing = existingByAccountId.get(acct.account_id);
      const isUnchanged =
        existing !== undefined &&
        existing.provider === acct.provider &&
        existing.lookup_key === acct.lookup_key &&
        (existing.client_state_hash ?? null) === (acct.client_state_hash ?? null) &&
        (existing.next_renewal_at ?? null) === (nextRenewalAt ?? null) &&
        existing.status === acct.status;
      if (isUnchanged) {
        continue;
      }
      statements.push(
        upsertStmt.bind(
          deviceId,
          acct.account_id,
          acct.provider,
          acct.lookup_key,
          acct.client_state_hash,
          nextRenewalAt,
          acct.status,
        ),
      );
    }

    const deleteStmt = this.env.DB.prepare(
      "DELETE FROM webhook_routes WHERE device_id = ? AND account_id = ?",
    );
    for (const row of d1Rows.results) {
      if (!doAccountIds.has(row.account_id)) {
        statements.push(deleteStmt.bind(deviceId, row.account_id));
      }
    }

    if (statements.length > 0) {
      await this.env.DB.batch(statements);
    }
    return statements.length;
  }

  private async decryptAccountRefreshToken(acct: AccountRow): Promise<string> {
    return decryptRefreshToken(
      this.env,
      {
        deviceId: this.getDeviceId(),
        accountId: acct.account_id,
        provider: acct.provider,
        providerSubject: acct.provider_subject,
      },
      acct.enc_refresh_token,
      acct.key_version,
    );
  }

  private async maybeRotateRefreshToken(
    acct: AccountRow,
    currentRefreshToken: string,
    nextRefreshToken?: string,
  ): Promise<void> {
    const targetKeyVersion = this.env.TOKEN_ENCRYPTION_KEY_V2?.trim() ? 2 : 1;
    const tokenChanged = Boolean(nextRefreshToken && nextRefreshToken !== currentRefreshToken);
    const needsKeyUpgrade = acct.key_version < targetKeyVersion;
    if (!tokenChanged && !needsKeyUpgrade) {
      return;
    }
    const tokenToStore = tokenChanged && nextRefreshToken ? nextRefreshToken : currentRefreshToken;
    const encrypted = await encryptRefreshToken(
      this.env,
      {
        deviceId: this.getDeviceId(),
        accountId: acct.account_id,
        provider: acct.provider,
        providerSubject: acct.provider_subject,
      },
      tokenToStore,
    );
    this.sql.exec(
      "UPDATE accounts SET enc_refresh_token = ?, key_version = ? WHERE account_id = ?",
      encrypted.ciphertext,
      encrypted.keyVersion,
      acct.account_id,
    );
  }

  private async reencryptTokensIfKeyRotated(): Promise<void> {
    if (!this.env.TOKEN_ENCRYPTION_KEY_V2?.trim()) {
      return;
    }
    const legacyAccounts = this.sql
      .exec<AccountRow>(
        "SELECT * FROM accounts WHERE key_version < 2 AND enc_refresh_token != '' AND status = 'active'",
      )
      .toArray();
    for (const acct of legacyAccounts) {
      try {
        await this.serializeAccountOp(acct.account_id, async () => {
          const fresh = this.sql
            .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", acct.account_id)
            .toArray()[0];
          if (!fresh || fresh.key_version >= 2 || fresh.enc_refresh_token === "") {
            return;
          }
          const plaintext = await this.decryptAccountRefreshToken(fresh);
          const reencrypted = await encryptRefreshToken(
            this.env,
            {
              deviceId: this.getDeviceId(),
              accountId: fresh.account_id,
              provider: fresh.provider,
              providerSubject: fresh.provider_subject,
            },
            plaintext,
            2,
          );
          this.sql.exec(
            "UPDATE accounts SET enc_refresh_token = ?, key_version = ? WHERE account_id = ?",
            reencrypted.ciphertext,
            reencrypted.keyVersion,
            fresh.account_id,
          );
        });
      } catch (err) {
        logSecurityEvent({
          event: "token_key_reencrypt_failed",
          outcome: "error",
          deviceId: this.getDeviceId(),
          accountId: acct.account_id,
          provider: acct.provider,
          reason: err instanceof Error ? err.message : "reencrypt_error",
        });
      }
    }

    await this.reencryptBarkSecrets();
  }

  private async reencryptBarkSecrets(): Promise<void> {
    const state = this.getDeviceState();
    const deviceId = this.getDeviceId();
    // Each write is conditional on the ciphertext that was read, so a concurrent save or clear wins.
    try {
      if (state.enc_bark_config !== null && (state.bark_key_version ?? 1) < 2) {
        const config = await decryptBarkConfig(
          this.env,
          deviceId,
          state.enc_bark_config,
          state.bark_key_version ?? 1,
        );
        const encrypted = await encryptBarkConfig(this.env, deviceId, config);
        this.sql.exec(
          "UPDATE device_state SET enc_bark_config = ?, bark_key_version = ? WHERE id = 1 AND enc_bark_config = ?",
          encrypted.ciphertext,
          encrypted.keyVersion,
          state.enc_bark_config,
        );
      }
      if (state.enc_bark_token !== null && (state.bark_token_key_version ?? 1) < 2) {
        const token = await decryptBarkToken(
          this.env,
          deviceId,
          state.enc_bark_token,
          state.bark_token_key_version ?? 1,
        );
        const encrypted = await encryptBarkToken(this.env, deviceId, token);
        this.sql.exec(
          "UPDATE device_state SET enc_bark_token = ?, bark_token_key_version = ? WHERE id = 1 AND enc_bark_token = ?",
          encrypted.ciphertext,
          encrypted.keyVersion,
          state.enc_bark_token,
        );
      }
    } catch (err) {
      logSecurityEvent({
        event: "bark_key_reencrypt_failed",
        outcome: "error",
        deviceId,
        reason: err instanceof Error ? err.message : "reencrypt_error",
      });
    }
  }

  async handleInvalidGrant(accountId: string): Promise<void> {
    const deviceId = this.getDeviceId();
    this.sql.exec(
      `UPDATE accounts SET
        enc_refresh_token = '',
        status = 'reauth_required',
        watch_expires_at = NULL,
        renewal_retry_after = NULL,
        debounce_due_at = NULL,
        refresh_retry_count = 0
       WHERE account_id = ?`,
      accountId,
    );
    await this.env.DB.prepare(
      "UPDATE webhook_routes SET status = 'reauth_required', next_renewal_at = NULL WHERE device_id = ? AND account_id = ?",
    )
      .bind(deviceId, accountId)
      .run();

    logSecurityEvent({
      event: "account_reauth_required",
      outcome: "deny",
      reason: "invalid_grant",
      deviceId,
      accountId,
    });
  }

  private async handleScopeViolation(
    acct: AccountRow,
    refreshToken: string | null,
    reason: string,
  ): Promise<void> {
    const deviceId = this.getDeviceId();
    if (acct.provider === "gmail" && refreshToken) {
      await revokeGoogleToken(this.env, refreshToken);
    }

    this.sql.exec(
      `UPDATE accounts SET
        enc_refresh_token = '',
        status = 'reauth_required',
        watch_expires_at = NULL,
        renewal_retry_after = NULL,
        debounce_due_at = NULL,
        refresh_retry_count = 0
       WHERE account_id = ?`,
      acct.account_id,
    );
    await this.env.DB.prepare(
      "UPDATE webhook_routes SET status = 'reauth_required', next_renewal_at = NULL WHERE device_id = ? AND account_id = ?",
    )
      .bind(deviceId, acct.account_id)
      .run();

    logSecurityEvent({
      event: "account_scope_violation",
      outcome: "deny",
      reason,
      deviceId,
      accountId: acct.account_id,
      provider: acct.provider,
    });
  }

  private async refreshUnreadCountInternal(acct: AccountRow): Promise<number | null> {
    let refreshToken: string | null = null;
    try {
      if (this.providerHooks.refreshUnreadCount) {
        return await this.providerHooks.refreshUnreadCount(acct);
      }
      if (!acct.enc_refresh_token) {
        return null;
      }
      refreshToken = await this.decryptAccountRefreshToken(acct);

      if (acct.provider === "gmail") {
        const refreshed = await refreshGoogleAccessToken(this.env, refreshToken);
        await this.maybeRotateRefreshToken(acct, refreshToken, refreshed.refreshToken);
        return await fetchGmailUnreadCount(this.env, refreshed.accessToken);
      }
      const refreshed = await refreshMicrosoftAccessToken(this.env, refreshToken);
      await this.maybeRotateRefreshToken(acct, refreshToken, refreshed.refreshToken);
      return await fetchGraphUnreadCount(this.env, refreshed.accessToken);
    } catch (err) {
      if (err instanceof InvalidGrantError) {
        await this.handleInvalidGrant(acct.account_id);
        return null;
      }
      if (err instanceof ScopeViolationError) {
        await this.handleScopeViolation(acct, refreshToken, err.message);
        return null;
      }
      throw err;
    }
  }

  private async renewAccountWatchInternal(
    acct: AccountRow,
    nowSec: number,
  ): Promise<{
    watchExpiresAt: number;
    lookupKey?: string | null;
    subscriptionId?: string | null;
    clientStateHash?: string | null;
  } | null> {
    let refreshToken: string | null = null;
    try {
      if (this.providerHooks.renewAccountWatch) {
        return await this.providerHooks.renewAccountWatch(acct);
      }
      if (!acct.enc_refresh_token) {
        return null;
      }
      refreshToken = await this.decryptAccountRefreshToken(acct);

      if (acct.provider === "gmail") {
        const refreshed = await refreshGoogleAccessToken(this.env, refreshToken);
        await this.maybeRotateRefreshToken(acct, refreshToken, refreshed.refreshToken);
        const watch = await startGmailWatch(this.env, refreshed.accessToken, nowSec);
        return { watchExpiresAt: watch.watchExpiresAt };
      }

      const refreshed = await refreshMicrosoftAccessToken(this.env, refreshToken);
      await this.maybeRotateRefreshToken(acct, refreshToken, refreshed.refreshToken);

      if (acct.subscription_id) {
        try {
          const watchExpiresAt = await renewGraphSubscription(
            this.env,
            refreshed.accessToken,
            acct.subscription_id,
            nowSec,
          );
          return { watchExpiresAt };
        } catch (err) {
          if (!(err instanceof GraphSubscriptionNotFoundError)) {
            throw err;
          }
        }
      }

      const recreated = await createGraphSubscription(
        this.env,
        refreshed.accessToken,
        nowSec,
      );
      return {
        watchExpiresAt: recreated.watchExpiresAt,
        lookupKey: recreated.subscriptionId,
        subscriptionId: recreated.subscriptionId,
        clientStateHash: recreated.clientStateHash,
      };
    } catch (err) {
      if (err instanceof InvalidGrantError) {
        await this.handleInvalidGrant(acct.account_id);
        return null;
      }
      if (err instanceof ScopeViolationError) {
        await this.handleScopeViolation(acct, refreshToken, err.message);
        return null;
      }
      throw err;
    }
  }

  private async hasOtherActiveGmailRoutes(lookupKey: string, deviceId: string): Promise<boolean> {
    const row = await this.env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM webhook_routes WHERE provider = 'gmail' AND lookup_key = ? AND status = 'active' AND device_id != ?",
    )
      .bind(lookupKey, deviceId)
      .first<{ cnt: number }>();
    return (row?.cnt ?? 0) > 0;
  }

  /**
   * Ends provider access. `stillDue` is asked right before each step that cannot be undone, and
   * the account row records each step taken, so an account that is kept after all is either
   * renewed or shown as signed out.
   */
  private async teardownAccountInternal(
    acct: AccountRow,
    options: { skipGmailStop: boolean },
    stillDue: () => boolean = () => true,
  ): Promise<void> {
    if (this.providerHooks.teardownAccount) {
      await this.providerHooks.teardownAccount(acct, options);
      return;
    }
    if (!acct.enc_refresh_token || !acct.enc_refresh_token.includes(".")) {
      return;
    }

    let refreshToken: string;
    try {
      refreshToken = await this.decryptAccountRefreshToken(acct);
    } catch {
      return;
    }

    if (acct.provider === "gmail") {
      // Another device on this mailbox needs both the watch and the grant, and Google may end
      // the whole grant when one of its refresh tokens is revoked.
      if (!options.skipGmailStop) {
        try {
          const refreshed = await refreshGoogleAccessToken(this.env, refreshToken);
          if (!stillDue()) {
            return;
          }
          this.markWatchEnded(acct.account_id);
          await stopGmailWatch(this.env, refreshed.accessToken);
        } catch {
          // Best-effort watch stop
        }
        if (!stillDue()) {
          return;
        }
        await revokeGoogleToken(this.env, refreshToken);
        this.sql.exec(
          `UPDATE accounts SET
            enc_refresh_token = '',
            status = 'reauth_required',
            watch_expires_at = NULL,
            renewal_retry_after = NULL,
            debounce_due_at = NULL
           WHERE account_id = ?`,
          acct.account_id,
        );
      }
      return;
    }

    if (acct.subscription_id) {
      try {
        const refreshed = await refreshMicrosoftAccessToken(this.env, refreshToken);
        if (!stillDue()) {
          return;
        }
        this.markWatchEnded(acct.account_id);
        await deleteGraphSubscription(this.env, refreshed.accessToken, acct.subscription_id);
      } catch {
        // Best-effort Graph subscription delete
      }
    }
  }

  /** Makes the watch due for renewal, which starts a new one if the account is kept. */
  private markWatchEnded(
    accountId: string,
    nowSec: number = Math.floor(Date.now() / 1000),
  ): void {
    this.sql.exec(
      "UPDATE accounts SET watch_expires_at = ?, renewal_retry_after = NULL WHERE account_id = ?",
      nowSec,
      accountId,
    );
  }

  /** Best effort: Microsoft drops a subscription that is left over within days. */
  private async discardGraphSubscription(
    accessToken: string,
    subscriptionId: string,
  ): Promise<boolean> {
    try {
      await deleteGraphSubscription(this.env, accessToken, subscriptionId);
      return true;
    } catch (err) {
      logCleanupFailure("graph", "subscription_delete", err);
      return false;
    }
  }

  /**
   * Creates a replacement Graph subscription while keeping any existing one intact.
   * Falls back to deleting the old subscription first only when Microsoft refuses a second one
   * (409 already_exists) and the deletion succeeds.
   */
  private async replaceGraphSubscription(
    accountId: string,
    accessToken: string,
    nowSec: number,
    oldSubscriptionId: string | null,
  ): Promise<{
    subscription: Awaited<ReturnType<typeof createGraphSubscription>>;
    oldSubscriptionId: string | null;
  }> {
    try {
      const subscription = await createGraphSubscription(this.env, accessToken, nowSec);
      return { subscription, oldSubscriptionId };
    } catch (err) {
      if (
        oldSubscriptionId === null ||
        !(err instanceof ProviderRequestError) ||
        err.reason !== "already_exists"
      ) {
        throw err;
      }
      // Microsoft can refuse a second subscription for a mailbox, so the old one has to go first.
      if (!(await this.discardGraphSubscription(accessToken, oldSubscriptionId))) {
        throw err;
      }
      // The account stays active, so renewal creates a subscription if the retry below fails.
      this.markWatchEnded(accountId, nowSec);
      this.sql.exec(
        "UPDATE accounts SET subscription_id = NULL, lookup_key = '', client_state_hash = NULL WHERE account_id = ?",
        accountId,
      );
      const subscription = await createGraphSubscription(this.env, accessToken, nowSec);
      return { subscription, oldSubscriptionId: null };
    }
  }

  private async syncRoutesBestEffort(deviceId: string = this.getDeviceId()): Promise<void> {
    try {
      await this.syncRoutesToD1();
    } catch (err) {
      logSecurityEvent({
        event: "route_sync_failed",
        outcome: "error",
        deviceId,
        reason: err instanceof Error ? err.message : "sync_error",
      });
    }
  }

  async registerAccount(input: RegisterAccountInput): Promise<RegisterAccountResult> {
    this.persistDeviceId(input.deviceId);
    const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
    const deviceId = this.getDeviceId();

    if (!ACCOUNT_ID_REGEX.test(input.accountId)) {
      return { ok: false, status: 400, error: "invalid_account_id" };
    }
    if (!input.expectedProviderSubject.trim()) {
      return { ok: false, status: 400, error: "missing_expected_provider_subject" };
    }

    return this.serializeAccountOp(input.accountId, async () => {
      let accessToken: string;
      let refreshToken: string;
      let providerSubject: string;
      let normalizedEmail: string;

      try {
        if (input.provider === "gmail") {
          const exchanged = await exchangeGoogleAuthCode(this.env, {
            authCode: input.authCode,
            codeVerifier: input.codeVerifier,
            redirectUri: input.redirectUri,
            nowSec,
          });
          accessToken = exchanged.accessToken;
          refreshToken = exchanged.refreshToken;
          providerSubject = exchanged.providerSubject;
          normalizedEmail = exchanged.normalizedEmail;
        } else {
          const exchanged = await exchangeMicrosoftAuthCode(this.env, {
            authCode: input.authCode,
            codeVerifier: input.codeVerifier,
            redirectUri: input.redirectUri,
            nowSec,
          });
          accessToken = exchanged.accessToken;
          refreshToken = exchanged.refreshToken;
          providerSubject = exchanged.providerSubject;
          normalizedEmail = exchanged.normalizedEmail;
        }
      } catch (err) {
        if (err instanceof ScopeViolationError) {
          logSecurityEvent({
            event: "oauth_scope_violation",
            outcome: "deny",
            reason: err.message,
            deviceId,
            accountId: input.accountId,
            provider: input.provider,
            statusCode: 403,
          });
          return { ok: false, status: 403, error: "scope_violation" };
        }
        if (err instanceof OAuthValidationError) {
          const { reason, providerStatus } = err.provider;
          logSetupFailure(input.provider, "sign_in", {
            reason: reason ?? err.code,
            providerStatus,
          });
          return {
            ok: false,
            status: err.statusCode,
            error: err.message,
            ...(reason && { step: "sign_in", reason }),
          };
        }
        if (err instanceof InvalidGrantError) {
          logSetupFailure(input.provider, "sign_in", { reason: "invalid_grant", providerStatus: 400 });
          return { ok: false, status: 400, error: "invalid_grant" };
        }
        const failure = describeFailure(err);
        logSetupFailure(input.provider, "sign_in", failure);
        return {
          ok: false,
          status: 502,
          error: "oauth_exchange_error",
          step: "sign_in",
          reason: failure.reason,
        };
      }

      const expectedSubject =
        input.provider === "graph"
          ? input.expectedProviderSubject.trim().toLowerCase()
          : input.expectedProviderSubject.trim();

      // Pre-write 409 checks BEFORE any DB write or watch/subscription creation
      if (providerSubject !== expectedSubject) {
        return { ok: false, status: 409, error: "provider_subject_mismatch" };
      }

      const existingById = this.sql
        .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", input.accountId)
        .toArray()[0];
      if (
        existingById &&
        (existingById.provider !== input.provider ||
          existingById.provider_subject !== providerSubject)
      ) {
        return { ok: false, status: 409, error: "account_id_subject_conflict" };
      }

      const existingBySubject = this.sql
        .exec<AccountRow>(
          "SELECT * FROM accounts WHERE provider = ? AND provider_subject = ?",
          input.provider,
          providerSubject,
        )
        .toArray()[0];
      if (existingBySubject && existingBySubject.account_id !== input.accountId) {
        return { ok: false, status: 409, error: "provider_subject_already_enrolled" };
      }

      // The old subscription stays until the new one is stored, so a failure in between keeps it.
      let oldSubscriptionId = existingById?.subscription_id ?? null;

      const encrypted = await encryptRefreshToken(
        this.env,
        {
          deviceId,
          accountId: input.accountId,
          provider: input.provider,
          providerSubject,
        },
        refreshToken,
      );

      let lookupKey: string;
      let watchExpiresAt: number;
      let lastHistoryId: string | null = null;
      let subscriptionId: string | null = null;
      let clientStateHash: string | null = null;
      let unreadCount: number;

      const failures: { step: SetupStep; reason: FailureReason }[] = [];
      const runStep = async <T>(step: SetupStep, work: Promise<T>): Promise<T> => {
        try {
          return await work;
        } catch (err) {
          const failure = describeFailure(err);
          logSetupFailure(input.provider, step, failure);
          failures.push({ step, reason: failure.reason });
          throw err;
        }
      };

      try {
        if (input.provider === "gmail") {
          lookupKey = await runStep(
            "lookup_key",
            computeWebhookLookupKey(this.env.WEBHOOK_LOOKUP_HMAC_KEY, normalizedEmail),
          );
          const [watch, unread] = await allSettledOrThrow(
            runStep("watch", startGmailWatch(this.env, accessToken, nowSec)),
            runStep("unread_count", fetchGmailUnreadCount(this.env, accessToken)),
          );
          watchExpiresAt = watch.watchExpiresAt;
          lastHistoryId = watch.historyId || null;
          unreadCount = unread;
        } else {
          const [replaced, unread] = await allSettledOrThrow(
            runStep(
              "subscription",
              this.replaceGraphSubscription(input.accountId, accessToken, nowSec, oldSubscriptionId),
            ),
            runStep("unread_count", fetchGraphUnreadCount(this.env, accessToken)),
            // Left alone, it would make Microsoft refuse the next attempt.
            async ({ subscription }) => {
              await this.discardGraphSubscription(accessToken, subscription.subscriptionId);
            },
          );
          oldSubscriptionId = replaced.oldSubscriptionId;
          lookupKey = replaced.subscription.subscriptionId;
          subscriptionId = replaced.subscription.subscriptionId;
          clientStateHash = replaced.subscription.clientStateHash;
          watchExpiresAt = replaced.subscription.watchExpiresAt;
          unreadCount = unread;
        }
      } catch {
        // The old watch may have ended, and is then due for renewal.
        await this.rescheduleAlarm(nowSec * 1000);
        if (existingById?.subscription_id) {
          const current = this.sql
            .exec<{ subscription_id: string | null }>(
              "SELECT subscription_id FROM accounts WHERE account_id = ?",
              input.accountId,
            )
            .toArray()[0];
          if (current?.subscription_id === null) {
            // Take the deleted subscription out of the webhook route too.
            await this.syncRoutesBestEffort(deviceId);
          }
        }
        // Already logged by runStep. The app hears about the watch before the unread count.
        const failure = failures.find((f) => f.step !== "unread_count") ?? failures[0];
        return { ok: false, status: 502, error: "provider_setup_failed", ...failure };
      }

      // Re-check UNIQUE(provider, provider_subject) synchronously right before INSERT
      // to guard against concurrent registrations across different account_ids.
      const concurrentBySubject = this.sql
        .exec<AccountRow>(
          "SELECT * FROM accounts WHERE provider = ? AND provider_subject = ?",
          input.provider,
          providerSubject,
        )
        .toArray()[0];
      if (concurrentBySubject && concurrentBySubject.account_id !== input.accountId) {
        if (subscriptionId) {
          await this.discardGraphSubscription(accessToken, subscriptionId);
        }
        return { ok: false, status: 409, error: "provider_subject_already_enrolled" };
      }

      // The device may have been retired while the sign-in was in flight. No await may separate
      // this check from the INSERT.
      if (this.isRetired()) {
        if (subscriptionId) {
          await this.discardGraphSubscription(accessToken, subscriptionId);
        } else if (!(await this.hasOtherActiveGmailRoutes(lookupKey, deviceId))) {
          await stopGmailWatch(this.env, accessToken).catch((err: unknown) => {
            logCleanupFailure("gmail", "watch_stop", err);
          });
          await revokeGoogleToken(this.env, refreshToken);
        }
        return { ok: false, status: 401, error: "unknown_device" };
      }

      // The update keeps debounce_due_at: a webhook that arrived after the unread count was read
      // still needs its refresh.
      try {
        this.sql.exec(
          `INSERT INTO accounts (
            account_id, provider, provider_subject, lookup_key,
            enc_refresh_token, key_version, unread_count, last_history_id,
            debounce_due_at, watch_expires_at, renewal_retry_after,
            subscription_id, client_state_hash, status
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?, 'active')
          ON CONFLICT(account_id) DO UPDATE SET
            provider = excluded.provider,
            provider_subject = excluded.provider_subject,
            lookup_key = excluded.lookup_key,
            enc_refresh_token = excluded.enc_refresh_token,
            key_version = excluded.key_version,
            unread_count = excluded.unread_count,
            last_history_id = excluded.last_history_id,
            refresh_retry_count = 0,
            watch_expires_at = excluded.watch_expires_at,
            renewal_retry_after = NULL,
            subscription_id = excluded.subscription_id,
            client_state_hash = excluded.client_state_hash,
            status = 'active'`,
          input.accountId,
          input.provider,
          providerSubject,
          lookupKey,
          encrypted.ciphertext,
          encrypted.keyVersion,
          unreadCount,
          lastHistoryId,
          watchExpiresAt,
          subscriptionId,
          clientStateHash,
        );
      } catch (err) {
        const message = err instanceof Error ? err.message : "";
        if (message.includes("UNIQUE constraint failed")) {
          if (subscriptionId) {
            await this.discardGraphSubscription(accessToken, subscriptionId);
          }
          return { ok: false, status: 409, error: "provider_subject_already_enrolled" };
        }
        throw err;
      }

      const savedRow = this.sql
        .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", input.accountId)
        .one();
      try {
        await this.upsertD1Route(savedRow);
      } catch (err) {
        logSecurityEvent({
          event: "route_sync_failed",
          outcome: "error",
          deviceId,
          reason: err instanceof Error ? err.message : "sync_error",
        });
      }
      if (oldSubscriptionId !== null) {
        await this.discardGraphSubscription(accessToken, oldSubscriptionId);
      }

      await this.pushBadgeIfNeeded({ reason: "force", nowSec });
      await this.rescheduleAlarm(nowSec * 1000);

      return {
        ok: true,
        accountId: input.accountId,
        providerSubject,
        normalizedEmail,
      };
    });
  }

  async deleteAccount(
    accountId: string,
    nowSec: number = Math.floor(Date.now() / 1000),
    deviceId?: string,
  ): Promise<{ ok: boolean; status: 200 | 404 }> {
    this.persistDeviceId(deviceId);
    return this.serializeAccountOp(accountId, async () => {
      const acct = this.sql
        .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", accountId)
        .toArray()[0];
      if (!acct) {
        return { ok: false, status: 404 };
      }

      // Delete from DO SQLite immediately before any async await so a concurrent
      // runAlarmCycle() -> syncRoutesToD1() cannot resurrect a zombie D1 route.
      this.sql.exec("DELETE FROM accounts WHERE account_id = ?", accountId);

      const resolvedDeviceId = this.getDeviceId();

      // Multi-device safety: delete this device's D1 route FIRST,
      // then check if any other active webhook_routes exist for this Gmail lookup_key.
      await this.env.DB.prepare(
        "DELETE FROM webhook_routes WHERE device_id = ? AND account_id = ?",
      )
        .bind(resolvedDeviceId, accountId)
        .run();

      const skipGmailStop =
        acct.provider === "gmail" &&
        (await this.hasOtherActiveGmailRoutes(acct.lookup_key, resolvedDeviceId));

      await this.teardownAccountInternal(acct, { skipGmailStop });

      await this.pushBadgeIfNeeded({ reason: "force", nowSec });
      await this.rescheduleAlarm(nowSec * 1000);

      return { ok: true, status: 200 };
    });
  }

  async processGmailWebhook(
    accountId: string,
    historyId: string,
    nowMs: number = Date.now(),
    deviceId?: string,
  ): Promise<void> {
    this.persistDeviceId(deviceId);
    if (this.isRetired()) {
      return;
    }
    const acct = this.sql
      .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", accountId)
      .toArray()[0];
    if (!acct || acct.status !== "active" || acct.provider !== "gmail") {
      return;
    }

    const incoming = BigInt(historyId);
    if (acct.last_history_id !== null && /^\d+$/.test(acct.last_history_id)) {
      const existing = BigInt(acct.last_history_id);
      if (incoming <= existing) {
        return;
      }
    }

    // The history ID comes last: until the refresh is scheduled, a redelivery must count as new.
    await this.scheduleWebhookDebounce(accountId, DEBOUNCE_MS, nowMs, deviceId);

    // Re-check monotonically after the await so a concurrent higher historyId is never regressed.
    const latest = this.sql
      .exec<{ last_history_id: string | null; status: AccountStatus }>(
        "SELECT last_history_id, status FROM accounts WHERE account_id = ?",
        accountId,
      )
      .toArray()[0];
    if (!latest || latest.status !== "active") {
      return;
    }
    if (latest.last_history_id !== null && /^\d+$/.test(latest.last_history_id)) {
      if (incoming <= BigInt(latest.last_history_id)) {
        return;
      }
    }
    this.sql.exec(
      "UPDATE accounts SET last_history_id = ? WHERE account_id = ?",
      historyId,
      accountId,
    );
  }

  /**
   * Fast, local-only handler for Graph lifecycle webhooks so the HTTP response does not block
   * on Microsoft Graph or OAuth I/O; the DO alarm executes the actual refresh or renewal.
   */
  async enqueueGraphLifecycle(
    accountId: string,
    event: GraphLifecycleEvent,
    subscriptionId?: string,
    nowSec: number = Math.floor(Date.now() / 1000),
    deviceId?: string,
  ): Promise<void> {
    this.persistDeviceId(deviceId);
    if (this.isRetired()) {
      return;
    }
    const acct = this.sql
      .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", accountId)
      .toArray()[0];
    if (!acct || acct.provider !== "graph" || acct.status !== "active") {
      return;
    }
    if (subscriptionId && acct.subscription_id && acct.subscription_id !== subscriptionId) {
      return;
    }
    if (event === "missed") {
      await this.scheduleWebhookDebounce(accountId, DEBOUNCE_MS, nowSec * 1000, deviceId);
      return;
    }
    if (event === "subscriptionRemoved") {
      this.sql.exec(
        "UPDATE accounts SET subscription_id = NULL, lookup_key = '', client_state_hash = NULL WHERE account_id = ?",
        accountId,
      );
    }
    this.markWatchEnded(accountId, nowSec);
    await this.rescheduleAlarm(nowSec * 1000);
  }

  /** Kept alongside enqueueGraphLifecycle for rolling-deploy compatibility. */
  async handleGraphLifecycle(
    accountId: string,
    event: GraphLifecycleEvent,
    subscriptionId?: string,
    nowSec: number = Math.floor(Date.now() / 1000),
    deviceId?: string,
  ): Promise<void> {
    this.persistDeviceId(deviceId);
    if (this.isRetired()) {
      return;
    }

    if (event === "missed") {
      await this.serializeAccountOp(accountId, async () => {
        const acct = this.sql
          .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", accountId)
          .toArray()[0];
        if (!acct || acct.provider !== "graph" || acct.status !== "active") {
          return;
        }
        if (subscriptionId && acct.subscription_id && acct.subscription_id !== subscriptionId) {
          return;
        }
        try {
          const fetched = await this.refreshUnreadCountInternal(acct);
          if (fetched !== null) {
            await this.recordUnreadAndPush(accountId, fetched, "webhook");
          }
        } catch (err) {
          logSecurityEvent({
            event: "graph_lifecycle_error",
            outcome: "error",
            deviceId: this.getDeviceId(),
            accountId,
            provider: "graph",
            reason: err instanceof Error ? err.message : "lifecycle_missed_error",
          });
          await this.scheduleWebhookDebounce(accountId, DEBOUNCE_MS, nowSec * 1000, deviceId);
        }
      });
      return;
    }

    if (event === "reauthorizationRequired") {
      await this.serializeAccountOp(accountId, async () => {
        const acct = this.sql
          .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", accountId)
          .toArray()[0];
        if (!acct || acct.provider !== "graph" || acct.status !== "active") {
          return;
        }
        if (subscriptionId && acct.subscription_id && acct.subscription_id !== subscriptionId) {
          return;
        }
        try {
          const renewed = await this.renewAccountWatchInternal(acct, nowSec);
          if (!renewed) {
            return;
          }
          this.sql.exec(
            `UPDATE accounts SET
              watch_expires_at = ?,
              lookup_key = COALESCE(?, lookup_key),
              subscription_id = COALESCE(?, subscription_id),
              client_state_hash = COALESCE(?, client_state_hash),
              renewal_retry_after = NULL
             WHERE account_id = ?`,
            renewed.watchExpiresAt,
            renewed.lookupKey ?? null,
            renewed.subscriptionId ?? null,
            renewed.clientStateHash ?? null,
            accountId,
          );
          const updated = this.sql
            .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", accountId)
            .one();
          await this.upsertD1Route(updated);
        } catch (err) {
          logSecurityEvent({
            event: "graph_lifecycle_error",
            outcome: "error",
            deviceId: this.getDeviceId(),
            accountId,
            provider: "graph",
            reason: err instanceof Error ? err.message : "lifecycle_reauth_error",
          });
          this.sql.exec(
            "UPDATE accounts SET renewal_retry_after = ? WHERE account_id = ? AND status = 'active'",
            nowSec + RENEWAL_RETRY_BACKOFF_SECONDS,
            accountId,
          );
        }
      });
      await this.rescheduleAlarm(nowSec * 1000);
      return;
    }

    // event === "subscriptionRemoved"
    await this.serializeAccountOp(accountId, async () => {
      const acct = this.sql
        .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", accountId)
        .toArray()[0];
      if (!acct || acct.provider !== "graph" || acct.status !== "active") {
        return;
      }
      if (subscriptionId && acct.subscription_id && acct.subscription_id !== subscriptionId) {
        return;
      }
      if (!acct.enc_refresh_token) {
        return;
      }
      let refreshToken: string | null = null;
      try {
        refreshToken = await this.decryptAccountRefreshToken(acct);
        const refreshed = await refreshMicrosoftAccessToken(this.env, refreshToken);
        await this.maybeRotateRefreshToken(acct, refreshToken, refreshed.refreshToken);
        const recreated = await createGraphSubscription(
          this.env,
          refreshed.accessToken,
          nowSec,
        );
        this.sql.exec(
          `UPDATE accounts SET
            lookup_key = ?,
            subscription_id = ?,
            client_state_hash = ?,
            watch_expires_at = ?,
            renewal_retry_after = NULL
           WHERE account_id = ?`,
          recreated.subscriptionId,
          recreated.subscriptionId,
          recreated.clientStateHash,
          recreated.watchExpiresAt,
          accountId,
        );
        const updated = this.sql
          .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", accountId)
          .one();
        await this.upsertD1Route(updated);
      } catch (err) {
        if (err instanceof InvalidGrantError) {
          await this.handleInvalidGrant(accountId);
          return;
        }
        if (err instanceof ScopeViolationError) {
          await this.handleScopeViolation(acct, refreshToken, err.message);
          return;
        }
        logSecurityEvent({
          event: "graph_lifecycle_error",
          outcome: "error",
          deviceId: this.getDeviceId(),
          accountId,
          provider: "graph",
          reason: err instanceof Error ? err.message : "lifecycle_removed_error",
        });
        this.sql.exec(
          `UPDATE accounts SET
            subscription_id = NULL,
            watch_expires_at = ?,
            renewal_retry_after = ?
           WHERE account_id = ? AND status = 'active'`,
          nowSec,
          nowSec + RENEWAL_RETRY_BACKOFF_SECONDS,
          accountId,
        );
      }
    });
    await this.rescheduleAlarm(nowSec * 1000);
  }

  /** Returns false when the device is retired and nothing was stored. */
  async setBarkConfig(
    config: BarkConfig,
    deviceId: string,
    keyLookup: string,
    nowSec: number = Math.floor(Date.now() / 1000),
  ): Promise<boolean> {
    this.persistDeviceId(deviceId);
    const encrypted = await encryptBarkConfig(this.env, this.getDeviceId(), config);
    const { written, wasConfigured } = await this.onTokenChain(async () => {
      // A 14-day cleanup that failed halfway leaves accounts without webhook routes.
      if (this.getDeviceState().enc_bark_config === null && this.countAccounts() > 0) {
        await this.syncRoutesToD1();
      }
      // The stored push token belongs to one Bark address, so a new address drops it.
      if (this.getDeviceState().bark_key_lookup !== keyLookup) {
        await this.clearTokenLookup();
      }
      const configured = this.getDeviceState().enc_bark_config !== null;
      const rows = this.sql
        .exec(
          `UPDATE device_state SET
            enc_bark_config = ?,
            bark_key_version = ?,
            enc_bark_token = CASE WHEN bark_key_lookup = ? THEN enc_bark_token END,
            bark_token_key_version = CASE WHEN bark_key_lookup = ? THEN bark_token_key_version END,
            bark_key_lookup = ?,
            bark_cleared_at = NULL,
            bark_reject_count = 0,
            bark_first_rejected_at = NULL
           WHERE id = 1 AND retired_at IS NULL
           RETURNING id`,
          encrypted.ciphertext,
          encrypted.keyVersion,
          keyLookup,
          keyLookup,
          keyLookup,
        )
        .toArray();
      return { written: rows, wasConfigured: configured };
    });
    if (written.length === 0) {
      return false;
    }

    // Wake immediately if any active account renewal became overdue while paused
    if (
      !wasConfigured &&
      this.countAccounts(
        "status = 'active' AND watch_expires_at IS NOT NULL AND watch_expires_at <= ?",
        nowSec + RENEWAL_LEAD_SECONDS,
      ) > 0
    ) {
      await this.renewIfDue(nowSec);
    }

    await this.rescheduleAlarm(nowSec * 1000);
    await this.pushBadgeIfNeeded({ reason: "force", nowSec });
    return true;
  }

  private async isStoredBarkToken(apnsToken: string, keyLookup: string): Promise<boolean> {
    const before = this.getDeviceState();
    if (before.enc_bark_token === null) {
      return false;
    }
    const stored = await decryptBarkToken(
      this.env,
      this.getDeviceId(),
      before.enc_bark_token,
      before.bark_token_key_version ?? 1,
    ).catch(() => null);
    const current = this.getDeviceState();
    return (
      stored === apnsToken &&
      current.enc_bark_token === before.enc_bark_token &&
      current.bark_key_lookup === keyLookup &&
      current.retired_at === null
    );
  }

  /**
   * Runs one change of the push token at a time, together with its lookup in D1. The lookup is
   * cleared before the token goes and written after it is stored, so a lookup in D1 always
   * describes a token that is held. Tasks must not wait for the push chain, which waits for them.
   */
  private onTokenChain<T>(task: () => Promise<T>): Promise<T> {
    const next = this.tokenChain.then(task);
    this.tokenChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  /** Call on the token chain, before the token is dropped or replaced. */
  private async clearTokenLookup(): Promise<void> {
    await this.env.DB.prepare(
      "UPDATE device_public_keys SET bark_token_lookup = NULL WHERE device_id = ?",
    )
      .bind(this.getDeviceId())
      .run();
  }

  /**
   * Records the push token in D1 and revokes the other enrollments of the same phone, in one
   * transaction. Only the newest one, ordered by (created_at, device_id), survives: Bark
   * registers with every server in its list, so an old address left there must never retire the
   * current enrollment. The caller retires the revoked devices, which may include this one.
   */
  claimBarkToken(
    apnsToken: string,
    deviceId: string,
    keyLookup: string,
    createdAt: number,
  ): Promise<{ claimed: boolean; revoked: string[] }> {
    this.persistDeviceId(deviceId);
    return this.onTokenChain(async () => {
      // The token may have been replaced or dropped since it was stored.
      if (!(await this.isStoredBarkToken(apnsToken, keyLookup))) {
        return { claimed: false, revoked: [] };
      }
      const tokenLookup = await computeBarkLookup(
        this.env.WEBHOOK_LOOKUP_HMAC_KEY,
        "token",
        apnsToken,
      );
      const nowSec = Math.floor(Date.now() / 1000);
      const [claimed, retiredSelf, retiredOlder] = await this.env.DB.batch<{ device_id: string }>([
        this.env.DB.prepare(
          "UPDATE device_public_keys SET bark_token_lookup = ? WHERE device_id = ? AND bark_key_lookup = ? AND revoked_at IS NULL",
        ).bind(tokenLookup, deviceId, keyLookup),
        this.env.DB.prepare(
          `UPDATE device_public_keys SET revoked_at = ?1
           WHERE device_id = ?2 AND bark_key_lookup = ?3 AND revoked_at IS NULL
             AND EXISTS (
               SELECT 1 FROM device_public_keys AS newer
               WHERE newer.bark_token_lookup = ?4 AND newer.revoked_at IS NULL AND newer.device_id != ?2
                 AND (newer.created_at > ?5 OR (newer.created_at = ?5 AND newer.device_id > ?2))
             )
           RETURNING device_id`,
        ).bind(nowSec, deviceId, keyLookup, tokenLookup, createdAt),
        this.env.DB.prepare(
          `UPDATE device_public_keys SET revoked_at = ?1
           WHERE bark_token_lookup = ?4 AND device_id != ?2 AND revoked_at IS NULL
             AND (created_at < ?5 OR (created_at = ?5 AND device_id < ?2))
             AND EXISTS (
               SELECT 1 FROM device_public_keys
               WHERE device_id = ?2 AND bark_key_lookup = ?3 AND revoked_at IS NULL
             )
           RETURNING device_id`,
        ).bind(nowSec, deviceId, keyLookup, tokenLookup, createdAt),
      ]);
      const self = retiredSelf?.results ?? [];
      return {
        claimed: claimed?.meta.changes !== 0 && self.length === 0,
        revoked: [...self, ...(retiredOlder?.results ?? [])].map((row) => row.device_id),
      };
    });
  }

  /** Returns false when the device is retired or no longer uses this Bark address. */
  async setBarkToken(
    apnsToken: string,
    deviceId: string,
    keyLookup: string,
    nowSec: number = Math.floor(Date.now() / 1000),
  ): Promise<boolean> {
    this.persistDeviceId(deviceId);
    if (!APNS_TOKEN_REGEX.test(apnsToken)) {
      throw new Error("Invalid APNs token format");
    }

    const encrypted = await encryptBarkToken(this.env, this.getDeviceId(), apnsToken);
    const outcome = await this.onTokenChain(async () => {
      // Bark registers again on every launch, so an unchanged token must not send anything.
      if (await this.isStoredBarkToken(apnsToken, keyLookup)) {
        return "unchanged";
      }
      const state = this.getDeviceState();
      if (state.retired_at !== null || state.bark_key_lookup !== keyLookup) {
        return "refused";
      }
      await this.clearTokenLookup();
      const written = this.sql
        .exec(
          `UPDATE device_state SET
            enc_bark_token = ?,
            bark_token_key_version = ?,
            bark_reject_count = 0,
            bark_first_rejected_at = NULL,
            last_sent_badge = NULL
           WHERE id = 1 AND retired_at IS NULL AND bark_key_lookup = ?
           RETURNING id`,
          encrypted.ciphertext,
          encrypted.keyVersion,
          keyLookup,
        )
        .toArray();
      return written.length === 0 ? "refused" : "stored";
    });
    if (outcome !== "stored") {
      return outcome === "unchanged";
    }

    logSecurityEvent({
      event: "bark_token_changed",
      outcome: "allow",
      deviceId: this.getDeviceId(),
      apnsTokenHashPrefix: await apnsTokenHashPrefix(apnsToken),
    });
    await this.pushBadgeIfNeeded({ reason: "force", nowSec });
    return true;
  }

  async deleteBarkToken(deviceId: string, keyLookup: string): Promise<void> {
    this.persistDeviceId(deviceId);
    await this.onTokenChain(async () => {
      if (this.getDeviceState().bark_key_lookup !== keyLookup) {
        return;
      }
      await this.clearTokenLookup();
      this.sql.exec(
        "UPDATE device_state SET enc_bark_token = NULL, bark_token_key_version = NULL WHERE id = 1",
      );
    });
  }

  async clearBarkConfig(
    deviceId: string,
    nowSec: number = Math.floor(Date.now() / 1000),
  ): Promise<void> {
    this.persistDeviceId(deviceId);
    // The push token stays: Bark sends it again only when the app is opened.
    this.sql.exec(
      `UPDATE device_state SET
        enc_bark_config = NULL,
        bark_key_version = NULL,
        bark_reject_count = 0,
        bark_first_rejected_at = NULL,
        last_sent_badge = NULL,
        bark_clear_due_at = NULL,
        bark_cleared_at = ?
       WHERE id = 1`,
      nowSec,
    );
    this.sql.exec(
      "UPDATE accounts SET debounce_due_at = NULL, refresh_retry_count = 0 WHERE debounce_due_at IS NOT NULL OR refresh_retry_count != 0",
    );
    await this.rescheduleAlarm(nowSec * 1000);
  }

  /** Sends a visible push to check the setup. It never counts towards clearing the setup. */
  async sendTestBarkPush(deviceId: string): Promise<BarkTestResult> {
    this.persistDeviceId(deviceId);
    // A pending clear must not wipe the test notification, whether it is due before or after
    // the pushes already queued.
    this.cancelPendingClear();
    return this.onPushChain(async (): Promise<BarkTestResult> => {
      this.cancelPendingClear();
      const state = this.getDeviceState();
      if (state.enc_bark_config === null) {
        return { status: "not_configured" };
      }
      if (state.enc_bark_token === null) {
        return { status: "not_connected" };
      }
      const { config, apnsToken } = await this.decryptBarkSecrets(
        state,
        state.enc_bark_config,
        state.enc_bark_token,
      );
      const total = this.computeTotalBadge();
      const result = await this.getPushClient().sendBadgePush({
        deviceId: this.getDeviceId(),
        apnsToken,
        e2eeKey: config.e2eeKey,
        badge: total,
        level: "active",
        barkBadge: config.deliveryMode === "active" ? total : undefined,
        isTest: true,
      });
      await this.rescheduleAlarm();
      return result;
    });
  }

  private cancelPendingClear(): void {
    this.sql.exec("UPDATE device_state SET bark_clear_due_at = NULL WHERE id = 1");
  }

  private async decryptBarkSecrets(
    state: DeviceStateRow,
    encConfig: string,
    encToken: string,
  ): Promise<{ config: BarkConfig; apnsToken: string }> {
    const config = await decryptBarkConfig(
      this.env,
      this.getDeviceId(),
      encConfig,
      state.bark_key_version ?? 1,
    );
    const apnsToken = await decryptBarkToken(
      this.env,
      this.getDeviceId(),
      encToken,
      state.bark_token_key_version ?? 1,
    );
    return { config, apnsToken };
  }

  /** Stops all pushes and provider access for good. Safe to repeat. */
  async teardownDevice(deviceId: string): Promise<void> {
    this.persistDeviceId(deviceId);
    this.sql.exec(
      `UPDATE device_state SET
        retired_at = COALESCE(retired_at, ?),
        enc_bark_config = NULL,
        bark_key_version = NULL,
        enc_bark_token = NULL,
        bark_token_key_version = NULL,
        bark_clear_due_at = NULL
       WHERE id = 1`,
      Math.floor(Date.now() / 1000),
    );
    await this.pushChain;
    await this.wipeAccounts(() => true);
  }

  private async wipeAccounts(stillDue: () => boolean): Promise<boolean> {
    const deviceId = this.getDeviceId();
    // This device's routes go first, so the multi-device Gmail check counts only other devices.
    await this.env.DB.prepare("DELETE FROM webhook_routes WHERE device_id = ?")
      .bind(deviceId)
      .run();

    const accounts = this.sql.exec<AccountRow>("SELECT * FROM accounts").toArray();
    for (const { account_id: accountId } of accounts) {
      await this.serializeAccountOp(accountId, async () => {
        const acct = this.sql
          .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", accountId)
          .toArray()[0];
        if (!acct || !stillDue()) {
          return;
        }
        try {
          const skipGmailStop =
            acct.provider === "gmail" &&
            (await this.hasOtherActiveGmailRoutes(acct.lookup_key, deviceId));
          await this.teardownAccountInternal(acct, { skipGmailStop }, stillDue);
        } catch {
          // Best-effort provider teardown: a dead token must never block cleanup
        }
      });
    }

    // On the token chain, so a save lands either before this check or after the wipe
    const wiped = await this.onTokenChain(async () => {
      if (!stillDue()) {
        return false;
      }
      await this.clearTokenLookup();
      this.sql.exec("DELETE FROM accounts");
      this.sql.exec(
        `UPDATE device_state SET
          enc_bark_config = NULL,
          bark_key_version = NULL,
          enc_bark_token = NULL,
          bark_token_key_version = NULL,
          bark_key_lookup = NULL,
          bark_clear_due_at = NULL,
          bark_cleared_at = NULL,
          bark_reject_count = 0,
          bark_first_rejected_at = NULL,
          last_sent_badge = NULL
         WHERE id = 1`,
      );
      return true;
    });
    if (!wiped) {
      await this.syncRoutesToD1();
      return false;
    }

    await this.syncRoutesToD1();
    await this.ctx.storage.deleteAlarm();
    return true;
  }

  async scheduleWebhookDebounce(
    accountId: string,
    delayMs: number = DEBOUNCE_MS,
    nowMs: number = Date.now(),
    deviceId?: string,
  ): Promise<void> {
    this.persistDeviceId(deviceId);
    if (this.isRetired()) {
      return;
    }
    const state = this.getDeviceState();
    if (state.enc_bark_config === null && state.bark_cleared_at !== null) {
      return;
    }
    const dueAtMs = nowMs + Math.max(0, delayMs);
    this.sql.exec(
      "UPDATE accounts SET debounce_due_at = ?, refresh_retry_count = 0 WHERE account_id = ? AND status = 'active'",
      dueAtMs,
      accountId,
    );
    await this.rescheduleAlarm(nowMs);
  }

  async recordUnreadAndPush(
    accountId: string,
    unreadCount: number,
    reason: "webhook" | "cron" = "webhook",
  ): Promise<void> {
    const existing = this.sql
      .exec<AccountRow>(
        "SELECT * FROM accounts WHERE account_id = ?",
        accountId,
      )
      .toArray()[0];
    if (!existing) {
      return;
    }

    this.sql.exec(
      "UPDATE accounts SET unread_count = ? WHERE account_id = ?",
      Math.max(0, unreadCount),
      accountId,
    );

    await this.pushBadgeIfNeeded({ reason });
  }

  /** Runs one push at a time, in call order. */
  private onPushChain<T>(task: () => Promise<T>): Promise<T> {
    const next = this.pushChain.then(task);
    this.pushChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  async pushBadgeIfNeeded(options: {
    reason: "webhook" | "cron" | "force";
    nowSec?: number;
  }): Promise<void> {
    return this.onPushChain(() => this.pushBadgeIfNeededInternal(options));
  }

  private async pushBadgeIfNeededInternal(options: {
    reason: "webhook" | "cron" | "force";
    nowSec?: number;
  }): Promise<void> {
    const state = this.getDeviceState();
    const encConfig = state.enc_bark_config;
    const encToken = state.enc_bark_token;
    // With no accounts the total would read 0 and blank a correct badge.
    if (encConfig === null || encToken === null || this.countAccounts() === 0) {
      return;
    }
    if (options.reason === "webhook" && state.last_sent_badge === this.computeTotalBadge()) {
      return;
    }

    let secrets: { config: BarkConfig; apnsToken: string };
    try {
      secrets = await this.decryptBarkSecrets(state, encConfig, encToken);
    } catch (err) {
      // An unreadable setup must not fail the save or sign-in that asked for this push.
      logSecurityEvent({
        event: "bark_secret_decrypt_failed",
        outcome: "error",
        deviceId: this.getDeviceId(),
        reason: err instanceof Error ? err.message : "decrypt_error",
      });
      return;
    }
    const { config, apnsToken } = secrets;
    const totalBadge = this.computeTotalBadge();
    // Decreases, zero and the daily re-send never buzz.
    const level =
      config.deliveryMode === "active" &&
      options.reason !== "cron" &&
      totalBadge > (state.last_sent_badge ?? 0)
        ? "active"
        : "passive";

    const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
    const result = await this.getPushClient().sendBadgePush({
      deviceId: this.getDeviceId(),
      apnsToken,
      e2eeKey: config.e2eeKey,
      badge: totalBadge,
      level,
      // Silent mode shows 1 so that the clearing push's 0 removes the notification.
      barkBadge: config.deliveryMode === "active" ? totalBadge : 1,
    });

    // Every write below is bound to the token that was used, so a late answer for an old token
    // never counts for or against a newer one.
    if (result.status === "ok") {
      const clearDueAt =
        config.deliveryMode === "passive" ? Date.now() + BARK_CLEAR_DELAY_MS : null;
      this.sql.exec(
        `UPDATE device_state SET
          last_sent_badge = ?,
          bark_reject_count = 0,
          bark_first_rejected_at = NULL,
          bark_clear_due_at = ?
         WHERE id = 1 AND enc_bark_token = ? AND enc_bark_config IS NOT NULL`,
        totalBadge,
        clearDueAt,
        encToken,
      );
      await this.rescheduleAlarm();
      return;
    }

    if (result.status === "invalid_token") {
      await this.recordBarkRejection(encToken, nowSec);
      return;
    }

    if (result.reason === "timeout" || result.reason === "network_error") {
      // The outcome is unknown, so the next push must not be skipped as unchanged.
      this.sql.exec(
        "UPDATE device_state SET last_sent_badge = NULL WHERE id = 1 AND enc_bark_token = ?",
        encToken,
      );
    }
  }

  private async recordBarkRejection(encToken: string, nowSec: number): Promise<void> {
    const counted = this.sql
      .exec<{ bark_reject_count: number; bark_first_rejected_at: number }>(
        `UPDATE device_state SET
          bark_reject_count = bark_reject_count + 1,
          bark_first_rejected_at = COALESCE(bark_first_rejected_at, ?)
         WHERE id = 1 AND enc_bark_token = ?
         RETURNING bark_reject_count, bark_first_rejected_at`,
        nowSec,
        encToken,
      )
      .toArray()[0];
    if (
      !counted ||
      counted.bark_reject_count < BARK_REJECTIONS_BEFORE_CLEAR ||
      nowSec - counted.bark_first_rejected_at < BARK_REJECTION_SPAN_SECONDS
    ) {
      return;
    }

    try {
      await this.onTokenChain(async () => {
        // A save or a new token since then starts the count again.
        const state = this.getDeviceState();
        if (
          state.enc_bark_token !== encToken ||
          state.bark_reject_count < BARK_REJECTIONS_BEFORE_CLEAR
        ) {
          return;
        }
        await this.clearTokenLookup();
        this.sql.exec(
          `UPDATE device_state SET
            enc_bark_config = NULL,
            bark_key_version = NULL,
            enc_bark_token = NULL,
            bark_token_key_version = NULL,
            bark_clear_due_at = NULL,
            bark_cleared_at = ?
           WHERE id = 1 AND enc_bark_token = ?`,
          nowSec,
          encToken,
        );
      });
    } catch (err) {
      // The token stays with its lookup, and the next rejected push tries again.
      logSecurityEvent({
        event: "bark_token_lookup_clear_failed",
        outcome: "error",
        deviceId: this.getDeviceId(),
        reason: err instanceof Error ? err.message : "d1_error",
      });
      return;
    }
    await this.rescheduleAlarm(nowSec * 1000);
  }

  private async clearNotificationIfDue(nowMs: number): Promise<void> {
    const due = this.sql
      .exec(
        "UPDATE device_state SET bark_clear_due_at = NULL WHERE id = 1 AND bark_clear_due_at <= ? RETURNING id",
        nowMs,
      )
      .toArray();
    if (due.length === 0) {
      return;
    }
    try {
      await this.onPushChain(() => this.sendClearPush());
    } catch (err) {
      logSecurityEvent({
        event: "bark_clear_failed",
        outcome: "error",
        deviceId: this.getDeviceId(),
        reason: err instanceof Error ? err.message : "clear_error",
      });
    }
  }

  // Sent once and never retried; its result changes nothing.
  private async sendClearPush(): Promise<void> {
    const state = this.getDeviceState();
    // A due time means a newer badge push has scheduled its own clear.
    if (
      state.bark_clear_due_at !== null ||
      state.enc_bark_config === null ||
      state.enc_bark_token === null ||
      state.last_sent_badge === null
    ) {
      return;
    }
    const { config, apnsToken } = await this.decryptBarkSecrets(
      state,
      state.enc_bark_config,
      state.enc_bark_token,
    );
    if (config.deliveryMode !== "passive") {
      return;
    }
    await this.getPushClient().sendBadgePush({
      deviceId: this.getDeviceId(),
      apnsToken,
      e2eeKey: config.e2eeKey,
      badge: state.last_sent_badge,
      level: "passive",
      barkBadge: 0,
      isClear: true,
    });
  }

  // Repairs a badge left wrong by a skipped automation, and gives the rejection threshold at
  // least one delivery attempt a day.
  private async refreshAndResendBadge(nowSec: number): Promise<void> {
    const accounts = this.sql
      .exec<AccountRow>("SELECT * FROM accounts WHERE status = 'active'")
      .toArray();
    if (accounts.length === 0) {
      return;
    }

    let allRefreshed = true;
    for (const acct of accounts) {
      try {
        await this.serializeAccountOp(acct.account_id, async () => {
          const fresh = this.sql
            .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", acct.account_id)
            .toArray()[0];
          if (!fresh || fresh.status !== "active") {
            return;
          }
          const fetched = await this.refreshUnreadCountInternal(fresh);
          if (fetched === null) {
            allRefreshed = false;
            return;
          }
          this.sql.exec(
            "UPDATE accounts SET unread_count = ? WHERE account_id = ?",
            Math.max(0, fetched),
            acct.account_id,
          );
        });
      } catch (err) {
        allRefreshed = false;
        logSecurityEvent({
          event: "daily_refresh_failed",
          outcome: "error",
          deviceId: this.getDeviceId(),
          accountId: acct.account_id,
          provider: acct.provider,
          reason: err instanceof Error ? err.message : "refresh_error",
        });
      }
    }

    // A total with a stale part in it must not be re-sent.
    if (allRefreshed && this.countAccounts("status = 'reauth_required'") === 0) {
      await this.pushBadgeIfNeeded({ reason: "cron", nowSec });
    }
  }

  async serializeAccountOp<T>(accountId: string, task: () => Promise<T>): Promise<T> {
    const prev = this.accountOpChains.get(accountId) ?? Promise.resolve();
    const run = prev.catch(() => undefined).then(() => task());
    const tail = run.then(
      () => undefined,
      () => undefined,
    );
    this.accountOpChains.set(accountId, tail);
    try {
      return await run;
    } finally {
      if (this.accountOpChains.get(accountId) === tail) {
        this.accountOpChains.delete(accountId);
      }
    }
  }

  async rescheduleAlarm(nowMs: number = Date.now()): Promise<number | null> {
    const candidates: number[] = [];

    const debounceRow = this.sql
      .exec<{ min_due: number | null }>(
        "SELECT MIN(debounce_due_at) AS min_due FROM accounts WHERE debounce_due_at IS NOT NULL",
      )
      .one();
    if (debounceRow.min_due !== null) {
      candidates.push(debounceRow.min_due);
    }

    const state = this.getDeviceState();
    if (state.bark_clear_due_at !== null) {
      candidates.push(state.bark_clear_due_at);
    }
    // Configured means a saved Bark config; a missing push token only suppresses pushes.
    if (state.enc_bark_config !== null) {
      const renewalRow = this.sql
        .exec<{ min_exp: number | null }>(
          `SELECT MIN(${RENEWAL_DUE_SQL}) AS min_exp
          FROM accounts
          WHERE status = 'active' AND watch_expires_at IS NOT NULL`,
        )
        .one();
      if (renewalRow.min_exp !== null) {
        candidates.push(renewalRow.min_exp * 1000);
      }
    } else if (state.bark_cleared_at !== null && this.countAccounts() > 0) {
      candidates.push((state.bark_cleared_at + UNINSTALL_GRACE_SECONDS) * 1000);
    }

    if (candidates.length === 0) {
      await this.ctx.storage.deleteAlarm();
      return null;
    }

    const nextAlarmMs = Math.max(nowMs, Math.min(...candidates));
    await this.ctx.storage.setAlarm(nextAlarmMs);
    return nextAlarmMs;
  }

  async renewIfDue(nowSec: number = Math.floor(Date.now() / 1000)): Promise<number> {
    if (this.getDeviceState().enc_bark_config === null) {
      return 0;
    }

    const dueAccounts = this.sql
      .exec<AccountRow>(
        `SELECT * FROM accounts
         WHERE status = 'active'
           AND watch_expires_at IS NOT NULL
           AND ${RENEWAL_DUE_SQL} <= ?`,
        nowSec,
      )
      .toArray();

    let renewedCount = 0;
    for (const acct of dueAccounts) {
      try {
        await this.serializeAccountOp(acct.account_id, async () => {
          const freshAcct = this.sql
            .exec<AccountRow>(
              `SELECT * FROM accounts
               WHERE account_id = ? AND status = 'active' AND ${RENEWAL_DUE_SQL} <= ?`,
              acct.account_id,
              nowSec,
            )
            .toArray()[0];
          if (!freshAcct) {
            return;
          }
          const renewed = await this.renewAccountWatchInternal(freshAcct, nowSec);
          if (!renewed) {
            const latest = this.sql
              .exec<{ status: AccountStatus }>(
                "SELECT status FROM accounts WHERE account_id = ?",
                acct.account_id,
              )
              .toArray()[0];
            if (latest?.status === "active") {
              this.sql.exec(
                "UPDATE accounts SET renewal_retry_after = ? WHERE account_id = ?",
                nowSec + RENEWAL_RETRY_BACKOFF_SECONDS,
                acct.account_id,
              );
            }
            return;
          }
          // When PATCH-renewing an existing Graph subscription, require subscription_id to still
          // match so a concurrent subscriptionRemoved lifecycle event is never overwritten.
          const isPatchRenewal =
            freshAcct.provider === "graph" && (renewed.subscriptionId ?? null) === null;
          const updatedRows = isPatchRenewal
            ? this.sql
                .exec<AccountRow>(
                  `UPDATE accounts SET
                    watch_expires_at = ?,
                    renewal_retry_after = NULL
                   WHERE account_id = ? AND subscription_id IS ?
                   RETURNING *`,
                  renewed.watchExpiresAt,
                  acct.account_id,
                  freshAcct.subscription_id,
                )
                .toArray()
            : this.sql
                .exec<AccountRow>(
                  `UPDATE accounts SET
                    watch_expires_at = ?,
                    lookup_key = COALESCE(?, lookup_key),
                    subscription_id = COALESCE(?, subscription_id),
                    client_state_hash = COALESCE(?, client_state_hash),
                    renewal_retry_after = NULL
                   WHERE account_id = ?
                   RETURNING *`,
                  renewed.watchExpiresAt,
                  renewed.lookupKey ?? null,
                  renewed.subscriptionId ?? null,
                  renewed.clientStateHash ?? null,
                  acct.account_id,
                )
                .toArray();
          const updated = updatedRows[0];
          if (!updated) {
            return;
          }
          await this.upsertD1Route(updated);
          renewedCount += 1;
        });
      } catch (err) {
        this.sql.exec(
          "UPDATE accounts SET renewal_retry_after = ? WHERE account_id = ?",
          nowSec + RENEWAL_RETRY_BACKOFF_SECONDS,
          acct.account_id,
        );
        logSecurityEvent({
          event: "account_renewal_failed",
          outcome: "error",
          deviceId: this.getDeviceId(),
          accountId: acct.account_id,
          provider: acct.provider,
          reason: err instanceof Error ? err.message : "renewal_error",
        });
      }
    }
    return renewedCount;
  }

  async executeUninstallTeardownIfDue(
    nowSec: number = Math.floor(Date.now() / 1000),
  ): Promise<boolean> {
    const isDue = (): boolean => {
      const state = this.getDeviceState();
      return (
        state.enc_bark_config === null &&
        state.bark_cleared_at !== null &&
        nowSec >= state.bark_cleared_at + UNINSTALL_GRACE_SECONDS
      );
    };
    if (!isDue() || !(await this.wipeAccounts(isDue))) {
      return false;
    }

    logSecurityEvent({
      event: "device_uninstall_teardown",
      outcome: "allow",
      deviceId: this.getDeviceId(),
    });
    return true;
  }

  override async alarm(): Promise<void> {
    await this.runAlarmCycle(Date.now());
  }

  async runAlarmCycle(
    nowMs: number = Date.now(),
    deviceId?: string,
    reconcileRoutes = false,
  ): Promise<void> {
    this.persistDeviceId(deviceId);
    if (this.isRetired()) {
      return;
    }
    const nowSec = Math.floor(nowMs / 1000);
    let rearmFromMs = nowMs;

    try {
      // 1. Execute due debounced webhook refreshes
      const debounced = this.sql
        .exec<AccountRow>(
          "SELECT * FROM accounts WHERE debounce_due_at IS NOT NULL AND debounce_due_at <= ?",
          nowMs,
        )
        .toArray();

      for (const acct of debounced) {
        await this.serializeAccountOp(acct.account_id, async () => {
          const freshAcct = this.sql
            .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", acct.account_id)
            .toArray()[0];
          if (
            !freshAcct ||
            freshAcct.debounce_due_at === null ||
            freshAcct.debounce_due_at > nowMs
          ) {
            return;
          }
          const activeDueAt = freshAcct.debounce_due_at;
          const activeRetryCount = freshAcct.refresh_retry_count;
          let clearedDueAt = false;
          try {
            const fetched =
              freshAcct.status === "active"
                ? await this.refreshUnreadCountInternal(freshAcct)
                : null;
            // A webhook that arrived meanwhile has set a new due time, which stays.
            this.sql.exec(
              "UPDATE accounts SET debounce_due_at = NULL, refresh_retry_count = 0 WHERE account_id = ? AND debounce_due_at = ?",
              acct.account_id,
              activeDueAt,
            );
            clearedDueAt = true;
            if (fetched !== null) {
              await this.recordUnreadAndPush(acct.account_id, fetched, "webhook");
            }
          } catch (err) {
            const state = this.getDeviceState();
            const pushPaused = state.enc_bark_config === null && state.bark_cleared_at !== null;
            const nextRetryCount = activeRetryCount + 1;
            const dueGuard = clearedDueAt ? "debounce_due_at IS NULL" : "debounce_due_at = ?";
            const guardArgs = clearedDueAt ? [] : [activeDueAt];
            if (pushPaused || nextRetryCount > MAX_REFRESH_RETRIES) {
              this.sql.exec(
                `UPDATE accounts SET debounce_due_at = NULL, refresh_retry_count = 0
                 WHERE account_id = ? AND ${dueGuard}`,
                acct.account_id,
                ...guardArgs,
              );
            } else {
              const delayMs = REFRESH_RETRY_MS * 2 ** (nextRetryCount - 1);
              this.sql.exec(
                `UPDATE accounts SET debounce_due_at = ?, refresh_retry_count = ?
                 WHERE account_id = ? AND status = 'active' AND ${dueGuard}`,
                nowMs + delayMs,
                nextRetryCount,
                acct.account_id,
                ...guardArgs,
              );
            }
            logSecurityEvent({
              event: "webhook_refresh_failed",
              outcome: "error",
              deviceId: this.getDeviceId(),
              accountId: acct.account_id,
              provider: acct.provider,
              reason: err instanceof Error ? err.message : "refresh_error",
            });
          }
        });
      }

      // 2. Clear the last silent notification when its delay has passed
      await this.clearNotificationIfDue(nowMs);

      // 3. Execute due renewals (paused while Bark is not configured)
      const renewedCount = await this.renewIfDue(nowSec);

      // 4. Daily badge refresh and re-send, when cron asks for it
      if (reconcileRoutes && this.getDeviceState().enc_bark_config !== null) {
        await this.refreshAndResendBadge(nowSec);
      }

      // 5. Execute 14-day uninstall teardown if grace period elapsed
      let tornDown = false;
      try {
        tornDown = await this.executeUninstallTeardownIfDue(nowSec);
      } catch (err) {
        // The teardown stays due, so an alarm armed for now would repeat without a pause
        rearmFromMs = nowMs + RENEWAL_RETRY_BACKOFF_SECONDS * 1000;
        logSecurityEvent({
          event: "uninstall_teardown_failed",
          outcome: "error",
          deviceId: this.getDeviceId(),
          reason: err instanceof Error ? err.message : "teardown_error",
        });
      }

      // 6. Re-encrypt any V1 secrets under V2 when key rotation is active
      if (reconcileRoutes) {
        await this.reencryptTokensIfKeyRotated();
      }

      // 7. Reconcile D1 webhook_routes when cron requests it or renewals/teardown changed state
      if (reconcileRoutes || renewedCount > 0 || tornDown) {
        await this.syncRoutesBestEffort();
      }
    } finally {
      // Always re-arm the next earliest alarm
      await this.rescheduleAlarm(rearmFromMs);
    }
  }

  override fetch(_request: Request): Promise<Response> {
    return Promise.resolve(new Response("Not Found", { status: 404 }));
  }
}
