import { DurableObject } from "cloudflare:workers";
import { APNS_TOKEN_REGEX, HttpApnsClient, type ApnsClient } from "../apns/client";
import {
  accountHash,
  computeWebhookLookupKey,
  decryptRefreshToken,
  encryptRefreshToken,
  logSecurityEvent,
} from "../crypto";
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
  Env,
  GraphLifecycleEvent,
  ProviderKind,
  RegisterAccountInput,
  RegisterAccountResult,
} from "../types";

const DEBOUNCE_MS = 400;
const RENEWAL_LEAD_SECONDS = 86_400; // 24 hours before expiry
const RENEWAL_RETRY_BACKOFF_SECONDS = 900; // 15 minutes retry floor on failed/unconfigured renewal
const UNINSTALL_GRACE_SECONDS = 14 * 86_400; // 14 days
const ACCOUNT_ID_REGEX = /^[A-Za-z0-9_-]{1,128}$/;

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
  watch_expires_at: number | null;
  renewal_retry_after: number | null;
  subscription_id: string | null;
  client_state_hash: string | null;
  status: AccountStatus;
};

type DeviceStateRow = {
  id: number;
  device_id: string | null;
  apns_token: string | null;
  apns_token_cleared_at: number | null;
  last_sent_badge: number | null;
};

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
  private apnsClientOverride: ApnsClient | null = null;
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
        apns_token TEXT,
        apns_token_cleared_at INTEGER,
        last_sent_badge INTEGER
      );

      INSERT OR IGNORE INTO device_state (id, device_id, apns_token, apns_token_cleared_at, last_sent_badge)
      VALUES (1, NULL, NULL, NULL, NULL);
    `);

    const accountCols = this.sql
      .exec<{ name: string }>("PRAGMA table_info(accounts)")
      .toArray();
    if (!accountCols.some((c) => c.name === "renewal_retry_after")) {
      this.sql.exec("ALTER TABLE accounts ADD COLUMN renewal_retry_after INTEGER");
    }

    const deviceCols = this.sql
      .exec<{ name: string }>("PRAGMA table_info(device_state)")
      .toArray();
    if (!deviceCols.some((c) => c.name === "device_id")) {
      this.sql.exec("ALTER TABLE device_state ADD COLUMN device_id TEXT");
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

  setApnsClientForTest(client: ApnsClient | null): void {
    this.apnsClientOverride = client;
  }

  setProviderHooksForTest(hooks: ProviderHooks): void {
    this.providerHooks = hooks;
  }

  setDeviceIdForTest(deviceId: string): void {
    this.persistDeviceId(deviceId);
  }

  private getApnsClient(): ApnsClient {
    return this.apnsClientOverride ?? new HttpApnsClient(this.env);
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
    const rows = this.sql
      .exec<DeviceStateRow>(
        "SELECT id, device_id, apns_token, apns_token_cleared_at, last_sent_badge FROM device_state WHERE id = 1",
      )
      .toArray();
    return (
      rows[0] ?? {
        id: 1,
        device_id: null,
        apns_token: null,
        apns_token_cleared_at: null,
        last_sent_badge: null,
      }
    );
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

    const doAccounts = this.sql.exec<AccountRow>("SELECT * FROM accounts").toArray();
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
  }

  async handleInvalidGrant(accountId: string): Promise<void> {
    const deviceId = this.getDeviceId();
    this.sql.exec(
      `UPDATE accounts SET
        enc_refresh_token = '',
        status = 'reauth_required',
        watch_expires_at = NULL,
        renewal_retry_after = NULL,
        debounce_due_at = NULL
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
        debounce_due_at = NULL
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

  private async hasOtherActiveGmailRoutes(lookupKey: string): Promise<boolean> {
    const row = await this.env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM webhook_routes WHERE provider = 'gmail' AND lookup_key = ? AND status = 'active'",
    )
      .bind(lookupKey)
      .first<{ cnt: number }>();
    return (row?.cnt ?? 0) > 0;
  }

  private async teardownAccountInternal(
    acct: AccountRow,
    options: { skipGmailStop: boolean },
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
      if (!options.skipGmailStop) {
        try {
          const refreshed = await refreshGoogleAccessToken(this.env, refreshToken);
          await stopGmailWatch(this.env, refreshed.accessToken);
        } catch {
          // Best-effort watch stop
        }
      }
      await revokeGoogleToken(this.env, refreshToken);
      return;
    }

    if (acct.subscription_id) {
      try {
        const refreshed = await refreshMicrosoftAccessToken(this.env, refreshToken);
        await deleteGraphSubscription(this.env, refreshed.accessToken, acct.subscription_id);
      } catch {
        // Best-effort Graph subscription delete
      }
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
          return { ok: false, status: err.statusCode, error: err.message };
        }
        if (err instanceof InvalidGrantError) {
          return { ok: false, status: 400, error: "invalid_grant" };
        }
        return { ok: false, status: 502, error: "oauth_exchange_error" };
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

      // Re-enrollment cleanup of prior Graph subscription if any
      if (existingById?.subscription_id) {
        try {
          await deleteGraphSubscription(this.env, accessToken, existingById.subscription_id);
        } catch {
          // Best-effort cleanup of prior subscription
        }
      }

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

      try {
        if (input.provider === "gmail") {
          lookupKey = await computeWebhookLookupKey(
            this.env.WEBHOOK_LOOKUP_HMAC_KEY,
            normalizedEmail,
          );
          const [watch, unread] = await Promise.all([
            startGmailWatch(this.env, accessToken, nowSec),
            fetchGmailUnreadCount(this.env, accessToken),
          ]);
          watchExpiresAt = watch.watchExpiresAt;
          lastHistoryId = watch.historyId || null;
          unreadCount = unread;
        } else {
          const [sub, unread] = await Promise.all([
            createGraphSubscription(this.env, accessToken, nowSec),
            fetchGraphUnreadCount(this.env, accessToken),
          ]);
          lookupKey = sub.subscriptionId;
          subscriptionId = sub.subscriptionId;
          clientStateHash = sub.clientStateHash;
          watchExpiresAt = sub.watchExpiresAt;
          unreadCount = unread;
        }
      } catch {
        return { ok: false, status: 502, error: "provider_setup_failed" };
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
          await deleteGraphSubscription(this.env, accessToken, subscriptionId).catch(
            () => undefined,
          );
        }
        return { ok: false, status: 409, error: "provider_subject_already_enrolled" };
      }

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
            debounce_due_at = NULL,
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
            await deleteGraphSubscription(this.env, accessToken, subscriptionId).catch(
              () => undefined,
            );
          }
          return { ok: false, status: 409, error: "provider_subject_already_enrolled" };
        }
        throw err;
      }

      const savedRow = this.sql
        .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", input.accountId)
        .one();
      await this.upsertD1Route(savedRow);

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
        acct.provider === "gmail" && (await this.hasOtherActiveGmailRoutes(acct.lookup_key));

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
    await this.serializeAccountOp(accountId, async () => {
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

      this.sql.exec(
        "UPDATE accounts SET last_history_id = ? WHERE account_id = ?",
        historyId,
        accountId,
      );

      await this.scheduleWebhookDebounce(accountId, DEBOUNCE_MS, nowMs, deviceId);
    });
  }

  async handleGraphLifecycle(
    accountId: string,
    event: GraphLifecycleEvent,
    subscriptionId?: string,
    nowSec: number = Math.floor(Date.now() / 1000),
    deviceId?: string,
  ): Promise<void> {
    this.persistDeviceId(deviceId);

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

  async setApnsToken(
    token: string,
    nowSec: number = Math.floor(Date.now() / 1000),
    deviceId?: string,
  ): Promise<void> {
    this.persistDeviceId(deviceId);
    if (!APNS_TOKEN_REGEX.test(token)) {
      throw new Error("Invalid APNs token format");
    }

    const prevState = this.getDeviceState();
    const wasNull = prevState.apns_token === null;

    this.sql.exec(
      "UPDATE device_state SET apns_token = ?, apns_token_cleared_at = NULL WHERE id = 1",
      token,
    );

    if (wasNull) {
      // Wake immediately if any active account renewal became overdue while paused
      const overdueCount = this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM accounts WHERE status = 'active' AND watch_expires_at IS NOT NULL AND watch_expires_at <= ?",
          nowSec + RENEWAL_LEAD_SECONDS,
        )
        .one().cnt;
      if (overdueCount > 0) {
        await this.renewIfDue(nowSec);
      }
    }

    await this.rescheduleAlarm(nowSec * 1000);

    if (wasNull) {
      const accountCount = this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM accounts WHERE status IN ('active', 'reauth_required')",
        )
        .one().cnt;
      if (accountCount > 0) {
        await this.pushBadgeIfNeeded({ reason: "force", nowSec });
      }
    }
  }

  async scheduleWebhookDebounce(
    accountId: string,
    delayMs: number = DEBOUNCE_MS,
    nowMs: number = Date.now(),
    deviceId?: string,
  ): Promise<void> {
    this.persistDeviceId(deviceId);
    const dueAtMs = nowMs + Math.max(0, delayMs);
    this.sql.exec(
      "UPDATE accounts SET debounce_due_at = ? WHERE account_id = ? AND status = 'active'",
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

    const hash = reason === "webhook"
      ? await accountHash(existing.provider, existing.provider_subject)
      : undefined;

    await this.pushBadgeIfNeeded({
      reason,
      accountHash: hash,
    });
  }

  async pushBadgeIfNeeded(options: {
    reason: "webhook" | "cron" | "force";
    accountHash?: string;
    nowSec?: number;
  }): Promise<void> {
    const next = this.pushChain
      .catch(() => undefined)
      .then(() => this.pushBadgeIfNeededInternal(options));
    this.pushChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private async pushBadgeIfNeededInternal(options: {
    reason: "webhook" | "cron" | "force";
    accountHash?: string;
    nowSec?: number;
  }): Promise<void> {
    const state = this.getDeviceState();
    const sentToken = state.apns_token;
    if (!sentToken) {
      return;
    }

    const totalBadge = this.computeTotalBadge();
    if (options.reason === "cron" && state.last_sent_badge === totalBadge) {
      return;
    }

    const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
    const result = await this.getApnsClient().sendBadgePush({
      deviceId: this.getDeviceId(),
      apnsToken: sentToken,
      badge: totalBadge,
      accountHash: options.accountHash,
    });

    if (result.status === "ok") {
      this.sql.exec(
        "UPDATE device_state SET last_sent_badge = ? WHERE id = 1",
        totalBadge,
      );
      return;
    }

    if (result.status === "invalid_token") {
      const cleared = this.sql.exec(
        "UPDATE device_state SET apns_token = NULL, apns_token_cleared_at = ? WHERE id = 1 AND apns_token = ?",
        nowSec,
        sentToken,
      );
      if (cleared.rowsWritten > 0) {
        await this.rescheduleAlarm(nowSec * 1000);
      }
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
    if (state.apns_token !== null) {
      const renewalRow = this.sql
        .exec<{ min_exp: number | null }>(
          `SELECT MIN(
            CASE
              WHEN renewal_retry_after IS NOT NULL AND renewal_retry_after > (watch_expires_at - ?)
              THEN renewal_retry_after
              ELSE (watch_expires_at - ?)
            END
          ) AS min_exp
          FROM accounts
          WHERE status = 'active' AND watch_expires_at IS NOT NULL`,
          RENEWAL_LEAD_SECONDS,
          RENEWAL_LEAD_SECONDS,
        )
        .one();
      if (renewalRow.min_exp !== null) {
        candidates.push(renewalRow.min_exp * 1000);
      }
    } else if (state.apns_token_cleared_at !== null) {
      const acctCount = this.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM accounts")
        .one().cnt;
      if (acctCount > 0) {
        candidates.push((state.apns_token_cleared_at + UNINSTALL_GRACE_SECONDS) * 1000);
      }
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
    const state = this.getDeviceState();
    if (state.apns_token === null) {
      return 0;
    }

    const dueAccounts = this.sql
      .exec<AccountRow>(
        `SELECT * FROM accounts
         WHERE status = 'active'
           AND watch_expires_at IS NOT NULL
           AND watch_expires_at <= ?
           AND (renewal_retry_after IS NULL OR renewal_retry_after <= ?)`,
        nowSec + RENEWAL_LEAD_SECONDS,
        nowSec,
      )
      .toArray();

    let renewedCount = 0;
    for (const acct of dueAccounts) {
      try {
        await this.serializeAccountOp(acct.account_id, async () => {
          const freshAcct = this.sql
            .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", acct.account_id)
            .toArray()[0];
          if (
            !freshAcct ||
            freshAcct.status !== "active" ||
            freshAcct.watch_expires_at === null ||
            freshAcct.watch_expires_at > nowSec + RENEWAL_LEAD_SECONDS ||
            (freshAcct.renewal_retry_after !== null && freshAcct.renewal_retry_after > nowSec)
          ) {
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
            acct.account_id,
          );
          const updated = this.sql
            .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", acct.account_id)
            .one();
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
    const state = this.getDeviceState();
    if (
      state.apns_token !== null ||
      state.apns_token_cleared_at === null ||
      nowSec < state.apns_token_cleared_at + UNINSTALL_GRACE_SECONDS
    ) {
      return false;
    }

    const deviceId = this.getDeviceId();
    // Delete this device's D1 routes FIRST so multi-device Gmail stop check is accurate
    await this.env.DB.prepare("DELETE FROM webhook_routes WHERE device_id = ?")
      .bind(deviceId)
      .run();

    const accounts = this.sql.exec<AccountRow>("SELECT * FROM accounts").toArray();
    for (const acct of accounts) {
      try {
        const skipGmailStop =
          acct.provider === "gmail" && (await this.hasOtherActiveGmailRoutes(acct.lookup_key));
        await this.teardownAccountInternal(acct, { skipGmailStop });
      } catch {
        // Best-effort provider teardown during uninstall cleanup
      }
    }

    // Re-read device_state synchronously right before wiping SQLite in case apns_token was restored concurrently
    const freshState = this.getDeviceState();
    if (
      freshState.apns_token !== null ||
      freshState.apns_token_cleared_at === null ||
      nowSec < freshState.apns_token_cleared_at + UNINSTALL_GRACE_SECONDS
    ) {
      await this.syncRoutesToD1();
      return false;
    }

    this.sql.exec("DELETE FROM accounts");
    this.sql.exec(
      "UPDATE device_state SET apns_token_cleared_at = NULL, last_sent_badge = NULL WHERE id = 1",
    );

    logSecurityEvent({
      event: "device_uninstall_teardown",
      outcome: "allow",
      deviceId,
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
    const nowSec = Math.floor(nowMs / 1000);

    try {
      // 1. Execute due debounced webhook refreshes
      const debounced = this.sql
        .exec<AccountRow>(
          "SELECT * FROM accounts WHERE debounce_due_at IS NOT NULL AND debounce_due_at <= ?",
          nowMs,
        )
        .toArray();

      for (const acct of debounced) {
        this.sql.exec(
          "UPDATE accounts SET debounce_due_at = NULL WHERE account_id = ?",
          acct.account_id,
        );
        try {
          await this.serializeAccountOp(acct.account_id, async () => {
            const freshAcct = this.sql
              .exec<AccountRow>("SELECT * FROM accounts WHERE account_id = ?", acct.account_id)
              .toArray()[0];
            if (!freshAcct || freshAcct.status !== "active") {
              return;
            }
            const fetched = await this.refreshUnreadCountInternal(freshAcct);
            if (fetched !== null) {
              await this.recordUnreadAndPush(acct.account_id, fetched, "webhook");
            }
          });
        } catch (err) {
          logSecurityEvent({
            event: "webhook_refresh_failed",
            outcome: "error",
            deviceId: this.getDeviceId(),
            accountId: acct.account_id,
            provider: acct.provider,
            reason: err instanceof Error ? err.message : "refresh_error",
          });
        }
      }

      // 2. Execute due renewals (paused if apns_token IS NULL)
      const renewedCount = await this.renewIfDue(nowSec);

      // 3. Execute 14-day uninstall teardown if grace period elapsed
      const tornDown = await this.executeUninstallTeardownIfDue(nowSec);

      // 4. Re-encrypt any V1 tokens under V2 when key rotation is active
      if (reconcileRoutes) {
        await this.reencryptTokensIfKeyRotated();
      }

      // 5. Reconcile D1 webhook_routes when cron requests it or renewals/teardown changed state
      if (reconcileRoutes || renewedCount > 0 || tornDown) {
        await this.syncRoutesToD1();
      }
    } finally {
      // 5. Always re-arm next earliest alarm
      await this.rescheduleAlarm(nowMs);
    }
  }

  override fetch(_request: Request): Promise<Response> {
    return Promise.resolve(new Response("Not Found", { status: 404 }));
  }
}
