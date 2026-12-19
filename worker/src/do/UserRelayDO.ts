import { DurableObject } from "cloudflare:workers";
import { APNS_TOKEN_REGEX, HttpApnsClient, type ApnsClient } from "../apns/client";
import { accountHash, logSecurityEvent } from "../crypto";
import type {
  AccountSeedInput,
  AccountStatus,
  AccountStatusDTO,
  Env,
  ProviderKind,
} from "../types";

const DEBOUNCE_MS = 400;
const RENEWAL_LEAD_SECONDS = 86_400; // 24 hours before expiry
const RENEWAL_RETRY_BACKOFF_SECONDS = 900; // 15 minutes retry floor on failed/unconfigured renewal
const UNINSTALL_GRACE_SECONDS = 14 * 86_400; // 14 days

type AccountRow = {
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
    subscriptionId?: string | null;
    clientStateHash?: string | null;
  } | null>;
  teardownAccount?: (account: AccountRow) => Promise<void>;
}

export class UserRelayDO extends DurableObject<Env> {
  private readonly sql: SqlStorage;
  private readonly refreshInFlight = new Map<string, Promise<void>>();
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

  async setApnsToken(
    token: string,
    nowSec: number = Math.floor(Date.now() / 1000),
    deviceId?: string,
  ): Promise<void> {
    if (!APNS_TOKEN_REGEX.test(token)) {
      throw new Error("Invalid APNs token format");
    }

    this.persistDeviceId(deviceId);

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
  ): Promise<void> {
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
    const state = this.getDeviceState();
    if (!state.apns_token) {
      return;
    }

    const totalBadge = this.computeTotalBadge();
    if (options.reason === "cron" && state.last_sent_badge === totalBadge) {
      return;
    }

    const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
    const result = await this.getApnsClient().sendBadgePush({
      deviceId: this.getDeviceId(),
      apnsToken: state.apns_token,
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
      this.sql.exec(
        "UPDATE device_state SET apns_token = NULL, apns_token_cleared_at = ? WHERE id = 1",
        nowSec,
      );
      await this.rescheduleAlarm(nowSec * 1000);
    }
  }

  async coalesceRefresh(accountId: string, task: () => Promise<void>): Promise<void> {
    const existing = this.refreshInFlight.get(accountId);
    if (existing) {
      return existing;
    }
    const promise = task().finally(() => {
      this.refreshInFlight.delete(accountId);
    });
    this.refreshInFlight.set(accountId, promise);
    return promise;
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

  async renewIfDue(nowSec: number = Math.floor(Date.now() / 1000)): Promise<void> {
    const state = this.getDeviceState();
    if (state.apns_token === null) {
      return;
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

    for (const acct of dueAccounts) {
      if (!this.providerHooks.renewAccountWatch) {
        this.sql.exec(
          "UPDATE accounts SET renewal_retry_after = ? WHERE account_id = ?",
          nowSec + RENEWAL_RETRY_BACKOFF_SECONDS,
          acct.account_id,
        );
        continue;
      }
      try {
        await this.coalesceRefresh(acct.account_id, async () => {
          const renewed = await this.providerHooks.renewAccountWatch?.(acct);
          if (!renewed) {
            this.sql.exec(
              "UPDATE accounts SET renewal_retry_after = ? WHERE account_id = ?",
              nowSec + RENEWAL_RETRY_BACKOFF_SECONDS,
              acct.account_id,
            );
            return;
          }
          this.sql.exec(
            `UPDATE accounts SET
              watch_expires_at = ?,
              subscription_id = COALESCE(?, subscription_id),
              client_state_hash = COALESCE(?, client_state_hash),
              renewal_retry_after = NULL
             WHERE account_id = ?`,
            renewed.watchExpiresAt,
            renewed.subscriptionId ?? null,
            renewed.clientStateHash ?? null,
            acct.account_id,
          );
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

    const accounts = this.sql.exec<AccountRow>("SELECT * FROM accounts").toArray();
    for (const acct of accounts) {
      if (this.providerHooks.teardownAccount) {
        try {
          await this.providerHooks.teardownAccount(acct);
        } catch {
          // Best-effort provider teardown during uninstall cleanup
        }
      }
    }

    this.sql.exec("DELETE FROM accounts");
    this.sql.exec(
      "UPDATE device_state SET apns_token_cleared_at = NULL, last_sent_badge = NULL WHERE id = 1",
    );

    const deviceId = this.getDeviceId();
    await this.env.DB.prepare("DELETE FROM webhook_routes WHERE device_id = ?")
      .bind(deviceId)
      .run();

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

  async runAlarmCycle(nowMs: number = Date.now()): Promise<void> {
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
          await this.coalesceRefresh(acct.account_id, async () => {
            let nextCount = acct.unread_count;
            if (this.providerHooks.refreshUnreadCount) {
              const fetched = await this.providerHooks.refreshUnreadCount(acct);
              if (fetched !== null) {
                nextCount = fetched;
              }
            }
            await this.recordUnreadAndPush(acct.account_id, nextCount, "webhook");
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
      await this.renewIfDue(nowSec);

      // 3. Execute 14-day uninstall teardown if grace period elapsed
      await this.executeUninstallTeardownIfDue(nowSec);
    } finally {
      // 4. Always re-arm next earliest alarm
      await this.rescheduleAlarm(nowMs);
    }
  }

  override fetch(_request: Request): Promise<Response> {
    return Promise.resolve(new Response("Not Found", { status: 404 }));
  }
}
