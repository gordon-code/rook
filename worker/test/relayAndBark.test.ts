import {
  createExecutionContext,
  createScheduledController,
  runInDurableObject,
  waitOnExecutionContext,
} from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { BarkPushParams } from "../src/bark/client";
import {
  apnsTokenHashPrefix,
  base64UrlDecode,
  base64UrlEncode,
  computeWebhookLookupKey,
  decryptBarkConfig,
  decryptBarkToken,
  encryptBarkConfig,
  encryptBarkToken,
  encryptRefreshToken,
  sha256Hex,
} from "../src/crypto";
import type { ApnsAuthDO } from "../src/do/ApnsAuthDO";
import type { UserRelayDO } from "../src/do/UserRelayDO";
import worker from "../src/index";
import type { BarkDeliveryMode, Env, PushSendResult } from "../src/types";

const typedEnv = env as unknown as Env;
const encoder = new TextEncoder();
const HOST = "https://relay.example.com";
const E2EE_KEY = "abcdefghijklmnopqrstuvwxyz-_0123";
const TOKEN_A = "a".repeat(64);
const TOKEN_B = "b".repeat(64);
const DAY = 86_400;
const OK: PushSendResult = { status: "ok" };
const REJECTED: PushSendResult = { status: "invalid_token", reason: "invalid_device_token" };
const UPSTREAM: PushSendResult = { status: "error", httpStatus: 500, reason: "upstream_error" };
const TIMEOUT: PushSendResult = { status: "error", httpStatus: 504, reason: "timeout" };

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function randomAddressKey(): string {
  return base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
}

function stubFor(deviceId: string) {
  return typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(deviceId));
}

function inDevice<R>(
  deviceId: string,
  callback: (instance: UserRelayDO, state: DurableObjectState) => R | Promise<R>,
): Promise<R> {
  return runInDurableObject(stubFor(deviceId), callback);
}

function deviceState(deviceId: string) {
  return inDevice(deviceId, (instance) => instance.getDeviceState());
}

interface Recorder {
  pushes: BarkPushParams[];
  respond: (params: BarkPushParams) => PushSendResult | Promise<PushSendResult>;
}

function record(instance: UserRelayDO, respond: Recorder["respond"] = () => OK): Recorder {
  const recorder: Recorder = { pushes: [], respond };
  instance.setPushClientForTest({
    async sendBadgePush(params: BarkPushParams) {
      recorder.pushes.push(params);
      return await recorder.respond(params);
    },
  });
  return recorder;
}

function recordFor(deviceId: string): Promise<Recorder> {
  return inDevice(deviceId, (instance) => record(instance));
}

function gate() {
  let open!: () => void;
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { open, opened };
}

function seedAccount(
  instance: UserRelayDO,
  accountId: string,
  unreadCount: number,
  extra: Partial<Parameters<UserRelayDO["seedAccountForTest"]>[0]> = {},
): void {
  instance.seedAccountForTest({
    accountId,
    provider: "gmail",
    providerSubject: `sub-${accountId}`,
    lookupKey: `lk-${accountId}`,
    // Already on the newest key, so no cycle tries to re-encrypt the placeholder
    encRefreshToken: "enc",
    keyVersion: 2,
    unreadCount,
    status: "active",
    ...extra,
  });
}

/** Saves a config and push token directly; no account exists yet, so nothing is sent. */
async function configure(
  instance: UserRelayDO,
  deviceId: string,
  mode: BarkDeliveryMode = "active",
): Promise<string> {
  const keyLookup = `lookup-${deviceId}`;
  await instance.setBarkConfig({ e2eeKey: E2EE_KEY, deliveryMode: mode }, deviceId, keyLookup);
  await instance.setBarkToken(TOKEN_A, deviceId, keyLookup);
  return keyLookup;
}

async function insertRoute(deviceId: string, accountId: string, lookupKey: string) {
  await typedEnv.DB.prepare(
    "INSERT INTO webhook_routes (device_id, account_id, provider, lookup_key, client_state_hash, next_renewal_at, status) VALUES (?, ?, 'gmail', ?, NULL, NULL, 'active')",
  )
    .bind(deviceId, accountId, lookupKey)
    .run();
}

async function routeCount(deviceId: string): Promise<number> {
  const row = await typedEnv.DB.prepare(
    "SELECT COUNT(*) AS cnt FROM webhook_routes WHERE device_id = ?",
  )
    .bind(deviceId)
    .first<{ cnt: number }>();
  return row?.cnt ?? 0;
}

interface DeviceRow {
  revoked_at: number | null;
  bark_key_lookup: string | null;
  bark_token_lookup: string | null;
}

function deviceRow(deviceId: string): Promise<DeviceRow | null> {
  return typedEnv.DB.prepare(
    "SELECT revoked_at, bark_key_lookup, bark_token_lookup FROM device_public_keys WHERE device_id = ?",
  )
    .bind(deviceId)
    .first<DeviceRow>();
}

async function createDevice(
  options: { deviceId?: string; createdAt?: number } = {},
): Promise<{
  deviceId: string;
  send: (method: string, path: string, body?: unknown, testEnv?: Env) => Promise<Response>;
}> {
  const deviceId = options.deviceId ?? `dev-${crypto.randomUUID()}`;
  const keyPair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as JsonWebKey;
  const createdAt = options.createdAt ?? nowSeconds();
  await typedEnv.DB.prepare(
    "INSERT INTO device_public_keys (device_id, public_key_jwk, created_at, last_seen_at) VALUES (?, ?, ?, ?)",
  )
    .bind(
      deviceId,
      JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }),
      createdAt,
      nowSeconds(),
    )
    .run();

  return {
    deviceId,
    async send(method, path, body, testEnv = typedEnv) {
      const text = typeof body === "string" ? body : body === undefined ? "" : JSON.stringify(body);
      const ts = String(nowSeconds());
      const nonce = crypto.randomUUID();
      const canonical = [method, path, deviceId, await sha256Hex(text), ts, nonce].join("\n");
      const signature = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        keyPair.privateKey,
        encoder.encode(canonical),
      );
      return worker.fetch(
        new Request(`${HOST}${path}`, {
          method,
          body: text === "" ? undefined : text,
          headers: {
            "X-Device-Id": deviceId,
            "X-Timestamp": ts,
            "X-Nonce": nonce,
            "X-Signature": base64UrlEncode(new Uint8Array(signature)),
          },
        }),
        testEnv,
      );
    },
  };
}

type Device = Awaited<ReturnType<typeof createDevice>>;

function saveBark(device: Device, addressKey: string, mode?: BarkDeliveryMode, testEnv?: Env) {
  return device.send(
    "PUT",
    "/v1/devices/me/bark",
    { address_key: addressKey, e2ee_key: E2EE_KEY, delivery_mode: mode },
    testEnv,
  );
}

let nextIp = 0;
function barkGet(path: string, options: { ip?: string; env?: Env } = {}): Promise<Response> {
  nextIp += 1;
  const ip = options.ip ?? `10.0.${String(Math.floor(nextIp / 250))}.${String(nextIp % 250)}`;
  return worker.fetch(
    new Request(`${HOST}${path}`, { headers: { "CF-Connecting-IP": ip } }),
    options.env ?? typedEnv,
  );
}

function barkRegister(addressKey: string, token: string, testEnv?: Env): Promise<Response> {
  return barkGet(`/bark/${addressKey}/register?devicetoken=${token}&device_type=ios&key=`, {
    env: testEnv,
  });
}

/** A Worker env whose Durable Object calls go through the given wrapper. */
function envWithDo(
  wrap: (real: ReturnType<typeof stubFor>) => Record<string, unknown>,
): Env {
  return {
    ...typedEnv,
    USER_RELAY_DO: {
      idFromName: (name: string) => typedEnv.USER_RELAY_DO.idFromName(name),
      get: (id: DurableObjectId) => wrap(typedEnv.USER_RELAY_DO.get(id)),
    } as unknown as Env["USER_RELAY_DO"],
  };
}

async function runCron(): Promise<void> {
  const ctx = createExecutionContext();
  await worker.scheduled(
    createScheduledController({ scheduledTime: Date.now(), cron: "0 3 * * *" }),
    typedEnv,
    ctx,
  );
  await waitOnExecutionContext(ctx);
}

let logs: string[] = [];

beforeEach(async () => {
  await typedEnv.DB.exec(
    "DELETE FROM device_public_keys; DELETE FROM webhook_routes; DELETE FROM attest_challenges; DELETE FROM replay_nonces;",
  );
  logs = [];
  vi.spyOn(console, "log").mockImplementation((line: string) => {
    logs.push(line);
  });
  // No test reaches the network unless it installs its own mock.
  vi.spyOn(globalThis, "fetch").mockImplementation(() =>
    Promise.reject(new TypeError("unexpected fetch")),
  );
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ApnsAuthDO provider tokens", () => {
  it("caches the ES256 provider JWT for 45 minutes and refreshes after expiry", async () => {
    const stub = typedEnv.APNS_AUTH_DO.get(typedEnv.APNS_AUTH_DO.idFromName("singleton-test"));

    const t0 = 1_800_000_000;
    const jwt1 = await stub.getProviderToken(t0);
    const jwt2 = await stub.getProviderToken(t0 + 2699); // 44m59s
    const jwt3 = await stub.getProviderToken(t0 + 2700); // 45m00s

    expect(jwt1.split(".")).toHaveLength(3);
    expect(jwt2).toBe(jwt1);
    expect(jwt3).not.toBe(jwt1);
  });

  it("invalidates the cached JWT when APNS_KEY_ID rotates", async () => {
    const authStub = typedEnv.APNS_AUTH_DO.get(
      typedEnv.APNS_AUTH_DO.idFromName("apns-rotation-test"),
    );
    const t0 = 1_700_200_000;
    const token1 = await authStub.getProviderToken(t0);

    // Simulate deploying a rotated APNS_KEY_ID while the cached JWT is within its 45-min TTL
    let token2 = "";
    await runInDurableObject(authStub, async (instance: ApnsAuthDO) => {
      const envMut = (instance as unknown as { env: Record<string, unknown> }).env;
      const originalKeyId = envMut["APNS_KEY_ID"];
      try {
        envMut["APNS_KEY_ID"] = "ROTATEDKEY";
        token2 = await instance.getProviderToken(t0 + 60);
      } finally {
        envMut["APNS_KEY_ID"] = originalKeyId;
      }
    });

    expect(token2).not.toBe(token1);
    const headerJson = JSON.parse(
      new TextDecoder().decode(base64UrlDecode(token2.split(".")[0] ?? "")),
    ) as { kid: string };
    expect(headerJson.kid).toBe("ROTATEDKEY");
  });
});

describe("Bark secrets at rest", () => {
  const config = { e2eeKey: E2EE_KEY, deliveryMode: "active" } as const;
  const v1Only = { TOKEN_ENCRYPTION_KEY_V1: typedEnv.TOKEN_ENCRYPTION_KEY_V1 };

  async function storeUnderV1(deviceId: string, state: DurableObjectState): Promise<void> {
    const encConfig = await encryptBarkConfig(v1Only, deviceId, config);
    const encToken = await encryptBarkToken(v1Only, deviceId, TOKEN_A);
    state.storage.sql.exec(
      "UPDATE device_state SET enc_bark_config = ?, bark_key_version = 1, enc_bark_token = ?, bark_token_key_version = 1, bark_key_lookup = 'lk' WHERE id = 1",
      encConfig.ciphertext,
      encToken.ciphertext,
    );
  }

  function reencrypt(instance: UserRelayDO): Promise<void> {
    return (
      instance as unknown as { reencryptTokensIfKeyRotated(): Promise<void> }
    ).reencryptTokensIfKeyRotated();
  }

  function holdNextEncrypt() {
    const started = gate();
    const release = gate();
    const real = crypto.subtle.encrypt.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, "encrypt").mockImplementationOnce(async (...args) => {
      started.open();
      await release.opened;
      return real(...args);
    });
    return { started: started.opened, release: release.open };
  }

  it("stores config and token encrypted and moves them from key V1 to V2", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance, state) => {
      await instance.setBarkConfig(config, deviceId, "lk");
      await instance.setBarkToken(TOKEN_A, deviceId, "lk");
      const stored = JSON.stringify(instance.getDeviceState());
      expect(stored).not.toContain(E2EE_KEY);
      expect(stored).not.toContain(TOKEN_A);

      await storeUnderV1(deviceId, state);
      await instance.runAlarmCycle(Date.now(), deviceId, true);

      const row = instance.getDeviceState();
      expect(row.bark_key_version).toBe(2);
      expect(row.bark_token_key_version).toBe(2);
      expect(await decryptBarkConfig(typedEnv, deviceId, row.enc_bark_config ?? "", 2)).toEqual(
        config,
      );
      expect(await decryptBarkToken(typedEnv, deviceId, row.enc_bark_token ?? "", 2)).toBe(
        TOKEN_A,
      );
    });
  });

  it("saves a new setup while the stored token is unreadable, and recovers with a new token", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance, state) => {
      const sendBadgePush = vi.fn(() => Promise.resolve({ status: "ok" as const }));
      instance.setPushClientForTest({ sendBadgePush });
      instance.seedAccountForTest({
        accountId: crypto.randomUUID(),
        provider: "gmail",
        providerSubject: "subject",
        lookupKey: "lookup",
        encRefreshToken: "unused",
        keyVersion: 1,
        unreadCount: 2,
      });
      await storeUnderV1(deviceId, state);
      const otherKey = { TOKEN_ENCRYPTION_KEY_V1: "ab".repeat(32) };
      const unreadable = await encryptBarkToken(otherKey, deviceId, TOKEN_A);
      state.storage.sql.exec(
        "UPDATE device_state SET enc_bark_token = ? WHERE id = 1",
        unreadable.ciphertext,
      );

      expect(await instance.setBarkConfig(config, deviceId, "lk")).toBe(true);
      expect(sendBadgePush).not.toHaveBeenCalled();

      expect(await instance.setBarkToken(TOKEN_A, deviceId, "lk")).toBe(true);
      expect(sendBadgePush).toHaveBeenCalledOnce();
    });
  });

  it("lets a clear made during re-encryption win", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance, state) => {
      await storeUnderV1(deviceId, state);
      const held = holdNextEncrypt();
      const running = reencrypt(instance);
      await held.started;
      await instance.clearBarkConfig(deviceId);
      held.release();
      await running;

      expect(instance.getDeviceState().enc_bark_config).toBeNull();
    });
  });

  it("lets a save made during re-encryption win", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance, state) => {
      await storeUnderV1(deviceId, state);
      const held = holdNextEncrypt();
      const running = reencrypt(instance);
      await held.started;
      const saved = { ...config, deliveryMode: "passive" } as const;
      await instance.setBarkConfig(saved, deviceId, "lk");
      held.release();
      await running;

      const row = instance.getDeviceState();
      expect(await decryptBarkConfig(typedEnv, deviceId, row.enc_bark_config ?? "", 2)).toEqual(
        saved,
      );
    });
  });

  it("lets a new token stored during re-encryption win", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance, state) => {
      await storeUnderV1(deviceId, state);
      const held = holdNextEncrypt();
      const running = reencrypt(instance);
      await held.started;
      expect(await instance.setBarkToken(TOKEN_B, deviceId, "lk")).toBe(true);
      held.release();
      await running;

      const row = instance.getDeviceState();
      expect(await decryptBarkToken(typedEnv, deviceId, row.enc_bark_token ?? "", 2)).toBe(
        TOKEN_B,
      );
    });
  });
});

describe("badge pushes", () => {
  it("sums active and reauth_required accounts, skipping only unchanged webhooks", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance) => {
      const recorder = record(instance);
      await configure(instance, deviceId);
      expect(recorder.pushes).toHaveLength(0);
      seedAccount(instance, "acct-1", 3);
      seedAccount(instance, "acct-2", 4, { provider: "graph", status: "reauth_required" });

      await instance.pushBadgeIfNeeded({ reason: "force" });
      expect(recorder.pushes.map((p) => p.badge)).toEqual([7]);

      await instance.recordUnreadAndPush("acct-1", 3, "webhook");
      expect(recorder.pushes).toHaveLength(1);

      await instance.pushBadgeIfNeeded({ reason: "cron" });
      await instance.pushBadgeIfNeeded({ reason: "force" });
      expect(recorder.pushes).toHaveLength(3);
    });
  });

  it("in banner mode shows the count on Bark and buzzes only on an increase", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance) => {
      const recorder = record(instance);
      await configure(instance, deviceId, "active");
      seedAccount(instance, "acct", 0);
      for (const count of [5, 3, 0, 2]) {
        await instance.recordUnreadAndPush("acct", count, "webhook");
      }
      instance.seedAccountForTest({
        accountId: "acct-2",
        provider: "graph",
        providerSubject: "oid",
        lookupKey: "lk2",
        encRefreshToken: "enc",
        keyVersion: 1,
        unreadCount: 1,
      });
      // A larger total on the daily re-send still does not buzz
      await instance.pushBadgeIfNeeded({ reason: "cron" });
      await instance.sendTestBarkPush(deviceId);

      expect(recorder.pushes.map((p) => [p.badge, p.level, p.barkBadge])).toEqual([
        [5, "active", 5],
        [3, "passive", 3],
        [0, "passive", 0],
        [2, "active", 2],
        [3, "passive", 3],
        [3, "active", 3],
      ]);
      expect(recorder.pushes.at(-1)?.isTest).toBe(true);
    });
  });

  it("in silent mode sends Bark badge 1 with every update and none with a test", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance) => {
      const recorder = record(instance);
      await configure(instance, deviceId, "passive");
      seedAccount(instance, "acct", 0);
      for (const count of [5, 3, 0]) {
        await instance.recordUnreadAndPush("acct", count, "webhook");
      }
      await instance.pushBadgeIfNeeded({ reason: "cron" });
      await instance.sendTestBarkPush(deviceId);

      expect(recorder.pushes.map((p) => [p.badge, p.level, p.barkBadge])).toEqual([
        [5, "passive", 1],
        [3, "passive", 1],
        [0, "passive", 1],
        [0, "passive", 1],
        [0, "active", undefined],
      ]);
    });
  });

  it("sends nothing once the last account is deleted", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance) => {
      const recorder = record(instance);
      await configure(instance, deviceId);
      seedAccount(instance, "acct", 4, { provider: "graph" });
      await instance.pushBadgeIfNeeded({ reason: "force" });

      expect((await instance.deleteAccount("acct")).ok).toBe(true);
      await instance.pushBadgeIfNeeded({ reason: "cron" });
      expect(recorder.pushes).toHaveLength(1);
    });
  });

  it("does not let an unknown outcome suppress the next update", async () => {
    for (const reason of ["timeout", "network_error"]) {
      const deviceId = crypto.randomUUID();
      await inDevice(deviceId, async (instance) => {
        const recorder = record(instance);
        await configure(instance, deviceId);
        seedAccount(instance, "acct", 0);
        await instance.recordUnreadAndPush("acct", 2, "webhook");

        recorder.respond = () => ({ status: "error", httpStatus: 504, reason });
        await instance.recordUnreadAndPush("acct", 3, "webhook");
        expect(instance.getDeviceState().last_sent_badge).toBeNull();

        recorder.respond = () => OK;
        await instance.recordUnreadAndPush("acct", 3, "webhook");
        expect(recorder.pushes.map((p) => p.badge)).toEqual([2, 3, 3]);
      });
    }
  });

  it("sends the unchanged count again when the first push to a new token failed", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance) => {
      const recorder = record(instance);
      const keyLookup = await configure(instance, deviceId);
      seedAccount(instance, "acct", 0);
      await instance.recordUnreadAndPush("acct", 3, "webhook");

      recorder.respond = () => ({ status: "error", httpStatus: 429, reason: "rate_limited" });
      await instance.setBarkToken(TOKEN_B, deviceId, keyLookup);
      recorder.respond = () => OK;
      await instance.recordUnreadAndPush("acct", 3, "webhook");

      expect(recorder.pushes.map((p) => [p.apnsToken, p.badge])).toEqual([
        [TOKEN_A, 3],
        [TOKEN_B, 3],
        [TOKEN_B, 3],
      ]);
    });
  });

  it("ignores a late success or timeout for a replaced token", async () => {
    for (const late of [OK, TIMEOUT]) {
      const deviceId = crypto.randomUUID();
      await inDevice(deviceId, async (instance, state) => {
        const recorder = record(instance);
        await configure(instance, deviceId, "passive");
        seedAccount(instance, "acct", 3);
        recorder.respond = () => {
          // While this push is in flight, another token takes over and builds up its own record
          state.storage.sql.exec(
            "UPDATE device_state SET enc_bark_token = 'newer', last_sent_badge = 7, bark_reject_count = 1 WHERE id = 1",
          );
          return late;
        };

        await instance.pushBadgeIfNeeded({ reason: "force" });
        expect(instance.getDeviceState()).toMatchObject({
          last_sent_badge: 7,
          bark_reject_count: 1,
          bark_clear_due_at: null,
        });
      });
    }
  });

  it("ignores a success that arrives after push was turned off", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance) => {
      const started = gate();
      const release = gate();
      record(instance, async () => {
        started.open();
        await release.opened;
        return OK;
      });
      await configure(instance, deviceId, "passive");
      seedAccount(instance, "acct", 2);

      const inFlight = instance.pushBadgeIfNeeded({ reason: "force" });
      await started.opened;
      await instance.clearBarkConfig(deviceId);
      release.open();
      await inFlight;

      expect(instance.getDeviceState().last_sent_badge).toBeNull();
      expect(instance.getDeviceState().bark_clear_due_at).toBeNull();
    });
  });
});

describe("daily badge refresh", () => {
  async function cycle(
    seed: (instance: UserRelayDO) => void,
    refresh: (accountId: string) => Promise<number | null>,
  ): Promise<BarkPushParams[]> {
    const deviceId = crypto.randomUUID();
    return inDevice(deviceId, async (instance) => {
      const recorder = record(instance);
      await configure(instance, deviceId, "active");
      seed(instance);
      instance.setProviderHooksForTest({
        refreshUnreadCount: (account) => refresh(account.account_id),
      });
      await instance.runAlarmCycle(Date.now(), deviceId, true);
      return recorder.pushes;
    });
  }

  it("re-sends the refreshed total passively, even when unchanged", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance) => {
      const recorder = record(instance);
      await configure(instance, deviceId, "active");
      seedAccount(instance, "acct", 0);
      await instance.recordUnreadAndPush("acct", 4, "webhook");
      let fetched = 4;
      instance.setProviderHooksForTest({ refreshUnreadCount: () => Promise.resolve(fetched) });

      await instance.runAlarmCycle(Date.now(), deviceId, true);
      fetched = 9;
      await instance.runAlarmCycle(Date.now(), deviceId, true);
      // Only cron asks for the refresh
      await instance.runAlarmCycle(Date.now(), deviceId);

      expect(recorder.pushes.map((p) => [p.badge, p.level])).toEqual([
        [4, "active"],
        [4, "passive"],
        [9, "passive"],
      ]);
    });
  });

  it("sends nothing without accounts, with a signed-out account or after a failed refresh", async () => {
    const two = (instance: UserRelayDO) => {
      seedAccount(instance, "good", 1);
      seedAccount(instance, "other", 2);
    };
    expect(await cycle(() => undefined, () => Promise.resolve(1))).toEqual([]);
    expect(
      await cycle(
        (instance) => {
          seedAccount(instance, "good", 1);
          seedAccount(instance, "signed-out", 2, { status: "reauth_required" });
        },
        () => Promise.resolve(1),
      ),
    ).toEqual([]);
    expect(await cycle(two, (id) => Promise.resolve(id === "other" ? null : 1))).toEqual([]);
    expect(
      await cycle(two, (id) =>
        id === "other" ? Promise.reject(new Error("provider_500")) : Promise.resolve(1),
      ),
    ).toEqual([]);
    expect(await cycle(two, () => Promise.resolve(1))).toHaveLength(1);
  });
});

describe("rejected push tokens", () => {
  it("clears the setup only after 3 rejections spanning 24 hours", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance, state) => {
      const recorder = record(instance);
      await configure(instance, deviceId);
      seedAccount(instance, "acct", 1);
      const t0 = nowSeconds();
      const push = (nowSec: number) => instance.pushBadgeIfNeeded({ reason: "force", nowSec });

      recorder.respond = () => REJECTED;
      await push(t0);
      await push(t0 + 2 * DAY);
      expect(instance.getDeviceState().bark_reject_count).toBe(2);
      expect(instance.getDeviceState().enc_bark_config).not.toBeNull();

      // A success starts the count again
      recorder.respond = () => OK;
      await push(t0 + 2 * DAY);
      expect(instance.getDeviceState().bark_reject_count).toBe(0);
      expect(instance.getDeviceState().bark_first_rejected_at).toBeNull();

      recorder.respond = () => REJECTED;
      await push(t0);
      await push(t0 + 60);
      await push(t0 + DAY - 1);
      expect(instance.getDeviceState().enc_bark_config).not.toBeNull();

      await push(t0 + DAY);
      const cleared = instance.getDeviceState();
      expect(cleared.enc_bark_config).toBeNull();
      expect(cleared.enc_bark_token).toBeNull();
      expect(cleared.bark_cleared_at).toBe(t0 + DAY);
      expect(await state.storage.getAlarm()).toBe((t0 + 15 * DAY) * 1000);
    });
  });

  it("ignores a late rejection for a token that has been replaced", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance) => {
      const started = gate();
      const release = gate();
      const recorder = record(instance);
      const keyLookup = await configure(instance, deviceId);
      seedAccount(instance, "acct", 3);
      recorder.respond = async (params) => {
        if (params.apnsToken !== TOKEN_A) {
          // Neither a success, which would reset the counters, nor a rejection
          return UPSTREAM;
        }
        started.open();
        await release.opened;
        return REJECTED;
      };

      const inFlight = instance.pushBadgeIfNeeded({ reason: "force" });
      await started.opened;
      const before = instance.getDeviceState().enc_bark_token;
      const rotation = instance.setBarkToken(TOKEN_B, deviceId, keyLookup);
      await vi.waitFor(() => {
        expect(instance.getDeviceState().enc_bark_token).not.toBe(before);
      });
      release.open();
      await Promise.all([inFlight, rotation]);

      const state = instance.getDeviceState();
      expect(state.bark_reject_count).toBe(0);
      expect(state.bark_first_rejected_at).toBeNull();
      expect(recorder.pushes.map((p) => p.apnsToken)).toEqual([TOKEN_A, TOKEN_B]);
    });
  });
});

describe("renewals, alarm and the 14-day uninstall teardown", () => {
  it("shares one alarm between debounce and renewals and wakes overdue renewals", async () => {
    const deviceId = crypto.randomUUID();
    const nowSec = 1_800_000_000;
    const nowMs = nowSec * 1000;
    await insertRoute(deviceId, "acct", "hmac-1");

    await inDevice(deviceId, async (instance, state) => {
      record(instance);
      let refreshed = 0;
      let renewed = 0;
      instance.setProviderHooksForTest({
        refreshUnreadCount() {
          refreshed += 1;
          return Promise.resolve(9);
        },
        renewAccountWatch() {
          renewed += 1;
          return Promise.resolve({ watchExpiresAt: nowSec + 9 * DAY });
        },
      });
      seedAccount(instance, "acct", 2, { watchExpiresAt: nowSec + 5 * DAY });
      const config = { e2eeKey: E2EE_KEY, deliveryMode: "active" } as const;
      await instance.setBarkConfig(config, deviceId, "lk", nowSec);

      await instance.scheduleWebhookDebounce("acct", 400, nowMs);
      expect(await state.storage.getAlarm()).toBe(nowMs + 400);
      await instance.runAlarmCycle(nowMs + 500);
      expect(refreshed).toBe(1);
      expect(instance.computeTotalBadge()).toBe(9);
      expect(await state.storage.getAlarm()).toBe((nowSec + 4 * DAY) * 1000);

      // Renewals pause while push is off and catch up as soon as it is saved again
      await instance.clearBarkConfig(deviceId, nowSec);
      await instance.runAlarmCycle((nowSec + 4 * DAY + 10) * 1000);
      expect(renewed).toBe(0);
      await instance.setBarkConfig(config, deviceId, "lk", nowSec + 4 * DAY + 10);
      expect(renewed).toBe(1);
    });
  });

  it("tears down 14 days after push was turned off, even if Bark keeps registering", async () => {
    const deviceId = crypto.randomUUID();
    await insertRoute(deviceId, "acct", "lk-acct");
    const clearedAt = nowSeconds();

    await inDevice(deviceId, async (instance, state) => {
      record(instance);
      let tornDown = 0;
      instance.setProviderHooksForTest({
        teardownAccount() {
          tornDown += 1;
          return Promise.resolve();
        },
      });
      const keyLookup = await configure(instance, deviceId);
      seedAccount(instance, "acct", 2);
      await instance.clearBarkConfig(deviceId, clearedAt);
      expect(await instance.setBarkToken(TOKEN_B, deviceId, keyLookup)).toBe(true);
      expect(await state.storage.getAlarm()).toBe((clearedAt + 14 * DAY) * 1000);

      await instance.runAlarmCycle((clearedAt + 14 * DAY - 1) * 1000);
      expect(tornDown).toBe(0);
      await instance.runAlarmCycle((clearedAt + 14 * DAY) * 1000);
      expect(tornDown).toBe(1);
      expect(instance.listAccountStatuses()).toHaveLength(0);
      expect(instance.getDeviceState()).toMatchObject({
        enc_bark_token: null,
        bark_key_lookup: null,
        bark_cleared_at: null,
        retired_at: null,
      });
      expect(await state.storage.getAlarm()).toBeNull();
    });
    expect(await routeCount(deviceId)).toBe(0);
  });

  it("keeps the accounts when push is turned back on during the teardown", async () => {
    const deviceId = crypto.randomUUID();
    await insertRoute(deviceId, "acct", "lk-acct");
    const clearedAt = nowSeconds();

    await inDevice(deviceId, async (instance) => {
      record(instance);
      const keyLookup = await configure(instance, deviceId);
      seedAccount(instance, "acct", 2);
      await instance.clearBarkConfig(deviceId, clearedAt);
      instance.setProviderHooksForTest({
        async teardownAccount() {
          await instance.setBarkConfig(
            { e2eeKey: E2EE_KEY, deliveryMode: "active" },
            deviceId,
            keyLookup,
          );
        },
      });

      await instance.runAlarmCycle((clearedAt + 14 * DAY) * 1000);
      expect(instance.listAccountStatuses()).toHaveLength(1);
      expect(instance.getDeviceState().enc_bark_config).not.toBeNull();
    });
    expect(await routeCount(deviceId)).toBe(1);
  });

  it("backs off when the teardown or the route sync cannot reach D1", async () => {
    const deviceId = crypto.randomUUID();
    const clearedAt = nowSeconds();
    const dueMs = (clearedAt + 14 * DAY) * 1000;

    await inDevice(deviceId, async (instance, state) => {
      record(instance);
      instance.setProviderHooksForTest({ teardownAccount: () => Promise.resolve() });
      await configure(instance, deviceId);
      seedAccount(instance, "acct", 1);
      await instance.clearBarkConfig(deviceId, clearedAt);

      const target = instance as unknown as { env: Env };
      const realEnv = target.env;
      let attempts = 0;
      target.env = {
        ...realEnv,
        DB: {
          prepare: () => {
            attempts += 1;
            throw new Error("d1_down");
          },
        } as unknown as D1Database,
      };

      await instance.runAlarmCycle(dueMs);
      expect(attempts).toBe(1);
      expect(await state.storage.getAlarm()).toBe(dueMs + 900_000);
      // Cron also asks for a route sync, whose failure stays inside the cycle
      await instance.runAlarmCycle(dueMs, deviceId, true);
      expect(logs.join("\n")).toContain("route_sync_failed");

      target.env = realEnv;
      await instance.runAlarmCycle(dueMs + 900_000);
      expect(instance.listAccountStatuses()).toHaveLength(0);
    });
  });

  it("keeps renewing while only the push token is missing", async () => {
    const deviceId = crypto.randomUUID();
    const nowSec = 1_800_000_000;
    await inDevice(deviceId, async (instance) => {
      let renewed = 0;
      instance.setProviderHooksForTest({
        renewAccountWatch() {
          renewed += 1;
          return Promise.resolve({ watchExpiresAt: nowSec + 9 * DAY });
        },
      });
      const config = { e2eeKey: E2EE_KEY, deliveryMode: "active" } as const;
      await instance.setBarkConfig(config, deviceId, "lk", nowSec);
      seedAccount(instance, "acct", 1, { watchExpiresAt: nowSec + 100 });
      await instance.runAlarmCycle(nowSec * 1000);
      expect(renewed).toBe(1);
    });
  });

  it("keeps its device ID across a cold alarm, backs off failed renewals and isolates accounts", async () => {
    const deviceId = crypto.randomUUID();
    const nowSec = 1_800_000_000;
    const pushUrls: string[] = [];
    vi.mocked(globalThis.fetch).mockImplementation((input) => {
      pushUrls.push(input instanceof Request ? input.url : String(input));
      return Promise.resolve(new Response("", { status: 200 }));
    });
    await insertRoute(deviceId, "acct-fail", "hmac-fail");

    await inDevice(deviceId, async (instance, state) => {
      let okRenewed = false;
      instance.setProviderHooksForTest({
        renewAccountWatch(account) {
          if (account.account_id === "acct-fail") {
            return Promise.reject(new Error("transient_provider_500"));
          }
          okRenewed = true;
          return Promise.resolve({ watchExpiresAt: nowSec + 5 * DAY });
        },
      });
      const config = { e2eeKey: E2EE_KEY, deliveryMode: "active" } as const;
      await instance.setBarkConfig(config, deviceId, "lk", nowSec);
      await instance.setBarkToken(TOKEN_A, deviceId, "lk", nowSec);
      expect(instance.getDeviceState().device_id).toBe(deviceId);
      seedAccount(instance, "acct-fail", 1, { watchExpiresAt: nowSec + 100 });
      seedAccount(instance, "acct-ok", 2, { provider: "graph", watchExpiresAt: nowSec + 200 });

      await instance.runAlarmCycle(nowSec * 1000);
      expect(okRenewed).toBe(true);
      expect(await state.storage.getAlarm()).toBe((nowSec + 900) * 1000);

      await instance.recordUnreadAndPush("acct-ok", 3, "webhook");
      expect(pushUrls).toEqual([`${typedEnv.APNS_HOST}/3/device/${TOKEN_A}`]);

      await instance.clearBarkConfig(deviceId, nowSec);
      await instance.runAlarmCycle((nowSec + 14 * DAY) * 1000);
      expect(instance.listAccountStatuses()).toHaveLength(0);
    });
    expect(await routeCount(deviceId)).toBe(0);
  });
});

describe("clearing the silent notification", () => {
  // Far enough ahead that no real alarm fires during a test
  let now = 0;

  beforeEach(() => {
    now = Date.now() + DAY * 1000;
    vi.spyOn(Date, "now").mockImplementation(() => now);
  });

  async function silentDevice(
    test: (
      instance: UserRelayDO,
      recorder: Recorder,
      deviceId: string,
      state: DurableObjectState,
    ) => Promise<void>,
    mode: BarkDeliveryMode = "passive",
  ): Promise<void> {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance, state) => {
      const recorder = record(instance);
      await configure(instance, deviceId, mode);
      seedAccount(instance, "acct", 0);
      await test(instance, recorder, deviceId, state);
    });
  }

  const clears = (recorder: Recorder) => recorder.pushes.filter((p) => p.isClear);

  it("is sent once, 5 seconds after a silent badge push, with the same count", async () => {
    await silentDevice(async (instance, recorder, _deviceId, state) => {
      // The clear is timed from the clock, not from the time the push was asked for
      seedAccount(instance, "acct", 3);
      await instance.pushBadgeIfNeeded({ reason: "force", nowSec: 1 });
      expect(instance.getDeviceState().bark_clear_due_at).toBe(now + 5000);
      expect(await state.storage.getAlarm()).toBe(now + 5000);

      await instance.runAlarmCycle(now + 4999);
      expect(clears(recorder)).toHaveLength(0);
      await instance.runAlarmCycle(now + 5000);
      await instance.runAlarmCycle(now + 6000);

      expect(clears(recorder)).toEqual([
        expect.objectContaining({ badge: 3, barkBadge: 0, level: "passive" }),
      ]);
      expect(instance.getDeviceState().bark_clear_due_at).toBeNull();
    });
  });

  it("is moved by a newer push", async () => {
    await silentDevice(async (instance, recorder) => {
      const start = now;
      await instance.recordUnreadAndPush("acct", 1, "webhook");
      now = start + 3000;
      await instance.recordUnreadAndPush("acct", 2, "webhook");

      await instance.runAlarmCycle(start + 5000);
      expect(clears(recorder)).toHaveLength(0);
      await instance.runAlarmCycle(start + 8000);
      expect(clears(recorder).map((p) => p.badge)).toEqual([2]);
    });
  });

  it("is dropped when a newer push lands while it waits its turn", async () => {
    await silentDevice(async (instance, recorder) => {
      await instance.recordUnreadAndPush("acct", 1, "webhook");
      const started = gate();
      const release = gate();
      recorder.respond = async () => {
        started.open();
        await release.opened;
        return OK;
      };

      const newer = instance.recordUnreadAndPush("acct", 2, "webhook");
      await started.opened;
      const cycle = instance.runAlarmCycle(now + 5000);
      release.open();
      await Promise.all([newer, cycle]);

      expect(clears(recorder)).toHaveLength(0);
      expect(instance.getDeviceState().bark_clear_due_at).toBe(now + 5000);
    });
  });

  it("is dropped when push is turned off while it waits its turn", async () => {
    await silentDevice(async (instance, recorder, deviceId) => {
      await instance.recordUnreadAndPush("acct", 1, "webhook");
      const started = gate();
      const release = gate();
      recorder.respond = async () => {
        started.open();
        await release.opened;
        return UPSTREAM;
      };

      const other = instance.pushBadgeIfNeeded({ reason: "force" });
      await started.opened;
      const cycle = instance.runAlarmCycle(now + 5000);
      await instance.clearBarkConfig(deviceId);
      release.open();
      await Promise.all([other, cycle]);

      expect(clears(recorder)).toHaveLength(0);
    });
  });

  it("is never sent after push was turned off, after a test push or in banner mode", async () => {
    await silentDevice(async (instance, recorder, deviceId) => {
      await instance.recordUnreadAndPush("acct", 1, "webhook");
      await instance.clearBarkConfig(deviceId);
      await instance.runAlarmCycle(now + 5000);
      expect(clears(recorder)).toHaveLength(0);
    });
    await silentDevice(async (instance, recorder, deviceId) => {
      await instance.recordUnreadAndPush("acct", 1, "webhook");
      await instance.sendTestBarkPush(deviceId);
      await instance.runAlarmCycle(now + 5000);
      expect(clears(recorder)).toHaveLength(0);
    });
    await silentDevice(async (instance, recorder) => {
      await instance.recordUnreadAndPush("acct", 1, "webhook");
      expect(instance.getDeviceState().bark_clear_due_at).toBeNull();
      await instance.runAlarmCycle(now + 5000);
      expect(clears(recorder)).toHaveLength(0);
    }, "active");
  });

  it("is not sent after a switch to banner mode, even if that push failed", async () => {
    await silentDevice(async (instance, recorder, deviceId) => {
      await instance.recordUnreadAndPush("acct", 1, "webhook");
      recorder.respond = () => UPSTREAM;
      await instance.setBarkConfig(
        { e2eeKey: E2EE_KEY, deliveryMode: "active" },
        deviceId,
        `lookup-${deviceId}`,
      );
      expect(instance.getDeviceState().bark_clear_due_at).toBe(now + 5000);

      await instance.runAlarmCycle(now + 5000);
      expect(clears(recorder)).toHaveLength(0);
    });
  });

  it("cannot wipe a test push queued behind the badge push that scheduled it", async () => {
    await silentDevice(async (instance, recorder, deviceId) => {
      seedAccount(instance, "acct", 1);
      const started = gate();
      const release = gate();
      recorder.respond = async (params) => {
        if (!params.isTest) {
          started.open();
          await release.opened;
        }
        return OK;
      };

      const badge = instance.pushBadgeIfNeeded({ reason: "force" });
      await started.opened;
      const test = instance.sendTestBarkPush(deviceId);
      release.open();
      await Promise.all([badge, test]);

      expect(instance.getDeviceState().bark_clear_due_at).toBeNull();
    });
  });

  it("cannot wipe a test push that is waiting when the clear falls due", async () => {
    await silentDevice(async (instance, recorder, deviceId) => {
      await instance.recordUnreadAndPush("acct", 1, "webhook");
      const started = gate();
      const release = gate();
      recorder.respond = async (params) => {
        if (params.isTest) {
          return OK;
        }
        started.open();
        await release.opened;
        return UPSTREAM;
      };

      const other = instance.pushBadgeIfNeeded({ reason: "force" });
      await started.opened;
      const test = instance.sendTestBarkPush(deviceId);
      const cycle = instance.runAlarmCycle(now + 5000);
      release.open();
      await Promise.all([other, test, cycle]);

      expect(clears(recorder)).toHaveLength(0);
    });
  });

  it("ignores its own failure", async () => {
    await silentDevice(async (instance, recorder) => {
      for (const respond of [
        () => REJECTED,
        () => TIMEOUT,
        () => Promise.reject(new Error("boom")),
      ]) {
        recorder.respond = () => OK;
        await instance.pushBadgeIfNeeded({ reason: "force" });
        recorder.respond = respond;
        await instance.runAlarmCycle(now + 5000);

        const state = instance.getDeviceState();
        expect(state.bark_clear_due_at).toBeNull();
        expect(state.bark_reject_count).toBe(0);
        expect(state.last_sent_badge).toBe(0);
      }
      expect(clears(recorder)).toHaveLength(3);
    });
  });
});

describe("Bark ping and register", () => {
  const notFound = { code: 404, message: "not found" };

  it("answers ping for any well-formed key and nothing else", async () => {
    const response = await barkGet(`/bark/${randomAddressKey()}/ping`);
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await response.json()).toEqual({
      code: 200,
      message: "pong",
      timestamp: expect.any(Number) as number,
    });

    const key = randomAddressKey();
    for (const path of [`/bark/short/ping`, `/bark/${key}/other`, `/bark/${key}`]) {
      const missing = await barkGet(path);
      expect(missing.status, path).toBe(404);
      expect(await missing.json()).toEqual(notFound);
    }
    const posted = await worker.fetch(
      new Request(`${HOST}/bark/${key}/ping`, { method: "POST" }),
      typedEnv,
    );
    expect(posted.status).toBe(404);

    const dotted = new Request(`${HOST}/bark/${key}/ping`);
    Object.defineProperty(dotted, "url", { value: `${HOST}/bark/./${key}/ping` });
    expect((await worker.fetch(dotted, typedEnv)).status).toBe(404);
  });

  it("stores a new token once, answers Bark's fields and never logs key or token", async () => {
    const device = await createDevice();
    const recorder = await recordFor(device.deviceId);
    await inDevice(device.deviceId, (instance) => {
      seedAccount(instance, "acct", 5);
    });
    const addressKey = randomAddressKey();
    expect((await saveBark(device, addressKey)).status).toBe(200);
    expect(recorder.pushes).toHaveLength(0);

    for (let launch = 0; launch < 2; launch++) {
      const response = await barkRegister(addressKey, TOKEN_A);
      expect(response.status).toBe(200);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(await response.json()).toEqual({
        code: 200,
        message: "success",
        timestamp: expect.any(Number) as number,
        data: { key: addressKey, device_key: addressKey, device_token: TOKEN_A },
      });
    }
    expect(recorder.pushes).toHaveLength(1);

    expect((await barkRegister(addressKey, TOKEN_B)).status).toBe(200);
    expect(recorder.pushes.map((p) => p.apnsToken)).toEqual([TOKEN_A, TOKEN_B]);

    const changes = logs.filter((line) => line.includes("bark_token_changed"));
    expect(changes).toHaveLength(2);
    expect(changes[1]).toContain(await apnsTokenHashPrefix(TOKEN_B));
    const all = logs.join("\n");
    expect(all).not.toContain(addressKey);
    expect(all).not.toContain(TOKEN_A);
    expect(all).not.toContain(TOKEN_B);
  });

  it("logs nothing while handling a request, whatever its outcome", async () => {
    const older = await createDevice({ createdAt: 1000 });
    const newer = await createDevice({ createdAt: 2000 });
    const olderKey = randomAddressKey();
    const addressKey = randomAddressKey();
    await saveBark(older, olderKey);
    await saveBark(newer, addressKey);
    const consoles = [
      vi.spyOn(console, "log"),
      vi.spyOn(console, "warn").mockImplementation(() => undefined),
      vi.spyOn(console, "error").mockImplementation(() => undefined),
    ];
    consoles.forEach((spy) => spy.mockClear());

    // The Durable Object is replaced, so any line would come from the Worker's own handling
    const quietDo = envWithDo(() => ({
      setBarkToken: () => Promise.resolve(true),
      deleteBarkToken: () => Promise.resolve(),
      teardownDevice: () => Promise.reject(new Error("do_down")),
    }));
    const limiting = (prefix: string): Env => ({
      ...quietDo,
      ENROLL_RATE_LIMITER: {
        limit: ({ key }: { key: string }) =>
          Promise.resolve({ success: !key.startsWith(prefix) }),
      },
    });
    const failing: Env[] = [
      envWithDo(() => ({ setBarkToken: () => Promise.reject(new Error("do_down")) })),
      {
        ...quietDo,
        DB: {
          prepare: () => {
            throw new Error("d1_down");
          },
        } as unknown as D1Database,
      },
      { ...quietDo, ENROLL_RATE_LIMITER: { limit: () => Promise.reject(new Error("down")) } },
    ];

    expect((await barkRegister(olderKey, TOKEN_A, quietDo)).status).toBe(200);
    // This also retires the older enrollment, and that teardown fails
    expect((await barkRegister(addressKey, TOKEN_A, quietDo)).status).toBe(200);
    expect((await deviceRow(older.deviceId))?.revoked_at).not.toBeNull();
    expect((await barkRegister(addressKey, "deleted", quietDo)).status).toBe(200);
    expect((await barkRegister(randomAddressKey(), TOKEN_A, quietDo)).status).toBe(404);
    expect((await barkRegister(addressKey, "nothex", quietDo)).status).toBe(400);
    expect((await barkRegister(addressKey, TOKEN_A, limiting("bark:"))).status).toBe(429);
    expect((await barkRegister(addressKey, TOKEN_A, limiting("bark_key:"))).status).toBe(429);
    for (const testEnv of failing) {
      expect((await barkRegister(addressKey, TOKEN_A, testEnv)).status).toBe(503);
    }
    for (const spy of consoles) {
      expect(spy).not.toHaveBeenCalled();
    }

    // The Durable Object reports a changed token from its own invocation
    const keyLookup = (await deviceRow(newer.deviceId))?.bark_key_lookup ?? "";
    await inDevice(newer.deviceId, (instance) =>
      instance.setBarkToken(TOKEN_B, newer.deviceId, keyLookup),
    );
    const changed = logs.filter((line) => line.includes("bark_token_changed"));
    expect(changed).toHaveLength(1);
    expect(changed[0]).toContain(await apnsTokenHashPrefix(TOKEN_B));
    for (const secret of [TOKEN_B, addressKey, "/bark/", "http"]) {
      expect(changed[0]).not.toContain(secret);
    }
  });

  it("refuses bad requests and answers unknown and revoked keys alike", async () => {
    const device = await createDevice();
    const recorder = await recordFor(device.deviceId);
    await inDevice(device.deviceId, (instance) => {
      seedAccount(instance, "acct", 5);
    });
    const addressKey = randomAddressKey();
    await saveBark(device, addressKey);

    for (const query of [
      "",
      "?devicetoken=nothex",
      `?devicetoken=${TOKEN_A}&device_type=watchos`,
    ]) {
      const response = await barkGet(`/bark/${addressKey}/register${query}`);
      expect(response.status, query).toBe(400);
      expect(await response.json()).toEqual({ code: 400, message: "bad request" });
    }
    expect((await barkGet(`/bark/${addressKey}/register?devicetoken=${TOKEN_A}`)).status).toBe(200);

    await typedEnv.DB.prepare("UPDATE device_public_keys SET revoked_at = 1").run();
    const stored = (await deviceState(device.deviceId)).enc_bark_token;
    const revoked = await barkRegister(addressKey, TOKEN_B);
    const unknown = await barkRegister(randomAddressKey(), TOKEN_A);
    expect(revoked.status).toBe(404);
    expect(unknown.status).toBe(404);
    expect(await revoked.json()).toEqual(notFound);
    expect(await unknown.json()).toEqual(notFound);
    expect(Object.fromEntries(revoked.headers)).toEqual(Object.fromEntries(unknown.headers));
    expect((await deviceState(device.deviceId)).enc_bark_token).toBe(stored);
    expect(recorder.pushes.map((p) => p.apnsToken)).toEqual([TOKEN_A]);
  });

  it("forgets the token when Bark deletes the server", async () => {
    const device = await createDevice();
    const recorder = await recordFor(device.deviceId);
    await inDevice(device.deviceId, (instance) => {
      seedAccount(instance, "acct", 5);
    });
    const addressKey = randomAddressKey();
    await saveBark(device, addressKey);
    await barkRegister(addressKey, TOKEN_A);

    const response = await barkRegister(addressKey, "deleted");
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      code: 200,
      data: { device_token: "deleted" },
    });
    expect((await deviceState(device.deviceId)).enc_bark_token).toBeNull();
    expect((await deviceRow(device.deviceId))?.bark_token_lookup).toBeNull();
    await inDevice(device.deviceId, (instance) =>
      instance.pushBadgeIfNeeded({ reason: "force" }),
    );
    expect(recorder.pushes).toHaveLength(1);

    const unknown = await barkRegister(randomAddressKey(), "deleted");
    expect(unknown.status).toBe(404);
    expect(await unknown.json()).toEqual(notFound);
  });

  it("keeps the new token when the old address reports itself deleted", async () => {
    const device = await createDevice();
    await recordFor(device.deviceId);
    const oldKey = randomAddressKey();
    const newKey = randomAddressKey();
    await saveBark(device, oldKey);
    await barkRegister(oldKey, TOKEN_A);

    // The address changes after the old one was looked up
    const testEnv = envWithDo((real) => ({
      deleteBarkToken: async (deviceId: string, keyLookup: string) => {
        expect((await saveBark(device, newKey)).status).toBe(200);
        expect((await barkRegister(newKey, TOKEN_B)).status).toBe(200);
        await real.deleteBarkToken(deviceId, keyLookup);
      },
    }));
    expect((await barkRegister(oldKey, "deleted", testEnv)).status).toBe(200);
    expect((await barkRegister(oldKey, "deleted")).status).toBe(404);

    expect((await deviceState(device.deviceId)).enc_bark_token).not.toBeNull();
    expect((await deviceRow(device.deviceId))?.bark_token_lookup).not.toBeNull();
  });

  it("rate-limits by IP and by address key", async () => {
    const key = randomAddressKey();
    const statuses: number[] = [];
    for (let i = 0; i < 31; i++) {
      statuses.push((await barkGet(`/bark/${key}/ping`, { ip: "203.0.113.200" })).status);
    }
    expect(statuses.slice(0, 30).every((s) => s === 200)).toBe(true);
    expect(statuses[30]).toBe(429);

    const device = await createDevice();
    const addressKey = randomAddressKey();
    await saveBark(device, addressKey);
    const fromMany: number[] = [];
    for (let i = 0; i < 31; i++) {
      // Every request comes from its own IP
      fromMany.push((await barkRegister(addressKey, TOKEN_A)).status);
    }
    expect(fromMany.slice(0, 30).every((s) => s === 200)).toBe(true);
    expect(fromMany[30]).toBe(429);
  });
});

describe("one phone, one enrollment", () => {
  async function connected(options: { deviceId?: string; createdAt?: number } = {}) {
    const device = await createDevice(options);
    await recordFor(device.deviceId);
    const addressKey = randomAddressKey();
    expect((await saveBark(device, addressKey)).status).toBe(200);
    return { ...device, addressKey };
  }

  async function expectRetired(deviceId: string): Promise<void> {
    expect(await deviceRow(deviceId)).toBeNull();
    expect((await deviceState(deviceId)).retired_at).not.toBeNull();
  }

  async function expectCurrent(deviceId: string): Promise<void> {
    expect((await deviceRow(deviceId))?.revoked_at).toBeNull();
    expect((await deviceState(deviceId)).retired_at).toBeNull();
  }

  it("retires the older enrollment when a newer one registers the same phone", async () => {
    const older = await connected({ createdAt: 1000 });
    const newer = await connected({ createdAt: 2000 });
    await barkRegister(older.addressKey, TOKEN_A);
    expect((await barkRegister(newer.addressKey, TOKEN_A)).status).toBe(200);

    await expectRetired(older.deviceId);
    await expectCurrent(newer.deviceId);
  });

  it("never lets an old address left in Bark retire the newer enrollment", async () => {
    const older = await connected({ createdAt: 1000 });
    const newer = await connected({ createdAt: 2000 });
    await barkRegister(newer.addressKey, TOKEN_A);

    const response = await barkRegister(older.addressKey, TOKEN_A);
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ code: 404, message: "not found" });
    await expectRetired(older.deviceId);
    await expectCurrent(newer.deviceId);
  });

  it("breaks an equal creation time by device ID, in either order", async () => {
    for (const newerFirst of [false, true]) {
      const suffix = crypto.randomUUID();
      const older = await connected({ deviceId: `a-${suffix}`, createdAt: 1000 });
      const newer = await connected({ deviceId: `b-${suffix}`, createdAt: 1000 });
      const order = newerFirst ? [newer, older] : [older, newer];
      const token = newerFirst ? TOKEN_B : TOKEN_A;
      for (const device of order) {
        await barkRegister(device.addressKey, token);
      }
      await expectRetired(older.deviceId);
      await expectCurrent(newer.deviceId);
    }
  });

  it("leaves exactly the newer enrollment after two parallel registers", async () => {
    const older = await connected({ createdAt: 1000 });
    const newer = await connected({ createdAt: 2000 });

    const [, newerResponse] = await Promise.all([
      barkRegister(older.addressKey, TOKEN_A),
      barkRegister(newer.addressKey, TOKEN_A),
    ]);
    expect(newerResponse.status).toBe(200);
    await expectRetired(older.deviceId);
    await expectCurrent(newer.deviceId);
  });

  it("replaces another device that saves the same Bark address", async () => {
    const first = await connected();
    const second = await createDevice();
    expect((await saveBark(second, first.addressKey)).status).toBe(200);
    await expectRetired(first.deviceId);
    await expectCurrent(second.deviceId);
  });

  it("lets a device revoked mid-save revoke nobody", async () => {
    const other = await connected();
    const revoked = await createDevice();
    const testEnv = envWithDo(() => ({
      setBarkConfig: async () => {
        await typedEnv.DB.prepare(
          "UPDATE device_public_keys SET revoked_at = 1 WHERE device_id = ?",
        )
          .bind(revoked.deviceId)
          .run();
        return true;
      },
    }));

    const response = await saveBark(revoked, other.addressKey, undefined, testEnv);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unknown_device" });
    await expectCurrent(other.deviceId);
  });

  it("lets a device revoked mid-register revoke nobody", async () => {
    const older = await connected({ createdAt: 1000 });
    await barkRegister(older.addressKey, TOKEN_A);
    const revoked = await connected({ createdAt: 2000 });
    const testEnv = envWithDo(() => ({
      setBarkToken: async () => {
        await typedEnv.DB.prepare(
          "UPDATE device_public_keys SET revoked_at = 1 WHERE device_id = ?",
        )
          .bind(revoked.deviceId)
          .run();
        return true;
      },
    }));

    expect((await barkRegister(revoked.addressKey, TOKEN_A, testEnv)).status).toBe(404);
    await expectCurrent(older.deviceId);
  });

  it("refuses a register for an address that changes while it is in flight", async () => {
    for (const changeAfterStoring of [false, true]) {
      const older = await connected({ createdAt: 1000 });
      const token = changeAfterStoring ? TOKEN_B : TOKEN_A;
      await barkRegister(older.addressKey, token);
      const device = await connected({ createdAt: 2000 });
      const replacement = randomAddressKey();

      const testEnv = envWithDo((real) => ({
        setBarkToken: async (apnsToken: string, deviceId: string, keyLookup: string) => {
          if (!changeAfterStoring) {
            expect((await saveBark(device, replacement)).status).toBe(200);
            return real.setBarkToken(apnsToken, deviceId, keyLookup);
          }
          const stored = await real.setBarkToken(apnsToken, deviceId, keyLookup);
          expect((await saveBark(device, replacement)).status).toBe(200);
          return stored;
        },
      }));

      expect((await barkRegister(device.addressKey, token, testEnv)).status).toBe(404);
      expect((await deviceState(device.deviceId)).enc_bark_token).toBeNull();
      expect((await deviceRow(device.deviceId))?.bark_token_lookup).toBeNull();
      await expectCurrent(older.deviceId);
    }
  });
});

describe("device Bark routes", () => {
  it("keeps the Bark link through push off and on, and drops it for a new address", async () => {
    const device = await createDevice();
    const recorder = await recordFor(device.deviceId);
    await inDevice(device.deviceId, (instance) => {
      seedAccount(instance, "acct", 5);
    });
    const status = async () => {
      const response = await device.send("GET", "/v1/accounts/status");
      return response.json<{ barkConfigured: boolean }>();
    };
    const addressKey = randomAddressKey();

    expect((await status()).barkConfigured).toBe(false);
    await saveBark(device, addressKey);
    expect((await status()).barkConfigured).toBe(false);
    await barkRegister(addressKey, TOKEN_A);
    expect((await status()).barkConfigured).toBe(true);

    const off = await device.send("DELETE", "/v1/devices/me/bark");
    expect(off.status).toBe(200);
    expect(await off.json()).toEqual({ ok: true });
    expect((await status()).barkConfigured).toBe(false);

    await saveBark(device, addressKey);
    expect((await status()).barkConfigured).toBe(true);
    expect(recorder.pushes.map((p) => p.apnsToken)).toEqual([TOKEN_A, TOKEN_A]);

    await saveBark(device, randomAddressKey());
    expect((await status()).barkConfigured).toBe(false);
    expect((await deviceState(device.deviceId)).enc_bark_token).toBeNull();
    expect(recorder.pushes).toHaveLength(2);
  });

  it("validates PUT /v1/devices/me/bark and defaults to silent mode", async () => {
    const device = await createDevice();
    const recorder = await recordFor(device.deviceId);
    const put = (body: unknown, testEnv?: Env) =>
      device.send("PUT", "/v1/devices/me/bark", body, testEnv);
    const valid = { address_key: randomAddressKey(), e2ee_key: E2EE_KEY };

    for (const [body, error] of [
      ["null", "invalid_json"],
      ["[]", "invalid_json"],
      ["{", "invalid_json"],
      [{}, "invalid_bark_config"],
      [{ ...valid, address_key: "short" }, "invalid_bark_config"],
      [{ ...valid, e2ee_key: "short" }, "invalid_bark_config"],
      [{ ...valid, delivery_mode: "loud" }, "invalid_bark_config"],
      [{ ...valid, delivery_mode: null }, "invalid_bark_config"],
    ] as const) {
      const response = await put(body);
      expect(response.status, JSON.stringify(body)).toBe(400);
      expect(await response.json()).toEqual({ error });
    }

    const failingDb: Env = {
      ...typedEnv,
      DB: {
        prepare: (sql: string) => typedEnv.DB.prepare(sql),
        batch: () => Promise.reject(new Error("d1_down")),
      } as unknown as D1Database,
    };
    const unavailable = await put(valid, failingDb);
    expect(unavailable.status).toBe(503);
    expect(await unavailable.json()).toEqual({ error: "service_unavailable" });

    const saved = await put(valid);
    expect(saved.status).toBe(200);
    expect(await saved.json()).toEqual({ ok: true });
    await barkRegister(valid.address_key, TOKEN_A);
    await inDevice(device.deviceId, async (instance) => {
      seedAccount(instance, "acct", 2);
      await instance.pushBadgeIfNeeded({ reason: "force" });
    });
    expect(recorder.pushes.at(-1)).toMatchObject({ level: "passive", barkBadge: 1 });

    await stubFor(device.deviceId).teardownDevice(device.deviceId);
    const retired = await put(valid);
    expect(retired.status).toBe(401);
    expect(await retired.json()).toEqual({ error: "unknown_device" });
  });

  it("maps every test-push outcome", async () => {
    const device = await createDevice();
    const recorder = await recordFor(device.deviceId);
    const testPush = () => device.send("POST", "/v1/devices/me/bark/test");
    const expectError = async (status: number, error: string) => {
      const response = await testPush();
      expect(response.status, error).toBe(status);
      expect(await response.json()).toEqual({ error });
    };

    await expectError(400, "not_configured");
    const addressKey = randomAddressKey();
    await saveBark(device, addressKey);
    await expectError(400, "not_connected");
    await barkRegister(addressKey, TOKEN_A);

    const sent = await testPush();
    expect(sent.status).toBe(200);
    expect(await sent.json()).toEqual({ ok: true });

    const failure = (reason: string): PushSendResult => ({
      status: "error",
      httpStatus: 500,
      reason,
    });
    const cases: Array<[PushSendResult, number, string]> = [
      [failure("invalid_config"), 400, "invalid_config"],
      [REJECTED, 422, "invalid_device_token"],
      [failure("rate_limited"), 429, "rate_limited"],
      [failure("push_key_rejected"), 502, "push_key_rejected"],
      [failure("upstream_error"), 502, "upstream_error"],
      [failure("network_error"), 502, "network_error"],
      [failure("timeout"), 504, "timeout"],
    ];
    for (const [result, status, error] of cases) {
      recorder.respond = () => result;
      await expectError(status, error);
    }
    // A test push never counts towards clearing the setup
    expect((await deviceState(device.deviceId)).bark_reject_count).toBe(0);
  });
});

describe("device retirement", () => {
  function mockGoogle() {
    const calls: string[] = [];
    vi.mocked(globalThis.fetch).mockImplementation((input) => {
      const url = input instanceof Request ? input.url : String(input);
      calls.push(url);
      if (url === "https://oauth2.googleapis.com/token") {
        return Promise.resolve(
          Response.json({
            access_token: "at",
            scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
          }),
        );
      }
      return Promise.resolve(new Response(null, { status: 200 }));
    });
    return calls;
  }

  async function seedGmail(deviceId: string, lookupKey: string): Promise<void> {
    const token = await encryptRefreshToken(
      typedEnv,
      { deviceId, accountId: "acct", provider: "gmail", providerSubject: "sub-acct" },
      "refresh-token",
    );
    await inDevice(deviceId, (instance) => {
      seedAccount(instance, "acct", 1, {
        lookupKey,
        encRefreshToken: token.ciphertext,
        keyVersion: token.keyVersion,
      });
    });
    await insertRoute(deviceId, "acct", lookupKey);
  }

  async function expectWiped(deviceId: string): Promise<void> {
    await inDevice(deviceId, (instance) => {
      expect(instance.listAccountStatuses()).toHaveLength(0);
      expect(instance.getDeviceState()).toMatchObject({
        enc_bark_config: null,
        enc_bark_token: null,
        bark_key_lookup: null,
      });
      expect(instance.getDeviceState().retired_at).not.toBeNull();
    });
    expect(await routeCount(deviceId)).toBe(0);
  }

  it("removes everything on DELETE /v1/devices/me", async () => {
    const device = await createDevice();
    await recordFor(device.deviceId);
    await saveBark(device, randomAddressKey());
    await seedGmail(device.deviceId, "mailbox");
    const calls = mockGoogle();

    const response = await device.send("DELETE", "/v1/devices/me");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true });
    expect(calls).toContain("https://gmail.googleapis.com/gmail/v1/users/me/stop");
    expect(calls).toContain("https://oauth2.googleapis.com/revoke");
    expect(await deviceRow(device.deviceId)).toBeNull();
    await expectWiped(device.deviceId);

    const after = await device.send("GET", "/v1/accounts/status");
    expect(after.status).toBe(401);
    expect(await after.json()).toEqual({ error: "unknown_device" });
  });

  it("changes nothing and answers 503 when the revocation cannot be stored", async () => {
    const device = await createDevice();
    const failingDb: Env = {
      ...typedEnv,
      DB: {
        prepare: (sql: string) => {
          if (sql.includes("SET revoked_at")) {
            throw new Error("d1_down");
          }
          return typedEnv.DB.prepare(sql);
        },
      } as unknown as D1Database,
    };
    const response = await device.send("DELETE", "/v1/devices/me", undefined, failingDb);
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: "service_unavailable" });
    expect((await deviceRow(device.deviceId))?.revoked_at).toBeNull();
    expect((await deviceState(device.deviceId)).retired_at).toBeNull();
  });

  it("waits for a push in flight before touching the accounts", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance) => {
      const events: string[] = [];
      const started = gate();
      const release = gate();
      record(instance, async () => {
        started.open();
        await release.opened;
        events.push("push");
        return OK;
      });
      await configure(instance, deviceId);
      seedAccount(instance, "acct", 2);
      instance.setProviderHooksForTest({
        teardownAccount() {
          events.push("teardown");
          return Promise.resolve();
        },
      });

      const push = instance.pushBadgeIfNeeded({ reason: "force" });
      await started.opened;
      const teardown = instance.teardownDevice(deviceId);
      // Long enough for a teardown that did not wait to reach the accounts
      await new Promise((resolve) => setTimeout(resolve, 50));
      release.open();
      await Promise.all([push, teardown]);

      expect(events).toEqual(["push", "teardown"]);
    });
  });

  it("wipes even when the provider fails", async () => {
    const deviceId = crypto.randomUUID();
    await seedGmail(deviceId, "mailbox");
    await stubFor(deviceId).teardownDevice(deviceId);
    await expectWiped(deviceId);
    expect(vi.mocked(globalThis.fetch)).toHaveBeenCalled();
  });

  it("wipes nothing on a D1 failure and lets the next cron finish", async () => {
    const device = await createDevice();
    await seedGmail(device.deviceId, "mailbox");
    let realEnv!: Env;
    await inDevice(device.deviceId, (instance) => {
      const target = instance as unknown as { env: Env };
      realEnv = target.env;
      target.env = {
        ...realEnv,
        DB: {
          prepare: () => {
            throw new Error("d1_down");
          },
        } as unknown as D1Database,
      };
    });

    expect((await device.send("DELETE", "/v1/devices/me")).status).toBe(200);
    expect((await deviceRow(device.deviceId))?.revoked_at).not.toBeNull();
    await inDevice(device.deviceId, (instance) => {
      expect(instance.listAccountStatuses()).toHaveLength(1);
      (instance as unknown as { env: Env }).env = realEnv;
    });

    mockGoogle();
    await runCron();
    expect(await deviceRow(device.deviceId)).toBeNull();
    await expectWiped(device.deviceId);
  });

  it("neither stops nor revokes a mailbox another device still uses", async () => {
    const leaving = crypto.randomUUID();
    const staying = crypto.randomUUID();
    await seedGmail(leaving, "shared-mailbox");
    await seedGmail(staying, "shared-mailbox");
    const calls = mockGoogle();

    await stubFor(leaving).teardownDevice(leaving);
    await expectWiped(leaving);
    expect(calls).toEqual([]);
    expect(await routeCount(staying)).toBe(1);
  });

  it("retires silent and revoked devices from cron and keeps the rest", async () => {
    const silent = await createDevice();
    const revoked = await createDevice();
    const active = await createDevice();
    const setRow = (column: "last_seen_at" | "revoked_at", value: number, deviceId: string) =>
      typedEnv.DB.prepare(`UPDATE device_public_keys SET ${column} = ? WHERE device_id = ?`)
        .bind(value, deviceId)
        .run();
    await setRow("last_seen_at", nowSeconds() - 30 * DAY - 10, silent.deviceId);
    await setRow("revoked_at", nowSeconds(), revoked.deviceId);
    await setRow("last_seen_at", nowSeconds() - 30 * DAY + 60, active.deviceId);

    await runCron();

    expect(await deviceRow(silent.deviceId)).toBeNull();
    expect(await deviceRow(revoked.deviceId)).toBeNull();
    expect((await deviceRow(active.deviceId))?.revoked_at).toBeNull();
    await expectWiped(silent.deviceId);
    await expectWiped(revoked.deviceId);
    const retired = logs
      .filter((line) => line.includes('"device_retired"'))
      .map((line) => JSON.parse(line) as { deviceId: string; reason: string });
    expect(Object.fromEntries(retired.map((r) => [r.deviceId, r.reason]))).toEqual({
      [silent.deviceId]: "inactive",
      [revoked.deviceId]: "revoked",
    });
  });

  it("stores nothing when a save or a register is overtaken by the teardown", async () => {
    for (const call of ["config", "token"] as const) {
      const deviceId = crypto.randomUUID();
      await inDevice(deviceId, async (instance) => {
        const recorder = record(instance);
        const keyLookup = await configure(instance, deviceId);
        const config = { e2eeKey: E2EE_KEY, deliveryMode: "active" } as const;

        const pending =
          call === "config"
            ? instance.setBarkConfig(config, deviceId, keyLookup)
            : instance.setBarkToken(TOKEN_B, deviceId, keyLookup);
        const teardown = instance.teardownDevice(deviceId);
        const [stored] = await Promise.all([pending, teardown]);

        expect(stored).toBe(false);
        expect(instance.getDeviceState()).toMatchObject({
          enc_bark_config: null,
          enc_bark_token: null,
        });
        expect(recorder.pushes).toHaveLength(0);
      });
    }
  });

  it("ignores webhooks, alarms and route writes once retired", async () => {
    const deviceId = crypto.randomUUID();
    await inDevice(deviceId, async (instance, state) => {
      await instance.teardownDevice(deviceId);
      const refreshed: string[] = [];
      instance.setProviderHooksForTest({
        refreshUnreadCount(account) {
          refreshed.push(account.account_id);
          return Promise.resolve(1);
        },
      });
      seedAccount(instance, "acct", 1, { lastHistoryId: "5" });
      // Overdue, so an alarm cycle that ran would refresh it
      seedAccount(instance, "graph-acct", 1, { provider: "graph", debounceDueAt: 1 });
      await instance.processGmailWebhook("acct", "9");
      await instance.scheduleWebhookDebounce("acct", 0);
      await instance.handleGraphLifecycle("graph-acct", "missed");
      // A leftover route is deleted, and the account gets none
      await insertRoute(deviceId, "leftover", "lk-leftover");
      await instance.syncRoutesToD1();
      await instance.runAlarmCycle(Date.now(), deviceId, true);

      expect(refreshed).toEqual([]);
      expect(instance.getAccountForTest("acct")).toMatchObject({
        last_history_id: "5",
        debounce_due_at: null,
      });
      expect(await state.storage.getAlarm()).toBeNull();
    });
    expect(await routeCount(deviceId)).toBe(0);
    // A retired object can still be torn down again, so cron can retry
    await stubFor(deviceId).teardownDevice(deviceId);
    await expectWiped(deviceId);
  });
});

describe("a sign-in that finishes after the device was retired", () => {
  const email = "shared@gmail.com";

  async function enrollAndTearDown(deviceId: string): Promise<string[]> {
    const calls: string[] = [];
    const reached = gate();
    const release = gate();
    const idToken = [
      base64UrlEncode(encoder.encode(JSON.stringify({ alg: "RS256" }))),
      base64UrlEncode(
        encoder.encode(
          JSON.stringify({
            iss: "https://accounts.google.com",
            aud: typedEnv.GOOGLE_WORKER_CLIENT_ID,
            sub: "sub-late",
            email,
            email_verified: true,
            exp: nowSeconds() + 3600,
          }),
        ),
      ),
      "signature",
    ].join(".");
    vi.mocked(globalThis.fetch).mockImplementation(async (input) => {
      const url = input instanceof Request ? input.url : String(input);
      calls.push(url);
      if (url === "https://oauth2.googleapis.com/token") {
        return Response.json({
          access_token: "at",
          refresh_token: "rt",
          id_token: idToken,
          scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
        });
      }
      if (url.endsWith("/profile")) {
        return Response.json({ emailAddress: email });
      }
      if (url.endsWith("/watch")) {
        return Response.json({ historyId: "1", expiration: String(Date.now() + DAY * 1000) });
      }
      if (url.endsWith("/labels/INBOX")) {
        reached.open();
        await release.opened;
        return Response.json({ messagesUnread: 1 });
      }
      return new Response(null, { status: 200 });
    });

    await inDevice(deviceId, async (instance) => {
      const pending = instance.registerAccount({
        deviceId,
        accountId: "acct-late",
        provider: "gmail",
        expectedProviderSubject: "sub-late",
        authCode: "code",
        codeVerifier: "v".repeat(43),
        redirectUri: typedEnv.ALLOWED_GOOGLE_REDIRECT_URI ?? "",
      });
      await reached.opened;
      await instance.teardownDevice(deviceId);
      release.open();

      expect(await pending).toEqual({ ok: false, status: 401, error: "unknown_device" });
      expect(instance.listAccountStatuses()).toHaveLength(0);
    });
    expect(await routeCount(deviceId)).toBe(0);
    return calls;
  }

  it("stops the watch and revokes the grant it just created", async () => {
    const calls = await enrollAndTearDown(crypto.randomUUID());
    expect(calls).toContain("https://gmail.googleapis.com/gmail/v1/users/me/stop");
    expect(calls).toContain("https://oauth2.googleapis.com/revoke");
  });

  it("leaves the watch and grant when another device uses the mailbox", async () => {
    const other = crypto.randomUUID();
    await insertRoute(
      other,
      "acct-other",
      await computeWebhookLookupKey(typedEnv.WEBHOOK_LOOKUP_HMAC_KEY, email),
    );

    const calls = await enrollAndTearDown(crypto.randomUUID());
    expect(calls).not.toContain("https://gmail.googleapis.com/gmail/v1/users/me/stop");
    expect(calls).not.toContain("https://oauth2.googleapis.com/revoke");
    expect(await routeCount(other)).toBe(1);
  });
});

describe("OAuth 302 trampoline", () => {
  const state = "s".repeat(43);
  const get = (path: string) => worker.fetch(new Request(`${HOST}${path}`), typedEnv);

  it("forwards only state and code or error to the app scheme", async () => {
    const response = await get(
      `/oauth/google/worker?state=${state}&code=4%2F0Ab-c_d&scope=email&iss=x`,
    );
    expect(response.status).toBe(302);
    expect(response.headers.get("Location")).toBe(
      `com.rookmail.rook://oauth/google/worker?state=${state}&code=4%2F0Ab-c_d`,
    );
    expect(await response.text()).toBe("");
    expect(response.headers.get("Cache-Control")).toBe(
      "no-store, no-cache, max-age=0, private",
    );
    expect(response.headers.get("Pragma")).toBe("no-cache");
    expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(response.headers.get("Content-Security-Policy")).toBe("default-src 'none'");
    expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(response.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");

    const failed = await get(`/oauth/microsoft/worker?state=${state}&error=access_denied`);
    expect(failed.status).toBe(302);
    expect(failed.headers.get("Location")).toBe(
      `com.rookmail.rook://oauth/microsoft/worker?state=${state}&error=access_denied`,
    );
  });

  it("re-encodes a code that decodes to delimiters", async () => {
    const response = await get(`/oauth/google/worker?state=${state}&code=a%26state%3Dx%23y`);
    const location = new URL(response.headers.get("Location") ?? "");
    expect(location.searchParams.getAll("code")).toEqual(["a&state=x#y"]);
    expect(location.searchParams.getAll("state")).toEqual([state]);
    expect(location.hash).toBe("");
  });

  it("rejects malformed queries with 400", async () => {
    for (const query of [
      "",
      `state=${state}`,
      "code=abc",
      "state=short&code=abc",
      `state=${"s".repeat(129)}&code=abc`,
      `state=${state}%21&code=abc`,
      `state=${state}&code=abc&error=denied`,
      `state=${state}&code=abc&code=def`,
      `state=${state}&state=${state}&code=abc`,
      `state=${state}&error=a&error=b`,
      `state=${state}&code=`,
      `state=${state}&code=abc%0D%0ALocation:%20x`,
      `state=${state}&code=abc%00`,
      `state=${state}&code=abc+def`,
      `state=${state}&code=caf%C3%A9`,
      `state=${state}&code=${"c".repeat(2049)}`,
      `state=${state}&error=bad%20error`,
    ]) {
      const response = await get(`/oauth/google/worker?${query}`);
      expect(response.status, query).toBe(400);
      expect(response.headers.get("Location")).toBeNull();
      expect(await response.json()).toEqual({ error: "invalid_request" });
    }
  });

  it("serves only the two literal GET paths", async () => {
    const query = `?state=${state}&code=abc`;
    for (const path of [
      "/oauth/google/ios",
      "/oauth/google/worker/",
      "/oauth/google/worker%2f",
      "/oauth/constructor",
      "/oauth/",
    ]) {
      const response = await get(`${path}${query}`);
      expect(response.status, path).toBe(404);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(await response.json()).toEqual({ error: "not_found" });
    }

    const posted = await worker.fetch(
      new Request(`${HOST}/oauth/google/worker${query}`, { method: "POST" }),
      typedEnv,
    );
    expect(posted.status).toBe(404);

    const traversal = new Request(`${HOST}/oauth/google/worker${query}`);
    Object.defineProperty(traversal, "url", {
      value: `${HOST}/oauth/microsoft/../google/worker${query}`,
    });
    expect((await worker.fetch(traversal, typedEnv)).status).toBe(404);
  });
});
