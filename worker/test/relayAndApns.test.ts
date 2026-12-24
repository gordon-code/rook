import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ApnsPushParams } from "../src/apns/client";
import { HttpApnsClient } from "../src/apns/client";
import { accountHash, base64UrlDecode, base64UrlEncode, sha256Hex } from "../src/crypto";
import type { ApnsAuthDO } from "../src/do/ApnsAuthDO";
import type { UserRelayDO } from "../src/do/UserRelayDO";
import worker from "../src/index";
import type { Env } from "../src/types";

const typedEnv = env as unknown as Env;

function fetchWorker(input: string, init?: RequestInit): Promise<Response> {
  return worker.fetch(new Request(input, init), typedEnv);
}

describe("ApnsAuthDO & HttpApnsClient", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("caches ES256 provider JWT for 45 minutes and refreshes after expiry", async () => {
    const stub = typedEnv.APNS_AUTH_DO.get(
      typedEnv.APNS_AUTH_DO.idFromName("singleton-test"),
    );

    const t0 = 1_800_000_000;
    const jwt1 = await stub.getProviderToken(t0);
    const jwt2 = await stub.getProviderToken(t0 + 2699); // 44m59s
    const jwt3 = await stub.getProviderToken(t0 + 2700); // 45m00s

    expect(jwt1.split(".")).toHaveLength(3);
    expect(jwt2).toBe(jwt1);
    expect(jwt3).not.toBe(jwt1);
  });

  it("sends zero-PII APNs alert push with required headers and classifies 410/BadDeviceToken", async () => {
    const validToken = "a".repeat(64);
    const hash = await accountHash("gmail", "sub-123");

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("", { status: 200 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ reason: "Unregistered" }), { status: 410 }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ reason: "BadDeviceToken" }), { status: 400 }),
      );

    const client = new HttpApnsClient(typedEnv);

    const okRes = await client.sendBadgePush({
      deviceId: "dev-1",
      apnsToken: validToken,
      badge: 5,
      accountHash: hash,
    });
    expect(okRes.status).toBe("ok");

    const firstCall = fetchSpy.mock.calls[0];
    expect(firstCall?.[0]).toBe(
      `https://api.sandbox.push.apple.com/3/device/${validToken}`,
    );
    const init = firstCall?.[1] as RequestInit;
    expect(init.redirect).toBe("manual");
    const headers = new Headers(init.headers);
    expect(headers.get("apns-push-type")).toBe("alert");
    expect(headers.get("apns-priority")).toBe("10");
    expect(headers.get("apns-topic")).toBe(typedEnv.APNS_BUNDLE_ID);
    expect(headers.get("apns-collapse-id")).toBe("badge-dev-1");
    expect(JSON.parse(init.body as string)).toEqual({
      aps: { badge: 5 },
      a: hash,
    });

    const goneRes = await client.sendBadgePush({
      deviceId: "dev-1",
      apnsToken: validToken,
      badge: 5,
    });
    expect(goneRes).toEqual({ status: "invalid_token", reason: "Unregistered" });

    const badRes = await client.sendBadgePush({
      deviceId: "dev-1",
      apnsToken: validToken,
      badge: 5,
    });
    expect(badRes).toEqual({ status: "invalid_token", reason: "BadDeviceToken" });

    const malformedRes = await client.sendBadgePush({
      deviceId: "dev-1",
      apnsToken: "not-hex",
      badge: 1,
    });
    expect(malformedRes.status).toBe("invalid_token");
  });
});

describe("UserRelayDO badge aggregation, single-alarm multiplexing & teardown", () => {
  beforeEach(async () => {
    await typedEnv.DB.exec("DELETE FROM webhook_routes;");
  });

  it("sums active + reauth_required badges, pushes on webhook even when unchanged, and suppresses unchanged cron", async () => {
    const deviceId = `dev-${crypto.randomUUID()}`;
    const stub = typedEnv.USER_RELAY_DO.get(
      typedEnv.USER_RELAY_DO.idFromName(deviceId),
    );
    const pushed: Array<{ badge: number; accountHash?: string }> = [];

    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(deviceId);
      instance.setApnsClientForTest({
        sendBadgePush(params: ApnsPushParams) {
          pushed.push({ badge: params.badge, accountHash: params.accountHash });
          return Promise.resolve({ status: "ok" });
        },
      });

      instance.seedAccountForTest({
        accountId: "acct-1",
        provider: "gmail",
        providerSubject: "sub-1",
        lookupKey: "hmac-1",
        encRefreshToken: "enc-1",
        keyVersion: 1,
        unreadCount: 3,
        status: "active",
      });
      instance.seedAccountForTest({
        accountId: "acct-2",
        provider: "graph",
        providerSubject: "oid-2",
        lookupKey: "sub-id-2",
        encRefreshToken: "enc-2",
        keyVersion: 1,
        unreadCount: 4,
        status: "reauth_required",
      });

      await instance.setApnsToken("a".repeat(64));
      expect(pushed).toHaveLength(1);
      expect(pushed[0]?.badge).toBe(7);

      // Cron with unchanged badge -> suppressed
      await instance.pushBadgeIfNeeded({ reason: "cron" });
      expect(pushed).toHaveLength(1);

      // Webhook with unchanged badge -> MUST still push with accountHash
      await instance.recordUnreadAndPush("acct-1", 3, "webhook");
      expect(pushed).toHaveLength(2);
      expect(pushed[1]?.badge).toBe(7);
      expect(pushed[1]?.accountHash).toBe(await accountHash("gmail", "sub-1"));
    });
  });

  it("multiplexes debounce and renewal alarms, wakes overdue renewals on setApnsToken, and tears down after 14 days", async () => {
    const deviceId = `dev-${crypto.randomUUID()}`;
    const stub = typedEnv.USER_RELAY_DO.get(
      typedEnv.USER_RELAY_DO.idFromName(deviceId),
    );
    const nowSec = 1_800_000_000;
    const nowMs = nowSec * 1000;

    let refreshedCount = 0;
    let renewedCount = 0;
    let tornDownCount = 0;
    let nextPushStatus: "ok" | "invalid_token" = "ok";

    await typedEnv.DB.prepare(
      "INSERT INTO webhook_routes (device_id, account_id, provider, lookup_key, client_state_hash, next_renewal_at, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
      .bind(deviceId, "acct-1", "gmail", "hmac-1", null, nowSec + 100, "active")
      .run();

    await runInDurableObject(stub, async (instance: UserRelayDO, state: DurableObjectState) => {
      instance.setDeviceIdForTest(deviceId);
      instance.setApnsClientForTest({
        sendBadgePush() {
          if (nextPushStatus === "invalid_token") {
            return Promise.resolve({ status: "invalid_token", reason: "Unregistered" });
          }
          return Promise.resolve({ status: "ok" });
        },
      });
      instance.setProviderHooksForTest({
        refreshUnreadCount() {
          refreshedCount += 1;
          return Promise.resolve(9);
        },
        renewAccountWatch() {
          renewedCount += 1;
          return Promise.resolve({ watchExpiresAt: nowSec + 5 * 86_400 });
        },
        teardownAccount() {
          tornDownCount += 1;
          return Promise.resolve();
        },
      });

      // Seed account with renewal due in 5 days (nowSec + 5*86400 -> renewal at +4*86400)
      instance.seedAccountForTest({
        accountId: "acct-1",
        provider: "gmail",
        providerSubject: "sub-1",
        lookupKey: "hmac-1",
        encRefreshToken: "enc-1",
        keyVersion: 1,
        unreadCount: 2,
        watchExpiresAt: nowSec + 5 * 86_400,
        status: "active",
      });

      await instance.setApnsToken("b".repeat(64), nowSec);
      await instance.scheduleWebhookDebounce("acct-1", 400, nowMs);

      const alarmAtDebounce = await state.storage.getAlarm();
      expect(alarmAtDebounce).toBe(nowMs + 400);

      // Run debounce alarm -> should fire refresh and re-arm renewal alarm (not delete it!)
      await instance.runAlarmCycle(nowMs + 500);
      expect(refreshedCount).toBe(1);
      expect(instance.computeTotalBadge()).toBe(9);

      const alarmAfterDebounce = await state.storage.getAlarm();
      expect(alarmAfterDebounce).toBe((nowSec + 4 * 86_400) * 1000);

      // Simulate APNs 410 Unregistered -> clears apns_token and schedules 14-day teardown
      nextPushStatus = "invalid_token";
      await instance.recordUnreadAndPush("acct-1", 10, "webhook");
      const clearedState = instance.getDeviceState();
      expect(clearedState.apns_token).toBeNull();
      expect(clearedState.apns_token_cleared_at).not.toBeNull();

      // Re-registering apns_token while renewal is overdue wakes renewal immediately
      nextPushStatus = "ok";
      // Fast-forward past renewal lead time while token was null, then set token
      await instance.setApnsToken("c".repeat(64), nowSec + 4 * 86_400 + 10);
      expect(renewedCount).toBe(1);

      // Now clear again via 410 and advance past 14-day grace period
      nextPushStatus = "invalid_token";
      await instance.recordUnreadAndPush("acct-1", 11, "webhook");
      const clearedAt2 = instance.getDeviceState().apns_token_cleared_at ?? nowSec;
      await instance.runAlarmCycle((clearedAt2 + 14 * 86_400 + 1) * 1000);

      expect(tornDownCount).toBe(1);
      expect(instance.listAccountStatuses()).toHaveLength(0);
    });

    // Verify D1 webhook_routes was also cleaned up
    const remainingRoutes = await typedEnv.DB.prepare(
      "SELECT * FROM webhook_routes WHERE device_id = ?",
    )
      .bind(deviceId)
      .all();
    expect(remainingRoutes.results).toHaveLength(0);

    // Also verify runDurableObjectAlarm helper works cleanly when no alarm is set
    const ran = await runDurableObjectAlarm(stub);
    expect(ran).toBe(false);
  });

  it("persists UUID device_id across cold alarm(), backs off failing renewals without 0ms spin, and isolates sibling accounts", async () => {
    const deviceId = crypto.randomUUID();
    const stub = typedEnv.USER_RELAY_DO.get(
      typedEnv.USER_RELAY_DO.idFromName(deviceId),
    );
    const nowSec = 1_800_000_000;
    const nowMs = nowSec * 1000;

    await typedEnv.DB.prepare(
      "INSERT INTO webhook_routes (device_id, account_id, provider, lookup_key, client_state_hash, next_renewal_at, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
      .bind(deviceId, "acct-fail", "gmail", "hmac-fail", null, nowSec + 100, "active")
      .run();

    const collapseIds: string[] = [];
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation((_input, init) => {
        const headers = new Headers(init?.headers);
        const collapseId = headers.get("apns-collapse-id");
        if (collapseId) {
          collapseIds.push(collapseId);
        }
        return Promise.resolve(new Response("", { status: 200 }));
      });

    // Step 1: Persist device_id via setApnsToken (without setDeviceIdForTest), seed 2 accounts where 1 fails renewal
    await runInDurableObject(stub, async (instance: UserRelayDO, state: DurableObjectState) => {
      // setApnsToken with deviceId persists device_id in SQLite
      await instance.setApnsToken("e".repeat(64), nowSec, deviceId);
      expect(instance.getDeviceState().device_id).toBe(deviceId);

      instance.seedAccountForTest({
        accountId: "acct-fail",
        provider: "gmail",
        providerSubject: "sub-fail",
        lookupKey: "hmac-fail",
        encRefreshToken: "enc-fail",
        keyVersion: 1,
        unreadCount: 1,
        watchExpiresAt: nowSec + 100, // overdue renewal
        status: "active",
      });
      instance.seedAccountForTest({
        accountId: "acct-ok",
        provider: "graph",
        providerSubject: "oid-ok",
        lookupKey: "sub-ok",
        encRefreshToken: "enc-ok",
        keyVersion: 1,
        unreadCount: 2,
        watchExpiresAt: nowSec + 200, // overdue renewal
        status: "active",
      });

      let acctOkRenewed = false;
      instance.setProviderHooksForTest({
        renewAccountWatch(acct) {
          if (acct.account_id === "acct-fail") {
            return Promise.reject(new Error("transient_provider_500"));
          }
          acctOkRenewed = true;
          return Promise.resolve({ watchExpiresAt: nowSec + 5 * 86_400 });
        },
      });

      // Simulate cold alarm cycle: failing acct-fail must NOT abort acct-ok, and must back off >= 900s
      await instance.runAlarmCycle(nowMs);
      expect(acctOkRenewed).toBe(true);

      const nextAlarm = await state.storage.getAlarm();
      expect(nextAlarm).toBe((nowSec + 900) * 1000);
      expect(nextAlarm).toBeGreaterThan(nowMs);

      // Trigger a badge push using HttpApnsClient and verify apns-collapse-id uses the 36-char UUID (<= 64 bytes)
      await instance.recordUnreadAndPush("acct-ok", 3, "webhook");
      expect(collapseIds).toContain(`badge-${deviceId}`);
      for (const cid of collapseIds) {
        expect(cid.length).toBeLessThanOrEqual(64);
      }

      // Now clear token via 410 and run teardown past 14-day grace period; verify D1 webhook_routes deleted via persisted device_id
      fetchSpy.mockResolvedValueOnce(
        new Response(JSON.stringify({ reason: "Unregistered" }), { status: 410 }),
      );
      await instance.recordUnreadAndPush("acct-ok", 4, "webhook");
      const clearedAt = instance.getDeviceState().apns_token_cleared_at ?? nowSec;
      await instance.runAlarmCycle((clearedAt + 14 * 86_400 + 1) * 1000);
      expect(instance.listAccountStatuses()).toHaveLength(0);
    });

    const remainingRoutes = await typedEnv.DB.prepare(
      "SELECT * FROM webhook_routes WHERE device_id = ?",
    )
      .bind(deviceId)
      .all();
    expect(remainingRoutes.results).toHaveLength(0);
  });

  it("does not clear a concurrently rotated apns_token when an in-flight push receives a stale 410", async () => {
    const deviceId = `dev-rotate-${crypto.randomUUID()}`;
    const stub = typedEnv.USER_RELAY_DO.get(
      typedEnv.USER_RELAY_DO.idFromName(deviceId),
    );
    const oldToken = "a".repeat(64);
    const newToken = "b".repeat(64);

    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(deviceId);

      let releaseStalePush!: () => void;
      let signalPushStarted!: () => void;
      const pushStarted = new Promise<void>((resolve) => {
        signalPushStarted = resolve;
      });
      const pushGate = new Promise<void>((resolve) => {
        releaseStalePush = resolve;
      });

      const pushedTokens: string[] = [];
      instance.setApnsClientForTest({
        async sendBadgePush(params: ApnsPushParams) {
          pushedTokens.push(params.apnsToken);
          if (params.apnsToken === oldToken) {
            signalPushStarted();
            await pushGate;
            return { status: "invalid_token", reason: "Unregistered" };
          }
          return { status: "ok" };
        },
      });

      // Set initial token before seeding account so setApnsToken does not push yet
      await instance.setApnsToken(oldToken);
      instance.seedAccountForTest({
        accountId: "acct-rot",
        provider: "gmail",
        providerSubject: "sub-rot",
        lookupKey: "lk-rot",
        encRefreshToken: "enc-rot",
        keyVersion: 1,
        unreadCount: 3,
        status: "active",
      });

      // Start in-flight push with oldToken
      const inFlightPush = instance.pushBadgeIfNeeded({ reason: "force" });
      await pushStarted;

      // Concurrently rotate apns_token to newToken while oldToken push is still in-flight
      await instance.setApnsToken(newToken);

      // Release stale 410 response for oldToken
      releaseStalePush();
      await inFlightPush;

      const state = instance.getDeviceState();
      expect(state.apns_token).toBe(newToken);
      expect(state.apns_token_cleared_at).toBeNull();
      expect(pushedTokens).toEqual([oldToken]);
    });
  });
});

describe("Worker HTTP routes (AASA, OAuth hygiene, rate limiting, /v1/devices/me/apns-token)", () => {
  beforeEach(async () => {
    await typedEnv.DB.exec(
      "DELETE FROM device_public_keys; DELETE FROM attest_challenges; DELETE FROM replay_nonces;",
    );
  });

  it("serves AASA JSON with 200 and zero redirects, and /oauth/* with no-store + no-referrer", async () => {
    const aasaResp = await fetchWorker(
      "https://relay.example.com/.well-known/apple-app-site-association",
    );
    expect(aasaResp.status).toBe(200);
    expect(aasaResp.headers.get("Content-Type")).toBe("application/json");
    expect(await aasaResp.json()).toEqual({
      webcredentials: {
        apps: [`${typedEnv.APNS_TEAM_ID}.${typedEnv.APNS_BUNDLE_ID}`],
      },
    });

    const oauthResp = await fetchWorker(
      "https://relay.example.com/oauth/google/worker?code=secret&state=xyz",
    );
    expect(oauthResp.status).toBe(404);
    expect(oauthResp.headers.get("Cache-Control")).toBe("no-store");
    expect(oauthResp.headers.get("Referrer-Policy")).toBe("no-referrer");
  });

  it("enforces ENROLL_RATE_LIMITER 429 on /v1/devices/challenge", async () => {
    const uniqueIp = `198.51.100.${String(Math.floor(Math.random() * 200) + 1)}`;
    let saw429 = false;
    for (let i = 0; i < 35; i++) {
      const resp = await fetchWorker("https://relay.example.com/v1/devices/challenge", {
        headers: { "CF-Connecting-IP": uniqueIp },
      });
      if (resp.status === 429) {
        saw429 = true;
        expect(await resp.json()).toEqual({ error: "rate_limited" });
        break;
      }
      expect(resp.status).toBe(200);
    }
    expect(saw429).toBe(true);
  });

  it("validates and persists APNs token via signed PUT /v1/devices/me/apns-token", async () => {
    const keyPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const fullJwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as {
      crv: "P-256";
      kty: "EC";
      x: string;
      y: string;
    };
    const canonicalJwk = JSON.stringify({
      crv: fullJwk.crv,
      kty: fullJwk.kty,
      x: fullJwk.x,
      y: fullJwk.y,
    });
    const deviceId = crypto.randomUUID();
    await typedEnv.DB.prepare(
      "INSERT INTO device_public_keys (device_id, public_key_jwk, attest_key_id, created_at) VALUES (?, ?, ?, ?)",
    )
      .bind(deviceId, canonicalJwk, `attest-${deviceId}`, Math.floor(Date.now() / 1000))
      .run();

    const body = JSON.stringify({ apns_token: "d".repeat(64) });
    const ts = Math.floor(Date.now() / 1000);
    const nonce = "f".repeat(32);
    const canonical = [
      "PUT",
      "/v1/devices/me/apns-token",
      deviceId,
      await sha256Hex(body),
      String(ts),
      nonce,
    ].join("\n");
    const sig = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      keyPair.privateKey,
      new TextEncoder().encode(canonical),
    );

    const resp = await fetchWorker("https://relay.example.com/v1/devices/me/apns-token", {
      method: "PUT",
      body,
      headers: {
        "Content-Type": "application/json",
        "X-Device-Id": deviceId,
        "X-Timestamp": String(ts),
        "X-Nonce": nonce,
        "X-Signature": base64UrlEncode(new Uint8Array(sig)),
      },
    });
    expect(resp.status).toBe(200);

    const stub = typedEnv.USER_RELAY_DO.get(
      typedEnv.USER_RELAY_DO.idFromName(deviceId),
    );
    await runInDurableObject(stub, (instance: UserRelayDO) => {
      expect(instance.getDeviceState().apns_token).toBe("d".repeat(64));
      expect(instance.getDeviceState().device_id).toBe(deviceId);
    });

    // Signed PUT with null JSON body -> 400 invalid_json
    const nullBody = "null";
    const nullNonce = "1".repeat(32);
    const nullCanonical = [
      "PUT",
      "/v1/devices/me/apns-token",
      deviceId,
      await sha256Hex(nullBody),
      String(ts),
      nullNonce,
    ].join("\n");
    const nullSig = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      keyPair.privateKey,
      new TextEncoder().encode(nullCanonical),
    );
    const nullResp = await fetchWorker("https://relay.example.com/v1/devices/me/apns-token", {
      method: "PUT",
      body: nullBody,
      headers: {
        "Content-Type": "application/json",
        "X-Device-Id": deviceId,
        "X-Timestamp": String(ts),
        "X-Nonce": nullNonce,
        "X-Signature": base64UrlEncode(new Uint8Array(nullSig)),
      },
    });
    expect(nullResp.status).toBe(400);
    expect(await nullResp.json()).toEqual({ error: "invalid_json" });
  });

  it("ApnsAuthDO invalidates cached JWT when APNS_KEY_ID rotates", async () => {
    const authStub = typedEnv.APNS_AUTH_DO.get(
      typedEnv.APNS_AUTH_DO.idFromName("apns-rotation-test"),
    );
    const t0 = 1_700_200_000;
    const token1 = await authStub.getProviderToken(t0);

    // Simulate deploying a rotated APNS_KEY_ID while cached JWT is still within its 45-min TTL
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
