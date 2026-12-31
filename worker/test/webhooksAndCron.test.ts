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
  base64Encode,
  base64UrlEncode,
  computeWebhookLookupKey,
  encryptRefreshToken,
  sha256Hex,
} from "../src/crypto";
import type { UserRelayDO } from "../src/do/UserRelayDO";
import worker from "../src/index";
import {
  assertGoogleMetadataScopes,
  exchangeGoogleAuthCode,
  InvalidGrantError,
  OAuthValidationError,
  refreshGoogleAccessToken,
  resetGoogleJwksCacheForTest,
  ScopeViolationError,
  startGmailWatch,
} from "../src/providers/gmail";
import {
  assertGraphMetadataScopes,
  exchangeMicrosoftAuthCode,
  refreshMicrosoftAccessToken,
} from "../src/providers/graph";
import type { AccountSeedInput, Env } from "../src/types";

const typedEnv = env as unknown as Env;
const textEncoder = new TextEncoder();
const realFetch = globalThis.fetch;

function getUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") {
    return input;
  }
  return input instanceof URL ? input.toString() : input.url;
}

function getBodyText(init?: RequestInit): string {
  return typeof init?.body === "string" ? init.body : "";
}

async function createSignedDeviceContext(deviceId: string): Promise<{
  deviceId: string;
  signRequest: (method: string, path: string, body?: string) => Promise<Request>;
}> {
  const keyPair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;

  const jwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as JsonWebKey;
  const canonicalJwk = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
    y: jwk.y,
  });

  await typedEnv.DB.prepare(
    "INSERT INTO device_public_keys (device_id, public_key_jwk, created_at, last_seen_at) VALUES (?, ?, ?, ?)",
  )
    .bind(deviceId, canonicalJwk, Math.floor(Date.now() / 1000), Math.floor(Date.now() / 1000))
    .run();

  return {
    deviceId,
    async signRequest(method: string, path: string, body = ""): Promise<Request> {
      const ts = String(Math.floor(Date.now() / 1000));
      const nonce = `nonce_${crypto.randomUUID().replace(/-/g, "")}`;
      const bodyDigest = await sha256Hex(body);
      const canonical = [method.toUpperCase(), path, deviceId, bodyDigest, ts, nonce].join(
        "\n",
      );
      const sig = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        keyPair.privateKey,
        textEncoder.encode(canonical),
      );
      return new Request(`https://dev-relay.example.com${path}`, {
        method,
        headers: {
          "Content-Type": "application/json",
          "X-Device-Id": deviceId,
          "X-Timestamp": ts,
          "X-Nonce": nonce,
          "X-Signature": base64UrlEncode(new Uint8Array(sig)),
        },
        body: method === "GET" || method === "DELETE" ? undefined : body,
      });
    },
  };
}

// Banner mode schedules no clearing push, so alarm times stay those of the accounts.
async function configureBark(
  instance: UserRelayDO,
  deviceId: string,
  nowSec?: number,
): Promise<void> {
  const keyLookup = `lookup-${deviceId}`;
  const config = { e2eeKey: "k".repeat(32), deliveryMode: "active" } as const;
  await instance.setBarkConfig(config, deviceId, keyLookup, nowSec);
  await instance.setBarkToken("a".repeat(64), deviceId, keyLookup, nowSec);
}

function makeUnsignedJwt(payload: Record<string, unknown>): string {
  const header = base64UrlEncode(textEncoder.encode(JSON.stringify({ alg: "RS256" })));
  const body = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  return `${header}.${body}.fakesig`;
}

async function generateRsaTestKeyPair(kid: string): Promise<{
  privateKey: CryptoKey;
  publicJwk: JsonWebKey & { kid: string; use: string; alg: string };
}> {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;

  const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  return {
    privateKey: pair.privateKey,
    publicJwk: {
      ...jwk,
      kid,
      use: "sig",
      alg: "RS256",
    },
  };
}

async function signRs256Jwt(
  privateKey: CryptoKey,
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
): Promise<string> {
  const h = base64UrlEncode(textEncoder.encode(JSON.stringify(header)));
  const p = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  const signingInput = `${h}.${p}`;
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    textEncoder.encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
}

describe("gmail provider, Pub/Sub OIDC & multi-device isolation", () => {
  beforeEach(async () => {
    resetGoogleJwksCacheForTest();
    await typedEnv.DB.exec("DELETE FROM webhook_routes;");
    await typedEnv.DB.exec("DELETE FROM device_public_keys;");
    await typedEnv.DB.exec("DELETE FROM replay_nonces;");
    await typedEnv.DB.exec("DELETE FROM attest_challenges;");
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("verifies RS256 Pub/Sub OIDC JWT, rejects invalid claims/alg/size, and enforces 60s unknown-kid cooldown", async () => {
    const { privateKey, publicJwk } = await generateRsaTestKeyPair("kid-1");
    const nowSec = Math.floor(Date.now() / 1000);

    let jwksFetchCount = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = getUrl(input);
      if (url === "https://www.googleapis.com/oauth2/v3/certs") {
        jwksFetchCount += 1;
        return Promise.resolve(
          new Response(JSON.stringify({ keys: [publicJwk] }), {
            status: 200,
            headers: { "Cache-Control": "public, max-age=300" },
          }),
        );
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    const pubsubBody = JSON.stringify({
      subscription: typedEnv.PUBSUB_SUBSCRIPTION_NAME,
      message: {
        data: base64Encode(
          textEncoder.encode(
            JSON.stringify({ emailAddress: "Alice@Gmail.com", historyId: "12345" }),
          ),
        ),
      },
    });

    const validJwt = await signRs256Jwt(
      privateKey,
      { alg: "RS256", kid: "kid-1" },
      {
        iss: "https://accounts.google.com",
        aud: typedEnv.GMAIL_WEBHOOK_AUDIENCE,
        email: typedEnv.PUBSUB_PUSH_SA_EMAIL,
        email_verified: true,
        sub: "sa-sub-1",
        iat: nowSec - 10,
        exp: nowSec + 300,
      },
    );

    const okRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${validJwt}` },
        body: pubsubBody,
      }),
      typedEnv,
    );
    expect(okRes.status).toBe(204);
    expect(jwksFetchCount).toBe(1);

    // Expired JWT -> 401
    const expiredJwt = await signRs256Jwt(
      privateKey,
      { alg: "RS256", kid: "kid-1" },
      {
        iss: "https://accounts.google.com",
        aud: typedEnv.GMAIL_WEBHOOK_AUDIENCE,
        email: typedEnv.PUBSUB_PUSH_SA_EMAIL,
        email_verified: true,
        sub: "sa-sub-1",
        iat: nowSec - 600,
        exp: nowSec - 10,
      },
    );
    const expiredRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${expiredJwt}` },
        body: pubsubBody,
      }),
      typedEnv,
    );
    expect(expiredRes.status).toBe(401);

    // Wrong aud -> 401
    const wrongAudJwt = await signRs256Jwt(
      privateKey,
      { alg: "RS256", kid: "kid-1" },
      {
        iss: "https://accounts.google.com",
        aud: "https://wrong.example.com",
        email: typedEnv.PUBSUB_PUSH_SA_EMAIL,
        email_verified: true,
        sub: "sa-sub-1",
        iat: nowSec - 10,
        exp: nowSec + 300,
      },
    );
    const wrongAudRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${wrongAudJwt}` },
        body: pubsubBody,
      }),
      typedEnv,
    );
    expect(wrongAudRes.status).toBe(401);

    // Wrong email -> 401
    const wrongEmailJwt = await signRs256Jwt(
      privateKey,
      { alg: "RS256", kid: "kid-1" },
      {
        iss: "https://accounts.google.com",
        aud: typedEnv.GMAIL_WEBHOOK_AUDIENCE,
        email: "attacker@example.com",
        email_verified: true,
        sub: "sa-sub-1",
        iat: nowSec - 10,
        exp: nowSec + 300,
      },
    );
    const wrongEmailRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${wrongEmailJwt}` },
        body: pubsubBody,
      }),
      typedEnv,
    );
    expect(wrongEmailRes.status).toBe(401);

    // Missing sub -> 401
    const noSubJwt = await signRs256Jwt(
      privateKey,
      { alg: "RS256", kid: "kid-1" },
      {
        iss: "https://accounts.google.com",
        aud: typedEnv.GMAIL_WEBHOOK_AUDIENCE,
        email: typedEnv.PUBSUB_PUSH_SA_EMAIL,
        email_verified: true,
        iat: nowSec - 10,
        exp: nowSec + 300,
      },
    );
    const noSubRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${noSubJwt}` },
        body: pubsubBody,
      }),
      typedEnv,
    );
    expect(noSubRes.status).toBe(401);

    // Wrong alg (HS256) -> 401
    const hsJwt = await signRs256Jwt(
      privateKey,
      { alg: "HS256", kid: "kid-1" },
      {
        iss: "https://accounts.google.com",
        aud: typedEnv.GMAIL_WEBHOOK_AUDIENCE,
        email: typedEnv.PUBSUB_PUSH_SA_EMAIL,
        email_verified: true,
        sub: "sa-sub-1",
        iat: nowSec - 10,
        exp: nowSec + 300,
      },
    );
    const hsRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${hsJwt}` },
        body: pubsubBody,
      }),
      typedEnv,
    );
    expect(hsRes.status).toBe(401);

    // Oversized body (> 16_384) -> 413
    const oversizedRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${validJwt}` },
        body: "x".repeat(16_385),
      }),
      typedEnv,
    );
    expect(oversizedRes.status).toBe(413);

    // Unknown kid cooldown: first unknown kid triggers 1 JWKS refetch (jwksFetchCount -> 2) and returns 401;
    // second unknown kid within 60s fails closed with 401 WITHOUT triggering a 3rd JWKS fetch.
    const unknownKidJwt = await signRs256Jwt(
      privateKey,
      { alg: "RS256", kid: "kid-unknown" },
      {
        iss: "https://accounts.google.com",
        aud: typedEnv.GMAIL_WEBHOOK_AUDIENCE,
        email: typedEnv.PUBSUB_PUSH_SA_EMAIL,
        email_verified: true,
        sub: "sa-sub-1",
        iat: nowSec - 10,
        exp: nowSec + 300,
      },
    );
    const unknown1 = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${unknownKidJwt}` },
        body: pubsubBody,
      }),
      typedEnv,
    );
    expect(unknown1.status).toBe(401);
    expect(jwksFetchCount).toBe(2);

    const unknown2 = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${unknownKidJwt}` },
        body: pubsubBody,
      }),
      typedEnv,
    );
    expect(unknown2.status).toBe(401);
    expect(jwksFetchCount).toBe(2);
  });

  it("enforces gmail metadata-only scopes on exchange and refresh, redirectUri, watch params, and invalid_grant", async () => {
    expect(() => { assertGoogleMetadataScopes(""); }).toThrow(ScopeViolationError);
    expect(() => { assertGoogleMetadataScopes(undefined); }).toThrow(ScopeViolationError);
    expect(() => {
      assertGoogleMetadataScopes("https://www.googleapis.com/auth/gmail.readonly openid");
    }).toThrow(ScopeViolationError);
    expect(() => { assertGoogleMetadataScopes("openid email"); }).toThrow(ScopeViolationError);
    expect(() => {
      assertGoogleMetadataScopes(
        "https://www.googleapis.com/auth/gmail.metadata openid email",
      );
    }).not.toThrow();

    const nowSec = Math.floor(Date.now() / 1000);
    const validVerifier = "a".repeat(43);

    await expect(
      exchangeGoogleAuthCode(typedEnv, {
        authCode: "code-1",
        codeVerifier: validVerifier,
        redirectUri: "https://evil.example.com/oauth",
        nowSec,
      }),
    ).rejects.toThrow(OAuthValidationError);

    // Mock Google token + profile + watch
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://oauth2.googleapis.com/token") {
        const body = getBodyText(init);
        if (body.includes("grant_type=refresh_token")) {
          if (body.includes("refresh_token=dead-rt")) {
            return Promise.resolve(
              new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 }),
            );
          }
          if (body.includes("refresh_token=escalated-rt")) {
            return Promise.resolve(
              new Response(
                JSON.stringify({
                  access_token: "at-esc",
                  scope:
                    "https://www.googleapis.com/auth/gmail.metadata https://www.googleapis.com/auth/gmail.modify",
                }),
                { status: 200 },
              ),
            );
          }
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: "at-refreshed",
                scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
              }),
              { status: 200 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "at-1",
              refresh_token: "rt-1",
              scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
              id_token: makeUnsignedJwt({
                iss: "https://accounts.google.com",
                aud: typedEnv.GOOGLE_WORKER_CLIENT_ID,
                sub: "google-sub-1",
                email: "Alice@Gmail.com",
                email_verified: true,
                exp: nowSec + 3600,
              }),
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/profile") {
        return Promise.resolve(
          new Response(JSON.stringify({ emailAddress: "alice@gmail.com" }), {
            status: 200,
          }),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/watch") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              historyId: "999",
              expiration: String((nowSec + 5 * 86_400) * 1000),
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    const exchanged = await exchangeGoogleAuthCode(typedEnv, {
      authCode: "code-1",
      codeVerifier: validVerifier,
      redirectUri: typedEnv.ALLOWED_GOOGLE_REDIRECT_URI ?? "",
      nowSec,
    });
    expect(exchanged.providerSubject).toBe("google-sub-1");
    expect(exchanged.normalizedEmail).toBe("alice@gmail.com");

    await startGmailWatch(typedEnv, exchanged.accessToken, nowSec);
    const watchCall = fetchSpy.mock.calls.find(
      (c) => getUrl(c[0]) === "https://gmail.googleapis.com/gmail/v1/users/me/watch",
    );
    expect(JSON.parse(getBodyText(watchCall?.[1]))).toEqual({
      topicName: typedEnv.GMAIL_PUBSUB_TOPIC,
      labelIds: ["INBOX"],
      labelFilterBehavior: "INCLUDE",
    });

    await expect(refreshGoogleAccessToken(typedEnv, "dead-rt")).rejects.toThrow(
      InvalidGrantError,
    );
    await expect(refreshGoogleAccessToken(typedEnv, "escalated-rt")).rejects.toThrow(
      ScopeViolationError,
    );
  });

  it("isolates multi-device Gmail tokens, stores zero plaintext email, and guards users.stop until last device deletes", async () => {
    const devA = await createSignedDeviceContext(`devA-${crypto.randomUUID()}`);
    const devB = await createSignedDeviceContext(`devB-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const validVerifier = "v".repeat(43);

    const { privateKey, publicJwk } = await generateRsaTestKeyPair("kid-multi");
    const stopCalls: string[] = [];
    const revokeTokens: string[] = [];
    const inboxTokens: string[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://www.googleapis.com/oauth2/v3/certs") {
        return Promise.resolve(
          new Response(JSON.stringify({ keys: [publicJwk] }), { status: 200 }),
        );
      }
      if (url === "https://oauth2.googleapis.com/token") {
        const body = getBodyText(init);
        if (body.includes("code=code-A")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: "at-A",
                refresh_token: "rt-A",
                scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
                id_token: makeUnsignedJwt({
                  iss: "https://accounts.google.com",
                  aud: typedEnv.GOOGLE_WORKER_CLIENT_ID,
                  sub: "sub-shared-alice",
                  email: "alice@gmail.com",
                  email_verified: true,
                  exp: nowSec + 3600,
                }),
              }),
              { status: 200 },
            ),
          );
        }
        if (body.includes("code=code-B")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: "at-B",
                refresh_token: "rt-B",
                scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
                id_token: makeUnsignedJwt({
                  iss: "https://accounts.google.com",
                  aud: typedEnv.GOOGLE_WORKER_CLIENT_ID,
                  sub: "sub-shared-alice",
                  email: "alice@gmail.com",
                  email_verified: true,
                  exp: nowSec + 3600,
                }),
              }),
              { status: 200 },
            ),
          );
        }
        if (body.includes("refresh_token=rt-A")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: "at-A-refreshed",
                scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
              }),
              { status: 200 },
            ),
          );
        }
        if (body.includes("refresh_token=rt-B")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: "at-B-refreshed",
                scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
              }),
              { status: 200 },
            ),
          );
        }
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/profile") {
        return Promise.resolve(
          new Response(JSON.stringify({ emailAddress: "alice@gmail.com" }), { status: 200 }),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/watch") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              historyId: "999",
              expiration: String((nowSec + 5 * 86_400) * 1000),
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/labels/INBOX") {
        const auth = new Headers(init?.headers).get("Authorization") ?? "";
        inboxTokens.push(auth);
        return Promise.resolve(
          new Response(JSON.stringify({ messagesUnread: auth.includes("at-A") ? 4 : 9 }), {
            status: 200,
          }),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/stop") {
        stopCalls.push(new Headers(init?.headers).get("Authorization") ?? "");
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      if (url === "https://oauth2.googleapis.com/revoke") {
        revokeTokens.push(getBodyText(init));
        return Promise.resolve(new Response("", { status: 200 }));
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    // Enroll Device A and Device B
    const regA = await worker.fetch(
      await devA.signRequest(
        "POST",
        "/v1/accounts",
        JSON.stringify({
          accountId: "acc-a",
          provider: "gmail",
          expectedProviderSubject: "sub-shared-alice",
          authCode: "code-A",
          codeVerifier: validVerifier,
          redirectUri: typedEnv.ALLOWED_GOOGLE_REDIRECT_URI,
        }),
      ),
      typedEnv,
    );
    expect(regA.status).toBe(200);

    const regB = await worker.fetch(
      await devB.signRequest(
        "POST",
        "/v1/accounts",
        JSON.stringify({
          accountId: "acc-b",
          provider: "gmail",
          expectedProviderSubject: "sub-shared-alice",
          authCode: "code-B",
          codeVerifier: validVerifier,
          redirectUri: typedEnv.ALLOWED_GOOGLE_REDIRECT_URI,
        }),
      ),
      typedEnv,
    );
    expect(regB.status).toBe(200);

    // Zero plaintext email at rest in D1 and DO SQLite
    const d1Routes = await typedEnv.DB.prepare("SELECT * FROM webhook_routes").all();
    expect(JSON.stringify(d1Routes.results)).not.toContain("alice@gmail.com");

    const stubA = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(devA.deviceId));
    const stubB = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(devB.deviceId));
    await runInDurableObject(stubA, (instance: UserRelayDO) => {
      const row = instance.getAccountForTest("acc-a");
      expect(row).not.toBeNull();
      expect(JSON.stringify(row)).not.toContain("alice@gmail.com");
      expect(row?.last_history_id).toBe("999");
    });

    // Webhook with historyId "1000" (> "999" numerically!) fans out to both A and B
    const oidcJwt = await signRs256Jwt(
      privateKey,
      { alg: "RS256", kid: "kid-multi" },
      {
        iss: "https://accounts.google.com",
        aud: typedEnv.GMAIL_WEBHOOK_AUDIENCE,
        email: typedEnv.PUBSUB_PUSH_SA_EMAIL,
        email_verified: true,
        sub: "sa-sub-1",
        iat: nowSec - 10,
        exp: nowSec + 300,
      },
    );

    const ctx = createExecutionContext();
    const webhookRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${oidcJwt}` },
        body: JSON.stringify({
          subscription: typedEnv.PUBSUB_SUBSCRIPTION_NAME,
          message: {
            data: base64Encode(
              textEncoder.encode(
                JSON.stringify({ emailAddress: "ALICE@gmail.com", historyId: "1000" }),
              ),
            ),
          },
        }),
      }),
      typedEnv,
      ctx,
    );
    await waitOnExecutionContext(ctx);
    expect(webhookRes.status).toBe(204);

    // Numeric BigInt historyId check: "1000" > "999" updated, and "998" is ignored
    await runInDurableObject(stubA, async (instance: UserRelayDO) => {
      expect(instance.getAccountForTest("acc-a")?.last_history_id).toBe("1000");
      await instance.processGmailWebhook("acc-a", "998");
      expect(instance.getAccountForTest("acc-a")?.last_history_id).toBe("1000");
      await instance.runAlarmCycle(Date.now() + 1000);
    });
    await runInDurableObject(stubB, async (instance: UserRelayDO) => {
      expect(instance.getAccountForTest("acc-b")?.last_history_id).toBe("1000");
      await instance.runAlarmCycle(Date.now() + 1000);
    });

    // Both devices refreshed using their OWN tokens
    expect(inboxTokens).toContain("Bearer at-A-refreshed");
    expect(inboxTokens).toContain("Bearer at-B-refreshed");

    // Delete Device A while Device B shares the mailbox: MUST NOT call users.stop or revoke,
    // because Google may end the whole grant along with one refresh token
    const delA = await worker.fetch(
      await devA.signRequest("DELETE", "/v1/accounts/acc-a"),
      typedEnv,
    );
    expect(delA.status).toBe(200);
    expect(stopCalls).toHaveLength(0);
    expect(revokeTokens).toHaveLength(0);

    // Delete Device B (last device): MUST call users.stop AND revoke rt-B
    const delB = await worker.fetch(
      await devB.signRequest("DELETE", "/v1/accounts/acc-b"),
      typedEnv,
    );
    expect(delB.status).toBe(200);
    expect(stopCalls).toHaveLength(1);
    expect(revokeTokens.some((b) => b.includes("token=rt-B"))).toBe(true);
  });
});

describe("graph provider, validation handshake, lifecycle, conflicts, invalid_grant & cron", () => {
  beforeEach(async () => {
    await typedEnv.DB.exec("DELETE FROM webhook_routes;");
    await typedEnv.DB.exec("DELETE FROM device_public_keys;");
    await typedEnv.DB.exec("DELETE FROM replay_nonces;");
    await typedEnv.DB.exec("DELETE FROM attest_challenges;");
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("handles validationToken handshake with security headers, control-char/body rejection, and rate limiting on both graph routes", async () => {
    for (const path of ["/webhooks/graph", "/webhooks/graph/lifecycle"]) {
      const ok = await worker.fetch(
        new Request(`https://dev-relay.example.com${path}?validationToken=hello-123`, {
          method: "POST",
        }),
        typedEnv,
      );
      expect(ok.status).toBe(200);
      expect(await ok.text()).toBe("hello-123");
      expect(ok.headers.get("Content-Type")).toBe("text/plain; charset=utf-8");
      expect(ok.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(ok.headers.get("Content-Security-Policy")).toBe("default-src 'none'");

      // Control char rejected
      const ctrl = await worker.fetch(
        new Request(`https://dev-relay.example.com${path}?validationToken=bad%0Atoken`, {
          method: "POST",
        }),
        typedEnv,
      );
      expect(ctrl.status).toBe(400);

      // Non-empty body rejected
      const nonEmpty = await worker.fetch(
        new Request(`https://dev-relay.example.com${path}?validationToken=ok-token`, {
          method: "POST",
          body: "unexpected",
        }),
        typedEnv,
      );
      expect(nonEmpty.status).toBe(400);
    }

    // Rate-limit 429 on both validationToken endpoints
    const limitedEnv: Env = {
      ...typedEnv,
      ENROLL_RATE_LIMITER: {
        limit: () => Promise.resolve({ success: false }),
      },
    };
    const r1 = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/graph?validationToken=abc", {
        method: "POST",
      }),
      limitedEnv,
    );
    expect(r1.status).toBe(429);
    const r2 = await worker.fetch(
      new Request(
        "https://dev-relay.example.com/webhooks/graph/lifecycle?validationToken=abc",
        { method: "POST" },
      ),
      limitedEnv,
    );
    expect(r2.status).toBe(429);
  });

  it("enforces graph scopes (exchange & refresh), MSA iss pinning, zero /v1.0/me calls, 413, and timingSafeEqual clientState", async () => {
    expect(() => { assertGraphMetadataScopes(""); }).toThrow(ScopeViolationError);
    expect(() => { assertGraphMetadataScopes("Mail.Read openid"); }).toThrow(ScopeViolationError);
    expect(() => {
      assertGraphMetadataScopes("openid profile email");
    }).toThrow(ScopeViolationError);
    expect(() => {
      assertGraphMetadataScopes("Mail.ReadBasic offline_access openid profile email");
    }).not.toThrow();

    const nowSec = Math.floor(Date.now() / 1000);
    const validVerifier = "m".repeat(43);

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://login.microsoftonline.com/consumers/oauth2/v2.0/token") {
        const body = getBodyText(init);
        if (body.includes("grant_type=refresh_token")) {
          if (body.includes("refresh_token=ms-esc")) {
            return Promise.resolve(
              new Response(
                JSON.stringify({
                  access_token: "ms-at-esc",
                  scope: "Mail.ReadBasic User.Read",
                }),
                { status: 200 },
              ),
            );
          }
          if (body.includes("refresh_token=ms-dead")) {
            return Promise.resolve(
              new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 }),
            );
          }
        }
        if (body.includes("code=bad-iss")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: "ms-at",
                refresh_token: "ms-rt",
                scope: "Mail.ReadBasic offline_access openid profile email",
                id_token: makeUnsignedJwt({
                  iss: "https://login.microsoftonline.com/common/v2.0",
                  aud: typedEnv.MICROSOFT_WORKER_CLIENT_ID,
                  oid: "ABCD-1234",
                  email: "Bob@Outlook.com",
                  exp: nowSec + 3600,
                }),
              }),
              { status: 200 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "ms-at",
              refresh_token: "ms-rt",
              scope: "Mail.ReadBasic offline_access openid profile email",
              id_token: makeUnsignedJwt({
                iss: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
                aud: typedEnv.MICROSOFT_WORKER_CLIENT_ID,
                oid: "ABCD-1234",
                preferred_username: "Bob@Outlook.com",
                exp: nowSec + 3600,
              }),
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    await expect(
      exchangeMicrosoftAuthCode(typedEnv, {
        authCode: "bad-iss",
        codeVerifier: validVerifier,
        redirectUri: typedEnv.ALLOWED_MICROSOFT_REDIRECT_URI ?? "",
        nowSec,
      }),
    ).rejects.toThrow(OAuthValidationError);

    const msExchanged = await exchangeMicrosoftAuthCode(typedEnv, {
      authCode: "good",
      codeVerifier: validVerifier,
      redirectUri: typedEnv.ALLOWED_MICROSOFT_REDIRECT_URI ?? "",
      nowSec,
    });
    expect(msExchanged.providerSubject).toBe("abcd-1234");
    expect(msExchanged.normalizedEmail).toBe("bob@outlook.com");

    await expect(refreshMicrosoftAccessToken(typedEnv, "ms-esc")).rejects.toThrow(
      ScopeViolationError,
    );
    await expect(refreshMicrosoftAccessToken(typedEnv, "ms-dead")).rejects.toThrow(
      InvalidGrantError,
    );

    // Oversized Graph webhook -> 413
    const oversized = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/graph", {
        method: "POST",
        body: "x".repeat(65_537),
      }),
      typedEnv,
    );
    expect(oversized.status).toBe(413);

    // Invalid clientState is silently dropped and returns 202 Accepted
    const invalidStateRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/graph", {
        method: "POST",
        body: JSON.stringify({
          value: [
            {
              subscriptionId: "sub-nonexistent",
              clientState: "wrong-secret",
              resource: "me/mailFolders('inbox')/messages/1",
            },
          ],
        }),
      }),
      typedEnv,
    );
    expect(invalidStateRes.status).toBe(202);
  });

  it("rejects POST /v1/accounts with 409 on subject mismatch or duplicate subject before any DB write", async () => {
    const dev = await createSignedDeviceContext(`dev409-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const validVerifier = "c".repeat(43);

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = getUrl(input);
      if (url === "https://oauth2.googleapis.com/token") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "at-1",
              refresh_token: "rt-1",
              scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
              id_token: makeUnsignedJwt({
                iss: "https://accounts.google.com",
                aud: typedEnv.GOOGLE_WORKER_CLIENT_ID,
                sub: "real-sub-999",
                email: "alice@gmail.com",
                email_verified: true,
                exp: nowSec + 3600,
              }),
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/profile") {
        return Promise.resolve(
          new Response(JSON.stringify({ emailAddress: "alice@gmail.com" }), { status: 200 }),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/watch") {
        return Promise.resolve(
          new Response(JSON.stringify({ historyId: "100" }), { status: 200 }),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/labels/INBOX") {
        return Promise.resolve(
          new Response(JSON.stringify({ messagesUnread: 2 }), { status: 200 }),
        );
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    // 1. Mismatched expectedProviderSubject -> 409, zero DB rows created
    const mismatchRes = await worker.fetch(
      await dev.signRequest(
        "POST",
        "/v1/accounts",
        JSON.stringify({
          accountId: "acc-1",
          provider: "gmail",
          expectedProviderSubject: "different-sub",
          authCode: "code-1",
          codeVerifier: validVerifier,
          redirectUri: typedEnv.ALLOWED_GOOGLE_REDIRECT_URI,
        }),
      ),
      typedEnv,
    );
    expect(mismatchRes.status).toBe(409);

    const routesAfterMismatch = await typedEnv.DB.prepare(
      "SELECT * FROM webhook_routes WHERE device_id = ?",
    )
      .bind(dev.deviceId)
      .all();
    expect(routesAfterMismatch.results).toHaveLength(0);

    // 2. Enroll acc-1 with matching subject -> 200
    const okRes = await worker.fetch(
      await dev.signRequest(
        "POST",
        "/v1/accounts",
        JSON.stringify({
          accountId: "acc-1",
          provider: "gmail",
          expectedProviderSubject: "real-sub-999",
          authCode: "code-1",
          codeVerifier: validVerifier,
          redirectUri: typedEnv.ALLOWED_GOOGLE_REDIRECT_URI,
        }),
      ),
      typedEnv,
    );
    expect(okRes.status).toBe(200);

    // 3. Enroll acc-2 with same (provider, provider_subject) -> 409
    const dupRes = await worker.fetch(
      await dev.signRequest(
        "POST",
        "/v1/accounts",
        JSON.stringify({
          accountId: "acc-2",
          provider: "gmail",
          expectedProviderSubject: "real-sub-999",
          authCode: "code-1",
          codeVerifier: validVerifier,
          redirectUri: typedEnv.ALLOWED_GOOGLE_REDIRECT_URI,
        }),
      ),
      typedEnv,
    );
    expect(dupRes.status).toBe(409);
  });

  it("handles Graph subscriptionRemoved recreation, syncRoutesToD1 drift recovery, invalid_grant badge retention, 14-day uninstall teardown & Cron sweep", async () => {
    const dev = await createSignedDeviceContext(`devGraph-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const validVerifier = "g".repeat(43);

    let subCounter = 0;
    let shouldFailInvalidGrant = false;
    const deletedSubs: string[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://login.microsoftonline.com/consumers/oauth2/v2.0/token") {
        if (shouldFailInvalidGrant) {
          return Promise.resolve(
            new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 }),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "ms-at-1",
              refresh_token: "ms-rt-1",
              scope: "Mail.ReadBasic offline_access openid profile email",
              id_token: makeUnsignedJwt({
                iss: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
                aud: typedEnv.MICROSOFT_WORKER_CLIENT_ID,
                oid: "oid-graph-1",
                email: "carol@outlook.com",
                exp: nowSec + 3600,
              }),
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://graph.microsoft.com/v1.0/subscriptions") {
        subCounter += 1;
        return Promise.resolve(
          new Response(JSON.stringify({ id: `sub-id-${String(subCounter)}` }), { status: 201 }),
        );
      }
      if (url.startsWith("https://graph.microsoft.com/v1.0/subscriptions/") && init?.method === "DELETE") {
        deletedSubs.push(url.split("/").pop() ?? "");
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      if (url === "https://graph.microsoft.com/v1.0/me/mailFolders/inbox?$select=unreadItemCount") {
        return Promise.resolve(
          new Response(JSON.stringify({ unreadItemCount: 7 }), { status: 200 }),
        );
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    const enrollRes = await worker.fetch(
      await dev.signRequest(
        "POST",
        "/v1/accounts",
        JSON.stringify({
          accountId: "acc-graph",
          provider: "graph",
          expectedProviderSubject: "oid-graph-1",
          authCode: "ms-code",
          codeVerifier: validVerifier,
          redirectUri: typedEnv.ALLOWED_MICROSOFT_REDIRECT_URI,
        }),
      ),
      typedEnv,
    );
    expect(enrollRes.status).toBe(200);

    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));

    // Trigger subscriptionRemoved lifecycle directly on DO (simulating verified lifecycle webhook)
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      await instance.handleGraphLifecycle("acc-graph", "subscriptionRemoved", "sub-id-1");
      const acct = instance.getAccountForTest("acc-graph");
      expect(acct?.subscription_id).toBe("sub-id-2");
      expect(acct?.lookup_key).toBe("sub-id-2");
    });

    // Verify D1 drift recovery via syncRoutesToD1()
    await typedEnv.DB.prepare("DELETE FROM webhook_routes WHERE device_id = ?")
      .bind(dev.deviceId)
      .run();
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      await instance.syncRoutesToD1();
    });
    const recoveredRoute = await typedEnv.DB.prepare(
      "SELECT lookup_key, status FROM webhook_routes WHERE device_id = ? AND account_id = ?",
    )
      .bind(dev.deviceId, "acc-graph")
      .first<{ lookup_key: string; status: string }>();
    expect(recoveredRoute).toEqual({ lookup_key: "sub-id-2", status: "active" });

    // Simulate invalid_grant on refresh -> status becomes reauth_required, unread_count 7 retained
    shouldFailInvalidGrant = true;
    await runInDurableObject(stub, async (instance: UserRelayDO, state: DurableObjectState) => {
      await instance.scheduleWebhookDebounce("acc-graph", 0, Date.now());
      await instance.runAlarmCycle(Date.now() + 100);
      expect(instance.computeTotalBadge()).toBe(7);
      expect(instance.getAccountForTest("acc-graph")?.enc_refresh_token).toBe("");
      expect(instance.getAccountForTest("acc-graph")?.debounce_due_at).toBeNull();
      expect(await state.storage.getAlarm()).toBeNull();
    });

    const statusRes = await worker.fetch(
      await dev.signRequest("GET", "/v1/accounts/status"),
      typedEnv,
    );
    expect(statusRes.status).toBe(200);
    expect(await statusRes.json()).toEqual({
      accounts: [{ accountId: "acc-graph", status: "reauth_required" }],
      barkConfigured: false,
    });

    // Test 14-day uninstall teardown with a fresh active account + Cron pruning
    shouldFailInvalidGrant = false;
    const devUninstall = await createSignedDeviceContext(`devUn-${crypto.randomUUID()}`);
    const stubUn = typedEnv.USER_RELAY_DO.get(
      typedEnv.USER_RELAY_DO.idFromName(devUninstall.deviceId),
    );
    const encToken = await encryptRefreshToken(
      typedEnv,
      {
        deviceId: devUninstall.deviceId,
        accountId: "acc-un",
        provider: "graph",
        providerSubject: "oid-un",
      },
      "ms-rt-un",
    );
    const clearedAt = nowSec - 15 * 86_400;

    await runInDurableObject(stubUn, async (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(devUninstall.deviceId);
      instance.setPushClientForTest({
        sendBadgePush() {
          return Promise.resolve({ status: "ok" });
        },
      });
      await configureBark(instance, devUninstall.deviceId);
      instance.seedAccountForTest({
        accountId: "acc-un",
        provider: "graph",
        providerSubject: "oid-un",
        lookupKey: "sub-un-99",
        encRefreshToken: encToken.ciphertext,
        keyVersion: encToken.keyVersion,
        unreadCount: 3,
        subscriptionId: "sub-un-99",
        status: "active",
      });
      await instance.clearBarkConfig(devUninstall.deviceId, clearedAt);
      await instance.syncRoutesToD1();
    });

    // Seed expired challenge & replay nonce to verify Cron pruning
    await typedEnv.DB.prepare(
      "INSERT INTO attest_challenges (challenge, expires_at) VALUES (?, ?)",
    )
      .bind("expired-chal", nowSec - 10)
      .run();
    await typedEnv.DB.prepare(
      "INSERT INTO replay_nonces (device_id, nonce, expires_at) VALUES (?, ?, ?)",
    )
      .bind(devUninstall.deviceId, "expired-nonce-123456", nowSec - 10)
      .run();

    // Run scheduled() Cron sweeper
    const schedCtx = createExecutionContext();
    await worker.scheduled(
      createScheduledController({ scheduledTime: Date.now(), cron: "0 3 * * *" }),
      typedEnv,
      schedCtx,
    );
    await waitOnExecutionContext(schedCtx);

    expect(deletedSubs).toContain("sub-un-99");
    const chalCount = await typedEnv.DB.prepare("SELECT COUNT(*) AS cnt FROM attest_challenges")
      .first<{ cnt: number }>();
    const nonceCount = await typedEnv.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM replay_nonces WHERE nonce = 'expired-nonce-123456'",
    ).first<{ cnt: number }>();
    expect(chalCount?.cnt).toBe(0);
    expect(nonceCount?.cnt).toBe(0);

    // Unused helper sanity check
    expect(await computeWebhookLookupKey(typedEnv.WEBHOOK_LOOKUP_HMAC_KEY, "x@y.com")).toHaveLength(
      64,
    );
  });

  it("persists canonical deviceId when registerAccount runs before the Bark config and decrypts AES-GCM refresh token", async () => {
    const dev = await createSignedDeviceContext(`devFirstReg-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const validVerifier = "d".repeat(43);

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://oauth2.googleapis.com/token") {
        const body = getBodyText(init);
        if (body.includes("grant_type=refresh_token")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                access_token: "at-refreshed",
                scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
              }),
              { status: 200 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "at-1",
              refresh_token: "rt-1",
              scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
              id_token: makeUnsignedJwt({
                iss: "https://accounts.google.com",
                aud: typedEnv.GOOGLE_WORKER_CLIENT_ID,
                sub: "sub-reg-first",
                email: "regfirst@gmail.com",
                email_verified: true,
                exp: nowSec + 3600,
              }),
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/profile") {
        return Promise.resolve(
          new Response(JSON.stringify({ emailAddress: "regfirst@gmail.com" }), { status: 200 }),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/watch") {
        return Promise.resolve(
          new Response(JSON.stringify({ historyId: "50" }), { status: 200 }),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/labels/INBOX") {
        return Promise.resolve(
          new Response(JSON.stringify({ messagesUnread: 11 }), { status: 200 }),
        );
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    // 1. Register account BEFORE saving the Bark config
    const regRes = await worker.fetch(
      await dev.signRequest(
        "POST",
        "/v1/accounts",
        JSON.stringify({
          accountId: "acc-first",
          provider: "gmail",
          expectedProviderSubject: "sub-reg-first",
          authCode: "code-1",
          codeVerifier: validVerifier,
          redirectUri: typedEnv.ALLOWED_GOOGLE_REDIRECT_URI,
        }),
      ),
      typedEnv,
    );
    expect(regRes.status).toBe(200);

    // 2. Now save the Bark config
    const barkRes = await worker.fetch(
      await dev.signRequest(
        "PUT",
        "/v1/devices/me/bark",
        JSON.stringify({ address_key: "a".repeat(43), e2ee_key: "k".repeat(32) }),
      ),
      typedEnv,
    );
    expect(barkRes.status).toBe(200);

    // 3. Verify canonical device_id persisted and AES-GCM decrypt succeeds during refresh
    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      expect(instance.getDeviceState().device_id).toBe(dev.deviceId);
      await instance.scheduleWebhookDebounce("acc-first", 0, Date.now());
      await instance.runAlarmCycle(Date.now() + 100);
      expect(instance.getAccountForTest("acc-first")?.unread_count).toBe(11);
    });
  });

  it("handles end-to-end POST /webhooks/graph and /webhooks/graph/lifecycle with OData resource keys and clientState", async () => {
    const dev = await createSignedDeviceContext(`devOData-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const validVerifier = "o".repeat(43);

    let capturedClientState = "";
    let subSeq = 0;
    let unreadToReturn = 5;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://login.microsoftonline.com/consumers/oauth2/v2.0/token") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "ms-at",
              refresh_token: "ms-rt",
              scope: "Mail.ReadBasic offline_access openid profile email",
              id_token: makeUnsignedJwt({
                iss: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
                aud: typedEnv.MICROSOFT_WORKER_CLIENT_ID,
                oid: "oid-odata-1",
                email: "odata@outlook.com",
                exp: nowSec + 3600,
              }),
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://graph.microsoft.com/v1.0/subscriptions") {
        subSeq += 1;
        const body = JSON.parse(getBodyText(init)) as { clientState?: string };
        capturedClientState = body.clientState ?? "";
        return Promise.resolve(
          new Response(JSON.stringify({ id: `sub-odata-${String(subSeq)}` }), { status: 201 }),
        );
      }
      if (url === "https://graph.microsoft.com/v1.0/me/mailFolders/inbox?$select=unreadItemCount") {
        return Promise.resolve(
          new Response(JSON.stringify({ unreadItemCount: unreadToReturn }), { status: 200 }),
        );
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    const enrollRes = await worker.fetch(
      await dev.signRequest(
        "POST",
        "/v1/accounts",
        JSON.stringify({
          accountId: "acc-odata",
          provider: "graph",
          expectedProviderSubject: "oid-odata-1",
          authCode: "code-1",
          codeVerifier: validVerifier,
          redirectUri: typedEnv.ALLOWED_MICROSOFT_REDIRECT_URI,
        }),
      ),
      typedEnv,
    );
    expect(enrollRes.status).toBe(200);
    expect(capturedClientState.length).toBeGreaterThan(0);

    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));

    // 1. Mismatched clientState with OData resource -> 202, does NOT schedule debounce
    const badCtx = createExecutionContext();
    const badWebhook = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/graph", {
        method: "POST",
        body: JSON.stringify({
          value: [
            {
              subscriptionId: "sub-odata-1",
              clientState: "wrong-client-state",
              resource: "Users/user-1/Messages('AQMk123')",
            },
          ],
        }),
      }),
      typedEnv,
      badCtx,
    );
    await waitOnExecutionContext(badCtx);
    expect(badWebhook.status).toBe(202);
    await runInDurableObject(stub, (instance: UserRelayDO) => {
      expect(instance.getAccountForTest("acc-odata")?.debounce_due_at).toBeNull();
    });

    // 2. Valid clientState with OData parenthesized keys -> schedules debounce
    unreadToReturn = 14;
    const goodCtx = createExecutionContext();
    const goodWebhook = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/graph", {
        method: "POST",
        body: JSON.stringify({
          value: [
            {
              subscriptionId: "sub-odata-1",
              clientState: capturedClientState,
              resource: "Users/user-1/MailFolders('Inbox')/Messages('AQMk456')",
            },
          ],
        }),
      }),
      typedEnv,
      goodCtx,
    );
    await waitOnExecutionContext(goodCtx);
    expect(goodWebhook.status).toBe(202);
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      expect(instance.getAccountForTest("acc-odata")?.debounce_due_at).not.toBeNull();
      await instance.runAlarmCycle(Date.now() + 1000);
      expect(instance.getAccountForTest("acc-odata")?.unread_count).toBe(14);
    });

    // 3. End-to-end POST /webhooks/graph/lifecycle with subscriptionRemoved enqueues renewal
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      await configureBark(instance, dev.deviceId);
    });
    const lifeCtx = createExecutionContext();
    const lifeRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/graph/lifecycle", {
        method: "POST",
        body: JSON.stringify({
          value: [
            {
              subscriptionId: "sub-odata-1",
              clientState: capturedClientState,
              lifecycleEvent: "subscriptionRemoved",
            },
          ],
        }),
      }),
      typedEnv,
      lifeCtx,
    );
    await waitOnExecutionContext(lifeCtx);
    expect(lifeRes.status).toBe(202);
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      if (instance.getAccountForTest("acc-odata")?.subscription_id === null) {
        await instance.runAlarmCycle(Date.now());
      }
      expect(instance.getAccountForTest("acc-odata")?.subscription_id).toBe("sub-odata-2");
    });
  });

  it("serializes concurrent handleGraphLifecycle('subscriptionRemoved') during unread refresh without dropping it", async () => {
    const dev = await createSignedDeviceContext(`devSerial-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const encToken = await encryptRefreshToken(
      typedEnv,
      {
        deviceId: dev.deviceId,
        accountId: "acc-serial",
        provider: "graph",
        providerSubject: "oid-serial",
      },
      "ms-rt-initial",
    );

    let resolveInbox!: (value: Response) => void;
    const inboxGate = new Promise<Response>((resolve) => {
      resolveInbox = resolve;
    });

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = getUrl(input);
      if (url === "https://login.microsoftonline.com/consumers/oauth2/v2.0/token") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "ms-at-serial",
              refresh_token: "ms-rt-rotated",
              scope: "Mail.ReadBasic offline_access openid profile email",
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://graph.microsoft.com/v1.0/me/mailFolders/inbox?$select=unreadItemCount") {
        return inboxGate;
      }
      if (url === "https://graph.microsoft.com/v1.0/subscriptions") {
        return Promise.resolve(new Response(JSON.stringify({ id: "sub-new-serial" }), { status: 201 }));
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(dev.deviceId);
      instance.seedAccountForTest({
        accountId: "acc-serial",
        provider: "graph",
        providerSubject: "oid-serial",
        lookupKey: "sub-old-serial",
        encRefreshToken: encToken.ciphertext,
        keyVersion: encToken.keyVersion,
        unreadCount: 1,
        debounceDueAt: nowSec * 1000 - 1000,
        subscriptionId: "sub-old-serial",
        status: "active",
      });

      const alarmPromise = instance.runAlarmCycle(nowSec * 1000, dev.deviceId);
      const lifecyclePromise = instance.handleGraphLifecycle(
        "acc-serial",
        "subscriptionRemoved",
        "sub-old-serial",
        nowSec,
        dev.deviceId,
      );

      // Release in-flight inbox fetch
      resolveInbox(new Response(JSON.stringify({ unreadItemCount: 9 }), { status: 200 }));

      await Promise.all([alarmPromise, lifecyclePromise]);

      const acct = instance.getAccountForTest("acc-serial");
      expect(acct?.unread_count).toBe(9);
      expect(acct?.subscription_id).toBe("sub-new-serial");
    });
  });

  it("treats ScopeViolationError on refresh as terminal reauth_required, purges token, retains unread_count, and revokes Google token", async () => {
    const dev = await createSignedDeviceContext(`devScope-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const encToken = await encryptRefreshToken(
      typedEnv,
      {
        deviceId: dev.deviceId,
        accountId: "acc-scope",
        provider: "gmail",
        providerSubject: "sub-scope",
      },
      "rt-scope-esc",
    );

    const revokedBodies: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://oauth2.googleapis.com/token") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "at-esc",
              scope: "https://www.googleapis.com/auth/gmail.metadata https://www.googleapis.com/auth/gmail.modify",
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://oauth2.googleapis.com/revoke") {
        revokedBodies.push(getBodyText(init));
        return Promise.resolve(new Response(null, { status: 200 }));
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));
    await runInDurableObject(stub, async (instance: UserRelayDO, state: DurableObjectState) => {
      instance.setDeviceIdForTest(dev.deviceId);
      instance.seedAccountForTest({
        accountId: "acc-scope",
        provider: "gmail",
        providerSubject: "sub-scope",
        lookupKey: "lk-scope",
        encRefreshToken: encToken.ciphertext,
        keyVersion: encToken.keyVersion,
        unreadCount: 12,
        debounceDueAt: nowSec * 1000 - 1000,
        status: "active",
      });
      await instance.syncRoutesToD1();
      await instance.runAlarmCycle(nowSec * 1000, dev.deviceId);

      const acct = instance.getAccountForTest("acc-scope");
      expect(acct?.status).toBe("reauth_required");
      expect(acct?.enc_refresh_token).toBe("");
      expect(acct?.unread_count).toBe(12);
      expect(acct?.renewal_retry_after).toBeNull();
      expect(acct?.debounce_due_at).toBeNull();
      expect(await state.storage.getAlarm()).toBeNull();
    });

    expect(revokedBodies.some((b) => b.includes("token=rt-scope-esc"))).toBe(true);
    const d1Route = await typedEnv.DB.prepare(
      "SELECT status, next_renewal_at FROM webhook_routes WHERE device_id = ? AND account_id = ?",
    )
      .bind(dev.deviceId, "acc-scope")
      .first<{ status: string; next_renewal_at: number | null }>();
    expect(d1Route).toEqual({ status: "reauth_required", next_renewal_at: null });
  });

  it("returns 401/400 (never 500) on malformed null JSON JWT or Pub/Sub message payload", async () => {
    const header = base64UrlEncode(textEncoder.encode(JSON.stringify({ alg: "RS256", kid: "k1" })));
    const nullPayload = base64UrlEncode(textEncoder.encode("null"));
    const nullJwt = `${header}.${nullPayload}.fakesig`;

    const jwtRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${nullJwt}` },
        body: "{}",
      }),
      typedEnv,
    );
    expect(jwtRes.status).toBe(401);

    // Valid OIDC JWT, but message.data decodes to "null" -> 400
    const { privateKey, publicJwk } = await generateRsaTestKeyPair("kid-null-msg");
    const nowSec = Math.floor(Date.now() / 1000);
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      if (getUrl(input) === "https://www.googleapis.com/oauth2/v3/certs") {
        return Promise.resolve(new Response(JSON.stringify({ keys: [publicJwk] }), { status: 200 }));
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });
    const validJwt = await signRs256Jwt(
      privateKey,
      { alg: "RS256", kid: "kid-null-msg" },
      {
        iss: "https://accounts.google.com",
        aud: typedEnv.GMAIL_WEBHOOK_AUDIENCE,
        email: typedEnv.PUBSUB_PUSH_SA_EMAIL,
        email_verified: true,
        sub: "sa-sub-1",
        iat: nowSec - 10,
        exp: nowSec + 300,
      },
    );
    const msgRes = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/gmail", {
        method: "POST",
        headers: { Authorization: `Bearer ${validJwt}` },
        body: JSON.stringify({
          subscription: typedEnv.PUBSUB_SUBSCRIPTION_NAME,
          message: { data: base64Encode(textEncoder.encode("null")) },
        }),
      }),
      typedEnv,
    );
    expect(msgRes.status).toBe(400);
  });

  it("Cron sweeps devices in device_public_keys even when D1 webhook_routes row is missing", async () => {
    const dev = await createSignedDeviceContext(`devDrift-${crypto.randomUUID()}`);
    const encToken = await encryptRefreshToken(
      typedEnv,
      {
        deviceId: dev.deviceId,
        accountId: "acc-drift",
        provider: "gmail",
        providerSubject: "sub-drift",
      },
      "rt-drift",
    );

    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));
    await runInDurableObject(stub, (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(dev.deviceId);
      instance.seedAccountForTest({
        accountId: "acc-drift",
        provider: "gmail",
        providerSubject: "sub-drift",
        lookupKey: "lk-drift",
        encRefreshToken: encToken.ciphertext,
        keyVersion: encToken.keyVersion,
        unreadCount: 2,
        watchExpiresAt: Math.floor(Date.now() / 1000) + 5 * 86_400,
        status: "active",
      });
    });

    // Confirm D1 webhook_routes has 0 rows for this device
    const before = await typedEnv.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM webhook_routes WHERE device_id = ?",
    )
      .bind(dev.deviceId)
      .first<{ cnt: number }>();
    expect(before?.cnt).toBe(0);

    const schedCtx = createExecutionContext();
    await worker.scheduled(
      createScheduledController({ scheduledTime: Date.now(), cron: "0 3 * * *" }),
      typedEnv,
      schedCtx,
    );
    await waitOnExecutionContext(schedCtx);

    const after = await typedEnv.DB.prepare(
      "SELECT lookup_key, status FROM webhook_routes WHERE device_id = ? AND account_id = ?",
    )
      .bind(dev.deviceId, "acc-drift")
      .first<{ lookup_key: string; status: string }>();
    expect(after).toEqual({ lookup_key: "lk-drift", status: "active" });
  });

  it("guards Gmail users.stop during 14-day uninstall teardown until last active device is torn down", async () => {
    const devA = await createSignedDeviceContext(`devUnGmA-${crypto.randomUUID()}`);
    const devB = await createSignedDeviceContext(`devUnGmB-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const lookupKey = await computeWebhookLookupKey(
      typedEnv.WEBHOOK_LOOKUP_HMAC_KEY,
      "shared-un@gmail.com",
    );

    const encA = await encryptRefreshToken(
      typedEnv,
      {
        deviceId: devA.deviceId,
        accountId: "acc-gm-a",
        provider: "gmail",
        providerSubject: "sub-shared-un",
      },
      "rt-un-a",
    );
    const encB = await encryptRefreshToken(
      typedEnv,
      {
        deviceId: devB.deviceId,
        accountId: "acc-gm-b",
        provider: "gmail",
        providerSubject: "sub-shared-un",
      },
      "rt-un-b",
    );

    const stopCalls: string[] = [];
    const revokedTokens: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://oauth2.googleapis.com/token") {
        const body = getBodyText(init);
        const token = body.includes("rt-un-a") ? "at-un-a" : "at-un-b";
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: token,
              scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/stop") {
        stopCalls.push(new Headers(init?.headers).get("Authorization") ?? "");
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      if (url === "https://oauth2.googleapis.com/revoke") {
        revokedTokens.push(getBodyText(init));
        return Promise.resolve(new Response(null, { status: 200 }));
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    const clearedAt = nowSec - 15 * 86_400;
    const stubA = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(devA.deviceId));
    const stubB = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(devB.deviceId));

    // Seed devB FIRST (configured -> already active in D1 before devA expires)
    await runInDurableObject(stubB, async (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(devB.deviceId);
      instance.setPushClientForTest({
        sendBadgePush() {
          return Promise.resolve({ status: "ok" });
        },
      });
      await configureBark(instance, devB.deviceId);
      instance.seedAccountForTest({
        accountId: "acc-gm-b",
        provider: "gmail",
        providerSubject: "sub-shared-un",
        lookupKey,
        encRefreshToken: encB.ciphertext,
        keyVersion: encB.keyVersion,
        unreadCount: 1,
        status: "active",
      });
      await instance.syncRoutesToD1();
    });

    // Seed devA (long unconfigured -> due for uninstall teardown while devB is active)
    await runInDurableObject(stubA, async (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(devA.deviceId);
      instance.seedAccountForTest({
        accountId: "acc-gm-a",
        provider: "gmail",
        providerSubject: "sub-shared-un",
        lookupKey,
        encRefreshToken: encA.ciphertext,
        keyVersion: encA.keyVersion,
        unreadCount: 1,
        status: "active",
      });
      await instance.clearBarkConfig(devA.deviceId, clearedAt);
      await instance.syncRoutesToD1();
    });

    // Run Cron: devA tears down, users.stop NOT called and rt-un-a NOT revoked
    const ctx1 = createExecutionContext();
    await worker.scheduled(
      createScheduledController({ scheduledTime: Date.now(), cron: "0 3 * * *" }),
      typedEnv,
      ctx1,
    );
    await waitOnExecutionContext(ctx1);
    expect(stopCalls).toHaveLength(0);
    expect(revokedTokens).toHaveLength(0);
    await runInDurableObject(stubA, (instance: UserRelayDO) => {
      expect(instance.listAccountStatuses()).toHaveLength(0);
    });

    // Now expire devB's setup and run Cron again -> users.stop IS called!
    await runInDurableObject(stubB, async (instance: UserRelayDO) => {
      await instance.clearBarkConfig(devB.deviceId, clearedAt);
    });

    const ctx2 = createExecutionContext();
    await worker.scheduled(
      createScheduledController({ scheduledTime: Date.now(), cron: "0 3 * * *" }),
      typedEnv,
      ctx2,
    );
    await waitOnExecutionContext(ctx2);
    expect(stopCalls).toHaveLength(1);
    expect(revokedTokens.some((b) => b.includes("token=rt-un-b"))).toBe(true);
  });

  it("rejects POST /webhooks/graph with > 50 notifications using HTTP 400", async () => {
    const items = Array.from({ length: 51 }, (_, i) => ({
      subscriptionId: `sub-${String(i)}`,
      clientState: "secret",
      resource: "me/mailFolders('inbox')/messages/1",
    }));

    const res = await worker.fetch(
      new Request("https://dev-relay.example.com/webhooks/graph", {
        method: "POST",
        body: JSON.stringify({ value: items }),
      }),
      typedEnv,
    );
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "too_many_notifications" });
  });

  it("renews Graph subscription via PATCH and falls back to recreate on 404 GraphSubscriptionNotFoundError", async () => {
    const dev = await createSignedDeviceContext(`devRenew-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const encToken = await encryptRefreshToken(
      typedEnv,
      {
        deviceId: dev.deviceId,
        accountId: "acc-graph-renew",
        provider: "graph",
        providerSubject: "oid-graph-renew",
      },
      "ms-rt-renew",
    );

    let patchStatus = 200;
    const patchUrls: string[] = [];
    let recreatedCount = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://login.microsoftonline.com/consumers/oauth2/v2.0/token") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "ms-at-renew",
              scope: "Mail.ReadBasic offline_access openid profile email",
            }),
            { status: 200 },
          ),
        );
      }
      if (
        url.startsWith("https://graph.microsoft.com/v1.0/subscriptions/") &&
        init?.method === "PATCH"
      ) {
        patchUrls.push(url);
        return Promise.resolve(new Response("{}", { status: patchStatus }));
      }
      if (url === "https://graph.microsoft.com/v1.0/subscriptions" && init?.method === "POST") {
        recreatedCount += 1;
        return Promise.resolve(
          new Response(JSON.stringify({ id: "sub-recreated-after-404" }), { status: 201 }),
        );
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(dev.deviceId);
      instance.setPushClientForTest({
        sendBadgePush() {
          return Promise.resolve({ status: "ok" });
        },
      });
      await configureBark(instance, dev.deviceId, nowSec);
      instance.seedAccountForTest({
        accountId: "acc-graph-renew",
        provider: "graph",
        providerSubject: "oid-graph-renew",
        lookupKey: "sub-orig-1",
        encRefreshToken: encToken.ciphertext,
        keyVersion: encToken.keyVersion,
        unreadCount: 2,
        watchExpiresAt: nowSec + 100, // within 24h renewal lead
        subscriptionId: "sub-orig-1",
        clientStateHash: "hash-orig-1",
        status: "active",
      });

      // 1. PATCH succeeds -> subscription_id preserved, watch_expires_at extended
      await instance.runAlarmCycle(nowSec * 1000, dev.deviceId);
      expect(patchUrls).toContain("https://graph.microsoft.com/v1.0/subscriptions/sub-orig-1");
      const afterPatch = instance.getAccountForTest("acc-graph-renew");
      expect(afterPatch?.subscription_id).toBe("sub-orig-1");
      expect(afterPatch?.watch_expires_at).toBe(nowSec + 4 * 86_400);

      // 2. Next renewal hits 404 -> GraphSubscriptionNotFoundError -> recreates subscription
      patchStatus = 404;
      const laterSec = nowSec + 3 * 86_400 + 100; // within 24h of expiry
      await instance.runAlarmCycle(laterSec * 1000, dev.deviceId);
      expect(recreatedCount).toBe(1);
      const afterRecreate = instance.getAccountForTest("acc-graph-renew");
      expect(afterRecreate?.subscription_id).toBe("sub-recreated-after-404");
      expect(afterRecreate?.lookup_key).toBe("sub-recreated-after-404");
    });
  });

  it("handles Graph lifecycle 'reauthorizationRequired', 'missed', and transient 5xx recovery on 'subscriptionRemoved'", async () => {
    const dev = await createSignedDeviceContext(`devLife-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const encToken = await encryptRefreshToken(
      typedEnv,
      {
        deviceId: dev.deviceId,
        accountId: "acc-life",
        provider: "graph",
        providerSubject: "oid-life",
      },
      "ms-rt-life",
    );

    let failCreateWith500 = false;
    const pushedBadges: number[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://login.microsoftonline.com/consumers/oauth2/v2.0/token") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "ms-at-life",
              scope: "Mail.ReadBasic offline_access openid profile email",
            }),
            { status: 200 },
          ),
        );
      }
      if (
        url === "https://graph.microsoft.com/v1.0/subscriptions/sub-life-1" &&
        init?.method === "PATCH"
      ) {
        return Promise.resolve(new Response("{}", { status: 200 }));
      }
      if (url === "https://graph.microsoft.com/v1.0/subscriptions" && init?.method === "POST") {
        if (failCreateWith500) {
          return Promise.resolve(new Response("upstream error", { status: 500 }));
        }
        return Promise.resolve(
          new Response(JSON.stringify({ id: "sub-life-recovered" }), { status: 201 }),
        );
      }
      if (url === "https://graph.microsoft.com/v1.0/me/mailFolders/inbox?$select=unreadItemCount") {
        return Promise.resolve(new Response(JSON.stringify({ unreadItemCount: 6 }), { status: 200 }));
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));
    await runInDurableObject(stub, async (instance: UserRelayDO, state: DurableObjectState) => {
      instance.setDeviceIdForTest(dev.deviceId);
      instance.setPushClientForTest({
        sendBadgePush(params: BarkPushParams) {
          pushedBadges.push(params.badge);
          return Promise.resolve({ status: "ok" });
        },
      });
      await configureBark(instance, dev.deviceId, nowSec);
      instance.seedAccountForTest({
        accountId: "acc-life",
        provider: "graph",
        providerSubject: "oid-life",
        lookupKey: "sub-life-1",
        encRefreshToken: encToken.ciphertext,
        keyVersion: encToken.keyVersion,
        unreadCount: 1,
        watchExpiresAt: nowSec + 2 * 86_400,
        subscriptionId: "sub-life-1",
        clientStateHash: "hash-life-1",
        status: "active",
      });

      // 1. reauthorizationRequired -> renews via PATCH and updates watch_expires_at
      await instance.handleGraphLifecycle(
        "acc-life",
        "reauthorizationRequired",
        "sub-life-1",
        nowSec,
        dev.deviceId,
      );
      expect(instance.getAccountForTest("acc-life")?.watch_expires_at).toBe(nowSec + 4 * 86_400);

      // 2. missed -> refreshes unread count and pushes badge
      await instance.handleGraphLifecycle(
        "acc-life",
        "missed",
        "sub-life-1",
        nowSec,
        dev.deviceId,
      );
      expect(instance.getAccountForTest("acc-life")?.unread_count).toBe(6);
      expect(pushedBadges).toContain(6);

      // 3. subscriptionRemoved with transient 5xx -> does not throw, schedules alarm retry at +900s
      failCreateWith500 = true;
      await instance.handleGraphLifecycle(
        "acc-life",
        "subscriptionRemoved",
        "sub-life-1",
        nowSec,
        dev.deviceId,
      );
      const afterFail = instance.getAccountForTest("acc-life");
      expect(afterFail?.subscription_id).toBeNull();
      expect(afterFail?.watch_expires_at).toBe(nowSec);
      expect(afterFail?.renewal_retry_after).toBe(nowSec + 900);
      expect(await state.storage.getAlarm()).toBe((nowSec + 900) * 1000);

      // 4. Alarm runs at nowSec + 900 when upstream recovers -> recreates subscription
      failCreateWith500 = false;
      await instance.runAlarmCycle((nowSec + 900) * 1000, dev.deviceId);
      const recovered = instance.getAccountForTest("acc-life");
      expect(recovered?.subscription_id).toBe("sub-life-recovered");
      expect(recovered?.renewal_retry_after).toBeNull();
    });
  });

  it("does not resurrect zombie D1 webhook_routes when syncRoutesToD1 runs while deleteAccount teardown is in flight", async () => {
    const dev = await createSignedDeviceContext(`devZombie-${crypto.randomUUID()}`);
    const nowSec = Math.floor(Date.now() / 1000);
    const encToken = await encryptRefreshToken(
      typedEnv,
      {
        deviceId: dev.deviceId,
        accountId: "acc-zombie",
        provider: "gmail",
        providerSubject: "sub-zombie",
      },
      "rt-zombie",
    );

    let markRevokeEntered!: () => void;
    const revokeEntered = new Promise<void>((resolve) => {
      markRevokeEntered = resolve;
    });
    let releaseRevoke!: (res: Response) => void;
    const revokeGate = new Promise<Response>((resolve) => {
      releaseRevoke = resolve;
    });

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = getUrl(input);
      if (url === "https://oauth2.googleapis.com/token") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "at-zombie",
              scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://gmail.googleapis.com/gmail/v1/users/me/stop") {
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      if (url === "https://oauth2.googleapis.com/revoke") {
        markRevokeEntered();
        return revokeGate;
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(dev.deviceId);
      instance.seedAccountForTest({
        accountId: "acc-zombie",
        provider: "gmail",
        providerSubject: "sub-zombie",
        lookupKey: "lk-zombie",
        encRefreshToken: encToken.ciphertext,
        keyVersion: encToken.keyVersion,
        unreadCount: 4,
        status: "active",
      });
      await instance.syncRoutesToD1();

      const beforeDelete = await typedEnv.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM webhook_routes WHERE device_id = ? AND account_id = ?",
      )
        .bind(dev.deviceId, "acc-zombie")
        .first<{ cnt: number }>();
      expect(beforeDelete?.cnt).toBe(1);

      const deletePromise = instance.deleteAccount("acc-zombie", nowSec, dev.deviceId);
      await revokeEntered;

      // Simulate concurrent runAlarmCycle() -> syncRoutesToD1() while teardown fetch is in flight
      await instance.syncRoutesToD1();

      const duringDelete = await typedEnv.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM webhook_routes WHERE device_id = ? AND account_id = ?",
      )
        .bind(dev.deviceId, "acc-zombie")
        .first<{ cnt: number }>();
      expect(duringDelete?.cnt).toBe(0);

      releaseRevoke(new Response(null, { status: 200 }));
      const result = await deletePromise;
      expect(result).toEqual({ ok: true, status: 200 });
      expect(instance.getAccountForTest("acc-zombie")).toBeNull();
    });

    const afterDelete = await typedEnv.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM webhook_routes WHERE device_id = ? AND account_id = ?",
    )
      .bind(dev.deviceId, "acc-zombie")
      .first<{ cnt: number }>();
    expect(afterDelete?.cnt).toBe(0);
  });

  it("revokes returned Google refresh token when exchangeGoogleAuthCode rejects over-privileged scopes", async () => {
    const revokedBodies: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = getUrl(input);
      if (url === "https://oauth2.googleapis.com/token") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              access_token: "at-overpriv",
              refresh_token: "rt-overpriv",
              scope:
                "https://www.googleapis.com/auth/gmail.metadata https://www.googleapis.com/auth/gmail.modify",
              id_token: makeUnsignedJwt({
                iss: "https://accounts.google.com",
                aud: typedEnv.GOOGLE_WORKER_CLIENT_ID,
                sub: "sub-overpriv",
                email: "overpriv@gmail.com",
                email_verified: true,
                exp: Math.floor(Date.now() / 1000) + 3600,
              }),
            }),
            { status: 200 },
          ),
        );
      }
      if (url === "https://oauth2.googleapis.com/revoke") {
        revokedBodies.push(getBodyText(init));
        return Promise.resolve(new Response(null, { status: 200 }));
      }
      return Promise.resolve(new Response("unexpected", { status: 500 }));
    });

    await expect(
      exchangeGoogleAuthCode(typedEnv, {
        authCode: "code-overpriv",
        codeVerifier: "g".repeat(43),
        redirectUri: typedEnv.ALLOWED_GOOGLE_REDIRECT_URI ?? "",
      }),
    ).rejects.toThrow(ScopeViolationError);

    expect(revokedBodies.some((b) => b.includes("token=rt-overpriv"))).toBe(true);
  });

  it("returns 404 account_not_found when deleting a nonexistent account via DELETE /v1/accounts/:id", async () => {
    const dev = await createSignedDeviceContext(`devDelete404-${crypto.randomUUID()}`);
    const req = await dev.signRequest("DELETE", "/v1/accounts/nonexistent-account");
    const res = await worker.fetch(req, typedEnv);
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "account_not_found" });
  });

  it("skips redundant D1 batch writes in syncRoutesToD1 when routes already match DO state", async () => {
    const dev = await createSignedDeviceContext(`devSyncNoop-${crypto.randomUUID()}`);
    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));
    const watchExpiry = Math.floor(Date.now() / 1000) + 4 * 86_400;

    let firstWrites = -1;
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(dev.deviceId);
      instance.seedAccountForTest({
        accountId: "acc-noop",
        provider: "gmail",
        providerSubject: "sub-noop",
        lookupKey: "lk-noop",
        encRefreshToken: "enc-noop",
        keyVersion: 1,
        unreadCount: 3,
        watchExpiresAt: watchExpiry,
        status: "active",
      });
      firstWrites = await instance.syncRoutesToD1();
    });
    expect(firstWrites).toBe(1);

    const rowBefore = await typedEnv.DB.prepare(
      "SELECT provider, lookup_key, next_renewal_at, status FROM webhook_routes WHERE device_id = ? AND account_id = ?",
    )
      .bind(dev.deviceId, "acc-noop")
      .first<{
        provider: string;
        lookup_key: string;
        next_renewal_at: number | null;
        status: string;
      }>();
    expect(rowBefore).toEqual({
      provider: "gmail",
      lookup_key: "lk-noop",
      next_renewal_at: watchExpiry,
      status: "active",
    });

    // Running syncRoutesToD1 a second time with identical state should perform zero D1 writes
    let secondWrites = -1;
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      secondWrites = await instance.syncRoutesToD1();
    });
    expect(secondWrites).toBe(0);
  });

  it("re-encrypts key_version=1 tokens to key_version=2 on cron alarm cycle when V2 key is active", async () => {
    const dev = await createSignedDeviceContext(`devRekeyV2-${crypto.randomUUID()}`);
    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(dev.deviceId));
    const v1Encrypted = await encryptRefreshToken(
      typedEnv,
      {
        deviceId: dev.deviceId,
        accountId: "acc-v1",
        provider: "gmail",
        providerSubject: "sub-v1",
      },
      "rt-legacy-v1",
      1,
    );
    expect(v1Encrypted.keyVersion).toBe(1);

    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      instance.setDeviceIdForTest(dev.deviceId);
      instance.seedAccountForTest({
        accountId: "acc-v1",
        provider: "gmail",
        providerSubject: "sub-v1",
        lookupKey: "lk-v1",
        encRefreshToken: v1Encrypted.ciphertext,
        keyVersion: 1,
        unreadCount: 0,
        watchExpiresAt: Math.floor(Date.now() / 1000) + 5 * 86_400,
        status: "active",
      });
      await instance.runAlarmCycle(Date.now(), dev.deviceId, true);
      const after = instance.getAccountForTest("acc-v1");
      expect(after?.key_version).toBe(2);
      expect(after?.enc_refresh_token).not.toBe(v1Encrypted.ciphertext);
    });
  });

  it("answers 503 only when every target device fails to take a webhook", async () => {
    resetGoogleJwksCacheForTest();
    const { privateKey, publicJwk } = await generateRsaTestKeyPair("kid-dispatch");
    vi.spyOn(globalThis, "fetch").mockImplementation(() =>
      Promise.resolve(Response.json({ keys: [publicJwk] })),
    );
    const nowSec = Math.floor(Date.now() / 1000);
    const jwt = await signRs256Jwt(
      privateKey,
      { alg: "RS256", kid: "kid-dispatch" },
      {
        iss: "https://accounts.google.com",
        aud: typedEnv.GMAIL_WEBHOOK_AUDIENCE,
        email: typedEnv.PUBSUB_PUSH_SA_EMAIL,
        email_verified: true,
        sub: "sa-sub-1",
        iat: nowSec - 10,
        exp: nowSec + 300,
      },
    );
    const gmailKey = await computeWebhookLookupKey(
      typedEnv.WEBHOOK_LOOKUP_HMAC_KEY,
      "dispatch@gmail.com",
    );
    const insertRoute = typedEnv.DB.prepare(
      "INSERT INTO webhook_routes (device_id, account_id, provider, lookup_key, client_state_hash, status) VALUES (?, ?, ?, ?, ?, 'active')",
    );
    await typedEnv.DB.batch([
      insertRoute.bind("dev-ok", "acc-gm", "gmail", gmailKey, null),
      insertRoute.bind("dev-broken", "acc-gm", "gmail", gmailKey, null),
      insertRoute.bind("dev-ok", "acc-ms", "graph", "sub-ok", await sha256Hex("state")),
      insertRoute.bind("dev-broken", "acc-ms", "graph", "sub-broken", await sha256Hex("state")),
    ]);

    const logged: Record<string, unknown>[] = [];
    vi.spyOn(console, "log").mockImplementation((line: unknown) => {
      if (typeof line === "string" && line.startsWith("{")) {
        logged.push(JSON.parse(line) as Record<string, unknown>);
      }
    });

    let failing = new Set<string>();
    const handled: string[] = [];
    const fakeEnv = {
      ...typedEnv,
      USER_RELAY_DO: {
        idFromName: (name: string) => name,
        get: (name: string) => {
          const handle = () => {
            handled.push(name);
            return failing.has(name)
              ? Promise.reject(new Error("storage_down"))
              : Promise.resolve();
          };
          return {
            processGmailWebhook: handle,
            scheduleWebhookDebounce: handle,
            enqueueGraphLifecycle: handle,
          };
        },
      },
    } as unknown as Env;

    const graphItems = ["sub-ok", "sub-broken"].map((subscriptionId) => ({
      subscriptionId,
      clientState: "state",
      resource: "me/mailFolders('inbox')/messages/1",
      lifecycleEvent: "missed",
    }));
    const gmailBody = {
      subscription: typedEnv.PUBSUB_SUBSCRIPTION_NAME,
      message: {
        data: base64Encode(
          textEncoder.encode(
            JSON.stringify({ emailAddress: "dispatch@gmail.com", historyId: "7" }),
          ),
        ),
      },
    };
    for (const [path, body, okStatus] of [
      ["/webhooks/gmail", gmailBody, 204],
      ["/webhooks/graph", { value: graphItems }, 202],
      ["/webhooks/graph/lifecycle", { value: graphItems }, 202],
    ] as const) {
      for (const [devices, expectedStatus, expectedLogs] of [
        [[], okStatus, 0],
        [["dev-broken"], okStatus, 1],
        [["dev-broken", "dev-ok"], 503, 2],
      ] as const) {
        failing = new Set(devices);
        handled.length = 0;
        logged.length = 0;
        const ctx = createExecutionContext();
        const res = await worker.fetch(
          new Request(`https://dev-relay.example.com${path}`, {
            method: "POST",
            headers: { Authorization: `Bearer ${jwt}` },
            body: JSON.stringify(body),
          }),
          fakeEnv,
          ctx,
        );
        await waitOnExecutionContext(ctx);
        expect([path, devices.length, res.status]).toEqual([path, devices.length, expectedStatus]);
        expect(handled.sort()).toEqual(["dev-broken", "dev-ok"]);
        const dispatchErrors = logged.filter((e) => e.event === "webhook_dispatch_failed");
        expect(dispatchErrors).toHaveLength(expectedLogs);
        for (const entry of dispatchErrors) {
          expect(entry.statusCode).toBe(expectedStatus === 503 ? 503 : undefined);
        }
      }
    }
  });

  /** One configured device with one active account and no provider requests of its own. */
  async function withAccount(
    account: Partial<AccountSeedInput>,
    nowSec: number,
    test: (instance: UserRelayDO, state: DurableObjectState) => Promise<void>,
  ): Promise<void> {
    const deviceId = `dev-${crypto.randomUUID()}`;
    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(deviceId));
    await runInDurableObject(stub, async (instance: UserRelayDO, state: DurableObjectState) => {
      instance.setPushClientForTest({
        sendBadgePush: () => Promise.resolve({ status: "ok" }),
      });
      await configureBark(instance, deviceId, nowSec);
      instance.seedAccountForTest({
        accountId: "acct",
        provider: "gmail",
        providerSubject: "subject",
        lookupKey: "lookup",
        encRefreshToken: "enc",
        keyVersion: 1,
        unreadCount: 1,
        ...account,
      });
      await test(instance, state);
    });
  }

  it("accepts a redelivered Gmail history ID when the refresh could not be scheduled", async () => {
    const nowMs = Date.now() + 86_400_000;
    await withAccount({ lastHistoryId: "5" }, nowMs / 1000, async (instance, state) => {
      vi.spyOn(instance, "rescheduleAlarm").mockRejectedValueOnce(new Error("storage_down"));
      await expect(instance.processGmailWebhook("acct", "6", nowMs)).rejects.toThrow(
        "storage_down",
      );
      expect(instance.getAccountForTest("acct")?.last_history_id).toBe("5");

      await instance.processGmailWebhook("acct", "6", nowMs);
      expect(instance.getAccountForTest("acct")?.last_history_id).toBe("6");
      expect(await state.storage.getAlarm()).toBe(nowMs + 400);
    });
  });

  it("keeps a webhook refresh due until it succeeds", async () => {
    const nowMs = Date.now() + 86_400_000;
    await withAccount({ lastHistoryId: "5" }, nowMs / 1000, async (instance, state) => {
      let refresh = (): Promise<number> => Promise.reject(new Error("transient_provider_500"));
      instance.setProviderHooksForTest({ refreshUnreadCount: () => refresh() });
      await instance.processGmailWebhook("acct", "6", nowMs);

      const failedMs = nowMs + 400;
      await instance.runAlarmCycle(failedMs);
      expect(instance.getAccountForTest("acct")?.debounce_due_at).toBe(failedMs + 900_000);
      expect(await state.storage.getAlarm()).toBe(failedMs + 900_000);

      // A webhook arriving during a failing refresh keeps its own sooner due time
      const retryMs = failedMs + 900_000;
      refresh = async () => {
        await instance.scheduleWebhookDebounce("acct", 400, retryMs);
        throw new Error("transient_provider_500");
      };
      await instance.runAlarmCycle(retryMs);
      expect(instance.getAccountForTest("acct")?.debounce_due_at).toBe(retryMs + 400);
      expect(await state.storage.getAlarm()).toBe(retryMs + 400);

      // Still due while the refresh runs, and a webhook that arrives meanwhile keeps its own refresh
      const nextMs = retryMs + 400;
      refresh = async () => {
        expect(instance.getAccountForTest("acct")?.debounce_due_at).toBe(nextMs);
        await instance.scheduleWebhookDebounce("acct", 400, nextMs);
        return 9;
      };
      await instance.runAlarmCycle(nextMs);
      expect(instance.getAccountForTest("acct")).toMatchObject({
        unread_count: 9,
        debounce_due_at: nextMs + 400,
      });

      refresh = () => Promise.resolve(10);
      await instance.runAlarmCycle(nextMs + 400);
      expect(instance.getAccountForTest("acct")).toMatchObject({
        unread_count: 10,
        debounce_due_at: null,
        refresh_retry_count: 0,
      });
      expect(await state.storage.getAlarm()).toBeNull();
    });
  });

  it("backs off and caps failed webhook refreshes, and clears them when push is turned off", async () => {
    const nowMs = Date.now() + 86_400_000;
    await withAccount({ lastHistoryId: "5" }, nowMs / 1000, async (instance, state) => {
      instance.setProviderHooksForTest({
        refreshUnreadCount: () => Promise.reject(new Error("persistent_provider_500")),
      });
      await instance.processGmailWebhook("acct", "6", nowMs);

      let cursorMs = nowMs + 400;
      const expectedDelays = [
        900_000,
        1_800_000,
        3_600_000,
        7_200_000,
        14_400_000,
        28_800_000,
      ];
      for (const delay of expectedDelays) {
        await instance.runAlarmCycle(cursorMs);
        expect(instance.getAccountForTest("acct")?.debounce_due_at).toBe(cursorMs + delay);
        cursorMs += delay;
      }

      // After the 6th retry fails, stop waking the DO until cron or a new webhook arrives
      await instance.runAlarmCycle(cursorMs);
      expect(instance.getAccountForTest("acct")).toMatchObject({
        debounce_due_at: null,
        refresh_retry_count: 0,
      });
      expect(await state.storage.getAlarm()).toBeNull();

      // Overlapping runAlarmCycle calls re-check debounce_due_at inside serializeAccountOp
      let refreshCalls = 0;
      let releaseRefresh!: () => void;
      const refreshGate = new Promise<void>((resolve) => {
        releaseRefresh = resolve;
      });
      instance.setProviderHooksForTest({
        refreshUnreadCount: async () => {
          refreshCalls += 1;
          await refreshGate;
          return 4;
        },
      });
      await instance.scheduleWebhookDebounce("acct", 400, cursorMs);
      const firstCycle = instance.runAlarmCycle(cursorMs + 400);
      const overlappingCycle = instance.runAlarmCycle(cursorMs + 450);
      releaseRefresh();
      await Promise.all([firstCycle, overlappingCycle]);
      expect(refreshCalls).toBe(1);
      expect(instance.getAccountForTest("acct")).toMatchObject({
        unread_count: 4,
        debounce_due_at: null,
        refresh_retry_count: 0,
      });

      // Turning push off clears any pending retry count/due time and ignores new debounces while paused
      instance.setProviderHooksForTest({
        refreshUnreadCount: () => Promise.reject(new Error("persistent_provider_500")),
      });
      await instance.scheduleWebhookDebounce("acct", 400, cursorMs + 500);
      await instance.runAlarmCycle(cursorMs + 900);
      expect(instance.getAccountForTest("acct")).toMatchObject({
        debounce_due_at: cursorMs + 900 + 900_000,
        refresh_retry_count: 1,
      });
      await instance.clearBarkConfig("dev-pause", Math.floor((cursorMs + 900) / 1000));
      expect(instance.getAccountForTest("acct")).toMatchObject({
        debounce_due_at: null,
        refresh_retry_count: 0,
      });

      await instance.scheduleWebhookDebounce("acct", 400, cursorMs + 1000);
      expect(instance.getAccountForTest("acct")?.debounce_due_at).toBeNull();
    });
  });

  it("does not regress last_history_id when a higher Gmail webhook finishes during scheduling", async () => {
    const nowMs = Date.now() + 86_400_000;
    await withAccount({ lastHistoryId: "5" }, nowMs / 1000, async (instance) => {
      const original = instance.scheduleWebhookDebounce.bind(instance);
      let injected = false;
      vi.spyOn(instance, "scheduleWebhookDebounce").mockImplementation(
        async (accountId, delayMs, tsMs, deviceId) => {
          await original(accountId, delayMs, tsMs, deviceId);
          if (!injected) {
            injected = true;
            await instance.processGmailWebhook(accountId, "10", (tsMs ?? nowMs) + 1, deviceId);
          }
        },
      );

      await instance.processGmailWebhook("acct", "6", nowMs);
      expect(instance.getAccountForTest("acct")?.last_history_id).toBe("10");
    });
  });

  it("enqueues Graph lifecycle events locally and preserves subscriptionRemoved across an in-flight renewal", async () => {
    const nowSec = Math.floor(Date.now() / 1000) + 86_400;
    const account = {
      provider: "graph",
      subscriptionId: "sub-1",
      watchExpiresAt: nowSec + 4 * 86_400,
    } as const;
    await withAccount(account, nowSec, async (instance, state) => {
      // Mismatched subscriptionId is a no-op
      await instance.enqueueGraphLifecycle("acct", "missed", "sub-other", nowSec);
      expect(instance.getAccountForTest("acct")?.debounce_due_at).toBeNull();

      // missed schedules debounce without calling provider APIs
      await instance.enqueueGraphLifecycle("acct", "missed", "sub-1", nowSec);
      expect(instance.getAccountForTest("acct")?.debounce_due_at).toBe(nowSec * 1000 + 400);

      // reauthorizationRequired marks watch ended while preserving subscription_id
      await instance.enqueueGraphLifecycle("acct", "reauthorizationRequired", "sub-1", nowSec);
      expect(instance.getAccountForTest("acct")).toMatchObject({
        subscription_id: "sub-1",
        watch_expires_at: nowSec,
        renewal_retry_after: null,
      });
      expect(await state.storage.getAlarm()).toBe(nowSec * 1000);

      // A concurrent subscriptionRemoved during an in-flight PATCH renewal is not overwritten
      instance.setProviderHooksForTest({
        renewAccountWatch: async () => {
          await instance.enqueueGraphLifecycle("acct", "subscriptionRemoved", "sub-1", nowSec);
          return { watchExpiresAt: nowSec + 3 * 86_400 };
        },
      });
      const renewed = await instance.renewIfDue(nowSec);
      expect(renewed).toBe(0);
      expect(instance.getAccountForTest("acct")).toMatchObject({
        subscription_id: null,
        lookup_key: "",
        client_state_hash: null,
        watch_expires_at: nowSec,
      });
    });
  });

  it("migrates a pre-existing DO accounts table missing refresh_retry_count", async () => {
    const nowSec = Math.floor(Date.now() / 1000) + 86_400;
    await withAccount({ lastHistoryId: "5" }, nowSec, (instance, state) => {
      state.storage.sql.exec("ALTER TABLE accounts DROP COLUMN refresh_retry_count");
      const beforeCols = state.storage.sql
        .exec<{ name: string }>("PRAGMA table_info(accounts)")
        .toArray();
      expect(beforeCols.some((c) => c.name === "refresh_retry_count")).toBe(false);

      (instance as unknown as { ensureSchema: () => void }).ensureSchema();

      const afterCols = state.storage.sql
        .exec<{ name: string }>("PRAGMA table_info(accounts)")
        .toArray();
      expect(afterCols.some((c) => c.name === "refresh_retry_count")).toBe(true);
      expect(instance.getAccountForTest("acct")?.refresh_retry_count).toBe(0);
      return Promise.resolve();
    });
  });

  it("retries a failed Graph reauthorization after 15 minutes, long before the renewal is due", async () => {
    const nowSec = Math.floor(Date.now() / 1000) + 86_400;
    const account = {
      provider: "graph",
      subscriptionId: "sub-1",
      watchExpiresAt: nowSec + 4 * 86_400,
    } as const;
    await withAccount(account, nowSec, async (instance, state) => {
      let renewals = 0;
      instance.setProviderHooksForTest({
        renewAccountWatch: () => {
          renewals += 1;
          return renewals < 3
            ? Promise.reject(new Error("transient_provider_500"))
            : Promise.resolve({ watchExpiresAt: nowSec + 5 * 86_400 });
        },
      });
      await instance.handleGraphLifecycle("acct", "reauthorizationRequired", "sub-1", nowSec);
      expect(await state.storage.getAlarm()).toBe((nowSec + 900) * 1000);

      await instance.runAlarmCycle((nowSec + 899) * 1000);
      expect(renewals).toBe(1);
      await instance.runAlarmCycle((nowSec + 900) * 1000);
      expect(renewals).toBe(2);
      expect(await state.storage.getAlarm()).toBe((nowSec + 1800) * 1000);
      await instance.runAlarmCycle((nowSec + 1800) * 1000);
      expect(renewals).toBe(3);
      expect(instance.getAccountForTest("acct")).toMatchObject({
        watch_expires_at: nowSec + 5 * 86_400,
        renewal_retry_after: null,
      });
      expect(await state.storage.getAlarm()).toBe((nowSec + 4 * 86_400) * 1000);
    });
  });

  it("still renews on time when a reauthorization fails shortly before the renewal is due", async () => {
    const nowSec = Math.floor(Date.now() / 1000) + 86_400;
    const dueSec = nowSec + 60;
    const account = {
      provider: "graph",
      subscriptionId: "sub-1",
      watchExpiresAt: dueSec + 86_400,
    } as const;
    await withAccount(account, nowSec, async (instance, state) => {
      let renewals = 0;
      instance.setProviderHooksForTest({
        renewAccountWatch: () => {
          renewals += 1;
          return Promise.reject(new Error("transient_provider_500"));
        },
      });
      await instance.handleGraphLifecycle("acct", "reauthorizationRequired", "sub-1", nowSec);
      expect(await state.storage.getAlarm()).toBe(dueSec * 1000);

      await instance.runAlarmCycle(dueSec * 1000);
      expect(renewals).toBe(2);
      // The renewal time has passed, so only the retry counts from here on.
      expect(await state.storage.getAlarm()).toBe((dueSec + 900) * 1000);
      await instance.runAlarmCycle((dueSec + 899) * 1000);
      expect(renewals).toBe(2);
    });
  });
});

describe("failed push setup", () => {
  const ADDRESS = "private.person@example.com";
  const ACCESS_TOKEN = "at-very-private-access-token";
  const REFRESH_TOKEN = "rt-very-private-refresh-token";
  const AUTH_CODE = "very-private-auth-code";
  const SUBJECT = "a1b2c3d4-private-subject";
  const VERIFIER = "v".repeat(43);
  const BODY_MARKER = "BODYMARKER";
  const OLD_SUBSCRIPTION = "old-private-subscription";
  const RELAY_HOST = "dev-relay.example.com";
  const SUBSCRIPTIONS = "https://graph.microsoft.com/v1.0/subscriptions";
  const WATCH = "https://gmail.googleapis.com/gmail/v1/users/me/watch";
  const INBOX_LABEL = "https://gmail.googleapis.com/gmail/v1/users/me/labels/INBOX";

  let logs: string[] = [];

  beforeEach(async () => {
    await typedEnv.DB.exec(
      "DELETE FROM device_public_keys; DELETE FROM webhook_routes; DELETE FROM replay_nonces;",
    );
    logs = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => {
      logs.push(line);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  type Answer = () => Response | Promise<Response>;

  /** Providers that accept everything, except for the given answers by URL prefix. */
  function mockProviders(answers: Record<string, Answer>): void {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = getUrl(input);
      for (const [prefix, answer] of Object.entries(answers)) {
        if (url.startsWith(prefix)) {
          return answer();
        }
      }
      const exp = Math.floor(Date.now() / 1000) + 3600;
      if (url === "https://oauth2.googleapis.com/token") {
        return Response.json({
          access_token: ACCESS_TOKEN,
          refresh_token: REFRESH_TOKEN,
          scope: "https://www.googleapis.com/auth/gmail.metadata openid email",
          id_token: makeUnsignedJwt({
            iss: "https://accounts.google.com",
            aud: typedEnv.GOOGLE_WORKER_CLIENT_ID,
            sub: SUBJECT,
            email: ADDRESS,
            email_verified: true,
            exp,
          }),
        });
      }
      if (url.startsWith("https://login.microsoftonline.com/")) {
        return Response.json({
          access_token: ACCESS_TOKEN,
          refresh_token: REFRESH_TOKEN,
          scope: "Mail.ReadBasic offline_access openid profile email",
          id_token: makeUnsignedJwt({
            iss: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
            aud: typedEnv.MICROSOFT_WORKER_CLIENT_ID,
            oid: SUBJECT,
            email: ADDRESS,
            exp,
          }),
        });
      }
      if (url.endsWith("/profile")) {
        return Response.json({ emailAddress: ADDRESS });
      }
      if (url === WATCH) {
        return Response.json({ historyId: "1", expiration: String((exp + 86_400) * 1000) });
      }
      if (url === INBOX_LABEL) {
        return Response.json({ messagesUnread: 1 });
      }
      if (url === SUBSCRIPTIONS) {
        return Response.json({ id: OLD_SUBSCRIPTION }, { status: 201 });
      }
      if (url.startsWith("https://graph.microsoft.com/v1.0/me/")) {
        return Response.json({ unreadItemCount: 1 });
      }
      return new Response(null, { status: 204 });
    });
  }

  /** An error answer that repeats everything private the relay sent or knows. */
  function errorAnswer(status: number, error: Record<string, unknown> = {}): Answer {
    const leak = [
      BODY_MARKER,
      ADDRESS,
      ACCESS_TOKEN,
      REFRESH_TOKEN,
      SUBJECT,
      `https://${RELAY_HOST}/webhooks/graph`,
      typedEnv.GMAIL_PUBSUB_TOPIC,
    ].join(" ");
    const known = typeof error["message"] === "string" ? error["message"] : "";
    return () =>
      Response.json(
        { error: { code: leak, status: leak, ...error, message: `${known} ${leak}` } },
        { status },
      );
  }

  async function enroll(
    provider: "gmail" | "graph",
    device?: Awaited<ReturnType<typeof createSignedDeviceContext>>,
    account?: string,
  ) {
    const signer = device ?? (await createSignedDeviceContext(`dev-${crypto.randomUUID()}`));
    const accountId = account ?? `acct-${signer.deviceId}`;
    const response = await worker.fetch(
      await signer.signRequest(
        "POST",
        "/v1/accounts",
        JSON.stringify({
          accountId,
          provider,
          expectedProviderSubject: SUBJECT,
          authCode: AUTH_CODE,
          codeVerifier: VERIFIER,
          redirectUri:
            provider === "gmail"
              ? typedEnv.ALLOWED_GOOGLE_REDIRECT_URI
              : typedEnv.ALLOWED_MICROSOFT_REDIRECT_URI,
        }),
      ),
      typedEnv,
    );
    return { device: signer, accountId, status: response.status, text: await response.text() };
  }

  function expectNothingPrivate(output: string, accountId: string, deviceId: string): void {
    for (const secret of [
      BODY_MARKER,
      ADDRESS,
      ACCESS_TOKEN,
      REFRESH_TOKEN,
      AUTH_CODE,
      SUBJECT,
      VERIFIER,
      OLD_SUBSCRIPTION,
      RELAY_HOST,
      "/webhooks/",
      "projects/",
      accountId,
      deviceId,
    ]) {
      expect(output).not.toContain(secret);
    }
  }

  /** Each log line without its timestamp, in the exact form it was written. */
  function loggedLines(): unknown[] {
    return logs.map((line) => {
      const { ts, ...rest } = JSON.parse(line) as Record<string, unknown>;
      expect(typeof ts).toBe("string");
      return rest;
    });
  }

  function setupLine(provider: string, step: string, reason: string, providerStatus?: number) {
    return {
      type: "security_audit",
      event: "push_setup_failed",
      outcome: "error",
      provider,
      reason,
      step,
      ...(providerStatus === undefined ? {} : { providerStatus }),
    };
  }

  const cases: [string, "gmail" | "graph", string, string, Answer, string, number?][] = [
    [
      "Microsoft cannot validate the webhook",
      "graph",
      SUBSCRIPTIONS,
      "subscription",
      errorAnswer(400, {
        code: "ValidationError",
        message: "Subscription validation request failed. Must respond with 200 OK.",
      }),
      "webhook_check_failed",
      400,
    ],
    [
      "Microsoft words the failed webhook check differently",
      "graph",
      SUBSCRIPTIONS,
      "subscription",
      errorAnswer(400, {
        code: "ValidationError",
        message: "The request is invalid due to validation error.",
      }),
      "webhook_check_failed",
      400,
    ],
    [
      "Microsoft uses its older code for the failed webhook check",
      "graph",
      SUBSCRIPTIONS,
      "subscription",
      errorAnswer(400, {
        code: "InvalidRequest",
        message: "Subscription validation request failed.",
      }),
      "webhook_check_failed",
      400,
    ],
    ["the subscription exists", "graph", SUBSCRIPTIONS, "subscription", errorAnswer(409), "already_exists", 409],
    ["Microsoft refuses the token", "graph", SUBSCRIPTIONS, "subscription", errorAnswer(401), "unauthorized", 401],
    ["Microsoft limits requests", "graph", SUBSCRIPTIONS, "subscription", errorAnswer(429), "rate_limited", 429],
    ["Microsoft is down", "graph", SUBSCRIPTIONS, "subscription", errorAnswer(503), "provider_error", 503],
    [
      "Microsoft answers without JSON",
      "graph",
      SUBSCRIPTIONS,
      "subscription",
      () => new Response(`${BODY_MARKER} ${ADDRESS}`, { status: 201 }),
      "invalid_response",
      201,
    ],
    [
      "Microsoft answers with an unusable ID",
      "graph",
      SUBSCRIPTIONS,
      "subscription",
      () => Response.json({ id: `${BODY_MARKER} ${ADDRESS}` }, { status: 201 }),
      "invalid_response",
      201,
    ],
    [
      "Microsoft is unreachable",
      "graph",
      SUBSCRIPTIONS,
      "subscription",
      () => {
        throw new Error(`Network connection lost. ${BODY_MARKER} https://${RELAY_HOST}`);
      },
      "no_answer",
    ],
    [
      "the runtime itself reports a refused connection",
      "graph",
      SUBSCRIPTIONS,
      "subscription",
      () => realFetch("http://127.0.0.1:1/"),
      "no_answer",
    ],
    [
      "Microsoft answers with a redirect",
      "graph",
      SUBSCRIPTIONS,
      "subscription",
      () =>
        new Response(null, { status: 302, headers: { Location: `https://${RELAY_HOST}/` } }),
      "unexpected",
    ],
    [
      "the Outlook unread count fails",
      "graph",
      "https://graph.microsoft.com/v1.0/me/",
      "unread_count",
      errorAnswer(403),
      "forbidden",
      403,
    ],
    [
      "Google cannot publish to the topic",
      "gmail",
      WATCH,
      "watch",
      errorAnswer(403, { message: "Error sending test message to Cloud PubSub" }),
      "topic_check_failed",
      403,
    ],
    [
      "the Gmail API is switched off",
      "gmail",
      WATCH,
      "watch",
      errorAnswer(403, { errors: [{ reason: "accessNotConfigured" }] }),
      "api_disabled",
      403,
    ],
    [
      "the Gmail API is switched off, in Google's newer error format",
      "gmail",
      WATCH,
      "watch",
      errorAnswer(403, { details: [{ reason: "SERVICE_DISABLED" }] }),
      "api_disabled",
      403,
    ],
    [
      "the topic belongs to another project",
      "gmail",
      WATCH,
      "watch",
      errorAnswer(400, { message: "Invalid topicName does not match the project" }),
      "topic_check_failed",
      400,
    ],
    [
      "Google limits requests with a 403",
      "gmail",
      WATCH,
      "watch",
      errorAnswer(403, { errors: [{ reason: "userRateLimitExceeded" }] }),
      "rate_limited",
      403,
    ],
    [
      "Google's error is not JSON",
      "gmail",
      WATCH,
      "watch",
      () => new Response(`<html>${BODY_MARKER} ${ADDRESS}</html>`, { status: 404 }),
      "rejected",
      404,
    ],
    [
      "the Gmail unread count has no number",
      "gmail",
      INBOX_LABEL,
      "unread_count",
      () => Response.json({ messagesUnread: BODY_MARKER }),
      "invalid_response",
      200,
    ],
  ];

  it.each(cases)(
    "logs one line and tells the app when %s",
    async (_name, provider, url, step, answer, reason, providerStatus) => {
      mockProviders({ [url]: answer });
      const result = await enroll(provider);

      expect(result.status).toBe(502);
      expect(JSON.parse(result.text)).toEqual({ error: "provider_setup_failed", step, reason });
      expect(loggedLines()).toEqual([setupLine(provider, step, reason, providerStatus)]);
      expectNothingPrivate(logs.join("\n") + result.text, result.accountId, result.device.deviceId);
    },
  );

  it.each([
    [INBOX_LABEL, WATCH],
    [WATCH, INBOX_LABEL],
  ] as const)("logs both failures and tells the app about the watch when %s fails first", async (first, second) => {
    const statuses = { [WATCH]: 403, [INBOX_LABEL]: 500 };
    mockProviders({
      [first]: errorAnswer(statuses[first]),
      [second]: async () => {
        await new Promise((resolve) => setTimeout(resolve, 20));
        return errorAnswer(statuses[second])();
      },
    });
    const result = await enroll("gmail");

    expect(JSON.parse(result.text)).toEqual({
      error: "provider_setup_failed",
      step: "watch",
      reason: "forbidden",
    });
    const lines = [
      setupLine("gmail", "watch", "forbidden", 403),
      setupLine("gmail", "unread_count", "provider_error", 500),
    ];
    expect(loggedLines()).toEqual(first === WATCH ? lines : lines.reverse());
  });

  it("removes the subscription of the sign-in that loses a race for one mailbox", async () => {
    const deleted: string[] = [];
    let created = 0;
    let bothCreated = (): void => undefined;
    const reached = new Promise<void>((resolve) => {
      bothCreated = resolve;
    });
    mockProviders({
      [`${SUBSCRIPTIONS}/`]: () => {
        deleted.push(getUrl(vi.mocked(globalThis.fetch).mock.lastCall?.[0] ?? ""));
        return errorAnswer(403)();
      },
      [SUBSCRIPTIONS]: async () => {
        created += 1;
        const id = `subscription-${String(created)}`;
        if (created === 2) {
          bothCreated();
        }
        await reached;
        return Response.json({ id }, { status: 201 });
      },
    });
    const device = await createSignedDeviceContext(`dev-${crypto.randomUUID()}`);
    const results = await Promise.all([
      enroll("graph", device, "acct-one"),
      enroll("graph", device, "acct-two"),
    ]);

    expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
    const kept = await typedEnv.DB.prepare("SELECT lookup_key FROM webhook_routes").first<{
      lookup_key: string;
    }>();
    const lost = kept?.lookup_key === "subscription-1" ? "subscription-2" : "subscription-1";
    expect(deleted).toEqual([`${SUBSCRIPTIONS}/${lost}`]);
    expect(loggedLines()).toMatchObject([
      { event: "provider_cleanup_failed", step: "subscription_delete", reason: "forbidden" },
    ]);
  });

  it("removes the new subscription of a device that was retired meanwhile", async () => {
    const deviceId = `dev-${crypto.randomUUID()}`;
    const deleted: string[] = [];
    let reachedInbox = (): void => undefined;
    const reached = new Promise<void>((resolve) => {
      reachedInbox = resolve;
    });
    let release = (): void => undefined;
    const released = new Promise<void>((resolve) => {
      release = resolve;
    });
    mockProviders({
      [`${SUBSCRIPTIONS}/`]: () => {
        deleted.push(getUrl(vi.mocked(globalThis.fetch).mock.lastCall?.[0] ?? ""));
        return new Response(null, { status: 204 });
      },
      "https://graph.microsoft.com/v1.0/me/": async () => {
        reachedInbox();
        await released;
        return Response.json({ unreadItemCount: 1 });
      },
    });
    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(deviceId));
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      const pending = instance.registerAccount({
        deviceId,
        accountId: "acct",
        provider: "graph",
        expectedProviderSubject: SUBJECT,
        authCode: AUTH_CODE,
        codeVerifier: VERIFIER,
        redirectUri: typedEnv.ALLOWED_MICROSOFT_REDIRECT_URI ?? "",
      });
      await reached;
      await instance.teardownDevice(deviceId);
      release();
      expect(await pending).toEqual({ ok: false, status: 401, error: "unknown_device" });
    });
    expect(deleted).toEqual([`${SUBSCRIPTIONS}/${OLD_SUBSCRIPTION}`]);
  });

  it.each([
    ["gmail", "GMAIL_PUBSUB_TOPIC", "watch", "not_configured"],
    ["graph", "WORKER_BASE_URL", "subscription", "not_configured"],
    ["gmail", "WEBHOOK_LOOKUP_HMAC_KEY", "lookup_key", "unexpected"],
  ] as const)("reports a %s setup without %s", async (provider, name, step, reason) => {
    mockProviders({});
    const deviceId = `dev-${crypto.randomUUID()}`;
    const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(deviceId));
    await runInDurableObject(stub, async (instance: UserRelayDO) => {
      const target = instance as unknown as { env: Env };
      const original = target.env;
      target.env = { ...original, [name]: "" };
      try {
        const result = await instance.registerAccount({
          deviceId,
          accountId: "acct",
          provider,
          expectedProviderSubject: SUBJECT,
          authCode: AUTH_CODE,
          codeVerifier: VERIFIER,
          redirectUri:
            (provider === "gmail"
              ? typedEnv.ALLOWED_GOOGLE_REDIRECT_URI
              : typedEnv.ALLOWED_MICROSOFT_REDIRECT_URI) ?? "",
        });
        expect(result).toMatchObject({ status: 502, step, reason });
      } finally {
        target.env = original;
      }
    });
    expect(loggedLines()).toEqual([setupLine(provider, step, reason)]);
  });

  it.each([
    ["gmail", "https://oauth2.googleapis.com/token", 401, "google_token_exchange_failed"],
    ["graph", "https://login.microsoftonline.com/", 401, "microsoft_token_exchange_failed"],
  ] as const)("logs why the %s sign-in failed and answers as before", async (provider, url, status, code) => {
    mockProviders({ [url]: errorAnswer(status) });
    const refused = await enroll(provider);
    expect([refused.status, JSON.parse(refused.text)]).toEqual([400, { error: code }]);

    vi.mocked(globalThis.fetch).mockRestore();
    mockProviders({ [url]: () => Response.json({ error: "invalid_grant" }, { status: 400 }) });
    const expired = await enroll(provider);
    expect([expired.status, JSON.parse(expired.text)]).toEqual([400, { error: "invalid_grant" }]);

    vi.mocked(globalThis.fetch).mockRestore();
    mockProviders({ [url]: () => {
        throw new Error(`Network connection lost. ${BODY_MARKER} ${AUTH_CODE}`);
      } });
    const offline = await enroll(provider);
    vi.mocked(globalThis.fetch).mockRestore();
    mockProviders({ [url]: () => new Response(`<html>${BODY_MARKER} ${ADDRESS}</html>`) });
    const garbled = await enroll(provider);
    expect([offline.status, JSON.parse(offline.text)]).toEqual([
      502,
      { error: "oauth_exchange_error", step: "sign_in", reason: "no_answer" },
    ]);

    expect(loggedLines()).toEqual([
      setupLine(provider, "sign_in", code, status),
      setupLine(provider, "sign_in", "invalid_grant", 400),
      setupLine(provider, "sign_in", "no_answer"),
      setupLine(provider, "sign_in", "invalid_response", 200),
    ]);
    expect([garbled.status, JSON.parse(garbled.text)]).toEqual([
      502,
      { error: "oauth_exchange_error", step: "sign_in", reason: "invalid_response" },
    ]);
    for (const { accountId, device, text } of [refused, expired, offline, garbled]) {
      expectNothingPrivate(logs.join("\n") + text, accountId, device.deviceId);
    }
  });

  it("names a switched-off Gmail API, which fails the first Gmail call", async () => {
    mockProviders({
      "https://gmail.googleapis.com/": errorAnswer(403, {
        errors: [{ reason: "accessNotConfigured" }],
        details: [{ reason: "SERVICE_DISABLED" }],
      }),
    });
    const result = await enroll("gmail");

    expect(result.status).toBe(502);
    expect(JSON.parse(result.text)).toEqual({
      error: "gmail_profile_fetch_failed",
      step: "sign_in",
      reason: "api_disabled",
    });
    expect(loggedLines()).toEqual([setupLine("gmail", "sign_in", "api_disabled", 403)]);
    expectNothingPrivate(logs.join("\n") + result.text, result.accountId, result.device.deviceId);
  });

  it("removes the new subscription when only the unread count fails", async () => {
    const deleted: string[] = [];
    mockProviders({
      "https://graph.microsoft.com/v1.0/me/": errorAnswer(503),
      [`${SUBSCRIPTIONS}/`]: () => {
        deleted.push(getUrl(vi.mocked(globalThis.fetch).mock.lastCall?.[0] ?? ""));
        return new Response(null, { status: 204 });
      },
    });
    const result = await enroll("graph");

    expect(JSON.parse(result.text)).toMatchObject({
      step: "unread_count",
      reason: "provider_error",
    });
    expect(deleted).toEqual([`${SUBSCRIPTIONS}/${OLD_SUBSCRIPTION}`]);
    expect(loggedLines()).toEqual([setupLine("graph", "unread_count", "provider_error", 503)]);
  });

  it("logs a failed removal of the old subscription and still enrolls", async () => {
    mockProviders({});
    const first = await enroll("graph");
    expect(first.status).toBe(200);
    expect(logs).toEqual([]);

    vi.mocked(globalThis.fetch).mockRestore();
    mockProviders({ [`${SUBSCRIPTIONS}/`]: errorAnswer(403) });
    const second = await enroll("graph", first.device);

    expect(second.status).toBe(200);
    expect(loggedLines()).toEqual([
      {
        type: "security_audit",
        event: "provider_cleanup_failed",
        outcome: "error",
        provider: "graph",
        reason: "forbidden",
        step: "subscription_delete",
        providerStatus: 403,
      },
    ]);
    expectNothingPrivate(logs.join("\n"), second.accountId, second.device.deviceId);
  });

  describe("when an Outlook account is enrolled again", () => {
    /** Enrolls, then enrolls again with these answers to the attempts to create a subscription. */
    async function enrollAgain(
      answers: Answer[],
      deleteAnswer: Answer = () => new Response(null, { status: 204 }),
    ) {
      mockProviders({});
      const first = await enroll("graph");
      expect(first.status).toBe(200);
      const { deviceId } = first.device;
      const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(deviceId));
      await runInDurableObject(stub, async (instance: UserRelayDO) => {
        instance.setPushClientForTest({
          sendBadgePush: () => Promise.resolve({ status: "ok" }),
        });
        await configureBark(instance, deviceId);
      });
      logs.length = 0;
      vi.mocked(globalThis.fetch).mockRestore();

      const requests: string[] = [];
      mockProviders({
        [SUBSCRIPTIONS]: () => {
          const [input, init] = vi.mocked(globalThis.fetch).mock.lastCall ?? [""];
          const id = getUrl(input).slice(SUBSCRIPTIONS.length + 1);
          requests.push(`${init?.method ?? "GET"} ${id}`.trim());
          if (init?.method === "POST") {
            return (answers.shift() ?? errorAnswer(500))();
          }
          return init?.method === "DELETE"
            ? deleteAnswer()
            : new Response(null, { status: 404 });
        },
      });
      const second = await enroll("graph", first.device);
      return { ...second, stub, requests };
    }
    const created: Answer = () => Response.json({ id: "new-subscription" }, { status: 201 });

    it("keeps the old subscription when the new one cannot be created", async () => {
      const { status, stub, accountId, requests } = await enrollAgain([errorAnswer(502)]);
      expect(status).toBe(502);
      expect(requests).toEqual(["POST"]);
      await runInDurableObject(stub, (instance: UserRelayDO) => {
        const account = instance.getAccountForTest(accountId);
        expect(account?.subscription_id).toBe(OLD_SUBSCRIPTION);
        expect(account?.watch_expires_at).toBeGreaterThan(Date.now() / 1000 + 86_400);
      });
    });

    it("deletes the old subscription once the new one is stored", async () => {
      const { status, stub, accountId, requests } = await enrollAgain([created]);
      expect(status).toBe(200);
      expect(requests).toEqual(["POST", `DELETE ${OLD_SUBSCRIPTION}`]);
      await runInDurableObject(stub, (instance: UserRelayDO) => {
        expect(instance.getAccountForTest(accountId)?.subscription_id).toBe("new-subscription");
      });
    });

    it("deletes the old subscription first when Microsoft refuses a second one", async () => {
      const { status, requests } = await enrollAgain([errorAnswer(409), created]);
      expect(status).toBe(200);
      expect(requests).toEqual(["POST", `DELETE ${OLD_SUBSCRIPTION}`, "POST"]);
      expect(logs).toEqual([]);
    });

    it("keeps the old subscription and skips retry when 409 cleanup delete fails", async () => {
      const { status, stub, accountId, requests } = await enrollAgain(
        [errorAnswer(409)],
        errorAnswer(403),
      );
      expect(status).toBe(502);
      expect(requests).toEqual(["POST", `DELETE ${OLD_SUBSCRIPTION}`]);
      await runInDurableObject(stub, (instance: UserRelayDO) => {
        const account = instance.getAccountForTest(accountId);
        expect(account?.subscription_id).toBe(OLD_SUBSCRIPTION);
        expect(account?.lookup_key).toBe(OLD_SUBSCRIPTION);
        expect(account?.watch_expires_at).toBeGreaterThan(Date.now() / 1000 + 86_400);
      });
      expect(loggedLines()).toEqual([
        {
          type: "security_audit",
          event: "provider_cleanup_failed",
          outcome: "error",
          provider: "graph",
          step: "subscription_delete",
          reason: "forbidden",
          providerStatus: 403,
        },
        setupLine("graph", "subscription", "already_exists", 409),
      ]);
    });

    it("still deletes the old subscription when syncing the new route to D1 fails", async () => {
      mockProviders({});
      const first = await enroll("graph");
      expect(first.status).toBe(200);
      const { deviceId } = first.device;
      const stub = typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(deviceId));
      await runInDurableObject(stub, async (instance: UserRelayDO) => {
        instance.setPushClientForTest({
          sendBadgePush: () => Promise.resolve({ status: "ok" }),
        });
        await configureBark(instance, deviceId);
      });
      logs.length = 0;
      vi.mocked(globalThis.fetch).mockRestore();

      const requests: string[] = [];
      mockProviders({
        [SUBSCRIPTIONS]: () => {
          const [input, init] = vi.mocked(globalThis.fetch).mock.lastCall ?? [""];
          const id = getUrl(input).slice(SUBSCRIPTIONS.length + 1);
          requests.push(`${init?.method ?? "GET"} ${id}`.trim());
          if (init?.method === "POST") {
            return created();
          }
          return new Response(null, { status: init?.method === "DELETE" ? 204 : 404 });
        },
      });
      await runInDurableObject(stub, (instance: UserRelayDO) => {
        vi.spyOn(
          instance as unknown as { upsertD1Route: () => Promise<void> },
          "upsertD1Route",
        ).mockRejectedValueOnce(new Error("d1_unavailable"));
      });

      const second = await enroll("graph", first.device);
      expect(second.status).toBe(200);
      expect(requests).toEqual(["POST", `DELETE ${OLD_SUBSCRIPTION}`]);
      await runInDurableObject(stub, (instance: UserRelayDO) => {
        expect(instance.getAccountForTest(second.accountId)?.subscription_id).toBe(
          "new-subscription",
        );
      });
      expect(loggedLines()).toEqual([
        expect.objectContaining({
          event: "route_sync_failed",
          outcome: "error",
          reason: "d1_unavailable",
        }),
      ]);
    });

    it("keeps the refresh of a notification that arrives while the old subscription is deleted", async () => {
      mockProviders({});
      const first = await enroll("graph");
      expect(first.status).toBe(200);
      const { accountId, device } = first;
      // The fetch mock runs inside the Durable Object, which cannot use a stub made by the test.
      const getStub = () =>
        typedEnv.USER_RELAY_DO.get(typedEnv.USER_RELAY_DO.idFromName(device.deviceId));
      vi.mocked(globalThis.fetch).mockRestore();

      // Far enough away that the alarm cannot run during the test.
      const notifiedAt = Date.now();
      const dueAt = notifiedAt + 60_000;
      let unread = 1;
      const answers: Answer[] = [errorAnswer(409), created];
      mockProviders({
        [`${SUBSCRIPTIONS}/`]: async () => {
          unread = 2;
          await getStub().scheduleWebhookDebounce(accountId, 60_000, notifiedAt);
          return new Response(null, { status: 204 });
        },
        [SUBSCRIPTIONS]: () => (answers.shift() ?? errorAnswer(500))(),
        "https://graph.microsoft.com/v1.0/me/": () => Response.json({ unreadItemCount: unread }),
      });
      const second = await enroll("graph", device);
      expect(second.status).toBe(200);

      await runInDurableObject(getStub(), async (instance: UserRelayDO, state) => {
        expect(instance.getAccountForTest(accountId)).toMatchObject({
          subscription_id: "new-subscription",
          unread_count: 1,
          debounce_due_at: dueAt,
        });
        expect(await state.storage.getAlarm()).toBe(dueAt);

        await instance.runAlarmCycle(dueAt);
        expect(instance.getAccountForTest(accountId)).toMatchObject({
          unread_count: 2,
          debounce_due_at: null,
        });
      });
    });

    it("forgets the deleted subscription when no new one can be created", async () => {
      const { status, stub, accountId, requests } = await enrollAgain([
        errorAnswer(409),
        errorAnswer(502),
        errorAnswer(502),
      ]);
      expect(status).toBe(502);
      await runInDurableObject(stub, async (instance: UserRelayDO) => {
        if (instance.getAccountForTest(accountId)?.renewal_retry_after === null) {
          await instance.runAlarmCycle(Date.now());
        }
        expect(instance.getAccountForTest(accountId)).toMatchObject({
          status: "active",
          subscription_id: null,
          lookup_key: "",
          client_state_hash: null,
          renewal_retry_after: expect.any(Number) as number,
        });
      });
      expect(requests).toEqual(["POST", `DELETE ${OLD_SUBSCRIPTION}`, "POST", "POST"]);
      const route = await typedEnv.DB.prepare(
        "SELECT lookup_key, client_state_hash FROM webhook_routes WHERE account_id = ?",
      )
        .bind(accountId)
        .first();
      expect(route).toEqual({ lookup_key: "", client_state_hash: null });
    });

    it("starts a new watch by itself when the old subscription is gone without a new one", async () => {
      const { status, stub, accountId, requests } = await enrollAgain([
        errorAnswer(409),
        errorAnswer(502),
        created,
      ]);
      expect(status).toBe(502);
      expect(requests.slice(0, 3)).toEqual(["POST", `DELETE ${OLD_SUBSCRIPTION}`, "POST"]);
      expect(loggedLines()).toEqual([setupLine("graph", "subscription", "provider_error", 502)]);
      await runInDurableObject(stub, async (instance: UserRelayDO, state: DurableObjectState) => {
        if (instance.getAccountForTest(accountId)?.subscription_id === null) {
          const alarm = await state.storage.getAlarm();
          expect(alarm).not.toBeNull();
          expect(alarm).toBeLessThanOrEqual(Date.now());
          await instance.runAlarmCycle(Date.now());
        }
        expect(instance.getAccountForTest(accountId)?.subscription_id).toBe("new-subscription");
      });
      const route = await typedEnv.DB.prepare(
        "SELECT lookup_key, status FROM webhook_routes WHERE account_id = ?",
      )
        .bind(accountId)
        .first();
      expect(route).toEqual({ lookup_key: "new-subscription", status: "active" });
    });
  });
});
