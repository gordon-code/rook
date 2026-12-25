import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { verifySignedDeviceRequest } from "../src/auth/deviceAuth";
import { handleChallenge, handleRegister } from "../src/auth/deviceRegister";
import { base64UrlEncode, computeEnrollProofHmac, sha256Hex } from "../src/crypto";
import worker from "../src/index";
import type { Env } from "../src/types";

const typedEnv = env as unknown as Env;
const encoder = new TextEncoder();
const REGISTER_URL = "https://relay.example.com/v1/devices/register";
const CHALLENGE_URL = "https://relay.example.com/v1/devices/challenge";

async function generateDeviceSigningKey() {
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
  return {
    privateKey: keyPair.privateKey,
    publicJwk: {
      crv: fullJwk.crv,
      kty: fullJwk.kty,
      x: fullJwk.x,
      y: fullJwk.y,
    },
  };
}

type DeviceKey = Awaited<ReturnType<typeof generateDeviceSigningKey>>;

async function newChallenge(testEnv: Env = typedEnv): Promise<string> {
  const response = await handleChallenge(testEnv);
  expect(response.status).toBe(200);
  return (await response.json<{ challenge: string }>()).challenge;
}

async function registrationBody(
  challenge: string,
  deviceKey: DeviceKey,
  options: { secret?: string; signingKey?: CryptoKey } = {},
): Promise<Record<string, unknown>> {
  const canonicalJwk = JSON.stringify(deviceKey.publicJwk);
  const proof = await computeEnrollProofHmac(
    options.secret ?? typedEnv.ENROLL_SECRET ?? "",
    challenge,
    canonicalJwk,
  );
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    options.signingKey ?? deviceKey.privateKey,
    encoder.encode(`REGISTER\n/v1/devices/register\n${challenge}\n${canonicalJwk}`),
  );
  return {
    challenge,
    device_public_key_jwk: deviceKey.publicJwk,
    enroll_proof: base64UrlEncode(proof),
    key_pop_signature: base64UrlEncode(new Uint8Array(signature)),
  };
}

function registerRequest(body: unknown): Request {
  return new Request(REGISTER_URL, { method: "POST", body: JSON.stringify(body) });
}

async function register(deviceKey: DeviceKey, testEnv: Env = typedEnv): Promise<Response> {
  const challenge = await newChallenge(testEnv);
  return handleRegister(registerRequest(await registrationBody(challenge, deviceKey)), testEnv);
}

async function enrolledDevice(): Promise<{ deviceId: string; deviceKey: DeviceKey }> {
  const deviceKey = await generateDeviceSigningKey();
  const response = await register(deviceKey);
  expect(response.status).toBe(201);
  const { device_id: deviceId } = await response.json<{ device_id: string }>();
  return { deviceId, deviceKey };
}

async function signDeviceRequest(params: {
  method: string;
  url: string;
  body: string;
  deviceId: string;
  privateKey: CryptoKey;
  timestamp: number;
  nonce: string;
}) {
  const parsed = new URL(params.url);
  const bodyDigest = await sha256Hex(params.body);
  const canonical = [
    params.method.toUpperCase(),
    parsed.pathname,
    params.deviceId,
    bodyDigest,
    String(params.timestamp),
    params.nonce,
  ].join("\n");

  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    params.privateKey,
    encoder.encode(canonical),
  );

  return new Request(params.url, {
    method: params.method,
    body: params.method === "GET" ? undefined : params.body,
    headers: {
      "Content-Type": "application/json",
      "X-Device-Id": params.deviceId,
      "X-Timestamp": String(params.timestamp),
      "X-Nonce": params.nonce,
      "X-Signature": base64UrlEncode(new Uint8Array(sigBuf)),
    },
  });
}

function statusRequest(deviceId: string, privateKey: CryptoKey, timestamp: number) {
  return signDeviceRequest({
    method: "GET",
    url: "https://relay.example.com/v1/accounts/status",
    body: "",
    deviceId,
    privateKey,
    timestamp,
    nonce: crypto.randomUUID(),
  });
}

beforeEach(async () => {
  await typedEnv.DB.exec(
    "DELETE FROM device_public_keys; DELETE FROM attest_challenges; DELETE FROM replay_nonces;",
  );
});

describe("ENROLL_SECRET + P-256 proof-of-possession enrollment", () => {
  it("enrolls through the HTTP routes and rejects a replayed challenge and a duplicate key", async () => {
    const challengeResponse = await worker.fetch(
      new Request(CHALLENGE_URL, { headers: { "CF-Connecting-IP": "203.0.113.10" } }),
      typedEnv,
    );
    expect(challengeResponse.status).toBe(200);
    const { challenge, expiresAt } = await challengeResponse.json<{
      challenge: string;
      expiresAt: number;
    }>();
    expect(expiresAt).toBeGreaterThan(Math.floor(Date.now() / 1000));

    const deviceKey = await generateDeviceSigningKey();
    const body = await registrationBody(challenge, deviceKey);
    const response = await worker.fetch(registerRequest(body), typedEnv);
    expect(response.status).toBe(201);
    const { device_id: deviceId } = await response.json<{ device_id: string }>();
    expect(deviceId).toMatch(/^[0-9a-f-]{36}$/);

    const replay = await worker.fetch(registerRequest(body), typedEnv);
    expect(replay.status).toBe(401);
    expect(await replay.json()).toEqual({ error: "invalid_challenge" });

    const duplicate = await register(deviceKey);
    expect(duplicate.status).toBe(409);
    expect(await duplicate.json()).toEqual({ error: "device_already_registered" });
  });

  it("rejects a wrong secret, a foreign signature and malformed fields without enrolling", async () => {
    const deviceKey = await generateDeviceSigningKey();
    const other = await generateDeviceSigningKey();
    const challenge = await newChallenge();
    const valid = await registrationBody(challenge, deviceKey);
    const cases: Array<[number, string, Record<string, unknown>]> = [
      [
        401,
        "invalid_enroll_proof",
        await registrationBody(challenge, deviceKey, { secret: "w".repeat(40) }),
      ],
      [
        401,
        "invalid_key_pop_signature",
        await registrationBody(challenge, deviceKey, { signingKey: other.privateKey }),
      ],
      [400, "invalid_request", { ...valid, challenge: "short" }],
      [400, "invalid_request", { ...valid, enroll_proof: "AAAA" }],
      [400, "invalid_request", { ...valid, key_pop_signature: "not base64url!" }],
      [400, "invalid_public_key_jwk", { ...valid, device_public_key_jwk: { kty: "EC" } }],
    ];
    for (const [status, error, body] of cases) {
      const response = await handleRegister(registerRequest(body), typedEnv);
      expect(response.status, error).toBe(status);
      expect(await response.json()).toEqual({ error });
    }

    const count = await typedEnv.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM device_public_keys",
    ).first<{ cnt: number }>();
    expect(count?.cnt).toBe(0);

    // None of the failures used up the challenge
    expect((await handleRegister(registerRequest(valid), typedEnv)).status).toBe(201);
  });

  it("refuses an expired challenge", async () => {
    const challenge = await newChallenge();
    const body = await registrationBody(challenge, await generateDeviceSigningKey());
    await typedEnv.DB.prepare("UPDATE attest_challenges SET expires_at = ? WHERE challenge = ?")
      .bind(Math.floor(Date.now() / 1000) - 1, challenge)
      .run();

    const response = await handleRegister(registerRequest(body), typedEnv);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "invalid_challenge" });
  });

  it("refuses challenge and registration when disabled or without a strong secret", async () => {
    const disabled: Env = { ...typedEnv, ENROLLMENT_ENABLED: "false" };
    const cases: Array<[Env, number, string]> = [
      [disabled, 403, "enrollment_disabled"],
      [{ ...typedEnv, ENROLL_SECRET: undefined }, 503, "enrollment_not_configured"],
      [{ ...typedEnv, ENROLL_SECRET: "s".repeat(31) }, 503, "enrollment_not_configured"],
    ];
    for (const [testEnv, status, error] of cases) {
      for (const response of [
        await handleChallenge(testEnv),
        await handleRegister(registerRequest({}), testEnv),
      ]) {
        expect(response.status).toBe(status);
        expect(await response.json()).toEqual({ error });
      }
    }
    const count = await typedEnv.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM attest_challenges",
    ).first<{ cnt: number }>();
    expect(count?.cnt).toBe(0);
  });

  it("enforces MAX_ENROLLED_DEVICES over non-revoked rows only", async () => {
    const capped: Env = { ...typedEnv, MAX_ENROLLED_DEVICES: "1" };
    const first = await register(await generateDeviceSigningKey(), capped);
    expect(first.status).toBe(201);

    const full = await register(await generateDeviceSigningKey(), capped);
    expect(full.status).toBe(403);
    expect(await full.json()).toEqual({ error: "device_limit_reached" });

    await typedEnv.DB.prepare("UPDATE device_public_keys SET revoked_at = 1").run();
    expect((await register(await generateDeviceSigningKey(), capped)).status).toBe(201);
  });

  it("holds the cap when registrations run in parallel", async () => {
    const capped: Env = { ...typedEnv, MAX_ENROLLED_DEVICES: "2" };
    const bodies: Array<Record<string, unknown>> = [];
    for (let i = 0; i < 6; i++) {
      bodies.push(
        await registrationBody(await newChallenge(capped), await generateDeviceSigningKey()),
      );
    }

    const responses = await Promise.all(
      bodies.map((body) => handleRegister(registerRequest(body), capped)),
    );
    expect(responses.map((r) => r.status).sort()).toEqual([201, 201, 403, 403, 403, 403]);
  });

  it("rate-limits one IP without affecting another", async () => {
    const challengeFrom = (ip: string) =>
      worker.fetch(new Request(CHALLENGE_URL, { headers: { "CF-Connecting-IP": ip } }), typedEnv);

    let limited: Response | null = null;
    for (let i = 0; i < 35 && !limited; i++) {
      const response = await challengeFrom("198.51.100.7");
      if (response.status === 429) {
        limited = response;
      } else {
        expect(response.status).toBe(200);
      }
    }
    expect(limited?.status).toBe(429);
    expect(await limited?.json()).toEqual({ error: "rate_limited" });
    expect((await challengeFrom("198.51.100.8")).status).toBe(200);
  });
});

describe("signed device requests", () => {
  it("verifies P-256 device signatures, rejects tampering/skew/replay, and never writes D1 nonces on bad sig", async () => {
    const { deviceId, deviceKey } = await enrolledDevice();

    const nowSec = 1_800_000_000;
    const nonce1 = "a".repeat(32);
    const body = JSON.stringify({ address_key: "b".repeat(43) });
    const putUrl = "https://relay.example.com/v1/devices/me/bark";

    // Valid signed request
    const validReq = await signDeviceRequest({
      method: "PUT",
      url: putUrl,
      body,
      deviceId,
      privateKey: deviceKey.privateKey,
      timestamp: nowSec,
      nonce: nonce1,
    });
    const okRes = await verifySignedDeviceRequest(validReq, typedEnv, nowSec);
    expect(okRes.ok).toBe(true);

    // Replay same nonce -> 401
    const replayReq = await signDeviceRequest({
      method: "PUT",
      url: putUrl,
      body,
      deviceId,
      privateKey: deviceKey.privateKey,
      timestamp: nowSec,
      nonce: nonce1,
    });
    const replayRes = await verifySignedDeviceRequest(replayReq, typedEnv, nowSec);
    expect(replayRes.ok).toBe(false);
    if (!replayRes.ok) {
      expect(replayRes.response.status).toBe(401);
    }

    // Invalid signature -> 401 and MUST NOT write nonce to D1
    const badNonce = "c".repeat(32);
    const badSigReq = new Request(putUrl, {
      method: "PUT",
      body,
      headers: {
        "X-Device-Id": deviceId,
        "X-Timestamp": String(nowSec),
        "X-Nonce": badNonce,
        "X-Signature": base64UrlEncode(new Uint8Array(64)),
      },
    });
    const badSigRes = await verifySignedDeviceRequest(badSigReq, typedEnv, nowSec);
    expect(badSigRes.ok).toBe(false);

    const storedBadNonce = await typedEnv.DB.prepare(
      "SELECT nonce FROM replay_nonces WHERE device_id = ? AND nonce = ?",
    )
      .bind(deviceId, badNonce)
      .first();
    expect(storedBadNonce).toBeNull();

    // Unexpected query string -> 400
    const queryReq = await signDeviceRequest({
      method: "GET",
      url: "https://relay.example.com/v1/accounts/status?foo=bar",
      body: "",
      deviceId,
      privateKey: deviceKey.privateKey,
      timestamp: nowSec,
      nonce: "d".repeat(32),
    });
    const queryRes = await verifySignedDeviceRequest(queryReq, typedEnv, nowSec);
    expect(queryRes.ok).toBe(false);
    if (!queryRes.ok) {
      expect(queryRes.response.status).toBe(400);
    }

    // Timestamp outside +-60s -> 401
    const skewReq = await statusRequest(deviceId, deviceKey.privateKey, nowSec - 61);
    const skewRes = await verifySignedDeviceRequest(skewReq, typedEnv, nowSec);
    expect(skewRes.ok).toBe(false);
    if (!skewRes.ok) {
      expect(skewRes.response.status).toBe(401);
    }

    // Bare trailing ? -> 400
    const bareQueryReq = await signDeviceRequest({
      method: "GET",
      url: "https://relay.example.com/v1/accounts/status?",
      body: "",
      deviceId,
      privateKey: deviceKey.privateKey,
      timestamp: nowSec,
      nonce: "f".repeat(32),
    });
    const bareQueryRes = await verifySignedDeviceRequest(bareQueryReq, typedEnv, nowSec);
    expect(bareQueryRes.ok).toBe(false);
    if (!bareQueryRes.ok) {
      expect(bareQueryRes.response.status).toBe(400);
    }

    // /./ unnormalized path segment -> 400 (simulate raw unnormalized request.url)
    const dotPathReq = await statusRequest(deviceId, deviceKey.privateKey, nowSec);
    Object.defineProperty(dotPathReq, "url", {
      value: "https://relay.example.com/v1/./accounts/status",
    });
    const dotPathRes = await verifySignedDeviceRequest(dotPathReq, typedEnv, nowSec);
    expect(dotPathRes.ok).toBe(false);
    if (!dotPathRes.ok) {
      expect(dotPathRes.response.status).toBe(400);
    }

    // UUID and Base64URL nonces are accepted and replay-protected
    const uuidReq = await statusRequest(deviceId, deviceKey.privateKey, nowSec);
    expect((await verifySignedDeviceRequest(uuidReq, typedEnv, nowSec)).ok).toBe(true);

    const b64UrlNonce = base64UrlEncode(crypto.getRandomValues(new Uint8Array(24)));
    const b64Req = await signDeviceRequest({
      method: "GET",
      url: "https://relay.example.com/v1/accounts/status",
      body: "",
      deviceId,
      privateKey: deviceKey.privateKey,
      timestamp: nowSec,
      nonce: b64UrlNonce,
    });
    expect((await verifySignedDeviceRequest(b64Req, typedEnv, nowSec)).ok).toBe(true);
  });

  it("answers a revoked device with 401 unknown_device", async () => {
    const { deviceId, deviceKey } = await enrolledDevice();
    await typedEnv.DB.prepare("UPDATE device_public_keys SET revoked_at = 1 WHERE device_id = ?")
      .bind(deviceId)
      .run();

    const nowSec = Math.floor(Date.now() / 1000);
    const result = await verifySignedDeviceRequest(
      await statusRequest(deviceId, deviceKey.privateKey, nowSec),
      typedEnv,
      nowSec,
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.response.status).toBe(401);
      expect(await result.response.json()).toEqual({ error: "unknown_device" });
    }
  });

  it("accepts the request when last_seen_at cannot be written", async () => {
    const { deviceId, deviceKey } = await enrolledDevice();
    let attempted = false;
    const failingDb: Env = {
      ...typedEnv,
      DB: {
        prepare: (sql: string) => {
          if (sql.includes("SET last_seen_at")) {
            attempted = true;
            throw new Error("d1_down");
          }
          return typedEnv.DB.prepare(sql);
        },
      } as unknown as D1Database,
    };
    const nowSec = Math.floor(Date.now() / 1000);
    const request = await statusRequest(deviceId, deviceKey.privateKey, nowSec);

    expect((await verifySignedDeviceRequest(request, failingDb, nowSec)).ok).toBe(true);
    expect(attempted).toBe(true);
  });

  it("advances last_seen_at at most once an hour", async () => {
    const { deviceId, deviceKey } = await enrolledDevice();
    const lastSeen = async () =>
      (
        await typedEnv.DB.prepare(
          "SELECT last_seen_at FROM device_public_keys WHERE device_id = ?",
        )
          .bind(deviceId)
          .first<{ last_seen_at: number }>()
      )?.last_seen_at ?? 0;
    const verifyAt = async (timestamp: number) => {
      const request = await statusRequest(deviceId, deviceKey.privateKey, timestamp);
      expect((await verifySignedDeviceRequest(request, typedEnv, timestamp)).ok).toBe(true);
    };

    const enrolledAt = await lastSeen();
    await verifyAt(enrolledAt + 3600);
    expect(await lastSeen()).toBe(enrolledAt);
    await verifyAt(enrolledAt + 3601);
    expect(await lastSeen()).toBe(enrolledAt + 3601);
    await verifyAt(enrolledAt + 7000);
    expect(await lastSeen()).toBe(enrolledAt + 3601);
  });
});

describe("registration input limits", () => {
  it("rejects non-canonical Base64URL trailing-bit JWK and null JSON body in /v1/devices/register with 400", async () => {
    const nullResp = await handleRegister(
      new Request(REGISTER_URL, { method: "POST", body: "null" }),
      typedEnv,
    );
    expect(nullResp.status).toBe(400);
    expect(await nullResp.json()).toEqual({ error: "invalid_json" });

    const deviceKey = await generateDeviceSigningKey();
    const body = await registrationBody(await newChallenge(), deviceKey);
    // 43 Base64URL chars encode 32 bytes; last char has 2 unused trailing bits (0x03).
    // Flip bit 0 of the last character to make it non-canonical while decoding to the same 32 bytes.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const lastChar = deviceKey.publicJwk.x.slice(-1);
    const altChar = alphabet[alphabet.indexOf(lastChar) ^ 1] ?? "A";
    const nonCanonicalX = deviceKey.publicJwk.x.slice(0, -1) + altChar;

    const badJwkResp = await handleRegister(
      registerRequest({
        ...body,
        device_public_key_jwk: { ...deviceKey.publicJwk, x: nonCanonicalX },
      }),
      typedEnv,
    );
    expect(badJwkResp.status).toBe(400);
    expect(await badJwkResp.json()).toEqual({ error: "invalid_public_key_jwk" });
  });

  it("rejects > 32 KB bodies with 413 on handleRegister and verifySignedDeviceRequest", async () => {
    const oversizedBody = "x".repeat(32_769);

    const regResp = await handleRegister(
      new Request(REGISTER_URL, { method: "POST", body: oversizedBody }),
      typedEnv,
    );
    expect(regResp.status).toBe(413);
    expect(await regResp.json()).toEqual({ error: "payload_too_large" });

    const authRes = await verifySignedDeviceRequest(
      new Request("https://relay.example.com/v1/devices/me/bark", {
        method: "PUT",
        body: oversizedBody,
      }),
      typedEnv,
    );
    expect(authRes.ok).toBe(false);
    if (!authRes.ok) {
      expect(authRes.response.status).toBe(413);
      expect(await authRes.response.json()).toEqual({ error: "payload_too_large" });
    }
  });
});
