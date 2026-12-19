import "@abraham/reflection";
import * as x509 from "@peculiar/x509";
import { env } from "cloudflare:workers";
import { encode as encodeCbor } from "cborg";
import { beforeEach, describe, expect, it } from "vitest";
import { handleChallenge, handleRegister } from "../src/auth/appAttest";
import { verifySignedDeviceRequest } from "../src/auth/deviceAuth";
import {
  base64Encode,
  base64UrlEncode,
  sha256Bytes,
  sha256Hex,
} from "../src/crypto";
import type { Env } from "../src/types";

const typedEnv = env as unknown as Env;

function encodeDerNonceExtension(nonce32: Uint8Array): Uint8Array {
  // SEQUENCE (30 24) -> [1] (A1 22) -> OCTET STRING (04 20) + 32 bytes
  const out = new Uint8Array(38);
  out.set([0x30, 0x24, 0xa1, 0x22, 0x04, 0x20], 0);
  out.set(nonce32, 6);
  return out;
}

async function generateEphemeralAppAttestFixture(options: {
  challenge: string;
  deviceJwk: { crv: "P-256"; kty: "EC"; x: string; y: string };
  teamId: string;
  bundleId: string;
  aaguid?: string;
  signCount?: number;
  intermediateCa?: boolean;
  intermediateKeyCertSign?: boolean;
  leafExpired?: boolean;
  tamperNonce?: boolean;
  extraChainCert?: boolean;
}) {
  const alg = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
  const rootKeys = (await crypto.subtle.generateKey(alg, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const interKeys = (await crypto.subtle.generateKey(alg, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const credKeys = (await crypto.subtle.generateKey(alg, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;

  const now = new Date();
  const past = new Date(now.getTime() - 3600_000);
  const future = new Date(now.getTime() + 86_400_000);

  const rootCert = await x509.X509CertificateGenerator.createSelfSigned(
    {
      serialNumber: "01",
      name: "CN=Test App Attest Root CA, O=Test",
      notBefore: past,
      notAfter: future,
      signingAlgorithm: alg,
      keys: rootKeys,
      extensions: [
        new x509.BasicConstraintsExtension(true, 2, true),
        new x509.KeyUsagesExtension(
          x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign,
          true,
        ),
      ],
    },
    crypto,
  );

  const interCert = await x509.X509CertificateGenerator.create(
    {
      serialNumber: "02",
      subject: "CN=Test App Attest Intermediate CA, O=Test",
      issuer: rootCert.subject,
      notBefore: past,
      notAfter: future,
      signingAlgorithm: alg,
      publicKey: interKeys.publicKey,
      signingKey: rootKeys.privateKey,
      extensions: [
        new x509.BasicConstraintsExtension(options.intermediateCa ?? true, 0, true),
        new x509.KeyUsagesExtension(
          options.intermediateKeyCertSign === false
            ? x509.KeyUsageFlags.digitalSignature
            : x509.KeyUsageFlags.keyCertSign,
          true,
        ),
      ],
    },
    crypto,
  );

  const rawCredPub = new Uint8Array(
    (await crypto.subtle.exportKey("raw", credKeys.publicKey)) as ArrayBuffer,
  );
  const keyIdBytes = await sha256Bytes(rawCredPub);
  const keyIdB64 = base64Encode(keyIdBytes);

  const rpIdHash = await sha256Bytes(`${options.teamId}.${options.bundleId}`);
  const aaguidBytes = new TextEncoder().encode(
    options.aaguid ?? "appattest\0\0\0\0\0\0\0",
  );
  const signCount = options.signCount ?? 0;

  const authData = new Uint8Array(37 + 16 + 2 + 32);
  authData.set(rpIdHash, 0);
  authData[32] = 0x40; // attested credential data flag
  authData[33] = (signCount >>> 24) & 0xff;
  authData[34] = (signCount >>> 16) & 0xff;
  authData[35] = (signCount >>> 8) & 0xff;
  authData[36] = signCount & 0xff;
  authData.set(aaguidBytes.subarray(0, 16), 37);
  authData[53] = 0x00;
  authData[54] = 0x20; // 32 bytes
  authData.set(keyIdBytes, 55);

  const canonicalJwk = JSON.stringify({
    crv: options.deviceJwk.crv,
    kty: options.deviceJwk.kty,
    x: options.deviceJwk.x,
    y: options.deviceJwk.y,
  });
  const clientDataHash = await sha256Bytes(`${options.challenge}|${canonicalJwk}`);
  const nonceInput = new Uint8Array(authData.byteLength + clientDataHash.byteLength);
  nonceInput.set(authData, 0);
  nonceInput.set(clientDataHash, authData.byteLength);
  const nonce = await sha256Bytes(nonceInput);
  if (options.tamperNonce) {
    nonce[0] = (nonce[0] ?? 0) ^ 0xff;
  }

  const leafNotBefore = options.leafExpired ? new Date(now.getTime() - 7200_000) : past;
  const leafNotAfter = options.leafExpired ? new Date(now.getTime() - 3600_000) : future;

  const leafCert = await x509.X509CertificateGenerator.create(
    {
      serialNumber: "03",
      subject: "CN=Test App Attest Leaf",
      issuer: interCert.subject,
      notBefore: leafNotBefore,
      notAfter: leafNotAfter,
      signingAlgorithm: alg,
      publicKey: credKeys.publicKey,
      signingKey: interKeys.privateKey,
      extensions: [
        new x509.BasicConstraintsExtension(false, undefined, true),
        new x509.Extension("1.2.840.113635.100.8.2", false, encodeDerNonceExtension(nonce)),
      ],
    },
    crypto,
  );

  const x5c = options.extraChainCert
    ? [new Uint8Array(leafCert.rawData), new Uint8Array(interCert.rawData), new Uint8Array(rootCert.rawData)]
    : [new Uint8Array(leafCert.rawData), new Uint8Array(interCert.rawData)];

  const attestationObj = encodeCbor({
    fmt: "apple-appattest",
    attStmt: { x5c },
    authData,
  });

  return {
    rootCaPem: rootCert.toString("pem"),
    keyIdB64,
    attestationB64: base64Encode(attestationObj),
  };
}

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
    new TextEncoder().encode(canonical),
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

describe("appAttest & deviceAuth", () => {
  beforeEach(async () => {
    await typedEnv.DB.exec(
      "DELETE FROM device_public_keys; DELETE FROM attest_challenges; DELETE FROM replay_nonces;",
    );
  });

  it("enrolls with valid App Attest CBOR, rejects challenge replay, and enforces 409 on duplicate key/attest_id", async () => {
    const chResp = await handleChallenge(typedEnv);
    expect(chResp.status).toBe(200);
    const { challenge } = await chResp.json<{ challenge: string }>();

    const deviceKey = await generateDeviceSigningKey();
    const fixture = await generateEphemeralAppAttestFixture({
      challenge,
      deviceJwk: deviceKey.publicJwk,
      teamId: typedEnv.APNS_TEAM_ID,
      bundleId: typedEnv.APNS_BUNDLE_ID,
    });

    const regReq = new Request("https://relay.example.com/v1/devices/register", {
      method: "POST",
      body: JSON.stringify({
        challenge,
        key_id: fixture.keyIdB64,
        attestation: fixture.attestationB64,
        device_public_key_jwk: deviceKey.publicJwk,
      }),
    });

    const regResp = await handleRegister(regReq, typedEnv, {
      rootCaPem: fixture.rootCaPem,
    });
    expect(regResp.status).toBe(201);
    const { deviceId } = await regResp.json<{ deviceId: string }>();
    expect(deviceId).toMatch(/^[0-9a-f-]{36}$/);

    // Replaying the same challenge fails with 401
    const replayResp = await handleRegister(
      new Request("https://relay.example.com/v1/devices/register", {
        method: "POST",
        body: JSON.stringify({
          challenge,
          key_id: fixture.keyIdB64,
          attestation: fixture.attestationB64,
          device_public_key_jwk: deviceKey.publicJwk,
        }),
      }),
      typedEnv,
      { rootCaPem: fixture.rootCaPem },
    );
    expect(replayResp.status).toBe(401);

    // Fresh challenge with duplicate public_key_jwk or attest_key_id returns 409 Conflict
    const ch2 = (await (await handleChallenge(typedEnv)).json<{ challenge: string }>())
      .challenge;
    const fixture2 = await generateEphemeralAppAttestFixture({
      challenge: ch2,
      deviceJwk: deviceKey.publicJwk,
      teamId: typedEnv.APNS_TEAM_ID,
      bundleId: typedEnv.APNS_BUNDLE_ID,
    });
    const dupResp = await handleRegister(
      new Request("https://relay.example.com/v1/devices/register", {
        method: "POST",
        body: JSON.stringify({
          challenge: ch2,
          key_id: fixture2.keyIdB64,
          attestation: fixture2.attestationB64,
          device_public_key_jwk: deviceKey.publicJwk,
        }),
      }),
      typedEnv,
      { rootCaPem: fixture2.rootCaPem },
    );
    expect(dupResp.status).toBe(409);
  });

  it("rejects invalid x5c chain, expired cert, wrong BasicConstraints, tampered nonce, and prod dev-AAGUID", async () => {
    const cases: Array<{
      name: string;
      envOverride?: Partial<Env>;
      opts: Partial<Parameters<typeof generateEphemeralAppAttestFixture>[0]>;
    }> = [
      { name: "extra chain cert", opts: { extraChainCert: true } },
      { name: "expired leaf cert", opts: { leafExpired: true } },
      { name: "intermediate cA=false", opts: { intermediateCa: false } },
      { name: "intermediate missing keyCertSign", opts: { intermediateKeyCertSign: false } },
      { name: "tampered nonce", opts: { tamperNonce: true } },
      { name: "signCount != 0", opts: { signCount: 1 } },
      {
        name: "dev AAGUID in prod",
        envOverride: { ENVIRONMENT: "prod", ALLOW_SIMULATOR_ATTEST_BYPASS: "true" },
        opts: { aaguid: "appattestdevelop" },
      },
    ];

    for (const c of cases) {
      const { challenge } = await (await handleChallenge(typedEnv)).json<{
        challenge: string;
      }>();
      const deviceKey = await generateDeviceSigningKey();
      const fixture = await generateEphemeralAppAttestFixture({
        challenge,
        deviceJwk: deviceKey.publicJwk,
        teamId: typedEnv.APNS_TEAM_ID,
        bundleId: typedEnv.APNS_BUNDLE_ID,
        ...c.opts,
      });

      const testEnv = { ...typedEnv, ...c.envOverride };
      const resp = await handleRegister(
        new Request("https://relay.example.com/v1/devices/register", {
          method: "POST",
          body: JSON.stringify({
            challenge,
            key_id: fixture.keyIdB64,
            attestation: fixture.attestationB64,
            device_public_key_jwk: deviceKey.publicJwk,
          }),
        }),
        testEnv,
        { rootCaPem: fixture.rootCaPem },
      );
      expect(resp.status, c.name).toBe(401);
    }
  });

  it("verifies P-256 device signatures, rejects tampering/skew/replay, and never writes D1 nonces on bad sig", async () => {
    const devEnv: Env = {
      ...typedEnv,
      ENVIRONMENT: "dev",
      ALLOW_SIMULATOR_ATTEST_BYPASS: "true",
    };
    const { challenge } = await (await handleChallenge(devEnv)).json<{
      challenge: string;
    }>();
    const deviceKey = await generateDeviceSigningKey();
    const regResp = await handleRegister(
      new Request("https://relay.example.com/v1/devices/register", {
        method: "POST",
        body: JSON.stringify({
          challenge,
          key_id: "sim-key-1",
          attestation: "sim",
          device_public_key_jwk: deviceKey.publicJwk,
        }),
      }),
      devEnv,
    );
    expect(regResp.status).toBe(201);
    const { deviceId } = await regResp.json<{ deviceId: string }>();

    const nowSec = 1_800_000_000;
    const nonce1 = "a".repeat(32);
    const body = JSON.stringify({ apns_token: "b".repeat(64) });

    // Valid signed request
    const validReq = await signDeviceRequest({
      method: "PUT",
      url: "https://relay.example.com/v1/devices/me/apns-token",
      body,
      deviceId,
      privateKey: deviceKey.privateKey,
      timestamp: nowSec,
      nonce: nonce1,
    });
    const okRes = await verifySignedDeviceRequest(validReq, devEnv, nowSec);
    expect(okRes.ok).toBe(true);

    // Replay same nonce -> 401
    const replayReq = await signDeviceRequest({
      method: "PUT",
      url: "https://relay.example.com/v1/devices/me/apns-token",
      body,
      deviceId,
      privateKey: deviceKey.privateKey,
      timestamp: nowSec,
      nonce: nonce1,
    });
    const replayRes = await verifySignedDeviceRequest(replayReq, devEnv, nowSec);
    expect(replayRes.ok).toBe(false);
    if (!replayRes.ok) {
      expect(replayRes.response.status).toBe(401);
    }

    // Invalid signature -> 401 and MUST NOT write nonce to D1
    const badNonce = "c".repeat(32);
    const badSigReq = new Request("https://relay.example.com/v1/devices/me/apns-token", {
      method: "PUT",
      body,
      headers: {
        "X-Device-Id": deviceId,
        "X-Timestamp": String(nowSec),
        "X-Nonce": badNonce,
        "X-Signature": base64UrlEncode(new Uint8Array(64)),
      },
    });
    const badSigRes = await verifySignedDeviceRequest(badSigReq, devEnv, nowSec);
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
    const queryRes = await verifySignedDeviceRequest(queryReq, devEnv, nowSec);
    expect(queryRes.ok).toBe(false);
    if (!queryRes.ok) {
      expect(queryRes.response.status).toBe(400);
    }

    // Timestamp outside +-60s -> 401
    const skewReq = await signDeviceRequest({
      method: "GET",
      url: "https://relay.example.com/v1/accounts/status",
      body: "",
      deviceId,
      privateKey: deviceKey.privateKey,
      timestamp: nowSec - 61,
      nonce: "e".repeat(32),
    });
    const skewRes = await verifySignedDeviceRequest(skewReq, devEnv, nowSec);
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
    const bareQueryRes = await verifySignedDeviceRequest(bareQueryReq, devEnv, nowSec);
    expect(bareQueryRes.ok).toBe(false);
    if (!bareQueryRes.ok) {
      expect(bareQueryRes.response.status).toBe(400);
    }

    // /./ unnormalized path segment -> 400 (simulate raw unnormalized request.url)
    const dotPathReq = await signDeviceRequest({
      method: "GET",
      url: "https://relay.example.com/v1/accounts/status",
      body: "",
      deviceId,
      privateKey: deviceKey.privateKey,
      timestamp: nowSec,
      nonce: "0".repeat(32),
    });
    Object.defineProperty(dotPathReq, "url", {
      value: "https://relay.example.com/v1/./accounts/status",
    });
    const dotPathRes = await verifySignedDeviceRequest(dotPathReq, devEnv, nowSec);
    expect(dotPathRes.ok).toBe(false);
    if (!dotPathRes.ok) {
      expect(dotPathRes.response.status).toBe(400);
    }

    // UUID and Base64URL nonces are accepted and replay-protected
    const uuidNonce = crypto.randomUUID();
    const uuidReq = await signDeviceRequest({
      method: "GET",
      url: "https://relay.example.com/v1/accounts/status",
      body: "",
      deviceId,
      privateKey: deviceKey.privateKey,
      timestamp: nowSec,
      nonce: uuidNonce,
    });
    expect((await verifySignedDeviceRequest(uuidReq, devEnv, nowSec)).ok).toBe(true);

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
    expect((await verifySignedDeviceRequest(b64Req, devEnv, nowSec)).ok).toBe(true);
  });

  it("rejects non-canonical Base64URL trailing-bit JWK and null JSON body in /v1/devices/register with 400", async () => {
    const devEnv: Env = {
      ...typedEnv,
      ENVIRONMENT: "dev",
      ALLOW_SIMULATOR_ATTEST_BYPASS: "true",
    };

    const nullResp = await handleRegister(
      new Request("https://relay.example.com/v1/devices/register", {
        method: "POST",
        body: "null",
      }),
      devEnv,
    );
    expect(nullResp.status).toBe(400);
    expect(await nullResp.json()).toEqual({ error: "invalid_json" });

    const { challenge } = await (await handleChallenge(devEnv)).json<{
      challenge: string;
    }>();
    const deviceKey = await generateDeviceSigningKey();
    // 43 Base64URL chars encode 32 bytes; last char has 2 unused trailing bits (0x03).
    // Flip bit 0 of the last character to make it non-canonical while decoding to the same 32 bytes.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const lastChar = deviceKey.publicJwk.x.slice(-1);
    const altChar = alphabet[alphabet.indexOf(lastChar) ^ 1] ?? "A";
    const nonCanonicalX = deviceKey.publicJwk.x.slice(0, -1) + altChar;

    const badJwkResp = await handleRegister(
      new Request("https://relay.example.com/v1/devices/register", {
        method: "POST",
        body: JSON.stringify({
          challenge,
          key_id: "sim-key-noncanon",
          attestation: "sim",
          device_public_key_jwk: {
            ...deviceKey.publicJwk,
            x: nonCanonicalX,
          },
        }),
      }),
      devEnv,
    );
    expect(badJwkResp.status).toBe(400);
    expect(await badJwkResp.json()).toEqual({ error: "invalid_public_key_jwk" });
  });

  it("rejects > 32 KB bodies with 413 on handleRegister and verifySignedDeviceRequest", async () => {
    const oversizedBody = "x".repeat(32_769);

    const regResp = await handleRegister(
      new Request("https://relay.example.com/v1/devices/register", {
        method: "POST",
        body: oversizedBody,
      }),
      typedEnv,
    );
    expect(regResp.status).toBe(413);
    expect(await regResp.json()).toEqual({ error: "payload_too_large" });

    const authRes = await verifySignedDeviceRequest(
      new Request("https://relay.example.com/v1/devices/me/apns-token", {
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

  it("rolls back device_public_keys in D1 and returns 503 when DO setApnsToken throws during handleRegister", async () => {
    const { challenge } = await (await handleChallenge(typedEnv)).json<{
      challenge: string;
    }>();
    const deviceKey = await generateDeviceSigningKey();
    const fixture = await generateEphemeralAppAttestFixture({
      challenge,
      deviceJwk: deviceKey.publicJwk,
      teamId: typedEnv.APNS_TEAM_ID,
      bundleId: typedEnv.APNS_BUNDLE_ID,
    });

    const failingDoEnv: Env = {
      ...typedEnv,
      USER_RELAY_DO: {
        idFromName: (name: string) => typedEnv.USER_RELAY_DO.idFromName(name),
        get: () =>
          ({
            setApnsToken: () => Promise.reject(new Error("do_storage_unavailable")),
          }) as unknown as ReturnType<Env["USER_RELAY_DO"]["get"]>,
      } as unknown as Env["USER_RELAY_DO"],
    };

    const regResp = await handleRegister(
      new Request("https://relay.example.com/v1/devices/register", {
        method: "POST",
        body: JSON.stringify({
          challenge,
          key_id: fixture.keyIdB64,
          attestation: fixture.attestationB64,
          device_public_key_jwk: deviceKey.publicJwk,
          apns_token: "a".repeat(64),
        }),
      }),
      failingDoEnv,
      { rootCaPem: fixture.rootCaPem },
    );

    expect(regResp.status).toBe(503);
    expect(await regResp.json()).toEqual({ error: "service_unavailable" });

    const remainingKeys = await typedEnv.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM device_public_keys",
    ).first<{ cnt: number }>();
    expect(remainingKeys?.cnt).toBe(0);
  });
});
