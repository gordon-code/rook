import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { base64UrlEncode, sha256Hex } from "../src/crypto";
import worker from "../src/index";
import { MIN_APP_API_LEVEL, RELAY_API_LEVEL } from "../src/relayInfo";
import type { Env } from "../src/types";
import wranglerToml from "../wrangler.toml?raw";

const typedEnv = env as unknown as Env;
const HOST = "https://relay.example.com";
const RELAY_PATH = "/v1/relay";
const GOOGLE_ID = "test-google-worker-client-id.apps.googleusercontent.com";
const MICROSOFT_ID = "11111111-2222-4333-8444-555555555555";
const configuredEnv: Env = {
  ...typedEnv,
  GOOGLE_WORKER_CLIENT_ID: GOOGLE_ID,
  MICROSOFT_WORKER_CLIENT_ID: MICROSOFT_ID,
};

interface Device {
  deviceId: string;
  privateKey: CryptoKey;
}

async function createDevice(): Promise<Device> {
  const keyPair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const deviceId = crypto.randomUUID();
  const now = Math.floor(Date.now() / 1000);
  await typedEnv.DB.prepare(
    "INSERT INTO device_public_keys (device_id, public_key_jwk, created_at, last_seen_at) VALUES (?, ?, ?, ?)",
  )
    .bind(deviceId, JSON.stringify(jwk), now, now)
    .run();
  return { deviceId, privateKey: keyPair.privateKey };
}

async function signedRequest(
  device: Device,
  options: { method?: string; signedPath?: string } = {},
): Promise<Request> {
  const method = options.method ?? "GET";
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomUUID();
  const canonical = [
    method,
    options.signedPath ?? RELAY_PATH,
    device.deviceId,
    await sha256Hex(""),
    timestamp,
    nonce,
  ].join("\n");
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    device.privateKey,
    new TextEncoder().encode(canonical),
  );
  return new Request(`${HOST}${RELAY_PATH}`, {
    method,
    headers: {
      "X-Device-Id": device.deviceId,
      "X-Timestamp": timestamp,
      "X-Nonce": nonce,
      "X-Signature": base64UrlEncode(new Uint8Array(signature)),
    },
  });
}

beforeEach(async () => {
  await typedEnv.DB.exec("DELETE FROM device_public_keys; DELETE FROM replay_nonces;");
});

describe("GET /health", () => {
  it("reports the API level and nothing else", async () => {
    const response = await worker.fetch(new Request(`${HOST}/health`), configuredEnv);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe('{"status":"ok","api":2}');
  });
});

describe("API levels", () => {
  it("lets an app at the relay's own level pass", () => {
    expect(MIN_APP_API_LEVEL).toBeLessThanOrEqual(RELAY_API_LEVEL);
  });
});

describe("GET /v1/relay", () => {
  it("refuses unsigned, wrongly signed, replayed and revoked requests", async () => {
    const device = await createDevice();
    const expectRefused = async (request: Request, error: string) => {
      const response = await worker.fetch(request, configuredEnv);
      expect(response.status, error).toBe(401);
      expect(await response.json()).toEqual({ error });
    };

    await expectRefused(new Request(`${HOST}${RELAY_PATH}`), "missing_auth_headers");
    await expectRefused(
      await signedRequest(device, { signedPath: "/v1/accounts/status" }),
      "invalid_signature",
    );

    const request = await signedRequest(device);
    expect((await worker.fetch(request.clone(), configuredEnv)).status).toBe(200);
    await expectRefused(request, "nonce_replayed");

    await typedEnv.DB.prepare("UPDATE device_public_keys SET revoked_at = 1").run();
    await expectRefused(await signedRequest(device), "unknown_device");
  });

  it("tells an enrolled device the API levels and sign-in IDs, uncached", async () => {
    const response = await worker.fetch(await signedRequest(await createDevice()), configuredEnv);
    expect(response.status).toBe(200);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(await response.json()).toEqual({
      api: 2,
      min_api: 1,
      google_client_id: GOOGLE_ID,
      microsoft_client_id: MICROSOFT_ID,
    });
  });

  it("exposes no secret, subscription name or topic", async () => {
    const response = await worker.fetch(await signedRequest(await createDevice()), configuredEnv);
    const body = await response.text();
    for (const name of [
      "ENROLL_SECRET",
      "TOKEN_ENCRYPTION_KEY_V1",
      "TOKEN_ENCRYPTION_KEY_V2",
      "WEBHOOK_LOOKUP_HMAC_KEY",
      "APNS_AUTH_KEY",
      "GOOGLE_WORKER_CLIENT_SECRET",
      "MICROSOFT_WORKER_CLIENT_SECRET",
      "PUBSUB_PUSH_SA_EMAIL",
      "PUBSUB_SUBSCRIPTION_NAME",
      "GMAIL_PUBSUB_TOPIC",
    ] as const) {
      const value = configuredEnv[name];
      expect(value, name).toBeTruthy();
      // As it would appear inside JSON, where the line breaks of a PEM key are escaped
      expect(body, name).not.toContain(JSON.stringify(value).slice(1, -1));
    }
  });

  it.each([
    ["missing", undefined, undefined],
    ["blank", "", " \t"],
    [
      "a placeholder",
      "PLACEHOLDER_GOOGLE_WORKER_CLIENT_ID.apps.googleusercontent.com",
      "00000000-0000-0000-0000-000000000002",
    ],
    [
      "a padded placeholder",
      " PLACEHOLDER_GOOGLE_WORKER_CLIENT_ID.apps.googleusercontent.com ",
      " 00000000-0000-0000-0000-000000000001 ",
    ],
  ])("answers null for an ID that is %s", async (_case, googleId, microsoftId) => {
    const response = await worker.fetch(await signedRequest(await createDevice()), {
      ...typedEnv,
      GOOGLE_WORKER_CLIENT_ID: googleId,
      MICROSOFT_WORKER_CLIENT_ID: microsoftId,
    });
    expect(await response.json()).toEqual({
      api: 2,
      min_api: 1,
      google_client_id: null,
      microsoft_client_id: null,
    });
  });

  it("answers null for every ID that wrangler.toml ships", async () => {
    const shipped = (name: string) =>
      [...wranglerToml.matchAll(new RegExp(`^${name} = "(.*)"$`, "gm"))].map((match) => match[1]);
    const googleIds = shipped("GOOGLE_WORKER_CLIENT_ID");
    const microsoftIds = shipped("MICROSOFT_WORKER_CLIENT_ID");
    // One each for the top level, dev and prod
    expect([googleIds.length, microsoftIds.length]).toEqual([3, 3]);

    const device = await createDevice();
    for (const [index, googleId] of googleIds.entries()) {
      const response = await worker.fetch(await signedRequest(device), {
        ...typedEnv,
        GOOGLE_WORKER_CLIENT_ID: googleId,
        MICROSOFT_WORKER_CLIENT_ID: microsoftIds[index],
      });
      expect(await response.json()).toMatchObject({
        google_client_id: null,
        microsoft_client_id: null,
      });
    }
  });

  it("reports each ID on its own and trims it", async () => {
    const response = await worker.fetch(await signedRequest(await createDevice()), {
      ...typedEnv,
      GOOGLE_WORKER_CLIENT_ID: ` ${GOOGLE_ID}\n`,
      MICROSOFT_WORKER_CLIENT_ID: undefined,
    });
    expect(await response.json()).toMatchObject({
      google_client_id: GOOGLE_ID,
      microsoft_client_id: null,
    });
  });

  it.each([
    ["missing", undefined],
    ["blank", " \t"],
  ])("answers null for a provider whose client secret is %s", async (_case, secret) => {
    const device = await createDevice();
    const withoutGoogle = await worker.fetch(await signedRequest(device), {
      ...configuredEnv,
      GOOGLE_WORKER_CLIENT_SECRET: secret,
    });
    expect(await withoutGoogle.json()).toMatchObject({
      google_client_id: null,
      microsoft_client_id: MICROSOFT_ID,
    });

    const withoutMicrosoft = await worker.fetch(await signedRequest(device), {
      ...configuredEnv,
      MICROSOFT_WORKER_CLIENT_SECRET: secret,
    });
    expect(await withoutMicrosoft.json()).toMatchObject({
      google_client_id: GOOGLE_ID,
      microsoft_client_id: null,
    });
  });

  it("keeps IDs that only resemble a placeholder", async () => {
    const googleId = "test-PLACEHOLDER_client.apps.googleusercontent.com";
    const microsoftId = "00000000-0000-0000-0000-000000000010";
    const response = await worker.fetch(await signedRequest(await createDevice()), {
      ...typedEnv,
      GOOGLE_WORKER_CLIENT_ID: googleId,
      MICROSOFT_WORKER_CLIENT_ID: microsoftId,
    });
    expect(await response.json()).toMatchObject({
      google_client_id: googleId,
      microsoft_client_id: microsoftId,
    });
  });

  it("answers only GET", async () => {
    const request = await signedRequest(await createDevice(), { method: "POST" });
    const response = await worker.fetch(request, configuredEnv);
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({ error: "not_found" });
  });
});
