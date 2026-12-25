import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { handleChallenge, verifyEnrollmentProofs } from "../src/auth/deviceRegister";
import { HttpBarkClient, type BarkPushParams } from "../src/bark/client";
import { base64Decode, computeEnrollProofHmac } from "../src/crypto";
import type { Env } from "../src/types";

const typedEnv = env as unknown as Env;
const encoder = new TextEncoder();
const E2EE_KEY = "abcdefghijklmnopqrstuvwxyz-_0123";
const TOKEN = "ab".repeat(32);

function clientEnv(getProviderToken: () => Promise<string>): Env {
  return {
    ...typedEnv,
    APNS_AUTH_DO: {
      idFromName: (name: string) => name,
      get: () => ({ getProviderToken }),
    } as unknown as Env["APNS_AUTH_DO"],
  };
}

function push(overrides: Partial<BarkPushParams> = {}) {
  const client = new HttpBarkClient(clientEnv(() => Promise.resolve("provider-jwt")));
  return client.sendBadgePush({
    deviceId: "device-1",
    apnsToken: TOKEN,
    e2eeKey: E2EE_KEY,
    badge: 3,
    level: "active",
    ...overrides,
  });
}

interface OuterPayload {
  ciphertext: string;
  iv: string;
}

async function decryptInner(body: string): Promise<Record<string, unknown>> {
  const outer = JSON.parse(body) as OuterPayload;
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(E2EE_KEY),
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  const opened = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: encoder.encode(outer.iv) },
    key,
    base64Decode(outer.ciphertext),
  );
  return JSON.parse(new TextDecoder().decode(opened)) as Record<string, unknown>;
}

function mockApple(status = 200, body = "") {
  return vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(() => Promise.resolve(new Response(body, { status })));
}

function sentRequest(spy: ReturnType<typeof mockApple>, index = 0) {
  const [url, init] = spy.mock.calls[index] ?? [];
  return {
    url,
    headers: new Headers(init?.headers),
    body: init?.body as string,
  };
}

describe("HttpBarkClient wire format", () => {
  const nowMs = 1_800_000_000_000;

  beforeEach(() => {
    vi.spyOn(Date, "now").mockReturnValue(nowMs);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("sends one encrypted alert with the APNs headers Bark needs", async () => {
    const spy = mockApple();
    expect(await push()).toEqual({ status: "ok" });
    expect(spy).toHaveBeenCalledOnce();

    const request = sentRequest(spy);
    expect(request.url).toBe(`${typedEnv.APNS_HOST}/3/device/${TOKEN}`);
    expect(request.headers.get("authorization")).toBe("bearer provider-jwt");
    expect(request.headers.get("apns-topic")).toBe(typedEnv.APNS_BUNDLE_ID);
    expect(request.headers.get("apns-push-type")).toBe("alert");
    expect(request.headers.get("apns-priority")).toBe("10");
    expect(request.headers.get("apns-collapse-id")).toBe("rook-inbox");
    expect(request.headers.get("apns-expiration")).toBe(String(nowMs / 1000 + 86_400));

    const outer = JSON.parse(request.body) as Record<string, unknown>;
    expect(Object.keys(outer).sort()).toEqual(["aps", "ciphertext", "id", "iv"]);
    expect(outer["id"]).toBe("rook-inbox");
    expect(outer["aps"]).toEqual({
      alert: { title: "", subtitle: "", body: "Empty Message" },
      sound: "1107",
      category: "myNotificationCategory",
      "mutable-content": 1,
    });
    expect(request.body).not.toMatch(/unread|Rook|rook:\/\//);
  });

  it("encrypts the unread text, omitting badge when barkBadge is undefined", async () => {
    const spy = mockApple();
    await push({ badge: 3 });
    // The same text is parsed by ios/Packages/MailCore/Sources/MailCore/BadgeCountParser.swift.
    expect(await decryptInner(sentRequest(spy).body)).toStrictEqual({
      title: "Rook",
      body: "Rook unread: 3",
      group: "Rook",
      level: "active",
      url: "rook://inbox",
      id: "rook-inbox",
      isarchive: "0",
    });
  });

  it("sends barkBadge as a string, including zero", async () => {
    const spy = mockApple();
    await push({ badge: 0, level: "passive", barkBadge: 0 });
    await push({ barkBadge: 1 });
    expect(await decryptInner(sentRequest(spy, 0).body)).toMatchObject({
      body: "Rook unread: 0",
      level: "passive",
      badge: "0",
      isarchive: "0",
    });
    expect(await decryptInner(sentRequest(spy, 1).body)).toMatchObject({ badge: "1" });
  });

  it("clamps the unread count to 0...99999", async () => {
    const spy = mockApple();
    await push({ badge: 1_000_000 });
    await push({ badge: -4 });
    expect(await decryptInner(sentRequest(spy, 0).body)).toMatchObject({
      body: "Rook unread: 99999",
    });
    expect(await decryptInner(sentRequest(spy, 1).body)).toMatchObject({
      body: "Rook unread: 0",
    });
  });

  it("sends the test text and keeps the test push in Bark's history", async () => {
    const spy = mockApple();
    await push({ isTest: true });
    const inner = await decryptInner(sentRequest(spy).body);
    expect(inner["body"]).toBe("Rook test push — encryption verified!");
    expect(inner).not.toHaveProperty("isarchive");
  });

  it("asks Apple not to store a clearing push, and only a clearing push", async () => {
    const spy = mockApple();
    await push({ level: "passive", barkBadge: 0, isClear: true });
    await push({ level: "passive", barkBadge: 0 });
    expect(sentRequest(spy, 0).headers.get("apns-expiration")).toBe("0");
    expect(sentRequest(spy, 1).headers.get("apns-expiration")).toBe(String(nowMs / 1000 + 86_400));
  });

  it("never sends a background push or a delete command", async () => {
    const spy = mockApple();
    await push();
    await push({ badge: 0, level: "passive", barkBadge: 0, isClear: true });
    await push({ isTest: true });
    for (let i = 0; i < 3; i++) {
      const request = sentRequest(spy, i);
      expect(request.headers.get("apns-push-type")).toBe("alert");
      expect(request.body).not.toContain("delete");
      expect(await decryptInner(request.body)).not.toHaveProperty("delete");
    }
  });
});

describe("HttpBarkClient error mapping", () => {
  let logs: string[];

  beforeEach(() => {
    logs = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => {
      logs.push(line);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each([
    [410, "Unregistered", { status: "invalid_token", reason: "invalid_device_token" }],
    [400, "BadDeviceToken", { status: "invalid_token", reason: "invalid_device_token" }],
    [400, "BadTopic", { status: "error", httpStatus: 400, reason: "upstream_error" }],
    [403, "InvalidProviderToken", { status: "error", httpStatus: 403, reason: "push_key_rejected" }],
    [403, "ExpiredProviderToken", { status: "error", httpStatus: 403, reason: "push_key_rejected" }],
    [403, "BadDeviceToken", { status: "error", httpStatus: 403, reason: "push_key_rejected" }],
    [429, "TooManyRequests", { status: "error", httpStatus: 429, reason: "rate_limited" }],
    [500, "InternalServerError", { status: "error", httpStatus: 500, reason: "upstream_error" }],
  ])("maps Apple %i %s", async (status, appleReason, expected) => {
    mockApple(status, JSON.stringify({ reason: appleReason }));
    expect(await push()).toEqual(expected);

    const logged = logs.join("\n");
    expect(logged).toContain(
      expected.status === "invalid_token" ? "bark_token_rejected" : "bark_push_failed",
    );
    expect(logged).toContain("apnsTokenHashPrefix");
    expect(logged).not.toContain(TOKEN);
    expect(logged).not.toContain(typedEnv.APNS_HOST);
  });

  it("gives Apple 5 seconds and reports a timeout", async () => {
    for (const name of ["TimeoutError", "AbortError"]) {
      const controller = new AbortController();
      const timeoutSpy = vi.spyOn(AbortSignal, "timeout").mockReturnValue(controller.signal);
      vi.spyOn(globalThis, "fetch").mockImplementation(
        (_input, init) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => {
              reject(new DOMException("aborted", name));
            });
            controller.abort();
          }),
      );

      expect(await push()).toEqual({ status: "error", httpStatus: 504, reason: "timeout" });
      expect(timeoutSpy).toHaveBeenCalledWith(5_000);
      vi.mocked(globalThis.fetch).mockRestore();
      timeoutSpy.mockRestore();
    }
  });

  it("reports network failures, redirects and provider token failures", async () => {
    const networkError = { status: "error", httpStatus: 502, reason: "network_error" };

    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("Network connection lost"));
    expect(await push()).toEqual(networkError);

    vi.mocked(globalThis.fetch).mockResolvedValue(new Response("", { status: 302 }));
    expect(await push()).toEqual(networkError);

    const failing = new HttpBarkClient(clientEnv(() => Promise.reject(new Error("do_down"))));
    vi.mocked(globalThis.fetch).mockClear();
    expect(
      await failing.sendBadgePush({
        deviceId: "device-1",
        apnsToken: TOKEN,
        e2eeKey: E2EE_KEY,
        badge: 1,
        level: "passive",
      }),
    ).toEqual({ status: "error", httpStatus: 502, reason: "push_key_rejected" });
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("stops reading an oversize error body at 4 KiB without throwing", async () => {
    let pulled = 0;
    let cancelled = false;
    const endless = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled += 1024;
        controller.enqueue(encoder.encode("x".repeat(1024)));
      },
      cancel() {
        cancelled = true;
      },
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(endless, { status: 400 }));

    expect(await push()).toEqual({ status: "error", httpStatus: 400, reason: "upstream_error" });
    expect(cancelled).toBe(true);
    expect(pulled).toBeLessThan(16_384);
  });

  it("sends nothing for a malformed key or token", async () => {
    const spy = mockApple();
    expect(await push({ e2eeKey: "short" })).toEqual({
      status: "error",
      httpStatus: 400,
      reason: "invalid_config",
    });
    expect(await push({ apnsToken: "not-hex" })).toEqual({
      status: "invalid_token",
      reason: "invalid_device_token",
    });
    expect(spy).not.toHaveBeenCalled();
  });
});

describe("verifyEnrollmentProofs", () => {
  const enrollSecret = "s".repeat(32);
  const challenge = "c".repeat(43);

  async function proofs() {
    const keyPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey("jwk", keyPair.publicKey)) as JsonWebKey;
    const canonicalPublicKeyJwk = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
    const keyPopSignature = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        keyPair.privateKey,
        encoder.encode(
          `REGISTER\n/v1/devices/register\n${challenge}\n${canonicalPublicKeyJwk}`,
        ),
      ),
    );
    const enrollProof = await computeEnrollProofHmac(
      enrollSecret,
      challenge,
      canonicalPublicKeyJwk,
    );
    return { enrollSecret, challenge, canonicalPublicKeyJwk, enrollProof, keyPopSignature };
  }

  it("accepts a valid HMAC with a valid proof of possession", async () => {
    expect(await verifyEnrollmentProofs(await proofs())).toBe("ok");
  });

  it("rejects a wrong secret, wrong challenge or tampered key", async () => {
    const valid = await proofs();
    const other = await proofs();
    for (const override of [
      { enrollSecret: "t".repeat(32) },
      { challenge: "d".repeat(43) },
      { canonicalPublicKeyJwk: other.canonicalPublicKeyJwk },
      { enrollProof: valid.enrollProof.slice(0, 31) },
      { enrollProof: new Uint8Array(33) },
    ]) {
      expect(await verifyEnrollmentProofs({ ...valid, ...override })).toBe("invalid_enroll_proof");
    }
  });

  it("rejects a wrong or wrong-sized signature", async () => {
    const valid = await proofs();
    const other = await proofs();
    for (const keyPopSignature of [
      other.keyPopSignature,
      valid.keyPopSignature.slice(0, 63),
      new Uint8Array(65),
    ]) {
      expect(await verifyEnrollmentProofs({ ...valid, keyPopSignature })).toBe(
        "invalid_key_pop_signature",
      );
    }
  });
});

describe("handleChallenge when enrollment is off", () => {
  const untouchableDb = {
    prepare() {
      throw new Error("D1 must not be called");
    },
  } as unknown as D1Database;
  const base: Env = { ...typedEnv, DB: untouchableDb, ENROLL_SECRET: "s".repeat(32) };

  it("refuses with 403 when disabled", async () => {
    const response = await handleChallenge({ ...base, ENROLLMENT_ENABLED: " FALSE " });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "enrollment_disabled" });
  });

  it("refuses with 503 without a strong ENROLL_SECRET", async () => {
    for (const secret of [undefined, "", "s".repeat(31), `   ${"s".repeat(31)}   `]) {
      const response = await handleChallenge({
        ...base,
        ENROLLMENT_ENABLED: "true",
        ENROLL_SECRET: secret,
      });
      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({ error: "enrollment_not_configured" });
    }
  });
});
