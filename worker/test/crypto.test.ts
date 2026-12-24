import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  accountHash,
  apnsTokenHashPrefix,
  base64Decode,
  base64UrlDecode,
  base64UrlEncode,
  buildBarkConfigAad,
  buildBarkTokenAad,
  computeBarkLookup,
  computeEnrollProofHmac,
  computeWebhookLookupKey,
  decryptRefreshToken,
  encryptBarkPayload,
  encryptRefreshToken,
  logSecurityEvent,
  PayloadTooLargeError,
  readBoundedPrefix,
  readBoundedText,
  redactLogFields,
  splitJwtSegments,
  stripPemHeaders,
  timingSafeEqualHex,
} from "../src/crypto";
import {
  AllowlistError,
  allowlistedFetch,
  fetchWithoutRedirects,
  validateOutboundUrl,
} from "../src/providers/allowlist";
import type { Env } from "../src/types";

const typedEnv = env as unknown as Env;

describe("crypto vault & helpers", () => {
  it("encrypts with distinct IVs and decrypts across V1 and V2 key versions", async () => {
    const aad = {
      deviceId: "device-1",
      accountId: "acct-1",
      provider: "gmail" as const,
      providerSubject: "sub-123",
    };

    const enc1 = await encryptRefreshToken(typedEnv, aad, "refresh-secret-alpha", 1);
    const enc2 = await encryptRefreshToken(typedEnv, aad, "refresh-secret-alpha", 1);

    expect(enc1.keyVersion).toBe(1);
    expect(enc1.ciphertext).not.toBe(enc2.ciphertext);
    expect(await decryptRefreshToken(typedEnv, aad, enc1.ciphertext, 1)).toBe(
      "refresh-secret-alpha",
    );

    const encV2 = await encryptRefreshToken(typedEnv, aad, "refresh-secret-beta", 2);
    expect(encV2.keyVersion).toBe(2);
    expect(await decryptRefreshToken(typedEnv, aad, encV2.ciphertext, 2)).toBe(
      "refresh-secret-beta",
    );
  });

  it("rejects tampered AAD or ciphertext", async () => {
    const aad = {
      deviceId: "device-1",
      accountId: "acct-1",
      provider: "graph" as const,
      providerSubject: "oid-abc",
    };
    const enc = await encryptRefreshToken(typedEnv, aad, "my-secret", 1);

    await expect(
      decryptRefreshToken(
        typedEnv,
        { ...aad, accountId: "acct-2" },
        enc.ciphertext,
        1,
      ),
    ).rejects.toThrow();

    await expect(
      decryptRefreshToken(
        typedEnv,
        { ...aad, provider: "gmail" },
        enc.ciphertext,
        1,
      ),
    ).rejects.toThrow();

    await expect(
      encryptRefreshToken(
        typedEnv,
        { ...aad, accountId: "bad|id" },
        "my-secret",
        1,
      ),
    ).rejects.toThrow();
  });

  it("computes deterministic keyed HMAC lookup keys and 16-char accountHash", async () => {
    const k1 = await computeWebhookLookupKey(
      typedEnv.WEBHOOK_LOOKUP_HMAC_KEY,
      "  Alice.Smith@Example.COM ",
    );
    const k2 = await computeWebhookLookupKey(
      typedEnv.WEBHOOK_LOOKUP_HMAC_KEY,
      "alice.smith@example.com",
    );
    const k3 = await computeWebhookLookupKey("different-key", "alice.smith@example.com");

    expect(k1).toBe(k2);
    expect(k1).toMatch(/^[0-9a-f]{64}$/);
    expect(k1).not.toBe(k3);

    const hash = await accountHash("gmail", "1092837465");
    expect(hash).toMatch(/^[0-9a-f]{16}$/);
    expect(timingSafeEqualHex(k1, k2)).toBe(true);
    expect(timingSafeEqualHex(k1, k3)).toBe(false);
  });

  it("splits JWT segments, strips PEM headers, and round-trips Base64URL", () => {
    const raw = new Uint8Array([0, 1, 2, 253, 254, 255]);
    const encoded = base64UrlEncode(raw);
    expect(encoded).not.toContain("=");
    expect(base64UrlDecode(encoded)).toEqual(raw);

    const parts = splitJwtSegments("hdr.pld.sig");
    expect(parts.signingInput).toBe("hdr.pld");
    expect(() => splitJwtSegments("bad.jwt")).toThrow();

    const pem = [
      "-----BEGIN ",
      "PRIVATE KEY-----\nAQID\n-----END ",
      "PRIVATE KEY-----",
    ].join("");
    expect(stripPemHeaders(pem)).toEqual(new Uint8Array([1, 2, 3]));
  });

  it("enforces streaming readBoundedText 413 limit without trusting Content-Length", async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(60));
        controller.enqueue(new Uint8Array(60));
        controller.close();
      },
    });
    const req = new Request("https://example.com/test", {
      method: "POST",
      headers: { "Content-Length": "10" },
      body: stream,
    });

    await expect(readBoundedText(req, 100)).rejects.toBeInstanceOf(
      PayloadTooLargeError,
    );

    const okReq = new Request("https://example.com/test", {
      method: "POST",
      body: "hello",
    });
    expect(await readBoundedText(okReq, 10)).toBe("hello");
  });

  it("redacts sensitive fields, emails, query strings, and APNs tokens in logs", async () => {
    const lines: string[] = [];
    const tokenPrefix = await apnsTokenHashPrefix("a".repeat(64));
    expect(tokenPrefix).toMatch(/^[0-9a-f]{8}$/);

    logSecurityEvent(
      {
        event: "auth_failed",
        outcome: "deny",
        path: "/oauth/google/worker?code=secret_code&state=xyz",
        apnsTokenHashPrefix: tokenPrefix,
      },
      {
        email: "user@example.com",
        refresh_token: "1//0gSecret",
        apns_token: "a".repeat(64),
        note: "Failed for user@example.com on https://host/cb?code=123",
      },
      (line) => lines.push(line),
    );

    expect(lines).toHaveLength(1);
    const logged = lines[0] ?? "";
    expect(logged).not.toContain("user@example.com");
    expect(logged).not.toContain("secret_code");
    expect(logged).not.toContain("1//0gSecret");
    expect(logged).not.toContain("a".repeat(64));
    expect(logged).toContain(tokenPrefix);
    expect(logged).toContain("[REDACTED]");
  });

  it("falls back to V1 when TOKEN_ENCRYPTION_KEY_V2 is whitespace-only and redacts snake_case secrets + array elements", async () => {
    const aad = {
      deviceId: "device-ws",
      accountId: "acct-ws",
      provider: "gmail" as const,
      providerSubject: "sub-ws",
    };
    const enc = await encryptRefreshToken(
      {
        TOKEN_ENCRYPTION_KEY_V1: typedEnv.TOKEN_ENCRYPTION_KEY_V1,
        TOKEN_ENCRYPTION_KEY_V2: "   \t\n  ",
      },
      aad,
      "refresh-secret-ws",
    );
    expect(enc.keyVersion).toBe(1);
    expect(await decryptRefreshToken(typedEnv, aad, enc.ciphertext, 1)).toBe("refresh-secret-ws");

    const redacted = redactLogFields({
      auth_code: "secret-auth-code",
      code_verifier: "secret-verifier",
      client_state: "secret-state",
      items: [
        "https://host/cb?code=leak",
        "alice@example.com",
        { auth_code: "nested-code", safe: "ok" },
      ],
    });

    expect(redacted.auth_code).toBe("[REDACTED]");
    expect(redacted.code_verifier).toBe("[REDACTED]");
    expect(redacted.client_state).toBe("[REDACTED]");
    expect(redacted.items).toEqual([
      "https://host/cb?[REDACTED]",
      "[REDACTED_EMAIL]",
      { auth_code: "[REDACTED]", safe: "ok" },
    ]);
  });
});

describe("Bark crypto helpers", () => {
  const e2eeKey = "abcdefghijklmnopqrstuvwxyz-_0123";

  it("encrypts in Bark's AES-256-GCM format with a fresh 12-char IV", async () => {
    const inner = { title: "Rook", body: "Rook unread: 3 ✉" };
    const first = await encryptBarkPayload(e2eeKey, inner);
    const second = await encryptBarkPayload(e2eeKey, inner);

    expect(first.iv).toMatch(/^[A-Za-z0-9_-]{12}$/);
    expect(second.iv).not.toBe(first.iv);
    const sealed = base64Decode(first.ciphertext);
    expect(sealed.byteLength).toBe(
      new TextEncoder().encode(JSON.stringify(inner)).byteLength + 16,
    );

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(e2eeKey),
      { name: "AES-GCM" },
      false,
      ["decrypt"],
    );
    const opened = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: new TextEncoder().encode(first.iv) },
      key,
      sealed,
    );
    expect(JSON.parse(new TextDecoder().decode(opened))).toEqual(inner);
  });

  it("rejects keys that are not exactly 32 printable ASCII characters", async () => {
    const badKeys = ["a".repeat(31), "a".repeat(33), `${"a".repeat(31)} `, `${"a".repeat(31)}é`];
    for (const bad of badKeys) {
      await expect(encryptBarkPayload(bad, {})).rejects.toThrow("Invalid Bark E2EE key");
    }
  });

  it("computes a deterministic 32-byte enrollment proof", async () => {
    const first = await computeEnrollProofHmac("secret-a", "challenge", "{jwk}");
    expect(first.byteLength).toBe(32);
    expect(await computeEnrollProofHmac("secret-a", "challenge", "{jwk}")).toEqual(first);
    expect(await computeEnrollProofHmac("secret-b", "challenge", "{jwk}")).not.toEqual(first);
    expect(await computeEnrollProofHmac("secret-a", "other", "{jwk}")).not.toEqual(first);
    expect(await computeEnrollProofHmac("secret-a", "challenge", "{other}")).not.toEqual(first);
  });

  it("separates the Bark AAD domains and rejects invalid device IDs", () => {
    const decode = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);
    expect(decode(buildBarkConfigAad("device-1"))).toBe("device_secret|device-1|bark_config.v1");
    expect(decode(buildBarkTokenAad("device-1"))).toBe("device_secret|device-1|bark_token.v1");
    for (const build of [buildBarkConfigAad, buildBarkTokenAad]) {
      expect(() => build("")).toThrow();
      expect(() => build("a|b")).toThrow();
    }
  });

  it("derives Bark lookups that differ by value, kind and HMAC key", async () => {
    const base = await computeBarkLookup("hmac-key", "address", "AbC");
    expect(base).toMatch(/^[0-9a-f]{64}$/);
    expect(await computeBarkLookup("hmac-key", "address", "AbC")).toBe(base);
    expect(await computeBarkLookup("hmac-key", "address", "abc")).not.toBe(base);
    expect(await computeBarkLookup("hmac-key", "token", "AbC")).not.toBe(base);
    expect(await computeBarkLookup("other-key", "address", "AbC")).not.toBe(base);
    expect(await computeBarkLookup("hmac-key", "token", "ABCDEF")).toBe(
      await computeBarkLookup("hmac-key", "token", "abcdef"),
    );
  });

  it("truncates an oversize response body without throwing", async () => {
    let cancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(new TextEncoder().encode("x".repeat(60)));
      },
      cancel() {
        cancelled = true;
      },
    });
    expect(await readBoundedPrefix(new Response(stream), 100)).toBe("x".repeat(100));
    expect(cancelled).toBe(true);
    expect(await readBoundedPrefix(new Response("short"), 100)).toBe("short");
    expect(await readBoundedPrefix(new Response(null), 100)).toBe("");
  });

  it("redacts Bark and enrollment secrets, URL fragments and Bark address paths", () => {
    const secretKeys = [
      "device_key",
      "deviceKey",
      "bark_key",
      "barkDeviceKey",
      "bark_e2ee_key",
      "bark_encryption_key",
      "e2ee_key",
      "encryption_key",
      "address_key",
      "addressKey",
      "ciphertext",
      "enroll_secret",
      "enrollSecret",
      "enroll_proof",
      "key_pop_signature",
      "device_token",
    ];
    const redacted = redactLogFields(Object.fromEntries(secretKeys.map((key) => [key, "leak"])));
    for (const key of secretKeys) {
      expect(redacted[key]).toBe("[REDACTED]");
    }

    const address = "A".repeat(43);
    expect(
      redactLogFields({
        both: "https://example.com/cb?code=abc#state=def",
        fragment: "https://example.com/cb#code=abc",
        register: `https://relay.example.com/bark/${address}/register`,
        ping: `failed at /bark/${address}`,
        query: `https://relay.example.com/bark/${address}?devicetoken=abc`,
        deviceId: "device-1",
      }),
    ).toEqual({
      both: "https://example.com/cb?[REDACTED]",
      fragment: "https://example.com/cb#[REDACTED]",
      register: "https://relay.example.com/bark/[REDACTED]/register",
      ping: "failed at /bark/[REDACTED]",
      query: "https://relay.example.com/bark/[REDACTED]?[REDACTED]",
      deviceId: "device-1",
    });
  });
});

describe("outbound URL allowlist", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("accepts allowlisted Google, Microsoft, and APNs URLs", () => {
    const apnsHost = "https://api.sandbox.push.apple.com";
    expect(
      validateOutboundUrl("https://oauth2.googleapis.com/token", apnsHost).hostname,
    ).toBe("oauth2.googleapis.com");
    expect(
      validateOutboundUrl("https://oauth2.googleapis.com/revoke", apnsHost).pathname,
    ).toBe("/revoke");
    expect(
      validateOutboundUrl("https://www.googleapis.com/oauth2/v3/certs", apnsHost)
        .pathname,
    ).toBe("/oauth2/v3/certs");
    expect(
      validateOutboundUrl("https://gmail.googleapis.com/gmail/v1/users/me/labels/INBOX", apnsHost)
        .pathname,
    ).toBe("/gmail/v1/users/me/labels/INBOX");
    expect(
      validateOutboundUrl(
        "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
        apnsHost,
      ).hostname,
    ).toBe("login.microsoftonline.com");
    expect(
      validateOutboundUrl(
        "https://graph.microsoft.com/v1.0/subscriptions/sub_123-abc",
        apnsHost,
      ).pathname,
    ).toBe("/v1.0/subscriptions/sub_123-abc");
    expect(
      validateOutboundUrl(
        `https://api.sandbox.push.apple.com/3/device/${"ab".repeat(32)}`,
        apnsHost,
      ).hostname,
    ).toBe("api.sandbox.push.apple.com");
  });

  it("rejects arbitrary hosts, http, userinfo, custom ports, path traversal, and redirects", () => {
    const apnsHost = "https://api.sandbox.push.apple.com";

    const badUrls = [
      "http://oauth2.googleapis.com/token",
      "https://evil.example.com/token",
      "https://constructor/foo",
      "https://user:pass@oauth2.googleapis.com/token",
      "https://oauth2.googleapis.com:8443/token",
      "https://graph.microsoft.com/v1.0/me",
      "https://graph.microsoft.com/v1.0/subscriptions/../me",
      "https://graph.microsoft.com/v1.0/subscriptions/..?q",
      "https://graph.microsoft.com/v1.0/subscriptions/%2e%2e/me",
      "https://graph.microsoft.com/v1.0/subscriptions/a%2fb",
      `https://api.push.apple.com/3/device/${"ab".repeat(32)}`, // mismatched APNS_HOST
      "https://api.sandbox.push.apple.com/3/device/not-hex",
    ];

    for (const bad of badUrls) {
      expect(() => validateOutboundUrl(bad, apnsHost)).toThrow(AllowlistError);
    }

  });

  it("rejects a redirect without fetching its target", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response("moved", {
        status: 302,
        headers: { Location: "https://evil.example.com/token" },
      }),
    );

    await expect(
      allowlistedFetch(
        "https://oauth2.googleapis.com/token",
        { method: "POST" },
        "https://api.sandbox.push.apple.com",
      ),
    ).rejects.toThrow("Outbound redirect blocked");
    expect(fetchSpy).toHaveBeenCalledOnce();
    expect(fetchSpy.mock.calls[0]?.[1]?.redirect).toBe("manual");
  });

  it("passes a redirect mode that the Workers runtime accepts", async () => {
    const failure = await fetchWithoutRedirects("http://127.0.0.1:1/", {}).then(
      () => null,
      (err: unknown) => String(err),
    );
    expect(failure).not.toBeNull();
    expect(failure).not.toContain("Invalid redirect value");
  });
});
