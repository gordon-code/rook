import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  accountHash,
  apnsTokenHashPrefix,
  base64UrlDecode,
  base64UrlEncode,
  computeWebhookLookupKey,
  decryptRefreshToken,
  encryptRefreshToken,
  logSecurityEvent,
  PayloadTooLargeError,
  readBoundedText,
  redactLogFields,
  splitJwtSegments,
  stripPemHeaders,
  timingSafeEqualHex,
} from "../src/crypto";
import {
  AllowlistError,
  allowlistedFetch,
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

  it("rejects arbitrary hosts, http, userinfo, custom ports, path traversal, and redirects", async () => {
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

    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation((_input, init) => {
        expect(init?.redirect).toBe("error");
        return Promise.reject(new TypeError("redirect mode is set to error"));
      });

    // redirect: "error" causes fetch to reject on 3xx in Workers
    await expect(
      allowlistedFetch(
        "https://oauth2.googleapis.com/token",
        { method: "POST" },
        apnsHost,
      ),
    ).rejects.toThrow();
    expect(fetchSpy).toHaveBeenCalledOnce();
  });
});
