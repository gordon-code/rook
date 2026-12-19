import type { ProviderKind, SecurityAuditEvent } from "./types";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export class PayloadTooLargeError extends Error {
  readonly status = 413;
  constructor(maxBytes: number) {
    super(`Request body exceeds ${String(maxBytes)} bytes`);
    this.name = "PayloadTooLargeError";
  }
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new Error("Invalid Base64URL string");
  }
  const padLength = (4 - (input.length % 4)) % 4;
  if (padLength === 3) {
    throw new Error("Invalid Base64URL length");
  }
  const base64 = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLength);
  const binary = atob(base64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function base64Encode(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64Decode(input: string): Uint8Array {
  const cleaned = input.replace(/\s+/g, "");
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function splitJwtSegments(jwt: string): {
  headerB64: string;
  payloadB64: string;
  signatureB64: string;
  signingInput: string;
} {
  const parts = jwt.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new Error("Malformed JWT structure");
  }
  return {
    headerB64: parts[0],
    payloadB64: parts[1],
    signatureB64: parts[2],
    signingInput: `${parts[0]}.${parts[1]}`,
  };
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    out[i / 2] = Number.parseInt(hex.slice(i, i + 2), 16);
  }
  return out;
}

export async function sha256Bytes(data: Uint8Array | string): Promise<Uint8Array> {
  const input = typeof data === "string" ? textEncoder.encode(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", input);
  return new Uint8Array(digest);
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  return bytesToHex(await sha256Bytes(data));
}

export async function accountHash(
  provider: ProviderKind,
  providerSubject: string,
): Promise<string> {
  const hex = await sha256Hex(`${provider}|${providerSubject}`);
  return hex.slice(0, 16);
}

export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  return crypto.subtle.timingSafeEqual(a, b);
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length % 2 !== 0) {
    return false;
  }
  try {
    return timingSafeEqualBytes(hexToBytes(a.toLowerCase()), hexToBytes(b.toLowerCase()));
  } catch {
    return false;
  }
}

export function decodeKey32Bytes(raw: string): Uint8Array {
  const trimmed = raw.trim();
  let bytes: Uint8Array;
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    bytes = hexToBytes(trimmed);
  } else if (/^[A-Za-z0-9_-]+={0,2}$/.test(trimmed)) {
    bytes = base64UrlDecode(trimmed.replace(/=+$/g, ""));
  } else {
    bytes = base64Decode(trimmed);
  }
  if (bytes.byteLength !== 32) {
    throw new Error(`Encryption key must be exactly 32 bytes (got ${String(bytes.byteLength)})`);
  }
  return bytes;
}

async function importAesGcmKey(rawKey: string): Promise<CryptoKey> {
  const keyBytes = decodeKey32Bytes(rawKey);
  return crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export interface TokenAadParams {
  deviceId: string;
  accountId: string;
  provider: ProviderKind;
  providerSubject: string;
}

export function buildTokenAad(params: TokenAadParams): Uint8Array {
  const fields = [params.deviceId, params.accountId, params.provider, params.providerSubject];
  for (const field of fields) {
    if (field.length === 0 || field.includes("|")) {
      throw new Error("Invalid AAD component");
    }
  }
  return textEncoder.encode(fields.join("|"));
}

type TokenEncryptionKeyEnv = {
  TOKEN_ENCRYPTION_KEY_V1: string;
  TOKEN_ENCRYPTION_KEY_V2?: string | undefined;
};

function resolveEncryptionKeyForVersion(
  env: TokenEncryptionKeyEnv,
  version: number,
): string {
  if (version === 1) {
    return env.TOKEN_ENCRYPTION_KEY_V1;
  }
  if (version === 2 && env.TOKEN_ENCRYPTION_KEY_V2 && env.TOKEN_ENCRYPTION_KEY_V2.trim() !== "") {
    return env.TOKEN_ENCRYPTION_KEY_V2;
  }
  throw new Error(`Unsupported token encryption key version: ${String(version)}`);
}

export async function encryptRefreshToken(
  env: TokenEncryptionKeyEnv,
  aadParams: TokenAadParams,
  plaintextToken: string,
  requestedVersion?: 1 | 2,
): Promise<{ ciphertext: string; keyVersion: number }> {
  const keyVersion = requestedVersion ?? (env.TOKEN_ENCRYPTION_KEY_V2?.trim() ? 2 : 1);
  const rawKey = resolveEncryptionKeyForVersion(env, keyVersion);
  const key = await importAesGcmKey(rawKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = buildTokenAad(aadParams);

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    key,
    textEncoder.encode(plaintextToken),
  );

  return {
    ciphertext: `${base64UrlEncode(iv)}.${base64UrlEncode(new Uint8Array(encrypted))}`,
    keyVersion,
  };
}

export async function decryptRefreshToken(
  env: TokenEncryptionKeyEnv,
  aadParams: TokenAadParams,
  storedCiphertext: string,
  keyVersion: number,
): Promise<string> {
  const parts = storedCiphertext.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error("Malformed encrypted token envelope");
  }
  const iv = base64UrlDecode(parts[0]);
  if (iv.byteLength !== 12) {
    throw new Error("Invalid AES-GCM IV length");
  }
  const ciphertext = base64UrlDecode(parts[1]);
  const rawKey = resolveEncryptionKeyForVersion(env, keyVersion);
  const key = await importAesGcmKey(rawKey);
  const aad = buildTokenAad(aadParams);

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    key,
    ciphertext,
  );
  return textDecoder.decode(decrypted);
}

export function stripPemHeaders(pem: string): Uint8Array {
  const base64Body = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  if (base64Body.length === 0) {
    throw new Error("Empty PEM payload");
  }
  return base64Decode(base64Body);
}

export async function computeWebhookLookupKey(
  hmacKeyRaw: string,
  email: string,
): Promise<string> {
  const normalizedEmail = email.trim().toLowerCase();
  if (normalizedEmail.length === 0) {
    throw new Error("Email must not be empty");
  }
  const keyBytes = textEncoder.encode(hmacKeyRaw);
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, textEncoder.encode(normalizedEmail));
  return bytesToHex(new Uint8Array(sig));
}

export async function apnsTokenHashPrefix(apnsToken: string): Promise<string> {
  const hex = await sha256Hex(apnsToken);
  return hex.slice(0, 8);
}

export async function readBoundedText(request: Request, maxBytes: number): Promise<string> {
  if (!request.body) {
    return "";
  }
  const reader = request.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    let result = await reader.read();
    while (!result.done) {
      const value = result.value;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
      result = await reader.read();
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return textDecoder.decode(combined);
}

export const CODE_VERIFIER_REGEX = /^[A-Za-z0-9._~-]{43,128}$/;

export function decodeJwtJson(b64Url: string): Record<string, unknown> {
  const bytes = base64UrlDecode(b64Url);
  const parsed: unknown = JSON.parse(textDecoder.decode(bytes));
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("jwt_segment_not_object");
  }
  return parsed as Record<string, unknown>;
}

const SENSITIVE_KEY_PATTERN =
  /token|authorization|secret|password|email|authcode|auth_code|codeverifier|code_verifier|clientstate|client_state|apns_token|apnstoken|subject/i;

function redactString(value: string): string {
  // Strip query strings from any URL-like strings and redact email-like patterns
  const withoutQuery = value.replace(/\?[^\s]*/g, "?[REDACTED]");
  return withoutQuery.replace(
    /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
    "[REDACTED_EMAIL]",
  );
}

function redactValue(value: unknown): unknown {
  if (typeof value === "string") {
    return redactString(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item));
  }
  if (value !== null && typeof value === "object") {
    return redactLogFields(value as Record<string, unknown>);
  }
  return value;
}

export function redactLogFields(input: Record<string, unknown>): Record<string, unknown> {
  const sanitized: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    if (key === "apnsTokenHashPrefix") {
      sanitized[key] = value;
      continue;
    }
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      sanitized[key] = "[REDACTED]";
      continue;
    }
    sanitized[key] = redactValue(value);
  }
  return sanitized;
}

export function logSecurityEvent(
  audit: SecurityAuditEvent,
  extra: Record<string, unknown> = {},
  sink: (line: string) => void = (line) => {
    console.log(line);
  },
): void {
  const payload = {
    type: "security_audit",
    ts: new Date().toISOString(),
    ...redactLogFields({ ...audit, ...extra }),
  };
  sink(JSON.stringify(payload));
}
