import type { BarkConfig, ProviderKind, SecurityAuditEvent } from "./types";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

// Rook's secret Bark address: 32 random bytes, Base64URL.
export const BARK_ADDRESS_KEY_REGEX = /^[A-Za-z0-9_-]{43}$/;
export const BARK_E2EE_KEY_REGEX = /^[\x21-\x7e]{32}$/;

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

function buildDeviceSecretAad(deviceId: string, purpose: string): Uint8Array {
  if (deviceId.length === 0 || deviceId.includes("|")) {
    throw new Error("Invalid AAD component");
  }
  return textEncoder.encode(`device_secret|${deviceId}|${purpose}`);
}

export function buildBarkConfigAad(deviceId: string): Uint8Array {
  return buildDeviceSecretAad(deviceId, "bark_config.v1");
}

export function buildBarkTokenAad(deviceId: string): Uint8Array {
  return buildDeviceSecretAad(deviceId, "bark_token.v1");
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

async function encryptWithAad(
  env: TokenEncryptionKeyEnv,
  aad: Uint8Array,
  plaintext: string,
  requestedVersion?: 1 | 2,
): Promise<{ ciphertext: string; keyVersion: number }> {
  const keyVersion = requestedVersion ?? (env.TOKEN_ENCRYPTION_KEY_V2?.trim() ? 2 : 1);
  const rawKey = resolveEncryptionKeyForVersion(env, keyVersion);
  const key = await importAesGcmKey(rawKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    key,
    textEncoder.encode(plaintext),
  );

  return {
    ciphertext: `${base64UrlEncode(iv)}.${base64UrlEncode(new Uint8Array(encrypted))}`,
    keyVersion,
  };
}

async function decryptWithAad(
  env: TokenEncryptionKeyEnv,
  aad: Uint8Array,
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

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    key,
    ciphertext,
  );
  return textDecoder.decode(decrypted);
}

export async function encryptRefreshToken(
  env: TokenEncryptionKeyEnv,
  aadParams: TokenAadParams,
  plaintextToken: string,
  requestedVersion?: 1 | 2,
): Promise<{ ciphertext: string; keyVersion: number }> {
  return encryptWithAad(env, buildTokenAad(aadParams), plaintextToken, requestedVersion);
}

export async function decryptRefreshToken(
  env: TokenEncryptionKeyEnv,
  aadParams: TokenAadParams,
  storedCiphertext: string,
  keyVersion: number,
): Promise<string> {
  return decryptWithAad(env, buildTokenAad(aadParams), storedCiphertext, keyVersion);
}

export async function encryptBarkConfig(
  env: TokenEncryptionKeyEnv,
  deviceId: string,
  config: BarkConfig,
): Promise<{ ciphertext: string; keyVersion: number }> {
  return encryptWithAad(env, buildBarkConfigAad(deviceId), JSON.stringify(config));
}

export async function decryptBarkConfig(
  env: TokenEncryptionKeyEnv,
  deviceId: string,
  ciphertext: string,
  keyVersion: number,
): Promise<BarkConfig> {
  const plaintext = await decryptWithAad(env, buildBarkConfigAad(deviceId), ciphertext, keyVersion);
  return JSON.parse(plaintext) as BarkConfig;
}

export async function encryptBarkToken(
  env: TokenEncryptionKeyEnv,
  deviceId: string,
  token: string,
): Promise<{ ciphertext: string; keyVersion: number }> {
  return encryptWithAad(env, buildBarkTokenAad(deviceId), token);
}

export async function decryptBarkToken(
  env: TokenEncryptionKeyEnv,
  deviceId: string,
  ciphertext: string,
  keyVersion: number,
): Promise<string> {
  return decryptWithAad(env, buildBarkTokenAad(deviceId), ciphertext, keyVersion);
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

async function hmacSha256(keyRaw: string, data: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(keyRaw),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, textEncoder.encode(data));
  return new Uint8Array(sig);
}

export async function computeWebhookLookupKey(
  hmacKeyRaw: string,
  email: string,
): Promise<string> {
  const normalizedEmail = email.trim().toLowerCase();
  if (normalizedEmail.length === 0) {
    throw new Error("Email must not be empty");
  }
  return bytesToHex(await hmacSha256(hmacKeyRaw, normalizedEmail));
}

export async function computeEnrollProofHmac(
  enrollSecret: string,
  challenge: string,
  canonicalPublicKeyJwk: string,
): Promise<Uint8Array> {
  return hmacSha256(enrollSecret, `${challenge}|${canonicalPublicKeyJwk}`);
}

export async function computeBarkLookup(
  lookupHmacKey: string,
  kind: "address" | "token",
  value: string,
): Promise<string> {
  const normalized = kind === "token" ? value.toLowerCase() : value;
  return bytesToHex(await hmacSha256(lookupHmacKey, `bark_${kind}|${normalized}`));
}

export async function encryptBarkPayload(
  barkE2eeKey: string,
  innerPayload: Record<string, unknown>,
): Promise<{ ciphertext: string; iv: string }> {
  if (!BARK_E2EE_KEY_REGEX.test(barkE2eeKey)) {
    throw new Error("Invalid Bark E2EE key");
  }
  // Bark uses the key and IV strings' own bytes: a 32-byte AES-256 key and a 12-byte GCM nonce.
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(barkE2eeKey),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const iv = base64UrlEncode(crypto.getRandomValues(new Uint8Array(9)));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: textEncoder.encode(iv), tagLength: 128 },
    key,
    textEncoder.encode(JSON.stringify(innerPayload)),
  );
  return { ciphertext: base64Encode(new Uint8Array(encrypted)), iv };
}

export async function apnsTokenHashPrefix(apnsToken: string): Promise<string> {
  const hex = await sha256Hex(apnsToken);
  return hex.slice(0, 8);
}

async function readStreamPrefix(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<{ text: string; truncated: boolean }> {
  if (!body) {
    return { text: "", truncated: false };
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let truncated = false;

  try {
    let result = await reader.read();
    while (!result.done) {
      const value = result.value;
      const remaining = maxBytes - totalBytes;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        totalBytes = maxBytes;
        truncated = true;
        await reader.cancel().catch(() => undefined);
        break;
      }
      totalBytes += value.byteLength;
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
  return { text: textDecoder.decode(combined), truncated };
}

export async function readBoundedText(request: Request, maxBytes: number): Promise<string> {
  const { text, truncated } = await readStreamPrefix(request.body, maxBytes);
  if (truncated) {
    throw new PayloadTooLargeError(maxBytes);
  }
  return text;
}

export async function readBoundedPrefix(response: Response, maxBytes: number): Promise<string> {
  const { text } = await readStreamPrefix(response.body, maxBytes);
  return text;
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
  /token|authorization|secret|password|email|authcode|auth_code|codeverifier|code_verifier|clientstate|client_state|apns_token|apnstoken|subject|device_?(?:key|token)|bark_?(?:device_?|e2ee_|encryption_?)?key|e2ee_?key|encryption_?key|address_?key|ciphertext|enroll_?(?:secret|proof)|key_?pop_?signature/i;

function redactString(value: string): string {
  // Strip query strings, fragments and Bark address keys, and redact email-like patterns
  const withoutSecrets = value
    .replace(/\?[^\s]*/g, "?[REDACTED]")
    .replace(/#[^\s"'<>]+/g, "#[REDACTED]")
    .replace(/\/bark\/[^/\s"'<>?#]+/g, "/bark/[REDACTED]");
  return withoutSecrets.replace(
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
