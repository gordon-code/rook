import "@abraham/reflection";
import * as x509 from "@peculiar/x509";
import { decode as decodeCbor } from "cborg";
import { APNS_TOKEN_REGEX } from "../apns/client";
import {
  base64Decode,
  base64Encode,
  base64UrlDecode,
  base64UrlEncode,
  logSecurityEvent,
  PayloadTooLargeError,
  readBoundedText,
  sha256Bytes,
  timingSafeEqualBytes,
} from "../crypto";
import type { Env } from "../types";

// Official Apple App Attestation Root CA (https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem)
export const APPLE_APP_ATTEST_ROOT_CA_PEM = [
  "-----BEGIN CERTIFICATE-----",
  "MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw",
  "JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK",
  "QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa",
  "Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv",
  "biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y",
  "bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh",
  "NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au",
  "Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/",
  "MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw",
  "CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn",
  "53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV",
  "oyFraWVIyd/dganmrduC1bmTBGwD",
  "-----END CERTIFICATE-----",
].join("\n");

const MAX_REGISTER_BODY_BYTES = 32_768;
const CHALLENGE_TTL_SECONDS = 300;
const APPLE_ATTEST_NONCE_OID = "1.2.840.113635.100.8.2";

const PROD_AAGUID = new Uint8Array([
  0x61, 0x70, 0x70, 0x61, 0x74, 0x74, 0x65, 0x73, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]); // "appattest\0\0\0\0\0\0\0"
const DEV_AAGUID = new Uint8Array([
  0x61, 0x70, 0x70, 0x61, 0x74, 0x74, 0x65, 0x73, 0x74, 0x64, 0x65, 0x76, 0x65, 0x6c, 0x6f, 0x70,
]); // "appattestdevelop"

interface RegisterRequestBody {
  challenge?: unknown;
  key_id?: unknown;
  attestation?: unknown;
  device_public_key_jwk?: unknown;
  apns_token?: unknown;
}

interface AttestationObject {
  fmt?: unknown;
  attStmt?: {
    x5c?: unknown;
    receipt?: unknown;
  };
  authData?: unknown;
}

export async function canonicalizeP256PublicKeyJwk(input: unknown): Promise<string> {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Invalid device_public_key_jwk: expected object");
  }
  const obj = input as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (
    keys.length !== 4 ||
    obj.kty !== "EC" ||
    obj.crv !== "P-256" ||
    typeof obj.x !== "string" ||
    typeof obj.y !== "string"
  ) {
    throw new Error("Invalid device_public_key_jwk: must contain only kty, crv, x, y for P-256");
  }

  const xBytes = base64UrlDecode(obj.x);
  const yBytes = base64UrlDecode(obj.y);
  if (xBytes.byteLength !== 32 || yBytes.byteLength !== 32) {
    throw new Error("Invalid device_public_key_jwk: x and y must be 32 bytes");
  }
  if (base64UrlEncode(xBytes) !== obj.x || base64UrlEncode(yBytes) !== obj.y) {
    throw new Error("Invalid device_public_key_jwk: non-canonical base64url encoding");
  }

  // Verify curve membership via WebCrypto importKey
  await crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: obj.x, y: obj.y },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );

  // RFC 7638 alphabetical key order, zero whitespace
  return JSON.stringify({
    crv: "P-256",
    kty: "EC",
    x: obj.x,
    y: obj.y,
  });
}

function readDerLength(bytes: Uint8Array, offset: number): { length: number; nextOffset: number } {
  const first = bytes[offset];
  if (first === undefined) {
    throw new Error("Truncated DER length");
  }
  if ((first & 0x80) === 0) {
    return { length: first, nextOffset: offset + 1 };
  }
  const numBytes = first & 0x7f;
  if (numBytes === 0 || numBytes > 4 || offset + 1 + numBytes > bytes.length) {
    throw new Error("Invalid DER length encoding");
  }
  let length = 0;
  for (let i = 0; i < numBytes; i++) {
    const b = bytes[offset + 1 + i];
    if (b === undefined) {
      throw new Error("Truncated DER length bytes");
    }
    length = (length << 8) | b;
  }
  return { length, nextOffset: offset + 1 + numBytes };
}

export function extractAppAttestNonceFromExtension(extValue: Uint8Array): Uint8Array {
  // Expected ASN.1 DER: SEQUENCE (0x30) -> [1] EXPLICIT (0xA1) -> OCTET STRING (0x04) (32 bytes)
  if (extValue[0] !== 0x30) {
    throw new Error("Expected DER SEQUENCE in App Attest nonce extension");
  }
  const seqLen = readDerLength(extValue, 1);
  let pos = seqLen.nextOffset;
  if (pos + seqLen.length !== extValue.length) {
    throw new Error("Invalid DER SEQUENCE length in App Attest nonce extension");
  }

  if (extValue[pos] !== 0xa1) {
    throw new Error("Expected DER [1] tag in App Attest nonce extension");
  }
  const tagLen = readDerLength(extValue, pos + 1);
  pos = tagLen.nextOffset;
  if (pos + tagLen.length > extValue.length) {
    throw new Error("Invalid DER [1] length in App Attest nonce extension");
  }

  if (extValue[pos] !== 0x04) {
    throw new Error("Expected DER OCTET STRING in App Attest nonce extension");
  }
  const octLen = readDerLength(extValue, pos + 1);
  pos = octLen.nextOffset;
  if (octLen.length !== 32 || pos + octLen.length > extValue.length) {
    throw new Error("Expected 32-byte nonce OCTET STRING");
  }
  return extValue.subarray(pos, pos + 32);
}

async function verifyAppleAppAttestStatement(params: {
  attestationB64: string;
  keyIdB64: string;
  challenge: string;
  canonicalPublicKeyJwk: string;
  env: Env;
  rootCaPem: string;
  nowMs: number;
}): Promise<void> {
  const attestationBytes = base64Decode(params.attestationB64);
  const decoded = decodeCbor(attestationBytes) as AttestationObject;

  if (decoded.fmt !== "apple-appattest") {
    throw new Error("Unsupported attestation format");
  }
  if (!decoded.attStmt || !Array.isArray(decoded.attStmt.x5c)) {
    throw new Error("Missing x5c in attestation statement");
  }
  if (decoded.attStmt.x5c.length !== 2) {
    throw new Error("x5c chain length must be exactly 2");
  }

  const x5c = decoded.attStmt.x5c as unknown[];
  const credCertRaw = x5c[0];
  const intermediateCertRaw = x5c[1];
  if (!(credCertRaw instanceof Uint8Array) || !(intermediateCertRaw instanceof Uint8Array)) {
    throw new Error("Invalid x5c certificate bytes");
  }
  if (!(decoded.authData instanceof Uint8Array) || decoded.authData.byteLength < 55) {
    throw new Error("Invalid authData length");
  }

  const authData = decoded.authData;
  const rpIdHash = authData.subarray(0, 32);
  const expectedRpIdHash = await sha256Bytes(
    `${params.env.APNS_TEAM_ID}.${params.env.APNS_BUNDLE_ID}`,
  );
  if (!timingSafeEqualBytes(rpIdHash, expectedRpIdHash)) {
    throw new Error("rpIdHash mismatch");
  }

  const b33 = authData[33] ?? 0;
  const b34 = authData[34] ?? 0;
  const b35 = authData[35] ?? 0;
  const b36 = authData[36] ?? 0;
  const signCount = ((b33 << 24) | (b34 << 16) | (b35 << 8) | b36) >>> 0;
  if (signCount !== 0) {
    throw new Error("Initial App Attest signCount must be 0");
  }

  const aaguid = authData.subarray(37, 53);
  const isProdAaguid = timingSafeEqualBytes(aaguid, PROD_AAGUID);
  const isDevAaguid =
    params.env.ENVIRONMENT === "dev" && timingSafeEqualBytes(aaguid, DEV_AAGUID);
  if (!isProdAaguid && !isDevAaguid) {
    throw new Error("Invalid or disallowed App Attest AAGUID");
  }

  const credIdLen = ((authData[53] ?? 0) << 8) | (authData[54] ?? 0);
  if (credIdLen !== 32 || authData.byteLength < 55 + credIdLen) {
    throw new Error("Invalid credentialId length");
  }
  const credentialId = authData.subarray(55, 55 + credIdLen);
  if (base64Encode(credentialId) !== params.keyIdB64) {
    throw new Error("credentialId does not match key_id");
  }

  // Parse X.509 certificates and verify chain
  const leafCert = new x509.X509Certificate(credCertRaw);
  const intermediateCert = new x509.X509Certificate(intermediateCertRaw);
  const rootCert = new x509.X509Certificate(params.rootCaPem);

  const now = new Date(params.nowMs);
  for (const cert of [leafCert, intermediateCert, rootCert]) {
    if (now < cert.notBefore || now > cert.notAfter) {
      throw new Error("Certificate outside validity window");
    }
  }

  const interBasic = intermediateCert.getExtension(x509.BasicConstraintsExtension);
  if (!interBasic?.ca) {
    throw new Error("Intermediate certificate must have BasicConstraints cA=true");
  }
  const leafBasic = leafCert.getExtension(x509.BasicConstraintsExtension);
  if (leafBasic?.ca) {
    throw new Error("Leaf certificate must not have BasicConstraints cA=true");
  }

  const interKeyUsage = intermediateCert.getExtension(x509.KeyUsagesExtension);
  if (!interKeyUsage || (interKeyUsage.usages & x509.KeyUsageFlags.keyCertSign) === 0) {
    throw new Error("Intermediate certificate missing keyCertSign KeyUsage");
  }

  if (leafCert.issuer !== intermediateCert.subject) {
    throw new Error("Leaf certificate issuer does not match intermediate subject");
  }
  if (intermediateCert.issuer !== rootCert.subject) {
    throw new Error("Intermediate certificate issuer does not match root subject");
  }

  const leafSigOk = await leafCert.verify({ publicKey: intermediateCert.publicKey, date: now });
  if (!leafSigOk) {
    throw new Error("Leaf certificate signature verification failed");
  }
  const interSigOk = await intermediateCert.verify({ publicKey: rootCert.publicKey, date: now });
  if (!interSigOk) {
    throw new Error("Intermediate certificate signature verification failed");
  }

  // Verify key_id == Base64(SHA-256(x963CredCertPublicKey))
  const leafWebKey = await leafCert.publicKey.export(crypto);
  const rawPubKey = new Uint8Array(
    (await crypto.subtle.exportKey("raw", leafWebKey)) as ArrayBuffer,
  );
  const computedKeyId = base64Encode(await sha256Bytes(rawPubKey));
  if (computedKeyId !== params.keyIdB64) {
    throw new Error("Leaf public key hash does not match key_id");
  }

  // Verify nonce extension OID 1.2.840.113635.100.8.2
  const nonceExt = leafCert.getExtension(APPLE_ATTEST_NONCE_OID);
  if (!nonceExt) {
    throw new Error("Missing App Attest nonce extension");
  }
  const certNonce = extractAppAttestNonceFromExtension(new Uint8Array(nonceExt.value));

  const clientDataHash = await sha256Bytes(
    `${params.challenge}|${params.canonicalPublicKeyJwk}`,
  );
  const combined = new Uint8Array(authData.byteLength + clientDataHash.byteLength);
  combined.set(authData, 0);
  combined.set(clientDataHash, authData.byteLength);
  const expectedNonce = await sha256Bytes(combined);

  if (!timingSafeEqualBytes(certNonce, expectedNonce)) {
    throw new Error("App Attest nonce mismatch");
  }
}

export async function handleChallenge(env: Env): Promise<Response> {
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + CHALLENGE_TTL_SECONDS;
  const challenge = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));

  await env.DB.prepare("DELETE FROM attest_challenges WHERE expires_at <= ?")
    .bind(now)
    .run();
  await env.DB.prepare("INSERT INTO attest_challenges (challenge, expires_at) VALUES (?, ?)")
    .bind(challenge, expiresAt)
    .run();

  return Response.json({ challenge, expiresAt }, { status: 200 });
}

export async function handleRegister(
  request: Request,
  env: Env,
  options?: { rootCaPem?: string; nowMs?: number },
): Promise<Response> {
  let rawBody: string;
  try {
    rawBody = await readBoundedText(request, MAX_REGISTER_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      logSecurityEvent({
        event: "device_register_rejected",
        outcome: "deny",
        reason: "payload_too_large",
        path: "/v1/devices/register",
        statusCode: 413,
      });
      return Response.json({ error: "payload_too_large" }, { status: 413 });
    }
    return Response.json({ error: "bad_request" }, { status: 400 });
  }

  let body: RegisterRequestBody;
  try {
    const parsed: unknown = JSON.parse(rawBody);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return Response.json({ error: "invalid_json" }, { status: 400 });
    }
    body = parsed;
  } catch {
    return Response.json({ error: "invalid_json" }, { status: 400 });
  }

  if (
    typeof body.challenge !== "string" ||
    body.challenge.length === 0 ||
    typeof body.key_id !== "string" ||
    body.key_id.length === 0
  ) {
    return Response.json({ error: "invalid_request" }, { status: 400 });
  }

  let apnsToken: string | null = null;
  if (body.apns_token !== undefined && body.apns_token !== null) {
    if (typeof body.apns_token !== "string" || !APNS_TOKEN_REGEX.test(body.apns_token)) {
      logSecurityEvent({
        event: "device_register_rejected",
        outcome: "deny",
        reason: "invalid_apns_token",
        path: "/v1/devices/register",
        statusCode: 400,
      });
      return Response.json({ error: "invalid_apns_token" }, { status: 400 });
    }
    apnsToken = body.apns_token;
  }

  let canonicalPublicKeyJwk: string;
  try {
    canonicalPublicKeyJwk = await canonicalizeP256PublicKeyJwk(body.device_public_key_jwk);
  } catch {
    logSecurityEvent({
      event: "device_register_rejected",
      outcome: "deny",
      reason: "invalid_public_key_jwk",
      path: "/v1/devices/register",
      statusCode: 400,
    });
    return Response.json({ error: "invalid_public_key_jwk" }, { status: 400 });
  }

  const nowMs = options?.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  // Atomically consume single-use challenge and prune expired challenges
  const consumed = await env.DB.prepare(
    "DELETE FROM attest_challenges WHERE challenge = ? AND expires_at > ? RETURNING challenge",
  )
    .bind(body.challenge, nowSec)
    .first<{ challenge: string }>();

  await env.DB.prepare("DELETE FROM attest_challenges WHERE expires_at <= ?")
    .bind(nowSec)
    .run();

  if (!consumed) {
    logSecurityEvent({
      event: "device_register_rejected",
      outcome: "deny",
      reason: "invalid_or_expired_challenge",
      path: "/v1/devices/register",
      statusCode: 401,
    });
    return Response.json({ error: "invalid_challenge" }, { status: 401 });
  }

  const simulatorBypassEnabled =
    env.ENVIRONMENT === "dev" && env.ALLOW_SIMULATOR_ATTEST_BYPASS === "true";

  if (!simulatorBypassEnabled) {
    if (typeof body.attestation !== "string" || body.attestation.length === 0) {
      logSecurityEvent({
        event: "device_register_rejected",
        outcome: "deny",
        reason: "missing_attestation",
        path: "/v1/devices/register",
        statusCode: 401,
      });
      return Response.json({ error: "attestation_failed" }, { status: 401 });
    }

    try {
      await verifyAppleAppAttestStatement({
        attestationB64: body.attestation,
        keyIdB64: body.key_id,
        challenge: body.challenge,
        canonicalPublicKeyJwk,
        env,
        rootCaPem: options?.rootCaPem ?? APPLE_APP_ATTEST_ROOT_CA_PEM,
        nowMs,
      });
    } catch (err) {
      logSecurityEvent({
        event: "device_register_rejected",
        outcome: "deny",
        reason: err instanceof Error ? err.message : "attestation_failed",
        path: "/v1/devices/register",
        statusCode: 401,
      });
      return Response.json({ error: "attestation_failed" }, { status: 401 });
    }
  }

  const deviceId = crypto.randomUUID();
  try {
    await env.DB.prepare(
      "INSERT INTO device_public_keys (device_id, public_key_jwk, attest_key_id, created_at) VALUES (?, ?, ?, ?)",
    )
      .bind(deviceId, canonicalPublicKeyJwk, body.key_id, nowSec)
      .run();
  } catch (err) {
    const message = err instanceof Error ? err.message : "";
    if (message.includes("UNIQUE constraint failed")) {
      logSecurityEvent({
        event: "device_register_conflict",
        outcome: "deny",
        reason: "duplicate_key_or_attest_id",
        path: "/v1/devices/register",
        statusCode: 409,
      });
      return Response.json({ error: "key_already_registered" }, { status: 409 });
    }
    return Response.json({ error: "internal_error" }, { status: 500 });
  }

  if (apnsToken !== null) {
    try {
      const doId = env.USER_RELAY_DO.idFromName(deviceId);
      const stub = env.USER_RELAY_DO.get(doId);
      await stub.setApnsToken(apnsToken, nowSec, deviceId);
    } catch {
      // Roll back D1 row so attest_key_id is not burned on transient DO failure
      await env.DB.prepare("DELETE FROM device_public_keys WHERE device_id = ?")
        .bind(deviceId)
        .run();
      logSecurityEvent({
        event: "device_register_rollback",
        outcome: "error",
        reason: "do_apns_token_store_failed",
        deviceId,
        path: "/v1/devices/register",
        statusCode: 503,
      });
      return Response.json({ error: "service_unavailable" }, { status: 503 });
    }
  }

  logSecurityEvent({
    event: "device_registered",
    outcome: "allow",
    deviceId,
    path: "/v1/devices/register",
    statusCode: 201,
  });

  return Response.json({ deviceId }, { status: 201 });
}
