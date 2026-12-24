import {
  base64UrlDecode,
  base64UrlEncode,
  computeEnrollProofHmac,
  logSecurityEvent,
  PayloadTooLargeError,
  readBoundedText,
  timingSafeEqualBytes,
} from "../crypto";
import type { Env } from "../types";

const MAX_REGISTER_BODY_BYTES = 32_768;
const CHALLENGE_TTL_SECONDS = 300;
const CHALLENGE_REGEX = /^[A-Za-z0-9_-]{32,128}$/;
const MIN_ENROLL_SECRET_LENGTH = 32;
const DEFAULT_MAX_ENROLLED_DEVICES = 5;

interface RegisterRequestBody {
  challenge?: unknown;
  device_public_key_jwk?: unknown;
  enroll_proof?: unknown;
  key_pop_signature?: unknown;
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

function reject(event: string, path: string, status: number, error: string): Response {
  logSecurityEvent({ event, outcome: "deny", reason: error, path, statusCode: status });
  return Response.json({ error }, { status });
}

function enrollmentUnavailable(env: Env, path: string): Response | null {
  if (env.ENROLLMENT_ENABLED?.trim().toLowerCase() === "false") {
    return reject("device_register_rejected", path, 403, "enrollment_disabled");
  }
  if (!env.ENROLL_SECRET || env.ENROLL_SECRET.trim().length < MIN_ENROLL_SECRET_LENGTH) {
    return reject("device_register_rejected", path, 503, "enrollment_not_configured");
  }
  return null;
}

export async function handleChallenge(env: Env): Promise<Response> {
  const unavailable = enrollmentUnavailable(env, "/v1/devices/challenge");
  if (unavailable) {
    return unavailable;
  }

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

export async function verifyEnrollmentProofs(params: {
  enrollSecret: string;
  challenge: string;
  canonicalPublicKeyJwk: string;
  enrollProof: Uint8Array;
  keyPopSignature: Uint8Array;
}): Promise<"ok" | "invalid_enroll_proof" | "invalid_key_pop_signature"> {
  const expected = await computeEnrollProofHmac(
    params.enrollSecret,
    params.challenge,
    params.canonicalPublicKeyJwk,
  );
  if (!timingSafeEqualBytes(params.enrollProof, expected)) {
    return "invalid_enroll_proof";
  }

  // Raw IEEE P1363 signature: r || s
  if (params.keyPopSignature.byteLength !== 64) {
    return "invalid_key_pop_signature";
  }
  try {
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      JSON.parse(params.canonicalPublicKeyJwk) as JsonWebKey,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const message = `REGISTER\n/v1/devices/register\n${params.challenge}\n${params.canonicalPublicKeyJwk}`;
    const verified = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      params.keyPopSignature,
      new TextEncoder().encode(message),
    );
    return verified ? "ok" : "invalid_key_pop_signature";
  } catch {
    return "invalid_key_pop_signature";
  }
}

function decodeExactBytes(value: unknown, length: number): Uint8Array | null {
  if (typeof value !== "string") {
    return null;
  }
  try {
    const bytes = base64UrlDecode(value);
    return bytes.byteLength === length ? bytes : null;
  } catch {
    return null;
  }
}

function maxEnrolledDevices(env: Env): number {
  const raw = env.MAX_ENROLLED_DEVICES?.trim() ?? "";
  const parsed = /^\d+$/.test(raw) ? Number(raw) : 0;
  return parsed > 0 ? parsed : DEFAULT_MAX_ENROLLED_DEVICES;
}

/** Blocks the device at once: signed requests and Bark calls stop matching its row. */
export async function revokeDevice(env: Env, deviceId: string): Promise<void> {
  await env.DB.prepare(
    "UPDATE device_public_keys SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL",
  )
    .bind(Math.floor(Date.now() / 1000), deviceId)
    .run();
}

// The row goes last, so that the daily cron retries a teardown that failed.
export async function retireDevice(env: Env, deviceId: string): Promise<void> {
  await revokeDevice(env, deviceId);
  const stub = env.USER_RELAY_DO.get(env.USER_RELAY_DO.idFromName(deviceId));
  await stub.teardownDevice(deviceId);
  await env.DB.prepare("DELETE FROM device_public_keys WHERE device_id = ?")
    .bind(deviceId)
    .run();
}

/** Retires devices whose rows are already revoked. Failures are logged and left to the cron. */
export async function retireRevokedDevices(
  env: Env,
  rows: ReadonlyArray<{ device_id: string }>,
): Promise<void> {
  for (const { device_id: deviceId } of rows) {
    try {
      await retireDevice(env, deviceId);
    } catch (err) {
      logSecurityEvent({
        event: "device_retire_failed",
        outcome: "error",
        reason: err instanceof Error ? err.message : "retire_error",
        deviceId,
      });
    }
  }
}

export async function handleRegister(request: Request, env: Env): Promise<Response> {
  const path = "/v1/devices/register";
  const rejected = "device_register_rejected";

  const unavailable = enrollmentUnavailable(env, path);
  if (unavailable) {
    return unavailable;
  }

  let rawBody: string;
  try {
    rawBody = await readBoundedText(request, MAX_REGISTER_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return reject(rejected, path, 413, "payload_too_large");
    }
    return reject(rejected, path, 400, "invalid_request");
  }

  let body: RegisterRequestBody;
  try {
    const parsed: unknown = JSON.parse(rawBody);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return reject(rejected, path, 400, "invalid_json");
    }
    body = parsed;
  } catch {
    return reject(rejected, path, 400, "invalid_json");
  }

  const challenge = body.challenge;
  const enrollProof = decodeExactBytes(body.enroll_proof, 32);
  const keyPopSignature = decodeExactBytes(body.key_pop_signature, 64);
  if (
    typeof challenge !== "string" ||
    !CHALLENGE_REGEX.test(challenge) ||
    !enrollProof ||
    !keyPopSignature
  ) {
    return reject(rejected, path, 400, "invalid_request");
  }

  let canonicalPublicKeyJwk: string;
  try {
    canonicalPublicKeyJwk = await canonicalizeP256PublicKeyJwk(body.device_public_key_jwk);
  } catch {
    return reject(rejected, path, 400, "invalid_public_key_jwk");
  }

  const verdict = await verifyEnrollmentProofs({
    enrollSecret: env.ENROLL_SECRET?.trim() ?? "",
    challenge,
    canonicalPublicKeyJwk,
    enrollProof,
    keyPopSignature,
  });
  if (verdict !== "ok") {
    return reject(rejected, path, 401, verdict);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  // Atomically consume the single-use challenge
  const consumed = await env.DB.prepare(
    "DELETE FROM attest_challenges WHERE challenge = ? AND expires_at > ? RETURNING challenge",
  )
    .bind(challenge, nowSec)
    .first<{ challenge: string }>();
  if (!consumed) {
    return reject(rejected, path, 401, "invalid_challenge");
  }

  const deviceId = crypto.randomUUID();
  try {
    // One statement, so parallel registrations cannot pass the cap together.
    const inserted = await env.DB.prepare(
      `INSERT INTO device_public_keys (device_id, public_key_jwk, created_at, last_seen_at)
       SELECT ?, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM device_public_keys WHERE revoked_at IS NULL) < ?`,
    )
      .bind(deviceId, canonicalPublicKeyJwk, nowSec, nowSec, maxEnrolledDevices(env))
      .run();
    if (inserted.meta.changes === 0) {
      return reject(rejected, path, 403, "device_limit_reached");
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : "";
    if (message.includes("UNIQUE constraint failed")) {
      return reject("device_register_conflict", path, 409, "device_already_registered");
    }
    return Response.json({ error: "internal_error" }, { status: 500 });
  }

  logSecurityEvent({
    event: "device_registered",
    outcome: "allow",
    deviceId,
    path,
    statusCode: 201,
  });

  return Response.json({ device_id: deviceId }, { status: 201 });
}
