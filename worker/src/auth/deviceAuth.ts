import {
  base64UrlDecode,
  logSecurityEvent,
  PayloadTooLargeError,
  readBoundedText,
  sha256Hex,
} from "../crypto";
import type { Env } from "../types";

const MAX_SIGNED_BODY_BYTES = 32_768;
const TIMESTAMP_TOLERANCE_SECONDS = 60;
const NONCE_TTL_SECONDS = 180; // >= now + 180 per security constraint
const LAST_SEEN_GRANULARITY_SECONDS = 3600; // at most one last_seen_at write an hour
const NONCE_REGEX = /^[A-Za-z0-9_-]{16,128}$/;
const INTEGER_REGEX = /^-?\d+$/;

export interface AuthenticatedDeviceContext {
  deviceId: string;
  pathname: string;
  bodyText: string;
}

export type DeviceAuthResult =
  | { ok: true; context: AuthenticatedDeviceContext }
  | { ok: false; response: Response };

export function hasUnnormalizedPath(rawUrl: string, parsedPathname: string): boolean {
  if (parsedPathname.includes("//") || parsedPathname.includes("..")) {
    return true;
  }
  const schemeEnd = rawUrl.indexOf("://");
  const pathStart = schemeEnd === -1 ? 0 : rawUrl.indexOf("/", schemeEnd + 3);
  const rawPath = pathStart === -1 ? "/" : (rawUrl.slice(pathStart).split(/[?#]/, 1)[0] ?? "/");
  if (rawPath !== parsedPathname) {
    return true;
  }
  return /(?:\/\/|\.\.|%2f|%2e|%5c|\\)/i.test(rawPath);
}

function rejectAuth(
  reason: string,
  statusCode: number,
  path: string,
  deviceId?: string,
): DeviceAuthResult {
  logSecurityEvent({
    event: "device_auth_rejected",
    outcome: "deny",
    reason,
    deviceId,
    path,
    statusCode,
  });
  return {
    ok: false,
    response: Response.json({ error: reason }, { status: statusCode }),
  };
}

export async function verifySignedDeviceRequest(
  request: Request,
  env: Env,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<DeviceAuthResult> {
  const url = new URL(request.url);
  if (request.url.includes("?") || request.url.includes("#") || url.search !== "") {
    return rejectAuth("unexpected_query_string", 400, url.pathname);
  }
  if (hasUnnormalizedPath(request.url, url.pathname)) {
    return rejectAuth("unnormalized_path", 400, url.pathname);
  }

  let bodyText: string;
  try {
    bodyText = await readBoundedText(request, MAX_SIGNED_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return rejectAuth("payload_too_large", 413, url.pathname);
    }
    return rejectAuth("bad_request", 400, url.pathname);
  }

  const deviceId = request.headers.get("X-Device-Id")?.trim() ?? "";
  const timestampHeader = request.headers.get("X-Timestamp")?.trim() ?? "";
  const nonce = request.headers.get("X-Nonce")?.trim() ?? "";
  const signatureB64Url = request.headers.get("X-Signature")?.trim() ?? "";

  if (!deviceId || !timestampHeader || !nonce || !signatureB64Url) {
    return rejectAuth("missing_auth_headers", 401, url.pathname, deviceId || undefined);
  }

  if (!INTEGER_REGEX.test(timestampHeader)) {
    return rejectAuth("invalid_timestamp", 401, url.pathname, deviceId);
  }
  const timestamp = Number.parseInt(timestampHeader, 10);
  if (!Number.isSafeInteger(timestamp) || Math.abs(nowSec - timestamp) > TIMESTAMP_TOLERANCE_SECONDS) {
    return rejectAuth("timestamp_out_of_window", 401, url.pathname, deviceId);
  }

  if (!NONCE_REGEX.test(nonce)) {
    return rejectAuth("invalid_nonce_format", 401, url.pathname, deviceId);
  }

  let signatureBytes: Uint8Array;
  try {
    signatureBytes = base64UrlDecode(signatureB64Url);
  } catch {
    return rejectAuth("invalid_signature_encoding", 401, url.pathname, deviceId);
  }
  if (signatureBytes.byteLength !== 64) {
    return rejectAuth("invalid_signature_length", 401, url.pathname, deviceId);
  }

  const deviceRow = await env.DB.prepare(
    "SELECT public_key_jwk FROM device_public_keys WHERE device_id = ? AND revoked_at IS NULL",
  )
    .bind(deviceId)
    .first<{ public_key_jwk: string }>();

  if (!deviceRow) {
    return rejectAuth("unknown_device", 401, url.pathname, deviceId);
  }

  let publicKey: CryptoKey;
  try {
    const jwk = JSON.parse(deviceRow.public_key_jwk) as JsonWebKey;
    publicKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch {
    return rejectAuth("invalid_stored_key", 500, url.pathname, deviceId);
  }

  // Canonical string: METHOD\nPATHNAME\nDEVICE_ID\nLOWERCASE_HEX_SHA256(BODY)\nTIMESTAMP\nNONCE
  const bodyDigestHex = await sha256Hex(bodyText);
  const canonicalMessage = [
    request.method.toUpperCase(),
    url.pathname,
    deviceId,
    bodyDigestHex,
    timestampHeader,
    nonce,
  ].join("\n");

  const signatureValid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    signatureBytes,
    new TextEncoder().encode(canonicalMessage),
  );

  // Verify X-Signature BEFORE writing to D1 replay_nonces to prevent unauthenticated D1 write DoS
  if (!signatureValid) {
    return rejectAuth("invalid_signature", 401, url.pathname, deviceId);
  }

  try {
    await env.DB.prepare(
      "INSERT INTO replay_nonces (device_id, nonce, expires_at) VALUES (?, ?, ?)",
    )
      .bind(deviceId, nonce, nowSec + NONCE_TTL_SECONDS)
      .run();
  } catch (err) {
    const message = err instanceof Error ? err.message : "";
    if (message.includes("UNIQUE constraint failed") || message.includes("PRIMARY KEY")) {
      const pruned = await env.DB.prepare(
        "DELETE FROM replay_nonces WHERE device_id = ? AND nonce = ? AND expires_at <= ?",
      )
        .bind(deviceId, nonce, nowSec)
        .run();
      if (pruned.meta.changes > 0) {
        try {
          await env.DB.prepare(
            "INSERT INTO replay_nonces (device_id, nonce, expires_at) VALUES (?, ?, ?)",
          )
            .bind(deviceId, nonce, nowSec + NONCE_TTL_SECONDS)
            .run();
        } catch (retryErr) {
          const retryMsg = retryErr instanceof Error ? retryErr.message : "";
          if (retryMsg.includes("UNIQUE constraint failed") || retryMsg.includes("PRIMARY KEY")) {
            return rejectAuth("nonce_replayed", 401, url.pathname, deviceId);
          }
          return rejectAuth("nonce_store_error", 500, url.pathname, deviceId);
        }
      } else {
        return rejectAuth("nonce_replayed", 401, url.pathname, deviceId);
      }
    } else {
      return rejectAuth("nonce_store_error", 500, url.pathname, deviceId);
    }
  }

  try {
    await env.DB.prepare(
      "UPDATE device_public_keys SET last_seen_at = ? WHERE device_id = ? AND last_seen_at < ?",
    )
      .bind(nowSec, deviceId, nowSec - LAST_SEEN_GRANULARITY_SECONDS)
      .run();
  } catch (err) {
    logSecurityEvent({
      event: "device_last_seen_update_failed",
      outcome: "error",
      reason: err instanceof Error ? err.message : "last_seen_error",
      deviceId,
      path: url.pathname,
    });
  }

  return {
    ok: true,
    context: {
      deviceId,
      pathname: url.pathname,
      bodyText,
    },
  };
}
