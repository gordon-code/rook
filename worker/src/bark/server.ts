// The two endpoints the Bark app calls. Bark sends no credentials: the random address key in
// the path is the credential, and the URL also carries the push token. Never log either.
import { hasUnnormalizedPath } from "../auth/deviceAuth";
import { retireRevokedDevices } from "../auth/deviceRegister";
import {
  apnsTokenHashPrefix,
  BARK_ADDRESS_KEY_REGEX,
  computeBarkLookup,
  logSecurityEvent,
} from "../crypto";
import type { Env } from "../types";
import { APNS_TOKEN_REGEX } from "./client";

const BARK_PATH_REGEX = /^\/bark\/([^/]+)\/(ping|register)$/;
// What Bark sends as its token when the user deletes this server from its list.
const DELETED_TOKEN = "deleted";

interface DeviceRow {
  device_id: string;
  created_at: number;
  bark_token_lookup: string | null;
}

function barkResponse(status: number, body: Record<string, unknown>): Response {
  return Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
}

function failure(status: 400 | 404 | 429 | 503, message: string): Response {
  return barkResponse(status, { code: status, message });
}

function success(message: string, data?: Record<string, string>): Response {
  return barkResponse(200, {
    code: 200,
    message,
    timestamp: Math.floor(Date.now() / 1000),
    ...(data ? { data } : {}),
  });
}

async function rateLimited(env: Env, key: string): Promise<boolean> {
  const { success: allowed } = await env.ENROLL_RATE_LIMITER.limit({ key });
  if (!allowed) {
    logSecurityEvent({ event: "rate_limit_exceeded", outcome: "deny", statusCode: 429 });
  }
  return !allowed;
}

export async function handleBarkRequest(request: Request, env: Env): Promise<Response> {
  const ip = request.headers.get("CF-Connecting-IP")?.trim() || "anonymous";
  if (await rateLimited(env, `bark:${ip}`)) {
    return failure(429, "rate limited");
  }

  const url = new URL(request.url);
  const match = BARK_PATH_REGEX.exec(url.pathname);
  const addressKey = match?.[1] ?? "";
  if (
    request.method !== "GET" ||
    !match ||
    hasUnnormalizedPath(request.url, url.pathname) ||
    !BARK_ADDRESS_KEY_REGEX.test(addressKey)
  ) {
    return failure(404, "not found");
  }

  // Answered without a lookup, so it says nothing about which keys exist.
  if (match[2] === "ping") {
    return success("pong");
  }

  try {
    return await handleBarkRegister(url.searchParams, addressKey, env);
  } catch (err) {
    logSecurityEvent({
      event: "bark_register_failed",
      outcome: "error",
      reason: err instanceof Error ? err.message : "register_error",
      path: "bark_register",
      statusCode: 503,
    });
    return failure(503, "unavailable");
  }
}

async function handleBarkRegister(
  params: URLSearchParams,
  addressKey: string,
  env: Env,
): Promise<Response> {
  const deviceToken = params.get("devicetoken") ?? "";
  const deviceType = params.get("device_type");
  const deleted = deviceToken === DELETED_TOKEN;
  if (
    (!deleted && !APNS_TOKEN_REGEX.test(deviceToken)) ||
    (deviceType !== null && deviceType !== "ios")
  ) {
    return failure(400, "bad request");
  }

  const keyLookup = await computeBarkLookup(env.WEBHOOK_LOOKUP_HMAC_KEY, "address", addressKey);
  const row = await env.DB.prepare(
    "SELECT device_id, created_at, bark_token_lookup FROM device_public_keys WHERE bark_key_lookup = ? AND revoked_at IS NULL",
  )
    .bind(keyLookup)
    .first<DeviceRow>();
  if (!row) {
    return failure(404, "not found");
  }
  if (await rateLimited(env, `bark_key:${keyLookup}`)) {
    return failure(429, "rate limited");
  }

  const stub = env.USER_RELAY_DO.get(env.USER_RELAY_DO.idFromName(row.device_id));
  const registered = success("success", {
    key: addressKey,
    device_key: addressKey,
    device_token: deviceToken,
  });

  if (deleted) {
    await stub.deleteBarkToken(row.device_id, keyLookup);
    await env.DB.prepare(
      "UPDATE device_public_keys SET bark_token_lookup = NULL WHERE device_id = ? AND bark_key_lookup = ? AND revoked_at IS NULL",
    )
      .bind(row.device_id, keyLookup)
      .run();
    return registered;
  }

  if (!(await stub.setBarkToken(deviceToken, row.device_id, keyLookup))) {
    return failure(404, "not found");
  }

  const tokenLookup = await computeBarkLookup(env.WEBHOOK_LOOKUP_HMAC_KEY, "token", deviceToken);
  if (row.bark_token_lookup !== tokenLookup) {
    logSecurityEvent({
      event: "bark_token_changed",
      outcome: "allow",
      deviceId: row.device_id,
      apnsTokenHashPrefix: await apnsTokenHashPrefix(deviceToken),
    });
  }
  return (await claimPushToken(env, row, keyLookup, tokenLookup))
    ? registered
    : failure(404, "not found");
}

/**
 * Records the push token on the row and retires the other enrollments of the same phone. Only
 * the newest one, ordered by (created_at, device_id), survives: Bark registers with every server
 * in its list, so an old address left there must never retire the current enrollment.
 */
async function claimPushToken(
  env: Env,
  row: DeviceRow,
  keyLookup: string,
  tokenLookup: string,
): Promise<boolean> {
  const nowSec = Math.floor(Date.now() / 1000);
  const [claimed, retiredSelf, retiredOlder] = await env.DB.batch<{ device_id: string }>([
    env.DB.prepare(
      "UPDATE device_public_keys SET bark_token_lookup = ? WHERE device_id = ? AND bark_key_lookup = ? AND revoked_at IS NULL",
    ).bind(tokenLookup, row.device_id, keyLookup),
    env.DB.prepare(
      `UPDATE device_public_keys SET revoked_at = ?1
       WHERE device_id = ?2 AND bark_key_lookup = ?3 AND revoked_at IS NULL
         AND EXISTS (
           SELECT 1 FROM device_public_keys AS newer
           WHERE newer.bark_token_lookup = ?4 AND newer.revoked_at IS NULL AND newer.device_id != ?2
             AND (newer.created_at > ?5 OR (newer.created_at = ?5 AND newer.device_id > ?2))
         )
       RETURNING device_id`,
    ).bind(nowSec, row.device_id, keyLookup, tokenLookup, row.created_at),
    env.DB.prepare(
      `UPDATE device_public_keys SET revoked_at = ?1
       WHERE bark_token_lookup = ?4 AND device_id != ?2 AND revoked_at IS NULL
         AND (created_at < ?5 OR (created_at = ?5 AND device_id < ?2))
         AND EXISTS (
           SELECT 1 FROM device_public_keys
           WHERE device_id = ?2 AND bark_key_lookup = ?3 AND revoked_at IS NULL
         )
       RETURNING device_id`,
    ).bind(nowSec, row.device_id, keyLookup, tokenLookup, row.created_at),
  ]);

  await retireRevokedDevices(env, [
    ...(retiredSelf?.results ?? []),
    ...(retiredOlder?.results ?? []),
  ]);
  return claimed?.meta.changes !== 0 && retiredSelf?.results.length === 0;
}
