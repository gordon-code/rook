// The two endpoints the Bark app calls. Bark sends no credentials: the random address key in
// the path is the credential, and the URL also carries the push token. Nothing here logs, not
// even a fixed message, because the platform may attach the request URL to a log event.
import { hasUnnormalizedPath } from "../auth/deviceAuth";
import { retireDevice } from "../auth/deviceRegister";
import { BARK_ADDRESS_KEY_REGEX, computeBarkLookup } from "../crypto";
import type { Env } from "../types";
import { APNS_TOKEN_REGEX } from "./client";

const BARK_PATH_REGEX = /^\/bark\/([^/]+)\/(ping|register)$/;
// What Bark sends as its token when the user deletes this server from its list.
const DELETED_TOKEN = "deleted";

interface DeviceRow {
  device_id: string;
  created_at: number;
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
  return !allowed;
}

export async function handleBarkRequest(request: Request, env: Env): Promise<Response> {
  // The platform logs an uncaught error, so none may leave this function.
  try {
    return await routeBarkRequest(request, env);
  } catch {
    return failure(503, "unavailable");
  }
}

async function routeBarkRequest(request: Request, env: Env): Promise<Response> {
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

  return handleBarkRegister(url.searchParams, addressKey, env);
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
    "SELECT device_id, created_at FROM device_public_keys WHERE bark_key_lookup = ? AND revoked_at IS NULL",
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
    return registered;
  }

  if (!(await stub.setBarkToken(deviceToken, row.device_id, keyLookup))) {
    return failure(404, "not found");
  }

  const { claimed, revoked } = await stub.claimBarkToken(
    deviceToken,
    row.device_id,
    keyLookup,
    row.created_at,
  );
  // These rows are already revoked: the cron retries a failed teardown and logs it.
  for (const deviceId of revoked) {
    await retireDevice(env, deviceId).catch(() => undefined);
  }
  return claimed ? registered : failure(404, "not found");
}
