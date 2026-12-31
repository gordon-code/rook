import { hasUnnormalizedPath, verifySignedDeviceRequest } from "./auth/deviceAuth";
import {
  handleChallenge,
  handleRegister,
  retireDevice,
  retireRevokedDevices,
  revokeDevice,
} from "./auth/deviceRegister";
import { handleBarkRequest } from "./bark/server";
import {
  BARK_ADDRESS_KEY_REGEX,
  BARK_E2EE_KEY_REGEX,
  computeBarkLookup,
  computeWebhookLookupKey,
  logSecurityEvent,
} from "./crypto";
import { ApnsAuthDO } from "./do/ApnsAuthDO";
import { UserRelayDO, type BarkTestResult } from "./do/UserRelayDO";
import { GmailWebhookError, verifyGmailPubSubRequest } from "./providers/gmail";
import {
  handleGraphValidationHandshake,
  parseAndVerifyGraphWebhook,
} from "./providers/graph";
import { RELAY_API_LEVEL, relayInfoResponse } from "./relayInfo";
import type { Env, ProviderKind } from "./types";

export { ApnsAuthDO, UserRelayDO };

const DELETE_ACCOUNT_PATH_REGEX = /^\/v1\/accounts\/([A-Za-z0-9_-]{1,128})$/;
const CRON_DEVICE_BATCH_SIZE = 20;
const MAX_CRON_DEVICES_PER_TICK = 400;
const CRON_RENEWAL_LOOKAHEAD_SECONDS = 86_400;
const DEVICE_INACTIVITY_SECONDS = 30 * 86_400;
const CRON_RETIRE_BATCH_SIZE = 20;

const OAUTH_REDIRECTS: Record<string, string> = {
  "/oauth/google/worker": "com.rookmail.rook://oauth/google/worker",
  "/oauth/microsoft/worker": "com.rookmail.rook://oauth/microsoft/worker",
};
const OAUTH_STATE_REGEX = /^[A-Za-z0-9_-]{32,128}$/;
const OAUTH_CODE_REGEX = /^[\x21-\x7e]{1,2048}$/;
const OAUTH_ERROR_REGEX = /^[A-Za-z0-9_-]{1,64}$/;

const BARK_TEST_ERROR_STATUS: Record<string, number> = {
  invalid_config: 400,
  rate_limited: 429,
  push_key_rejected: 502,
  upstream_error: 502,
  network_error: 502,
  timeout: 504,
};

function oauthError(status: 400 | 404): Response {
  return Response.json(
    { error: status === 400 ? "invalid_request" : "not_found" },
    { status, headers: { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" } },
  );
}

// Hands the provider's answer to the app's custom scheme. Only the allowlisted parameters are
// forwarded, re-encoded; query strings and URLs are never logged.
function handleOAuthRedirect(request: Request, url: URL): Response {
  const target = Object.hasOwn(OAUTH_REDIRECTS, url.pathname)
    ? OAUTH_REDIRECTS[url.pathname]
    : undefined;
  if (!target || request.method !== "GET" || hasUnnormalizedPath(request.url, url.pathname)) {
    return oauthError(404);
  }

  const params = url.searchParams;
  if (["state", "code", "error"].some((name) => params.getAll(name).length > 1)) {
    return oauthError(400);
  }
  const state = params.get("state");
  const code = params.get("code");
  const error = params.get("error");
  if (state === null || !OAUTH_STATE_REGEX.test(state) || (code === null) === (error === null)) {
    return oauthError(400);
  }

  let forwarded: URLSearchParams;
  if (code !== null && OAUTH_CODE_REGEX.test(code)) {
    forwarded = new URLSearchParams({ state, code });
  } else if (error !== null && OAUTH_ERROR_REGEX.test(error)) {
    forwarded = new URLSearchParams({ state, error });
  } else {
    return oauthError(400);
  }

  return new Response(null, {
    status: 302,
    headers: {
      Location: `${target}?${forwarded.toString()}`,
      "Cache-Control": "no-store, no-cache, max-age=0, private",
      Pragma: "no-cache",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'",
      "X-Content-Type-Options": "nosniff",
      "X-Robots-Tag": "noindex, nofollow",
    },
  });
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function serviceUnavailable(event: string, deviceId: string, err: unknown): Response {
  logSecurityEvent({
    event,
    outcome: "error",
    reason: err instanceof Error ? err.message : "unavailable",
    deviceId,
    statusCode: 503,
  });
  return Response.json({ error: "service_unavailable" }, { status: 503 });
}

async function handleSaveBarkConfig(
  env: Env,
  deviceId: string,
  bodyText: string,
): Promise<Response> {
  const body = parseJsonObject(bodyText);
  if (!body) {
    return Response.json({ error: "invalid_json" }, { status: 400 });
  }
  const { address_key: addressKey, e2ee_key: e2eeKey } = body;
  const deliveryMode = body["delivery_mode"] === undefined ? "passive" : body["delivery_mode"];
  if (
    typeof addressKey !== "string" ||
    !BARK_ADDRESS_KEY_REGEX.test(addressKey) ||
    typeof e2eeKey !== "string" ||
    !BARK_E2EE_KEY_REGEX.test(e2eeKey) ||
    (deliveryMode !== "passive" && deliveryMode !== "active")
  ) {
    return Response.json({ error: "invalid_bark_config" }, { status: 400 });
  }

  const unknownDevice = Response.json({ error: "unknown_device" }, { status: 401 });
  let replaced: Array<{ device_id: string }>;
  try {
    const keyLookup = await computeBarkLookup(env.WEBHOOK_LOOKUP_HMAC_KEY, "address", addressKey);
    const stub = env.USER_RELAY_DO.get(env.USER_RELAY_DO.idFromName(deviceId));
    if (!(await stub.setBarkConfig({ e2eeKey, deliveryMode }, deviceId, keyLookup))) {
      return unknownDevice;
    }

    // One transaction: a device revoked meanwhile revokes nobody.
    const [saved, revoked] = await env.DB.batch<{ device_id: string }>([
      env.DB.prepare(
        "UPDATE device_public_keys SET bark_key_lookup = ? WHERE device_id = ? AND revoked_at IS NULL",
      ).bind(keyLookup, deviceId),
      env.DB.prepare(
        `UPDATE device_public_keys SET revoked_at = ?1
         WHERE bark_key_lookup = ?2 AND device_id != ?3 AND revoked_at IS NULL
           AND EXISTS (
             SELECT 1 FROM device_public_keys WHERE device_id = ?3 AND revoked_at IS NULL
           )
         RETURNING device_id`,
      ).bind(Math.floor(Date.now() / 1000), keyLookup, deviceId),
    ]);
    if (saved?.meta.changes === 0) {
      return unknownDevice;
    }
    replaced = revoked?.results ?? [];
  } catch (err) {
    return serviceUnavailable("bark_config_save_failed", deviceId, err);
  }

  // Older copies of this setup are gone before the app enrolls accounts.
  await retireRevokedDevices(env, replaced);
  return Response.json({ ok: true }, { status: 200 });
}

function barkTestResponse(result: BarkTestResult): Response {
  switch (result.status) {
    case "ok":
      return Response.json({ ok: true }, { status: 200 });
    case "not_configured":
    case "not_connected":
      return Response.json({ error: result.status }, { status: 400 });
    case "invalid_token":
      return Response.json({ error: result.reason }, { status: 422 });
    case "error":
      return Response.json(
        { error: result.reason },
        { status: BARK_TEST_ERROR_STATUS[result.reason] ?? 502 },
      );
  }
}

export async function checkRateLimit(env: Env, key: string): Promise<Response | null> {
  const result = await env.ENROLL_RATE_LIMITER.limit({ key });
  if (!result.success) {
    logSecurityEvent({
      event: "rate_limit_exceeded",
      outcome: "deny",
      statusCode: 429,
    });
    return Response.json({ error: "rate_limited" }, { status: 429 });
  }
  return null;
}

function getClientRateLimitKey(request: Request, prefix: string): string {
  const ip = request.headers.get("CF-Connecting-IP")?.trim() || "anonymous";
  return `${prefix}:${ip}`;
}

/**
 * Waits until every target device has taken its webhook. Returns 503 only when every target fails
 * (including single-device webhooks), so a single broken device in a multi-device fan-out or batch
 * cannot amplify provider retries onto healthy devices.
 */
async function dispatchWebhook(
  ctx: ExecutionContext | undefined,
  provider: ProviderKind,
  path: string,
  tasks: Promise<void>[],
): Promise<Response | null> {
  const dispatch = Promise.allSettled(tasks);
  // The other devices still get theirs when the provider hangs up early.
  ctx?.waitUntil(dispatch);
  const failed = (await dispatch).filter((result) => result.status === "rejected");
  const allFailed = tasks.length > 0 && failed.length === tasks.length;
  for (const { reason } of failed) {
    logSecurityEvent({
      event: "webhook_dispatch_failed",
      outcome: "error",
      reason: reason instanceof Error ? reason.message : "dispatch_error",
      provider,
      path,
      statusCode: allFailed ? 503 : undefined,
    });
  }
  return allFailed
    ? Response.json({ error: "service_unavailable" }, { status: 503 })
    : null;
}

export default {
  async fetch(request: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({ status: "ok", api: RELAY_API_LEVEL }, { status: 200 });
    }

    if (url.pathname.startsWith("/bark/")) {
      return handleBarkRequest(request, env);
    }

    if (url.pathname.startsWith("/oauth/")) {
      return handleOAuthRedirect(request, url);
    }

    if (request.method === "GET" && url.pathname === "/v1/devices/challenge") {
      const limited = await checkRateLimit(
        env,
        getClientRateLimitKey(request, "challenge"),
      );
      if (limited) {
        return limited;
      }
      return handleChallenge(env);
    }

    if (request.method === "POST" && url.pathname === "/v1/devices/register") {
      const limited = await checkRateLimit(
        env,
        getClientRateLimitKey(request, "register"),
      );
      if (limited) {
        return limited;
      }
      return handleRegister(request, env);
    }

    if (request.method === "GET" && url.pathname === "/v1/relay") {
      const auth = await verifySignedDeviceRequest(request, env);
      if (!auth.ok) {
        return auth.response;
      }
      return relayInfoResponse(env);
    }

    if (request.method === "PUT" && url.pathname === "/v1/devices/me/bark") {
      const auth = await verifySignedDeviceRequest(request, env);
      if (!auth.ok) {
        return auth.response;
      }
      return handleSaveBarkConfig(env, auth.context.deviceId, auth.context.bodyText);
    }

    if (request.method === "DELETE" && url.pathname === "/v1/devices/me/bark") {
      const auth = await verifySignedDeviceRequest(request, env);
      if (!auth.ok) {
        return auth.response;
      }
      const stub = env.USER_RELAY_DO.get(
        env.USER_RELAY_DO.idFromName(auth.context.deviceId),
      );
      await stub.clearBarkConfig(auth.context.deviceId);
      return Response.json({ ok: true }, { status: 200 });
    }

    if (request.method === "POST" && url.pathname === "/v1/devices/me/bark/test") {
      const auth = await verifySignedDeviceRequest(request, env);
      if (!auth.ok) {
        return auth.response;
      }
      const stub = env.USER_RELAY_DO.get(
        env.USER_RELAY_DO.idFromName(auth.context.deviceId),
      );
      return barkTestResponse(await stub.sendTestBarkPush(auth.context.deviceId));
    }

    if (request.method === "DELETE" && url.pathname === "/v1/devices/me") {
      const auth = await verifySignedDeviceRequest(request, env);
      if (!auth.ok) {
        return auth.response;
      }
      const { deviceId } = auth.context;
      try {
        await revokeDevice(env, deviceId);
      } catch (err) {
        return serviceUnavailable("device_revoke_failed", deviceId, err);
      }
      await retireRevokedDevices(env, [{ device_id: deviceId }]);
      return Response.json({ ok: true }, { status: 200 });
    }

    if (request.method === "GET" && url.pathname === "/v1/accounts/status") {
      const auth = await verifySignedDeviceRequest(request, env);
      if (!auth.ok) {
        return auth.response;
      }
      const stub = env.USER_RELAY_DO.get(
        env.USER_RELAY_DO.idFromName(auth.context.deviceId),
      );
      const { accounts, barkConfigured } = await stub.getDeviceStatus();
      return Response.json({ accounts, barkConfigured }, { status: 200 });
    }

    if (request.method === "POST" && url.pathname === "/v1/accounts") {
      const auth = await verifySignedDeviceRequest(request, env);
      if (!auth.ok) {
        return auth.response;
      }

      let body: {
        accountId?: unknown;
        provider?: unknown;
        expectedProviderSubject?: unknown;
        authCode?: unknown;
        codeVerifier?: unknown;
        redirectUri?: unknown;
      };
      try {
        const parsed: unknown = JSON.parse(auth.context.bodyText);
        if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
          return Response.json({ error: "invalid_json" }, { status: 400 });
        }
        body = parsed;
      } catch {
        return Response.json({ error: "invalid_json" }, { status: 400 });
      }

      if (
        typeof body.accountId !== "string" ||
        (body.provider !== "gmail" && body.provider !== "graph") ||
        typeof body.expectedProviderSubject !== "string" ||
        typeof body.authCode !== "string" ||
        typeof body.codeVerifier !== "string" ||
        typeof body.redirectUri !== "string"
      ) {
        return Response.json({ error: "invalid_account_payload" }, { status: 400 });
      }

      const stub = env.USER_RELAY_DO.get(
        env.USER_RELAY_DO.idFromName(auth.context.deviceId),
      );
      const result = await stub.registerAccount({
        deviceId: auth.context.deviceId,
        accountId: body.accountId,
        provider: body.provider,
        expectedProviderSubject: body.expectedProviderSubject,
        authCode: body.authCode,
        codeVerifier: body.codeVerifier,
        redirectUri: body.redirectUri,
      });

      if (!result.ok) {
        const { error, step, reason } = result;
        return Response.json({ error, step, reason }, { status: result.status });
      }

      return Response.json(
        {
          accountId: result.accountId,
          providerSubject: result.providerSubject,
          normalizedEmail: result.normalizedEmail,
        },
        { status: 200 },
      );
    }

    if (request.method === "DELETE") {
      const deleteMatch = DELETE_ACCOUNT_PATH_REGEX.exec(url.pathname);
      if (deleteMatch?.[1]) {
        const auth = await verifySignedDeviceRequest(request, env);
        if (!auth.ok) {
          return auth.response;
        }
        const stub = env.USER_RELAY_DO.get(
          env.USER_RELAY_DO.idFromName(auth.context.deviceId),
        );
        const result = await stub.deleteAccount(
          deleteMatch[1],
          undefined,
          auth.context.deviceId,
        );
        if (!result.ok) {
          return Response.json({ error: "account_not_found" }, { status: 404 });
        }
        return Response.json({ ok: true }, { status: 200 });
      }
    }

    if (request.method === "POST" && url.pathname === "/webhooks/gmail") {
      let verified: { emailAddress: string; historyId: string };
      try {
        verified = await verifyGmailPubSubRequest(request, env);
      } catch (err) {
        if (err instanceof GmailWebhookError) {
          logSecurityEvent({
            event: "gmail_webhook_rejected",
            outcome: "deny",
            reason: err.message,
            path: url.pathname,
            statusCode: err.statusCode,
          });
          return Response.json({ error: err.message }, { status: err.statusCode });
        }
        return Response.json({ error: "unauthorized" }, { status: 401 });
      }

      const lookupKey = await computeWebhookLookupKey(
        env.WEBHOOK_LOOKUP_HMAC_KEY,
        verified.emailAddress,
      );

      const routes = await env.DB.prepare(
        "SELECT device_id, account_id FROM webhook_routes WHERE provider = 'gmail' AND lookup_key = ? AND status = 'active'",
      )
        .bind(lookupKey)
        .all<{ device_id: string; account_id: string }>();

      if (routes.results.length > 0) {
        const failure = await dispatchWebhook(
          ctx,
          "gmail",
          url.pathname,
          routes.results.map((route) => {
            const stub = env.USER_RELAY_DO.get(
              env.USER_RELAY_DO.idFromName(route.device_id),
            );
            return stub.processGmailWebhook(
              route.account_id,
              verified.historyId,
              undefined,
              route.device_id,
            );
          }),
        );
        if (failure) {
          return failure;
        }
      }

      return new Response(null, { status: 204 });
    }

    if (
      request.method === "POST" &&
      (url.pathname === "/webhooks/graph" || url.pathname === "/webhooks/graph/lifecycle")
    ) {
      if (url.searchParams.has("validationToken")) {
        const limited = await checkRateLimit(
          env,
          getClientRateLimitKey(request, "graph_validation"),
        );
        if (limited) {
          return limited;
        }
        return handleGraphValidationHandshake(request, url);
      }

      const isLifecycle = url.pathname === "/webhooks/graph/lifecycle";
      const parsed = await parseAndVerifyGraphWebhook(
        request,
        env,
        isLifecycle ? "lifecycle" : "notification",
      );
      if (!parsed.ok) {
        return parsed.response;
      }

      if (parsed.items.length > 0) {
        const failure = await dispatchWebhook(
          ctx,
          "graph",
          url.pathname,
          parsed.items.map((item) => {
            const stub = env.USER_RELAY_DO.get(
              env.USER_RELAY_DO.idFromName(item.deviceId),
            );
            if (isLifecycle && item.lifecycleEvent) {
              return stub.enqueueGraphLifecycle(
                item.accountId,
                item.lifecycleEvent,
                item.subscriptionId,
                undefined,
                item.deviceId,
              );
            }
            return stub.scheduleWebhookDebounce(
              item.accountId,
              undefined,
              undefined,
              item.deviceId,
            );
          }),
        );
        if (failure) {
          return failure;
        }
      }

      return new Response(null, { status: 202 });
    }

    return Response.json({ error: "not_found" }, { status: 404 });
  },

  async scheduled(
    _controller: ScheduledController,
    env: Env,
    _ctx: ExecutionContext,
  ): Promise<void> {
    const nowSec = Math.floor(Date.now() / 1000);
    const nowMs = nowSec * 1000;

    // 1. Prune expired challenges and replay nonces FIRST so auth-table cleanup
    // can never be starved by DO sweep subrequest limits.
    await env.DB.prepare("DELETE FROM attest_challenges WHERE expires_at <= ?")
      .bind(nowSec)
      .run();
    await env.DB.prepare("DELETE FROM replay_nonces WHERE expires_at <= ?")
      .bind(nowSec)
      .run();

    // Retire devices the owner revoked and devices silent for too long, before the sweep
    const lapsed = await env.DB.prepare(
      "SELECT device_id, revoked_at FROM device_public_keys WHERE revoked_at IS NOT NULL OR last_seen_at < ? LIMIT ?",
    )
      .bind(nowSec - DEVICE_INACTIVITY_SECONDS, CRON_RETIRE_BATCH_SIZE)
      .all<{ device_id: string; revoked_at: number | null }>();
    await Promise.allSettled(
      lapsed.results.map(async (row) => {
        const reason = row.revoked_at === null ? "inactive" : "revoked";
        try {
          await retireDevice(env, row.device_id);
          logSecurityEvent({
            event: "device_retired",
            outcome: "allow",
            reason,
            deviceId: row.device_id,
          });
        } catch (err) {
          logSecurityEvent({
            event: "device_retire_failed",
            outcome: "error",
            reason: err instanceof Error ? err.message : "retire_error",
            deviceId: row.device_id,
          });
        }
      }),
    );

    // 2. Prioritize devices with due watch/subscription renewals (via idx_webhook_routes_status_renewal),
    // then include remaining registered/routed devices up to MAX_CRON_DEVICES_PER_TICK.
    const dueDevices = await env.DB.prepare(
      `SELECT DISTINCT device_id FROM webhook_routes
       WHERE status = 'active' AND next_renewal_at IS NOT NULL AND next_renewal_at <= ?
       LIMIT ?`,
    )
      .bind(nowSec + CRON_RENEWAL_LOOKAHEAD_SECONDS, MAX_CRON_DEVICES_PER_TICK)
      .all<{ device_id: string }>();

    const targetDeviceIds: string[] = [];
    const seenDeviceIds = new Set<string>();
    for (const row of dueDevices.results) {
      if (!seenDeviceIds.has(row.device_id)) {
        seenDeviceIds.add(row.device_id);
        targetDeviceIds.push(row.device_id);
      }
    }

    const remainingCapacity = MAX_CRON_DEVICES_PER_TICK - targetDeviceIds.length;
    if (remainingCapacity > 0) {
      // Round-robin fallback cursor so every device receives bounded coverage across ticks
      // even when total registered devices exceed MAX_CRON_DEVICES_PER_TICK.
      const cursorRow = await env.DB.prepare(
        "SELECT value FROM cron_state WHERE key = 'last_device_id'",
      ).first<{ value: string }>();
      const lastDeviceId = cursorRow?.value ?? "";

      const pageAfter = await env.DB.prepare(
        `SELECT device_id FROM (
           SELECT device_id FROM device_public_keys
           UNION
           SELECT DISTINCT device_id FROM webhook_routes
         )
         WHERE device_id > ?
         ORDER BY device_id ASC
         LIMIT ?`,
      )
        .bind(lastDeviceId, remainingCapacity)
        .all<{ device_id: string }>();

      let nextCursor = "";
      for (const row of pageAfter.results) {
        nextCursor = row.device_id;
        if (targetDeviceIds.length >= MAX_CRON_DEVICES_PER_TICK) {
          break;
        }
        if (!seenDeviceIds.has(row.device_id)) {
          seenDeviceIds.add(row.device_id);
          targetDeviceIds.push(row.device_id);
        }
      }

      // If we hit the end of the sorted device list, wrap around from the start on the next tick.
      if (pageAfter.results.length < remainingCapacity) {
        if (lastDeviceId !== "" && targetDeviceIds.length < MAX_CRON_DEVICES_PER_TICK) {
          const wrapLimit = MAX_CRON_DEVICES_PER_TICK - targetDeviceIds.length;
          const pageWrap = await env.DB.prepare(
            `SELECT device_id FROM (
               SELECT device_id FROM device_public_keys
               UNION
               SELECT DISTINCT device_id FROM webhook_routes
             )
             WHERE device_id <= ?
             ORDER BY device_id ASC
             LIMIT ?`,
          )
            .bind(lastDeviceId, wrapLimit)
            .all<{ device_id: string }>();
          for (const row of pageWrap.results) {
            if (!seenDeviceIds.has(row.device_id)) {
              seenDeviceIds.add(row.device_id);
              targetDeviceIds.push(row.device_id);
            }
          }
        }
        nextCursor = "";
      }

      await env.DB.prepare(
        `INSERT INTO cron_state (key, value) VALUES ('last_device_id', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      )
        .bind(nextCursor)
        .run();
    }

    for (let i = 0; i < targetDeviceIds.length; i += CRON_DEVICE_BATCH_SIZE) {
      const batch = targetDeviceIds.slice(i, i + CRON_DEVICE_BATCH_SIZE);
      await Promise.allSettled(
        batch.map(async (deviceId) => {
          const stub = env.USER_RELAY_DO.get(env.USER_RELAY_DO.idFromName(deviceId));
          await stub.runAlarmCycle(nowMs, deviceId, true);
        }),
      );
    }
  },
};
