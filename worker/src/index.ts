import { APNS_TOKEN_REGEX } from "./apns/client";
import { handleChallenge, handleRegister } from "./auth/appAttest";
import { verifySignedDeviceRequest } from "./auth/deviceAuth";
import { computeWebhookLookupKey, logSecurityEvent } from "./crypto";
import { ApnsAuthDO } from "./do/ApnsAuthDO";
import { UserRelayDO } from "./do/UserRelayDO";
import { GmailWebhookError, verifyGmailPubSubRequest } from "./providers/gmail";
import {
  handleGraphValidationHandshake,
  parseAndVerifyGraphWebhook,
} from "./providers/graph";
import type { Env } from "./types";

export { ApnsAuthDO, UserRelayDO };

const DELETE_ACCOUNT_PATH_REGEX = /^\/v1\/accounts\/([A-Za-z0-9_-]{1,128})$/;
const CRON_DEVICE_BATCH_SIZE = 20;
const MAX_CRON_DEVICES_PER_TICK = 400;
const CRON_RENEWAL_LOOKAHEAD_SECONDS = 86_400;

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

function runInBackground(ctx: ExecutionContext | undefined, task: Promise<unknown>): Promise<void> | void {
  if (ctx) {
    ctx.waitUntil(task);
    return;
  }
  return task.then(() => undefined);
}

export default {
  async fetch(request: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({ status: "ok" }, { status: 200 });
    }

    if (
      request.method === "GET" &&
      url.pathname === "/.well-known/apple-app-site-association"
    ) {
      return new Response(
        JSON.stringify({
          webcredentials: {
            apps: [`${env.APNS_TEAM_ID}.${env.APNS_BUNDLE_ID}`],
          },
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "public, max-age=300",
          },
        },
      );
    }

    if (url.pathname.startsWith("/oauth/")) {
      return new Response(JSON.stringify({ error: "not_found" }), {
        status: 404,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
          "Referrer-Policy": "no-referrer",
        },
      });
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

    if (request.method === "PUT" && url.pathname === "/v1/devices/me/apns-token") {
      const auth = await verifySignedDeviceRequest(request, env);
      if (!auth.ok) {
        return auth.response;
      }

      let body: { apns_token?: unknown };
      try {
        const parsed: unknown = JSON.parse(auth.context.bodyText);
        if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
          return Response.json({ error: "invalid_json" }, { status: 400 });
        }
        body = parsed;
      } catch {
        return Response.json({ error: "invalid_json" }, { status: 400 });
      }

      if (typeof body.apns_token !== "string" || !APNS_TOKEN_REGEX.test(body.apns_token)) {
        logSecurityEvent({
          event: "apns_token_rejected",
          outcome: "deny",
          reason: "invalid_apns_token_format",
          deviceId: auth.context.deviceId,
          path: url.pathname,
          statusCode: 400,
        });
        return Response.json({ error: "invalid_apns_token" }, { status: 400 });
      }

      const stub = env.USER_RELAY_DO.get(
        env.USER_RELAY_DO.idFromName(auth.context.deviceId),
      );
      await stub.setApnsToken(body.apns_token, undefined, auth.context.deviceId);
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
      const accounts = await stub.listAccountStatuses();
      return Response.json({ accounts }, { status: 200 });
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
        return Response.json({ error: result.error }, { status: result.status });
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
        const dispatch = Promise.allSettled(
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
        await runInBackground(ctx, dispatch);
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
        const dispatch = Promise.allSettled(
          parsed.items.map((item) => {
            const stub = env.USER_RELAY_DO.get(
              env.USER_RELAY_DO.idFromName(item.deviceId),
            );
            if (isLifecycle && item.lifecycleEvent) {
              return stub.handleGraphLifecycle(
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
        await runInBackground(ctx, dispatch);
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
