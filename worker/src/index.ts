import { handleChallenge, handleRegister } from "./auth/appAttest";
import { verifySignedDeviceRequest } from "./auth/deviceAuth";
import { APNS_TOKEN_REGEX } from "./apns/client";
import { logSecurityEvent } from "./crypto";
import { ApnsAuthDO } from "./do/ApnsAuthDO";
import { UserRelayDO } from "./do/UserRelayDO";
import type { Env } from "./types";

export { ApnsAuthDO, UserRelayDO };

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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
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

    return Response.json({ error: "not_found" }, { status: 404 });
  },
};
