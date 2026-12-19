import {
  base64UrlDecode,
  base64UrlEncode,
  logSecurityEvent,
  PayloadTooLargeError,
  readBoundedText,
  sha256Hex,
  splitJwtSegments,
  timingSafeEqualHex,
} from "../crypto";
import type { Env, GraphLifecycleEvent } from "../types";
import { allowlistedFetch } from "./allowlist";
import { InvalidGrantError, OAuthValidationError, ScopeViolationError } from "./gmail";

const MAX_GRAPH_WEBHOOK_BYTES = 65_536;
const MAX_GRAPH_NOTIFICATIONS = 50;
const MAX_VALIDATION_TOKEN_LENGTH = 512;
// eslint-disable-next-line no-control-regex
const ASCII_CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const SUBSCRIPTION_ID_REGEX = /^[A-Za-z0-9\-_]{1,128}$/;
const CODE_VERIFIER_REGEX = /^[A-Za-z0-9._~-]{43,128}$/;

const MICROSOFT_TOKEN_URL =
  "https://login.microsoftonline.com/consumers/oauth2/v2.0/token";
const MICROSOFT_MSA_ISSUER =
  "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0";
const GRAPH_INBOX_URL =
  "https://graph.microsoft.com/v1.0/me/mailFolders/inbox?$select=unreadItemCount";
const GRAPH_SUBSCRIPTIONS_URL = "https://graph.microsoft.com/v1.0/subscriptions";
const GRAPH_SUBSCRIPTION_TTL_SECONDS = 4 * 86_400; // 4 days (< 10,080 min cap)

const MAIL_RESOURCE_PATTERN =
  /^(?:(?:Users\/[^/]+|me)\/)?(?:mailFolders(?:\([^)]+\)|\/[^/]+)?\/messages(?:\([^)]+\)|\/[^/]+)?|messages(?:\([^)]+\)|\/[^/]+))$/i;

const LIFECYCLE_EVENTS = new Set<GraphLifecycleEvent>([
  "reauthorizationRequired",
  "subscriptionRemoved",
  "missed",
]);

const ALLOWED_GRAPH_SCOPES = new Set<string>([
  "mail.readbasic",
  "https://graph.microsoft.com/mail.readbasic",
  "offline_access",
  "openid",
  "profile",
  "email",
]);

const textDecoder = new TextDecoder();

function decodeJwtJson(b64Url: string): Record<string, unknown> {
  const bytes = base64UrlDecode(b64Url);
  const parsed: unknown = JSON.parse(textDecoder.decode(bytes));
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("jwt_segment_not_object");
  }
  return parsed as Record<string, unknown>;
}

export async function handleGraphValidationHandshake(
  request: Request,
  url: URL,
): Promise<Response> {
  const token = url.searchParams.get("validationToken") ?? "";
  if (
    token.length === 0 ||
    token.length > MAX_VALIDATION_TOKEN_LENGTH ||
    ASCII_CONTROL_CHAR_REGEX.test(token)
  ) {
    logSecurityEvent({
      event: "graph_validation_rejected",
      outcome: "deny",
      reason: "invalid_validation_token",
      provider: "graph",
      path: url.pathname,
      statusCode: 400,
    });
    return Response.json({ error: "invalid_validation_token" }, { status: 400 });
  }

  let bodyText: string;
  try {
    bodyText = await readBoundedText(request, 1);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      logSecurityEvent({
        event: "graph_validation_rejected",
        outcome: "deny",
        reason: "validation_body_must_be_empty",
        provider: "graph",
        path: url.pathname,
        statusCode: 400,
      });
      return Response.json({ error: "validation_body_must_be_empty" }, { status: 400 });
    }
    logSecurityEvent({
      event: "graph_validation_rejected",
      outcome: "deny",
      reason: "bad_request",
      provider: "graph",
      path: url.pathname,
      statusCode: 400,
    });
    return Response.json({ error: "bad_request" }, { status: 400 });
  }

  if (bodyText.length > 0) {
    logSecurityEvent({
      event: "graph_validation_rejected",
      outcome: "deny",
      reason: "validation_body_must_be_empty",
      provider: "graph",
      path: url.pathname,
      statusCode: 400,
    });
    return Response.json({ error: "validation_body_must_be_empty" }, { status: 400 });
  }

  return new Response(token, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'",
    },
  });
}

export interface VerifiedGraphWebhookItem {
  deviceId: string;
  accountId: string;
  subscriptionId: string;
  lifecycleEvent?: GraphLifecycleEvent;
}

export type GraphWebhookParseResult =
  | { ok: true; items: VerifiedGraphWebhookItem[] }
  | { ok: false; response: Response };

export async function parseAndVerifyGraphWebhook(
  request: Request,
  env: Env,
  mode: "notification" | "lifecycle",
): Promise<GraphWebhookParseResult> {
  const webhookPath = mode === "lifecycle" ? "/webhooks/graph/lifecycle" : "/webhooks/graph";
  let bodyText: string;
  try {
    bodyText = await readBoundedText(request, MAX_GRAPH_WEBHOOK_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      logSecurityEvent({
        event: "graph_webhook_rejected",
        outcome: "deny",
        reason: "payload_too_large",
        provider: "graph",
        path: webhookPath,
        statusCode: 413,
      });
      return {
        ok: false,
        response: Response.json({ error: "payload_too_large" }, { status: 413 }),
      };
    }
    return {
      ok: false,
      response: Response.json({ error: "bad_request" }, { status: 400 }),
    };
  }

  let parsed: { value?: unknown };
  try {
    const raw: unknown = JSON.parse(bodyText);
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      return { ok: false, response: Response.json({ error: "invalid_json" }, { status: 400 }) };
    }
    parsed = raw;
  } catch {
    return { ok: false, response: Response.json({ error: "invalid_json" }, { status: 400 }) };
  }

  if (!Array.isArray(parsed.value)) {
    return { ok: false, response: Response.json({ error: "missing_value_array" }, { status: 400 }) };
  }

  if (parsed.value.length > MAX_GRAPH_NOTIFICATIONS) {
    logSecurityEvent({
      event: "graph_webhook_rejected",
      outcome: "deny",
      reason: "too_many_notifications",
      provider: "graph",
      path: webhookPath,
      statusCode: 400,
    });
    return { ok: false, response: Response.json({ error: "too_many_notifications" }, { status: 400 }) };
  }

  interface CandidateGraphItem {
    subscriptionId: string;
    clientState: string;
    lifecycleEvent?: GraphLifecycleEvent;
  }

  const candidateItems: CandidateGraphItem[] = [];
  const uniqueSubIds = new Set<string>();

  for (const rawItem of parsed.value) {
    if (rawItem === null || typeof rawItem !== "object") {
      continue;
    }
    const item = rawItem as {
      subscriptionId?: unknown;
      clientState?: unknown;
      resource?: unknown;
      lifecycleEvent?: unknown;
    };

    if (
      typeof item.subscriptionId !== "string" ||
      !SUBSCRIPTION_ID_REGEX.test(item.subscriptionId) ||
      typeof item.clientState !== "string" ||
      item.clientState.length === 0
    ) {
      continue;
    }

    let lifecycleEvent: GraphLifecycleEvent | undefined;
    if (mode === "notification") {
      if (typeof item.resource !== "string" || !MAIL_RESOURCE_PATTERN.test(item.resource)) {
        continue;
      }
    } else {
      if (
        typeof item.lifecycleEvent !== "string" ||
        !LIFECYCLE_EVENTS.has(item.lifecycleEvent as GraphLifecycleEvent)
      ) {
        continue;
      }
      lifecycleEvent = item.lifecycleEvent as GraphLifecycleEvent;
    }

    candidateItems.push({
      subscriptionId: item.subscriptionId,
      clientState: item.clientState,
      lifecycleEvent,
    });
    uniqueSubIds.add(item.subscriptionId);
  }

  if (candidateItems.length === 0) {
    return { ok: true, items: [] };
  }

  type RouteRow = {
    device_id: string;
    account_id: string;
    lookup_key: string;
    client_state_hash: string | null;
    status: string;
  };

  const subIdList = [...uniqueSubIds];
  const placeholders = subIdList.map(() => "?").join(", ");
  const routes = await env.DB.prepare(
    `SELECT device_id, account_id, lookup_key, client_state_hash, status FROM webhook_routes WHERE provider = 'graph' AND lookup_key IN (${placeholders})`,
  )
    .bind(...subIdList)
    .all<RouteRow>();

  const routesBySubId = new Map<string, RouteRow[]>();
  for (const route of routes.results) {
    const existing = routesBySubId.get(route.lookup_key);
    if (existing) {
      existing.push(route);
    } else {
      routesBySubId.set(route.lookup_key, [route]);
    }
  }

  const verifiedItems: VerifiedGraphWebhookItem[] = [];

  for (const item of candidateItems) {
    const matchedRoutes = routesBySubId.get(item.subscriptionId);
    if (!matchedRoutes || matchedRoutes.length === 0) {
      continue;
    }

    const incomingHash = await sha256Hex(item.clientState);

    for (const route of matchedRoutes) {
      if (route.status !== "active") {
        continue;
      }
      if (
        !route.client_state_hash ||
        !timingSafeEqualHex(incomingHash, route.client_state_hash)
      ) {
        logSecurityEvent({
          event: "graph_client_state_mismatch",
          outcome: "deny",
          reason: !route.client_state_hash
            ? "missing_client_state_hash"
            : "client_state_mismatch",
          deviceId: route.device_id,
          accountId: route.account_id,
          provider: "graph",
          path: webhookPath,
        });
        continue;
      }
      verifiedItems.push({
        deviceId: route.device_id,
        accountId: route.account_id,
        subscriptionId: item.subscriptionId,
        lifecycleEvent: item.lifecycleEvent,
      });
    }
  }

  return { ok: true, items: verifiedItems };
}

export function assertGraphMetadataScopes(rawScope: unknown): void {
  if (typeof rawScope !== "string" || rawScope.trim().length === 0) {
    throw new ScopeViolationError("missing_or_empty_scope");
  }
  const scopes = rawScope
    .trim()
    .split(/\s+/)
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);

  if (scopes.length === 0) {
    throw new ScopeViolationError("empty_scope_list");
  }

  for (const scope of scopes) {
    if (!ALLOWED_GRAPH_SCOPES.has(scope)) {
      throw new ScopeViolationError(`forbidden_scope:${scope}`);
    }
  }

  const hasMailReadBasic =
    scopes.includes("mail.readbasic") ||
    scopes.includes("https://graph.microsoft.com/mail.readbasic");
  if (!hasMailReadBasic) {
    throw new ScopeViolationError("missing_mail_readbasic_scope");
  }
}

export interface MicrosoftCodeExchangeResult {
  accessToken: string;
  refreshToken: string;
  providerSubject: string;
  normalizedEmail: string;
}

export async function exchangeMicrosoftAuthCode(
  env: Env,
  params: {
    authCode: string;
    codeVerifier: string;
    redirectUri: string;
    nowSec?: number;
  },
): Promise<MicrosoftCodeExchangeResult> {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const allowedRedirect = env.ALLOWED_MICROSOFT_REDIRECT_URI?.trim() ?? "";
  const clientId = env.MICROSOFT_WORKER_CLIENT_ID?.trim() ?? "";
  const clientSecret = env.MICROSOFT_WORKER_CLIENT_SECRET?.trim() ?? "";

  if (!allowedRedirect || params.redirectUri !== allowedRedirect) {
    throw new OAuthValidationError("invalid_redirect_uri", 400);
  }
  if (!CODE_VERIFIER_REGEX.test(params.codeVerifier)) {
    throw new OAuthValidationError("invalid_code_verifier", 400);
  }
  if (!params.authCode.trim()) {
    throw new OAuthValidationError("missing_auth_code", 400);
  }
  if (!clientId || !clientSecret) {
    throw new OAuthValidationError("microsoft_oauth_not_configured", 502);
  }

  const form = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    code: params.authCode,
    redirect_uri: params.redirectUri,
    code_verifier: params.codeVerifier,
    grant_type: "authorization_code",
  });

  const tokenRes = await allowlistedFetch(
    MICROSOFT_TOKEN_URL,
    {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    },
    env.APNS_HOST,
  );

  const tokenData = (await tokenRes.json().catch(() => ({}))) as {
    error?: unknown;
    access_token?: unknown;
    refresh_token?: unknown;
    id_token?: unknown;
    scope?: unknown;
  };

  if (!tokenRes.ok) {
    if (tokenRes.status === 400 && tokenData.error === "invalid_grant") {
      throw new InvalidGrantError();
    }
    throw new OAuthValidationError("microsoft_token_exchange_failed", 400);
  }

  assertGraphMetadataScopes(tokenData.scope);

  if (typeof tokenData.access_token !== "string" || tokenData.access_token.length === 0) {
    throw new OAuthValidationError("missing_access_token", 502);
  }
  if (typeof tokenData.refresh_token !== "string" || tokenData.refresh_token.length === 0) {
    throw new OAuthValidationError("missing_refresh_token", 400);
  }
  if (typeof tokenData.id_token !== "string" || tokenData.id_token.length === 0) {
    throw new OAuthValidationError("missing_id_token", 400);
  }

  let idPayload: {
    iss?: unknown;
    aud?: unknown;
    oid?: unknown;
    exp?: unknown;
    email?: unknown;
    preferred_username?: unknown;
  };
  try {
    const segments = splitJwtSegments(tokenData.id_token);
    idPayload = decodeJwtJson(segments.payloadB64);
  } catch {
    throw new OAuthValidationError("malformed_id_token", 400);
  }

  if (
    idPayload.iss !== MICROSOFT_MSA_ISSUER ||
    idPayload.aud !== clientId ||
    typeof idPayload.exp !== "number" ||
    idPayload.exp <= nowSec ||
    typeof idPayload.oid !== "string" ||
    idPayload.oid.trim().length === 0
  ) {
    throw new OAuthValidationError("invalid_id_token_claims", 400);
  }

  const rawEmail =
    typeof idPayload.email === "string" && idPayload.email.trim().length > 0
      ? idPayload.email
      : typeof idPayload.preferred_username === "string" &&
          idPayload.preferred_username.trim().length > 0
        ? idPayload.preferred_username
        : "";
  const normalizedEmail = rawEmail.trim().toLowerCase();
  if (normalizedEmail.length === 0) {
    throw new OAuthValidationError("id_token_missing_email", 400);
  }

  return {
    accessToken: tokenData.access_token,
    refreshToken: tokenData.refresh_token,
    providerSubject: idPayload.oid.trim().toLowerCase(),
    normalizedEmail,
  };
}

export async function refreshMicrosoftAccessToken(
  env: Env,
  refreshToken: string,
): Promise<{ accessToken: string; refreshToken?: string }> {
  const clientId = env.MICROSOFT_WORKER_CLIENT_ID?.trim() ?? "";
  const clientSecret = env.MICROSOFT_WORKER_CLIENT_SECRET?.trim() ?? "";
  if (!clientId || !clientSecret) {
    throw new OAuthValidationError("microsoft_oauth_not_configured", 502);
  }

  const form = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    refresh_token: refreshToken,
    grant_type: "refresh_token",
  });

  const res = await allowlistedFetch(
    MICROSOFT_TOKEN_URL,
    {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    },
    env.APNS_HOST,
  );

  const data = (await res.json().catch(() => ({}))) as {
    error?: unknown;
    access_token?: unknown;
    refresh_token?: unknown;
    scope?: unknown;
  };

  if (!res.ok) {
    if (res.status === 400 && data.error === "invalid_grant") {
      throw new InvalidGrantError();
    }
    throw new Error(`Microsoft token refresh failed with HTTP ${String(res.status)}`);
  }

  assertGraphMetadataScopes(data.scope);

  if (typeof data.access_token !== "string" || data.access_token.length === 0) {
    throw new Error("Missing access_token in Microsoft refresh response");
  }

  return {
    accessToken: data.access_token,
    refreshToken:
      typeof data.refresh_token === "string" && data.refresh_token.length > 0
        ? data.refresh_token
        : undefined,
  };
}

export async function fetchGraphUnreadCount(env: Env, accessToken: string): Promise<number> {
  const res = await allowlistedFetch(
    GRAPH_INBOX_URL,
    {
      method: "GET",
      headers: { Authorization: `Bearer ${accessToken}` },
    },
    env.APNS_HOST,
  );
  if (!res.ok) {
    throw new Error(`Graph inbox unread fetch failed with HTTP ${String(res.status)}`);
  }
  const data: { unreadItemCount?: unknown } = await res.json();
  if (typeof data.unreadItemCount !== "number" || !Number.isFinite(data.unreadItemCount)) {
    throw new Error("Graph inbox response missing unreadItemCount");
  }
  return Math.max(0, Math.floor(data.unreadItemCount));
}

export async function createGraphSubscription(
  env: Env,
  accessToken: string,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<{
  subscriptionId: string;
  clientStateHash: string;
  watchExpiresAt: number;
}> {
  const baseUrl = env.WORKER_BASE_URL?.trim().replace(/\/+$/, "") ?? "";
  if (!baseUrl) {
    throw new Error("WORKER_BASE_URL not configured");
  }

  const clientState = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
  const clientStateHash = await sha256Hex(clientState);
  const watchExpiresAt = nowSec + GRAPH_SUBSCRIPTION_TTL_SECONDS;
  const expirationDateTime = new Date(watchExpiresAt * 1000).toISOString();

  const res = await allowlistedFetch(
    GRAPH_SUBSCRIPTIONS_URL,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        changeType: "created,updated,deleted",
        notificationUrl: `${baseUrl}/webhooks/graph`,
        lifecycleNotificationUrl: `${baseUrl}/webhooks/graph/lifecycle`,
        resource: "me/mailFolders('inbox')/messages",
        expirationDateTime,
        clientState,
        includeResourceData: false,
      }),
    },
    env.APNS_HOST,
  );

  if (!res.ok) {
    throw new Error(`Graph subscription creation failed with HTTP ${String(res.status)}`);
  }

  const data: { id?: unknown } = await res.json();
  if (typeof data.id !== "string" || !SUBSCRIPTION_ID_REGEX.test(data.id)) {
    throw new Error("Graph subscription response contained invalid id");
  }

  return {
    subscriptionId: data.id,
    clientStateHash,
    watchExpiresAt,
  };
}

export class GraphSubscriptionNotFoundError extends Error {
  constructor(subscriptionId: string) {
    super(`Graph subscription not found: ${subscriptionId}`);
    this.name = "GraphSubscriptionNotFoundError";
  }
}

export async function renewGraphSubscription(
  env: Env,
  accessToken: string,
  subscriptionId: string,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<number> {
  if (!SUBSCRIPTION_ID_REGEX.test(subscriptionId)) {
    throw new Error("Invalid Graph subscriptionId");
  }
  const watchExpiresAt = nowSec + GRAPH_SUBSCRIPTION_TTL_SECONDS;
  const expirationDateTime = new Date(watchExpiresAt * 1000).toISOString();

  const res = await allowlistedFetch(
    `${GRAPH_SUBSCRIPTIONS_URL}/${subscriptionId}`,
    {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ expirationDateTime }),
    },
    env.APNS_HOST,
  );

  if (res.status === 404) {
    throw new GraphSubscriptionNotFoundError(subscriptionId);
  }
  if (!res.ok) {
    throw new Error(`Graph subscription renewal failed with HTTP ${String(res.status)}`);
  }
  return watchExpiresAt;
}

export async function deleteGraphSubscription(
  env: Env,
  accessToken: string,
  subscriptionId: string,
): Promise<void> {
  if (!SUBSCRIPTION_ID_REGEX.test(subscriptionId)) {
    throw new Error("Invalid Graph subscriptionId");
  }
  const res = await allowlistedFetch(
    `${GRAPH_SUBSCRIPTIONS_URL}/${subscriptionId}`,
    {
      method: "DELETE",
      headers: { Authorization: `Bearer ${accessToken}` },
    },
    env.APNS_HOST,
  );
  if (!res.ok && res.status !== 404) {
    throw new Error(`Graph subscription delete failed with HTTP ${String(res.status)}`);
  }
}
