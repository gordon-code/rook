import {
  base64Decode,
  base64UrlDecode,
  logSecurityEvent,
  PayloadTooLargeError,
  readBoundedText,
  splitJwtSegments,
} from "../crypto";
import type { Env } from "../types";
import { allowlistedFetch } from "./allowlist";

const MAX_GMAIL_WEBHOOK_BYTES = 16_384;
const GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke";
const GMAIL_PROFILE_URL = "https://gmail.googleapis.com/gmail/v1/users/me/profile";
const GMAIL_INBOX_LABEL_URL = "https://gmail.googleapis.com/gmail/v1/users/me/labels/INBOX";
const GMAIL_WATCH_URL = "https://gmail.googleapis.com/gmail/v1/users/me/watch";
const GMAIL_STOP_URL = "https://gmail.googleapis.com/gmail/v1/users/me/stop";

const GMAIL_METADATA_SCOPE = "https://www.googleapis.com/auth/gmail.metadata";
const ALLOWED_GOOGLE_SCOPES = new Set<string>([
  GMAIL_METADATA_SCOPE,
  "openid",
  "email",
  "https://www.googleapis.com/auth/userinfo.email",
]);

const CODE_VERIFIER_REGEX = /^[A-Za-z0-9._~-]{43,128}$/;
const HISTORY_ID_REGEX = /^\d+$/;
const JWKS_UNKNOWN_KID_COOLDOWN_MS = 60_000;
const DEFAULT_JWKS_MAX_AGE_SECONDS = 300;
const GMAIL_WATCH_FALLBACK_TTL_SECONDS = 5 * 86_400;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export class InvalidGrantError extends Error {
  constructor(message = "invalid_grant") {
    super(message);
    this.name = "InvalidGrantError";
  }
}

export class ScopeViolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScopeViolationError";
  }
}

export class OAuthValidationError extends Error {
  readonly statusCode: 400 | 403 | 502;
  constructor(message: string, statusCode: 400 | 403 | 502 = 400) {
    super(message);
    this.name = "OAuthValidationError";
    this.statusCode = statusCode;
  }
}

export class GmailWebhookError extends Error {
  readonly statusCode: 400 | 401 | 413;
  constructor(message: string, statusCode: 400 | 401 | 413) {
    super(message);
    this.name = "GmailWebhookError";
    this.statusCode = statusCode;
  }
}

interface JwksCacheState {
  keysByKid: Map<string, CryptoKey>;
  expiresAtMs: number;
  lastUnknownKidFetchMs: number | null;
}

const jwksCache: JwksCacheState = {
  keysByKid: new Map<string, CryptoKey>(),
  expiresAtMs: 0,
  lastUnknownKidFetchMs: null,
};

export function resetGoogleJwksCacheForTest(): void {
  jwksCache.keysByKid.clear();
  jwksCache.expiresAtMs = 0;
  jwksCache.lastUnknownKidFetchMs = null;
}

function parseMaxAgeSeconds(cacheControl: string | null): number {
  if (!cacheControl) {
    return DEFAULT_JWKS_MAX_AGE_SECONDS;
  }
  if (/no-store|no-cache/i.test(cacheControl)) {
    return 0;
  }
  const match = /max-age\s*=\s*(\d+)/i.exec(cacheControl);
  if (!match?.[1]) {
    return DEFAULT_JWKS_MAX_AGE_SECONDS;
  }
  const parsed = Number.parseInt(match[1], 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return DEFAULT_JWKS_MAX_AGE_SECONDS;
  }
  return Math.min(parsed, 86_400);
}

interface GoogleJwk extends JsonWebKey {
  kid?: string;
  use?: string;
  alg?: string;
}

async function fetchAndCacheGoogleJwks(
  env: Env,
  nowMs: number,
  isUnknownKidFetch: boolean,
): Promise<void> {
  if (isUnknownKidFetch) {
    jwksCache.lastUnknownKidFetchMs = nowMs;
  }

  const response = await allowlistedFetch(
    GOOGLE_JWKS_URL,
    { method: "GET" },
    env.APNS_HOST,
  );
  if (!response.ok) {
    throw new GmailWebhookError("jwks_fetch_failed", 401);
  }

  const data: { keys?: unknown } = await response.json();
  if (!Array.isArray(data.keys)) {
    throw new GmailWebhookError("jwks_malformed", 401);
  }

  const nextKeys = new Map<string, CryptoKey>();
  for (const item of data.keys) {
    if (item === null || typeof item !== "object") {
      continue;
    }
    const jwk = item as GoogleJwk;
    if (
      jwk.kty !== "RSA" ||
      typeof jwk.kid !== "string" ||
      jwk.kid.length === 0 ||
      (jwk.use !== undefined && jwk.use !== "sig") ||
      (jwk.alg !== undefined && jwk.alg !== "RS256")
    ) {
      continue;
    }
    try {
      const imported = await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
      nextKeys.set(jwk.kid, imported);
    } catch {
      // Skip malformed individual JWK entries
    }
  }

  const maxAgeSec = parseMaxAgeSeconds(response.headers.get("Cache-Control"));
  jwksCache.keysByKid = nextKeys;
  jwksCache.expiresAtMs = nowMs + maxAgeSec * 1000;
}

async function getGoogleVerificationKey(
  env: Env,
  kid: string,
  nowMs: number,
): Promise<CryptoKey> {
  const cached = jwksCache.keysByKid.get(kid);
  if (cached && nowMs < jwksCache.expiresAtMs) {
    return cached;
  }

  const isCacheCold = jwksCache.keysByKid.size === 0 && jwksCache.expiresAtMs === 0;
  const isUnknownKidRefetch = !cached && !isCacheCold;
  if (
    isUnknownKidRefetch &&
    jwksCache.lastUnknownKidFetchMs !== null &&
    nowMs - jwksCache.lastUnknownKidFetchMs < JWKS_UNKNOWN_KID_COOLDOWN_MS
  ) {
    throw new GmailWebhookError("jwks_unknown_kid_cooldown", 401);
  }

  await fetchAndCacheGoogleJwks(env, nowMs, isUnknownKidRefetch);
  const refreshed = jwksCache.keysByKid.get(kid);
  if (!refreshed) {
    throw new GmailWebhookError("jwks_unknown_kid", 401);
  }
  return refreshed;
}

function decodeJwtJson(b64Url: string): Record<string, unknown> {
  const bytes = base64UrlDecode(b64Url);
  const parsed: unknown = JSON.parse(textDecoder.decode(bytes));
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("jwt_segment_not_object");
  }
  return parsed as Record<string, unknown>;
}

export interface VerifiedGmailPubSubMessage {
  emailAddress: string;
  historyId: string;
}

export async function verifyGmailPubSubRequest(
  request: Request,
  env: Env,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<VerifiedGmailPubSubMessage> {
  let bodyText: string;
  try {
    bodyText = await readBoundedText(request, MAX_GMAIL_WEBHOOK_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      throw new GmailWebhookError("payload_too_large", 413);
    }
    throw new GmailWebhookError("bad_request", 400);
  }

  const authHeader = request.headers.get("Authorization")?.trim() ?? "";
  const bearerMatch = /^Bearer\s+([^\s]+)$/i.exec(authHeader);
  if (!bearerMatch?.[1]) {
    throw new GmailWebhookError("missing_bearer_token", 401);
  }
  const jwt = bearerMatch[1];

  let segments: ReturnType<typeof splitJwtSegments>;
  let header: { alg?: unknown; kid?: unknown };
  let payload: {
    iss?: unknown;
    aud?: unknown;
    email?: unknown;
    email_verified?: unknown;
    exp?: unknown;
    iat?: unknown;
    sub?: unknown;
  };
  let signatureBytes: Uint8Array;
  try {
    segments = splitJwtSegments(jwt);
    header = decodeJwtJson(segments.headerB64);
    payload = decodeJwtJson(segments.payloadB64);
    signatureBytes = base64UrlDecode(segments.signatureB64);
  } catch {
    throw new GmailWebhookError("malformed_oidc_jwt", 401);
  }

  if (header.alg !== "RS256" || typeof header.kid !== "string" || header.kid.length === 0) {
    throw new GmailWebhookError("invalid_jwt_header", 401);
  }

  const expectedAud = env.GMAIL_WEBHOOK_AUDIENCE?.trim() ?? "";
  const expectedEmail = env.PUBSUB_PUSH_SA_EMAIL?.trim() ?? "";
  const expectedSubscription = env.PUBSUB_SUBSCRIPTION_NAME?.trim() ?? "";

  if (!expectedAud || !expectedEmail || !expectedSubscription) {
    throw new GmailWebhookError("pubsub_not_configured", 401);
  }

  if (
    payload.iss !== "https://accounts.google.com" ||
    payload.aud !== expectedAud ||
    payload.email !== expectedEmail ||
    payload.email_verified !== true ||
    typeof payload.sub !== "string" ||
    payload.sub.length === 0 ||
    typeof payload.exp !== "number" ||
    payload.exp <= nowSec ||
    typeof payload.iat !== "number" ||
    payload.iat > nowSec + 60
  ) {
    throw new GmailWebhookError("invalid_oidc_claims", 401);
  }

  const verifyKey = await getGoogleVerificationKey(env, header.kid, nowSec * 1000);
  const sigValid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    verifyKey,
    signatureBytes,
    textEncoder.encode(segments.signingInput),
  );
  if (!sigValid) {
    throw new GmailWebhookError("invalid_oidc_signature", 401);
  }

  let body: { subscription?: unknown; message?: { data?: unknown } };
  try {
    const parsed: unknown = JSON.parse(bodyText);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("not_object");
    }
    body = parsed;
  } catch {
    throw new GmailWebhookError("invalid_json", 400);
  }

  if (body.subscription !== expectedSubscription) {
    throw new GmailWebhookError("subscription_mismatch", 400);
  }

  if (
    !body.message ||
    typeof body.message !== "object" ||
    typeof body.message.data !== "string" ||
    body.message.data.length === 0
  ) {
    throw new GmailWebhookError("missing_message_data", 400);
  }

  let msgPayload: { emailAddress?: unknown; historyId?: unknown };
  try {
    const decodedBytes = base64Decode(body.message.data);
    const parsedMsg: unknown = JSON.parse(textDecoder.decode(decodedBytes));
    if (parsedMsg === null || typeof parsedMsg !== "object" || Array.isArray(parsedMsg)) {
      throw new Error("not_object");
    }
    msgPayload = parsedMsg;
  } catch {
    throw new GmailWebhookError("invalid_message_data", 400);
  }

  if (typeof msgPayload.emailAddress !== "string") {
    throw new GmailWebhookError("missing_email_address", 400);
  }
  const emailAddress = msgPayload.emailAddress.trim().toLowerCase();
  if (emailAddress.length === 0) {
    throw new GmailWebhookError("empty_email_address", 400);
  }

  const rawHistoryId =
    typeof msgPayload.historyId === "number"
      ? String(msgPayload.historyId)
      : typeof msgPayload.historyId === "string"
        ? msgPayload.historyId.trim()
        : "";
  if (!HISTORY_ID_REGEX.test(rawHistoryId)) {
    throw new GmailWebhookError("invalid_history_id", 400);
  }

  return {
    emailAddress,
    historyId: rawHistoryId,
  };
}

export function assertGoogleMetadataScopes(rawScope: unknown): void {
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
    if (!ALLOWED_GOOGLE_SCOPES.has(scope)) {
      throw new ScopeViolationError(`forbidden_scope:${scope}`);
    }
  }

  if (!scopes.includes(GMAIL_METADATA_SCOPE)) {
    throw new ScopeViolationError("missing_gmail_metadata_scope");
  }
}

export interface GoogleCodeExchangeResult {
  accessToken: string;
  refreshToken: string;
  providerSubject: string;
  normalizedEmail: string;
}

export async function exchangeGoogleAuthCode(
  env: Env,
  params: {
    authCode: string;
    codeVerifier: string;
    redirectUri: string;
    nowSec?: number;
  },
): Promise<GoogleCodeExchangeResult> {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const allowedRedirect = env.ALLOWED_GOOGLE_REDIRECT_URI?.trim() ?? "";
  const clientId = env.GOOGLE_WORKER_CLIENT_ID?.trim() ?? "";
  const clientSecret = env.GOOGLE_WORKER_CLIENT_SECRET?.trim() ?? "";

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
    throw new OAuthValidationError("google_oauth_not_configured", 502);
  }

  const form = new URLSearchParams({
    code: params.authCode,
    client_id: clientId,
    client_secret: clientSecret,
    redirect_uri: params.redirectUri,
    code_verifier: params.codeVerifier,
    grant_type: "authorization_code",
  });

  const tokenRes = await allowlistedFetch(
    GOOGLE_TOKEN_URL,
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
    throw new OAuthValidationError("google_token_exchange_failed", 400);
  }

  try {
    assertGoogleMetadataScopes(tokenData.scope);
  } catch (err) {
    if (err instanceof ScopeViolationError) {
      const tokenToRevoke =
        typeof tokenData.refresh_token === "string" && tokenData.refresh_token.length > 0
          ? tokenData.refresh_token
          : typeof tokenData.access_token === "string" && tokenData.access_token.length > 0
            ? tokenData.access_token
            : "";
      if (tokenToRevoke) {
        try {
          await revokeGoogleToken(env, tokenToRevoke);
        } catch {
          // Best-effort revocation; always rethrow original ScopeViolationError
        }
      }
    }
    throw err;
  }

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
    sub?: unknown;
    exp?: unknown;
    email?: unknown;
    email_verified?: unknown;
  };
  try {
    const segments = splitJwtSegments(tokenData.id_token);
    idPayload = decodeJwtJson(segments.payloadB64);
  } catch {
    throw new OAuthValidationError("malformed_id_token", 400);
  }

  if (
    (idPayload.iss !== "https://accounts.google.com" && idPayload.iss !== "accounts.google.com") ||
    idPayload.aud !== clientId ||
    typeof idPayload.exp !== "number" ||
    idPayload.exp <= nowSec ||
    idPayload.email_verified !== true ||
    typeof idPayload.sub !== "string" ||
    idPayload.sub.length === 0
  ) {
    throw new OAuthValidationError("invalid_id_token_claims", 400);
  }

  const profileRes = await allowlistedFetch(
    GMAIL_PROFILE_URL,
    {
      method: "GET",
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    },
    env.APNS_HOST,
  );
  if (!profileRes.ok) {
    throw new OAuthValidationError("gmail_profile_fetch_failed", 502);
  }

  const profile = (await profileRes.json().catch(() => ({}))) as { emailAddress?: unknown };
  if (typeof profile.emailAddress !== "string" || profile.emailAddress.trim().length === 0) {
    throw new OAuthValidationError("gmail_profile_missing_email", 502);
  }
  const normalizedEmail = profile.emailAddress.trim().toLowerCase();

  if (
    typeof idPayload.email === "string" &&
    idPayload.email.trim().toLowerCase() !== normalizedEmail
  ) {
    logSecurityEvent({
      event: "google_email_crosscheck_mismatch",
      outcome: "deny",
      provider: "gmail",
    });
    throw new OAuthValidationError("email_crosscheck_mismatch", 400);
  }

  return {
    accessToken: tokenData.access_token,
    refreshToken: tokenData.refresh_token,
    providerSubject: idPayload.sub,
    normalizedEmail,
  };
}

export async function refreshGoogleAccessToken(
  env: Env,
  refreshToken: string,
): Promise<{ accessToken: string; refreshToken?: string }> {
  const clientId = env.GOOGLE_WORKER_CLIENT_ID?.trim() ?? "";
  const clientSecret = env.GOOGLE_WORKER_CLIENT_SECRET?.trim() ?? "";
  if (!clientId || !clientSecret) {
    throw new OAuthValidationError("google_oauth_not_configured", 502);
  }

  const form = new URLSearchParams({
    client_id: clientId,
    client_secret: clientSecret,
    refresh_token: refreshToken,
    grant_type: "refresh_token",
  });

  const res = await allowlistedFetch(
    GOOGLE_TOKEN_URL,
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
    throw new Error(`Google token refresh failed with HTTP ${String(res.status)}`);
  }

  assertGoogleMetadataScopes(data.scope);

  if (typeof data.access_token !== "string" || data.access_token.length === 0) {
    throw new Error("Missing access_token in Google refresh response");
  }

  return {
    accessToken: data.access_token,
    refreshToken:
      typeof data.refresh_token === "string" && data.refresh_token.length > 0
        ? data.refresh_token
        : undefined,
  };
}

export async function fetchGmailUnreadCount(env: Env, accessToken: string): Promise<number> {
  const res = await allowlistedFetch(
    GMAIL_INBOX_LABEL_URL,
    {
      method: "GET",
      headers: { Authorization: `Bearer ${accessToken}` },
    },
    env.APNS_HOST,
  );
  if (!res.ok) {
    throw new Error(`Gmail INBOX label fetch failed with HTTP ${String(res.status)}`);
  }
  const data: { messagesUnread?: unknown } = await res.json();
  if (typeof data.messagesUnread !== "number" || !Number.isFinite(data.messagesUnread)) {
    throw new Error("Gmail INBOX label missing messagesUnread");
  }
  return Math.max(0, Math.floor(data.messagesUnread));
}

export async function startGmailWatch(
  env: Env,
  accessToken: string,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<{ historyId: string; watchExpiresAt: number }> {
  const topicName = env.GMAIL_PUBSUB_TOPIC?.trim() ?? "";
  if (!topicName) {
    throw new Error("GMAIL_PUBSUB_TOPIC not configured");
  }

  const res = await allowlistedFetch(
    GMAIL_WATCH_URL,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        topicName,
        labelIds: ["INBOX"],
        labelFilterBehavior: "INCLUDE",
      }),
    },
    env.APNS_HOST,
  );
  if (!res.ok) {
    throw new Error(`Gmail watch failed with HTTP ${String(res.status)}`);
  }

  const data: { historyId?: unknown; expiration?: unknown } = await res.json();
  const historyId =
    typeof data.historyId === "number"
      ? String(data.historyId)
      : typeof data.historyId === "string"
        ? data.historyId.trim()
        : "";
  const expMs =
    typeof data.expiration === "string" || typeof data.expiration === "number"
      ? Number(data.expiration)
      : NaN;
  const watchExpiresAt = Number.isFinite(expMs) && expMs > 0
    ? Math.floor(expMs / 1000)
    : nowSec + GMAIL_WATCH_FALLBACK_TTL_SECONDS;

  return { historyId, watchExpiresAt };
}

export async function stopGmailWatch(env: Env, accessToken: string): Promise<void> {
  const res = await allowlistedFetch(
    GMAIL_STOP_URL,
    {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}` },
    },
    env.APNS_HOST,
  );
  if (!res.ok && res.status !== 404) {
    throw new Error(`Gmail stop failed with HTTP ${String(res.status)}`);
  }
}

export async function revokeGoogleToken(env: Env, token: string): Promise<void> {
  if (!token.trim()) {
    return;
  }
  try {
    const form = new URLSearchParams({ token });
    await allowlistedFetch(
      GOOGLE_REVOKE_URL,
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      },
      env.APNS_HOST,
    );
  } catch {
    // Best-effort revocation
  }
}
