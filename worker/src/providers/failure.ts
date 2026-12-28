import { logSecurityEvent, readBoundedPrefix } from "../crypto";
import type { ProviderKind } from "../types";
import { AllowlistError, allowlistedFetch } from "./allowlist";

const MAX_ERROR_BODY_BYTES = 16_384;

/** Everything the log and the app can learn about a failed provider request besides its status. */
export type FailureReason =
  | "already_exists"
  | "api_disabled"
  | "forbidden"
  | "invalid_response"
  | "no_answer"
  | "not_configured"
  | "provider_error"
  | "rate_limited"
  | "rejected"
  | "topic_check_failed"
  | "unauthorized"
  | "unexpected"
  | "webhook_check_failed";

/** The relay's own codes for a failed sign-in. The app gets them as `error`. */
export type OAuthErrorCode =
  | "email_crosscheck_mismatch"
  | "gmail_profile_fetch_failed"
  | "gmail_profile_missing_email"
  | "google_oauth_not_configured"
  | "google_token_exchange_failed"
  | "id_token_missing_email"
  | "invalid_code_verifier"
  | "invalid_id_token_claims"
  | "invalid_redirect_uri"
  | "malformed_id_token"
  | "microsoft_oauth_not_configured"
  | "microsoft_token_exchange_failed"
  | "missing_access_token"
  | "missing_auth_code"
  | "missing_id_token"
  | "missing_refresh_token";

export type SetupStep = "sign_in" | "lookup_key" | "watch" | "subscription" | "unread_count";
type CleanupStep = "watch_stop" | "subscription_delete" | "token_revoke";

export interface ProviderFailure {
  reason: FailureReason;
  providerStatus?: number;
}

/** Other events log the message, so it never holds anything from the response body. */
export class ProviderRequestError extends Error {
  readonly reason: FailureReason;
  readonly providerStatus?: number;
  constructor(message: string, reason: FailureReason, providerStatus?: number) {
    super(message);
    this.name = "ProviderRequestError";
    this.reason = reason;
    this.providerStatus = providerStatus;
  }
}

const GOOGLE_LIMIT_REASONS = new Set([
  "rateLimitExceeded",
  "userRateLimitExceeded",
  "dailyLimitExceeded",
  "quotaExceeded",
]);

function asObject(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : {};
}

function reasonsIn(list: unknown): unknown[] {
  return Array.isArray(list) ? list.map((item) => asObject(item)["reason"]) : [];
}

/** Compares the body with known errors. Nothing from it is ever returned. */
function classify(status: number, body: string): FailureReason {
  let error: Record<string, unknown> = {};
  try {
    error = asObject(asObject(JSON.parse(body))["error"]);
  } catch {
    // Not JSON: the status alone decides.
  }
  const message = typeof error["message"] === "string" ? error["message"].toLowerCase() : "";
  // Graph words a failed webhook check in several ways. The relay's request is otherwise fixed, so
  // the webhook address is what a ValidationError is about.
  if (error["code"] === "ValidationError" || message.includes("subscription validation request")) {
    return "webhook_check_failed";
  }
  if (message.includes("cloud pubsub") || message.includes("topicname")) {
    return "topic_check_failed";
  }
  const reasons = [...reasonsIn(error["errors"]), ...reasonsIn(error["details"])];
  if (reasons.includes("accessNotConfigured") || reasons.includes("SERVICE_DISABLED")) {
    return "api_disabled";
  }
  if (
    status === 429 ||
    reasons.some((reason) => typeof reason === "string" && GOOGLE_LIMIT_REASONS.has(reason))
  ) {
    return "rate_limited";
  }
  switch (status) {
    case 401:
      return "unauthorized";
    case 403:
      return "forbidden";
    case 409:
      return "already_exists";
    default:
      return status >= 500 ? "provider_error" : "rejected";
  }
}

export async function providerFetch(
  url: string,
  init: RequestInit,
  configuredApnsHost: string,
): Promise<Response> {
  try {
    return await allowlistedFetch(url, init, configuredApnsHost);
  } catch (err) {
    // workerd reports a network failure as a plain Error. A TypeError is a blocked redirect or a
    // bad request, which trying again does not fix.
    if (err instanceof AllowlistError || err instanceof TypeError || !(err instanceof Error)) {
      throw err;
    }
    throw new ProviderRequestError(err.message, "no_answer");
  }
}

export async function failedResponse(label: string, res: Response): Promise<ProviderRequestError> {
  const body = await readBoundedPrefix(res, MAX_ERROR_BODY_BYTES).catch(() => "");
  return new ProviderRequestError(
    `${label} failed with HTTP ${String(res.status)}`,
    classify(res.status, body),
    res.status,
  );
}

/** The JSON object of a successful response. */
export async function readJsonObject(
  label: string,
  res: Response,
): Promise<Record<string, unknown>> {
  if (!res.ok) {
    throw await failedResponse(label, res);
  }
  try {
    return asObject(await res.json());
  } catch {
    // The parser's own message quotes the body.
    throw new ProviderRequestError(`${label} returned no JSON`, "invalid_response", res.status);
  }
}

export function describeFailure(err: unknown): ProviderFailure {
  return err instanceof ProviderRequestError
    ? { reason: err.reason, providerStatus: err.providerStatus }
    : { reason: "unexpected" };
}

export function logSetupFailure(
  provider: ProviderKind,
  step: SetupStep,
  failure: { reason: FailureReason | OAuthErrorCode | "invalid_grant"; providerStatus?: number },
): void {
  logSecurityEvent(
    { event: "push_setup_failed", outcome: "error", provider, reason: failure.reason },
    { step, providerStatus: failure.providerStatus },
  );
}

/** For cleanup that goes on after a failure. */
export function logCleanupFailure(provider: ProviderKind, step: CleanupStep, err: unknown): void {
  const { reason, providerStatus } = describeFailure(err);
  logSecurityEvent(
    { event: "provider_cleanup_failed", outcome: "error", provider, reason },
    { step, providerStatus },
  );
}
