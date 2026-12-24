import {
  apnsTokenHashPrefix,
  BARK_E2EE_KEY_REGEX,
  encryptBarkPayload,
  logSecurityEvent,
  readBoundedPrefix,
} from "../crypto";
import { allowlistedFetch, resolveAllowedApnsOrigin } from "../providers/allowlist";
import type { BarkDeliveryMode, Env, PushSendResult } from "../types";

export const APNS_TOKEN_REGEX = /^[0-9a-fA-F]{64,200}$/;

const APNS_TIMEOUT_MS = 5_000;
const APNS_MAX_RESPONSE_BYTES = 4_096;
const APNS_EXPIRATION_SECONDS = 86_400;
// Every push replaces the previous one on the phone.
const BARK_NOTIFICATION_ID = "rook-inbox";

export interface BarkPushParams {
  deviceId: string;
  apnsToken: string;
  e2eeKey: string;
  /** Rook's unread count, shown in the notification text. */
  badge: number;
  level: BarkDeliveryMode;
  /** The number on Bark's own icon; omitted leaves it unchanged. */
  barkBadge?: number;
  isTest?: boolean;
  /** A push that only clears the notification. Apple must not store it for an offline phone. */
  isClear?: boolean;
}

export interface PushClient {
  sendBadgePush(params: BarkPushParams): Promise<PushSendResult>;
}

export class HttpBarkClient implements PushClient {
  constructor(private readonly env: Env) {}

  async sendBadgePush(params: BarkPushParams): Promise<PushSendResult> {
    if (!BARK_E2EE_KEY_REGEX.test(params.e2eeKey)) {
      return { status: "error", httpStatus: 400, reason: "invalid_config" };
    }
    if (!APNS_TOKEN_REGEX.test(params.apnsToken)) {
      return { status: "invalid_token", reason: "invalid_device_token" };
    }

    const tokenPrefix = await apnsTokenHashPrefix(params.apnsToken);
    let providerJwt: string;
    try {
      const authStub = this.env.APNS_AUTH_DO.get(this.env.APNS_AUTH_DO.idFromName("singleton"));
      providerJwt = await authStub.getProviderToken();
    } catch {
      // Almost always a missing or malformed APNS_AUTH_KEY, which has the same fix as a rejected one.
      return this.failed(params.deviceId, tokenPrefix, 502, "push_key_rejected");
    }

    let response: Response;
    try {
      response = await this.send(params, providerJwt);
    } catch (err) {
      const timedOut =
        err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError");
      return this.failed(
        params.deviceId,
        tokenPrefix,
        timedOut ? 504 : 502,
        timedOut ? "timeout" : "network_error",
      );
    }

    if (response.ok) {
      await response.body?.cancel().catch(() => undefined);
      return { status: "ok" };
    }

    const appleReason = await readAppleReason(response);
    if (response.status === 410 || (response.status === 400 && appleReason === "BadDeviceToken")) {
      logSecurityEvent({
        event: "bark_token_rejected",
        outcome: "deny",
        reason: "invalid_device_token",
        deviceId: params.deviceId,
        statusCode: response.status,
        apnsTokenHashPrefix: tokenPrefix,
      });
      return { status: "invalid_token", reason: "invalid_device_token" };
    }

    let reason = "upstream_error";
    if (response.status === 403) {
      reason = "push_key_rejected";
    } else if (response.status === 429) {
      reason = "rate_limited";
    }
    return this.failed(params.deviceId, tokenPrefix, response.status, reason);
  }

  private async send(params: BarkPushParams, providerJwt: string): Promise<Response> {
    const { origin } = resolveAllowedApnsOrigin(this.env.APNS_HOST);

    const badge = Math.min(99_999, Math.max(0, Math.floor(params.badge)));
    const inner: Record<string, unknown> = {
      title: "Rook",
      body: params.isTest ? "Rook test push — encryption verified!" : `Rook unread: ${String(badge)}`,
      group: "Rook",
      level: params.level,
      url: "rook://inbox",
      id: BARK_NOTIFICATION_ID,
    };
    if (params.barkBadge !== undefined) {
      inner["badge"] = String(params.barkBadge);
    }
    if (!params.isTest) {
      inner["isarchive"] = "0";
    }
    const { ciphertext, iv } = await encryptBarkPayload(params.e2eeKey, inner);

    const expiration = params.isClear
      ? 0
      : Math.floor(Date.now() / 1000) + APNS_EXPIRATION_SECONDS;

    return allowlistedFetch(
      `${origin}/3/device/${params.apnsToken}`,
      {
        method: "POST",
        headers: {
          authorization: `bearer ${providerJwt}`,
          "apns-push-type": "alert",
          "apns-priority": "10",
          "apns-topic": this.env.APNS_BUNDLE_ID,
          "apns-collapse-id": BARK_NOTIFICATION_ID,
          "apns-expiration": String(expiration),
          "content-type": "application/json",
        },
        // Apple drops an alert with no text, and Bark's extension then never runs.
        body: JSON.stringify({
          aps: {
            alert: { title: "", subtitle: "", body: "Empty Message" },
            sound: "1107",
            category: "myNotificationCategory",
            "mutable-content": 1,
          },
          id: BARK_NOTIFICATION_ID,
          ciphertext,
          iv,
        }),
        signal: AbortSignal.timeout(APNS_TIMEOUT_MS),
      },
      this.env.APNS_HOST,
    );
  }

  private failed(
    deviceId: string,
    tokenPrefix: string,
    httpStatus: number,
    reason: string,
  ): PushSendResult {
    logSecurityEvent({
      event: "bark_push_failed",
      outcome: "error",
      reason,
      deviceId,
      statusCode: httpStatus,
      apnsTokenHashPrefix: tokenPrefix,
    });
    return { status: "error", httpStatus, reason };
  }
}

async function readAppleReason(response: Response): Promise<string | null> {
  try {
    const body: unknown = JSON.parse(await readBoundedPrefix(response, APNS_MAX_RESPONSE_BYTES));
    if (body !== null && typeof body === "object" && "reason" in body) {
      return typeof body.reason === "string" ? body.reason : null;
    }
    return null;
  } catch {
    return null;
  }
}
