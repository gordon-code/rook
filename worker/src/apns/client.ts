import { APNS_TOKEN_REGEX } from "../bark/client";
import { apnsTokenHashPrefix, logSecurityEvent } from "../crypto";
import { allowlistedFetch, resolveAllowedApnsOrigin } from "../providers/allowlist";
import type { ApnsSendResult, Env } from "../types";

export { APNS_TOKEN_REGEX };

export interface ApnsPushParams {
  deviceId: string;
  apnsToken: string;
  badge: number;
  accountHash?: string;
}

export interface ApnsClient {
  sendBadgePush(params: ApnsPushParams): Promise<ApnsSendResult>;
}

export class HttpApnsClient implements ApnsClient {
  constructor(private readonly env: Env) {}

  async sendBadgePush(params: ApnsPushParams): Promise<ApnsSendResult> {
    if (!APNS_TOKEN_REGEX.test(params.apnsToken)) {
      return { status: "invalid_token", reason: "MalformedToken" };
    }

    const { origin } = resolveAllowedApnsOrigin(this.env.APNS_HOST);
    const url = `${origin}/3/device/${params.apnsToken}`;

    const authStub = this.env.APNS_AUTH_DO.get(
      this.env.APNS_AUTH_DO.idFromName("singleton"),
    );
    const providerJwt = await authStub.getProviderToken();

    const payload: { aps: { badge: number }; a?: string } = {
      aps: { badge: Math.max(0, Math.floor(params.badge)) },
    };
    if (params.accountHash) {
      payload.a = params.accountHash;
    }

    const response = await allowlistedFetch(
      url,
      {
        method: "POST",
        headers: {
          authorization: `bearer ${providerJwt}`,
          "apns-push-type": "alert",
          "apns-priority": "10",
          "apns-topic": this.env.APNS_BUNDLE_ID,
          "apns-collapse-id": `badge-${params.deviceId}`,
          "content-type": "application/json",
        },
        body: JSON.stringify(payload),
      },
      this.env.APNS_HOST,
    );

    if (response.ok) {
      return { status: "ok" };
    }

    let reason = `HTTP_${String(response.status)}`;
    try {
      const errBody = await response.json<{ reason?: unknown }>();
      if (typeof errBody.reason === "string" && errBody.reason.length > 0) {
        reason = errBody.reason;
      }
    } catch {
      // Ignore non-JSON APNs error body
    }

    const tokenPrefix = await apnsTokenHashPrefix(params.apnsToken);
    if (
      response.status === 410 ||
      (response.status === 400 &&
        (reason === "BadDeviceToken" || reason === "Unregistered"))
    ) {
      logSecurityEvent({
        event: "apns_token_invalidated",
        outcome: "deny",
        reason,
        deviceId: params.deviceId,
        statusCode: response.status,
        apnsTokenHashPrefix: tokenPrefix,
      });
      return { status: "invalid_token", reason };
    }

    logSecurityEvent({
      event: "apns_push_failed",
      outcome: "error",
      reason,
      deviceId: params.deviceId,
      statusCode: response.status,
      apnsTokenHashPrefix: tokenPrefix,
    });
    return { status: "error", httpStatus: response.status, reason };
  }
}
