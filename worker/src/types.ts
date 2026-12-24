import type { ApnsAuthDO } from "./do/ApnsAuthDO";
import type { UserRelayDO } from "./do/UserRelayDO";

export type ProviderKind = "gmail" | "graph";

export type AccountStatus = "active" | "reauth_required";

export type ApnsSendResult =
  | { status: "ok" }
  | { status: "invalid_token"; reason: string }
  | { status: "error"; httpStatus: number; reason: string };

export type PushSendResult =
  | { status: "ok" }
  | { status: "invalid_token"; reason: string }
  | { status: "error"; httpStatus: number; reason: string };

export type BarkDeliveryMode = "passive" | "active";

// The relay never stores the Bark address key, only its HMAC.
export interface BarkConfig {
  e2eeKey: string;
  deliveryMode: BarkDeliveryMode;
}

export interface SecurityAuditEvent {
  event: string;
  outcome: "allow" | "deny" | "error";
  reason?: string;
  deviceId?: string;
  accountId?: string;
  provider?: ProviderKind;
  path?: string;
  statusCode?: number;
  apnsTokenHashPrefix?: string;
}

export interface RateLimit {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  DB: D1Database;
  USER_RELAY_DO: DurableObjectNamespace<UserRelayDO>;
  APNS_AUTH_DO: DurableObjectNamespace<ApnsAuthDO>;
  ENROLL_RATE_LIMITER: RateLimit;

  ENVIRONMENT: string;
  ALLOW_SIMULATOR_ATTEST_BYPASS: string;

  TOKEN_ENCRYPTION_KEY_V1: string;
  TOKEN_ENCRYPTION_KEY_V2?: string;
  WEBHOOK_LOOKUP_HMAC_KEY: string;

  APNS_HOST: string;
  APNS_AUTH_KEY: string;
  APNS_KEY_ID: string;
  APNS_TEAM_ID: string;
  APNS_BUNDLE_ID: string;

  // Device enrollment
  ENROLL_SECRET?: string;
  MAX_ENROLLED_DEVICES?: string;
  ENROLLMENT_ENABLED?: string;

  // Optional provider & OAuth bindings
  WORKER_BASE_URL?: string;
  GMAIL_WEBHOOK_AUDIENCE?: string;
  PUBSUB_PUSH_SA_EMAIL?: string;
  PUBSUB_SUBSCRIPTION_NAME?: string;
  GMAIL_PUBSUB_TOPIC?: string;
  GOOGLE_WORKER_CLIENT_ID?: string;
  MICROSOFT_WORKER_CLIENT_ID?: string;
  GOOGLE_WORKER_CLIENT_SECRET?: string;
  MICROSOFT_WORKER_CLIENT_SECRET?: string;
  ALLOWED_GOOGLE_REDIRECT_URI?: string;
  ALLOWED_MICROSOFT_REDIRECT_URI?: string;
}

export interface AccountStatusDTO {
  accountId: string;
  status: AccountStatus;
}

export interface RegisterAccountInput {
  deviceId?: string;
  accountId: string;
  provider: ProviderKind;
  expectedProviderSubject: string;
  authCode: string;
  codeVerifier: string;
  redirectUri: string;
  nowSec?: number;
}

export type RegisterAccountResult =
  | {
      ok: true;
      accountId: string;
      providerSubject: string;
      normalizedEmail: string;
    }
  | {
      ok: false;
      status: 400 | 403 | 409 | 502;
      error: string;
    };

export type GraphLifecycleEvent =
  | "reauthorizationRequired"
  | "subscriptionRemoved"
  | "missed";

export interface AccountSeedInput {
  accountId: string;
  provider: ProviderKind;
  providerSubject: string;
  lookupKey: string;
  encRefreshToken: string;
  keyVersion: number;
  unreadCount: number;
  lastHistoryId?: string | null;
  debounceDueAt?: number | null;
  watchExpiresAt?: number | null;
  subscriptionId?: string | null;
  clientStateHash?: string | null;
  status?: AccountStatus;
}
