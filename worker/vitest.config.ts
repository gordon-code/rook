import { generateKeyPairSync } from "node:crypto";
import path from "node:path";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const TEST_APNS_P8_KEY = generateKeyPairSync("ec", {
  namedCurve: "P-256",
}).privateKey.export({
  type: "pkcs8",
  format: "pem",
}) as string;

export default defineConfig({
  test: {
    setupFiles: ["./test/setup.ts"],
  },
  plugins: [
    cloudflareTest(async () => {
      const migrationsPath = path.join(import.meta.dirname, "migrations");
      const migrations = await readD1Migrations(migrationsPath);

      return {
        wrangler: { configPath: "./wrangler.toml" },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            ENVIRONMENT: "dev",
            ENROLL_SECRET: "test-enroll-secret-not-a-real-value-0123456789",
            MAX_ENROLLED_DEVICES: "5",
            ENROLLMENT_ENABLED: "true",
            TOKEN_ENCRYPTION_KEY_V1:
              "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            TOKEN_ENCRYPTION_KEY_V2:
              "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            WEBHOOK_LOOKUP_HMAC_KEY:
              "test-hmac-lookup-key-0123456789abcdef0123456789abcdef",
            APNS_HOST: "https://api.push.apple.com",
            APNS_AUTH_KEY: TEST_APNS_P8_KEY,
            APNS_KEY_ID: "LH4T9V5U4R",
            APNS_TEAM_ID: "5U8LBRXG3A",
            APNS_BUNDLE_ID: "me.fin.bark",
            WORKER_BASE_URL: "https://dev-relay.example.com",
            GMAIL_WEBHOOK_AUDIENCE: "https://dev-relay.example.com/webhooks/gmail",
            PUBSUB_PUSH_SA_EMAIL: "rook-pubsub@test-project.iam.gserviceaccount.com",
            PUBSUB_SUBSCRIPTION_NAME:
              "projects/test-project/subscriptions/rook-gmail-push",
            GMAIL_PUBSUB_TOPIC: "projects/test-project/topics/rook-gmail-events",
            GOOGLE_WORKER_CLIENT_ID: "test-google-worker-client-id",
            MICROSOFT_WORKER_CLIENT_ID: "00000000-0000-0000-0000-000000000002",
            GOOGLE_WORKER_CLIENT_SECRET: "test-google-worker-secret",
            MICROSOFT_WORKER_CLIENT_SECRET: "test-microsoft-worker-secret",
            ALLOWED_GOOGLE_REDIRECT_URI:
              "https://dev-relay.example.com/oauth/google/worker",
            ALLOWED_MICROSOFT_REDIRECT_URI:
              "https://dev-relay.example.com/oauth/microsoft/worker",
          },
          ratelimits: {
            ENROLL_RATE_LIMITER: {
              namespace_id: "1001",
              simple: { limit: 30, period: 60 },
            },
          },
        },
      };
    }),
  ],
});
