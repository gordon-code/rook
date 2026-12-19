import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeAll } from "vitest";

interface TestEnvWithMigrations {
  DB: D1Database;
  TEST_MIGRATIONS?: Parameters<typeof applyD1Migrations>[1];
}

beforeAll(async () => {
  const testEnv = env as unknown as TestEnvWithMigrations;
  if (testEnv.TEST_MIGRATIONS) {
    await applyD1Migrations(testEnv.DB, testEnv.TEST_MIGRATIONS);
  }
});
