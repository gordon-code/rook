import type { Env } from "./types";

// When to raise these: docs/setup.md, "API level".
export const RELAY_API_LEVEL = 1;
export const MIN_APP_API_LEVEL = 1;

// The values wrangler.toml ships with, which stand for "not set up".
const PLACEHOLDER_ID_REGEX = /^(?:PLACEHOLDER_.*|0{8}-0{4}-0{4}-0{4}-0{11}[0-9])$/;

function configuredId(value: string | undefined): string | null {
  const id = value?.trim() ?? "";
  return id === "" || PLACEHOLDER_ID_REGEX.test(id) ? null : id;
}

export function relayInfoResponse(env: Env): Response {
  return Response.json(
    {
      api: RELAY_API_LEVEL,
      min_api: MIN_APP_API_LEVEL,
      google_client_id: configuredId(env.GOOGLE_WORKER_CLIENT_ID),
      microsoft_client_id: configuredId(env.MICROSOFT_WORKER_CLIENT_ID),
    },
    { status: 200, headers: { "Cache-Control": "no-store" } },
  );
}
