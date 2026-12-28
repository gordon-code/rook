import type { Env } from "./types";

// When to raise these: docs/setup.md, "API level".
export const RELAY_API_LEVEL = 2;
export const MIN_APP_API_LEVEL = 1;

// The values wrangler.toml ships with, which stand for "not set up".
const PLACEHOLDER_ID_REGEX = /^(?:PLACEHOLDER_.*|0{8}-0{4}-0{4}-0{4}-0{11}[0-9])$/;

// Null unless both are set: without the secret, a sign-in fails after the user has consented.
function usableClientId(clientId: string | undefined, secret: string | undefined): string | null {
  const id = clientId?.trim() ?? "";
  if (id === "" || PLACEHOLDER_ID_REGEX.test(id) || !secret?.trim()) {
    return null;
  }
  return id;
}

export function relayInfoResponse(env: Env): Response {
  return Response.json(
    {
      api: RELAY_API_LEVEL,
      min_api: MIN_APP_API_LEVEL,
      google_client_id: usableClientId(
        env.GOOGLE_WORKER_CLIENT_ID,
        env.GOOGLE_WORKER_CLIENT_SECRET,
      ),
      microsoft_client_id: usableClientId(
        env.MICROSOFT_WORKER_CLIENT_ID,
        env.MICROSOFT_WORKER_CLIENT_SECRET,
      ),
    },
    { status: 200, headers: { "Cache-Control": "no-store" } },
  );
}
