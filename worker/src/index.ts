import { DurableObject } from "cloudflare:workers";

export class UserRelayDO extends DurableObject {
  async setApnsToken(_token: string): Promise<void> {
    // Replaced with real implementation in T6-worker-core.
  }

  override fetch(_request: Request): Promise<Response> {
    return Promise.resolve(new Response("Not implemented", { status: 501 }));
  }
}

export class ApnsAuthDO extends DurableObject {
  override fetch(_request: Request): Promise<Response> {
    return Promise.resolve(new Response("Not implemented", { status: 501 }));
  }
}

export default {
  fetch(request: Request): Response {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({ status: "ok" }, { status: 200 });
    }
    return Response.json({ error: "not_found" }, { status: 404 });
  },
};
