import { DurableObject } from "cloudflare:workers";
import { base64UrlEncode, stripPemHeaders } from "../crypto";
import type { Env } from "../types";

const APNS_JWT_TTL_SECONDS = 45 * 60; // 45 minutes (inside Apple's 20-60 min window)
const APNS_JWT_CACHE_KEY = "apns_jwt_cache";
const textEncoder = new TextEncoder();

interface ApnsJwtCacheEntry {
  jwt: string;
  mintedAt: number;
  keyId?: string;
}

export class ApnsAuthDO extends DurableObject<Env> {
  private cachedJwt: string | null = null;
  private cachedKeyId: string | null = null;
  private mintedAtSec = 0;
  private signingKey: CryptoKey | null = null;
  private signingKeyId: string | null = null;
  private mintInFlight: Promise<string> | null = null;

  private async getSigningKey(): Promise<CryptoKey> {
    if (this.signingKey && this.signingKeyId === this.env.APNS_KEY_ID) {
      return this.signingKey;
    }
    const pkcs8Bytes = stripPemHeaders(this.env.APNS_AUTH_KEY);
    this.signingKey = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8Bytes,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    this.signingKeyId = this.env.APNS_KEY_ID;
    return this.signingKey;
  }

  async getProviderToken(nowSec: number = Math.floor(Date.now() / 1000)): Promise<string> {
    if (
      this.cachedJwt !== null &&
      this.cachedKeyId === this.env.APNS_KEY_ID &&
      nowSec >= this.mintedAtSec &&
      nowSec - this.mintedAtSec < APNS_JWT_TTL_SECONDS
    ) {
      return this.cachedJwt;
    }

    if (this.mintInFlight) {
      return this.mintInFlight;
    }

    this.mintInFlight = this.mintOrLoadProviderToken(nowSec);
    try {
      return await this.mintInFlight;
    } finally {
      this.mintInFlight = null;
    }
  }

  private async mintOrLoadProviderToken(nowSec: number): Promise<string> {
    const stored = await this.ctx.storage.get<ApnsJwtCacheEntry>(APNS_JWT_CACHE_KEY);
    if (
      stored &&
      typeof stored.jwt === "string" &&
      typeof stored.mintedAt === "number" &&
      stored.keyId === this.env.APNS_KEY_ID &&
      nowSec >= stored.mintedAt &&
      nowSec - stored.mintedAt < APNS_JWT_TTL_SECONDS
    ) {
      this.cachedJwt = stored.jwt;
      this.cachedKeyId = stored.keyId;
      this.mintedAtSec = stored.mintedAt;
      return stored.jwt;
    }

    const header = base64UrlEncode(
      textEncoder.encode(
        JSON.stringify({
          alg: "ES256",
          kid: this.env.APNS_KEY_ID,
        }),
      ),
    );
    const claims = base64UrlEncode(
      textEncoder.encode(
        JSON.stringify({
          iss: this.env.APNS_TEAM_ID,
          iat: nowSec,
        }),
      ),
    );

    const signingInput = `${header}.${claims}`;
    const key = await this.getSigningKey();
    const signature = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      textEncoder.encode(signingInput),
    );

    const jwt = `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;
    this.cachedJwt = jwt;
    this.cachedKeyId = this.env.APNS_KEY_ID;
    this.mintedAtSec = nowSec;
    await this.ctx.storage.put<ApnsJwtCacheEntry>(APNS_JWT_CACHE_KEY, {
      jwt,
      mintedAt: nowSec,
      keyId: this.env.APNS_KEY_ID,
    });
    return jwt;
  }

  override fetch(_request: Request): Promise<Response> {
    return Promise.resolve(new Response("Not Found", { status: 404 }));
  }
}
