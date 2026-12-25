const ALLOWED_APNS_HOSTS = new Set(["api.push.apple.com", "api.sandbox.push.apple.com"]);

const RAW_TRAVERSAL_PATTERN = /(?:^|\/)\.\.(?:\/|\?|#|$)|%2e|%2f|%5c|\\/i;

const HOST_PATH_ALLOWLIST: Record<string, readonly RegExp[]> = {
  "oauth2.googleapis.com": [/^\/token$/, /^\/revoke$/],
  "www.googleapis.com": [/^\/oauth2\/v3\/certs$/],
  "gmail.googleapis.com": [
    /^\/gmail\/v1\/users\/me\/profile$/,
    /^\/gmail\/v1\/users\/me\/labels\/INBOX$/,
    /^\/gmail\/v1\/users\/me\/watch$/,
    /^\/gmail\/v1\/users\/me\/stop$/,
  ],
  "login.microsoftonline.com": [
    /^\/(?:common|consumers|9188040d-6c67-4c5b-b112-36a304b66dad)\/oauth2\/v2\.0\/token$/,
  ],
  "graph.microsoft.com": [
    /^\/v1\.0\/me\/mailFolders\/inbox$/,
    /^\/v1\.0\/subscriptions$/,
    /^\/v1\.0\/subscriptions\/[A-Za-z0-9\-_]{1,128}$/,
  ],
};

const APNS_PATH_REGEX = /^\/3\/device\/[0-9a-fA-F]{64,200}$/;

export class AllowlistError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AllowlistError";
  }
}

export function resolveAllowedApnsOrigin(configuredHost: string): { origin: string; hostname: string } {
  const trimmed = configuredHost.trim();
  const candidate = trimmed.startsWith("https://") || trimmed.startsWith("http://")
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new AllowlistError("Invalid APNS_HOST configuration");
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.port !== "" ||
    parsed.pathname !== "/" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    !ALLOWED_APNS_HOSTS.has(parsed.hostname)
  ) {
    throw new AllowlistError("Disallowed APNS_HOST configuration");
  }

  return { origin: `https://${parsed.hostname}`, hostname: parsed.hostname };
}

export function validateOutboundUrl(rawUrl: string, configuredApnsHost: string): URL {
  if (RAW_TRAVERSAL_PATTERN.test(rawUrl)) {
    throw new AllowlistError("Outbound URL contains disallowed path traversal or encoded separators");
  }

  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new AllowlistError("Malformed outbound URL");
  }

  if (url.protocol !== "https:") {
    throw new AllowlistError("Outbound URL must use https");
  }

  if (url.username !== "" || url.password !== "") {
    throw new AllowlistError("Outbound URL must not contain userinfo");
  }

  if (url.port !== "") {
    throw new AllowlistError("Outbound URL must not specify a custom port");
  }

  const apns = resolveAllowedApnsOrigin(configuredApnsHost);
  if (url.hostname === apns.hostname) {
    if (!APNS_PATH_REGEX.test(url.pathname) || url.search !== "" || url.hash !== "") {
      throw new AllowlistError("Disallowed APNs outbound path");
    }
    return url;
  }

  if (!Object.hasOwn(HOST_PATH_ALLOWLIST, url.hostname)) {
    throw new AllowlistError("Outbound hostname is not allowlisted");
  }
  const allowedPatterns = HOST_PATH_ALLOWLIST[url.hostname];
  if (!allowedPatterns) {
    throw new AllowlistError("Outbound hostname is not allowlisted");
  }

  const pathAllowed = allowedPatterns.some((pattern) => pattern.test(url.pathname));
  if (!pathAllowed) {
    throw new AllowlistError("Outbound pathname is not allowlisted");
  }

  return url;
}

// redirect: "error" throws in workerd at this compatibility date, so redirects are
// taken manually and rejected here.
export async function fetchWithoutRedirects(url: string, init: RequestInit): Promise<Response> {
  const response = await fetch(url, { ...init, redirect: "manual" });
  if (response.status >= 300 && response.status < 400) {
    await response.body?.cancel().catch(() => undefined);
    throw new TypeError("Outbound redirect blocked");
  }
  return response;
}

export async function allowlistedFetch(
  rawUrl: string,
  init: RequestInit,
  configuredApnsHost: string,
): Promise<Response> {
  const validated = validateOutboundUrl(rawUrl, configuredApnsHost);
  return fetchWithoutRedirects(validated.toString(), init);
}
