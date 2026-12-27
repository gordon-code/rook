// Plays a phone against a relay: enrolls a test device, has the relay push to a made-up token,
// judges Apple's answer, and removes the device again. Needs Node 22 or later and no packages.
//
// The enrollment secret is read only from a file. It is never sent, only proven, and never printed.
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";

const USAGE = `Usage:
  node scripts/smoke-relay.mjs <relay URL> --secret-file <path> [--expect-key-rejected]
  node scripts/smoke-relay.mjs <relay URL> --expect-closed

  --secret-file <path>    file that holds only the relay's ENROLL_SECRET
  --expect-key-rejected   pass only if the push key is rejected (for a deliberately wrong APNS_KEY_ID)
  --expect-closed         pass only if the relay runs and refuses new devices

Exit codes:
  0  passed
  1  a step failed, or the test device could not be removed
  2  wrong usage
  3  the push key was rejected
  4  the relay can't reach Apple
  5  Apple gave another answer
  6  the push key was accepted, but --expect-key-rejected was given`;

const MIN_SECRET_LENGTH = 32;
const REQUEST_TIMEOUT_MS = 20_000;
// The relay allows 60 seconds; the rest is room for the Date header's whole seconds and slow answers.
const MAX_CLOCK_DIFFERENCE_MS = 50_000;
const UUID_REGEX = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const PRINTABLE_ERROR_REGEX = /^[A-Za-z0-9_ ]{1,64}$/;

const SERVER_ERROR_HINT =
  "See the relay log. On a new relay, check the database migration and the uploaded secrets.";
const HINTS = {
  device_limit_reached: "Every device place is taken. Revoke one: docs/setup.md, section 7.",
  enrollment_disabled: 'ENROLLMENT_ENABLED is "false".',
  enrollment_not_configured: "ENROLL_SECRET is missing on the relay or shorter than 32 characters.",
  invalid_enroll_proof: "The file holds another secret than the relay's ENROLL_SECRET.",
};

class UsageError extends Error {}
class StepError extends Error {}

const interrupt = new AbortController();
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(signal, () => {
    console.error("Stopping. If a test device was enrolled, it is removed first.");
    interrupt.abort();
  });
}

// A closed terminal or pipe must not end the run before the test device is removed.
for (const stream of [process.stdout, process.stderr]) {
  stream.on("error", () => {});
}

function passed(step) {
  console.log(`ok    ${step}`);
}

function parseRelayOrigin(value) {
  const url = URL.canParse(value) ? new URL(value) : null;
  const isLocal = ["localhost", "127.0.0.1", "[::1]"].includes(url?.hostname);
  if (url?.protocol !== "https:" && !(url?.protocol === "http:" && isLocal)) {
    throw new UsageError("The relay URL must start with https:// (http:// only for this computer).");
  }
  if (url.href !== `${url.origin}/`) {
    throw new UsageError("The relay URL must be only the address, without a path or user name.");
  }
  return url.origin;
}

function readSecret(path) {
  let secret;
  try {
    secret = readFileSync(path, "utf8").trim();
  } catch (err) {
    throw new UsageError(`Can't read the secret file (${err.code}).`);
  }
  if (secret.length < MIN_SECRET_LENGTH) {
    throw new UsageError(`The secret file holds fewer than ${MIN_SECRET_LENGTH} characters.`);
  }
  return secret;
}

function parseOptions() {
  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        "secret-file": { type: "string" },
        "expect-key-rejected": { type: "boolean", default: false },
        "expect-closed": { type: "boolean", default: false },
      },
    });
  } catch {
    throw new UsageError("Unknown or incomplete option.");
  }
  const { positionals, values } = parsed;
  const {
    "secret-file": secretFile,
    "expect-key-rejected": expectKeyRejected,
    "expect-closed": expectClosed,
  } = values;
  if (positionals.length !== 1) {
    throw new UsageError("Give exactly one relay URL.");
  }
  const origin = parseRelayOrigin(positionals[0]);
  if (expectClosed) {
    if (secretFile !== undefined || expectKeyRejected) {
      throw new UsageError("--expect-closed takes no other option.");
    }
    return { origin, expectClosed };
  }
  if (secretFile === undefined) {
    throw new UsageError("--secret-file is missing.");
  }
  return { origin, expectClosed, expectKeyRejected, secret: readSecret(secretFile) };
}

/** `finish` lets the request complete even when the user interrupts the run. */
async function send(origin, step, method, path, { headers, body, finish = false } = {}) {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  try {
    const response = await fetch(`${origin}${path}`, {
      method,
      headers,
      body,
      redirect: "manual",
      signal: finish ? timeout : AbortSignal.any([interrupt.signal, timeout]),
    });
    const text = await response.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      // Not the relay's own answer; the status says enough.
    }
    return { status: response.status, json, date: response.headers.get("date") };
  } catch (err) {
    if (interrupt.signal.aborted && !finish) {
      throw new StepError(`${step}: interrupted`);
    }
    const reason = err.name === "TimeoutError" ? "timed out" : (err.cause?.code ?? "failed");
    throw new StepError(`${step}: the request to the relay ${reason}`);
  }
}

/** The relay's error name, or a stand-in for text that is not safe to print. */
function errorName({ json }) {
  const error = json?.error ?? json?.message;
  if (error === undefined) {
    return "no error name";
  }
  const isPrintable = typeof error === "string" && PRINTABLE_ERROR_REGEX.test(error);
  return isPrintable ? error : "an unreadable error name";
}

function unexpected(step, answer) {
  const error = errorName(answer);
  const fallback = answer.status >= 500 ? SERVER_ERROR_HINT : "";
  const hint = Object.hasOwn(HINTS, error) ? HINTS[error] : fallback;
  return new StepError(`${step}: the relay answered ${answer.status} (${error}). ${hint}`.trim());
}

function expect(step, answer, status, isValid = () => true) {
  if (answer.status !== status) {
    throw unexpected(step, answer);
  }
  if (!isValid(answer.json)) {
    throw new StepError(`${step}: the answer does not have the expected fields`);
  }
  return answer.json;
}

async function checkHealth(origin) {
  const step = "health";
  const health = expect(
    step,
    await send(origin, step, "GET", "/health"),
    200,
    (json) => json?.status === "ok" && Number.isInteger(json.api),
  );
  passed(`${step} (API level ${health.api})`);
}

async function checkClosed(origin) {
  const step = "enrollment closed";
  const answer = await send(origin, step, "GET", "/v1/devices/challenge");
  if (answer.status === 200) {
    throw new StepError(`${step}: the relay still accepts new devices`);
  }
  if (answer.status !== 403 || errorName(answer) !== "enrollment_disabled") {
    throw unexpected(step, answer);
  }
  passed(step);
}

function signP1363(privateKey, message) {
  const key = { key: privateKey, dsaEncoding: "ieee-p1363" };
  return sign("sha256", Buffer.from(message), key).toString("base64url");
}

async function enroll(origin, secret) {
  const step = "enroll a test device";
  const start = await send(origin, step, "GET", "/v1/devices/challenge");
  const { challenge } = expect(step, start, 200, (json) => typeof json?.challenge === "string");
  // With a wrong clock the relay would accept the registration but refuse the removal. A relay
  // that sends no date, such as a local one, is not checked.
  if (Math.abs(Date.now() - Date.parse(start.date)) > MAX_CLOCK_DIFFERENCE_MS) {
    throw new StepError(`${step}: this computer's clock differs too much from the relay's`);
  }

  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { x, y } = publicKey.export({ format: "jwk" });
  // The relay computes both proofs over exactly this key order.
  const jwk = { crv: "P-256", kty: "EC", x, y };
  const canonicalJwk = JSON.stringify(jwk);
  const path = "/v1/devices/register";
  const body = JSON.stringify({
    challenge,
    device_public_key_jwk: jwk,
    enroll_proof: createHmac("sha256", secret)
      .update(`${challenge}|${canonicalJwk}`)
      .digest("base64url"),
    key_pop_signature: signP1363(
      privateKey,
      `REGISTER\n${path}\n${challenge}\n${canonicalJwk}`,
    ),
  });

  let answer;
  try {
    const headers = { "Content-Type": "application/json" };
    answer = await send(origin, step, "POST", path, { headers, body, finish: true });
    // Any answer but a refusal may come after the relay has stored the device.
    if (answer.status < 400 || answer.status >= 500) {
      expect(step, answer, 201, (json) => UUID_REGEX.test(json?.device_id));
    }
  } catch (err) {
    throw new StepError(
      `${err.message}\nA test device may be left. List the devices and revoke one created just now: docs/setup.md, section 7.`,
    );
  }
  const { device_id: deviceId } = expect(step, answer, 201);
  passed(step);
  return { deviceId, privateKey };
}

function sendSigned(origin, device, step, method, path, { body = "", finish } = {}) {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = randomBytes(24).toString("base64url");
  const bodyHash = createHash("sha256").update(body).digest("hex");
  const message = [method, path, device.deviceId, bodyHash, timestamp, nonce].join("\n");
  return send(origin, step, method, path, {
    headers: {
      "X-Device-Id": device.deviceId,
      "X-Timestamp": timestamp,
      "X-Nonce": nonce,
      "X-Signature": signP1363(device.privateKey, message),
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body || undefined,
    finish,
  });
}

const isClientId = (id) => id === null || (typeof id === "string" && id !== "");

async function checkRelayInfo(origin, device) {
  const step = "relay info";
  const info = expect(
    step,
    await sendSigned(origin, device, step, "GET", "/v1/relay"),
    200,
    (json) =>
      Number.isInteger(json?.api) &&
      Number.isInteger(json.min_api) &&
      isClientId(json.google_client_id) &&
      isClientId(json.microsoft_client_id),
  );
  passed(`${step} (API level ${info.api}, serves apps from level ${info.min_api})`);
  // "Set" does not mean that sign-in works: the relay only knows that an ID and a secret exist.
  console.log(`      Google sign-in ID: ${info.google_client_id === null ? "not set" : "set"}`);
  console.log(`      Microsoft sign-in ID: ${info.microsoft_client_id === null ? "not set" : "set"}`);
}

async function connectBark(origin, device) {
  const addressKey = randomBytes(32).toString("base64url");
  const pushToken = randomBytes(32).toString("hex");

  const saveStep = "save a Bark setup";
  const body = JSON.stringify({
    address_key: addressKey,
    e2ee_key: randomBytes(16).toString("hex"),
    delivery_mode: "passive",
  });
  const path = "/v1/devices/me/bark";
  expect(saveStep, await sendSigned(origin, device, saveStep, "PUT", path, { body }), 200);
  passed(saveStep);

  const registerStep = "register a made-up push token as Bark does";
  const query = new URLSearchParams({ devicetoken: pushToken, device_type: "ios" });
  const registerPath = `/bark/${addressKey}/register?${query}`;
  expect(registerStep, await send(origin, registerStep, "GET", registerPath), 200);
  passed(registerStep);
}

/** Returns the exit code and message for the relay's answer to a test push. */
function judgePush(answer, expectKeyRejected) {
  switch (`${answer.status} ${errorName(answer)}`) {
    case "422 invalid_device_token":
      return expectKeyRejected
        ? [
            6,
            "Apple accepted the push key, but it should have been rejected. The relay can use old values for 5 minutes after a deploy.",
          ]
        : [0, "Apple accepted the push key and refused only the made-up token."];
    case "502 push_key_rejected":
      // The relay gives the same answer when it can't use its key at all.
      return expectKeyRejected
        ? [0, "The push key was rejected, as expected. Now run the normal test with the right key."]
        : [
            3,
            "The push key was rejected. Check APNS_KEY_ID, APNS_TEAM_ID and APNS_AUTH_KEY. The relay log shows bark_push_failed: status 403 is Apple's answer, 502 means the relay could not read APNS_AUTH_KEY. The relay can use old values for 5 minutes after a deploy, and for 45 minutes after a new key or team ID without a new key ID.",
          ];
    case "502 network_error":
    case "504 timeout":
      return [4, "The relay can't reach Apple. A local relay never can. On a deployed one, check APNS_HOST."];
    case "502 upstream_error":
    case "429 rate_limited":
      return [5, "Apple gave another answer. See bark_push_failed in the relay log for its status."];
    case "200 no error name":
      return [1, "Apple accepted a made-up push token, which should be impossible. Check APNS_HOST."];
    default:
      return [1, unexpected("test push", answer).message];
  }
}

async function removeDevice(origin, device) {
  const step = "remove the test device";
  let failure;
  for (const attempt of [1, 2]) {
    try {
      const path = "/v1/devices/me";
      const answer = await sendSigned(origin, device, step, "DELETE", path, { finish: true });
      // The first attempt can remove the device even though its answer never arrives.
      const wasRemoved =
        attempt === 2 && answer.status === 401 && errorName(answer) === "unknown_device";
      if (!wasRemoved) {
        expect(step, answer, 200);
      }
      passed(step);
      return true;
    } catch (err) {
      failure = err.message;
    }
  }
  console.error(`FAIL: ${failure}`);
  console.error(`The test device ${device.deviceId} may still take a device place. Revoke it (for a dev relay, use rook-relay-dev and --env dev):

npx --prefix worker wrangler d1 execute rook-relay-prod -c worker/wrangler.local.toml --env prod --remote --command "UPDATE device_public_keys SET revoked_at = unixepoch() WHERE device_id = '${device.deviceId}'"
`);
  return false;
}

async function testPush({ origin, secret, expectKeyRejected }) {
  const device = await enroll(origin, secret);
  let verdict;
  try {
    await checkRelayInfo(origin, device);
    await connectBark(origin, device);
    const step = "test push";
    const path = "/v1/devices/me/bark/test";
    const answer = await sendSigned(origin, device, step, "POST", path);
    verdict = judgePush(answer, expectKeyRejected);
  } catch (err) {
    verdict = [1, err.message];
  }
  const removed = await removeDevice(origin, device);
  const [code, message] = verdict;
  if (code !== 0) {
    console.error(`FAIL: ${message}`);
    return removed ? code : 1;
  }
  console.log(removed ? `PASS: ${message}` : `The push itself passed: ${message}`);
  return removed ? 0 : 1;
}

async function main() {
  const options = parseOptions();
  await checkHealth(options.origin);
  if (options.expectClosed) {
    await checkClosed(options.origin);
    console.log("PASS: The relay runs and refuses new devices.");
    return 0;
  }
  return testPush(options);
}

try {
  process.exitCode = await main();
} catch (err) {
  if (err instanceof UsageError) {
    console.error(`${err.message}\n\n${USAGE}`);
    process.exitCode = 2;
  } else if (err instanceof StepError) {
    console.error(`FAIL: ${err.message}`);
    process.exitCode = 1;
  } else {
    throw err;
  }
}
