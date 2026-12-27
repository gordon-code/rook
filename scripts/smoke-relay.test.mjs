// Runs smoke-relay.mjs against a stand-in relay that checks proofs and signatures like the real one.
// Run with: node --test scripts/smoke-relay.test.mjs
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, createHmac, createPublicKey, randomUUID, verify } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = fileURLToPath(new URL("smoke-relay.mjs", import.meta.url));
const SECRET = "not-a-real-secret-".repeat(3);
const RELAY_INFO = { api: 7, min_api: 3, google_client_id: null, microsoft_client_id: "some-id" };

let folder;
let secretFile;

before(() => {
  folder = mkdtempSync(join(tmpdir(), "smoke-relay-"));
  secretFile = join(folder, "secret");
  writeFileSync(secretFile, `${SECRET}\n`);
});
after(() => rmSync(folder, { recursive: true, force: true }));

function verifies(jwk, message, signature) {
  const key = createPublicKey({ key: jwk, format: "jwk" });
  const signed = Buffer.from(signature, "base64url");
  return verify("sha256", Buffer.from(message), { key, dsaEncoding: "ieee-p1363" }, signed);
}

/** An entry in `answers` replaces the answer to "METHOD /path"; a function also decides when to send it. */
async function startRelay(t, answers = {}) {
  const challenge = "c".repeat(43);
  const relay = { calls: [], deviceId: randomUUID(), enrolled: false };
  const nonces = new Set();
  let jwk;
  let addressKey;
  let pushToken;

  function answer(request, url, body) {
    const { method, headers } = request;
    const path = url.pathname;
    if (path === "/health") return [200, { status: "ok", api: 7 }];
    if (path === "/v1/devices/challenge") return [200, { challenge, expiresAt: 0 }];
    if (path === "/v1/devices/register") {
      const sent = JSON.parse(body);
      jwk = sent.device_public_key_jwk;
      const canonical = JSON.stringify({ crv: "P-256", kty: "EC", x: jwk.x, y: jwk.y });
      const proof = createHmac("sha256", SECRET).update(`${challenge}|${canonical}`);
      if (sent.enroll_proof !== proof.digest("base64url")) {
        return [401, { error: "invalid_enroll_proof" }];
      }
      const message = `REGISTER\n${path}\n${challenge}\n${canonical}`;
      if (!verifies(jwk, message, sent.key_pop_signature)) {
        return [401, { error: "invalid_key_pop_signature" }];
      }
      relay.enrolled = true;
      return [201, { device_id: relay.deviceId }];
    }
    if (path.startsWith("/bark/")) {
      if (path !== `/bark/${addressKey}/register`) return [404, { code: 404, message: "not found" }];
      const token = url.searchParams.get("devicetoken");
      if (!/^[0-9a-f]{64}$/.test(token) || url.searchParams.get("device_type") !== "ios") {
        return [400, { code: 400, message: "bad request" }];
      }
      pushToken = token;
      return [200, { code: 200, message: "success" }];
    }

    if (url.search !== "") return [400, { error: "unexpected_query_string" }];
    const timestamp = headers["x-timestamp"];
    if (!/^\d+$/.test(timestamp) || Math.abs(Date.now() / 1000 - Number(timestamp)) > 60) {
      return [401, { error: "timestamp_out_of_window" }];
    }
    const nonce = headers["x-nonce"];
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(nonce)) return [401, { error: "invalid_nonce_format" }];
    if (nonces.has(nonce)) return [401, { error: "nonce_replayed" }];
    nonces.add(nonce);

    const signed = [
      method,
      path,
      relay.deviceId,
      createHash("sha256").update(body).digest("hex"),
      timestamp,
      nonce,
    ].join("\n");
    if (headers["x-device-id"] !== relay.deviceId || !verifies(jwk, signed, headers["x-signature"])) {
      return [401, { error: "invalid_signature" }];
    }
    switch (`${method} ${path}`) {
      case "GET /v1/relay":
        return [200, RELAY_INFO];
      case "PUT /v1/devices/me/bark": {
        const setup = JSON.parse(body);
        if (
          !/^[A-Za-z0-9_-]{43}$/.test(setup.address_key) ||
          !/^[\x21-\x7e]{32}$/.test(setup.e2ee_key) ||
          !["passive", "active"].includes(setup.delivery_mode)
        ) {
          return [400, { error: "invalid_bark_config" }];
        }
        addressKey = setup.address_key;
        return [200, { ok: true }];
      }
      case "POST /v1/devices/me/bark/test":
        if (!addressKey) return [400, { error: "not_configured" }];
        if (!pushToken) return [400, { error: "not_connected" }];
        return [422, { error: "invalid_device_token" }];
      case "DELETE /v1/devices/me":
        relay.enrolled = false;
        return [200, { ok: true }];
    }
    return [404, { error: "not_found" }];
  }

  const server = createServer(async (request, response) => {
    let body = "";
    for await (const chunk of request) body += chunk;
    const url = new URL(request.url, "http://localhost");
    const call = `${request.method} ${url.pathname.replace(/^\/bark\/[^/]+/, "/bark/KEY")}`;
    relay.calls.push(call);
    const replacement = answers[call];
    const [status, json, headers] =
      (typeof replacement === "function" ? await replacement(relay) : replacement) ??
      answer(request, url, body);
    response.writeHead(status, { "content-type": "application/json", ...headers });
    response.end(JSON.stringify(json));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  relay.url = `http://127.0.0.1:${server.address().port}`;
  return relay;
}

function start(args) {
  const child = spawn(process.execPath, [SCRIPT, ...args], {
    timeout: 60_000,
    killSignal: "SIGKILL",
  });
  let output = "";
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", (chunk) => (output += chunk));
  }
  const result = once(child, "close").then(([code]) => {
    assert.ok(!output.includes(SECRET.slice(0, 18)), "the secret was printed");
    return { code, output };
  });
  return { child, result };
}

const run = (...args) => start(args).result;
const PUSH = "POST /v1/devices/me/bark/test";

test("passes when Apple refuses only the made-up push token", async (t) => {
  const relay = await startRelay(t);
  const { code, output } = await run(relay.url, "--secret-file", secretFile);
  assert.equal(code, 0, output);
  assert.match(output, /^PASS: /m);
  assert.match(output, /Google sign-in ID: not set/);
  assert.match(output, /Microsoft sign-in ID: set/);
  assert.ok(!output.includes("some-id"));
  assert.equal(relay.enrolled, false);
  assert.deepEqual(relay.calls, [
    "GET /health",
    "GET /v1/devices/challenge",
    "POST /v1/devices/register",
    "GET /v1/relay",
    "PUT /v1/devices/me/bark",
    "GET /bark/KEY/register",
    PUSH,
    "DELETE /v1/devices/me",
  ]);
});

for (const [status, error, normal, expectingRejection] of [
  [422, "invalid_device_token", 0, 6],
  [502, "push_key_rejected", 3, 0],
  [502, "network_error", 4, 4],
  [504, "timeout", 4, 4],
  [502, "upstream_error", 5, 5],
  [429, "rate_limited", 5, 5],
  [400, "not_connected", 1, 1],
  [200, undefined, 1, 1],
]) {
  test(`push answer ${status} ${error}: exit ${normal}, or ${expectingRejection} with --expect-key-rejected`, async (t) => {
    const relay = await startRelay(t, { [PUSH]: [status, { error }] });
    const args = [relay.url, "--secret-file", secretFile];
    for (const [want, extra] of [
      [normal, []],
      [expectingRejection, ["--expect-key-rejected"]],
    ]) {
      const { code, output } = await run(...args, ...extra);
      assert.equal(code, want, output);
      assert.equal(/^PASS: /m.test(output), want === 0, output);
      assert.equal(relay.enrolled, false);
    }
  });
}

test("points to the relay log and its setup when the relay fails", async (t) => {
  const relay = await startRelay(t, {
    "PUT /v1/devices/me/bark": [503, { error: "service_unavailable" }],
  });
  const { code, output } = await run(relay.url, "--secret-file", secretFile);
  assert.equal(code, 1, output);
  assert.match(output, /503 \(service_unavailable\)\. See the relay log\./);
  assert.equal(relay.enrolled, false);
});

test("removes the device after a failed step", async (t) => {
  const relay = await startRelay(t, { "GET /v1/relay": [200, { ...RELAY_INFO, api: "7" }] });
  const { code, output } = await run(relay.url, "--secret-file", secretFile);
  assert.equal(code, 1, output);
  assert.equal(relay.enrolled, false);
  assert.ok(!relay.calls.includes(PUSH));
});

for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  test(`removes the device when stopped by ${signal}`, async (t) => {
    let child;
    const relay = await startRelay(t, {
      [PUSH]: () => {
        child.kill(signal);
        return new Promise(() => {});
      },
    });
    const started = start([relay.url, "--secret-file", secretFile]);
    child = started.child;
    const { code, output } = await started.result;
    assert.equal(code, 1, output);
    assert.match(output, /interrupted/);
    assert.equal(relay.enrolled, false);
  });
}

test("finishes the registration when interrupted, so that the device can be removed", async (t) => {
  let child;
  const relay = await startRelay(t, {
    "POST /v1/devices/register": async () => {
      child.kill("SIGINT");
      await once(child.stderr, "data");
    },
  });
  const started = start([relay.url, "--secret-file", secretFile]);
  child = started.child;
  const { code, output } = await started.result;
  assert.equal(code, 1, output);
  assert.match(output, /interrupted/);
  assert.equal(relay.calls.at(-1), "DELETE /v1/devices/me");
  assert.equal(relay.enrolled, false);
});

test("does not print an error name that could be anything", async (t) => {
  for (const error of ["\u001b[2Jcleared", { toString: 1 }]) {
    const relay = await startRelay(t, { "GET /health": [500, { error }] });
    const { code, output } = await run(relay.url, "--secret-file", secretFile);
    assert.equal(code, 1, output);
    assert.match(output, /an unreadable error name/);
    assert.ok(!output.includes("cleared"));
  }
});

test("removes the device when nobody reads the output any more", async (t) => {
  let child;
  const relay = await startRelay(t, {
    "GET /v1/relay": () => {
      child.stdout.destroy();
      child.stderr.destroy();
    },
  });
  const started = start([relay.url, "--secret-file", secretFile]);
  child = started.child;
  assert.equal((await started.result).code, 0);
  assert.equal(relay.enrolled, false);
});

test("a device that can't be removed fails the run and is named with the revoke command", async (t) => {
  const relay = await startRelay(t, {
    "DELETE /v1/devices/me": [503, { error: "service_unavailable" }],
  });
  const { code, output } = await run(relay.url, "--secret-file", secretFile);
  assert.equal(code, 1, output);
  assert.doesNotMatch(output, /^PASS: /m);
  assert.ok(output.includes(`WHERE device_id = '${relay.deviceId}'"`), output);
});

test("tries the removal twice, and accepts that the first one worked unseen", async (t) => {
  for (const [first, second] of [
    [503, undefined],
    [503, [401, { error: "unknown_device" }]],
  ]) {
    const answers = [[first, { error: "service_unavailable" }], second];
    const relay = await startRelay(t, { "DELETE /v1/devices/me": () => answers.shift() });
    const { code, output } = await run(relay.url, "--secret-file", secretFile);
    assert.equal(code, 0, output);
    assert.deepEqual(answers, []);
  }

  const relay = await startRelay(t, {
    "DELETE /v1/devices/me": [401, { error: "invalid_signature" }],
  });
  assert.equal((await run(relay.url, "--secret-file", secretFile)).code, 1);
});

test("enrolls nothing when this computer's clock is wrong", async (t) => {
  for (const minutes of [-2, 2]) {
    const date = new Date(Date.now() + minutes * 60_000).toUTCString();
    const relay = await startRelay(t, {
      "GET /v1/devices/challenge": [200, { challenge: "c".repeat(43) }, { date }],
    });
    const { code, output } = await run(relay.url, "--secret-file", secretFile);
    assert.equal(code, 1, output);
    assert.match(output, /clock/);
    assert.equal(relay.calls.at(-1), "GET /v1/devices/challenge");
  }
});

test("says that a device may be left when the registration answer is unusable", async (t) => {
  for (const answer of [
    [201, { device_id: "x'; DROP TABLE device_public_keys; --" }],
    [500, { error: "internal_error" }],
  ]) {
    const relay = await startRelay(t, { "POST /v1/devices/register": answer });
    const { code, output } = await run(relay.url, "--secret-file", secretFile);
    assert.equal(code, 1, output);
    assert.match(output, /may be left/);
    assert.doesNotMatch(output, /DROP TABLE/);
  }
});

test("a wrong secret fails before anything is enrolled", async (t) => {
  const relay = await startRelay(t);
  const wrong = join(folder, "wrong");
  writeFileSync(wrong, "x".repeat(40));
  const { code, output } = await run(relay.url, "--secret-file", wrong);
  assert.equal(code, 1, output);
  assert.match(output, /invalid_enroll_proof/);
  assert.ok(!output.includes("xxxx"), "the secret was printed");
  assert.doesNotMatch(output, /may be left/);
});

test("never follows a redirect", async (t) => {
  const other = await startRelay(t);
  const relay = await startRelay(t, {
    "GET /health": [302, {}, { location: `${other.url}/health` }],
  });
  const { code } = await run(relay.url, "--secret-file", secretFile);
  assert.equal(code, 1);
  assert.deepEqual(other.calls, []);
});

test("--expect-closed passes only when enrollment is off", async (t) => {
  const closed = await startRelay(t, {
    "GET /v1/devices/challenge": [403, { error: "enrollment_disabled" }],
  });
  assert.equal((await run(closed.url, "--expect-closed")).code, 0);

  const open = await startRelay(t);
  assert.equal((await run(open.url, "--expect-closed")).code, 1);

  for (const answer of [
    [503, { error: "enrollment_not_configured" }],
    [403, { error: "blocked_by_a_proxy" }],
  ]) {
    const relay = await startRelay(t, { "GET /v1/devices/challenge": answer });
    assert.equal((await run(relay.url, "--expect-closed")).code, 1);
  }
});

test("refuses wrong usage before any request", async (t) => {
  const relay = await startRelay(t);
  const short = join(folder, "short");
  writeFileSync(short, "too-short");
  for (const args of [
    [],
    [relay.url],
    [relay.url, "--secret-file", join(folder, "missing")],
    [relay.url, "--secret-file", short],
    [relay.url, "--secret-file", secretFile, "--expect-closed"],
    [relay.url, "--expect-closed", "--expect-key-rejected"],
    [relay.url, `--secret=${SECRET}`],
    [relay.url, "--secret-file", secretFile, SECRET],
    [`${relay.url}/v1`, "--secret-file", secretFile],
    ["http://relay.example.com", "--secret-file", secretFile],
    ["relay.example.com", "--secret-file", secretFile],
  ]) {
    const { code, output } = await run(...args);
    assert.equal(code, 2, output);
  }
  assert.deepEqual(relay.calls, []);
});
