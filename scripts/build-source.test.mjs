// Tests build-source.mjs against release data shaped like GitHub's API answers.
// Run with: node --test scripts/build-source.test.mjs
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { buildSource, FORBIDDEN_APP_FIELDS, REPOSITORY, SOURCE_URL } from "./build-source.mjs";

const SCRIPT = fileURLToPath(new URL("build-source.mjs", import.meta.url));
const LISTING = new URL("../release/source/listing.json", import.meta.url);
const WORKFLOW = new URL("../.github/workflows/source.yml", import.meta.url);

const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const readListing = () => JSON.parse(readFileSync(LISTING, "utf8"));

let nextAssetId = 1000;

/** One entry of GET /repos/{owner}/{repo}/releases. `details` replaces fields of rook-release.json. */
function release(version, { details = {}, ipa = Buffer.from(`ipa of ${version}`), ...fields } = {}) {
  const tag = `v${version}`;
  const manifest = Buffer.from(
    JSON.stringify({
      version,
      buildVersion: version,
      minOSVersion: "18.0",
      size: ipa.length,
      sha256: sha256(ipa),
      ...details,
    }),
  );
  const asset = (name, content) => ({
    id: nextAssetId++,
    name,
    state: "uploaded",
    size: content.length,
    digest: `sha256:${sha256(content)}`,
    browser_download_url: `https://github.com/${REPOSITORY}/releases/download/${tag}/${name}`,
    content,
  });
  return {
    tag_name: tag,
    draft: false,
    prerelease: false,
    immutable: true,
    created_at: "2027-01-02T10:00:00Z",
    published_at: "2027-01-02T10:20:30Z",
    body: `Notes for ${version}`,
    assets: [asset(`Rook-${version}.ipa`, ipa), asset("rook-release.json", manifest)],
    ...fields,
  };
}

function build(releases, { tags, listing = readListing(), allowEmpty = false } = {}) {
  const assets = releases.flatMap((entry) => entry.assets);
  return buildSource({
    listing,
    releases,
    tags: tags ?? releases.filter((entry) => !entry.draft).map((entry) => entry.tag_name),
    readAsset: async (id) => assets.find((asset) => asset.id === id).content,
    allowEmpty,
  });
}

const versionsOf = (source) => source.apps[0].versions.map((entry) => entry.version);
const ipaOf = (entry) => entry.assets[0];
const manifestOf = (entry) => entry.assets[1];

test("a release becomes a version entry with every field SideStore checks", async () => {
  const entry = release("0.1.0", { body: "First line\r\nSecond line\r\n" });
  const source = await build([entry]);

  assert.equal(source.version, 2);
  assert.equal(source.sourceURL, "https://rook.gordoncode.dev/source.json");
  assert.equal(source.identifier, "com.rookmail.source");
  assert.equal(source.apps.length, 1);
  assert.equal(source.apps[0].bundleIdentifier, "com.rookmail.Rook");
  assert.deepEqual(source.apps[0].appPermissions, { entitlements: [], privacy: {} });
  assert.deepEqual(source.apps[0].versions, [
    {
      version: "0.1.0",
      buildVersion: "0.1.0",
      date: "2027-01-02T10:20:30Z",
      localizedDescription: "First line\nSecond line",
      downloadURL: "https://github.com/gordon-code/rook/releases/download/v0.1.0/Rook-0.1.0.ipa",
      size: ipaOf(entry).size,
      sha256: sha256(ipaOf(entry).content),
      minOSVersion: "18.0",
    },
  ]);
});

test("a release without notes and with another minimum iOS version is accepted", async () => {
  const entry = release("0.1.0", { body: null, details: { minOSVersion: "17.4.1" } });
  const [version] = (await build([entry])).apps[0].versions;
  assert.equal(version.localizedDescription, "");
  assert.equal(version.minOSVersion, "17.4.1");
});

test("the store entry has the fields SideStore requires", async () => {
  const source = await build([release("0.1.0")]);
  const [app] = source.apps;
  assert.equal(source.name, "Rook");
  assert.match(source.tintColor, /^#[0-9A-F]{6}$/);
  for (const key of ["name", "bundleIdentifier", "developerName", "localizedDescription", "iconURL"]) {
    assert.equal(typeof app[key], "string", key);
    assert.notEqual(app[key].trim(), "", key);
  }
  assert.match(app.tintColor, /^#[0-9A-F]{6}$/);
});

test("versions are sorted by number, not by date or list order", async () => {
  const releases = [
    release("0.9.0", { published_at: "2027-05-01T00:00:00Z" }),
    release("0.10.0", { published_at: "2027-02-01T00:00:00Z" }),
    release("1.0.0", { published_at: "2027-01-01T00:00:00Z" }),
    release("0.10.2", { published_at: "2027-03-01T00:00:00Z" }),
  ];
  assert.deepEqual(versionsOf(await build(releases)), ["1.0.0", "0.10.2", "0.10.0", "0.9.0"]);
});

test("drafts, pre-releases and other tags are left out", async () => {
  const other = (tag) => ({ ...release("0.9.9"), tag_name: tag });
  const releases = [
    release("0.4.0", { draft: true, published_at: null, assets: [] }),
    release("0.3.0", { prerelease: true }),
    ...["0.3.1", "v0.3", "v0.3.1-rc.1", "v0.3.01", "relay-v0.3.1", "v0.3.1\n"].map(other),
    release("0.1.0"),
  ];
  assert.deepEqual(versionsOf(await build(releases)), ["0.1.0"]);
});

test("without any version tag the app list is empty", async () => {
  const source = await build([], { tags: ["v0.1.0-rc.1", "relay-1"] });
  assert.deepEqual(source.apps, []);
  assert.equal(source.sourceURL, SOURCE_URL);
});

const emptied = {
  withdrawn: { releases: () => [release("0.1.0", { prerelease: true })] },
  deleted: { releases: () => [], tags: ["v0.1.0"] },
  "still a draft": { releases: () => [release("0.1.0", { draft: true })], tags: ["v0.1.0"] },
};
for (const [name, { releases, tags }] of Object.entries(emptied)) {
  test(`an app list emptied by a release that is ${name} needs allow-empty`, async () => {
    await assert.rejects(build(releases(), { tags }), /v0\.1\.0.*--allow-empty/s);
    assert.deepEqual((await build(releases(), { tags, allowEmpty: true })).apps, []);
  });
}

test("allow-empty changes nothing while a release is available", async () => {
  assert.deepEqual(versionsOf(await build([release("0.1.0")], { allowEmpty: true })), ["0.1.0"]);
});

/** Each case breaks one published release; the source must then not be built at all. */
const broken = {
  "a missing IPA": [(entry) => entry.assets.splice(0, 1), /exactly one \.ipa/],
  "two IPAs": [
    (entry) => entry.assets.push({ ...ipaOf(entry), id: 1, name: "Rook-0.2.0-old.IPA" }),
    /exactly one \.ipa/,
  ],
  "an IPA named after another version": [
    (entry) => (ipaOf(entry).name = "Rook-0.1.0.ipa"),
    /Rook-0\.2\.0\.ipa/,
  ],
  "a missing rook-release.json": [(entry) => entry.assets.splice(1, 1), /rook-release\.json/],
  "an unfinished upload": [(entry) => (ipaOf(entry).state = "starter"), /not fully uploaded/],
  "an IPA without a checksum": [(entry) => (ipaOf(entry).digest = null), /SHA-256/],
  "an IPA with a malformed checksum": [(entry) => (ipaOf(entry).digest += "0"), /no SHA-256/],
  "a download address elsewhere": [
    (entry) => (ipaOf(entry).browser_download_url = "https://example.com/Rook-0.2.0.ipa"),
    /download address/,
  ],
  "a rook-release.json that is not the uploaded file": [
    (entry) => (manifestOf(entry).content = Buffer.from("{}")),
    /rook-release\.json.*checksum/,
  ],
  "a date with fractions of a second": [
    (entry) => (entry.published_at = "2027-01-02T10:20:30.123Z"),
    /published_at/,
  ],
};
for (const [name, [damage, message]] of Object.entries(broken)) {
  test(`${name} stops the build`, async () => {
    const entry = release("0.2.0");
    damage(entry);
    await assert.rejects(build([entry, release("0.1.0")]), (error) => {
      assert.match(error.message, /v0\.2\.0/);
      assert.match(error.message, message);
      return true;
    });
  });
}

test("an empty IPA stops the build", async () => {
  const entry = release("0.2.0", { ipa: Buffer.alloc(0) });
  await assert.rejects(build([entry]), /v0\.2\.0: .*has no size/);
});

const wrongDetails = [
  ["version", "0.1.0"],
  ["buildVersion", 7],
  ["minOSVersion", "18"],
  ["minOSVersion", "18.0.1.2"],
  ["minOSVersion", 18.5],
  ["minOSVersion", ["18.0"]],
  ["size", 1],
  ["size", String("ipa of 0.2.0".length)],
  ["sha256", "0".repeat(64)],
];
for (const [field, value] of wrongDetails) {
  test(`${field} ${JSON.stringify(value)} in rook-release.json stops the build`, async () => {
    const entry = release("0.2.0", { details: { [field]: value } });
    await assert.rejects(build([entry]), new RegExp(`v0\\.2\\.0.*${field}`));
  });
}

test("a rook-release.json that is not a JSON object stops the build", async () => {
  for (const text of ["not json\n::error::forged", "null", "[]"]) {
    const entry = release("0.2.0");
    const content = Buffer.from(text);
    Object.assign(manifestOf(entry), {
      content,
      size: content.length,
      digest: `sha256:${sha256(content)}`,
    });
    await assert.rejects(build([entry]), /^Error: Release v0\.2\.0: rook-release\.json .*$/);
  }
});

test("a value from rook-release.json can't start a new log line", async () => {
  const entry = release("0.2.0", { details: { version: "0.2.0\n::error::forged" } });
  await assert.rejects(build([entry]), (error) => {
    assert.match(error.message, /says version/);
    assert.doesNotMatch(error.message, /\n/);
    return true;
  });
});

test("the same version twice stops the build", async () => {
  await assert.rejects(build([release("0.1.0"), release("0.1.0")]), /v0\.1\.0.*twice/);
});

const wrongListings = {
  "another source address": [(listing) => (listing.sourceURL = "https://example.com/source.json"), /sourceURL/],
  "another source version": [(listing) => (listing.version = 1), /version/],
  "another bundle ID": [(listing) => (listing.apps[0].bundleIdentifier = "com.example.app"), /bundleIdentifier/],
  "a second app": [(listing) => listing.apps.push(listing.apps[0]), /one app/],
  "an icon elsewhere": [(listing) => (listing.apps[0].iconURL = "https://example.com/icon.png"), /iconURL/],
};
for (const [name, [change, message]] of Object.entries(wrongListings)) {
  test(`a listing with ${name} is refused, even without releases`, async () => {
    const listing = readListing();
    change(listing);
    await assert.rejects(build([], { listing }), message);
  });
}

for (const field of FORBIDDEN_APP_FIELDS) {
  test(`a listing with the app field ${field} is refused`, async () => {
    const listing = readListing();
    listing.apps[0][field] = [];
    await assert.rejects(build([], { listing }), new RegExp(`must not have ${field}$`));
  });
}

/**
 * Runs the script against a server that answers like GitHub: two entries per page, and a redirect to
 * another host for asset contents.
 */
async function runScript(t, { releases = [], tags = [], failOn, answer, cutOff = false, existingOut = false, apiURL, args = [] } = {}) {
  const requests = [];
  const server = createServer((request, response) => {
    const url = new URL(request.url, "http://localhost");
    requests.push({ path: url.pathname, headers: request.headers });
    const root = `/repos/${REPOSITORY}`;
    if (failOn && url.pathname.startsWith(root + failOn)) return response.writeHead(502).end("{}");
    if (answer) return response.end(answer);
    if (cutOff) {
      response.writeHead(200, { "Content-Length": 100 });
      return response.write("[", () => response.destroy());
    }
    const assetId = url.pathname.match(/\/releases\/assets\/(\d+)$/)?.[1];
    if (assetId) {
      const { content, ...asset } = releases
        .flatMap((entry) => entry.assets)
        .find(({ id }) => id === Number(assetId));
      if (url.pathname.startsWith("/storage/")) return response.end(content);
      if (request.headers.accept !== "application/octet-stream") {
        return response.end(JSON.stringify(asset));
      }
      const storage = `http://localhost:${server.address().port}/storage${url.pathname}`;
      return response.writeHead(302, { Location: storage }).end();
    }
    const list = {
      [`${root}/releases`]: releases.map((entry) => ({
        ...entry,
        assets: entry.assets.map(({ content, ...asset }) => asset),
      })),
      [`${root}/tags`]: tags.map((name) => ({ name })),
    }[url.pathname];
    if (!list) return response.writeHead(404).end("{}");
    const page = Number(url.searchParams.get("page") ?? 1);
    if (page * 2 < list.length) {
      url.searchParams.set("page", page + 1);
      response.setHeader("Link", `<${url.href.replace("localhost", request.headers.host)}>; rel="next"`);
    }
    response.end(JSON.stringify(list.slice((page - 1) * 2, page * 2)));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const folder = mkdtempSync(join(tmpdir(), "build-source-"));
  t.after(() => {
    server.close();
    rmSync(folder, { recursive: true, force: true });
  });

  const out = join(folder, "site");
  if (existingOut) {
    mkdirSync(out);
    writeFileSync(join(out, "source.json"), "old");
  }
  const child = spawn(process.execPath, [SCRIPT, "--out", out, ...args], {
    env: {
      GITHUB_API_URL: apiURL ?? `http://127.0.0.1:${server.address().port}`,
      GITHUB_TOKEN: "test-token",
    },
  });
  let output = "";
  child.stdout.on("data", (chunk) => (output += chunk));
  child.stderr.on("data", (chunk) => (output += chunk));
  const [code] = await once(child, "close");
  return { code, output, out, requests };
}

test("the script reads every page and writes the site", async (t) => {
  const releases = ["0.1.0", "0.2.0", "0.3.0", "0.4.0", "0.5.0"].map((version) => release(version));
  releases.push(release("0.6.0", { prerelease: true }), release("0.6.1", { tag_name: "w0.1.0" }));
  const tags = ["v0.7.0", ...releases.map((entry) => entry.tag_name)];
  const result = await runScript(t, { releases, tags });
  assert.equal(result.code, 0, result.output);
  assert.match(result.output, /Left out: v0\.6\.0, w0\.1\.0, v0\.7\.0$/m);
  const listed = readdirSync(new URL(".", LISTING)).filter((name) => name !== "listing.json");
  assert.deepEqual(readdirSync(result.out).sort(), [...listed, "source.json"].sort());
  assert.ok(listed.includes("icon.png"));
  const source = JSON.parse(readFileSync(join(result.out, "source.json"), "utf8"));
  assert.deepEqual(versionsOf(source), ["0.5.0", "0.4.0", "0.3.0", "0.2.0", "0.1.0"]);
  for (const { path, headers } of result.requests) {
    const expected = path.startsWith("/storage/") ? undefined : "Bearer test-token";
    assert.equal(headers.authorization, expected, path);
  }
});

test("a repository without releases gives a site with an empty app list", async (t) => {
  const result = await runScript(t);
  assert.equal(result.code, 0, result.output);
  assert.deepEqual(JSON.parse(readFileSync(join(result.out, "source.json"), "utf8")).apps, []);
});

test("a folder that already exists is left alone", async (t) => {
  const result = await runScript(t, { existingOut: true });
  assert.equal(result.code, 1, result.output);
  assert.match(result.output, /site already exists/);
  assert.deepEqual(readdirSync(result.out), ["source.json"]);
  assert.equal(readFileSync(join(result.out, "source.json"), "utf8"), "old");
});

test("a version tag on a later page still counts", async (t) => {
  const tags = ["a", "b", "v0.1.0"];
  const refused = await runScript(t, { tags });
  assert.equal(refused.code, 1, refused.output);
  assert.equal(existsSync(refused.out), false);
  const allowed = await runScript(t, { tags, args: ["--allow-empty"] });
  assert.equal(allowed.code, 0, allowed.output);
});

for (const failOn of ["/releases", "/releases/assets/", "/tags"]) {
  test(`a failed API call to ${failOn} writes nothing`, async (t) => {
    const releases = failOn === "/tags" ? [] : [release("0.1.0")];
    const result = await runScript(t, { releases, failOn });
    assert.equal(result.code, 1, result.output);
    assert.match(result.output, /502/);
    assert.equal(existsSync(result.out), false);
  });
}

test("an unreachable API is reported with its path and cause", async (t) => {
  const result = await runScript(t, { apiURL: "http://localhost:2" });
  assert.equal(result.code, 1, result.output);
  assert.match(result.output, /releases\?per_page=100&page=1 failed: .*ECONNREFUSED/);
  assert.equal(existsSync(result.out), false);
});

test("an answer that is not JSON is reported with its path", async (t) => {
  const result = await runScript(t, { answer: "<html></html>" });
  assert.equal(result.code, 1, result.output);
  assert.match(result.output, /releases\?per_page=100&page=1 is not valid JSON/);
  assert.equal(existsSync(result.out), false);
});

test("an answer that breaks off is reported with its path and cause", async (t) => {
  const result = await runScript(t, { cutOff: true });
  assert.equal(result.code, 1, result.output);
  assert.match(result.output, /releases\?per_page=100&page=1 failed: .+/);
  assert.equal(existsSync(result.out), false);
});

test("the workflow never uses a trigger that counts as main for outside code", () => {
  const code = readFileSync(WORKFLOW, "utf8").replace(/#.*$/gm, "");
  assert.doesNotMatch(code, /pull_request_target|workflow_run/);
});
