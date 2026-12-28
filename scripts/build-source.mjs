// Builds the SideStore source from Rook's published GitHub releases.
//
//   node scripts/build-source.mjs --out <new folder> [--allow-empty]
//
// Copies release/source/ into the folder and writes source.json: the listing plus one entry per
// published release. Reads GITHUB_TOKEN if it is set. Any doubt about a release is an error, and then
// nothing is written.
import { createHash } from "node:crypto";
import { cpSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

export const REPOSITORY = "gordon-code/rook";

// SideStore recognizes a source only by the address it was added with, so this can never change.
export const SOURCE_URL = "https://rook.gordoncode.dev/source.json";

const BUNDLE_ID = "com.rookmail.Rook";
const SOURCE_FOLDER = fileURLToPath(new URL("../release/source", import.meta.url));
const LISTING_NAME = "listing.json";
const MANIFEST_NAME = "rook-release.json";
const VERSION_TAG = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

// SideStore rejects a source with a marketplaceID, and prefers releaseChannels over versions and an
// app's own platformURLs or downloadURL over the newest version's. This script writes versions itself.
// The rest are fields of the old format without a version list.
export const FORBIDDEN_APP_FIELDS = [
  "marketplaceID",
  "releaseChannels",
  "platformURLs",
  "versions",
  "version",
  "versionDate",
  "versionDescription",
  "downloadURL",
  "size",
];

function checkListing(listing) {
  const expect = (field, actual, expected) => {
    if (actual !== expected) {
      throw new Error(`${LISTING_NAME}: ${field} must be ${expected}, not ${actual}`);
    }
  };
  expect("sourceURL", listing.sourceURL, SOURCE_URL);
  // Without version 2, SideStore skips its permission check.
  expect("version", listing.version, 2);
  if (listing.apps?.length !== 1) throw new Error(`${LISTING_NAME}: must list exactly one app`);
  const [app] = listing.apps;
  expect("bundleIdentifier", app.bundleIdentifier, BUNDLE_ID);
  expect("iconURL", app.iconURL, new URL("icon.png", SOURCE_URL).href);
  for (const field of FORBIDDEN_APP_FIELDS) {
    if (field in app) throw new Error(`${LISTING_NAME}: the app must not have ${field}`);
  }
}

function parseJSON(text, name) {
  try {
    return JSON.parse(text);
  } catch (error) {
    // Without the original message: it quotes the text, which could start a new log line.
    throw new Error(`${name} is not valid JSON`, { cause: error });
  }
}

function findAsset(release, name) {
  const asset = release.assets.find((candidate) => candidate.name === name);
  if (!asset) throw new Error(`has no ${name}`);
  if (asset.state !== "uploaded") throw new Error(`${name} is not fully uploaded`);
  if (!(asset.size > 0)) throw new Error(`${name} has no size`);
  const sha256 = asset.digest?.match(/^sha256:([0-9a-f]{64})$/)?.[1];
  if (!sha256) throw new Error(`GitHub reports no SHA-256 for ${name}`);
  return { ...asset, sha256 };
}

async function readManifest(release, readAsset) {
  const asset = findAsset(release, MANIFEST_NAME);
  const content = await readAsset(asset.id);
  if (createHash("sha256").update(content).digest("hex") !== asset.sha256) {
    throw new Error(`${MANIFEST_NAME} does not match its checksum on GitHub`);
  }
  const manifest = parseJSON(content, MANIFEST_NAME);
  if (typeof manifest !== "object" || manifest === null) {
    throw new Error(`${MANIFEST_NAME} is not a JSON object`);
  }
  return manifest;
}

async function versionEntry(release, readAsset) {
  const tag = release.tag_name;
  const version = tag.slice(1);
  if (release.assets.filter(({ name }) => /\.ipa$/i.test(name)).length !== 1) {
    throw new Error("must have exactly one .ipa file");
  }
  const ipa = findAsset(release, `Rook-${version}.ipa`);
  const downloadURL = `https://github.com/${REPOSITORY}/releases/download/${tag}/${ipa.name}`;
  if (ipa.browser_download_url !== downloadURL) {
    throw new Error(`${ipa.name} has an unexpected download address`);
  }

  const manifest = await readManifest(release, readAsset);
  // A release uses one string for version and build number. SideStore compares both with the IPA.
  const expected = { version, buildVersion: version, size: ipa.size, sha256: ipa.sha256 };
  for (const [field, value] of Object.entries(expected)) {
    if (manifest[field] !== value) {
      // Escaped, because GitHub runs commands found at the start of a log line.
      const found = JSON.stringify(manifest[field]);
      throw new Error(`${MANIFEST_NAME} says ${field} ${found}, expected ${value}`);
    }
  }
  // SideStore refuses the whole source if this is not a string.
  const { minOSVersion } = manifest;
  if (typeof minOSVersion !== "string" || !/^\d+\.\d+(\.\d+)?$/.test(minOSVersion)) {
    throw new Error(`${MANIFEST_NAME} has no usable minOSVersion`);
  }
  // SideStore drops the time of a date with fractions of a second.
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(release.published_at)) {
    throw new Error(`has an unexpected published_at: ${release.published_at}`);
  }

  return {
    version,
    buildVersion: version,
    date: release.published_at,
    localizedDescription: (release.body ?? "").replaceAll("\r\n", "\n").trim(),
    downloadURL,
    size: ipa.size,
    sha256: ipa.sha256,
    minOSVersion,
  };
}

function compareVersions(a, b) {
  const [left, right] = [a, b].map((tag) => tag.match(VERSION_TAG).slice(1).map(Number));
  return left[0] - right[0] || left[1] - right[1] || left[2] - right[2];
}

export async function buildSource({ listing, releases, tags, readAsset, allowEmpty = false }) {
  checkListing(listing);

  // SideStore offers the first entry the phone supports, so the highest version goes first.
  const published = releases
    .filter(({ draft, prerelease, tag_name }) => !draft && !prerelease && VERSION_TAG.test(tag_name))
    .sort((a, b) => compareVersions(b.tag_name, a.tag_name));

  if (published.length === 0) {
    // A version tag outlives its release, so it shows that a release was withdrawn or deleted.
    const versionTags = tags.filter((tag) => VERSION_TAG.test(tag));
    if (versionTags.length > 0 && !allowEmpty) {
      throw new Error(
        `No published release is left for ${versionTags.join(", ")}. An empty app list makes ` +
          "SideStore forget where Rook came from, so phones would never see an update again. " +
          "If a release is still being published, start a new run afterwards. " +
          "To publish an empty list on purpose, use --allow-empty.",
      );
    }
    // SideStore accepts an empty app list, but not an app without versions.
    return { ...listing, apps: [] };
  }

  const versions = [];
  for (const [index, release] of published.entries()) {
    const tag = release.tag_name;
    if (tag === published[index - 1]?.tag_name) throw new Error(`Release ${tag} is listed twice`);
    try {
      versions.push(await versionEntry(release, readAsset));
    } catch (error) {
      throw new Error(`Release ${tag}: ${error.message}`, { cause: error });
    }
  }
  return { ...listing, apps: [{ ...listing.apps[0], versions }] };
}

async function callGitHub(path, accept = "application/vnd.github+json") {
  const headers = { Accept: accept, "X-GitHub-Api-Version": "2022-11-28" };
  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  const base = process.env.GITHUB_API_URL ?? "https://api.github.com";
  try {
    const response = await fetch(`${base}/repos/${REPOSITORY}/${path}`, {
      headers,
      signal: AbortSignal.timeout(30_000),
    });
    if (!response.ok) throw new Error(`status ${response.status}`);
    return { headers: response.headers, body: Buffer.from(await response.arrayBuffer()) };
  } catch (error) {
    // For a lost connection, only the cause says what happened, sometimes only as a code.
    const reason = error.cause?.message || error.cause?.code || error.message;
    throw new Error(`GitHub request for ${path} failed: ${reason}`, { cause: error });
  }
}

async function listAll(path) {
  const items = [];
  for (let page = 1; ; page++) {
    const pagePath = `${path}?per_page=100&page=${page}`;
    const { headers, body } = await callGitHub(pagePath);
    items.push(...parseJSON(body, `GitHub's answer to ${pagePath}`));
    if (!headers.get("Link")?.includes('rel="next"')) return items;
  }
}

async function readAsset(id) {
  return (await callGitHub(`releases/assets/${id}`, "application/octet-stream")).body;
}

async function main() {
  const { values } = parseArgs({
    options: { out: { type: "string" }, "allow-empty": { type: "boolean", default: false } },
  });
  if (!values.out) throw new Error("Usage: build-source.mjs --out <new folder> [--allow-empty]");
  if (existsSync(values.out)) throw new Error(`${values.out} already exists`);

  const releases = await listAll("releases");
  const tags = (await listAll("tags")).map(({ name }) => name);
  const source = await buildSource({
    listing: parseJSON(readFileSync(join(SOURCE_FOLDER, LISTING_NAME), "utf8"), LISTING_NAME),
    releases,
    tags,
    readAsset,
    allowEmpty: values["allow-empty"],
  });

  cpSync(SOURCE_FOLDER, values.out, {
    recursive: true,
    filter: (path) => basename(path) !== LISTING_NAME,
  });
  writeFileSync(join(values.out, "source.json"), `${JSON.stringify(source, null, 2)}\n`);
  const listed = source.apps[0]?.versions.map(({ version }) => `v${version}`) ?? [];
  console.log(`Releases in source.json: ${listed.join(", ") || "none, the app list is empty"}`);
  // Includes tags without a release, so a missing or unfinished one shows up in the log.
  const all = new Set([...releases.map(({ tag_name }) => tag_name), ...tags]);
  const leftOut = [...all].filter((tag) => !listed.includes(tag));
  if (leftOut.length > 0) console.log(`Left out: ${leftOut.join(", ")}`);
}

if (import.meta.main) {
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
