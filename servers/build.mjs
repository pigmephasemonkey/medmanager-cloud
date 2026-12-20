#!/usr/bin/env node
// The list of known MedManager Cloud Connect servers.
//
//   node servers/build.mjs           checks servers.json and that servers.md matches it (exit 1 if not)
//   node servers/build.mjs --write   checks servers.json and writes servers.md from it
//
// servers.json is the file the apps load; servers.md is the same list for people. Edit servers.json
// only, then run --write. The rules here are the ones the apps apply when they load the list
// (MedManager.Core/Sync/ServerList.cs and ServerAddress.cs, koreader mmlib/cloud.lua): a list that passes here loads there.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const jsonPath = join(here, "servers.json");
const mdPath = join(here, "servers.md");

export const LIMITS = { bytes: 65536, servers: 50, name: 60, url: 200, operator: 60, notes: 200 };
export const TYPES = ["php", "workers"];

const CONTROL = new RegExp("[\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]");

export function check(text) {
  const problems = [];
  if (Buffer.byteLength(text, "utf8") > LIMITS.bytes) problems.push(`servers.json is over ${LIMITS.bytes} bytes`);
  let doc;
  try { doc = JSON.parse(text); } catch (e) { return [`servers.json isn't valid JSON: ${e.message}`]; }
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) return ["servers.json must be an object"];
  if (doc.schema !== 1) problems.push("schema must be 1");
  if (typeof doc.updated !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(doc.updated)) problems.push("updated must be a date, YYYY-MM-DD");
  if (!Array.isArray(doc.servers) || doc.servers.length === 0) return [...problems, "servers must be a non-empty list"];
  if (doc.servers.length > LIMITS.servers) problems.push(`more than ${LIMITS.servers} servers`);
  const seen = new Set();
  let defaults = 0;
  doc.servers.forEach((s, i) => {
    const at = `servers[${i}]`;
    if (s === null || typeof s !== "object" || Array.isArray(s)) { problems.push(`${at} must be an object`); return; }
    for (const k of ["name", "url", "type", "operator"]) {
      if (typeof s[k] !== "string" || s[k].trim() === "") problems.push(`${at}.${k} is missing`);
    }
    for (const k of ["name", "url", "operator", "notes"]) {
      if (s[k] === undefined) continue;
      if (typeof s[k] !== "string") { problems.push(`${at}.${k} must be text`); continue; }
      if (s[k].length > LIMITS[k]) problems.push(`${at}.${k} is over ${LIMITS[k]} characters`);
      if (CONTROL.test(s[k])) problems.push(`${at}.${k} has a control character`);
      if (k !== "url" && /[|<>`\[\]]/.test(s[k])) problems.push(`${at}.${k} can't hold | < > \` [ ] (it goes into servers.md)`);
    }
    if (typeof s.url === "string") {
      const u = urlProblem(s.url);
      if (u) problems.push(`${at}.url ${u}`);
      if (seen.has(s.url)) problems.push(`${at}.url is listed twice`);
      seen.add(s.url);
    }
    if (typeof s.type === "string" && !TYPES.includes(s.type)) problems.push(`${at}.type must be one of ${TYPES.join(", ")}`);
    if (s.default !== undefined && typeof s.default !== "boolean") problems.push(`${at}.default must be true or false`);
    if (s.default === true) defaults++;
  });
  if (defaults > 1) problems.push("only one server can be the default");
  return problems;
}

/**
 * The apps take only an https base address: the host (a port is fine), or the host and the folder the server is in
 * (https://example.com/mmcloud: the cPanel installer in a subfolder, the WordPress plugin). No user, query or #, no
 * trailing "/", no "." or ".." or empty folder, no "v1" folder (the server answers the first /v1/ in a path, and the
 * list names the base, not the API), and only the characters a URL path takes as they are, or %XX. Written the way the
 * apps keep it (MedManager.Core/Sync/ServerAddress.cs, koreader mmlib/cloud.lua normalize_url): scheme and host in lower
 * case, no default port. Apps before folder addresses (MedManager 2026.1219.2 and older, the e-reader plugin of the same
 * releases) leave such an entry out of their list; they still load the rest.
 */
export function urlProblem(url) {
  let u;
  try { u = new URL(url); } catch { return "isn't an address"; }
  if (u.protocol !== "https:") return "must start with https://";
  if (u.username || u.password || url.includes("@")) return "can't hold a user name or password";
  if (u.search || u.hash || url.includes("?") || url.includes("#")) return "can't hold a query or # (it's the server's base address)";
  if (/[\\\s]/.test(url)) return "can't hold spaces or \\";
  const at = url.indexOf("/", "https://".length);
  const path = at < 0 ? "" : url.slice(at);
  if (path !== "") {
    const segs = path.slice(1).split("/");
    if (segs[segs.length - 1] === "") return "must not end with / (write it as " + u.origin + path.replace(/\/+$/, "") + ")";
    for (const seg of segs) {
      if (seg === "" || seg === "." || seg === "..") return "has an empty, . or .. folder";
      if (seg === "v1") return "can't hold a v1 folder (give the server's base address, without /v1)";
      if (!/^(?:[A-Za-z0-9\-._~!$&'()*+,;=:]|%[0-9A-Fa-f]{2})+$/.test(seg)) return `has a folder name the apps won't take (${seg})`;
    }
  }
  if (url !== u.origin + path) return `must be written as ${u.origin + path}`;
  if (url.length > LIMITS.url) return `is over ${LIMITS.url} characters`;
  return null;
}

export function render(doc) {
  const typeName = { php: "PHP (MariaDB)", workers: "Cloudflare Workers" };
  const lines = [
    "# Known MedManager Cloud Connect servers",
    "",
    "<!-- Generated from servers.json by `node servers/build.mjs --write`. Edit servers.json, not this file. -->",
    "",
    `Updated ${doc.updated}. The apps load this list in Cloud Connect (Load the list of servers)`,
    "from servers.json; a typed address works too. Both files are on the releases page:",
    "<https://github.com/pigmephasemonkey/medmanager-cloud/releases/tag/server-list>",
    "",
    "| Server | Address | Version | Run by | Notes |",
    "| --- | --- | --- | --- | --- |",
  ];
  for (const s of doc.servers) {
    const notes = (s.default ? "Default. " : "") + (s.notes ?? "");
    lines.push(`| ${s.name} | <${s.url}> | ${typeName[s.type]} | ${s.operator} | ${notes.trim()} |`);
  }
  lines.push(
    "",
    "Every server sees only sealed packets: your data is encrypted on your devices with your Cloud Connect",
    "password before it leaves them. To run your own server, or to add yours to this list, see",
    "<https://github.com/pigmephasemonkey/medmanager-cloud>.",
    "",
  );
  return lines.join("\n");
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const text = readFileSync(jsonPath, "utf8");
  const problems = check(text);
  if (problems.length) {
    for (const p of problems) console.error("servers.json: " + p);
    process.exit(1);
  }
  const md = render(JSON.parse(text));
  if (process.argv.includes("--write")) {
    writeFileSync(mdPath, md);
    console.log("wrote servers/servers.md");
  } else {
    let current = "";
    try { current = readFileSync(mdPath, "utf8"); } catch { /* missing */ }
    if (current !== md) {
      console.error("servers/servers.md doesn't match servers.json: run node servers/build.mjs --write");
      process.exit(1);
    }
    console.log(`servers.json OK (${JSON.parse(text).servers.length} servers), servers.md matches`);
  }
}
