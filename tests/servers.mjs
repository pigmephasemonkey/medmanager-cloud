// Checks servers/servers.json and servers.md (node tests/servers.mjs), and that the checker refuses bad lists.
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { check, urlProblem, render } from "../servers/build.mjs";

let failed = 0, passed = 0;
const ok = (cond, what) => { if (cond) passed++; else { failed++; console.error("FAILED: " + what); } };

const real = readFileSync(new URL("../servers/servers.json", import.meta.url), "utf8");
ok(check(real).length === 0, "the real servers.json passes: " + check(real).join("; "));
ok(readFileSync(new URL("../servers/servers.md", import.meta.url), "utf8") === render(JSON.parse(real)), "servers.md matches servers.json");
try { execFileSync(process.execPath, [new URL("../servers/build.mjs", import.meta.url).pathname], { stdio: "pipe" }); ok(true, ""); }
catch (e) { ok(false, "build.mjs check exits 0: " + e.stderr); }

const base = JSON.parse(real);
const variant = (f) => { const d = structuredClone(base); f(d); return JSON.stringify(d); };
const refused = (text, what) => ok(check(text).length > 0, "refuses " + what);

refused("not json", "text that isn't JSON");
refused("[]", "a list at the top");
refused(variant((d) => { d.schema = 2; }), "schema 2");
refused(variant((d) => { d.updated = "14 Dec"; }), "a date that isn't YYYY-MM-DD");
refused(variant((d) => { d.servers = []; }), "no servers");
refused(variant((d) => { d.servers[0].url = "http://medmanager.stealthit.ca"; }), "http");
refused(variant((d) => { d.servers[0].url = "https://medmanager.stealthit.ca/"; }), "a trailing slash (not the written form)");
refused(variant((d) => { d.servers[0].url = "https://medmanager.stealthit.ca/v1"; }), "a path");
refused(variant((d) => { d.servers[0].url = "https://a@medmanager.stealthit.ca"; }), "a user name");
refused(variant((d) => { d.servers[0].url = "https://medmanager.stealthit.ca?x=1"; }), "a query");
refused(variant((d) => { d.servers[1].url = d.servers[0].url; }), "the same address twice");
refused(variant((d) => { d.servers[1].default = true; }), "two defaults");
refused(variant((d) => { d.servers[0].type = "node"; }), "an unknown type");
refused(variant((d) => { d.servers[0].name = "x".repeat(61); }), "a long name");
refused(variant((d) => { d.servers[0].name = "a | b"; }), "a | in a name (breaks the table)");
refused(variant((d) => { d.servers[0].notes = "line\nbreak"; }), "a line break");
refused(variant((d) => { d.servers[0].operator = ""; }), "an empty operator");
refused(variant((d) => { d.servers = Array.from({ length: 51 }, (_, i) => ({ ...d.servers[1], url: `https://s${i}.example.org`, default: false })); }), "51 servers");
refused(" ".repeat(65537) + real, "over 64 KB");
ok(urlProblem("https://example.org:8443") === null, "a port is fine");
ok(urlProblem("https://EXAMPLE.org") !== null, "upper case host must be written in lower case");

console.log(`servers: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
