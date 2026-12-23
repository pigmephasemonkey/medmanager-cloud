// Tests of the Workers self-updater (workers/src/update.ts) against a fake release site, a fake Cloudflare API and a
// fake live server, with a test release key. No network.   node tests/api/worker-update.mjs
// Needs workers/node_modules (npm ci in workers/): esbuild bundles update.ts for Node.
import { createRequire } from 'node:module';
import { generateKeyPairSync, createSign, createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const require = createRequire(join(root, 'workers', 'package.json'));
const esbuild = require('esbuild');
const tmp = mkdtempSync(join(tmpdir(), 'mmcc-upd-'));
const outfile = join(tmp, 'update.mjs');
await esbuild.build({
  entryPoints: [join(root, 'workers', 'src', 'update.ts')], bundle: true, format: 'esm', platform: 'neutral', outfile, logLevel: 'error',
  plugins: [{ name: 'version-text', setup(b) { b.onResolve({ filter: /VERSION$/ }, (a) => ({ path: join(a.resolveDir, a.path) })); b.onLoad({ filter: /VERSION$/ }, () => ({ contents: '2026.1222.1\n', loader: 'text' })); } }],
});
const U = await import(pathToFileURL(outfile).href);

let failures = 0;
let count = 0;
function ok(cond, name, extra = '') {
  count++;
  if (cond) console.log(`ok   ${name}`);
  else { failures++; console.log(`FAIL ${name} ${extra}`); }
}

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = publicKey.export({ type: 'spki', format: 'pem' });
const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
const sign = (data, key = privateKey) => { const s = createSign('sha256'); s.update(data); return s.sign(key).toString('base64'); };
const sha = (b) => createHash('sha256').update(b).digest('hex');

const RELEASES = 'https://github.test/o/r/releases';
const CF = 'https://cf.test/client/v4';
const ACC = 'a'.repeat(32);
const PUBLIC = 'https://live.test';
const BINDINGS = [{ type: 'd1', name: 'DB' }, { type: 'r2_bucket', name: 'PACKETS' }, { type: 'secret_text', name: 'SERVER_KEY' }];

function bundleFor(version, extra = {}) {
  return Buffer.from(JSON.stringify({
    v: 1, version, main_module: 'index.js', compatibility_date: '2026-12-01', compatibility_flags: ['global_fetch_strictly_public'],
    modules: [{ name: 'index.js', type: 'application/javascript+module', b64: Buffer.from(`export default {} // ${version}`).toString('base64') },
      { name: 'abc-VERSION', type: 'text/plain', b64: Buffer.from(version + '\n').toString('base64') }],
    ...extra,
  }) + '\n');
}

/** A world: releases on the fake site, the fake API's versions and deployment, and what the live server answers. */
function world(opts = {}) {
  const releases = opts.releases ?? ['2026.1222.1', '2026.1223.1'];
  const files = new Map();
  for (const v of releases) {
    const bundle = opts.bundle?.(v) ?? bundleFor(v);
    const assets = opts.noWorkerAsset ? [{ kind: 'php', name: `p-${v}.zip`, size: 10, sha256: 'b'.repeat(64) }]
      : [{ kind: 'worker', name: `medmanager-cloud-worker-${v}.json`, size: bundle.length, sha256: opts.badSha ? 'c'.repeat(64) : sha(bundle) }];
    const latest = Buffer.from(JSON.stringify({ version: opts.latestVersion?.(v) ?? v, assets }));
    files.set(`${RELEASES}/download/v${v}/latest.json`, latest);
    files.set(`${RELEASES}/download/v${v}/latest.json.sig`, Buffer.from(sign(latest, opts.badSig ? other : privateKey)));
    files.set(`${RELEASES}/download/v${v}/medmanager-cloud-worker-${v}.json`, bundle);
  }
  const feed = releases.map((v) => `<link href="https://github.test/o/r/releases/tag/v${v}"/>`).join('\n');
  files.set(`${RELEASES}.atom`, Buffer.from(`<feed>${feed}<link href="https://github.test/o/r/releases/tag/server-list"/></feed>`));
  const w = {
    versions: new Map([['old-id', { release: '2026.1222.1', bindings: BINDINGS }]]),
    deployed: [{ version_id: 'old-id', percentage: 100 }],
    uploads: [], deploys: [], calls: [], r2: new Map(), live: opts.live,
  };
  let n = 0;
  w.fetch = async (url, init = {}) => {
    const u = String(url);
    const method = init.method ?? 'GET';
    w.calls.push(`${method} ${u}`);
    if (u.startsWith(CF)) {
      if (init.headers?.Authorization !== 'Bearer tok') return new Response('{"success":false}', { status: 403 });
      const path = u.slice(`${CF}/accounts/${ACC}/workers/scripts/medmanager-cloud`.length);
      if (method === 'GET' && path === '/deployments') return json({ deployments: [{ versions: opts.gradual ? [{ version_id: 'old-id', percentage: 50 }, { version_id: 'x', percentage: 50 }] : w.deployed }] });
      if (method === 'POST' && path === '/versions') {
        const form = init.body;
        const meta = JSON.parse(await form.get('metadata').text());
        const mods = {};
        for (const [k, v] of form.entries()) if (k !== 'metadata') mods[k] = { type: v.type, text: await v.text() };
        const id = `new-${++n}`;
        const release = (mods['abc-VERSION']?.text ?? '').trim();
        w.versions.set(id, { release, bindings: opts.lostBinding ? BINDINGS.slice(0, 2) : BINDINGS });
        w.uploads.push({ meta, mods, id });
        return json({ id });
      }
      const vm = /^\/versions\/([\w-]+)$/.exec(path);
      if (method === 'GET' && vm) return w.versions.has(vm[1]) ? json({ id: vm[1], resources: { bindings: w.versions.get(vm[1]).bindings } }) : new Response('{}', { status: 404 });
      if (method === 'POST' && path === '/deployments') {
        const b = JSON.parse(init.body);
        w.deploys.push(b);
        w.deployed = b.versions;
        return json({ id: `dep-${w.deploys.length}` });
      }
      return new Response('{"success":false}', { status: 404 });
    }
    if (u === `${PUBLIC}/v1/server`) {
      const rel = w.live ? w.live(w) : w.versions.get(w.deployed[0].version_id).release;
      return new Response(JSON.stringify({ version: '1.0.0', release: rel }), { status: 200 });
    }
    const f = files.get(u);
    return f ? new Response(f, { status: 200 }) : new Response('not found', { status: 404 });
  };
  w.env = {
    CF_DEPLOY_TOKEN: 'tok', CF_ACCOUNT_ID: ACC, PUBLIC_URL: PUBLIC,
    PACKETS: {
      get: async (k) => (w.r2.has(k) ? { text: async () => w.r2.get(k) } : null),
      put: async (k, v) => { w.r2.set(k, String(v)); },
    },
    ...(opts.env ?? {}),
  };
  let clock = Date.parse('2026-12-23T10:17:00Z');
  w.deps = {
    fetch: w.fetch, now: () => clock, sleep: async (ms) => { clock += ms; }, releasesUrl: RELEASES, cfApi: CF, publicKeyPem: pem,
    running: '2026.1222.1', checkMs: 60_000, checkEveryMs: 10_000,
  };
  w.advance = (ms) => { clock += ms; };
  w.state = () => JSON.parse(w.r2.get('update/state.json') ?? '{}');
  return w;
}
const json = (result) => new Response(JSON.stringify({ success: true, errors: [], result }), { status: 200 });
const uploadsOrDeploys = (w) => w.uploads.length + w.deploys.length;

// ---------------------------------------------------------------- versions
ok(U.allowed('2026.1222.1', '2026.1223.1', 'minor'), 'minor takes the next day');
ok(U.allowed('2026.1222.1', '2026.1222.2', 'patch'), 'patch takes a later build of the same day');
ok(!U.allowed('2026.1222.1', '2026.1223.1', 'patch'), 'patch holds back the next day');
ok(!U.allowed('2026.1222.1', '2026.1222.1', 'minor'), 'the same release is not an update');
ok(!U.allowed('2026.1222.1', '3.0.0', 'major'), 'a non-date release is never taken');
ok(!U.allowed('2026.1222.1', '2026.1232.1', 'minor'), 'an impossible date is never taken');
ok(U.compare('2026.1222.10', '2026.1222.9') > 0, 'compare orders numerically');

// ---------------------------------------------------------------- runs
{
  const w = world({ env: { CF_DEPLOY_TOKEN: '' } });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'off' && w.calls.length === 0, 'no token: off, no network call', JSON.stringify(r));
}
{
  const w = world({ env: { AUTO_UPDATE: '0' } });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'off' && w.calls.length === 0, 'AUTO_UPDATE=0: off');
}
{
  const w = world({ env: { PUBLIC_URL: '' } });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'error' && w.calls.length === 0, 'no PUBLIC_URL: refused before any download');
}
{
  const w = world({ releases: ['2026.1222.1'] });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'current' && uploadsOrDeploys(w) === 0, 'nothing newer: current');
}
{
  const w = world();
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'updated' && r.version === '2026.1223.1', 'newer signed release: updated', JSON.stringify(r));
  ok(w.uploads.length === 1 && w.deploys.length === 1 && w.deployed[0].version_id === 'new-1' && w.deployed[0].percentage === 100, 'one upload, deployed at 100%');
  const m = w.uploads[0]?.meta ?? {};
  ok(JSON.stringify(m.keep_bindings) === JSON.stringify(['secret_text', 'plain_text', 'd1', 'r2_bucket', 'json']) && !('bindings' in m), 'upload keeps bindings and secrets, sends none');
  ok(m.main_module === 'index.js' && m.compatibility_flags?.[0] === 'global_fetch_strictly_public', 'upload carries the bundle\'s main module and flags');
  ok(w.uploads[0]?.mods['index.js']?.type === 'application/javascript+module' && w.uploads[0]?.mods['abc-VERSION']?.text === '2026.1223.1\n', 'modules uploaded with their types and bytes');
  ok(w.state().updated?.to === '2026.1223.1' && w.state().updated?.version_id === 'new-1', 'state records the update');
}
{
  const w = world({ releases: ['2026.1222.1', '2026.1223.1', '2026.1223.2'] });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'updated' && r.version === '2026.1223.2', 'the newest of several releases is taken');
}
{
  const w = world({ badSig: true });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'error' && /signature/.test(r.message) && uploadsOrDeploys(w) === 0, 'wrong signature: refused, nothing uploaded', r.message);
  ok(/signature/.test(w.state().last_error ?? ''), 'the error is kept in the state');
}
{
  const w = world({ badSha: true });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'error' && /SHA-256/.test(r.message) && uploadsOrDeploys(w) === 0, 'bundle SHA-256 mismatch: refused, nothing uploaded', r.message);
}
{
  const w = world({ latestVersion: (v) => (v === '2026.1223.1' ? '2026.1223.9' : v) });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'error' && uploadsOrDeploys(w) === 0, 'latest.json naming another version: refused', r.message);
}
{
  const w = world({ bundle: (v) => bundleFor(v, { version: '2026.1299.1' }) });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'error' && /bad format/.test(r.message) && uploadsOrDeploys(w) === 0, 'bundle naming another version: refused', r.message);
}
{
  const w = world({ bundle: (v) => bundleFor(v, { modules: [{ name: 'index.js', type: 'application/wasm', b64: 'AA==' }] }) });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'error' && uploadsOrDeploys(w) === 0, 'bundle with an unexpected module type: refused', r.message);
}
{
  const w = world({ noWorkerAsset: true });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'error' && /no Worker bundle/.test(r.message) && uploadsOrDeploys(w) === 0, 'release without a Worker bundle: refused', r.message);
}
{
  const w = world({ env: { AUTO_UPDATE_LEVEL: 'patch' } });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'held' && uploadsOrDeploys(w) === 0, 'patch level holds back the next day', JSON.stringify(r));
}
{
  const w = world({ gradual: true });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'error' && uploadsOrDeploys(w) === 0, 'gradual deployment running: not updated', r.message);
}
{
  const w = world({ lostBinding: true });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'error' && w.deploys.length === 0, 'uploaded version missing a binding: not deployed', r.message);
}
{
  const w = world({ live: () => '2026.1222.1' }); // the new version never answers as itself
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'rolled_back', 'new version fails its check: rolled back', JSON.stringify(r));
  ok(w.deploys.length === 2 && w.deployed[0].version_id === 'old-id', 'the previous version is deployed again');
  ok(w.state().failed?.['2026.1223.1'] > 0, 'the failed release is remembered');
  const again = await U.runUpdate(w.env, w.deps);
  ok(again.outcome === 'skipped' && w.uploads.length === 1, 'the failed release is skipped for a day', JSON.stringify(again));
  w.advance(25 * 3600 * 1000);
  w.live = undefined;
  const later = await U.runUpdate(w.env, w.deps);
  ok(later.outcome === 'updated' && !w.state().failed?.['2026.1223.1'], 'after a day it is tried again and the mark is cleared', JSON.stringify(later));
}
{
  const w = world({ live: () => { throw new Error('connection refused'); } });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'rolled_back' && w.deployed[0].version_id === 'old-id', 'unreachable after the switch: rolled back', JSON.stringify(r));
}
{
  const w = world({ env: { CF_DEPLOY_TOKEN: 'wrong' } });
  const r = await U.runUpdate(w.env, w.deps);
  ok(r.outcome === 'error' && /HTTP 403/.test(r.message) && w.uploads.length === 0, 'token refused by the API: error, nothing changed', r.message);
}
{
  // The real release key is the one in src/Release.php.
  const php = (await import('node:fs')).readFileSync(join(root, 'src', 'Release.php'), 'utf8');
  const m = /PUBLIC_KEY = <<<'PEM'\n([\s\S]*?)\nPEM;/.exec(php);
  ok(m !== null && m[1].trim() === U.RELEASE_PUBLIC_KEY.trim(), 'the Worker uses the same release key as the PHP server');
}

rmSync(tmp, { recursive: true, force: true });
console.log(failures === 0 ? `\nAll ${count} checks passed.` : `\n${failures} of ${count} checks FAILED.`);
process.exit(failures === 0 ? 0 : 1);
