// Self-update of the Workers server from signed releases (the Workers counterpart of PHP bin/update.php and
// src/Release.php). Run from the hourly Cron Trigger. Off unless the secret CF_DEPLOY_TOKEN is set.
//
// One run: read the repository's release feed, take the newest release tag v<version> above the bundled release,
// download its latest.json and latest.json.sig, check the RSA-SHA256 signature against MedManager's release key built
// into this code, download the "worker" asset and check its SHA-256 against the signed latest.json, upload it as a new
// version of this Worker (bindings and secrets kept), deploy that version, then call GET /v1/server on PUBLIC_URL until
// it reports the new release. If it doesn't within CHECK_MS, the previous version is deployed again and the release is
// skipped for a day. Nothing unsigned or unchecked is ever uploaded. State: R2 object update/state.json.
//
// Settings (vars or secrets):
//   CF_DEPLOY_TOKEN    Cloudflare API token, account-owned, scope "Specified Workers" = this Worker, role Editor.
//   CF_ACCOUNT_ID      the account id (Workers & Pages overview, right side).
//   CF_SCRIPT_NAME     this Worker's name (default "medmanager-cloud").
//   AUTO_UPDATE        "0" turns updates off (default on once the token is set).
//   AUTO_UPDATE_LEVEL  "minor" (default; every newer release) or "patch" (only later builds of the running release day),
//                      as PHP's auto_update_level.
//   PUBLIC_URL         required: the address the check after the switch calls.
import { RELEASE } from './app';

export const RELEASES_URL = 'https://github.com/pigmephasemonkey/medmanager-cloud/releases';
export const CF_API = 'https://api.cloudflare.com/client/v4';
/** MedManager's release key (RSA 4096, alias "medmanager"), the same key as PHP src/Release.php PUBLIC_KEY. */
export const RELEASE_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAo1pwhR4bhK2vDRXMZ8Q2
+8PhfvkMQxQgD9RcW5aXSi3akynUuwZKBpmrQcfbVK1ZLBv0Yhqx6VFglChSfZj3
+LnFgOjT1qcsP/a+fYajL5JKuovpzayAC0jMRDD0wzqIHuar/FELEL8kv3xh6k39
urPNUaVyY897oOz9woz/b0RaVtLYujafGZ5/d+K39W8yKoPn0Vs8fgjabkis/hn4
cMh0zscy36tSBpAcWHDftb31NwEk5B577KlO2w84Za4+EFeBNg+5/pq1FxHNR8yA
JCZabatm7a4VCYJ9mDPEogP8h5g2tnd5FX/qTUZhDEsNPK5E83+1/uu1nnzhDDbm
ciCvvVys9XQjP7RfkVdxPFM0Qa4dpkabYXmSYjclJukZWF9KZOl2kB7COsP1uc4F
4BKSNKHUDUSgB37TtOIIE6ACPI4jy5GGh5Ahwj+jGrcoFzBdbb2v+9JILuv/dsm/
hp4j7GhFwYi7jFZtBe2nXdpBiJbzCn3IJFKrjWNgxR60KktDuK82mCgZQp39r16X
G6N3TO+QF7RJT8HdGQ8tGrF6tUOGeHKDNaxdPDavpFNg4l1OU22HMAhhLH9kHeBY
cAawlAFxfnOT1W+38q4+GRLkN1Exq7+13H1eT+kfgNUi+zkUzkeuNKMNaLf9gYvy
7lAq908oVNVzI6KhBDMyOpkCAwEAAQ==
-----END PUBLIC KEY-----`;

const MAX_JSON = 65536;
const MAX_BUNDLE = 8 * 1024 * 1024;
const FAIL_RETRY_MS = 24 * 3600 * 1000;
const STATE_KEY = 'update/state.json';
/** Binding types the new version takes over from the running one (all this Worker uses). */
const KEEP_BINDINGS = ['secret_text', 'plain_text', 'd1', 'r2_bucket', 'json'];
const MODULE_TYPES = new Set(['application/javascript+module', 'text/plain']);

export interface UpdateEnv {
  PACKETS: R2Bucket;
  PUBLIC_URL?: string;
  CF_DEPLOY_TOKEN?: string;
  CF_ACCOUNT_ID?: string;
  CF_SCRIPT_NAME?: string;
  AUTO_UPDATE?: string;
  AUTO_UPDATE_LEVEL?: string;
}

/** What a run can be told to use instead of the real network and clock (tests only). */
export interface UpdateDeps {
  fetch: typeof fetch;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  releasesUrl: string;
  cfApi: string;
  publicKeyPem: string;
  /** The release this code is (the bundled workers/VERSION). */
  running: string;
  /** How long the check after the switch keeps trying, and how often. */
  checkMs: number;
  checkEveryMs: number;
}

export const DEFAULT_DEPS: UpdateDeps = {
  fetch: (input, init) => fetch(input, init),
  now: () => Date.now(),
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  releasesUrl: RELEASES_URL,
  cfApi: CF_API,
  publicKeyPem: RELEASE_PUBLIC_KEY,
  running: RELEASE,
  checkMs: 180_000,
  checkEveryMs: 10_000,
};

interface State {
  checked?: number;
  failed?: Record<string, number>;
  last_error?: string;
  last_error_at?: number;
  updated?: { from: string; to: string; at: number; version_id: string };
}

export interface Asset { kind: string; name: string; size: number; sha256: string }
export interface Latest { version: string; assets: Asset[]; commit?: string }
interface Bundle {
  v: number;
  version: string;
  main_module: string;
  compatibility_date: string;
  compatibility_flags: string[];
  modules: { name: string; type: string; b64: string }[];
}

// ------------------------------------------------------------------ versions (PHP Release::isVersion, compare, allowed)

const VERSION_RE = /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;

export function isVersion(v: string): boolean {
  return VERSION_RE.test(v);
}

export function compare(a: string, b: string): number {
  const x = a.split('.').map(Number);
  const y = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}

/** yyyy.Mdd.N with a real date (PHP Release::isDateVersion). */
export function isDateVersion(v: string): boolean {
  const m = /^(20\d\d)\.([1-9]|1[0-2])(\d\d)\.([1-9]\d{0,3})$/.exec(v);
  if (!m) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

/**
 * Whether this server may move from $installed to $latest. Only date releases (the numbering since 2026.1220.1) are
 * taken. 'patch': later builds of the same release day; 'minor' and 'major': any newer release.
 */
export function allowed(installed: string, latest: string, level: string): boolean {
  if (!isDateVersion(latest) || !isVersion(installed) || compare(latest, installed) <= 0) return false;
  if (level === 'patch') {
    return isDateVersion(installed) && installed.split('.').slice(0, 2).join('.') === latest.split('.').slice(0, 2).join('.');
  }
  return level === 'minor' || level === 'major';
}

// ------------------------------------------------------------------ signature and downloads

function b64ToBytes(s: string): Uint8Array {
  const bin = atob(s.replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function hex(b: ArrayBuffer): string {
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
}

/** RSA-SHA256 (PKCS#1 v1.5) over the exact bytes, like PHP Release::verify. */
export async function verify(data: Uint8Array, sigB64: string, pem: string): Promise<boolean> {
  let sig: Uint8Array;
  try {
    sig = b64ToBytes(sigB64.trim());
  } catch {
    return false;
  }
  if (sig.length === 0) return false;
  const der = b64ToBytes(pem.replace(/-----(BEGIN|END) PUBLIC KEY-----/g, ''));
  const key = await crypto.subtle.importKey('spki', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, data);
}

/** GET with a size limit; refuses anything but 200. */
async function get(deps: UpdateDeps, url: string, max: number): Promise<Uint8Array> {
  const r = await deps.fetch(url, { redirect: 'follow', headers: { 'User-Agent': `medmanager-cloud-worker/${deps.running}` } });
  if (r.status !== 200) throw new Error(`GET ${url}: HTTP ${r.status}`);
  const len = r.headers.get('content-length');
  if (len !== null && Number(len) > max) throw new Error(`GET ${url}: too large`);
  const buf = new Uint8Array(await r.arrayBuffer());
  if (buf.length > max) throw new Error(`GET ${url}: too large`);
  return buf;
}

/** Release versions named in the feed (tags v<version>), newest first (PHP Release::feedVersions). */
export async function feedVersions(deps: UpdateDeps): Promise<string[]> {
  const atom = new TextDecoder().decode(await get(deps, `${deps.releasesUrl.replace(/\/+$/, '')}.atom`, 1024 * 1024));
  const vs = new Set<string>();
  for (const m of atom.matchAll(/\/releases\/tag\/v([0-9.]{5,20})["<?#]/g)) if (isVersion(m[1])) vs.add(m[1]);
  return [...vs].sort((a, b) => compare(b, a));
}

export function parseLatest(raw: string): Latest {
  const j = JSON.parse(raw) as Record<string, unknown>;
  if (typeof j !== 'object' || j === null || typeof j.version !== 'string' || !isVersion(j.version) || !Array.isArray(j.assets)) {
    throw new Error('latest.json: bad format');
  }
  for (const a of j.assets as Record<string, unknown>[]) {
    if (typeof a !== 'object' || a === null || typeof a.kind !== 'string' || typeof a.name !== 'string'
      || !/^[A-Za-z0-9._-]{1,200}$/.test(a.name) || typeof a.size !== 'number' || !Number.isInteger(a.size) || a.size <= 0
      || typeof a.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(a.sha256)) {
      throw new Error('latest.json: bad asset entry');
    }
  }
  return j as unknown as Latest;
}

/** latest.json of release v<version>, signature checked. */
export async function fetchSigned(deps: UpdateDeps, version: string): Promise<Latest> {
  const dir = `${deps.releasesUrl.replace(/\/+$/, '')}/download/v${version}`;
  const raw = await get(deps, `${dir}/latest.json`, MAX_JSON);
  const sig = new TextDecoder().decode(await get(deps, `${dir}/latest.json.sig`, 4096));
  if (!(await verify(raw, sig, deps.publicKeyPem))) throw new Error(`latest.json of ${version}: signature check failed`);
  const j = parseLatest(new TextDecoder().decode(raw));
  if (j.version !== version) throw new Error(`latest.json of ${version} names ${j.version}`);
  return j;
}

/** The Worker bundle of a signed release, its SHA-256 and size checked against latest.json. */
export async function fetchBundle(deps: UpdateDeps, latest: Latest): Promise<Bundle> {
  const asset = latest.assets.find((a) => a.kind === 'worker');
  if (asset === undefined) throw new Error(`release ${latest.version} has no Worker bundle`);
  if (asset.size > MAX_BUNDLE) throw new Error('Worker bundle too large');
  const url = `${deps.releasesUrl.replace(/\/+$/, '')}/download/v${latest.version}/${asset.name}`;
  const data = await get(deps, url, asset.size);
  if (data.length !== asset.size) throw new Error('Worker bundle: wrong size');
  if (hex(await crypto.subtle.digest('SHA-256', data)) !== asset.sha256) throw new Error('Worker bundle: SHA-256 mismatch');
  const b = JSON.parse(new TextDecoder().decode(data)) as Bundle;
  if (b?.v !== 1 || b.version !== latest.version || typeof b.main_module !== 'string' || !Array.isArray(b.modules)
    || !/^\d{4}-\d\d-\d\d$/.test(String(b.compatibility_date)) || !Array.isArray(b.compatibility_flags)
    || !b.compatibility_flags.every((f) => typeof f === 'string' && /^[a-z0-9_]{1,80}$/.test(f))
    || !b.modules.some((m) => m.name === b.main_module)) {
    throw new Error('Worker bundle: bad format');
  }
  for (const m of b.modules) {
    if (typeof m.name !== 'string' || !/^[A-Za-z0-9._-]{1,200}$/.test(m.name) || !MODULE_TYPES.has(m.type) || typeof m.b64 !== 'string') {
      throw new Error('Worker bundle: bad module');
    }
  }
  return b;
}

// ------------------------------------------------------------------ Cloudflare API

class CfApi {
  constructor(private deps: UpdateDeps, private token: string, private account: string, private script: string) {}

  private async call(method: string, path: string, body?: BodyInit, json = true): Promise<Record<string, unknown>> {
    const headers: Record<string, string> = { Authorization: `Bearer ${this.token}` };
    if (json && body !== undefined) headers['Content-Type'] = 'application/json';
    const r = await this.deps.fetch(`${this.deps.cfApi}/accounts/${this.account}/workers/scripts/${this.script}${path}`, { method, headers, body });
    const text = await r.text();
    let j: Record<string, unknown> = {};
    try {
      j = JSON.parse(text);
    } catch {
      // keep {}
    }
    if (!r.ok || j.success === false) {
      const errs = Array.isArray(j.errors) ? (j.errors as { code?: number; message?: string }[]).map((e) => `${e.code}: ${e.message}`).join('; ') : '';
      throw new Error(`Cloudflare API ${method} ${path}: HTTP ${r.status}${errs ? ` (${errs})` : ''}`);
    }
    return (j.result ?? {}) as Record<string, unknown>;
  }

  /** The version ids of the active deployment, with their percentages. */
  async activeVersions(): Promise<{ version_id: string; percentage: number }[]> {
    const r = await this.call('GET', '/deployments');
    const deps = (r.deployments ?? []) as { versions?: { version_id: string; percentage: number }[] }[];
    return deps[0]?.versions ?? [];
  }

  /** Uploads a bundle as a new version (not deployed); bindings and secrets come over from the running version. */
  async uploadVersion(b: Bundle, message: string): Promise<string> {
    const metadata = {
      main_module: b.main_module,
      compatibility_date: b.compatibility_date,
      compatibility_flags: b.compatibility_flags,
      keep_bindings: KEEP_BINDINGS,
      annotations: { 'workers/message': message, 'workers/tag': `v${b.version}` },
    };
    const form = new FormData();
    form.append('metadata', new Blob([JSON.stringify(metadata)], { type: 'application/json' }));
    for (const m of b.modules) form.append(m.name, new Blob([b64ToBytes(m.b64)], { type: m.type }), m.name);
    const r = await this.call('POST', '/versions', form, false);
    const id = r.id;
    if (typeof id !== 'string' || id === '') throw new Error('Cloudflare API: no version id in the upload answer');
    return id;
  }

  /** The binding names of a version ("type:name"). */
  async bindingsOf(versionId: string): Promise<string[]> {
    const r = await this.call('GET', `/versions/${versionId}`);
    const list = ((r.resources as Record<string, unknown> | undefined)?.bindings ?? []) as { type?: string; name?: string }[];
    return list.map((b) => `${b.type}:${b.name}`).sort();
  }

  async deploy(versionId: string, message: string): Promise<void> {
    await this.call('POST', '/deployments', JSON.stringify({
      strategy: 'percentage',
      versions: [{ version_id: versionId, percentage: 100 }],
      annotations: { 'workers/message': message },
    }));
  }
}

// ------------------------------------------------------------------ check after the switch

/** GET <publicUrl>/v1/server answers 200 with "release" = version, within checkMs. null when fine, else the reason. */
export async function checkLive(deps: UpdateDeps, publicUrl: string, version: string): Promise<string | null> {
  const end = deps.now() + deps.checkMs;
  let why = 'no answer';
  for (;;) {
    try {
      const r = await deps.fetch(`${publicUrl}/v1/server`, { headers: { 'Cache-Control': 'no-cache' } });
      const text = await r.text();
      if (r.status === 200) {
        const j = JSON.parse(text) as Record<string, unknown>;
        if (j.release === version) return null;
        why = `reports release ${String(j.release)}`;
      } else {
        why = `HTTP ${r.status}`;
      }
    } catch (e) {
      why = e instanceof Error ? e.message : String(e);
    }
    if (deps.now() + deps.checkEveryMs > end) return why;
    await deps.sleep(deps.checkEveryMs);
  }
}

// ------------------------------------------------------------------ one run

async function readState(env: UpdateEnv): Promise<State> {
  try {
    const o = await env.PACKETS.get(STATE_KEY);
    if (o === null) return {};
    const s = JSON.parse(await o.text());
    return typeof s === 'object' && s !== null ? (s as State) : {};
  } catch {
    return {};
  }
}

async function writeState(env: UpdateEnv, s: State): Promise<void> {
  try {
    await env.PACKETS.put(STATE_KEY, JSON.stringify(s), { httpMetadata: { contentType: 'application/json' } });
  } catch (e) {
    console.error('mmcc update: cannot save state', e);
  }
}

export interface RunResult {
  outcome: 'off' | 'current' | 'held' | 'skipped' | 'updated' | 'rolled_back' | 'error';
  message: string;
  version?: string;
}

/**
 * One update run. Never throws; the result is also logged by the caller. Uploads nothing that failed a check, and
 * deploys the previous version again when the new one doesn't answer as itself after the switch.
 */
export async function runUpdate(env: UpdateEnv, deps: UpdateDeps = DEFAULT_DEPS): Promise<RunResult> {
  const token = env.CF_DEPLOY_TOKEN ?? '';
  if (token === '' || env.AUTO_UPDATE === '0') return { outcome: 'off', message: token === '' ? 'no CF_DEPLOY_TOKEN' : 'AUTO_UPDATE is 0' };
  const account = env.CF_ACCOUNT_ID ?? '';
  const script = env.CF_SCRIPT_NAME || 'medmanager-cloud';
  const publicUrl = (env.PUBLIC_URL ?? '').replace(/\/+$/, '');
  if (!/^[0-9a-f]{32}$/.test(account)) return { outcome: 'error', message: 'CF_ACCOUNT_ID is missing or not an account id' };
  if (!/^[A-Za-z0-9_-]{1,63}$/.test(script)) return { outcome: 'error', message: 'CF_SCRIPT_NAME is not a Worker name' };
  if (!/^https:\/\/[^/\s]+$/.test(publicUrl)) return { outcome: 'error', message: 'PUBLIC_URL is needed to check an update (https://host, no path)' };
  const level = ['patch', 'minor', 'major'].includes(env.AUTO_UPDATE_LEVEL ?? '') ? (env.AUTO_UPDATE_LEVEL as string) : 'minor';
  const running = deps.running;
  const state = await readState(env);
  const now = deps.now();
  state.checked = now;
  let target: string | undefined;
  try {
    const newer = (await feedVersions(deps)).filter((v) => compare(v, running) > 0);
    if (newer.length === 0) {
      await writeState(env, state);
      return { outcome: 'current', message: `running ${running}, nothing newer` };
    }
    target = newer[0];
    if (!allowed(running, target, level)) {
      await writeState(env, state);
      return { outcome: 'held', message: `${target} is out, not installed: AUTO_UPDATE_LEVEL is '${level}'`, version: target };
    }
    const failedAt = state.failed?.[target] ?? 0;
    if (failedAt > 0 && now - failedAt < FAIL_RETRY_MS) {
      await writeState(env, state);
      return { outcome: 'skipped', message: `${target} failed its check ${Math.round((now - failedAt) / 60000)} min ago; trying again after a day`, version: target };
    }
    const latest = await fetchSigned(deps, target);
    const bundle = await fetchBundle(deps, latest);
    const api = new CfApi(deps, token, account, script);
    const active = await api.activeVersions();
    if (active.length !== 1 || active[0].percentage !== 100) {
      throw new Error('the active deployment is not one version at 100%: not updating while a gradual deployment runs');
    }
    const previous = active[0].version_id;
    const versionId = await api.uploadVersion(bundle, `auto-update ${running} -> ${target}`);
    // keep_bindings copies from the latest upload, which need not be the deployed version: deploy only a version
    // that has every binding the running one has.
    const had = await api.bindingsOf(previous);
    const has = new Set(await api.bindingsOf(versionId));
    const lost = had.filter((b) => !has.has(b));
    if (had.length === 0 || lost.length > 0) {
      throw new Error(`the uploaded version ${versionId} lacks bindings of the running one (${lost.join(', ') || 'none listed'}); not deployed`);
    }
    await api.deploy(versionId, `auto-update ${running} -> ${target}`);
    const why = await checkLive(deps, publicUrl, target);
    if (why !== null) {
      await api.deploy(previous, `auto-update rollback: ${target} failed its check (${why})`.slice(0, 1000));
      state.failed = { ...(state.failed ?? {}), [target]: now };
      await writeState(env, state);
      return { outcome: 'rolled_back', message: `${target} failed its check (${why}); ${running} deployed again`, version: target };
    }
    if (state.failed) delete state.failed[target];
    state.updated = { from: running, to: target, at: deps.now(), version_id: versionId };
    delete state.last_error;
    delete state.last_error_at;
    await writeState(env, state);
    return { outcome: 'updated', message: `updated ${running} -> ${target} (version ${versionId})`, version: target };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    state.last_error = msg;
    state.last_error_at = now;
    await writeState(env, state);
    return { outcome: 'error', message: msg, ...(target !== undefined ? { version: target } : {}) };
  }
}
