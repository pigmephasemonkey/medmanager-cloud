// Workers only: envelopes kept in R2 (run by run-workers.sh after suite.mjs, against the same wrangler dev).
//   MMCC_BASE_URL=http://127.0.0.1:8788 MMCC_STATE=<--persist-to folder> node tests/api/workers-r2.mjs
// 1. A packet whose R2 object is gone is dropped (and its device gets a full copy) instead of being left out of every
//    answer until it expires (WRK-6). 2. The daily sweep deletes R2 objects that no packet row names.
// Uses wrangler's local D1/R2 commands on the same state folder; nothing leaves this machine.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const BASE = (process.env.MMCC_BASE_URL || 'http://127.0.0.1:8788').replace(/\/+$/, '');
const STATE = process.env.MMCC_STATE;
const CRON = process.env.MMCC_CRON_KEY || 'cronsecret';
const BUCKET = 'medmanager-cloud-packets';
const workers = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'workers');
let fails = 0;
let checks = 0;
const check = (ok, what) => {
  checks++;
  if (!ok) {
    fails++;
    console.log('FAIL: ' + what);
  }
};
const b64u = (b) => Buffer.from(b).toString('base64url');
const hex = (n) => randomBytes(n).toString('hex');
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const now = Date.now() + 2000000;
const IP = `10.250.${Math.floor(Math.random() * 250)}.1`;

class Dev {
  constructor() {
    this.k = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const der = this.k.publicKey.export({ type: 'spki', format: 'der' });
    this.signPub = b64u(der);
    this.dhPub = b64u(generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'der' }));
    this.id = createHash('sha256').update(der).digest('hex').slice(0, 32);
  }
  sig(m) {
    return b64u(sign('sha256', Buffer.from(m), this.k.privateKey));
  }
}
async function call(m, path, body = null, auth = null, at = now, extra = {}) {
  const headers = { 'X-MMCC-Test-Now': String(at), 'X-MMCC-Test-IP': IP, ...extra };
  if (auth?.token) headers.Authorization = 'Bearer ' + auth.token;
  const init = { method: m, headers };
  if (m !== 'GET') {
    init.body = typeof body === 'string' ? body : JSON.stringify(body ?? {});
    headers['Content-Type'] = 'application/octet-stream';
  }
  const res = await fetch(BASE + path, init);
  return [res.status, await res.json()];
}
async function signed(d, path, payload) {
  payload.device = { id: d.id, sign_pub: d.signPub, dh_pub: d.dhPub, ...(payload.device || {}) };
  payload.ts = now;
  const p = JSON.stringify(payload);
  return call('POST', path, { p, s: d.sig('mmcc v1 req\n' + path + '\n' + p) });
}
async function login(d) {
  const [, c] = await call('POST', '/v1/auth/challenge', { device: d.id });
  const [, t] = await call('POST', '/v1/auth/token', { device: d.id, challenge: c.challenge, sig: d.sig('mmcc v1 auth\n' + c.challenge + '\n' + d.id) });
  d.token = t.token;
}
function wrangler(...args) {
  return execFileSync('npx', ['wrangler', ...args, '--local', '--persist-to', STATE], { cwd: workers, encoding: 'utf8', env: { ...process.env, WRANGLER_SEND_METRICS: 'false' }, stdio: ['pipe', 'pipe', 'pipe'] });
}
const d1 = (sql) => JSON.parse(wrangler('d1', 'execute', 'medmanager-cloud', '--json', '--command', sql))[0].results;
const r2has = (key) => {
  try {
    wrangler('r2', 'object', 'get', `${BUCKET}/${key}`, '--pipe');
    return true;
  } catch {
    return false;
  }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const a = new Dev();
const b = new Dev();
const group = hex(16);
await signed(a, '/v1/groups', { group, kdf: { alg: 'pbkdf2-sha256', iter: 600000, salt: b64u(randomBytes(16)) } });
await login(a);
const code = 'R2' + hex(4);
const [, pr] = await call('POST', '/v1/pairing', { code_hash: sha256(code) }, a);
await signed(b, '/v1/pairing/join', { code_hash: sha256(code) });
await call('POST', `/v1/pairing/${pr.pairing}/approve`, { wrapped: { n: 'AAAAAAAAAAAAAAAA', c: 'BBBB' }, approval: a.sig(`mmcc v1 approve\n${group}\n${b.id}\n0`) }, a);
await login(b);
await call('POST', '/v1/devices/self/resynced', null, b);
let seq = 0;
const packet = (bytes) => {
  const h = JSON.stringify({ v: 1, kind: 'picture', group, epoch: 1, sender: a.id, seq: ++seq, id: hex(16), to: [b.id], created: now });
  const n = b64u(randomBytes(12));
  const c = b64u(randomBytes(bytes));
  return JSON.stringify({ h, n, c, s: a.sig(`mmcc v1 packet\n${h}\n${n}\n${c}`) });
};

// 1. lost R2 object
{
  const [st, up] = await call('POST', '/v1/packets', packet(200000), a);
  check(st === 200, 'upload to R2 ' + JSON.stringify(up));
  const key = d1(`SELECT env_key FROM packets WHERE pid = ${Number(up.pid)}`)[0]?.env_key;
  check(typeof key === 'string' && key.startsWith('env/') && r2has(key), 'the envelope is in R2 ' + key);
  wrangler('r2', 'object', 'delete', `${BUCKET}/${key}`);
  let [, r] = await call('GET', '/v1/packets', null, b);
  check(r.packets.length === 0, 'a lost envelope is left out of the answer');
  await sleep(1500);
  check(d1(`SELECT COUNT(*) AS n FROM packets WHERE pid = ${Number(up.pid)}`)[0].n === 0, 'and its packet is dropped');
  [, r] = await call('GET', '/v1/packets?peek=1', null, b);
  check(r.more === false && r.resync === true, 'nothing waits any more, and the device gets a full copy ' + JSON.stringify(r));
}

// 2. daily sweep of R2 objects without a packet row
{
  const orphan = 'env/' + hex(16);
  wrangler('r2', 'object', 'put', `${BUCKET}/${orphan}`, '--file', fileURLToPath(import.meta.url));
  const [, up] = await call('POST', '/v1/packets', packet(200000), a); // a live one, which must stay
  const live = d1(`SELECT env_key FROM packets WHERE pid = ${Number(up.pid)}`)[0]?.env_key;
  check(r2has(orphan) && r2has(live), 'orphan and live objects are there');
  const d = new Date(now + 2 * 3600000);
  const at = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1, 3, 30); // a cleanup at 03:30 UTC
  const [st, r] = await call('POST', '/v1/cron', null, null, Math.min(at, now + 30 * 86400000), { 'X-Cron-Key': CRON });
  check(st === 200 && r.r2_orphans >= 1, 'the 03:xx UTC cleanup sweeps R2 ' + JSON.stringify(r));
  check(!r2has(orphan), 'the orphan object is deleted');
  check(r2has(live), 'the live object stays');
}

console.log(`${fails === 0 ? 'OK' : 'FAILED'}: ${checks} R2 checks, ${fails} failed (${BASE})`);
process.exit(fails === 0 ? 0 : 1);
