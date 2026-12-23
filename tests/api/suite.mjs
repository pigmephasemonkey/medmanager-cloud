// Shared HTTP API tests for both servers (PHP in ../../src, Workers in ../../workers).
//   MMCC_BASE_URL=http://127.0.0.1:8787 node tests/api/suite.mjs
// The server must run in test mode (PHP config 'test_mode' => true, Workers MMCC_TEST_MODE=1) so the tests
// can set its clock and the caller's IP; run-php.sh and run-workers.sh do that. MMCC_CRON_KEY must match
// the server's cron key (default "cronsecret"). Needs Node 18+ (fetch). Uses random ids and IPs, so it can
// run again against the same database.
import { createHash, generateKeyPairSync, randomBytes, randomInt, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';

const BASE = (process.env.MMCC_BASE_URL || 'http://127.0.0.1:8787').replace(/\/+$/, '');
const CRON = process.env.MMCC_CRON_KEY || 'cronsecret';
const DAY = 86400000;
const TOKEN_MS = 12 * 3600000; // bearer tokens last 12 hours (PROTOCOL.md §7.1)

let fails = 0;
let checks = 0;
function check(ok, what) {
  checks++;
  if (!ok) {
    fails++;
    console.log('FAIL: ' + what);
  }
}

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const hex = (n) => randomBytes(n).toString('hex');
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

class Dev {
  constructor() {
    const mk = () => generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.sign = mk();
    this.dh = mk();
    this.signPub = b64u(this.sign.publicKey.export({ type: 'spki', format: 'der' }));
    this.dhPub = b64u(this.dh.publicKey.export({ type: 'spki', format: 'der' }));
    this.id = createHash('sha256').update(this.sign.publicKey.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 32);
    this.token = null;
  }
  /** DER ECDSA signature, as the apps send it. */
  sig(msg) {
    return b64u(sign('sha256', Buffer.from(msg), this.sign.privateKey));
  }
  devJson() {
    return { id: this.id, sign_pub: this.signPub, dh_pub: this.dhPub };
  }
}

// Every run gets its own clock (a little ahead of real time) and IPs, so earlier runs' rows don't matter.
const now = Date.now() + randomInt(1, 1000000);
const ipBase = `10.${randomInt(0, 256)}.${randomInt(0, 256)}`;
const IP = `${ipBase}.1`;

async function call(m, path, body = null, auth = null, ip = IP, at = now, extra = {}) {
  const headers = { 'X-MMCC-Test-Now': String(at), 'X-MMCC-Test-IP': ip, ...extra };
  if (auth && auth.token) headers.Authorization = 'Bearer ' + auth.token;
  const init = { method: m, headers };
  if (m !== 'GET') {
    init.body = typeof body === 'string' ? body : JSON.stringify(body ?? {});
    headers['Content-Type'] = path === '/v1/packets' ? 'application/octet-stream' : 'application/json';
  }
  const res = await fetch(BASE + path, init);
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { not_json: text.slice(0, 200) };
  }
  return [res.status, json];
}

async function signed(d, path, payload, ip = IP, ts = now, extra = {}) {
  payload.device = { ...d.devJson(), ...(payload.device || {}) }; // like PHP's array +: the payload's own fields win
  payload.ts = ts;
  const p = JSON.stringify(payload);
  return call('POST', path, { p, s: d.sig('mmcc v1 req\n' + path + '\n' + p) }, null, ip, ts, extra);
}

async function login(d, at = now) {
  const [st, c] = await call('POST', '/v1/auth/challenge', { device: d.id }, null, IP, at);
  if (st !== 200) return [st, c];
  const [st2, t] = await call('POST', '/v1/auth/token', { device: d.id, challenge: c.challenge, sig: d.sig('mmcc v1 auth\n' + c.challenge + '\n' + d.id) }, null, IP, at);
  if (st2 === 200) d.token = t.token;
  return [st2, t];
}

const seqs = {};
function packet(d, group, { kind = 'changes', to = null, epoch = 1, seq = null, id = null, bodyBytes = 200 } = {}) {
  seq ??= seqs[d.id] = (seqs[d.id] || 0) + 1;
  const h = JSON.stringify({ v: 1, kind, group, epoch, sender: d.id, seq, id: id ?? hex(16), to, created: now });
  const n = b64u(randomBytes(12));
  const c = b64u(randomBytes(bodyBytes));
  return JSON.stringify({ h, n, c, s: d.sig(`mmcc v1 packet\n${h}\n${n}\n${c}`) });
}

async function admin(path, body, key = CRON, at = now) {
  const headers = { 'X-MMCC-Test-Now': String(at), 'X-MMCC-Test-IP': IP, 'Content-Type': 'application/json', 'X-Cron-Key': key };
  const res = await fetch(BASE + path, { method: 'POST', headers, body: JSON.stringify(body ?? {}) });
  return [res.status, await res.json()];
}

async function newGroup(a) {
  const group = hex(16);
  const kdf = { alg: 'pbkdf2-sha256', iter: 600000, salt: b64u(randomBytes(16)) };
  const r = await signed(a, '/v1/groups', { group, kdf, device: { name: 'QUJD' } });
  return [group, kdf, r];
}

// ip: where the new device joins from (each failed join counts toward 5 per IP in 10 minutes).
async function pair(approver, nw, viewOnly, group, ip = IP) {
  const code = 'ABCD' + randomInt(100000, 999999);
  let [st, r] = await call('POST', '/v1/pairing', { code_hash: sha256(code), view_only: viewOnly }, approver);
  check(st === 200, 'pairing start ' + JSON.stringify(r));
  const pid = r.pairing;
  let [, j] = await signed(nw, '/v1/pairing/join', { code_hash: sha256(code) }, ip);
  check(j.pairing === pid && j.approver?.id === approver.id && j.view_only === viewOnly, 'join ' + JSON.stringify(j));
  let [, s] = await signed(nw, `/v1/pairing/${pid}/status`, {});
  check(s.status === 'pending', 'status pending');
  check((await login(nw))[0] === 403, 'pending device cannot log in');
  let [st2, g] = await call('GET', `/v1/pairing/${pid}`, null, approver);
  check(st2 === 200 && g.device?.id === nw.id, 'approver sees joined device');
  const bad = approver.sig(`mmcc v1 approve\n${group}\n${nw.id}\n${viewOnly ? '0' : '1'}`);
  check((await call('POST', `/v1/pairing/${pid}/approve`, { wrapped: { n: 'AAAAAAAAAAAAAAAA', c: 'AAAA' }, approval: bad }, approver))[0] === 400, 'approval must sign view-only flag');
  const approval = approver.sig(`mmcc v1 approve\n${group}\n${nw.id}\n${viewOnly ? '1' : '0'}`);
  [st, r] = await call('POST', `/v1/pairing/${pid}/approve`, { wrapped: { n: 'AAAAAAAAAAAAAAAA', c: 'BBBB' }, approval }, approver);
  check(st === 200 && r.ok === true && r.device === nw.id, 'approve');
  [, s] = await signed(nw, `/v1/pairing/${pid}/status`, {});
  check(s.status === 'approved', 'status approved');
  check((await login(nw))[0] === 200, 'approved device logs in');
  [st, g] = await call('GET', `/v1/pairing/${pid}`, null, nw);
  check(st === 200 && g.wrapped?.c === 'BBBB' && g.approval === approval && g.kdf?.alg === 'pbkdf2-sha256', 'new device reads wrapped key');
  check((await signed(nw, '/v1/pairing/join', { code_hash: sha256(code) }, ip))[0] === 404, 'code is single use');
}

// ---- ping, 404, 401, headers
{
  const res = await fetch(BASE + '/v1/ping', { headers: { 'X-MMCC-Test-Now': String(now) } });
  const r = await res.json();
  check(res.status === 200 && r.ok === true && r.version === '1.0.0' && r.time === now, 'ping ' + JSON.stringify(r));
  check((res.headers.get('content-type') || '').startsWith('application/json') && res.headers.get('cache-control') === 'no-store', 'json headers');
  check((await call('GET', '/nothing'))[0] === 404, 'outside /v1/ is 404');
  const [st, e] = await call('GET', '/v1/devices');
  check(st === 401 && e.error === 'no_token' && e.message === 'no_token', 'no token is 401 ' + JSON.stringify(e));
  check((await call('GET', '/v1/nope'))[0] === 401, 'unknown path needs a token first');
  check((await call('POST', '/v1/auth/challenge', 'not json'))[1].error === 'bad_json', 'bad json');
  const [st2, e2] = await call('POST', '/v1/auth/challenge', { device: 'xyz' });
  check(st2 === 400 && e2.error === 'bad_field' && e2.message === 'bad or missing field: device', 'bad field message');
  // A server without a move key (PROTOCOL.md §11) says so and refuses the move endpoints.
  const [sst, si] = await call('GET', '/v1/server');
  check(sst === 200 && si.version === '1.0.0' && si.move === false && si.sign_pub === null && si.device_kind === true, 'server info without a move key ' + JSON.stringify(si));
  // "release" is informational: both servers report the repository's VERSION file (yyyy.Mdd.N since 2026.1220.1).
  const release = readFileSync(new URL('../../VERSION', import.meta.url), 'utf8').trim();
  check(si.release === release, `server info release ${JSON.stringify(si)}, expected ${release}`);
  const [mst, mr] = await call('POST', '/v1/move/prepare-in', { o: '{}', s: 'AA', gkp: 'AA', pwp2: 'AA' });
  check(mst === 501 && mr.error === 'move_unsupported', 'move endpoints need a move key ' + JSON.stringify(mr));
}

// ---- create group
const a = new Dev();
const [group, kdf, [gst, gr]] = await newGroup(a);
check(gst === 200 && gr.epoch === 1 && gr.group === group, 'create group ' + JSON.stringify(gr));
check((await signed(a, '/v1/groups', { group, kdf }))[1].error === 'exists', 'create twice is 409');
{
  const d0 = new Dev();
  let p = JSON.stringify({ group: hex(16), kdf, device: d0.devJson(), ts: now });
  check((await call('POST', '/v1/groups', { p, s: a.sig('wrong') }))[0] === 401, 'bad request signature');
  p = JSON.stringify({ group: hex(16), kdf, device: d0.devJson(), ts: now - 600000 });
  check((await call('POST', '/v1/groups', { p, s: d0.sig('mmcc v1 req\n/v1/groups\n' + p) }))[1].error === 'stale_request', 'stale ts');
  p = JSON.stringify({ group: hex(16), kdf, device: { ...d0.devJson(), id: 'a'.repeat(32) }, ts: now });
  check((await call('POST', '/v1/groups', { p, s: d0.sig('mmcc v1 req\n/v1/groups\n' + p) }))[1].error === 'bad_device_id', 'device id mismatch');
  check((await signed(new Dev(), '/v1/groups', { group: hex(16), kdf: { ...kdf, iter: 5 } }))[1].error === 'bad_field', 'kdf iter too low');
  check((await signed(new Dev(), '/v1/groups', { group: hex(16), kdf, device: { dh_pub: 'AAAA' } }))[1].error === 'bad_key', 'dh key must be P-256');
  const big = JSON.stringify({ group: hex(16), kdf, device: d0.devJson(), ts: now, pad: 'x'.repeat(200001) });
  check((await call('POST', '/v1/groups', { p: big, s: d0.sig('x') }))[0] === 413, 'signed payload too large');
  // the same field rules on both servers: no trailing newline after a hex id, names at most 2000 characters
  check((await signed(new Dev(), '/v1/groups', { group: hex(16) + '\n', kdf }))[1].error === 'bad_field', 'group id with a trailing newline');
  check((await signed(new Dev(), '/v1/groups', { group: hex(16), kdf, device: { name: 'a'.repeat(2001) } }))[1].error === 'bad_field', 'device name too long');
}

// ---- auth
{
  let [st, r] = await login(a);
  check(st === 200 && r.token.length > 20 && r.expires === now + TOKEN_MS, 'login, token for 12 hours ' + JSON.stringify(r));
  const [, c] = await call('POST', '/v1/auth/challenge', { device: a.id });
  check(c.expires === now + 120000, 'challenge expiry');
  check((await call('POST', '/v1/auth/token', { device: a.id, challenge: c.challenge, sig: a.sig('nope') }))[0] === 401, 'bad auth sig');
  check((await call('POST', '/v1/auth/token', { device: a.id, challenge: c.challenge, sig: a.sig('mmcc v1 auth\n' + c.challenge + '\n' + a.id) }))[1].error === 'bad_challenge', 'challenge is single use');
  const [, c2] = await call('POST', '/v1/auth/challenge', { device: a.id });
  check((await call('POST', '/v1/auth/token', { device: a.id, challenge: c2.challenge, sig: a.sig('mmcc v1 auth\n' + c2.challenge + '\n' + a.id) }, null, IP, now + 121000))[1].error === 'bad_challenge', 'challenge expires after 2 minutes');
  check((await call('POST', '/v1/auth/challenge', { device: hex(16) }))[1].error === 'not_approved', 'unknown device gets no challenge');
  [st, r] = await call('GET', '/v1/groups/self', null, a);
  check(st === 200 && JSON.stringify(r.kdf) === JSON.stringify(kdf) && r.group === group && r.epoch === 1, 'groups/self');
  check((await call('GET', '/v1/groups/self', null, a, IP, now + 3600001))[0] === 200, 'token still good after one hour');
  check((await call('GET', '/v1/groups/self', null, a, IP, now + TOKEN_MS + 1))[1].error === 'bad_token', 'token lasts 12 hours');
  check((await call('GET', '/v1/groups/self', null, { token: 'x'.repeat(30) }))[1].error === 'bad_token', 'unknown token');
}

// ---- pairing B (writer) and V (view-only)
const b = new Dev();
await pair(a, b, false, group);
const v = new Dev();
await pair(a, v, true, group);
{
  const [st, r] = await call('GET', '/v1/devices', null, b);
  check(st === 200 && r.devices.length === 3 && r.self === b.id, 'devices list');
  const byId = Object.fromEntries(r.devices.map((d) => [d.id, d]));
  check(byId[b.id].needs_resync === true && byId[a.id].needs_resync === false, 'new devices wait for a snapshot');
  check(byId[a.id].name === 'QUJD' && byId[b.id].name === null && byId[v.id].view_only === true && byId[b.id].approved_by === a.id, 'device fields');
  check(typeof byId[b.id].created === 'number' && typeof byId[b.id].resync_since === 'number' && byId[a.id].resync_since === null, 'device number fields');
  const keys = Object.keys(r.devices[0]).join(',');
  check(keys === 'id,sign_pub,dh_pub,name,status,view_only,approved_by,approval,replaced_by,needs_resync,resync_since,created,last_seen,kind,holds_all,dh_sig', 'device keys ' + keys);
  check((await call('POST', '/v1/pairing', { code_hash: sha256('x') }, v))[1].error === 'view_only', 'view-only cannot start pairing');
}

// join rate limit: 5 failures per IP / 10 min
{
  const x = new Dev();
  const ip = `${ipBase}.9`;
  const codes = [];
  for (let i = 0; i < 5; i++) codes.push((await signed(x, '/v1/pairing/join', { code_hash: sha256('bad' + i) }, ip))[0]);
  check(codes.join() === '404,404,404,404,404', 'failed joins 404');
  check((await signed(x, '/v1/pairing/join', { code_hash: sha256('bad6') }, ip))[0] === 429, 'join rate limit');
  // past the limit even the right code is refused (the limit is counted before the lookup)
  const code = 'RATE' + randomInt(100000, 999999);
  const [, pr] = await call('POST', '/v1/pairing', { code_hash: sha256(code) }, a);
  check((await signed(x, '/v1/pairing/join', { code_hash: sha256(code) }, ip))[0] === 429, 'right code refused past the join limit');
  // a right code gives its try back: 4 misses, a join, then a 5th miss is still a 404
  const ip2 = `${ipBase}.10`;
  for (let i = 0; i < 4; i++) await signed(x, '/v1/pairing/join', { code_hash: sha256('miss' + i) }, ip2);
  const [jst] = await signed(x, '/v1/pairing/join', { code_hash: sha256(code) }, ip2);
  check(jst === 200, 'join with the right code after 4 misses');
  check((await signed(new Dev(), '/v1/pairing/join', { code_hash: sha256('miss5') }, ip2))[0] === 404, 'a successful join does not count as a miss');
  check((await signed(new Dev(), '/v1/pairing/join', { code_hash: sha256('miss6') }, ip2))[0] === 429, 'the 6th try is refused');
  await call('POST', `/v1/pairing/${pr.pairing}/cancel`, null, a);
  // IPv6: addresses of one /64 share the limit
  const net = `2001:db8:${randomInt(0, 65536).toString(16)}:${randomInt(0, 65536).toString(16)}`;
  for (let i = 1; i <= 5; i++) await signed(new Dev(), '/v1/pairing/join', { code_hash: sha256('v6' + i) }, `${net}::${i}`);
  check((await signed(new Dev(), '/v1/pairing/join', { code_hash: sha256('v6x') }, `${net}:0:0:0:99`))[0] === 429, 'an IPv6 /64 counts as one address');
}

// pairing start: at most 20 per device per hour
{
  const w = new Dev();
  await pair(a, w, false, group, `${ipBase}.15`);
  const st = [];
  for (let i = 0; i < 21; i++) {
    const [s1, r1] = await call('POST', '/v1/pairing', { code_hash: sha256('many' + i + hex(4)) }, w);
    st.push(s1);
    if (s1 === 200) await call('POST', `/v1/pairing/${r1.pairing}/cancel`, null, w);
  }
  check(st.slice(0, 20).every((x) => x === 200) && st[20] === 429, 'pairing start limit ' + st.join());
  // revoking an approver removes the device waiting in its pairing, so that device can join again with its key
  const code = 'GONE' + randomInt(100000, 999999);
  const w2 = new Dev();
  await pair(a, w2, false, group, `${ipBase}.16`);
  await call('POST', '/v1/pairing', { code_hash: sha256(code) }, w2);
  const n = new Dev();
  check((await signed(n, '/v1/pairing/join', { code_hash: sha256(code) }, `${ipBase}.13`))[0] === 200, 'join the approver to be revoked');
  check((await call('POST', `/v1/devices/${w2.id}/revoke`, null, a))[0] === 200, 'revoke the approver');
  const code2 = 'BACK' + randomInt(100000, 999999);
  const [, p2] = await call('POST', '/v1/pairing', { code_hash: sha256(code2) }, a);
  const [js, jr] = await signed(n, '/v1/pairing/join', { code_hash: sha256(code2) }, `${ipBase}.13`);
  check(js === 200, 'no pending row left behind by the revoke ' + JSON.stringify(jr));
  await call('POST', `/v1/pairing/${p2.pairing}/cancel`, null, a);
  // server-wide limits: 507 server_full (in test mode these headers set the limits for one request)
  {
    const ip = `${ipBase}.14`;
    const [, kept] = await call('POST', '/v1/packets', packet(w, group, { to: [a.id] }), w); // so the server holds some bytes
    let [st, r] = await signed(new Dev(), '/v1/groups', { group: hex(16), kdf }, ip, now, { 'X-MMCC-Test-Max-Groups': '1' });
    check(st === 507 && r.error === 'server_full', 'no new group past max_groups ' + JSON.stringify(r));
    [st, r] = await signed(new Dev(), '/v1/groups', { group: hex(16), kdf }, ip, now, { 'X-MMCC-Test-Max-Bytes': '1' });
    check(st === 507 && r.error === 'server_full', 'no new group when the server is full ' + JSON.stringify(r));
    [st, r] = await call('POST', '/v1/packets', packet(w, group), w, IP, now, { 'X-MMCC-Test-Max-Bytes': '1000' });
    check(st === 507 && r.error === 'server_full', 'no upload past max_total_bytes ' + JSON.stringify(r));
    [st, r] = await signed(new Dev(), '/v1/groups', { group: hex(16), kdf }, ip, now, { 'X-MMCC-Test-Max-Groups': '100000000' });
    check(st === 200, 'a group under the limits ' + JSON.stringify(r));
    check((await call('POST', '/v1/packets/ack', { pids: [kept.pid] }, a))[1].acked === 1, 'ack the kept packet');
  }
  check((await call('POST', `/v1/devices/${w.id}/revoke`, null, a))[0] === 200, 'revoke the extra writer');
}


// ---- packets
let pid1;
{
  let [st, r] = await call('POST', '/v1/packets', packet(a, group), a);
  check(st === 200 && r.recipients === 2 && typeof r.pid === 'number', 'upload to all ' + JSON.stringify(r));
  pid1 = r.pid;
  [st, r] = await call('POST', '/v1/packets', packet(a, group, { kind: 'thumb', to: [b.id] }), a);
  check(st === 200 && r.recipients === 1, 'upload to one');
  [st, r] = await call('POST', '/v1/packets', packet(a, group, { to: [hex(16)] }), a);
  check(st === 200 && r.pid === null && r.recipients === 0, 'upload to nobody');
  check((await call('POST', '/v1/packets', packet(v, group), v))[1].error === 'view_only', 'view-only cannot upload');
  // a request for missing pictures or records (§3.4): the one kind a view-only device may send, and small
  [st, r] = await call('POST', '/v1/packets', packet(v, group, { kind: 'request' }), v);
  check(st === 200 && r.recipients === 2, 'view-only can send a request ' + JSON.stringify(r));
  check((await call('POST', '/v1/packets', packet(v, group, { kind: 'request', bodyBytes: 70 * 1024 }), v))[1].error === 'too_large', 'a request over 64 KB is 413');
  check((await call('POST', '/v1/packets', packet(v, group, { kind: 'thumb' }), v))[1].error === 'view_only', 'view-only still cannot send thumbnails');
  [st, r] = await call('POST', '/v1/packets', packet(a, group, { kind: 'request', to: [b.id] }), a);
  check(st === 200 && r.recipients === 1, 'a writer can send a request to one device');
  [st, r] = await call('GET', '/v1/packets?kinds=request', null, b);
  check(st === 200 && r.packets.length === 2 && r.packets.every((x) => JSON.parse(x.env.h).kind === 'request'), 'fetch requests by kind ' + JSON.stringify(r).slice(0, 200));
  [st, r] = await call('POST', '/v1/packets/ack', { pids: r.packets.map((x) => x.pid) }, b);
  check(r.acked === 2, 'ack requests');
  [st, r] = await call('GET', '/v1/packets?kinds=request', null, a);
  check(st === 200 && r.packets.length === 1, 'the writer gets the view-only request');
  await call('POST', '/v1/packets/ack', { pids: r.packets.map((x) => x.pid) }, a);
  [st, r] = await call('GET', '/v1/packets?kinds=request', null, v);
  check(st === 200 && r.packets.length === 0, 'the sender does not get its own request');
  check((await call('POST', '/v1/packets', packet(b, group, { epoch: 2 }), b))[1].error === 'wrong_epoch', 'wrong epoch');
  check((await call('POST', '/v1/packets', packet(a, group, { kind: 'bogus' }), a))[1].error === 'bad_kind', 'bad kind');
  const forged = JSON.parse(packet(a, group));
  forged.c = b64u(randomBytes(10));
  check((await call('POST', '/v1/packets', JSON.stringify(forged), a))[1].error === 'bad_signature', 'bad packet signature');
  check((await call('POST', '/v1/packets', packet(a, group), b))[1].error === 'wrong_sender', 'sender must be the token device');
  const dupId = hex(16);
  const pk = packet(b, group, { seq: 50, id: dupId });
  check((await call('POST', '/v1/packets', pk, b))[0] === 200, 'upload b');
  [st, r] = await call('POST', '/v1/packets', pk, b);
  check(st === 200 && r.duplicate === true, 'retry is idempotent');
  check((await call('POST', '/v1/packets', packet(b, group, { seq: 50 }), b))[1].error === 'seq_used', 'seq reuse refused');
  check((await call('POST', '/v1/packets', packet(b, group, { seq: 51, id: dupId }), b))[1].error === 'duplicate_packet', 'packet id reuse refused');
  check((await call('POST', '/v1/packets', packet(a, group, { bodyBytes: 5 * 1024 * 1024 }), a))[1].error === 'too_large', 'over 5 MB is 413');
  check((await call('POST', '/v1/packets', 'x'.repeat(6 * 1024 * 1024 + 1), a))[0] === 413, 'a body over 6 MB is refused before it is read');

  [st, r] = await call('GET', '/v1/packets?kinds=changes,snapshot', null, b);
  check(st === 200 && r.packets.length === 1 && r.packets[0].pid === pid1 && r.more === false && r.resync === true, 'b fetch changes ' + JSON.stringify(r).slice(0, 200));
  check(typeof r.packets[0].env.h === 'string' && JSON.parse(r.packets[0].env.h).seq === 1, 'env returned as object');
  [st, r] = await call('GET', '/v1/packets', null, b);
  check(r.packets.length === 2 && r.packets[0].pid < r.packets[1].pid, 'b fetch all kinds, oldest first');
  [st, r] = await call('GET', '/v1/packets?limit=1', null, v);
  check(r.packets.length === 1 && r.more === true, 'v fetch limit/more');
  check((await call('GET', '/v1/packets?kinds=nope', null, v))[1].error === 'bad_kinds', 'bad kinds');
  [st, r] = await call('POST', '/v1/packets/skip', { kinds: ['thumb', 'picture'] }, b);
  check(st === 200 && r.skipped === 1, 'skip thumbs');
  [st, r] = await call('POST', '/v1/packets/ack', { pids: [pid1, 'x', 1.5] }, b);
  check(r.acked === 1, 'b ack');
  check((await call('POST', '/v1/packets/ack', { pids: 'x' }, b))[1].error === 'bad_field', 'ack needs a list');
}

// A packet stays until every recipient acks it; purge's count shows what is still stored.
{
  const p = new Dev();
  const [g2] = await newGroup(p);
  await login(p);
  const q1 = new Dev();
  const q2 = new Dev();
  await pair(p, q1, false, g2);
  await pair(p, q2, false, g2);
  const [, up] = await call('POST', '/v1/packets', packet(p, g2), p);
  await call('POST', '/v1/packets/ack', { pids: [up.pid] }, q1);
  let [st, r] = await admin('/v1/admin/purge', { group_prefix: g2.slice(0, 10) });
  check(st === 200 && r.packets_deleted === 1, 'kept until all ack ' + JSON.stringify(r));
  const [, up2] = await call('POST', '/v1/packets', packet(p, g2), p);
  await call('POST', '/v1/packets/ack', { pids: [up2.pid] }, q1);
  await call('POST', '/v1/packets/ack', { pids: [up2.pid] }, q2);
  [st, r] = await admin('/v1/admin/purge', { group_prefix: g2.slice(0, 10) });
  check(st === 200 && r.packets_deleted === 0, 'deleted after all ack ' + JSON.stringify(r));

  // A big packet (stored outside the database on Workers) comes back whole.
  const big = packet(p, g2, { bodyBytes: 3 * 1024 * 1024 });
  const [bst, br] = await call('POST', '/v1/packets', big, p);
  check(bst === 200 && br.recipients === 2, 'upload 4 MB packet ' + JSON.stringify(br));
  [st, r] = await call('GET', '/v1/packets', null, q1);
  check(st === 200 && r.packets.length === 1 && JSON.stringify(r.packets[0].env) === big, '4 MB packet round trip');
  [st, r] = await admin('/v1/admin/purge', { group_prefix: g2.slice(0, 10) });
  check(r.packets_deleted === 1, 'purge removes big packet');
  [st, r] = await call('GET', '/v1/packets', null, q1);
  check(st === 200 && r.packets.length === 0, 'purged packet gone');

  // Many big packets: a client that keeps fetching while "more" is true gets every one, in order.
  // (Workers hands out at most 20 R2-stored packets per answer; PHP gives them all at once.)
  const sent = [];
  for (let i = 0; i < 22; i++) {
    const [s, u] = await call('POST', '/v1/packets', packet(p, g2, { bodyBytes: 800 * 1024 }), p);
    if (s === 200) sent.push(u.pid);
  }
  check(sent.length === 22, 'upload 22 packets over 1 MB');
  const got = [];
  let calls = 0;
  for (;;) {
    [st, r] = await call('GET', '/v1/packets?limit=50', null, q1);
    calls++;
    if (st !== 200 || calls > 5) break;
    got.push(...r.packets.map((x) => x.pid));
    if (!r.more) break;
    await call('POST', '/v1/packets/ack', { pids: r.packets.map((x) => x.pid) }, q1);
  }
  check(JSON.stringify(got) === JSON.stringify(sent), 'fetching while more gets all big packets in order');
  [st, r] = await admin('/v1/admin/purge', { group_prefix: g2.slice(0, 10) });
  check(r.packets_deleted === 22, 'purge removes the 22 big packets ' + JSON.stringify(r));

  // Small and bigger packets mixed (on Workers, envelopes over 128 KiB are kept in R2 and the rest in D1):
  // fetching while "more" is true gets every one, whole and in upload order.
  const mixed = [];
  for (let i = 0; i < 40; i++) {
    const env = packet(p, g2, { kind: i % 3 === 0 ? 'picture' : 'changes', bodyBytes: i % 2 ? 150 * 1024 : 300 });
    const [s, u] = await call('POST', '/v1/packets', env, p);
    if (s === 200) mixed.push([u.pid, env]);
  }
  check(mixed.length === 40, 'upload 40 mixed packets');
  const gotMixed = [];
  calls = 0;
  for (;;) {
    [st, r] = await call('GET', '/v1/packets?limit=100', null, q2);
    calls++;
    if (st !== 200 || calls > 10) break;
    gotMixed.push(...r.packets.map((x) => [x.pid, JSON.stringify(x.env)]));
    if (!r.more) break;
    await call('POST', '/v1/packets/ack', { pids: r.packets.map((x) => x.pid) }, q2);
  }
  check(JSON.stringify(gotMixed) === JSON.stringify(mixed), 'mixed sizes come back whole and in order (' + calls + ' calls)');
  [st, r] = await call('GET', '/v1/packets?kinds=picture&limit=4', null, q1);
  check(st === 200 && r.packets.length === 4 && r.more === true
    && JSON.stringify(r.packets.map((x) => x.pid)) === JSON.stringify(mixed.filter((_, i) => i % 3 === 0).slice(0, 4).map((x) => x[0])), 'pictures 4 at a time, oldest first');
  [st, r] = await admin('/v1/admin/purge', { group_prefix: g2.slice(0, 10) });
  check(r.packets_deleted === 40, 'purge removes the mixed packets ' + JSON.stringify(r));
}

// ---- peek, device list rev, fetch order (PROTOCOL.md §7.3)
{
  const x = new Dev();
  const [g3] = await newGroup(x);
  await login(x);
  const y = new Dev();
  await pair(x, y, false, g3, `${ipBase}.21`);
  let [st, r] = await call('GET', '/v1/devices', null, y);
  const rev = r.rev;
  check(st === 200 && /^[0-9a-f]{64}$/.test(rev) && Object.keys(r).join() === 'devices,self,rev', 'devices rev ' + JSON.stringify(rev));
  check((await call('GET', '/v1/devices', null, y))[1].rev === rev, 'rev is stable');
  check((await call('GET', '/v1/devices', null, x))[1].rev === rev, 'same list, same rev for every device');
  [st, r] = await call('GET', '/v1/packets?peek=1', null, y);
  check(st === 200 && JSON.stringify(r) === JSON.stringify({ packets: [], more: false, resync: true, devices_rev: rev }), 'peek with nothing waiting ' + JSON.stringify(r));
  const later = now + 6 * 60000; // last_seen is written again after 5 minutes
  [, r] = await call('GET', '/v1/devices', null, y, IP, later);
  check(r.rev === rev && r.devices.find((d) => d.id === y.id).last_seen === later, 'rev ignores last_seen ' + JSON.stringify(r).slice(0, 300));

  const pids = [];
  for (const kind of ['picture', 'changes', 'picture', 'thumb', 'changes']) pids.push((await call('POST', '/v1/packets', packet(x, g3, { kind }), x))[1].pid);
  check(pids.every((p) => typeof p === 'number'), 'upload mixed kinds');
  [st, r] = await call('GET', '/v1/packets?peek=1&limit=1', null, y);
  check(st === 200 && r.packets.length === 0 && r.more === true && r.devices_rev === rev, 'peek sees waiting packets, sends none ' + JSON.stringify(r));
  check((await call('GET', '/v1/packets?peek=1&kinds=rekey,request', null, y))[1].more === false, 'peek honours kinds (none waiting)');
  check((await call('GET', '/v1/packets?peek=1&kinds=thumb', null, y))[1].more === true, 'peek honours kinds (one waiting)');
  check((await call('GET', '/v1/packets?peek=true&kinds=nope', null, y))[1].error === 'bad_kinds', 'peek checks kinds');
  check((await call('GET', '/v1/packets?peek=1', null, x))[1].more === false, 'the sender has nothing waiting');
  [st, r] = await call('GET', '/v1/packets?kinds=changes,thumb&limit=2', null, y);
  check(st === 200 && JSON.stringify(r.packets.map((p) => p.pid)) === JSON.stringify([pids[1], pids[3]]) && r.more === true && !('devices_rev' in r), 'fetch by kinds, oldest first ' + JSON.stringify(r).slice(0, 200));
  [st, r] = await call('GET', '/v1/packets', null, y);
  check(JSON.stringify(r.packets.map((p) => p.pid)) === JSON.stringify(pids) && r.more === false, 'fetch all kinds in upload order');
  check((await call('POST', '/v1/packets/skip', { kinds: ['picture'] }, y))[1].skipped === 2, 'skip pictures');
  check((await call('GET', '/v1/packets?peek=1&kinds=picture', null, y))[1].more === false, 'peek after skip');
  await call('POST', '/v1/packets/ack', { pids }, y);
  check((await call('GET', '/v1/packets?peek=1', null, y))[1].more === false, 'peek after ack');

  check((await call('PUT', '/v1/devices/self', { name: 'cmV2MQ' }, y))[0] === 200, 'rename y');
  const rev2 = (await call('GET', '/v1/devices', null, y))[1].rev;
  check(rev2 !== rev && (await call('GET', '/v1/packets?peek=1', null, x))[1].devices_rev === rev2, 'rename changes rev');
  await call('POST', '/v1/devices/self/resynced', null, y);
  const rev3 = (await call('GET', '/v1/devices', null, y))[1].rev;
  check(rev3 !== rev2, 'resync flag changes rev');
  const z = new Dev();
  await pair(x, z, true, g3, `${ipBase}.21`);
  const rev4 = (await call('GET', '/v1/devices', null, y))[1].rev;
  check(rev4 !== rev3, 'approving a device changes rev');
  check((await call('POST', `/v1/devices/${z.id}/revoke`, null, x))[0] === 200, 'revoke z');
  const rev5 = (await call('GET', '/v1/devices', null, y))[1].rev;
  check(rev5 !== rev4 && (await call('GET', '/v1/packets?peek=1', null, y))[1].devices_rev === rev5, 'revoking a device changes rev');
}

// ---- device kind: PUT /v1/devices/self/kind, "kind" and "holds_all" in GET /v1/devices (PROTOCOL.md §6 step 6)
{
  const list = async () => (await call('GET', '/v1/devices', null, a))[1];
  let r = await list();
  check(r.devices.every((d) => d.kind === null && d.holds_all === null), 'no kind reported yet ' + JSON.stringify(r.devices.map((d) => [d.kind, d.holds_all])));
  const rev = r.rev;
  let [st, k] = await call('PUT', '/v1/devices/self/kind', { kind: 'android32', holds_all: false }, v);
  check(st === 200 && JSON.stringify(k) === '{"ok":true}', 'view-only device reports its kind ' + JSON.stringify(k));
  check((await call('PUT', '/v1/devices/self/kind', { kind: 'desktop', holds_all: true }, b))[0] === 200, 'writer reports its kind');
  r = await list();
  const byId = Object.fromEntries(r.devices.map((d) => [d.id, d]));
  check(byId[v.id].kind === 'android32' && byId[v.id].holds_all === false && byId[b.id].kind === 'desktop' && byId[b.id].holds_all === true
    && byId[a.id].kind === null && byId[a.id].holds_all === null, 'kinds listed ' + JSON.stringify([byId[v.id], byId[b.id]].map((d) => [d.kind, d.holds_all])));
  check(r.rev !== rev && (await call('GET', '/v1/packets?peek=1', null, a))[1].devices_rev === r.rev, 'kind changes rev');
  const rev2 = r.rev;
  check((await call('PUT', '/v1/devices/self/kind', { kind: 'desktop', holds_all: true }, b))[0] === 200 && (await list()).rev === rev2, 'same kind again: same rev');
  for (const kind of ['other', 'ereader', 'android64']) {
    check((await call('PUT', '/v1/devices/self/kind', { kind, holds_all: true }, v))[0] === 200, 'kind ' + kind);
  }
  check((await list()).devices.find((d) => d.id === v.id).kind === 'android64', 'the last report wins');
  const rev3 = (await list()).rev;
  for (const bad of [{ kind: 'tablet', holds_all: true }, { holds_all: true }, { kind: 'desktop' }, { kind: 'desktop', holds_all: 1 },
    { kind: 'desktop', holds_all: 'true' }, { kind: null, holds_all: true }, { kind: 'Desktop', holds_all: false }, []]) {
    [st, k] = await call('PUT', '/v1/devices/self/kind', bad, b);
    check(st === 400 && k.error === 'bad_field', 'bad kind body ' + JSON.stringify(bad) + ' ' + JSON.stringify(k));
  }
  check((await call('PUT', '/v1/devices/self/kind', 'not json', b))[1].error === 'bad_json', 'kind: bad json');
  check((await list()).rev === rev3, 'refused reports change nothing');
  check((await call('PUT', '/v1/devices/self/kind', { kind: 'desktop', holds_all: true }))[0] === 401, 'kind needs a token');
}

// ---- backup
{
  const tok = b64u(randomBytes(32));
  const bip = `${ipBase}.11`;
  check((await call('PUT', '/v1/backup', { token_hash: sha256(tok), blob: b64u(randomBytes(100)) }, v))[1].error === 'view_only', 'view-only cannot back up');
  const blob = b64u(randomBytes(100));
  check((await call('PUT', '/v1/backup', { token_hash: sha256(tok), blob }, a))[0] === 200, 'backup put');
  check((await call('PUT', '/v1/backup', { token_hash: sha256(tok), blob: 'short' }, a))[1].error === 'bad_field', 'backup blob too short');
  let [st, r] = await call('POST', '/v1/backup/fetch', { group, token: tok }, null, bip);
  check(st === 200 && r.blob === blob && JSON.stringify(r.kdf) === JSON.stringify(kdf), 'backup fetch');
  check((await call('POST', '/v1/backup/fetch', { group, token: 'wrongtoken' }, null, bip))[1].error === 'no_backup', 'backup wrong token');
  for (let i = 0; i < 3; i++) await call('POST', '/v1/backup/fetch', { group, token: 'x' }, null, bip);
  check((await call('POST', '/v1/backup/fetch', { group, token: tok }, null, bip))[0] === 429, 'backup fetch rate limit');
}

// ---- revoke and epoch
{
  check((await call('POST', `/v1/devices/${a.id}/revoke`, null, v))[1].error === 'view_only', 'view-only cannot revoke others');
  check((await call('POST', `/v1/devices/${hex(16)}/revoke`, null, a))[1].error === 'no_device', 'revoke unknown device');
  const [st] = await call('POST', `/v1/devices/${v.id}/revoke`, null, a);
  check(st === 200, 'revoke');
  check((await call('GET', '/v1/devices', null, v))[0] === 401, 'revoked token dead');
  check((await login(v))[0] === 403, 'revoked cannot log in');
  const [nst, nr] = await call('POST', `/v1/devices/${v.id}/revoke`, null, a);
  check(nst === 409 && nr.error === 'not_revocable', 'a revoked device cannot be revoked again ' + JSON.stringify(nr));
  check((await call('POST', '/v1/groups/epoch', { epoch: 3 }, a))[1].error === 'epoch_conflict', 'epoch must be +1');
  const [est, er] = await call('POST', '/v1/groups/epoch', { epoch: 2 }, a);
  check(est === 200 && er.epoch === 2, 'epoch bump');
  const [rst, rr] = await call('POST', '/v1/packets', packet(a, group, { kind: 'rekey', to: [b.id], epoch: 2 }), a);
  check(rst === 200 && rr.recipients === 1, 'rekey packet');
  check((await call('POST', '/v1/packets', packet(a, group, { epoch: 1 }), a))[0] === 409, 'old epoch refused');
}

// ---- expiry: undelivered packet older than 60 days sets resync
{
  await call('POST', '/v1/packets', packet(a, group, { epoch: 2 }), a);
  const later = now + 61 * DAY;
  let [st, r] = await admin('/v1/cron', null, CRON, later);
  check(st === 200 && r.packets >= 1 && typeof r.tokens === 'number' && typeof r.challenges === 'number', 'cron expires packets ' + JSON.stringify(r));
  check((await admin('/v1/cron', null, 'wrong', later))[0] === 403, 'cron key');
  check((await call('POST', '/v1/cron?key=' + CRON, null, null, IP, later))[0] === 403, 'cron key not taken from the URL');
  await login(b);
  await login(a);
  [st, r] = await call('GET', '/v1/packets', null, b);
  check(st === 200 && r.resync === true && r.packets.length === 0, 'resync flag after expiry');
  await call('POST', '/v1/devices/self/resynced', null, b);
  [st, r] = await call('GET', '/v1/packets', null, b);
  check(r.resync === false, 'resync cleared');
}

// ---- pairing cancel and expiry
{
  const code = 'ZZZZ' + randomInt(100000, 999999);
  let [st, r] = await call('POST', '/v1/pairing', { code_hash: sha256(code) }, a);
  check(st === 200 && r.expires === now + 600000, 'pairing start 2 ' + JSON.stringify(r));
  check((await call('POST', '/v1/pairing', { code_hash: sha256(code) }, a))[1].error === 'code_in_use', 'code in use');
  const n = new Dev();
  await signed(n, '/v1/pairing/join', { code_hash: sha256(code) }, `${ipBase}.7`);
  check((await call('POST', `/v1/pairing/${r.pairing}/approve`, { wrapped: { n: 'AAAAAAAAAAAAAAAA', c: 'BBBB' }, approval: 'AAAA' }, b))[1].error === 'not_approver', 'only the approver approves');
  await call('POST', `/v1/pairing/${r.pairing}/cancel`, null, a);
  const [, s] = await signed(n, `/v1/pairing/${r.pairing}/status`, {});
  check(s.status === 'cancelled', 'cancelled status');
  // The pending device row is gone, so the same device can join a new pairing.
  const code2 = 'YYYY' + randomInt(100000, 999999);
  const [, r2] = await call('POST', '/v1/pairing', { code_hash: sha256(code2) }, a);
  const [jst] = await signed(n, '/v1/pairing/join', { code_hash: sha256(code2) }, `${ipBase}.7`);
  check(jst === 200, 'cancel removes pending device');
  const [, s2] = await signed(n, `/v1/pairing/${r2.pairing}/status`, {}, IP, now + 600001);
  check(s2.status === 'expired', 'pairing expires after 10 minutes');
  check((await call('POST', `/v1/pairing/${r2.pairing}/approve`, { wrapped: { n: 'AAAAAAAAAAAAAAAA', c: 'BBBB' }, approval: 'AAAA' }, a, IP, now + 600001))[1].error === 'not_joinable', 'expired pairing cannot be approved');
  check((await call('GET', `/v1/pairing/${hex(16)}`, null, a))[1].error === 'no_pairing', 'unknown pairing');
}

// rename
check((await call('PUT', '/v1/devices/self', { name: 'bmV3bmFtZQ' }, b))[0] === 200, 'rename');
check((await call('PUT', '/v1/devices/self', { name: 'a'.repeat(2001) }, b))[1].error === 'bad_field', 'rename too long');

// ---- operator purge: empties the group's mailbox, keeps the pairing, asks for a fresh full copy
{
  await call('POST', '/v1/packets', packet(a, group, { epoch: 2 }), a);
  let [, before] = await call('GET', '/v1/devices', null, a);
  const aBefore = before.devices.find((d) => d.id === a.id);
  check((await admin('/v1/admin/purge', { group_prefix: group.slice(0, 8) }, 'wrong'))[0] === 403, 'purge needs the cron key');
  check((await admin('/v1/admin/purge', { group_prefix: 'zz' }))[1].error === 'bad_field', 'purge prefix checked');
  let [st, r] = await admin('/v1/admin/purge', { group_prefix: group.slice(0, 8), resync: 'joined' });
  check(st === 200 && r.group === group && r.packets_deleted === 1, 'purge ' + JSON.stringify(r));
  const pb = r.devices.find((d) => d.id === b.id);
  check(pb && pb.joined === '1' && pb.needs_resync === '1' && typeof pb.resync_since === 'string', 'purge device rows as PHP gives them ' + JSON.stringify(pb));
  [st, r] = await call('GET', '/v1/packets', null, b);
  check(r.packets.length === 0, 'purge empties packets');
  [, r] = await call('GET', '/v1/devices', null, a);
  check(r.devices.length === before.devices.length, 'purge keeps devices');
  const rows = Object.fromEntries(r.devices.map((d) => [d.id, d]));
  check(rows[b.id].needs_resync === true && typeof rows[b.id].resync_since === 'number', 'joined device waits for a full copy');
  check(rows[a.id].needs_resync === aBefore.needs_resync && rows[a.id].resync_since === aBefore.resync_since, 'creator untouched');
}

// ---- backup delete, then fetch says no backup
check((await call('DELETE', '/v1/backup', null, a))[0] === 200, 'backup delete');
check((await call('POST', '/v1/backup/fetch', { group, token: 'x' }, null, `${ipBase}.12`))[1].error === 'no_backup', 'backup gone');

console.log(`${fails === 0 ? 'OK' : 'FAILED'}: ${checks} checks, ${fails} failed (${BASE})`);
process.exit(fails === 0 ? 0 : 1);
