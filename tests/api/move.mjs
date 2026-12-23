// Shared HTTP tests for moving a sync group between two servers and for device key rotation (PROTOCOL.md §11).
//   MMCC_OLD_URL=http://127.0.0.1:8081 MMCC_NEW_URL=http://127.0.0.1:8082 node tests/api/move.mjs
// Both servers must run in test mode, with a move key and their own address as public_url (PHP config
// 'move_key' / 'public_url', Workers MOVE_KEY / PUBLIC_URL); run-move.sh starts them. Any pair works:
// PHP to PHP, Workers to Workers, PHP to Workers, Workers to PHP. Uses random ids, IPs and a clock of its own.
import { createHash, createHmac, createPublicKey, generateKeyPairSync, randomBytes, randomInt, sign, verify } from 'node:crypto';

const OLD = (process.env.MMCC_OLD_URL || 'http://127.0.0.1:8081').replace(/\/+$/, '');
const NEW = (process.env.MMCC_NEW_URL || 'http://127.0.0.1:8082').replace(/\/+$/, '');
const CRON = process.env.MMCC_CRON_KEY || 'cronsecret';
const DAY = 86400000;
const MIN = 60000;

let fails = 0;
let checks = 0;
/** Checks that an answer [status, json] carries the expected error code. */
function err(ans, code, what) {
  check(ans[1]?.error === code, what + ' (want ' + code + ', got ' + ans[0] + ' ' + JSON.stringify(ans[1]).slice(0, 200) + ')');
}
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
const j = (x) => JSON.stringify(x);

class Dev {
  constructor() {
    const mk = () => generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.sign = mk();
    this.dh = mk();
    this.signPub = b64u(this.sign.publicKey.export({ type: 'spki', format: 'der' }));
    this.dhPub = b64u(this.dh.publicKey.export({ type: 'spki', format: 'der' }));
    this.id = sha256(this.sign.publicKey.export({ type: 'spki', format: 'der' })).slice(0, 32);
    this.token = null;
  }
  sig(msg) {
    return b64u(sign('sha256', Buffer.from(msg), this.sign.privateKey));
  }
  devJson() {
    return { id: this.id, sign_pub: this.signPub, dh_pub: this.dhPub };
  }
}

let now = Date.now() + randomInt(1, 1000000);
const ipBase = `10.${randomInt(0, 256)}.${randomInt(0, 256)}`;
let ipN = 1;
const freshIp = () => `${ipBase}.${(ipN++ % 250) + 1}`;
const IP = freshIp();

async function cron(base, at) {
  const [st, r] = await call(base, 'POST', '/v1/cron', null, null, at, IP, { 'X-Cron-Key': CRON });
  check(st === 200, 'cron ' + JSON.stringify(r));
  return r;
}

async function call(base, m, path, body = null, auth = null, at = now, ip = IP, extra = {}) {
  const headers = { 'X-MMCC-Test-Now': String(at), 'X-MMCC-Test-IP': ip, ...extra };
  if (auth && auth.token) headers.Authorization = 'Bearer ' + auth.token;
  const init = { method: m, headers };
  if (m !== 'GET') {
    init.body = typeof body === 'string' ? body : j(body ?? {});
    headers['Content-Type'] = path === '/v1/packets' ? 'application/octet-stream' : 'application/json';
  }
  const res = await fetch(base + path, init);
  const text = await res.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = { not_json: text.slice(0, 300) };
  }
  return [res.status, json];
}

async function signed(base, d, path, payload, at = now, ip = IP) {
  payload.device = { ...d.devJson(), ...(payload.device || {}) };
  payload.ts = at;
  const p = j(payload);
  return call(base, 'POST', path, { p, s: d.sig('mmcc v1 req\n' + path + '\n' + p) }, null, at, ip);
}

async function login(base, d, at = now) {
  const [st, c] = await call(base, 'POST', '/v1/auth/challenge', { device: d.id }, null, at);
  if (st !== 200) return [st, c];
  const [st2, t] = await call(base, 'POST', '/v1/auth/token', { device: d.id, challenge: c.challenge, sig: d.sig('mmcc v1 auth\n' + c.challenge + '\n' + d.id) }, null, at);
  if (st2 === 200) d.token = t.token;
  return [st2, t];
}

const seqs = {};
function packet(d, group, { to = null, epoch = 1 } = {}) {
  const seq = (seqs[d.id] = (seqs[d.id] || 0) + 1);
  const h = j({ v: 1, kind: 'changes', group, epoch, sender: d.id, seq, id: hex(16), to, created: now });
  const n = b64u(randomBytes(12));
  const c = b64u(randomBytes(64));
  return j({ h, n, c, s: d.sig(`mmcc v1 packet\n${h}\n${n}\n${c}`) });
}

async function newGroup(base, a) {
  const group = hex(16);
  const kdf = { alg: 'pbkdf2-sha256', iter: 600000, salt: b64u(randomBytes(16)) };
  const [st, r] = await signed(base, a, '/v1/groups', { group, kdf, device: { name: 'QUJD' } });
  check(st === 200, 'create group ' + j(r));
  check((await login(base, a))[0] === 200, 'creator logs in');
  return { group, kdf, a, devs: [a] };
}

async function pair(base, g, approver, nw, viewOnly = false) {
  const code = 'MOVE' + randomInt(100000, 999999);
  const [st, r] = await call(base, 'POST', '/v1/pairing', { code_hash: sha256(code), view_only: viewOnly }, approver);
  check(st === 200, 'pairing start ' + j(r));
  const [jst, jr] = await signed(base, nw, '/v1/pairing/join', { code_hash: sha256(code) }, now, freshIp());
  check(jst === 200, 'join ' + j(jr));
  const approval = approver.sig(`mmcc v1 approve\n${g.group}\n${nw.id}\n${viewOnly ? '1' : '0'}`);
  const [ast, ar] = await call(base, 'POST', `/v1/pairing/${r.pairing}/approve`, { wrapped: { n: 'AAAAAAAAAAAAAAAA', c: 'BBBB' }, approval }, approver);
  check(ast === 200, 'approve ' + j(ar));
  check((await login(base, nw))[0] === 200, 'paired device logs in');
  g.devs.push(nw);
}

const info = {};
for (const base of [OLD, NEW]) {
  const [st, r] = await call(base, 'GET', '/v1/server');
  check(st === 200 && r.move === true && r.device_kind === true && r.url === base && typeof r.sign_pub === 'string' && r.version === '1.0.0', 'server info ' + base + ' ' + j(r));
  info[base] = r;
}

/** GK and PK stand-ins: the servers only store the proofs; devices check them (§11.6). */
const GK = randomBytes(32);
const PK = randomBytes(32);
const proof = (key, h) => b64u(createHmac('sha256', key).update(h).digest());

/** Builds the order from the old server's own lists, as the app does (§11.6 step 3). */
async function makeOrder(g, by, { at = now, from = OLD, to = NEW, edit = null } = {}) {
  const [, list] = await call(from, 'GET', '/v1/devices', null, by, at);
  const [, self] = await call(from, 'GET', '/v1/groups/self', null, by, at);
  const devices = list.devices.filter((d) => ['approved', 'revoked', 'rotated'].includes(d.status)).map((d) => ({
    id: d.id, sign_pub: d.sign_pub, dh_pub: d.dh_pub, name: d.name, status: d.status, view_only: d.view_only,
    approved_by: d.approved_by, approval: d.approval, replaced_by: d.replaced_by ?? null, created: d.created,
  }));
  const order = {
    v: 1, type: 'move', group: g.group, epoch: self.epoch, kdf: self.kdf,
    from: { url: from, sign_pub: info[from].sign_pub }, to: { url: to, sign_pub: info[to].sign_pub },
    devices, by: by.id, created: at, expires: at + 15 * MIN, nonce: b64u(randomBytes(16)),
  };
  if (edit) edit(order);
  return wire(order, by);
}

function wire(order, by) {
  const o = j(order);
  const h = sha256(o);
  return { h, order, w: { o, s: by.sig('mmcc v1 move-order\n' + o), gkp: proof(GK, h), pwp2: proof(PK, h) } };
}

function receiptOk(rec, base, h, phase) {
  if (!rec || typeof rec.r !== 'string') return false;
  const key = createPublicKey({ key: Buffer.from(info[base].sign_pub, 'base64url'), format: 'der', type: 'spki' });
  if (!verify('sha256', Buffer.from('mmcc v1 move-receipt\n' + rec.r), key, Buffer.from(rec.s, 'base64url'))) return false;
  const f = JSON.parse(rec.r);
  return f.v === 1 && f.order === h && f.server === base && f.phase === phase;
}

// ---- key rotation on one server (§11.5)
{
  const g = await newGroup(OLD, new Dev());
  const b = new Dev();
  const v = new Dev();
  await pair(OLD, g, g.a, b);
  await pair(OLD, g, g.a, v, true);
  check((await call(OLD, 'POST', '/v1/packets', packet(g.a, g.group), g.a))[0] === 200, 'packet before rotation');
  const created = now;
  const rq = { created, s: g.a.sig(`mmcc v1 rotate-request\n${g.group}\n${b.id}\n${created}`) };
  err(await call(OLD, 'POST', `/v1/devices/${b.id}/rotate-request`, rq, v), 'view_only', 'view-only cannot ask for a rotation');
  err(await call(OLD, 'POST', `/v1/devices/${b.id}/rotate-request`, { created, s: g.a.sig('x') }, g.a), 'bad_signature', 'rotate request must be signed');
  err(await call(OLD, 'POST', `/v1/devices/${b.id}/rotate-request`, { ...rq, created: now - 8 * DAY }, g.a), 'stale_request', 'rotate request older than 7 days');
  check((await call(OLD, 'POST', `/v1/devices/${b.id}/rotate-request`, rq, g.a))[0] === 200, 'rotate request');
  const [lst, lt] = await login(OLD, b);
  check(lst === 200 && lt.rotate?.by === g.a.id && lt.rotate?.created === created && lt.rotate?.s === rq.s, 'token answer carries the rotate request ' + j(lt));
  const [, dl] = await call(OLD, 'GET', '/v1/devices', null, b);
  check(dl.devices.find((d) => d.id === b.id)?.rotate?.by === g.a.id, 'own device row carries the rotate request');
  check(dl.devices.find((d) => d.id === g.a.id)?.rotate === undefined, 'other rows do not');

  const b2 = new Dev();
  const rot = (nk, vo = '0', extra = {}) => ({
    sign_pub: nk.signPub, dh_pub: nk.dhPub, name: 'QUJD',
    approval: b.sig(`mmcc v1 approve\n${g.group}\n${nk.id}\n${vo}`),
    proof: nk.sig(`mmcc v1 rotate\n${g.group}\n${b.id}\n${nk.id}`), ...extra,
  });
  err(await call(OLD, 'POST', '/v1/devices/rotate', rot(b2, '1'), b), 'bad_approval', 'rotation keeps the view-only flag');
  err(await call(OLD, 'POST', '/v1/devices/rotate', rot(b2, '0', { proof: b.sig('x') }), b), 'bad_signature', 'rotation needs a proof from the new key');
  err(await call(OLD, 'POST', '/v1/devices/rotate', { ...rot(b2), sign_pub: v.signPub, proof: v.sig(`mmcc v1 rotate\n${g.group}\n${b.id}\n${v.id}`), approval: b.sig(`mmcc v1 approve\n${g.group}\n${v.id}\n0`) }, b), 'device_exists', 'rotation to a taken id');
  const [rst, rr] = await call(OLD, 'POST', '/v1/devices/rotate', rot(b2), b);
  check(rst === 200 && rr.device === b2.id, 'rotate ' + j(rr));
  check((await call(OLD, 'GET', '/v1/devices', null, b))[0] === 401, 'old key token is gone');
  check((await login(OLD, b))[0] === 403, 'old key cannot log in');
  const [l2] = await login(OLD, b2);
  check(l2 === 200, 'new key logs in');
  const [, dl2] = await call(OLD, 'GET', '/v1/devices', null, b2);
  const ob = dl2.devices.find((d) => d.id === b.id);
  const nb = dl2.devices.find((d) => d.id === b2.id);
  check(ob?.status === 'rotated' && ob?.replaced_by === b2.id && ob?.rotate === undefined, 'old row rotated ' + j(ob));
  check(nb?.status === 'approved' && nb?.approved_by === b.id && nb?.view_only === false && nb?.rotate === undefined, 'new row approved by its predecessor ' + j(nb));
  err(await call(OLD, 'POST', `/v1/devices/${b.id}/revoke`, null, g.a), 'not_revocable', 'a rotated row cannot be revoked (its successor\'s approval chain needs it)');
  const [, pk] = await call(OLD, 'GET', '/v1/packets', null, b2);
  check(pk.packets?.length === 1, 'undelivered packets move to the new key');
}

/** A group on OLD with: creator a, writer b, view-only c, revoked d, a packet c hasn't fetched, a backup. */
async function fullGroup() {
  const g = await newGroup(OLD, new Dev());
  const [b, c, d] = [new Dev(), new Dev(), new Dev()];
  await pair(OLD, g, g.a, b);
  await pair(OLD, g, g.a, c, true);
  await pair(OLD, g, b, d);
  check((await call(OLD, 'POST', `/v1/devices/${d.id}/revoke`, {}, g.a))[0] === 200, 'revoke d');
  g.b = b;
  g.c = c;
  g.d = d;
  const [, up] = await call(OLD, 'POST', '/v1/packets', packet(g.a, g.group), g.a);
  check(up.recipients === 2, 'packet to b and c ' + j(up));
  const [, pk] = await call(OLD, 'GET', '/v1/packets', null, b);
  await call(OLD, 'POST', '/v1/packets/ack', { pids: pk.packets.map((p) => p.pid) }, b);
  g.backupToken = b64u(randomBytes(24));
  g.backupBlob = b64u(randomBytes(120));
  check((await call(OLD, 'PUT', '/v1/backup', { token_hash: sha256(g.backupToken), blob: g.backupBlob }, g.a))[0] === 200, 'backup put');
  return g;
}

// ---- a whole move
{
  const g = await fullGroup();
  const m = await makeOrder(g, g.a);
  check(m.order.devices.length === 4, 'order lists 4 devices ' + m.order.devices.length);

  // new server checks
  const bad = async (edit, by = g.a, signer = by) => {
    const order = { ...structuredClone(m.order), nonce: b64u(randomBytes(16)) };
    edit(order);
    const o = j(order);
    return call(NEW, 'POST', '/v1/move/prepare-in', { o, s: signer.sig('mmcc v1 move-order\n' + o), gkp: 'AA', pwp2: 'AA' }, null, now, freshIp());
  };
  err(await bad((o) => (o.to = { ...o.to, url: 'https://elsewhere.example' })), 'wrong_server', 'prepare-in: to must be this server');
  err(await bad((o) => (o.to = { ...o.to, sign_pub: info[OLD].sign_pub })), 'wrong_server', 'prepare-in: to key must be this server');
  err(await bad((o) => (o.expires = o.created + 16 * MIN)), 'bad_order', 'prepare-in: window at most 15 minutes');
  err(await bad((o) => (o.created = o.expires = now - 1), g.a), 'bad_order', 'prepare-in: expires after created');
  err(await bad((o) => { o.created = now - 20 * MIN; o.expires = now - 6 * MIN; }), 'move_expired', 'prepare-in: expired order');
  err(await bad(() => {}, g.a, g.b), 'bad_signature', 'prepare-in: signed by by');
  err(await bad((o) => (o.by = g.c.id), g.c), 'not_writer', 'prepare-in: view-only cannot order a move');
  err(await bad((o) => (o.devices = o.devices.map((d) => (d.id === g.c.id ? { ...d, view_only: false } : d)))), 'bad_chain', 'prepare-in: approval chain checked (view-only raised)');
  const rogue = new Dev();
  err(await bad((o) => o.devices.push({ ...rogue.devJson(), name: null, status: 'approved', view_only: false, approved_by: g.a.id, approval: rogue.sig('x'), replaced_by: null, created: now })), 'bad_chain', 'prepare-in: rogue device refused');
  err(await bad((o) => o.devices.push({ ...rogue.devJson(), name: null, status: 'approved', view_only: false, approved_by: null, approval: null, replaced_by: null, created: now })), 'bad_chain', 'prepare-in: second creator refused');
  err(await bad((o) => (o.devices = o.devices.map((d) => (d.id === g.b.id ? { ...d, id: hex(16) } : d)))), 'bad_chain', 'prepare-in: id must match key');

  err(await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: { r: '{}', s: 'AA' } }, g.a), 'no_move', 'commit before prepare');

  const [pst, pin] = await call(NEW, 'POST', '/v1/move/prepare-in', m.w, null, now, freshIp());
  check(pst === 200 && receiptOk(pin.receipt, NEW, m.h, 'prepared-in'), 'prepare-in ' + j(pin));
  const [, pin2] = await call(NEW, 'POST', '/v1/move/prepare-in', m.w, null, now, freshIp());
  check(pin2.receipt?.r === pin.receipt.r, 'prepare-in repeat gives the same receipt');
  check((await login(NEW, g.a))[0] === 403, 'importing group: no sign-in on the new server');
  check((await call(NEW, 'POST', '/v1/move/activate-in', { order: m.h, peer: pin.receipt })) [1].error === 'bad_receipt', 'activate-in needs old\'s committed-out');

  // old server checks
  err(await call(OLD, 'POST', '/v1/move/prepare-out', m.w, g.b), 'wrong_sender', 'prepare-out: by must be the caller');
  err(await call(OLD, 'POST', '/v1/move/prepare-out', m.w, g.c), 'view_only', 'prepare-out: writer only');
  const short = await makeOrder(g, g.a, { edit: (o) => (o.devices = o.devices.filter((d) => d.id !== g.d.id)) });
  err(await call(OLD, 'POST', '/v1/move/prepare-out', short.w, g.a), 'order_mismatch', 'prepare-out: device list must match');
  const epo = await makeOrder(g, g.a, { edit: (o) => (o.epoch = 2) });
  err(await call(OLD, 'POST', '/v1/move/prepare-out', epo.w, g.a), 'order_mismatch', 'prepare-out: epoch must match');
  const swap = await makeOrder(g, g.a, { edit: (o) => ([o.from, o.to] = [o.to, o.from]) });
  err(await call(OLD, 'POST', '/v1/move/prepare-out', swap.w, g.a), 'wrong_server', 'prepare-out: from must be this server');

  // a reported kind stays on the old server: the order carries none (devices report again on the new one)
  check((await call(OLD, 'PUT', '/v1/devices/self/kind', { kind: 'desktop', holds_all: true }, g.a))[0] === 200, 'kind on the old server');

  // a pending pairing is cancelled by the freeze
  const pend = new Dev();
  const code = 'PEND' + randomInt(100000, 999999);
  await call(OLD, 'POST', '/v1/pairing', { code_hash: sha256(code) }, g.a);
  await signed(OLD, pend, '/v1/pairing/join', { code_hash: sha256(code) }, now, freshIp());

  const [ost, pout] = await call(OLD, 'POST', '/v1/move/prepare-out', m.w, g.a);
  check(ost === 200 && receiptOk(pout.receipt, OLD, m.h, 'prepared-out'), 'prepare-out ' + j(pout));
  check((await call(OLD, 'POST', '/v1/move/prepare-out', m.w, g.a))[1].receipt?.r === pout.receipt.r, 'prepare-out repeat gives the same receipt');
  const other = await makeOrder(g, g.a);
  const [mst, mip] = await call(OLD, 'POST', '/v1/move/prepare-out', other.w, g.a);
  check(mst === 409 && (mip.error === 'move_in_progress' || mip.error === 'order_mismatch'), 'second move while one is in flight ' + j(mip));
  check((await signed(OLD, pend, '/v1/pairing/join', { code_hash: sha256(code) }, now, freshIp()))[0] === 404, 'freeze cancelled open pairings');
  const [, dpend] = await call(OLD, 'GET', '/v1/devices', null, g.a);
  check(!dpend.devices.some((d) => d.id === pend.id), 'pending device removed');

  // the freeze
  const [ust, ur] = await call(OLD, 'POST', '/v1/packets', packet(g.a, g.group), g.a);
  check(ust === 409 && ur.error === 'group_moving', 'upload refused while moving ' + j(ur));
  err(await call(OLD, 'POST', '/v1/pairing', { code_hash: sha256('X' + hex(4)) }, g.a), 'group_moving', 'pairing refused while moving');
  err(await call(OLD, 'POST', '/v1/groups/epoch', { epoch: 2 }, g.a), 'group_moving', 'epoch change refused while moving');
  err(await call(OLD, 'POST', `/v1/devices/${g.b.id}/revoke`, {}, g.a), 'group_moving', 'revoke refused while moving');
  err(await call(OLD, 'PUT', '/v1/backup', { token_hash: sha256('x'), blob: b64u(randomBytes(100)) }, g.a), 'group_moving', 'backup refused while moving');
  err(await call(OLD, 'POST', `/v1/devices/${g.b.id}/rotate-request`, { created: now, s: g.a.sig(`mmcc v1 rotate-request\n${g.group}\n${g.b.id}\n${now}`) }, g.a), 'group_moving', 'rotate request refused while moving');
  const [fst, fr] = await call(OLD, 'GET', '/v1/packets', null, g.b);
  check(fst === 200 && Array.isArray(fr.packets), 'fetch still works while moving');

  // commit
  err(await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pout.receipt }, g.a), 'bad_receipt', 'commit-out needs new\'s prepared-in, not its own receipt');
  err(await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: { ...pin.receipt, r: pin.receipt.r.replace('prepared-in', 'prepared-on') } }, g.a), 'bad_receipt', 'commit-out: tampered receipt');
  err(await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pin.receipt }, g.c), 'view_only', 'commit-out: writer only');
  const [cst, cout] = await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pin.receipt }, g.a);
  check(cst === 200 && receiptOk(cout.receipt, OLD, m.h, 'committed-out'), 'commit-out ' + j(cout));
  const cf = JSON.parse(cout.receipt.r);
  check(j(cf.resync) === j([g.c.id]), 'resync lists the device with undelivered packets ' + j(cf.resync));
  check(cf.backup?.token_hash === sha256(g.backupToken) && cf.backup?.blob === g.backupBlob, 'committed-out carries the backup');
  check((await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pin.receipt }, null))[1].receipt?.r === cout.receipt.r, 'commit-out repeat without a token gives the stored receipt');
  check((await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pout.receipt }, null))[0] === 400, 'commit-out repeat needs new\'s receipt');

  // old server after the commit
  check((await call(OLD, 'GET', '/v1/devices', null, g.a))[0] === 401, 'old tokens are gone');
  const [chs, ch] = await call(OLD, 'POST', '/v1/auth/challenge', { device: g.b.id });
  check(chs === 410 && ch.error === 'group_moved', 'challenge answers 410 group_moved ' + j(ch));
  check((await call(OLD, 'POST', '/v1/auth/challenge', { device: g.d.id }))[0] === 410, 'also for a revoked device in the order');
  err(await call(OLD, 'POST', '/v1/backup/fetch', { group: g.group, token: g.backupToken }, null, now, freshIp()), 'no_backup', 'old backup deleted');
  const [lks, lk] = await signed(OLD, g.c, '/v1/move/lookup', { group: g.group }, now, freshIp());
  check(lks === 200 && lk.o === m.w.o && lk.s === m.w.s && lk.gkp === m.w.gkp && lk.pwp2 === m.w.pwp2 && !('pwp' in lk) && lk.committed?.r === cout.receipt.r, 'lookup by a device in the order ' + j(lk).slice(0, 200));
  err(await signed(OLD, new Dev(), '/v1/move/lookup', { group: g.group }, now, freshIp()), 'no_move', 'lookup by a stranger');
  err(await signed(OLD, g.c, '/v1/move/lookup', { group: g.group, device: { sign_pub: g.b.signPub, id: g.b.id } }, now, freshIp()), 'bad_signature', 'lookup must be signed by that device');
  check((await call(OLD, 'POST', '/v1/move/abort-out', { order: m.h }, g.a))[0] === 401, 'abort after commit: no token any more');

  // activate
  const forged = { r: cout.receipt.r, s: g.a.sig('mmcc v1 move-receipt\n' + cout.receipt.r) };
  err(await call(NEW, 'POST', '/v1/move/activate-in', { order: m.h, peer: forged }), 'bad_receipt', 'activate-in: receipt must be signed by the old server');
  const [ast, act] = await call(NEW, 'POST', '/v1/move/activate-in', { order: m.h, peer: cout.receipt }, null, now + 20 * MIN);
  check(ast === 200 && receiptOk(act.receipt, NEW, m.h, 'activated-in'), 'activate-in (after the window: no expiry check) ' + j(act));
  check((await call(NEW, 'POST', '/v1/move/activate-in', { order: m.h, peer: cout.receipt }))[1].receipt?.r === act.receipt.r, 'activate-in repeat');
  err(await call(NEW, 'POST', '/v1/move/abandon-in', { order: m.h, s: g.a.sig('mmcc v1 move-abandon\n' + m.h) }), 'move_activated', 'an active move cannot be abandoned');

  // new server is live
  for (const d of [g.a, g.b, g.c]) check((await login(NEW, d))[0] === 200, 'device signs in on the new server with its old key');
  check((await login(NEW, g.d))[0] === 403, 'revoked device stays revoked');
  const [, nl] = await call(NEW, 'GET', '/v1/devices', null, g.a);
  const pick = (x) => ({ id: x.id, sign_pub: x.sign_pub, dh_pub: x.dh_pub, name: x.name, status: x.status, view_only: x.view_only, approved_by: x.approved_by, approval: x.approval, replaced_by: x.replaced_by ?? null, created: x.created });
  check(j(nl.devices.map(pick).sort((x, y) => x.id.localeCompare(y.id))) === j([...m.order.devices].sort((x, y) => x.id.localeCompare(y.id))), 'new server lists exactly the order\'s devices');
  check(nl.devices.find((d) => d.id === g.c.id)?.needs_resync === true && nl.devices.find((d) => d.id === g.b.id)?.needs_resync === false, 'resync flag only for the listed device');
  check(nl.devices.every((d) => d.kind === null && d.holds_all === null), 'a move carries no device kind ' + j(nl.devices.map((d) => [d.kind, d.holds_all])));
  const [, gs] = await call(NEW, 'GET', '/v1/groups/self', null, g.a);
  check(gs.group === g.group && gs.epoch === 1 && j(gs.kdf) === j(g.kdf), 'same group id, epoch and kdf');
  const [bst, bk] = await call(NEW, 'POST', '/v1/backup/fetch', { group: g.group, token: g.backupToken }, null, now, freshIp());
  check(bst === 200 && bk.blob === g.backupBlob, 'backup moved to the new server ' + j(bk));
  check((await call(NEW, 'POST', '/v1/packets', packet(g.a, g.group), g.a))[1].recipients === 2, 'uploads work on the new server');
  const [, pc] = await call(NEW, 'GET', '/v1/packets', null, g.c);
  check(pc.packets?.length === 1 && pc.resync === true, 'c gets the new packet and the resync flag');

  // after 180 days the old server forgets the move
  const cr = await cron(OLD, now + 181 * DAY);
  check(cr.moves_deleted >= 1, 'cron counts deleted moves ' + j(cr));
  const [, xx] = await call(OLD, 'POST', '/v1/auth/challenge', { device: g.b.id }, null, now + 181 * DAY);
  check(xx.error === 'not_approved', 'move record gone after 180 days ' + j(xx));
}

// ---- the freeze runs out after 15 minutes; abort; abandon
{
  const g = await newGroup(OLD, new Dev());
  const m = await makeOrder(g, g.a);
  const [, pin] = await call(NEW, 'POST', '/v1/move/prepare-in', m.w, null, now, freshIp());
  check(receiptOk(pin.receipt, NEW, m.h, 'prepared-in'), 'prepare-in (expiry case)');
  check((await call(OLD, 'POST', '/v1/move/prepare-out', m.w, g.a))[0] === 200, 'prepare-out (expiry case)');
  err(await call(OLD, 'POST', '/v1/packets', packet(g.a, g.group), g.a, now + 14 * MIN), 'group_moving', 'still frozen at 14 minutes');
  const later = now + 15 * MIN + 1000;
  check((await call(OLD, 'POST', '/v1/packets', packet(g.a, g.group), g.a, later))[0] === 200, 'the freeze ends on time without cron');
  err(await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pin.receipt }, g.a, later), 'move_expired', 'commit after expiry refused');
  err(await call(NEW, 'POST', '/v1/move/abandon-in', { order: m.h, s: new Dev().sig('mmcc v1 move-abandon\n' + m.h) }), 'bad_signature', 'abandon-in needs a writer in the order');
  const [abs, ab] = await call(NEW, 'POST', '/v1/move/abandon-in', { order: m.h, s: g.a.sig('mmcc v1 move-abandon\n' + m.h) });
  check(abs === 200 && receiptOk(ab.receipt, NEW, m.h, 'abandoned-in'), 'abandon-in ' + j(ab));
  check((await call(NEW, 'POST', '/v1/move/activate-in', { order: m.h, peer: pin.receipt }))[0] >= 400, 'abandoned move cannot activate');

  // abort-out
  const m2 = await makeOrder(g, g.a, { at: later });
  check((await call(NEW, 'POST', '/v1/move/prepare-in', m2.w, null, later, freshIp()))[0] === 200, 'prepare-in again after an abandoned attempt');
  check((await call(OLD, 'POST', '/v1/move/prepare-out', m2.w, g.a, later))[0] === 200, 'prepare-out again');
  check((await call(OLD, 'POST', '/v1/move/abort-out', { order: m2.h }, g.a, later))[0] === 200, 'abort-out');
  check((await call(OLD, 'POST', '/v1/packets', packet(g.a, g.group), g.a, later))[0] === 200, 'uploads work after abort');
  check((await call(NEW, 'POST', '/v1/move/abandon-in', { order: m2.h, s: g.a.sig('mmcc v1 move-abandon\n' + m2.h) }, null, later))[0] === 200, 'abandon after abort');

  // cron abandons an import left behind for 30 days past its expiry
  const m3 = await makeOrder(g, g.a, { at: later });
  check((await call(NEW, 'POST', '/v1/move/prepare-in', m3.w, null, later, freshIp()))[0] === 200, 'prepare-in left behind');
  const cr = await cron(NEW, later + 31 * DAY);
  check(cr.moves_abandoned >= 1, 'cron counts abandoned imports ' + j(cr));
  const [, a3] = await call(NEW, 'POST', '/v1/move/activate-in', { order: m3.h, peer: pin.receipt }, null, later + 31 * DAY);
  check(a3.error === 'bad_receipt' || a3.error === 'move_abandoned', 'cron abandoned it ' + j(a3));
  const [, a3b] = await call(NEW, 'POST', '/v1/move/abandon-in', { order: m3.h, s: g.a.sig('mmcc v1 move-abandon\n' + m3.h) }, null, later + 31 * DAY);
  check(receiptOk(a3b.receipt, NEW, m3.h, 'abandoned-in'), 'abandon repeat after cron gives the stored receipt');
}

// ---- revert: the new server abandons after the old one committed
{
  const g = await newGroup(OLD, new Dev());
  const b = new Dev();
  await pair(OLD, g, g.a, b);
  const m = await makeOrder(g, g.a);
  const [, pin] = await call(NEW, 'POST', '/v1/move/prepare-in', m.w, null, now, freshIp());
  await call(OLD, 'POST', '/v1/move/prepare-out', m.w, g.a);
  const [, cout] = await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pin.receipt }, g.a);
  check(receiptOk(cout.receipt, OLD, m.h, 'committed-out'), 'commit (revert case)');
  const [, ab] = await call(NEW, 'POST', '/v1/move/abandon-in', { order: m.h, s: b.sig('mmcc v1 move-abandon\n' + m.h) });
  check(receiptOk(ab.receipt, NEW, m.h, 'abandoned-in'), 'new server abandons');
  err(await signed(OLD, b, '/v1/move/revert-out', { order: m.h, peer: pin.receipt }, now, freshIp()), 'bad_receipt', 'revert needs abandoned-in');
  err(await signed(OLD, new Dev(), '/v1/move/revert-out', { order: m.h, peer: ab.receipt }, now, freshIp()), 'not_writer', 'revert by a writer in the order only');
  const [rvs, rv] = await signed(OLD, b, '/v1/move/revert-out', { order: m.h, peer: ab.receipt }, now, freshIp());
  check(rvs === 200 && receiptOk(rv.receipt, OLD, m.h, 'reverted-out'), 'revert-out ' + j(rv));
  check((await signed(OLD, b, '/v1/move/revert-out', { order: m.h, peer: ab.receipt }, now, freshIp()))[1].receipt?.r === rv.receipt.r, 'revert repeat');
  check((await login(OLD, g.a))[0] === 200 && (await login(OLD, b))[0] === 200, 'devices sign in on the old server again');
  const [, d] = await call(OLD, 'GET', '/v1/devices', null, g.a);
  check(d.devices.every((x) => x.needs_resync === true), 'every device waits for a full copy after a revert');
  check((await call(OLD, 'POST', '/v1/packets', packet(g.a, g.group), g.a))[1].recipients === 1, 'uploads work after revert');
}

// ---- device ids already on the new server (§11.4): re-key and retry, retired rows, leftover reuse
{
  const g = await newGroup(OLD, new Dev());
  const x = new Dev(); // approved here, and the creator of another group on NEW
  const y = new Dev(); // revoked here, and the creator of another group on NEW
  await pair(OLD, g, g.a, x);
  await pair(OLD, g, g.a, y);
  check((await call(OLD, 'POST', `/v1/devices/${y.id}/revoke`, {}, g.a))[0] === 200, 'revoke y');
  for (const d of [x, y]) {
    const kdf = { alg: 'pbkdf2-sha256', iter: 600000, salt: b64u(randomBytes(16)) };
    check((await signed(NEW, d, '/v1/groups', { group: hex(16), kdf }, now, freshIp()))[0] === 200, 'other group on the new server');
  }
  const m = await makeOrder(g, g.a);
  const [cst, cl] = await call(NEW, 'POST', '/v1/move/prepare-in', m.w, null, now, freshIp());
  check(cst === 409 && cl.error === 'device_exists' && j(cl.clashes) === j([{ id: x.id, reason: 'id_in_use' }]), 'clash on the approved device only ' + j(cl));

  // re-key x on the old server (asked by the initiator), then a new order
  const created = now;
  check((await call(OLD, 'POST', `/v1/devices/${x.id}/rotate-request`, { created, s: g.a.sig(`mmcc v1 rotate-request\n${g.group}\n${x.id}\n${created}`) }, g.a))[0] === 200, 'ask x to rotate');
  const [, xt] = await login(OLD, x);
  check(xt.rotate?.by === g.a.id, 'x sees the request');
  const x2 = new Dev();
  const [rs] = await call(OLD, 'POST', '/v1/devices/rotate', {
    sign_pub: x2.signPub, dh_pub: x2.dhPub, name: null,
    approval: x.sig(`mmcc v1 approve\n${g.group}\n${x2.id}\n0`), proof: x2.sig(`mmcc v1 rotate\n${g.group}\n${x.id}\n${x2.id}`),
  }, x);
  check(rs === 200, 'x rotates');
  err(await call(OLD, 'POST', '/v1/move/prepare-out', m.w, g.a), 'order_mismatch', 'the first order no longer matches the old server');
  const m2 = await makeOrder(g, g.a);
  check(m2.order.devices.some((d) => d.id === x.id && d.status === 'rotated' && d.replaced_by === x2.id), 'new order carries the rotated row');
  const [p2s, p2] = await call(NEW, 'POST', '/v1/move/prepare-in', m2.w, null, now, freshIp());
  check(p2s === 200 && receiptOk(p2.receipt, NEW, m2.h, 'prepared-in'), 'retry succeeds: rotated and revoked clashes become retired rows ' + j(p2));

  // a third order for the same group replaces the importing leftover of the second
  const m3 = await makeOrder(g, g.a);
  const [p3s, p3] = await call(NEW, 'POST', '/v1/move/prepare-in', m3.w, null, now, freshIp());
  check(p3s === 200 && receiptOk(p3.receipt, NEW, m3.h, 'prepared-in'), 'same pairing: an importing leftover is replaced ' + j(p3));
  check((await call(NEW, 'POST', '/v1/move/activate-in', { order: m2.h, peer: p2.receipt }))[1].error !== undefined, 'the replaced attempt is gone');
  const [rab, rabr] = await call(NEW, 'POST', '/v1/move/abandon-in', { order: m2.h, s: g.a.sig('mmcc v1 move-abandon\n' + m2.h) });
  check(rab === 200 && receiptOk(rabr.receipt, NEW, m2.h, 'abandoned-in'), 'the replaced attempt has its abandoned-in receipt (so the old server could revert it) ' + j(rabr));
  check((await call(OLD, 'POST', '/v1/move/prepare-out', m3.w, g.a))[0] === 200, 'prepare-out m3');
  const [, c3] = await call(OLD, 'POST', '/v1/move/commit-out', { order: m3.h, peer: p3.receipt }, g.a);
  const [a3s] = await call(NEW, 'POST', '/v1/move/activate-in', { order: m3.h, peer: c3.receipt });
  check(a3s === 200, 'activate after the retry');
  check((await login(NEW, x2))[0] === 200, 'the re-keyed device signs in on the new server');
  check((await login(NEW, g.a))[0] === 200, 'the initiator signs in on the new server');
  const [, nl] = await call(NEW, 'GET', '/v1/devices', null, g.a);
  check(nl.devices.some((d) => d.id === y.id && d.status === 'revoked') && nl.devices.some((d) => d.id === x.id && d.status === 'rotated'), 'retired rows are listed with the group');
  check(nl.devices.filter((d) => d.status !== 'approved').every((d) => 'kind' in d && d.kind === null && 'holds_all' in d && d.holds_all === null), 'retired rows have no kind');
  const [, other] = await call(NEW, 'GET', '/v1/devices', null, (await login(NEW, y), y));
  check(other.devices?.length === 1 && other.devices[0].status === 'approved', 'y\'s own group on the new server is untouched');
}

// ---- unauthenticated endpoints are rate limited
{
  const ip = freshIp();
  let last = 0;
  for (let i = 0; i < 11; i++) last = (await call(NEW, 'POST', '/v1/move/prepare-in', { o: '{}', s: 'AA', gkp: 'AA', pwp2: 'AA' }, null, now, ip))[0];
  check(last === 429, 'prepare-in rate limited per IP');
}

console.log(fails === 0 ? `OK: ${checks} checks, 0 failed (${OLD} -> ${NEW})` : `FAILED: ${fails} of ${checks} checks (${OLD} -> ${NEW})`);
process.exit(fails === 0 ? 0 : 1);
