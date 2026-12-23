// Shared HTTP tests for moves made by newer apps (PROTOCOL.md §11.2): orders that list each device's dh_sig (§6) and
// carry the move proof pwp2. The first proof pwp is removed: an order that carries it is refused. move.mjs is the
// general move test (orders without dh_sig fields).
//   MMCC_OLD_URL=http://127.0.0.1:8081 MMCC_NEW_URL=http://127.0.0.1:8082 node tests/api/move-held.mjs
// Same servers as move.mjs; run-move.sh runs both for every pair.
import { createHash, createHmac, hkdfSync, createPublicKey, generateKeyPairSync, randomBytes, randomInt, sign, verify } from 'node:crypto';
import { dhSig, pwp1, pwp2, vectorSelfCheck } from './held-lib.mjs';

const OLD = (process.env.MMCC_OLD_URL || 'http://127.0.0.1:8081').replace(/\/+$/, '');
const NEW = (process.env.MMCC_NEW_URL || 'http://127.0.0.1:8082').replace(/\/+$/, '');
const MIN = 60000;

let fails = 0;
let checks = 0;
function check(ok, what) {
  checks++;
  if (!ok) {
    fails++;
    console.log('FAIL: ' + what);
  }
}
function err(ans, code, what) {
  check(ans[1]?.error === code, what + ' (want ' + code + ', got ' + ans[0] + ' ' + JSON.stringify(ans[1]).slice(0, 200) + ')');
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

const now = Date.now() + randomInt(1, 1000000);
const ipBase = `10.${randomInt(0, 256)}.${randomInt(0, 256)}`;
let ipN = 1;
const freshIp = () => `${ipBase}.${(ipN++ % 250) + 1}`;
const IP = freshIp();

async function call(base, m, path, body = null, auth = null, at = now, ip = IP) {
  const headers = { 'X-MMCC-Test-Now': String(at), 'X-MMCC-Test-IP': ip };
  if (auth && auth.token) headers.Authorization = 'Bearer ' + auth.token;
  const init = { method: m, headers };
  if (m !== 'GET') {
    init.body = typeof body === 'string' ? body : j(body ?? {});
    headers['Content-Type'] = 'application/json';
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

async function signed(base, d, path, payload, at = now, ip = freshIp()) {
  payload.device = { ...d.devJson(), ...(payload.device || {}) };
  payload.ts = at;
  const p = j(payload);
  return call(base, 'POST', path, { p, s: d.sig('mmcc v1 req\n' + path + '\n' + p) }, null, at, ip);
}

async function login(base, d) {
  const [st, c] = await call(base, 'POST', '/v1/auth/challenge', { device: d.id });
  if (st !== 200) return [st, c];
  const [st2, t] = await call(base, 'POST', '/v1/auth/token', { device: d.id, challenge: c.challenge, sig: d.sig('mmcc v1 auth\n' + c.challenge + '\n' + d.id) });
  if (st2 === 200) d.token = t.token;
  return [st2, t];
}

/** A group on `base` whose creator signs its dh_sig at creation (a newer app). */
async function newGroup(base, a, { withSig = true } = {}) {
  const group = hex(16);
  const kdf = { alg: 'pbkdf2-sha256', iter: 600000, salt: b64u(randomBytes(16)) };
  const device = { name: 'QUJD', ...(withSig ? { dh_sig: dhSig(a, group) } : {}) };
  const [st, r] = await signed(base, a, '/v1/groups', { group, kdf, device });
  check(st === 200, 'create group ' + j(r));
  check((await login(base, a))[0] === 200, 'creator logs in');
  return { group, kdf, a };
}

async function pair(base, g, approver, nw, { viewOnly = false, withSig = true } = {}) {
  const code = 'HMOV' + randomInt(100000, 999999);
  const [, r] = await call(base, 'POST', '/v1/pairing', { code_hash: sha256(code), view_only: viewOnly }, approver);
  const device = withSig ? { dh_sig: dhSig(nw, g.group) } : {};
  const [jst, jr] = await signed(base, nw, '/v1/pairing/join', { code_hash: sha256(code), device });
  check(jst === 200, 'join ' + j(jr));
  const approval = approver.sig(`mmcc v1 approve\n${g.group}\n${nw.id}\n${viewOnly ? '1' : '0'}`);
  check((await call(base, 'POST', `/v1/pairing/${r.pairing}/approve`, { wrapped: { n: 'AAAAAAAAAAAAAAAA', c: 'BBBB' }, approval }, approver))[0] === 200, 'approve');
  check((await login(base, nw))[0] === 200, 'paired device logs in');
}

const info = {};
for (const base of [OLD, NEW]) {
  const [st, r] = await call(base, 'GET', '/v1/server');
  check(st === 200 && r.move === true && r.dh_sig === true && r.move_pwp2 === true, 'server info ' + base + ' ' + j(r));
  info[base] = r;
}
vectorSelfCheck(check);

const GK = randomBytes(32);
const PK = randomBytes(32);
/** gkp as §11.2 defines it (the servers store it; only devices check it). */
const gkp = (h) => b64u(createHmac('sha256', Buffer.from(hkdfSync('sha256', GK, Buffer.alloc(0), Buffer.from('mmcc v1 move-gk'), 32))).update(h).digest());

/** The order a newer app makes: every listed field, dh_sig included (null where the server has none). */
async function makeOrder(g, by, { from = OLD, to = NEW, edit = null, proofs = 'pwp2' } = {}) {
  const [, list] = await call(from, 'GET', '/v1/devices', null, by);
  const [, self] = await call(from, 'GET', '/v1/groups/self', null, by);
  const devices = list.devices.filter((d) => ['approved', 'revoked', 'rotated'].includes(d.status)).map((d) => ({
    id: d.id, sign_pub: d.sign_pub, dh_pub: d.dh_pub, name: d.name, status: d.status, view_only: d.view_only,
    approved_by: d.approved_by, approval: d.approval, replaced_by: d.replaced_by ?? null, created: d.created, dh_sig: d.dh_sig,
  }));
  const order = {
    v: 1, type: 'move', group: g.group, epoch: self.epoch, kdf: self.kdf,
    from: { url: from, sign_pub: info[from].sign_pub }, to: { url: to, sign_pub: info[to].sign_pub },
    devices, by: by.id, created: now, expires: now + 15 * MIN, nonce: b64u(randomBytes(16)),
  };
  if (edit) edit(order);
  const o = j(order);
  const h = sha256(o);
  const w = { o, s: by.sig('mmcc v1 move-order\n' + o), gkp: gkp(h) };
  if (proofs === 'pwp2' || proofs === 'both') w.pwp2 = pwp2(PK, GK, h);
  if (proofs === 'pwp' || proofs === 'both') w.pwp = pwp1(PK, h);
  return { h, order, w };
}

function receiptOk(rec, base, h, phase) {
  if (!rec || typeof rec.r !== 'string') return false;
  const key = createPublicKey({ key: Buffer.from(info[base].sign_pub, 'base64url'), format: 'der', type: 'spki' });
  if (!verify('sha256', Buffer.from('mmcc v1 move-receipt\n' + rec.r), key, Buffer.from(rec.s, 'base64url'))) return false;
  const f = JSON.parse(rec.r);
  return f.v === 1 && f.order === h && f.server === base && f.phase === phase;
}

const sigsOf = (list) => Object.fromEntries(list.devices.map((d) => [d.id, d.dh_sig]));

// ---- a whole move made by a newer app: dh_sig in every entry, pwp2 only
{
  const g = await newGroup(OLD, new Dev());
  const [b, c, d, e, y] = [new Dev(), new Dev(), new Dev(), new Dev(), new Dev()];
  await pair(OLD, g, g.a, b);
  await pair(OLD, g, g.a, c, { viewOnly: true, withSig: false }); // an older app: no dh_sig
  await pair(OLD, g, g.a, d);
  await pair(OLD, g, g.a, e);
  await pair(OLD, g, g.a, y);
  check((await call(OLD, 'POST', `/v1/devices/${d.id}/revoke`, {}, g.a))[0] === 200, 'revoke d');
  check((await call(OLD, 'POST', `/v1/devices/${y.id}/revoke`, {}, g.a))[0] === 200, 'revoke y');
  const e2 = new Dev();
  const [rst] = await call(OLD, 'POST', '/v1/devices/rotate', {
    sign_pub: e2.signPub, dh_pub: e2.dhPub, name: null, dh_sig: dhSig(e2, g.group),
    approval: e.sig(`mmcc v1 approve\n${g.group}\n${e2.id}\n0`), proof: e2.sig(`mmcc v1 rotate\n${g.group}\n${e.id}\n${e2.id}`),
  }, e);
  check(rst === 200, 'e rotates to e2 with a dh_sig');
  // y is also the creator of another group on the new server: its revoked row here goes to retired_devices there
  const yk = { alg: 'pbkdf2-sha256', iter: 600000, salt: b64u(randomBytes(16)) };
  check((await signed(NEW, y, '/v1/groups', { group: hex(16), kdf: yk }))[0] === 200, 'y has a group of its own on the new server');

  const [, oldList] = await call(OLD, 'GET', '/v1/devices', null, g.a);
  const oldSigs = sigsOf(oldList);
  check(oldSigs[c.id] === null && [g.a, b, d, e, e2, y].every((x) => typeof oldSigs[x.id] === 'string'), 'old server lists dh_sig (null for c) ' + j(oldSigs));

  const m = await makeOrder(g, g.a);
  check(m.order.devices.length === 7 && m.w.pwp === undefined && typeof m.w.pwp2 === 'string', 'order lists 7 devices, pwp2 only');

  // the new server checks what it gets
  const bad = (edit, wire = {}) => {
    const order = structuredClone(m.order);
    order.nonce = b64u(randomBytes(16));
    edit(order);
    const o = j(order);
    const h = sha256(o);
    return call(NEW, 'POST', '/v1/move/prepare-in', { o, s: g.a.sig('mmcc v1 move-order\n' + o), gkp: gkp(h), pwp2: pwp2(PK, GK, h), ...wire }, null, now, freshIp());
  };
  const other = new Dev();
  err(await bad((o) => (o.devices.find((x) => x.id === b.id).dh_sig = dhSig(other, g.group, { id: b.id, dhPub: b.dhPub }))), 'bad_chain', 'prepare-in: a dh_sig by another key');
  err(await bad((o) => (o.devices.find((x) => x.id === b.id).dh_sig = dhSig(b, hex(16)))), 'bad_chain', 'prepare-in: a dh_sig for another group');
  err(await bad((o) => (o.devices.find((x) => x.id === c.id).dh_sig = 'AAAA')), 'bad_chain', 'prepare-in: a dh_sig that is no signature');
  err(await bad((o) => (o.devices.find((x) => x.id === b.id).dh_sig = 'no good!')), 'bad_field', 'prepare-in: a malformed dh_sig');
  err(await bad(() => {}, { pwp2: null }), 'bad_field', 'prepare-in: pwp2 required');
  const [rst2, rr2] = await bad(() => {}, { pwp: 'A'.repeat(43) });
  check(rst2 === 400 && rr2.error === 'bad_field' && /pwp is no longer accepted/.test(rr2.message ?? ''), 'prepare-in: pwp (removed) refused ' + j(rr2));
  err(await bad(() => {}, { pwp2: 'x!' }), 'bad_field', 'prepare-in: malformed pwp2');
  err(await bad(() => {}, { pwp2: 'A'.repeat(101) }), 'bad_field', 'prepare-in: pwp2 too long');

  const [pst, pin] = await call(NEW, 'POST', '/v1/move/prepare-in', m.w, null, now, freshIp());
  check(pst === 200 && receiptOk(pin.receipt, NEW, m.h, 'prepared-in'), 'prepare-in with pwp2 only ' + j(pin));

  // the old server compares the listed dh_sig with its own rows
  const drop = await makeOrder(g, g.a, { edit: (o) => (o.devices.find((x) => x.id === b.id).dh_sig = null) });
  err(await call(OLD, 'POST', '/v1/move/prepare-out', drop.w, g.a), 'order_mismatch', 'prepare-out: a dh_sig left out (null) is a mismatch');
  const add = await makeOrder(g, g.a, { edit: (o) => (o.devices.find((x) => x.id === c.id).dh_sig = dhSig(c, g.group)) });
  err(await call(OLD, 'POST', '/v1/move/prepare-out', add.w, g.a), 'order_mismatch', 'prepare-out: a dh_sig the server lacks is a mismatch');
  const swapped = await makeOrder(g, g.a, { edit: (o) => (o.devices.find((x) => x.id === b.id).dh_sig = dhSig(b, g.group)) });
  err(await call(OLD, 'POST', '/v1/move/prepare-out', swapped.w, g.a), 'order_mismatch', 'prepare-out: another (valid) dh_sig than the server\'s is a mismatch');
  const [ost, pout] = await call(OLD, 'POST', '/v1/move/prepare-out', m.w, g.a);
  check(ost === 200 && receiptOk(pout.receipt, OLD, m.h, 'prepared-out'), 'prepare-out ' + j(pout));
  err(await call(OLD, 'PUT', '/v1/devices/self/dh-sig', { dh_sig: dhSig(c, g.group) }, c), 'group_moving', 'PUT dh-sig refused while moving');

  const [cst, cout] = await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pin.receipt }, g.a);
  check(cst === 200 && receiptOk(cout.receipt, OLD, m.h, 'committed-out'), 'commit-out ' + j(cout));
  const [lks, lk] = await signed(OLD, c, '/v1/move/lookup', { group: g.group });
  check(lks === 200 && lk.o === m.w.o && lk.gkp === m.w.gkp && !('pwp' in lk) && lk.pwp2 === m.w.pwp2, 'lookup: no pwp, pwp2 stored ' + j({ pwp: lk.pwp, pwp2: lk.pwp2 }));
  const [ast, act] = await call(NEW, 'POST', '/v1/move/activate-in', { order: m.h, peer: cout.receipt });
  check(ast === 200 && receiptOk(act.receipt, NEW, m.h, 'activated-in'), 'activate-in ' + j(act));

  check((await login(NEW, g.a))[0] === 200, 'creator signs in on the new server');
  const [, nl] = await call(NEW, 'GET', '/v1/devices', null, g.a);
  const newSigs = sigsOf(nl);
  check(Object.keys(newSigs).length === 7 && Object.keys(oldSigs).every((k) => k in newSigs && newSigs[k] === oldSigs[k]),
    'every dh_sig moved (and c\'s null) ' + j(newSigs));
  check(nl.devices.length === 7 && nl.devices.find((x) => x.id === y.id)?.status === 'revoked' && sigsOf(nl)[y.id] === oldSigs[y.id], 'retired row on the new server keeps its dh_sig');
  check(nl.devices.find((x) => x.id === e.id)?.status === 'rotated' && sigsOf(nl)[e.id] === oldSigs[e.id], 'rotated row keeps its dh_sig');
  check((await login(NEW, c))[0] === 200 && (await call(NEW, 'PUT', '/v1/devices/self/dh-sig', { dh_sig: dhSig(c, g.group) }, c))[0] === 200, 'c backfills on the new server');
  const [, nl2] = await call(NEW, 'GET', '/v1/devices', null, g.a);
  check(typeof sigsOf(nl2)[c.id] === 'string' && nl2.rev !== nl.rev, 'c listed with its dh_sig, rev changed');
}

// ---- pwp (removed) is refused by both servers, with or without pwp2; nothing is stored, and the same order without it
// goes through
{
  const g = await newGroup(OLD, new Dev());
  const b = new Dev();
  await pair(OLD, g, g.a, b);
  const m = await makeOrder(g, g.a, { proofs: 'both' });
  const refused = (ans) => ans[0] === 400 && ans[1]?.error === 'bad_field' && /pwp is no longer accepted/.test(ans[1]?.message ?? '');
  const onlyPwp = { o: m.w.o, s: m.w.s, gkp: m.w.gkp, pwp: m.w.pwp };
  for (const [what, w] of [['pwp and pwp2', m.w], ['pwp only', onlyPwp]]) {
    const pin = await call(NEW, 'POST', '/v1/move/prepare-in', w, null, now, freshIp());
    check(refused(pin), `prepare-in refuses ${what} ` + j(pin));
    const pout = await call(OLD, 'POST', '/v1/move/prepare-out', w, g.a);
    check(refused(pout), `prepare-out refuses ${what} ` + j(pout));
  }
  const [pst0, pr0] = await call(OLD, 'POST', '/v1/pairing', { code_hash: sha256('HMOV' + hex(4)) }, g.a);
  check(pst0 === 200, 'the refused order froze nothing (pairing still works) ' + j(pr0));
  const ok = { o: m.w.o, s: m.w.s, gkp: m.w.gkp, pwp2: m.w.pwp2, pwp: null }; // pwp: null counts as absent
  const [, pin] = await call(NEW, 'POST', '/v1/move/prepare-in', ok, null, now, freshIp());
  check(receiptOk(pin.receipt, NEW, m.h, 'prepared-in'), 'prepare-in of the same order without pwp');
  check((await call(OLD, 'POST', '/v1/move/prepare-out', ok, g.a))[0] === 200, 'prepare-out of the same order without pwp');
  const [, cout] = await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pin.receipt }, g.a);
  check(receiptOk(cout.receipt, OLD, m.h, 'committed-out'), 'commit-out');
  const [, lk] = await signed(OLD, b, '/v1/move/lookup', { group: g.group });
  check(!('pwp' in lk) && lk.pwp2 === m.w.pwp2, 'lookup returns pwp2 and no pwp ' + j({ pwp: lk.pwp, pwp2: lk.pwp2 }));
  check((await call(NEW, 'POST', '/v1/move/activate-in', { order: m.h, peer: cout.receipt }))[0] === 200, 'activate-in');
}

// ---- dh_sig listed, then a revert: the old server's rows come back with dh_sig
{
  const g = await newGroup(OLD, new Dev());
  const b = new Dev();
  await pair(OLD, g, g.a, b);
  const [, before] = await call(OLD, 'GET', '/v1/devices', null, g.a);
  const m = await makeOrder(g, g.a);
  const [, pin] = await call(NEW, 'POST', '/v1/move/prepare-in', m.w, null, now, freshIp());
  check(receiptOk(pin.receipt, NEW, m.h, 'prepared-in'), 'prepare-in (to be reverted)');
  check((await call(OLD, 'POST', '/v1/move/prepare-out', m.w, g.a))[0] === 200, 'prepare-out (to be reverted)');
  const [, cout] = await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pin.receipt }, g.a);
  const [, lk] = await signed(OLD, b, '/v1/move/lookup', { group: g.group });
  check(!('pwp' in lk) && lk.pwp2 === m.w.pwp2, 'lookup: pwp2, no pwp ' + j({ pwp: lk.pwp, pwp2: lk.pwp2 }));
  const [, ab] = await call(NEW, 'POST', '/v1/move/abandon-in', { order: m.h, s: b.sig('mmcc v1 move-abandon\n' + m.h) });
  check(receiptOk(ab.receipt, NEW, m.h, 'abandoned-in'), 'new server abandons');
  const [rvs, rv] = await signed(OLD, b, '/v1/move/revert-out', { order: m.h, peer: ab.receipt });
  check(rvs === 200 && receiptOk(rv.receipt, OLD, m.h, 'reverted-out'), 'revert-out ' + j(rv) + ' ' + j(cout).slice(0, 80));
  check((await login(OLD, g.a))[0] === 200, 'creator signs in on the old server again');
  const [, after] = await call(OLD, 'GET', '/v1/devices', null, g.a);
  check(j(sigsOf(after)) === j(sigsOf(before)) && Object.values(sigsOf(after)).every((s) => typeof s === 'string'), 'reverted rows keep their dh_sig ' + j(sigsOf(after)));
}

// ---- an older app's order (no dh_sig fields, only pwp) is refused; an order without dh_sig fields but with pwp2 still
// moves (the servers don't require dh_sig in orders)
{
  const g = await newGroup(OLD, new Dev());
  const b = new Dev();
  await pair(OLD, g, g.a, b);
  const old = await makeOrder(g, g.a, { proofs: 'pwp', edit: (o) => o.devices.forEach((d) => delete d.dh_sig) });
  err(await call(NEW, 'POST', '/v1/move/prepare-in', old.w, null, now, freshIp()), 'bad_field', 'prepare-in refuses an older app\'s order (pwp)');
  err(await call(OLD, 'POST', '/v1/move/prepare-out', old.w, g.a), 'bad_field', 'prepare-out refuses an older app\'s order (pwp)');
  const m = await makeOrder(g, g.a, { edit: (o) => o.devices.forEach((d) => delete d.dh_sig) });
  check(m.order.devices.every((d) => !('dh_sig' in d)), 'order without dh_sig fields');
  const [, pin] = await call(NEW, 'POST', '/v1/move/prepare-in', m.w, null, now, freshIp());
  check(receiptOk(pin.receipt, NEW, m.h, 'prepared-in'), 'prepare-in of an order without dh_sig fields');
  const [ost] = await call(OLD, 'POST', '/v1/move/prepare-out', m.w, g.a);
  check(ost === 200, 'prepare-out: no dh_sig field, so nothing to compare');
  const [, cout] = await call(OLD, 'POST', '/v1/move/commit-out', { order: m.h, peer: pin.receipt }, g.a);
  check((await call(NEW, 'POST', '/v1/move/activate-in', { order: m.h, peer: cout.receipt }))[0] === 200, 'activate-in (no dh_sig fields)');
  check((await login(NEW, b))[0] === 200, 'b signs in on the new server');
  const [, nl] = await call(NEW, 'GET', '/v1/devices', null, b);
  check(nl.devices.every((d) => d.dh_sig === null), 'the new server has no dh_sig for them');
  check((await call(NEW, 'PUT', '/v1/devices/self/dh-sig', { dh_sig: dhSig(b, g.group) }, b))[0] === 200, 'b sends its dh_sig again');
}

console.log(fails === 0 ? `OK: ${checks} held move checks, 0 failed (${OLD} -> ${NEW})` : `FAILED: ${fails} of ${checks} held move checks (${OLD} -> ${NEW})`);
process.exit(fails === 0 ? 0 : 1);
