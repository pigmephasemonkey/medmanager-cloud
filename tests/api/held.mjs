// Shared HTTP tests for signed key-exchange keys (dh_sig, PROTOCOL.md §6 "Signed key-exchange keys") on one server.
//   MMCC_BASE_URL=http://127.0.0.1:8787 node tests/api/held.mjs
// Same setup as suite.mjs (test mode, cron key); run-php.sh and run-workers.sh run it after the suite. Uses random ids
// and IPs, and the fixed device of testvectors/held-v2.json, so it can run again against the same database.
// Older clients send no dh_sig: suite.mjs and move.mjs (unchanged) are their tests.
import { createHash, generateKeyPairSync, randomBytes, randomInt, sign } from 'node:crypto';
import { dhSig, dhSigText, VEC, VectorDev, vectorSelfCheck } from './held-lib.mjs';

const BASE = (process.env.MMCC_BASE_URL || 'http://127.0.0.1:8787').replace(/\/+$/, '');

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

async function call(m, path, body = null, auth = null, ip = IP, at = now) {
  const headers = { 'X-MMCC-Test-Now': String(at), 'X-MMCC-Test-IP': ip };
  if (auth && auth.token) headers.Authorization = 'Bearer ' + auth.token;
  const init = { method: m, headers };
  if (m !== 'GET') {
    init.body = typeof body === 'string' ? body : j(body ?? {});
    headers['Content-Type'] = 'application/json';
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

async function signed(d, path, payload, ip = IP) {
  payload.device = { ...d.devJson(), ...(payload.device || {}) };
  payload.ts = now;
  const p = j(payload);
  return call('POST', path, { p, s: d.sig('mmcc v1 req\n' + path + '\n' + p) }, null, ip);
}

async function login(d) {
  const [st, c] = await call('POST', '/v1/auth/challenge', { device: d.id });
  if (st !== 200) return [st, c];
  const [st2, t] = await call('POST', '/v1/auth/token', { device: d.id, challenge: c.challenge, sig: d.sig('mmcc v1 auth\n' + c.challenge + '\n' + d.id) });
  if (st2 === 200) d.token = t.token;
  return [st2, t];
}

const kdf = () => ({ alg: 'pbkdf2-sha256', iter: 600000, salt: b64u(randomBytes(16)) });

async function newGroup(a, device = {}) {
  const group = hex(16);
  const [st, r] = await signed(a, '/v1/groups', { group, kdf: kdf(), device: { name: 'QUJD', ...device } }, freshIp());
  return [group, st, r];
}

/** Pairing with an optional join device object (dh_sig); returns the join answer and the approve answer. */
async function pair(approver, nw, group, { viewOnly = false, join = {} } = {}) {
  const code = 'HELD' + randomInt(100000, 999999);
  const [, r] = await call('POST', '/v1/pairing', { code_hash: sha256(code), view_only: viewOnly }, approver);
  const ip = freshIp();
  const jn = await signed(nw, '/v1/pairing/join', { code_hash: sha256(code), device: join }, ip);
  if (jn[0] !== 200) return { jn, code, pairing: r.pairing, ip };
  const approval = approver.sig(`mmcc v1 approve\n${group}\n${nw.id}\n${viewOnly ? '1' : '0'}`);
  const ap = await call('POST', `/v1/pairing/${r.pairing}/approve`, { wrapped: { n: 'AAAAAAAAAAAAAAAA', c: 'BBBB' }, approval }, approver);
  check(ap[0] === 200, 'approve ' + j(ap[1]));
  check((await login(nw))[0] === 200, 'paired device logs in');
  return { jn, code, pairing: r.pairing, ip };
}

const list = async (d) => (await call('GET', '/v1/devices', null, d))[1];
const row = async (d, id = d.id) => (await list(d)).devices?.find((x) => x.id === id);
const putSig = (d, body) => call('PUT', '/v1/devices/self/dh-sig', body, d);

vectorSelfCheck(check);

// ---- server info
{
  const [st, si] = await call('GET', '/v1/server');
  check(st === 200 && si.dh_sig === true && si.move_pwp2 === true && si.device_kind === true, 'server info says dh_sig and move_pwp2 ' + j(si));
}

// ---- the vector's device: its fixed dh_sig, made by another implementation, verifies on the server
{
  const v = VEC.dh_sig;
  const vd = new VectorDev();
  // a dh_sig that doesn't verify is refused before anything else (also when the group exists from an earlier run)
  err(await signed(vd, '/v1/groups', { group: v.group, kdf: kdf(), device: { dh_sig: dhSig(new Dev(), v.group) } }, freshIp()),
    'bad_signature', 'group create: a dh_sig by another key');
  const [cst, cr] = await signed(vd, '/v1/groups', { group: v.group, kdf: kdf(), device: { dh_sig: v.dh_sig } }, freshIp());
  check(cst === 200 || cr.error === 'exists', 'vector group created (or there from an earlier run) ' + j(cr));
  check((await login(vd))[0] === 200, 'vector device logs in');
  check((await putSig(vd, { dh_sig: v.dh_sig }))[0] === 200, 'PUT dh-sig with the vector signature');
  let l = await list(vd);
  const rev = l.rev;
  check(l.devices.find((x) => x.id === v.id)?.dh_sig === v.dh_sig, 'listed with the vector dh_sig');
  check(j(await putSig(vd, { dh_sig: v.dh_sig })) === j([200, { ok: true }]) && (await list(vd)).rev === rev, 'same dh_sig again: ok, rev unchanged');
  const fresh = dhSig(vd, v.group); // ECDSA is randomized: another valid signature over the same text
  check(fresh !== v.dh_sig && (await putSig(vd, { dh_sig: fresh }))[0] === 200, 'another valid signature is taken');
  l = await list(vd);
  check(l.devices.find((x) => x.id === v.id)?.dh_sig === fresh && l.rev !== rev, 'a new dh_sig changes the row and the rev');
  check((await putSig(vd, { dh_sig: v.dh_sig }))[0] === 200 && (await list(vd)).rev === rev, 'back to the vector dh_sig: the first rev again');
}

// ---- group create, PUT dh-sig
{
  const a = new Dev();
  const [group, gst, gr] = await newGroup(a, { dh_sig: null }); // null is the same as absent
  check(gst === 200, 'create group without dh_sig ' + j(gr));
  await login(a);
  let r = await row(a);
  check(r && 'dh_sig' in r && r.dh_sig === null, 'no dh_sig: listed as null ' + j(r));
  const rev0 = (await list(a)).rev;
  err(await putSig(a, { dh_sig: dhSig(a, hex(16)) }), 'bad_signature', 'PUT dh-sig: signed for another group');
  err(await putSig(a, { dh_sig: dhSig(a, group, { id: hex(16) }) }), 'bad_signature', 'PUT dh-sig: signed for another id');
  err(await putSig(a, { dh_sig: dhSig(a, group, { dhPub: new Dev().dhPub }) }), 'bad_signature', 'PUT dh-sig: signed over another dh_pub');
  err(await putSig(a, { dh_sig: dhSig(a, group, { signer: new Dev() }) }), 'bad_signature', 'PUT dh-sig: signed by another key');
  err(await putSig(a, { dh_sig: a.sig('mmcc v1 dh-key\n' + group + '\n' + a.id) }), 'bad_signature', 'PUT dh-sig: text without dh_pub');
  err(await putSig(a, { dh_sig: 'AAAA' }), 'bad_signature', 'PUT dh-sig: not a DER signature');
  err(await putSig(a, { dh_sig: 'A' }), 'bad_signature', 'PUT dh-sig: not even base64');
  for (const bad of [{}, { dh_sig: null }, { dh_sig: '' }, { dh_sig: 'not base64!' }, { dh_sig: 'A'.repeat(201) }, { dh_sig: 7 }, []]) {
    err(await putSig(a, bad), 'bad_field', 'PUT dh-sig: bad body ' + j(bad));
  }
  check((await list(a)).rev === rev0 && (await row(a)).dh_sig === null, 'refused PUTs change nothing');
  check((await call('PUT', '/v1/devices/self/dh-sig', { dh_sig: dhSig(a, group) }))[0] === 401, 'PUT dh-sig needs a token');
  const sig = dhSig(a, group);
  check(j(await putSig(a, { dh_sig: sig })) === j([200, { ok: true }]), 'PUT dh-sig backfills');
  const l = await list(a);
  check(l.devices.find((x) => x.id === a.id)?.dh_sig === sig && l.rev !== rev0, 'backfilled dh_sig listed, rev changed');
  const [, pk] = await call('GET', '/v1/packets?peek=1', null, a);
  check(pk.devices_rev === l.rev, 'peek devices_rev includes dh_sig');

  // create with a valid dh_sig
  const c = new Dev();
  const g2 = hex(16);
  const sigC = dhSig(c, g2);
  const [cst] = await signed(c, '/v1/groups', { group: g2, kdf: kdf(), device: { dh_sig: sigC } }, freshIp());
  check(cst === 200, 'create group with dh_sig');
  await login(c);
  check((await row(c))?.dh_sig === sigC, 'creator listed with its dh_sig');
  err(await signed(new Dev(), '/v1/groups', { group: hex(16), kdf: kdf(), device: { dh_sig: 'x!' } }, freshIp()), 'bad_field', 'create: malformed dh_sig');
  const d2 = new Dev();
  const g3 = hex(16);
  err(await signed(d2, '/v1/groups', { group: g3, kdf: kdf(), device: { dh_sig: dhSig(d2, hex(16)) } }, freshIp()), 'bad_signature', 'create: dh_sig for another group');
  check((await signed(d2, '/v1/groups', { group: g3, kdf: kdf() }, freshIp()))[0] === 200, 'a refused create left nothing behind');
}

// ---- pairing join with dh_sig, view-only backfill
{
  const a = new Dev();
  const [group] = await newGroup(a);
  await login(a);
  // a bad dh_sig on join is refused, and the code stays open for the right join
  const b = new Dev();
  const code = 'HELD' + randomInt(100000, 999999);
  const [, r] = await call('POST', '/v1/pairing', { code_hash: sha256(code) }, a);
  const ip = freshIp();
  err(await signed(b, '/v1/pairing/join', { code_hash: sha256(code), device: { dh_sig: dhSig(b, hex(16)) } }, ip), 'bad_signature', 'join: dh_sig for another group');
  err(await signed(b, '/v1/pairing/join', { code_hash: sha256(code), device: { dh_sig: dhSig(b, group, { signer: a }) } }, ip), 'bad_signature', 'join: dh_sig by the approver');
  err(await signed(b, '/v1/pairing/join', { code_hash: sha256(code), device: { dh_sig: '!!' } }, ip), 'bad_field', 'join: malformed dh_sig');
  const [, g0] = await call('GET', `/v1/pairing/${r.pairing}`, null, a);
  check(g0.status === 'pending' && g0.device === undefined, 'refused joins left the pairing open and no device ' + j(g0));
  const [jst, jr] = await signed(b, '/v1/pairing/join', { code_hash: sha256(code), device: { dh_sig: dhSig(b, group) } }, ip);
  check(jst === 200 && jr.pairing === r.pairing, 'join with dh_sig ' + j(jr));
  const approval = a.sig(`mmcc v1 approve\n${group}\n${b.id}\n0`);
  check((await call('POST', `/v1/pairing/${r.pairing}/approve`, { wrapped: { n: 'AAAAAAAAAAAAAAAA', c: 'BBBB' }, approval }, a))[0] === 200, 'approve');
  await login(b);
  const rb = await row(a, b.id);
  check(typeof rb?.dh_sig === 'string' && rb.dh_sig.length > 60, 'joined device listed with its dh_sig ' + j(rb?.dh_sig));
  // an older app's join: no dh_sig; view-only devices backfill like any other
  const v = new Dev();
  const p = await pair(a, v, group, { viewOnly: true });
  check(p.jn[0] === 200, 'join without dh_sig');
  check((await row(a, v.id))?.dh_sig === null, 'joined without dh_sig: null');
  check((await putSig(v, { dh_sig: dhSig(v, group) }))[0] === 200 && typeof (await row(a, v.id))?.dh_sig === 'string', 'view-only device backfills its dh_sig');
  err(await putSig(v, { dh_sig: dhSig(a, group) }), 'bad_signature', 'a device cannot store another device\'s dh_sig as its own');
  // revoked: the row keeps its dh_sig
  const sigV = (await row(a, v.id)).dh_sig;
  check((await call('POST', `/v1/devices/${v.id}/revoke`, {}, a))[0] === 200, 'revoke v');
  const rv = await row(a, v.id);
  check(rv?.status === 'revoked' && rv.dh_sig === sigV, 'revoked row keeps its dh_sig');
}

// ---- rotate with dh_sig (by the new key over the new id)
{
  const a = new Dev();
  const [group] = await newGroup(a);
  await login(a);
  const b = new Dev();
  await pair(a, b, group, { join: { dh_sig: dhSig(b, group) } });
  const sigB = (await row(a, b.id)).dh_sig;
  const rot = (nk, extra = {}) => ({
    sign_pub: nk.signPub, dh_pub: nk.dhPub, name: null,
    approval: b.sig(`mmcc v1 approve\n${group}\n${nk.id}\n0`), proof: nk.sig(`mmcc v1 rotate\n${group}\n${b.id}\n${nk.id}`), ...extra,
  });
  const b2 = new Dev();
  err(await call('POST', '/v1/devices/rotate', rot(b2, { dh_sig: dhSig(b, group, { id: b2.id, dhPub: b2.dhPub }) }), b), 'bad_signature', 'rotate: dh_sig by the old key');
  err(await call('POST', '/v1/devices/rotate', rot(b2, { dh_sig: dhSig(b2, group, { id: b.id }) }), b), 'bad_signature', 'rotate: dh_sig over the old id');
  err(await call('POST', '/v1/devices/rotate', rot(b2, { dh_sig: dhSig(b2, group, { dhPub: b.dhPub }) }), b), 'bad_signature', 'rotate: dh_sig over the old dh_pub');
  err(await call('POST', '/v1/devices/rotate', rot(b2, { dh_sig: 7 }), b), 'bad_field', 'rotate: malformed dh_sig');
  check((await row(a, b.id))?.status === 'approved', 'refused rotations change nothing');
  const [rst, rr] = await call('POST', '/v1/devices/rotate', rot(b2, { dh_sig: dhSig(b2, group) }), b);
  check(rst === 200 && rr.device === b2.id, 'rotate with dh_sig ' + j(rr));
  const l = await list(a);
  const ob = l.devices.find((x) => x.id === b.id);
  const nb = l.devices.find((x) => x.id === b2.id);
  check(ob?.status === 'rotated' && ob.dh_sig === sigB, 'rotated row keeps the old key\'s dh_sig');
  check(typeof nb?.dh_sig === 'string' && nb.dh_sig !== sigB, 'new row has the new key\'s dh_sig');
  // an older app's rotation: no dh_sig, then a backfill
  const b3 = new Dev();
  await login(b2);
  const rot2 = {
    sign_pub: b3.signPub, dh_pub: b3.dhPub, name: null,
    approval: b2.sig(`mmcc v1 approve\n${group}\n${b3.id}\n0`), proof: b3.sig(`mmcc v1 rotate\n${group}\n${b2.id}\n${b3.id}`),
  };
  check((await call('POST', '/v1/devices/rotate', rot2, b2))[0] === 200, 'rotate without dh_sig');
  check((await row(a, b3.id))?.dh_sig === null, 'rotated without dh_sig: null');
  await login(b3);
  check((await putSig(b3, { dh_sig: dhSig(b3, group) }))[0] === 200 && typeof (await row(a, b3.id))?.dh_sig === 'string', 'rotated device backfills');
}

// the text the servers check, spelled out once more (PROTOCOL.md §6)
check(dhSigText('g', 'i', 'k') === 'mmcc v1 dh-key\ng\ni\nk', 'dh-key text layout');

console.log(fails === 0 ? `OK: ${checks} held checks, 0 failed (${BASE})` : `FAILED: ${fails} of ${checks} held checks (${BASE})`);
process.exit(fails === 0 ? 0 : 1);
