// Cloud Connect blind relay for Cloudflare Workers: a port of ../../src/App.php with the same HTTP API,
// JSON shapes, error codes, limits and retention. See ../../PROTOCOL.md. Comments name the PHP method each
// function copies; where the two can't behave the same, README.md ("Differences") says so.
import { deviceIdOf, gcmOpen, gcmSeal, importP256, verify } from './ecdsa';
import {
  b64u, byteLength, Check, field, hashEquals, HttpError, isArr, phpEmpty, phpInt, randomBytes, randomHex,
  sha256Hex, unb64u, utf8, values,
} from './util';

export const VERSION = '1.0.0';
const DAY = 86400000;
const RETENTION_MS = 60 * DAY;
const MAX_PACKET_BYTES = 5 * 1024 * 1024;
const GROUP_QUOTA_BYTES = 500 * 1024 * 1024;
const KINDS = ['changes', 'snapshot', 'thumb', 'picture', 'rekey'];
/** Envelopes up to this size live in the D1 row; bigger ones go to R2 (a D1 row holds at most 2 MB). */
export const INLINE_ENV_BYTES = 1000000;
/** packets/fetch reads inline envelopes from D1 in pieces of at most this many bytes (D1 results cap at 50 MB). */
const FETCH_CHUNK_BYTES = 16 * 1024 * 1024;
/**
 * At most this many R2-stored envelopes go in one GET /v1/packets answer; the rest wait for the next
 * call ("more": true). Each R2 read counts toward the free plan's 50 subrequests per request.
 */
export const MAX_R2_PER_FETCH = 20;

const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const B64U = /^[A-Za-z0-9_-]+$/;
/** PHP '/^.{1,10000}$/s' counts bytes. */
const ANY: Check = (s) => {
  const n = byteLength(s);
  return n >= 1 && n <= 10000;
};

export interface Env {
  DB: D1Database;
  PACKETS: R2Bucket;
  SERVER_KEY?: string;
  CRON_KEY?: string;
  MMCC_TEST_MODE?: string;
}

type Row = Record<string, unknown>;
type Json = Record<string, unknown> | unknown[];

/** A JSON answer written piece by piece (packets/fetch can carry up to 100 envelopes of 5 MB). */
export class StreamedJson {
  constructor(public body: ReadableStream<Uint8Array>) {}
}
export type Result = Record<string, unknown> | StreamedJson;

export class App {
  private device: Row | null = null;
  private ip = '';

  constructor(private env: Env, private now: number, private waitUntil: (p: Promise<unknown>) => void = () => {}) {}

  private get db(): D1Database {
    return this.env.DB;
  }

  // ---------------------------------------------------------------- entry

  /** PHP App::handle(). */
  async handle(method: string, path: string, query: Record<string, unknown>, body: Uint8Array, headers: Record<string, string>, ip: string): Promise<[number, Result]> {
    this.ip = ip;
    this.device = null;
    try {
      const pos = path.indexOf('/v1/');
      if (pos === -1) throw new HttpError(404, 'not_found');
      path = path.slice(pos);
      await this.rateLimit('ip:' + ip, 3000, 60000); // clients upload pictures 4 at a time
      if (Math.floor(Math.random() * 200) === 0) {
        this.waitUntil(new App(this.env, this.now).cleanup().catch((e) => console.error('mmcc cleanup', e)));
      }
      return [200, await this.route(method, path, body, query, headers)];
    } catch (e) {
      if (e instanceof HttpError) return [e.status, { error: e.err, message: e.message }];
      throw e;
    }
  }

  private async route(m: string, path: string, body: Uint8Array, q: Record<string, unknown>, headers: Record<string, string>): Promise<Result> {
    const seg = path.replace(/^\/+|\/+$/g, '').split('/'); // ["v1", ...]
    const r = seg.slice(1).join('/');
    let mm: RegExpExecArray | null;

    if (m === 'GET' && r === 'ping') return { ok: true, version: VERSION, time: this.now };
    if (m === 'POST' && r === 'cron') {
      this.requireCronKey(q, headers);
      return this.cleanup();
    }
    if (m === 'POST' && r === 'admin/purge') {
      this.requireCronKey(q, headers);
      return this.adminPurge(this.json(body));
    }
    if (m === 'POST' && r === 'auth/challenge') return this.authChallenge(this.json(body));
    if (m === 'POST' && r === 'auth/token') return this.authToken(this.json(body));
    if (m === 'POST' && r === 'groups') return this.createGroup(await this.signed(path, body));
    if (m === 'POST' && r === 'pairing/join') return this.pairingJoin(await this.signed(path, body));
    if (m === 'POST' && (mm = /^pairing\/([0-9a-f]{32})\/status$/.exec(r))) return this.pairingStatus(mm[1], await this.signed(path, body));
    if (m === 'POST' && r === 'backup/fetch') return this.backupFetch(this.json(body));

    await this.authenticate(headers);

    if (m === 'GET' && r === 'groups/self') return this.groupSelf();
    if (m === 'POST' && r === 'groups/epoch') return this.groupEpoch(this.json(body));
    if (m === 'POST' && r === 'pairing') return this.pairingStart(this.json(body));
    if (m === 'GET' && (mm = /^pairing\/([0-9a-f]{32})$/.exec(r))) return this.pairingGet(mm[1]);
    if (m === 'POST' && (mm = /^pairing\/([0-9a-f]{32})\/approve$/.exec(r))) return this.pairingApprove(mm[1], this.json(body));
    if (m === 'POST' && (mm = /^pairing\/([0-9a-f]{32})\/cancel$/.exec(r))) return this.pairingCancel(mm[1]);
    if (m === 'GET' && r === 'devices') return this.devices();
    if (m === 'PUT' && r === 'devices/self') return this.deviceRename(this.json(body));
    if (m === 'POST' && r === 'devices/self/resynced') return this.deviceResynced();
    if (m === 'POST' && (mm = /^devices\/([0-9a-f]{32})\/revoke$/.exec(r))) return this.deviceRevoke(mm[1]);
    if (m === 'POST' && r === 'packets') return this.packetUpload(body);
    if (m === 'GET' && r === 'packets') return this.packetFetch(q);
    if (m === 'POST' && r === 'packets/ack') return this.packetAck(this.json(body));
    if (m === 'POST' && r === 'packets/skip') return this.packetSkip(this.json(body));
    if (m === 'PUT' && r === 'backup') return this.backupPut(this.json(body));
    if (m === 'DELETE' && r === 'backup') return this.backupDelete();
    throw new HttpError(404, 'not_found');
  }

  // ---------------------------------------------------------------- helpers

  /** PHP json_decode($body, true) must give an array: a JSON object or list. */
  private json(body: Uint8Array | string): Json {
    let v: unknown;
    try {
      const text = typeof body === 'string' ? body : new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
      v = JSON.parse(text);
    } catch {
      throw new HttpError(400, 'bad_json');
    }
    if (!isArr(v)) throw new HttpError(400, 'bad_json');
    return v;
  }

  private str(a: unknown, k: string, pattern: Check = ANY): string {
    const v = field(a, k);
    const ok = typeof v === 'string' && (typeof pattern === 'function' ? pattern(v) : pattern.test(v));
    if (!ok) throw new HttpError(400, 'bad_field', `bad or missing field: ${k}`);
    return v as string;
  }

  private int(a: unknown, k: string, min = 0, max = Number.MAX_SAFE_INTEGER): number {
    const v = field(a, k);
    if (typeof v !== 'number' || !Number.isInteger(v) || v < min || v > max) {
      throw new HttpError(400, 'bad_field', `bad or missing field: ${k}`);
    }
    return v;
  }

  /** Signed request (PHP App::signed()): {"p": payload-json-string, "s": sig}. Key = payload.device.sign_pub. */
  private async signed(path: string, body: Uint8Array): Promise<Row> {
    const outer = this.json(body);
    const p = this.str(outer, 'p', (s) => s.length >= 2 && s.startsWith('{') && s.endsWith('}'));
    if (byteLength(p) > 200000) throw new HttpError(413, 'too_large');
    const s = this.str(outer, 's', B64U);
    const payload = this.json(p);
    const dev = field(payload, 'device');
    if (!isArr(dev)) throw new HttpError(400, 'bad_field', 'device');
    const pub = this.str(dev, 'sign_pub', B64U);
    const id = this.str(dev, 'id', HEX32);
    if ((await deviceIdOf(pub)) !== id) throw new HttpError(400, 'bad_device_id');
    const ts = this.int(payload, 'ts');
    if (Math.abs(ts - this.now) > 5 * 60000) throw new HttpError(400, 'stale_request');
    if (!(await verify(pub, 'mmcc v1 req\n' + path + '\n' + p, s))) throw new HttpError(401, 'bad_signature');
    return payload as Row;
  }

  private async one(sql: string, ...args: unknown[]): Promise<Row | null> {
    return (await this.db.prepare(sql).bind(...args).first<Row>()) ?? null;
  }

  private async all(sql: string, ...args: unknown[]): Promise<Row[]> {
    return (await this.db.prepare(sql).bind(...args).all<Row>()).results;
  }

  private async run(sql: string, ...args: unknown[]): Promise<number> {
    return (await this.db.prepare(sql).bind(...args).run()).meta.changes ?? 0;
  }

  private async rateLimit(key: string, max: number, windowMs: number): Promise<void> {
    const row = await this.one('SELECT window_start, count FROM rate_limits WHERE k = ?', key);
    if (row === null || this.now - Number(row.window_start) >= windowMs) {
      await this.run('REPLACE INTO rate_limits (k, window_start, count) VALUES (?, ?, 1)', key, this.now);
      return;
    }
    if (Number(row.count) >= max) throw new HttpError(429, 'rate_limited');
    await this.run('UPDATE rate_limits SET count = count + 1 WHERE k = ?', key);
  }

  private requireCronKey(q: Record<string, unknown>, headers: Record<string, string>): void {
    const key = this.env.CRON_KEY ?? '';
    const given = headers['x-cron-key'] ?? (typeof q.key === 'string' ? q.key : '');
    if (key === '' || !hashEquals(key, given)) throw new HttpError(403, 'forbidden');
  }

  private async authenticate(headers: Record<string, string>): Promise<void> {
    const h = headers['authorization'] ?? '';
    const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(h);
    if (!m) throw new HttpError(401, 'no_token');
    const row = await this.one(
      'SELECT d.* FROM tokens t JOIN devices d ON d.id = t.device_id WHERE t.token_hash = ? AND t.expires > ?',
      await sha256Hex(m[1]), this.now,
    );
    if (row === null || row.status !== 'approved') throw new HttpError(401, 'bad_token');
    this.device = row;
    if (row.last_seen === null || this.now - Number(row.last_seen) > 60000) {
      await this.run('UPDATE devices SET last_seen = ? WHERE id = ?', this.now, row.id);
    }
  }

  private get dev(): Row {
    return this.device as Row;
  }

  private requireWriter(): void {
    if (Number(this.dev.view_only) === 1) throw new HttpError(403, 'view_only');
  }

  private async group(id: unknown): Promise<Row> {
    const g = await this.one('SELECT * FROM sync_groups WHERE id = ?', id);
    if (g === null) throw new HttpError(404, 'no_group');
    return g;
  }

  private static kdfOut(g: Row): unknown {
    return JSON.parse(String(g.kdf));
  }

  // ---------------------------------------------------------------- auth

  private async authChallenge(input: Json): Promise<Result> {
    const dev = this.str(input, 'device', HEX32);
    await this.rateLimit('chal:' + dev, 30, 60000);
    const row = await this.one('SELECT status FROM devices WHERE id = ?', dev);
    if (row === null || row.status !== 'approved') throw new HttpError(403, 'not_approved');
    const c = b64u(randomBytes(32));
    await this.run('INSERT INTO challenges (challenge, device_id, expires) VALUES (?, ?, ?)', c, dev, this.now + 120000);
    return { challenge: c, expires: this.now + 120000 };
  }

  private async authToken(input: Json): Promise<Result> {
    const dev = this.str(input, 'device', HEX32);
    const c = this.str(input, 'challenge', B64U);
    const sig = this.str(input, 'sig', B64U);
    const row = await this.one('SELECT * FROM challenges WHERE challenge = ? AND device_id = ?', c, dev);
    await this.run('DELETE FROM challenges WHERE challenge = ?', c); // single use
    if (row === null || Number(row.expires) < this.now) throw new HttpError(401, 'bad_challenge');
    const d = await this.one('SELECT * FROM devices WHERE id = ?', dev);
    if (d === null || d.status !== 'approved') throw new HttpError(403, 'not_approved');
    if (!(await verify(String(d.sign_pub), 'mmcc v1 auth\n' + c + '\n' + dev, sig))) throw new HttpError(401, 'bad_signature');
    const token = b64u(randomBytes(32));
    const exp = this.now + 3600000;
    await this.run('INSERT INTO tokens (token_hash, device_id, expires) VALUES (?, ?, ?)', await sha256Hex(token), dev, exp);
    return { token, expires: exp };
  }

  // ---------------------------------------------------------------- groups

  private async createGroup(p: Row): Promise<Result> {
    await this.rateLimit('group-create:' + this.ip, 10, 3600000);
    const gid = this.str(p, 'group', HEX32);
    const kdf = field(p, 'kdf');
    if (!isArr(kdf) || field(kdf, 'alg') !== 'pbkdf2-sha256') throw new HttpError(400, 'bad_field', 'kdf');
    const iter = this.int(kdf, 'iter', 10000, 10000000);
    const salt = this.str(kdf, 'salt', B64U);
    const dev = p.device as Row;
    const did = dev.id;
    const dh = this.str(dev, 'dh_pub', B64U);
    await importP256(dh);
    const name = field(dev, 'name') !== null ? this.str(dev, 'name', B64U) : null;
    if ((await this.one('SELECT id FROM sync_groups WHERE id = ?', gid)) !== null
      || (await this.one('SELECT id FROM devices WHERE id = ?', did)) !== null) {
      throw new HttpError(409, 'exists');
    }
    await this.db.batch([
      this.db.prepare('INSERT INTO sync_groups (id, epoch, kdf, created) VALUES (?, 1, ?, ?)')
        .bind(gid, JSON.stringify({ alg: 'pbkdf2-sha256', iter, salt }), this.now),
      this.db.prepare("INSERT INTO devices (id, group_id, sign_pub, dh_pub, name, status, view_only, created) VALUES (?, ?, ?, ?, ?, 'approved', 0, ?)")
        .bind(did, gid, dev.sign_pub, dh, name, this.now),
    ]);
    return { group: gid, epoch: 1 };
  }

  private async groupSelf(): Promise<Result> {
    const g = await this.group(this.dev.group_id);
    return { group: g.id, epoch: Number(g.epoch), kdf: App.kdfOut(g) };
  }

  private async groupEpoch(input: Json): Promise<Result> {
    this.requireWriter();
    const epoch = this.int(input, 'epoch', 2);
    const n = await this.run('UPDATE sync_groups SET epoch = ? WHERE id = ? AND epoch = ?', epoch, this.dev.group_id, epoch - 1);
    if (n !== 1) throw new HttpError(409, 'epoch_conflict');
    return { epoch };
  }

  // ---------------------------------------------------------------- pairing

  private async pairingStart(input: Json): Promise<Result> {
    this.requireWriter();
    const codeHash = this.str(input, 'code_hash', HEX64);
    const viewOnly = phpEmpty(field(input, 'view_only')) ? 0 : 1;
    const id = randomHex(16);
    try {
      await this.run("INSERT INTO pairings (id, group_id, code_hash, approver_id, view_only, status, created, expires) VALUES (?, ?, ?, ?, ?, 'open', ?, ?)",
        id, this.dev.group_id, codeHash, this.dev.id, viewOnly, this.now, this.now + 600000);
    } catch {
      throw new HttpError(409, 'code_in_use');
    }
    return { pairing: id, expires: this.now + 600000 };
  }

  private async pairingJoin(p: Row): Promise<Result> {
    const key = 'join:' + this.ip;
    const codeHash = this.str(p, 'code_hash', HEX64);
    const dev = p.device as Row;
    const dh = this.str(dev, 'dh_pub', B64U);
    await importP256(dh);
    const row = await this.one("SELECT * FROM pairings WHERE code_hash = ? AND status = 'open' AND expires > ?", codeHash, this.now);
    if (row === null) {
      await this.rateLimit(key, 5, 600000);
      throw new HttpError(404, 'no_pairing');
    }
    if ((await this.one('SELECT status FROM devices WHERE id = ?', dev.id)) !== null) throw new HttpError(409, 'device_exists');
    await this.db.batch([
      this.db.prepare("INSERT INTO devices (id, group_id, sign_pub, dh_pub, status, view_only, created) VALUES (?, ?, ?, ?, 'pending', ?, ?)")
        .bind(dev.id, row.group_id, dev.sign_pub, dh, Number(row.view_only), this.now),
      this.db.prepare("UPDATE pairings SET status = 'joined', new_device_id = ? WHERE id = ?").bind(dev.id, row.id),
    ]);
    const approver = await this.one('SELECT id, sign_pub, dh_pub FROM devices WHERE id = ?', row.approver_id);
    const g = await this.group(row.group_id);
    return {
      pairing: row.id,
      group: row.group_id,
      approver,
      kdf: App.kdfOut(g),
      view_only: Number(row.view_only) === 1,
      expires: Number(row.expires),
    };
  }

  private async pairingStatus(id: string, p: Row): Promise<Result> {
    const row = await this.one('SELECT * FROM pairings WHERE id = ?', id);
    if (row === null || row.new_device_id !== (p.device as Row).id) throw new HttpError(404, 'no_pairing');
    return { status: this.pairingState(row) };
  }

  private pairingState(row: Row): string {
    if ((row.status === 'open' || row.status === 'joined') && Number(row.expires) <= this.now) return 'expired';
    return row.status === 'joined' || row.status === 'open' ? 'pending' : String(row.status);
  }

  private async pairingGet(id: string): Promise<Result> {
    const row = await this.one('SELECT * FROM pairings WHERE id = ? AND group_id = ?', id, this.dev.group_id);
    if (row === null) throw new HttpError(404, 'no_pairing');
    const out: Row = {
      pairing: id, status: this.pairingState(row), view_only: Number(row.view_only) === 1,
      approver: row.approver_id, expires: Number(row.expires),
    };
    if (row.new_device_id !== null) {
      out.device = await this.one('SELECT id, sign_pub, dh_pub FROM devices WHERE id = ?', row.new_device_id);
    }
    if (row.wrapped !== null && (this.dev.id === row.new_device_id || this.dev.id === row.approver_id)) {
      out.wrapped = JSON.parse(String(row.wrapped));
      const nd = await this.one('SELECT approval FROM devices WHERE id = ?', row.new_device_id);
      out.approval = nd?.approval ?? null;
      out.kdf = App.kdfOut(await this.group(row.group_id));
    }
    return out;
  }

  private async pairingApprove(id: string, input: Json): Promise<Result> {
    this.requireWriter();
    const row = await this.one('SELECT * FROM pairings WHERE id = ? AND group_id = ?', id, this.dev.group_id);
    if (row === null || row.status !== 'joined' || Number(row.expires) <= this.now) throw new HttpError(409, 'not_joinable');
    if (row.approver_id !== this.dev.id) throw new HttpError(403, 'not_approver');
    const w = field(input, 'wrapped');
    if (!isArr(w)) throw new HttpError(400, 'bad_field', 'wrapped');
    const wrapped = { n: this.str(w, 'n', B64U), c: this.str(w, 'c', B64U) };
    const approval = this.str(input, 'approval', B64U);
    const msg = 'mmcc v1 approve\n' + row.group_id + '\n' + row.new_device_id + '\n' + (Number(row.view_only) === 1 ? '1' : '0');
    if (!(await verify(String(this.dev.sign_pub), msg, approval))) throw new HttpError(400, 'bad_approval');
    await this.db.batch([
      this.db.prepare("UPDATE pairings SET status = 'approved', wrapped = ? WHERE id = ?").bind(JSON.stringify(wrapped), id),
      this.db.prepare("UPDATE devices SET status = 'approved', approved_by = ?, approval = ?, needs_resync = 1, resync_since = ? WHERE id = ? AND status = 'pending'")
        .bind(this.dev.id, approval, this.now, row.new_device_id),
    ]);
    return { ok: true, device: row.new_device_id };
  }

  private async pairingCancel(id: string): Promise<Result> {
    const row = await this.one('SELECT * FROM pairings WHERE id = ? AND group_id = ?', id, this.dev.group_id);
    if (row === null) throw new HttpError(404, 'no_pairing');
    if (row.status === 'open' || row.status === 'joined') {
      await this.run("UPDATE pairings SET status = 'cancelled' WHERE id = ?", id);
      if (row.new_device_id !== null) {
        await this.run("DELETE FROM devices WHERE id = ? AND status = 'pending'", row.new_device_id);
      }
    }
    return { ok: true };
  }

  // ---------------------------------------------------------------- devices

  private async devices(): Promise<Result> {
    const rows = await this.all(
      "SELECT id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, needs_resync, resync_since, created, last_seen FROM devices WHERE group_id = ? AND status <> 'pending' ORDER BY created",
      this.dev.group_id,
    );
    for (const r of rows) {
      r.view_only = Number(r.view_only) === 1;
      r.needs_resync = Number(r.needs_resync) === 1;
      r.created = Number(r.created);
      r.last_seen = r.last_seen === null ? null : Number(r.last_seen);
      r.resync_since = r.resync_since === null ? null : Number(r.resync_since);
    }
    return { devices: rows, self: this.dev.id };
  }

  private async deviceRename(input: Json): Promise<Result> {
    const name = this.str(input, 'name', B64U);
    if (byteLength(name) > 2000) throw new HttpError(400, 'bad_field', 'name');
    await this.run('UPDATE devices SET name = ? WHERE id = ?', name, this.dev.id);
    return { ok: true };
  }

  private async deviceResynced(): Promise<Result> {
    await this.run('UPDATE devices SET needs_resync = 0 WHERE id = ?', this.dev.id);
    return { ok: true };
  }

  private async deviceRevoke(id: string): Promise<Result> {
    if (id !== this.dev.id) this.requireWriter();
    const target = await this.one('SELECT * FROM devices WHERE id = ? AND group_id = ?', id, this.dev.group_id);
    if (target === null) throw new HttpError(404, 'no_device');
    await this.db.batch([
      this.db.prepare("UPDATE devices SET status = 'revoked' WHERE id = ?").bind(id),
      this.db.prepare('DELETE FROM tokens WHERE device_id = ?').bind(id),
      this.db.prepare('DELETE FROM deliveries WHERE device_id = ? AND acked IS NULL').bind(id),
      this.db.prepare("UPDATE pairings SET status = 'cancelled' WHERE approver_id = ? AND status IN ('open', 'joined')").bind(id),
    ]);
    await this.deleteDeliveredPackets();
    return { ok: true };
  }

  // ---------------------------------------------------------------- packets

  private async packetUpload(body: Uint8Array): Promise<Result> {
    if (body.length > MAX_PACKET_BYTES) throw new HttpError(413, 'too_large');
    const text = (() => {
      try {
        return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
      } catch {
        throw new HttpError(400, 'bad_json');
      }
    })();
    const env = this.json(text);
    const h = this.str(env, 'h', (s) => {
      const n = byteLength(s);
      return s.startsWith('{') && s.endsWith('}') && n >= 4 && n <= 4002;
    });
    const n = this.str(env, 'n', /^[A-Za-z0-9_-]{16}$/);
    const c = this.str(env, 'c', B64U);
    const s = this.str(env, 's', B64U);
    const hdr = this.json(h);
    const dev = this.dev;
    if (field(hdr, 'v') !== 1) throw new HttpError(400, 'bad_version');
    const kind = this.str(hdr, 'kind', /^[a-z]{1,16}$/);
    if (!KINDS.includes(kind)) throw new HttpError(400, 'bad_kind');
    if (this.str(hdr, 'group', HEX32) !== dev.group_id || this.str(hdr, 'sender', HEX32) !== dev.id) {
      throw new HttpError(403, 'wrong_sender');
    }
    this.requireWriter();
    const seq = this.int(hdr, 'seq', 1);
    const pktId = this.str(hdr, 'id', HEX32);
    const epoch = this.int(hdr, 'epoch', 1);
    const g = await this.group(dev.group_id);
    if (epoch !== Number(g.epoch)) throw new HttpError(409, 'wrong_epoch');
    if (!(await verify(String(dev.sign_pub), 'mmcc v1 packet\n' + h + '\n' + n + '\n' + c, s))) {
      throw new HttpError(400, 'bad_signature');
    }
    const existing = await this.one('SELECT pid, packet_id FROM packets WHERE sender = ? AND seq = ?', dev.id, seq);
    if (existing !== null) {
      if (existing.packet_id === pktId) return { pid: Number(existing.pid), duplicate: true };
      throw new HttpError(409, 'seq_used');
    }
    const approved = (await this.all("SELECT id FROM devices WHERE group_id = ? AND status = 'approved' AND id <> ?", dev.group_id, dev.id))
      .map((r) => String(r.id));
    const to = field(hdr, 'to');
    let recipients: string[];
    if (to === null) {
      recipients = approved;
    } else if (isArr(to)) {
      const wanted = new Set(values(to).filter((x): x is string => typeof x === 'string'));
      recipients = approved.filter((id) => wanted.has(id));
    } else {
      throw new HttpError(400, 'bad_field', 'to');
    }
    const used = Number((await this.one('SELECT COALESCE(SUM(size), 0) AS s FROM packets WHERE group_id = ?', dev.group_id))?.s ?? 0);
    if (used + body.length > GROUP_QUOTA_BYTES) throw new HttpError(507, 'quota');
    if (recipients.length === 0) return { pid: null, recipients: 0 };

    let inline: string | null = text;
    let key: string | null = null;
    if (body.length > INLINE_ENV_BYTES) {
      inline = null;
      key = 'env/' + randomHex(16);
      await this.env.PACKETS.put(key, text, { httpMetadata: { contentType: 'application/json' } });
    }
    let pid: number;
    try {
      const res = await this.db.batch([
        this.db.prepare('INSERT INTO packets (group_id, sender, seq, kind, packet_id, env, env_key, size, created, expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING pid')
          .bind(dev.group_id, dev.id, seq, kind, pktId, inline, key, body.length, this.now, this.now + RETENTION_MS),
        ...recipients.map((r) => this.db.prepare('INSERT INTO deliveries (pid, device_id) SELECT pid, ? FROM packets WHERE packet_id = ?').bind(r, pktId)),
      ]);
      pid = Number((res[0].results[0] as Row).pid);
    } catch (e) {
      if (key !== null) await this.env.PACKETS.delete(key);
      if (/UNIQUE/i.test(String(e))) throw new HttpError(409, 'duplicate_packet');
      throw e;
    }
    return { pid, recipients: recipients.length };
  }

  private kindsParam(v: unknown): string[] {
    const list = typeof v === 'string' && v !== '' ? v.split(',') : isArr(v) ? values(v) : KINDS;
    const kinds = KINDS.filter((k) => list.some((x) => x === k));
    if (kinds.length === 0) throw new HttpError(400, 'bad_kinds');
    return kinds;
  }

  private async packetFetch(q: Record<string, unknown>): Promise<Result> {
    const kinds = this.kindsParam(q.kinds ?? null);
    const limit = Math.max(1, Math.min(100, q.limit === undefined || q.limit === null ? 50 : phpInt(q.limit)));
    let rows = await this.all(
      `SELECT p.pid, p.size, p.env_key FROM deliveries d JOIN packets p ON p.pid = d.pid
       WHERE d.device_id = ? AND d.acked IS NULL AND p.kind IN (SELECT value FROM json_each(?))
       ORDER BY p.pid LIMIT ?`,
      this.dev.id, JSON.stringify(kinds), limit + 1,
    );
    let more = rows.length > limit;
    rows = rows.slice(0, limit);
    // Keep the number of R2 reads per answer inside the free plan's subrequest budget.
    let inR2 = 0;
    const cut = rows.findIndex((r) => r.env_key !== null && ++inR2 > MAX_R2_PER_FETCH);
    if (cut !== -1) {
      rows = rows.slice(0, cut);
      more = true;
    }
    const resync = Number(this.dev.needs_resync) === 1;

    // Read envelopes as the answer is written, so memory stays small however big the packets are.
    const db = this.db;
    const bucket = this.env.PACKETS;
    const te = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      async start(ctl) {
        try {
          ctl.enqueue(te.encode('{"packets":['));
          let first = true;
          const emit = (pid: number, env: string) => {
            ctl.enqueue(te.encode((first ? '' : ',') + '{"pid":' + pid + ',"env":'));
            ctl.enqueue(te.encode(env));
            ctl.enqueue(te.encode('}'));
            first = false;
          };
          let i = 0;
          while (i < rows.length) {
            if (rows[i].env_key !== null) {
              const obj = await bucket.get(String(rows[i].env_key));
              // A packet deleted after the list was read is left out, as if it had gone first.
              // Pass the stored bytes straight through instead of reading them into a string (less CPU and memory).
              if (obj !== null) {
                ctl.enqueue(te.encode((first ? '' : ',') + '{"pid":' + Number(rows[i].pid) + ',"env":'));
                const reader = obj.body.getReader();
                for (;;) {
                  const { done, value } = await reader.read();
                  if (done) break;
                  ctl.enqueue(value);
                }
                ctl.enqueue(te.encode('}'));
                first = false;
              }
              i++;
              continue;
            }
            const chunk: number[] = [];
            let bytes = 0;
            while (i < rows.length && rows[i].env_key === null && (chunk.length === 0 || bytes + Number(rows[i].size) <= FETCH_CHUNK_BYTES)) {
              chunk.push(Number(rows[i].pid));
              bytes += Number(rows[i].size);
              i++;
            }
            const got = (await db.prepare('SELECT pid, env FROM packets WHERE pid IN (SELECT value FROM json_each(?))')
              .bind(JSON.stringify(chunk)).all<{ pid: number; env: string }>()).results;
            const byPid = new Map(got.map((r) => [Number(r.pid), r.env]));
            for (const pid of chunk) {
              const env = byPid.get(pid);
              if (env != null) emit(pid, env);
            }
          }
          ctl.enqueue(te.encode('],"more":' + more + ',"resync":' + resync + '}'));
          ctl.close();
        } catch (e) {
          console.error('mmcc packets fetch', e);
          ctl.error(e);
        }
      },
    });
    return new StreamedJson(stream);
  }

  private async packetAck(input: Json): Promise<Result> {
    const raw = field(input, 'pids');
    if (!isArr(raw) || values(raw).length > 1000) throw new HttpError(400, 'bad_field', 'pids');
    const pids = values(raw).filter((x): x is number => typeof x === 'number' && Number.isInteger(x));
    if (pids.length === 0) return { acked: 0 };
    const n = await this.run(
      'UPDATE deliveries SET acked = ? WHERE device_id = ? AND acked IS NULL AND pid IN (SELECT value FROM json_each(?))',
      this.now, this.dev.id, JSON.stringify(pids),
    );
    await this.deleteDeliveredPackets(pids);
    return { acked: n };
  }

  private async packetSkip(input: Json): Promise<Result> {
    const kinds = this.kindsParam(field(input, 'kinds'));
    const pids = (await this.all(
      'SELECT d.pid FROM deliveries d JOIN packets p ON p.pid = d.pid WHERE d.device_id = ? AND d.acked IS NULL AND p.kind IN (SELECT value FROM json_each(?))',
      this.dev.id, JSON.stringify(kinds),
    )).map((r) => Number(r.pid));
    let n = 0;
    for (let i = 0; i < pids.length; i += 500) {
      n += Number(((await this.packetAck({ pids: pids.slice(i, i + 500) })) as Row).acked);
    }
    return { skipped: n };
  }

  /** Delete packet rows (and their R2 objects) by pid. */
  private async dropPackets(rows: Row[]): Promise<void> {
    for (let i = 0; i < rows.length; i += 500) {
      const chunk = rows.slice(i, i + 500);
      const pids = JSON.stringify(chunk.map((r) => Number(r.pid)));
      await this.db.batch([
        this.db.prepare('DELETE FROM packets WHERE pid IN (SELECT value FROM json_each(?))').bind(pids),
        this.db.prepare('DELETE FROM deliveries WHERE pid IN (SELECT value FROM json_each(?))').bind(pids),
      ]);
      const keys = chunk.map((r) => r.env_key).filter((k): k is string => typeof k === 'string');
      if (keys.length > 0) await this.env.PACKETS.delete(keys);
    }
  }

  /** Remove packets that every recipient has acknowledged (PHP deleteDeliveredPackets()). */
  private async deleteDeliveredPackets(pids: number[] | null = null): Promise<void> {
    if (pids === null) {
      const done = await this.all('SELECT pid, env_key FROM packets WHERE NOT EXISTS (SELECT 1 FROM deliveries d WHERE d.pid = packets.pid AND d.acked IS NULL)');
      await this.dropPackets(done);
      await this.run('DELETE FROM deliveries WHERE NOT EXISTS (SELECT 1 FROM packets p WHERE p.pid = deliveries.pid)');
      return;
    }
    const done = await this.all(
      `SELECT d.pid, p.env_key FROM (
         SELECT pid FROM deliveries WHERE pid IN (SELECT value FROM json_each(?)) GROUP BY pid HAVING SUM(acked IS NULL) = 0
       ) d LEFT JOIN packets p ON p.pid = d.pid`,
      JSON.stringify(pids),
    );
    await this.dropPackets(done);
  }

  // ---------------------------------------------------------------- backup

  private serverKey(): Uint8Array {
    const k = unb64u(this.env.SERVER_KEY ?? '');
    if (k.length !== 32) throw new HttpError(500, 'server_key_missing');
    return k;
  }

  private async backupPut(input: Json): Promise<Result> {
    this.requireWriter();
    const tokenHash = this.str(input, 'token_hash', HEX64);
    const blob = this.str(input, 'blob', B64U);
    if (blob.length < 20 || blob.length > 20000) throw new HttpError(400, 'bad_field', 'blob');
    const enc = b64u(await gcmSeal(this.serverKey(), utf8(blob), String(this.dev.group_id), randomBytes(12)));
    await this.run('REPLACE INTO backups (group_id, token_hash, blob_enc, updated) VALUES (?, ?, ?, ?)',
      this.dev.group_id, tokenHash, enc, this.now);
    return { ok: true };
  }

  private async backupFetch(input: Json): Promise<Result> {
    await this.rateLimit('bk-ip:' + this.ip, 5, 600000);
    const gid = this.str(input, 'group', HEX32);
    await this.rateLimit('bk-group:' + gid, 10, 3600000);
    const token = this.str(input, 'token', B64U);
    const row = await this.one('SELECT * FROM backups WHERE group_id = ?', gid);
    if (row === null || !hashEquals(String(row.token_hash), await sha256Hex(token))) throw new HttpError(404, 'no_backup');
    const raw = unb64u(String(row.blob_enc));
    const blob = await gcmOpen(this.serverKey(), raw, gid);
    if (blob === null) throw new HttpError(500, 'backup_unreadable');
    return { blob: new TextDecoder().decode(blob), kdf: App.kdfOut(await this.group(gid)) };
  }

  private async backupDelete(): Promise<Result> {
    this.requireWriter();
    await this.run('DELETE FROM backups WHERE group_id = ?', this.dev.group_id);
    return { ok: true };
  }

  // ---------------------------------------------------------------- maintenance

  /** Hourly cleanup (PHP App::cleanup()); also runs from the Cron Trigger. */
  async cleanup(): Promise<Record<string, number>> {
    const c = await this.run('DELETE FROM challenges WHERE expires < ?', this.now);
    const t = await this.run('DELETE FROM tokens WHERE expires < ?', this.now);
    const expiredPairings = await this.all("SELECT id, new_device_id FROM pairings WHERE status IN ('open', 'joined') AND expires < ?", this.now);
    for (let i = 0; i < expiredPairings.length; i += 50) {
      await this.db.batch(expiredPairings.slice(i, i + 50).flatMap((p) => [
        this.db.prepare("UPDATE pairings SET status = 'expired' WHERE id = ?").bind(p.id),
        ...(p.new_device_id !== null ? [this.db.prepare("DELETE FROM devices WHERE id = ? AND status = 'pending'").bind(p.new_device_id)] : []),
      ]));
    }
    await this.run('DELETE FROM pairings WHERE expires < ?', this.now - 7 * DAY);
    const old = await this.all('SELECT pid, env_key FROM packets WHERE expires < ?', this.now);
    for (let i = 0; i < old.length; i += 500) {
      const chunk = old.slice(i, i + 500);
      await this.run(
        'UPDATE devices SET needs_resync = 1, resync_since = ? WHERE id IN (SELECT device_id FROM deliveries WHERE acked IS NULL AND pid IN (SELECT value FROM json_each(?)))',
        this.now, JSON.stringify(chunk.map((r) => Number(r.pid))),
      );
      await this.dropPackets(chunk);
    }
    await this.run('DELETE FROM rate_limits WHERE window_start < ?', this.now - DAY);
    return { challenges: c, tokens: t, pairings: expiredPairings.length, packets: old.length };
  }

  /**
   * Operator tool (cron key): empties one group's mailbox (packets and deliveries) and keeps the pairing
   * (group, devices, keys, approvals). "resync": "joined" (devices that were added to the group),
   * "all" or "none" marks who waits for a fresh full copy; senders see resync_since and resend.
   */
  private async adminPurge(input: Json): Promise<Result> {
    const prefix = this.str(input, 'group_prefix', /^[0-9a-f]{6,32}$/);
    const groups = await this.all('SELECT id FROM sync_groups WHERE id LIKE ?', prefix + '%');
    if (groups.length !== 1) throw new HttpError(404, 'no_group', groups.length + ' groups match');
    const gid = groups[0].id;
    const r = field(input, 'resync');
    const resync = r === null ? 'none' : String(r);
    const pkts = await this.all('SELECT pid, env_key FROM packets WHERE group_id = ?', gid);
    await this.dropPackets(pkts);
    if (resync === 'joined') {
      await this.run("UPDATE devices SET needs_resync = 1, resync_since = ? WHERE group_id = ? AND status = 'approved' AND approved_by IS NOT NULL", this.now, gid);
    } else if (resync === 'all') {
      await this.run("UPDATE devices SET needs_resync = 1, resync_since = ? WHERE group_id = ? AND status = 'approved'", this.now, gid);
    }
    // PHP's PDO hands every column back as a string here; keep the same shape.
    const s = (v: unknown) => (v === null ? null : String(v));
    const devices = (await this.all(
      'SELECT id, status, approved_by IS NOT NULL AS joined, needs_resync, resync_since, last_seen FROM devices WHERE group_id = ? ORDER BY created', gid,
    )).map((d) => ({ id: s(d.id), status: s(d.status), joined: s(d.joined), needs_resync: s(d.needs_resync), resync_since: s(d.resync_since), last_seen: s(d.last_seen) }));
    return { group: gid, packets_deleted: pkts.length, devices };
  }
}
