// Cloud Connect blind relay for Cloudflare Workers: a port of ../../src/App.php and ../../src/Move.php with
// the same HTTP API, JSON shapes, error codes, limits and retention. See ../../PROTOCOL.md. Comments name the
// PHP method each function copies; where the two can't behave the same, README.md ("Differences") says so.
import { deviceIdOf, gcmOpen, gcmSeal, importMoveKey, importP256, MoveKey, signDer, verify } from './ecdsa';
import {
  b64u, byteLength, Check, field, hashEquals, HttpError, ipKey, isArr, phpEmpty, phpInt, phpJson, randomBytes, randomHex,
  sha256Hex, unb64u, utf8, values,
} from './util';
import RELEASE_FILE from '../VERSION'; // workers/VERSION: a copy of ../VERSION (sync-version.mjs), so workers/ builds alone

export const VERSION = '1.0.0';
/** The server release (yyyy.Mdd.N) from workers/VERSION, bundled as text by the wrangler.jsonc rule. */
export const RELEASE = RELEASE_FILE.trim();
const DAY = 86400000;
const RETENTION_MS = 60 * DAY;
const MAX_PACKET_BYTES = 5 * 1024 * 1024;
const GROUP_QUOTA_BYTES = 500 * 1024 * 1024;
const KINDS = ['changes', 'snapshot', 'thumb', 'picture', 'rekey', 'request'];
const DEVICE_KINDS = ['desktop', 'android64', 'android32', 'ereader', 'other']; // PUT /v1/devices/self/kind
// a request for missing pictures or records (§3.4): small, and the one kind a view-only device may send
const MAX_REQUEST_BYTES = 64 * 1024;
/**
 * Envelopes up to this size (128 KiB) live in the D1 row; bigger ones (pictures, snapshot parts, big change batches)
 * go to R2. D1's free database limit (500 MB) is the same as the group quota, and a full database stops every write,
 * sign-ins and acks included; R2 holds 10 GB free and passes bodies through with almost no CPU.
 */
export const INLINE_ENV_BYTES = 131072;
/**
 * Inline storage is capped per group and for the whole server, well under D1's 500 MB database limit (a full database
 * stops every write on the server: sign-ins, acks, last_seen). Past either cap, envelopes go to R2 however small.
 */
const INLINE_GROUP_MAX = 64 * 1024 * 1024;
const INLINE_TOTAL_MAX = 256 * 1024 * 1024;
/** Server-wide defaults (vars MAX_GROUPS, MAX_TOTAL_BYTES; PHP config max_groups, max_total_bytes). */
const DEFAULT_MAX_GROUPS = 200;
const DEFAULT_MAX_TOTAL_BYTES = 5 * 1024 * 1024 * 1024;
/**
 * packets/fetch reads inline envelopes from D1 in pieces of at most this many bytes: a D1 result is parsed in one go
 * (about 1.5 ms of CPU per MB), and 4 MB keeps that and the isolate's memory small.
 */
const FETCH_CHUNK_BYTES = 4 * 1024 * 1024;
/**
 * At most this many R2-stored envelopes go in one GET /v1/packets answer; the rest wait for the next
 * call ("more": true). Each R2 read counts toward the free plan's 50 subrequests per request.
 */
export const MAX_R2_PER_FETCH = 20;
/**
 * At most this many envelope reads (R2 gets plus D1 queries for runs of inline envelopes) in one answer. With
 * authentication, the list query and an occasional cleanup this keeps a fetch inside 50 subrequests even when
 * inline and R2-stored packets alternate.
 */
const MAX_READS_PER_FETCH = 30;

/**
 * Bearer token lifetime. Clients keep a token until shortly before it runs out, so each sign-in (challenge, token and
 * rate-limit rows, ~14 D1 rows) happens twice a day per device instead of every hour. Revoking a device or a move still
 * deletes its tokens at once.
 */
export const TOKEN_MS = 12 * 3600000;

const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const B64U = /^[A-Za-z0-9_-]+$/;
/** A sealed device name: the same limit as PUT /v1/devices/self, wherever a name is stored (PHP B64U_NAME). */
const B64U_NAME = /^[A-Za-z0-9_-]{1,2000}$/;
/** A move proof (gkp, pwp, pwp2): b64url of 32 bytes (PHP B64U_PROOF). */
const B64U_PROOF = /^[A-Za-z0-9_-]{1,100}$/;
/** A device's signature over its key-exchange key (dh_sig, §6): DER ECDSA P-256, base64url (PHP B64U_SIG). */
const B64U_SIG = /^[A-Za-z0-9_-]{1,200}$/;

/** The text a device signs to bind its key-exchange key to its signing key (dh_sig, PROTOCOL.md §6; PHP App::dhSigText()). */
export function dhSigText(group: string, id: string, dhPub: string): string {
  return 'mmcc v1 dh-key\n' + group + '\n' + id + '\n' + dhPub;
}

/** PHP App::dhSigOk(): true when sig is signPub's signature over the dh-key text; one that doesn't decode is false. */
export async function dhSigOk(group: string, id: string, signPub: string, dhPub: string, sig: string): Promise<boolean> {
  try {
    return await verify(signPub, dhSigText(group, id, dhPub), sig);
  } catch (e) {
    if (e instanceof HttpError) return false;
    throw e;
  }
}

/** PHP App::requireDhSig(): 400 bad_signature when a given dh_sig doesn't verify for this device. */
async function requireDhSig(sig: string | null, group: string, id: string, signPub: string, dhPub: string): Promise<void> {
  if (sig !== null && !(await dhSigOk(group, id, signPub, dhPub, sig))) throw new HttpError(400, 'bad_signature', 'dh_sig does not verify');
}
/** PHP '/^.{1,10000}$/s' counts bytes. */
const ANY: Check = (s) => {
  const n = byteLength(s);
  return n >= 1 && n <= 10000;
};
/** PHP '/^\{.*\}$/sD': a JSON object as a string. */
const OBJ: Check = (s) => s.length >= 2 && s.startsWith('{') && s.endsWith('}');
/** PHP '#^https?://[^\s]{1,300}$#D': PCRE's \s is ASCII whitespace there, and {1,300} counts bytes. */
const URL_CHECK: Check = (s) => {
  const m = /^https?:\/\//.exec(s);
  if (m === null) return false;
  const rest = s.slice(m[0].length);
  const n = byteLength(rest);
  return n >= 1 && n <= 300 && !/[\t\n\v\f\r ]/.test(rest);
};

const MOVE_WINDOW_MS = 900000; // 15 minutes: longest freeze
const MOVE_KEEP_MS = 180 * DAY; // old server keeps the move record 180 days
const MOVE_ABANDON_MS = 30 * DAY; // new server abandons an import 30 days after expiry
const ROTATE_MAX_AGE_MS = 7 * DAY; // a rotate request is good for 7 days
const MOVE_MAX_DEVICES = 500;

// D1's free plan allows 100,000 rows written a day. Two things here used to write a row for nearly every request and
// took about half of that on a quiet day (measured Dec 17 2026): the per-IP request counter and the device's last_seen.
// The per-IP limit is only a brake on a flood, so it counts in this isolate's memory; the limits that guard codes and
// sign-ins (chal:, join, backup, group-create, move) still count in D1, where every isolate sees them.
const ipHits = new Map<string, { start: number; count: number }>();
const IP_HITS_MAX_KEYS = 10000;
/** last_seen is shown in the device list ("last seen"); writing it once in 5 minutes is plenty for that. */
const LAST_SEEN_EVERY_MS = 300000;
// The group quota check summed every packet of the group on each upload (2.6 million of the 5 million rows read a day
// allowed on the free plan, Dec 17 2026). The sum is kept per isolate and measured again after 10 minutes, or at once
// when the group could be near its quota.
const groupUsed = new Map<string, { bytes: number; inline: number; at: number }>();
const GROUP_USED_TTL_MS = 600000;
/** The same for the whole server (every packet, and those stored inline in D1). */
let serverUsed: { bytes: number; inline: number; at: number } | null = null;

/** Counts a request from `ip` in this isolate; false when it is over `max` in the window. */
export function ipAllowed(ip: string, now: number, max: number, windowMs: number): boolean {
  const h = ipHits.get(ip);
  if (h === undefined || now - h.start >= windowMs) {
    if (h === undefined && ipHits.size >= IP_HITS_MAX_KEYS) {
      for (const [k, v] of ipHits) if (now - v.start >= windowMs) ipHits.delete(k);
      if (ipHits.size >= IP_HITS_MAX_KEYS) ipHits.clear();
    }
    ipHits.set(ip, { start: now, count: 1 });
    return true;
  }
  if (h.count >= max) return false;
  h.count++;
  return true;
}

export interface Env {
  DB: D1Database;
  PACKETS: R2Bucket;
  SERVER_KEY?: string;
  CRON_KEY?: string;
  /** P-256 private key, base64url PKCS#8 DER: signs move receipts (PHP config move_key). */
  MOVE_KEY?: string;
  /** This server's own address, e.g. https://example.workers.dev (PHP config public_url). */
  PUBLIC_URL?: string;
  /** Server-wide limits (PHP config max_groups, max_total_bytes): defaults 200 groups and 5 GB of stored packets. */
  MAX_GROUPS?: string;
  MAX_TOTAL_BYTES?: string;
  MMCC_TEST_MODE?: string;
  /** Self-update (src/update.ts): Cloudflare API token for this Worker only, account id, Worker name, on/off, level. */
  CF_DEPLOY_TOKEN?: string;
  CF_ACCOUNT_ID?: string;
  CF_SCRIPT_NAME?: string;
  AUTO_UPDATE?: string;
  AUTO_UPDATE_LEVEL?: string;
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
    this.ip = ipKey(ip); // an IPv6 address counts by its /64
    this.device = null;
    try {
      const pos = path.indexOf('/v1/');
      if (pos === -1) throw new HttpError(404, 'not_found');
      path = path.slice(pos);
      // clients upload pictures 4 at a time; counted in memory, not in D1 (see ipAllowed)
      if (!ipAllowed(this.ip, this.now, 3000, 60000)) throw new HttpError(429, 'rate_limited');
      // (No cleanup inside requests here, unlike PHP: the hourly Cron Trigger always runs it.)
      return [200, await this.route(method, path, body, query, headers)];
    } catch (e) {
      if (e instanceof HttpError) {
        // PHP: ['error' => ..., 'message' => ...] + $e->extra (error and message first, never replaced)
        const out: Row = { error: e.err, message: e.message };
        for (const [k, v] of Object.entries(e.extra)) if (!(k in out)) out[k] = v;
        return [e.status, out];
      }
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
    if (m === 'GET' && r === 'server') return this.serverInfo();
    if (m === 'POST' && r === 'move/prepare-in') return this.movePrepareIn(this.json(body));
    if (m === 'POST' && r === 'move/activate-in') return this.moveActivateIn(this.json(body));
    if (m === 'POST' && r === 'move/abandon-in') return this.moveAbandonIn(this.json(body));
    if (m === 'POST' && r === 'move/revert-out') return this.moveRevertOut(await this.signed(path, body));
    if (m === 'POST' && r === 'move/lookup') return this.moveLookup(await this.signed(path, body));
    if (m === 'POST' && r === 'move/commit-out') {
      const repeat = await this.moveCommitRepeat(this.json(body));
      if (repeat !== null) return repeat;
    }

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
    if (m === 'PUT' && r === 'devices/self/kind') return this.deviceKind(this.json(body));
    if (m === 'PUT' && r === 'devices/self/dh-sig') return this.deviceDhSig(this.json(body));
    if (m === 'POST' && (mm = /^devices\/([0-9a-f]{32})\/revoke$/.exec(r))) return this.deviceRevoke(mm[1]);
    if (m === 'POST' && r === 'packets') return this.packetUpload(body);
    if (m === 'GET' && r === 'packets') return this.packetFetch(q);
    if (m === 'POST' && r === 'packets/ack') return this.packetAck(this.json(body));
    if (m === 'POST' && r === 'packets/skip') return this.packetSkip(this.json(body));
    if (m === 'PUT' && r === 'backup') return this.backupPut(this.json(body));
    if (m === 'DELETE' && r === 'backup') return this.backupDelete();
    if (m === 'POST' && r === 'move/prepare-out') return this.movePrepareOut(this.json(body));
    if (m === 'POST' && r === 'move/commit-out') return this.moveCommitOut(this.json(body));
    if (m === 'POST' && r === 'move/abort-out') return this.moveAbortOut(this.json(body));
    if (m === 'POST' && (mm = /^devices\/([0-9a-f]{32})\/rotate-request$/.exec(r))) return this.rotateRequest(mm[1], this.json(body));
    if (m === 'POST' && r === 'devices/rotate') return this.rotate(this.json(body));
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

  /** PHP App::optDhSig(): the optional "dh_sig": null when absent or null, else 400 bad_field if malformed. */
  private optDhSig(a: unknown): string | null {
    return field(a, 'dh_sig') === null ? null : this.str(a, 'dh_sig', B64U_SIG);
  }

  /** Signed request (PHP App::signed()): {"p": payload-json-string, "s": sig}. Key = payload.device.sign_pub. */
  private async signed(path: string, body: Uint8Array): Promise<Row> {
    const outer = this.json(body);
    const p = this.str(outer, 'p', OBJ);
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

  /**
   * Counts one request for `key`; 429 once `max` requests were counted in the window (PHP App::rateLimit()). One
   * statement, so parallel requests can't all read the same count: a new or expired window starts at 1, otherwise the
   * count goes up to max + 1 and stays there, and an answer above max is refused.
   */
  private async rateLimit(key: string, max: number, windowMs: number): Promise<void> {
    const cut = this.now - windowMs; // a window that started at or before this has ended
    const row = await this.one(
      `INSERT INTO rate_limits (k, window_start, count) VALUES (?, ?, 1)
       ON CONFLICT(k) DO UPDATE SET count = CASE WHEN window_start <= ? THEN 1 WHEN count > ? THEN count ELSE count + 1 END,
                                    window_start = CASE WHEN window_start <= ? THEN ? ELSE window_start END
       RETURNING count`,
      key, this.now, cut, max, cut, this.now,
    );
    if (Number(row?.count ?? 0) > max) throw new HttpError(429, 'rate_limited');
  }

  /** The cron key, in the X-Cron-Key header only: a key in the URL would land in the Workers logs. */
  private requireCronKey(_q: Record<string, unknown>, headers: Record<string, string>): void {
    const key = this.env.CRON_KEY ?? '';
    const given = headers['x-cron-key'] ?? '';
    if (key === '' || !hashEquals(key, given)) throw new HttpError(403, 'forbidden');
  }

  private static limit(v: string | undefined, dflt: number): number {
    return v !== undefined && /^\d{1,16}$/.test(v) && Number(v) > 0 ? Number(v) : dflt;
  }

  private maxGroups(): number {
    return App.limit(this.env.MAX_GROUPS, DEFAULT_MAX_GROUPS);
  }

  private maxTotalBytes(): number {
    return App.limit(this.env.MAX_TOTAL_BYTES, DEFAULT_MAX_TOTAL_BYTES);
  }

  /** Bytes of all stored packets (and those inline in D1), kept per isolate for 10 minutes; measured again near the cap. */
  private async serverTotals(adding: number): Promise<{ bytes: number; inline: number; at: number }> {
    if (serverUsed === null || this.now < serverUsed.at || this.now - serverUsed.at >= GROUP_USED_TTL_MS
      || serverUsed.bytes + adding > 0.9 * this.maxTotalBytes()) {
      const r = await this.one('SELECT COALESCE(SUM(size), 0) AS s, COALESCE(SUM(CASE WHEN env_key IS NULL THEN size ELSE 0 END), 0) AS i FROM packets');
      serverUsed = { bytes: Number(r?.s ?? 0), inline: Number(r?.i ?? 0), at: this.now };
    }
    return serverUsed;
  }

  /** 507 server_full when this server already holds MAX_GROUPS groups or MAX_TOTAL_BYTES of packets. */
  private async requireRoomForGroup(): Promise<void> {
    const n = Number((await this.one('SELECT COUNT(*) AS n FROM sync_groups'))?.n ?? 0);
    if (n >= this.maxGroups() || (await this.serverTotals(0)).bytes >= this.maxTotalBytes()) {
      throw new HttpError(507, 'server_full', 'this server takes no more groups');
    }
  }

  private async authenticate(headers: Record<string, string>): Promise<void> {
    const h = headers['authorization'] ?? '';
    const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(h);
    if (!m) throw new HttpError(401, 'no_token');
    const row = await this.one(
      `SELECT d.*, g.state AS group_state FROM tokens t JOIN devices d ON d.id = t.device_id JOIN sync_groups g ON g.id = d.group_id
       WHERE t.token_hash = ? AND t.expires > ?`,
      await sha256Hex(m[1]), this.now,
    );
    if (row === null || row.status !== 'approved' || !(row.group_state === 'active' || row.group_state === 'moving_out')) {
      throw new HttpError(401, 'bad_token');
    }
    if (row.group_state === 'moving_out' && (await this.liveMoveOut(String(row.group_id))) === null) {
      row.group_state = 'active'; // the freeze ran out: the move counts as aborted
    }
    this.device = row;
    if (row.last_seen === null || this.now - Number(row.last_seen) > LAST_SEEN_EVERY_MS) {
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
    const row = await this.one('SELECT d.status, g.state FROM devices d LEFT JOIN sync_groups g ON g.id = d.group_id WHERE d.id = ?', dev);
    if (row === null && (await this.deviceMovedAway(dev))) throw new HttpError(410, 'group_moved');
    if (row === null || row.status !== 'approved' || !(row.state === 'active' || row.state === 'moving_out')) {
      throw new HttpError(403, 'not_approved');
    }
    // Counted only for a device that exists (a random id writes no D1 row), and per device and address.
    await this.rateLimit('chal:' + dev + ':' + this.ip, 30, 60000);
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
    const d = await this.one('SELECT d.*, g.state AS group_state FROM devices d LEFT JOIN sync_groups g ON g.id = d.group_id WHERE d.id = ?', dev);
    if (d === null || d.status !== 'approved' || !(d.group_state === 'active' || d.group_state === 'moving_out')) {
      throw new HttpError(403, 'not_approved');
    }
    if (!(await verify(String(d.sign_pub), 'mmcc v1 auth\n' + c + '\n' + dev, sig))) throw new HttpError(401, 'bad_signature');
    const token = b64u(randomBytes(32));
    const exp = this.now + TOKEN_MS;
    await this.run('INSERT INTO tokens (token_hash, device_id, expires) VALUES (?, ?, ?)', await sha256Hex(token), dev, exp);
    const out: Row = { token, expires: exp };
    if (d.rotate_request !== null) out.rotate = JSON.parse(String(d.rotate_request));
    return out;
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
    const name = field(dev, 'name') !== null ? this.str(dev, 'name', B64U_NAME) : null;
    const dhSig = this.optDhSig(dev);
    await requireDhSig(dhSig, gid, String(did), String(dev.sign_pub), dh);
    if ((await this.one('SELECT id FROM sync_groups WHERE id = ?', gid)) !== null
      || (await this.one('SELECT id FROM devices WHERE id = ?', did)) !== null) {
      throw new HttpError(409, 'exists');
    }
    await this.requireRoomForGroup();
    await this.db.batch([
      this.db.prepare('INSERT INTO sync_groups (id, epoch, kdf, created) VALUES (?, 1, ?, ?)')
        .bind(gid, JSON.stringify({ alg: 'pbkdf2-sha256', iter, salt }), this.now),
      this.db.prepare("INSERT INTO devices (id, group_id, sign_pub, dh_pub, name, status, view_only, created, dh_sig) VALUES (?, ?, ?, ?, ?, 'approved', 0, ?, ?)")
        .bind(did, gid, dev.sign_pub, dh, name, this.now, dhSig),
    ]);
    return { group: gid, epoch: 1 };
  }

  private async groupSelf(): Promise<Result> {
    const g = await this.group(this.dev.group_id);
    return { group: g.id, epoch: Number(g.epoch), kdf: App.kdfOut(g) };
  }

  private async groupEpoch(input: Json): Promise<Result> {
    this.requireWriter();
    this.requireNotMoving();
    const epoch = this.int(input, 'epoch', 2);
    const n = await this.run('UPDATE sync_groups SET epoch = ? WHERE id = ? AND epoch = ?', epoch, this.dev.group_id, epoch - 1);
    if (n !== 1) throw new HttpError(409, 'epoch_conflict');
    return { epoch };
  }

  // ---------------------------------------------------------------- pairing

  private async pairingStart(input: Json): Promise<Result> {
    this.requireWriter();
    this.requireNotMoving();
    const codeHash = this.str(input, 'code_hash', HEX64);
    const viewOnly = phpEmpty(field(input, 'view_only')) ? 0 : 1;
    await this.rateLimit('pair:' + this.dev.id, 20, 3600000); // rows stay 7 days; a code clash is an oracle
    const id = randomHex(16);
    try {
      await this.run("INSERT INTO pairings (id, group_id, code_hash, approver_id, view_only, status, created, expires) VALUES (?, ?, ?, ?, ?, 'open', ?, ?)",
        id, this.dev.group_id, codeHash, this.dev.id, viewOnly, this.now, this.now + 600000);
    } catch (e) {
      // Only the unique code index means "in use"; a refused write (daily limit, full database) is the server's error.
      if (!/UNIQUE/i.test(String(e))) throw e;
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
    const dhSig = this.optDhSig(dev);
    // Every try counts before the lookup (parallel guesses can't pass the limit); a right code gives its try back.
    await this.rateLimit(key, 5, 600000);
    const row = await this.one("SELECT * FROM pairings WHERE code_hash = ? AND status = 'open' AND expires > ?", codeHash, this.now);
    if (row === null) throw new HttpError(404, 'no_pairing');
    await this.run('UPDATE rate_limits SET count = count - 1 WHERE k = ? AND count > 0', key);
    await requireDhSig(dhSig, String(row.group_id), String(dev.id), String(dev.sign_pub), dh);
    if ((await this.one('SELECT status FROM devices WHERE id = ?', dev.id)) !== null) throw new HttpError(409, 'device_exists');
    // Only while still open: of two joins with the same code one wins, and the other leaves no pending row.
    let res: D1Result[];
    try {
      res = await this.db.batch([
        this.db.prepare("UPDATE pairings SET status = 'joined', new_device_id = ? WHERE id = ? AND status = 'open'").bind(dev.id, row.id),
        this.db.prepare(`INSERT INTO devices (id, group_id, sign_pub, dh_pub, status, view_only, created, dh_sig)
                         SELECT ?, ?, ?, ?, 'pending', ?, ?, ? WHERE EXISTS (SELECT 1 FROM pairings WHERE id = ? AND status = 'joined' AND new_device_id = ?)`)
          .bind(dev.id, row.group_id, dev.sign_pub, dh, Number(row.view_only), this.now, dhSig, row.id, dev.id),
      ]);
    } catch (e) {
      if (/UNIQUE/i.test(String(e))) throw new HttpError(409, 'device_exists');
      throw e;
    }
    if ((res[0].meta.changes ?? 0) !== 1) throw new HttpError(404, 'no_pairing');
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
    this.requireNotMoving();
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
    const rows = await this.deviceList();
    return { devices: rows, self: this.dev.id, rev: await App.devicesRev(rows) };
  }

  /** The group's device list as GET /v1/devices gives it to this device. */
  private async deviceList(): Promise<Row[]> {
    const gid = this.dev.group_id;
    const rows = await this.all(
      `SELECT id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, needs_resync, resync_since, created, last_seen, kind, holds_all, dh_sig, rotate_request
       FROM devices WHERE group_id = ? AND status <> 'pending'
       UNION ALL
       SELECT id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, 0, NULL, created, NULL, NULL, NULL, dh_sig, NULL
       FROM retired_devices WHERE group_id = ? ORDER BY created, id`,
      gid, gid,
    );
    for (const r of rows) {
      if (r.id === this.dev.id && r.rotate_request !== null) {
        r.rotate = JSON.parse(String(r.rotate_request)); // a writer asks this device to make a new key
      }
      delete r.rotate_request;
      r.view_only = Number(r.view_only) === 1;
      r.needs_resync = Number(r.needs_resync) === 1;
      r.created = Number(r.created);
      r.last_seen = r.last_seen === null ? null : Number(r.last_seen);
      r.resync_since = r.resync_since === null ? null : Number(r.resync_since);
      r.holds_all = r.holds_all === null ? null : Number(r.holds_all) === 1;
    }
    return rows;
  }

  /**
   * "rev" of GET /v1/devices and "devices_rev" of a packets peek (PROTOCOL.md §7.3): SHA-256 hex of the list's JSON
   * without last_seen, so it changes when anything a client shows or checks changes, and not every 5 minutes.
   * Clients only compare it with the last value from the same server.
   */
  private static async devicesRev(rows: Row[]): Promise<string> {
    return sha256Hex(JSON.stringify(rows.map((r) => {
      const { last_seen: _, ...rest } = r;
      return rest;
    })));
  }

  private async deviceRename(input: Json): Promise<Result> {
    const name = this.str(input, 'name', B64U);
    if (byteLength(name) > 2000) throw new HttpError(400, 'bad_field', 'name');
    await this.run('UPDATE devices SET name = ? WHERE id = ?', name, this.dev.id);
    return { ok: true };
  }

  /**
   * PUT /v1/devices/self/dh-sig (PHP App::deviceDhSig()): a device signs its own key-exchange key; checked against the
   * row's own keys and group, no write when unchanged, frozen while the group moves.
   */
  private async deviceDhSig(input: Json): Promise<Result> {
    this.requireNotMoving();
    const sig = this.str(input, 'dh_sig', B64U_SIG);
    const d = this.dev;
    if (!(await dhSigOk(String(d.group_id), String(d.id), String(d.sign_pub), String(d.dh_pub), sig))) {
      throw new HttpError(400, 'bad_signature', 'dh_sig does not verify');
    }
    if (d.dh_sig !== sig) await this.run('UPDATE devices SET dh_sig = ? WHERE id = ?', sig, d.id);
    return { ok: true };
  }

  /** What this device is, for choosing who sends a full copy (PROTOCOL.md §6 step 6). View-only devices too. */
  private async deviceKind(input: Json): Promise<Result> {
    const kind = field(input, 'kind');
    if (typeof kind !== 'string' || !DEVICE_KINDS.includes(kind)) throw new HttpError(400, 'bad_field', 'bad or missing field: kind');
    const all = field(input, 'holds_all');
    if (typeof all !== 'boolean') throw new HttpError(400, 'bad_field', 'bad or missing field: holds_all');
    await this.run('UPDATE devices SET kind = ?, holds_all = ? WHERE id = ?', kind, all ? 1 : 0, this.dev.id);
    return { ok: true };
  }

  private async deviceResynced(): Promise<Result> {
    await this.run('UPDATE devices SET needs_resync = 0 WHERE id = ?', this.dev.id);
    return { ok: true };
  }

  private async deviceRevoke(id: string): Promise<Result> {
    if (id !== this.dev.id) this.requireWriter();
    this.requireNotMoving();
    const target = await this.one('SELECT * FROM devices WHERE id = ? AND group_id = ?', id, this.dev.group_id);
    if (target === null) throw new HttpError(404, 'no_device');
    // A rotated row stays rotated (it approved its successor's key; see PHP deviceRevoke), a revoked row stays revoked.
    if (!(target.status === 'approved' || target.status === 'pending')) {
      throw new HttpError(409, 'not_revocable', 'the device is ' + String(target.status));
    }
    await this.db.batch([
      this.db.prepare("UPDATE devices SET status = 'revoked' WHERE id = ?").bind(id),
      this.db.prepare('DELETE FROM tokens WHERE device_id = ?').bind(id),
      this.db.prepare('DELETE FROM deliveries WHERE device_id = ? AND acked IS NULL').bind(id),
      ...this.cancelPairingsOf(id),
    ]);
    await this.deleteDeliveredPackets();
    return { ok: true };
  }

  /** Cancels the open pairings a device started, and removes the devices that joined them and wait (pending). */
  private cancelPairingsOf(approver: unknown): D1PreparedStatement[] {
    return [
      this.db.prepare(`DELETE FROM devices WHERE status = 'pending' AND id IN
                       (SELECT new_device_id FROM pairings WHERE approver_id = ? AND status IN ('open', 'joined') AND new_device_id IS NOT NULL)`).bind(approver),
      this.db.prepare("UPDATE pairings SET status = 'cancelled' WHERE approver_id = ? AND status IN ('open', 'joined')").bind(approver),
    ];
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
    if (kind === 'request') {
      if (body.length > MAX_REQUEST_BYTES) throw new HttpError(413, 'too_large');
    } else {
      this.requireWriter();
    }
    this.requireNotMoving();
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
    const gid = String(dev.group_id);
    let used = groupUsed.get(gid);
    if (used === undefined || this.now < used.at || this.now - used.at >= GROUP_USED_TTL_MS || used.bytes + body.length > GROUP_QUOTA_BYTES * 0.8) {
      const r = await this.one(
        'SELECT COALESCE(SUM(size), 0) AS s, COALESCE(SUM(CASE WHEN env_key IS NULL THEN size ELSE 0 END), 0) AS i FROM packets WHERE group_id = ?', gid,
      );
      used = { bytes: Number(r?.s ?? 0), inline: Number(r?.i ?? 0), at: this.now };
      groupUsed.set(gid, used);
    }
    if (used.bytes + body.length > GROUP_QUOTA_BYTES) throw new HttpError(507, 'quota');
    const all = recipients.length === 0 ? null : await this.serverTotals(body.length);
    if (all !== null && all.bytes + body.length > this.maxTotalBytes()) throw new HttpError(507, 'server_full', 'this server is full');
    if (all === null) return { pid: null, recipients: 0 };

    // Small envelopes live in the D1 row while the group's and the server's inline totals have room; the rest in R2.
    const toD1 = body.length <= INLINE_ENV_BYTES && used.inline + body.length <= INLINE_GROUP_MAX && all.inline + body.length <= INLINE_TOTAL_MAX;
    const inline: string | null = toD1 ? text : null;
    const key: string | null = toD1 ? null : 'env/' + randomHex(16);
    if (key !== null) await this.env.PACKETS.put(key, text, { httpMetadata: { contentType: 'application/json' } });
    let pid: number;
    try {
      const res = await this.db.batch([
        this.db.prepare('INSERT INTO packets (group_id, sender, seq, kind, packet_id, env, env_key, size, created, expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING pid')
          .bind(dev.group_id, dev.id, seq, kind, pktId, inline, key, body.length, this.now, this.now + RETENTION_MS),
        ...recipients.map((r) => this.db.prepare('INSERT INTO deliveries (pid, device_id) SELECT pid, ? FROM packets WHERE packet_id = ?').bind(r, pktId)),
      ]);
      pid = Number((res[0].results[0] as Row).pid);
    } catch (e) {
      // The batch may have committed before the error reached us (a lost answer): keep the object if its row is there.
      if (key !== null && (await this.one('SELECT pid FROM packets WHERE env_key = ? AND packet_id = ?', key, pktId)) === null) {
        await this.env.PACKETS.delete(key).catch((e2) => console.error('mmcc r2 delete', e2));
      }
      if (/UNIQUE/i.test(String(e))) throw new HttpError(409, 'duplicate_packet');
      throw e;
    }
    used.bytes += body.length;
    all.bytes += body.length;
    if (toD1) {
      used.inline += body.length;
      all.inline += body.length;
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
    if (q.peek === '1' || q.peek === 'true') return this.packetPeek(kinds);
    const limit = Math.max(1, Math.min(100, q.limit === undefined || q.limit === null ? 50 : phpInt(q.limit)));
    let rows = await this.all(
      `SELECT p.pid, p.size, p.env_key FROM deliveries d JOIN packets p ON p.pid = d.pid
       WHERE d.device_id = ? AND d.acked IS NULL AND p.kind IN (SELECT value FROM json_each(?))
       ORDER BY d.pid LIMIT ?`,
      this.dev.id, JSON.stringify(kinds), limit + 1,
    );
    let more = rows.length > limit;
    rows = rows.slice(0, limit);
    // Plan the reads: one R2 get per R2-stored envelope, one D1 query per run of inline envelopes (up to
    // FETCH_CHUNK_BYTES). Keep the R2 gets and all reads together inside the free plan's subrequest budget;
    // the rest waits for the next call ("more": true).
    const parts: ({ key: string; pid: number } | { pids: number[] })[] = [];
    let r2Reads = 0;
    let chunkBytes = 0;
    for (const r of rows) {
      const pid = Number(r.pid);
      const last = parts[parts.length - 1];
      if (r.env_key !== null) {
        if (r2Reads + 1 > MAX_R2_PER_FETCH || parts.length + 1 > MAX_READS_PER_FETCH) {
          more = true;
          break;
        }
        r2Reads++;
        parts.push({ key: String(r.env_key), pid });
      } else if (last !== undefined && 'pids' in last && chunkBytes + Number(r.size) <= FETCH_CHUNK_BYTES) {
        last.pids.push(pid);
        chunkBytes += Number(r.size);
      } else {
        if (parts.length + 1 > MAX_READS_PER_FETCH) {
          more = true;
          break;
        }
        parts.push({ pids: [pid] });
        chunkBytes = Number(r.size);
      }
    }
    const resync = Number(this.dev.needs_resync) === 1;

    // Read envelopes as the answer is written, and only as fast as the client takes them (pull: one piece per call),
    // so memory stays small however big the packets are and however slow the client is.
    const db = this.db;
    const bucket = this.env.PACKETS;
    const te = new TextEncoder();
    const lost: { key: string; pid: number }[] = [];
    let next = 0;
    let started = false;
    let first = true;
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    const head = (pid: number) => {
      const s = (first ? '' : ',') + '{"pid":' + pid + ',"env":';
      first = false;
      return te.encode(s);
    };
    const stream = new ReadableStream<Uint8Array>({
      pull: async (ctl) => {
        try {
          if (!started) {
            started = true;
            ctl.enqueue(te.encode('{"packets":['));
            return;
          }
          if (reader !== null) {
            // Pass the stored bytes straight through instead of reading them into a string (less CPU and memory).
            const { done, value } = await reader.read();
            if (!done) {
              ctl.enqueue(value);
              return;
            }
            reader = null;
            ctl.enqueue(te.encode('}'));
            return;
          }
          if (next >= parts.length) {
            ctl.enqueue(te.encode('],"more":' + more + ',"resync":' + resync + '}'));
            ctl.close();
            if (lost.length > 0) this.waitUntil(this.dropLostEnvelopes(lost).catch((e) => console.error('mmcc lost envelopes', e)));
            return;
          }
          const part = parts[next++];
          if ('key' in part) {
            const obj = await bucket.get(part.key);
            if (obj === null) {
              // Deleted after the list was read (it went first), or lost: dropLostEnvelopes() tells the two apart.
              lost.push(part);
              return; // pull is called again: nothing was queued
            }
            ctl.enqueue(head(part.pid));
            reader = obj.body.getReader();
            return;
          }
          const got = (await db.prepare('SELECT pid, env FROM packets WHERE pid IN (SELECT value FROM json_each(?))')
            .bind(JSON.stringify(part.pids)).all<{ pid: number; env: string }>()).results;
          const byPid = new Map(got.map((r) => [Number(r.pid), r.env]));
          let text = '';
          for (const pid of part.pids) {
            const env = byPid.get(pid);
            if (env != null) {
              text += (first ? '' : ',') + '{"pid":' + pid + ',"env":' + env + '}';
              first = false;
            }
          }
          if (text !== '') ctl.enqueue(te.encode(text));
        } catch (e) {
          console.error('mmcc packets fetch', e);
          ctl.error(e);
        }
      },
      cancel: async () => {
        await reader?.cancel().catch(() => {});
      },
    }, { highWaterMark: 1 });
    return new StreamedJson(stream);
  }

  /**
   * GET /v1/packets?peek=1 (PROTOCOL.md §7.3): whether anything of these kinds waits, without the envelopes, and the
   * device list's rev, so an idle sync is one request. Stops at the first waiting delivery (no ORDER BY, no COUNT).
   */
  private async packetPeek(kinds: string[]): Promise<Result> {
    const [waiting, rows] = await Promise.all([
      this.one(
        `SELECT 1 AS x FROM deliveries d JOIN packets p ON p.pid = d.pid
         WHERE d.device_id = ? AND d.acked IS NULL AND p.kind IN (SELECT value FROM json_each(?)) LIMIT 1`,
        this.dev.id, JSON.stringify(kinds),
      ),
      this.deviceList(),
    ]);
    return { packets: [], more: waiting !== null, resync: Number(this.dev.needs_resync) === 1, devices_rev: await App.devicesRev(rows) };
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
      'SELECT d.pid FROM deliveries d JOIN packets p ON p.pid = d.pid WHERE d.device_id = ? AND d.acked IS NULL AND p.kind IN (SELECT value FROM json_each(?)) ORDER BY d.pid',
      this.dev.id, JSON.stringify(kinds),
    )).map((r) => Number(r.pid));
    let n = 0;
    for (let i = 0; i < pids.length; i += 500) {
      n += Number(((await this.packetAck({ pids: pids.slice(i, i + 500) })) as Row).acked);
    }
    return { skipped: n };
  }

  /**
   * Delete packet rows (and their R2 objects) by pid. The rows go first; an R2 delete that fails only leaves an
   * object behind for the daily sweep (sweepR2()), so the caller's answer doesn't fail after the rows are gone.
   */
  private async dropPackets(rows: Row[]): Promise<void> {
    for (let i = 0; i < rows.length; i += 500) {
      const chunk = rows.slice(i, i + 500);
      const pids = JSON.stringify(chunk.map((r) => Number(r.pid)));
      await this.db.batch([
        this.db.prepare('DELETE FROM packets WHERE pid IN (SELECT value FROM json_each(?))').bind(pids),
        this.db.prepare('DELETE FROM deliveries WHERE pid IN (SELECT value FROM json_each(?))').bind(pids),
      ]);
      const keys = chunk.map((r) => r.env_key).filter((k): k is string => typeof k === 'string');
      if (keys.length > 0) await this.env.PACKETS.delete(keys).catch((e) => console.error('mmcc r2 delete', e));
    }
  }

  /**
   * Envelopes a fetch found missing in R2. A packet deleted after the fetch's list was read is simply gone; a packet
   * whose row is still there with the same key lost its body (an upload cut off between the R2 write and a retry, a
   * failed write): it can never be delivered, so it is dropped and its waiting devices get a full copy (as for a packet
   * that expired), instead of leaving that pid out of every answer until it expires.
   */
  private async dropLostEnvelopes(lost: { key: string; pid: number }[]): Promise<void> {
    const rows = await this.all('SELECT pid, env_key FROM packets WHERE pid IN (SELECT value FROM json_each(?))', JSON.stringify(lost.map((l) => l.pid)));
    const gone = rows.filter((r) => lost.some((l) => l.pid === Number(r.pid) && l.key === r.env_key));
    if (gone.length === 0) return;
    for (const r of gone) if ((await this.env.PACKETS.head(String(r.env_key))) !== null) return; // there after all: leave it
    await this.run(
      'UPDATE devices SET needs_resync = 1, resync_since = ? WHERE id IN (SELECT device_id FROM deliveries WHERE acked IS NULL AND pid IN (SELECT value FROM json_each(?)))',
      this.now, JSON.stringify(gone.map((r) => Number(r.pid))),
    );
    await this.dropPackets(gone);
    console.error('mmcc dropped packets whose R2 object is missing', JSON.stringify(gone.map((r) => Number(r.pid))));
  }

  /**
   * Daily (from the cleanup at 03:xx UTC): R2 objects under env/ with no packets row, left when an isolate stopped
   * between the R2 write and the D1 batch, or when an R2 delete failed. Up to 8 pages of 500 from a random point (and
   * from the start when the end comes first); objects younger than an hour are left alone (an upload in progress).
   */
  private async sweepR2(): Promise<number> {
    let deleted = 0;
    let cursor: string | undefined;
    let startAfter: string | undefined = 'env/' + randomHex(16);
    let wrapped = false;
    const live = new Set((await this.all('SELECT env_key FROM packets WHERE env_key IS NOT NULL')).map((r) => String(r.env_key)));
    for (let page = 0; page < 8; page++) {
      const list = await this.env.PACKETS.list({ prefix: 'env/', limit: 500, ...(cursor !== undefined ? { cursor } : startAfter !== undefined ? { startAfter } : {}) });
      const orphans = list.objects.filter((o) => this.now - o.uploaded.getTime() > 3600000 && !live.has(o.key)).map((o) => o.key);
      if (orphans.length > 0) {
        await this.env.PACKETS.delete(orphans);
        deleted += orphans.length;
      }
      if (list.truncated) {
        cursor = list.cursor;
        continue;
      }
      if (wrapped || startAfter === undefined) break;
      wrapped = true;
      cursor = undefined;
      startAfter = undefined;
    }
    return deleted;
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
    this.requireNotMoving();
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
    // No per-group limit: the token is 256 bits, and a per-group count let anyone who knows a group id lock its recovery.
    const gid = this.str(input, 'group', HEX32);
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
    this.requireNotMoving();
    await this.run('DELETE FROM backups WHERE group_id = ?', this.dev.group_id);
    return { ok: true };
  }

  // ---------------------------------------------------------------- move (PHP src/Move.php)
  //
  // Moving a sync group to another server (PROTOCOL.md §11, docs/server-move-design.md) and changing a
  // device's key (§11.5). The servers never call each other: the device carries each server's signed
  // receipt to the other. Old server (role "out"): prepare-out → commit-out (needs new's prepared-in) →
  // revert-out (needs new's abandoned-in). New server (role "in"): prepare-in → activate-in (needs old's
  // committed-out) | abandon-in. A D1 batch stands in for each PHP transaction; lists of ids go to SQL as
  // one JSON parameter (json_each) to stay inside D1's queries-per-request budget.

  private publicUrl(): string | null {
    const u = (this.env.PUBLIC_URL ?? '').replace(/\/+$/, '');
    return u === '' ? null : u;
  }

  /** PHP Move::moveKey(): null without MOVE_KEY or PUBLIC_URL. */
  private async moveKey(): Promise<MoveKey | null> {
    const raw = this.env.MOVE_KEY ?? '';
    if (raw === '' || this.publicUrl() === null) return null;
    return importMoveKey(raw);
  }

  private async requireMove(): Promise<MoveKey> {
    const k = await this.moveKey();
    if (k === null) throw new HttpError(501, 'move_unsupported');
    return k;
  }

  private async serverInfo(): Promise<Result> {
    const k = await this.moveKey();
    const out: Record<string, unknown> = { version: VERSION, url: this.publicUrl(), sign_pub: k?.spki ?? null, move: k !== null,
      device_kind: true, // PUT /v1/devices/self/kind and "kind"/"holds_all" in GET /v1/devices
      dh_sig: true, // "dh_sig" kept and checked on join, rotate and PUT /v1/devices/self/dh-sig (§6)
      move_pwp2: true }; // move orders may carry pwp2 instead of (or with) pwp (§11.2)
    // Optional, informational, as in PHP's Move::serverInfo().
    if (/^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(RELEASE)) out.release = RELEASE;
    return out;
  }

  /** Receipt: {"r": JSON string, "s": sig over "mmcc v1 move-receipt\n" + r}. */
  private async receipt(h: string, group: string, phase: string, extra: Row = {}): Promise<Row> {
    const { key } = await this.requireMove();
    const r = phpJson({ v: 1, order: h, group, server: this.publicUrl(), phase, at: this.now, ...extra });
    return { r, s: await signDer(key, 'mmcc v1 move-receipt\n' + r) };
  }

  /** Checks a peer server's receipt against the key named in the order; returns the receipt's fields. */
  private async peerReceipt(rec: unknown, order: Row, side: 'from' | 'to', h: string, phase: string): Promise<Row> {
    if (!isArr(rec)) throw new HttpError(400, 'bad_field', 'peer');
    const r = this.str(rec, 'r', OBJ);
    const s = this.str(rec, 's', B64U);
    const peer = order[side] as Row;
    if (!(await verify(String(peer.sign_pub), 'mmcc v1 move-receipt\n' + r, s))) {
      throw new HttpError(400, 'bad_receipt', 'receipt signature');
    }
    let f: unknown = null;
    try {
      f = JSON.parse(r);
    } catch {
      f = null;
    }
    if (!isArr(f) || field(f, 'v') !== 1 || field(f, 'order') !== h || field(f, 'phase') !== phase
      || field(f, 'server') !== peer.url || field(f, 'group') !== order.group) {
      throw new HttpError(400, 'bad_receipt', `expected ${phase}`);
    }
    return f as Row;
  }

  /** The device list of an order (checked by wireOrder() before it was stored). */
  private static orderDevices(order: Row): Row[] {
    return order.devices as Row[];
  }

  /**
   * Reads the wire form {"o","s","gkp","pwp2"} and checks the order's shape and signature (not the servers). The first
   * password proof pwp is removed (PROTOCOL.md §11.2): an order that still carries it is refused, so no server stores
   * an offline password check again.
   */
  private async wireOrder(input: Json): Promise<{ order: Row; h: string; o: string; s: string; gkp: string; pwp2: string }> {
    const o = this.str(input, 'o', OBJ);
    if (byteLength(o) > 1000000) throw new HttpError(413, 'too_large');
    const s = this.str(input, 's', B64U);
    const gkp = this.str(input, 'gkp', B64U_PROOF);
    if (field(input, 'pwp') !== null) throw new HttpError(400, 'bad_field', 'pwp is no longer accepted');
    const pwp2 = this.str(input, 'pwp2', B64U_PROOF);
    let order: unknown = null;
    try {
      order = JSON.parse(o);
    } catch {
      order = null;
    }
    if (!isArr(order) || field(order, 'v') !== 1 || field(order, 'type') !== 'move') throw new HttpError(400, 'bad_order');
    this.str(order, 'group', HEX32);
    this.int(order, 'epoch', 1);
    const kdf = field(order, 'kdf');
    if (!isArr(kdf) || field(kdf, 'alg') !== 'pbkdf2-sha256') throw new HttpError(400, 'bad_field', 'kdf');
    this.int(kdf, 'iter', 10000, 10000000);
    this.str(kdf, 'salt', B64U);
    for (const side of ['from', 'to']) {
      const x = field(order, side);
      if (!isArr(x)) throw new HttpError(400, 'bad_field', side);
      this.str(x, 'url', URL_CHECK);
      await importP256(this.str(x, 'sign_pub', B64U));
    }
    const ord = order as Row;
    const trim = (u: unknown) => String(u).replace(/\/+$/, '');
    if (trim((ord.from as Row).url) === trim((ord.to as Row).url)) {
      throw new HttpError(400, 'bad_order', 'from and to are the same server');
    }
    const by = this.str(order, 'by', HEX32);
    const created = this.int(order, 'created', 1);
    const expires = this.int(order, 'expires', 1);
    if (expires <= created || expires - created > MOVE_WINDOW_MS) {
      throw new HttpError(400, 'bad_order', 'expires must be within 15 minutes of created');
    }
    this.str(order, 'nonce', B64U);
    const devs = field(order, 'devices');
    if (!Array.isArray(devs) || devs.length === 0 || devs.length > MOVE_MAX_DEVICES) throw new HttpError(400, 'bad_field', 'devices');
    const ids = new Map<string, Row>();
    for (const d of devs) {
      if (!isArr(d)) throw new HttpError(400, 'bad_field', 'devices');
      const id = this.str(d, 'id', HEX32);
      this.str(d, 'sign_pub', B64U);
      this.str(d, 'dh_pub', B64U);
      for (const [k, pat] of [['name', B64U_NAME], ['approved_by', HEX32], ['approval', B64U], ['replaced_by', HEX32], ['dh_sig', B64U_SIG]] as const) {
        if (field(d, k) !== null) this.str(d, k, pat);
      }
      const st = field(d, 'status');
      if (!(st === 'approved' || st === 'revoked' || st === 'rotated') || typeof field(d, 'view_only') !== 'boolean') {
        throw new HttpError(400, 'bad_field', 'devices');
      }
      this.int(d, 'created');
      if (ids.has(id)) throw new HttpError(400, 'bad_order', 'device listed twice');
      ids.set(id, d as Row);
    }
    const signer = ids.get(by);
    if (signer === undefined || signer.status !== 'approved' || signer.view_only) {
      throw new HttpError(403, 'not_writer', 'by must be an approved writer in the order');
    }
    if (!(await verify(String(signer.sign_pub), 'mmcc v1 move-order\n' + o, s))) throw new HttpError(401, 'bad_signature');
    return { order: ord, h: await sha256Hex(o), o, s, gkp, pwp2 };
  }

  private static sameKdf(stored: unknown, order: Row): boolean {
    return field(stored, 'alg') === order.alg && phpInt(field(stored, 'iter') ?? 0) === order.iter
      && field(stored, 'salt') === order.salt;
  }

  /**
   * The approval chain rule (§11.2): one creator (approved_by null, a writer), every other device approved by
   * a writer in the list, or by its own predecessor (a rotated row that names it) with the same view-only flag.
   */
  private static async checkChain(group: string, devs: Row[]): Promise<void> {
    const byId = new Map<string, Row>();
    for (const d of devs) {
      if ((await deviceIdOf(String(d.sign_pub))) !== d.id) {
        throw new HttpError(400, 'bad_chain', 'device id does not match its key: ' + d.id);
      }
      byId.set(String(d.id), d);
    }
    let creators = 0;
    for (const d of devs) {
      if (d.status === 'rotated' && !byId.has(String(field(d, 'replaced_by') ?? ''))) {
        throw new HttpError(400, 'bad_chain', 'rotated device without its new key: ' + d.id);
      }
      const approvedBy = field(d, 'approved_by');
      if (approvedBy === null) {
        creators++;
        if (d.view_only) throw new HttpError(400, 'bad_chain', 'creator is view-only');
        continue;
      }
      const ap = byId.get(String(approvedBy));
      if (ap === undefined || field(d, 'approval') === null) {
        throw new HttpError(400, 'bad_chain', 'approver missing for ' + d.id);
      }
      const predecessor = ap.status === 'rotated' && field(ap, 'replaced_by') === d.id && ap.view_only === d.view_only;
      if (ap.view_only && !predecessor) throw new HttpError(400, 'bad_chain', 'approver is view-only for ' + d.id);
      const msg = 'mmcc v1 approve\n' + group + '\n' + d.id + '\n' + (d.view_only ? '1' : '0');
      if (!(await verify(String(ap.sign_pub), msg, String(d.approval)))) {
        throw new HttpError(400, 'bad_chain', 'approval does not verify for ' + d.id);
      }
    }
    // A listed dh_sig (§6) is the device's own signature over its key-exchange key.
    for (const d of devs) {
      const sig = field(d, 'dh_sig');
      if (sig !== null && !(await dhSigOk(group, String(d.id), String(d.sign_pub), String(d.dh_pub), String(sig)))) {
        throw new HttpError(400, 'bad_chain', 'dh_sig does not verify for ' + d.id);
      }
    }
    if (creators !== 1) throw new HttpError(400, 'bad_chain', 'exactly one creator expected');
  }

  /** A group's approved, revoked and rotated rows (devices and retired_devices), as the order lists them. */
  private async orderRows(gid: string): Promise<Row[]> {
    const rows = await this.all(
      `SELECT id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, created, dh_sig FROM devices
       WHERE group_id = ? AND status IN ('approved', 'revoked', 'rotated')
       UNION ALL
       SELECT id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, created, dh_sig FROM retired_devices
       WHERE group_id = ? ORDER BY created, id`,
      gid, gid,
    );
    for (const r of rows) {
      r.view_only = Number(r.view_only) === 1;
      r.created = Number(r.created);
    }
    return rows;
  }

  /** a: this server's row, b: the order's entry. An entry without "dh_sig" (an older app's order) skips that field. */
  private static sameDevice(a: Row, b: Row): boolean {
    for (const k of ['id', 'sign_pub', 'dh_pub', 'name', 'status', 'approved_by', 'approval', 'replaced_by']) {
      if (field(a, k) !== field(b, k)) return false;
    }
    if (Object.prototype.hasOwnProperty.call(b, 'dh_sig') && field(a, 'dh_sig') !== field(b, 'dh_sig')) return false;
    return a.view_only === b.view_only && Number(a.created) === Number(b.created);
  }

  private async moveRow(h: string, role: 'in' | 'out'): Promise<Row | null> {
    return this.one('SELECT * FROM moves WHERE order_hash = ? AND role = ?', h, role);
  }

  /** The freeze ends on time: a moving_out move past its expiry counts as aborted on any request that finds it. */
  private async liveMoveOut(gid: string): Promise<Row | null> {
    const m = await this.one("SELECT * FROM moves WHERE group_id = ? AND role = 'out' AND state = 'prepared'", gid);
    if (m === null) {
      await this.run("UPDATE sync_groups SET state = 'active' WHERE id = ? AND state = 'moving_out'", gid);
      return null;
    }
    if (Number(m.expires) <= this.now) {
      await this.db.batch([
        this.db.prepare("UPDATE moves SET state = 'expired', updated = ? WHERE order_hash = ? AND role = 'out' AND state = 'prepared'")
          .bind(this.now, m.order_hash),
        this.db.prepare("UPDATE sync_groups SET state = 'active' WHERE id = ? AND state = 'moving_out'").bind(gid),
      ]);
      return null;
    }
    return m;
  }

  /** 409 group_moving while the group is frozen for a move (uploads, pairing, revoke, rotation, epoch, backup). */
  private requireNotMoving(): void {
    if ((this.dev.group_state ?? 'active') === 'moving_out') {
      throw new HttpError(409, 'group_moving', 'the group is moving to another server');
    }
  }

  // ---- old server

  private async movePrepareOut(input: Json): Promise<Result> {
    this.requireWriter();
    const { spki: pub } = await this.requireMove();
    const w = await this.wireOrder(input);
    const order = w.order;
    const gid = String(this.dev.group_id);
    const prev = await this.moveRow(w.h, 'out');
    if (prev !== null) {
      if (prev.state === 'prepared' || prev.state === 'committed') return { receipt: JSON.parse(String(prev.receipt_prepared)) };
      throw new HttpError(409, 'move_' + prev.state);
    }
    if (order.by !== this.dev.id) throw new HttpError(403, 'wrong_sender', 'by must be the calling device');
    if (order.group !== gid) throw new HttpError(409, 'wrong_group');
    const from = order.from as Row;
    if (from.url !== this.publicUrl() || from.sign_pub !== pub) {
      throw new HttpError(409, 'wrong_server', 'the order names another server as from');
    }
    if (this.now >= Number(order.expires)) throw new HttpError(409, 'move_expired');
    let g = await this.group(gid);
    if (g.state === 'moving_out') {
      const live = await this.liveMoveOut(gid);
      if (live !== null) throw new HttpError(409, 'move_in_progress', String(live.order_hash));
      g = await this.group(gid);
    }
    if (g.state !== 'active') throw new HttpError(409, 'group_not_active');
    if (order.epoch !== Number(g.epoch) || !App.sameKdf(App.kdfOut(g), order.kdf as Row)) {
      throw new HttpError(409, 'order_mismatch', 'epoch or kdf differs from this server');
    }
    const mine = await this.orderRows(gid);
    const theirs = new Map(App.orderDevices(order).map((d) => [String(d.id), d]));
    let same = mine.length === theirs.size;
    for (const r of mine) {
      const t = theirs.get(String(r.id));
      same = same && t !== undefined && App.sameDevice(r, t);
    }
    if (!same) throw new HttpError(409, 'order_mismatch', 'device list differs from this server');
    const receipt = await this.receipt(w.h, gid, 'prepared-out');
    const pending = await this.one(
      "SELECT COUNT(*) AS n FROM pairings WHERE group_id = ? AND status IN ('open', 'joined') AND new_device_id IS NOT NULL", gid,
    );
    await this.db.batch([
      this.db.prepare("UPDATE sync_groups SET state = 'moving_out' WHERE id = ?").bind(gid),
      this.db.prepare("UPDATE pairings SET status = 'cancelled' WHERE group_id = ? AND status IN ('open', 'joined')").bind(gid),
      this.db.prepare("DELETE FROM devices WHERE group_id = ? AND status = 'pending'").bind(gid),
      this.db.prepare(`INSERT INTO moves (order_hash, role, group_id, order_text, order_sig, gkp, pwp, pwp2, state, expires, receipt_prepared, created, updated)
                       VALUES (?, 'out', ?, ?, ?, ?, ?, ?, 'prepared', ?, ?, ?, ?)`)
        .bind(w.h, gid, w.o, w.s, w.gkp, '', w.pwp2, Number(order.expires), phpJson(receipt), this.now, this.now),
    ]);
    return { receipt, cancelled_pairings: Number(pending?.n ?? 0) };
  }

  /** Repeat of a commit that already happened: the caller's token is gone, new's prepared-in receipt proves the caller. */
  private async moveCommitRepeat(input: Json): Promise<Result | null> {
    const h = field(input, 'order');
    if (typeof h !== 'string' || !HEX64.test(h)) return null;
    const m = await this.moveRow(h, 'out');
    if (m === null || m.state !== 'committed') return null;
    await this.peerReceipt(field(input, 'peer'), JSON.parse(String(m.order_text)), 'to', h, 'prepared-in');
    return { receipt: JSON.parse(String(m.receipt_final)) };
  }

  private async moveCommitOut(input: Json): Promise<Result> {
    this.requireWriter();
    await this.requireMove();
    const h = this.str(input, 'order', HEX64);
    const m = await this.moveRow(h, 'out');
    if (m === null || m.group_id !== this.dev.group_id) throw new HttpError(404, 'no_move');
    const order = JSON.parse(String(m.order_text)) as Row;
    const peer = field(input, 'peer');
    await this.peerReceipt(peer, order, 'to', h, 'prepared-in');
    if (m.state === 'committed') return { receipt: JSON.parse(String(m.receipt_final)) };
    if (m.state !== 'prepared' || (await this.liveMoveOut(String(m.group_id))) === null) {
      throw new HttpError(409, 'move_' + (m.state === 'prepared' ? 'expired' : String(m.state)));
    }
    const gid = String(m.group_id);
    const resync = (await this.all(
      `SELECT DISTINCT d.id FROM devices d JOIN deliveries x ON x.device_id = d.id AND x.acked IS NULL
       WHERE d.group_id = ? AND d.status = 'approved' ORDER BY d.id`, gid,
    )).map((r) => String(r.id));
    let backup: Row | null = null;
    const bk = await this.one('SELECT * FROM backups WHERE group_id = ?', gid);
    if (bk !== null) {
      const raw = unb64u(String(bk.blob_enc));
      const blob = await gcmOpen(this.serverKey(), raw, gid);
      if (blob === null) throw new HttpError(500, 'backup_unreadable');
      backup = { token_hash: bk.token_hash, blob: new TextDecoder().decode(blob) };
    }
    const receipt = await this.receipt(h, gid, 'committed-out', { resync, backup });
    const ofGroup = 'SELECT id FROM devices WHERE group_id = ?';
    const res = await this.db.batch([
      this.db.prepare('DELETE FROM deliveries WHERE pid IN (SELECT pid FROM packets WHERE group_id = ?)').bind(gid),
      this.db.prepare('DELETE FROM packets WHERE group_id = ? RETURNING env_key').bind(gid),
      this.db.prepare(`DELETE FROM tokens WHERE device_id IN (${ofGroup})`).bind(gid),
      this.db.prepare(`DELETE FROM challenges WHERE device_id IN (${ofGroup})`).bind(gid),
      this.db.prepare(`DELETE FROM deliveries WHERE device_id IN (${ofGroup})`).bind(gid),
      this.db.prepare('DELETE FROM pairings WHERE group_id = ?').bind(gid),
      this.db.prepare('DELETE FROM backups WHERE group_id = ?').bind(gid),
      this.db.prepare('DELETE FROM devices WHERE group_id = ?').bind(gid),
      this.db.prepare('DELETE FROM retired_devices WHERE group_id = ?').bind(gid),
      this.db.prepare('DELETE FROM sync_groups WHERE id = ?').bind(gid),
      this.db.prepare('INSERT OR IGNORE INTO moved_devices (device_id, order_hash) SELECT value, ? FROM json_each(?)')
        .bind(h, JSON.stringify(App.orderDevices(order).map((d) => d.id))),
      this.db.prepare("UPDATE moves SET state = 'committed', receipt_final = ?, peer_receipt = ?, resync = ?, updated = ? WHERE order_hash = ? AND role = 'out'")
        .bind(phpJson(receipt), phpJson(peer), JSON.stringify(resync), this.now, h),
    ]);
    // The packet bodies kept in R2, as dropPackets() does.
    const keys = (res[1].results as Row[]).map((r) => r.env_key).filter((k): k is string => typeof k === 'string');
    for (let i = 0; i < keys.length; i += 1000) await this.env.PACKETS.delete(keys.slice(i, i + 1000));
    return { receipt };
  }

  private async moveAbortOut(input: Json): Promise<Result> {
    this.requireWriter();
    const h = this.str(input, 'order', HEX64);
    const m = await this.moveRow(h, 'out');
    if (m === null || m.group_id !== this.dev.group_id) throw new HttpError(404, 'no_move');
    if (m.state === 'committed') throw new HttpError(409, 'move_committed');
    if (m.state === 'prepared') {
      await this.db.batch([
        this.db.prepare("UPDATE moves SET state = 'aborted', updated = ? WHERE order_hash = ? AND role = 'out'").bind(this.now, h),
        this.db.prepare("UPDATE sync_groups SET state = 'active' WHERE id = ? AND state = 'moving_out'").bind(m.group_id),
      ]);
    }
    return { ok: true };
  }

  /** Signed request by a writer in the stored order: take the group back after the new server abandoned it. */
  private async moveRevertOut(p: Row): Promise<Result> {
    await this.requireMove();
    const h = this.str(p, 'order', HEX64);
    const m = await this.moveRow(h, 'out');
    if (m === null) throw new HttpError(404, 'no_move');
    const order = JSON.parse(String(m.order_text)) as Row;
    const caller = p.device as Row;
    let me: Row | null = null;
    for (const d of App.orderDevices(order)) if (d.id === caller.id) me = d;
    if (me === null || me.sign_pub !== caller.sign_pub || me.status !== 'approved' || me.view_only) throw new HttpError(403, 'not_writer');
    await this.peerReceipt(field(p, 'peer'), order, 'to', h, 'abandoned-in');
    if (m.state === 'reverted') return { receipt: JSON.parse(String(m.receipt_revert)) };
    if (m.state !== 'committed') throw new HttpError(409, 'move_' + m.state);
    const gid = String(order.group);
    if ((await this.one('SELECT id FROM sync_groups WHERE id = ?', gid)) !== null) throw new HttpError(409, 'group_exists');
    const approved = App.orderDevices(order).filter((d) => d.status === 'approved').map((d) => String(d.id));
    const taken = new Set((await this.all('SELECT id FROM devices WHERE id IN (SELECT value FROM json_each(?))', JSON.stringify(approved)))
      .map((r) => String(r.id)));
    const first = approved.find((id) => taken.has(id));
    if (first !== undefined) throw new HttpError(409, 'device_exists', first);
    const receipt = await this.receipt(h, gid, 'reverted-out', { resync: approved });
    await this.db.batch([
      this.db.prepare("INSERT INTO sync_groups (id, epoch, kdf, created, state) VALUES (?, ?, ?, ?, 'active')")
        .bind(gid, order.epoch, phpJson(order.kdf), this.now),
      ...(await this.insertOrderDevices(gid, App.orderDevices(order), true, true)),
      this.db.prepare('DELETE FROM moved_devices WHERE order_hash = ?').bind(h),
      this.db.prepare("UPDATE moves SET state = 'reverted', receipt_revert = ?, updated = ? WHERE order_hash = ? AND role = 'out'")
        .bind(phpJson(receipt), this.now, h),
    ]);
    return { receipt };
  }

  /** Signed request by a device in a committed order: the move record (§11.1). */
  private async moveLookup(p: Row): Promise<Result> {
    await this.rateLimit('lookup-ip:' + this.ip, 10, 600000);
    const gid = this.str(p, 'group', HEX32);
    const rows = await this.all("SELECT * FROM moves WHERE group_id = ? AND role = 'out' AND state = 'committed' ORDER BY updated DESC", gid);
    const caller = p.device as Row;
    for (const m of rows) {
      const order = JSON.parse(String(m.order_text)) as Row;
      for (const d of App.orderDevices(order)) {
        if (d.id === caller.id && d.sign_pub === caller.sign_pub) {
          // never pwp (removed, §11.2; the column only keeps '' for the previous release). pwp2 is null for an
          // order an older app made before migration 006.
          return { o: m.order_text, s: m.order_sig, gkp: m.gkp, pwp2: m.pwp2 ?? null,
            committed: JSON.parse(String(m.receipt_final)) };
        }
      }
    }
    throw new HttpError(404, 'no_move');
  }

  /** True when this device id belongs to a group that moved away (auth/challenge answers 410). */
  private async deviceMovedAway(id: string): Promise<boolean> {
    return (await this.one(
      `SELECT 1 AS x FROM moved_devices md JOIN moves m ON m.order_hash = md.order_hash AND m.role = 'out'
       WHERE md.device_id = ? AND m.state = 'committed'`, id,
    )) !== null;
  }

  // ---- new server

  private async movePrepareIn(input: Json): Promise<Result> {
    const { spki: pub } = await this.requireMove();
    await this.rateLimit('move-in:' + this.ip, 10, 3600000);
    const w = await this.wireOrder(input);
    const order = w.order;
    const h = w.h;
    const gid = String(order.group);
    const devs = App.orderDevices(order);
    const prev = await this.moveRow(h, 'in');
    if (prev !== null) {
      if (prev.state === 'prepared' || prev.state === 'activated') return { receipt: JSON.parse(String(prev.receipt_prepared)) };
      throw new HttpError(409, 'move_' + prev.state);
    }
    const to = order.to as Row;
    if (to.url !== this.publicUrl() || to.sign_pub !== pub) throw new HttpError(409, 'wrong_server', 'the order names another server as to');
    if (this.now >= Number(order.expires)) throw new HttpError(409, 'move_expired');
    await App.checkChain(gid, devs);
    let leftover = false;
    const g = await this.one('SELECT * FROM sync_groups WHERE id = ?', gid);
    if (g !== null) {
      if (g.state !== 'importing' || !App.sameKdf(App.kdfOut(g), order.kdf as Row)) throw new HttpError(409, 'group_exists');
      leftover = true;
    } else {
      await this.requireRoomForGroup(); // a move in is the second way to make a group here
    }
    const found = new Map((await this.all(
      'SELECT id, group_id, sign_pub FROM devices WHERE id IN (SELECT value FROM json_each(?))', JSON.stringify(devs.map((d) => d.id)),
    )).map((r) => [String(r.id), r]));
    const clashes: Row[] = [];
    const retired = new Set<string>();
    for (const d of devs) {
      const row = found.get(String(d.id));
      if (row === undefined) continue;
      const samePairing = leftover && row.group_id === gid && row.sign_pub === d.sign_pub;
      if (samePairing) continue;
      if (d.status !== 'approved') {
        retired.add(String(d.id));
        continue;
      }
      clashes.push({ id: d.id, reason: 'id_in_use' });
    }
    if (clashes.length > 0) throw new HttpError(409, 'device_exists', 'device ids already on this server', { clashes });
    const receipt = await this.receipt(h, gid, 'prepared-in');
    const stmts: D1PreparedStatement[] = [];
    if (leftover) {
      // An earlier attempt for this group is replaced: it can never activate now, so it gets its abandoned-in
      // receipt, which the old server needs to revert that attempt if it had already committed it.
      const replaced = await this.all("SELECT order_hash FROM moves WHERE group_id = ? AND role = 'in' AND state = 'prepared'", gid);
      for (const r of replaced) {
        const ab = await this.receipt(String(r.order_hash), gid, 'abandoned-in');
        stmts.push(this.db.prepare("UPDATE moves SET state = 'abandoned', receipt_final = ?, updated = ? WHERE order_hash = ? AND role = 'in'")
          .bind(phpJson(ab), this.now, r.order_hash));
      }
      stmts.push(...this.dropGroupRows(gid));
    }
    stmts.push(
      this.db.prepare("INSERT INTO sync_groups (id, epoch, kdf, created, state) VALUES (?, ?, ?, ?, 'importing')")
        .bind(gid, order.epoch, phpJson(order.kdf), this.now),
      ...(await this.insertOrderDevices(gid, devs, retired, false)),
      this.db.prepare(`INSERT INTO moves (order_hash, role, group_id, order_text, order_sig, gkp, pwp, pwp2, state, expires, receipt_prepared, created, updated)
                       VALUES (?, 'in', ?, ?, ?, ?, ?, ?, 'prepared', ?, ?, ?, ?)`)
        .bind(h, gid, w.o, w.s, w.gkp, '', w.pwp2, Number(order.expires), phpJson(receipt), this.now, this.now),
    );
    await this.db.batch(stmts);
    return { receipt };
  }

  /**
   * Statements that insert an order's devices. retired: ids to keep in retired_devices instead (true: every
   * revoked or rotated id that is taken here). resync: approved devices wait for a full copy.
   */
  private async insertOrderDevices(gid: string, devs: Row[], retired: Set<string> | true, resync: boolean): Promise<D1PreparedStatement[]> {
    let toRetired = retired;
    if (toRetired === true) {
      const notApproved = devs.filter((d) => d.status !== 'approved').map((d) => d.id);
      toRetired = new Set(notApproved.length === 0 ? [] : (await this.all(
        'SELECT id FROM devices WHERE id IN (SELECT value FROM json_each(?))', JSON.stringify(notApproved),
      )).map((r) => String(r.id)));
    }
    const rows = devs.map((d) => {
      const needs = resync && d.status === 'approved' ? 1 : 0;
      return {
        id: d.id, sign_pub: d.sign_pub, dh_pub: d.dh_pub, name: field(d, 'name'), status: d.status, view_only: d.view_only ? 1 : 0,
        approved_by: field(d, 'approved_by'), approval: field(d, 'approval'), replaced_by: field(d, 'replaced_by'), created: d.created,
        dh_sig: field(d, 'dh_sig'), needs_resync: needs, resync_since: needs === 1 ? this.now : null,
      };
    });
    const ret = rows.filter((r) => (toRetired as Set<string>).has(String(r.id)));
    const live = rows.filter((r) => !(toRetired as Set<string>).has(String(r.id)));
    const cols = (names: string[]) => names.map((n) => `json_extract(value, '$.${n}')`).join(', ');
    const common = ['sign_pub', 'dh_pub', 'name', 'status', 'view_only', 'approved_by', 'approval', 'replaced_by', 'created', 'dh_sig'];
    const out: D1PreparedStatement[] = [];
    if (ret.length > 0) {
      out.push(this.db.prepare(`REPLACE INTO retired_devices (id, group_id, ${common.join(', ')})
                                SELECT json_extract(value, '$.id'), ?, ${cols(common)} FROM json_each(?)`).bind(gid, JSON.stringify(ret)));
    }
    if (live.length > 0) {
      const more = [...common, 'needs_resync', 'resync_since'];
      out.push(this.db.prepare(`INSERT INTO devices (id, group_id, ${more.join(', ')})
                                SELECT json_extract(value, '$.id'), ?, ${cols(more)} FROM json_each(?)`).bind(gid, JSON.stringify(live)));
    }
    return out;
  }

  private dropGroupRows(gid: string): D1PreparedStatement[] {
    return [
      this.db.prepare('DELETE FROM devices WHERE group_id = ?').bind(gid),
      this.db.prepare('DELETE FROM retired_devices WHERE group_id = ?').bind(gid),
      this.db.prepare('DELETE FROM sync_groups WHERE id = ?').bind(gid),
    ];
  }

  private async moveActivateIn(input: Json): Promise<Result> {
    await this.requireMove();
    const h = this.str(input, 'order', HEX64);
    const m = await this.moveRow(h, 'in');
    if (m === null) throw new HttpError(404, 'no_move');
    const order = JSON.parse(String(m.order_text)) as Row;
    const peer = field(input, 'peer');
    const f = await this.peerReceipt(peer, order, 'from', h, 'committed-out');
    if (m.state === 'activated') return { receipt: JSON.parse(String(m.receipt_final)) };
    if (m.state !== 'prepared') throw new HttpError(409, 'move_' + m.state);
    const gid = String(m.group_id);
    const rs = field(f, 'resync');
    const resync = (isArr(rs) ? values(rs) : []).filter((x): x is string => typeof x === 'string' && HEX32.test(x));
    const backup = field(f, 'backup');
    const receipt = await this.receipt(h, gid, 'activated-in');
    const stmts: D1PreparedStatement[] = [
      this.db.prepare("UPDATE sync_groups SET state = 'active' WHERE id = ? AND state = 'importing'").bind(gid),
      this.db.prepare("UPDATE devices SET needs_resync = 1, resync_since = ? WHERE group_id = ? AND status = 'approved' AND id IN (SELECT value FROM json_each(?))")
        .bind(this.now, gid, JSON.stringify(resync)),
    ];
    const blob = field(backup, 'blob');
    const tokenHash = field(backup, 'token_hash');
    if (isArr(backup) && typeof blob === 'string' && typeof tokenHash === 'string' && HEX64.test(tokenHash)
      && byteLength(blob) <= 20000 && B64U.test(blob)) {
      const enc = b64u(await gcmSeal(this.serverKey(), utf8(blob), gid, randomBytes(12)));
      stmts.push(this.db.prepare('REPLACE INTO backups (group_id, token_hash, blob_enc, updated) VALUES (?, ?, ?, ?)').bind(gid, tokenHash, enc, this.now));
    }
    stmts.push(this.db.prepare("UPDATE moves SET state = 'activated', receipt_final = ?, peer_receipt = ?, resync = ?, updated = ? WHERE order_hash = ? AND role = 'in'")
      .bind(phpJson(receipt), phpJson(peer), JSON.stringify(resync), this.now, h));
    await this.db.batch(stmts);
    return { receipt };
  }

  private async moveAbandonIn(input: Json): Promise<Result> {
    await this.requireMove();
    const h = this.str(input, 'order', HEX64);
    const s = this.str(input, 's', B64U);
    const m = await this.moveRow(h, 'in');
    if (m === null) throw new HttpError(404, 'no_move');
    const order = JSON.parse(String(m.order_text)) as Row;
    let ok = false;
    for (const d of App.orderDevices(order)) {
      if (d.status === 'approved' && !d.view_only && (await verify(String(d.sign_pub), 'mmcc v1 move-abandon\n' + h, s))) {
        ok = true;
        break;
      }
    }
    if (!ok) throw new HttpError(401, 'bad_signature');
    if (m.state === 'abandoned') return { receipt: JSON.parse(String(m.receipt_final)) };
    if (m.state !== 'prepared') throw new HttpError(409, 'move_' + m.state);
    return { receipt: await this.abandonIn(m) };
  }

  private async abandonIn(m: Row): Promise<Row> {
    const gid = String(m.group_id);
    const receipt = await this.receipt(String(m.order_hash), gid, 'abandoned-in');
    const importing = "EXISTS (SELECT 1 FROM sync_groups WHERE id = ? AND state = 'importing')";
    await this.db.batch([
      this.db.prepare(`DELETE FROM devices WHERE group_id = ? AND ${importing}`).bind(gid, gid),
      this.db.prepare(`DELETE FROM retired_devices WHERE group_id = ? AND ${importing}`).bind(gid, gid),
      this.db.prepare("DELETE FROM sync_groups WHERE id = ? AND state = 'importing'").bind(gid),
      this.db.prepare("UPDATE moves SET state = 'abandoned', receipt_final = ?, updated = ? WHERE order_hash = ? AND role = 'in'")
        .bind(phpJson(receipt), this.now, m.order_hash),
    ]);
    return receipt;
  }

  // ---- key rotation (§11.5)

  private async rotateRequest(id: string, input: Json): Promise<Result> {
    this.requireWriter();
    this.requireNotMoving();
    const created = this.int(input, 'created', 1);
    const s = this.str(input, 's', B64U);
    if (created > this.now + 300000 || this.now - created > ROTATE_MAX_AGE_MS) throw new HttpError(400, 'stale_request');
    const gid = String(this.dev.group_id);
    const t = await this.one("SELECT id FROM devices WHERE id = ? AND group_id = ? AND status = 'approved'", id, gid);
    if (t === null) throw new HttpError(404, 'no_device');
    if (!(await verify(String(this.dev.sign_pub), 'mmcc v1 rotate-request\n' + gid + '\n' + id + '\n' + created, s))) {
      throw new HttpError(400, 'bad_signature');
    }
    const req = { by: this.dev.id, created, s };
    await this.run('UPDATE devices SET rotate_request = ? WHERE id = ?', JSON.stringify(req), id);
    return { ok: true };
  }

  private async rotate(input: Json): Promise<Result> {
    this.requireNotMoving();
    if ((this.dev.group_state ?? 'active') !== 'active') throw new HttpError(409, 'group_not_active');
    const old = this.dev;
    const gid = String(old.group_id);
    const pub = this.str(input, 'sign_pub', B64U);
    const dh = this.str(input, 'dh_pub', B64U);
    await importP256(pub);
    await importP256(dh);
    const name = field(input, 'name') !== null ? this.str(input, 'name', B64U_NAME) : null;
    const approval = this.str(input, 'approval', B64U);
    const proof = this.str(input, 'proof', B64U);
    const dhSig = this.optDhSig(input); // by the new key over the new id (§6)
    const nw = await deviceIdOf(pub);
    const vo = Number(old.view_only) === 1 ? '1' : '0';
    if (!(await verify(String(old.sign_pub), 'mmcc v1 approve\n' + gid + '\n' + nw + '\n' + vo, approval))) {
      throw new HttpError(400, 'bad_approval');
    }
    if (!(await verify(pub, 'mmcc v1 rotate\n' + gid + '\n' + old.id + '\n' + nw, proof))) throw new HttpError(400, 'bad_signature', 'proof');
    await requireDhSig(dhSig, gid, nw, pub, dh);
    if ((await this.one('SELECT id FROM devices WHERE id = ? UNION ALL SELECT id FROM retired_devices WHERE id = ?', nw, nw)) !== null) {
      throw new HttpError(409, 'device_exists');
    }
    await this.db.batch([
      this.db.prepare(`INSERT INTO devices (id, group_id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, needs_resync, resync_since, created, dh_sig)
                       VALUES (?, ?, ?, ?, ?, 'approved', ?, ?, ?, ?, ?, ?, ?)`)
        .bind(nw, gid, pub, dh, name, Number(old.view_only), old.id, approval, Number(old.needs_resync), old.resync_since, this.now, dhSig),
      this.db.prepare("UPDATE devices SET status = 'rotated', replaced_by = ?, rotate_request = NULL WHERE id = ?").bind(nw, old.id),
      this.db.prepare('UPDATE deliveries SET device_id = ? WHERE device_id = ? AND acked IS NULL').bind(nw, old.id),
      this.db.prepare('DELETE FROM deliveries WHERE device_id = ?').bind(old.id),
      this.db.prepare('DELETE FROM tokens WHERE device_id = ?').bind(old.id),
      this.db.prepare('DELETE FROM challenges WHERE device_id = ?').bind(old.id),
      ...this.cancelPairingsOf(old.id),
    ]);
    return { ok: true, device: nw };
  }

  /** Cron part of the move (PHP Move::moveCleanup()). */
  private async moveCleanup(): Promise<Record<string, number>> {
    // Every expired freeze at once; the same as liveMoveOut() for each group, as PHP does.
    const exp = await this.db.batch([
      this.db.prepare(`UPDATE sync_groups SET state = 'active' WHERE state = 'moving_out'
                       AND id IN (SELECT group_id FROM moves WHERE role = 'out' AND state = 'prepared' AND expires <= ?)`).bind(this.now),
      this.db.prepare("UPDATE moves SET state = 'expired', updated = ? WHERE role = 'out' AND state = 'prepared' AND expires <= ?").bind(this.now, this.now),
    ]);
    const stale = await this.all("SELECT * FROM moves WHERE role = 'in' AND state = 'prepared' AND expires < ?", this.now - MOVE_ABANDON_MS);
    let abandoned = 0;
    if (stale.length > 0 && (await this.moveKey()) !== null) {
      for (const m of stale) {
        await this.abandonIn(m);
        abandoned++;
      }
    }
    const old = (await this.all("SELECT order_hash FROM moves WHERE state <> 'prepared' AND updated < ?", this.now - MOVE_KEEP_MS))
      .map((r) => String(r.order_hash));
    for (let i = 0; i < old.length; i += 500) {
      const chunk = JSON.stringify(old.slice(i, i + 500));
      await this.db.batch([
        this.db.prepare('DELETE FROM moved_devices WHERE order_hash IN (SELECT value FROM json_each(?))').bind(chunk),
        this.db.prepare("DELETE FROM moves WHERE order_hash IN (SELECT value FROM json_each(?)) AND state <> 'prepared'").bind(chunk),
      ]);
    }
    return { moves_expired: exp[1].meta.changes ?? 0, moves_abandoned: abandoned, moves_deleted: old.length };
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
    // Pending rows whose pairing is no longer open (left by older releases, or a lost race): nothing can approve them.
    await this.run(`DELETE FROM devices WHERE status = 'pending' AND id NOT IN
                    (SELECT new_device_id FROM pairings WHERE status IN ('open', 'joined') AND new_device_id IS NOT NULL)`);
    await this.deleteDeliveredPackets(); // packets nobody waits for any more (G6)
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
    const r2: Record<string, number> = new Date(this.now).getUTCHours() === 3 ? { r2_orphans: await this.sweepR2() } : {};
    return { challenges: c, tokens: t, pairings: expiredPairings.length, packets: old.length, ...(await this.moveCleanup()), ...r2 };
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
