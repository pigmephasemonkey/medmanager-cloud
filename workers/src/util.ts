// Helpers that copy the PHP server's behaviour (src/App.php) byte for byte where it matters.

/** Error that maps to an HTTP status and a JSON error body (PHP: HttpError). */
export class HttpError extends Error {
  /** extra: more fields for the JSON error body (move: "clashes"). */
  constructor(public status: number, public err: string, message = '', public extra: Record<string, unknown> = {}) {
    super(message !== '' ? message : err);
  }
}

const enc = new TextEncoder();

export function utf8(s: string): Uint8Array {
  return enc.encode(s);
}

/** PHP strlen(): length in bytes. */
export function byteLength(s: string): number {
  return enc.encode(s).length;
}

export function toHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

export function randomBytes(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

/** PHP bin2hex(random_bytes(n)). */
export function randomHex(n: number): string {
  return toHex(randomBytes(n));
}

export function b64u(bin: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bin.length; i += 0x8000) {
    s += String.fromCharCode(...bin.subarray(i, i + 0x8000));
  }
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** PHP base64_decode(strtr($s, '-_', '+/'), true): strict, padding optional, whitespace skipped. */
export function unb64u(s: string): Uint8Array {
  let t = s.replace(/-/g, '+').replace(/_/g, '/').replace(/[ \t\r\n]/g, '');
  const pad = /=+$/.exec(t);
  if (pad) {
    if (pad[0].length > 2 || t.length % 4 !== 0) throw new HttpError(400, 'bad_base64');
    t = t.slice(0, -pad[0].length);
  }
  if (!/^[A-Za-z0-9+/]*$/.test(t) || t.length % 4 === 1) throw new HttpError(400, 'bad_base64');
  // PHP accepts non-zero trailing bits; atob may not, so decode by hand.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const out = new Uint8Array(Math.floor((t.length * 3) / 4));
  let bits = 0;
  let acc = 0;
  let o = 0;
  for (const ch of t) {
    acc = (acc << 6) | alphabet.indexOf(ch);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
    acc &= (1 << bits) - 1;
  }
  return out.subarray(0, o);
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const d = typeof data === 'string' ? utf8(data) : data;
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', d)));
}

/** PHP hash_equals(). */
export function hashEquals(known: string, given: string): boolean {
  if (known.length !== given.length) return false;
  let r = 0;
  for (let i = 0; i < known.length; i++) r |= known.charCodeAt(i) ^ given.charCodeAt(i);
  return r === 0;
}

/** PHP's (int) cast of a query-string value. */
export function phpInt(v: unknown): number {
  if (typeof v === 'number') return Math.trunc(v);
  if (typeof v === 'boolean') return v ? 1 : 0;
  if (Array.isArray(v)) return v.length > 0 ? 1 : 0;
  if (typeof v !== 'string') return 0;
  const m = /^[ \t\n\r\v\f]*([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)/.exec(v);
  if (!m) return 0;
  const n = Math.trunc(Number(m[1]));
  return Number.isFinite(n) ? n : 0;
}

/** PHP empty(). */
export function phpEmpty(v: unknown): boolean {
  if (v === undefined || v === null || v === false || v === 0 || v === '' || v === '0') return true;
  if (Array.isArray(v)) return v.length === 0;
  if (typeof v === 'object') return Object.keys(v as object).length === 0;
  return false;
}

/**
 * PHP App::ipKey(): the key per-address limits count under. IPv4 as it is; IPv6 by its /64 as 16 hex digits + "::/64"
 * (an IPv4-mapped address counts as its IPv4 address). Anything that doesn't parse is used as it is.
 */
export function ipKey(ip: string): string {
  if (!ip.includes(':')) return ip;
  let s = ip.toLowerCase();
  let v4: number[] | null = null;
  const dotted = /(?:^|:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(s);
  if (dotted) {
    v4 = dotted[1].split('.').map(Number);
    if (v4.some((x) => x > 255)) return ip;
    s = s.slice(0, s.length - dotted[1].length) + ((v4[0] << 8) | v4[1]).toString(16) + ':' + ((v4[2] << 8) | v4[3]).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return ip;
  const part = (h: string) => (h === '' ? [] : h.split(':'));
  const head = part(halves[0]);
  const tail = halves.length === 2 ? part(halves[1]) : [];
  const fill = 8 - head.length - tail.length;
  if ((halves.length === 1 && fill !== 0) || (halves.length === 2 && fill < 1)) return ip;
  const groups = [...head, ...Array<string>(fill).fill('0'), ...tail];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return ip;
  const full = groups.map((g) => g.padStart(4, '0'));
  if (v4 !== null && full.slice(0, 5).every((g) => g === '0000') && full[5] === 'ffff') return v4.join('.');
  return full.slice(0, 4).join('') + '::/64';
}

/** PHP's json_decode($x, true) turns JSON objects into arrays; this reads a key the same way. */
export function field(a: unknown, k: string): unknown {
  if (a === null || typeof a !== 'object' || Array.isArray(a)) return null;
  return Object.prototype.hasOwnProperty.call(a, k) ? ((a as Record<string, unknown>)[k] ?? null) : null;
}

/** PHP is_array() on a decoded JSON value (object or list). */
export function isArr(v: unknown): v is Record<string, unknown> | unknown[] {
  return v !== null && typeof v === 'object';
}

/** The values of a decoded JSON object or list, in order (PHP array values). */
export function values(v: Record<string, unknown> | unknown[]): unknown[] {
  return Array.isArray(v) ? v : Object.values(v);
}

/** PHP preg_match on the API's patterns. */
export type Check = RegExp | ((s: string) => boolean);

/**
 * PHP json_encode($v, JSON_UNESCAPED_SLASHES) for JSON-safe values: like JSON.stringify, but characters
 * outside ASCII are written as \uXXXX escapes, as PHP does without JSON_UNESCAPED_UNICODE.
 */
export function phpJson(v: unknown): string {
  return JSON.stringify(v).replace(/[\u0080-\uffff]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
}
