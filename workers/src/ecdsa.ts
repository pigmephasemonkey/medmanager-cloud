// P-256 keys and signatures the way the PHP server checks them with OpenSSL.
import { b64u, HttpError, unb64u, toHex, utf8 } from './util';

/** PHP App::pem(): the SPKI must be a P-256 EC public key, else 400 bad_key. */
export async function importP256(spkiB64u: string): Promise<CryptoKey> {
  const der = unb64u(spkiB64u);
  try {
    return await crypto.subtle.importKey('spki', der, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  } catch {
    // OpenSSL's message differs for "not EC" and "wrong curve"; both are 400 bad_key.
    throw new HttpError(400, 'bad_key', 'key must be P-256');
  }
}

/** PHP App::deviceIdOf(): first 32 hex characters of SHA-256 over the SPKI bytes. */
export async function deviceIdOf(spkiB64u: string): Promise<string> {
  const der = unb64u(spkiB64u);
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', der))).slice(0, 32);
}

/** DER ECDSA-Sig-Value (what clients send, as for openssl_verify) to raw r||s (what WebCrypto wants). */
export function derToRaw(sig: Uint8Array): Uint8Array | null {
  let i = 0;
  const len = (): number | null => {
    if (i >= sig.length) return null;
    let n = sig[i++];
    if (n < 0x80) return n;
    const k = n & 0x7f;
    if (k === 0 || k > 2) return null;
    n = 0;
    for (let j = 0; j < k; j++) {
      if (i >= sig.length) return null;
      n = (n << 8) | sig[i++];
    }
    // OpenSSL only takes minimal (DER) lengths.
    return n < 0x80 || (k === 2 && n < 0x100) ? null : n;
  };
  if (sig[i++] !== 0x30) return null;
  const total = len();
  if (total === null || i + total !== sig.length) return null;
  const out = new Uint8Array(64);
  for (let part = 0; part < 2; part++) {
    if (sig[i++] !== 0x02) return null;
    const n = len();
    if (n === null || n === 0 || i + n > sig.length) return null;
    let v = sig.subarray(i, i + n);
    i += n;
    if (v[0] & 0x80) return null; // negative
    if (v.length > 1 && v[0] === 0 && !(v[1] & 0x80)) return null; // not minimal, as OpenSSL refuses
    if (v.length > 1 && v[0] === 0) v = v.subarray(1);
    if (v.length > 32) return null;
    out.set(v, part * 32 + (32 - v.length));
  }
  return i === sig.length ? out : null;
}

/** Imported device keys of this isolate: a device signs every upload, so its key is imported once, not each time. */
const keys = new Map<string, CryptoKey>();
const KEYS_MAX = 512;

/** PHP App::verify(): base64url DER signature over the message with SHA-256. */
export async function verify(spkiB64u: string, message: string, sigB64u: string): Promise<boolean> {
  const sig = unb64u(sigB64u);
  let key = keys.get(spkiB64u);
  if (key === undefined) {
    key = await importP256(spkiB64u);
    if (keys.size >= KEYS_MAX) keys.clear();
    keys.set(spkiB64u, key);
  }
  const raw = derToRaw(sig);
  if (raw === null) return false;
  return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, raw, utf8(message));
}

/** AES-256-GCM as PHP's openssl_encrypt(..., 'aes-256-gcm', ...): output nonce || ciphertext || 16-byte tag. */
export async function gcmSeal(key: Uint8Array, plain: Uint8Array, aad: string, nonce: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: utf8(aad) }, k, plain));
  const out = new Uint8Array(nonce.length + ct.length);
  out.set(nonce);
  out.set(ct, nonce.length);
  return out;
}

export async function gcmOpen(key: Uint8Array, raw: Uint8Array, aad: string): Promise<Uint8Array | null> {
  if (raw.length < 12 + 16) return null;
  try {
    const k = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData: utf8(aad) }, k, raw.subarray(12)));
  } catch {
    return null;
  }
}

/** Raw r||s (what WebCrypto signs) to DER ECDSA-Sig-Value (what PHP's openssl_sign gives and clients verify). */
export function rawToDer(raw: Uint8Array): Uint8Array {
  const int = (v: Uint8Array): number[] => {
    let i = 0;
    while (i < v.length - 1 && v[i] === 0) i++;
    const b = Array.from(v.subarray(i));
    if (b[0] & 0x80) b.unshift(0);
    return [0x02, b.length, ...b];
  };
  const body = [...int(raw.subarray(0, 32)), ...int(raw.subarray(32, 64))];
  return new Uint8Array([0x30, body.length, ...body]);
}

/** A server's move key (PHP Move::moveKey()): the private key and its SPKI, base64url. */
export interface MoveKey {
  key: CryptoKey;
  spki: string;
}

const moveKeys = new Map<string, Promise<MoveKey>>();

/** Reads MOVE_KEY (base64url PKCS#8 DER of a P-256 key); 500 move_key_invalid when it isn't one. */
export function importMoveKey(pkcs8B64u: string): Promise<MoveKey> {
  let p = moveKeys.get(pkcs8B64u);
  if (p === undefined) {
    p = (async () => {
      const der = unb64u(pkcs8B64u);
      let key: CryptoKey;
      let spki: ArrayBuffer;
      try {
        key = await crypto.subtle.importKey('pkcs8', der, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
        const jwk = (await crypto.subtle.exportKey('jwk', key)) as JsonWebKey;
        const pub = await crypto.subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true },
          { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
        spki = (await crypto.subtle.exportKey('spki', pub)) as ArrayBuffer;
      } catch {
        throw new HttpError(500, 'move_key_invalid');
      }
      return { key, spki: b64u(new Uint8Array(spki)) };
    })();
    p.catch(() => moveKeys.delete(pkcs8B64u));
    moveKeys.set(pkcs8B64u, p);
  }
  return p;
}

/** PHP openssl_sign(..., OPENSSL_ALGO_SHA256) with the move key: base64url DER signature. */
export async function signDer(key: CryptoKey, message: string): Promise<string> {
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, utf8(message)));
  return b64u(rawToDer(raw));
}
