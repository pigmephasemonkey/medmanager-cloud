// P-256 keys and signatures the way the PHP server checks them with OpenSSL.
import { HttpError, unb64u, toHex, utf8 } from './util';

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

/** PHP App::verify(): base64url DER signature over the message with SHA-256. */
export async function verify(spkiB64u: string, message: string, sigB64u: string): Promise<boolean> {
  const sig = unb64u(sigB64u);
  const key = await importP256(spkiB64u);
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
