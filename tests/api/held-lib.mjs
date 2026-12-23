// Helpers for the tests of signed key-exchange keys (dh_sig, PROTOCOL.md §6) and the second move proof (pwp2, §11.2),
// shared by held.mjs (one server) and move-held.mjs (two servers). Vectors: ../../testvectors/held-v2.json.
import { createHash, createHmac, createPrivateKey, hkdfSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const VEC = JSON.parse(readFileSync(new URL('../../testvectors/held-v2.json', import.meta.url), 'utf8'));
const b64u = (buf) => Buffer.from(buf).toString('base64url');

/** The text a device signs over its own key-exchange key. */
export const dhSigText = (group, id, dhPub) => `mmcc v1 dh-key\n${group}\n${id}\n${dhPub}`;

/** A device's dh_sig for a group (or a signature by `signer` over `d`'s text, for refusal tests). */
export function dhSig(d, group, { signer = d, id = d.id, dhPub = d.dhPub } = {}) {
  return signer.sig(dhSigText(group, id, dhPub));
}

/** HKDF-SHA256, salt empty, 32 bytes. */
const hkdf = (ikm, info) => Buffer.from(hkdfSync('sha256', ikm, Buffer.alloc(0), Buffer.from(info), 32));

/** pwp2 = b64url(HMAC-SHA256(HKDF(PK || GK, "mmcc v2 move-pw"), ASCII H)). */
export const pwp2 = (pk, gk, h) => b64u(createHmac('sha256', hkdf(Buffer.concat([pk, gk]), 'mmcc v2 move-pw')).update(h).digest());
/** The first proof as §11.2 defines it: HMAC-SHA256(HKDF(PK, "mmcc v1 move-pw"), ASCII H). */
export const pwp1 = (pk, h) => b64u(createHmac('sha256', hkdf(pk, 'mmcc v1 move-pw')).update(h).digest());

/** The vector's device: a fixed signing key (and its fixed key-exchange key) with the same interface as the tests' Dev. */
export class VectorDev {
  constructor() {
    const v = VEC.dh_sig;
    const spki = Buffer.from(v.sign_pub, 'base64url');
    const pt = spki.subarray(spki.length - 64); // SPKI ends with 04 || x || y
    this.key = createPrivateKey({
      key: { kty: 'EC', crv: 'P-256', d: b64u(Buffer.from(v.sign_priv_hex, 'hex')), x: b64u(pt.subarray(0, 32)), y: b64u(pt.subarray(32)) },
      format: 'jwk',
    });
    this.signPub = v.sign_pub;
    this.dhPub = v.dh_pub;
    this.id = createHash('sha256').update(spki).digest('hex').slice(0, 32);
    this.token = null;
  }
  sig(msg) {
    return b64u(sign('sha256', Buffer.from(msg), this.key));
  }
  devJson() {
    return { id: this.id, sign_pub: this.signPub, dh_pub: this.dhPub };
  }
}

/** Checks the vectors themselves (the tests' own crypto), so a server test can't pass on a wrong helper. */
export function vectorSelfCheck(check) {
  const v = VEC.dh_sig;
  const d = new VectorDev();
  check(d.id === v.id, 'vector: device id is the hash of sign_pub');
  check(dhSigText(v.group, v.id, v.dh_pub) === v.message, 'vector: dh-key text');
  const p = VEC.pwp2;
  const gk = Buffer.from(p.gk_hex, 'hex');
  const pk = Buffer.from(p.pk_hex, 'hex');
  check(pwp2(pk, gk, p.h) === p.pwp2, 'vector: pwp2');
  check(pwp1(pk, p.h) === p.pwp_v1, 'vector: pwp (v1) matches PROTOCOL.md §11.2');
}
