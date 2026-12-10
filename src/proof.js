// Private Proof: core cryptography. Zero dependencies; runs in modern browsers and Node 24.
// - Hash-chain range proof ("born on or before day T") over SHA-256
// - SD-JWT-style salted-hash selective disclosure
// - ECDSA P-256 issuer signature + holder (device) key binding
const subtle = globalThis.crypto.subtle;
const te = new TextEncoder();

export const ATTRIBUTES = ['given_name', 'family_name', 'birth_date', 'country', 'student'];
const DAY_MS = 86400000;
const EPOCH_MS = Date.UTC(1900, 0, 1);
const MAX_CHAIN = 200000; // DoS guard for verifier chain length

// ---------------------------------------------------------------- dates
/** Day number = days since 1900-01-01 (UTC). Accepts 'YYYY-MM-DD', Date or ms. */
export function dayNumber(input) {
  let y, m, d;
  if (typeof input === 'string') {
    const mt = /^(\d{4})-(\d{2})-(\d{2})$/.exec(input);
    if (!mt) throw new Error(`Invalid date "${input}" (expected YYYY-MM-DD)`);
    y = +mt[1]; m = +mt[2] - 1; d = +mt[3];
    const t = new Date(Date.UTC(y, m, d));
    if (t.getUTCMonth() !== m || t.getUTCDate() !== d) throw new Error(`Invalid calendar date "${input}"`);
  } else {
    const dt = input instanceof Date ? input : new Date(input);
    y = dt.getUTCFullYear(); m = dt.getUTCMonth(); d = dt.getUTCDate();
  }
  return Math.round((Date.UTC(y, m, d) - EPOCH_MS) / DAY_MS);
}
export function dayToDate(n) {
  return new Date(EPOCH_MS + n * DAY_MS).toISOString().slice(0, 10);
}
export const MAX_DAY = dayNumber('2100-01-01');

/** T = (today, UTC) minus `years` years. Feb 29 maps to Feb 28 in non-leap years (never lenient). */
export function thresholdDay(now = new Date(), years = 18) {
  const dt = now instanceof Date ? now : new Date(now);
  const y = dt.getUTCFullYear() - years, m = dt.getUTCMonth(), d = dt.getUTCDate();
  let t = Date.UTC(y, m, d);
  if (new Date(t).getUTCMonth() !== m) t = Date.UTC(y, m + 1, 0); // clamp to last day of month
  return Math.round((t - EPOCH_MS) / DAY_MS);
}

// ---------------------------------------------------------------- bytes
export function randomBytes(n) { return globalThis.crypto.getRandomValues(new Uint8Array(n)); }
export function b64u(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function unb64u(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) throw new Error('Invalid base64url value');
  let s = str.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s), out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Canonical JSON: object keys sorted recursively, no whitespace, undefined keys dropped. */
export function canonicalJSON(v) {
  if (Array.isArray(v)) return '[' + v.map(canonicalJSON).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort()
      .map((k) => JSON.stringify(k) + ':' + canonicalJSON(v[k])).join(',') + '}';
  }
  return JSON.stringify(v);
}

// ---------------------------------------------------------------- pure-JS SHA-256 (32-byte input)
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const IV = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
const W = new Uint32Array(64); // reused message schedule

// One SHA-256 of a 32-byte message held as 8 big-endian words in `st`; result written back into `st`.
// A 32-byte message fits in one padded block: words 0-7 data, word 8 = 0x80000000, word 15 = bit length 256.
function sha256Words32(st) {
  for (let i = 0; i < 8; i++) W[i] = st[i];
  W[8] = 0x80000000; W[9] = 0; W[10] = 0; W[11] = 0; W[12] = 0; W[13] = 0; W[14] = 0; W[15] = 256;
  for (let i = 16; i < 64; i++) {
    const a = W[i - 15], b = W[i - 2];
    const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
    const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let a = IV[0], b = IV[1], c = IV[2], d = IV[3], e = IV[4], f = IV[5], g = IV[6], h = IV[7];
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  st[0] = IV[0] + a; st[1] = IV[1] + b; st[2] = IV[2] + c; st[3] = IV[3] + d;
  st[4] = IV[4] + e; st[5] = IV[5] + f; st[6] = IV[6] + g; st[7] = IV[7] + h;
}

/** H^n(x) for a 32-byte x, synchronous pure JS. hashChain(x, 0) returns a copy of x. */
export function hashChain(bytes, n) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) throw new Error('hashChain needs 32 bytes');
  if (!Number.isInteger(n) || n < 0) throw new Error('hashChain needs a non-negative integer count');
  const st = new Uint32Array(8);
  for (let i = 0; i < 8; i++) st[i] = (bytes[4 * i] << 24) | (bytes[4 * i + 1] << 16) | (bytes[4 * i + 2] << 8) | bytes[4 * i + 3];
  for (let k = 0; k < n; k++) sha256Words32(st);
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[4 * i] = st[i] >>> 24; out[4 * i + 1] = st[i] >>> 16; out[4 * i + 2] = st[i] >>> 8; out[4 * i + 3] = st[i];
  }
  return out;
}
/** Single SHA-256 of a 32-byte input (pure JS). */
export function sha256_32(bytes) { return hashChain(bytes, 1); }

// ---------------------------------------------------------------- ECDSA helpers
const ECDSA = { name: 'ECDSA', namedCurve: 'P-256' };
const ECDSA_SIGN = { name: 'ECDSA', hash: 'SHA-256' };
const pubJwk = (j) => ({ kty: j.kty, crv: j.crv, x: j.x, y: j.y });

async function signJSON(privateKey, obj) {
  return b64u(new Uint8Array(await subtle.sign(ECDSA_SIGN, privateKey, te.encode(canonicalJSON(obj)))));
}
async function verifyJSON(publicJwk, sig, obj) {
  const key = await subtle.importKey('jwk', pubJwk(publicJwk), ECDSA, false, ['verify']);
  return subtle.verify(ECDSA_SIGN, key, unb64u(sig), te.encode(canonicalJSON(obj)));
}

/** JWK thumbprint (RFC 7638) for display. */
export async function jwkThumbprint(jwk) {
  const h = await subtle.digest('SHA-256', te.encode(canonicalJSON(pubJwk(jwk))));
  return b64u(new Uint8Array(h));
}

// ---------------------------------------------------------------- issuer
export async function createIssuer(name = 'Civic Registry') {
  const kp = await subtle.generateKey(ECDSA, false, ['sign', 'verify']);
  return { name, publicJwk: pubJwk(await subtle.exportKey('jwk', kp.publicKey)), privateKey: kp.privateKey };
}

/** Wallet side: a fresh device key pair (private key is non-extractable). */
export async function generateHolderKey() {
  const kp = await subtle.generateKey(ECDSA, false, ['sign', 'verify']);
  return { privateKey: kp.privateKey, publicJwk: pubJwk(await subtle.exportKey('jwk', kp.publicKey)) };
}

/** d = SHA-256(salt(16 bytes) || utf8(name) || 0x00 || utf8(JSON(value))) */
export async function disclosureDigest(saltB64, name, value) {
  const data = concat(unb64u(saltB64), te.encode(name), new Uint8Array([0]), te.encode(JSON.stringify(value)));
  return b64u(new Uint8Array(await subtle.digest('SHA-256', data)));
}

/**
 * Issue a batch of unlinkable credentials. Each has a fresh seed, salts, cred_id and holder key.
 * attrs: { given_name, family_name, birth_date: 'YYYY-MM-DD', country, student }
 * opts.holderKeys: optional array of { publicJwk, privateKey } created by the wallet (generated here if absent;
 * in a real deployment only the public JWK would be sent to the issuer).
 */
export async function issueBatch(issuer, attrs, opts = {}) {
  const { count = 5, now = new Date(), ttlDays = 365, holderKeys } = opts;
  const b = dayNumber(attrs.birth_date);
  if (b < 0 || b > MAX_DAY) throw new Error('Birth date out of supported range (1900-2100)');
  const issuedAt = Math.floor((now instanceof Date ? now.getTime() : now) / 1000);
  const out = [];
  for (let i = 0; i < count; i++) {
    const holder = holderKeys?.[i] ?? await generateHolderKey();
    const seed = randomBytes(32);
    const anchor = hashChain(seed, MAX_DAY - b);
    const disclosures = {}, digests = [];
    for (const name of ATTRIBUTES) {
      if (attrs[name] === undefined) continue;
      const salt = b64u(randomBytes(16));
      disclosures[name] = [salt, name, attrs[name]];
      digests.push(await disclosureDigest(salt, name, attrs[name]));
    }
    digests.sort(); // order reveals nothing about which digest is which attribute
    const payload = {
      issuer: issuer.name,
      anchor: b64u(anchor),
      max_day: MAX_DAY,
      digests,
      issued_at: issuedAt,
      expires_at: issuedAt + ttlDays * 86400,
      cred_id: b64u(randomBytes(16)),
      holder_key: holder.publicJwk,
    };
    const signature = await signJSON(issuer.privateKey, payload);
    out.push({
      credential: { payload, signature },               // public part, shown to verifiers
      secret: { seed: b64u(seed), birth_day: b, disclosures }, // stays in the wallet
      holderPrivateKey: holder.privateKey,              // stays in the wallet (non-extractable)
    });
  }
  return out;
}

// ---------------------------------------------------------------- holder
export class UnderageError extends Error {
  constructor(msg) { super(msg); this.name = 'UnderageError'; this.code = 'UNDERAGE'; }
}

/**
 * Build a presentation for a verifier request. Throws UnderageError when T < b (the chain cannot be walked backwards).
 * req: { nonce, audience, minAge = 18, disclose = [], now = new Date() }
 */
export async function present(entry, req) {
  const { nonce, audience, minAge = 18, disclose = [], now = new Date() } = req;
  if (typeof nonce !== 'string' || typeof audience !== 'string') throw new Error('nonce and audience are required');
  const T = thresholdDay(now, minAge);
  const b = entry.secret.birth_day;
  if (T < b) throw new UnderageError(`Cannot prove age ${minAge}+: born ${T - b < -1 ? (b - T) + ' days' : '1 day'} too late`);
  if (T > entry.credential.payload.max_day) throw new Error('Threshold is beyond the chain range');
  const P = b64u(hashChain(unb64u(entry.secret.seed), T - b));
  const claim = { type: 'age_over', years: minAge, threshold_day: T };
  const disclosures = disclose.map((name) => {
    const d = entry.secret.disclosures[name];
    if (!d) throw new Error(`Unknown attribute "${name}"`);
    return d;
  });
  const holder_signature = await signJSON(entry.holderPrivateKey, { nonce, audience, claim, proof: P, disclosures });
  return { type: 'PrivateProof/v1', credential: entry.credential, claim, proof: P, disclosures, nonce, audience, holder_signature };
}

// ---------------------------------------------------------------- verifier
/**
 * Verify a presentation. The verifier computes T itself from its own clock.
 * opts: { issuerPublicJwk, nonce, audience, minAge = 18, now = new Date(), skewSeconds = 300 }
 * Returns { ok, reasons[], learned{}, threshold_date }
 */
export async function verify(pres, opts) {
  const { issuerPublicJwk, nonce, audience, minAge = 18, now = new Date(), skewSeconds = 300 } = opts;
  const reasons = [], disclosed = {};
  const T = thresholdDay(now, minAge);
  let payload;
  try {
    if (!pres || typeof pres !== 'object' || !pres.credential?.payload) throw new Error('missing credential');
    payload = pres.credential.payload;

    // 1. issuer signature
    let issuerOk = false;
    try { issuerOk = await verifyJSON(issuerPublicJwk, pres.credential.signature, payload); } catch { issuerOk = false; }
    if (!issuerOk) reasons.push('Issuer signature is invalid (forged, tampered, or not from a trusted issuer)');

    // 2. validity period
    const nowS = Math.floor((now instanceof Date ? now.getTime() : now) / 1000);
    if (!(Number.isInteger(payload.expires_at) && nowS < payload.expires_at)) reasons.push('Credential has expired');
    if (!(Number.isInteger(payload.issued_at) && payload.issued_at <= nowS + skewSeconds)) reasons.push('Credential issue time is in the future');

    // 3. nonce + audience (freshness, anti-replay)
    if (pres.nonce !== nonce) reasons.push('Nonce does not match this request (replayed or stale presentation)');
    if (pres.audience !== audience) reasons.push(`Audience mismatch: presentation was made for "${pres.audience}"`);

    // 4. holder binding: signature by the device key named in the signed credential, over OUR nonce/audience
    let holderOk = false;
    try {
      holderOk = await verifyJSON(payload.holder_key, pres.holder_signature,
        { nonce, audience, claim: pres.claim, proof: pres.proof, disclosures: pres.disclosures });
    } catch { holderOk = false; }
    if (!holderOk) reasons.push('Holder signature is invalid (not signed by the credential\'s device key for this nonce/audience)');

    // 5. hash-chain range proof against the verifier's own T
    if (pres.claim?.type !== 'age_over' || pres.claim?.years !== minAge) reasons.push(`Claim is not "age over ${minAge}"`);
    const maxDay = payload.max_day;
    if (!Number.isInteger(maxDay) || maxDay < T || maxDay - T > MAX_CHAIN) {
      reasons.push('Credential chain range is invalid');
    } else {
      let P = null;
      try { P = unb64u(pres.proof); } catch { /* handled below */ }
      if (!P || P.length !== 32) reasons.push('Age proof is malformed (expected 32 bytes)');
      else {
        let anchor = null;
        try { anchor = unb64u(payload.anchor); } catch { /* handled below */ }
        if (!anchor || !bytesEqual(hashChain(P, maxDay - T), anchor)) {
          reasons.push(`Age proof failed: H^(MAX-T)(P) does not equal the signed anchor (no proof of birth on or before ${dayToDate(T)})`);
        }
      }
    }

    // 6. selective disclosures
    const seen = new Set();
    const digests = new Set(Array.isArray(payload.digests) ? payload.digests : []);
    for (const d of Array.isArray(pres.disclosures) ? pres.disclosures : []) {
      if (!Array.isArray(d) || d.length !== 3 || typeof d[1] !== 'string') { reasons.push('Malformed disclosure'); continue; }
      const [salt, name, value] = d;
      if (!ATTRIBUTES.includes(name) || seen.has(name)) { reasons.push(`Unexpected or duplicate disclosure "${name}"`); continue; }
      seen.add(name);
      let dig = null;
      try { dig = await disclosureDigest(salt, name, value); } catch { /* handled below */ }
      if (!dig || !digests.has(dig)) reasons.push(`Disclosure "${name}" does not match any signed digest`);
      else disclosed[name] = value;
    }
    if (!Array.isArray(pres.disclosures)) reasons.push('Disclosures must be a list');
  } catch (e) {
    reasons.push('Malformed presentation: ' + e.message);
  }
  const ok = reasons.length === 0;
  const learned = ok ? { [`age_over_${minAge}`]: true, issuer: payload.issuer, ...disclosed } : {};
  return { ok, reasons, learned, threshold_date: dayToDate(T) };
}
