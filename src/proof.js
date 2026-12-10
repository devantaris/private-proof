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

