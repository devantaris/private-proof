import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createIssuer, issueBatch, present, verify, dayNumber, dayToDate, thresholdDay, MAX_DAY,
  hashChain, sha256_32, b64u, unb64u, randomBytes, UnderageError,
} from '../src/proof.js';

const NOW = new Date('2026-12-11T12:00:00Z');
const SITE = { audience: 'https://nightowl.example', nonce: 'n-' + b64u(randomBytes(12)) };
const ADULT = {
  given_name: 'Margarethe', family_name: 'Okonkwo-Lindqvist', birth_date: '1994-03-27', country: 'NL', student: false,
};
const ms = (t0) => (performance.now() - t0).toFixed(1) + ' ms';
const clone = (o) => JSON.parse(JSON.stringify(o));
const flipFirstByte = (s) => { const b = unb64u(s); b[0] ^= 1; return b64u(b); };

const issuer = await createIssuer('Civic Registry');
const vopts = (extra = {}) => ({ issuerPublicJwk: issuer.publicJwk, nonce: SITE.nonce, audience: SITE.audience, now: NOW, ...extra });
const batch = await issueBatch(issuer, ADULT, { now: NOW });

test('day numbers and threshold', () => {
  assert.equal(dayNumber('1900-01-01'), 0);
  assert.equal(dayNumber('1900-01-02'), 1);
  assert.equal(MAX_DAY, 73049);
  assert.equal(dayToDate(dayNumber('2008-12-11')), '2008-12-11');
  assert.equal(thresholdDay(NOW, 18), dayNumber('2008-12-11'));
  assert.equal(thresholdDay(new Date('2028-02-29T00:00:00Z'), 18), dayNumber('2010-02-28'));
});

test('pure-JS SHA-256 matches WebCrypto', async () => {
  const inputs = [new Uint8Array(32), new Uint8Array(32).fill(0xff), ...Array.from({ length: 8 }, () => randomBytes(32))];
  for (const x of inputs) {
    const ref = new Uint8Array(await crypto.subtle.digest('SHA-256', x));
    assert.deepEqual(sha256_32(x), ref);
  }
  // chain of 50 iterations vs 50 WebCrypto digests
  let x = randomBytes(32), y = x;
  for (let i = 0; i < 50; i++) y = new Uint8Array(await crypto.subtle.digest('SHA-256', y));
  assert.deepEqual(hashChain(x, 50), y);
  assert.deepEqual(hashChain(x, 0), x);
});

test('an adult proof verifies and reveals only the bit (+ chosen attributes)', async () => {
  const t0 = performance.now();
  const pres = await present(batch[0], { ...SITE, now: NOW, disclose: ['country'] });
  const t1 = performance.now();
  const res = await verify(pres, vopts());
  const t2 = performance.now();
  console.log(`  [timing] present ${(t1 - t0).toFixed(1)} ms, verify ${(t2 - t1).toFixed(1)} ms (born 1994)`);
  assert.equal(res.ok, true, res.reasons.join('; '));
  assert.deepEqual(res.reasons, []);
  assert.deepEqual(res.learned, { age_over_18: true, issuer: 'Civic Registry', country: 'NL' });
});

test('undisclosed attributes are absent from the serialized presentation', async () => {
  const pres = await present(batch[1], { ...SITE, now: NOW, disclose: ['country'] });
  const s = JSON.stringify(pres);
  for (const secret of ['Margarethe', 'Okonkwo-Lindqvist', '1994-03-27', '1994', 'given_name', 'family_name', 'birth_date']) {
    assert.ok(!s.includes(secret), `presentation leaks "${secret}"`);
  }
  assert.ok(s.includes('"NL"'), 'chosen attribute should be present');
  assert.ok(!s.includes(batch[1].secret.seed), 'seed must never leave the wallet');
});

