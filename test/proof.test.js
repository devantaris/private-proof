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

test('an underage holder cannot present, and a forged P fails', async () => {
  const minor = await issueBatch(issuer, { ...ADULT, birth_date: '2009-06-01' }, { now: NOW, count: 1 });
  await assert.rejects(present(minor[0], { ...SITE, now: NOW }), UnderageError);
  // forge: take a real presentation shape, replace P with the raw seed and with random bytes, re-sign with holder key
  const adultish = { ...minor[0], secret: { ...minor[0].secret, birth_day: dayNumber('2000-01-01') } };
  const forged = await present(adultish, { ...SITE, now: NOW }); // wrong P, valid holder signature
  const r1 = await verify(forged, vopts());
  assert.equal(r1.ok, false);
  assert.ok(r1.reasons.some((r) => r.startsWith('Age proof failed')), r1.reasons.join('; '));
  assert.deepEqual(r1.learned, {});
});

test('tampered P, anchor or signature fails', async () => {
  const pres = await present(batch[0], { ...SITE, now: NOW });
  const p1 = clone(pres); p1.proof = flipFirstByte(p1.proof);
  const p2 = clone(pres); p2.credential.payload.anchor = flipFirstByte(p2.credential.payload.anchor);
  const p3 = clone(pres); p3.credential.signature = flipFirstByte(p3.credential.signature);
  const p4 = clone(pres); p4.holder_signature = flipFirstByte(p4.holder_signature);
  for (const [label, p] of [['P', p1], ['anchor', p2], ['issuer sig', p3], ['holder sig', p4]]) {
    const r = await verify(p, vopts());
    assert.equal(r.ok, false, `tampered ${label} should fail`);
  }
  assert.ok((await verify(p1, vopts())).reasons.some((r) => r.startsWith('Age proof failed')));
  assert.ok((await verify(p3, vopts())).reasons.some((r) => r.startsWith('Issuer signature')));
});

test('a wrong issuer key fails', async () => {
  const other = await createIssuer('Civic Registry');
  const pres = await present(batch[0], { ...SITE, now: NOW });
  const r = await verify(pres, vopts({ issuerPublicJwk: other.publicJwk }));
  assert.equal(r.ok, false);
  assert.ok(r.reasons.some((x) => x.startsWith('Issuer signature')));
});

test('an expired credential fails', async () => {
  const old = await issueBatch(issuer, ADULT, { now: new Date('2024-01-01T00:00:00Z'), ttlDays: 365, count: 1 });
  const pres = await present(old[0], { ...SITE, now: NOW });
  const r = await verify(pres, vopts());
  assert.equal(r.ok, false);
  assert.deepEqual(r.reasons, ['Credential has expired']);
});

test('a replay with a different nonce or audience fails', async () => {
  const pres = await present(batch[0], { ...SITE, now: NOW });
  const r1 = await verify(pres, vopts({ nonce: 'fresh-nonce-123' }));
  assert.equal(r1.ok, false);
  assert.ok(r1.reasons.some((x) => x.startsWith('Nonce')));
  const r2 = await verify(pres, vopts({ audience: 'https://other-site.example' }));
  assert.equal(r2.ok, false);
  assert.ok(r2.reasons.some((x) => x.startsWith('Audience')));
  // rewriting nonce/audience fields in the presentation doesn't help: holder signature breaks
  const p = clone(pres); p.nonce = 'fresh-nonce-123';
  const r3 = await verify(p, vopts({ nonce: 'fresh-nonce-123' }));
  assert.equal(r3.ok, false);
  assert.ok(r3.reasons.some((x) => x.startsWith('Holder signature')));
});

test('a disclosure with a modified value fails', async () => {
  const pres = await present(batch[0], { ...SITE, now: NOW, disclose: ['country', 'student'] });
  const p = clone(pres); p.disclosures[0][2] = 'US';
  const r = await verify(p, vopts());
  assert.equal(r.ok, false);
});

test('batch credentials have distinct anchors, cred_ids, holder keys and digests', () => {
  assert.equal(batch.length, 5);
  const uniq = (f) => new Set(batch.map(f)).size;
  assert.equal(uniq((e) => e.credential.payload.anchor), 5);
  assert.equal(uniq((e) => e.credential.payload.cred_id), 5);
  assert.equal(uniq((e) => e.credential.payload.holder_key.x), 5);
  assert.equal(uniq((e) => e.credential.payload.digests.join()), 5);
});

test('boundary: turning 18 exactly today passes; one day short fails', async () => {
  const [exact] = await issueBatch(issuer, { ...ADULT, birth_date: '2008-12-11' }, { now: NOW, count: 1 });
  const pres = await present(exact, { ...SITE, now: NOW });
  assert.equal(pres.proof, exact.secret.seed); // T - b = 0, so P = s
  assert.equal((await verify(pres, vopts())).ok, true);

  const [short] = await issueBatch(issuer, { ...ADULT, birth_date: '2008-12-12' }, { now: NOW, count: 1 });
  await assert.rejects(present(short, { ...SITE, now: NOW }), UnderageError);
  // the best the one-day-short holder can send is the seed itself; it must not verify
  const fake = await present({ ...short, secret: { ...short.secret, birth_day: short.secret.birth_day - 1 } }, { ...SITE, now: NOW });
  assert.equal(fake.proof, short.secret.seed);
  assert.equal((await verify(fake, vopts())).ok, false);
  // ...but tomorrow the same credential verifies
  const tomorrow = new Date('2026-12-12T12:00:00Z');
  const p2 = await present(short, { ...SITE, now: tomorrow });
  assert.equal((await verify(p2, vopts({ now: tomorrow }))).ok, true);
});

test('timing: worst-case chain (born 1900-01-02)', async () => {
  let t = performance.now();
  const [old] = await issueBatch(issuer, { ...ADULT, birth_date: '1900-01-02' }, { now: NOW, count: 1 });
  const tIssue = ms(t);
  t = performance.now();
  const pres = await present(old, { ...SITE, now: NOW });
  const tPresent = ms(t);
  t = performance.now();
  const r = await verify(pres, vopts());
  const tVerify = ms(t);
  assert.equal(r.ok, true);
  t = performance.now();
  hashChain(randomBytes(32), 100000);
  const tRaw = ms(t);
  console.log(`  [timing] worst case ${MAX_DAY - 1} total chain steps: issue(1 cred) ${tIssue}, present ${tPresent}, verify ${tVerify}; raw 100k SHA-256 ${tRaw}`);
  t = performance.now();
  await issueBatch(issuer, ADULT, { now: NOW, count: 5 });
  console.log(`  [timing] issueBatch(5, born 1994) ${ms(t)}`);
});
