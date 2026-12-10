# Private Proof

Prove "I am over 18" to a website, and optionally reveal chosen attributes such as your country, without revealing your name, birth date or ID document. The website learns one bit (plus anything you explicitly choose to share).

Zero dependencies, no build step. All cryptography uses WebCrypto (`crypto.subtle`, ECDSA P-256 and SHA-256) plus a small synchronous pure-JS SHA-256 for hash chains. It runs in modern browsers and in Node 24.

## Run it

Demo (three panes: issuer, wallet, website, plus an X-ray panel):

```
cd private-proof
python -m http.server 8742
```

Then open http://127.0.0.1:8742/ . Use `127.0.0.1` or `localhost`: WebCrypto's `crypto.subtle` is only available in secure contexts.

Tests:

```
cd private-proof
node --test
```

## Files

| File | What |
|---|---|
| `src/proof.js` | All the crypto as an ES module: `createIssuer()`, `issueBatch()`, `present()`, `verify()`, `dayNumber()`, `thresholdDay()`, `hashChain()` / `sha256_32()` (pure-JS SHA-256) |
| `test/proof.test.js` | `node --test` suite, prints timings |
| `index.html`, `app.js`, `style.css` | Demo UI |

## How it works

Three parties: an **issuer** (the fictional "Civic Registry", which checks your real ID once), a **wallet** on your device, and a **verifier** (a website).

### 1. Hash-chain range proof for the birth date

Day numbers count days since 1900-01-01 (UTC). Let `b` be the birth day and `MAX` the day number of 2100-01-01 (73049). `H` is SHA-256 and `H^n` means applying it `n` times.

- **Issuance.** The issuer picks a random 32-byte seed `s` and computes the anchor `A = H^(MAX - b)(s)`. It signs `A`; the wallet keeps `s` and `b`.
- **Proving.** The verifier asks "born on or before day `T`?", where the verifier itself computes `T` = today (UTC) minus 18 years. The wallet sends `P = H^(T - b)(s)`. That needs `T - b >= 0`. If `T < b` the wallet would need to run SHA-256 backwards, so `present()` throws `UnderageError`.
- **Verifying.** The verifier computes `H^(MAX - T)(P)` and checks it equals the signed `A`:

```
H^(MAX - T)(P) = H^(MAX - T)(H^(T - b)(s)) = H^(MAX - b)(s) = A
```

The verifier learns `b <= T` and nothing else about `b`: `P` is just a point on a chain that starts at a secret random seed. An underage holder (`b > T`) only has chain values at positions `>= MAX - b` steps from the anchor, and needs one that is `MAX - T` steps away, which is further. Producing it means inverting SHA-256.

Chains are up to ~73,000 SHA-256 iterations. Calling `crypto.subtle.digest` (async) per step is too slow, so `hashChain()` is a synchronous pure-JS SHA-256 specialised for 32-byte inputs: one padded block, state kept as eight 32-bit words, reused buffers. The tests check it against WebCrypto for 10 random and fixed inputs, and against a 50-step WebCrypto chain.

### 2. Selective disclosure (SD-JWT style)

For each attribute (`given_name`, `family_name`, `birth_date`, `country`, `student`) the issuer draws a random 16-byte salt and computes

```
d = SHA-256(salt || utf8(name) || 0x00 || utf8(JSON(value)))
```

The 0x00 separator and JSON value encoding keep the concatenation unambiguous. The signed credential contains only the sorted list of digests. To reveal an attribute, the wallet sends the `[salt, name, value]` triple; the verifier recomputes the digest and checks it is in the signed list. Undisclosed attributes stay hidden behind salted hashes.

### 3. Issuer signature

ECDSA P-256 / SHA-256 over canonical JSON (recursively sorted keys, no whitespace) of:

```
{ issuer, anchor, max_day, digests, issued_at, expires_at, cred_id, holder_key }
```

`holder_key` is the wallet's public JWK. Verifiers are configured with the issuer's public JWK.

### 4. Holder binding and anti-replay

At issuance the wallet generates its own ECDSA P-256 key pair per credential; the issuer puts the public key in the signed payload. A presentation carries a holder signature over canonical JSON of `{ nonce, audience, claim, proof: P, disclosures }`. The verifier checks it against **its own** nonce and audience, so a presentation replayed to another site, or re-used with a different nonce, fails. Editing the `nonce`/`audience` fields in a stolen presentation doesn't help either, because the signature no longer matches.

### 5. Unlinkability across sites

The issuer issues a batch of 5 credentials, each with a fresh seed (so a fresh anchor), fresh salts (so fresh digests), a fresh `cred_id` and a fresh holder key. The wallet uses a different credential per website (by audience), so two sites comparing what they received see nothing in common. When the batch runs out the demo reuses one and says so.

### What `verify()` checks

Issuer signature, validity period (`issued_at`/`expires_at`), nonce, audience, holder signature, that the claim is "age over 18", the hash chain against the verifier's own `T`, and every disclosure. It collects every failure and returns:

```js
{ ok: boolean, reasons: string[], learned: { age_over_18: true, issuer, ...disclosed }, threshold_date }
```

`learned` is empty unless `ok` is true.

