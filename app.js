import * as PP from './src/proof.js';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const short = (s, n = 10) => (s.length > n ? s.slice(0, n) + '…' : s);
const fmt = (ms) => (ms < 10 ? ms.toFixed(2) : ms.toFixed(1)) + ' ms';
const ICON_OK = '<svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="10" fill="currentColor"/><path d="M5.5 10.5l3 3 6-6.5" stroke="#fff" stroke-width="2.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const ICON_BAD = '<svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="10" fill="currentColor"/><path d="M6.5 6.5l7 7m0-7l-7 7" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/></svg>';

const SITES = {
  nightowl: { name: 'Night Owl Cinema', audience: 'https://nightowl-cinema.example', blurb: 'Late-night horror marathon. Age-restricted: 18+.' },
  vinovault: { name: 'Vino Vault', audience: 'https://vinovault.example', blurb: 'Natural wines, delivered. You must be 18+ to order.' },
};
const OPTIONAL = [
  { name: 'country', label: 'Country', why: 'for regional pricing' },
  { name: 'student', label: 'Student status', why: 'for a student discount' },
];
const COUNTRY_NAMES = { NL: 'Netherlands', DE: 'Germany', IN: 'India', GB: 'United Kingdom', US: 'United States', BR: 'Brazil' };
const ADDRESSES = ['12 Lantern Lane, Riverton 4021', '7 Quarry Road, Flat 3B, Elmsford 1180', '221 Harbour Street, Northgate 5532'];

const state = {
  issuer: null,
  wallet: [],                 // [{ entry, usedBy: Set<siteName> }]
  assignments: new Map(),     // audience -> credential index (one credential per site)
  person: null,               // what the registry saw (for the "ID upload would leak" panel)
  pending: null,              // { siteKey, request }
  last: null,                 // { siteKey, request, pres }
  timings: {},
};

// ------------------------------------------------------------------ helpers
function utcToday() { const n = new Date(); return new Date(Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate())); }
function isoYearsAgo(years, extraDays = 0) {
  const t = utcToday();
  const d = new Date(Date.UTC(t.getUTCFullYear() - years, t.getUTCMonth(), t.getUTCDate()) - extraDays * 86400000);
  return d.toISOString().slice(0, 10);
}
function fillForm(p) {
  const f = $('issueForm');
  f.given_name.value = p.given_name; f.family_name.value = p.family_name; f.birth_date.value = p.birth_date;
  f.country.value = p.country; f.student.checked = p.student;
  renderLeak();
}
function readForm() {
  const f = $('issueForm');
  return {
    given_name: f.given_name.value.trim(), family_name: f.family_name.value.trim(), birth_date: f.birth_date.value,
    country: f.country.value, student: f.student.checked,
  };
}
function setTiming(key, label, value) { state.timings[key] = [label, value]; renderTimings(); }
function renderTimings() {
  $('timings').innerHTML = Object.values(state.timings).map(([l, v]) => `<dt>${esc(l)}</dt><dd>${esc(v)}</dd>`).join('');
}
function age(birthIso) {
  const b = new Date(birthIso + 'T00:00:00Z'), t = utcToday();
  let a = t.getUTCFullYear() - b.getUTCFullYear();
  if (t.getUTCMonth() < b.getUTCMonth() || (t.getUTCMonth() === b.getUTCMonth() && t.getUTCDate() < b.getUTCDate())) a--;
  return a;
}

// ------------------------------------------------------------------ issuer
async function onIssue(ev) {
  ev.preventDefault();
  const attrs = readForm();
  const btn = $('issueBtn');
  btn.disabled = true;
  $('issueStatus').textContent = 'Checking ID document… (simulated)';
  await new Promise((r) => setTimeout(r, 500));
  try {
    const t0 = performance.now();
    const batch = await PP.issueBatch(state.issuer, attrs, { count: 5 });
    const dt = performance.now() - t0;
    const steps = PP.MAX_DAY - PP.dayNumber(attrs.birth_date);
    state.person = { ...attrs, id_number: 'CR-' + String(Math.floor(1e7 + Math.random() * 9e7)), address: ADDRESSES[Math.floor(Math.random() * ADDRESSES.length)] };
    state.wallet = batch.map((entry) => ({ entry, usedBy: new Set() }));
    state.assignments.clear();
    state.last = null; state.pending = null;
    state.timings = {};
    setTiming('issue', 'Issue 5 credentials', `${fmt(dt)} (${steps.toLocaleString()} SHA-256 steps each)`);
    $('issueStatus').textContent = `ID checked. Issued ${batch.length} unlinkable credentials to the wallet. The registry saw your birth date once; it is not in any credential.`;
    $('batch').innerHTML = '<ol class="creds">' + batch.map((e, i) =>
      `<li class="cred"><div class="top-line"><span>Credential #${i + 1}</span><span class="mono">${esc(short(e.credential.payload.cred_id, 8))}</span></div>
       <div class="meta">anchor <span class="mono">${esc(short(e.credential.payload.anchor, 18))}</span> · ${e.credential.payload.digests.length} salted digests · expires ${new Date(e.credential.payload.expires_at * 1000).toISOString().slice(0, 10)}</div></li>`).join('') + '</ol>';
    $('consent').hidden = true;
    $('verdict').innerHTML = ''; $('verdict').className = 'verdict';
    $('xrayJson').textContent = 'Nothing sent yet.'; $('xrayBytes').textContent = '';
    $('tamperBtn').disabled = true; $('replayBtn').disabled = true;
    renderWallet(); renderLeak();
  } catch (e) {
    $('issueStatus').textContent = 'Could not issue: ' + e.message;
  } finally {
    btn.disabled = false;
  }
}

// ------------------------------------------------------------------ wallet
function renderWallet() {
  $('walletEmpty').hidden = state.wallet.length > 0;
  $('credList').innerHTML = state.wallet.map((w, i) => {
    const p = w.entry.credential.payload;
    const used = [...w.usedBy];
    return `<li class="cred ${used.length ? 'used' : ''}">
      <div class="top-line"><span>Credential #${i + 1} · ${esc(p.issuer)}</span>${used.length ? `<span class="pill">${esc(used.join(', '))}</span>` : '<span class="meta">unused</span>'}</div>
      <div class="meta">anchor <span class="mono">${esc(short(p.anchor, 18))}</span> · device key <span class="mono">${esc(short(p.holder_key.x, 10))}</span></div>
    </li>`;
  }).join('');
}

function pickCredential(audience) {
  if (state.assignments.has(audience)) return { index: state.assignments.get(audience), reused: false };
  const taken = new Set(state.assignments.values());
  let index = state.wallet.findIndex((_, i) => !taken.has(i));
  let reused = false;
  if (index < 0) { index = state.assignments.size % state.wallet.length; reused = true; }
  state.assignments.set(audience, index);
  return { index, reused };
}

function showConsent(siteKey, request) {
  const site = SITES[siteKey];
  const sheet = $('consent');
  sheet.className = 'sheet';
  sheet.hidden = false;
  sheet.innerHTML = `
    <h3>${esc(site.name)} wants to know:</h3>
    <p class="ask"><strong>Are you over ${request.minAge}?</strong></p>
    <p class="sub">Shared: a yes/no proof only. Not your name, birth date or ID. Site: <span class="mono">${esc(site.audience)}</span></p>
    ${OPTIONAL.map((o) => `
      <label class="opt"><span>Also share ${esc(o.label.toLowerCase())}<br><small>optional, ${esc(o.why)}</small></span>
        <span class="switch"><input type="checkbox" data-attr="${o.name}"><span></span></span></label>`).join('')}
    <div class="buttons">
      <button type="button" id="declineBtn">Decline</button>
      <button type="button" class="primary" id="approveBtn">Approve</button>
    </div>`;
  $('declineBtn').onclick = () => {
    sheet.hidden = true; state.pending = null;
    renderVerdict('neutral', 'Declined', ['You declined. Nothing was shared with the site.']);
  };
  $('approveBtn').onclick = () => {
    const disclose = [...sheet.querySelectorAll('input[data-attr]:checked')].map((i) => i.dataset.attr);
    approve(siteKey, request, disclose).catch((e) => renderVerdict('bad', 'Wallet error', [e.message]));
  };
  $('approveBtn').focus();
}

async function approve(siteKey, request, disclose) {
  const site = SITES[siteKey];
  const { index, reused } = pickCredential(site.audience);
  const entry = state.wallet[index].entry;
  let pres;
  const t0 = performance.now();
  try {
    pres = await PP.present(entry, { nonce: request.nonce, audience: site.audience, minAge: request.minAge, disclose });
  } catch (e) {
    if (e.code !== 'UNDERAGE') throw e;
    state.assignments.delete(site.audience);
    showBlocked(siteKey, request, entry, e);
    return;
  }
  const tPresent = performance.now() - t0;
  const steps = pres.claim.threshold_day - entry.secret.birth_day;
  setTiming('present', 'Wallet: build proof', `${fmt(tPresent)} (${steps.toLocaleString()} SHA-256 steps + ECDSA sign)`);
  $('consent').hidden = true;
  state.wallet[index].usedBy.add(site.name);
  renderWallet();
  await websiteReceive(siteKey, request, pres, { credIndex: index, reused });
}

function showBlocked(siteKey, request, entry, err) {
  const site = SITES[siteKey];
  const sheet = $('consent');
  sheet.className = 'sheet blocked';
  sheet.innerHTML = `
    <h3>Your wallet can't prove this</h3>
    <p class="ask">${esc(site.name)} asked whether you are over ${request.minAge}. Your credential's hash chain starts after the cut-off date, and SHA-256 can't be run backwards, so no valid proof exists. <strong>Nothing was sent.</strong></p>
    <p class="fine mono">${esc(err.name)}: ${esc(err.message)}</p>
    <div class="buttons">
      <button type="button" id="closeBlocked">Close</button>
      <button type="button" class="danger" id="forgeBtn">Send a forged proof anyway</button>
    </div>`;
  renderVerdict('neutral', 'No proof received', ['The wallet could not produce an age proof, so the site has nothing to check.']);
  $('closeBlocked').onclick = () => { sheet.hidden = true; };
  $('forgeBtn').onclick = async () => {
    // A cheating wallet: pretend the birth day is exactly the threshold, so P = seed (the earliest chain value it has).
    const T = PP.thresholdDay(new Date(), request.minAge);
    const fake = { ...entry, secret: { ...entry.secret, birth_day: T } };
    const pres = await PP.present(fake, { nonce: request.nonce, audience: site.audience, minAge: request.minAge });
    sheet.hidden = true;
    await websiteReceive(siteKey, request, pres, { forged: true });
  };
}

// ------------------------------------------------------------------ website (verifier)
function onRequest() {
  const siteKey = $('siteSelect').value;
  if (!state.wallet.length) {
    renderVerdict('neutral', 'No wallet credential', ['Issue credentials at the Civic Registry first (pane 1).']);
    return;
  }
  const request = { nonce: PP.b64u(PP.randomBytes(16)), audience: SITES[siteKey].audience, minAge: 18 };
  state.pending = { siteKey, request };
  showConsent(siteKey, request);
  if (window.matchMedia('(max-width: 980px)').matches) $('walletPane').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function websiteReceive(siteKey, request, pres, info = {}) {
  const site = SITES[siteKey];
  const t0 = performance.now();
  const res = await PP.verify(pres, { issuerPublicJwk: state.issuer.publicJwk, nonce: request.nonce, audience: site.audience, minAge: request.minAge });
  const tVerify = performance.now() - t0;
  setTiming('verify', 'Website: verify', `${fmt(tVerify)} (${(pres.credential.payload.max_day - PP.thresholdDay(new Date(), request.minAge)).toLocaleString()} SHA-256 steps + 2 ECDSA verifies)`);
  state.last = { siteKey, request, pres };
  const notes = [];
  if (info.forged) notes.push('This presentation was forged by a cheating wallet (P = seed).');
  if (info.reused) notes.push('Wallet ran out of fresh credentials and reused one: this site could be linked to another.');
  renderResult(res, site, pres, notes);
  renderXray(pres);
  $('tamperBtn').disabled = false; $('replayBtn').disabled = false;
  if (window.matchMedia('(max-width: 980px)').matches) $('sitePane').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function renderResult(res, site, pres, notes = [], title) {
  if (res.ok) {
    const learned = Object.entries(res.learned).map(([k, v]) => `<code>${esc(k)}</code> = ${esc(JSON.stringify(v))}`).join(', ');
    renderVerdict('ok', title || `Verified: over 18`, [], `
      <div class="learned">${esc(site.name)} learned: ${learned}</div>
      <div class="learned fine">Anchor seen by this site: <span class="mono">${esc(short(pres.credential.payload.anchor, 16))}</span> (other sites get a different credential)</div>
      ${notes.map((n) => `<div class="learned fine">${esc(n)}</div>`).join('')}`);
  } else {
    renderVerdict('bad', title || 'Not verified', [...notes, ...res.reasons]);
  }
}

function renderVerdict(kind, heading, reasons = [], extra = '') {
  const v = $('verdict');
  v.className = 'verdict ' + kind;
  const icon = kind === 'ok' ? ICON_OK : kind === 'bad' ? ICON_BAD : '';
  v.innerHTML = `<div class="big">${icon}<span>${esc(heading)}</span></div>` +
    (reasons.length ? `<ul>${reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>` : '') + extra;
}

function onTamper() {
  if (!state.last) return;
  const { siteKey, request, pres } = state.last;
  const copy = structuredClone(pres);
  const bytes = PP.unb64u(copy.proof);
  const i = Math.floor(Math.random() * bytes.length);
  const before = bytes[i];
  bytes[i] ^= 1 << Math.floor(Math.random() * 8);
  copy.proof = PP.b64u(bytes);
  const hex = (x) => x.toString(16).padStart(2, '0');
  const site = SITES[siteKey];
  const t0 = performance.now();
  PP.verify(copy, { issuerPublicJwk: state.issuer.publicJwk, nonce: request.nonce, audience: site.audience, minAge: request.minAge }).then((res) => {
    setTiming('verify', 'Website: verify (tampered)', fmt(performance.now() - t0));
    renderResult(res, site, copy, [`Tampered: flipped one bit in byte ${i} of P (0x${hex(before)} → 0x${hex(bytes[i])}) and re-verified.`], res.ok ? 'Verified (unexpected!)' : 'Tampered proof rejected');
    renderXray(copy, 'proof');
  });
}

async function onReplay() {
  if (!state.last) return;
  const { siteKey, pres } = state.last;
  const otherKey = siteKey === 'nightowl' ? 'vinovault' : 'nightowl';
  const other = SITES[otherKey];
  $('siteSelect').value = otherKey; renderSite();
  const nonce = PP.b64u(PP.randomBytes(16));
  const res = await PP.verify(pres, { issuerPublicJwk: state.issuer.publicJwk, nonce, audience: other.audience, minAge: 18 });
  renderResult(res, other, pres, [`Replay: ${other.name} received the presentation made for ${SITES[siteKey].name}, and checked it against its own fresh nonce.`], res.ok ? 'Verified (unexpected!)' : 'Replay rejected');
  renderXray(pres);
}

function renderSite() {
  const site = SITES[$('siteSelect').value];
  $('siteName').textContent = site.name;
  $('siteBlurb').textContent = site.blurb;
}

// ------------------------------------------------------------------ x-ray
function renderXray(pres, highlightKey) {
  const json = JSON.stringify(pres, null, 2);
  $('xrayBytes').textContent = `(${new TextEncoder().encode(JSON.stringify(pres)).length} bytes)`;
  let html = esc(json)
    .replace(/(&quot;[^&\n]*?&quot;)(\s*:)/g, '<span class="k">$1</span>$2')
    .replace(/(:\s*|^\s*)(&quot;.*?&quot;)/gm, '$1<span class="s">$2</span>')
    .replace(/(:\s*)(-?\d+(?:\.\d+)?|true|false)/g, '$1<span class="n">$2</span>');
  if (highlightKey) {
    html = html.replace(new RegExp(`(<span class="k">&quot;${highlightKey}&quot;</span>: )(<span class="s">[^<]*</span>)`), '$1<span class="hl">$2</span>');
  }
  $('xrayJson').innerHTML = html;
}

function renderLeak() {
  const p = state.person || { ...readForm(), id_number: 'CR-48213907', address: ADDRESSES[0] };
  const rows = [
    ['Full name', `${p.given_name} ${p.family_name}`.trim() || '(empty)'],
    ['Birth date', p.birth_date ? `${p.birth_date} (age ${age(p.birth_date)})` : '(empty)'],
    ['ID number', p.id_number],
    ['Address', p.address],
    ['Nationality', COUNTRY_NAMES[p.country] || p.country],
    ['Student', p.student ? 'yes' : 'no'],
    ['Photo', 'your face, high resolution'],
  ];
  $('leakList').innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
}

// ------------------------------------------------------------------ init
async function init() {
  state.issuer = await PP.createIssuer('Civic Registry');
  const thumb = await PP.jwkThumbprint(state.issuer.publicJwk);
  $('issuerKey').innerHTML = `Registry public key (ECDSA P-256), thumbprint <span class="mono">${esc(short(thumb, 22))}</span>. Websites trust only this key.`;
  fillForm({ given_name: 'Margarethe', family_name: 'Okonkwo-Lindqvist', birth_date: '1994-03-27', country: 'NL', student: false });
  $('presetAdult').onclick = () => fillForm({ given_name: 'Margarethe', family_name: 'Okonkwo-Lindqvist', birth_date: '1994-03-27', country: 'NL', student: false });
  $('presetMinor').onclick = () => fillForm({ given_name: 'Tobias', family_name: 'Ferreira-Haas', birth_date: isoYearsAgo(17, 40), country: 'DE', student: true });
  $('issueForm').addEventListener('submit', onIssue);
  $('issueForm').addEventListener('input', () => { if (!state.wallet.length) renderLeak(); });
  $('requestBtn').onclick = onRequest;
  $('tamperBtn').onclick = onTamper;
  $('replayBtn').onclick = onReplay;
  $('siteSelect').onchange = renderSite;
  renderSite(); renderWallet(); renderTimings();
}
init().catch((e) => {
  document.body.insertAdjacentHTML('afterbegin', `<div class="verdict bad" style="margin-bottom:12px"><div class="big">Startup failed</div><ul><li>${esc(e.message)}</li></ul><p class="fine">Private Proof needs a modern browser with WebCrypto, served over http://127.0.0.1 or https (crypto.subtle is unavailable on plain-http non-localhost origins).</p></div>`);
});
