const $ = id => document.getElementById(id);

/* ---------- tabs ---------- */
const tabs = [...document.querySelectorAll('[role=tab]')];
const TAB_NAMES = tabs.map(t => t.id.slice(4));
function showTab(name, focus) {
  for (const t of tabs) {
    const on = t.id === 'tab-' + name;
    t.setAttribute('aria-selected', on); t.tabIndex = on ? 0 : -1;
    $(t.getAttribute('aria-controls')).hidden = !on;
    if (on && focus) t.focus();
  }
  history.replaceState(null, '', '#' + name);
}
tabs.forEach((t, i) => {
  t.onclick = () => showTab(t.id.slice(4));
  t.onkeydown = e => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (step) showTab(TAB_NAMES[(i + step + tabs.length) % tabs.length], true);
    if (e.key === 'Home') showTab(TAB_NAMES[0], true);
    if (e.key === 'End') showTab(TAB_NAMES[tabs.length - 1], true);
  };
});
showTab(TAB_NAMES.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'uuid');

/* ---------- UUID ---------- */
let ids = [];
const opts = () => ({ upper: $('upper').checked, hyphens: $('hyphens').checked, braces: $('braces').checked });
function generate() {
  ids = [];
  const n = Number($('count').value);
  if (!Number.isInteger(n) || n < 1 || n > 100000) {
    $('status').textContent = 'Enter a quantity from 1 to 100,000.';
    $('preview').textContent = ''; $('summary').textContent = '';
  } else {
    const make = $('version').value === '7' ? uuidV7 : uuidV4, o = opts();
    ids = Array.from({ length: n }, () => formatUuid(make(), o));
    $('preview').textContent = ids.slice(0, 100).join('\n');
    $('summary').textContent = `${n.toLocaleString()} × v${$('version').value}` + (n > 100 ? ' · showing first 100' : '');
    $('status').textContent = '';
  }
  $('copy').disabled = $('download').disabled = !ids.length;
}
$('generate').onclick = generate;
for (const id of ['version', 'upper', 'hyphens', 'braces']) $(id).onchange = generate;
$('count').addEventListener('change', generate);
$('copy').onclick = async () => {
  const t = ids.join('\n');
  try { await navigator.clipboard.writeText(t); $('status').textContent = `Copied ${ids.length.toLocaleString()}.`; }
  catch {
    const a = document.createElement('textarea'); a.value = t; document.body.append(a); a.select();
    const ok = document.execCommand('copy'); a.remove();
    $('status').textContent = ok ? `Copied ${ids.length.toLocaleString()}.` : 'Copy unavailable; use Download CSV.';
  }
};
$('download').onclick = () => {
  const csv = ($('header').checked ? 'uuid\r\n' : '') + ids.join('\r\n') + '\r\n';
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  const a = document.createElement('a'); a.href = url; a.download = `uuids_v${$('version').value}_${ids.length}.csv`; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
generate();

/* ---------- checksum ---------- */
const ALGOS = ['MD5', 'SHA-1', 'SHA-256', 'SHA-512'];
const SHA_LIMIT = 1024 ** 3, CHUNK = 8 * 1024 * 1024;
let hashes = {}, run = 0;
const fmtBytes = n => n < 1024 ? `${n} B` : n < 1024 ** 2 ? `${(n / 1024).toFixed(1)} KB` : n < 1024 ** 3 ? `${(n / 1024 ** 2).toFixed(1)} MB` : `${(n / 1024 ** 3).toFixed(2)} GB`;

function render() {
  const box = $('results'); box.textContent = '';
  for (const a of ALGOS) {
    const row = document.createElement('div'); row.className = 'hash';
    const name = document.createElement('span'); name.textContent = a;
    const val = document.createElement('code'); val.textContent = hashes[a] ?? '—';
    const btn = document.createElement('button'); btn.className = 'secondary'; btn.textContent = 'Copy';
    btn.disabled = !/^[0-9a-f]+$/.test(hashes[a] || '');
    btn.setAttribute('aria-label', 'Copy ' + a);
    btn.onclick = async () => { try { await navigator.clipboard.writeText(hashes[a]); btn.textContent = 'Copied'; setTimeout(() => btn.textContent = 'Copy', 1200); } catch { btn.textContent = 'Select text'; } };
    row.append(name, val, btn); box.append(row);
  }
  verify();
}

function verify() {
  const want = $('expected').value.replace(/\s/g, '').toLowerCase(), v = $('verify');
  v.className = '';
  if (!want) { v.textContent = ''; return; }
  const hit = ALGOS.find(a => hashes[a] === want);
  if (hit) { v.textContent = `✓ Matches ${hit}.`; v.className = 'ok'; }
  else if (!Object.values(hashes).some(h => /^[0-9a-f]+$/.test(h))) v.textContent = 'Add a file or text to compare.';
  else { v.textContent = '✗ No match with any hash above.'; v.className = 'bad'; }
}
$('expected').addEventListener('input', verify);

async function shaAll(buf, id) {
  if (!crypto.subtle) { for (const a of ALGOS.slice(1)) hashes[a] = 'Needs HTTPS'; return; }
  for (const a of ALGOS.slice(1)) { if (id !== run) return; hashes[a] = hexOf(await crypto.subtle.digest(a, buf)); }
}

async function hashFile(file) {
  const id = ++run; hashes = {}; render();
  $('hsummary').textContent = `${file.name} · ${fmtBytes(file.size)}`;
  const md5 = new MD5(); const t0 = performance.now();
  for (let off = 0; off < file.size || off === 0; off += CHUNK) {
    if (id !== run) return;
    md5.update(new Uint8Array(await file.slice(off, off + CHUNK).arrayBuffer()));
    $('hstatus').textContent = `Reading… ${Math.min(100, Math.round(((off + CHUNK) / Math.max(file.size, 1)) * 100))}%`;
    if (file.size === 0) break;
  }
  hashes.MD5 = md5.hex(); render();
  if (file.size <= SHA_LIMIT) { $('hstatus').textContent = 'Computing SHA…'; await shaAll(await file.arrayBuffer(), id); }
  else for (const a of ALGOS.slice(1)) hashes[a] = 'File over 1 GB';
  if (id !== run) return;
  render(); $('hstatus').textContent = `Done in ${((performance.now() - t0) / 1000).toFixed(2)} s.`;
}

let textTimer;
async function hashText() {
  const id = ++run, bytes = new TextEncoder().encode($('text').value);
  hashes = { MD5: new MD5().update(bytes).hex() };
  await shaAll(bytes, id);
  if (id !== run) return;
  $('hsummary').textContent = `Text · ${fmtBytes(bytes.length)} (UTF-8)`; $('hstatus').textContent = ''; render();
}
$('text').addEventListener('input', () => { clearTimeout(textTimer); textTimer = setTimeout(hashText, 120); });

$('file').onchange = () => { const f = $('file').files[0]; if (f) { $('dropText').textContent = f.name; hashFile(f); } };
const drop = $('drop');
['dragenter', 'dragover'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', ev => { const f = ev.dataTransfer.files[0]; if (f) { $('dropText').textContent = f.name; hashFile(f); } });

for (const r of document.querySelectorAll('input[name=mode]')) r.onchange = () => {
  const text = r.value === 'text' && r.checked;
  $('fileBox').hidden = text; $('textBox').hidden = !text;
  run++; hashes = {}; $('hstatus').textContent = ''; $('hsummary').textContent = 'No input yet.'; render();
  if (text) { $('text').focus(); if ($('text').value) hashText(); }
};
render();

/* ---------- shared ---------- */
async function copyText(text, btn, label) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const a = document.createElement('textarea'); a.value = text; document.body.append(a); a.select();
    const ok = document.execCommand('copy'); a.remove(); if (!ok) { btn.textContent = 'Select and copy'; return; }
  }
  btn.textContent = 'Copied'; setTimeout(() => (btn.textContent = label), 1200);
}
function rows(box, pairs) {
  box.textContent = '';
  for (const [k, v, extra] of pairs) {
    const row = document.createElement('div'); row.className = 'hash';
    const name = document.createElement('span'); name.textContent = k;
    const val = document.createElement('code'); val.textContent = v;
    row.append(name, val);
    if (extra === 'copy') {
      const b = document.createElement('button'); b.className = 'secondary'; b.textContent = 'Copy';
      b.setAttribute('aria-label', 'Copy ' + k); b.onclick = () => copyText(v, b, 'Copy'); row.append(b);
    } else if (extra) { const s = document.createElement('small'); s.textContent = extra; row.append(s); }
    box.append(row);
  }
}

/* ---------- encode ---------- */
const dir = () => document.querySelector('input[name=dir]:checked').value;
function runCodec() {
  const input = $('encIn').value, c = CODECS[$('codec').value];
  $('encStatus').textContent = ''; $('encStatus').className = ''; $('encSummary').textContent = '';
  if (!input) { $('encOut').value = ''; $('encCopy').disabled = true; return; }
  try {
    if (dir() === 'enc') { $('encOut').value = c.enc(input); }
    else {
      const r = c.dec(input); $('encOut').value = r.text;
      if (r.binary) $('encSummary').textContent = 'Decoded bytes are not readable text, so they are shown as hex.';
    }
    $('encSummary').textContent ||= `${$('encOut').value.length.toLocaleString()} characters`;
  } catch (e) { $('encOut').value = ''; $('encStatus').textContent = e.message; $('encStatus').className = 'bad'; }
  $('encCopy').disabled = !$('encOut').value;
}
$('encIn').addEventListener('input', runCodec);
$('codec').onchange = runCodec;
for (const r of document.querySelectorAll('input[name=dir]')) r.onchange = runCodec;
$('encSwap').onclick = () => {
  if ($('encStatus').textContent) return;
  $('encIn').value = $('encOut').value;
  document.querySelector(`input[name=dir][value=${dir() === 'enc' ? 'dec' : 'enc'}]`).checked = true;
  runCodec(); $('encIn').focus();
};
$('encClear').onclick = () => { $('encIn').value = ''; runCodec(); $('encIn').focus(); };
$('encCopy').onclick = () => copyText($('encOut').value, $('encCopy'), 'Copy result');

/* ---------- JWT ---------- */
const fmtUtc = ms => new Date(ms).toISOString().replace('T', ' ').replace(/\.000Z$/, 'Z').replace(/Z$/, ' UTC');
const fmtLocal = ms => new Date(ms).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'long' });
function runJwt() {
  const t = $('jwtIn').value.trim(), st = $('jwtStatus');
  st.textContent = ''; st.className = ''; $('jwtHeader').textContent = ''; $('jwtPayload').textContent = ''; $('jwtTimes').textContent = '';
  if (!t) { $('jwtSummary').textContent = 'No token yet.'; return; }
  let j; try { j = decodeJwt(t); } catch (e) { st.textContent = e.message; st.className = 'bad'; $('jwtSummary').textContent = ''; return; }
  $('jwtHeader').textContent = JSON.stringify(j.header, null, 2);
  $('jwtPayload').textContent = JSON.stringify(j.payload, null, 2);
  const p = j.payload, now = Date.now(), list = [];
  for (const [k, label] of [['iat', 'Issued'], ['nbf', 'Valid from'], ['exp', 'Expires']]) {
    if (typeof p[k] === 'number') list.push([label, fmtUtc(p[k] * 1000), relative(p[k] * 1000, now)]);
  }
  rows($('jwtTimes'), list);
  let state = 'No expiry claim.';
  if (typeof p.exp === 'number') state = p.exp * 1000 < now ? `Expired ${relative(p.exp * 1000, now)}.` : `Valid for ${fmtDuration(p.exp * 1000 - now).replace(/\.\d+s$/, 's')} more (if the signature is genuine).`;
  if (typeof p.nbf === 'number' && p.nbf * 1000 > now) state = `Not valid yet: starts ${relative(p.nbf * 1000, now)}.`;
  $('jwtSummary').textContent = `${j.header.alg || 'no alg'} · ${j.signatureBytes ? j.signatureBytes + '-byte signature' : 'unsigned'} · ${state}`;
  if (j.header.alg === 'none') { st.textContent = 'Warning: alg is "none", so this token is unsigned.'; st.className = 'bad'; }
}
$('jwtIn').addEventListener('input', runJwt);

/* ---------- time ---------- */
const COMMON_ZONES = ['UTC', 'America/Los_Angeles', 'America/Denver', 'America/Chicago', 'America/New_York', 'Europe/London', 'Europe/Berlin', 'Asia/Kolkata', 'Asia/Singapore', 'Asia/Shanghai', 'Asia/Tokyo', 'Australia/Sydney'];
const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
{
  const all = Intl.supportedValuesOf ? Intl.supportedValuesOf('timeZone') : COMMON_ZONES;
  const z = $('zone'), add = (list, label) => { const g = document.createElement('optgroup'); g.label = label; for (const v of list) g.append(new Option(v.replace(/_/g, ' '), v)); z.append(g); };
  add(COMMON_ZONES, 'Common'); add(all.filter(v => !COMMON_ZONES.includes(v)), 'All zones');
  z.value = localZone === 'America/New_York' ? 'America/Los_Angeles' : 'America/New_York';
}
const inZone = (ms, tz) => new Date(ms).toLocaleString('en-US', { timeZone: tz, dateStyle: 'medium', timeStyle: 'long' });
function runTime() {
  const s = $('timeIn').value, st = $('timeStatus');
  st.textContent = ''; st.className = '';
  if (!s.trim()) { $('timeOut').textContent = ''; $('timeHow').textContent = 'No input yet.'; return; }
  let r; try { r = parseTime(s, $('timeUnit').value); if (!Number.isFinite(r.ms) || Math.abs(r.ms) > 864e13) throw Error('That time is outside the range a date can show (about ±270,000 years).'); }
  catch (e) { st.textContent = e.message; st.className = 'bad'; $('timeOut').textContent = ''; $('timeHow').textContent = ''; return; }
  const ms = r.ms, zone = $('zone').value;
  $('timeHow').textContent = 'Read as: ' + r.how;
  rows($('timeOut'), [
    ['Unix s', String(Math.floor(ms / 1000)), 'copy'],
    ['Unix ms', String(Math.round(ms)), 'copy'],
    ['ISO 8601', new Date(ms).toISOString(), 'copy'],
    ['UTC', inZone(ms, 'UTC')],
    ['Local', `${inZone(ms, localZone)}`],
    [zone.split('/').pop().replace(/_/g, ' '), inZone(ms, zone)],
    ['Relative', relative(ms)],
  ]);
}
$('timeIn').addEventListener('input', runTime);
$('timeUnit').onchange = runTime; $('zone').onchange = runTime;
$('timeNow').onclick = () => { $('timeIn').value = String(Date.now()); $('timeUnit').value = 'auto'; runTime(); };

function runDur() {
  const a = $('durA').value, b = $('durB').value || 'now', st = $('durStatus');
  st.textContent = ''; st.className = ''; $('durOut').textContent = '';
  if (!a.trim()) return;
  let x, y; try { x = parseTime(a).ms; y = parseTime(b).ms; } catch (e) { st.textContent = e.message; st.className = 'bad'; return; }
  const d = y - x;
  rows($('durOut'), [
    ['Elapsed', fmtDuration(d)],
    ['Seconds', (d / 1000).toLocaleString('en-US', { maximumFractionDigits: 3 })],
    ['Hours', (d / 36e5).toLocaleString('en-US', { maximumFractionDigits: 2 })],
    ['Days', (d / 864e5).toLocaleString('en-US', { maximumFractionDigits: 2 })],
  ]);
  if (!$('durB').value) st.textContent = 'No end given, so measuring to now.';
}
$('durA').addEventListener('input', runDur); $('durB').addEventListener('input', runDur);

/* ---------- keys ---------- */
const kind = () => document.querySelector('input[name=kind]:checked').value;
const keyOpts = () => ({
  password: { length: +$('pwLen').value, lower: $('pwLower').checked, upper: $('pwUpper').checked, digits: $('pwDigits').checked, symbols: $('pwSymbols').checked, noAmbiguous: $('pwAmb').checked },
  passphrase: { words: +$('ppWords').value, separator: $('ppSep').value, capitalize: $('ppCap').checked, number: $('ppNum').checked },
  key: { bytes: +$('kBytes').value, format: $('kFormat').value, prefix: $('kPrefix').value.trim() },
})[kind()];
function runKeys() {
  const k = kind(), o = keyOpts(), n = Number($('kCount').value);
  for (const x of ['password', 'passphrase', 'key']) $('opt-' + x).hidden = x !== k;
  $('kOut').textContent = '';
  if (!Number.isInteger(n) || n < 1 || n > 50) { $('kSummary').textContent = 'Enter how many, from 1 to 50.'; return; }
  let list;
  try { list = Array.from({ length: n }, () => (k === 'password' ? genPassword(o) : k === 'passphrase' ? genPassphrase(o, WORDS) : genKey(o))); }
  catch (e) { $('kSummary').textContent = e.message; $('kMeter').style.setProperty('--w', '0%'); return; }
  const bits = entropyBits(k, o, WORDS.length), label = strength(bits);
  $('kSummary').textContent = `${label} · ${Math.round(bits)} bits each · average time to crack: ${crackTime(bits)}`;
  $('kMeter').style.setProperty('--w', Math.min(100, (bits / 128) * 100) + '%');
  $('kMeter').dataset.level = label.toLowerCase().replace(' ', '-');
  rows($('kOut'), list.map((v, i) => [String(i + 1).padStart(2, '0'), v, 'copy']));
}
$('pwLen').oninput = () => { $('pwLenOut').textContent = $('pwLen').value; runKeys(); };
$('ppWords').oninput = () => { $('ppWordsOut').textContent = $('ppWords').value; runKeys(); };
for (const id of ['pwLower', 'pwUpper', 'pwDigits', 'pwSymbols', 'pwAmb', 'ppSep', 'ppCap', 'ppNum', 'kFormat', 'kBytes', 'kCount']) $(id).addEventListener('change', runKeys);
$('kPrefix').addEventListener('input', runKeys);
for (const r of document.querySelectorAll('input[name=kind]')) r.onchange = runKeys;
$('kGen').onclick = runKeys;
runKeys();

/* ---------- numbers ---------- */
function runNumber() {
  const st = $('nStatus'); st.textContent = ''; st.className = ''; $('nOut').textContent = '';
  if (!$('nIn').value.trim()) { $('nHow').textContent = 'No input yet.'; return; }
  let r; try { r = parseNumber($('nIn').value, $('nRadix').value); } catch (e) { st.textContent = e.message; st.className = 'bad'; $('nHow').textContent = ''; return; }
  const v = numberViews(r.value), size = formatBytes(r.value);
  $('nHow').textContent = 'Read as ' + r.how;
  rows($('nOut'), [['Decimal', v.decimal, 'copy'], ['Hex', v.hex, 'copy'], ['Binary', v.binary, 'copy'], ['Octal', v.octal, 'copy'], ['Size', v.bits], ...(v.twos ? [['Signed', v.twos]] : []), ...(size ? [['As bytes', size]] : [])]);
  for (const b of $('nOut').querySelectorAll('button')) { const code = b.previousSibling; b.onclick = () => copyText(code.textContent.replace(/^(-?)0[xbo]/, '$1').replace(/[ ,]/g, ''), b, 'Copy'); }
}
$('nIn').addEventListener('input', runNumber); $('nRadix').onchange = runNumber;
