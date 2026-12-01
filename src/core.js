/* Hash Studio core: MD5 (incremental), UUID v4/v7. No dependencies. */
const MD5 = (() => {
  const K = new Uint32Array(64), S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0;
  function block(h, w) {
    let a = h[0], b = h[1], c = h[2], d = h[3];
    for (let i = 0; i < 64; i++) {
      let f, g;
      if (i < 16) { f = (b & c) | (~b & d); g = i; }
      else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
      else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) & 15; }
      else { f = c ^ (b | ~d); g = (7 * i) & 15; }
      const t = d; d = c; c = b;
      const x = (a + f + K[i] + w[g]) | 0;
      b = (b + ((x << S[i]) | (x >>> (32 - S[i])))) | 0;
      a = t;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + d) | 0;
  }
  return class {
    constructor() { this.h = new Int32Array([0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476]); this.buf = new Uint8Array(64); this.n = 0; this.len = 0; this.w = new Int32Array(16); }
    _blk(bytes, off) { const w = this.w; for (let j = 0; j < 16; j++) { const o = off + j * 4; w[j] = bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24); } block(this.h, w); }
    update(data) {
      let i = 0; this.len += data.length;
      if (this.n) { while (this.n < 64 && i < data.length) this.buf[this.n++] = data[i++]; if (this.n === 64) { this._blk(this.buf, 0); this.n = 0; } }
      for (; i + 64 <= data.length; i += 64) this._blk(data, i);
      while (i < data.length) this.buf[this.n++] = data[i++];
      return this;
    }
    hex() {
      const bits = this.len * 8, pad = new Uint8Array(((this.n < 56 ? 56 : 120) - this.n) + 8);
      pad[0] = 0x80;
      const lo = bits >>> 0, hi = Math.floor(bits / 2 ** 32) >>> 0, p = pad.length - 8;
      for (let j = 0; j < 4; j++) { pad[p + j] = (lo >>> (8 * j)) & 255; pad[p + 4 + j] = (hi >>> (8 * j)) & 255; }
      const len = this.len; this.update(pad); this.len = len;
      let out = '';
      for (const v of this.h) for (let j = 0; j < 4; j++) out += ((v >>> (8 * j)) & 255).toString(16).padStart(2, '0');
      return out;
    }
  };
})();

const hexOf = buf => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');

function uuidFromBytes(b) {
  const h = hexOf(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function uuidV4() {
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
  return uuidFromBytes(b);
}

// v7 (RFC 9562): 48-bit Unix ms timestamp, then a 12-bit counter in rand_a so
// values generated in the same millisecond still sort in creation order.
const v7state = { ms: -1, seq: 0 };
function uuidV7(now = Date.now()) {
  const b = crypto.getRandomValues(new Uint8Array(16));
  if (now > v7state.ms) { v7state.ms = now; v7state.seq = ((b[6] & 0x07) << 8) | b[7]; } // random 11-bit start leaves headroom to count up
  else if (++v7state.seq > 0xfff) { v7state.ms++; v7state.seq = 0; }
  let ms = v7state.ms;
  for (let i = 5; i >= 0; i--) { b[i] = ms % 256; ms = Math.floor(ms / 256); }
  b[6] = 0x70 | (v7state.seq >> 8); b[7] = v7state.seq & 0xff;
  b[8] = (b[8] & 0x3f) | 0x80;
  return uuidFromBytes(b);
}

function formatUuid(u, { upper, hyphens, braces }) {
  let s = hyphens ? u : u.replace(/-/g, '');
  if (upper) s = s.toUpperCase();
  return braces ? `{${s}}` : s;
}

/* ---------- Encode / decode ---------- */
const utf8 = { enc: s => new TextEncoder().encode(s), dec: b => new TextDecoder('utf-8', { fatal: true }).decode(b) };

function bytesToB64(b) { let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); }
function b64ToBytes(s) {
  let t = s.replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (/[^A-Za-z0-9+/=]/.test(t)) throw Error('Not valid Base64: only A–Z, a–z, 0–9, + / (or - _) and = are allowed.');
  t = t.replace(/=+$/, '');
  if (t.length % 4 === 1) throw Error('Not valid Base64: the length is off by one character.');
  t += '='.repeat((4 - (t.length % 4)) % 4);
  return Uint8Array.from(atob(t), c => c.charCodeAt(0));
}
function hexToBytes(s) {
  const t = s.replace(/0x/gi, '').replace(/[\s:,-]/g, '');
  if (/[^0-9a-f]/i.test(t)) throw Error('Not valid hex: only 0–9 and a–f are allowed.');
  if (t.length % 2) throw Error('Not valid hex: needs an even number of digits.');
  return Uint8Array.from(t.match(/../g) || [], h => parseInt(h, 16));
}
// Decoded bytes are shown as text when they are valid UTF-8, otherwise as hex.
function bytesOut(b) { try { return { text: utf8.dec(b), binary: false }; } catch { return { text: hexOf(b).replace(/(..)(?!$)/g, '$1 '), binary: true }; } }

const CODECS = {
  base64: { enc: s => bytesToB64(utf8.enc(s)), dec: s => bytesOut(b64ToBytes(s)) },
  base64url: { enc: s => bytesToB64(utf8.enc(s)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), dec: s => bytesOut(b64ToBytes(s)) },
  url: { enc: s => encodeURIComponent(s), dec: s => { try { return { text: decodeURIComponent(s), binary: false }; } catch { throw Error('Not valid URL encoding: a % must be followed by two hex digits.'); } } },
  hex: { enc: s => hexOf(utf8.enc(s)), dec: s => bytesOut(hexToBytes(s)) },
  html: {
    enc: s => s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]),
    dec: s => ({ text: decodeEntities(s), binary: false }),
  },
};
const NAMED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', copy: '©', reg: '®', trade: '™', hellip: '…', mdash: '—', ndash: '–', lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', euro: '€', pound: '£', yen: '¥', cent: '¢', deg: '°', times: '×', divide: '÷' };
function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === '#') { const n = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); return n <= 0x10ffff ? String.fromCodePoint(n) : m; }
    return NAMED[e.toLowerCase()] ?? m;
  });
}

/* ---------- JWT ---------- */
function decodeJwt(token) {
  const t = token.trim().replace(/^Bearer\s+/i, '');
  const parts = t.split('.');
  if (parts.length === 5) throw Error('This is an encrypted token (JWE). Its contents can only be read with the key.');
  if (parts.length !== 3) throw Error(`A JWT has three parts separated by dots; this has ${parts.length}.`);
  const json = (p, name) => {
    let txt;
    try { txt = utf8.dec(b64ToBytes(p)); } catch { throw Error(`The ${name} is not valid Base64URL.`); }
    try { return JSON.parse(txt); } catch { throw Error(`The ${name} decoded, but it is not JSON.`); }
  };
  return { header: json(parts[0], 'header'), payload: json(parts[1], 'payload'), signatureBytes: parts[2] ? b64ToBytes(parts[2]).length : 0 };
}

/* ---------- Time ---------- */
const UNIT_MS = { s: 1000, ms: 1, us: 1e-3, ns: 1e-6 };
const UNIT_NAME = { s: 'seconds', ms: 'milliseconds', us: 'microseconds', ns: 'nanoseconds' };
// Returns { ms, how } or throws. unit = 'auto' | 's' | 'ms' | 'us' | 'ns'.
function parseTime(input, unit = 'auto', now = Date.now()) {
  const s = input.trim();
  if (!s) throw Error('Enter a timestamp, a date, or a UUID.');
  if (/^now$/i.test(s)) return { ms: now, how: 'Current time' };
  const uuid = s.replace(/[{}]/g, '').toLowerCase();
  if (/^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$/.test(uuid)) {
    const h = uuid.replace(/-/g, ''), v = h[12];
    if (v === '7') return { ms: parseInt(h.slice(0, 12), 16), how: 'UUID v7 (first 48 bits = Unix milliseconds)' };
    if (v === '1') {
      const ticks = (BigInt('0x' + h.slice(13, 16)) << 48n) | (BigInt('0x' + h.slice(8, 12)) << 32n) | BigInt('0x' + h.slice(0, 8));
      return { ms: Number(ticks / 10000n) - 12219292800000, how: 'UUID v1 (100-ns intervals since 1582-10-15)' };
    }
    throw Error(`This is a v${v} UUID, which has no timestamp. Only v1 and v7 UUIDs contain one.`);
  }
  if (/^-?\d+(\.\d+)?$/.test(s)) {
    const n = Number(s), digits = s.replace(/^-/, '').split('.')[0].length;
    const u = unit !== 'auto' ? unit : digits <= 11 ? 's' : digits <= 14 ? 'ms' : digits <= 17 ? 'us' : 'ns';
    return { ms: n * UNIT_MS[u], how: `Unix ${UNIT_NAME[u]}` + (unit === 'auto' ? ` (guessed from ${digits} digits)` : '') };
  }
  const iso = /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?)?(Z|[+-]\d{2}:?\d{2})?$/i.test(s);
  const ms = Date.parse(iso && !/T/i.test(s) && / /.test(s) ? s.replace(' ', 'T') : s);
  if (Number.isNaN(ms)) throw Error('Could not read that. Try Unix seconds or milliseconds, an ISO date like 2026-11-30T14:05:00Z, or a UUID.');
  const zoneless = iso && !/(Z|[+-]\d{2}:?\d{2})$/i.test(s) && /[T ]/i.test(s);
  return { ms, how: iso ? (zoneless ? 'ISO 8601 date (no zone given, read as your local time)' : 'ISO 8601 date') : 'Date text' };
}

function fmtDuration(ms) {
  const sign = ms < 0 ? '−' : '', a = Math.abs(ms);
  const d = Math.floor(a / 864e5), h = Math.floor(a / 36e5) % 24, m = Math.floor(a / 6e4) % 60, s = Math.floor(a / 1e3) % 60, r = Math.round(a % 1000);
  const parts = [d && `${d.toLocaleString('en-US')}d`, h && `${h}h`, m && `${m}m`, (s || r) && `${s}${r ? '.' + String(r).padStart(3, '0') : ''}s`].filter(Boolean);
  return sign + (parts.join(' ') || '0s');
}

function relative(ms, now = Date.now()) {
  const diff = ms - now, a = Math.abs(diff);
  const [n, u] = a < 6e4 ? [diff / 1e3, 'second'] : a < 36e5 ? [diff / 6e4, 'minute'] : a < 864e5 ? [diff / 36e5, 'hour'] : a < 2629746e3 ? [diff / 864e5, 'day'] : a < 31556952e3 ? [diff / 2629746e3, 'month'] : [diff / 31556952e3, 'year'];
  return new Intl.RelativeTimeFormat('en', { numeric: 'auto' }).format(Math.round(n), u);
}


/* ---------- Keys & passwords ---------- */
// Uniform integer in [0, n) with rejection sampling (no modulo bias).
function randInt(n) {
  if (n < 1 || n > 2 ** 32) throw Error('bad range');
  const lim = Math.floor(2 ** 32 / n) * n, buf = new Uint32Array(1);
  for (;;) { crypto.getRandomValues(buf); if (buf[0] < lim) return buf[0] % n; }
}
const SETS = { lower: 'abcdefghijklmnopqrstuvwxyz', upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', digits: '0123456789', symbols: '!#$%&*+-=?@^_~' };
const AMBIGUOUS = /[Il1O0o]/g;
function passwordPools(o) {
  return Object.keys(SETS).filter(k => o[k]).map(k => (o.noAmbiguous ? SETS[k].replace(AMBIGUOUS, '') : SETS[k]));
}
// One character from every chosen set is guaranteed, then the order is shuffled.
function genPassword(o) {
  const pools = passwordPools(o), all = pools.join('');
  if (!pools.length) throw Error('Choose at least one character type.');
  if (o.length < pools.length) throw Error(`Length must be at least ${pools.length} to include every chosen type.`);
  const out = pools.map(p => p[randInt(p.length)]);
  while (out.length < o.length) out.push(all[randInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = randInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join('');
}
function genPassphrase(o, words) {
  const w = Array.from({ length: o.words }, () => words[randInt(words.length)]).map(x => (o.capitalize ? x[0].toUpperCase() + x.slice(1) : x));
  if (o.number) w[randInt(w.length)] += String(randInt(10));
  return w.join(o.separator);
}
const KEY_ALPHA = { alnum: SETS.lower + SETS.upper + SETS.digits, hex: '0123456789abcdef' };
function genKey(o) {
  const bytes = crypto.getRandomValues(new Uint8Array(o.bytes));
  let body;
  if (o.format === 'base64url') body = bytesToB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  else if (o.format === 'hex') body = hexOf(bytes);
  else { const a = KEY_ALPHA.alnum, n = Math.ceil((o.bytes * 8) / Math.log2(a.length)); body = Array.from({ length: n }, () => a[randInt(a.length)]).join(''); }
  return (o.prefix || '') + body;
}
// Entropy in bits of what the generator produced (not a guess from the output).
function entropyBits(kind, o, wordCount = 4096) {
  if (kind === 'password') { const n = passwordPools(o).join('').length; return n ? o.length * Math.log2(n) : 0; }
  if (kind === 'passphrase') return o.words * Math.log2(wordCount) + (o.number ? Math.log2(10 * o.words) : 0);
  return o.bytes * 8;
}
function strength(bits) {
  return bits < 50 ? 'Weak' : bits < 72 ? 'Fair' : bits < 100 ? 'Strong' : 'Very strong';
}
// Average time to guess at a given rate (default 10 billion guesses per second, a fast offline attack).
function crackTime(bits, rate = 1e10) {
  const s = 2 ** (bits - 1) / rate;
  const units = [[31557600e9, 'billion years'], [31557600e6, 'million years'], [31557600e3, 'thousand years'], [31557600, 'years'], [86400, 'days'], [3600, 'hours'], [60, 'minutes'], [1, 'seconds']];
  if (s < 1) return 'under a second';
  if (s > 31557600e12) return 'longer than the age of the universe';
  for (const [u, name] of units) if (s >= u) { const v = s / u; return `${v < 10 ? v.toFixed(1) : Math.round(v).toLocaleString('en-US')} ${name}`; }
}

/* ---------- Numbers ---------- */
const RADIX_PREFIX = { '0x': 16, '0b': 2, '0o': 8 };
function parseNumber(input, radix = 'auto') {
  let s = input.trim().replace(/[\s_,']/g, '').toLowerCase();
  if (!s) throw Error('Enter a number.');
  let neg = false;
  if (s[0] === '-') { neg = true; s = s.slice(1); }
  let r = radix === 'auto' ? 10 : Number(radix), how = radix === 'auto' ? 'decimal' : { 2: 'binary', 8: 'octal', 10: 'decimal', 16: 'hex' }[r];
  const pre = s.slice(0, 2);
  if (RADIX_PREFIX[pre]) { if (radix !== 'auto' && RADIX_PREFIX[pre] !== r) throw Error(`The ${pre} prefix doesn't match the chosen base.`); r = RADIX_PREFIX[pre]; s = s.slice(2); how = { 16: 'hex', 2: 'binary', 8: 'octal' }[r] + ` (from ${pre} prefix)`; }
  else if (radix === 'auto' && /[a-f]/.test(s) && /^[0-9a-f]+$/.test(s)) { r = 16; how = 'hex (contains a–f)'; }
  const digits = '0123456789abcdef'.slice(0, r);
  if (!s || [...s].some(c => !digits.includes(c))) throw Error(`Not a valid ${{ 2: 'binary', 8: 'octal', 10: 'decimal', 16: 'hex' }[r]} number.`);
  let v = 0n; const R = BigInt(r);
  for (const c of s) v = v * R + BigInt(digits.indexOf(c));
  return { value: neg ? -v : v, how };
}
const group = (s, n, sep) => s.replace(new RegExp(`\\B(?=(.{${n}})+$)`, 'g'), sep);
function numberViews(v) {
  const neg = v < 0n, a = neg ? -v : v, sign = neg ? '-' : '';
  const bits = a === 0n ? 1 : a.toString(2).length;
  const out = {
    decimal: sign + group(a.toString(10), 3, ','),
    hex: sign + '0x' + group(a.toString(16), 4, ' '),
    binary: sign + '0b' + group(a.toString(2), 4, ' '),
    octal: sign + '0o' + a.toString(8),
    bits: `${bits} bit${bits > 1 ? 's' : ''} (${Math.ceil(bits / 8)} byte${Math.ceil(bits / 8) > 1 ? 's' : ''})`,
  };
  if (neg) for (const w of [8, 16, 32, 64]) if (a <= 1n << BigInt(w - 1)) { out.twos = `${w}-bit two's complement: 0x${((1n << BigInt(w)) - a).toString(16)}`; break; }
  return out;
}
function formatBytes(v) {
  if (v < 0n) return null;
  const n = Number(v);
  if (n < 1000) return `${n} bytes`;
  const si = ['KB', 'MB', 'GB', 'TB', 'PB', 'EB'], bi = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
  const f = (base, names) => { let x = n, i = -1; while (x >= base && i < names.length - 1) { x /= base; i++; } return `${x < 10 ? x.toFixed(2) : x < 100 ? x.toFixed(1) : Math.round(x)} ${names[i]}`; };
  return `${f(1000, si)} · ${f(1024, bi)}`;
}

// --- node export ---
if (typeof module !== 'undefined') module.exports = { MD5, uuidV4, uuidV7, formatUuid, hexOf, v7state, CODECS, b64ToBytes, decodeJwt, parseTime, fmtDuration, relative, decodeEntities, randInt, genPassword, genPassphrase, genKey, entropyBits, strength, crackTime, parseNumber, numberViews, formatBytes, passwordPools };
