/*! @latchberry/sdk v1.0.1 | MIT License | https://latchberry.vercel.app */
(function () {
'use strict';
// Latchberry licensing SDK for JavaScript / TypeScript.
// Zero runtime dependencies. Runs in Node 18+, Electron (main and renderer),
// browsers, Deno and Bun. This single source file is the ES module build;
// scripts/build.mjs derives dist/index.cjs and the browser builds from it.

const VERSION = '1.0.1';
/** Default client endpoint: the Cloudflare edge. */
const DEFAULT_API_BASE = 'https://latchberry-edge.latchberry.workers.dev/v1';
/** The origin API (Vercel): client fallback and the admin default. */
const ORIGIN_API_BASE = 'https://latchberry.vercel.app/v1';
const CLOCK_SKEW_MS = 5 * 60 * 1000;
const SPKI_ED25519_PREFIX = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

const G = typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : {});
const IS_NODE = !!(G.process && G.process.versions && G.process.versions.node);
// A variable specifier keeps bundlers from trying to resolve node: modules for the browser.
const nodeImport = (name) => import(/* webpackIgnore: true */ /* @vite-ignore */ name);
const nodeModules = {};
async function nodeMod(name) {
  if (!IS_NODE) return null;
  if (!(name in nodeModules)) {
    try { nodeModules[name] = await nodeImport(name); } catch (_) { nodeModules[name] = null; }
  }
  return nodeModules[name];
}

// ---------------------------------------------------------------- errors

/** Base error. `code` is stable and machine readable. */
class LatchberryError extends Error {
  constructor(code, message, extra) {
    super(message ? `[${code}] ${message}` : code);
    this.name = 'LatchberryError';
    this.code = code;
    this.status = (extra && extra.status) || null;
    this.field = (extra && extra.field) || null;
    this.body = extra && extra.body !== undefined ? extra.body : null;
  }
  /** True when the server was unreachable or temporarily failing (network, timeout, 429, 5xx). */
  get isNetwork() {
    return this.code === 'NETWORK_ERROR' || this.status === 429 || (this.status || 0) >= 500;
  }
}
class SignatureError extends LatchberryError {
  constructor(code, message) { super(code, message); this.name = 'SignatureError'; }
}

// ---------------------------------------------------------------- bytes

const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
function b64decode(str) {
  if (typeof str !== 'string' || !B64_RE.test(str)) throw new Error('bad base64');
  if (IS_NODE && G.Buffer) return new Uint8Array(G.Buffer.from(str, 'base64'));
  const bin = G.atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
const utf8enc = (s) => new TextEncoder().encode(s);
const utf8dec = (b) => new TextDecoder('utf-8', { fatal: true }).decode(b);
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
function concatBytes(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

async function randomHex(n) {
  if (G.crypto && G.crypto.getRandomValues) return toHex(G.crypto.getRandomValues(new Uint8Array(n)));
  const c = await nodeMod('node:crypto');
  if (c) return c.randomBytes(n).toString('hex');
  throw new LatchberryError('UNSUPPORTED', 'No secure random source available.');
}

// ---------------------------------------------------------------- SHA-512 / SHA-256 (pure fallbacks)

let SHA512_K = null;
let SHA512_H = null;
function isqrtRoot(n, k) { // floor(n^(1/k)) for BigInt n
  const K = BigInt(k);
  let x = 1n << BigInt(Math.ceil(n.toString(2).length / k) + 1);
  for (;;) {
    const y = ((K - 1n) * x + n / (x ** (K - 1n))) / K;
    if (y >= x) return x;
    x = y;
  }
}
function sha512Consts() {
  if (SHA512_K) return;
  const primes = [];
  for (let n = 2; primes.length < 80; n++) if (primes.every((p) => n % p)) primes.push(n);
  const M = (1n << 64n) - 1n;
  SHA512_K = primes.map((p) => isqrtRoot(BigInt(p) << 192n, 3) & M);
  SHA512_H = primes.slice(0, 8).map((p) => isqrtRoot(BigInt(p) << 128n, 2) & M);
}
/** Pure-JS SHA-512 (BigInt). Only used where neither node:crypto nor WebCrypto exists. */
function sha512Pure(msg) {
  sha512Consts();
  const M = (1n << 64n) - 1n;
  const rotr = (x, n) => ((x >> n) | (x << (64n - n))) & M;
  const len = msg.length;
  const total = Math.ceil((len + 17) / 128) * 128;
  const buf = new Uint8Array(total);
  buf.set(msg); buf[len] = 0x80;
  let bits = BigInt(len) * 8n;
  for (let i = 0; i < 16 && bits > 0n; i++) { buf[total - 1 - i] = Number(bits & 0xffn); bits >>= 8n; }
  const H = SHA512_H.slice();
  const W = new Array(80);
  for (let off = 0; off < total; off += 128) {
    for (let t = 0; t < 16; t++) {
      let w = 0n;
      for (let j = 0; j < 8; j++) w = (w << 8n) | BigInt(buf[off + t * 8 + j]);
      W[t] = w;
    }
    for (let t = 16; t < 80; t++) {
      const s0 = rotr(W[t - 15], 1n) ^ rotr(W[t - 15], 8n) ^ (W[t - 15] >> 7n);
      const s1 = rotr(W[t - 2], 19n) ^ rotr(W[t - 2], 61n) ^ (W[t - 2] >> 6n);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) & M;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let t = 0; t < 80; t++) {
      const S1 = rotr(e, 14n) ^ rotr(e, 18n) ^ rotr(e, 41n);
      const ch = (e & f) ^ (~e & M & g);
      const T1 = (h + S1 + ch + SHA512_K[t] + W[t]) & M;
      const S0 = rotr(a, 28n) ^ rotr(a, 34n) ^ rotr(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const T2 = (S0 + maj) & M;
      h = g; g = f; f = e; e = (d + T1) & M; d = c; c = b; b = a; a = (T1 + T2) & M;
    }
    H[0] = (H[0] + a) & M; H[1] = (H[1] + b) & M; H[2] = (H[2] + c) & M; H[3] = (H[3] + d) & M;
    H[4] = (H[4] + e) & M; H[5] = (H[5] + f) & M; H[6] = (H[6] + g) & M; H[7] = (H[7] + h) & M;
  }
  const out = new Uint8Array(64);
  H.forEach((v, i) => { for (let j = 7; j >= 0; j--) { out[i * 8 + j] = Number(v & 0xffn); v >>= 8n; } });
  return out;
}
async function sha512(msg) {
  const c = await nodeMod('node:crypto');
  if (c) return new Uint8Array(c.createHash('sha512').update(msg).digest());
  if (G.crypto && G.crypto.subtle) {
    try { return new Uint8Array(await G.crypto.subtle.digest('SHA-512', msg)); } catch (_) { /* fall through */ }
  }
  return sha512Pure(msg);
}
async function sha256Hex(text) {
  const c = await nodeMod('node:crypto');
  if (c) return c.createHash('sha256').update(text, 'utf8').digest('hex');
  if (G.crypto && G.crypto.subtle) {
    try { return toHex(new Uint8Array(await G.crypto.subtle.digest('SHA-256', utf8enc(text)))); } catch (_) { /* fall through */ }
  }
  return null;
}

// ---------------------------------------------------------------- Ed25519 verify

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const mod = (a) => { const r = a % P; return r >= 0n ? r : r + P; };
function powmod(b, e) {
  let r = 1n; b = mod(b);
  while (e > 0n) { if (e & 1n) r = (r * b) % P; b = (b * b) % P; e >>= 1n; }
  return r;
}
const inv = (x) => powmod(x, P - 2n);
const D = mod(-121665n * inv(121666n));
const SQRT_M1 = powmod(2n, (P - 1n) / 4n);
function ptAdd(p, q) {
  const A = mod((p[1] - p[0]) * (q[1] - q[0]));
  const B = mod((p[1] + p[0]) * (q[1] + q[0]));
  const C = mod(2n * p[3] * q[3] * D);
  const Dd = mod(2n * p[2] * q[2]);
  const E = B - A, F = Dd - C, Gg = Dd + C, H = B + A;
  return [mod(E * F), mod(Gg * H), mod(F * Gg), mod(E * H)];
}
function ptMul(s, p) {
  let q = [0n, 1n, 1n, 0n];
  while (s > 0n) { if (s & 1n) q = ptAdd(q, p); p = ptAdd(p, p); s >>= 1n; }
  return q;
}
const ptEq = (p, q) => mod(p[0] * q[2] - q[0] * p[2]) === 0n && mod(p[1] * q[2] - q[1] * p[2]) === 0n;
function recoverX(y, sign) {
  if (y >= P) return null;
  const x2 = mod((y * y - 1n) * inv(D * y * y + 1n));
  if (x2 === 0n) return sign ? null : 0n;
  let x = powmod(x2, (P + 3n) / 8n);
  if (mod(x * x - x2) !== 0n) x = mod(x * SQRT_M1);
  if (mod(x * x - x2) !== 0n) return null;
  if (Number(x & 1n) !== sign) x = P - x;
  return x;
}
function bytesToIntLE(b) { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; }
function decompress(b) {
  if (b.length !== 32) return null;
  let y = bytesToIntLE(b);
  const sign = Number(y >> 255n);
  y &= (1n << 255n) - 1n;
  const x = recoverX(y, sign);
  return x === null ? null : [x, y, 1n, mod(x * y)];
}
let BASE = null;
/** Pure-JS Ed25519 verification (RFC 8032, cofactorless like OpenSSL). Async because of SHA-512. */
async function ed25519VerifyPure(pub, msg, sig) {
  if (pub.length !== 32 || sig.length !== 64) return false;
  if (!BASE) { const gy = mod(4n * inv(5n)); const gx = recoverX(gy, 0); BASE = [gx, gy, 1n, mod(gx * gy)]; }
  const A = decompress(pub); if (!A) return false;
  const Rb = sig.subarray(0, 32);
  const R = decompress(Rb); if (!R) return false;
  const s = bytesToIntLE(sig.subarray(32)); if (s >= L) return false;
  const h = bytesToIntLE(await sha512(concatBytes(Rb, pub, msg))) % L;
  return ptEq(ptMul(s, BASE), ptAdd(R, ptMul(h, A)));
}

let webCryptoEd25519 = null; // null = unknown, false = unsupported
const nodeKeyCache = new Map();
/** Verify with the best backend: node:crypto, WebCrypto Ed25519, or the pure-JS fallback. */
async function ed25519Verify(pub, msg, sig) {
  if (pub.length !== 32 || sig.length !== 64) return false;
  const c = await nodeMod('node:crypto');
  if (c && c.verify) {
    try {
      const id = toHex(pub);
      let key = nodeKeyCache.get(id);
      if (!key) {
        key = c.createPublicKey({ key: G.Buffer.from(concatBytes(Uint8Array.from(SPKI_ED25519_PREFIX), pub)), format: 'der', type: 'spki' });
        nodeKeyCache.set(id, key);
      }
      return c.verify(null, msg, key, sig);
    } catch (_) { /* fall through to other backends */ }
  }
  if (webCryptoEd25519 !== false && G.crypto && G.crypto.subtle) {
    try {
      const key = await G.crypto.subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
      const ok = await G.crypto.subtle.verify({ name: 'Ed25519' }, key, sig, msg);
      webCryptoEd25519 = true;
      return ok;
    } catch (e) {
      if (e && e.name === 'NotSupportedError') webCryptoEd25519 = false;
    }
  }
  return ed25519VerifyPure(pub, msg, sig);
}

// ---------------------------------------------------------------- time

const ISO_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$/;
function parseTime(v) {
  if (v === null || v === undefined || v === '') return null;
  if (v instanceof Date) return v;
  let s = String(v).trim();
  if (!ISO_RE.test(s)) throw new Error(`Bad timestamp: ${v}`);
  if (!/(Z|[+-]\d{2}:?\d{2})$/.test(s)) s += 'Z';
  const d = new Date(s);
  if (isNaN(d.getTime())) throw new Error(`Bad timestamp: ${v}`);
  return d;
}

// ---------------------------------------------------------------- envelope + Result

function decodePublicKey(pk) {
  if (pk instanceof Uint8Array && pk.length === 32) return pk;
  let raw;
  try { raw = b64decode(String(pk || '').trim()); } catch (_) {
    throw new TypeError('publicKey must be the 44-character base64 key from the dashboard');
  }
  if (raw.length !== 32) throw new TypeError('publicKey must decode to exactly 32 bytes');
  return raw;
}

/** Outcome of a license call. */
class Result {
  constructor(payload, opts) {
    const o = opts || {};
    this.payload = payload;
    this.valid = o.valid !== undefined ? o.valid : !!payload.valid;
    this.code = String(o.code || payload.code || (this.valid ? 'VALID' : 'UNKNOWN'));
    this.detail = o.detail !== undefined ? o.detail : (payload.detail === undefined ? null : payload.detail);
    this.license = payload.license || null;
    this.machine = payload.machine || null;
    this.offline = !!o.offline;
    this.cached = !!o.cached;
    this.envelope = o.envelope || null;
  }
  get type() { return this.payload.type || null; }
  get entitlements() { return (this.license && this.license.entitlements) || []; }
  /** True if the license grants `entitlement`. */
  has(entitlement) { return this.entitlements.includes(entitlement); }
  get leaseExpiresAt() { return parseTime(this.payload.lease_expires_at); }
  get recheckAfter() { return parseTime(this.payload.recheck_after); }
  get expiresAt() { return parseTime(this.license && this.license.expires_at); }
  toJSON() {
    return { valid: this.valid, code: this.code, detail: this.detail, license: this.license, machine: this.machine, offline: this.offline, cached: this.cached };
  }
}

/**
 * Verify a signed envelope against a pinned key and return the trusted payload.
 * Throws SignatureError: BAD_SIGNATURE, NONCE_MISMATCH, PRODUCT_MISMATCH, FINGERPRINT_MISMATCH, CLOCK_SKEW.
 */
async function verifyEnvelope(envelope, publicKey, product, opts) {
  const o = opts || {};
  let env = envelope;
  if (env instanceof Uint8Array) env = utf8dec(env);
  if (typeof env === 'string') {
    try { env = JSON.parse(env); } catch (_) { throw new SignatureError('BAD_SIGNATURE', 'Envelope is not valid JSON.'); }
  }
  if (!env || typeof env !== 'object' || Array.isArray(env)) throw new SignatureError('BAD_SIGNATURE', 'Envelope must be a JSON object.');
  if (String(env.alg || 'ed25519').toLowerCase() !== 'ed25519') throw new SignatureError('BAD_SIGNATURE', `Unsupported algorithm ${env.alg}.`);
  let bytes, sig;
  try { bytes = b64decode(env.payload); sig = b64decode(env.signature); } catch (_) {
    throw new SignatureError('BAD_SIGNATURE', 'Envelope payload or signature is not valid base64.');
  }
  const pub = publicKey instanceof Uint8Array ? publicKey : decodePublicKey(publicKey);
  if (!(await ed25519Verify(pub, bytes, sig))) throw new SignatureError('BAD_SIGNATURE', 'Signature does not match the product public key.');
  let p;
  try { p = JSON.parse(utf8dec(bytes)); } catch (_) { throw new SignatureError('BAD_SIGNATURE', 'Signed payload is not valid JSON.'); }
  if (!p || typeof p !== 'object' || Array.isArray(p)) throw new SignatureError('BAD_SIGNATURE', 'Signed payload must be a JSON object.');
  if (o.nonce != null && p.nonce !== o.nonce) throw new SignatureError('NONCE_MISMATCH', 'Response nonce does not match the request (possible replay).');
  if (p.product !== product) throw new SignatureError('PRODUCT_MISMATCH', `Response is for product ${p.product}, not ${product}.`);
  if (o.fingerprint != null && p.fingerprint != null && p.fingerprint !== o.fingerprint) {
    throw new SignatureError('FINGERPRINT_MISMATCH', 'Response is bound to a different device.');
  }
  if (o.checkClock !== false) {
    const issued = parseTime(p.issued_at);
    const now = o.now || new Date();
    if (issued && issued.getTime() > now.getTime() + CLOCK_SKEW_MS) {
      throw new SignatureError('CLOCK_SKEW', 'Response was issued in the future; check the system clock.');
    }
  }
  return p;
}

function stripData(text) {
  try {
    const e = JSON.parse(text);
    const out = {};
    for (const k of ['alg', 'kid', 'payload', 'signature']) if (k in e) out[k] = e[k];
    return JSON.stringify(out);
  } catch (_) { return text; }
}

// ---------------------------------------------------------------- HTTP

async function httpRequest(method, url, body, headers, timeoutMs) {
  if (typeof G.fetch !== 'function') throw new LatchberryError('UNSUPPORTED', 'fetch() is not available; use Node 18+ or a fetch polyfill.');
  const h = Object.assign({ Accept: 'application/json' }, headers || {});
  if (IS_NODE && typeof G.window === 'undefined') h['User-Agent'] = `latchberry-js/${VERSION}`;
  if (body !== undefined && body !== null) h['Content-Type'] = 'application/json';
  const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
  let res, text;
  try {
    res = await G.fetch(url, { method, headers: h, body: body == null ? undefined : JSON.stringify(body), signal: ctrl ? ctrl.signal : undefined });
    text = await res.text();
  } catch (e) {
    const why = e && e.name === 'AbortError' ? `timed out after ${timeoutMs} ms` : (e && (e.cause && e.cause.code || e.message)) || String(e);
    throw new LatchberryError('NETWORK_ERROR', `Could not reach ${url.split('?')[0]}: ${why}`);
  } finally { if (timer) clearTimeout(timer); }
  return { status: res.status, text };
}

// Primary first; on a network error, timeout, 429 or 5xx repeat the same request once against
// the fallback base (if any). Any other answer is final.
async function requestWithFallback(primary, fallback, method, path, body, headers, timeoutMs) {
  const bases = fallback ? [primary, fallback] : [primary];
  for (let i = 0; ; i++) {
    const last = i === bases.length - 1;
    try {
      const r = await httpRequest(method, bases[i] + path, body, headers, timeoutMs);
      if (!last && (r.status === 429 || r.status >= 500)) continue;
      return r;
    } catch (e) {
      if (!last && e instanceof LatchberryError && e.code === 'NETWORK_ERROR') continue;
      throw e;
    }
  }
}

function resolveBases(o) {
  const strip = (b) => String(b).replace(/\/+$/, '');
  const custom = o.apiBase !== undefined && o.apiBase !== null && o.apiBase !== '';
  const apiBase = custom ? strip(o.apiBase) : DEFAULT_API_BASE;
  let fallback;
  if (o.fallbackApiBase !== undefined) fallback = o.fallbackApiBase ? strip(o.fallbackApiBase) : null; // explicit wins; ''/null = off
  else fallback = custom ? null : ORIGIN_API_BASE;
  if (fallback === apiBase) fallback = null;
  return { apiBase, fallbackApiBase: fallback };
}

function parseOrThrow(status, text) {
  let parsed = null;
  try { parsed = text ? JSON.parse(text) : null; } catch (_) { parsed = undefined; }
  if (status >= 200 && status < 300) {
    if (parsed === undefined) throw new LatchberryError('BAD_RESPONSE', 'The API returned non-JSON content.', { status });
    return parsed;
  }
  const err = parsed && parsed.error;
  if (err && typeof err === 'object') {
    throw new LatchberryError(String(err.code || 'server_error'), String(err.message || ''), { status, field: err.field, body: parsed });
  }
  const code = { 400: 'invalid_request', 401: 'unauthorized', 402: 'plan_limit', 403: 'forbidden', 404: 'not_found', 409: 'conflict', 429: 'rate_limited' }[status] || 'server_error';
  throw new LatchberryError(code, `HTTP ${status}`, { status, body: parsed === undefined ? text : parsed });
}

function buildUrl(base, path, query) {
  let url = base.replace(/\/+$/, '') + '/' + path.replace(/^\/+/, '');
  if (query) {
    const parts = [];
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null) continue;
      parts.push(encodeURIComponent(snake(k)) + '=' + encodeURIComponent(String(v)));
    }
    if (parts.length) url += (url.includes('?') ? '&' : '?') + parts.join('&');
  }
  return url;
}

// ---------------------------------------------------------------- fingerprint (Node / Electron main)

let MACHINE_ID = null;
async function machineId() {
  if (MACHINE_ID) return MACHINE_ID;
  if (!IS_NODE) throw new LatchberryError('UNSUPPORTED', 'fingerprint() needs Node.js or the Electron main process. In a browser pass your own fingerprint.');
  const os = await nodeMod('node:os');
  const cp = await nodeMod('node:child_process');
  const fs = await nodeMod('node:fs');
  const plat = G.process.platform;
  let id = null;
  const run = (cmd, args) => {
    try { return cp.execFileSync(cmd, args, { encoding: 'utf8', windowsHide: true, timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'] }); } catch (_) { return ''; }
  };
  if (plat === 'win32') {
    for (const extra of [['/reg:64'], []]) {
      const out = run('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid', ...extra]);
      const m = /MachineGuid\s+REG_SZ\s+(\S+)/i.exec(out);
      if (m) { id = m[1]; break; }
    }
  } else if (plat === 'darwin') {
    const m = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(run('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']));
    if (m) id = m[1];
  } else {
    for (const f of ['/etc/machine-id', '/var/lib/dbus/machine-id', '/etc/hostid']) {
      try { const v = fs.readFileSync(f, 'utf8').trim(); if (v) { id = v; break; } } catch (_) { /* next */ }
    }
  }
  if (!id) {
    let mac = '000000000000';
    for (const list of Object.values(os.networkInterfaces())) {
      const hit = (list || []).find((i) => !i.internal && i.mac && i.mac !== '00:00:00:00:00:00');
      if (hit) { mac = hit.mac.replace(/:/g, ''); break; }
    }
    id = `${os.hostname()}|${mac}`;
  }
  MACHINE_ID = id.trim().toLowerCase();
  return MACHINE_ID;
}

// ---------------------------------------------------------------- cache storage

function defaultCacheDir(path) {
  const env = G.process.env;
  const home = (env.HOME || env.USERPROFILE || '.');
  if (G.process.platform === 'win32') return path.join(env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'), 'Latchberry', 'cache');
  if (G.process.platform === 'darwin') return path.join(home, 'Library', 'Caches', 'Latchberry');
  return path.join(env.XDG_CACHE_HOME || path.join(home, '.cache'), 'latchberry');
}

// ---------------------------------------------------------------- client

/**
 * License client for one product. Ship it inside your app.
 * @example
 * const lb = new Latchberry({ product: 'prod_...', publicKey: 'base64 key' });
 * const r = await lb.activate('ABCD-EFGH-JKLM-NPQR');
 */
class Latchberry {
  constructor(opts) {
    const o = opts || {};
    if (!o.product) throw new TypeError('product is required');
    this.product = o.product;
    this.publicKey = decodePublicKey(o.publicKey);
    const bases = resolveBases(o);
    this.apiBase = bases.apiBase;
    this.fallbackApiBase = bases.fallbackApiBase; // null = no fallback
    this.timeout = o.timeout || 10000;
    this.publishableKey = o.publishableKey || null;
    this.version = o.version || null;
    this.platform = o.platform || (IS_NODE ? G.process.platform : 'web');
    this.autoFingerprint = o.autoFingerprint !== undefined ? !!o.autoFingerprint : IS_NODE;
    this._now = typeof o.now === 'function' ? o.now : () => new Date();
    this.storage = o.storage || null; // { getItem, setItem, removeItem } (sync or async), e.g. localStorage
    this.cacheDir = o.cacheDir === false ? null : (o.cacheDir || (IS_NODE && !this.storage ? 'default' : null));
    this._memory = new Map();
  }

  now() { return this._now(); }

  /** sha256 hex of this machine's stable id salted with the product id (Node / Electron main only). */
  async fingerprint() {
    const id = await machineId();
    return sha256Hex(`${this.product}:${id}`);
  }

  async _fp(fp) {
    if (fp === undefined || fp === null) return this.autoFingerprint ? this.fingerprint() : null;
    return fp || null; // '' means explicitly none
  }

  async _call(action, body, fp) {
    const nonce = await randomHex(16);
    const req = { product: this.product, nonce };
    for (const [k, v] of Object.entries(body)) if (v !== undefined && v !== null) req[k] = v;
    if (fp) req.fingerprint = fp;
    const headers = this.publishableKey ? { Authorization: `Bearer ${this.publishableKey}` } : {};
    const { status, text } = await requestWithFallback(this.apiBase, this.fallbackApiBase, 'POST', `/client/${action}`, req, headers, this.timeout);
    if (status !== 200) { parseOrThrow(status, text); throw new LatchberryError('BAD_RESPONSE', `Unexpected HTTP ${status}.`, { status }); }
    const p = await verifyEnvelope(text, this.publicKey, this.product, { nonce, fingerprint: fp, now: this.now() });
    return new Result(p, { envelope: stripData(text) });
  }

  // cache -------------------------------------------------------------
  async _cacheName(key) {
    const h = await sha256Hex(`${this.product}|${key}`);
    return h ? `lb_${h.slice(0, 40)}.json` : `lb_${encodeURIComponent(this.product + '|' + key)}`;
  }
  async _dir() {
    if (!this.cacheDir || !IS_NODE) return null;
    const path = await nodeMod('node:path');
    if (!path) return null;
    return this.cacheDir === 'default' ? defaultCacheDir(path) : this.cacheDir;
  }
  async _readSlots(key) {
    const name = await this._cacheName(key);
    let raw = null;
    try {
      if (this.storage) raw = await this.storage.getItem(name);
      else {
        const dir = await this._dir();
        if (dir) {
          const fs = await nodeMod('node:fs'); const path = await nodeMod('node:path');
          raw = await fs.promises.readFile(path.join(dir, name), 'utf8');
        }
      }
    } catch (_) { raw = null; }
    if (raw) {
      try {
        const slots = JSON.parse(raw).slots || {};
        const out = {};
        for (const [k, v] of Object.entries(slots)) if (typeof v === 'string') out[k] = v;
        return out;
      } catch (_) { /* corrupt: ignore */ }
    }
    return Object.assign({}, this._memory.get(name) || {});
  }
  async _writeSlots(key, slots) {
    const name = await this._cacheName(key);
    const empty = Object.keys(slots).length === 0;
    if (empty) this._memory.delete(name); else this._memory.set(name, Object.assign({}, slots));
    const data = JSON.stringify({ v: 1, slots });
    try {
      if (this.storage) {
        if (empty) await this.storage.removeItem(name); else await this.storage.setItem(name, data);
        return;
      }
      const dir = await this._dir();
      if (!dir) return;
      const fs = await nodeMod('node:fs'); const path = await nodeMod('node:path');
      const file = path.join(dir, name);
      if (empty) { await fs.promises.rm(file, { force: true }); return; }
      await fs.promises.mkdir(dir, { recursive: true });
      const tmp = `${file}.${await randomHex(4)}.tmp`;
      await fs.promises.writeFile(tmp, data, 'utf8');
      await fs.promises.rename(tmp, file);
    } catch (_) { /* a read-only disk must never break licensing; memory copy still works */ }
  }
  async _store(key, result) {
    if (!result.envelope) return;
    if (result.valid) {
      const slots = await this._readSlots(key);
      slots[result.type === 'lease' ? 'lease' : 'last'] = result.envelope;
      await this._writeSlots(key, slots);
    } else {
      await this.clearCache(key); // definitive negative answer from the server
    }
  }
  /** Forget every cached lease for `key`. */
  async clearCache(key) { await this._writeSlots(key, {}); }

  /** Cached results for `key` that still verify, latest lease expiry first. */
  async cached(key, fingerprint) {
    const fp = await this._fp(fingerprint);
    const out = [];
    for (const text of Object.values(await this._readSlots(key))) {
      let p;
      try { p = await verifyEnvelope(text, this.publicKey, this.product, { fingerprint: fp, checkClock: false }); } catch (_) { continue; }
      if (p.license && p.license.key != null && p.license.key !== key) continue;
      out.push(new Result(p, { envelope: text, cached: true }));
    }
    const t = (r) => { const d = r.leaseExpiresAt; return d ? d.getTime() : Infinity; };
    return out.sort((a, b) => t(b) - t(a));
  }

  async _offline(key, fp, err) {
    const now = this.now().getTime();
    const good = (await this.cached(key, fp)).filter((r) => r.valid);
    for (const r of good) {
      const exp = r.leaseExpiresAt;
      if (!exp || now < exp.getTime()) { r.offline = true; return r; }
    }
    if (good.length) {
      return new Result(good[0].payload, { envelope: good[0].envelope, offline: true, cached: true, valid: false, code: 'LEASE_EXPIRED', detail: 'The server could not be reached and the offline lease has expired.' });
    }
    throw err;
  }

  // public -------------------------------------------------------------
  /**
   * Check a license. Returns the cached signed lease until `recheck_after` (no network);
   * if the server is unreachable and the lease is unexpired, returns it with `offline: true`.
   */
  async validate(key, opts) {
    const o = opts || {};
    const fp = await this._fp(o.fingerprint);
    if (!o.force) {
      const now = this.now().getTime();
      for (const r of await this.cached(key, fp)) {
        const ra = r.recheckAfter, exp = r.leaseExpiresAt;
        if (r.valid && ra && now < ra.getTime() && (!exp || now < exp.getTime())) return r;
      }
    }
    let res;
    try {
      res = await this._call('validate', { key, version: o.version || this.version, platform: this.platform }, fp);
    } catch (e) {
      if (e instanceof LatchberryError && e.isNetwork) return this._offline(key, fp, e);
      throw e;
    }
    await this._store(key, res);
    return res;
  }

  /** Bind this device to the license (idempotent). */
  async activate(key, opts) {
    const o = opts || {};
    const fp = await this._fp(o.fingerprint);
    if (!fp) throw new TypeError('activate needs a fingerprint');
    let name = o.name;
    if (!name && IS_NODE) { const os = await nodeMod('node:os'); name = os ? os.hostname() : undefined; }
    const res = await this._call('activate', { key, name, platform: this.platform, version: o.version || this.version, meta: o.meta }, fp);
    await this._store(key, res);
    return res;
  }

  /** Free this device's seat and forget the cached lease. */
  async deactivate(key, opts) {
    const fp = await this._fp((opts || {}).fingerprint);
    if (!fp) throw new TypeError('deactivate needs a fingerprint');
    const res = await this._call('deactivate', { key }, fp);
    await this.clearCache(key);
    return res;
  }

  /** Keep a floating lease alive; call periodically while the app runs. */
  async heartbeat(key, opts) {
    const fp = await this._fp((opts || {}).fingerprint);
    if (!fp) throw new TypeError('heartbeat needs a fingerprint');
    const res = await this._call('heartbeat', { key }, fp);
    await this._store(key, res);
    return res;
  }

  /** Check out an offline lease (`ttl` seconds, capped by policy) and cache it. */
  async checkout(key, opts) {
    const o = opts || {};
    const fp = await this._fp(o.fingerprint);
    if (!fp) throw new TypeError('checkout needs a fingerprint');
    const res = await this._call('checkout', { key, ttl: o.ttl }, fp);
    await this._store(key, res);
    return res;
  }

  /** Verify an offline license file (no network). Throws SignatureError if tampered. */
  async verifyOffline(fileText, opts) {
    const fp = (opts || {}).fingerprint || null;
    const p = await verifyEnvelope(fileText, this.publicKey, this.product, { fingerprint: fp, checkClock: false });
    const text = typeof fileText === 'string' ? fileText : (fileText instanceof Uint8Array ? utf8dec(fileText) : JSON.stringify(fileText));
    if (p.valid) {
      const exp = parseTime(p.lease_expires_at);
      if (exp && this.now().getTime() >= exp.getTime()) {
        return new Result(p, { envelope: text, valid: false, code: 'LEASE_EXPIRED', detail: 'This offline license file has expired.' });
      }
    }
    return new Result(p, { envelope: text });
  }

  /** Low-level: verify any signed envelope against the pinned key. */
  async verifyEnvelope(envelope, opts) {
    const o = opts || {};
    const p = await verifyEnvelope(envelope, this.publicKey, this.product, { nonce: o.nonce, fingerprint: o.fingerprint, now: this.now() });
    return new Result(p, { envelope: typeof envelope === 'string' ? envelope : null });
  }

  /** GET /client/ping */
  async ping() {
    const { status, text } = await requestWithFallback(this.apiBase, this.fallbackApiBase, 'GET', '/client/ping', null, {}, this.timeout);
    return parseOrThrow(status, text);
  }

  /** Fetch a product's public key (tooling helper; pin the key in your app instead). */
  static async fetchPublicKey(product, opts) {
    const o = opts || {};
    const b = resolveBases(o);
    const { status, text } = await requestWithFallback(b.apiBase, b.fallbackApiBase, 'GET', `/client/products/${encodeURIComponent(product)}/public-key`, null, {}, o.timeout || 10000);
    return String((parseOrThrow(status, text) || {}).public_key);
  }
}

// ---------------------------------------------------------------- admin (server side)

const snake = (k) => k.replace(/[A-Z]/g, (c) => '_' + c.toLowerCase());
function snakeKeys(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return obj;
  const out = {};
  for (const [k, v] of Object.entries(obj)) if (v !== undefined) out[snake(k)] = v;
  return out;
}
const enc = encodeURIComponent;

/**
 * Server-side REST client. Holds your SECRET key: never ship it in an app or browser.
 * Request option names may be camelCase or snake_case; responses keep the API's snake_case.
 */
class LatchberryAdmin {
  constructor(opts) {
    const o = opts || {};
    if (!o.secretKey || String(o.secretKey).includes('_pk_')) throw new TypeError('LatchberryAdmin needs a secret key (lb_live_sk_... or lb_test_sk_...)');
    this.secretKey = o.secretKey;
    this.apiBase = String(o.apiBase || ORIGIN_API_BASE).replace(/\/+$/, ''); // admin: origin only, no fallback
    this.timeout = o.timeout || 30000;
    const r = (m, p, b, q) => this.request(m, p, b, q);
    const list = (p, q) => this.requestList(p, q);
    this.licenses = {
      create: (b) => r('POST', '/licenses', Object.assign({ send_email: false }, snakeKeys(b))),
      get: (idOrKey) => r('GET', `/licenses/${enc(idOrKey)}`),
      list: (q) => list('/licenses', Object.assign({ limit: 50 }, q)),
      iter: (q) => this._iter('/licenses', q),
      update: (id, fields) => r('PATCH', `/licenses/${enc(id)}`, snakeKeys(fields)),
      suspend: (id) => r('POST', `/licenses/${enc(id)}/suspend`, {}),
      reinstate: (id) => r('POST', `/licenses/${enc(id)}/reinstate`, {}),
      revoke: (id) => r('POST', `/licenses/${enc(id)}/revoke`, {}),
      renew: (id, o2) => r('POST', `/licenses/${enc(id)}/renew`, snakeKeys(o2 || {})),
      resetMachines: (id) => r('POST', `/licenses/${enc(id)}/reset-machines`, {}),
      offline: (id, o2) => r('POST', `/licenses/${enc(id)}/offline`, snakeKeys(o2 || {})),
      send: (id) => r('POST', `/licenses/${enc(id)}/send`, {}),
      machines: (id) => list('/machines', { license: id }),
    };
    this.products = {
      list: (q) => list('/products', q),
      create: (b) => r('POST', '/products', snakeKeys(b)),
      get: (id) => r('GET', `/products/${enc(id)}`),
      update: (id, f) => r('PATCH', `/products/${enc(id)}`, snakeKeys(f)),
      delete: (id) => r('DELETE', `/products/${enc(id)}`),
    };
    this.policies = {
      list: (q) => list('/policies', q),
      create: (b) => r('POST', '/policies', snakeKeys(b)),
      get: (id) => r('GET', `/policies/${enc(id)}`),
      update: (id, f) => r('PATCH', `/policies/${enc(id)}`, snakeKeys(f)),
      delete: (id) => r('DELETE', `/policies/${enc(id)}`),
    };
    this.customers = {
      list: (q) => list('/customers', q),
      create: (b) => r('POST', '/customers', snakeKeys(b)),
    };
    this.machines = {
      list: (q) => list('/machines', typeof q === 'string' ? { license: q } : q),
      delete: (id) => r('DELETE', `/machines/${enc(id)}`),
    };
    this.webhookEndpoints = {
      list: () => list('/webhook-endpoints'),
      create: (b) => r('POST', '/webhook-endpoints', Object.assign({ events: ['*'] }, snakeKeys(b))),
      delete: (id) => r('DELETE', `/webhook-endpoints/${enc(id)}`),
    };
    this.events = { list: (q) => list('/events', q) };
  }
  get testMode() { return this.secretKey.startsWith('lb_test_'); }

  async _raw(method, path, body, query) {
    const { status, text } = await httpRequest(method, buildUrl(this.apiBase, path, query), body, { Authorization: `Bearer ${this.secretKey}` }, this.timeout);
    return parseOrThrow(status, text);
  }
  /** Call any endpoint; returns its `data` field. */
  async request(method, path, body, query) {
    const res = await this._raw(method, path, body, query);
    return res && typeof res === 'object' && 'data' in res ? res.data : res;
  }
  /** Call a list endpoint; returns `{ data, nextCursor }`. */
  async requestList(path, query) {
    const res = await this._raw('GET', path, undefined, query);
    if (Array.isArray(res)) return { data: res, nextCursor: null };
    return { data: (res && res.data) || [], nextCursor: (res && res.next_cursor) || null };
  }
  async *_iter(path, query) {
    let cursor = null;
    do {
      const page = await this.requestList(path, Object.assign({}, query, { cursor }));
      for (const item of page.data) yield item;
      cursor = page.nextCursor;
    } while (cursor);
  }
  /** Workspace, plan and usage. */
  me() { return this.request('GET', '/me'); }
}

// ---------------------------------------------------------------- webhooks

async function hmacSha256Hex(secret, message) {
  const c = await nodeMod('node:crypto');
  if (c) return c.createHmac('sha256', secret).update(message).digest('hex');
  const key = await G.crypto.subtle.importKey('raw', utf8enc(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(new Uint8Array(await G.crypto.subtle.sign('HMAC', key, message)));
}
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let x = 0;
  for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return x === 0;
}
const toBytes = (raw) => (typeof raw === 'string' ? utf8enc(raw) : new Uint8Array(raw));

/** Build a `Latchberry-Signature` header value (useful in tests). */
async function signWebhook(secret, rawBody, timestamp) {
  const t = timestamp == null ? Math.floor(Date.now() / 1000) : Math.floor(timestamp);
  const mac = await hmacSha256Hex(secret, concatBytes(utf8enc(`${t}.`), toBytes(rawBody)));
  return `t=${t},v1=${mac}`;
}

/**
 * Verify an outgoing Latchberry webhook and return the parsed event.
 * Pass the RAW body (string/Buffer/Uint8Array) exactly as received.
 * Throws LatchberryError code BAD_WEBHOOK_SIGNATURE.
 */
async function verifyWebhook(secret, header, rawBody, opts) {
  const o = opts || {};
  const tolerance = o.tolerance === undefined ? 300 : o.tolerance;
  if (!header) throw new LatchberryError('BAD_WEBHOOK_SIGNATURE', 'Missing Latchberry-Signature header.');
  let t = null;
  const sigs = [];
  for (const part of String(header).split(',')) {
    const i = part.indexOf('=');
    const k = part.slice(0, i).trim(), v = part.slice(i + 1).trim();
    if (k === 't' && /^\d+$/.test(v)) t = parseInt(v, 10);
    else if (k === 'v1') sigs.push(v.toLowerCase());
  }
  if (t === null || !sigs.length) throw new LatchberryError('BAD_WEBHOOK_SIGNATURE', 'Malformed Latchberry-Signature header.');
  const body = toBytes(rawBody);
  const expected = await hmacSha256Hex(secret, concatBytes(utf8enc(`${t}.`), body));
  if (!sigs.some((s) => safeEqual(expected, s))) throw new LatchberryError('BAD_WEBHOOK_SIGNATURE', 'Webhook signature does not match.');
  const now = o.now == null ? Date.now() / 1000 : o.now;
  if (tolerance && Math.abs(now - t) > tolerance) throw new LatchberryError('BAD_WEBHOOK_SIGNATURE', 'Webhook timestamp is outside the tolerance window.');
  try { return JSON.parse(utf8dec(body)); } catch (_) { throw new LatchberryError('BAD_WEBHOOK_SIGNATURE', 'Webhook body is not JSON.'); }
}

/** Which Ed25519 backend this runtime uses ('node', 'webcrypto', 'pure-js' or 'unknown'). */
function cryptoBackend() {
  if (IS_NODE) return 'node';
  if (webCryptoEd25519 === true) return 'webcrypto';
  if (webCryptoEd25519 === false || !(G.crypto && G.crypto.subtle)) return 'pure-js';
  return 'unknown';
}

const _internal = { ed25519VerifyPure, sha512Pure, b64decode, parseTime };

  Latchberry.LatchberryAdmin = LatchberryAdmin;
  Latchberry.LatchberryError = LatchberryError;
  Latchberry.SignatureError = SignatureError;
  Latchberry.Result = Result;
  Latchberry.verifyWebhook = verifyWebhook;
  Latchberry.signWebhook = signWebhook;
  Latchberry.verifyEnvelope = verifyEnvelope;
  Latchberry.cryptoBackend = cryptoBackend;
  Latchberry.DEFAULT_API_BASE = DEFAULT_API_BASE;
  Latchberry.ORIGIN_API_BASE = ORIGIN_API_BASE;
  Latchberry.VERSION = VERSION;
  Latchberry._internal = _internal;
  Latchberry.Latchberry = Latchberry;
  (typeof globalThis !== 'undefined' ? globalThis : self).Latchberry = Latchberry;
})();
