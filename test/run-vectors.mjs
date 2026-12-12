// Shared vector runner used by vectors.mjs (ESM build) and vectors.cjs (CommonJS build).
import { readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { createHash, createHmac } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

export async function runVectors(lib, label) {
  const { Latchberry, LatchberryError, signWebhook, verifyWebhook, _internal } = lib;
  const vecFile = [join(here, '..', '..', 'test-vectors.json'), join(here, 'test-vectors.json')].find((f) => { try { readFileSync(f); return true; } catch { return false; } });
  const V = JSON.parse(readFileSync(vecFile, 'utf8'));
  const results = [];
  const check = async (name, fn) => {
    try { const err = await fn(); results.push([name, err || null]); } catch (e) { results.push([name, `exception ${e && e.stack || e}`]); }
  };
  const now = new Date(V.now);

  async function runCase(lb, c) {
    const exp = c.expect;
    let r;
    try {
      r = c.offline !== undefined
        ? await lb.verifyOffline(c.offline, { fingerprint: c.fingerprint })
        : await lb.verifyEnvelope(c.envelope, { nonce: c.nonce, fingerprint: c.fingerprint });
    } catch (e) {
      if (e instanceof LatchberryError && exp.verified === false && e.code === exp.error) return null;
      return `threw ${e.code || e}, expected ${JSON.stringify(exp)}`;
    }
    if (exp.verified === false) return `verified, expected ${exp.error}`;
    if (r.valid !== exp.valid || r.code !== exp.code) return `got valid=${r.valid} code=${r.code}`;
    if (exp.detail !== undefined && r.detail !== exp.detail) return `detail ${r.detail}`;
    return null;
  }

  const lb = new Latchberry({ product: V.product, publicKey: V.public_key, cacheDir: false, autoFingerprint: false, now: () => now });
  for (const c of V.cases) await check(`[default backend] ${c.name}`, () => runCase(lb, c));

  // Pure-JS Ed25519 against every signed case
  const pub = _internal.b64decode(V.public_key);
  for (const c of V.cases) {
    const env = c.envelope || JSON.parse(c.offline);
    const expectOk = !['tampered_payload', 'bad_signature'].includes(c.name);
    await check(`[pure-js ed25519] ${c.name}`, async () => {
      const ok = await _internal.ed25519VerifyPure(pub, _internal.b64decode(env.payload), _internal.b64decode(env.signature));
      return ok === expectOk ? null : `pure verify returned ${ok}`;
    });
  }
  await check('[pure-js sha512] matches node:crypto', () => {
    for (const n of [0, 1, 111, 112, 127, 128, 129, 1000]) {
      const msg = new Uint8Array(n).map((_, i) => (i * 7 + 3) & 255);
      const a = Buffer.from(_internal.sha512Pure(msg)).toString('hex');
      const b = createHash('sha512').update(msg).digest('hex');
      if (a !== b) return `len ${n} mismatch`;
    }
    return null;
  });
  await check('[pure-js] rfc8032 test 1', async () => {
    const pk = Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
    const sig = Buffer.from('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b', 'hex');
    return (await _internal.ed25519VerifyPure(new Uint8Array(pk), new Uint8Array(0), new Uint8Array(sig))) ? null : 'rejected';
  });

  // Lease cache semantics
  const dir = mkdtempSync(join(tmpdir(), 'lb-vectors-'));
  try {
    const key = 'ABCD-EFGH-JKLM-NPQR';
    let clock = new Date('2026-12-11T12:01:00Z');
    const c2 = new Latchberry({ product: V.product, publicKey: V.public_key, apiBase: 'http://127.0.0.1:9/v1', cacheDir: dir, timeout: 3000, autoFingerprint: false, now: () => clock });
    await c2._writeSlots(key, { last: JSON.stringify(V.cases[0].envelope) });
    await check('lease: cached before recheck_after', async () => {
      const r = await c2.validate(key, { fingerprint: 'a3f1c2' });
      return r.valid && r.cached && !r.offline ? null : JSON.stringify(r);
    });
    await check('lease: offline fallback within lease', async () => {
      clock = new Date('2026-12-13T00:00:00Z');
      const r = await c2.validate(key, { fingerprint: 'a3f1c2' });
      return r.valid && r.offline ? null : JSON.stringify(r);
    });
    await check('lease: LEASE_EXPIRED after lease', async () => {
      clock = new Date('2026-12-15T00:00:00Z');
      const r = await c2.validate(key, { fingerprint: 'a3f1c2' });
      return !r.valid && r.code === 'LEASE_EXPIRED' && r.offline ? null : JSON.stringify(r);
    });
    await check('lease: other fingerprint ignored', async () => {
      clock = new Date('2026-12-13T00:00:00Z');
      try { await c2.validate(key, { fingerprint: 'other' }); } catch (e) { return e.code === 'NETWORK_ERROR' ? null : e.code; }
      return 'accepted a lease bound to another device';
    });
    await check('lease: tampered cache ignored', async () => {
      await c2._writeSlots(key, { last: JSON.stringify(V.cases[1].envelope) });
      try { await c2.validate(key, { fingerprint: 'a3f1c2' }); } catch (e) { return e.code === 'NETWORK_ERROR' ? null : e.code; }
      return 'accepted a tampered cache entry';
    });
    await check('lease: python-compatible cache file name', async () => {
      const expected = 'lb_' + createHash('sha256').update(`${V.product}|${key}`).digest('hex').slice(0, 40) + '.json';
      return (await c2._cacheName(key)) === expected ? null : 'name differs';
    });
  } finally { rmSync(dir, { recursive: true, force: true }); }

  // Webhooks
  const body = '{"id":"evt_1","type":"license.created","created_at":"2026-12-11T12:00:00.000Z","data":{}}';
  const hdr = await signWebhook('whsec_test', body, 1765454400);
  await check('webhook: known HMAC matches python', async () => {
    const want = 't=1765454400,v1=' + createHmac('sha256', 'whsec_test').update('1765454400.' + body).digest('hex');
    if (hdr !== want) return `header ${hdr}`;
    const ev = await verifyWebhook('whsec_test', hdr, body, { now: 1765454410 });
    return ev.type === 'license.created' ? null : 'wrong event';
  });
  const bad = async (h, b, n) => { try { await verifyWebhook('whsec_test', h, b, { now: n }); } catch (e) { return e.code === 'BAD_WEBHOOK_SIGNATURE' ? null : e.code; } return 'accepted'; };
  await check('webhook: tampered body', () => bad(hdr, body.replace('created', 'revoked'), 1765454410));
  await check('webhook: stale timestamp', () => bad(hdr, body, 1765454400 + 3600));
  await check('webhook: missing header', () => bad('', body, 1765454410));
  await check('webhook: Buffer body', async () => (await verifyWebhook('whsec_test', hdr, Buffer.from(body), { now: 1765454410 })).id === 'evt_1' ? null : 'bad');

  // Fingerprint
  await check('fingerprint: 64 hex chars, stable, product-salted', async () => {
    const a = new Latchberry({ product: 'prod_A', publicKey: V.public_key, cacheDir: false });
    const b = new Latchberry({ product: 'prod_B', publicKey: V.public_key, cacheDir: false });
    const fa = await a.fingerprint(), fa2 = await a.fingerprint(), fb = await b.fingerprint();
    return /^[0-9a-f]{64}$/.test(fa) && fa === fa2 && fa !== fb ? null : `${fa} ${fb}`;
  });

  const failed = results.filter((r) => r[1]);
  for (const [n, e] of results) console.log((e ? 'FAIL ' : 'PASS ') + n + (e ? `: ${e}` : ''));
  console.log(`\n${results.length - failed.length}/${results.length} passed (${label})`);
  if (failed.length) process.exitCode = 1;
}
