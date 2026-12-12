// 1.0.1 edge -> origin fallback (FALLBACK_SPEC.md) against two local mock APIs.
//   node test/fallback.mjs [path-to-module]
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { startMockServer, SECRET, PUBLIC_KEY } from './mock-server.mjs';

const sdk = process.argv[2] ? await import(pathToFileURL(resolve(process.argv[2])).href) : await import('../src/index.mjs');
const { Latchberry, LatchberryAdmin, DEFAULT_API_BASE, ORIGIN_API_BASE } = sdk;

const primary = await startMockServer();
const fallback = await startMockServer();
const CLOSED = 'http://127.0.0.1:9/v1'; // nothing listens on the discard port -> connection refused
const FP = 'fallback-device-1';
const results = [];
const step = async (name, fn) => { try { const e = await fn(); results.push([name, e || null]); } catch (e) { results.push([name, `exception ${e && e.stack || e}`]); } };
const mode = (srv, m) => { srv.state.mode = m; };
const reset = () => { primary.state.hits = 0; fallback.state.hits = 0; mode(primary, 'normal'); mode(fallback, 'normal'); };
const client = (o) => new Latchberry(Object.assign({ product: 'prod_TEST01', publicKey: PUBLIC_KEY, cacheDir: false, timeout: 3000 }, o));

try {
  // The license (and its activated device) lives on the fallback mock only.
  const admin = new LatchberryAdmin({ secretKey: SECRET, apiBase: fallback.url });
  const lic = await admin.licenses.create({ product: 'prod_TEST01' });
  await client({ apiBase: fallback.url }).activate(lic.key, { fingerprint: FP });
  const lb = client({ apiBase: primary.url, fallbackApiBase: fallback.url });

  await step('fallback_on_429', async () => {
    reset(); mode(primary, 'ratelimit');
    const r = await lb.validate(lic.key, { fingerprint: FP, force: true });
    return r.valid && !r.offline && primary.state.hits === 1 && fallback.state.hits === 1 ? null : `${r.code} offline=${r.offline} p=${primary.state.hits} f=${fallback.state.hits}`;
  });
  await step('fallback_on_503', async () => {
    reset(); mode(primary, 'down');
    const r = await lb.validate(lic.key, { fingerprint: FP, force: true });
    return r.valid && !r.offline && fallback.state.hits === 1 ? null : `${r.code} offline=${r.offline} f=${fallback.state.hits}`;
  });
  await step('fallback_on_refused', async () => {
    reset();
    const r = await client({ apiBase: CLOSED, fallbackApiBase: fallback.url }).validate(lic.key, { fingerprint: FP, force: true });
    return r.valid && !r.offline && fallback.state.hits === 1 ? null : `${r.code} f=${fallback.state.hits}`;
  });
  await step('no_fallback_on_4xx (404)', async () => {
    reset(); mode(primary, 'notfound');
    try { await lb.validate(lic.key, { fingerprint: FP, force: true }); return 'no error'; } catch (e) {
      return e.code === 'not_found' && e.status === 404 && fallback.state.hits === 0 ? null : `${e.code} f=${fallback.state.hits}`;
    }
  });
  await step('no_fallback_on_4xx (400)', async () => {
    reset(); mode(primary, 'badreq');
    try { await lb.validate(lic.key, { fingerprint: FP, force: true }); return 'no error'; } catch (e) {
      return e.code === 'invalid_request' && e.status === 400 && fallback.state.hits === 0 ? null : `${e.code} f=${fallback.state.hits}`;
    }
  });
  await step('no_fallback_when_api_base_set', async () => {
    reset(); mode(primary, 'down');
    const only = client({ apiBase: primary.url });
    if (only.fallbackApiBase !== null) return `fallbackApiBase=${only.fallbackApiBase}`;
    try { await only.validate(lic.key, { fingerprint: FP, force: true }); return 'no error'; } catch (e) {
      return e.isNetwork && e.status === 503 && primary.state.hits === 1 && fallback.state.hits === 0 ? null : `${e.code} f=${fallback.state.hits}`;
    }
  });
  await step('both_down_uses_lease', async () => {
    reset(); mode(primary, 'down');
    const good = await lb.validate(lic.key, { fingerprint: FP, force: true }); // served by the fallback, lease cached
    mode(fallback, 'down');
    const r = await lb.validate(lic.key, { fingerprint: FP, force: true });
    return good.valid && r.valid && r.offline && fallback.state.hits === 2 ? null : `${good.code} ${r.code} offline=${r.offline}`;
  });
  await step('fallback used by ping and fetchPublicKey', async () => {
    reset(); mode(primary, 'down');
    const p = await lb.ping();
    const k = await Latchberry.fetchPublicKey('prod_TEST01', { apiBase: primary.url, fallbackApiBase: fallback.url });
    return p.ok && k === PUBLIC_KEY && fallback.state.hits === 2 ? null : `f=${fallback.state.hits}`;
  });
  await step('fallback off with fallbackApiBase: null', async () => {
    const a = client({ fallbackApiBase: null });
    const b = client({ fallbackApiBase: '' });
    return a.apiBase === DEFAULT_API_BASE && a.fallbackApiBase === null && b.fallbackApiBase === null ? null : 'not off';
  });
  await step('defaults', async () => {
    const d = client({});
    const adm = new LatchberryAdmin({ secretKey: SECRET });
    return d.apiBase === 'https://latchberry-edge.latchberry.workers.dev/v1' && DEFAULT_API_BASE === d.apiBase &&
      d.fallbackApiBase === 'https://latchberry.vercel.app/v1' && ORIGIN_API_BASE === d.fallbackApiBase &&
      adm.apiBase === ORIGIN_API_BASE ? null : `${d.apiBase} ${d.fallbackApiBase} admin=${adm.apiBase}`;
  });
} finally {
  await primary.close();
  await fallback.close();
}

const failed = results.filter((r) => r[1]);
for (const [n, e] of results) console.log((e ? 'FAIL ' : 'PASS ') + n + (e ? `: ${e}` : ''));
console.log(`\n${results.length - failed.length}/${results.length} passed (fallback vs mock servers)`);
if (failed.length) process.exitCode = 1;
