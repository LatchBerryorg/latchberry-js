// End-to-end flow against the local mock API: admin issues a key, the client activates,
// validates (cache, recheck), survives the server being down, and rejects forged answers.
//   node test/flow.mjs [path-to-module]
import { mkdtempSync, rmSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { startMockServer, SECRET, PUBLIC_KEY } from './mock-server.mjs';

const sdk = process.argv[2] ? await import(pathToFileURL(resolve(process.argv[2])).href) : await import('../src/index.mjs');
const { Latchberry, LatchberryAdmin, LatchberryError } = sdk;

const srv = await startMockServer();
const dir = mkdtempSync(join(tmpdir(), 'lb-flow-'));
const results = [];
const step = async (name, fn) => { try { const e = await fn(); results.push([name, e || null]); } catch (e) { results.push([name, `exception ${e && e.stack || e}`]); } };
const control = (mode) => fetch(srv.url.replace('/v1', '/__control'), { method: 'POST', body: JSON.stringify({ mode }) });
const DAY = 86400e3;
let skew = 0;
const now = () => new Date(Date.now() + skew);

try {
  const admin = new LatchberryAdmin({ secretKey: SECRET, apiBase: srv.url });
  const lb = new Latchberry({ product: 'prod_TEST01', publicKey: PUBLIC_KEY, apiBase: srv.url, cacheDir: dir, now, version: '2.1.0' });
  let lic;

  await step('admin: me()', async () => ((await admin.me()).plan === 'free' ? null : 'bad me'));
  await step('admin: create license (camelCase options)', async () => {
    lic = await admin.licenses.create({ product: 'prod_TEST01', customerEmail: 'buyer@example.com', customerName: 'Buyer', sendEmail: true, metadata: { orderId: 'A1' } });
    return /^[0-9A-F]{4}(-[0-9A-F]{4}){3}$/.test(lic.key) && lic.customer.email === 'buyer@example.com' ? null : JSON.stringify(lic);
  });
  await step('admin: get by key + list', async () => {
    const g = await admin.licenses.get(lic.key);
    const page = await admin.licenses.list({ product: 'prod_TEST01' });
    return g.id === lic.id && page.data.length === 1 && page.nextCursor === null ? null : 'mismatch';
  });
  await step('admin: bad secret -> unauthorized', async () => {
    try { await new LatchberryAdmin({ secretKey: 'lb_test_sk_wrong', apiBase: srv.url }).me(); } catch (e) { return e.code === 'unauthorized' && e.status === 401 ? null : e.code; }
    return 'no error';
  });
  await step('admin: unknown license -> not_found', async () => {
    try { await admin.licenses.get('lic_nope'); } catch (e) { return e.code === 'not_found' ? null : e.code; }
    return 'no error';
  });
  await step('client: validate before activation -> NOT_ACTIVATED', async () => {
    const r = await lb.validate(lic.key);
    return !r.valid && r.code === 'NOT_ACTIVATED' ? null : r.code;
  });
  await step('client: activate -> VALID with entitlements', async () => {
    const r = await lb.activate(lic.key);
    return r.valid && r.code === 'VALID' && r.has('pro') && r.machine && r.machine.fingerprint === (await lb.fingerprint()) ? null : JSON.stringify(r);
  });
  await step('client: cache file written', () => (readdirSync(dir).some((f) => f.startsWith('lb_')) ? null : 'no cache file'));
  await step('client: validate served from cache (no request)', async () => {
    const before = srv.state.hits;
    const r = await lb.validate(lic.key);
    return r.valid && r.cached && srv.state.hits === before ? null : `cached=${r.cached} hits ${before}->${srv.state.hits}`;
  });
  await step('client: validate after recheck_after hits the server', async () => {
    skew = 7 * 3600e3; // past recheck_after (6 h) but issued_at is in the past -> fine
    const before = srv.state.hits;
    const r = await lb.validate(lic.key);
    skew = 0;
    return r.valid && !r.cached && srv.state.hits === before + 1 ? null : `cached=${r.cached}`;
  });
  await step('client: server 503 -> offline from lease', async () => {
    await control('down');
    skew = 2 * DAY;
    const r = await lb.validate(lic.key);
    return r.valid && r.offline ? null : JSON.stringify(r);
  });
  await step('client: server 503 after lease -> LEASE_EXPIRED', async () => {
    skew = 4 * DAY;
    const r = await lb.validate(lic.key);
    skew = 0; await control('normal');
    return !r.valid && r.code === 'LEASE_EXPIRED' ? null : JSON.stringify(r);
  });
  await step('client: unreachable host -> offline from lease', async () => {
    const off = new Latchberry({ product: 'prod_TEST01', publicKey: PUBLIC_KEY, apiBase: 'http://127.0.0.1:9/v1', cacheDir: dir, now: () => new Date(Date.now() + 2 * DAY), timeout: 3000 });
    const r = await off.validate(lic.key);
    return r.valid && r.offline ? null : JSON.stringify(r);
  });
  await step('client: forged signature -> BAD_SIGNATURE (thrown, cache kept)', async () => {
    await control('badsig');
    try { await lb.validate(lic.key, { force: true }); } catch (e) { await control('normal'); return e.code === 'BAD_SIGNATURE' ? null : e.code; }
    await control('normal'); return 'accepted forged response';
  });
  await step('client: replayed nonce -> NONCE_MISMATCH', async () => {
    await control('replay');
    try { await lb.validate(lic.key, { force: true }); } catch (e) { await control('normal'); return e.code === 'NONCE_MISMATCH' ? null : e.code; }
    await control('normal'); return 'accepted replay';
  });
  await step('admin: suspend -> client SUSPENDED and cache cleared', async () => {
    await admin.licenses.suspend(lic.id);
    const r = await lb.validate(lic.key, { force: true });
    const left = await lb.cached(lic.key);
    return !r.valid && r.code === 'SUSPENDED' && left.length === 0 ? null : `${r.code} cached=${left.length}`;
  });
  await step('admin: reinstate -> VALID again', async () => {
    await admin.licenses.reinstate(lic.id);
    const r = await lb.validate(lic.key);
    return r.valid ? null : r.code;
  });
  await step('client: checkout lease (1 h)', async () => {
    const r = await lb.checkout(lic.key, { ttl: 3600 });
    const ms = r.leaseExpiresAt - Date.now();
    return r.valid && r.type === 'lease' && ms > 3500e3 && ms <= 3600e3 ? null : `${r.type} ${ms}`;
  });
  await step('client: heartbeat', async () => ((await lb.heartbeat(lic.key)).type === 'heartbeat' ? null : 'bad type'));
  await step('seats: second device ok, third refused', async () => {
    const a = await lb.activate(lic.key, { fingerprint: 'device-2' });
    const b = await lb.activate(lic.key, { fingerprint: 'device-3' });
    return a.valid && !b.valid && b.code === 'TOO_MANY_MACHINES' ? null : `${a.code} ${b.code}`;
  });
  await step('client: deactivate frees the seat + clears cache', async () => {
    const r = await lb.deactivate(lic.key, { fingerprint: 'device-2' });
    const again = await lb.activate(lic.key, { fingerprint: 'device-3' });
    return r.valid && again.valid ? null : `${r.code} ${again.code}`;
  });
  await step('admin: machines + reset', async () => {
    const before = (await admin.licenses.machines(lic.id)).data.length;
    await admin.licenses.resetMachines(lic.id);
    const after = (await admin.licenses.machines(lic.id)).data.length;
    return before === 2 && after === 0 ? null : `${before} -> ${after}`;
  });
  await step('offline file: admin creates, client verifies', async () => {
    const env = await admin.licenses.offline(lic.id, { expiresAt: '2099-01-01T00:00:00.000Z' });
    const r = await lb.verifyOffline(JSON.stringify(env));
    return r.valid && r.type === 'offline_license' ? null : r.code;
  });
  await step('offline file: device-bound file rejected on another device', async () => {
    const env = await admin.licenses.offline(lic.id, { fingerprint: 'device-x' });
    try { await lb.verifyOffline(JSON.stringify(env), { fingerprint: 'device-y' }); } catch (e) { return e.code === 'FINGERPRINT_MISMATCH' ? null : e.code; }
    return 'accepted';
  });
  await step('client: unknown key -> NOT_FOUND', async () => {
    const r = await lb.validate('NOPE-NOPE-NOPE-NOPE', { force: true });
    return !r.valid && r.code === 'NOT_FOUND' ? null : r.code;
  });
  await step('client: activate with empty fingerprint -> TypeError', async () => {
    try { await lb.activate(lic.key, { fingerprint: '' }); } catch (e) { return e instanceof TypeError ? null : String(e); }
    return 'no error';
  });
  await step('helper: fetchPublicKey + ping', async () => {
    const k = await Latchberry.fetchPublicKey('prod_TEST01', { apiBase: srv.url });
    const p = await lb.ping();
    return k === PUBLIC_KEY && p.ok ? null : 'mismatch';
  });
  await step('admin: webhook endpoint secret returned once', async () => {
    const w = await admin.webhookEndpoints.create({ url: 'https://example.com/hook' });
    const l = await admin.webhookEndpoints.list();
    return w.secret && !('secret' in l.data[0]) && w.events[0] === '*' ? null : 'bad';
  });
  await step('errors are LatchberryError instances', async () => {
    try { await admin.licenses.get('x'); } catch (e) { return e instanceof LatchberryError ? null : 'wrong class'; }
    return 'no error';
  });
} finally {
  await srv.close();
  rmSync(dir, { recursive: true, force: true });
}

const failed = results.filter((r) => r[1]);
for (const [n, e] of results) console.log((e ? 'FAIL ' : 'PASS ') + n + (e ? `: ${e}` : ''));
console.log(`\n${results.length - failed.length}/${results.length} passed (flow vs mock server)`);
if (failed.length) process.exitCode = 1;
