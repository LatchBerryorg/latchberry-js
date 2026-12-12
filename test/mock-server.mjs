// A tiny in-memory Latchberry API used by the SDK flow tests (JS and Python).
// Signs envelopes with the test-vector seed (bytes 1..32), so the vector public key verifies them.
//   node test/mock-server.mjs [--port 0]     -> prints "LISTENING <port>"
// Secret key: lb_test_sk_mock. Seeded product prod_TEST01, policy pol_TEST01 (2 seats, fingerprint required).
// Control: POST /__control { mode: "normal" | "badsig" | "replay" | "down" | "ratelimit" | "notfound" | "badreq", hits?: 0 } changes behaviour.
import http from 'node:http';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

const SEED = Buffer.from(Array.from({ length: 32 }, (_, i) => i + 1));
const PRIV = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), SEED]), format: 'der', type: 'pkcs8' });
const EVIL = crypto.generateKeyPairSync('ed25519').privateKey;
export const SECRET = 'lb_test_sk_mock';
export const PUBLIC_KEY = crypto.createPublicKey(PRIV).export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');

const rid = (p) => `${p}_${crypto.randomBytes(6).toString('hex')}`;
const iso = (ms) => new Date(ms).toISOString();

export function startMockServer(port = 0) {
  const state = { mode: 'normal', hits: 0, products: {}, policies: {}, licenses: {}, machines: {}, customers: {}, webhooks: {} };
  state.products.prod_TEST01 = { id: 'prod_TEST01', name: 'Test App', platform: 'desktop' };
  state.policies.pol_TEST01 = { id: 'pol_TEST01', product: 'prod_TEST01', name: 'Pro', max_machines: 2, require_fingerprint: true, offline_grace_hours: 72, recheck_hours: 6, entitlements: ['pro'] };

  const sign = (payload, key = PRIV) => {
    const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
    return { alg: 'ed25519', kid: `${payload.product}:1`, payload: bytes.toString('base64'), signature: crypto.sign(null, bytes, key).toString('base64'), data: payload };
  };
  const licView = (l) => ({ id: l.id, key: l.key, status: l.status, policy: l.policy, policy_name: state.policies[l.policy]?.name || null, expires_at: l.expires_at, max_machines: l.max_machines, machines: Object.values(state.machines).filter((m) => m.license === l.id).length, entitlements: l.entitlements, metadata: l.metadata, customer: l.customer_email ? { id: 'cus_mock', email: null, name: l.customer_name || null } : null });
  const findKey = (product, key) => Object.values(state.licenses).find((l) => l.product === product && l.key === key);

  function clientAnswer(action, b) {
    const now = Date.now();
    const lic = findKey(b.product, b.key);
    const pol = lic ? state.policies[lic.policy] : null;
    let valid = false, code = 'NOT_FOUND', detail = 'No such license key for this product.', machine = null;
    let lease = now + (pol ? pol.offline_grace_hours : 72) * 3600e3;
    if (lic) {
      const mine = Object.values(state.machines).filter((m) => m.license === lic.id);
      machine = mine.find((m) => m.fingerprint === b.fingerprint) || null;
      if (lic.status === 'suspended') { code = 'SUSPENDED'; detail = 'License suspended.'; }
      else if (lic.status === 'revoked') { code = 'REVOKED'; detail = 'License revoked.'; }
      else if (lic.expires_at && Date.parse(lic.expires_at) < now) { code = 'EXPIRED'; detail = 'License expired.'; }
      else if (action === 'activate') {
        if (!machine && mine.length >= lic.max_machines) { code = 'TOO_MANY_MACHINES'; detail = 'All seats are in use.'; }
        else {
          if (!machine) { machine = { id: rid('mch'), license: lic.id, fingerprint: b.fingerprint, name: b.name || null, activated_at: iso(now) }; state.machines[machine.id] = machine; }
          valid = true; code = 'VALID'; detail = 'Device activated.';
        }
      } else if (action === 'deactivate') {
        if (machine) { delete state.machines[machine.id]; valid = true; code = 'VALID'; detail = 'Device deactivated.'; }
        else { code = 'NOT_ACTIVATED'; detail = 'This device is not activated.'; }
      } else if (pol.require_fingerprint && !machine) { code = 'NOT_ACTIVATED'; detail = 'This device has not been activated.'; }
      else {
        valid = true; code = 'VALID'; detail = 'License is valid.';
        if (action === 'checkout') lease = now + Math.min(b.ttl || 86400, pol.offline_grace_hours * 3600) * 1000;
      }
    }
    const type = { validate: 'validation', activate: 'activation', deactivate: 'deactivation', heartbeat: 'heartbeat', checkout: 'lease' }[action];
    let nonce = b.nonce ?? null;
    if (state.mode === 'replay') nonce = '0'.repeat(32);
    const payload = { v: 1, type, valid, code, detail, product: b.product, nonce, fingerprint: b.fingerprint ?? null, issued_at: iso(now), lease_expires_at: iso(lease), recheck_after: iso(now + (pol ? pol.recheck_hours : 6) * 3600e3), license: lic ? licView(lic) : null, machine: machine ? { id: machine.id, fingerprint: machine.fingerprint, name: machine.name, activated_at: machine.activated_at } : null };
    return sign(payload, state.mode === 'badsig' ? EVIL : PRIV);
  }

  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const send = (status, obj) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
      const err = (status, code, message) => send(status, { error: { code, message } });
      const url = new URL(req.url, 'http://x');
      const path = url.pathname.replace(/^\/v1/, '');
      let b = {};
      try { b = raw ? JSON.parse(raw) : {}; } catch { return err(400, 'invalid_request', 'Body is not JSON.'); }
      if (path === '/__control') { Object.assign(state, b); return send(200, { ok: true }); }
      if (path === '/__state') return send(200, { hits: state.hits, mode: state.mode });
      state.hits++;
      if (state.mode === 'down') return err(503, 'server_error', 'Maintenance.');
      if (state.mode === 'ratelimit') return err(429, 'rate_limited', 'Slow down.');
      if (state.mode === 'notfound') return err(404, 'not_found', 'Gone.');
      if (state.mode === 'badreq') return err(400, 'invalid_request', 'Bad request.');

      // client endpoints
      if (path === '/client/ping') return send(200, { ok: true, time: iso(Date.now()) });
      let m = /^\/client\/products\/([^/]+)\/public-key$/.exec(path);
      if (m) return state.products[m[1]] ? send(200, { product: m[1], alg: 'ed25519', kid: `${m[1]}:1`, public_key: PUBLIC_KEY }) : err(404, 'not_found', 'No such product.');
      m = /^\/client\/(validate|activate|deactivate|heartbeat|checkout)$/.exec(path);
      if (m) {
        if (req.method !== 'POST') return err(405, 'invalid_request', 'POST only.');
        if (!b.product || !b.key) return err(400, 'invalid_request', 'product and key are required.');
        if (m[1] !== 'validate' && !b.fingerprint) return err(400, 'invalid_request', 'fingerprint is required.');
        return send(200, clientAnswer(m[1], b));
      }

      // server endpoints
      if (req.headers.authorization !== `Bearer ${SECRET}`) return err(401, 'unauthorized', 'Bad or missing secret key.');
      const list = (arr) => send(200, { data: arr, next_cursor: null });
      if (path === '/me') return send(200, { data: { workspace: { id: 'ws_mock', name: 'Mock' }, plan: 'free', test_mode: true } });
      if (path === '/products') return req.method === 'POST' ? (() => { const p = { id: rid('prod'), name: b.name, platform: b.platform || 'desktop' }; state.products[p.id] = p; send(201, { data: p }); })() : list(Object.values(state.products));
      if (path === '/policies') return req.method === 'POST' ? (() => { const p = { id: rid('pol'), max_machines: 1, require_fingerprint: true, offline_grace_hours: 72, recheck_hours: 6, entitlements: [], ...b }; state.policies[p.id] = p; send(201, { data: p }); })() : list(Object.values(state.policies).filter((p) => !url.searchParams.get('product') || p.product === url.searchParams.get('product')));
      if (path === '/customers') return req.method === 'POST' ? (() => { const c = { id: rid('cus'), email: b.email, name: b.name || null }; state.customers[c.id] = c; send(201, { data: c }); })() : list(Object.values(state.customers));
      if (path === '/webhook-endpoints') return req.method === 'POST' ? (() => { const w = { id: rid('we'), url: b.url, events: b.events, secret: 'whsec_' + crypto.randomBytes(12).toString('hex') }; state.webhooks[w.id] = w; send(201, { data: w }); })() : list(Object.values(state.webhooks).map(({ secret, ...w }) => w));
      if (path === '/machines') return list(Object.values(state.machines).filter((x) => x.license === url.searchParams.get('license')));
      if (path === '/licenses' && req.method === 'POST') {
        if (!state.products[b.product]) return err(400, 'invalid_request', 'Unknown product.');
        const pol = state.policies[b.policy || 'pol_TEST01'];
        const key = b.key || Array.from({ length: 4 }, () => crypto.randomBytes(2).toString('hex').toUpperCase()).join('-');
        const l = { id: rid('lic'), key, product: b.product, policy: pol.id, status: 'active', expires_at: b.expires_at || null, max_machines: b.max_machines || pol.max_machines, entitlements: b.entitlements || pol.entitlements, metadata: b.metadata || {}, customer_email: b.customer_email || null, customer_name: b.customer_name || null, send_email: !!b.send_email };
        state.licenses[l.id] = l;
        return send(201, { data: { ...licView(l), customer: l.customer_email ? { id: 'cus_mock', email: l.customer_email, name: l.customer_name } : null } });
      }
      if (path === '/licenses') return list(Object.values(state.licenses).filter((l) => (!url.searchParams.get('product') || l.product === url.searchParams.get('product')) && (!url.searchParams.get('status') || l.status === url.searchParams.get('status'))).map(licView));
      m = /^\/licenses\/([^/]+)(?:\/([a-z-]+))?$/.exec(path);
      if (m) {
        const id = decodeURIComponent(m[1]);
        const l = state.licenses[id] || Object.values(state.licenses).find((x) => x.key === id);
        if (!l) return err(404, 'not_found', 'No such license.');
        const act = m[2];
        if (!act && req.method === 'GET') return send(200, { data: licView(l) });
        if (!act && req.method === 'PATCH') { for (const k of ['expires_at', 'max_machines', 'entitlements', 'metadata', 'note']) if (k in b) l[k] = b[k]; return send(200, { data: licView(l) }); }
        if (act === 'suspend') l.status = 'suspended';
        else if (act === 'reinstate') l.status = 'active';
        else if (act === 'revoke') l.status = 'revoked';
        else if (act === 'renew') l.expires_at = iso(Math.max(Date.now(), Date.parse(l.expires_at || 0)) + (b.days || 30) * 86400e3);
        else if (act === 'reset-machines') for (const x of Object.values(state.machines)) { if (x.license === l.id) delete state.machines[x.id]; }
        else if (act === 'offline') {
          const now = Date.now();
          const env = sign({ v: 1, type: 'offline_license', valid: true, code: 'VALID', detail: 'Offline license.', product: l.product, nonce: null, fingerprint: b.fingerprint || null, issued_at: iso(now), lease_expires_at: b.expires_at || null, recheck_after: null, license: licView(l), machine: null });
          delete env.data;
          return send(200, { data: env });
        } else if (act === 'send') return send(200, { data: { sent: true } });
        else return err(404, 'not_found', 'Unknown action.');
        return send(200, { data: licView(l) });
      }
      return err(404, 'not_found', `No route ${req.method} ${path}`);
    });
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => {
    const p = server.address().port;
    resolve({ port: p, url: `http://127.0.0.1:${p}/v1`, state, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }) });
  }));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const i = process.argv.indexOf('--port');
  const s = await startMockServer(i > 0 ? Number(process.argv[i + 1]) : 0);
  console.log(`LISTENING ${s.port}`);
}
