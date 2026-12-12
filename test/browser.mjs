// Loads dist/latchberry.min.js in a sandbox with no Node APIs (like a browser page) and runs the
// signed vectors twice: once with WebCrypto Ed25519, once with no crypto.subtle (pure-JS path).
//   node test/browser.mjs
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const here = dirname(fileURLToPath(import.meta.url));
const code = readFileSync(join(here, '..', 'dist', 'latchberry.min.js'), 'utf8');
const V = JSON.parse(readFileSync(join(here, '..', '..', 'test-vectors.json'), 'utf8'));
let failed = 0, total = 0;

async function run(label, withSubtle) {
  const store = new Map();
  const sandbox = {
    TextEncoder, TextDecoder, atob, btoa, setTimeout, clearTimeout, AbortController, console,
    crypto: withSubtle ? globalThis.crypto : { getRandomValues: (a) => globalThis.crypto.getRandomValues(a) },
    localStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) },
  };
  sandbox.window = sandbox; sandbox.self = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(code, sandbox);
  const LB = sandbox.Latchberry;
  const lb = new LB({ product: V.product, publicKey: V.public_key, storage: sandbox.localStorage, now: () => new Date(V.now) });
  for (const c of V.cases) {
    total++;
    let got;
    try {
      const r = c.offline ? await lb.verifyOffline(c.offline) : await lb.verifyEnvelope(c.envelope, { nonce: c.nonce, fingerprint: c.fingerprint });
      got = c.expect.verified === false ? 'verified' : (r.valid === c.expect.valid && r.code === c.expect.code ? 'ok' : `${r.valid}/${r.code}`);
    } catch (e) {
      got = c.expect.verified === false && e.code === c.expect.error ? 'ok' : `threw ${e.code}`;
    }
    if (got !== 'ok') failed++;
    console.log(`${got === 'ok' ? 'PASS' : 'FAIL'} [${label}] ${c.name}${got === 'ok' ? '' : ': ' + got}`);
  }
  total++;
  const fpOk = await lb.fingerprint().then(() => false, (e) => e.code === 'UNSUPPORTED');
  if (!fpOk) failed++;
  console.log(`${fpOk ? 'PASS' : 'FAIL'} [${label}] fingerprint() refuses outside Node`);
  total++;
  const backend = LB.cryptoBackend();
  const want = withSubtle ? 'webcrypto' : 'pure-js';
  if (backend !== want) failed++;
  console.log(`${backend === want ? 'PASS' : 'FAIL'} [${label}] backend = ${backend}`);
}

await run('browser+webcrypto', true);
await run('browser, no subtle', false);
console.log(`\n${total - failed}/${total} passed (browser build)`);
if (failed) process.exitCode = 1;
