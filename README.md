# @latchberry/sdk

Official JavaScript / TypeScript SDK for [Latchberry](https://latchberry.vercel.app) software licensing.
Activate and validate license keys, cache Ed25519-signed leases for offline use, verify offline
license files, and manage licenses from your backend.

- **Zero runtime dependencies.** One source file, ESM + CommonJS + browser builds, TypeScript types.
- Runs in **Node 18+**, **Electron** (main and renderer), **browsers**, **Deno** and **Bun**.
- Signature checks use `node:crypto` in Node, WebCrypto Ed25519 in browsers that have it, and a
  bundled pure-JS Ed25519 verifier everywhere else. Same results on every path.
- MIT licensed.

## Install

Today, install straight from our site:

```bash
npm install https://latchberry.vercel.app/sdk/js/latchberry-sdk-1.0.1.tgz
```

From [npm](https://www.npmjs.com/package/@latchberry/sdk):

```bash
npm install @latchberry/sdk
```

Plain `<script>` tag (no build step), exposes `window.Latchberry`:

```html
<script src="https://latchberry.vercel.app/sdk/js/latchberry.min.js"></script>
```

## Quickstart: inside your app (Node / Electron main)

Get your **product id** and **public key** from the dashboard (Product → Signing key).
The public key is pinned in your app: responses signed by any other key are rejected.

```js
import { Latchberry } from '@latchberry/sdk';          // or: const { Latchberry } = require('@latchberry/sdk');

const lb = new Latchberry({
  product: 'prod_8Kx2mQ',
  publicKey: '<44-char base64 key from the dashboard>',
  version: '2.1.0',                                      // optional: your app version
});

const first = await lb.activate(key);                    // binds this machine (idempotent)
if (!first.valid) throw new Error(`${first.code}: ${first.detail}`);

// On every later start:
const r = await lb.validate(key);
if (r.valid) {
  if (r.has('pro')) enableProFeatures();
} else {
  console.log(r.code, r.detail);   // EXPIRED, SUSPENDED, REVOKED, NOT_ACTIVATED, LEASE_EXPIRED ...
}
```

`Result` fields: `valid`, `code`, `detail`, `license`, `machine`, `payload` (full verified payload),
`offline`, `cached`, `envelope` (raw signed JSON), plus `has(entitlement)`, `entitlements`,
`expiresAt`, `leaseExpiresAt`, `recheckAfter` (Dates).

### Client methods (all async)

| Method | What it does |
|---|---|
| `fingerprint()` | sha256 hex of this machine's stable id salted with the product id (Node / Electron main only) |
| `activate(key, { fingerprint?, name?, version?, meta? })` | Bind this device to the license |
| `validate(key, { fingerprint?, version?, force? })` | Check the license (cache-aware, see Leases) |
| `deactivate(key, { fingerprint? })` | Free this device's seat and forget the cached lease |
| `heartbeat(key, { fingerprint? })` | Keep a floating seat alive |
| `checkout(key, { ttl?, fingerprint? })` | Take an offline lease of `ttl` seconds and cache it |
| `verifyOffline(fileText, { fingerprint? })` | Verify an offline license file, no network |
| `cached(key)` / `clearCache(key)` | Inspect / forget cached leases |
| `ping()`, `Latchberry.fetchPublicKey(product)` | Helpers |

In Node the fingerprint is filled in automatically when you omit it (`autoFingerprint: true`);
pass `fingerprint: ''` to send none.

### Browsers, Electron renderer, Deno, Bun

There is no stable machine id in a browser, so pass your own fingerprint (for example a random id
you store, or one your Electron main process computes with `fingerprint()` and sends over IPC):

```js
const lb = new Latchberry({
  product: 'prod_8Kx2mQ',
  publicKey: '<base64 key>',
  storage: window.localStorage,      // persist leases across reloads (default: memory)
});
const r = await lb.validate(key, { fingerprint: deviceId });
```

Never use `LatchberryAdmin` in a browser: it needs your secret key.

## Leases and offline use

Every server answer is a signed envelope with two times:

- `recheck_after` (default issued + 6 h): until then `validate()` returns the cached answer with no
  network call (`r.cached === true`). `validate(key, { force: true })` skips the cache.
- `lease_expires_at` (default issued + 72 h, the policy's offline grace): if the server cannot be
  reached (no network, timeout, HTTP 429/5xx), `validate()` returns the cached lease with
  `r.offline === true` until then, and afterwards `valid: false, code: 'LEASE_EXPIRED'`.

In Node the cache lives in the per-user cache folder (`%LOCALAPPDATA%\Latchberry\cache`,
`~/Library/Caches/Latchberry`, `~/.cache/latchberry`); set `cacheDir` to change it or
`cacheDir: false` for memory only. The file format and name are shared with the Python SDK.
Every cached entry is re-verified (signature, product, fingerprint) when it is loaded, so editing
the cache cannot unlock anything. A definitive negative answer (suspended, revoked, expired ...)
clears the cache immediately.

```js
await lb.checkout(key, { ttl: 7 * 24 * 3600 });   // a week offline (capped by the policy)
```

## Offline license files

```js
import { readFile } from 'node:fs/promises';
const r = await lb.verifyOffline(await readFile('license.lic', 'utf8'), { fingerprint: await lb.fingerprint() });
console.log(r.valid, r.code);   // LEASE_EXPIRED once the file's expiry has passed
```

## Server side: issue licenses from your backend

Use a **secret key** (`lb_live_sk_...`, or `lb_test_sk_...` for test mode). Never ship it in an app.

```js
import { LatchberryAdmin } from '@latchberry/sdk';

const admin = new LatchberryAdmin({ secretKey: process.env.LATCHBERRY_SECRET_KEY });

const lic = await admin.licenses.create({
  product: 'prod_8Kx2mQ',
  customerEmail: 'buyer@example.com',
  customerName: 'Sam',
  metadata: { orderId: 'PAY-123' },
  sendEmail: true,                         // Latchberry emails the key to the buyer
});
console.log(lic.key);

await admin.licenses.suspend(lic.id);
await admin.licenses.renew(lic.id, { days: 365 });
await admin.licenses.revoke(lic.id);       // refunds / chargebacks
for await (const l of admin.licenses.iter({ product: 'prod_8Kx2mQ', status: 'active' })) console.log(l.key);
```

Resources: `licenses` (`create get list iter update suspend reinstate revoke renew resetMachines
offline send machines`), `products`, `policies` (`list create get update delete`), `customers`
(`list create`), `machines` (`list delete`), `webhookEndpoints` (`list create delete`), `events`
(`list`), `me()`, and `request(method, path, body, query)` for anything else.
Option names may be camelCase or snake_case (top-level keys are converted to the API's
snake_case); **responses keep the API's snake_case** (`lic.expires_at`). List calls return
`{ data, nextCursor }`.

## Webhooks from Latchberry

```js
import express from 'express';
import { verifyWebhook } from '@latchberry/sdk';

app.post('/latchberry/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  try {
    const event = await verifyWebhook(process.env.LATCHBERRY_WEBHOOK_SECRET, req.get('Latchberry-Signature'), req.body);
    if (event.type === 'license.revoked') { /* ... */ }
    res.sendStatus(204);
  } catch {
    res.status(400).send('bad signature');
  }
});
```

Pass the **raw** body. Header format: `t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>`;
timestamps older than 5 minutes are rejected (`{ tolerance }` to change).

## Errors

Every thrown error is a `LatchberryError` with a stable `code` (also `status`, `field`, `isNetwork`):

| code | when |
|---|---|
| `BAD_SIGNATURE` | response / file / cache entry not signed by your product key (`SignatureError`) |
| `NONCE_MISMATCH` | the response was replayed (`SignatureError`) |
| `PRODUCT_MISMATCH` | signed for another product (`SignatureError`) |
| `FINGERPRINT_MISMATCH` | bound to another device (`SignatureError`) |
| `CLOCK_SKEW` | response issued more than 5 min in the future: the local clock is wrong |
| `NETWORK_ERROR` | server unreachable and no usable cached lease |
| `UNSUPPORTED` | e.g. `fingerprint()` in a browser |
| `unauthorized`, `forbidden`, `not_found`, `invalid_request`, `conflict`, `rate_limited`, `plan_limit`, `server_error` | API errors |

License states are **not** thrown: they come back as `valid: false` with a `code` such as
`NOT_FOUND`, `EXPIRED`, `SUSPENDED`, `REVOKED`, `NOT_ACTIVATED`, `TOO_MANY_MACHINES`,
`VERSION_BLOCKED`, `COOLDOWN`, `FLOATING_FULL` or `LEASE_EXPIRED`.

## Endpoints and fallback

The client talks to the Cloudflare edge by default: `https://latchberry-edge.latchberry.workers.dev/v1`
(`DEFAULT_API_BASE`). If a call to the edge fails with a network error, a timeout, HTTP 429 or any 5xx,
the SDK repeats the same request once against the origin, `https://latchberry.vercel.app/v1`
(`ORIGIN_API_BASE`). Only if that also fails does it fall back to the cached signed lease. Other answers
(2xx, 4xx except 429) are final and never retried. Both endpoints sign with the same product key, so the
pinned public key verifies either answer. Worst case before the lease is used: 2 x `timeout`.

```js
new Latchberry({ product, publicKey });                                   // edge, then origin
new Latchberry({ product, publicKey, fallbackApiBase: null });            // edge only, no fallback
new Latchberry({ product, publicKey, apiBase: 'https://latchberry.vercel.app/v1' }); // origin only
new Latchberry({ product, publicKey, apiBase: 'https://a.example/v1', fallbackApiBase: 'https://b.example/v1' });
```

Setting `apiBase` turns the automatic fallback off unless you also set `fallbackApiBase`.
`fallbackApiBase: null` (or `''`) disables it. `LatchberryAdmin` always uses the origin and never falls back.

## Fingerprints

`fingerprint()` = `sha256hex(productId + ":" + machineId.toLowerCase())`, where the machine id is
the Windows `MachineGuid` (`reg query`), macOS `IOPlatformUUID` (`ioreg`) or Linux
`/etc/machine-id`. Only the salted hash leaves the machine. The Python SDK computes the same value.

## Tests

```bash
npm test                    # builds, then: vectors (ESM + CJS), browser build in a sandbox, flow vs mock API,
                            # edge -> origin fallback vs two mock APIs
node test/mock-server.mjs   # the local mock API on its own
```

## Notes

- Default API base: `https://latchberry-edge.latchberry.workers.dev/v1` with fallback to
  `https://latchberry.vercel.app/v1` (see above). Admin default: `https://latchberry.vercel.app/v1`. Timeout 10 s per attempt (`timeout`, ms).
- `dist/index.cjs` and the browser builds are generated from `src/index.mjs` by `scripts/build.mjs`
  (no bundler). `latchberry.min.js` is whitespace/comment-stripped, not mangled.

MIT License.

## Changelog

- 1.0.1: Default endpoint is the Cloudflare edge; on 429/5xx/timeout/network error the SDK retries once against the origin before using the cached lease. New `fallbackApiBase` option.
- 1.0.0: First release.

## Source

https://github.com/LatchBerryorg/latchberry-js
