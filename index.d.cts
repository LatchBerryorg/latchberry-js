// Type definitions for @latchberry/sdk 1.0.1

export declare const VERSION: string;
/** Default client endpoint (Cloudflare edge): https://latchberry-edge.latchberry.workers.dev/v1 */
export declare const DEFAULT_API_BASE: string;
/** Origin API (Vercel): https://latchberry.vercel.app/v1. Client fallback and admin default. */
export declare const ORIGIN_API_BASE: string;

/** Codes returned by the server or produced by the SDK. */
export type LicenseCode =
  | 'VALID' | 'TRIAL' | 'NOT_FOUND' | 'EXPIRED' | 'SUSPENDED' | 'REVOKED' | 'NOT_ACTIVATED'
  | 'TOO_MANY_MACHINES' | 'VERSION_BLOCKED' | 'LEASE_EXPIRED' | 'COOLDOWN' | 'FLOATING_FULL'
  | (string & {});

export type ErrorCode =
  | 'BAD_SIGNATURE' | 'NONCE_MISMATCH' | 'PRODUCT_MISMATCH' | 'FINGERPRINT_MISMATCH' | 'CLOCK_SKEW'
  | 'NETWORK_ERROR' | 'BAD_RESPONSE' | 'BAD_WEBHOOK_SIGNATURE' | 'UNSUPPORTED'
  | 'unauthorized' | 'forbidden' | 'not_found' | 'invalid_request' | 'conflict' | 'rate_limited'
  | 'plan_limit' | 'server_error'
  | (string & {});

export interface LicenseCustomer { id: string; email: string | null; name: string | null }

export interface License {
  id: string;
  key: string;
  status: 'active' | 'trial' | 'expired' | 'suspended' | 'revoked' | 'inactive' | (string & {});
  policy: string | null;
  policy_name?: string | null;
  expires_at: string | null;
  max_machines: number | null;
  machines: number;
  entitlements: string[];
  metadata: Record<string, unknown>;
  customer: LicenseCustomer | null;
  [extra: string]: unknown;
}

export interface Machine {
  id: string;
  fingerprint: string;
  name: string | null;
  activated_at: string;
  [extra: string]: unknown;
}

export interface Payload {
  v: number;
  type: 'validation' | 'activation' | 'deactivation' | 'heartbeat' | 'lease' | 'offline_license' | (string & {});
  valid: boolean;
  code: LicenseCode;
  detail: string | null;
  product: string;
  nonce: string | null;
  fingerprint: string | null;
  issued_at: string;
  lease_expires_at: string | null;
  recheck_after: string | null;
  license: License | null;
  machine: Machine | null;
  [extra: string]: unknown;
}

export interface Envelope { alg: 'ed25519'; kid?: string; payload: string; signature: string; data?: unknown }

export declare class Result {
  valid: boolean;
  code: LicenseCode;
  detail: string | null;
  license: License | null;
  machine: Machine | null;
  /** The full verified payload. */
  payload: Payload;
  /** True when served from the cached lease because the server was unreachable. */
  offline: boolean;
  /** True when served from the local cache (before recheck_after, or offline). */
  cached: boolean;
  /** Raw signed envelope JSON (alg/kid/payload/signature). */
  envelope: string | null;
  readonly type: Payload['type'] | null;
  readonly entitlements: string[];
  has(entitlement: string): boolean;
  readonly leaseExpiresAt: Date | null;
  readonly recheckAfter: Date | null;
  readonly expiresAt: Date | null;
  toJSON(): object;
}

export declare class LatchberryError extends Error {
  constructor(code: ErrorCode, message?: string, extra?: { status?: number; field?: string; body?: unknown });
  code: ErrorCode;
  status: number | null;
  field: string | null;
  body: unknown;
  /** Server unreachable or temporarily failing (network, timeout, 429, 5xx). */
  readonly isNetwork: boolean;
}
export declare class SignatureError extends LatchberryError {}

/** Minimal Storage-like interface (window.localStorage works). Methods may be sync or async. */
export interface CacheStorage {
  getItem(key: string): string | null | Promise<string | null>;
  setItem(key: string, value: string): void | Promise<void>;
  removeItem(key: string): void | Promise<void>;
}

export interface LatchberryOptions {
  /** Product id, e.g. "prod_8Kx2mQ". */
  product: string;
  /** Product Ed25519 public key (44-char base64 from the dashboard). Pinned. */
  publicKey: string | Uint8Array;
  /** Default https://latchberry-edge.latchberry.workers.dev/v1 (edge). Setting it disables the automatic fallback. */
  apiBase?: string;
  /**
   * Retried once when the primary fails with a network error, timeout, 429 or 5xx.
   * Default: https://latchberry.vercel.app/v1 when apiBase is not set, none when it is.
   * '' or null turns the fallback off.
   */
  fallbackApiBase?: string | null;
  /** Node/Electron: lease cache folder. Default: per-user cache dir. false = memory only. */
  cacheDir?: string | false;
  /** Browser: persist the lease cache here (e.g. localStorage). Default: memory. */
  storage?: CacheStorage;
  /** Request timeout in ms (default 10000). */
  timeout?: number;
  /** Optional publishable key (lb_live_pk_...). */
  publishableKey?: string;
  /** Your app version, sent with validate/activate. */
  version?: string;
  platform?: string;
  /** Use fingerprint() automatically when none is passed. Default true in Node, false in browsers. */
  autoFingerprint?: boolean;
  /** Clock override (tests). */
  now?: () => Date;
}

export interface FingerprintOption {
  /** Device fingerprint. Omit to use fingerprint() (Node); '' to send none. */
  fingerprint?: string;
}

export declare class Latchberry {
  constructor(options: LatchberryOptions);
  readonly product: string;
  readonly apiBase: string;
  /** null when there is no fallback. */
  readonly fallbackApiBase: string | null;
  now(): Date;
  /** sha256 hex of the machine id salted with the product id (Node / Electron main only). */
  fingerprint(): Promise<string>;
  validate(key: string, options?: FingerprintOption & { version?: string; force?: boolean }): Promise<Result>;
  activate(key: string, options?: FingerprintOption & { name?: string; version?: string; meta?: Record<string, unknown> }): Promise<Result>;
  deactivate(key: string, options?: FingerprintOption): Promise<Result>;
  heartbeat(key: string, options?: FingerprintOption): Promise<Result>;
  checkout(key: string, options?: FingerprintOption & { ttl?: number }): Promise<Result>;
  verifyOffline(fileText: string | Uint8Array | Envelope, options?: { fingerprint?: string }): Promise<Result>;
  verifyEnvelope(envelope: string | Envelope, options?: { nonce?: string; fingerprint?: string }): Promise<Result>;
  cached(key: string, fingerprint?: string): Promise<Result[]>;
  clearCache(key: string): Promise<void>;
  ping(): Promise<{ ok: boolean; time: string }>;
  static fetchPublicKey(product: string, options?: { apiBase?: string; fallbackApiBase?: string | null; timeout?: number }): Promise<string>;
}

export interface Page<T> { data: T[]; nextCursor: string | null }
type Obj = Record<string, any>;

export interface CreateLicenseParams {
  product: string;
  policy?: string;
  customerEmail?: string;
  customerName?: string;
  key?: string;
  expiresAt?: string;
  maxMachines?: number;
  entitlements?: string[];
  metadata?: Record<string, unknown>;
  sendEmail?: boolean;
  [extra: string]: unknown;
}

export interface CreatePolicyParams {
  product: string;
  name: string;
  maxMachines?: number;
  requireFingerprint?: boolean;
  durationDays?: number | null;
  trial?: boolean;
  floating?: boolean;
  offlineGraceHours?: number;
  recheckHours?: number;
  entitlements?: string[];
  minVersion?: string;
  maxVersion?: string;
  moveCooldownHours?: number;
  keyFormat?: string;
  keyPrefix?: string;
  [extra: string]: unknown;
}

export declare class LatchberryAdmin {
  constructor(options: { secretKey: string; apiBase?: string; timeout?: number });
  readonly testMode: boolean;
  licenses: {
    create(params: CreateLicenseParams): Promise<License>;
    get(idOrKey: string): Promise<License>;
    list(query?: { product?: string; status?: string; email?: string; q?: string; limit?: number; cursor?: string }): Promise<Page<License>>;
    iter(query?: { product?: string; status?: string; email?: string; q?: string }): AsyncGenerator<License>;
    update(id: string, fields: { expiresAt?: string | null; maxMachines?: number; entitlements?: string[]; metadata?: Record<string, unknown>; note?: string; [k: string]: unknown }): Promise<License>;
    suspend(id: string): Promise<License>;
    reinstate(id: string): Promise<License>;
    revoke(id: string): Promise<License>;
    renew(id: string, options?: { days?: number }): Promise<License>;
    resetMachines(id: string): Promise<License>;
    /** Returns the offline license file envelope (save it as text). */
    offline(id: string, options?: { fingerprint?: string; expiresAt?: string }): Promise<Envelope>;
    send(id: string): Promise<Obj>;
    machines(id: string): Promise<Page<Machine>>;
  };
  products: {
    list(query?: { limit?: number; cursor?: string }): Promise<Page<Obj>>;
    create(params: { name: string; platform?: 'desktop' | 'web' | 'roblox' | 'mobile' | 'other'; url?: string; [k: string]: unknown }): Promise<Obj>;
    get(id: string): Promise<Obj>;
    update(id: string, fields: Obj): Promise<Obj>;
    delete(id: string): Promise<Obj>;
  };
  policies: {
    list(query?: { product?: string; limit?: number; cursor?: string }): Promise<Page<Obj>>;
    create(params: CreatePolicyParams): Promise<Obj>;
    get(id: string): Promise<Obj>;
    update(id: string, fields: Obj): Promise<Obj>;
    delete(id: string): Promise<Obj>;
  };
  customers: {
    list(query?: { email?: string; limit?: number; cursor?: string }): Promise<Page<Obj>>;
    create(params: { email: string; name?: string }): Promise<Obj>;
  };
  machines: {
    list(query: string | { license: string }): Promise<Page<Machine>>;
    delete(id: string): Promise<Obj>;
  };
  webhookEndpoints: {
    list(): Promise<Page<Obj>>;
    /** The response includes `secret` exactly once. */
    create(params: { url: string; events?: string[] }): Promise<Obj>;
    delete(id: string): Promise<Obj>;
  };
  events: { list(query?: { type?: string; limit?: number }): Promise<Page<Obj>> };
  me(): Promise<Obj>;
  request<T = any>(method: string, path: string, body?: unknown, query?: Record<string, unknown>): Promise<T>;
  requestList<T = any>(path: string, query?: Record<string, unknown>): Promise<Page<T>>;
}

export interface WebhookEvent<T = Obj> { id: string; type: string; created_at: string; data: T }

/** Verify a `Latchberry-Signature` header against the RAW request body. Throws BAD_WEBHOOK_SIGNATURE. */
export declare function verifyWebhook<T = Obj>(secret: string, header: string | null | undefined, rawBody: string | Uint8Array | ArrayBuffer, options?: { tolerance?: number; now?: number }): Promise<WebhookEvent<T>>;
export declare function signWebhook(secret: string, rawBody: string | Uint8Array, timestamp?: number): Promise<string>;
export declare function verifyEnvelope(envelope: string | Envelope | Uint8Array, publicKey: string | Uint8Array, product: string, options?: { nonce?: string; fingerprint?: string; now?: Date; checkClock?: boolean }): Promise<Payload>;
export declare function cryptoBackend(): 'node' | 'webcrypto' | 'pure-js' | 'unknown';
export declare const _internal: {
  ed25519VerifyPure(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean>;
  sha512Pure(msg: Uint8Array): Uint8Array;
  b64decode(s: string): Uint8Array;
  parseTime(v: string | Date | null | undefined): Date | null;
};

export default Latchberry;
