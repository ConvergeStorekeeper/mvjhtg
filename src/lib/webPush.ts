// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
import { fetchNoRedirect } from './httpLimits';

export type VapidKeys = { publicKey: string; privateKey: string; subject: string };
export type PushResult = 'sent' | 'gone' | 'failed';

const HOSTS = [/^fcm\.googleapis\.com$/, /(^|\.)push\.services\.mozilla\.com$/, /(^|\.)push\.apple\.com$/, /(^|\.)notify\.windows\.com$/];
const ENDPOINT_MAX = 1024;
const JWT_LIFETIME_S = 12 * 60 * 60;
const SEND_TIMEOUT_MS = 8000;

const encoder = new TextEncoder();

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

/** Only the push services browsers ship with are contacted, so a stored endpoint can never aim the server at another host. */
export function isPushEndpoint(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > ENDPOINT_MAX) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && !url.port && HOSTS.some(re => re.test(url.hostname));
  } catch {
    return false;
  }
}

export function readVapidKeys(env: Record<string, unknown>): VapidKeys | null {
  const { VAPID_PUBLIC_KEY: publicKey, VAPID_PRIVATE_KEY: privateKey, VAPID_SUBJECT: subject } = env;
  if (typeof publicKey !== 'string' || typeof privateKey !== 'string') return null;
  if (!/^[A-Za-z0-9_-]{87}$/.test(publicKey) || !/^[A-Za-z0-9_-]{43}$/.test(privateKey)) return null;
  return {
    publicKey,
    privateKey,
    subject: typeof subject === 'string' && /^(mailto:|https:\/\/)/.test(subject) ? subject : 'mailto:admin@localhost.invalid',
  };
}

const importedKeys = new Map<string, Promise<CryptoKey>>();

function signingKey(keys: VapidKeys): Promise<CryptoKey> {
  let key = importedKeys.get(keys.privateKey);
  if (!key) {
    const raw = fromBase64Url(keys.publicKey);
    key = crypto.subtle.importKey('jwk', {
      kty: 'EC', crv: 'P-256', d: keys.privateKey,
      x: toBase64Url(raw.slice(1, 33)), y: toBase64Url(raw.slice(33, 65)),
    }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    importedKeys.set(keys.privateKey, key);
  }
  return key;
}

export async function vapidAuthorization(endpoint: string, keys: VapidKeys, now = Date.now()): Promise<string> {
  const header = toBase64Url(encoder.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = toBase64Url(encoder.encode(JSON.stringify({
    aud: new URL(endpoint).origin,
    exp: Math.floor(now / 1000) + JWT_LIFETIME_S,
    sub: keys.subject,
  })));
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, await signingKey(keys), encoder.encode(`${header}.${claims}`));
  return `vapid t=${header}.${claims}.${toBase64Url(new Uint8Array(signature))}, k=${keys.publicKey}`;
}

export type PushTarget = { endpoint: string; tag?: string; p256dh?: string; auth?: string };

const PUSH_TAG_RE = /^[A-Za-z0-9_-]{16,43}$/;
const P256DH_RE = /^[A-Za-z0-9_-]{87}$/;
const AUTH_RE = /^[A-Za-z0-9_-]{22}$/;
const RECORD_SIZE = 4096;

export function isPushTag(value: unknown): value is string {
  return typeof value === 'string' && PUSH_TAG_RE.test(value);
}

export function normalizePushTarget(value: unknown): PushTarget | null {
  if (isPushEndpoint(value)) return { endpoint: value };
  if (!value || typeof value !== 'object') return null;
  const v = value as Record<string, unknown>;
  if (!isPushEndpoint(v.endpoint)) return null;
  if (isPushTag(v.tag) && typeof v.p256dh === 'string' && P256DH_RE.test(v.p256dh) && typeof v.auth === 'string' && AUTH_RE.test(v.auth)) {
    return { endpoint: v.endpoint, tag: v.tag, p256dh: v.p256dh, auth: v.auth };
  }
  return { endpoint: v.endpoint };
}

type Bytes = Uint8Array<ArrayBuffer>;

function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}

async function hkdf(salt: Bytes, ikm: Bytes, info: Bytes, length: number): Promise<Bytes> {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8));
}

/** RFC 8291 message encryption (aes128gcm, one record): only the device holding the subscription keys can read the payload. */
export async function encryptPushPayload(
  plaintext: Bytes,
  p256dh: string,
  auth: string,
  fixed: { local?: CryptoKeyPair; salt?: Bytes } = {},
): Promise<Bytes> {
  const uaPublic = fromBase64Url(p256dh);
  const authSecret = fromBase64Url(auth);
  if (uaPublic.length !== 65 || uaPublic[0] !== 4 || authSecret.length !== 16) throw new Error('bad subscription keys');
  if (plaintext.length > RECORD_SIZE - 17 - 86) throw new Error('payload too large');
  const local = fixed.local ?? await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']) as CryptoKeyPair;
  const asPublic = new Uint8Array(await crypto.subtle.exportKey('raw', local.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPublic, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, local.privateKey, 256));
  const ikm = await hkdf(authSecret, shared, concat(encoder.encode('WebPush: info\0'), uaPublic, asPublic), 32);
  const salt = fixed.salt ?? crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, encoder.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, encoder.encode('Content-Encoding: nonce\0'), 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, concat(plaintext, new Uint8Array([2]))));
  const header = new Uint8Array(21);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, RECORD_SIZE);
  header[20] = asPublic.length;
  return concat(header, asPublic, sealed);
}

export async function sendPush(target: string | PushTarget, keys: VapidKeys): Promise<PushResult> {
  const t = typeof target === 'string' ? { endpoint: target } : target;
  if (!isPushEndpoint(t.endpoint)) return 'gone';
  try {
    const headers: Record<string, string> = { Authorization: await vapidAuthorization(t.endpoint, keys), TTL: '86400', Urgency: 'high' };
    let body: Bytes | undefined;
    if (t.tag && t.p256dh && t.auth) {
      body = await encryptPushPayload(encoder.encode(JSON.stringify({ t: t.tag })), t.p256dh, t.auth);
      headers['Content-Encoding'] = 'aes128gcm';
      headers['Content-Type'] = 'application/octet-stream';
    }
    const response = await fetchNoRedirect(t.endpoint, { method: 'POST', headers, body, signal: AbortSignal.timeout(SEND_TIMEOUT_MS) });
    if (response.ok) return 'sent';
    return response.status === 404 || response.status === 410 ? 'gone' : 'failed';
  } catch {
    return 'failed';
  }
}

export async function generateVapidKeys(): Promise<{ publicKey: string; privateKey: string }> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const publicKey = new Uint8Array(65);
  publicKey[0] = 4;
  publicKey.set(fromBase64Url(jwk.x!), 1);
  publicKey.set(fromBase64Url(jwk.y!), 33);
  return { publicKey: toBase64Url(publicKey), privateKey: jwk.d! };
}
