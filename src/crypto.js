import { Errors } from './errors.js';

const encoder = new TextEncoder();

// Cloudflare Workers WebCrypto caps PBKDF2 iterations at 100,000.
// Client-supplied auth_key_b64 is already a 256-bit high-entropy key derived via Argon2id + HKDF.
const AUTH_KEY_PBKDF2_ITERATIONS = 10_000;
const ADMIN_PW_PBKDF2_ITERATIONS = 100_000;

const COLLECTION_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const PAIR_CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

export function randomBytes(length) {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0) {
    throw Errors.storage('corrupted odd-length hex');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) {
      throw Errors.storage('corrupted hex byte');
    }
    out[i] = byte;
  }
  return out;
}

export function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  if (typeof b64 !== 'string' || b64.length === 0) {
    throw Errors.invalidInput('invalid base64 input');
  }
  let binary;
  try {
    binary = atob(b64);
  } catch {
    throw Errors.invalidInput('invalid base64 input');
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? encoder.encode(input) : input;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export function newUuidV4() {
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = bytesToHex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function newDeviceToken() {
  return `hst_${bytesToBase64Url(randomBytes(32))}`;
}

export function newShortPairCode() {
  const raw = randomBytes(8);
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    if (i === 4) out += '-';
    out += PAIR_CODE_ALPHABET[raw[i] % PAIR_CODE_ALPHABET.length];
  }
  return out;
}

export function isValidSha256Hex(hex) {
  return typeof hex === 'string' && SHA256_HEX_RE.test(hex);
}

export function isValidCollectionName(name) {
  return typeof name === 'string' && COLLECTION_NAME_RE.test(name);
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function derivePbkdf2(secretBytes, saltBytes, iterations) {
  const key = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'PBKDF2' },
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations,
      hash: 'SHA-256',
    },
    key,
    256,
  );
  return new Uint8Array(bits);
}

function parseStoredVerifier(stored, defaultIterations) {
  if (typeof stored !== 'string' || stored.length === 0) {
    throw Errors.storage('missing verifier hash');
  }
  const parts = stored.split(':');
  if (parts.length === 3 && parts[0] === 'pbkdf2_sha256') {
    const iterations = Number.parseInt(parts[1], 10);
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > 100_000) {
      throw Errors.storage('invalid verifier iterations');
    }
    return { iterations, expectedBytes: hexToBytes(parts[2]) };
  }
  return { iterations: defaultIterations, expectedBytes: hexToBytes(stored) };
}

export async function hashAuthKeyVerifier(authKeyB64) {
  let raw;
  try {
    raw = base64ToBytes(authKeyB64);
  } catch {
    throw Errors.invalidInput('invalid auth_key_b64');
  }
  if (raw.length !== 32) {
    throw Errors.invalidInput('auth_key_b64 must decode to 32 bytes');
  }
  const salt = randomBytes(16);
  const hash = await derivePbkdf2(raw, salt, AUTH_KEY_PBKDF2_ITERATIONS);
  return {
    verifierHex: `pbkdf2_sha256:${AUTH_KEY_PBKDF2_ITERATIONS}:${bytesToHex(hash)}`,
    saltHex: bytesToHex(salt),
  };
}

export async function verifyAuthKey(authKeyB64, storedVerifier, saltHex) {
  let raw;
  try {
    raw = base64ToBytes(authKeyB64);
  } catch {
    throw Errors.invalidInput('invalid auth_key_b64');
  }
  if (raw.length !== 32) {
    return false;
  }
  const salt = hexToBytes(saltHex);
  const { iterations, expectedBytes } = parseStoredVerifier(
    storedVerifier,
    AUTH_KEY_PBKDF2_ITERATIONS,
  );
  const computed = await derivePbkdf2(raw, salt, iterations);
  return constantTimeEqual(computed, expectedBytes);
}

export async function hashAdminPassword(password) {
  if (typeof password !== 'string' || password.trim().length < 8) {
    throw Errors.invalidInput('管理员密码至少需要 8 位字符');
  }
  const salt = randomBytes(16);
  const hash = await derivePbkdf2(encoder.encode(password), salt, ADMIN_PW_PBKDF2_ITERATIONS);
  return {
    hashHex: `pbkdf2_sha256:${ADMIN_PW_PBKDF2_ITERATIONS}:${bytesToHex(hash)}`,
    saltHex: bytesToHex(salt),
  };
}

export async function verifyAdminPassword(password, storedHash, saltHex) {
  if (typeof password !== 'string') {
    return false;
  }
  const salt = hexToBytes(saltHex);
  const { iterations, expectedBytes } = parseStoredVerifier(
    storedHash,
    ADMIN_PW_PBKDF2_ITERATIONS,
  );
  const computed = await derivePbkdf2(encoder.encode(password), salt, iterations);
  return constantTimeEqual(computed, expectedBytes);
}

const DUMMY_SALT = encoder.encode('0123456789abcdef');
const DUMMY_SECRET = encoder.encode('hosplayer-dummy-timing-equalizer');

export async function dummyAuthWork() {
  await derivePbkdf2(DUMMY_SECRET, DUMMY_SALT, AUTH_KEY_PBKDF2_ITERATIONS);
}

export async function dummyAdminWork() {
  await derivePbkdf2(DUMMY_SECRET, DUMMY_SALT, ADMIN_PW_PBKDF2_ITERATIONS);
}

export async function deterministicFakeSaltB64(hmacSecretBytes, username) {
  const key = await crypto.subtle.importKey(
    'raw',
    hmacSecretBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const normalized = String(username || '').trim().toLowerCase();
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(normalized)));
  return bytesToBase64(sig.subarray(0, 16));
}
