import {
  deterministicFakeSaltB64,
  dummyAuthWork,
  hashAuthKeyVerifier,
  sha256Hex,
  verifyAuthKey,
} from '../crypto.js';
import { Errors, jsonResponse } from '../errors.js';

export async function authenticateDevice(request, store, ctx, { touchLastSeen = true } = {}) {
  const authHeader = request.headers.get('authorization') || '';
  let token = '';
  if (authHeader.startsWith('Bearer ') || authHeader.startsWith('bearer ')) {
    token = authHeader.slice(7).trim();
  } else if (authHeader.length > 0) {
    throw Errors.unauthorized('malformed Bearer token');
  } else {
    throw Errors.unauthorized('missing Authorization: Bearer <device_token> header');
  }
  if (!token) {
    throw Errors.unauthorized('malformed Bearer token');
  }

  const tokenHash = await sha256Hex(token);
  const authed = await store.authenticateDeviceToken(tokenHash);
  if (touchLastSeen) {
    const p = store
      .touchDeviceLastSeenIfStale(authed.device_id, authed.last_seen_at)
      .catch(() => {});
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(p);
    } else {
      await p;
    }
  }
  return authed;
}

export async function handleRegister({ request, store, settings, clientIp, readJson }) {
  await store.checkRateLimit(`auth:${clientIp}`, settings.auth_rate_limit_per_min);

  if (settings.mode === 'multi' && !settings.allow_register) {
    throw Errors.forbidden('public registration is disabled on this server');
  }

  const req = await readJson(request);
  if (!req || typeof req !== 'object') {
    throw Errors.invalidInput('invalid request body');
  }
  if (typeof req.username !== 'string' || typeof req.auth_key_b64 !== 'string' || typeof req.kdf_salt_b64 !== 'string') {
    throw Errors.invalidInput('username, auth_key_b64, and kdf_salt_b64 are required');
  }

  const { verifierHex, saltHex } = await hashAuthKeyVerifier(req.auth_key_b64);
  const session = await store.createUserAndDevice({
    username: req.username,
    verifierHex,
    verifierSaltHex: saltHex,
    kdfSaltB64: req.kdf_salt_b64,
    deviceName: req.device_name,
    platform: req.platform,
    singleUserOnly: settings.mode === 'single',
  });
  return jsonResponse(session);
}

export async function handlePrelogin({ url, store, settings, clientIp }) {
  await store.checkRateLimit(`auth:${clientIp}`, settings.auth_rate_limit_per_min);

  const username = url.searchParams.get('username');
  if (username === null) {
    throw Errors.invalidInput('missing username query parameter');
  }
  const found = await store.findPrelogin(username);
  if (found) {
    return jsonResponse(found);
  }
  const secret = await store.getPreloginSecret();
  const fakeSalt = await deterministicFakeSaltB64(secret, username);
  return jsonResponse({
    username: username.trim(),
    kdf_salt_b64: fakeSalt,
  });
}

export async function handleLogin({ request, store, settings, clientIp, readJson }) {
  await store.checkRateLimit(`auth:${clientIp}`, settings.auth_rate_limit_per_min);

  const req = await readJson(request);
  if (!req || typeof req !== 'object' || typeof req.username !== 'string' || typeof req.auth_key_b64 !== 'string') {
    throw Errors.invalidInput('username and auth_key_b64 are required');
  }

  const user = await store.findUserForLogin(req.username);
  if (!user) {
    await dummyAuthWork();
    throw Errors.unauthorized('invalid username or passphrase');
  }

  const ok = await verifyAuthKey(req.auth_key_b64, user.auth_verifier_hex, user.verifier_salt_hex);
  if (!ok) {
    throw Errors.unauthorized('invalid username or passphrase');
  }

  const session = await store.registerDeviceForUser(
    user,
    req.device_name,
    req.platform,
    settings.max_devices_per_user,
  );
  return jsonResponse(session);
}

export async function handleCreatePairCode({ request, store, ctx, readJson }) {
  const authed = await authenticateDevice(request, store, ctx);
  const req = await readJson(request);
  const created = await store.createPairingCode(
    authed.user_id,
    req?.wrapped_key_b64,
    req?.ttl_seconds ?? 300,
  );
  return jsonResponse(created);
}

export async function handleClaimPairCode({ request, store, settings, clientIp, readJson }) {
  await store.checkRateLimit(`auth:${clientIp}`, settings.auth_rate_limit_per_min);

  const req = await readJson(request);
  if (!req || typeof req !== 'object' || typeof req.pair_code !== 'string') {
    throw Errors.invalidInput('pair_code is required');
  }
  const claimed = await store.claimPairingCode(
    req.pair_code,
    req.device_name,
    req.platform,
    settings.max_devices_per_user,
  );
  return jsonResponse(claimed);
}

export async function handleListDevices({ request, store, ctx }) {
  const authed = await authenticateDevice(request, store, ctx);
  const devices = await store.listDevices(authed.user_id, authed.device_id);
  return jsonResponse(devices);
}

export async function handleRevokeDevice({ request, store, ctx, params }) {
  const authed = await authenticateDevice(request, store, ctx);
  await store.revokeDevice(authed.user_id, params.id);
  return new Response(null, { status: 204 });
}
