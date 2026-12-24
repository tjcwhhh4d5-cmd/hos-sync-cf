import {
  ADMIN_SESSION_COOKIE,
  ADMIN_SESSION_TTL_MS,
  APP_VERSION,
  normalizeRuntimeSettings,
} from '../config.js';
import { dummyAdminWork, hashAdminPassword, verifyAdminPassword } from '../crypto.js';
import { Errors, jsonResponse } from '../errors.js';
import { ADMIN_CONSOLE_HTML } from '../pages/admin-html.js';

function extractCookie(request, name) {
  const raw = request.headers.get('cookie') || '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) {
      const v = part.slice(idx + 1).trim();
      return v || null;
    }
  }
  return null;
}

function isHttpsRequest(request) {
  const protoHeader = request.headers.get('x-forwarded-proto');
  if (protoHeader) {
    return protoHeader.split(',')[0].trim().toLowerCase() === 'https';
  }
  try {
    return new URL(request.url).protocol === 'https:';
  } catch {
    return true;
  }
}

function buildSessionCookie(token, maxAgeSecs, secure) {
  const secureAttr = secure ? '; Secure' : '';
  return `${ADMIN_SESSION_COOKIE}=${token}; Path=/admin; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSecs}${secureAttr}`;
}

async function requireAdminSession(request, store) {
  const token = extractCookie(request, ADMIN_SESSION_COOKIE);
  if (!token) {
    throw Errors.unauthorized('需要管理员登录会话');
  }
  const ok = await store.validateAdminSession(token);
  if (!ok) {
    throw Errors.unauthorized('管理员会话已失效，请重新登录');
  }
  return token;
}

export function handleAdminPage() {
  return new Response(ADMIN_CONSOLE_HTML, {
    status: 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8' },
  });
}

export async function handleAdminStatus({ request, store }) {
  const configured = await store.isAdminConfigured();
  const token = extractCookie(request, ADMIN_SESSION_COOKIE);
  const authenticated = token ? await store.validateAdminSession(token) : false;
  return jsonResponse({
    configured,
    authenticated,
    version: APP_VERSION,
  });
}

export async function handleAdminLogin({ request, store, settings, clientIp, readJson }) {
  await store.checkRateLimit(`admin:${clientIp}`, settings.auth_rate_limit_per_min);

  const req = await readJson(request);
  if (!req || typeof req.password !== 'string') {
    throw Errors.invalidInput('password is required');
  }

  const record = await store.getAdminPasswordRecord();
  if (!record) {
    await dummyAdminWork();
    throw Errors.forbidden('尚未初始化管理员密码');
  }

  const valid = await verifyAdminPassword(req.password, record.hashHex, record.saltHex);
  if (!valid) {
    throw Errors.unauthorized('管理员密码错误');
  }

  const sessionToken = await store.createAdminSession();
  const maxAge = Math.floor(ADMIN_SESSION_TTL_MS / 1000);
  return jsonResponse(
    { ok: true },
    200,
    { 'Set-Cookie': buildSessionCookie(sessionToken, maxAge, isHttpsRequest(request)) },
  );
}

export async function handleAdminLogout({ request, store }) {
  const token = await requireAdminSession(request, store);
  await store.deleteAdminSession(token);
  return jsonResponse(
    { ok: true },
    200,
    { 'Set-Cookie': buildSessionCookie('', 0, isHttpsRequest(request)) },
  );
}

export async function handleAdminOverview({ request, store, settings }) {
  await requireAdminSession(request, store);
  const [stats, users] = await Promise.all([store.adminOverviewStats(), store.adminListUsers()]);
  return jsonResponse({
    stats,
    settings,
    users,
    version: APP_VERSION,
  });
}

export async function handleAdminUpdateSettings({ request, store, settings, readJson }) {
  await requireAdminSession(request, store);
  const incoming = await readJson(request);
  if (!incoming || typeof incoming !== 'object') {
    throw Errors.invalidInput('invalid settings payload');
  }
  const normalized = normalizeRuntimeSettings(incoming, settings);
  const saved = await store.saveRuntimeSettings(normalized);
  return jsonResponse(saved);
}

export async function handleAdminChangePassword({ request, store, readJson }) {
  const sessionToken = await requireAdminSession(request, store);
  const req = await readJson(request);
  if (!req || typeof req.current_password !== 'string' || typeof req.new_password !== 'string') {
    throw Errors.invalidInput('current_password and new_password are required');
  }

  const record = await store.getAdminPasswordRecord();
  if (!record) {
    throw Errors.forbidden('尚未初始化管理员密码');
  }

  const valid = await verifyAdminPassword(req.current_password, record.hashHex, record.saltHex);
  if (!valid) {
    throw Errors.unauthorized('当前管理员密码错误');
  }

  const { hashHex, saltHex } = await hashAdminPassword(req.new_password);
  await store.saveAdminPasswordHash(hashHex, saltHex, false);
  await store.revokeOtherAdminSessions(sessionToken);
  return jsonResponse({ ok: true });
}

export async function handleAdminPrune({ request, env, store, settings }) {
  await requireAdminSession(request, store);
  const stats = await store.pruneMaintenance(settings.tombstone_retention_days, env?.BLOBS || null);
  return jsonResponse({
    ok: true,
    ...stats,
  });
}

export async function handleAdminDeleteUser({ request, env, store, params }) {
  await requireAdminSession(request, store);
  const candidateBlobs = await store.adminDeleteUser(params.id);
  if (env?.BLOBS && candidateBlobs.length > 0) {
    for (const sha of candidateBlobs) {
      if (!(await store.isBlobReferenced(sha).catch(() => true))) {
        await env.BLOBS.delete(`blobs/${sha}`).catch(() => {});
      }
    }
  }
  return new Response(null, { status: 204 });
}

export async function handleAdminRevokeDevice({ request, store, params }) {
  await requireAdminSession(request, store);
  await store.adminRevokeAnyDevice(params.id);
  return new Response(null, { status: 204 });
}
