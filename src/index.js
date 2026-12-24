import { getPayloadLimits } from './config.js';
import { Errors, errorResponse } from './errors.js';
import {
  handleAdminChangePassword,
  handleAdminDeleteUser,
  handleAdminLogin,
  handleAdminLogout,
  handleAdminOverview,
  handleAdminPage,
  handleAdminPrune,
  handleAdminRevokeDevice,
  handleAdminStatus,
  handleAdminUpdateSettings,
} from './routes/admin.js';
import {
  handleClaimPairCode,
  handleCreatePairCode,
  handleListDevices,
  handleLogin,
  handlePrelogin,
  handleRegister,
  handleRevokeDevice,
} from './routes/auth.js';
import { handleGetBlob, handleHeadBlob, handlePutBlob } from './routes/blobs.js';
import { handlePullChanges, handlePushBatch, handleSseEvents } from './routes/sync.js';
import { handleHealthz, handleIndexDashboard, handleServerInfo } from './routes/system.js';
import { ensureInitialized } from './store.js';

function matchCorsOrigin(allowConfig, requestOrigin) {
  const allowed = String(allowConfig || '').trim();
  if (!allowed) return null;
  if (allowed === '*') return '*';
  if (!requestOrigin) return null;
  for (const candidate of allowed.split(',')) {
    const trimmed = candidate.trim();
    if (trimmed && trimmed.toLowerCase() === requestOrigin.toLowerCase()) {
      return requestOrigin;
    }
  }
  return null;
}

function applySecurityAndCorsHeaders(response, matchedOrigin) {
  const headers = new Headers(response.headers);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'no-referrer');
  if (matchedOrigin) {
    headers.set('Access-Control-Allow-Origin', matchedOrigin);
    headers.set('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, HEAD, OPTIONS');
    headers.set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    headers.set('Vary', 'Origin');
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function extractClientIp(request, trustProxy) {
  const cfIp = request.headers.get('cf-connecting-ip');
  if (cfIp && cfIp.trim()) return cfIp.trim();
  if (trustProxy) {
    const xff = request.headers.get('x-forwarded-for');
    if (xff) {
      const first = xff.split(',')[0].trim();
      if (first) return first;
    }
    const realIp = request.headers.get('x-real-ip');
    if (realIp && realIp.trim()) return realIp.trim();
  }
  return 'unknown';
}

function createJsonReader(maxBodyBytes) {
  return async (request) => {
    const lenHeader = request.headers.get('content-length');
    if (lenHeader !== null) {
      const declared = Number.parseInt(lenHeader, 10);
      if (Number.isFinite(declared) && declared > maxBodyBytes) {
        throw Errors.quotaExceeded(`request body exceeds limit of ${maxBodyBytes} bytes`);
      }
    }
    const raw = await request.arrayBuffer();
    if (raw.byteLength > maxBodyBytes) {
      throw Errors.quotaExceeded(`request body exceeds limit of ${maxBodyBytes} bytes`);
    }
    if (raw.byteLength === 0) {
      throw Errors.invalidInput('empty request body');
    }
    try {
      const text = new TextDecoder().decode(raw);
      return JSON.parse(text);
    } catch {
      throw Errors.serialization('invalid JSON body');
    }
  };
}

function matchPath(pathname, prefix) {
  if (!pathname.startsWith(prefix)) return null;
  const rest = pathname.slice(prefix.length);
  if (!rest || rest.includes('/')) return null;
  try {
    return decodeURIComponent(rest);
  } catch {
    throw Errors.invalidInput('invalid path encoding');
  }
}

async function dispatch(routeCtx) {
  const { request, url } = routeCtx;
  const { method } = request;
  const { pathname } = url;

  // System
  if (method === 'GET' && pathname === '/') return handleIndexDashboard(routeCtx);
  if (method === 'GET' && pathname === '/healthz') return handleHealthz(routeCtx);
  if (method === 'GET' && pathname === '/v1/info') return handleServerInfo(routeCtx);

  // Admin console & protected management API (unauthenticated first-use setup is disabled)
  if (method === 'GET' && pathname === '/admin') return handleAdminPage();
  if (method === 'GET' && pathname === '/admin/api/status') return handleAdminStatus(routeCtx);
  if (method === 'POST' && pathname === '/admin/api/login') return handleAdminLogin(routeCtx);
  if (method === 'POST' && pathname === '/admin/api/logout') return handleAdminLogout(routeCtx);
  if (method === 'GET' && pathname === '/admin/api/overview') return handleAdminOverview(routeCtx);
  if (method === 'PUT' && pathname === '/admin/api/settings') return handleAdminUpdateSettings(routeCtx);
  if (method === 'POST' && pathname === '/admin/api/password') return handleAdminChangePassword(routeCtx);
  if (method === 'POST' && pathname === '/admin/api/maintenance/prune') return handleAdminPrune(routeCtx);

  if (method === 'DELETE' && pathname.startsWith('/admin/api/users/')) {
    const id = matchPath(pathname, '/admin/api/users/');
    if (id) return handleAdminDeleteUser({ ...routeCtx, params: { id } });
  }
  if (method === 'DELETE' && pathname.startsWith('/admin/api/devices/')) {
    const id = matchPath(pathname, '/admin/api/devices/');
    if (id) return handleAdminRevokeDevice({ ...routeCtx, params: { id } });
  }

  // Auth & devices
  if (method === 'POST' && pathname === '/v1/auth/register') return handleRegister(routeCtx);
  if (method === 'GET' && pathname === '/v1/auth/prelogin') return handlePrelogin(routeCtx);
  if (method === 'POST' && pathname === '/v1/auth/login') return handleLogin(routeCtx);
  if (method === 'POST' && pathname === '/v1/auth/pair/create') return handleCreatePairCode(routeCtx);
  if (method === 'POST' && pathname === '/v1/auth/pair/claim') return handleClaimPairCode(routeCtx);
  if (method === 'GET' && pathname === '/v1/devices') return handleListDevices(routeCtx);

  if (method === 'DELETE' && pathname.startsWith('/v1/devices/')) {
    const id = matchPath(pathname, '/v1/devices/');
    if (id) return handleRevokeDevice({ ...routeCtx, params: { id } });
  }

  // Delta sync & realtime wakeup fallback
  if (method === 'GET' && pathname === '/v1/sync/changes') return handlePullChanges(routeCtx);
  if (method === 'POST' && pathname === '/v1/sync/push') return handlePushBatch(routeCtx);
  if (method === 'GET' && pathname === '/v1/sync/events') return handleSseEvents(routeCtx);

  // Optional encrypted content-addressed blobs (requires R2 binding BLOBS)
  if (pathname.startsWith('/v1/blobs/')) {
    const sha256 = matchPath(pathname, '/v1/blobs/');
    if (sha256) {
      if (method === 'PUT') return handlePutBlob({ ...routeCtx, params: { sha256 } });
      if (method === 'HEAD') return handleHeadBlob({ ...routeCtx, params: { sha256 } });
      if (method === 'GET') return handleGetBlob({ ...routeCtx, params: { sha256 } });
    }
  }

  throw Errors.notFound('not found');
}

export default {
  async fetch(request, env, ctx) {
    let matchedOrigin = null;
    try {
      const store = await ensureInitialized(env);
      const settings = await store.getRuntimeSettings();
      const requestOrigin = request.headers.get('origin');
      matchedOrigin = matchCorsOrigin(settings.cors_allowed_origin, requestOrigin);

      if (request.method === 'OPTIONS' && matchedOrigin) {
        return applySecurityAndCorsHeaders(new Response(null, { status: 204 }), matchedOrigin);
      }

      const { maxPayloadBytes } = getPayloadLimits(env, settings.mode);
      const maxJsonBytes = maxPayloadBytes + 64 * 1024;
      const url = new URL(request.url);
      const clientIp = extractClientIp(request, settings.trust_proxy);
      const response = await dispatch({
        request,
        url,
        env,
        ctx,
        store,
        settings,
        clientIp,
        readJson: createJsonReader(maxJsonBytes),
      });
      return applySecurityAndCorsHeaders(response, matchedOrigin);
    } catch (err) {
      return applySecurityAndCorsHeaders(errorResponse(err), matchedOrigin);
    }
  },

  async scheduled(_event, env, ctx) {
    const task = (async () => {
      const store = await ensureInitialized(env);
      const settings = await store.getRuntimeSettings();
      await store.pruneMaintenance(settings.tombstone_retention_days, env?.BLOBS || null);
    })();
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(task);
    } else {
      await task;
    }
  },
};
