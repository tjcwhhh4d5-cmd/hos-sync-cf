import { Errors, errorResponse, jsonResponse } from '../errors.js';
import { authenticateDevice } from './auth.js';

export async function handlePullChanges({ request, url, store, ctx }) {
  const authed = await authenticateDevice(request, store, ctx);
  const sinceRevRaw = url.searchParams.get('since_rev');
  const sinceRev = sinceRevRaw !== null ? Number.parseInt(sinceRevRaw, 10) : 0;
  const sinceAnchor = url.searchParams.get('since_anchor');
  const limitRaw = url.searchParams.get('limit');
  const limit = limitRaw !== null ? Number.parseInt(limitRaw, 10) : 250;

  if (sinceRevRaw !== null && Number.isNaN(sinceRev)) {
    throw Errors.invalidInput('invalid since_rev');
  }
  if (limitRaw !== null && Number.isNaN(limit)) {
    throw Errors.invalidInput('invalid limit');
  }

  const res = await store.pullChanges(authed.user_id, sinceRev, sinceAnchor, limit);
  return jsonResponse(res);
}

export async function handlePushBatch({ request, store, settings, ctx, readJson }) {
  const authed = await authenticateDevice(request, store, ctx);
  const req = await readJson(request);
  if (!req || typeof req !== 'object' || !Array.isArray(req.mutations)) {
    throw Errors.invalidInput('mutations array is required');
  }
  const quotaBytes = Number(settings.max_user_quota_mb || 0) * 1024 * 1024;
  const resp = await store.pushMutations(
    authed.user_id,
    authed.device_id,
    req.mutations,
    quotaBytes,
  );
  return jsonResponse(resp);
}

// SSE long-polling connections are disabled on Cloudflare Workers to avoid burning
// CPU/duration quotas. Clients gracefully degrade to startup pull, auto-push on edit,
// foreground periodic polling (2 min), and manual sync.
export async function handleSseEvents({ request, store, ctx }) {
  // Still verify token so revoked devices receive 401; skip last_seen write for zero D1 writes.
  await authenticateDevice(request, store, ctx, { touchLastSeen: false });
  return errorResponse(
    Errors.notImplemented('realtime SSE stream is not enabled on Cloudflare Workers; client uses polling fallback'),
    { 'Cache-Control': 'no-store' },
  );
}
