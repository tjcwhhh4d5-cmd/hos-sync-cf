import { getPayloadLimits } from '../config.js';
import { isValidSha256Hex, sha256Hex } from '../crypto.js';
import { Errors, jsonResponse } from '../errors.js';
import { authenticateDevice } from './auth.js';

function blobKey(sha256) {
  return `blobs/${sha256}`;
}

function ensureR2Bucket(env) {
  if (!env?.BLOBS) {
    throw Errors.notImplemented(
      'blob storage is disabled because optional R2 binding BLOBS is not configured',
    );
  }
  return env.BLOBS;
}

export async function handlePutBlob({ request, env, store, settings, ctx, params }) {
  const authed = await authenticateDevice(request, store, ctx);
  const bucket = ensureR2Bucket(env);
  const lower = String(params.sha256 || '').toLowerCase();
  if (!isValidSha256Hex(lower)) {
    throw Errors.invalidInput('blob ID must be a 64-char hex SHA-256');
  }

  const { maxBlobBytes } = getPayloadLimits(env, settings.mode);
  const quotaBytes = Number(settings.max_user_quota_mb || 0) * 1024 * 1024;
  const contentLengthHeader = request.headers.get('content-length');
  const declaredLen =
    contentLengthHeader !== null ? Number.parseInt(contentLengthHeader, 10) : null;

  if (declaredLen !== null && Number.isFinite(declaredLen) && declaredLen > maxBlobBytes) {
    throw Errors.quotaExceeded(`blob exceeds limit of ${maxBlobBytes} bytes`);
  }

  const alreadyOwned = await store.hasUserBlob(authed.user_id, lower);
  if (!alreadyOwned && quotaBytes > 0) {
    const used = await store.getUserQuotaUsage(authed.user_id);
    if (
      used >= quotaBytes ||
      (declaredLen !== null && Number.isFinite(declaredLen) && used + declaredLen > quotaBytes)
    ) {
      throw Errors.quotaExceeded(
        `附件上传超出单用户存储配额上限（${Math.floor(quotaBytes / (1024 * 1024))} MB）`,
      );
    }
  }

  const rawBuf = new Uint8Array(await request.arrayBuffer());
  if (rawBuf.byteLength > maxBlobBytes) {
    throw Errors.quotaExceeded(`blob exceeds limit of ${maxBlobBytes} bytes`);
  }
  const actualSha = await sha256Hex(rawBuf);
  if (actualSha !== lower) {
    throw Errors.invalidInput('uploaded blob SHA-256 mismatch');
  }

  const existingObj = await bucket.head(blobKey(lower));
  const alreadyExisted = Boolean(existingObj);
  if (!alreadyExisted) {
    await bucket.put(blobKey(lower), rawBuf, {
      httpMetadata: { contentType: 'application/octet-stream' },
    });
  }

  if (!alreadyOwned) {
    try {
      await store.registerUserBlob(authed.user_id, lower, rawBuf.byteLength, quotaBytes);
    } catch (err) {
      if (!alreadyExisted && !(await store.isBlobReferenced(lower).catch(() => true))) {
        await bucket.delete(blobKey(lower)).catch(() => {});
      }
      throw err;
    }
  }

  return jsonResponse({
    sha256: lower,
    size_bytes: rawBuf.byteLength,
    already_existed: alreadyExisted,
  });
}

export async function handleHeadBlob({ request, env, store, ctx, params }) {
  const authed = await authenticateDevice(request, store, ctx);
  const bucket = ensureR2Bucket(env);
  const lower = String(params.sha256 || '').toLowerCase();
  if (!isValidSha256Hex(lower)) {
    return new Response(null, { status: 404 });
  }
  const owned = await store.hasUserBlob(authed.user_id, lower);
  if (!owned) return new Response(null, { status: 404 });
  const head = await bucket.head(blobKey(lower));
  return new Response(null, { status: head ? 200 : 404 });
}

export async function handleGetBlob({ request, env, store, ctx, params }) {
  const authed = await authenticateDevice(request, store, ctx);
  const bucket = ensureR2Bucket(env);
  const lower = String(params.sha256 || '').toLowerCase();
  if (!isValidSha256Hex(lower) || !(await store.hasUserBlob(authed.user_id, lower))) {
    throw Errors.notFound('blob not found');
  }
  const obj = await bucket.get(blobKey(lower));
  if (!obj) {
    throw Errors.notFound('blob not found');
  }
  return new Response(obj.body, {
    status: 200,
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(obj.size),
      'Cache-Control': 'private, immutable, max-age=31536000',
    },
  });
}
