export class SyncHttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = 'SyncHttpError';
    this.status = status;
    this.code = code;
  }
}

export const Errors = {
  invalidInput: (msg) => new SyncHttpError(400, 'invalid_input', msg),
  crypto: (msg) => new SyncHttpError(400, 'crypto_error', msg),
  serialization: (msg) => new SyncHttpError(400, 'serialization_error', msg),
  unauthorized: (msg) => new SyncHttpError(401, 'unauthorized', msg),
  forbidden: (msg) => new SyncHttpError(403, 'forbidden', msg),
  notFound: (msg) => new SyncHttpError(404, 'not_found', msg),
  conflict: (msg) => new SyncHttpError(409, 'conflict', msg),
  quotaExceeded: (msg) => new SyncHttpError(413, 'quota_exceeded', msg),
  rateLimited: (msg) => new SyncHttpError(429, 'rate_limited', msg),
  notImplemented: (msg) => new SyncHttpError(501, 'not_implemented', msg),
  storage: (msg) => new SyncHttpError(500, 'storage_error', msg),
};

export function errorResponse(err, extraHeaders = {}) {
  const status = err instanceof SyncHttpError ? err.status : 500;
  const code = err instanceof SyncHttpError ? err.code : 'storage_error';
  const message =
    err instanceof SyncHttpError
      ? err.message
      : 'internal server error';

  return new Response(
    JSON.stringify({
      ok: false,
      error: { code, message },
    }),
    {
      status,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        ...extraHeaders,
      },
    },
  );
}

export function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...extraHeaders,
    },
  });
}
