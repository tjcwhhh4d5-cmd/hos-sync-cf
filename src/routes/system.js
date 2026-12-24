import { APP_VERSION, PROTOCOL_VERSION, getPayloadLimits } from '../config.js';
import { jsonResponse } from '../errors.js';
import { renderIndexHtml } from '../pages/index-html.js';

export async function handleHealthz({ store, settings }) {
  if (settings.public_stats) {
    const [users, records] = await Promise.all([store.userCount(), store.recordCount()]);
    return jsonResponse({
      ok: true,
      users,
      encrypted_records: records,
    });
  }
  return jsonResponse({ ok: true });
}

export async function handleServerInfo({ env, store, settings }) {
  const userCount = await store.userCount();
  const registrationOpen =
    settings.mode === 'single' ? userCount === 0 : Boolean(settings.allow_register);
  const { maxPayloadBytes } = getPayloadLimits(env, settings.mode);

  return jsonResponse({
    service: 'hosplayer-sync-server',
    version: APP_VERSION,
    protocol_version: PROTOCOL_VERSION,
    mode: settings.mode,
    initialized: userCount > 0,
    registration_open: registrationOpen,
    max_payload_bytes: maxPayloadBytes,
  });
}

export async function handleIndexDashboard({ store, settings }) {
  let users = 0;
  let records = 0;
  if (settings.public_stats) {
    [users, records] = await Promise.all([store.userCount(), store.recordCount()]);
  }
  const html = renderIndexHtml({
    mode: settings.mode,
    publicStats: settings.public_stats,
    users,
    records,
  });
  return new Response(html, {
    status: 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8' },
  });
}
