import { APP_VERSION, PROTOCOL_VERSION } from '../config.js';

export function renderIndexHtml({ mode, publicStats, users = 0, records = 0 }) {
  const modeLabel = mode === 'multi' ? 'Multi-User' : 'Single-Owner / Personal';
  const statsHtml = publicStats
    ? `<div class="stat"><div class="k">账户数量</div><div class="v">${Number(users)}</div></div>
      <div class="stat"><div class="k">密文记录数</div><div class="v">${Number(records)}</div></div>`
    : `<div class="stat"><div class="k">公开统计</div><div class="v">已隐藏（安全模式）</div></div>
      <div class="stat"><div class="k">认证限流</div><div class="v">已启用</div></div>`;

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>HosPlayer Sync Server (Cloudflare)</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", system-ui, sans-serif;
      background: radial-gradient(circle at top, #102542 0%, #090c12 62%);
      color: #f5f7fa; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      padding: 24px;
    }
    .card {
      max-width: 560px; width: 100%; padding: 32px; border-radius: 24px;
      background: rgba(255, 255, 255, 0.06); border: 1px solid rgba(255, 255, 255, 0.12);
      backdrop-filter: blur(24px); box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
    }
    .pill {
      display: inline-block; padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 600;
      background: rgba(10, 132, 255, 0.2); color: #64d2ff; border: 1px solid rgba(100, 210, 255, 0.35);
    }
    h1 { margin: 16px 0 8px; font-size: 26px; letter-spacing: -0.02em; }
    p { margin: 0 0 22px; color: rgba(245, 247, 250, 0.68); line-height: 1.55; font-size: 14px; }
    .grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; margin-bottom: 20px; }
    .stat {
      padding: 14px 16px; border-radius: 16px; background: rgba(0, 0, 0, 0.28);
      border: 1px solid rgba(255, 255, 255, 0.07);
    }
    .stat .k { font-size: 12px; color: rgba(245, 247, 250, 0.55); }
    .stat .v { margin-top: 4px; font-size: 16px; font-weight: 600; }
    .actions { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
    a.btn {
      display: inline-block; padding: 10px 16px; border-radius: 12px; text-decoration: none;
      background: #0a84ff; color: #fff; font-size: 14px; font-weight: 600;
    }
    code {
      padding: 8px 12px; border-radius: 10px; background: rgba(0, 0, 0, 0.4);
      font-size: 12px; color: #9cdcfe;
    }
  </style>
</head>
<body>
  <main class="card">
    <span class="pill">Zero-Knowledge E2EE · Protocol v${PROTOCOL_VERSION}</span>
    <h1>HosPlayer Self-Hosted Sync</h1>
    <p>跨平台端到端加密云同步服务（HarmonyOS · Android），运行在 Cloudflare Workers + D1。服务器仅存储 AES-256-GCM 密文与单调版本号，无法读取任何媒体源凭据或观影隐私。</p>
    <section class="grid">
      <div class="stat"><div class="k">运行模式</div><div class="v">${modeLabel}</div></div>
      <div class="stat"><div class="k">服务版本</div><div class="v">CF Worker / v${APP_VERSION}</div></div>
      ${statsHtml}
    </section>
    <div class="actions">
      <a class="btn" href="/admin">进入 /admin 管理后台</a>
      <code>/v1/info · /healthz</code>
    </div>
  </main>
</body>
</html>`;
}
