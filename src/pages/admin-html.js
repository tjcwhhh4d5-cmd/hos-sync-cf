export const ADMIN_CONSOLE_HTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>HosPlayer Sync · 管理后台</title>
  <style>
    :root { color-scheme: dark; --bg: #080c14; --card: rgba(255,255,255,0.06); --border: rgba(255,255,255,0.12); --text: #f5f7fa; --muted: rgba(245,247,250,0.62); --accent: #0a84ff; --danger: #ff453a; --ok: #30d158; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", system-ui, sans-serif; background: radial-gradient(circle at top, #122645 0%, var(--bg) 58%); color: var(--text); min-height: 100vh; padding: 24px 16px 48px; }
    .wrap { max-width: 920px; margin: 0 auto; }
    .topbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 20px; flex-wrap: wrap; }
    .brand { display: flex; align-items: center; gap: 10px; }
    .badge { padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: rgba(10,132,255,0.18); color: #64d2ff; border: 1px solid rgba(100,210,255,0.32); }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 20px; padding: 22px; backdrop-filter: blur(22px); margin-bottom: 16px; }
    h1 { margin: 0; font-size: 22px; letter-spacing: -0.02em; }
    h2 { margin: 0 0 14px; font-size: 16px; font-weight: 600; }
    p.sub { margin: 6px 0 0; font-size: 13px; color: var(--muted); line-height: 1.5; }
    .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 16px; }
    .stat { background: rgba(0,0,0,0.3); border: 1px solid rgba(255,255,255,0.08); border-radius: 14px; padding: 14px 16px; }
    .stat .k { font-size: 12px; color: var(--muted); }
    .stat .v { font-size: 22px; font-weight: 700; margin-top: 4px; }
    .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }
    label.field { display: flex; flex-direction: column; gap: 6px; font-size: 13px; color: var(--muted); }
    input[type=text], input[type=password], input[type=number], select {
      width: 100%; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border);
      background: rgba(0,0,0,0.35); color: var(--text); font-size: 14px; outline: none;
    }
    input:focus, select:focus { border-color: var(--accent); }
    .toggle { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 11px 14px; border-radius: 12px; background: rgba(0,0,0,0.24); border: 1px solid rgba(255,255,255,0.07); }
    .toggle span { font-size: 14px; color: var(--text); }
    .toggle small { display: block; font-size: 12px; color: var(--muted); margin-top: 2px; }
    .btn { border: 0; border-radius: 10px; padding: 10px 16px; font-size: 14px; font-weight: 600; cursor: pointer; background: var(--accent); color: #fff; }
    .btn.secondary { background: rgba(255,255,255,0.1); color: var(--text); }
    .btn.danger { background: rgba(255,69,58,0.18); color: #ff6961; border: 1px solid rgba(255,69,58,0.35); }
    .btn.sm { padding: 6px 11px; font-size: 12px; border-radius: 8px; }
    .btn:disabled { opacity: 0.5; cursor: not-allowed; }
    .row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .msg { padding: 10px 14px; border-radius: 12px; font-size: 13px; margin-bottom: 14px; display: none; }
    .msg.ok { display: block; background: rgba(48,209,88,0.14); color: #5ce67e; border: 1px solid rgba(48,209,88,0.3); }
    .msg.err { display: block; background: rgba(255,69,58,0.15); color: #ff7b74; border: 1px solid rgba(255,69,58,0.35); }
    .user-box { border: 1px solid rgba(255,255,255,0.09); border-radius: 14px; padding: 14px; margin-bottom: 10px; background: rgba(0,0,0,0.24); }
    .dev-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 8px 10px; border-radius: 10px; background: rgba(255,255,255,0.04); margin-top: 8px; font-size: 13px; }
    .auth-wrap { max-width: 440px; margin: 48px auto; }
    .hidden { display: none !important; }
    code.inline { padding: 2px 6px; border-radius: 6px; background: rgba(0,0,0,0.38); color: #9cdcfe; font-size: 12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div id="toast" class="msg"></div>

    <!-- Unconfigured View -->
    <div id="view-unconfigured" class="card auth-wrap hidden">
      <span class="badge">HosPlayer Sync Admin · Cloudflare</span>
      <h1 style="margin-top:14px;">尚未配置管理员密码</h1>
      <p class="sub">为防止未授权初始化，请先在 Cloudflare Worker 设置中添加 Secret <code class="inline">HOS_ADMIN_PASSWORD</code>（至少 8 位随机密码），然后刷新本页面。</p>
      <p class="sub">本地开发请复制 <code class="inline">.dev.vars.example</code> 为 <code class="inline">.dev.vars</code> 并填写该变量。</p>
    </div>

    <!-- Login View -->
    <div id="view-login" class="card auth-wrap hidden">
      <span class="badge">HosPlayer Sync Admin · Cloudflare</span>
      <h1 style="margin-top:14px;">管理员登录</h1>
      <p class="sub">使用 HttpOnly + SameSite=Strict 安全会话，认证接口受 IP 限流与 PBKDF2-SHA256 校验保护。</p>
      <div style="display:flex;flex-direction:column;gap:12px;margin-top:18px;">
        <label class="field">管理员密码<input id="login-pw" type="password" placeholder="输入管理员密码" onkeydown="if(event.key==='Enter')doLogin()" /></label>
        <button class="btn" onclick="doLogin()">登录管理后台</button>
      </div>
    </div>

    <!-- Dashboard View -->
    <div id="view-dash" class="hidden">
      <div class="topbar">
        <div class="brand">
          <h1>HosPlayer Sync 管理后台</h1>
          <span class="badge" id="ver-badge">v0.1.0</span>
        </div>
        <div class="row">
          <button class="btn secondary sm" onclick="loadOverview()">刷新状态</button>
          <button class="btn secondary sm" onclick="doPrune()">立即清理过期数据</button>
          <button class="btn danger sm" onclick="doLogout()">退出登录</button>
        </div>
      </div>

      <div class="stats">
        <div class="stat"><div class="k">账户数量</div><div class="v" id="st-users">-</div></div>
        <div class="stat"><div class="k">已绑定设备</div><div class="v" id="st-devices">-</div></div>
        <div class="stat"><div class="k">密文记录数</div><div class="v" id="st-records">-</div></div>
        <div class="stat"><div class="k">总存储占用</div><div class="v" id="st-storage">-</div></div>
      </div>

      <div class="card">
        <h2>安全与运行策略配置（实时生效，无需重新部署）</h2>
        <div class="grid2" style="margin-bottom:14px;">
          <label class="field">运行模式
            <select id="cfg-mode">
              <option value="single">single · 单人 / 家庭（首账号后自动锁死注册）</option>
              <option value="multi">multi · 多用户模式</option>
            </select>
          </label>
          <label class="field">认证限流（次 / 分钟 / IP，0 为关闭）
            <input id="cfg-ratelimit" type="number" min="0" max="600" />
          </label>
          <label class="field">单用户存储配额（MB，0 为不限）
            <input id="cfg-quota" type="number" min="0" max="102400" />
          </label>
          <label class="field">单账号最大设备数（0 为不限，超限自动淘汰最旧设备）
            <input id="cfg-max-devices" type="number" min="0" max="100" />
          </label>
          <label class="field">软删除墓碑保留天数（7~3650 天）
            <input id="cfg-tombstone" type="number" min="7" max="3650" />
          </label>
          <label class="field" style="grid-column: 1 / -1;">CORS 允许来源（留空禁止网页跨域；原生 App 不受影响）
            <input id="cfg-cors" type="text" placeholder="留空最安全，或填 https://your-domain.com" />
          </label>
        </div>
        <div style="display:flex;flex-direction:column;gap:10px;margin-bottom:16px;">
          <div class="toggle">
            <div><span>允许公开注册（仅 multi 模式生效）</span><small>关闭后仅管理员放开时才允许新账号注册</small></div>
            <input id="cfg-register" type="checkbox" style="width:18px;height:18px;" />
          </div>
          <div class="toggle">
            <div><span>首页与 /healthz 公开统计数量</span><small>公网部署建议关闭，避免暴露账户数和记录数</small></div>
            <input id="cfg-public-stats" type="checkbox" style="width:18px;height:18px;" />
          </div>
          <div class="toggle">
            <div><span>信任反向代理 IP 头（X-Forwarded-For / X-Real-IP）</span><small>Cloudflare 默认使用 CF-Connecting-IP；仅在前置额外代理时开启</small></div>
            <input id="cfg-trust-proxy" type="checkbox" style="width:18px;height:18px;" />
          </div>
        </div>
        <button class="btn" onclick="saveSettings()">保存配置并立即生效</button>
      </div>

      <div class="card">
        <h2>账户与已绑定设备（零知识：仅显示元信息）</h2>
        <div id="users-list"></div>
      </div>

      <div class="card">
        <h2>修改管理员密码</h2>
        <div class="grid2" style="margin-bottom:14px;">
          <label class="field">当前密码<input id="pw-cur" type="password" /></label>
          <label class="field">新密码（至少 8 位）<input id="pw-new" type="password" /></label>
        </div>
        <button class="btn secondary" onclick="doChangePassword()">更新管理员密码</button>
      </div>
    </div>
  </div>

<script>
const $ = id => document.getElementById(id);
function showMsg(text, ok=true) {
  const el = $('toast');
  el.textContent = text;
  el.className = 'msg ' + (ok ? 'ok' : 'err');
  clearTimeout(window._t);
  window._t = setTimeout(() => { el.className = 'msg'; }, 4500);
}
function fmtBytes(b) {
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  return (b / 1048576).toFixed(2) + ' MB';
}
function fmtTime(ms) {
  if (!ms) return '-';
  return new Date(ms).toLocaleString();
}
async function api(path, opts={}) {
  const res = await fetch(path, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch {}
  if (!res.ok) throw new Error(data?.error?.message || ('HTTP ' + res.status));
  return data;
}
function showView(name) {
  ['unconfigured','login','dash'].forEach(v => $('view-' + v).classList.toggle('hidden', v !== name));
}
async function boot() {
  try {
    const s = await api('/admin/api/status');
    $('ver-badge').textContent = 'v' + (s.version || '0.1.0');
    if (!s.configured) showView('unconfigured');
    else if (!s.authenticated) showView('login');
    else { showView('dash'); await loadOverview(); }
  } catch (e) { showMsg('加载失败: ' + e.message, false); }
}
async function doLogin() {
  try {
    await api('/admin/api/login', { method: 'POST', body: JSON.stringify({ password: $('login-pw').value }) });
    $('login-pw').value = '';
    showView('dash');
    await loadOverview();
  } catch (e) { showMsg(e.message, false); }
}
async function doLogout() {
  await api('/admin/api/logout', { method: 'POST' }).catch(() => {});
  showView('login');
  showMsg('已安全退出登录');
}
async function loadOverview() {
  try {
    const d = await api('/admin/api/overview');
    $('st-users').textContent = d.stats.user_count;
    $('st-devices').textContent = d.stats.device_count;
    $('st-records').textContent = d.stats.record_count;
    $('st-storage').textContent = fmtBytes(d.stats.total_storage_bytes);
    const c = d.settings;
    $('cfg-mode').value = c.mode;
    $('cfg-ratelimit').value = c.auth_rate_limit_per_min;
    $('cfg-quota').value = c.max_user_quota_mb;
    $('cfg-max-devices').value = c.max_devices_per_user ?? 10;
    $('cfg-tombstone').value = c.tombstone_retention_days;
    $('cfg-cors').value = c.cors_allowed_origin || '';
    $('cfg-register').checked = !!c.allow_register;
    $('cfg-public-stats').checked = !!c.public_stats;
    $('cfg-trust-proxy').checked = !!c.trust_proxy;
    renderUsers(d.users || []);
  } catch (e) {
    if (e.message.includes('401') || e.message.includes('登录')) showView('login');
    showMsg(e.message, false);
  }
}
function renderUsers(users) {
  const el = $('users-list');
  if (!users.length) {
    el.innerHTML = '<p class="sub">暂无注册账户，可在 HosPlayer App 中连接此服务完成初始化。</p>';
    return;
  }
  el.innerHTML = users.map(u => {
    const devs = (u.devices || []).map(dev => \`
      <div class="dev-row">
        <div><strong>\${esc(dev.device_name)}</strong> <span class="badge" style="margin-left:6px;">\${esc(dev.platform)}</span>
        <div style="font-size:11px;color:var(--muted);margin-top:2px;">最近活跃：\${fmtTime(dev.last_seen_at)}</div></div>
        <button class="btn danger sm" onclick="revokeDevice('\${esc(dev.device_id)}','\${esc(dev.device_name)}')">踢出</button>
      </div>\`).join('');
    return \`
      <div class="user-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
          <div>
            <strong>\${esc(u.username)}</strong>
            <span style="color:var(--muted);font-size:12px;margin-left:8px;">版本 r\${u.current_rev} · \${u.record_count} 条密文 · \${fmtBytes(u.storage_bytes)}</span>
          </div>
          <button class="btn danger sm" onclick="deleteUser('\${esc(u.user_id)}','\${esc(u.username)}')">删除账户</button>
        </div>
        \${devs || '<p class="sub">无已绑定设备</p>'}
      </div>\`;
  }).join('');
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}
async function saveSettings() {
  const payload = {
    mode: $('cfg-mode').value,
    allow_register: $('cfg-register').checked,
    public_stats: $('cfg-public-stats').checked,
    trust_proxy: $('cfg-trust-proxy').checked,
    cors_allowed_origin: $('cfg-cors').value.trim(),
    auth_rate_limit_per_min: parseInt($('cfg-ratelimit').value || '15', 10),
    max_user_quota_mb: parseInt($('cfg-quota').value || '64', 10),
    max_devices_per_user: parseInt($('cfg-max-devices').value || '10', 10),
    tombstone_retention_days: parseInt($('cfg-tombstone').value || '90', 10),
  };
  try {
    await api('/admin/api/settings', { method: 'PUT', body: JSON.stringify(payload) });
    showMsg('配置已保存并实时生效');
    await loadOverview();
  } catch (e) { showMsg(e.message, false); }
}
async function revokeDevice(id, name) {
  if (!confirm('确定踢出设备「' + name + '」？')) return;
  try {
    await api('/admin/api/devices/' + encodeURIComponent(id), { method: 'DELETE' });
    showMsg('已踢出设备 ' + name);
    await loadOverview();
  } catch (e) { showMsg(e.message, false); }
}
async function deleteUser(id, name) {
  if (!confirm('危险操作：确定彻底删除账户「' + name + '」及其所有云端密文数据？')) return;
  try {
    await api('/admin/api/users/' + encodeURIComponent(id), { method: 'DELETE' });
    showMsg('已删除账户 ' + name);
    await loadOverview();
  } catch (e) { showMsg(e.message, false); }
}
async function doPrune() {
  try {
    const r = await api('/admin/api/maintenance/prune', { method: 'POST' });
    showMsg('清理完成：过期配对码 ' + r.expired_pair_codes + ' 条，陈旧墓碑 ' + r.pruned_tombstones + ' 条' + (r.orphan_blobs_removed ? '，孤立附件 ' + r.orphan_blobs_removed + ' 个' : ''));
    await loadOverview();
  } catch (e) { showMsg(e.message, false); }
}
async function doChangePassword() {
  try {
    await api('/admin/api/password', {
      method: 'POST',
      body: JSON.stringify({ current_password: $('pw-cur').value, new_password: $('pw-new').value }),
    });
    $('pw-cur').value = $('pw-new').value = '';
    showMsg('管理员密码已更新，其他管理员会话已失效');
  } catch (e) { showMsg(e.message, false); }
}
boot();
</script>
</body>
</html>
`;
