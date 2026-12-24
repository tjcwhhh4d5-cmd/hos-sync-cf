# HosPlayer 自托管云同步

零知识端到端加密（E2EE）的 **Android + HarmonyOS** 自托管同步服务，选一种方式部署即可：

| 方式 | 适合谁 | 特点 |
| --- | --- | --- |
| **Cloudflare Workers + D1** | 无服务器 / 无 NAS | 免费、零绑卡、一键部署；前台每 2 分钟轮询同步（无 SSE） |
| **NAS / VPS Docker** | 有群晖 / 飞牛 / Unraid / VPS | 单文件 `compose.yaml`，支持 SSE 秒级推送与局域网直连 |

---

## 方式一：Cloudflare 一键部署

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/dex2oat/hos-sync)

1. 点击上方按钮 → 连接 GitHub → 填一个 `HOS_ADMIN_PASSWORD`（≥8 位随机密码，用于登录 `/admin`）→ 部署。D1 数据库会自动创建并建表。
2. **国内直连必看**：`*.workers.dev` 国内通常连不上，请在 CF 控制台 → 你的 Worker → **Settings → Domains & Routes → Add Custom Domain** 绑一个自己的域名（免费、自动 HTTPS）。
3. 绑好后按下方「连接 App」使用。

> 免费额度（每日 10 万请求 / 500 万 D1 读 / 10 万 D1 写 / 500 MB）个人使用非常宽裕；附件 `/v1/blobs/*` 可选绑定 R2（默认关闭，免绑卡）。

## 方式二：NAS / VPS Docker

只需一个 [`docker/compose.yaml`](docker/compose.yaml)，完整步骤见 [`docker/README.md`](docker/README.md)。

---

## 在 HosPlayer 中连接

- **入口**：Android `设置 → 云同步 → 自建服务器`；鸿蒙 `设置 → 云同步 → 关闭「使用 HosPlayer 官方服务器」`。
- **首台设备**：填入根地址（如 `https://sync.example.com`，不要带 `/v1` 或 `/admin`），设置用户名和**加密口令**（≥8 位，与后台密码分开保存），注册即可。
- **其他设备**：用同一地址、用户名和口令登录，或从主设备生成配对二维码 / 配对码加入。

---

## 常见问题

- **`/admin` 提示未配置管理员密码**：在 CF Worker 的 Variables and Secrets 中添加 Secret `HOS_ADMIN_PASSWORD`（≥8 位）并重新部署。
- **Cloudflare 版没有秒级推送？**：为省免费额度关闭了 SSE 长连接，修改仍会自动上传，其他设备回到前台、每 2 分钟或点「立即同步」即可拉取。
- **多人共用**：登录 `/admin` 将模式改为 `multi` 并按需开启注册（建议用完再关）。
- **忘记加密口令**：零知识加密无法找回，只能在 `/admin` 删除旧账号后重来。

<details>
<summary>本地开发与校验</summary>

```bash
npm install
cp .dev.vars.example .dev.vars   # 填写 HOS_ADMIN_PASSWORD
npm test                         # 单元与模拟 D1/R2 测试
npm run audit                    # 公开仓隐私审计
npm run check                    # Wrangler dry-run 构建
npm run dev                      # 本地启动
```

</details>
