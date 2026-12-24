# HosPlayer 自托管云同步 · NAS Docker 部署

单容器运行零知识端到端加密（E2EE）同步服务，支持 **Android + HarmonyOS**，镜像：`dex2oat/hos-sync-server:latest`（支持 `amd64` / `arm64`）。

> 没有 NAS？看 [Cloudflare Workers + D1 一键部署](https://github.com/dex2oat/hos-sync)。

## 1. 新建 `compose.yaml`

创建独立目录，保存以下内容为 `compose.yaml`，填写一个 ≥8 位的随机 `HOS_ADMIN_PASSWORD`。

```yaml
services:
  hos-sync:
    image: dex2oat/hos-sync-server:latest
    restart: unless-stopped
    ports:
      - "8080:8080"
    volumes:
      - ./data:/data
    environment:
      HOS_SERVER_EDITION: public
      HOS_STORAGE_MODE: local
      HOS_ADMIN_PASSWORD: "" # 首次启动必填（≥8位随机密码）；登录 /admin 后可删掉此行
      # PUID: 10001 # Unraid 取消注释改为 99
      # PGID: 10001 # Unraid 取消注释改为 100
    logging:
      driver: json-file
      options:
        max-size: "20m"
        max-file: "3"
```

> 仅挂载同步服务专用目录，不要把整个共享目录挂到 `/data`。

## 2. 启动

```sh
docker compose up -d
```

- 检查 `http://你的地址:8080/healthz` 返回 `{"ok":true}`。
- 打开 `http://你的地址:8080/admin` 用 `HOS_ADMIN_PASSWORD` 登录。登录成功后可删掉 compose 里的密码行（修改密码在后台进行，改环境变量不会重置已有密码）。

## 3. 在 HosPlayer 中连接

1. **Android**：`设置 → 云同步 → 自建服务器`；**鸿蒙**：`设置 → 云同步 → 关闭「使用 HosPlayer 官方服务器」`。
2. 填根地址（如 `http://192.168.1.100:8080`，末尾不加 `/v1` 或 `/admin`）。
3. 第一台设备注册账号并保存**加密口令**（≥8 位，与后台密码分开）；其他设备用同一账号登录或扫码配对。

## NAS 图形界面（Unraid / 群晖 / 飞牛）

| 设置项 | 填写 |
| --- | --- |
| 镜像 | `dex2oat/hos-sync-server:latest`（或固定版本如 `:0.1.2`） |
| 端口 | 宿主机 `8080` → 容器 `8080/TCP`（仅限可信内网） |
| 挂载 | 专用空目录 → `/data`（读写） |
| 环境变量 | `HOS_ADMIN_PASSWORD` 填随机长密码（Unraid 另加 `PUID=99`、`PGID=100`） |
| 权限 | 关闭特权模式，不要覆写 `--user` |

## 升级、备份与外网

- **升级**：`docker compose pull && docker compose up -d`（保留原 `./data`）。
- **备份**：先 `docker compose stop`，打包整个 `./data` 目录后再 `docker compose up -d`。
- **外网访问**：优先 VPN；用反代挂 HTTPS 时，请限制 `/admin` 仅内网访问，并对 `/v1/sync/events` 关闭响应缓冲以保证 SSE 秒级推送。
- **排错**：启动失败先看 `docker compose logs --tail=50 hos-sync`（最常见是 `HOS_ADMIN_PASSWORD` 为空或不足 8 位）。
