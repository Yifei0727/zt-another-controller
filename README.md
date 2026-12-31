# zt-another-controller

一个自托管的 ZeroTier 控制器（zerotier-one）管理控制台。后端用 Rust（axum）反向代理宿主机
ZeroTier 控制器的本地 JSON API，前端用 React + TypeScript（液态玻璃风）呈现成员 / 网络管理界面。

> 仓库名 `zt-another-controller`。

## 功能

- 多网络 / 多成员管理：授权、IP 分配、桥接、自动分配开关、增删成员与网络
- 节点在线状态：通过控制器 `/peer` 推导在线 / 中继 / 离线，并标注控制器自身节点
- 管理员会话：基于 WebAuthn / FIDO2 **Passkey 通行密钥**登录（支持 Touch ID / Face ID / Windows Hello / YubiKey / 跨设备扫码），会话由 HttpOnly Cookie（HTTPS 下自动带 `Secure`）维持
- API Key 颁发：以 `Authorization: Bearer` 方式供外部程序调用 ZeroTier 管理 API
  （仅限 `/api/controller/**`，**不能**用于登录或管理系统自身）
- 搜索、排序、按状态筛选成员

## 架构

```
zt-member-ui/        React + TS + Vite 前端（构建产物被后端 rust-embed 内嵌）
zt-console-backend/  Rust + axum 后端，把前端 dist 编译进二进制，只提供 HTTP
```

后端把对外的 `/api/controller/**` 请求转发到 `ZT_CONTROLLER_URL`（默认
`http://host.docker.internal:9993`），并注入 `X-ZT1-Auth` 令牌（来自 `ZT_TOKEN`
或挂载的 `/var/lib/zerotier-one/authtoken.secret`）。

## 快速开始

### Docker（从源码构建）

```bash
docker build -t zt-console .
docker run -d --name zt-console \
  -p 127.0.0.1:3000:3000 \
  -v zt-console-data:/data \
  -v /var/lib/zerotier-one/authtoken.secret:/var/lib/zerotier-one/authtoken.secret:ro \
  -e ZT_CONTROLLER_URL=http://host.docker.internal:9993 \
  -e WEBAUTHN_RP_ID=one.kedyy.com \
  -e WEBAUTHN_ORIGIN=https://one.kedyy.com \
  -e BASE_PATH=/lan/console \
  zt-console
```

首次启动且尚未绑定 Passkey 时，服务会在日志中打印一次性绑定码（`docker logs zt-console`）。
通过 `https://one.kedyy.com/lan/console/` 打开控制台，输入绑定码即可创建并绑定第一把管理员 Passkey（绑定成功后该码立即失效）。

> 端口务必绑定到 `127.0.0.1` 或管理网 IP（如 `10.88.8.1`），不要暴露到 `0.0.0.0`；Passkey 必须在可信 HTTPS 域名下使用。

### Cloudflare 部署（`https://one.kedyy.com/lan/console`）

任选一种方式为 `http://10.88.8.1:3000` 提供可信 HTTPS：

1. **Cloudflare Tunnel（推荐，无需改 Caddy、无需开放公网端口）**：
   - 在 Cloudflare Zero Trust 中为 Tunnel 新增一条 Public Hostname 规则：**Hostname** `one.kedyy.com`、**Path** `lan/console`、**Service** `http://10.88.8.1:3000`（放到任意同域 `one.kedyy.com` 兜底规则**之前**）。
   - Cloudflare 会保留完整路径 `/lan/console...` 原样转发到后端；若 `cloudflared` 不在容器宿主机本机，启动容器时请指定 `ZT_HOST=10.88.8.1 docker compose up -d` 以便 `10.88.8.1:3000` 可达。
2. **仅内网访问 + Cloudflare DNS-01 证书**：
   在 Cloudflare DNS 将 `one.kedyy.com` 的 A 记录指向内网 / ZeroTier 管理 IP（关闭橙云代理），由前置反代通过 Cloudflare DNS-01 自动申请并续期 Let's Encrypt 证书，保留 `/lan/console` 路径和 `Host` / `Origin` 头。

### Docker Compose

仓库内含 `docker-compose.yml`，默认 `WEBAUTHN_RP_ID=one.kedyy.com`、`WEBAUTHN_ORIGIN=https://one.kedyy.com`、`BASE_PATH=/lan/console`，用 `ZT_HOST=10.88.8.1 docker compose up -d` 启动。

### 预构建镜像

CI 会把镜像推送到 `ghcr.io/yifei0727/zt-another-controller`：

```bash
docker pull ghcr.io/yifei0727/zt-another-controller:latest
```

## 从源码构建

```bash
# 1) 前端
cd zt-member-ui && npm ci && npm run build && cd ..

# 2) 把前端产物放进后端（供 rust-embed 内嵌）
cp -r zt-member-ui/dist zt-console-backend/frontend-dist

# 3) 后端（静态 musl 二进制为例）
cd zt-console-backend
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
# 产物：target/x86_64-unknown-linux-musl/release/zt-console-backend
```

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `DATA_DIR` | `data` | 通行密钥 / API Key 存储目录（容器内建议 `/data`） |
| `ZT_CONTROLLER_URL` | `http://host.docker.internal:9993` | 宿主机 ZeroTier 控制器地址 |
| `ZT_TOKEN` | 空 | 控制器令牌；为空时读取 `ZT_TOKEN_FILE` |
| `ZT_TOKEN_FILE` | `/var/lib/zerotier-one/authtoken.secret` | 控制器令牌文件（推荐只读挂载进容器） |
| `WEBAUTHN_RP_ID` | `one.kedyy.com` | WebAuthn Relying Party ID（域名，不能为 IP） |
| `WEBAUTHN_ORIGIN` | `https://<WEBAUTHN_RP_ID>` | 允许的来源列表（仅协议+域名，不含路径；多个用逗号分隔），如 `https://one.kedyy.com` |
| `WEBAUTHN_RP_NAME` | `ZeroTier 控制台` | Passkey 弹窗中显示的应用名称 |
| `BASE_PATH` | `/lan/console` | 挂载子路径（设为 `/` 可挂载到根路径）；Cookie `Path` 自动限定到此路径 |
| `BOOTSTRAP_TOKEN` | 随机生成并打印 | 可选：预设首次绑定码（未设置时自动生成并在启动日志打印一次） |
| `PORT` | `3000` | 监听端口 |

## 安全说明

- **Passkey / WebAuthn 鉴权**：服务端不再保存任何密码或密码哈希。采用 `ring` + `ciborium` 原生实现 WebAuthn Level 2/3 验签（支持 `EdDSA` / `ES256` / `RS256`），校验 `origin`、`rpIdHash`、`challenge`（单次消费、5 分钟 TTL）、`UP` 标志及 `signCount` 防回滚（兼容云同步 Passkey 的 `signCount=0`）。
- **多密钥与锁死恢复**：建议登录后在「设置 → 通行密钥」再绑定一把备用设备或 YubiKey；系统禁止删除最后一把密钥。若所有设备全部遗失，在宿主机删除 `DATA_DIR/passkeys.json` 并重启服务即可重新打印绑定码。
- **存储格式**：凭据与 API Key 以 JSON 文件（`passkeys.json` / `apikeys.json`）存储于 `DATA_DIR`，采用「临时文件 + rename」原子写以避免崩溃损坏；删除密钥与吊销 API Key 均为软删除（置 `disabled` 并写入失效时间）。
  > 评估说明：保留 JSON 存储方案并复用 `reqwest`/`rustls` 已引入的 `ring` + `base64` 与纯 Rust `ciborium`，保持静态 musl 单文件二进制精简、零 OpenSSL 依赖。
- **Bearer 范围**：API Key 仅用于 `/api/controller/**` 的 ZeroTier 管理，不能访问 `/api/auth/*`。

## CI / 发布

- `.github/workflows/release.yml`：打 `v*` tag（或手动）时交叉编译
  `windows/amd64`、`macos/aarch64`、`linux-musl/{x86_64,aarch64}` 四个二进制，并创建 GitHub Release。
- `.github/workflows/ci-selfhosted.yml`：主分支 push（或手动）时在自托管 Runner 构建前端与 `x86_64` musl 二进制。

## API 概览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/auth/status` | 查询初始化状态、`rpId`、`rpName`、`origin` |
| POST | `/api/auth/passkey/register/options` | 生成注册挑战（首次需 `setupToken`，已初始化需会话） |
| POST | `/api/auth/passkey/register/verify` | 校验并保存 Passkey（首次绑定成功自动签发会话） |
| POST | `/api/auth/passkey/login/options` | 生成可发现 Passkey 登录挑战 |
| POST | `/api/auth/passkey/login/verify` | 校验断言并签发会话 Cookie（未知凭据返回 404） |
| POST | `/api/auth/logout` | 退出 |
| GET | `/api/auth/me` | 当前会话与管理员信息（需会话） |
| PUT | `/api/auth/user` | 更新管理员名称 / 显示名（需会话） |
| GET | `/api/auth/passkeys` | 列出已绑定 Passkey（需会话） |
| PUT | `/api/auth/passkeys/{id}` | 重命名 Passkey（需会话） |
| DELETE | `/api/auth/passkeys/{id}` | 删除 Passkey（软删除，至少保留一把，需会话） |
| GET/POST | `/api/auth/api-keys` | 列出 / 颁发 API Key（需会话） |
| DELETE | `/api/auth/api-keys/{id}` | 吊销 API Key（软删除，需会话） |
| ANY | `/api/controller/{*rest}` | 反向代理到 ZeroTier 控制器（会话或 Bearer 均可） |
