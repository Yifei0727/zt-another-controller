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
- MCP 智能体接入：支持 L1–L4 分级授权、AK/SK 自动换取与轮换短期 Token，AK 超过 30 天无访问自动禁用并需重新签发授权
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
- **多密钥与锁死恢复**：建议登录后在「授权与安全 → 通行密钥」再绑定一把备用设备或 YubiKey；系统禁止删除最后一把密钥。若所有设备全部遗失，在宿主机删除 `DATA_DIR/passkeys.json` 并重启服务即可重新打印绑定码。
- **存储格式**：凭据与 API Key 以 JSON 文件（`passkeys.json` / `apikeys.json` / `mcp_clients.json` / `mcp_tokens.json`）存储于 `DATA_DIR`，采用「临时文件 + rename」原子写以避免崩溃损坏；删除密钥与吊销授权均为软删除（置 `disabled` 并写入失效时间）。
  > 评估说明：保留 JSON 存储方案并复用 `reqwest`/`rustls` 已引入的 `ring` + `base64` 与纯 Rust `ciborium`，保持静态 musl 单文件二进制精简、零 OpenSSL 依赖。
- **令牌隔离**：API Key（`ztk_...`）仅用于 `/api/controller/**`；MCP Access Token（`ztma_...`）仅用于 `/mcp`；浏览器会话 Cookie（`zt_session`）与管理接口 `/api/auth/*` 严格隔离，互不通用。

## 能力分级授权（L1–L4 / 6 项可组合能力）

MCP 智能体（AK/SK + Refresh Token）与外部 REST API Key（`ztk_...`）共用同一套 **4 级 6 项可组合能力模型**，支持一键选择预设等级或自由勾选任意能力组合，并可选限定可管理的网络白名单（`allowedNetworks`，留空表示不限制；限制后自动禁止创建新网络）：

| 等级 | 能力 ID | 名称 | 风险 | MCP 工具（共 25 个） | REST 代理（`/api/controller/**`） |
| --- | --- | --- | --- | --- | --- |
| `L1` | `obs:read` | 观测只读 | 低 | 12：`zt_controller_status`、`zt_node_status`、`zt_list_networks`、`zt_get_network`、`zt_list_members`、`zt_get_member`、`zt_list_peers`、`zt_get_peer`、`zt_list_moons`、`zt_list_host_networks`、`zt_bond_show`、`zt_get_metrics` | 所有只读 `GET`（含 `/status`、`/health`、`/peer/{addr}`、`/moon`、`/host/network`、`/bond/show/{peer}`、`/metrics`、`/unstable/controller/*`） |
| `L2` | `member:write` | 成员运维 | 中 | 3：`zt_authorize_member`、`zt_update_member`、`zt_batch_authorize_members` | `POST/PUT /network/{nwid}/member/{mid}` |
| `L3` | `network:write` | 网络配置 | 高 | 2：`zt_create_network`、`zt_update_network` | `POST/PUT /network` 与 `POST/PUT /network/{nwid}`（不含 `rules`/`capabilities`/`tags`） |
| `L3` | `rules:write` | 流规则与安全策略 | 高 | 1：`zt_update_network_rules` | `POST/PUT /network/{nwid}`（请求体含 `rules`/`capabilities`/`tags`） |
| `L4` | `danger:delete` | 破坏性删除 | 极高 | 2：`zt_delete_member`、`zt_delete_network` | `DELETE /network/{nwid}`、`DELETE /network/{nwid}/member/{mid}` |
| `L4` | `node:admin` | 宿主机节点与 Moon | 极高 | 5：`zt_orbit_moon`、`zt_deorbit_moon`、`zt_join_host_network`、`zt_leave_host_network`、`zt_bond_rotate` | `POST/PUT/DELETE /moon/{id}`、`/host/network/{nwid}`、`POST/PUT /bond/rotate/{peer}`、`/bond/setmtu/...` |

- **预设组合**：`L1`（`obs:read`）、`L2`（`obs:read + member:write`）、`L3`（`L2 + network:write`）、`L3+`（`L3 + rules:write`）、`L4`（全部 6 项）。
- **向后兼容**：旧值 `read` 自动映射为 `obs:read`；旧值 `write` 自动映射为 `obs:read + member:write + network:write + danger:delete`（共 19 个工具，不静默放开流规则或宿主机管理）。
- **高危隔离**：代理层对所有调用方（含 Passkey 会话与 API Key）一律拒绝访问 `/config` 与 `/config/*`。

## MCP 智能体接入

无需手动调用 `curl` 换 Token。只需 **3 步**即可让 AI 智能体安全接入本控制台（前置要求：客户端本机安装 **Node.js 18+**，零第三方依赖）：

1. **在控制台签发最小权限 AK / SK**
   打开控制台 → **授权与安全 → MCP 智能体 (AK/SK)** → 新建授权，按需选择权限等级（推荐先选 `L1 仅观测` 或 `L2 成员运维`，可选限定 `allowedNetworks`），并配置 **Access Token 有效期**（默认 1 小时，1 分钟–24 小时）与 **Refresh Token 有效期**（默认 7 天，5 分钟–365 天）。**`SK` 仅显示一次，请立即保存。**
   > **闲置自动禁用**：每个 AK 会记录最后访问时间（`lastUsedAt`）；**超过 30 天无访问将自动禁用**并吊销名下全部令牌，需在控制台重新签发授权。

2. **选择你的客户端接入（无内置默认地址，3 个变量均需显式填写）**
   - **Antigravity（App / CLI，推荐，一行免 `git clone`）**：
     ```bash
     agy plugin install https://github.com/Yifei0727/zerotier-controller-agy-plugin
     ```
     安装后插件因声明了必填变量默认处于**停用**状态：在 **Antigravity App「Plugins → Installed」** 点击启用并在弹窗填写 `ZT_MCP_BASE_URL`（控制台根地址，**不要带末尾 `/mcp`**）、`ZT_MCP_AK`、`ZT_MCP_SK`；或在 **Antigravity CLI** 中运行 `/plugin` → **Installed** → 选中 `zerotier-controller` 按空格交互填写。详见独立插件仓库：[zerotier-controller-agy-plugin](https://github.com/Yifei0727/zerotier-controller-agy-plugin)。
   - **Cursor / Claude Desktop / Claude Code / VS Code 等通用 MCP 客户端（免 clone 单脚本）**：
     ```bash
     mkdir -p ~/.local/bin
     curl -fsSL https://raw.githubusercontent.com/Yifei0727/zerotier-controller-agy-plugin/main/skills/zerotier-mcp/scripts/zt-mcp.mjs \
       -o ~/.local/bin/zt-mcp.mjs
     chmod +x ~/.local/bin/zt-mcp.mjs
     ```
     在客户端 MCP 配置中添加（请把 `/YOUR_HOME` 改为真实绝对路径，不要写 `~`）：
     ```json
     {
       "mcpServers": {
         "zerotier-controller": {
           "command": "node",
           "args": ["/YOUR_HOME/.local/bin/zt-mcp.mjs", "serve-stdio"],
           "env": {
             "ZT_MCP_BASE_URL": "https://zt.example.com/lan/console",
             "ZT_MCP_AK": "ztak_你的AK",
             "ZT_MCP_SK": "ztsk_你的SK"
           }
         }
       }
     }
     ```

3. **验证是否接入成功**
   直接向 AI 提问「列出我的 ZeroTier 网络，并检查有没有走中继（relay）的成员」，或配置上述 3 个环境变量后运行 `node ~/.local/bin/zt-mcp.mjs status`（AGY 插件安装路径为 `~/.gemini/config/plugins/zerotier-controller/skills/zerotier-mcp/scripts/zt-mcp.mjs`）自检连通性与 `list-tools` 核对授权范围。

<details>
<summary>进阶：自研客户端直接调用 Streamable HTTP 协议</summary>

后端内置无状态 MCP Streamable HTTP 入口（`https://<your-host>/lan/console/mcp`）：

1. **换取令牌**（支持 JSON、`application/x-www-form-urlencoded` 及 `Authorization: Basic base64(ak:sk)`）：
   ```bash
   curl -sS -X POST 'https://<your-host>/lan/console/api/mcp/token' \
     -H 'Content-Type: application/json' \
     -d '{"grant_type":"client_credentials","ak":"<AK>","sk":"<SK>"}'
   ```
2. **刷新令牌（自动轮换 + 绝对过期上限 + 重用检测）**：
   每次刷新都会作废旧的 Access Token 和旧 Refresh Token，并保持最初签发的绝对过期时间（`refresh_expires_at`），确保总会话时长严格受 `Refresh Token` 有效期控制。若已轮换的旧 Refresh Token 被再次使用，服务端将立即吊销该令牌族下的所有令牌。
   ```bash
   curl -sS -X POST 'https://<your-host>/lan/console/api/mcp/refresh' \
     -H 'Content-Type: application/json' \
     -d '{"refresh_token":"<REFRESH_TOKEN>"}'
   ```
3. **调用 MCP 工具**（`tools/list` 仅返回已授权等级的工具，每个工具描述均带 `[等级 · 能力ID]` 前缀）：
   ```bash
   curl -sS -X POST 'https://<your-host>/lan/console/mcp' \
     -H 'Authorization: Bearer <ACCESS_TOKEN>' \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
   ```

</details>

## CI / 发布

- `.github/workflows/release.yml`：打 `v*` tag（或手动）时交叉编译
  `windows/amd64`、`macos/aarch64`、`linux-musl/{x86_64,aarch64}` 四个二进制，并创建 GitHub Release。
- `.github/workflows/ci-selfhosted.yml`：主分支 push（或手动）时在自托管 Runner 构建前端与 `x86_64` musl 二进制并部署到 `10.88.8.1:3000`。

## API 概览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/auth/status` | 查询初始化状态、`rpId`、`rpName`、`origin`、`basePath`、`accessUrl` |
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
| GET | `/api/auth/capabilities` | 查询 L1–L4 能力目录与预设组合（需会话） |
| GET/POST | `/api/auth/mcp-clients` | 列出 / 签发 MCP AK/SK 授权（含能力组合与 `allowedNetworks`，需会话） |
| PUT/DELETE | `/api/auth/mcp-clients/{id}` | 修改能力·网络·TTL·名称 / 吊销 MCP 授权（需会话） |
| POST | `/api/auth/mcp-clients/{id}/revoke-tokens` | 踢出该授权下的全部已签发令牌（需会话） |
| POST | `/api/mcp/token` | AK/SK 或 `refresh_token` 换取令牌对（OAuth 风格，支持 JSON/Form/Basic） |
| POST | `/api/mcp/refresh` | 使用 Refresh Token 轮换刷新令牌对 |
| POST | `/api/mcp/revoke` | 吊销指定令牌（Refresh Token 联动吊销同族） |
| POST | `/mcp` | MCP Streamable HTTP 入口（仅接受 `Bearer ztma_...`，共 25 个分级工具） |
| GET/POST | `/api/auth/api-keys` | 列出 / 颁发分级 API Key（需会话） |
| PUT/DELETE | `/api/auth/api-keys/{id}` | 修改能力·网络·名称 / 吊销 API Key（需会话） |
| ANY | `/api/controller/{*rest}` | 反向代理到 ZeroTier 控制器与本机 API（按能力等级 + `allowedNetworks` 鉴权，禁 `/config`） |
