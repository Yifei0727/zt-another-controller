# ZeroTier Controller — Antigravity (AGY) Plugin

Antigravity skill and MCP plugin bundle for [`zt-another-controller`](https://github.com/Yifei0727/zt-another-controller).

Includes a **zero-dependency Node.js bridge & CLI** (`skills/zerotier-mcp/scripts/zt-mcp.mjs`) that automatically handles:
- AK/SK → Access Token + Refresh Token exchange (`POST /api/mcp/token`)
- Atomic `0600` token cache (`${PLUGIN_DATA}` or `~/.cache/zt-mcp`)
- Single-flight in-process mutex + cross-process file lock for Refresh Token rotation (prevents triggering reuse-detection revocation)
- Automatic `401` retry and clean fallback to AK/SK re-exchange
- Both MCP **Stdio bridge** (`serve-stdio`) and direct **CLI** (`list-tools`, `call`, `status`, `revoke`) modes
- **No built-in default URL**: `ZT_MCP_BASE_URL`, `ZT_MCP_AK`, and `ZT_MCP_SK` must all be configured explicitly

## 1. 签发最小权限 AK / SK

打开你自建的控制台（例如 `https://<your-host>/lan/console/`）→ **授权与安全 → MCP 智能体 (AK/SK)**：
- 建议按用途选择最小等级：`L1 仅观测`（12 工具）、`L2 成员运维`（15 工具）、`L3 网络管控`（17 工具）、`L3+ 含流规则`（18 工具）或 `L4 完全控制`（25 工具）。
- 可选限定 `allowedNetworks` 白名单，防止越权操作其他网络。
- 记下仅显示一次的 `AK` 和 `SK`。

### Token 与 AK 有效期规则
- **AK / SK（授权凭证）**：后端记录每次 `lastUsedAt`（换取 / 刷新 / 访问 `/mcp`）；**超过 30 天无访问自动禁用**并吊销名下所有令牌，需重新签发授权。
- **Access Token (`ztma_`)**：默认 `1 小时`，可配 `1 分钟 – 24 小时`。
- **Refresh Token (`ztmr_`)**：默认 `7 天`，可配 `5 分钟 – 365 天`（绝对过期上限 + 单次轮换 + 重用检测）。

## 2. 安装到本地 Antigravity (CLI / App / IDE)

```bash
# 校验插件清单与目录结构
agy plugin validate --strict ./agy-plugin/zerotier-controller

# 安装到本地 AGY 环境
agy plugin install ./agy-plugin/zerotier-controller

# 启用并按提示填入 ZT_MCP_BASE_URL / ZT_MCP_AK / ZT_MCP_SK（均无内置默认值）
agy plugin enable zerotier-controller
```

> `ZT_MCP_BASE_URL` 填控制台挂载根地址（不要加末尾 `/mcp`），例如 `https://<your-host>/lan/console`。

## 3. 在 AGY 远程会话 / 仅技能模式下使用

`skills/zerotier-mcp` 技能支持通过 `save_skill` 安装到 AGY 个人账号。在未加载本地 MCP 插件的会话中，直接输入 `/zerotier-mcp` 或描述 ZeroTier 运维需求：
- 若远端环境无本地脚本路径，Agent 会自动调用 `get_skill_resources` 拉取 `scripts/zt-mcp.mjs`。
- 缺少 `ZT_MCP_BASE_URL` / `ZT_MCP_AK` / `ZT_MCP_SK` 中任意一项时，Agent 会弹出对应安全凭据卡片（无需在聊天中明文粘贴密钥）。

## 目录结构

```text
agy-plugin/zerotier-controller/
├── plugin.json
├── mcp_config.json
├── README.md
├── assets/logo.svg
├── rules/AGENTS.md
└── skills/zerotier-mcp/
    ├── SKILL.md
    ├── references/tools-reference.md
    └── scripts/zt-mcp.mjs
```
