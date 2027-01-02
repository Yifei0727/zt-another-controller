# ZeroTier Controller — MCP 插件与技能包

[`zt-another-controller`](https://github.com/Yifei0727/zt-another-controller) 的官方 **Antigravity (AGY) 插件**与**通用 MCP Stdio 桥接脚本**。

内置零依赖 Node.js 桥接脚本（`skills/zerotier-mcp/scripts/zt-mcp.mjs`），开箱即用地处理 AK/SK 换取令牌、Refresh Token 自动轮换、跨进程并发加锁和 `0600` 本地缓存。**无需手动 `curl` 换 Token，也无需 `git clone` 整个后端仓库。**

## 前置要求

1. 已部署一套可访问的 [`zt-another-controller`](https://github.com/Yifei0727/zt-another-controller) 控制台。
2. 客户端本机已安装 **Node.js 18+**（零第三方依赖，无需 `npm install`）。

---

## 第 1 步：在控制台签发最小权限 AK / SK

1. 打开你的 ZeroTier 控制台（例如 `https://zt.example.com/lan/console/`）。
2. 进入左侧 **授权与安全 → MCP 智能体 (AK/SK)**，点击新建授权。
3. 按需选择权限等级（**推荐从最小权限开始**）：

   | 预设等级 | 包含能力 | 工具数 | 适用场景 |
   | --- | --- | --- | --- |
   | `L1 仅观测` | `obs:read` | 12 | 只查网络、成员、中继延迟、Moon、指标 |
   | `L2 成员运维` | `L1 + member:write` | 15 | 查状态 + 授权 / 改成员 / 批量授权 |
   | `L3 网络管控` | `L2 + network:write` | 17 | 增改网络（不含流规则） |
   | `L3+ 含流规则` | `L3 + rules:write` | 18 | 额外允许修改 Flow Rules / tags |
   | `L4 完全控制` | 全部 6 项（含删除与宿主机操作） | 25 | 高危全量运维 |

4. （可选）填写 `allowedNetworks` 限定仅允许访问的网络 ID 白名单。
5. 创建完成后立即保存 **`AK`** 与 **`SK`**（**`SK` 仅显示一次**）。

---

## 第 2 步：接入你的 AI 客户端（按工具任选其一）

所有方式均需要显式配置以下 **3 个必填变量（无内置默认值）**：

| 变量名 | 说明 | 示例 |
| --- | --- | --- |
| `ZT_MCP_BASE_URL` | 控制台挂载根地址（**不要带末尾 `/mcp`**） | `https://zt.example.com/lan/console` |
| `ZT_MCP_AK` | 第 1 步签发的 Access Key | `ztak_...` |
| `ZT_MCP_SK` | 第 1 步签发的 Secret Key | `ztsk_...` |

### 方式 1：Antigravity（App / CLI）— 一行安装，免 `git clone`

在终端直接执行：

```bash
agy plugin install https://github.com/Yifei0727/zerotier-controller-agy-plugin
```

> **重要**：由于插件声明了 3 个必填变量，安装完成后默认处于**停用**状态，需要手动启用并填入凭据：
> - **Antigravity App**：打开 **Plugins → Installed**，找到 **ZeroTier Controller**，切换启用并在弹窗中填入 `ZT_MCP_BASE_URL`、`ZT_MCP_AK`、`ZT_MCP_SK`。
> - **Antigravity CLI**：运行 `/plugin` → 切换到 **Installed** 标签页 → 选中 `zerotier-controller` 按 **空格（Space）**，按提示交互填入 3 个变量并启用。

### 方式 2：Cursor / Claude Desktop / Claude Code / VS Code — 免 clone 单脚本

仅需下载一个零依赖脚本文件：

```bash
mkdir -p ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/Yifei0727/zerotier-controller-agy-plugin/main/skills/zerotier-mcp/scripts/zt-mcp.mjs \
  -o ~/.local/bin/zt-mcp.mjs
chmod +x ~/.local/bin/zt-mcp.mjs
```

然后在你的客户端 MCP 配置文件中添加以下 `mcpServers` 条目（**注意把 `/YOUR_HOME` 换成真实绝对路径，不要写 `~`**）：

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

### 方式 3：Antigravity 远程会话（仅技能模式）

将 `skills/zerotier-mcp` 作为个人技能安装后，在会话中输入 `/zerotier-mcp` 或直接描述 ZeroTier 运维需求。若远端环境无本地脚本路径，Agent 会自动调用 `get_skill_resources` 拉取 `scripts/zt-mcp.mjs`，并在缺少变量时弹出安全凭据卡片引导填写（无需在聊天框粘贴明文密钥）。

---

## 第 3 步：验证是否接入成功

### 对话验证
直接向 AI 提问：
> 「列出我的 ZeroTier 网络，并检查有没有走中继（relay）的成员。」

### 命令行独立自检（可选）
用下面的命令可直接排查连通性与当前 AK 实际授权的工具列表：

```bash
export ZT_MCP_BASE_URL="https://zt.example.com/lan/console"
export ZT_MCP_AK="ztak_你的AK"
export ZT_MCP_SK="ztsk_你的SK"

# 方式 2 的脚本路径（若使用方式 1，请替换为 ~/.gemini/config/plugins/zerotier-controller/skills/zerotier-mcp/scripts/zt-mcp.mjs）
SCRIPT="$HOME/.local/bin/zt-mcp.mjs"

# 查看控制器与本机节点状态
node "$SCRIPT" status

# 列出当前 AK 授权的全部 MCP 工具（可核对 L1–L4 权限等级）
node "$SCRIPT" list-tools

# 吊销本地缓存的 Refresh Token 并清理缓存文件
node "$SCRIPT" revoke
```

---

## 凭据有效期与自动轮换规则

| 凭据 | 默认有效期 | 可配置范围 | 策略说明 |
| --- | --- | --- | --- |
| **AK / SK**（授权凭证） | 无固定日历过期 | 固定 30 天闲置禁用 | 后端记录每次 `lastUsedAt`（换取 / 刷新 / 调用 `/mcp`）；**超过 30 天无访问自动禁用**并吊销名下全部令牌，需在控制台重新签发 |
| **Access Token** (`ztma_`) | `1 小时` | `1 分钟 – 24 小时` | 缓存在 `${PLUGIN_DATA}` 或 `~/.cache/zt-mcp`（文件权限 `0600`），过期前自动刷新 |
| **Refresh Token** (`ztmr_`) | `7 天` | `5 分钟 – 365 天` | 严格绝对过期上限 + 单次轮换 + 重用检测；脚本内置单飞互斥与跨进程文件锁避免并发误触发吊销 |

---

## 常见问题排查

- **返回 404 或 HTML 登录页**：检查 `ZT_MCP_BASE_URL` 是否包含控制台实际挂载前缀（如 `/lan/console`），以及是否**多写了末尾 `/mcp`**。
- **提示「AK 超过 30 天无访问已自动禁用」**：旧 AK 无法恢复，请在控制台 **授权与安全 → MCP 智能体** 重新签发新的 AK/SK 并更新客户端配置。
- **工具没出现 / 提示无权限**：运行 `node "$SCRIPT" list-tools` 或在控制台检查该 AK 勾选的能力等级（L1–L4）以及 `allowedNetworks` 白名单。
- **找不到 `node` 命令**：确认本机已安装 Node.js 18+ 且在客户端启动的 `PATH` 中可见（macOS GUI 客户端有时需要写 `node` 的完整路径）。

---

## 开发者说明与目录结构

本地修改插件后可校验格式：

```bash
agy plugin validate --strict .
```

```text
zerotier-controller-agy-plugin/
├── plugin.json                                     # Antigravity 插件清单
├── mcp_config.json                                 # Stdio MCP 入口与必填变量声明
├── LICENSE
├── README.md
├── assets/logo.svg                                 # 插件图标
├── rules/AGENTS.md                                 # 高危操作确认与安全规则
└── skills/zerotier-mcp/
    ├── SKILL.md                                    # 技能工作流（兼容本地与远端会话）
    ├── references/tools-reference.md               # 25 个 MCP 工具参数与操作手册
    └── scripts/zt-mcp.mjs                          # 零依赖 Node.js MCP 桥接与 CLI
```
