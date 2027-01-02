---
name: zerotier-mcp
description: >-
  Manage self-hosted ZeroTier networks, members, pre-authorization, batch authorization,
  temporary expiry, IPs, routes, DNS, MTU, Flow Rules, peers, latency, bonding, moons,
  host networks, and Prometheus metrics through a self-hosted ZeroTier Console MCP server
  with tiered L1-L4 AK/SK authentication and 30-day idle auto-disable.
  Use when the user asks to inspect, diagnose, authorize, configure, or operate ZeroTier
  nodes or networks.
---

# ZeroTier Controller MCP Skill

Operate a self-hosted ZeroTier controller (`zt-another-controller`) using tiered L1–L4 capability scopes, automatic AK/SK + Refresh Token rotation, and a fixed **30-day AK inactivity auto-disable** policy (no built-in default server URL).

## Execution Modes

Choose whichever mode is available in the current session:

### Mode A: Native MCP Plugin Tools (AGY App / CLI / IDE)
If the `zerotier-controller` plugin is installed and enabled locally (direct one-line install: `agy plugin install https://github.com/Yifei0727/zerotier-controller-agy-plugin`, then enable and configure variables in App **Plugins → Installed** or CLI `/plugin`), call the exposed `zt_*` MCP tools directly (`zerotier-controller_controller` / `zt_*`).

### Mode B: Bundled Zero-Dependency CLI (Skill-Only / Remote Agents)
When MCP tools are not directly mounted, run the bundled script `scripts/zt-mcp.mjs` (Node.js 18+, zero external dependencies).

1. **Locate or fetch `scripts/zt-mcp.mjs`**:
   - If running from a local plugin/skill directory containing `scripts/zt-mcp.mjs`, invoke `node <skill_dir>/scripts/zt-mcp.mjs`.
   - If running in a remote conversation where `lookup_skill` returns `file_names: ["scripts/zt-mcp.mjs"]` without a local directory path, call `get_skill_resources(name="zerotier-mcp", filenames=["scripts/zt-mcp.mjs"])`, save its content to `/tmp/zt-mcp.mjs`, and run `node /tmp/zt-mcp.mjs`.

2. **Check required environment variables (without printing secret values)**:
   ```bash
   for v in ZT_MCP_BASE_URL ZT_MCP_AK ZT_MCP_SK; do
     eval "test -n \"\${$v:-}\"" && echo "$v=set" || echo "$v=missing"
   done
   ```
   - There is **no built-in default** for `ZT_MCP_BASE_URL`.
   - If any variable is `missing`, **never** ask the user to paste secrets into chat. Emit a `<credential-card>` on its own line for each missing variable and stop until configured:
     ```text
     <credential-card kind="raw_secret" label="ZeroTier 控制台地址 (ZT_MCP_BASE_URL)" env-var="ZT_MCP_BASE_URL" reason="必填，无内置默认值；填写控制台挂载根地址（不要带末尾 /mcp），例如 https://your-host/lan/console"></credential-card>
     <credential-card kind="raw_secret" label="ZeroTier MCP Access Key (AK)" env-var="ZT_MCP_AK" reason="连接 ZeroTier 控制台 MCP 服务（在「授权与安全 → MCP 智能体」中按最小权限 L1–L4 签发；超过 30 天无访问会自动禁用）"></credential-card>
     <credential-card kind="raw_secret" label="ZeroTier MCP Secret Key (SK)" env-var="ZT_MCP_SK" reason="与 AK 配对的 Secret Key，脚本自动换取并轮换短期 Token"></credential-card>
     ```

3. **Invoke commands**:
   ```bash
   # Check authorized tools (reveals active L1-L4 tier)
   node /tmp/zt-mcp.mjs list-tools

   # Inspect controller & local node health
   node /tmp/zt-mcp.mjs status

   # Call any authorized tool with JSON object arguments
   node /tmp/zt-mcp.mjs call zt_list_networks '{}'
   node /tmp/zt-mcp.mjs call zt_list_members '{"nwid":"<16-hex>"}'

   # Revoke cached refresh token and delete local cache
   node /tmp/zt-mcp.mjs revoke
   ```

## Operating Workflow

1. **Discover scope first**: When unsure what scopes or `allowedNetworks` the active AK/SK holds, run `list-tools` before attempting mutations.
2. **Consult tool schemas**: Read [references/tools-reference.md](./references/tools-reference.md) for all 25 tool names, exact argument shapes, capability tiers, and multi-step runbooks.
3. **Verify before & after writes**: Read the target network/member state before updating arrays (`ip_assignments`, `routes`, `rules`, `tags`), then confirm the updated state after writing.
4. **Clear DNS safely**: Passing `dns: null` clears DNS (the backend translates it to `{"domain":"","servers":[]}` so ZeroTier EmbeddedNetworkController applies it properly).
5. **Handle 30-day idle disablement**: Every AK tracks `lastUsedAt` across token exchange, refresh, and MCP access. If an AK has no access for **30 days**, the backend permanently disables it (`disabledReason: "idle_timeout"`) and revokes its tokens. When this error appears, ask the user to issue a new AK/SK in the console (`授权与安全 → MCP 智能体`) and update the credentials.

## Safety Guardrails

- **Never leak secrets**: Do not print `ZT_MCP_SK`, `access_token`, or `refresh_token` in stdout, logs, files, or chat replies.
- **Confirm high-risk operations**: Always ask the user for explicit confirmation before calling:
  - `L3 rules:write`: `zt_update_network_rules` (modifying Flow Rules / tags / capabilities can cut off access).
  - `L4 danger:delete`: `zt_delete_member`, `zt_delete_network` (irreversible deletion).
  - `L4 node:admin`: `zt_deorbit_moon`, `zt_leave_host_network`, `zt_bond_rotate` (host-level connectivity changes).
- **Respect least privilege**: Do not try to bypass `allowedNetworks` or missing scopes; report the denied scope clearly so the user can adjust the MCP client in the console (`授权与安全 → MCP 智能体`).
