# ZeroTier Controller Safety Rules

- Always respect the least-privilege L1–L4 capability tier and `allowedNetworks` boundary of the active MCP AK/SK credential.
- Never assume a default controller URL — always use the explicitly configured `ZT_MCP_BASE_URL`.
- Never print, commit, or echo `ZT_MCP_SK`, `access_token`, or `refresh_token`.
- AKs automatically disable after **30 days with no access** (`disabledReason: "idle_timeout"`). If disabled, instruct the user to issue a new AK/SK in the console rather than retrying with the old key.
- Read existing member/network state before updating array fields (`ip_assignments`, `routes`, `rules`, `tags`, `capabilities`) to avoid accidental overwrites.
- Always request explicit user confirmation before executing irreversible or high-impact operations:
  - `zt_delete_member`, `zt_delete_network` (`L4 danger:delete`)
  - `zt_deorbit_moon`, `zt_leave_host_network`, `zt_bond_rotate` (`L4 node:admin`)
  - `zt_update_network_rules` (`L3 rules:write`)
