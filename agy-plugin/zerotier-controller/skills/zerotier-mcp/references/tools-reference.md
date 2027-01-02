# ZeroTier Console MCP Tools Reference (25 Tools)

All tool names, arguments, and scope requirements match `zt-console-backend/src/capabilities.rs` and `zt-console-backend/src/mcp.rs`.

## Capability Presets

| Preset | Included Scopes | Tool Count | Typical Use |
| :--- | :--- | :---: | :--- |
| `L1` | `obs:read` | 12 | Monitoring, topology & latency diagnosis |
| `L2` | `obs:read`, `member:write` | 15 | Device onboarding, pre-auth, temp expiry |
| `L3` | `obs:read`, `member:write`, `network:write` | 17 | Network CIDR, IP pools, routes, DNS, MTU |
| `L3+` | `obs:read`, `member:write`, `network:write`, `rules:write` | 18 | Full network + Flow Rules automation |
| `L4` | All 6 scopes | 25 | Full admin including delete & host/moon ops |

> Note: When `allowedNetworks` is non-empty, `zt_create_network` is automatically hidden and denied even if `network:write` is granted.
> Note: Every AK tracks `lastUsedAt` (exchange, refresh, and `/mcp` calls). An AK with no access for **30 days** is automatically disabled (`disabledReason: "idle_timeout"`) and all tokens are revoked; issue a new AK/SK in the console to re-authorize.

---

## L1 · `obs:read` (12 Read-Only Tools)

| Tool | Required Args | Optional Args | Description |
| :--- | :--- | :--- | :--- |
| `zt_controller_status` | — | — | Controller API version, DB readiness, authoritative node address, online & TCP fallback |
| `zt_node_status` | — | — | Local node `/status` and optional `/health` |
| `zt_list_networks` | — | — | Managed networks (filtered by `allowedNetworks`) |
| `zt_get_network` | `nwid` (16-hex) | — | Detailed network config |
| `zt_list_members` | `nwid` (16-hex) | `authorized` (bool), `status` (`online`\|`relay`\|`offline`), `search` (str) | Enriched members with latency, path, and client version |
| `zt_get_member` | `nwid`, `member_id` (10-hex) | — | Single enriched member |
| `zt_list_peers` | — | `online_only` (bool), `role` (`LEAF`\|`MOON`\|`PLANET`) | Peers seen by host node with status & `direct` hint |
| `zt_get_peer` | `address` (10-hex) | — | Single peer paths, latency, role, and bonding status |
| `zt_list_moons` | — | — | Moons configured on host node |
| `zt_list_host_networks` | — | — | Networks the host node itself joined (client view) |
| `zt_bond_show` | `peer` (10-hex) | — | Multipath bonding status for peer |
| `zt_get_metrics` | — | `include_raw` (bool) | Parsed Prometheus `/metrics` summary (or `local.conf` hint if disabled) |

## L2 · `member:write` (3 Tools)

| Tool | Required Args | Optional Args |
| :--- | :--- | :--- |
| `zt_authorize_member` | `nwid`, `member_id`, `authorized` (bool) | `name`, `ip_assignments` (`string[]`), `authentication_expiry_time` (epoch ms, `0` = permanent), `expires_in_secs` (int >= 1) |
| `zt_update_member` | `nwid`, `member_id` | `name`, `authorized`, `ip_assignments`, `active_bridge`, `no_auto_assign_ips`, `authentication_expiry_time`, `expires_in_secs`, `authentication_url`, `tags` (`[id, value][]`), `capabilities` (`int[]`), `remote_trace_target` (10-hex or `""`), `remote_trace_level` |
| `zt_batch_authorize_members` | `nwid`, `member_ids` (1..100), `authorized` | `expires_in_secs` (int >= 1) |

## L3 · `network:write` (2 Tools)

| Tool | Required Args | Optional Args |
| :--- | :--- | :--- |
| `zt_create_network` | — | `name`, `private` (default `true`), `ip_pool_start`/`ip_pool_end`, `ip_assignment_pools`, `v4_auto_assign` (default `true`), `v6_mode` (`6plane`\|`rfc4193`\|`zt`\|`none`), `v6_assign_mode` (`{"6plane":bool,"rfc4193":bool,"zt":bool}`), `routes`, `dns` (obj or `null`), `mtu` (1280..10000), `enable_broadcast`, `multicast_limit`, `relays`, `auth_tokens` |
| `zt_update_network` | `nwid` | Same base fields as above (plus `v4_assign_mode`, `remote_trace_target`, `remote_trace_level`). **Note**: `rules`, `capabilities`, and `tags` require `zt_update_network_rules`. |

## L3 · `rules:write` (1 Tool)

| Tool | Required Args | Optional Args |
| :--- | :--- | :--- |
| `zt_update_network_rules` | `nwid` | At least one of `rules` (`object[]`), `capabilities` (`object[]`), `tags` (`object[]`) |

## L4 · `danger:delete` (2 Tools — Require User Confirmation)

| Tool | Required Args | Description |
| :--- | :--- | :--- |
| `zt_delete_member` | `nwid`, `member_id` | Permanently remove member record |
| `zt_delete_network` | `nwid` | Permanently delete network |

## L4 · `node:admin` (5 Tools — Require Confirmation on Destructive/Routing Ops)

| Tool | Required Args | Optional Args |
| :--- | :--- | :--- |
| `zt_orbit_moon` | `world_id` (10-hex) | `seed` (10-hex, defaults to `world_id`) |
| `zt_deorbit_moon` | `world_id` (10-hex) | — |
| `zt_join_host_network` | `nwid` (16-hex) | `allow_managed`, `allow_global`, `allow_default`, `allow_dns` |
| `zt_leave_host_network` | `nwid` (16-hex) | — |
| `zt_bond_rotate` | `peer` (10-hex) | — |

---

## Common Runbooks

### 1. Diagnose Relayed or Slow Members
1. `zt_list_networks` -> pick target `nwid`.
2. `zt_list_members '{"nwid":"<nwid>","status":"relay"}'` -> list relayed nodes and latencies.
3. `zt_get_peer '{"address":"<member_id>"}'` -> inspect active physical paths and `tunneled` flag.
4. `zt_list_moons` -> verify expected Moons are orbited on the host node.

### 2. Pre-authorize a Temporary Device (2h)
1. `zt_get_network '{"nwid":"<nwid>"}'` -> inspect IP pool bounds.
2. `zt_list_members '{"nwid":"<nwid>"}'` -> pick an unused IP.
3. `zt_authorize_member '{"nwid":"<nwid>","member_id":"<10-hex>","authorized":true,"name":"Temp Laptop","ip_assignments":["10.88.8.188"],"expires_in_secs":7200}'`.

### 3. Safely Update Multi-IP or DNS
- Read existing `ipAssignments` via `zt_get_member` before calling `zt_update_member` with the merged full array so existing IPs are never overwritten.
- To clear pushed DNS, pass `"dns": null` in `zt_update_network`.
