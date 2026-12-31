use axum::http::Method;
use serde::Serialize;

use crate::auth::AuthError;

pub const SCOPE_OBS_READ: &str = "obs:read";
pub const SCOPE_MEMBER_WRITE: &str = "member:write";
pub const SCOPE_NETWORK_WRITE: &str = "network:write";
pub const SCOPE_RULES_WRITE: &str = "rules:write";
pub const SCOPE_DANGER_DELETE: &str = "danger:delete";
pub const SCOPE_NODE_ADMIN: &str = "node:admin";

/// Canonical scopes in fixed display/normalization order.
pub const ALL_SCOPES: &[&str] = &[
    SCOPE_OBS_READ,
    SCOPE_MEMBER_WRITE,
    SCOPE_NETWORK_WRITE,
    SCOPE_RULES_WRITE,
    SCOPE_DANGER_DELETE,
    SCOPE_NODE_ADMIN,
];

pub const PRESET_L1: &[&str] = &[SCOPE_OBS_READ];
pub const PRESET_L2: &[&str] = &[SCOPE_OBS_READ, SCOPE_MEMBER_WRITE];
pub const PRESET_L3: &[&str] = &[SCOPE_OBS_READ, SCOPE_MEMBER_WRITE, SCOPE_NETWORK_WRITE];
pub const PRESET_L3_PLUS: &[&str] = &[
    SCOPE_OBS_READ,
    SCOPE_MEMBER_WRITE,
    SCOPE_NETWORK_WRITE,
    SCOPE_RULES_WRITE,
];
pub const PRESET_L4: &[&str] = ALL_SCOPES;

/// Backward-compatible expansion for legacy `"write"` scope (original 12 MCP tools).
const LEGACY_WRITE_EXPANSION: &[&str] = &[
    SCOPE_OBS_READ,
    SCOPE_MEMBER_WRITE,
    SCOPE_NETWORK_WRITE,
    SCOPE_DANGER_DELETE,
];

pub fn is_valid_nwid(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_valid_node_id(s: &str) -> bool {
    s.len() == 10 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Serialize, Clone, Debug)]
pub struct CapabilityInfo {
    pub id: &'static str,
    pub level: &'static str,
    pub name: &'static str,
    pub risk: &'static str,
    pub description: &'static str,
    pub tools: &'static [&'static str],
    #[serde(rename = "restRoutes")]
    pub rest_routes: &'static [&'static str],
}

#[derive(Serialize, Clone, Debug)]
pub struct CapabilityPreset {
    pub id: &'static str,
    pub level: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub scopes: &'static [&'static str],
}

pub fn capability_catalog() -> Vec<CapabilityInfo> {
    vec![
        CapabilityInfo {
            id: SCOPE_OBS_READ,
            level: "L1",
            name: "观测只读",
            risk: "low",
            description: "查询控制器与本机节点状态、网络/成员详情、对等节点延迟、Moon、宿主机网络、Bond 状态与 Prometheus 指标。",
            tools: &[
                "zt_controller_status",
                "zt_node_status",
                "zt_list_networks",
                "zt_get_network",
                "zt_list_members",
                "zt_get_member",
                "zt_list_peers",
                "zt_get_peer",
                "zt_list_moons",
                "zt_list_host_networks",
                "zt_bond_show",
                "zt_get_metrics",
            ],
            rest_routes: &[
                "GET /",
                "GET /status",
                "GET /health",
                "GET /network",
                "GET /network/{nwid}",
                "GET /network/{nwid}/member",
                "GET /network/{nwid}/member/{mid}",
                "GET /peer",
                "GET /peer/{addr}",
                "GET /moon",
                "GET /moon/{id}",
                "GET /host/network",
                "GET /host/network/{nwid}",
                "GET /bond/show/{peer}",
                "GET /metrics",
                "GET /unstable/controller/network",
                "GET /unstable/controller/network/{nwid}/member",
            ],
        },
        CapabilityInfo {
            id: SCOPE_MEMBER_WRITE,
            level: "L2",
            name: "成员运维",
            risk: "medium",
            description: "授权/取消授权成员、批量授权、修改备注、IP 分配、桥接模式、临时授权过期时间及成员标签/能力。",
            tools: &[
                "zt_authorize_member",
                "zt_update_member",
                "zt_batch_authorize_members",
            ],
            rest_routes: &["POST/PUT /network/{nwid}/member/{mid}"],
        },
        CapabilityInfo {
            id: SCOPE_NETWORK_WRITE,
            level: "L3",
            name: "网络配置",
            risk: "high",
            description: "创建网络及修改网络基础配置（名称、私有性、IPv4/IPv6、IP 池、路由、DNS、MTU、广播、中继与 authTokens）。不含流规则。",
            tools: &["zt_create_network", "zt_update_network"],
            rest_routes: &[
                "POST/PUT /network",
                "POST/PUT /network/{nwid}（不含 rules/capabilities/tags）",
            ],
        },
        CapabilityInfo {
            id: SCOPE_RULES_WRITE,
            level: "L3",
            name: "流规则与安全策略",
            risk: "high",
            description: "修改网络 Flow Rules 流规则引擎、capabilities 与 tags 安全策略定义。",
            tools: &["zt_update_network_rules"],
            rest_routes: &["POST/PUT /network/{nwid}（含 rules/capabilities/tags）"],
        },
        CapabilityInfo {
            id: SCOPE_DANGER_DELETE,
            level: "L4",
            name: "破坏性删除",
            risk: "critical",
            description: "删除网络或移除成员记录（不可逆操作）。",
            tools: &["zt_delete_member", "zt_delete_network"],
            rest_routes: &[
                "DELETE /network/{nwid}",
                "DELETE /network/{nwid}/member/{mid}",
            ],
        },
        CapabilityInfo {
            id: SCOPE_NODE_ADMIN,
            level: "L4",
            name: "宿主机节点与 Moon",
            risk: "critical",
            description: "控制宿主机 orbit/deorbit Moon、加入/退出网络及执行多路径 Bond 链路切换或 MTU 调整。",
            tools: &[
                "zt_orbit_moon",
                "zt_deorbit_moon",
                "zt_join_host_network",
                "zt_leave_host_network",
                "zt_bond_rotate",
            ],
            rest_routes: &[
                "POST/PUT/DELETE /moon/{id}",
                "POST/PUT/DELETE /host/network/{nwid}",
                "POST/PUT /bond/rotate/{peer}",
                "POST/PUT /bond/setmtu/...",
            ],
        },
    ]
}

pub fn capability_presets() -> Vec<CapabilityPreset> {
    vec![
        CapabilityPreset {
            id: "L1",
            level: "L1",
            name: "L1 仅观测",
            description: "仅查看状态、网络、成员、对等节点与指标",
            scopes: PRESET_L1,
        },
        CapabilityPreset {
            id: "L2",
            level: "L2",
            name: "L2 成员运维",
            description: "观测 + 成员审批、改名、IP 分配与限时授权",
            scopes: PRESET_L2,
        },
        CapabilityPreset {
            id: "L3",
            level: "L3",
            name: "L3 网络管控",
            description: "成员运维 + 创建与修改网络基础配置",
            scopes: PRESET_L3,
        },
        CapabilityPreset {
            id: "L3+",
            level: "L3",
            name: "L3+ 含流规则",
            description: "网络管控 + 修改 Flow Rules / Tags / Capabilities",
            scopes: PRESET_L3_PLUS,
        },
        CapabilityPreset {
            id: "L4",
            level: "L4",
            name: "L4 完全控制",
            description: "包含破坏性删除与宿主机节点 / Moon 管理",
            scopes: PRESET_L4,
        },
    ]
}

fn expand_scope_token(raw: &str) -> Option<&'static [&'static str]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(&[]);
    }
    match trimmed {
        SCOPE_OBS_READ | "read" => Some(&[SCOPE_OBS_READ]),
        SCOPE_MEMBER_WRITE => Some(&[SCOPE_MEMBER_WRITE]),
        SCOPE_NETWORK_WRITE => Some(&[SCOPE_NETWORK_WRITE]),
        SCOPE_RULES_WRITE => Some(&[SCOPE_RULES_WRITE]),
        SCOPE_DANGER_DELETE => Some(&[SCOPE_DANGER_DELETE]),
        SCOPE_NODE_ADMIN => Some(&[SCOPE_NODE_ADMIN]),
        "write" => Some(LEGACY_WRITE_EXPANSION),
        _ => match trimmed.to_ascii_lowercase().as_str() {
            "l1" => Some(PRESET_L1),
            "l2" => Some(PRESET_L2),
            "l3" => Some(PRESET_L3),
            "l3+" => Some(PRESET_L3_PLUS),
            "l4" | "all" | "*" => Some(PRESET_L4),
            _ => None,
        },
    }
}

fn canonicalize_flags(flags: [bool; 6]) -> Vec<String> {
    ALL_SCOPES
        .iter()
        .enumerate()
        .filter_map(|(i, s)| if flags[i] { Some((*s).to_string()) } else { None })
        .collect()
}

fn mark_scope(flags: &mut [bool; 6], scope: &str) {
    if let Some(pos) = ALL_SCOPES.iter().position(|s| *s == scope) {
        flags[pos] = true;
    }
}

pub fn normalize_scopes(raw: &[String], default_obs_if_empty: bool) -> Result<Vec<String>, AuthError> {
    let mut flags = [false; 6];
    for item in raw {
        let Some(expanded) = expand_scope_token(item) else {
            return Err(AuthError::BadRequest(format!(
                "不支持的能力权限: {}（支持 {} 或预设 L1/L2/L3/L3+/L4）",
                item.trim(),
                ALL_SCOPES.join(", ")
            )));
        };
        for s in expanded {
            mark_scope(&mut flags, s);
        }
    }
    let out = canonicalize_flags(flags);
    if out.is_empty() {
        if default_obs_if_empty {
            Ok(vec![SCOPE_OBS_READ.to_string()])
        } else {
            Err(AuthError::BadRequest("至少选择一项能力权限".to_string()))
        }
    } else {
        Ok(out)
    }
}

pub fn normalize_scopes_lossy(raw: &[String]) -> Vec<String> {
    let mut flags = [false; 6];
    for item in raw {
        if let Some(expanded) = expand_scope_token(item) {
            for s in expanded {
                mark_scope(&mut flags, s);
            }
        }
    }
    let out = canonicalize_flags(flags);
    if out.is_empty() {
        vec![SCOPE_OBS_READ.to_string()]
    } else {
        out
    }
}

pub fn default_legacy_api_key_scopes() -> Vec<String> {
    ALL_SCOPES.iter().map(|s| (*s).to_string()).collect()
}

pub fn highest_level(scopes: &[String]) -> &'static str {
    let has = |target: &str| scopes.iter().any(|s| s == target);
    if has(SCOPE_DANGER_DELETE) || has(SCOPE_NODE_ADMIN) {
        "L4"
    } else if has(SCOPE_NETWORK_WRITE) || has(SCOPE_RULES_WRITE) {
        "L3"
    } else if has(SCOPE_MEMBER_WRITE) {
        "L2"
    } else if has(SCOPE_OBS_READ) {
        "L1"
    } else {
        "L0"
    }
}

pub fn matched_preset(scopes: &[String]) -> Option<&'static str> {
    let eq = |preset: &[&str]| {
        scopes.len() == preset.len() && preset.iter().all(|p| scopes.iter().any(|s| s == p))
    };
    if eq(PRESET_L1) {
        Some("L1")
    } else if eq(PRESET_L2) {
        Some("L2")
    } else if eq(PRESET_L3) {
        Some("L3")
    } else if eq(PRESET_L3_PLUS) {
        Some("L3+")
    } else if eq(PRESET_L4) {
        Some("L4")
    } else {
        None
    }
}

pub fn normalize_allowed_networks(raw: &[String]) -> Result<Vec<String>, AuthError> {
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            continue;
        }
        if !is_valid_nwid(&trimmed) {
            return Err(AuthError::BadRequest(format!(
                "无效的网络 ID: {}（须为 16 位十六进制字符）",
                item.trim()
            )));
        }
        if !out.contains(&trimmed) {
            out.push(trimmed);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyAuthRejection {
    BadRequest(&'static str),
    Forbidden(&'static str),
}

fn body_has_rules_fields(body: &[u8]) -> Result<bool, ProxyAuthRejection> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(false);
    }
    let val: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| ProxyAuthRejection::BadRequest("invalid JSON body"))?;
    let Some(obj) = val.as_object() else {
        return Ok(false);
    };
    Ok(obj.contains_key("rules")
        || obj.contains_key("capabilities")
        || obj.contains_key("tags"))
}

fn is_valid_bond_mtu_path(segs: &[&str]) -> bool {
    if segs.len() != 5 || segs[0] != "bond" || segs[1] != "setmtu" {
        return false;
    }
    let mtu_ok = !segs[2].is_empty()
        && segs[2].len() <= 6
        && segs[2].bytes().all(|b| b.is_ascii_digit());
    let iface_ok = !segs[3].is_empty()
        && segs[3].len() <= 16
        && segs[3]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let ip_ok = !segs[4].is_empty()
        && segs[4].len() <= 39
        && segs[4]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':');
    mtu_ok && iface_ok && ip_ok
}

/// Computes required capability scopes and optional target controller network ID
/// for a proxied request under `/api/controller/<path>`.
pub fn required_proxy_scopes(
    method: &Method,
    path: &str,
    body: &[u8],
) -> Result<(Vec<&'static str>, Option<String>), ProxyAuthRejection> {
    let trimmed = path.trim_end_matches('/');
    if trimmed == "/config" || trimmed.starts_with("/config/") {
        return Err(ProxyAuthRejection::Forbidden(
            "access to controller /config is disabled",
        ));
    }

    let segs: Vec<&str> = if trimmed.is_empty() {
        vec![]
    } else {
        trimmed.trim_start_matches('/').split('/').collect()
    };

    match *method {
        Method::GET => match segs.as_slice() {
            [] | ["status"] | ["health"] | ["peer"] | ["moon"] | ["host", "network"] => {
                Ok((vec![SCOPE_OBS_READ], None))
            }
            ["network"] | ["unstable", "controller", "network"] | ["metrics"] => {
                Ok((vec![SCOPE_OBS_READ], None))
            }
            ["peer", addr] if is_valid_node_id(addr) => Ok((vec![SCOPE_OBS_READ], None)),
            ["moon", id] if is_valid_node_id(id) => Ok((vec![SCOPE_OBS_READ], None)),
            ["host", "network", nwid] if is_valid_nwid(nwid) => Ok((vec![SCOPE_OBS_READ], None)),
            ["bond", "show", peer] if is_valid_node_id(peer) => Ok((vec![SCOPE_OBS_READ], None)),
            ["network", nwid] if is_valid_nwid(nwid) => {
                Ok((vec![SCOPE_OBS_READ], Some((*nwid).to_ascii_lowercase())))
            }
            ["network", nwid, "member"] if is_valid_nwid(nwid) => {
                Ok((vec![SCOPE_OBS_READ], Some((*nwid).to_ascii_lowercase())))
            }
            ["network", nwid, "member", mid] if is_valid_nwid(nwid) && is_valid_node_id(mid) => {
                Ok((vec![SCOPE_OBS_READ], Some((*nwid).to_ascii_lowercase())))
            }
            ["unstable", "controller", "network", nwid, "member"] if is_valid_nwid(nwid) => {
                Ok((vec![SCOPE_OBS_READ], Some((*nwid).to_ascii_lowercase())))
            }
            _ => Err(ProxyAuthRejection::Forbidden(
                "endpoint is not permitted for API key access",
            )),
        },
        Method::POST | Method::PUT => match segs.as_slice() {
            ["network", nwid, "member", mid] if is_valid_nwid(nwid) && is_valid_node_id(mid) => {
                Ok((vec![SCOPE_MEMBER_WRITE], Some((*nwid).to_ascii_lowercase())))
            }
            ["network"] => {
                let mut req = vec![SCOPE_NETWORK_WRITE];
                if body_has_rules_fields(body)? {
                    req.push(SCOPE_RULES_WRITE);
                }
                Ok((req, None))
            }
            ["network", nwid] if is_valid_nwid(nwid) => {
                let mut req = vec![SCOPE_NETWORK_WRITE];
                if body_has_rules_fields(body)? {
                    req.push(SCOPE_RULES_WRITE);
                }
                Ok((req, Some((*nwid).to_ascii_lowercase())))
            }
            ["moon", id] if is_valid_node_id(id) => Ok((vec![SCOPE_NODE_ADMIN], None)),
            ["host", "network", nwid] if is_valid_nwid(nwid) => Ok((vec![SCOPE_NODE_ADMIN], None)),
            ["bond", "rotate", peer] if is_valid_node_id(peer) => {
                Ok((vec![SCOPE_NODE_ADMIN], None))
            }
            _ if is_valid_bond_mtu_path(&segs) => Ok((vec![SCOPE_NODE_ADMIN], None)),
            _ => Err(ProxyAuthRejection::Forbidden(
                "endpoint is not permitted for API key access",
            )),
        },
        Method::DELETE => match segs.as_slice() {
            ["network", nwid] if is_valid_nwid(nwid) => {
                Ok((vec![SCOPE_DANGER_DELETE], Some((*nwid).to_ascii_lowercase())))
            }
            ["network", nwid, "member", mid] if is_valid_nwid(nwid) && is_valid_node_id(mid) => {
                Ok((vec![SCOPE_DANGER_DELETE], Some((*nwid).to_ascii_lowercase())))
            }
            ["moon", id] if is_valid_node_id(id) => Ok((vec![SCOPE_NODE_ADMIN], None)),
            ["host", "network", nwid] if is_valid_nwid(nwid) => Ok((vec![SCOPE_NODE_ADMIN], None)),
            _ => Err(ProxyAuthRejection::Forbidden(
                "endpoint is not permitted for API key access",
            )),
        },
        _ => Err(ProxyAuthRejection::Forbidden(
            "HTTP method is not permitted for API key access",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn normalize_scopes_aliases_presets_and_dedup() {
        assert_eq!(
            normalize_scopes(&[], true).unwrap(),
            vec!["obs:read".to_string()]
        );
        assert!(matches!(
            normalize_scopes(&[], false),
            Err(AuthError::BadRequest(_))
        ));
        assert_eq!(
            normalize_scopes(&s(&["read"]), false).unwrap(),
            vec!["obs:read".to_string()]
        );
        assert_eq!(
            normalize_scopes(&s(&["write"]), false).unwrap(),
            s(&["obs:read", "member:write", "network:write", "danger:delete"])
        );
        assert_eq!(
            normalize_scopes(&s(&["l3+"]), false).unwrap(),
            s(&["obs:read", "member:write", "network:write", "rules:write"])
        );
        assert_eq!(
            normalize_scopes(&s(&["ALL"]), false).unwrap(),
            default_legacy_api_key_scopes()
        );
        // Custom combination normalized in canonical order.
        let custom = normalize_scopes(&s(&["node:admin", "obs:read", "node:admin"]), false).unwrap();
        assert_eq!(custom, s(&["obs:read", "node:admin"]));
        assert_eq!(highest_level(&custom), "L4");
        assert_eq!(matched_preset(&custom), None);

        assert_eq!(matched_preset(&s(&["obs:read"])), Some("L1"));
        assert_eq!(
            matched_preset(&s(&["obs:read", "member:write"])),
            Some("L2")
        );
        assert_eq!(
            matched_preset(&s(&["obs:read", "member:write", "network:write"])),
            Some("L3")
        );
        assert_eq!(
            matched_preset(&s(&[
                "obs:read",
                "member:write",
                "network:write",
                "rules:write"
            ])),
            Some("L3+")
        );
        assert_eq!(matched_preset(&default_legacy_api_key_scopes()), Some("L4"));

        assert!(matches!(
            normalize_scopes(&s(&["bogus:perm"]), false),
            Err(AuthError::BadRequest(_))
        ));
    }

    #[test]
    fn allowed_networks_validation() {
        let nets = normalize_allowed_networks(&s(&[
            "8056C2E21C000001",
            "8056c2e21c000001",
            "  ",
            "8056c2e21c000002",
        ]))
        .unwrap();
        assert_eq!(nets, s(&["8056c2e21c000001", "8056c2e21c000002"]));
        assert!(matches!(
            normalize_allowed_networks(&s(&["../bad"])),
            Err(AuthError::BadRequest(_))
        ));
    }

    #[test]
    fn required_proxy_scopes_covers_routes_and_rules_escalation() {
        let nwid = "8056C2E21C000001";
        let mid = "abcdef1234";

        assert_eq!(
            required_proxy_scopes(&Method::GET, "", b"").unwrap(),
            (vec![SCOPE_OBS_READ], None)
        );
        assert_eq!(
            required_proxy_scopes(&Method::GET, "/status", b"").unwrap(),
            (vec![SCOPE_OBS_READ], None)
        );
        assert_eq!(
            required_proxy_scopes(&Method::GET, "/metrics", b"").unwrap(),
            (vec![SCOPE_OBS_READ], None)
        );
        assert_eq!(
            required_proxy_scopes(&Method::GET, "/unstable/controller/network", b"").unwrap(),
            (vec![SCOPE_OBS_READ], None)
        );
        assert_eq!(
            required_proxy_scopes(
                &Method::GET,
                &format!("/unstable/controller/network/{nwid}/member"),
                b""
            )
            .unwrap(),
            (vec![SCOPE_OBS_READ], Some(nwid.to_ascii_lowercase()))
        );
        assert_eq!(
            required_proxy_scopes(
                &Method::POST,
                &format!("/network/{nwid}/member/{mid}"),
                br#"{"authorized":true}"#
            )
            .unwrap(),
            (vec![SCOPE_MEMBER_WRITE], Some(nwid.to_ascii_lowercase()))
        );
        assert_eq!(
            required_proxy_scopes(&Method::POST, &format!("/network/{nwid}"), br#"{"name":"x"}"#)
                .unwrap(),
            (vec![SCOPE_NETWORK_WRITE], Some(nwid.to_ascii_lowercase()))
        );
        assert_eq!(
            required_proxy_scopes(
                &Method::POST,
                &format!("/network/{nwid}"),
                br#"{"rules":[]}"#
            )
            .unwrap(),
            (
                vec![SCOPE_NETWORK_WRITE, SCOPE_RULES_WRITE],
                Some(nwid.to_ascii_lowercase())
            )
        );
        assert_eq!(
            required_proxy_scopes(&Method::POST, "/network", br#"{"tags":[]}"#).unwrap(),
            (vec![SCOPE_NETWORK_WRITE, SCOPE_RULES_WRITE], None)
        );
        assert!(matches!(
            required_proxy_scopes(&Method::POST, &format!("/network/{nwid}"), b"{not-json"),
            Err(ProxyAuthRejection::BadRequest(_))
        ));
        assert_eq!(
            required_proxy_scopes(&Method::DELETE, &format!("/network/{nwid}"), b"").unwrap(),
            (vec![SCOPE_DANGER_DELETE], Some(nwid.to_ascii_lowercase()))
        );
        assert_eq!(
            required_proxy_scopes(
                &Method::DELETE,
                &format!("/network/{nwid}/member/{mid}"),
                b""
            )
            .unwrap(),
            (vec![SCOPE_DANGER_DELETE], Some(nwid.to_ascii_lowercase()))
        );
        assert_eq!(
            required_proxy_scopes(&Method::POST, "/moon/0123456789", b"{}").unwrap(),
            (vec![SCOPE_NODE_ADMIN], None)
        );
        assert_eq!(
            required_proxy_scopes(&Method::DELETE, &format!("/host/network/{nwid}"), b"").unwrap(),
            (vec![SCOPE_NODE_ADMIN], None)
        );
        assert_eq!(
            required_proxy_scopes(&Method::POST, "/bond/rotate/abcdef1234", b"").unwrap(),
            (vec![SCOPE_NODE_ADMIN], None)
        );
        assert_eq!(
            required_proxy_scopes(&Method::POST, "/bond/setmtu/1400/eth0/192.168.1.1", b"")
                .unwrap(),
            (vec![SCOPE_NODE_ADMIN], None)
        );
        assert!(matches!(
            required_proxy_scopes(&Method::GET, "/config", b""),
            Err(ProxyAuthRejection::Forbidden(_))
        ));
        assert!(matches!(
            required_proxy_scopes(&Method::POST, "/config/settings", b"{}"),
            Err(ProxyAuthRejection::Forbidden(_))
        ));
    }
}
