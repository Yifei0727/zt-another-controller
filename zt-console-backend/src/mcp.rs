use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use serde_json::{json, Map, Value};

use crate::auth::AuthError;
use crate::capabilities::{
    is_valid_node_id, is_valid_nwid, SCOPE_DANGER_DELETE, SCOPE_MEMBER_WRITE, SCOPE_NETWORK_WRITE,
    SCOPE_NODE_ADMIN, SCOPE_OBS_READ, SCOPE_RULES_WRITE,
};
use crate::mcp_auth::McpAuthContext;
use crate::AppState;

const SUPPORTED_LEGACY_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const SUPPORTED_DISCOVER_VERSIONS: &[&str] = &["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-11-25";

// ============================================================================
// HTTP 鉴权与响应辅助
// ============================================================================

fn extract_bearer_only(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let tok = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?
        .trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

fn extract_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))?
        .trim();
    let decoded = B64_STD.decode(b64).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

fn no_store_json(status: StatusCode, body: Value) -> Response {
    let mut r = Json(body).into_response();
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    r
}

fn mcp_unauthorized() -> Response {
    let mut r = no_store_json(
        StatusCode::UNAUTHORIZED,
        json!({
            "error": "unauthorized",
            "message": "valid MCP access token required"
        }),
    );
    r.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static(
            r#"Bearer error="invalid_token", error_description="valid MCP access token required""#,
        ),
    );
    r
}

fn token_auth_error(err: AuthError) -> Response {
    let (status, code, desc) = match err {
        AuthError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, "invalid_grant", m),
        AuthError::BadRequest(m) => (StatusCode::BAD_REQUEST, "invalid_request", m),
        AuthError::CredentialNotFound(m) => (StatusCode::NOT_FOUND, "not_found", m),
        AuthError::Conflict(m) => (StatusCode::CONFLICT, "conflict", m),
        AuthError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, "server_error", m),
    };
    no_store_json(
        status,
        json!({
            "error": code,
            "error_description": desc,
        }),
    )
}

fn percent_decode_form(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_form_params(body: &[u8]) -> HashMap<String, String> {
    let text = String::from_utf8_lossy(body);
    let mut map = HashMap::new();
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode_form(k), percent_decode_form(v));
    }
    map
}

fn parse_token_params(headers: &HeaderMap, body: &[u8]) -> HashMap<String, String> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.contains("application/x-www-form-urlencoded") {
        return parse_form_params(body);
    }
    if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(body) {
        let mut map = HashMap::new();
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                map.insert(k, s.to_string());
            }
        }
        return map;
    }
    if !body.is_empty() && body.contains(&b'=') {
        return parse_form_params(body);
    }
    HashMap::new()
}

// ============================================================================
// Token 签发 / 刷新 / 吊销 HTTP 接口
// ============================================================================

pub async fn mcp_token_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = parse_token_params(&headers, &body);
    let basic = extract_basic_auth(&headers);

    let ak = params
        .get("ak")
        .or_else(|| params.get("client_id"))
        .cloned()
        .or_else(|| basic.as_ref().map(|(u, _)| u.clone()));
    let sk = params
        .get("sk")
        .or_else(|| params.get("client_secret"))
        .cloned()
        .or_else(|| basic.as_ref().map(|(_, p)| p.clone()));
    let refresh_tok = params.get("refresh_token").cloned();

    let grant = params.get("grant_type").map(|s| s.as_str()).unwrap_or_else(|| {
        if refresh_tok.is_some() {
            "refresh_token"
        } else if ak.is_some() && sk.is_some() {
            "client_credentials"
        } else {
            ""
        }
    });

    match grant {
        "client_credentials" => {
            let (Some(ak), Some(sk)) = (ak, sk) else {
                return no_store_json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_request",
                        "error_description": "ak/client_id and sk/client_secret are required"
                    }),
                );
            };
            match st.mcp_auth.exchange_ak_sk(&ak, &sk) {
                Ok(pair) => no_store_json(StatusCode::OK, json!(pair)),
                Err(e) => token_auth_error(e),
            }
        }
        "refresh_token" => {
            let Some(rt) = refresh_tok else {
                return no_store_json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_request",
                        "error_description": "refresh_token is required"
                    }),
                );
            };
            match st.mcp_auth.refresh_access_token(&rt, ak.as_deref()) {
                Ok(pair) => no_store_json(StatusCode::OK, json!(pair)),
                Err(e) => token_auth_error(e),
            }
        }
        _ => no_store_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "unsupported_grant_type",
                "error_description": "supported grant_type values: client_credentials, refresh_token"
            }),
        ),
    }
}

pub async fn mcp_refresh_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = parse_token_params(&headers, &body);
    let ak = params
        .get("ak")
        .or_else(|| params.get("client_id"))
        .map(|s| s.as_str());
    let Some(rt) = params.get("refresh_token") else {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_request",
                "error_description": "refresh_token is required"
            }),
        );
    };
    match st.mcp_auth.refresh_access_token(rt, ak) {
        Ok(pair) => no_store_json(StatusCode::OK, json!(pair)),
        Err(e) => token_auth_error(e),
    }
}

pub async fn mcp_revoke_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = parse_token_params(&headers, &body);
    let tok = params
        .get("token")
        .cloned()
        .or_else(|| extract_bearer_only(&headers));
    if let Some(t) = tok {
        st.mcp_auth.revoke_token(&t);
    }
    no_store_json(StatusCode::OK, json!({ "ok": true }))
}

// ============================================================================
// MCP Streamable HTTP 入口（仅接受 Bearer ztma_ 访问令牌）
// ============================================================================

pub async fn mcp_method_not_allowed() -> Response {
    let mut r = (StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed").into_response();
    r.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST"));
    r
}

pub async fn mcp_post_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // 严格仅接受 Authorization: Bearer ztma_...，绝不接受浏览器 Cookie 或旧 ztk_ API Key。
    let Some(tok) = extract_bearer_only(&headers) else {
        return mcp_unauthorized();
    };
    let Some(ctx) = st.mcp_auth.verify_access_token(&tok) else {
        return mcp_unauthorized();
    };

    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return Json(json_rpc_error(Value::Null, -32700, "Parse error")).into_response();
        }
    };

    match parsed {
        Value::Array(items) => {
            if items.is_empty() {
                return Json(json_rpc_error(Value::Null, -32600, "Invalid Request"))
                    .into_response();
            }
            let mut responses = Vec::new();
            for item in items {
                if let Some(resp) = handle_rpc_value(&st, &ctx, item).await {
                    responses.push(resp);
                }
            }
            if responses.is_empty() {
                StatusCode::ACCEPTED.into_response()
            } else {
                Json(Value::Array(responses)).into_response()
            }
        }
        single => match handle_rpc_value(&st, &ctx, single).await {
            Some(resp) => Json(resp).into_response(),
            None => StatusCode::ACCEPTED.into_response(),
        },
    }
}

fn json_rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn json_rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    })
}

async fn handle_rpc_value(st: &AppState, ctx: &McpAuthContext, msg: Value) -> Option<Value> {
    let obj = match msg.as_object() {
        Some(o) => o,
        None => return Some(json_rpc_error(Value::Null, -32600, "Invalid Request")),
    };

    let id_opt = obj.get("id").cloned();
    let method = match obj.get("method").and_then(|v| v.as_str()) {
        Some(m) => m,
        None => {
            return id_opt.map(|id| json_rpc_error(id, -32600, "Invalid Request"));
        }
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Object(Map::new()));

    // 通知（无 id），如 notifications/initialized -> 202 Accepted。
    let Some(id) = id_opt else {
        return None;
    };

    Some(handle_rpc(st, ctx, id, method, params).await)
}

async fn handle_rpc(
    st: &AppState,
    ctx: &McpAuthContext,
    id: Value,
    method: &str,
    params: Value,
) -> Value {
    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let chosen = if SUPPORTED_LEGACY_VERSIONS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL_VERSION
            };
            let net_scope = if ctx.allowed_networks.is_empty() {
                "all networks".to_string()
            } else {
                format!("restricted to [{}]", ctx.allowed_networks.join(", "))
            };
            let instructions = format!(
                "ZeroTier self-hosted controller MCP server for client '{}' (max level: {}, scopes: [{}], network scope: {}). Each tool description is prefixed with its required level and scope.",
                ctx.client_name,
                ctx.level(),
                ctx.scopes.join(", "),
                net_scope
            );
            json_rpc_result(
                id,
                json!({
                    "protocolVersion": chosen,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "zt-another-controller",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": instructions
                }),
            )
        }
        "server/discover" => json_rpc_result(
            id,
            json!({
                "supportedVersions": SUPPORTED_DISCOVER_VERSIONS,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "zt-another-controller",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => json_rpc_result(id, json!({})),
        "tools/list" => {
            let tools = list_tools(ctx);
            json_rpc_result(id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let name = match params.get("name").and_then(|v| v.as_str()) {
                Some(n) => n,
                None => return json_rpc_error(id, -32602, "missing tool name"),
            };
            let args = params
                .get("arguments")
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            let result = call_tool(st, ctx, name, &args).await;
            json_rpc_result(id, result)
        }
        _ => json_rpc_error(id, -32601, format!("Method not found: {method}")),
    }
}

// ============================================================================
// 工具注册表与校验
// ============================================================================

#[cfg(test)]
pub fn is_valid_member_id(s: &str) -> bool {
    is_valid_node_id(s)
}

struct ToolSpec {
    name: &'static str,
    scope: &'static str,
    level: &'static str,
    description: &'static str,
    schema: Value,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
}

impl ToolSpec {
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "description": format!("[{} · {}] {}", self.level, self.scope, self.description),
            "inputSchema": self.schema,
            "annotations": {
                "readOnlyHint": self.read_only,
                "destructiveHint": self.destructive,
                "idempotentHint": self.idempotent,
            }
        })
    }
}

fn tool_registry() -> Vec<ToolSpec> {
    vec![
        // ---- L1: obs:read (12 tools) ----
        ToolSpec {
            name: "zt_controller_status",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "Get ZeroTier controller API status, database readiness, and authoritative node address.",
            schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_node_status",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "Get local ZeroTier node /status and optional /health info (version, online, tcpFallbackActive, planet).",
            schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_list_networks",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "List ZeroTier networks managed by this controller (filtered by allowedNetworks when restricted).",
            schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_get_network",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "Get detailed configuration for a single ZeroTier network by 16-hex network ID.",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string", "description": "16-hex ZeroTier network ID" }
                },
                "required": ["nwid"],
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_list_members",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "List members in a ZeroTier network, enriched with online/relay/offline status, latency, and client version (with offline fallback).",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string", "description": "16-hex ZeroTier network ID" },
                    "authorized": { "type": "boolean", "description": "Optional filter by authorization status" },
                    "status": { "type": "string", "enum": ["online", "relay", "offline"], "description": "Optional filter by derived connection status" },
                    "search": { "type": "string", "description": "Optional case-insensitive filter on name, id, IP, or version" }
                },
                "required": ["nwid"],
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_get_member",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "Get detailed info for a specific network member, enriched with /peer status, latency, and client version.",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string", "description": "16-hex ZeroTier network ID" },
                    "member_id": { "type": "string", "description": "10-hex ZeroTier node address" }
                },
                "required": ["nwid", "member_id"],
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_list_peers",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "List ZeroTier peers seen by the controller host, optionally filtered by online status or role.",
            schema: json!({
                "type": "object",
                "properties": {
                    "online_only": { "type": "boolean", "description": "If true, return only online or relayed peers" },
                    "role": { "type": "string", "enum": ["LEAF", "MOON", "PLANET"], "description": "Optional peer role filter" }
                },
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_get_peer",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "Get live connection paths, latency, role, and bonding details for a single peer address.",
            schema: json!({
                "type": "object",
                "properties": {
                    "address": { "type": "string", "description": "10-hex ZeroTier node address" }
                },
                "required": ["address"],
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_list_moons",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "List moons currently configured on the host ZeroTier node.",
            schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_list_host_networks",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "List networks that the host ZeroTier node itself has joined (client view).",
            schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_bond_show",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "Show multipath bonding status for a specific peer node.",
            schema: json!({
                "type": "object",
                "properties": {
                    "peer": { "type": "string", "description": "10-hex ZeroTier peer address" }
                },
                "required": ["peer"],
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_get_metrics",
            scope: SCOPE_OBS_READ,
            level: "L1",
            description: "Fetch and summarize Prometheus metrics from /metrics (controller counts, packet/error/data totals).",
            schema: json!({
                "type": "object",
                "properties": {
                    "include_raw": { "type": "boolean", "description": "Include raw Prometheus text (capped at 64 KiB)" }
                },
                "additionalProperties": false
            }),
            read_only: true,
            destructive: false,
            idempotent: true,
        },
        // ---- L2: member:write (3 tools) ----
        ToolSpec {
            name: "zt_authorize_member",
            scope: SCOPE_MEMBER_WRITE,
            level: "L2",
            description: "Authorize or deauthorize a member in a network, optionally pre-creating it or setting name, IPs, and expiry.",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string" },
                    "member_id": { "type": "string" },
                    "authorized": { "type": "boolean" },
                    "name": { "type": "string" },
                    "ip_assignments": { "type": "array", "items": { "type": "string" } },
                    "authentication_expiry_time": { "type": "integer", "description": "Absolute epoch ms expiry (0 disables expiry)" },
                    "expires_in_secs": { "type": "integer", "minimum": 1, "description": "Relative expiry duration from now in seconds" }
                },
                "required": ["nwid", "member_id", "authorized"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_update_member",
            scope: SCOPE_MEMBER_WRITE,
            level: "L2",
            description: "Update member fields including name, IP assignments, bridge, auto-assign, expiry, tags, capabilities, and remote trace.",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string" },
                    "member_id": { "type": "string" },
                    "name": { "type": "string" },
                    "authorized": { "type": "boolean" },
                    "ip_assignments": { "type": "array", "items": { "type": "string" } },
                    "active_bridge": { "type": "boolean" },
                    "no_auto_assign_ips": { "type": "boolean" },
                    "authentication_expiry_time": { "type": "integer" },
                    "expires_in_secs": { "type": "integer", "minimum": 1 },
                    "authentication_url": { "type": "string" },
                    "tags": {
                        "type": "array",
                        "items": {
                            "type": "array",
                            "items": { "type": "integer" },
                            "minItems": 2,
                            "maxItems": 2
                        }
                    },
                    "capabilities": { "type": "array", "items": { "type": "integer" } },
                    "remote_trace_target": { "type": "string", "description": "10-hex target node ID, or empty string to clear" },
                    "remote_trace_level": { "type": "integer" }
                },
                "required": ["nwid", "member_id"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_batch_authorize_members",
            scope: SCOPE_MEMBER_WRITE,
            level: "L2",
            description: "Batch authorize or deauthorize 1..100 members in a network with optional relative expiry.",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string" },
                    "member_ids": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": 100
                    },
                    "authorized": { "type": "boolean" },
                    "expires_in_secs": { "type": "integer", "minimum": 1 }
                },
                "required": ["nwid", "member_ids", "authorized"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            idempotent: true,
        },
        // ---- L3: network:write (2 tools) ----
        ToolSpec {
            name: "zt_create_network",
            scope: SCOPE_NETWORK_WRITE,
            level: "L3",
            description: "Create a new ZeroTier network on this controller (denied if allowedNetworks restriction is set).",
            schema: json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "private": { "type": "boolean", "default": true },
                    "ip_pool_start": { "type": "string" },
                    "ip_pool_end": { "type": "string" },
                    "ip_assignment_pools": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "ipRangeStart": { "type": "string" },
                                "ipRangeEnd": { "type": "string" }
                            },
                            "required": ["ipRangeStart", "ipRangeEnd"]
                        }
                    },
                    "v4_auto_assign": { "type": "boolean", "default": true },
                    "v6_mode": { "type": "string", "enum": ["6plane", "rfc4193", "zt", "none"] },
                    "v6_assign_mode": {
                        "type": "object",
                        "properties": {
                            "6plane": { "type": "boolean" },
                            "rfc4193": { "type": "boolean" },
                            "zt": { "type": "boolean" }
                        }
                    },
                    "routes": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "target": { "type": "string" },
                                "via": { "type": ["string", "null"] }
                            },
                            "required": ["target"]
                        }
                    },
                    "dns": {
                        "type": ["object", "null"],
                        "properties": {
                            "domain": { "type": "string" },
                            "servers": { "type": "array", "items": { "type": "string" } }
                        }
                    },
                    "mtu": { "type": "integer", "minimum": 1280, "maximum": 10000 },
                    "enable_broadcast": { "type": "boolean" },
                    "multicast_limit": { "type": "integer", "minimum": 0 },
                    "relays": { "type": "array", "items": { "type": "string" } },
                    "auth_tokens": { "type": "object" }
                },
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            idempotent: false,
        },
        ToolSpec {
            name: "zt_update_network",
            scope: SCOPE_NETWORK_WRITE,
            level: "L3",
            description: "Update base network settings (merged with existing config). Rules/capabilities/tags require zt_update_network_rules.",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string" },
                    "name": { "type": "string" },
                    "private": { "type": "boolean" },
                    "ip_assignment_pools": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "ipRangeStart": { "type": "string" },
                                "ipRangeEnd": { "type": "string" }
                            },
                            "required": ["ipRangeStart", "ipRangeEnd"]
                        }
                    },
                    "routes": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "target": { "type": "string" },
                                "via": { "type": ["string", "null"] }
                            },
                            "required": ["target"]
                        }
                    },
                    "dns": {
                        "type": ["object", "null"],
                        "description": "Pass null to clear DNS (converted to empty domain/servers object)",
                        "properties": {
                            "domain": { "type": "string" },
                            "servers": { "type": "array", "items": { "type": "string" } }
                        }
                    },
                    "v4_assign_mode": { "type": "object" },
                    "v6_assign_mode": { "type": "object" },
                    "mtu": { "type": "integer", "minimum": 1280, "maximum": 10000 },
                    "enable_broadcast": { "type": "boolean" },
                    "multicast_limit": { "type": "integer", "minimum": 0 },
                    "relays": { "type": "array", "items": { "type": "string" } },
                    "auth_tokens": { "type": "object" },
                    "remote_trace_target": { "type": "string", "description": "10-hex target node ID, or empty string to clear" },
                    "remote_trace_level": { "type": "integer" }
                },
                "required": ["nwid"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            idempotent: true,
        },
        // ---- L3: rules:write (1 tool) ----
        ToolSpec {
            name: "zt_update_network_rules",
            scope: SCOPE_RULES_WRITE,
            level: "L3",
            description: "Update compiled ZeroTier flow rules, capabilities, and/or tags on a network (merged with existing config).",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string" },
                    "rules": { "type": "array", "items": { "type": "object" } },
                    "capabilities": { "type": "array", "items": { "type": "object" } },
                    "tags": { "type": "array", "items": { "type": "object" } }
                },
                "required": ["nwid"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            idempotent: true,
        },
        // ---- L4: danger:delete (2 tools) ----
        ToolSpec {
            name: "zt_delete_member",
            scope: SCOPE_DANGER_DELETE,
            level: "L4",
            description: "Permanently remove a member record from a ZeroTier network.",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string" },
                    "member_id": { "type": "string" }
                },
                "required": ["nwid", "member_id"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: true,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_delete_network",
            scope: SCOPE_DANGER_DELETE,
            level: "L4",
            description: "Permanently delete a ZeroTier network from the controller.",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string" }
                },
                "required": ["nwid"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: true,
            idempotent: true,
        },
        // ---- L4: node:admin (5 tools) ----
        ToolSpec {
            name: "zt_orbit_moon",
            scope: SCOPE_NODE_ADMIN,
            level: "L4",
            description: "Orbit (attach) a moon world on the host ZeroTier node.",
            schema: json!({
                "type": "object",
                "properties": {
                    "world_id": { "type": "string", "description": "10-hex moon world ID" },
                    "seed": { "type": "string", "description": "Optional 10-hex seed node ID (defaults to world_id)" }
                },
                "required": ["world_id"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_deorbit_moon",
            scope: SCOPE_NODE_ADMIN,
            level: "L4",
            description: "Deorbit (detach) a moon world from the host ZeroTier node.",
            schema: json!({
                "type": "object",
                "properties": {
                    "world_id": { "type": "string", "description": "10-hex moon world ID" }
                },
                "required": ["world_id"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: true,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_join_host_network",
            scope: SCOPE_NODE_ADMIN,
            level: "L4",
            description: "Join or update client flags for a network on the host ZeroTier node.",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string" },
                    "allow_managed": { "type": "boolean" },
                    "allow_global": { "type": "boolean" },
                    "allow_default": { "type": "boolean" },
                    "allow_dns": { "type": "boolean" }
                },
                "required": ["nwid"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_leave_host_network",
            scope: SCOPE_NODE_ADMIN,
            level: "L4",
            description: "Leave a network on the host ZeroTier node.",
            schema: json!({
                "type": "object",
                "properties": {
                    "nwid": { "type": "string" }
                },
                "required": ["nwid"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: true,
            idempotent: true,
        },
        ToolSpec {
            name: "zt_bond_rotate",
            scope: SCOPE_NODE_ADMIN,
            level: "L4",
            description: "Force-rotate active multipath bonding link for a peer node.",
            schema: json!({
                "type": "object",
                "properties": {
                    "peer": { "type": "string", "description": "10-hex ZeroTier peer address" }
                },
                "required": ["peer"],
                "additionalProperties": false
            }),
            read_only: false,
            destructive: false,
            idempotent: false,
        },
    ]
}

fn list_tools(ctx: &McpAuthContext) -> Vec<Value> {
    tool_registry()
        .into_iter()
        .filter(|spec| {
            ctx.has_scope(spec.scope)
                && (spec.name != "zt_create_network" || ctx.can_create_network())
        })
        .map(|spec| spec.to_json())
        .collect()
}

fn tool_ok(data: Value) -> Value {
    let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": data,
        "isError": false,
    })
}

fn tool_err(msg: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg.into() }],
        "isError": true,
    })
}

async fn zt_request(
    st: &AppState,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, String> {
    let url = format!("{}{}", st.controller_url.trim_end_matches('/'), path);
    let mut rb = st
        .http_client
        .request(method, &url)
        .header("X-ZT1-Auth", &st.controller_token);
    if let Some(b) = body {
        rb = rb
            .header(header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&b).map_err(|e| e.to_string())?);
    }
    let resp = rb
        .send()
        .await
        .map_err(|e| format!("controller unreachable: {e}"))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("failed reading controller response: {e}"))?;
    if !status.is_success() {
        let text = String::from_utf8_lossy(&bytes);
        return Err(format!("controller returned HTTP {status}: {text}"));
    }
    if bytes.is_empty() {
        return Ok(json!({ "ok": true }));
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON from controller: {e}"))
}

async fn zt_request_text(st: &AppState, method: Method, path: &str) -> Result<(StatusCode, String), String> {
    let url = format!("{}{}", st.controller_url.trim_end_matches('/'), path);
    let resp = st
        .http_client
        .request(method, &url)
        .header("X-ZT1-Auth", &st.controller_token)
        .send()
        .await
        .map_err(|e| format!("controller unreachable: {e}"))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("failed reading controller response: {e}"))?;
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

fn parse_prometheus_metrics(text: &str) -> Value {
    let scalar_names = [
        "controller_network_count",
        "controller_member_count",
        "controller_network_change_count",
        "controller_member_change_count",
        "controller_member_auth_count",
        "controller_member_deauth_count",
        "zt_num_networks",
    ];
    let grouped_names = [
        "zt_packet",
        "zt_packet_error",
        "zt_data",
        "zt_network_packets",
    ];

    let mut scalars: Map<String, Value> = Map::new();
    let mut totals: HashMap<&'static str, f64> = HashMap::new();
    let mut seen_grouped: HashMap<&'static str, bool> = HashMap::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Extract metric name before '{' or whitespace.
        let name_end = line
            .find(|c: char| c == '{' || c.is_ascii_whitespace())
            .unwrap_or(line.len());
        let name = &line[..name_end];
        let val_str = line
            .rfind('}')
            .map(|idx| line[idx + 1..].trim())
            .unwrap_or_else(|| line[name_end..].trim())
            .split_whitespace()
            .next();
        let Some(Ok(val)) = val_str.map(|s| s.parse::<f64>()) else {
            continue;
        };

        if scalar_names.contains(&name) {
            scalars.insert(name.to_string(), json!(val));
        }
        for &g in &grouped_names {
            if name == g {
                *totals.entry(g).or_insert(0.0) += val;
                seen_grouped.insert(g, true);
            }
        }
    }

    let mut grouped = Map::new();
    for &g in &grouped_names {
        if seen_grouped.contains_key(g) {
            grouped.insert(g.to_string(), json!(totals.get(g).copied().unwrap_or(0.0)));
        }
    }

    json!({
        "scalars": scalars,
        "totals": grouped,
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone)]
struct PeerMeta {
    last_seen_sec: u64,
    version: String,
    status: &'static str,
    latency: i64,
    role: String,
    tunneled: bool,
    is_bonded: bool,
    preferred_path: Option<String>,
    active_path_count: usize,
}

fn derive_peer_meta(p: &Value, now: u64, now_sec: u64) -> Option<(String, PeerMeta)> {
    let addr = p.get("address").and_then(|v| v.as_str())?.to_string();
    let version = p
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let latency = p.get("latency").and_then(|v| v.as_i64()).unwrap_or(-1);
    let role = p
        .get("role")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let tunneled = p.get("tunneled").and_then(|v| v.as_bool()).unwrap_or(false);
    let is_bonded = p.get("isBonded").and_then(|v| v.as_bool()).unwrap_or(false);

    let mut last_ms = 0u64;
    let mut live = false;
    let mut active_path_count = 0usize;
    let mut preferred_path: Option<String> = None;

    if let Some(paths) = p.get("paths").and_then(|v| v.as_array()) {
        for path in paths {
            let lr = path.get("lastReceive").and_then(|v| v.as_u64()).unwrap_or(0);
            if lr > last_ms {
                last_ms = lr;
            }
            let active = path.get("active").and_then(|v| v.as_bool()).unwrap_or(false);
            let expired = path.get("expired").and_then(|v| v.as_bool()).unwrap_or(false);
            let preferred = path.get("preferred").and_then(|v| v.as_bool()).unwrap_or(false);
            if active && !expired {
                active_path_count += 1;
                if lr + 10 * 60 * 1000 > now {
                    live = true;
                }
                if preferred || preferred_path.is_none() {
                    if let Some(ep) = path.get("address").and_then(|v| v.as_str()) {
                        preferred_path = Some(ep.to_string());
                    }
                }
            }
        }
    }

    let ls = last_ms / 1000;
    let status = if live && ls > 0 && now_sec.saturating_sub(ls) < 300 {
        "online"
    } else if tunneled {
        "relay"
    } else {
        "offline"
    };

    Some((
        addr,
        PeerMeta {
            last_seen_sec: ls,
            version,
            status,
            latency,
            role,
            tunneled,
            is_bonded,
            preferred_path,
            active_path_count,
        },
    ))
}

async fn fetch_peer_map(st: &AppState) -> HashMap<String, PeerMeta> {
    let Ok(Value::Array(arr)) = zt_request(st, Method::GET, "/peer", None).await else {
        return HashMap::new();
    };
    let now = now_ms();
    let now_sec = now / 1000;
    let mut map = HashMap::new();
    for p in &arr {
        if let Some((addr, meta)) = derive_peer_meta(p, now, now_sec) {
            map.insert(addr, meta);
        }
    }
    map
}

fn fallback_member_version(m: &Value) -> String {
    let maj = m.get("vMajor").and_then(|v| v.as_i64()).unwrap_or(-1);
    let min = m.get("vMinor").and_then(|v| v.as_i64()).unwrap_or(-1);
    let rev = m.get("vRev").and_then(|v| v.as_i64()).unwrap_or(-1);
    if maj >= 0 && min >= 0 && rev >= 0 {
        format!("{maj}.{min}.{rev}")
    } else {
        String::new()
    }
}

fn enrich_member(mut m: Value, peers: &HashMap<String, PeerMeta>, controller_addr: &str) -> Value {
    let id = m
        .get("address")
        .or_else(|| m.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let fallback_ver = fallback_member_version(&m);

    if !controller_addr.is_empty() && id == controller_addr {
        let now_sec = now_ms() / 1000;
        if let Some(obj) = m.as_object_mut() {
            obj.insert("status".into(), json!("online"));
            obj.insert("direct".into(), json!(true));
            obj.insert("clientVersion".into(), json!(fallback_ver));
            obj.insert("peerLastSeen".into(), json!(now_sec));
        }
        return m;
    }

    if let Some(p) = peers.get(&id) {
        let ver = if p.version.is_empty() {
            fallback_ver
        } else {
            p.version.clone()
        };
        if let Some(obj) = m.as_object_mut() {
            obj.insert("status".into(), json!(p.status));
            obj.insert("direct".into(), json!(p.status == "online" && !p.tunneled));
            obj.insert("clientVersion".into(), json!(ver));
            obj.insert("activePathCount".into(), json!(p.active_path_count));
            obj.insert("isBonded".into(), json!(p.is_bonded));
            if !p.role.is_empty() {
                obj.insert("peerRole".into(), json!(p.role));
            }
            if p.latency >= 0 {
                obj.insert("latency".into(), json!(p.latency));
            }
            if let Some(ref pp) = p.preferred_path {
                obj.insert("preferredPath".into(), json!(pp));
            }
            if p.last_seen_sec > 0 {
                obj.insert("peerLastSeen".into(), json!(p.last_seen_sec));
            }
        }
    } else if let Some(obj) = m.as_object_mut() {
        obj.insert("status".into(), json!("offline"));
        obj.insert("direct".into(), json!(false));
        obj.insert("clientVersion".into(), json!(fallback_ver));
    }
    m
}

fn req_nwid(args: &Map<String, Value>) -> Result<String, String> {
    let s = args
        .get("nwid")
        .and_then(|v| v.as_str())
        .ok_or("missing required argument: nwid")?
        .trim()
        .to_ascii_lowercase();
    if !is_valid_nwid(&s) {
        return Err("invalid nwid (must be 16 hex characters)".into());
    }
    Ok(s)
}

fn req_node_id(args: &Map<String, Value>, key: &str) -> Result<String, String> {
    let s = args
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing required argument: {key}"))?
        .trim()
        .to_ascii_lowercase();
    if !is_valid_node_id(&s) {
        return Err(format!("invalid {key} (must be 10 hex characters)"));
    }
    Ok(s)
}

fn req_member_id(args: &Map<String, Value>) -> Result<String, String> {
    req_node_id(args, "member_id")
}

fn ensure_network_access(ctx: &McpAuthContext, nwid: &str) -> Result<(), String> {
    if !ctx.can_access_network(nwid) {
        return Err(format!(
            "permission denied: network {nwid} is not in allowedNetworks"
        ));
    }
    Ok(())
}

fn normalize_dns_patch(v: &Value) -> Value {
    if v.is_null() {
        // ZeroTier EmbeddedNetworkController ignores dns: null; empty object clears DNS.
        json!({ "domain": "", "servers": [] })
    } else {
        v.clone()
    }
}

fn apply_expiry_args(args: &Map<String, Value>, body: &mut Map<String, Value>) -> Result<(), String> {
    if let Some(abs) = args.get("authentication_expiry_time").and_then(|v| v.as_i64()) {
        if abs < 0 {
            return Err("authentication_expiry_time must be >= 0".into());
        }
        body.insert("authenticationExpiryTime".into(), json!(abs));
    } else if let Some(rel) = args.get("expires_in_secs").and_then(|v| v.as_u64()) {
        if rel == 0 {
            return Err("expires_in_secs must be >= 1".into());
        }
        let exp_ms = now_ms().saturating_add(rel.saturating_mul(1000));
        body.insert("authenticationExpiryTime".into(), json!(exp_ms));
    }
    Ok(())
}

fn apply_remote_trace_args(
    args: &Map<String, Value>,
    body: &mut Map<String, Value>,
) -> Result<(), String> {
    if let Some(rtt_val) = args.get("remote_trace_target") {
        let s = rtt_val.as_str().unwrap_or("").trim().to_ascii_lowercase();
        if s.is_empty() {
            body.insert("remoteTraceTarget".into(), Value::Null);
        } else if is_valid_node_id(&s) {
            body.insert("remoteTraceTarget".into(), json!(s));
        } else {
            return Err("invalid remote_trace_target (must be 10 hex characters or empty)".into());
        }
    }
    if let Some(level) = args.get("remote_trace_level").cloned() {
        body.insert("remoteTraceLevel".into(), level);
    }
    Ok(())
}

fn apply_network_common_args(
    args: &Map<String, Value>,
    target: &mut Map<String, Value>,
) -> Result<(), String> {
    if let Some(v) = args.get("name").cloned() {
        target.insert("name".into(), v);
    }
    if let Some(v) = args.get("private").cloned() {
        target.insert("private".into(), v);
    }
    if let Some(v) = args.get("ip_assignment_pools").cloned() {
        target.insert("ipAssignmentPools".into(), v);
    } else if let (Some(s), Some(e)) = (
        args.get("ip_pool_start").and_then(|v| v.as_str()),
        args.get("ip_pool_end").and_then(|v| v.as_str()),
    ) {
        target.insert(
            "ipAssignmentPools".into(),
            json!([{ "ipRangeStart": s, "ipRangeEnd": e }]),
        );
    }
    if let Some(v) = args.get("routes").cloned() {
        target.insert("routes".into(), v);
    }
    if let Some(v) = args.get("dns") {
        target.insert("dns".into(), normalize_dns_patch(v));
    }
    if let Some(v) = args.get("mtu").cloned() {
        target.insert("mtu".into(), v);
    }
    if let Some(v) = args.get("enable_broadcast").cloned() {
        target.insert("enableBroadcast".into(), v);
    }
    if let Some(v) = args.get("multicast_limit").cloned() {
        target.insert("multicastLimit".into(), v);
    }
    if let Some(v) = args.get("relays").cloned() {
        target.insert("relays".into(), v);
    }
    if let Some(v) = args.get("auth_tokens").cloned() {
        target.insert("authTokens".into(), v);
    }
    apply_remote_trace_args(args, target)?;
    Ok(())
}

async fn get_controller_addr_and_status(st: &AppState) -> (String, Option<Value>) {
    if let Ok(node_status) = zt_request(st, Method::GET, "/status", None).await {
        if let Some(addr) = node_status
            .get("address")
            .and_then(|v| v.as_str())
            .filter(|s| is_valid_node_id(s))
        {
            return (addr.to_string(), Some(node_status));
        }
        let fallback = get_controller_addr_from_networks(st).await;
        return (fallback, Some(node_status));
    }
    (get_controller_addr_from_networks(st).await, None)
}

async fn get_controller_addr_from_networks(st: &AppState) -> String {
    match zt_request(st, Method::GET, "/controller/network", None).await {
        Ok(Value::Array(ids)) => ids
            .first()
            .and_then(|v| v.as_str())
            .filter(|s| s.len() >= 10)
            .map(|s| s[..10].to_string())
            .unwrap_or_default(),
        _ => String::new(),
    }
}

async fn call_tool(
    st: &AppState,
    ctx: &McpAuthContext,
    name: &str,
    args: &Map<String, Value>,
) -> Value {
    let registry = tool_registry();
    let Some(spec) = registry.iter().find(|t| t.name == name) else {
        return tool_err(format!("unknown tool: {name}"));
    };
    if !ctx.has_scope(spec.scope) {
        return tool_err(format!(
            "permission denied: {} scope required for {name} (granted: [{}])",
            spec.scope,
            ctx.scopes.join(", ")
        ));
    }
    if name == "zt_create_network" && !ctx.can_create_network() {
        return tool_err(
            "permission denied: network-restricted client cannot create new networks",
        );
    }

    let res: Result<Value, String> = match name {
        // ---- L1: obs:read ----
        "zt_controller_status" => async {
            let status = zt_request(st, Method::GET, "/controller", None).await?;
            let (addr, node_status) = get_controller_addr_and_status(st).await;
            let mut out = json!({
                "controllerAddress": addr,
                "apiVersion": status.get("apiVersion").cloned().unwrap_or(json!(0)),
                "databaseReady": status.get("databaseReady").cloned().unwrap_or(json!(false)),
                "raw": status,
            });
            if let (Some(obj), Some(ns)) = (out.as_object_mut(), node_status) {
                if let Some(v) = ns.get("version").cloned() {
                    obj.insert("nodeVersion".into(), v);
                }
                if let Some(v) = ns.get("online").cloned() {
                    obj.insert("online".into(), v);
                }
                if let Some(v) = ns.get("tcpFallbackActive").cloned() {
                    obj.insert("tcpFallbackActive".into(), v);
                }
            }
            Ok(out)
        }
        .await,
        "zt_node_status" => async {
            let status = zt_request(st, Method::GET, "/status", None).await?;
            let health = zt_request(st, Method::GET, "/health", None).await.ok();
            let mut out = json!({ "status": status });
            if let (Some(obj), Some(h)) = (out.as_object_mut(), health) {
                obj.insert("health".into(), h);
            }
            Ok(out)
        }
        .await,
        "zt_list_networks" => async {
            let mut nets: Vec<Value> = if let Ok(v) =
                zt_request(st, Method::GET, "/unstable/controller/network", None).await
            {
                v.get("data")
                    .and_then(|d| d.as_array())
                    .cloned()
                    .unwrap_or_default()
            } else {
                let ids = zt_request(st, Method::GET, "/controller/network", None).await?;
                let arr = ids.as_array().cloned().unwrap_or_default();
                let mut out = Vec::with_capacity(arr.len());
                for id_val in arr {
                    if let Some(id) = id_val.as_str() {
                        if is_valid_nwid(id) && ctx.can_access_network(id) {
                            let detail = zt_request(
                                st,
                                Method::GET,
                                &format!("/controller/network/{id}"),
                                None,
                            )
                            .await?;
                            out.push(detail);
                        }
                    }
                }
                return Ok(json!({ "networks": out, "count": out.len() }));
            };
            if !ctx.allowed_networks.is_empty() {
                nets.retain(|n| {
                    n.get("nwid")
                        .or_else(|| n.get("id"))
                        .and_then(|v| v.as_str())
                        .map(|id| ctx.can_access_network(id))
                        .unwrap_or(false)
                });
            }
            Ok(json!({ "networks": nets, "count": nets.len() }))
        }
        .await,
        "zt_get_network" => async {
            let nwid = req_nwid(args)?;
            ensure_network_access(ctx, &nwid)?;
            zt_request(st, Method::GET, &format!("/controller/network/{nwid}"), None).await
        }
        .await,
        "zt_list_members" => async {
            let nwid = req_nwid(args)?;
            ensure_network_access(ctx, &nwid)?;
            let filter_auth = args.get("authorized").and_then(|v| v.as_bool());
            let filter_status = args
                .get("status")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let search = args
                .get("search")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty());

            let raw_members: Vec<Value> = if let Ok(v) = zt_request(
                st,
                Method::GET,
                &format!("/unstable/controller/network/{nwid}/member"),
                None,
            )
            .await
            {
                v.get("data")
                    .and_then(|d| d.as_array())
                    .cloned()
                    .unwrap_or_default()
            } else {
                let list = zt_request(
                    st,
                    Method::GET,
                    &format!("/controller/network/{nwid}/member"),
                    None,
                )
                .await?;
                let mut arr = Vec::new();
                if let Some(obj) = list.as_object() {
                    for id in obj.keys() {
                        if !is_valid_node_id(id) {
                            continue;
                        }
                        let detail = zt_request(
                            st,
                            Method::GET,
                            &format!("/controller/network/{nwid}/member/{id}"),
                            None,
                        )
                        .await?;
                        arr.push(detail);
                    }
                }
                arr
            };

            let peers = fetch_peer_map(st).await;
            let ctl_addr = nwid[..10].to_string();
            let mut members = Vec::new();
            for detail in raw_members {
                let enriched = enrich_member(detail, &peers, &ctl_addr);
                if let Some(want_auth) = filter_auth {
                    let is_auth = enriched
                        .get("authorized")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if is_auth != want_auth {
                        continue;
                    }
                }
                if let Some(ref want_status) = filter_status {
                    let st_val = enriched
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("offline");
                    if st_val != want_status {
                        continue;
                    }
                }
                if let Some(ref q) = search {
                    let m_name = enriched
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_lowercase();
                    let m_id = enriched
                        .get("address")
                        .or_else(|| enriched.get("id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_lowercase();
                    let m_ver = enriched
                        .get("clientVersion")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_lowercase();
                    let ip_hit = enriched
                        .get("ipAssignments")
                        .and_then(|v| v.as_array())
                        .map(|ips| {
                            ips.iter().any(|ip| {
                                ip.as_str()
                                    .map(|s| s.to_lowercase().contains(q))
                                    .unwrap_or(false)
                            })
                        })
                        .unwrap_or(false);
                    if !m_name.contains(q) && !m_id.contains(q) && !m_ver.contains(q) && !ip_hit {
                        continue;
                    }
                }
                members.push(enriched);
            }
            Ok(json!({ "nwid": nwid, "members": members, "count": members.len() }))
        }
        .await,
        "zt_get_member" => async {
            let nwid = req_nwid(args)?;
            ensure_network_access(ctx, &nwid)?;
            let mid = req_member_id(args)?;
            let detail = zt_request(
                st,
                Method::GET,
                &format!("/controller/network/{nwid}/member/{mid}"),
                None,
            )
            .await?;
            let peers = fetch_peer_map(st).await;
            Ok(enrich_member(detail, &peers, &nwid[..10]))
        }
        .await,
        "zt_list_peers" => async {
            let online_only = args
                .get("online_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let role_filter = args
                .get("role")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty());
            let raw = zt_request(st, Method::GET, "/peer", None).await?;
            let arr = raw.as_array().cloned().unwrap_or_default();
            let now = now_ms();
            let now_sec = now / 1000;
            let mut out = Vec::new();
            for mut p in arr {
                let meta_opt = derive_peer_meta(&p, now, now_sec);
                if let Some(ref want_role) = role_filter {
                    let r = p
                        .get("role")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_ascii_uppercase();
                    if r != *want_role {
                        continue;
                    }
                }
                if let Some((_, meta)) = meta_opt {
                    if online_only && meta.status == "offline" {
                        continue;
                    }
                    if let Some(obj) = p.as_object_mut() {
                        obj.insert("status".into(), json!(meta.status));
                        obj.insert("direct".into(), json!(meta.status == "online" && !meta.tunneled));
                    }
                } else if online_only {
                    continue;
                }
                out.push(p);
            }
            Ok(json!({ "peers": out, "count": out.len() }))
        }
        .await,
        "zt_get_peer" => async {
            let addr = req_node_id(args, "address")?;
            let mut p = zt_request(st, Method::GET, &format!("/peer/{addr}"), None).await?;
            let now = now_ms();
            if let Some((_, meta)) = derive_peer_meta(&p, now, now / 1000) {
                if let Some(obj) = p.as_object_mut() {
                    obj.insert("status".into(), json!(meta.status));
                    obj.insert("direct".into(), json!(meta.status == "online" && !meta.tunneled));
                }
            }
            Ok(p)
        }
        .await,
        "zt_list_moons" => async {
            let moons = zt_request(st, Method::GET, "/moon", None).await?;
            Ok(json!({ "moons": moons }))
        }
        .await,
        "zt_list_host_networks" => async {
            let nets = zt_request(st, Method::GET, "/network", None).await?;
            Ok(json!({ "networks": nets }))
        }
        .await,
        "zt_bond_show" => async {
            let peer = req_node_id(args, "peer")?;
            zt_request(st, Method::GET, &format!("/bond/show/{peer}"), None).await
        }
        .await,
        "zt_get_metrics" => async {
            let include_raw = args
                .get("include_raw")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let (status, text) = zt_request_text(st, Method::GET, "/metrics").await?;
            if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
                return Ok(json!({
                    "available": false,
                    "status": status.as_u16(),
                    "note": "ZeroTier /metrics is disabled or unsupported. For 1.16.1+, set {\"settings\":{\"enableMetrics\":true}} in local.conf and restart zerotier-one."
                }));
            }
            if !status.is_success() {
                return Err(format!("controller returned HTTP {status} on /metrics: {text}"));
            }
            if text.trim().is_empty() {
                return Ok(json!({
                    "available": false,
                    "status": status.as_u16(),
                    "note": "ZeroTier /metrics returned an empty body (check enableMetrics in local.conf)."
                }));
            }
            let summary = parse_prometheus_metrics(&text);
            let mut out = json!({
                "available": true,
                "summary": summary,
            });
            if include_raw {
                const CAP: usize = 65_536;
                let truncated = text.len() > CAP;
                let slice_end = if truncated {
                    let mut end = CAP;
                    while end > 0 && !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    end
                } else {
                    text.len()
                };
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("raw".into(), json!(&text[..slice_end]));
                    obj.insert("rawTruncated".into(), json!(truncated));
                }
            }
            Ok(out)
        }
        .await,
        // ---- L2: member:write ----
        "zt_authorize_member" => async {
            let nwid = req_nwid(args)?;
            ensure_network_access(ctx, &nwid)?;
            let mid = req_member_id(args)?;
            let authorized = args
                .get("authorized")
                .and_then(|v| v.as_bool())
                .ok_or("missing required boolean argument: authorized")?;
            let mut body = Map::new();
            body.insert("authorized".into(), json!(authorized));
            if let Some(n) = args.get("name").cloned() {
                body.insert("name".into(), n);
            }
            if let Some(ips) = args.get("ip_assignments").cloned() {
                body.insert("ipAssignments".into(), ips);
            }
            apply_expiry_args(args, &mut body)?;
            zt_request(
                st,
                Method::POST,
                &format!("/controller/network/{nwid}/member/{mid}"),
                Some(Value::Object(body)),
            )
            .await
        }
        .await,
        "zt_update_member" => async {
            let nwid = req_nwid(args)?;
            ensure_network_access(ctx, &nwid)?;
            let mid = req_member_id(args)?;
            let mut body = Map::new();
            if let Some(v) = args.get("name").cloned() {
                body.insert("name".into(), v);
            }
            if let Some(v) = args.get("authorized").cloned() {
                body.insert("authorized".into(), v);
            }
            if let Some(v) = args.get("ip_assignments").cloned() {
                body.insert("ipAssignments".into(), v);
            }
            if let Some(v) = args.get("active_bridge").cloned() {
                body.insert("activeBridge".into(), v);
            }
            if let Some(v) = args.get("no_auto_assign_ips").cloned() {
                body.insert("noAutoAssignIps".into(), v);
            }
            if let Some(v) = args.get("authentication_url").cloned() {
                body.insert("authenticationURL".into(), v);
            }
            if let Some(v) = args.get("tags").cloned() {
                body.insert("tags".into(), v);
            }
            if let Some(v) = args.get("capabilities").cloned() {
                body.insert("capabilities".into(), v);
            }
            apply_expiry_args(args, &mut body)?;
            apply_remote_trace_args(args, &mut body)?;
            if body.is_empty() {
                return Err("no fields provided to update".to_string());
            }
            zt_request(
                st,
                Method::POST,
                &format!("/controller/network/{nwid}/member/{mid}"),
                Some(Value::Object(body)),
            )
            .await
        }
        .await,
        "zt_batch_authorize_members" => async {
            let nwid = req_nwid(args)?;
            ensure_network_access(ctx, &nwid)?;
            let authorized = args
                .get("authorized")
                .and_then(|v| v.as_bool())
                .ok_or("missing required boolean argument: authorized")?;
            let raw_ids = args
                .get("member_ids")
                .and_then(|v| v.as_array())
                .ok_or("missing required array argument: member_ids")?;
            if raw_ids.is_empty() || raw_ids.len() > 100 {
                return Err("member_ids must contain 1 to 100 items".to_string());
            }

            let mut expiry_patch = Map::new();
            apply_expiry_args(args, &mut expiry_patch)?;

            let mut succeeded = Vec::new();
            let mut failed = Vec::new();
            for item in raw_ids {
                let Some(mid_raw) = item.as_str() else {
                    failed.push(json!({ "member_id": item, "error": "member_id must be a string" }));
                    continue;
                };
                let mid = mid_raw.trim().to_ascii_lowercase();
                if !is_valid_node_id(&mid) {
                    failed.push(json!({ "member_id": mid_raw, "error": "invalid member_id (must be 10 hex characters)" }));
                    continue;
                }
                let mut body = expiry_patch.clone();
                body.insert("authorized".into(), json!(authorized));
                match zt_request(
                    st,
                    Method::POST,
                    &format!("/controller/network/{nwid}/member/{mid}"),
                    Some(Value::Object(body)),
                )
                .await
                {
                    Ok(_) => succeeded.push(mid),
                    Err(e) => failed.push(json!({ "member_id": mid, "error": e })),
                }
            }
            Ok(json!({
                "nwid": nwid,
                "authorized": authorized,
                "succeeded": succeeded,
                "failed": failed,
            }))
        }
        .await,
        // ---- L3: network:write ----
        "zt_create_network" => async {
            let created =
                zt_request(st, Method::POST, "/controller/network", Some(json!({}))).await?;
            let nwid = created
                .get("nwid")
                .or_else(|| created.get("id"))
                .and_then(|v| v.as_str())
                .ok_or("controller did not return network ID")?
                .to_string();

            let mut patch = Map::new();
            let priv_flag = args
                .get("private")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            patch.insert("private".into(), json!(priv_flag));

            let v4_auto = args
                .get("v4_auto_assign")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            patch.insert("v4AssignMode".into(), json!({ "zt": v4_auto }));

            if let Some(v6_obj) = args.get("v6_assign_mode").cloned() {
                patch.insert("v6AssignMode".into(), v6_obj);
            } else {
                let v6_mode = args
                    .get("v6_mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("6plane");
                patch.insert(
                    "v6AssignMode".into(),
                    json!({
                        "6plane": v6_mode == "6plane",
                        "rfc4193": v6_mode == "rfc4193",
                        "zt": v6_mode == "zt",
                    }),
                );
            }

            apply_network_common_args(args, &mut patch)?;

            if is_valid_nwid(&nwid) {
                zt_request(
                    st,
                    Method::POST,
                    &format!("/controller/network/{nwid}"),
                    Some(Value::Object(patch)),
                )
                .await
            } else {
                Ok(created)
            }
        }
        .await,
        "zt_update_network" => async {
            if args.contains_key("rules")
                || args.contains_key("capabilities")
                || args.contains_key("tags")
            {
                return Err(
                    "rules, capabilities, and tags require zt_update_network_rules (rules:write scope)"
                        .to_string(),
                );
            }
            let nwid = req_nwid(args)?;
            ensure_network_access(ctx, &nwid)?;
            let mut existing =
                zt_request(st, Method::GET, &format!("/controller/network/{nwid}"), None)
                    .await?
                    .as_object()
                    .cloned()
                    .unwrap_or_default();
            if let Some(v) = args.get("v4_assign_mode").cloned() {
                existing.insert("v4AssignMode".into(), v);
            }
            if let Some(v) = args.get("v6_assign_mode").cloned() {
                existing.insert("v6AssignMode".into(), v);
            }
            apply_network_common_args(args, &mut existing)?;
            zt_request(
                st,
                Method::POST,
                &format!("/controller/network/{nwid}"),
                Some(Value::Object(existing)),
            )
            .await
        }
        .await,
        // ---- L3: rules:write ----
        "zt_update_network_rules" => async {
            let nwid = req_nwid(args)?;
            ensure_network_access(ctx, &nwid)?;
            let has_any = args.contains_key("rules")
                || args.contains_key("capabilities")
                || args.contains_key("tags");
            if !has_any {
                return Err(
                    "at least one of rules, capabilities, or tags must be provided".to_string(),
                );
            }
            let mut existing =
                zt_request(st, Method::GET, &format!("/controller/network/{nwid}"), None)
                    .await?
                    .as_object()
                    .cloned()
                    .unwrap_or_default();
            if let Some(v) = args.get("rules").cloned() {
                existing.insert("rules".into(), v);
            }
            if let Some(v) = args.get("capabilities").cloned() {
                existing.insert("capabilities".into(), v);
            }
            if let Some(v) = args.get("tags").cloned() {
                existing.insert("tags".into(), v);
            }
            zt_request(
                st,
                Method::POST,
                &format!("/controller/network/{nwid}"),
                Some(Value::Object(existing)),
            )
            .await
        }
        .await,
        // ---- L4: danger:delete ----
        "zt_delete_member" => async {
            let nwid = req_nwid(args)?;
            ensure_network_access(ctx, &nwid)?;
            let mid = req_member_id(args)?;
            zt_request(
                st,
                Method::DELETE,
                &format!("/controller/network/{nwid}/member/{mid}"),
                None,
            )
            .await
        }
        .await,
        "zt_delete_network" => async {
            let nwid = req_nwid(args)?;
            ensure_network_access(ctx, &nwid)?;
            zt_request(
                st,
                Method::DELETE,
                &format!("/controller/network/{nwid}"),
                None,
            )
            .await
        }
        .await,
        // ---- L4: node:admin ----
        "zt_orbit_moon" => async {
            let world_id = req_node_id(args, "world_id")?;
            let seed = match args.get("seed").and_then(|v| v.as_str()) {
                Some(raw) if !raw.trim().is_empty() => {
                    let s = raw.trim().to_ascii_lowercase();
                    if !is_valid_node_id(&s) {
                        return Err("invalid seed (must be 10 hex characters)".into());
                    }
                    s
                }
                _ => world_id.clone(),
            };
            zt_request(
                st,
                Method::POST,
                &format!("/moon/{world_id}"),
                Some(json!({ "seed": seed })),
            )
            .await
        }
        .await,
        "zt_deorbit_moon" => async {
            let world_id = req_node_id(args, "world_id")?;
            zt_request(st, Method::DELETE, &format!("/moon/{world_id}"), None).await
        }
        .await,
        "zt_join_host_network" => async {
            let nwid = req_nwid(args)?;
            let mut body = Map::new();
            if let Some(v) = args.get("allow_managed").cloned() {
                body.insert("allowManaged".into(), v);
            }
            if let Some(v) = args.get("allow_global").cloned() {
                body.insert("allowGlobal".into(), v);
            }
            if let Some(v) = args.get("allow_default").cloned() {
                body.insert("allowDefault".into(), v);
            }
            if let Some(v) = args.get("allow_dns").cloned() {
                body.insert("allowDNS".into(), v);
            }
            zt_request(
                st,
                Method::POST,
                &format!("/network/{nwid}"),
                Some(Value::Object(body)),
            )
            .await
        }
        .await,
        "zt_leave_host_network" => async {
            let nwid = req_nwid(args)?;
            zt_request(st, Method::DELETE, &format!("/network/{nwid}"), None).await
        }
        .await,
        "zt_bond_rotate" => async {
            let peer = req_node_id(args, "peer")?;
            zt_request(st, Method::POST, &format!("/bond/rotate/{peer}"), None).await
        }
        .await,
        _ => return tool_err(format!("unknown tool: {name}")),
    };

    match res {
        Ok(data) => tool_ok(data),
        Err(msg) => tool_err(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use axum::routing::{any, get, post};
    use axum::Router;

    use crate::auth::{AuthState, WebAuthnConfig};
    use crate::mcp_auth::McpAuthState;

    fn make_state(controller_url: String) -> (AppState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "zt-console-mcp-test-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let cfg = WebAuthnConfig {
            rp_id: "one.kedyy.com".into(),
            rp_name: "ZeroTier 控制台".into(),
            allowed_origins: vec!["https://one.kedyy.com".into()],
            base_path: "/lan/console".into(),
        };
        let state = AppState {
            auth: Arc::new(AuthState::new(dir.to_str().unwrap(), cfg)),
            mcp_auth: Arc::new(McpAuthState::new(dir.to_str().unwrap())),
            http_client: reqwest::Client::new(),
            controller_url,
            controller_token: "test-zt-secret".into(),
            base_path: "/lan/console".into(),
        };
        (state, dir)
    }

    fn make_ctx(scopes: &[&str], allowed_networks: &[&str]) -> McpAuthContext {
        McpAuthContext {
            client_id: "cid".into(),
            client_name: "test-agent".into(),
            ak: "ztak_test".into(),
            scopes: scopes.iter().map(|s| (*s).to_string()).collect(),
            allowed_networks: allowed_networks.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn validators_reject_traversal() {
        assert!(is_valid_nwid("8056c2e21c000001"));
        assert!(!is_valid_nwid("../peer"));
        assert!(!is_valid_nwid("8056c2e21c00000"));
        assert!(!is_valid_nwid("8056c2e21c00000g"));

        assert!(is_valid_member_id("8056c2e21c"));
        assert!(!is_valid_member_id("../../foo!"));
        assert!(!is_valid_member_id("12345"));
    }

    #[test]
    fn prometheus_summary_parses_controller_and_node_metrics() {
        let sample = r#"
# HELP controller_network_count number of networks
controller_network_count 2
controller_member_count 15
controller_member_auth_count 18
zt_num_networks 1
zt_packet{packet_type="FRAME",direction="tx"} 100
zt_packet{packet_type="FRAME",direction="rx"} 250
zt_packet_error{error_type="BAD",direction="rx"} 3
"#;
        let out = parse_prometheus_metrics(sample);
        assert_eq!(out["scalars"]["controller_network_count"], 2.0);
        assert_eq!(out["scalars"]["controller_member_count"], 15.0);
        assert_eq!(out["scalars"]["zt_num_networks"], 1.0);
        assert_eq!(out["totals"]["zt_packet"], 350.0);
        assert_eq!(out["totals"]["zt_packet_error"], 3.0);
    }

    #[tokio::test]
    async fn mcp_protocol_tiered_scopes_and_mock_controller_integration() {
        let nwid = "8056c2e21c000001";
        let nwid2 = "8056c2e21c000002";
        let member_online = "abcdef1234";
        let member_relay = "1122334455";
        let member_offline = "6677889900";
        let now = now_ms();
        let captured_net_post: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let cap_clone = captured_net_post.clone();

        let mock_app = Router::new()
            .route(
                "/controller",
                get(|| async { Json(json!({ "apiVersion": 4, "databaseReady": true })) }),
            )
            .route(
                "/status",
                get(|| async {
                    Json(json!({
                        "address": "8056c2e21c",
                        "version": "1.14.2",
                        "online": true,
                        "tcpFallbackActive": false
                    }))
                }),
            )
            .route("/health", get(|| async { Json(json!({ "online": true })) }))
            .route(
                "/metrics",
                get(|| async {
                    "controller_network_count 2\ncontroller_member_count 3\nzt_packet{direction=\"tx\"} 42\n"
                }),
            )
            .route(
                "/unstable/controller/network",
                get(move || async move {
                    Json(json!({
                        "data": [
                            { "nwid": nwid, "name": "home-lab", "private": true },
                            { "nwid": nwid2, "name": "office", "private": true }
                        ],
                        "meta": { "networkCount": 2 }
                    }))
                }),
            )
            .route(
                "/controller/network",
                get(move || async move { Json(json!([nwid, nwid2])) }),
            )
            .route(
                "/controller/network/8056c2e21c000001",
                get(move || async move {
                    Json(json!({
                        "nwid": nwid,
                        "name": "home-lab",
                        "private": true,
                        "dns": { "domain": "lan", "servers": ["10.0.0.1"] }
                    }))
                })
                .post(move |Json(body): Json<Value>| {
                    let cap = cap_clone.clone();
                    async move {
                        *cap.lock().unwrap() = Some(body.clone());
                        Json(body)
                    }
                }),
            )
            .route(
                "/controller/network/8056c2e21c000002",
                get(move || async move {
                    Json(json!({ "nwid": nwid2, "name": "office", "private": true }))
                }),
            )
            .route(
                "/unstable/controller/network/8056c2e21c000001/member",
                get(move || async move {
                    Json(json!({
                        "data": [
                            { "address": member_online, "name": "laptop", "authorized": true, "ipAssignments": ["10.147.18.2"] },
                            { "address": member_relay, "name": "phone", "authorized": true, "vMajor": 1, "vMinor": 12, "vRev": 2 },
                            { "address": member_offline, "name": "nas", "authorized": false, "vMajor": 1, "vMinor": 10, "vRev": 6 }
                        ],
                        "meta": { "totalCount": 3, "authorizedCount": 2 }
                    }))
                }),
            )
            .route(
                "/controller/network/8056c2e21c000001/member/abcdef1234",
                get(move || async move {
                    Json(json!({ "address": member_online, "name": "laptop", "authorized": true }))
                })
                .post(|Json(body): Json<Value>| async move {
                    Json(json!({
                        "address": "abcdef1234",
                        "authorized": body.get("authorized").cloned().unwrap_or(json!(false)),
                        "name": body.get("name").cloned().unwrap_or(json!("laptop")),
                    }))
                }),
            )
            .route(
                "/controller/network/8056c2e21c000001/member/6677889900",
                post(|Json(body): Json<Value>| async move { Json(body) }),
            )
            .route(
                "/peer",
                get(move || async move {
                    Json(json!([
                        {
                            "address": member_online,
                            "version": "1.14.2",
                            "latency": 12,
                            "role": "LEAF",
                            "tunneled": false,
                            "paths": [{ "active": true, "expired": false, "preferred": true, "address": "1.2.3.4/9993", "lastReceive": now }]
                        },
                        {
                            "address": member_relay,
                            "version": "",
                            "latency": 85,
                            "role": "LEAF",
                            "tunneled": true,
                            "paths": []
                        }
                    ]))
                }),
            )
            .route(
                "/peer/abcdef1234",
                get(move || async move {
                    Json(json!({
                        "address": member_online,
                        "role": "LEAF",
                        "latency": 12,
                        "tunneled": false,
                        "paths": [{ "active": true, "expired": false, "lastReceive": now }]
                    }))
                }),
            )
            .route("/moon", get(|| async { Json(json!([])) }))
            .route(
                "/moon/0123456789",
                any(|method: Method| async move { Json(json!({ "moon": method.as_str() })) }),
            )
            .route("/network", get(|| async { Json(json!([])) }))
            .route(
                "/network/8056c2e21c000001",
                any(|method: Method| async move { Json(json!({ "hostNet": method.as_str() })) }),
            )
            .route(
                "/bond/show/abcdef1234",
                get(|| async { Json(json!({ "bonded": false })) }),
            )
            .route(
                "/bond/rotate/abcdef1234",
                post(|| async { Json(json!({ "rotated": true })) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock_app).await.unwrap();
        });

        let (st, dir) = make_state(format!("http://{addr}"));
        let l1 = make_ctx(&[SCOPE_OBS_READ], &[]);
        let l2 = make_ctx(&[SCOPE_OBS_READ, SCOPE_MEMBER_WRITE], &[nwid]);
        let l3 = make_ctx(&[SCOPE_OBS_READ, SCOPE_MEMBER_WRITE, SCOPE_NETWORK_WRITE], &[]);
        let l3p = make_ctx(
            &[SCOPE_OBS_READ, SCOPE_MEMBER_WRITE, SCOPE_NETWORK_WRITE, SCOPE_RULES_WRITE],
            &[],
        );
        let l4 = make_ctx(
            &[
                SCOPE_OBS_READ,
                SCOPE_MEMBER_WRITE,
                SCOPE_NETWORK_WRITE,
                SCOPE_RULES_WRITE,
                SCOPE_DANGER_DELETE,
                SCOPE_NODE_ADMIN,
            ],
            &[],
        );
        let legacy_rw = make_ctx(
            &[SCOPE_OBS_READ, SCOPE_MEMBER_WRITE, SCOPE_NETWORK_WRITE, SCOPE_DANGER_DELETE],
            &[],
        );
        let custom_node = make_ctx(&[SCOPE_OBS_READ, SCOPE_NODE_ADMIN], &[]);
        let l3_restricted = make_ctx(&[SCOPE_OBS_READ, SCOPE_NETWORK_WRITE], &[nwid]);

        // Tool counts per preset & custom combination.
        assert_eq!(list_tools(&l1).len(), 12);
        assert_eq!(list_tools(&l2).len(), 15);
        assert_eq!(list_tools(&l3).len(), 17);
        assert_eq!(list_tools(&l3p).len(), 18);
        assert_eq!(list_tools(&legacy_rw).len(), 19);
        assert_eq!(list_tools(&l4).len(), 25);
        assert_eq!(list_tools(&custom_node).len(), 17);
        // Restricted network client hides zt_create_network.
        assert_eq!(list_tools(&l3_restricted).len(), 13);

        // initialize reports level & scopes.
        let init = handle_rpc(
            &st,
            &l2,
            json!(1),
            "initialize",
            json!({ "protocolVersion": "2025-11-25" }),
        )
        .await;
        assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
        assert!(init["result"]["instructions"].as_str().unwrap().contains("L2"));

        // L1 status, node_status, peer, moons, metrics.
        let ctl = handle_rpc(
            &st,
            &l1,
            json!(2),
            "tools/call",
            json!({ "name": "zt_controller_status", "arguments": {} }),
        )
        .await;
        assert_eq!(ctl["result"]["structuredContent"]["controllerAddress"], "8056c2e21c");
        assert_eq!(ctl["result"]["structuredContent"]["nodeVersion"], "1.14.2");

        let ns = handle_rpc(
            &st,
            &l1,
            json!(3),
            "tools/call",
            json!({ "name": "zt_node_status", "arguments": {} }),
        )
        .await;
        assert_eq!(ns["result"]["structuredContent"]["health"]["online"], true);

        let metrics = handle_rpc(
            &st,
            &l1,
            json!(4),
            "tools/call",
            json!({ "name": "zt_get_metrics", "arguments": { "include_raw": true } }),
        )
        .await;
        assert_eq!(metrics["result"]["structuredContent"]["available"], true);
        assert_eq!(
            metrics["result"]["structuredContent"]["summary"]["scalars"]["controller_member_count"],
            3.0
        );

        let peer = handle_rpc(
            &st,
            &l1,
            json!(5),
            "tools/call",
            json!({ "name": "zt_get_peer", "arguments": { "address": member_online } }),
        )
        .await;
        assert_eq!(peer["result"]["structuredContent"]["status"], "online");

        // Enriched members include online, relay (tunneled), and offline version fallback.
        let members = handle_rpc(
            &st,
            &l1,
            json!(6),
            "tools/call",
            json!({ "name": "zt_list_members", "arguments": { "nwid": nwid } }),
        )
        .await;
        let arr = members["result"]["structuredContent"]["members"]
            .as_array()
            .unwrap();
        assert_eq!(arr.len(), 3);
        let online_m = arr.iter().find(|m| m["address"] == member_online).unwrap();
        assert_eq!(online_m["status"], "online");
        assert_eq!(online_m["latency"], 12);
        assert_eq!(online_m["clientVersion"], "1.14.2");
        let relay_m = arr.iter().find(|m| m["address"] == member_relay).unwrap();
        assert_eq!(relay_m["status"], "relay");
        assert_eq!(relay_m["clientVersion"], "1.12.2");
        let offline_m = arr.iter().find(|m| m["address"] == member_offline).unwrap();
        assert_eq!(offline_m["status"], "offline");
        assert_eq!(offline_m["clientVersion"], "1.10.6");

        // allowedNetworks filtering and denial on L2.
        let nets_l2 = handle_rpc(
            &st,
            &l2,
            json!(7),
            "tools/call",
            json!({ "name": "zt_list_networks", "arguments": {} }),
        )
        .await;
        assert_eq!(nets_l2["result"]["structuredContent"]["count"], 1);
        let denied_net = handle_rpc(
            &st,
            &l2,
            json!(8),
            "tools/call",
            json!({ "name": "zt_get_network", "arguments": { "nwid": nwid2 } }),
        )
        .await;
        assert_eq!(denied_net["result"]["isError"], true);
        assert!(denied_net["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("allowedNetworks"));

        // L1 blocked from write tool; L2 allowed batch authorize but blocked from delete.
        let denied_l1 = handle_rpc(
            &st,
            &l1,
            json!(9),
            "tools/call",
            json!({ "name": "zt_authorize_member", "arguments": { "nwid": nwid, "member_id": member_online, "authorized": true } }),
        )
        .await;
        assert_eq!(denied_l1["result"]["isError"], true);
        assert!(denied_l1["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("member:write"));

        let batch = handle_rpc(
            &st,
            &l2,
            json!(10),
            "tools/call",
            json!({
                "name": "zt_batch_authorize_members",
                "arguments": {
                    "nwid": nwid,
                    "member_ids": [member_online, member_offline, "../bad"],
                    "authorized": true,
                    "expires_in_secs": 3600
                }
            }),
        )
        .await;
        assert_eq!(batch["result"]["structuredContent"]["succeeded"].as_array().unwrap().len(), 2);
        assert_eq!(batch["result"]["structuredContent"]["failed"].as_array().unwrap().len(), 1);

        let denied_del = handle_rpc(
            &st,
            &l2,
            json!(11),
            "tools/call",
            json!({ "name": "zt_delete_member", "arguments": { "nwid": nwid, "member_id": member_online } }),
        )
        .await;
        assert_eq!(denied_del["result"]["isError"], true);
        assert!(denied_del["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("danger:delete"));

        // L3 updates dns: null -> converted to {"domain":"","servers":[]}, blocks rules field.
        let upd_net = handle_rpc(
            &st,
            &l3,
            json!(12),
            "tools/call",
            json!({ "name": "zt_update_network", "arguments": { "nwid": nwid, "dns": null, "mtu": 1400 } }),
        )
        .await;
        assert_eq!(upd_net["result"]["isError"], false);
        let posted = captured_net_post.lock().unwrap().clone().unwrap();
        assert_eq!(posted["dns"], json!({ "domain": "", "servers": [] }));
        assert_eq!(posted["mtu"], 1400);

        let denied_rules = handle_rpc(
            &st,
            &l3,
            json!(13),
            "tools/call",
            json!({ "name": "zt_update_network", "arguments": { "nwid": nwid, "rules": [] } }),
        )
        .await;
        assert_eq!(denied_rules["result"]["isError"], true);

        let ok_rules = handle_rpc(
            &st,
            &l3p,
            json!(14),
            "tools/call",
            json!({ "name": "zt_update_network_rules", "arguments": { "nwid": nwid, "rules": [] } }),
        )
        .await;
        assert_eq!(ok_rules["result"]["isError"], false);

        // L4 node:admin tools (moon, host network, bond rotate).
        let orb = handle_rpc(
            &st,
            &custom_node,
            json!(15),
            "tools/call",
            json!({ "name": "zt_orbit_moon", "arguments": { "world_id": "0123456789" } }),
        )
        .await;
        assert_eq!(orb["result"]["structuredContent"]["moon"], "POST");

        let join = handle_rpc(
            &st,
            &custom_node,
            json!(16),
            "tools/call",
            json!({ "name": "zt_join_host_network", "arguments": { "nwid": nwid, "allow_dns": true } }),
        )
        .await;
        assert_eq!(join["result"]["structuredContent"]["hostNet"], "POST");

        let rot = handle_rpc(
            &st,
            &custom_node,
            json!(17),
            "tools/call",
            json!({ "name": "zt_bond_rotate", "arguments": { "peer": member_online } }),
        )
        .await;
        assert_eq!(rot["result"]["structuredContent"]["rotated"], true);

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
