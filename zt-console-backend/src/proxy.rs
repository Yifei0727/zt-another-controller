use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header, HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

use crate::auth::AuthPrincipal;
use crate::capabilities::{self, ProxyAuthRejection};
use crate::{extract_token, AppState};

fn forbidden_json(msg: &str, required: &[&str], granted: &[String]) -> Response {
    let mut r = Json(json!({
        "error": "forbidden",
        "message": msg,
        "requiredScopes": required,
        "grantedScopes": granted,
    }))
    .into_response();
    *r.status_mut() = StatusCode::FORBIDDEN;
    r
}

fn bad_request_json(msg: &str) -> Response {
    let mut r = Json(json!({
        "error": "bad_request",
        "message": msg,
    }))
    .into_response();
    *r.status_mut() = StatusCode::BAD_REQUEST;
    r
}

fn resolve_upstream_path(path: &str) -> String {
    if path == "/host/network" || path.starts_with("/host/network/") {
        path.strip_prefix("/host").unwrap_or(path).to_string()
    } else if path == "/peer"
        || path.starts_with("/peer/")
        || path == "/status"
        || path == "/health"
        || path == "/moon"
        || path.starts_with("/moon/")
        || path.starts_with("/bond/")
        || path == "/metrics"
        || path.starts_with("/unstable/")
    {
        path.to_string()
    } else {
        format!("/controller{path}")
    }
}

fn filter_allowed_networks_response(path: &str, bytes: &[u8], allowed: &[String]) -> Option<Vec<u8>> {
    let trimmed = path.trim_end_matches('/');
    if trimmed == "/network" {
        let arr: Vec<Value> = serde_json::from_slice(bytes).ok()?;
        let filtered: Vec<Value> = arr
            .into_iter()
            .filter(|v| {
                v.as_str()
                    .map(|id| allowed.iter().any(|a| a.eq_ignore_ascii_case(id)))
                    .unwrap_or(false)
            })
            .collect();
        return serde_json::to_vec(&filtered).ok();
    }
    if trimmed == "/unstable/controller/network" {
        let mut obj: Value = serde_json::from_slice(bytes).ok()?;
        let data = obj.get_mut("data")?.as_array_mut()?;
        data.retain(|item| {
            item.get("nwid")
                .or_else(|| item.get("id"))
                .and_then(|v| v.as_str())
                .map(|id| allowed.iter().any(|a| a.eq_ignore_ascii_case(id)))
                .unwrap_or(false)
        });
        let count = data.len();
        if let Some(meta) = obj.get_mut("meta").and_then(|m| m.as_object_mut()) {
            meta.insert("networkCount".into(), json!(count));
        }
        return serde_json::to_vec(&obj).ok();
    }
    None
}

/// Reverse proxy for the ZeroTier controller & local node JSON API.
/// Forwards `/api/controller/<path>` -> `<ZT_CONTROLLER_URL>/<upstream_path>` and injects
/// the `X-ZT1-Auth` token. Gated behind a valid admin session or capability-scoped API key.
pub async fn proxy_handler(
    State(st): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let token = extract_token(&headers);
    let Some(principal) = token.as_ref().and_then(|t| st.auth.authenticate_principal(t)) else {
        let mut r = Json(json!({ "error": "unauthorized" })).into_response();
        *r.status_mut() = StatusCode::UNAUTHORIZED;
        return r;
    };

    let raw_path = uri.path();
    let path = raw_path
        .strip_prefix("/api/controller")
        .unwrap_or(raw_path);
    if path.contains("..") || path.contains('\0') {
        return bad_request_json("invalid path");
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed == "/config" || trimmed.starts_with("/config/") {
        return forbidden_json("access to controller /config is disabled", &[], &[]);
    }

    let mut filter_networks: Option<Vec<String>> = None;
    if let AuthPrincipal::ApiKey {
        scopes,
        allowed_networks,
    } = principal
    {
        let (required_scopes, target_nwid) =
            match capabilities::required_proxy_scopes(&method, path, &body) {
                Ok(v) => v,
                Err(ProxyAuthRejection::BadRequest(msg)) => return bad_request_json(msg),
                Err(ProxyAuthRejection::Forbidden(msg)) => {
                    return forbidden_json(msg, &[], &scopes);
                }
            };
        if !required_scopes
            .iter()
            .all(|req| scopes.iter().any(|s| s == req))
        {
            return forbidden_json(
                "insufficient capability scopes for this endpoint",
                &required_scopes,
                &scopes,
            );
        }
        if !allowed_networks.is_empty() {
            if (method == Method::POST || method == Method::PUT) && trimmed == "/network" {
                return forbidden_json(
                    "network-restricted key cannot create networks",
                    &required_scopes,
                    &scopes,
                );
            }
            if let Some(ref nwid) = target_nwid {
                if !allowed_networks.iter().any(|a| a == nwid) {
                    return forbidden_json(
                        "network not in allowedNetworks",
                        &required_scopes,
                        &scopes,
                    );
                }
            }
            if method == Method::GET
                && (trimmed == "/network" || trimmed == "/unstable/controller/network")
            {
                filter_networks = Some(allowed_networks);
            }
        }
    }

    let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    let upstream_path = resolve_upstream_path(path);
    let url = format!(
        "{}{}{}",
        st.controller_url.trim_end_matches('/'),
        upstream_path,
        query
    );

    let mut rb = st
        .http_client
        .request(method.clone(), &url)
        .header("X-ZT1-Auth", &st.controller_token);
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        rb = rb.header(header::CONTENT_TYPE, ct);
    }

    match rb.body(body.to_vec()).send().await {
        Ok(r) => {
            let status = r.status();
            let ct = r
                .headers()
                .get(header::CONTENT_TYPE)
                .cloned()
                .unwrap_or_else(|| header::HeaderValue::from_static("application/json"));
            let bytes = r.bytes().await.unwrap_or_default();
            let out_bytes = if status.is_success() {
                if let Some(ref allowed) = filter_networks {
                    filter_allowed_networks_response(path, &bytes, allowed)
                        .unwrap_or_else(|| bytes.to_vec())
                } else {
                    bytes.to_vec()
                }
            } else {
                bytes.to_vec()
            };
            let mut resp = Response::new(Body::from(out_bytes));
            *resp.status_mut() = status;
            resp.headers_mut().insert(header::CONTENT_TYPE, ct);
            resp
        }
        Err(e) => {
            let mut r = Json(json!({ "error": format!("controller unreachable: {e}") }))
                .into_response();
            *r.status_mut() = StatusCode::BAD_GATEWAY;
            r
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use axum::body::to_bytes;
    use axum::http::Request;
    use axum::routing::{any, get};
    use axum::Router;

    use crate::auth::{AuthState, WebAuthnConfig};
    use crate::mcp_auth::McpAuthState;

    fn make_state(controller_url: String) -> (AppState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "zt-console-proxy-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let cfg = WebAuthnConfig {
            rp_id: "one.kedyy.com".into(),
            rp_name: "ZeroTier".into(),
            allowed_origins: vec!["https://one.kedyy.com".into()],
            base_path: "/lan/console".into(),
        };
        let state = AppState {
            auth: Arc::new(AuthState::new(dir.to_str().unwrap(), cfg)),
            mcp_auth: Arc::new(McpAuthState::new(dir.to_str().unwrap())),
            http_client: reqwest::Client::new(),
            controller_url,
            controller_token: "test-zt".into(),
            base_path: "/lan/console".into(),
        };
        (state, dir)
    }

    async fn call_proxy(
        st: AppState,
        method: Method,
        uri: &str,
        bearer: &str,
        body: &'static str,
    ) -> (StatusCode, Value) {
        let mut req_builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"));
        if !body.is_empty() {
            req_builder = req_builder.header(header::CONTENT_TYPE, "application/json");
        }
        let req = req_builder.body(Body::from(body)).unwrap();
        let uri_obj = req.uri().clone();
        let method_obj = req.method().clone();
        let headers = req.headers().clone();
        let bytes = to_bytes(req.into_body(), 1024 * 1024).await.unwrap();
        let resp = proxy_handler(State(st), method_obj, uri_obj, headers, bytes).await;
        let status = resp.status();
        let raw = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let val = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        (status, val)
    }

    #[tokio::test]
    async fn proxy_enforces_scopes_rules_escalation_allowed_networks_and_forwarding() {
        let mock = Router::new()
            .route(
                "/controller",
                get(|| async { Json(json!({ "apiVersion": 4, "databaseReady": true })) }),
            )
            .route(
                "/status",
                get(|| async { Json(json!({ "address": "8056c2e21c", "online": true })) }),
            )
            .route(
                "/network",
                get(|| async { Json(json!([{ "id": "hostnet1" }])) }),
            )
            .route(
                "/network/8056c2e21c000009",
                any(|method: Method| async move { Json(json!({ "hostMethod": method.as_str() })) }),
            )
            .route(
                "/moon",
                get(|| async { Json(json!([])) }),
            )
            .route(
                "/moon/0123456789",
                any(|method: Method| async move { Json(json!({ "moonMethod": method.as_str() })) }),
            )
            .route(
                "/controller/network",
                get(|| async { Json(json!(["8056c2e21c000001", "8056c2e21c000002"])) })
                    .post(|| async { Json(json!({ "nwid": "8056c2e21c000003" })) }),
            )
            .route(
                "/unstable/controller/network",
                get(|| async {
                    Json(json!({
                        "data": [
                            { "nwid": "8056c2e21c000001", "name": "n1" },
                            { "nwid": "8056c2e21c000002", "name": "n2" }
                        ],
                        "meta": { "networkCount": 2 }
                    }))
                }),
            )
            .route(
                "/controller/network/8056c2e21c000001",
                get(|| async { Json(json!({ "nwid": "8056c2e21c000001" })) })
                    .post(|| async { Json(json!({ "ok": true })) })
                    .delete(|| async { Json(json!({ "deleted": true })) }),
            )
            .route(
                "/controller/network/8056c2e21c000002",
                get(|| async { Json(json!({ "nwid": "8056c2e21c000002" })) }),
            )
            .route(
                "/controller/network/8056c2e21c000001/member/abcdef1234",
                any(|| async { Json(json!({ "ok": true })) }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock).await.unwrap();
        });

        let (st, dir) = make_state(format!("http://{addr}"));
        let l1 = st
            .auth
            .issue_api_key_with_scopes("l1", &["obs:read".into()], &[], "admin")
            .unwrap();
        let l3_restricted = st
            .auth
            .issue_api_key_with_scopes(
                "l3",
                &["obs:read".into(), "member:write".into(), "network:write".into()],
                &["8056c2e21c000001".into()],
                "admin",
            )
            .unwrap();
        let l4 = st
            .auth
            .issue_api_key_with_scopes("l4", &["L4".into()], &[], "admin")
            .unwrap();

        // L1 allows reads and forwards /status, /host/network, /moon without /controller prefix.
        let (code, body) = call_proxy(st.clone(), Method::GET, "/api/controller/status", &l1.key, "").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["address"], "8056c2e21c");

        let (code, body) = call_proxy(st.clone(), Method::GET, "/api/controller/host/network", &l1.key, "").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body[0]["id"], "hostnet1");

        let (code, _) = call_proxy(st.clone(), Method::GET, "/api/controller/moon", &l1.key, "").await;
        assert_eq!(code, StatusCode::OK);

        // /config always forbidden.
        let (code, _) = call_proxy(st.clone(), Method::GET, "/api/controller/config", &l4.key, "").await;
        assert_eq!(code, StatusCode::FORBIDDEN);

        // L1 denied on mutations.
        let (code, body) = call_proxy(
            st.clone(),
            Method::POST,
            "/api/controller/network",
            &l1.key,
            "{}",
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        assert_eq!(body["requiredScopes"][0], "network:write");

        let (code, _) = call_proxy(
            st.clone(),
            Method::DELETE,
            "/api/controller/network/8056c2e21c000001",
            &l1.key,
            "",
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);

        // L3 without rules:write denied on rules field, allowed on name field.
        let (code, _) = call_proxy(
            st.clone(),
            Method::POST,
            "/api/controller/network/8056c2e21c000001",
            &l3_restricted.key,
            r#"{"name":"updated"}"#,
        )
        .await;
        assert_eq!(code, StatusCode::OK);

        let (code, body) = call_proxy(
            st.clone(),
            Method::POST,
            "/api/controller/network/8056c2e21c000001",
            &l3_restricted.key,
            r#"{"rules":[]}"#,
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        assert_eq!(body["requiredScopes"], json!(["network:write", "rules:write"]));

        // Malformed JSON rejected (cannot bypass rules:write check).
        let (code, _) = call_proxy(
            st.clone(),
            Method::POST,
            "/api/controller/network/8056c2e21c000001",
            &l3_restricted.key,
            "{bad-json",
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST);

        // allowedNetworks filtering on GET /network and GET /unstable/controller/network.
        let (code, body) = call_proxy(st.clone(), Method::GET, "/api/controller/network", &l3_restricted.key, "").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body, json!(["8056c2e21c000001"]));

        let (code, body) = call_proxy(
            st.clone(),
            Method::GET,
            "/api/controller/unstable/controller/network",
            &l3_restricted.key,
            "",
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["data"].as_array().unwrap().len(), 1);
        assert_eq!(body["meta"]["networkCount"], 1);

        // allowedNetworks blocks other nwid and network creation.
        let (code, _) = call_proxy(
            st.clone(),
            Method::GET,
            "/api/controller/network/8056c2e21c000002",
            &l3_restricted.key,
            "",
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        let (code, _) = call_proxy(
            st.clone(),
            Method::POST,
            "/api/controller/network",
            &l3_restricted.key,
            "{}",
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);

        // L4 allows delete, moon orbit, and host network join.
        let (code, _) = call_proxy(
            st.clone(),
            Method::DELETE,
            "/api/controller/network/8056c2e21c000001",
            &l4.key,
            "",
        )
        .await;
        assert_eq!(code, StatusCode::OK);

        let (code, body) = call_proxy(
            st.clone(),
            Method::POST,
            "/api/controller/moon/0123456789",
            &l4.key,
            r#"{"seed":"0123456789"}"#,
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["moonMethod"], "POST");

        let (code, body) = call_proxy(
            st.clone(),
            Method::POST,
            "/api/controller/host/network/8056c2e21c000009",
            &l4.key,
            "{}",
        )
        .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(body["hostMethod"], "POST");

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
