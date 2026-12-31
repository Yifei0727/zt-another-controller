mod auth;
mod capabilities;
mod mcp;
mod mcp_auth;
mod proxy;
mod static_files;
mod webauthn;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get, post, put},
    Json, Router,
};
use serde_json::json;

#[derive(Clone)]
pub struct AppState {
    pub auth: Arc<auth::AuthState>,
    pub mcp_auth: Arc<mcp_auth::McpAuthState>,
    pub http_client: reqwest::Client,
    pub controller_url: String,
    pub controller_token: String,
    pub base_path: String,
}

impl AppState {
    fn cookie_path(&self) -> &str {
        if self.base_path.is_empty() {
            "/"
        } else {
            &self.base_path
        }
    }
}

/// Extract the auth token from either the `zt_session` cookie or an
/// `Authorization: Bearer <token>` header (used for API-key auth).
pub(crate) fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(c) = headers.get(header::COOKIE) {
        if let Ok(c) = c.to_str() {
            for part in c.split(';') {
                let part = part.trim();
                if let Some(v) = part.strip_prefix("zt_session=") {
                    return Some(v.to_string());
                }
            }
        }
    }
    if let Some(a) = headers.get(header::AUTHORIZATION) {
        if let Ok(a) = a.to_str() {
            if let Some(tok) = a.strip_prefix("Bearer ") {
                return Some(tok.trim().to_string());
            }
        }
    }
    None
}

/// Standard 401 JSON response.
fn unauthorized() -> Response {
    let mut r = Json(json!({ "error": "unauthorized" })).into_response();
    *r.status_mut() = StatusCode::UNAUTHORIZED;
    r
}

fn auth_error_response(err: auth::AuthError) -> Response {
    let (status, msg) = match err {
        auth::AuthError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, m),
        auth::AuthError::CredentialNotFound(m) => (StatusCode::NOT_FOUND, m),
        auth::AuthError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
        auth::AuthError::Conflict(m) => (StatusCode::CONFLICT, m),
        auth::AuthError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
    };
    let mut r = Json(json!({ "error": msg })).into_response();
    *r.status_mut() = status;
    r
}

fn build_session_cookie(token: &str, max_age: u64, path: &str, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("zt_session={token}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={max_age}{sec}")
}

/// Resolve the ZeroTier controller auth token.
///
/// Priority: `ZT_TOKEN` env var > contents of `ZT_TOKEN_FILE`
/// (default `/var/lib/zerotier-one/authtoken.secret`).
/// The secret-file path lets the host's authtoken.secret be mounted into the
/// container (read-only) without placing the token in any env / compose file.
fn resolve_controller_token() -> String {
    if let Ok(t) = std::env::var("ZT_TOKEN") {
        let t = t.trim();
        if !t.is_empty() {
            println!("zt-console: controller token loaded from ZT_TOKEN env");
            return t.to_string();
        }
    }
    let file = std::env::var("ZT_TOKEN_FILE")
        .unwrap_or_else(|_| "/var/lib/zerotier-one/authtoken.secret".into());
    match std::fs::read_to_string(&file) {
        Ok(s) => {
            let t = s.trim().to_string();
            if !t.is_empty() {
                println!("zt-console: controller token loaded from file {file}");
                return t;
            }
            println!("zt-console: ZT_TOKEN_FILE ({file}) is empty");
        }
        Err(e) => {
            println!("zt-console: could not read ZT_TOKEN_FILE ({file}): {e}");
        }
    }
    println!("zt-console: no controller token configured (set ZT_TOKEN or ZT_TOKEN_FILE)");
    String::new()
}

#[tokio::main]
async fn main() {
    let controller_url = std::env::var("ZT_CONTROLLER_URL")
        .unwrap_or_else(|_| "http://host.docker.internal:9993".into());
    let controller_token = resolve_controller_token();
    let data_dir = std::env::var("DATA_DIR").unwrap_or_else(|_| "data".into());
    let webauthn_cfg = auth::WebAuthnConfig::from_env();
    let base_path = webauthn_cfg.base_path.clone();
    println!(
        "zt-console: WebAuthn RP ID = {}, origins = {:?}, BASE_PATH = {}",
        webauthn_cfg.rp_id,
        webauthn_cfg.allowed_origins,
        if base_path.is_empty() { "/" } else { &base_path }
    );
    let auth = Arc::new(auth::AuthState::new(&data_dir, webauthn_cfg));
    let mcp_auth = Arc::new(mcp_auth::McpAuthState::new(&data_dir));
    let http_client = reqwest::Client::new();
    let state = AppState {
        auth,
        mcp_auth,
        http_client,
        controller_url,
        controller_token,
        base_path: base_path.clone(),
    };

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    let inner = Router::new()
        .route("/", get(static_files::serve))
        .route("/{*path}", get(static_files::serve))
        .route(
            "/mcp",
            post(mcp::mcp_post_handler)
                .get(mcp::mcp_method_not_allowed)
                .delete(mcp::mcp_method_not_allowed),
        )
        .route("/api/mcp/token", post(mcp::mcp_token_handler))
        .route("/api/mcp/refresh", post(mcp::mcp_refresh_handler))
        .route("/api/mcp/revoke", post(mcp::mcp_revoke_handler))
        .route("/api/auth/status", get(auth_status_handler))
        .route(
            "/api/auth/passkey/register/options",
            post(passkey_register_options_handler),
        )
        .route(
            "/api/auth/passkey/register/verify",
            post(passkey_register_verify_handler),
        )
        .route(
            "/api/auth/passkey/login/options",
            post(passkey_login_options_handler),
        )
        .route(
            "/api/auth/passkey/login/verify",
            post(passkey_login_verify_handler),
        )
        .route("/api/auth/logout", post(logout_handler))
        .route("/api/auth/me", get(me_handler))
        .route("/api/auth/user", put(update_user_handler))
        .route("/api/auth/passkeys", get(list_passkeys_handler))
        .route(
            "/api/auth/passkeys/{id}",
            put(rename_passkey_handler).delete(delete_passkey_handler),
        )
        .route("/api/auth/capabilities", get(capabilities_handler))
        .route(
            "/api/auth/mcp-clients",
            get(list_mcp_clients_handler).post(create_mcp_client_handler),
        )
        .route(
            "/api/auth/mcp-clients/{id}",
            put(update_mcp_client_handler).delete(revoke_mcp_client_handler),
        )
        .route(
            "/api/auth/mcp-clients/{id}/revoke-tokens",
            post(revoke_mcp_client_tokens_handler),
        )
        .route(
            "/api/auth/api-keys",
            get(list_api_keys_handler).post(issue_api_key_handler),
        )
        .route(
            "/api/auth/api-keys/{id}",
            put(update_api_key_handler).delete(revoke_api_key_handler),
        )
        .route("/api/controller", any(proxy::proxy_handler))
        .route("/api/controller/{*rest}", any(proxy::proxy_handler))
        .with_state(state.clone());

    let app = if base_path.is_empty() {
        inner
    } else {
        let redirect_target = format!("{base_path}/");
        let slash_route = format!("{base_path}/");
        Router::new()
            .route(
                "/",
                get(move || async move { axum::response::Redirect::temporary(&redirect_target) }),
            )
            .route(&slash_route, get(static_files::serve).with_state(state))
            .nest(&base_path, inner)
    };

    println!("zt-console listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn auth_status_handler(State(st): State<AppState>) -> Response {
    Json(st.auth.status()).into_response()
}

#[derive(Default, serde::Deserialize)]
struct RegisterOptionsReq {
    #[serde(rename = "setupToken", default)]
    setup_token: Option<String>,
}

async fn passkey_register_options_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<RegisterOptionsReq>>,
) -> Response {
    let session_tok = extract_token(&headers);
    let setup_tok = body.and_then(|b| b.0.setup_token);
    match st
        .auth
        .begin_register(session_tok.as_deref(), setup_tok.as_deref())
    {
        Ok(opts) => Json(opts).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn passkey_register_verify_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<auth::RegisterFinishReq>,
) -> Response {
    let session_tok = extract_token(&headers);
    match st.auth.finish_register(session_tok.as_deref(), req) {
        Ok((cred, new_session, user, rp_id)) => {
            let mut r = Json(json!({
                "ok": true,
                "credential": cred,
                "user": {
                    "id": user.id,
                    "name": user.name,
                    "displayName": user.display_name,
                    "rpId": rp_id,
                    "passkeyName": cred.name,
                }
            }))
            .into_response();
            if let Some(tok) = new_session {
                let cookie = build_session_cookie(
                    &tok,
                    60 * 60 * 24 * 7,
                    st.cookie_path(),
                    st.auth.is_https_origin(),
                );
                r.headers_mut().insert(
                    header::SET_COOKIE,
                    header::HeaderValue::from_str(&cookie).unwrap(),
                );
            }
            r
        }
        Err(e) => auth_error_response(e),
    }
}

async fn passkey_login_options_handler(State(st): State<AppState>) -> Response {
    match st.auth.begin_login() {
        Ok(opts) => Json(opts).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn passkey_login_verify_handler(
    State(st): State<AppState>,
    Json(req): Json<auth::LoginFinishReq>,
) -> Response {
    match st.auth.finish_login(req) {
        Ok((token, user, passkey_name, rp_id)) => {
            let cookie = build_session_cookie(
                &token,
                60 * 60 * 24 * 7,
                st.cookie_path(),
                st.auth.is_https_origin(),
            );
            let mut r = Json(json!({
                "ok": true,
                "user": {
                    "id": user.id,
                    "name": user.name,
                    "displayName": user.display_name,
                    "rpId": rp_id,
                    "passkeyName": passkey_name,
                }
            }))
            .into_response();
            r.headers_mut().insert(
                header::SET_COOKIE,
                header::HeaderValue::from_str(&cookie).unwrap(),
            );
            r
        }
        Err(e) => auth_error_response(e),
    }
}

async fn logout_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(t) = extract_token(&headers) {
        st.auth.logout(&t);
    }
    let cookie = build_session_cookie("", 0, st.cookie_path(), st.auth.is_https_origin());
    let mut r = Json(json!({ "ok": true })).into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        header::HeaderValue::from_str(&cookie).unwrap(),
    );
    r
}

async fn me_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    // /me is a session-only endpoint (the web UI checks login state).
    // API keys must NOT be usable here — they are scoped to ZeroTier
    // management only (/api/controller/*), not to system/admin endpoints.
    match extract_token(&headers).and_then(|t| st.auth.session_info(&t)) {
        Some(info) => Json(json!({
            "authed": true,
            "user": {
                "id": info.user.id,
                "name": info.user.name,
                "displayName": info.user.display_name,
                "rpId": info.rp_id,
                "passkeyName": info.passkey_name,
                "credentialId": info.credential_id,
            }
        }))
        .into_response(),
        None => {
            let mut r = Json(json!({ "authed": false })).into_response();
            *r.status_mut() = StatusCode::UNAUTHORIZED;
            r
        }
    }
}

#[derive(serde::Deserialize)]
struct UpdateUserReq {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "displayName", default)]
    display_name: Option<String>,
}

async fn update_user_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateUserReq>,
) -> Response {
    if !extract_token(&headers)
        .map(|t| st.auth.valid(&t))
        .unwrap_or(false)
    {
        return unauthorized();
    }
    match st
        .auth
        .update_user(req.name.as_deref(), req.display_name.as_deref())
    {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn list_passkeys_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !extract_token(&headers)
        .map(|t| st.auth.valid(&t))
        .unwrap_or(false)
    {
        return unauthorized();
    }
    Json(st.auth.list_passkeys()).into_response()
}

#[derive(serde::Deserialize)]
struct RenamePasskeyReq {
    name: String,
}

async fn rename_passkey_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RenamePasskeyReq>,
) -> Response {
    if !extract_token(&headers)
        .map(|t| st.auth.valid(&t))
        .unwrap_or(false)
    {
        return unauthorized();
    }
    match st.auth.rename_passkey(&id, &req.name) {
        Ok(cred) => Json(cred).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn delete_passkey_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let t = match extract_token(&headers) {
        Some(t) if st.auth.valid(&t) => t,
        _ => return unauthorized(),
    };
    match st.auth.delete_passkey(&t, &id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn capabilities_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    match extract_token(&headers) {
        Some(t) if st.auth.valid(&t) => Json(json!({
            "capabilities": capabilities::capability_catalog(),
            "presets": capabilities::capability_presets(),
        }))
        .into_response(),
        _ => unauthorized(),
    }
}

#[derive(serde::Deserialize)]
struct ApiKeyCreateReq {
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(rename = "allowedNetworks", default)]
    allowed_networks: Vec<String>,
}

#[derive(serde::Deserialize)]
struct ApiKeyUpdateReq {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(rename = "allowedNetworks", default)]
    allowed_networks: Option<Vec<String>>,
}

async fn list_api_keys_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    // Listing keys is a session-only operation. API keys themselves must not
    // be able to enumerate/manage keys (no self-replication, and they are
    // scoped strictly to ZeroTier management endpoints).
    match extract_token(&headers) {
        Some(t) if st.auth.valid(&t) => Json(st.auth.list_api_keys()).into_response(),
        _ => unauthorized(),
    }
}

async fn issue_api_key_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApiKeyCreateReq>,
) -> Response {
    // Issuing keys requires an interactive session (not an API key).
    let t = match extract_token(&headers) {
        Some(t) if st.auth.valid(&t) => t,
        _ => return unauthorized(),
    };
    let created_by = st
        .auth
        .session_info(&t)
        .map(|info| info.user.name)
        .unwrap_or_else(|| "admin".to_string());
    match st.auth.issue_api_key_with_scopes(
        &req.name,
        &req.scopes,
        &req.allowed_networks,
        &created_by,
    ) {
        Ok(k) => Json(k).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn update_api_key_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ApiKeyUpdateReq>,
) -> Response {
    if !extract_token(&headers)
        .map(|t| st.auth.valid(&t))
        .unwrap_or(false)
    {
        return unauthorized();
    }
    match st.auth.update_api_key(
        &id,
        req.name.as_deref(),
        req.scopes.as_deref(),
        req.allowed_networks.as_deref(),
    ) {
        Ok(updated) => Json(updated).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn revoke_api_key_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    // Revoking requires an interactive session (not an API key).
    match extract_token(&headers) {
        Some(t) if st.auth.valid(&t) => {
            if st.auth.revoke_api_key(&id) {
                Json(json!({ "ok": true })).into_response()
            } else {
                let mut r = Json(json!({ "error": "key not found" })).into_response();
                *r.status_mut() = StatusCode::NOT_FOUND;
                r
            }
        }
        _ => unauthorized(),
    }
}

#[derive(serde::Deserialize)]
struct McpClientCreateReq {
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(rename = "allowedNetworks", default)]
    allowed_networks: Vec<String>,
    #[serde(rename = "accessTtlSecs", default)]
    access_ttl_secs: Option<u64>,
    #[serde(rename = "refreshTtlSecs", default)]
    refresh_ttl_secs: Option<u64>,
}

#[derive(serde::Deserialize)]
struct McpClientUpdateReq {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(rename = "allowedNetworks", default)]
    allowed_networks: Option<Vec<String>>,
    #[serde(rename = "accessTtlSecs", default)]
    access_ttl_secs: Option<u64>,
    #[serde(rename = "refreshTtlSecs", default)]
    refresh_ttl_secs: Option<u64>,
}

async fn list_mcp_clients_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    match extract_token(&headers) {
        Some(t) if st.auth.valid(&t) => {
            let base = st.auth.status().access_url;
            let base = base.trim_end_matches('/');
            Json(json!({
                "mcpUrl": format!("{base}/mcp"),
                "tokenUrl": format!("{base}/api/mcp/token"),
                "refreshUrl": format!("{base}/api/mcp/refresh"),
                "revokeUrl": format!("{base}/api/mcp/revoke"),
                "capabilities": capabilities::capability_catalog(),
                "presets": capabilities::capability_presets(),
                "clients": st.mcp_auth.list_clients(),
            }))
            .into_response()
        }
        _ => unauthorized(),
    }
}

async fn create_mcp_client_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<McpClientCreateReq>,
) -> Response {
    let t = match extract_token(&headers) {
        Some(t) if st.auth.valid(&t) => t,
        _ => return unauthorized(),
    };
    let created_by = st
        .auth
        .session_info(&t)
        .map(|info| info.user.name)
        .unwrap_or_else(|| "admin".to_string());
    match st.mcp_auth.create_client(
        &req.name,
        &req.scopes,
        &req.allowed_networks,
        req.access_ttl_secs,
        req.refresh_ttl_secs,
        &created_by,
    ) {
        Ok(created) => Json(created).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn update_mcp_client_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<McpClientUpdateReq>,
) -> Response {
    if !extract_token(&headers)
        .map(|t| st.auth.valid(&t))
        .unwrap_or(false)
    {
        return unauthorized();
    }
    match st.mcp_auth.update_client(
        &id,
        req.name.as_deref(),
        req.scopes.as_deref(),
        req.allowed_networks.as_deref(),
        req.access_ttl_secs,
        req.refresh_ttl_secs,
    ) {
        Ok(updated) => Json(updated).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn revoke_mcp_client_tokens_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !extract_token(&headers)
        .map(|t| st.auth.valid(&t))
        .unwrap_or(false)
    {
        return unauthorized();
    }
    match st.mcp_auth.revoke_client_tokens(&id) {
        Ok(revoked) => Json(json!({ "ok": true, "revoked": revoked })).into_response(),
        Err(e) => auth_error_response(e),
    }
}

async fn revoke_mcp_client_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !extract_token(&headers)
        .map(|t| st.auth.valid(&t))
        .unwrap_or(false)
    {
        return unauthorized();
    }
    match st.mcp_auth.revoke_client(&id) {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => auth_error_response(e),
    }
}
