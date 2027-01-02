use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::AuthError;
use crate::capabilities::{
    highest_level, is_valid_nwid, matched_preset, normalize_allowed_networks, normalize_scopes,
    normalize_scopes_lossy, SCOPE_NETWORK_WRITE,
};
use crate::webauthn::ct_eq;

pub const DEFAULT_ACCESS_TTL_SECS: u64 = 3600; // 1h
pub const MIN_ACCESS_TTL_SECS: u64 = 60; // 1m
pub const MAX_ACCESS_TTL_SECS: u64 = 86_400; // 24h

pub const DEFAULT_REFRESH_TTL_SECS: u64 = 604_800; // 7d
pub const MIN_REFRESH_TTL_SECS: u64 = 300; // 5m
pub const MAX_REFRESH_TTL_SECS: u64 = 31_536_000; // 365d

/// 固定策略：AK 超过 30 天无访问自动禁用，需在控制台重新签发授权。
pub const AK_IDLE_TIMEOUT_SECS: u64 = 30 * 86_400;

const PRUNE_GRACE_SECS: u64 = 86_400; // keep expired tokens for 24h for diagnostics/reuse checks
const LAST_USED_PERSIST_INTERVAL_SECS: u64 = 60;

fn default_active() -> String {
    "active".to_string()
}

fn default_system() -> String {
    "system".to_string()
}

fn now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

fn random_hex(bytes: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..bytes).map(|_| format!("{:02x}", rng.gen::<u8>())).collect()
}

fn atomic_write<T: Serialize>(p: &Path, v: &T) -> std::io::Result<()> {
    let s = serde_json::to_string_pretty(v)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, s)?;
    std::fs::rename(&tmp, p)?;
    Ok(())
}

fn validate_ttls(access_ttl_secs: u64, refresh_ttl_secs: u64) -> Result<(), AuthError> {
    if !(MIN_ACCESS_TTL_SECS..=MAX_ACCESS_TTL_SECS).contains(&access_ttl_secs) {
        return Err(AuthError::BadRequest(format!(
            "Access Token 有效期须在 {MIN_ACCESS_TTL_SECS}–{MAX_ACCESS_TTL_SECS} 秒之间"
        )));
    }
    if !(MIN_REFRESH_TTL_SECS..=MAX_REFRESH_TTL_SECS).contains(&refresh_ttl_secs) {
        return Err(AuthError::BadRequest(format!(
            "Refresh Token 有效期须在 {MIN_REFRESH_TTL_SECS}–{MAX_REFRESH_TTL_SECS} 秒之间"
        )));
    }
    if access_ttl_secs > refresh_ttl_secs {
        return Err(AuthError::BadRequest(
            "Access Token 有效期不能大于 Refresh Token 有效期".to_string(),
        ));
    }
    Ok(())
}

// ============================================================================
// 数据模型（DATA_DIR/mcp_clients.json 与 DATA_DIR/mcp_tokens.json）
// ============================================================================

#[derive(Serialize, Deserialize, Clone)]
struct McpClient {
    id: String,
    name: String,
    ak: String,
    sk_hash: String,
    sk_prefix: String,
    scopes: Vec<String>,
    #[serde(default)]
    allowed_networks: Vec<String>,
    access_ttl_secs: u64,
    refresh_ttl_secs: u64,
    #[serde(default = "default_active")]
    status: String,
    created_at: u64,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    disabled_reason: Option<String>,
    #[serde(default = "default_system")]
    created_by: String,
    #[serde(default)]
    last_used_at: Option<u64>,
}

impl McpClient {
    fn last_activity_at(&self) -> u64 {
        self.last_used_at.unwrap_or(self.created_at)
    }

    fn is_idle_expired(&self, now: u64) -> bool {
        self.status == "active"
            && now.saturating_sub(self.last_activity_at()) >= AK_IDLE_TIMEOUT_SECS
    }

    fn to_public(&self, active_tokens: usize) -> McpClientPublic {
        let level = highest_level(&self.scopes).to_string();
        let preset = matched_preset(&self.scopes).map(|s| s.to_string());
        let active = self.status == "active";
        let idle_expires_at = if active {
            Some(self.last_activity_at().saturating_add(AK_IDLE_TIMEOUT_SECS))
        } else {
            None
        };
        McpClientPublic {
            id: self.id.clone(),
            name: self.name.clone(),
            ak: self.ak.clone(),
            sk_prefix: self.sk_prefix.clone(),
            scopes: self.scopes.clone(),
            level,
            preset,
            allowed_networks: self.allowed_networks.clone(),
            access_ttl_secs: self.access_ttl_secs,
            refresh_ttl_secs: self.refresh_ttl_secs,
            status: self.status.clone(),
            active,
            active_tokens,
            created_at: self.created_at,
            expires_at: self.expires_at,
            disabled_reason: self.disabled_reason.clone(),
            idle_timeout_secs: AK_IDLE_TIMEOUT_SECS,
            idle_expires_at,
            created_by: self.created_by.clone(),
            last_used_at: self.last_used_at,
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct McpTokenRecord {
    id: String,
    family_id: String,
    client_id: String,
    /// "access" | "refresh"
    kind: String,
    hash: String,
    scopes: Vec<String>,
    issued_at: u64,
    expires_at: u64,
    #[serde(default)]
    revoked: bool,
    #[serde(default)]
    used_at: Option<u64>,
}

#[derive(Serialize, Deserialize, Default)]
struct McpClientsFile {
    clients: Vec<McpClient>,
}

#[derive(Serialize, Deserialize, Default)]
struct McpTokensFile {
    tokens: Vec<McpTokenRecord>,
}

#[derive(Serialize, Clone, Debug)]
pub struct McpClientPublic {
    pub id: String,
    pub name: String,
    pub ak: String,
    #[serde(rename = "skPrefix")]
    pub sk_prefix: String,
    pub scopes: Vec<String>,
    pub level: String,
    pub preset: Option<String>,
    #[serde(rename = "allowedNetworks")]
    pub allowed_networks: Vec<String>,
    #[serde(rename = "accessTtlSecs")]
    pub access_ttl_secs: u64,
    #[serde(rename = "refreshTtlSecs")]
    pub refresh_ttl_secs: u64,
    pub status: String,
    pub active: bool,
    #[serde(rename = "activeTokens")]
    pub active_tokens: usize,
    #[serde(rename = "createdAt")]
    pub created_at: u64,
    #[serde(rename = "expiresAt")]
    pub expires_at: Option<u64>,
    #[serde(rename = "disabledReason")]
    pub disabled_reason: Option<String>,
    #[serde(rename = "idleTimeoutSecs")]
    pub idle_timeout_secs: u64,
    #[serde(rename = "idleExpiresAt")]
    pub idle_expires_at: Option<u64>,
    #[serde(rename = "createdBy")]
    pub created_by: String,
    #[serde(rename = "lastUsedAt")]
    pub last_used_at: Option<u64>,
}

#[derive(Serialize, Clone, Debug)]
pub struct McpClientCreated {
    #[serde(flatten)]
    pub client: McpClientPublic,
    /// 明文 SK —— 仅创建时返回一次。
    pub sk: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct TokenPairResp {
    pub token_type: &'static str,
    pub access_token: String,
    pub expires_in: u64,
    pub expires_at: u64,
    pub refresh_token: String,
    pub refresh_expires_in: u64,
    pub refresh_expires_at: u64,
    pub scope: String,
}

#[derive(Clone, Debug)]
pub struct McpAuthContext {
    #[allow(dead_code)]
    pub client_id: String,
    pub client_name: String,
    #[allow(dead_code)]
    pub ak: String,
    pub scopes: Vec<String>,
    pub allowed_networks: Vec<String>,
}

impl McpAuthContext {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    pub fn can_access_network(&self, nwid: &str) -> bool {
        self.allowed_networks.is_empty()
            || self
                .allowed_networks
                .iter()
                .any(|n| n.eq_ignore_ascii_case(nwid))
    }

    pub fn can_create_network(&self) -> bool {
        self.has_scope(SCOPE_NETWORK_WRITE) && self.allowed_networks.is_empty()
    }

    pub fn level(&self) -> &'static str {
        highest_level(&self.scopes)
    }
}

fn read_clients(p: &Path) -> Option<Vec<McpClient>> {
    let s = std::fs::read_to_string(p).ok()?;
    let f: McpClientsFile = serde_json::from_str(&s).ok()?;
    Some(f.clients)
}

fn read_tokens(p: &Path) -> Option<Vec<McpTokenRecord>> {
    let s = std::fs::read_to_string(p).ok()?;
    let f: McpTokensFile = serde_json::from_str(&s).ok()?;
    Some(f.tokens)
}

fn prune_stale_tokens(tokens: &mut Vec<McpTokenRecord>, now: u64) -> bool {
    let before = tokens.len();
    tokens.retain(|t| {
        if t.expires_at.saturating_add(PRUNE_GRACE_SECS) <= now {
            return false;
        }
        if t.revoked && t.used_at.is_none() && t.expires_at <= now {
            return false;
        }
        true
    });
    tokens.len() != before
}

fn sweep_idle_clients(
    clients: &mut [McpClient],
    tokens: &mut [McpTokenRecord],
    now: u64,
) -> (bool, bool) {
    let mut clients_changed = false;
    let mut tokens_changed = false;
    for c in clients.iter_mut() {
        if c.is_idle_expired(now) {
            let expired_at = c.last_activity_at().saturating_add(AK_IDLE_TIMEOUT_SECS).min(now);
            c.status = "disabled".to_string();
            c.disabled_reason = Some("idle_timeout".to_string());
            c.expires_at = Some(expired_at);
            clients_changed = true;
            for t in tokens.iter_mut() {
                if t.client_id == c.id && !t.revoked {
                    t.revoked = true;
                    tokens_changed = true;
                }
            }
        }
    }
    (clients_changed, tokens_changed)
}

// ============================================================================
// McpAuthState 实现
//   锁纪律：若需同时持有两把锁，严格按 `clients` -> `tokens` 顺序加锁；
//   所有 `save_*` 辅助方法接收已借用的 slice/Vec 引用，绝不内部重复加锁。
// ============================================================================

pub struct McpAuthState {
    clients_path: PathBuf,
    tokens_path: PathBuf,
    clients: Mutex<Vec<McpClient>>,
    tokens: Mutex<Vec<McpTokenRecord>>,
}

impl McpAuthState {
    pub fn new(data_dir: &str) -> Self {
        let dir = Path::new(data_dir);
        let _ = std::fs::create_dir_all(dir);

        let clients_path = dir.join("mcp_clients.json");
        let tokens_path = dir.join("mcp_tokens.json");
        let mut clients = read_clients(&clients_path).unwrap_or_default();
        for c in &mut clients {
            c.scopes = normalize_scopes_lossy(&c.scopes);
            c.allowed_networks = c
                .allowed_networks
                .iter()
                .map(|n| n.trim().to_ascii_lowercase())
                .filter(|n| is_valid_nwid(n))
                .collect();
        }
        let mut tokens = read_tokens(&tokens_path).unwrap_or_default();

        let now = now_secs();
        let (clients_swept, tokens_swept) = sweep_idle_clients(&mut clients, &mut tokens, now);
        if clients_swept {
            let _ = atomic_write(
                &clients_path,
                &McpClientsFile {
                    clients: clients.clone(),
                },
            );
        }
        if prune_stale_tokens(&mut tokens, now) || tokens_swept {
            let _ = atomic_write(
                &tokens_path,
                &McpTokensFile {
                    tokens: tokens.clone(),
                },
            );
        }

        Self {
            clients_path,
            tokens_path,
            clients: Mutex::new(clients),
            tokens: Mutex::new(tokens),
        }
    }

    fn save_clients(&self, clients: &[McpClient]) -> std::io::Result<()> {
        atomic_write(
            &self.clients_path,
            &McpClientsFile {
                clients: clients.to_vec(),
            },
        )
    }

    fn save_tokens(&self, tokens: &[McpTokenRecord]) -> std::io::Result<()> {
        atomic_write(
            &self.tokens_path,
            &McpTokensFile {
                tokens: tokens.to_vec(),
            },
        )
    }

    pub fn create_client(
        &self,
        name: &str,
        scopes: &[String],
        allowed_networks: &[String],
        access_ttl_secs: Option<u64>,
        refresh_ttl_secs: Option<u64>,
        created_by: &str,
    ) -> Result<McpClientCreated, AuthError> {
        let norm_scopes = normalize_scopes(scopes, true)?;
        let norm_nets = normalize_allowed_networks(allowed_networks)?;
        let at_ttl = access_ttl_secs.unwrap_or(DEFAULT_ACCESS_TTL_SECS);
        let rt_ttl = refresh_ttl_secs.unwrap_or(DEFAULT_REFRESH_TTL_SECS);
        validate_ttls(at_ttl, rt_ttl)?;

        let clean_name = if name.trim().is_empty() {
            "未命名智能体".to_string()
        } else {
            name.trim().to_string()
        };

        let id = format!("mcp_{}", random_hex(8));
        let ak = format!("ztak_{}", random_hex(12));
        let sk = format!("ztsk_{}", random_hex(24));
        let sk_prefix: String = sk.chars().take(10).collect();
        let created_at = now_secs();

        let client = McpClient {
            id,
            name: clean_name,
            ak,
            sk_hash: sha256_hex(&sk),
            sk_prefix,
            scopes: norm_scopes,
            allowed_networks: norm_nets,
            access_ttl_secs: at_ttl,
            refresh_ttl_secs: rt_ttl,
            status: "active".to_string(),
            created_at,
            expires_at: None,
            disabled_reason: None,
            created_by: created_by.to_string(),
            last_used_at: None,
        };

        let public = client.to_public(0);
        let mut clients = self.clients.lock().unwrap();
        clients.push(client);
        if let Err(e) = self.save_clients(&clients) {
            clients.pop();
            return Err(AuthError::Internal(format!("保存 MCP 授权失败: {e}")));
        }

        Ok(McpClientCreated { client: public, sk })
    }

    pub fn list_clients(&self) -> Vec<McpClientPublic> {
        let now = now_secs();
        let mut clients = self.clients.lock().unwrap();
        let mut tokens = self.tokens.lock().unwrap();
        let (clients_swept, tokens_swept) = sweep_idle_clients(&mut clients, &mut tokens, now);
        if clients_swept {
            let _ = self.save_clients(&clients);
        }
        if tokens_swept {
            let _ = self.save_tokens(&tokens);
        }
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for t in tokens.iter() {
            if !t.revoked && t.expires_at > now {
                *counts.entry(t.client_id.as_str()).or_insert(0) += 1;
            }
        }
        clients
            .iter()
            .map(|c| c.to_public(*counts.get(c.id.as_str()).unwrap_or(&0)))
            .collect()
    }

    pub fn update_client(
        &self,
        id: &str,
        name: Option<&str>,
        scopes: Option<&[String]>,
        allowed_networks: Option<&[String]>,
        access_ttl_secs: Option<u64>,
        refresh_ttl_secs: Option<u64>,
    ) -> Result<McpClientPublic, AuthError> {
        let now = now_secs();
        let mut clients = self.clients.lock().unwrap();
        let mut tokens = self.tokens.lock().unwrap();
        let (clients_swept, tokens_swept) = sweep_idle_clients(&mut clients, &mut tokens, now);
        if clients_swept {
            let _ = self.save_clients(&clients);
        }
        if tokens_swept {
            let _ = self.save_tokens(&tokens);
        }

        let idx = clients
            .iter()
            .position(|c| c.id == id && c.status == "active")
            .ok_or_else(|| {
                AuthError::CredentialNotFound(
                    "MCP 授权不存在或已禁用（超过 30 天无访问需重新授权）".into(),
                )
            })?;

        let new_scopes = match scopes {
            Some(s) => normalize_scopes(s, false)?,
            None => clients[idx].scopes.clone(),
        };
        let new_nets = match allowed_networks {
            Some(n) => normalize_allowed_networks(n)?,
            None => clients[idx].allowed_networks.clone(),
        };
        let new_at = access_ttl_secs.unwrap_or(clients[idx].access_ttl_secs);
        let new_rt = refresh_ttl_secs.unwrap_or(clients[idx].refresh_ttl_secs);
        validate_ttls(new_at, new_rt)?;

        let old = clients[idx].clone();
        if let Some(n) = name.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            clients[idx].name = n.to_string();
        }
        clients[idx].scopes = new_scopes;
        clients[idx].allowed_networks = new_nets;
        clients[idx].access_ttl_secs = new_at;
        clients[idx].refresh_ttl_secs = new_rt;

        if let Err(e) = self.save_clients(&clients) {
            clients[idx] = old;
            return Err(AuthError::Internal(format!("保存 MCP 授权失败: {e}")));
        }

        let active_tokens = tokens
            .iter()
            .filter(|t| t.client_id == id && !t.revoked && t.expires_at > now)
            .count();
        Ok(clients[idx].to_public(active_tokens))
    }

    pub fn revoke_client_tokens(&self, id: &str) -> Result<usize, AuthError> {
        {
            let clients = self.clients.lock().unwrap();
            if !clients.iter().any(|c| c.id == id) {
                return Err(AuthError::CredentialNotFound("MCP 授权不存在".into()));
            }
        }
        let mut tokens = self.tokens.lock().unwrap();
        let mut revoked_count = 0usize;
        for t in tokens.iter_mut() {
            if t.client_id == id && !t.revoked {
                t.revoked = true;
                revoked_count += 1;
            }
        }
        if revoked_count > 0 {
            if let Err(e) = self.save_tokens(&tokens) {
                return Err(AuthError::Internal(format!("保存令牌状态失败: {e}")));
            }
        }
        Ok(revoked_count)
    }

    pub fn revoke_client(&self, id: &str) -> Result<(), AuthError> {
        let now = now_secs();
        let mut clients = self.clients.lock().unwrap();
        let idx = clients
            .iter()
            .position(|c| c.id == id && c.status == "active")
            .ok_or_else(|| AuthError::CredentialNotFound("MCP 授权不存在或已禁用".into()))?;
        let old_status = clients[idx].status.clone();
        let old_exp = clients[idx].expires_at;
        let old_reason = clients[idx].disabled_reason.clone();
        clients[idx].status = "disabled".to_string();
        clients[idx].expires_at = Some(now);
        clients[idx].disabled_reason = Some("revoked".to_string());
        if let Err(e) = self.save_clients(&clients) {
            clients[idx].status = old_status;
            clients[idx].expires_at = old_exp;
            clients[idx].disabled_reason = old_reason;
            return Err(AuthError::Internal(format!("吊销 MCP 授权失败: {e}")));
        }

        let mut tokens = self.tokens.lock().unwrap();
        let mut changed = false;
        for t in tokens.iter_mut() {
            if t.client_id == id && !t.revoked {
                t.revoked = true;
                changed = true;
            }
        }
        if changed {
            let _ = self.save_tokens(&tokens);
        }
        Ok(())
    }

    pub fn exchange_ak_sk(&self, ak: &str, sk: &str) -> Result<TokenPairResp, AuthError> {
        let ak = ak.trim();
        let sk = sk.trim();
        if ak.is_empty() || sk.is_empty() {
            return Err(AuthError::Unauthorized("AK 或 SK 不能为空".into()));
        }
        let sk_hash = sha256_hex(sk);
        let now = now_secs();

        // 严格保持 clients -> tokens 加锁顺序。
        let mut clients = self.clients.lock().unwrap();
        let mut tokens = self.tokens.lock().unwrap();
        let (clients_swept, tokens_swept) = sweep_idle_clients(&mut clients, &mut tokens, now);
        if clients_swept {
            let _ = self.save_clients(&clients);
        }
        if tokens_swept {
            let _ = self.save_tokens(&tokens);
        }

        let (client_id, scopes, at_ttl, rt_ttl) = {
            let c = clients
                .iter_mut()
                .find(|c| c.ak == ak)
                .ok_or_else(|| AuthError::Unauthorized("无效的 AK 或 SK".into()))?;
            if !ct_eq(sk_hash.as_bytes(), c.sk_hash.as_bytes()) {
                return Err(AuthError::Unauthorized("无效的 AK 或 SK".into()));
            }
            if c.status != "active" {
                if c.disabled_reason.as_deref() == Some("idle_timeout") {
                    return Err(AuthError::Unauthorized(
                        "AK 超过 30 天无访问已自动禁用，请在控制台重新授权".into(),
                    ));
                }
                return Err(AuthError::Unauthorized("无效的 AK 或 SK".into()));
            }
            c.last_used_at = Some(now);
            let out = (
                c.id.clone(),
                c.scopes.clone(),
                c.access_ttl_secs,
                c.refresh_ttl_secs,
            );
            let _ = self.save_clients(&clients);
            out
        };

        let family_id = format!("fam_{}", random_hex(8));
        let access_raw = format!("ztma_{}", random_hex(32));
        let refresh_raw = format!("ztmr_{}", random_hex(32));
        let at_exp = now.saturating_add(at_ttl);
        let rt_exp = now.saturating_add(rt_ttl);

        prune_stale_tokens(&mut tokens, now);
        tokens.push(McpTokenRecord {
            id: format!("tok_{}", random_hex(8)),
            family_id: family_id.clone(),
            client_id: client_id.clone(),
            kind: "access".to_string(),
            hash: sha256_hex(&access_raw),
            scopes: scopes.clone(),
            issued_at: now,
            expires_at: at_exp,
            revoked: false,
            used_at: None,
        });
        tokens.push(McpTokenRecord {
            id: format!("tok_{}", random_hex(8)),
            family_id,
            client_id,
            kind: "refresh".to_string(),
            hash: sha256_hex(&refresh_raw),
            scopes: scopes.clone(),
            issued_at: now,
            expires_at: rt_exp,
            revoked: false,
            used_at: None,
        });
        if let Err(e) = self.save_tokens(&tokens) {
            return Err(AuthError::Internal(format!("签发令牌失败: {e}")));
        }

        Ok(TokenPairResp {
            token_type: "Bearer",
            access_token: access_raw,
            expires_in: at_exp.saturating_sub(now),
            expires_at: at_exp,
            refresh_token: refresh_raw,
            refresh_expires_in: rt_exp.saturating_sub(now),
            refresh_expires_at: rt_exp,
            scope: scopes.join(" "),
        })
    }

    pub fn refresh_access_token(
        &self,
        raw_refresh: &str,
        optional_ak: Option<&str>,
    ) -> Result<TokenPairResp, AuthError> {
        let raw_refresh = raw_refresh.trim();
        if !raw_refresh.starts_with("ztmr_") {
            return Err(AuthError::Unauthorized("refresh token 无效".into()));
        }
        let hash = sha256_hex(raw_refresh);
        let now = now_secs();

        // 严格保持 clients -> tokens 加锁顺序。
        let mut clients = self.clients.lock().unwrap();
        let mut tokens = self.tokens.lock().unwrap();
        let (clients_swept, tokens_swept) = sweep_idle_clients(&mut clients, &mut tokens, now);
        if clients_swept {
            let _ = self.save_clients(&clients);
        }
        if tokens_swept {
            let _ = self.save_tokens(&tokens);
        }

        let idx = tokens
            .iter()
            .position(|t| t.kind == "refresh" && ct_eq(t.hash.as_bytes(), hash.as_bytes()))
            .ok_or_else(|| AuthError::Unauthorized("refresh token 无效或已过期".into()))?;

        // Refresh token 重用检测：已轮换的 RT 再次被使用，立即吊销同族全部令牌。
        if tokens[idx].used_at.is_some() {
            let fam = tokens[idx].family_id.clone();
            for t in tokens.iter_mut() {
                if t.family_id == fam {
                    t.revoked = true;
                }
            }
            let _ = self.save_tokens(&tokens);
            return Err(AuthError::Unauthorized(
                "refresh token reuse detected; session revoked".into(),
            ));
        }

        let client_id = tokens[idx].client_id.clone();
        let family_id = tokens[idx].family_id.clone();
        let fixed_rt_exp = tokens[idx].expires_at;

        if let Some(c) = clients.iter().find(|c| c.id == client_id) {
            if c.status != "active" && c.disabled_reason.as_deref() == Some("idle_timeout") {
                return Err(AuthError::Unauthorized(
                    "AK 超过 30 天无访问已自动禁用，请在控制台重新授权".into(),
                ));
            }
        }

        if tokens[idx].revoked || now >= tokens[idx].expires_at {
            return Err(AuthError::Unauthorized("refresh token 无效或已过期".into()));
        }

        let client_idx = clients
            .iter()
            .position(|c| c.id == client_id && c.status == "active")
            .ok_or_else(|| AuthError::Unauthorized("MCP 授权已被禁用".into()))?;

        if let Some(ak) = optional_ak.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            if clients[client_idx].ak != ak {
                return Err(AuthError::Unauthorized("AK 与 refresh token 不匹配".into()));
            }
        }

        // 标记旧 RT 已使用并吊销同族旧 AT/RT，防止并发/重放。
        tokens[idx].used_at = Some(now);
        tokens[idx].revoked = true;
        for t in tokens.iter_mut() {
            if t.family_id == family_id && !t.revoked {
                t.revoked = true;
            }
        }

        let scopes = clients[client_idx].scopes.clone();
        let access_ttl_secs = clients[client_idx].access_ttl_secs;
        let at_exp = std::cmp::min(now.saturating_add(access_ttl_secs), fixed_rt_exp);
        let access_raw = format!("ztma_{}", random_hex(32));
        let refresh_raw = format!("ztmr_{}", random_hex(32));

        prune_stale_tokens(&mut tokens, now);
        tokens.push(McpTokenRecord {
            id: format!("tok_{}", random_hex(8)),
            family_id: family_id.clone(),
            client_id: client_id.clone(),
            kind: "access".to_string(),
            hash: sha256_hex(&access_raw),
            scopes: scopes.clone(),
            issued_at: now,
            expires_at: at_exp,
            revoked: false,
            used_at: None,
        });
        tokens.push(McpTokenRecord {
            id: format!("tok_{}", random_hex(8)),
            family_id,
            client_id,
            kind: "refresh".to_string(),
            hash: sha256_hex(&refresh_raw),
            scopes: scopes.clone(),
            issued_at: now,
            expires_at: fixed_rt_exp, // 保持绝对过期时间，确保 refresh_ttl 严格限制总会话时长
            revoked: false,
            used_at: None,
        });

        if let Err(e) = self.save_tokens(&tokens) {
            return Err(AuthError::Internal(format!("刷新令牌失败: {e}")));
        }
        clients[client_idx].last_used_at = Some(now);
        let _ = self.save_clients(&clients);

        Ok(TokenPairResp {
            token_type: "Bearer",
            access_token: access_raw,
            expires_in: at_exp.saturating_sub(now),
            expires_at: at_exp,
            refresh_token: refresh_raw,
            refresh_expires_in: fixed_rt_exp.saturating_sub(now),
            refresh_expires_at: fixed_rt_exp,
            scope: scopes.join(" "),
        })
    }

    pub fn revoke_token(&self, raw_token: &str) -> bool {
        let raw_token = raw_token.trim();
        if raw_token.is_empty() {
            return false;
        }
        let hash = sha256_hex(raw_token);
        let mut tokens = self.tokens.lock().unwrap();
        let target = tokens
            .iter()
            .position(|t| ct_eq(t.hash.as_bytes(), hash.as_bytes()));
        let Some(idx) = target else {
            return false;
        };
        let is_refresh = tokens[idx].kind == "refresh";
        let fam = tokens[idx].family_id.clone();
        if is_refresh {
            for t in tokens.iter_mut() {
                if t.family_id == fam {
                    t.revoked = true;
                }
            }
        } else {
            tokens[idx].revoked = true;
        }
        let _ = self.save_tokens(&tokens);
        true
    }

    pub fn verify_access_token(&self, raw_token: &str) -> Option<McpAuthContext> {
        let raw_token = raw_token.trim();
        if !raw_token.starts_with("ztma_") {
            return None;
        }
        let hash = sha256_hex(raw_token);
        let now = now_secs();

        // 严格保持 clients -> tokens 加锁顺序。
        let mut clients = self.clients.lock().unwrap();
        let mut tokens = self.tokens.lock().unwrap();
        let (clients_swept, tokens_swept) = sweep_idle_clients(&mut clients, &mut tokens, now);
        if clients_swept {
            let _ = self.save_clients(&clients);
        }
        if tokens_swept {
            let _ = self.save_tokens(&tokens);
        }

        let rec = tokens.iter().find(|t| {
            t.kind == "access"
                && !t.revoked
                && now < t.expires_at
                && ct_eq(t.hash.as_bytes(), hash.as_bytes())
        })?;
        let client = clients
            .iter_mut()
            .find(|c| c.id == rec.client_id && c.status == "active")?;

        let should_persist = client
            .last_used_at
            .map(|ts| now.saturating_sub(ts) >= LAST_USED_PERSIST_INTERVAL_SECS)
            .unwrap_or(true);
        if should_persist {
            client.last_used_at = Some(now);
            let ctx = McpAuthContext {
                client_id: client.id.clone(),
                client_name: client.name.clone(),
                ak: client.ak.clone(),
                scopes: client.scopes.clone(),
                allowed_networks: client.allowed_networks.clone(),
            };
            let _ = self.save_clients(&clients);
            return Some(ctx);
        }

        Some(McpAuthContext {
            client_id: client.id.clone(),
            client_name: client.name.clone(),
            ak: client.ak.clone(),
            scopes: client.scopes.clone(),
            allowed_networks: client.allowed_networks.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capabilities::{
        SCOPE_DANGER_DELETE, SCOPE_MEMBER_WRITE, SCOPE_NETWORK_WRITE, SCOPE_NODE_ADMIN,
        SCOPE_OBS_READ, SCOPE_RULES_WRITE,
    };

    fn test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zt-console-mcp-auth-test-{}-{}-{}",
            label,
            std::process::id(),
            random_hex(8)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ak_sk_exchange_refresh_rotation_reuse_and_persistence() {
        let dir = test_dir("lifecycle");
        let st = McpAuthState::new(dir.to_str().unwrap());

        let created = st
            .create_client(
                "Claude 运维助手",
                &["read".into(), "write".into()],
                &[],
                Some(300),
                Some(3600),
                "admin",
            )
            .unwrap();
        assert!(created.client.ak.starts_with("ztak_"));
        assert!(created.sk.starts_with("ztsk_"));
        assert_eq!(
            created.client.scopes,
            vec![
                SCOPE_OBS_READ,
                SCOPE_MEMBER_WRITE,
                SCOPE_NETWORK_WRITE,
                SCOPE_DANGER_DELETE,
            ]
        );
        assert_eq!(created.client.level, "L4");
        assert_eq!(created.client.preset, None);

        // Wrong SK fails.
        assert!(matches!(
            st.exchange_ak_sk(&created.client.ak, "ztsk_wrong"),
            Err(AuthError::Unauthorized(_))
        ));

        // Valid AK/SK exchange works.
        let pair1 = st.exchange_ak_sk(&created.client.ak, &created.sk).unwrap();
        assert!(pair1.access_token.starts_with("ztma_"));
        assert!(pair1.refresh_token.starts_with("ztmr_"));
        let ctx1 = st.verify_access_token(&pair1.access_token).unwrap();
        assert!(ctx1.has_scope(SCOPE_MEMBER_WRITE));
        assert!(ctx1.has_scope(SCOPE_NETWORK_WRITE));
        assert!(ctx1.has_scope(SCOPE_DANGER_DELETE));
        assert!(!ctx1.has_scope(SCOPE_RULES_WRITE));
        assert!(!ctx1.has_scope(SCOPE_NODE_ADMIN));
        assert_eq!(ctx1.ak, created.client.ak);
        // Refresh token cannot be used as access token.
        assert!(st.verify_access_token(&pair1.refresh_token).is_none());

        // Reload from disk preserves client and valid access token.
        let st2 = McpAuthState::new(dir.to_str().unwrap());
        assert!(st2.verify_access_token(&pair1.access_token).is_some());

        // Refresh rotation keeps fixed refresh_expires_at and revokes old access token.
        let pair2 = st2
            .refresh_access_token(&pair1.refresh_token, Some(&created.client.ak))
            .unwrap();
        assert_ne!(pair2.access_token, pair1.access_token);
        assert_ne!(pair2.refresh_token, pair1.refresh_token);
        assert_eq!(pair2.refresh_expires_at, pair1.refresh_expires_at);
        assert!(st2.verify_access_token(&pair1.access_token).is_none());
        assert!(st2.verify_access_token(&pair2.access_token).is_some());

        // Reuse detection: replaying already-rotated pair1.refresh_token revokes the entire family!
        assert!(matches!(
            st2.refresh_access_token(&pair1.refresh_token, None),
            Err(AuthError::Unauthorized(_))
        ));
        assert!(st2.verify_access_token(&pair2.access_token).is_none());
        assert!(matches!(
            st2.refresh_access_token(&pair2.refresh_token, None),
            Err(AuthError::Unauthorized(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ttl_expiry_update_and_revocation() {
        let dir = test_dir("expiry");
        let st = McpAuthState::new(dir.to_str().unwrap());

        // Invalid TTLs and invalid allowed_networks rejected.
        assert!(matches!(
            st.create_client("bad", &["obs:read".into()], &[], Some(10), Some(600), "admin"),
            Err(AuthError::BadRequest(_))
        ));
        assert!(matches!(
            st.create_client("bad2", &["obs:read".into()], &[], Some(3600), Some(600), "admin"),
            Err(AuthError::BadRequest(_))
        ));
        assert!(matches!(
            st.create_client(
                "bad3",
                &["obs:read".into()],
                &["not-a-nwid".into()],
                Some(300),
                Some(600),
                "admin"
            ),
            Err(AuthError::BadRequest(_))
        ));

        let c = st
            .create_client(
                "只读代理",
                &["L1".into()],
                &["8056C2E21C000001".into()],
                Some(120),
                Some(600),
                "admin",
            )
            .unwrap();
        assert_eq!(c.client.preset.as_deref(), Some("L1"));
        assert_eq!(c.client.allowed_networks, vec!["8056c2e21c000001"]);
        let pair = st.exchange_ak_sk(&c.client.ak, &c.sk).unwrap();
        let ctx = st.verify_access_token(&pair.access_token).unwrap();
        assert!(!ctx.has_scope(SCOPE_MEMBER_WRITE));
        assert!(ctx.can_access_network("8056c2e21c000001"));
        assert!(!ctx.can_access_network("8056c2e21c000002"));
        assert!(!ctx.can_create_network());

        // Force access token expiry while refresh token remains valid -> refresh succeeds.
        {
            let mut toks = st.tokens.lock().unwrap();
            let at_hash = sha256_hex(&pair.access_token);
            toks.iter_mut()
                .find(|t| t.hash == at_hash)
                .unwrap()
                .expires_at = now_secs().saturating_sub(1);
        }
        assert!(st.verify_access_token(&pair.access_token).is_none());
        let pair2 = st.refresh_access_token(&pair.refresh_token, None).unwrap();
        assert!(st.verify_access_token(&pair2.access_token).is_some());

        // Dynamic update to custom combination + clearing allowed_networks takes effect immediately on active token.
        let updated = st
            .update_client(
                &c.client.id,
                Some("规则与节点管理员"),
                Some(&["obs:read".into(), "node:admin".into()]),
                Some(&[]),
                Some(600),
                Some(7200),
            )
            .unwrap();
        assert_eq!(updated.name, "规则与节点管理员");
        assert_eq!(updated.scopes, vec![SCOPE_OBS_READ, SCOPE_NODE_ADMIN]);
        assert_eq!(updated.level, "L4");
        assert_eq!(updated.preset, None);
        assert!(updated.allowed_networks.is_empty());
        assert_eq!(updated.access_ttl_secs, 600);
        assert_eq!(updated.refresh_ttl_secs, 7200);
        let ctx_after = st.verify_access_token(&pair2.access_token).unwrap();
        assert!(ctx_after.has_scope(SCOPE_NODE_ADMIN));
        assert!(ctx_after.can_access_network("8056c2e21c000002"));

        // Force refresh token expiry -> refresh fails.
        {
            let mut toks = st.tokens.lock().unwrap();
            let rt_hash = sha256_hex(&pair2.refresh_token);
            toks.iter_mut()
                .find(|t| t.hash == rt_hash)
                .unwrap()
                .expires_at = now_secs().saturating_sub(1);
        }
        assert!(matches!(
            st.refresh_access_token(&pair2.refresh_token, None),
            Err(AuthError::Unauthorized(_))
        ));

        let pair3 = st.exchange_ak_sk(&c.client.ak, &c.sk).unwrap();
        assert!(st.revoke_client_tokens(&c.client.id).unwrap() >= 2);
        assert!(st.verify_access_token(&pair3.access_token).is_none());
        assert!(st.exchange_ak_sk(&c.client.ak, &c.sk).is_ok());

        // Revoking client disables AK/SK and revokes tokens.
        let pair4 = st.exchange_ak_sk(&c.client.ak, &c.sk).unwrap();
        st.revoke_client(&c.client.id).unwrap();
        assert!(st.verify_access_token(&pair4.access_token).is_none());
        assert!(matches!(
            st.exchange_ak_sk(&c.client.ak, &c.sk),
            Err(AuthError::Unauthorized(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preset_shorthands_expand_cleanly() {
        let dir = test_dir("presets");
        let st = McpAuthState::new(dir.to_str().unwrap());

        let l2 = st
            .create_client("l2", &["L2".into()], &[], None, None, "admin")
            .unwrap();
        assert_eq!(l2.client.preset.as_deref(), Some("L2"));
        assert_eq!(l2.client.scopes, vec![SCOPE_OBS_READ, SCOPE_MEMBER_WRITE]);

        let l3p = st
            .create_client("l3+", &["l3+".into()], &[], None, None, "admin")
            .unwrap();
        assert_eq!(l3p.client.preset.as_deref(), Some("L3+"));
        assert!(l3p.client.scopes.contains(&SCOPE_RULES_WRITE.to_string()));
        assert!(!l3p.client.scopes.contains(&SCOPE_DANGER_DELETE.to_string()));

        let l4 = st
            .create_client("l4", &["L4".into()], &[], None, None, "admin")
            .unwrap();
        assert_eq!(l4.client.preset.as_deref(), Some("L4"));
        assert_eq!(l4.client.scopes.len(), 6);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ak_idle_30_days_auto_disables_and_revokes_tokens() {
        let dir = test_dir("idle_30d");
        let st = McpAuthState::new(dir.to_str().unwrap());

        let created = st
            .create_client("闲置测试代理", &["L1".into()], &[], Some(300), Some(3600), "admin")
            .unwrap();
        assert_eq!(created.client.idle_timeout_secs, AK_IDLE_TIMEOUT_SECS);
        assert!(created.client.idle_expires_at.is_some());
        assert!(created.client.last_used_at.is_none());

        // Exchange updates last_used_at.
        let pair1 = st.exchange_ak_sk(&created.client.ak, &created.sk).unwrap();
        let listed = st.list_clients();
        assert!(listed[0].last_used_at.is_some());

        // Move last_used_at back by 100s -> verify_access_token persists new last_used_at.
        let earlier = now_secs().saturating_sub(100);
        {
            let mut clients = st.clients.lock().unwrap();
            clients[0].last_used_at = Some(earlier);
        }
        assert!(st.verify_access_token(&pair1.access_token).is_some());
        assert!(st.list_clients()[0].last_used_at.unwrap() > earlier);

        // Move last_used_at back by 100s -> refresh_access_token also updates last_used_at.
        {
            let mut clients = st.clients.lock().unwrap();
            clients[0].last_used_at = Some(earlier);
        }
        let pair2 = st
            .refresh_access_token(&pair1.refresh_token, Some(&created.client.ak))
            .unwrap();
        assert!(st.list_clients()[0].last_used_at.unwrap() > earlier);

        // Push last_used_at beyond 30 days -> verify, refresh, exchange, update all reject and persist disabled state.
        let stale = now_secs().saturating_sub(AK_IDLE_TIMEOUT_SECS + 5);
        {
            let mut clients = st.clients.lock().unwrap();
            clients[0].last_used_at = Some(stale);
            st.save_clients(&clients).unwrap();
        }
        assert!(st.verify_access_token(&pair2.access_token).is_none());
        let list_after = st.list_clients();
        assert!(!list_after[0].active);
        assert_eq!(list_after[0].disabled_reason.as_deref(), Some("idle_timeout"));
        assert!(list_after[0].idle_expires_at.is_none());

        let refresh_err = st
            .refresh_access_token(&pair2.refresh_token, Some(&created.client.ak))
            .unwrap_err();
        assert!(matches!(refresh_err, AuthError::Unauthorized(ref m) if m.contains("30 天")));

        let ex_err = st.exchange_ak_sk(&created.client.ak, &created.sk).unwrap_err();
        assert!(matches!(ex_err, AuthError::Unauthorized(ref m) if m.contains("30 天")));

        // Wrong SK does not leak idle_timeout reason.
        let wrong_err = st.exchange_ak_sk(&created.client.ak, "ztsk_wrong").unwrap_err();
        assert!(matches!(wrong_err, AuthError::Unauthorized(ref m) if !m.contains("30 天")));

        assert!(matches!(
            st.update_client(&created.client.id, Some("x"), None, None, None, None),
            Err(AuthError::CredentialNotFound(_))
        ));

        // Reloading from disk preserves disabled_reason.
        let st_reload = McpAuthState::new(dir.to_str().unwrap());
        let reloaded = st_reload.list_clients();
        assert!(!reloaded[0].active);
        assert_eq!(reloaded[0].disabled_reason.as_deref(), Some("idle_timeout"));

        // Never-used client older than 30 days since created_at is also auto-disabled.
        let unused = st_reload
            .create_client("从未访问代理", &["L1".into()], &[], None, None, "admin")
            .unwrap();
        {
            let mut clients = st_reload.clients.lock().unwrap();
            let c = clients.iter_mut().find(|c| c.id == unused.client.id).unwrap();
            c.created_at = now_secs().saturating_sub(AK_IDLE_TIMEOUT_SECS + 1);
            c.last_used_at = None;
            st_reload.save_clients(&clients).unwrap();
        }
        let unused_err = st_reload
            .exchange_ak_sk(&unused.client.ak, &unused.sk)
            .unwrap_err();
        assert!(matches!(unused_err, AuthError::Unauthorized(ref m) if m.contains("30 天")));
        let final_list = st_reload.list_clients();
        let u_pub = final_list.iter().find(|c| c.id == unused.client.id).unwrap();
        assert!(!u_pub.active);
        assert_eq!(u_pub.disabled_reason.as_deref(), Some("idle_timeout"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
