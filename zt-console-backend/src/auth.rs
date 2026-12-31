use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::webauthn::{
    aaguid_provider_name, b64url_encode, ct_eq, is_valid_b64url, parse_client_data,
    verify_assertion, verify_registration, COSE_ALG_EDDSA, COSE_ALG_ES256, COSE_ALG_RS256,
};

const CHALLENGE_TTL: Duration = Duration::from_secs(300);
const SESSION_TTL: Duration = Duration::from_secs(60 * 60 * 24 * 7);

fn default_active() -> String {
    "active".to_string()
}
fn default_system() -> String {
    "system".to_string()
}
fn default_user_name() -> String {
    "admin".to_string()
}
fn default_display_name() -> String {
    "管理员".to_string()
}

// ============================================================================
// WebAuthn 配置
// ============================================================================

pub fn normalize_origin(s: &str) -> String {
    let trimmed = s.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        format!("{scheme}://{authority}")
    } else {
        trimmed.trim_end_matches('/').to_string()
    }
}

pub fn normalize_base_path(s: &str) -> String {
    let trimmed = s.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

#[derive(Clone, Debug)]
pub struct WebAuthnConfig {
    pub rp_id: String,
    pub rp_name: String,
    pub allowed_origins: Vec<String>,
    pub base_path: String,
}

impl WebAuthnConfig {
    pub fn from_env() -> Self {
        let rp_id = std::env::var("WEBAUTHN_RP_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "one.kedyy.com".to_string());

        let rp_name = std::env::var("WEBAUTHN_RP_NAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ZeroTier 控制台".to_string());

        let allowed_origins = std::env::var("WEBAUTHN_ORIGIN")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(normalize_origin)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![format!("https://{rp_id}")]);

        let base_path = match std::env::var("BASE_PATH") {
            Ok(v) => normalize_base_path(&v),
            Err(_) => "/lan/console".to_string(),
        };

        Self {
            rp_id,
            rp_name,
            allowed_origins,
            base_path,
        }
    }

    pub fn primary_origin(&self) -> &str {
        self.allowed_origins
            .first()
            .map(|s| s.as_str())
            .unwrap_or("")
    }

    pub fn access_url(&self) -> String {
        format!("{}{}/", self.primary_origin(), self.base_path)
    }

    pub fn is_https(&self) -> bool {
        self.primary_origin().starts_with("https://")
    }
}

// ============================================================================
// 数据模型（DATA_DIR/passkeys.json 与 DATA_DIR/apikeys.json）
//   采用「临时文件 + rename」原子写，避免崩溃损坏；
//   吊销/删除为软删除（status="disabled"，记录 expires_at）。
// ============================================================================

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AdminUser {
    /// 32 随机字节的 unpadded Base64URL 字符串（用于 WebAuthn user.id 与 Signal API）。
    pub id: String,
    #[serde(default = "default_user_name")]
    pub name: String,
    #[serde(default = "default_display_name", rename = "displayName")]
    pub display_name: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct PasskeyRecord {
    id: String,
    user_id: String,
    name: String,
    aaguid: String,
    credential_public_key: String,
    alg: i64,
    device_type: String,
    backed_up: bool,
    #[serde(default)]
    transports: Vec<String>,
    counter: u32,
    #[serde(default = "default_active")]
    status: String,
    created_at: u64,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    last_used_at: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone)]
struct PasskeyStore {
    user: AdminUser,
    #[serde(default)]
    credentials: Vec<PasskeyRecord>,
}

impl PasskeyRecord {
    fn to_public(&self) -> PasskeyPublic {
        PasskeyPublic {
            id: self.id.clone(),
            name: self.name.clone(),
            aaguid: self.aaguid.clone(),
            alg: self.alg,
            device_type: self.device_type.clone(),
            backed_up: self.backed_up,
            transports: self.transports.clone(),
            registered_at: self.created_at,
            last_used_at: self.last_used_at,
        }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct PasskeyPublic {
    pub id: String,
    pub name: String,
    pub aaguid: String,
    pub alg: i64,
    #[serde(rename = "deviceType")]
    pub device_type: String,
    #[serde(rename = "backedUp")]
    pub backed_up: bool,
    pub transports: Vec<String>,
    #[serde(rename = "registeredAt")]
    pub registered_at: u64,
    #[serde(rename = "lastUsedAt")]
    pub last_used_at: Option<u64>,
}

#[derive(Serialize, Clone)]
pub struct PasskeyListResp {
    #[serde(rename = "rpId")]
    pub rp_id: String,
    #[serde(rename = "userId")]
    pub user_id: String,
    pub credentials: Vec<PasskeyPublic>,
}

#[derive(Serialize, Clone)]
pub struct UserUpdateResp {
    pub id: String,
    #[serde(rename = "userId")]
    pub user_id: String,
    pub name: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    #[serde(rename = "rpId")]
    pub rp_id: String,
}

#[derive(Serialize, Clone)]
pub struct AuthStatus {
    pub initialized: bool,
    #[serde(rename = "rpId")]
    pub rp_id: String,
    #[serde(rename = "rpName")]
    pub rp_name: String,
    pub origin: String,
    #[serde(rename = "basePath")]
    pub base_path: String,
    #[serde(rename = "accessUrl")]
    pub access_url: String,
}

#[derive(Clone)]
pub struct SessionInfo {
    pub user: AdminUser,
    pub credential_id: String,
    pub passkey_name: String,
    pub rp_id: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct ApiKey {
    id: String,
    name: String,
    /// 明文 key 的前若干字符，供 UI 辨识。
    prefix: String,
    /// 随机 token 的 sha256 hex（随机密钥用 sha256 即可，无需 KDF）。
    hash: String,
    #[serde(default = "crate::capabilities::default_legacy_api_key_scopes")]
    scopes: Vec<String>,
    #[serde(default)]
    allowed_networks: Vec<String>,
    #[serde(default = "default_active")]
    status: String,
    created_at: u64,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default = "default_system")]
    created_by: String,
    #[serde(default)]
    last_used_at: Option<u64>,
}

impl ApiKey {
    fn to_public(&self) -> ApiKeyPublic {
        let level = crate::capabilities::highest_level(&self.scopes).to_string();
        let preset = crate::capabilities::matched_preset(&self.scopes).map(|s| s.to_string());
        ApiKeyPublic {
            id: self.id.clone(),
            name: self.name.clone(),
            prefix: self.prefix.clone(),
            scopes: self.scopes.clone(),
            level,
            preset,
            allowed_networks: self.allowed_networks.clone(),
            status: self.status.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            created_by: self.created_by.clone(),
            last_used_at: self.last_used_at,
            active: self.status == "active",
        }
    }
}

#[derive(Serialize, Clone)]
pub struct ApiKeyPublic {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub scopes: Vec<String>,
    pub level: String,
    pub preset: Option<String>,
    #[serde(rename = "allowedNetworks")]
    pub allowed_networks: Vec<String>,
    pub status: String,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub created_by: String,
    pub last_used_at: Option<u64>,
    pub active: bool,
}

#[derive(Serialize)]
pub struct ApiKeyIssued {
    pub id: String,
    pub name: String,
    pub prefix: String,
    /// 明文 key —— 仅在创建时返回一次。
    pub key: String,
    pub scopes: Vec<String>,
    pub level: String,
    pub preset: Option<String>,
    #[serde(rename = "allowedNetworks")]
    pub allowed_networks: Vec<String>,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthPrincipal {
    Session,
    ApiKey {
        scopes: Vec<String>,
        allowed_networks: Vec<String>,
    },
}

#[derive(Serialize, Deserialize, Default)]
struct KeysFile {
    keys: Vec<ApiKey>,
}

#[derive(Deserialize)]
pub struct RegisterResponsePayload {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    #[serde(rename = "attestationObject")]
    pub attestation_object: String,
    #[serde(default)]
    pub transports: Vec<String>,
}

#[derive(Deserialize)]
pub struct RegisterFinishReq {
    pub id: String,
    pub response: RegisterResponsePayload,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginResponsePayload {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: String,
    pub signature: String,
    #[serde(rename = "userHandle", default)]
    pub user_handle: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginFinishReq {
    pub id: String,
    pub response: LoginResponsePayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    Unauthorized(String),
    CredentialNotFound(String),
    BadRequest(String),
    Conflict(String),
    Internal(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChallengeKind {
    RegisterBootstrap,
    RegisterAuthenticated,
    Authenticate,
}

struct PendingChallenge {
    kind: ChallengeKind,
    require_uv: bool,
    created_at: Instant,
}

struct Session {
    credential_id: String,
    expires_at: Instant,
}

pub struct AuthState {
    config: WebAuthnConfig,
    passkeys_path: PathBuf,
    keys_path: PathBuf,
    store: Mutex<PasskeyStore>,
    keys: Mutex<Vec<ApiKey>>,
    challenges: Mutex<HashMap<String, PendingChallenge>>,
    sessions: Mutex<HashMap<String, Session>>,
    bootstrap_token: Mutex<Option<String>>,
}

// ---- 工具函数 ----

fn sha256_hex(p: &str) -> String {
    let mut h = Sha256::new();
    h.update(p.as_bytes());
    format!("{:x}", h.finalize())
}

fn now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_bytes_b64(len: usize) -> String {
    let mut rng = rand::thread_rng();
    let buf: Vec<u8> = (0..len).map(|_| rng.gen::<u8>()).collect();
    b64url_encode(&buf)
}

fn random_token() -> String {
    let mut rng = rand::thread_rng();
    (0..32).map(|_| format!("{:02x}", rng.gen::<u8>())).collect()
}

fn generate_setup_token() -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    let raw: String = (0..16)
        .map(|_| CHARSET[rng.gen_range(0..CHARSET.len())] as char)
        .collect();
    format!(
        "{}-{}-{}-{}",
        &raw[0..4],
        &raw[4..8],
        &raw[8..12],
        &raw[12..16]
    )
}

fn normalize_setup_token(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn new_admin_user() -> AdminUser {
    AdminUser {
        id: random_bytes_b64(32),
        name: default_user_name(),
        display_name: default_display_name(),
    }
}

fn atomic_write<T: Serialize>(p: &Path, v: &T) -> std::io::Result<()> {
    let s = serde_json::to_string_pretty(v)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, s)?;
    std::fs::rename(&tmp, p)?;
    Ok(())
}

fn read_passkeys(p: &Path) -> Option<PasskeyStore> {
    let s = std::fs::read_to_string(p).ok()?;
    let mut store: PasskeyStore = serde_json::from_str(&s).ok()?;
    if !is_valid_b64url(&store.user.id) {
        store.user.id = random_bytes_b64(32);
    }
    Some(store)
}

fn read_keys(p: &Path) -> Option<Vec<ApiKey>> {
    let s = std::fs::read_to_string(p).ok()?;
    let f: KeysFile = serde_json::from_str(&s).ok()?;
    Some(f.keys)
}

fn print_bootstrap_banner(config: &WebAuthnConfig, token: &str, path: &Path) {
    println!(
        "\n\
==============================================================\n\
 ZT-CONSOLE 首次启动：请使用以下一次性绑定码注册管理员 Passkey\n\
   访问地址 : {}\n\
   RP ID    : {}\n\
   绑定码   : {token}\n\
   说明     : 在上述 HTTPS 地址打开控制台，输入绑定码并完成 Passkey\n\
              创建（支持 Touch ID / Face ID / Windows Hello / YubiKey）。\n\
              绑定成功后此码立即失效，凭据写入 {}。\n\
              若需重置/遗失所有密钥，删除该文件并重启服务即可重新生成。\n\
==============================================================\n",
        config.access_url(),
        config.rp_id,
        path.display()
    );
}

fn active_count(store: &PasskeyStore) -> usize {
    store
        .credentials
        .iter()
        .filter(|c| c.status == "active")
        .count()
}

fn prune_challenges(map: &mut HashMap<String, PendingChallenge>) {
    let now = Instant::now();
    map.retain(|_, v| now.duration_since(v.created_at) < CHALLENGE_TTL);
}

// ============================================================================
// AuthState 实现
//   锁纪律：所有公共方法均绝不在持有一把 Mutex 时重入或嵌套获取另一把 Mutex，
//   保存磁盘的方法接收已借用的守卫引用。
// ============================================================================

impl AuthState {
    pub fn new(data_dir: &str, config: WebAuthnConfig) -> Self {
        let dir = Path::new(data_dir);
        let _ = std::fs::create_dir_all(dir);

        let passkeys_path = dir.join("passkeys.json");
        let store = read_passkeys(&passkeys_path).unwrap_or_else(|| PasskeyStore {
            user: new_admin_user(),
            credentials: Vec::new(),
        });

        let bootstrap_token = if active_count(&store) == 0 {
            let token = std::env::var("BOOTSTRAP_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(generate_setup_token);
            print_bootstrap_banner(&config, &token, &passkeys_path);
            let _ = std::io::stdout().flush();
            Some(token)
        } else {
            None
        };

        let keys_path = dir.join("apikeys.json");
        let mut keys = read_keys(&keys_path).unwrap_or_default();
        for k in &mut keys {
            k.scopes = crate::capabilities::normalize_scopes_lossy(&k.scopes);
            k.allowed_networks = k
                .allowed_networks
                .iter()
                .map(|n| n.trim().to_ascii_lowercase())
                .filter(|n| crate::capabilities::is_valid_nwid(n))
                .collect();
        }

        Self {
            config,
            passkeys_path,
            keys_path,
            store: Mutex::new(store),
            keys: Mutex::new(keys),
            challenges: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            bootstrap_token: Mutex::new(bootstrap_token),
        }
    }

    fn save_passkeys(&self, store: &PasskeyStore) -> std::io::Result<()> {
        atomic_write(&self.passkeys_path, store)
    }

    fn save_keys(&self, keys: &Vec<ApiKey>) -> std::io::Result<()> {
        atomic_write(&self.keys_path, &KeysFile { keys: keys.clone() })
    }

    fn create_session(&self, credential_id: &str) -> String {
        let token = random_token();
        let expires_at = Instant::now() + SESSION_TTL;
        self.sessions.lock().unwrap().insert(
            token.clone(),
            Session {
                credential_id: credential_id.to_string(),
                expires_at,
            },
        );
        token
    }

    pub fn is_https_origin(&self) -> bool {
        self.config.is_https()
    }

    pub fn status(&self) -> AuthStatus {
        let initialized = active_count(&self.store.lock().unwrap()) > 0;
        AuthStatus {
            initialized,
            rp_id: self.config.rp_id.clone(),
            rp_name: self.config.rp_name.clone(),
            origin: self.config.primary_origin().to_string(),
            base_path: self.config.base_path.clone(),
            access_url: self.config.access_url(),
        }
    }

    /// 校验会话（仅 cookie，不含 API key）。
    pub fn valid(&self, token: &str) -> bool {
        let mut s = self.sessions.lock().unwrap();
        if let Some(sess) = s.get(token) {
            if Instant::now() < sess.expires_at {
                return true;
            }
            s.remove(token);
        }
        false
    }

    pub fn session_info(&self, token: &str) -> Option<SessionInfo> {
        let cred_id = {
            let mut s = self.sessions.lock().unwrap();
            match s.get(token) {
                Some(sess) if Instant::now() < sess.expires_at => sess.credential_id.clone(),
                Some(_) => {
                    s.remove(token);
                    return None;
                }
                None => return None,
            }
        };
        let store = self.store.lock().unwrap();
        let passkey_name = store
            .credentials
            .iter()
            .find(|c| c.id == cred_id && c.status == "active")
            .map(|c| c.name.clone())
            .unwrap_or_else(|| "通行密钥".to_string());
        Some(SessionInfo {
            user: store.user.clone(),
            credential_id: cred_id,
            passkey_name,
            rp_id: self.config.rp_id.clone(),
        })
    }

    pub fn logout(&self, token: &str) {
        self.sessions.lock().unwrap().remove(token);
    }

    pub fn begin_register(
        &self,
        session_token: Option<&str>,
        setup_token: Option<&str>,
    ) -> Result<serde_json::Value, AuthError> {
        let has_valid_session = session_token.map(|t| self.valid(t)).unwrap_or(false);

        let (initialized, user, exclude) = {
            let store = self.store.lock().unwrap();
            let init = active_count(&store) > 0;
            let exclude: Vec<serde_json::Value> = store
                .credentials
                .iter()
                .filter(|c| c.status == "active")
                .map(|c| {
                    let mut obj = serde_json::json!({
                        "type": "public-key",
                        "id": c.id,
                    });
                    if !c.transports.is_empty() {
                        obj["transports"] = serde_json::json!(c.transports);
                    }
                    obj
                })
                .collect();
            (init, store.user.clone(), exclude)
        };

        let kind = if initialized {
            if !has_valid_session {
                return Err(AuthError::Unauthorized("unauthorized".into()));
            }
            ChallengeKind::RegisterAuthenticated
        } else {
            let expected = self
                .bootstrap_token
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| AuthError::Unauthorized("bootstrap token unavailable".into()))?;
            let provided = setup_token.unwrap_or("");
            let exp_norm = normalize_setup_token(&expected);
            let prov_norm = normalize_setup_token(provided);
            if prov_norm.is_empty() || !ct_eq(prov_norm.as_bytes(), exp_norm.as_bytes()) {
                return Err(AuthError::Unauthorized("绑定码不正确".into()));
            }
            ChallengeKind::RegisterBootstrap
        };

        let challenge = random_bytes_b64(32);
        {
            let mut ch = self.challenges.lock().unwrap();
            prune_challenges(&mut ch);
            ch.insert(
                challenge.clone(),
                PendingChallenge {
                    kind,
                    require_uv: false,
                    created_at: Instant::now(),
                },
            );
        }

        // 省略 authenticatorAttachment，同时兼容平台 Passkey 与 YubiKey 等硬件密钥。
        Ok(serde_json::json!({
            "challenge": challenge,
            "rp": {
                "id": self.config.rp_id,
                "name": self.config.rp_name,
            },
            "user": {
                "id": user.id,
                "name": user.name,
                "displayName": user.display_name,
            },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": COSE_ALG_EDDSA },
                { "type": "public-key", "alg": COSE_ALG_ES256 },
                { "type": "public-key", "alg": COSE_ALG_RS256 }
            ],
            "excludeCredentials": exclude,
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "preferred"
            },
            "attestation": "none",
            "timeout": 60000
        }))
    }

    pub fn finish_register(
        &self,
        session_token: Option<&str>,
        req: RegisterFinishReq,
    ) -> Result<(PasskeyPublic, Option<String>, AdminUser, String), AuthError> {
        let (_, cd) = parse_client_data(&req.response.client_data_json)
            .map_err(|e| AuthError::BadRequest(format!("invalid clientDataJSON: {e}")))?;

        let pending = {
            let mut ch = self.challenges.lock().unwrap();
            prune_challenges(&mut ch);
            ch.remove(&cd.challenge)
                .ok_or_else(|| AuthError::Unauthorized("challenge invalid or expired".into()))?
        };

        match pending.kind {
            ChallengeKind::RegisterAuthenticated => {
                if !session_token.map(|t| self.valid(t)).unwrap_or(false) {
                    return Err(AuthError::Unauthorized("unauthorized".into()));
                }
            }
            ChallengeKind::RegisterBootstrap => {}
            ChallengeKind::Authenticate => {
                return Err(AuthError::BadRequest("wrong challenge type".into()));
            }
        }

        let verified = verify_registration(
            &self.config.rp_id,
            &self.config.allowed_origins,
            &cd.challenge,
            pending.require_uv,
            &req.id,
            &req.response.client_data_json,
            &req.response.attestation_object,
        )
        .map_err(AuthError::BadRequest)?;

        let custom_name = req
            .name
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let name = custom_name
            .map(|s| s.to_string())
            .or_else(|| aaguid_provider_name(&verified.aaguid).map(|s| s.to_string()))
            .unwrap_or_else(|| "通行密钥".to_string());

        let (public, user) = {
            let mut store = self.store.lock().unwrap();
            if pending.kind == ChallengeKind::RegisterBootstrap && active_count(&store) > 0 {
                return Err(AuthError::Conflict("passkey already initialized".into()));
            }
            if store
                .credentials
                .iter()
                .any(|c| c.status == "active" && c.id == verified.credential_id)
            {
                return Err(AuthError::Conflict("passkey already registered".into()));
            }
            let record = PasskeyRecord {
                id: verified.credential_id.clone(),
                user_id: store.user.id.clone(),
                name,
                aaguid: verified.aaguid,
                credential_public_key: verified.credential_public_key_b64,
                alg: verified.alg,
                device_type: verified.device_type,
                backed_up: verified.backed_up,
                transports: req.response.transports,
                counter: verified.sign_count,
                status: "active".to_string(),
                created_at: now_secs(),
                expires_at: None,
                last_used_at: None,
            };
            let pub_rec = record.to_public();
            store.credentials.push(record);
            if let Err(e) = self.save_passkeys(&store) {
                store.credentials.pop();
                return Err(AuthError::Internal(format!("failed to persist passkey: {e}")));
            }
            (pub_rec, store.user.clone())
        };

        let new_session = if pending.kind == ChallengeKind::RegisterBootstrap {
            *self.bootstrap_token.lock().unwrap() = None;
            Some(self.create_session(&public.id))
        } else {
            None
        };

        Ok((public, new_session, user, self.config.rp_id.clone()))
    }

    pub fn begin_login(&self) -> Result<serde_json::Value, AuthError> {
        if active_count(&self.store.lock().unwrap()) == 0 {
            return Err(AuthError::BadRequest("not initialized".into()));
        }
        let challenge = random_bytes_b64(32);
        {
            let mut ch = self.challenges.lock().unwrap();
            prune_challenges(&mut ch);
            ch.insert(
                challenge.clone(),
                PendingChallenge {
                    kind: ChallengeKind::Authenticate,
                    require_uv: false,
                    created_at: Instant::now(),
                },
            );
        }
        Ok(serde_json::json!({
            "challenge": challenge,
            "rpId": self.config.rp_id,
            "allowCredentials": [],
            "userVerification": "preferred",
            "timeout": 60000
        }))
    }

    pub fn finish_login(
        &self,
        req: LoginFinishReq,
    ) -> Result<(String, AdminUser, String, String), AuthError> {
        let (_, cd) = parse_client_data(&req.response.client_data_json)
            .map_err(|e| AuthError::BadRequest(format!("invalid clientDataJSON: {e}")))?;

        let pending = {
            let mut ch = self.challenges.lock().unwrap();
            prune_challenges(&mut ch);
            ch.remove(&cd.challenge)
                .ok_or_else(|| AuthError::Unauthorized("challenge invalid or expired".into()))?
        };
        if pending.kind != ChallengeKind::Authenticate {
            return Err(AuthError::BadRequest("wrong challenge type".into()));
        }

        let (cred_id, user, passkey_name) = {
            let mut store = self.store.lock().unwrap();
            let expected_user_id = store.user.id.clone();
            let idx = store
                .credentials
                .iter()
                .position(|c| c.status == "active" && c.id == req.id)
                .ok_or_else(|| AuthError::CredentialNotFound("credential not found".into()))?;

            let verified = verify_assertion(
                &self.config.rp_id,
                &self.config.allowed_origins,
                &cd.challenge,
                pending.require_uv,
                &store.credentials[idx].credential_public_key,
                store.credentials[idx].counter,
                &expected_user_id,
                &req.response.client_data_json,
                &req.response.authenticator_data,
                &req.response.signature,
                req.response.user_handle.as_deref(),
            )
            .map_err(AuthError::Unauthorized)?;

            let c = &mut store.credentials[idx];
            c.counter = verified.sign_count;
            c.device_type = verified.device_type;
            c.backed_up = verified.backed_up;
            c.last_used_at = Some(now_secs());
            let cid = c.id.clone();
            let pname = c.name.clone();
            let _ = self.save_passkeys(&store);
            (cid, store.user.clone(), pname)
        };

        let token = self.create_session(&cred_id);
        Ok((token, user, passkey_name, self.config.rp_id.clone()))
    }

    pub fn list_passkeys(&self) -> PasskeyListResp {
        let store = self.store.lock().unwrap();
        let credentials = store
            .credentials
            .iter()
            .filter(|c| c.status == "active")
            .map(|c| c.to_public())
            .collect();
        PasskeyListResp {
            rp_id: self.config.rp_id.clone(),
            user_id: store.user.id.clone(),
            credentials,
        }
    }

    pub fn rename_passkey(&self, id: &str, name: &str) -> Result<PasskeyPublic, AuthError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(AuthError::BadRequest("名称不能为空".into()));
        }
        let mut store = self.store.lock().unwrap();
        let idx = store
            .credentials
            .iter()
            .position(|c| c.status == "active" && c.id == id)
            .ok_or_else(|| AuthError::CredentialNotFound("credential not found".into()))?;
        let old = store.credentials[idx].name.clone();
        store.credentials[idx].name = trimmed.to_string();
        if let Err(e) = self.save_passkeys(&store) {
            store.credentials[idx].name = old;
            return Err(AuthError::Internal(format!("failed to save passkey: {e}")));
        }
        Ok(store.credentials[idx].to_public())
    }

    pub fn delete_passkey(&self, current_session_token: &str, id: &str) -> Result<(), AuthError> {
        {
            let mut store = self.store.lock().unwrap();
            if active_count(&store) <= 1 {
                return Err(AuthError::BadRequest("至少保留一把通行密钥".into()));
            }
            let idx = store
                .credentials
                .iter()
                .position(|c| c.status == "active" && c.id == id)
                .ok_or_else(|| AuthError::CredentialNotFound("credential not found".into()))?;
            store.credentials[idx].status = "disabled".to_string();
            store.credentials[idx].expires_at = Some(now_secs());
            if let Err(e) = self.save_passkeys(&store) {
                store.credentials[idx].status = "active".to_string();
                store.credentials[idx].expires_at = None;
                return Err(AuthError::Internal(format!("failed to save passkey: {e}")));
            }
        }
        // 使使用该密钥登录的其他会话失效，保留当前操作会话。
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|tok, s| tok == current_session_token || s.credential_id != id);
        Ok(())
    }

    pub fn update_user(
        &self,
        name: Option<&str>,
        display_name: Option<&str>,
    ) -> Result<UserUpdateResp, AuthError> {
        let mut store = self.store.lock().unwrap();
        let old_name = store.user.name.clone();
        let old_display = store.user.display_name.clone();
        if let Some(n) = name.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            store.user.name = n.to_string();
        }
        if let Some(d) = display_name.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            store.user.display_name = d.to_string();
        }
        if let Err(e) = self.save_passkeys(&store) {
            store.user.name = old_name;
            store.user.display_name = old_display;
            return Err(AuthError::Internal(format!("failed to save user: {e}")));
        }
        Ok(UserUpdateResp {
            id: store.user.id.clone(),
            user_id: store.user.id.clone(),
            name: store.user.name.clone(),
            display_name: store.user.display_name.clone(),
            rp_id: self.config.rp_id.clone(),
        })
    }

    /// 仅代理（/api/controller/*）用：返回调用方身份（会话或携带能力范围的 API key）。
    pub fn authenticate_principal(&self, token: &str) -> Option<AuthPrincipal> {
        if self.valid(token) {
            return Some(AuthPrincipal::Session);
        }
        let hash = sha256_hex(token);
        let mut ks = self.keys.lock().unwrap();
        if let Some(k) = ks.iter_mut().find(|k| k.status == "active" && k.hash == hash) {
            k.last_used_at = Some(now_secs());
            let scopes = k.scopes.clone();
            let allowed_networks = k.allowed_networks.clone();
            let _ = self.save_keys(&ks);
            Some(AuthPrincipal::ApiKey {
                scopes,
                allowed_networks,
            })
        } else {
            None
        }
    }

    /// 仅代理（/api/controller/*）用：会话或 API key 均可。
    #[cfg(test)]
    pub fn authenticate(&self, token: &str) -> bool {
        self.authenticate_principal(token).is_some()
    }

    /// 按能力等级与可选网络白名单颁发 API key。
    pub fn issue_api_key_with_scopes(
        &self,
        name: &str,
        scopes: &[String],
        allowed_networks: &[String],
        created_by: &str,
    ) -> Result<ApiKeyIssued, AuthError> {
        let norm_scopes = crate::capabilities::normalize_scopes(scopes, true)?;
        let norm_nets = crate::capabilities::normalize_allowed_networks(allowed_networks)?;

        let mut rng = rand::thread_rng();
        let raw: String = (0..32).map(|_| format!("{:02x}", rng.gen::<u8>())).collect();
        let key = format!("ztk_{raw}");
        let id = format!("key_{}", &raw[..16]);
        let prefix = key.chars().take(12).collect::<String>();
        let name = if name.trim().is_empty() {
            "未命名密钥".to_string()
        } else {
            name.trim().to_string()
        };
        let created = now_secs();
        let level = crate::capabilities::highest_level(&norm_scopes).to_string();
        let preset = crate::capabilities::matched_preset(&norm_scopes).map(|s| s.to_string());
        let api_key = ApiKey {
            id: id.clone(),
            name: name.clone(),
            prefix: prefix.clone(),
            hash: sha256_hex(&key),
            scopes: norm_scopes.clone(),
            allowed_networks: norm_nets.clone(),
            status: "active".to_string(),
            created_at: created,
            expires_at: None,
            created_by: created_by.to_string(),
            last_used_at: None,
        };
        let mut ks = self.keys.lock().unwrap();
        ks.push(api_key);
        if let Err(e) = self.save_keys(&ks) {
            ks.pop();
            return Err(AuthError::Internal(format!("保存 API 密钥失败: {e}")));
        }
        Ok(ApiKeyIssued {
            id,
            name,
            prefix,
            key,
            scopes: norm_scopes,
            level,
            preset,
            allowed_networks: norm_nets,
            created_at: created,
        })
    }

    /// 颁发 API key（默认 L4 全能力，兼容既有调用与测试）。
    #[cfg(test)]
    pub fn issue_api_key(&self, name: &str, created_by: &str) -> Option<ApiKeyIssued> {
        let scopes = crate::capabilities::default_legacy_api_key_scopes();
        self.issue_api_key_with_scopes(name, &scopes, &[], created_by)
            .ok()
    }

    /// 更新已启用 API key 的名称、能力范围或允许网络范围。
    pub fn update_api_key(
        &self,
        id: &str,
        name: Option<&str>,
        scopes: Option<&[String]>,
        allowed_networks: Option<&[String]>,
    ) -> Result<ApiKeyPublic, AuthError> {
        let mut ks = self.keys.lock().unwrap();
        let idx = ks
            .iter()
            .position(|k| k.id == id && k.status == "active")
            .ok_or_else(|| AuthError::CredentialNotFound("API 密钥不存在或已吊销".into()))?;

        let new_scopes = match scopes {
            Some(s) => crate::capabilities::normalize_scopes(s, false)?,
            None => ks[idx].scopes.clone(),
        };
        let new_nets = match allowed_networks {
            Some(n) => crate::capabilities::normalize_allowed_networks(n)?,
            None => ks[idx].allowed_networks.clone(),
        };

        let old = ks[idx].clone();
        if let Some(n) = name.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            ks[idx].name = n.to_string();
        }
        ks[idx].scopes = new_scopes;
        ks[idx].allowed_networks = new_nets;
        if let Err(e) = self.save_keys(&ks) {
            ks[idx] = old;
            return Err(AuthError::Internal(format!("保存 API 密钥失败: {e}")));
        }
        Ok(ks[idx].to_public())
    }

    /// 列出所有 key（含已禁用，供 UI 显示状态）。
    pub fn list_api_keys(&self) -> Vec<ApiKeyPublic> {
        self.keys
            .lock()
            .unwrap()
            .iter()
            .map(ApiKey::to_public)
            .collect()
    }

    /// 吊销（软删除）：status=disabled，expires_at=当前时间。
    pub fn revoke_api_key(&self, id: &str) -> bool {
        let mut ks = self.keys.lock().unwrap();
        if let Some(k) = ks.iter_mut().find(|k| k.id == id && k.status == "active") {
            k.status = "disabled".to_string();
            k.expires_at = Some(now_secs());
            let _ = self.save_keys(&ks);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::Value;
    use ring::digest::{digest, SHA256};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zt-console-auth-test-{}-{}-{}",
            label,
            std::process::id(),
            random_token()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_config() -> WebAuthnConfig {
        WebAuthnConfig {
            rp_id: "one.kedyy.com".into(),
            rp_name: "ZeroTier 控制台".into(),
            allowed_origins: vec!["https://one.kedyy.com".into()],
            base_path: "/lan/console".into(),
        }
    }

    #[test]
    fn normalize_origin_and_base_path_cases() {
        assert_eq!(
            normalize_origin("https://one.kedyy.com/lan/console"),
            "https://one.kedyy.com"
        );
        assert_eq!(
            normalize_origin(" https://one.kedyy.com:8443/a/b?c=1#d "),
            "https://one.kedyy.com:8443"
        );
        assert_eq!(normalize_origin("https://one.kedyy.com/"), "https://one.kedyy.com");
        assert_eq!(normalize_base_path("/"), "");
        assert_eq!(normalize_base_path(""), "");
        assert_eq!(normalize_base_path("  /// "), "");
        assert_eq!(normalize_base_path("/lan/console/"), "/lan/console");
        assert_eq!(normalize_base_path("lan/console"), "/lan/console");
        let cfg = test_config();
        assert_eq!(cfg.access_url(), "https://one.kedyy.com/lan/console/");
    }

    fn gen_ed25519() -> (Ed25519KeyPair, Vec<u8>) {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let cose_map = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(1.into())),
            (Value::Integer(3.into()), Value::Integer(COSE_ALG_EDDSA.into())),
            (Value::Integer((-1).into()), Value::Integer(6.into())),
            (
                Value::Integer((-2).into()),
                Value::Bytes(kp.public_key().as_ref().to_vec()),
            ),
        ]);
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&cose_map, &mut buf).unwrap();
        (kp, buf)
    }

    fn build_reg_req(
        rp_id: &str,
        origin: &str,
        challenge: &str,
        cred_id_raw: &[u8],
        cose_key: &[u8],
        name: Option<&str>,
    ) -> RegisterFinishReq {
        let cd = serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false
        });
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(digest(&SHA256, rp_id.as_bytes()).as_ref());
        auth_data.push(0x01 | 0x04 | 0x08 | 0x10 | 0x40);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(cred_id_raw.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id_raw);
        auth_data.extend_from_slice(cose_key);
        let att = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("attStmt".into()), Value::Map(vec![])),
            (Value::Text("authData".into()), Value::Bytes(auth_data)),
        ]);
        let mut att_buf = Vec::new();
        ciborium::ser::into_writer(&att, &mut att_buf).unwrap();
        RegisterFinishReq {
            id: b64url_encode(cred_id_raw),
            response: RegisterResponsePayload {
                client_data_json: b64url_encode(&serde_json::to_vec(&cd).unwrap()),
                attestation_object: b64url_encode(&att_buf),
                transports: vec!["internal".into()],
            },
            name: name.map(|s| s.to_string()),
        }
    }

    fn build_login_req(
        rp_id: &str,
        origin: &str,
        challenge: &str,
        cred_id_raw: &[u8],
        user_id: &str,
        kp: &Ed25519KeyPair,
        sign_count: u32,
    ) -> LoginFinishReq {
        let cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false
        });
        let cd_raw = serde_json::to_vec(&cd).unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(digest(&SHA256, rp_id.as_bytes()).as_ref());
        auth_data.push(0x01 | 0x04 | 0x08 | 0x10);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(digest(&SHA256, &cd_raw).as_ref());
        let sig = kp.sign(&signed);
        LoginFinishReq {
            id: b64url_encode(cred_id_raw),
            response: LoginResponsePayload {
                client_data_json: b64url_encode(&cd_raw),
                authenticator_data: b64url_encode(&auth_data),
                signature: b64url_encode(sig.as_ref()),
                user_handle: Some(user_id.to_string()),
            },
        }
    }

    #[test]
    fn bootstrap_login_replay_delete_and_apikey_flow() {
        let dir = test_dir("full");
        let auth = AuthState::new(dir.to_str().unwrap(), test_config());
        let setup_tok = auth.bootstrap_token.lock().unwrap().clone().unwrap();

        assert!(!auth.status().initialized);
        // Wrong bootstrap token rejected.
        assert!(matches!(
            auth.begin_register(None, Some("WRONG-TOKEN")),
            Err(AuthError::Unauthorized(_))
        ));

        // First registration with hyphens/lowercase stripped matches.
        let lower_compact = setup_tok.replace('-', "").to_lowercase();
        let reg_opts = auth.begin_register(None, Some(&lower_compact)).unwrap();
        let ch1 = reg_opts["challenge"].as_str().unwrap().to_string();
        let user_id = reg_opts["user"]["id"].as_str().unwrap().to_string();
        assert!(is_valid_b64url(&ch1));
        assert!(is_valid_b64url(&user_id));

        let (kp1, cose1) = gen_ed25519();
        let (pk1, sess_opt, _user, rp_id) = auth
            .finish_register(
                None,
                build_reg_req(
                    "one.kedyy.com",
                    "https://one.kedyy.com",
                    &ch1,
                    b"cred-device-1",
                    &cose1,
                    Some("MacBook"),
                ),
            )
            .unwrap();
        assert_eq!(rp_id, "one.kedyy.com");
        assert!(auth.status().initialized);
        let sess1 = sess_opt.expect("bootstrap should issue session");
        assert!(auth.valid(&sess1));

        // Bootstrap token immediately invalidated; unauth register must fail.
        assert!(auth.bootstrap_token.lock().unwrap().is_none());
        assert!(matches!(
            auth.begin_register(None, Some(&setup_tok)),
            Err(AuthError::Unauthorized(_))
        ));

        // Login with cred 1 succeeds, challenge replay fails.
        let login_opts = auth.begin_login().unwrap();
        let lch = login_opts["challenge"].as_str().unwrap().to_string();
        let login_req = build_login_req(
            "one.kedyy.com",
            "https://one.kedyy.com",
            &lch,
            b"cred-device-1",
            &user_id,
            &kp1,
            0,
        );
        let (sess2, _u, pname, _) = auth.finish_login(login_req).unwrap();
        assert_eq!(pname, "MacBook");
        assert!(auth.valid(&sess2));

        let replay_req = build_login_req(
            "one.kedyy.com",
            "https://one.kedyy.com",
            &lch,
            b"cred-device-1",
            &user_id,
            &kp1,
            0,
        );
        assert!(matches!(
            auth.finish_login(replay_req),
            Err(AuthError::Unauthorized(_))
        ));

        // Unknown credential returns CredentialNotFound (HTTP 404).
        let login_opts2 = auth.begin_login().unwrap();
        let lch2 = login_opts2["challenge"].as_str().unwrap().to_string();
        let unknown_req = build_login_req(
            "one.kedyy.com",
            "https://one.kedyy.com",
            &lch2,
            b"missing-cred",
            &user_id,
            &kp1,
            0,
        );
        assert!(matches!(
            auth.finish_login(unknown_req),
            Err(AuthError::CredentialNotFound(_))
        ));

        // Deleting last passkey is rejected.
        assert!(matches!(
            auth.delete_passkey(&sess1, &pk1.id),
            Err(AuthError::BadRequest(_))
        ));

        // Add second passkey while authenticated.
        let reg2_opts = auth.begin_register(Some(&sess1), None).unwrap();
        let ch2 = reg2_opts["challenge"].as_str().unwrap().to_string();
        let (kp2, cose2) = gen_ed25519();
        let (pk2, sess_none, _, _) = auth
            .finish_register(
                Some(&sess1),
                build_reg_req(
                    "one.kedyy.com",
                    "https://one.kedyy.com",
                    &ch2,
                    b"cred-device-2",
                    &cose2,
                    Some("iPhone"),
                ),
            )
            .unwrap();
        assert!(sess_none.is_none());

        // Rename passkey 2 and update admin user.
        let renamed = auth.rename_passkey(&pk2.id, "YubiKey 备用").unwrap();
        assert_eq!(renamed.name, "YubiKey 备用");
        let updated_user = auth.update_user(Some("owner"), Some("控制台管理员")).unwrap();
        assert_eq!(updated_user.name, "owner");
        assert_eq!(updated_user.display_name, "控制台管理员");

        // Deleting passkey 1 now succeeds (keeping sess1 alive, revoking sess2).
        auth.delete_passkey(&sess1, &pk1.id).unwrap();
        assert!(auth.valid(&sess1));
        assert!(!auth.valid(&sess2));
        assert_eq!(auth.list_passkeys().credentials.len(), 1);

        // Deleted credential returns CredentialNotFound (404).
        let login_opts3 = auth.begin_login().unwrap();
        let lch3 = login_opts3["challenge"].as_str().unwrap().to_string();
        assert!(matches!(
            auth.finish_login(build_login_req(
                "one.kedyy.com",
                "https://one.kedyy.com",
                &lch3,
                b"cred-device-1",
                &user_id,
                &kp1,
                0
            )),
            Err(AuthError::CredentialNotFound(_))
        ));

        // Login with passkey 2 works.
        let login_opts4 = auth.begin_login().unwrap();
        let lch4 = login_opts4["challenge"].as_str().unwrap().to_string();
        let (sess3, _, _, _) = auth
            .finish_login(build_login_req(
                "one.kedyy.com",
                "https://one.kedyy.com",
                &lch4,
                b"cred-device-2",
                &user_id,
                &kp2,
                0,
            ))
            .unwrap();
        assert!(auth.valid(&sess3));

        // API key issue / authenticate / revoke intact.
        let issued = auth.issue_api_key("ci-bot", "owner").unwrap();
        assert!(auth.authenticate(&issued.key));
        assert!(!auth.valid(&issued.key));
        assert!(auth.revoke_api_key(&issued.id));
        assert!(!auth.authenticate(&issued.key));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
