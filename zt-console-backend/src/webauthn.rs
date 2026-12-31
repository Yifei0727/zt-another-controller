use std::io::Cursor;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ciborium::Value;
use ring::digest::{digest, SHA256};
use ring::signature::{
    UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256,
};
use serde::Deserialize;

pub const COSE_ALG_EDDSA: i64 = -8;
pub const COSE_ALG_ES256: i64 = -7;
pub const COSE_ALG_RS256: i64 = -257;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

/// 常量时间比较，避免计时侧信道。
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut r = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        r |= x ^ y;
    }
    r == 0
}

pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn is_valid_b64url(s: &str) -> bool {
    !s.is_empty()
        && s.len() % 4 != 1
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    if !is_valid_b64url(s) {
        return Err("invalid base64url string".into());
    }
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| format!("base64url decode failed: {e}"))
}

#[derive(Debug, Deserialize)]
pub struct ClientData {
    #[serde(rename = "type")]
    pub typ: String,
    pub challenge: String,
    pub origin: String,
    #[serde(rename = "crossOrigin", default)]
    pub cross_origin: Option<bool>,
}

pub fn parse_client_data(client_data_b64: &str) -> Result<(Vec<u8>, ClientData), String> {
    let raw = b64url_decode(client_data_b64)?;
    let parsed: ClientData =
        serde_json::from_slice(&raw).map_err(|e| format!("invalid clientDataJSON: {e}"))?;
    Ok((raw, parsed))
}

fn verify_client_data(
    cd: &ClientData,
    expected_type: &str,
    expected_challenge: &str,
    allowed_origins: &[String],
) -> Result<(), String> {
    if cd.typ != expected_type {
        return Err(format!("unexpected clientData type: {}", cd.typ));
    }
    if !ct_eq(cd.challenge.as_bytes(), expected_challenge.as_bytes()) {
        return Err("challenge mismatch".into());
    }
    if cd.cross_origin == Some(true) {
        return Err("cross-origin WebAuthn request rejected".into());
    }
    if !allowed_origins.iter().any(|o| o == &cd.origin) {
        return Err(format!("origin not allowed: {}", cd.origin));
    }
    Ok(())
}

#[derive(Debug)]
pub enum ParsedCoseKey {
    Ed25519([u8; 32]),
    Es256([u8; 65]),
    Rs256(Vec<u8>),
}

impl ParsedCoseKey {
    pub fn alg(&self) -> i64 {
        match self {
            ParsedCoseKey::Ed25519(_) => COSE_ALG_EDDSA,
            ParsedCoseKey::Es256(_) => COSE_ALG_ES256,
            ParsedCoseKey::Rs256(_) => COSE_ALG_RS256,
        }
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), String> {
        let ok = match self {
            ParsedCoseKey::Ed25519(pk) => {
                UnparsedPublicKey::new(&ED25519, pk.as_slice()).verify(message, signature)
            }
            ParsedCoseKey::Es256(pk) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pk.as_slice())
                .verify(message, signature),
            ParsedCoseKey::Rs256(pk) => {
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pk.as_slice())
                    .verify(message, signature)
            }
        };
        ok.map_err(|_| "signature verification failed".into())
    }
}

fn value_as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Integer(i) => i128::from(*i).try_into().ok(),
        _ => None,
    }
}

fn cose_get<'a>(entries: &'a [(Value, Value)], label: i64) -> Option<&'a Value> {
    entries.iter().find_map(|(k, v)| {
        if value_as_i64(k) == Some(label) {
            Some(v)
        } else {
            None
        }
    })
}

fn cose_get_i64(entries: &[(Value, Value)], label: i64) -> Option<i64> {
    cose_get(entries, label).and_then(value_as_i64)
}

fn cose_get_bytes(entries: &[(Value, Value)], label: i64) -> Option<&[u8]> {
    match cose_get(entries, label) {
        Some(Value::Bytes(b)) => Some(b.as_slice()),
        _ => None,
    }
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn der_uint(bytes: &[u8], out: &mut Vec<u8>) {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let trimmed = &bytes[start..];
    out.push(0x02);
    if trimmed[0] & 0x80 != 0 {
        der_len(trimmed.len() + 1, out);
        out.push(0x00);
    } else {
        der_len(trimmed.len(), out);
    }
    out.extend_from_slice(trimmed);
}

fn encode_rsa_pkcs1_der(n: &[u8], e: &[u8]) -> Result<Vec<u8>, String> {
    // Strip leading zeros to check meaningful modulus length.
    let mut ns = 0;
    while ns < n.len() && n[ns] == 0 {
        ns += 1;
    }
    let n_trimmed = &n[ns..];
    if n_trimmed.len() < 256 {
        return Err("RSA modulus must be at least 2048 bits".into());
    }
    let mut es = 0;
    while es < e.len() && e[es] == 0 {
        es += 1;
    }
    let e_trimmed = &e[es..];
    if e_trimmed.is_empty() {
        return Err("RSA public exponent is empty".into());
    }
    let mut body = Vec::with_capacity(n_trimmed.len() + e_trimmed.len() + 16);
    der_uint(n_trimmed, &mut body);
    der_uint(e_trimmed, &mut body);

    let mut seq = Vec::with_capacity(body.len() + 8);
    seq.push(0x30);
    der_len(body.len(), &mut seq);
    seq.extend_from_slice(&body);
    Ok(seq)
}

pub fn parse_cose_key(cose_bytes: &[u8]) -> Result<ParsedCoseKey, String> {
    let val: Value =
        ciborium::de::from_reader(Cursor::new(cose_bytes)).map_err(|e| format!("invalid COSE key CBOR: {e}"))?;
    let entries = match val {
        Value::Map(m) => m,
        _ => return Err("COSE key is not a CBOR map".into()),
    };

    let kty = cose_get_i64(&entries, 1).ok_or("missing COSE kty")?;
    let alg = cose_get_i64(&entries, 3).ok_or("missing COSE alg")?;

    match (kty, alg) {
        (1, COSE_ALG_EDDSA) => {
            let crv = cose_get_i64(&entries, -1).ok_or("missing OKP crv")?;
            if crv != 6 {
                return Err(format!("unsupported OKP curve: {crv}"));
            }
            let x = cose_get_bytes(&entries, -2).ok_or("missing OKP x coordinate")?;
            if x.len() != 32 {
                return Err("invalid Ed25519 public key length".into());
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(x);
            Ok(ParsedCoseKey::Ed25519(key))
        }
        (2, COSE_ALG_ES256) => {
            let crv = cose_get_i64(&entries, -1).ok_or("missing EC2 crv")?;
            if crv != 1 {
                return Err(format!("unsupported EC2 curve: {crv}"));
            }
            let x = cose_get_bytes(&entries, -2).ok_or("missing EC2 x coordinate")?;
            let y = cose_get_bytes(&entries, -3).ok_or("missing EC2 y coordinate")?;
            if x.len() != 32 || y.len() != 32 {
                return Err("invalid P-256 coordinate length".into());
            }
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(x);
            uncompressed[33..65].copy_from_slice(y);
            Ok(ParsedCoseKey::Es256(uncompressed))
        }
        (3, COSE_ALG_RS256) => {
            let n = cose_get_bytes(&entries, -1).ok_or("missing RSA modulus n")?;
            let e = cose_get_bytes(&entries, -2).ok_or("missing RSA exponent e")?;
            let der = encode_rsa_pkcs1_der(n, e)?;
            Ok(ParsedCoseKey::Rs256(der))
        }
        _ => Err(format!("unsupported COSE key type/alg: kty={kty}, alg={alg}")),
    }
}

fn format_uuid(bytes: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

pub struct VerifiedRegistration {
    pub credential_id: String,
    pub credential_public_key_b64: String,
    pub alg: i64,
    pub aaguid: String,
    pub device_type: String,
    pub backed_up: bool,
    pub sign_count: u32,
}

pub fn verify_registration(
    rp_id: &str,
    allowed_origins: &[String],
    expected_challenge: &str,
    require_uv: bool,
    req_id: &str,
    client_data_b64: &str,
    attestation_object_b64: &str,
) -> Result<VerifiedRegistration, String> {
    if !is_valid_b64url(req_id) {
        return Err("invalid credential id encoding".into());
    }
    let (_, cd) = parse_client_data(client_data_b64)?;
    verify_client_data(&cd, "webauthn.create", expected_challenge, allowed_origins)?;

    let att_bytes = b64url_decode(attestation_object_b64)?;
    let att_val: Value = ciborium::de::from_reader(Cursor::new(&att_bytes))
        .map_err(|e| format!("invalid attestationObject CBOR: {e}"))?;
    let auth_data = match att_val {
        Value::Map(entries) => entries
            .into_iter()
            .find_map(|(k, v)| match (k, v) {
                (Value::Text(s), Value::Bytes(b)) if s == "authData" => Some(b),
                _ => None,
            })
            .ok_or("missing authData in attestationObject")?,
        _ => return Err("attestationObject is not a CBOR map".into()),
    };

    if auth_data.len() < 55 {
        return Err("authData too short for attested credential data".into());
    }
    let expected_rp_hash = digest(&SHA256, rp_id.as_bytes());
    if !ct_eq(&auth_data[0..32], expected_rp_hash.as_ref()) {
        return Err("rpIdHash mismatch".into());
    }

    let flags = auth_data[32];
    if flags & FLAG_UP == 0 {
        return Err("user present (UP) flag not set".into());
    }
    if require_uv && flags & FLAG_UV == 0 {
        return Err("user verified (UV) flag not set".into());
    }
    if flags & FLAG_AT == 0 {
        return Err("attested credential data (AT) flag not set".into());
    }
    let device_type = if flags & FLAG_BE != 0 {
        "multiDevice"
    } else {
        "singleDevice"
    }
    .to_string();
    let backed_up = flags & FLAG_BS != 0;
    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let aaguid = format_uuid(&auth_data[37..53]);

    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    if cred_id_len == 0 || 55 + cred_id_len > auth_data.len() {
        return Err("invalid credentialId length in authData".into());
    }
    let cred_id_bytes = &auth_data[55..55 + cred_id_len];
    let cred_id = b64url_encode(cred_id_bytes);
    if !ct_eq(cred_id.as_bytes(), req_id.as_bytes()) {
        return Err("credential ID mismatch".into());
    }

    let cose_start = 55 + cred_id_len;
    if cose_start >= auth_data.len() {
        return Err("missing COSE public key in authData".into());
    }

    // Read exactly one CBOR value so trailing ED extension bytes are tolerated cleanly.
    let mut cursor = Cursor::new(&auth_data[cose_start..]);
    let cose_val: Value = ciborium::de::from_reader(&mut cursor)
        .map_err(|e| format!("invalid COSE public key in authData: {e}"))?;
    let consumed = cursor.position() as usize;
    let raw_cose_slice = &auth_data[cose_start..cose_start + consumed];

    // Prefer exact slice when it decodes cleanly; also keep re-encoding fallback guard.
    let cose_bytes = match parse_cose_key(raw_cose_slice) {
        Ok(_) => raw_cose_slice.to_vec(),
        Err(_) => {
            let mut buf = Vec::new();
            ciborium::ser::into_writer(&cose_val, &mut buf)
                .map_err(|e| format!("failed to encode COSE key: {e}"))?;
            buf
        }
    };
    let parsed_key = parse_cose_key(&cose_bytes)?;

    Ok(VerifiedRegistration {
        credential_id: cred_id,
        credential_public_key_b64: b64url_encode(&cose_bytes),
        alg: parsed_key.alg(),
        aaguid,
        device_type,
        backed_up,
        sign_count,
    })
}

pub struct VerifiedAssertion {
    pub sign_count: u32,
    pub device_type: String,
    pub backed_up: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    rp_id: &str,
    allowed_origins: &[String],
    expected_challenge: &str,
    require_uv: bool,
    stored_cose_b64: &str,
    stored_counter: u32,
    expected_user_id: &str,
    client_data_b64: &str,
    authenticator_data_b64: &str,
    signature_b64: &str,
    user_handle_b64: Option<&str>,
) -> Result<VerifiedAssertion, String> {
    let (raw_client_data, cd) = parse_client_data(client_data_b64)?;
    verify_client_data(&cd, "webauthn.get", expected_challenge, allowed_origins)?;

    if let Some(uh) = user_handle_b64 {
        if !uh.is_empty() && !ct_eq(uh.as_bytes(), expected_user_id.as_bytes()) {
            return Err("userHandle mismatch".into());
        }
    }

    let auth_data = b64url_decode(authenticator_data_b64)?;
    if auth_data.len() < 37 {
        return Err("authenticatorData too short".into());
    }
    let expected_rp_hash = digest(&SHA256, rp_id.as_bytes());
    if !ct_eq(&auth_data[0..32], expected_rp_hash.as_ref()) {
        return Err("rpIdHash mismatch".into());
    }

    let flags = auth_data[32];
    if flags & FLAG_UP == 0 {
        return Err("user present (UP) flag not set".into());
    }
    if require_uv && flags & FLAG_UV == 0 {
        return Err("user verified (UV) flag not set".into());
    }
    let device_type = if flags & FLAG_BE != 0 {
        "multiDevice"
    } else {
        "singleDevice"
    }
    .to_string();
    let backed_up = flags & FLAG_BS != 0;

    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if (stored_counter > 0 || sign_count > 0) && sign_count <= stored_counter {
        return Err(format!(
            "signCount rollback detected ({stored_counter} -> {sign_count})"
        ));
    }

    let client_data_hash = digest(&SHA256, &raw_client_data);
    let mut signed = Vec::with_capacity(auth_data.len() + client_data_hash.as_ref().len());
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(client_data_hash.as_ref());

    let cose_bytes = b64url_decode(stored_cose_b64)?;
    let parsed_key = parse_cose_key(&cose_bytes)?;
    let sig_bytes = b64url_decode(signature_b64)?;
    parsed_key.verify(&signed, &sig_bytes)?;

    Ok(VerifiedAssertion {
        sign_count,
        device_type,
        backed_up,
    })
}

/// 根据 AAGUID 返回常见 Passkey 提供商名称（仅作 UI 展示提示，不用于安全校验）。
pub fn aaguid_provider_name(aaguid: &str) -> Option<&'static str> {
    if aaguid == "00000000-0000-0000-0000-000000000000" {
        return None;
    }
    match aaguid {
        "fbfc3007-154e-4ecc-8c0b-6e020557d7bd" | "dd4ec289-e01d-41c9-bb89-70fa845d4bf2" => {
            Some("iCloud 钥匙串")
        }
        "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4" => Some("Google 密码管理器"),
        "adce0002-35bc-c60a-648b-0b25f1f05503" => Some("Chrome (macOS)"),
        "08987058-cadc-4b81-b6e1-30de50dcbe96"
        | "9ddd1817-af5a-4672-a2b9-3e3dd95000a9"
        | "6028b017-b1d4-4c02-b4b3-afcdafc96bb2" => Some("Windows Hello"),
        "bada5566-a7aa-401f-bd96-45619a55120d" => Some("1Password"),
        "d548826e-79b4-db40-a3d8-11116f7e8349" => Some("Bitwarden"),
        "de503f9c-21a4-4f76-b4b7-558eb55c6f89" => Some("KeePassXC"),
        "2fc0579f-8113-47ea-b116-bb5a8db9202a"
        | "cb69481e-8ff7-4039-93ec-0a2729a154a8"
        | "fa2b99dc-9e39-4257-8f92-4a30d23c4118"
        | "ee882879-721c-4913-9775-3dfcce97072a"
        | "73bb0cd4-e502-49b8-9c6f-b59445bf720b"
        | "c5ef55ff-ad9a-4b9f-b580-adebafe026d0"
        | "149a2021-8ef6-4133-96b8-81f8d5b7f1f5" => Some("YubiKey"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    fn make_cose_es256(pub_bytes: &[u8]) -> Vec<u8> {
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let map = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(3.into()), Value::Integer(COSE_ALG_ES256.into())),
            (Value::Integer((-1).into()), Value::Integer(1.into())),
            (
                Value::Integer((-2).into()),
                Value::Bytes(pub_bytes[1..33].to_vec()),
            ),
            (
                Value::Integer((-3).into()),
                Value::Bytes(pub_bytes[33..65].to_vec()),
            ),
        ]);
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&map, &mut buf).unwrap();
        buf
    }

    fn make_cose_ed25519(pub_bytes: &[u8]) -> Vec<u8> {
        assert_eq!(pub_bytes.len(), 32);
        let map = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(1.into())),
            (Value::Integer(3.into()), Value::Integer(COSE_ALG_EDDSA.into())),
            (Value::Integer((-1).into()), Value::Integer(6.into())),
            (Value::Integer((-2).into()), Value::Bytes(pub_bytes.to_vec())),
        ]);
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&map, &mut buf).unwrap();
        buf
    }

    fn make_attestation_object(
        rp_id: &str,
        flags: u8,
        sign_count: u32,
        aaguid: [u8; 16],
        cred_id: &[u8],
        cose_key: &[u8],
        trailing_ext: Option<&[u8]>,
    ) -> String {
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(digest(&SHA256, rp_id.as_bytes()).as_ref());
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        auth_data.extend_from_slice(&aaguid);
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(cose_key);
        if let Some(ext) = trailing_ext {
            auth_data.extend_from_slice(ext);
        }
        let att = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("attStmt".into()), Value::Map(vec![])),
            (Value::Text("authData".into()), Value::Bytes(auth_data)),
        ]);
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&att, &mut buf).unwrap();
        b64url_encode(&buf)
    }

    fn make_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(digest(&SHA256, rp_id.as_bytes()).as_ref());
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        auth_data
    }

    fn make_client_data(typ: &str, challenge: &str, origin: &str) -> String {
        let json = serde_json::json!({
            "type": typ,
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false
        });
        b64url_encode(serde_json::to_vec(&json).unwrap().as_slice())
    }

    #[test]
    fn es256_register_and_login_with_extension_bytes() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let cose = make_cose_es256(kp.public_key().as_ref());

        let rp_id = "one.kedyy.com";
        let origins = vec!["https://one.kedyy.com".to_string()];
        let challenge = b64url_encode(&[1u8; 32]);
        let cred_id_raw = b"test-es256-cred-1";
        let cred_id = b64url_encode(cred_id_raw);
        let aaguid = [
            0xfb, 0xfc, 0x30, 0x07, 0x15, 0x4e, 0x4e, 0xcc, 0x8c, 0x0b, 0x6e, 0x02, 0x05, 0x57,
            0xd7, 0xbd,
        ];

        // Include ED flag (0x80) and trailing CBOR extension map.
        let mut ext_buf = Vec::new();
        ciborium::ser::into_writer(
            &Value::Map(vec![(Value::Text("credProps".into()), Value::Bool(true))]),
            &mut ext_buf,
        )
        .unwrap();

        let att_b64 = make_attestation_object(
            rp_id,
            FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT | 0x80,
            0,
            aaguid,
            cred_id_raw,
            &cose,
            Some(&ext_buf),
        );
        let cd_b64 = make_client_data("webauthn.create", &challenge, "https://one.kedyy.com");

        let reg = verify_registration(rp_id, &origins, &challenge, false, &cred_id, &cd_b64, &att_b64)
            .expect("registration should succeed");
        assert_eq!(reg.alg, COSE_ALG_ES256);
        assert_eq!(reg.device_type, "multiDevice");
        assert!(reg.backed_up);
        assert_eq!(reg.aaguid, "fbfc3007-154e-4ecc-8c0b-6e020557d7bd");
        assert_eq!(aaguid_provider_name(&reg.aaguid), Some("iCloud 钥匙串"));

        // Authenticate with sign_count = 0 (synced passkey, UP=1, UV=0 allowed for preferred).
        let login_ch = b64url_encode(&[2u8; 32]);
        let login_cd_b64 = make_client_data("webauthn.get", &login_ch, "https://one.kedyy.com");
        let login_cd_raw = b64url_decode(&login_cd_b64).unwrap();
        let auth_data = make_auth_data(rp_id, FLAG_UP | FLAG_BE | FLAG_BS, 0);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(digest(&SHA256, &login_cd_raw).as_ref());
        let sig = kp.sign(&rng, &signed).unwrap();

        let assertion = verify_assertion(
            rp_id,
            &origins,
            &login_ch,
            false,
            &reg.credential_public_key_b64,
            0,
            "dGVzdC11c2Vy",
            &login_cd_b64,
            &b64url_encode(&auth_data),
            &b64url_encode(sig.as_ref()),
            Some("dGVzdC11c2Vy"),
        )
        .expect("assertion should succeed with 0->0 signCount");
        assert_eq!(assertion.sign_count, 0);

        // Wrong origin rejected
        let bad_cd = make_client_data("webauthn.get", &login_ch, "https://evil.example.com");
        assert!(verify_assertion(
            rp_id,
            &origins,
            &login_ch,
            false,
            &reg.credential_public_key_b64,
            0,
            "dGVzdC11c2Vy",
            &bad_cd,
            &b64url_encode(&auth_data),
            &b64url_encode(sig.as_ref()),
            None,
        )
        .is_err());

        // Wrong rpIdHash rejected
        let bad_rp_auth = make_auth_data("evil.example.com", FLAG_UP, 0);
        assert!(verify_assertion(
            rp_id,
            &origins,
            &login_ch,
            false,
            &reg.credential_public_key_b64,
            0,
            "dGVzdC11c2Vy",
            &login_cd_b64,
            &b64url_encode(&bad_rp_auth),
            &b64url_encode(sig.as_ref()),
            None,
        )
        .is_err());

        // Wrong type rejected
        let bad_type_cd = make_client_data("webauthn.create", &login_ch, "https://one.kedyy.com");
        assert!(verify_assertion(
            rp_id,
            &origins,
            &login_ch,
            false,
            &reg.credential_public_key_b64,
            0,
            "dGVzdC11c2Vy",
            &bad_type_cd,
            &b64url_encode(&auth_data),
            &b64url_encode(sig.as_ref()),
            None,
        )
        .is_err());

        // Bad signature rejected
        let mut tampered_sig = sig.as_ref().to_vec();
        tampered_sig[0] ^= 0xff;
        assert!(verify_assertion(
            rp_id,
            &origins,
            &login_ch,
            false,
            &reg.credential_public_key_b64,
            0,
            "dGVzdC11c2Vy",
            &login_cd_b64,
            &b64url_encode(&auth_data),
            &b64url_encode(&tampered_sig),
            None,
        )
        .is_err());

        // signCount rollback rejected (5 -> 5 and 5 -> 4)
        for bad_count in [5u32, 4u32] {
            let ad = make_auth_data(rp_id, FLAG_UP, bad_count);
            let mut m = ad.clone();
            m.extend_from_slice(digest(&SHA256, &login_cd_raw).as_ref());
            let s = kp.sign(&rng, &m).unwrap();
            assert!(verify_assertion(
                rp_id,
                &origins,
                &login_ch,
                false,
                &reg.credential_public_key_b64,
                5,
                "dGVzdC11c2Vy",
                &login_cd_b64,
                &b64url_encode(&ad),
                &b64url_encode(s.as_ref()),
                None,
            )
            .is_err());
        }

        // 0 -> 1 allowed
        let ad1 = make_auth_data(rp_id, FLAG_UP, 1);
        let mut m1 = ad1.clone();
        m1.extend_from_slice(digest(&SHA256, &login_cd_raw).as_ref());
        let s1 = kp.sign(&rng, &m1).unwrap();
        let a1 = verify_assertion(
            rp_id,
            &origins,
            &login_ch,
            false,
            &reg.credential_public_key_b64,
            0,
            "dGVzdC11c2Vy",
            &login_cd_b64,
            &b64url_encode(&ad1),
            &b64url_encode(s1.as_ref()),
            None,
        )
        .unwrap();
        assert_eq!(a1.sign_count, 1);
    }

    #[test]
    fn ed25519_register_and_login_roundtrip() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let cose = make_cose_ed25519(kp.public_key().as_ref());

        let rp_id = "one.kedyy.com";
        let origins = vec!["https://one.kedyy.com".to_string()];
        let challenge = b64url_encode(&[9u8; 32]);
        let cred_id_raw = b"test-ed25519-cred";
        let cred_id = b64url_encode(cred_id_raw);
        let att_b64 = make_attestation_object(
            rp_id,
            FLAG_UP | FLAG_UV | FLAG_AT,
            1,
            [0u8; 16],
            cred_id_raw,
            &cose,
            None,
        );
        let cd_b64 = make_client_data("webauthn.create", &challenge, "https://one.kedyy.com");
        let reg = verify_registration(rp_id, &origins, &challenge, false, &cred_id, &cd_b64, &att_b64)
            .expect("ed25519 registration should succeed");
        assert_eq!(reg.alg, COSE_ALG_EDDSA);
        assert_eq!(reg.device_type, "singleDevice");
        assert_eq!(aaguid_provider_name(&reg.aaguid), None);

        let login_ch = b64url_encode(&[7u8; 32]);
        let login_cd_b64 = make_client_data("webauthn.get", &login_ch, "https://one.kedyy.com");
        let login_cd_raw = b64url_decode(&login_cd_b64).unwrap();
        let auth_data = make_auth_data(rp_id, FLAG_UP | FLAG_UV, 2);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(digest(&SHA256, &login_cd_raw).as_ref());
        let sig = kp.sign(&signed);

        let assertion = verify_assertion(
            rp_id,
            &origins,
            &login_ch,
            false,
            &reg.credential_public_key_b64,
            1,
            "dGVzdC11c2Vy",
            &login_cd_b64,
            &b64url_encode(&auth_data),
            &b64url_encode(sig.as_ref()),
            Some("dGVzdC11c2Vy"),
        )
        .expect("ed25519 assertion should succeed");
        assert_eq!(assertion.sign_count, 2);
    }

    #[test]
    fn rsa_pkcs1_der_encoding_and_parse_cose() {
        // Construct a deterministic 2048-bit modulus with high bit set (requires leading 0x00 in DER).
        let mut n = vec![0x00u8; 256];
        n[0] = 0xc3;
        n[255] = 0x01;
        let e = vec![0x01, 0x00, 0x01]; // 65537

        let der = encode_rsa_pkcs1_der(&n, &e).expect("valid 2048-bit RSA DER");
        // SEQUENCE tag + 0x82 len_hi len_lo
        assert_eq!(der[0], 0x30);
        assert_eq!(der[1], 0x82);
        let seq_len = u16::from_be_bytes([der[2], der[3]]) as usize;
        assert_eq!(seq_len + 4, der.len());
        // INTEGER n: tag 0x02, 0x82, 0x01, 0x01 (257 bytes with 0x00 sign byte)
        assert_eq!(&der[4..9], &[0x02, 0x82, 0x01, 0x01, 0x00]);
        assert_eq!(der[9], 0xc3);
        // INTEGER e: tag 0x02, len 0x03, 01 00 01
        let e_off = 4 + 4 + 257;
        assert_eq!(&der[e_off..], &[0x02, 0x03, 0x01, 0x00, 0x01]);

        let cose_map = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(3.into())),
            (Value::Integer(3.into()), Value::Integer(COSE_ALG_RS256.into())),
            (Value::Integer((-1).into()), Value::Bytes(n.clone())),
            (Value::Integer((-2).into()), Value::Bytes(e)),
        ]);
        let mut cose_buf = Vec::new();
        ciborium::ser::into_writer(&cose_map, &mut cose_buf).unwrap();
        let parsed = parse_cose_key(&cose_buf).expect("COSE RS256 should parse");
        assert_eq!(parsed.alg(), COSE_ALG_RS256);
        match parsed {
            ParsedCoseKey::Rs256(ref pk) => assert_eq!(pk, &der),
            _ => panic!("expected Rs256"),
        }
        // Invalid signature must fail cleanly via ring verifier.
        assert!(parsed.verify(b"hello", &[0u8; 256]).is_err());

        // Short modulus (<2048 bits) must be rejected.
        assert!(encode_rsa_pkcs1_der(&[0x81u8; 128], &[0x01, 0x00, 0x01]).is_err());
    }

    #[test]
    fn base64url_validation() {
        assert!(is_valid_b64url("dGVzdC1jcmVkLTE"));
        assert!(!is_valid_b64url(""));
        assert!(!is_valid_b64url("abc="));
        assert!(!is_valid_b64url("abcde")); // len % 4 == 1
        assert!(!is_valid_b64url("ab+cd/ef"));
    }
}
