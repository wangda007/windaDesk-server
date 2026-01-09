use hbb_common::{log, ResultType};
use serde::{Deserialize, Serialize};
use sodiumoxide::crypto::sign;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// License 校验是否启用
static LICENSE_ENABLED: AtomicBool = AtomicBool::new(false);

/// 缓存的 License 信息
static LICENSE_CACHE: RwLock<Option<LicenseCache>> = RwLock::new(None);

/// 内嵌的公钥 (Base64编码，需要替换为实际的公钥)
/// 运行时也可以从环境变量 LICENSE_PUBLIC_KEY 读取
const EMBEDDED_PUBLIC_KEY: &str = "";

/// License 缓存文件路径
const LICENSE_CACHE_FILE: &str = "./data/license.cache";

/// License 缓存结构
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseCache {
    pub license_raw: String,
    pub license_id: String,
    pub customer_name: Option<String>,
    pub server_fingerprint: String,
    pub issued_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub activated_at: Option<i64>,
    pub last_verified_at: Option<i64>,
    pub lease_expires_at: Option<i64>,
}

/// License Payload 结构
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicensePayload {
    pub license_id: String,
    pub customer_name: Option<String>,
    pub server_fingerprint: Option<String>,
    pub issued_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub lease_hours: Option<i32>,
    pub version: Option<i32>,
}

/// License 错误
#[derive(Debug)]
pub enum LicenseError {
    NotFound,
    Invalid,
    Expired,
    LeaseExpired,
    FingerprintMismatch,
    Revoked,
}

impl std::fmt::Display for LicenseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LicenseError::NotFound => write!(f, "LICENSE_REQUIRED"),
            LicenseError::Invalid => write!(f, "LICENSE_INVALID"),
            LicenseError::Expired => write!(f, "LICENSE_EXPIRED"),
            LicenseError::LeaseExpired => write!(f, "LEASE_EXPIRED"),
            LicenseError::FingerprintMismatch => write!(f, "FINGERPRINT_MISMATCH"),
            LicenseError::Revoked => write!(f, "LICENSE_REVOKED"),
        }
    }
}

/// 初始化 License 模块
pub fn init() {
    // 检查是否启用 License 校验
    let enabled = std::env::var("LICENSE_ENABLED")
        .unwrap_or_default()
        .to_uppercase() == "Y";
    
    if !enabled {
        log::info!("License check disabled");
        return;
    }

    LICENSE_ENABLED.store(true, Ordering::SeqCst);
    log::info!("License check enabled");

    // 加载缓存
    if let Err(e) = load_cache() {
        log::warn!("Failed to load license cache: {}", e);
    }
}

/// 检查 License 是否启用
pub fn is_enabled() -> bool {
    LICENSE_ENABLED.load(Ordering::SeqCst)
}

/// 加载 License 缓存
fn load_cache() -> ResultType<()> {
    let path = Path::new(LICENSE_CACHE_FILE);
    if !path.exists() {
        log::debug!("License cache file not found: {}", LICENSE_CACHE_FILE);
        return Ok(());
    }

    let content = fs::read_to_string(path)?;
    let cache: LicenseCache = serde_json::from_str(&content)?;

    let mut guard = LICENSE_CACHE.write().unwrap();
    *guard = Some(cache.clone());

    log::info!("License cache loaded: license_id={}", cache.license_id);
    Ok(())
}

/// 获取公钥
fn get_public_key() -> Option<sign::PublicKey> {
    // 优先从环境变量读取
    let key_base64 = std::env::var("LICENSE_PUBLIC_KEY")
        .unwrap_or_else(|_| EMBEDDED_PUBLIC_KEY.to_string());

    if key_base64.is_empty() {
        return None;
    }

    let key_bytes = base64::decode(&key_base64).ok()?;
    if key_bytes.len() != sign::PUBLICKEYBYTES {
        log::error!("Invalid public key length: {}", key_bytes.len());
        return None;
    }

    let mut pk_bytes = [0u8; sign::PUBLICKEYBYTES];
    pk_bytes.copy_from_slice(&key_bytes);
    Some(sign::PublicKey(pk_bytes))
}

/// 验证 License 签名
fn verify_signature(license_raw: &str, public_key: &sign::PublicKey) -> ResultType<LicensePayload> {
    let parts: Vec<&str> = license_raw.split('.').collect();
    if parts.len() != 2 {
        hbb_common::bail!("Invalid license format");
    }

    let payload_base64 = parts[0];
    let signature_base64 = parts[1];

    let payload_bytes = base64::decode(payload_base64)?;
    let signature_bytes = base64::decode(signature_base64)?;

    if signature_bytes.len() != sign::SIGNATUREBYTES {
        hbb_common::bail!("Invalid signature length");
    }

    // 使用 sodiumoxide 的 verify_detached，需要将签名和消息组合
    let mut sig_bytes = [0u8; sign::SIGNATUREBYTES];
    sig_bytes.copy_from_slice(&signature_bytes);

    // 构造签名对象 - 使用 new
    let signature = sign::Signature::new(sig_bytes);

    if !sign::verify_detached(&signature, &payload_bytes, public_key) {
        hbb_common::bail!("Signature verification failed");
    }

    let payload: LicensePayload = serde_json::from_slice(&payload_bytes)?;
    Ok(payload)
}

/// 获取当前时间戳(秒)
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 校验 License
pub fn validate() -> Result<(), LicenseError> {
    // 未启用则直接通过
    if !is_enabled() {
        return Ok(());
    }

    // 读取缓存
    let cache = {
        let guard = LICENSE_CACHE.read().unwrap();
        match &*guard {
            Some(c) => c.clone(),
            None => return Err(LicenseError::NotFound),
        }
    };

    // 获取公钥
    let public_key = match get_public_key() {
        Some(pk) => pk,
        None => {
            log::warn!("License public key not configured, skipping verification");
            return Ok(());
        }
    };

    // 验证签名
    if let Err(e) = verify_signature(&cache.license_raw, &public_key) {
        log::error!("License signature verification failed: {}", e);
        return Err(LicenseError::Invalid);
    }

    let now = now_secs();

    // 检查 License 过期
    if let Some(expires_at) = cache.expires_at {
        if expires_at > 0 && now > expires_at {
            log::warn!("License expired at {}", expires_at);
            return Err(LicenseError::Expired);
        }
    }

    // 检查租约过期
    if let Some(lease_expires_at) = cache.lease_expires_at {
        if now > lease_expires_at {
            // 检查是否在宽限期内 (24小时)
            let grace_period_end = lease_expires_at + 24 * 3600;
            if now > grace_period_end {
                log::warn!("License lease expired at {}", lease_expires_at);
                return Err(LicenseError::LeaseExpired);
            } else {
                log::warn!("License lease in grace period, expires at {}", grace_period_end);
            }
        }
    }

    Ok(())
}

/// 获取 License 状态信息
pub fn get_status() -> String {
    if !is_enabled() {
        return "License check disabled".to_string();
    }

    let guard = LICENSE_CACHE.read().unwrap();
    match &*guard {
        Some(cache) => {
            format!(
                "License: {} ({}), Lease expires: {}",
                cache.license_id,
                cache.customer_name.as_deref().unwrap_or("unknown"),
                cache.lease_expires_at.map(|t| t.to_string()).unwrap_or_else(|| "N/A".to_string())
            )
        }
        None => "License not activated".to_string(),
    }
}

/// 刷新缓存（重新从文件加载）
pub fn refresh_cache() {
    if let Err(e) = load_cache() {
        log::warn!("Failed to refresh license cache: {}", e);
    }
}
