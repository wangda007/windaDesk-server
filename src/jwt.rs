use crate::security_config;
use hbb_common::log;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::env;

/// JWT 密钥，从环境变量 RUSTDESK_API_JWT_KEY 读取
/// 如果未设置，则为空字符串（不进行 JWT 验证，仅检查 token 是否存在）
pub static SECRET: Lazy<String> =
    Lazy::new(|| env::var("RUSTDESK_API_JWT_KEY").unwrap_or_else(|_| "".to_string()));

/// API 服务器地址，从环境变量 RUSTDESK_API_SERVER 读取
/// 用于调用 API 检查用户权限
pub static API_SERVER: Lazy<String> =
    Lazy::new(|| env::var("RUSTDESK_API_SERVER").unwrap_or_else(|_| "http://127.0.0.1:21114".to_string()));

pub fn init_check_remote_permission() {
    // 从 security.conf 读取配置
    security_config::init();
    log::info!(
        "Remote permission check: {}, API server: {}",
        if security_config::check_remote_permission() { "enabled" } else { "disabled" },
        *API_SERVER
    );
}

/// JWT Claims 结构体
/// 兼容标准 JWT 格式 (Java jjwt) 和 rustdesk-api-go 的格式
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    /// 标准 JWT subject 字段 - Java API 用这个存 userId
    #[serde(default)]
    pub sub: String,
    /// 用户 ID（rustdesk-api-go 格式，可选）
    #[serde(default)]
    pub user_id: u32,
    /// 用户名（可选，兼容不同 API 实现）
    #[serde(default)]
    pub username: String,
    /// 过期时间（Unix 时间戳）。
    /// 注意：Java 端配置 jwt.expire<=0 时签发的 token **不含 exp 声明（永久有效）**，
    /// 因此这里必须是 Option：缺失 exp = 永不过期，而不是格式错误。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<usize>,
    /// 签发时间（可选）
    #[serde(default)]
    pub iat: usize,
}

impl Claims {
    /// 获取用户 ID，优先从 sub 字段解析，否则使用 user_id 字段
    pub fn get_user_id(&self) -> u32 {
        if !self.sub.is_empty() {
            self.sub.parse::<u32>().unwrap_or(self.user_id)
        } else {
            self.user_id
        }
    }
}

/// JWT 验证结果
#[derive(Debug)]
pub enum JwtError {
    /// Token 为空
    EmptyToken,
    /// Token 格式无效
    InvalidToken,
    /// Token 已过期
    Expired,
    /// 签名验证失败
    SignatureInvalid,
    /// 其他错误
    Other(String),
}

impl std::fmt::Display for JwtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JwtError::EmptyToken => write!(f, "Token is empty"),
            JwtError::InvalidToken => write!(f, "Invalid token format"),
            JwtError::Expired => write!(f, "Token has expired"),
            JwtError::SignatureInvalid => write!(f, "Token signature is invalid"),
            JwtError::Other(msg) => write!(f, "{}", msg),
        }
    }
}

/// 验证 JWT token
/// 
/// # Arguments
/// * `token` - JWT token 字符串
/// 
/// # Returns
/// * `Ok(Claims)` - 验证成功，返回解析后的 Claims
/// * `Err(JwtError)` - 验证失败，返回具体错误类型
pub fn verify_token(token: &str) -> Result<Claims, JwtError> {
    if token.is_empty() {
        return Err(JwtError::EmptyToken);
    }

    // 如果没有配置 JWT 密钥，跳过签名验证（仅检查格式和过期时间）
    if SECRET.is_empty() {
        log::warn!("RUSTDESK_API_JWT_KEY is not set, skipping signature verification");
        // 尝试解析 token（不验证签名）
        let mut validation = Validation::new(Algorithm::HS256);
        validation.insecure_disable_signature_validation();
        // 永久 token 不含 exp：取消库对 exp 的强制要求（exp 存在时仍照常校验是否过期）
        validation.required_spec_claims.remove("exp");

        match decode::<Claims>(token, &DecodingKey::from_secret(b""), &validation) {
            Ok(token_data) => {
                let now = chrono::Utc::now().timestamp() as usize;
                match token_data.claims.exp {
                    Some(exp) if exp <= now => {
                        log::warn!("Token expired for user_id: {}", token_data.claims.get_user_id());
                        Err(JwtError::Expired)
                    }
                    _ => {
                        log::debug!(
                            "Token valid (no signature check), user_id: {}",
                            token_data.claims.get_user_id()
                        );
                        Ok(token_data.claims)
                    }
                }
            }
            Err(e) => {
                log::error!("Failed to decode token: {}", e);
                Err(JwtError::InvalidToken)
            }
        }
    } else {
        // 正常验证 JWT
        let mut validation = Validation::new(Algorithm::HS256);
        // 永久 token 不含 exp：取消库对 exp 的强制要求（exp 存在时仍照常校验是否过期）
        validation.required_spec_claims.remove("exp");
        
        match decode::<Claims>(token, &DecodingKey::from_secret(SECRET.as_bytes()), &validation) {
            Ok(token_data) => {
                let now = chrono::Utc::now().timestamp() as usize;
                match token_data.claims.exp {
                    Some(exp) if exp <= now => {
                        log::warn!("Token expired for user_id: {}", token_data.claims.get_user_id());
                        Err(JwtError::Expired)
                    }
                    _ => {
                        log::debug!("Token valid, user_id: {}, sub: {}", 
                            token_data.claims.get_user_id(), 
                            token_data.claims.sub);
                        Ok(token_data.claims)
                    }
                }
            }
            Err(e) => {
                match e.kind() {
                    jsonwebtoken::errors::ErrorKind::ExpiredSignature => {
                        log::warn!("Token expired");
                        Err(JwtError::Expired)
                    }
                    jsonwebtoken::errors::ErrorKind::InvalidSignature => {
                        log::warn!("Token signature invalid");
                        Err(JwtError::SignatureInvalid)
                    }
                    _ => {
                        log::error!("Token verification failed: {}", e);
                        Err(JwtError::InvalidToken)
                    }
                }
            }
        }
    }
}

/// 检查 JWT 模块是否已正确配置
pub fn is_configured() -> bool {
    !SECRET.is_empty()
}

/// 获取 JWT 配置状态信息（用于日志/调试）
pub fn get_config_status() -> String {
    if SECRET.is_empty() {
        "JWT key not configured (RUSTDESK_API_JWT_KEY not set)".to_string()
    } else {
        format!("JWT key configured (length: {} chars)", SECRET.len())
    }
}

/// 检查远程权限是否启用
pub fn is_remote_check_enabled() -> bool {
    security_config::check_remote_permission()
}

/// API 响应结构
#[derive(Debug, Deserialize)]
struct CheckRemoteResponse {
    allowed: bool,
    #[serde(default)]
    username: String,
    #[serde(default)]
    error: String,
}

/// 检查用户是否有远程连接权限
/// 调用 Java API 的 /api/check-remote 接口
pub async fn check_user_remote_permission(user_id: u32) -> Result<bool, String> {
    if !is_remote_check_enabled() {
        return Ok(true); // 未启用检查，默认允许
    }

    let url = format!("{}/api/check-remote", *API_SERVER);
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build() {
        Ok(c) => c,
        Err(e) => {
            log::error!("Failed to create HTTP client: {}", e);
            return Err(format!("HTTP client error: {}", e));
        }
    };

    let body = serde_json::json!({
        "user_id": user_id
    });

    match client.post(&url).json(&body).send().await {
        Ok(resp) => {
            match resp.json::<CheckRemoteResponse>().await {
                Ok(data) => {
                    if !data.error.is_empty() {
                        log::warn!("Check remote permission error for user {}: {}", user_id, data.error);
                        return Err(data.error);
                    }
                    log::info!("User {} ({}) remote permission: {}", user_id, data.username, data.allowed);
                    Ok(data.allowed)
                }
                Err(e) => {
                    log::error!("Failed to parse check-remote response: {}", e);
                    Err(format!("Parse error: {}", e))
                }
            }
        }
        Err(e) => {
            log::error!("Failed to call check-remote API: {}", e);
            Err(format!("API call failed: {}", e))
        }
    }
}

/// 检查设备状态响应结构
#[derive(Debug, Deserialize)]
struct CheckPeerStatusResponse {
    target_allowed: bool,
    source_allowed: bool,
    #[serde(default)]
    target_error: String,
    #[serde(default)]
    source_error: String,
}

/// 检查设备状态结果
pub struct PeerStatusResult {
    pub target_allowed: bool,
    pub source_allowed: bool,
    pub target_error: String,
    pub source_error: String,
}

/// 检查设备是否被禁用
/// 调用 Java API 的 /api/check-peer-status 接口
/// target_id: 被控端设备ID
/// source_id: 控制端设备ID（可选）
pub async fn check_peer_status(target_id: &str, source_id: Option<&str>) -> Result<PeerStatusResult, String> {
    if !is_remote_check_enabled() {
        return Ok(PeerStatusResult {
            target_allowed: true,
            source_allowed: true,
            target_error: String::new(),
            source_error: String::new(),
        });
    }

    let url = format!("{}/api/check-peer-status", *API_SERVER);
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build() {
        Ok(c) => c,
        Err(e) => {
            log::error!("Failed to create HTTP client: {}", e);
            return Err(format!("HTTP client error: {}", e));
        }
    };

    let mut body = serde_json::json!({
        "target_id": target_id
    });
    if let Some(src) = source_id {
        body["source_id"] = serde_json::json!(src);
    }

    match client.post(&url).json(&body).send().await {
        Ok(resp) => {
            match resp.json::<CheckPeerStatusResponse>().await {
                Ok(data) => {
                    log::info!(
                        "Check peer status: target={} allowed={}, source={:?} allowed={}",
                        target_id, data.target_allowed, source_id, data.source_allowed
                    );
                    Ok(PeerStatusResult {
                        target_allowed: data.target_allowed,
                        source_allowed: data.source_allowed,
                        target_error: data.target_error,
                        source_error: data.source_error,
                    })
                }
                Err(e) => {
                    log::error!("Failed to parse check-peer-status response: {}", e);
                    Err(format!("Parse error: {}", e))
                }
            }
        }
        Err(e) => {
            log::error!("Failed to call check-peer-status API: {}", e);
            Err(format!("API call failed: {}", e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_token() {
        let result = verify_token("");
        assert!(matches!(result, Err(JwtError::EmptyToken)));
    }

    #[test]
    fn test_invalid_token() {
        let result = verify_token("invalid.token.here");
        assert!(matches!(result, Err(JwtError::InvalidToken) | Err(JwtError::SignatureInvalid)));
    }

    /// 构造一个按当前 SECRET 签名的 token（无密钥环境下走免签名分支同样能通过）
    fn make_token(exp: Option<usize>) -> String {
        use jsonwebtoken::{encode, EncodingKey, Header};
        let claims = Claims {
            sub: "156".to_string(),
            user_id: 0,
            username: String::new(),
            exp,
            iat: chrono::Utc::now().timestamp() as usize,
        };
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .expect("encode token")
    }

    /// 永久 token（不含 exp，Java 端 jwt.expire<=0 签发）必须验证通过，
    /// 不能报 “missing field `exp`” 格式错误。
    /// （exp 字段带 skip_serializing_if，None 时 JSON 里确实不含该键，与 Java 无 exp 的 token 形态一致）
    #[test]
    fn test_token_without_exp_is_permanent() {
        let token = make_token(None);
        let result = verify_token(&token);
        assert!(matches!(result, Ok(c) if c.get_user_id() == 156));
    }

    /// 带 exp 的 token 过期校验行为保持不变：未过期通过、已过期拒绝
    #[test]
    fn test_token_with_exp_still_validated() {
        let now = chrono::Utc::now().timestamp() as usize;
        let future = verify_token(&make_token(Some(now + 3600)));
        assert!(matches!(future, Ok(_)));
        let past = verify_token(&make_token(Some(now - 10)));
        assert!(matches!(past, Err(JwtError::Expired)));
    }
}
