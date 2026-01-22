use ini::Ini;
use once_cell::sync::Lazy;
use std::sync::atomic::{AtomicBool, Ordering};

/// 安全配置文件路径（编译时嵌入）
const CONFIG_CONTENT: &str = include_str!("../security.conf");

/// 是否必须登录才能连接
pub static MUST_LOGIN: AtomicBool = AtomicBool::new(true);

/// 是否启用远程权限检查
pub static CHECK_REMOTE_PERMISSION: AtomicBool = AtomicBool::new(true);

/// 配置是否已加载
static CONFIG_LOADED: Lazy<bool> = Lazy::new(|| {
    load_config();
    true
});

/// 加载安全配置
fn load_config() {
    match Ini::load_from_str(CONFIG_CONTENT) {
        Ok(conf) => {
            if let Some(section) = conf.section(Some("security")) {
                // 读取 MUST_LOGIN
                if let Some(val) = section.get("must_login") {
                    let enabled = val.to_lowercase() == "y" 
                        || val.to_lowercase() == "true" 
                        || val == "1";
                    MUST_LOGIN.store(enabled, Ordering::SeqCst);
                }
                
                // 读取 CHECK_REMOTE_PERMISSION
                if let Some(val) = section.get("check_remote_permission") {
                    let enabled = val.to_lowercase() == "y" 
                        || val.to_lowercase() == "true" 
                        || val == "1";
                    CHECK_REMOTE_PERMISSION.store(enabled, Ordering::SeqCst);
                }
            }
        }
        Err(e) => {
            hbb_common::log::warn!("Failed to parse security.conf: {}, using defaults", e);
        }
    }
}

/// 初始化配置（确保配置被加载）
pub fn init() {
    let _ = *CONFIG_LOADED;
}

/// 获取 MUST_LOGIN 值
pub fn must_login() -> bool {
    let _ = *CONFIG_LOADED;
    MUST_LOGIN.load(Ordering::SeqCst)
}

/// 获取 CHECK_REMOTE_PERMISSION 值
pub fn check_remote_permission() -> bool {
    let _ = *CONFIG_LOADED;
    CHECK_REMOTE_PERMISSION.load(Ordering::SeqCst)
}

/// 获取配置状态信息（用于日志）
pub fn get_status() -> String {
    let _ = *CONFIG_LOADED;
    format!(
        "MUST_LOGIN={}, CHECK_REMOTE_PERMISSION={}",
        if MUST_LOGIN.load(Ordering::SeqCst) { "Y" } else { "N" },
        if CHECK_REMOTE_PERMISSION.load(Ordering::SeqCst) { "Y" } else { "N" }
    )
}
