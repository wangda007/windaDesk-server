//! 服务端连接 key（licence key）热加载。
//!
//! 部署形态：hbbs 不带 `-k` 启动，key 来自工作目录的 `id_ed25519` /
//! `id_ed25519.pub` 文件（首次启动自动生成并持久化）。管理后台（API）通过
//! 原子重写这两个文件轮换 key，本模块在后台秒级检测变化并就地替换
//! key/sk —— 进程不重启、已有连接不中断。
//!
//! 若启动参数显式携带 key（-k / KEY），视为由外部管理，不做文件监视
//! （保持原有语义，避免覆盖显式配置）。
use crate::common::gen_sk;
use hbb_common::log;
use once_cell::sync::Lazy;
use sodiumoxide::crypto::sign;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

const WATCH_INTERVAL_SECS: u64 = 2;

#[derive(Clone)]
struct State {
    public: String,
    sk: Option<[u8; sign::SECRETKEYBYTES]>,
}

static STATE: Lazy<RwLock<State>> = Lazy::new(|| {
    RwLock::new(State {
        public: "".to_owned(),
        sk: None,
    })
});
static WATCHING: AtomicBool = AtomicBool::new(false);

/// 记录启动时解析出的 key/sk；`watch_files` 为真时启动文件 watcher。
pub fn set_initial(public: String, sk: Option<sign::SecretKey>, watch_files: bool) {
    {
        let mut w = STATE.write().unwrap();
        w.public = public;
        w.sk = sk.map(|s| s.0);
    }
    if !watch_files {
        log::info!("key hot-reload disabled (explicit key from startup args)");
        return;
    }
    if WATCHING.swap(true, Ordering::SeqCst) {
        return;
    }
    log::info!(
        "key hot-reload enabled, watching id_ed25519(.pub) every {}s",
        WATCH_INTERVAL_SECS
    );
    std::thread::spawn(|| loop {
        std::thread::sleep(std::time::Duration::from_secs(WATCH_INTERVAL_SECS));
        // gen_sk 已实现 id_ed25519 的读取/校验/公钥派生规则，直接复用同一套语义
        let (pk, sk) = gen_sk(0);
        let mut w = STATE.write().unwrap();
        if pk != w.public {
            let from = brief(&w.public);
            let to = brief(&pk);
            w.public = pk;
            w.sk = sk.map(|s| s.0);
            log::info!("key hot-reloaded: {} -> {}", from, to);
        }
    });
}

/// 当前生效的 key（供 licence 校验逐条消息读取）。
pub fn public() -> String {
    STATE.read().unwrap().public.clone()
}

/// 当前生效的私钥（供 idpk 签名）；无 key 时返回 None。
pub fn secret_key() -> Option<sign::SecretKey> {
    let bytes = STATE.read().unwrap().sk;
    bytes.and_then(|b| sign::SecretKey::from_slice(&b))
}

fn brief(key: &str) -> String {
    let n = key.len().min(8);
    format!("{}...", &key[..n])
}
