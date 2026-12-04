//! 服务端连接 key（licence key）的解析与热加载。
//!
//! key 的生成规则（gen_sk，官方同款）：libsodium 随机 Ed25519 密钥对，
//! `id_ed25519` = base64(64 字节私钥：前 32=种子, 后 32=公钥)，
//! `id_ed25519.pub` = base64(后 32 字节公钥) —— 即各端配置里填的 44 字符 Key。
//!
//! 生效 key 的解析顺序（本模块与服务端启动、热加载共用同一套规则）：
//! 1. 启动参数显式携带 key（-k / KEY，非空且非 "-"/"_"）：
//!    内容恰为 base64(64 字节) 时视为私钥（派生公钥并启用签名），
//!    否则按官方语义直接作为 licence 字符串（无签名模式）。不监视文件。
//! 2. 未显式指定（本部署形态）：从工作目录 key 文件解析，并监视文件变化热加载：
//!    - 读取 id_ed25519（缺失时按 gen_sk 生成新密钥对，与官方行为一致）派生公钥与 sk；
//!    - 若存在 id_ed25519.pub：其内容即各端实际填写的 key 字符串——
//!      与派生公钥一致 → 保留 sk（签名模式）；
//!      不一致 → 视为“沿用旧集群 key”的 licence-only 模式（sk=None，不签名，
//!      行为等同官方 -k <字符串>；私钥文件保留，之后贴回配对私钥即可恢复签名）。
use crate::common::gen_sk;
use hbb_common::base64;
use hbb_common::log;
use once_cell::sync::Lazy;
use sodiumoxide::crypto::sign;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

const PUB_FILE: &str = "id_ed25519.pub";
const WATCH_INTERVAL_SECS: u64 = 2;

#[derive(Clone, PartialEq)]
struct State {
    key: String,
    sk: Option<[u8; sign::SECRETKEYBYTES]>,
}

static STATE: Lazy<RwLock<State>> = Lazy::new(|| {
    RwLock::new(State {
        key: "".to_owned(),
        sk: None,
    })
});
static WATCHING: AtomicBool = AtomicBool::new(false);

/// hbbs 初始化：未显式指定 key 时从 key 文件解析并启动热加载监视。
pub fn init_server(key_arg: &str) {
    let from_files = key_arg.is_empty() || key_arg == "-" || key_arg == "_";
    let state = if from_files {
        resolve_files()
    } else {
        parse_explicit(key_arg)
    };
    log::info!("Key: {}", state.key);
    apply(state);
    if from_files {
        start_watcher();
    } else {
        log::info!("key hot-reload disabled (explicit key from startup args)");
    }
}

/// hbbr 初始化：与官方语义一致——空 key = 不校验中继 licence，不监视文件；
/// "-"/"_" = 从 key 文件解析并监视（中继只比对 key 字符串，签名不参与）。
pub fn init_relay(key_arg: &str) {
    let from_files = key_arg == "-" || key_arg == "_";
    let state = if from_files {
        resolve_files()
    } else {
        parse_explicit(key_arg)
    };
    if !state.key.is_empty() {
        log::info!("Key: {}", state.key);
    }
    apply(state);
    if from_files {
        start_watcher();
    }
}

/// 当前生效的 key（供 licence 校验逐条消息读取）。
pub fn public() -> String {
    STATE.read().unwrap().key.clone()
}

/// 当前生效的私钥（供 idpk 签名）；licence-only 模式或无 key 时为 None。
pub fn secret_key() -> Option<sign::SecretKey> {
    let bytes = STATE.read().unwrap().sk;
    bytes.and_then(|b| sign::SecretKey::from_slice(&b))
}

/// 是否处于签名模式（仅用于日志）。
fn signed(state: &State) -> bool {
    state.sk.is_some()
}

fn resolve_files() -> State {
    // gen_sk 已实现 id_ed25519 的读取/校验/派生/缺失生成，直接复用官方规则
    let (derived, sk) = gen_sk(0);
    let sk_bytes = sk.map(|s| s.0);
    match read_pub_file() {
        Some(s) if s != derived => {
            State {
                key: s,
                sk: None,
            }
        }
        Some(s) => State { key: s, sk: sk_bytes },
        None => State {
            key: derived,
            sk: sk_bytes,
        },
    }
}

fn read_pub_file() -> Option<String> {
    std::fs::read_to_string(PUB_FILE)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// 解析显式 -k 参数（与官方 get_server_sk 相同的语义）。
fn parse_explicit(key_arg: &str) -> State {
    let mut key = key_arg.to_owned();
    let mut sk = None;
    if let Ok(bytes) = base64::decode(&key) {
        if bytes.len() == sign::SECRETKEYBYTES {
            log::info!("The key is a crypto private key");
            let mut tmp = [0u8; sign::SECRETKEYBYTES];
            tmp.copy_from_slice(&bytes);
            sk = Some(tmp);
            key = base64::encode(&tmp[sign::SECRETKEYBYTES / 2..]);
        }
    }
    State { key, sk }
}

fn apply(state: State) {
    *STATE.write().unwrap() = state;
}

fn start_watcher() {
    if WATCHING.swap(true, Ordering::SeqCst) {
        return;
    }
    log::info!(
        "key hot-reload enabled, watching id_ed25519(.pub) every {}s",
        WATCH_INTERVAL_SECS
    );
    std::thread::spawn(|| loop {
        std::thread::sleep(std::time::Duration::from_secs(WATCH_INTERVAL_SECS));
        let next = resolve_files();
        let changed = {
            let mut w = STATE.write().unwrap();
            if *w != next {
                *w = next.clone();
                true
            } else {
                false
            }
        };
        if changed {
            log::info!(
                "key hot-reloaded: {} (signed: {})",
                brief(&next.key),
                signed(&next)
            );
        }
    });
}

fn brief(key: &str) -> String {
    let n = key.len().min(8);
    format!("{}...", &key[..n])
}
