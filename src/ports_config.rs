//! 端口配置：hbbs / hbbr / rustdesk-utils 共用，读取运行目录下的 ports.conf。
#![allow(dead_code)]

use hbb_common::log;
use ini::Ini;
use once_cell::sync::Lazy;

/// 运行目录下的端口配置文件名
pub const CONF_FILE: &str = "ports.conf";

/// 编译时嵌入的默认配置（官方端口），运行目录没有 ports.conf 时使用
const DEFAULT_CONTENT: &str = include_str!("../ports.conf");

pub const DEFAULT_HBBS_PORT: i32 = 21116;
pub const DEFAULT_HBBR_PORT: i32 = 21117;
pub const DEFAULT_API_PORT: i32 = 21114;

/// 自定义外层协议默认版本（方案 E / P1），两端必须一致。
pub const DEFAULT_PROTOCOL_VERSION: u8 = 1;

/// 端口来源，用于启动日志
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Cli,
    Conf,
    Env,
    Default,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Source::Cli => "cli",
            Source::Conf => CONF_FILE,
            Source::Env => "env",
            Source::Default => "default",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Values {
    hbbs: Option<i32>,
    api: Option<i32>,
    hbbr: Option<i32>,
}

struct Loaded {
    /// 编译时嵌入的默认值
    embedded: Values,
    /// 运行目录 ports.conf 里显式写了的值
    file: Values,
    file_found: bool,
    /// [proto] protocol-key：空 = 官方明文分帧；非空 = 启用外层帧混淆（需与客户端一致）。
    proto_key: String,
    /// [proto] protocol-version，缺省 1。
    proto_version: u8,
}

static LOADED: Lazy<Loaded> = Lazy::new(load);

fn parse_port(section: &str, key: &str, val: &str, origin: &str) -> Option<i32> {
    let val = val.trim();
    if val.is_empty() {
        return None;
    }
    match val.parse::<i32>() {
        Ok(p) if (1..=65535).contains(&p) => Some(p),
        _ => {
            log::warn!(
                "Invalid port [{}] {} = {:?} in {}, ignored",
                section,
                key,
                val,
                origin
            );
            None
        }
    }
}

fn values_from_ini(conf: &Ini, origin: &str) -> Values {
    let get = |section: &str, key: &str| {
        conf.section(Some(section))
            .and_then(|s| s.get(key))
            .and_then(|v| parse_port(section, key, v, origin))
    };
    Values {
        hbbs: get("hbbs", "port"),
        api: get("hbbs", "api_port"),
        hbbr: get("hbbr", "port"),
    }
}

/// 从 Ini 提取 [proto] 的 protocol-key / protocol-version。
fn proto_from_ini(conf: &Ini) -> (Option<String>, Option<u8>) {
    let sec = conf.section(Some("proto"));
    let key = sec
        .and_then(|s| s.get("protocol-key"))
        .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_owned());
    let version = sec
        .and_then(|s| s.get("protocol-version"))
        .and_then(|v| v.trim().parse::<u8>().ok());
    (key, version)
}

fn load() -> Loaded {
    let embedded = match Ini::load_from_str(DEFAULT_CONTENT) {
        Ok(conf) => values_from_ini(&conf, "embedded ports.conf"),
        Err(e) => {
            log::warn!("Failed to parse embedded ports.conf: {}, using defaults", e);
            Values::default()
        }
    };
    let (embedded_key, embedded_ver) = match Ini::load_from_str(DEFAULT_CONTENT) {
        Ok(conf) => proto_from_ini(&conf),
        Err(_) => (None, None),
    };
    let (file, file_found, file_key, file_ver) = if std::path::Path::new(CONF_FILE).exists() {
        match Ini::load_from_file(CONF_FILE) {
            Ok(conf) => {
                let (k, v) = proto_from_ini(&conf);
                (values_from_ini(&conf, CONF_FILE), true, k, v)
            }
            Err(e) => {
                log::warn!("Failed to parse {}: {}, ignored", CONF_FILE, e);
                (Values::default(), false, None, None)
            }
        }
    } else {
        (Values::default(), false, None, None)
    };
    // proto-key / version：运行目录 ports.conf > 嵌入默认。
    let proto_key = file_key.or(embedded_key).unwrap_or_default();
    let proto_version = file_ver
        .or(embedded_ver)
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    Loaded {
        embedded,
        file,
        file_found,
        proto_key,
        proto_version,
    }
}

/// [proto] protocol-key：运行目录 ports.conf > 嵌入默认（可为空）。
pub fn protocol_key() -> String {
    LOADED.proto_key.clone()
}

/// [proto] protocol-version：运行目录 ports.conf > 嵌入默认，缺省 1。
pub fn protocol_version() -> u8 {
    LOADED.proto_version
}

/// 启动时把 [proto] 注入 hbb_common::obfs，返回可用于日志的启用状态（不含 key 明文）。
pub fn init_obfs() -> String {
    let key = protocol_key();
    let version = protocol_version();
    let enabled = !key.is_empty();
    hbb_common::obfs::init_protocol(key.into_bytes(), version);
    if enabled {
        format!("custom outer protocol enabled (version={})", version)
    } else {
        "official plaintext framing (protocol-key empty)".to_owned()
    }
}

/// 运行目录 ports.conf 里显式写了的 [hbbs] port
pub fn hbbs_port_from_file() -> Option<i32> {
    LOADED.file.hbbs
}

/// 运行目录 ports.conf 里显式写了的 [hbbr] port
pub fn hbbr_port_from_file() -> Option<i32> {
    LOADED.file.hbbr
}

/// 运行目录 ports.conf 里显式写了的 [hbbs] api_port
pub fn api_port_from_file() -> Option<i32> {
    LOADED.file.api
}

/// [hbbs] port：ports.conf > 嵌入默认（不含命令行 / 环境变量，供 doctor 等无命令行场景使用）
pub fn hbbs_port() -> i32 {
    LOADED
        .file
        .hbbs
        .or(LOADED.embedded.hbbs)
        .unwrap_or(DEFAULT_HBBS_PORT)
}

/// [hbbr] port：ports.conf > 嵌入默认
pub fn hbbr_port() -> i32 {
    LOADED
        .file
        .hbbr
        .or(LOADED.embedded.hbbr)
        .unwrap_or(DEFAULT_HBBR_PORT)
}

/// [hbbs] api_port：ports.conf > 嵌入默认
pub fn api_port() -> i32 {
    LOADED
        .file
        .api
        .or(LOADED.embedded.api)
        .unwrap_or(DEFAULT_API_PORT)
}

/// 统一优先级：命令行 -p > ports.conf > 环境变量/.env > 缺省
pub fn resolve(
    cli: Option<i32>,
    from_file: Option<i32>,
    from_env: Option<i32>,
    default: i32,
) -> (i32, Source) {
    if let Some(p) = cli {
        return (p, Source::Cli);
    }
    if let Some(p) = from_file {
        return (p, Source::Conf);
    }
    if let Some(p) = from_env.filter(|p| (1..=65535).contains(p)) {
        return (p, Source::Env);
    }
    (default, Source::Default)
}

/// 启动日志用
pub fn get_status() -> String {
    let l = &*LOADED;
    format!(
        "{}={}, hbbs.port={}, hbbs.api_port={}, hbbr.port={}",
        CONF_FILE,
        if l.file_found {
            "found"
        } else {
            "not found (embedded defaults)"
        },
        hbbs_port(),
        api_port(),
        hbbr_port(),
    )
}
