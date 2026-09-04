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

fn load() -> Loaded {
    let embedded = match Ini::load_from_str(DEFAULT_CONTENT) {
        Ok(conf) => values_from_ini(&conf, "embedded ports.conf"),
        Err(e) => {
            log::warn!("Failed to parse embedded ports.conf: {}, using defaults", e);
            Values::default()
        }
    };
    let (file, file_found) = if std::path::Path::new(CONF_FILE).exists() {
        match Ini::load_from_file(CONF_FILE) {
            Ok(conf) => (values_from_ini(&conf, CONF_FILE), true),
            Err(e) => {
                log::warn!("Failed to parse {}: {}, ignored", CONF_FILE, e);
                (Values::default(), false)
            }
        }
    } else {
        (Values::default(), false)
    };
    Loaded {
        embedded,
        file,
        file_found,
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
