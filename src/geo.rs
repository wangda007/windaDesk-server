use hbb_common::log;
use once_cell::sync::Lazy;
use std::net::IpAddr;
use std::sync::Arc;

/// GeoIP 数据库（MaxMind GeoLite2-Country.mmdb）。
/// 路径由环境变量 GEOIP_DB 指定，默认 ./data/GeoLite2-Country.mmdb。
/// 数据库缺失时地理定位不可用，中继选择自动降级为轮询（不影响服务）。
static GEOIP: Lazy<Option<Arc<maxminddb::Reader<Vec<u8>>>>> = Lazy::new(|| {
    let path =
        std::env::var("GEOIP_DB").unwrap_or_else(|_| "./data/GeoLite2-Country.mmdb".to_owned());
    match maxminddb::Reader::open_readfile(&path) {
        Ok(r) => {
            log::info!("GeoIP database loaded: {}", path);
            Some(Arc::new(r))
        }
        Err(e) => {
            log::info!(
                "GeoIP database unavailable ({}): {}. Relay geo-selection disabled, fallback to round-robin.",
                path,
                e
            );
            None
        }
    }
});

/// 数据库是否已加载（地理就近功能是否可用）。
pub fn is_enabled() -> bool {
    GEOIP.is_some()
}

/// 查询 IP 所在的 (国家ISO码, 大洲码)，均为大写，如 ("US","NA")。
/// 数据库缺失或查询失败返回 None。
pub fn lookup(ip: IpAddr) -> Option<(String, String)> {
    let reader = GEOIP.as_ref()?;
    let country: maxminddb::geoip2::Country = reader.lookup(ip).ok()?;
    let cc = country
        .country
        .and_then(|c| c.iso_code)
        .map(|s| s.to_uppercase());
    let cont = country
        .continent
        .and_then(|c| c.code)
        .map(|s| s.to_uppercase());
    cc.map(|cc| (cc, cont.unwrap_or_default()))
}
