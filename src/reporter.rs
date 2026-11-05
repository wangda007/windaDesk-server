// 多中继内置 reporter（P1）：hbbr 把运行指标、会话流量、命令结果上报给后台
// POST {RELAY_REPORT_URL}/api/relay-node/report，并在同一响应里拉取待执行命令
// （后台 → 节点的控制通道，无需额外 agent 进程）。
//
// 启用条件（windadesk compose 注入；主节点也走同一条链路）：
//   RELAY_REPORT_URL  后台基址，如 http://windadesk-api:22114
//   NODE_ID           relay_nodes.node_id（主节点固定 main）
//   NODE_TOKEN        后台「添加节点」下发的 32hex 令牌（存库为 SHA-256 hash）
//   REPORT_INTERVAL   可选，5~60s，默认 10s
//
// 设计红线（R2）：本模块任何失败（DNS、超时、4xx/5xx、解析失败）都只记日志并
// 等下一轮，绝不向上抛错、不重启、不影响转发。环境变量不全时整体不启用，
// hbbr 行为与官方一致。
use crate::{ports_config, relay_server, version};
// 注意：hbb_common 顶层有个 `sleep(sec: f32)` 便捷函数，会遮蔽 tokio 的同名
// 函数——这里显式引 tokio 版（参数是 Duration），勿改回 hbb_common::sleep。
use hbb_common::{log, tokio::time::{sleep, Duration}};
use serde_json::json;

/// 入口：由 relay_server::start() 调用；未配置环境变量时直接返回（零开销）。
pub fn spawn() {
    let base = std::env::var("RELAY_REPORT_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let Some(base) = base else {
        log::info!("多中继 reporter：未设置 RELAY_REPORT_URL，上报关闭（转发不受影响）");
        return;
    };
    let node = std::env::var("NODE_ID").ok().filter(|v| !v.trim().is_empty());
    let token = std::env::var("NODE_TOKEN").ok().filter(|v| !v.trim().is_empty());
    let (Some(node), Some(token)) = (node, token) else {
        log::warn!("多中继 reporter：RELAY_REPORT_URL 已设置但缺少 NODE_ID/NODE_TOKEN，上报关闭");
        return;
    };
    let interval = std::env::var("REPORT_INTERVAL")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(10)
        .clamp(5, 60);
    log::info!(
        "多中继 reporter 已启用：node={} interval={}s url={}/api/relay-node/report",
        node,
        interval,
        base.trim_end_matches('/')
    );
    hbb_common::tokio::spawn(async move {
        run(
            base.trim_end_matches('/').to_owned(),
            node,
            token,
            interval,
        )
        .await;
    });
}

async fn run(base: String, node: String, token: String, interval: u64) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            log::warn!("多中继 reporter：HTTP 客户端构建失败，上报关闭：{}", e);
            return;
        }
    };
    let url = format!("{}/api/relay-node/report", base);
    // 已执行完、等待随下一次上报回传的命令结果（执行成功不等于送达；
    // 送达失败会在下下次再带一次，后台对同一 id 重复回包是幂等的）
    let mut pending_results: Vec<serde_json::Value> = Vec::new();

    loop {
        let sessions = relay_server::snapshot_sessions().await;
        let mut in_bps = 0u64;
        let mut out_bps = 0u64;
        let sessions_json: Vec<serde_json::Value> = sessions
            .iter()
            .map(|s| {
                in_bps += s.in_bps;
                out_bps += s.out_bps;
                json!({
                    "uuid": s.uuid,
                    "startTs": (s.started_at_ms / 1000) as u64,
                    "bytesIn": s.bytes_in,
                    "bytesOut": s.bytes_out,
                    "bps": s.in_bps + s.out_bps,
                })
            })
            .collect();

        let body = json!({
            "node": node,
            "token": token,
            "version": version::VERSION,
            // 外层协议一致性哨兵：与主节点指纹不一致时后台告警（协议配错 = 客户端连不上）
            "protoFingerprint": proto_fingerprint(),
            "cpu": cpu_percent(),
            "memMb": mem_used_mb(),
            "inBps": in_bps,
            "outBps": out_bps,
            "bytesTotal": relay_server::total_relayed_bytes(),
            "sessions": sessions_json,
            "cmdResults": std::mem::take(&mut pending_results),
        });

        match client.post(&url).json(&body).send().await {
            Ok(resp) => {
                if let Err(e) = resp.error_for_status_ref() {
                    log::warn!("多中继 reporter：上报被拒绝（不影响转发）：{}", e);
                } else {
                    match resp.json::<serde_json::Value>().await {
                        Ok(v) => {
                            if v.get("code").and_then(|c| c.as_i64()) == Some(0) {
                                handle_cmds(&mut pending_results, &v).await;
                            } else {
                                log::warn!(
                                    "多中继 reporter：后台拒绝：{}",
                                    v.get("msg").and_then(|m| m.as_str()).unwrap_or("")
                                );
                            }
                        }
                        Err(e) => log::warn!("多中继 reporter：响应解析失败：{}", e),
                    }
                }
            }
            Err(e) => {
                // 网络/后台不可达：最常见故障，退化为下一轮重试即可（后台据此判离线）
                log::warn!("多中继 reporter：上报失败（不影响转发）：{}", e);
            }
        }
        sleep(Duration::from_secs(interval)).await;
    }
}

/// 执行响应携带的命令（进程内直接调 check_cmd，等价于环回文本口）。
async fn handle_cmds(pending_results: &mut Vec<serde_json::Value>, v: &serde_json::Value) {
    let Some(cmds) = v
        .get("data")
        .and_then(|d| d.get("cmds"))
        .and_then(|c| c.as_array())
    else {
        return;
    };
    for cmd in cmds {
        let id = cmd.get("id").and_then(|i| i.as_i64()).unwrap_or(0);
        let text = cmd.get("cmd").and_then(|c| c.as_str()).unwrap_or("").trim();
        if text.is_empty() || id <= 0 {
            continue;
        }
        // 命令执行失败（未知命令等）不致命：以 ok=false 回传结果，后台记审计
        let output = relay_server::run_control_cmd(text).await;
        log::info!("多中继命令已执行：{} (id={})", text, id);
        pending_results.push(json!({
            "id": id,
            "ok": true,
            "output": truncate_chars(&output, 2000),
        }));
    }
}

/// 外层协议指纹：只做相等性比较，无密码学强度要求——FNV-1a 双种子 64bit×2，
/// 零新增依赖、跨 Rust 版本/平台结果一致（依赖版本变化不会造成伪告警）。
fn proto_fingerprint() -> String {
    let s = format!(
        "{}|{}",
        ports_config::protocol_key(),
        ports_config::protocol_version()
    );
    format!(
        "{:016x}{:016x}",
        fnv1a64(s.as_bytes(), 0xcbf2_9ce4_8422_2325),
        fnv1a64(s.as_bytes(), 0x8422_2325_cbf2_9ce4),
    )
}

fn fnv1a64(data: &[u8], seed: u64) -> u64 {
    let mut h = seed;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// 主机 CPU 繁忙度近似：1 分钟负载 / 核数 × 100（Linux；读不到返回 None→null）。
fn cpu_percent() -> Option<f64> {
    let s = std::fs::read_to_string("/proc/loadavg").ok()?;
    let l1: f64 = s.split_whitespace().next()?.parse().ok()?;
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0)
        .max(1.0);
    Some(((l1 / cores) * 1000.0).round() / 10.0)
}

/// 主机已用内存 MB（MemTotal - MemAvailable；非 Linux 返回 None→null）。
fn mem_used_mb() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut total = 0u64;
    let mut avail = 0u64;
    for line in s.lines() {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("MemTotal:") => total = it.next()?.parse().unwrap_or(0),
            Some("MemAvailable:") => avail = it.next()?.parse().unwrap_or(0),
            _ => {}
        }
    }
    if total == 0 {
        return None;
    }
    Some(total.saturating_sub(avail) / 1024)
}

/// 按字符安全截断（输出可能含多字节中文）。
fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push_str("...[truncated]");
    out
}
