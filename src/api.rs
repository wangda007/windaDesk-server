use crate::peer::PeerMap;
use axum::{
    extract::{Extension, Path},
    routing::{get, post},
    Json, Router,
};
use hbb_common::{log, tokio};
use serde_derive::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;

// A peer is considered online if it registered within this window (ms),
// matching the REG_TIMEOUT used by the rendezvous server.
const ONLINE_TIMEOUT_MS: u128 = 30_000;

pub const DEFAULT_API_PORT: u16 = 21114;

pub fn api_port() -> u16 {
    std::env::var("API_PORT")
        .ok()
        .and_then(|x| x.trim().parse::<u16>().ok())
        .unwrap_or(DEFAULT_API_PORT)
}

pub async fn start(pm: PeerMap, port: u16) {
    let app = Router::new()
        .route("/", get(root))
        .route("/api/devices", get(devices))
        .route("/api/peers", get(devices))
        .route("/api/note", post(set_note))
        .route("/api/devices/:id/note", post(set_note_path))
        .route("/api/devices/delete", post(delete_devices))
        .route("/api/devices/restore", post(restore_devices))
        .layer(Extension(pm));
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    log::info!("HTTP API listening on http://{}/api/devices", addr);
    if let Err(err) = axum::Server::bind(&addr)
        .serve(app.into_make_service())
        .await
    {
        log::error!("HTTP API server exited: {}", err);
    }
}

pub fn spawn(pm: PeerMap) {
    let port = api_port();
    tokio::spawn(async move {
        start(pm, port).await;
    });
}

async fn root() -> Json<Value> {
    Json(json!({
        "success": true,
        "endpoints": ["/api/devices", "/api/note", "/api/devices/:id/note", "/api/devices/delete", "/api/devices/restore"]
    }))
}

const MAX_BATCH_IDS: usize = 200;

#[derive(Deserialize)]
struct IdsPayload {
    ids: Vec<String>,
}

// POST /api/devices/delete  body: {"ids": ["123456789", ...]}
// Soft delete: sets peer.deleted_at, device disappears from /api/devices
// but its keys are kept, so it can be restored via /api/devices/restore.
async fn delete_devices(
    Extension(pm): Extension<PeerMap>,
    Json(p): Json<IdsPayload>,
) -> Json<Value> {
    batch_soft_delete(&pm, &p.ids, false).await
}

// POST /api/devices/restore  body: {"ids": ["123456789", ...]}
async fn restore_devices(
    Extension(pm): Extension<PeerMap>,
    Json(p): Json<IdsPayload>,
) -> Json<Value> {
    batch_soft_delete(&pm, &p.ids, true).await
}

async fn batch_soft_delete(pm: &PeerMap, ids: &[String], restore: bool) -> Json<Value> {
    if ids.is_empty() {
        return Json(json!({"success": false, "code": 400, "msg": "ids不能为空"}));
    }
    if ids.len() > MAX_BATCH_IDS {
        return Json(json!({
            "success": false,
            "code": 400,
            "msg": format!("单次最多{}个设备", MAX_BATCH_IDS)
        }));
    }
    let mut results = Vec::with_capacity(ids.len());
    let mut done = 0usize;
    for id in ids {
        let id = id.trim();
        if id.is_empty() {
            results.push(json!({"id": id, "ok": false, "reason": "empty_id"}));
            continue;
        }
        let res = if restore {
            pm.db.restore_peer(id).await
        } else {
            pm.db.soft_delete_peer(id).await
        };
        match res {
            Ok(n) if n > 0 => {
                done += 1;
                if !restore {
                    // also drop from the in-memory cache so the device
                    // immediately shows offline and cannot be looked up
                    pm.remove_from_memory(id).await;
                }
                log::info!(
                    "device {} {} via HTTP API",
                    id,
                    if restore { "restored" } else { "soft-deleted" }
                );
                results.push(json!({"id": id, "ok": true, "reason": null}));
            }
            Ok(_) => {
                results.push(json!({"id": id, "ok": false, "reason": "not_found"}));
            }
            Err(err) => {
                log::error!("soft delete/restore {} failed: {}", id, err);
                results.push(json!({"id": id, "ok": false, "reason": err.to_string()}));
            }
        }
    }
    let mut out = json!({
        "success": true,
        "code": 200,
        "msg": "请求成功",
        "total": ids.len(),
        "results": results,
    });
    let key = if restore { "restored" } else { "deleted" };
    out[key] = json!(done);
    Json(out)
}

#[derive(Deserialize)]
struct NotePayload {
    id: String,
    note: String,
}

#[derive(Deserialize)]
struct NoteBody {
    note: String,
}

async fn update_note(pm: &PeerMap, id: &str, note: &str) -> Json<Value> {
    match pm.db.set_note(id, note).await {
        Ok(n) if n > 0 => Json(json!({"success": true, "id": id, "note": note})),
        Ok(_) => Json(json!({"success": false, "error": "device not found"})),
        Err(err) => {
            log::error!("set_note failed: {}", err);
            Json(json!({"success": false, "error": err.to_string()}))
        }
    }
}

// POST /api/note  body: {"id": "123456789", "note": "..."}
async fn set_note(Extension(pm): Extension<PeerMap>, Json(p): Json<NotePayload>) -> Json<Value> {
    update_note(&pm, &p.id, &p.note).await
}

// POST /api/devices/:id/note  body: {"note": "..."}
async fn set_note_path(
    Extension(pm): Extension<PeerMap>,
    Path(id): Path<String>,
    Json(body): Json<NoteBody>,
) -> Json<Value> {
    update_note(&pm, &id, &body.note).await
}

// Returns every device (peer) known to this hbbs, with online status.
async fn devices(Extension(pm): Extension<PeerMap>) -> Json<Value> {
    let online = pm.get_online_peers(ONLINE_TIMEOUT_MS).await;
    let peers = match pm.db.get_all_peers().await {
        Ok(peers) => peers,
        Err(err) => {
            log::error!("get_all_peers failed: {}", err);
            return Json(json!({"success": false, "error": err.to_string()}));
        }
    };
    let devices: Vec<Value> = peers
        .into_iter()
        .map(|p| {
            let ip = serde_json::from_str::<Value>(&p.info)
                .ok()
                .and_then(|v| v.get("ip").and_then(|x| x.as_str()).map(|s| s.to_string()))
                .unwrap_or_default();
            json!({
                "id": p.id,
                "ip": ip,
                "online": online.contains(&p.id),
                "note": p.note,
                "status": p.status,
                "created_at": p.created_at,
            })
        })
        .collect();
    Json(json!({
        "success": true,
        "total": devices.len(),
        "online": online.len(),
        "devices": devices,
    }))
}
