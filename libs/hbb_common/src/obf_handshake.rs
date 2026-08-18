//! W1-0b: 混淆握手外壳（obfuscated handshake shell）。
//!
//! 目标：彻底告别 RustDesk 原生固定明文魔数 / 握手头包指纹。首包前置一个
//! 24 字节混淆外壳，外壳本身不含任何固定明文特征，加密头与后续负载全部经由
//! `KDF(psk, nonce)` 派生的密钥流异或。
//!
//! 首包布局：
//! ```text
//! [ 0.. 8)  nonce        8B 随机数
//! [ 8..16)  obfs_mac     HMAC-SHA256(psk, nonce ‖ proto_ver ‖ msg_type) 取前 8B
//! [16..24)  加密头        XOR(keystream, proto_version(2B) ‖ msg_type(2B) ‖ reserved(4B))
//! [24..  )  加密负载      XOR(keystream, payload)
//! ```
//!
//! 规则（见方案 §1.6.7）：
//! - obfs_mac 校验失败：直接丢弃、不回包（不可探测）；
//! - proto_ver 不匹配：回 `UpgradeRequired` 后断开（硬拒绝，不兼容老客户端）；
//! - 防重放：服务端缓存最近 `REPLAY_WINDOW_SECS` 内的 nonce，重复 nonce 丢弃。
//!
//! 本模块不引入新依赖：HMAC-SHA256 与 KDF 密钥流均基于已有的 `sha2`。

use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// 混淆外壳固定前缀长度：nonce(8) + mac(8) + 加密头(8)。
pub const OBF_HEADER_LEN: usize = NONCE_LEN + MAC_LEN + CLEAR_HEADER_LEN;
/// nonce 长度。
pub const NONCE_LEN: usize = 8;
/// obfs_mac 截断长度。
pub const MAC_LEN: usize = 8;
/// 加密头明文长度：proto_version(2) + msg_type(2) + reserved(4)。
pub const CLEAR_HEADER_LEN: usize = 8;
/// 当前握手协议版本号。不匹配即硬拒绝。
pub const PROTO_VERSION: u16 = 1;
/// 防重放时间窗（秒）。
pub const REPLAY_WINDOW_SECS: u64 = 120;
/// 防重放缓存容量上限（LRU）。
pub const REPLAY_CACHE_CAP: usize = 100_000;

/// 握手消息类型。三步握手：Hello → Welcome → Start。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum MsgType {
    /// client → host：首包。
    Hello = 1,
    /// host → client：会话配置 / 色彩 / FEC / UDP 数据面端口。
    Welcome = 2,
    /// client → host：客户端 UDP 端口 + 首轮时钟同步时间戳。
    Start = 3,
    /// host → client：版本不匹配，要求升级客户端。
    UpgradeRequired = 4,
}

impl MsgType {
    #[inline]
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(MsgType::Hello),
            2 => Some(MsgType::Welcome),
            3 => Some(MsgType::Start),
            4 => Some(MsgType::UpgradeRequired),
            _ => None,
        }
    }
}

/// 打开外壳失败的原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// 数据长度不足以容纳外壳。静默丢弃。
    TooShort,
    /// obfs_mac 校验失败。静默丢弃，不回包（不可探测）。
    BadMac,
    /// nonce 命中防重放缓存。静默丢弃。
    Replay,
    /// 协议版本不匹配。应回 `UpgradeRequired` 后断开。
    VersionMismatch { got: u16 },
    /// 未知消息类型。静默丢弃。
    BadMsgType { got: u16 },
}

/// 成功打开外壳后的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub nonce: [u8; NONCE_LEN],
    pub proto_version: u16,
    pub msg_type: MsgType,
    pub payload: Vec<u8>,
}

/// HMAC-SHA256（基于 `sha2`，避免引入 `hmac` 依赖）。
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_out = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_out);
    let out = outer.finalize();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

/// obfs_mac = HMAC-SHA256(psk, nonce ‖ proto_ver ‖ msg_type) 取前 8B。
fn obfs_mac(psk: &[u8], nonce: &[u8], proto_version: u16, msg_type: u16) -> [u8; MAC_LEN] {
    let mut msg = Vec::with_capacity(NONCE_LEN + 4);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&proto_version.to_be_bytes());
    msg.extend_from_slice(&msg_type.to_be_bytes());
    let full = hmac_sha256(psk, &msg);
    let mut mac = [0u8; MAC_LEN];
    mac.copy_from_slice(&full[..MAC_LEN]);
    mac
}

/// KDF 派生密钥流：block_i = SHA256(psk ‖ nonce ‖ counter_be32)，counter 自增拼接。
fn keystream(psk: &[u8], nonce: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 32);
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(psk);
        h.update(nonce);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter = counter.wrapping_add(1);
    }
    out.truncate(out_len);
    out
}

/// 用当前协议版本封装一个握手消息，返回可直接发送的字节流。
pub fn seal(psk: &[u8], msg_type: MsgType, payload: &[u8]) -> Vec<u8> {
    seal_with_nonce(psk, PROTO_VERSION, msg_type, payload, rand_nonce())
}

/// 生成随机 nonce。
pub fn rand_nonce() -> [u8; NONCE_LEN] {
    use rand::RngCore;
    let mut n = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut n);
    n
}

/// 显式指定 proto_version / nonce 的封装（供测试与特殊场景使用）。
pub fn seal_with_nonce(
    psk: &[u8],
    proto_version: u16,
    msg_type: MsgType,
    payload: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Vec<u8> {
    let mt = msg_type as u16;
    let mac = obfs_mac(psk, &nonce, proto_version, mt);

    // 明文加密头：proto_version(2) ‖ msg_type(2) ‖ reserved(4)。
    let mut clear = [0u8; CLEAR_HEADER_LEN];
    clear[0..2].copy_from_slice(&proto_version.to_be_bytes());
    clear[2..4].copy_from_slice(&mt.to_be_bytes());
    // reserved 保持 0。

    // 密钥流覆盖：加密头(8) + 负载。
    let ks = keystream(psk, &nonce, CLEAR_HEADER_LEN + payload.len());

    let mut out = Vec::with_capacity(OBF_HEADER_LEN + payload.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&mac);
    for i in 0..CLEAR_HEADER_LEN {
        out.push(clear[i] ^ ks[i]);
    }
    for (i, b) in payload.iter().enumerate() {
        out.push(b ^ ks[CLEAR_HEADER_LEN + i]);
    }
    out
}

/// 打开混淆外壳。`replay` 为 `Some` 时执行防重放检查（一般仅服务端传入）。
pub fn open(
    psk: &[u8],
    buf: &[u8],
    replay: Option<&mut NonceCache>,
) -> Result<Opened, HandshakeError> {
    if buf.len() < OBF_HEADER_LEN {
        return Err(HandshakeError::TooShort);
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&buf[0..NONCE_LEN]);
    let mut mac = [0u8; MAC_LEN];
    mac.copy_from_slice(&buf[NONCE_LEN..NONCE_LEN + MAC_LEN]);

    // 先解密加密头，拿到 proto_version / msg_type，才能重算并校验 MAC。
    let payload_len = buf.len() - OBF_HEADER_LEN;
    let ks = keystream(psk, &nonce, CLEAR_HEADER_LEN + payload_len);
    let enc_header = &buf[NONCE_LEN + MAC_LEN..OBF_HEADER_LEN];
    let mut clear = [0u8; CLEAR_HEADER_LEN];
    for i in 0..CLEAR_HEADER_LEN {
        clear[i] = enc_header[i] ^ ks[i];
    }
    let proto_version = u16::from_be_bytes([clear[0], clear[1]]);
    let msg_type_raw = u16::from_be_bytes([clear[2], clear[3]]);

    // MAC 校验（常量时间比较）。失败静默丢弃。
    let expected = obfs_mac(psk, &nonce, proto_version, msg_type_raw);
    if !ct_eq(&expected, &mac) {
        return Err(HandshakeError::BadMac);
    }

    // 版本闸门：不匹配硬拒绝。
    if proto_version != PROTO_VERSION {
        return Err(HandshakeError::VersionMismatch { got: proto_version });
    }

    let msg_type =
        MsgType::from_u16(msg_type_raw).ok_or(HandshakeError::BadMsgType { got: msg_type_raw })?;

    // 防重放：MAC 通过后再登记，避免被无效包污染缓存。
    if let Some(cache) = replay {
        if !cache.remember(&nonce) {
            return Err(HandshakeError::Replay);
        }
    }

    let mut payload = Vec::with_capacity(payload_len);
    for i in 0..payload_len {
        payload.push(buf[OBF_HEADER_LEN + i] ^ ks[CLEAR_HEADER_LEN + i]);
    }

    Ok(Opened {
        nonce,
        proto_version,
        msg_type,
        payload,
    })
}

/// 常量时间比较，避免 MAC 校验的时序侧信道。
#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 防重放缓存：时间窗 + LRU 容量上限。
pub struct NonceCache {
    window: Duration,
    cap: usize,
    seen: HashMap<[u8; NONCE_LEN], Instant>,
    order: VecDeque<[u8; NONCE_LEN]>,
}

impl NonceCache {
    pub fn new(window_secs: u64, cap: usize) -> Self {
        Self {
            window: Duration::from_secs(window_secs),
            cap: cap.max(1),
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// 登记一个 nonce。返回 `true` 表示是新 nonce（放行），`false` 表示重放。
    pub fn remember(&mut self, nonce: &[u8; NONCE_LEN]) -> bool {
        self.remember_at(nonce, Instant::now())
    }

    fn remember_at(&mut self, nonce: &[u8; NONCE_LEN], now: Instant) -> bool {
        self.prune(now);
        if let Some(t) = self.seen.get(nonce) {
            if now.duration_since(*t) < self.window {
                return false;
            }
        }
        self.seen.insert(*nonce, now);
        self.order.push_back(*nonce);
        // LRU 容量上限。
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    fn prune(&mut self, now: Instant) {
        while let Some(front) = self.order.front().copied() {
            match self.seen.get(&front) {
                Some(t) if now.duration_since(*t) >= self.window => {
                    self.order.pop_front();
                    self.seen.remove(&front);
                }
                _ => break,
            }
        }
    }
}

impl Default for NonceCache {
    fn default() -> Self {
        Self::new(REPLAY_WINDOW_SECS, REPLAY_CACHE_CAP)
    }
}

// ===================== W1-0b 接线层：接入既有 TCP 握手入口 =====================
//
// 设计要点：
// - 复用既有 TCP 连接与既有 `BytesCodec` 帧边界，混淆外壳作为**首帧**独立发送，
//   不与后续 protobuf `RendezvousMessage` 帧混在一起，因此不会破坏既有解析；
// - PSK 由部署双方已经共享的服务器密钥派生，无需新增配置项；
// - 服务端对首帧做防重放（`NonceCache`）与版本闸门；
// - 未启用（无 key）或对端为旧端时自动退回明文首帧，保证灰度期可互通。

/// PSK 域分隔标签，避免与服务器密钥的其他用途复用同一份密钥材料。
const PSK_LABEL: &[u8] = b"windadesk-obf-handshake-v1";

/// 由部署共享的服务器密钥派生握手 PSK。
///
/// 返回 `None` 表示该部署未配置 key（或显式关闭鉴权），此时不启用混淆握手——
/// 没有共享秘密可用，强行启用只会让双方都连不上。
pub fn derive_psk(key: &str) -> Option<Vec<u8>> {
    let key = key.trim();
    if key.is_empty() || key == "-" || key == "_" {
        return None;
    }
    let mut h = Sha256::new();
    h.update(PSK_LABEL);
    h.update(key.as_bytes());
    Some(h.finalize().to_vec())
}

/// 问候负载长度。定长 + 全随机内容：既不泄露明文特征，也不让长度本身成为指纹。
pub const GREETING_PAYLOAD_LEN: usize = 16;

/// 生成问候负载（全随机填充）。会话参数协商仍走既有 protobuf 消息，
/// 这里只需保证外壳长度固定且内容不可预测。
pub fn greeting_payload() -> Vec<u8> {
    let mut p = Vec::with_capacity(GREETING_PAYLOAD_LEN);
    while p.len() < GREETING_PAYLOAD_LEN {
        p.extend_from_slice(&rand_nonce());
    }
    p.truncate(GREETING_PAYLOAD_LEN);
    p
}

/// 接线层开关：默认开启；部署灰度期可用 `WINDADESK_OBF=0` 临时关闭客户端外壳。
pub fn wire_enabled() -> bool {
    !matches!(
        std::env::var("WINDADESK_OBF").ok().as_deref(),
        Some("0") | Some("off") | Some("false")
    )
}

/// 服务端 strict 模式开关：`WINDADESK_OBF_STRICT=1` 时不再接受明文首帧。
/// 两端全部升级完成后应打开，彻底移除明文首帧这条可指纹路径。
pub fn strict_enabled() -> bool {
    matches!(
        std::env::var("WINDADESK_OBF_STRICT").ok().as_deref(),
        Some("1") | Some("on") | Some("true") | Some("Y") | Some("y")
    )
}

/// 等待对端握手回帧的超时（毫秒）。
pub const HANDSHAKE_TIMEOUT_MS: u64 = 6_000;

/// 服务端对首帧的判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerGreeting {
    /// 首帧是合法 `Hello`，应回 `Welcome` 后继续按既有协议处理后续帧。
    Hello(Opened),
    /// 版本不匹配：回 `UpgradeRequired` 后断开。
    Upgrade,
    /// 静默丢弃并断开，不回任何可探测信息（MAC 错 / 重放 / 非法类型）。
    Drop,
    /// 首帧不是混淆外壳：按旧端明文 protobuf 帧处理（灰度兼容）。
    Legacy,
}

/// 服务端判定首帧。
///
/// `strict` 为 `true` 时不再接受明文首帧——两端都升级完成后应打开，
/// 否则旧端首帧会被识别为 `Legacy` 而继续放行。
pub fn server_first_frame(
    psk: &[u8],
    buf: &[u8],
    replay: &mut NonceCache,
    strict: bool,
) -> ServerGreeting {
    match open(psk, buf, Some(replay)) {
        Ok(opened) => match opened.msg_type {
            MsgType::Hello => ServerGreeting::Hello(opened),
            // 客户端不应主动发这些类型，视为探测。
            _ => ServerGreeting::Drop,
        },
        Err(HandshakeError::VersionMismatch { .. }) => ServerGreeting::Upgrade,
        Err(HandshakeError::Replay) | Err(HandshakeError::BadMsgType { .. }) => {
            ServerGreeting::Drop
        }
        // MAC 校验失败/长度不足既可能是旧端明文首帧，也可能是探测流量：
        // 灰度期按旧端放行，strict 模式下静默丢弃。
        Err(HandshakeError::BadMac) | Err(HandshakeError::TooShort) => {
            if strict {
                ServerGreeting::Drop
            } else {
                ServerGreeting::Legacy
            }
        }
    }
}

/// 服务端回给客户端的 `Welcome` 外壳字节。
pub fn welcome_frame(psk: &[u8]) -> Vec<u8> {
    seal(psk, MsgType::Welcome, &greeting_payload())
}

/// 服务端回给客户端的 `UpgradeRequired` 外壳字节。
pub fn upgrade_required_frame(psk: &[u8]) -> Vec<u8> {
    seal(psk, MsgType::UpgradeRequired, &greeting_payload())
}

/// 客户端首帧 `Hello` 外壳字节。
pub fn hello_frame(psk: &[u8]) -> Vec<u8> {
    seal(psk, MsgType::Hello, &greeting_payload())
}

/// 客户端对服务端回帧的判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientGreeting {
    /// 服务端已接受混淆握手。
    Welcome,
    /// 服务端要求升级客户端。
    UpgradeRequired,
    /// 回帧不是混淆外壳：对端为旧服务端，退回明文路径。
    Legacy,
}

/// 客户端判定服务端回帧。客户端不做防重放（单次连接内没有重放面）。
pub fn client_reply_frame(psk: &[u8], buf: &[u8]) -> ClientGreeting {
    match open(psk, buf, None) {
        Ok(opened) if opened.msg_type == MsgType::Welcome => ClientGreeting::Welcome,
        Ok(opened) if opened.msg_type == MsgType::UpgradeRequired => {
            ClientGreeting::UpgradeRequired
        }
        Err(HandshakeError::VersionMismatch { .. }) => ClientGreeting::UpgradeRequired,
        _ => ClientGreeting::Legacy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK: &[u8] = b"unit-test-preshared-key";

    #[test]
    fn roundtrip() {
        let payload = b"hello welcome start".to_vec();
        let sealed = seal(PSK, MsgType::Hello, &payload);
        assert_eq!(sealed.len(), OBF_HEADER_LEN + payload.len());
        let opened = open(PSK, &sealed, None).unwrap();
        assert_eq!(opened.msg_type, MsgType::Hello);
        assert_eq!(opened.proto_version, PROTO_VERSION);
        assert_eq!(opened.payload, payload);
    }

    #[test]
    fn no_fixed_plaintext_prefix() {
        // 相同消息两次封装，前缀不应相同（nonce 随机 + 全流异或）。
        let a = seal(PSK, MsgType::Hello, b"x");
        let b = seal(PSK, MsgType::Hello, b"x");
        assert_ne!(a, b);
    }

    #[test]
    fn bad_mac_dropped() {
        let mut sealed = seal(PSK, MsgType::Hello, b"data");
        sealed[NONCE_LEN] ^= 0xff; // 篡改 MAC
        assert_eq!(open(PSK, &sealed, None), Err(HandshakeError::BadMac));
    }

    #[test]
    fn wrong_psk_dropped() {
        let sealed = seal(PSK, MsgType::Hello, b"data");
        assert_eq!(
            open(b"another-key", &sealed, None),
            Err(HandshakeError::BadMac)
        );
    }

    #[test]
    fn version_gate() {
        let nonce = rand_nonce();
        let sealed = seal_with_nonce(PSK, 999, MsgType::Hello, b"data", nonce);
        assert_eq!(
            open(PSK, &sealed, None),
            Err(HandshakeError::VersionMismatch { got: 999 })
        );
    }

    #[test]
    fn too_short() {
        assert_eq!(open(PSK, &[0u8; 4], None), Err(HandshakeError::TooShort));
    }

    #[test]
    fn replay_rejected() {
        let mut cache = NonceCache::new(REPLAY_WINDOW_SECS, 1024);
        let sealed = seal(PSK, MsgType::Hello, b"data");
        assert!(open(PSK, &sealed, Some(&mut cache)).is_ok());
        assert_eq!(
            open(PSK, &sealed, Some(&mut cache)),
            Err(HandshakeError::Replay)
        );
    }

    #[test]
    fn psk_derivation() {
        assert!(derive_psk("").is_none());
        assert!(derive_psk(" ").is_none());
        assert!(derive_psk("-").is_none());
        assert!(derive_psk("_").is_none());
        let a = derive_psk("server-pub-key").unwrap();
        let b = derive_psk("server-pub-key").unwrap();
        let c = derive_psk("other-pub-key").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 32);
        // PSK 不得等于原始 key 字节，必须经过域分隔派生。
        assert_ne!(a, b"server-pub-key".to_vec());
    }

    #[test]
    fn greeting_payload_is_fixed_len_and_random() {
        let a = greeting_payload();
        let b = greeting_payload();
        assert_eq!(a.len(), GREETING_PAYLOAD_LEN);
        assert_eq!(b.len(), GREETING_PAYLOAD_LEN);
        assert_ne!(a, b);
    }

    #[test]
    fn server_accepts_hello_and_rejects_replay() {
        let psk = derive_psk("shared-key").unwrap();
        let mut cache = NonceCache::default();
        let hello = hello_frame(&psk);
        match server_first_frame(&psk, &hello, &mut cache, true) {
            ServerGreeting::Hello(o) => assert_eq!(o.msg_type, MsgType::Hello),
            other => panic!("expected Hello, got {:?}", other),
        }
        assert_eq!(
            server_first_frame(&psk, &hello, &mut cache, true),
            ServerGreeting::Drop
        );
    }

    #[test]
    fn server_treats_plain_protobuf_first_frame_as_legacy() {
        let psk = derive_psk("shared-key").unwrap();
        let mut cache = NonceCache::default();
        // 一段任意明文（模拟旧端的 protobuf 首帧）。
        let plain = vec![0x0au8; 64];
        assert_eq!(
            server_first_frame(&psk, &plain, &mut cache, false),
            ServerGreeting::Legacy
        );
        // strict 模式下同一帧被静默丢弃。
        assert_eq!(
            server_first_frame(&psk, &plain, &mut cache, true),
            ServerGreeting::Drop
        );
    }

    #[test]
    fn server_asks_upgrade_on_version_mismatch() {
        let psk = derive_psk("shared-key").unwrap();
        let mut cache = NonceCache::default();
        let old = seal_with_nonce(&psk, PROTO_VERSION + 1, MsgType::Hello, b"x", rand_nonce());
        assert_eq!(
            server_first_frame(&psk, &old, &mut cache, false),
            ServerGreeting::Upgrade
        );
    }

    #[test]
    fn wrong_psk_first_frame_is_dropped_in_strict_mode() {
        let psk = derive_psk("shared-key").unwrap();
        let other = derive_psk("wrong-key").unwrap();
        let mut cache = NonceCache::default();
        let hello = hello_frame(&other);
        assert_eq!(
            server_first_frame(&psk, &hello, &mut cache, true),
            ServerGreeting::Drop
        );
    }

    #[test]
    fn client_round_trip_against_server_helpers() {
        let psk = derive_psk("shared-key").unwrap();
        let mut cache = NonceCache::default();
        let hello = hello_frame(&psk);
        assert!(matches!(
            server_first_frame(&psk, &hello, &mut cache, true),
            ServerGreeting::Hello(_)
        ));
        assert_eq!(
            client_reply_frame(&psk, &welcome_frame(&psk)),
            ClientGreeting::Welcome
        );
        assert_eq!(
            client_reply_frame(&psk, &upgrade_required_frame(&psk)),
            ClientGreeting::UpgradeRequired
        );
        // 旧服务端的明文回帧 -> Legacy。
        assert_eq!(
            client_reply_frame(&psk, &vec![0x0au8; 32]),
            ClientGreeting::Legacy
        );
    }
}
