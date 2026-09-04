// libs/hbb_common/src/obfs.rs
// 自定义外层帧混淆与连接级握手（方案 E / P1）。
//
// 目标：让线缆字节从第一字节起就不再呈现官方 RustDesk 的变长长度头指纹，
// 客户端与服务端使用同一套算法与共享密钥 `protocol-key`，不兼容官方/旧版。
//
// 每条连接、每个方向的线缆结构：
//     [ SALT (16B, 明文随机) ] [ obfs( MAGIC(4B) | VERSION(1B) | <官方分帧...> ) ]
//   * SALT 为随机字节、无固定常量，故明文部分不引入可指纹的静态前缀；
//   * MAGIC/VERSION 位于混淆流内部（不出现在明文线缆），既做连接级握手校验，
//     又不新增明文指纹；
//   * keystream = 由 (protocol-key || salt) 派生种子后的 SHA256 计数器模式，
//     逐 32 字节一块、按绝对字节位置推进，覆盖 MAGIC|VERSION 与其后全部帧字节，
//     因此不受 TCP 任意分片影响（只要按字节顺序处理即可对齐）。
//   * 两个方向的 SALT 相互独立随机，故 keystream 不同，避免双向 XOR 抵消。
//
// 连接级校验（尽早失败）：
//   * 错误 key → 派生 keystream 不同 → 反混淆出的 MAGIC 不等于常量 → 立即断连；
//   * 错误 version → MAGIC 正确但 VERSION 不等于本端期望 → 立即断连（可区分错误）；
//   * `protocol-key` 为空 = 关闭混淆（等价官方行为，仅用于回归/基线）；
//     生产部署必须两端填入相同的非空 key。
//
// 该模块在客户端与服务端两份 hbb_common 中保持完全一致。
// 协议参数来源不同：
//   * 服务端在启动读取 ports.conf 后调用 `init_protocol`；
//   * 客户端通过 `set_provider` 注册一个从 config.conf 读取的回调（见 global_config）。

use sha2::{Digest, Sha256};
use std::io;
use std::sync::RwLock;

/// 每方向随机盐长度（字节）。
pub const SALT_LEN: usize = 16;

/// keystream 块大小（SHA256 输出）。
const BLOCK_LEN: usize = 32;

/// 连接级握手常量（位于混淆流内部，不出现在明文线缆）。
pub const MAGIC: [u8; 4] = *b"WdP\x01";

/// 握手头长度：MAGIC(4) + VERSION(1)。
pub const HEADER_LEN: usize = MAGIC.len() + 1;

/// 派生域分隔常量，避免与其它用途的哈希输入碰撞。
const DERIVE_DOMAIN: &[u8] = b"windaDesk-obfs-v1";

/// 协议参数：共享密钥与版本号。
#[derive(Clone, Debug)]
pub struct Protocol {
    pub key: Vec<u8>,
    pub version: u8,
}

// 已确定的协议参数（服务端 init_protocol / 客户端 provider 首次命中后缓存）。
static PROTOCOL: RwLock<Option<Protocol>> = RwLock::new(None);
// 客户端注册的配置回调：返回 (key, version)；无法确定配置目录时返回 None（不缓存，下次重试）。
static PROVIDER: RwLock<Option<fn() -> Option<(Vec<u8>, u8)>>> = RwLock::new(None);

/// 显式设置协议参数（服务端启动时调用）。
pub fn init_protocol(key: Vec<u8>, version: u8) {
    *PROTOCOL.write().unwrap() = Some(Protocol { key, version });
}

/// 注册配置回调（客户端调用）。仅首个回调生效。
pub fn set_provider(f: fn() -> Option<(Vec<u8>, u8)>) {
    let mut w = PROVIDER.write().unwrap();
    if w.is_none() {
        *w = Some(f);
    }
}

/// 返回当前启用的协议参数；key 为空或未配置时返回 None（即关闭混淆）。
pub fn protocol() -> Option<Protocol> {
    if let Some(p) = PROTOCOL.read().unwrap().clone() {
        return non_empty(p);
    }
    let f = *PROVIDER.read().unwrap();
    if let Some(f) = f {
        if let Some((key, version)) = f() {
            let p = Protocol { key, version };
            *PROTOCOL.write().unwrap() = Some(p.clone());
            return non_empty(p);
        }
    }
    None
}

fn non_empty(p: Protocol) -> Option<Protocol> {
    if p.key.is_empty() {
        None
    } else {
        Some(p)
    }
}

/// 生成一个随机盐。
pub fn gen_salt() -> [u8; SALT_LEN] {
    rand::random()
}

/// 由 (key, salt) 派生 32 字节种子。version 不参与派生：它在握手头中显式传输与校验，
/// 以便把「错误 key」与「错误 version」区分为不同的早失败原因。
pub fn derive_seed(key: &[u8], salt: &[u8]) -> [u8; BLOCK_LEN] {
    let mut h = Sha256::new();
    h.update(DERIVE_DOMAIN);
    h.update((key.len() as u64).to_le_bytes());
    h.update(key);
    h.update(salt);
    h.finalize().into()
}

/// 构造混淆前的握手头明文：MAGIC | VERSION。
pub fn header_plain(version: u8) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..MAGIC.len()].copy_from_slice(&MAGIC);
    h[MAGIC.len()] = version;
    h
}

/// 校验反混淆后的握手头。`expect_version` 为本端配置的版本。
pub fn verify_header(header: &[u8], expect_version: u8) -> io::Result<()> {
    if header.len() < HEADER_LEN || header[..MAGIC.len()] != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "obfs: bad magic (protocol-key mismatch or non-custom peer)",
        ));
    }
    if header[MAGIC.len()] != expect_version {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "obfs: protocol version mismatch",
        ));
    }
    Ok(())
}

/// 单方向的流式混淆器：SHA256 计数器模式 keystream。
#[derive(Clone, Copy, Debug)]
pub struct Obfuscator {
    seed: [u8; BLOCK_LEN],
    pos: u64,
    block: [u8; BLOCK_LEN],
    block_idx: u64,
    have_block: bool,
}

impl Obfuscator {
    pub fn new(seed: [u8; BLOCK_LEN]) -> Self {
        Self {
            seed,
            pos: 0,
            block: [0u8; BLOCK_LEN],
            block_idx: 0,
            have_block: false,
        }
    }

    fn block_for(seed: &[u8; BLOCK_LEN], idx: u64) -> [u8; BLOCK_LEN] {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(idx.to_le_bytes());
        h.finalize().into()
    }

    /// 就地对 `buf` 做可逆 XOR 变换，并按处理字节数推进游标。
    pub fn apply(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            let idx = self.pos / BLOCK_LEN as u64;
            if !self.have_block || idx != self.block_idx {
                self.block = Self::block_for(&self.seed, idx);
                self.block_idx = idx;
                self.have_block = true;
            }
            *b ^= self.block[(self.pos % BLOCK_LEN as u64) as usize];
            self.pos += 1;
        }
    }
}

/// WebSocket 方向混淆（按 Binary 消息边界工作，keystream 跨消息连续）。
/// 发送侧：首个消息前额外发送一个明文 SALT 消息，并在首个数据消息前置混淆的
/// MAGIC|VERSION 握手头；接收侧对称处理。
#[derive(Default)]
pub struct WsObfsOut {
    obfs: Option<Obfuscator>,
    salt_sent: bool,
    proto: Option<Protocol>,
}

impl WsObfsOut {
    pub fn new() -> Self {
        Self::from_protocol(protocol())
    }

    pub fn from_protocol(proto: Option<Protocol>) -> Self {
        Self {
            obfs: None,
            salt_sent: false,
            proto,
        }
    }

    pub fn enabled(&self) -> bool {
        self.proto.is_some()
    }

    /// 返回应实际发送到线缆的 Binary 负载列表（首次含前置 SALT 消息）。
    pub fn wrap_send(&mut self, payload: Vec<u8>) -> Vec<Vec<u8>> {
        let Some(p) = self.proto.clone() else {
            return vec![payload];
        };
        let mut out = Vec::with_capacity(2);
        let mut data = if !self.salt_sent {
            let salt = gen_salt();
            self.obfs = Some(Obfuscator::new(derive_seed(&p.key, &salt)));
            out.push(salt.to_vec());
            self.salt_sent = true;
            // 首个数据消息前置握手头。
            let mut d = header_plain(p.version).to_vec();
            d.extend_from_slice(&payload);
            d
        } else {
            payload
        };
        if let Some(o) = self.obfs.as_mut() {
            o.apply(&mut data);
        }
        out.push(data);
        out
    }
}

#[derive(Default)]
pub struct WsObfsIn {
    obfs: Option<Obfuscator>,
    salt_recv: bool,
    header_ok: bool,
    proto: Option<Protocol>,
}

impl WsObfsIn {
    pub fn new() -> Self {
        Self::from_protocol(protocol())
    }

    pub fn from_protocol(proto: Option<Protocol>) -> Self {
        Self {
            obfs: None,
            salt_recv: false,
            header_ok: false,
            proto,
        }
    }

    pub fn enabled(&self) -> bool {
        self.proto.is_some()
    }

    /// 处理一条收到的 Binary 负载。返回 Ok(None) 表示该消息是对端 SALT（已消费）；
    /// 返回 Ok(Some(pt)) 表示还原后的明文负载。key/version 不匹配时返回 Err。
    pub fn unwrap_recv(&mut self, payload: Vec<u8>) -> io::Result<Option<Vec<u8>>> {
        let Some(p) = self.proto.clone() else {
            return Ok(Some(payload));
        };
        if !self.salt_recv {
            if payload.len() != SALT_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "obfs: invalid salt length from peer",
                ));
            }
            self.obfs = Some(Obfuscator::new(derive_seed(&p.key, &payload)));
            self.salt_recv = true;
            return Ok(None);
        }
        let mut data = payload;
        if let Some(o) = self.obfs.as_mut() {
            o.apply(&mut data);
        }
        if !self.header_ok {
            if data.len() < HEADER_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "obfs: handshake header too short",
                ));
            }
            verify_header(&data[..HEADER_LEN], p.version)?;
            self.header_ok = true;
            data.drain(..HEADER_LEN);
        }
        Ok(Some(data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_obfuscator_roundtrip_fragmented() {
        // 相同 seed 的两个混淆器：一个整块处理，一个分片处理，结果一致（keystream 与分片无关）。
        let seed = derive_seed(b"secret-key", &[7u8; SALT_LEN]);
        let plain: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();

        let mut enc = Obfuscator::new(seed);
        let mut whole = plain.clone();
        enc.apply(&mut whole);
        assert_ne!(whole, plain, "混淆后应与明文不同");

        // 分片解密
        let mut dec = Obfuscator::new(seed);
        let mut frag = whole.clone();
        let mut off = 0;
        for step in [1usize, 5, 32, 33, 100, 200] {
            let end = (off + step).min(frag.len());
            dec.apply(&mut frag[off..end]);
            off = end;
        }
        dec.apply(&mut frag[off..]);
        assert_eq!(frag, plain, "分片还原应等于原文");
    }

    #[test]
    fn test_wrong_key_fails_to_recover() {
        let seed_a = derive_seed(b"key-A", &[1u8; SALT_LEN]);
        let seed_b = derive_seed(b"key-B", &[1u8; SALT_LEN]);
        let plain = b"hello rendezvous".to_vec();
        let mut enc = Obfuscator::new(seed_a);
        let mut c = plain.clone();
        enc.apply(&mut c);
        let mut dec = Obfuscator::new(seed_b);
        dec.apply(&mut c);
        assert_ne!(c, plain, "错误 key 无法还原");
    }

    #[test]
    fn test_header_verify() {
        // 正确 MAGIC + 版本通过；错误 MAGIC 与错误版本各自报错。
        let mut h = header_plain(3);
        assert!(verify_header(&h, 3).is_ok());
        assert!(verify_header(&h, 4).is_err(), "版本不一致应报错");
        h[0] ^= 0xFF;
        assert!(verify_header(&h, 3).is_err(), "MAGIC 破坏应报错");
    }

    #[test]
    fn test_ws_obfs_roundtrip() {
        // 用显式 protocol 构造，避免改动全局状态干扰并行的 codec 测试。
        let proto = Some(Protocol {
            key: b"ws-shared-key".to_vec(),
            version: 1,
        });
        let mut out = WsObfsOut::from_protocol(proto.clone());
        let mut inp = WsObfsIn::from_protocol(proto);
        assert!(out.enabled() && inp.enabled());
        let msgs = out.wrap_send(b"first-message".to_vec());
        // 首次发送应为 [salt, obfs(header||payload)]
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].len(), SALT_LEN);
        assert_eq!(inp.unwrap_recv(msgs[0].clone()).unwrap(), None);
        assert_eq!(
            inp.unwrap_recv(msgs[1].clone()).unwrap(),
            Some(b"first-message".to_vec())
        );
        // 后续消息不再有 salt / header
        let msgs2 = out.wrap_send(b"second".to_vec());
        assert_eq!(msgs2.len(), 1);
        assert_eq!(
            inp.unwrap_recv(msgs2[0].clone()).unwrap(),
            Some(b"second".to_vec())
        );
    }

    #[test]
    fn test_ws_obfs_wrong_version() {
        let out_proto = Some(Protocol {
            key: b"same-key".to_vec(),
            version: 1,
        });
        let in_proto = Some(Protocol {
            key: b"same-key".to_vec(),
            version: 2,
        });
        let mut out = WsObfsOut::from_protocol(out_proto);
        let mut inp = WsObfsIn::from_protocol(in_proto);
        let msgs = out.wrap_send(b"x".to_vec());
        assert_eq!(inp.unwrap_recv(msgs[0].clone()).unwrap(), None);
        assert!(
            inp.unwrap_recv(msgs[1].clone()).is_err(),
            "版本不一致应在握手头处报错"
        );
    }
}
