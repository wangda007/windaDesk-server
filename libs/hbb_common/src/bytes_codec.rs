use crate::obfs::{self, Obfuscator, Protocol, HEADER_LEN, SALT_LEN};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::io;
use tokio_util::codec::{Decoder, Encoder};

// 单条 TCP 连接的外层帧混淆状态（方案 E / P1）。
// 编码/解码两个方向各自独立：发送方首帧前写出 16 字节明文 SALT，
// 紧接着写出混淆的握手头 MAGIC|VERSION，其后所有帧字节按 (protocol-key || salt)
// 派生的 keystream 连续流式 XOR；接收方读到对端 SALT、校验握手头后即可还原。
// 仅在 TCP 流式场景启用（UDP 不启用）。
#[derive(Debug, Clone)]
struct ObfsState {
    proto: Protocol,
    // 发送方向
    out: Option<Obfuscator>,
    out_salt_sent: bool,
    // 接收方向
    in_obfs: Option<Obfuscator>,
    in_salt: [u8; SALT_LEN],
    in_salt_len: usize,
    // 是否已校验对端握手头（MAGIC|VERSION）。
    in_header_ok: bool,
    // src 前部已还原的字节数；不变式：每次 decode 处理后等于 src.len()。
    deobfs_pos: usize,
}

impl ObfsState {
    fn new(proto: Protocol) -> Self {
        Self {
            proto,
            out: None,
            out_salt_sent: false,
            in_obfs: None,
            in_salt: [0u8; SALT_LEN],
            in_salt_len: 0,
            in_header_ok: false,
            deobfs_pos: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BytesCodec {
    state: DecodeState,
    raw: bool,
    max_packet_length: usize,
    // None = 官方明文分帧（UDP / 未配置 protocol-key）；Some = 启用外层混淆。
    obfs: Option<ObfsState>,
}

#[derive(Debug, Clone, Copy)]
enum DecodeState {
    Head,
    Data(usize),
}

impl Default for BytesCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl BytesCodec {
    pub fn new() -> Self {
        Self {
            state: DecodeState::Head,
            raw: false,
            max_packet_length: usize::MAX,
            obfs: None,
        }
    }

    /// 用于 TCP 流式连接：若已配置非空 `protocol-key` 则启用外层帧混淆，
    /// 否则等价于 `new()`（官方明文分帧）。UDP 请继续使用 `new()`。
    pub fn new_stream() -> Self {
        Self::with_protocol(obfs::protocol())
    }

    pub(crate) fn with_protocol(proto: Option<Protocol>) -> Self {
        Self {
            state: DecodeState::Head,
            raw: false,
            max_packet_length: usize::MAX,
            obfs: proto.map(ObfsState::new),
        }
    }

    pub fn set_raw(&mut self) {
        self.raw = true;
    }

    pub fn set_max_packet_length(&mut self, n: usize) {
        self.max_packet_length = n;
    }

    fn decode_head(&mut self, src: &mut BytesMut) -> io::Result<Option<usize>> {
        if src.is_empty() {
            return Ok(None);
        }
        let head_len = ((src[0] & 0x3) + 1) as usize;
        if src.len() < head_len {
            return Ok(None);
        }
        let mut n = src[0] as usize;
        if head_len > 1 {
            n |= (src[1] as usize) << 8;
        }
        if head_len > 2 {
            n |= (src[2] as usize) << 16;
        }
        if head_len > 3 {
            n |= (src[3] as usize) << 24;
        }
        n >>= 2;
        if n > self.max_packet_length {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Too big packet"));
        }
        src.advance(head_len);
        src.reserve(n);
        Ok(Some(n))
    }

    fn decode_data(&self, n: usize, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        if src.len() < n {
            return Ok(None);
        }
        Ok(Some(src.split_to(n)))
    }
}

impl BytesCodec {
    // 在官方分帧之前完成：消费对端 SALT，并把 src 中尚未还原的字节就地还原。
    // 长度头/超长检查因此发生在还原之后，避免混淆字节被误判为超大长度。
    fn deobfuscate(&mut self, src: &mut BytesMut) -> io::Result<bool> {
        let Some(o) = self.obfs.as_mut() else {
            return Ok(true);
        };
        if o.in_salt_len < SALT_LEN {
            let take = (SALT_LEN - o.in_salt_len).min(src.len());
            o.in_salt[o.in_salt_len..o.in_salt_len + take].copy_from_slice(&src[..take]);
            o.in_salt_len += take;
            src.advance(take);
            if o.in_salt_len < SALT_LEN {
                return Ok(false);
            }
            let seed = obfs::derive_seed(&o.proto.key, &o.in_salt);
            o.in_obfs = Some(Obfuscator::new(seed));
            o.deobfs_pos = 0;
        }
        if src.len() > o.deobfs_pos {
            if let Some(ob) = o.in_obfs.as_mut() {
                ob.apply(&mut src[o.deobfs_pos..]);
            }
            o.deobfs_pos = src.len();
        }
        // 校验混淆流最前面的握手头（MAGIC|VERSION），通过后从 src 前部消费掉。
        if !o.in_header_ok {
            if src.len() < HEADER_LEN {
                return Ok(false);
            }
            obfs::verify_header(&src[..HEADER_LEN], o.proto.version)?;
            src.advance(HEADER_LEN);
            o.deobfs_pos = src.len();
            o.in_header_ok = true;
        }
        Ok(true)
    }

    fn decode_inner(&mut self, src: &mut BytesMut) -> Result<Option<BytesMut>, io::Error> {
        if self.raw {
            if !src.is_empty() {
                let len = src.len();
                return Ok(Some(src.split_to(len)));
            } else {
                return Ok(None);
            }
        }
        let n = match self.state {
            DecodeState::Head => match self.decode_head(src)? {
                Some(n) => {
                    self.state = DecodeState::Data(n);
                    n
                }
                None => return Ok(None),
            },
            DecodeState::Data(n) => n,
        };

        match self.decode_data(n, src)? {
            Some(data) => {
                self.state = DecodeState::Head;
                Ok(Some(data))
            }
            None => Ok(None),
        }
    }
}

impl Decoder for BytesCodec {
    type Item = BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<BytesMut>, io::Error> {
        if !self.deobfuscate(src)? {
            return Ok(None);
        }
        let res = self.decode_inner(src);
        // 维持不变式：src 中现存字节均已还原。
        if let Some(o) = self.obfs.as_mut() {
            o.deobfs_pos = src.len();
        }
        res
    }
}

impl Encoder<Bytes> for BytesCodec {
    type Error = io::Error;

    fn encode(&mut self, data: Bytes, buf: &mut BytesMut) -> Result<(), io::Error> {
        // 首帧前写出本方向 SALT（明文）+ 混淆的握手头 MAGIC|VERSION，并初始化发送 keystream。
        if let Some(o) = self.obfs.as_mut() {
            if !o.out_salt_sent {
                let salt = obfs::gen_salt();
                let seed = obfs::derive_seed(&o.proto.key, &salt);
                let mut ob = Obfuscator::new(seed);
                buf.extend_from_slice(&salt);
                let hdr_start = buf.len();
                buf.extend_from_slice(&obfs::header_plain(o.proto.version));
                ob.apply(&mut buf[hdr_start..]);
                o.out = Some(ob);
                o.out_salt_sent = true;
            }
        }
        // 记录本帧在 buf 中的起点，稍后仅对新写入的帧字节做 XOR（不动已写出的 SALT）。
        let frame_start = buf.len();
        self.encode_frame(data, buf)?;
        if let Some(o) = self.obfs.as_mut() {
            if let Some(ob) = o.out.as_mut() {
                ob.apply(&mut buf[frame_start..]);
            }
        }
        Ok(())
    }
}

impl BytesCodec {
    fn encode_frame(&mut self, data: Bytes, buf: &mut BytesMut) -> Result<(), io::Error> {
        if self.raw {
            buf.reserve(data.len());
            buf.put(data);
            return Ok(());
        }
        if data.len() <= 0x3F {
            buf.put_u8((data.len() << 2) as u8);
        } else if data.len() <= 0x3FFF {
            buf.put_u16_le((data.len() << 2) as u16 | 0x1);
        } else if data.len() <= 0x3FFFFF {
            let h = (data.len() << 2) as u32 | 0x2;
            buf.put_u16_le((h & 0xFFFF) as u16);
            buf.put_u8((h >> 16) as u8);
        } else if data.len() <= 0x3FFFFFFF {
            buf.put_u32_le((data.len() << 2) as u32 | 0x3);
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Overflow"));
        }
        buf.extend(data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_codec1() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3F, 1);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        let buf_saved = buf.clone();
        assert_eq!(buf.len(), 0x3F + 1);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3F);
            assert_eq!(res[0], 1);
        } else {
            panic!();
        }
        let mut codec2 = BytesCodec::new();
        let mut buf2 = BytesMut::new();
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[0..1]);
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[1..]);
        if let Ok(Some(res)) = codec2.decode(&mut buf2) {
            assert_eq!(res.len(), 0x3F);
            assert_eq!(res[0], 1);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec2() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        assert!(codec.encode("".into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 1);
        bytes.resize(0x3F + 1, 2);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3F + 2 + 2);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0);
        } else {
            panic!();
        }
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3F + 1);
            assert_eq!(res[0], 2);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec3() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3F - 1, 3);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3F + 1 - 1);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3F - 1);
            assert_eq!(res[0], 3);
        } else {
            panic!();
        }
    }
    #[test]
    fn test_codec4() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3FFF, 4);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3FFF + 2);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3FFF);
            assert_eq!(res[0], 4);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec5() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3FFFFF, 5);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3FFFFF + 3);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3FFFFF);
            assert_eq!(res[0], 5);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec6() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3FFFFF + 1, 6);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        let buf_saved = buf.clone();
        assert_eq!(buf.len(), 0x3FFFFF + 4 + 1);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3FFFFF + 1);
            assert_eq!(res[0], 6);
        } else {
            panic!();
        }
        let mut codec2 = BytesCodec::new();
        let mut buf2 = BytesMut::new();
        buf2.extend(&buf_saved[0..1]);
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[1..6]);
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[6..]);
        if let Ok(Some(res)) = codec2.decode(&mut buf2) {
            assert_eq!(res.len(), 0x3FFFFF + 1);
            assert_eq!(res[0], 6);
        } else {
            panic!();
        }
    }

    fn test_proto() -> Option<Protocol> {
        Some(Protocol {
            key: b"unit-test-protocol-key".to_vec(),
            version: 1,
        })
    }

    // 启用混淆后：一端编码多帧（含首帧 SALT），线缆字节不应呈现官方长度头；
    // 另一端逐字节分片喂入仍能完整还原每一帧。
    #[test]
    fn test_obfs_codec_roundtrip_fragmented() {
        let mut enc = BytesCodec::with_protocol(test_proto());
        let mut wire = BytesMut::new();
        let frames: Vec<Vec<u8>> = vec![
            b"first-rendezvous-frame".to_vec(),
            vec![0u8; 300],
            b"third".to_vec(),
        ];
        for f in &frames {
            enc.encode(Bytes::from(f.clone()), &mut wire).unwrap();
        }
        // 首字节是随机 SALT 的第一字节，不再是官方长度头；这里仅确认前缀长度含 16B SALT。
        assert!(wire.len() > SALT_LEN);

        // 逐字节喂给解码端。
        let mut dec = BytesCodec::with_protocol(test_proto());
        let mut buf = BytesMut::new();
        let mut got: Vec<Vec<u8>> = Vec::new();
        for b in wire.iter() {
            buf.extend_from_slice(&[*b]);
            while let Some(frame) = dec.decode(&mut buf).unwrap() {
                got.push(frame.to_vec());
            }
        }
        assert_eq!(got, frames);
    }

    // key 不一致：解码端无法还原为原文，且不应产出与原文一致的帧（连接必然失败）。
    #[test]
    fn test_obfs_codec_wrong_key() {
        let mut enc = BytesCodec::with_protocol(test_proto());
        let mut wire = BytesMut::new();
        let frame = b"secret-payload-1234567890".to_vec();
        enc.encode(Bytes::from(frame.clone()), &mut wire).unwrap();

        let mut dec = BytesCodec::with_protocol(Some(Protocol {
            key: b"a-different-key".to_vec(),
            version: 1,
        }));
        let mut buf = wire.clone();
        let mut recovered: Vec<Vec<u8>> = Vec::new();
        // 可能返回 Err（超长/坏帧）或错误数据；任何情况下都不得还原出原文。
        loop {
            match dec.decode(&mut buf) {
                Ok(Some(f)) => recovered.push(f.to_vec()),
                Ok(None) => break,
                Err(_) => break,
            }
        }
        assert!(!recovered.contains(&frame), "错误 key 不应还原出原文");
    }

    // version 不一致：解码端在握手头校验阶段即报错（可区分于 key 错误）。
    #[test]
    fn test_obfs_codec_wrong_version() {
        let mut enc = BytesCodec::with_protocol(test_proto());
        let mut wire = BytesMut::new();
        enc.encode(Bytes::from(b"payload".to_vec()), &mut wire)
            .unwrap();

        let mut dec = BytesCodec::with_protocol(Some(Protocol {
            key: b"unit-test-protocol-key".to_vec(),
            version: 2,
        }));
        let mut buf = wire.clone();
        assert!(
            dec.decode(&mut buf).is_err(),
            "版本不一致应在握手头校验阶段报错"
        );
    }

    // 混淆 + raw 模式：raw 直通字节也应经过 keystream 变换并可还原。
    #[test]
    fn test_obfs_codec_raw() {
        let mut enc = BytesCodec::with_protocol(test_proto());
        enc.set_raw();
        let mut wire = BytesMut::new();
        let payload = vec![0xABu8; 500];
        enc.encode(Bytes::from(payload.clone()), &mut wire).unwrap();

        let mut dec = BytesCodec::with_protocol(test_proto());
        dec.set_raw();
        let mut buf = wire.clone();
        let out = dec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(out.to_vec(), payload);
    }

    // 关闭混淆（protocol=None）时行为与官方一致：无 SALT 前缀。
    #[test]
    fn test_obfs_disabled_is_official() {
        let mut off = BytesCodec::with_protocol(None);
        let mut a = BytesMut::new();
        off.encode(Bytes::from(vec![1u8; 10]), &mut a).unwrap();
        let mut plain = BytesCodec::new();
        let mut b = BytesMut::new();
        plain.encode(Bytes::from(vec![1u8; 10]), &mut b).unwrap();
        assert_eq!(a, b, "关闭混淆应与官方 new() 完全一致");
    }
}
