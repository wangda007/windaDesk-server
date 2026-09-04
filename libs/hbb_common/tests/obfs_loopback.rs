// 外层协议混淆的真实 TCP loopback 集成测试（方案 E / P1）。
// 独立测试二进制，进程内使用 obfs 全局协议参数，不与 lib 单测进程共享全局状态。

use hbb_common::bytes::BytesMut;
use hbb_common::bytes_codec::BytesCodec;
use hbb_common::tcp::FramedStream;
use hbb_common::tokio::{self, net::TcpListener, net::TcpStream};
use hbb_common::tokio_util::codec::Decoder;
use hbb_common::{obfs, timeout};

const KEY: &[u8] = b"loopback-shared-protocol-key";

// 真实 tokio TCP 往返：两端都走 FramedStream（内部 BytesCodec::new_stream 混淆）。
#[tokio::test]
async fn tcp_loopback_roundtrip_with_obfs() {
    obfs::init_protocol(KEY.to_vec(), 1);
    assert!(obfs::protocol().is_some(), "非空 key 应启用混淆");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let mut fs = FramedStream::from(stream, peer);
        // 回显收到的每一帧。
        for _ in 0..3 {
            let bytes = timeout(3_000, fs.next()).await.unwrap().unwrap().unwrap();
            fs.send_bytes(bytes.freeze()).await.unwrap();
        }
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut fs = FramedStream::from(stream, addr);
    for i in 0..3u8 {
        let payload = vec![i; 100 + i as usize];
        fs.send_bytes(hbb_common::bytes::Bytes::from(payload.clone()))
            .await
            .unwrap();
        let echoed = timeout(3_000, fs.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(&echoed[..], &payload[..], "往返内容应一致");
    }
    server.await.unwrap();
}

// 线缆字节不再呈现官方长度头：用官方 BytesCodec 解不出原文；相同 payload 因随机 SALT 而字节不同。
#[tokio::test]
async fn wire_is_not_official_and_salt_varies() {
    obfs::init_protocol(KEY.to_vec(), 1);

    let payload = vec![0xABu8; 64];

    async fn capture_wire(payload: &[u8]) -> Vec<u8> {
        use hbb_common::tokio::io::AsyncReadExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let p = payload.to_vec();
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let mut fs = FramedStream::from(stream, peer);
            fs.send_bytes(hbb_common::bytes::Bytes::from(p)).await.unwrap();
            // 稍等，确保数据已进入内核缓冲。
            hbb_common::tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });
        let mut raw = TcpStream::connect(addr).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = timeout(3_000, raw.read(&mut buf)).await.unwrap().unwrap();
        server.await.unwrap();
        buf.truncate(n);
        buf
    }

    let wire1 = capture_wire(&payload).await;
    let wire2 = capture_wire(&payload).await;

    assert!(wire1.len() > obfs::SALT_LEN, "线缆应含 SALT + 混淆负载");
    assert_ne!(
        &wire1[..obfs::SALT_LEN],
        &wire2[..obfs::SALT_LEN],
        "每连接随机 SALT 应不同"
    );
    assert_ne!(wire1, wire2, "相同 payload 不同 SALT 应产生不同线缆字节");

    // 用官方 BytesCodec 尝试解析混淆线缆，不应还原出原始 payload。
    let mut official = BytesCodec::new();
    let mut b = BytesMut::from(&wire1[..]);
    let decoded = official.decode(&mut b).ok().flatten();
    assert!(
        decoded.as_deref() != Some(&payload[..]),
        "官方长度头解析不应还原出原文"
    );
}
