// W1-7: the QUIC relay endpoint. One QUIC connection per client carries the whole
// session: video/input increments as datagrams (RFC 9221, no retransmit — the clients'
// FEC recovers), everything reliable as QUIC streams. The relay pairs two connections
// by session uuid (same `RequestRelay` handshake as the TCP relay) and then forwards
// near-verbatim: datagrams to datagrams, streams to mirrored streams. It never parses
// business payloads — those stay end-to-end encrypted between the two clients; the
// QUIC/TLS layer terminating here protects only the transport headers.
use async_speed_limit::Limiter;
use hbb_common::{
    anyhow::anyhow,
    bail,
    bytes::Bytes,
    bytes_codec::BytesCodec,
    futures_util::stream::StreamExt,
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    timeout,
    tokio::{self, sync::oneshot, time::Duration},
    tokio_util::codec::FramedRead,
    ResultType,
};
use hbbs::license;
use sodiumoxide::crypto::hash::sha256;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
};

/// Certificate/key persisted beside the binary so the fingerprint survives restarts
/// (clients pin the fingerprint, delivered through server config — not a public CA).
const CERT_FILE: &str = "quic_relay_cert.der";
const KEY_FILE: &str = "quic_relay_key.der";

/// An unpaired session is destroyed after this long — nobody legitimate waits longer
/// for their peer, and zombies must not accumulate.
const PAIR_TIMEOUT: Duration = Duration::from_secs(10);
/// A paired connection with no traffic at all is reclaimed by QUIC's idle timer;
/// clients keep the path warm with 1s keepalive datagrams.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// What one side hands to its waiting peer on pairing: the connection, the two halves
/// of its control stream, and any bytes already drained past the relay request.
type Half = (
    quinn::Connection,
    quinn::SendStream,
    quinn::RecvStream,
    Bytes,
);

lazy_static::lazy_static! {
    static ref PENDING: Mutex<HashMap<String, oneshot::Sender<Half>>> = Default::default();
}

/// Load (or create on first run) the relay's self-signed certificate. Returns the
/// DER cert + key. The SHA-256 fingerprint is what clients pin.
fn load_or_create_cert(dir: &Path) -> ResultType<(Vec<u8>, Vec<u8>)> {
    let cert_path = dir.join(CERT_FILE);
    let key_path = dir.join(KEY_FILE);
    if let (Ok(cert), Ok(key)) = (std::fs::read(&cert_path), std::fs::read(&key_path)) {
        return Ok((cert, key));
    }
    let cert = rcgen::generate_simple_self_signed(vec!["windadesk-relay".to_owned()])?;
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();
    std::fs::write(&cert_path, &cert_der)?;
    std::fs::write(&key_path, &key_der)?;
    Ok((cert_der, key_der))
}

pub fn cert_fingerprint(cert_der: &[u8]) -> String {
    sha256::hash(cert_der)
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn endpoint_config(cert_der: Vec<u8>, key_der: Vec<u8>) -> ResultType<quinn::ServerConfig> {
    let cert = rustls::pki_types::CertificateDer::from(cert_der);
    let key =
        rustls::pki_types::PrivateKeyDer::try_from(key_der).map_err(|e| anyhow!("bad key: {e}"))?;
    let mut config = quinn::ServerConfig::with_single_cert(vec![cert], key)?;
    let transport = Arc::get_mut(&mut config.transport)
        .ok_or_else(|| anyhow!("fresh transport config is uniquely owned"))?;
    transport.max_idle_timeout(Some(IDLE_TIMEOUT.try_into()?));
    // The relay only forwards; per-channel stream counts are small but file transfers
    // may fan out, so leave generous headroom.
    transport.max_concurrent_bidi_streams(64u32.into());
    transport.max_concurrent_uni_streams(64u32.into());
    Ok(config)
}

/// Start the QUIC relay endpoint. `addr` is the UDP listen address; `key` is the same
/// access key the TCP relay enforces; `cert_dir` holds the persisted certificate.
/// Returns once the socket is bound — accepting runs on a spawned task.
pub async fn start(addr: SocketAddr, key: &str, cert_dir: &Path) -> ResultType<quinn::Endpoint> {
    let (cert_der, key_der) = load_or_create_cert(cert_dir)?;
    log::info!(
        "QUIC relay certificate fingerprint (sha256): {}",
        cert_fingerprint(&cert_der)
    );
    let config = endpoint_config(cert_der, key_der)?;
    let endpoint = quinn::Endpoint::server(config, addr)?;
    log::info!("Listening on quic (udp) {}", addr);
    let key = key.to_owned();
    let ep = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            // Address validation (Retry) before any state is allocated — immune to
            // spoofed sources and reflection amplification.
            if !incoming.remote_address_validated() {
                incoming.retry().ok();
                continue;
            }
            let key = key.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => {
                        if let Err(e) = handle_connection(conn, &key).await {
                            log::debug!("quic relay connection ended: {e}");
                        }
                    }
                    Err(e) => log::debug!("quic relay handshake failed: {e}"),
                }
            });
        }
    });
    Ok(endpoint)
}

/// One client connection: read `RequestRelay` off the first bidirectional stream
/// (same framing and message as the TCP relay), then pair by uuid and forward.
async fn handle_connection(conn: quinn::Connection, key: &str) -> ResultType<()> {
    let addr = conn.remote_address();
    let ip = hbb_common::try_into_v4(addr).ip().to_string();
    if crate::relay_server::is_blocked(&ip).await {
        log::info!("quic relay: {ip} blocked");
        conn.close(0u32.into(), b"blocked");
        return Ok(());
    }
    let (send, recv) = timeout(10_000, conn.accept_bi()).await??;
    let mut framed = FramedRead::new(recv, BytesCodec::new());
    let Ok(Some(Ok(bytes))) = timeout(10_000, framed.next()).await else {
        bail!("no relay request from {addr}");
    };
    let msg = RendezvousMessage::parse_from_bytes(&bytes)?;
    let Some(rendezvous_message::Union::RequestRelay(rf)) = msg.union else {
        bail!("unexpected first message from {addr}");
    };
    if !key.is_empty() && rf.licence_key != key {
        log::warn!("quic relay authentication failed from {addr} - invalid key");
        conn.close(0u32.into(), b"auth");
        return Ok(());
    }
    if let Err(e) = license::validate() {
        log::warn!("quic relay license validation failed from {addr}: {e}");
        conn.close(0u32.into(), b"license");
        return Ok(());
    }
    if rf.uuid.is_empty() {
        bail!("empty uuid from {addr}");
    }
    // The control stream may already carry business bytes beyond the request —
    // they belong to the peer, not to us.
    let leftover = Bytes::copy_from_slice(framed.read_buffer());
    let recv = framed.into_inner();

    let pending = PENDING.lock().unwrap().remove(&rf.uuid);
    if let Some(waiter) = pending {
        log::info!("quic relay request {} from {} got paired", rf.uuid, addr);
        if waiter.send((conn, send, recv, leftover)).is_err() {
            bail!("peer of {} vanished while pairing", rf.uuid);
        }
        Ok(())
    } else {
        log::info!("new quic relay request {} from {}", rf.uuid, addr);
        let (tx, rx) = oneshot::channel();
        PENDING.lock().unwrap().insert(rf.uuid.clone(), tx);
        match timeout(PAIR_TIMEOUT.as_millis() as u64, rx).await {
            Ok(Ok(peer)) => {
                let uuid = rf.uuid.clone();
                let res = relay((conn, send, recv, leftover), peer).await;
                log::info!("quic relay of {uuid} closed: {res:?}");
                Ok(())
            }
            _ => {
                PENDING.lock().unwrap().remove(&rf.uuid);
                conn.close(0u32.into(), b"pair timeout");
                bail!(
                    "quic relay request {} from {} timed out unpaired",
                    rf.uuid,
                    addr
                );
            }
        }
    }
}

/// Forward everything between two paired connections until either side goes away:
/// datagrams verbatim, the initial control streams byte-for-byte, and every further
/// stream (bi or uni) mirrored onto a fresh stream of the same kind toward the peer.
/// Payloads are opaque — end-to-end encrypted by the clients.
async fn relay(a: Half, b: Half) -> ResultType<()> {
    let (conn_a, mut send_a, recv_a, leftover_a) = a;
    let (conn_b, mut send_b, recv_b, leftover_b) = b;
    let limiter = <Limiter>::new(crate::relay_server::single_bandwidth() as _);
    // Control-stream bytes drained past each side's relay request go to the peer first.
    if !leftover_a.is_empty() {
        send_b.write_all(&leftover_a).await?;
    }
    if !leftover_b.is_empty() {
        send_a.write_all(&leftover_b).await?;
    }
    let dg_ab = pipe_datagrams(&conn_a, &conn_b, &limiter);
    let dg_ba = pipe_datagrams(&conn_b, &conn_a, &limiter);
    let ctl_ab = pipe_stream(recv_a, send_b, limiter.clone());
    let ctl_ba = pipe_stream(recv_b, send_a, limiter.clone());
    let new_ab = pipe_new_streams(&conn_a, &conn_b, &limiter);
    let new_ba = pipe_new_streams(&conn_b, &conn_a, &limiter);
    // First failure tears the session down; the peer sees the close reason.
    let res = tokio::select! {
        r = dg_ab => r,
        r = dg_ba => r,
        r = ctl_ab => r,
        r = ctl_ba => r,
        r = new_ab => r,
        r = new_ba => r,
    };
    conn_a.close(0u32.into(), b"peer gone");
    conn_b.close(0u32.into(), b"peer gone");
    res
}

async fn pipe_datagrams(
    from: &quinn::Connection,
    to: &quinn::Connection,
    limiter: &Limiter,
) -> ResultType<()> {
    loop {
        let dg = from.read_datagram().await?;
        limiter.consume(dg.len() * 8).await;
        // Datagram semantics: if the peer path can't take it right now, drop — never
        // block the relay loop on an unreliable channel.
        to.send_datagram(dg).ok();
    }
}

/// Pipe one reliable stream until it finishes (half-close propagates to the peer).
async fn pipe_stream(
    mut from: quinn::RecvStream,
    mut to: quinn::SendStream,
    limiter: Limiter,
) -> ResultType<()> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match from.read(&mut buf).await? {
            Some(n) => {
                limiter.consume(n * 8).await;
                to.write_all(&buf[..n]).await?;
            }
            None => {
                to.finish().ok();
                return Ok(());
            }
        }
    }
}

/// Mirror every stream the client opens after pairing (clipboard, file transfers,
/// statistics — each on its own stream per the channel map) onto the peer connection.
async fn pipe_new_streams(
    from: &quinn::Connection,
    to: &quinn::Connection,
    limiter: &Limiter,
) -> ResultType<()> {
    loop {
        tokio::select! {
            res = from.accept_uni() => {
                let recv = res?;
                let send = to.open_uni().await?;
                let limiter = limiter.clone();
                tokio::spawn(async move {
                    pipe_stream(recv, send, limiter).await.ok();
                });
            }
            res = from.accept_bi() => {
                let (back_send, recv) = res?;
                let (send, back_recv) = to.open_bi().await?;
                let l1 = limiter.clone();
                let l2 = limiter.clone();
                tokio::spawn(async move {
                    pipe_stream(recv, send, l1).await.ok();
                });
                tokio::spawn(async move {
                    pipe_stream(back_recv, back_send, l2).await.ok();
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;

    /// A client TLS verifier that pins the relay by certificate fingerprint — what the
    /// real client will ship (fingerprint delivered via server config, no public CA).
    #[derive(Debug)]
    struct PinnedCert(String);

    impl rustls::client::danger::ServerCertVerifier for PinnedCert {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            if cert_fingerprint(end_entity.as_ref()) == self.0 {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General("fingerprint mismatch".into()))
            }
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn client_endpoint(fingerprint: &str) -> quinn::Endpoint {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let crypto = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCert(fingerprint.to_owned())))
            .with_no_client_auth();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap();
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(1)));
        config.transport_config(Arc::new(transport));
        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("client endpoint");
        endpoint.set_default_client_config(config);
        endpoint
    }

    async fn start_test_server(key: &str) -> (quinn::Endpoint, SocketAddr, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let server = start("127.0.0.1:0".parse().unwrap(), key, dir.path())
            .await
            .expect("server start");
        let addr = server.local_addr().unwrap();
        let fp = cert_fingerprint(&std::fs::read(dir.path().join(CERT_FILE)).unwrap());
        (server, addr, fp)
    }

    async fn connect_and_request(
        ep: &quinn::Endpoint,
        addr: SocketAddr,
        uuid: &str,
    ) -> (quinn::Connection, quinn::SendStream, quinn::RecvStream) {
        let conn = ep
            .connect(addr, "windadesk-relay")
            .unwrap()
            .await
            .expect("connect");
        let (mut send, recv) = conn.open_bi().await.expect("open control stream");
        let mut msg = RendezvousMessage::new();
        msg.set_request_relay(RequestRelay {
            uuid: uuid.to_owned(),
            ..Default::default()
        });
        let body = msg.write_to_bytes().unwrap();
        // BytesCodec framing: dynamic length header, same as the TCP FramedStream.
        let mut framed = hbb_common::bytes::BytesMut::new();
        use hbb_common::tokio_util::codec::Encoder;
        BytesCodec::new()
            .encode(Bytes::from(body), &mut framed)
            .unwrap();
        send.write_all(&framed).await.unwrap();
        (conn, send, recv)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn quic_relay_forwards_datagrams_and_streams() {
        let (server, addr, fp) = start_test_server("").await;
        let ep1 = client_endpoint(&fp);
        let ep2 = client_endpoint(&fp);
        let uuid = "test-session-1";
        let c1 = connect_and_request(&ep1, addr, uuid);
        let c2 = connect_and_request(&ep2, addr, uuid);
        let ((conn1, mut send1, mut recv1), (conn2, mut send2, mut recv2)) = tokio::join!(c1, c2);

        // Datagram path: 1 → 2 and 2 → 1 (the video/input plane).
        conn1
            .send_datagram(Bytes::from_static(b"video-shard"))
            .unwrap();
        let got = timeout(5000, conn2.read_datagram()).await.unwrap().unwrap();
        assert_eq!(&got[..], b"video-shard");
        conn2
            .send_datagram(Bytes::from_static(b"input-dx"))
            .unwrap();
        let got = timeout(5000, conn1.read_datagram()).await.unwrap().unwrap();
        assert_eq!(&got[..], b"input-dx");

        // Control stream: bytes past the relay request flow to the peer, both ways.
        send1.write_all(b"ctrl-hello").await.unwrap();
        let mut buf = [0u8; 10];
        timeout(5000, recv2.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"ctrl-hello");
        send2.write_all(b"ctrl-reply").await.unwrap();
        timeout(5000, recv1.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"ctrl-reply");

        // A later stream (e.g. a file transfer) is mirrored to the peer as a new stream.
        let mut file_send = conn1.open_uni().await.unwrap();
        file_send.write_all(b"file-bytes").await.unwrap();
        file_send.finish().unwrap();
        let mut file_recv = timeout(5000, conn2.accept_uni()).await.unwrap().unwrap();
        let data = file_recv.read_to_end(64).await.unwrap();
        assert_eq!(&data, b"file-bytes");

        server.close(0u32.into(), b"test done");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unpaired_session_times_out() {
        let (server, addr, fp) = start_test_server("").await;
        let ep = client_endpoint(&fp);
        let (conn, _send, _recv) = connect_and_request(&ep, addr, "lonely-session").await;
        let err = timeout(PAIR_TIMEOUT.as_millis() as u64 + 5000, conn.read_datagram())
            .await
            .expect("server must close the unpaired connection");
        assert!(err.is_err(), "connection should be closed, got {err:?}");
        server.close(0u32.into(), b"test done");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn wrong_key_is_refused() {
        let (server, addr, fp) = start_test_server("server-key").await;
        let ep = client_endpoint(&fp);
        let (conn, _send, _recv) = connect_and_request(&ep, addr, "keyed-session").await;
        let err = timeout(5000, conn.read_datagram())
            .await
            .expect("server must close on bad key");
        assert!(err.is_err(), "connection should be closed, got {err:?}");
        server.close(0u32.into(), b"test done");
    }
}
