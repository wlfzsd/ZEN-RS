//! S-B2.1 产品回归：h2 同一入站连接上两条并发流，经代理出站后各自保留自己的头顺序。
//!
//! 缺陷形态（2026-12-15 改前；harness `post_b1_1` 的 h2_concurrent 原始记录）：
//! `H2Tap` 用 FIFO 队列存入站 HEADERS 顺序，hyper 把两个流的 service 交给不同任务，
//! 轮询顺序与线路到达顺序相反时互相串头——`two` 的头名序变成 `x-order-a,x-order-b`，
//! `one` 变成 `x-order-b,x-order-a`（值仍各是自己的）。
//! 修法：vendor h2 补丁在 `convert_poll_message` 把 `h2::StreamId` 挂到请求扩展；
//! `H2Tap` 按流号归档样式；`mitm.rs` 用 `take_style_for(stream_id)` 精确取本流样式。
//!
//! 本用例判据（产品入口：CONNECT → MITM 入站 h2 → 出站 h2 源站）：
//! 1. 客户端 TLS 协商 h2（S-B3 预检：源站只支持 h2 → 浏览器侧收到 h2）；
//! 2. 同一连接上两流（x-stream=one/two，x-order-a/b 顺序相反）都返回 200；
//! 3. 源站解密后的明文 HEADERS 里：one 的常规头名序 = `x-stream,x-order-a,x-order-b,
//!    user-agent,accept`，two = `x-stream,x-order-b,x-order-a,user-agent,accept`，
//!    且值分别属于各自的流（既不是 FIFO 串头，也没有丢字段）。

use std::convert::Infallible;
use std::io::Write as _;
use std::ops::ControlFlow;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::Full;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

struct TestCa {
    ca: CertAuthority,
}

impl TlsTerminator for TestCa {
    fn server_config(&self) -> Arc<rustls::ServerConfig> {
        self.ca.server_config()
    }

    fn ca_pem(&self) -> String {
        self.ca.ca_pem()
    }
}

struct PassFilter;

impl RequestFilter for PassFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// 生成「测试根 CA + localhost 叶证书」，返回 (CA 的 PEM, 叶证书 DER, 叶私钥的 PKCS8 DER)。
fn issue_localhost_cert() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("生成 CA 私钥失败");
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA 参数失败");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "zen-net h2 stream-id 测试 CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).expect("自签测试 CA 失败");

    let leaf_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("生成叶证书私钥失败");
    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("叶证书参数失败");
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    let leaf = leaf_params
        .signed_by(&leaf_key, &ca)
        .expect("签发 localhost 叶证书失败");
    (
        ca.pem().into_bytes(),
        leaf.der().to_vec(),
        leaf_key.serialize_der(),
    )
}

/// 进程级共享测试 CA（`tls_mimic::verifier()` 每进程只读一次系统根，经 `SSL_CERT_FILE` 注入）。
fn shared_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CA: std::sync::OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let (pem, cert, key) = issue_localhost_cert();
        let mut file = tempfile::NamedTempFile::new().expect("创建临时 CA 文件失败");
        file.write_all(&pem).expect("写临时 CA 文件失败");
        file.flush().expect("刷临时 CA 文件失败");
        let (_kept, path) = file.keep().expect("保留临时 CA 文件失败");
        std::env::set_var("SSL_CERT_FILE", path);
        (pem, cert, key)
    })
}

/// 源站读侧明文记录器：把代理→源站方向的应用层明文（TLS 解密后、h2 解析前）追加到本连接缓冲。
struct ConnRecorder<S> {
    inner: S,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ConnRecorder<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                if after > before {
                    this.seen
                        .lock()
                        .expect("源站明文记录锁被毒化")
                        .extend_from_slice(&buf.filled()[before..after]);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ConnRecorder<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 起一个 **h2-only** 的本地 TLS 源站（ALPN 只给 h2），记录每条出站连接读到的明文。
async fn spawn_h2_only_origin(
    ca_pem: &[u8],
    cert_der: &[u8],
    key_der: &[u8],
) -> (u16, Arc<Mutex<Vec<Arc<Mutex<Vec<u8>>>>>>) {
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        key_der.to_vec(),
    ));
    let mut cfg = zen_net::tls::server_config_builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                rustls::pki_types::CertificateDer::from(cert_der.to_vec()),
                rustls::pki_types::CertificateDer::from(ca_pem.to_vec()),
            ],
            key,
        )
        .expect("构造源站配置失败");
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    let conns: Arc<Mutex<Vec<Arc<Mutex<Vec<u8>>>>>> = Arc::new(Mutex::new(Vec::new()));
    let conns_task = conns.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let conns = conns_task.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(tcp).await {
                    Ok(tls) => tls,
                    Err(_) => return,
                };
                let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
                conns
                    .lock()
                    .expect("源站连接表锁被毒化")
                    .push(seen.clone());
                let service = hyper::service::service_fn(
                    |_req: Request<hyper::body::Incoming>| async move {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    },
                );
                let recorder = ConnRecorder { inner: tls, seen };
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .timer(TokioTimer::new())
                    .serve_connection(TokioIo::new(recorder), service)
                    .await;
            });
        }
    });
    (port, conns)
}

/// 对代理发 `CONNECT localhost:<origin_port>`，读掉 200 响应头，返回被 MITM 接管的 TCP 流。
async fn connect_tunnel(proxy_port: u16, origin_port: u16) -> TcpStream {
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let target = format!("localhost:{origin_port}");
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    tcp.write_all(request.as_bytes())
        .await
        .expect("写 CONNECT 失败");
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = tcp.read(&mut buf).await.expect("读 CONNECT 响应失败");
        assert!(n > 0, "代理在返回 200 之前关闭了连接");
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    assert!(text.starts_with("HTTP/1.1 200"), "CONNECT 未返回 200: {text}");
    tcp
}

/// 解码一个请求 HEADERS 块，返回非伪头的 (name, value) 有序列表。
fn decode_request_block(
    decoder: &mut h2::hpack::Decoder,
    block: &[u8],
) -> Option<Vec<(String, String)>> {
    if block.is_empty() {
        return None;
    }
    let mut buf = BytesMut::from(block);
    let mut cursor = std::io::Cursor::new(&mut buf);
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut failed = false;
    if decoder
        .decode(&mut cursor, |header| {
            if let h2::hpack::Header::Field { name, value } = header {
                let value = value.to_str().unwrap_or("").to_string();
                fields.push((name.as_str().to_string(), value));
            }
            ControlFlow::Continue(())
        })
        .is_err()
    {
        failed = true;
    }
    if failed {
        return None;
    }
    Some(fields)
}

/// 从一条出站连接的明文里按帧序解出所有请求 HEADERS 的常规头列表（HPACK 状态按连接推进）。
fn parse_request_headers(raw: &[u8]) -> Vec<Vec<(String, String)>> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const KIND_HEADERS: u8 = 0x1;
    const KIND_CONTINUATION: u8 = 0x9;
    const FLAG_END_HEADERS: u8 = 0x4;
    const FLAG_PADDED: u8 = 0x8;
    const FLAG_PRIORITY: u8 = 0x20;
    let mut pos = if raw.starts_with(PREFACE) {
        PREFACE.len()
    } else {
        0
    };
    let mut decoder = h2::hpack::Decoder::new(4096);
    let mut pending: Option<(u32, Vec<u8>)> = None;
    let mut out = Vec::new();
    while pos + 9 <= raw.len() {
        let len = ((raw[pos] as usize) << 16)
            | ((raw[pos + 1] as usize) << 8)
            | raw[pos + 2] as usize;
        if pos + 9 + len > raw.len() {
            break;
        }
        let kind = raw[pos + 3];
        let flags = raw[pos + 4];
        let sid = u32::from_be_bytes([raw[pos + 5], raw[pos + 6], raw[pos + 7], raw[pos + 8]])
            & 0x7fff_ffff;
        let mut payload = &raw[pos + 9..pos + 9 + len];
        pos += 9 + len;
        if kind == KIND_HEADERS {
            if flags & FLAG_PADDED != 0 && !payload.is_empty() {
                let pad = payload[0] as usize;
                if payload.len() >= 1 + pad {
                    payload = &payload[1..payload.len() - pad];
                } else {
                    payload = &[];
                }
            }
            if flags & FLAG_PRIORITY != 0 {
                if payload.len() >= 5 {
                    payload = &payload[5..];
                } else {
                    payload = &[];
                }
            }
            if flags & FLAG_END_HEADERS != 0 {
                if let Some(fields) = decode_request_block(&mut decoder, payload) {
                    out.push(fields);
                }
            } else {
                pending = Some((sid, payload.to_vec()));
            }
        } else if kind == KIND_CONTINUATION {
            if let Some((psid, mut block)) = pending.take() {
                if psid == sid {
                    block.extend_from_slice(payload);
                    if flags & FLAG_END_HEADERS != 0 {
                        if let Some(fields) = decode_request_block(&mut decoder, &block) {
                            out.push(fields);
                        }
                    } else {
                        pending = Some((psid, block));
                    }
                }
            }
        }
    }
    out
}

fn header_order(fields: &[&str]) -> h2::HeaderOrder {
    h2::HeaderOrder {
        pseudo: vec![
            "method".to_string(),
            "authority".to_string(),
            "scheme".to_string(),
            "path".to_string(),
        ],
        fields: fields.iter().map(|name| (*name).to_string()).collect(),
        priority: None,
    }
}

/// 同一连接两条并发流：各自头序与值都不串。
#[tokio::test]
async fn h2_concurrent_streams_keep_own_header_order() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, conns) = spawn_h2_only_origin(&ca_pem, &cert_der, &key_der).await;

    let ca_dir = tempfile::tempdir().expect("创建临时 MITM CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 MITM CA 失败");
    let ca_der = ca.ca_der();
    let proxy = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: None,
        timeouts: Default::default(),
        filter: Arc::new(PassFilter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    let proxy_port = proxy.port();

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 MITM CA 加进信任库失败");
    let mut client_cfg = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // 与浏览器一致：同时 offer h2 与 http/1.1；源站只支持 h2，S-B3 预检应让代理收窄到 h2。
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let client_cfg = Arc::new(client_cfg);

    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp))
        .await
        .expect("入站 TLS 握手超时")
        .expect("入站 TLS 握手失败");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_ref()),
        "源站只支持 h2，代理侧必须协商 h2（S-B3 预检 + 按域名缓存）"
    );

    let (mut sender, conn) = tokio::time::timeout(
        Duration::from_secs(10),
        h2::client::Builder::new().handshake::<_, Bytes>(tls),
    )
    .await
    .expect("入站 h2 握手超时")
    .expect("入站 h2 握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 流 1：x-order-a 在前；流 3：x-order-b 在前。两流同一连接、同时发出。
    let mut req_one = Request::builder()
        .method("GET")
        .uri(format!("https://localhost:{origin_port}/case/h2_conc_one"))
        .header("x-stream", "one")
        .header("x-order-a", "one-a")
        .header("x-order-b", "one-b")
        .header("user-agent", "fidelity-h2-stream-one")
        .header("accept", "*/*")
        .body(())
        .expect("构造流 1 请求失败");
    req_one.extensions_mut().insert(header_order(&[
        "x-stream",
        "x-order-a",
        "x-order-b",
        "user-agent",
        "accept",
    ]));
    let mut req_two = Request::builder()
        .method("GET")
        .uri(format!("https://localhost:{origin_port}/case/h2_conc_two"))
        .header("x-stream", "two")
        .header("x-order-a", "two-a")
        .header("x-order-b", "two-b")
        .header("user-agent", "fidelity-h2-stream-two")
        .header("accept", "*/*")
        .body(())
        .expect("构造流 3 请求失败");
    req_two.extensions_mut().insert(header_order(&[
        "x-stream",
        "x-order-b",
        "x-order-a",
        "user-agent",
        "accept",
    ]));

    let (fut_one, send_one) = sender.send_request(req_one, true).expect("发送流 1 失败");
    drop(send_one);
    let (fut_two, send_two) = sender.send_request(req_two, true).expect("发送流 3 失败");
    drop(send_two);
    let (res_one, res_two) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(20), fut_one),
        tokio::time::timeout(Duration::from_secs(20), fut_two)
    );
    assert_eq!(
        res_one.expect("流 1 超时").expect("流 1 失败").status(),
        200,
        "流 1 必须 200"
    );
    assert_eq!(
        res_two.expect("流 3 超时").expect("流 3 失败").status(),
        200,
        "流 3 必须 200"
    );

    // 等源站记录到两条请求的 HEADERS（出站可能各开一条连接，也可能连接池复用同一条）。
    let expected_one: Vec<(String, String)> = vec![
        ("x-stream".into(), "one".into()),
        ("x-order-a".into(), "one-a".into()),
        ("x-order-b".into(), "one-b".into()),
        ("user-agent".into(), "fidelity-h2-stream-one".into()),
        ("accept".into(), "*/*".into()),
    ];
    let expected_two: Vec<(String, String)> = vec![
        ("x-stream".into(), "two".into()),
        ("x-order-b".into(), "two-b".into()),
        ("x-order-a".into(), "two-a".into()),
        ("user-agent".into(), "fidelity-h2-stream-two".into()),
        ("accept".into(), "*/*".into()),
    ];
    let mut parsed: Vec<Vec<(String, String)>> = Vec::new();
    for _ in 0..250 {
        parsed.clear();
        let snapshot: Vec<Arc<Mutex<Vec<u8>>>> = conns
            .lock()
            .expect("源站连接表锁被毒化")
            .iter()
            .cloned()
            .collect();
        for conn in snapshot {
            let bytes = conn.lock().expect("源站明文记录锁被毒化").clone();
            parsed.extend(parse_request_headers(&bytes));
        }
        let has_one = parsed.iter().any(|f| f == &expected_one);
        let has_two = parsed.iter().any(|f| f == &expected_two);
        if has_one && has_two {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let has_one = parsed.iter().any(|f| f == &expected_one);
    let has_two = parsed.iter().any(|f| f == &expected_two);
    assert!(
        has_one && has_two,
        "源站收到的两流常规头序/值必须各自正确（FIFO 串头会交叉）；实际解析到：{parsed:?}"
    );

    proxy.shutdown().await;
}
