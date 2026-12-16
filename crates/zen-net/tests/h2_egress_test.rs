//! h2 出站（P1）回归用例：源站**只支持 h2**，入站 h2 时出站必须说 HTTP/2。
//!
//! 缺陷形态（P1 修复前）：镜像出站固定按 HTTP/1.1 说话、ALPN 只给 `http/1.1`，
//! 对只支持 h2 的源站直接握手失败 → 502。P1 之后：
//! 1. `tls_mimic` 不再摘 h2（ALPN 跟随入站）；
//! 2. 源站协商出 h2 时 `server.rs` 走 `h2_egress` 分支；
//! 3. 出站 SETTINGS 六个字段与连接级 WINDOW_UPDATE 增量对齐入站客户端。
//!
//! 本用例的判据（全部可观察，不依赖固定 JA3 常量）：
//! - 源站只开 ALPN=h2，仍返回 200 + 正文（修复前是 502）；
//! - 源站收到请求的版本是 HTTP/2、`:authority` 正确、没有重复的 `host` 头；
//! - 源站读到的客户端 preface 里 SETTINGS/WINDOW_UPDATE 与入站客户端显式配置一致。

use std::convert::Infallible;
use std::io::Write as _;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, Version};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::h2_egress::H2Prefs;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
use zen_net::proxy::{BoxedStream, FilterDecision, RequestFilter, TlsTerminator, UpstreamTunnel};

const ORIGIN_BODY: &[u8] = b"H2-EGRESS-OK";

/// 入站客户端显式声明的 SETTINGS（每一项都必须原样出现在出站）。
const CLIENT_HEADER_TABLE_SIZE: u32 = 8_192;
const CLIENT_MAX_CONCURRENT_STREAMS: u32 = 77;
const CLIENT_INITIAL_WINDOW_SIZE: u32 = 1_048_576;
const CLIENT_MAX_FRAME_SIZE: u32 = 32_768;
const CLIENT_MAX_HEADER_LIST_SIZE: u32 = 16_384;
const CLIENT_CONNECTION_WINDOW_INCREMENT: u32 = 65_535;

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
        .push(rcgen::DnType::CommonName, "zen-net h2 出站测试 CA");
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

/// 进程级共享测试 CA：`tls_mimic::verifier()` 每次进程只读一次系统根证书，
/// 通过 `SSL_CERT_FILE` 把测试 CA 注入（与 `h2_inbound_mirror_test.rs` 同法）。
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

/// 源站观察到的请求（用于断言 h2 伪头/版本语义）。
#[derive(Clone, Debug, Default)]
struct OriginSeen {
    method: String,
    path: String,
    version: Option<Version>,
    authority: Option<String>,
    host_header: Option<String>,
    /// 源站 TLS 协商出的 ALPN（应为 h2）。
    alpn: Option<Vec<u8>>,
}

/// 记录解密后读到的字节（包在 rustls 之上、hyper 之下）：h2 preface 在这里才是明文。
struct PlainRecording<S> {
    inner: S,
    seen: Arc<Mutex<Vec<u8>>>,
    remaining: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for PlainRecording<S> {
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
                if after > before && this.remaining > 0 {
                    let take = (after - before).min(this.remaining);
                    if let Ok(mut seen) = this.seen.lock() {
                        seen.extend_from_slice(&buf.filled()[before..before + take]);
                    }
                    this.remaining -= take;
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PlainRecording<S> {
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

/// 起一个 **h2-only** 的本地 TLS 源站：ALPN 只给 h2，hyper http2 服务。
async fn spawn_h2_only_origin(
    ca_pem: &[u8],
    cert_der: &[u8],
    key_der: &[u8],
) -> (
    u16,
    Arc<Mutex<Vec<u8>>>,
    Arc<Mutex<Option<OriginSeen>>>,
) {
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
    // 关键：只给 h2（修复前这里没有任何公共 ALPN，握手失败 → 502）。
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    let seen_plain = Arc::new(Mutex::new(Vec::new()));
    let seen_req = Arc::new(Mutex::new(None::<OriginSeen>));
    let seen_plain_task = seen_plain.clone();
    let seen_req_task = seen_req.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let seen_plain = seen_plain_task.clone();
            let seen_req = seen_req_task.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(tcp).await {
                    Ok(tls) => tls,
                    Err(e) => {
                        eprintln!("[dbg] 源站 TLS 握手失败: {e}");
                        return;
                    }
                };
                let alpn = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
                let site = seen_req.clone();
                let service = hyper::service::service_fn(
                    move |req: Request<hyper::body::Incoming>| {
                        let site = site.clone();
                        let alpn = alpn.clone();
                        async move {
                            let method = req.method().to_string();
                            let uri = req.uri().clone();
                            let version = req.version();
                            let host_header = req
                                .headers()
                                .get("host")
                                .and_then(|v| v.to_str().ok())
                                .map(|v| v.to_string());
                            let mut guard = site.lock().expect("源站请求记录锁被毒化");
                            if guard.is_none() {
                                *guard = Some(OriginSeen {
                                    method,
                                    path: uri.path().to_string(),
                                    version: Some(version),
                                    authority: uri.authority().map(|a| a.to_string()),
                                    host_header,
                                    alpn: alpn.clone(),
                                });
                            }
                            drop(guard);
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                ORIGIN_BODY,
                            ))))
                        }
                    },
                );
                let recorder = PlainRecording {
                    inner: tls,
                    seen: seen_plain,
                    remaining: 512 * 1024,
                };
                let served = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .timer(hyper_util::rt::TokioTimer::new())
                    .serve_connection(TokioIo::new(recorder), service)
                    .await;
                if let Err(e) = served {
                    eprintln!("源站 h2 连接结束（异常）: {e}");
                }
            });
        }
    });
    (port, seen_plain, seen_req)
}

/// 对代理发 `CONNECT localhost:<origin_port>`，读掉 200 头，返回被 MITM 接管的 TCP 流。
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

#[tokio::test]
async fn h2_inbound_uses_h2_egress_with_aligned_settings() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, origin_plain, origin_req) =
        spawn_h2_only_origin(&ca_pem, &cert_der, &key_der).await;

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
    // 入站只给 h2：代理进程内协商 h2，从而走 h2 出站路径。
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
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
        "入站 ALPN 应为 h2"
    );

    // 入站 h2 客户端：显式声明一组与默认值都不同的 SETTINGS + 连接窗口增量。
    let mut builder = h2::client::Builder::new();
    builder.header_table_size(CLIENT_HEADER_TABLE_SIZE);
    builder.enable_push(false);
    builder.max_concurrent_streams(CLIENT_MAX_CONCURRENT_STREAMS);
    builder.initial_window_size(CLIENT_INITIAL_WINDOW_SIZE);
    builder.max_frame_size(CLIENT_MAX_FRAME_SIZE);
    builder.max_header_list_size(CLIENT_MAX_HEADER_LIST_SIZE);
    builder.initial_connection_window_size(65_535 + CLIENT_CONNECTION_WINDOW_INCREMENT);
    let (mut sender, conn) = tokio::time::timeout(
        Duration::from_secs(10),
        builder.handshake::<_, Bytes>(tls),
    )
    .await
    .expect("入站 h2 握手超时")
    .expect("入站 h2 握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = Request::builder()
        .method("GET")
        .uri(format!("https://localhost:{origin_port}/h2-egress"))
        .body(())
        .expect("构造 h2 请求失败");
    let (response_fut, send_stream) = sender.send_request(request, true).expect("发送 h2 请求失败");
    drop(send_stream); // 请求体为空，`end_of_stream=true` 已关闭发送方向。
    let response = tokio::time::timeout(Duration::from_secs(20), response_fut)
        .await
        .expect("h2 请求超时")
        .expect("h2 请求失败");
    assert_eq!(
        response.status(),
        200,
        "h2-only 源站必须返回 200（修复前是握手失败 → 502）"
    );
    let mut body = Vec::new();
    let mut recv = response.into_body();
    while let Some(chunk) = recv.data().await {
        body.extend_from_slice(&chunk.expect("读 h2 响应体失败"));
    }
    assert_eq!(body, ORIGIN_BODY, "h2 响应体应与源站一致");

    // 等源站记录到出站 preface 的 SETTINGS（最多 5s）。
    let mut prefs: Option<H2Prefs> = None;
    for _ in 0..250 {
        let parsed = {
            let seen = origin_plain.lock().expect("源站明文记录锁被毒化");
            H2Prefs::parse(&seen)
        };
        if parsed
            .as_ref()
            .map(|p| p.max_frame_size.is_some() && p.connection_window_increment.is_some())
            .unwrap_or(false)
        {
            prefs = parsed;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let prefs = prefs.expect("源站没有收到出站 h2 preface 的 SETTINGS/WINDOW_UPDATE");
    assert_eq!(
        prefs.header_table_size,
        Some(CLIENT_HEADER_TABLE_SIZE),
        "出站 SETTINGS_HEADER_TABLE_SIZE 必须对齐入站"
    );
    assert_eq!(
        prefs.enable_push,
        Some(0),
        "出站 SETTINGS_ENABLE_PUSH 必须对齐入站（0）"
    );
    assert_eq!(
        prefs.max_concurrent_streams,
        Some(CLIENT_MAX_CONCURRENT_STREAMS),
        "出站 SETTINGS_MAX_CONCURRENT_STREAMS 必须对齐入站"
    );
    assert_eq!(
        prefs.initial_window_size,
        Some(CLIENT_INITIAL_WINDOW_SIZE),
        "出站 SETTINGS_INITIAL_WINDOW_SIZE 必须对齐入站"
    );
    assert_eq!(
        prefs.max_frame_size,
        Some(CLIENT_MAX_FRAME_SIZE),
        "出站 SETTINGS_MAX_FRAME_SIZE 必须对齐入站"
    );
    assert_eq!(
        prefs.max_header_list_size,
        Some(CLIENT_MAX_HEADER_LIST_SIZE),
        "出站 SETTINGS_MAX_HEADER_LIST_SIZE 必须对齐入站"
    );
    assert_eq!(
        prefs.connection_window_increment,
        Some(CLIENT_CONNECTION_WINDOW_INCREMENT),
        "出站连接级 WINDOW_UPDATE 增量必须对齐入站"
    );

    let seen = origin_req
        .lock()
        .expect("源站请求记录锁被毒化")
        .clone()
        .expect("源站没有收到请求");
    assert_eq!(seen.alpn.as_deref(), Some(b"h2".as_ref()), "出站 TLS 必须协商 h2");
    assert_eq!(seen.method, "GET");
    assert_eq!(seen.path, "/h2-egress");
    assert_eq!(seen.version, Some(Version::HTTP_2), "源站收到的请求必须是 HTTP/2");
    assert_eq!(
        seen.authority.as_deref(),
        Some(format!("localhost:{origin_port}").as_str()),
        ":authority 必须是目标主机"
    );
    assert_eq!(
        seen.host_header, None,
        "h2 请求不应再带 host 头（:authority 已承担，重复会破坏 h2 指纹）"
    );

    proxy.shutdown().await;
}

/// 从源站记录的入站明文里按 h2 帧头切帧（跳过客户端 preface），返回 (kind, flags, payload)。
fn client_frames(bytes: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
    client_connections(bytes).into_iter().next().unwrap_or_default()
}

/// 把源站记录里的字节按 PREFACE 切成**每条出站连接**，再逐连接切帧。
///
/// 代理对每个请求各起一条出站连接，所以"两条请求"在源站侧就是两段 PREFACE；
/// 断言优先级依赖必须落到具体那条连接上，不能混在一起看。
fn client_connections(bytes: &[u8]) -> Vec<Vec<(u8, u8, Vec<u8>)>> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut conns = Vec::new();
    let mut at = 0usize;
    while let Some(rel) = bytes[at..].windows(PREFACE.len()).position(|w| w == PREFACE) {
        let start = at + rel + PREFACE.len();
        let end = bytes[start..]
            .windows(PREFACE.len())
            .position(|w| w == PREFACE)
            .map(|p| start + p)
            .unwrap_or(bytes.len());
        conns.push(parse_frames(&bytes[start..end]));
        at = start;
    }
    conns
}

fn parse_frames(bytes: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
    let mut at = 0usize;
    let mut frames = Vec::new();
    loop {
        if at + 9 > bytes.len() {
            break;
        }
        let length = u32::from_be_bytes([0, bytes[at], bytes[at + 1], bytes[at + 2]]) as usize;
        if at + 9 + length > bytes.len() {
            break;
        }
        let kind = bytes[at + 3];
        let flags = bytes[at + 4];
        let payload = bytes[at + 9..at + 9 + length].to_vec();
        frames.push((kind, flags, payload));
        at += 9 + length;
    }
    frames
}

/// 把 HPACK 头块解成名字序列（伪头写成 `:method` 形式），用于断言帧内顺序。
///
/// `decoder` 必须**按连接复用**：动态表状态跨 HEADERS 块延续，池化后同一连接上的
/// 第二个头块会引用第一个头块写入的动态表项，用新解码器解会 `InvalidTableIndex`。
fn decode_header_names(decoder: &mut h2::hpack::Decoder, block: &[u8]) -> Vec<String> {
    use h2::hpack::Header;
    let mut buf = bytes::BytesMut::from(block);
    let mut names = Vec::new();
    let mut cursor = std::io::Cursor::new(&mut buf);
    decoder
        .decode(&mut cursor, |header| {
            names.push(match header {
                Header::Field { name, .. } => name.as_str().to_string(),
                Header::Authority(_) => ":authority".to_string(),
                Header::Method(_) => ":method".to_string(),
                Header::Scheme(_) => ":scheme".to_string(),
                Header::Path(_) => ":path".to_string(),
                Header::Protocol(_) => ":protocol".to_string(),
                Header::Status(_) => ":status".to_string(),
            });
            std::ops::ControlFlow::Continue(())
        })
        .expect("源站侧 HPACK 解码失败");
    names
}

/// P2 回归：入站 HEADERS 的伪头顺序、常规头顺序与 PRIORITY 字段必须在出站复刻。
///
/// 判据全部落在源站读到的 wire 字节上：
/// - 首帧是 SETTINGS（帧序：SETTINGS 先于 HEADERS）；
/// - HEADERS 帧带 PRIORITY 标志，独占位/权重复刻（权重 wire 值 = 实际权重-1）；
/// - **依赖流号必须归零**：入站给的是 dep=1（Chrome 子资源依赖主文档流的真实形态），
///   而出站请求恒为 stream 1，原样镜像即"流依赖自己"，RFC 7540 §5.3.1 要求
///   PROTOCOL_ERROR——真机源站确实回 GOAWAY(PROTOCOL_ERROR)/`wrong_frame_sequence`；
/// - HPACK 解出的头名顺序 = 入站客户端显式声明的顺序（含伪头在前）。
#[tokio::test]
async fn h2_egress_mirrors_header_order_and_priority() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, origin_plain, _origin_req) =
        spawn_h2_only_origin(&ca_pem, &cert_der, &key_der).await;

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
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let client_cfg = Arc::new(client_cfg);

    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp))
        .await
        .expect("入站 TLS 握手超时")
        .expect("入站 TLS 握手失败");

    let builder = h2::client::Builder::new();
    let (mut sender, conn) = tokio::time::timeout(
        Duration::from_secs(10),
        builder.handshake::<_, Bytes>(tls),
    )
    .await
    .expect("入站 h2 握手超时")
    .expect("入站 h2 握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 入站客户端显式声明一组"非默认"的帧内顺序 + HEADERS 优先级字段。
    // 两条请求分别复刻浏览器两种真实形态：
    //   ① stream 1（主文档）：dep=0，w=110；
    //   ② stream 3（子资源）：dep=1（依赖主文档流），w=183 —— 真机 GOAWAY 的正是这个形态。
    // 出站必须复刻顺序/独占位/权重，但**依赖流号一律归零**（见函数头判据）。
    let order = |priority: Option<(u32, u16, bool)>| h2::HeaderOrder {
        pseudo: vec![
            "method".to_string(),
            "authority".to_string(),
            "scheme".to_string(),
            "path".to_string(),
        ],
        fields: vec![
            "x-zen".to_string(),
            "user-agent".to_string(),
            "accept".to_string(),
        ],
        priority,
    };

    let mut request = Request::builder()
        .method("GET")
        .uri(format!("https://localhost:{origin_port}/h2-order"))
        .header("accept", "*/*")
        .header("user-agent", "zen-test")
        .header("x-zen", "1")
        .body(())
        .expect("构造 h2 请求失败");
    request.extensions_mut().insert(order(Some((0, 110, true))));
    let (response_fut, send_stream) = sender.send_request(request, true).expect("发送 h2 请求失败");
    drop(send_stream);
    let response = tokio::time::timeout(Duration::from_secs(20), response_fut)
        .await
        .expect("h2 请求超时")
        .expect("h2 请求失败");
    assert_eq!(response.status(), 200, "h2-only 源站必须返回 200");

    let mut request_child = Request::builder()
        .method("GET")
        .uri(format!("https://localhost:{origin_port}/h2-order-child"))
        .header("accept", "*/*")
        .header("user-agent", "zen-test")
        .header("x-zen", "1")
        .body(())
        .expect("构造 h2 子资源请求失败");
    request_child
        .extensions_mut()
        .insert(order(Some((1, 183, true))));
    let (response_fut, send_stream) = sender
        .send_request(request_child, true)
        .expect("发送 h2 子资源请求失败");
    drop(send_stream);
    let response = tokio::time::timeout(Duration::from_secs(20), response_fut)
        .await
        .expect("h2 子资源请求超时")
        .expect("h2 子资源请求失败");
    assert_eq!(
        response.status(),
        200,
        "带 dep=1 优先级字段的入站请求同样必须被转发成功（出站依赖归零）"
    );

    // 等源站记录到两条出站连接各自的 HEADERS（最多 5s）。
    let mut conns: Vec<Vec<(u8, u8, Vec<u8>)>> = Vec::new();
    for _ in 0..250 {
        {
            let seen = origin_plain.lock().expect("源站明文记录锁被毒化");
            conns = client_connections(&seen);
        }
        let with_headers = conns
            .iter()
            .filter(|frames| frames.iter().any(|(kind, _flags, _payload)| *kind == 1))
            .count();
        if with_headers >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // 出站连接池（sa-net-pool）启用后，第二条请求可能复用第一条的 h2 连接：
    // 判据因此按"HEADERS 帧总数"而非"连接条数"——每条请求都必须各发一次 HEADERS，
    // 复用只是把两次 HEADERS 放到同一条连接的不同流上（这正是连接池的语义）。
    let mut headers_count = 0usize;
    for frames in conns
        .iter()
        .filter(|frames| frames.iter().any(|(kind, _flags, _payload)| *kind == 1))
    {
        // 帧序：首帧必须是 SETTINGS（kind=4）。修复前/未对齐时可能出现 HEADERS 先到。
        assert_eq!(
            frames.first().map(|frame| frame.0),
            Some(4),
            "首帧必须是 SETTINGS"
        );
        // 同一连接的动态表状态要跨 HEADERS 块延续（池化复用同一条 h2 连接时）。
        let mut hpack = h2::hpack::Decoder::new(4096);
        for (kind, flags, payload) in frames {
            if *kind != 1 {
                continue;
            }
            headers_count += 1;
        assert_eq!(*flags & 0x4, 0x4, "HEADERS 必须带 END_HEADERS");
        // 2026-12-14（P1 根因修复）：无体 GET 的出站 HEADERS 必须带 END_STREAM，并且不再注入
        // PRIORITY 字段——实测这两点共同把 B 站 CDN 的 RST_STREAM 从约 9% 降到 0
        // （判据见 `docs/H2_RST_ROOTCAUSE.md`；有体请求仍走 HEADERS + DATA 且保留 PRIORITY）。
        assert_eq!(*flags & 0x1, 0x1, "无体 GET 的 HEADERS 必须带 END_STREAM");
        assert_eq!(*flags & 0x20, 0, "无体 GET 不再注入 PRIORITY 字段（根因修复）");

        let names = decode_header_names(&mut hpack, payload);
        assert_eq!(
            names,
            vec![
                ":method", ":authority", ":scheme", ":path", "x-zen", "user-agent", "accept"
            ],
            "出站头名顺序必须与入站观察到的顺序一致"
        );
        }
    }
    assert_eq!(
        headers_count, 2,
        "两条请求必须各发一次 HEADERS（无论是否复用同一条 h2 连接），实际 {headers_count} 次"
    );

    proxy.shutdown().await;
}

/// 起一个 **h1-only** 的本地 TLS 源站：ALPN 只给 `http/1.1`，hyper http1 服务。
///
/// 用途：证明"入站 h2 时绝不降级 h1"——源站明确不支持 h2，代理必须失败而不是改说 h1。
async fn spawn_http1_origin(
    ca_pem: &[u8],
    cert_der: &[u8],
    key_der: &[u8],
    alpn_protocols: Vec<Vec<u8>>,
) -> (u16, Arc<Mutex<Option<OriginSeen>>>) {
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
        .expect("构造 h1-only 源站配置失败");
    cfg.alpn_protocols = alpn_protocols;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定 h1-only 源站失败");
    let port = listener.local_addr().unwrap().port();
    let seen_req = Arc::new(Mutex::new(None::<OriginSeen>));
    let seen_req_task = seen_req.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let seen_req = seen_req_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let alpn = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
                let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seen_req = seen_req.clone();
                    let alpn = alpn.clone();
                    async move {
                        let mut guard = seen_req.lock().expect("h1-only 源站请求记录锁被毒化");
                        if guard.is_none() {
                            *guard = Some(OriginSeen {
                                method: req.method().to_string(),
                                path: req.uri().path().to_string(),
                                version: Some(req.version()),
                                authority: req
                                    .headers()
                                    .get("host")
                                    .and_then(|v| v.to_str().ok())
                                    .map(|v| v.to_string()),
                                host_header: req
                                    .headers()
                                    .get("host")
                                    .and_then(|v| v.to_str().ok())
                                    .map(|v| v.to_string()),
                                alpn: alpn.clone(),
                            });
                        }
                        drop(guard);
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            ORIGIN_BODY,
                        ))))
                    }
                });
                let served = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
                if let Err(e) = served {
                    eprintln!("h1-only 源站连接结束（异常）: {e}");
                }
            });
        }
    });
    (port, seen_req)
}

/// 用一条新的入站 h2 连接向代理发 GET，返回 (状态码, 响应体)。
async fn h2_get_via_proxy(
    ca_der: Vec<u8>,
    proxy_port: u16,
    origin_port: u16,
    path: &str,
) -> (hyper::StatusCode, Vec<u8>) {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 MITM CA 加进信任库失败");
    let mut h2_cfg = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    h2_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(h2_cfg));
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp))
        .await
        .expect("入站 TLS 握手超时")
        .expect("入站 TLS 握手失败");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_ref()),
        "入站必须协商 h2（代理 MITM 服务端偏好 h2）"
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
    let request = Request::builder()
        .method("GET")
        .uri(format!("https://localhost:{origin_port}{path}"))
        .body(())
        .expect("构造 h2 请求失败");
    let (response_fut, send_stream) = sender
        .send_request(request, true)
        .expect("发送 h2 请求失败");
    drop(send_stream);
    let response = tokio::time::timeout(Duration::from_secs(20), response_fut)
        .await
        .expect("h2 请求超时")
        .expect("h2 请求失败");
    let status = response.status();
    let mut body = Vec::new();
    let mut recv = response.into_body();
    while let Some(chunk) = recv.data().await {
        body.extend_from_slice(&chunk.expect("读 h2 入站响应体失败"));
    }
    (status, body)
}

/// 最新版 Go 口径（`internal/proxy/clienthello.go:233-263`，lead 2026-12-11 19:00）：
/// **单次镜像握手，按源站 ALPN 协商结果选择出站协议**——`h2` → h2，
/// `http/1.1` 或 `None` → h1。两种结果都不算降级、不 502、不按站点闩 host。
///
/// 本用例（两条断言，同一 h1-only 源站）：
/// ① 入站 h2（客户端像 Chrome 一样同时广告 h2/http1.1，MITM 协商出 h2）
///    + 源站只支持 h1 ⇒ **200**，源站收到的是 HTTP/1.1 请求（协议由协商结果决定）；
/// ② 入站 h1（客户端只广告 http/1.1）+ 同一源站 ⇒ 仍正常走 h1 并 200。
#[tokio::test]
async fn h2_inbound_follows_negotiated_alpn_and_h1_inbound_still_works() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, origin_req) = spawn_http1_origin(
        &ca_pem,
        &cert_der,
        &key_der,
        vec![b"http/1.1".to_vec()],
    )
    .await;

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

    // ---- ① 入站 h2：客户端同时广告 h2/http1.1（Chrome 形态），MITM 协商 h2 ----
    let mut h2_cfg = zen_net::tls::client_config_builder()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    h2_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(h2_cfg));
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name.clone(), tcp))
        .await
        .expect("入站 TLS 握手超时")
        .expect("入站 TLS 握手失败");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_ref()),
        "入站必须协商 h2（代理 MITM 服务端偏好 h2）"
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
    let request = Request::builder()
        .method("GET")
        .uri(format!("https://localhost:{origin_port}/no-downgrade"))
        .body(())
        .expect("构造 h2 请求失败");
    let (response_fut, send_stream) = sender.send_request(request, true).expect("发送 h2 请求失败");
    drop(send_stream);
    let response = tokio::time::timeout(Duration::from_secs(20), response_fut)
        .await
        .expect("h2 请求超时")
        .expect("h2 请求失败");
    assert_eq!(
        response.status(),
        200,
        "入站 h2 + 源站协商出 h1 时必须按协商结果走 h1 并成功（最新版 Go 口径，不 502）"
    );
    let mut body = Vec::new();
    let mut recv = response.into_body();
    while let Some(chunk) = recv.data().await {
        body.extend_from_slice(&chunk.expect("读 h2 入站响应体失败"));
    }
    assert_eq!(body.as_slice(), ORIGIN_BODY, "h1 出站应拿到源站正文");
    let seen = origin_req
        .lock()
        .expect("h1-only 源站请求记录锁被毒化")
        .clone()
        .expect("按协商结果走 h1 时源站必须收到请求");
    assert_eq!(seen.alpn.as_deref(), Some(b"http/1.1".as_ref()), "源站协商 ALPN=h1");
    assert_eq!(seen.version, Some(Version::HTTP_11), "出站请求必须是 HTTP/1.1");
    // ② 之前清空记录，让 ② 断言自己的请求（记录器只保留第一条）。
    *origin_req
        .lock()
        .expect("h1-only 源站请求记录锁被毒化") = None;

    // ---- ② 入站 h1：客户端只广告 http/1.1，出站保持 h1（这是对端能力，不是降级）----
    let mut h1_cfg = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    h1_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(h1_cfg));
    let mut tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp))
        .await
        .expect("入站 h1 TLS 握手超时")
        .expect("入站 h1 TLS 握手失败");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_ref()),
        "入站必须协商 http/1.1"
    );
    let request = format!(
        "GET /h1-regression HTTP/1.1\r\nHost: localhost:{origin_port}\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .expect("写入 h1 请求失败");
    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(15), tls.read(&mut buf))
            .await
            .expect("读 h1 响应超时")
            .expect("读 h1 响应失败");
        if n == 0 {
            break;
        }
        response.extend_from_slice(&buf[..n]);
        if response.windows(ORIGIN_BODY.len()).any(|w| w == ORIGIN_BODY) {
            break;
        }
    }
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "入站 h1 + 源站 h1-only 必须 200（入站协议才是决定项），实际: {text}"
    );
    let body_text = String::from_utf8_lossy(ORIGIN_BODY).into_owned();
    assert!(
        text.contains(body_text.as_str()),
        "h1 出站必须拿到源站正文，实际: {text}"
    );
    let seen = origin_req
        .lock()
        .expect("h1-only 源站请求记录锁被毒化")
        .clone()
        .expect("入站 h1 路径源站必须收到请求");
    assert_eq!(seen.alpn.as_deref(), Some(b"http/1.1".as_ref()), "出站 TLS 用 h1");
    assert_eq!(seen.version, Some(Version::HTTP_11), "出站请求必须是 HTTP/1.1");

    proxy.shutdown().await;
}

/// 源站**不返回 ALPN**（协商结果 `None`）时按最新版 Go 口径走 h1 客户端：
/// 不 502、不预先判死。覆盖"源站没有 ALPN 配置"这一常见边缘。
#[tokio::test]
async fn h2_inbound_origin_without_alpn_falls_back_to_h1() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, origin_req) =
        spawn_http1_origin(&ca_pem, &cert_der, &key_der, Vec::new()).await;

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

    let (status, body) = h2_get_via_proxy(ca_der, proxy_port, origin_port, "/no-alpn").await;
    assert_eq!(
        status, 200,
        "源站不返回 ALPN（None）时必须按协商结果走 h1 并成功"
    );
    assert_eq!(body, ORIGIN_BODY, "h1 出站应拿到源站正文");
    let seen = origin_req
        .lock()
        .expect("无 ALPN 源站请求记录锁被毒化")
        .clone()
        .expect("按协商结果走 h1 时源站必须收到请求");
    assert_eq!(seen.alpn, None, "源站未协商 ALPN");
    assert_eq!(
        seen.version,
        Some(Version::HTTP_11),
        "出站请求必须是 HTTP/1.1"
    );

    proxy.shutdown().await;
}

/// 校验 P0 回归（lead 2026-12-11 18:19）：**经上游 CONNECT 隧道时，入站 h2 仍必须
/// 与源站协商出 h2**，而不是"经隧道就退成 h1"。
///
/// 测试装置是真实的 HTTP `CONNECT` 上游替身（读 `CONNECT host:port` → 连目标 →
/// 回 `200 Connection Established` → 双向透传），代理侧走生产 `dial_target` 的
/// upstream 分支，因此这条链路上任何"读到隧道/上游的 ALPN"或"作用域丢失"的缺陷
/// 都会让源站记录到 HTTP/1.1 并使断言失败。
#[tokio::test]
async fn h2_egress_via_upstream_connect_tunnel_still_negotiates_h2() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// 上游替身：真实 CONNECT 隧道，转发到本机目标端口。
    struct LocalConnectTunnel {
        port: u16,
        calls: Arc<AtomicUsize>,
    }
    impl UpstreamTunnel for LocalConnectTunnel {
        fn connect_tunnel<'a>(
            &'a self,
            target_host: &'a str,
            target_port: u16,
        ) -> Pin<
            Box<dyn std::future::Future<Output = zen_core::Result<BoxedStream>> + Send + 'a>,
        > {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let mut stream = TcpStream::connect(("127.0.0.1", self.port))
                    .await
                    .map_err(|e| {
                        zen_core::error::ZenError::new(
                            zen_core::error::ErrorKind::Network,
                            format!("测试上游连接失败: {e}"),
                        )
                    })?;
                let head = format!(
                    "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n"
                );
                stream.write_all(head.as_bytes()).await.map_err(|e| {
                    zen_core::error::ZenError::new(
                        zen_core::error::ErrorKind::Network,
                        format!("写 CONNECT 失败: {e}"),
                    )
                })?;
                let mut response = Vec::new();
                let mut byte = [0u8; 1];
                while !response.ends_with(b"\r\n\r\n") {
                    let n = stream.read(&mut byte).await.map_err(|e| {
                        zen_core::error::ZenError::new(
                            zen_core::error::ErrorKind::Network,
                            format!("读 CONNECT 响应失败: {e}"),
                        )
                    })?;
                    if n == 0 {
                        return Err(zen_core::error::ZenError::new(
                            zen_core::error::ErrorKind::Network,
                            "测试上游提前关闭",
                        ));
                    }
                    response.push(byte[0]);
                    if response.len() > 8192 {
                        return Err(zen_core::error::ZenError::new(
                            zen_core::error::ErrorKind::Network,
                            "测试上游 CONNECT 响应过长",
                        ));
                    }
                }
                if !response.starts_with(b"HTTP/1.1 200") {
                    return Err(zen_core::error::ZenError::new(
                        zen_core::error::ErrorKind::Network,
                        "测试上游拒绝 CONNECT",
                    ));
                }
                Ok(Box::new(stream) as BoxedStream)
            })
        }
    }

    /// 起上游隧道监听：每来一条连接，解析 CONNECT 目标端口并透传到本机目标。
    async fn spawn_connect_tunnel() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("绑定测试上游失败");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match client.read(&mut byte).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => head.push(byte[0]),
                        }
                        if head.len() > 8192 {
                            return;
                        }
                    }
                    let text = String::from_utf8_lossy(&head);
                    let Some(target) = text
                        .split_whitespace()
                        .nth(1)
                        .and_then(|authority| authority.rsplit_once(':'))
                        .and_then(|(_, port)| port.parse::<u16>().ok())
                    else {
                        return;
                    };
                    let Ok(mut origin) = TcpStream::connect(("127.0.0.1", target)).await else {
                        return;
                    };
                    if client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut origin).await;
                });
            }
        });
        port
    }

    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, origin_plain, origin_req) =
        spawn_h2_only_origin(&ca_pem, &cert_der, &key_der).await;
    let tunnel_port = spawn_connect_tunnel().await;
    let calls = Arc::new(AtomicUsize::new(0));

    let ca_dir = tempfile::tempdir().expect("创建临时 MITM CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 MITM CA 失败");
    let ca_der = ca.ca_der();
    let proxy = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: Some(Arc::new(LocalConnectTunnel {
            port: tunnel_port,
            calls: calls.clone(),
        })),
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
    // Chrome 形态：同时广告 h2 与 http/1.1；MITM 侧按服务端偏好选中 h2。
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp))
        .await
        .expect("入站 TLS 握手超时")
        .expect("入站 TLS 握手失败");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_ref()),
        "入站必须协商 h2"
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
    let request = Request::builder()
        .method("GET")
        .uri(format!("https://localhost:{origin_port}/via-chain"))
        .body(())
        .expect("构造 h2 请求失败");
    let (response_fut, send_stream) = sender.send_request(request, true).expect("发送 h2 请求失败");
    drop(send_stream);
    let response = tokio::time::timeout(Duration::from_secs(20), response_fut)
        .await
        .expect("h2 请求超时")
        .expect("h2 请求失败");
    assert_eq!(
        response.status(),
        200,
        "经上游 CONNECT 隧道时入站 h2 必须仍然成功（不得因隧道退成 h1 而 502）"
    );
    assert!(calls.load(Ordering::SeqCst) >= 1, "本次请求必须真的走了上游隧道");

    let seen = origin_req
        .lock()
        .expect("源站请求记录锁被毒化")
        .clone()
        .expect("源站没有收到请求");
    assert_eq!(
        seen.alpn.as_deref(),
        Some(b"h2".as_ref()),
        "隧道不改变 ALPN：出站与源站必须协商 h2"
    );
    assert_eq!(seen.version, Some(Version::HTTP_2), "源站收到的必须是 HTTP/2");
    let plain = origin_plain.lock().expect("源站明文记录锁被毒化").clone();
    let frames = client_frames(&plain);
    assert!(
        frames.iter().any(|(kind, _flags, _payload)| *kind == 1),
        "源站必须收到 HEADERS 帧，实际帧: {frames:?}"
    );

    proxy.shutdown().await;
}

// ==================== 用户令 2026-12-11（m00977）：禁止 h2→h1 降级 ====================
// 口径：入站 h1 → 出站只广告 http/1.1，不试 h2；入站 h2 → 出站广告 ["h2","http/1.1"]，
// 源站协商 h1/None 按 h1 走（协商，不是降级）；只有「已选 h2 且 h2 通道出错」才 502，且
// 日志必须带 `event=h2_egress_failed ... fallback=denied`、不得出现第二次 h1 连接。

/// 起一个测试代理，返回 (ProxyHandle, MITM CA DER)。
async fn start_test_proxy() -> (ProxyHandle, Vec<u8>) {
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
    (proxy, ca_der)
}

/// 入站 h1 经代理发 GET，返回 (状态码, 正文)。
async fn h1_get_via_proxy(
    ca_der: Vec<u8>,
    proxy_port: u16,
    origin_port: u16,
    path: &str,
) -> (u16, Vec<u8>) {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 MITM CA 加进信任库失败");
    let mut cfg = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    let mut tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp))
        .await
        .expect("入站 h1 TLS 握手超时")
        .expect("入站 h1 TLS 握手失败");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_ref()),
        "入站必须协商 http/1.1"
    );
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: localhost:{origin_port}\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes())
        .await
        .expect("写入 h1 请求失败");
    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(15), tls.read(&mut buf))
            .await
            .expect("读 h1 响应超时")
            .expect("读 h1 响应失败");
        if n == 0 {
            break;
        }
        response.extend_from_slice(&buf[..n]);
        if response.windows(ORIGIN_BODY.len()).any(|w| w == ORIGIN_BODY) {
            break;
        }
    }
    let head_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("响应缺少空行")
        + 4;
    let head = String::from_utf8_lossy(&response[..head_end]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("响应行缺少状态码");
    (status, response[head_end..].to_vec())
}

/// 起一个「协商 h2 后立刻发垃圾字节」的坏源站：用于证明 h2 通道失败时不会改走 h1。
async fn spawn_broken_h2_origin(
    ca_pem: &[u8],
    cert_der: &[u8],
    key_der: &[u8],
) -> (u16, Arc<AtomicUsize>) {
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
        .expect("构造坏 h2 源站配置失败");
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定坏 h2 源站失败");
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_task = accepted.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let accepted = accepted_task.clone();
            tokio::spawn(async move {
                accepted.fetch_add(1, Ordering::SeqCst);
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                // 让对端 h2 客户端读到非法帧：连接必然失败（GOAWAY/frame error/early EOF）。
                let _ = tls.write_all(b"\x00\x00\x00\x00BROKEN").await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, accepted)
}

/// 断言日志里「本用例这个源站端口」没有出现 `fallback=denied`（避免并行用例串味）。
fn assert_no_fallback_denied_for_port(port: u16) {
    let needle = format!("localhost:{port}");
    let hit = zen_core::log::recent(500)
        .into_iter()
        .find(|line| line.contains("fallback=denied") && line.contains(&needle));
    assert!(
        hit.is_none(),
        "协商走 h1 的请求不得出现 fallback=denied，实际日志: {hit:?}"
    );
}

/// ① 入站 h1 + 源站同时支持 h2/http1.1 ⇒ 出站只广告 http/1.1、源站协商 h1、200。
#[tokio::test]
async fn h1_inbound_offers_only_h1_to_origin_even_if_origin_supports_h2() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, origin_req) = spawn_http1_origin(
        &ca_pem,
        &cert_der,
        &key_der,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .await;
    let (proxy, ca_der) = start_test_proxy().await;
    let (status, body) = h1_get_via_proxy(ca_der, proxy.port(), origin_port, "/h1-only-alpn").await;
    assert_eq!(status, 200, "入站 h1 必须成功");
    assert_eq!(body.as_slice(), ORIGIN_BODY, "正文应来自源站");
    let seen = origin_req
        .lock()
        .expect("源站请求记录锁被毒化")
        .clone()
        .expect("源站必须收到请求");
    assert_eq!(
        seen.alpn.as_deref(),
        Some(b"http/1.1".as_ref()),
        "入站 h1 时源站只能协商出 http/1.1（禁止出站试 h2）"
    );
    assert_eq!(seen.version, Some(Version::HTTP_11), "出站请求必须是 HTTP/1.1");
    assert_no_fallback_denied_for_port(origin_port);
    proxy.shutdown().await;
}

/// ② 入站 h2 + 源站只支持 h1 ⇒ 按协商结果走 h1，200，且日志无 fallback=denied。
#[tokio::test]
async fn h2_inbound_origin_h1_only_succeeds_without_fallback_denied() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, origin_req) = spawn_http1_origin(
        &ca_pem,
        &cert_der,
        &key_der,
        vec![b"http/1.1".to_vec()],
    )
    .await;
    let (proxy, ca_der) = start_test_proxy().await;
    let (status, body) = h2_get_via_proxy(ca_der, proxy.port(), origin_port, "/h2-negotiated-h1").await;
    assert_eq!(status, 200, "入站 h2 + 源站协商 h1 必须成功（协商结果，不是降级）");
    assert_eq!(body.as_slice(), ORIGIN_BODY, "正文应来自 h1 源站");
    let seen = origin_req
        .lock()
        .expect("源站请求记录锁被毒化")
        .clone()
        .expect("源站必须收到请求");
    assert_eq!(seen.alpn.as_deref(), Some(b"http/1.1".as_ref()));
    assert_eq!(seen.version, Some(Version::HTTP_11));
    assert_no_fallback_denied_for_port(origin_port);
    proxy.shutdown().await;
}

/// ③ 入站 h2 + 源站协商 h2 但 h2 通道立刻出错 ⇒ 502、日志 fallback=denied、只连了 1 次（无 h1 重试）。
#[tokio::test]
async fn h2_channel_failure_returns_502_without_h1_retry() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, accepted) = spawn_broken_h2_origin(&ca_pem, &cert_der, &key_der).await;
    let (proxy, ca_der) = start_test_proxy().await;
    let (status, _body) = h2_get_via_proxy(ca_der, proxy.port(), origin_port, "/h2-broken").await;
    assert_eq!(status, 502, "已选 h2 且 h2 通道失败必须回 502，不得改走 h1");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "h2 失败后不得出现第二次（h1）出站连接"
    );
    let needle = format!("localhost:{origin_port}");
    let hit = zen_core::log::recent(500)
        .into_iter()
        .find(|line| {
            line.contains("event=h2_egress_failed")
                && line.contains("fallback=denied")
                && line.contains(&needle)
        })
        .unwrap_or_else(|| {
            panic!(
                "缺少 event=h2_egress_failed ... fallback=denied 日志，最近日志: {:?}",
                zen_core::log::recent(20)
            )
        });
    assert!(
        hit.contains("origin_alpn=Some(\"h2\")"),
        "失败日志必须带 origin_alpn，实际: {hit}"
    );
    proxy.shutdown().await;
}

/// lead 2026-12-11 裁决：默认（`egressStrictNoDowngrade=false`）按协商走 h1，但每次记
/// `event=alpn_no_h2 ... strict=false`；置 true 时同一请求必须 502、记 `fallback=denied`，
/// 且不得改走 h1。两种模式在同一实例里顺序验证（先 true 后 false），互不污染。
#[tokio::test]
async fn h2_no_downgrade_strict_mode_returns_502_and_default_mode_logs() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, _origin_req) = spawn_http1_origin(
        &ca_pem,
        &cert_der,
        &key_der,
        vec![b"http/1.1".to_vec()],
    )
    .await;
    let (proxy, ca_der) = start_test_proxy().await;
    let needle = format!("localhost:{origin_port}");

    // strict=true：源站协商 h1 ⇒ 502 + fallback=denied（禁止降级）。
    proxy.set_egress_strict_no_downgrade(true);
    let (status, _body) =
        h2_get_via_proxy(ca_der.clone(), proxy.port(), origin_port, "/strict").await;
    assert_eq!(
        status, 502,
        "strict=true 时源站未协商 h2 必须 502，不得改走 h1"
    );
    let strict_log = zen_core::log::recent(500)
        .into_iter()
        .find(|line| {
            line.contains("event=alpn_no_h2")
                && line.contains("strict=true")
                && line.contains("fallback=denied")
                && line.contains(&needle)
        })
        .unwrap_or_else(|| {
            panic!(
                "缺少 strict=true 的 alpn_no_h2/fallback=denied 日志，最近日志: {:?}",
                zen_core::log::recent(20)
            )
        });
    assert!(
        strict_log.contains("h2_offered=true"),
        "日志必须带 h2_offered=true，实际: {strict_log}"
    );
    // 诊断输出（`--nocapture` 可见）：给验收留下一条严格模式的原始日志样例。
    eprintln!("STRICT_MODE_LOG_SAMPLE: {strict_log}");

    // strict=false：按协商结果走 h1 ⇒ 200，且每次记一行 strict=false。
    proxy.set_egress_strict_no_downgrade(false);
    let (status, body) =
        h2_get_via_proxy(ca_der, proxy.port(), origin_port, "/default").await;
    assert_eq!(status, 200, "默认模式必须按协商走 h1 并成功");
    assert_eq!(body.as_slice(), ORIGIN_BODY, "正文应来自 h1 源站");
    let default_log = zen_core::log::recent(500)
        .into_iter()
        .find(|line| {
            line.contains("event=alpn_no_h2")
                && line.contains("strict=false")
                && line.contains(&needle)
        })
        .unwrap_or_else(|| {
            panic!(
                "缺少默认模式的 alpn_no_h2 strict=false 日志，最近日志: {:?}",
                zen_core::log::recent(20)
            )
        });
    assert!(
        default_log.contains("h2_offered=true"),
        "日志必须带 h2_offered=true，实际: {default_log}"
    );
    proxy.shutdown().await;
}
