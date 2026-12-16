//! MITM 内层 ALPN 分派测试：真实 TLS 握手 + hyper 客户端端到端（全程离线）。
//!
//! 覆盖三项（对应本次功能缺口修复的验收）：
//! 1) `h2_only_client_negotiates_h2_and_reaches_filter`：客户端只提供 h2（修复前服务端只
//!    协商 http/1.1，握手会被 rustls 以 `no_application_protocol` 拒绝）→ 断言协商到 h2、
//!    请求真的进入 `handle_mitm_request` 并被过滤器看到（intercepted=true）；
//! 2) `http1_client_still_works`：只提供 http/1.1 的客户端仍走 h1（回归）；
//! 3) `client_without_alpn_falls_back_to_http1`：不发 ALPN 的客户端按 h1 服务（未协商分支）。
//!
//! 说明：过滤器替身对任何请求都返回 204，因此测试不会真的访问 example.com；
//! 代理与客户端都在 127.0.0.1 上完成，无外网依赖。

use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use zen_core::stats::Stats;
use zen_core::types::{FilterAction, ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::{BlockPage, FilterDecision, RequestFilter, TlsTerminator};

/// 把 `CertAuthority` 适配成代理要求的证书能力（生产侧对应 `app.rs` 的 `CaTls`）。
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

/// 过滤器替身：记录每个解密请求，并一律返回 204（拦截住，避免真的 dial example.com）。
struct RecordingFilter {
    seen: Mutex<Vec<(String, bool)>>,
}

impl RequestFilter for RecordingFilter {
    fn handle_request(&self, req: &mut ReqInfo) -> FilterDecision {
        self.seen
            .lock()
            .unwrap()
            .push((req.full_url(), req.intercepted));
        FilterDecision {
            action: Some(FilterAction::Block),
            rules: vec!["||example.com^".to_string()],
            redirect: None,
            block: Some(BlockPage {
                status: 204,
                body: Vec::new(),
                content_type: String::new(),
                headers: Vec::new(),
            }),
            modified: false,
        }
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

struct TestProxy {
    proxy: ProxyHandle,
    filter: Arc<RecordingFilter>,
    stats: Arc<Stats>,
    ca_der: Vec<u8>,
    /// 保持临时 CA 目录存活到测试结束（CA 已加载进内存，删除目录不影响，但留着最稳）。
    _ca_dir: tempfile::TempDir,
}

async fn start_proxy() -> TestProxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 CA 失败");
    let ca_der = ca.ca_der();
    let filter = Arc::new(RecordingFilter {
        seen: Mutex::new(Vec::new()),
    });
    let stats = Arc::new(Stats::new());
    let proxy = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: None,
        timeouts: Default::default(),
        filter: filter.clone(),
        stats: stats.clone(),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    TestProxy {
        proxy,
        filter,
        stats,
        ca_der,
        _ca_dir: ca_dir,
    }
}

/// 对代理发 `CONNECT example.com:443`，读到 200 后返回仍由 MITM 接管的 TCP 流。
async fn connect_tunnel(proxy_port: u16) -> TcpStream {
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    tcp.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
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
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "CONNECT 未返回 200: {text}"
    );
    tcp
}

/// 在隧道上做客户端 TLS 握手；`alpn` 决定客户端通告哪些协议（空切片 = 不发 ALPN）。
async fn tls_handshake(
    tcp: TcpStream,
    ca_der: Vec<u8>,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 CA 加进信任库失败");
    let mut config = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name =
        rustls::pki_types::ServerName::try_from("example.com").expect("非法测试域名");
    connector
        .connect(server_name, tcp)
        .await
        .expect("客户端 TLS 握手失败")
}

/// 收一个 204 空体响应，并断言过滤器记录的唯一一条解密请求。
async fn assert_blocked_by_filter(
    response: hyper::Response<hyper::body::Incoming>,
    filter: &RecordingFilter,
    expected_url: &str,
) {
    assert_eq!(response.status(), 204, "过滤器命中应返回 204");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("读响应体失败")
        .to_bytes();
    assert!(body.is_empty(), "204 不应有正文: {body:?}");
    let seen = filter.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![(expected_url.to_string(), true)],
        "handle_mitm_request 应把解密请求交给过滤器（intercepted=true）"
    );
}

#[tokio::test]
async fn h2_only_client_negotiates_h2_and_reaches_filter() {
    let TestProxy {
        proxy,
        filter,
        stats,
        ca_der,
        _ca_dir,
    } = start_proxy().await;

    let tcp = connect_tunnel(proxy.port()).await;
    let tls = tls_handshake(tcp, ca_der, &[b"h2"]).await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "只提供 h2 的客户端应协商到 h2（修复前此处握手失败）"
    );

    let (mut sender, conn) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tls),
    )
    .await
    .expect("h2 客户端握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = Request::builder()
        .method("GET")
        .uri("https://example.com/h2-test")
        .header("accept", "text/html")
        .body(Empty::<Bytes>::new())
        .expect("构造 h2 请求失败");
    let response = tokio::time::timeout(Duration::from_secs(10), sender.send_request(request))
        .await
        .expect("h2 请求超时（内层没有按 h2 服务）")
        .expect("h2 请求失败");

    assert_blocked_by_filter(response, &filter, "https://example.com/h2-test").await;
    // 统计计数与 h1 路径共用同一条 record_decision：h2 请求也必须被计入。
    assert!(
        stats.blocked.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "h2 路径命中的拦截必须计入 stats.blocked"
    );
    assert!(
        stats.requests_total.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "h2 路径的请求必须计入 stats.requests_total"
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn http1_client_still_works() {
    let TestProxy {
        proxy,
        filter,
        stats: _,
        ca_der,
        _ca_dir,
    } = start_proxy().await;

    let tcp = connect_tunnel(proxy.port()).await;
    let tls = tls_handshake(tcp, ca_der, &[b"http/1.1"]).await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"http/1.1"[..]),
        "只提供 http/1.1 的客户端应协商到 http/1.1"
    );

    let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(
        hyper_util::rt::TokioIo::new(tls),
    )
    .await
    .expect("http/1.1 客户端握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = Request::builder()
        .method("GET")
        .uri("/h1-test")
        .header("host", "example.com")
        .body(Empty::<Bytes>::new())
        .expect("构造 http/1.1 请求失败");
    let response = tokio::time::timeout(Duration::from_secs(10), sender.send_request(request))
        .await
        .expect("http/1.1 请求超时（内层 h1 路径不可用）")
        .expect("http/1.1 请求失败");

    assert_blocked_by_filter(response, &filter, "https://example.com/h1-test").await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn client_without_alpn_falls_back_to_http1() {
    let TestProxy {
        proxy,
        filter,
        stats: _,
        ca_der,
        _ca_dir,
    } = start_proxy().await;

    let tcp = connect_tunnel(proxy.port()).await;
    let tls = tls_handshake(tcp, ca_der, &[]).await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        None,
        "客户端未通告 ALPN 时服务端不应协商出协议"
    );

    // 未协商 → 必须回落到 h1 内层（与修复前行为一致）。
    let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(
        hyper_util::rt::TokioIo::new(tls),
    )
    .await
    .expect("未协商 ALPN 时 h1 客户端握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = Request::builder()
        .method("GET")
        .uri("/no-alpn-test")
        .header("host", "example.com")
        .body(Empty::<Bytes>::new())
        .expect("构造 http/1.1 请求失败");
    let response = tokio::time::timeout(Duration::from_secs(10), sender.send_request(request))
        .await
        .expect("未协商 ALPN 时请求超时（没有回落到 h1）")
        .expect("未协商 ALPN 时请求失败");

    assert_blocked_by_filter(response, &filter, "https://example.com/no-alpn-test").await;
    proxy.shutdown().await;
}

// ===========================================================================
// 2026-12-15 用户令（S-B3 首发预检 + 按域名内存缓存）产品级测试
//
// 全部离线：本地回环 TLS 源站（rcgen 测试 CA，经 SSL_CERT_FILE 注入出站校验，
// 与 h2_egress_test.rs 同法）＋经 CONNECT 的本地代理；主机一律用 `localhost`
// （可回环解析，**不解析/不连接任何真实域名**；真实域名的路由映射由 harness 的
// 本地上游代理完成，见 S-B3 对拍）。
// 覆盖验收 ①–⑥：h1-only 首发即 http/1.1 且首请求复用预检流；h2 源站首发即 h2；
// 二次连接无预检；并发 singleflight=1；失败/超时回退固定 ALPN 且不写负缓存；
// 缓存与 offered 不相交不收窄；无 ALPN 源站按 http/1.1 对齐；预检关闭保持旧行为。
// ===========================================================================

/// 本地源站指纹：TLS 握手次数/协商 ALPN/请求数与首个 h1 请求头原文。
#[derive(Default)]
struct OriginStats {
    /// TLS 握手成功次数（预检握手也计入；用于断言「首请求复用、二次连接不再预检」）。
    tls_accepts: AtomicUsize,
    /// 收到的 HTTP 请求数（h1 请求或 h2 流）。
    requests: AtomicUsize,
    /// 每次 TLS 握手协商出的 ALPN（`none`＝未协商）。
    alpns: Mutex<Vec<String>>,
    /// 首个 h1 请求头原始字节（request line + headers + 结尾 CRLFCRLF）。
    first_request: Mutex<Option<Vec<u8>>>,
}

#[derive(Clone, Copy, Debug)]
enum OriginKind {
    /// 源站只接受 HTTP/1.1（ALPN = ["http/1.1"]）。
    H1Only,
    /// 源站支持 h2 + http/1.1（hyper HTTP/2 服务）。
    H2Capable,
    /// 源站不配置 ALPN（TLS 握手不选协议，按 h1 回包）。
    NoAlpn,
}

struct Origin {
    port: u16,
    stats: Arc<OriginStats>,
    _task: tokio::task::JoinHandle<()>,
}

/// 测试源站叶证书 SAN：只用 `localhost`（离线、不触达任何真实域名）。
fn local_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CA: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    CA.get_or_init(|| {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("生成 CA 私钥失败");
        let mut ca_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA 参数失败");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "zen-net S-B3 预检测试 CA");
        let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key)
            .expect("自签测试 CA 失败");
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("生成叶证书私钥失败");
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("叶证书参数失败");
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf = leaf_params
            .signed_by(&leaf_key, &ca)
            .expect("签发叶证书失败");
        let pem = ca.pem().into_bytes();
        let mut file = tempfile::NamedTempFile::new().expect("创建临时 CA 文件失败");
        file.write_all(&pem).expect("写临时 CA 文件失败");
        file.flush().expect("刷临时 CA 文件失败");
        let (_kept, path) = file.keep().expect("保留临时 CA 文件失败");
        std::env::set_var("SSL_CERT_FILE", path);
        (pem, leaf.der().to_vec(), leaf_key.serialize_der())
    })
}

/// 起一个本地 TLS 源站（随机端口）。
async fn spawn_origin(kind: OriginKind) -> Origin {
    let (_, cert_der, key_der) = local_ca();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key_der.clone()),
    );
    let mut cfg = zen_net::tls::server_config_builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
            key,
        )
        .expect("构造源站 TLS 配置失败");
    cfg.alpn_protocols = match kind {
        OriginKind::H1Only => vec![b"http/1.1".to_vec()],
        OriginKind::H2Capable => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        OriginKind::NoAlpn => Vec::new(),
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    let stats = Arc::new(OriginStats::default());
    let stats_task = stats.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let stats = stats_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                stats.tls_accepts.fetch_add(1, Ordering::SeqCst);
                let alpn = tls
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .unwrap_or_else(|| "none".to_string());
                stats.alpns.lock().unwrap().push(alpn.clone());
                match kind {
                    OriginKind::H2Capable if alpn == "h2" => {
                        serve_h2_origin(tls, stats.clone()).await
                    }
                    _ => serve_h1_origin(tls, stats.clone()).await,
                }
            });
        }
    });
    Origin {
        port,
        stats,
        _task: task,
    }
}

/// h1 源站：读请求头（按 Content-Length 读掉正文），回 200 `ok`；支持 keep-alive。
async fn serve_h1_origin(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    stats: Arc<OriginStats>,
) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match tls.read(&mut tmp).await {
                Ok(0) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => return,
            }
        };
        let head: Vec<u8> = buf.drain(..head_end).collect();
        stats.requests.fetch_add(1, Ordering::SeqCst);
        {
            let mut first = stats.first_request.lock().unwrap();
            if first.is_none() {
                *first = Some(head.clone());
            }
        }
        let text = String::from_utf8_lossy(&head);
        let mut content_length = 0usize;
        let mut close = false;
        for line in text.split("\r\n").skip(1) {
            let lower = line.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                content_length = v.trim().parse().unwrap_or(0);
            }
            if let Some(v) = lower.strip_prefix("connection:") {
                close = v.contains("close");
            }
        }
        while buf.len() < content_length {
            match tls.read(&mut tmp).await {
                Ok(0) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => return,
            }
        }
        buf.drain(..content_length);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: {}\r\n\r\nok",
            if close { "close" } else { "keep-alive" }
        );
        if tls.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        let _ = tls.flush().await;
        if close {
            return;
        }
    }
}

/// h2 源站：hyper HTTP/2 服务，每个流回 200 `h2-ok`。
async fn serve_h2_origin(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    stats: Arc<OriginStats>,
) {
    let service = hyper::service::service_fn(move |_req: Request<hyper::body::Incoming>| {
        let stats = stats.clone();
        async move {
            stats.requests.fetch_add(1, Ordering::SeqCst);
            Ok::<_, std::convert::Infallible>(
                hyper::Response::builder()
                    .status(200)
                    .body(Full::new(Bytes::from_static(b"h2-ok")))
                    .expect("构造 h2 源站响应失败"),
            )
        }
    });
    let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
        .timer(hyper_util::rt::TokioTimer::new())
        .serve_connection(TokioIo::new(tls), service)
        .await;
}

/// 代理侧过滤器替身：一律放行（请求真正转发到本地源站）。
struct PassThroughFilter;

impl RequestFilter for PassThroughFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

struct PreflightProxy {
    proxy: ProxyHandle,
    ca_der: Vec<u8>,
    _ca_dir: tempfile::TempDir,
}

/// 起一个开启/关闭 ALPN 预检的代理（`alpn_preflight` 由调用方给）。
async fn start_preflight_proxy(alpn_preflight: Option<Duration>) -> PreflightProxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 CA 失败");
    let ca_der = ca.ca_der();
    let proxy = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: None,
        timeouts: Timeouts {
            alpn_preflight,
            ..Default::default()
        },
        filter: Arc::new(PassThroughFilter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    PreflightProxy {
        proxy,
        ca_der,
        _ca_dir: ca_dir,
    }
}

/// 对代理发 `CONNECT host:port`，读到 200 后返回仍由 MITM 接管的 TCP 流。
async fn connect_tunnel_to(proxy_port: u16, host: &str, port: u16) -> TcpStream {
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let target = format!("{host}:{port}");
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
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "CONNECT 未返回 200: {text}"
    );
    tcp
}

/// 在隧道上做客户端 TLS 握手（指定 SNI 与 ALPN offered）。
async fn tls_handshake_to(
    tcp: TcpStream,
    ca_der: Vec<u8>,
    server_name: &str,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 CA 加进信任库失败");
    let mut config = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name =
        rustls::pki_types::ServerName::try_from(server_name.to_string()).expect("非法测试域名");
    connector
        .connect(server_name, tcp)
        .await
        .expect("客户端 TLS 握手失败")
}

/// 读一个 h1 响应（按 Content-Length 读满），返回整段文本（头 + 体）。
async fn read_h1_response<S: tokio::io::AsyncRead + Unpin>(io: &mut S) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
            let cl = head
                .lines()
                .find_map(|l| {
                    l.strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if buf.len() >= pos + 4 + cl {
                return String::from_utf8_lossy(&buf).into_owned();
            }
        }
        let n = io.read(&mut tmp).await.expect("读响应失败");
        assert!(n > 0, "连接在响应完成前关闭");
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// ① h1-only 源站：首发即两端一致（浏览器侧 http/1.1），首请求复用预检流（源站 TLS=1），
/// 请求真的到源站且 Host 原值保留。
#[tokio::test]
async fn preflight_h1_only_origin_aligns_browser_to_http11_and_reuses_stream() {
    let _ = local_ca();
    let origin = spawn_origin(OriginKind::H1Only).await;
    let p = start_preflight_proxy(Some(Duration::from_millis(500))).await;

    let tcp = connect_tunnel_to(p.proxy.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(
        tcp,
        p.ca_der.clone(),
        "localhost",
        &[b"h2", b"http/1.1"],
    )
    .await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"http/1.1"[..]),
        "h1-only 源站：浏览器侧必须被对齐到 http/1.1（首发即一致）"
    );

    tls.write_all(
        b"GET /first HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("写请求失败");
    let resp = read_h1_response(&mut tls).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "首请求应返回 200: {resp}"
    );
    assert!(resp.ends_with("ok"), "响应体应为 ok: {resp}");

    assert_eq!(
        origin.stats.tls_accepts.load(Ordering::SeqCst),
        1,
        "预检握手应被首个真实请求复用（源站 TLS accept 应=1，不是 2）"
    );
    assert_eq!(
        origin.stats.requests.load(Ordering::SeqCst),
        1,
        "源站应只收到 1 个请求"
    );
    let first = origin
        .stats
        .first_request
        .lock()
        .unwrap()
        .clone()
        .expect("源站未收到请求");
    let first_text = String::from_utf8_lossy(&first);
    assert!(
        first_text.starts_with("GET /first HTTP/1.1\r\n"),
        "源站应收到 h1 请求: {first_text}"
    );
    assert!(
        first_text.to_ascii_lowercase().contains("host: localhost\r\n"),
        "Host 头应保留原值（头名大小写由后续 S-B1.1 原样发送解决，这里只断言值）: {first_text}"
    );
    p.proxy.shutdown().await;
}

/// ② h2 源站：首发即协商 h2，且首请求走 h2 出站并复用预检流（源站 TLS=1）。
#[tokio::test]
async fn preflight_h2_origin_keeps_browser_h2_and_reuses_stream() {
    let _ = local_ca();
    let origin = spawn_origin(OriginKind::H2Capable).await;
    let p = start_preflight_proxy(Some(Duration::from_millis(500))).await;

    let tcp = connect_tunnel_to(p.proxy.port(), "localhost", origin.port).await;
    let tls = tls_handshake_to(
        tcp,
        p.ca_der.clone(),
        "localhost",
        &[b"h2", b"http/1.1"],
    )
    .await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "h2 源站：浏览器侧应协商 h2"
    );

    let (mut sender, conn) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(tls),
    )
    .await
    .expect("h2 客户端握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = Request::builder()
        .method("GET")
        .uri("https://localhost/h2-preflight")
        .body(Empty::<Bytes>::new())
        .expect("构造 h2 请求失败");
    let response = tokio::time::timeout(Duration::from_secs(10), sender.send_request(request))
        .await
        .expect("h2 请求超时")
        .expect("h2 请求失败");
    assert_eq!(response.status(), 200, "h2 出站请求应得 200");
    let body = response
        .into_body()
        .collect()
        .await
        .expect("读 h2 响应体失败")
        .to_bytes();
    assert_eq!(&body[..], b"h2-ok", "h2 响应体应为 h2-ok");

    assert_eq!(
        origin.stats.tls_accepts.load(Ordering::SeqCst),
        1,
        "h2 首请求也应复用预检流（源站 TLS accept=1）"
    );
    assert_eq!(origin.stats.requests.load(Ordering::SeqCst), 1);
    p.proxy.shutdown().await;
}

/// ③ 同域名第二次连接：缓存命中，不再向源站做预检握手（源站 TLS 仍=1）。
#[tokio::test]
async fn cache_hit_skips_preflight_on_second_connection() {
    let _ = local_ca();
    let origin = spawn_origin(OriginKind::H1Only).await;
    let p = start_preflight_proxy(Some(Duration::from_millis(500))).await;

    for round in 0..2 {
        let tcp = connect_tunnel_to(p.proxy.port(), "localhost", origin.port).await;
        let tls = tls_handshake_to(
            tcp,
            p.ca_der.clone(),
            "localhost",
            &[b"h2", b"http/1.1"],
        )
        .await;
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(&b"http/1.1"[..]),
            "第 {} 次连接都应协商 http/1.1",
            round + 1
        );
    }
    assert_eq!(
        origin.stats.tls_accepts.load(Ordering::SeqCst),
        1,
        "缓存命中后第二次连接不应再拨源站（源站 TLS accept 应保持 1）"
    );
    assert_eq!(origin.stats.requests.load(Ordering::SeqCst), 0);
    p.proxy.shutdown().await;
}

/// ④ 同域名并发：singleflight，8 条连接同时 CONNECT 只做 1 次预检握手，全部对齐 http/1.1。
#[tokio::test]
async fn concurrent_connect_same_host_singleflight_one_preflight() {
    let _ = local_ca();
    let origin = spawn_origin(OriginKind::H1Only).await;
    let p = start_preflight_proxy(Some(Duration::from_millis(500))).await;
    let proxy_port = p.proxy.port();
    let origin_port = origin.port;
    let ca_der = p.ca_der.clone();

    let mut handles = Vec::new();
    for _ in 0..8 {
        let ca_der = ca_der.clone();
        handles.push(tokio::spawn(async move {
            let tcp = connect_tunnel_to(proxy_port, "localhost", origin_port).await;
            let tls = tls_handshake_to(
                tcp,
                ca_der,
                "localhost",
                &[b"h2", b"http/1.1"],
            )
            .await;
            tls.get_ref().1.alpn_protocol().map(|p| p.to_vec())
        }));
    }
    for handle in handles {
        let selected = handle.await.expect("并发连接任务失败");
        assert_eq!(
            selected.as_deref(),
            Some(&b"http/1.1"[..]),
            "并发同域名的每条连接都应命中 http/1.1"
        );
    }
    assert_eq!(
        origin.stats.tls_accepts.load(Ordering::SeqCst),
        1,
        "并发同域名 singleflight 应只做 1 次预检握手（源站 TLS accept=1）"
    );
    p.proxy.shutdown().await;
}

/// ⑤ 预检失败（源站一接就断，TLS 握手失败）：回退固定列表 [h2,http/1.1]（浏览器选 h2），
/// 且不写负缓存——第二次连接仍会重试预检（源站 accept=2），不把它当已学到的结论。
#[tokio::test]
async fn preflight_failure_falls_back_to_fixed_alpn_without_negative_cache() {
    let _ = local_ca();
    // 一接就断的「坏源站」：accept 后立刻关 TCP，预检 TLS 握手必然失败。
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定坏源站失败");
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_task = accepts.clone();
    let _bad = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            accepts_task.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        }
    });

    let p = start_preflight_proxy(Some(Duration::from_millis(500))).await;
    for round in 0..2 {
        let tcp = connect_tunnel_to(p.proxy.port(), "localhost", port).await;
        let tls = tls_handshake_to(
            tcp,
            p.ca_der.clone(),
            "localhost",
            &[b"h2", b"http/1.1"],
        )
        .await;
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(&b"h2"[..]),
            "第 {} 次连接：预检失败应回退固定列表 [h2,http/1.1]（服务端偏好 h2）",
            round + 1
        );
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        2,
        "失败不写负缓存：第二次连接应再次尝试预检（坏源站 accept 应=2）"
    );
    p.proxy.shutdown().await;
}

/// ⑤-b 预检超时（源站接上但永不回 ServerHello）：到点回退固定列表，不无限等。
#[tokio::test]
async fn preflight_timeout_falls_back_to_fixed_alpn() {
    let _ = local_ca();
    // 只 accept 不回包的「僵死源站」：持有连接直到测试结束。
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定僵死源站失败");
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_task = accepts.clone();
    let _stall = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            accepts_task.fetch_add(1, Ordering::SeqCst);
            held.push(sock);
        }
    });

    let p = start_preflight_proxy(Some(Duration::from_millis(200))).await;
    let tcp = connect_tunnel_to(p.proxy.port(), "localhost", port).await;
    let started = Instant::now();
    let tls = tls_handshake_to(
        tcp,
        p.ca_der.clone(),
        "localhost",
        &[b"h2", b"http/1.1"],
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "预检超时应回退固定列表 [h2,http/1.1]（服务端偏好 h2），不能把浏览器挂死或断连"
    );
    assert!(
        elapsed >= Duration::from_millis(150),
        "应等满预检超时（200ms）后才放行浏览器握手，实测 {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "预检超时收口应≈配置值而非无限等，实测 {elapsed:?}"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 1, "应只发起 1 次预检连接");
    p.proxy.shutdown().await;
}

/// 缓存按 offered 画像隔离（2026-12-17 fidelity 审计修复）：第二个只 offered `[h2]` 的客户端
/// 不会命中 `[h2,http/1.1]` 画像的 h1 缓存，也不会被收窄成 http/1.1；它会先独立预检
/// （H1Only 源站与其无交集 → 预检失败、不计成功 accept），再回退固定列表由客户端选 h2。
#[tokio::test]
async fn cache_hit_offer_mismatch_does_not_narrow() {
    let _ = local_ca();
    let origin = spawn_origin(OriginKind::H1Only).await;
    let p = start_preflight_proxy(Some(Duration::from_millis(500))).await;

    // 第一次：浏览器 offered [h2, http/1.1] → 预检得到 http/1.1 并写缓存。
    let tcp = connect_tunnel_to(p.proxy.port(), "localhost", origin.port).await;
    let tls = tls_handshake_to(
        tcp,
        p.ca_der.clone(),
        "localhost",
        &[b"h2", b"http/1.1"],
    )
    .await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

    // 第二次：浏览器只 offered [h2] → 另一画像 → 重新预检失败（无交集）→ 固定回退 → 客户端选 h2。
    let tcp = connect_tunnel_to(p.proxy.port(), "localhost", origin.port).await;
    let tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"h2"]).await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "缓存与 offered 不相交时应回退固定列表（不能硬收窄成 http/1.1 导致握手失败）"
    );
    assert_eq!(
        origin.stats.tls_accepts.load(Ordering::SeqCst),
        1,
        "H1Only 源站只成功接受第一画像的预检；第二画像 [h2] 的预检因无交集被拒，不计成功 accept"
    );
    let logs = zen_core::log::recent(2000);
    assert!(
        logs.iter().any(|l| {
            l.contains("event=alpn_preflight_failed")
                && l.contains(&format!("host=localhost:{}", origin.port))
        }),
        "第二画像必须独立发起预检并如实记录失败（不能命中第一画像的 h1 缓存）；日志尾部={:#?}",
        logs.iter().rev().take(8).collect::<Vec<_>>()
    );
    p.proxy.shutdown().await;
}

/// 无 ALPN 源站：预检得知源站未选协议（＝HTTP/1.1），浏览器侧对齐 http/1.1 且首请求复用预检流。
#[tokio::test]
async fn no_alpn_origin_aligns_browser_to_http11() {
    let _ = local_ca();
    let origin = spawn_origin(OriginKind::NoAlpn).await;
    let p = start_preflight_proxy(Some(Duration::from_millis(500))).await;

    let tcp = connect_tunnel_to(p.proxy.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(
        tcp,
        p.ca_der.clone(),
        "localhost",
        &[b"h2", b"http/1.1"],
    )
    .await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"http/1.1"[..]),
        "源站不选 ALPN（按 h1 回包）时，浏览器侧应对齐 http/1.1"
    );
    tls.write_all(b"GET /noalpn HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("写请求失败");
    let resp = read_h1_response(&mut tls).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "应返回 200: {resp}");
    assert_eq!(
        origin.stats.tls_accepts.load(Ordering::SeqCst),
        1,
        "无 ALPN 源站也应复用预检流（源站 TLS accept=1）"
    );
    assert_eq!(origin.stats.requests.load(Ordering::SeqCst), 1);
    p.proxy.shutdown().await;
}

/// 预检关闭（库/测试默认 `Timeouts::default()`）：行为与改动前一致——固定列表（浏览器选 h2），
/// 且完全不拨源站（无预检握手）。
#[tokio::test]
async fn preflight_disabled_keeps_fixed_alpn_and_no_dial() {
    let _ = local_ca();
    let origin = spawn_origin(OriginKind::H1Only).await;
    let p = start_preflight_proxy(None).await;

    let tcp = connect_tunnel_to(p.proxy.port(), "localhost", origin.port).await;
    let tls = tls_handshake_to(
        tcp,
        p.ca_der.clone(),
        "localhost",
        &[b"h2", b"http/1.1"],
    )
    .await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "预检关闭时应保持旧行为（固定 [h2,http/1.1]，浏览器选 h2）"
    );
    assert_eq!(
        origin.stats.tls_accepts.load(Ordering::SeqCst),
        0,
        "预检关闭时不应向源站发起任何预检握手"
    );
    p.proxy.shutdown().await;
}

/// 2026-12-17 fidelity 审计：ALPN 结论缓存不能跨浏览器 offered 画像复用。
/// h1-only 客户端先访问支持 h2 的源站时，只探测到 http/1.1；随后 Chrome 形态客户端
/// offered `[h2, http/1.1]` 必须重新预检并拿到 h2，不能命中弱结论被收窄成 h1。
#[tokio::test]
async fn profile_scoped_cache_h1_only_client_does_not_narrow_h2_browser() {
    let _ = local_ca();
    let origin = spawn_origin(OriginKind::H2Capable).await;
    let p = start_preflight_proxy(Some(Duration::from_millis(500))).await;

    // 第一连接：只 offered http/1.1 的客户端。预检/转发只能得到 h1。
    let tcp = connect_tunnel_to(p.proxy.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"http/1.1"[..]),
        "h1-only 客户端只能协商 http/1.1"
    );
    tls.write_all(b"GET /h1-profile HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("写 h1 请求失败");
    let resp = read_h1_response(&mut tls).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "h1 请求应返回 200: {resp}");
    assert_eq!(
        origin.stats.tls_accepts.load(Ordering::SeqCst),
        1,
        "首连接只应有一次源站预检握手（并被真实请求复用）"
    );

    // 第二连接：Chrome 形态 offered [h2, http/1.1]。源站支持 h2 → 必须重新预检并收窄到 h2。
    let tcp = connect_tunnel_to(p.proxy.port(), "localhost", origin.port).await;
    let tls = tls_handshake_to(
        tcp,
        p.ca_der.clone(),
        "localhost",
        &[b"h2", b"http/1.1"],
    )
    .await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "h1-only 客户端探出的 http/1.1 弱结论不得收窄 Chrome 形态客户端；应重新预检得到 h2"
    );
    // 源站 accept 计数在 TLS 1.3 服务端收到 client Finished 后才自增；浏览器侧握手完成
    // 可能早于源站任务落计数，给一个短等待窗口再断言（不是放宽预期，最终必须为 2）。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while origin.stats.tls_accepts.load(Ordering::SeqCst) < 2
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        origin.stats.tls_accepts.load(Ordering::SeqCst),
        2,
        "不同 offered 画像应各自预检一次（h1-only 一次 + Chrome 一次）"
    );
    assert_eq!(
        origin.stats.alpns.lock().unwrap().as_slice(),
        &["http/1.1".to_string(), "h2".to_string()],
        "源站应按画像如实协商：先 h1，后 h2"
    );
    p.proxy.shutdown().await;
}
