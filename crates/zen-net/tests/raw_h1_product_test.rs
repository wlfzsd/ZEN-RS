//! S-B1.0 产品级回环测试：入站 h1 原始头捕获（只记录、不改出站）。
//!
//! 全程 127.0.0.1 离线：本地 TLS h1 源站 + 代理（ALPN 预检关闭，走既有重建出站路径），
//! 客户端先用 `CONNECT localhost:<port>` 建隧道，再在 TLS 内层发真实 h1 请求；断言
//! `raw_head_captured` / `raw_head_tainted` 日志（`zen_core::log::recent` 内存环）与源站
//! 收包计数，证明：
//! 1) 同连接多请求各取各的原始头（FIFO 不错位），`Content-Length` body 被正确跳过；
//! 2) 重复头/大小写/请求目标原样捕获（仅在日志体现长度/framing/目标路径，不记头值）；
//! 3) chunked 头入队后 taint，后续请求不再捕获，对齐 `raw_head_spec.md` §1.2。
//!
//! 边界：只验证捕获（日志/计数），出站字节是否保持原样由 S-B1.1 的测试与 harness 对拍判。

use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use http::{HeaderName, HeaderValue};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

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

struct Proxy {
    handle: ProxyHandle,
    ca_der: Vec<u8>,
    _ca_dir: tempfile::TempDir,
}

/// 起代理：ALPN 预检关闭（`Timeouts::default()`），走 S-B3 之前既有的固定协议重建出站路径。
async fn start_proxy() -> Proxy {
    start_proxy_with(Timeouts::default()).await
}

async fn start_proxy_with(timeouts: Timeouts) -> Proxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 CA 失败");
    let ca_der = ca.ca_der();
    let handle = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: None,
        timeouts,
        filter: Arc::new(PassThroughFilter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    Proxy {
        handle,
        ca_der,
        _ca_dir: ca_dir,
    }
}

/// 2026-12-16 用户令（m02490 动态化收尾）：带自定义过滤器的代理（D2/D3 原始头与过滤器改动交互）。
async fn start_proxy_filtered(filter: Arc<dyn RequestFilter>) -> Proxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 CA 失败");
    let ca_der = ca.ca_der();
    let handle = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: None,
        timeouts: Timeouts::default(),
        filter,
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    Proxy {
        handle,
        ca_der,
        _ca_dir: ca_dir,
    }
}

/// 过滤替身（m02490 动态化收尾）：按路径删头/改 Cookie/新增头，验证过滤器结果在
/// 原字节重放（可原地表达）与重建回退（不可表达）两条路径都生效。
struct HeaderMutFilter;

impl RequestFilter for HeaderMutFilter {
    fn handle_request(&self, req: &mut ReqInfo) -> FilterDecision {
        match req.url.path() {
            "/dyn_filter_raw" => {
                req.headers.remove("x-remove-me");
                if req.headers.contains_key("cookie") {
                    req.headers.insert(
                        HeaderName::from_static("cookie"),
                        HeaderValue::from_static("replaced=1; b=2"),
                    );
                }
            }
            "/dyn_filter_raw_simple" => {
                req.headers.remove("x-remove-me");
                if req.headers.contains_key("cookie") {
                    req.headers.insert(
                        HeaderName::from_static("cookie"),
                        HeaderValue::from_static("replaced=2"),
                    );
                }
            }
            "/dyn_filter_add" => {
                req.headers.insert(
                    HeaderName::from_static("x-added"),
                    HeaderValue::from_static("yes"),
                );
            }
            "/dyn_filter_rm" => {
                req.headers.remove("x-remove-me");
            }
            _ => {}
        }
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// 过滤替身（m03973）：改写 URL（同 authority 去参数）——验证写侧只重写请求行、头行仍原样重放；
/// 若同时新增头（不可原地表达）则回退重建，请求行/头按过滤器结果与入站原序输出。
struct UrlRewriteFilter;

impl RequestFilter for UrlRewriteFilter {
    fn handle_request(&self, req: &mut ReqInfo) -> FilterDecision {
        match req.url.path() {
            "/dyn_url_rewrite" => {
                req.url.set_query(Some("keep=1"));
            }
            "/dyn_url_rewrite_add" => {
                req.url.set_query(Some("keep=1"));
                req.headers.insert(
                    HeaderName::from_static("x-added"),
                    HeaderValue::from_static("yes"),
                );
            }
            _ => {}
        }
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// 明文 HTTP 源站（D4）：只处理无 body 请求、记录原始请求头、回 200 `ok` 后关闭连接。
async fn spawn_plain_origin() -> Origin {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定明文源站失败");
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(AtomicUsize::new(0));
    let requests_task = requests.clone();
    let connections = Arc::new(AtomicUsize::new(0));
    let connections_task = connections.clone();
    let records = Arc::new(Mutex::new(Vec::new()));
    let records_task = records.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            connections_task.fetch_add(1, Ordering::SeqCst);
            let requests = requests_task.clone();
            let records = records_task.clone();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    match tcp.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                    return;
                };
                let head: Vec<u8> = buf[..pos + 4].to_vec();
                requests.fetch_add(1, Ordering::SeqCst);
                records.lock().unwrap().push(OriginRecord {
                    head,
                    trailers: Vec::new(),
                    body_len: 0,
                    body_sum: 0,
                });
                let _ = tcp
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tcp.flush().await;
            });
        }
    });
    Origin {
        port,
        requests,
        connections,
        records,
        _task: task,
    }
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
            .push(rcgen::DnType::CommonName, "zen-net S-B1.0 捕获测试 CA");
        let ca =
            rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).expect("自签测试 CA 失败");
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

/// 源站侧一次请求的原始记录（S-B1.1 断言出站字节用）。
#[derive(Clone)]
struct OriginRecord {
    head: Vec<u8>,
    trailers: Vec<u8>,
    body_len: usize,
    body_sum: u64,
}

struct Origin {
    port: u16,
    requests: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    records: Arc<Mutex<Vec<OriginRecord>>>,
    _task: tokio::task::JoinHandle<()>,
}

/// 本地 TLS h1 源站：keep-alive；支持 Content-Length 与 chunked 请求体；回 200 `ok`。
async fn spawn_h1_origin() -> Origin {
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
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(AtomicUsize::new(0));
    let requests_task = requests.clone();
    let connections = Arc::new(AtomicUsize::new(0));
    let connections_task = connections.clone();
    let records = Arc::new(Mutex::new(Vec::new()));
    let records_task = records.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            connections_task.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let requests = requests_task.clone();
            let records = records_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                serve_origin(tls, requests, records).await;
            });
        }
    });
    Origin {
        port,
        requests,
        connections,
        records,
        _task: task,
    }
}

async fn serve_origin(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    requests: Arc<AtomicUsize>,
    records: Arc<Mutex<Vec<OriginRecord>>>,
) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = |buf: &Vec<u8>| -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
    };
    loop {
        let head_end = loop {
            if let Some(pos) = head_end(&buf) {
                break pos;
            }
            match tls.read(&mut tmp).await {
                Ok(0) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => return,
            }
        };
        let head: Vec<u8> = buf.drain(..head_end).collect();
        requests.fetch_add(1, Ordering::SeqCst);
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let mut content_length = 0usize;
        let mut chunked = false;
        let mut close = false;
        for line in text.split("\r\n").skip(1) {
            if let Some(v) = line.strip_prefix("content-length:") {
                content_length = v.trim().parse().unwrap_or(0);
            }
            if let Some(v) = line.strip_prefix("transfer-encoding:") {
                chunked = v.contains("chunked");
            }
            if let Some(v) = line.strip_prefix("connection:") {
                close = v.contains("close");
            }
        }
        let mut body_len = 0usize;
        let mut body_sum = 0u64;
        let mut trailers: Vec<u8> = Vec::new();
        if chunked {
            // 逐块读完（含 trailer 区）：`0\r\n` 后的行原样记下来（S-B1.1 trailers 断言）。
            loop {
                let line_end = loop {
                    if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                        break pos;
                    }
                    match tls.read(&mut tmp).await {
                        Ok(0) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        Err(_) => return,
                    }
                };
                let line = String::from_utf8_lossy(&buf[..line_end])
                    .trim()
                    .to_string();
                let size = usize::from_str_radix(
                    line.split(';').next().unwrap_or("0").trim(),
                    16,
                )
                .unwrap_or(0);
                buf.drain(..line_end + 2);
                if size == 0 {
                    if buf.starts_with(b"\r\n") {
                        buf.drain(..2);
                    } else {
                        let end = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                            match tls.read(&mut tmp).await {
                                Ok(0) => return,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                Err(_) => return,
                            }
                        };
                        trailers = buf[..end].to_vec();
                        buf.drain(..end + 4);
                    }
                    break;
                }
                while buf.len() < size + 2 {
                    match tls.read(&mut tmp).await {
                        Ok(0) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        Err(_) => return,
                    }
                }
                body_len += size;
                body_sum += buf[..size].iter().map(|&b| b as u64).sum::<u64>();
                buf.drain(..size + 2);
            }
        } else {
            while buf.len() < content_length {
                match tls.read(&mut tmp).await {
                    Ok(0) => return,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(_) => return,
                }
            }
            body_len = content_length;
            body_sum = buf[..content_length]
                .iter()
                .map(|&b| b as u64)
                .sum::<u64>();
            buf.drain(..content_length);
        }
        records.lock().unwrap().push(OriginRecord {
            head,
            trailers,
            body_len,
            body_sum,
        });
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

/// 对代理发 `CONNECT localhost:<port>`，读到 200 后返回仍由 MITM 接管的 TCP 流。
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

/// 在内存日志环里找含 `event=raw_head_captured` 且含指定 `target=` 的行（测试各自用唯一路径）。
fn captured_lines() -> Vec<String> {
    zen_core::log::recent(2000)
        .into_iter()
        .filter(|line| line.contains("event=raw_head_captured"))
        .collect()
}

fn tainted_lines() -> Vec<String> {
    zen_core::log::recent(2000)
        .into_iter()
        .filter(|line| line.contains("event=raw_head_tainted"))
        .collect()
}

/// ① 同连接 3 个请求（含 query、重复头、CL body）：各取各的原始头，长度/framing/目标原样；
/// 日志不泄露 query。
#[tokio::test]
async fn raw_h1_capture_keepalive_and_cl_body() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let p = start_proxy().await;
    let tcp = connect_tunnel_to(p.handle.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;

    let req1: &[u8] = b"GET /cap1a?token=abc HTTP/1.1\r\nHost: localhost\r\nX-Dup: one\r\nx-dup: two\r\nConnection: keep-alive\r\n\r\n";
    let req2_prefix: &[u8] =
        b"POST /cap1b HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nConnection: keep-alive\r\n\r\n";
    let req2_body: &[u8] = b"hello";
    let req3: &[u8] = b"GET /cap1c HTTP/1.1\r\nHost: localhost\r\n\r\n";

    tls.write_all(req1).await.expect("写 req1 失败");
    let r1 = read_h1_response(&mut tls).await;
    assert!(r1.starts_with("HTTP/1.1 200"), "req1 应 200: {r1}");

    tls.write_all(req2_prefix).await.expect("写 req2 头失败");
    tls.write_all(req2_body).await.expect("写 req2 body 失败");
    let r2 = read_h1_response(&mut tls).await;
    assert!(r2.starts_with("HTTP/1.1 200"), "req2 应 200: {r2}");

    tls.write_all(req3).await.expect("写 req3 失败");
    let r3 = read_h1_response(&mut tls).await;
    assert!(r3.starts_with("HTTP/1.1 200"), "req3 应 200: {r3}");

    assert_eq!(
        origin.requests.load(Ordering::SeqCst),
        3,
        "三个请求都应到达源站（keep-alive 复用 + body 未被吞）"
    );

    // 等日志写出（zlog 写入是同步的，这里直接读内存环）。
    tokio::time::sleep(Duration::from_millis(50)).await;
    let lines = captured_lines();

    let line1 = lines
        .iter()
        .find(|l| l.contains("target=/cap1a"))
        .unwrap_or_else(|| panic!("缺 /cap1a 捕获日志；捕获行={lines:#?}"));
    assert!(line1.contains("method=GET"), "line1={line1}");
    assert!(
        line1.contains(&format!("head_len={}", req1.len())),
        "line1 长度应等于原始头字节数 {}；line1={line1}",
        req1.len()
    );
    assert!(line1.contains("framing=none"), "line1={line1}");
    assert!(line1.contains("connection_tokens=keep-alive"), "line1={line1}");
    assert!(line1.contains("host_count=1"), "line1={line1}");
    assert!(
        !line1.contains("token=abc"),
        "日志不得记录 query 字符串；line1={line1}"
    );

    let line2 = lines
        .iter()
        .find(|l| l.contains("target=/cap1b"))
        .unwrap_or_else(|| panic!("缺 /cap1b 捕获日志；捕获行={lines:#?}"));
    assert!(line2.contains("method=POST"), "line2={line2}");
    assert!(
        line2.contains(&format!("head_len={}", req2_prefix.len())),
        "line2 长度应只含头、不含 body {}；line2={line2}",
        req2_prefix.len()
    );
    assert!(line2.contains("framing=content_length(5)"), "line2={line2}");

    let line3 = lines
        .iter()
        .find(|l| l.contains("target=/cap1c"))
        .unwrap_or_else(|| panic!("缺 /cap1c 捕获日志；捕获行={lines:#?}"));
    assert!(
        line3.contains(&format!("head_len={}", req3.len())),
        "line3={line3}"
    );
    assert!(line3.contains("framing=none"), "line3={line3}");
    assert!(line3.contains("connection_tokens= has_upgrade=false"), "line3={line3}");
    assert!(line3.contains("host_count=1"), "line3={line3}");

    // 说明：同一测试二进制内两个用例并行、共享进程级日志环；taint 归属由另一个用例的
    // 唯一路径与计数断言覆盖，这里不再跨用例断言全局 taint 行。
}

/// ② chunked 请求按 chunk 边界重同步：数据里的 CRLFCRLF 不误当头，同连接后续请求照常捕获
/// （2026-12-16 用户令 m03973 没有死参数：原"chunked 整条连接 taint"会丢掉后续请求的原样转发）。
#[tokio::test]
async fn raw_h1_capture_chunked_resyncs_and_keeps_capturing() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let p = start_proxy().await;
    let tcp = connect_tunnel_to(p.handle.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;

    // 数据 "hello\r\n\r\nworld"（14 字节）里故意带 CRLFCRLF：若不再同步会被误判成新头起点。
    let req1: &[u8] = b"POST /cap2a HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\nE\r\nhello\r\n\r\nworld\r\n0\r\n\r\n";
    let req2: &[u8] = b"GET /cap2b HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";

    tls.write_all(req1).await.expect("写 chunked 请求失败");
    let r1 = read_h1_response(&mut tls).await;
    assert!(r1.starts_with("HTTP/1.1 200"), "chunked 请求应 200: {r1}");

    tls.write_all(req2).await.expect("写 req2 失败");
    let r2 = read_h1_response(&mut tls).await;
    assert!(r2.starts_with("HTTP/1.1 200"), "重同步后请求应正常转发: {r2}");

    assert_eq!(
        origin.requests.load(Ordering::SeqCst),
        2,
        "两个请求都应到达源站"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    let lines = captured_lines();

    let line1 = lines
        .iter()
        .find(|l| l.contains("target=/cap2a"))
        .unwrap_or_else(|| panic!("缺 /cap2a 捕获日志（chunked 当前头应入队）；捕获行={lines:#?}"));
    assert!(line1.contains("framing=chunked"), "line1={line1}");

    let line2 = lines
        .iter()
        .find(|l| l.contains("target=/cap2b"))
        .unwrap_or_else(|| {
            panic!("chunked 重同步后同连接应继续捕获 /cap2b；捕获行={lines:#?}")
        });
    assert!(line2.contains("framing=none"), "line2={line2}");

    // 本连接的合法 chunked 不得出现 chunked_body taint（全局 taint 行可能来自其它并行用例的
    // 畸形输入，这里只按本测试唯一路径断言）。
    assert!(
        !tainted_lines()
            .iter()
            .any(|l| l.contains("target=/cap2a")),
        "合法 chunked 不应触发 /cap2a 的 taint；taint 行={:#?}",
        tainted_lines()
    );
}

/// ③ S-B1.1 写侧：重复头/非规范 OWS/Connection 自定义令牌 → 原样重放（跳过池复用强制新建）；
/// 规范简单头 → 复用池连接、A2/A3 重建 + 原大小写；再来一个重复头请求不被池复用截胡。
#[tokio::test]
async fn raw_h1_rewrite_passthrough_dup_hop_and_pool_reuse() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let p = start_proxy().await;
    let tcp = connect_tunnel_to(p.handle.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;

    // 注意：本连接后续还要继续抓原始头，所以这里不放 TE/Upgrade（它们按 S-B1.0 规格
    // 会在当前头入队后 taint 本连接、后续请求不再捕获）；TE/Trailer 由 ④ 单独覆盖。
    let req1: &[u8] = b"GET /b11_dup?a=1 HTTP/1.1\r\nHost: localhost\r\nX-Dup: one\r\nX-Middle: between\r\nx-dup: two\r\nX-Empty:\r\nX-Padded:   padded value   \r\nConnection: keep-alive, X-Remove-Me\r\nX-Remove-Me: must-keep\r\nKeep-Alive: timeout=5\r\n\r\n";
    tls.write_all(req1).await.expect("写 req1 失败");
    let r1 = read_h1_response(&mut tls).await;
    assert!(r1.starts_with("HTTP/1.1 200"), "req1 应 200: {r1}");

    let req2: &[u8] = b"GET /b11_simple HTTP/1.1\r\nHost: localhost\r\nUser-Agent: fidelity-harness\r\nAccept: */*\r\n\r\n";
    tls.write_all(req2).await.expect("写 req2 失败");
    let r2 = read_h1_response(&mut tls).await;
    assert!(r2.starts_with("HTTP/1.1 200"), "req2 应 200: {r2}");

    let req3: &[u8] = b"GET /b11_dup2 HTTP/1.1\r\nHost: localhost\r\nX-Dup: alpha\r\nX-Middle: between\r\nX-Dup: beta\r\nX-Empty:\r\nX-Empty-Second:   \r\nX-Space:   spaced value   \r\nAccept: */*\r\n\r\n";
    tls.write_all(req3).await.expect("写 req3 失败");
    let r3 = read_h1_response(&mut tls).await;
    assert!(r3.starts_with("HTTP/1.1 200"), "req3 应 200: {r3}");

    assert_eq!(
        origin.requests.load(Ordering::SeqCst),
        3,
        "三个请求都应到达源站"
    );
    let recs = origin.records.lock().unwrap().clone();
    assert_eq!(recs.len(), 3, "源站应记录 3 个请求头");
    assert_eq!(
        String::from_utf8_lossy(&recs[0].head),
        "GET /b11_dup?a=1 HTTP/1.1\r\nHost: localhost\r\nX-Dup: one\r\nX-Middle: between\r\nx-dup: two\r\nX-Empty:\r\nX-Padded:   padded value   \r\nConnection: keep-alive, X-Remove-Me\r\nX-Remove-Me: must-keep\r\n\r\n",
        "重复头/大小写/OWS/Connection 令牌原样保留；Keep-Alive 按逐跳头去掉"
    );
    assert_eq!(
        String::from_utf8_lossy(&recs[1].head),
        "GET /b11_simple HTTP/1.1\r\nHost: localhost\r\nUser-Agent: fidelity-harness\r\nAccept: */*\r\n\r\n",
        "无 Connection 的规范简单头：池复用 + A2/A3 重建（Host 首行、不凭空补 Connection、原大小写/顺序）"
    );
    assert_eq!(
        String::from_utf8_lossy(&recs[2].head),
        "GET /b11_dup2 HTTP/1.1\r\nHost: localhost\r\nX-Dup: alpha\r\nX-Middle: between\r\nX-Dup: beta\r\nX-Empty:\r\nX-Empty-Second:   \r\nX-Space:   spaced value   \r\nAccept: */*\r\n\r\n",
        "第二个重复头请求同样原样重放（不被池复用截胡）"
    );
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        2,
        "req1 新连接，req2 复用同一条，req3 必须跳过池复用另建新连接"
    );
}

/// ④ S-B1.1 写侧：chunked + Trailer 声明 + trailers 行原样送达；256KB 大 body 分片不丢不乱。
#[tokio::test]
async fn raw_h1_rewrite_trailers_and_streaming_body() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let p = start_proxy().await;
    let tcp = connect_tunnel_to(p.handle.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;

    let head: &[u8] = b"POST /b11_trailers HTTP/1.1\r\nHost: localhost\r\nUser-Agent: fidelity-harness\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: X-Trailer-A, X-Trailer-B\r\nConnection: keep-alive\r\n\r\n";
    let body: &[u8] = b"5\r\nhello\r\n0\r\nX-Trailer-A: one\r\nX-Trailer-B: two\r\n\r\n";
    tls.write_all(head).await.expect("写 trailers 请求头失败");
    tls.write_all(body).await.expect("写 trailers 请求体失败");
    let r1 = read_h1_response(&mut tls).await;
    assert!(r1.starts_with("HTTP/1.1 200"), "trailers 请求应 200: {r1}");

    let big: Vec<u8> = (0..262144usize).map(|i| (i % 251) as u8).collect();
    let big_head = format!(
        "POST /b11_big HTTP/1.1\r\nHost: localhost\r\nUser-Agent: fidelity-harness\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        big.len()
    );
    tls.write_all(big_head.as_bytes())
        .await
        .expect("写 big 头失败");
    for chunk in big.chunks(8192) {
        tls.write_all(chunk).await.expect("写 big body 失败");
    }
    // tokio-rustls 的 write_all 不保证把 TLS 记录冲到底层 socket；大 body 结尾必须 flush，
    // 否则代理侧收不到最后几 KB（测试客户端坑，非产品行为）。
    tls.flush().await.expect("flush big body 失败");
    let r2 = read_h1_response(&mut tls).await;
    assert!(r2.starts_with("HTTP/1.1 200"), "大 body 请求应 200: {r2}");

    assert_eq!(origin.requests.load(Ordering::SeqCst), 2);
    let recs = origin.records.lock().unwrap().clone();
    assert_eq!(recs.len(), 2);
    assert_eq!(
        String::from_utf8_lossy(&recs[0].head),
        "POST /b11_trailers HTTP/1.1\r\nHost: localhost\r\nUser-Agent: fidelity-harness\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: X-Trailer-A, X-Trailer-B\r\nConnection: keep-alive\r\n\r\n",
        "分帧头与 Trailer 声明原样保留在原顺序位置"
    );
    assert_eq!(
        String::from_utf8_lossy(&recs[0].trailers),
        "X-Trailer-A: one\r\nX-Trailer-B: two",
        "trailers 行按 Title-Case 原值送达（与直连基线一致）"
    );
    assert_eq!(recs[0].body_len, 5, "trailers 请求 body=hello");
    assert_eq!(recs[1].body_len, big.len(), "大 body 长度完整");
    assert_eq!(
        recs[1].body_sum,
        big.iter().map(|&b| b as u64).sum::<u64>(),
        "大 body 内容校验和一致"
    );
    assert_eq!(
        String::from_utf8_lossy(&recs[1].head),
        "POST /b11_big HTTP/1.1\r\nHost: localhost\r\nUser-Agent: fidelity-harness\r\nContent-Type: application/octet-stream\r\nContent-Length: 262144\r\nConnection: keep-alive\r\n\r\n",
        "前置 chunked/trailers 重同步后，本请求也被捕获并原样重放（Host/Connection 均在原位、原大小写）"
    );
}

/// ⑤ 2026-12-16 用户令（m02490 动态化收尾）D1：池复用（重建路径）第 2 请求不再把 Host 强放首行，
/// 按入站原始行序摆；首请求（新建连接原字节重放）与直连一致。
#[tokio::test]
async fn dyn_host_order_on_pool_reuse() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let p = start_proxy().await;
    let tcp = connect_tunnel_to(p.handle.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;

    let req1: &[u8] = b"GET /dyn_a HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nUser-Agent: u1\r\n\r\n";
    tls.write_all(req1).await.expect("写 req1 失败");
    let r1 = read_h1_response(&mut tls).await;
    assert!(r1.starts_with("HTTP/1.1 200"), "req1 应 200: {r1}");

    // 第 2 请求 Host 不在首位：复用池连接（重建路径）必须保留入站原序。
    let req2: &[u8] = b"GET /dyn_b HTTP/1.1\r\nUser-Agent: u2\r\nHost: localhost\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n";
    tls.write_all(req2).await.expect("写 req2 失败");
    let r2 = read_h1_response(&mut tls).await;
    assert!(r2.starts_with("HTTP/1.1 200"), "req2 应 200: {r2}");

    assert_eq!(origin.requests.load(Ordering::SeqCst), 2);
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "req2 应复用 req1 的出站连接（走重建路径）"
    );
    let recs = origin.records.lock().unwrap().clone();
    assert_eq!(recs.len(), 2);
    assert_eq!(
        String::from_utf8_lossy(&recs[0].head),
        "GET /dyn_a HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nUser-Agent: u1\r\n\r\n",
        "首请求（新建连接）原字节重放：顺序/大小写与入站一致"
    );
    assert_eq!(
        String::from_utf8_lossy(&recs[1].head),
        "GET /dyn_b HTTP/1.1\r\nUser-Agent: u2\r\nHost: localhost\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
        "复用连接的第 2 请求（重建路径）Host 保持入站原位，不再强制首行"
    );
}

/// ⑥ 2026-12-16 用户令（m02490 动态化收尾）D2/D3：过滤器删头 + 单 Cookie 值替换在原字节重放上
/// 原地生效（Host/其余头原序不动）；新增头等不可表达改动回退重建，过滤结果生效、Host 仍按原序；
/// Connection 列出的自定义头在重建路径不再被删；池复用重建同样带上过滤器结果。
#[tokio::test]
async fn dyn_filter_header_delta_raw_and_rebuild() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let p = start_proxy_filtered(Arc::new(HeaderMutFilter)).await;
    let tcp = connect_tunnel_to(p.handle.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;

    // req1：重复头 → 走原字节重放；过滤器删 X-Remove-Me + 改 Cookie 值 → 在原地生效。
    let req1: &[u8] = b"GET /dyn_filter_raw?a=1 HTTP/1.1\r\nHost: localhost\r\nX-Dup: one\r\nX-Middle: between\r\nx-dup: two\r\nX-Remove-Me: secret\r\nCookie: old=1\r\nUser-Agent: u\r\nConnection: keep-alive\r\n\r\n";
    tls.write_all(req1).await.expect("写 req1 失败");
    let r1 = read_h1_response(&mut tls).await;
    assert!(r1.starts_with("HTTP/1.1 200"), "req1 应 200: {r1}");

    // req2：过滤器新增头（不可原地表达）→ 回退重建；Host 不在首位、Connection 带自定义令牌
    // 且同名列出现 → 重建须保持原序、保留 Connection 列出的自定义头、把新增头附在末尾。
    let req2: &[u8] = b"GET /dyn_filter_add HTTP/1.1\r\nUser-Agent: u2\r\nHost: localhost\r\nConnection: keep-alive, X-Remove-Me\r\nX-Remove-Me: keep-me\r\nX-Other: o\r\n\r\n";
    tls.write_all(req2).await.expect("写 req2 失败");
    let r2 = read_h1_response(&mut tls).await;
    assert!(r2.starts_with("HTTP/1.1 200"), "req2 应 200: {r2}");

    // req3：简单头 → 复用池连接（重建路径）；过滤器删 X-Remove-Me → 重建后该头不出现。
    let req3: &[u8] = b"GET /dyn_filter_rm HTTP/1.1\r\nHost: localhost\r\nX-Remove-Me: drop\r\nUser-Agent: u3\r\nConnection: keep-alive\r\n\r\n";
    tls.write_all(req3).await.expect("写 req3 失败");
    let r3 = read_h1_response(&mut tls).await;
    assert!(r3.starts_with("HTTP/1.1 200"), "req3 应 200: {r3}");

    // req4：简单头 → 复用池连接；过滤器删头 + 改 Cookie → 重建保持原序、值已替换、被删头缺席。
    let req4: &[u8] = b"GET /dyn_filter_raw_simple HTTP/1.1\r\nUser-Agent: u4\r\nHost: localhost\r\nX-Remove-Me: drop2\r\nCookie: old=2\r\nConnection: keep-alive\r\n\r\n";
    tls.write_all(req4).await.expect("写 req4 失败");
    let r4 = read_h1_response(&mut tls).await;
    assert!(r4.starts_with("HTTP/1.1 200"), "req4 应 200: {r4}");

    assert_eq!(origin.requests.load(Ordering::SeqCst), 4);
    let recs = origin.records.lock().unwrap().clone();
    assert_eq!(recs.len(), 4);
    assert_eq!(
        String::from_utf8_lossy(&recs[0].head),
        "GET /dyn_filter_raw?a=1 HTTP/1.1\r\nHost: localhost\r\nX-Dup: one\r\nX-Middle: between\r\nx-dup: two\r\nCookie: replaced=1; b=2\r\nUser-Agent: u\r\nConnection: keep-alive\r\n\r\n",
        "原字节重放 + 过滤器差分：删掉 X-Remove-Me 行、Cookie 原位换值，其余头逐字节原样"
    );
    assert_eq!(
        String::from_utf8_lossy(&recs[1].head),
        "GET /dyn_filter_add HTTP/1.1\r\nUser-Agent: u2\r\nHost: localhost\r\nConnection: keep-alive\r\nX-Remove-Me: keep-me\r\nX-Other: o\r\nX-Added: yes\r\n\r\n",
        "新增头回退重建：Host 第 2 行（原序）、Connection 列出的自定义头保留、新增头附末尾"
    );
    assert_eq!(
        String::from_utf8_lossy(&recs[2].head),
        "GET /dyn_filter_rm HTTP/1.1\r\nHost: localhost\r\nUser-Agent: u3\r\nConnection: keep-alive\r\n\r\n",
        "池复用重建 + 过滤器删头：被删头不出现、其余头原序"
    );
    assert_eq!(
        String::from_utf8_lossy(&recs[3].head),
        "GET /dyn_filter_raw_simple HTTP/1.1\r\nUser-Agent: u4\r\nHost: localhost\r\nCookie: replaced=2\r\nConnection: keep-alive\r\n\r\n",
        "池复用重建 + 删头/改 Cookie：Cookie 原位换值、被删头缺席、Host 保持原序"
    );
    assert_eq!(origin.connections.load(Ordering::SeqCst), 2, "req1/req2 各新建，req3/req4 复用池连接");
}

/// ⑦ 2026-12-16 用户令（m02490 动态化收尾）D4：明文代理入站（非 CONNECT）也捕获原始头——
/// 绝对 URI 请求行改写为 origin-form（路径不变），头行按原字节/原序重放（Host 原位、大小写保留）。
#[tokio::test]
async fn dyn_plain_inbound_raw_passthrough() {
    let origin = spawn_plain_origin().await;
    let p = start_proxy().await;
    let mut tcp = TcpStream::connect(("127.0.0.1", p.handle.port()))
        .await
        .expect("连接代理失败");
    let req = format!(
        "GET http://localhost:{}/dyn_plain?x=1 HTTP/1.1\r\nUser-Agent: u-plain\r\nHost: localhost:{}\r\nConnection: keep-alive\r\n\r\n",
        origin.port, origin.port
    );
    tcp.write_all(req.as_bytes())
        .await
        .expect("写明文请求失败");
    let resp = read_h1_response(&mut tcp).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "明文请求应 200: {resp}");
    let recs = origin.records.lock().unwrap().clone();
    assert_eq!(recs.len(), 1);
    assert_eq!(
        String::from_utf8_lossy(&recs[0].head),
        format!(
            "GET /dyn_plain?x=1 HTTP/1.1\r\nUser-Agent: u-plain\r\nHost: localhost:{}\r\nConnection: keep-alive\r\n\r\n",
            origin.port
        ),
        "明文 absolute-form 请求行改写为 origin-form；头行原字节/原序重放（Host 保持第 2 行）"
    );
}

/// ⑧ 2026-12-16 用户令（m03973 没有死参数）：过滤器改写 URL（同 authority 去 query 参数）时
/// 只重写请求行、头行按原字节/原序/原大小写/重复/OWS 重放；同时有新增头（不可原地表达）回退
/// 重建时请求行用改写后目标、Host/Connection 保持原序、新增头附末尾。
#[tokio::test]
async fn dyn_filter_url_rewrite_keeps_raw_headers() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let p = start_proxy_filtered(Arc::new(UrlRewriteFilter)).await;
    let tcp = connect_tunnel_to(p.handle.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;

    let req1: &[u8] = b"GET /dyn_url_rewrite?keep=1&utm_source=abc HTTP/1.1\r\nHost: localhost\r\nX-Dup: one\r\nx-dup: two\r\nX-Padded:   padded value   \r\nConnection: keep-alive\r\n\r\n";
    tls.write_all(req1).await.expect("写 req1 失败");
    let r1 = read_h1_response(&mut tls).await;
    assert!(r1.starts_with("HTTP/1.1 200"), "req1 应 200: {r1}");

    let req2: &[u8] = b"GET /dyn_url_rewrite_add?keep=1&utm_source=def HTTP/1.1\r\nUser-Agent: u2\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
    tls.write_all(req2).await.expect("写 req2 失败");
    let r2 = read_h1_response(&mut tls).await;
    assert!(r2.starts_with("HTTP/1.1 200"), "req2 应 200: {r2}");

    assert_eq!(origin.requests.load(Ordering::SeqCst), 2);
    let recs = origin.records.lock().unwrap().clone();
    assert_eq!(recs.len(), 2);
    assert_eq!(
        String::from_utf8_lossy(&recs[0].head),
        "GET /dyn_url_rewrite?keep=1 HTTP/1.1\r\nHost: localhost\r\nX-Dup: one\r\nx-dup: two\r\nX-Padded:   padded value   \r\nConnection: keep-alive\r\n\r\n",
        "URL 改写只重写请求行；头行原字节/原序/重复/OWS 全部保留"
    );
    assert_eq!(
        String::from_utf8_lossy(&recs[1].head),
        "GET /dyn_url_rewrite_add?keep=1 HTTP/1.1\r\nUser-Agent: u2\r\nHost: localhost\r\nConnection: keep-alive\r\nX-Added: yes\r\n\r\n",
        "URL 改写 + 新增头 → 回退重建：请求行用改写后目标、Host/Connection 保持入站原序、新增头附末尾"
    );
}

/// ⑨ 2026-12-17 fidelity 审计：`Connection: Keep-Alive` 是纯语义值（`raw_requires_passthrough`
/// 判 false，允许出站池复用），池复用第 2 请求不能把入站原值大小写规范化成 `keep-alive`。
#[tokio::test]
async fn fidelity_connection_value_case_preserved_on_pool_reuse() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let p = start_proxy().await;
    let tcp = connect_tunnel_to(p.handle.port(), "localhost", origin.port).await;
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;

    let req1: &[u8] =
        b"GET /fid_conn_case_a HTTP/1.1\r\nHost: localhost\r\nConnection: Keep-Alive\r\nUser-Agent: u1\r\n\r\n";
    tls.write_all(req1).await.expect("写 req1 失败");
    let r1 = read_h1_response(&mut tls).await;
    assert!(r1.starts_with("HTTP/1.1 200"), "req1 应 200: {r1}");

    let req2: &[u8] =
        b"GET /fid_conn_case_b HTTP/1.1\r\nHost: localhost\r\nUser-Agent: u2\r\nConnection: Keep-Alive\r\n\r\n";
    tls.write_all(req2).await.expect("写 req2 失败");
    let r2 = read_h1_response(&mut tls).await;
    assert!(r2.starts_with("HTTP/1.1 200"), "req2 应 200: {r2}");

    assert_eq!(origin.requests.load(Ordering::SeqCst), 2);
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "req2 必须走池复用才是本测试要覆盖的重建路径"
    );
    let recs = origin.records.lock().unwrap().clone();
    assert_eq!(recs.len(), 2);
    assert_eq!(
        String::from_utf8_lossy(&recs[1].head),
        String::from_utf8_lossy(req2),
        "池复用重建路径也必须保留 Connection 原值大小写（keep-alive → Keep-Alive 属改写）"
    );
}
