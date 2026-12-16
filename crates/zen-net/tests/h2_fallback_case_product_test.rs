//! 2026-12-16 用户令（m03973 没有死参数）：h2 入站 → h1 出站回退（源站不回 ALPN）产品级回环测试。
//!
//! 全程 127.0.0.1（本地 TLS 源站 + 代理 MITM），不访问任何真实站点。覆盖：
//! * 头序：Host 首行、Connection 次行、其余按 h2 入站 HEADERS 线序（`h2_style` 记录）；
//! * `priority: u=0, i`（Chrome h2 真实会带）在 h2→h1 回退不被转发给源站（Chrome h1 直连基准）；
//! * `te: trailers` 在原槽位合并为单行 `TE: trailers`；`trailer` 头保留；
//! * 头名大小写按冻结表合成：标准/常见头 Title-Case、`sec-ch-ua*` 固定小写、自定义/未知小写；
//! * POST 带 `Content-Length` 与正文：长度头在原线序位置、正文逐字节到达；无多余逐跳头。
//!
//! 与 `h2_1xx_product_test.rs` 的 h2 客户端/本地 CA/代理启动写法保持一致（同一套夹具模式）。

use std::io::Write as _;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

// ===========================================================================
// 过滤器替身（放行）
// ===========================================================================

struct PassThroughFilter;

impl RequestFilter for PassThroughFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

// ===========================================================================
// 代理启动
// ===========================================================================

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

struct Proxy {
    handle: ProxyHandle,
    ca_der: Vec<u8>,
    _ca_dir: tempfile::TempDir,
}

async fn start_proxy() -> Proxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 CA 失败");
    let ca_der = ca.ca_der();
    let handle = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: None,
        timeouts: Timeouts::default(),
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

// ===========================================================================
// 本地源站 TLS 证书（只签 localhost，离线）＋ SSL_CERT_FILE
// ===========================================================================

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
            .push(rcgen::DnType::CommonName, "zen-net h2→h1 回退测试 CA");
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

// ===========================================================================
// h1 源站：不回 ALPN（→ 代理出站按 h1 发），记录每请求原始头字节与正文
// ===========================================================================

#[derive(Debug, Clone)]
struct OriginRecord {
    /// 含请求行到空行的原始头字节。
    head: Vec<u8>,
    body: Vec<u8>,
}

struct Origin {
    port: u16,
    records: Arc<Mutex<Vec<OriginRecord>>>,
    _task: tokio::task::JoinHandle<()>,
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

async fn read_line<S: AsyncReadExt + Unpin>(stream: &mut S, buf: &mut Vec<u8>) -> Option<String> {
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[..pos]).to_string();
            buf.drain(..pos + 2);
            return Some(line);
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn serve_h1_origin_conn(
    mut stream: tokio_rustls::server::TlsStream<TcpStream>,
    records: Arc<Mutex<Vec<OriginRecord>>>,
) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(pos) = find_crlfcrlf(&buf) {
                break pos;
            }
            match stream.read(&mut tmp).await {
                Ok(0) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => return,
            }
        };
        let head = buf[..head_end].to_vec();
        buf.drain(..head_end);
        let head_text = String::from_utf8_lossy(&head).to_string();
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in head_text.split("\r\n").skip(1) {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        let content_length: usize = headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        let chunked = headers.iter().any(|(k, v)| {
            k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked")
        });
        let mut body = Vec::new();
        if chunked {
            loop {
                let Some(line) = read_line(&mut stream, &mut buf).await else {
                    return;
                };
                let size = usize::from_str_radix(
                    line.trim().split(';').next().unwrap_or("0").trim(),
                    16,
                )
                .unwrap_or(0);
                if size == 0 {
                    loop {
                        match read_line(&mut stream, &mut buf).await {
                            Some(l) if !l.is_empty() => {}
                            _ => break,
                        }
                    }
                    break;
                }
                while buf.len() < size + 2 {
                    match stream.read(&mut tmp).await {
                        Ok(0) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        Err(_) => return,
                    }
                }
                body.extend_from_slice(&buf[..size]);
                buf.drain(..size + 2);
            }
        } else {
            while buf.len() < content_length {
                match stream.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(_) => return,
                }
            }
            body.extend_from_slice(&buf[..content_length.min(buf.len())]);
            buf.drain(..content_length.min(buf.len()));
        }
        if let Ok(mut guard) = records.lock() {
            guard.push(OriginRecord { head, body });
        }
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
        if stream.write_all(reply).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
    }
}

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
        .expect("构造 h1 源站 TLS 配置失败");
    // 不回 ALPN：代理出站落到 h1（h2 入站 → h1 出站回退路径）。
    cfg.alpn_protocols = Vec::new();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定 h1 源站失败");
    let port = listener.local_addr().unwrap().port();
    let records = Arc::new(Mutex::new(Vec::new()));
    let records_for_task = records.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let records = records_for_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                serve_h1_origin_conn(tls, records).await;
            });
        }
    });
    Origin {
        port,
        records,
        _task: task,
    }
}

// ===========================================================================
// h2 客户端（CONNECT 隧道 + MITM TLS ALPN=h2 + raw `h2` crate 客户端）
// ===========================================================================

async fn connect_tunnel(proxy_port: u16, host: &str, port: u16) -> TcpStream {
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

async fn tls_handshake_h2(
    tcp: TcpStream,
    ca_der: Vec<u8>,
    server_name: &str,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 CA 加进信任库失败");
    let mut config = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let server_name =
        rustls::pki_types::ServerName::try_from(server_name.to_string()).expect("非法测试域名");
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("客户端 TLS 握手失败");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "MITM 入站必须协商 h2"
    );
    tls
}

struct H2Conn {
    sender: h2::client::SendRequest<Bytes>,
    origin_port: u16,
    _driver: tokio::task::JoinHandle<()>,
}

async fn open_h2(proxy: &Proxy, origin_port: u16) -> H2Conn {
    let tcp = connect_tunnel(proxy.handle.port(), "localhost", origin_port).await;
    let tls = tls_handshake_h2(tcp, proxy.ca_der.clone(), "localhost").await;
    let (sender, connection) = h2::client::handshake(tls)
        .await
        .expect("h2 客户端握手失败");
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    H2Conn {
        sender,
        origin_port,
        _driver: driver,
    }
}

impl H2Conn {
    async fn call(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&'static [u8]>,
    ) -> (u16, Vec<u8>) {
        let uri = format!("https://localhost:{}{}", self.origin_port, path);
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).expect("构造 h2 请求失败");
        let (response_fut, mut send_stream) = self
            .sender
            .send_request(request, body.is_none())
            .expect("h2 send_request 失败");
        if let Some(chunk) = body {
            send_stream.reserve_capacity(chunk.len());
            send_stream
                .send_data(Bytes::from_static(chunk), true)
                .expect("h2 send_data 失败");
        }
        let response = tokio::time::timeout(REQUEST_TIMEOUT, response_fut)
            .await
            .expect("h2 请求超时")
            .expect("等待最终响应失败");
        let status = response.status().as_u16();
        let mut recv = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = recv.data().await {
            let chunk = chunk.expect("读取响应正文失败");
            let _ = recv.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        (status, data)
    }
}

fn head_lines(head: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(head)
        .split("\r\n")
        .map(|s| s.to_string())
        .collect()
}

// ===========================================================================
// 测试 1：GET —— 线序 / 大小写 / priority 不泄漏 / TE 合并 / trailer 保留
// ===========================================================================

#[tokio::test]
async fn h2_to_h1_fallback_preserves_wire_order_case_and_drops_priority() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let proxy = start_proxy().await;
    let mut conn = open_h2(&proxy, origin.port).await;

    let headers: &[(&str, &str)] = &[
        ("priority", "u=0, i"),
        (
            "sec-ch-ua",
            "\"Chromium\";v=\"158\", \"Not?A_Brand\";v=\"24\"",
        ),
        ("sec-ch-ua-mobile", "?0"),
        ("user-agent", "h2-fallback-test/1.0"),
        ("accept", "*/*"),
        ("accept-encoding", "gzip, deflate, br"),
        ("accept-language", "zh-CN,zh;q=0.9"),
        ("content-type", "text/plain"),
        ("cookie", "a=1; b=2"),
        ("pragma", "no-cache"),
        ("x-dup", "one"),
        ("x-other", "middle"),
        ("x-dup", "two"),
        ("x-mixed-case", "AbC"),
        ("te", "trailers"),
        ("trailer", "X-Trailer-A"),
        ("upgrade-insecure-requests", "1"),
        ("access-control-request-method", "POST"),
        ("x-zeta", "z"),
    ];
    let (status, resp_body) = conn.call("GET", "/fb/h2h1?x=1", headers, None).await;
    assert_eq!(status, 200);
    assert_eq!(resp_body, b"ok");

    let records = {
        let guard = origin.records.lock().expect("records lock");
        guard.clone()
    };
    assert_eq!(records.len(), 1, "源站应只收到 1 个请求");
    let head = &records[0].head;
    let lines = head_lines(head);
    assert_eq!(lines[0], "GET /fb/h2h1?x=1 HTTP/1.1");
    // h2 客户端 HeaderMap 迭代序：同名 `x-dup` 两个值相邻（线序=键首次出现序）。
    let expect: Vec<String> = vec![
        format!("Host: localhost:{}", origin.port),
        "Connection: keep-alive".to_string(),
        "sec-ch-ua: \"Chromium\";v=\"158\", \"Not?A_Brand\";v=\"24\"".to_string(),
        "sec-ch-ua-mobile: ?0".to_string(),
        "User-Agent: h2-fallback-test/1.0".to_string(),
        "Accept: */*".to_string(),
        "Accept-Encoding: gzip, deflate, br".to_string(),
        "Accept-Language: zh-CN,zh;q=0.9".to_string(),
        "Content-Type: text/plain".to_string(),
        "Cookie: a=1; b=2".to_string(),
        "Pragma: no-cache".to_string(),
        "x-dup: one".to_string(),
        "x-dup: two".to_string(),
        "x-other: middle".to_string(),
        "x-mixed-case: AbC".to_string(),
        "TE: trailers".to_string(),
        "trailer: X-Trailer-A".to_string(),
        "Upgrade-Insecure-Requests: 1".to_string(),
        "Access-Control-Request-Method: POST".to_string(),
        "x-zeta: z".to_string(),
    ];
    assert_eq!(
        &lines[1..1 + expect.len()],
        &expect[..],
        "h2→h1 回退头行（全量）：{:?}",
        lines
    );
    assert_eq!(lines[1 + expect.len()], "", "头块应以空行结束");
    let all = String::from_utf8_lossy(head).to_ascii_lowercase();
    assert!(!all.contains("priority"), "priority 不得泄漏到 h1 源站: {all}");
    assert!(
        !all.contains("transfer-encoding") && !all.contains("proxy-connection"),
        "不得出现多余逐跳头: {all}"
    );
    // 重复 `x-dup` 恰 2 行、`te` 恰 1 行。
    assert_eq!(lines.iter().filter(|l| l.starts_with("x-dup:")).count(), 2);
    assert_eq!(lines.iter().filter(|l| l.starts_with("TE:")).count(), 1);
}

// ===========================================================================
// 测试 2：POST 带 Content-Length 与正文 —— 长度头位置/大小写、正文逐字节
// ===========================================================================

#[tokio::test]
async fn h2_to_h1_fallback_post_keeps_content_length_and_body() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let proxy = start_proxy().await;
    let mut conn = open_h2(&proxy, origin.port).await;

    let body: &'static [u8] = b"{\"a\":12345}";
    let headers: &[(&str, &str)] = &[
        ("priority", "u=0, i"),
        ("content-type", "application/json"),
        ("content-length", "11"),
        ("x-order", "a"),
        ("x-order", "b"),
    ];
    let (status, resp_body) = conn.call("POST", "/fb/post", headers, Some(body)).await;
    assert_eq!(status, 200);
    assert_eq!(resp_body, b"ok");

    let records = {
        let guard = origin.records.lock().expect("records lock");
        guard.clone()
    };
    assert_eq!(records.len(), 1, "源站应只收到 1 个请求");
    let head = &records[0].head;
    let lines = head_lines(head);
    assert_eq!(lines[0], "POST /fb/post HTTP/1.1");
    let expect: Vec<String> = vec![
        format!("Host: localhost:{}", origin.port),
        "Connection: keep-alive".to_string(),
        "Content-Type: application/json".to_string(),
        "Content-Length: 11".to_string(),
        "x-order: a".to_string(),
        "x-order: b".to_string(),
    ];
    assert_eq!(
        &lines[1..1 + expect.len()],
        &expect[..],
        "POST 头行：{:?}",
        lines
    );
    assert_eq!(lines[1 + expect.len()], "");
    let all = String::from_utf8_lossy(head).to_ascii_lowercase();
    assert!(!all.contains("priority"));
    assert!(!all.contains("transfer-encoding"), "有 CL 时不得再带 chunked: {all}");
    assert_eq!(records[0].body, body, "正文须逐字节一致");
}

// ===========================================================================
// 测试 3：OPTIONS *（h2 入站 :path * → h1 出站请求行 OPTIONS *；2026-12-16 m03973）
// ===========================================================================

#[tokio::test]
async fn h2_to_h1_fallback_options_asterisk_keeps_star_request_line() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let proxy = start_proxy().await;
    let mut conn = open_h2(&proxy, origin.port).await;

    let uri = format!("https://localhost:{}/", origin.port);
    let mut request = Request::builder()
        .method("OPTIONS")
        .uri(uri)
        .header("x-star", "1")
        .body(())
        .expect("构造 OPTIONS * 请求失败");
    // 测试客户端经 vendor h2 的 `PathStar` 扩展发出真正的 `:path: *`（与产品出站同一路径）。
    request.extensions_mut().insert(h2::ext::PathStar);
    let (response_fut, _send) = conn
        .sender
        .send_request(request, true)
        .expect("send_request");
    let response = tokio::time::timeout(REQUEST_TIMEOUT, response_fut)
        .await
        .expect("h2 请求超时")
        .expect("等待响应失败");
    assert_eq!(response.status().as_u16(), 200);

    let records = {
        let guard = origin.records.lock().expect("records lock");
        guard.clone()
    };
    assert_eq!(records.len(), 1, "源站应只收到 1 个请求");
    let lines = head_lines(&records[0].head);
    assert_eq!(
        lines[0], "OPTIONS * HTTP/1.1",
        "h2 入站 :path * → h1 出站请求行必须保持 *；实际头={lines:?}"
    );
    assert_eq!(lines[1], format!("Host: localhost:{}", origin.port));
    assert_eq!(lines[2], "Connection: keep-alive");
    assert!(
        lines.iter().any(|l| l == "x-star: 1"),
        "其余头照常转发；实际头={lines:?}"
    );
}

// ===========================================================================
// 测试 4：OPTIONS *（h2 入站 → h2 出站，`:path: *` 经 vendor h2 的 PathStar 发到源站）
// ===========================================================================

struct H2Origin {
    port: u16,
    records: Arc<Mutex<Vec<(String, String, String)>>>,
    _task: tokio::task::JoinHandle<()>,
}

async fn spawn_h2_origin() -> H2Origin {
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
        .expect("构造 h2 源站 TLS 配置失败");
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定 h2 源站失败");
    let port = listener.local_addr().unwrap().port();
    let records: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let records_for_task = records.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let records = records_for_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(result) = conn.accept().await {
                    let Ok((req, mut respond)) = result else {
                        break;
                    };
                    let path = req
                        .uri()
                        .path_and_query()
                        .map(|p| p.as_str().to_string())
                        .unwrap_or_default();
                    let authority = req
                        .uri()
                        .authority()
                        .map(|a| a.as_str().to_string())
                        .unwrap_or_default();
                    if let Ok(mut guard) = records.lock() {
                        guard.push((req.method().to_string(), path, authority));
                    }
                    let response = Response::builder()
                        .status(200)
                        .body(())
                        .expect("构造 h2 源站响应失败");
                    if let Ok(mut stream) = respond.send_response(response, false) {
                        stream.reserve_capacity(2);
                        let _ = stream.send_data(Bytes::from_static(b"ok"), true);
                    }
                }
            });
        }
    });
    H2Origin {
        port,
        records,
        _task: task,
    }
}

#[tokio::test]
async fn h2_to_h2_options_asterisk_sends_star_pseudo_path() {
    let _ = local_ca();
    let origin = spawn_h2_origin().await;
    let proxy = start_proxy().await;
    let mut conn = open_h2(&proxy, origin.port).await;

    let uri = format!("https://localhost:{}/", origin.port);
    let mut request = Request::builder()
        .method("OPTIONS")
        .uri(uri)
        .header("x-star", "2")
        .body(())
        .expect("构造 OPTIONS * 请求失败");
    request.extensions_mut().insert(h2::ext::PathStar);
    let (response_fut, _send) = conn
        .sender
        .send_request(request, true)
        .expect("send_request");
    let response = tokio::time::timeout(REQUEST_TIMEOUT, response_fut)
        .await
        .expect("h2 请求超时")
        .expect("等待响应失败");
    assert_eq!(response.status().as_u16(), 200);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let records = {
        let guard = origin.records.lock().expect("records lock");
        guard.clone()
    };
    assert_eq!(records.len(), 1, "h2 源站应收到 1 个请求: {records:?}");
    assert_eq!(records[0].0, "OPTIONS");
    assert_eq!(
        records[0].1, "*",
        "h2→h2 出站 :path 必须是 *（m03973 没有死参数）；实际记录={records:?}"
    );
    assert_eq!(records[0].2, format!("localhost:{}", origin.port));
}
