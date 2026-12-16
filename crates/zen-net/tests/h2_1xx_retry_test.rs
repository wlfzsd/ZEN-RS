//! 2026-12-16 用户令（T5 / S-B5.2 补丁）：同一客户端请求的 1xx 去重——重试/回退路径不得重复下发 1xx。
//!
//! 背景：同一请求的重试/回退共享同一个 `InterimQueue`（挂 `info.extensions`）。以下两条路径在
//! 首次尝试已捕获 1xx 后失败、换新连接再收同一 1xx 时，若不清空会把两条都下发（客户端看到
//! `[103,103]`）：
//! * `forward_h2` 的上游 `RST_STREAM` 重试（空体 GET/HEAD → `h2_retry_after_rst` 新建连接重试）；
//! * `try_pooled_reuse` 失败回退新建（h2 池复用 / h1 池复用失败 → `forward` 新建连接）。
//!
//! 覆盖（全程 127.0.0.1 离线，不访问真实站点）：
//! 1. `/rst-once`：尝试 1 发 103+RST（丢弃）→ 重试尝试 2 发 103+200 → 客户端只收到 1 条 103
//!    （`x-attempt: 2`）且最终 200 `retry-ok`，后续请求不串 1xx；
//! 2. `/rst-twice`：两次尝试都发 103+RST → 最终 502 只带重试那次的 103（`x-attempt: 2`），
//!    不重复、不丢；
//! 3. h2 池复用失败回退：`/base` 预热入池 → `/pool-rst-once` 池连接先 103 后 RST → 淘汰回退
//!    新建，新连接 103+200 → 客户端只收到 1 条 103（`x-attempt: 2`）；
//! 4. h1 池复用失败回退（h2 入站 + h1 源站）：`/base` 预热入池 → `/pool-rst-once` 池连接先 103
//!    后断开 → 回退新建，新连接 103+200 → 只收到 1 条 103（`x-attempt: 2`）。

use std::collections::HashMap;
use std::io::Write as _;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::Poll;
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

/// 单请求总超时（含一次 RST 重试/池回退双连接耗时；本地回环正常在百毫秒级）。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

// ===========================================================================
// 过滤器替身（不拦截、不改写：只验证 1xx 去重路径）
// ===========================================================================

struct PassFilter;

impl RequestFilter for PassFilter {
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
    _ca_dir: Option<tempfile::TempDir>,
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
        filter: Arc::new(PassFilter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    Proxy {
        handle,
        ca_der,
        _ca_dir: Some(ca_dir),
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
            .push(rcgen::DnType::CommonName, "zen-net T5 h2 1xx 重试去重测试 CA");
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

struct Origin {
    port: u16,
    _task: tokio::task::JoinHandle<()>,
}

/// 源站按路径记录尝试次数（首次尝试失败、重试/回退后第二次尝试成功）。
#[derive(Default)]
struct RetryOriginState {
    attempts: Mutex<HashMap<String, usize>>,
}

impl RetryOriginState {
    fn bump(&self, path: &str) -> usize {
        let mut map = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = map.entry(path.to_string()).or_insert(0);
        *count += 1;
        *count
    }

    fn attempts(&self, path: &str) -> usize {
        self.attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(path)
            .copied()
            .unwrap_or(0)
    }
}

// ===========================================================================
// 本地 h2 源站（TLS ALPN=h2）：首次尝试 103+RST，第二次尝试 103+200
// ===========================================================================

fn h2_head(status: u16, headers: &[(&str, &str)]) -> Response<()> {
    let mut builder = Response::builder().status(StatusCode::from_u16(status).expect("合法状态码"));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(()).expect("构造 h2 源站响应失败")
}

fn send_h2_final(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: u16,
    headers: &[(&str, &str)],
    body: &'static [u8],
    is_head: bool,
) {
    let end_of_stream = is_head || body.is_empty();
    let mut send_stream = respond
        .send_response(h2_head(status, headers), end_of_stream)
        .expect("h2 源站 send_response 失败");
    if !end_of_stream {
        send_stream
            .send_data(Bytes::from_static(body), true)
            .expect("h2 源站 send_data 失败");
    }
}

async fn spawn_retry_h2_origin() -> (Origin, Arc<RetryOriginState>) {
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
    let state = Arc::new(RetryOriginState::default());
    let state_for_task = state.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let state = state_for_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(result) = conn.accept().await {
                    let Ok((request, respond)) = result else {
                        break;
                    };
                    let state = state.clone();
                    tokio::spawn(serve_retry_h2_stream(request, respond, state));
                }
            });
        }
    });
    (
        Origin {
            port,
            _task: task,
        },
        state,
    )
}

async fn serve_retry_h2_stream(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    state: Arc<RetryOriginState>,
) {
    let path = request.uri().path().to_string();
    let is_head = request.method() == http::Method::HEAD;
    let _body = request.into_body();
    match path.as_str() {
        "/base" => {
            send_h2_final(
                &mut respond,
                200,
                &[("content-type", "text/plain")],
                b"base-body",
                is_head,
            );
        }
        "/rst-once" | "/pool-rst-once" => {
            let attempt = state.bump(&path);
            let attempt_text = attempt.to_string();
            let link = format!("</attempt{attempt}.css>; rel=preload");
            respond
                .send_informational(h2_head(
                    103,
                    &[("link", link.as_str()), ("x-attempt", attempt_text.as_str())],
                ))
                .expect("h2 源站发 103 失败");
            if attempt == 1 {
                // 首次尝试：先发 103 再 RST_STREAM（remote RST → 代理重试/回退）。
                tokio::time::sleep(Duration::from_millis(40)).await;
                respond.send_reset(h2::Reason::INTERNAL_ERROR);
            } else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let body: &'static [u8] = if path == "/rst-once" {
                    b"retry-ok"
                } else {
                    b"fallback-ok"
                };
                send_h2_final(
                    &mut respond,
                    200,
                    &[("content-type", "text/plain")],
                    body,
                    is_head,
                );
            }
        }
        "/rst-twice" => {
            // 两次尝试都 103 + RST：重试也失败 → 502，且只允许带重试那次的 103。
            let attempt = state.bump("/rst-twice");
            let attempt_text = attempt.to_string();
            respond
                .send_informational(h2_head(103, &[("x-attempt", attempt_text.as_str())]))
                .expect("h2 源站发 103 失败");
            tokio::time::sleep(Duration::from_millis(30)).await;
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
        }
        _ => {
            send_h2_final(
                &mut respond,
                404,
                &[("content-type", "text/plain")],
                b"not-found",
                is_head,
            );
        }
    }
}

// ===========================================================================
// 本地 h1 源站（TLS 不回 ALPN → 代理出站按 h1）：复用连接首次尝试 103 后断开
// ===========================================================================

fn h1_reply(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n").into_bytes();
    for (name, value) in headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

async fn spawn_retry_h1_origin() -> (Origin, Arc<RetryOriginState>) {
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
    // 源站不回 ALPN：h2 入站镜像出的出站 ClientHello 未协商出 ALPN → 代理按 h1 出站
    // （与 `h2_1xx_product_test.rs` 的 h1 源站同装置）。
    cfg.alpn_protocols = Vec::new();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定 h1 源站失败");
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(RetryOriginState::default());
    let state_for_task = state.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let state = state_for_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                serve_retry_h1_conn(tls, state).await;
            });
        }
    });
    (
        Origin {
            port,
            _task: task,
        },
        state,
    )
}

/// 逐个连接处理 GET：读请求头（测试只发无体 GET），按路径/尝试次数回字节。
async fn serve_retry_h1_conn<S>(mut stream: S, state: Arc<RetryOriginState>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match stream.read(&mut tmp).await {
                Ok(0) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => return,
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        buf.drain(..head_end);
        let req_line = head.lines().next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let _method = parts.next().unwrap_or("GET");
        let target = parts.next().unwrap_or("/").to_string();
        let path = target.split('?').next().unwrap_or("/").to_string();
        match path.as_str() {
            "/base" => {
                let reply = h1_reply(
                    "200 OK",
                    &[("Content-Type", "text/plain"), ("Content-Length", "7")],
                    b"base-h1",
                );
                if stream.write_all(&reply).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }
            "/pool-rst-once" => {
                let attempt = state.bump("/pool-rst-once");
                let interim = format!(
                    "HTTP/1.1 103 Early Hints\r\nLink: </attempt{attempt}.css>; rel=preload\r\nX-Attempt: {attempt}\r\n\r\n"
                );
                if stream.write_all(interim.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                if attempt == 1 {
                    // 发完 103 后不发最终响应直接关连接：hyper h1 客户端收到不完整消息 →
                    // `send_h1_reused` 失败 → `try_pooled_reuse` 回退新建连接。
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    return;
                }
                let reply = h1_reply(
                    "200 OK",
                    &[("Content-Type", "text/plain"), ("Content-Length", "11")],
                    b"fallback-h1",
                );
                if stream.write_all(&reply).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                return;
            }
            _ => {
                let reply = h1_reply(
                    "404 Not Found",
                    &[("Content-Type", "text/plain"), ("Content-Length", "9")],
                    b"not-found",
                );
                if stream.write_all(&reply).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                return;
            }
        }
    }
}

// ===========================================================================
// h2 客户端（CONNECT 隧道 + MITM TLS ALPN=h2 + raw `h2` crate 客户端）
// ===========================================================================

#[derive(Debug, Clone)]
struct H2Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// 1xx 中间响应（按到达顺序）：(status, headers)。
    interims: Vec<(u16, Vec<(String, String)>)>,
}

impl H2Reply {
    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    #[allow(dead_code)]
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn interim_statuses(&self) -> Vec<u16> {
        self.interims.iter().map(|(status, _)| *status).collect()
    }

    fn interim_header(&self, index: usize, name: &str) -> Option<&str> {
        self.interims
            .get(index)
            .and_then(|(_, headers)| headers.iter().find(|(k, _)| k == name))
            .map(|(_, v)| v.as_str())
    }
}

fn header_pairs(headers: &http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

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

async fn collect_interims(
    response_fut: &mut h2::client::ResponseFuture,
) -> Result<Vec<(u16, Vec<(String, String)>)>, h2::Error> {
    let mut interims = Vec::new();
    std::future::poll_fn(|cx| loop {
        match response_fut.poll_informational(cx) {
            Poll::Ready(Some(Ok(response))) => {
                interims.push((response.status().as_u16(), header_pairs(response.headers())));
            }
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
            Poll::Ready(None) => return Poll::Ready(Ok(std::mem::take(&mut interims))),
            Poll::Pending => return Poll::Pending,
        }
    })
    .await
}

async fn h2_exchange(
    sender: &mut h2::client::SendRequest<Bytes>,
    origin_port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&'static [u8]>,
) -> H2Reply {
    let uri = format!("https://localhost:{origin_port}{path}");
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder.body(()).expect("构造 h2 请求失败");
    let (mut response_fut, mut send_stream) = sender
        .send_request(request, body.is_none())
        .expect("h2 send_request 失败");
    if let Some(chunk) = body {
        send_stream.reserve_capacity(chunk.len());
        send_stream
            .send_data(Bytes::from_static(chunk), true)
            .expect("h2 send_data 失败");
    }
    let interims = collect_interims(&mut response_fut)
        .await
        .expect("读取 1xx 中间响应失败");
    let response = response_fut.await.expect("等待最终响应失败");
    let status = response.status().as_u16();
    let resp_headers = header_pairs(response.headers());
    let mut recv = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.expect("读取响应正文失败");
        let _ = recv.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    H2Reply {
        status,
        headers: resp_headers,
        body: data,
        interims,
    }
}

impl H2Conn {
    async fn call(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&'static [u8]>,
    ) -> H2Reply {
        tokio::time::timeout(
            REQUEST_TIMEOUT,
            h2_exchange(
                &mut self.sender,
                self.origin_port,
                method,
                path,
                headers,
                body,
            ),
        )
        .await
        .expect("h2 请求超时")
    }
}

// ===========================================================================
// 测试 1：forward_h2 的 RST 重试——失败尝试的 103 丢弃，重试成功只下发一次 103
// ===========================================================================

#[tokio::test]
async fn retry_rst_once_discards_first_attempt_interim_and_succeeds() {
    let _ = local_ca();
    let (origin, state) = spawn_retry_h2_origin().await;
    let proxy = start_proxy().await;
    let mut conn = open_h2(&proxy, origin.port).await;

    // GET 空体 → `retryable_body` 为真；上游首次尝试 103+RST → `h2_retry_after_rst` 新建连接重试。
    let reply = conn.call("GET", "/rst-once", &[], None).await;
    assert_eq!(
        state.attempts("/rst-once"),
        2,
        "应发生 RST 重试（2 次尝试）；若为 1 说明重试未触发: status={} interims={:?}",
        reply.status,
        reply.interims
    );
    assert_eq!(
        reply.status, 200,
        "RST 重试应成功拿到最终响应: interims={:?}",
        reply.interims
    );
    assert_eq!(reply.body_text(), "retry-ok");
    assert_eq!(
        reply.interim_statuses(),
        vec![103],
        "重试成功后客户端只能收到 1 条 103（不得出现 [103,103]）: {:?}",
        reply.interims
    );
    assert_eq!(
        reply.interim_header(0, "x-attempt"),
        Some("2"),
        "下发的 103 必须来自成功那次尝试（尝试 2），首次尝试的 103 应已丢弃: {:?}",
        reply.interims
    );
    assert_eq!(
        reply.interim_header(0, "link"),
        Some("</attempt2.css>; rel=preload")
    );

    // 同一入站 h2 连接的后续请求不串 1xx。
    let base = conn.call("GET", "/base", &[], None).await;
    assert_eq!(base.status, 200);
    assert_eq!(base.body_text(), "base-body");
    assert!(
        base.interims.is_empty(),
        "后续请求不得串入上一次请求的 1xx: {:?}",
        base.interims
    );
}

// ===========================================================================
// 测试 2：RST 重试也失败——最终 502 只带重试那次的 103（不重复、不丢）
// ===========================================================================

#[tokio::test]
async fn retry_rst_twice_keeps_only_retry_attempt_interim_on_502() {
    let _ = local_ca();
    let (origin, state) = spawn_retry_h2_origin().await;
    let proxy = start_proxy().await;
    let mut conn = open_h2(&proxy, origin.port).await;

    let reply = conn.call("GET", "/rst-twice", &[], None).await;
    assert_eq!(
        state.attempts("/rst-twice"),
        2,
        "应发生且只发生一次重试（共 2 次尝试）: status={} interims={:?}",
        reply.status,
        reply.interims
    );
    assert_eq!(
        reply.status, 502,
        "重试也失败必须回 502: interims={:?}",
        reply.interims
    );
    assert_eq!(
        reply.interim_statuses(),
        vec![103],
        "502 只应带重试那一次已捕获的 103（不得 [103,103]、也不得丢）: {:?}",
        reply.interims
    );
    assert_eq!(
        reply.interim_header(0, "x-attempt"),
        Some("2"),
        "下发的 103 必须来自重试那一次尝试: {:?}",
        reply.interims
    );

    // 连接仍可继续请求，且不串 1xx。
    let base = conn.call("GET", "/base", &[], None).await;
    assert_eq!(base.status, 200);
    assert_eq!(base.body_text(), "base-body");
    assert!(
        base.interims.is_empty(),
        "后续请求不得串入失败请求的 1xx: {:?}",
        base.interims
    );
}

// ===========================================================================
// 测试 3：出站池 h2 复用失败回退新建——池连接已收 103 后 RST，回退后只下发新连接的 103
// ===========================================================================

#[tokio::test]
async fn pooled_h2_reuse_failure_discards_first_attempt_interim_before_fallback() {
    let _ = local_ca();
    let (origin, state) = spawn_retry_h2_origin().await;
    let proxy = start_proxy().await;
    let mut conn = open_h2(&proxy, origin.port).await;

    // 1) 预热出站连接池：GET /base 走 forward_h2 新建连接，成功后连接留在 h2 池。
    let base = conn.call("GET", "/base", &[], None).await;
    assert_eq!(base.status, 200);
    assert_eq!(base.body_text(), "base-body");
    assert!(base.interims.is_empty(), "预热请求不应有 1xx: {:?}", base.interims);

    // 2) 同源站第二个空体 GET：命中池内 h2 连接；源站发 103 后 RST → 池复用失败淘汰回退新建；
    //    新建连接（尝试 2）发 103+200 → 客户端只应收到尝试 2 的 103。
    let reply = conn.call("GET", "/pool-rst-once", &[], None).await;
    assert_eq!(
        state.attempts("/pool-rst-once"),
        2,
        "应发生『池复用失败 + 回退新建』共 2 次尝试（若为 1 说明未命中池复用）: status={} interims={:?}",
        reply.status,
        reply.interims
    );
    assert_eq!(
        reply.status, 200,
        "池复用失败回退新建后应成功: interims={:?}",
        reply.interims
    );
    assert_eq!(reply.body_text(), "fallback-ok");
    assert_eq!(
        reply.interim_statuses(),
        vec![103],
        "回退成功后客户端只能收到 1 条 103（不得 [103,103]）: {:?}",
        reply.interims
    );
    assert_eq!(
        reply.interim_header(0, "x-attempt"),
        Some("2"),
        "下发的 103 必须来自成功那次尝试（尝试 2）: {:?}",
        reply.interims
    );
    assert_eq!(
        reply.interim_header(0, "link"),
        Some("</attempt2.css>; rel=preload")
    );
}

// ===========================================================================
// 测试 4：出站池 h1 复用失败回退新建（h2 入站 + h1 源站）——池连接已收 103 后断开
// ===========================================================================

#[tokio::test]
async fn pooled_h1_reuse_failure_discards_first_attempt_interim_before_fallback() {
    let _ = local_ca();
    let (origin, state) = spawn_retry_h1_origin().await;
    let proxy = start_proxy().await;
    let mut conn = open_h2(&proxy, origin.port).await;

    // 1) 预热：h2 入站 + h1 源站（源站不回 ALPN → 出站按 h1），/base 成功并把 h1 连接还池。
    let base = conn.call("GET", "/base", &[], None).await;
    assert_eq!(base.status, 200);
    assert_eq!(base.body_text(), "base-h1");
    assert!(base.interims.is_empty(), "预热请求不应有 1xx: {:?}", base.interims);

    // 2) 第二个空体 GET 命中池内 h1 连接：源站发 103 后断开 → `send_h1_reused` 失败回退新建；
    //    新连接（尝试 2）发 103+200 → 客户端只应收到尝试 2 的 103。
    let reply = conn.call("GET", "/pool-rst-once", &[], None).await;
    assert_eq!(
        state.attempts("/pool-rst-once"),
        2,
        "应发生『h1 池复用失败 + 回退新建』共 2 次尝试（若为 1 说明未命中池复用）: status={} interims={:?}",
        reply.status,
        reply.interims
    );
    assert_eq!(
        reply.status, 200,
        "h1 池复用失败回退新建后应成功: interims={:?}",
        reply.interims
    );
    assert_eq!(reply.body_text(), "fallback-h1");
    assert_eq!(
        reply.interim_statuses(),
        vec![103],
        "回退成功后客户端只能收到 1 条 103（不得 [103,103]）: {:?}",
        reply.interims
    );
    assert_eq!(
        reply.interim_header(0, "x-attempt"),
        Some("2"),
        "下发的 103 必须来自成功那次尝试（尝试 2）: {:?}",
        reply.interims
    );
    assert_eq!(
        reply.interim_header(0, "link"),
        Some("</attempt2.css>; rel=preload")
    );
}
