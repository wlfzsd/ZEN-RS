//! 2026-12-15 用户令：T5 / S-B5.2 HTTP/2 入站 1xx 中间响应回传产品级回环测试。
//!
//! 全程 127.0.0.1 离线（本地 TLS h2 / h1 源站 + 代理 MITM），不访问任何真实站点。覆盖：
//! * h2 入站 + h2 源站：103 Early Hints / 100 Continue / 100+103 顺序在最终响应前按流回传；
//! * h2 入站 + h1 源站（源站不回 ALPN → 出站按 h1）：`on_informational` 捕获后经 vendor
//!   hyper h2 服务端回传，并按 h2 规则剔除 `Connection` 列名与逐跳头；
//! * 多流并发：6 条流各自两条 103 顺序保持、`x-stream` 头不串流、正文不串；
//! * 请求侧 `Expect: 100-continue`：h2 入站不自动回 100（RFC 9113），上游 100 恰好转发一次；
//! * HEAD/204/304：1xx 仍先发，最终响应无正文、body 为空；
//! * 缓冲改写路径保留 1xx；过滤器失败 502、上游 RST 502 仍先发已捕获 1xx；
//! * 普通响应不伪造 1xx；同一 h2 连接的后续请求不串 1xx。

use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_core::{ErrorKind, ZenError};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

// ===========================================================================
// 过滤器替身
// ===========================================================================

/// 模拟过滤器的响应钩子：
/// * `body_rules` → `may_modify_response` / `may_modify_document_body`（正文级规则，触发缓冲）；
/// * `replace` → `handle_response` 里把 `from` 换成 `to`；
/// * `fail_response` → `handle_response` 返回 Err（验证过滤器失败 502 仍先发 1xx）。
struct TestFilter {
    body_rules: bool,
    replace: Option<(Vec<u8>, Vec<u8>)>,
    fail_response: bool,
    response_calls: AtomicUsize,
}

impl TestFilter {
    fn none() -> Self {
        Self {
            body_rules: false,
            replace: None,
            fail_response: false,
            response_calls: AtomicUsize::new(0),
        }
    }

    fn buffered_replace(from: &[u8], to: &[u8]) -> Self {
        Self {
            body_rules: true,
            replace: Some((from.to_vec(), to.to_vec())),
            fail_response: false,
            response_calls: AtomicUsize::new(0),
        }
    }

    fn failing() -> Self {
        Self {
            body_rules: true,
            replace: None,
            fail_response: true,
            response_calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.response_calls.load(Ordering::SeqCst)
    }
}

impl RequestFilter for TestFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        self.response_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_response {
            return Err(ZenError::new(
                ErrorKind::Invalid,
                "test filter failure (h2 1xx product test)",
            ));
        }
        if let Some((from, to)) = &self.replace {
            if let Some(pos) = find_subslice(&res.body, from) {
                let mut next = Vec::with_capacity(res.body.len() - from.len() + to.len());
                next.extend_from_slice(&res.body[..pos]);
                next.extend_from_slice(to);
                next.extend_from_slice(&res.body[pos + from.len()..]);
                res.body = next;
                return Ok(vec!["test-replace".to_string()]);
            }
        }
        Ok(Vec::new())
    }

    fn may_modify_response(&self, _req: &ReqInfo) -> bool {
        self.body_rules
    }

    fn may_modify_document_body(&self, _req: &ReqInfo, _is_html: bool) -> bool {
        self.body_rules
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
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

async fn start_proxy(filter: Arc<TestFilter>) -> Proxy {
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
            .push(rcgen::DnType::CommonName, "zen-net T5 h2 1xx 测试 CA");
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

// ===========================================================================
// 本地 h2 源站（TLS ALPN=h2，raw `h2` crate 服务端；按路径发 1xx/最终响应）
// ===========================================================================

async fn spawn_h2_origin() -> Origin {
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
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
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
                    tokio::spawn(serve_h2_stream(request, respond));
                }
            });
        }
    });
    Origin { port, _task: task }
}

fn h2_head(status: u16, headers: &[(&str, &str)]) -> Response<()> {
    let mut builder = Response::builder().status(StatusCode::from_u16(status).expect("合法状态码"));
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(()).expect("构造 h2 源站响应失败")
}

async fn read_h2_body_async(mut body: h2::RecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let Ok(chunk) = chunk else {
            break;
        };
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    out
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

/// h2 源站单流处理：1xx 在最终响应前发出（`SendResponse::send_informational`）。
async fn serve_h2_stream(request: Request<h2::RecvStream>, mut respond: h2::server::SendResponse<Bytes>) {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let is_head = method == http::Method::HEAD;
    let req_body = request.into_body();
    match path.as_str() {
        "/early-hints" => {
            respond
                .send_informational(h2_head(
                    103,
                    &[
                        ("link", "</style.css>; rel=preload; as=style"),
                        ("x-early", "1"),
                    ],
                ))
                .expect("h2 源站发 103 失败");
            send_h2_final(
                &mut respond,
                200,
                &[("content-type", "text/html; charset=utf-8")],
                b"hints-ok",
                is_head,
            );
        }
        "/two-interims" => {
            respond.send_informational(h2_head(100, &[])).expect("h2 源站发 100 失败");
            tokio::time::sleep(Duration::from_millis(5)).await;
            respond
                .send_informational(h2_head(
                    103,
                    &[("link", "</two.css>; rel=preload"), ("x-two", "1")],
                ))
                .expect("h2 源站发 103 失败");
            send_h2_final(
                &mut respond,
                200,
                &[("content-type", "text/plain")],
                b"two-ok",
                is_head,
            );
        }
        "/continue" => {
            respond.send_informational(h2_head(100, &[])).expect("h2 源站发 100 失败");
            let _got = read_h2_body_async(req_body).await;
            send_h2_final(
                &mut respond,
                200,
                &[("content-type", "text/plain")],
                b"done",
                is_head,
            );
        }
        "/base" => {
            send_h2_final(
                &mut respond,
                200,
                &[("content-type", "text/plain")],
                b"base-body",
                is_head,
            );
        }
        "/no-content" => {
            send_h2_final(&mut respond, 204, &[("x-marker", "204")], b"", true);
        }
        "/not-modified" => {
            send_h2_final(&mut respond, 304, &[("etag", "\"abc\"")], b"", true);
        }
        "/hints-then-reset" => {
            respond
                .send_informational(h2_head(103, &[("x-early", "reset")]))
                .expect("h2 源站发 103 失败");
            tokio::time::sleep(Duration::from_millis(80)).await;
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
        }
        other if other.starts_with("/stream/") => {
            let id = other.trim_start_matches("/stream/").to_string();
            let id_num: u64 = id.parse().unwrap_or(99);
            let delay_ms = 10u64.saturating_mul(6u64.saturating_sub(id_num.min(5)));
            let link = format!("</s{id}.css>; rel=preload");
            respond
                .send_informational(h2_head(
                    103,
                    &[("x-stream", id.as_str()), ("link", link.as_str())],
                ))
                .expect("h2 源站发首条 103 失败");
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            respond
                .send_informational(h2_head(103, &[("x-stream-late", id.as_str())]))
                .expect("h2 源站发次条 103 失败");
            let body: &'static [u8] = match id.as_str() {
                "0" => b"stream-0",
                "1" => b"stream-1",
                "2" => b"stream-2",
                "3" => b"stream-3",
                "4" => b"stream-4",
                _ => b"stream-5",
            };
            send_h2_final(
                &mut respond,
                200,
                &[("content-type", "text/plain")],
                body,
                is_head,
            );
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
// 本地 h1 源站（TLS 不回 ALPN → 代理出站按 h1；验证 `on_informational` 捕获路径）
// ===========================================================================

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
    // 源站不回 ALPN：镜像出站 ClientHello 只带 h2（来自 h2 入站），源站未选 ALPN →
    // 出站 `alpn_protocol()==None` → 代理按 h1 出站（与 Go 版「http/1.1 或 None → h1」一致）。
    cfg.alpn_protocols = Vec::new();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定 h1 源站失败");
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                serve_h1_conn(tls).await;
            });
        }
    });
    Origin { port, _task: task }
}

fn h1_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n").into_bytes();
    for (name, value) in headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn h1_origin_reply(method: &str, path: &str, _req_body: &[u8]) -> Vec<u8> {
    let _ = method;
    match path {
        "/early-hints" => {
            let mut out = Vec::new();
            out.extend_from_slice(
                b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload; as=style\r\nX-Early: 1\r\n\r\n",
            );
            out.extend_from_slice(&h1_response(
                "200 OK",
                &[("Content-Type", "text/plain"), ("Content-Length", "8")],
                b"hints-ok",
            ));
            out
        }
        "/early-hints-hop" => {
            // 103 带 `Connection: X-Hop` 与 `X-Hop`：vendor hyper h2 服务端发送前必须按 h2
            // 规则剔除 `Connection` 及其列名（`strip_connection_headers`）；h2 客户端只能看到
            // `link` / `x-early`，看不到 `connection` / `x-hop`。
            let mut out = Vec::new();
            out.extend_from_slice(
                b"HTTP/1.1 103 Early Hints\r\nConnection: X-Hop\r\nX-Hop: drop\r\nLink: </style.css>; rel=preload; as=style\r\nX-Early: 1\r\n\r\n",
            );
            out.extend_from_slice(&h1_response(
                "200 OK",
                &[("Content-Type", "text/plain"), ("Content-Length", "8")],
                b"hints-ok",
            ));
            out
        }
        "/continue" => {
            let mut out = Vec::new();
            out.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
            out.extend_from_slice(&h1_response(
                "200 OK",
                &[("Content-Type", "text/plain"), ("Content-Length", "4")],
                b"done",
            ));
            out
        }
        "/base" => h1_response(
            "200 OK",
            &[("Content-Type", "text/plain"), ("Content-Length", "9")],
            b"base-body",
        ),
        _ => h1_response(
            "404 Not Found",
            &[("Content-Type", "text/plain"), ("Content-Length", "9")],
            b"not-found",
        ),
    }
}

async fn read_h1_request_body<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    tmp: &mut [u8],
    headers: &[(String, String)],
) -> Option<Vec<u8>> {
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        let mut body = Vec::new();
        loop {
            let line_end = loop {
                if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                    break pos;
                }
                match stream.read(tmp).await {
                    Ok(0) => return None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(_) => return None,
                }
            };
            let line = String::from_utf8_lossy(&buf[..line_end]).to_string();
            buf.drain(..line_end + 2);
            let size_text = line
                .trim()
                .split(';')
                .next()
                .unwrap_or("0")
                .trim()
                .to_string();
            let size = usize::from_str_radix(&size_text, 16).unwrap_or(0);
            if size == 0 {
                loop {
                    let end = loop {
                        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                            break pos;
                        }
                        match stream.read(tmp).await {
                            Ok(0) => return None,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            Err(_) => return None,
                        }
                    };
                    let trailer = String::from_utf8_lossy(&buf[..end]).to_string();
                    buf.drain(..end + 2);
                    if trailer.is_empty() {
                        break;
                    }
                }
                return Some(body);
            }
            while buf.len() < size + 2 {
                match stream.read(tmp).await {
                    Ok(0) => return None,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(_) => return None,
                }
            }
            body.extend_from_slice(&buf[..size]);
            buf.drain(..size + 2);
        }
    }
    let content_length: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < content_length {
        match stream.read(tmp).await {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
    }
    Some(buf.drain(..content_length).collect())
}

async fn serve_h1_conn<S>(mut stream: S)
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
        let mut lines = head.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_string();
        let target = parts.next().unwrap_or("/").to_string();
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        let Some(req_body) =
            read_h1_request_body(&mut stream, &mut buf, &mut tmp, &headers).await
        else {
            return;
        };
        let path = target.split('?').next().unwrap_or("/");
        let reply = h1_origin_reply(&method, path, &req_body);
        if stream.write_all(&reply).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
        let close = headers
            .iter()
            .find(|(k, _)| k == "connection")
            .map(|(_, v)| v.eq_ignore_ascii_case("close"))
            .unwrap_or(false);
        if close {
            return;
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

fn assert_no_hop_headers(reply: &H2Reply, index: usize) {
    for hop in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        assert!(
            reply.interim_header(index, hop).is_none(),
            "1xx 不得携带逐跳头 {hop}: {:?}",
            reply.interims
        );
    }
}

// ===========================================================================
// 测试 1：h2 入站 + h2 源站——103/100/顺序/普通响应不伪造/后续请求不串
// ===========================================================================

#[tokio::test]
async fn t5_h2_inbound_h2_origin_forwards_early_hints_continue_and_order() {
    let _ = local_ca();
    let origin = spawn_h2_origin().await;
    let proxy = start_proxy(Arc::new(TestFilter::none())).await;
    let mut conn = open_h2(&proxy, origin.port).await;

    // 103 Early Hints：最终响应前到达，头值原样，逐跳头缺失。
    let hints = conn.call("GET", "/early-hints", &[], None).await;
    assert_eq!(hints.status, 200);
    assert_eq!(hints.body_text(), "hints-ok");
    assert_eq!(hints.interim_statuses(), vec![103]);
    assert_eq!(
        hints.interim_header(0, "link"),
        Some("</style.css>; rel=preload; as=style"),
        "103 的 link 头必须原样回传: {:?}",
        hints.interims
    );
    assert_eq!(hints.interim_header(0, "x-early"), Some("1"));
    assert_no_hop_headers(&hints, 0);

    // keep-alive 下一请求：普通响应不得携带上一条流的 1xx，也不得伪造 1xx。
    let base = conn.call("GET", "/base", &[], None).await;
    assert_eq!(base.status, 200);
    assert_eq!(base.body_text(), "base-body");
    assert!(
        base.interims.is_empty(),
        "普通响应不得带 1xx: {:?}",
        base.interims
    );

    // 100 Continue（h2 入站不自动回 100；上游 100 原样转发）。
    let cont = conn.call("GET", "/continue", &[], None).await;
    assert_eq!(cont.status, 200);
    assert_eq!(cont.body_text(), "done");
    assert_eq!(cont.interim_statuses(), vec![100]);
    assert_no_hop_headers(&cont, 0);

    // 100 后接 103：多条 1xx 按上游到达顺序回传。
    let two = conn.call("GET", "/two-interims", &[], None).await;
    assert_eq!(two.status, 200);
    assert_eq!(two.body_text(), "two-ok");
    assert_eq!(two.interim_statuses(), vec![100, 103]);
    assert_eq!(two.interim_header(1, "link"), Some("</two.css>; rel=preload"));
    assert_eq!(two.interim_header(1, "x-two"), Some("1"));
    assert_no_hop_headers(&two, 1);

    // 再来一个普通请求：前面所有 1xx 均已消费，不串入后续响应。
    let base2 = conn.call("GET", "/base", &[], None).await;
    assert_eq!(base2.status, 200);
    assert!(base2.interims.is_empty(), "后续请求不得串 1xx: {:?}", base2.interims);
}

// ===========================================================================
// 测试 2：h2 入站 + h1 源站——on_informational 捕获 + h2 头过滤 + Expect 100 恰好一次
// ===========================================================================

#[tokio::test]
async fn t5_h2_inbound_h1_origin_forwards_early_hints_and_single_continue() {
    let _ = local_ca();
    let origin = spawn_h1_origin().await;
    let proxy = start_proxy(Arc::new(TestFilter::none())).await;
    let mut conn = open_h2(&proxy, origin.port).await;

    // h1 源站的 103 带 `Connection: X-Hop` + `X-Hop`：vendor hyper h2 服务端发送前剔除
    // Connection 及其列名，h2 客户端只应看到 link / x-early。
    let hints = conn.call("GET", "/early-hints-hop", &[], None).await;
    assert_eq!(hints.status, 200);
    assert_eq!(hints.body_text(), "hints-ok");
    assert_eq!(hints.interim_statuses(), vec![103]);
    assert_eq!(
        hints.interim_header(0, "link"),
        Some("</style.css>; rel=preload; as=style"),
        "103 的 link 头必须原样回传: {:?}",
        hints.interims
    );
    assert_eq!(hints.interim_header(0, "x-early"), Some("1"));
    assert!(
        hints.interim_header(0, "connection").is_none(),
        "Connection 头必须在 h2 发送前剔除: {:?}",
        hints.interims
    );
    assert!(
        hints.interim_header(0, "x-hop").is_none(),
        "Connection 列名 X-Hop 必须在 h2 发送前剔除: {:?}",
        hints.interims
    );
    assert_no_hop_headers(&hints, 0);

    // 普通 103（不带逐跳头）同样回传。
    let plain_hints = conn.call("GET", "/early-hints", &[], None).await;
    assert_eq!(plain_hints.status, 200);
    assert_eq!(plain_hints.interim_statuses(), vec![103]);
    assert_eq!(plain_hints.interim_header(0, "x-early"), Some("1"));

    // GET /continue：上游 100 原样转发一次。
    let cont = conn.call("GET", "/continue", &[], None).await;
    assert_eq!(cont.status, 200);
    assert_eq!(cont.body_text(), "done");
    assert_eq!(cont.interim_statuses(), vec![100], "上游 100 必须恰好一个");

    // POST + `Expect: 100-continue`（请求体随头之后立即发送）：h2 入站不会自动回 100，
    // 因此上游的 100 必须恰好转发一次（且只一次）。
    let post = conn
        .call(
            "POST",
            "/continue",
            &[("expect", "100-continue")],
            Some(b"hello-body"),
        )
        .await;
    assert_eq!(post.status, 200);
    assert_eq!(post.body_text(), "done");
    assert_eq!(
        post.interim_statuses(),
        vec![100],
        "POST+Expect 必须恰好一个 100: {:?}",
        post.interims
    );

    // 下一请求不串 100。
    let base = conn.call("GET", "/base", &[], None).await;
    assert_eq!(base.status, 200);
    assert_eq!(base.body_text(), "base-body");
    assert!(base.interims.is_empty(), "keep-alive 后续请求不得串 100: {:?}", base.interims);
}

// ===========================================================================
// 测试 3：同一 h2 连接 6 条并发流——每条流的两条 103 顺序/头/正文互不串流
// ===========================================================================

#[tokio::test]
async fn t5_h2_inbound_multistream_interims_stay_per_stream_and_ordered() {
    let _ = local_ca();
    let origin = spawn_h2_origin().await;
    let proxy = start_proxy(Arc::new(TestFilter::none())).await;
    let mut conn = open_h2(&proxy, origin.port).await;
    let origin_port = origin.port;
    let mut tasks = Vec::new();
    for id in 0..6u16 {
        let mut sender = conn.sender.clone();
        tasks.push(tokio::spawn(async move {
            let path = format!("/stream/{id}");
            let reply = tokio::time::timeout(
                REQUEST_TIMEOUT,
                h2_exchange(&mut sender, origin_port, "GET", &path, &[], None),
            )
            .await
            .expect("并发流请求超时");
            (id, reply)
        }));
    }
    for task in tasks {
        let (id, reply) = task.await.expect("并发流任务 panic");
        let id_text = id.to_string();
        let body = format!("stream-{id}");
        assert_eq!(reply.status, 200, "stream {id} 状态码");
        assert_eq!(reply.body_text(), body, "stream {id} 正文不得串");
        assert_eq!(
            reply.interim_statuses(),
            vec![103, 103],
            "stream {id} 应有两条 103: {:?}",
            reply.interims
        );
        assert_eq!(
            reply.interim_header(0, "x-stream"),
            Some(id_text.as_str()),
            "stream {id} 首条 103 的 x-stream 不得串流: {:?}",
            reply.interims
        );
        assert_eq!(
            reply.interim_header(0, "link"),
            Some(format!("</s{id}.css>; rel=preload").as_str()),
            "stream {id} 首条 103 的 link 不得串流: {:?}",
            reply.interims
        );
        assert_eq!(
            reply.interim_header(1, "x-stream-late"),
            Some(id_text.as_str()),
            "stream {id} 次条 103 的 x-stream-late 不得串流: {:?}",
            reply.interims
        );
        assert!(
            reply.interim_header(1, "x-stream").is_none(),
            "stream {id} 次条 103 不得带首条的头: {:?}",
            reply.interims
        );
    }
    // 连接仍可继续正常请求。
    let tail = conn.call("GET", "/base", &[], None).await;
    assert_eq!(tail.status, 200);
    assert!(tail.interims.is_empty());
}

// ===========================================================================
// 测试 4：HEAD / 204 / 304 语义（1xx 先发；最终响应无正文）
// ===========================================================================

#[tokio::test]
async fn t5_h2_inbound_head_204_304_semantics() {
    let _ = local_ca();
    let origin = spawn_h2_origin().await;
    let proxy = start_proxy(Arc::new(TestFilter::none())).await;
    let mut conn = open_h2(&proxy, origin.port).await;

    // HEAD /early-hints：103 仍先发；200 无正文（HEAD 语义）。
    let head = conn.call("HEAD", "/early-hints", &[], None).await;
    assert_eq!(head.status, 200);
    assert_eq!(head.interim_statuses(), vec![103]);
    assert!(head.body.is_empty(), "HEAD 响应不得有正文: {:?}", head.body);

    // 204 No Content：无 1xx、无正文、状态原样。
    let no_content = conn.call("GET", "/no-content", &[], None).await;
    assert_eq!(no_content.status, 204);
    assert_eq!(no_content.header("x-marker"), Some("204"));
    assert!(no_content.body.is_empty(), "204 不得有正文: {:?}", no_content.body);
    assert!(no_content.interims.is_empty(), "204 不得伪造 1xx: {:?}", no_content.interims);

    // 304 Not Modified：无 1xx、无正文、ETag 保留。
    let not_modified = conn.call("GET", "/not-modified", &[], None).await;
    assert_eq!(not_modified.status, 304);
    assert_eq!(not_modified.header("etag"), Some("\"abc\""));
    assert!(not_modified.body.is_empty(), "304 不得有正文: {:?}", not_modified.body);
    assert!(
        not_modified.interims.is_empty(),
        "304 不得伪造 1xx: {:?}",
        not_modified.interims
    );

    // 连接仍健康：普通 200 与 1xx 都正常。
    let base = conn.call("GET", "/base", &[], None).await;
    assert_eq!(base.status, 200);
    assert_eq!(base.body_text(), "base-body");
    assert!(base.interims.is_empty());
    let hints = conn.call("GET", "/early-hints", &[], None).await;
    assert_eq!(hints.interim_statuses(), vec![103]);
}

// ===========================================================================
// 测试 5：缓冲改写路径（有正文级规则）仍保留 1xx，且正文按规则替换
// ===========================================================================

#[tokio::test]
async fn t5_h2_inbound_buffered_response_path_keeps_early_hints() {
    let _ = local_ca();
    let origin = spawn_h2_origin().await;
    let filter = Arc::new(TestFilter::buffered_replace(b"hints-ok", b"hints-ok-buffered"));
    let proxy = start_proxy(filter.clone()).await;
    let mut conn = open_h2(&proxy, origin.port).await;

    // `Accept: text/html` → `RequestType::Document`（文档导航）；响应 `text/html` + `body_rules`
    // 触发整段缓冲 + `handle_response` 正文改写（证明走的是缓冲路径而非流式路径）。
    let hints = conn
        .call("GET", "/early-hints", &[("accept", "text/html")], None)
        .await;
    assert_eq!(hints.status, 200);
    assert_eq!(
        hints.body_text(),
        "hints-ok-buffered",
        "缓冲路径必须经 handle_response 改写正文（证明走了缓冲/过滤路径）"
    );
    assert_eq!(
        hints.interim_statuses(),
        vec![103],
        "缓冲/改写路径不得丢失 1xx: {:?}",
        hints.interims
    );
    assert_eq!(
        hints.interim_header(0, "link"),
        Some("</style.css>; rel=preload; as=style")
    );
    assert!(filter.calls() >= 1, "handle_response 必须被调用");

    // 缓冲路径之后的普通请求不串 1xx。
    let base = conn.call("GET", "/base", &[], None).await;
    assert_eq!(base.status, 200);
    assert!(base.interims.is_empty(), "缓冲路径后的请求不得串 1xx: {:?}", base.interims);
}

// ===========================================================================
// 测试 6：过滤器失败 502 与上游 RST 502 均保留已捕获的 1xx
// ===========================================================================

#[tokio::test]
async fn t5_h2_inbound_filter_error_502_keeps_early_hints() {
    let _ = local_ca();
    let origin = spawn_h2_origin().await;
    let proxy = start_proxy(Arc::new(TestFilter::failing())).await;
    let mut conn = open_h2(&proxy, origin.port).await;

    let failed = conn.call("GET", "/early-hints", &[], None).await;
    assert_eq!(failed.status, 502, "过滤器失败必须回 502");
    assert!(!failed.body.is_empty(), "502 错误页必须有正文");
    assert_eq!(
        failed.interim_statuses(),
        vec![103],
        "过滤器失败 502 之前已捕获的 103 不得丢: {:?}",
        failed.interims
    );
    assert_eq!(failed.interim_header(0, "x-early"), Some("1"));

    // 连接仍可继续：下一请求的 502 为独立响应（其 103 属于该请求自身）。
    let failed2 = conn.call("GET", "/early-hints", &[], None).await;
    assert_eq!(failed2.status, 502);
    assert_eq!(failed2.interim_statuses(), vec![103]);
}

#[tokio::test]
async fn t5_h2_inbound_upstream_reset_502_keeps_early_hints() {
    let _ = local_ca();
    let origin = spawn_h2_origin().await;
    let proxy = start_proxy(Arc::new(TestFilter::none())).await;
    let mut conn = open_h2(&proxy, origin.port).await;

    // POST 带体：RST 后不可重放（非 GET/HEAD 空体），直接走 h2 出站失败 → 502；
    // 失败前上游已发的 103 必须随 502 一起发出。
    let reset = conn
        .call("POST", "/hints-then-reset", &[], Some(b"reset-body"))
        .await;
    assert_eq!(reset.status, 502, "上游 RST 必须回 502");
    assert_eq!(
        reset.interim_statuses(),
        vec![103],
        "上游 RST 前的 103 不得丢: {:?}",
        reset.interims
    );
    assert_eq!(reset.interim_header(0, "x-early"), Some("reset"));

    // 连接仍可继续请求。
    let base = conn.call("GET", "/base", &[], None).await;
    assert_eq!(base.status, 200);
    assert!(base.interims.is_empty());
}
