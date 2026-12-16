//! 2026-12-15 用户令：S-B5 响应方向保真产品级回环测试。
//!
//! 全程 127.0.0.1 离线（本地明文/TLS h1 源站 + 代理），不访问任何真实站点。覆盖：
//! * T1：明文 h1 与 MITM h1 响应不自动补 `Date`，源站固定 `Date` 原样保留；
//! * T2：无规则/仅头级规则时文档导航保持流式（首块在源站发完前到达客户端）；通用元素隐藏
//!   规则仍缓冲 HTML，但 XHTML 不因注入资产缓冲；
//! * T3：进入缓冲但正文逐字节未变时恢复原 framing（原 CL 原值 / 原 chunked 不写 CL）；正文
//!   被 `$replace` 类规则改写后重算 CL（原 chunked 仍分块）；
//! * T4：trailers 条件透传（上游 `Trailer` 名单 + 客户端 `TE: trailers` 双门槛）；缓冲路径
//!   trailers 保留；无 TE 不送达；HEAD/204/304 不出现 `Trailer`/trailers；h1→h1 流式；
//! * T5-部分：h1→h1 1xx（103 Early Hints / 100 Continue）在最终响应前回传，keep-alive 下一
//!   请求不串 1xx；
//! * T10/C5：明文 GET 复用出站池连接（源站连接计数=1），POST 不复用（方法门）且各新建连接。

use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

const FIXED_DATE: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
const DOC_BODY: &str = r#"DOC:<div class="ad">AD</div>:RESPMARK:END"#;
const DOC_CHUNK_1: &str = r#"<div class="ad">AD</div>"#;
const DOC_CHUNK_2: &str = "RESPMARK";
const DOC_CHUNK_3: &str = "TAIL";
const HOLD: Duration = Duration::from_millis(900);
const EARLY_BUDGET: Duration = Duration::from_millis(450);

// ===========================================================================
// 过滤器替身：模拟真实引擎的两类缓冲上界
// ===========================================================================

/// 模拟 `FilterAdapter` 的两个钩子：
/// * `body_rules` → `may_modify_response`（正文级网络规则，如 `$replace`，对 HTML/XHTML 都生效）；
/// * `cosmetic_rules` → 注入资产（`may_modify_document_body` 只在 `is_html` 时算）；
/// * `replace` → `handle_response` 里的正文替换（命中才真正改正文）。
struct TestFilter {
    body_rules: bool,
    cosmetic_rules: bool,
    replace: Option<(Vec<u8>, Vec<u8>)>,
}

impl TestFilter {
    fn none() -> Self {
        Self {
            body_rules: false,
            cosmetic_rules: false,
            replace: None,
        }
    }

    fn with_replace(from: &[u8], to: &[u8]) -> Self {
        Self {
            body_rules: true,
            cosmetic_rules: false,
            replace: Some((from.to_vec(), to.to_vec())),
        }
    }
}

impl RequestFilter for TestFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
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

    fn may_modify_document_body(&self, _req: &ReqInfo, is_html: bool) -> bool {
        self.body_rules || (is_html && self.cosmetic_rules)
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

async fn start_proxy(filter: TestFilter, with_ca: bool) -> Proxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 CA 失败");
    let ca_der = ca.ca_der();
    let handle = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: if with_ca {
            Some(Arc::new(TestCa { ca }))
        } else {
            None
        },
        upstream: None,
        timeouts: Timeouts::default(),
        filter: Arc::new(filter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    Proxy {
        handle,
        ca_der,
        _ca_dir: if with_ca { Some(ca_dir) } else { None },
    }
}

// ===========================================================================
// 本地源站（明文或 TLS h1，127.0.0.1:0）
// ===========================================================================

/// 测试源站 TLS 证书（只签 `localhost`，离线）＋ `SSL_CERT_FILE` 让代理出站信任它。
fn local_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CA: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    CA.get_or_init(|| {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("生成 CA 私钥失败");
        let mut ca_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA 参数失败");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(
            rcgen::DnType::CommonName,
            "zen-net S-B5 响应保真测试 CA",
        );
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
    connections: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
}

async fn spawn_plain_origin() -> Origin {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定明文源站失败");
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let conns_task = connections.clone();
    let reqs_task = requests.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            conns_task.fetch_add(1, Ordering::SeqCst);
            let requests = reqs_task.clone();
            tokio::spawn(async move {
                serve_origin_conn(stream, requests).await;
            });
        }
    });
    Origin {
        port,
        connections,
        _task: task,
    }
}

async fn spawn_tls_origin() -> Origin {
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
        .expect("绑定 TLS 源站失败");
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let conns_task = connections.clone();
    let reqs_task = requests.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            conns_task.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let requests = reqs_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                serve_origin_conn(tls, requests).await;
            });
        }
    });
    Origin {
        port,
        connections,
        _task: task,
    }
}

/// 源站单连接循环：读 h1 请求（支持 keep-alive 与 Content-Length 请求体），按路径回响应。
async fn serve_origin_conn<S>(mut stream: S, requests: Arc<AtomicUsize>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        // 读请求头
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
        requests.fetch_add(1, Ordering::SeqCst);
        let mut lines = head.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_string();
        let target = parts.next().unwrap_or("/").to_string();
        let mut req_headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                req_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        let content_length: usize = req_headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        while buf.len() < content_length {
            match stream.read(&mut tmp).await {
                Ok(0) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => return,
            }
        }
        let req_body: Vec<u8> = buf.drain(..content_length).collect();
        // 目标可能是 absolute-form（明文 forward）或 origin-form
        let path = if let Some(rest) = target.strip_prefix("http://") {
            rest.find('/').map(|i| &rest[i..]).unwrap_or("/")
        } else {
            target.split('?').next().unwrap_or("/")
        };
        let path = path.split('?').next().unwrap_or("/");
        let reply = origin_reply(&method, path, &req_body);
        if stream.write_all(&reply.first).await.is_err() {
            return;
        }
        let _ = stream.flush().await;
        if !reply.hold.is_zero() {
            tokio::time::sleep(reply.hold).await;
        }
        if !reply.rest.is_empty() {
            if stream.write_all(&reply.rest).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
        }
        let close = req_headers
            .iter()
            .find(|(k, _)| k == "connection")
            .map(|(_, v)| v.eq_ignore_ascii_case("close"))
            .unwrap_or(false);
        if close {
            return;
        }
    }
}

struct OriginReply {
    first: Vec<u8>,
    rest: Vec<u8>,
    hold: Duration,
}

impl OriginReply {
    fn plain(bytes: Vec<u8>) -> Self {
        Self {
            first: bytes,
            rest: Vec::new(),
            hold: Duration::ZERO,
        }
    }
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

fn chunk(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

/// 源站路由（本地离线固定夹具）。
fn origin_reply(method: &str, path: &str, req_body: &[u8]) -> OriginReply {
    let is_head = method == "HEAD";
    match path {
        "/base" => OriginReply::plain(h1_response(
            "200 OK",
            &[
                ("Date", FIXED_DATE),
                ("Content-Type", "text/plain"),
                ("Content-Length", "9"),
            ],
            b"base-body",
        )),
        "/no-date" => OriginReply::plain(h1_response(
            "200 OK",
            &[("Content-Type", "text/plain"), ("Content-Length", "7")],
            b"no-date",
        )),
        "/doc" => {
            let cl = DOC_BODY.len().to_string();
            let body: &[u8] = if is_head { b"" } else { DOC_BODY.as_bytes() };
            OriginReply::plain(h1_response(
                "200 OK",
                &[("Content-Type", "text/html; charset=utf-8"), ("Content-Length", &cl)],
                body,
            ))
        }
        "/doc-chunked" => {
            let mut first = h1_response(
                "200 OK",
                &[
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Transfer-Encoding", "chunked"),
                    ("Trailer", "X-Trailer"),
                ],
                b"",
            );
            let mut rest = Vec::new();
            if !is_head {
                rest.extend_from_slice(&chunk(DOC_CHUNK_1.as_bytes()));
                rest.extend_from_slice(&chunk(DOC_CHUNK_2.as_bytes()));
                rest.extend_from_slice(&chunk(DOC_CHUNK_3.as_bytes()));
                rest.extend_from_slice(b"0\r\nx-trailer: tv\r\n\r\n");
            }
            if is_head {
                // HEAD：只有头，无 chunked 正文（hyper 客户端按 HEAD 语义不读 body）。
                return OriginReply::plain(first);
            }
            first.extend_from_slice(&rest);
            OriginReply::plain(first)
        }
        "/hold-doc" => {
            // 首块（含 RESPMARK）先发，hold 900ms 后再发尾块+trailers：用于区分流式/缓冲。
            let mut first = h1_response(
                "200 OK",
                &[
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Transfer-Encoding", "chunked"),
                    ("Trailer", "X-Trailer"),
                ],
                b"",
            );
            if is_head {
                return OriginReply::plain(first);
            }
            first.extend_from_slice(&chunk(DOC_CHUNK_1.as_bytes()));
            first.extend_from_slice(&chunk(DOC_CHUNK_2.as_bytes()));
            let mut rest = Vec::new();
            rest.extend_from_slice(&chunk(DOC_CHUNK_3.as_bytes()));
            rest.extend_from_slice(b"0\r\nx-trailer: tv\r\n\r\n");
            OriginReply {
                first,
                rest,
                hold: HOLD,
            }
        }
        "/chunked" => {
            let mut first = h1_response(
                "200 OK",
                &[
                    ("Content-Type", "text/plain"),
                    ("Transfer-Encoding", "chunked"),
                    ("Trailer", "X-Trailer"),
                ],
                b"",
            );
            if is_head {
                return OriginReply::plain(first);
            }
            first.extend_from_slice(&chunk(b"chunk-1|"));
            first.extend_from_slice(&chunk(b"chunk-2"));
            first.extend_from_slice(b"0\r\nx-trailer: tv\r\n\r\n");
            OriginReply::plain(first)
        }
        "/xhtml" | "/hold-xhtml" => {
            let body = b"<html><body>XHTML-DOC</body></html>";
            let content_type = "application/xhtml+xml";
            if path == "/hold-xhtml" && !is_head {
                let mut first = h1_response(
                    "200 OK",
                    &[("Content-Type", content_type), ("Transfer-Encoding", "chunked")],
                    b"",
                );
                first.extend_from_slice(&chunk(b"<html><body>"));
                first.extend_from_slice(&chunk(b"XHTML-DOC"));
                let mut rest = Vec::new();
                rest.extend_from_slice(&chunk(b"</body></html>"));
                rest.extend_from_slice(b"0\r\n\r\n");
                return OriginReply {
                    first,
                    rest,
                    hold: HOLD,
                };
            }
            let cl = body.len().to_string();
            let body: &[u8] = if is_head { b"" } else { body };
            OriginReply::plain(h1_response(
                "200 OK",
                &[("Content-Type", content_type), ("Content-Length", &cl)],
                body,
            ))
        }
        "/no-content" => OriginReply::plain(h1_response(
            "204 No Content",
            &[("X-Marker", "204")],
            b"",
        )),
        "/not-modified" => OriginReply::plain(h1_response(
            "304 Not Modified",
            &[("ETag", "\"abc\"")],
            b"",
        )),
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
            OriginReply::plain(out)
        }
        "/continue" => {
            let mut out = Vec::new();
            out.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
            out.extend_from_slice(&h1_response(
                "200 OK",
                &[("Content-Type", "text/plain"), ("Content-Length", "4")],
                b"done",
            ));
            OriginReply::plain(out)
        }
        "/post" => {
            let body = format!("POST-OK:{}", req_body.len());
            let cl = body.len().to_string();
            OriginReply::plain(h1_response(
                "200 OK",
                &[("Content-Type", "text/plain"), ("Content-Length", &cl)],
                body.as_bytes(),
            ))
        }
        _ => OriginReply::plain(h1_response(
            "404 Not Found",
            &[("Content-Length", "9")],
            b"not-found",
        )),
    }
}

// ===========================================================================
// 客户端：h1 响应解析（支持 chunked + trailers + 1xx 中间响应）
// ===========================================================================

#[derive(Debug, Clone)]
struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    trailers: Vec<(String, String)>,
    /// 1xx 中间响应（按到达顺序）：(status, headers, raw_bytes)。
    interims: Vec<(u16, Vec<(String, String)>, Vec<u8>)>,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn trailer(&self, name: &str) -> Option<&str> {
        self.trailers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn interim_statuses(&self) -> Vec<u16> {
        self.interims.iter().map(|(s, _, _)| *s).collect()
    }
}

fn find_crlf(data: &[u8], from: usize) -> Option<usize> {
    if from >= data.len() {
        return None;
    }
    data[from..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| p + from)
}

/// 解析 chunked 正文 + trailers；返回 `(body, trailers, consumed)`，数据不完整返回 `None`。
fn parse_chunked(data: &[u8]) -> Option<(Vec<u8>, Vec<(String, String)>, usize)> {
    let mut pos = 0usize;
    let mut body = Vec::new();
    let mut trailers = Vec::new();
    loop {
        let line_end = find_crlf(data, pos)?;
        let line = std::str::from_utf8(&data[pos..line_end]).ok()?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            loop {
                let te = find_crlf(data, pos)?;
                if te == pos {
                    pos += 2;
                    break;
                }
                let tline = std::str::from_utf8(&data[pos..te]).ok()?;
                if let Some((k, v)) = tline.split_once(':') {
                    trailers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                }
                pos = te + 2;
            }
            return Some((body, trailers, pos));
        }
        if data.len() < pos + size + 2 {
            return None;
        }
        body.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
}

fn parse_head(head: &[u8]) -> Option<(u16, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.split_whitespace();
    let _version = parts.next()?;
    let status: u16 = parts.next()?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Some((status, headers))
}

/// 尝试从缓冲区解析一条完整响应；不完整返回 `None`。1xx 只消费头部。
fn try_parse_one(buf: &[u8], is_head: bool) -> Option<(RawResponse, usize)> {
    let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let (status, headers) = parse_head(&buf[..head_end])?;
    let head_len = head_end + 4;
    let no_body = is_head
        || (100..200).contains(&status)
        || status == 204
        || status == 304;
    if no_body {
        return Some((
            RawResponse {
                status,
                headers,
                body: Vec::new(),
                trailers: Vec::new(),
                interims: Vec::new(),
            },
            head_len,
        ));
    }
    let chunked = headers
        .iter()
        .find(|(k, _)| k == "transfer-encoding")
        .is_some_and(|(_, v)| v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        let (body, trailers, used) = parse_chunked(&buf[head_len..])?;
        return Some((
            RawResponse {
                status,
                headers,
                body,
                trailers,
                interims: Vec::new(),
            },
            head_len + used,
        ));
    }
    let cl: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    if buf.len() < head_len + cl {
        return None;
    }
    Some((
        RawResponse {
            status,
            headers,
            body: buf[head_len..head_len + cl].to_vec(),
            trailers: Vec::new(),
            interims: Vec::new(),
        },
        head_len + cl,
    ))
}

/// 从流里读一条完整最终响应（自动收集中间的 1xx 响应），`initial` 为已读入缓冲的字节。
async fn read_response_from<S: tokio::io::AsyncRead + Unpin>(
    io: &mut S,
    is_head: bool,
    mut buf: Vec<u8>,
) -> RawResponse {
    let mut tmp = [0u8; 4096];
    let mut interims: Vec<(u16, Vec<(String, String)>, Vec<u8>)> = Vec::new();
    loop {
        // 先把缓冲里能解析的都消费掉（1xx 继续，最终响应返回）。
        loop {
            match try_parse_one(&buf, is_head) {
                Some((mut resp, consumed)) => {
                    if (100..200).contains(&resp.status) {
                        interims.push((
                            resp.status,
                            resp.headers.clone(),
                            buf[..consumed].to_vec(),
                        ));
                        buf.drain(..consumed);
                        continue;
                    }
                    resp.interims = std::mem::take(&mut interims);
                    return resp;
                }
                None => break,
            }
        }
        let read = tokio::time::timeout(Duration::from_secs(8), io.read(&mut tmp))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "读取响应超时；已收 {} 字节：{:?}",
                    buf.len(),
                    String::from_utf8_lossy(&buf)
                )
            })
            .expect("读响应失败");
        assert!(
            read > 0,
            "连接在响应完成前关闭；已收：{:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&tmp[..read]);
    }
}

async fn read_response<S: tokio::io::AsyncRead + Unpin>(
    io: &mut S,
    is_head: bool,
) -> RawResponse {
    read_response_from(io, is_head, Vec::new()).await
}

/// 在 `budget` 内读，直到缓冲区出现 `needle`（用于证明首块在源站 hold 结束前就到达客户端）。
async fn read_until_contains<S: tokio::io::AsyncRead + Unpin>(
    io: &mut S,
    needle: &[u8],
    budget: Duration,
) -> (bool, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        if buf.windows(needle.len()).any(|w| w == needle) {
            return (true, buf);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return (false, buf);
        }
        match tokio::time::timeout(remaining, io.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return (false, buf),
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

// ===========================================================================
// 请求辅助
// ===========================================================================

fn doc_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Accept", "text/html,application/xhtml+xml"),
        ("Sec-Fetch-Dest", "document"),
        ("Sec-Fetch-Mode", "navigate"),
    ]
}

fn xhtml_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Accept", "application/xhtml+xml,text/html"),
        ("Sec-Fetch-Dest", "document"),
        ("Sec-Fetch-Mode", "navigate"),
    ]
}

fn with_te(mut headers: Vec<(&'static str, &'static str)>) -> Vec<(&'static str, &'static str)> {
    headers.push(("TE", "trailers"));
    headers
}

/// 响应是否声明了 `Trailer: X-Trailer`（字段名大小写不敏感；hyper h1 服务端会把名单归一成
/// 小写后写出，所以不能按原始大小写比对值）。
fn declares_x_trailer(resp: &RawResponse) -> bool {
    resp.header("trailer").is_some_and(|value| {
        value
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("x-trailer"))
    })
}

/// 明文 HTTP 代理请求：`GET http://127.0.0.1:<origin><path> HTTP/1.1`。
async fn plain_request(
    proxy_port: u16,
    origin_port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let mut req = format!(
        "{method} http://127.0.0.1:{origin_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body);
    stream.write_all(&bytes).await.expect("写请求失败");
    read_response(&mut stream, method == "HEAD").await
}

/// 对代理发 `CONNECT localhost:<port>`，读到 200 后返回 TCP 流。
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

async fn tls_handshake(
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
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let server_name =
        rustls::pki_types::ServerName::try_from(server_name.to_string()).expect("非法测试域名");
    connector
        .connect(server_name, tcp)
        .await
        .expect("客户端 TLS 握手失败")
}

/// 在 TLS 隧道上发一条 h1 请求并读一条响应（keep-alive 复用同一 TLS 流）。
async fn tunnel_request<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    tls: &mut S,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> RawResponse {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes())
        .await
        .expect("写隧道请求失败");
    read_response(tls, method == "HEAD").await
}

/// 带请求体的隧道请求（POST + `Expect: 100-continue` 回归用：头与体一次性写出）。
async fn tunnel_request_with_body<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    tls: &mut S,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawResponse {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body);
    tls.write_all(&bytes).await.expect("写隧道请求失败");
    read_response(tls, method == "HEAD").await
}

async fn open_mitm(
    proxy: &Proxy,
    origin: &Origin,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = connect_tunnel(proxy.handle.port(), "localhost", origin.port).await;
    tls_handshake(tcp, proxy.ca_der.clone(), "localhost").await
}

// ===========================================================================
// T1：不自动补 Date
// ===========================================================================

#[tokio::test]
async fn t1_plain_proxy_does_not_add_date_and_preserves_origin_date() {
    let origin = spawn_plain_origin().await;
    let proxy = start_proxy(TestFilter::none(), false).await;

    let no_date = plain_request(proxy.handle.port(), origin.port, "GET", "/no-date", &[], &[]).await;
    assert_eq!(no_date.status, 200);
    assert_eq!(no_date.body_text(), "no-date");
    assert!(
        no_date.header("date").is_none(),
        "源站未给 Date，代理不得自动补；headers={:?}",
        no_date.headers
    );

    let fixed = plain_request(proxy.handle.port(), origin.port, "GET", "/base", &[], &[]).await;
    assert_eq!(fixed.status, 200);
    assert_eq!(fixed.header("date"), Some(FIXED_DATE), "源站 Date 必须原样保留");
}

#[tokio::test]
async fn t1_mitm_h1_does_not_add_date_and_preserves_origin_date() {
    let _ = local_ca();
    let origin = spawn_tls_origin().await;
    let proxy = start_proxy(TestFilter::none(), true).await;
    let mut tls = open_mitm(&proxy, &origin).await;

    let no_date = tunnel_request(&mut tls, "GET", "/no-date", &[]).await;
    assert_eq!(no_date.status, 200);
    assert_eq!(no_date.body_text(), "no-date");
    assert!(
        no_date.header("date").is_none(),
        "MITM h1 源站未给 Date，代理不得自动补；headers={:?}",
        no_date.headers
    );

    let fixed = tunnel_request(&mut tls, "GET", "/base", &[]).await;
    assert_eq!(fixed.header("date"), Some(FIXED_DATE), "源站 Date 必须原样保留");
    assert_eq!(fixed.body_text(), "base-body");
}

// ===========================================================================
// T2：无规则/仅头级规则 → 文档导航保持流式
// ===========================================================================

#[tokio::test]
async fn t2_no_rules_streams_document_navigation() {
    let origin = spawn_plain_origin().await;
    let proxy = start_proxy(TestFilter::none(), false).await;

    // /hold-doc：首块含 RESPMARK，源站 900ms 后才发尾块+trailers。
    // 流式下客户端 450ms 内就能看到 RESPMARK；缓冲路径则要等全文。
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.handle.port()))
        .await
        .expect("连接代理失败");
    let mut req = format!(
        "GET http://127.0.0.1:{}/hold-doc HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n",
        origin.port, origin.port
    );
    for (k, v) in with_te(doc_headers()) {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("写请求失败");
    let (early, partial) = read_until_contains(&mut stream, b"RESPMARK", EARLY_BUDGET).await;
    assert!(
        early,
        "无规则文档导航必须流式：首块应在源站 hold 结束前到达；已收 {:?}",
        String::from_utf8_lossy(&partial)
    );
    let resp = read_response_from(&mut stream, false, partial).await;
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.header("transfer-encoding").map(|v| v.to_ascii_lowercase()),
        Some("chunked".to_string()),
        "流式保持源站分块 framing，不得写 Content-Length"
    );
    assert!(resp.header("content-length").is_none(), "流式不得新增 Content-Length");
    assert!(
        declares_x_trailer(&resp),
        "双门槛满足时重建 Trailer 头；headers={:?}",
        resp.headers
    );
    assert_eq!(resp.trailer("x-trailer"), Some("tv"), "trailers 必须保留");
    assert_eq!(
        resp.body_text(),
        format!("{DOC_CHUNK_1}{DOC_CHUNK_2}{DOC_CHUNK_3}")
    );

    // XHTML 文档（无规则/无注入资产）同样流式。
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.handle.port()))
        .await
        .expect("连接代理失败");
    let mut req = format!(
        "GET http://127.0.0.1:{}/hold-xhtml HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n",
        origin.port, origin.port
    );
    for (k, v) in xhtml_headers() {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("写请求失败");
    let (early, partial) = read_until_contains(&mut stream, b"XHTML-DOC", EARLY_BUDGET).await;
    assert!(
        early,
        "无规则 XHTML 导航必须流式；已收 {:?}",
        String::from_utf8_lossy(&partial)
    );
    let resp = read_response_from(&mut stream, false, partial).await;
    assert_eq!(resp.status, 200);
    assert!(
        resp.header("transfer-encoding").is_some(),
        "流式 XHTML 保持 chunked"
    );
    assert!(resp.header("content-length").is_none());
}

#[tokio::test]
async fn t2_cosmetic_rules_buffer_html_but_not_xhtml() {
    let origin = spawn_plain_origin().await;
    let proxy = start_proxy(
        TestFilter {
            body_rules: false,
            cosmetic_rules: true,
            replace: None,
        },
        false,
    )
    .await;

    // HTML + 注入资产（命中）→ 必须缓冲：首块在 hold 结束前到不了客户端。
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.handle.port()))
        .await
        .expect("连接代理失败");
    let mut req = format!(
        "GET http://127.0.0.1:{}/hold-doc HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n",
        origin.port, origin.port
    );
    for (k, v) in with_te(doc_headers()) {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("写请求失败");
    let (early, partial) = read_until_contains(&mut stream, b"RESPMARK", EARLY_BUDGET).await;
    assert!(
        !early,
        "命中注入资产的 HTML 文档必须整段缓冲（首块不应早于源站 hold 到达）；已收 {:?}",
        String::from_utf8_lossy(&partial)
    );
    let resp = read_response_from(&mut stream, false, partial).await;
    assert_eq!(resp.status, 200);
    // 注入未改正文（替身不改）→ T3 恢复源站 framing：chunked、无 CL、trailers 保留。
    assert!(resp.header("content-length").is_none(), "原 chunked 缓冲后不得写 CL");
    assert_eq!(
        resp.header("transfer-encoding").map(|v| v.to_ascii_lowercase()),
        Some("chunked".to_string())
    );
    assert!(
        declares_x_trailer(&resp),
        "缓冲路径也必须重建 Trailer 头；headers={:?}",
        resp.headers
    );
    assert_eq!(resp.trailer("x-trailer"), Some("tv"));
    assert_eq!(
        resp.body_text(),
        format!("{DOC_CHUNK_1}{DOC_CHUNK_2}{DOC_CHUNK_3}")
    );

    // XHTML + 同一注入资产：注入只做 text/html → 不缓冲，保持流式。
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.handle.port()))
        .await
        .expect("连接代理失败");
    let mut req = format!(
        "GET http://127.0.0.1:{}/hold-xhtml HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n",
        origin.port, origin.port
    );
    for (k, v) in xhtml_headers() {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("写请求失败");
    let (early, partial) = read_until_contains(&mut stream, b"XHTML-DOC", EARLY_BUDGET).await;
    assert!(
        early,
        "XHTML 不因注入资产缓冲（注入只做 text/html）；已收 {:?}",
        String::from_utf8_lossy(&partial)
    );
    let resp = read_response_from(&mut stream, false, partial).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body_text(), "<html><body>XHTML-DOC</body></html>");
    assert!(resp.header("content-length").is_none());
}

// ===========================================================================
// T3：有规则但未命中 → 不改 CL / 不改分块 framing；命中改写 → 重算 CL
// ===========================================================================

#[tokio::test]
async fn t3_unmatched_body_rule_keeps_original_framing() {
    let origin = spawn_plain_origin().await;
    let proxy = start_proxy(TestFilter::with_replace(b"NEVER-MATCH", b"X"), false).await;

    // 原 CL 路由：正文逐字节未变 → CL 保持原值（长度与正文都等于直连）。
    let resp = plain_request(
        proxy.handle.port(),
        origin.port,
        "GET",
        "/doc",
        &doc_headers(),
        &[],
    )
    .await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body_text(), DOC_BODY, "未命中规则不得改正文");
    assert_eq!(
        resp.header("content-length"),
        Some(DOC_BODY.len().to_string().as_str()),
        "正文未变时必须恢复原 Content-Length"
    );

    // 原 chunked 路由：保持 chunked、不写 CL、trailers 保留（T3+T4 缓冲路径）。
    let resp = plain_request(
        proxy.handle.port(),
        origin.port,
        "GET",
        "/doc-chunked",
        &with_te(doc_headers()),
        &[],
    )
    .await;
    assert_eq!(resp.status, 200);
    assert!(resp.header("content-length").is_none(), "原 chunked 不得被改写成 CL");
    assert_eq!(
        resp.header("transfer-encoding").map(|v| v.to_ascii_lowercase()),
        Some("chunked".to_string())
    );
    assert!(
        declares_x_trailer(&resp),
        "缓冲路径必须重建 Trailer 头；headers={:?}",
        resp.headers
    );
    assert_eq!(resp.trailer("x-trailer"), Some("tv"), "缓冲路径 trailers 必须保留");
    assert_eq!(
        resp.body_text(),
        format!("{DOC_CHUNK_1}{DOC_CHUNK_2}{DOC_CHUNK_3}")
    );
}

#[tokio::test]
async fn t3_matched_body_rule_replaces_and_reframes() {
    let origin = spawn_plain_origin().await;
    let replacement = "REPLACED-RESPMARK-LONGER";
    let proxy = start_proxy(
        TestFilter::with_replace(b"RESPMARK", replacement.as_bytes()),
        false,
    )
    .await;

    // 原 CL 路由：正文被改写 → CL 按新长度重算。
    let resp = plain_request(
        proxy.handle.port(),
        origin.port,
        "GET",
        "/doc",
        &doc_headers(),
        &[],
    )
    .await;
    let expected = DOC_BODY.replace("RESPMARK", replacement);
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body_text(), expected, "命中 $replace 必须改写正文");
    assert_eq!(
        resp.header("content-length"),
        Some(expected.len().to_string().as_str()),
        "正文改写后 Content-Length 必须等于新正文长度"
    );

    // 原 chunked 路由：改写后仍分块、无 CL、trailers 保留（T4 缓冲路径）。
    let resp = plain_request(
        proxy.handle.port(),
        origin.port,
        "GET",
        "/doc-chunked",
        &with_te(doc_headers()),
        &[],
    )
    .await;
    let expected_chunked = format!("{DOC_CHUNK_1}{replacement}{DOC_CHUNK_3}");
    assert_eq!(resp.status, 200);
    assert!(resp.header("content-length").is_none(), "原 chunked 改写后仍不得写 CL");
    assert_eq!(
        resp.header("transfer-encoding").map(|v| v.to_ascii_lowercase()),
        Some("chunked".to_string())
    );
    assert!(
        declares_x_trailer(&resp),
        "缓冲+改写路径必须重建 Trailer 头；headers={:?}",
        resp.headers
    );
    assert_eq!(resp.trailer("x-trailer"), Some("tv"));
    assert_eq!(resp.body_text(), expected_chunked);
}

// ===========================================================================
// T4：trailers 条件透传（h1 流式 / 无 TE / HEAD / 204 / 304 / MITM 缓冲）
// ===========================================================================

#[tokio::test]
async fn t4_trailers_require_client_te_and_skip_bodyless_statuses() {
    let origin = spawn_plain_origin().await;
    let proxy = start_proxy(TestFilter::none(), false).await;

    // 带 TE: trailers → 流式 h1→h1 trailers 透传。
    let with_te_resp = plain_request(
        proxy.handle.port(),
        origin.port,
        "GET",
        "/chunked",
        &[("TE", "trailers")],
        &[],
    )
    .await;
    assert_eq!(with_te_resp.status, 200);
    assert!(
        declares_x_trailer(&with_te_resp),
        "带 TE 时重建 Trailer 头；headers={:?}",
        with_te_resp.headers
    );
    assert_eq!(with_te_resp.trailer("x-trailer"), Some("tv"));
    assert_eq!(with_te_resp.body_text(), "chunk-1|chunk-2");
    assert!(with_te_resp.header("content-length").is_none());

    // 不带 TE → 不重建 Trailer 头、trailers 不送达（hyper h1 服务端硬门槛）。
    let no_te_resp = plain_request(
        proxy.handle.port(),
        origin.port,
        "GET",
        "/chunked",
        &[],
        &[],
    )
    .await;
    assert_eq!(no_te_resp.status, 200);
    assert!(
        no_te_resp.header("trailer").is_none(),
        "客户端未带 TE: trailers 时不得重建 Trailer 头"
    );
    assert!(
        no_te_resp.trailer("x-trailer").is_none(),
        "客户端未带 TE: trailers 时 trailers 不送达"
    );
    assert_eq!(no_te_resp.body_text(), "chunk-1|chunk-2");

    // HEAD：不得出现 Trailer 头 / trailers。
    let head_resp = plain_request(
        proxy.handle.port(),
        origin.port,
        "HEAD",
        "/chunked",
        &[("TE", "trailers")],
        &[],
    )
    .await;
    assert_eq!(head_resp.status, 200);
    assert!(head_resp.header("trailer").is_none(), "HEAD 不得带 Trailer 头");
    assert!(head_resp.trailer("x-trailer").is_none());

    // 204 / 304：无正文语义，不得出现 Trailer / trailers。
    let no_content = plain_request(
        proxy.handle.port(),
        origin.port,
        "GET",
        "/no-content",
        &[("TE", "trailers")],
        &[],
    )
    .await;
    assert_eq!(no_content.status, 204);
    assert!(no_content.header("trailer").is_none(), "204 不得带 Trailer 头");
    assert!(no_content.trailer("x-trailer").is_none());

    let not_modified = plain_request(
        proxy.handle.port(),
        origin.port,
        "GET",
        "/not-modified",
        &[("TE", "trailers")],
        &[],
    )
    .await;
    assert_eq!(not_modified.status, 304);
    assert!(
        not_modified.header("trailer").is_none(),
        "304 不得带 Trailer 头"
    );
    assert!(not_modified.trailer("x-trailer").is_none());
}

#[tokio::test]
async fn t4_mitm_h1_streaming_trailers_are_conditional_on_te() {
    let _ = local_ca();
    let origin = spawn_tls_origin().await;
    let proxy = start_proxy(TestFilter::none(), true).await;
    let mut tls = open_mitm(&proxy, &origin).await;

    // 带 TE：h1 入站 → h1 源站，双门槛满足 → Trailer 头 + trailers。
    let with_te = tunnel_request(&mut tls, "GET", "/chunked", &[("TE", "trailers")]).await;
    assert_eq!(with_te.status, 200);
    assert!(
        declares_x_trailer(&with_te),
        "MITM h1 带 TE 时重建 Trailer 头；headers={:?}",
        with_te.headers
    );
    assert_eq!(with_te.trailer("x-trailer"), Some("tv"));
    assert_eq!(with_te.body_text(), "chunk-1|chunk-2");

    // 同连接下一请求不带 TE：不送达 trailers（且不影响下一条带 TE 的请求）。
    let no_te = tunnel_request(&mut tls, "GET", "/chunked", &[]).await;
    assert_eq!(no_te.status, 200);
    assert!(no_te.header("trailer").is_none());
    assert!(no_te.trailer("x-trailer").is_none());
    assert_eq!(no_te.body_text(), "chunk-1|chunk-2");

    let with_te_again = tunnel_request(&mut tls, "GET", "/chunked", &[("TE", "trailers")]).await;
    assert!(
        declares_x_trailer(&with_te_again),
        "MITM h1 再次带 TE 时重建 Trailer 头；headers={:?}",
        with_te_again.headers
    );
    assert_eq!(with_te_again.trailer("x-trailer"), Some("tv"));
}

#[tokio::test]
async fn t4_mitm_h1_buffered_document_keeps_trailers() {
    let _ = local_ca();
    let origin = spawn_tls_origin().await;
    let proxy = start_proxy(
        TestFilter::with_replace(b"RESPMARK", b"REPLACED-RESPMARK-LONGER"),
        true,
    )
    .await;
    let mut tls = open_mitm(&proxy, &origin).await;

    let mut headers = with_te(doc_headers());
    headers.push(("Connection", "keep-alive"));
    let resp = tunnel_request(&mut tls, "GET", "/doc-chunked", &headers).await;
    assert_eq!(resp.status, 200);
    assert!(
        resp.header("content-length").is_none(),
        "缓冲后原 chunked + trailers 必须保持分块"
    );
    assert!(
        declares_x_trailer(&resp),
        "MITM 缓冲路径必须重建 Trailer 头；headers={:?}",
        resp.headers
    );
    assert_eq!(resp.trailer("x-trailer"), Some("tv"), "缓冲+改写后 trailers 仍保留");
    assert_eq!(
        resp.body_text(),
        format!("{DOC_CHUNK_1}REPLACED-RESPMARK-LONGER{DOC_CHUNK_3}")
    );
}

// ===========================================================================
// T5-部分：h1→h1 1xx（103 / 100）回传 + keep-alive 不串
// ===========================================================================

#[tokio::test]
async fn t5_mitm_h1_forwards_early_hints_and_continue_without_leaking_to_next_request() {
    let _ = local_ca();
    let origin = spawn_tls_origin().await;
    let proxy = start_proxy(TestFilter::none(), true).await;
    let mut tls = open_mitm(&proxy, &origin).await;

    // 1) 103 Early Hints → 200：客户端先看到 103，再看到 200。
    let hints = tunnel_request(&mut tls, "GET", "/early-hints", &[]).await;
    assert_eq!(hints.status, 200);
    assert_eq!(hints.body_text(), "hints-ok");
    assert_eq!(
        hints.interim_statuses(),
        vec![103],
        "应在最终响应前回传 103；interims={:?}",
        hints.interims
    );
    let (_, interim_headers, interim_raw) = &hints.interims[0];
    assert!(
        interim_raw.starts_with(b"HTTP/1.1 103 Early Hints\r\n"),
        "103 原始字节应以状态行开头：{:?}",
        String::from_utf8_lossy(interim_raw)
    );
    assert!(
        interim_raw.ends_with(b"\r\n\r\n"),
        "1xx 头块以空行结束：{:?}",
        String::from_utf8_lossy(interim_raw)
    );
    assert!(
        interim_headers
            .iter()
            .any(|(k, v)| k == "link" && v == "</style.css>; rel=preload; as=style"),
        "103 应携带 Link 头：{interim_headers:?}"
    );
    assert!(
        interim_headers.iter().any(|(k, v)| k == "x-early" && v == "1"),
        "103 应携带 X-Early: 1：{interim_headers:?}"
    );

    // 2) 同连接下一请求无 1xx：不得把上一请求的 103 串进来。
    let next = tunnel_request(&mut tls, "GET", "/base", &[]).await;
    assert_eq!(next.status, 200);
    assert_eq!(next.body_text(), "base-body");
    assert!(
        next.interim_statuses().is_empty(),
        "上一请求的 1xx 不得重放/串到下一请求；interims={:?}",
        next.interims
    );

    // 3) 100 Continue → 200：同样先 100 再 200。
    let cont = tunnel_request(&mut tls, "GET", "/continue", &[]).await;
    assert_eq!(cont.status, 200);
    assert_eq!(cont.body_text(), "done");
    assert_eq!(
        cont.interim_statuses(),
        vec![100],
        "应回传 100 Continue；interims={:?}",
        cont.interims
    );
    let (_, _, raw_100) = &cont.interims[0];
    assert_eq!(
        raw_100.as_slice(),
        b"HTTP/1.1 100 Continue\r\n\r\n",
        "100 状态行应按规范输出"
    );
}

/// 2026-12-15 用户令（S-B5 T5-部分 去重）：POST + `Expect: 100-continue` 时，hyper h1 服务端
/// 已自动回一个 100；上游源站对转发过去的 Expect 也会回 100，客户端只能收到 **1 个** 100
/// （不能出现 post_b6 对拍的 `expect_retry:no_extra_interim` 回归：rs 回两个 100）。
#[tokio::test]
async fn t5_mitm_h1_expect_continue_post_receives_single_100() {
    let _ = local_ca();
    let origin = spawn_tls_origin().await;
    let proxy = start_proxy(TestFilter::none(), true).await;
    let mut tls = open_mitm(&proxy, &origin).await;

    // 源站 /continue 先回 `100 Continue` 再回 `200 done`；请求带 Expect: 100-continue。
    let resp = tunnel_request_with_body(
        &mut tls,
        "POST",
        "/continue",
        &[("Expect", "100-continue")],
        b"ping-body",
    )
    .await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body_text(), "done");
    assert_eq!(
        resp.interim_statuses(),
        vec![100],
        "POST + Expect: 100-continue 只能收到 1 个 100（上游 100 必须去重）；interims={:?}",
        resp.interims
    );
    assert_eq!(
        resp.interims.len(),
        1,
        "不得收到重复的 100 Continue；interims={:?}",
        resp.interims
    );
    assert_eq!(
        resp.interims[0].2.as_slice(),
        b"HTTP/1.1 100 Continue\r\n\r\n",
        "唯一的 100 应是标准状态行"
    );

    // 同连接下一请求不得串入 1xx。
    let next = tunnel_request(&mut tls, "GET", "/base", &[]).await;
    assert_eq!(next.status, 200);
    assert_eq!(next.body_text(), "base-body");
    assert!(
        next.interim_statuses().is_empty(),
        "上一请求的 1xx 不得串入下一请求；interims={:?}",
        next.interims
    );
}

// ===========================================================================
// T10 + C5：明文池复用（GET 复用 / POST 不复用）
// ===========================================================================

#[tokio::test]
async fn t10_post_is_not_pooled_reused_and_c5_plain_get_reuses_connection() {
    let origin = spawn_plain_origin().await;
    let proxy = start_proxy(TestFilter::none(), false).await;
    let p = proxy.handle.port();

    // 1) 明文 GET ×2 → 第二次经池复用同一源站连接（源站连接计数=1）。
    for _ in 0..2 {
        let resp = plain_request(p, origin.port, "GET", "/base", &[], &[]).await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body_text(), "base-body");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "C5：两次明文 GET 应复用一条源站连接（实际连接数={}）",
        origin.connections.load(Ordering::SeqCst)
    );

    // 2) POST ×2 → 方法门禁止复用：每次新建源站连接；请求体完整到达源站。
    for body in [b"abcd".as_slice(), b"efgh".as_slice()] {
        let resp = plain_request(p, origin.port, "POST", "/post", &[], body).await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body_text(), format!("POST-OK:{}", body.len()));
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        3,
        "T10：POST 不得复用池连接（GET 1 条 + POST 各新建 1 条 = 3）"
    );

    // 3) 再发 GET：应复用 POST 留下的空闲连接（不再新建）。
    let resp = plain_request(p, origin.port, "GET", "/base", &[], &[]).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body_text(), "base-body");
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        3,
        "幂等 GET 应复用池中现有连接，不新建"
    );
}
