//! 按上游链重新发起一条已解析请求（`reoriginate` 的最小实现）。
//!
//! 对应 Go `internal/proxy/reoriginate.go` 的**协议重放**部分：Zen 已经解析出完整的
//! 请求（方法/URL/头部/体），这里把它按当前上游配置重新发出去，用于「上游链模式」下
//! 替换 MITM 后的上游请求。
//!
//! 已实现（本文件内可单测）：
//! - 直连：明文 HTTP（origin-form）与 HTTPS（tokio-rustls + 系统根证书）；
//! - HTTP/HTTPS 上游：明文目标走 absolute-form + `Proxy-Authorization`；
//!   HTTPS 目标走 `CONNECT` 隧道（复用 [`UpstreamProxy::connect_tunnel`]）；
//! - SOCKS5 上游：CONNECT 隧道后按目标协议发送；
//! - 响应解析：Content-Length / chunked（RFC 7230 §4.1）/ 读到 EOF（强制
//!   `Connection: close`）。
//!
//! 未覆盖（Go 有、Rust 无等价依赖）：uTLS ClientHello 指纹镜像与 fhttp HTTP/2
//! 指纹重放（`internal/proxy/uptls.go`、`reoriginate.go` 的 transport 定制部分）。
//! 本实现发的是普通 rustls 客户端握手，服务端看到的 TLS/HTTP2 指纹与 Go 版不同——
//! 对「纯转发」足够，对「必须伪装浏览器指纹」的场景不足，已列入报告未实现项。

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use zen_core::error::{ErrorKind, Result, ZenError};

use super::upstream::{authority, UpstreamKind, UpstreamProxy, UpstreamStream};

/// 单次重放请求的最大响应头长度（防御：错误服务端/代理返回无限头）。
const MAX_RESPONSE_HEAD: usize = 256 * 1024;
/// 明文直连/裸流读取响应体的上限（防御：无 Content-Length 且不关连接的服务端）。
const MAX_RESPONSE_BODY: usize = 64 * 1024 * 1024;
/// 建连/首包超时。
const REORIGIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// 待重发的请求（由代理核心解析后构造）。
#[derive(Debug, Clone)]
pub struct OriginRequest {
    pub method: String,
    pub url: url::Url,
    /// 原请求头（`Host`/`Content-Length`/`Proxy-Authorization`/hop-by-hop 会被本模块覆盖或丢弃）。
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// 重放得到的响应。
#[derive(Debug, Clone)]
pub struct OriginResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// 按上游链重新发起请求。
///
/// `upstream=None` 表示直连；`Some` 时按其类型建隧道或用 absolute-form。
pub async fn reoriginate(
    req: &OriginRequest,
    upstream: Option<&UpstreamProxy>,
) -> Result<OriginResponse> {
    let target = TargetAddr::from_url(&req.url)?;
    let https_target = req.url.scheme().eq_ignore_ascii_case("https");

    match upstream {
        None => {
            let tcp = connect_tcp(&target.host, target.port).await?;
            if https_target {
                let tls = tls_to_target(tcp, &target.host).await?;
                exchange(tls, req, &target, Wire::OriginForm).await
            } else {
                exchange(tcp, req, &target, Wire::OriginForm).await
            }
        }
        Some(proxy) if proxy.kind == UpstreamKind::Socks5 => {
            let tunnel = proxy.connect_tunnel(&target.host, target.port).await?;
            if https_target {
                let tls = tls_to_target(tunnel, &target.host).await?;
                exchange(tls, req, &target, Wire::OriginForm).await
            } else {
                exchange(tunnel, req, &target, Wire::OriginForm).await
            }
        }
        Some(proxy) if https_target => {
            // HTTPS 目标：先 CONNECT 隧道，再在隧道上对目标做 TLS。
            // 隧道的载体可以是明文 TCP（HTTP/SOCKS5 上游）或到上游的 TLS（HTTPS 上游），
            // `tls_to_target` 对两者都成立（TLS 套 TLS）。
            let tunnel = proxy.connect_tunnel(&target.host, target.port).await?;
            let tls = tls_to_target(tunnel, &target.host).await?;
            exchange(tls, req, &target, Wire::OriginForm).await
        }
        Some(proxy) => {
            // 明文 HTTP 目标 + HTTP/HTTPS 上游：发 absolute-form 给上游。
            let stream = if proxy.kind == UpstreamKind::Https {
                // 复用 connect_tunnel 的 TLS 部分不适用（那是 CONNECT）；这里需要一个
                // 直接到上游的 TLS 流，且保持 absolute-form。故单独握手。
                let tcp = connect_tcp(&proxy.host, proxy.port).await?;
                let tls = tls_to_upstream_plain(tcp, &proxy.host).await?;
                UpstreamStream::Tls(tls)
            } else {
                UpstreamStream::Plain(connect_tcp(&proxy.host, proxy.port).await?)
            };
            exchange(stream, req, &target, Wire::AbsoluteForm { proxy }).await
        }
    }
}

/// 目标地址（scheme 默认端口）。
struct TargetAddr {
    host: String,
    port: u16,
}

impl TargetAddr {
    fn from_url(url: &url::Url) -> Result<Self> {
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| {
                ZenError::new(ErrorKind::Invalid, format!("URL {url} has no host"))
            })?
            .to_string();
        let default_port = match url.scheme().to_ascii_lowercase().as_str() {
            "http" => 80,
            "https" => 443,
            other => {
                return Err(ZenError::new(
                    ErrorKind::Unsupported,
                    format!("reoriginate: unsupported URL scheme {other:?}"),
                ))
            }
        };
        Ok(Self {
            host,
            port: url.port().unwrap_or(default_port),
        })
    }
}

/// 线上形态：直连用 origin-form（`GET /path`），HTTP 代理用 absolute-form
/// （`GET http://host/path`）并带 `Proxy-Authorization`。
#[derive(Clone, Copy)]
enum Wire<'a> {
    OriginForm,
    AbsoluteForm { proxy: &'a UpstreamProxy },
}

async fn exchange<S>(
    mut stream: S,
    req: &OriginRequest,
    target: &TargetAddr,
    wire: Wire<'_>,
) -> Result<OriginResponse>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request_bytes = build_request(req, target, wire);
    tokio::time::timeout(REORIGIN_TIMEOUT, stream.write_all(&request_bytes))
        .await
        .map_err(|_| {
            ZenError::new(
                ErrorKind::Network,
                "reoriginate: write request timed out",
            )
        })?
        .map_err(|e| {
            ZenError::with_source(ErrorKind::Network, "reoriginate: write request", e)
        })?;
    stream.flush().await.map_err(|e| {
        ZenError::with_source(ErrorKind::Network, "reoriginate: flush request", e)
    })?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = stream.read(&mut buf).await.map_err(|e| {
            ZenError::with_source(ErrorKind::Network, "reoriginate: read response", e)
        })?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > MAX_RESPONSE_HEAD + MAX_RESPONSE_BODY {
            return Err(ZenError::new(
                ErrorKind::Network,
                format!(
                    "reoriginate: response exceeds {} + {} bytes",
                    MAX_RESPONSE_HEAD, MAX_RESPONSE_BODY
                ),
            ));
        }
        // 头一到齐且体已完整时提前结束，避免等服务端关连接。
        if let Some(split) = find_head_end(&raw) {
            if head_complete(&raw, split) {
                break;
            }
        }
    }
    parse_response(&raw)
}

/// 构造请求字节。
fn build_request(req: &OriginRequest, target: &TargetAddr, wire: Wire<'_>) -> Vec<u8> {
    let path_and_query = match req.url.query() {
        Some(query) => format!("{}?{query}", req.url.path()),
        None => req.url.path().to_string(),
    };
    let request_target = match wire {
        Wire::OriginForm => path_and_query,
        Wire::AbsoluteForm { .. } => req.url.as_str().to_string(),
    };
    // Host 头：URL 带显式端口才写 `host:port`（默认端口省略），与 Go net/http 一致；
    // IPv6 字面量始终加方括号。
    let host_header = match req.url.port() {
        Some(port) => authority(&target.host, port),
        None => {
            if target.host.contains(':') {
                format!("[{}]", target.host)
            } else {
                target.host.clone()
            }
        }
    };
    let mut out = Vec::with_capacity(256 + req.body.len());
    out.extend_from_slice(format!("{} {request_target} HTTP/1.1\r\n", req.method).as_bytes());
    out.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        // 这些由本模块负责，跳过调用方传入的值（防请求走私/长度不一致）。
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "proxy-authorization"
                | "proxy-connection"
                | "keep-alive"
        ) {
            continue;
        }
        if name.contains(['\r', '\n']) || value.contains(['\r', '\n']) {
            // 防御: 头注入 | 依据: Go net/http 会拒绝含 CR/LF 的头值，代理核心解析层也已校验
            // | 移除: 上游保证 header 值无 CR/LF 后
            continue;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if let Wire::AbsoluteForm { proxy } = wire {
        if let Some((user, pass)) = &proxy.auth {
            use base64::engine::general_purpose::STANDARD as BASE64;
            use base64::Engine as _;
            let token = BASE64.encode(format!("{user}:{pass}"));
            out.extend_from_slice(format!("Proxy-Authorization: Basic {token}\r\n").as_bytes());
        }
    }
    if !req.body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
    }
    // 强制短连接：响应以 EOF 结束也可被完整读取。
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&req.body);
    out
}

fn find_head_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n").map(|pos| pos + 4)
}

/// 头部已到齐时判断响应体是否完整（Content-Length 或 chunked 终止块）。
fn head_complete(raw: &[u8], head_end: usize) -> bool {
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let body = &raw[head_end..];
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            if let Ok(len) = value.parse::<usize>() {
                content_length = Some(len);
            }
        } else if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }
    if chunked {
        return chunked_body_complete(body);
    }
    match content_length {
        Some(len) => body.len() >= len,
        // 无长度信息：只能读到 EOF（外层循环会在 n==0 时结束）。
        None => false,
    }
}

fn chunked_body_complete(body: &[u8]) -> bool {
    // 逐块推进；遇到 0 长度块后再遇到 CRLF 结束。
    let mut pos = 0;
    loop {
        let Some(line_end) = find_crlf(&body[pos..]) else {
            return false;
        };
        let size_line = String::from_utf8_lossy(&body[pos..pos + line_end]);
        let size_text = size_line.split(';').next().unwrap_or_default().trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return false;
        };
        pos += line_end + 2;
        if size == 0 {
            // 终止块后是可选 trailer + CRLF。
            return find_crlf(&body[pos..]).is_some();
        }
        if body.len() < pos + size + 2 {
            return false;
        }
        pos += size + 2;
    }
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|window| window == b"\r\n")
}

/// 解析响应（状态行/头/体），体支持 Content-Length、chunked、EOF 三种。
fn parse_response(raw: &[u8]) -> Result<OriginResponse> {
    let head_end = find_head_end(raw).ok_or_else(|| {
        ZenError::new(
            ErrorKind::Network,
            format!(
                "reoriginate: response has no complete header (got {} bytes)",
                raw.len()
            ),
        )
    })?;
    let head = std::str::from_utf8(&raw[..head_end - 4]).map_err(|e| {
        ZenError::with_source(ErrorKind::Network, "reoriginate: response head is not UTF-8", e)
    })?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(ZenError::new(
            ErrorKind::Network,
            format!("reoriginate: non-HTTP status line {status_line:?}"),
        ));
    }
    let status: u16 = parts
        .next()
        .ok_or_else(|| ZenError::new(ErrorKind::Network, "reoriginate: status line has no code"))?
        .parse()
        .map_err(|_| {
            ZenError::new(
                ErrorKind::Network,
                format!("reoriginate: bad status code in {status_line:?}"),
            )
        })?;
    let reason = parts.next().unwrap_or_default().to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_string();
        let value = value.trim().to_string();
        let lower = name.to_ascii_lowercase();
        if lower == "content-length" {
            content_length = value.parse::<usize>().ok();
        } else if lower == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
        headers.push((name, value));
    }
    let body_bytes = &raw[head_end..];
    let body = if chunked {
        decode_chunked(body_bytes)?
    } else if let Some(len) = content_length {
        if body_bytes.len() < len {
            return Err(ZenError::new(
                ErrorKind::Network,
                format!(
                    "reoriginate: body truncated (Content-Length {len}, got {})",
                    body_bytes.len()
                ),
            ));
        }
        body_bytes[..len].to_vec()
    } else {
        body_bytes.to_vec()
    };
    Ok(OriginResponse {
        status,
        reason,
        headers,
        body,
    })
}

/// RFC 7230 §4.1 chunked 解码。
fn decode_chunked(mut body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = find_crlf(body) else {
            return Err(ZenError::new(
                ErrorKind::Network,
                "reoriginate: chunked body missing size line",
            ));
        };
        let size_line = String::from_utf8_lossy(&body[..line_end]);
        let size_text = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| {
            ZenError::new(
                ErrorKind::Network,
                format!("reoriginate: bad chunk size {size_text:?}"),
            )
        })?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size + 2 {
            return Err(ZenError::new(
                ErrorKind::Network,
                format!("reoriginate: chunk truncated (want {size}, got {})", body.len()),
            ));
        }
        out.extend_from_slice(&body[..size]);
        if &body[size..size + 2] != b"\r\n" {
            return Err(ZenError::new(
                ErrorKind::Network,
                "reoriginate: chunk not terminated by CRLF",
            ));
        }
        body = &body[size + 2..];
    }
}

async fn connect_tcp(host: &str, port: u16) -> Result<TcpStream> {
    let connect = TcpStream::connect((host, port));
    let stream = tokio::time::timeout(REORIGIN_TIMEOUT, connect)
        .await
        .map_err(|_| {
            ZenError::new(
                ErrorKind::Network,
                format!("reoriginate: connect {host}:{port} timed out"),
            )
        })?
        .map_err(|e| {
            ZenError::with_source(
                ErrorKind::Network,
                format!("reoriginate: connect {host}:{port}"),
                e,
            )
        })?;
    // 防御: TCP_NODELAY 失败只影响延迟，不影响请求正确性，不阻断重发
    // | 依据: Go reoriginate/transport 侧经 Dialer 建连，未把该调优作为失败条件
    // | 移除: 若实测代理链路必须关闭 Nagle 才能稳定，再改为记录/上报
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// 直连目标的 TLS（系统根证书）。
async fn tls_to_target<T: AsyncRead + AsyncWrite + Unpin>(
    tcp: T,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<T>> {
    let config = native_tls_config()?;
    tls_connect(tcp, host, config).await
}

/// 明文 HTTP 目标 + HTTPS 上游：直接对上游做 TLS（absolute-form 请求）。
async fn tls_to_upstream_plain<T: AsyncRead + AsyncWrite + Unpin>(
    tcp: T,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<T>> {
    let config = native_tls_config()?;
    tls_connect(tcp, host, config).await
}

fn native_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    static CONFIG: once_cell::sync::Lazy<std::result::Result<Arc<rustls::ClientConfig>, String>> =
        once_cell::sync::Lazy::new(|| {
            let loaded = rustls_native_certs::load_native_certs();
            if !loaded.errors.is_empty() {
                zen_core::zlog_warn!(
                    "reoriginate: {} error(s) loading native root certificates",
                    loaded.errors.len()
                );
            }
            let mut roots = rustls::RootCertStore::empty();
            let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
            if added == 0 {
                return Err("no usable native root certificates found".to_string());
            }
            Ok(Arc::new(
                crate::tls::client_config_builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ))
        });
    match &*CONFIG {
        Ok(config) => Ok(Arc::clone(config)),
        Err(err) => Err(ZenError::new(ErrorKind::Tls, format!("reoriginate TLS: {err}"))),
    }
}

async fn tls_connect<T: AsyncRead + AsyncWrite + Unpin>(
    tcp: T,
    host: &str,
    config: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<T>> {
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| {
        ZenError::with_source(
            ErrorKind::Tls,
            format!("reoriginate: invalid TLS server name {host:?}"),
            e,
        )
    })?;
    let connector = tokio_rustls::TlsConnector::from(config);
    tokio::time::timeout(REORIGIN_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| {
            ZenError::new(
                ErrorKind::Tls,
                format!("reoriginate: TLS handshake with {host} timed out"),
            )
        })?
        .map_err(|e| {
            ZenError::with_source(
                ErrorKind::Tls,
                format!("reoriginate: TLS handshake with {host}"),
                e,
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn request(url: &str) -> OriginRequest {
        OriginRequest {
            method: "GET".to_string(),
            url: url::Url::parse(url).expect("url"),
            headers: vec![
                ("User-Agent".to_string(), "zen-test".to_string()),
                ("Host".to_string(), "ignored.example".to_string()),
                ("Connection".to_string(), "keep-alive".to_string()),
            ],
            body: Vec::new(),
        }
    }

    async fn read_until_double_crlf<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await.expect("read");
            assert_ne!(n, 0, "peer closed before header completed");
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                return buf;
            }
        }
    }

    #[tokio::test]
    async fn direct_http_origin_form() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let head = read_until_double_crlf(&mut stream).await;
            let text = String::from_utf8_lossy(&head).into_owned();
            assert!(text.starts_with("GET /path?q=1 HTTP/1.1\r\n"), "head = {text}");
            assert!(text.contains("Host: 127.0.0.1:"), "head = {text}");
            assert!(text.contains("User-Agent: zen-test\r\n"), "head = {text}");
            assert!(text.contains("Connection: close\r\n"), "head = {text}");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Test: 1\r\n\r\nhello")
                .await
                .expect("write");
        });
        let req = request(&format!("http://127.0.0.1:{port}/path?q=1"));
        let resp = reoriginate(&req, None).await.expect("reoriginate");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.reason, "OK");
        assert_eq!(resp.body, b"hello");
        assert!(resp
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("X-Test") && value == "1"));
        server.await.expect("server");
    }

    #[tokio::test]
    async fn via_http_upstream_absolute_form_and_basic_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let head = read_until_double_crlf(&mut stream).await;
            let text = String::from_utf8_lossy(&head).into_owned();
            assert!(
                text.starts_with("GET http://example.test/path HTTP/1.1\r\n"),
                "proxy 必须收到 absolute-form: {text}"
            );
            assert!(text.contains("Host: example.test\r\n"), "head = {text}");
            assert!(
                text.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"),
                "head = {text}"
            );
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("write");
        });
        let proxy = UpstreamProxy {
            kind: UpstreamKind::Http,
            host: "127.0.0.1".to_string(),
            port,
            auth: Some(("user".to_string(), "pass".to_string())),
            tls: crate::proxy::upstream::UpstreamTlsOptions::default(),
        };
        let req = request("http://example.test/path");
        let resp = reoriginate(&req, Some(&proxy)).await.expect("reoriginate");
        assert_eq!(resp.status, 204);
        server.await.expect("server");
    }

    #[tokio::test]
    async fn chunked_response_is_decoded() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _ = read_until_double_crlf(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                      5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                )
                .await
                .expect("write");
        });
        let req = request(&format!("http://127.0.0.1:{port}/chunked"));
        let resp = reoriginate(&req, None).await.expect("reoriginate");
        assert_eq!(resp.body, b"hello world");
    }

    #[tokio::test]
    async fn socks5_upstream_then_origin_form() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            // SOCKS5 握手
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).await.expect("method");
            let mut head = [0u8; 4];
            stream.read_exact(&mut head).await.expect("head");
            assert_eq!(head, [0x05, 0x01, 0x00, 0x03]);
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.expect("len");
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await.expect("addr");
            assert_eq!(&rest[..len[0] as usize], b"example.test");
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .expect("connect ok");
            // 隧道内的明文请求 + 响应
            let head = read_until_double_crlf(&mut stream).await;
            let text = String::from_utf8_lossy(&head).into_owned();
            assert!(text.starts_with("GET /via-socks HTTP/1.1\r\n"), "head = {text}");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .expect("write resp");
        });
        let proxy = UpstreamProxy {
            kind: UpstreamKind::Socks5,
            host: "127.0.0.1".to_string(),
            port,
            auth: None,
            tls: crate::proxy::upstream::UpstreamTlsOptions::default(),
        };
        let req = request("http://example.test/via-socks");
        let resp = reoriginate(&req, Some(&proxy)).await.expect("reoriginate");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ok");
        server.await.expect("server");
    }

    #[test]
    fn chunked_decoder_handles_extensions_and_truncation() {
        assert_eq!(
            decode_chunked(b"5;foo=bar\r\nhello\r\n0\r\n\r\n").expect("decode"),
            b"hello"
        );
        assert!(decode_chunked(b"5\r\nhel").is_err());
        assert!(decode_chunked(b"zz\r\n").is_err());
        assert!(decode_chunked(b"").is_err());
    }

    #[test]
    fn parse_response_without_length_reads_to_eof() {
        let raw = b"HTTP/1.0 200 OK\r\nX: y\r\n\r\nbody-until-eof";
        let resp = parse_response(raw).expect("parse");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"body-until-eof");
    }

    #[test]
    fn request_builder_sanitizes_hop_by_hop_headers() {
        let req = OriginRequest {
            method: "POST".to_string(),
            url: url::Url::parse("http://example.test/x").expect("url"),
            headers: vec![
                ("host".to_string(), "spoof".to_string()),
                ("Content-Length".to_string(), "999".to_string()),
                ("X-Keep".to_string(), "yes".to_string()),
                ("X-Bad".to_string(), "a\r\nInjected: 1".to_string()),
            ],
            body: b"abc".to_vec(),
        };
        let target = TargetAddr {
            host: "example.test".to_string(),
            port: 80,
        };
        let bytes = build_request(&req, &target, Wire::OriginForm);
        let text = String::from_utf8_lossy(&bytes).into_owned();
        assert!(text.starts_with("POST /x HTTP/1.1\r\n"), "{text}");
        assert!(text.contains("Host: example.test\r\n"), "{text}");
        assert!(!text.contains("spoof"), "{text}");
        assert!(!text.contains("999"), "{text}");
        assert!(text.contains("X-Keep: yes\r\n"), "{text}");
        assert!(!text.contains("Injected"), "{text}");
        assert!(text.contains("Content-Length: 3\r\n"), "{text}");
        assert!(text.ends_with("abc"), "{text}");
    }
}
