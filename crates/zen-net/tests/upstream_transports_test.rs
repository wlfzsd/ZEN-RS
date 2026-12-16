//! 上游传输形态实测（把 `docs/UPSTREAM_FIX.md` §6 的"未覆盖"变成实测）。
//!
//! 覆盖四类，全部走**生产代码路径**（`zen_net::app::UpstreamAdapter` / `UpstreamProxy`）：
//!
//! 1) **https 上游**：起一个真 TLS 的 CONNECT 代理（rustls 服务器 + rcgen 自签），
//!    经 `connect_tunnel_with_tls` 注入信任的 `ClientConfig`，验证
//!    TLS 握手 → CONNECT → 隧道内「明文 HTTP」与「再套一层 TLS」两种流量都能出去；
//!    另加一条**生产路径**用例：自签上游没有信任注入点（`upstream.rs` 的
//!    `tls_to_upstream` 只读系统根证书），必须被拒为 502 且错误页不含上游地址。
//! 2) **socks5 上游**：本地 mock（RFC 1928 握手 → CONNECT → 双向转发），
//!    成功路径客户端 200；上游拒绝 CONNECT（REP=5）时客户端 502 且不含上游地址。
//! 3) **h2c 源站**：hyper h2c（prior knowledge）源站，直连与经 forward 上游各一条；
//!    记录我们出站恒 `HTTP/1.1`（`GET … HTTP/1.1`），h2-only 源站因此服务不了 → 502。
//! 4) **skipChain**（Go `internal/proxy/upstreamchain.go:313-331`）：`localhost` /
//!    `127.0.0.1` 目标必须直连、不上送上游（上游连接数必须为 0）。
//!
//! 与 Go 真源对照：`skipChain` 只有「localhost / 回环 IP / 上游自身地址」三条，
//! **没有** `WebSocketConns`/`Debug` 条件（`git grep -n WebSocketConns -- internal/`
//! 与 `git grep -n '\.Debug\b' -- internal/proxy/` 均为空）；WebSocket 升级走的是
//! `chainTLSDial`（绕过 Transport 而非跳过链路）。

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::app::UpstreamAdapter;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::upstream::{UpstreamProxy, UpstreamTlsOptions};
use zen_net::proxy::{FilterDecision, RequestFilter, UpstreamTunnel};

// ---------------------------------------------------------------- 通用小工具

/// 读到 `\r\n\r\n` 为止（含）。
async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return head,
            Ok(n) => n,
        };
        head.extend_from_slice(&buf[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            head.truncate(pos + 4);
            return head;
        }
    }
}

/// 从任意流读到 EOF（最多等 5s）。
async fn read_until_eof<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
        }
    }
    out
}

/// 从原始响应里取状态码。
fn status_of(raw: &[u8]) -> u16 {
    let text = String::from_utf8_lossy(raw);
    text.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

/// 从原始响应里取正文（`\r\n\r\n` 之后）。
fn body_of(raw: &[u8]) -> String {
    match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(pos) => String::from_utf8_lossy(&raw[pos + 4..]).trim().to_string(),
        None => String::new(),
    }
}

/// 读一个完整 HTTP/1.1 响应（头 + Content-Length 正文）。
async fn read_http_response(stream: &mut TcpStream) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await.expect("读代理响应失败");
        assert!(n > 0, "代理在响应头之前关闭了连接");
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_len = pos + 4;
            let text = String::from_utf8_lossy(&raw[..pos]).to_string();
            let mut lines = text.lines();
            let status_line = lines.next().unwrap_or_default();
            let status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .expect("状态行缺少状态码")
                .parse()
                .expect("状态码不是数字");
            let mut headers = Vec::new();
            for line in lines {
                if let Some((name, value)) = line.split_once(':') {
                    headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
                }
            }
            let content_length = headers
                .iter()
                .find(|(name, _)| name == "content-length")
                .and_then(|(_, value)| value.parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = raw[head_len..].to_vec();
            while body.len() < content_length {
                let n = stream.read(&mut buf).await.expect("读代理响应正文失败");
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            return (status, headers, body);
        }
    }
}

/// 过滤器替身：全部放行（传输形态不依赖过滤逻辑）。
struct PassFilter;

impl RequestFilter for PassFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// 起代理（可指定上游 URL 与超时）。
async fn start_proxy(upstream_url: Option<&str>, timeouts: Timeouts) -> ProxyHandle {
    let upstream: Option<Arc<dyn UpstreamTunnel>> = upstream_url.map(|url| {
        let inner = UpstreamProxy::from_url(url).expect("上游 URL 应可解析");
        // 生产适配器：与 `App::assemble` 的装配方式一致。
        Arc::new(UpstreamAdapter::new(inner)) as Arc<dyn UpstreamTunnel>
    });
    ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: None,
        upstream,
        timeouts,
        filter: Arc::new(PassFilter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败")
}

/// 起代理，并把 `upstream.tls.*` 一起装进上游（等价于 `App::assemble` 带配置的装配路径）。
async fn start_proxy_with_tls(
    upstream_url: Option<&str>,
    tls: UpstreamTlsOptions,
    timeouts: Timeouts,
) -> ProxyHandle {
    let upstream: Option<Arc<dyn UpstreamTunnel>> = upstream_url.map(|url| {
        let inner = UpstreamProxy::from_url_with_tls(url, tls.clone())
            .expect("上游 URL 应可解析");
        // 生产适配器：与 `App::assemble` 的装配方式一致。
        Arc::new(UpstreamAdapter::new(inner)) as Arc<dyn UpstreamTunnel>
    });
    ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: None,
        upstream,
        timeouts,
        filter: Arc::new(PassFilter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败")
}

/// 明文代理请求（absolute-form）→ 读完整响应。
async fn plain_request(
    proxy_port: u16,
    url: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let host = url
        .split("//")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .expect("URL 缺主机");
    let mut request = format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (name, value) in extra_headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    client
        .write_all(request.as_bytes())
        .await
        .expect("写代理请求失败");
    read_http_response(&mut client).await
}

// ---------------------------------------------------------------- 明文源站

/// 明文 HTTP 源站：一律 200 `origin-ok`，并记录每个请求头。
async fn spawn_plain_origin() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    let heads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let heads_srv = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let heads = heads_srv.clone();
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                heads
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\norigin-ok",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, heads)
}

/// 记录型假上游：非 CONNECT 一律 200 `upstream-ok`；CONNECT 回 405（纯 forward 上游）。
async fn spawn_recording_upstream() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定假上游失败");
    let port = listener.local_addr().unwrap().port();
    let heads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let heads_srv = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let heads = heads_srv.clone();
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                let text = String::from_utf8_lossy(&head).into_owned();
                heads.lock().unwrap().push(text.clone());
                let response: &[u8] = if text.starts_with("CONNECT ") {
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nupstream-ok"
                };
                let _ = stream.write_all(response).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, heads)
}

// ---------------------------------------------------------------- TLS 夹具

/// 自签证书：SAN 覆盖 `localhost`、`plain.origin.test`、`tls.origin.test`。
struct TestCert {
    cert_der: CertificateDer<'static>,
    key_der: PrivatePkcs8KeyDer<'static>,
    /// 同一张自签证书的 PEM（写 `upstream.tls.ca_file` 用）。
    pem: String,
}

fn make_test_cert() -> TestCert {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("生成私钥");
    let params = rcgen::CertificateParams::new(vec![
        "localhost".to_string(),
        "plain.origin.test".to_string(),
        "tls.origin.test".to_string(),
    ])
    .expect("证书参数");
    let cert = params.self_signed(&key).expect("自签证书");
    TestCert {
        cert_der: cert.der().clone(),
        key_der: PrivatePkcs8KeyDer::from(key.serialize_der()),
        pem: cert.pem(),
    }
}

/// TLS 服务端配置。
fn server_config(cert: &TestCert) -> Arc<rustls::ServerConfig> {
    let cfg = zen_net::tls::server_config_builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert_der.clone()],
            PrivateKeyDer::Pkcs8(cert.key_der.clone_key()),
        )
        .expect("TLS 服务端配置");
    Arc::new(cfg)
}

/// 信任该自签证书的客户端配置（相当于 Go 的 `danger_accept_invalid_certs` 的等价注入点）。
fn client_config(cert: &TestCert) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_der.clone()).expect("信任测试证书");
    Arc::new(
        zen_net::tls::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// 真 TLS 的 CONNECT 代理：TLS 握手 → 读 CONNECT → 200 → 把隧道接到 `127.0.0.1:relay_port`。
async fn spawn_tls_connect_proxy(
    cert: &TestCert,
    relay_port: u16,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(cert));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定 TLS 上游失败");
    let port = listener.local_addr().unwrap().port();
    let heads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let heads_srv = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let heads = heads_srv.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    // 生产路径（系统根证书）下自签证书会被客户端拒绝，走这里。
                    heads.lock().unwrap().push("<tls-handshake-failed>".to_string());
                    return;
                };
                let head = read_head_tls(&mut tls).await;
                heads
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                if !String::from_utf8_lossy(&head).starts_with("CONNECT ") {
                    let _ = tls.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n").await;
                    return;
                }
                let _ = tls
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let Ok(mut origin) = TcpStream::connect(("127.0.0.1", relay_port)).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut origin).await;
            });
        }
    });
    (port, heads)
}

/// 真 TLS 的**forward** 代理：TLS 握手 → 读 absolute-form 请求 → 转给 `127.0.0.1:relay_port`。
///
/// 这是「明文 HTTP 经 https 上游」的正确形态：不建 CONNECT，直接把 absolute-form 请求写到
/// 上游（与 Go `net/http` 经代理发明文请求一致）。
async fn spawn_tls_forward_proxy(
    cert: &TestCert,
    relay_port: u16,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(cert));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定 TLS forward 上游失败");
    let port = listener.local_addr().unwrap().port();
    let heads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let heads_srv = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let heads = heads_srv.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    heads.lock().unwrap().push("<tls-handshake-failed>".to_string());
                    return;
                };
                let head = read_head_tls(&mut tls).await;
                heads
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                let Ok(mut origin) = TcpStream::connect(("127.0.0.1", relay_port)).await else {
                    return;
                };
                let _ = origin.write_all(&head).await;
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut origin).await;
            });
        }
    });
    (port, heads)
}

/// 读到 `\r\n\r\n` 为止（TLS 流版本）。
async fn read_head_tls<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return head,
            Ok(n) => n,
        };
        head.extend_from_slice(&buf[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            head.truncate(pos + 4);
            return head;
        }
    }
}

/// TLS 源站：一律 200 `tls-origin-ok`。
async fn spawn_tls_origin(cert: &TestCert) -> u16 {
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(cert));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定 TLS 源站失败");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let _ = read_head_tls(&mut tls).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\ntls-origin-ok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

// ---------------------------------------------------------------- 1) https 上游

/// https 上游：TLS 握手 → CONNECT → 隧道内「明文」与「再套 TLS」两种流量都能出去。
///
/// 断言：两种流量都拿到 200 且正文来自目标站；上游各留下一条 CONNECT 记录。
#[tokio::test]
async fn https_upstream_connect_tunnel_carries_plain_and_tls_traffic() {
    let cert = make_test_cert();
    let (plain_port, plain_heads) = spawn_plain_origin().await;
    let tls_origin_port = spawn_tls_origin(&cert).await;

    let (up_plain_port, up_plain_heads) = spawn_tls_connect_proxy(&cert, plain_port).await;
    let (up_tls_port, up_tls_heads) = spawn_tls_connect_proxy(&cert, tls_origin_port).await;
    let cfg = client_config(&cert);

    // --- 明文流量：隧道里直接说 HTTP/1.1（origin-form）。
    let proxy_plain = UpstreamProxy::from_url(&format!("https://localhost:{up_plain_port}"))
        .expect("解析 https 上游");
    let mut tunnel = proxy_plain
        .connect_tunnel_with_tls("plain.origin.test", 80, cfg.clone())
        .await
        .expect("https 上游 CONNECT 隧道");
    assert!(tunnel.is_tls(), "https 上游的隧道必须是 TLS 流");
    tunnel
        .write_all(b"GET /hi HTTP/1.1\r\nHost: plain.origin.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("写隧道");
    let raw = tokio::time::timeout(Duration::from_secs(10), read_until_eof(&mut tunnel))
        .await
        .expect("明文流量超时");
    assert_eq!(status_of(&raw), 200, "隧道内明文请求应得到 200: {raw:?}");
    assert_eq!(body_of(&raw), "origin-ok", "正文必须来自目标站");

    // --- TLS 流量：隧道内再做一次 TLS 握手（等价于 MITM 内层出站）。
    let proxy_tls = UpstreamProxy::from_url(&format!("https://localhost:{up_tls_port}"))
        .expect("解析 https 上游");
    let tunnel2 = proxy_tls
        .connect_tunnel_with_tls("tls.origin.test", 443, cfg.clone())
        .await
        .expect("https 上游 CONNECT 隧道（TLS 目标）");
    let connector = tokio_rustls::TlsConnector::from(cfg.clone());
    let mut inner = connector
        .connect(
            ServerName::try_from("tls.origin.test").expect("SNI"),
            tunnel2,
        )
        .await
        .expect("隧道内 TLS 握手");
    inner
        .write_all(b"GET /hi HTTP/1.1\r\nHost: tls.origin.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("写内层 TLS");
    let raw = tokio::time::timeout(Duration::from_secs(10), read_until_eof(&mut inner))
        .await
        .expect("TLS 流量超时");
    assert_eq!(status_of(&raw), 200, "隧道内 TLS 请求应得到 200: {raw:?}");
    assert_eq!(body_of(&raw), "tls-origin-ok", "正文必须来自 TLS 目标站");

    // --- 上游日志有 CONNECT 记录。
    let up_plain_heads = up_plain_heads.lock().unwrap().clone();
    assert!(
        up_plain_heads
            .iter()
            .any(|h| h.starts_with("CONNECT plain.origin.test:80 HTTP/1.1")),
        "明文流量的上游必须有 CONNECT 记录: {up_plain_heads:?}"
    );
    let up_tls_heads = up_tls_heads.lock().unwrap().clone();
    assert!(
        up_tls_heads
            .iter()
            .any(|h| h.starts_with("CONNECT tls.origin.test:443 HTTP/1.1")),
        "TLS 流量的上游必须有 CONNECT 记录: {up_tls_heads:?}"
    );
    assert_eq!(plain_heads.lock().unwrap().len(), 1, "源站应收到 1 个请求");
}

/// 生产路径：自签 https 上游**没有**信任注入点，必须被拒 502，且错误页不含上游地址。
///
/// 现状锚点：`upstream.rs` 的 `tls_to_upstream` 只读系统根证书（`rustls_native_certs`），
/// `connect_tunnel_with_tls`（可注入 `ClientConfig`）只在单测里用过，未接进 `server.rs`。
/// 这不是回归：拒绝未知 CA 才是正确行为；企业自签代理要支持需要一个显式配置项（见 §7）。
#[tokio::test]
async fn https_upstream_self_signed_is_rejected_on_production_path() {
    let cert = make_test_cert();
    let (relay_port, _origin_heads) = spawn_plain_origin().await;
    let (upstream_port, heads) = spawn_tls_forward_proxy(&cert, relay_port).await;

    let proxy = start_proxy(
        Some(&format!("https://localhost:{upstream_port}")),
        Timeouts::default(),
    )
    .await;

    let (status, _headers, body) =
        plain_request(proxy.port(), "http://needs-tls.test/x", &[]).await;
    assert_eq!(status, 502, "自签 https 上游在生产路径应被拒为 502");
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(
        text.to_ascii_lowercase().contains("证书")
            || text.to_ascii_lowercase().contains("tls")
            || text.to_ascii_lowercase().contains("certificate"),
        "502 的成因应是 TLS/证书校验失败，实际错误页: {text}"
    );
    assert!(
        !text.contains(&format!("localhost:{upstream_port}")),
        "错误页不得写出上游地址: {text}"
    );
    assert!(
        !text.contains(&format!("127.0.0.1:{upstream_port}")),
        "错误页不得写出上游 IP:port: {text}"
    );
    // 上游记录是异步写下的，轮询最多 2s（避免与 502 返回抢跑）。
    let mut recorded = Vec::new();
    for _ in 0..40 {
        recorded = heads.lock().unwrap().clone();
        if !recorded.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        recorded.first().map(String::as_str),
        Some("<tls-handshake-failed>"),
        "上游应看到一次失败的 TLS 握手（说明确实走了 TLS 而不是明文）: {recorded:?}"
    );
}

/// `upstream.tls.ca_file`：把自签上游的 CA 追加进根存储后，生产路径必须能通（200）。
///
/// 与上一条用例成对：默认 → 502；置 `ca_file` → 200，证明这确实是配置在起作用、不是别处放宽了校验。
#[tokio::test]
async fn https_upstream_self_signed_accepted_with_ca_file() {
    let cert = make_test_cert();
    let (relay_port, _origin_heads) = spawn_plain_origin().await;
    let (upstream_port, heads) = spawn_tls_forward_proxy(&cert, relay_port).await;

    let dir = tempfile::tempdir().expect("tempdir");
    let ca_path = dir.path().join("upstream-ca.pem");
    std::fs::write(&ca_path, &cert.pem).expect("写 ca_file");
    let tls = UpstreamTlsOptions {
        ca_file: Some(ca_path),
        insecure: false,
        source: zen_core::config::ConfigValueSource::Config,
    };

    let proxy = start_proxy_with_tls(
        Some(&format!("https://localhost:{upstream_port}")),
        tls,
        Timeouts::default(),
    )
    .await;

    let (status, _headers, body) =
        plain_request(proxy.port(), "http://plain.origin.test/x", &[]).await;
    assert_eq!(
        status,
        200,
        "置 ca_file 后自签 https 上游必须可用，实际错误页: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        String::from_utf8_lossy(&body).trim(),
        "origin-ok",
        "正文必须来自目标站"
    );

    // 上游确实在 TLS 上收到 absolute-form 请求（不是直连源站）。
    let mut recorded = Vec::new();
    for _ in 0..40 {
        recorded = heads.lock().unwrap().clone();
        if !recorded.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        recorded
            .iter()
            .any(|h| h.starts_with("GET http://plain.origin.test/x HTTP/1.1")),
        "上游必须收到 absolute-form 请求（TLS forward）: {recorded:?}"
    );
}

/// `upstream.tls.insecure=true`：生产路径必须能通（200），且启动自报打 WARN（生效值＋来源）。
#[tokio::test]
async fn https_upstream_self_signed_accepted_with_insecure_and_logs_warn() {
    let cert = make_test_cert();
    let (relay_port, _origin_heads) = spawn_plain_origin().await;
    let (upstream_port, _heads) = spawn_tls_forward_proxy(&cert, relay_port).await;

    let tls = UpstreamTlsOptions {
        ca_file: None,
        insecure: true,
        source: zen_core::config::ConfigValueSource::Config,
    };
    let proxy = start_proxy_with_tls(
        Some(&format!("https://localhost:{upstream_port}")),
        tls,
        Timeouts::default(),
    )
    .await;

    let (status, _headers, body) =
        plain_request(proxy.port(), "http://plain.origin.test/x", &[]).await;
    assert_eq!(
        status,
        200,
        "置 insecure 后自签 https 上游必须可用，实际错误页: {}",
        String::from_utf8_lossy(&body)
    );

    let logs = zen_core::log::recent(5000);
    assert!(
        logs.iter().any(|line| line.contains("[WARN]")
            && line.contains("upstream.tls.insecure 生效值=true")
            && line.contains("来源=config")),
        "insecure 生效时启动日志必须有 WARN＋生效值＋来源: {logs:?}"
    );
}

// ---------------------------------------------------------------- 2) socks5 上游

/// socks5 mock 的行为。
#[derive(Clone, Copy, Debug)]
enum Socks5Mode {
    /// CONNECT 成功并转发到 `relay_port`。
    Relay,
    /// CONNECT 一律 REP=5（connection refused）。
    RejectConnect,
}

/// 本地 socks5 上游 mock：RFC 1928 握手（无认证）→ CONNECT → 双向转发。
///
/// 返回（端口，记录到的 `host:port` 列表）。
async fn spawn_socks5_upstream(mode: Socks5Mode, relay_port: u16) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定 socks5 失败");
    let port = listener.local_addr().unwrap().port();
    let connects: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let connects_srv = connects.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let connects = connects_srv.clone();
            tokio::spawn(async move {
                // 问候：VER NMETHODS METHODS...
                let mut two = [0u8; 2];
                if stream.read_exact(&mut two).await.is_err() {
                    return;
                }
                let nmethods = two[1] as usize;
                let mut methods = vec![0u8; nmethods];
                if stream.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if stream.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                // 请求：VER CMD RSV ATYP ADDR PORT
                let mut head = [0u8; 4];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let atyp = head[3];
                let host = match atyp {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if stream.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut name = vec![0u8; len[0] as usize];
                        if stream.read_exact(&mut name).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&name).into_owned()
                    }
                    0x04 => {
                        let mut ip = [0u8; 16];
                        if stream.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        format!("[ipv6]")
                    }
                    _ => {
                        return;
                    }
                };
                let mut port_bytes = [0u8; 2];
                if stream.read_exact(&mut port_bytes).await.is_err() {
                    return;
                }
                let target_port = u16::from_be_bytes(port_bytes);
                connects.lock().unwrap().push(format!("{host}:{target_port}"));

                match mode {
                    Socks5Mode::RejectConnect => {
                        let _ = stream
                            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        let _ = stream.shutdown().await;
                    }
                    Socks5Mode::Relay => {
                        // 成功回应：BND.ADDR = 127.0.0.1:0
                        if stream
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let Ok(mut origin) = TcpStream::connect(("127.0.0.1", relay_port)).await
                        else {
                            return;
                        };
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut origin).await;
                    }
                }
            });
        }
    });
    (port, connects)
}

/// socks5 上游成功路径：握手 → CONNECT → 转发，客户端拿到 200 且正文来自源站。
#[tokio::test]
async fn socks5_upstream_forwards_plain_http() {
    let (origin_port, origin_heads) = spawn_plain_origin().await;
    let (socks_port, connects) = spawn_socks5_upstream(Socks5Mode::Relay, origin_port).await;
    let proxy = start_proxy(
        Some(&format!("socks5://127.0.0.1:{socks_port}")),
        Timeouts::default(),
    )
    .await;

    let (status, _headers, body) =
        plain_request(proxy.port(), "http://plain.origin.test/hello", &[]).await;
    assert_eq!(status, 200, "socks5 上游成功路径应 200");
    assert_eq!(body, b"origin-ok", "正文必须来自源站");

    let connects = connects.lock().unwrap().clone();
    assert_eq!(
        connects,
        vec!["plain.origin.test:80".to_string()],
        "socks5 上游应以域名做 CONNECT（socks5h 语义）: {connects:?}"
    );
    assert_eq!(origin_heads.lock().unwrap().len(), 1, "源站应收到请求");
}

/// socks5 上游拒绝 CONNECT：客户端 502，且错误页不含上游地址。
#[tokio::test]
async fn socks5_upstream_reject_maps_to_502_without_upstream_address() {
    let (socks_port, connects) = spawn_socks5_upstream(Socks5Mode::RejectConnect, 0).await;
    let proxy = start_proxy(
        Some(&format!("socks5://127.0.0.1:{socks_port}")),
        Timeouts::default(),
    )
    .await;

    let (status, _headers, body) =
        plain_request(proxy.port(), "http://plain.origin.test/hello", &[]).await;
    assert_eq!(status, 502, "上游拒绝 CONNECT 应 502");
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(
        !text.contains(&format!("127.0.0.1:{socks_port}")),
        "错误页不得写出上游地址: {text}"
    );
    let connects = connects.lock().unwrap().clone();
    assert_eq!(
        connects,
        vec!["plain.origin.test:80".to_string()],
        "应观察到一次 CONNECT 尝试: {connects:?}"
    );
}

// ---------------------------------------------------------------- 3) h2c 源站

/// 只支持 h2c（prior knowledge）的源站：返回（端口，实际服务的请求计数）。
///
/// 用 hyper 的 http2 server 直接监听明文端口：它期望 `PRI * HTTP/2.0` 前言，
/// 任何 HTTP/1.1 字节都会让它报错关连接——这正是"我们出站恒 h1"的探针。
async fn spawn_h2c_only_origin() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定 h2c 源站失败");
    let port = listener.local_addr().unwrap().port();
    let served = Arc::new(AtomicUsize::new(0));
    let served_srv = served.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let served = served_srv.clone();
            let service = hyper::service::service_fn(
                move |_req: hyper::Request<hyper::body::Incoming>| {
                    let served = served.clone();
                    async move {
                        served.fetch_add(1, Ordering::Relaxed);
                        Ok::<_, Infallible>(hyper::Response::new(http_body_util::Full::new(
                            bytes::Bytes::from_static(b"h2-ok"),
                        )))
                    }
                },
            );
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(tcp);
                let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(io, service)
                    .await;
            });
        }
    });
    (port, served)
}

/// 转发型假上游：把收到的请求头原样转给 `127.0.0.1:target_port`，之后双向转发。
async fn spawn_relay_upstream(target_port: u16) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定转发上游失败");
    let port = listener.local_addr().unwrap().port();
    let heads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let heads_srv = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let heads = heads_srv.clone();
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                heads
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                let Ok(mut origin) = TcpStream::connect(("127.0.0.1", target_port)).await else {
                    return;
                };
                let _ = origin.write_all(&head).await;
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut origin).await;
            });
        }
    });
    (port, heads)
}

/// 直连 h2c-only 源站：我们出站是 HTTP/1.1，h2 前言不匹配 → 502，源站一次也没服务到。
#[tokio::test]
async fn direct_h2c_origin_is_not_reachable_because_outbound_is_http1() {
    let (h2_port, served) = spawn_h2c_only_origin().await;
    let proxy = start_proxy(
        None,
        Timeouts {
            response_header: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .await;

    let (status, _headers, _body) = plain_request(
        proxy.port(),
        &format!("http://127.0.0.1:{h2_port}/probe"),
        &[],
    )
    .await;

    assert_eq!(
        served.load(Ordering::Relaxed),
        0,
        "h2-only 源站不该服务到任何请求（说明我们发的是 h1）"
    );
    assert_ne!(status, 200, "h2-only 源站不可能返回 200（我们恒 h1）");
}

/// 经 forward 上游到 h2c-only 源站：锁住"出站请求行是 `GET … HTTP/1.1`"（恒 h1）。
#[tokio::test]
async fn forward_upstream_outbound_to_h2c_origin_is_http1() {
    let (h2_port, served) = spawn_h2c_only_origin().await;
    let (upstream_port, upstream_heads) = spawn_relay_upstream(h2_port).await;
    let proxy = start_proxy(
        Some(&format!("http://127.0.0.1:{upstream_port}")),
        Timeouts {
            response_header: Duration::from_secs(5),
            ..Default::default()
        },
    )
    .await;

    let (_status, _headers, _body) =
        plain_request(proxy.port(), "http://h2.test/probe", &[]).await;

    let heads = upstream_heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 1, "应只有一次到上游的连接: {heads:?}");
    assert!(
        heads[0].starts_with("GET http://h2.test/probe HTTP/1.1\r\n"),
        "出站永远是 HTTP/1.1（尚未实现 h2 出站）: {}",
        heads[0]
    );
    assert_eq!(
        served.load(Ordering::Relaxed),
        0,
        "h2-only 源站不该服务到任何请求"
    );
}

// ---------------------------------------------------------------- 4) skipChain

/// 假上游：返回**chunked**（无 `Content-Length`）的 407/5xx，锁住"流式中继"分支。
async fn spawn_chunked_upstream(status_line: &'static str, chunk: &'static str) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定 chunked 上游失败");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = read_head(&mut stream).await;
                let head = format!(
                    "{status_line}\r\nProxy-Authenticate: Basic realm=\"probe\"\r\n\
                     Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                );
                let body = format!("{:x}\r\n{chunk}\r\n0\r\n\r\n", chunk.len());
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

/// 读一个 chunked 响应并解码正文（测试侧只用它，替身不必进库）。
async fn read_chunked_response(stream: &mut TcpStream) -> (u16, Vec<(String, String)>, String) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await.expect("读 chunked 响应失败");
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("chunked 响应缺头终止符");
    let text = String::from_utf8_lossy(&raw[..pos]).to_string();
    let mut lines = text.lines();
    let status: u16 = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("状态行缺少状态码");
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    let mut rest = &raw[pos + 4..];
    // 代理可能把 chunked 转成定长（补 `Content-Length`），两种都要能读。
    if let Some(len) = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
    {
        let end = (len).min(rest.len());
        return (status, headers, String::from_utf8_lossy(&rest[..end]).trim().to_string());
    }
    // 解 chunked。
    let mut body = String::new();
    loop {
        let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_text = String::from_utf8_lossy(&rest[..line_end]).into_owned();
        let size = match usize::from_str_radix(size_text.trim(), 16) {
            Ok(size) => size,
            Err(_) => break,
        };
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        if rest.len() < size {
            body.push_str(&String::from_utf8_lossy(rest));
            break;
        }
        body.push_str(&String::from_utf8_lossy(&rest[..size]));
        rest = &rest[(size + 2).min(rest.len())..];
    }
    (status, headers, body)
}

/// chunked（无 `Content-Length`）的 407 与 5xx 必须原样中继：状态、`Proxy-Authenticate`、正文。
///
/// 这段走的是 `finalize_response` 的流式分支（无 Content-Length 时不预读 body），
/// 与已有用例的定长分支不同。
#[tokio::test]
async fn chunked_407_and_5xx_are_relayed_verbatim() {
    for (status_line, expected_status) in [
        ("HTTP/1.1 407 Proxy Authentication Required", 407u16),
        ("HTTP/1.1 502 Bad Gateway", 502u16),
    ] {
        let upstream_port = spawn_chunked_upstream(status_line, "proxy auth required").await;
        let proxy = start_proxy(
            Some(&format!("http://127.0.0.1:{upstream_port}")),
            Timeouts::default(),
        )
        .await;

        let mut client = TcpStream::connect(("127.0.0.1", proxy.port()))
            .await
            .expect("连接代理失败");
        client
            .write_all(
                b"GET http://chunked.test/x HTTP/1.1\r\nHost: chunked.test\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("写代理请求失败");
        let (status, headers, body) = read_chunked_response(&mut client).await;

        assert_eq!(status, expected_status, "chunked {status_line} 状态必须原样中继");
        assert_eq!(body, "proxy auth required", "chunked 正文必须原样中继（{status_line}）");
        assert!(
            headers
                .iter()
                .any(|(name, _)| name == "proxy-authenticate"),
            "Proxy-Authenticate 必须保留（{status_line}）: {headers:?}"
        );
    }
}

/// skipChain：`localhost` 与回环 IP 目标必须直连，**上游连接数必须为 0**。
///
/// Go 对照：`internal/proxy/upstreamchain.go:313-331`（`strings.EqualFold(host,"localhost")`
/// / `ip.IsLoopback()` / 目标就是上游自身）。我们 `upstream.rs:624-639` 的
/// `should_bypass` 一一对应。
#[tokio::test]
async fn skip_chain_bypasses_upstream_for_localhost_and_loopback_targets() {
    let (origin_port, origin_heads) = spawn_plain_origin().await;
    let (upstream_port, upstream_heads) = spawn_recording_upstream().await;
    let proxy = start_proxy(
        Some(&format!("http://127.0.0.1:{upstream_port}")),
        Timeouts::default(),
    )
    .await;

    for target in [
        format!("http://localhost:{origin_port}/hello"),
        format!("http://127.0.0.1:{origin_port}/hello"),
    ] {
        let (status, _headers, body) = plain_request(proxy.port(), &target, &[]).await;
        assert_eq!(status, 200, "{target} 属于 skipChain，应直连拿到 200");
        assert_eq!(body, b"origin-ok", "{target} 的正文必须来自源站");
    }

    assert_eq!(
        origin_heads.lock().unwrap().len(),
        2,
        "两个请求都应直连到源站"
    );
    assert!(
        upstream_heads.lock().unwrap().is_empty(),
        "skipChain 目标不得上送上游（上游连接数应为 0）: {:?}",
        upstream_heads.lock().unwrap()
    );
}
