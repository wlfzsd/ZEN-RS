//! 11183 原请求保真边界：IPv6 字面量主机 + 域名尾点（trailing dot）。
//!
//! 依据：用户令 m03973（没有死参数、极尽可能保留原请求所有细节）；lead 派单任务 A。
//! 全程 127.0.0.1 / [::1] 离线回环，不触达真实站点、不改系统代理/根证书/环境变量（只经
//! 子进程内 `SSL_CERT_FILE` 注入测试源站 CA，与 `alpn_cache_edges_test.rs` 同款）。
//!
//! 实测覆盖（与既有测试的分工）：
//! - `alpn_cache_edges_test.rs` 已覆盖：`localhost.`→`localhost` 同缓存键（1 次预检 + 1 次
//!   cache_hit）、`localhost` 经 IPv6 回环源站（`::1` 绑定）的预检/缓存命中。
//! - 本文件补的是「原请求细节实际落到源站」与「IP 字面量 CONNECT 的真实分支」：
//!   1. `ipv6_literal_connect_tunnels_preserves_host_and_skips_preflight`：
//!      CONNECT `[::1]:port` → 纯隧道（`mitm_decision` 对 IP 字面量固定 Tunnel，不走 MITM），
//!      源站看到的 Host 原样为 `[::1]:port`（含显式端口）；两次连接都走隧道（无预检/无缓存/
//!      无 `raw_head_captured`）；日志含 `CONNECT ::1:<port> 纯隧道（MITM 已跳过）`。
//!   2. `trailing_dot_host_preserved_at_origin_and_cache_key_normalized`：
//!      CONNECT `localhost.:port` + `Host: localhost.:port` → 源站原样收到 Host 尾点；
//!      `alpn_preflight_ok` 日志 host 带尾点（`host=localhost.:<port>`）；随后无尾点的
//!      `localhost:port` 命中同一缓存键（`alpn_cache_hit`），源站仍收到无尾点 Host。
//!   3. `ipv6_literal_plain_http_forwards_preserves_host`：
//!      明文绝对 URI `http://[::1]:port/...`（`host_for_dial` 去括号 / `format_authority` 还原）
//!      → 源站收到源站形式请求行与 `Host: [::1]:<port>` 原值。
//!
//! 边界（按设计，不作缺陷）：IP 字面量不 MITM ⇒ 其 ALPN 预检/缓存与 `raw_head_captured`
//! 日志不产生；这是 `server.rs` `mitm_decision`（对齐 Go `proxy.go:324`）的既定行为，
//! 由用例 1 显式断言「缺失」以防将来回退成静默 MITM。

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

/// 本文件用例串行执行：共享进程级 `SSL_CERT_FILE`、日志内存环（2000 条）与全局日志级别。
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn test_lock() -> MutexGuard<'static, ()> {
    let guard = TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // 隧道日志 `CONNECT ... 纯隧道` 是 DEBUG 级；测试期打开以便断言。
    zen_core::log::set_max_level("debug");
    guard
}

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

/// 进程级共享测试源站 CA：返回 `(CA DER, 叶证书 DER, 叶私钥 PKCS8 DER)`；叶证书 SAN 含
/// `localhost`、`localhost.`、`::1`（rcgen 把 `::1` 编码为 IP SAN）。只用于本地回环源站；
/// CA PEM 经 `SSL_CERT_FILE` 让代理出站信任它。
fn shared_origin_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CA: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    CA.get_or_init(|| {
        let ca_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("生成 CA 私钥失败");
        let mut ca_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA 参数失败");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "zen-net edge-host 测试 CA");
        let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).expect("自签测试 CA 失败");
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("生成叶证书私钥失败");
        let mut leaf_params = rcgen::CertificateParams::new(vec![
            "localhost".to_string(),
            "localhost.".to_string(),
            "::1".to_string(),
        ])
        .expect("叶证书参数失败");
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf = leaf_params
            .signed_by(&leaf_key, &ca)
            .expect("签发叶证书失败");
        let pem = ca.pem().into_bytes();
        let ca_der = ca.der().to_vec();
        let mut file = tempfile::NamedTempFile::new().expect("创建临时 CA 文件失败");
        file.write_all(&pem).expect("写临时 CA 文件失败");
        file.flush().expect("刷临时 CA 文件失败");
        let (_kept, path) = file.keep().expect("保留临时 CA 文件失败");
        std::env::set_var("SSL_CERT_FILE", path);
        (ca_der, leaf.der().to_vec(), leaf_key.serialize_der())
    })
}

struct PassThroughFilter;

impl RequestFilter for PassThroughFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

struct TestProxy {
    proxy: ProxyHandle,
    /// 代理自己的 MITM CA：客户端经代理做 MITM 握手时信任它（隧道用例则信任源站 CA）。
    ca_der: Vec<u8>,
    _ca_dir: tempfile::TempDir,
}

async fn start_proxy() -> TestProxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 CA 失败");
    let ca_der = ca.ca_der();
    let proxy = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: None,
        timeouts: Timeouts {
            // 显式开启预检：证明 IP 字面量即便在预检开启时仍走纯隧道；尾点用例可观测预检/缓存日志。
            alpn_preflight: Some(Duration::from_millis(500)),
            ..Default::default()
        },
        filter: Arc::new(PassThroughFilter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    TestProxy {
        proxy,
        ca_der,
        _ca_dir: ca_dir,
    }
}

struct TlsOrigin {
    port: u16,
    heads: Arc<Mutex<Vec<Vec<u8>>>>,
    tls_accepts: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
}

/// 本地 h1-only TLS 源站（ALPN 只 `http/1.1`），记录每条请求的原始头字节并回 `200 ok`。
async fn spawn_tls_origin(bind_host: &str) -> TlsOrigin {
    let (_, cert_der, key_der) = shared_origin_ca();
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
    let ip: std::net::IpAddr = bind_host.parse().expect("非法源站绑定地址");
    let listener = TcpListener::bind(SocketAddr::new(ip, 0))
        .await
        .expect("绑定 TLS 源站失败");
    let port = listener.local_addr().unwrap().port();
    let heads: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let tls_accepts = Arc::new(AtomicUsize::new(0));
    let heads_task = heads.clone();
    let accepts_task = tls_accepts.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let heads = heads_task.clone();
            let tls_accepts = accepts_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                tls_accepts.fetch_add(1, Ordering::SeqCst);
                serve_h1_capture(tls, heads).await;
            });
        }
    });
    TlsOrigin {
        port,
        heads,
        tls_accepts,
        _task: task,
    }
}

async fn serve_h1_capture<S>(
    mut io: S,
    heads: Arc<Mutex<Vec<Vec<u8>>>>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match io.read(&mut tmp).await {
                Ok(0) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => return,
            }
        };
        let head: Vec<u8> = buf.drain(..head_end).collect();
        heads.lock().expect("源站记录锁被毒化").push(head);
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
        if io.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        let _ = io.flush().await;
    }
}

struct PlainOrigin {
    port: u16,
    heads: Arc<Mutex<Vec<Vec<u8>>>>,
    _task: tokio::task::JoinHandle<()>,
}

/// 本地明文 h1 源站（绑 `[::1]`），记录每条请求原始头字节后回 `200 ok` 并关连接。
async fn spawn_plain_origin(bind_host: &str) -> PlainOrigin {
    let ip: std::net::IpAddr = bind_host.parse().expect("非法明文源站绑定地址");
    let listener = TcpListener::bind(SocketAddr::new(ip, 0))
        .await
        .expect("绑定明文源站失败");
    let port = listener.local_addr().unwrap().port();
    let heads: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let heads_task = heads.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            let heads = heads_task.clone();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    match tcp.read(&mut tmp).await {
                        Ok(0) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        Err(_) => return,
                    }
                }
                heads.lock().expect("明文源站记录锁被毒化").push(buf);
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = tcp.write_all(resp.as_bytes()).await;
                let _ = tcp.flush().await;
            });
        }
    });
    PlainOrigin {
        port,
        heads,
        _task: task,
    }
}

/// 对代理发 `CONNECT <authority>`，断言回 200，返回隧道 TCP 流。
async fn connect_tunnel(proxy_port: u16, authority: &str) -> TcpStream {
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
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

async fn tls_handshake_to(
    tcp: TcpStream,
    roots_der: &[Vec<u8>],
    server_name: &str,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    for der in roots_der {
        roots
            .add(rustls::pki_types::CertificateDer::from(der.clone()))
            .expect("把测试 CA 加进信任库失败");
    }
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

async fn read_until_eof<S: tokio::io::AsyncRead + Unpin>(io: &mut S) -> String {
    let mut buf = Vec::new();
    let _ = io.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn recent_logs() -> Vec<String> {
    zen_core::log::recent(2000)
}

fn head_text(head: &[u8]) -> String {
    String::from_utf8_lossy(head).into_owned()
}

/// 事件日志条数：`event=<event>` 命中，且每个 `token` 都作为独立空白分隔 token 出现。
fn count_event(lines: &[String], event: &str, tokens: &[&str]) -> usize {
    let need = format!("event={event}");
    lines
        .iter()
        .filter(|line| {
            line.contains(&need)
                && tokens
                    .iter()
                    .all(|token| line.split_whitespace().any(|tok| tok == *token))
        })
        .count()
}

/// 断言源站收到的请求行、Host 头个数与 Host 值（头名大小写不敏感，值逐字节精确）。
fn assert_tagged_head(head: &[u8], first_line: &str, host_value: &str, ctx: &str) {
    let text = head_text(head);
    let lines: Vec<&str> = text.split("\r\n").collect();
    assert_eq!(lines.first().copied(), Some(first_line), "{ctx} 请求行不符；完整头:\n{text}");
    let hosts: Vec<&str> = lines
        .iter()
        .skip(1)
        .filter(|line| line.len() >= 5 && line[..5].eq_ignore_ascii_case("host:"))
        .copied()
        .collect();
    assert_eq!(hosts.len(), 1, "{ctx} 应恰有 1 个 Host 头；完整头:\n{text}");
    let value = hosts[0].split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
    assert_eq!(value, host_value, "{ctx} 源站收到的 Host 值不符；完整头:\n{text}");
}

#[tokio::test]
async fn ipv6_literal_connect_tunnels_preserves_host_and_skips_preflight() {
    let _guard = test_lock();
    if TcpListener::bind(("::1", 0)).await.is_err() {
        eprintln!("SKIP ipv6_literal_connect_tunnels_preserves_host_and_skips_preflight：本机 [::1] 不可绑定");
        return;
    }
    let (origin_ca_der, _, _) = shared_origin_ca();
    let origin = spawn_tls_origin("::1").await;
    let proxy = start_proxy().await;
    let authority = format!("[::1]:{}", origin.port);

    for (idx, path) in ["/ipv6-connect-a", "/ipv6-connect-b"].iter().enumerate() {
        let tcp = connect_tunnel(proxy.proxy.port(), &authority).await;
        // 隧道内客户端直连源站证书（测试源站 CA 签发，IP SAN ::1）；IPv6 SNI 为 IP 不发 SNI。
        let mut tls =
            tls_handshake_to(tcp, &[origin_ca_der.clone()], "::1", &[b"http/1.1"]).await;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: edge-host-product-test\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(request.as_bytes()).await.expect("写请求失败");
        let resp = read_h1_response(&mut tls).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "第 {} 次 IPv6 CONNECT 应 200，实际: {resp}", idx + 1);
        tls.shutdown().await.ok();
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 1) 源站实际收到的请求：Host 头 = `[::1]:<port>` 原值（含显式端口），请求行未被改写。
    let heads = origin.heads.lock().expect("源站记录锁被毒化").clone();
    assert_eq!(heads.len(), 2, "源站应收到 2 个请求");
    assert_tagged_head(
        &heads[0],
        "GET /ipv6-connect-a HTTP/1.1",
        &authority,
        "IPv6 CONNECT 第 1 次",
    );
    assert_tagged_head(
        &heads[1],
        "GET /ipv6-connect-b HTTP/1.1",
        &authority,
        "IPv6 CONNECT 第 2 次",
    );
    assert_eq!(
        origin.tls_accepts.load(Ordering::SeqCst),
        2,
        "每次 CONNECT 都由隧道内的客户端直接与源站握手（预检不会连源站）"
    );

    // 2) 走的是纯隧道：两次都有隧道日志，且没有 MITM 解密/ALPN 预检/缓存/raw_head_captured。
    let logs = recent_logs();
    let tunnel_line = format!("CONNECT ::1:{} 纯隧道（MITM 已跳过）", origin.port);
    let tunnel_hits = logs.iter().filter(|l| l.contains(&tunnel_line)).count();
    assert_eq!(tunnel_hits, 2, "两次 CONNECT 都应记纯隧道；日志: {logs:?}");
    let port_token = format!("::1:{}", origin.port);
    let bracket_token = format!("[::1]:{}", origin.port);
    assert_eq!(
        logs.iter()
            .filter(|l| l.contains("进入 MITM 解密")
                && (l.contains(&port_token) || l.contains(&bracket_token)))
            .count(),
        0,
        "IP 字面量不得进入 MITM 解密；日志: {logs:?}"
    );
    for event in ["alpn_preflight_start", "alpn_preflight_ok", "alpn_cache_hit", "alpn_cache_update"] {
        assert_eq!(
            count_event(&logs, event, &[&format!("host={port_token}")])
                + count_event(&logs, event, &[&format!("host={bracket_token}")]),
            0,
            "{event} 不应为 IP 字面量产生；日志: {logs:?}"
        );
    }
    assert_eq!(
        count_event(&logs, "raw_head_captured", &["host=::1", &format!("port={}", origin.port)])
            + count_event(&logs, "raw_head_captured", &["host=[::1]", &format!("port={}", origin.port)]),
        0,
        "IP 字面量走隧道，不应有 raw_head_captured；日志: {logs:?}"
    );

    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn trailing_dot_host_preserved_at_origin_and_cache_key_normalized() {
    let _guard = test_lock();
    // 尾点用例是 MITM 路径：客户端在隧道内与代理握手，必须信任代理自己的 MITM CA。
    let origin = spawn_tls_origin("127.0.0.1").await;
    let proxy = start_proxy().await;
    let dot_authority = format!("localhost.:{}", origin.port);
    let plain_authority = format!("localhost:{}", origin.port);

    // 第 1 次：CONNECT 目标与 Host 都带尾点（浏览器对 `https://host./` 的原样请求形态）。
    let tcp = connect_tunnel(proxy.proxy.port(), &dot_authority).await;
    let mut tls =
        tls_handshake_to(tcp, &[proxy.ca_der.clone()], "localhost.", &[b"http/1.1"]).await;
    let req1 = format!(
        "GET /trailing-dot-origin-host HTTP/1.1\r\nHost: {dot_authority}\r\nUser-Agent: edge-host-product-test\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req1.as_bytes()).await.expect("写尾点请求失败");
    let resp1 = read_h1_response(&mut tls).await;
    assert!(resp1.starts_with("HTTP/1.1 200"), "尾点域名首次连接应 200，实际: {resp1}");
    tls.shutdown().await.ok();
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 第 2 次：无尾点同主机同端口 → 应命中同一缓存键（不再预检），Host 仍为原值。
    let tcp = connect_tunnel(proxy.proxy.port(), &plain_authority).await;
    let mut tls = tls_handshake_to(tcp, &[proxy.ca_der.clone()], "localhost", &[b"http/1.1"]).await;
    let req2 = format!(
        "GET /no-dot-origin-host HTTP/1.1\r\nHost: {plain_authority}\r\nUser-Agent: edge-host-product-test\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req2.as_bytes()).await.expect("写无尾点请求失败");
    let resp2 = read_h1_response(&mut tls).await;
    assert!(resp2.starts_with("HTTP/1.1 200"), "无尾点第二次连接应 200，实际: {resp2}");
    tls.shutdown().await.ok();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 1) 源站实际收到的 Host：尾点原样保留到出站；无尾点请求不被污染。
    let heads = origin.heads.lock().expect("源站记录锁被毒化").clone();
    assert_eq!(heads.len(), 2, "源站应收到 2 个请求");
    assert_tagged_head(
        &heads[0],
        "GET /trailing-dot-origin-host HTTP/1.1",
        &dot_authority,
        "尾点域名请求",
    );
    assert_tagged_head(
        &heads[1],
        "GET /no-dot-origin-host HTTP/1.1",
        &plain_authority,
        "无尾点域名请求",
    );
    // 两个主机至少各连到源站一次（预检连接是否复用不计入断言）；关键看 Host 与缓存日志。
    assert!(
        origin.tls_accepts.load(Ordering::SeqCst) >= 2,
        "源站应至少被连 2 次（两台主机各 1 次以上）；实际 {}",
        origin.tls_accepts.load(Ordering::SeqCst)
    );

    // 2) 日志实测：预检只做 1 次且 host 记录保留尾点；第二次无尾点连接 alpn_cache_hit。
    let logs = recent_logs();
    let dot_host = format!("host={dot_authority}");
    let plain_host = format!("host={plain_authority}");
    assert_eq!(
        count_event(&logs, "alpn_preflight_start", &[&dot_host]),
        1,
        "尾点请求应触发 1 次预检且日志 host 带尾点；日志: {logs:?}"
    );
    assert_eq!(
        count_event(&logs, "alpn_preflight_start", &[&plain_host]),
        0,
        "无尾点请求复用同一缓存键，不应再预检；日志: {logs:?}"
    );
    assert_eq!(
        count_event(&logs, "alpn_preflight_ok", &[&dot_host, "selected=http/1.1"]),
        1,
        "预检成功日志应记录带尾点 host=localhost.:port 与 selected=http/1.1；日志: {logs:?}"
    );
    assert_eq!(
        count_event(&logs, "alpn_cache_hit", &[&plain_host]),
        1,
        "第二次无尾点连接应命中由 localhost. 写入的缓存键；日志: {logs:?}"
    );
    assert_eq!(
        count_event(
            &logs,
            "raw_head_captured",
            &["host=localhost.", &format!("port={}", origin.port)]
        ),
        1,
        "带尾点入站请求应记 raw_head_captured host=localhost. 原值；日志: {logs:?}"
    );
    assert_eq!(
        count_event(
            &logs,
            "raw_head_captured",
            &["host=localhost", &format!("port={}", origin.port)]
        ),
        1,
        "无尾点入站请求应记 raw_head_captured host=localhost；日志: {logs:?}"
    );

    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn ipv6_literal_plain_http_forwards_preserves_host() {
    let _guard = test_lock();
    if TcpListener::bind(("::1", 0)).await.is_err() {
        eprintln!("SKIP ipv6_literal_plain_http_forwards_preserves_host：本机 [::1] 不可绑定");
        return;
    }
    let origin = spawn_plain_origin("::1").await;
    let proxy = start_proxy().await;
    let authority = format!("[::1]:{}", origin.port);
    let url = format!("http://{authority}/ipv6-plain");
    let request = format!(
        "GET {url} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: edge-host-product-test\r\nConnection: close\r\n\r\n"
    );

    let mut tcp = TcpStream::connect(("127.0.0.1", proxy.proxy.port()))
        .await
        .expect("连接代理失败");
    tcp.write_all(request.as_bytes()).await.expect("写明文代理请求失败");
    let resp = read_until_eof(&mut tcp).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "明文 IPv6 代理请求应 200，实际: {resp}");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let heads = origin.heads.lock().expect("明文源站记录锁被毒化").clone();
    assert_eq!(heads.len(), 1, "源站应收到 1 个明文请求");
    assert_tagged_head(
        &heads[0],
        "GET /ipv6-plain HTTP/1.1",
        &authority,
        "明文 IPv6 转发",
    );

    proxy.proxy.shutdown().await;
}
