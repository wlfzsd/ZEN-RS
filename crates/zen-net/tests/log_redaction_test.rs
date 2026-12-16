//! S4 residual：日志脱敏（`req_timing` 的 url 去 query；`raw_head_captured` 的 target 保持去 query）。
//!
//! 依据：`测试临时/11183_probe/sa_fidelity/residual/unit/report.md` §4/§5.3；用户令 m00402。
//! 断言口径：日志不含 query token，但仍含 host 与 path；请求转发到源站时 query 完整保留（脱敏不破坏转发）。
//! 全部本地回环（127.0.0.1 / localhost），不触达真实站点，不改系统设置。

use std::io::Write as _;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

/// 用例专用敏感 query 值（与任务书一致；只出现在本地回环请求与源站收到的原始请求里）。
const TOKEN: &str = "SECRET123";

// ---------------------------------------------------------------------------
// 测试基础设施：CA / 记录型 h1 源站 / 明文源站 / 代理
// ---------------------------------------------------------------------------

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

/// 测试源站叶证书 SAN：只用 `localhost`（离线、不触达真实域名）。
fn local_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CA: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    CA.get_or_init(|| {
        let ca_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("生成 CA 私钥失败");
        let mut ca_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA 参数失败");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "zen-net 日志脱敏测试 CA");
        let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).expect("自签测试 CA 失败");
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("生成叶证书私钥失败");
        let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("叶证书参数失败");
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

/// 记录收到的每个请求头原文（request line + headers）的 h1 TLS 源站；回 200 `ok`，支持 keep-alive。
struct RecordingTlsOrigin {
    port: u16,
    /// 每个请求的原始头文本（`\r\n\r\n` 结尾）。
    requests: Arc<Mutex<Vec<String>>>,
    _task: tokio::task::JoinHandle<()>,
}

async fn spawn_recording_tls_origin() -> RecordingTlsOrigin {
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
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_task = requests.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let requests = requests_task.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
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
                    let text = String::from_utf8_lossy(&head).into_owned();
                    requests.lock().unwrap().push(text.clone());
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
            });
        }
    });
    RecordingTlsOrigin {
        port,
        requests,
        _task: task,
    }
}

/// 记录请求头原文的明文 h1 源站（每个连接处理一个请求后回 `Connection: close`）。
struct RecordingPlainOrigin {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
    _task: tokio::task::JoinHandle<()>,
}

async fn spawn_recording_plain_origin() -> RecordingPlainOrigin {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定明文源站失败");
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_task = requests.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            let requests = requests_task.clone();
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
                let text = String::from_utf8_lossy(&buf).into_owned();
                requests.lock().unwrap().push(text);
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = tcp.write_all(resp.as_bytes()).await;
                let _ = tcp.flush().await;
            });
        }
    });
    RecordingPlainOrigin {
        port,
        requests,
        _task: task,
    }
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
    ca_der: Vec<u8>,
    _ca_dir: tempfile::TempDir,
}

/// 起一个 ALPN 预检关闭的代理（生产默认由 app.rs 开启；本用例只验日志脱敏，不依赖预检）。
async fn start_proxy() -> TestProxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 CA 失败");
    let ca_der = ca.ca_der();
    let proxy = ProxyHandle::start(ProxyOptions {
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
    TestProxy {
        proxy,
        ca_der,
        _ca_dir: ca_dir,
    }
}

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
    assert!(text.starts_with("HTTP/1.1 200"), "CONNECT 未返回 200: {text}");
    tcp
}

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

fn recent_logs() -> Vec<String> {
    zen_core::log::recent(8000)
}

// ---------------------------------------------------------------------------
// 1) MITM h1：origin-form、absolute-form、OPTIONS * 三种目标
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mitm_logs_redact_query_while_origin_still_receives_full_query() {
    let _ = local_ca();
    let origin = spawn_recording_tls_origin().await;
    let proxy = start_proxy().await;
    let port = origin.port;

    let tcp = connect_tunnel_to(proxy.proxy.port(), "localhost", port).await;
    let mut tls = tls_handshake_to(tcp, proxy.ca_der.clone(), "localhost", &[b"http/1.1"]).await;

    // ① 常规 origin-form 带 query
    let req1 = format!(
        "GET /p?token={TOKEN}&x=1 HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: log-redaction-test\r\nConnection: keep-alive\r\n\r\n"
    );
    tls.write_all(req1.as_bytes()).await.expect("写请求 1 失败");
    let resp1 = read_h1_response(&mut tls).await;
    assert!(resp1.starts_with("HTTP/1.1 200"), "请求 1 应 200：{resp1}");

    // ② OPTIONS *（asterisk-form，无 query）——放在 absolute-form 之前：按 raw_head 规格
    // §3.2，absolute-form 头入队后会使该连接后续请求停止捕获；若放最后，本连接的
    // OPTIONS * 将拿不到 raw_head_captured（仍是合法的转发行为，只是日志无捕获记录）。
    let req2 = format!(
        "OPTIONS * HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: log-redaction-test\r\nConnection: keep-alive\r\n\r\n"
    );
    tls.write_all(req2.as_bytes()).await.expect("写请求 2 失败");
    let resp2 = read_h1_response(&mut tls).await;
    assert!(resp2.starts_with("HTTP/1.1 200"), "请求 2 应 200：{resp2}");

    // ③ absolute-form 带 query（HTTP 代理形式；与 S4 日志 h1_url_target 同形态）
    let req3 = format!(
        "GET https://localhost:{port}/abs?token={TOKEN} HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: log-redaction-test\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req3.as_bytes()).await.expect("写请求 3 失败");
    let resp3 = read_h1_response(&mut tls).await;
    assert!(resp3.starts_with("HTTP/1.1 200"), "请求 3 应 200：{resp3}");
    tls.shutdown().await.ok();

    // 等待日志落地（日志环同步写入；留窗口给异步任务收尾）
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 源站确实收到完整 query（脱敏只作用于日志，不改转发）
    let origin_requests = origin.requests.lock().unwrap().clone();
    assert_eq!(origin_requests.len(), 3, "源站应收到 3 个请求：{origin_requests:?}");
    assert!(
        origin_requests[0].contains(&format!("/p?token={TOKEN}&x=1")),
        "请求 1 到源站时 query 必须完整：{}",
        origin_requests[0]
    );
    assert!(
        origin_requests[1].starts_with("OPTIONS * "),
        "请求 2 到源站应为 OPTIONS *：{}",
        origin_requests[1]
    );
    assert!(
        origin_requests[2].contains(&format!("/abs?token={TOKEN}")),
        "请求 3（absolute-form）到源站时 query 必须完整：{}",
        origin_requests[2]
    );

    let logs = recent_logs();

    // ① raw_head_captured：target 去 query（仅 path / 绝对 URI 去 query / `*`），仍含 method 与 host/port
    let raw_head_lines: Vec<&String> = logs
        .iter()
        .filter(|l| {
            l.contains("event=raw_head_captured")
                && (l.contains(&format!("port={port} ")) || l.contains(&format!("port={port}\n")))
        })
        .collect();
    assert_eq!(raw_head_lines.len(), 3, "应有 3 条 raw_head_captured；实际: {raw_head_lines:?}");
    assert!(
        raw_head_lines
            .iter()
            .any(|l| l.contains("method=GET") && l.contains("target=/p ")),
        "raw_head_captured 应含 target=/p：{raw_head_lines:?}"
    );
    assert!(
        raw_head_lines.iter().any(|l| l.contains("method=GET")
            && l.contains(&format!("target=https://localhost:{port}/abs "))),
        "raw_head_captured 绝对 URI 应去 query 保留 scheme://host/path：{raw_head_lines:?}"
    );
    assert!(
        raw_head_lines
            .iter()
            .any(|l| l.contains("method=OPTIONS") && l.contains("target=* ")),
        "raw_head_captured 应保留 target=*：{raw_head_lines:?}"
    );
    for line in &raw_head_lines {
        assert!(!line.contains(TOKEN), "raw_head_captured 不得含 query token：{line}");
        assert!(!line.contains("token="), "raw_head_captured 不得含 token=：{line}");
        assert!(!line.contains('?'), "raw_head_captured 不得含 ?：{line}");
    }

    // ② req_timing：url 去 query（保留 scheme://host[:port]/path），仍含 host 记录
    let timing_lines: Vec<&String> = logs
        .iter()
        .filter(|l| {
            l.contains("req_timing proto=")
                && (l.contains(&format!("localhost:{port} ")) || l.contains(&format!("localhost:{port}\n")))
        })
        .collect();
    // 既有行为：每个请求 2 行 req_timing——响应头到达 1 行（t_ttfb_ms=-）＋
    // `with_ttfb_probe` 首帧 1 行（t_ttfb_ms 有值）；3 个请求共 6 行。
    assert_eq!(
        timing_lines.len(),
        6,
        "3 个请求应共 6 条 req_timing（每请求 2 行）；实际: {timing_lines:?}"
    );
    // url 是日志行最后一个字段（无尾随空格），故用 ends_with 精确锚定 path。
    assert!(
        timing_lines
            .iter()
            .any(|l| l.ends_with(&format!("url=https://localhost:{port}/p"))),
        "req_timing 应含 url=https://localhost:{port}/p：{timing_lines:?}"
    );
    assert!(
        timing_lines
            .iter()
            .any(|l| l.ends_with(&format!("url=https://localhost:{port}/abs"))),
        "req_timing 应含 url=https://localhost:{port}/abs：{timing_lines:?}"
    );
    assert!(
        timing_lines
            .iter()
            .any(|l| l.ends_with(&format!("url=https://localhost:{port}/"))),
        "OPTIONS * 的 req_timing 应含 url=https://localhost:{port}/：{timing_lines:?}"
    );
    for line in &timing_lines {
        assert!(!line.contains(TOKEN), "req_timing 不得含 query token：{line}");
        assert!(!line.contains("token="), "req_timing 不得含 token=：{line}");
        assert!(!line.contains('?'), "req_timing 不得含 ?：{line}");
        assert!(
            line.contains(&format!("localhost:{port}")),
            "req_timing 仍须含 host/localhost:port：{line}"
        );
    }

    // 全局兜底：整个日志环（含其它调试/警告行）不得出现 token 明文
    for line in &logs {
        assert!(!line.contains(TOKEN), "日志全量不得出现 token 明文：{line}");
    }
    proxy.proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// 2) 明文转发：req_timing 的 url 去 query；源站仍收到完整 query
// ---------------------------------------------------------------------------

#[tokio::test]
async fn plain_forward_logs_redact_query_while_origin_still_receives_full_query() {
    let origin = spawn_recording_plain_origin().await;
    let proxy = start_proxy().await;
    let port = origin.port;

    let mut tcp = TcpStream::connect(("127.0.0.1", proxy.proxy.port()))
        .await
        .expect("连接代理失败");
    let req = format!(
        "GET http://localhost:{port}/plain?token={TOKEN}&x=1 HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: log-redaction-test\r\nConnection: close\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await.expect("写明文请求失败");
    let resp = read_h1_response(&mut tcp).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "明文转发应 200：{resp}");
    tcp.shutdown().await.ok();

    tokio::time::sleep(Duration::from_millis(150)).await;

    // 源站收到完整 query
    let origin_requests = origin.requests.lock().unwrap().clone();
    assert_eq!(origin_requests.len(), 1, "源站应收到 1 个请求：{origin_requests:?}");
    assert!(
        origin_requests[0].contains(&format!("/plain?token={TOKEN}&x=1")),
        "明文转发到源站 query 必须完整：{}",
        origin_requests[0]
    );

    let logs = recent_logs();
    let timing_lines: Vec<&String> = logs
        .iter()
        .filter(|l| {
            l.contains("req_timing proto=")
                && (l.contains(&format!("localhost:{port} ")) || l.contains(&format!("localhost:{port}\n")))
        })
        .collect();
    // 既有行为：每个请求 2 行 req_timing（响应头 1 行＋TTFB 首帧探针 1 行）。
    assert_eq!(
        timing_lines.len(),
        2,
        "1 个请求应共 2 条 req_timing；实际: {timing_lines:?}"
    );
    let line = timing_lines[0];
    assert!(
        line.ends_with(&format!("url=http://localhost:{port}/plain")),
        "req_timing 应含 url=http://localhost:{port}/plain：{line}"
    );
    assert!(!line.contains(TOKEN), "req_timing 不得含 query token：{line}");
    assert!(!line.contains("token="), "req_timing 不得含 token=：{line}");
    assert!(!line.contains('?'), "req_timing 不得含 ?：{line}");

    for l in &logs {
        assert!(!l.contains(TOKEN), "日志全量不得出现 token 明文：{l}");
    }
    proxy.proxy.shutdown().await;
}
