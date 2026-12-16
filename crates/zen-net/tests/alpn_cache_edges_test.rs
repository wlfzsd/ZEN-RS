//! S4 residual：ALPN 缓存 / 预检边界（TTL 过期、MAX 淘汰、键归一化、IPv6、预检超时挂起、env 配置解析与自报）。
//!
//! 依据：`测试临时/11183_probe/sa_fidelity/residual/unit/report.md` §5.3 阶段 2 计划；用户令 m02490
//! 动态化收尾（lead GO 裁决：上限主名 `ZEN_ALPN_CACHE_MAX_ENTRIES`＋兼容别名 `ZEN_ALPN_CACHE_MAX`；
//! `TTL=0` 与 `上限=0` 均合法＝不缓存；负/非数字/空/溢出回退默认并 WARN 带原值；规则30 禁 clamp）。
//! 全部本地回环（127.0.0.1 / [::1] / localhost），不触达真实站点，不改系统设置。
//! 环境变量敏感用例全部经 `ENV_LOCK` 串行并在 Drop 还原，避免污染同进程其它测试。

use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::mitm::{
    alpn_cache_report_line, alpn_preflight_report_line, resolve_alpn_cache_limits_from_env,
    resolve_alpn_preflight_from_env,
};
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

const ENV_TTL: &str = "ZEN_ALPN_CACHE_TTL_MS";
const ENV_MAX: &str = "ZEN_ALPN_CACHE_MAX_ENTRIES";
const ENV_MAX_ALIAS: &str = "ZEN_ALPN_CACHE_MAX";
const ENV_PREFLIGHT: &str = "ZEN_ALPN_PREFLIGHT";
const ENV_TIMEOUT: &str = "ZEN_ALPN_PREFLIGHT_TIMEOUT_MS";

/// 进程内 env 串行锁：本文件所有用例都持锁，保证 TTL/MAX 互不串扰。
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 环境变量守卫：Drop 时逐值还原（含「原来不存在」→ 删除）。
struct EnvVar {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl EnvVar {
    fn set(key: &'static str, value: &str) -> Self {
        let prev = std::env::var_os(key);
        std::env::set_var(key, value);
        Self { key, prev }
    }

    fn unset(key: &'static str) -> Self {
        let prev = std::env::var_os(key);
        std::env::remove_var(key);
        Self { key, prev }
    }
}

impl Drop for EnvVar {
    fn drop(&mut self) {
        match self.prev.take() {
            Some(prev) => std::env::set_var(self.key, prev),
            None => std::env::remove_var(self.key),
        }
    }
}

// ---------------------------------------------------------------------------
// 测试用 CA / 源站 / 代理基础设施（对齐 mitm_alpn_test.rs 的既有写法）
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

/// 测试源站叶证书 SAN：`localhost`（含尾点写法）与 IPv6 回环 `::1`；只用于本地回环。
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
            .push(rcgen::DnType::CommonName, "zen-net ALPN 缓存边界测试 CA");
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
        let mut file = tempfile::NamedTempFile::new().expect("创建临时 CA 文件失败");
        file.write_all(&pem).expect("写临时 CA 文件失败");
        file.flush().expect("刷临时 CA 文件失败");
        let (_kept, path) = file.keep().expect("保留临时 CA 文件失败");
        std::env::set_var("SSL_CERT_FILE", path);
        (pem, leaf.der().to_vec(), leaf_key.serialize_der())
    })
}

struct OriginStats {
    /// TLS 握手成功次数（预检握手也计入）。
    tls_accepts: AtomicUsize,
    /// 收到的 HTTP 请求数。
    requests: AtomicUsize,
}

impl Default for OriginStats {
    fn default() -> Self {
        Self {
            tls_accepts: AtomicUsize::new(0),
            requests: AtomicUsize::new(0),
        }
    }
}

struct Origin {
    port: u16,
    stats: Arc<OriginStats>,
    _task: tokio::task::JoinHandle<()>,
}

/// 起一个只接受 `http/1.1` 的本地 TLS 源站；`bind_host` 支持 `127.0.0.1` 与 `::1`。
async fn spawn_h1_origin(bind_host: &str) -> Origin {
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
    let ip: std::net::IpAddr = bind_host.parse().expect("非法源站绑定地址");
    let listener = TcpListener::bind(std::net::SocketAddr::new(ip, 0))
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
                serve_h1_origin(tls, stats.clone()).await;
            });
        }
    });
    Origin {
        port,
        stats,
        _task: task,
    }
}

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

async fn start_proxy_with(alpn_preflight: Option<Duration>) -> TestProxy {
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

/// 走代理发一个 h1 GET；返回整段响应文本（头 + 体）。
async fn h1_get(proxy: &TestProxy, host: &str, port: u16, sni: &str, path: &str) -> String {
    let tcp = connect_tunnel_to(proxy.proxy.port(), host, port).await;
    let mut tls = tls_handshake_to(tcp, proxy.ca_der.clone(), sni, &[b"http/1.1"]).await;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: alpn-cache-edges-test\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await.expect("写请求失败");
    let resp = read_h1_response(&mut tls).await;
    tls.shutdown().await.ok();
    resp
}

fn assert_200(resp: &str, ctx: &str) {
    assert!(resp.starts_with("HTTP/1.1 200"), "{ctx} 应 200，实际: {resp}");
}

/// 事件日志条数：`event=` 命中且行内 `host=...:{port}` token 命中。
fn count_for_port(lines: &[String], event: &str, port: u16) -> usize {
    let suffix = format!(":{port}");
    lines
        .iter()
        .filter(|l| {
            l.contains(event)
                && l.split_whitespace().any(|tok| {
                    tok.strip_prefix("host=")
                        .map(|h| h.ends_with(&suffix))
                        .unwrap_or(false)
                })
        })
        .count()
}

/// 事件日志条数：`event=` 命中、且行内同时含 `needle` 与 `host=...:{port}` token。
fn count_for_port_with(lines: &[String], event: &str, needle: &str, port: u16) -> usize {
    let suffix = format!(":{port}");
    lines
        .iter()
        .filter(|l| {
            l.contains(event)
                && l.contains(needle)
                && l.split_whitespace().any(|tok| {
                    tok.strip_prefix("host=")
                        .map(|h| h.ends_with(&suffix))
                        .unwrap_or(false)
                })
        })
        .count()
}

fn recent_logs() -> Vec<String> {
    zen_core::log::recent(8000)
}

// ---------------------------------------------------------------------------
// 1) env 解析：预检超时 / 缓存 TTL+MAX（含 0、负数、非法、配置小于默认严格跟随）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn env_alpn_preflight_parse_and_report() {
    let _lock = env_lock();
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::unset(ENV_TIMEOUT);

    // 缺席 → 默认 500ms（default）
    let r = resolve_alpn_preflight_from_env();
    assert_eq!(r.timeout, Some(Duration::from_millis(500)), "缺席应默认 500ms");
    assert_eq!(r.source, "default");
    assert!(r.rejected_raw.is_none());
    let report = alpn_preflight_report_line(&r);
    assert!(report.contains("生效值=开启"), "report={report}");
    assert!(report.contains("超时=500ms"), "report={report}");
    assert!(report.contains("来源=default"), "report={report}");
    println!("STARTUP_REPORT_PREFLIGHT_DEFAULT={report}");

    // 配置值小于默认：50ms 必须严格跟随（不夹紧到 500ms）
    {
        let _v = EnvVar::set(ENV_TIMEOUT, "50");
        let r = resolve_alpn_preflight_from_env();
        assert_eq!(
            r.timeout,
            Some(Duration::from_millis(50)),
            "配置 50ms 必须严格跟随，不得被夹紧到默认 500ms"
        );
        assert!(r.source.contains(ENV_TIMEOUT), "source={}", r.source);
        assert!(r.rejected_raw.is_none());
        let report = alpn_preflight_report_line(&r);
        assert!(report.contains("超时=50ms"), "report={report}");
        println!("STARTUP_REPORT_PREFLIGHT_CONFIG50={report}");
    }

    // 非法值 → 回退默认 500ms + WARN
    {
        let _v = EnvVar::set(ENV_TIMEOUT, "abc");
        let r = resolve_alpn_preflight_from_env();
        assert_eq!(r.timeout, Some(Duration::from_millis(500)));
        assert_eq!(r.source, "default");
        assert_eq!(r.rejected_raw.as_deref(), Some("abc"));
        let logs = recent_logs();
        assert!(
            logs.iter().any(|l| l.contains("ZEN_ALPN_PREFLIGHT_TIMEOUT_MS=abc 非法")
                && l.contains("回退默认 500ms")),
            "缺非法超时 WARN；最近日志: {:?}",
            logs.iter().rev().take(5).collect::<Vec<_>>()
        );
        let report = alpn_preflight_report_line(&r);
        assert!(
            report.contains("被回退配置 ZEN_ALPN_PREFLIGHT_TIMEOUT_MS=abc→默认 500ms"),
            "report={report}"
        );
        println!("STARTUP_REPORT_PREFLIGHT_INVALID={report}");
    }

    // 负数 → 回退默认 + WARN
    {
        let _v = EnvVar::set(ENV_TIMEOUT, "-5");
        let r = resolve_alpn_preflight_from_env();
        assert_eq!(r.timeout, Some(Duration::from_millis(500)));
        assert_eq!(r.rejected_raw.as_deref(), Some("-5"));
        let logs = recent_logs();
        assert!(
            logs.iter().any(|l| l.contains("ZEN_ALPN_PREFLIGHT_TIMEOUT_MS=-5 非法")
                && l.contains("回退默认 500ms")),
            "缺负数超时 WARN"
        );
    }

    // 0 → 关闭预检
    {
        let _v = EnvVar::set(ENV_TIMEOUT, "0");
        let r = resolve_alpn_preflight_from_env();
        assert_eq!(r.timeout, None, "TIMEOUT_MS=0 应关闭预检");
        assert!(r.source.contains("TIMEOUT_MS=0"), "source={}", r.source);
        assert!(r.rejected_raw.is_none());
    }

    // off → 关闭预检
    {
        let _v = EnvVar::set(ENV_PREFLIGHT, "off");
        let r = resolve_alpn_preflight_from_env();
        assert_eq!(r.timeout, None, "PREFLIGHT=off 应关闭预检");
        assert!(r.source.contains("ZEN_ALPN_PREFLIGHT=off"), "source={}", r.source);
        let report = alpn_preflight_report_line(&r);
        assert!(report.contains("生效值=关闭"), "report={report}");
        assert!(report.contains("超时=-ms"), "report={report}");
        println!("STARTUP_REPORT_PREFLIGHT_OFF={report}");
    }
}

#[tokio::test]
async fn env_alpn_cache_limits_parse_and_report() {
    let _lock = env_lock();
    let _ttl = EnvVar::unset(ENV_TTL);
    let _max = EnvVar::unset(ENV_MAX);
    let _max_alias = EnvVar::unset(ENV_MAX_ALIAS);

    // 缺席 → 默认 300000ms / 4096 条（来源=default）
    let l = resolve_alpn_cache_limits_from_env();
    assert_eq!(l.ttl, Duration::from_millis(300_000));
    assert_eq!(l.max_entries, 4096);
    assert_eq!(l.ttl_source, "default");
    assert_eq!(l.max_source, "default");
    assert!(l.ttl_rejected_raw.is_none() && l.max_rejected_raw.is_none());
    let report = alpn_cache_report_line(&l);
    assert!(report.contains("TTL=300000ms"), "report={report}");
    assert!(report.contains("上限=4096 条"), "report={report}");
    assert!(report.contains("夹紧=none"), "report={report}");
    assert!(report.contains("来源=default"), "report={report}");
    println!("STARTUP_REPORT_CACHE_DEFAULT={report}");

    // 合法小值严格跟随（250ms < 300000ms；1 < 4096）
    {
        let _t = EnvVar::set(ENV_TTL, "250");
        let _m = EnvVar::set(ENV_MAX, "1");
        let l = resolve_alpn_cache_limits_from_env();
        assert_eq!(
            l.ttl,
            Duration::from_millis(250),
            "TTL=250 必须严格跟随，不得被夹紧到默认 300000"
        );
        assert_eq!(l.max_entries, 1, "MAX=1 必须严格跟随，不得被夹紧到 4096");
        assert_eq!(l.ttl_source, "config(env ZEN_ALPN_CACHE_TTL_MS)");
        assert_eq!(l.max_source, "config(env ZEN_ALPN_CACHE_MAX_ENTRIES)");
        let report = alpn_cache_report_line(&l);
        assert!(report.contains("TTL=250ms"), "report={report}");
        assert!(report.contains("上限=1 条"), "report={report}");
        assert!(report.contains("config(env ZEN_ALPN_CACHE_TTL_MS)"), "report={report}");
        assert!(
            report.contains("config(env ZEN_ALPN_CACHE_MAX_ENTRIES)"),
            "report={report}"
        );
        println!("STARTUP_REPORT_CACHE_CONFIG250_1={report}");
    }

    // TTL=0 → 合法，立即过期（不缓存）
    {
        let _t = EnvVar::set(ENV_TTL, "0");
        let l = resolve_alpn_cache_limits_from_env();
        assert!(l.ttl.is_zero(), "TTL=0 应为 Duration::ZERO");
        assert!(l.ttl_source.contains("ZEN_ALPN_CACHE_TTL_MS=0"), "source={}", l.ttl_source);
        assert!(l.ttl_rejected_raw.is_none(), "0 是合法值，不得进回退");
        let report = alpn_cache_report_line(&l);
        assert!(report.contains("TTL=0ms"), "report={report}");
        println!("STARTUP_REPORT_CACHE_TTL0={report}");
    }

    // 上限=0 → 合法，不缓存（GO 裁决：上限 0 与 TTL 0 同义「不缓存」，不得当非法回退）
    {
        let _m = EnvVar::set(ENV_MAX, "0");
        let l = resolve_alpn_cache_limits_from_env();
        assert_eq!(l.max_entries, 0, "上限=0 应合法生效为 0 条（不缓存）");
        assert!(
            l.max_source.contains("ZEN_ALPN_CACHE_MAX_ENTRIES=0"),
            "source={}",
            l.max_source
        );
        assert!(l.max_rejected_raw.is_none(), "0 是合法值，不得进回退");
        let report = alpn_cache_report_line(&l);
        assert!(report.contains("上限=0 条"), "report={report}");
        println!("STARTUP_REPORT_CACHE_MAX0={report}");
    }

    // TTL 非法/负数/小数 → 回退默认 300000 + WARN（带原值）
    for raw in ["abc", "-1", "1.5"] {
        let _t = EnvVar::set(ENV_TTL, raw);
        let l = resolve_alpn_cache_limits_from_env();
        assert_eq!(l.ttl, Duration::from_millis(300_000), "raw={raw} 应回退默认");
        assert_eq!(l.ttl_source, "default");
        assert_eq!(l.ttl_rejected_raw.as_deref(), Some(raw));
        let logs = recent_logs();
        let want = format!("ZEN_ALPN_CACHE_TTL_MS={raw} 非法");
        assert!(
            logs.iter().any(|l| l.contains(&want) && l.contains("回退默认 300000ms")),
            "缺 TTL 非法 WARN raw={raw}；最近日志: {:?}",
            logs.iter().rev().take(5).collect::<Vec<_>>()
        );
        let report = alpn_cache_report_line(&l);
        assert!(
            report.contains(&format!("被回退配置 ZEN_ALPN_CACHE_TTL_MS={raw}→默认 300000ms")),
            "report={report}"
        );
        println!("STARTUP_REPORT_CACHE_TTL_INVALID({raw})={report}");
    }

    // 上限负数/非数字/小数 → 回退默认 4096 + WARN（带原值与主名）
    for raw in ["-2", "abc", "1.5"] {
        let _m = EnvVar::set(ENV_MAX, raw);
        let l = resolve_alpn_cache_limits_from_env();
        assert_eq!(l.max_entries, 4096, "上限={raw} 应回退默认 4096");
        assert_eq!(l.max_source, "default");
        assert_eq!(l.max_rejected_raw.as_deref(), Some(raw));
        let logs = recent_logs();
        let want = format!("ZEN_ALPN_CACHE_MAX_ENTRIES={raw} 非法");
        assert!(
            logs.iter().any(|l| l.contains(&want) && l.contains("回退默认 4096 条")),
            "缺上限非法 WARN raw={raw}；最近日志: {:?}",
            logs.iter().rev().take(5).collect::<Vec<_>>()
        );
        let report = alpn_cache_report_line(&l);
        assert!(
            report.contains(&format!("被回退配置 ZEN_ALPN_CACHE_MAX_ENTRIES={raw}→默认 4096 条")),
            "report={report}"
        );
        println!("STARTUP_REPORT_CACHE_MAX_INVALID({raw})={report}");
    }

    // 兼容别名 ZEN_ALPN_CACHE_MAX：单设生效；非法回退并 WARN 带别名原值
    {
        let _a = EnvVar::set(ENV_MAX_ALIAS, "2");
        let l = resolve_alpn_cache_limits_from_env();
        assert_eq!(l.max_entries, 2, "别名单设 2 必须严格跟随");
        assert_eq!(l.max_source, "config(env ZEN_ALPN_CACHE_MAX)");
        let report = alpn_cache_report_line(&l);
        assert!(report.contains("上限=2 条"), "report={report}");
        assert!(report.contains("config(env ZEN_ALPN_CACHE_MAX)"), "report={report}");
    }
    {
        let _a = EnvVar::set(ENV_MAX_ALIAS, "-2");
        let l = resolve_alpn_cache_limits_from_env();
        assert_eq!(l.max_entries, 4096, "别名非法应回退默认 4096");
        assert_eq!(l.max_rejected_raw.as_deref(), Some("-2"));
        let logs = recent_logs();
        assert!(
            logs.iter().any(|l| l.contains("ZEN_ALPN_CACHE_MAX=-2 非法")
                && l.contains("回退默认 4096 条")),
            "缺别名非法 WARN；最近日志: {:?}",
            logs.iter().rev().take(5).collect::<Vec<_>>()
        );
        let report = alpn_cache_report_line(&l);
        assert!(
            report.contains("被回退配置 ZEN_ALPN_CACHE_MAX=-2→默认 4096 条"),
            "report={report}"
        );
        println!("STARTUP_REPORT_CACHE_ALIAS_INVALID={report}");
    }

    // 主名与别名同时设置 → WARN 且以主名为准
    {
        let _p = EnvVar::set(ENV_MAX, "3");
        let _a = EnvVar::set(ENV_MAX_ALIAS, "2");
        let l = resolve_alpn_cache_limits_from_env();
        assert_eq!(l.max_entries, 3, "主名与别名同设应以主名为准");
        assert_eq!(l.max_source, "config(env ZEN_ALPN_CACHE_MAX_ENTRIES)");
        println!("STARTUP_REPORT_CACHE_BOTH_SET={}", alpn_cache_report_line(&l));
        let logs = recent_logs();
        assert!(
            logs.iter().any(|l| l.contains("ZEN_ALPN_CACHE_MAX_ENTRIES=3")
                && l.contains("ZEN_ALPN_CACHE_MAX=2")
                && l.contains("以主名 ZEN_ALPN_CACHE_MAX_ENTRIES 为准")),
            "缺同设 WARN；最近日志: {:?}",
            logs.iter().rev().take(5).collect::<Vec<_>>()
        );
    }
}

// ---------------------------------------------------------------------------
// 2) TTL 过期 / 过期前命中 / TTL=0
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ttl_expiry_repreflights_after_expiry_and_hits_before() {
    let _ = local_ca();
    let _lock = env_lock();
    let _ttl = EnvVar::set(ENV_TTL, "250");
    let _max = EnvVar::unset(ENV_MAX);
    let _max_alias = EnvVar::unset(ENV_MAX_ALIAS);
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::unset(ENV_TIMEOUT);

    let origin = spawn_h1_origin("127.0.0.1").await;
    let proxy = start_proxy_with(Some(Duration::from_millis(500))).await;

    let r1 = h1_get(&proxy, "localhost", origin.port, "localhost", "/t1").await;
    assert_200(&r1, "第 1 次连接");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin.port),
        1,
        "第 1 次连接应预检 1 次"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_hit", origin.port),
        0,
        "第 1 次连接不应命中缓存"
    );

    // 过期前（TTL=250ms）第二次连接：命中缓存、不再预检
    let r2 = h1_get(&proxy, "localhost", origin.port, "localhost", "/t2").await;
    assert_200(&r2, "第 2 次连接（过期前）");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin.port),
        1,
        "TTL 未过期时第二次连接应命中缓存、不得再预检"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_hit", origin.port),
        1,
        "第二次连接应记录 alpn_cache_hit"
    );

    // 等过 TTL 后第三次连接：重新预检（miss → preflight_start 增加）
    tokio::time::sleep(Duration::from_millis(400)).await;
    let r3 = h1_get(&proxy, "localhost", origin.port, "localhost", "/t3").await;
    assert_200(&r3, "第 3 次连接（TTL 过期后）");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin.port),
        2,
        "TTL 过期后应重新预检（preflight_start 应从 1 增到 2）"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_hit", origin.port),
        1,
        "过期后应为 miss，不得新增 cache_hit"
    );
    assert_eq!(origin.stats.requests.load(Ordering::SeqCst), 3, "三个请求都应到源站");
    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn ttl_zero_disables_caching_and_repreflights_every_connect() {
    let _ = local_ca();
    let _lock = env_lock();
    let _ttl = EnvVar::set(ENV_TTL, "0");
    let _max = EnvVar::unset(ENV_MAX);
    let _max_alias = EnvVar::unset(ENV_MAX_ALIAS);
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::unset(ENV_TIMEOUT);

    let origin = spawn_h1_origin("127.0.0.1").await;
    let proxy = start_proxy_with(Some(Duration::from_millis(500))).await;

    let r1 = h1_get(&proxy, "localhost", origin.port, "localhost", "/z1").await;
    assert_200(&r1, "TTL=0 第 1 次连接");
    let r2 = h1_get(&proxy, "localhost", origin.port, "localhost", "/z2").await;
    assert_200(&r2, "TTL=0 第 2 次连接");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin.port),
        2,
        "TTL=0（立即过期=不缓存）时每次连接都应重新预检"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_hit", origin.port),
        0,
        "TTL=0 时不应命中缓存"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_miss", origin.port),
        2,
        "两次连接都应是 cache_miss"
    );
    assert_eq!(
        count_for_port_with(&logs, "alpn_cache_update", "source=preflight", origin.port),
        0,
        "TTL=0＝不缓存，预检路径不得记 alpn_cache_update（put 返回 false）"
    );
    // 注：本测试 upstream=None → direct=true，不会复用预检流，每个请求都重新镜像握手，
    // 因此 server.rs 既有的 `alpn_cache_update ... source=origin_handshake` 日志仍会出现
    // （server.rs 本轮仅允许改 log_req_timing/redact_url_for_log，未 gate 该行；实际 put 未写入，
    // 见 report.md residual 观察）。
    assert_eq!(origin.stats.requests.load(Ordering::SeqCst), 2);
    proxy.proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// 3) MAX=1：A→B 后 A 被淘汰，再次访问 A 需重新预检
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cache_max_one_evicts_oldest_and_repreflights() {
    let _ = local_ca();
    let _lock = env_lock();
    let _ttl = EnvVar::unset(ENV_TTL);
    let _max = EnvVar::set(ENV_MAX, "1");
    let _max_alias = EnvVar::unset(ENV_MAX_ALIAS);
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::unset(ENV_TIMEOUT);

    let origin_a = spawn_h1_origin("127.0.0.1").await;
    let origin_b = spawn_h1_origin("127.0.0.1").await;
    let proxy = start_proxy_with(Some(Duration::from_millis(500))).await;

    let ra1 = h1_get(&proxy, "localhost", origin_a.port, "localhost", "/a1").await;
    assert_200(&ra1, "A 首次连接");
    let rb1 = h1_get(&proxy, "localhost", origin_b.port, "localhost", "/b1").await;
    assert_200(&rb1, "B 首次连接");
    let ra2 = h1_get(&proxy, "localhost", origin_a.port, "localhost", "/a2").await;
    assert_200(&ra2, "A 再次连接（应被淘汰后重预检）");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin_a.port),
        2,
        "MAX=1 时 A 被 B 淘汰，再次访问 A 应重新预检（preflight_start=2）"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin_b.port),
        1,
        "B 只需预检 1 次"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_miss", origin_a.port),
        2,
        "A 两次都应为 cache_miss"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_hit", origin_a.port),
        0,
        "A 没有命中缓存的机会（MAX=1 被淘汰）"
    );
    assert_eq!(origin_a.stats.requests.load(Ordering::SeqCst), 2);
    assert_eq!(origin_b.stats.requests.load(Ordering::SeqCst), 1);
    proxy.proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// 3b) 上限=0（合法＝不缓存）与兼容别名 ENV_MAX_ALIAS 的端到端行为
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cache_max_zero_disables_caching_and_repreflights_every_connect() {
    let _ = local_ca();
    let _lock = env_lock();
    let _ttl = EnvVar::unset(ENV_TTL);
    let _max = EnvVar::set(ENV_MAX, "0");
    let _max_alias = EnvVar::unset(ENV_MAX_ALIAS);
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::unset(ENV_TIMEOUT);

    let origin = spawn_h1_origin("127.0.0.1").await;
    let proxy = start_proxy_with(Some(Duration::from_millis(500))).await;

    let r1 = h1_get(&proxy, "localhost", origin.port, "localhost", "/m0a").await;
    assert_200(&r1, "上限=0 第 1 次连接");
    let r2 = h1_get(&proxy, "localhost", origin.port, "localhost", "/m0b").await;
    assert_200(&r2, "上限=0 第 2 次连接");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin.port),
        2,
        "上限=0（不缓存）时每次连接都应重新预检"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_hit", origin.port),
        0,
        "上限=0 时不应命中缓存"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_miss", origin.port),
        2,
        "两次连接都应是 cache_miss"
    );
    assert_eq!(
        count_for_port_with(&logs, "alpn_cache_update", "source=preflight", origin.port),
        0,
        "上限=0＝不缓存，预检路径不得记 alpn_cache_update（put 返回 false）"
    );
    assert_eq!(origin.stats.requests.load(Ordering::SeqCst), 2);
    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn cache_max_alias_env_is_honored() {
    let _ = local_ca();
    let _lock = env_lock();
    let _ttl = EnvVar::unset(ENV_TTL);
    let _max = EnvVar::unset(ENV_MAX);
    let _max_alias = EnvVar::set(ENV_MAX_ALIAS, "1");
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::unset(ENV_TIMEOUT);

    let origin_a = spawn_h1_origin("127.0.0.1").await;
    let origin_b = spawn_h1_origin("127.0.0.1").await;
    let proxy = start_proxy_with(Some(Duration::from_millis(500))).await;

    let ra1 = h1_get(&proxy, "localhost", origin_a.port, "localhost", "/al-a1").await;
    assert_200(&ra1, "别名上限=1：A 首次连接");
    let rb1 = h1_get(&proxy, "localhost", origin_b.port, "localhost", "/al-b1").await;
    assert_200(&rb1, "别名上限=1：B 首次连接");
    let ra2 = h1_get(&proxy, "localhost", origin_a.port, "localhost", "/al-a2").await;
    assert_200(&ra2, "别名上限=1：A 再次连接");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin_a.port),
        2,
        "别名 ZEN_ALPN_CACHE_MAX=1 应生效：A 被 B 淘汰后需重预检（preflight_start=2）"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin_b.port),
        1,
        "B 只需预检 1 次"
    );
    assert_eq!(origin_a.stats.requests.load(Ordering::SeqCst), 2);
    assert_eq!(origin_b.stats.requests.load(Ordering::SeqCst), 1);
    proxy.proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// 4) 缓存键归一化：大写命中 / 端口隔离 / 尾点域名 / IPv6
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cache_key_uppercase_host_hits_normalized_key() {
    let _ = local_ca();
    let _lock = env_lock();
    let _ttl = EnvVar::unset(ENV_TTL);
    let _max = EnvVar::unset(ENV_MAX);
    let _max_alias = EnvVar::unset(ENV_MAX_ALIAS);
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::unset(ENV_TIMEOUT);

    let origin = spawn_h1_origin("127.0.0.1").await;
    let proxy = start_proxy_with(Some(Duration::from_millis(500))).await;

    let r1 = h1_get(&proxy, "LOCALHOST", origin.port, "LOCALHOST", "/upper").await;
    assert_200(&r1, "大写域名首次连接");
    let r2 = h1_get(&proxy, "localhost", origin.port, "localhost", "/lower").await;
    assert_200(&r2, "小写域名第二次连接");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin.port),
        1,
        "LOCALHOST 与 localhost 共用归一化缓存键，应只预检 1 次"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_hit", origin.port),
        1,
        "第二次小写连接应命中缓存"
    );
    assert_eq!(origin.stats.requests.load(Ordering::SeqCst), 2);
    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn cache_key_port_isolation() {
    let _ = local_ca();
    let _lock = env_lock();
    let _ttl = EnvVar::unset(ENV_TTL);
    let _max = EnvVar::unset(ENV_MAX);
    let _max_alias = EnvVar::unset(ENV_MAX_ALIAS);
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::unset(ENV_TIMEOUT);

    let origin_a = spawn_h1_origin("127.0.0.1").await;
    let origin_b = spawn_h1_origin("127.0.0.1").await;
    let proxy = start_proxy_with(Some(Duration::from_millis(500))).await;

    let ra1 = h1_get(&proxy, "localhost", origin_a.port, "localhost", "/pa1").await;
    assert_200(&ra1, "A 首次连接");
    let rb1 = h1_get(&proxy, "localhost", origin_b.port, "localhost", "/pb1").await;
    assert_200(&rb1, "B 首次连接");
    let ra2 = h1_get(&proxy, "localhost", origin_a.port, "localhost", "/pa2").await;
    assert_200(&ra2, "A 第二次连接");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin_a.port),
        1,
        "同域名异端口必须各自预检：A 只应 1 次"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin_b.port),
        1,
        "同域名异端口必须各自预检：B 应 1 次"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_hit", origin_a.port),
        1,
        "A 第二次连接应命中 A 的缓存项"
    );
    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn cache_key_trailing_dot_hits_normalized_key() {
    let _ = local_ca();
    let _lock = env_lock();
    let _ttl = EnvVar::unset(ENV_TTL);
    let _max = EnvVar::unset(ENV_MAX);
    let _max_alias = EnvVar::unset(ENV_MAX_ALIAS);
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::unset(ENV_TIMEOUT);

    let origin = spawn_h1_origin("127.0.0.1").await;
    let proxy = start_proxy_with(Some(Duration::from_millis(500))).await;

    // 尾点域名 `localhost.` 与 `localhost` 归一化为同一个缓存键
    let r1 = h1_get(&proxy, "localhost.", origin.port, "localhost.", "/dot1").await;
    assert_200(&r1, "尾点域名首次连接");
    let r2 = h1_get(&proxy, "localhost", origin.port, "localhost", "/dot2").await;
    assert_200(&r2, "无尾点域名第二次连接");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin.port),
        1,
        "localhost. 与 localhost 应共用缓存键，只预检 1 次"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_hit", origin.port),
        1,
        "第二次无尾点连接应命中缓存"
    );
    assert_eq!(origin.stats.requests.load(Ordering::SeqCst), 2);
    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn cache_key_ipv6_loopback_target_via_localhost() {
    let _ = local_ca();
    let _lock = env_lock();
    let _ttl = EnvVar::unset(ENV_TTL);
    let _max = EnvVar::unset(ENV_MAX);
    let _max_alias = EnvVar::unset(ENV_MAX_ALIAS);
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::unset(ENV_TIMEOUT);

    // 源站只绑 IPv6 回环 [::1]；`localhost` 解析 ::1 优先，能到源站即证明 IPv6 目标走通。
    // 注：CONNECT `[::1]:port` 属 IP 字面量，按 `mitm_decision` 设计走隧道不 MITM，不触发预检；
    // 故 IPv6 目标的 ALPN 预检/缓存用 `localhost`（解析 ::1）验证。
    let ipv6_ok = TcpListener::bind(("::1", 0)).await.is_ok();
    if !ipv6_ok {
        eprintln!("SKIP cache_key_ipv6_loopback_target_via_localhost：本机 [::1] 回环不可绑定");
        return;
    }
    let origin = spawn_h1_origin("::1").await;
    let proxy = start_proxy_with(Some(Duration::from_millis(500))).await;

    let r1 = h1_get(&proxy, "localhost", origin.port, "localhost", "/v6a").await;
    assert_200(&r1, "IPv6 回环目标首次连接");
    let r2 = h1_get(&proxy, "localhost", origin.port, "localhost", "/v6b").await;
    assert_200(&r2, "IPv6 回环目标第二次连接");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let logs = recent_logs();
    assert_eq!(
        count_for_port(&logs, "alpn_preflight_start", origin.port),
        1,
        "IPv6 目标首次连接预检 1 次"
    );
    assert_eq!(
        count_for_port(&logs, "alpn_cache_hit", origin.port),
        1,
        "IPv6 目标第二次连接应命中缓存"
    );
    assert_eq!(origin.stats.requests.load(Ordering::SeqCst), 2);
    proxy.proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// 5) 预检超时：挂起源站（TCP 接受但不回 TLS）→ 在配置超时附近回退固定 ALPN + 日志
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hanging_origin_falls_back_after_configured_timeout() {
    let _ = local_ca();
    let _lock = env_lock();
    let _ttl = EnvVar::unset(ENV_TTL);
    let _max = EnvVar::unset(ENV_MAX);
    let _max_alias = EnvVar::unset(ENV_MAX_ALIAS);
    let _pf = EnvVar::unset(ENV_PREFLIGHT);
    let _to = EnvVar::set(ENV_TIMEOUT, "50");

    // 与 app.rs 同口径解析（配置值 50ms < 默认 500ms，必须严格跟随、不夹紧）
    let resolved = resolve_alpn_preflight_from_env();
    assert_eq!(
        resolved.timeout,
        Some(Duration::from_millis(50)),
        "配置 50ms 必须严格跟随"
    );

    // 挂起源站：accept 后一直持有连接、不回任何 TLS 字节
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定挂起源站失败");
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

    let proxy = start_proxy_with(resolved.timeout).await;
    let started = Instant::now();
    let tcp = connect_tunnel_to(proxy.proxy.port(), "localhost", port).await;
    let tls = tls_handshake_to(tcp, proxy.ca_der.clone(), "localhost", &[b"h2", b"http/1.1"]).await;
    let elapsed = started.elapsed();

    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "预检超时应回退固定列表 [h2,http/1.1]（服务端偏好 h2）"
    );
    assert!(
        elapsed >= Duration::from_millis(30),
        "应等满配置的 50ms 预检超时，实测 {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(400),
        "配置 50ms 应严格跟随（若被夹紧到 500ms 则 elapsed 会 ≥500ms），实测 {elapsed:?}"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    let logs = recent_logs();
    assert!(
        logs.iter().any(|l| l.contains("alpn_preflight_start")
            && l.contains(&format!("host=localhost:{port}"))
            && l.contains("timeout_ms=50")),
        "启动日志应记录 timeout_ms=50（配置值严格跟随）；最近日志: {:?}",
        logs.iter().rev().take(8).collect::<Vec<_>>()
    );
    assert!(
        logs.iter().any(|l| l.contains("alpn_preflight_failed")
            && l.contains(&format!("host=localhost:{port}"))
            && l.contains("预检超时")),
        "应记录 alpn_preflight_failed（超时）；最近日志: {:?}",
        logs.iter().rev().take(8).collect::<Vec<_>>()
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 1, "应只发起 1 次预检连接");
    proxy.proxy.shutdown().await;
}
