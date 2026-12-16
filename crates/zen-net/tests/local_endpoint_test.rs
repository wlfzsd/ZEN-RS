//! 本地端点（`local.irbis.sh`）集成测试（离线）：任务书三条路径 + "不过滤器 / 不连上游"。
//!
//! 全部用例只连本机代理（127.0.0.1），不访问外网、不做 DNS：
//! - 明文 HTTP 路径：绝对 URI 经代理，7 个资源 + 未知路径 204 + Host 大小写/端口；
//! - CONNECT + MITM：本进程用 `zen_core::test_support::unique_dir` 下的临时 CA 给
//!   `local.irbis.sh` 现签叶证书，rustls 客户端只把该 CA 放内存根池（不写系统信任库、
//!   不改系统代理）；
//! - CONNECT 直连：无证书能力 / 忽略列表命中时，隧道内直接回 HTTP/1.1；
//! - "不连上游"由注入的 `UpstreamTunnel` 计数器证明（任何 dial 都会 +1 并报错，
//!   因此也不可能发生真实 DNS 查询）；
//! - "不过滤器"由记录调用次数的 `RequestFilter` 证明。

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zen_core::error::{ErrorKind, ZenError};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::local_endpoint::TRANSPARENT_GIF_1X1;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
use zen_net::proxy::{BoxedStream, FilterDecision, RequestFilter, TlsTerminator, UpstreamTunnel};

/// 单个网络操作的超时（测试失败要快，不能挂死）。
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// 记录调用次数的过滤器：本地端点必须 0 次（任务书要求跳过过滤器）。
struct CountingFilter {
    calls: Arc<AtomicUsize>,
}

impl RequestFilter for CountingFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        self.calls.fetch_add(1, Ordering::SeqCst);
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// 上游隧道替身：任何 dial 都计数并立刻失败（本地端点路径必须 0 次）。
struct CountingTunnel {
    calls: Arc<AtomicUsize>,
}

impl UpstreamTunnel for CountingTunnel {
    fn connect_tunnel<'a>(
        &'a self,
        target_host: &'a str,
        target_port: u16,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<BoxedStream>> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Err(ZenError::new(
                ErrorKind::Network,
                format!("测试替身: 不应拨号 {target_host}:{target_port}"),
            ))
        })
    }
}

/// 把真实 `CertAuthority` 适配成 `ProxyOptions.ca`（生产实现在 `app.rs` 的私有 `CaTls`）。
struct TestCa(Arc<CertAuthority>);

impl TlsTerminator for TestCa {
    fn server_config(&self) -> Arc<rustls::ServerConfig> {
        self.0.server_config()
    }

    fn ca_pem(&self) -> String {
        self.0.ca_pem()
    }
}

/// 测试用代理句柄 + 两个计数器。
struct Harness {
    proxy: ProxyHandle,
    filter_calls: Arc<AtomicUsize>,
    tunnel_calls: Arc<AtomicUsize>,
}

impl Harness {
    async fn start(ca: Option<Arc<dyn TlsTerminator>>, ignored_hosts: Vec<String>) -> Self {
        let filter_calls = Arc::new(AtomicUsize::new(0));
        let tunnel_calls = Arc::new(AtomicUsize::new(0));
        let proxy = ProxyHandle::start(ProxyOptions {
            port: 0,
            ignored_hosts,
            ca,
            // 一律注入计数隧道：任何意外的上游拨号都会失败并计数，测试也就不会真的出网。
            upstream: Some(Arc::new(CountingTunnel {
                calls: tunnel_calls.clone(),
            })),
            timeouts: Default::default(),
            filter: Arc::new(CountingFilter {
                calls: filter_calls.clone(),
            }),
            stats: Arc::new(Stats::new()),
            app_routing: None,
        })
        .await
        .expect("代理启动失败");
        Self {
            proxy,
            filter_calls,
            tunnel_calls,
        }
    }

    fn port(&self) -> u16 {
        self.proxy.port()
    }

    fn filter_calls(&self) -> usize {
        self.filter_calls.load(Ordering::SeqCst)
    }

    fn tunnel_calls(&self) -> usize {
        self.tunnel_calls.load(Ordering::SeqCst)
    }

    async fn shutdown(self) {
        self.proxy.shutdown().await;
    }
}

async fn connect(port: u16) -> TcpStream {
    TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接代理失败")
}

/// 经代理发一个明文绝对 URI 请求，读回一个 HTTP/1.1 响应。
async fn proxy_get(port: u16, absolute_url: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut stream = connect(port).await;
    let authority = absolute_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(absolute_url)
        .split('/')
        .next()
        .unwrap_or(absolute_url);
    let request =
        format!("GET {absolute_url} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("写代理请求失败");
    read_response(&mut stream, Vec::new()).await
}

/// 读一个 HTTP/1.1 响应（头 + Content-Length 正文）；`buffered` 是已读到的前缀字节。
async fn read_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buffered: Vec<u8>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let head_end = loop {
        if let Some(pos) = buffered.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .expect("读响应超时")
            .expect("读响应失败");
        assert!(n > 0, "响应头之前连接被关闭");
        buffered.extend_from_slice(&chunk[..n]);
    };

    let head_text = String::from_utf8_lossy(&buffered[..head_end]).to_string();
    let mut lines = head_text.lines();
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

    let content_length: usize = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(0);
    let mut body = buffered.split_off(head_end);
    while body.len() < content_length {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .expect("读响应正文超时")
            .expect("读响应正文失败");
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    (status, headers, body)
}

/// 读 CONNECT 响应头，返回 `(状态码, 已读到的隧道残留字节)`。
async fn read_connect_head(stream: &mut TcpStream) -> (u16, Vec<u8>) {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut buf))
            .await
            .expect("读 CONNECT 响应超时")
            .expect("读 CONNECT 响应失败");
        assert!(n > 0, "代理在 CONNECT 响应前关闭连接");
        head.extend_from_slice(&buf[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let tail = head.split_off(pos + 4);
            let status: u16 = String::from_utf8_lossy(&head)
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1).map(str::to_string))
                .expect("CONNECT 状态行缺少状态码")
                .parse()
                .expect("CONNECT 状态码不是数字");
            return (status, tail);
        }
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// 发一次 CONNECT 并断言 200；返回可直接读写的隧道连接。
async fn connect_tunnel(proxy_port: u16, authority: &str) -> TcpStream {
    let mut stream = connect(proxy_port).await;
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("写 CONNECT 失败");
    let (status, tail) = read_connect_head(&mut stream).await;
    assert_eq!(status, 200, "CONNECT {authority} 应返回 200");
    assert!(
        tail.is_empty(),
        "CONNECT 响应之后不应有隧道残留字节: {tail:?}"
    );
    stream
}

/// 7 个资源的约定表，逐行对齐任务书：(路径, Content-Type, 正文长度)。
const ASSET_CASES: [(&str, &str, usize); 7] = [
    ("/noop.js", "application/javascript", 0),
    ("/noop.txt", "text/plain", 0),
    ("/noop.json", "application/json", 0),
    ("/noop.css", "text/css", 0),
    ("/noop.html", "text/html", 0),
    ("/noop.mp4", "video/mp4", 0),
    ("/1x1.gif", "image/gif", 43),
];

#[tokio::test]
async fn plain_http_serves_every_noop_resource() {
    let harness = Harness::start(None, Vec::new()).await;
    for (path, content_type, len) in ASSET_CASES {
        let url = format!("http://local.irbis.sh{path}");
        let (status, headers, body) = proxy_get(harness.port(), &url).await;
        assert_eq!(status, 200, "{path}");
        assert_eq!(
            header(&headers, "content-type"),
            Some(content_type),
            "{path} 的 Content-Type"
        );
        assert_eq!(
            header(&headers, "cache-control"),
            Some("no-store"),
            "{path} 必须带 Cache-Control: no-store"
        );
        assert_eq!(body.len(), len, "{path} 的正文长度");
        if path == "/1x1.gif" {
            assert_eq!(
                body,
                TRANSPARENT_GIF_1X1.to_vec(),
                "1x1.gif 必须是 43 字节透明 GIF 常量"
            );
        }
    }
    // 7 个请求都不得经过过滤器或上游拨号。
    assert_eq!(harness.filter_calls(), 0, "本地端点必须跳过过滤器");
    assert_eq!(harness.tunnel_calls(), 0, "本地端点不得拨号上游");
    harness.shutdown().await;
}

#[tokio::test]
async fn plain_http_unknown_path_returns_204() {
    let harness = Harness::start(None, Vec::new()).await;
    for url in [
        "http://local.irbis.sh/whatever",
        "http://local.irbis.sh/",
        "http://local.irbis.sh/assets/noop.js",
    ] {
        let (status, headers, body) = proxy_get(harness.port(), url).await;
        assert_eq!(status, 204, "{url}");
        assert!(body.is_empty(), "{url} 不能有正文");
        assert_eq!(
            header(&headers, "content-type"),
            Some("text/plain"),
            "{url} 的 Content-Type"
        );
        assert_eq!(
            header(&headers, "cache-control"),
            Some("no-store"),
            "{url} 必须带 Cache-Control: no-store"
        );
    }
    assert_eq!(harness.tunnel_calls(), 0, "未知路径也不得拨号上游");
    harness.shutdown().await;
}

#[tokio::test]
async fn host_matching_ignores_case_and_port() {
    let harness = Harness::start(None, Vec::new()).await;
    for url in [
        "http://LOCAL.IRBIS.SH/noop.json",
        "http://Local.Irbis.Sh/noop.json",
        "http://local.irbis.sh:8080/noop.json",
        "http://LOCAL.IRBIS.SH:80/noop.json",
    ] {
        let (status, headers, body) = proxy_get(harness.port(), url).await;
        assert_eq!(status, 200, "{url}");
        assert_eq!(
            header(&headers, "content-type"),
            Some("application/json"),
            "{url}"
        );
        assert!(body.is_empty(), "{url}");
    }
    assert_eq!(harness.filter_calls(), 0, "本地端点必须跳过过滤器");
    assert_eq!(harness.tunnel_calls(), 0, "本地端点不得拨号上游");
    harness.shutdown().await;
}

#[tokio::test]
async fn connect_without_ca_serves_http_in_tunnel_without_upstream_dial() {
    // 无证书能力 → CONNECT 不能 MITM，走任务书路径 3：隧道内直接用 HTTP/1.1 应答。
    let harness = Harness::start(None, Vec::new()).await;
    for authority in ["local.irbis.sh:443", "Local.Irbis.Sh:443"] {
        let mut tunnel = connect_tunnel(harness.port(), authority).await;
        tunnel
            .write_all(b"GET /noop.txt HTTP/1.1\r\nHost: local.irbis.sh\r\nConnection: close\r\n\r\n")
            .await
            .expect("写隧道内请求失败");
        let (status, headers, body) = read_response(&mut tunnel, Vec::new()).await;
        assert_eq!(status, 200, "{authority} 隧道内应回 200");
        assert_eq!(header(&headers, "content-type"), Some("text/plain"));
        assert_eq!(header(&headers, "cache-control"), Some("no-store"));
        assert!(body.is_empty());
    }
    assert_eq!(harness.tunnel_calls(), 0, "CONNECT 本地端点不得拨号上游");
    assert_eq!(harness.filter_calls(), 0, "隧道内本地端点必须跳过过滤器");
    harness.shutdown().await;
}

#[tokio::test]
async fn connect_mitm_serves_local_endpoint_with_local_ca() {
    let dir = zen_core::test_support::unique_dir("local-endpoint-mitm");
    let ca = Arc::new(CertAuthority::load_or_create(&dir).expect("创建测试 CA 失败"));
    let harness = Harness::start(Some(Arc::new(TestCa(ca.clone()))), Vec::new()).await;
    let tcp = connect_tunnel(harness.port(), "local.irbis.sh:443").await;

    // 客户端只信任临时 CA（内存根池）：握手成功即证明叶证书是为 local.irbis.sh 本地现签的，
    // 没有去取任何上游证书。
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.ca_cert_der()).expect("信任测试 CA 失败");
    let client_cfg = Arc::new(
        zen_net::tls::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let server_name =
        rustls::pki_types::ServerName::try_from("local.irbis.sh".to_string()).expect("非法服务器名");
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .expect("客户端 TLS 握手失败（本地端点证书）");

    // 同一条 MITM 内层连接上连续请求两个资源（验证 keep-alive 与 43 字节正文）。
    for (path, content_type, len) in [
        ("/noop.js", "application/javascript", 0usize),
        ("/1x1.gif", "image/gif", 43),
    ] {
        let request = format!("GET {path} HTTP/1.1\r\nHost: local.irbis.sh\r\n\r\n");
        tls.write_all(request.as_bytes())
            .await
            .expect("写 MITM 请求失败");
        let (status, headers, body) = read_response(&mut tls, Vec::new()).await;
        assert_eq!(status, 200, "{path}");
        assert_eq!(header(&headers, "content-type"), Some(content_type), "{path}");
        assert_eq!(header(&headers, "cache-control"), Some("no-store"), "{path}");
        assert_eq!(body.len(), len, "{path}");
    }

    assert_eq!(harness.tunnel_calls(), 0, "MITM 本地端点不得拨号上游");
    assert_eq!(harness.filter_calls(), 0, "本地端点必须跳过过滤器");
    assert!(
        ca.cache_stats().misses >= 1,
        "应为本地端点签发叶证书: {:?}",
        ca.cache_stats()
    );
    drop(tls);
    harness.shutdown().await;
}

#[tokio::test]
async fn connect_ignored_local_endpoint_uses_tunnel_http_not_mitm() {
    // 有证书能力，但 local.irbis.sh 在"不解密"白名单里 → 任务书路径 3：隧道 + 本地 HTTP/1.1。
    let dir = zen_core::test_support::unique_dir("local-endpoint-ignored");
    let ca = Arc::new(CertAuthority::load_or_create(&dir).expect("创建测试 CA 失败"));
    let harness = Harness::start(
        Some(Arc::new(TestCa(ca))),
        vec!["local.irbis.sh".to_string()],
    )
    .await;

    let mut tunnel = connect_tunnel(harness.port(), "local.irbis.sh:443").await;
    tunnel
        .write_all(b"GET /noop.css HTTP/1.1\r\nHost: local.irbis.sh\r\nConnection: close\r\n\r\n")
        .await
        .expect("写隧道内请求失败");
    let (status, headers, body) = read_response(&mut tunnel, Vec::new()).await;
    assert_eq!(status, 200, "忽略列表命中时隧道内应回 200");
    assert_eq!(header(&headers, "content-type"), Some("text/css"));
    assert_eq!(header(&headers, "cache-control"), Some("no-store"));
    assert!(body.is_empty());
    assert_eq!(harness.tunnel_calls(), 0, "忽略列表命中也不得拨号上游");
    harness.shutdown().await;
}

#[tokio::test]
async fn connect_local_endpoint_any_port_is_intercepted() {
    // CONNECT 目标只按 host 匹配（端口沿用 parse_connect_target 的结果）：`:80` 同样本地应答。
    let harness = Harness::start(None, Vec::new()).await;
    let mut tunnel = connect_tunnel(harness.port(), "Local.Irbis.Sh:80").await;
    tunnel
        .write_all(b"GET /noop.css HTTP/1.1\r\nHost: local.irbis.sh\r\nConnection: close\r\n\r\n")
        .await
        .expect("写隧道内请求失败");
    let (status, headers, body) = read_response(&mut tunnel, Vec::new()).await;
    assert_eq!(status, 200, "CONNECT 任意端口都应本地应答");
    assert_eq!(header(&headers, "content-type"), Some("text/css"));
    assert_eq!(header(&headers, "cache-control"), Some("no-store"));
    assert!(body.is_empty());
    assert_eq!(harness.tunnel_calls(), 0, "CONNECT :80 也不得拨号上游");
    harness.shutdown().await;
}
