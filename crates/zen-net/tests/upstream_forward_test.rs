//! 上游语义分叉修复的集成测试（审计 P2/P3/P7）。
//!
//! 每个用例都走**生产适配器**（`zen_net::app::UpstreamAdapter` → `UpstreamProxy`），
//! 不用测试替身：审计 A13 当初漏掉的就是"测试替身有 forward、生产路径没有"。
//!
//! 覆盖：
//! 1) P2：上游只支持 forward（对 CONNECT 回 405）时，明文 `http://` 必须以
//!    absolute-form 直接转发，响应 200（改前：一律 CONNECT → 502）；
//! 2) P3：上游 407 原样中继（状态码 + `Proxy-Authenticate` + body），不再被吞成 502；
//! 3) P7：上游 5xx 原样中继（这里锁"空 body 不被自造错误页替换"）；
//! 4) P3 附带：真正失败时（上游拒绝连接）的错误页不得写出上游 `IP:port`。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::app::UpstreamAdapter;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::upstream::UpstreamProxy;
use zen_net::proxy::{FilterDecision, RequestFilter, UpstreamTunnel};

/// 假上游的行为模式。
#[derive(Clone, Copy, Debug)]
enum UpstreamMode {
    /// 只支持 forward：对 CONNECT 回 405（审计 D1 的 mock `forward_only`），
    /// 对 absolute-form 请求回 200 `origin-ok`。
    ForwardOnly,
    /// 一律回 407 + `Proxy-Authenticate` + body `proxy auth required`。
    Auth407,
    /// 一律回 502 且 body 为空（Go 侧原样中继的形态）。
    Fail502,
}

/// 假上游句柄：端口 + 记录到的请求头（每次连接一条）+ CONNECT 尝试次数。
struct FakeUpstream {
    port: u16,
    heads: Arc<Mutex<Vec<String>>>,
    connect_attempts: Arc<AtomicUsize>,
}

impl FakeUpstream {
    fn authority(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}

async fn spawn_fake_upstream(mode: UpstreamMode) -> FakeUpstream {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定假上游失败");
    let port = listener.local_addr().unwrap().port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let connect_attempts = Arc::new(AtomicUsize::new(0));
    let heads_srv = heads.clone();
    let connects_srv = connect_attempts.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let heads = heads_srv.clone();
            let connects = connects_srv.clone();
            tokio::spawn(async move {
                let head = read_head(&mut stream).await;
                let text = String::from_utf8_lossy(&head).into_owned();
                heads.lock().unwrap().push(text.clone());
                let is_connect = text.starts_with("CONNECT ");
                if is_connect {
                    connects.fetch_add(1, Ordering::Relaxed);
                }
                let response: Vec<u8> = match (mode, is_connect) {
                    // 只支持 forward 的上游：CONNECT 直接拒绝（405），其它按源站响应。
                    (UpstreamMode::ForwardOnly, true) => {
                        b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_vec()
                    }
                    (UpstreamMode::ForwardOnly, false) => b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Upstream: forward-only\r\nContent-Length: 9\r\nConnection: close\r\n\r\norigin-ok".to_vec(),
                    (UpstreamMode::Auth407, _) => b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"probe\"\r\nContent-Type: text/plain\r\nContent-Length: 19\r\nConnection: close\r\n\r\nproxy auth required".to_vec(),
                    (UpstreamMode::Fail502, _) => {
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    }
                };
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    FakeUpstream {
        port,
        heads,
        connect_attempts,
    }
}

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

/// 从请求头文本里取某个头的值（头名大小写不敏感，**值按原样**返回）。
///
/// 不能对整段头文本做 `to_ascii_lowercase()` 再比对：`Proxy-Authorization` 的
/// Base64 令牌区分大小写，整体小写会把它改写成另一个值（曾导致本用例假红）。
fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_string())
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

/// 过滤器替身：全部放行（P2/P3/P7 不依赖过滤逻辑）。
struct PassFilter;

impl RequestFilter for PassFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// 用生产适配器起一个带上游的代理（返回句柄：**必须**在用例里活到结束，drop 会停代理）。
async fn start_proxy_with_upstream(upstream: &FakeUpstream) -> ProxyHandle {
    start_proxy_with_upstream_url(&format!("http://{}", upstream.authority())).await
}

async fn start_proxy_with_upstream_url(url: &str) -> ProxyHandle {
    let inner = UpstreamProxy::from_url(url).expect("上游 URL 应可解析");
    // 生产适配器：`Arc<dyn UpstreamTunnel>` 与 `App::assemble` 的装配方式一致。
    let adapter: Arc<dyn UpstreamTunnel> = Arc::new(UpstreamAdapter::new(inner));
    start_proxy(Some(adapter), Timeouts::default()).await
}

/// 起代理（可指定上游与超时配置）。
async fn start_proxy(
    upstream: Option<Arc<dyn UpstreamTunnel>>,
    timeouts: Timeouts,
) -> ProxyHandle {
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

/// "连上但不回包"的服务端：收到请求头后永远不写响应（审计 A8 的形态）。
async fn spawn_hang_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定 hang 服务失败");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = read_head(&mut stream).await;
                std::future::pending::<()>().await;
            });
        }
    });
    port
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

/// P2：上游只支持 forward（CONNECT→405）时，明文请求必须走 absolute-form 得到 200。
///
/// 改前行为：一律 CONNECT → 上游 405 → Zen 自造 502（审计 A13）。
#[tokio::test]
async fn plain_http_uses_absolute_forward_on_forward_only_upstream() {
    let upstream = spawn_fake_upstream(UpstreamMode::ForwardOnly).await;
    let proxy = start_proxy_with_upstream(&upstream).await;
    let proxy_port = proxy.port();

    let (status, headers, body) =
        plain_request(proxy_port, "http://forward-only.test/hello", &[]).await;

    assert_eq!(status, 200, "forward-only 上游必须拿到 200（改前是 502）");
    assert_eq!(body, b"origin-ok", "响应体应来自上游");
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "x-upstream" && value == "forward-only"),
        "上游响应头应原样回给客户端: {headers:?}"
    );

    let heads = upstream.heads();
    assert_eq!(heads.len(), 1, "应只有一次到上游的连接: {heads:?}");
    assert!(
        heads[0].starts_with("GET http://forward-only.test/hello HTTP/1.1\r\n"),
        "必须以 absolute-form 直发（不得先 CONNECT）: {}",
        heads[0]
    );
    assert_eq!(
        upstream.connect_attempts.load(Ordering::Relaxed),
        0,
        "明文请求不得尝试 CONNECT"
    );
}

/// P3：上游 407 原样中继：状态码、`Proxy-Authenticate`、body 都到客户端。
///
/// 改前行为：被吞成 502 自造页，且页面写出上游 `IP:port`（审计 A4/A5）。
#[tokio::test]
async fn upstream_407_is_relayed_verbatim_with_authenticate_header() {
    let upstream = spawn_fake_upstream(UpstreamMode::Auth407).await;
    // 带上凭据：同时锁住"forward 请求要附加上游自己的 Proxy-Authorization"。
    let proxy = start_proxy_with_upstream_url(&format!(
        "http://user:pass@{}",
        upstream.authority()
    ))
    .await;
    let proxy_port = proxy.port();

    let (status, headers, body) =
        plain_request(proxy_port, "http://needs-auth.test/x", &[]).await;

    assert_eq!(status, 407, "上游 407 必须原样中继（改前是 502）");
    let authenticate = headers
        .iter()
        .find(|(name, _)| name == "proxy-authenticate")
        .map(|(_, value)| value.clone());
    assert_eq!(
        authenticate.as_deref(),
        Some("Basic realm=\"probe\""),
        "Proxy-Authenticate 必须透传: {headers:?}"
    );
    assert_eq!(body, b"proxy auth required", "上游 body 必须原样中继");

    let heads = upstream.heads();
    assert_eq!(heads.len(), 1, "应只有一次到上游的连接: {heads:?}");
    // "user:pass" 的 base64 = dXNlcjpwYXNz
    assert_eq!(
        header_value(&heads[0], "proxy-authorization").as_deref(),
        Some("Basic dXNlcjpwYXNz"),
        "forward 请求必须携带上游配置的凭据: {}",
        heads[0]
    );
    assert!(
        !heads[0].starts_with("CONNECT "),
        "明文请求不得先 CONNECT: {}",
        heads[0]
    );
}

/// P7：上游 5xx 原样中继，body 不被 Zen 自造错误页替换（审计 A7：Go 502 空 body）。
#[tokio::test]
async fn upstream_5xx_is_relayed_and_body_is_not_replaced() {
    let upstream = spawn_fake_upstream(UpstreamMode::Fail502).await;
    let proxy = start_proxy_with_upstream(&upstream).await;
    let proxy_port = proxy.port();

    let (status, _headers, body) = plain_request(proxy_port, "http://fails.test/x", &[]).await;

    assert_eq!(status, 502, "应中继上游的 502");
    assert!(
        body.is_empty(),
        "自造错误页必须消失（改前 body 是 Zen 的错误页）: {}",
        String::from_utf8_lossy(&body)
    );
}

/// P3 附带：真正失败时（上游拒绝连接）的错误页不得写出上游 `IP:port`。
#[tokio::test]
async fn upstream_error_page_does_not_leak_upstream_address() {
    // 拿一个端口再立即释放：连上去必然被拒（WSAECONNREFUSED）。
    let dead = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定");
    let dead_addr = dead.local_addr().unwrap();
    let dead_authority = format!("{}:{}", dead_addr.ip(), dead_addr.port());
    drop(dead);

    let proxy = start_proxy_with_upstream_url(&format!("http://{dead_authority}")).await;
    let proxy_port = proxy.port();
    let (status, _headers, body) = plain_request(
        proxy_port,
        "http://unreachable-target.test/",
        &[("Accept", "text/html,application/xhtml+xml"), ("Sec-Fetch-Dest", "document")],
    )
    .await;

    assert_eq!(status, 502, "上游不可用时应回 502 错误页");
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(
        !text.contains(&dead_authority),
        "错误页不得泄露上游地址 {dead_authority}: {text}"
    );
    assert!(
        text.contains("unreachable-target.test") || text.contains("Zen"),
        "错误页仍应保留可诊断信息（目标/分类）: {text}"
    );
}

/// 超时阈值归属（直连分支）：**没有上游**时，"连上不回包"必须按 `response_header` 收口，
/// 不能被经上游的 30s 阈值污染。
///
/// 判别力：这里 `response_header=2s`、`upstream_connect=30s`（默认）。若直连分支错误地
/// 采用了上游阈值，观察值会是 ~30s 而不是 ~2s。
#[tokio::test]
async fn origin_hang_uses_response_header_timeout_when_no_upstream() {
    let hang_port = spawn_hang_server().await;
    let proxy = start_proxy(
        None,
        Timeouts {
            response_header: Duration::from_secs(2),
            ..Default::default()
        },
    )
    .await;

    let started = Instant::now();
    let (status, _headers, body) =
        plain_request(proxy.port(), &format!("http://127.0.0.1:{hang_port}/"), &[]).await;
    let elapsed = started.elapsed();

    assert_eq!(status, 502, "源站不回包应收口成 502");
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(
        text.contains("等待源站响应头超时（2s）"),
        "直连分支必须用 response_header=2s: {text}"
    );
    assert!(
        elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(15),
        "收口耗时应≈2s（不是 30s/180s），实测 {elapsed:?}"
    );
}

/// 超时阈值归属（forward 分支）：**有上游**且明文 forward 时，"上游接上不回包"必须按
/// 经上游的 30s 阈值（`upstreamchain.go:62 chainedResponseHeaderTimeout`）的量级收口，
/// 不能沿用源站的 `response_header`（默认 3min）。
///
/// 判别力：这里刻意把两者反着配——`response_header=60s`、`upstream_connect=2s`。
/// 若 forward 分支沿用了源站值，观察值会是 ~60s；实测 ~2s 即证明它取的是经上游阈值。
#[tokio::test]
async fn upstream_hang_uses_upstream_timeout_in_forward_mode() {
    let hang_port = spawn_hang_server().await;
    let inner = UpstreamProxy::from_url(&format!("http://127.0.0.1:{hang_port}")).expect("URL");
    let adapter: Arc<dyn UpstreamTunnel> = Arc::new(UpstreamAdapter::new(inner));
    let proxy = start_proxy(
        Some(adapter),
        Timeouts {
            response_header: Duration::from_secs(60),
            upstream_connect: Duration::from_secs(2),
            ..Default::default()
        },
    )
    .await;

    let started = Instant::now();
    let (status, _headers, body) = plain_request(proxy.port(), "http://slow-upstream.test/", &[]).await;
    let elapsed = started.elapsed();

    assert_eq!(status, 502, "上游不回包应收口成 502");
    let text = String::from_utf8_lossy(&body).into_owned();
    assert!(
        text.contains("等待源站响应头超时（2s）"),
        "forward 分支必须用经上游阈值=2s（不是源站的 60s）: {text}"
    );
    assert!(
        elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(20),
        "收口耗时应≈2s，实测 {elapsed:?}"
    );
}
