//! 上游失败路径等待策略回归测试（2026-12-11，说明见 `docs/SLOW_FAIL.md`）。
//!
//! 三个用例分别锁：
//! 1) 回环上游端口被拒 → 端到端 502 必须快速返回（改前实测 ~2.06s，本测试阈值 400ms）；
//! 2) 非回环黑洞上游 → 仍按配置的 `upstream_connect` 超时收口（不能变成秒失败）；
//! 3) 正常上游 + 正常目标 → 200 且耗时不退化。

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::app::UpstreamAdapter;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::upstream::UpstreamProxy;
use zen_net::proxy::{FilterDecision, RequestFilter, UpstreamTunnel};

/// 直通过滤器：不拦截、不改写。
struct PassFilter;

impl RequestFilter for PassFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// 用生产适配器起代理（与 GUI/探针同一条转发链路）。
async fn start_proxy(upstream_url: &str, timeouts: Timeouts) -> ProxyHandle {
    let inner = UpstreamProxy::from_url(upstream_url).expect("上游 URL 应可解析");
    let adapter: Arc<dyn UpstreamTunnel> = Arc::new(UpstreamAdapter::new(inner));
    ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: None,
        upstream: Some(adapter),
        timeouts,
        filter: Arc::new(PassFilter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败")
}

/// 明文代理请求（absolute-form）→ (状态码, 正文)。
async fn plain_request(proxy_port: u16, url: &str) -> (u16, Vec<u8>) {
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let host = url
        .split("//")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .expect("URL 缺主机");
    let request = format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    client
        .write_all(request.as_bytes())
        .await
        .expect("写代理请求失败");
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = client.read(&mut buf).await.expect("读代理响应失败");
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        // 防御: 错误页/异常上游可能不回 Connection: close，读满 1MB 即停避免用例挂死｜
        // 依据: 本文件只用状态码断言，正文最多几百字节｜移除: 代理统一保证 Connection: close 后删掉
        if raw.len() > 1_000_000 {
            break;
        }
    }
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("响应缺头结束标记");
    let status: u16 = String::from_utf8_lossy(&raw[..head_end])
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("响应状态码缺失");
    (status, raw[head_end + 4..].to_vec())
}

/// 假上游：对任何请求回 200 `origin-ok`（只验证正常路径不退化）。
async fn spawn_mock_upstream() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定 mock 上游失败");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    head.extend_from_slice(&buf[..n]);
                    if head.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\norigin-ok",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

/// 1) 回环上游端口被拒：502 必须快速返回（改前 Windows 实测 ~2.06s，Go 原版 ~22ms）。
#[tokio::test]
async fn refused_loopback_upstream_fails_within_budget() {
    // 拿一个端口再立即释放：连上去必然被拒（WSAECONNREFUSED）。
    let dead = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定临时端口失败");
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);

    let proxy = start_proxy(
        &format!("http://127.0.0.1:{dead_port}"),
        Timeouts::default(),
    )
    .await;
    let started = Instant::now();
    let (status, _body) = plain_request(proxy.port(), "http://example.com/hello").await;
    let elapsed = started.elapsed();

    assert_eq!(status, 502, "上游拒绝连接时应回 502");
    assert!(
        elapsed < Duration::from_millis(400),
        "回环拒绝必须快速失败（改前 ~2.06s；验收 P50 ≤100ms，测试放宽到 400ms 防抖）：实测 {elapsed:?}"
    );
    eprintln!("slowfail refused elapsed={elapsed:?}");
}

/// 2) 非回环黑洞上游：仍按配置 `upstream_connect` 收口，不能变成秒失败。
#[tokio::test]
async fn blackhole_upstream_honors_configured_connect_timeout() {
    let proxy = start_proxy(
        "http://203.0.113.1:80",
        Timeouts {
            upstream_connect: Duration::from_secs(2),
            ..Timeouts::default()
        },
    )
    .await;
    let started = Instant::now();
    let (status, _body) = plain_request(proxy.port(), "http://example.com/hello").await;
    let elapsed = started.elapsed();

    assert_eq!(status, 502, "黑洞上游最终应回 502");
    assert!(
        elapsed >= Duration::from_millis(1500),
        "黑洞必须按配置 2s 等待（不得变成秒失败）：实测 {elapsed:?}"
    );
    assert!(
        elapsed <= Duration::from_secs(10),
        "黑洞应在配置 2s 附近收口（不是默认 30s）：实测 {elapsed:?}"
    );
    eprintln!("slowfail blackhole elapsed={elapsed:?}");
}

/// 3) 正常上游 + 正常目标：200 且耗时不退化。
#[tokio::test]
async fn normal_upstream_forward_stays_fast() {
    let upstream_port = spawn_mock_upstream().await;
    let proxy = start_proxy(&format!("http://127.0.0.1:{upstream_port}"), Timeouts::default()).await;
    let started = Instant::now();
    let (status, body) = plain_request(proxy.port(), "http://example.com/ok").await;
    let elapsed = started.elapsed();

    assert_eq!(status, 200, "正常上游应回 200");
    assert!(
        String::from_utf8_lossy(&body).contains("origin-ok"),
        "响应体应来自上游：{body:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "正常转发不应被失败路径改动拖慢：实测 {elapsed:?}"
    );
    eprintln!("slowfail normal elapsed={elapsed:?}");
}
