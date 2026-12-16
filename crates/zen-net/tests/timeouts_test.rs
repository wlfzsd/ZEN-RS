//! 超时 / skipChain / 透明列表的行为测试（对应 N-01、N-02、N-08、N-09、N-12 的修复）。
//!
//! 为什么要有这组测试：这些都是「不触发就永远看不出问题」的缺陷——没有超时、
//! 不绕开上游，在正常网络下表现完全正常，只有黑洞 IP、慢速滴入、回环目标才暴露。
//! 因此每个用例都用**可控的假源站**把那条路径逼出来，而不是靠真实网络。

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::upstream::UpstreamProxy;
use zen_net::proxy::{FilterDecision, RequestFilter, UpstreamTunnel};

/// 什么都不改的过滤器（这些用例测的是传输层，不是规则）。
struct PassFilter;

impl RequestFilter for PassFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

async fn start_proxy(timeouts: Timeouts) -> ProxyHandle {
    ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: None,
        upstream: None,
        timeouts,
        filter: Arc::new(PassFilter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败")
}

/// Go `upstreamchain.go:313-331` 的 skipChain 规则逐条对照。
#[test]
fn skip_chain_matches_go_rules() {
    let upstream = UpstreamProxy::from_url("http://upstream.example:8080").expect("解析上游 URL");
    assert!(upstream.should_bypass("localhost", 80), "localhost 必须直连");
    assert!(upstream.should_bypass("LOCALHOST", 80), "大小写不敏感");
    assert!(upstream.should_bypass("127.0.0.1", 9), "回环 IPv4 必须直连");
    assert!(upstream.should_bypass("127.5.6.7", 443), "整个 127/8 都是回环");
    assert!(upstream.should_bypass("::1", 443), "回环 IPv6 必须直连");
    assert!(
        upstream.should_bypass("[::1]", 443),
        "CONNECT authority 里的方括号形式也要识别"
    );
    assert!(
        upstream.should_bypass("upstream.example", 8080),
        "目标就是上游自己时必须直连（否则自我递归）"
    );
    assert!(
        !upstream.should_bypass("upstream.example", 9999),
        "上游主机但不是上游端口：仍应走上游（Go 只比端口相等）"
    );
    assert!(!upstream.should_bypass("example.com", 80));
    assert!(
        !upstream.should_bypass("192.168.1.10", 80),
        "私网地址不是回环，Go 侧不上跳过链"
    );
}

/// 源站 accept 之后不回应 → 代理必须按 response_header 超时回 5xx，而不是永久挂住。
#[tokio::test]
async fn origin_response_header_timeout_returns_5xx() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑定假源站");
    let origin_port = listener.local_addr().expect("读源站端口").port();
    // 假源站：接受连接但既不读也不写，模拟「TCP 通了、应用层卡死」。
    let blackhole = tokio::spawn(async move {
        if let Ok((_sock, _peer)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    });

    let mut timeouts = Timeouts::default();
    timeouts.response_header = Duration::from_millis(300);
    let proxy = start_proxy(timeouts).await;

    let started = Instant::now();
    let mut sock = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .expect("连代理");
    let request = format!(
        "GET http://127.0.0.1:{origin_port}/blackhole HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(request.as_bytes()).await.expect("写请求");
    let _ = sock.flush().await;

    let mut buf = vec![0u8; 16 * 1024];
    let mut response = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                response.extend_from_slice(&buf[..n]);
                if response.windows(4).any(|w| w == b"\r\n\r\n") && response.len() > 32 {
                    // 已经拿到响应头，正文可以慢慢读；这里直接收工。
                    break;
                }
            }
            Ok(Err(e)) => panic!("读代理响应失败: {e}"),
            Err(_) => panic!("代理在 5s 内既没回响应也没关连接（超时没生效）"),
        }
    }
    let elapsed = started.elapsed();
    let head = String::from_utf8_lossy(&response[..response.len().min(64)]).to_string();
    blackhole.abort();

    assert!(
        head.starts_with("HTTP/1.1 5"),
        "源站不回应时应回 5xx 错误页，实际响应头: {head:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "应在配置的 300ms 超时附近收口，实际耗时 {elapsed:?}"
    );
}

/// 客户端慢速滴入请求头 → 必须按 inbound_header 超时关闭连接（N-12）。
#[tokio::test]
async fn inbound_header_timeout_closes_slow_client() {
    let mut timeouts = Timeouts::default();
    timeouts.inbound_header = Duration::from_millis(300);
    let proxy = start_proxy(timeouts).await;

    let mut sock = TcpStream::connect(("127.0.0.1", proxy.port()))
        .await
        .expect("连代理");
    // 故意不发结束空行：hyper 的 header_read_timeout 必须兜住这条半开请求。
    sock.write_all(b"GET /never-finishes HTTP/1.1\r\nHost: slow.example\r\n")
        .await
        .expect("写半个请求头");
    let _ = sock.flush().await;

    let started = Instant::now();
    let mut buf = [0u8; 256];
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await {
            Ok(Ok(0)) => break true,      // EOF：代理已关
            Ok(Ok(_)) => continue,        // 可能先回了 408 之类，继续读到 EOF
            Ok(Err(_)) => break true,     // RST：也算关
            Err(_) => break false,        // 5s 还没关 → 超时没生效
        }
    };
    let elapsed = started.elapsed();
    assert!(closed, "慢速请求头必须被超时关闭（实际 5s 仍未关）");
    assert!(
        elapsed < Duration::from_secs(4),
        "应在配置的 300ms 超时附近关闭，实际 {elapsed:?}"
    );
}
