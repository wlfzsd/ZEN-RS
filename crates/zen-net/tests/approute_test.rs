//! 按应用分流的运行时证据（真 syscall + 真回环连接）。
//!
//! 为什么要真连一次：`GetExtendedTcpTable` → `OpenProcess` → `QueryFullProcessImageNameW`
//! 这条链只在"连接真实存在"时才有结果；只测匹配函数证明不了能拿到对端 PID，也证明不了
//! 拿不到时是"默认放行 + 日志"而不是 panic/误判。
//!
//! 用例自己既是服务端又是客户端（同一进程）：accept 到的 peer 就是本进程的临时端口，
//! 因此断言 PID 必须等于 `std::process::id()`——这是能自洽验证的最小真实样本。

use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpStream};
use zen_net::approute::{AppDecision, AppRouteMode, AppRouter, AppRouting, PeerProcess};

/// 建一条回环连接，返回 `(服务端监听端口, 服务端 accept 到的对端地址, 保活用两端 socket)`。
async fn loopback_pair() -> (u16, SocketAddr, TcpStream, TcpStream) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let connect = tokio::spawn(async move { TcpStream::connect(("127.0.0.1", port)).await });
    let (server_side, peer) = listener.accept().await.expect("accept");
    let client_side = connect.await.expect("join").expect("connect");
    (port, peer, server_side, client_side)
}

fn current_exe_name() -> String {
    std::env::current_exe()
        .expect("current_exe")
        .file_name()
        .expect("file name")
        .to_string_lossy()
        .to_string()
}

#[tokio::test]
async fn peer_process_identifies_current_process_over_loopback() {
    let (listen_port, peer, _server, _client) = loopback_pair().await;
    let lookup = zen_net::approute::peer_process(listen_port, peer);
    match &lookup {
        PeerProcess::Known { pid, name, path } => {
            assert_eq!(
                *pid,
                std::process::id(),
                "对端连接来自本进程，PID 必须等于当前进程（lookup={lookup:?}）"
            );
            assert_eq!(
                name.to_ascii_lowercase(),
                current_exe_name().to_ascii_lowercase(),
                "进程名必须是当前测试可执行文件名"
            );
            assert!(
                path.to_ascii_lowercase().contains("approute"),
                "进程路径应指向本测试二进制: {path}"
            );
        }
        PeerProcess::Unavailable { reason } => {
            panic!(
                "同进程回环连接必须能识别出 PID，实际不可用: {reason}（若为权限问题，说明本机环境不支持按进程识别）"
            );
        }
    }
}

#[tokio::test]
async fn routing_table_applies_to_real_connection() {
    let (listen_port, peer, _server, _client) = loopback_pair().await;
    let exe = current_exe_name();

    // 1) 命中 direct：真实查询 → 规则表 → Direct。
    let (router, warnings) = AppRouter::from_pairs(vec![(exe.clone(), "direct".to_string())]);
    assert!(warnings.is_empty(), "规则构建告警: {warnings:?}");
    let routing = AppRouting::new(router);
    assert!(routing.is_active());
    assert_eq!(
        routing.decide_for_connection(listen_port, peer),
        AppDecision::Direct,
        "规则 {exe}=direct 应对本进程的连接生效"
    );

    // 2) 命中 block。
    let (router, _) = AppRouter::from_pairs(vec![(exe.clone(), "block".to_string())]);
    let routing = AppRouting::new(router);
    assert_eq!(
        routing.decide_for_connection(listen_port, peer),
        AppDecision::Block,
        "规则 {exe}=block 应对本进程的连接生效"
    );

    // 3) 规则指向不存在的进程：本进程未命中 → 默认 proxy（不是 direct/block）。
    let (router, _) = AppRouter::from_pairs(vec![
        ("definitely-not-the-test-process.exe".to_string(), "block".to_string()),
    ]);
    let routing = AppRouting::new(router);
    assert_eq!(
        routing.decide_for_connection(listen_port, peer),
        AppDecision::Proxy,
        "未命中规则必须按默认 proxy 处理"
    );
}

#[tokio::test]
async fn unavailable_lookup_falls_back_to_proxy() {
    // 用一条已经关闭的连接构造"查不到 PID"：先建连、拿到 peer，再关掉两端，等表项消失。
    let (listen_port, peer, server, client) = loopback_pair().await;
    drop(server);
    drop(client);
    // TCP 表刷新有延迟，不管查不查得到都不允许 panic；查不到时必须 Unavailable。
    let lookup = zen_net::approute::peer_process(listen_port, peer);
    if let PeerProcess::Unavailable { reason } = &lookup {
        assert!(!reason.is_empty(), "Unavailable 必须带原因原文");
        let (router, _) = AppRouter::from_pairs(vec![
            (current_exe_name(), "block".to_string()),
        ]);
        let routing = AppRouting::new(router);
        assert_eq!(
            routing.decide_from_lookup(lookup.clone()),
            AppDecision::Proxy,
            "拿不到 PID 时必须默认放行（proxy），不能按 block 处理"
        );
    }
}

#[test]
fn mode_strings_round_trip() {
    for (raw, want) in [
        ("proxy", AppRouteMode::Proxy),
        ("direct", AppRouteMode::Direct),
        ("block", AppRouteMode::Block),
    ] {
        assert_eq!(AppRouteMode::parse(raw), Some(want));
        assert_eq!(want.as_str(), raw);
    }
}

/// 端到端：真实代理监听 + 真实入站连接（accept 时查 PID）→ block / direct。
///
/// 为什么必须端到端：`accept_loop` → `app_decision` → `dispatch` 这条链里任何一环
/// 漏接（例如决定没传进 `handle_plain`、direct 仍走了 `dial_target`），单测匹配函数
/// 都发现不了。这里用"本进程 → 本进程代理"的真实回环连接，PID 查询必然命中自己。
mod end_to_end {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use zen_core::error::{ErrorKind, ZenError};
    use zen_core::stats::Stats;
    use zen_core::types::{ReqInfo, ResInfo};
    use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
    use zen_net::proxy::{BoxedStream, FilterDecision, RequestFilter, UpstreamTunnel};

    fn routing_for(exe: &str, mode: &str) -> Arc<AppRouting> {
        let (router, warnings) =
            AppRouter::from_pairs(vec![(exe.to_string(), mode.to_string())]);
        assert!(warnings.is_empty(), "规则构建告警: {warnings:?}");
        AppRouting::new(router)
    }

    fn counting_filter() -> (Arc<AtomicUsize>, Arc<dyn RequestFilter>) {
        let calls = Arc::new(AtomicUsize::new(0));
        struct F(Arc<AtomicUsize>);
        impl RequestFilter for F {
            fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
                self.0.fetch_add(1, Ordering::SeqCst);
                FilterDecision::none()
            }
            fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
                Ok(Vec::new())
            }
        }
        (calls.clone(), Arc::new(F(calls)))
    }

    /// 上游替身：任何拨号都计数并失败（direct 必须 0 次；block 更不该拨号）。
    fn counting_tunnel() -> (Arc<AtomicUsize>, Arc<dyn UpstreamTunnel>) {
        let calls = Arc::new(AtomicUsize::new(0));
        struct T(Arc<AtomicUsize>);
        impl UpstreamTunnel for T {
            fn connect_tunnel<'a>(
                &'a self,
                target_host: &'a str,
                target_port: u16,
            ) -> Pin<Box<dyn Future<Output = zen_core::Result<BoxedStream>> + Send + 'a>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    Err(ZenError::new(
                        ErrorKind::Network,
                        format!("测试替身: 不应拨号 {target_host}:{target_port}"),
                    ))
                })
            }
        }
        (calls.clone(), Arc::new(T(calls)))
    }

    async fn start_proxy(
        app_routing: Arc<AppRouting>,
        filter: Arc<dyn RequestFilter>,
        upstream: Option<Arc<dyn UpstreamTunnel>>,
    ) -> ProxyHandle {
        ProxyHandle::start(ProxyOptions {
            port: 0,
            ignored_hosts: Vec::new(),
            ca: None,
            upstream,
            timeouts: Default::default(),
            filter,
            stats: Arc::new(Stats::new()),
            app_routing: Some(app_routing),
        })
        .await
        .expect("代理启动失败")
    }

    /// 最小 HTTP/1.1 源站（与 `proxy_smoke_test.rs:24-55` 同款，供 direct 转发用）。
    async fn spawn_origin(body: &'static str) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定源站失败");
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
                        let n = match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-Origin: fake\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        port
    }

    async fn read_http_response(stream: &mut TcpStream) -> (u16, Vec<u8>) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            let n = stream.read(&mut chunk).await.expect("读代理响应失败");
            assert!(n > 0, "代理在响应头之前关闭了连接");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let status: u16 = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .expect("状态行缺少状态码")
            .parse()
            .expect("状态码不是数字");
        let content_length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        let mut body = buf[head_end..].to_vec();
        while body.len() < content_length {
            let n = stream.read(&mut chunk).await.expect("读代理响应正文失败");
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        (status, body)
    }

    async fn proxy_get(proxy_port: u16, url: &str) -> (u16, Vec<u8>) {
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .expect("连接代理失败");
        let request = format!(
            "GET {url} HTTP/1.1\r\nHost: {}\r\nSec-Fetch-Dest: document\r\nConnection: close\r\n\r\n",
            url.trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or_default()
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("写代理请求失败");
        read_http_response(&mut client).await
    }

    #[tokio::test]
    async fn block_rule_refuses_connection_without_filter_or_dial() {
        let origin_port = spawn_origin("should-not-be-reached").await;
        let exe = current_exe_name();
        let (filter_calls, filter) = counting_filter();
        let (tunnel_calls, tunnel) = counting_tunnel();
        let proxy = start_proxy(routing_for(&exe, "block"), filter, Some(tunnel)).await;
        let port = proxy.port();

        let (status, body) = proxy_get(port, &format!("http://127.0.0.1:{origin_port}/x")).await;
        assert_eq!(status, 403, "block 规则必须回 403，实际正文: {:?}", String::from_utf8_lossy(&body));
        assert_eq!(filter_calls.load(Ordering::SeqCst), 0, "block 连接不能进过滤器");
        assert_eq!(tunnel_calls.load(Ordering::SeqCst), 0, "block 连接不能拨号");
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn direct_rule_bypasses_filter_and_upstream() {
        let origin_port = spawn_origin("direct-origin-body").await;
        let exe = current_exe_name();
        let (filter_calls, filter) = counting_filter();
        let (tunnel_calls, tunnel) = counting_tunnel();
        let proxy = start_proxy(routing_for(&exe, "direct"), filter, Some(tunnel)).await;
        let port = proxy.port();

        let (status, body) =
            proxy_get(port, &format!("http://127.0.0.1:{origin_port}/x")).await;
        assert_eq!(status, 200, "direct 应直连源站成功");
        assert_eq!(body, b"direct-origin-body", "direct 正文应来自源站");
        assert_eq!(
            filter_calls.load(Ordering::SeqCst),
            0,
            "direct 连接不能进过滤器（这是「绕过 Zen」的核心语义）"
        );
        assert_eq!(
            tunnel_calls.load(Ordering::SeqCst),
            0,
            "direct 连接不能经上游链（dial_direct 必须绕开 dial_target）"
        );
        proxy.shutdown().await;
    }

    #[tokio::test]
    async fn proxy_rule_keeps_normal_path() {
        let origin_port = spawn_origin("proxied-body").await;
        let exe = current_exe_name();
        let (filter_calls, filter) = counting_filter();
        let (_tunnel_calls, _tunnel) = counting_tunnel();
        let proxy = start_proxy(routing_for(&exe, "proxy"), filter, None).await;
        let port = proxy.port();

        let (status, body) = proxy_get(port, &format!("http://127.0.0.1:{origin_port}/x")).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"proxied-body");
        assert_eq!(filter_calls.load(Ordering::SeqCst), 1, "proxy 规则必须进过滤器");
        proxy.shutdown().await;
    }
}
