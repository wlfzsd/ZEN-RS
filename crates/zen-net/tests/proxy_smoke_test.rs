//! 代理冒烟测试（离线）：本地假源站 + 经代理的明文 HTTP 请求 + 拦截规则。
//!
//! 对应验收项：
//! 1) `127.0.0.1:0` 起代理，读回真实端口；
//! 2) 普通 HTTP 代理请求（绝对 URI）转发到源站，内容一致；
//! 3) 过滤器命中时直接返回 204 空体，不转发；
//! 4) 过滤器能看到正确的 URL 与 `intercepted=false`；
//! 5) 响应过滤（`handle_response`）的改动会写回客户端。
//!
//! 注：本测试用**原始 TCP** 发代理请求，因为 hyper 的 client 连接只写 origin-form，
//! 而明文代理请求必须是 absolute-form（`GET http://host/path HTTP/1.1`）。

use std::sync::atomic::Ordering;
use std::sync::Mutex;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zen_core::stats::Stats;
use zen_core::types::{FilterAction, ReqInfo, ResInfo};
use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
use zen_net::proxy::{BlockPage, FilterDecision, RequestFilter};

/// 启动一个最小 HTTP/1.1 源站：任何 GET 都返回固定正文 + 一个自定义头。
async fn spawn_origin(body: &'static str) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let accept = listener.accept().await;
            let Ok((mut stream, _)) = accept else { break };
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

/// 启动一个保持连接的最小 HTTP/1.1 源站（同一连接可连续处理多个请求；供“复用连接”用例）。
async fn spawn_keepalive_origin(body: &'static str) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let accept = listener.accept().await;
            let Ok((mut stream, _)) = accept else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let mut head = Vec::new();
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
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nX-Origin: keepalive\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// 读一个完整 HTTP/1.1 响应（头 + Content-Length 指定的正文）。
async fn read_http_response(stream: &mut TcpStream) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await.expect("读代理响应失败");
        assert!(n > 0, "代理在响应头之前关闭了连接");
        head.extend_from_slice(&buf[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let mut tail = head.split_off(pos + 4);
            head.truncate(pos);
            let text = String::from_utf8_lossy(&head).to_string();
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
            while tail.len() < content_length {
                let n = stream.read(&mut buf).await.expect("读代理响应正文失败");
                if n == 0 {
                    break;
                }
                tail.extend_from_slice(&buf[..n]);
            }
            return (status, headers, tail);
        }
    }
}

/// 过滤器替身：记录每个请求，命中指定路径时返回 204。
struct RecordingFilter {
    blocked_path: &'static str,
    seen: Mutex<Vec<(String, bool)>>,
}

impl RequestFilter for RecordingFilter {
    fn handle_request(&self, req: &mut ReqInfo) -> FilterDecision {
        self.seen
            .lock()
            .unwrap()
            .push((req.full_url(), req.intercepted));
        if req.url.path() == self.blocked_path {
            return FilterDecision {
                action: Some(FilterAction::Block),
                rules: vec!["||blocked.test^".to_string()],
                redirect: None,
                block: Some(BlockPage {
                    status: 204,
                    body: Vec::new(),
                    content_type: String::new(),
                    headers: Vec::new(),
                }),
                modified: false,
            };
        }
        FilterDecision::none()
    }

    fn handle_response(&self, req: &ReqInfo, res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        // 验证响应过滤的改动确实写回客户端（只改需要验证的那条请求，避免干扰拦截用例）。
        if req.url.path() == "/x" {
            res.set_header("X-Zen-Test", "1");
        }
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn plain_http_proxy_forwards_and_filters() {
    let origin_port = spawn_origin("hello-from-origin").await;
    let seen = Mutex::new(Vec::new());
    let filter = std::sync::Arc::new(RecordingFilter {
        blocked_path: "/blocked",
        seen,
    });
    let stats = std::sync::Arc::new(Stats::new());
    let proxy = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: None,
        upstream: None,
        timeouts: Default::default(),
        filter: filter.clone(),
        stats: stats.clone(),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    let proxy_port = proxy.port();
    assert_ne!(proxy_port, 0, "port=0 时应读回系统分配的真实端口");

    // 1) 正常转发
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let request = format!(
        "GET http://127.0.0.1:{origin_port}/x HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nSec-Fetch-Dest: document\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("写代理请求失败");
    let (status, headers, body) = read_http_response(&mut client).await;
    assert_eq!(status, 200, "转发状态码");
    assert_eq!(body, b"hello-from-origin", "转发正文");
    assert!(
        headers.iter().any(|(name, value)| name == "x-zen-test" && value == "1"),
        "响应过滤添加的头没写回客户端: {headers:?}"
    );

    // 2) 命中过滤规则：204 空体，不访问源站
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let request = format!(
        "GET http://127.0.0.1:{origin_port}/blocked HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("写代理请求失败");
    let (status, headers, body) = read_http_response(&mut client).await;
    assert_eq!(status, 204, "拦截状态码");
    assert!(body.is_empty(), "204 不应有正文，实际 {body:?}");
    assert!(
        !headers
            .iter()
            .any(|(name, _)| name == "x-origin"),
        "拦截响应不应来自源站"
    );

    // 3) 过滤器看到的 URL / intercepted 标记
    let seen = filter.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "过滤器应被调用两次: {seen:?}");
    assert_eq!(seen[0].0, format!("http://127.0.0.1:{origin_port}/x"));
    assert_eq!(seen[0].1, false, "明文代理请求 intercepted 必须为 false");
    assert_eq!(
        stats.errors.load(Ordering::Relaxed),
        0,
        "不应产生错误计数"
    );

    // 4) 关闭后端口释放（能重新绑定同一端口）
    proxy.shutdown().await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        TcpListener::bind(("127.0.0.1", proxy_port)).await.is_ok(),
        "代理关闭后应释放监听端口"
    );
}

/// 2026-12-16 用户令（m00001）：被拦 HEAD 在传输层断开（无 HTTP 响应），同路径 GET 仍 204。
#[tokio::test]
async fn blocked_head_is_aborted_plain_http() {
    let origin_port = spawn_origin("hello-from-origin").await;
    let filter = std::sync::Arc::new(RecordingFilter {
        blocked_path: "/blocked",
        seen: Mutex::new(Vec::new()),
    });
    let stats = std::sync::Arc::new(Stats::new());
    let proxy = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: None,
        upstream: None,
        timeouts: Default::default(),
        filter: filter.clone(),
        stats: stats.clone(),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    let proxy_port = proxy.port();

    // 被拦的不透明 HEAD（fetch(HEAD, no-cors) 探测）：服务层直接断开，不写任何 HTTP 响应
    // （浏览器的 fetch 因此 reject）。
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let request = format!(
        "HEAD http://127.0.0.1:{origin_port}/blocked HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nSec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: empty\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("写代理请求失败");
    let mut buf = [0u8; 64];
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.read(&mut buf),
    )
    .await
    .expect("被拦 HEAD 未在 5s 内断开");
    match outcome {
        Ok(0) => {}
        Ok(n) => panic!(
            "被拦 HEAD 不应收到任何 HTTP 响应字节，实际 {:?}",
            String::from_utf8_lossy(&buf[..n])
        ),
        // 防御: 服务层断连在 Windows 上可能表现为连接重置（Err）而非 EOF，按“未收到 HTTP 响应”处理｜依据: zen-plus-rs/crates/zen-net/src/proxy/server.rs:4647 的 HEAD 断连语义与两站 fetch reject 判定｜移除: 若实测统一读到 Ok(0) 且连接重置不再出现后删
        Err(_) => {}
    }

    // 同路径 GET 仍返回 204 空体（广告脚本/普通请求语义不变）。
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let request = format!(
        "GET http://127.0.0.1:{origin_port}/blocked HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("写代理请求失败");
    let (status, _headers, body) = read_http_response(&mut client).await;
    assert_eq!(status, 204, "被拦 GET 仍是 204");
    assert!(body.is_empty(), "204 不应有正文，实际 {body:?}");

    proxy.shutdown().await;
}

/// 2026-12-16 用户令（m00900）：只有“本连接首请求 + 不透明 no-cors HEAD + 过滤器 204”才断连；
/// 非浏览器 HEAD、CORS HEAD、复用连接上的后续 HEAD 都保持 204，避免触发浏览器/脚本重试。
#[tokio::test]
async fn blocked_head_aborts_only_opaque_first_request() {
    let origin_port = spawn_keepalive_origin("hello-keepalive").await;
    let filter = std::sync::Arc::new(RecordingFilter {
        blocked_path: "/blocked",
        seen: Mutex::new(Vec::new()),
    });
    let stats = std::sync::Arc::new(Stats::new());
    let proxy = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: None,
        upstream: None,
        timeouts: Default::default(),
        filter: filter.clone(),
        stats: stats.clone(),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    let proxy_port = proxy.port();

    // 1) 复用连接：先 GET /x（允许），再在同一连接上发不透明 HEAD /blocked → 不是首请求，仍 204。
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let get_req = format!(
        "GET http://127.0.0.1:{origin_port}/x HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: keep-alive\r\n\r\n"
    );
    client.write_all(get_req.as_bytes()).await.expect("写 GET 失败");
    let (status, _, body) = read_http_response(&mut client).await;
    assert_eq!(status, 200, "首个 GET 应正常转发");
    assert_eq!(body, b"hello-keepalive");
    let head_req = format!(
        "HEAD http://127.0.0.1:{origin_port}/blocked HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nSec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: empty\r\nConnection: close\r\n\r\n"
    );
    client.write_all(head_req.as_bytes()).await.expect("写复用 HEAD 失败");
    let (status, _, body) = read_http_response(&mut client).await;
    assert_eq!(status, 204, "复用连接上的后续被拦 HEAD 应保持 204（不断连）");
    assert!(body.is_empty());

    // 2) 新连接上的非浏览器 HEAD（无 Sec-Fetch-Mode）→ 204，不按测试站探测处理。
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let req = format!(
        "HEAD http://127.0.0.1:{origin_port}/blocked HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.expect("写 HEAD 失败");
    let (status, _, _) = read_http_response(&mut client).await;
    assert_eq!(status, 204, "无 Sec-Fetch-Mode 的 HEAD 应保持 204");

    // 3) 新连接上的 CORS HEAD（mode=cors）→ 204；只有 no-cors 不透明探测才断连。
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let req = format!(
        "HEAD http://127.0.0.1:{origin_port}/blocked HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\nConnection: close\r\n\r\n"
    );
    client.write_all(req.as_bytes()).await.expect("写 CORS HEAD 失败");
    let (status, _, _) = read_http_response(&mut client).await;
    assert_eq!(status, 204, "CORS HEAD 应保持 204");

    proxy.shutdown().await;
}
