//! 错误页测试（离线）：上游不可达时返回可读错误页。
//!
//! 目标端口用"绑定后立即释放"的方式制造：本机确定关闭、连接会立刻被拒绝（不出网）。
//! 断言点：
//! 1) 导航请求 → 502 + `text/html` + 含 目标主机/错误码/中文文案/`CONN_REFUSED`；
//! 2) 非导航请求 → 502 + `text/plain`；
//! 3) 错误计数写入 stats。

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
use zen_net::proxy::{FilterDecision, RequestFilter};

struct PassFilter;

impl RequestFilter for PassFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// 发一个明文代理请求，返回 `(状态码, 响应头, 正文)`。
async fn proxy_get(
    proxy_port: u16,
    uri: &str,
    extra_headers: &str,
    host_header: &str,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let request = format!(
        "GET {uri} HTTP/1.1\r\nHost: {host_header}\r\n{extra_headers}Connection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("写代理请求失败");

    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await.expect("读代理响应失败");
        assert!(n > 0, "代理在响应头之前关闭了连接");
        head.extend_from_slice(&buf[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let mut body = head.split_off(pos + 4);
            head.truncate(pos);
            let text = String::from_utf8_lossy(&head).to_string();
            let mut lines = text.lines();
            let status: u16 = lines
                .next()
                .unwrap_or_default()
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

#[tokio::test]
async fn unreachable_origin_returns_html_error_page() {
    // 制造一个"确定关闭"的本机端口。
    let closed_port = {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    };

    let stats = Arc::new(Stats::new());
    let proxy = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: None,
        upstream: None,
        timeouts: Default::default(),
        filter: Arc::new(PassFilter),
        stats: stats.clone(),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    let proxy_port = proxy.port();

    let target = format!("127.0.0.1:{closed_port}");
    let uri = format!("http://{target}/x");
    let (status, headers, body) = proxy_get(
        proxy_port,
        &uri,
        "Sec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\nAccept: text/html,application/xhtml+xml\r\n",
        &target,
    )
    .await;

    assert_eq!(status, 502, "不可达上游应返回 502");
    let content_type = headers
        .iter()
        .find(|(name, _)| name == "content-type")
        .map(|(_, value)| value.as_str())
        .unwrap_or_default();
    assert!(
        content_type.starts_with("text/html"),
        "导航请求应返回 HTML 错误页，实际 Content-Type={content_type}"
    );

    let body_text = String::from_utf8_lossy(&body).to_string();
    assert!(body_text.contains("目标主机"), "错误页缺少「目标主机」文案");
    assert!(body_text.contains("错误码"), "错误页缺少「错误码」文案");
    assert!(body_text.contains("127.0.0.1"), "错误页缺少目标主机名");
    assert!(
        body_text.contains("CONN_REFUSED"),
        "错误页未识别连接被拒绝，正文片段：{body_text}"
    );
    assert!(
        body_text.contains("连接被拒绝"),
        "错误页缺少中文标题，正文片段：{body_text}"
    );
    assert!(
        stats.errors.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "上游失败应计入 stats.errors"
    );

    // 非导航请求：同目标、无导航头 → 纯文本 502。
    let (status, headers, body) = proxy_get(proxy_port, &uri, "", &target).await;
    assert_eq!(status, 502, "非导航请求也应 502");
    let content_type = headers
        .iter()
        .find(|(name, _)| name == "content-type")
        .map(|(_, value)| value.as_str())
        .unwrap_or_default();
    assert!(
        content_type.starts_with("text/plain"),
        "非导航请求应返回纯文本，实际 Content-Type={content_type}"
    );
    let body_text = String::from_utf8_lossy(&body).to_string();
    assert!(
        body_text.contains("Zen 上游请求失败"),
        "纯文本错误缺少关键文案：{body_text}"
    );

    proxy.shutdown().await;
}
