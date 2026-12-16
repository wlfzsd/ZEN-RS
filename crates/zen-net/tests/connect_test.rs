//! CONNECT 隧道测试（离线）：纯隧道、忽略列表命中、目标不可达、MITM 分支可达性。
//!
//! 不访问外网：所有 CONNECT 都指向本地回显 TCP 服务或本机关闭端口。
//! `CONNECT example.com:443` 的**解析**（host/port 缺省 443、IPv6 方括号）在
//! `src/proxy/connect.rs` 的单元测试里覆盖；集成测试不解析真实域名，避免任何 DNS/出网。

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

/// 无规则过滤器：只统计/放行。
struct PassFilter {
    stats: Arc<Stats>,
}

impl RequestFilter for PassFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}
// 说明：`stats` 字段保留以便将来断言；当前 CONNECT 隧道路径不经过过滤器（与 Go 一致）。

/// 本地回显服务：把收到的字节原样写回（测试隧道双向字节）。
async fn spawn_echo() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定回显服务失败");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let accept = listener.accept().await;
            let Ok((mut stream, _)) = accept else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// 读响应头，返回 `(状态码, 剩余字节)`；剩余字节属于隧道数据（正常应为空）。
async fn read_head(stream: &mut TcpStream) -> (u16, Vec<u8>) {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await.expect("读 CONNECT 响应失败");
        assert!(n > 0, "代理在没有响应的情况下关闭连接");
        head.extend_from_slice(&buf[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let tail = head.split_off(pos + 4);
            let status = String::from_utf8_lossy(&head)
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1).map(|s| s.to_string()))
                .expect("状态行缺少状态码")
                .parse::<u16>()
                .expect("状态码不是数字");
            return (status, tail);
        }
    }
}

/// 发 CONNECT 并返回 `(状态码, 连接)`。
async fn connect_via_proxy(proxy_port: u16, target: &str) -> (u16, TcpStream) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("写 CONNECT 失败");
    let (status, _tail) = read_head(&mut stream).await;
    (status, stream)
}

/// 隧道里跑一次"写进去 → 读回来"。
async fn assert_echo(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).await.expect("写隧道数据失败");
    let mut buf = vec![0u8; payload.len()];
    tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_exact(&mut buf))
        .await
        .expect("隧道回显超时")
        .expect("隧道回显读取失败");
    assert_eq!(buf, payload, "隧道回显内容不一致");
}

/// 只提供"无证书"的 TLS 终止能力：用于验证"有 CA 能力时忽略列表仍走纯隧道"。
#[derive(Debug)]
struct NoCertResolver;

impl rustls::server::ResolvesServerCert for NoCertResolver {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None
    }
}

struct MockCa;

impl TlsTerminator for MockCa {
    fn server_config(&self) -> Arc<rustls::ServerConfig> {
        Arc::new(
            zen_net::tls::server_config_builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(NoCertResolver)),
        )
    }

    fn ca_pem(&self) -> String {
        String::new()
    }
}

async fn start_proxy(
    ca: Option<Arc<dyn TlsTerminator>>,
    ignored_hosts: Vec<String>,
) -> ProxyHandle {
    ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts,
        ca,
        upstream: None,
        timeouts: Default::default(),
        filter: Arc::new(PassFilter {
            stats: Arc::new(Stats::new()),
        }),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败")
}

#[tokio::test]
async fn connect_tunnels_to_local_echo_without_ca() {
    let echo_port = spawn_echo().await;
    let proxy = start_proxy(None, Vec::new()).await;
    let proxy_port = proxy.port();

    // 无证书能力 → 一律纯隧道（`localhost` 走本地 DNS，不出网）。
    let (status, mut stream) = connect_via_proxy(proxy_port, &format!("localhost:{echo_port}")).await;
    assert_eq!(status, 200, "CONNECT 应返回 200");
    assert_echo(&mut stream, b"ping-via-tunnel").await;
    drop(stream);
    proxy.shutdown().await;
}

#[tokio::test]
async fn connect_ignored_host_stays_plain_tunnel_even_with_ca() {
    let echo_port = spawn_echo().await;
    // 有 CA 能力（本会 MITM），但 localhost 在忽略列表里 → 必须走纯隧道。
    let proxy = start_proxy(Some(Arc::new(MockCa)), vec!["localhost".to_string()]).await;
    let proxy_port = proxy.port();

    let (status, mut stream) = connect_via_proxy(proxy_port, &format!("localhost:{echo_port}")).await;
    assert_eq!(status, 200, "忽略列表命中的 CONNECT 应返回 200");
    assert_echo(&mut stream, b"ignored-host-tunnel").await;
    drop(stream);
    proxy.shutdown().await;
}

#[tokio::test]
async fn connect_unreachable_target_returns_502() {
    // 先绑定再立即释放，得到一个确定关闭的本机端口。
    let closed_port = {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    };
    let proxy = start_proxy(None, Vec::new()).await;
    let proxy_port = proxy.port();
    let (status, _stream) = connect_via_proxy(proxy_port, &format!("127.0.0.1:{closed_port}")).await;
    assert_eq!(status, 502, "不可达目标的 CONNECT 应回 502");
    proxy.shutdown().await;
}

#[tokio::test]
async fn mitm_path_is_taken_for_non_ignored_domain() {
    let echo_port = spawn_echo().await;
    // 有 CA 能力且 host 不在忽略列表 → 进入 MITM：先回 200，再做 TLS 服务端握手。
    // MockCa 没有证书，握手必然失败（这正是测试要证明的分支可达），回显不应生效。
    let proxy = start_proxy(Some(Arc::new(MockCa)), Vec::new()).await;
    let proxy_port = proxy.port();
    let (status, mut stream) = connect_via_proxy(proxy_port, &format!("localhost:{echo_port}")).await;
    assert_eq!(status, 200, "MITM 也应先回 200 Connection Established");

    // 不是 TLS 握手，写任意字节后应被代理关闭连接（没有回显）。
    let _ = stream.write_all(b"not-a-tls-hello").await;
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(std::time::Duration::from_millis(800), stream.read(&mut buf)).await;
    match read {
        Ok(Ok(0)) => {}                       // 连接被关闭：MITM 握手失败路径
        Ok(Err(_)) => {}                      // 连接重置：同样是失败路径
        // TLS 服务端把明文当非法记录时会回一条 7 字节 alert（首字节 0x15）或握手字节（0x16）。
        // 判据：回显的数据绝不能是原文（"not-a-tls-hello" 首字节是 0x6e）——这正是
        // "走的是 MITM 的 TLS 端，而不是纯隧道" 的证据。
        Ok(Ok(n)) => {
            let got = &buf[..n];
            assert!(
                got[0] == 0x15 || got[0] == 0x16,
                "MITM 分支应回 TLS alert/握手字节，或直接关闭；实际读到 {got:?}"
            );
        }
        Err(_) => {}                          // 读超时：握手仍在等待，同样不是回显
    }
    proxy.shutdown().await;
}
