//! PAC 服务的运行时测试（N-06 修复的运行时证据）。
//!
//! 为什么要真起服务测：PAC 的生效链路是「注册表 AutoConfigURL → 浏览器取脚本 →
//! 脚本决定 PROXY/DIRECT」。只断言脚本字符串，证明不了服务真的能返回它、也证明不了
//! Content-Type 和 404 行为（浏览器/系统按 Content-Type 解析 PAC）。

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 读一个 HTTP/1.1 响应（头部 + 按 Content-Length/EOF 收正文），返回 (头部原文, 正文)。
async fn read_http_response(sock: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut chunk))
            .await
            .expect("读 PAC 响应超时")
            .expect("读 PAC 响应失败");
        assert!(n > 0, "PAC 服务提前关闭连接");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut body = buf[head_end..].to_vec();
    let len = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while body.len() < len {
        let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut chunk))
            .await
            .expect("读 PAC 正文超时")
            .expect("读 PAC 正文失败");
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    (head, body)
}

#[tokio::test]
async fn pac_listener_serves_script_then_404_and_shuts_down() {
    // 一个「代理端点」和一个「PAC 服务端点」，都用系统分配端口（不写死）。
    let proxy_probe = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy probe");
    let proxy_port = proxy_probe.local_addr().expect("proxy addr").port();
    drop(proxy_probe);

    let pac_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind pac");
    let pac_port = pac_listener.local_addr().expect("pac addr").port();
    let script = zen_net::pac::pac_script_with_chain(
        "127.0.0.1",
        proxy_port,
        &["corp.example".to_string()],
        false,
    );
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        zen_net::pac::serve_pac_listener(pac_listener, script, rx).await
    });

    // 1) /proxy.pac：必须回 200 + 正确 Content-Type + 含 PROXY <host>:<port> 与用户白名单。
    let mut sock = TcpStream::connect(("127.0.0.1", pac_port))
        .await
        .expect("连 PAC 服务");
    sock.write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("写 PAC 请求");
    let (head, body) = read_http_response(&mut sock).await;
    let body_text = String::from_utf8_lossy(&body).to_string();
    assert!(head.starts_with("HTTP/1.1 200"), "PAC 请求应 200，实际: {head:?}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: application/x-ns-proxy-autoconfig"),
        "PAC 的 Content-Type 必须是 application/x-ns-proxy-autoconfig，实际: {head:?}"
    );
    assert!(
        body_text.contains("function FindProxyForURL"),
        "PAC 脚本缺少入口函数: {body_text}"
    );
    assert!(
        body_text.contains(&format!("PROXY 127.0.0.1:{proxy_port}")),
        "PAC 脚本必须指向真实代理端口 {proxy_port}: {body_text}"
    );
    assert!(
        body_text.contains("corp.example"),
        "用户配置的直连白名单必须写进 PAC: {body_text}"
    );

    // 2) 其它路径：404（Go 用 http.ServeMux 默认行为）。
    let mut sock = TcpStream::connect(("127.0.0.1", pac_port))
        .await
        .expect("连 PAC 服务");
    sock.write_all(b"GET /not-pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .expect("写非 PAC 请求");
    let (head, _body) = read_http_response(&mut sock).await;
    assert!(
        head.starts_with("HTTP/1.1 404"),
        "非 /proxy.pac 路径应 404，实际: {head:?}"
    );

    // 3) 关闭信号：任务必须退出，端口必须释放（否则重开代理会 EADDRINUSE）。
    tx.send(()).expect("发送关闭信号");
    let joined = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("PAC 服务未在 5s 内退出")
        .expect("PAC 任务 panic");
    assert!(joined.is_ok(), "PAC 服务应正常退出: {joined:?}");
    assert!(
        TcpStream::connect(("127.0.0.1", pac_port)).await.is_err(),
        "PAC 服务退出后端口必须已释放"
    );
}

/// 按应用分流（PAC 服务端逐进程判定）的运行时证据。
///
/// 用例自己就是 PAC 客户端 ⇒ 服务端查到的必然是**本测试进程**：
/// - 规则写「current_exe = direct」→ 必须回透明 PAC（全 DIRECT）；
/// - 规则写「current_exe = block」→ 必须回**按域名规则的正常脚本**（不能在 PAC 里
///   给 DIRECT，否则受禁应用完全绕过代理，block 失效）；
/// - 规则写不存在的进程名 → 拿得到 PID 但没命中规则 → 正常脚本。
#[tokio::test]
async fn pac_per_process_routing_picks_script_by_process() {
    use zen_net::approute::{AppRule, AppRouteMode, AppRouter, AppRouting};

    let exe = std::env::current_exe()
        .expect("current_exe")
        .file_name()
        .expect("file name")
        .to_string_lossy()
        .to_string();
    const PROXY_PORT: u16 = 23456;

    async fn fetch_pac(pac_port: u16) -> String {
        let mut sock = TcpStream::connect(("127.0.0.1", pac_port))
            .await
            .expect("连 PAC 服务");
        sock.write_all(
            b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("写 PAC 请求");
        let (head, body) = read_http_response(&mut sock).await;
        assert!(head.starts_with("HTTP/1.1 200"), "PAC 请求应 200: {head:?}");
        String::from_utf8_lossy(&body).to_string()
    }

    /// 起一个带按应用路由的 PAC 服务，返回 (端口, 关闭信号, 任务)。
    async fn serve_with_rule(
        process: &str,
        mode: &str,
        script_rules: &[AppRule],
    ) -> (
        u16,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<zen_core::Result<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind pac");
        let pac_port = listener.local_addr().expect("pac addr").port();
        let script = zen_net::pac::pac_script_full(
            "127.0.0.1",
            PROXY_PORT,
            &["corp.example".to_string()],
            false,
            script_rules,
        );
        let (router, warnings) =
            AppRouter::from_pairs(vec![(process.to_string(), mode.to_string())]);
        assert!(warnings.is_empty(), "规则构建告警: {warnings:?}");
        let routing = AppRouting::new(router);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            zen_net::pac::serve_pac_listener_with_app_routing(listener, script, routing, rx).await
        });
        (pac_port, tx, task)
    }

    // 1) direct：本进程命中 direct ⇒ 透明 PAC（等价 Go `transparentPAC`）。
    let (pac_port, tx, task) = serve_with_rule(&exe, "direct", &[]).await;
    let body = fetch_pac(pac_port).await;
    assert_eq!(
        body.trim(),
        zen_net::pac::transparent_pac_script(),
        "direct 进程必须拿到透明 PAC（全 DIRECT）"
    );
    assert!(!body.contains("PROXY"), "透明 PAC 里不应出现 PROXY: {body}");
    tx.send(()).expect("发送关闭信号");
    task.await.expect("PAC 任务 panic").expect("PAC 应正常退出");

    // 2) block：仍回正常脚本（由代理侧 403 拒绝），且脚本头注释里能看到该规则。
    let block_rule = AppRule {
        process: exe.clone(),
        mode: AppRouteMode::Block,
    };
    let (pac_port, tx, task) =
        serve_with_rule(&exe, "block", std::slice::from_ref(&block_rule)).await;
    let body = fetch_pac(pac_port).await;
    assert!(
        body.contains(&format!("PROXY 127.0.0.1:{PROXY_PORT}")),
        "block 进程必须拿按域名规则的正常脚本（否则绕过代理）: {body}"
    );
    assert!(
        body.contains(&format!("{exe} = block")),
        "PAC 头注释应输出按进程规则: {body}"
    );
    tx.send(()).expect("发送关闭信号");
    task.await.expect("PAC 任务 panic").expect("PAC 应正常退出");

    // 3) 规则指向不存在的进程：本进程 PID 能查到但没命中 ⇒ 正常脚本。
    let (pac_port, tx, task) =
        serve_with_rule("definitely-not-this-test-process.exe", "direct", &[]).await;
    let body = fetch_pac(pac_port).await;
    assert!(
        body.contains(&format!("PROXY 127.0.0.1:{PROXY_PORT}")),
        "未命中规则的进程必须走按域名规则: {body}"
    );
    assert!(
        body.contains("corp.example"),
        "正常脚本必须含直连白名单: {body}"
    );
    tx.send(()).expect("发送关闭信号");
    task.await.expect("PAC 任务 panic").expect("PAC 应正常退出");
}
