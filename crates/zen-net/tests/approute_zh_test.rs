//! 中文进程名分流 + `routing.apps`/legacy `routing.app_paths` 合并的集成证据。
//!
//! 为什么必须真跑一个**中文名可执行文件**：按应用分流靠 Windows syscall 拿对端进程名
//! （`GetExtendedTcpTable` → `QueryFullProcessImageNameW`，见 `crates/zen-net/src/approute.rs`
//! 的 `peer_process`），非 ASCII 名字在"查询 → 比较 → 规则匹配"任一环掉链子都只在
//! "真连一次"时才暴露；只测匹配函数测不出来（用户口径 2026-12-14：
//! 中文进程名必须能被规则命中）。
//!
//! 两个用例都不触网：代理与源站都在 127.0.0.1 回环。
//! 夹具（复制来的中文名 curl）落在 `CARGO_TARGET_TMPDIR`（仓库 `target/tmp` 下），
//! 不写 `%TEMP%`/用户缓存目录（规则37：高频文件落点）。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zen_core::config::{ConfigStore, RoutingConfig, RoutingMode};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::app::build_app_routing_from_config;
use zen_net::approute::{AppDecision, AppRouting, PeerProcess};
use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
use zen_net::proxy::{FilterDecision, RequestFilter};

/// 复制出来的中文可执行文件名（同时用作 `routing.apps` 里的进程名规则）。
const ZH_EXE_NAME: &str = "中文名测试.exe";
/// 系统自带 curl（Windows 10 1803+ 起在 System32）。
const SYSTEM_CURL: &str = r"C:\Windows\System32\curl.exe";

/// 所有夹具落在 target/tmp 下（仓库内、可清理、不污染用户目录）。
fn fixture_root() -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("approute_zh");
    std::fs::create_dir_all(&dir).expect("建测试夹具目录失败");
    dir
}

/// 每个用例独立的隔离配置目录（互不干扰，且不在用户配置目录里）。
fn isolated_config_dir(root: &Path) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = root.join(format!("cfg-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).expect("建隔离配置目录失败");
    dir
}

/// 写一份隔离配置：`apps`＝按进程名的规则，`app_paths`＝legacy 路径列表。
fn isolated_config(
    root: &Path,
    apps: &[(&str, &str)],
    app_paths: &[&str],
    mode: RoutingMode,
) -> Arc<ConfigStore> {
    let store = ConfigStore::load_from(&isolated_config_dir(root)).expect("加载隔离配置失败");
    store
        .set_routing(RoutingConfig {
            mode,
            app_paths: app_paths.iter().map(|s| (*s).to_string()).collect(),
            apps: apps
                .iter()
                .map(|(process, mode)| zen_core::config_apps::AppRuleConfig {
                    process: (*process).to_string(),
                    mode: (*mode).to_string(),
                })
                .collect(),
        })
        .expect("写入隔离配置失败");
    Arc::new(store)
}

/// 把系统 curl 复制成中文名；大小一致就复用（避免每个用例重复拷贝 300KB）。
fn chinese_curl(root: &Path) -> PathBuf {
    let target = root.join(ZH_EXE_NAME);
    let fresh = match (std::fs::metadata(&target), std::fs::metadata(SYSTEM_CURL)) {
        (Ok(a), Ok(b)) => a.len() == b.len() && a.len() > 0,
        _ => false,
    };
    if !fresh {
        std::fs::copy(SYSTEM_CURL, &target).unwrap_or_else(|e| {
            panic!("复制 {SYSTEM_CURL} → {} 失败：{e}", target.display())
        });
    }
    target
}

/// 计数过滤器：block/direct 都不该进这里（进了＝分流没生效）。
fn counting_filter() -> (Arc<AtomicUsize>, Arc<dyn RequestFilter>) {
    let calls = Arc::new(AtomicUsize::new(0));
    struct F(Arc<AtomicUsize>);
    impl RequestFilter for F {
        fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
            self.0.fetch_add(1, Ordering::SeqCst);
            FilterDecision::none()
        }
        fn handle_response(
            &self,
            _req: &ReqInfo,
            _res: &mut ResInfo,
        ) -> zen_core::Result<Vec<String>> {
            Ok(Vec::new())
        }
    }
    (calls.clone(), Arc::new(F(calls)))
}

async fn start_proxy(routing: Arc<AppRouting>, filter: Arc<dyn RequestFilter>) -> ProxyHandle {
    ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: None,
        upstream: None,
        timeouts: Default::default(),
        filter,
        stats: Arc::new(Stats::new()),
        app_routing: Some(routing),
    })
    .await
    .expect("代理启动失败")
}

/// 最小 HTTP/1.1 源站，返回 `(端口, 被命中次数)`（与 `approute_test.rs` 同款）。
async fn spawn_origin(body: &'static str) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let counter = counter.clone();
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
                counter.fetch_add(1, Ordering::SeqCst);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, hits)
}

/// 用中文名 curl 经代理发一次 GET，返回 `(curl 退出码, 打印的状态码, stderr)`。
fn run_zh_curl(exe: &Path, proxy_port: u16, url: &str, out: &Path) -> (i32, String, String) {
    let proxy_arg = format!("http://127.0.0.1:{proxy_port}");
    let out_arg = out.to_string_lossy().to_string();
    let output = std::process::Command::new(exe)
        .arg("-s")
        .arg("-S")
        // 显式关掉 NO_PROXY 绕过：目标就是 127.0.0.1，必须真的走代理。
        .arg("--noproxy")
        .arg("")
        .arg("--max-time")
        .arg("15")
        .arg("-o")
        .arg(&out_arg)
        .arg("-w")
        .arg("%{http_code}")
        .arg("-x")
        .arg(&proxy_arg)
        .arg(url)
        .output()
        .expect("启动中文名 curl 失败");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

/// 任务B①（block 方向）：中文名进程命中 block 规则 → 403、源站 0 次、过滤链 0 次。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chinese_named_process_hits_block_rule_end_to_end() {
    if !Path::new(SYSTEM_CURL).exists() {
        eprintln!("跳过：本机没有 {SYSTEM_CURL}");
        return;
    }
    let root = fixture_root();
    let exe = chinese_curl(&root);
    let config = isolated_config(&root, &[(ZH_EXE_NAME, "block")], &[], RoutingMode::Blocklist);
    let routing = build_app_routing_from_config(&config).expect("中文名规则应构建出分流表");

    // 先证"规则表里有这条中文名规则"（纯决策，不花网络），再走真实连接证明整链生效。
    assert_eq!(
        routing.decide_from_lookup(PeerProcess::Known {
            pid: std::process::id(),
            name: ZH_EXE_NAME.to_string(),
            path: exe.to_string_lossy().to_string(),
        }),
        AppDecision::Block,
        "中文名规则必须在分流表里命中原名（含非 ASCII）"
    );

    let (filter_calls, filter) = counting_filter();
    let (origin_port, origin_hits) = spawn_origin("block-should-not-reach-origin").await;
    let proxy = start_proxy(routing, filter).await;
    let out = root.join("block-out.txt");
    let url = format!("http://127.0.0.1:{origin_port}/x");
    let port = proxy.port();
    let url_for_curl = url.clone();
    // curl 是阻塞进程：必须扔到 blocking 池，否则会卡住当前线程上的源站任务
    // （`#[tokio::test]` 默认 current_thread，阻塞后 origin 永远 accept 不到）。
    let (code, stdout, stderr) = tokio::task::spawn_blocking(move || {
        run_zh_curl(&exe, port, &url_for_curl, &out)
    })
    .await
    .expect("curl 任务 panic");

    assert_eq!(
        stdout.trim(),
        "403",
        "中文名进程命中 block 规则必须得 403（curl exit={code}, stderr={stderr}, url={url}）"
    );
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0, "block 规则下不得连到源站");
    assert_eq!(filter_calls.load(Ordering::SeqCst), 0, "block 连接不能进过滤器");
    proxy.shutdown().await;
}

/// 任务B①（direct 方向）：中文名进程命中 direct 规则 → 200、正文来自源站、过滤链 0 次。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chinese_named_process_hits_direct_rule_end_to_end() {
    if !Path::new(SYSTEM_CURL).exists() {
        eprintln!("跳过：本机没有 {SYSTEM_CURL}");
        return;
    }
    let root = fixture_root();
    let exe = chinese_curl(&root);
    let config = isolated_config(&root, &[(ZH_EXE_NAME, "direct")], &[], RoutingMode::Blocklist);
    let routing = build_app_routing_from_config(&config).expect("中文名规则应构建出分流表");

    let (filter_calls, filter) = counting_filter();
    let (origin_port, origin_hits) = spawn_origin("direct-origin-body-中文").await;
    let proxy = start_proxy(routing, filter).await;
    let out = root.join("direct-out.txt");
    let url = format!("http://127.0.0.1:{origin_port}/x");
    let port = proxy.port();
    let out_for_read = out.clone();
    let (code, stdout, stderr) = tokio::task::spawn_blocking(move || {
        run_zh_curl(&exe, port, &url, &out)
    })
    .await
    .expect("curl 任务 panic");

    assert_eq!(
        stdout.trim(),
        "200",
        "中文名进程命中 direct 规则应直连源站成功（curl exit={code}, stderr={stderr}）"
    );
    let body = std::fs::read(&out_for_read).unwrap_or_default();
    assert_eq!(
        body.as_slice(),
        "direct-origin-body-中文".as_bytes(),
        "direct 正文应原样来自源站（UTF-8 中文不得被改写）"
    );
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1, "direct 必须真的连到源站");
    assert_eq!(
        filter_calls.load(Ordering::SeqCst),
        0,
        "direct 连接不能进过滤器（这是「绕过 Zen」的核心语义）"
    );
    proxy.shutdown().await;
}

/// 任务B②：`apps` 与 legacy `app_paths` **合并**，两边都必须生效（回归 2026-12-14 事故）。
#[test]
fn apps_and_legacy_app_paths_both_take_effect() {
    let root = fixture_root();
    let config = isolated_config(
        &root,
        &[("新界面加的一行.exe", "block")],
        &[r"C:\legacy\old-tool.exe"],
        RoutingMode::Blocklist,
    );
    let routing = build_app_routing_from_config(&config).expect("合并后应构建出分流表");

    assert_eq!(
        routing.router().len(),
        2,
        "apps 1 条 + legacy app_paths 1 条都必须进表（实际表：{}）",
        routing.router().describe()
    );

    let known = |name: &str, path: &str| PeerProcess::Known {
        pid: 4242,
        name: name.to_string(),
        path: path.to_string(),
    };
    // ① 新界面写的 apps 条目：按进程名命中 block。
    assert_eq!(
        routing.decide_from_lookup(known("新界面加的一行.exe", r"C:\apps\新界面加的一行.exe")),
        AppDecision::Block,
        "apps 条目必须生效"
    );
    // ② legacy app_paths 条目：按完整路径命中，Blocklist 模式下 legacy 语义是 direct。
    assert_eq!(
        routing.decide_from_lookup(known("old-tool.exe", r"C:\legacy\old-tool.exe")),
        AppDecision::Direct,
        "legacy app_paths 条目必须仍然生效（不能因为 apps 非空就被整段丢掉）"
    );
    // ③ 都没命中：按默认 proxy，不得误伤。
    assert_eq!(
        routing.decide_from_lookup(known("unrelated.exe", r"C:\other\unrelated.exe")),
        AppDecision::Proxy,
        "未命中必须按默认 proxy"
    );
}

/// 兜底：确认回环夹具本身可用（端口能连），避免"代理没起来"被当成规则未命中。
#[tokio::test]
async fn loopback_fixture_is_reachable() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let connect = tokio::spawn(async move { TcpStream::connect(("127.0.0.1", port)).await });
    let (accepted, peer) = listener.accept().await.expect("accept");
    let client = connect.await.expect("join").expect("connect");
    assert_eq!(accepted.local_addr().unwrap().port(), port);
    assert!(peer.ip().is_loopback(), "回环夹具的对端应是 127.0.0.1，实际 {peer}");
    drop(client);
}
