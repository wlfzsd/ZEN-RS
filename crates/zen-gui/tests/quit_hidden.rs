//! `--quit` 端到端验收：真实二进制 + 真实命名事件。
//!
//! 五个用例（互斥串行：hidden 模式会短暂接管系统代理，不能并行跑）：
//! - T1 `--hidden` 实例：`--quit` 后 5 秒内进程消失、端口释放（原缺陷回归线）；
//! - T2 GUI 实例：`--quit` 仍正常退出（无桌面/被单实例锁挡下时打印 SKIP 并注明原因）；
//! - T3 无实例：**exit 0 + 打印 `not running`**，且连调两次都成立（幂等；2026-12-12 lead 裁决，
//!   取代 2026-12-11 的"无实例返回非 0"）；
//! - T4 两个数据目录各一个 hidden 实例：带作用域的 `--quit` 只停同数据目录那个，不误杀另一个；
//! - T5 **不带作用域**的 `--quit`：按 PID 通知本登录会话内所有数据目录的实例（一次全退）。
//!   T5 会终止本机所有 Zen 实例（含用户手动开的窗口），因此另加 `ZEN_TEST_QUIT_ALL=1` 显式开关。
//!
//! 系统设置还原（AGENTS.md 硬约束）：hidden 模式会接管系统代理（HKCU Internet Settings），
//! 本测试每组用例前读四个值做快照，实例退出后**先只读断言**系统值已回到改前状态；断言跑完
//! 之后才允许按快照兜底写回并回读核对（2026-12-12 修复：旧实现先自修再断言，等于豁免缺陷）。
//! `Instance::drop` 无论成功失败都会先按自身数据目录跑 `--restore-system`。
//!
//! 默认跳过（2026-12-11 用户令）：本文件的用例会写系统注册表代理/PAC
//! （`ProxyEnable`/`AutoConfigURL` 等），用户禁止测试触碰系统代理/PAC
//! （原版客户端正在使用同一键）。因此下列用例默认**完全不执行**，
//! 只有显式设置环境变量 `ZEN_TEST_SYSPROXY=1` 时才运行，保证默认
//! `cargo test` 零注册表写入。

#![cfg(windows)]

use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// 无实例时 `--quit` 的退出码（`crates/zen-gui/src/quit.rs` 的约定：无实例不是错误，幂等返回 0）。
const NO_INSTANCE_EXIT: i32 = 0;
/// 验收线：hidden 实例从 `--quit` 到进程消失必须在 5 秒内。
const STOP_LIMIT: Duration = Duration::from_secs(5);
/// 慢关停上限：`--quit` 自己会等到 10 秒（`crates/zen-gui/src/quit.rs` 的 `QUIT_WAIT`）。
///
/// 两个实例共享系统代理时，实例侧 `set_system_proxy(false)` 是跑在运行时上的 future，
/// 若此刻后台过滤列表刷新正在重建规则引擎，它会被饿住（2026-12-12 实测一次 8.0 秒，
/// 证据见 `quit.rs` 的 `QUIT_WAIT` 注释）。T4 只验"作用域隔离"，不和这个既有慢路径抢判据；
/// 5 秒验收线由 T1（单实例、无并发重活）严格断言。
const SLOW_STOP_LIMIT: Duration = Duration::from_secs(10);
/// 注册表键：Windows 系统代理设置。
const INTERNET_SETTINGS: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
/// 会被 Zen 接管/还原的四个值。
const PROXY_VALUE_NAMES: [&str; 4] = [
    "ProxyEnable",
    "ProxyServer",
    "ProxyOverride",
    "AutoConfigURL",
];

/// 全局串行锁：四个用例都会改系统代理，cargo 默认多线程跑测试，必须互斥。
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_zen-plus-rs")
}

/// 项目根（`crates/zen-gui` 的上两级）：测试数据与日志落在项目的 `测试临时/` 下，
/// 不写 `%TEMP%`（项目 AGENTS/规则 37：测试产物只写项目内独占目录）。
fn project_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("CARGO_MANIFEST_DIR 应有上两级")
        .to_path_buf()
}

/// 每个用例一套独立配置/数据目录（同一数据目录作用域是 `--quit` 的关键变量）。
fn case_dirs(case: &str) -> (PathBuf, PathBuf) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let root = project_root()
        .join("测试临时")
        .join("quit_hidden_test")
        .join(format!("{case}_{stamp}"));
    let cfg = root.join("cfg");
    let data = root.join("data");
    fs::create_dir_all(&cfg).expect("创建测试配置目录");
    fs::create_dir_all(&data).expect("创建测试数据目录");
    (cfg, data)
}

fn read_tail(path: &Path) -> String {
    match fs::read_to_string(path) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            let start = lines.len().saturating_sub(12);
            lines[start..].join("\n")
        }
        Err(err) => format!("<读取 {path:?} 失败：{err}>"),
    }
}

fn tail(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(12);
    lines[start..].join("\n")
}

fn port_accepts(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
}

fn port_released(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

fn wait_child(child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(_) => return false,
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(25));
    }
}

/// 已启动的实例：Drop 时按自记 PID 收尾（不按名字杀），并按自己的数据目录归还系统代理。
struct Instance {
    child: Child,
    cfg: PathBuf,
    data: PathBuf,
    port: u16,
    stderr_path: PathBuf,
    exited: bool,
}

impl Instance {
    fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn wait_exit(&mut self, timeout: Duration) -> bool {
        let exited = wait_child(&mut self.child, timeout);
        if exited {
            self.exited = true;
        }
        exited
    }

    fn quit(&self) -> Output {
        quit_command(&self.data, &self.cfg)
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        if !self.exited {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        // 兜底归还系统代理：按本实例数据目录里 Zen 自己写的快照还原；失败也不掩盖测试结论
        // （测试主体会回读核对，Drop 只是防止现场残留把整机代理指到已死的 PAC）。
        let _ = Command::new(exe())
            .arg("--restore-system")
            .env("ZEN_PLUS_DATA_DIR", &self.data)
            .env("ZEN_PLUS_CONFIG_DIR", &self.cfg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// 起一个 `--start --hidden --port 0` 实例，并从 stdout 的固定监听行拿到真实端口。
fn start_hidden(case: &str) -> Instance {
    let (cfg, data) = case_dirs(case);
    let stderr_path = data.join("hidden-stderr.log");
    let stderr = File::create(&stderr_path).expect("创建 hidden stderr 文件");
    let mut child = Command::new(exe())
        .args(["--start", "--hidden", "--port", "0"])
        .env("ZEN_PLUS_DATA_DIR", &data)
        .env("ZEN_PLUS_CONFIG_DIR", &cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("启动 hidden 实例");
    let stdout = child.stdout.take().expect("hidden stdout");
    let (tx, rx) = mpsc::channel();
    // 读线程只找那一行监听输出（冒烟脚本同款格式），找到就退出；hidden 之后不再写 stdout。
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if let Some(rest) = line.trim().strip_prefix("listening on 127.0.0.1:") {
                if let Ok(port) = rest.parse::<u16>() {
                    let _ = tx.send(port);
                    return;
                }
            }
            line.clear();
        }
    });
    match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(port) => Instance {
            child,
            cfg,
            data,
            port,
            stderr_path,
            exited: false,
        },
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "hidden 实例 30 秒内没有打印 listening 行；stderr 尾部：\n{}",
                read_tail(&stderr_path)
            );
        }
    }
}

/// 跑 `--quit`（同一数据目录作用域），返回完整输出。
fn quit_command(data: &Path, cfg: &Path) -> Output {
    Command::new(exe())
        .arg("--quit")
        .env("ZEN_PLUS_DATA_DIR", data)
        .env("ZEN_PLUS_CONFIG_DIR", cfg)
        .stdin(Stdio::null())
        .output()
        .expect("执行 --quit")
}

/// 跑 `--quit` 但**不带数据目录作用域**：走"逐实例 PID 事件"通道（T5 用）。
fn unscoped_quit_command() -> Output {
    Command::new(exe())
        .arg("--quit")
        .env_remove("ZEN_PLUS_DATA_DIR")
        .env_remove("ZEN_PLUS_CONFIG_DIR")
        .stdin(Stdio::null())
        .output()
        .expect("执行不带作用域的 --quit")
}

/// 起 `--quit` 但不等待返回：T6 要两个实例的退出还原**并发**进行。
fn spawn_quit(data: &Path, cfg: &Path) -> Child {
    Command::new(exe())
        .arg("--quit")
        .env("ZEN_PLUS_DATA_DIR", data)
        .env("ZEN_PLUS_CONFIG_DIR", cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动 --quit 进程")
}

fn read_log(data: &Path) -> String {
    fs::read_to_string(data.join("logs").join("zen-plus-rs.log")).unwrap_or_default()
}

/// 注册表值快照：`kind=data` 的文本形态（存在时），整个值缺失时为 `None`。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProxyValue {
    name: &'static str,
    kind: Option<String>,
    data: Option<String>,
}

/// 读 HKCU Internet Settings 的四个值（只读）。
fn read_proxy_values() -> Vec<ProxyValue> {
    PROXY_VALUE_NAMES
        .iter()
        .map(|name| {
            let out = Command::new("reg")
                .args(["query", INTERNET_SETTINGS, "/v", name])
                .stdin(Stdio::null())
                .output()
                .expect("执行 reg query");
            if !out.status.success() {
                return ProxyValue { name, kind: None, data: None };
            }
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix(name) {
                    let rest = rest.trim_start();
                    // 形如 "ProxyEnable    REG_DWORD    0x0"：类型与数据之间可能有空格，
                    // 数据（REG_SZ）本身也可能含空格，所以只按第一个空白切分。
                    if let Some((kind, data)) = rest.split_once(|c: char| c.is_whitespace()) {
                        return ProxyValue {
                            name,
                            kind: Some(kind.to_string()),
                            data: Some(data.trim_start().to_string()),
                        };
                    }
                }
            }
            ProxyValue { name, kind: None, data: None }
        })
        .collect()
}

/// 按快照写回注册表（存在→reg add，缺失→reg delete）。仅在测试收尾兜底使用。
fn restore_proxy_values(values: &[ProxyValue]) {
    for value in values {
        match (&value.kind, &value.data) {
            (Some(kind), Some(data)) => {
                let _ = Command::new("reg")
                    .args([
                        "add",
                        INTERNET_SETTINGS,
                        "/v",
                        value.name,
                        "/t",
                        kind,
                        "/d",
                        data,
                        "/f",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            _ => {
                let _ = Command::new("reg")
                    .args(["delete", INTERNET_SETTINGS, "/v", value.name, "/f"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

/// 只读断言：系统代理必须已经回到改前快照。
///
/// **绝不在断言前修改系统**：2026-12-12 独立复验（`docs/QUIT_INDEPENDENT_VERIFY.md` R1）
/// 指出旧实现 `restore_and_verify_proxy` 是"先自修再断言"，T4/T5 因此对"两实例并发退出
/// 留下死 PAC"的缺陷天然免疫——只有 T1 的直断言能发现问题。
fn assert_proxy_restored(before: &[ProxyValue], context: &str) {
    let actual = read_proxy_values();
    assert_eq!(
        actual, *before,
        "{context}：系统代理未还原到改前状态（实际={actual:?}，期望={before:?}）"
    );
}

/// 收尾兜底：只有断言已经执行完之后才允许调用；写回后回读逐值断言。
fn cleanup_proxy_values(before: &[ProxyValue], context: &str) {
    let observed = read_proxy_values();
    if observed != *before {
        eprintln!("{context}：按改前快照兜底写回系统代理（写回前实际={observed:?}）");
        restore_proxy_values(before);
    }
    let after = read_proxy_values();
    assert_eq!(
        after, *before,
        "{context}：收尾兜底写回后回读仍与改前不一致（实际={after:?}，期望={before:?}）"
    );
}

/// 用例收尾：先接收断言结果（可能已 panic），之后才清理系统代理并回读断言。
///
/// 顺序保证：断言在清理之前完成；失败时先恢复现场再继续 unwind，避免把用户代理留在坏状态。
fn finish_proxy_case(
    before: &[ProxyValue],
    context: &str,
    outcome: Result<(), Box<dyn std::any::Any + Send>>,
) {
    let observed = read_proxy_values();
    if observed != *before {
        eprintln!("{context}：用例结束（或失败）后清理系统代理（清理前实际={observed:?}）");
        restore_proxy_values(before);
    }
    let after = read_proxy_values();
    match outcome {
        Ok(()) => assert_eq!(
            after, *before,
            "{context}：收尾兜底写回后回读仍与改前不一致（实际={after:?}，期望={before:?}）"
        ),
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// 读快照里某个值的数据（不存在返回 `None`）。
fn proxy_value<'a>(values: &'a [ProxyValue], name: &str) -> Option<&'a str> {
    values
        .iter()
        .find(|value| value.name == name)
        .and_then(|value| value.data.as_deref())
}

/// 从实例日志里读它写进系统的 PAC 地址（`sysproxy: set AutoConfigURL=...` 行）。
fn pac_url_from_log(data: &Path) -> Option<String> {
    let log = read_log(data);
    let marker = "http://127.0.0.1:";
    for line in log.lines().rev() {
        let Some(start) = line.find(marker) else {
            continue;
        };
        let rest = &line[start..];
        let Some(end) = rest.find("/proxy.pac") else {
            continue;
        };
        return Some(rest[..end + "/proxy.pac".len()].to_string());
    }
    None
}

/// 等实例日志出现自己的 PAC 地址。
///
/// 时序：实例先打印 `listening on ...`（`start_hidden` 据此返回），随后才
/// `set_system_proxy(true)` 写 `sysproxy: set AutoConfigURL=...`——差几毫秒，必须等。
fn wait_pac_url_from_log(data: &Path, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(url) = pac_url_from_log(data) {
            return Some(url);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// T1：hidden 实例 → `--quit` → 5 秒内进程消失、端口释放、系统代理还原。
/// 默认关闭：会写注册表的用例只在显式 `ZEN_TEST_SYSPROXY=1` 时运行。
/// 依据：AGENTS.md「任何测试改变系统设置必须在 finally 还原」＋用户令
/// （测试禁止在用户使用原版客户端期间触碰系统代理/PAC）。
fn sysproxy_tests_enabled() -> bool {
    std::env::var("ZEN_TEST_SYSPROXY").ok().as_deref() == Some("1")
}

#[test]
fn t1_hidden_instance_quit_within_5s_and_releases_port() {
    if !sysproxy_tests_enabled() {
        eprintln!("SKIP: 写系统代理/PAC 的用例默认跳过（设 ZEN_TEST_SYSPROXY=1 才运行）");
        return;
    }
    let _serial = serial();
    let proxy_before = read_proxy_values();
    let mut instance = start_hidden("t1_hidden");
    assert!(
        port_accepts(instance.port),
        "hidden 实例启动后端口 {} 应可连接",
        instance.port
    );

    let started = Instant::now();
    let quit = instance.quit();
    let code = quit.status.code();
    assert_eq!(
        code,
        Some(0),
        "--quit 应 exit=0；stdout={} stderr={}",
        String::from_utf8_lossy(&quit.stdout),
        String::from_utf8_lossy(&quit.stderr)
    );
    let stopped = instance.wait_exit(STOP_LIMIT);
    let elapsed = started.elapsed();
    eprintln!(
        "T1 hidden: --quit 端到端耗时 {elapsed:?}（limit={STOP_LIMIT:?}），pid={}",
        instance.child.id()
    );
    assert!(
        stopped,
        "hidden 实例在 --quit 后 {STOP_LIMIT:?} 内未退出（elapsed={elapsed:?}）"
    );
    assert!(elapsed <= STOP_LIMIT, "hidden 实例退出耗时 {elapsed:?} 超过验收线 {STOP_LIMIT:?}");
    assert!(port_released(instance.port), "实例退出后端口 {} 未释放", instance.port);

    let log = read_log(&instance.data);
    assert!(
        log.contains("hidden 模式收到 --quit 退出指令"),
        "hidden 日志缺少 --quit 退出证据；日志尾部：\n{}",
        tail(&log)
    );
    assert_eq!(
        read_proxy_values(),
        proxy_before,
        "hidden 实例退出后系统代理未按快照还原"
    );

    // 同一数据目录再 --quit（已无实例）：必须 exit 0 且打印 not running（幂等语义）。
    let again = quit_command(&instance.data, &instance.cfg);
    assert_eq!(
        again.status.code(),
        Some(NO_INSTANCE_EXIT),
        "无实例时 --quit 应 exit={NO_INSTANCE_EXIT}（幂等）；stdout={} stderr={}",
        String::from_utf8_lossy(&again.stdout),
        String::from_utf8_lossy(&again.stderr)
    );
    let stdout = String::from_utf8_lossy(&again.stdout);
    assert!(
        stdout.contains("not running"),
        "无实例应打印 not running；实际 stdout={stdout}"
    );
    assert!(
        !stdout.contains("已停止运行中的 Zen 实例"),
        "无实例不能谎报“已停止”；实际 stdout={stdout}"
    );
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(
        stderr.contains("未发现正在运行的 Zen 实例"),
        "无实例文案不正确：{stderr}"
    );
}

/// T2：GUI 实例 → `--quit` → 仍正常退出（无桌面环境打印 SKIP 并注明原因）。
#[test]
fn t2_gui_instance_quit_still_works() {
    if !sysproxy_tests_enabled() {
        eprintln!("SKIP: 写系统代理/PAC 的用例默认跳过（设 ZEN_TEST_SYSPROXY=1 才运行）");
        return;
    }
    let _serial = serial();
    let proxy_before = read_proxy_values();
    let (cfg, data) = case_dirs("t2_gui");
    let log_path = data.join("logs").join("zen-plus-rs.log");
    let stderr_path = data.join("gui-stderr.log");
    let stderr = File::create(&stderr_path).expect("创建 gui stderr 文件");
    let mut child = Command::new(exe())
        .args(["--start", "--port", "0"])
        .env("ZEN_PLUS_DATA_DIR", &data)
        .env("ZEN_PLUS_CONFIG_DIR", &cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("启动 GUI 实例");

    // 等 GUI 真把代理拉起来（日志出现"代理已监听"）；起不来就 SKIP 并写明环境原因。
    let deadline = Instant::now() + Duration::from_secs(25);
    let mut started = false;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            eprintln!(
                "SKIP T2 GUI：进程提前退出（code={:?}，无桌面/OpenGL 或被单实例锁挡下）；stderr 尾部：\n{}",
                status.code(),
                read_tail(&stderr_path)
            );
            return;
        }
        if fs::read_to_string(&log_path)
            .map(|text| text.contains("代理已监听"))
            .unwrap_or(false)
        {
            started = true;
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    if !started {
        let _ = child.kill();
        let _ = child.wait();
        eprintln!(
            "SKIP T2 GUI：25 秒内未进入“代理已监听”（当前环境可能没有可用桌面）；stderr 尾部：\n{}",
            read_tail(&stderr_path)
        );
        return;
    }

    let quit = quit_command(&data, &cfg);
    assert_eq!(
        quit.status.code(),
        Some(0),
        "GUI --quit 应 exit=0；stdout={} stderr={}",
        String::from_utf8_lossy(&quit.stdout),
        String::from_utf8_lossy(&quit.stderr)
    );
    let exited = wait_child(&mut child, Duration::from_secs(10));
    if !exited {
        let _ = child.kill();
        let _ = child.wait();
        panic!("GUI 实例在 --quit 后 10 秒内未退出");
    }
    let log = fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        log.contains("收到退出指令（--quit 命名事件）"),
        "GUI 日志缺少 --quit 事件证据；日志尾部：\n{}",
        tail(&log)
    );
    assert_eq!(
        read_proxy_values(),
        proxy_before,
        "GUI 退出后系统代理不应被改动"
    );
}

/// T3：没有实例时 `--quit` 必须 exit 0 + 打印 `not running`，并且**连调两次都成立**（幂等）。
///
/// 契约变更（2026-12-12 lead 裁决）：旧口径是"无实例返回非 0"；新口径与 `systemctl stop`
/// 一致——已经把要停的东西停掉了就算成功，脚本收尾连调两次不会第二次报错。
#[test]
fn t3_no_instance_prints_not_running_and_exits_zero() {
    let _serial = serial();
    let (cfg, data) = case_dirs("t3_none");
    for round in 1..=2 {
        let started = Instant::now();
        let quit = quit_command(&data, &cfg);
        let elapsed = started.elapsed();
        assert_eq!(
            quit.status.code(),
            Some(NO_INSTANCE_EXIT),
            "第 {round} 次：无实例时 --quit 应 exit={NO_INSTANCE_EXIT}；stdout={} stderr={}",
            String::from_utf8_lossy(&quit.stdout),
            String::from_utf8_lossy(&quit.stderr)
        );
        let stdout = String::from_utf8_lossy(&quit.stdout);
        assert!(
            stdout.contains("not running"),
            "第 {round} 次：无实例 stdout 应含 not running；实际：{stdout}"
        );
        assert!(
            !stdout.contains("已停止运行中的 Zen 实例"),
            "第 {round} 次：无实例不能谎报“已停止”；实际：{stdout}"
        );
        let stderr = String::from_utf8_lossy(&quit.stderr);
        assert!(
            stderr.contains("未发现正在运行的 Zen 实例"),
            "第 {round} 次：无实例文案应含“未发现正在运行的 Zen 实例”；实际：{stderr}"
        );
        assert!(
            stderr.contains("数据目录"),
            "第 {round} 次：文案应告诉用户按哪个数据目录查找；实际：{stderr}"
        );
        // 幂等＝不挂死：发现期上限 3 秒，留 2 秒余量。
        assert!(
            elapsed <= Duration::from_secs(5),
            "第 {round} 次：无实例应在上限内返回（实际 {elapsed:?}）"
        );
        eprintln!("T3 第 {round} 次：无实例 --quit exit=0，耗时 {elapsed:?}");
    }
}

/// T5：**不带作用域**的 `--quit` ＝按 PID 通知本登录会话内所有数据目录的实例。
///
/// 2026-12-12 lead 裁决的语义（也是本缺陷的修复主体）：调用方不知道对方用了哪个数据目录时，
/// 仍能找到并停掉实例；报告"已通知 N 个实例"，N 精确。
///
/// 风险与开关：这条通道会终止本机**所有** Zen 实例（含用户手动开着的窗口），
/// 所以除了系统代理开关，还要 `ZEN_TEST_QUIT_ALL=1` 才执行。
#[test]
fn t5_unscoped_quit_stops_all_instances_by_pid() {
    if std::env::var("ZEN_TEST_QUIT_ALL").ok().as_deref() != Some("1") {
        eprintln!(
            "SKIP: 不带作用域的 --quit 会终止本机所有 Zen 实例（含用户手动开的），需显式 ZEN_TEST_QUIT_ALL=1"
        );
        return;
    }
    if !sysproxy_tests_enabled() {
        eprintln!("SKIP: 写系统代理/PAC 的用例默认跳过（设 ZEN_TEST_SYSPROXY=1 才运行）");
        return;
    }
    let _serial = serial();
    let proxy_before = read_proxy_values();
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let mut first = start_hidden("t5_first");
        let mut second = start_hidden("t5_second");
        assert_ne!(first.port, second.port, "两个实例应监听不同端口");

        let started = Instant::now();
        let quit = unscoped_quit_command();
        let stdout = String::from_utf8_lossy(&quit.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&quit.stderr).into_owned();
        eprintln!("T5 无作用域 --quit：exit={:?} stdout={stdout}", quit.status.code());
        assert_eq!(quit.status.code(), Some(0), "不带作用域的 --quit 应 exit=0；stdout={stdout} stderr={stderr}");
        assert!(
            stdout.contains("已通知 2 个实例"),
            "应精确报告通知到的实例数 N=2；实际 stdout={stdout}"
        );
        assert!(first.wait_exit(STOP_LIMIT), "实例 1 未在 {STOP_LIMIT:?} 内退出（stderr={stderr}）");
        assert!(second.wait_exit(STOP_LIMIT), "实例 2 未在 {STOP_LIMIT:?} 内退出（stderr={stderr}）");
        let elapsed = started.elapsed();
        eprintln!("T5 无作用域 --quit：两个实例退出耗时 {elapsed:?}（limit={STOP_LIMIT:?}）");
        assert!(
            elapsed <= STOP_LIMIT,
            "两个实例退出耗时 {elapsed:?} 超过验收线 {STOP_LIMIT:?}"
        );
        assert!(port_released(first.port), "实例 1 端口 {} 未释放", first.port);
        assert!(port_released(second.port), "实例 2 端口 {} 未释放", second.port);
        assert_proxy_restored(&proxy_before, "T5 两个实例退出后");
    }));
    finish_proxy_case(&proxy_before, "T5 两个实例退出后", result);
}

/// T4：两个数据目录各一个 hidden 实例，`--quit` 只停同数据目录那个。
#[test]
fn t4_two_data_dirs_quit_only_same_dir() {
    if !sysproxy_tests_enabled() {
        eprintln!("SKIP: 写系统代理/PAC 的用例默认跳过（设 ZEN_TEST_SYSPROXY=1 才运行）");
        return;
    }
    let _serial = serial();
    let proxy_before = read_proxy_values();
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let mut first = start_hidden("t4_first");
        let mut second = start_hidden("t4_second");
        assert_ne!(first.port, second.port, "两个实例应监听不同端口");
        assert!(
            port_accepts(second.port),
            "第二个实例（不同数据目录）应处于监听状态"
        );

        // 用 A 的数据目录执行 --quit：A 退出，B 必须仍存活且端口可连接。
        let quit = first.quit();
        assert_eq!(
            quit.status.code(),
            Some(0),
            "同数据目录的 A --quit 应 exit=0；stdout={} stderr={}",
            String::from_utf8_lossy(&quit.stdout),
            String::from_utf8_lossy(&quit.stderr)
        );
        assert!(
            first.wait_exit(SLOW_STOP_LIMIT),
            "同数据目录的实例 A 未在 {SLOW_STOP_LIMIT:?} 内退出"
        );
        assert!(port_released(first.port), "A 退出后端口 {} 未释放", first.port);
        assert!(
            second.is_running(),
            "另一个数据目录的实例 B 被 --quit 误杀"
        );
        assert!(
            port_accepts(second.port),
            "另一个数据目录的实例 B 被误伤（端口 {} 不可连接）",
            second.port
        );

        // B 仍能被自己数据目录的 --quit 停止。
        let quit = second.quit();
        assert_eq!(
            quit.status.code(),
            Some(0),
            "B 自己数据目录的 --quit 应 exit=0；stdout={} stderr={}",
            String::from_utf8_lossy(&quit.stdout),
            String::from_utf8_lossy(&quit.stderr)
        );
        assert!(
            second.wait_exit(SLOW_STOP_LIMIT),
            "实例 B 未在 {SLOW_STOP_LIMIT:?} 内退出"
        );
        assert!(port_released(second.port), "B 退出后端口 {} 未释放", second.port);

        // 【只读断言】两个实例各自接管过系统代理，退出后必须回到改前状态。
        assert_proxy_restored(&proxy_before, "T4 两个实例退出后");
    }));
    finish_proxy_case(&proxy_before, "T4 两个实例退出后", result);
}

/// T6：**两个实例同时退出** → 系统代理必须回到用户原值（2026-12-12 并发还原缺陷的回归线）。
///
/// 缺陷现场（`docs/QUIT_INDEPENDENT_VERIFY.md` B1）：A 按快照写回用户原值后，B 又用
/// "中间态快照"（其实是 A 的 PAC）覆盖回去，最终 `AutoConfigURL` 指向已退出实例的端口。
/// 断言只读、且在清理之前执行；断言失败时先恢复现场再 unwind。
#[test]
fn t6_two_instances_concurrent_quit_restores_user_proxy() {
    if !sysproxy_tests_enabled() {
        eprintln!("SKIP: 写系统代理/PAC 的用例默认跳过（设 ZEN_TEST_SYSPROXY=1 才运行）");
        return;
    }
    let _serial = serial();
    let proxy_before = read_proxy_values();
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let mut first = start_hidden("t6_first");
        let mut second = start_hidden("t6_second");
        assert_ne!(first.port, second.port, "两个实例应监听不同端口");
        let pac_first = wait_pac_url_from_log(&first.data, Duration::from_secs(10))
            .expect("实例 1 日志应有自己的 PAC 地址");
        let pac_second = wait_pac_url_from_log(&second.data, Duration::from_secs(10))
            .expect("实例 2 日志应有自己的 PAC 地址");
        assert_ne!(pac_first, pac_second, "两个实例的 PAC 端口应不同");
        eprintln!("T6 PAC：first={pac_first} second={pac_second}");

        // 两个 --quit 先都起来再等结果：两个实例的退出还原并发进行（本缺陷的触发条件）。
        let quit_first = spawn_quit(&first.data, &first.cfg);
        let quit_second = spawn_quit(&second.data, &second.cfg);
        let out_first = quit_first.wait_with_output().expect("等待实例 1 的 --quit");
        let out_second = quit_second.wait_with_output().expect("等待实例 2 的 --quit");
        assert_eq!(
            out_first.status.code(),
            Some(0),
            "实例 1 --quit 应 exit=0；stdout={} stderr={}",
            String::from_utf8_lossy(&out_first.stdout),
            String::from_utf8_lossy(&out_first.stderr)
        );
        assert_eq!(
            out_second.status.code(),
            Some(0),
            "实例 2 --quit 应 exit=0；stdout={} stderr={}",
            String::from_utf8_lossy(&out_second.stdout),
            String::from_utf8_lossy(&out_second.stderr)
        );
        assert!(first.wait_exit(SLOW_STOP_LIMIT), "实例 1 未在 {SLOW_STOP_LIMIT:?} 内退出");
        assert!(second.wait_exit(SLOW_STOP_LIMIT), "实例 2 未在 {SLOW_STOP_LIMIT:?} 内退出");
        assert!(port_released(first.port), "实例 1 端口 {} 未释放", first.port);
        assert!(port_released(second.port), "实例 2 端口 {} 未释放", second.port);

        // 【关键断言·只读】必须回到用户原值，而不是 A/B 任何一方的 PAC。
        let after = read_proxy_values();
        assert_eq!(
            after, proxy_before,
            "两实例并发退出后系统代理未回到用户原值（实际={after:?}；PAC_first={pac_first} PAC_second={pac_second}）"
        );
        let after_url = proxy_value(&after, "AutoConfigURL");
        assert_ne!(
            after_url,
            Some(pac_first.as_str()),
            "退出后 AutoConfigURL 仍指向实例 1 的 PAC（死 PAC）"
        );
        assert_ne!(
            after_url,
            Some(pac_second.as_str()),
            "退出后 AutoConfigURL 仍指向实例 2 的 PAC（死 PAC）"
        );
        eprintln!("T6 并发退出后 AutoConfigURL={after_url:?}（应为用户原值）");
    }));
    finish_proxy_case(&proxy_before, "T6 两实例并发退出后", result);
}
