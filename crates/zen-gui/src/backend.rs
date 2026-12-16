//! 引擎后端抽象层。
//!
//! 为什么加这一层：zen-net 由并行代理实现（契约见 `docs/INTERFACES.md:119-162`），
//! 落地时间不确定。界面只依赖 [`Backend`] trait；`impl Backend for zen_net::App`
//! 放在 `real-backend` 特性后面（`src/backend.rs` 末尾的 `real` 模块）。
//! 默认构建用 [`MockBackend`]，保证 `cargo check/test -p zen-gui` 不依赖 zen-net 就能通过。
//!
//! 接线方式（交给 lead）：
//! 1. 确认 `crates/zen-net/src/app.rs` 已实现 `App`（契约中的 8 个方法）；
//! 2. 确认 `zen-net` 的 `autostart::set_autostart`、`cert::install_ca_windows` /
//!    `uninstall_ca_windows` 已实现（`src/sysints.rs` 直接调用）；
//! 3. `cargo build -p zen-gui --features real-backend`。
//! 注意：`App::start/stop/reload_rules/set_system_proxy` 返回的 future 必须是 `Send`，
//! 否则 [`BoxFut`] 装不下（界面线程与 tokio 多线程运行时之间要跨线程投递）。

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use zen_core::config::ConfigStore;
use zen_core::stats::Stats;

/// 装箱后的异步结果。界面侧把它交给 tokio 运行时，因此要求 `Send`。
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 过滤列表联网更新状态（状态页/toast 用；由真实后端上报，Mock 返回 `None`）。
///
/// 为什么单独一个枚举：界面只关心"在不在更新/更新了几条/为什么失败"，
/// 不该为了读进度直接依赖 zen-net（默认构建根本不编译 zen-net）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListUpdateState {
    /// 后台正在下载/刷新列表（缓存版规则已生效，界面不阻塞）。
    Updating,
    /// 更新完成并已热替换（`rules`＝刷新后的规则条数）。
    Updated { rules: u64 },
    /// 更新失败（缓存版继续生效；`message` 用于一次性的 toast）。
    /// `toast`＝false 时状态页仍显示失败，但不弹一次性提示（后台刷新失败属正常噪声）。
    Failed { message: String, toast: bool },
}

/// 订阅核对进度（后台静默运行；**不参与**启动按钮可用性，docs/SUB_SYNC.md）。
///
/// 与 [`ListUpdateState`] 分开：核对是常驻节拍（每 N 小时一次），更新列表只是它的结果之一。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SubscriptionSyncState {
    /// 最近一轮到期的订阅条数（0＝本轮没有到期项）。
    pub due: usize,
    /// 最近一轮已核对条数（含“未变”与“已更新”）。
    pub checked: usize,
    /// 最近一轮内容确实变化的条数。
    pub updated: usize,
    /// 最近一轮失败条数（失败列表按指数退避，缓存照常服务）。
    pub failed: usize,
    /// 是否有一轮正在跑。
    pub running: bool,
    /// 最近一轮耗时（毫秒）。
    pub last_round_ms: u64,
}

impl SubscriptionSyncState {
    /// 是否值得在界面上占一行（有一轮在跑，或跑完过一轮且有可报告的数字）。
    pub fn is_visible(&self) -> bool {
        self.running || self.checked > 0
    }
}

/// 引擎后端。界面只通过它访问代理/配置/统计。
pub trait Backend: Send + Sync {
    /// 后端类型（"mock" / "zen-net"），状态页如实展示。
    fn kind(&self) -> &'static str;

    /// 启动代理，返回实际监听端口。
    fn start(&self) -> BoxFut<'_, zen_core::Result<u16>>;
    /// 停止代理（幂等）。
    fn stop(&self) -> BoxFut<'_, zen_core::Result<()>>;
    /// 重新装载规则（保存规则/更新过滤器列表后调用）。
    fn reload_rules(&self) -> BoxFut<'_, zen_core::Result<()>>;

    fn config(&self) -> Arc<ConfigStore>;
    fn stats(&self) -> Arc<Stats>;

    /// 当前监听端口；未启动为 `None`。
    fn port(&self) -> Option<u16>;

    /// CA 证书 PEM（"安装证书"按钮用）。
    fn ca_pem(&self) -> zen_core::Result<String>;

    /// 打开/关闭系统代理。
    fn set_system_proxy(&self, enable: bool) -> BoxFut<'_, zen_core::Result<()>>;

    /// 检查更新。`Automatic`：默认源（GitHub Releases）有新版时下载 + SHA-256 校验 + 暂存；
    /// `Prompt`：只报告有新版；`Disabled`：不联网。`update.manifestUrl` 非空时只读 manifest（不下载）。
    /// 不替换 exe、不重启（暂存 ≠ 已安装）。
    fn check_for_update(&self) -> BoxFut<'_, zen_core::Result<zen_core::update::UpdateCheck>>;

    /// 最近一次检查结果（含失败文案；未检查为 `None`）。
    fn update_status(&self) -> Option<zen_core::update::UpdateCheck>;

    /// 更新策略切到 `Automatic` 后确保后台调度器已启动（默认空实现；Mock 不做事）。
    fn on_update_policy_changed(&self) {}

    /// 过滤列表联网更新状态（真实后端实现；Mock 返回 `None`＝状态页不展示进度）。
    fn list_update_state(&self) -> Option<ListUpdateState> {
        None
    }

    /// 订阅核对进度（真实后端实现；Mock 返回 `None`＝不显示该行）。
    fn sync_state(&self) -> Option<SubscriptionSyncState> {
        None
    }

    /// 启动**进程级常驻**的订阅同步器（默认空实现：Mock/无后端时不做事）。
    ///
    /// 必须由调用方在异步运行时 `enter()` 作用域内调用（zen-net 侧要 `Handle`）。
    fn spawn_subscription_sync(&self) {}

    /// 构建期是否禁用自更新（Go `NoSelfUpdate`）。
    fn is_no_self_update(&self) -> bool {
        zen_core::update::no_self_update()
    }
}

// ---------------------------------------------------------------------------
// Mock 后端
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockState {
    running: bool,
    port: Option<u16>,
    system_proxy: bool,
    start_calls: u64,
    stop_calls: u64,
    /// 原始监听器：由它把端口真正绑住（accept 线程用的是它的 `try_clone`）。
    listener: Option<std::net::TcpListener>,
    /// accept 线程的停止标志。
    stop_flag: Option<Arc<AtomicBool>>,
    /// accept 线程句柄，`stop()` 必须 join，保证端口真正释放。
    worker: Option<std::thread::JoinHandle<()>>,
}

impl MockState {
    /// 停止监听线程并释放端口（幂等）。
    fn shutdown(&mut self) {
        if let Some(flag) = self.stop_flag.take() {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(worker) = self.worker.take() {
            if worker.join().is_err() {
                zen_core::log::write("WARN", "[mock] 监听线程 panic（监听器随之释放，端口已关）");
            }
        }
        self.listener = None; // 关掉原始监听器：端口在这一刻释放
        self.running = false;
        self.port = None;
    }
}

impl Drop for MockState {
    fn drop(&mut self) {
        // 防御: MockBackend 被直接丢弃（没走 stop()）时也不能把监听线程留着
        // | 依据: crates/zen-gui/src/main.rs 的若干退出路径只保证进程退出，不保证先 stop()
        // | 移除: 所有退出路径都改成先 await stop() 时
        self.shutdown();
    }
}

/// 内存假数据后端：**会真实绑定 127.0.0.1 端口**，但不对连接做代理。
///
/// 为什么仍然真实绑定端口：`--headless` 冒烟脚本要抓 `listening on 127.0.0.1:<port>`
/// 并验证端口可连；如果只打印一个编造的数字，冒烟测试就是在骗自己。
/// Mock 收到连接后立即关闭（不做代理协议），这一点在界面与日志里明确标注。
/// 依据：`crates/zen-gui/src/main.rs` 的 `run_headless`；契约本身见 `docs/INTERFACES.md:119-162`。
pub struct MockBackend {
    config: Arc<ConfigStore>,
    stats: Arc<Stats>,
    state: Mutex<MockState>,
}

impl MockBackend {
    pub fn new(config: Arc<ConfigStore>) -> Self {
        Self {
            config,
            stats: Arc::new(Stats::new()),
            state: Mutex::new(MockState::default()),
        }
    }

    /// 测试辅助：观测 `set_system_proxy` 的最终状态。
    #[cfg(test)]
    pub fn system_proxy_enabled(&self) -> bool {
        self.state.lock().system_proxy
    }

    /// 把配置里的规则条数/启用过滤器数同步到统计（真实后端由引擎自己维护）。
    fn refresh_counters(&self) {
        let rules = self.config.rules().len() as u64;
        let enabled = self
            .config
            .filter_lists()
            .iter()
            .filter(|l| l.enabled)
            .count() as u64;
        self.stats.rule_count.store(rules, Ordering::Relaxed);
        self.stats.filter_list_count.store(enabled, Ordering::Relaxed);
    }
}

/// 启动 Mock 的 accept 线程：接受连接后立刻关闭（不做代理协议）。
///
/// 为什么用独立线程而不是 tokio 任务：MockBackend 会被单元测试用「每次调用一个临时
/// runtime」的方式驱动，tokio 任务会随 runtime 一起被取消，端口随之失守；独立线程
/// 与 runtime 生命周期解耦，`--headless` 冒烟看到的端口才是真的。
fn spawn_mock_listener(
    listener: std::net::TcpListener,
    stop: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("zen-mock-listener".to_string())
        .spawn(move || {
            // 防御: 非阻塞 accept + 20ms 轮询，是为了让 stop() 能在毫秒级 join 回来；
            // std 的阻塞 accept 没有可用的外部打断手段。
            // | 依据: std::net::TcpListener 没有 shutdown()（Rust std 稳定 API 列表）
            // | 移除: 真实后端（zen-net）接管监听后
            if let Err(e) = listener.set_nonblocking(true) {
                zen_core::log::write("WARN", &format!("[mock] 设置非阻塞失败：{e}"));
                return;
            }
            loop {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                match listener.accept() {
                    Ok((stream, addr)) => {
                        zen_core::log::write(
                            "INFO",
                            &format!("[mock] 收到连接 {addr}：MockBackend 不做代理，立即关闭"),
                        );
                        drop(stream);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(e) => {
                        zen_core::log::write("WARN", &format!("[mock] accept 失败：{e}"));
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                }
            }
        })
}

impl Backend for MockBackend {
    fn kind(&self) -> &'static str {
        "mock"
    }

    fn start(&self) -> BoxFut<'_, zen_core::Result<u16>> {
        Box::pin(async move {
            // 幂等：已启动直接返回同一端口
            if let Some(port) = self.port() {
                return Ok(port);
            }

            let configured = self.config.port();
            let want = match u16::try_from(configured) {
                Ok(p) => p,
                Err(_) => {
                    // 防御: 手改 config.json 写了越界端口时不能让启动直接失败 | 依据: zen_core::config::ConfigStore::set_port 的校验区间 0..=65535
                    // | 移除: 配置层改为加载时就拒绝越界值
                    zen_core::log::write(
                        "WARN",
                        &format!("配置端口 {configured} 超出 0..=65535，按 0（自动）处理"),
                    );
                    0
                }
            };

            // 0 = 自动端口：由系统分配，返回值就是真实监听的端口。
            let listener = std::net::TcpListener::bind(("127.0.0.1", want)).map_err(|e| {
                zen_core::ZenError::from(e).wrap(format!("MockBackend 无法监听 127.0.0.1:{want}"))
            })?;
            let port = listener
                .local_addr()
                .map_err(|e| zen_core::ZenError::from(e).wrap("MockBackend 读取本地监听地址失败"))?
                .port();

            let stop_flag = Arc::new(AtomicBool::new(false));
            let worker = match listener.try_clone() {
                Ok(clone) => match spawn_mock_listener(clone, stop_flag.clone()) {
                    Ok(handle) => Some(handle),
                    Err(e) => {
                        // 防御: 线程创建失败（极端资源不足）时仍保留端口绑定，只是不 accept
                        // | 依据: std::thread::Builder::spawn 返回 io::Result
                        // | 移除: 改为线程池/真实后端时
                        zen_core::log::write("WARN", &format!("[mock] 无法启动监听线程：{e}"));
                        None
                    }
                },
                Err(e) => {
                    zen_core::log::write("WARN", &format!("[mock] 复制监听器句柄失败：{e}"));
                    None
                }
            };

            {
                let mut state = self.state.lock();
                // 防御: 两个并发 start 可能同时走到这里；后到者丢弃自己的监听器，返回先到者的端口
                // | 依据: crate::backend::Backend::start 的幂等约定（本文件 trait 注释）
                // | 移除: UI 侧改为单飞命令队列、只允许串行启动时
                if let Some(port) = state.port {
                    stop_flag.store(true, Ordering::SeqCst);
                    drop(listener);
                    return Ok(port);
                }
                state.listener = Some(listener);
                state.running = true;
                state.start_calls += 1;
                state.port = Some(port);
                state.stop_flag = Some(stop_flag);
                state.worker = worker;
            }

            self.refresh_counters();
            self.stats.set_running(true);
            zen_core::log::write(
                "INFO",
                &format!("[mock] 已监听 127.0.0.1:{port}（MockBackend：接受连接后立即关闭，不做代理）"),
            );
            Ok(port)
        })
    }

    fn stop(&self) -> BoxFut<'_, zen_core::Result<()>> {
        Box::pin(async move {
            let was_running = {
                let mut state = self.state.lock();
                let was_running = state.running;
                state.stop_calls += 1;
                // 防御: join 监听线程最多阻塞约 20ms（轮询间隔），Mock 场景可接受；
                // 真实后端没有这段阻塞。| 依据: 本文件 spawn_mock_listener 的轮询实现
                // | 移除: real-backend 接管后
                state.shutdown();
                was_running
            };

            self.stats.set_running(false);
            if was_running {
                zen_core::log::write("INFO", "[mock] 代理已停止");
            }
            Ok(())
        })
    }

    fn reload_rules(&self) -> BoxFut<'_, zen_core::Result<()>> {
        Box::pin(async move {
            self.refresh_counters();
            let count = self.stats.rule_count.load(Ordering::Relaxed);
            zen_core::log::write("INFO", &format!("[mock] 规则已重新装载：{count} 条"));
            Ok(())
        })
    }

    fn config(&self) -> Arc<ConfigStore> {
        self.config.clone()
    }

    fn stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    fn port(&self) -> Option<u16> {
        self.state.lock().port
    }

    fn ca_pem(&self) -> zen_core::Result<String> {
        // Mock 的占位 PEM：仅用于打通界面链路。证书安装按钮在 Mock 下会返回
        // Unsupported 错误（src/sysints.rs），不会把这段占位内容装进系统信任库。
        Ok("-----BEGIN CERTIFICATE-----\nTUlDSy1DQVxu\n-----END CERTIFICATE-----\n".to_string())
    }

    fn set_system_proxy(&self, enable: bool) -> BoxFut<'_, zen_core::Result<()>> {
        Box::pin(async move {
            self.state.lock().system_proxy = enable;
            zen_core::log::write(
                "INFO",
                &format!("[mock] 系统代理：{}", if enable { "开启" } else { "关闭" }),
            );
            Ok(())
        })
    }

    fn check_for_update(&self) -> BoxFut<'_, zen_core::Result<zen_core::update::UpdateCheck>> {
        Box::pin(async move {
            // Mock 不联网：如实返回失败原因（页面会显示），不编造"已是最新"。
            Err(zen_core::error::ZenError::new(
                zen_core::error::ErrorKind::Unsupported,
                "mock 后端不联网，无法检查更新",
            ))
        })
    }

    fn update_status(&self) -> Option<zen_core::update::UpdateCheck> {
        None
    }
}

// ---------------------------------------------------------------------------
// 后端工厂
// ---------------------------------------------------------------------------

/// 创建后端。默认 Mock；`real-backend` 特性打开后走 zen-net。
pub fn create() -> zen_core::Result<Arc<dyn Backend>> {
    #[cfg(feature = "real-backend")]
    {
        return real::create();
    }
    #[cfg(not(feature = "real-backend"))]
    {
        let config = Arc::new(ConfigStore::load()?);
        let backend = MockBackend::new(config);
        zen_core::log::write(
            "WARN",
            "后端为 MockBackend（zen-net 未接线）：端口会真实监听，但不做代理（连接立即关闭）",
        );
        Ok(Arc::new(backend))
    }
}

// ---------------------------------------------------------------------------
// 真实后端：zen-net::App
// ---------------------------------------------------------------------------

#[cfg(feature = "real-backend")]
mod real {
    use super::*;
    use zen_net::App;

    pub fn create() -> zen_core::Result<Arc<dyn Backend>> {
        // 契约：App::new() -> zen_core::Result<Arc<App>>（docs/INTERFACES.md:136-146）
        let app: Arc<App> = App::new()?;
        zen_core::log::write("INFO", "后端为 zen-net::App（真实代理）");
        Ok(Arc::new(RealBackend { app }))
    }

    struct RealBackend {
        app: Arc<App>,
    }

    impl Backend for RealBackend {
        fn kind(&self) -> &'static str {
            "zen-net"
        }

        fn start(&self) -> BoxFut<'_, zen_core::Result<u16>> {
            Box::pin(async move { self.app.start().await })
        }

        fn stop(&self) -> BoxFut<'_, zen_core::Result<()>> {
            Box::pin(async move { self.app.stop().await })
        }

        fn reload_rules(&self) -> BoxFut<'_, zen_core::Result<()>> {
            Box::pin(async move { self.app.reload_rules().await })
        }

        fn config(&self) -> Arc<ConfigStore> {
            self.app.config().clone()
        }

        fn stats(&self) -> Arc<Stats> {
            self.app.stats().clone()
        }

        fn port(&self) -> Option<u16> {
            self.app.port()
        }

        fn ca_pem(&self) -> zen_core::Result<String> {
            self.app.ca_pem()
        }

        fn set_system_proxy(&self, enable: bool) -> BoxFut<'_, zen_core::Result<()>> {
            Box::pin(async move { self.app.set_system_proxy(enable).await })
        }

        fn check_for_update(&self) -> BoxFut<'_, zen_core::Result<zen_core::update::UpdateCheck>> {
            Box::pin(async move { self.app.check_for_update().await })
        }

        fn update_status(&self) -> Option<zen_core::update::UpdateCheck> {
            self.app.update_status()
        }

        fn on_update_policy_changed(&self) {
            self.app.ensure_update_scheduler();
        }

        fn list_update_state(&self) -> Option<ListUpdateState> {
            use zen_net::app::ListUpdateStatus;
            match self.app.list_update_status() {
                ListUpdateStatus::Idle => None,
                ListUpdateStatus::Updating => Some(ListUpdateState::Updating),
                ListUpdateStatus::Updated { rules } => Some(ListUpdateState::Updated { rules }),
        ListUpdateStatus::Failed { message, toast } => Some(ListUpdateState::Failed { message, toast }),
            }
        }

        fn sync_state(&self) -> Option<SubscriptionSyncState> {
            let st = self.app.sync_status();
            let state = SubscriptionSyncState {
                due: st.due,
                checked: st.checked,
                updated: st.updated,
                failed: st.failed,
                running: st.running,
                last_round_ms: st.last_round_ms,
            };
            if state.is_visible() {
                Some(state)
            } else {
                None
            }
        }

        fn spawn_subscription_sync(&self) {
            self.app.spawn_subscription_sync();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Arc<ConfigStore> {
        let dir = zen_core::test_support::unique_dir("gui-test");
        Arc::new(ConfigStore::load_from(&dir).expect("load config"))
    }

    fn block<F: Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(fut)
    }

    #[test]
    fn mock_start_stop_cycle() {
        let backend = MockBackend::new(config());
        assert!(!backend.stats().is_running());
        assert_eq!(backend.port(), None);

        let port = block(backend.start()).expect("start");
        assert!(port > 0, "配置 port=0 时必须由系统分配真实端口");
        assert_eq!(backend.port(), Some(port));
        assert!(backend.stats().is_running());
        // 幂等：重复 start 返回同一端口
        assert_eq!(block(backend.start()).expect("start again"), port);
        // 端口必须真的能连上（`--headless` 冒烟脚本依赖这一点）
        std::net::TcpStream::connect(("127.0.0.1", port)).expect("监听端口应可连接");

        block(backend.stop()).expect("stop");
        assert_eq!(backend.port(), None);
        assert!(!backend.stats().is_running());
        // 停止后端口必须已释放。用 bind 判定而不是 connect：
        // connect 成功也可能是并行用例抢到同一临时端口后的另一个监听者（全量并行跑时曾因此假失败），
        // 而 bind 成功只要求"该端口当前无监听者"，与本用例要断言的事实一致。
        // 防御: mock 监听线程按 20ms 轮询退出，stop() 返回与真实关闭之间存在毫秒级窗口。｜依据: crates/zen-gui/src/backend.rs:300（join 最多阻塞约 20ms 的注释）｜移除: 该轮询改为同步关闭后
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            match std::net::TcpListener::bind(("127.0.0.1", port)) {
                Ok(_) => break,
                Err(e) => {
                    if std::time::Instant::now() >= deadline {
                        panic!("停止后 1s 内端口 {port} 仍被占用：{e}");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
    }

    #[test]
    fn mock_uses_configured_port_and_counts() {
        let cfg = config();
        // 先探测一个空闲端口再写进配置，避免固定端口在开发机上被占用导致偶发失败
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("probe");
        let free_port = probe.local_addr().expect("probe addr").port();
        drop(probe);
        cfg.set_port(i32::from(free_port)).expect("set port");
        cfg.set_rules(vec!["||a.test^".into(), "||b.test^".into()])
            .expect("set rules");
        let backend = MockBackend::new(cfg);

        let port = block(backend.start()).expect("start");
        assert_eq!(port, free_port, "配置端口必须被真正监听");
        let snap = backend.stats().snapshot();
        assert_eq!(snap.rule_count, 2);
        assert!(snap.filter_list_count > 0, "默认配置自带启用的过滤列表");

        // 改规则后 reload 会刷新计数
        backend
            .config()
            .set_rules(vec!["||c.test^".into()])
            .expect("set rules");
        block(backend.reload_rules()).expect("reload");
        assert_eq!(backend.stats().snapshot().rule_count, 1);
        block(backend.stop()).expect("stop");
    }

    #[test]
    fn mock_system_proxy_and_ca_pem() {
        let backend = MockBackend::new(config());
        assert!(!backend.system_proxy_enabled());
        block(backend.set_system_proxy(true)).expect("enable");
        assert!(backend.system_proxy_enabled());
        block(backend.set_system_proxy(false)).expect("disable");
        assert!(!backend.system_proxy_enabled());

        let pem = backend.ca_pem().expect("pem");
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"), "{pem}");
        assert!(pem.trim_end().ends_with("-----END CERTIFICATE-----"), "{pem}");
    }

    #[test]
    fn mock_counts_after_log_entries() {
        let backend = MockBackend::new(config());
        block(backend.start()).expect("start");
        backend.stats().record(zen_core::types::RequestLogEntry {
            action: zen_core::types::FilterAction::Block,
            method: "GET".into(),
            url: "https://ads.test/x".into(),
            referer: String::new(),
            rules: vec!["||ads.test^".into()],
            client_name: "unknown".into(),
            client_pid: None,
            client_path: None,
            rule_sources: Vec::new(),
            timestamp_ms: 0,
        });
        let snap = backend.stats().snapshot();
        assert_eq!(snap.blocked, 1);
        assert_eq!(snap.requests_total, 1);
        assert_eq!(backend.stats().recent(10).len(), 1);
    }

    #[test]
    fn mock_has_no_list_update_progress() {
        // Mock 不联网：不得伪造"正在更新/已更新"进度（界面据此显示空状态）。
        let backend = MockBackend::new(config());
        assert_eq!(backend.list_update_state(), None);
    }
}
