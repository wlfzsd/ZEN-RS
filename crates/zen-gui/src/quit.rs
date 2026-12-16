//! `--quit` 退出通道：命名事件（复用单实例模块同款 Win32 机制，不另起 IPC）。
//!
//! 两个通道（每个实例启动时都创建，**手动重置**，进程存活期间一直存在）：
//! - **作用域通道** `<INSTANCE_ID>-quit-<数据目录作用域>`（见 [`quit_event_name`]）：只有**同数据目录**
//!   的调用方会置位它——保住"两个数据目录各跑一个实例时互不误停"（`tests/quit_hidden.rs` 的 T4）。
//! - **逐实例通道** `<INSTANCE_ID>-quit-inst-<pid>`（见 [`instance_event_name`]）：供**不带作用域**的
//!   `--quit` 使用——那种调用方不知道对方用了哪个数据目录，只能按 PID 找。
//!
//! `--quit` 的两种形态（语义差别会打印出来，不静默）：
//! - **带作用域**（命令行带 `--data-dir`，或进程环境里有 `ZEN_PLUS_DATA_DIR`）：只置位作用域事件，
//!   只停该数据目录的实例。`--data-dir` 在 `main` 里先写进 `ZEN_PLUS_DATA_DIR`，两者等价。
//! - **不带作用域**：枚举本 Windows 登录会话的进程，逐个尝试打开 `<INSTANCE_ID>-quit-inst-<pid>`；
//!   **能打开即证明它是本产品实例**（命名内核对象是我们自己建的，身份判据来自内核对象存在性，
//!   不靠进程名/映像路径匹配——别的同名程序不会有这个事件），置位并计数，最后打印"已通知 N 个实例"。
//!   ⚠️ 语义：**不带作用域的 `--quit` ＝终止本登录会话内所有数据目录的 Zen 实例**。
//!   并行冒烟/压测要互不干扰，请各自用不同 `ZEN_PLUS_DATA_DIR` 并**带作用域**地调用 `--quit`。
//!
//! 时序与退出码（`--quit` 进程自身）：
//! - 发现期：每 [`POLL_INTERVAL`] 重试一次并打印重试次数，最多 [`DISCOVERY_WAIT`]——覆盖"实例正在
//!   启动、退出事件还没建"（GUI 的事件在窗口初始化后才创建，见 `crates/zen-gui/src/app.rs` 的
//!   `attach_platform`）以及"`--quit` 比实例先起"的竞态。
//! - 一个实例都没发现 → 打印 `not running` 并返回 **0**（幂等：脚本连调两次不会因为"已经停了"而
//!   报错；2026-12-12 lead 裁决，取代 2026-12-11 的"无实例返回非 0"）。
//! - 发现了实例 → 置位后等**事件对象消失**（所有持句柄的实例都已退出/进程终止）才算成功，返回 0；
//!   超过 [`ACCEPT_LINE`]（验收线）只在 stderr 打一行警告、继续等；超过 [`QUIT_WAIT`] 仍未消失
//!   → 输出原因并返回 1（"有实例但停不下来"，不静默成功）。为什么验收线与等宽上限分开见
//!   [`QUIT_WAIT`] 的注释（实例侧有既有的慢关停路径，不在本模块写域）。
//! - 无权置位（实例以管理员或其它用户运行）→ 输出原因并返回 1。
//!
//! 作用域：作用域事件名带**数据目录作用域哈希**，因此同一 Windows 登录会话 + 同一数据目录的实例
//! 才互相可见；命名内核对象不加 `Global\` 前缀 ⇒ 天然按登录会话隔离，与单实例锁语义一致。
//!
//! 为什么不复用 `zen_net::single_instance::WakeEvent`：
//! 那个事件是**唤醒**语义——第二个实例把它置位，第一实例收到后显示窗口
//! （见 `crate::instance` 与 `crates/zen-net/src/single_instance.rs:1-12` 的模块文档）。
//! 两者行为相反（一个显示、一个退出），合用一个事件会让"再开一个实例"把窗口关掉，
//! 这正是本轮接线必须拆开的原因。
//!
//! 边界（2026-12-11 用户裁决 R2）：`--headless`（自动测试模式，见
//! `crates/zen-gui/src/main.rs` 的模块文档）同样创建退出事件并响应 `--quit`——自动化测试
//! 不应只能按 PID 强杀。并行冒烟/压测请用不同 `ZEN_PLUS_DATA_DIR` 隔离作用域，避免互相误停。

/// 接口：GUI/hidden 侧的退出事件监听器。
#[cfg(windows)]
pub use imp::QuitWatch;

/// 接口：`--quit` 命令侧的"通知已运行实例退出"。
#[cfg(windows)]
pub use imp::request_running_instance_quit;

#[cfg(not(windows))]
pub use stub::{request_running_instance_quit, QuitWatch};

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, HANDLE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
    };

    /// `--quit` 发现实例的最长等待。
    ///
    /// 为什么不是 0：实例可能**正在启动**——退出事件在窗口/后端初始化阶段才创建
    /// （GUI 见 `crates/zen-gui/src/app.rs` 的 `attach_platform`，hidden/headless 见
    /// `crates/zen-gui/src/main.rs` 的 `run_hidden`/`run_headless`），此时置位会打空。
    /// 3 秒覆盖"CLI 先起、实例后起"的实测窗口（2026-12-12 取证：竞态实例 480ms 就绪）。
    pub const DISCOVERY_WAIT: Duration = Duration::from_secs(3);

    /// 对外验收线：`--quit` 到这个时长实例应当已经消失。超过只在 stderr 打一行警告，
    /// **不**判失败（见 [`QUIT_WAIT`]）。
    pub const ACCEPT_LINE: Duration = Duration::from_secs(5);

    /// 置位之后等实例真正退出的上限（超过才按"有实例但停不下来"报错）。
    ///
    /// 为什么是 10 秒而不是验收线的 5 秒：实例的关停清理有既有慢路径——`--hidden` 退出时
    /// `set_system_proxy(false)` 要跑在 tokio 运行时上，而后台过滤列表刷新正在重建规则引擎时
    /// 两个 worker 被占满，该 future 会被饿住。2026-12-12 实测到一次 **8.0 秒**才还原系统代理
    /// （证据：`测试临时\quit_hidden_test\t4_first_*/data/logs/zen-plus-rs.log`，「收到退出指令」
    /// 与「已按快照还原用户原系统代理设置」间隔 8.0s）。那条慢路径在 zen-net，不在本模块写域；
    /// 若在这里硬判 5 秒，会把"正在正常退出"误报成"停不下来"。
    /// 实测基线（2026-12-12，正常路径）：hidden 197–913ms、GUI 976ms、托盘后 GUI 1264ms。
    pub const QUIT_WAIT: Duration = Duration::from_secs(10);

    /// 置位/探测循环的间隔：既覆盖"同作用域多个实例"与"实例刚开始轮询"的时序，也不空转吃 CPU。
    const POLL_INTERVAL: Duration = Duration::from_millis(100);

    /// 退出事件名：`<实例 id>-quit-<数据目录作用域>`（作用域通道）。
    ///
    /// 与单实例锁同源（`zen_core::constants::INSTANCE_ID`），作用域见 [`quit_event_name_for_dir`]。
    pub fn quit_event_name() -> String {
        quit_event_name_for_dir(&scope_dir())
    }

    /// 逐实例退出事件名：`<实例 id>-quit-inst-<pid>`（无作用域通道）。
    ///
    /// 名字里带 PID 是为了让"不知道对方数据目录"的 `--quit` 能按 PID 精确找到实例；
    /// 前缀与作用域通道共用 `INSTANCE_ID`，但与 `<id>-quit-<16 位哈希>` 不会撞名。
    pub(crate) fn instance_event_name(pid: u32) -> String {
        format!("{}-quit-inst-{pid}", zen_core::constants::INSTANCE_ID)
    }

    /// 解析当前进程的数据目录（只读，不创建目录；`--quit` 是轻量命令，不落盘）。
    fn scope_dir() -> PathBuf {
        // 防御: --quit 是轻量命令、不创建数据目录；解析失败时按空路径算作用域，
        // 保证同一环境下实例与 CLI 得到同一事件名（否则 --quit 恒报无实例）。
        // 依据: crates/zen-gui/src/quit.rs:70-72｜移除: zen_core::paths::data_dir_path
        // 改为不失败接口，或 --quit 也执行数据目录初始化后。
        zen_core::paths::data_dir_path().unwrap_or_default()
    }

    /// 退出事件名（可注入目录，便于单测钉住作用域语义）。
    pub(crate) fn quit_event_name_for_dir(dir: &Path) -> String {
        format!(
            "{}-quit-{:016x}",
            zen_core::constants::INSTANCE_ID,
            scope_hash(dir)
        )
    }

    /// 数据目录作用域哈希（FNV-1a 64，纯 std、跨进程/跨版本稳定）。
    ///
    /// 归一化：能 canonicalize 就先规范化（消除 `.`/`..`/大小写/短路径差异）；否则退回
    /// 原始路径的字符串形态。统一小写并按反斜杠归一——Windows 路径大小写不敏感，
    /// 保证"同一数据目录"在实例进程与 `--quit` 进程里得到同一个名字。
    fn scope_hash(dir: &Path) -> u64 {
        let canonical = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let text = canonical
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in text.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    /// 显式作用域：`--data-dir`（`main` 已写进环境）或 `ZEN_PLUS_DATA_DIR`；空值视为没有。
    ///
    /// 没有显式作用域时才走"逐实例通道"——那是"停下来一把"的语义，不能当成默认行为静默发生。
    fn explicit_scope() -> Option<PathBuf> {
        std::env::var_os("ZEN_PLUS_DATA_DIR")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }

    /// 数据目录的可读形态（消息里告诉用户"按哪个目录找的"）。
    fn scope_label(dir: &Path) -> String {
        zen_core::paths::display(dir)
    }

    /// Rust 字符串 → 以 NUL 结尾的 UTF-16（Win32 的 `LPCWSTR`）。
    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// 创建或打开命名事件（**手动重置**：一旦置位就保持置位，直到所有持句柄的实例退出、对象销毁）。
    ///
    /// 手动重置而不是自动重置：`--quit` 的停止判据是"事件对象消失"，需要"置位状态在整个退出
    /// 过程中一直可见"——自动重置会被某个实例一消费就复位，同一作用域里后轮询的实例可能漏掉。
    fn create_event(name: &str) -> Result<HANDLE, String> {
        let wide_name = wide(name);
        // SAFETY: 名称以 NUL 结尾且缓冲区在调用期间存活；失败只读错误码，不解引用任何指针。
        let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, wide_name.as_ptr()) };
        if handle.is_null() {
            // SAFETY: GetLastError 无参数、只读当前线程的错误码。
            let code = unsafe { GetLastError() };
            return Err(format!("创建退出事件失败（{name}）：Win32 错误码 {code}"));
        }
        Ok(handle)
    }

    /// 非阻塞查一次事件状态（0 毫秒超时＝只查不阻塞）。
    fn is_signaled(handle: HANDLE) -> bool {
        // SAFETY: 句柄由 create_event 返回且直到 Drop 才关闭；超时 0 毫秒不阻塞。
        // 先绑定结果再比较：`unsafe { … } == x` 会被解析成"块语句 + 比较"，编译不过。
        let result = unsafe { WaitForSingleObject(handle, 0) };
        result == WAIT_OBJECT_0
    }

    /// GUI/hidden 侧持有的退出事件（两个通道各一个句柄，进程存活期间一直存在）。
    pub struct QuitWatch {
        /// 作用域通道句柄。
        scoped: HANDLE,
        /// 逐实例通道句柄（`<INSTANCE_ID>-quit-inst-<pid>`）。
        instance: HANDLE,
    }

    // 依据: crates/zen-gui/src/quit.rs 的用法（GuiApp 在绘制线程持有、run_hidden 在
    // tokio 循环里持有；置位方是另一个进程）。
    // 句柄本身跨线程安全，与 crates/zen-net/src/single_instance.rs:60-64 的声明保持一致。
    unsafe impl Send for QuitWatch {}
    unsafe impl Sync for QuitWatch {}

    impl QuitWatch {
        /// 创建（或打开已存在的）两个命名退出事件。**必须在实例启动时调用一次**：
        /// 事件存在与否就是 `--quit` 判断"有没有实例在跑"的依据。
        pub fn create() -> Result<Self, String> {
            let scoped = create_event(&quit_event_name())?;
            match create_event(&instance_event_name(std::process::id())) {
                Ok(instance) => Ok(Self { scoped, instance }),
                Err(err) => {
                    // SAFETY: scoped 由上面 create_event 返回、尚未交给任何人，只在这里关闭一次。
                    unsafe { CloseHandle(scoped) };
                    Err(err)
                }
            }
        }

        /// 非阻塞轮询：`true` ＝收到退出请求（任一通道被置位）。
        pub fn poll(&self) -> bool {
            is_signaled(self.scoped) || is_signaled(self.instance)
        }
    }

    impl Drop for QuitWatch {
        fn drop(&mut self) {
            // SAFETY: 两个句柄都只在这里关闭一次（create 失败时不会构造 Self）。
            unsafe {
                CloseHandle(self.scoped);
                CloseHandle(self.instance);
            }
        }
    }

    /// `--quit` 的实现：通知正在运行的实例退出，并等它们真的退出。
    ///
    /// 返回值即进程退出码：
    /// - 0＝信号已送达且事件对象消失（实例已退出），或**本来就没有实例**（幂等，打印 `not running`）；
    /// - 1＝拒绝访问、置位失败、枚举失败或超时未退出（原因写到 stderr）。
    pub fn request_running_instance_quit() -> i32 {
        match explicit_scope() {
            Some(dir) => {
                let name = quit_event_name_for_dir(&dir);
                let label = scope_label(&dir);
                run_scoped(&name, &label)
            }
            None => run_all_instances(),
        }
    }

    /// 带作用域：只停该数据目录的实例（T4 语义不变）。
    fn run_scoped(name: &str, label: &str) -> i32 {
        let wide_name = wide(name);
        let started = Instant::now();
        let discovery_deadline = started + DISCOVERY_WAIT;
        let mut signaled_at: Option<Instant> = None;
        let mut retries: u32 = 0;
        let mut warned = false;
        let mut attempts: u32 = 0;
        loop {
            attempts += 1;
            match open_and_set(&wide_name) {
                Ok(true) => {
                    if signaled_at.is_none() {
                        signaled_at = Some(Instant::now());
                        eprintln!("[已通知] 数据目录作用域的 Zen 实例（{name}）");
                    }
                }
                Ok(false) => match signaled_at {
                    // 循环置位后事件对象消失＝所有持有句柄的实例都已退出（进程终止）。
                    Some(_) => {
                        println!("已停止运行中的 Zen 实例（数据目录：{label}）");
                        print_summary(&format!("已停止 1 个实例（{label}）"), attempts, started.elapsed());
                        return 0;
                    }
                    None => {
                        if Instant::now() >= discovery_deadline {
                            println!("not running");
                            eprintln!(
                                "[说明] {DISCOVERY_WAIT:?} 内未发现正在运行的 Zen 实例（按数据目录查找：{label}；已重试 {retries} 次）"
                            );
                            print_summary("未发现实例（not running）", attempts, started.elapsed());
                            return 0;
                        }
                        retries += 1;
                        report_retry(retries);
                    }
                },
                Err(code) if code == ERROR_ACCESS_DENIED => {
                    eprintln!(
                        "[错误] 发现运行中的 Zen 实例，但无权发送退出指令（Win32 错误码 {code}；实例可能以管理员身份或其它用户运行）"
                    );
                    return 1;
                }
                Err(code) => {
                    eprintln!("[错误] 发送退出指令失败（数据目录：{label}）：Win32 错误码 {code}");
                    return 1;
                }
            }
            if let Some(at) = signaled_at {
                if at.elapsed() >= QUIT_WAIT {
                    eprintln!(
                        "[错误] 实例仍在运行：已发送退出指令，但超过 {QUIT_WAIT:?} 仍未退出（可能正在关闭或已无响应）"
                    );
                    return 1;
                }
                warn_over_accept_line(at, &mut warned);
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    /// 不带作用域：按 PID 逐实例置位（语义＝停掉本登录会话内所有数据目录的实例）。
    fn run_all_instances() -> i32 {
        let started = Instant::now();
        let discovery_deadline = started + DISCOVERY_WAIT;
        let own_pid = std::process::id();
        let mut targets: Vec<u32> = Vec::new();
        let mut gone: Vec<u32> = Vec::new();
        let mut signaled_at: Option<Instant> = None;
        let mut retries: u32 = 0;
        let mut warned = false;
        let mut attempts: u32 = 0;
        loop {
            attempts += 1;
            let pids = match toolhelp::snapshot_pids() {
                Ok(pids) => pids,
                Err(code) => {
                    eprintln!("[错误] 枚举进程失败，无法查找正在运行的实例：Win32 错误码 {code}");
                    return 1;
                }
            };
            // 1) 发现新目标：能打开 `<id>-quit-inst-<pid>` 就证明该 PID 是本产品实例。
            for pid in pids {
                if pid == own_pid || targets.contains(&pid) {
                    continue;
                }
                let name = instance_event_name(pid);
                let wide_name = wide(&name);
                match open_and_set(&wide_name) {
                    Ok(true) => {
                        if signaled_at.is_none() {
                            signaled_at = Some(Instant::now());
                        }
                        targets.push(pid);
                        eprintln!("[已通知] pid {pid}（{name}）");
                    }
                    Ok(false) => {}
                    Err(code) if code == ERROR_ACCESS_DENIED => {
                        eprintln!(
                            "[错误] 发现 PID {pid} 持有 Zen 退出事件，但无权置位（Win32 错误码 {code}；实例可能以管理员或其它用户运行）"
                        );
                        return 1;
                    }
                    Err(code) => {
                        eprintln!("[错误] 置位 PID {pid} 的退出事件失败：Win32 错误码 {code}");
                        return 1;
                    }
                }
            }
            // 2) 复检：仍持有事件的对象再置位一次（覆盖"刚启动、还没轮询到"的实例）；
            //    事件对象消失＝该实例已退出（事件在进程终止时才销毁，与 PID 复用无关）。
            for pid in targets.iter().copied() {
                if gone.contains(&pid) {
                    continue;
                }
                let name = instance_event_name(pid);
                let wide_name = wide(&name);
                match open_and_set(&wide_name) {
                    Ok(true) => {}
                    Ok(false) => gone.push(pid),
                    Err(code) if code == ERROR_ACCESS_DENIED => {}
                    Err(code) => {
                        eprintln!("[错误] 复检 PID {pid} 的退出事件失败：Win32 错误码 {code}");
                        return 1;
                    }
                }
            }
            // 3) 收口判定。
            if !targets.is_empty() && gone.len() >= targets.len() {
                let notified = targets.len();
                println!(
                    "已停止运行中的 Zen 实例：已通知 {} 个实例（本 Windows 登录会话内所有数据目录）",
                    notified
                );
                print_summary(&format!("已停止 {notified} 个实例"), attempts, started.elapsed());
                return 0;
            }
            if targets.is_empty() {
                if Instant::now() >= discovery_deadline {
                    println!("not running");
                    eprintln!(
                        "[说明] {DISCOVERY_WAIT:?} 内未发现正在运行的 Zen 实例（已重试 {retries} 次；不带作用域的 --quit 会终止本登录会话内所有数据目录的实例）"
                    );
                    print_summary("未发现实例（not running）", attempts, started.elapsed());
                    return 0;
                }
                retries += 1;
                report_retry(retries);
            } else if let Some(at) = signaled_at {
                if at.elapsed() >= QUIT_WAIT {
                    let stuck: Vec<u32> = targets
                        .iter()
                        .copied()
                        .filter(|pid| !gone.contains(pid))
                        .collect();
                    eprintln!(
                        "[错误] 仍有 {} 个实例超过 {QUIT_WAIT:?} 未退出（PID：{stuck:?}；可能正在关闭或已无响应）",
                        stuck.len()
                    );
                    return 1;
                }
                warn_over_accept_line(at, &mut warned);
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    /// 发现期内的重试提示：第 1 次必打，之后每 10 次打一行。
    ///
    /// 为什么不是每 100ms 一行：发现期 3 秒会打 30 行，把 stderr 刷满，真正有用的
    /// 「[说明] … 按数据目录查找：<路径>」被顶走（2026-12-12 实测 30 行刷屏）。
    fn report_retry(retries: u32) {
        if retries == 1 || retries % 10 == 0 {
            eprintln!(
                "[重试 {retries}] 未发现运行中的 Zen 实例，继续等待（每 {:?} 一次，发现期 {:?}）",
                POLL_INTERVAL, DISCOVERY_WAIT
            );
        }
    }

    /// 收尾汇总：一条就能看出有没有发生过重试、总共试了几次、花了多久、结果是什么。
    ///
    /// 为什么要有它：重试提示已降频（第 1 次＋每 10 次），日志里看不出"到底重试没重试、
    /// 几次、多久"——这一行把三个数补回来（2026-12-12 lead 要求）。
    fn print_summary(result: &str, attempts: u32, elapsed: Duration) {
        println!(
            "[汇总] 结果={result}；总尝试 {attempts} 次；耗时 {}ms",
            elapsed.as_millis()
        );
    }

    /// 超过验收线只在 stderr 打一次警告，不判失败（慢路径的来历见 [`QUIT_WAIT`] 的注释）。
    fn warn_over_accept_line(signaled_at: Instant, warned: &mut bool) {
        if *warned || signaled_at.elapsed() < ACCEPT_LINE {
            return;
        }
        *warned = true;
        eprintln!(
            "[警告] 已超过 {ACCEPT_LINE:?} 验收线，实例仍在退出清理中（继续等到 {QUIT_WAIT:?} 上限；慢路径见 quit.rs 的 QUIT_WAIT 注释）"
        );
    }

    /// 打开事件并置位一次：`Ok(true)`＝事件存在且已置位；`Ok(false)`＝事件不存在（没有该实例）。
    fn open_and_set(name: &[u16]) -> Result<bool, u32> {
        // SAFETY: 名称以 NUL 结尾且缓冲区在调用期间存活；失败由下面的 is_null 分支处理。
        let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
        if handle.is_null() {
            // SAFETY: GetLastError 无参数、只读当前线程的错误码。
            let code = unsafe { GetLastError() };
            if code == ERROR_FILE_NOT_FOUND {
                return Ok(false);
            }
            return Err(code);
        }
        // SAFETY: 句柄由 OpenEventW 返回且具备 EVENT_MODIFY_STATE；置位后立刻关闭。
        let ok = unsafe { SetEvent(handle) };
        // SAFETY: 紧接 SetEvent 后读取 last error（失败原因只在这里用）。
        let code = unsafe { GetLastError() };
        // SAFETY: 同一句柄只关闭这一次。
        unsafe { CloseHandle(handle) };
        if ok == 0 {
            return Err(code);
        }
        Ok(true)
    }

    /// 进程枚举（只给"不带作用域"的 `--quit` 用）。
    ///
    /// 为什么在本地声明这三个 kernel32 符号、而不走
    /// `windows_sys::Win32::System::Diagnostics::ToolHelp`：那个特性没有在
    /// `crates/zen-gui/Cargo.toml` 里启用，zen-gui 只是**被动**从 `zen-net` 的特性合并里拿到它；
    /// `crates/zen-gui/Cargo.toml` 不在本次改动的写域内，而 `--no-default-features`（Mock 后端、
    /// 没有 `zen-net`）构建里那句特性合并会消失——用 `cfg` 门控的话，这条通道会在那种构建里
    /// **静默失效**。本地声明三个符号（签名与 SDK 头一致）可在所有构建里用。
    /// 见 `docs/QUIT_CHANNEL_FIX.md` §3“被否方案与被否实现”。
    mod toolhelp {
        use std::ffi::c_void;

        use windows_sys::Win32::Foundation::GetLastError;

        /// `TH32CS_SNAPPROCESS`
        const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
        /// `MAX_PATH`
        const MAX_PATH: usize = 260;

        /// `PROCESSENTRY32W`：字段顺序/宽度与 SDK 头一致（`#[repr(C)]` 按 C ABI 排布）。
        // 布局必须与 SDK 逐字段一致；只有 `dw_size` 与 `th32_process_id` 被本模块读取。
        #[allow(dead_code)]
        #[repr(C)]
        struct ProcessEntry32W {
            dw_size: u32,
            cnt_usage: u32,
            th32_process_id: u32,
            th32_default_heap_id: usize,
            th32_module_id: u32,
            cnt_threads: u32,
            th32_parent_process_id: u32,
            pc_pri_class_base: i32,
            dw_flags: u32,
            sz_exe_file: [u16; MAX_PATH],
        }

        #[link(name = "kernel32")]
        extern "system" {
            #[link_name = "CreateToolhelp32Snapshot"]
            fn create_snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
            #[link_name = "Process32FirstW"]
            fn process_first(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
            #[link_name = "Process32NextW"]
            fn process_next(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
            #[link_name = "CloseHandle"]
            fn close_snapshot(handle: *mut c_void) -> i32;
        }

        /// 快照里所有进程的 PID。失败返回 Win32 错误码。
        pub fn snapshot_pids() -> Result<Vec<u32>, u32> {
            let mut pids = Vec::new();
            // SAFETY: 句柄由 CreateToolhelp32Snapshot 返回、只在本函数内使用并在返回前关闭；
            // entry 是本函数栈上的缓冲区，只把可变指针交给 syscall，调用期间一直存活。
            unsafe {
                let snapshot = create_snapshot(TH32CS_SNAPPROCESS, 0);
                // INVALID_HANDLE_VALUE（-1）在 SDK 里就是失败返回；这里按指针全 1 判断。
                if snapshot as usize == usize::MAX {
                    return Err(GetLastError());
                }
                // SAFETY: PROCESSENTRY32W 全字段是整数与 u16 数组，全零是合法初值。
                let mut entry: ProcessEntry32W = std::mem::zeroed();
                entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
                let mut ok = process_first(snapshot, &mut entry) != 0;
                while ok {
                    pids.push(entry.th32_process_id);
                    ok = process_next(snapshot, &mut entry) != 0;
                }
                // SAFETY: 同一句柄只关闭这一次（上面分支没有提前 return 时才会走到这里）。
                close_snapshot(snapshot);
            }
            Ok(pids)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn quit_event_name_is_scoped_and_stable() {
            let a = PathBuf::from(r"C:\some\dir\ZenData");
            let b = PathBuf::from(r"C:\some\dir\OtherData");
            let same_dir = quit_event_name_for_dir(&a);
            // 同一路径的不同写法（大小写/分隔符）必须得到同一事件名，否则实例与 --quit
            // 在不同工作目录/书写习惯下会互相看不见。
            assert_eq!(same_dir, quit_event_name_for_dir(&PathBuf::from(r"c:/SOME/DIR/zendata")));
            assert_ne!(same_dir, quit_event_name_for_dir(&b), "不同数据目录必须落在不同事件名上");
            assert_eq!(
                same_dir,
                quit_event_name_for_dir(&PathBuf::from(r"C:\some\dir\ZenData\")),
                "尾部分隔符不应改变作用域"
            );
            let prefix = format!("{}-quit-", zen_core::constants::INSTANCE_ID);
            assert!(same_dir.starts_with(&prefix), "事件名必须以实例 id 开头：{same_dir}");
            let suffix = same_dir.strip_prefix(&prefix).expect("suffix");
            assert_eq!(suffix.len(), 16, "作用域哈希固定 16 位十六进制：{suffix}");
            assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()), "作用域哈希必须是十六进制：{suffix}");
            // 命名内核对象长度远小于 128，留出余量即可。
            assert!(same_dir.len() <= 96, "事件名过长：{}", same_dir.len());
        }

        #[test]
        fn quit_event_name_uses_current_data_dir_env() {
            // 环境变量是进程级全局状态，本用例只做"同名函数两次调用稳定"的弱断言，
            // 不 set/remove 变量，避免与同进程其它单测并行互踩；作用域语义由纯函数用例覆盖。
            let first = quit_event_name();
            let second = quit_event_name();
            assert_eq!(first, second, "同一进程内事件名必须稳定");
            assert!(first.starts_with(zen_core::constants::INSTANCE_ID));
        }

        #[test]
        fn instance_event_name_is_per_pid_and_distinct_from_scope() {
            let first = instance_event_name(4321);
            let second = instance_event_name(8765);
            let prefix = format!("{}-quit-inst-", zen_core::constants::INSTANCE_ID);
            assert!(first.starts_with(&prefix), "逐实例事件名格式：{first}");
            assert_eq!(first, format!("{prefix}4321"), "逐实例事件名必须带上 PID");
            assert_ne!(first, second, "不同 PID 必须落在不同事件名上");
            assert_ne!(
                first,
                quit_event_name_for_dir(&PathBuf::from(r"C:\some\dir\ZenData")),
                "作用域通道与逐实例通道不能同名"
            );
            assert!(first.len() <= 96, "事件名过长：{}", first.len());
        }

        #[test]
        fn quit_watch_create_is_idempotent() {
            // 同名事件重复创建＝打开已存在的对象（同数据目录多实例、单测反复跑都走这条路）。
            let first = QuitWatch::create().expect("创建退出事件");
            let second = QuitWatch::create().expect("重复创建退出事件应打开已存在的对象");
            drop((first, second));
        }
    }
}

#[cfg(not(windows))]
mod stub {
    /// GUI/hidden 侧的退出事件监听器（非 Windows 的空实现）。
    pub struct QuitWatch;

    impl QuitWatch {
        pub fn create() -> Result<Self, String> {
            Err("退出通道只在 Windows 上可用".to_string())
        }

        pub fn poll(&self) -> bool {
            false
        }
    }

    pub fn request_running_instance_quit() -> i32 {
        eprintln!("[错误] --quit 只在 Windows 上可用");
        2
    }
}
