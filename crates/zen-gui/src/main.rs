#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! zen-plus-rs 桌面入口：**单进程**（代理 + 界面），界面用 egui/glow，不依赖 WebView2/Edge。
//!
//! 进程结构（内存最小化的关键：不额外拉起浏览器/WebView 进程）：
//! - 主线程：eframe/winit 事件循环，绘制界面；
//! - 同一进程内：tokio 多线程运行时（2 个 worker），跑代理与所有异步任务；
//! - 两边共用 `Backend`（配置/统计）与一个消息队列，无 IPC、无序列化。
//!
//! 命令行参数（对齐 Go 侧 `main.go` + 需求补充）：
//! - `--start`        开窗后立即启动代理
//! - `--hidden`       不显示窗口，只跑代理 + 系统代理（Ctrl+C 或 --quit 退出）
//! - `--headless`     完全不初始化界面，只跑代理（自动测试用；Ctrl+C 或 --quit 退出）
//! - `--port N`       覆盖配置里的代理端口（0 = 自动）
//! - `--dump-rules FILE` 规则装载后把规则集指纹 JSON 写到 FILE 并立即退出（不初始化界面、
//!                    不监听端口；采集通道，字段口径见 `docs/DECISION_HASH_GUARD.md` §0.2）
//! - `--data-dir DIR` 覆盖数据目录（等价 `ZEN_PLUS_DATA_DIR`；规则在其 filters 子目录下）
//! - `--uninstall-ca` 卸载根证书后退出
//! - `--ca-status`    打印根证书安装状态后退出（0=已安装 / 1=未安装 / 2=读取失败）
//! - `--restore-system` 还原系统代理（有快照按快照还原，无快照清 Zen PAC 残迹）后退出
//! - `--quit`         通知运行中的实例退出（GUI、--hidden 与 --headless 一致）：带 `--data-dir`/
//!                    `ZEN_PLUS_DATA_DIR` 时只停该数据目录的实例；两个都不带＝停本登录会话内
//!                    所有数据目录的实例。没有实例＝打印 `not running` 并返回 0（幂等）；
//!                    有实例但 5 秒内停不下来＝返回非 0。详见 `crate::quit` 的模块文档
//! - 环境变量         数据/配置目录走 `ZEN_PLUS_DATA_DIR`/`ZEN_PLUS_CONFIG_DIR`（进程级）；
//!                    `--ca-dir` 单列旗标是因为共享 CA 需跨实例精确指定，两者不必对称
//! - 单实例           GUI 模式启动时抢命名互斥量（`src/instance.rs`）；已有实例则唤醒它的
//!                    窗口，本进程退出（`--headless/--hidden/--uninstall-ca` 不抢锁，保持可多开）
//! - `--version`/`-v` 打印版本后退出
//! - `--help`/`-h`    打印帮助

mod app;
mod backend;
mod fonts;
mod i18n;
mod instance;
mod open_url;
mod quit;
mod sysints;
mod theme;
mod tray;
mod tray_show;
mod ui;

/// 控制台挂载：release 版是 Windows 子系统（GUI），双击/Start-Process 启动默认**没有**控制台，
/// 不会再多一个黑窗。只有需要控制台输出的模式（`--headless/--hidden/--version/--help/--quit/
/// --autostart/--uninstall-ca` 与参数错误）才在运行时挂控制台：
/// 先 `AttachConsole(ATTACH_PARENT_PROCESS)` 继承父进程控制台，失败再 `AllocConsole()` 新建，
/// 再把 stdout/stderr 重绑到 `CONOUT$`，让 `println!/eprintln!`（含 `--headless` 的
/// `listening on 127.0.0.1:N`）有句柄可写。GUI 模式不挂控制台：日志走 `data\logs`。
/// 注意：调用必须早于第一次 `println!/eprintln!`（Rust 的 stdio 句柄首次使用时缓存）。
#[cfg(windows)]
mod console {
    use windows_sys::Win32::Foundation::{
        GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileType, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_CHAR, FILE_TYPE_DISK,
        FILE_TYPE_PIPE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Console::{
        AllocConsole, AttachConsole, GetConsoleMode, GetConsoleWindow, GetStdHandle, SetStdHandle,
        ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };

    /// 挂控制台并把 stdout/stderr 绑到可用句柄（幂等：已有控制台时只做重绑检查）。
    pub fn attach() {
        unsafe {
            // 已有控制台（debug 构建、从终端直接运行）不再重复挂载，否则会多开一个窗口。
            if GetConsoleWindow().is_null() {
                if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
                    // 防御: 父进程没有控制台（双击/计划任务）时新开一个，失败也不阻断启动 | 依据: crates/zen-gui/src/main.rs:197-200 的 console_output_wanted 决定哪些模式需要控制台 | 移除: 需要控制台输出的模式不再存在时
                    let _ = AllocConsole();
                }
            }
            for which in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                if needs_rebind(GetStdHandle(which)) {
                    let conout = open_conout();
                    // 防御: CONOUT$ 打不开时保留原句柄（不 panic、不改写）| 依据: crates/zen-gui/src/main.rs:93 的 open_conout 失败返回 INVALID_HANDLE_VALUE | 移除: 句柄重绑改为必需且失败即退出时
                    if !conout.is_null() && conout != INVALID_HANDLE_VALUE {
                        let _ = SetStdHandle(which, conout);
                    }
                }
            }
        }
    }

    /// 句柄是否不可用：空/失效句柄，或"看着是控制台句柄但进程还没挂上控制台"（GetConsoleMode 失败）。
    /// 管道/文件句柄（脚本重定向）一律保留，不能把调用方要抓的输出抢成 CONOUT$。
    fn needs_rebind(handle: HANDLE) -> bool {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return true;
        }
        unsafe {
            match GetFileType(handle) {
                FILE_TYPE_CHAR => {
                    let mut mode = 0u32;
                    GetConsoleMode(handle, &mut mode) == 0
                }
                FILE_TYPE_DISK | FILE_TYPE_PIPE => false,
                _ => true,
            }
        }
    }

    fn open_conout() -> HANDLE {
        let mut name: Vec<u16> = "CONOUT$".encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            CreateFileW(
                name.as_mut_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        }
    }
}

#[cfg(not(windows))]
mod console {
    pub fn attach_if_needed(_args: &[String]) {}
    pub fn attach() {}
}

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use backend::Backend;

const USAGE: &str = "\
用法：zen-plus-rs [选项]

  --start           开窗后立即启动代理
  --hidden          不显示窗口，只跑代理 + 系统代理（Ctrl+C 或 --quit 退出）
  --headless        完全不初始化界面，只跑代理（供自动测试；Ctrl+C 或 --quit 退出）
  --debug-instance  调试模式（GUI 模式，不弹额外控制台）：跳过单实例互斥，绝不唤醒/激活/弹起
                    已运行实例，可与其它实例并存；启动日志写明“调试模式：…”。用于隔离验证：
                    搭配 --data-dir <独立目录>（必要时 --port 0）；正常启动不要带此旗标
  --port N          覆盖配置里的代理端口（0 = 自动）
  --ca-dir DIR      覆盖共享 CA 目录（默认 %LocalAppData%\\Zen\\ca；所有实例共用）
  --dump-rules FILE 规则装载后把规则集指纹 JSON 写到 FILE 并立即退出（不建界面、不占端口）
  --data-dir DIR    覆盖数据目录（规则在其 filters 子目录；等价 ZEN_PLUS_DATA_DIR）
  --uninstall-ca    卸载根证书后退出
  --install-ca      安装根证书后退出（当前用户根证书库；幂等：已存在不重复写入）
  --ca-status       打印根证书安装状态后退出（0=已安装 / 1=未安装 / 2=读取失败）
  --restore-system  还原系统代理后退出（有快照=按快照还原；无快照=清 Zen PAC 残迹）
                    输出 restored=snapshot|cleared|nothing，退出码 0=成功 / 1=失败
  --autostart MODE  开机自启：on | off | status（status 打印 enabled=0/1）
  --quit            通知运行中的实例退出（GUI、--hidden 与 --headless 一致）
                    带 --data-dir / ZEN_PLUS_DATA_DIR：只停该数据目录的实例
                    两个都不带：停本 Windows 登录会话内所有数据目录的实例
                    没有实例＝打印 not running 并 exit 0（幂等，连调两次都是 0）
                    有实例但 5 秒内停不下来＝exit 1（不静默成功）
  --version, -v     打印版本后退出
  --help, -h        打印本帮助

环境变量（进程级，供隔离测试；没有对应命令行旗标）：
  ZEN_PLUS_DATA_DIR    数据目录（缓存/日志/快照）
  ZEN_PLUS_CONFIG_DIR  配置目录
  ZEN_PLUS_CA_DIR      等价 --ca-dir（共享 CA 目录；需跨实例精确指定时才用旗标）
  ZEN_DUMP_RULES       等价 --dump-rules FILE（守门测试用文件通道；命令行优先）

注意：界面与代理在同一进程内，不依赖 WebView2/Edge/外部浏览器。";

#[derive(Debug, Default)]
struct Options {
    start: bool,
    hidden: bool,
    headless: bool,
    /// `--debug-instance`：调试/隔离测试实例（跳过单实例互斥，不唤醒已运行实例）。
    debug_instance: bool,
    uninstall_ca: bool,
    install_ca: bool,
    ca_status: bool,
    restore_system: bool,
    autostart: Option<String>,
    quit: bool,
    version: bool,
    help: bool,
    port: Option<i32>,
    ca_dir: Option<String>,
    dump_rules: Option<String>,
    data_dir: Option<String>,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut opts = Options::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--start" => opts.start = true,
            "--hidden" => opts.hidden = true,
            "--headless" => opts.headless = true,
            "--debug-instance" => opts.debug_instance = true,
            "--uninstall-ca" => opts.uninstall_ca = true,
            "--install-ca" => opts.install_ca = true,
            "--ca-status" => opts.ca_status = true,
            "--restore-system" => opts.restore_system = true,
            "--autostart" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--autostart 缺少参数（on | off | status）".to_string())?;
                let mode = raw.to_ascii_lowercase();
                if !matches!(mode.as_str(), "on" | "off" | "status") {
                    return Err(format!("--autostart 参数只能是 on/off/status：{raw}"));
                }
                opts.autostart = Some(mode);
            }
            "--quit" => opts.quit = true,
            "--version" | "-v" => opts.version = true,
            "--help" | "-h" => opts.help = true,
            "--port" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--port 缺少参数（例如 --port 8080）".to_string())?;
                let port: i32 = raw
                    .parse()
                    .map_err(|_| format!("--port 参数不是整数：{raw}"))?;
                if !(0..=65535).contains(&port) {
                    return Err(format!("--port 超出范围（0-65535）：{port}"));
                }
                opts.port = Some(port);
            }
            "--ca-dir" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--ca-dir 缺少参数（例如 --ca-dir D:\\ZenCA）".to_string())?;
                if raw.trim().is_empty() {
                    return Err("--ca-dir 参数不能为空".to_string());
                }
                opts.ca_dir = Some(raw.clone());
            }
            "--dump-rules" => {
                i += 1;
                let raw = args.get(i).ok_or_else(|| {
                    "--dump-rules 缺少参数（例如 --dump-rules rules.json）".to_string()
                })?;
                if raw.trim().is_empty() {
                    return Err("--dump-rules 参数不能为空".to_string());
                }
                opts.dump_rules = Some(raw.clone());
            }
            "--data-dir" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--data-dir 缺少参数（例如 --data-dir D:\\ZenData）".to_string())?;
                if raw.trim().is_empty() {
                    return Err("--data-dir 参数不能为空".to_string());
                }
                opts.data_dir = Some(raw.clone());
            }
            other => return Err(format!("未知参数：{other}")),
        }
        i += 1;
    }
    if opts.hidden && opts.headless {
        return Err("--hidden 与 --headless 不能同时使用".to_string());
    }
    Ok(opts)
}

/// 该命令行是否需要控制台输出：GUI 模式（无参数 / `--start` / `--debug-instance` / `--port N` /
/// 路径类覆盖 `--ca-dir`、`--data-dir`）不需要，界面日志写 `data\logs`；其余开关（`--headless/
/// --hidden/--version/--help/--quit/--autostart/--uninstall-ca/--install-ca/--dump-rules`）以及
/// 未知/拼错参数都需要，才能把结果与错误显示出来。
/// `--debug-instance` 归 GUI 模式：不额外弹控制台，其“调试模式…”行写隔离数据目录的日志文件。
fn console_output_wanted(args: &[String]) -> bool {
    args.iter()
        .any(|arg| {
            arg.starts_with('-')
                && !matches!(
                    arg.as_str(),
                    "--start" | "--debug-instance" | "--port" | "--ca-dir" | "--data-dir"
                )
        })
}

/// `--dump-rules` 的环境变量通道（守门测试免传参用）。
const ENV_DUMP_RULES: &str = "ZEN_DUMP_RULES";

/// dump 目标：命令行参数 > 环境变量 `ZEN_DUMP_RULES`（空值按未设置处理）。
fn dump_rules_target(opts: &Options, env_value: Option<String>) -> Option<std::path::PathBuf> {
    if let Some(path) = opts.dump_rules.as_deref() {
        return Some(std::path::PathBuf::from(path));
    }
    env_value
        .filter(|value| !value.trim().is_empty())
        .map(std::path::PathBuf::from)
}

/// `--dump-rules <path>`：装载规则 → 写规则集指纹 JSON → 打印机读摘要并返回退出码。
///
/// 只读规则缓存目录，不建 tokio 运行时、不初始化日志、不抢单实例锁、不监听端口；退出码
/// 0＝成功 / 1＝装载或写盘失败（错误原文走 stderr，不做兜底静默）。
#[cfg(feature = "real-backend")]
fn run_dump_rules(path: &std::path::Path) -> i32 {
    let started = std::time::Instant::now();
    let filters_dir = match zen_core::paths::data_dir_path() {
        Ok(dir) => dir.join("filters"),
        Err(err) => {
            eprintln!("[错误] 解析数据目录失败：{err}");
            return 1;
        }
    };
    let dump = match zen_filter::rules_dump::dump_rules_from_cache_dir(&filters_dir) {
        Ok(dump) => dump,
        Err(err) => {
            eprintln!("[错误] 规则装载/指纹生成失败：{err}");
            eprintln!(
                "提示：规则缓存目录={}；用 --data-dir 或 ZEN_PLUS_DATA_DIR 指定数据目录",
                filters_dir.display()
            );
            return 1;
        }
    };
    let json = zen_filter::rules_dump::dump_rules_to_json(&dump);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(err) = std::fs::create_dir_all(parent) {
                eprintln!("[错误] 创建 dump 输出目录失败（{}）：{err}", parent.display());
                return 1;
            }
        }
    }
    if let Err(err) = std::fs::write(path, json) {
        eprintln!("[错误] 写 dump JSON 失败（{}）：{err}", path.display());
        return 1;
    }
    let elapsed_ms = started.elapsed().as_millis();
    // 机读行：脚本按前缀抓取，格式固定（与 hash_matrix.py / 守门测试对拍）。
    println!("rules_hash={}", dump.rules_hash);
    println!("rule_texts={}", dump.rule_texts);
    println!(
        "parsed={} finalize={} badfilter={} dedup={} inert={} parse_errors={}",
        dump.parsed, dump.finalize, dump.badfilter, dump.dedup, dump.inert, dump.parse_errors
    );
    println!("lists={}", dump.lists.len());
    for list in &dump.lists {
        println!("list {} entries={} hash={}", list.id, list.entries, list.hash);
    }
    println!("engine_version={}", dump.engine_version);
    println!("dump={}", path.display());
    println!("elapsed_ms={elapsed_ms}");
    0
}

/// 无 zen-net/zen-filter 的构建（`--no-default-features`）没有真实装载链，如实报错。
#[cfg(not(feature = "real-backend"))]
fn run_dump_rules(_path: &std::path::Path) -> i32 {
    eprintln!(
        "[错误] 当前构建未启用 real-backend（无 zen-net/zen-filter），--dump-rules 不可用"
    );
    1
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // release 版是 Windows 子系统：GUI 模式不建控制台窗口（日志写 data\logs）；
    // 需要控制台输出的模式必须在第一次 println!/eprintln! 之前完成挂载与重绑。
    if console_output_wanted(&args) {
        console::attach();
    }
    ensure_utf8_console();
    let opts = match parse_args(&args) {
        Ok(opts) => opts,
        Err(err) => {
            // 参数错误要让用户看到：GUI 模式（无控制台）也在这里按需挂一个控制台。
            console::attach();
            eprintln!("参数错误：{err}");
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    if opts.help {
        println!("{USAGE}");
        return;
    }
    if opts.version {
        println!("zen-plus-rs {}", zen_core::constants::VERSION);
        return;
    }
    // `--data-dir`：进程级覆盖数据目录（等价 `ZEN_PLUS_DATA_DIR`，见
    // `crates/zen-core/src/paths.rs:20-21`；只改本进程环境，不写系统环境变量，规则17）。
    // 必须早于任何目录解析（日志/规则装载）落地。
    if let Some(dir) = opts.data_dir.as_deref() {
        std::env::set_var("ZEN_PLUS_DATA_DIR", dir);
    }
    // `--dump-rules FILE`（或环境变量 ZEN_DUMP_RULES）：只装载规则、写指纹 JSON 后立即退出；
    // 不初始化日志/运行时/单实例锁，也不监听端口（采集通道，供 hash_matrix 与守门脚本用）。
    let env_dump_rules = std::env::var_os(ENV_DUMP_RULES)
        .map(|value| value.to_string_lossy().into_owned());
    if let Some(path) = dump_rules_target(&opts, env_dump_rules) {
        std::process::exit(run_dump_rules(&path));
    }
    if opts.quit {
        // 只发信号，不初始化日志/运行时：`--quit` 是给脚本用的轻量命令。
        // 带/不带数据目录作用域的分流、发现期重试与退出码口径都在 `crate::quit` 里。
        std::process::exit(quit::request_running_instance_quit());
    }
    if opts.restore_system {
        // 只读写 HKCU Internet Settings + 数据目录快照文件，不初始化日志/运行时/单实例锁：
        // 与 `--quit`/`--ca-status` 同类，给用户与脚本排障用（无需先关掉正在跑的界面）。
        std::process::exit(run_restore_system_command());
    }
    if let Some(mode) = opts.autostart.clone() {
        // 只读写 HKCU Run 键，不初始化日志/运行时/单实例锁：给脚本与用户排障用。
        std::process::exit(run_autostart_command(&mode));
    }
    // 单实例锁：GUI 模式抢锁，抢到才继续启动；已有实例则唤醒它的窗口后本进程退出。
    // 守卫必须活到进程结束（Drop 时才释放互斥量），所以绑定到具名变量而不是 `_`。
    let _instance = acquire_gui_instance(&opts);
    let code = run(opts);
    // 日志走 BufWriter（每 200ms 批量 flush）；退出前必须显式冲盘，
    // 否则最后一批日志随进程消失（规则 18：不静默丢诊断信息）。
    zen_core::log::flush();
    // 显式释放单实例锁，再硬退出。
    // 为什么要 exit 而不是让 main 自然返回（2026-12-09 实测 BUG-19）：全量规则
    // （940k 条 / 约 2GB 常驻）时，关窗后 tokio 运行时 Drop 会等待残留的阻塞任务
    // （列表缓存重建走 spawn_blocking），实测超过 20s 仍未退出，gui_verify 判
    // `[FAIL] CLOSE WM_CLOSE 后 20s 未退出`。此处所有副作用（代理停机、系统代理复位、
    // 日志冲盘、互斥量释放）都已完成，直接结束进程不再等待后台装载任务。
    drop(_instance);
    std::process::exit(code);
}

/// 抢 GUI 单实例锁；拿不到锁时唤醒已运行实例并退出本进程。
///
/// 锁名＝`zen_core::constants::INSTANCE_ID`（`crates/zen-net/src/single_instance.rs:26` 的
/// `MUTEX_NAME`；其单测 `default_mutex_name_uses_instance_id` 钉住"默认互斥量名就是实例 id"）。
fn acquire_gui_instance(opts: &Options) -> Option<instance::Guard> {
    if !gui_needs_single_instance(opts) {
        return None;
    }
    match instance::acquire() {
        instance::SingleInstance::Primary(guard) => Some(guard),
        instance::SingleInstance::Duplicate => {
            // 第二个实例：唤醒已运行实例的窗口后自己退出。文案与 `--quit` 的退出语义区分开，
            // 脚本/用户能一眼看出这次是"重复启动"而不是"要求退出"。
            match notify_running_instance() {
                Ok(true) => println!("已有一个 Zen 实例在运行，已通知它显示窗口；本次启动退出。"),
                Ok(false) => println!(
                    "已有一个 Zen 实例在运行（唤醒通道暂不可用，请手动打开它的窗口）；本次启动退出。"
                ),
                Err(err) => println!("已有一个 Zen 实例在运行；唤醒失败（{err}），本次启动退出。"),
            }
            std::process::exit(0);
        }
        instance::SingleInstance::Unavailable(err) => {
            // 锁不可用不阻塞启动（例如受限环境）：只告警，行为退回"可多开"。
            zen_core::zlog_warn!("单实例锁不可用，继续启动：{err}");
            eprintln!("[警告] 单实例锁不可用，继续启动：{err}");
            None
        }
    }
}

/// `--autostart on|off|status`：开关开机自启并回显真实生效状态。
///
/// 退出码：0＝成功（status 打印 `enabled=0/1`）；1＝命令失败；2＝读状态失败。
fn run_autostart_command(mode: &str) -> i32 {
    match mode {
        "status" => match sysints::autostart_enabled(i18n::Lang::ZhCn) {
            Ok(enabled) => {
                println!("enabled={}", u8::from(enabled));
                0
            }
            Err(err) => {
                eprintln!("[错误] 读取开机自启状态失败：{err}");
                2
            }
        },
        "on" | "off" => {
            let enable = mode == "on";
            if let Err(err) = sysints::set_autostart(enable, i18n::Lang::ZhCn) {
                eprintln!("[错误] 设置开机自启失败：{err}");
                return 1;
            }
            match sysints::autostart_enabled(i18n::Lang::ZhCn) {
                Ok(actual) if actual == enable => {
                    println!("enabled={}", u8::from(actual));
                    0
                }
                Ok(actual) => {
                    eprintln!(
                        "[错误] 设置后读回不一致：期望 enabled={}，实际 enabled={}",
                        u8::from(enable),
                        u8::from(actual)
                    );
                    1
                }
                Err(err) => {
                    eprintln!("[错误] 设置后读回状态失败：{err}");
                    2
                }
            }
        }
        other => {
            eprintln!("[错误] 未知 --autostart 模式：{other}");
            2
        }
    }
}

/// `--restore-system`：有快照按快照还原，无快照则清 Zen PAC 残迹（启动自愈同一条实现）。
///
/// 输出机读行：`restored=snapshot|cleared|nothing`（cleared 时追加 `url=<被清理的 PAC 地址>`）。
/// 退出码：0＝成功（三种结果都算成功）；1＝读注册表/还原/清理失败。
#[cfg(feature = "real-backend")]
fn run_restore_system_command() -> i32 {
    use zen_net::sysproxy::{restore_system_proxy, RestoreOutcome};

    match restore_system_proxy() {
        Ok(RestoreOutcome::SnapshotRestored) => {
            println!("restored=snapshot");
            0
        }
        Ok(RestoreOutcome::Cleared { url, .. }) => {
            println!("restored=cleared url={url}");
            0
        }
        Ok(RestoreOutcome::Nothing) => {
            println!("restored=nothing");
            0
        }
        Err(err) => {
            eprintln!("[错误] 还原系统代理失败：{err}");
            1
        }
    }
}

/// 无 zen-net 的构建（`--no-default-features`，Mock 后端）没有注册表实现，如实报错。
#[cfg(not(feature = "real-backend"))]
fn run_restore_system_command() -> i32 {
    eprintln!("[错误] 当前构建未启用 real-backend（无 zen-net），--restore-system 不可用");
    1
}

/// 通知已运行实例显示窗口。第一实例可能还在启动（唤醒事件尚未创建），最多重试 1 秒。
fn notify_running_instance() -> Result<bool, String> {
    for attempt in 0..10 {
        if instance::notify_existing()? {
            return Ok(true);
        }
        if attempt < 9 {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    Ok(false)
}

/// 只有 GUI 模式需要单实例锁：`--headless/--hidden/--debug-instance/--uninstall-ca/--install-ca/
/// --ca-status` 保持可多开（既有 smoke 脚本与并行测试依赖这一行为）。
///
/// `--debug-instance`（v0.4.1）必须返回 false：这样 `acquire_gui_instance` 在调用
/// `instance::acquire()` 之前就返回 None，**既不会抢锁、也绝不会走到 `notify_running_instance()`**
/// （不会唤醒/激活用户正在运行的主实例）；无该旗标时行为不变。
fn gui_needs_single_instance(opts: &Options) -> bool {
    !opts.headless
        && !opts.hidden
        && !opts.debug_instance
        && !opts.uninstall_ca
        && !opts.install_ca
        && !opts.ca_status
}

fn run(opts: Options) -> i32 {
    // `--ca-dir`：先于日志/后端初始化落地（进程级覆盖，不写系统环境变量；规则17）。
    if let Some(dir) = opts.ca_dir.as_deref() {
        if let Err(err) = zen_core::paths::set_ca_dir_override(std::path::Path::new(dir)) {
            eprintln!("[错误] --ca-dir 无效：{err}");
            return 2;
        }
    }
    init_logging();
    // `--debug-instance`：启动日志明确写一行“调试模式…”（落 `<data-dir>\logs\zen-plus-rs.log`；
    // 该旗标归 GUI 模式不弹控制台）。写日志在 `init_logging` 之后、其它启动动作之前。
    if opts.debug_instance {
        let data_dir = zen_core::paths::data_dir_path()
            .map(|dir| dir.display().to_string())
            .unwrap_or_else(|_| "<无法解析>".to_string());
        zen_core::zlog_info!(
            "调试模式：--debug-instance 已启用（跳过单实例互斥；不调用 notify_running_instance、不唤醒/不激活/不弹起已运行实例；可与其它实例并存；data_dir={data_dir}）"
        );
    }

    // 单进程双角色：界面线程（main）+ 代理线程（tokio 多线程运行时）。
    // worker_threads=2：只为代理连接服务，默认按 CPU 核数开线程会白占栈内存。
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("[错误] 无法创建 tokio 运行时：{err}");
            return 1;
        }
    };

    let backend = {
        // 在运行时作用域内创建后端：App 会把当前 `Handle` 记下来（`app.rs:678`），
        // 后面「进程启动即跑」的订阅预取就挂在同一个运行时上，不另起线程/运行时。
        let _enter = runtime.enter();
        match backend::create() {
            Ok(backend) => backend,
            Err(err) => {
                eprintln!("[错误] 后端初始化失败：{err}");
                return 1;
            }
        }
    };

    if let Some(port) = opts.port {
        // `--port` 是冒烟脚本专用参数（Go 原版没有该 flag，`zen-desktop/main.go:32-35`），
        // 只覆盖本次运行的生效端口，不写配置文件：曾经走 `set_port` → 整份落盘，
        // 会把用户配置的 proxy.port 静默改掉（2026-12-09 P0）。
        if let Err(err) = backend.config().set_runtime_port(port) {
            eprintln!("[错误] 应用 --port 端口覆盖失败：{err}");
            return 1;
        }
    }

    if opts.ca_status {
        // 只读：安装状态以证书库实际状态为准（缺陷 2 的机读出口；界面同源 `sysints::ca_installed`）。
        return match sysints::ca_installed(i18n::Lang::ZhCn) {
            Ok(true) => {
                println!("CA 已安装：当前 rootCA.pem 的 SHA-1 指纹在用户 Root 证书库中");
                0
            }
            Ok(false) => {
                println!(
                    "CA 未安装：当前 rootCA.pem 的 SHA-1 指纹不在用户 Root 证书库中（同名旧证书不算）"
                );
                1
            }
            Err(err) => {
                eprintln!("[错误] 读取 CA 安装状态失败：{err}");
                2
            }
        };
    }

    if opts.uninstall_ca {
        // 幂等语义：库里本来就没有目标证书时返回 0 并明说「本来就没有」，不当失败。
        return match zen_net::cert::uninstall_ca_detail() {
            Ok(zen_net::cert::UninstallOutcome::Removed) => {
                println!("CA 证书已从当前用户根证书存储卸载");
                0
            }
            Ok(zen_net::cert::UninstallOutcome::AlreadyAbsent) => {
                println!("CA 证书本来就不在当前用户根证书存储中（幂等：未删除任何证书）");
                0
            }
            Err(err) => {
                eprintln!("[错误] 卸载 CA 失败：{err}");
                1
            }
        };
    }

    if opts.install_ca {
        // 与 `--uninstall-ca`/`--ca-status` 同源：都读共享 CA 目录下的 `rootCA.pem`。
        let cert_path = match zen_core::paths::ca_dir() {
            Ok(dir) => dir.join(zen_net::cert::CA_CERT_FILENAME),
            Err(err) => {
                eprintln!("[错误] 解析 CA 目录失败：{err}");
                return 1;
            }
        };
        let pem = match std::fs::read_to_string(&cert_path) {
            Ok(pem) => pem,
            Err(err) => {
                eprintln!("[错误] 读取 CA 证书失败（{}）：{err}", cert_path.display());
                return 1;
            }
        };
        return match sysints::install_ca(&pem, i18n::Lang::ZhCn) {
            Ok(()) => {
                println!(
                    "CA 证书已安装到当前用户根证书存储（来源 {}）",
                    cert_path.display()
                );
                0
            }
            Err(err) => {
                eprintln!("[错误] 安装 CA 失败：{err}");
                1
            }
        };
    }

    // 2026-12-15 用户令 m00001：订阅同步器**进程启动即跑**，但它只做后台核对
    // （缓存优先、变化只写缓存文件）；2026-12-16 用户令 m00001 取消后台热替换：
    // 不在运行中的引擎上重建，新规则等下次点「启动」时按缓存加载，不阻塞窗口与「启动」按钮。
    // 放在 `--ca-status`/`--install-ca`/`--uninstall-ca` 这些"跑完就退"的工具分支之后：
    // 那些分支只查证书，不该启动常驻核对循环。仍在运行时作用域内调用（要 Handle）。
    {
        let _enter = runtime.enter();
        backend.spawn_subscription_sync();
    }

    if opts.headless {
        return run_headless(&runtime, backend);
    }
    if opts.hidden {
        return run_hidden(&runtime, backend);
    }
    run_gui(runtime, backend, opts.start, opts.debug_instance)
}

/// 日志：文件 + 内存环形缓冲都初始化；失败只告警，不阻断启动。
fn init_logging() {
    let dir = match zen_core::paths::logs_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("[警告] 无法解析日志目录（日志仅保留在内存中）：{err}");
            return;
        }
    };
    if let Err(err) = zen_core::log::init(&dir) {
        eprintln!("[警告] 日志文件初始化失败（日志仅保留在内存中）：{err}");
    } else {
        eprintln!("日志文件：{}", dir.join("zen-plus-rs.log").display());
    }
}

/// 无界面模式：启动代理 → 打印可被脚本抓取的监听行 → 等 Ctrl+C 或 `--quit` → 停止代理。
fn run_headless(runtime: &tokio::runtime::Runtime, backend: Arc<dyn Backend>) -> i32 {
    // 退出通道先于代理创建：`--headless` 与 GUI/`--hidden` 一样响应 `--quit`
    // （2026-12-11 用户裁决 R2：自动化测试不应只能按 PID 强杀）。
    let quit_watch = match quit::QuitWatch::create() {
        Ok(watch) => Some(watch),
        Err(err) => {
            zen_core::zlog_warn!("退出通道创建失败（--quit 将不可用，Ctrl+C 仍可用）：{err}");
            eprintln!("[警告] 退出通道创建失败（--quit 将不可用）：{err}");
            None
        }
    };

    let port = match runtime.block_on(backend.start()) {
        Ok(port) => port,
        Err(err) => {
            eprintln!("[错误] 启动代理失败：{err}");
            return 1;
        }
    };
    // 冒烟脚本按这一行抓端口，格式固定，不要加前后缀。
    println!("listening on 127.0.0.1:{port}");
    let _ = std::io::stdout().flush();
    zen_core::log::write(
        "INFO",
        &format!("headless 模式已启动，监听 127.0.0.1:{port}"),
    );
    if backend.kind() != "zen-net" {
        eprintln!(
            "[警告] 当前后端为 {}：端口会真实监听，但收到连接会立即关闭、不做代理（zen-net 尚未接线，详见启动报告）",
            backend.kind()
        );
    }

    if runtime.block_on(wait_hidden_exit(quit_watch.as_ref())) {
        zen_core::log::write("INFO", "headless 模式收到 --quit 退出指令，正在停止代理");
    } else {
        zen_core::log::write("INFO", "headless 模式收到 Ctrl+C，正在停止代理");
    }
    if let Err(err) = runtime.block_on(backend.stop()) {
        eprintln!("[警告] 停止代理失败：{err}");
    }
    zen_core::log::flush();
    // 句柄保持到进程终止（与 run_hidden 同）：`--quit` 以"事件对象消失"作为实例已退出的判据，
    // 在这里 Drop 会让事件提前消失（见 `crate::quit::request_running_instance_quit`）。
    if let Some(watch) = quit_watch {
        std::mem::forget(watch);
    }
    0
}

/// 隐藏窗口模式：只跑代理 + 系统代理；Ctrl+C 或 `--quit` 退出并还原系统代理。
fn run_hidden(runtime: &tokio::runtime::Runtime, backend: Arc<dyn Backend>) -> i32 {
    // 退出通道先于代理创建：`--quit` 用它判断"同数据目录有没有实例在跑"，事件存在期间
    // 即使代理还在启动也能收到退出指令（见 `crate::quit` 的模块文档）。
    let quit_watch = match quit::QuitWatch::create() {
        Ok(watch) => Some(watch),
        Err(err) => {
            zen_core::zlog_warn!("退出通道创建失败（--quit 将不可用，Ctrl+C 仍可用）：{err}");
            eprintln!("[警告] 退出通道创建失败（--quit 将不可用）：{err}");
            None
        }
    };

    let port = match runtime.block_on(backend.start()) {
        Ok(port) => port,
        Err(err) => {
            eprintln!("[错误] 启动代理失败：{err}");
            return 1;
        }
    };
    println!("listening on 127.0.0.1:{port}");
    let _ = std::io::stdout().flush();
    if let Err(err) = runtime.block_on(backend.set_system_proxy(true)) {
        // 2026-12-13 lead 裁决（R1）：与 GUI 同语义——先回滚代理，再以非 0 退出；
        // 不允许留下「代理在监听但系统代理没设」的中间态。`--quit` 路径不受影响
        // （见 main.rs:395-399：只发信号、不碰系统代理）。
        // 依据: crates/zen-gui/src/app.rs:876-897（GUI 失败分支同语义）｜移除条件:
        // GUI 与 CLI 启动路径合并为同一函数后，这段重复语义自然消失。
        zen_core::log::write(
            "ERROR",
            &format!(
                "hidden 模式设置系统代理失败：{err}（代理端口={port}；按 GUI 语义回滚停止代理后以退出码 1 退出）"
            ),
        );
        eprintln!("[错误] 设置系统代理失败：{err}（已回滚停止代理，退出码 1）");
        if let Err(stop_err) = runtime.block_on(backend.stop()) {
            zen_core::log::write(
                "ERROR",
                &format!("回滚停止代理也失败：{stop_err}（原始设置系统代理错误：{err}）"),
            );
            eprintln!("[错误] 回滚停止代理也失败：{stop_err}（原始设置系统代理错误：{err}）");
        }
        zen_core::log::flush();
        return 1;
    }

    if runtime.block_on(wait_hidden_exit(quit_watch.as_ref())) {
        zen_core::log::write("INFO", "hidden 模式收到 --quit 退出指令，正在停止代理");
    } else {
        zen_core::log::write("INFO", "hidden 模式收到 Ctrl+C，正在停止代理");
    }
    if let Err(err) = runtime.block_on(backend.set_system_proxy(false)) {
        eprintln!("[警告] 还原系统代理失败：{err}");
    }
    if let Err(err) = runtime.block_on(backend.stop()) {
        eprintln!("[警告] 停止代理失败：{err}");
    }
    zen_core::log::flush();
    // 句柄保持到进程终止：`--quit` 以"事件对象消失"作为实例已退出的判据，若在这里 Drop，
    // 事件会在进程收尾阶段提前消失（见 `crate::quit::request_running_instance_quit`）。
    if let Some(watch) = quit_watch {
        std::mem::forget(watch);
    }
    0
}

/// 等 Ctrl+C 或 `--quit` 命名事件（`--hidden` 与 `--headless` 共用）：返回 `true`＝来自 `--quit`。
///
/// 100ms 轮询而不是阻塞 `WaitForSingleObject`：复用 [`quit::QuitWatch::poll`]，不额外占
/// 一条阻塞线程；hidden 模式大部分时间都在等信号，100ms 的退出延迟可接受。
async fn wait_hidden_exit(watch: Option<&quit::QuitWatch>) -> bool {
    // `ctrl_c` future 只建一次并 pin 住：每次循环重建会反复注册信号处理器。
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    loop {
        // 防御: 退出事件创建失败时（run_hidden 已 eprintln + zlog_warn）这里退化为
        // 只看 Ctrl+C，保证 hidden 代理本身不被事件通道故障拖垮。
        // 依据: crates/zen-gui/src/main.rs:533-541｜移除: 事件创建在所有 Windows 环境
        // 下保证成功后。
        if watch.map(quit::QuitWatch::poll).unwrap_or(false) {
            return true;
        }
        tokio::select! {
            _ = &mut ctrl_c => return false,
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
}

/// 内嵌窗口图标：assets/app_icon_256.png（256×256 32 位 RGBA PNG，新盾牌图标）。
const WINDOW_ICON_PNG: &[u8] = include_bytes!("../assets/app_icon_256.png");

/// 解码内嵌窗口图标，供 `ViewportBuilder::with_icon` 设置运行期窗口图标。
fn load_window_icon() -> egui::IconData {
    let mut reader = png::Decoder::new(std::io::Cursor::new(WINDOW_ICON_PNG))
        .read_info()
        .expect("内嵌窗口图标 assets/app_icon_256.png 应可解码");
    let size = reader
        .output_buffer_size()
        .expect("内嵌窗口图标尺寸非法");
    let mut buf = vec![0u8; size];
    let info = reader
        .next_frame(&mut buf)
        .expect("内嵌窗口图标解码失败");
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
        panic!(
            "内嵌窗口图标必须是 32 位 RGBA PNG（实际 {:?}/{:?}）",
            info.color_type, info.bit_depth
        );
    }
    if (info.width, info.height) != (256, 256) {
        panic!("内嵌窗口图标应为 256×256（实际 {}×{}）", info.width, info.height);
    }
    buf.truncate(info.buffer_size());
    assert_eq!(buf.len(), 256 * 256 * 4, "窗口图标 RGBA 字节数应为 宽*高*4");
    egui::IconData { rgba: buf, width: 256, height: 256 }
}

/// 界面模式：窗口 450x670，关闭后优雅停止代理。
///
/// `debug_instance`＝`--debug-instance`：传给 `GuiApp::new` 用于门控 `ZEN_DEBUG_TRAY_SELFTEST`
/// 自测钩子（仅调试实例生效）；其它行为与普通 GUI 相同。
fn run_gui(
    runtime: tokio::runtime::Runtime,
    backend: Arc<dyn Backend>,
    start_on_launch: bool,
    debug_instance: bool,
) -> i32 {
    let rt_handle = runtime.handle().clone();

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            // 标题栏对齐原版：原生标题只写「Zen」（版本号在设置页页脚显示）。
            .with_title("Zen")
            .with_inner_size([zen_core::constants::WINDOW_WIDTH, zen_core::constants::WINDOW_HEIGHT])
            .with_min_inner_size([420.0, 600.0])
            .with_resizable(true)
            // 2026-12-16 用户令：标题栏默认「e」图标换成新彩色盾牌（运行期窗口图标）。
            .with_icon(Arc::new(load_window_icon())),
        ..Default::default()
    };

    let backend_for_app = backend.clone();
    let result = eframe::run_native(
        "Zen",
        native_options,
        Box::new(move |cc| {
            let fonts_ok = match fonts::install_cjk_fonts(&cc.egui_ctx) {
                Some(path) => {
                    eprintln!("中文字体已加载：{}", path.display());
                    true
                }
                None => {
                    eprintln!("[警告] 未能加载中文字体，界面中文可能显示为方块");
                    false
                }
            };
            let app = app::GuiApp::new(
                cc,
                backend_for_app,
                rt_handle,
                start_on_launch,
                fonts_ok,
                debug_instance,
            );
            Ok(Box::new(app))
        }),
    );

    // 窗口关闭：在同一进程内直接停代理（不依赖托盘/快捷键）。
    if backend.stats().is_running() {
        match runtime.block_on(backend.stop()) {
            Ok(()) => zen_core::log::write("INFO", "窗口已关闭，代理已停止"),
            Err(err) => eprintln!("[警告] 关闭窗口时停止代理失败：{err}"),
        }
    }

    match result {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("[错误] 界面初始化或运行失败：{err}");
            eprintln!("提示：请确认已安装显卡驱动（需要 OpenGL 3.3+）；也可用 --headless 只跑代理。");
            1
        }
    }
}

/// 控制台输出用 UTF-8，否则中文报错在 GBK 控制台是乱码。
#[cfg(windows)]
fn ensure_utf8_console() {
    // 防御: SetConsoleOutputCP 失败不影响功能（无控制台时返回 0）| 依据: crates/zen-gui/src/main.rs:215-216 的中文报错输出 | 移除: 控制台输出全部改成 ASCII、不再需要中文时
    unsafe {
        let _ = windows_sys::Win32::System::Console::SetConsoleOutputCP(65001);
    }
}

#[cfg(not(windows))]
fn ensure_utf8_console() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_flags() {
        let opts = parse_args(&args(&["--start", "--headless", "--port", "8080"])).unwrap();
        assert!(opts.start);
        assert!(opts.headless);
        assert_eq!(opts.port, Some(8080));

        let opts = parse_args(&args(&[])).unwrap();
        assert!(!opts.start && !opts.hidden && !opts.headless);
        assert_eq!(opts.port, None);
    }

    #[test]
    fn parse_rejects_bad_port_and_unknown_flag() {
        assert!(parse_args(&args(&["--port"])).is_err(), "缺参数应报错");
        assert!(parse_args(&args(&["--port", "abc"])).is_err(), "非整数应报错");
        assert!(parse_args(&args(&["--port", "70000"])).is_err(), "越界应报错");
        assert!(parse_args(&args(&["--port", "-1"])).is_err(), "负数应报错");
        assert!(parse_args(&args(&["--nope"])).is_err(), "未知参数应报错");
        // hidden 与 headless 互斥（两者都只会跑代理，语义冲突）
        assert!(parse_args(&args(&["--hidden", "--headless"])).is_err());
    }

    #[test]
    fn port_zero_means_auto() {
        let opts = parse_args(&args(&["--port", "0"])).unwrap();
        assert_eq!(opts.port, Some(0));
    }

    #[test]
    fn version_and_help_flags_parse() {
        assert!(parse_args(&args(&["--version"])).unwrap().version);
        assert!(parse_args(&args(&["-v"])).unwrap().version);
        assert!(parse_args(&args(&["--help"])).unwrap().help);
        assert!(parse_args(&args(&["-h"])).unwrap().help);
    }

    #[test]
    fn quit_flag_parses() {
        assert!(parse_args(&args(&["--quit"])).unwrap().quit);
        // --quit 与其他参数并存时由 main 的早退分支优先处理，解析层不报错
        assert!(parse_args(&args(&["--quit", "--start"])).unwrap().quit);
    }

    #[test]
    fn restore_system_flag_parses() {
        assert!(parse_args(&args(&["--restore-system"])).unwrap().restore_system);
        // 与其他参数并存时同样由 main 的早退分支优先处理（不抢单实例锁、不建运行时）
        assert!(
            parse_args(&args(&["--restore-system", "--start"]))
                .unwrap()
                .restore_system
        );
    }

    #[test]
    fn gui_mode_needs_single_instance() {
        // 默认（GUI）模式抢单实例锁；headless/hidden/uninstall-ca 保持可多开。
        assert!(gui_needs_single_instance(&parse_args(&args(&[])).unwrap()));
        assert!(gui_needs_single_instance(&parse_args(&args(&["--start"])).unwrap()));
        assert!(!gui_needs_single_instance(&parse_args(&args(&["--headless"])).unwrap()));
        assert!(!gui_needs_single_instance(&parse_args(&args(&["--hidden"])).unwrap()));
        assert!(!gui_needs_single_instance(
            &parse_args(&args(&["--uninstall-ca"])).unwrap()
        ));
        // v0.4.1：--debug-instance 归 GUI 模式但必须跳过单实例互斥（不唤醒/不激活主实例）。
        assert!(!gui_needs_single_instance(
            &parse_args(&args(&["--debug-instance"])).unwrap()
        ));
    }

    #[test]
    fn debug_instance_parses_and_is_gui_mode() {
        let opts = parse_args(&args(&["--debug-instance"])).unwrap();
        assert!(opts.debug_instance, "--debug-instance 应被解析");
        assert!(!opts.headless && !opts.hidden && !opts.quit && !opts.version && !opts.help);
        // GUI 模式：不额外弹控制台（与无参数/--start/路径覆盖同一档）。
        assert!(!console_output_wanted(&args(&["--debug-instance"])));
        assert!(!console_output_wanted(&args(&[
            "--debug-instance",
            "--data-dir",
            r"D:\ZenTrayDebug",
            "--port",
            "0"
        ])));
        // 跳过单实例互斥；acquire_gui_instance 在拿锁/notify 之前就直接返回 None。
        assert!(!gui_needs_single_instance(&opts));
        assert!(
            acquire_gui_instance(&opts).is_none(),
            "--debug-instance 不得抢单实例锁、不得走 notify_running_instance"
        );
        // 帮助文本必须列出该旗标。
        assert!(
            USAGE.contains("--debug-instance"),
            "USAGE 应列出 --debug-instance"
        );
    }

    #[test]
    fn debug_instance_combinations_and_boundaries() {
        // 重复旗标幂等；与 --start / 独立数据目录 / 自动端口组合。
        let opts = parse_args(&args(&[
            "--debug-instance",
            "--debug-instance",
            "--start",
            "--data-dir",
            r"D:\ZenDbg",
            "--port",
            "0",
        ]))
        .unwrap();
        assert!(opts.debug_instance && opts.start);
        assert_eq!(opts.data_dir.as_deref(), Some(r"D:\ZenDbg"));
        assert_eq!(opts.port, Some(0));
        assert!(!gui_needs_single_instance(&opts));
        assert!(!console_output_wanted(&args(&[
            "--debug-instance",
            "--start",
            "--data-dir",
            r"D:\ZenDbg",
            "--port",
            "0"
        ])));
        // 与 --hidden / --headless 组合无害：仍可多开（但 hidden+headless 互斥口径不变）。
        assert!(!gui_needs_single_instance(
            &parse_args(&args(&["--debug-instance", "--hidden"])).unwrap()
        ));
        assert!(!gui_needs_single_instance(
            &parse_args(&args(&["--debug-instance", "--headless"])).unwrap()
        ));
        assert!(
            parse_args(&args(&["--debug-instance", "--hidden", "--headless"])).is_err(),
            "hidden+headless 仍互斥"
        );
        // 带值写法/未知旗标/坏端口仍拒绝，不改既有参数错误口径。
        assert!(parse_args(&args(&["--debug-instance=1"])).is_err());
        assert!(parse_args(&args(&["--debug-instance", "--nope"])).is_err());
        assert!(parse_args(&args(&["--debug-instance", "--port", "abc"])).is_err());
        // 普通模式不变：无旗标 / 仅 --start（即使带 --data-dir）仍需要单实例锁。
        assert!(gui_needs_single_instance(&parse_args(&args(&[])).unwrap()));
        assert!(gui_needs_single_instance(
            &parse_args(&args(&["--start", "--data-dir", r"D:\ZenDbg"])).unwrap()
        ));
        let normal = parse_args(&args(&["--start"])).unwrap();
        assert!(!normal.debug_instance, "普通模式不得被误标为调试实例");
    }

    #[test]
    fn console_output_wanted_matrix() {
        // GUI 模式不该挂控制台（否则 release 会多一个黑窗）；其余模式必须挂载输出。
        assert!(!console_output_wanted(&args(&[])));
        assert!(!console_output_wanted(&args(&["--start"])));
        assert!(!console_output_wanted(&args(&["--port", "8080"])));
        assert!(!console_output_wanted(&args(&["--start", "--port", "0"])));
        // v0.4.1：--debug-instance 属 GUI 模式，不额外弹控制台。
        assert!(!console_output_wanted(&args(&["--debug-instance"])));
        for flag in [
            "--headless",
            "--hidden",
            "--version",
            "-v",
            "--help",
            "-h",
            "--quit",
            "--restore-system",
            "--autostart",
            "--uninstall-ca",
            "--nope",
        ] {
            assert!(
                console_output_wanted(&args(&[flag])),
                "{flag} 需要控制台输出"
            );
        }
    }

    #[test]
    fn ca_dir_flag_parses_and_requires_value() {
        let opts = parse_args(&args(&["--ca-dir", r"D:\ZenCA"])).unwrap();
        assert_eq!(opts.ca_dir.as_deref(), Some(r"D:\ZenCA"));
        assert!(parse_args(&args(&["--ca-dir"])).is_err(), "缺参数应报错");
        assert!(parse_args(&args(&["--ca-dir", "   "])).is_err(), "空参数应报错");
        // 带 --ca-dir 的 GUI 模式只是覆盖路径，不该挂控制台。
        assert!(!console_output_wanted(&args(&["--ca-dir", r"D:\ZenCA"])));
    }

    #[test]
    fn dump_rules_flag_parses_and_requires_value() {
        let opts =
            parse_args(&args(&["--dump-rules", r"测试临时\hashprobe\rules.json"])).unwrap();
        assert_eq!(
            opts.dump_rules.as_deref(),
            Some(r"测试临时\hashprobe\rules.json")
        );
        assert!(parse_args(&args(&["--dump-rules"])).is_err(), "缺参数应报错");
        assert!(
            parse_args(&args(&["--dump-rules", "   "])).is_err(),
            "空参数应报错"
        );
        // 采集通道要打印机读摘要，必须挂控制台。
        assert!(console_output_wanted(&args(&["--dump-rules", "rules.json"])));
    }

    #[test]
    fn data_dir_flag_parses_and_requires_value() {
        let opts = parse_args(&args(&["--data-dir", r"D:\ZenData"])).unwrap();
        assert_eq!(opts.data_dir.as_deref(), Some(r"D:\ZenData"));
        assert!(parse_args(&args(&["--data-dir"])).is_err(), "缺参数应报错");
        assert!(
            parse_args(&args(&["--data-dir", "   "])).is_err(),
            "空参数应报错"
        );
        // 与 --ca-dir 同类：只是覆盖路径，GUI 模式不该挂控制台。
        assert!(!console_output_wanted(&args(&["--data-dir", r"D:\ZenData"])));
    }

    #[test]
    fn dump_rules_target_prefers_cli_over_env() {
        // 优先级：命令行参数 > 环境变量（守门测试用环境变量通道，需可被 CLI 覆盖）。
        let opts = parse_args(&args(&["--dump-rules", "cli.json"])).unwrap();
        assert_eq!(
            dump_rules_target(&opts, Some("env.json".to_string())),
            Some(std::path::PathBuf::from("cli.json"))
        );
        let opts = parse_args(&args(&[])).unwrap();
        assert_eq!(
            dump_rules_target(&opts, Some("env.json".to_string())),
            Some(std::path::PathBuf::from("env.json"))
        );
        assert_eq!(dump_rules_target(&opts, None), None);
        assert_eq!(
            dump_rules_target(&opts, Some("   ".to_string())),
            None,
            "空环境变量按未设置处理"
        );
    }

    #[test]
    fn embedded_window_icon_is_256x256_rgba() {
        let icon = load_window_icon();
        assert_eq!((icon.width, icon.height), (256, 256));
        assert_eq!(icon.rgba.len(), 256 * 256 * 4, "RGBA 字节数应为 宽*高*4");
        assert!(
            icon.rgba.chunks_exact(4).any(|px| px[3] == 255),
            "窗口图标不能全透明"
        );
    }
}
