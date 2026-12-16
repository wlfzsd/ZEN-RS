//! 按应用分流（进程 → proxy / direct / block）与 Windows 对端进程识别。
//!
//! 对应 Go 侧两处能力：
//! - `zen-desktop/internal/routing/policy.go:50-64`（`ShouldProxy(processPath)`：按可执行路径决定是否代理）；
//! - `zen-desktop/internal/process/net_windows.go:12-40` + `pid_windows.go:82-103`
//!   （`GetExtendedTcpTable` 按源端口找 PID，再 `OpenProcess` + `QueryFullProcessImageNameW` 取路径）。
//!
//! Go 版把这两件事用在两个入口：
//! 1. PAC 服务：`internal/sysproxy/manager.go:92-103`——每个进程来取 `/proxy.pac` 时，
//!    按「发起这次 HTTP 请求的进程」返回真实 PAC 或 `transparentPAC`（全 DIRECT）；
//! 2. 代理请求：`internal/proxy/proxy.go:187-193`——每条连接按对端进程决定是否过滤。
//!
//! 本模块是这两处的公共底座：匹配函数（纯逻辑、可单测）＋ Windows 查询（真 syscall）。
//!
//! **为什么要用 `(localPort, remotePort)` 而不是只查 localPort**（Go 只查 localPort，
//! 见 `net_windows.go:25-40`）：同一进程可以拿同一个本地端口连不同目标（Windows 的
//! 端口分配按四元组），只按本地端口查在"同时有连接指向 PAC 端口和代理端口"时可能命中
//! 另一条连接。这里先用四元组精确匹配，查不到再退回 Go 的"只按本地端口"语义。
//!
//! **已知边界（与 Go 相同，不宣称覆盖）**：Windows 若由代理服务进程（如 `svchost.exe`
//! 承载的 WinHTTP 自动代理）代应用拉取 PAC，则查到的是那个服务进程，规则按"实际发起
//! PAC 请求的进程"生效。应用自己拉 PAC（Chrome/Firefox/curl/大多数 WinINet 程序）时，
//! 查到的就是应用自身。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use zen_core::{zlog_debug, zlog_info, zlog_warn};

/// 路由模式：是否把该进程的流量送进 Zen 代理 / 直连放行 / 拒绝。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppRouteMode {
    /// 正常走 Zen（过滤 + 可选上游链）——未配置的进程默认就是这个。
    Proxy,
    /// 直连放行：不经过滤、不经上游链，代理端口上直接转发。
    Direct,
    /// 拒绝：代理端口上直接回 403，不建立任何出站连接。
    Block,
}

impl AppRouteMode {
    /// 解析配置里的模式串（大小写不敏感，忽略首尾空白）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "proxy" => Some(AppRouteMode::Proxy),
            "direct" => Some(AppRouteMode::Direct),
            "block" => Some(AppRouteMode::Block),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AppRouteMode::Proxy => "proxy",
            AppRouteMode::Direct => "direct",
            AppRouteMode::Block => "block",
        }
    }
}

/// 一条已归一化的路由规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRule {
    /// 已归一化：进程名小写（去引号/空白），或路径小写且 `/` 归一成 `\`。
    pub process: String,
    pub mode: AppRouteMode,
}

/// 进程路由表（规则按配置顺序生效，先命中先赢）。
#[derive(Debug, Clone, Default)]
pub struct AppRouter {
    rules: Vec<AppRule>,
}

impl AppRouter {
    pub fn from_rules(rules: Vec<AppRule>) -> Self {
        Self { rules }
    }

    /// 从「(进程标识, 模式串)」构建。返回 `(router, warnings)`：
    /// 空进程名、未知模式、重复进程名都会进 warnings（由调用方写进启动日志，
    /// 不静默丢弃——规则写错了必须能在日志里看见）。
    pub fn from_pairs<I, S1, S2>(pairs: I) -> (Self, Vec<String>)
    where
        I: IntoIterator<Item = (S1, S2)>,
        S1: AsRef<str>,
        S2: AsRef<str>,
    {
        let mut rules: Vec<AppRule> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        for (raw_process, raw_mode) in pairs {
            let raw_process = raw_process.as_ref();
            let raw_mode = raw_mode.as_ref();
            let process = normalize_process_selector(raw_process);
            if process.is_empty() {
                warnings.push(format!(
                    "routing.apps 里有一条规则的 process 为空（mode={raw_mode:?}），已忽略"
                ));
                continue;
            }
            let Some(mode) = AppRouteMode::parse(raw_mode) else {
                warnings.push(format!(
                    "routing.apps 里进程 {raw_process:?} 的 mode={raw_mode:?} 非法（只认 proxy/direct/block），已忽略该条"
                ));
                continue;
            };
            if rules.iter().any(|r| r.process == process) {
                warnings.push(format!(
                    "routing.apps 里进程 {raw_process:?} 重复出现，先出现的规则生效，后者已忽略"
                ));
                continue;
            }
            rules.push(AppRule { process, mode });
        }
        (Self { rules }, warnings)
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn rules(&self) -> &[AppRule] {
        &self.rules
    }

    /// 规则表的可读摘要（启动日志 / PAC 注释用），例如 `chrome.exe=proxy, steam.exe=direct`。
    pub fn describe(&self) -> String {
        self.rules
            .iter()
            .map(|r| format!("{}={}", r.process, r.mode.as_str()))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// 判断某可执行文件命中哪条规则。
    ///
    /// 匹配语义（大小写不敏感，Windows 路径语义）：
    /// - 规则**不含**路径分隔符（`chrome.exe` / `chrome`）：与进程文件名比，也允许省略
    ///   `.exe`；`chrome` 能命中 `chrome.exe`。
    /// - 规则**含**路径分隔符（`C:\Program Files\...\chrome.exe`）：与完整路径比；
    ///   以分隔符结尾时按目录前缀匹配（Go `policy.go:87-91` 的 `pathRoots` 语义）。
    /// - 顺序即优先级：先命中先赢。
    /// - 都没命中返回 `None`（调用方按默认 proxy 处理）。
    pub fn route_for(&self, process_name: &str, process_path: &str) -> Option<AppRouteMode> {
        if self.rules.is_empty() {
            return None;
        }
        let name = normalize_process_selector(process_name);
        let path = normalize_path(process_path);
        // 文件名去 .exe 后的主名：允许配置里写 `chrome` 命中 `chrome.exe`。
        let stem = name.strip_suffix(".exe").unwrap_or(name.as_str());
        for rule in &self.rules {
            if is_path_selector(&rule.process) {
                let hit = if rule.process.ends_with('\\') {
                    !path.is_empty() && path.starts_with(rule.process.as_str())
                } else {
                    !path.is_empty() && path == rule.process
                };
                if hit {
                    return Some(rule.mode);
                }
            } else if rule.process == name || rule.process == stem {
                return Some(rule.mode);
            }
        }
        None
    }
}

/// 对端进程识别结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerProcess {
    /// 认出来了：PID + 文件名（如 `curl.exe`）+ 完整路径。
    Known {
        pid: u32,
        name: String,
        path: String,
    },
    /// 认不出来（权限不足 / 连接已消失 / 非 Windows）。调用方必须按默认放行处理并落日志。
    Unavailable { reason: String },
}

impl PeerProcess {
    pub fn name(&self) -> Option<&str> {
        match self {
            PeerProcess::Known { name, .. } => Some(name),
            PeerProcess::Unavailable { .. } => None,
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            PeerProcess::Unavailable { reason } => Some(reason),
            PeerProcess::Known { .. } => None,
        }
    }
}

/// 一条连接的最终分流决定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppDecision {
    Proxy,
    Direct,
    Block,
}

impl From<AppRouteMode> for AppDecision {
    fn from(mode: AppRouteMode) -> Self {
        match mode {
            AppRouteMode::Proxy => AppDecision::Proxy,
            AppRouteMode::Direct => AppDecision::Direct,
            AppRouteMode::Block => AppDecision::Block,
        }
    }
}

/// `PeerProcess::Unavailable` 的 warn 日志节流窗口（毫秒）。
///
/// 为什么要节流：浏览器一次启动能开几十条连接，若每条都 warn，日志会被同一句
/// 「拿不到 PID」冲掉（规则：不静默，但也不淹没其它信息）。60 秒内只 warn 一条，
/// 其余降 debug；窗口外的第一条会重新 warn，保证"持续失败"仍可见。
pub const UNAVAILABLE_WARN_INTERVAL_MS: u64 = 60_000;

/// 按应用分流器（路由表 + 查询 + 日志）。
#[derive(Debug)]
pub struct AppRouting {
    router: AppRouter,
    /// 表里没有命中时的默认去向（Go `policy.go` 的 `shouldProxy` 默认分支）：
    /// blocklist 模式＝proxy、allowlist 模式＝direct。2026-12-13 用户口径。
    default_decision: AppDecision,
    last_unavailable_warn_ms: AtomicU64,
}

impl AppRouting {
    pub fn new(router: AppRouter) -> Arc<Self> {
        Self::with_default(router, AppDecision::Proxy)
    }

    pub fn with_default(router: AppRouter, default_decision: AppDecision) -> Arc<Self> {
        Arc::new(Self {
            router,
            default_decision,
            last_unavailable_warn_ms: AtomicU64::new(0),
        })
    }

    /// 表里没命中时怎么走。
    pub fn default_decision(&self) -> AppDecision {
        self.default_decision
    }

    /// 空表时整条链路直接短路（不查系统 TCP 表，不引入每连接开销）。
    /// 「仅代理」模式即使规则为空也必须生效（未列出者→direct），否则模式形同虚设。
    pub fn is_active(&self) -> bool {
        !self.router.is_empty() || self.default_decision != AppDecision::Proxy
    }

    pub fn router(&self) -> &AppRouter {
        &self.router
    }

    /// 对一条来自 `peer` 的入站连接做分流决定。
    ///
    /// `listen_port` 是本服务自己的监听端口（用于在 TCP 表里精确匹配四元组）。
    pub fn decide_for_connection(&self, listen_port: u16, peer: SocketAddr) -> AppDecision {
        if !self.is_active() {
            return AppDecision::Proxy;
        }
        let lookup = peer_process(listen_port, peer);
        let decision = self.decide_from_lookup(lookup.clone());
        match (&lookup, decision) {
            (PeerProcess::Known { name, pid, .. }, AppDecision::Direct) => {
                zlog_info!("按应用分流：{} (PID {pid}) → direct（直连放行，不进过滤器/不经上游链）", name);
            }
            (PeerProcess::Known { name, pid, .. }, AppDecision::Block) => {
                zlog_info!("按应用分流：{} (PID {pid}) → block（代理拒绝该应用的请求）", name);
            }
            _ => {}
        }
        decision
    }

    /// 纯决策（可单测；不做 syscall）。空表恒为 `Proxy`。
    pub fn decide_from_lookup(&self, lookup: PeerProcess) -> AppDecision {
        if !self.is_active() {
            return AppDecision::Proxy;
        }
        match lookup {
            PeerProcess::Known { ref name, ref path, .. } => {
                match self.router.route_for(name, path) {
                    Some(mode) => mode.into(),
                    None => {
                        zlog_debug!(
                            "按应用分流：进程 {name} 未命中 routing.apps，按默认 {}",
                            match self.default_decision {
                                AppDecision::Proxy => "proxy",
                                AppDecision::Direct => "direct（仅代理模式）",
                                AppDecision::Block => "block",
                            }
                        );
                        self.default_decision
                    }
                }
            }
            PeerProcess::Unavailable { reason } => {
                // 防御: 识别不到对端进程时按默认放行（proxy），避免"权限不足=全机断网"；
                //   依据: 本任务书③「拿不到 PID（权限不足）时按默认放行并落日志（不静默）」，
                //   与 Go `internal/sysproxy/manager.go:126-132` 对 FindByRequest 失败只记日志、
                //   仍按 shouldProxy("") 处理的取向一致；
                //   移除: Windows 提供无需 OpenProcess 权限的进程路径查询（或本程序改为提权运行）后。
                let now = now_ms();
                let last = self.last_unavailable_warn_ms.load(Ordering::Relaxed);
                if now.saturating_sub(last) >= UNAVAILABLE_WARN_INTERVAL_MS {
                    self.last_unavailable_warn_ms.store(now, Ordering::Relaxed);
                    zlog_warn!(
                        "按应用分流：拿不到对端进程 PID，按默认放行（proxy）。原因: {reason}（同类告警 60 秒内只记一条，后续降到 debug）"
                    );
                } else {
                    zlog_debug!("按应用分流：对端 PID 仍不可得（{reason}），按默认放行（proxy）");
                }
                AppDecision::Proxy
            }
        }
    }
}

/// 查询某条入站连接的对端进程（Windows）。
///
/// `listen_port` 是本机服务端口；`peer` 是 accept 得到的对端地址（本地回环时是
/// `127.0.0.1:<客户端临时端口>`）。失败一律返回 `Unavailable`（带原文原因），
/// **不 panic、不猜测**。
#[cfg(windows)]
pub fn peer_process(listen_port: u16, peer: SocketAddr) -> PeerProcess {
    win::peer_process(listen_port, peer)
}

/// 非 Windows：没有对等 API（Go 在 Linux/macOS 走 /proc 与 sysctl，本移植只发 Windows 版）。
#[cfg(not(windows))]
pub fn peer_process(_listen_port: u16, _peer: SocketAddr) -> PeerProcess {
    PeerProcess::Unavailable {
        reason: "按进程识别只在 Windows 实现（本移植的发行目标平台）".to_string(),
    }
}

/// 只按连接反查对端 PID（不要求能读到进程路径；请求详情面板用）。
///
/// 匹配口径与 [`peer_process`] 完全一致（先四元组精确匹配，再退回「只按本地端口」）；
/// 差别只在返回值：拿不到路径不影响这里返回 PID。非 Windows / 找不到时返回 `None`。
#[cfg(windows)]
pub fn peer_pid(listen_port: u16, peer: SocketAddr) -> Option<u32> {
    win::peer_pid(listen_port, peer)
}

/// 非 Windows：没有对等 API（与 [`peer_process`] 同一平台边界）。
#[cfg(not(windows))]
pub fn peer_pid(_listen_port: u16, _peer: SocketAddr) -> Option<u32> {
    None
}

/// PID → (进程名, 可执行文件完整路径)；路径已按 [`normalize_path`] 归一化（小写、`/`→`\`）。
///
/// 与 [`peer_process`] 共用同一套 syscall（`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`
/// + `QueryFullProcessImageNameW`）。非 Windows / 权限不足 / 进程已退出时返回 `None`。
#[cfg(windows)]
pub fn process_image(pid: u32) -> Option<(String, String)> {
    win::process_image(pid)
}

/// 非 Windows：没有对等 API（与 [`peer_process`] 同一平台边界）。
#[cfg(not(windows))]
pub fn process_image(_pid: u32) -> Option<(String, String)> {
    None
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 归一化与匹配辅助
// ---------------------------------------------------------------------------

fn is_path_selector(selector: &str) -> bool {
    selector.contains('\\') || selector.contains('/')
}

/// 进程名/选择器归一化：去引号与空白、小写；含路径分隔符时按路径归一化。
fn normalize_process_selector(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    if is_path_selector(trimmed) {
        normalize_path(trimmed)
    } else {
        trimmed.to_lowercase()
    }
}

/// 路径归一化：去引号、小写（Windows 大小写不敏感）、`/`→`\`、去尾部空白。
fn normalize_path(raw: &str) -> String {
    raw.trim()
        .trim_matches('"')
        .trim()
        .replace('/', "\\")
        .to_lowercase()
}

#[cfg(windows)]
mod win {
    use super::{PeerProcess, normalize_path};
    use std::ffi::c_void;
    use std::net::SocketAddr;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// 127.0.0.1 在 MIB 表里的 `dwRemoteAddr`（网络字节序按小端读出的 u32）。
    const LOOPBACK_NET_ORDER: u32 = u32::from_le_bytes([127, 0, 0, 1]);

    #[derive(Debug, Clone, Copy)]
    struct TcpRow {
        local_port: u16,
        remote_addr: u32,
        remote_port: u16,
        pid: u32,
    }

    /// 端口在 MIB 表里是网络字节序：把主机序端口换成表里可比的值。
    fn net_port(port: u16) -> u16 {
        port.swap_bytes()
    }

    pub(super) fn peer_process(listen_port: u16, peer: SocketAddr) -> PeerProcess {
        // 只处理本地回环连接：Zen 的代理/PAC 服务都只绑 127.0.0.1（`server.rs:160`、
        // `pac.rs:270`）。非回环对端不可能来自本机进程，直接按"认不出"处理。
        if !peer.ip().is_loopback() {
            return PeerProcess::Unavailable {
                reason: format!("对端不是本地回环地址（{}），无法按本机进程识别", peer.ip()),
            };
        }
        let rows = match tcp_rows() {
            Ok(rows) => rows,
            Err(reason) => return PeerProcess::Unavailable { reason },
        };

        let row = find_row(&rows, listen_port, peer);

        let Some(row) = row else {
            return PeerProcess::Unavailable {
                reason: format!(
                    "系统 TCP 表里找不到客户端端口 {} → 本服务端口 {listen_port} 的连接（连接可能已关闭）",
                    peer.port()
                ),
            };
        };

        match process_path(row.pid) {
            Ok(path) => {
                let name = file_name_of(&path);
                if name.is_empty() {
                    PeerProcess::Unavailable {
                        reason: format!("PID {} 的路径为空，无法得到进程名（path={path:?}）", row.pid),
                    }
                } else {
                    PeerProcess::Known {
                        pid: row.pid,
                        name,
                        path,
                    }
                }
            }
            Err(reason) => PeerProcess::Unavailable { reason },
        }
    }

    /// 在 TCP 表里找一条入站连接的归属行：先四元组精确匹配，再退回 Go 的「只按本地端口」。
    ///
    /// 防御: 精确匹配可能在连接刚建立/表刷新间隙失败，只用端口兜底可避免误判成"无权限"；
    ///   依据: zen-desktop/internal/process/net_windows.go:34-38 只比 localPort；
    ///   移除: 实测精确匹配在目标环境稳定命中后（保留一条 fallback 只为对齐 Go）。
    fn find_row<'a>(
        rows: &'a [TcpRow],
        listen_port: u16,
        peer: SocketAddr,
    ) -> Option<&'a TcpRow> {
        let want_local = net_port(peer.port());
        let want_remote = net_port(listen_port);
        // 1) 四元组精确匹配：客户端端口 + 本服务端口 + 回环地址。
        let exact = rows.iter().find(|row| {
            row.local_port == want_local
                && row.remote_port == want_remote
                && row.remote_addr == LOOPBACK_NET_ORDER
        });
        // 2) 退回 Go 语义：只按客户端端口匹配（`net_windows.go:34-38`）。
        exact.or_else(|| rows.iter().find(|row| row.local_port == want_local))
    }

    /// 只反查 PID（不要求能读到路径）；见模块级 [`super::peer_pid`]。
    pub(super) fn peer_pid(listen_port: u16, peer: SocketAddr) -> Option<u32> {
        if !peer.ip().is_loopback() {
            return None;
        }
        let rows = tcp_rows().ok()?;
        let row = find_row(&rows, listen_port, peer)?;
        // PID=0 表示该连接属于系统内核/受限进程，按"没认出来"处理。
        (row.pid != 0).then_some(row.pid)
    }

    /// PID → (进程名, 路径)；见模块级 [`super::process_image`]。
    pub(super) fn process_image(pid: u32) -> Option<(String, String)> {
        let path = process_path(pid).ok()?;
        let name = file_name_of(&path);
        if name.is_empty() {
            None
        } else {
            Some((name, path))
        }
    }

    /// 枚举 `TCP_TABLE_OWNER_PID_ALL`（IPv4），返回每条连接的归属 PID。
    fn tcp_rows() -> Result<Vec<TcpRow>, String> {
        let mut size: u32 = 0;
        // 第一次调用只取所需缓冲区大小：预期返回 ERROR_INSUFFICIENT_BUFFER。
        let ret = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret != ERROR_INSUFFICIENT_BUFFER {
            return Err(format!(
                "GetExtendedTcpTable 取缓冲区大小失败: {}",
                std::io::Error::from_raw_os_error(ret as i32)
            ));
        }
        if size == 0 {
            return Ok(Vec::new());
        }

        // 用 Vec<u32> 保证 4 字节对齐（MIB_TCPROW_OWNER_PID 全是 u32 字段）；
        // 行仍按字节偏移 read_unaligned 读，避免任何对齐假设。
        let mut words: Vec<u32> = vec![0; (size as usize).div_ceil(4)];
        let mut written = size;
        let ret = unsafe {
            GetExtendedTcpTable(
                words.as_mut_ptr() as *mut c_void,
                &mut written,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret != 0 {
            return Err(format!(
                "GetExtendedTcpTable 枚举失败: {}",
                std::io::Error::from_raw_os_error(ret as i32)
            ));
        }
        let bytes = unsafe {
            std::slice::from_raw_parts(words.as_ptr() as *const u8, written as usize)
        };
        if bytes.len() < 4 {
            return Ok(Vec::new());
        }
        let count = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let max_rows = (bytes.len().saturating_sub(4)) / row_size;
        let count = count.min(max_rows);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let offset = 4 + i * row_size;
            // SAFETY: offset + row_size ≤ bytes.len()（count 已按 max_rows 夹紧），
            // read_unaligned 不要求指针对齐；结构体全是 u32，无指针/引用字段。
            let row = unsafe {
                std::ptr::read_unaligned(
                    bytes.as_ptr().add(offset) as *const MIB_TCPROW_OWNER_PID
                )
            };
            out.push(TcpRow {
                local_port: (row.dwLocalPort & 0xffff) as u16,
                remote_addr: row.dwRemoteAddr,
                remote_port: (row.dwRemotePort & 0xffff) as u16,
                pid: row.dwOwningPid,
            });
        }
        Ok(out)
    }

    /// PID → 可执行文件完整路径。
    fn process_path(pid: u32) -> Result<String, String> {
        if pid == 0 {
            return Err("系统 TCP 表返回 PID=0（该连接属于系统内核/受限进程）".to_string());
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return Err(format!(
                "OpenProcess(PID {pid}, PROCESS_QUERY_LIMITED_INFORMATION) 失败: {}（多为权限不足：目标进程权限比本进程高）",
                std::io::Error::last_os_error()
            ));
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        let os_err = std::io::Error::last_os_error();
        unsafe { CloseHandle(handle) };
        if ok == 0 {
            return Err(format!(
                "QueryFullProcessImageNameW(PID {pid}) 失败: {os_err}"
            ));
        }
        buf.truncate((len as usize).min(buf.len()));
        Ok(normalize_path(&String::from_utf16_lossy(&buf)))
    }

    /// 路径 → 文件名（Windows 的分隔符 `\` 与 `/` 都兼容）。
    fn file_name_of(path: &str) -> String {
        path.rsplit(['\\', '/'])
            .next()
            .unwrap_or(path)
            .trim()
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn router(pairs: &[(&str, &str)]) -> AppRouter {
        let (router, warnings) = AppRouter::from_pairs(
            pairs
                .iter()
                .map(|(process, mode)| ((*process).to_string(), (*mode).to_string())),
        );
        assert!(warnings.is_empty(), "意外的规则告警: {warnings:?}");
        router
    }

    /// 2026-12-13 用户口径：选中“仅代理”时，未列出的进程必须直连；选中“排除”时未列出仍走代理。
    /// 「排除/仅代理不能搞反」在引擎层的判据就靠这条测试。
    #[test]
    fn default_decision_follows_routing_mode() {
        let hit = PeerProcess::Known {
            pid: 1,
            name: "chrome.exe".to_string(),
            path: "C:\\Program Files\\Chrome\\chrome.exe".to_string(),
        };
        let miss = PeerProcess::Known {
            pid: 2,
            name: "notepad.exe".to_string(),
            path: "C:\\Windows\\notepad.exe".to_string(),
        };

        // 仅代理（allowlist）：表内 proxy、表外 direct。
        let allow = AppRouting::with_default(router(&[("chrome.exe", "proxy")]), AppDecision::Direct);
        assert!(allow.is_active());
        assert_eq!(allow.decide_from_lookup(hit.clone()), AppDecision::Proxy);
        assert_eq!(allow.decide_from_lookup(miss.clone()), AppDecision::Direct);
        // 空规则的 allowlist 也必须生效（否则“全都不走代理”落不了地）。
        let empty_allow =
            AppRouting::with_default(AppRouter::from_pairs(Vec::<(String, String)>::new()).0, AppDecision::Direct);
        assert!(empty_allow.is_active());
        assert_eq!(empty_allow.decide_from_lookup(miss.clone()), AppDecision::Direct);

        // 排除（blocklist）：表内 direct、表外 proxy。
        let block = AppRouting::with_default(router(&[("chrome.exe", "direct")]), AppDecision::Proxy);
        assert_eq!(block.decide_from_lookup(hit), AppDecision::Direct);
        assert_eq!(block.decide_from_lookup(miss), AppDecision::Proxy);
        // 目录前缀规则命中该目录下所有程序；进程名规则命中任意路径同名进程。
        let by_dir = router(&[("E:\\tools\\", "direct")]);
        assert_eq!(
            by_dir.route_for(
                "a.exe",
                "E:\\tools\\sub\\a.exe"
            ),
            Some(AppRouteMode::Direct)
        );
        assert_eq!(by_dir.route_for("a.exe", "C:\\other\\a.exe"), None);
        let by_name = router(&[("chrome", "proxy")]);
        assert_eq!(
            by_name.route_for("chrome.exe", "D:\\x\\chrome.exe"),
            Some(AppRouteMode::Proxy)
        );

        // 中文进程名 / 中文目录：归一化只做 Unicode 小写与 `/`→`\`，不得丢弃非 ASCII。
        let cn = router(&[("微信.exe", "direct"), ("D:\\工具\\", "proxy")]);
        assert_eq!(
            cn.route_for("微信.exe", "C:\\Users\\a\\微信.exe"),
            Some(AppRouteMode::Direct)
        );
        assert_eq!(
            cn.route_for("a.exe", "D:\\工具\\子目录\\a.exe"),
            Some(AppRouteMode::Proxy)
        );
        assert_eq!(cn.route_for("a.exe", "D:\\别的\\a.exe"), None);
    }

    #[test]
    fn mode_parse_is_case_insensitive_and_trimmed() {
        assert_eq!(AppRouteMode::parse(" proxy "), Some(AppRouteMode::Proxy));
        assert_eq!(AppRouteMode::parse("DIRECT"), Some(AppRouteMode::Direct));
        assert_eq!(AppRouteMode::parse("Block"), Some(AppRouteMode::Block));
        assert_eq!(AppRouteMode::parse("bypass"), None);
        assert_eq!(AppRouteMode::parse(""), None);
    }

    #[test]
    fn matches_process_name_case_insensitively() {
        let r = router(&[("Chrome.EXE", "proxy")]);
        assert_eq!(
            r.route_for("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Some(AppRouteMode::Proxy)
        );
        assert_eq!(r.route_for("CHROME.EXE", "C:\\x\\chrome.exe"), Some(AppRouteMode::Proxy));
    }

    #[test]
    fn matches_stem_without_exe_suffix() {
        let r = router(&[("steam", "direct")]);
        assert_eq!(r.route_for("steam.exe", "D:\\Steam\\steam.exe"), Some(AppRouteMode::Direct));
        assert_eq!(r.route_for("steam", ""), Some(AppRouteMode::Direct));
        assert_eq!(r.route_for("steamwebhelper.exe", ""), None);
    }

    #[test]
    fn matches_full_path_rules() {
        let r = router(&[(
            r"C:\Program Files\Steam\steam.exe",
            "direct",
        )]);
        assert_eq!(
            r.route_for("steam.exe", "C:\\Program Files\\Steam\\steam.exe"),
            Some(AppRouteMode::Direct)
        );
        // 大小写 + 正斜杠都要能命中（配置可能手写）。
        assert_eq!(
            r.route_for("steam.exe", "c:/program files/steam/steam.exe"),
            Some(AppRouteMode::Direct)
        );
        // 同名进程装在别处不命中路径规则。
        assert_eq!(r.route_for("steam.exe", "D:\\Games\\Steam\\steam.exe"), None);
    }

    #[test]
    fn matches_directory_prefix_rules() {
        let r = router(&[("C:\\Program Files\\Steam\\", "direct")]);
        assert_eq!(
            r.route_for("steam.exe", "C:\\Program Files\\Steam\\bin\\steam.exe"),
            Some(AppRouteMode::Direct)
        );
        assert_eq!(r.route_for("steam.exe", "C:\\Program Files\\Other\\steam.exe"), None);
    }

    #[test]
    fn first_matching_rule_wins() {
        // 重复进程名在构建阶段会被忽略，这里直接手搓规则验证"先命中先赢"。
        let r = AppRouter::from_rules(vec![
            AppRule { process: "chrome.exe".into(), mode: AppRouteMode::Direct },
            AppRule { process: "chrome.exe".into(), mode: AppRouteMode::Block },
        ]);
        assert_eq!(r.route_for("chrome.exe", ""), Some(AppRouteMode::Direct));
        assert_eq!(router(&[("chrome.exe", "direct"), ("firefox.exe", "block")])
            .route_for("firefox.exe", ""), Some(AppRouteMode::Block));
    }

    #[test]
    fn unmatched_and_empty_routers_are_none() {
        let empty = AppRouter::default();
        assert!(empty.is_empty());
        assert_eq!(empty.route_for("chrome.exe", "C:\\chrome.exe"), None);
        let r = router(&[("chrome.exe", "proxy")]);
        assert_eq!(r.route_for("firefox.exe", "C:\\firefox.exe"), None);
        assert_eq!(r.route_for("", ""), None);
    }

    #[test]
    fn from_pairs_reports_bad_rules_instead_of_dropping_silently() {
        let (r, warnings) = AppRouter::from_pairs(vec![
            ("  ".to_string(), "proxy".to_string()),
            ("chrome.exe".to_string(), "BYPASS".to_string()),
            ("firefox.exe".to_string(), "direct".to_string()),
            ("firefox.exe".to_string(), "block".to_string()),
        ]);
        assert_eq!(r.len(), 1, "只有一条合法规则");
        assert_eq!(r.route_for("firefox.exe", ""), Some(AppRouteMode::Direct));
        assert_eq!(warnings.len(), 3, "空进程名/未知模式/重复进程名都要被告警: {warnings:?}");
        assert!(warnings[0].contains("process 为空"));
        assert!(warnings[1].contains("BYPASS"));
        assert!(warnings[2].contains("重复"));
    }

    #[test]
    fn describe_lists_rules_for_startup_log() {
        let r = router(&[("chrome.exe", "proxy"), ("steam.exe", "direct")]);
        assert_eq!(r.describe(), "chrome.exe=proxy, steam.exe=direct");
    }

    #[test]
    fn decide_from_lookup_rules() {
        let routing = AppRouting::new(router(&[
            ("chrome.exe", "direct"),
            ("banned.exe", "block"),
            ("other.exe", "proxy"),
        ]));
        let known = |name: &str| PeerProcess::Known {
            pid: 4242,
            name: name.to_string(),
            path: format!("C:\\Program Files\\{name}"),
        };
        assert_eq!(routing.decide_from_lookup(known("chrome.exe")), AppDecision::Direct);
        assert_eq!(routing.decide_from_lookup(known("banned.exe")), AppDecision::Block);
        assert_eq!(routing.decide_from_lookup(known("other.exe")), AppDecision::Proxy);
        // 未命中规则的进程：默认 proxy（不是直连，也不是拒绝）。
        assert_eq!(routing.decide_from_lookup(known("unknown.exe")), AppDecision::Proxy);
        // 拿不到 PID：默认放行（proxy）+ 日志在 decide_for_connection/decide_from_lookup 里写。
        assert_eq!(
            routing.decide_from_lookup(PeerProcess::Unavailable {
                reason: "OpenProcess 拒绝访问 (os error 5)".to_string()
            }),
            AppDecision::Proxy
        );
    }

    #[test]
    fn empty_routing_short_circuits_without_lookup() {
        let routing = AppRouting::new(AppRouter::default());
        assert!(!routing.is_active());
        assert_eq!(
            routing.decide_from_lookup(PeerProcess::Unavailable { reason: "x".into() }),
            AppDecision::Proxy
        );
    }

    #[test]
    fn is_active_tracks_rules() {
        assert!(!AppRouting::new(AppRouter::default()).is_active());
        assert!(AppRouting::new(router(&[("a.exe", "proxy")])).is_active());
    }
}
