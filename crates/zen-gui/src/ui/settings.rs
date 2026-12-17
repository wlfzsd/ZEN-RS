//! 设置页：一比一对齐 Go 原版 `SettingsManager`
//! （`zen-desktop\frontend\src\SettingsManager\index.tsx` + 各控件子目录 + `i18n\locales\zh-CN.json`）。
//!
//! 结构（原版顺序，不得重排）：应用分区（语言 / 自动启动 / 自动下载更新 / 选择主题 / 导出按钮）
//! → 高级分区（上游代理 / 代理端口 / PAC 服务器端口 / 忽略的主机 / 应用路由 / 卸载 CA）
//! → 页脚（Zen / 标语 / 版本（更新日志） / 版权 / GitHub）。
//!
//! 交互口径（照抄原版控件行为）：
//! - **自动保存**：开关、单选、下拉改完立即写配置；文本框失焦（或按回车）写配置。
//!   原版是 500ms 防抖自动保存（`useDebouncedCallback(..., 500)`），没有「保存」按钮。
//! - **运行中禁止修改**：端口 / PAC 端口 / 忽略主机 / 上游代理只在 `start()` 时读取
//!   （见 `docs/RUNTIME_RELOAD.md`：端口在启动时 bind、忽略主机装进 ProxyOptions、上游代理此时解析），
//!   运行中控件禁用并给「请停止代理以修改此设置」（原版 `common.stopProxyToModify` 同款 tooltip）。
//! - 写配置仍是同步的 `ConfigStore::set_*`（原子落盘，见 `zen-core/src/config.rs:783-813`）；
//!   语言 / 主题 / 开机自启 / 证书 / 打开链接走 `ops`，由 `GuiApp` 统一执行。
//!
//! ## 关于「点上游代理区域卡顿」的取证（2026-12-11，用户本轮第 4 条）
//!
//! 静态取证结论：设置页**每帧没有同步磁盘 IO、也没有轮询磁盘**——
//! `backend.config()` 只克隆 `Arc<ConfigStore>`（`zen-net/src/app.rs:729-731`）、
//! `backend.update_status()` 是内存锁内 clone（`zen-net/src/app.rs:786-788`）、
//! CA 读库由状态机闸住（`app.rs:916-920` 先置 `Checking` 再起线程）；配置落盘只发生在
//! 用户真正改值那一刻（`config.rs:783-813`，`.json.tmp` + rename，真实 config.json 约 12-24KB）。
//! 本页原先的额外每帧成本是「每帧重新排版文本量端口宽度」与「两个 ComboBox + 5 条长说明的
//! galley 排版」——现已改成常量宽度（`role::PORT_BOX_WIDTH`）与开关/单选直控；
//! 旧版的「保存」按钮也去掉了，写盘次数从“每次点保存”降为“每次编辑结束一次”。
//! 无法在本轮复现 GUI 交互卡顿（父代理明确禁止启动 GUI，另一代理正在跑验收），
//! 故只能给出上述静态取证 + 去掉可消除的每帧成本，不宣称“已修复卡顿”。

use std::io::Read;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{note, Action, AppView, Message};
use crate::backend::Backend;
use crate::i18n::{t, tr, Lang};
use crate::sysints;
use crate::theme::{palette_of, role, RADIUS};
use zen_core::config::{RoutingConfig, RoutingMode, UiTheme};
use zen_core::config_apps::AppRuleConfig;

/// 本仓库 GitHub 链接（页脚最后一行的按钮）。
pub const GITHUB_URL: &str = "https://github.com/wlfzsd/ZEN-RS";

// ---------- 原版文案（逐字取自 `zen-desktop\frontend\src\i18n\locales\zh-CN.json`） ----------
// 这些常量是为了「文案可被测试断言」而存在；渲染时用 `i18n::t(lang, 常量, 英文)`。
/// `zh-CN.json:40` common.stopProxyToModify
pub const STOP_NOTE: &str = "请停止代理以修改此设置";
/// `zh-CN.json:172` settings.language.helper
pub const HELPER_LANGUAGE: &str = "选择您偏好的语言";
/// `zh-CN.json:31` autoStartSwitch.description
pub const HELPER_AUTOSTART: &str = "登录时自动启动 Zen";
/// `zh-CN.json:187` settings.updates.description
pub const HELPER_AUTOUPDATE: &str = "启用后，Zen 将自动检查更新。";
/// `zh-CN.json:129` portInput.description
pub const PORT_DESC: &str = "代理服务器监听的端口（0 为随机）。";
/// `zh-CN.json:130` portInput.helper
pub const PORT_HELPER: &str = "使用 1024 以下的端口可能需要管理员权限。";
/// `zh-CN.json:123` pacPortInput.description
pub const PAC_DESC: &str = "PAC（代理自动配置）服务器监听的端口（0 为随机）。";
/// `zh-CN.json:124` pacPortInput.helper
pub const PAC_HELPER: &str = "使用 1024 以下的端口可能需要管理员权限。";
/// `zh-CN.json:86` ignoredHostsInput.description
pub const IGNORED_DESC: &str = "不使用代理的主机。用于证书固定或代理干扰的服务。";
/// `zh-CN.json:87` ignoredHostsInput.helper
pub const IGNORED_HELPER: &str = "每行一个主机名。";
/// 上游代理说明两行（`UpstreamProxyInput.tsx` 的 description/helper；中文文案见该文件 i18n key
/// `upstreamProxyInput.*`，与 AUTH 截图 `07b-upstream-top.png` 完全一致）。
pub const UPSTREAM_DESC: &str = "将所有出站流量经上游代理转发。支持 HTTP、HTTPS 与 SOCKS5。";
pub const UPSTREAM_HELPER: &str = "修改在代理重启后生效。";
/// `zh-CN.json:23` appRoutingSettings.description
pub const ROUTING_DESC: &str = "选择哪些应用应使用 Zen 的代理。";
/// 未实现说明（原版没有；本轮按「占位要如实标注」要求加的一行，见项目主 `AGENTS.md` 缺口清单）。
pub const ROUTING_UNIMPLEMENTED: &str =
    "分流尚未接入代理（代理侧只读 proxy.routing.apps），本页保存的配置不会改变分流行为。";
/// `zh-CN.json:22` appRoutingSettings.blocklistMode
pub const ROUTING_BLOCKLIST: &str = "代理除选中项以外的所有应用";
/// `zh-CN.json:21` appRoutingSettings.allowlistMode
pub const ROUTING_ALLOWLIST: &str = "仅代理选中的应用";
/// 应用路由多行框的占位（用户 2026-12-13 给定原文；内容为空时以灰字显示，输入后消失）。
pub const ROUTING_HINT: &str = "支持路径匹配和进程名匹配\nE:\\zen-target\\release\nE:\\zen-target\\release\\zen-plus-rs.exe\nzen-plus-rs.exe";
/// 应用路由多行框占位（英文；官方词表无此 key，10 语种回退英文、zh-TW 回退简体）。
pub const ROUTING_HINT_EN: &str = "Supports path matching and process-name matching\nE:\\zen-target\\release\nE:\\zen-target\\release\\zen-plus-rs.exe\nzen-plus-rs.exe";

/// 一行输入 → 路由选择器（`routing.apps[].process` 的归一形态）。
///
/// - 以 `\`/`/` 结尾：目录前缀（原样保留，去掉多余首尾空白）。
/// - 含分隔符但不是 exe（目录路径）：补 `\` 变成前缀匹配。
/// - 含分隔符且以 `.exe` 结尾：完整 exe 路径（精确匹配）。
/// - 不含分隔符：进程名（`chrome.exe` / `chrome`）。
pub fn app_selector(line: &str) -> Option<String> {
    let raw = line.trim().trim_matches('"').trim();
    if raw.is_empty() {
        return None;
    }
    let is_path = raw.contains('\\') || raw.contains('/');
    if !is_path {
        return Some(raw.to_string());
    }
    if raw.ends_with('\\') || raw.ends_with('/') {
        return Some(raw.replace('/', "\\"));
    }
    if raw.to_ascii_lowercase().ends_with(".exe") {
        return Some(raw.replace('/', "\\"));
    }
    // 目录路径：补分隔符 ⇒ 引擎按目录前缀匹配该目录下所有程序。
    Some(format!("{}\\", raw.replace('/', "\\")))
}

/// 多行文本 → 去空行/去重的行列表（保持输入顺序）。
pub fn parse_app_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(sel) = app_selector(line) {
            if !out.iter().any(|e| e.eq_ignore_ascii_case(&sel)) {
                out.push(sel);
            }
        }
    }
    out
}

/// 行列表 + 模式 → `routing.apps` 规则。
///
/// **排除与仅代理不能搞反**：Blocklist（代理除选中项以外）= 选中项 direct；
/// Allowlist（仅代理选中项）= 选中项 proxy。未列出者的默认去向由 `routing.mode` 决定。
pub fn routing_rules_for(lines: &[String], mode: RoutingMode) -> Vec<AppRuleConfig> {
    let rule_mode = match mode {
        RoutingMode::Blocklist => "direct",
        RoutingMode::Allowlist => "proxy",
    };
    lines
        .iter()
        .map(|line| AppRuleConfig {
            process: line.clone(),
            mode: rule_mode.to_string(),
        })
        .collect()
}
/// `zh-CN.json:154` settings.about.tagline
pub const TAGLINE: &str = "您的全面广告拦截与隐私保护工具";
/// `zh-CN.json:153` settings.about.changelog
pub const CHANGELOG_LABEL: &str = "更新日志";
/// 页脚版权（原版 `index.tsx` 的 `.settings-manager__about` 最后一行的字面量）。
pub const COPYRIGHT: &str = "© 2026 Zen contributors";
/// 「从 Go 版导入配置」按钮文案（本移植新增；原版没有该按钮）。
///
/// 2026-12-13 用户需求「配置要兼容 go 版 zen，最好直接读它的配置」：首次启动已自动导入，
/// 此按钮用于「配置已被本程序改过/想重新拉取 Go 配置」时显式重导（只读 Go 文件）。
pub const GO_IMPORT_LABEL: &str = "从 Go 版导入配置";
/// 「从 Go 版导入配置」结果提示在 egui 临时数据里的键（导入是按钮直接调 ConfigStore，不经 app.rs）。
const GO_IMPORT_RESULT_ID: &str = "settings.go_import.result";
/// 导入前确认弹窗的开关（egui 临时数据；true＝正在确认）。
const GO_IMPORT_CONFIRM_ID: &str = "settings.go_import.confirm";

/// 上游代理首行的**端口列宽**：Go CSS
/// `.settings-manager__upstream-proxy-port{flex:0 0 5.5rem}` ⇒ 5.5×16 = 88px 固定。
/// 截图实测印证：`07b-upstream-top.png` 端口框 `x=316..403` ⇒ 88 宽、`y=146..175` ⇒ 30 高。
const UP_ROW_PORT_W: f32 = 88.0;
/// 上游代理 flex 行的列间隙：Go CSS `.settings-manager__upstream-proxy-row{gap:6px}`。
/// 截图实测印证：下拉右缘 118 → 主机左缘 125、主机右缘 309 → 端口左缘 316（各 6px 空白）。
const UP_ROW_GAP: f32 = 6.0;

/// 端口输入框（`PortInput`）：文本 + 校验（0 = 自动）。
pub struct PortInput {
    pub text: String,
}

impl PortInput {
    pub fn new(value: i32) -> Self {
        Self { text: value.to_string() }
    }

    /// 解析成端口；错误信息可直接展示给用户。
    pub fn parse(&self, lang: Lang) -> Result<i32, String> {
        let raw = self.text.trim();
        if raw.is_empty() {
            return Err(
                tr(lang, "端口不能为空（0 表示自动分配）", "Port cannot be empty (0 = auto-assign)")
                    .to_string(),
            );
        }
        let value: i32 = raw.parse().map_err(|_| {
            crate::trf!(lang, "端口必须是 0-65535 的整数，收到：{}", "Port must be an integer from 0 to 65535, got: {}", raw)
        })?;
        if !(0..=65535).contains(&value) {
            return Err(crate::trf!(lang, "端口超出范围（0-65535）：{}", "Port out of range (0-65535): {}", value));
        }
        Ok(value)
    }
}

/// 数字框右侧上下箭头步进：`+1` / `-1`，夹在 0..=65535（原版 NumericInput 的 min/max）。
///
/// 说明：这是**控件步进**的边界，不是配置下限——配置值原样落盘（规则30：此处没有夹紧配置）。
pub fn step_port_text(current: &str, delta: i32) -> String {
    let base = current.trim().parse::<i32>().unwrap_or(0);
    (base + delta).clamp(0, 65535).to_string()
}

/// 上游代理表单。
pub struct UpstreamForm {
    pub enabled: bool,
    pub kind: zen_core::config::UpstreamProxyType,
    pub host: String,
    pub port: String,
    pub username: String,
    pub password: String,
    /// `upstream.tls.*`：表单不编辑，但保存时必须原样带回，否则用户保存上游设置会清零信任配置。
    pub tls: zen_core::config::UpstreamTlsConfig,
}

impl UpstreamForm {
    pub fn from_config(up: &zen_core::config::UpstreamProxyConfig) -> Self {
        Self {
            enabled: up.enabled,
            kind: up.kind.clone().unwrap_or(zen_core::config::UpstreamProxyType::Http),
            host: up.host.clone(),
            port: if up.port == 0 { String::new() } else { up.port.to_string() },
            username: up.username.clone(),
            password: up.password.clone(),
            tls: up.tls.clone(),
        }
    }

    /// 表单 → 配置结构。端口非法直接返回中文错误（不做静默 clamp）。
    pub fn to_config(&self, lang: Lang) -> Result<zen_core::config::UpstreamProxyConfig, String> {
        let port = if self.port.trim().is_empty() {
            0u16
        } else {
            self.port
                .trim()
                .parse::<u16>()
                .map_err(|_| {
                    crate::trf!(lang, "上游代理端口必须是 1-65535 的整数，收到：{}", "Upstream proxy port must be an integer from 1 to 65535, got: {}", self.port)
                })?
        };
        Ok(zen_core::config::UpstreamProxyConfig {
            enabled: self.enabled,
            kind: Some(self.kind.clone()),
            host: self.host.trim().to_string(),
            port,
            username: self.username.clone(),
            password: self.password.clone(),
            tls: self.tls.clone(),
        })
    }
}

// ---------------------------------------------------------------------------
// 「测试上游」：上游 TCP 连通性探测（后台线程 + mpsc，禁止阻塞界面帧）
// ---------------------------------------------------------------------------

/// 探测阶段（决定结果行文案与颜色）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamProbePhase {
    /// 已连上，尚未等到对端应用层响应（先给绿字，不等）。
    Connected,
    /// 连上且收到对端首字节/关闭（最终态）。
    Responded,
    /// 连上但 30 秒窗口内没有任何应用层响应（红字）。
    NoResponse,
    /// 10 秒内没连上（红字）。
    Failed,
}

/// 上游 TCP 探测结果（后台线程 → 界面线程）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamProbeResult {
    /// 是否连上。
    pub ok: bool,
    /// 失败原文（`连接失败：<原因>`）；成功为 `None`。
    pub error: Option<String>,
    /// `TcpStream::connect_timeout` 返回时的耗时（毫秒）。
    pub connect_ms: u128,
    /// 探测总耗时（毫秒）：连接 + 等对端应用层响应（关闭或首字节）。
    pub elapsed_ms: u128,
    /// 阶段：连接成功先发一帧，收到响应/窗口到期再发最终帧。
    pub phase: UpstreamProbePhase,
}

/// 「测试上游」按钮状态机（页面本地状态；后台线程结果经 mpsc 回填）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamProbeState {
    /// 还没点过（不渲染结果行，保持原版布局）。
    Idle,
    /// 后台线程探测中。
    Running { host: String, port: u16 },
    /// 出结果了（成功/失败都在这里；失败文案不空白）。
    Done { host: String, port: u16, result: UpstreamProbeResult },
}

/// 连接超时：10 秒内没连上 ⇒ 红字「测试上游超时」。
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 应用层响应窗口：连上后最多再等 30 秒；期间一有响应就立刻更新（用户口径 2026-12-13）。
const UPSTREAM_RESPONSE_WINDOW: Duration = Duration::from_secs(30);
/// 等响应的轮询粒度：读 1 字节的超时片，切成小片以便"有结果立刻更新"。
const UPSTREAM_RESPONSE_TICK: Duration = Duration::from_millis(200);

/// 同步探测一次上游（**只在后台线程里跑**，界面线程禁止直接调用）。
///
/// 语义（2026-12-13 用户口径）：
/// - 连接超时 10 秒 ⇒ 红字「测试上游超时」；
/// - 连上就立刻上报「连接 N ms」，不等应用层响应（旧实现要等满 6 秒才出结果）；
/// - 之后最多再等 30 秒应用层响应，期间一有响应立刻更新；
/// - 30 秒内没有任何响应 ⇒ 红字「已连接，但 30 秒内无应用层响应」。
pub fn probe_upstream_tcp(host: &str, port: u16, lang: Lang) -> UpstreamProbeResult {
    let mut last = None;
    probe_upstream_stream(host, port, lang, |r| last = Some(r));
    last.unwrap_or_else(|| {
        probe_failed(
            lang,
            Instant::now(),
            tr(lang, "探测没有产生结果", "Probe produced no result"),
        )
    })
}

/// 分阶段探测，每个阶段都通过 `emit` 立刻回传（界面据此即时刷新）。
fn probe_upstream_stream(
    host: &str,
    port: u16,
    lang: Lang,
    mut emit: impl FnMut(UpstreamProbeResult),
) -> UpstreamProbeResult {
    let started = Instant::now();
    let host = host.trim();
    if host.is_empty() {
        let r = probe_failed(lang, started, tr(lang, "主机为空", "Host is empty"));
        emit(r.clone());
        return r;
    }
    // DNS 解析可能阻塞（超时由系统决定），但调用方是后台线程，界面不受影响。
    let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(err) => {
            let r = probe_failed(
                lang,
                started,
                crate::trf!(lang, "解析主机失败：{}", "Failed to resolve host: {}", err),
            );
            emit(r.clone());
            return r;
        }
    };
    if addrs.is_empty() {
        let r = probe_failed(
            lang,
            started,
            crate::trf!(lang, "解析主机失败：{} 没有可用地址", "Failed to resolve host: {} has no available address", host),
        );
        emit(r.clone());
        return r;
    }
    let mut last_error = tr(lang, "没有可用地址", "No available address").to_string();
    for addr in addrs {
        let left = UPSTREAM_CONNECT_TIMEOUT.saturating_sub(started.elapsed());
        let left = if left.is_zero() { Duration::from_millis(1) } else { left };
        match TcpStream::connect_timeout(&addr, left) {
            Ok(mut stream) => {
                let connect_ms = started.elapsed().as_millis();
                // 先报「已连接」：界面立刻更新，不傻等应用层。
                emit(UpstreamProbeResult {
                    ok: true,
                    error: None,
                    connect_ms,
                    elapsed_ms: connect_ms,
                    phase: UpstreamProbePhase::Connected,
                });
                // 再等应用层响应，最多 30 秒；切成 200ms 片，任何响应立刻上报。
                let mut byte = [0u8; 1];
                while started.elapsed() < UPSTREAM_RESPONSE_WINDOW {
                    let _ = stream.set_read_timeout(Some(UPSTREAM_RESPONSE_TICK));
                    match stream.read(&mut byte) {
                        Ok(_) => {
                            let r = UpstreamProbeResult {
                                ok: true,
                                error: None,
                                connect_ms,
                                elapsed_ms: started.elapsed().as_millis(),
                                phase: UpstreamProbePhase::Responded,
                            };
                            emit(r.clone());
                            return r;
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            // 本片无数据：继续等（窗口内）。
                        }
                        Err(err) => {
                            let r = UpstreamProbeResult {
                                ok: false,
                                error: Some(crate::trf!(lang, "已连接，但等待响应失败：{}", "Connected, but waiting for a response failed: {}", err)),
                                connect_ms,
                                elapsed_ms: started.elapsed().as_millis(),
                                phase: UpstreamProbePhase::NoResponse,
                            };
                            emit(r.clone());
                            return r;
                        }
                    }
                }
                let r = UpstreamProbeResult {
                    ok: false,
                    error: Some(
                        tr(
                            lang,
                            "已连接，但 30 秒内无应用层响应",
                            "Connected, but no application-layer response within 30 seconds",
                        )
                        .to_string(),
                    ),
                    connect_ms,
                    elapsed_ms: started.elapsed().as_millis(),
                    phase: UpstreamProbePhase::NoResponse,
                };
                emit(r.clone());
                return r;
            }
            Err(err) => last_error = format!("{addr}：{err}"),
        }
    }
    let elapsed_ms = started.elapsed().as_millis();
    let timed_out = started.elapsed() >= UPSTREAM_CONNECT_TIMEOUT;
    let r = UpstreamProbeResult {
        ok: false,
        error: Some(if timed_out {
            crate::trf!(lang, "测试上游超时：10 秒内未连上（最后错误：{}）", "Upstream test timed out: could not connect within 10 seconds (last error: {})", last_error)
        } else {
            crate::trf!(lang, "连接失败：{}", "Connection failed: {}", last_error)
        }),
        connect_ms: elapsed_ms,
        elapsed_ms,
        phase: UpstreamProbePhase::Failed,
    };
    emit(r.clone());
    r
}

/// 失败结果（统一 `连接失败：<原因>` 前缀，界面原样显示，不静默空白）。
fn probe_failed(lang: Lang, started: Instant, reason: impl std::fmt::Display) -> UpstreamProbeResult {
    let elapsed_ms = started.elapsed().as_millis();
    UpstreamProbeResult {
        ok: false,
        error: Some(crate::trf!(lang, "连接失败：{}", "Connection failed: {}", reason)),
        connect_ms: elapsed_ms,
        elapsed_ms,
        phase: UpstreamProbePhase::Failed,
    }
}

/// 结果行文案：连接成功=`… · 连接 <n> ms`；收到响应再加 `· 响应 <m> ms`；失败/超时用原文。
pub fn upstream_probe_text(host: &str, port: u16, lang: Lang, result: &UpstreamProbeResult) -> String {
    match result.phase {
        UpstreamProbePhase::Connected => crate::trf!(lang, "测试上游：{}:{} · 连接 {} ms", "Test upstream: {}:{} · connected in {} ms", host, port, result.elapsed_ms),
        UpstreamProbePhase::Responded => crate::trf!(lang, "测试上游：{}:{} · 连接 {} ms · 响应 {} ms", "Test upstream: {}:{} · connected in {} ms · responded in {} ms", host, port, result.connect_ms, result.elapsed_ms),
        UpstreamProbePhase::NoResponse | UpstreamProbePhase::Failed => result
            .error
            .clone()
            .unwrap_or_else(|| {
                tr(lang, "连接失败：未知错误", "Connection failed: unknown error").to_string()
            }),
    }
}

/// 起后台线程探测（返回结果通道；界面每帧 try_recv，不 join、不阻塞）。
fn spawn_upstream_probe(host: String, port: u16, lang: Lang) -> mpsc::Receiver<UpstreamProbeResult> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let host_for_emit = host.clone();
        probe_upstream_stream(&host, port, lang, move |result| {
            // 日志锚点（验收用）：`测试上游 host=<> port=<> phase=? elapsed_ms=<> connect_ms=<> ok=<>`。
            zen_core::zlog_info!(
                "测试上游 host={} port={} phase={:?} elapsed_ms={} connect_ms={} ok={}",
                host_for_emit,
                port,
                result.phase,
                result.elapsed_ms,
                result.connect_ms,
                result.ok
            );
            let _ = tx.send(result);
        });
    });
    rx
}

/// 点「测试上游」：校验表单里的主机/端口 → 起后台线程（校验失败不静默，按失败文案显示）。
fn start_upstream_probe(page: &mut SettingsPage, lang: Lang) {
    let host = page.upstream.host.trim().to_string();
    let parsed = if host.is_empty() {
        Err(tr(lang, "主机为空", "Host is empty").to_string())
    } else {
        match page.upstream.port.trim() {
            "" => Err(
                tr(lang, "端口为空（0 表示自动分配），无法探测", "Port is empty (0 = auto-assign); cannot probe")
                    .to_string(),
            ),
            raw => match raw.parse::<u16>() {
                Ok(0) => Err(
                    tr(lang, "端口 0 表示自动分配，无法探测", "Port 0 means auto-assign; cannot probe")
                        .to_string(),
                ),
                Ok(port) => Ok(port),
                Err(_) => Err(crate::trf!(lang, "端口必须是 1-65535 的整数，收到：{}", "Port must be an integer from 1 to 65535, got: {}", raw)),
            },
        }
    };
    match parsed {
        Ok(port) => {
            page.upstream_probe = UpstreamProbeState::Running { host: host.clone(), port };
            page.upstream_probe_rx = Some(spawn_upstream_probe(host, port, lang));
        }
        Err(reason) => {
            page.upstream_probe = UpstreamProbeState::Done {
                host,
                port: 0,
                result: probe_failed(lang, Instant::now(), reason),
            };
        }
    }
}

/// 每帧轮询探测结果（Empty 时请求 16ms 后重绘：有结果立刻落进界面，不傻等）。
fn poll_upstream_probe(ctx: &egui::Context, page: &mut SettingsPage, lang: Lang) {
    let Some(rx) = page.upstream_probe_rx.as_ref() else { return };
    // 一次取空队列：连接帧先到、响应帧后到，多帧都要立刻更新界面。
    loop {
        match rx.try_recv() {
            Ok(result) => {
                let finished = !matches!(result.phase, UpstreamProbePhase::Connected);
                if let UpstreamProbeState::Running { host, port } = &page.upstream_probe {
                    let (host, port) = (host.clone(), *port);
                    page.upstream_probe = UpstreamProbeState::Done { host, port, result };
                }
                if finished {
                    page.upstream_probe_rx = None;
                    return;
                }
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(16));
                return;
            }
            Err(mpsc::TryRecvError::Disconnected) => break,
        }
    }
    // 通道断开：探测线程异常退出（不能静默空白，给红字失败文案）。
    page.upstream_probe_rx = None;
    if let UpstreamProbeState::Running { host, port } = &page.upstream_probe {
        let (host, port) = (host.clone(), *port);
        page.upstream_probe = UpstreamProbeState::Done {
            host,
            port,
            result: UpstreamProbeResult {
                ok: false,
                error: Some(
                    tr(
                        lang,
                        "连接失败：探测线程异常退出",
                        "Connection failed: probe thread exited unexpectedly",
                    )
                    .to_string(),
                ),
                connect_ms: 0,
                elapsed_ms: 0,
                phase: UpstreamProbePhase::Failed,
            },
        };
    }
}

/// 证书库实际安装状态。
///
/// 判定只以下面这个「读库结果」为准；`config.certmanager.ca_installed` 是安装/卸载动作写下的
/// 缓存值，只作日志与参考，不参与「已安装/未安装」判定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaStoreState {
    /// 尚未查询（初值；真实 GUI 启动时会立即发起一次只读查询）。
    Unknown,
    /// 查询进行中。
    Checking,
    /// 当前 CA 的 SHA-1 指纹在用户 Root 库中。
    Installed,
    /// 当前 CA 的 SHA-1 指纹不在库中（同名旧证书不算）。
    NotInstalled,
    /// 查询失败（certutil 出错等），保留错误原文，界面原样显示。
    Error(String),
}

/// 证书库实际状态 → 文案（判据是读库结果，不是配置标志）。原版没有这块文字，只放在按钮悬停里。
pub fn cert_store_state_label(state: &CaStoreState, lang: Lang) -> String {
    match state {
        CaStoreState::Unknown => tr(lang, "尚未查询", "Not checked yet").to_string(),
        CaStoreState::Checking => tr(lang, "正在读取证书库…", "Reading certificate store…").to_string(),
        CaStoreState::Installed => tr(
            lang,
            "已安装（当前 CA 指纹在库中）",
            "Installed (current CA fingerprint is in the store)",
        )
        .to_string(),
        CaStoreState::NotInstalled => {
            tr(
                lang,
                "未安装（当前 CA 指纹不在库中；同名旧证书不算）",
                "Not installed (current CA fingerprint is not in the store; an older certificate with the same name does not count)",
            )
            .to_string()
        }
        CaStoreState::Error(err) => {
            crate::trf!(lang, "读取失败：{}", "Read failed: {}", err)
        }
    }
}

/// 设置页本地状态（渲染态的 UI 草稿；配置真源始终是 `ConfigStore`）。
pub struct SettingsPage {
    pub port: PortInput,
    pub pac_port: PortInput,
    pub ignored_hosts: String,
    pub upstream: UpstreamForm,
    /// 「测试上游」按钮状态（后台探测线程结果经 mpsc 回填）。
    pub upstream_probe: UpstreamProbeState,
    /// 探测线程结果通道（存在＝探测进行中；每帧 try_recv，不阻塞）。
    upstream_probe_rx: Option<mpsc::Receiver<UpstreamProbeResult>>,
    pub autostart: bool,
    /// 读取/切换开机自启失败时的错误文案（页面内显示，不静默）
    pub autostart_error: Option<String>,
    /// 应用路由模式（与 `proxy.routing.mode` 联动）。
    pub routing_mode: RoutingMode,
    /// 最近一次「检查更新」的结果（由 `app.rs` 写入；本页只在开关悬停里显示）。
    pub update_result: Option<zen_core::update::UpdateCheck>,
    /// 用户 Root 证书库的实际安装状态（`ca_store`；见 [`CaStoreState`]）。
    pub ca_store: CaStoreState,
    pub message: Option<Message>,
    pub debug_message: Option<Message>,
    /// 应用路由多行输入框的当前文本（一行一条；目录/完整 exe 路径/进程名）。
    pub routing_text: String,
    /// 上一次因编辑触发保存的文本（用于"改了就存"，不依赖失焦）。
    routing_saved_text: String,
    /// 最近一次编辑的时刻（去抖：停手 400ms 落盘，防切页签丢失）。
    routing_dirty_at: Option<std::time::Instant>,
}

impl SettingsPage {
    pub fn new(view: &AppView) -> Self {
        let proxy = &view.config.proxy;
        // 开机自启的初始状态 = 当前用户注册表里的真实值（只读查询）；读失败不当"关闭"了事，
        // 错误文案留在页面上显示。
        let (autostart, autostart_error) = autostart_state(read_autostart_state(view.lang), view.lang);
        Self {
            port: PortInput::new(proxy.port),
            pac_port: PortInput::new(proxy.pac_port),
            ignored_hosts: proxy.ignored_hosts.join("\n"),
            upstream: UpstreamForm::from_config(&proxy.upstream),
            upstream_probe: UpstreamProbeState::Idle,
            upstream_probe_rx: None,
            autostart,
            autostart_error,
            routing_mode: proxy.routing.mode,
            update_result: None,
            ca_store: CaStoreState::Unknown,
            message: None,
            debug_message: None,
            routing_text: proxy.routing.app_paths.join("\n"),
            routing_saved_text: proxy.routing.app_paths.join("\n"),
            routing_dirty_at: None,
        }
    }

    /// 重新从注册表读取真实状态（自启动切换失败后调用，把界面拉回真实值）。
    pub fn refresh_autostart(&mut self, lang: Lang) {
        let (autostart, autostart_error) = autostart_state(read_autostart_state(lang), lang);
        self.autostart = autostart;
        self.autostart_error = autostart_error;
    }
}

/// 查询开机自启的当前状态（只读注册表，不修改）。
fn read_autostart_state(lang: Lang) -> Result<bool, String> {
    sysints::autostart_enabled(lang).map_err(|err| err.to_string())
}

/// 自启动开关的初始状态映射：`Ok` 用真实值；`Err` 关闭但保留可读错误（页面显示，不静默）。
pub fn autostart_state(real: Result<bool, String>, lang: Lang) -> (bool, Option<String>) {
    match real {
        Ok(enabled) => (enabled, None),
        Err(err) => (
            false,
            Some(crate::trf!(lang, "读取开机自启状态失败：{}", "Failed to read autostart state: {}", err)),
        ),
    }
}

/// 解析忽略主机文本（一行一个，trim、丢空行）。
pub fn parse_hosts(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// 解析「应用路由」的应用路径文本（一行一个；trim、丢空行、去重）。
pub fn parse_app_paths(text: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| seen.insert(line.to_string()))
        .map(str::to_string)
        .collect()
}

/// 「添加应用」的合并逻辑：新路径按不区分大小写去重追加（原版 AddApp 也做去重）。
///
/// 没有文件选择器（`zen-gui\Cargo.toml` 无 rfd；`ui\rules.rs:4` 明确不引入对话框依赖），
/// 所以由用户在输入框里粘贴 exe 路径，这里只做与原生选择器等价的“去重 + 追加”。
pub fn add_app_paths(existing: &[String], input: &str) -> Vec<String> {
    let mut out: Vec<String> = existing.to_vec();
    for path in parse_app_paths(input) {
        if !out.iter().any(|kept| kept.eq_ignore_ascii_case(&path)) {
            out.push(path);
        }
    }
    out
}

/// 应用列表行显示的 exe 名（原版取 `path.basename`）。
pub fn app_display_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path)
        .to_string()
}

/// 需要重启代理才生效的保存成功提示（四处：代理端口 / PAC 端口 / 忽略的主机 / 上游代理）。
fn saved_restart_required(lang: Lang, detail: impl std::fmt::Display) -> Message {
    Message::ok(crate::trf!(lang, "{}；重启代理后生效", "{}; takes effect after the proxy restarts", detail))
}

/// 「自动下载更新」开关 ↔ 配置枚举的映射。
///
/// 原版只有两种状态：`AUTOMATIC`（开关开）与 `DISABLED`（开关关）。
/// 本项目配置枚举还有第三态 `Prompt`（启动只检查不下载）：按“开关开=自动检查”显示为开，
/// 但**不改写**存量 `Prompt` 值——只有用户真的拨动开关才落 `Automatic`/`Disabled`。
pub fn update_switch_on(policy: &zen_core::config::UpdatePolicy) -> bool {
    matches!(policy, zen_core::config::UpdatePolicy::Automatic)
}

/// 开关状态 → 要写入的更新策略（原版 `SetUpdatePolicy(AUTOMATIC/DISABLED)`）。
pub fn update_policy_from_switch(on: bool) -> zen_core::config::UpdatePolicy {
    if on {
        zen_core::config::UpdatePolicy::Automatic
    } else {
        zen_core::config::UpdatePolicy::Disabled
    }
}

/// 主题选项文案（`zh-CN.json:180-183`）。
fn theme_option_label(lang: Lang, theme: UiTheme) -> &'static str {
    match theme {
        UiTheme::Auto => t(lang, "跟随系统主题", "Follow system theme"),
        UiTheme::Light => t(lang, "浅色", "Light"),
        UiTheme::Dark => t(lang, "深色", "Dark"),
    }
}

/// Blueprint `.bp6-radio` 的默认外观（真源＝`zen-desktop/frontend/node_modules/@blueprintjs/core/lib/css/blueprint.css`；
/// Go 设置页 `ThemeSelector\index.tsx` 用 `<RadioGroup>`+`<Radio>`，没有自定义 CSS，走的就是这套默认值）：
/// · 指示器 16×16（`:6849-6860` `width/height:1em` + `font-size:16px`），`border-radius:50%`（`:7017-7018`）；
/// · 未选中：透明底 + 1px 内描边 `#738091`（`:6846`），暗色 `#8f99a8`（`:7268`）；
/// · 选中：填充 `#2d72d2`（`:6744`）+ 中心白点（`:7021`
///   `radial-gradient(#ffffff,#ffffff 28%,transparent 32%)`；::before 也是 1em×1em（`:6865-6866`），
///   按 radial-gradient 默认 farthest-corner 换算：白点实心半径 0.28×√(8²+8²)≈3.17px、
///   渐变外缘 0.32×11.31px≈3.62px；egui 侧的等效实心半径与推导见下方 `D * 0.225` 处注释）
///   + 1px 内描边 `rgba(17,20,24,.2)`（`:6745`）/ 暗 `rgba(255,255,255,.1)`（`:6777`）；
///   悬停 `#215db0`（`:6755`）、按下 `#184a90`（`:6763`）；
/// · 指示器→文字 8px（`:6852` `margin-inline-end:8px`），行距 8px（`:6822` `margin-bottom:8px`）。
/// 行高说明：Blueprint 行距 8px 会让三行总高比替换前的 `ui.radio_value` 高出一截，进而把设置页下方
/// 内容顶上去；这里取 ROW_H=27（= 指示器 16 + 底部余量 11，等价于替换前每行的垂直占位），
/// 保证"上层控件位置不变"。水平间距（8px）与颜色/形状严格照 Blueprint。
/// 返回 true ＝ 本项被点击。
fn blueprint_radio(ui: &mut egui::Ui, selected: bool, label: &str) -> bool {
    use egui::{Align2, Color32, FontId, Sense, Stroke, pos2, vec2};
    const D: f32 = 16.0; // 指示器直径 = 1em @ font-size:16px
    const GAP: f32 = 8.0; // 指示器→文字（:6852）
    const ROW_H: f32 = 27.0; // 行高＝替换前 `ui.radio_value` 的垂直占位（见上方说明）
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), ROW_H), Sense::click());
    let dark = ui.visuals().dark_mode;
    let ring = if dark {
        Color32::from_rgb(0x8f, 0x99, 0xa8) // :7268 暗色描边
    } else {
        Color32::from_rgb(0x73, 0x80, 0x91) // :6846 亮色描边
    };
    let inset = if dark {
        Color32::from_rgba_unmultiplied(0xff, 0xff, 0xff, 26) // :6777 rgba(255,255,255,.1)
    } else {
        Color32::from_rgba_unmultiplied(0x11, 0x14, 0x18, 51) // :6745 rgba(17,20,24,.2)
    };
    let c = pos2(rect.left() + D * 0.5, rect.top() + D * 0.5);
    let painter = ui.painter();
    let r = D * 0.5 - 0.5; // 1px 描边落在圆盘边界上
    if selected {
        let fill = if resp.is_pointer_button_down_on() {
            Color32::from_rgb(0x18, 0x4a, 0x90) // :6763 按下
        } else if resp.hovered() {
            Color32::from_rgb(0x21, 0x5d, 0xb0) // :6755 悬停
        } else {
            Color32::from_rgb(0x2d, 0x72, 0xd2) // :6744 选中填充
        };
        painter.circle_filled(c, D * 0.5, fill);
        // :7021 白点：Go 原版实测纯白核 6×6px（`测试临时\ui-authority-20261211\13-settings-light-restored.png`
        // 逐像素），同一控件蓝盘同为 16px；egui 0.38 的实心圆走预栅格盘纹理
        // （epaint `tessellator.rs:1669-1680` 选盘 + `texture_atlas.rs:115-122` 每盘 1 texel 抗锯齿），
        // r=3.2 时纯白核只有 4px。取 r=D*0.225=3.6px 后跨到 r=5.657 盘（羽化 0.64px），
        // 纯白核 6px、d=4px 处 alpha≈0.19 与 Go 实测一致；3.6px 亦等于 CSS 渐变外缘 32%×11.31px≈3.62px。
        // 依据: zen-desktop/frontend/node_modules/@blueprintjs/core/lib/css/blueprint.css:7020-7022
        // 移除条件: 升级 egui 后重跑 `测试临时\ui-radio-20261213\measure_radio.ps1`，纯白核不再等于 6px 时重算。
        painter.circle_filled(c, D * 0.225, Color32::WHITE);
        painter.circle_stroke(c, r, Stroke::new(1.0, inset));
    } else {
        painter.circle_stroke(c, r, Stroke::new(1.0, ring)); // 空心圈
    }
    let text = ui.visuals().text_color();
    painter.text(
        pos2(c.x + D * 0.5 + GAP, c.y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.0),
        text,
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

/// 路由模式文案（`zh-CN.json:21-22`）。
fn routing_mode_label(lang: Lang, mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::Blocklist => t(lang, ROUTING_BLOCKLIST, "Proxy all apps except selected"),
        RoutingMode::Allowlist => t(lang, ROUTING_ALLOWLIST, "Proxy only selected apps"),
    }
}

// ---------- 小控件（对齐 Blueprint 外观；全部走调色板/role，不散落硬编码色） ----------

/// 表单项标签：原版 `.bp5-form-group label`（14px、正文色）。
fn field_label(ui: &mut egui::Ui, text: &str) {
    // 2026-12-11 对齐原版: 13-settings-light-restored.png（标签用正文色；旧版误用 muted）
    let pal = palette_of(ui);
    ui.label(egui::RichText::new(text).color(pal.text).size(14.0));
}

/// 表单项说明：原版 `FormHelperText`（12px、次要色 `#5f6b7c`）。
fn helper(ui: &mut egui::Ui, text: &str) {
    // 2026-12-11 对齐原版: 13-settings-light-restored.png
    let pal = palette_of(ui);
    ui.label(egui::RichText::new(text).color(pal.muted).size(12.0));
}

/// 开关行：标签在左、开关**贴右**且同一行（原版 `Switch.tsx` 的 `.switch-row`）。
///
/// 2026-12-13（用户令 m00641 ⑤）：旧实现把标签和开关拆成两行、开关左对齐，
/// 用户看到的是「滑动框跑到内侧」。这里统一成一行 + `right_to_left` 布局，
/// 返回开关本身的 `Response`（调用方仍按 `.clicked()` 落配置）。
fn switch_row(ui: &mut egui::Ui, label: &str, on: &mut bool) -> egui::Response {
    let mut resp_opt: Option<egui::Response> = None;
    ui.horizontal(|ui| {
        field_label(ui, label);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            resp_opt = Some(super::switch(ui, on));
        });
    });
    // 防御: 布局闭包必然执行一次，取不到只可能是 egui 行为变更（当前版本不会发生）
    // | 依据: crates/zen-gui/src/ui/settings.rs:611（field_label 与 switch 都在同一 horizontal 内无条件调用）
    // | 移除: egui 升级后改用返回值 API（run_ui 变体）时删掉该兜底
    resp_opt.unwrap_or_else(|| ui.allocate_response(egui::Vec2::ZERO, egui::Sense::hover()))
}

/// egui 0.38 单行 `TextEdit` 的文字墨迹在框内**比几何中心高 2.5px**（不是 1px 级噪声，四次独立实测同值）。
///
/// 实测（2026-12-12 ⑥，`theme-20261212-173055/light-3-settings.png`，口径同 `rects.py` 的 INK dy）：
/// 主机框 inkCtrY=241.0 / ctrY=243.5 ⇒ dy=-2.5；端口框 dy=-2.5；代理端口主体 dy=-2.5；PAC 主体 dy=-2.5。
/// 同一张图里 egui 自己画的 ComboBox 文字 dy=+0.5、步进器箭头 dy=0.0 ⇒ 偏置只出现在 TextEdit 的文字带上。
/// 文字带整体下移 2.5px 后四个框 dy 归零，与 ComboBox 同一条水平线（验收口径 |dy| ≤ 1px）。
/// 依据: crates/zen-gui/src/ui/settings.rs:646-649（文字带垂直居中）＋ 截图 light-3-settings.png
/// 移除条件: 升级 egui 后重跑 rects.py，若四个框 |dy| 已 ≤1 则删掉本常量与全部 `+ TEXT_INK_DY`。
const TEXT_INK_DY: f32 = 2.5;

/// 13px 图标字形（`@` / 锁位）的墨迹**比其 galley 中心低 1.5px**（实测：用户名框空值时唯一墨迹就是 `@`，
/// inkCtrY=283.0 / ctrY=281.5 ⇒ dy=+1.5）。图标单独校正，不与 [`TEXT_INK_DY`] 相加
/// （两者方向相反、符号不同，混用会把图标压到框顶）。
/// 依据: 截图 light-3-settings.png（用户名框 INK x=33..42 y=278..288）
/// 移除条件: 图标改为按框绘制（不再用字体字形）时删除。
const ICON_INK_DY: f32 = -1.5;

/// 单行输入框（原版 `.bp5-input`：白底 + 1px `#bdc0c4`、高 30、左内边距 9）。
///
/// 2026-12-12 ⑥（Go 原版 `07b-upstream-top.png` 逐像素实测）：外框**按入参精确分配**，
/// 文字收进框内垂直居中的 20px 带（与 `port_field` 同一套几何）。
/// 旧实现用 `Frame::inner_margin` 包 TextEdit，外框尺寸由 TextEdit 内高派生：
/// 实测主机框 **248×42**（同行下拉/端口框都是 30 高）、文字比框中心**高 7.5px**、
/// 宽度比入参多 20px（`desired_width 228` ⇒ 实测 248）。Go 原版四个框都是 30 高、
/// ink 垂直偏差 ≤0.5px ⇒ 旧实现的「比例全错」有一半来自这里。
fn text_input(
    ui: &mut egui::Ui,
    text: &mut String,
    width: f32,
    hint: &str,
    password: bool,
) -> egui::Response {
    // 2026-12-11 对齐原版: 07b-upstream-top.png（主机/端口/用户名/密码四个输入框的边框与高度）
    let pal = palette_of(ui);
    let (rect, _frame_resp) = ui.allocate_exact_size(
        egui::vec2(width, role::CONTROL_HEIGHT),
        egui::Sense::hover(),
    );
    ui.painter().rect(
        rect,
        egui::CornerRadius::same(2),
        pal.input,
        egui::Stroke::new(1.0, pal.input_border),
        egui::StrokeKind::Inside,
    );
    const TEXT_BAND_H: f32 = 20.0;
    const PAD_X: f32 = 9.0;
    let band = egui::Rect::from_min_max(
        egui::pos2(rect.min.x + 1.0 + PAD_X, rect.center().y - TEXT_BAND_H * 0.5 + TEXT_INK_DY),
        egui::pos2(rect.max.x - 1.0 - PAD_X, rect.center().y + TEXT_BAND_H * 0.5 + TEXT_INK_DY),
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(band)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    let mut edit = egui::TextEdit::singleline(text)
        .frame(egui::Frame::NONE)
        .margin(egui::Margin::ZERO)
        .desired_width(f32::INFINITY)
        .hint_text(hint.to_owned());
    if password {
        edit = edit.password(true);
    }
    child.add(edit)
}

/// 带左侧图标的单行输入框（原版 InputGroup 的 `user` / `lock` 图标位）。
/// 几何同 [`text_input`]：外框按入参精确分配、高 30、文字带垂直居中（2026-12-12 ⑥）。
fn icon_input(
    ui: &mut egui::Ui,
    icon: &str,
    text: &mut String,
    width: f32,
    password: bool,
) -> egui::Response {
    // 2026-12-11 对齐原版: 07b-upstream-top.png（用户名带人像图标、密码带锁图标）
    let pal = palette_of(ui);
    let (rect, _frame_resp) = ui.allocate_exact_size(
        egui::vec2(width, role::CONTROL_HEIGHT),
        egui::Sense::hover(),
    );
    ui.painter().rect(
        rect,
        egui::CornerRadius::same(2),
        pal.input,
        egui::Stroke::new(1.0, pal.input_border),
        egui::StrokeKind::Inside,
    );
    const TEXT_BAND_H: f32 = 20.0;
    const PAD_X: f32 = 9.0;
    // 图标用画笔直接落在「框中心 + ICON_INK_DY」：实测 glyph 墨迹比 galley 中心低 1.5px，
    // 用 Align2::LEFT_CENTER 把 galley 中心放在该 y 上，墨迹才正好落在框中心（|dy| ≤ 1）。
    let icon_font = egui::FontId::proportional(13.0);
    let icon_w = ui
        .painter()
        .layout_no_wrap(icon.to_owned(), icon_font.clone(), pal.muted)
        .size()
        .x;
    // 逐字形校正：`@` 与 `*` 的墨迹在各自 galley 里的相对位置不同——
    // `@` 实测比自身 galley 中心低 1.5px（ICON_INK_DY），`*`（密码框图标位）字形位于 x-height 之上，
    // 实测墨迹比框中心**高 3.5px**（2026-12-12 ⑥ 实测 `light-3b-settings-upstream-8.png`：
    // 密码框框中心 561.5 / 墨迹 556..560 中心 558.0 ⇒ dy=-3.5）。
    // 依据: crates/zen-gui/src/ui/settings.rs 的 icon_input（本函数）＋ 上述截图实测
    // 移除条件: 图标改为按 box 绘制的图形（不再用字体字形）时，改为统一的几何居中并删除本表。
    let icon_dy = ICON_INK_DY
        + match icon {
            "*" => 3.5,
            _ => 0.0,
        };
    let icon_x = rect.min.x + 1.0 + PAD_X;
    ui.painter().text(
        egui::pos2(icon_x, rect.center().y + icon_dy),
        egui::Align2::LEFT_CENTER,
        icon,
        icon_font,
        pal.muted,
    );
    // 文字带（校 TextEdit 的 2.5px 偏高，见 TEXT_INK_DY），左侧让出图标槽位（图标宽 + 4px）。
    let band = egui::Rect::from_min_max(
        egui::pos2(icon_x + icon_w + 4.0, rect.center().y - TEXT_BAND_H * 0.5 + TEXT_INK_DY),
        egui::pos2(rect.max.x - 1.0 - PAD_X, rect.center().y + TEXT_BAND_H * 0.5 + TEXT_INK_DY),
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(band)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    let mut edit = egui::TextEdit::singleline(text)
        .frame(egui::Frame::NONE)
        .margin(egui::Margin::ZERO)
        .desired_width(f32::INFINITY);
    if password {
        edit = edit.password(true);
    }
    child.add(edit)
}

/// 多行输入框（原版 `.bp5-input` 多行：满宽、自带内部滚动条）。
fn multiline_input(ui: &mut egui::Ui, text: &mut String, rows: usize, hint: &str) -> egui::Response {
    // 2026-12-11 对齐原版: 07b-upstream-top.png（忽略的主机=满宽多行框，约 254 高即 40vh）
    let pal = palette_of(ui);
    let frame = egui::Frame::new()
        .fill(pal.input)
        .stroke(egui::Stroke::new(1.0, pal.input_border))
        .corner_radius(egui::CornerRadius::same(2))
        .inner_margin(egui::Margin { left: 9, right: 9, top: 6, bottom: 6 })
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(text)
                    .frame(egui::Frame::NONE)
                .margin(egui::Margin::ZERO)
                    .desired_rows(rows)
                    .desired_width(f32::INFINITY)
                    .hint_text(hint.to_owned()),
            )
        });
    frame.inner
}

/// 上游协议下拉的宽度 = **自身内容宽**（Go CSS
/// `.settings-manager__upstream-proxy-row .bp6-html-select{flex:none}`）。
///
/// 2026-12-12 ⑥（领导口径：规范来自 CSS 的 flex 规则，截图只做验收）：**不钉 88px**——
/// 88 是 Go 字体下「SOCKS5」+ 箭头 + 内边距量出来的**结果**。这里按同一规则算：
/// 取三个选项里最宽的文本（`TextStyle::Button`，与 ComboBox 的 `fallback_font` 一致），
/// 加箭头槽 + 文本与箭头间隙 + 按钮左右内边距。
/// 固定按「最宽选项」而不是当前选中项算，否则用户把协议从 HTTP 切到 SOCKS5 时首行会跳宽。
fn upstream_select_width(ui: &egui::Ui) -> f32 {
    const OPTIONS: [&str; 3] = ["HTTP", "HTTPS", "SOCKS5"];
    let font = egui::TextStyle::Button.resolve(ui.style());
    let widest = OPTIONS
        .iter()
        .map(|s| {
            ui.painter()
                .layout_no_wrap((*s).to_owned(), font.clone(), egui::Color32::WHITE)
                .size()
                .x
        })
        .fold(0.0_f32, f32::max);
    // 箭头槽 `spacing.icon_width` + 文本与箭头之间的 atom 间隙 + 按钮左右内边距。
    let extra = ui.spacing().icon_width
        + ui.spacing().item_spacing.x
        + ui.spacing().button_padding.x * 2.0;
    // 2026-12-13（lead 批准，只动这一处返回值）：本源按字体量出 88.x、`round` 进位成 89，比 Go 原版宽 1px
    // （Go `07b-upstream-top.png` 下拉 `x=31..118` ⇒ 88；不修则 host 左沿 126 而非 125、宽 184 而非 185）。
    // 收 1px 后 host 回到 `125..309`(185)，port 保持 `316..403`(88)。
    // 移除条件：换字体或 DPI 使量值变化时，按新实测重取（届时这 1px 需重新校准）。
    (widest + extra).round() - 1.0
}

/// 端口数字框（原版 Blueprint `NumericInput`：文本 + 右侧上下箭头，主体 215、整体 247、高 30）。
///
/// 返回 `(整体 Response, 是否需要保存)`：点箭头改了值、或文本失焦，都要落配置。
fn port_field(
    ui: &mut egui::Ui,
    id_salt: &str,
    text: &mut String,
    width: f32,
    height: f32,
    enabled: bool,
) -> (egui::Response, bool) {
    // 2026-12-11 对齐原版: 07b-upstream-top.png（数字框 215 宽、右侧上下箭头）
    //
    // 2026-12-12 ④（Go 原版逐像素实测 `07b-upstream-top.png`）：「代理端口 / PAC」不是
    // 一个 241×26 的单框套内嵌箭头，而是 **主体 215（x=31..245、高 30）+ 2px 间隙 +
    // 独立步进器 30（x=248..277、高 30）**——步进器有自己的 1px 描边和圆角。
    // 升级前本项目是 241×26 且箭头压在同一框内侧（宽度少 6、高度少 4、缺独立描边）。
    // `width` 入参是**整体宽度**：>120 走「主体 + 间隙 + 步进器」拆分式（代理端口/PAC 传 247）；
    // ≤120 保留上游那行的单框内嵌式（88 宽，箭头槽 20）。
    let pal = palette_of(ui);
    let (rect, resp) = ui.allocate_exact_size(
        egui::vec2(width, height),
        egui::Sense::hover(),
    );
    let split = width > 120.0;
    let spin_w = if split { 30.0 } else { 20.0 };
    // 拆分式：主体与步进器之间 2px 间隙（Go 实测 x=245..248）。
    let spin_gap = if split { 2.0 } else { 0.0 };
    // 整体宽度校验（2026-12-12 ⑥ 实测）：只有拆分式才从整体宽里扣掉步进器；
    // 单框式（上游那行的 88 宽）箭头槽**在框内**，外框必须仍是入参宽度。
    // 旧写法无条件扣 spin_w ⇒ 端口框只画到 68 宽（实测 x=340..407，右缘比内容区右界 427 内缩 20），
    // 箭头则被画到框外的页面底色上——这就是「端口框太窄 + 右侧留白」的直接原因。
    let body_w = if split { width - spin_w - spin_gap } else { width };
    let body_rect = egui::Rect::from_min_size(rect.min, egui::vec2(body_w, height));
    let spin_rect = egui::Rect::from_min_size(
        egui::pos2(rect.min.x + body_w + spin_gap, rect.min.y),
        egui::vec2(spin_w, height),
    );
    let fill = if enabled { pal.input } else { pal.button };
    ui.painter().rect(
        body_rect,
        egui::CornerRadius::same(2),
        fill,
        egui::Stroke::new(1.0, pal.input_border),
        egui::StrokeKind::Inside,
    );
    if split {
        // 步进器自成一体（Go 原版：独立 1px 描边 + 圆角），不是主体框内的一块。
        ui.painter().rect(
            spin_rect,
            egui::CornerRadius::same(2),
            fill,
            egui::Stroke::new(1.0, pal.input_border),
            egui::StrokeKind::Inside,
        );
    }
    // 文本区：**必须垂直居中且不得溢出本框**（2026-12-12 ⑤ 修复）。
    // 旧实现把子 Ui 的 max_rect 设成整框（30 高），TextEdit 只要 18～20 高，子 Ui 仍按 30 记高，
    // 整行被撑到 42：本控件在 horizontal（Align::Center）里按行高居中后**整体下移 6px**
    // （实测 端口框 y=515..544，兄弟控件 y=509..538），框内文字又比框中心高 7.5px
    // （实测 INK 中心 522 vs 框中心 529.5）。现把子 Ui 收在“框内垂直居中的 20px 带”上，
    // 行高恒等于 CONTROL_HEIGHT(30)，文字随带居中。
    const TEXT_BAND_H: f32 = 20.0;
    let text_right = if split {
        body_rect.max.x - 2.0
    } else {
        body_rect.max.x - spin_w
    };
    let text_rect = egui::Rect::from_min_max(
        egui::pos2(body_rect.min.x + 9.0, rect.center().y - TEXT_BAND_H * 0.5 + TEXT_INK_DY),
        egui::pos2(text_right, rect.center().y + TEXT_BAND_H * 0.5 + TEXT_INK_DY),
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(text_rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    let edit = child.add_enabled(
        enabled,
        egui::TextEdit::singleline(text)
            .frame(egui::Frame::NONE)
                .margin(egui::Margin::ZERO)
            .desired_width(f32::INFINITY)
            .hint_text("0"),
    );
    let mut save = edit.lost_focus();

    // 箭头区：拆分式落在独立步进器框内（内缩 2/1），单框式落在主体框右端（箭头槽 20）。
    let arrow_area = if split {
        egui::Rect::from_min_max(
            egui::pos2(spin_rect.min.x + 2.0, spin_rect.min.y + 1.0),
            egui::pos2(spin_rect.max.x - 1.0, spin_rect.max.y - 1.0),
        )
    } else {
        egui::Rect::from_min_max(
            egui::pos2(rect.max.x - (spin_w - 2.0), rect.min.y + 1.0),
            egui::pos2(rect.max.x - 1.0, rect.max.y - 1.0),
        )
    };
    let up_rect = egui::Rect::from_min_max(
        arrow_area.min,
        egui::pos2(arrow_area.max.x, arrow_area.center().y),
    );
    let down_rect = egui::Rect::from_min_max(
        egui::pos2(arrow_area.min.x, arrow_area.center().y),
        arrow_area.max,
    );
    let mut stepped = None;
    for (index, arrow_rect) in [up_rect, down_rect].into_iter().enumerate() {
        let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
        let arrow = ui.interact(arrow_rect, ui.scope_id().with((id_salt, index)), sense);
        if arrow.hovered() && enabled {
            ui.painter().rect_filled(
                arrow_rect,
                egui::CornerRadius::same(1),
                pal.button_hover,
            );
        }
        let center = arrow_rect.center();
        let triangle = if index == 0 {
            vec![
                egui::pos2(center.x - 3.5, center.y + 2.0),
                egui::pos2(center.x + 3.5, center.y + 2.0),
                egui::pos2(center.x, center.y - 2.0),
            ]
        } else {
            vec![
                egui::pos2(center.x - 3.5, center.y - 2.0),
                egui::pos2(center.x + 3.5, center.y - 2.0),
                egui::pos2(center.x, center.y + 2.0),
            ]
        };
        let color = if enabled { pal.muted } else { pal.muted.gamma_multiply(0.5) };
        ui.painter()
            .add(egui::Shape::convex_polygon(triangle, color, egui::Stroke::NONE));
        if arrow.clicked() && enabled {
            stepped = Some(if index == 0 { 1 } else { -1 });
        }
    }
    if let Some(delta) = stepped {
        *text = step_port_text(text, delta);
        save = true;
    }
    (resp, save)
}

/// 危险操作按钮（原版 `intent="danger"`：`#cd4246` 底 + 白字；禁用时=次要按钮外观）。
fn danger_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    // 2026-12-11 对齐原版: 06-settings-advanced.png（卸载 CA 红底白字）
    let pal = palette_of(ui);
    let height = role::CONTROL_HEIGHT - 1.0;
    if enabled {
        ui.add(
            egui::Button::new(egui::RichText::new(text).color(egui::Color32::WHITE))
                .fill(pal.danger)
                .stroke(egui::Stroke::NONE)
                .min_size(egui::vec2(0.0, height)),
        )
    } else {
        ui.add_enabled(
            false,
            egui::Button::new(egui::RichText::new(text).color(pal.muted))
                .fill(pal.button)
                .stroke(egui::Stroke::new(1.0, pal.button_border))
                .min_size(egui::vec2(0.0, height)),
        )
    }
}

// ---------- 写配置（全部同步、错误不静默） ----------

fn apply_port(
    page: &mut SettingsPage,
    config: &Arc<zen_core::config::ConfigStore>,
    ops: &mut Vec<Action>,
    pac: bool,
    lang: Lang,
) {
    let parsed = if pac {
        page.pac_port.parse(lang)
    } else {
        page.port.parse(lang)
    };
    match parsed {
        Ok(port) => {
            let saved = if pac { config.set_pac_port(port) } else { config.set_port(port) };
            match saved {
                Ok(()) => {
                    let detail = if pac {
                        crate::trf!(lang, "PAC 端口已保存：{}", "PAC port saved: {}", port)
                    } else {
                        crate::trf!(lang, "代理端口已保存：{}（0 表示自动分配）", "Proxy port saved: {} (0 = auto-assign)", port)
                    };
                    page.message = Some(saved_restart_required(lang, detail));
                    ops.push(Action::Refresh);
                }
                Err(e) => {
                    page.message = Some(Message::err(crate::trf!(lang, "保存端口失败：{}", "Failed to save port: {}", e)))
                }
            }
        }
        Err(e) => {
            page.message = Some(Message::err(e));
            // 输入非法：把控件拉回配置现值，避免界面停在一个永远不会生效的数字上。
            let current = if pac { config.pac_port() } else { config.port() };
            if pac {
                page.pac_port = PortInput::new(current);
            } else {
                page.port = PortInput::new(current);
            }
        }
    }
}

fn apply_ignored_hosts(
    page: &mut SettingsPage,
    config: &Arc<zen_core::config::ConfigStore>,
    ops: &mut Vec<Action>,
    lang: Lang,
) {
    let hosts = parse_hosts(&page.ignored_hosts);
    match config.set_ignored_hosts(hosts.clone()) {
        Ok(()) => {
            page.message = Some(saved_restart_required(
                lang,
                crate::trf!(lang, "已保存 {} 条忽略主机", "Saved {} ignored hosts", hosts.len()),
            ));
            ops.push(Action::Refresh);
        }
        Err(e) => {
            page.message = Some(Message::err(crate::trf!(lang, "保存忽略主机失败：{}", "Failed to save ignored hosts: {}", e)))
        }
    }
}

fn apply_upstream(
    page: &mut SettingsPage,
    config: &Arc<zen_core::config::ConfigStore>,
    ops: &mut Vec<Action>,
    lang: Lang,
) {
    match page.upstream.to_config(lang) {
        Ok(upstream) => match config.set_upstream(upstream) {
            Ok(()) => {
                page.message = Some(saved_restart_required(
                    lang,
                    tr(lang, "上游代理设置已保存", "Upstream proxy settings saved"),
                ));
                ops.push(Action::Refresh);
            }
            Err(e) => {
                page.message = Some(Message::err(crate::trf!(lang, "保存上游代理失败：{}", "Failed to save upstream proxy: {}", e)))
            }
        },
        Err(e) => page.message = Some(Message::err(e)),
    }
}

fn apply_routing(
    page: &mut SettingsPage,
    config: &Arc<zen_core::config::ConfigStore>,
    ops: &mut Vec<Action>,
    routing: RoutingConfig,
    lang: Lang,
) {
    let mode_label = match routing.mode {
        RoutingMode::Blocklist => t(lang, ROUTING_BLOCKLIST, "Proxy all apps except selected"),
        RoutingMode::Allowlist => t(lang, ROUTING_ALLOWLIST, "Proxy only selected apps"),
    };
    let default_label = match routing.mode {
        RoutingMode::Blocklist => t(lang, "走代理", "proxy"),
        RoutingMode::Allowlist => t(lang, "直连", "direct"),
    };
    match config.set_routing(routing.clone()) {
        Ok(()) => {
            page.message = Some(Message::ok(crate::trf!(lang, "应用路由已保存：{} 条（{}）；未列出者默认{}", "App routing saved: {} entries ({}); unlisted apps default to {}", routing.app_paths.len(), mode_label, default_label)));
            ops.push(Action::Refresh);
        }
        Err(e) => {
            page.message = Some(Message::err(crate::trf!(lang, "保存应用路由失败：{}", "Failed to save app routing: {}", e)))
        }
    }
}

/// 保存应用路由：多行文本 → `app_paths`（原文，供下次回显）＋ `apps`（引擎真正消费）。
fn apply_routing_text(
    page: &mut SettingsPage,
    config: &Arc<zen_core::config::ConfigStore>,
    ops: &mut Vec<Action>,
    lang: Lang,
) {
    // 没改就不写盘：避免每帧/每次失焦都触发一次配置文件重写。
    if page.routing_text == page.routing_saved_text {
        return;
    }
    let lines = parse_app_lines(&page.routing_text);
    let rules = routing_rules_for(&lines, page.routing_mode);
    apply_routing(
        page,
        config,
        ops,
        RoutingConfig {
            mode: page.routing_mode,
            app_paths: lines,
            apps: rules,
        },
        lang,
    );
    page.routing_saved_text = page.routing_text.clone();
}

/// 导出日志（照抄原版 `exportLogsButton`：**打开日志目录**，不是复制/打包）。
fn export_log(page: &mut SettingsPage, lang: Lang) {
    // 2026-12-11 对齐原版: 06-settings-advanced.png（两个次按钮）+ zh-CN.json:63 tooltip「打开日志目录」
    match zen_core::log::log_path().and_then(|path| path.parent().map(|dir| dir.to_path_buf())) {
        Some(dir) => {
            // 打不开资源管理器不拦用户：失败只提示，不 panic、不阻断其它操作。
            if let Err(err) = std::process::Command::new("explorer").arg(&dir).spawn() {
                page.debug_message = Some(Message::err(crate::trf!(lang, "打开日志目录失败（{}）：{}", "Failed to open the log directory ({}): {}", dir.display(), err)));
            }
        }
        None => {
            page.debug_message = Some(Message::err(tr(
                lang,
                "日志尚未初始化，目录不可用",
                "Logging is not initialized yet; the directory is unavailable",
            )));
        }
    }
}

/// 导出调试数据（照抄原版 `exportDebugDataButton`：**复制到剪贴板**，提示文案逐字同 `zh-CN.json:52`）。
fn export_debug(
    page: &mut SettingsPage,
    config: &Arc<zen_core::config::ConfigStore>,
    ctx: &egui::Context,
    lang: Lang,
) {
    match config.export_debug_data() {
        Ok(text) => {
            let chars = text.chars().count();
            ctx.copy_text(text);
            page.debug_message = Some(Message::ok(crate::trf!(lang, "调试数据已复制到剪贴板（{} 字符）", "Debug data copied to the clipboard ({} characters)", chars)));
        }
        Err(e) => {
            page.debug_message = Some(Message::err(crate::trf!(lang, "生成调试数据失败：{}", "Failed to generate debug data: {}", e)))
        }
    }
}

/// 渲染设置页（结构/顺序/文案对齐 Go 原版 `SettingsManager/index.tsx`）。
pub fn show(
    ui: &mut egui::Ui,
    view: &AppView,
    page: &mut SettingsPage,
    ops: &mut Vec<Action>,
    backend: &Arc<dyn Backend>,
) {
    let config = backend.config();
    let lang = view.lang;
    let running = view.running();

    // 「测试上游」后台探测结果回填（try_recv；探测中每 60ms 请求一次重绘）。
    poll_upstream_probe(ui.ctx(), page, lang);

    // 页内消息：原版是 toast；egui 版固定在滚动区上方一行，始终可见（不随滚动跑掉）。
    if let Some(msg) = page.message.as_ref().or(page.debug_message.as_ref()) {
        note(ui, msg);
        ui.add_space(4.0);
    }

    // 页边距：CentralPanel 自带 8px inner_margin，这里再补 left 12 / right 27。
    // 2026-12-11 对齐原版: 13-settings-light-restored.png（卡片 x=20、client x=8 ⇒ 左内缩 12）
    // 2026-12-13（ui-05c 任务 A：上游端口框左沿比 Go 多 24px）：右侧 4 → 27。
    // 依据: Go 参考图 `测试临时\ui-authority-20261211\07b-upstream-top.png`（450×670，含 8px 窗口
    //       边框；客户区宽 434 = 本 CentralPanel 内区宽 450−8×2）。原版卡片在客户区里是
    //       left 12 / right 27 —— 那 27 里含 15px 滚动条条带：卡片 x=20..414（宽 395）、
    //       滚动条 x=427..441。我方 2026-12-13 起同构：滚动区在 Frame 外层、条带由滚动区在
    //       客户区右缘预留 15px，Frame 再内缩 12/12 ⇒ 卡片 20..414（宽 395）、内容 31..403、
    //       端口框 317..404（Go 316..403）、主机框 125..310（Go 125..309）、协议框 30..118。
    //       旧写法 Frame(12/27) 在外、滚动区在内 ⇒ 卡片只剩 381 宽、条落在 415..430（离窗边 27px）。
    // 移除条件: 若 egui 支持"条画在滚动区之外且不占内容宽"并重定像素基线，按新基线重取后删掉本条。
    super::scroll::area(
        ui,
        "settings_scroll",
        super::scroll::Opts {
            max_height: Some(ui.available_height()),
            ..Default::default()
        },
        |ui| {
    // 以下整段保持原缩进：本次只交换了「滚动区 / Frame」两层容器的顺序，内容未动。
    egui::Frame::new()
        .inner_margin(egui::Margin { left: 12, right: 12, top: 0, bottom: 0 })
        .show(ui, |ui| {
            // 控件尺寸：原版按钮/输入框/下拉框统一 30px 高（Blueprint `.bp5-input`）。
            ui.style_mut().spacing.interact_size.y = role::CONTROL_HEIGHT;
            ui.style_mut().spacing.button_padding = egui::vec2(10.0, 5.0);
                    // ==================== 应用分区（蓝标题条） ====================
                    super::section(ui, super::SectionKind::App, lang, |ui| {
                        // ---------- 语言（`LanguageSelector.tsx`：label / Select+地球 / helper） ----------
                        // 2026-12-11 对齐原版: 13-settings-light-restored.png
                        field_label(ui, t(lang, "语言", "Language"));
                        ui.add_space(2.0);
                        let mut selected = view.lang;
                        egui::ComboBox::from_id_salt("locale_select")
                            .width(148.0)
            // 原版下拉框内是「🌐 中文（简体）」；egui 默认字体无 emoji（渲染成豆腐块），
            // 去掉图标只保留语言名。2026-12-11 对齐原版: 13-settings-light-restored.png
            .selected_text(selected.display_name().to_string())
                            .show_ui(ui, |ui| {
                                for option in Lang::all() {
                                    ui.selectable_value(&mut selected, option, option.display_name());
                                }
                            });
                        if selected != view.lang {
                            ops.push(Action::SetLang(selected));
                        }
                        ui.add_space(6.0);
                        helper(ui, t(lang, HELPER_LANGUAGE, "Choose your preferred language"));
                        ui.add_space(role::FORM_GROUP_GAP);

                        // ---------- 自动启动（`AutostartSwitch.tsx`：label + Switch + helper） ----------
                        // 2026-12-11 对齐原版: 13-settings-light-restored.png
                        // 2026-12-13（用户令 m00641 ⑤）：开关必须**贴右**，与标签同一行。
                        // 旧实现 label 一行、switch 另一行且左对齐 ⇒ 用户看到「滑到内侧」。
                        let mut autostart = page.autostart;
                        let autostart_resp = switch_row(ui, t(lang, "自动启动", "Start at login"), &mut autostart);
                        if autostart_resp.clicked() {
                            page.autostart = autostart;
                            ops.push(Action::SetAutostart(autostart));
                        }
                        if let Some(err) = &page.autostart_error {
                            // 读/写注册表失败必须可见，不许静默当“关闭”。
                            ui.label(egui::RichText::new(err).color(palette_of(ui).danger).size(12.0));
                        }
                        ui.add_space(6.0);
                        helper(ui, t(lang, HELPER_AUTOSTART, "Start Zen automatically when you log in"));
                        ui.add_space(role::FORM_GROUP_GAP);

                        // ---------- 自动下载更新（`AutoupdateSwitch.tsx`；原版 noSelfUpdate 时不渲染） ----------
                        // 2026-12-11 对齐原版: 13-settings-light-restored.png
                        if !backend.is_no_self_update() {
                            let current_policy = view.config.update_policy;
                            let mut on = update_switch_on(&current_policy);
                            // 2026-12-13（用户令 m00641 ⑤）：同「自动启动」，开关贴右并同行。
                            let switch_resp = switch_row(
                                ui,
                                t(lang, "自动下载更新", "Automatically download updates"),
                                &mut on,
                            );
                            if switch_resp.clicked() {
                                let target = update_policy_from_switch(on);
                                match config.set_update_policy(target) {
                                    Ok(()) => {
                                        page.message = Some(Message::ok(if on {
                                            t(
                                                lang,
                                                "已启用自动下载更新：将自动检查、下载并校验新版本到暂存目录（不会自动安装）",
                                                "Auto-download enabled: new versions will be checked, downloaded and SHA-256 verified into a staging folder (not installed automatically)",
                                            )
                                        } else {
                                            t(
                                                lang,
                                                "已关闭自动检查与自动下载更新",
                                                "Auto update checks and auto-download disabled",
                                            )
                                        }));
                                        if on {
                                            // 开启后让后台调度器立即在跑，并马上查一次（下载+校验+暂存）。
                                            backend.on_update_policy_changed();
                                            ops.push(Action::Refresh);
                                            ops.push(Action::CheckUpdate);
                                        } else {
                                            ops.push(Action::Refresh);
                                        }
                                    }
                                    Err(e) => {
                                        page.message = Some(Message::err(crate::trf!(lang, "保存更新策略失败：{}", "Failed to save update policy: {}", e)))
                                    }
                                }
                            }
                            // 最近一次检查结果：开关悬停提示 + 下方常驻状态文字
                            // （已下载并校验/暂存路径/失败原因/已是最新版本都必须看得见，不能只藏在悬停里）。
                            let cached = backend.update_status();
                            let check = page.update_result.as_ref().or(cached.as_ref());
                            if let Some(check) = check {
                                let _ = switch_resp
                                    .on_hover_text(crate::ui::update_status_text(lang, check));
                            }
                            ui.add_space(6.0);
                            helper(
                                ui,
                                t(lang, HELPER_AUTOUPDATE, "When enabled, Zen will automatically check for updates."),
                            );
                            // 真实边界：自动下载 ≠ 自动安装（不替换运行中的 exe、不重启、不建计划任务）。
                            helper(
                                ui,
                                t(
                                    lang,
                                    "自动下载仅把已校验的新版本暂存到应用数据目录（%LOCALAPPDATA%\\Zen\\updates\\）；不会自动安装或替换正在运行的 exe（自动替换/重启未实现）。",
                                    "Auto-download only stages and verifies the new version under the app data directory; it never installs or replaces the running exe (auto-install/restart is not implemented).",
                                ),
                            );
                            if let Some(check) = check {
                                let pal = palette_of(ui);
                                let color = if check.has_failure() {
                                    pal.danger
                                } else if check.is_staged() {
                                    pal.success
                                } else {
                                    pal.muted
                                };
                                ui.add_space(4.0);
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(crate::ui::update_status_text(lang, check))
                                            .color(color)
                                            .size(12.0),
                                    )
                                    .wrap(),
                                );
                            }
                            ui.add_space(role::FORM_GROUP_GAP);
                        }

                        // ---------- 选择主题（`ThemeSelector.tsx`：label + 三个单选） ----------
                        // 2026-12-11 对齐原版: 13-settings-light-restored.png
                        field_label(ui, t(lang, "选择主题", "Choose theme"));
                        ui.add_space(2.0);
                        let current_theme = view.config.ui.theme_mode();
                        let mut selected_theme = current_theme;
                        // Blueprint `<Radio>` 默认样式（Go `ThemeSelector\index.tsx` 用 `<RadioGroup>` + 三个
                        // `<Radio>`，无任何自定义 CSS ⇒ 走的就是 Blueprint 默认值，逐条见 `blueprint_radio`）。
                        // 首行前补 8px（`ui.radio_value` 原来就带这段内边距）：设置页下方内容位置保持不动，
                        // 否则 `theme_shots.ps1` 的 bg_rect 取样矩形（client x 80%..95.5%、y 76%..82%，
                        // 450×670 下即 x 360..429 / y 510..549）会被整体上移的控件压到，背景判据直接红。
                        ui.add_space(8.0);
                        for option in [UiTheme::Auto, UiTheme::Light, UiTheme::Dark] {
                            if blueprint_radio(ui, selected_theme == option, theme_option_label(lang, option)) {
                                selected_theme = option;
                            }
                        }
                        if selected_theme != current_theme {
                            ops.push(Action::SetTheme(selected_theme));
                        }
                        ui.add_space(role::FORM_GROUP_GAP);

                        // ---------- 导出按钮（Go `.settings-manager__section--links`） ----------
                        // 2026-12-11 对齐原版: 06-settings-advanced.png / 13-settings-light-restored.png
                        ui.horizontal(|ui| {
                            if ui
                                .button(t(lang, "导出日志", "Export logs"))
                                .on_hover_text(t(lang, "打开日志目录", "Open log directory"))
                                .clicked()
                            {
                                export_log(page, lang);
                            }
                            if ui
                                .button(t(lang, "导出调试数据", "Export debug data"))
                                .on_hover_text(t(lang, "将调试信息复制到剪贴板", "Copy debug info to clipboard"))
                                .clicked()
                            {
                                export_debug(page, &config, ui.ctx(), lang);
                            }
                        });
                    });

                    // ==================== 高级分区（橙标题条） ====================
                    super::section(ui, super::SectionKind::Advanced, lang, |ui| {
                        // ---------- 上游代理（`UpstreamProxyInput.tsx`） ----------
                        // 2026-12-11 对齐原版: 07b-upstream-top.png
                        field_label(ui, t(lang, "上游代理", "Upstream proxy"));
                        ui.add_space(2.0);
                        let mut upstream_enabled = page.upstream.enabled;
                        let mut upstream_dirty = false;
                        let mut probe_clicked = false;
                        ui.horizontal(|ui| {
                            if super::switch(ui, &mut upstream_enabled).clicked() {
                                page.upstream.enabled = upstream_enabled;
                                upstream_dirty = true;
                            }
                            ui.label(
                                egui::RichText::new(t(lang, "启用", "Enabled"))
                                    .color(palette_of(ui).text)
                                    .size(14.0),
                            );
                            // 2026-12-11 需求3：启用行右侧「测试上游」（TCP 连通性探测，后台线程不阻塞界面）。
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let busy = matches!(
                                        &page.upstream_probe,
                                        UpstreamProbeState::Running { .. }
                                    );
                                    let label = if busy {
                                        t(lang, "测试中…", "Testing…")
                                    } else {
                                        t(lang, "测试上游", "Test upstream")
                                    };
                                    let resp = ui
                                        .add_enabled(!busy, egui::Button::new(label))
                                        .on_hover_text(t(
                                            lang,
                                            "TCP 连通性探测（只验证主机:端口能否建立 TCP 连接，不校验 HTTP/SOCKS 协议）",
                                            "TCP reachability probe (only checks that host:port accepts a TCP connection; no HTTP/SOCKS handshake)",
                                        ));
                                    if resp.clicked() {
                                        probe_clicked = true;
                                    }
                                },
                            );
                        });
                        if probe_clicked {
                            start_upstream_probe(page, lang);
                        }
                        // 「测试上游」结果行（按钮下方）：成功绿、失败红且不空白；没点过不占位。
                        match &page.upstream_probe {
                            UpstreamProbeState::Idle => {}
                            UpstreamProbeState::Running { host, port } => {
                                let pal = palette_of(ui);
                                ui.label(
                                    egui::RichText::new(crate::trf!(lang, "测试上游：{}:{} · 正在探测（最多 6 秒）…", "Test upstream: {}:{} · probing (up to 6 seconds)…", host, port))
                                    .color(pal.muted)
                                    .size(12.0),
                                );
                            }
                            UpstreamProbeState::Done { host, port, result } => {
                                let pal = palette_of(ui);
                                let color = if result.ok { pal.success } else { pal.danger };
                                ui.label(
                                    egui::RichText::new(upstream_probe_text(host, *port, lang, result))
                                        .color(color)
                                        .size(12.0),
                                );
                            }
                        }
                        ui.add_space(6.0);
                        // 原版：启用没勾时明细整块禁用；代理运行中整块禁用（`detailsDisabled`）。
                        let details_on = !running && page.upstream.enabled;
                        let details = ui.add_enabled_ui(details_on, |ui| {
                            // 2026-12-12 ⑥（依据 Go CSS，不按截图硬排）：上游首行是 **flex 行**
                            // `.settings-manager__upstream-proxy-row{gap:6px;display:flex}`：
                            //   · 协议下拉 `.bp6-html-select{flex:none}` ⇒ 自身内容宽；
                            //   · 主机 `.settings-manager__upstream-proxy-host{flex:auto;min-width:0}` ⇒ 吃剩余；
                            //   · 端口 `.settings-manager__upstream-proxy-port{flex:0 0 5.5rem}` ⇒ 钉 88。
                            // 所以「主机宽」是**结果**（W − 下拉 − 88 − 6×2），不是可硬编码的参数。
                            // 截图实测印证（`07b-upstream-top.png`）：下拉 88（x=31..118）、主机 185、
                            // 端口 88（x=316..403）、行高 30、列间隙 6。
                            // 旧实现把主机写死 228（实际渲染 248）⇒ 整行 428 溢出内容区 406，端口框被挤到窗口右缘贴住滚动条。
                            let row_w = ui.available_width();
                            let select_w = upstream_select_width(ui);
                            // 防御: 内容区被压到极窄时（窗口最小宽/侧栏展开）保证主机框仍可点、不出现负宽把行撑破；
                            //       这是布局下限，不是配置夹紧——正常 450 宽客户区下 row_w≈406、host_w=217，永不触发。
                            // 依据: crates/zen-gui/src/ui/settings.rs:1333-1341（flex 规则与实测宽度）
                            // 移除: 面板加最小宽度约束（禁止窄于 600px）后可删，届时 row_w 恒 ≥ 600。
                            let host_w = (row_w - select_w - UP_ROW_PORT_W - UP_ROW_GAP * 2.0).max(80.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = UP_ROW_GAP;
                                let mut kind = page.upstream.kind.clone();
                                egui::ComboBox::from_id_salt("upstream_kind")
                                    .width(select_w)
                                    .selected_text(kind.as_str().to_uppercase())
                                    .show_ui(ui, |ui| {
                                        for option in [
                                            zen_core::config::UpstreamProxyType::Http,
                                            zen_core::config::UpstreamProxyType::Https,
                                            zen_core::config::UpstreamProxyType::Socks5,
                                        ] {
                                            let label = option.as_str().to_uppercase();
                                            ui.selectable_value(&mut kind, option, label);
                                        }
                                    });
                                if kind != page.upstream.kind {
                                    page.upstream.kind = kind;
                                    upstream_dirty = true;
                                }
                                if text_input(ui, &mut page.upstream.host, host_w, "127.0.0.1", false)
                                    .lost_focus()
                                {
                                    upstream_dirty = true;
                                }
                                // 上游端口：CSS `flex:0 0 5.5rem` ⇒ 88px 固定、与同行等高 30；
                                // Go 截图实测 x=316..403（88）、y=146..175（30）。
                                let (_, port_save) =
                                    port_field(ui, "upstream_port", &mut page.upstream.port, UP_ROW_PORT_W, role::CONTROL_HEIGHT, details_on);
                                if port_save {
                                    upstream_dirty = true;
                                }
                            });
                            ui.add_space(4.0);
                            // 第二行：`.settings-manager__upstream-proxy-row .bp6-input-group{flex:1 1 0}`
                            // ⇒ 用户名/密码两个输入组等分整行（gap 同 6），不是各钉 212。
                            let pair_w = ((row_w - UP_ROW_GAP) * 0.5).floor();
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = UP_ROW_GAP;
                                // 原版 InputGroup 的 user / lock 图标位。
                                if icon_input(ui, "@", &mut page.upstream.username, pair_w, false)
                                    .lost_focus()
                                {
                                    upstream_dirty = true;
                                }
                                if icon_input(ui, "*", &mut page.upstream.password, row_w - UP_ROW_GAP - pair_w, true)
                                    .lost_focus()
                                {
                                    upstream_dirty = true;
                                }
                            });
                        });
                        if !details_on && (running || !page.upstream.enabled) {
                            let hint = if running {
                                t(lang, STOP_NOTE, "Stop the proxy to change this setting")
                            } else {
                                t(lang, "启用上游代理后可编辑", "Enable the upstream proxy to edit")
                            };
                            let _ = details.response.on_hover_text(hint);
                        }
                        ui.add_space(6.0);
                        helper(ui, t(lang, UPSTREAM_DESC, "Forward all outbound traffic through an upstream proxy. HTTP, HTTPS and SOCKS5 are supported."));
                        helper(ui, t(lang, UPSTREAM_HELPER, "Changes take effect after the proxy restarts."));
                        if upstream_dirty && !running {
                            apply_upstream(page, &config, ops, lang);
                        }

                        ui.add_space(role::FORM_GROUP_GAP);

                        // ---------- 代理端口（`PortInput.tsx`：label + 数字框 + 两行说明） ----------
                        // 2026-12-11 对齐原版: 07b-upstream-top.png
                        field_label(ui, t(lang, "代理端口", "Proxy port"));
                        ui.add_space(2.0);
                        let (port_resp, port_save) = port_field(
                            ui,
                            "proxy_port",
                            &mut page.port.text,
                            // 2026-12-12 ④（Go 实测）：整体 247 = 主体 215 + 2 间隙 + 步进器 30，
                            // 全部 30 高。旧值 241×26（箭头压在框内、比原版矮 4）。
                            247.0,
                            role::CONTROL_HEIGHT,
                            !running,
                        );
                        if running {
                            let _ = port_resp.on_hover_text(t(lang, STOP_NOTE, "Stop the proxy to change this setting"));
                        }
                        ui.add_space(6.0);
                        helper(ui, t(lang, PORT_DESC, "Port the proxy server listens on (0 = random)."));
                        helper(ui, t(lang, PORT_HELPER, "Using a port below 1024 may require administrator privileges."));
                        if port_save {
                            apply_port(page, &config, ops, false, lang);
                        }

                        ui.add_space(role::FORM_GROUP_GAP);

                        // ---------- PAC 服务器端口（`PACPortInput.tsx`） ----------
                        // 2026-12-11 对齐原版: 07b-upstream-top.png
                        field_label(ui, t(lang, "PAC 服务器端口", "PAC server port"));
                        ui.add_space(2.0);
                        let (pac_resp, pac_save) = port_field(
                            ui,
                            "pac_port",
                            &mut page.pac_port.text,
                            // 同上：整体 247 = 215 + 2 + 30，高 30（Go `07b-upstream-top.png` PAC 行实测同形）。
                            247.0,
                            role::CONTROL_HEIGHT,
                            !running,
                        );
                        if running {
                            let _ = pac_resp.on_hover_text(t(lang, STOP_NOTE, "Stop the proxy to change this setting"));
                        }
                        ui.add_space(6.0);
                        helper(ui, t(lang, PAC_DESC, "Port the PAC (proxy auto-config) server listens on (0 = random)."));
                        helper(ui, t(lang, PAC_HELPER, "Using a port below 1024 may require administrator privileges."));
                        if pac_save {
                            apply_port(page, &config, ops, true, lang);
                        }

                        ui.add_space(role::FORM_GROUP_GAP);

                        // ---------- 忽略的主机（`IgnoredHostsInput.tsx`：满宽多行框 + 两行说明） ----------
                        // 2026-12-11 对齐原版: 07b-upstream-top.png
                        field_label(ui, t(lang, "忽略的主机", "Ignored hosts"));
                        ui.add_space(2.0);
                        let hosts_ui = ui.add_enabled_ui(!running, |ui| {
                            multiline_input(ui, &mut page.ignored_hosts, 13, "example.com")
                        });
                        if running {
                            let _ = hosts_ui
                                .response
                                .on_hover_text(t(lang, STOP_NOTE, "Stop the proxy to change this setting"));
                        }
                        ui.add_space(6.0);
                        helper(ui, t(lang, IGNORED_DESC, "Hosts that should not be proxied. Use for certificate-pinned or proxy-incompatible services."));
                        helper(ui, t(lang, IGNORED_HELPER, "One hostname per line."));
                        if hosts_ui.inner.lost_focus() && !running {
                            apply_ignored_hosts(page, &config, ops, lang);
                        }

                        ui.add_space(role::FORM_GROUP_GAP);

                        // ---------- 应用路由（2026-12-13 用户口径：一个多行框，一行一条） ----------
                        // 语义：目录路径 → 该目录下所有程序；完整 exe 路径 → 仅该程序；
                        //       纯进程名（`chrome.exe` / `chrome`）→ 任意路径下的同名进程。
                        // 模式落成 `routing.apps`：排除项=direct、仅代理项=proxy；
                        // 未列出者的默认去向由 `proxy.routing.mode` 决定（见 zen-net `build_app_routing_from_config`）。
                        field_label(ui, t(lang, "应用路由", "App routing"));
                        ui.add_space(2.0);
                        let mut mode = page.routing_mode;
                        let mut mode_changed = false;
                        let mode_ui = ui.add_enabled_ui(!running, |ui| {
                            // 2026-12-12：同一控件族统一——与“主题选择”一致改用 `blueprint_radio`
                            // （Go 原版两处都是 Blueprint `<Radio>`）。首行前补 8px，理由同主题选择：版面不漂。
                            ui.add_space(8.0);
                            for option in [RoutingMode::Blocklist, RoutingMode::Allowlist] {
                                if blueprint_radio(ui, mode == option, routing_mode_label(lang, option)) {
                                    mode = option;
                                    mode_changed = true;
                                }
                            }
                        });
                        if running {
                            let _ = mode_ui
                                .response
                                .on_hover_text(t(lang, STOP_NOTE, "Stop the proxy to change this setting"));
                        }
                        page.routing_mode = mode;
                        page.routing_mode = mode;
                        ui.add_space(6.0);
                        let routing_ui = ui.add_enabled_ui(!running, |ui| {
                            multiline_input(
                                ui,
                                &mut page.routing_text,
                                8,
                                t(lang, ROUTING_HINT, ROUTING_HINT_EN),
                            )
                        });
                        if running {
                            let _ = routing_ui
                                .response
                                .on_hover_text(t(lang, STOP_NOTE, "Stop the proxy to change this setting"));
                        }
                        if !running {
                            // 2026-12-13 用户实测「路径和进程名不支持中文？还是本身就没生效？」：
                            // 真因不是编码——中文路径/进程名引擎侧测过可命中；是**保存时机**：
                            // 旧实现只在失焦时保存，而"打完字直接切页签"时本页不再绘制、
                            // `lost_focus()` 永远不会被观察到 ⇒ 输的文本没落盘（配置里 apps 为空）。
                            // 现改为：编辑即记脏 + 停手 400ms 落盘 + 失焦立即落盘。
                            if routing_ui.inner.changed() || mode_changed {
                                page.routing_dirty_at = Some(std::time::Instant::now());
                            }
                            let due = page
                                .routing_dirty_at
                                .map(|at| at.elapsed() >= std::time::Duration::from_millis(400))
                                .unwrap_or(false);
                            if routing_ui.inner.lost_focus() || due {
                                apply_routing_text(page, &config, ops, lang);
                                page.routing_dirty_at = None;
                            } else if page.routing_dirty_at.is_some() {
                                ui.ctx()
                                    .request_repaint_after(std::time::Duration::from_millis(120));
                            }
                        }

                        ui.add_space(role::FORM_GROUP_GAP);

                        // ---------- 卸载 CA（`UninstallCADialog.tsx`：红色按钮；运行中禁用） ----------
                        // 2026-12-11 对齐原版: 06-settings-advanced.png
                        ui.horizontal(|ui| {
                            // 原版没有「安装证书」按钮（CA 在首启引导里安装）。本移植把首启引导的
                            // 「安装根证书并开始」保留在弹窗里，这里额外留入口，避免卸载后无法重装
                            // （`app.rs` 的引导文案明确写了“可在设置 → 根证书里安装或卸载”）。
                            if ui
                                .button(t(lang, "安装证书", "Install CA"))
                                .on_hover_text(format!(
                                    "{}：{}",
                                    t(lang, "证书库状态", "Certificate store"),
                                    cert_store_state_label(&page.ca_store, lang)
                                ))
                                .clicked()
                            {
                                ops.push(Action::InstallCa);
                            }
                            let uninstall = danger_button(ui, t(lang, "卸载 CA", "Uninstall CA"), !running);
                            let uninstall = if running {
                                uninstall.on_disabled_hover_text(t(
                                    lang,
                                    "停止代理以卸载 CA",
                                    "Stop the proxy to uninstall the CA",
                                ))
                            } else {
                                uninstall.on_hover_text(format!(
                                    "{}：{}",
                                    t(lang, "证书库状态", "Certificate store"),
                                    cert_store_state_label(&page.ca_store, lang)
                                ))
                            };
                            if uninstall.clicked() {
                                ops.push(Action::UninstallCa);
                            }
                        });

                        // ---------- 从 Go 版导入配置（本移植新增；原版没有这一行） ----------
                        // 2026-12-13 用户需求「配置要兼容 go 版 zen，最好直接读它的配置」：
                        // 首次启动（本程序配置不存在）时自动导入；此处提供显式重导入口。
                        // **只读** Go 文件（`%LocalAppData%\Zen\Config\config.json`），
                        // 写入的仍是本程序自己的配置；导入前会自动备份当前配置。
                        ui.add_space(role::FORM_GROUP_GAP);
                        ui.horizontal(|ui| {
                            let import = ui.add_enabled(
                                !running,
                                egui::Button::new(t(lang, GO_IMPORT_LABEL, "Import Go config")),
                            );
                            let import = if running {
                                import.on_disabled_hover_text(t(
                                    lang,
                                    STOP_NOTE,
                                    "Stop the proxy to change this setting",
                                ))
                            } else {
                                match zen_core::paths::go_config_file_path() {
                                    Some(path) => import.on_hover_text(format!(
                                        "{}：{}",
                                        t(lang, "只读读取", "Read-only source"),
                                        path.display()
                                    )),
                                    None => import.on_disabled_hover_text(t(
                                        lang,
                                        "当前平台没有 Go 版配置目录（仅 Windows 支持）",
                                        "No Go config directory on this platform",
                                    )),
                                }
                            };
                            if import.clicked() {
                                // 2026-12-13 用户需求：先弹确认框（「导入配置后将重启本软件」），
                                // 点确定才导入并重启；点取消不导入也不重启。
                                // 防御: 弹窗状态必须用**跨 Ui 稳定**的 Id 存；`make_persistent_id`
                                // 会把当前 Ui 的 id 掺进 key，而这里的写发生在 `ui.horizontal`
                                // 子 Ui 内、读发生在父 Ui 上 ⇒ 两处 key 不同，弹窗永远不出现
                                // （2026-12-13 用户实测「导入没有任何提示」）。
                                // | 依据: crates/zen-gui/src/ui/settings.rs:1916（同一常量的读取处）
                                // | 移除: 弹窗改为全局用同一个存储类型（如 app 级字段）时
                                ui.data_mut(|d| {
                                    d.insert_temp(egui::Id::new(GO_IMPORT_CONFIRM_ID), true);
                                });
                            }
                            if let Some(msg) = ui.data(|d| {
                                d.get_temp::<Message>(ui.make_persistent_id(GO_IMPORT_RESULT_ID))
                            })
                            {
                                note(ui, &msg);
                            }
                        });

                        // ---------- 导入 Go 版配置：确认弹窗（确定=导入并重启自身） ----------
                        let confirm_key = egui::Id::new(GO_IMPORT_CONFIRM_ID);
                        let confirming =
                            ui.data(|d| d.get_temp::<bool>(confirm_key).unwrap_or(false));
                        if confirming {
                            let mut decision: Option<bool> = None;
                            egui::Window::new(t(lang, "导入 Go 版配置", "Import Go config"))
                                .id(egui::Id::new("zen_go_import_confirm"))
                                .collapsible(false)
                                .resizable(false)
                                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                                .show(ui.ctx(), |ui| {
                                    ui.set_min_width(380.0);
                                    ui.label(t(
                                        lang,
                                        "导入配置后将重启本软件。",
                                        "The app will restart after importing.",
                                    ));
                                    ui.add_space(6.0);
                                    ui.label(t(
                                        lang,
                                        "将从 Go 版只读读取配置（会先备份当前配置），随后自动重启；取消则不做任何改动。",
                                        "Reads the Go config read-only (current config is backed up first), then restarts. Cancel changes nothing.",
                                    ));
                                    ui.add_space(10.0);
                                    ui.horizontal(|ui| {
                                        if ui.button(t(lang, "确定", "OK")).clicked() {
                                            decision = Some(true);
                                        }
                                        if ui.button(t(lang, "取消", "Cancel")).clicked() {
                                            decision = Some(false);
                                        }
                                    });
                                });
                            match decision {
                                Some(true) => {
                                    ui.data_mut(|d| d.insert_temp(confirm_key, false));
                                    let (msg, imported) =
                                        match zen_core::paths::go_config_file_path() {
                                            None => (
                                                Message::err(t(
                                                    lang,
                                                    "当前平台没有 Go 版配置目录（仅 Windows 支持）",
                                                    "This platform has no Go config directory (Windows only)",
                                                )),
                                                false,
                                            ),
                                            Some(path) => match config.import_go_config(&path) {
                                                Ok(report) => {
                                                    let backup = report
                                                        .backup
                                                        .as_ref()
                                                        .map(|b| {
                                                            crate::trf!(lang, "，原配置已备份到 {}", "; previous config backed up to {}", b.display())
                                                        })
                                                        .unwrap_or_default();
                                                    (
                                                        Message::ok(crate::trf!(lang, "已从 Go 版导入配置：{} 条过滤列表（启用 {}）、{} 条规则{}", "Imported config from Go version: {} filter lists ({} enabled), {} rules{}", report.filter_lists, report.enabled_filter_lists, report.rules, backup)),
                                                        true,
                                                    )
                                                }
                                                Err(e) => (
                                                    Message::err(crate::trf!(lang, "从 Go 版导入配置失败：{}", "Failed to import config from Go version: {}", e)),
                                                    false,
                                                ),
                                            },
                                        };
                                    ui.data_mut(|d| {
                                        d.insert_temp(
                                            ui.make_persistent_id(GO_IMPORT_RESULT_ID),
                                            msg,
                                        );
                                    });
                                    if imported {
                                        // 配置已被整体替换：重建视图快照后重启自身。
                                        ops.push(Action::Refresh);
                                        ops.push(Action::Restart);
                                    }
                                }
                                Some(false) => {
                                    ui.data_mut(|d| d.insert_temp(confirm_key, false));
                                }
                                None => {}
                            }
                        }
                    });

                    // ==================== 页脚（Go `.settings-manager__about`） ====================
                    // 2026-12-11 对齐原版: 06-settings-advanced.png（居中灰字 + 版本/更新日志 + GitHub）
                    ui.add_space(16.0);
                    ui.vertical_centered(|ui| {
                        let pal = palette_of(ui);
                        ui.label(egui::RichText::new("Zen").color(pal.text).size(16.0).strong());
                        ui.add_space(2.0);
                        ui.label(egui::RichText::new(t(lang, TAGLINE, "Your all-in-one ad blocker and privacy guard")).color(pal.muted).size(12.0));
                        ui.add_space(2.0);
                        // 「版本 vX（更新日志）」：混排一段文本（版本灰、更新日志链接色），整行可点。
                        let mut job = egui::text::LayoutJob::default();
                        let muted = egui::TextFormat {
                            font_id: egui::FontId::proportional(12.0),
                            color: pal.muted,
                            ..Default::default()
                        };
                        let link = egui::TextFormat {
                            font_id: egui::FontId::proportional(12.0),
                            color: pal.link,
                            ..Default::default()
                        };
                        job.append(
                            &format!(
                                "{} v{}{}",
                                t(lang, "版本", "Version"),
                                zen_core::constants::VERSION,
                                t(lang, "（", " (")
                            ),
                            0.0,
                            muted.clone(),
                        );
                        job.append(t(lang, CHANGELOG_LABEL, "changelog"), 0.0, link);
                        job.append(t(lang, "）", ")"), 0.0, muted);
                        let changelog = ui
                            .add(egui::Label::new(job).sense(egui::Sense::click()))
                            .on_hover_text(crate::open_url::CHANGELOG_URL);
                        if changelog.clicked() {
                            // 打开失败由 app.rs 落日志 + 红色 toast，不静默。
                            ops.push(Action::OpenUrl(crate::open_url::CHANGELOG_URL));
                        }
                        ui.add_space(2.0);
                        ui.label(egui::RichText::new(COPYRIGHT).color(pal.muted).size(12.0));
                        ui.add_space(4.0);
                        let github = ui
                            .button("GitHub")
                            .on_hover_text(GITHUB_URL);
                        if github.clicked() {
                            ops.push(Action::OpenUrl(GITHUB_URL));
                        }
                    });

                    // 底部留白 ≥48px：底部「启动/停止」通栏按钮由 app.rs 的 bottom panel 占位，
                    // 这里再留一段，滚到底时页脚不会贴着按钮。
                    ui.add_space(48.0);
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_input_validation() {
        assert_eq!(PortInput::new(0).parse(Lang::ZhCn).unwrap(), 0);
        assert_eq!(PortInput::new(8080).parse(Lang::ZhCn).unwrap(), 8080);
        assert_eq!(PortInput { text: " 65535 ".into() }.parse(Lang::ZhCn).unwrap(), 65535);

        for bad in ["", "  ", "-1", "65536", "abc", "80.5", "1e3"] {
            assert!(PortInput { text: bad.into() }.parse(Lang::ZhCn).is_err(), "应拒绝 {bad:?}");
        }
    }

    /// 数字框箭头步进只夹**控件边界** 0..=65535（原版 NumericInput min/max），
    /// 不参与配置写入时的夹紧（配置值原样落盘，规则30）。
    #[test]
    fn step_port_text_clamps_at_widget_bounds() {
        assert_eq!(step_port_text("8080", 1), "8081");
        assert_eq!(step_port_text("8080", -1), "8079");
        assert_eq!(step_port_text("0", -1), "0", "下界 0");
        assert_eq!(step_port_text("65535", 1), "65535", "上界 65535");
        assert_eq!(step_port_text("", 1), "1", "空文本按 0 起算");
        assert_eq!(step_port_text("abc", 1), "1", "非法文本按 0 起算（界面会提示并回滚）");
    }

    #[test]
    fn restart_required_save_messages_say_restart() {
        // 防回归（STUB_AUDIT ⑤⑥ 同类）：需要重启代理才生效的保存提示必须同时说
        // “已保存”和“重启代理后生效”，只写“已保存”会让用户以为改完立即生效。
        for detail in [
            "代理端口已保存：8080（0 表示自动分配）".to_string(),
            "PAC 端口已保存：0".to_string(),
            format!("已保存 {} 条忽略主机", 3),
            "上游代理设置已保存".to_string(),
        ] {
            let msg = saved_restart_required(Lang::ZhCn, &detail);
            assert!(msg.ok, "{detail}");
            assert!(msg.text.contains(&detail), "{}", msg.text);
            assert!(msg.text.contains("已保存"), "{}", msg.text);
            assert!(msg.text.contains("重启代理后生效"), "{}", msg.text);
        }
    }

    #[test]
    fn upstream_form_roundtrip() {
        let up = zen_core::config::UpstreamProxyConfig {
            enabled: true,
            kind: Some(zen_core::config::UpstreamProxyType::Socks5),
            host: "127.0.0.1".into(),
            port: 1080,
            username: "u".into(),
            password: "p".into(),
            tls: Default::default(),
        };
        let form = UpstreamForm::from_config(&up);
        assert_eq!(form.port, "1080");
        assert_eq!(form.to_config(Lang::ZhCn).unwrap(), up);

        // 端口为空 → 0（关闭状态允许保留空地址）
        let disabled = zen_core::config::UpstreamProxyConfig {
            enabled: false,
            kind: None,
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            tls: Default::default(),
        };
        let form = UpstreamForm::from_config(&disabled);
        assert_eq!(form.port, "");
        assert_eq!(form.kind, zen_core::config::UpstreamProxyType::Http);
        let up = form.to_config(Lang::ZhCn).expect("disabled form is valid");
        assert!(!up.enabled);
        assert_eq!(up.port, 0);
    }

    #[test]
    fn upstream_form_preserves_tls_trust() {
        // 防回归：界面只编辑 host 时，保存一次不得清空 `upstream.tls.*`（自签 CA / 跳过校验）。
        let up = zen_core::config::UpstreamProxyConfig {
            enabled: true,
            kind: Some(zen_core::config::UpstreamProxyType::Https),
            host: "upstream.example".into(),
            port: 8443,
            username: "u".into(),
            password: "p".into(),
            tls: zen_core::config::UpstreamTlsConfig {
                ca_file: "C:/certs/upstream-ca.pem".into(),
                insecure: true,
            },
        };
        let mut form = UpstreamForm::from_config(&up);
        form.host = "10.0.0.2".into();
        let saved = form.to_config(Lang::ZhCn).expect("合法端口");
        assert_eq!(saved.host, "10.0.0.2");
        assert_eq!(saved.tls, up.tls, "保存后 upstream.tls.* 必须原样保留");
        assert_eq!(saved.tls.ca_file, "C:/certs/upstream-ca.pem");
        assert!(saved.tls.insecure);
    }

    #[test]
    fn upstream_form_rejects_bad_port_without_clamping() {
        let form = UpstreamForm {
            enabled: true,
            kind: zen_core::config::UpstreamProxyType::Http,
            host: "127.0.0.1".into(),
            port: "70000".into(),
            username: String::new(),
            password: String::new(),
            tls: Default::default(),
        };
        let err = form.to_config(Lang::ZhCn).expect_err("70000 不是合法 u16 端口");
        assert!(err.contains("上游代理端口"), "{err}");

        // 端口合法但主机为空 → 交给 ConfigStore::set_upstream 校验（禁止静默接受）
        let form = UpstreamForm {
            enabled: true,
            kind: zen_core::config::UpstreamProxyType::Http,
            host: "   ".into(),
            port: "8080".into(),
            username: String::new(),
            password: String::new(),
            tls: Default::default(),
        };
        let up = form.to_config(Lang::ZhCn).expect("结构转换本身不校验业务规则");
        assert!(up.validate().is_err(), "启用状态下空主机必须校验失败");
    }

    /// 2026-12-13 用户口径：一个多行框、一行一条，支持目录路径 / 完整 exe 路径 / 进程名；
    /// **排除与仅代理不能搞反**（排除=direct、仅代理=proxy）。
    #[test]
    fn app_selector_maps_paths_names_and_modes() {
        assert_eq!(
            app_selector("E:\\zen-target\\release"),
            Some("E:\\zen-target\\release\\".to_string())
        );
        assert_eq!(
            app_selector("E:\\zen-target\\release\\"),
            Some("E:\\zen-target\\release\\".to_string())
        );
        assert_eq!(
            app_selector("E:\\zen-target\\release\\zen-plus-rs.exe"),
            Some("E:\\zen-target\\release\\zen-plus-rs.exe".to_string())
        );
        assert_eq!(app_selector("zen-plus-rs.exe"), Some("zen-plus-rs.exe".to_string()));
        // 中文路径/中文进程名：不做 ASCII 过滤、原样保留（用户 2026-12-13 追问项）。
        assert_eq!(app_selector("D:\\软件\\工具"), Some("D:\\软件\\工具\\".to_string()));
        assert_eq!(
            app_selector("D:\\软件\\工具\\微信.exe"),
            Some("D:\\软件\\工具\\微信.exe".to_string())
        );
        assert_eq!(app_selector("微信.exe"), Some("微信.exe".to_string()));
        // 斜杠写法归一成反斜杠；空行/纯空白丢弃。
        assert_eq!(app_selector("E:/tools"), Some("E:\\tools\\".to_string()));
        assert_eq!(app_selector("   "), None);
        assert_eq!(app_selector(""), None);
        // 多行：去空行 + 大小写不敏感去重，保序。
        let lines = parse_app_lines("a.exe\nA.EXE\n\nE:\\x\n ");
        assert_eq!(lines, vec!["a.exe".to_string(), "E:\\x\\".to_string()]);
        // 排除=direct、仅代理=proxy（别搞反）。
        let excluded = routing_rules_for(&["x.exe".to_string()], RoutingMode::Blocklist);
        assert_eq!(excluded[0].process, "x.exe");
        assert_eq!(excluded[0].mode, "direct");
        let proxied = routing_rules_for(&["x.exe".to_string()], RoutingMode::Allowlist);
        assert_eq!(proxied[0].mode, "proxy");
    }

    #[test]
    fn parse_hosts_trims_and_dedups_blank() {
        let hosts = parse_hosts("  example.com \n\n*.bank.example\r\n   \n");
        assert_eq!(hosts, vec!["example.com", "*.bank.example"]);
        assert!(parse_hosts("").is_empty());
    }

    #[test]
    fn autostart_state_follows_registry_value() {
        // 开关初始值必须跟随注册表真实状态，不能再硬编码 false。
        assert_eq!(autostart_state(Ok(true), Lang::ZhCn), (true, None));
        assert_eq!(autostart_state(Ok(false), Lang::ZhCn), (false, None));
    }

    #[test]
    fn autostart_state_surfaces_read_errors() {
        // 读失败：开关按关闭显示，但错误文案必须可读（页面会渲染它），不许静默。
        let (enabled, error) = autostart_state(Err("拒绝访问".to_string()), Lang::ZhCn);
        assert!(!enabled, "读失败时开关按关闭显示");
        let text = error.unwrap_or_default();
        assert!(text.contains("读取开机自启状态失败"), "错误文案必须可读：{text}");
        assert!(text.contains("拒绝访问"), "错误原因不能丢：{text}");
    }

    #[test]
    fn ca_store_state_label_is_driven_by_store_result() {
        // 界面文案必须来自读库结果；Unknown/Checking 不得当成"未安装"。
        assert!(cert_store_state_label(&CaStoreState::Installed, Lang::ZhCn).contains("已安装"));
        assert!(cert_store_state_label(&CaStoreState::NotInstalled, Lang::ZhCn).contains("未安装"));
        assert!(cert_store_state_label(&CaStoreState::Unknown, Lang::ZhCn).contains("尚未查询"));
        assert!(cert_store_state_label(&CaStoreState::Checking, Lang::ZhCn).contains("正在读取"));
        let err = cert_store_state_label(&CaStoreState::Error("拒绝访问".to_string()), Lang::ZhCn);
        assert!(err.contains("读取失败"), "{err}");
        assert!(err.contains("拒绝访问"), "错误原文不能丢：{err}");
    }

    /// 「自动下载更新」开关只映射 Automatic/Disabled（原版 `AutoupdateSwitch.tsx`），
    /// 存量 `Prompt` 值显示为关但不被本页改写。
    #[test]
    fn update_switch_maps_automatic_and_disabled() {
        use zen_core::config::UpdatePolicy as P;
        assert!(update_switch_on(&P::Automatic));
        assert!(!update_switch_on(&P::Prompt), "Prompt 显示为关（原版只有开/关）");
        assert!(!update_switch_on(&P::Disabled));
        assert_eq!(update_policy_from_switch(true), P::Automatic);
        assert_eq!(update_policy_from_switch(false), P::Disabled);
    }

    /// 主题三个选项文案逐字对齐 `zh-CN.json:180-183`。
    #[test]
    fn theme_option_labels_match_go_text() {
        assert_eq!(theme_option_label(Lang::ZhCn, UiTheme::Auto), "跟随系统主题");
        assert_eq!(theme_option_label(Lang::ZhCn, UiTheme::Light), "浅色");
        assert_eq!(theme_option_label(Lang::ZhCn, UiTheme::Dark), "深色");
    }

    #[test]
    fn routing_labels_and_path_parsing_match_go_text() {
        // 文案逐字对齐 `zh-CN.json:21-22`。
        assert_eq!(
            routing_mode_label(Lang::ZhCn, RoutingMode::Blocklist),
            "代理除选中项以外的所有应用"
        );
        assert_eq!(
            routing_mode_label(Lang::ZhCn, RoutingMode::Allowlist),
            "仅代理选中的应用"
        );

        // 一行一个；trim、丢空行、去重（重复路径不重复入列表）。
        let paths = parse_app_paths(" C:\\A\\a.exe \n\n C:\\B\\b.exe\r\n C:\\A\\a.exe \n");
        assert_eq!(paths, vec!["C:\\A\\a.exe", "C:\\B\\b.exe"]);
        assert!(parse_app_paths("   \n\t\n").is_empty());
        assert_eq!(parse_app_paths("C:\\only.exe"), vec!["C:\\only.exe"]);
    }

    /// 「添加应用」= 去重追加（原版 `AddApp` 同语义，不区分大小写）。
    #[test]
    fn add_app_paths_dedups_case_insensitively() {
        let existing = vec!["C:\\Apps\\A.exe".to_string()];
        let merged = add_app_paths(&existing, "c:\\apps\\a.EXE\nC:\\Apps\\B.exe");
        assert_eq!(
            merged,
            vec!["C:\\Apps\\A.exe".to_string(), "C:\\Apps\\B.exe".to_string()]
        );
        assert_eq!(add_app_paths(&existing, "   ").len(), 1, "空输入不新增");
        assert_eq!(app_display_name("C:\\Apps\\A.exe"), "A.exe");
        assert_eq!(app_display_name(""), "");
    }

    #[test]
    fn changelog_and_github_links_are_http_and_reachable_via_action() {
        // 按钮发出的是 OpenUrl 动作；目标必须是 http(s)，否则 open_url 会拒绝并报错。
        assert!(crate::open_url::is_supported_url(crate::open_url::CHANGELOG_URL));
        assert!(crate::open_url::is_supported_url(GITHUB_URL));
        assert_eq!(GITHUB_URL, "https://github.com/wlfzsd/ZEN-RS");
        assert_eq!(
            crate::open_url::CHANGELOG_URL,
            "https://github.com/wlfzsd/ZEN-RS/releases"
        );
        match Action::OpenUrl(GITHUB_URL) {
            Action::OpenUrl(url) => assert!(url.starts_with("https://")),
            _ => panic!("Action 形状不对"),
        }
    }

    /// 原版存在的灰字说明必须逐字保留（删小字时最容易被误删的就是这些）。
    #[test]
    fn original_helper_texts_are_kept_verbatim() {
        assert_eq!(PORT_DESC, "代理服务器监听的端口（0 为随机）。");
        assert_eq!(PORT_HELPER, "使用 1024 以下的端口可能需要管理员权限。");
        assert_eq!(PAC_DESC, "PAC（代理自动配置）服务器监听的端口（0 为随机）。");
        assert_eq!(IGNORED_DESC, "不使用代理的主机。用于证书固定或代理干扰的服务。");
        assert_eq!(IGNORED_HELPER, "每行一个主机名。");
        assert_eq!(HELPER_LANGUAGE, "选择您偏好的语言");
        assert_eq!(HELPER_AUTOSTART, "登录时自动启动 Zen");
        assert_eq!(HELPER_AUTOUPDATE, "启用后，Zen 将自动检查更新。");
        assert_eq!(ROUTING_DESC, "选择哪些应用应使用 Zen 的代理。");
        assert_eq!(STOP_NOTE, "请停止代理以修改此设置");
        assert_eq!(TAGLINE, "您的全面广告拦截与隐私保护工具");
    }

    /// 说明文字随运行状态切换：运行中=禁用原因（悬停）；未运行=原使用说明（正文）。
    #[test]
    fn stop_note_is_the_go_text() {
        assert!(STOP_NOTE.contains("请停止代理"), "{STOP_NOTE}");
        assert!(STOP_NOTE.contains("修改此设置"), "{STOP_NOTE}");
    }

    /// UI 自动化证据（离屏渲染真实设置页，不依赖窗口/桌面）：
    /// 1) 原版灰字说明与标签真的出现在文本图元里；
    /// 2) 旧版那些原版没有的小字不再出现；
    /// 3) 「卸载 CA」运行中渲染为禁用色（`ui.add_enabled(false)` 生效）。
    #[test]
    fn settings_page_renders_original_texts_and_hides_extra_notes() {
        use std::sync::Arc;

        fn collect_shape(shape: &egui::Shape, out: &mut Vec<(String, egui::Color32)>) {
            match shape {
                egui::Shape::Text(t) => out.push((t.galley.job.text.clone(), t.fallback_color)),
                egui::Shape::Vec(v) => v.iter().for_each(|s| collect_shape(s, out)),
                _ => {}
            }
        }
        fn collect_text(shapes: &[egui::epaint::ClippedShape], out: &mut Vec<(String, egui::Color32)>) {
            for clipped in shapes {
                collect_shape(&clipped.shape, out);
            }
        }

        let dir = zen_core::test_support::unique_dir("gui-settings-render");
        let config = Arc::new(zen_core::config::ConfigStore::load_from(&dir).unwrap());
        let backend = Arc::new(crate::backend::MockBackend::new(config.clone()));
        let stats = backend.stats();
        let ctx = egui::Context::default();
        let render = |running: bool| {
            stats.set_running(running);
            let view = AppView {
                snap: stats.snapshot(),
                port: None,
                backend_kind: "mock",
                config: config.snapshot(),
                lang: Lang::ZhCn,
                log_lines: Vec::new(),
                requests: Vec::new(),
                fonts_ok: true,
                list_update: None,
        sync: None,
            };
            let mut page = SettingsPage::new(&view);
            let mut ops: Vec<Action> = Vec::new();
            let be: Arc<dyn Backend> = backend.clone();
            let raw = egui::RawInput {
                // 视口故意开到很高：本测试断言的是“页面内容与文案存在”，
                // 不是“滚动视口裁剪得对”；用真实窗口高度会让视口外的图元被 egui 跳过绘制。
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(450.0, 4000.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| {
                show(ui, &view, &mut page, &mut ops, &be);
            });
            // 防御: 离屏测试没有渲染器消费纹理增量，epaint 在 Drop 时要求其为空｜依据: epaint-0.38.0/src/textures.rs:335-343｜移除: 接真实渲染器时删掉
            out.textures_delta.clear();
            let mut texts = Vec::new();
            collect_text(&out.shapes, &mut texts);
            texts
        };

        let running = render(true);
        let stopped = render(false);
        let has = |v: &[(String, egui::Color32)], needle: &str| {
            v.iter().any(|(text, _)| text.contains(needle))
        };

        // 1) 原版文案（两个态都应渲染）。
        let needles = [
            "语言",
            HELPER_LANGUAGE,
            "自动启动",
            HELPER_AUTOSTART,
            "选择主题",
            "跟随系统主题",
            "浅色",
            "深色",
            "导出日志",
            "导出调试数据",
            "上游代理",
            "代理端口",
            PORT_DESC,
            PORT_HELPER,
            "PAC 服务器端口",
            PAC_DESC,
            "忽略的主机",
            IGNORED_DESC,
            IGNORED_HELPER,
            "应用路由",
            ROUTING_BLOCKLIST,
            ROUTING_ALLOWLIST,
            ROUTING_HINT,
            "卸载 CA",
            "版本 v",
            CHANGELOG_LABEL,
            COPYRIGHT,
            "GitHub",
        ];
        let missing: Vec<&str> = needles
            .iter()
            .copied()
            .filter(|needle| !has(&stopped, needle))
            .collect();
        assert!(
            missing.is_empty(),
            "未运行态缺少原版文本：{missing:?}\n文本图元总数={}\n渲染顺序：{:#?}",
            stopped.len(),
            stopped
                .iter()
                .map(|(text, _)| text.as_str())
                .filter(|text| !text.trim().is_empty())
                .collect::<Vec<_>>()
        );
        // 上游代理说明两行在未运行+未启用时也渲染（说明与控件禁用是两件事）。
        assert!(has(&stopped, UPSTREAM_DESC));
        assert!(has(&stopped, UPSTREAM_HELPER));
        // Rust-only 入口：从 Go 版导入配置（原版没有；未运行时可用、运行中禁用）。
        assert!(has(&stopped, GO_IMPORT_LABEL), "缺少「从 Go 版导入配置」按钮");

        // 2) 旧版原版没有的小字/标签必须不再出现（第 6 条：去掉无用的小字介绍）。
        for gone in [
            "（当前只覆盖标签页与状态页等少量文案，其余保持中文）",
            "（白色/黑色两套配色；选择立即生效并写入配置 ui.theme）",
            // 2026-12-13 用户口径：「选择哪些应用使用zen代理」这行字是错的、要删；
            // 「分流尚未接入代理」那行是废话（已接入 `routing.apps`），也要删。
            ROUTING_DESC,
            "分流尚未接入代理",
            "自动/提示 = 启动 10 秒后只读检查一次（不下载、不替换 exe）；手动 = 不随启动检查",
            "（只读检查：不自动下载、不替换 exe）",
            "查看更新日志 / 发布说明",
            "本构建已在编译期禁用自动更新检查（NoSelfUpdate=true）",
            "证书库实际状态",
            "配置记录（缓存，仅日志用）",
            "刷新状态",
            "查看 CA 证书 PEM",
            "诊断",
            "打开日志目录",
            "打开配置目录",
            "关于",
            "配置文件",
            "日志文件",
            "开机自启",
            "（开关初始状态读自当前用户注册表；切换失败会提示）",
            "保存忽略主机",
            "保存上游代理",
            "保存应用路由",
            "重新载入路由配置",
            "按应用路由（占位）",
        ] {
            assert!(!has(&stopped, gone), "原版没有的小字仍在渲染：{gone}");
            assert!(!has(&running, gone), "原版没有的小字仍在渲染（运行中）：{gone}");
        }

        // 3) 运行中「卸载 CA」渲染为禁用态颜色（与未运行的白色文字不同）。
        let uninstall_colors = |v: &[(String, egui::Color32)]| {
            v.iter()
                .filter(|(text, _)| text == "卸载 CA")
                .map(|(_, color)| *color)
                .collect::<Vec<_>>()
        };
        let running_colors = uninstall_colors(&running);
        let stopped_colors = uninstall_colors(&stopped);
        assert_eq!(running_colors.len(), 1, "运行中应渲染一个「卸载 CA」");
        assert_eq!(stopped_colors.len(), 1, "未运行应渲染一个「卸载 CA」");
        assert_ne!(
            running_colors[0], stopped_colors[0],
            "运行中「卸载 CA」必须是禁用色（否则 add_enabled 没生效）"
        );
    }

    /// 「测试上游」成功路径：对端 accept 后延迟关闭 ⇒ 总耗时必须反映这段延迟（不是 0ms）。
    ///
    /// 依据 2026-12-11 实测：只测 `connect_timeout` 时，对端 accept 后 sleep 2000ms，
    /// connect 仍 7ms 返回（内核完成握手即返回）——所以第二段「等对端关闭」必须真的等，
    /// 否则界面上那个 ms 是假的。
    #[test]
    fn probe_upstream_tcp_tracks_peer_close_delay() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(150));
            let _ = sock.shutdown(std::net::Shutdown::Both);
        });
        let result = probe_upstream_tcp("127.0.0.1", port, Lang::ZhCn);
        peer.join().unwrap();
        assert!(result.ok, "应连上：{result:?}");
        assert!(result.elapsed_ms >= 140, "总耗时未反映对端 150ms 后关闭：{result:?}");
        assert!(result.elapsed_ms < 3000, "不应等到 30 秒窗口耗尽：{result:?}");
        assert_eq!(result.phase, UpstreamProbePhase::Responded, "应判定为已响应：{result:?}");
        assert_eq!(
            upstream_probe_text("127.0.0.1", port, Lang::ZhCn, &result),
            format!(
                "测试上游：127.0.0.1:{port} · 连接 {} ms · 响应 {} ms",
                result.connect_ms, result.elapsed_ms
            )
        );
    }

    /// 「测试上游」失败路径：端口无人监听 ⇒ `连接失败：<原因>`，不能空白。
    #[test]
    fn probe_upstream_tcp_failure_text_is_not_blank() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener); // 释放端口：connect 应被拒绝
        let result = probe_upstream_tcp("127.0.0.1", port, Lang::ZhCn);
        assert!(!result.ok, "拒绝连接不应判定成功：{result:?}");
        let text = upstream_probe_text("127.0.0.1", port, Lang::ZhCn, &result);
        assert!(text.starts_with("连接失败："), "失败文案前缀不对：{text}");
        assert!(
            text.chars().count() > "连接失败：".chars().count(),
            "失败原因不能空白：{text}"
        );

        // 空主机：直接失败（不发 DNS 查询）。
        let empty = probe_upstream_tcp("   ", 8080, Lang::ZhCn);
        assert!(!empty.ok);
        assert!(upstream_probe_text("", 0, Lang::ZhCn, &empty).starts_with("连接失败："));
    }
}
