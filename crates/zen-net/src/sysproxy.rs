//! Windows 系统代理（WinINet 设置）+ 环境变更通知 + 通用 HKCU 注册表助手。
//!
//! 对应 Go `internal/sysproxy/{manager.go,system_windows.go,pac.go}`：Go 只写 PAC
//! （`AutoConfigURL` → `http://127.0.0.1:<pacPort>/proxy.pac`，并把 `ProxyEnable` 置 0）。
//! 本实现同时支持两条路径，由上层决定用哪条：
//! - [`set_system_proxy`]：写显式代理（`ProxyEnable=1` + `ProxyServer=<host>:<port>`
//!   + `ProxyOverride=<bypass 分号列表>`），并清掉 `AutoConfigURL`（显式代理优先）；
//! - [`set_pac_url`]：写 PAC（`AutoConfigURL` + `ProxyEnable=0`），并清掉显式代理值。
//!
//! 两者写完都调用 `InternetSetOptionW(INTERNET_OPTION_SETTINGS_CHANGED / REFRESH)` 通知
//! 系统（Go `system_windows.go` 同款；不带通知时已运行的浏览器不刷新设置）。
//!
//! 注册表位置：`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
//! （只改当前用户，不需要管理员，与 Go 一致）。

use std::path::PathBuf;

use zen_core::error::{ErrorKind, Result, ZenError};

/// WinINet 设置注册表键（当前用户）。
pub const INTERNET_SETTINGS_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

/// 把 host + port 渲染成 WinINet `ProxyServer` 可接受的 `host:port`。
///
/// IPv6 字面量必须加方括号（`[::1]:8080`），否则 WinINet 会把冒号当端口分隔符。
pub fn format_proxy_server(host: &str, port: u16) -> Result<String> {
    let host = host.trim();
    if host.is_empty() {
        return Err(ZenError::new(
            ErrorKind::Invalid,
            "proxy host must not be empty",
        ));
    }
    if port == 0 {
        return Err(ZenError::new(ErrorKind::Invalid, "proxy port must not be 0"));
    }
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

/// 把直连白名单拼成 `ProxyOverride`（分号分隔），去空白、去空项、去重（不区分大小写）。
/// 保留调用方给的原始大小写形式。
pub fn join_bypass(bypass: &[String]) -> String {
    let mut out: Vec<&str> = Vec::with_capacity(bypass.len());
    for item in bypass {
        let entry = item.trim();
        if entry.is_empty() {
            continue;
        }
        if out.iter().any(|kept| kept.eq_ignore_ascii_case(entry)) {
            continue;
        }
        out.push(entry);
    }
    out.join(";")
}

/// 解析 `ProxyServer` 值。
///
/// WinINet 支持三种形状：
/// - `host:port`
/// - `http=host:port;https=host:port;...`
/// - `socks=host:port`（不当作 HTTP 代理）
///
/// 有协议前缀时优先取 `http`，其次 `https`，再次任意非 `socks` 项；没有端口则视为无效。
pub fn parse_proxy_server(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let mut http: Option<(String, u16)> = None;
    let mut https: Option<(String, u16)> = None;
    let mut other: Option<(String, u16)> = None;
    for part in value.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (scheme, addr) = match part.split_once('=') {
            Some((scheme, addr)) => (Some(scheme.trim().to_ascii_lowercase()), addr.trim()),
            None => (None, part),
        };
        let Some(parsed) = parse_host_port(addr) else {
            continue;
        };
        match scheme.as_deref() {
            None | Some("http") => {
                if http.is_none() {
                    http = Some(parsed);
                }
            }
            Some("https") => {
                if https.is_none() {
                    https = Some(parsed);
                }
            }
            Some("socks") | Some("socks4") | Some("socks5") => {}
            Some(_) => {
                if other.is_none() {
                    other = Some(parsed);
                }
            }
        }
    }
    http.or(https).or(other)
}

fn parse_host_port(addr: &str) -> Option<(String, u16)> {
    let addr = addr.trim();
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port: u16 = tail.strip_prefix(':')?.parse().ok()?;
        if host.is_empty() || port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    let (host, port) = addr.rsplit_once(':')?;
    let host = host.trim();
    let port: u16 = port.trim().parse().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// 本实例最后一次**成功写入**的系统代理值（退出还原的 CAS 指纹）。
///
/// 为什么必须有它：没有指纹就无法区分「当前注册表值还是我写的」与「当前值已经被另一个
/// 实例/用户改过」。2026-12-12 独立复验（`docs/QUIT_INDEPENDENT_VERIFY.md` B1）实测两实例
/// 并发退出后留下死 PAC，根因就是「无条件写回快照」——B 的快照其实是 A 的 PAC。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AppliedProxy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_enable: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autoconfig_url: Option<String>,
}

impl AppliedProxy {
    fn from_current(current: &ProxySnapshot) -> Self {
        Self {
            proxy_enable: current.proxy_enable,
            proxy_server: current.proxy_server.clone(),
            proxy_override: current.proxy_override.clone(),
            autoconfig_url: current.autoconfig_url.clone(),
        }
    }

    /// 当前注册表值是否**逐值等于**本实例写入的值（CAS 的"比较"）。
    fn matches(&self, current: &ProxySnapshot) -> bool {
        self.proxy_enable == current.proxy_enable
            && self.proxy_server == current.proxy_server
            && self.proxy_override == current.proxy_override
            && self.autoconfig_url == current.autoconfig_url
    }
}

/// Zen 接管系统代理**之前**的用户原设置快照。
///
/// 为什么需要它（2026-12-09 深度校验 b12/N-05）：原来的 `clear_system_proxy` 把四个值
/// 一律删掉，等价于把用户自己手工配置的公司代理 / PAC 一起抹掉；用户关一次 Zen 就永久
/// 丢失原设置。现在改成「首次接管前快照 → 清除时按快照逐值还原（原来有就写回，原来没有
/// 才删）」，并让快照跨进程常驻：进程被强杀时下次启动可自愈（见 `App::new`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProxySnapshot {
    /// `ProxyEnable`（REG_DWORD）；`None` = 接管前本来没有这个值。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_enable: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autoconfig_url: Option<String>,
    /// 本实例写入后的值（CAS 用，不参与"用户原值"语义）；旧版快照没有该字段 ⇒ `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<AppliedProxy>,
}

/// 快照文件名（写在数据目录，与配置分离：删配置不应连带丢还原信息）。
const SNAPSHOT_FILE_NAME: &str = "sysproxy-backup.json";

fn snapshot_path() -> Result<PathBuf> {
    Ok(zen_core::paths::data_dir()?.join(SNAPSHOT_FILE_NAME))
}

/// 快照是否存在（= 可能仍处于「Zen 接管中」，或上次进程没来得及还原）。
pub fn snapshot_exists() -> bool {
    snapshot_path().map(|p| p.exists()).unwrap_or(false)
}

/// 读取当前注册表里的四个值（只读，不修改）。
pub fn read_snapshot() -> Result<ProxySnapshot> {
    Ok(ProxySnapshot {
        proxy_enable: imp::get_value_dword(imp::VALUE_PROXY_ENABLE)?,
        proxy_server: imp::get_value_string(imp::VALUE_PROXY_SERVER)?,
        proxy_override: imp::get_value_string(imp::VALUE_PROXY_OVERRIDE)?,
        autoconfig_url: imp::get_value_string(imp::VALUE_AUTOCONFIG_URL)?,
        applied: None,
    })
}

/// 全局「用户原值基准」的注册表键（HKCU\Software\ZenPlus）。
///
/// 为什么需要全局基准（只加 CAS 不够）：每实例快照写在**各自数据目录**（[`snapshot_path`]），
/// B 启动时抓到的"中间态"（= A 的 PAC）会被当成用户原值；而退出顺序可能是「A 先退、B 后退」，
/// 此时 B 的 CAS 判定会命中自己的中间态快照——只靠 CAS 仍会写回 A 的 PAC。基准在**首次接管**
/// 时写一次，记录真正的用户原值；任一实例还原时用基准修正快照内容，退出顺序就不再影响结果。
const BASELINE_KEY: &str = r"Software\ZenPlus";

/// 读取全局用户原值基准；不存在返回 `None`（从未接管过，或已还原干净）。
fn read_baseline() -> Result<Option<ProxySnapshot>> {
    let Some(json) = imp::get_baseline_value()? else {
        return Ok(None);
    };
    let snap: ProxySnapshot = serde_json::from_str(&json).map_err(|e| {
        ZenError::new(
            ErrorKind::Config,
            format!("全局系统代理基准损坏（{BASELINE_KEY}）：{e}"),
        )
    })?;
    Ok(Some(snap))
}

fn write_baseline(snap: &ProxySnapshot) -> Result<()> {
    let json = serde_json::to_string(snap)
        .map_err(|e| ZenError::new(ErrorKind::Io, format!("序列化系统代理基准失败: {e}")))?;
    imp::set_baseline_value(&json)
}

fn delete_baseline() -> Result<()> {
    imp::delete_baseline_value()
}

/// 四个用户可见值是否逐值相等（忽略 `applied` 指纹字段）。
fn user_values_equal(a: &ProxySnapshot, b: &ProxySnapshot) -> bool {
    a.proxy_enable == b.proxy_enable
        && a.proxy_server == b.proxy_server
        && a.proxy_override == b.proxy_override
        && a.autoconfig_url == b.autoconfig_url
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("127.0.0.1")
        || host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host == "[::1]"
}

/// 当前值是否是 Zen 形状的 PAC（`http://127.0.0.1:<port>/proxy.pac` 精确形状）。
fn zen_owned_pac_port(current: &ProxySnapshot) -> Option<u16> {
    current.autoconfig_url.as_deref().and_then(parse_zen_pac_url)
}

/// 当前值是否是 Zen 形状的显式代理（`ProxyEnable=1` 且 `ProxyServer` 指向回环）。
fn zen_owned_explicit(current: &ProxySnapshot) -> bool {
    if current.proxy_enable != Some(1) {
        return false;
    }
    let Some(server) = current.proxy_server.as_deref() else {
        return false;
    };
    parse_proxy_server(server)
        .map(|(host, _port)| is_loopback_host(&host))
        .unwrap_or(false)
}

/// 当前系统代理是否仍是「Zen 自己写的形状」（用于旧版快照/无指纹时的保守判定）。
fn is_zen_owned(current: &ProxySnapshot) -> bool {
    zen_owned_pac_port(current).is_some() || zen_owned_explicit(current)
}

fn describe_values(s: &ProxySnapshot) -> String {
    format!(
        "ProxyEnable={:?} ProxyServer={:?} ProxyOverride={:?} AutoConfigURL={:?}",
        s.proxy_enable, s.proxy_server, s.proxy_override, s.autoconfig_url
    )
}

fn describe_applied(a: &AppliedProxy) -> String {
    format!(
        "ProxyEnable={:?} ProxyServer={:?} ProxyOverride={:?} AutoConfigURL={:?}",
        a.proxy_enable, a.proxy_server, a.proxy_override, a.autoconfig_url
    )
}

/// 首次接管前备份用户设置；已存在快照时不覆盖（否则第二次接管会把我们自己写的值当成
/// 用户原值存进去，还原出来还是 Zen 的代理）。返回是否新建了快照。
///
/// 【竞态修复】快照内容优先取**全局基准**（真正的用户原值），并清空 `applied` 指纹：
/// 中间态永远不会被当成用户原值写回。
pub fn save_snapshot_if_absent() -> Result<bool> {
    let path = snapshot_path()?;
    if path.exists() {
        return Ok(false);
    }
    let current = read_snapshot()?;
    let mut snap = current.clone();
    let mut source = "current";
    match read_baseline() {
        Ok(Some(base)) => {
            if is_zen_owned(&current) || user_values_equal(&base, &current) {
                snap = base;
                source = "baseline";
            } else {
                // 防御: 基准可能已过期——用户在崩溃残留期间手工改过代理设置。
                // 依据: docs/SYS_PROXY_RESTORE_RACE.md「全局基准的失效条件」一节。
                // 移除: 基准带"最后一次见到 Zen 代理"时间戳后可改由标记判定。
                if let Err(e) = delete_baseline() {
                    zen_core::zlog_warn!("sysproxy: 丢弃过期全局基准失败: {e}");
                }
                zen_core::zlog_warn!(
                    "sysproxy: 全局基准与当前系统代理不一致（用户已手工修改），丢弃旧基准并按当前值重新备份"
                );
            }
        }
        Ok(None) => {}
        Err(e) => zen_core::zlog_warn!("sysproxy: 读取全局基准失败（按当前值备份）: {e}"),
    }
    // 快照只记录"用户原值"；旧实例/上一次写入留下的指纹一律清掉（由 record_applied 重新写）。
    snap.applied = None;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_string_pretty(&snap)
        .map_err(|e| ZenError::new(ErrorKind::Io, format!("序列化系统代理快照失败: {e}")))?;
    std::fs::write(&path, json)?;
    if source == "current" {
        match write_baseline(&snap) {
            Ok(()) => zen_core::zlog_info!(
                "sysproxy: 已写入全局用户原值基准（{BASELINE_KEY}）"
            ),
            Err(e) => zen_core::zlog_warn!(
                "sysproxy: 写全局用户原值基准失败（跨实例还原能力降级）: {e}"
            ),
        }
    }
    zen_core::zlog_info!(
        "sysproxy: 已备份用户原系统代理设置 -> {}（来源={source}）",
        zen_core::paths::display(&path)
    );
    Ok(true)
}

/// 按快照还原系统代理并删除快照。没有快照时返回 `Ok(false)`（调用方决定退化为删除）。
pub fn restore_snapshot() -> Result<bool> {
    let path = snapshot_path()?;
    if !path.exists() {
        return Ok(false);
    }
    let text = std::fs::read_to_string(&path)?;
    let snap: ProxySnapshot = serde_json::from_str(&text).map_err(|e| {
        ZenError::new(
            ErrorKind::Config,
            format!(
                "系统代理快照损坏（{}）：{e}",
                zen_core::paths::display(&path)
            ),
        )
    })?;
    apply_snapshot(&snap)?;
    // 还原成功才删快照：删失败不影响「已经还原」这个事实，只留一行告警。
    if let Err(e) = std::fs::remove_file(&path) {
        zen_core::zlog_warn!(
            "sysproxy: 还原成功但删除快照失败（{}）: {e}",
            zen_core::paths::display(&path)
        );
    }
    zen_core::zlog_info!("sysproxy: 已按快照还原用户原系统代理设置");
    Ok(true)
}

/// 读快照文件（损坏时给出文件路径与解析错误）。
fn read_snapshot_file(path: &std::path::Path) -> Result<ProxySnapshot> {
    let text = std::fs::read_to_string(path)?;
    serde_json::from_str(&text).map_err(|e| {
        ZenError::new(
            ErrorKind::Config,
            format!(
                "系统代理快照损坏（{}）：{e}",
                zen_core::paths::display(path)
            ),
        )
    })
}

/// 删除快照文件；失败只告警（不影响"已还原"这一事实）。
fn delete_snapshot_file(path: &std::path::Path) {
    if let Err(e) = std::fs::remove_file(path) {
        if path.exists() {
            zen_core::zlog_warn!(
                "sysproxy: 删除系统代理快照失败（{}）: {e}",
                zen_core::paths::display(path)
            );
        }
    }
}

/// CAS 判定结果（纯函数便于真值表测试）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CasVerdict {
    /// 当前值就是本实例写入的值 → 可以按快照还原。
    Restore,
    /// 当前值是**另一个 Zen 实例**的 PAC → 不动，留给那个实例退出时还原。
    SkipOtherInstance { port: u16 },
    /// 当前值既不是本实例写入的，也不是已知 Zen 实例 → 不动（用户/其它工具改过设置）。
    SkipChanged,
}

/// 退出还原的 CAS 判定（比较当前注册表值与本实例写入指纹）。
///
/// 三条判定与 lead 派单一致：
/// ①当前值 == 本实例写入值 → 按快照还原；
/// ②当前值是另一个实例的 PAC（Zen 形状且端口 ≠ 本实例）→ 不动；
/// ③其它（用户改过、或端口相同但值不同）→ 不动并记 WARN。
///
/// 旧版快照没有 `applied` 指纹：只有"当前值仍是 Zen 形状"才认领，否则按 ③ 处理——这样
/// 升级前遗留的快照不会在用户已改过设置时把旧值写回去。
fn cas_verdict(applied: Option<&AppliedProxy>, current: &ProxySnapshot) -> CasVerdict {
    let Some(applied) = applied else {
        return if is_zen_owned(current) {
            CasVerdict::Restore
        } else {
            CasVerdict::SkipChanged
        };
    };
    if applied.matches(current) {
        return CasVerdict::Restore;
    }
    match zen_owned_pac_port(current) {
        Some(port) => CasVerdict::SkipOtherInstance { port },
        None => CasVerdict::SkipChanged,
    }
}

/// 退出/清除路径的 CAS 还原结果。
#[derive(Debug, Clone, PartialEq, Eq)]
enum CasRestore {
    Restored,
    NoSnapshot,
    SkippedOtherInstance { url: String, port: u16 },
    SkippedChanged,
}

/// 还原时用的"用户原值"：优先全局基准，其次本实例快照。
///
/// 基准只有在"当前系统代理仍是 Zen 形状（说明基准反映的是接管前现场）"或"当前值已等于基准"
/// 时才可信；否则视为过期（用户在残留期间手工改过设置），丢弃并回退到快照。
fn effective_restore_values(current: &ProxySnapshot, snap: &ProxySnapshot) -> ProxySnapshot {
    match read_baseline() {
        Ok(Some(base)) => {
            if is_zen_owned(current) || user_values_equal(&base, current) {
                base
            } else {
                if let Err(e) = delete_baseline() {
                    zen_core::zlog_warn!("sysproxy: 丢弃过期全局基准失败: {e}");
                }
                zen_core::zlog_warn!(
                    "sysproxy: 全局基准与当前系统代理不一致（用户已手工修改），改按本实例快照还原"
                );
                snap.clone()
            }
        }
        Ok(None) => snap.clone(),
        Err(e) => {
            zen_core::zlog_warn!("sysproxy: 读取全局基准失败（按本实例快照还原）: {e}");
            snap.clone()
        }
    }
}

/// 还原到用户原值后，若系统当前值确实等于该原值，删除全局基准（干净状态不再需要它）。
fn sync_baseline_after_restore(effective: &ProxySnapshot) {
    match read_snapshot() {
        Ok(now) if user_values_equal(&now, effective) => {
            if let Err(e) = delete_baseline() {
                zen_core::zlog_warn!("sysproxy: 删除已还原的全局基准失败: {e}");
            }
        }
        Ok(_) => {}
        Err(e) => zen_core::zlog_warn!("sysproxy: 还原后回读系统代理失败: {e}"),
    }
}

/// 记录本实例**成功写入**的值（CAS 指纹），落盘到快照文件供退出还原比较。
fn record_applied() -> Result<()> {
    let path = snapshot_path()?;
    if !path.exists() {
        return Ok(());
    }
    let mut snap = read_snapshot_file(&path)?;
    snap.applied = Some(AppliedProxy::from_current(&read_snapshot()?));
    let json = serde_json::to_string_pretty(&snap)
        .map_err(|e| ZenError::new(ErrorKind::Io, format!("序列化系统代理快照失败: {e}")))?;
    let tmp = path.with_file_name(format!("{SNAPSHOT_FILE_NAME}.tmp"));
    std::fs::write(&tmp, json)?;
    match std::fs::rename(&tmp, &path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(ZenError::new(
                ErrorKind::Io,
                format!("写入系统代理快照失败: {e}"),
            ))
        }
    }
}

/// 退出/清除路径：CAS 还原。当前值仍是本实例写入值才按快照（或全局基准）还原；
/// 否则不动并记 WARN（含实际值与期望值）。
fn restore_snapshot_with_cas() -> Result<CasRestore> {
    let path = snapshot_path()?;
    if !path.exists() {
        return Ok(CasRestore::NoSnapshot);
    }
    let snap = read_snapshot_file(&path)?;
    let current = read_snapshot()?;
    match cas_verdict(snap.applied.as_ref(), &current) {
        CasVerdict::Restore => {}
        CasVerdict::SkipOtherInstance { port } => {
            let url = current.autoconfig_url.clone().unwrap_or_default();
            zen_core::zlog_warn!(
                "sysproxy: 退出还原跳过（当前值属于另一 Zen 实例）：当前 AutoConfigURL=[{url}] 端口 {port} \
                 不是本实例写入的值；本实例期望=[{}]；本实例快照（用户原值）=[{}]；不覆盖，留给该实例退出时还原",
                describe_applied(
                    snap.applied
                        .as_ref()
                        .expect("SkipOtherInstance 只会在有指纹时产生")
                ),
                describe_values(&snap)
            );
            // 删掉本实例快照，避免下次启动自愈又拿它覆盖别人的值；全局基准保留给残迹自愈。
            delete_snapshot_file(&path);
            return Ok(CasRestore::SkippedOtherInstance { url, port });
        }
        CasVerdict::SkipChanged => {
            zen_core::zlog_warn!(
                "sysproxy: 退出还原跳过（当前值既不是本实例写入也不是已知 Zen 实例）：当前=[{}]；\
                 本实例期望=[{}]；本实例快照（用户原值）=[{}]；不写注册表（用户/其它工具已改过设置）",
                describe_values(&current),
                match snap.applied.as_ref() {
                    Some(applied) => describe_applied(applied),
                    None => "<旧版快照无指纹>".to_string(),
                },
                describe_values(&snap)
            );
            delete_snapshot_file(&path);
            return Ok(CasRestore::SkippedChanged);
        }
    }
    let effective = effective_restore_values(&current, &snap);
    apply_snapshot(&effective)?;
    delete_snapshot_file(&path);
    sync_baseline_after_restore(&effective);
    zen_core::zlog_info!(
        "sysproxy: 已按快照还原用户原系统代理设置（CAS：当前值仍等于本实例写入值）"
    );
    Ok(CasRestore::Restored)
}

/// 启动自愈：按快照还原上次被强杀/崩溃留下的接管。
///
/// 并发保护：当前 PAC 若属于另一个仍在监听的实例，先不动（删除本实例快照），由对方退出时
/// 还原；对方若崩溃，下次启动会走「无快照 + 残迹 + 全局基准」路径自愈。
fn restore_snapshot_self_heal() -> Result<bool> {
    let path = snapshot_path()?;
    if !path.exists() {
        return Ok(false);
    }
    let snap = read_snapshot_file(&path)?;
    let current = read_snapshot()?;
    if let Some(port) = zen_owned_pac_port(&current) {
        let our_port = snap
            .applied
            .as_ref()
            .and_then(|a| a.autoconfig_url.as_deref())
            .and_then(parse_zen_pac_url);
        if Some(port) != our_port && !loopback_port_is_unlistened(port) {
            zen_core::zlog_warn!(
                "系统代理自愈跳过：当前 AutoConfigURL 指向端口 {port}（另一实例仍在监听），\
                 本实例快照已删除，留给对方退出时还原"
            );
            delete_snapshot_file(&path);
            return Ok(false);
        }
    }
    let effective = match read_baseline() {
        Ok(Some(base)) if is_zen_owned(&current) => base,
        _ => snap,
    };
    apply_snapshot(&effective)?;
    delete_snapshot_file(&path);
    sync_baseline_after_restore(&effective);
    zen_core::zlog_info!("sysproxy: 已按快照还原用户原系统代理设置（自愈）");
    Ok(true)
}

/// 无快照但判定为 Zen 残迹时：若全局基准存在，按基准整组还原用户原值（含崩溃前的
/// PAC/显式代理），而不是只删 `AutoConfigURL` 把用户配置一起丢掉。
fn restore_baseline_if_owned(expected_url: &str) -> Result<bool> {
    let Some(base) = read_baseline()? else {
        return Ok(false);
    };
    let current = read_snapshot()?;
    let Some(port) = zen_owned_pac_port(&current) else {
        return Ok(false);
    };
    if current.autoconfig_url.as_deref() != Some(expected_url) {
        return Ok(false);
    }
    if !loopback_port_is_unlistened(port) {
        return Ok(false);
    }
    apply_snapshot(&base)?;
    let notified = imp::notify_settings_changed();
    imp::set_value_dword(imp::VALUE_AUTO_DETECT, 0)?;
    if let Err(e) = delete_baseline() {
        zen_core::zlog_warn!("sysproxy: 自愈后删除全局基准失败: {e}");
    }
    zen_core::zlog_warn!(
        "系统代理自愈：按全局基准还原用户原设置（含崩溃前的 PAC/显式代理），AutoDetect=0，\
         通知系统={notified}"
    );
    Ok(true)
}

/// 无残迹时清理过期基准（用户手工改过代理设置 ⇒ 旧基准不能再用来覆盖用户新值）。
fn cleanup_stale_baseline() -> Result<()> {
    let Some(base) = read_baseline()? else {
        return Ok(());
    };
    let current = read_snapshot()?;
    if is_zen_owned(&current) || user_values_equal(&base, &current) {
        return Ok(());
    }
    delete_baseline()?;
    zen_core::zlog_info!(
        "sysproxy: 已丢弃过期的全局用户原值基准（当前系统代理已被用户/其它工具修改）"
    );
    Ok(())
}

/// 把快照写回注册表。
///
/// 顺序有意为之（N-07）：先写/删字符串值，**最后**才写 `ProxyEnable`。否则中途失败会留下
/// 「ProxyEnable=1 + ProxyServer 为空/旧值」的半写状态，把整机流量引向坏代理。
fn apply_snapshot(snap: &ProxySnapshot) -> Result<()> {
    match &snap.proxy_server {
        Some(v) => imp::set_value_string(imp::VALUE_PROXY_SERVER, v)?,
        None => imp::delete_value(imp::VALUE_PROXY_SERVER)?,
    }
    match &snap.proxy_override {
        Some(v) => imp::set_value_string(imp::VALUE_PROXY_OVERRIDE, v)?,
        None => imp::delete_value(imp::VALUE_PROXY_OVERRIDE)?,
    }
    match &snap.autoconfig_url {
        Some(v) => imp::set_value_string(imp::VALUE_AUTOCONFIG_URL, v)?,
        None => imp::delete_value(imp::VALUE_AUTOCONFIG_URL)?,
    }
    match snap.proxy_enable {
        Some(v) => imp::set_value_dword(imp::VALUE_PROXY_ENABLE, v)?,
        None => imp::delete_value(imp::VALUE_PROXY_ENABLE)?,
    }
    let _ = imp::notify_settings_changed();
    Ok(())
}

/// 设置系统显式代理（当前用户），并清掉 PAC 配置。
///
/// 写序（N-07）：ProxyServer → ProxyOverride → 删 AutoConfigURL → **最后**打开 ProxyEnable；
/// 任何一步失败都回滚（能还原快照就还原，否则至少把 ProxyEnable 关掉），绝不留半写状态。
pub fn set_system_proxy(host: &str, port: u16, bypass: &[String]) -> Result<()> {
    let proxy_server = format_proxy_server(host, port)?;
    let bypass_value = join_bypass(bypass);
    // 备份失败不阻止设置（宁可少一份还原信息，也不能让用户点不动开关），但必须留痕。
    match save_snapshot_if_absent() {
        Ok(_) => {}
        Err(e) => zen_core::zlog_warn!("sysproxy: 备份用户系统代理失败（继续设置）: {e}"),
    }
    let applied = (|| -> Result<()> {
        imp::set_value_string(imp::VALUE_PROXY_SERVER, &proxy_server)?;
        if bypass_value.is_empty() {
            imp::delete_value(imp::VALUE_PROXY_OVERRIDE)?;
        } else {
            imp::set_value_string(imp::VALUE_PROXY_OVERRIDE, &bypass_value)?;
        }
        // 显式代理优先：残留的 AutoConfigURL 会让系统继续按 PAC 走。
        imp::delete_value(imp::VALUE_AUTOCONFIG_URL)?;
        imp::set_proxy_enabled(true)?;
        Ok(())
    })();
    if let Err(e) = applied {
        zen_core::zlog_error!("sysproxy: 设置系统代理失败，回滚: {e}");
        let rollback = match restore_snapshot() {
            Ok(true) => Ok(()),
            Ok(false) => imp::set_proxy_enabled(false),
            Err(re) => {
                zen_core::zlog_error!("sysproxy: 按快照回滚失败: {re}");
                imp::set_proxy_enabled(false)
            }
        };
        if let Err(re) = rollback {
            zen_core::zlog_error!("sysproxy: 回滚也失败，系统代理可能处于半写状态: {re}");
        }
        return Err(e);
    }
    let notified = imp::notify_settings_changed();
    zen_core::zlog_info!(
        "sysproxy: set ProxyServer={proxy_server} bypass={bypass_value:?} notified={notified}"
    );
    if let Err(e) = record_applied() {
        zen_core::zlog_warn!(
            "sysproxy: 记录本实例写入指纹失败（退出还原退化为‘当前值是否 Zen 形状’判定）: {e}"
        );
    }
    Ok(())
}

/// 清除/还原系统代理：有快照就走 CAS 还原（当前值仍是本实例写入值才写回），
/// 没有快照（旧版本遗留或从未备份成功）时**只清理 Zen 自己写的形状**，绝不无条件删用户设置。
pub fn clear_system_proxy() -> Result<()> {
    let cas = restore_snapshot_with_cas()?;
    let restored = matches!(&cas, CasRestore::Restored);
    if matches!(&cas, CasRestore::NoSnapshot) {
        let current = read_snapshot()?;
        if is_zen_owned(&current) {
            if let Some(url) = current.autoconfig_url.as_deref() {
                if zen_owned_pac_port(&current).is_some() {
                    clear_auto_proxy_residue(url)?;
                }
            }
            if zen_owned_explicit(&current) {
                imp::delete_value(imp::VALUE_PROXY_ENABLE)?;
                imp::delete_value(imp::VALUE_PROXY_SERVER)?;
                imp::delete_value(imp::VALUE_PROXY_OVERRIDE)?;
            }
            zen_core::zlog_warn!(
                "sysproxy: 无快照但当前值仍是 Zen 自己写的形状，已按残迹清理（未动用户自有设置）"
            );
        } else {
            zen_core::zlog_info!("sysproxy: 无快照且当前系统代理不是 Zen 写入的形状，不改注册表");
        }
    }
    let notified = imp::notify_settings_changed();
    zen_core::zlog_info!(
        "sysproxy: cleared system proxy restored_from_backup={restored} cas={cas:?} notified={notified}"
    );
    Ok(())
}

/// 读取当前系统显式代理；`ProxyEnable=1` 且 `ProxyServer` 可解析时返回 `Some((host, port))`。
///
/// 只读，不修改任何注册表值。
pub fn read_system_proxy() -> Result<Option<(String, u16)>> {
    let enabled = imp::get_value_dword(imp::VALUE_PROXY_ENABLE)?.unwrap_or(0);
    if enabled == 0 {
        return Ok(None);
    }
    let Some(server) = imp::get_value_string(imp::VALUE_PROXY_SERVER)? else {
        return Ok(None);
    };
    Ok(parse_proxy_server(&server))
}

/// 设置系统 PAC（`AutoConfigURL`）并把 `ProxyEnable` 置 0（Go `system_windows.go` 同款）。
pub fn set_pac_url(url: &str) -> Result<()> {
    let url = url.trim();
    if url.is_empty() {
        return clear_pac_url();
    }
    // 与固定代理路径一样先备份用户原设置：PAC 模式下我们要改 AutoConfigURL、
    // 还要删 ProxyServer/ProxyOverride，没有快照就还原不回去（N-05 同类缺陷）。
    match save_snapshot_if_absent() {
        Ok(_) => {}
        Err(e) => zen_core::zlog_warn!("sysproxy: 备份用户系统代理失败（继续设置 PAC）: {e}"),
    }
    let applied = (|| -> Result<()> {
        imp::set_proxy_enabled(false)?;
        imp::set_value_string(imp::VALUE_AUTOCONFIG_URL, url)?;
        // PAC 生效时清掉显式代理，避免 ProxyEnable=1 时 PAC 被忽略。
        imp::delete_value(imp::VALUE_PROXY_SERVER)?;
        imp::delete_value(imp::VALUE_PROXY_OVERRIDE)?;
        Ok(())
    })();
    if let Err(e) = applied {
        zen_core::zlog_error!("sysproxy: 设置 PAC 失败，回滚: {e}");
        if let Err(re) = restore_snapshot() {
            zen_core::zlog_error!("sysproxy: 按快照回滚 PAC 设置失败: {re}");
        }
        return Err(e);
    }
    let notified = imp::notify_settings_changed();
    zen_core::zlog_info!("sysproxy: set AutoConfigURL={url} notified={notified}");
    if let Err(e) = record_applied() {
        zen_core::zlog_warn!(
            "sysproxy: 记录本实例写入指纹失败（退出还原退化为‘当前值是否 Zen 形状’判定）: {e}"
        );
    }
    Ok(())
}

/// 清除系统 PAC 配置（只删 `AutoConfigURL`）。
pub fn clear_pac_url() -> Result<()> {
    imp::delete_value(imp::VALUE_AUTOCONFIG_URL)?;
    let notified = imp::notify_settings_changed();
    zen_core::zlog_info!("sysproxy: cleared AutoConfigURL notified={notified}");
    Ok(())
}

/// 读取当前 `AutoConfigURL`（PAC 地址）。
pub fn read_pac_url() -> Result<Option<String>> {
    imp::get_value_string(imp::VALUE_AUTOCONFIG_URL)
}

/// 解析「Zen 自己写过的 PAC 地址」形状，返回端口；不是这个形状返回 `None`。
///
/// Zen 的 PAC 地址由 [`crate::pac::pac_url`] 生成（`crates/zen-net/src/pac.rs:519`），
/// 固定为 `http://127.0.0.1:<port>/proxy.pac`；这里同时接受 `localhost` 变体（历史版本/
/// 用户手改过 host 的现场）。判据只认**精确形状**，宁缺不错：
/// 带 query/fragment、非 `/proxy.pac` 路径、无显式端口、非回环主机一律不认领。
pub fn parse_zen_pac_url(url: &str) -> Option<u16> {
    let parsed = url::Url::parse(url.trim()).ok()?;
    if parsed.scheme() != "http" {
        return None;
    }
    // 只认 /proxy.pac 本身：路径上带任何前后缀都可能是用户自己的 PAC。
    if parsed.path() != "/proxy.pac" {
        return None;
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    if !host.eq_ignore_ascii_case("127.0.0.1") && !host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    let port = parsed.port()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

/// 判定 `127.0.0.1:<port>` 是否「明确无人监听」。
///
/// 用 `bind` 而不是 `connect` 判定：2026-12-10 本机实测（`tmp_dbg_residue` 探针）Rust
/// `connect_timeout` 连一个**确定关闭**的 127.0.0.1 端口返回 `TimedOut`（304ms）而不是
/// `ConnectionRefused`（同一端口 .NET 却立即拿到 10061），若按「只有 Refused 才算无人监听」，
/// 自愈永远不会触发（验收 C2 实测 `restored=nothing`）。
/// `bind(127.0.0.1, port)` 是纯本地内核判定：端口被任何进程 LISTEN 时返回 `AddrInUse`；
/// bind 成功即证明该回环端口无人监听，随后立即 drop，不留监听。
/// 其余 bind 失败（端口保留/权限）一律按「无法证明无人监听」处理——保守不动注册表，
/// 错清用户 PAC 的代价远大于漏清一次。
pub fn loopback_port_is_unlistened(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    match std::net::TcpListener::bind(addr) {
        Ok(listener) => {
            drop(listener);
            true
        }
        Err(_) => false,
    }
}

/// 残迹判定：`AutoConfigURL` 是 Zen 形状且该端口明确无人监听 ⇒ 返回端口，否则 `None`。
///
/// 为什么必须两条同时满足（2026-12-10 用户实测投诉）：单看 URL 形状会把「用户/其它工具
/// 正在本机同端口跑 PAC 服务」误判成 Zen 残留并清掉；单看端口会误清用户自己的 PAC。
pub fn detect_zen_residue(pac_url: Option<&str>) -> Option<u16> {
    let port = parse_zen_pac_url(pac_url?)?;
    if loopback_port_is_unlistened(port) {
        Some(port)
    } else {
        None
    }
}

/// 启动/CLI 自愈的**纯判定**（不碰注册表，便于真值表测试）。
///
/// 优先级固定：有快照 ⇒ 先按快照还原（无快照可还原时才继续判残迹）；无快照才看
/// `AutoConfigURL` 是否 Zen 形状 + 端口是否明确无人监听。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResidueDecision {
    /// 数据目录有快照：按用户原设置还原（含上次被强杀/崩溃的现场）。
    RestoreSnapshot,
    /// 无快照 + Zen 形状 PAC + 端口无人监听：清理残迹。
    ClearResidue { url: String, port: u16 },
    /// 无需处理（没有 AutoConfigURL / 不是 Zen 形状 / 端口仍在监听）。
    Nothing,
}

/// 残迹判定真值表（`port_unlistened` 由调用方用 [`loopback_port_is_unlistened`] 探测）。
pub fn decide_residue_action(
    snapshot_exists: bool,
    pac_url: &Option<String>,
    port_unlistened: bool,
) -> ResidueDecision {
    // 快照优先：它记录的是「Zen 接管前用户的原值」，比推断注册表现状可靠。
    if snapshot_exists {
        return ResidueDecision::RestoreSnapshot;
    }
    let Some(url) = pac_url else {
        return ResidueDecision::Nothing;
    };
    let Some(port) = parse_zen_pac_url(url) else {
        return ResidueDecision::Nothing;
    };
    if !port_unlistened {
        return ResidueDecision::Nothing;
    }
    ResidueDecision::ClearResidue {
        url: url.to_string(),
        port,
    }
}

/// 自愈结果（CLI `--restore-system` 打印 `restored=snapshot|cleared|nothing`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// 有快照并按快照还原（快照文件已删除）。
    SnapshotRestored,
    /// 无快照，清理了 Zen 形状的 PAC 残迹（`AutoConfigURL` 已删、`AutoDetect=0`）。
    Cleared { url: String, port: u16 },
    /// 无需处理。
    Nothing,
}

/// 系统代理自愈（启动自愈与 `--restore-system` 共用同一条实现）。
///
/// 顺序（2026-12-10 用户实测投诉后的定稿）：**先**按快照还原（若有），**再**判断残迹。
/// 残迹判据三条同时成立：①`AutoConfigURL` 是 Zen 形状；②对应回环端口明确无人监听；
/// ③本进程数据目录没有快照。满足则删 `AutoConfigURL`、`AutoDetect` 置 0 并通知系统，
/// 同时写一条含被清理 URL 的 WARN 日志；其它情况（用户自己的 PAC / 端口仍在监听）一律不动。
pub fn restore_system_proxy() -> Result<RestoreOutcome> {
    let pac_url = read_pac_url()?;
    let mut snapshot_present = snapshot_exists();
    loop {
        // 有快照时先还原，不探测端口（判定优先级由 decide_residue_action 表达）。
        let port_unlistened = if snapshot_present {
            false
        } else {
            pac_url
                .as_deref()
                .and_then(parse_zen_pac_url)
                .map(loopback_port_is_unlistened)
                .unwrap_or(false)
        };
        match decide_residue_action(snapshot_present, &pac_url, port_unlistened) {
            ResidueDecision::RestoreSnapshot => {
                if restore_snapshot_self_heal()? {
                    zen_core::zlog_warn!(
                        "系统代理自愈：检测到上次未还原的系统代理设置，已按快照还原为用户原设置"
                    );
                    return Ok(RestoreOutcome::SnapshotRestored);
                }
                // 快照在「检查存在」与「读取」之间被别的实例删掉，或当前 PAC 属于仍在监听的
                // 另一实例：按无快照继续判定，不报错。
                snapshot_present = false;
            }
            ResidueDecision::ClearResidue { url, port } => {
                // 【CAS 修复】有全局基准时按「用户原值」整组还原，而不是只删 AutoConfigURL：
                // 否则用户自己的 PAC / 显式代理在崩溃后永久丢失。
                let restored_from_baseline = restore_baseline_if_owned(&url)?;
                if !restored_from_baseline {
                    clear_auto_proxy_residue(&url)?;
                }
                zen_core::zlog_warn!(
                    "系统代理残留自愈：AutoConfigURL={url} 指向本机端口 {port} 且该端口无人监听，\
                     已清理（restored_from_baseline={restored_from_baseline}）"
                );
                return Ok(RestoreOutcome::Cleared { url, port });
            }
            ResidueDecision::Nothing => {
                cleanup_stale_baseline()?;
                return Ok(RestoreOutcome::Nothing);
            }
        }
    }
}

/// 清掉 Zen PAC 残迹：删 `AutoConfigURL` + `AutoDetect=0` + 通知 WinINet 设置已变更。
///
/// 只动这两个值：`ProxyEnable` / `ProxyServer` / `ProxyOverride` 在 PAC 模式下 Zen 本来
/// 就没写过（`set_pac_url` 会清掉显式代理），无快照时也无法可靠还原，故不猜测。
fn clear_auto_proxy_residue(url: &str) -> Result<()> {
    imp::delete_value(imp::VALUE_AUTOCONFIG_URL)?;
    // 顺序：先删 AutoConfigURL → 再通知系统 → 最后写 AutoDetect=0。
    // 2026-12-10 实测（`测试临时\probe_sim.ps1` / `probe_order.ps1`）：若先写 AutoDetect=0
    // 再发 InternetSetOption 设置变更通知，WinINet 会把「0＝默认值」的 AutoDetect 从注册表
    // 清掉（100ms 内消失，验收 A2 因此失败）；通知之后写 0 则可稳定保留。
    let notified = imp::notify_settings_changed();
    imp::set_value_dword(imp::VALUE_AUTO_DETECT, 0)?;
    // 回读确认：若有外部组件在通知后清理该值，立即重写一次。
    if imp::get_value_dword(imp::VALUE_AUTO_DETECT)? != Some(0) {
        imp::set_value_dword(imp::VALUE_AUTO_DETECT, 0)?;
    }
    if !notified {
        zen_core::zlog_warn!(
            "系统代理残留已清理但 InternetSetOption 通知失败（注册表已写入，新启动的进程会读到）"
        );
    }
    zen_core::zlog_info!(
        "系统代理残留清理：AutoConfigURL={url} 已删除，AutoDetect=0，通知系统={notified}"
    );
    Ok(())
}

/// 通知 WinINet 设置已变更（等价 Go `InternetSetOptionW` 两次调用）。
///
/// 未调用时已运行的 Chromium/IE 不会重新读取注册表。返回是否通知成功。
pub fn notify_settings_changed() -> bool {
    imp::notify_settings_changed()
}

/// 开机自启动（契约把该函数列在 sysproxy 一节，实现在 [`crate::autostart`]）。
pub use crate::autostart::set_autostart;

/// 通用 HKCU 注册表读写（sysproxy 与 autostart 共用；只在 Windows 编译）。
#[cfg(windows)]
pub(crate) mod reg {
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        HKEY, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
    };

    use zen_core::error::{ErrorKind, Result, ZenError};

    /// UTF-16 + NUL，供 Win32 W 系列函数使用。
    pub(crate) fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 已打开的注册表键，Drop 时关闭。
    pub(crate) struct RegKey(pub(crate) HKEY);

    impl RegKey {
        pub(crate) fn open_optional(
            root: HKEY,
            sub_key: &str,
            access: REG_SAM_FLAGS,
        ) -> Result<Option<Self>> {
            let sub = wide(sub_key);
            let mut hkey: HKEY = std::ptr::null_mut();
            // SAFETY: sub 为 NUL 结尾宽字符串；hkey 是有效输出参数。
            let rc = unsafe { RegOpenKeyExW(root, sub.as_ptr(), 0, access, &mut hkey) };
            match rc {
                ERROR_SUCCESS => Ok(Some(Self(hkey))),
                // 键不存在 = 首次运行/从未设置，属正常状态，不报错。
                ERROR_FILE_NOT_FOUND => Ok(None),
                other => Err(reg_error(
                    &format!("RegOpenKeyExW(HKCU\\{sub_key})"),
                    other,
                )),
            }
        }
    }

    impl Drop for RegKey {
        fn drop(&mut self) {
            // SAFETY: 句柄由 RegOpenKeyExW 成功返回，仅在这里关闭一次。
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn reg_error(action: &str, code: u32) -> ZenError {
        ZenError::new(ErrorKind::System, format!("{action} failed: code {code}"))
    }

    pub(crate) fn set_string(root: HKEY, sub_key: &str, name: &str, value: &str) -> Result<()> {
        let Some(key) = RegKey::open_optional(root, sub_key, KEY_SET_VALUE)? else {
            return Err(ZenError::new(
                ErrorKind::System,
                format!("registry key HKCU\\{sub_key} does not exist"),
            ));
        };
        let name_w = wide(name);
        let data: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes =
            unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<u8>(), data.len() * 2) };
        // SAFETY: name/data 指针在调用期间有效；REG_SZ 长度含结尾 NUL。
        let rc = unsafe {
            RegSetValueExW(
                key.0,
                name_w.as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(reg_error(&format!("RegSetValueExW({name})"), rc));
        }
        Ok(())
    }

    /// 写字符串值，键不存在时创建（全局基准键 `HKCU\Software\ZenPlus` 首次写入用）。
    pub(crate) fn set_string_creating_key(
        root: HKEY,
        sub_key: &str,
        name: &str,
        value: &str,
    ) -> Result<()> {
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::System::Registry::{RegCreateKeyExW, REG_OPTION_NON_VOLATILE};

        let sub = wide(sub_key);
        let mut hkey: HKEY = std::ptr::null_mut();
        let mut disposition: u32 = 0;
        // SAFETY: sub 为 NUL 结尾宽字符串；hkey/disposition 是有效输出参数；安全属性传 null
        // 表示默认（当前用户）安全描述符。
        let rc = unsafe {
            RegCreateKeyExW(
                root,
                sub.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null::<SECURITY_ATTRIBUTES>(),
                &mut hkey,
                &mut disposition,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(reg_error(
                &format!("RegCreateKeyExW(HKCU\\{sub_key})"),
                rc,
            ));
        }
        let key = RegKey(hkey);
        let name_w = wide(name);
        let data: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes =
            unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<u8>(), data.len() * 2) };
        // SAFETY: name/data 指针在调用期间有效；REG_SZ 长度含结尾 NUL。
        let rc = unsafe {
            RegSetValueExW(
                key.0,
                name_w.as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(reg_error(&format!("RegSetValueExW({name})"), rc));
        }
        Ok(())
    }

    pub(crate) fn set_dword(root: HKEY, sub_key: &str, name: &str, value: u32) -> Result<()> {
        let Some(key) = RegKey::open_optional(root, sub_key, KEY_SET_VALUE)? else {
            return Err(ZenError::new(
                ErrorKind::System,
                format!("registry key HKCU\\{sub_key} does not exist"),
            ));
        };
        let name_w = wide(name);
        let bytes = value.to_le_bytes();
        // SAFETY: bytes 为栈上 4 字节，指针在调用期间有效。
        let rc = unsafe {
            RegSetValueExW(
                key.0,
                name_w.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(reg_error(&format!("RegSetValueExW({name})"), rc));
        }
        Ok(())
    }

    pub(crate) fn get_string(root: HKEY, sub_key: &str, name: &str) -> Result<Option<String>> {
        let Some(key) = RegKey::open_optional(root, sub_key, KEY_QUERY_VALUE)? else {
            return Ok(None);
        };
        let name_w = wide(name);
        let mut ty: REG_VALUE_TYPE = REG_SZ;
        // REG_SZ 上限 32767 字节；从 2 KiB 起按 ERROR_MORE_DATA 返回的长度扩容，避免截断。
        let mut buf = vec![0u8; 2048];
        let mut len: u32;
        loop {
            len = buf.len() as u32;
            // SAFETY: buf 长度与 len 一致；name 为 NUL 结尾宽字符串。
            let rc = unsafe {
                RegQueryValueExW(
                    key.0,
                    name_w.as_ptr(),
                    std::ptr::null(),
                    &mut ty,
                    buf.as_mut_ptr(),
                    &mut len,
                )
            };
            match rc {
                ERROR_SUCCESS => break,
                ERROR_FILE_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA => {
                    buf.resize(len.max(buf.len() as u32 * 2) as usize, 0);
                }
                other => return Err(reg_error(&format!("RegQueryValueExW({name})"), other)),
            }
        }
        buf.truncate(len as usize);
        if ty != REG_SZ {
            return Err(ZenError::new(
                ErrorKind::System,
                format!("registry value {name} has unexpected type {ty}, expected REG_SZ"),
            ));
        }
        let units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        let text = String::from_utf16_lossy(&units);
        Ok(Some(text.trim_end_matches('\0').to_string()))
    }

    pub(crate) fn get_dword(root: HKEY, sub_key: &str, name: &str) -> Result<Option<u32>> {
        let Some(key) = RegKey::open_optional(root, sub_key, KEY_QUERY_VALUE)? else {
            return Ok(None);
        };
        let name_w = wide(name);
        let mut ty: REG_VALUE_TYPE = REG_DWORD;
        let mut data = [0u8; 4];
        let mut len = data.len() as u32;
        // SAFETY: data 缓冲区 4 字节，len 为缓冲区大小。
        let rc = unsafe {
            RegQueryValueExW(
                key.0,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut ty,
                data.as_mut_ptr(),
                &mut len,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(reg_error(&format!("RegQueryValueExW({name})"), rc));
        }
        if ty != REG_DWORD || len != 4 {
            return Err(ZenError::new(
                ErrorKind::System,
                format!("registry value {name} is not a DWORD (type {ty}, len {len})"),
            ));
        }
        Ok(Some(u32::from_le_bytes(data)))
    }

    pub(crate) fn delete_value(root: HKEY, sub_key: &str, name: &str) -> Result<()> {
        let Some(key) = RegKey::open_optional(root, sub_key, KEY_SET_VALUE)? else {
            return Ok(());
        };
        let name_w = wide(name);
        // SAFETY: 键有效，name 为 NUL 结尾宽字符串。
        let rc = unsafe { RegDeleteValueW(key.0, name_w.as_ptr()) };
        if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        Err(reg_error(&format!("RegDeleteValueW({name})"), rc))
    }

    pub(crate) use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER as HKCU;
}

#[cfg(windows)]
mod imp {
    //! Windows 实现：注册表读写（走 `super::reg`）+ WinINet 通知。

    use std::ffi::c_void;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{FARPROC, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    use super::{reg, BASELINE_KEY, INTERNET_SETTINGS_KEY};
    use zen_core::error::Result;

    pub(super) const VALUE_PROXY_ENABLE: &str = "ProxyEnable";
    pub(super) const VALUE_PROXY_SERVER: &str = "ProxyServer";
    pub(super) const VALUE_PROXY_OVERRIDE: &str = "ProxyOverride";
    pub(super) const VALUE_AUTOCONFIG_URL: &str = "AutoConfigURL";
    /// 自动检测设置（`AutoDetect`）。清理 PAC 残留时一并置 0：否则 WinINet 还会去做
    /// WPAD 探测，浏览器启动被拖慢（残留场景下用户投诉的"上网变慢"就包含这一项）。
    pub(super) const VALUE_AUTO_DETECT: &str = "AutoDetect";
    /// 全局用户原值基准的值名（写在 `HKCU\Software\ZenPlus` 下，JSON 串）。
    pub(super) const VALUE_BASELINE: &str = "SysProxyBaseline";

    pub(super) fn set_proxy_enabled(enabled: bool) -> Result<()> {
        reg::set_dword(
            reg::HKCU,
            INTERNET_SETTINGS_KEY,
            VALUE_PROXY_ENABLE,
            u32::from(enabled),
        )
    }

    pub(super) fn set_value_dword(name: &str, value: u32) -> Result<()> {
        reg::set_dword(reg::HKCU, INTERNET_SETTINGS_KEY, name, value)
    }

    pub(super) fn set_value_string(name: &str, value: &str) -> Result<()> {
        reg::set_string(reg::HKCU, INTERNET_SETTINGS_KEY, name, value)
    }

    pub(super) fn get_value_string(name: &str) -> Result<Option<String>> {
        reg::get_string(reg::HKCU, INTERNET_SETTINGS_KEY, name)
    }

    pub(super) fn get_value_dword(name: &str) -> Result<Option<u32>> {
        reg::get_dword(reg::HKCU, INTERNET_SETTINGS_KEY, name)
    }

    pub(super) fn delete_value(name: &str) -> Result<()> {
        reg::delete_value(reg::HKCU, INTERNET_SETTINGS_KEY, name)
    }

    pub(super) fn get_baseline_value() -> Result<Option<String>> {
        reg::get_string(reg::HKCU, BASELINE_KEY, VALUE_BASELINE)
    }

    pub(super) fn set_baseline_value(json: &str) -> Result<()> {
        reg::set_string_creating_key(reg::HKCU, BASELINE_KEY, VALUE_BASELINE, json)
    }

    pub(super) fn delete_baseline_value() -> Result<()> {
        reg::delete_value(reg::HKCU, BASELINE_KEY, VALUE_BASELINE)
    }

    /// `InternetSetOptionW` 的函数指针类型。
    type InternetSetOptionWFn =
        unsafe extern "system" fn(*const c_void, u32, *const c_void, u32) -> i32;

    /// 动态解析 wininet.dll 里的 `InternetSetOptionW`。
    ///
    /// 为什么不用 `windows_sys::Win32::Networking::WinInet::InternetSetOptionW`：
    /// 该模块需要 `Win32_Networking_WinInet` feature，而 zen-net 的 Cargo.toml 只启用了
    /// `Win32_Networking_WinSock`；Cargo.toml 属共享依赖清单（并行开发中不宜改），
    /// 因此走 `LoadLibraryW` + `GetProcAddress`（`Win32_System_LibraryLoader` 已启用）。
    /// wininet.dll 在 Windows 2000+ 恒存在且进程启动后已由系统加载，不 FreeLibrary。
    fn internet_set_option() -> Option<InternetSetOptionWFn> {
        static PROC: OnceLock<Option<InternetSetOptionWFn>> = OnceLock::new();
        *PROC.get_or_init(|| unsafe {
            let lib: HMODULE = LoadLibraryW(reg::wide("wininet.dll").as_ptr());
            if lib.is_null() {
                return None;
            }
            let proc: FARPROC = GetProcAddress(lib, b"InternetSetOptionW\0".as_ptr());
            proc.map(|f| {
                // SAFETY: 符号名与签名由 WinINet 文档固定
                // （INTERNET_OPTION_SETTINGS_CHANGED=39 / REFRESH=37 均无参数）。
                std::mem::transmute::<unsafe extern "system" fn() -> isize, InternetSetOptionWFn>(f)
            })
        })
    }

    /// 通知系统设置已变更。best-effort：失败只告警（注册表写入已生效，新进程会读到）。
    pub(super) fn notify_settings_changed() -> bool {
        const INTERNET_OPTION_REFRESH: u32 = 37;
        const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
        let Some(set_option) = internet_set_option() else {
            zen_core::zlog_warn!(
                "sysproxy: wininet.dll!InternetSetOptionW unavailable; settings written but running apps may not refresh"
            );
            return false;
        };
        // SAFETY: 两个选项都不读取缓冲区（null + 长度 0 是官方用法）。
        let changed = unsafe {
            set_option(
                std::ptr::null(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null(),
                0,
            ) != 0
        };
        let refreshed = unsafe {
            set_option(std::ptr::null(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0) != 0
        };
        changed && refreshed
    }

    #[cfg(test)]
    pub(super) fn internet_set_option_resolved() -> bool {
        internet_set_option().is_some()
    }
}

#[cfg(not(windows))]
mod imp {
    use zen_core::error::{ErrorKind, Result, ZenError};

    pub(super) const VALUE_PROXY_ENABLE: &str = "ProxyEnable";
    pub(super) const VALUE_PROXY_SERVER: &str = "ProxyServer";
    pub(super) const VALUE_PROXY_OVERRIDE: &str = "ProxyOverride";
    pub(super) const VALUE_AUTOCONFIG_URL: &str = "AutoConfigURL";
    /// `AutoDetect`（REG_DWORD）；非 Windows 恒为不存在，清理路径不会走到这里。
    pub(super) const VALUE_AUTO_DETECT: &str = "AutoDetect";
    pub(super) const VALUE_BASELINE: &str = "SysProxyBaseline";

    fn unsupported(what: &str) -> ZenError {
        ZenError::new(
            ErrorKind::Unsupported,
            format!("{what} is only implemented on Windows"),
        )
    }

    pub(super) fn set_proxy_enabled(_enabled: bool) -> Result<()> {
        Err(unsupported("set_system_proxy"))
    }
    pub(super) fn set_value_string(_name: &str, _value: &str) -> Result<()> {
        Err(unsupported("registry write"))
    }
    pub(super) fn set_value_dword(_name: &str, _value: u32) -> Result<()> {
        Err(unsupported("registry write"))
    }
    pub(super) fn get_value_string(_name: &str) -> Result<Option<String>> {
        Ok(None)
    }
    pub(super) fn get_value_dword(_name: &str) -> Result<Option<u32>> {
        Ok(None)
    }
    pub(super) fn delete_value(_name: &str) -> Result<()> {
        Ok(())
    }
    pub(super) fn get_baseline_value() -> Result<Option<String>> {
        Ok(None)
    }
    pub(super) fn set_baseline_value(_json: &str) -> Result<()> {
        Err(unsupported("registry write"))
    }
    pub(super) fn delete_baseline_value() -> Result<()> {
        Ok(())
    }
    pub(super) fn notify_settings_changed() -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_snapshot_serde_round_trip_and_omits_empty() {
        // 全空快照（接管前系统里一个值都没有）序列化后不应出现任何字段，
        // 反序列化回来必须仍然是「四个字段都 None」——否则还原时会把空串写成真实注册表值。
        let empty = ProxySnapshot::default();
        let json = serde_json::to_string(&empty).expect("serialize empty snapshot");
        assert_eq!(json, "{}", "空快照不应写出任何字段: {json}");
        let back: ProxySnapshot = serde_json::from_str(&json).expect("deserialize empty snapshot");
        assert_eq!(back, empty);

        let full = ProxySnapshot {
            proxy_enable: Some(1),
            proxy_server: Some("corp-proxy:8080".to_string()),
            proxy_override: Some("*.local".to_string()),
            autoconfig_url: Some("http://wpad/proxy.pac".to_string()),
            applied: None,
        };
        let json = serde_json::to_string(&full).expect("serialize full snapshot");
        let back: ProxySnapshot = serde_json::from_str(&json).expect("deserialize full snapshot");
        assert_eq!(back, full);

        // 缺字段（老版本/手改过的快照）必须能读，缺的当 None 处理，不能整体报错。
        let partial: ProxySnapshot =
            serde_json::from_str(r#"{"proxy_server":"127.0.0.1:9999"}"#).expect("partial snapshot");
        assert_eq!(partial.proxy_server.as_deref(), Some("127.0.0.1:9999"));
        assert_eq!(partial.proxy_enable, None);
        assert_eq!(partial.proxy_override, None);
        assert_eq!(partial.autoconfig_url, None);
        assert_eq!(partial.applied, None);
    }

    #[test]
    fn applied_proxy_serde_round_trip_and_backward_compatible() {
        let full = ProxySnapshot {
            proxy_enable: Some(0),
            autoconfig_url: Some("http://127.0.0.1:9220/proxy.pac".to_string()),
            applied: Some(AppliedProxy {
                proxy_enable: Some(0),
                proxy_server: None,
                proxy_override: None,
                autoconfig_url: Some("http://127.0.0.1:9220/proxy.pac".to_string()),
            }),
            ..Default::default()
        };
        let json = serde_json::to_string(&full).expect("serialize with applied");
        assert!(json.contains("applied"), "applied 必须落盘: {json}");
        let back: ProxySnapshot = serde_json::from_str(&json).expect("deserialize with applied");
        assert_eq!(back, full);

        // 旧版快照（2026-12-12 之前写入，没有 applied）必须能读，且按"无指纹"保守处理。
        let legacy: ProxySnapshot = serde_json::from_str(
            r#"{"autoconfig_url":"http://127.0.0.1:9999/proxy.pac","proxy_enable":0}"#,
        )
        .expect("deserialize legacy snapshot");
        assert_eq!(legacy.applied, None);
        assert_eq!(
            legacy.autoconfig_url.as_deref(),
            Some("http://127.0.0.1:9999/proxy.pac")
        );
    }

    /// CAS 三条判定的真值表（纯函数，不碰注册表）。
    #[test]
    fn cas_verdict_truth_table() {
        let mine = ProxySnapshot {
            proxy_enable: Some(0),
            autoconfig_url: Some("http://127.0.0.1:9220/proxy.pac".to_string()),
            ..Default::default()
        };
        let applied = AppliedProxy::from_current(&mine);

        // ① 当前值 == 本实例写入值 → 还原。
        assert_eq!(cas_verdict(Some(&applied), &mine), CasVerdict::Restore);

        // ② 当前值是另一实例的 PAC（端口不同）→ 不动，报告对方端口。
        let other = ProxySnapshot {
            proxy_enable: Some(0),
            autoconfig_url: Some("http://127.0.0.1:9321/proxy.pac".to_string()),
            ..Default::default()
        };
        assert_eq!(
            cas_verdict(Some(&applied), &other),
            CasVerdict::SkipOtherInstance { port: 9321 }
        );

        // ③ 用户改回自己的显式代理 → 不动。
        let user = ProxySnapshot {
            proxy_enable: Some(1),
            proxy_server: Some("corp-proxy:8080".to_string()),
            ..Default::default()
        };
        assert_eq!(cas_verdict(Some(&applied), &user), CasVerdict::SkipChanged);

        // 旧版快照无指纹：当前仍是 Zen 形状 → 认领；当前是用户代理 → 不认领。
        assert_eq!(cas_verdict(None, &mine), CasVerdict::Restore);
        assert_eq!(cas_verdict(None, &user), CasVerdict::SkipChanged);
    }

    #[test]
    fn zen_owned_shape_detection() {
        // PAC 形状（本产品 pac_url 无 query）。
        let pac = ProxySnapshot {
            autoconfig_url: Some("http://127.0.0.1:9220/proxy.pac".to_string()),
            ..Default::default()
        };
        assert_eq!(zen_owned_pac_port(&pac), Some(9220));
        assert!(is_zen_owned(&pac));
        // 用户自己的 PAC（带 query）不算 Zen 形状。
        let user_pac = ProxySnapshot {
            autoconfig_url: Some(
                "http://127.0.0.1:4513/proxy.pac?v=8024596457696085105".to_string(),
            ),
            ..Default::default()
        };
        assert_eq!(zen_owned_pac_port(&user_pac), None);
        assert!(!is_zen_owned(&user_pac));
        // 显式代理指向回环 = Zen 形状；指向公司代理 = 不是。
        let zen_explicit = ProxySnapshot {
            proxy_enable: Some(1),
            proxy_server: Some("127.0.0.1:9217".to_string()),
            ..Default::default()
        };
        assert!(zen_owned_explicit(&zen_explicit));
        let corp = ProxySnapshot {
            proxy_enable: Some(1),
            proxy_server: Some("corp-proxy:8080".to_string()),
            ..Default::default()
        };
        assert!(!zen_owned_explicit(&corp));

        // user_values_equal 必须忽略 applied 指纹。
        let mut with_applied = pac.clone();
        with_applied.applied = Some(AppliedProxy::from_current(&pac));
        assert!(user_values_equal(&pac, &with_applied));
    }

    /// 真的读写注册表的往返测试（默认不跑：`cargo test -p zen-net --lib -- --ignored`）。
    ///
    /// 为什么必须真跑一次：快照/还原的价值全在「用户原来的代理设置能否一字不差回来」，
    /// 只有真实注册表能证明。风险由三层兜底：①测试自己先快照并在 Drop 里还原；
    /// ②`scripts/verify_sysproxy.ps1` 在跑之前用 `reg export` 导出整个键；③断言失败也只
    /// 会停在「corp-proxy:8080」这种测试自造的值上，不会指向真实服务。
    #[test]
    #[ignore = "会真实改写 HKCU Internet Settings；跑之前先 reg export 备份，见 scripts/verify_sysproxy.ps1"]
    fn snapshot_restore_round_trip_real_registry() {
        struct RestoreGuard(ProxySnapshot);
        impl Drop for RestoreGuard {
            fn drop(&mut self) {
                if let Err(e) = apply_snapshot(&self.0) {
                    eprintln!("RestoreGuard: 还原原始注册表失败: {e}");
                }
            }
        }

        let original = read_snapshot().expect("读取当前系统代理设置");
        let _guard = RestoreGuard(original);
        // 清掉可能残留的快照，从「用户自己配置了公司代理」这个现场开始。
        if let Ok(path) = snapshot_path() {
            let _ = std::fs::remove_file(&path);
        }
        let _ = delete_baseline();
        imp::set_value_string(imp::VALUE_PROXY_SERVER, "corp-proxy:8080").expect("造用户代理");
        imp::set_value_dword(imp::VALUE_PROXY_ENABLE, 1).expect("造 ProxyEnable");
        imp::delete_value(imp::VALUE_AUTOCONFIG_URL).expect("清 PAC");

        // 接管：应写入我们的地址，同时留下快照。
        set_system_proxy("127.0.0.1", 18765, &["*.local".to_string()]).expect("接管系统代理");
        assert_eq!(
            imp::get_value_string(imp::VALUE_PROXY_SERVER)
                .expect("读回 ProxyServer")
                .as_deref(),
            Some("127.0.0.1:18765")
        );
        assert_eq!(
            imp::get_value_dword(imp::VALUE_PROXY_ENABLE).expect("读回 ProxyEnable"),
            Some(1)
        );
        assert!(snapshot_exists(), "接管后必须留下快照");
        assert!(
            read_baseline().expect("读全局基准").is_some(),
            "首次接管必须同时写入全局用户原值基准"
        );

        // 还原：用户的 corp-proxy 必须一字不差回来，快照要删掉。
        clear_system_proxy().expect("还原系统代理");
        assert_eq!(
            imp::get_value_string(imp::VALUE_PROXY_SERVER)
                .expect("读回还原后的 ProxyServer")
                .as_deref(),
            Some("corp-proxy:8080"),
            "用户的 ProxyServer 必须被还原"
        );
        assert_eq!(
            imp::get_value_dword(imp::VALUE_PROXY_ENABLE).expect("读回还原后的 ProxyEnable"),
            Some(1)
        );
        assert!(!snapshot_exists(), "还原后快照必须被删除");
        assert!(
            read_baseline().expect("读全局基准").is_none(),
            "还原到用户原值后全局基准必须删除（干净状态不残留）"
        );
    }

    #[test]
    fn format_proxy_server_variants() {
        assert_eq!(
            format_proxy_server("127.0.0.1", 8080).unwrap(),
            "127.0.0.1:8080"
        );
        assert_eq!(format_proxy_server("::1", 8080).unwrap(), "[::1]:8080");
        assert_eq!(format_proxy_server("[::1]", 8080).unwrap(), "[::1]:8080");
        assert!(format_proxy_server("", 8080).is_err());
        assert!(format_proxy_server("127.0.0.1", 0).is_err());
    }

    #[test]
    fn join_bypass_trims_and_dedups() {
        let list = vec![
            " localhost ".to_string(),
            "127.0.0.1".to_string(),
            "localhost".to_string(),
            String::new(),
            "*.example.com".to_string(),
        ];
        assert_eq!(join_bypass(&list), "localhost;127.0.0.1;*.example.com");
        assert_eq!(join_bypass(&[]), "");
    }

    #[test]
    fn parse_proxy_server_variants() {
        assert_eq!(
            parse_proxy_server("127.0.0.1:8080"),
            Some(("127.0.0.1".to_string(), 8080))
        );
        assert_eq!(
            parse_proxy_server("http=127.0.0.1:8080;https=127.0.0.1:8443"),
            Some(("127.0.0.1".to_string(), 8080))
        );
        assert_eq!(
            parse_proxy_server("socks=127.0.0.1:1080;https=10.0.0.1:3128"),
            Some(("10.0.0.1".to_string(), 3128))
        );
        assert_eq!(
            parse_proxy_server("[::1]:8080"),
            Some(("::1".to_string(), 8080))
        );
        assert_eq!(parse_proxy_server("127.0.0.1"), None, "无端口无效");
        assert_eq!(parse_proxy_server("socks=127.0.0.1:1080"), None);
        assert_eq!(parse_proxy_server(""), None);
    }

    #[test]
    fn read_system_proxy_is_read_only_and_parsable() {
        // 只读：不改变系统设置；本机可能设置了也可能没设置。
        let current = read_system_proxy().expect("读取系统代理应成功");
        if let Some((host, port)) = current {
            assert!(!host.is_empty());
            assert_ne!(port, 0);
        }
    }

    #[cfg(windows)]
    #[test]
    fn wininet_set_option_resolves() {
        assert!(
            imp::internet_set_option_resolved(),
            "wininet.dll!InternetSetOptionW 应可解析（通知链路可用）"
        );
    }

    /// 通知本身不修改设置，可以安全调用；返回布尔不做强制断言（系统 API 可能拒绝）。
    #[cfg(windows)]
    #[test]
    fn notify_does_not_panic() {
        let _ = notify_settings_changed();
    }
}
