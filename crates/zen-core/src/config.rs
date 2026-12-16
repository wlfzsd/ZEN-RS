//! 配置模型与持久化，对应 Go 侧 `internal/config/config.go`。
//!
//! 关键约束（与 Go 版 `config.json` 逐键兼容，见 `internal/config/default-config.json`）：
//! - `filter.filterLists[]`：`name/type/enabled/trusted/locales/url`
//! - `filter.rules[]`：用户自定义规则（对应 GUI 的"My rules"）
//! - `proxy.port` / `proxy.pacPort` / `proxy.ignoredHosts[]` / `proxy.routing{mode,appPaths}`
//! - `proxy.upstream{enabled,type,host,port,username,password}`
//!   —— Go 侧该结构在 `internal/config/config.go` **缺失**（只有 `upstream_test.go`
//!   在测它），本移植按测试契约重建，详见 `docs/BUGS.md` BUG-01。
//! - `certmanager.caInstalled`、`updatePolicy`、`locale`
//!
//! 每次写操作立即落盘（Go 侧 `update()` 的语义），写盘前先校验，**校验失败不得写文件**
//! （Go 侧 upstream 测试明确断言这一点）。

use crate::error::{ErrorKind, Result, ZenError};
use crate::paths;
use crate::{zlog_debug, zlog_error, zlog_info, zlog_warn};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// 默认配置内容（与 Go 侧 `default-config.json` 保持一致）。
pub const DEFAULT_CONFIG_JSON: &str = include_str!("default-config.json");

/// 后台订阅刷新间隔默认值（小时）：Go `internal/config/config.go:261`
/// （`GetFilterUpdateIntervalHours` 里的 `const defaultHours = 1`）。
///
/// 仅在配置**缺省或非正**时生效；配置给了正值就按配置走，没有任何上下限夹紧
/// （见 [`ConfigStore::filter_update_interval`] 的规则30 注解）。
/// 订阅核对周期缺省值：**2 小时**（用户令 m01156「订阅间隔别 24 小时了，改为 2 小时左右」，
/// 取代 m00001 ③ 的「默认 1 小时」；与 Go `config.go:261` 的 `defaultHours = 1` 有意不同，
/// 以用户本轮明示为准）。
///
/// 注意它**不是**缓存有效期：缓存有效期由 `ListStore` 元数据的 `expires_at`
/// （zen-filter `DEFAULT_TTL_SECS`＝24 小时，或服务端 `! Expires`）决定，不读这个键。
pub const DEFAULT_FILTER_UPDATE_INTERVAL_HOURS: i32 = 2;

// ---------------------------------------------------------------------------
// 枚举
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdatePolicy {
    Automatic,
    Prompt,
    Disabled,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        UpdatePolicy::Prompt
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    Blocklist,
    Allowlist,
}

impl Default for RoutingMode {
    fn default() -> Self {
        RoutingMode::Blocklist
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FilterListType {
    General,
    Ads,
    Privacy,
    Malware,
    Regional,
    DigitalWellbeing,
    Custom,
}

impl Default for FilterListType {
    fn default() -> Self {
        FilterListType::General
    }
}

/// 上游代理类型。`socks5h` 在旧版 URL 迁移时归一化为 `socks5`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProxyType {
    Http,
    Https,
    Socks5,
}

impl UpstreamProxyType {
    pub fn as_str(&self) -> &'static str {
        match self {
            UpstreamProxyType::Http => "http",
            UpstreamProxyType::Https => "https",
            UpstreamProxyType::Socks5 => "socks5",
        }
    }

    /// 大小写不敏感解析；`socks5h` 视作 `socks5`。
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http" => Some(UpstreamProxyType::Http),
            "https" => Some(UpstreamProxyType::Https),
            "socks5" | "socks5h" => Some(UpstreamProxyType::Socks5),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// 结构体
// ---------------------------------------------------------------------------

/// 上游 TLS 信任配置（`upstream.tls.*`）。
///
/// 两项默认都不启用：不配置时行为与原来完全一致（系统根证书 + 正常校验）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpstreamTlsConfig {
    /// `upstream.tls.ca_file`：PEM 路径；追加进系统根（不清空系统根）。空串=未配置。
    #[serde(rename = "ca_file", alias = "caFile")]
    pub ca_file: String,
    /// `upstream.tls.insecure`：关闭证书校验（自签代理调试的逃生门，非默认路径）。
    pub insecure: bool,
}

/// 上游代理设置（Go 侧缺失的类型，按 `upstream_test.go` 契约重建）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpstreamProxyConfig {
    pub enabled: bool,
    #[serde(rename = "type")]
    pub kind: Option<UpstreamProxyType>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// 上游 TLS 信任配置（`upstream.tls.*`）。
    #[serde(default)]
    pub tls: UpstreamTlsConfig,
}

impl UpstreamProxyConfig {
    /// 校验：仅在启用时校验；关闭状态保留原地址以便再次打开。
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.kind.is_none() {
            return Err(ZenError::new(
                ErrorKind::Invalid,
                "upstream proxy type is required (http/https/socks5)",
            ));
        }
        if self.host.trim().is_empty() {
            return Err(ZenError::new(ErrorKind::Invalid, "upstream proxy host is required"));
        }
        if self.port == 0 {
            return Err(ZenError::new(ErrorKind::Invalid, "upstream proxy port must be 1-65535"));
        }
        Ok(())
    }

    /// `upstream.tls.*` 的生效值 + 来源（规则30 ③：启动自报用）。
    ///
    /// 语义：`ca_file` 非空 或 `insecure=true` ＝ 显式配置（`Config`），否则 `Default`。
    /// 无夹紧、无合并：配置怎么写就怎么生效（`insecure=true` 时也原样带回 ca_file，
    /// 由 zen-net 侧日志说明"被忽略"）。
    pub fn tls_effective(&self) -> (Option<std::path::PathBuf>, bool, ConfigValueSource) {
        let trimmed = self.tls.ca_file.trim();
        let ca_file = if trimmed.is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(trimmed))
        };
        let source = if ca_file.is_some() || self.tls.insecure {
            ConfigValueSource::Config
        } else {
            ConfigValueSource::Default
        };
        (ca_file, self.tls.insecure, source)
    }

    /// 渲染成 URL；未启用返回 `None`。
    ///
    /// 格式：`scheme://[userinfo@]host:port`，用户名/密码按 URL 规则百分号编码，
    /// IPv6 字面量加方括号（与 Go 侧 `UpstreamProxyURL` 行为一致）。
    pub fn url(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let kind = self.kind.as_ref()?;
        let host = self.host.trim();
        if host.is_empty() || self.port == 0 {
            return None;
        }
        let authority = if host.contains(':') && !host.starts_with('[') {
            format!("[{}]", host)
        } else {
            host.to_string()
        };
        let userinfo = if self.username.is_empty() && self.password.is_empty() {
            String::new()
        } else {
            format!(
                "{}:{}@",
                percent_encode(&self.username),
                percent_encode(&self.password)
            )
        };
        Some(format!(
            "{}://{}{}:{}",
            kind.as_str(),
            userinfo,
            authority,
            self.port
        ))
    }

    /// 从旧版自由文本 URL 迁移（对应 `SetUpstreamFromLegacyURL`）。
    pub fn from_legacy_url(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ZenError::new(ErrorKind::Invalid, "upstream url is empty"));
        }
        let with_scheme = if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("http://{}", trimmed)
        };
        let parsed = url::Url::parse(&with_scheme)?;
        let kind = match parsed.scheme() {
            "http" => UpstreamProxyType::Http,
            "https" => UpstreamProxyType::Https,
            "socks5" | "socks5h" => UpstreamProxyType::Socks5,
            other => {
                return Err(ZenError::new(
                    ErrorKind::Invalid,
                    format!("unsupported upstream proxy scheme: {other}"),
                ))
            }
        };
        let host = parsed.host_str().unwrap_or("").to_string();
        if host.is_empty() {
            return Err(ZenError::new(ErrorKind::Invalid, "upstream proxy host is required"));
        }
        // Go `SetUpstreamFromLegacyURL`（config.go:551-563）按类型补默认端口：
        // http→80、https→443、socks5→1080。旧 `upstream-proxy.txt` 里写
        // `socks5://host`（不带端口）时不能错落到 80。
        let port = parsed.port().unwrap_or_else(|| match kind {
            UpstreamProxyType::Http => 80,
            UpstreamProxyType::Https => 443,
            UpstreamProxyType::Socks5 => 1080,
        });
        Ok(Self {
            enabled: true,
            kind: Some(kind),
            host,
            port,
            username: percent_decode(parsed.username()),
            password: parsed.password().map(percent_decode).unwrap_or_default(),
            tls: UpstreamTlsConfig::default(),
        })
    }
}

/// 读进程环境变量并去空白；空值视作未设置（Go `strings.TrimSpace(v) != ""`，
/// `upstreamchain.go:120`）。
fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn percent_encode(s: &str) -> String {
    const KEEP: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if KEEP.contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

/// 兼容 Go 的 `null` 序列字段：Go 把 nil slice 编码成 `null`（实测真实 Go 配置有
/// `filterLists[].locales=null`、`filter.myRules=null`），Rust 的 `Vec` 默认拒绝 null。
/// 这里把 `null` 当空表，语义与 Go 的 `len(nil)==0` 一致；缺失字段仍走 struct 级 `default`。
fn null_as_default<'de, D, T>(de: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::Deserialize<'de>,
{
    Option::<T>::deserialize(de).map(Option::unwrap_or_default)
}

/// `filterUpdateIntervalHours` 的 `skip_serializing_if`：0 不落盘（对齐 Go 的 `omitempty`；
/// 读侧仍是"缺省 = 默认"，见 [`DEFAULT_FILTER_UPDATE_INTERVAL_HOURS`]）。
fn is_zero_hours(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FilterList {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: FilterListType,
    pub url: String,
    pub enabled: bool,
    pub trusted: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    pub locales: Vec<String>,
}

impl Default for FilterList {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: FilterListType::General,
            url: String::new(),
            enabled: false,
            trusted: false,
            locales: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RoutingConfig {
    pub mode: RoutingMode,
    #[serde(default, deserialize_with = "null_as_default")]
    pub app_paths: Vec<String>,
    /// 按应用分流规则（进程名/路径 → `proxy`/`direct`/`block`）。
    ///
    /// 空表＝不启用：代理侧不查对端进程，行为与加此字段前完全一致。
    /// 默认值来源＝`Default::default()`（配置里缺 `routing.apps` 时）；配置给了就原样使用
    /// （无夹紧，见 `zen_net::approute` 的启动自报）。条目的 `mode` 非法时启动告警并忽略该条。
    #[serde(default, deserialize_with = "null_as_default")]
    pub apps: Vec<crate::config_apps::AppRuleConfig>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            mode: RoutingMode::Blocklist,
            app_paths: Vec::new(),
            apps: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FilterConfig {
    #[serde(default, deserialize_with = "null_as_default")]
    pub filter_lists: Vec<FilterList>,
    /// 已废弃，仅为兼容历史配置保留；新逻辑使用 `rules`。
    #[serde(default, deserialize_with = "null_as_default")]
    pub my_rules: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub rules: Vec<String>,
    /// 已废弃：资源由代理自身提供。保留以便旧配置能原样回写。
    pub asset_port: i32,
    /// `filter.filterUpdateIntervalHours`（Go `internal/config/config.go:131-134`）：
    /// **订阅核对周期**（小时）。0/缺省/负值回落到
    /// [`DEFAULT_FILTER_UPDATE_INTERVAL_HOURS`]（2 小时，用户令 m01156，
    /// `docs/SUB_SYNC.md`）；显式正值原样生效（规则30：不夹紧）。
    /// 缓存有效期不读这个键（见该常量的注释）。落盘时 0 不写（对齐 Go 的 `omitempty`）。
    /// 老配置缺键照常加载。
    #[serde(
        rename = "filterUpdateIntervalHours",
        default,
        skip_serializing_if = "is_zero_hours"
    )]
    pub update_interval_hours: i32,
    /// `filter.regexFallback`（本移植新增键，Go 无对应字段；默认开）。
    ///
    /// 2026-12-09 A 项：`regex` 编译失败的正则规则（前瞻/后顾/反向引用，真实配置里
    /// 20 条）是否用 fancy-regex 兜底匹配。**关掉＝恢复"编译失败即整条丢弃"的旧行为**
    /// （日志仍会出现 `parse rule … compile regexp rule:` 告警）。主匹配路径不换引擎，
    /// 只有这一小批规则走兜底；量化见 `docs/REGEX_AND_UPDATES.md` §1。
    #[serde(rename = "regexFallback", default = "default_regex_fallback")]
    pub regex_fallback: bool,
}

/// `filter.regexFallback` 缺省值（规则30：只在配置**缺席**时生效，不是夹紧）。
fn default_regex_fallback() -> bool {
    true
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            filter_lists: Vec::new(),
            my_rules: Vec::new(),
            rules: Vec::new(),
            asset_port: 0,
            update_interval_hours: 0,
            regex_fallback: default_regex_fallback(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CertManagerConfig {
    pub ca_installed: bool,
}

/// 更新检查配置（本移植新增，Go 没有对应结构；键名 camelCase 与项目一致）。
///
/// `manifestUrl` 为空 = **不检查更新、不联网**（默认；lead 2026-12-09 裁决）；
/// 非空 = 该 URL 即更新清单地址。判定基准固定为 `zen_core::constants::VERSION`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateConfig {
    /// 更新清单 URL；空 = 不检查（默认，不联网）。
    #[serde(alias = "manifest_url")]
    pub manifest_url: String,
}

impl UpdateConfig {
    /// 空/纯空白 → 视为未配置（默认状态，不检查更新）。
    pub fn is_unset(&self) -> bool {
        self.manifest_url.trim().is_empty()
    }
}

/// 界面主题偏好（`ui.theme`，本移植新增）。
///
/// 落盘存字符串（`auto`/`light`/`dark`）：将来加新主题或用户手写错值时，
/// 未知值回落 `Auto` 而不是让整份配置加载失败（与 `null_as_default` 同一防御思路）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UiTheme {
    /// 跟随系统（默认）。
    #[default]
    Auto,
    /// 浅色（白底）。
    Light,
    /// 深色（黑底）。
    Dark,
}

impl UiTheme {
    /// 写入配置文件的字符串（小写，稳定契约）。
    pub const fn as_config_str(self) -> &'static str {
        match self {
            UiTheme::Auto => "auto",
            UiTheme::Light => "light",
            UiTheme::Dark => "dark",
        }
    }

    /// 解析配置值；大小写/空白不敏感，未知值回落 `Auto`（不阻断配置加载）。
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "light" => UiTheme::Light,
            "dark" => UiTheme::Dark,
            // 防御: 未知/空值不能阻断整份配置（Go 版配置里没有这段）。
            // 依据: config.rs 的 UiTheme 解析（本处）；移除: 配置 schema 需要严格校验时。
            _ => UiTheme::Auto,
        }
    }
}

/// 界面外观配置（`ui` 段；Go 版没有，本移植新增）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UiConfig {
    /// `auto` / `light` / `dark`（未知值按 `auto` 处理）。
    pub theme: String,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: UiTheme::Auto.as_config_str().to_string(),
        }
    }
}

impl UiConfig {
    /// 配置值 → 主题枚举。
    pub fn theme_mode(&self) -> UiTheme {
        UiTheme::parse(&self.theme)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxyConfig {
    pub port: i32,
    #[serde(default, deserialize_with = "null_as_default")]
    pub ignored_hosts: Vec<String>,
    pub pac_port: i32,
    pub routing: RoutingConfig,
    pub upstream: UpstreamProxyConfig,
    /// `proxy.egressStrictNoDowngrade`（默认 `false`，lead 2026-12-11 裁决）：
    /// 入站 h2、源站协商出的却是 h1/None 时，是否**拒绝**降级到 h1。
    ///
    /// 默认 false＝协议按源站能力协商（`None`/`http/1.1` → h1），每次记
    /// `event=alpn_no_h2 ... strict=false`；置 true 才回 502 并记 `fallback=denied`。
    #[serde(default)]
    pub egress_strict_no_downgrade: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            port: 0,
            ignored_hosts: Vec::new(),
            pac_port: 0,
            routing: RoutingConfig::default(),
            upstream: UpstreamProxyConfig::default(),
            egress_strict_no_downgrade: false,
        }
    }
}

/// 完整配置。字段名与 Go 的 JSON 键一一对应。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
    pub filter: FilterConfig,
    pub certmanager: CertManagerConfig,
    pub proxy: ProxyConfig,
    pub update_policy: UpdatePolicy,
    /// 更新检查（`update.manifestUrl`；缺省/空 = 不检查，不联网）。
    #[serde(default, skip_serializing_if = "UpdateConfig::is_unset")]
    pub update: UpdateConfig,
    pub locale: String,
    /// 界面外观（`ui` 段；Go 版没有该段，缺失/`null` 都回落默认 Auto）。
    #[serde(default, deserialize_with = "null_as_default")]
    pub ui: UiConfig,
}

/// 配置生效值的来源（启动自报用；规则30 ③ 要求让"默认"在日志里现形）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigValueSource {
    /// 配置文件里显式设置了非默认值（含显式写成与默认相同的值）。
    Config,
    /// 缺省/非法，使用默认值。
    Default,
}

impl ConfigValueSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ConfigValueSource::Config => "config",
            ConfigValueSource::Default => "default",
        }
    }
}

/// `filter.filterUpdateIntervalHours` 的生效值 + 来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterUpdateInterval {
    /// 生效周期（小时），恒 ≥ 1（默认值本身是 1）。
    pub hours: i32,
    pub source: ConfigValueSource,
}

/// 上游代理逃生阀环境变量（Go `internal/proxy/upstreamchain.go:47`）。
///
/// 取值形如 `host:port`、`http://host:port`、`socks5://user:pass@host:port`；
/// 非空即优先于应用设置（`upstreamchain.go:118-126`），用于排障/CI 不改配置临时切上游。
pub const UPSTREAM_PROXY_ENV: &str = "ZEN_UPSTREAM_PROXY";

/// 生效上游地址的来源（启动自报用：`config` / `env` / `default`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamSource {
    /// `ZEN_UPSTREAM_PROXY` 环境变量（优先级最高）。
    Env,
    /// 应用设置 `proxy.upstream`。
    Config,
    /// 两者都未配置。
    Default,
}

impl UpstreamSource {
    pub fn as_str(self) -> &'static str {
        match self {
            UpstreamSource::Env => "env",
            UpstreamSource::Config => "config",
            UpstreamSource::Default => "default",
        }
    }
}

/// 上游地址解析结果（值为原始文本，归一化/校验由上游层 `UpstreamProxy::from_url` 负责）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUpstream {
    pub value: Option<String>,
    pub source: UpstreamSource,
}

/// 旧版 `upstream-proxy.txt` 自动导入的结果（Go `App.importLegacyUpstreamConfig`，
/// `internal/app/app.go:164-199`）。调用方按结果分级落日志。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyUpstreamImport {
    /// 目录里没有 `upstream-proxy.txt`（Go：静默返回）。
    NotFound,
    /// 文件存在但内容 trim（含 BOM）后为空（Go：直接 return，不改名）。
    Empty,
    /// 设置里已有**启用**的上游：按设置优先，不导入、不改名（Go `app.go:187-190`）。
    SettingsWin,
    /// 导入成功：值已写入并落盘，文件已改名为 `<原名>.migrated`；
    /// `renamed=false` 时 `rename_error` 给出原因（Go 改名失败也只记日志，不回滚值）。
    Imported {
        value: String,
        renamed: bool,
        rename_error: Option<String>,
    },
    /// 读取/解析/落盘失败：配置未改，旧文件保留（Go 记日志后 return，下次启动再试）。
    Failed { reason: String },
}

// ---------------------------------------------------------------------------
// Go 原版配置导入（2026-12-13；用户需求：「配置要兼容 go 版 zen，最好直接读它的配置」）
// ---------------------------------------------------------------------------
//
// 口径（lead 裁决）：
// - **只读** Go 的 `%LocalAppData%\Zen\Config\config.json`，绝不写回 Go 目录；
//   本程序仍写自己的 `%AppData%\Zen\config.json`（见 `paths.rs`），两边互不覆盖；
// - 仅「本程序配置不存在（首次启动）」时自动导入，或由用户在设置页显式点按钮导入；
//   不做「每次启动实时读 Go 配置」——那会和用户在本程序里的修改互相覆盖；
// - 缺字段 → Rust 默认值；未知字段 → 忽略并在导入时汇总记**一条**日志；
//   类型不符 → 该字段用默认值 + 记日志，**不 panic、不整份失败**；
// - 列表 URL 原样保留（后续缓存/清理按 URL 走）。

/// Go 原版配置读取结果（**只读** Go 文件；是否落盘由调用方决定）。
#[derive(Debug)]
pub enum GoConfigRead {
    /// 文件不存在（或当前平台没有 Go 配置路径）：不是错误。
    NotFound,
    /// 读取并转换成功。
    Loaded(GoConfigLoaded),
    /// 文件存在但读不了/不是合法 JSON：调用方回退内置默认，不阻断启动。
    Failed(String),
}

/// 从 Go 原版配置转换出的本地配置 + 导入摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoConfigLoaded {
    /// Go 配置文件的路径（只读来源）。
    pub path: PathBuf,
    /// 转换后的配置（Rust 已知字段；Go 的未知字段已忽略）。
    pub config: Config,
    /// Go 侧 `filter.filterLists` 条目数（原样保留，含禁用项）。
    pub filter_lists: usize,
    /// 其中 `enabled=true` 的条目数。
    pub enabled_filter_lists: usize,
    /// `filter.rules` 条数。
    pub rules: usize,
    /// 可容忍问题（未知字段汇总、类型不符等）；调用方负责记日志。
    pub warnings: Vec<String>,
}

/// 显式导入（设置页按钮）结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoConfigImportReport {
    /// Go 配置文件的路径（只读来源）。
    pub path: PathBuf,
    pub filter_lists: usize,
    pub enabled_filter_lists: usize,
    pub rules: usize,
    /// 可容忍问题（已在导入时汇总记日志）。
    pub warnings: Vec<String>,
    /// 覆盖前备份文件路径（备份失败为 `None`，只记日志）。
    pub backup: Option<PathBuf>,
}

/// Go 原版 `config.json` 的容错读取上下文。
#[derive(Default)]
struct GoConvert {
    /// 可容忍问题（类型不符、未知枚举值等；调用方汇总记日志）。
    warnings: Vec<String>,
    /// 未知字段的 JSON 路径（最后汇总成一条，避免刷屏）。
    unknown: Vec<String>,
}

impl GoConvert {
    fn warn(&mut self, message: String) {
        self.warnings.push(message);
    }

    fn collect_unknown(
        &mut self,
        path: &str,
        map: &serde_json::Map<String, serde_json::Value>,
        known: &[&str],
    ) {
        for key in map.keys() {
            if !known.contains(&key.as_str()) {
                self.unknown.push(if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                });
            }
        }
    }

    fn finish(mut self) -> Vec<String> {
        if !self.unknown.is_empty() {
            self.warnings.push(format!(
                "已忽略 {} 个未知字段：{}",
                self.unknown.len(),
                self.unknown.join(", ")
            ));
        }
        self.warnings
    }
}

/// 已知键集合 = Go 侧 `config.go` 的 JSON 键 ∪ 本移植新增键（后者若出现在文件里也照样读）。
const GO_ROOT_KEYS: &[&str] = &[
    "filter",
    "certmanager",
    "proxy",
    "updatePolicy",
    "locale",
    "update",
    "ui",
];
const GO_FILTER_KEYS: &[&str] = &[
    "filterLists",
    "myRules",
    "rules",
    "assetPort",
    "filterUpdateIntervalHours",
    "regexFallback",
];
const GO_CERT_KEYS: &[&str] = &["caInstalled"];
const GO_PROXY_KEYS: &[&str] = &[
    "port",
    "ignoredHosts",
    "pacPort",
    "routing",
    "upstream",
    "egressStrictNoDowngrade",
];
const GO_ROUTING_KEYS: &[&str] = &["mode", "appPaths", "apps"];
const GO_UPSTREAM_KEYS: &[&str] = &[
    "enabled",
    "type",
    "host",
    "port",
    "username",
    "password",
    "tls",
];
const GO_UPSTREAM_TLS_KEYS: &[&str] = &["ca_file", "caFile", "insecure"];
const GO_FILTER_LIST_KEYS: &[&str] = &["name", "type", "url", "enabled", "trusted", "locales"];
const GO_UPDATE_KEYS: &[&str] = &["manifestUrl", "manifest_url"];
const GO_UI_KEYS: &[&str] = &["theme"];

fn json_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

fn go_object<'a>(
    value: &'a serde_json::Value,
    conv: &mut GoConvert,
    path: &str,
) -> Option<&'a serde_json::Map<String, serde_json::Value>> {
    match value {
        serde_json::Value::Object(map) => Some(map),
        serde_json::Value::Null => None,
        other => {
            conv.warn(format!(
                "{path} 期望对象，实际是 {}，按缺失处理",
                json_kind(other)
            ));
            None
        }
    }
}

fn go_string(
    map: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    conv: &mut GoConvert,
    path: &str,
) -> Option<String> {
    match map.get(key) {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(value)) => Some(value.clone()),
        Some(other) => {
            conv.warn(format!(
                "{path} 期望字符串，实际是 {}，按缺失处理",
                json_kind(other)
            ));
            None
        }
    }
}

fn go_bool(
    map: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    conv: &mut GoConvert,
    path: &str,
) -> Option<bool> {
    match map.get(key) {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Bool(value)) => Some(*value),
        Some(other) => {
            conv.warn(format!(
                "{path} 期望布尔值，实际是 {}，按缺失处理",
                json_kind(other)
            ));
            None
        }
    }
}

fn go_i32(
    map: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    conv: &mut GoConvert,
    path: &str,
) -> Option<i32> {
    match map.get(key) {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Number(number)) => match number.as_i64() {
            Some(raw) => match i32::try_from(raw) {
                Ok(value) => Some(value),
                Err(_) => {
                    conv.warn(format!("{path} 数值 {raw} 超出 32 位整数范围，按缺失处理"));
                    None
                }
            },
            None => {
                conv.warn(format!("{path} 期望整数，实际是 {number}，按缺失处理"));
                None
            }
        },
        Some(other) => {
            conv.warn(format!(
                "{path} 期望整数，实际是 {}，按缺失处理",
                json_kind(other)
            ));
            None
        }
    }
}

fn go_string_list(
    map: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    conv: &mut GoConvert,
    path: &str,
) -> Vec<String> {
    match map.get(key) {
        // Go 的 nil slice 会编码成 null（实测真实配置 `locales: null`、`myRules: null`）。
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                match item {
                    serde_json::Value::String(value) => out.push(value.clone()),
                    other => conv.warn(format!(
                        "{path}[{index}] 期望字符串，实际是 {}，已跳过",
                        json_kind(other)
                    )),
                }
            }
            out
        }
        Some(other) => {
            conv.warn(format!(
                "{path} 期望字符串数组，实际是 {}，按空表处理",
                json_kind(other)
            ));
            Vec::new()
        }
    }
}

fn parse_go_filter_list_type(raw: &str) -> Option<FilterListType> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "general" => Some(FilterListType::General),
        "ads" => Some(FilterListType::Ads),
        "privacy" => Some(FilterListType::Privacy),
        "malware" => Some(FilterListType::Malware),
        "regional" => Some(FilterListType::Regional),
        "digitalwellbeing" | "digital_wellbeing" => Some(FilterListType::DigitalWellbeing),
        "custom" => Some(FilterListType::Custom),
        _ => None,
    }
}

fn convert_go_filter_lists(value: &serde_json::Value, conv: &mut GoConvert) -> Vec<FilterList> {
    let serde_json::Value::Array(items) = value else {
        if !value.is_null() {
            conv.warn(format!(
                "filter.filterLists 期望数组，实际是 {}，按空表处理",
                json_kind(value)
            ));
        }
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let path = format!("filter.filterLists[{index}]");
        let Some(map) = go_object(item, conv, &path) else {
            continue;
        };
        conv.collect_unknown(&path, map, GO_FILTER_LIST_KEYS);
        let mut list = FilterList::default();
        if let Some(value) = go_string(map, "name", conv, &format!("{path}.name")) {
            list.name = value;
        }
        if let Some(raw) = go_string(map, "type", conv, &format!("{path}.type")) {
            list.kind = match parse_go_filter_list_type(&raw) {
                Some(kind) => kind,
                None => {
                    conv.warn(format!("{path}.type 未知值 {raw:?}，按 general 处理"));
                    FilterListType::General
                }
            };
        }
        // URL 原样保留（不 trim、不改写；后续缓存/清理按 URL 走）。
        if let Some(value) = go_string(map, "url", conv, &format!("{path}.url")) {
            list.url = value;
        }
        if let Some(value) = go_bool(map, "enabled", conv, &format!("{path}.enabled")) {
            list.enabled = value;
        }
        if let Some(value) = go_bool(map, "trusted", conv, &format!("{path}.trusted")) {
            list.trusted = value;
        }
        list.locales = go_string_list(map, "locales", conv, &format!("{path}.locales"));
        out.push(list);
    }
    out
}

/// 把 Go 原版配置的 JSON 值转换成 Rust 配置（纯函数，不读盘、不写盘）。
///
/// 返回 `(配置, 告警列表)`；告警不阻断导入，调用方汇总记日志。
fn convert_go_config(value: &serde_json::Value) -> (Config, Vec<String>) {
    let mut conv = GoConvert::default();
    let mut config = Config::default();
    let Some(root) = value.as_object() else {
        conv.warn(format!(
            "Go 配置根节点期望对象，实际是 {}，按空配置导入",
            json_kind(value)
        ));
        return (config, conv.finish());
    };
    conv.collect_unknown("", root, GO_ROOT_KEYS);

    if let Some(filter) = root
        .get("filter")
        .and_then(|value| go_object(value, &mut conv, "filter"))
    {
        conv.collect_unknown("filter", filter, GO_FILTER_KEYS);
        if let Some(value) = filter.get("filterLists") {
            config.filter.filter_lists = convert_go_filter_lists(value, &mut conv);
        }
        config.filter.my_rules = go_string_list(filter, "myRules", &mut conv, "filter.myRules");
        config.filter.rules = go_string_list(filter, "rules", &mut conv, "filter.rules");
        if let Some(value) = go_i32(filter, "assetPort", &mut conv, "filter.assetPort") {
            config.filter.asset_port = value;
        }
        if let Some(value) = go_i32(
            filter,
            "filterUpdateIntervalHours",
            &mut conv,
            "filter.filterUpdateIntervalHours",
        ) {
            config.filter.update_interval_hours = value;
        }
        if let Some(value) = go_bool(filter, "regexFallback", &mut conv, "filter.regexFallback") {
            config.filter.regex_fallback = value;
        }
    }

    if let Some(certmanager) = root
        .get("certmanager")
        .and_then(|value| go_object(value, &mut conv, "certmanager"))
    {
        conv.collect_unknown("certmanager", certmanager, GO_CERT_KEYS);
        if let Some(value) = go_bool(
            certmanager,
            "caInstalled",
            &mut conv,
            "certmanager.caInstalled",
        ) {
            config.certmanager.ca_installed = value;
        }
    }

    if let Some(proxy) = root
        .get("proxy")
        .and_then(|value| go_object(value, &mut conv, "proxy"))
    {
        conv.collect_unknown("proxy", proxy, GO_PROXY_KEYS);
        if let Some(value) = go_i32(proxy, "port", &mut conv, "proxy.port") {
            config.proxy.port = value;
        }
        if let Some(value) = go_i32(proxy, "pacPort", &mut conv, "proxy.pacPort") {
            config.proxy.pac_port = value;
        }
        config.proxy.ignored_hosts =
            go_string_list(proxy, "ignoredHosts", &mut conv, "proxy.ignoredHosts");
        if let Some(routing) = proxy
            .get("routing")
            .and_then(|value| go_object(value, &mut conv, "proxy.routing"))
        {
            conv.collect_unknown("proxy.routing", routing, GO_ROUTING_KEYS);
            if let Some(raw) = go_string(routing, "mode", &mut conv, "proxy.routing.mode") {
                config.proxy.routing.mode = match raw.as_str() {
                    "blocklist" => RoutingMode::Blocklist,
                    "allowlist" => RoutingMode::Allowlist,
                    other => {
                        conv.warn(format!(
                            "proxy.routing.mode 未知值 {other:?}，按 blocklist 处理"
                        ));
                        RoutingMode::Blocklist
                    }
                };
            }
            config.proxy.routing.app_paths =
                go_string_list(routing, "appPaths", &mut conv, "proxy.routing.appPaths");
            if let Some(apps) = routing.get("apps") {
                // 本移植新增键（Go 没有）：整段按 serde 解析，坏数据回落空表。
                match serde_json::from_value::<Vec<crate::config_apps::AppRuleConfig>>(apps.clone())
                {
                    Ok(apps) => config.proxy.routing.apps = apps,
                    Err(e) => conv.warn(format!("proxy.routing.apps 解析失败，按空表处理：{e}")),
                }
            }
        }
        if let Some(upstream) = proxy
            .get("upstream")
            .and_then(|value| go_object(value, &mut conv, "proxy.upstream"))
        {
            conv.collect_unknown("proxy.upstream", upstream, GO_UPSTREAM_KEYS);
            if let Some(value) =
                go_bool(upstream, "enabled", &mut conv, "proxy.upstream.enabled")
            {
                config.proxy.upstream.enabled = value;
            }
            if let Some(raw) = go_string(upstream, "type", &mut conv, "proxy.upstream.type") {
                config.proxy.upstream.kind = match UpstreamProxyType::parse(&raw) {
                    Some(kind) => Some(kind),
                    None => {
                        conv.warn(format!("proxy.upstream.type 未知值 {raw:?}，按未配置处理"));
                        None
                    }
                };
            }
            if let Some(value) = go_string(upstream, "host", &mut conv, "proxy.upstream.host") {
                config.proxy.upstream.host = value;
            }
            if let Some(value) = go_i32(upstream, "port", &mut conv, "proxy.upstream.port") {
                match u16::try_from(value) {
                    Ok(port) => config.proxy.upstream.port = port,
                    Err(_) => {
                        conv.warn(format!("proxy.upstream.port {value} 超出 0..=65535，按 0 处理"))
                    }
                }
            }
            if let Some(value) =
                go_string(upstream, "username", &mut conv, "proxy.upstream.username")
            {
                config.proxy.upstream.username = value;
            }
            if let Some(value) =
                go_string(upstream, "password", &mut conv, "proxy.upstream.password")
            {
                config.proxy.upstream.password = value;
            }
            if let Some(tls) = upstream
                .get("tls")
                .and_then(|value| go_object(value, &mut conv, "proxy.upstream.tls"))
            {
                conv.collect_unknown("proxy.upstream.tls", tls, GO_UPSTREAM_TLS_KEYS);
                // `ca_file` 是 Rust 键名，`caFile` 是 camelCase 别名（见 UpstreamTlsConfig）。
                if let Some(value) =
                    go_string(tls, "ca_file", &mut conv, "proxy.upstream.tls.ca_file")
                {
                    config.proxy.upstream.tls.ca_file = value;
                } else if let Some(value) =
                    go_string(tls, "caFile", &mut conv, "proxy.upstream.tls.caFile")
                {
                    config.proxy.upstream.tls.ca_file = value;
                }
                if let Some(value) =
                    go_bool(tls, "insecure", &mut conv, "proxy.upstream.tls.insecure")
                {
                    config.proxy.upstream.tls.insecure = value;
                }
            }
        }
        if let Some(value) =
            go_bool(proxy, "egressStrictNoDowngrade", &mut conv, "proxy.egressStrictNoDowngrade")
        {
            config.proxy.egress_strict_no_downgrade = value;
        }
    }

    if let Some(raw) = go_string(root, "updatePolicy", &mut conv, "updatePolicy") {
        config.update_policy = match raw.as_str() {
            "automatic" => UpdatePolicy::Automatic,
            "prompt" => UpdatePolicy::Prompt,
            "disabled" => UpdatePolicy::Disabled,
            other => {
                conv.warn(format!("updatePolicy 未知值 {other:?}，按 prompt 处理"));
                UpdatePolicy::Prompt
            }
        };
    }

    if let Some(value) = go_string(root, "locale", &mut conv, "locale") {
        config.locale = value;
    }

    // 本移植新增段（Go 没有）：文件里恰好带着就保留，否则用默认。
    if let Some(update) = root
        .get("update")
        .and_then(|value| go_object(value, &mut conv, "update"))
    {
        conv.collect_unknown("update", update, GO_UPDATE_KEYS);
        if let Some(value) = go_string(update, "manifestUrl", &mut conv, "update.manifestUrl") {
            config.update.manifest_url = value;
        } else if let Some(value) =
            go_string(update, "manifest_url", &mut conv, "update.manifest_url")
        {
            config.update.manifest_url = value;
        }
    }
    if let Some(ui) = root
        .get("ui")
        .and_then(|value| go_object(value, &mut conv, "ui"))
    {
        conv.collect_unknown("ui", ui, GO_UI_KEYS);
        if let Some(value) = go_string(ui, "theme", &mut conv, "ui.theme") {
            config.ui.theme = value;
        }
    }

    (config, conv.finish())
}

/// 读取并转换 Go 原版 `config.json`（**只读**，不创建/不修改任何文件）。
///
/// 容错口径（用户需求：缺字段/未知字段/类型不符都要能活）：
/// - 缺字段 → Rust 默认值；
/// - 未知字段 → 忽略，汇总成一条告警；
/// - 类型不符 → 该字段用默认值 + 一条告警，**不 panic、不整份失败**；
/// - JSON 整体非法 → [`GoConfigRead::Failed`]，调用方回退内置默认。
pub fn read_go_config(path: &Path) -> GoConfigRead {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return GoConfigRead::NotFound,
        Err(e) => return GoConfigRead::Failed(format!("读取 {} 失败: {e}", path.display())),
    };
    // Go 写出的 JSON 无 BOM；这里容忍手改文件带 UTF-8 BOM。
    let text = String::from_utf8_lossy(&bytes);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let value: serde_json::Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(e) => return GoConfigRead::Failed(format!("解析 {} 失败: {e}", path.display())),
    };
    let (config, warnings) = convert_go_config(&value);
    let filter_lists = config.filter.filter_lists.len();
    let enabled_filter_lists = config
        .filter
        .filter_lists
        .iter()
        .filter(|list| list.enabled)
        .count();
    let rules = config.filter.rules.len();
    GoConfigRead::Loaded(GoConfigLoaded {
        path: path.to_path_buf(),
        config,
        filter_lists,
        enabled_filter_lists,
        rules,
        warnings,
    })
}

/// 把导入告警汇总成**一条**日志（未知字段/类型不符都不许静默吞掉）。
fn log_go_config_warnings(path: &Path, warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    zlog_warn!(
        "读取 Go 配置 {}：{} 条可容忍问题（已按默认值/忽略处理）：{}",
        path.display(),
        warnings.len(),
        warnings.join("；")
    );
}

/// 导入 Go 配置后，把本程序的迁移标记写为当前兼容版本。
///
/// 为什么要写：迁移标记表示「这份配置已经升到哪个版本」。导入的 Go 配置来自 Go 版，
/// 若本程序目录里没有标记，`run_startup_migrations` 会从 `v0.0.0` 全量重放迁移；
/// 历史上迁移曾改写字段（见 `docs/CONFIG_MIGRATION_FIX.md`），所以导入后必须置标记。
///
/// **为什么不直接复制 Go 的 `last_migration`**：Go 版本号（实测 `v3.2.3`）与本移植的
/// `CONFIG_COMPAT_VERSION`（`v0.27.0`，官方 legacy 表末版）不是同一序列，复制过来会让「3.2.3 > 0.27.0」，
/// 本程序后续迁移被永久跳过。导入的 Go 配置已经比本移植的迁移链新，正确语义是
/// 「已处于当前兼容版本」——只写当前版本；目标标记更新时不降级。
fn write_local_migration_marker(local_dir: &Path) {
    let target = local_dir.join("last_migration");
    let compat = crate::migrations::CONFIG_COMPAT_VERSION;
    let current = std::fs::read_to_string(&target)
        .ok()
        .map(|text| text.trim().to_string());
    let should_write = match &current {
        None => true,
        Some(current) => crate::version::parse_version_tolerant(compat)
            .zip(crate::version::parse_version_tolerant(current))
            .is_some_and(|(compat, existing)| compat > existing),
    };
    if !should_write {
        return;
    }
    match std::fs::write(&target, compat.as_bytes()) {
        Ok(()) => zlog_info!("导入 Go 配置后写入本程序迁移标记：{}（{}）", target.display(), compat),
        Err(e) => zlog_warn!(
            "写入迁移标记 {} 失败（下次启动可能重放迁移）: {e}",
            target.display()
        ),
    }
}

// ---------------------------------------------------------------------------
// 存储
// ---------------------------------------------------------------------------

/// 迁移前备份文件的固定前缀（同目录 `config.json.bak-<版本>-<unix秒>`）。
///
/// 为什么用固定前缀：备份轮转靠"同前缀清扫 + 只留最新一份"，前缀必须只属于本函数，
/// 才可能既不误删用户文件、又不越积越多（2026-12-12 迁移丢数据缺陷的附加防线）。
const CONFIG_BACKUP_PREFIX: &str = "config.json.bak-";

/// 显式导入 Go 配置前的备份标签（`config.json.bak-goimport-<unix秒>`）。
const GO_IMPORT_BACKUP_TAG: &str = "goimport";

/// 线程安全的配置持有者。所有写操作都会立即持久化。
pub struct ConfigStore {
    path: PathBuf,
    inner: RwLock<Config>,
    first_launch: bool,
    /// 最近一次读/写盘时文件的原始 JSON（含本版本不认识的键）。
    ///
    /// 为什么要留它（2026-12-09 深检 P3）：`Config` 是强类型结构，直接
    /// `to_vec(cfg)` 会把未来版本/Go 新增的未知字段静默丢掉——迁移一旦落盘，
    /// 用户回退旧版或新字段就被永久清空。保存时用 [`preserve_unknown`] 把未知键
    /// 合并回输出；数组（filterLists）按 `url` 配对。
    source: RwLock<serde_json::Value>,
    /// 只在本次进程内生效的 `proxy.port` 覆盖（`--port` 命令行参数）。
    ///
    /// 为什么不写进 `inner`（2026-12-09 P0）：`inner` 的每次变更都会经
    /// [`Self::update`] → [`Self::save_locked`] 整份落盘；命令行参数一旦进
    /// `inner` 就会静默持久化用户配置（改 `proxy.port`、连带重序列化其它段）。
    /// 这里只影响 [`Self::snapshot`] / [`Self::port`] 的读数，落盘始终写磁盘原值；
    /// 要真正持久化端口请走 UI 设置（[`Self::set_port`]）。
    runtime_port: RwLock<Option<i32>>,
}

impl ConfigStore {
    /// 从默认目录加载；本地配置不存在时先尝试**只读**导入 Go 原版配置，
    /// 再退回内置默认并标记 `first_launch`。
    pub fn load() -> Result<Self> {
        let dir = paths::config_dir()?;
        // 自动导入只在默认目录组合下发生：显式隔离配置目录（测试/多实例）时，
        // 不把本机的 Go 配置拖进隔离目录；要测隔离目录的导入请显式设 ZEN_PLUS_GO_CONFIG_DIR。
        let go_config = if paths::config_dir_overridden() && !paths::go_config_dir_overridden() {
            None
        } else {
            paths::go_config_file_path()
        };
        Self::load_with_go_import(&dir, go_config.as_deref())
    }

    /// 从指定目录加载（测试用；不自动导入 Go 配置）。
    pub fn load_from(dir: &Path) -> Result<Self> {
        Self::load_with_go_import(dir, None)
    }

    /// 加载配置；本地 `config.json` 不存在且传了 Go 配置路径时，先**只读**导入 Go 配置。
    ///
    /// 导入写的是本程序自己的 `config.json`（`dir` 下），Go 文件只读；
    /// 导入后写入本程序迁移标记（见 [`write_local_migration_marker`]）。
    /// 导入失败/Go 文件不可读时退回内置默认（`first_launch=true`），不阻断启动。
    pub(crate) fn load_with_go_import(dir: &Path, go_config: Option<&Path>) -> Result<Self> {
        if !dir.exists() {
            std::fs::create_dir_all(dir)?;
        }
        let path = dir.join("config.json");
        let mut first_launch = false;
        let data = if path.exists() {
            std::fs::read_to_string(&path)?
        } else {
            match go_config.map(read_go_config) {
                Some(GoConfigRead::Loaded(imported)) => {
                    let data = serde_json::to_string(&imported.config).map_err(|e| {
                        ZenError::with_source(ErrorKind::Config, "marshal imported go config", e)
                    })?;
                    std::fs::write(&path, data.as_bytes())?;
                    if let Some(local_dir) = path.parent() {
                        write_local_migration_marker(local_dir);
                    }
                    zlog_info!(
                        "首次启动：已从 Go 原版配置导入（{}；只读 Go 文件，未写回）：过滤列表 {} 条（启用 {}）、规则 {} 条",
                        imported.path.display(),
                        imported.filter_lists,
                        imported.enabled_filter_lists,
                        imported.rules
                    );
                    log_go_config_warnings(&imported.path, &imported.warnings);
                    data
                }
                Some(GoConfigRead::Failed(reason)) => {
                    zlog_warn!("读取 Go 原版配置失败，改用内置默认配置：{reason}");
                    first_launch = true;
                    let data = DEFAULT_CONFIG_JSON.to_string();
                    std::fs::write(&path, data.as_bytes())?;
                    data
                }
                Some(GoConfigRead::NotFound) | None => {
                    first_launch = true;
                    let data = DEFAULT_CONFIG_JSON.to_string();
                    std::fs::write(&path, data.as_bytes())?;
                    data
                }
            }
        };
        // 先解析成 Value 留底（未知字段要原样保留），再反序列化成强类型 Config。
        let source: serde_json::Value = serde_json::from_str(&data)
            .map_err(|e| ZenError::with_source(ErrorKind::Config, format!("parse {}", path.display()), e))?;
        let config: Config = serde_json::from_value(source.clone())
            .map_err(|e| ZenError::with_source(ErrorKind::Config, format!("decode {}", path.display()), e))?;
        // 注意：myRules→rules 只在版本迁移 v0.16.0 执行（Go 同款），加载时不再静默合并，
        // 否则 v0.16.0 迁移会把已被清空的 myRules 覆盖回 rules（P1，2026-12-09 深检）。
        Ok(Self {
            path,
            inner: RwLock::new(config),
            first_launch,
            source: RwLock::new(source),
            runtime_port: RwLock::new(None),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn first_launch(&self) -> bool {
        self.first_launch
    }

    /// 启动时执行版本迁移（对应 Go `Config.RunMigrations`，`migrations.go:404-453`）。
    ///
    /// 标记文件与 Go 共用 `<ConfigDir>/last_migration`：
    /// - 首启（配置文件由本进程创建）：不迁移，写当前兼容版本；
    /// - 标记存在：只跑版本更高的迁移（找不到文件视为 `v0.0.0`，同 Go 的 pre-v0.3.0 路径）；
    /// - 标记内容无法解析：整轮跳过（不猜版本），不改配置。
    ///
    /// 迁移函数本身是纯内存变换；这里有成功迁移时落盘一次（Go 每条迁移内部 `update()`
    /// 立即落盘，最终可见结果相同）。标记写回规则（修 P2，2026-12-09 深检）：
    /// - 首启：写当前兼容版本；
    /// - 否则只有「标记可解析且严格小于当前版本」才写（防止把未来版本标记降级）；
    /// - 标记解析失败（`run.parsed=false`）：不写（Go `migrations.go:428-432` 直接 return）。
    pub fn run_startup_migrations(&self) -> crate::migrations::MigrationRun {
        use crate::migrations::{self, CONFIG_COMPAT_VERSION, PRE_MIGRATION_VERSION};

        let marker_path = self
            .path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("last_migration");
        let last_version = if self.first_launch {
            CONFIG_COMPAT_VERSION.to_string()
        } else if marker_path.exists() {
            match std::fs::read_to_string(&marker_path) {
                Ok(text) => text.trim().to_string(),
                Err(e) => {
                    zlog_error!("读取迁移标记 {} 失败（跳过迁移）: {e}", marker_path.display());
                    return crate::migrations::MigrationRun::default();
                }
            }
        } else {
            PRE_MIGRATION_VERSION.to_string()
        };

        let run = {
            let mut guard = self.inner.write();
            // 缺陷2（2026-12-10）：迁移前先按 URL 合并重复条目。旧实现里，配置已存在
            // 迁移要新增的 URL 会让 migrations::add_list 返回 Err，缺/旧 last_migration
            // 的配置每次重放都打 "already exists" ERROR（证据 docs/REALWEB_TEST.md 8.6）。
            // 去重只作用于本轮迁移的内存快照：落盘前会把被合掉的重复条目按原索引放回，
            // 因此不改写用户的列表条目；读取层去重见 `filter_lists()`。
            let summary = summarize_filter_lists(&guard.filter.filter_lists);
            let removed = dedupe_keep_first(&mut guard.filter.filter_lists);
            if !removed.is_empty() {
                // 只打一条 INFO（不是每个重复项一条）。
                zlog_info!(
                    "过滤列表去重：启用列表 {} 条 → 唯一网址 {} 个（重复 {} 条已忽略）",
                    summary.enabled_entries,
                    summary.enabled_unique_urls,
                    summary.duplicate_enabled_entries
                );
            }
            let run = migrations::run_migrations(&mut guard, &last_version);
            restore_kept(&mut guard.filter.filter_lists, removed);
            if !run.applied.is_empty() {
                self.backup_config_before_migration();
                if let Err(e) = self.save_locked(&guard) {
                    zlog_error!("迁移后保存配置失败: {e}");
                } else {
                    zlog_info!("配置迁移完成并已落盘（执行 {} 条）", run.applied.len());
                }
            }
            run
        };

        let current_compat = crate::version::parse_version_tolerant(CONFIG_COMPAT_VERSION);
        let should_write_marker = self.first_launch
            || (run.parsed
                && crate::version::parse_version_tolerant(&last_version)
                    .zip(current_compat)
                    .is_some_and(|(last, current)| last < current));
        if should_write_marker {
            if let Err(e) = std::fs::write(&marker_path, CONFIG_COMPAT_VERSION.as_bytes()) {
                zlog_error!("写入迁移标记 {} 失败: {e}", marker_path.display());
            }
        } else if !self.first_launch {
            zlog_debug!(
                "迁移标记保持原值（{}）：最后版本 {} 不早于当前兼容版本 {}",
                marker_path.display(),
                last_version,
                CONFIG_COMPAT_VERSION
            );
        }
        run
    }

    /// 迁移落盘前备份现有 `config.json`（2026-12-12 缺陷修复的附加防线）。
    ///
    /// 为什么需要：迁移是唯一会把用户配置文件整体改写的路径，历史上已两次静默丢数据
    /// （v0.16.0 清 `rules`、v0.21.0 清 `routing.apps`）。迁移语义已按"只填空缺、不覆盖
    /// 已有字段"修好（见 `docs/CONFIG_MIGRATION_FIX.md`），备份是第二道防线：真丢数据时
    /// 可从同目录 `config.json.bak-<版本>-<unix秒>` 原样恢复。
    ///
    /// 只留一份：写新备份前先清扫同前缀旧备份（只碰本函数创建的文件）；覆盖写由
    /// [`Self::save_locked`] 的"临时文件 + rename"保证原子性。
    ///
    /// 失败取向：备份失败只记日志、不阻断迁移——根因已在迁移函数里修掉，备份是附加防线，
    /// 不能因为备份失败就把"该跑的迁移"也停掉（否则又变成另一种数据错乱）。
    fn backup_config_before_migration(&self) {
        let tag = crate::migrations::CONFIG_COMPAT_VERSION.trim_start_matches('v');
        if let Some((bak, len)) = self.backup_config(tag) {
            zlog_info!(
                "迁移前已备份配置：{}（{} 字节）",
                bak.display(),
                len
            );
        }
    }

    /// 把当前 `config.json` 备份到同目录 `config.json.bak-<tag>-<unix秒>`；返回 `(路径, 字节数)`。
    ///
    /// 用途：迁移前（`tag`=兼容版本）与显式导入 Go 配置前（`tag`=`goimport`）共用。
    /// 只留一份：写新备份前先清扫同前缀旧备份（只碰本函数创建的文件）；覆盖写由
    /// [`Self::save_locked`] 的"临时文件 + rename"保证原子性。
    ///
    /// 失败取向：备份失败只记日志并返回 `None`，不阻断调用方——备份是附加防线，
    /// 不能因为备份失败就把"该跑的迁移/该做的导入"也停掉。
    fn backup_config(&self, tag: &str) -> Option<(PathBuf, usize)> {
        // 日志前缀按调用方区分（迁移前 / 导入前），便于就地对上现场。
        let what = if tag == GO_IMPORT_BACKUP_TAG {
            "导入前备份"
        } else {
            "迁移前备份"
        };
        let Some(dir) = self.path.parent() else {
            // 防御: 路径无父目录时跳过备份（根因已在 v0_21_0 修掉，备份仅附加）｜依据: crates/zen-core/src/migrations.rs:415｜移除: 迁移改为"无备份即中止"时删除
            return None;
        };
        let source = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) => {
                // 防御: 读不到原文件时继续迁移（同上，备份是附加防线）｜依据: crates/zen-core/src/migrations.rs:415｜移除: 迁移改为"无备份即中止"时删除
                zlog_error!("{what}：读取 {} 失败（继续）: {e}", self.path.display());
                return None;
            }
        };
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if !name.to_string_lossy().starts_with(CONFIG_BACKUP_PREFIX) {
                    continue;
                }
                if let Err(e) = std::fs::remove_file(entry.path()) {
                    zlog_warn!("{what}：清理旧备份 {} 失败: {e}", entry.path().display());
                }
            }
        }
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let bak = dir.join(format!("{CONFIG_BACKUP_PREFIX}{tag}-{ts}"));
        match std::fs::write(&bak, &source) {
            Ok(()) => Some((bak, source.len())),
            Err(e) => {
                zlog_error!("{what}失败（继续）: {e}");
                None
            }
        }
    }

    /// 取一份配置快照。
    pub fn snapshot(&self) -> Config {
        let mut cfg = self.inner.read().clone();
        if let Some(port) = *self.runtime_port.read() {
            cfg.proxy.port = port;
        }
        cfg
    }

    /// 原子更新：校验 → 改内存 → 落盘。落盘失败时回滚内存中的值。
    pub fn update<F>(&self, f: F) -> Result<()>
    where
        F: FnOnce(&mut Config) -> Result<()>,
    {
        let mut guard = self.inner.write();
        let backup = guard.clone();
        if let Err(e) = f(&mut guard) {
            *guard = backup;
            return Err(e);
        }
        if let Err(e) = self.save_locked(&guard) {
            *guard = backup;
            return Err(e);
        }
        Ok(())
    }

    fn save_locked(&self, cfg: &Config) -> Result<()> {
        let mut value = serde_json::to_value(cfg)
            .map_err(|e| ZenError::with_source(ErrorKind::Config, "marshal config", e))?;
        preserve_unknown(&mut value, &self.source.read());
        let data = serde_json::to_vec(&value)
            .map_err(|e| ZenError::with_source(ErrorKind::Config, "marshal config", e))?;
        // 先写临时文件再改名，避免半截文件（Go 版直接覆盖写）。
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, &data)?;
        std::fs::rename(&tmp, &self.path)?;
        // 写盘成功后更新底稿：后续保存继续保留这些未知键。
        *self.source.write() = value;
        Ok(())
    }

    // --- 读接口（对应 Go 侧 GetXxx） ---

    pub fn port(&self) -> i32 {
        if let Some(port) = *self.runtime_port.read() {
            return port;
        }
        self.inner.read().proxy.port
    }

    pub fn pac_port(&self) -> i32 {
        self.inner.read().proxy.pac_port
    }

    pub fn ignored_hosts(&self) -> Vec<String> {
        self.inner.read().proxy.ignored_hosts.clone()
    }

    pub fn routing(&self) -> RoutingConfig {
        self.inner.read().proxy.routing.clone()
    }

    /// 过滤列表（读取层去重，缺陷3，2026-12-10）。
    ///
    /// 同一 URL 的多个条目在这里合并成一条：`enabled`/`trusted` 取并集（任一副本启用
    /// 即视为启用），空 `locales`/`name` 用后续副本补齐。**只影响读取口径，不改写
    /// config.json**（持久化改动只允许缺陷2 的迁移幂等修复）。
    pub fn filter_lists(&self) -> Vec<FilterList> {
        dedupe_filter_lists(&self.inner.read().filter.filter_lists)
    }

    /// 过滤列表计数口径（缺陷3）：启动日志里的"启用列表 N 个"必须等于本摘要的
    /// `enabled_unique_urls`（`filter_lists()` 的启用条数），而不是原始条目数。
    pub fn filter_list_summary(&self) -> FilterListSummary {
        summarize_filter_lists(&self.inner.read().filter.filter_lists)
    }

    pub fn rules(&self) -> Vec<String> {
        self.inner.read().filter.rules.clone()
    }

    pub fn ca_installed(&self) -> bool {
        self.inner.read().certmanager.ca_installed
    }

    pub fn locale(&self) -> String {
        self.inner.read().locale.clone()
    }

    /// 当前界面主题偏好（`ui.theme`；缺失/未知值都按 Auto）。
    pub fn ui_theme(&self) -> UiTheme {
        self.inner.read().ui.theme_mode()
    }

    pub fn update_policy(&self) -> UpdatePolicy {
        self.inner.read().update_policy
    }

    /// 标量读：`filter.regexFallback`（与 `snapshot().filter.regex_fallback` 同值）。
    ///
    /// 2026-12-16 dup-ops L3：单字段读不再克隆整份 `Config`（`snapshot()` 语义保持不变）。
    pub fn regex_fallback(&self) -> bool {
        self.inner.read().filter.regex_fallback
    }

    /// 小结构读：`update` 段（与 `snapshot().update` 同值）。
    ///
    /// 2026-12-16 dup-ops L3：更新检查只需 `manifestUrl`，不再为取它克隆整份 `Config`。
    pub fn update_config(&self) -> UpdateConfig {
        self.inner.read().update.clone()
    }

    pub fn upstream(&self) -> UpstreamProxyConfig {
        self.inner.read().proxy.upstream.clone()
    }

    /// `proxy.egressStrictNoDowngrade`（默认 `false`）：见 [`ProxyConfig`] 字段注释。
    pub fn egress_strict_no_downgrade(&self) -> bool {
        self.inner.read().proxy.egress_strict_no_downgrade
    }

    /// 上游代理 URL；未启用返回 `None`。
    pub fn upstream_url(&self) -> Option<String> {
        self.inner.read().proxy.upstream.url()
    }

    /// `filter.filterUpdateIntervalHours` 的生效值 + 来源（Go `config.go:253-266`
    /// `GetFilterUpdateIntervalHours`）。
    ///
    /// 语义与 Go 对齐：缺省或非正值回落到 [`DEFAULT_FILTER_UPDATE_INTERVAL_HOURS`]
    /// （Go 注释：一个周期内新列表不会产生网络流量，间隔只决定过期列表最多晚多久被发现）；
    /// **正值原样生效，没有任何上下限夹紧**。
    pub fn filter_update_interval(&self) -> FilterUpdateInterval {
        let configured = self.inner.read().filter.update_interval_hours;
        // 防御: 缺省（老配置无该键 → 0）或手写 0/负值不能让后台刷新周期变成 0（busy loop）。
        //   依据: 测试临时/feat-20261209-1732/go-ref/internal/config/config.go:262（<= 0 → defaultHours）
        //   移除: 上游若把该键改成"0 = 关闭周期刷新"的显式开关，按新版语义重做，不沿用此回落。
        if configured <= 0 {
            FilterUpdateInterval {
                hours: DEFAULT_FILTER_UPDATE_INTERVAL_HOURS,
                source: ConfigValueSource::Default,
            }
        } else {
            FilterUpdateInterval {
                hours: configured,
                source: ConfigValueSource::Config,
            }
        }
    }

    /// 解析生效的上游地址（Go `resolveUpstreamConfig`，`upstreamchain.go:118-126`）。
    ///
    /// 优先级：`ZEN_UPSTREAM_PROXY` 非空 > 应用设置 `proxy.upstream` > 未配置。
    /// 环境变量**即使非法也不回退配置**（Go 在调用方解析失败后仅告警并不启用上游）。
    /// 空/纯空白的变量视作未设置（Go `strings.TrimSpace(v) != ""`）。
    pub fn resolve_upstream(&self) -> ResolvedUpstream {
        if let Some(value) = non_empty_env(UPSTREAM_PROXY_ENV) {
            return ResolvedUpstream {
                value: Some(value),
                source: UpstreamSource::Env,
            };
        }
        match self.upstream_url() {
            Some(url) => ResolvedUpstream {
                value: Some(url),
                source: UpstreamSource::Config,
            },
            None => ResolvedUpstream {
                value: None,
                source: UpstreamSource::Default,
            },
        }
    }

    // --- 写接口（对应 Go 侧 SetXxx） ---

    /// 设置只作用于本次运行的端口覆盖（`--port` 命令行参数），**不落盘**。
    ///
    /// 语义：命令行参数只覆盖运行时生效值（`snapshot()` / [`Self::port`] 可见），
    /// 配置文件保持原样；与 [`Self::set_port`]（UI 设置，显式持久化）区分开。
    /// 依据：Go 原版没有 `--port` flag（`zen-desktop/main.go:32-35` 只有 `-start`/
    /// `-hidden`/`-uninstall-ca`），该参数是 Rust 侧冒烟脚本专用；让它写盘等于
    /// "测端口"顺手改用户配置（2026-12-09 P0 真实配置演练）。
    pub fn set_runtime_port(&self, port: i32) -> Result<()> {
        if !(0..=65535).contains(&port) {
            return Err(ZenError::new(ErrorKind::Invalid, "port must be between 0 and 65535"));
        }
        *self.runtime_port.write() = Some(port);
        zlog_info!("--port 只覆盖本次运行的端口（生效值 {port}），不写配置文件");
        Ok(())
    }

    pub fn set_port(&self, port: i32) -> Result<()> {
        if !(0..=65535).contains(&port) {
            return Err(ZenError::new(ErrorKind::Invalid, "port must be between 0 and 65535"));
        }
        self.update(|c| {
            c.proxy.port = port;
            Ok(())
        })
    }

    pub fn set_pac_port(&self, port: i32) -> Result<()> {
        if !(0..=65535).contains(&port) {
            return Err(ZenError::new(ErrorKind::Invalid, "port must be between 0 and 65535"));
        }
        self.update(|c| {
            c.proxy.pac_port = port;
            Ok(())
        })
    }

    pub fn set_ignored_hosts(&self, hosts: Vec<String>) -> Result<()> {
        let hosts: Vec<String> = hosts
            .into_iter()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .collect();
        self.update(|c| {
            c.proxy.ignored_hosts = hosts;
            Ok(())
        })
    }

    pub fn set_routing(&self, routing: RoutingConfig) -> Result<()> {
        self.update(|c| {
            c.proxy.routing = routing;
            Ok(())
        })
    }

    pub fn set_rules(&self, rules: Vec<String>) -> Result<()> {
        self.update(|c| {
            c.filter.rules = rules;
            Ok(())
        })
    }

    pub fn set_locale(&self, locale: String) -> Result<()> {
        self.update(|c| {
            c.locale = locale;
            Ok(())
        })
    }

    /// 设置界面主题（`ui.theme`）。落盘后由 GUI 下一帧重新应用。
    pub fn set_ui_theme(&self, theme: UiTheme) -> Result<()> {
        self.update(|c| {
            c.ui.theme = theme.as_config_str().to_string();
            Ok(())
        })
    }

    pub fn set_update_policy(&self, p: UpdatePolicy) -> Result<()> {
        self.update(|c| {
            c.update_policy = p;
            Ok(())
        })
    }

    /// 设置更新清单 URL。空串 = 关闭检查（默认，不联网；不是回退到内置地址）。
    ///
    /// 非空时必须能解析成 http/https URL，且指向 `manifest.json` 一类资源；
    /// 校验失败不落盘（不静默接受坏配置）。
    pub fn set_update_manifest_url(&self, raw: &str) -> Result<()> {
        let trimmed = raw.trim();
        let normalized = if trimmed.is_empty() {
            String::new()
        } else {
            let parsed = url::Url::parse(trimmed).map_err(|e| {
                ZenError::with_source(
                    ErrorKind::Invalid,
                    format!("更新 manifest URL 非法：{trimmed}"),
                    e,
                )
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(ZenError::new(
                    ErrorKind::Invalid,
                    format!("更新 manifest 只支持 http/https：{trimmed}"),
                ));
            }
            trimmed.to_string()
        };
        self.update(|c| {
            c.update.manifest_url = normalized;
            Ok(())
        })
    }

    pub fn set_ca_installed(&self, installed: bool) -> Result<()> {
        self.update(|c| {
            c.certmanager.ca_installed = installed;
            Ok(())
        })
    }

    /// 设置上游代理：先校验再落盘（校验失败时不写文件）。
    ///
    /// 自指拦截（2026-12-10，回环防护的**根因修复点**）：上游 host:port 指向本程序
    /// 自己的监听地址时，请求会转给自己 → 无限递归。这里在写入点拒绝并给可读错误，
    /// 同时把原文写进日志（GUI 错误提示只显示返回文案，日志才是可追溯原文）。
    /// 运行期兜底见 `zen_net::app::UpstreamAdapter`（手改 config.json 的旧配置才会走到）。
    pub fn set_upstream(&self, up: UpstreamProxyConfig) -> Result<()> {
        let mut up = up;
        up.kind = up.kind.map(|k| UpstreamProxyType::parse(k.as_str()).unwrap_or(k));
        up.validate()?;
        if up.enabled {
            let listen_port = u16::try_from(self.port()).unwrap_or(0);
            // 端口不同时不可能构成本程序回环，跳过主机解析（保存路径不做无谓 DNS 等待）。
            if listen_port != 0 && up.port == listen_port {
                let host_local = crate::netcheck::resolve_host_local(&up.host);
                if host_local.is_none() {
                    zlog_warn!(
                        "保存上游代理时无法解析主机 {}：本次未做自指校验（运行期仍会兜底判定）",
                        up.host
                    );
                }
                if let Some(reason) = crate::netcheck::self_loop_reason_with(
                    &up.host,
                    up.port,
                    listen_port,
                    host_local,
                ) {
                    zlog_warn!("拒绝保存上游代理：{reason}");
                    return Err(ZenError::new(ErrorKind::Invalid, reason));
                }
            }
        }
        self.update(|c| {
            c.proxy.upstream = up;
            Ok(())
        })
    }

    /// 从旧版 URL 文本设置上游代理。
    pub fn set_upstream_from_legacy_url(&self, raw: &str) -> Result<()> {
        let up = UpstreamProxyConfig::from_legacy_url(raw)?;
        self.set_upstream(up)
    }

    /// 导入旧版 `upstream-proxy.txt`（Go `App.importLegacyUpstreamConfig`，`app.go:164-199`；
    /// 取值解析同 `config.go:520-575 SetUpstreamFromLegacyURL`）。
    ///
    /// 判定顺序与 Go 完全一致：
    /// 1. 文件不存在 → [`LegacyUpstreamImport::NotFound`]；其它读错误 → `Failed`（都不打断启动）；
    /// 2. 内容 trim + 去 UTF-8 BOM 后为空 → `Empty`（不改名）；
    /// 3. 设置里已有启用的上游 → `SettingsWin`（**设置优先**，不导入、不改名）；
    /// 4. 解析或落盘失败 → `Failed`（配置不变，文件保留，下次启动再试）；
    /// 5. 成功 → 写配置并落盘，再把文件改名为 `upstream-proxy.txt.migrated`；
    ///    改名失败不回滚配置（Go 只记日志），`renamed=false`。
    pub fn import_legacy_upstream_file(&self, dir: &Path) -> LegacyUpstreamImport {
        let path = dir.join("upstream-proxy.txt");
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return LegacyUpstreamImport::NotFound
            }
            Err(e) => {
                return LegacyUpstreamImport::Failed {
                    reason: format!("读取 {} 失败: {e}", path.display()),
                }
            }
        };
        // Go: strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff"))
        let text = String::from_utf8_lossy(&bytes);
        let value = text
            .strip_prefix('\u{feff}')
            .unwrap_or(&text)
            .trim()
            .to_string();
        if value.is_empty() {
            return LegacyUpstreamImport::Empty;
        }
        if self.upstream().enabled {
            return LegacyUpstreamImport::SettingsWin;
        }
        if let Err(e) = self.set_upstream_from_legacy_url(&value) {
            return LegacyUpstreamImport::Failed {
                reason: format!("解析/保存旧上游值 {:?} 失败: {e}", value),
            };
        }
        // Go: os.Rename(legacy, legacy+".migrated")
        let mut migrated_name = path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_default();
        migrated_name.push(".migrated");
        let target = path.with_file_name(migrated_name);
        match std::fs::rename(&path, &target) {
            Ok(()) => LegacyUpstreamImport::Imported {
                value,
                renamed: true,
                rename_error: None,
            },
            Err(e) => LegacyUpstreamImport::Imported {
                value,
                renamed: false,
                rename_error: Some(format!(
                    "改名 {} → {} 失败: {e}",
                    path.display(),
                    target.display()
                )),
            },
        }
    }

    pub fn add_filter_list(&self, list: FilterList) -> Result<()> {
        if list.url.trim().is_empty() {
            return Err(ZenError::new(ErrorKind::Invalid, "filter list url is required"));
        }
        self.update(|c| {
            if c.filter.filter_lists.iter().any(|l| l.url == list.url) {
                return Err(ZenError::new(
                    ErrorKind::Invalid,
                    format!("filter list with the URL '{}' already exists", list.url),
                ));
            }
            c.filter.filter_lists.push(list);
            Ok(())
        })
    }

    pub fn add_filter_lists(&self, lists: Vec<FilterList>) -> Result<()> {
        self.update(|c| {
            for l in lists {
                if !c.filter.filter_lists.iter().any(|e| e.url == l.url) {
                    c.filter.filter_lists.push(l);
                }
            }
            Ok(())
        })
    }

    /// 导出"自定义"过滤器列表为 JSON 文本（对应 Go `ExportCustomFilterLists` 的取数与
    /// 序列化部分；文件选择/写盘由界面层负责）。Go 只导出 `type == "custom"` 的列表，
    /// 空集合直接报错。
    pub fn export_custom_filter_lists(&self) -> Result<String> {
        let cfg = self.inner.read().clone();
        let custom: Vec<FilterList> = cfg
            .filter
            .filter_lists
            .iter()
            .filter(|l| l.kind == FilterListType::Custom)
            .cloned()
            .collect();
        if custom.is_empty() {
            return Err(ZenError::new(
                ErrorKind::Invalid,
                "no custom filter lists to export",
            ));
        }
        serde_json::to_string_pretty(&custom)
            .map_err(|e| ZenError::with_source(ErrorKind::Config, "marshal filter lists", e))
    }

    /// 导入自定义过滤器 JSON 文本（对应 Go `ImportCustomFilterLists` 的反序列化＋追加）。
    ///
    /// 与 Go 的差异（有意）：Go 的 `AddFilterLists` 盲目追加、不去重；这里按 URL 去重并
    /// 跳过空 URL，避免重复导入把配置撑大。返回实际新增条数（0 表示全部已存在）。
    pub fn import_custom_filter_lists(&self, json: &str) -> Result<usize> {
        let lists: Vec<FilterList> = serde_json::from_str(json).map_err(|e| {
            ZenError::with_source(ErrorKind::Config, "incorrect filter lists format", e)
        })?;
        if lists.is_empty() {
            return Err(ZenError::new(
                ErrorKind::Invalid,
                "no custom filter lists to import",
            ));
        }
        let mut added = 0usize;
        self.update(|c| {
            for mut l in lists {
                let url = l.url.trim().to_string();
                if url.is_empty() || c.filter.filter_lists.iter().any(|e| e.url == url) {
                    continue;
                }
                l.url = url;
                added += 1;
                c.filter.filter_lists.push(l);
            }
            Ok(())
        })?;
        Ok(added)
    }

    /// 显式导入 Go 原版配置（设置页按钮用；**只读** Go 文件，覆盖本程序配置）。
    ///
    /// 覆盖前先用 [`Self::backup_config`] 备份当前配置（只留一份，`config.json.bak-goimport-<unix秒>`）；
    /// 导入成功后清空"未知字段底稿"（旧文件的未知键不再保留）、写入本程序迁移标记
    /// （见 [`write_local_migration_marker`]，避免下次启动重放迁移），
    /// 并在导入时把容错告警汇总记一条日志。
    ///
    /// 失败（Go 文件不存在/解析失败/落盘失败）返回 `Err`：本程序配置保持原样
    /// （落盘失败时内存也已回滚），调用方提示用户即可。
    pub fn import_go_config(&self, go_file: &Path) -> Result<GoConfigImportReport> {
        let loaded = match read_go_config(go_file) {
            GoConfigRead::NotFound => {
                return Err(ZenError::new(
                    ErrorKind::Config,
                    format!("未找到 Go 版配置：{}", go_file.display()),
                ))
            }
            GoConfigRead::Failed(reason) => return Err(ZenError::new(ErrorKind::Config, reason)),
            GoConfigRead::Loaded(loaded) => loaded,
        };
        let backup = self
            .backup_config(GO_IMPORT_BACKUP_TAG)
            .map(|(path, _)| path);
        let value = serde_json::to_value(&loaded.config).map_err(|e| {
            ZenError::with_source(ErrorKind::Config, "marshal imported go config", e)
        })?;
        let mut guard = self.inner.write();
        let previous_config = guard.clone();
        let previous_source = self.source.read().clone();
        *guard = loaded.config.clone();
        *self.source.write() = value;
        if let Err(e) = self.save_locked(&guard) {
            // 落盘失败：内存与未知字段底稿一起回滚，保持与磁盘一致。
            *guard = previous_config;
            *self.source.write() = previous_source;
            return Err(e);
        }
        drop(guard);
        if let Some(local_dir) = self.path.parent() {
            write_local_migration_marker(local_dir);
        }
        log_go_config_warnings(&loaded.path, &loaded.warnings);
        zlog_info!(
            "已从 Go 版导入配置：{}（过滤列表 {} 条，启用 {}；规则 {} 条）",
            loaded.path.display(),
            loaded.filter_lists,
            loaded.enabled_filter_lists,
            loaded.rules
        );
        Ok(GoConfigImportReport {
            path: loaded.path,
            filter_lists: loaded.filter_lists,
            enabled_filter_lists: loaded.enabled_filter_lists,
            rules: loaded.rules,
            warnings: loaded.warnings,
            backup,
        })
    }

    pub fn remove_filter_list(&self, url: &str) -> Result<()> {
        self.update(|c| {
            c.filter.filter_lists.retain(|l| l.url != url);
            Ok(())
        })
    }

    pub fn toggle_filter_list(&self, url: &str, enabled: bool) -> Result<()> {
        self.update(|c| {
            for l in c.filter.filter_lists.iter_mut() {
                if l.url == url {
                    l.enabled = enabled;
                    break;
                }
            }
            Ok(())
        })
    }

    /// 按界面语言筛选过滤器（对应 `GetFilterListsByLocales`）。
    pub fn filter_lists_by_locales(&self, search: &[String]) -> Vec<FilterList> {
        if search.is_empty() {
            return Vec::new();
        }
        let mut exact = std::collections::HashSet::new();
        let mut lang = std::collections::HashSet::new();
        for raw in search {
            let l = raw.trim();
            if l.is_empty() {
                continue;
            }
            exact.insert(l.to_string());
            match l.find('-') {
                Some(i) => {
                    lang.insert(l[..i].to_string());
                }
                None => {
                    lang.insert(l.to_string());
                }
            }
        }
        let cfg = self.inner.read();
        let mut out = Vec::new();
        'outer: for list in &cfg.filter.filter_lists {
            for loc in &list.locales {
                let hit = if loc.contains('-') {
                    exact.contains(loc)
                } else {
                    lang.contains(loc)
                };
                if hit {
                    out.push(list.clone());
                    continue 'outer;
                }
            }
        }
        out
    }

    /// 导出调试数据（对应 `ExportDebugData`）。
    pub fn export_debug_data(&self) -> Result<String> {
        let cfg = self.inner.read();
        let enabled: Vec<String> = cfg
            .filter
            .filter_lists
            .iter()
            .filter(|l| l.enabled)
            .map(|l| l.url.clone())
            .collect();
        let debug = serde_json::json!({
            "enabledFilterListURLs": enabled,
            "rules": cfg.filter.rules,
            "platform": std::env::consts::OS,
            "architecture": std::env::consts::ARCH,
            "version": crate::constants::VERSION,
        });
        Ok(serde_json::to_string_pretty(&debug)
            .map_err(|e| ZenError::with_source(ErrorKind::Config, "marshal debug data", e))?)
    }
}

/// 把 `src` 里 `dst` 没有的键递归补回去（未知字段保留，P3）。
///
/// 数组配对策略：元素都是带 `url` 字符串的对象时按 `url` 配对（`filterLists` 增删顺序
/// 变化也能对上）；否则只在长度相同时按下标配对。宁可少配也不按内容模糊匹配（错配会
/// 把 A 列表的未知键写到 B 列表上）。
fn preserve_unknown(dst: &mut serde_json::Value, src: &serde_json::Value) {
    match (dst, src) {
        (serde_json::Value::Object(dst_map), serde_json::Value::Object(src_map)) => {
            for (key, src_value) in src_map {
                match dst_map.get_mut(key) {
                    Some(dst_value) => preserve_unknown(dst_value, src_value),
                    None => {
                        dst_map.insert(key.clone(), src_value.clone());
                    }
                }
            }
        }
        (serde_json::Value::Array(dst_array), serde_json::Value::Array(src_array)) => {
            let all_have_url = |array: &[serde_json::Value]| {
                array.iter().all(|v| v.get("url").and_then(|u| u.as_str()).is_some())
            };
            if all_have_url(dst_array) && all_have_url(src_array) {
                let pairs: Vec<(usize, usize)> = dst_array
                    .iter()
                    .enumerate()
                    .filter_map(|(i, dv)| {
                        let url = dv.get("url")?.as_str()?;
                        src_array
                            .iter()
                            .position(|sv| sv.get("url").and_then(|u| u.as_str()) == Some(url))
                            .map(|j| (i, j))
                    })
                    .collect();
                for (i, j) in pairs {
                    preserve_unknown(&mut dst_array[i], &src_array[j]);
                }
            } else if dst_array.len() == src_array.len() {
                for (dst_value, src_value) in dst_array.iter_mut().zip(src_array) {
                    preserve_unknown(dst_value, src_value);
                }
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// 过滤列表去重/统计（缺陷2/缺陷3，2026-12-10）
// ---------------------------------------------------------------------------

/// 过滤列表计数口径（缺陷3）。
///
/// - `entries` / `enabled_entries`：原始条目数（含重复 URL 的副本）；
/// - `unique_urls` / `enabled_unique_urls`：按 URL 去重后的条数（空 URL 条目不参与去重）；
/// - `duplicate_*`：按 URL 出现的第 2 份及以后条目数。
///
/// 启动日志的"启用列表 N 个"必须取 `enabled_unique_urls`（即 `filter_lists()` 的启用数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterListSummary {
    pub entries: usize,
    pub enabled_entries: usize,
    pub unique_urls: usize,
    pub enabled_unique_urls: usize,
    pub duplicate_entries: usize,
    pub duplicate_enabled_entries: usize,
}

/// 读取层去重：同一 URL 只保留首条，`enabled`/`trusted` 取并集（任一副本启用/受信即生效），
/// 空 `name`/`locales` 用后续副本补齐；空 URL 条目不合并。
pub fn dedupe_filter_lists(lists: &[FilterList]) -> Vec<FilterList> {
    let mut out: Vec<FilterList> = Vec::with_capacity(lists.len());
    let mut index: HashMap<String, usize> = HashMap::new();
    for list in lists {
        let url = list.url.trim().to_string();
        if url.is_empty() {
            out.push(list.clone());
            continue;
        }
        match index.get(&url).copied() {
            Some(kept) => {
                let entry = &mut out[kept];
                entry.enabled |= list.enabled;
                entry.trusted |= list.trusted;
                if entry.name.is_empty() {
                    entry.name = list.name.clone();
                }
                if entry.locales.is_empty() {
                    entry.locales = list.locales.clone();
                }
            }
            None => {
                index.insert(url, out.len());
                out.push(list.clone());
            }
        }
    }
    out
}

/// 统计原始列表的条目/唯一 URL 口径（缺陷3 的日志与单测都读这一处）。
fn summarize_filter_lists(lists: &[FilterList]) -> FilterListSummary {
    let mut seen: HashSet<String> = HashSet::new();
    let mut summary = FilterListSummary {
        entries: lists.len(),
        enabled_entries: 0,
        unique_urls: 0,
        enabled_unique_urls: 0,
        duplicate_entries: 0,
        duplicate_enabled_entries: 0,
    };
    for list in lists {
        if list.enabled {
            summary.enabled_entries += 1;
        }
        let url = list.url.trim();
        if url.is_empty() {
            continue;
        }
        if seen.insert(url.to_string()) {
            summary.unique_urls += 1;
            if list.enabled {
                summary.enabled_unique_urls += 1;
            }
        } else {
            summary.duplicate_entries += 1;
            if list.enabled {
                summary.duplicate_enabled_entries += 1;
            }
        }
    }
    summary
}

/// 迁移前去重（缺陷2）：只保留同 URL 的首条，其余条目连同原索引返回；
/// 首条**不改 any 字段**（保证放回后与原始条目逐字段一致，迁移落盘不写回去重结果）。
fn dedupe_keep_first(lists: &mut Vec<FilterList>) -> Vec<(usize, FilterList)> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut kept: Vec<FilterList> = Vec::with_capacity(lists.len());
    let mut removed: Vec<(usize, FilterList)> = Vec::new();
    for (index, list) in std::mem::take(lists).into_iter().enumerate() {
        let url = list.url.trim().to_string();
        if !url.is_empty() && !seen.insert(url) {
            removed.push((index, list));
        } else {
            kept.push(list);
        }
    }
    *lists = kept;
    removed
}

/// 把迁移前移走的重复条目按原索引放回（迁移落盘前调用，保证不写回"去重"形态）。
fn restore_kept(lists: &mut Vec<FilterList>, removed: Vec<(usize, FilterList)>) {
    for (index, list) in removed {
        let pos = index.min(lists.len());
        lists.insert(pos, list);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试内固定的配置字节哈希（只用于"两次跑迁移字节/哈希不变"断言）。
    fn stable_hash(bytes: &[u8]) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        bytes.hash(&mut hasher);
        hasher.finish()
    }

    /// 往 store 追加一条过滤列表（重复 URL 也允许，用于复现缺陷2/3 的原始配置）。
    fn push_list(store: &ConfigStore, url: &str, name: &str, enabled: bool, trusted: bool) {
        store
            .update(|cfg| {
                cfg.filter.filter_lists.push(FilterList {
                    name: name.to_string(),
                    kind: FilterListType::Custom,
                    url: url.to_string(),
                    enabled,
                    trusted,
                    locales: Vec::new(),
                });
                Ok(())
            })
            .expect("push filter list");
    }

    fn store(dir: &Path) -> ConfigStore {
        ConfigStore::load_from(dir).expect("load")
    }

    #[test]
    fn default_config_parses() {
        let cfg: Config = serde_json::from_str(DEFAULT_CONFIG_JSON).expect("default config must parse");
        assert!(!cfg.filter.filter_lists.is_empty(), "default config should ship filter lists");
    }

    #[test]
    fn go_null_slices_load_as_empty() {
        // Go 把 nil slice 编码为 null（真实 Go 配置实测：filterLists[].locales、myRules、
        // filterLists 之外的 rules 也可能为 null）。Rust 必须能直接读 Go 写的 config.json，
        // 否则用户从 Go 版升级到 Rust 版时启动即 decode 失败（2026-12-09 真实配置回归）。
        let t = crate::test_support::unique_dir("config-go-null-slices");
        let json = r#"{
  "filter": {
    "filterLists": [
      {"name": "Go Ads", "type": "ads", "url": "https://example.test/ads.txt",
       "enabled": true, "trusted": false, "locales": null}
    ],
    "myRules": null,
    "rules": null,
    "assetPort": 0
  },
  "certmanager": {"caInstalled": false},
  "proxy": {
    "port": 0, "ignoredHosts": null, "pacPort": 0,
    "routing": {"mode": "blocklist", "appPaths": null, "apps": null}
  },
  "updatePolicy": "automatic",
  "locale": "zh-CN"
}"#;
    std::fs::create_dir_all(&t).expect("mkdir");
    std::fs::write(t.join("config.json"), json).expect("write fixture");
    let store = crate::config::ConfigStore::load_from(&t).expect("Go 配置必须能加载（null → 空表）");
    let cfg = store.snapshot();
    assert_eq!(cfg.filter.filter_lists.len(), 1);
    assert!(cfg.filter.filter_lists[0].locales.is_empty(), "locales=null → 空表");
    assert!(cfg.filter.my_rules.is_empty(), "myRules=null → 空表");
    assert!(cfg.filter.rules.is_empty(), "rules=null → 空表");
    assert!(cfg.proxy.ignored_hosts.is_empty(), "ignoredHosts=null → 空表");
    assert!(cfg.proxy.routing.app_paths.is_empty(), "appPaths=null → 空表");
    assert!(cfg.proxy.routing.apps.is_empty(), "apps=null → 空表");
}

    #[test]
    fn go_config_without_ui_section_loads_as_auto_theme() {
        // 用户从 Go 版升级：真实 Go 配置没有 `ui` 段，必须能加载，主题回落 Auto。
        let t = crate::test_support::unique_dir("config-go-no-ui");
        let json = r#"{
  "filter": {
    "filterLists": [
      {"name": "Go Ads", "type": "ads", "url": "https://example.test/ads.txt",
       "enabled": true, "trusted": false, "locales": null}
    ],
    "myRules": null,
    "rules": null,
    "assetPort": 0
  },
  "certmanager": {"caInstalled": false},
  "proxy": {
    "port": 0, "ignoredHosts": null, "pacPort": 0,
    "routing": {"mode": "blocklist", "appPaths": null, "apps": null}
  },
  "updatePolicy": "automatic",
  "locale": "zh-CN"
}"#;
        std::fs::create_dir_all(&t).expect("mkdir");
        std::fs::write(t.join("config.json"), json).expect("write fixture");
        let s = store(&t);
        assert_eq!(s.ui_theme(), UiTheme::Auto, "Go 配置缺 ui 段 → Auto");
        // 显式 `"ui": null` 也不能让加载失败（Go 可能把空结构写成 null）。
        let json_null = json.replace(
            "\"locale\": \"zh-CN\"",
            "\"locale\": \"zh-CN\", \"ui\": null",
        );
        let t2 = crate::test_support::unique_dir("config-ui-null");
        std::fs::create_dir_all(&t2).expect("mkdir");
        std::fs::write(t2.join("config.json"), json_null).expect("write fixture");
        let s2 = store(&t2);
        assert_eq!(s2.ui_theme(), UiTheme::Auto, "ui=null → Auto");
    }

    #[test]
    fn ui_theme_roundtrips_through_config_file() {
        let t = crate::test_support::unique_dir("config-theme-roundtrip");
        let s = store(&t);
        assert_eq!(s.ui_theme(), UiTheme::Auto, "默认主题是 Auto");

        s.set_ui_theme(UiTheme::Light).expect("set light");
        assert_eq!(s.ui_theme(), UiTheme::Light);
        // 落盘形态：`ui.theme` 是稳定的字符串值。
        let raw = std::fs::read_to_string(t.join("config.json")).expect("read config");
        let value: serde_json::Value = serde_json::from_str(&raw).expect("config json");
        assert_eq!(value["ui"]["theme"], "light");

        // 重新从盘加载（模拟重启）→ 还是 Light。
        let reloaded = store(&t);
        assert_eq!(reloaded.ui_theme(), UiTheme::Light, "主题必须记住（重启后仍生效）");

        reloaded.set_ui_theme(UiTheme::Dark).expect("set dark");
        assert_eq!(store(&t).ui_theme(), UiTheme::Dark);
    }

    #[test]
    fn unknown_ui_theme_value_falls_back_to_auto() {
        // 手写/未来版本的值不能让整份配置加载失败。
        let t = crate::test_support::unique_dir("config-theme-unknown");
        std::fs::create_dir_all(&t).expect("mkdir");
        std::fs::write(
            t.join("config.json"),
            r#"{"filter":{"filterLists":[]},"ui":{"theme":"solarized"}}"#,
        )
        .expect("write fixture");
        let s = store(&t);
        assert_eq!(s.ui_theme(), UiTheme::Auto);
        // 大小写/空白不敏感。
        assert_eq!(UiTheme::parse("  DARK "), UiTheme::Dark);
        assert_eq!(UiTheme::parse("Light"), UiTheme::Light);
        assert_eq!(UiTheme::parse(""), UiTheme::Auto);
    }

    #[test]
    fn upstream_validation_matrix() {
        let t = crate::test_support::unique_dir("config-test");
        let s = store(&t);

        // 合法
        s.set_upstream(UpstreamProxyConfig {
            enabled: true,
            kind: Some(UpstreamProxyType::Http),
            host: "127.0.0.1".into(),
            port: 20122,
            ..Default::default()
        })
        .expect("valid http");

        // 大小写不敏感 + 归一化
        s.set_upstream(UpstreamProxyConfig {
            enabled: true,
            kind: Some(UpstreamProxyType::parse("SOCKS5").unwrap()),
            host: "127.0.0.1".into(),
            port: 1080,
            ..Default::default()
        })
        .expect("socks5");
        assert_eq!(s.upstream().kind, Some(UpstreamProxyType::Socks5));

        // 非法：空类型 / 空 host / 端口 0 / 类型非法
        for bad in [
            UpstreamProxyConfig { enabled: true, kind: None, host: "127.0.0.1".into(), port: 1080, ..Default::default() },
            UpstreamProxyConfig { enabled: true, kind: Some(UpstreamProxyType::Http), host: "  ".into(), port: 8080, ..Default::default() },
            UpstreamProxyConfig { enabled: true, kind: Some(UpstreamProxyType::Http), host: "127.0.0.1".into(), port: 0, ..Default::default() },
        ] {
            assert!(s.set_upstream(bad.clone()).is_err(), "should reject {bad:?}");
        }

        // 关闭状态跳过校验
        s.set_upstream(UpstreamProxyConfig::default()).expect("disabled skips validation");
    }

    #[test]
    fn upstream_self_loop_is_rejected_at_save() {
        let t = crate::test_support::unique_dir("config-upstream-selfloop");
        let s = store(&t);
        s.set_port(19997).expect("set listen port");

        // 本机地址 + 与本程序监听端口相同 → 保存被拒，错误可读且带 host:port
        for host in ["127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"] {
            let err = s
                .set_upstream(UpstreamProxyConfig {
                    enabled: true,
                    kind: Some(UpstreamProxyType::Http),
                    host: host.into(),
                    port: 19997,
                    ..Default::default()
                })
                .expect_err("自指上游必须被拒绝");
            let msg = err.to_string();
            assert!(msg.contains("本程序自身"), "host={host} 错误需可读：{msg}");
            assert!(msg.contains("19997"), "host={host} 错误需含端口：{msg}");
        }

        // 端口不同（本机上的其它代理服务）→ 合法上游
        s.set_upstream(UpstreamProxyConfig {
            enabled: true,
            kind: Some(UpstreamProxyType::Http),
            host: "127.0.0.1".into(),
            port: 1080,
            ..Default::default()
        })
        .expect("本机其它端口是合法上游");

        // 外部主机 → 放行
        s.set_upstream(UpstreamProxyConfig {
            enabled: true,
            kind: Some(UpstreamProxyType::Socks5),
            host: "example.com".into(),
            port: 19997,
            ..Default::default()
        })
        .expect("外部主机放行");

        // 本机名（解析后指向本机）同样拦住（初始化解析覆盖非字面量主机名缺口）
        if let Ok(name) = std::env::var("COMPUTERNAME") {
            if !name.is_empty() && crate::netcheck::resolve_host_local(&name) == Some(true) {
                let err = s
                    .set_upstream(UpstreamProxyConfig {
                        enabled: true,
                        kind: Some(UpstreamProxyType::Http),
                        host: name.clone(),
                        port: 19997,
                        ..Default::default()
                    })
                    .expect_err("本机名 + 本程序端口必须被拒绝");
                assert!(
                    err.to_string().contains("本程序自身"),
                    "本机名 {name} 错误需可读：{err}"
                );
            }
        }

        // 关闭状态不拦（保留地址以便再次打开）
        s.set_upstream(UpstreamProxyConfig {
            enabled: false,
            kind: Some(UpstreamProxyType::Http),
            host: "127.0.0.1".into(),
            port: 19997,
            ..Default::default()
        })
        .expect("关闭状态跳过自指校验");
    }

    #[test]
    fn upstream_url_rendering() {
        let t = crate::test_support::unique_dir("config-test");
        let s = store(&t);

        s.set_upstream(UpstreamProxyConfig {
            enabled: true,
            kind: Some(UpstreamProxyType::Http),
            host: "127.0.0.1".into(),
            port: 20122,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.upstream_url().as_deref(), Some("http://127.0.0.1:20122"));

        // 凭据百分号编码
        s.set_upstream(UpstreamProxyConfig {
            enabled: true,
            kind: Some(UpstreamProxyType::Socks5),
            host: "192.0.2.1".into(),
            port: 1080,
            username: "ali@ce".into(),
            password: "p@ss word".into(),
            tls: Default::default(),
        })
        .unwrap();
        assert_eq!(
            s.upstream_url().as_deref(),
            Some("socks5://ali%40ce:p%40ss%20word@192.0.2.1:1080")
        );

        // IPv6 加括号
        s.set_upstream(UpstreamProxyConfig {
            enabled: true,
            kind: Some(UpstreamProxyType::Http),
            host: "::1".into(),
            port: 8080,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.upstream_url().as_deref(), Some("http://[::1]:8080"));

        // 关闭 → None
        s.set_upstream(UpstreamProxyConfig {
            enabled: false,
            kind: Some(UpstreamProxyType::Http),
            host: "127.0.0.1".into(),
            port: 8080,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.upstream_url(), None);
    }

    #[test]
    fn legacy_url_migration() {
        let cases = [
            ("http://127.0.0.1:20122", "http", "127.0.0.1", 20122),
            ("10.0.0.1:7890", "http", "10.0.0.1", 7890),
            ("10.0.0.1", "http", "10.0.0.1", 80),
            ("socks5://127.0.0.1:20122", "socks5", "127.0.0.1", 20122),
            ("socks5h://192.0.2.1:1080", "socks5", "192.0.2.1", 1080),
            ("https://user:pw@192.0.2.1:8443", "https", "192.0.2.1", 8443),
            // 缺端口时按类型补（Go config.go:551-563）：http→80、https→443、socks5→1080。
            ("https://192.0.2.2", "https", "192.0.2.2", 443),
            ("socks5://192.0.2.3", "socks5", "192.0.2.3", 1080),
        ];
        for (raw, kind, host, port) in cases {
            let up = UpstreamProxyConfig::from_legacy_url(raw).expect(raw);
            assert_eq!(up.kind.as_ref().unwrap().as_str(), kind, "{raw}");
            assert_eq!(up.host, host, "{raw}");
            assert_eq!(up.port, port, "{raw}");
            assert!(up.enabled, "{raw}");
        }
        for bad in ["ftp://192.0.2.1:21", "   ", "http://"] {
            assert!(UpstreamProxyConfig::from_legacy_url(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn rejected_save_does_not_write() {
        let t = crate::test_support::unique_dir("config-test");
        let dir: &std::path::Path = &t;
        let s = store(dir);
        let before = std::fs::read_to_string(dir.join("config.json")).unwrap();
        let bad = UpstreamProxyConfig {
            enabled: true,
            kind: None,
            host: "127.0.0.1".into(),
            port: 1080,
            ..Default::default()
        };
        assert!(s.set_upstream(bad).is_err());
        let after = std::fs::read_to_string(dir.join("config.json")).unwrap();
        assert_eq!(before, after, "rejected save must not touch config.json");
    }

    #[test]
    fn port_bounds() {
        let t = crate::test_support::unique_dir("config-test");
        let s = store(&t);
        assert!(s.set_port(65536).is_err());
        assert!(s.set_port(-1).is_err());
        s.set_port(8080).unwrap();
        assert_eq!(s.port(), 8080);
    }

    #[test]
    fn filter_list_crud() {
        let t = crate::test_support::unique_dir("config-test");
        let s = store(&t);
        let before = s.filter_lists().len();
        s.add_filter_list(FilterList {
            name: "test".into(),
            kind: FilterListType::Custom,
            url: "https://example.invalid/list.txt".into(),
            enabled: true,
            trusted: false,
            locales: vec![],
        })
        .unwrap();
        assert_eq!(s.filter_lists().len(), before + 1);
        // 重复 URL 拒绝
        assert!(s.add_filter_list(FilterList {
            name: "dup".into(),
            kind: FilterListType::Custom,
            url: "https://example.invalid/list.txt".into(),
            enabled: true,
            trusted: false,
            locales: vec![],
        }).is_err());
        s.toggle_filter_list("https://example.invalid/list.txt", false).unwrap();
        s.remove_filter_list("https://example.invalid/list.txt").unwrap();
        assert_eq!(s.filter_lists().len(), before);
    }

    #[test]
    fn startup_migrations_write_marker_and_skip_second_run() {
        let t = crate::test_support::unique_dir("config-migrations");
        let s = store(&t);
        assert!(s.first_launch(), "新目录首次加载必须是首启");
        let run = s.run_startup_migrations();
        assert!(run.applied.is_empty(), "首启不应执行迁移");
        assert!(t.join("last_migration").exists(), "首启也要写迁移标记（Go 同款）");
        assert_eq!(
            std::fs::read_to_string(t.join("last_migration")).unwrap().trim(),
            crate::migrations::CONFIG_COMPAT_VERSION
        );

        // 第二次加载不是首启，标记已是当前版本 → 再跑零迁移。
        let store2 = ConfigStore::load_from(&t).expect("reload");
        assert!(!store2.first_launch());
        let run2 = store2.run_startup_migrations();
        assert!(run2.applied.is_empty());
        assert!(run2.failed.is_empty());
    }

    #[test]
    fn startup_migrations_from_old_marker_runs_only_newer() {
        let t = crate::test_support::unique_dir("config-migrations-old");
        let s = store(&t);
        // 模拟 Go 版留下的旧标记：配置已存在但标记是 v0.19.0。
        std::fs::write(t.join("last_migration"), b"v0.19.0").unwrap();
        let store2 = ConfigStore::load_from(&t).expect("reload");
        let run = store2.run_startup_migrations();
        assert_eq!(
            run.applied,
            vec!["v0.21.0", "v0.22.0", "v0.25.0", "v0.26.1", "v0.27.0"]
        );
        // v0.21.0 会把 Zen 列表域名换成 irbis-sh（当前默认值本来就是 irbis-sh，
        // 这里只断言迁移后标记被推进到兼容版本，幂等不再重复迁移）。
        assert_eq!(
            std::fs::read_to_string(t.join("last_migration")).unwrap().trim(),
            crate::migrations::CONFIG_COMPAT_VERSION
        );
        let rerun = store2.run_startup_migrations();
        assert!(rerun.applied.is_empty());
        drop(s);
    }

    /// 缺陷3 口径锁：启动日志"启用列表 N 个"必须＝唯一 URL 数（11），不是条目数（15）。
    ///
    /// 原始配置形状对齐 bigcfg 实测：11 个唯一 URL、15 条启用条目（4 条重复副本），
    /// 另加 3 条禁用重复条目，证明禁用副本不参与"启用列表"计数。
    #[test]
    fn filter_list_count_semantics_lock_unique_urls() {
        let t = crate::test_support::unique_dir("config-count-semantics");
        let s = store(&t);
        // 默认配置自带 56 条内置列表（含 3 条 Dandelion URL）：先清空，口径才可精确断言。
        s.update(|cfg| {
            cfg.filter.filter_lists.clear();
            Ok(())
        })
        .expect("clear lists");
        for i in 0..11u32 {
            push_list(
                &s,
                &format!("https://example.invalid/list-{i}.txt"),
                &format!("list-{i}"),
                true,
                i % 3 == 0,
            );
        }
        for i in 0..4u32 {
            push_list(
                &s,
                &format!("https://example.invalid/list-{i}.txt"),
                "duplicate-enabled",
                true,
                false,
            );
        }
        for i in 5..8u32 {
            push_list(
                &s,
                &format!("https://example.invalid/list-{i}.txt"),
                "duplicate-disabled",
                false,
                false,
            );
        }

        let summary = s.filter_list_summary();
        assert_eq!(summary.entries, 18, "原始条目数 11+4+3");
        assert_eq!(summary.enabled_entries, 15, "启用条目数 11+4（旧日志口径）");
        assert_eq!(summary.enabled_unique_urls, 11, "唯一启用网址数（正确口径）");
        assert_eq!(summary.unique_urls, 11);
        assert_eq!(summary.duplicate_entries, 7);
        assert_eq!(summary.duplicate_enabled_entries, 4);

        // 读取层去重后：装载/展示口径＝11 条，启动日志因此显示"启用列表 11 个"。
        let deduped = s.filter_lists();
        assert_eq!(deduped.len(), 11);
        assert_eq!(
            deduped.iter().filter(|l| l.enabled).count(),
            11,
            "启动日志计数必须＝11（不是 15/17/18）"
        );
        // trusted 取并集：list-5 首条 false + 禁用副本 false → 仍是 false；
        // list-0 首条 i%3==0 → true，重复副本 false → 合并后仍 true。
        assert!(deduped.iter().any(|l| l.url.ends_with("list-0.txt") && l.trusted));
        assert!(deduped.iter().any(|l| l.url.ends_with("list-5.txt") && !l.trusted));

        // 去重不得改变"启用的 URL 集合"（规则集装载等价，不因去重增删列表）。
        use std::collections::BTreeSet;
        let raw = s.snapshot();
        let before: BTreeSet<&str> = raw
            .filter
            .filter_lists
            .iter()
            .filter(|l| l.enabled)
            .map(|l| l.url.as_str())
            .collect();
        let after: BTreeSet<&str> = deduped
            .iter()
            .filter(|l| l.enabled)
            .map(|l| l.url.as_str())
            .collect();
        assert_eq!(before, after, "去重前后启用 URL 集合必须一致");
    }

    /// 缺陷2：配置里已存在迁移要新增的 URL、且缺 `last_migration` 时，
    /// 迁移必须幂等（不报 ERROR、只落盘一次），跑两次后 config.json 字节/哈希不变。
    #[test]
    fn migrations_are_idempotent_with_duplicate_list_url() {
        const DANDELION: &str =
            "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/LegitimateURLShortener.txt";
        let t = crate::test_support::unique_dir("config-migrate-idempotent");
        let s = store(&t);
        // 默认配置自带 56 条内置列表（含 3 条 Dandelion URL）：先清空，避免干扰"重复条目"断言。
        s.update(|cfg| {
            cfg.filter.filter_lists.clear();
            Ok(())
        })
        .expect("clear lists");
        push_list(&s, DANDELION, "DandelionSprout URL Shortener", true, false);
        // 再放一条同 URL 的重复条目：覆盖"列表 URL 重复"场景。
        push_list(&s, DANDELION, "duplicate", true, false);
        drop(s);

        // 模拟 Go 版旧配置：config.json 存在但没有 last_migration 标记（全量重放）。
        let store2 = ConfigStore::load_from(&t).expect("reload");
        assert!(!store2.first_launch());
        assert!(!t.join("last_migration").exists());

        let run = store2.run_startup_migrations();
        assert!(
            run.failed.is_empty(),
            "重复 URL 不得再让迁移失败（改前这里必有 v0.3.0 ERROR）: {:?}",
            run.failed
        );
        assert!(
            run.applied.iter().any(|v| *v == "v0.3.0"),
            "v0.3.0 应以幂等成功计入 applied: {:?}",
            run.applied
        );
        let bytes1 = std::fs::read(t.join("config.json")).expect("read config");

        let run2 = store2.run_startup_migrations();
        assert!(run2.applied.is_empty(), "第二次迁移必须零执行（幂等）");
        assert!(run2.failed.is_empty());
        let bytes2 = std::fs::read(t.join("config.json")).expect("read config");
        assert_eq!(
            stable_hash(&bytes1),
            stable_hash(&bytes2),
            "跑两次迁移后配置哈希必须不变"
        );
        assert_eq!(bytes1, bytes2, "跑两次迁移后配置字节必须相同");

        // 迁移落盘不得把读取层去重写进配置：重复条目仍原样保留。
        let raw_after = store2.snapshot();
        assert_eq!(
            raw_after
                .filter
                .filter_lists
                .iter()
                .filter(|l| l.url == DANDELION)
                .count(),
            2,
            "迁移不得写回去重结果（重复条目保留原样）"
        );
    }

    #[test]
    fn unknown_fields_survive_save() {
        let t = crate::test_support::unique_dir("config-unknown-fields");
        std::fs::create_dir_all(&t).unwrap();
        // 模拟未来版本/Go 新版配置里本版本不认识的键：根、filter 子对象、filterLists 元素。
        let raw = r#"{
            "futureRootKey": {"a": 1},
            "filter": {
                "futureFilterKey": "keep-me",
                "filterLists": [
                    {"name": "x", "type": "ads", "url": "https://x.test/a.txt", "enabled": true, "futureListKey": 42}
                ]
            },
            "updatePolicy": "disabled",
            "locale": "zh-CN"
        }"#;
        std::fs::write(t.join("config.json"), raw.as_bytes()).unwrap();
        let store = ConfigStore::load_from(&t).expect("load");
        // 触发一次落盘（改任何字段）。
        store.set_locale("en-US".to_string()).expect("set locale");
        let written = std::fs::read_to_string(t.join("config.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&written).unwrap();
        assert_eq!(value["futureRootKey"]["a"], 1, "根级未知键必须保留: {written}");
        assert_eq!(
            value["filter"]["futureFilterKey"], "keep-me",
            "filter 子对象未知键必须保留: {written}"
        );
        let list = &value["filter"]["filterLists"][0];
        assert_eq!(list["futureListKey"], 42, "filterLists 元素未知键必须保留: {written}");
        // 已知字段仍按新值写入（不是只保留旧文件）。
        assert_eq!(value["locale"], "en-US");
    }

    #[test]
    fn unknown_fields_survive_migration_save() {
        let t = crate::test_support::unique_dir("config-unknown-migration");
        std::fs::create_dir_all(&t).unwrap();
        let raw = r#"{
            "futureRootKey": "keep",
            "filter": {"filterLists": []},
            "updatePolicy": "automatic"
        }"#;
        std::fs::write(t.join("config.json"), raw.as_bytes()).unwrap();
        std::fs::write(t.join("last_migration"), b"v0.13.0").unwrap();
        let store = ConfigStore::load_from(&t).expect("load");
        let run = store.run_startup_migrations();
        assert!(!run.applied.is_empty(), "v0.13 之后应有迁移执行");
        let written = std::fs::read_to_string(t.join("config.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&written).unwrap();
        assert_eq!(value["futureRootKey"], "keep", "迁移落盘不得丢未知键: {written}");
    }

    #[test]
    fn migration_marker_is_never_downgraded() {
        let t = crate::test_support::unique_dir("config-marker-future");
        std::fs::create_dir_all(&t).unwrap();
        std::fs::write(t.join("config.json"), b"{\"updatePolicy\":\"automatic\"}").unwrap();
        // 上游未来版本（比本移植兼容版本新）留下的标记。
        std::fs::write(t.join("last_migration"), b"v0.30.0").unwrap();
        let store = ConfigStore::load_from(&t).expect("load");
        let run = store.run_startup_migrations();
        assert!(run.parsed);
        assert!(run.applied.is_empty(), "未来标记不应触发迁移");
        assert_eq!(
            std::fs::read_to_string(t.join("last_migration")).unwrap().trim(),
            "v0.30.0",
            "未来标记不得被降级为兼容版本"
        );
    }

    #[test]
    fn migration_marker_not_written_when_unparseable() {
        let t = crate::test_support::unique_dir("config-marker-bad");
        std::fs::create_dir_all(&t).unwrap();
        std::fs::write(t.join("config.json"), b"{\"updatePolicy\":\"automatic\"}").unwrap();
        std::fs::write(t.join("last_migration"), b"development").unwrap();
        let store = ConfigStore::load_from(&t).expect("load");
        let run = store.run_startup_migrations();
        assert!(!run.parsed, "非法标记必须整轮跳过");
        assert!(run.applied.is_empty());
        assert_eq!(
            std::fs::read_to_string(t.join("last_migration")).unwrap(),
            "development",
            "标记解析失败时不得覆盖（Go migrations.go:428-432 直接 return）"
        );
    }

    #[test]
    fn legacy_my_rules_are_copied_by_v016_migration_not_by_load() {
        let t = crate::test_support::unique_dir("config-my-rules-v016");
        std::fs::create_dir_all(&t).unwrap();
        std::fs::write(
            t.join("config.json"),
            br#"{"filter":{"myRules":["||legacy.test^"],"rules":[],"filterLists":[]},"updatePolicy":"automatic"}"#,
        )
        .unwrap();
        std::fs::write(t.join("last_migration"), b"v0.13.0").unwrap();
        let store = ConfigStore::load_from(&t).expect("load");
        // 加载阶段不再静默合并（P1）：rules 仍为空、myRules 保留。
        let before = store.snapshot();
        assert!(before.filter.rules.is_empty(), "load 不得提前合并 myRules");
        assert_eq!(before.filter.my_rules, vec!["||legacy.test^".to_string()]);

        let run = store.run_startup_migrations();
        assert!(run.applied.iter().any(|v| *v == "v0.16.0"), "{:?}", run.applied);
        let after = store.snapshot();
        assert_eq!(
            after.filter.rules,
            vec!["||legacy.test^".to_string()],
            "v0.16.0 迁移必须把 myRules 复制进 rules（Go migrations.go:253-260）"
        );
        assert_eq!(after.filter.my_rules.len(), 1, "Go v0.16.0 不清空 myRules");
    }

    #[test]
    fn export_only_custom_filter_lists_as_pretty_json() {
        let t = crate::test_support::unique_dir("config-export-lists");
        let store = ConfigStore::load_from(&t).expect("load");
        store
            .add_filter_list(FilterList {
                name: "我的列表".into(),
                kind: FilterListType::Custom,
                url: "https://example.test/custom.txt".into(),
                enabled: true,
                trusted: true,
                locales: Vec::new(),
            })
            .expect("add custom");
        // 内置列表（general）不应出现在导出结果里。
        store
            .add_filter_list(FilterList {
                name: "内置".into(),
                kind: FilterListType::General,
                url: "https://example.test/general.txt".into(),
                enabled: true,
                trusted: false,
                locales: Vec::new(),
            })
            .expect("add general");

        let json = store.export_custom_filter_lists().expect("export");
        assert!(json.contains("\n  "), "必须是 pretty JSON（对齐 Go MarshalIndent）");
        let parsed: Vec<FilterList> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].kind, FilterListType::Custom);
        assert_eq!(parsed[0].url, "https://example.test/custom.txt");
    }

    #[test]
    fn export_without_custom_lists_is_error() {
        let t = crate::test_support::unique_dir("config-export-empty");
        let store = ConfigStore::load_from(&t).expect("load");
        let err = store.export_custom_filter_lists().unwrap_err();
        assert!(err.to_string().contains("no custom filter lists to export"), "{err}");
    }

    #[test]
    fn import_custom_filter_lists_dedupes_by_url() {
        let t = crate::test_support::unique_dir("config-import-lists");
        let store = ConfigStore::load_from(&t).expect("load");
        let json = r#"[
          {"name":"A","type":"custom","url":"https://example.test/a.txt","enabled":true},
          {"name":"A 重复","type":"custom","url":"https://example.test/a.txt","enabled":false},
          {"name":"空 URL","type":"custom","url":"   ","enabled":true},
          {"name":"B","type":"custom","url":"https://example.test/b.txt","enabled":true}
        ]"#;
        let added = store.import_custom_filter_lists(json).expect("import");
        assert_eq!(added, 2, "重复 URL 与空 URL 应被跳过");
        let lists = store.filter_lists();
        assert!(lists.iter().any(|l| l.url == "https://example.test/a.txt"));
        assert!(lists.iter().any(|l| l.url == "https://example.test/b.txt"));
        // 再次导入同一批：全部已存在，新增 0。
        let added_again = store.import_custom_filter_lists(json).expect("import again");
        assert_eq!(added_again, 0);
    }

    #[test]
    fn import_rejects_bad_or_empty_json() {
        let t = crate::test_support::unique_dir("config-import-bad");
        let store = ConfigStore::load_from(&t).expect("load");
        let err = store.import_custom_filter_lists("not json").unwrap_err();
        assert!(err.to_string().contains("incorrect filter lists format"), "{err}");
        let err = store.import_custom_filter_lists("[]").unwrap_err();
        assert!(err.to_string().contains("no custom filter lists to import"), "{err}");
    }

    // --- P6 配置能力（见 docs/CONFIG_CAPABILITIES.md） ---

    /// `ZEN_UPSTREAM_PROXY` 必须优先于应用设置（Go `upstreamchain.go:47/118-126`）。
    ///
    /// 环境变量是进程级全局状态：本 crate 其它用例都不读 `ZEN_UPSTREAM_PROXY`，
    /// 且本函数内串行 set/remove，收尾清理（先例：`paths.rs` 的 env 用例合并写法）。
    #[test]
    fn upstream_resolution_env_wins_over_config() {
        std::env::remove_var(UPSTREAM_PROXY_ENV);
        let t = crate::test_support::unique_dir("config-upstream-resolve");
        let s = store(&t);

        // 1) 都未配置 → default
        assert_eq!(
            s.resolve_upstream(),
            ResolvedUpstream {
                value: None,
                source: UpstreamSource::Default
            }
        );

        // 2) 只有配置 → config
        s.set_upstream(UpstreamProxyConfig {
            enabled: true,
            kind: Some(UpstreamProxyType::Http),
            host: "192.0.2.10".into(),
            port: 8080,
            ..Default::default()
        })
        .expect("set upstream");
        assert_eq!(
            s.resolve_upstream(),
            ResolvedUpstream {
                value: Some("http://192.0.2.10:8080".to_string()),
                source: UpstreamSource::Config
            }
        );

        // 3) env 非空即赢（即使配置已启用）
        std::env::set_var(UPSTREAM_PROXY_ENV, "socks5://10.9.9.9:1080");
        assert_eq!(
            s.resolve_upstream(),
            ResolvedUpstream {
                value: Some("socks5://10.9.9.9:1080".to_string()),
                source: UpstreamSource::Env
            }
        );

        // 4) 空白 env 视作未设置（Go strings.TrimSpace(v) != ""）
        std::env::set_var(UPSTREAM_PROXY_ENV, "   ");
        assert_eq!(s.resolve_upstream().source, UpstreamSource::Config);

        // 5) 非法 env 也不回退配置（Go：解析失败只告警，本次不启用上游）
        std::env::set_var(UPSTREAM_PROXY_ENV, "ftp://10.9.9.9");
        let resolved = s.resolve_upstream();
        assert_eq!(resolved.source, UpstreamSource::Env);
        assert_eq!(resolved.value.as_deref(), Some("ftp://10.9.9.9"));

        std::env::remove_var(UPSTREAM_PROXY_ENV);
    }

    /// `filter.filterUpdateIntervalHours`：缺省/非正 → 默认 2h（用户令 m01156）；正值原样（不夹紧）。
    #[test]
    fn filter_update_interval_default_and_explicit() {
        let t = crate::test_support::unique_dir("config-filter-interval");
        let s = store(&t);

        let got = s.filter_update_interval();
        assert_eq!(
            (got.hours, got.source),
            (
                DEFAULT_FILTER_UPDATE_INTERVAL_HOURS,
                ConfigValueSource::Default
            ),
            "老配置缺字段（=0）必须回落默认"
        );

        // 显式正值原样生效，且落盘后重新加载仍是它（新字段能读老配置；老字段不丢）。
        for hours in [1, 3, 24] {
            s.update(|c| {
                c.filter.update_interval_hours = hours;
                Ok(())
            })
            .expect("update interval");
            let got = s.filter_update_interval();
            assert_eq!((got.hours, got.source), (hours, ConfigValueSource::Config), "hours={hours}");
            let reloaded = store(&t);
            assert_eq!(reloaded.filter_update_interval().hours, hours, "落盘后回读 hours={hours}");
            let raw = std::fs::read_to_string(t.join("config.json")).expect("read config");
            assert!(
                // 落盘是紧凑 JSON（`save_locked` 用 `serde_json::to_vec`），键名对齐 Go。
                raw.contains(&format!("\"filterUpdateIntervalHours\":{hours}")),
                "应写成 camelCase 键：{raw}"
            );
        }

        // 非正值按 Go 语义回落默认（Go config.go:262 `<= 0`），不是夹紧——正数永不被改写。
        for bad in [0, -2] {
            s.update(|c| {
                c.filter.update_interval_hours = bad;
                Ok(())
            })
            .expect("update interval");
            let got = s.filter_update_interval();
            assert_eq!(got.hours, DEFAULT_FILTER_UPDATE_INTERVAL_HOURS, "raw={bad}");
            assert_eq!(got.source, ConfigValueSource::Default, "raw={bad}");
        }
    }

    /// 旧 `upstream-proxy.txt`：成功导入 → 值落盘、文件改名 `.migrated`（Go app.go:191-197）。
    #[test]
    fn legacy_upstream_file_imports_and_renames() {
        let t = crate::test_support::unique_dir("config-legacy-upstream");
        std::fs::create_dir_all(&t).expect("mkdir");
        // 带 UTF-8 BOM 与首尾空白：Go 用 TrimPrefix("\ufeff") + TrimSpace。
        std::fs::write(t.join("upstream-proxy.txt"), "\u{feff} socks5://10.1.2.3:1080 \r\n")
            .expect("write legacy");
        let s = store(&t);
        let result = s.import_legacy_upstream_file(&t);
        assert!(
            matches!(result, LegacyUpstreamImport::Imported { renamed: true, .. }),
            "{result:?}"
        );
        let up = s.upstream();
        assert!(up.enabled);
        assert_eq!(up.kind, Some(UpstreamProxyType::Socks5));
        assert_eq!((up.host.as_str(), up.port), ("10.1.2.3", 1080));
        assert!(!t.join("upstream-proxy.txt").exists(), "成功后原文件必须改名");
        assert!(t.join("upstream-proxy.txt.migrated").exists(), "应改名为 .migrated");
        // 配置已落盘：重新加载仍是该上游（下次启动不会丢）。
        assert_eq!(
            store(&t).upstream_url().as_deref(),
            Some("socks5://10.1.2.3:1080")
        );
        // 第二次启动：文件已改名 → NotFound，不重复导入也不误报。
        assert_eq!(
            s.import_legacy_upstream_file(&t),
            LegacyUpstreamImport::NotFound
        );
    }

    /// 旧 `upstream-proxy.txt` 与设置冲突：**设置优先**，不导入、不改名（Go app.go:187-190）。
    #[test]
    fn legacy_upstream_file_settings_win() {
        let t = crate::test_support::unique_dir("config-legacy-conflict");
        std::fs::create_dir_all(&t).expect("mkdir");
        std::fs::write(t.join("upstream-proxy.txt"), "10.9.9.9:7890").expect("write legacy");
        let s = store(&t);
        s.set_upstream(UpstreamProxyConfig {
            enabled: true,
            kind: Some(UpstreamProxyType::Http),
            host: "192.0.2.44".into(),
            port: 8081,
            ..Default::default()
        })
        .expect("set upstream");

        assert_eq!(
            s.import_legacy_upstream_file(&t),
            LegacyUpstreamImport::SettingsWin
        );
        assert_eq!(s.upstream().host, "192.0.2.44", "设置必须赢");
        assert_eq!(s.upstream().port, 8081);
        assert!(t.join("upstream-proxy.txt").exists(), "冲突时不改名");
    }

    /// 旧文件内容非法/为空：不写配置、不改名、不阻断（Go app.go:182-185/191）。
    #[test]
    fn legacy_upstream_file_invalid_or_empty_is_kept() {
        let t = crate::test_support::unique_dir("config-legacy-invalid");
        std::fs::create_dir_all(&t).expect("mkdir");
        let s = store(&t);

        // 与 Go 一致：先 TrimPrefix(BOM) 再 TrimSpace，所以只有"前导 BOM + 空白"算空。
        // （尾随 U+FEFF 不在 Unicode White_Space 里，Go 的 TrimSpace 也不会去掉它。）
        std::fs::write(t.join("upstream-proxy.txt"), "\u{feff}  \r\n\t").expect("write empty");
        assert_eq!(
            s.import_legacy_upstream_file(&t),
            LegacyUpstreamImport::Empty
        );
        assert!(t.join("upstream-proxy.txt").exists(), "空内容不改名");

        std::fs::write(t.join("upstream-proxy.txt"), "ftp://192.0.2.1:21").expect("write invalid");
        let result = s.import_legacy_upstream_file(&t);
        assert!(matches!(result, LegacyUpstreamImport::Failed { .. }), "{result:?}");
        assert!(!s.upstream().enabled, "非法值不得写入配置");
        assert!(t.join("upstream-proxy.txt").exists(), "失败后文件保留，下次可重试");
    }

    /// `--port` 只做运行时覆盖，不得改写配置文件（2026-12-09 P0）。
    ///
    /// 事故链：`zen-gui\src\main.rs:377-382` 原本走 `set_port` → `update` →
    /// `save_locked` 整份落盘，于是 `--headless --port 18899` 会把用户配置的
    /// `proxy.port` 改掉并重序列化（连带新增 `ui` 段）；若 `last_migration`
    /// 缺失还会重放 Go 迁移（v0.16.0 清空 `filter.rules`、v0.18.0 追加列表）。
    #[test]
    fn runtime_port_override_does_not_write_config_file() {
        let t = crate::test_support::unique_dir("config-runtime-port");
        std::fs::create_dir_all(&t).expect("mkdir");
        // 真实用户配置形状：`filter` 下 9 条自定义规则、端口 4512（其余取默认配置）。
        let mut value: serde_json::Value =
            serde_json::from_str(DEFAULT_CONFIG_JSON).expect("default config");
        value["filter"]["rules"] = serde_json::json!([
            "example.com##.ad",
            "example.com#@#.ad",
            "example.com#?#div:has(.ad)",
            "example.com$$script[tag-content=\"ad\"]",
            "||ads.example^",
            "example.com#%#//scriptlet('abort-on-property-read', 'ads')",
            "example.com#@%#//scriptlet('abort-on-property-read', 'ads')",
            "! comment-like rule",
            "example.com##+js(nowebrtc)"
        ]);
        value["proxy"]["port"] = serde_json::json!(4512);
        let fixture = serde_json::to_vec_pretty(&value).expect("serialize fixture");
        std::fs::write(t.join("config.json"), &fixture).expect("write fixture");

        let s = store(&t);
        assert_eq!(s.snapshot().filter.rules.len(), 9);

        s.set_runtime_port(18899).expect("set runtime port");
        assert_eq!(s.port(), 18899, "生效值＝命令行端口");
        assert_eq!(s.snapshot().proxy.port, 18899, "快照（界面）显示生效端口");
        assert_eq!(s.snapshot().filter.rules.len(), 9, "自定义规则条数不变");

        // 门禁判据（P0 验收）：配置文件逐字节不变。
        assert_eq!(
            std::fs::read(t.join("config.json")).expect("read back"),
            fixture,
            "运行时端口覆盖不得写配置文件"
        );

        // 新进程重新加载：磁盘值未被污染。
        let reloaded = store(&t);
        assert_eq!(reloaded.port(), 4512);
        assert_eq!(reloaded.snapshot().filter.rules.len(), 9);

        // UI 显式设置仍持久化（区分"运行时覆盖"与"用户设置"）。
        s.set_port(4513).expect("persist port");
        let persisted: serde_json::Value = serde_json::from_slice(
            &std::fs::read(t.join("config.json")).expect("read persisted"),
        )
        .expect("parse persisted");
        assert_eq!(persisted["proxy"]["port"], 4513, "显式设置必须落盘");
        assert_eq!(s.snapshot().filter.rules.len(), 9, "落盘不得丢规则");
    }

    /// 越界端口只报错、不生效、不写盘。
    #[test]
    fn runtime_port_override_rejects_out_of_range_without_writing() {
        let t = crate::test_support::unique_dir("config-runtime-port-bad");
        std::fs::create_dir_all(&t).expect("mkdir");
        let s = store(&t);
        let before = std::fs::read(t.join("config.json")).expect("read");
        assert!(s.set_runtime_port(-1).is_err());
        assert!(s.set_runtime_port(65536).is_err());
        assert_eq!(s.port(), s.snapshot().proxy.port, "非法值不得生效");
        assert_eq!(
            std::fs::read(t.join("config.json")).expect("read"),
            before,
            "非法值不得写盘"
        );
    }

    // ------------------------------------------------------------------
    // Go 原版配置导入（2026-12-13）
    // ------------------------------------------------------------------

    /// 真实 Go 配置样本（已裁剪敏感值，保留字段形态：7 类列表、null locales、
    /// `\u0026` 转义 URL、myRules/rules、ignoredHosts、routing、upstream）。
    const GO_CONFIG_FIXTURE: &str = include_str!("../tests/fixtures/go-config-sample.json");

    fn convert_fixture() -> (Config, Vec<String>) {
        let value: serde_json::Value =
            serde_json::from_str(GO_CONFIG_FIXTURE).expect("fixture must be valid JSON");
        convert_go_config(&value)
    }

    #[test]
    fn go_config_import_maps_all_known_fields() {
        let (cfg, warnings) = convert_fixture();
        assert!(
            warnings.is_empty(),
            "真实样本不应产生告警：{warnings:?}"
        );

        // filter.filterLists：7 条全部保留（含禁用项），顺序不变，类型逐条映射。
        assert_eq!(cfg.filter.filter_lists.len(), 7);
        let lists = &cfg.filter.filter_lists;
        assert_eq!(lists[0].name, "AdGuard Ads");
        assert_eq!(lists[0].kind, FilterListType::Ads);
        assert!(lists[0].enabled && lists[0].trusted);
        assert!(lists[1].locales == vec!["zh-CN".to_string()]);
        assert_eq!(lists[1].kind, FilterListType::Regional);
        assert!(!lists[2].enabled, "禁用项必须原样保留");
        // URL 原样保留：JSON 的 \u0026 解码成 &，不得被改写/截断。
        assert_eq!(
            lists[2].url,
            "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext"
        );
        assert_eq!(lists[3].kind, FilterListType::Privacy);
        assert_eq!(lists[4].kind, FilterListType::Custom);
        assert_eq!(lists[5].kind, FilterListType::Malware);
        assert_eq!(lists[6].kind, FilterListType::DigitalWellbeing);
        assert!(lists.iter().all(|list| !list.locales.contains(&String::new())));

        // 规则与弃用字段。
        assert_eq!(cfg.filter.my_rules, vec!["||ads.example.com^".to_string()]);
        assert_eq!(cfg.filter.rules.len(), 3);
        assert_eq!(cfg.filter.rules[1], "||tracker.example.net^$third-party");
        // Go 样本没有 assetPort / filterUpdateIntervalHours：应保持 Rust 默认值。
        assert_eq!(cfg.filter.asset_port, Config::default().filter.asset_port);
        assert_eq!(
            cfg.filter.update_interval_hours,
            Config::default().filter.update_interval_hours
        );

        // proxy。
        assert_eq!(cfg.proxy.port, 4512);
        assert_eq!(cfg.proxy.pac_port, 4513);
        assert_eq!(
            cfg.proxy.ignored_hosts,
            vec!["microsoft.com".to_string(), "taobao.com".to_string()]
        );
        assert_eq!(cfg.proxy.routing.mode, RoutingMode::Blocklist);
        assert_eq!(cfg.proxy.routing.app_paths.len(), 2);
        assert_eq!(
            cfg.proxy.routing.app_paths[0],
            "C:\\Program Files\\WeChat\\WeChat.exe"
        );
        assert!(cfg.proxy.upstream.enabled);
        assert_eq!(cfg.proxy.upstream.kind, Some(UpstreamProxyType::Http));
        assert_eq!(cfg.proxy.upstream.host, "127.0.0.1");
        assert_eq!(cfg.proxy.upstream.port, 20122);
        assert!(cfg.proxy.upstream.username.is_empty());

        // 根级。
        assert!(cfg.certmanager.ca_installed);
        assert_eq!(cfg.update_policy, UpdatePolicy::Disabled);
        assert_eq!(cfg.locale, "zh-CN");
    }

    /// 真机校验（默认忽略，避免普通测试依赖本机 Go 安装）：
    /// `ZEN_REAL_GO_CONFIG=<config.json 路径> zen-core 测试二进制 --ignored real_go_config`
    ///
    /// 读**用户真实 Go 配置**，断言能转换、Go 文件逐字节不变，并打印摘要供报告引用。
    #[test]
    #[ignore]
    fn real_go_config_file_converts_read_only() {
        let Ok(path) = std::env::var("ZEN_REAL_GO_CONFIG") else {
            eprintln!("ZEN_REAL_GO_CONFIG 未设置，跳过");
            return;
        };
        let path = Path::new(&path);
        let before = std::fs::read(path).expect("读取真实 Go 配置失败");
        let GoConfigRead::Loaded(loaded) = read_go_config(path) else {
            panic!("真实 Go 配置不能转换：{}", path.display());
        };
        println!(
            "REAL_GO_CONFIG={} lists={} enabled={} rules={} warnings={:?}",
            path.display(),
            loaded.filter_lists,
            loaded.enabled_filter_lists,
            loaded.rules,
            loaded.warnings
        );
        assert!(loaded.filter_lists > 0, "真实 Go 配置应有过滤列表");
        assert!(loaded.config.proxy.port > 0, "真实 Go 配置应有代理端口");
        assert_eq!(
            std::fs::read(path).expect("复读真实 Go 配置失败"),
            before,
            "读取不得修改 Go 配置字节"
        );
    }

    #[test]
    fn go_config_import_tolerates_missing_fields() {
        let (cfg, warnings) = convert_go_config(&serde_json::json!({}));
        assert!(warnings.is_empty(), "全缺字段不该有告警：{warnings:?}");
        assert_eq!(
            serde_json::to_value(&cfg).expect("serialize"),
            serde_json::to_value(Config::default()).expect("serialize default"),
            "缺字段必须逐项落回 Rust 默认值"
        );
    }

    #[test]
    fn go_config_import_ignores_unknown_fields_with_one_warning() {
        let json = r#"{
            "filter": {
                "filterLists": [{
                    "name": "x",
                    "type": "general",
                    "url": "https://example.com/x.txt",
                    "enabled": true,
                    "trusted": false,
                    "locales": null,
                    "futureField": 1
                }],
                "futureList": []
            },
            "proxy": {"port": 1, "futureProxy": {"a": 1}},
            "futureRoot": true
        }"#;
        let value: serde_json::Value = serde_json::from_str(json).expect("json");
        let (cfg, warnings) = convert_go_config(&value);
        assert_eq!(cfg.filter.filter_lists.len(), 1, "未知字段不得影响已知字段");
        assert_eq!(
            warnings.len(),
            1,
            "未知字段必须汇总成一条告警（防刷屏）：{warnings:?}"
        );
        for path in [
            "futureRoot",
            "filter.futureList",
            "proxy.futureProxy",
            "futureField",
        ] {
            assert!(
                warnings[0].contains(path),
                "告警缺少未知字段路径 {path}：{}",
                warnings[0]
            );
        }
    }

    #[test]
    fn go_config_import_tolerates_wrong_types() {
        let json = r#"{
            "filter": {
                "filterLists": [
                    {
                        "name": 123,
                        "type": "not-a-type",
                        "url": "https://example.com/a.txt",
                        "enabled": "yes",
                        "trusted": true,
                        "locales": "zh-CN"
                    },
                    "not-an-object",
                    {
                        "name": "ok",
                        "type": "custom",
                        "url": "https://example.com/b.txt",
                        "enabled": true,
                        "locales": ["zh-CN", 5]
                    }
                ],
                "myRules": {"bad": true},
                "rules": [1, "||ok^"],
                "assetPort": "80"
            },
            "certmanager": {"caInstalled": "true"},
            "proxy": {
                "port": "4512",
                "upstream": {"type": "socks9", "port": 70000}
            },
            "updatePolicy": "sometimes",
            "locale": 1
        }"#;
        let value: serde_json::Value = serde_json::from_str(json).expect("json");
        let (cfg, warnings) = convert_go_config(&value);

        // 类型不符：该字段用默认值，其余字段照常读，绝不 panic。
        assert_eq!(cfg.filter.filter_lists.len(), 2, "非对象条目应被跳过");
        assert_eq!(cfg.filter.filter_lists[0].kind, FilterListType::General);
        assert!(cfg.filter.filter_lists[0].name.is_empty(), "数字名字按缺失");
        assert_eq!(cfg.filter.filter_lists[1].locales, vec!["zh-CN".to_string()]);
        assert!(cfg.filter.my_rules.is_empty());
        assert_eq!(cfg.filter.rules, vec!["||ok^".to_string()]);
        assert_eq!(cfg.filter.asset_port, Config::default().filter.asset_port);
        assert!(!cfg.certmanager.ca_installed);
        assert_eq!(cfg.proxy.port, Config::default().proxy.port);
        assert_eq!(cfg.proxy.upstream.kind, None, "未知上游类型按未配置");
        assert_eq!(cfg.proxy.upstream.port, 0, "越界端口按 0");
        assert!(cfg.locale.is_empty(), "数字 locale 按缺失");

        // 告警必须覆盖每一处容错，不许静默吞掉。
        let joined = warnings.join(" | ");
        for needle in [
            "filter.filterLists[0].name",
            "filter.filterLists[0].enabled",
            "filter.filterLists[2].locales[1]",
            "filter.myRules",
            "filter.rules[0]",
            "filter.assetPort",
            "certmanager.caInstalled",
            "proxy.port",
            "proxy.upstream.type",
            "proxy.upstream.port",
            "updatePolicy",
            "locale",
            "filter.filterLists[1]",
        ] {
            assert!(joined.contains(needle), "缺少告警 {needle}：{joined}");
        }
        assert!(joined.contains("not-a-type"), "未知枚举值要点名原值");
        assert!(joined.contains("sometimes"), "未知 updatePolicy 要点名原值");
    }

    #[test]
    fn go_config_import_handles_empty_lists() {
        let value: serde_json::Value = serde_json::from_str(
            r#"{"filter":{"filterLists":[],"myRules":null,"rules":[]},"proxy":{"ignoredHosts":null}}"#,
        )
        .expect("json");
        let (cfg, warnings) = convert_go_config(&value);
        assert!(cfg.filter.filter_lists.is_empty());
        assert!(cfg.filter.my_rules.is_empty());
        assert!(cfg.filter.rules.is_empty());
        assert!(cfg.proxy.ignored_hosts.is_empty());
        assert!(warnings.is_empty(), "空列表/null 是合法形态：{warnings:?}");
    }

    #[test]
    fn go_config_file_read_is_read_only_and_tolerates_bom() {
        let t = crate::test_support::unique_dir("config-go-read");
        let go_dir = t.join("go-config");
        std::fs::create_dir_all(&go_dir).expect("mkdir");
        let go = go_dir.join("config.json");
        std::fs::write(&go, GO_CONFIG_FIXTURE).expect("write go fixture");
        let before = std::fs::read(&go).expect("read go");
        let GoConfigRead::Loaded(loaded) = read_go_config(&go) else {
            panic!("fixture 必须能导入");
        };
        assert_eq!(loaded.filter_lists, 7);
        assert_eq!(loaded.enabled_filter_lists, 5);
        assert_eq!(loaded.rules, 3);
        assert_eq!(loaded.config.proxy.port, 4512);
        assert_eq!(
            std::fs::read(&go).expect("read go after"),
            before,
            "读取 Go 配置不得修改其字节"
        );

        // 手改文件带 UTF-8 BOM 也要能读。
        let bom = t.join("bom.json");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(GO_CONFIG_FIXTURE.as_bytes());
        std::fs::write(&bom, &bytes).expect("write bom");
        assert!(matches!(read_go_config(&bom), GoConfigRead::Loaded(_)));

        // 不存在 → NotFound（不是错误）；非法 JSON → Failed（回退默认，不 panic）。
        assert!(matches!(
            read_go_config(&t.join("missing.json")),
            GoConfigRead::NotFound
        ));
        let bad = t.join("bad.json");
        std::fs::write(&bad, "{ not json").expect("write bad");
        assert!(matches!(read_go_config(&bad), GoConfigRead::Failed(_)));

        // 根节点不是对象也不能 panic。
        let array = t.join("array.json");
        std::fs::write(&array, "[1,2,3]").expect("write array");
        let GoConfigRead::Loaded(loaded) = read_go_config(&array) else {
            panic!("数组根节点应回退空配置而不是失败");
        };
        assert!(loaded.config.filter.filter_lists.is_empty());
        assert!(loaded.warnings.iter().any(|w| w.contains("根节点期望对象")));
    }

    #[test]
    fn first_launch_imports_go_config_and_never_writes_go_file() {
        let t = crate::test_support::unique_dir("config-go-import");
        let go_dir = t.join("go-config");
        std::fs::create_dir_all(&go_dir).expect("mkdir");
        let go = go_dir.join("config.json");
        std::fs::write(&go, GO_CONFIG_FIXTURE).expect("write go fixture");
        std::fs::write(go_dir.join("last_migration"), "v3.2.3").expect("write marker");
        let go_bytes = std::fs::read(&go).expect("read go");

        let local = t.join("local");
        let s = ConfigStore::load_with_go_import(&local, Some(&go)).expect("load with import");
        assert!(!s.first_launch(), "导入成功后不应触发新装引导");
        assert_eq!(s.snapshot().filter.filter_lists.len(), 7);
        assert_eq!(s.port(), 4512);
        assert_eq!(
            std::fs::read(&go).expect("read go after"),
            go_bytes,
            "导入后 Go 原版配置必须逐字节不变"
        );

        // 本地配置写到自己的目录（含 Go 侧端口与 7 条列表）。
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(local.join("config.json")).expect("read local"))
                .expect("parse local");
        assert_eq!(written["proxy"]["port"], 4512);
        assert_eq!(written["filter"]["filterLists"].as_array().map(Vec::len), Some(7));
        // 迁移标记写成本程序的当前兼容版本（不复制 Go 的 v3.2.3：Go/Rust 版本号不同序列，
        // 复制会让后续迁移被永久跳过），避免下次启动从 v0.0.0 重放迁移。
        assert_eq!(
            std::fs::read_to_string(local.join("last_migration"))
                .expect("read local marker")
                .trim(),
            crate::migrations::CONFIG_COMPAT_VERSION
        );

        // 本地配置已存在：即使 Go 文件坏了也不再导入（不做每次启动实时读）。
        std::fs::write(&go, "{ broken").expect("break go");
        let again = ConfigStore::load_with_go_import(&local, Some(&go)).expect("reload");
        assert_eq!(again.snapshot().filter.filter_lists.len(), 7);
        assert_eq!(again.port(), 4512);
    }

    #[test]
    fn first_launch_falls_back_to_default_when_go_config_is_broken() {
        let t = crate::test_support::unique_dir("config-go-import-broken");
        let go_dir = t.join("go-config");
        std::fs::create_dir_all(&go_dir).expect("mkdir");
        let go = go_dir.join("config.json");
        std::fs::write(&go, "{ broken").expect("write broken go");

        let local = t.join("local");
        let s = ConfigStore::load_with_go_import(&local, Some(&go)).expect("load");
        assert!(s.first_launch(), "导入失败应回退内置默认并标记新装");
        assert!(
            !s.snapshot().filter.filter_lists.is_empty(),
            "内置默认配置必须可读"
        );
        assert!(local.join("config.json").exists());
        assert_eq!(std::fs::read_to_string(&go).expect("read go"), "{ broken");
    }

    #[test]
    fn explicit_import_overwrites_and_backs_up_previous_config() {
        let t = crate::test_support::unique_dir("config-go-explicit");
        let local = t.join("local");
        let s = store(&local);
        let before = std::fs::read(local.join("config.json")).expect("read before");
        let before_lists = s.snapshot().filter.filter_lists.len();

        let go_dir = t.join("go-config");
        std::fs::create_dir_all(&go_dir).expect("mkdir");
        let go = go_dir.join("config.json");
        std::fs::write(&go, GO_CONFIG_FIXTURE).expect("write go");
        let go_bytes = std::fs::read(&go).expect("read go");

        let report = s.import_go_config(&go).expect("import go config");
        assert_eq!(report.filter_lists, 7);
        assert_eq!(report.enabled_filter_lists, 5);
        assert_eq!(report.rules, 3);
        assert!(report.warnings.is_empty());
        assert_eq!(s.snapshot().filter.filter_lists.len(), 7);
        assert_ne!(before_lists, 7, "默认配置应多于 7 条，覆盖效果可辨");
        assert_eq!(s.port(), 4512);
        // 覆盖前已备份原配置。
        let backup = report.backup.expect("导入前必须备份");
        assert!(backup.exists(), "备份文件不存在：{}", backup.display());
        assert_eq!(std::fs::read(&backup).expect("read backup"), before);
        // Go 文件只读。
        assert_eq!(std::fs::read(&go).expect("read go"), go_bytes);

        // 缺失的 Go 文件：返回错误，本程序配置保持原样。
        let missing = t.join("missing.json");
        assert!(s.import_go_config(&missing).is_err());
        assert_eq!(s.snapshot().filter.filter_lists.len(), 7);
        assert_eq!(s.port(), 4512);
    }

    /// 2026-12-16 dup-ops L3：`regex_fallback()`/`update_config()`/`update_policy()`
    /// 与 `snapshot()` 同值且随 `update()` 同步变化（不缓存旧值）。
    #[test]
    fn dup_ops_scalar_getters_match_snapshot() {
        let dir = crate::test_support::unique_dir("config-dup-ops-getters");
        let s = ConfigStore::load_from(&dir).expect("load");
        let snap = s.snapshot();
        assert_eq!(s.regex_fallback(), snap.filter.regex_fallback);
        assert_eq!(s.update_config(), snap.update);
        assert_eq!(s.update_policy(), snap.update_policy);

        s.update(|cfg| {
            cfg.filter.regex_fallback = !cfg.filter.regex_fallback;
            cfg.update.manifest_url = "https://example.com/dup-ops.json".to_string();
            cfg.update_policy = UpdatePolicy::Disabled;
            Ok(())
        })
        .expect("update");

        let snap = s.snapshot();
        assert_eq!(s.regex_fallback(), snap.filter.regex_fallback);
        assert_eq!(s.update_config(), snap.update);
        assert_eq!(s.update_policy(), UpdatePolicy::Disabled);
        assert_eq!(
            s.update_config().manifest_url,
            "https://example.com/dup-ops.json"
        );
    }
}
