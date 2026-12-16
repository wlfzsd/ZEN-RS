//! `$redirect=` / `$redirect-rule=` / `$rewrite=`，**Go 源里没有对应实现**
//! （`internal/networkrules/rulemodifiers/` 下无 redirect.go，`rule.go` 的
//! ParseModifiers 也没有 redirect 分支），但 `docs/INTERFACES.md` 要求
//! `Rule::redirect_target()` 与 `ApplyReqResult.redirect_url`，任务书 P0 也点名
//! `$redirect`，故本移植自定义语义：
//!
//! - `$redirect=about:blank` / `$redirect=blank` → 目标固定 `about:blank`；
//! - `$redirect=<资源名>` → uBO/AdGuard 内置资源别名映射到本地端点 URL
//!   （`http://local.irbis.sh/<资源名>`，端点由 zen-net 实现；别名表见 [`Resource`]）；
//! - 别名表不命中时按**扩展名兜底**到同类空资源（`chartbeat.js`→`noop.js`、
//!   `x.xml`→`noop.json` 等；大小写不敏感、允许查询串）。这类"兜底命中"由
//!   [`Redirect::is_fallback_resource`] 标记、[`crate::NetworkRules::fallback_redirect_count`]
//!   累计，避免把 uBO 资源库的差异静默吞掉；
//! - `$redirect=/pattern/replacement/` → 对**请求 URL** 做正则替换得到目标（支持 `$1` 引用）；
//! - 其他值若形如 URL（含 `://`）→ 原样作为目标；
//! - 裸 `$redirect`、空值、既非别名也非已知扩展名且不是 URL/正则的值 → 解析失败
//!   （避免静默"跳到空地址"或藏住拼写错误）。
//!
//! `$rewrite=abp-resource:<资源名>` 等价于 `$redirect=<资源名>`；`$rewrite=<其它值>`
//! 一律报错（不猜语义）。`$redirect-rule` 的差异见 [`RedirectKind::RedirectRule`]。
//!
//! 该语义在 `tests/rule_matrix.rs`、`tests/inert_and_redirect_resources.rs` 与模块注释里
//! 显式标注，交付报告"未实现/差异"节也会写明：Go 侧无此修饰符，行为无法逐行对照。

use regex::Regex;
use zen_core::constants::LOCAL_ENDPOINT_HOST;

use crate::error::RuleError;

/// 重定向类修饰符的三种写法（判别取消语义与诊断名）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectKind {
    /// `$redirect=`：命中即把请求重定向到目标（本引擎用 `ApplyReqResult.redirect_url` 表达）。
    Redirect,
    /// `$redirect-rule=`：uBO 语义是"仅当请求被其它规则拦截时才重定向"。
    ///
    /// 差异: 按与 `$redirect` **完全相同**的行为实现（命中即重定向），不是"仅在
    /// 被其它规则拦截时生效" | 依据: 任务书 2026-12-09 允许该简化——当前
    /// [`crate::NetworkRules::modify_req`] 的 `should_block` 分支先于 `redirect_url`
    /// 返回，zen-filter 也按"先 block 后 redirect"消费结果，不改 zen-filter 无法表达
    /// "block+redirect 组合" | 移除: 上下层支持"已阻断 + 重定向目标"组合后按本
    /// kind 在 `modify_req` 里分流。
    RedirectRule,
    /// `$rewrite=`：AdGuard 写法，只接受 `abp-resource:<资源名>`。
    Rewrite,
}

impl RedirectKind {
    /// 修饰符名（与规则文本一致，日志/诊断用）。
    pub fn modifier_name(self) -> &'static str {
        match self {
            Self::Redirect => "redirect",
            Self::RedirectRule => "redirect-rule",
            Self::Rewrite => "rewrite",
        }
    }
}

/// uBO / AdGuard 内置空资源别名。
///
/// zen-net 会在 `http://{LOCAL_ENDPOINT_HOST}/<path>` 上提供这些"空资源"端点；
/// 本 crate 只负责把别名映射成目标 URL，不实现端点本身。
/// 映射表来源：任务书 2026-12-09 的表格（大小写不敏感、忽略首尾空白；允许
/// `abp-resource:` 前缀，因此 `$rewrite=abp-resource:blank-js` 与
/// `$redirect=blank-js` 落到同一目标）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resource {
    NoopJs,
    NoopTxt,
    NoopJson,
    NoopCss,
    NoopHtml,
    OneByOneGif,
    NoopMp4,
}

impl Resource {
    /// 本地端点上的路径。
    fn path(self) -> &'static str {
        match self {
            Self::NoopJs => "noop.js",
            Self::NoopTxt => "noop.txt",
            Self::NoopJson => "noop.json",
            Self::NoopCss => "noop.css",
            Self::NoopHtml => "noop.html",
            Self::OneByOneGif => "1x1.gif",
            Self::NoopMp4 => "noop.mp4",
        }
    }

    /// 目标 URL（主机名用 `zen_core::constants::LOCAL_ENDPOINT_HOST` 拼，不写字面量）。
    fn url(self) -> String {
        format!("http://{}/{}", LOCAL_ENDPOINT_HOST, self.path())
    }

    /// 解析资源别名；不是已知资源时返回 `None`（调用方必须报错，禁止回退成 blank）。
    fn parse(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_lowercase();
        let name = normalized
            .strip_prefix("abp-resource:")
            .unwrap_or(normalized.as_str());
        match name {
            "noopjs" | "noop.js" | "blank-js" | "empty.js" => Some(Self::NoopJs),
            "noop.txt" | "nooptext" | "blank-text" => Some(Self::NoopTxt),
            "noopjson" | "noop.json" | "blank-json" => Some(Self::NoopJson),
            "noopcss" | "noop.css" | "blank-css" => Some(Self::NoopCss),
            "noopframe" | "noop.html" | "noophtml" | "blank-html" => Some(Self::NoopHtml),
            "1x1.gif" | "1x1-transparent-gif" | "empty.gif" => Some(Self::OneByOneGif),
            "noop-1s.mp4" | "noop.mp4" | "noopmp4-1s" | "blank-mp4" => Some(Self::NoopMp4),
            _ => None,
        }
    }

    /// 别名表不命中时按扩展名兜底到同类空资源（uBO 资源库不可能内置整库）。
    ///
    /// `name` 已去 `abp-resource:` 前缀并小写；允许带查询串/片段（`x.js?v=1`）。
    /// 返回 `None` 表示扩展名不在表内（调用方必须继续报错，不静默回退）。
    fn from_extension(name: &str) -> Option<Self> {
        let without_query = name.split(['?', '#']).next().unwrap_or(name);
        let (_, ext) = without_query.rsplit_once('.')?;
        match ext {
            "js" | "mjs" => Some(Self::NoopJs),
            "css" => Some(Self::NoopCss),
            "json" | "xml" | "vmap" | "vast" => Some(Self::NoopJson),
            "txt" | "text" => Some(Self::NoopTxt),
            "html" | "htm" => Some(Self::NoopHtml),
            "gif" | "png" | "jpg" | "jpeg" | "webp" => Some(Self::OneByOneGif),
            "mp4" | "webm" | "mp3" | "m4s" => Some(Self::NoopMp4),
            _ => None,
        }
    }

    /// 先查别名表，再按扩展名兜底；第二项为 `true` 表示走了扩展名兜底。
    fn resolve(value: &str) -> Option<(Self, bool)> {
        let normalized = value.trim().to_ascii_lowercase();
        if let Some(resource) = Self::parse(&normalized) {
            return Some((resource, false));
        }
        let name = normalized
            .strip_prefix("abp-resource:")
            .unwrap_or(normalized.as_str());
        Self::from_extension(name).map(|resource| (resource, true))
    }
}

/// 重定向目标。
#[derive(Debug, Clone)]
pub enum RedirectTarget {
    /// `about:blank`
    Blank,
    /// 正则替换（对请求 URL 生效）。
    Regex(Regex, String),
    /// 固定 URL。
    Url(String),
}

/// `$redirect=` / `$redirect-rule=` / `$rewrite=` 修饰符。
#[derive(Debug, Clone)]
pub struct Redirect {
    value: String,
    kind: RedirectKind,
    target: RedirectTarget,
    /// 目标是否来自"扩展名兜底"（`chartbeat.js`→`noop.js` 这类整库资源名）。
    /// 仅用于可观测性，不参与匹配语义。
    fallback: bool,
}

impl Redirect {
    /// 解析 `$redirect=...` / `$redirect-rule=...` / `$rewrite=...`。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let Some((kind, raw_value)) = split_redirect_modifier(modifier) else {
            return Err(RuleError::new(
                modifier,
                "invalid redirect modifier: expected redirect=..., redirect-rule=... or rewrite=...",
            ));
        };
        let value = raw_value.trim();
        if value.is_empty() {
            return Err(RuleError::new(modifier, "empty redirect value"));
        }

        // `$rewrite` 只接受 AdGuard 的 `abp-resource:<资源名>` 形态；其它值不猜语义。
        if kind == RedirectKind::Rewrite {
            if !value.to_ascii_lowercase().starts_with("abp-resource:") {
                return Err(RuleError::new(
                    modifier,
                    format!(
                        "invalid rewrite value {:?}: expected abp-resource:<resource name>",
                        value
                    ),
                ));
            }
            let Some((resource, fallback)) = Resource::resolve(value) else {
                return Err(RuleError::new(
                    modifier,
                    unknown_resource_message(kind, value),
                ));
            };
            return Ok(Self {
                value: value.to_string(),
                kind,
                target: RedirectTarget::Url(resource.url()),
                fallback,
            });
        }

        if value == "blank" || value == "about:blank" {
            return Ok(Self {
                value: value.to_string(),
                kind,
                target: RedirectTarget::Blank,
                fallback: false,
            });
        }

        if let Some(resource) = Resource::parse(value) {
            return Ok(Self {
                value: value.to_string(),
                kind,
                target: RedirectTarget::Url(resource.url()),
                fallback: false,
            });
        }

        if value.starts_with('/') && value.len() > 2 {
            let (pattern, replacement) =
                split_redirect_regexp(value).map_err(|e| RuleError::new(modifier, e))?;
            let regexp = Regex::new(&pattern).map_err(|e| {
                RuleError::new(modifier, format!("compile redirect regexp: {}", e))
            })?;
            return Ok(Self {
                value: value.to_string(),
                kind,
                target: RedirectTarget::Regex(regexp, to_rust_template(&replacement)),
                fallback: false,
            });
        }

        if value.contains("://") {
            return Ok(Self {
                value: value.to_string(),
                kind,
                target: RedirectTarget::Url(value.to_string()),
                fallback: false,
            });
        }

        // 扩展名兜底：别名表不命中时把真实 uBO 资源名（`chartbeat.js` 等）映射到
        // 同类空资源。放在正则/URL 判定之后，避免把 `https://cdn/x.js` 误当资源名。
        let normalized = value.trim().to_ascii_lowercase();
        let name = normalized
            .strip_prefix("abp-resource:")
            .unwrap_or(normalized.as_str());
        if let Some(resource) = Resource::from_extension(name) {
            return Ok(Self {
                value: value.to_string(),
                kind,
                target: RedirectTarget::Url(resource.url()),
                fallback: true,
            });
        }

        // 既不是 blank / 别名 / 正则 / URL / 已知扩展名：按未知资源名报错。
        // 防御: 未知资源名若回退成 blank，会把列表里的拼写错误静默吞掉，配置错误无处可查。
        // | 依据: 任务书 2026-12-09（"未知值仍然要 Err，不要悄悄回退成 blank"）。
        // | 移除: 仅当上层改为"未知资源名计数告警并放行"时，本分支改由上层兜底后再移除。
        Err(RuleError::new(
            modifier,
            unknown_resource_message(kind, value),
        ))
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    /// 该重定向来自哪个修饰符（`$redirect` / `$redirect-rule` / `$rewrite`）。
    pub fn kind(&self) -> RedirectKind {
        self.kind
    }

    /// 修饰符名（`Action::name` 与日志用）。
    pub fn name(&self) -> &'static str {
        self.kind.modifier_name()
    }

    /// 目标是否来自"按扩展名兜底"（而不是别名表精确命中）。
    ///
    /// 供 [`crate::NetworkRules::fallback_redirect_count`] 与日志披露：真实列表里
    /// 大量 uBO 资源名（`chartbeat.js` 等）只能按扩展名降级到同类空资源；这条标记
    /// 让"降级了多少条"可观测，而不是与精确命中混在一起。
    pub fn is_fallback_resource(&self) -> bool {
        self.fallback
    }

    /// 计算重定向目标（`request_url` 用于正则形态）。
    pub fn target(&self, request_url: Option<&str>) -> Option<String> {
        match &self.target {
            RedirectTarget::Blank => Some("about:blank".to_string()),
            RedirectTarget::Url(url) => Some(url.clone()),
            RedirectTarget::Regex(re, template) => {
                let url = request_url?;
                if re.is_match(url) {
                    Some(re.replace_all(url, template.as_str()).into_owned())
                } else {
                    None
                }
            }
        }
    }

    /// 例外规则取消判定：同类修饰符且指向同一目标才算取消。
    ///
    /// 同一目标的不同拼写（`blank` vs `about:blank`、`noopjs` vs `noop.js`）也视为
    /// 取消：取消的语义对象是"重定向目标"，不是原始文本。
    /// 差异: 旧实现只比较原始文本 | 依据: 2026-12-09 `$redirect` 资源名映射后
    /// 同一目标有多种写法 | 移除: 若需要严格逐字节取消语义再改回文本比较。
    pub fn cancels(&self, other: &Redirect) -> bool {
        if self.kind != other.kind {
            return false;
        }
        if self.value == other.value {
            return true;
        }
        match (self.target(None), other.target(None)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

/// 按修饰符前缀判定 kind 并切出原始值（不做 trim/lowercase）。
fn split_redirect_modifier(modifier: &str) -> Option<(RedirectKind, &str)> {
    for (prefix, kind) in [
        ("redirect-rule=", RedirectKind::RedirectRule),
        ("redirect=", RedirectKind::Redirect),
        ("rewrite=", RedirectKind::Rewrite),
    ] {
        if let Some(value) = modifier.strip_prefix(prefix) {
            return Some((kind, value));
        }
    }
    None
}

/// 未知资源名的错误文案（保留 kind 名与已尝试的扩展名，便于日志定位）。
///
/// 文案固定含 `unknown uBO/AdGuard resource name "<值>"`；随后补一句扩展名判定
/// 结果，说明不是"没查"而是"别名表与扩展名表都不中"。
fn unknown_resource_message(kind: RedirectKind, value: &str) -> String {
    format!(
        "invalid {} value {:?}: unknown uBO/AdGuard resource name {:?}; \
         extension fallback also failed (extension: {})",
        kind.modifier_name(),
        value,
        value,
        extension_hint(value)
    )
}

/// 错误文案用的扩展名探测（小写、去 `abp-resource:` 前缀与查询串）。
fn extension_hint(value: &str) -> String {
    let normalized = value.trim().to_ascii_lowercase();
    let name = normalized
        .strip_prefix("abp-resource:")
        .unwrap_or(normalized.as_str());
    let without_query = name.split(['?', '#']).next().unwrap_or(name);
    match without_query.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() => format!(".{}", ext),
        _ => "none (no extension)".to_string(),
    }
}

/// 切 `/pattern/replacement/`：值必须以 `/` 开头，且恰好三个未转义 `/`。
fn split_redirect_regexp(value: &str) -> Result<(String, String), String> {
    let bytes = value.as_bytes();
    let mut escaped = false;
    let mut separators: Vec<usize> = Vec::new();
    for (i, b) in bytes.iter().enumerate() {
        match *b {
            b'\\' => escaped = !escaped,
            b'/' => {
                if escaped {
                    escaped = false;
                    continue;
                }
                separators.push(i);
            }
            _ => escaped = false,
        }
    }
    if separators.len() != 3 || separators[0] != 0 {
        return Err(
            "invalid redirect regexp: expected /pattern/replacement/ (exactly 3 slashes)"
                .to_string(),
        );
    }
    Ok((
        value[separators[0] + 1..separators[1]].to_string(),
        value[separators[1] + 1..separators[2]].to_string(),
    ))
}

/// 把 JS 风格 `$1` 引用转成 Rust `${1}`（`$$` 保持字面 `$`）。
fn to_rust_template(replacement: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = replacement.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] != '$' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        if i + 1 < chars.len() && chars[i + 1] == '$' {
            out.push_str("$$");
            i += 2;
            continue;
        }
        let mut j = i + 1;
        let mut digits = String::new();
        while j < chars.len() && chars[j].is_ascii_digit() {
            digits.push(chars[j]);
            j += 1;
        }
        if digits.is_empty() {
            out.push_str("$$");
            i += 1;
        } else {
            out.push_str(&format!("${{{}}}", digits));
            i = j;
        }
    }
    out
}
