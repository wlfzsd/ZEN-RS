//! 元素隐藏/scriptlet 规则的解析、存储与注入。
//!
//! Go 侧来源：
//! * `internal/asset/engine.go:74-138`：规则分流（scriptlet → cosmetic → extendedcss →
//!   cssrule/jsrule）与 HTML 注入
//! * `internal/asset/cosmetic/injector.go`：`##` / `#@#` 切片、按域名取规则、每 100 条
//!   选择器合并成一个 `display:none!important` 规则块
//! * `internal/asset/cosmetic/sanitizer.go`：选择器清洗（`</style>`、危险字符、括号/引号平衡）
//! * `internal/asset/cosmetic/cosmetic.go` + `extendedcss/extendedcss.go`：判断规则归属
//! * `internal/asset/scriptlet/*`：见 [`crate::scriptlets`]
//! * `internal/asset/extendedcss/injector.go`：`#?#` / `#@?#` 扩展选择器
//!
//! # 与 Go 的差异
//!
//! * 对齐 Go `internal/asset/engine.go:108-138`：5 类资产作为**外部资源**注入
//!   （`https://local.irbis.sh/{cosmetic.css,cssrule.css,scriptlets.js,extendedcss.js,jsrule.js}`），
//!   每个资源分配独立 CSP nonce 并改写 `Content-Security-Policy` 头与页面 `<meta>`。
//!   资产正文由本地端点（zen-net `local_endpoint`）按请求的 `Referer`/`Origin` 主域名取用，
//!   与 Go `internal/asset/handler.go` 同语义。
//! * `#?#` / `#@?#` 扩展选择器使用 Go 仓 `internal/asset/extendedcss/bundle.js`（212,076 B，
//!   2026-12-16 同步自官方 master `cda33d2`，原样嵌入），`#?$#` 变体同样走扩展 CSS。
//! * `#$#` / `#@$#`（CSS 注入）与 `#%#` / `#@%#`（JS 注入）按 Go `engine.go:92-100` 只在
//!   **受信列表**接受；未受信列表返回 [`AddRuleOutcome::Unsupported`] 交给网络规则解析器。
//! * scriptlet 改为"完整 bundle + 调用表"：与 Go `scriptlet/injector.go:50-72` 相同，
//!   不再受内置 10 个实现限制；`scriptlets.rs` 的纯 Rust 实现保留作离线测试/诊断。
//! * 规则归属按 Go `cosmetic.IsRule`（`asset/cosmetic/cosmetic.go:10-22`）的语义：
//!   `##` / `#@#` / `#?#` / `#@?#` 的规则体命中 `extendedcss.ExtPseudoClassRegex`
//!   （`has-text` / `contains` / `matches-css` / `upward` / `xpath` / `remove` 等）时
//!   归 extendedcss，否则归普通元素隐藏；浏览器原生的 `:has()` 不算扩展伪类。
//!   例外：`:style(...)` 仍走本 crate 的 CSS 声明块归一（与 Go 交给扩展包的结果语义
//!   等价，且已有单测固定该行为），因此扩展伪类正则里不含 `style`。
//! * 名字不在 Go bundle 注册表（[`crate::scriptlets::BUNDLE_SCRIPTLET_NAMES`]，26 个）里的
//!   scriptlet 规则在注入资产里**安全跳过**，并在注入器里按规则计数一次；纯 Rust
//!   [`CosmeticInjector::assets_for`] 内联路径仍只实现 10 个并回传 `skipped_scriptlets`。
//! * Go `cosmetic.Injector.AddRule` 先试主规则再试例外规则，导致选择器以 `#` 开头的
//!   例外规则（如 `so-net.ne.jp#@##ad-p3`）被主规则正则吞掉（见
//!   `asset/cosmetic/injector.go:36-52`，`#@#` 被切在第二组）。这里改为“按最先出现的
//!   标记切分”，修正该 Go 缺陷（`docs/BUGS.md` 记录）。
//! * 例外规则的选择器不再二次清洗（与 Go 一致，保证与主规则存储值可比）；主规则清洗后
//!   与例外规则都按**原样文本**存储，因此例外只能精确抵消同写法的主规则。

use crate::hostmatch::{HostMatchError, HostMatcher};
use crate::csp::{new_nonce, patch_headers, patch_meta_html, CspKind, CspPatch};
use crate::httprewrite::{append_head_contents, decode_body};
use crate::scriptlets::{
    encode_args, is_bundle_scriptlet, is_scriptlet_rule, parse_scriptlet_rule, ScriptletCall,
    ScriptletError,
};
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use regex::Regex;
use std::collections::BTreeSet;
use std::fmt;
use zen_core::constants::LOCAL_ENDPOINT_HOST;
use zen_core::exemption::Exemption;
use zen_core::types::ResInfo;

/// scriptlet 完整运行时（Go `internal/asset/scriptlet/bundle.js`，68,779 B）。
const SCRIPTLET_BUNDLE: &[u8] = include_bytes!("../assets/scriptlets.js");
/// 扩展 CSS 运行时（Go `internal/asset/extendedcss/bundle.js`；官方 master cda33d2，212,076 B）。
const EXTENDED_CSS_BUNDLE: &[u8] = include_bytes!("../assets/extendedcss.js");

/// 扩展伪类（Go `internal/asset/extendedcss/extendedcss.go:9-11` 的 `ExtPseudoClassRegex`）。
///
/// 逐字镜像 Go 的正则，只去掉 `style`：本 crate 已把 `##sel:style(decls)` 归一成独立
/// CSS 声明块（[`split_style_selector`]），与 Go 交给 extendedcss bundle 的结果语义等价，
/// 去掉后不会让这类规则回流到扩展资产。`has`（浏览器原生 `:has()`）不在 Go 的扩展
/// 伪类表里，因此 `##div:has(> a)` 仍按普通选择器注入。
static EXTENDED_PSEUDO_CLASS_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r":(?:has-text|contains|matches-attr|matches-css(?:-before|-after)?|matches-media|matches-path|matches-prop(?:erty)?|min-text-length|others|upward|xpath|nth-ancestor|watch-attr|remove|-abp-(?:contains|has))",
    )
    .expect("valid extended pseudo-class regex")
});

pub const COSMETIC_CSS_PATH: &str = "/cosmetic.css";
pub const CSS_RULE_PATH: &str = "/cssrule.css";
pub const SCRIPTLETS_PATH: &str = "/scriptlets.js";
pub const EXTENDED_CSS_PATH: &str = "/extendedcss.js";
pub const JS_RULE_PATH: &str = "/jsrule.js";

/// 本地端点上的 5 个资产路径（顺序与 Go `asset/engine.go:18-24` 一致）。
pub const ASSET_PATHS: [&str; 5] = [
    COSMETIC_CSS_PATH,
    CSS_RULE_PATH,
    SCRIPTLETS_PATH,
    EXTENDED_CSS_PATH,
    JS_RULE_PATH,
];

/// 资产 URL：与 Go 一样固定 `https://<本地端点域名>`。
///
/// 非空豁免编码成 `?ex=eh.gh.sh.ji`（Go `exemption.QueryValue` 的编码规则）；
/// 零豁免保持无查询串，URL 与未实现该语义前逐字一致。
pub fn asset_url(path: &str) -> String {
    format!("https://{LOCAL_ENDPOINT_HOST}{path}")
}

/// 带豁免位的资产 URL。
pub fn asset_url_with(path: &str, exemption: Exemption) -> String {
    let ex = exemption.query_value();
    if ex.is_empty() {
        asset_url(path)
    } else {
        format!("https://{LOCAL_ENDPOINT_HOST}{path}?ex={ex}")
    }
}

/// 带站点身份的资产 URL：`?h=<页面主机>`，有豁免位时再拼 `&ex=`。
///
/// 站点身份由注入侧自带，不依赖浏览器 `Referer`/`Origin`：对
/// `<meta name="referrer" content="same-origin">` 这类压 referrer 的站点，浏览器跨源取
/// stylesheet/script 时两者皆空，资产端点只靠请求头会判 400，整站 `##` 规则一起失效。
/// | 依据: 2026-12-14 回归用例实测（无 Referer 400/0B、带 Referer 200/451678B）
/// | 移除: 站点身份改由签名 token 等更可靠载体承载之后
pub fn asset_url_with_host(path: &str, exemption: Exemption, host: &str) -> String {
    asset_url_with_version(path, exemption, host, None)
}

/// 带站点身份与规则版本号的资产 URL：`?h=<host>[&ex=..][&v=<16 位十六进制>]`。
///
/// 版本号来自资产正文的哈希：同一份规则内容永远同一个 `v`，规则一改 `v` 就变，
/// 于是浏览器可以按"网址"长期缓存，缓存失效完全由内容决定，不需要猜时间窗。
pub fn asset_url_with_version(
    path: &str,
    exemption: Exemption,
    host: &str,
    version: Option<u64>,
) -> String {
    let ex = exemption.query_value();
    let mut url = format!("https://{LOCAL_ENDPOINT_HOST}{path}?h={host}");
    if !ex.is_empty() {
        url.push_str("&ex=");
        url.push_str(&ex);
    }
    if let Some(v) = version {
        url.push_str("&v=");
        url.push_str(&format!("{v:016x}"));
    }
    url
}

/// 规则被接受后的类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddRuleOutcome {
    /// `##` 主规则（已清洗选择器）。
    Primary,
    /// `#@#` 例外规则。
    Exception,
    /// 扩展选择器（`#?#` / `#@?#` / `#$?#` / `#@$?#`）：已存储并经 `/extendedcss.js` 注入。
    ExtendedCss,
    /// 认得出是元素隐藏家族、但本 crate 未实现的语法（`#$#`、`#%#` 非 scriptlet）。
    RecognizedUnsupported,
    /// 不是本模块负责的规则，交给网络规则引擎。
    Unsupported,
}

/// 注入模块错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectorError {
    pub message: String,
}

impl InjectorError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for InjectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for InjectorError {}

impl From<ScriptletError> for InjectorError {
    fn from(e: ScriptletError) -> Self {
        Self::new(e.message)
    }
}

impl From<HostMatchError> for InjectorError {
    fn from(e: HostMatchError) -> Self {
        Self::new(e.message)
    }
}

/// 一次页面注入的产物（按主机名生成）。
#[derive(Debug, Clone, Default)]
pub struct AssetBundle {
    /// 合并后的元素隐藏 CSS（不含 `<style>` 标签）。
    pub css: String,
    /// scriptlet 注入 JS（不含 `<script>` 标签）；为空表示没有需要注入的脚本。
    pub js: String,
    /// 选择器条数。
    pub css_selectors: usize,
    /// 成功生成的 scriptlet 条数。
    pub scriptlets: usize,
    /// 未实现/被跳过的 scriptlet 名（去重后）。
    pub skipped_scriptlets: Vec<String>,
}

impl AssetBundle {
    pub fn is_empty(&self) -> bool {
        self.css.is_empty() && self.js.is_empty()
    }
}

/// 注入结果（诊断用，进日志）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InjectionReport {
    pub inserted: bool,
    /// 插入锚点：`head` / `html` / `body` / `prepend`。
    pub anchor: Option<&'static str>,
    pub css_selectors: usize,
    pub scriptlets: usize,
    pub skipped_scriptlets: Vec<String>,
    /// 未注入的原因（编码/字符集/无规则等）。
    pub skipped_reason: Option<String>,
}

#[derive(Default)]
struct InjectorState {
    cosmetic: HostMatcher<String>,
    scriptlets: HostMatcher<ScriptletCall>,
    /// `#?#` / `#?$#` 扩展选择器（原样存储，资产生成时拼成 JSON）。
    extended: HostMatcher<String>,
    /// `#$#` CSS 注入规则（仅受信列表）。
    css_rules: HostMatcher<String>,
    /// `#%#` JS 注入规则（仅受信列表）。
    js_rules: HostMatcher<String>,
    /// 已接受的主规则条数（按规则计，不按域名模式计）。
    ///
    /// 不能用 `HostMatcher::primary_rule_count()`：`example.com` 会被拆成
    /// `example.com` + `*.example.com` 两条模式，诊断数字会翻倍（Go 的
    /// `injector.go:88-92` 同样按规则计数，见 `len(injector.primaryRules)`）。
    cosmetic_rules: usize,
    scriptlet_rules: usize,
    extended_rules: usize,
    css_rule_rules: usize,
    js_rule_rules: usize,
    /// 名字不在 Go scriptlet bundle 注册表里的规则条数（含例外，按规则计一次）。
    unknown_scriptlet_rules: usize,
    /// 未知 scriptlet 名字（去重、按名字排序；用于日志与诊断）。
    unknown_scriptlet_names: BTreeSet<String>,
}

/// 元素隐藏 / scriptlet 注入器。可跨线程共享（内部 `RwLock`）。
#[derive(Default)]
pub struct CosmeticInjector {
    inner: RwLock<InjectorState>,
}

impl CosmeticInjector {
    pub fn new() -> Self {
        Self::default()
    }

    /// 解析并存储一条元素隐藏类规则。
    ///
    /// 返回 [`AddRuleOutcome::Unsupported`] 表示不是本模块语法（调用方应转给网络规则引擎）；
    /// 返回 `Err` 表示是本模块语法但内容非法（例如 scriptlet 参数引号不配对）。
    pub fn add_rule(&self, rule: &str, trusted: bool) -> Result<AddRuleOutcome, InjectorError> {
        self.apply_classified(Self::classify_rule(rule, trusted), trusted)
    }

    /// 纯分类：**不取锁、不写任何状态**，可被多个线程同时调用。
    ///
    /// 2026-12-13 装载并行（`docs/LOAD_PARALLEL_IMPL.md` §5）：3,058,419 行里九成是网络
    /// 规则，逐行 `add_rule` 的耗时主体是这一段（`is_scriptlet_rule` /
    /// `split_cosmetic_rule` / `has_extended_pseudo_class`），它完全不碰内部状态；
    /// 拆出来后整块并行算，再用 [`Self::apply_classified`] 按**原行序**串行入库。
    pub fn classify_rule<'a>(rule: &'a str, trusted: bool) -> ClassifiedRule<'a> {
        if is_scriptlet_rule(rule) {
            return ClassifiedRule::Scriptlet(rule);
        }

        let Some((kind, _marker, host, body)) = split_cosmetic_rule(rule) else {
            return ClassifiedRule::Unsupported;
        };

        // Go `asset/engine.go:92-100`：`#$#`/`#%#` 只在**受信列表**才被资产引擎接受；
        // 未受信列表落到网络规则解析器（返回 Unsupported，与 Go 的 handled=false 同义）。
        if !trusted
            && matches!(
                kind,
                CosmeticKind::CssInjectionPrimary
                    | CosmeticKind::CssInjectionException
                    | CosmeticKind::JsPrimary
                    | CosmeticKind::JsException
            )
        {
            return ClassifiedRule::Unsupported;
        }

        // Go `cosmetic.IsRule` 先判规则体里的扩展伪类：命中就交给 extendedcss，
        // 否则按普通元素隐藏处理（`##div:has-text(x)` 归扩展，`##div:has(> a)` 归普通）。
        // `#?#`/`#@?#` 同语义（没有扩展伪类就落回普通元素隐藏，例外也能抵消同写法主规则）；
        // AdGuard `#$?#`/`#@$?#` 无条件走 extendedcss（它本就要求扩展选择器）。
        let extended = match kind {
            CosmeticKind::Primary
            | CosmeticKind::Exception
            | CosmeticKind::ExtendedPrimary
            | CosmeticKind::ExtendedException => has_extended_pseudo_class(body),
            _ => true,
        };
        ClassifiedRule::Cosmetic(CosmeticRule {
            kind,
            extended,
            host,
            body,
        })
    }

    /// 把 [`Self::classify_rule`] 的结果落到内部状态（只有这里取写锁）。
    pub fn apply_classified(
        &self,
        class: ClassifiedRule<'_>,
        trusted: bool,
    ) -> Result<AddRuleOutcome, InjectorError> {
        match class {
            ClassifiedRule::Unsupported => Ok(AddRuleOutcome::Unsupported),
            ClassifiedRule::Scriptlet(rule) => self.add_scriptlet_rule(rule, trusted),
            ClassifiedRule::Cosmetic(c) => match c.kind {
                CosmeticKind::Primary | CosmeticKind::ExtendedPrimary => {
                    if c.extended {
                        self.add_extended_primary(c.host, c.body)
                    } else {
                        self.add_cosmetic_primary(c.host, c.body)
                    }
                }
                CosmeticKind::Exception | CosmeticKind::ExtendedException => {
                    if c.extended {
                        self.add_extended_exception(c.host, c.body)
                    } else {
                        self.add_cosmetic_exception(c.host, c.body)
                    }
                }
                CosmeticKind::ExtendedInjectionPrimary => {
                    self.add_extended_primary(c.host, c.body)
                }
                CosmeticKind::ExtendedInjectionException => {
                    self.add_extended_exception(c.host, c.body)
                }
                CosmeticKind::CssInjectionPrimary => {
                    if !trusted {
                        return Ok(AddRuleOutcome::Unsupported);
                    }
                    let mut state = self.inner.write();
                    state.css_rules.add_primary_rule(c.host, c.body.to_string())?;
                    state.css_rule_rules += 1;
                    Ok(AddRuleOutcome::ExtendedCss)
                }
                CosmeticKind::CssInjectionException => {
                    if !trusted {
                        return Ok(AddRuleOutcome::Unsupported);
                    }
                    self.inner
                        .write()
                        .css_rules
                        .add_exception_rule(c.host, c.body.to_string())?;
                    Ok(AddRuleOutcome::ExtendedCss)
                }
                CosmeticKind::JsPrimary => {
                    if !trusted {
                        return Ok(AddRuleOutcome::Unsupported);
                    }
                    let mut state = self.inner.write();
                    state.js_rules.add_primary_rule(c.host, c.body.to_string())?;
                    state.js_rule_rules += 1;
                    Ok(AddRuleOutcome::ExtendedCss)
                }
                CosmeticKind::JsException => {
                    if !trusted {
                        return Ok(AddRuleOutcome::Unsupported);
                    }
                    self.inner
                        .write()
                        .js_rules
                        .add_exception_rule(c.host, c.body.to_string())?;
                    Ok(AddRuleOutcome::ExtendedCss)
                }
            },
        }
    }

    /// 普通元素隐藏主规则：清洗选择器、把 `:style(...)` / `{decls}` 归一成独立声明块。
    fn add_cosmetic_primary(
        &self,
        host: &str,
        body: &str,
    ) -> Result<AddRuleOutcome, InjectorError> {
        // AdGuard 风格 `##sel {decls}`（花括号声明块）先归一成 uBO 的
        // `sel:style(decls)`，再走同一套清洗/编码路径——两条都出现在真实列表里。
        let normalized = normalize_brace_style_rule(body);
        let candidate = normalized.as_deref().unwrap_or(body);
        let sanitized = sanitize_css_selector(candidate).map_err(InjectorError::new)?;
        // `##sel:style(a:b;c:d)` 是 EasyList/uBO 的合法写法（程序化样式），
        // 不能当成普通 `display:none` 选择器拼进同一个规则块——那样生成的
        // `sel:style(...){display:none}` 是无效 CSS，规则白装。
        // 这里改写成语义等价的 `sel{decls}`，并保留例外规则（`#@#`）的排除链。
        let stored = match split_style_selector(&sanitized) {
            Some((base, decls)) => {
                format!("{STYLE_ENTRY_PREFIX}{base}{STYLE_ENTRY_PREFIX}{decls}")
            }
            None => sanitized,
        };
        let mut state = self.inner.write();
        state.cosmetic.add_primary_rule(host, stored)?;
        state.cosmetic_rules += 1;
        Ok(AddRuleOutcome::Primary)
    }

    /// 普通元素隐藏例外规则（与 Go 一致，例外选择器不二次清洗）。
    fn add_cosmetic_exception(
        &self,
        host: &str,
        body: &str,
    ) -> Result<AddRuleOutcome, InjectorError> {
        self.inner
            .write()
            .cosmetic
            .add_exception_rule(host, body.to_string())?;
        Ok(AddRuleOutcome::Exception)
    }

    /// 扩展选择器主规则（原样存储，注入时交给 Go 的 extendedcss bundle）。
    fn add_extended_primary(
        &self,
        host: &str,
        body: &str,
    ) -> Result<AddRuleOutcome, InjectorError> {
        let mut state = self.inner.write();
        state.extended.add_primary_rule(host, body.to_string())?;
        state.extended_rules += 1;
        Ok(AddRuleOutcome::ExtendedCss)
    }

    /// 扩展选择器例外规则。
    fn add_extended_exception(
        &self,
        host: &str,
        body: &str,
    ) -> Result<AddRuleOutcome, InjectorError> {
        self.inner
            .write()
            .extended
            .add_exception_rule(host, body.to_string())?;
        Ok(AddRuleOutcome::ExtendedCss)
    }

    fn add_scriptlet_rule(
        &self,
        rule: &str,
        trusted: bool,
    ) -> Result<AddRuleOutcome, InjectorError> {
        let parsed = match parse_scriptlet_rule(rule) {
            None => return Ok(AddRuleOutcome::Unsupported),
            Some(Ok(p)) => p,
            Some(Err(e)) => return Err(e.into()),
        };
        // Go: addrule.go:60-62 —— 非受信列表不允许 `trusted-` 前缀脚本。
        if !trusted && parsed.args[0].starts_with("trusted-") {
            return Err(InjectorError::new(format!(
                "trusted scriptlet in an untrusted filter list: {}",
                parsed.args[0]
            )));
        }
        let canonical = encode_args(&parsed.args)?;
        // 未知名字（不在 Go bundle 注册表）：仍按 Go 一样存储（Go 不做名字校验），
        // 但注入资产生成时会安全跳过，并在这里按规则计数一次、名字去重后只记一条日志。
        let unknown_name = parsed
            .args
            .first()
            .map(|name| name.trim().to_string())
            .filter(|name| !is_bundle_scriptlet(name));
        let call = ScriptletCall {
            args: parsed.args,
            canonical,
        };
        {
            let mut state = self.inner.write();
            if let Some(name) = unknown_name {
                state.unknown_scriptlet_rules += 1;
                if state.unknown_scriptlet_names.insert(name.clone()) {
                    // 防御: 未知名逐条刷 debug 会淹没日志，只按名字记一次；资产侧已跳过
                    // | 依据: zen-desktop/internal/asset/scriptlet/bundle.js 的 rc.has(e) 精确匹配
                    // | 移除: Go bundle 注册表变化且 BUNDLE_SCRIPTLET_NAMES 已同步之后
                    zen_core::zlog_debug!(
                        "scriptlet {:?} is not in the Go bundle registry; skipped in injection assets",
                        name
                    );
                }
            }
            if parsed.exception {
                state
                    .scriptlets
                    .add_exception_rule(&parsed.hostname_patterns, call)?;
            } else {
                state
                    .scriptlets
                    .add_primary_rule(&parsed.hostname_patterns, call)?;
                state.scriptlet_rules += 1;
            }
        }
        Ok(if parsed.exception {
            AddRuleOutcome::Exception
        } else {
            AddRuleOutcome::Primary
        })
    }

    /// 某主机名需要的全部注入内容（无豁免）。
    pub fn assets_for(&self, hostname: &str) -> AssetBundle {
        self.assets_for_with_exemption(hostname, Exemption::NONE)
    }

    /// 按元素隐藏例外取舍后的注入内容。
    ///
    /// * `$elemhide`（[`Exemption::allows_cosmetic`] = false）：不生成任何 cosmetic CSS；
    /// * `$generichide`：跳过**通用** cosmetic 规则（`hostname_patterns` 为空，不限域名）；
    /// * `$specifichide`：跳过**特定** cosmetic 规则（带域名）；
    /// * `$jsinject`：不生成 scriptlet JS。
    ///
    /// "通用/特定"沿用 [`HostMatcher`] 的既有分类（generic 列表 vs primary 列表），
    /// 不另造判定。零豁免时与 [`Self::assets_for`] 逐字节相同。
    pub fn assets_for_with_exemption(&self, hostname: &str, exemption: Exemption) -> AssetBundle {
        let state = self.inner.read();
        let selectors = if exemption.allows_cosmetic() {
            state.cosmetic.get_filtered(
                hostname,
                exemption.allows_generic_cosmetic(),
                exemption.allows_specific_cosmetic(),
            )
        } else {
            Vec::new()
        };
        // scriptlet 只受 `$jsinject` 抑制：`$elemhide` / `$generichide` / `$specifichide`
        // 是元素隐藏维度，Go 侧也由 jsinject 单独把关（exemption.go:22-24）。
        let calls = if exemption.allows_jsinject() {
            state.scriptlets.get(hostname)
        } else {
            Vec::new()
        };
        drop(state);

        let (js, skipped_scriptlets) = crate::scriptlets::generate_injection_js(&calls);
        let css = generate_batched_css(&selectors);
        AssetBundle {
            css,
            js,
            css_selectors: selectors.len(),
            scriptlets: calls.len().saturating_sub(skipped_scriptlets.len()),
            skipped_scriptlets,
        }
    }

    /// 2026-12-15 用户令：S-B5 T2/C1——该主机名在给定豁免下是否**可能**产生任意注入资产
    /// （只查"有没有"，不生成 CSS/JS 字符串；供 `zen-net` 作文档导航是否整段缓冲的保守上界）。
    ///
    /// 与 [`Self::injection_assets`] 同口径、同 5 类资产与同一豁免规则：
    /// * `$elemhide`（`allows_cosmetic` = false）：cosmetic / extended / css_rules 都不算资产；
    /// * `$generichide` / `$specifichide`：cosmetic 按通用/特定两类取舍（与 `get_filtered` 一致）；
    /// * `$jsinject`（`allows_jsinject` = false）：scriptlet 与 js_rules 都不算资产；
    /// * scriptlet 只算 Go bundle 注册表认识的名字（`split_supported_calls` 会跳过未知名，
    ///   与注入时实际生成 JS 的集合一致）。
    ///
    /// 返回 `false` 时 `inject_into_response_with_exemption` 必不插入任何内容——调用方据此
    /// 跳过整段缓冲；返回 `true` 是保守上界（宁可多缓冲，不可漏注入）。
    pub fn has_injection_assets(&self, hostname: &str, exemption: Exemption) -> bool {
        let state = self.inner.read();
        let has_cosmetic = exemption.allows_cosmetic()
            && (!state
                .cosmetic
                .get_filtered(
                    hostname,
                    exemption.allows_generic_cosmetic(),
                    exemption.allows_specific_cosmetic(),
                )
                .is_empty()
                || !state.extended.get(hostname).is_empty()
                || !state.css_rules.get(hostname).is_empty());
        let has_scriptlets = exemption.allows_jsinject()
            && !split_supported_calls(state.scriptlets.get(hostname))
                .0
                .is_empty();
        let has_js_rules =
            exemption.allows_jsinject() && !state.js_rules.get(hostname).is_empty();
        has_cosmetic || has_scriptlets || has_js_rules
    }

    /// 按一次页面注入实际需要的 5 类资产（cosmetic/scriptlet 已按豁免过滤）。
    fn injection_assets(&self, hostname: &str, exemption: Exemption) -> InjectionAssets {
        let state = self.inner.read();
        let (cosmetic_css, css_selectors) = if exemption.allows_cosmetic() {
            let selectors = state.cosmetic.get_filtered(
                hostname,
                exemption.allows_generic_cosmetic(),
                exemption.allows_specific_cosmetic(),
            );
            (generate_batched_css(&selectors), selectors.len())
        } else {
            (String::new(), 0)
        };
        // scriptlet 只把 Go bundle 注册表认识的名字放进调用表；未知名字安全跳过
        // （Go 的 bundle 对未注册名字本来也只是打一条 debug 日志后返回），并回传名字。
        let (scriptlets, skipped_scriptlets) = if exemption.allows_jsinject() {
            split_supported_calls(state.scriptlets.get(hostname))
        } else {
            (Vec::new(), Vec::new())
        };
        // `$elemhide` 同时抑制扩展 CSS 与 css-rule；`$jsinject` 同时抑制 js-rule
        // （见 zen-core `exemption.rs` 的语义表）。
        let (extended, css_rules) = if exemption.allows_cosmetic() {
            (state.extended.get(hostname), state.css_rules.get(hostname))
        } else {
            (Vec::new(), Vec::new())
        };
        let js_rules = if exemption.allows_jsinject() {
            state.js_rules.get(hostname)
        } else {
            Vec::new()
        };
        InjectionAssets {
            cosmetic_css,
            css_selectors,
            scriptlets,
            extended,
            css_rules,
            js_rules,
            skipped_scriptlets,
        }
    }

    /// 只取 CSS（测试/诊断）。
    pub fn css_for(&self, hostname: &str) -> String {
        let selectors = self.inner.read().cosmetic.get(hostname);
        generate_batched_css(&selectors)
    }

    /// 按豁免位生成 cosmetic CSS（诊断/测试：与资产端点 `?ex=` 口径一致）。
    pub fn injection_css_for(&self, hostname: &str, exemption: Exemption) -> String {
        self.injection_assets(hostname, exemption).cosmetic_css
    }

    /// 只取 scriptlet JS（测试/诊断）。
    pub fn js_for(&self, hostname: &str) -> String {
        let calls = self.inner.read().scriptlets.get(hostname);
        crate::scriptlets::generate_injection_js(&calls).0
    }

    /// 本地端点资产：按路径取某主机名对应的资产正文；无规则返回 `None`（端点回 404）。
    ///
    /// 对齐 Go `internal/asset/engine.go:141-168 assetBytes` 与 `asset/handler.go:60-108`：
    /// 空资产 = 404，非空 = 200 + 对应 Content-Type（由端点层设置）。
    pub fn asset_bytes(&self, hostname: &str, path: &str) -> Option<Vec<u8>> {
        self.asset_bytes_with_exemption(hostname, path, Exemption::NONE)
    }

    /// 带豁免位的资产：端点从 `?ex=` 解码后传入，与注入时的过滤口径保持一致。
    pub fn asset_bytes_with_exemption(
        &self,
        hostname: &str,
        path: &str,
        exemption: Exemption,
    ) -> Option<Vec<u8>> {
        let state = self.inner.read();
        match path {
            COSMETIC_CSS_PATH => {
                if !exemption.allows_cosmetic() {
                    return None;
                }
                let selectors = state.cosmetic.get_filtered(
                    hostname,
                    exemption.allows_generic_cosmetic(),
                    exemption.allows_specific_cosmetic(),
                );
                let css = generate_batched_css(&selectors);
                (!css.is_empty()).then(|| css.into_bytes())
            }
            CSS_RULE_PATH => {
                if !exemption.allows_cosmetic() {
                    return None;
                }
                let rules = state.css_rules.get(hostname);
                (!rules.is_empty()).then(|| rules.concat().into_bytes())
            }
            SCRIPTLETS_PATH => {
                if !exemption.allows_jsinject() {
                    return None;
                }
                let (calls, _skipped) = split_supported_calls(state.scriptlets.get(hostname));
                (!calls.is_empty()).then(|| scriptlet_asset(&calls))
            }
            EXTENDED_CSS_PATH => {
                if !exemption.allows_cosmetic() {
                    return None;
                }
                let rules = state.extended.get(hostname);
                (!rules.is_empty()).then(|| extended_css_asset(&rules))
            }
            JS_RULE_PATH => {
                if !exemption.allows_jsinject() {
                    return None;
                }
                let scripts = state.js_rules.get(hostname);
                (!scripts.is_empty()).then(|| js_rule_asset(&scripts))
            }
            _ => None,
        }
    }

    /// 已存储的 `#?#` 扩展选择器规则条数。
    pub fn extended_rule_count(&self) -> usize {
        self.inner.read().extended_rules
    }

    /// 已存储的 `#$#` CSS 注入规则条数。
    pub fn css_rule_count(&self) -> usize {
        self.inner.read().css_rule_rules
    }

    /// 已存储的 `#%#` JS 注入规则条数。
    pub fn js_rule_count(&self) -> usize {
        self.inner.read().js_rule_rules
    }

    /// 已存储的元素隐藏主规则数（含 generic）。
    pub fn cosmetic_rule_count(&self) -> usize {
        self.inner.read().cosmetic_rules
    }

    /// 已存储的 scriptlet 规则数。
    pub fn scriptlet_rule_count(&self) -> usize {
        self.inner.read().scriptlet_rules
    }

    /// 名字不在 Go scriptlet bundle 注册表里的规则条数（按规则计，含例外）。
    pub fn unknown_scriptlet_rule_count(&self) -> usize {
        self.inner.read().unknown_scriptlet_rules
    }

    /// 未知 scriptlet 名字（去重、按名字排序；生产注入时会安全跳过这些调用）。
    pub fn unknown_scriptlet_names(&self) -> Vec<String> {
        self.inner
            .read()
            .unknown_scriptlet_names
            .iter()
            .cloned()
            .collect()
    }

    /// 把元素隐藏 CSS/JS 注入到 HTML 响应（无豁免）。
    pub fn inject_into_response(
        &self,
        hostname: &str,
        res: &mut ResInfo,
    ) -> Result<InjectionReport, InjectorError> {
        self.inject_into_response_with_exemption(hostname, res, Exemption::NONE)
    }

    /// 带元素隐藏例外的注入：`@@...$elemhide` 等命中后按类跳过对应内容。
    ///
    /// 豁免只决定"生成哪些资产"，body 解码/重编码/锚点插入逻辑完全共用；零豁免
    /// （[`Exemption::NONE`]）与 [`Self::inject_into_response`] 逐字节一致。
    ///
    /// 压缩体（`Content-Encoding: gzip/deflate/br/zstd`，含多层）先按原编码链解压，
    /// 改写后按**同一条编码链**重编码，并保留原 `Content-Encoding` 头。
    /// 解不开（数据损坏/编码不支持/字符集不可表示）时返回 `Ok(report)` 且 `inserted=false`，
    /// 响应体保持原始字节原样透传：注入失败是**可恢复**的，不能让它把整条响应搞坏
    /// （Go: `internal/filter/filter.go:378-384` 只记日志继续；解码错误在
    /// `internal/httprewrite/rawbody.go:56-64` 也是向上返回后跳过改写）。
    pub fn inject_into_response_with_exemption(
        &self,
        hostname: &str,
        res: &mut ResInfo,
        exemption: Exemption,
    ) -> Result<InjectionReport, InjectorError> {
        if res.body.is_empty() {
            return Ok(InjectionReport {
                skipped_reason: Some("empty response body".to_string()),
                ..InjectionReport::default()
            });
        }

        // 先取规则：没有规则就不必付解压/重编码的 CPU 成本。
        let assets = self.injection_assets(hostname, exemption);
        if assets.is_empty() {
            // 豁免命中导致资产为空时给独立文案，避免和"该站真的没有规则"混为一谈；
            // 零豁免路径的文案保持原样（字节级兼容）。
            let reason = if exemption.is_empty() {
                "no injection rules for this host".to_string()
            } else {
                "cosmetic injection disabled by exception rule".to_string()
            };
            return Ok(InjectionReport {
                skipped_reason: Some(reason),
                ..InjectionReport::default()
            });
        }

        // 解压 + 字符集/UTF-8 校验。失败即放弃改写并原样透传（此时 res 尚未被修改）。
        let decoded = match decode_body(res) {
            Ok(decoded) => decoded,
            Err(e) => {
                let reason = e.to_string();
                // 防御: 压缩体解不开/编码不支持时不能让整页注入失败，只能原样透传原始字节
                // | 依据: Go internal/httprewrite/rawbody.go:56-64 解码/读取出错向上返回后跳过改写
                // | 移除: 客户端侧不再需要 HTML 注入（或上游全部改发 identity）之后
                zen_core::zlog_debug!("skip HTML injection for {hostname}: {reason}");
                return Ok(InjectionReport {
                    skipped_reason: Some(reason),
                    ..InjectionReport::default()
                });
            }
        };

        // 每个实际注入的资源分配独立 nonce，并改写响应头/meta 里的 CSP
        // （Go `internal/asset/engine.go:109-135` 的顺序：scriptlets → jsrule →
        // extendedcss → cosmetic.css → cssrule.css）。
        let mut payload = String::new();
        let mut ops: Vec<CspPatch> = Vec::new();
        // 样式资产带内容指纹：内容不变则网址不变（可长期缓存），内容一改网址就变。
        let css_version = if assets.cosmetic_css.is_empty() {
            None
        } else {
            Some(version_of(assets.cosmetic_css.as_bytes()))
        };
        if !assets.scriptlets.is_empty() {
            push_asset_tag(
                &mut payload,
                &mut ops,
                SCRIPTLETS_PATH,
                CspKind::Script,
                exemption,
                hostname,
                None,
            );
        }
        if !assets.js_rules.is_empty() {
            push_asset_tag(
                &mut payload,
                &mut ops,
                JS_RULE_PATH,
                CspKind::Script,
                exemption,
                hostname,
                None,
            );
        }
        if !assets.extended.is_empty() {
            push_asset_tag(
                &mut payload,
                &mut ops,
                EXTENDED_CSS_PATH,
                CspKind::Script,
                exemption,
                hostname,
                None,
            );
        }
        if !assets.cosmetic_css.is_empty() {
            // 统一外链：`?h=` 自带站点身份，不依赖来源头，也没有体积阈值这种会漂移的判断。
            push_asset_tag(
                &mut payload,
                &mut ops,
                COSMETIC_CSS_PATH,
                CspKind::Style,
                exemption,
                hostname,
                css_version,
            );
        }
        if !assets.css_rules.is_empty() {
            push_asset_tag(
                &mut payload,
                &mut ops,
                CSS_RULE_PATH,
                CspKind::Style,
                exemption,
                hostname,
                None,
            );
        }

        // meta 里的 CSP 同样会拦注入标签；改不动就保持原 HTML（fail-open，见 `csp.rs`）。
        // 2026-12-13（用户令：文档请求内存增量必须 < 4MB/3 次）：未命中 CSP 时**借用**原文本，
        // 不再 clone 整页。旧实现 `decoded.text.clone()` 让 1.5MB 文档多存活一整份（峰值 +1.5MB），
        // 而两支分支交给 `append_head_contents` 的字节完全相同（None ⇔ 原文）。
        let patched_html = patch_meta_html(&decoded.text, &ops);
        let html_for_inject: &[u8] = match patched_html.as_ref() {
            Some(html) => html.as_bytes(),
            None => decoded.text.as_bytes(),
        };
        let rewritten = append_head_contents(html_for_inject, payload.as_bytes());
        // 按与响应原编码相同的链重编码。编码失败同样放弃改写、原样透传，
        // 绝不把编码不匹配的字节发给客户端。
        // `encode` 消费入参：identity 时直接返回入参，压缩时以入参为新缓冲起点（原先再 `to_vec`
        // 一次，整页又多一份）。
        let encoded_body = match decoded.encode(rewritten.bytes) {
            Ok(body) => body,
            Err(e) => {
                let reason = e.to_string();
                // 防御: 重编码失败必须放弃改写并透传原文，不能发半截/错编码内容
                // | 依据: Go internal/httprewrite/rawbody.go:61-64 读取 body 失败即返回、不替换响应
                // | 移除: 能证明 encode 只剩 OOM 一种失败（此时进程本身已不可保）之后
                zen_core::zlog_debug!("skip HTML injection for {hostname}: {reason}");
                return Ok(InjectionReport {
                    skipped_reason: Some(reason),
                    ..InjectionReport::default()
                });
            }
        };

        let original_encoding = res.header("Content-Encoding").map(ToOwned::to_owned);
        res.body = encoded_body;
        res.set_header("Content-Length", &res.body.len().to_string());
        // 重编码保持原编码链，Content-Encoding 头原样回写（防未来上游误删）。
        if let Some(encoding) = original_encoding {
            res.set_header("Content-Encoding", &encoding);
        }
        // 字符集口径（Go zen-plus `internal/httprewrite/rawbody.go:285-314` `bodyCharsetCodec`）：
        // * 旧式编码（GBK/Shift_JIS/windows-125x 等）：正文已按原字符集重编码（`encode`），
        //   原 `Content-Type`（含 charset）**原样保留**；
        // * UTF-8 / UTF-16 转 UTF-8 / 嗅探转 UTF-8：改写后正文是 UTF-8，头规范为
        //   `text/html; charset=utf-8`（保持既有行为）。
        if !decoded.charset.preserves_legacy() {
            res.set_header("Content-Type", "text/html; charset=utf-8");
        }
        // 只在响应确实注入成功后才放宽 CSP：注入失败时绝不留下"策略变宽但没内容"的状态。
        patch_headers(res, &ops);
        // 2026-12-15 用户令：S-B6 F-B6.5b——注入改写正文后同步更新 ETag/Cache-Control
        // （强校验器必须与改写后正文一致；未命中/失败路径不经过这里，头值保持原样）。
        crate::httprewrite::refresh_rewritten_validators(res);

        Ok(InjectionReport {
            inserted: true,
            anchor: Some(rewritten.anchor),
            css_selectors: assets.css_selectors,
            scriptlets: assets.scriptlets.len(),
            skipped_scriptlets: assets.skipped_scriptlets.clone(),
            skipped_reason: None,
        })
    }
}

/// 一次页面注入实际需要的 5 类资产。
struct InjectionAssets {
    cosmetic_css: String,
    css_selectors: usize,
    scriptlets: Vec<ScriptletCall>,
    extended: Vec<String>,
    css_rules: Vec<String>,
    js_rules: Vec<String>,
    /// 资产里被安全跳过的 scriptlet 名（名字不在 Go bundle 注册表里）。
    skipped_scriptlets: Vec<String>,
}

impl InjectionAssets {
    fn is_empty(&self) -> bool {
        self.cosmetic_css.is_empty()
            && self.scriptlets.is_empty()
            && self.extended.is_empty()
            && self.css_rules.is_empty()
            && self.js_rules.is_empty()
    }
}

/// 追加一个外部资产标签，并记录对应的 CSP 放行操作。
///
/// 标签格式逐字对齐 Go `internal/asset/engine.go:170-176`。
fn push_asset_tag(
    payload: &mut String,
    ops: &mut Vec<CspPatch>,
    path: &str,
    kind: CspKind,
    exemption: Exemption,
    host: &str,
    version: Option<u64>,
) {
    let nonce = new_nonce();
    let url = asset_url_with_version(path, exemption, host, version);
    match kind {
        CspKind::Script => {
            payload.push_str(&format!(
                r#"<script nonce="{nonce}" src="{url}"></script>"#
            ));
        }
        CspKind::Style => {
            payload.push_str(&format!(
                r#"<link rel="stylesheet" nonce="{nonce}" href="{url}">"#
            ));
        }
    }
    ops.push(CspPatch {
        nonce,
        kind,
        resource_url: url,
    });
}

/// 资产内容指纹（64 位）。只在注入路径上对样式正文算一次，240 KB 量级约 0.1–0.2 毫秒。
fn version_of(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// scriptlet 资产：完整 bundle + 调用表（Go `scriptlet/injector.go:50-72`）。
fn scriptlet_asset(calls: &[ScriptletCall]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SCRIPTLET_BUNDLE.len() + calls.len() * 64);
    out.extend_from_slice(SCRIPTLET_BUNDLE);
    out.extend_from_slice(b"(()=>{");
    for call in calls {
        // `canonical` 是 JSON 数组（`["name","arg"]`）；去掉外层方括号即为 Go 的
        // `argList` 渲染形式，配合 bundle 的 `scriptlet(...)` 全局函数执行。
        let inner = call.canonical.trim_start_matches('[');
        let inner = inner.strip_suffix(']').unwrap_or(inner);
        out.extend_from_slice(
            format!("try{{scriptlet({inner})}}catch(ex){{console.error(ex);}}").as_bytes(),
        );
    }
    out.extend_from_slice(b"})();");
    out
}

/// 把 scriptlet 调用分成"Go bundle 支持 / 不支持"两组。
///
/// 不支持的名字**不进调用表**：Go 的 `bundle.js` 对未注册名字只打一条 debug 日志后返回
/// （末尾 `rc.has(e)` 分支），不执行任何代码；这里提前筛掉，既能避免无意义地加载/执行
/// 68 KB bundle 资产，也能把跳过的名字回填进注入报告。
fn split_supported_calls(calls: Vec<ScriptletCall>) -> (Vec<ScriptletCall>, Vec<String>) {
    let mut supported = Vec::with_capacity(calls.len());
    let mut skipped = Vec::new();
    for call in calls {
        match call.args.first() {
            Some(name) if is_bundle_scriptlet(name) => supported.push(call),
            Some(name) => skipped.push(name.clone()),
            // 解析层保证至少有一个参数（空参数表在 `parse_scriptlet_rule` 就报错）。
            None => {}
        }
    }
    (supported, skipped)
}

/// 扩展 CSS 资产：外层 IIFE 包 bundle + `extendedCSS("<规则串>")`（Go `extendedcss/injector.go:80-96`）。
///
/// 官方现行 bundle 不再挂 `window.extendedCSS` 全局；调用必须与 bundle 同处一个 IIFE
/// （`(()=>{ bundle\nextendedCSS("…")})();`，与 Go injector.go:88-95 逐字节一致）。
fn extended_css_asset(rules: &[String]) -> Vec<u8> {
    let joined = rules.join("\n");
    let encoded = serde_json::to_string(&joined).unwrap_or_else(|_| "\"\"".to_string());
    let mut out = Vec::with_capacity(EXTENDED_CSS_BUNDLE.len() + encoded.len() + 64);
    out.extend_from_slice(b"(()=>{");
    out.extend_from_slice(EXTENDED_CSS_BUNDLE);
    out.extend_from_slice(b"\nextendedCSS(");
    out.extend_from_slice(encoded.as_bytes());
    out.extend_from_slice(b")})();");
    out
}

/// JS 注入资产：`(function(){ ...; })();`，空脚本跳过、缺分号补齐
/// （Go `jsrule/injector.go:63-77`）。
fn js_rule_asset(scripts: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"(function(){");
    for script in scripts {
        out.extend_from_slice(script.as_bytes());
        if !script.ends_with(';') {
            out.push(b';');
        }
    }
    out.extend_from_slice(b"})();");
    out
}

/// 按 Go `cosmetic/injector.go:69-83` 生成合并 CSS：每 100 条选择器一个规则块。
///
/// `:style(...)` 规则以 [`STYLE_ENTRY_PREFIX`] 编码存放在同一个选择器表里（这样
/// 宿主域名匹配与 `#@#` 例外排除继续沿用同一套逻辑），这里解码成独立的 `sel{decls}`。
fn generate_batched_css(selectors: &[String]) -> String {
    const BATCH_SIZE: usize = 100;
    let mut out = String::new();
    let mut plain: Vec<&String> = Vec::with_capacity(selectors.len());
    for entry in selectors {
        match decode_style_entry(entry) {
            Some((base, decls)) => {
                out.push_str(base);
                out.push('{');
                out.push_str(decls);
                out.push('}');
            }
            None => plain.push(entry),
        }
    }
    for batch in plain.chunks(BATCH_SIZE) {
        let joined = batch
            .iter()
            .map(|entry| entry.as_str())
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&joined);
        out.push_str("{display:none!important;}");
    }
    out
}

/// `:style(...)` 条目在存储时的分隔前缀（U+0001 不可能出现在合法的 CSS 选择器里）。
const STYLE_ENTRY_PREFIX: char = '\u{1}';

/// 把 `sel:style(decls)` 拆成 `(sel, decls)`。
///
/// 只认"最外层包裹整个尾巴"的 `:style(`：`sel:style(a:b)` ✔，
/// `sel:not(:style(x))` ✘（选择器里出现 `:style` 但没有以它结尾）。
fn split_style_selector(selector: &str) -> Option<(&str, &str)> {
    const MARKER: &str = ":style(";
    if !selector.ends_with(')') {
        return None;
    }
    let idx = selector.rfind(MARKER)?;
    let base = &selector[..idx];
    let decls = &selector[idx + MARKER.len()..selector.len() - 1];
    if base.is_empty() || decls.trim().is_empty() {
        return None;
    }
    // 括号必须正好在末尾闭合：`sel:style(a(b):c)` 里的 `)` 也可能是内层的。
    if !base_paren_balanced(&selector[idx + MARKER.len() - 1..]) {
        return None;
    }
    Some((base, decls))
}

fn base_paren_balanced(s: &str) -> bool {
    // 判据：开括号后深度回到 0 的位置**必须正好是字符串末尾**，否则 `:style(...)` 后面
    // 还挂着别的东西（例如 `:style(x) > div`），按声明块处理会生成非法 CSS。
    let chars: Vec<char> = s.chars().collect();
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &c) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
                if depth == 0 {
                    return i + 1 == chars.len();
                }
            }
            _ => {}
        }
    }
    depth == 0
}

/// 把 AdGuard 风格 `sel {a:b; c:d}` 归一成 `sel:style(a:b; c:d)`。
///
/// 真实语料里两种写法都存在（例如 `cyberchef.org###workspace-wrapper > [id][style*="height"]
/// {height: 100% !important}`）。只认"整条尾巴是一个花括号声明块"的形态：
/// 选择器部分本身不允许再出现花括号，声明块必须非空。
fn normalize_brace_style_rule(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if !trimmed.ends_with('}') {
        return None;
    }
    let idx = trimmed.rfind('{')?;
    let selector = trimmed[..idx].trim_end();
    let decls = trimmed[idx + 1..trimmed.len() - 1].trim();
    if selector.is_empty() || decls.is_empty() {
        return None;
    }
    if selector.contains('{') || selector.contains('}') {
        return None;
    }
    Some(format!("{selector}:style({decls})"))
}

fn decode_style_entry(entry: &str) -> Option<(&str, &str)> {
    let rest = entry.strip_prefix(STYLE_ENTRY_PREFIX)?;
    let (base, decls) = rest.split_once(STYLE_ENTRY_PREFIX)?;
    if base.is_empty() || decls.is_empty() {
        return None;
    }
    Some((base, decls))
}

#[cfg(test)]
mod style_selector_tests {
    use super::*;

    #[test]
    fn adguard_brace_style_rule_is_normalized() {
        // 真实语料：`cyberchef.org###workspace-wrapper > [id][style*="height"] {height: 100% !important}`
        let body = r#"#workspace-wrapper > [id][style*="height"] {height: 100% !important}"#;
        let normalized = normalize_brace_style_rule(body).expect("should normalize");
        assert_eq!(
            normalized,
            r#"#workspace-wrapper > [id][style*="height"]:style(height: 100% !important)"#
        );
        let sanitized = sanitize_css_selector(&normalized).expect("sanitized");
        let (base, decls) = split_style_selector(&sanitized).expect("split");
        assert!(base.starts_with("#workspace-wrapper"));
        assert_eq!(decls, "height: 100% !important");
        // 不含花括号的普通选择器不应被当成声明块
        assert!(normalize_brace_style_rule(".ad").is_none());
        assert!(normalize_brace_style_rule(".ad {  }").is_none());
    }

    #[test]
    fn style_declaration_with_semicolon_is_allowed() {
        // EasyList 真实写法：`anikore.jp##html[class^="loading"]:style(visibility:visible !important;)`
        let ok = sanitize_css_selector("html[class^=\"loading\"]:style(visibility: visible !important;)");
        assert!(ok.is_ok(), "`;` 出现在 :style() 里应当允许: {ok:?}");
        let selector = ok.expect("sanitized");
        let (base, decls) = split_style_selector(&selector).expect("should split style rule");
        assert_eq!(base, "html[class^=\"loading\"]");
        assert_eq!(decls, "visibility: visible !important;");
    }

    #[test]
    fn style_multi_declaration_renders_as_own_block() {
        let selector = sanitize_css_selector(".ad:style(opacity: 0; height: 0px)").expect("sanitized");
        let (base, decls) = split_style_selector(&selector).expect("split");
        let entry = format!("{STYLE_ENTRY_PREFIX}{base}{STYLE_ENTRY_PREFIX}{decls}");
        let css = generate_batched_css(&[entry, ".other".to_string()]);
        assert!(css.contains(".ad{opacity: 0; height: 0px}"), "css={css}");
        assert!(css.contains(".other{display:none!important;}"), "css={css}");
        // 普通选择器不能被塞进 style 块里
        assert!(!css.contains(".other{opacity"), "css={css}");
    }

    #[test]
    fn semicolon_outside_parentheses_is_still_rejected() {
        assert!(sanitize_css_selector("div;body{color:red}").is_err());
        assert!(sanitize_css_selector("div}").is_err());
        assert!(sanitize_css_selector("div@import").is_err());
    }

    #[test]
    fn escaped_style_tag_close_is_rejected_after_decoding() {
        // `</st\79le>` 解码后是 `</style>`，必须拒绝（否则能闭合 <style> 注入 HTML）。
        let escaped = format!("div</st{}le>", "\\79");
        assert!(sanitize_css_selector(&escaped).is_err(), "input={escaped}");
        assert!(sanitize_css_selector("div</STYLE>").is_err());
    }

    #[test]
    fn style_marker_not_at_tail_is_not_treated_as_style_rule() {
        // `:style(` 出现在中间时不按声明块处理，仍按普通选择器存储（这里断言不会被误拆）
        assert!(split_style_selector(".a:style(x) > div").is_none());
        assert!(split_style_selector(".a:style()").is_none());
        assert!(split_style_selector(":style(a:b)").is_none());
        assert!(split_style_selector(".a:has(.b)").is_none());
    }
}

/// [`CosmeticInjector::classify_rule`] 的纯分类结果：只借用规则文本，不持有任何状态。
///
/// 拆出它的唯一目的是让"分类"（可并行、无锁）与"入库"（串行、取写锁）分开，
/// 语义上的真源仍是 [`CosmeticInjector::apply_classified`]——`add_rule` 就是
/// `apply_classified(classify_rule(..))`，两条路径不会漂移。
#[derive(Debug, Clone, Copy)]
pub enum ClassifiedRule<'a> {
    /// 不是本模块语法（调用方应转给网络规则引擎）。
    Unsupported,
    /// scriptlet 类：整条原文交给 `add_scriptlet_rule`（解析留到入库阶段）。
    Scriptlet(&'a str),
    /// 元素隐藏类（普通 / 扩展 / CSS·JS 注入）。
    Cosmetic(CosmeticRule<'a>),
}

/// 一条元素隐藏类规则的纯分类产物（`host`/`body` 借用自规则原文）。
#[derive(Debug, Clone, Copy)]
pub struct CosmeticRule<'a> {
    /// 标记类别（决定走 `cosmetic` / `extended` / `css_rules` / `js_rules` 哪张表）。
    pub kind: CosmeticKind,
    /// 是否按扩展 CSS 处理（`##div:has-text(x)` 这类）。
    pub extended: bool,
    /// 域名模式部分（`##` 之类标记左侧）。
    pub host: &'a str,
    /// 选择器/正文部分（标记右侧）。
    pub body: &'a str,
}

/// 一条元素隐藏类规则的标记类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CosmeticKind {
    Primary,
    Exception,
    ExtendedPrimary,
    ExtendedException,
    /// `#$?#` 扩展 CSS 注入（AdGuard）：规则体带扩展选择器/声明，无条件走 extendedcss。
    ExtendedInjectionPrimary,
    /// `#@$?#`：`#$?#` 的例外。
    ExtendedInjectionException,
    CssInjectionPrimary,
    CssInjectionException,
    JsPrimary,
    JsException,
}

/// 在规则里找**最先出现**的标记并切分，返回 (类别, 标记, 域名模式, 选择器/正文)。
///
/// 为什么不是“先试主规则正则、失败再试例外正则”（Go 的做法）：`host#@##ad` 里第一个
/// `##` 属于 `#@#` 标记，Go 的主规则正则会把域名切成 `host#@`、选择器切成 `ad`
/// （`asset/cosmetic/injector.go:36-45`）。按位置取最先出现的标记不会再犯。
pub fn split_cosmetic_rule(
    rule: &str,
) -> Option<(CosmeticKind, &'static str, &str, &str)> {
    // 顺序无关紧要：取索引最小的那个；同索引取更长的标记（`#@?#` vs `#?#` 不会同索引）。
    const MARKERS: &[(&str, CosmeticKind)] = &[
        // AdGuard 的「扩展 CSS 注入」标记（`#$?#` / `#@$?#`）：语法上是 `#$#` 的 `?` 变体，
        // 语义是"带扩展选择器（`:has()` / `:upward()` / `{ remove: true; }`）的 CSS 注入"。
        // 必须排在 `#$#` / `#?#` **之前**（同起点时取更长标记），否则会被切错。
        // 依据: 2026-12-09 实测 AdGuard Base filter 2068 条解析失败里 2048 条是这一类
        // （样本 `codec.kyiv.ua#$?#style[id="mdpDeblocker-css"] { remove: true; }`），
        // 之前落到网络规则解析器上变成 `unknown modifier "?#style[...]"`。
        ("#@$?#", CosmeticKind::ExtendedInjectionException),
        ("#$?#", CosmeticKind::ExtendedInjectionPrimary),
        ("#@?#", CosmeticKind::ExtendedException),
        ("#?#", CosmeticKind::ExtendedPrimary),
        ("#@$#", CosmeticKind::CssInjectionException),
        ("#$#", CosmeticKind::CssInjectionPrimary),
        ("#@%#", CosmeticKind::JsException),
        ("#%#", CosmeticKind::JsPrimary),
        ("#@#", CosmeticKind::Exception),
        ("##", CosmeticKind::Primary),
    ];

    // (start, marker_len, marker, kind)
    let mut best: Option<(usize, usize, &'static str, CosmeticKind)> = None;
    for (marker, kind) in MARKERS {
        if let Some(pos) = rule.find(marker) {
            let candidate = (pos, marker.len(), *marker, *kind);
            best = match best {
                Some(current) if current.0 < candidate.0 => Some(current),
                Some(current) if current.0 == candidate.0 && current.1 >= candidate.1 => {
                    Some(current)
                }
                _ => Some(candidate),
            };
        }
    }

    let (start, marker_len, marker, kind) = best?;
    let host = &rule[..start];
    let body = &rule[start + marker_len..];
    if body.is_empty() {
        return None;
    }
    Some((kind, marker, host, body))
}

/// 规则体是否命中 Go 认定的扩展伪类（[`EXTENDED_PSEUDO_CLASS_REGEX`]）。
pub fn has_extended_pseudo_class(body: &str) -> bool {
    EXTENDED_PSEUDO_CLASS_REGEX.is_match(body)
}

// ---------------------------------------------------------------------------
// CSS 选择器清洗（Go: asset/cosmetic/sanitizer.go）
// ---------------------------------------------------------------------------

static UNICODE_ESCAPE_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\\[0-9A-Fa-f]{1,6}").expect("valid unicode escape regex"));

/// 校验并清洗一个元素隐藏选择器。
///
/// 直接决定 `display:none` 规则能否安全内联进 `<style>`，所以比 Go 更严一点：
/// `</style>` 判定大小写不敏感（HTML 标签名大小写不敏感，`</STYLE>` 同样能闭合标签）。
pub fn sanitize_css_selector(input: &str) -> Result<String, String> {
    reject_style_close(input)?;

    let selector = decode_unicode_escapes(input);
    // 解码后才判 `</style>`：`</st\79le>` 这类十六进制转义在解码前看不出来，
    // 但浏览器解码后同样能闭合 `<style>` 标签（XSS 面）。
    reject_style_close(&selector)?;
    if !has_balanced_quotes_and_brackets(&selector) {
        return Err("selector has unbalanced quotes or brackets".to_string());
    }
    validate_selector(&selector).map_err(|e| format!("sanitize selector: {e}"))?;
    Ok(selector)
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

/// 拒绝任何能闭合 `<style>` 的片段。
///
/// 只判 `</style>` 是不够的（C-01，bh-core 审计）：HTML 解析器允许 `</style >`、
/// `</style\n>`、`</style/>`、`</style\t>` —— 结束标签名后允许空白/斜杠再到 `>`。
/// 合法 CSS 选择器里不可能出现 `</style`，所以这里直接按前缀拒绝（多拒无害，
/// 少拒就是可注入脚本的 XSS 面）。
fn reject_style_close(input: &str) -> Result<(), String> {
    if contains_ascii_case_insensitive(input, "</style") {
        return Err("selector contains a '</style' sequence which is not allowed".to_string());
    }
    Ok(())
}

/// 把 CSS 的 `\XXXX` 十六进制转义解码成字符（Go: `sanitizer.go:32-41`）。
fn decode_unicode_escapes(s: &str) -> String {
    UNICODE_ESCAPE_REGEX
        .replace_all(s, |caps: &regex::Captures<'_>| {
            let hex = caps[0].trim_start_matches('\\');
            match u32::from_str_radix(hex, 16) {
                Ok(code) => char::from_u32(code).map(|c| c.to_string()).unwrap_or_else(|| caps[0].to_string()),
                Err(_) => caps[0].to_string(),
            }
        })
        .into_owned()
}

/// 引号/括号平衡（Go: `sanitizer.go:44-103`）。
fn has_balanced_quotes_and_brackets(s: &str) -> bool {
    let mut stack: Vec<char> = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for c in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            '(' | '[' | '{' => stack.push(c),
            ')' | ']' | '}' => {
                let Some(last) = stack.pop() else {
                    return false;
                };
                let ok = matches!(
                    (last, c),
                    ('(', ')') | ('[', ']') | ('{', '}')
                );
                if !ok {
                    return false;
                }
            }
            _ => {}
        }
    }

    !in_single && !in_double && !escaped && stack.is_empty()
}

/// 危险序列检查（Go: `sanitizer.go:106-165`）。
fn validate_selector(s: &str) -> Result<(), String> {
    let chars: Vec<char> = s.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    // 括号深度：`:style(...)` 的声明列表里 `;` 是分隔符，不是 CSS 注入。
    // 只有**括号外的** `;` 会跳出当前声明块，才是危险字符。
    let mut depth = 0i32;

    for (i, &c) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                continue;
            }
            '"' => {
                in_double = true;
                continue;
            }
            _ => {}
        }
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('*') {
            return Err("found '/*' outside of quotes".to_string());
        }
        if c == '*' && next == Some('/') {
            return Err("found '*/' outside of quotes".to_string());
        }
        if c == '(' {
            depth += 1;
            continue;
        }
        if c == ')' {
            depth -= 1;
            if depth < 0 {
                return Err("unbalanced parenthesis".to_string());
            }
            continue;
        }
        if matches!(c, '{' | '}' | '@') || (c == ';' && depth == 0) {
            return Err(format!("found dangerous character '{c}' outside of quotes"));
        }
    }
    Ok(())
}
