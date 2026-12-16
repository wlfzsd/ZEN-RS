//! 修饰符总装：枚举分派（对应 Go `rulemodifiers.Modifier` 的三种接口与
//! `rule/rule.go` 的 ParseModifiers switch）。
//!
//! 用 enum 而不是 trait object，便于匹配与测试（任务书要求）；三类修饰符：
//! - [`Condition`]：匹配条件（全部命中）；内容类型**不在此列**——它们已按上游
//!   e9f2455 独立成 [`contenttype`] 位掩码（`$script`/`$~image`/`$document` 等）；
//! - [`Action`]：请求/响应改写动作；
//! - [`QueryModifier`]：查询参数改写。
//!
//! 另有惰性修饰符 `$popup` / `~popup`（[`ParsedModifier::Inert`]）：解析成功，
//! 但整条规则永不命中（网络层无法实现 popup 拦截），条数由
//! `NetworkRules::inert_count` 披露，不再被当成解析失败整条丢弃。
//!
//! 与 Go 快照的差异：Go `ParseModifiers` 只接线了 8 个参数化 + 11 个 flag 修饰符，
//! `cookie/csp/permissions/replace/denyallow/strict1p/strict3p` 虽有实现却无入口
//! （见 `rule/rule.go:58-113` 的 switch，全库 grep 0 处构造）。本移植按
//! `docs/INTERFACES.md` 与 lead 的裁决把它们全部接进解析器。

pub mod contenttype;
pub mod cookie;
pub mod csp;
pub mod denyallow;
pub mod domain;
pub mod header;
pub mod jsonprune;
pub mod method;
pub mod parseregexp;
pub mod permissions;
pub mod redirect;
pub mod removeheader;
pub mod removejsconstant;
pub mod removeparam;
pub mod replace;
pub mod scramblejs;
pub mod strictparty;
pub mod thirdparty;

use zen_core::exemption::Exemption;
use zen_core::types::{ReqInfo, ResInfo};

use crate::error::RuleError;

pub use cookie::Cookie;
pub use csp::Csp;
pub use denyallow::DenyAllow;
pub use domain::Domain;
pub use header::Header;
pub use jsonprune::JsonPrune;
pub use method::Method;
pub use permissions::Permissions;
pub use redirect::Redirect;
pub use removeheader::RemoveHeader;
pub use removejsconstant::RemoveJsConstant;
pub use removeparam::RemoveParam;
pub use replace::Replace;
pub use scramblejs::ScrambleJs;
pub use strictparty::StrictParty;
pub use thirdparty::ThirdParty;

/// 匹配条件修饰符。
#[derive(Debug, Clone)]
pub enum Condition {
    ThirdParty(ThirdParty),
    StrictParty(StrictParty),
    Domain(Domain),
    Method(Method),
    Header(Header),
    DenyAllow(DenyAllow),
}

impl Condition {
    /// 按 Go `rule.go:58-113` 的分派解析（参数 `modifier` 是**完整**修饰符文本，
    /// 带前导 `~` 与 `=值`）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let (name, has_value) = cut_modifier_name(modifier);

        if !has_value {
            // uBO 新语法别名：`$3p` = 第三方、`$1p` = 第一方，`~` 取反。
            // 依据: 2026-12-09 list_audit 实测缓存语料 472 条 `$3p`、51 条 `$~3p`
            // （EasyList/EasyPrivacy 已大量使用该写法），不映射就整条丢弃。
            // 移除: 不需要——这是纯语法别名。
            if matches!(name, "3p" | "1p") {
                let inverted = modifier.starts_with('~');
                let want_third_party = (name == "3p") != inverted;
                let text = if want_third_party {
                    "third-party"
                } else {
                    "~third-party"
                };
                return Ok(Self::ThirdParty(ThirdParty::parse(text)?));
            }
            if name == "third-party" {
                return Ok(Self::ThirdParty(ThirdParty::parse(modifier)?));
            }
            if matches!(name, "strict-first-party" | "strict1p") {
                return Ok(Self::StrictParty(StrictParty::parse("strict1p")?));
            }
            if matches!(name, "strict-third-party" | "strict3p") {
                return Ok(Self::StrictParty(StrictParty::parse("strict3p")?));
            }
            return Err(RuleError::new(
                modifier,
                format!("unknown modifier {:?}", modifier),
            ));
        }

        match name {
            "domain" => Ok(Self::Domain(Domain::parse(modifier)?)),
            "method" => Ok(Self::Method(Method::parse(modifier)?)),
            "header" => Ok(Self::Header(Header::parse(modifier)?)),
            "denyallow" => Ok(Self::DenyAllow(DenyAllow::parse(modifier)?)),
            "strict-first-party" => Ok(Self::StrictParty(StrictParty::parse(
                "strict1p",
            )?)),
            "strict-third-party" => Ok(Self::StrictParty(StrictParty::parse(
                "strict3p",
            )?)),
            _ => Err(RuleError::new(
                modifier,
                format!("unknown modifier {:?}", modifier),
            )),
        }
    }

    pub fn matches_req(&self, req: &ReqInfo) -> bool {
        match self {
            Self::ThirdParty(m) => m.matches_req(req),
            Self::StrictParty(m) => m.matches_req(req),
            Self::Domain(m) => m.matches_req(req),
            Self::Method(m) => m.matches_req(req),
            Self::Header(m) => m.matches_req(req),
            Self::DenyAllow(m) => m.matches_req(req),
        }
    }

    /// 响应侧匹配。`req` 可能缺失（契约 `Rule::should_match_res(&ResInfo)` 的形态）。
    pub fn matches_res(&self, req: Option<&ReqInfo>, res: &ResInfo) -> bool {
        match self {
            Self::ThirdParty(m) => m.matches_res(req),
            Self::StrictParty(m) => m.matches_res(req),
            Self::Domain(m) => m.matches_res(req, res),
            Self::Method(m) => m.matches_res(req),
            Self::Header(m) => m.matches_res(res),
            Self::DenyAllow(m) => m.matches_res(req, res),
        }
    }

    /// 请求侧匹配（[`crate::rule::ReqCtx`] 版，热路径用它）。
    ///
    /// 与 [`Condition::matches_req`] 判定等价：需要请求头/主机的四个条件
    /// （`$domain` / `$third-party` / `$strict-party` / `$denyallow`）复用上下文里已解析的
    /// 结果，其余条件照旧读原始请求。
    pub fn matches_req_ctx(&self, ctx: &crate::rule::ReqCtx<'_>) -> bool {
        match self {
            Self::ThirdParty(m) => m.matches_req_ctx(ctx),
            Self::StrictParty(m) => m.matches_req_ctx(ctx),
            Self::Domain(m) => m.matches_req_ctx(ctx),
            Self::Method(m) => m.matches_req(ctx.req()),
            Self::Header(m) => m.matches_req(ctx.req()),
            Self::DenyAllow(m) => m.matches_req_ctx(ctx),
        }
    }

    /// 响应侧匹配（[`crate::rule::ReqCtx`] 版，热路径用它）：`$domain` 复用上下文，
    /// 其余条件照旧读原始请求/响应。
    pub fn matches_res_ctx(
        &self,
        req: Option<&crate::rule::ReqCtx<'_>>,
        res: &ResInfo,
    ) -> bool {
        let raw_req = req.map(|ctx| ctx.req());
        match self {
            Self::ThirdParty(m) => m.matches_res(raw_req),
            Self::StrictParty(m) => m.matches_res(raw_req),
            Self::Domain(m) => m.matches_res_ctx(req, res),
            Self::Method(m) => m.matches_res(raw_req),
            Self::Header(m) => m.matches_res(res),
            Self::DenyAllow(m) => m.matches_res(raw_req, res),
        }
    }

    /// 例外规则能否取消主规则里的同名修饰符（Go `ConditionModifier.Cancels`）。
    pub fn cancels(&self, basic: &Condition) -> bool {
        match (self, basic) {
            (Self::ThirdParty(a), Self::ThirdParty(b)) => a.cancels(b),
            (Self::StrictParty(a), Self::StrictParty(b)) => a.cancels(b),
            (Self::Domain(a), Self::Domain(b)) => a.cancels(b),
            (Self::Method(a), Self::Method(b)) => a.cancels(b),
            (Self::Header(a), Self::Header(b)) => a.cancels(b),
            (Self::DenyAllow(a), Self::DenyAllow(b)) => a.cancels(b),
            _ => false,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::ThirdParty(_) => "third-party",
            Self::StrictParty(_) => "strict-party",
            Self::Domain(_) => "domain",
            Self::Method(_) => "method",
            Self::Header(_) => "header",
            Self::DenyAllow(_) => "denyallow",
        }
    }
}

/// 改写动作修饰符。
#[derive(Debug, Clone)]
pub enum Action {
    RemoveHeader(RemoveHeader),
    RemoveJsConstant(RemoveJsConstant),
    ScrambleJs(ScrambleJs),
    JsonPrune(JsonPrune),
    Csp(Csp),
    Permissions(Permissions),
    Replace(Replace),
    Cookie(Cookie),
    Redirect(Redirect),
}

impl Action {
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let (name, _has_value) = cut_modifier_name(modifier);
        match name {
            "removeheader" => Ok(Self::RemoveHeader(RemoveHeader::parse(modifier)?)),
            "remove-js-constant" => Ok(Self::RemoveJsConstant(RemoveJsConstant::parse(
                modifier,
            )?)),
            "scramblejs" => Ok(Self::ScrambleJs(ScrambleJs::parse(modifier)?)),
            "jsonprune" => Ok(Self::JsonPrune(JsonPrune::parse(modifier)?)),
            "csp" => Ok(Self::Csp(Csp::parse(modifier)?)),
            "permissions" => Ok(Self::Permissions(Permissions::parse(modifier)?)),
            "replace" => Ok(Self::Replace(Replace::parse(modifier)?)),
            "cookie" => Ok(Self::Cookie(Cookie::parse(modifier)?)),
            "redirect" | "redirect-rule" | "rewrite" => {
                Ok(Self::Redirect(Redirect::parse(modifier)?))
            }
            _ => Err(RuleError::new(
                modifier,
                format!("unknown modifier {:?}", modifier),
            )),
        }
    }

    /// 请求侧动作。返回是否有改动。
    pub fn modify_req(&self, req: &mut ReqInfo) -> bool {
        match self {
            Self::RemoveHeader(m) => m.modify_req(req),
            Self::RemoveJsConstant(m) => m.modify_req(req),
            Self::ScrambleJs(m) => m.modify_req(req),
            Self::Csp(m) => m.modify_req(req),
            Self::Permissions(m) => m.modify_req(req),
            Self::Replace(m) => m.modify_req(req),
            Self::Cookie(m) => m.modify_req(req),
            Self::JsonPrune(_) => false,
            Self::Redirect(_) => false,
        }
    }

    /// 响应侧动作。返回是否有改动。
    pub fn modify_res(&self, req: Option<&ReqInfo>, res: &mut ResInfo) -> bool {
        match self {
            Self::RemoveHeader(m) => m.modify_res(res),
            Self::RemoveJsConstant(m) => m.modify_res(req, res),
            Self::ScrambleJs(m) => m.modify_res(req, res),
            Self::JsonPrune(m) => m.modify_res(req, res),
            Self::Csp(m) => m.modify_res(res),
            Self::Permissions(m) => {
                // 帧限定修饰符只在 HTTPS 文档/iframe 响应上生效（permissions.go:50）。
                if m.is_frame_scoped() && !m.is_frame_load(req) {
                    return false;
                }
                m.modify_res(res)
            }
            Self::Replace(m) => m.modify_res(req, res),
            Self::Cookie(m) => m.modify_res(res),
            Self::Redirect(_) => false,
        }
    }

    /// Go `ActionModifier.Cancels`。
    pub fn cancels(&self, other: &Action) -> bool {
        match (self, other) {
            (Self::RemoveHeader(a), Self::RemoveHeader(b)) => a.cancels(b),
            (Self::RemoveJsConstant(a), Self::RemoveJsConstant(b)) => a.cancels(b),
            (Self::ScrambleJs(a), Self::ScrambleJs(b)) => a.cancels(b),
            (Self::JsonPrune(a), Self::JsonPrune(b)) => a.cancels(b),
            (Self::Csp(a), Self::Csp(b)) => a.cancels(b),
            (Self::Permissions(a), Self::Permissions(b)) => a.cancels(b),
            (Self::Replace(a), Self::Replace(b)) => a.cancels(b),
            (Self::Cookie(a), Self::Cookie(b)) => a.cancels(b),
            (Self::Redirect(a), Self::Redirect(b)) => a.cancels(b),
            _ => false,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::RemoveHeader(_) => "removeheader",
            Self::RemoveJsConstant(_) => "remove-js-constant",
            Self::ScrambleJs(_) => "scramblejs",
            Self::JsonPrune(_) => "jsonprune",
            Self::Csp(_) => "csp",
            Self::Permissions(_) => "permissions",
            Self::Replace(_) => "replace",
            Self::Cookie(_) => "cookie",
            Self::Redirect(m) => m.name(),
        }
    }

    pub fn redirect(&self) -> Option<&Redirect> {
        match self {
            Self::Redirect(m) => Some(m),
            _ => None,
        }
    }
}

/// 查询参数改写修饰符。
#[derive(Debug, Clone)]
pub enum QueryModifier {
    RemoveParam(RemoveParam),
}

impl QueryModifier {
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        Ok(Self::RemoveParam(RemoveParam::parse(modifier)?))
    }

    /// 入参是**原始编码段**（`raw_query.split('&')`），不是解码后的 (名, 值) 列表：
    /// Go B7 语义只删段、其余段原样保留（networkrules.go:402-406）。
    /// `method` / `has_body` 供 `$removeparam` 的方法白名单判定
    /// （Go `RemoveParamEligible`，removeparam.go:80-96）。
    pub fn modify_query(&self, segments: &mut Vec<String>, method: &str, has_body: bool) -> bool {
        match self {
            Self::RemoveParam(m) => m.modify_query(segments, method, has_body),
        }
    }

    /// 上游对齐：`QueryModifier.MayModify(query)`（zen-desktop a848b3d，#887）。
    ///
    /// 只看本修饰符在给定原始 query 段上**是否可能删掉参数**：不做 URL/domain 匹配、
    /// 不分配。返回 `false` ⇒ [`Self::modify_query`] 在这条 query 上恒 `false`。
    pub fn may_modify<'a, I>(&self, segments: I) -> bool
    where
        I: IntoIterator<Item = &'a str>,
    {
        match self {
            Self::RemoveParam(m) => m.may_modify(segments),
        }
    }

    pub fn cancels(&self, other: &QueryModifier) -> bool {
        match (self, other) {
            (Self::RemoveParam(a), Self::RemoveParam(b)) => a.cancels(b),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::RemoveParam(_) => "removeparam",
        }
    }
}

/// 解析一条修饰符文本后的归类结果（对应上游 `rule.go:92-210` 的 `ParseModifiers`）。
#[derive(Debug, Clone)]
pub enum ParsedModifier {
    /// 内容类型修饰符（`$script` / `$~image` / `$document` / `$doc` …）。
    ///
    /// v3.3（条目 3）：上游把内容类型独立成 `contenttype.Mask` 位掩码（rule.go:116-128），
    /// 不再是条件列表；`negated` 对应 `$~type`（进 `excluded` 掩码）。
    ContentType {
        /// 类型位（[`contenttype`] 里的常量，如 `SCRIPT`）。
        ty: u16,
        /// 是否取反（`$~script`）。
        negated: bool,
    },
    /// `$important`
    Important,
    /// 进 `ConditionModifiers.And`
    ConditionAnd(Condition),
    /// 进 `ActionModifiers`
    Action(Action),
    /// 进 `QueryModifiers`
    Query(QueryModifier),
    /// 元素隐藏例外位（`$elemhide` / `$generichide` / `$specifichide` / `$jsinject`）。
    ///
    /// 只对 `@@` 例外规则有语义：命中后由 `NetworkRules::active_exemptions` 汇总，
    /// 注入器据此按类跳过 cosmetic / scriptlet 注入（Go `internal/exemption`）。
    /// 主规则带这些修饰符时仍按惰性处理（`NetworkRules::parse_rule` 会把它标成
    /// inert），因为 `||example.org^$jsinject` 这种写法在 uBO/AdGuard 里只对例外
    /// 规则有意义，当成拦截规则会把整站拦掉。
    Exemption(Exemption),
    /// 惰性修饰符（当前只有 `$popup` / `~popup`）：解析成功，但整条规则永不命中。
    ///
    /// 依据: 任务书 2026-12-09——`$popup` 在网络层无法实现（uBO 靠注入脚本拦截
    /// `window.open`），因此不按解析失败丢弃 | 移除: 引入页面脚本注入且请求侧能
    /// 判定 popup 类型后，改回条件/动作实现。
    Inert,
    /// `$popup`：只匹配顶层文档导航的拦截规则（Go `Rule.Popup`，rule.go:36-42/578-585）。
    ///
    /// 2026-12-11 block_diff D 类修复：此前归 Inert（永不命中），导致 Go 拦、Rust 不拦
    /// （`||google.com/favicon.ico$popup`、`/gtm.js?$popup` 的 N 变体）。
    Popup,
    /// `$all`：上游里等于"零内容类型掩码（匹配一切，含 Unknown）＋ 拦导航"
    /// （rule.go:139-145）。本移植用 `FLAG_ALL|FLAG_POPUP` 两位表达匹配面/取消面，
    /// 内容类型掩码保持 0。
    All,
    /// `$all` 等当前无实现的 noop、以及纯下划线占位
    Noop,
}

/// 解析单个修饰符（Go `Rule.ParseModifiers` 的单次循环体）。
pub fn parse_modifier(modifier: &str) -> Result<ParsedModifier, RuleError> {
    if modifier.is_empty() {
        return Err(RuleError::new(modifier, "empty modifier"));
    }
    if is_noop_modifier(modifier) {
        return Ok(ParsedModifier::Noop);
    }

    let (name, has_value) = cut_modifier_name(modifier);

    // 内容类型（含 `$document`/`$doc` 与取反 `$~script`）：上游把它从条件列表里独立成
    // `contenttype.Mask`（rule.go:116-128）。`cut_modifier_name` 已剥掉前导 `~`，
    // 取反位要从原文单独判断；带 `=` 的形态（`$script:contains(…)` 等）不走这里。
    if !has_value {
        if let Some(ty) = contenttype::parse_modifier(name) {
            return Ok(ParsedModifier::ContentType {
                ty,
                negated: modifier.starts_with('~'),
            });
        }
    }

    if !has_value {
        match name {
            "important" => return Ok(ParsedModifier::Important),
            // `$all` = 全部内容类型 + `$popup`（Go rule.go:316-321），不参与 URL/条件筛选。
            // 2026-12-16 Go zen-plus 对齐（873a144 `rule.go:312-315`）：Go 只接受正向 `all`，
            // `$~all` 报错并整条丢弃；Rust 旧实现剥掉 `~` 后照样归 All（`$~all` 被当成 `$all`
            // 误拦一切），这里显式拒绝取反形态。
            "all" => {
                if modifier.starts_with('~') {
                    return Err(RuleError::new(modifier, "negated $all is not supported"));
                }
                return Ok(ParsedModifier::All);
            }
            // `$badfilter` 是装载期指令（Go badfilter.go:16-21），不参与匹配；
            // `Rule::parse` 扫描原文置 `badfilter` 标志，这里只放行不报错。
            "badfilter" => return Ok(ParsedModifier::Noop),
            // `$match-case`——Go 侧无实现（匹配本来就大小写敏感），
            // 接受但不改变行为；拒绝它会整条丢弃规则。
            "match-case" => return Ok(ParsedModifier::Noop),
            // `$network`（AdGuard 语法）= "这条规则按网络层生效"的提示；网络层本身就是
            // 本实现的执行位置，所以不改变判定 ⇒ Noop（**不是 Inert**：Inert 会让
            // `193.200.64.30$network` 这类拦截规则永不命中）。
            // 依据: 2026-12-09 实测装载 AdGuard Base filter 有 2887 条规则因
            // `unknown modifier "network"` 被整条丢弃（日志 samples: `193.200.64.30$network`、
            // `||103.179.189.35^$network`）；Go 侧 `internal/networkrules/rule/rule.go:42`
            // 的 `isNoopModifier` 同样跳过该修饰符。
            // 移除: 引入"仅浏览器层 / 仅网络层"分流后，改为真实 Condition。
            "network" => return Ok(ParsedModifier::Noop),
            // `$popup`：Go 语义不是"无法实现"，而是"只匹配顶层文档导航"的窄拦截规则
            // （rule.go:578-585：不带 $document/$all 的 popup 规则要求
            // `Sec-Fetch-Dest == "document"`）。`~popup` 取反在网络层没有对应语义，
            // 保持惰性（永不命中），与旧行为一致。
            "popup" => {
                if modifier.starts_with('~') {
                    return Ok(ParsedModifier::Inert);
                }
                return Ok(ParsedModifier::Popup);
            }
            // `$elemhide` / `$generichide` / `$specifichide` / `$jsinject`：uBO/AdGuard 的
            // **元素隐藏例外**选项，只对 `@@` 例外规则有意义：命中后汇总成
            // [`Exemption`] 传给注入器，按类跳过 cosmetic / scriptlet 注入。
            // 例外规则**不得**因此取消网络规则（真实语料 `@@||jetzt.de^$generichide`
            // 会把整站网络规则解禁，见 docs/BUGS.md BUG-14），`ExceptionRule::cancels`
            // 对带这些位的例外直接返回 false。
            // `~elemhide` 这类取反写法没有合法语义：保持 Inert，绝不因此打开豁免。
            "elemhide" | "generichide" | "specifichide" | "jsinject" => {
                if modifier.starts_with('~') {
                    return Ok(ParsedModifier::Inert);
                }
                return Ok(ParsedModifier::Exemption(exemption_flag(name)));
            }
            // `$redirect` / `$redirect-rule` **不带值**：uBO 里这种写法无意义（资源名必填），
            // 但真实语料里出现（`@@||google-analytics.com/analytics.js$redirect-rule,script,domain=mond.how`），
            // 用途是"在这条域名上取消某条重定向规则"。网络层无法表达"取消"，按惰性处理：
            // 永不命中 === Go 侧整条丢弃的效果，但会计入 `inert_count` 可见。
            "redirect" | "redirect-rule" => return Ok(ParsedModifier::Inert),
            // AdGuard 的 HTML 过滤 / 脚本插入语法：`$$script[wildcard="…"]`、
            // `$script[onload="…"]`、`$script:contains(…)`。它们的条件是"页面 HTML /
            // 脚本内容"，网络层拿不到页面内容 ⇒ 归 Inert（永不命中）。
            // 依据: 2026-12-09 实测 AdGuard Base filter `$$script[...]`、AdGuard Spyware
            // filter `$script:contains(...)` 均报 unknown modifier 并被整条丢弃。
            // 移除: 引入 HTML 过滤 / 脚本注入后改为真实条件。
            _ if is_adguard_html_filter(name) => return Ok(ParsedModifier::Inert),
            // `$extension` / `$app` / `$content` / `$urltransform` / `$stealth`：
            // AdGuard/ABP 扩展与"应用内规则"语义，网络层无从判断 ⇒ Inert。
            // 依据: 2026-12-09 —— 这些修饰符在本实现的未知修饰符清单里，报错会连规则一起丢。
            // 移除: 支持相应扩展能力后按真实语义实现。
            "extension" | "app" | "content" | "urltransform" | "stealth"
            // `$genericblock` / `$urlblock`：uBO 的"关闭通用/URL 层拦截"开关，
            // 只对 uBO 内部匹配阶段有意义；网络层没有这两级区分 ⇒ Inert。
            // 依据: 2026-12-09 list_audit 实测 25 条 genericblock、16 条 urlblock。
            | "genericblock" | "urlblock"
            // `$xmlprune`：uBO 的 XML 响应裁剪，需要解析 XML 响应体；未实现 ⇒ Inert。
            // 依据: 同上，6 条。
            | "xmlprune" => {
                return Ok(ParsedModifier::Inert)
            }
            "removeparam" => {
                return Ok(ParsedModifier::Query(QueryModifier::parse(modifier)?))
            }
            "cookie" | "csp" | "permissions" | "replace" => {
                return parse_action(modifier)
            }
            "rewrite" => {
                return parse_action(modifier)
            }
            _ => {}
        }

        if name == "third-party" || matches!(name, "3p" | "1p") {
            return Ok(ParsedModifier::ConditionAnd(Condition::parse(modifier)?));
        }

        if matches!(
            name,
            "strict-first-party" | "strict1p" | "strict-third-party" | "strict3p"
        ) {
            return Ok(ParsedModifier::ConditionAnd(Condition::parse(modifier)?));
        }

        return Err(RuleError::new(
            modifier,
            format!("unknown modifier {:?}", modifier),
        ));
    }

    match name {
        // AdGuard HTML 过滤的**带值**形态（`$@$script[tag-content=…]`、`$script[onload="…"]`）
        // 也常出现在 `@@` 例外里；同样归惰性（网络层拿不到页面内容）。
        _ if is_adguard_html_filter(name) => Ok(ParsedModifier::Inert),
        "domain" | "method" | "header" | "denyallow" => {
            Ok(ParsedModifier::ConditionAnd(Condition::parse(modifier)?))
        }
        "removeparam" => Ok(ParsedModifier::Query(QueryModifier::parse(modifier)?)),
        // AdGuard 的"扩展能力"修饰符（带值形态）：`$app=<包名>`、`$stealth=<项>`、
        // `$hls=<过滤表达式>`、`$referrerpolicy=<策略>`、`$urltransform=…` 等，
        // 语义分别是"只在某 App 内生效 / 反指纹 / 改 m3u8 / 改 Referer 策略"。
        // 网络层代理做不到这些，但**不能报错**：规则被整条丢掉时，
        // `||ad.com^$app=com.x` 这种拦截型规则会连拦截一起消失；而
        // `@@||site^$stealth=…` 这类例外规则丢掉会让站点继续被拦。
        // 统一归 Inert（永不命中、计数可见）= 与"未实现这类能力"一致的安全取向。
        // 依据: 2026-12-09 `list_audit` 实测缓存语料，`stealth=*` / `app=*` / `hls=*` /
        // `referrerpolicy=*` 合计上千条（AdGuard Base/Spyware/Tracking 列表）。
        // 移除: 实现对应能力（App 归属判定、反指纹、m3u8 重写、Referer 改写）后按真实语义接。
        "app" | "stealth" | "hls" | "referrerpolicy" | "urltransform" | "extension"
        | "jsinject" | "content"
        // `$to=<主机>`：uBO 的"目标主机"条件（等价 `$domain` 但按目的地判断）。
        // 未实现为条件 ⇒ Inert。依据: 2026-12-09 list_audit 实测 13 条。
        | "to"
        // `$xmlprune=` / `$genericblock=` / `$urlblock=` 的带值形态同样未实现 ⇒ Inert。
        // 依据: 同上，6 条 xmlprune 在带值分支上仍报未知修饰符。
        | "xmlprune" | "genericblock" | "urlblock"
        // `$dnstype=`：AdGuard DNS 过滤专用（按 DNS 记录类型下条件），网络层代理无此维度。
        // 依据: 2026-12-09 list_audit 实测 2 条（`/$dnstype=A`）。
        | "dnstype" => Ok(ParsedModifier::Inert),
        "removeheader" | "remove-js-constant" | "scramblejs" | "jsonprune" | "csp"
        | "permissions" | "replace" | "cookie" | "rewrite" => parse_action(modifier),
        "redirect" | "redirect-rule" => parse_redirect(modifier, name),
        // `$popup` 是 flag 型修饰符，带值说明写错了；明确报错而不是静默忽略。
        "popup" => Err(RuleError::new(
            modifier,
            format!("invalid popup modifier {:?}: popup takes no value", modifier),
        )),
        _ => Err(RuleError::new(
            modifier,
            format!("unknown modifier {:?}", modifier),
        )),
    }
}

/// 解析动作类修饰符；对"正则引擎不支持该写法"降级成惰性，而不是整条规则报错。
///
/// uBO/AdGuard 的 `$replace=/JS正则/替换串/` 用的是 JS 正则方言（允许 `{return …}` 这类
/// 非量词花括号、`(?!…)` 前瞻），Rust `regex`（RE2 语义）编译不了。整条报错会让规则被丢弃，
/// 而这些规则大多还带着域名条件——丢了就连"其余动作"也没有了。归 Inert（永不命中、计数可见）
/// 与 Go 侧丢弃的效果一致，但不再刷成解析失败掩盖真正的缺陷。
///
/// 依据: 2026-12-09 实测 AdGuard Base filter line 19983
/// `||botrix.live/web_files/main-es2015.*.js$replace=/isUsingAdblock\(\){return window\.usingAdblock/isUsingAdblock(){return;/`
/// 报 `compile regex` 失败（1891 条失败里的绝大多数）。
/// 移除: 换用支持 JS 正则方言的引擎（如 `regress`）后按真实语义执行替换。
fn parse_action(modifier: &str) -> Result<ParsedModifier, RuleError> {
    match Action::parse(modifier) {
        Ok(action) => Ok(ParsedModifier::Action(action)),
        Err(e) if is_unsupported_regex(&e) || is_unsupported_jsonpath(&e) => {
            Ok(ParsedModifier::Inert)
        }
        Err(e) => Err(e),
    }
}

/// 判断错误是否来自"正则方言不兼容"（RE2 不支持前瞻/花括号字面量等）。
fn is_unsupported_regex(e: &RuleError) -> bool {
    let message = e.message.to_ascii_lowercase();
    message.contains("regex parse error") || message.contains("compile regex")
}

/// 判断错误是否来自"JSONPath 表达式超出本实现支持的子集"（`$jsonprune` / `$removeparam`）。
///
/// uBO 的 JSONPath 支持递归下降 `..`、`key-substr`/`key-eq` 过滤器等，本实现只覆盖常用子集。
/// 超出子集时整条报错会让 `|/i/api/graphql/*$jsonprune=…,domain=twitter.com` 这类规则
/// 连域名条件一起消失；归 Inert（永不命中）与"未实现该表达式"一致。
/// 依据: 2026-12-09 list_audit 实测缓存语料里 `$jsonprune=$.data…..entries..[?(key-substr …)]`
/// 共 15 条失败（Twitter / YouTube / MSN 等）。
/// 移除: JSONPath 子集扩到支持递归下降与 key-* 过滤器后。
fn is_unsupported_jsonpath(e: &RuleError) -> bool {
    let message = e.message.to_ascii_lowercase();
    message.contains("jsonpath") || message.contains("unsupported json")
}

/// AdGuard / ABP 的 HTML 过滤类修饰符名（`script[`、`script:`、`html[`），
/// 允许带 `~` / `@$` / `$` 前缀（例外形态 `$@$script[tag-content=…]` 实测存在）。
fn is_adguard_html_filter(name: &str) -> bool {
    let trimmed = name
        .trim_start_matches('~')
        .trim_start_matches('@')
        .trim_start_matches('$');
    trimmed.starts_with("script:") || trimmed.starts_with("script[") || trimmed.starts_with("html[")
}

/// 解析 `$redirect` / `$redirect-rule`，并对"资源名不在资源表里"做退化处理。
///
/// uBO 的真实语义：`$redirect` 的重定向资源不可用时**仍然拦截该请求**；
/// `$redirect-rule` 只负责替换、失败则放行。所以未知资源名不能让整条规则被丢弃
/// （丢弃＝该广告请求完全不管，比"拦截但换不了资源"更弱）。
///
/// 依据: 2026-12-09 实测 AdGuard Base filter 卸载期 2825 条解析失败里绝大多数是
/// `redirect=<本实现未打包的资源>`，样本
/// `||pagead2.googlesyndication.com/pagead/js/adsbygoogle.js$xmlhttprequest,redirect=googlesyndication-adsbygoogle`。
/// 移除: 打包完整 redirect 资源表后，退化分支自然不再触发。
fn parse_redirect(modifier: &str, name: &str) -> Result<ParsedModifier, RuleError> {
    match Action::parse(modifier) {
        Ok(action) => Ok(ParsedModifier::Action(action)),
        Err(e) if e.message.contains("unknown uBO/AdGuard resource name") => Ok(if name == "redirect" {
            ParsedModifier::Noop
        } else {
            ParsedModifier::Inert
        }),
        Err(e) => Err(e),
    }
}

/// Go: `isNoopModifier`（rule.go:139）：一个或多个下划线组成。
pub fn is_noop_modifier(modifier: &str) -> bool {
    !modifier.is_empty() && modifier.bytes().all(|b| b == b'_')
}

/// 单个元素隐藏例外修饰符 → 豁免位。
///
/// 调用方已确认 `name` ∈ {elemhide, generichide, specifichide, jsinject}。
fn exemption_flag(name: &str) -> Exemption {
    Exemption {
        elemhide: name == "elemhide",
        generichide: name == "generichide",
        specifichide: name == "specifichide",
        jsinject: name == "jsinject",
    }
}

/// Go: `cutModifierName`（rule.go:148）：剥一个前导 `~`，按 `=` 切名。
pub fn cut_modifier_name(modifier: &str) -> (&str, bool) {
    let modifier = modifier.strip_prefix('~').unwrap_or(modifier);
    match modifier.find('=') {
        Some(index) => (&modifier[..index], true),
        None => (modifier, false),
    }
}
