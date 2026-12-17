//! `@@` 例外规则，对应 Go `internal/networkrules/exceptionrule/exceptionrule.go`。
//!
//! 例外规则取消主规则（不是"反向匹配"）。上游 e9f2455 的取消语义（`Cancels`）是：
//! 调用方已经把例外与主规则都按请求/响应匹配过了，**内容类型与条件修饰符不参与
//! 取消判定**——它们只决定"例外是否生效"。结构性判定只剩 `$important` 门槛与
//! Action/Query 修饰符的对应关系（详见 [`ExceptionRule::cancels`]）。

use std::hash::{Hash, Hasher};

use zen_core::exemption::Exemption;
use zen_core::types::{ReqInfo, ResInfo};

use crate::error::RuleError;
use crate::rule::Rule;

/// 例外规则（`@@` 开头）。
#[derive(Debug, Clone)]
pub struct ExceptionRule {
    /// 内层规则模型（其 `raw` 保留完整原文，含 `@@`）。
    pub rule: Rule,
}

impl ExceptionRule {
    /// 解析一条例外规则。`raw` 必须以 `@@` 开头（否则等价于普通规则，仍接受）。
    pub fn parse(raw: &str, filter_name: Option<&str>) -> Result<Self, RuleError> {
        Self::parse_with_filter_set(raw, crate::rule::filter_set_of(filter_name))
    }

    /// 解析一条例外规则，**来源集合 id 由调用方直接给**（批量装载用）。
    ///
    /// 语义与 [`Self::parse`] 完全相同；列表名驻留由调用方每批算一次
    /// （见 `NetworkRules::parse_rules_batch`）。
    pub fn parse_with_filter_set(raw: &str, filter: u32) -> Result<Self, RuleError> {
        // R1（S4 复验 2026-12-17）：必须在 `strip_prefix("@@")` **之前**按完整 raw 判长。
        // `Rule::build` 的长度门只看去掉 `@@` 的内层；若内层在 `OWNED_LEN_MAX` 附近，
        // 补回 `@@` 后完整原文可达 2^31/2^31+1，Owned 编码 `len << 32` 会置 ARENA_FLAG，
        // 导致 Arena 误判与 UB。这里按含 `@@` 的完整长度提前返回解析错误。
        if let Err(message) = crate::rule::check_owned_len(raw.len()) {
            return Err(RuleError::new(raw, message));
        }
        let inner = raw.strip_prefix("@@").unwrap_or(raw);
        let mut rule = Rule::parse_with_filter_set(inner, filter)?;
        // Go 侧 ExceptionRule 也保留完整原文（便于日志与 badfilter 归一化）。
        // 归一化文本（`text_without_badfilter` / `text_without_domain`）带 `@@` 前缀，
        // 这样 `@@...$badfilter` 只禁用例外规则、不会误伤同文本的主规则。
        rule.promote_to_exception(raw);
        Ok(Self { rule })
    }

    /// 例外规则的 URL 匹配（模式匹配部分与主规则一致）。
    pub fn matches_url(&self, url: &str) -> bool {
        self.rule.matches_url(url)
    }

    /// Go: `ExceptionRule.ShouldMatchReq`（exceptionrule.go:87）：**只判修饰符**，
    /// URL 匹配由规则存储层的 `Get` 完成，因此这里不重复判 `$document` 门。
    pub fn should_match_req(&self, req: &ReqInfo) -> bool {
        self.rule.modifiers_match_req(req)
    }

    /// [`Self::should_match_req`] 的上下文版（2026-12-10 B2 热路径：修饰符判定复用
    /// 每请求构建一次的 [`crate::rule::ReqCtx`]，不再每规则重解析 Referer）。
    pub fn should_match_req_ctx(&self, ctx: &crate::rule::ReqCtx<'_>) -> bool {
        self.rule.modifiers_match_req_ctx(ctx)
    }

    /// Go: `ExceptionRule.ShouldMatchRes`（exceptionrule.go:92）。
    pub fn should_match_res(&self, res: &ResInfo) -> bool {
        self.rule.modifiers_match_res(None, res)
    }

    /// 响应侧带请求上下文的判定（`$domain`/内容类型需要请求头）。
    pub fn should_match_res_with_req(&self, req: Option<&ReqInfo>, res: &ResInfo) -> bool {
        self.rule.modifiers_match_res(req, res)
    }

    /// [`Self::should_match_res_with_req`] 的上下文版（2026-12-10 B2 热路径）。
    pub fn should_match_res_with_req_ctx(
        &self,
        req: Option<&crate::rule::ReqCtx<'_>>,
        res: &ResInfo,
    ) -> bool {
        self.rule.modifiers_match_res_ctx(req, res)
    }

    /// 本例外规则携带的元素隐藏豁免位。
    ///
    /// Go 侧由 `internal/networkrules` 在例外命中时汇总成 `exemption.Exemption`
    /// 交给注入器；这里做同样的归一化：
    /// * 显式 `$elemhide` / `$generichide` / `$specifichide` / `$jsinject` 原样带出；
    /// * `$document` 隐含 `elemhide + jsinject`（AdGuard KB：`@@||example.org^$document`
    ///   是 `$elemhide,content,jsinject,urlblock,extension` 的别名）。
    pub fn exemption(&self) -> Exemption {
        let exemption = self.rule.exemptions();
        // 2026-12-10 修复（docs/EXEMPT_BUG.md F1）：`$document` 隐含的 elemhide+jsinject
        // 位只在"例外不带动作/查询修饰符"时成立——附加修饰符把例外收窄成动作/查询作用面
        // （AdGuard doc 1119；Go 同仓另三处消费者都带这道门：
        // exceptionrule.go:132-143 HasURLBlockScope/HasResPageScope、:210/:276 Cancels
        // 的 document 分支）。
        // 现实用例：`@@$doc,removeparam=/^.*_dest_url=.*$/` 的意思是"保留 _dest_url 参数"，
        // 不是"全站关掉元素隐藏"；缺这道门时它对每个文档请求都返回 eh.ji，把整站注入压掉。
        // Go 侧 ActiveExceptions（networkrules.go:184-203）同样缺该门 ⇒ 上游同缺陷。
        if self.rule.is_document() && !self.has_action_query_mods() {
            exemption.with_document()
        } else {
            exemption
        }
    }

    /// 例外是否带动作/查询修饰符（`$removeparam=` / `$removeheader=` / `$jsonprune=` 等）。
    ///
    /// Go: `ExceptionRule.hasActionQueryMods`（exceptionrule.go:145-155）：这类修饰符把
    /// 例外收窄到"动作/查询"本身，`$document` / `$all` 的"取消一切"位不再附带。
    fn has_action_query_mods(&self) -> bool {
        !self.rule.actions().is_empty() || !self.rule.queries().is_empty()
    }

    /// Go: `ExceptionRule.Cancels`（上游 e9f2455 `exceptionrule.go:9-46`）。
    ///
    /// 上游注释原文点明语义："调用方已经把两者都按请求或响应匹配过了，所以**内容类型
    /// 与条件修饰符在这里不参与**：它们决定例外是否生效，不决定它取消哪些规则。
    /// 因此宽规则 `||ads.example^` 会被 `@@||ads.example^$script,domain=a.com` 取消。"
    ///
    /// 结构性判定只有两步：
    /// 1. 主规则带 `$important` 而例外不带 → 不取消；
    /// 2. 例外的每个 Action / Query 修饰符都要在主规则同组里找到 `Cancels` 的对应物
    ///    （例外的动作/查询描述的是"取消哪些改写动作"，不是"取消哪些规则"）。
    ///
    /// 旧实现（v3.2.3 `exceptionrule.go:175-269` 的结构化投影）还要求例外的条件/内容
    /// 类型在主规则的 `And`/`Or` 组里有同名可取消对象，这与上游语义相反：
    /// `@@||x^$domain=a` 因此无法取消没有 `$domain` 的 `||x^` 块规则。该行为已在
    /// 2026-12-11 block_diff D 类修复里由按请求路径 [`Self::cancels_ctx`] 纠正；本方法是
    /// 诊断/工具（`zen-filter/examples/blockdiff_probe.rs`）用的结构化入口，本次一并对齐，
    /// 避免诊断工具与运行时语义分叉。
    ///
    /// 与上游的一处**刻意差异**：元素隐藏例外修饰符（`$elemhide/$generichide/`
    /// `$specifichide/$jsinject`）在上游根本不存在（未知修饰符 ⇒ 整条规则被丢弃，永远
    /// 到不了 `Cancels`）；本移植保留它们供注入阶段用，等价语义要求这里显式返回 false
    /// （否则 `@@||jetzt.de^$generichide` 会把整站网络规则解禁，docs/BUGS.md BUG-14）。
    pub fn cancels(&self, basic: &Rule) -> bool {
        if basic.is_important() && !self.rule.is_important() {
            return false;
        }
        // 上游没有这些修饰符（整条规则会被丢弃 ⇒ 永远不取消）；本移植保留规则供注入，
        // 在此显式排除，保持"元素隐藏例外不取消网络规则"的等价语义。
        if self.rule.has_exemptions() {
            return false;
        }
        // 条件/内容类型**不参与**：见方法注释的上游原文。
        self.cancels_action_query_structural(basic)
    }

    /// 例外是否"裸规则"（无任何修饰符与例外专用标志）：Go `ExceptionRule.IsBare`
    /// （exceptionrule.go:114-124）。裸例外＝用户白名单，取消一切它匹配到的规则。
    fn is_bare(&self) -> bool {
        !self.rule.is_document()
            && !self.rule.is_popup()
            && !self.rule.is_all()
            && !self.rule.has_exemptions()
            && self.rule.conditions_and().is_empty()
            // v3.3（条目 3）：内容类型已从条件列表改成位掩码，非零掩码代表"类型收窄"，
            // 不再是裸例外（与上游 `len(conditions)==0` 同义，见 contenttype.go:10-46）。
            && self.rule.content_types() == 0
            && self.rule.actions().is_empty()
            && self.rule.queries().is_empty()
    }

    /// Go: `ExceptionRule.Cancels`（exceptionrule.go:175-269）的**按请求**版。
    ///
    /// 与 [`Self::cancels`] 的关系：那个是上游 `Cancels` 的结构化形态（调用方已按请求
    /// 匹配过）；本方法是 v3.2.3 的按请求阶梯。Go 2026-10-08（B2/H3）起改为"先按请求
    /// 匹配例外，再问它取消哪些主规则"——条件型例外（`@@...$domain=` / `$script` / `$third-party`）
    /// 是**按请求白名单**，取消该请求上所有已匹配的主规则，而不是要求主规则也带同款
    /// 条件。旧语义下 `@@||gn-web-assets.api.bbc.com/ngas/*/dotcom-ads.js$domain=bbc.com`
    /// 无法取消 `||bbc.com/ngas/latest/dotcom-ads.js`（后者没有 `$domain`），实测导致
    /// Rust 拦、Go 放行（2026-12-11 block_diff D 类）。
    ///
    /// `page_surface`：例外经页面（Referer）URL 匹配命中时的路径，只有页面级放行效果；
    /// 本移植没有 `$urlblock`/`$genericblock` 标志，`$document` 已在上面短路。
    /// 依据: `internal/networkrules/exceptionrule/exceptionrule.go:175-317`
    pub fn cancels_ctx(
        &self,
        basic: &Rule,
        _ctx: &crate::rule::ReqCtx<'_>,
        page_surface: bool,
    ) -> bool {
        if basic.is_important() && !self.rule.is_important() {
            return false;
        }
        // `$document`（不带动作/查询修饰符）取消一切（exceptionrule.go:228-233）。
        if self.rule.is_document() && !self.has_action_query_mods() {
            return true;
        }
        // `$all`（不带动作/查询修饰符）取消一切（exceptionrule.go:194-199）。
        if self.rule.is_all() && !self.has_action_query_mods() {
            return true;
        }
        if self.is_bare() {
            // 裸例外不取消 $removeparam 类查询规则（exceptionrule.go:201-213）。
            if !basic.queries().is_empty() && !self.rule.is_important() {
                return false;
            }
            return true;
        }
        if page_surface {
            // 页面级放行只对"会拦截的规则"有意义（exceptionrule.go:215-226）。
            return basic.should_block_req();
        }
        // 元素隐藏例外（`$elemhide`/`$generichide`/`$specifichide`/`$jsinject`）
        // 只影响页面注入，不取消网络规则（exceptionrule.go:235-257 + docs/BUGS.md BUG-14）。
        if self.rule.has_exemptions() {
            return false;
        }
        // `$popup` 例外只取消 popup 规则（exceptionrule.go:239-243/255-257）。
        if self.rule.is_popup() {
            return basic.is_popup();
        }
        // 条件型例外：按请求白名单，取消所有已匹配到该请求的主规则（exceptionrule.go:259-262）。
        if !self.has_action_query_mods() {
            return true;
        }
        // 动作/查询收窄例外：结构性匹配（只比动作与查询，不比条件）。
        self.cancels_action_query_structural(basic)
    }

    /// Go: `cancelsActionQueryStructural`（v3.2.3 `exceptionrule.go:319-340`）；上游
    /// e9f2455 把它并入了 `Cancels` 的循环体（`exceptionrule.go:19-43`）：动作/查询收窄
    /// 例外只能取消带同款动作/查询的主规则。
    fn cancels_action_query_structural(&self, basic: &Rule) -> bool {
        for exc in self.rule.actions() {
            if !basic.actions().iter().any(|b| exc.cancels(b)) {
                return false;
            }
        }
        for exc in self.rule.queries() {
            if !basic.queries().iter().any(|b| exc.cancels(b)) {
                return false;
            }
        }
        true
    }
}

impl PartialEq for ExceptionRule {
    fn eq(&self, other: &Self) -> bool {
        self.rule == other.rule
    }
}

impl Eq for ExceptionRule {}

impl Hash for ExceptionRule {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.rule.hash(state);
    }
}

/// F1 回归（docs/EXEMPT_BUG.md）：`$document` 隐含位的"附加修饰符收窄"规则。
#[cfg(test)]
mod exemption_scope_tests {
    use super::*;

    fn exemption_of(raw: &str) -> Exemption {
        ExceptionRule::parse(raw, None)
            .unwrap_or_else(|e| panic!("{raw} 必须解析成功: {e:?}"))
            .exemption()
    }

    /// 空 pattern + `$doc` + 查询修饰符（真实语料那 2 条）不授予任何豁免位。
    #[test]
    fn document_with_query_modifier_grants_nothing() {
        assert_eq!(
            exemption_of("@@$doc,removeparam=/^.*_dest_url=.*$/"),
            Exemption::NONE
        );
    }

    /// 纯 `$document` 例外仍是整页白名单（elemhide + jsinject）。
    #[test]
    fn document_alone_grants_elemhide_and_jsinject() {
        let got = exemption_of("@@||example.org^$document");
        assert!(got.elemhide && got.jsinject);
    }

    /// 显式 `$elemhide` 位不受动作/查询修饰符影响，也不会凭空多出 `jsinject`。
    #[test]
    fn explicit_elemhide_bit_survives_query_modifier() {
        let got = exemption_of("@@||example.org^$elemhide,removeparam=x");
        assert!(got.elemhide, "显式 $elemhide 位必须保留");
        assert!(!got.jsinject, "未写 $jsinject 时不得凭空打开 jsinject");
    }
}
