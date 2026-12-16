//! `$removeparam=`，对应 Go `rulemodifiers/removeparam.go`。
//!
//! 五种形态（照搬 Go）：
//! - `$removeparam`        删**全部**查询参数；
//! - `$removeparam=name`   删该参数（精确名）；
//! - `$removeparam=~name`  删**除**该参数外的全部；
//! - `$removeparam=/re/`   参数名或 `名=值` 命中正则才删；
//! - `$removeparam=~/re/`  命中正则的保留、其余删。
//!
//! 匹配与删除都作用在**原始编码段**上（按 `&` 切分、不解码），等价 Go B7 的
//! `QueryState` 语义；语义对齐判据与对拍数据见 `docs/REMOVEPARAM_PARITY.md`。

use regex::Regex;
use std::sync::Arc;

use crate::error::RuleError;
use crate::modifier::parseregexp::parse_regexp_shared;

/// `$removeparam=` 的形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveParamKind {
    Generic,
    Regexp,
    RegexpInverse,
    Exact,
    ExactInverse,
}

/// `$removeparam=` 修饰符。
#[derive(Debug, Clone)]
pub struct RemoveParam {
    kind: RemoveParamKind,
    param: String,
    /// 编译体共享（`regex_intern`）：同正文多规则共用一份 `Regex`。
    regexp: Option<Arc<Regex>>,
}

impl RemoveParam {
    /// Go: `RemoveParamModifier.Parse`（removeparam.go:30）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        if modifier == "removeparam" {
            return Ok(Self {
                kind: RemoveParamKind::Generic,
                param: String::new(),
                regexp: None,
            });
        }

        let Some(eq_index) = modifier.find('=') else {
            return Err(RuleError::new(modifier, "invalid syntax"));
        };
        if eq_index + 1 >= modifier.len() {
            return Err(RuleError::new(modifier, "invalid syntax"));
        }

        let mut value = &modifier[eq_index + 1..];
        let inverse = value.starts_with('~');
        if inverse {
            value = &value[1..];
        }

        if let Some(re) = parse_regexp_shared(value).map_err(|e| RuleError::new(modifier, e))? {
            return Ok(Self {
                kind: if inverse {
                    RemoveParamKind::RegexpInverse
                } else {
                    RemoveParamKind::Regexp
                },
                param: String::new(),
                regexp: Some(re),
            });
        }

        // Go: `parseRegexp` 认不出但值以 `/` 开头 = 残缺正则，整条规则解析失败；
        // 不能静默降级成精确名（removeparam.go:143-145）。
        if value.starts_with('/') {
            return Err(RuleError::new(
                modifier,
                format!("invalid removeparam regexp syntax: {value}"),
            ));
        }

        Ok(Self {
            kind: if inverse {
                RemoveParamKind::ExactInverse
            } else {
                RemoveParamKind::Exact
            },
            param: value.to_string(),
            regexp: None,
        })
    }

    pub fn kind(&self) -> RemoveParamKind {
        self.kind
    }

    pub fn param(&self) -> &str {
        &self.param
    }

    /// Go: `RemoveParamEligible`（removeparam.go:80-96）的方法 / body 部分：
    /// GET、HEAD、OPTIONS 恒适用；POST 仅限**无 body**（Go `ContentLength == 0`）；
    /// 其余方法不适用。query 是否存在由调用方用 `Option` 表达，不在此判定。
    pub fn is_eligible(method: &str, has_body: bool) -> bool {
        // 不分配：`to_ascii_uppercase()` 每次调用都分配一个 String，而本函数对每个
        // 带 `$removeparam` 的候选规则各调一次（探针实测 1,222 次/请求，见 §9.8.1）。
        if method.eq_ignore_ascii_case("GET")
            || method.eq_ignore_ascii_case("HEAD")
            || method.eq_ignore_ascii_case("OPTIONS")
        {
            return true;
        }
        if method.eq_ignore_ascii_case("POST") {
            return !has_body;
        }
        false
    }

    /// 上游对齐：`RemoveParamModifier.MayModify(query)`（zen-desktop a848b3d，#887）。
    ///
    /// 只回答一个问题：在给定**原始 query 段**上，本修饰符有没有可能删掉某个参数？——
    /// 不做 URL 匹配、不分配、不改容器。候选闸门用它把"确定删不到东西"的规则挡在完整
    /// 判定之外（上游注释：默认列表里约 1,800 条无 URL 模式的通用 `$removeparam` 规则）。
    ///
    /// 语义与 [`Self::modify_query`] 严格同源，且只允许**多放行**、不允许漏放：
    /// - 段集合为空 ⇒ `modify_query` 恒 `false`（[`Self::modify_query_inner`] 首段）⇒ `false`；
    /// - `Generic` ⇒ 有任一段就会被 `clear()` ⇒ `true`；
    /// - 其余形态逐段用 [`Self::segment_dropped`] 试一次（与 `retain` 同一判据、零分配）。
    ///
    /// 方法 / body 白名单（[`Self::is_eligible`]）故意**不在这里判**：不合规只会让
    /// `modify_query` 恒 `false`，闸门多放行一条到完整判定，语义不变。
    pub fn may_modify<'a, I>(&self, segments: I) -> bool
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut iter = segments.into_iter().peekable();
        if iter.peek().is_none() {
            return false;
        }
        if self.kind == RemoveParamKind::Generic {
            return true;
        }
        iter.any(|segment| self.segment_dropped(segment))
    }

    /// Go: `RemoveParamModifier.ModifyQuery`（removeparam.go:185）。
    ///
    /// `segments` 是**原始编码段**（`raw_query.split('&')` 的结果，未解码、未重编码）：
    /// 只删除命中段，其余段逐字节保留。返回是否有改动。
    ///
    /// 与 Go 的对应关系：
    /// - `QueryState::Empty()` ⇔ `segments.is_empty()`（调用方在 `RawQuery==""` 时给
    ///   `None`，不会传空列表来表示"有 query 但无参数"）；
    /// - `SetEmpty()` ⇔ `segments.clear()`；
    /// - `SetSegments(kept)` ⇔ 归一化 `kept.len()==1 && kept[0].is_empty()` 为空列表后写回；
    /// - 方法 / body 白名单：Go 在 `AcquireQueryState` 里统一判定，不合规时 `QueryState`
    ///   为 nil、`ModifyQuery` 恒 false（见 [`RemoveParam::is_eligible`]）。
    pub fn modify_query(&self, segments: &mut Vec<String>, method: &str, has_body: bool) -> bool {
        // 探针：只统计本函数自身的分配增量（槽 6），用于分清 §9.8.1 的残量归属。
        #[cfg(test)]
        let probe_before = crate::networkrules::fastpath_probe::alloc_peek();
        #[cfg(test)]
        let result = self.modify_query_inner(segments, method, has_body);
        #[cfg(test)]
        crate::networkrules::fastpath_probe::rp_note(probe_before);
        #[cfg(not(test))]
        let result = self.modify_query_inner(segments, method, has_body);
        result
    }

    fn modify_query_inner(&self, segments: &mut Vec<String>, method: &str, has_body: bool) -> bool {
        if !Self::is_eligible(method, has_body) {
            return false;
        }
        if segments.is_empty() {
            return false;
        }

        if self.kind == RemoveParamKind::Generic {
            segments.clear();
            return true;
        }

        // 原地过滤：`retain` 不分配、不克隆段字符串（Go `QueryState::SetSegments`
        // 同样是原地重排，removeparam.go:221-240）。
        // 探针实测（`docs\ENGINE_CORE_DESIGN.md` §9.8.1）：本函数对每个候选规则各调一次，
        // 原实现每次 `Vec::with_capacity` + 逐段 `clone()` 造成 4,647.6 次分配/请求，
        // 占 `finish` 段 99.94%；改成"先判后建"后仍有 1,223 次（有删除时才物化），
        // 改为原地 `retain` 后该段归零。
        let before_len = segments.len();
        segments.retain(|segment| !self.segment_dropped(segment));
        if segments.len() == before_len {
            return false;
        }
        // Go `QueryState::SetSegments`：只剩一个空段时归一成"空 query"
        // （Finalize 的 join 结果为空，调用方据此清掉 RawQuery）。
        if segments.len() == 1 && segments[0].is_empty() {
            segments.clear();
        }
        true
    }

    /// 单段是否应被删除（判定用；不改 `segments`）。
    ///
    /// 与第二遍的保留逻辑同源，避免"判定"与"物化"两处口径漂移。
    fn segment_dropped(&self, segment: &str) -> bool {
        // Go removeparam.go:221-226：空段不是参数，永不删除。
        if segment.is_empty() {
            return false;
        }
        let (name, has_value) = match segment.split_once('=') {
            Some((name, _value)) => (name, true),
            None => (segment, false),
        };
        match self.kind {
            RemoveParamKind::Generic => false,
            // 精确匹配只看参数名，**不需要**构造补写 `name=` 的文本（零分配）。
            RemoveParamKind::Exact => name == self.param,
            RemoveParamKind::ExactInverse => name != self.param,
            RemoveParamKind::Regexp | RemoveParamKind::RegexpInverse => {
                // 无 `=` 的段按补写 `name=` 的文本参与正则匹配（Go 同，removeparam.go:227-234）。
                // 用栈缓冲避免每次求值都 `format!`（探针实测这是 §9.8.1 剩余 1,223 次/请求的来源）。
                let mut stack = [0u8; 96];
                let normalized;
                let match_text = if has_value {
                    segment
                } else if name.len() + 1 <= stack.len() && name.is_ascii() {
                    stack[..name.len()].copy_from_slice(name.as_bytes());
                    stack[name.len()] = b'=';
                    // ASCII 一定是合法 UTF-8（`is_ascii` 已保证），不会失败。
                    std::str::from_utf8(&stack[..name.len() + 1])
                        .expect("ASCII 字节序列必然是合法 UTF-8")
                } else {
                    // 防御: 非 ASCII 或超长参数名极少见，退回堆分配以保证语义正确。
                    // 依据: removeparam.go:227-234 要求按补写 `name=` 匹配。
                    // 移除: 当栈缓冲扩到能覆盖全部参数名（或正则匹配支持直接拼段）时删掉。
                    normalized = format!("{name}=");
                    normalized.as_str()
                };
                let Some(re) = self.regexp.as_ref() else {
                    return false;
                };
                if self.kind == RemoveParamKind::Regexp {
                    re.is_match(match_text)
                } else {
                    !re.is_match(match_text)
                }
            }
        }
    }

    /// Go: `RemoveParamModifier.Cancels`（removeparam.go:122）。
    pub fn cancels(&self, other: &RemoveParam) -> bool {
        // Go removeparam.go:284-286：裸 `$removeparam` 例外取消**所有** removeparam
        // 规则（AdGuard 文档 2693）；`self` 是例外侧修饰符。
        if self.kind == RemoveParamKind::Generic {
            return true;
        }
        if self.kind != other.kind || self.param != other.param {
            return false;
        }
        match (&self.regexp, &other.regexp) {
            (None, None) => true,
            (Some(a), Some(b)) => a.as_str() == b.as_str(),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rm(spec: &str) -> RemoveParam {
        RemoveParam::parse(spec).unwrap_or_else(|e| panic!("测试用例应能解析 {spec}：{e}"))
    }

    /// 构造原始编码段列表（与生产入口一致：按 `&` 切分、不解码）。
    fn segs(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    fn names(segments: &[String]) -> Vec<&str> {
        segments
            .iter()
            .map(|segment| segment.split_once('=').map_or(segment.as_str(), |(name, _)| name))
            .collect()
    }

    /// 情形①：URL **没有 query**（调用方给出空列表）→ 不修改、返回 false。
    #[test]
    fn url_without_query__no_change() {
        for spec in [
            "removeparam",
            "removeparam=__hs",
            "removeparam=~__hs",
            "removeparam=/__hs/",
        ] {
            let mut segments: Vec<String> = Vec::new();
            assert!(
                !rm(spec).modify_query(&mut segments, "GET", false),
                "{spec} 不应改动空 query"
            );
            assert!(segments.is_empty());
        }
    }

    /// 情形②：只有被删参数 → 删空、返回 true，调用方据此清掉 `RawQuery`。
    #[test]
    fn only_removed_param__query_becomes_empty() {
        let mut segments = segs(&["__hs=1"]);
        assert!(rm("removeparam=__hs").modify_query(&mut segments, "GET", false));
        assert!(segments.is_empty());
    }

    /// 情形③：多个参数 → 只删目标，其余段**保持原字节与先后顺序**（不重排、不重编码）。
    #[test]
    fn multiple_params__only_target_removed_and_order_kept() {
        let mut segments = segs(&["a=1", "b=2", "c=3", "d=4"]);
        assert!(rm("removeparam=b").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["a=1", "c=3", "d=4"]));

        // 未命中的段（含百分号编码）原样保留，不做解码-重编码往返。
        let mut segments = segs(&["keep=%2F%20", "drop=1"]);
        assert!(rm("removeparam=drop").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["keep=%2F%20"]));
    }

    /// 情形③-补：空段原样保留（Go `QueryState` 同：`a=1&&b=2` 的 `&&` 不塌缩）。
    #[test]
    fn empty_segments__preserved_verbatim() {
        let mut segments = segs(&["", "a=1", ""]);
        assert!(rm("removeparam=a").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["", ""]));
    }

    /// 情形④：`~` 否定 → 只保留指定参数，删除其余全部。
    #[test]
    fn tilde_negation__keeps_only_named_param() {
        let mut segments = segs(&["a=1", "b=2", "c=3"]);
        assert!(rm("removeparam=~b").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["b=2"]));
    }

    /// 情形④-补：`~/正则/` 否定 → 命中正则的保留，其余删。
    #[test]
    fn tilde_regexp_negation__keeps_only_matching() {
        let mut segments = segs(&["id=123", "keep=1"]);
        assert!(rm("removeparam=~/^id=\\d+$/").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["id=123"]));
    }

    /// 情形⑤：正则形式 `/正则/` → 按 Go 的 `名=值` **原始段文本**匹配删除。
    #[test]
    fn regexp_form__matches_name_equals_value() {
        let mut segments = segs(&["id=123", "known=1"]);
        assert!(rm("removeparam=/^id=\\d+$/").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["known=1"]));

        // 未命中 → 返回 false 且段列表原样。
        let mut segments = segs(&["id=abc", "known=1"]);
        assert!(!rm("removeparam=/^id=\\d+$/").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["id=abc", "known=1"]));
    }

    /// 情形⑤-补：正则按**编码原文**匹配（`%20` 不被解码成空格）。
    #[test]
    fn regexp_form__matches_encoded_text_not_decoded() {
        let mut segments = segs(&["a=%20", "b=2"]);
        assert!(rm("removeparam=/^a=%20$/").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["b=2"]));
    }

    /// 情形⑤-补：同名多值时只删正则命中的值（Go 官方用例同形，其余值保留）。
    #[test]
    fn regexp_form__keeps_unmatched_values_of_same_name() {
        let mut segments = segs(&[
            "id=test0",
            "id=1",
            "id=2",
            "id=3",
            "id=test1",
            "id=test2",
        ]);
        assert!(rm("removeparam=/id=\\d+/").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["id=test0", "id=test1", "id=test2"]));
    }

    /// 情形⑥：裸 `$removeparam` 删**全部**参数；`$removeparam=name` 只删该名（对照）。
    #[test]
    fn bare_removeparam__removes_all_params() {
        let mut segments = segs(&["a=1", "id=2", "b=3"]);
        assert!(rm("removeparam").modify_query(&mut segments, "GET", false));
        assert!(segments.is_empty());

        let mut segments = segs(&["a=1", "id=2", "b=3"]);
        assert!(rm("removeparam=id").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["a=1", "b=3"]));
    }

    /// 无值参数按 `name=` 文本参与匹配（Go removeparam.go:227-234）。
    #[test]
    fn valueless_param__normalized_to_name_equals() {
        let mut segments = segs(&["hs", "keep=1"]);
        assert!(rm("removeparam=/^hs=$/").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["keep=1"]));

        let mut segments = segs(&["hs", "keep=1"]);
        assert!(rm("removeparam=hs").modify_query(&mut segments, "GET", false));
        assert_eq!(names(&segments), vec!["keep"]);
    }

    /// 残缺 `/` 正则（无闭合 `/`）→ 解析失败，不得静默降级成精确名（Go removeparam.go:143-145）。
    #[test]
    fn incomplete_slash_regexp__parse_error() {
        let err = RemoveParam::parse("removeparam=/id=1").expect_err("残缺正则必须报错");
        assert!(
            err.message.contains("invalid removeparam regexp syntax"),
            "错误原因应指明残缺正则：{}",
            err.message
        );
        assert!(RemoveParam::parse("removeparam=~/id=1").is_err());
        // 合法 `/…/`、`/…/i` 仍可解析。
        assert!(RemoveParam::parse("removeparam=/id=\\d+/").is_ok());
        assert!(RemoveParam::parse("removeparam=/ID=\\d+/i").is_ok());
    }

    /// `/正则/i` 末尾 `i` → 大小写不敏感（Go parseregexp.go:21-26）。
    #[test]
    fn regexp_with_i_flag__case_insensitive() {
        let mut segments = segs(&["ID=123", "keep=1"]);
        assert!(rm("removeparam=/^id=\\d+/i").modify_query(&mut segments, "GET", false));
        assert_eq!(segments, segs(&["keep=1"]));
    }

    /// 裸 `$removeparam` 例外取消**任意** removeparam 规则；精确例外只取消同参数规则。
    #[test]
    fn naked_exception__cancels_any_removeparam_rule() {
        let naked = rm("removeparam");
        assert!(naked.cancels(&rm("removeparam")));
        assert!(naked.cancels(&rm("removeparam=__hs")));
        assert!(naked.cancels(&rm("removeparam=/__hs/")));

        let exact = rm("removeparam=__hs");
        assert!(exact.cancels(&rm("removeparam=__hs")));
        assert!(!exact.cancels(&rm("removeparam=__s")));
        // Go 同：精确例外不取消裸规则（kind 不同即 false）。
        assert!(!exact.cancels(&naked));
    }

    /// ⑦：方法白名单（Go `RemoveParamEligible`，removeparam.go:80-96）。
    /// GET / HEAD / OPTIONS 恒适用。
    #[test]
    fn method_whitelist_get_head_options_apply() {
        for method in ["GET", "HEAD", "OPTIONS"] {
            let mut segments = segs(&["a=1", "b=2"]);
            assert!(
                rm("removeparam=a").modify_query(&mut segments, method, false),
                "{method} 应适用 $removeparam"
            );
            assert_eq!(segments, segs(&["b=2"]), "{method} 应删掉 a=1");
        }
    }

    /// ⑦：POST **带 body** → 不适用，段列表原样（Go `ContentLength != 0`）。
    #[test]
    fn method_whitelist_post_with_body_is_ignored() {
        for spec in ["removeparam", "removeparam=a", "removeparam=/^a=/"] {
            let mut segments = segs(&["a=1", "b=2"]);
            assert!(
                !rm(spec).modify_query(&mut segments, "POST", true),
                "{spec} 在带 body 的 POST 上不应生效"
            );
            assert_eq!(segments, segs(&["a=1", "b=2"]));
        }
    }

    /// ⑦：POST **无 body** → 适用（Go "sometimes POST"，`ContentLength == 0`）。
    #[test]
    fn method_whitelist_post_without_body_applies() {
        let mut segments = segs(&["a=1", "b=2"]);
        assert!(rm("removeparam=a").modify_query(&mut segments, "POST", false));
        assert_eq!(segments, segs(&["b=2"]));
    }

    /// ⑦：其余方法（PUT/DELETE/PATCH/CONNECT/TRACE）→ 不适用。
    #[test]
    fn method_whitelist_other_methods_ignored() {
        for method in ["PUT", "DELETE", "PATCH", "CONNECT", "TRACE"] {
            let mut segments = segs(&["a=1"]);
            assert!(
                !rm("removeparam").modify_query(&mut segments, method, false),
                "{method} 不应适用 $removeparam"
            );
            assert_eq!(segments, segs(&["a=1"]));
        }
    }

    /// ⑦：方法名大小写不敏感（Go `strings.ToUpper(req.Method)`）。
    #[test]
    fn method_whitelist_case_insensitive() {
        let mut segments = segs(&["a=1"]);
        assert!(rm("removeparam=a").modify_query(&mut segments, "get", false));
        assert!(segments.is_empty());
    }

    /// 闸门 `may_modify`（上游 a848b3d）与 `modify_query` 的关系：方法合规时两者**逐例
    /// 等价**；方法不合规时闸门只许更宽（放行到完整判定），`modify_query` 必须恒 false。
    #[test]
    fn may_modify_matches_modify_query_for_eligible_methods() {
        let specs = [
            "removeparam",
            "removeparam=a",
            "removeparam=~a",
            "removeparam=/^a/",
            "removeparam=~/^a/",
            "removeparam=a_b",
        ];
        let queries = [
            "a=1", "a=1&b=2", "b=2", "a", "b", "a=", "&&a=1&&", "%61=1", "ab=1",
        ];
        for spec in specs {
            let modifier = rm(spec);
            for query in queries {
                let segments: Vec<String> = query.split('&').map(str::to_string).collect();
                let may = modifier.may_modify(segments.iter().map(String::as_str));
                for method in ["GET", "HEAD", "OPTIONS"] {
                    let mut mutated = segments.clone();
                    let changed = modifier.modify_query(&mut mutated, method, false);
                    assert_eq!(
                        may, changed,
                        "{spec} 在 query={query:?} method={method} 上闸门={may} 实改={changed}"
                    );
                }
                let mut mutated = segments.clone();
                let changed = modifier.modify_query(&mut mutated, "POST", false);
                assert_eq!(
                    may, changed,
                    "{spec} 在 query={query:?} POST(无 body) 上闸门与实改不一致"
                );
                // 方法不合规：闸门可以更宽，但实改必须恒 false。
                let mut mutated = segments.clone();
                assert!(
                    !modifier.modify_query(&mut mutated, "PUT", false),
                    "{spec} 在 query={query:?} 上 PUT 不应改动"
                );
            }
        }
    }

    /// 空 query（调用方给空段列表）⇒ 闸门恒假（`$removeparam` 无从删起）。
    #[test]
    fn may_modify_false_without_segments() {
        let empty: Vec<String> = Vec::new();
        for spec in [
            "removeparam",
            "removeparam=a",
            "removeparam=~a",
            "removeparam=/a/",
        ] {
            assert!(
                !rm(spec).may_modify(empty.iter().map(String::as_str)),
                "{spec} 在空 query 上闸门必须判假"
            );
        }
    }
}
