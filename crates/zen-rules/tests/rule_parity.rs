//! Go 表驱动用例逐条搬运（测试名带 Go 用例名，便于对照）。
//!
//! 真源：
//! - `zen-desktop/internal/networkrules/parse_test.go`（`TestParseRuleParts`）
//! - `zen-desktop/internal/networkrules/splitmodifiers_test.go`（`TestSplitModifiers`）
//! - `zen-desktop/internal/networkrules/rule/rule_test.go`（`TestParseModifiers`）
//! - `zen-desktop/internal/networkrules/networkrules_test.go`（hosts / regexp / 例外）

use std::sync::Arc;

use zen_core::types::ReqInfo;
use zen_rules::parse::{parse_rule_parts, split_modifiers};
use zen_rules::rule::Rule;
use zen_rules::NetworkRules;

fn parts(raw: &str) -> (String, Vec<String>) {
    parse_rule_parts(raw)
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn assert_parts(raw: &str, want_pattern: &str, want_modifiers: &[&str]) {
    let (pattern, modifiers) = parts(raw);
    assert_eq!(pattern, want_pattern, "pattern of {raw:?}");
    assert_eq!(modifiers, strings(want_modifiers), "modifiers of {raw:?}");
}

fn assert_split(input: &str, want: &[&str]) {
    assert_eq!(split_modifiers(input), strings(want), "split of {input:?}");
}

// ---------- parse_test.go: TestParseRuleParts ----------

#[test]
fn test_parse_rule_parts_domain_anchor_with_script() {
    assert_parts("||example.com^$script", "||example.com^", &["script"]);
}

#[test]
fn test_parse_rule_parts_dollar_inside_regexp() {
    assert_parts("/foo$/$script", "/foo$/", &["script"]);
}

#[test]
fn test_parse_rule_parts_modifiers_only() {
    assert_parts("$script", "", &["script"]);
}

#[test]
fn test_parse_rule_parts_escaped_slash_in_regexp() {
    assert_parts(r"/foo\/bar/$script", r"/foo\/bar/", &["script"]);
}

#[test]
fn test_parse_rule_parts_unescaped_slashes_inside_regexp() {
    assert_parts(
        "/example.com/[0-9a-z]*.php/$domain=example.com",
        "/example.com/[0-9a-z]*.php/",
        &["domain=example.com"],
    );
}

#[test]
fn test_parse_rule_parts_regexp_with_multiple_modifiers() {
    assert_parts(
        r#"/^https:\/\/d[0-9a-z]{12,13}\.cloudfront\.net\/loader\.min\.js$/$script,third-party,header=etag:/^W\/"[0-9a-f]{32}"$/"#,
        r"/^https:\/\/d[0-9a-z]{12,13}\.cloudfront\.net\/loader\.min\.js$/",
        &["script", "third-party", r#"header=etag:/^W\/"[0-9a-f]{32}"$/"#],
    );
}

#[test]
fn test_parse_rule_parts_path_like_filter() {
    assert_parts("/path/like/filter$script", "/path/like/filter", &["script"]);
}

#[test]
fn test_parse_rule_parts_regexp_without_modifiers() {
    assert_parts(r"/ads\d+/", r"/ads\d+/", &[]);
}

// ---------- splitmodifiers_test.go: TestSplitModifiers ----------

#[test]
fn test_split_modifiers_empty_string() {
    assert_split("", &[""]);
}

#[test]
fn test_split_modifiers_comma_only() {
    assert_split(",", &["", ""]);
}

#[test]
fn test_split_modifiers_two_commas() {
    assert_split(",,", &["", "", ""]);
}

#[test]
fn test_split_modifiers_simple_list() {
    assert_split("a,b", &["a", "b"]);
}

#[test]
fn test_split_modifiers_empty_entry_between() {
    assert_split("a,,b", &["a", "", "b"]);
}

#[test]
fn test_split_modifiers_trailing_comma() {
    assert_split("a,", &["a", ""]);
}

#[test]
fn test_split_modifiers_leading_comma() {
    assert_split(",a", &["", "a"]);
}

#[test]
fn test_split_modifiers_escaped_comma() {
    assert_split(r"a\,b,c", &["a,b", "c"]);
}

#[test]
fn test_split_modifiers_escaped_backslash_before_comma() {
    assert_split(r"a\\,b,c", &[r"a\", "b", "c"]);
}

#[test]
fn test_split_modifiers_escaped_comma_at_end() {
    assert_split(r"a\,", &["a,"]);
}

#[test]
fn test_split_modifiers_only_escaped_comma() {
    assert_split(r"\,", &[","]);
}

#[test]
fn test_split_modifiers_backslash_kept_when_unknown_escape() {
    assert_split(r"x\y", &[r"x\y"]);
}

#[test]
fn test_split_modifiers_trailing_backslash() {
    assert_split(r"a\", &[r"a\"]);
}

#[test]
fn test_split_modifiers_double_backslash_at_end() {
    assert_split(r"a\\", &[r"a\"]);
}

#[test]
fn test_split_modifiers_removeparam_regexp() {
    assert_split(
        r"removeparam=/^WT\..*$/i,thirdparty",
        &[r"removeparam=/^WT\..*$/i", "thirdparty"],
    );
}

#[test]
fn test_split_modifiers_jsonprune_union() {
    assert_split(
        r"jsonprune=$['adPlacements'\,'adSlots'\,'playerAds']",
        &[r"jsonprune=$['adPlacements','adSlots','playerAds']"],
    );
}

// ---------- rule_test.go: TestParseModifiers ----------

fn parse_rule(raw: &str) -> Rule {
    Rule::parse(raw, Some("parity")).unwrap_or_else(|err| panic!("解析失败 {raw:?}: {err}"))
}

#[test]
fn test_parse_modifiers_empty_modifier_list_is_a_noop() {
    let rule = parse_rule("||example.com^");
    assert!(!rule.is_important());
    assert!(!rule.is_document());
    assert!(rule.conditions_and().is_empty());
    assert_eq!(rule.content_types(), 0, "无内容类型修饰符 ⇒ 零掩码（不限类型）");
    assert!(rule.queries().is_empty());
    assert!(rule.actions().is_empty());
}

#[test]
fn test_parse_modifiers_important_modifier_sets_important_flag_only() {
    let rule = parse_rule("||example.com^$important");
    assert!(rule.is_important());
    assert!(!rule.is_document());
    assert!(rule.conditions_and().is_empty());
    assert_eq!(rule.content_types(), 0);
    assert!(rule.queries().is_empty());
    assert!(rule.actions().is_empty());
}

#[test]
fn test_parse_modifiers_document_and_doc_set_document_flag_only() {
    for modifier in ["document", "doc"] {
        let rule = parse_rule(&format!("||example.com^${modifier}"));
        assert!(rule.is_document(), "{modifier} 应设置 Document");
        assert!(!rule.is_important());
        assert!(rule.conditions_and().is_empty());
        // v3.3（条目 3）：`$document` 现在同时是内容类型位（上游 rule.go:118-126）。
        assert_eq!(
            rule.content_types(),
            zen_rules::modifier::contenttype::DOCUMENT,
            "{modifier} 应只带 Document 类型位"
        );
        assert!(rule.queries().is_empty());
        assert!(rule.actions().is_empty());
    }
}

#[test]
fn test_parse_modifiers_classifies_modifiers() {
    let rule = parse_rule(
        "||example.com^$domain=example.com,method=get,third-party,header=set-cookie,\
         xmlhttprequest,xhr,font,subdocument,image,object,script,stylesheet,media,other,\
         removeparam,removeparam=utm_source,removeheader=X-Test,\
         remove-js-constant=window.ad,scramblejs=tracker,jsonprune=$.ads,all",
    );
    assert!(!rule.is_important());
    assert!(!rule.is_document());
    // AND: domain / method / third-party / header
    assert_eq!(rule.conditions_and().len(), 4, "AND 修饰符数");
    // v3.3（条目 3）：内容类型已是位掩码（上游 rule.go:116-128/189-203）；
    // `xhr` 与 `xmlhttprequest` 是同一个位 ⇒ 9 个位、10 个修饰符。
    // `$all` 按上游语义保持零掩码（匹配一切，含 Unknown，rule.go:139-145）。
    assert!(rule.is_all());
    assert_eq!(rule.content_types(), 0, "$all 保持零掩码（上游 rule.go:139-145）");
    let typed = parse_rule(
        "||example.com^$domain=example.com,method=get,third-party,header=set-cookie,\
         xmlhttprequest,xhr,font,subdocument,image,object,script,stylesheet,media,other",
    );
    use zen_rules::modifier::contenttype::{
        FONT, IMAGE, MEDIA, OBJECT, OTHER, SCRIPT, STYLESHEET, SUBDOCUMENT, XMLHTTPREQUEST,
    };
    assert_eq!(
        typed.content_types(),
        XMLHTTPREQUEST | FONT | SUBDOCUMENT | IMAGE | OBJECT | SCRIPT | STYLESHEET | MEDIA | OTHER,
        "9 个类型位（xhr 与 xmlhttprequest 重合）"
    );
    // Query: removeparam 裸形 + removeparam=utm_source
    assert_eq!(rule.queries().len(), 2, "Query 修饰符数");
    // Action: removeheader / remove-js-constant / scramblejs / jsonprune
    assert_eq!(rule.actions().len(), 4, "Action 修饰符数");
}

#[test]
fn test_parse_modifiers_noop_modifiers_are_ignored() {
    for modifier in ["_", "__", "___", "____"] {
        let rule = parse_rule(&format!("||example.com^${modifier}"));
        assert!(!rule.is_important());
        assert!(!rule.is_document());
        assert!(rule.conditions_and().is_empty(), "{modifier}");
        assert_eq!(rule.content_types(), 0, "{modifier}");
        assert!(rule.queries().is_empty(), "{modifier}");
        assert!(rule.actions().is_empty(), "{modifier}");
    }
}

#[test]
fn test_parse_modifiers_noop_modifiers_do_not_affect_other_modifiers() {
    let rule = parse_rule("||example.com^$script,_,domain=example.com,__");
    assert_eq!(rule.conditions_and().len(), 1);
    assert_eq!(rule.content_types(), zen_rules::modifier::contenttype::SCRIPT);
    assert!(rule.queries().is_empty());
    assert!(rule.actions().is_empty());
}

#[test]
fn test_parse_modifiers_rejects_noop_like_modifiers() {
    for modifier in ["_abc", "abc_", "___=value", "_=_"] {
        let err = Rule::parse(&format!("||example.com^${modifier}"), None).unwrap_err();
        assert!(
            err.to_string().contains("unknown modifier"),
            "{modifier} 应报 unknown modifier: {err}"
        );
    }
}

#[test]
fn test_parse_modifiers_rejects_prefix_collisions() {
    for modifier in [
        "scriptlet",
        "domainish=example.com",
        "methodology=get",
        "removeparametric=id",
        "removeheaderish=X-Test",
        "documentary",
    ] {
        let err = Rule::parse(&format!("||example.com^${modifier}"), None).unwrap_err();
        assert!(
            err.to_string().contains("unknown modifier"),
            "{modifier} 应报 unknown modifier: {err}"
        );
    }
}

#[test]
fn test_parse_modifiers_rejects_flag_modifiers_with_values() {
    for modifier in ["script=foo", "third-party=true", "document=1", "all=true"] {
        let err = Rule::parse(&format!("||example.com^${modifier}"), None).unwrap_err();
        assert!(
            err.to_string().contains("unknown modifier"),
            "{modifier} 应报 unknown modifier: {err}"
        );
    }
}

// ---------- rule 语义（Go rule.go: ShouldMatchReq / ShouldBlockReq） ----------

#[test]
fn test_rule_should_match_req_and_semantics_needs_every_and_modifier() {
    let rule = parse_rule("||example.com^$script,domain=allowed.com");

    let mut request = ReqInfo::get("https://example.com/app.js");
    request.set_header("Sec-Fetch-Dest", "script");
    request.set_header("Referer", "https://allowed.com/page");
    assert!(rule.should_match_req(&request), "两个 AND 都满足");

    request.set_header("Referer", "https://other.com/page");
    assert!(!rule.should_match_req(&request), "domain 不满足即整体不匹配");
}

#[test]
fn test_rule_should_match_req_or_semantics_accepts_any_content_type() {
    let rule = parse_rule("||example.com^$script,image");

    let mut request = ReqInfo::get("https://example.com/a.png");
    request.set_header("Sec-Fetch-Dest", "image");
    assert!(rule.should_match_req(&request), "OR 命中其一即可");

    let mut request = ReqInfo::get("https://example.com/a.js");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(rule.should_match_req(&request));

    let mut request = ReqInfo::get("https://example.com/a");
    request.set_header("Sec-Fetch-Dest", "document");
    assert!(!rule.should_match_req(&request));
}

#[test]
fn test_rule_should_block_req_requires_no_action_or_query_modifier() {
    assert!(parse_rule("||example.com^").should_block_req());
    assert!(!parse_rule("||example.com^$removeparam=x").should_block_req());
    assert!(!parse_rule("||example.com^$removeheader=X-Test").should_block_req());
    assert!(!parse_rule("||example.com^$csp=x").should_block_req());
}

#[test]
fn test_rule_has_rewrite_action_excludes_unsupported_redirect() {
    assert!(parse_rule("||example.com^$removeparam=x").has_rewrite_action());
    assert!(parse_rule("||example.com^$removeheader=X-Test").has_rewrite_action());
    assert!(!parse_rule("||example.com^").has_rewrite_action());
    // `$redirect` 在 Go 侧是未识别修饰符（整条规则解析失败、根本不入库），
    // 不能算改写动作；否则用户导航上会错误放行 —— 对拍 81 条差异的来源。
    assert!(!parse_rule("||google.com/log?$redirect=nooptext").has_rewrite_action());
}

// ---------- networkrules_test.go: hosts / regexp / 例外 ----------

fn engine(lines: &[&str]) -> Arc<NetworkRules> {
    let net = Arc::new(NetworkRules::new());
    for line in lines {
        net.parse_rule(line, Some("parity"))
            .unwrap_or_else(|err| panic!("解析失败 {line:?}: {err}"));
    }
    net
}

fn blocked(net: &NetworkRules, url: &str) -> bool {
    let mut request = ReqInfo::get(url);
    net.modify_req(&mut request).should_block
}

#[test]
fn test_hosts_rules() {
    let net = engine(&["0.0.0.0 example.com"]);
    assert!(blocked(&net, "https://example.com/test"));
    assert!(blocked(&net, "https://sub.example.com/test"));
    assert!(!blocked(&net, "https://example.org/test"));
}

#[test]
fn test_regexp_rules() {
    let net = engine(&[r"/ads\d+\.js/"]);
    assert!(blocked(&net, "https://example.com/ads123.js"));
    assert!(!blocked(&net, "https://example.com/content.js"));

    // 带修饰符的正则规则（Go: TestRegexpRules 的第二组）。
    let net = engine(&[r"/\/[0-9a-f]{32}\/invoke\.js/$script,third-party,domain=metbuat.az"]);
    let mut request = ReqInfo::get(&format!(
        "https://cdn.example.com/{}/invoke.js",
        "a".repeat(32)
    ));
    request.set_header("Sec-Fetch-Dest", "script");
    request.set_header("Referer", "https://metbuat.az/page");
    assert!(request.url.path().contains("/invoke.js"));
    assert_eq!(net.modify_req(&mut request).should_block, true);
}

#[test]
fn test_regexp_rules_require_matching_fetch_dest() {
    let net = engine(&[r"/\/[0-9a-f]{32}\/invoke\.js/$script,third-party,domain=metbuat.az"]);
    let mut request = ReqInfo::get(&format!(
        "https://cdn.example.com/{}/invoke.js",
        "b".repeat(32)
    ));
    request.set_header("Sec-Fetch-Dest", "image");
    request.set_header("Referer", "https://metbuat.az/page");
    assert!(!net.modify_req(&mut request).should_block);
}

#[test]
fn test_regexp_rules_invalid_regexp_reported() {
    let net = Arc::new(NetworkRules::new());
    assert!(net.parse_rule(r"/[/$script", None).is_err());
    assert!(net.parse_rule("//$script", None).is_err());
    // 回溯引用 / 前后向断言在 Rust regex 里不支持，**开关关闭时**必须报错而不是静默
    // 变成子串匹配（2026-12-09 A 项：开关 `filter.regexFallback` 打开时这批规则改由
    // fancy-regex 兜底编译，见 regex_fallback_test.rs；关掉即恢复本用例的旧行为）。
    zen_rules::regex_fallback::set_override(Some(false));
    assert!(net.parse_rule(r"/(a)\1/$script", None).is_err());
    assert!(net.parse_rule(r"/foo(?=bar)/$script", None).is_err());
    // 开关打开：同一批规则能编译成功，且标记为 regex_fallback（不再静默丢弃）。
    zen_rules::regex_fallback::set_override(Some(true));
    assert!(net.parse_rule(r"/(a)\1/$script", None).is_ok());
    assert!(net.parse_rule(r"/foo(?=bar)/$script", None).is_ok());
    zen_rules::regex_fallback::set_override(None);
}

#[test]
fn test_exception_rules_bare_exception_cancels_tree_rule() {
    let net = engine(&["||example.com^", "@@||example.com^"]);
    assert!(!blocked(&net, "https://example.com/ad"));
}

#[test]
fn test_bare_exception_keeps_removeparam_rule() {
    // Go B7 吸收（exceptionrule.go:201-213；verify08-D5 / AdGuard doc 2737）：裸例外
    // （无任何修饰符）**不取消** `$removeparam` 类查询规则，只有带 `$important` 或
    // `$document`/`$urlblock` 的例外才取消。旧断言（裸例外把 removeparam 一并取消）是
    // 结构性例外的老语义，与 Go 真源相反。
    let net = engine(&["||example.com^$removeparam=utm_source", "@@||example.com^"]);
    let mut request = ReqInfo::get("https://example.com/p?utm_source=x");
    let result = net.modify_req(&mut request);
    assert!(!result.should_block);
    assert_eq!(result.applied.len(), 1, "removeparam 规则应继续生效");
    let url = result
        .redirect_url
        .as_deref()
        .expect("removeparam 应返回改写后的 URL");
    assert!(!url.contains("utm_source"), "{url}");
}
