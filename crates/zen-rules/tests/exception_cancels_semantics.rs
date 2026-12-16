//! v3.3 语义对齐（条目 2）：例外 `Cancels` 只比对 Action/Query，条件与内容类型不参与。
//!
//! 上游锚点（e9f2455）：`internal/networkrules/exceptionrule/exceptionrule.go:9-46`。
//! 上游注释原文："调用方已经把两者都按请求或响应匹配过了，所以内容类型与条件修饰符
//! 在这里不参与：它们决定例外是否生效，不决定它取消哪些规则。" ⇒
//! `@@||ads.example^$script,domain=a.com` 取消宽规则 `||ads.example^`。
//!
//! 我方旧锚点：`crates/zen-rules/src/exception.rs:101-161`（旧结构匹配要求例外的条件/
//! 内容类型在主规则同组里有同名可取消对象，`$domain`/`$script` 例外因此取消不了裸块
//! 规则）。运行时按请求路径 `cancels_ctx` 已按 B2/H3 修复，本文件把两条路径都钉住。

use zen_core::types::ReqInfo;
use zen_rules::{ExceptionRule, NetworkRules, Rule};

fn exc(raw: &str) -> ExceptionRule {
    ExceptionRule::parse(raw, None).unwrap_or_else(|e| panic!("{raw} 必须解析成功: {e:?}"))
}

fn rule(raw: &str) -> Rule {
    Rule::parse(raw, None).unwrap_or_else(|e| panic!("{raw} 必须解析成功: {e:?}"))
}

fn engine(lines: &[&str]) -> NetworkRules {
    let net = NetworkRules::new();
    for line in lines {
        net.parse_rule(line, Some("cancels-test"))
            .unwrap_or_else(|e| panic!("解析失败 {line:?}: {e}"));
    }
    net
}

fn blocked(net: &NetworkRules, req: &mut ReqInfo) -> bool {
    net.modify_req(req).should_block
}

// ---------- 结构化入口：条件/内容类型不参与取消 ----------

#[test]
fn domain_condition_exception_cancels_broad_rule() {
    // `@@||x.com^$domain=a.com` 对 `||x.com^`：旧结构匹配返回 false（主规则没有 $domain），
    // 上游语义必须返回 true。
    let e = exc("@@||x.com^$domain=a.com");
    assert!(
        e.cancels(&rule("||x.com^")),
        "$domain 例外必须取消没有 $domain 的宽块规则（上游 exceptionrule.go:9-46）"
    );
}

#[test]
fn content_type_exception_cancels_broad_rule() {
    let e = exc("@@||x.com^$script");
    assert!(
        e.cancels(&rule("||x.com^")),
        "$script 例外必须取消裸宽规则（内容类型只决定例外是否生效）"
    );
}

#[test]
fn document_exception_cancels_broad_rule_structurally() {
    // 旧实现要求"例外的 $document 必须主规则也有"。上游没有这道门。
    let e = exc("@@||x.com^$document");
    assert!(e.cancels(&rule("||x.com^")));
}

#[test]
fn important_gate_is_kept() {
    assert!(!exc("@@||x.com^").cancels(&rule("||x.com^$important")));
    assert!(exc("@@||x.com^$important").cancels(&rule("||x.com^$important")));
}

#[test]
fn action_query_narrowing_is_kept() {
    // 例外带 $removeparam=foo 时不能取消"没有同款查询修饰符"的裸规则。
    let e = exc("@@||x.com^$removeparam=foo");
    assert!(!e.cancels(&rule("||x.com^")));
    assert!(e.cancels(&rule("||x.com^$removeparam=foo")));
    assert!(!e.cancels(&rule("||x.com^$removeparam=bar")));
}

#[test]
fn elemhide_exception_does_not_cancel_network_rules() {
    // 上游没有 $generichide 修饰符（整条规则丢弃 ⇒ 不参与取消）；本移植保留它供注入用，
    // 等价语义是永不取消网络规则（docs/BUGS.md BUG-14）。
    assert!(!exc("@@||x.com^$generichide").cancels(&rule("||x.com^")));
}

// ---------- 运行时入口：按请求匹配例外，再取消所有已匹配主规则 ----------

#[test]
fn runtime_domain_exception_cancels_matched_block_rule() {
    let net = engine(&["||x.com^", "@@||x.com^$domain=a.com"]);
    let mut req = ReqInfo::get("https://x.com/ad.js");
    req.set_header("Referer", "https://a.com/page");
    assert!(
        !blocked(&net, &mut req),
        "来自 a.com 的请求必须被 $domain=a.com 例外放行"
    );

    let mut other = ReqInfo::get("https://x.com/ad.js");
    other.set_header("Referer", "https://b.com/page");
    assert!(
        blocked(&net, &mut other),
        "非 a.com 的请求不能被该例外放行"
    );
}

#[test]
fn runtime_content_type_exception_only_cancels_matching_requests() {
    let net = engine(&["||x.com^", "@@||x.com^$script"]);
    let mut script = ReqInfo::get("https://x.com/a.js");
    script.set_header("Sec-Fetch-Dest", "script");
    assert!(!blocked(&net, &mut script), "script 请求必须被 $script 例外放行");

    let mut image = ReqInfo::get("https://x.com/a.png");
    image.set_header("Sec-Fetch-Dest", "image");
    assert!(blocked(&net, &mut image), "image 请求不受 $script 例外影响");
}

#[test]
fn runtime_exception_does_not_cancel_important_rule() {
    let net = engine(&["||x.com^$important", "@@||x.com^"]);
    let mut req = ReqInfo::get("https://x.com/ad.js");
    assert!(blocked(&net, &mut req), "$important 规则不被裸例外取消");
}
