//! 真实 `zen-rules` 后端的接线冒烟测试。
//!
//! 只在 `--features real-rules` 下编译（`zen-rules` 是 optional 依赖，默认构建的
//! 4 个测试套件不依赖它）。用途：SA1 落地 `zen-rules` 后，验证
//! [`zen_filter::rules_backend::ZenRulesBackend`] 的签名/语义与契约一致，
//! 让 lead 把生产入口从 mock 切到真实后端时不用再改引擎。
//!
//! 运行：
//! ```text
//! build.ps1 test -p zen-filter --features real-rules
//! ```

#![cfg(feature = "real-rules")]

use std::sync::Arc;

use zen_core::types::{FilterAction, ReqInfo};
use zen_filter::rules_backend::ZenRulesBackend;
use zen_filter::FilterEngine;

fn engine_with_real_rules() -> FilterEngine {
    let rules = Arc::new(zen_rules::NetworkRules::new());
    FilterEngine::new(Arc::new(ZenRulesBackend::new(rules)))
}

#[test]
fn real_rules_block_request() {
    let engine = engine_with_real_rules();
    let counts = engine.add_list_text("||ads.example.com^\n", "real", false);
    assert_eq!(counts.rules, 1, "一条普通网络规则应被接受");
    assert_eq!(counts.exceptions, 0);

    let mut req = ReqInfo::get("https://ads.example.com/ad.js");
    let outcome = engine.handle_request(&mut req);
    assert_eq!(outcome.action, FilterAction::Block);
    assert!(
        outcome.rules.iter().any(|r| r.contains("ads.example.com")),
        "命中规则应回传出原始文本: {:?}",
        outcome.rules
    );
    assert_eq!(outcome.block.expect("block response").status, 204);
}

#[test]
fn real_rules_exception_cancels_block() {
    let engine = engine_with_real_rules();
    let counts = engine.add_list_text(
        "||ads.example.com^\n@@||ads.example.com^\n",
        "real",
        false,
    );
    assert_eq!(counts.rules, 1);
    assert_eq!(counts.exceptions, 1);

    let mut req = ReqInfo::get("https://ads.example.com/ad.js");
    let outcome = engine.handle_request(&mut req);
    assert!(
        !outcome.is_hit(),
        "例外规则应取消拦截，实际: action={:?} rules={:?}",
        outcome.action,
        outcome.rules
    );
}

#[test]
fn real_rules_redirect_request() {
    let engine = engine_with_real_rules();
    let counts = engine.add_list_text(
        "||redir.example.com^$redirect=https://example.com/clean\n",
        "real",
        false,
    );
    assert_eq!(counts.rules, 1);

    let mut req = ReqInfo::get("https://redir.example.com/x");
    let outcome = engine.handle_request(&mut req);
    assert_eq!(outcome.action, FilterAction::Redirect);
    assert_eq!(
        outcome.redirect.as_deref(),
        Some("https://example.com/clean")
    );
}

#[test]
fn real_rules_parse_error_is_reported_not_swallowed() {
    let engine = engine_with_real_rules();
    let counts = engine.add_list_text(
        "||ok.example.com^\n||bad.example.com^$不存在的修饰符\n",
        "real",
        false,
    );
    assert_eq!(counts.rules, 1, "合法规则不受坏规则影响");
    assert_eq!(counts.parse_error_count, 1, "坏修饰符必须计为解析失败");
    assert_eq!(engine.parse_error_count(), 1);
    assert_eq!(engine.parse_error_samples().len(), 1);
}

#[test]
fn real_rules_finalize_runs_without_panicking() {
    let engine = engine_with_real_rules();
    engine.add_list_text("||ads.example.com^\n", "real", false);
    engine.finalize();
    assert_eq!(engine.backend().rule_count(), 1);
}
/// 顶层导航的拦截语义（与 Go 逐行对齐，`networkrules/rule/rule.go:157-160`）：
/// **普通规则不拦用户导航**，只有带 `$document` 的规则才拦；子资源照常被普通规则拦。
///
/// 这条语义是端到端冒烟里发现的（2026-12-09）：不带 `$document` 的普通规则碰上
/// `Sec-Fetch-User: ?1` + `Sec-Fetch-Dest: document` 的请求必须放行，否则代理会去
/// 连上游、失败时回 502 而不是拦截页。
#[test]
fn real_rules_user_navigation_needs_document_modifier() {
    let engine = engine_with_real_rules();
    engine.add_list_text("||plain.invalid^\n||nav.invalid^$document\n", "real", false);

    // 普通规则 + 子资源 → 拦（204 空体）
    let mut sub = ReqInfo::get("http://plain.invalid/ad.js");
    let sub_outcome = engine.handle_request(&mut sub);
    assert_eq!(sub_outcome.action, FilterAction::Block, "普通规则必须拦子资源");
    assert_eq!(sub_outcome.block.expect("block").status, 204);

    // 普通规则 + 用户导航 → 放行（Go rule.go:158 的语义）
    let mut nav_plain = ReqInfo::get("http://plain.invalid/");
    nav_plain.set_header("Sec-Fetch-Dest", "document");
    nav_plain.set_header("Sec-Fetch-Mode", "navigate");
    nav_plain.set_header("Sec-Fetch-User", "?1");
    let nav_plain_outcome = engine.handle_request(&mut nav_plain);
    assert!(
        !nav_plain_outcome.is_hit(),
        "普通规则不应拦用户导航，实际: action={:?} rules={:?}",
        nav_plain_outcome.action,
        nav_plain_outcome.rules
    );

    // $document 规则 + 用户导航 → 拦，且回 403 拦截页
    let mut nav_doc = ReqInfo::get("http://nav.invalid/");
    nav_doc.set_header("Sec-Fetch-Dest", "document");
    nav_doc.set_header("Sec-Fetch-Mode", "navigate");
    nav_doc.set_header("Sec-Fetch-User", "?1");
    let nav_doc_outcome = engine.handle_request(&mut nav_doc);
    assert_eq!(
        nav_doc_outcome.action,
        FilterAction::Block,
        "$document 规则必须拦用户导航"
    );
    assert_eq!(
        nav_doc_outcome.block.expect("block").status,
        403,
        "用户导航应回拦截页"
    );

    // v3.3 起 `$document` 是真正的内容类型（上游 b09b676 / #847；`contenttype.ParseModifier`
    // 置 Document 位，`rule.go:279-290` 的 `types().Matches(t)` 对无 Fetch Metadata 的子资源
    // 命中 Unknown=0 不成立）。旧断言（`$document` 规则也拦子资源）是 v3.2.3 的 flag 语义，
    // 已随条目 3 失效；这里改为断言"子资源不再被 `$document` 规则拦"。
    let mut sub_doc = ReqInfo::get("http://nav.invalid/logo.png");
    let sub_doc_outcome = engine.handle_request(&mut sub_doc);
    assert!(
        !sub_doc_outcome.is_hit(),
        "$document 规则只匹配文档请求，子资源不应命中；实际: action={:?} rules={:?}",
        sub_doc_outcome.action,
        sub_doc_outcome.rules
    );
}
