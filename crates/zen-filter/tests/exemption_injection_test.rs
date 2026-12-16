//! 元素隐藏例外的**注入侧**集成测试（真实 `zen-rules` 后端 + 真实注入器）。
//!
//! 只在 `--features real-rules` 下编译（`zen-rules` 是 optional 依赖）：
//!
//! ```text
//! build.ps1 test -p zen-filter --features real-rules
//! ```
//!
//! 覆盖 Go `internal/exemption` 到注入器的那条链：`@@||host^$elemhide` 命中后
//! cosmetic 注入被抑制、去掉例外后恢复（对照组）；`$jsinject` 抑制 scriptlet；
//! `$generichide` / `$specifichide` 分别压掉通用/特定规则；非文档请求不应用豁免。

#![cfg(feature = "real-rules")]

use std::sync::Arc;

use zen_core::exemption::Exemption;
use zen_core::types::{ReqInfo, ResInfo};
use zen_filter::rules_backend::ZenRulesBackend;
use zen_filter::FilterEngine;

const HTML: &str = "<html><head><title>t</title></head><body>x</body></html>";

fn engine() -> FilterEngine {
    let rules = Arc::new(zen_rules::NetworkRules::new());
    FilterEngine::new(Arc::new(ZenRulesBackend::new(rules)))
}

/// 文档请求（`https` 下 `is_document_navigation` 要求 `Sec-Fetch-Dest: document`）。
fn doc_req(url: &str) -> ReqInfo {
    let mut req = ReqInfo::get(url);
    req.set_header("Sec-Fetch-Dest", "document");
    req
}

fn html_res() -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    res.body = HTML.as_bytes().to_vec();
    res
}

fn body_text(res: &ResInfo) -> String {
    String::from_utf8(res.body.clone()).expect("注入后的响应体应为 UTF-8")
}

/// 跑一次文档响应，返回注入后的正文字符串。
fn inject(engine: &FilterEngine, url: &str) -> String {
    let req = doc_req(url);
    let mut res = html_res();
    engine
        .handle_response(&req, &mut res)
        .unwrap_or_else(|e| panic!("handle_response 失败: {e}"));
    body_text(&res)
}

/// `$elemhide`：命中后完全不注入 cosmetic；去掉例外后恢复（对照组）。
#[test]
fn elemhide_exception_suppresses_cosmetic_injection_and_control_restores() {
    const COSMETIC: &str = "ad.example.com##.ad-banner";

    // 对照组：没有例外规则 → 必须注入。
    let control = engine();
    control.add_list_text(&format!("{COSMETIC}\n"), "test", false);
    let body = inject(&control, "https://ad.example.com/page");
    assert!(
        body.contains("/cosmetic.css"),
        "对照组必须注入 cosmetic 资产: {body}"
    );

    // 实验组：例外规则命中 → 不注入，响应体原样透传。
    let exempt = engine();
    exempt.add_list_text(
        &format!("{COSMETIC}\n@@||ad.example.com^$elemhide\n"),
        "test",
        false,
    );
    let body = inject(&exempt, "https://ad.example.com/page");
    assert!(!body.contains("/cosmetic.css"), "$elemhide 例外必须抑制 cosmetic 注入: {body}");
    assert_eq!(body, HTML, "豁免命中时响应体必须原样透传（不得插入空 <style>）");

    // 规则本身没有丢：豁免只影响注入，不改变已装载的规则。
    assert_eq!(exempt.injector().cosmetic_rule_count(), 1);
}

/// `$jsinject`：命中后不注入 scriptlet，但 cosmetic 仍照常注入。
#[test]
fn jsinject_exception_suppresses_scriptlets_only() {
    const SCRIPTLET: &str = "ad.example.com##+js(set-constant, adBlock, true)";
    const COSMETIC: &str = "ad.example.com##.ad-banner";

    let control = engine();
    control.add_list_text(&format!("{SCRIPTLET}\n{COSMETIC}\n"), "test", false);
    let body = inject(&control, "https://ad.example.com/page");
    assert!(body.contains("/scriptlets.js"), "对照组必须注入 scriptlet: {body}");
    assert!(body.contains("/cosmetic.css"), "对照组 cosmetic 也应在");

    let exempt = engine();
    exempt.add_list_text(
        &format!("{SCRIPTLET}\n{COSMETIC}\n@@||ad.example.com^$jsinject\n"),
        "test",
        false,
    );
    let body = inject(&exempt, "https://ad.example.com/page");
    assert!(!body.contains("/scriptlets.js"), "$jsinject 必须抑制 scriptlet: {body}");
    assert!(
        body.contains("/cosmetic.css"),
        "$jsinject 只压 scriptlet，不得连带压掉 cosmetic: {body}"
    );
    // scriptlet 规则仍在库里（豁免是注入期决策）。
    assert!(!exempt.injector().js_for("ad.example.com").is_empty());
}

/// `$elemhide` 只压 cosmetic，不压 scriptlet（两个维度正交，与 Go `Exemption` 字段一致）。
#[test]
fn elemhide_exception_keeps_scriptlets() {
    let exempt = engine();
    exempt.add_list_text(
        "ad.example.com##+js(set-constant, adBlock, true)\n@@||ad.example.com^$elemhide\n",
        "test",
        false,
    );
    let body = inject(&exempt, "https://ad.example.com/page");
    assert!(
        body.contains("/scriptlets.js"),
        "$elemhide 不负责 scriptlet，注入应照常发生: {body}"
    );
}

/// `$generichide` / `$specifichide`：分别压掉通用（不带域名）与特定（带域名）规则。
#[test]
fn generichide_and_specifichide_split_generic_and_specific_rules() {
    const LIST: &str = "##.generic-ad\nad.example.com##.specific-ad\n";
    const URL: &str = "https://ad.example.com/page";

    // 对照组：两类都注入。
    let control = engine();
    control.add_list_text(LIST, "test", false);
    let body = inject(&control, URL);
    assert!(body.contains("/cosmetic.css"), "{body}");
    let css = control
        .injector()
        .injection_css_for("ad.example.com", Exemption::NONE);
    assert!(css.contains(".generic-ad") && css.contains(".specific-ad"), "{css}");

    // `$generichide`：只留特定规则。
    let generic_off = engine();
    generic_off.add_list_text(
        &format!("{LIST}@@||ad.example.com^$generichide\n"),
        "test",
        false,
    );
    let body = inject(&generic_off, URL);
    let css = generic_off.injector().injection_css_for(
        "ad.example.com",
        Exemption {
            generichide: true,
            ..Exemption::NONE
        },
    );
    assert!(!css.contains(".generic-ad"), "$generichide 必须压掉通用规则: {css}");
    assert!(css.contains(".specific-ad"), "特定规则应保留: {css}");
    assert!(!body.contains(".generic-ad"));

    // `$specifichide`：只留通用规则。
    let specific_off = engine();
    specific_off.add_list_text(
        &format!("{LIST}@@||ad.example.com^$specifichide\n"),
        "test",
        false,
    );
    let body = inject(&specific_off, URL);
    let css = specific_off.injector().injection_css_for(
        "ad.example.com",
        Exemption {
            specifichide: true,
            ..Exemption::NONE
        },
    );
    assert!(css.contains(".generic-ad"), "通用规则应保留: {css}");
    assert!(!css.contains(".specific-ad"), "$specifichide 必须压掉特定规则: {css}");
}

/// `$document` 例外隐含 elemhide + jsinject：cosmetic 与 scriptlet 一起被抑制。
#[test]
fn document_exception_suppresses_cosmetic_and_scriptlet() {
    let exempt = engine();
    exempt.add_list_text(
        "ad.example.com##.ad-banner\nad.example.com##+js(set-constant, adBlock, true)\n\
         @@||ad.example.com^$document\n",
        "test",
        false,
    );
    let body = inject(&exempt, "https://ad.example.com/page");
    assert_eq!(body, HTML, "$document 例外应抑制全部注入");
}

/// 非文档请求不应用豁免：明文 http 没有 `Sec-Fetch-Dest`，`$elemhide` 例外不生效。
///
/// 这与 Go `exemption.IsDocumentDest` 一致——例外修饰符只对文档请求有意义；
/// 注意 http 请求本身仍算"可注入的文档响应"（`is_document_navigation` 对 http
/// 不要求 `Sec-Fetch-*`），所以这里应看到注入照常发生。
#[test]
fn non_document_request_does_not_apply_exemption() {
    const COSMETIC: &str = "ad.example.com##.ad-banner";
    let exempt = engine();
    exempt.add_list_text(
        &format!("{COSMETIC}\n@@||ad.example.com^$elemhide\n"),
        "test",
        false,
    );

    let req = ReqInfo::get("http://ad.example.com/page"); // 无 Sec-Fetch-Dest
    let mut res = html_res();
    exempt.handle_response(&req, &mut res).expect("handle_response");
    let body = body_text(&res);
    assert!(
        body.contains("/cosmetic.css"),
        "非文档请求不应用豁免，cosmetic 应照常注入: {body}"
    );
}
