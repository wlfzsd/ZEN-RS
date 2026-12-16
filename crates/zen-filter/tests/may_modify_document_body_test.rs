//! 2026-12-15 用户令：S-B5 T2/C1——文档导航缓冲上界（`FilterEngine::may_modify_document_body`）
//! 与 `CosmeticInjector::has_injection_assets` 的集成测试。
//!
//! 断言语义：有注入资产/正文级网络规则 → 返回 `true`（必须整段缓冲）；无规则/仅头级规则 →
//! 返回 `false`（文档导航保持流式）；`is_html=false`（XHTML 等）只有正文级网络规则才缓冲。
//! 上界必须覆盖注入实际用到的 5 类资产与同一豁免口径，否则会漏注入。

use std::sync::Arc;

use zen_core::exemption::Exemption;
use zen_core::types::{ReqInfo, ResInfo};
use zen_filter::injector::CosmeticInjector;
use zen_filter::{ApplyReqOutcome, FilterEngine, RulesBackend, RulesBackendError};

/// 最小 mock 后端：`may_modify_response` 与 `active_exemptions` 可编程（模拟 zen-rules 结论）。
struct FlagBackend {
    may_modify_response: bool,
    exemptions: Exemption,
}

impl RulesBackend for FlagBackend {
    fn parse_rule(
        &self,
        _raw: &str,
        _filter_name: Option<&str>,
    ) -> Result<bool, RulesBackendError> {
        Ok(false)
    }

    fn modify_req(&self, _req: &mut ReqInfo) -> ApplyReqOutcome {
        ApplyReqOutcome {
            applied: Vec::new(),
            should_block: false,
            redirect_url: None,
        }
    }

    fn modify_res(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn may_modify_response(&self, _req: &ReqInfo) -> bool {
        self.may_modify_response
    }

    fn active_exemptions(&self, _req: &ReqInfo) -> Exemption {
        self.exemptions
    }

    fn compact(&self) {}

    fn rule_count(&self) -> usize {
        0
    }
}

fn engine_with(may_modify_response: bool, exemptions: Exemption) -> FilterEngine {
    FilterEngine::new(Arc::new(FlagBackend {
        may_modify_response,
        exemptions,
    }))
}

fn doc_req(url: &str) -> ReqInfo {
    ReqInfo::get(url)
}

#[test]
fn no_rules_does_not_buffer_html_or_xhtml() {
    let engine = engine_with(false, Exemption::NONE);
    assert!(!engine
        .injector()
        .has_injection_assets("localhost", Exemption::NONE));
    let req = doc_req("https://localhost/doc");
    assert!(
        !engine.may_modify_document_body(&req, true),
        "无规则 HTML 不应缓冲"
    );
    assert!(
        !engine.may_modify_document_body(&req, false),
        "无规则 XHTML 不应缓冲"
    );
}

#[test]
fn network_body_rule_buffers_html_and_xhtml() {
    let engine = engine_with(true, Exemption::NONE);
    let req = doc_req("https://localhost/doc");
    assert!(
        engine.may_modify_document_body(&req, true),
        "有正文规则 HTML 必须缓冲"
    );
    assert!(
        engine.may_modify_document_body(&req, false),
        "XHTML 有正文级网络规则（如 $replace）时必须缓冲"
    );
}

#[test]
fn cosmetic_rule_buffers_only_html_for_matching_host() {
    let engine = engine_with(false, Exemption::NONE);
    engine
        .injector()
        .add_rule("localhost##.ad", true)
        .expect("add cosmetic rule");
    assert!(engine
        .injector()
        .has_injection_assets("localhost", Exemption::NONE));
    assert!(!engine
        .injector()
        .has_injection_assets("other.example", Exemption::NONE));

    let localhost = doc_req("https://localhost/doc");
    assert!(
        engine.may_modify_document_body(&localhost, true),
        "命中 cosmetic 的 HTML 必须缓冲"
    );
    assert!(
        !engine.may_modify_document_body(&localhost, false),
        "XHTML 无正文规则时不因 cosmetic 规则缓冲（注入只做 text/html）"
    );
    let other = doc_req("https://other.example/doc");
    assert!(
        !engine.may_modify_document_body(&other, true),
        "未命中主机的 HTML 不应缓冲"
    );
}

#[test]
fn generic_cosmetic_rule_buffers_any_html_host() {
    let injector = CosmeticInjector::new();
    injector
        .add_rule("##.ad", true)
        .expect("add generic rule");
    assert!(injector.has_injection_assets("anything.example", Exemption::NONE));

    let engine = engine_with(false, Exemption::NONE);
    engine
        .injector()
        .add_rule("##.ad", true)
        .expect("add generic rule");
    let req = doc_req("https://anything.example/doc");
    assert!(engine.may_modify_document_body(&req, true));
    assert!(!engine.may_modify_document_body(&req, false));
}

#[test]
fn scriptlet_extended_css_and_js_rules_count_as_assets() {
    // scriptlet（受信列表 + bundle 认识的名字）
    let injector = CosmeticInjector::new();
    injector
        .add_rule("localhost##+js(nowoif)", true)
        .expect("scriptlet");
    assert!(injector.has_injection_assets("localhost", Exemption::NONE));
    assert!(!injector.has_injection_assets("other.example", Exemption::NONE));

    // 未知 scriptlet 名字不会生成 JS → 不算资产（与注入时 split_supported_calls 一致）
    let unknown = CosmeticInjector::new();
    unknown
        .add_rule("localhost##+js(not-a-real-scriptlet)", true)
        .expect("unknown scriptlet stored");
    assert!(!unknown.has_injection_assets("localhost", Exemption::NONE));

    // `#?#` 扩展选择器
    let extended = CosmeticInjector::new();
    extended
        .add_rule("localhost#?#div:has-text(Sponsored)", true)
        .expect("extended rule");
    assert!(extended.has_injection_assets("localhost", Exemption::NONE));

    // `#$#` CSS 注入（仅受信列表）
    let css_rule = CosmeticInjector::new();
    css_rule
        .add_rule("localhost#$#body { color: red }", true)
        .expect("css rule");
    assert!(css_rule.has_injection_assets("localhost", Exemption::NONE));

    // `#%#` JS 注入（仅受信列表）
    let js_rule = CosmeticInjector::new();
    js_rule
        .add_rule("localhost#%#window.__zen = 1", true)
        .expect("js rule");
    assert!(js_rule.has_injection_assets("localhost", Exemption::NONE));
}

#[test]
fn cosmetic_exemptions_suppress_assets_like_injection_does() {
    let injector = CosmeticInjector::new();
    injector
        .add_rule("localhost##.ad", true)
        .expect("specific cosmetic");
    injector
        .add_rule("##.generic-ad", true)
        .expect("generic cosmetic");
    injector
        .add_rule("localhost##+js(nowoif)", true)
        .expect("scriptlet");

    // 零豁免：全部算资产。
    assert!(injector.has_injection_assets("localhost", Exemption::NONE));

    // $elemhide：cosmetic 全关，但 scriptlet 仍在（只受 $jsinject 抑制）。
    let elemhide = Exemption {
        elemhide: true,
        ..Exemption::NONE
    };
    assert!(injector.has_injection_assets("localhost", elemhide));

    // $elemhide + $jsinject：全部被抑制。
    let all_hidden = Exemption {
        elemhide: true,
        jsinject: true,
        ..Exemption::NONE
    };
    assert!(!injector.has_injection_assets("localhost", all_hidden));

    // 仅 $specifichide：通用 cosmetic 仍在 → 仍算资产。
    let specifichide_only = Exemption {
        specifichide: true,
        ..Exemption::NONE
    };
    assert!(injector.has_injection_assets("localhost", specifichide_only));

    // 仅 $generichide + 仅通用规则的主机：不再算资产。
    let generic_only = CosmeticInjector::new();
    generic_only
        .add_rule("##.generic-ad", true)
        .expect("generic cosmetic");
    let generichide = Exemption {
        generichide: true,
        ..Exemption::NONE
    };
    assert!(!generic_only.has_injection_assets("localhost", generichide));
    assert!(generic_only.has_injection_assets("localhost", Exemption::NONE));
}

#[test]
fn engine_respects_active_exemptions_from_backend() {
    let engine = engine_with(
        false,
        Exemption {
            elemhide: true,
            ..Exemption::NONE
        },
    );
    engine
        .injector()
        .add_rule("localhost##.ad", true)
        .expect("cosmetic rule");
    let req = doc_req("https://localhost/doc");
    assert!(
        !engine.may_modify_document_body(&req, true),
        "后端报告 $elemhide 豁免时，注入资产不算 → 不缓冲"
    );
}
