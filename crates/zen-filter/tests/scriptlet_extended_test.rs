//! `#?#` 扩展选择器路由 + scriptlet 覆盖/计数/参数校验（任务单测）。
//!
//! 真实语料锚点（2026-12-09 统计，`%AppData%\Zen\config.json` 启用列表 8 个缓存：
//! AdGuard Base 8,180,444B / AdGuard Spyware 18,670,709B 受信，其余 6 个未受信）：
//! `#?#`/`#@?#` 标记 2942 条、`#$?#` 211 条、scriptlet 规则 5604 条
//! （其中名字不在 Go bundle 26 个注册名里的 1281 条 / 78 个名字）。

use zen_core::types::ResInfo;
use zen_filter::injector::{EXTENDED_CSS_PATH, SCRIPTLETS_PATH};
use zen_filter::{
    generate_call_js, is_bundle_scriptlet, is_scriptlet_rule, is_supported, parse_scriptlet_rule,
    AddRuleOutcome, CosmeticInjector, BUNDLE_SCRIPTLET_NAMES, SUPPORTED_SCRIPTLETS,
};

fn injector() -> CosmeticInjector {
    CosmeticInjector::new()
}

fn html_res(body: &str) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    res.body = body.as_bytes().to_vec();
    res
}

// ---- 需求 4a：`#?#` 解析 5 例（含非法输入）----

#[test]
fn extended_markers_parse_cases_including_invalid() {
    let inj = injector();

    // 1) 扩展伪类 → extendedcss（Go `cosmetic.IsRule` 返回 false 的判定）。
    assert_eq!(
        inj.add_rule("example.com#?#div:has-text(Sponsored)", true)
            .unwrap(),
        AddRuleOutcome::ExtendedCss
    );
    // 2) 没有扩展伪类的 `#?#`：Go 会落回普通元素隐藏（浏览器原生 `:has()` 不算扩展伪类）。
    assert_eq!(
        inj.add_rule("example.com#?#.ad", true).unwrap(),
        AddRuleOutcome::Primary
    );
    assert!(inj
        .css_for("example.com")
        .contains(".ad{display:none!important;}"));
    // 3) 例外 `#@?#` 抵消同写法的普通主规则（两者都走 cosmetic 桶）。
    assert_eq!(
        inj.add_rule("example.com#@?#.ad", true).unwrap(),
        AddRuleOutcome::Exception
    );
    assert!(
        inj.css_for("example.com").is_empty(),
        "`#@?#` 例外必须抵消 `#?#` 普通主规则"
    );
    // 4) 空正文：Go 的扩展 CSS 正则要求 `.+`，不属于元素隐藏家族（交网络规则解析器）。
    assert_eq!(
        inj.add_rule("example.com#?#", true).unwrap(),
        AddRuleOutcome::Unsupported
    );
    assert_eq!(
        inj.add_rule("example.com#@?#", true).unwrap(),
        AddRuleOutcome::Unsupported
    );
    // 5) 非法选择器（花括号不平衡）：普通路由会走清洗器，必须返回 Err 而不是 panic。
    assert!(inj.add_rule("example.com#?#div{", true).is_err());
    // 6) `#$?#`（AdGuard 扩展 CSS 注入）无条件归扩展资产，例外同样可抵消。
    assert_eq!(
        inj.add_rule(r#"example.org#@$?#style[id="x"] { remove: true; }"#, true)
            .unwrap(),
        AddRuleOutcome::ExtendedCss
    );
}

#[test]
fn extended_css_asset_contains_hash_marker_rule() {
    let inj = injector();
    inj.add_rule("discord.com#?#.wrapper__0d616:has-text(Get Reward)", true)
        .unwrap();
    let bytes = inj
        .asset_bytes("discord.com", EXTENDED_CSS_PATH)
        .expect("扩展选择器必须产出 /extendedcss.js");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.len() > 200_000, "资产必须包含 Go extendedcss bundle（master cda33d2，212,076 B）");
    assert!(
        text.contains("\nextendedCSS("),
        "资产必须在同一 IIFE 内直接调用 extendedCSS（官方 extendedcss/injector.go:88-95）"
    );
    assert!(!text.contains("window.extendedCSS("), "不得调用旧版全局");
    assert!(
        text.contains("has-text(Get Reward)"),
        "规则必须被 JSON 转义进调用参数"
    );
    assert!(inj
        .asset_bytes("other.com", EXTENDED_CSS_PATH)
        .is_none());
}

#[test]
fn cosmetic_rule_with_extended_pseudo_routes_to_extended_asset() {
    let inj = injector();
    assert_eq!(
        inj.add_rule("example.com##div:has-text(ad)", true).unwrap(),
        AddRuleOutcome::ExtendedCss,
        "`##` + 扩展伪类必须按 Go 语义归 extendedcss"
    );
    assert!(inj.css_for("example.com").is_empty());
    let text = String::from_utf8(
        inj.asset_bytes("example.com", EXTENDED_CSS_PATH)
            .expect("必须产出扩展资产"),
    )
    .unwrap();
    assert!(text.contains("div:has-text(ad)"));
    // 例外也按扩展例外存储，并抵消同一规则体。
    assert_eq!(
        inj.add_rule("example.com#@#div:has-text(ad)", true).unwrap(),
        AddRuleOutcome::ExtendedCss
    );
    assert!(inj
        .asset_bytes("example.com", EXTENDED_CSS_PATH)
        .is_none());
}

#[test]
fn standard_has_and_style_pseudo_stay_cosmetic() {
    let inj = injector();
    assert_eq!(
        inj.add_rule("example.com##div:has(> a)", true).unwrap(),
        AddRuleOutcome::Primary,
        "浏览器原生 `:has()` 不在 Go 扩展伪类表里，必须仍按普通选择器注入"
    );
    assert_eq!(
        inj.add_rule("example.com##.banner:style(color: red)", true)
            .unwrap(),
        AddRuleOutcome::Primary
    );
    let css = inj.css_for("example.com");
    assert!(
        css.contains("div:has(> a){display:none!important;}"),
        "css={css}"
    );
    assert!(css.contains(".banner{color: red}"), "css={css}");
}

// ---- 需求 4b/4c：scriptlet 覆盖、未知计数、参数校验 ----

#[test]
fn bundle_registry_is_go_full_set_26() {
    assert_eq!(BUNDLE_SCRIPTLET_NAMES.len(), 26);
    for name in [
        "set-constant",
        "json-prune",
        "prevent-xhr",
        "sanitize-clipboard",
        "aopr",
        "prevent-setTimeout",
        "prevent-addEventListener",
        "prevent-setInterval",
    ] {
        assert!(is_bundle_scriptlet(name), "{name} 应在 Go bundle 注册表里");
    }
    assert!(!is_bundle_scriptlet("remove-node-text"));
    // 纯 Rust 10 个离线实现里，bundle 未注册的 4 个仍可生成内联 JS（诊断路径）。
    for name in ["remove-class", "remove-attr", "noeval", "no-window-open-if"] {
        assert!(SUPPORTED_SCRIPTLETS.contains(&name), "{name} 应在纯 Rust 实现表里");
        assert!(!is_bundle_scriptlet(name), "{name} 不在 Go bundle 里");
    }
}

#[test]
fn unknown_scriptlet_is_safely_skipped_and_counted_once_per_rule() {
    let inj = injector();
    // 真实语料里出现 135 次、但不在 Go bundle 26 个注册名里的脚本名。
    assert_eq!(
        inj.add_rule("example.com##+js(remove-node-text, ads)", true)
            .unwrap(),
        AddRuleOutcome::Primary,
        "Go 不做名字校验：规则本身必须被接受"
    );
    assert_eq!(
        inj.add_rule(
            "other.example.com#%#//scriptlet('remove-node-text', 'ads')",
            true
        )
        .unwrap(),
        AddRuleOutcome::Primary
    );
    assert_eq!(inj.unknown_scriptlet_rule_count(), 2, "按规则计一次");
    assert_eq!(
        inj.unknown_scriptlet_names(),
        vec!["remove-node-text".to_string()],
        "名字去重"
    );
    // 只有未知名时：不生成 /scriptlets.js 资产（安全跳过，不白加载 68 KB bundle）。
    assert!(inj.asset_bytes("example.com", SCRIPTLETS_PATH).is_none());

    // 混入已知名后：调用表只含已知名，未知的不出现。
    inj.add_rule("example.com##+js(set-constant, foo, true)", true)
        .unwrap();
    let text = String::from_utf8(
        inj.asset_bytes("example.com", SCRIPTLETS_PATH)
            .expect("有已知 scriptlet 时必须产出资产"),
    )
    .unwrap();
    assert!(
        text.contains(
            r#"try{scriptlet("set-constant","foo","true")}catch(ex){console.error(ex);}"#
        ),
        "调用表格式必须与 Go argList.GenerateInjection 一致"
    );
    assert!(!text.contains("remove-node-text"), "未知调用不得进入资产");
    assert_eq!(inj.unknown_scriptlet_rule_count(), 2, "已知规则不增加未知名计数");
}

#[test]
fn trusted_scriptlet_in_trusted_list_is_counted_unknown_not_panicking() {
    let inj = injector();
    assert_eq!(
        inj.add_rule(
            "example.com#%#//scriptlet('trusted-set-cookie', 'a', 'b')",
            true
        )
        .unwrap(),
        AddRuleOutcome::Primary
    );
    assert_eq!(inj.unknown_scriptlet_rule_count(), 1);
    assert_eq!(
        inj.unknown_scriptlet_names(),
        vec!["trusted-set-cookie".to_string()]
    );
    assert!(inj.asset_bytes("example.com", SCRIPTLETS_PATH).is_none());
}

#[test]
fn injection_report_lists_skipped_unknown_scriptlets() {
    let inj = injector();
    inj.add_rule("example.com##+js(set-constant, a, true)", true)
        .unwrap();
    inj.add_rule("example.com##+js(remove-node-text, click)", true)
        .unwrap();
    let mut res = html_res("<html><head></head><body>x</body></html>");
    let report = inj
        .inject_into_response("example.com", &mut res)
        .expect("注入不应失败");
    assert!(report.inserted);
    assert_eq!(report.scriptlets, 1);
    assert_eq!(
        report.skipped_scriptlets,
        vec!["remove-node-text".to_string()],
        "报告必须回填被安全跳过的 scriptlet 名"
    );
    let body = String::from_utf8(res.body).unwrap();
    assert!(body.contains("/scriptlets.js"), "body={body}");
}

#[test]
fn scriptlet_param_validation_never_panics() {
    assert!(generate_call_js(&[]).is_err(), "空参数表必须报错");
    assert!(
        generate_call_js(&["set-constant".to_string()]).is_err(),
        "set-constant 缺 value"
    );
    assert!(
        generate_call_js(&["set-constant".to_string(), "a".to_string()]).is_err(),
        "set-constant 缺 property 以外的第二个参数"
    );
    assert!(
        generate_call_js(&["abort-on-property-read".to_string()]).is_err(),
        "abort-on-property-read 缺 property"
    );
    assert!(
        generate_call_js(&["totally-unknown-scriptlet".to_string(), "x".to_string()]).is_err(),
        "未知名字只能返回 Err，不能 panic"
    );
    assert!(
        generate_call_js(&[
            "trusted-set-cookie".to_string(),
            "a".to_string(),
            "b".to_string()
        ])
        .is_err(),
        "本 crate 不内置 trusted 实现"
    );
}

#[test]
fn malformed_scriptlet_args_are_parse_errors_not_panics() {
    let inj = injector();
    // AdGuard canonical 语法要求每个参数都被引号包裹；这里第二个参数引号不闭合，
    // parse_scriptlet_rule 返回 Err，add_rule 向上返回 Err（不 panic）。
    assert!(inj
        .add_rule("example.com#%#//scriptlet('set-constant', 'a, true)", true)
        .is_err());
    // 报错规则不得污染后续正常规则。
    inj.add_rule("example.com##+js(set-constant, a, true)", true)
        .unwrap();
    assert!(inj.js_for("example.com").contains("Object.defineProperty"));
}

#[test]
fn scriptlet_rule_classification_matches_go_markers() {
    // 与 injector 的 `is_scriptlet_rule` 口径一致（`##+js(...)` / `#%#//scriptlet(...)`）。
    assert!(is_scriptlet_rule("example.com##+js(set-constant, a, true)"));
    assert!(is_scriptlet_rule(
        "example.com#%#//scriptlet('set-constant', 'a', 'true')"
    ));
    assert!(!is_scriptlet_rule("example.com##div:has-text(ad)"));
    // `parse_scriptlet_rule` 能把 uBO 与 AdGuard 两种写法解析成同一规范参数。
    let ubo = parse_scriptlet_rule("example.com##+js(set-constant, a, true)")
        .expect("是 scriptlet 规则")
        .expect("应解析成功");
    let canonical =
        parse_scriptlet_rule("example.com#%#//scriptlet('set-constant', 'a', 'true')")
            .expect("是 scriptlet 规则")
            .expect("应解析成功");
    assert_eq!(ubo.args, canonical.args);
    assert!(is_supported("set-constant"));
}
