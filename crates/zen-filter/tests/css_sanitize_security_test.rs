//! CSS 选择器清洗的安全测试（C-01：`<style>` 闭合绕过 → 脚本注入）。
//!
//! 这些选择器会被内联进页面里的 `<style>` 标签。HTML 解析器对结束标签很宽容：
//! `</style >`、`</style\n>`、`</style/>`、`</style\t>` 都能闭合标签，
//! 闭合后紧跟的内容会被当成 HTML 执行——所以「只判 `</style>` 精确串」等于留了个 XSS 口子。

use zen_filter::injector::sanitize_css_selector;

/// 所有能把 `<style>` 关掉的形态都必须被拒（大小写、空白、斜杠、转义都算）。
#[test]
fn rejects_every_style_closing_variant() {
    let dangerous = [
        "a</style>",
        "a</STYLE>b",
        "a</style >b",
        "a</style\t>b",
        "a</style\n>b",
        "a</style\r\n>b",
        "a</style/>b",
        "a</st\\79le>b",
        "a</styl\\65 >b",
        "div[data-x=\"</style ><script>alert(1)</script>\"]",
    ];
    for selector in dangerous {
        assert!(
            sanitize_css_selector(selector).is_err(),
            "必须拒绝可闭合 <style> 的选择器: {selector:?}"
        );
    }
}

/// 正常选择器不能被误杀（`>` 是 CSS 子代组合符，不是结束标签）。
#[test]
fn keeps_normal_selectors_working() {
    for selector in [
        "div.ad-slot",
        "#sidebar > .promo",
        "a[href^=\"https://ads.\"]",
        ".c1::before",
        "li:nth-child(2n+1)",
    ] {
        let cleaned = sanitize_css_selector(selector)
            .unwrap_or_else(|e| panic!("合法选择器被拒: {selector:?} -> {e}"));
        assert!(!cleaned.is_empty(), "清洗结果不应为空: {selector:?}");
    }
}
