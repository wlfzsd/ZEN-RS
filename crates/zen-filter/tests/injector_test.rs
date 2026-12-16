//! 元素隐藏/scriptlet 注入测试：规则切分、选择器清洗、CSS/JS 生成、HTML 注入点。

use zen_core::exemption::Exemption;
use zen_core::types::ResInfo;
use zen_filter::{AddRuleOutcome, CosmeticInjector};

fn injector() -> CosmeticInjector {
    CosmeticInjector::new()
}

fn html_res(body: &str) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    res.body = body.as_bytes().to_vec();
    res
}

/// 抹掉随机 nonce 值（长度固定，只比较结构）。
fn strip_nonce(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find("nonce=\"") {
        let (head, tail) = rest.split_at(start + 7);
        out.push_str(head);
        match tail.find('"') {
            Some(end) => {
                out.push_str("NONCE");
                rest = &tail[end..];
            }
            None => {
                rest = tail;
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

/// 零豁免必须与"没有豁免语义"逐字节一致：资产、报告、响应体三者都不能有差异。
///
/// 这是"零豁免时不得新增任何输出"的硬约束的可执行版本（`@@...$elemhide` 之外
/// 的绝大多数页面走的都是这条路径）。
#[test]
fn zero_exemption_is_byte_identical_to_plain_injection() {
    let inj = injector();
    inj.add_rule("example.com##.ad", true).unwrap();
    inj.add_rule("example.com##+js(set-constant, a, false)", true)
        .unwrap();

    let plain_assets = inj.assets_for("example.com");
    let zero_assets = inj.assets_for_with_exemption("example.com", Exemption::NONE);
    assert_eq!(plain_assets.css, zero_assets.css);
    assert_eq!(plain_assets.js, zero_assets.js);
    assert_eq!(plain_assets.css_selectors, zero_assets.css_selectors);
    assert_eq!(plain_assets.scriptlets, zero_assets.scriptlets);

    let original = "<html><head><title>t</title></head><body>x</body></html>";
    let mut plain_res = html_res(original);
    let plain_report = inj
        .inject_into_response("example.com", &mut plain_res)
        .unwrap();
    let mut zero_res = html_res(original);
    let zero_report = inj
        .inject_into_response_with_exemption("example.com", &mut zero_res, Exemption::NONE)
        .unwrap();
    assert_eq!(
        strip_nonce(&String::from_utf8_lossy(&plain_res.body)),
        strip_nonce(&String::from_utf8_lossy(&zero_res.body)),
        "零豁免的响应体必须逐字节一致（nonce 随机值除外）"
    );
    assert_eq!(
        plain_res.header("Content-Length"),
        zero_res.header("Content-Length")
    );
    assert_eq!(plain_report, zero_report, "零豁免的注入报告必须一致");
}
#[test]
fn primary_rule_generates_display_none_css() {
    let inj = injector();
    assert_eq!(
        inj.add_rule("example.com##.ad", true).unwrap(),
        AddRuleOutcome::Primary
    );
    assert_eq!(
        inj.css_for("example.com"),
        ".ad{display:none!important;}"
    );
    // 子域命中（hostmatch 自动补 `*.example.com`）。
    assert_eq!(
        inj.css_for("www.example.com"),
        ".ad{display:none!important;}"
    );
    // 其它站点不受影响。
    assert!(inj.css_for("other.com").is_empty());
}

#[test]
fn generic_rule_applies_everywhere() {
    let inj = injector();
    inj.add_rule("##.sponsor", true).unwrap();
    for host in ["example.com", "a.b.c.org", "localhost"] {
        assert_eq!(inj.css_for(host), ".sponsor{display:none!important;}", "{host}");
    }
}

#[test]
fn exception_rule_cancels_primary() {
    let inj = injector();
    inj.add_rule("example.com##.ad", true).unwrap();
    assert_eq!(
        inj.add_rule("example.com#@#.ad", true).unwrap(),
        AddRuleOutcome::Exception
    );
    assert!(inj.css_for("example.com").is_empty());
    assert!(inj.css_for("www.example.com").is_empty());
}

#[test]
fn tilde_domain_excludes_only_that_domain() {
    let inj = injector();
    inj.add_rule("~example.com##.ad", true).unwrap();
    assert!(inj.css_for("example.com").is_empty());
    assert_eq!(
        inj.css_for("other.com"),
        ".ad{display:none!important;}"
    );
}

#[test]
fn multiple_domains_in_one_rule() {
    let inj = injector();
    inj.add_rule("a.com,b.org##.ad", true).unwrap();
    assert_eq!(inj.css_for("a.com"), ".ad{display:none!important;}");
    assert_eq!(inj.css_for("b.org"), ".ad{display:none!important;}");
    assert!(inj.css_for("c.net").is_empty());
}

/// 回归 Go 缺陷：选择器以 `#` 开头的 `#@#` 例外规则被主规则正则误切
/// （`zen-desktop/internal/asset/cosmetic/injector.go:36-52`）。
#[test]
fn go_bug_exception_rule_with_id_selector() {
    let inj = injector();
    // 主规则 `host###ad`（`##` 标记 + `#ad` 选择器）。
    assert_eq!(
        inj.add_rule("so-net.ne.jp###ad-p3", true).unwrap(),
        AddRuleOutcome::Primary
    );
    // 例外规则必须被识别成 Exception，而不是被切成域名 `so-net.ne.jp#@` 的主规则。
    assert_eq!(
        inj.add_rule("so-net.ne.jp#@##ad-p3", true).unwrap(),
        AddRuleOutcome::Exception
    );
    assert!(
        inj.css_for("so-net.ne.jp").is_empty(),
        "exception must cancel the id-selector primary rule"
    );
}

#[test]
fn selector_batching_merges_every_100_selectors() {
    let inj = injector();
    for i in 0..150 {
        inj.add_rule(&format!("example.com##.ad-{i}"), true)
            .unwrap();
    }
    let css = inj.css_for("example.com");
    assert_eq!(css.matches("{display:none!important;}").count(), 2);
    assert!(css.contains(".ad-0,"));
    assert!(css.contains(".ad-149"));
}

#[test]
fn scriptlet_rule_generates_inline_js() {
    let inj = injector();
    assert_eq!(
        inj.add_rule("example.com##+js(set-constant, first, false)", true)
            .unwrap(),
        AddRuleOutcome::Primary
    );
    let js = inj.js_for("example.com");
    assert!(js.contains("Object.defineProperty"), "js={js}");
    assert!(js.contains("\"first\""), "js={js}");
    assert!(js.contains("false"), "js={js}");
    assert!(js.starts_with("(function()"), "js must be wrapped: {js}");
    assert!(inj.js_for("other.com").is_empty());
}

#[test]
fn scriptlet_exception_cancels_by_canonical_args() {
    let inj = injector();
    inj.add_rule("example.com##+js(remove-class, .ad, ad)", true)
        .unwrap();
    assert!(!inj.js_for("example.com").is_empty());

    // 同一参数表换引号写法（AdGuard canonical）也必须抵消。
    inj.add_rule(
        "example.com#@%#//scriptlet('remove-class', '.ad', 'ad')",
        true,
    )
    .unwrap();
    assert!(
        inj.js_for("example.com").is_empty(),
        "exception with canonical syntax must cancel uBO-style rule"
    );
}

#[test]
fn unknown_scriptlet_is_skipped_not_injected() {
    let inj = injector();
    inj.add_rule("example.com##+js(json-prune, foo)", true).unwrap();
    assert_eq!(
        inj.add_rule("example.com##+js(set-constant, a, true)", true)
            .unwrap(),
        AddRuleOutcome::Primary
    );

    let assets = inj.assets_for("example.com");
    assert!(assets.js.contains("Object.defineProperty"));
    assert_eq!(assets.skipped_scriptlets, vec!["json-prune".to_string()]);
    assert_eq!(assets.css_selectors, 0);
}

#[test]
fn trusted_scriptlet_rejected_in_untrusted_list() {
    let inj = injector();
    let err = inj
        .add_rule("example.com##+js(trusted-set-cookie, a, b)", false)
        .unwrap_err();
    assert!(err.message.contains("trusted"), "err={err}");
    // 受信列表可以存（但本 crate 不内置 trusted 实现，注入时跳过）。
    inj.add_rule("example.com##+js(trusted-set-cookie, a, b)", true)
        .unwrap();
    assert!(inj.js_for("example.com").is_empty());
}

#[test]
fn dangerous_selectors_are_rejected() {
    let inj = injector();
    for (rule, needle) in [
        // C-01 修复后判的是前缀 `</style`（HTML 允许 `</style >` 等变体），
        // 因此期望的错误文案也按前缀匹配。
        ("example.com##</style>", "</style"),
        ("example.com##</STYLE>", "</style"),
        ("example.com##</style >", "</style"),
        // `{...}` 尾巴会被归一成 `:style(...)` 声明块（合法）；真正危险的是
        // 花括号不构成"整条尾巴"、或声明块里还含着注入片段。
        ("example.com##.ad{color:red} > div", "dangerous character"),
        ("example.com##.ad;display:block", "dangerous character"),
        ("example.com##div[", "unbalanced"),
        ("example.com##div:not(.a", "unbalanced"),
        ("example.com##.a/*b*/", "/*"),
    ] {
        let err = inj.add_rule(rule, true).unwrap_err();
        assert!(
            err.message.contains(needle),
            "rule={rule:?} err={err} (want {needle:?})"
        );
    }
    // 合法选择器（引号内的 `;` 不算危险字符）。
    inj.add_rule(r##"example.com##a[href="#top"]"##, true)
        .unwrap();
    // AdGuard 风格声明块：整条尾巴是 `{decls}` → 归一成 `:style(decls)`，应被接受。
    inj.add_rule("example.com##.ad{color:red}", true).unwrap();
}

#[test]
fn unicode_escapes_are_decoded() {
    let inj = injector();
    // `\41` = 'A'（后随非十六进制字符时转义结束）；清洗器要把它解码成普通字符再校验。
    inj.add_rule(r"example.com##div.\41", true).unwrap();
    assert_eq!(
        inj.css_for("example.com"),
        "div.A{display:none!important;}"
    );
}

#[test]
fn extended_css_rule_is_served_as_asset() {
    let inj = injector();
    assert_eq!(
        inj.add_rule("example.com#?#div:has-text(Sponsored)", true)
            .unwrap(),
        AddRuleOutcome::ExtendedCss
    );
    assert_eq!(inj.extended_rule_count(), 1);
    assert!(inj.css_for("example.com").is_empty());
    assert!(inj.js_for("example.com").is_empty());
    let asset = inj
        .asset_bytes("example.com", "/extendedcss.js")
        .expect("扩展选择器必须产出 /extendedcss.js");
    let text = String::from_utf8(asset).unwrap();
    assert!(
        text.starts_with("(()=>{var extendedCSS=function()"),
        "bundle 必须在官方外层 IIFE 内（不暴露全局 var extendedCSS）"
    );
    assert!(
        text.contains("\nextendedCSS("),
        "资产必须在同一 IIFE 内直接调用 extendedCSS（官方 extendedcss/injector.go:88-95）"
    );
    assert!(!text.contains("window.extendedCSS("), "不得调用旧版 window.extendedCSS 全局");
    assert!(text.contains("div:has-text(Sponsored)"), "规则必须被转义进调用参数");
}

/// AdGuard 的 `#$?#`（扩展 CSS 注入）与 `#@$?#`（其例外）必须被认成元素隐藏家族，
/// 不能被当成网络规则去解析（否则报 `unknown modifier "?#style[...]"` 整条丢弃）。
///
/// 依据: 2026-12-09 实测 AdGuard Base filter 2048 条、Spyware filter 69 条失败都是这一类，
/// 样本 `codec.kyiv.ua#$?#style[id="mdpDeblocker-css"] { remove: true; }`、
/// `biteki.com#$?#.slick-slide > div[id] + script:upward(1) { remove: true; }`。
#[test]
fn adguard_extended_css_injection_markers_are_recognized() {
    let inj = injector();
    for rule in [
        r#"codec.kyiv.ua#$?#style[id="mdpDeblocker-css"] { remove: true; }"#,
        "biteki.com#$?#.slick-slide > div[id] + script:upward(1) { remove: true; }",
    ] {
        assert_eq!(
            inj.add_rule(rule, true).unwrap_or_else(|e| panic!("{rule} 必须解析成功: {e:?}")),
            AddRuleOutcome::ExtendedCss,
            "{rule} 应归入扩展选择器（已解析、未注入）"
        );
    }
    assert_eq!(
        inj.add_rule(r#"example.org#@$?#style[id="x"] { remove: true; }"#, true)
            .unwrap(),
        AddRuleOutcome::ExtendedCss,
        "`#@$?#` 例外同样归扩展选择器家族"
    );
    // `extended_rule_count()` 只数主规则：`#@$?#` 例外进例外桶（不进主计数），
    // 所以这里期望 2 而不是 3。
    assert_eq!(inj.extended_rule_count(), 2);
}

#[test]
fn css_and_js_injection_rules_need_trusted_list() {
    let inj = injector();
    // 未受信列表：与 Go `asset/engine.go:92-100` 一样不接管，交给网络规则解析器。
    assert_eq!(
        inj.add_rule("example.com#$#div { color: red; }", false)
            .unwrap(),
        AddRuleOutcome::Unsupported
    );
    assert_eq!(
        inj.add_rule("example.com#%#window.foo = 1;", false)
            .unwrap(),
        AddRuleOutcome::Unsupported
    );

    // 受信列表：存储并生成对应资产。
    assert_eq!(
        inj.add_rule("example.com#$#div { color: red; }", true)
            .unwrap(),
        AddRuleOutcome::ExtendedCss
    );
    assert_eq!(
        inj.add_rule("example.com#%#window.foo = 1;", true)
            .unwrap(),
        AddRuleOutcome::ExtendedCss
    );
    assert_eq!(inj.css_rule_count(), 1);
    assert_eq!(inj.js_rule_count(), 1);
    assert_eq!(
        String::from_utf8(inj.asset_bytes("example.com", "/cssrule.css").unwrap()).unwrap(),
        "div { color: red; }"
    );
    assert_eq!(
        String::from_utf8(inj.asset_bytes("example.com", "/jsrule.js").unwrap()).unwrap(),
        "(function(){window.foo = 1;})();"
    );
}

#[test]
fn network_rules_are_not_claimed_by_injector() {
    let inj = injector();
    assert_eq!(
        inj.add_rule("||ads.example.com^", true).unwrap(),
        AddRuleOutcome::Unsupported
    );
    assert_eq!(
        inj.add_rule("@@||good.example.com^", true).unwrap(),
        AddRuleOutcome::Unsupported
    );
}

#[test]
fn inject_into_head_before_close_tag() {
    let inj = injector();
    inj.add_rule("example.com##.ad", true).unwrap();
    inj.add_rule("example.com##+js(set-constant, first, false)", true)
        .unwrap();

    let original = "<html><head><title>t</title></head><body>x</body></html>";
    let mut res = html_res(original);
    let report = inj.inject_into_response("example.com", &mut res).unwrap();

    assert!(report.inserted);
    assert_eq!(report.anchor, Some("head"));
    assert_eq!(report.css_selectors, 1);
    assert_eq!(report.scriptlets, 1);

    let body = String::from_utf8(res.body.clone()).unwrap();
    let style = body.find("<link").unwrap();
    let head_close = body.find("</head>").unwrap();
    assert!(style < head_close, "link must be inserted before </head>");
    assert!(
        body.contains("/cosmetic.css"),
        "样式必须走外部资产: {body}"
    );
    assert!(body.contains("/scriptlets.js"), "scriptlet 走外部资产: {body}");
    assert!(
        body.contains("cosmetic.css?h=example.com&v="),
        "样式资产必须带内容指纹（可长期缓存）: {body}"
    );
    assert!(
        !body.contains("scriptlets.js?h=example.com&v="),
        "脚本资产不参与版本缓存: {body}"
    );
    assert!(
        body.contains("scriptlets.js?h=example.com"),
        "scriptlet 资产 URL 也必须自带站点身份: {body}"
    );
    assert!(body.contains("nonce=\""), "资源标签必须带 CSP nonce: {body}");
    let len = res.body.len().to_string();
    assert_eq!(res.header("Content-Length"), Some(len.as_str()));
}

#[test]
fn inject_falls_back_to_html_then_body_then_prepend() {
    let inj = injector();
    inj.add_rule("example.com##.ad", true).unwrap();

    // 没有 </head>：插到 <html> 之后。
    let mut res = html_res("<html><body>x</body></html>");
    let report = inj.inject_into_response("example.com", &mut res).unwrap();
    assert_eq!(report.anchor, Some("html"));
    let body = String::from_utf8(res.body).unwrap();
    assert!(body.starts_with("<html><link"), "body={body}");

    // 既没有 </head> 也没有 <html>：插到 <body> 之后。
    let mut res = html_res("<body><p>x</p></body>");
    let report = inj.inject_into_response("example.com", &mut res).unwrap();
    assert_eq!(report.anchor, Some("body"));
    let body = String::from_utf8(res.body).unwrap();
    assert!(body.starts_with("<body><link"), "body={body}");

    // 片段：插到最前面。
    let mut res = html_res("<p>x</p>");
    let report = inj.inject_into_response("example.com", &mut res).unwrap();
    assert_eq!(report.anchor, Some("prepend"));
    let body = String::from_utf8(res.body).unwrap();
    assert!(body.starts_with("<link"), "body={body}");
}

#[test]
fn injection_skipped_for_compressed_body_and_transcodes_non_utf8_charsets() {
    let inj = injector();
    inj.add_rule("example.com##.ad", true).unwrap();

    // 坏压缩体：解不开就放弃注入、原样透传（不碰 body/头）。
    let mut res = html_res("<html><head></head></html>");
    res.set_header("Content-Encoding", "gzip");
    let report = inj.inject_into_response("example.com", &mut res).unwrap();
    assert!(!report.inserted);
    assert!(report
        .skipped_reason
        .as_deref()
        .unwrap()
        .contains("content-encoding"));

    // 2026-12-16 Go zen-plus 对齐（873a144 `internal/httprewrite/rawbody.go:285-314`
    // `bodyCharsetCodec`）：GBK 页面不再跳过注入——按 GBK 解码 → 注入 → 重编码回 GBK，
    // 原 `Content-Type: ...; charset=gbk` 原样保留（旧实现会跳过或强标 utf-8 导致乱码）。
    let original =
        "<html><head><title>中文标题</title></head><body><p>广告内容</p></body></html>";
    let gbk_plan = zen_filter::charset::resolve_plan(Some("text/html; charset=gbk"), b"");
    let gbk_bytes = zen_filter::charset::encode_from_utf8(gbk_plan, original).expect("GBK 编码");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=gbk");
    res.body = gbk_bytes.clone();
    let report = inj.inject_into_response("example.com", &mut res).unwrap();
    assert!(report.inserted, "GBK 页面应可注入: {report:?}");
    assert_eq!(
        res.header("Content-Type"),
        Some("text/html; charset=gbk"),
        "旧式编码必须保留原 Content-Type（不得改标 utf-8）"
    );
    let decoded = zen_filter::charset::decode_to_utf8(gbk_plan, res.body.clone())
        .expect("注入后应仍是合法 GBK");
    assert!(decoded.contains("<link"), "应插入样式资产标签: {decoded}");
    assert!(
        decoded.contains("中文标题") && decoded.contains("广告内容"),
        "原中文内容不得损坏: {decoded}"
    );
    assert_ne!(res.body, gbk_bytes, "正文应有实际注入改动");

    // UTF-16 声明：解码注入后写 UTF-8 并把 charset 改标成 utf-8
    // （Go `bodyCharsetCodec` 的 `rewriteCharset="utf-8"` 分支）。
    let original = "<html><head><title>中文</title></head><body>内容</body></html>";
    let mut utf16 = vec![0xFFu8, 0xFE];
    for unit in original.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-16le");
    res.body = utf16;
    let report = inj.inject_into_response("example.com", &mut res).unwrap();
    assert!(report.inserted, "UTF-16 页面应可注入: {report:?}");
    assert_eq!(
        res.header("Content-Type"),
        Some("text/html; charset=utf-8"),
        "UTF-16 转 UTF-8 后必须改标 charset=utf-8"
    );
    let body = String::from_utf8(res.body.clone()).expect("注入后应为 UTF-8");
    assert!(
        body.contains("<link") && body.contains("中文") && body.contains("内容"),
        "body={body}"
    );
}

#[test]
fn injection_skipped_when_no_rules_for_host() {
    let inj = injector();
    inj.add_rule("example.com##.ad", true).unwrap();
    let mut res = html_res("<html><head></head></html>");
    let report = inj.inject_into_response("other.com", &mut res).unwrap();
    assert!(!report.inserted);
    assert!(report.skipped_reason.is_some());
    assert!(String::from_utf8(res.body)
        .unwrap()
        .contains("<html><head></head></html>"));
}

#[test]
fn sanitize_css_selector_accepts_common_forms() {
    use zen_filter::injector::sanitize_css_selector;
    for selector in [
        ".ad",
        "#ad",
        "div.ad > a[href^=\"https\"]",
        "div:not(.x)",
        "a[title='a;b']",
        "div:nth-child(2n+1)",
    ] {
        assert_eq!(sanitize_css_selector(selector).unwrap(), selector);
    }
    assert!(sanitize_css_selector("</style>").is_err());
    assert!(sanitize_css_selector(".a{").is_err());
}

// ---- 五类外部资产（Go `internal/asset/*/injector.go` 的 GetAsset）----

#[test]
fn extended_css_asset_wraps_bundle_with_json_rules() {
    use zen_filter::injector::EXTENDED_CSS_PATH;
    let inj = injector();
    inj.add_rule("example.com#?#div:has-text(ad)", true).unwrap();
    let bytes = inj.asset_bytes("example.com", EXTENDED_CSS_PATH).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.len() > 200_000, "必须包含 Go 的 extendedcss bundle（master cda33d2，212,076 B）");
    assert!(
        text.starts_with("(()=>{var extendedCSS=function()"),
        "bundle 必须在官方外层 IIFE 内"
    );
    assert!(
        text.ends_with("\nextendedCSS(\"div:has-text(ad)\")})();"),
        "包络必须与官方 extendedcss/injector.go:88-95 一致（外层 IIFE + 直接调用 + JSON 转义规则）"
    );
    assert!(!text.contains("window.extendedCSS("), "不得调用旧版全局");
    assert!(inj
        .asset_bytes("other.com", EXTENDED_CSS_PATH)
        .is_none());
}

#[test]
fn css_rule_asset_concatenates_surviving_rules() {
    use zen_filter::injector::CSS_RULE_PATH;
    let inj = injector();
    inj.add_rule("example.com#$#body{background:#fff}", true)
        .unwrap();
    inj.add_rule("example.com#$#.ad{display:none}", true)
        .unwrap();
    inj.add_rule("example.com#@$#.ad{display:none}", true)
        .unwrap();
    let bytes = inj.asset_bytes("example.com", CSS_RULE_PATH).unwrap();
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        "body{background:#fff}",
        "例外规则必须移除对应 CSS，且剩余规则按注册顺序拼接"
    );
}

#[test]
fn js_rule_asset_wraps_scripts_and_appends_missing_semicolon() {
    use zen_filter::injector::JS_RULE_PATH;
    let inj = injector();
    inj.add_rule("example.com#%#var a=1", true).unwrap();
    inj.add_rule("example.com#%#var b=2;", true).unwrap();
    let bytes = inj.asset_bytes("example.com", JS_RULE_PATH).unwrap();
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        "(function(){var a=1;var b=2;})();"
    );
}

#[test]
fn scriptlet_asset_is_full_bundle_plus_call_table() {
    use zen_filter::injector::SCRIPTLETS_PATH;
    let inj = injector();
    inj.add_rule("example.com##+js(set-constant, foo, true)", true)
        .unwrap();
    let bytes = inj.asset_bytes("example.com", SCRIPTLETS_PATH).unwrap();
    assert!(bytes.len() > 60_000, "必须包含 Go 的 scriptlet bundle");
    let text = String::from_utf8(bytes).unwrap();
    assert!(
        text.contains(r#"try{scriptlet("set-constant","foo","true")}catch(ex){console.error(ex);}"#),
        "调用表格式必须与 Go argList.GenerateInjection 一致"
    );
    assert!(text.ends_with("})();"));
    assert!(inj.asset_bytes("other.com", SCRIPTLETS_PATH).is_none());
}

#[test]
fn double_pipe_cosmetic_rule_matches_apex_host() {
    // 诊断：三种写法在顶点域/子域上的命中情况。
    for rule in [
        "||example.test##.horizontal-block",
        "example.test##.horizontal-block",
        "www.example.test##.horizontal-block",
    ] {
        let inj = injector();
        inj.add_rule(rule, true).unwrap();
        println!(
            "RULE={rule} apex={} sub={}",
            inj.css_for("example.test").contains(".horizontal-block"),
            inj.css_for("www.example.test").contains(".horizontal-block")
        );
    }
    let inj = injector();
    inj.add_rule("||example.test##.horizontal-block", true).unwrap();
    assert!(
        inj.css_for("example.test").contains(".horizontal-block"),
        "顶点域必须命中"
    );
}
