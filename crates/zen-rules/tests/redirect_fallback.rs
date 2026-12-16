//! `$redirect` 资源名"扩展名兜底"的回归测试。
//!
//! 需求来源：任务书 2026-12-09（真实语料 7 列表 23.7 MB）——uBO 资源库里的具体
//! 资源名（`chartbeat.js` 等）无法内置整库；别名表不命中时按扩展名降级到同类空
//! 资源，并由 `Redirect::is_fallback_resource` / `NetworkRules::fallback_redirect_count`
//! 披露降级条数；未知扩展名仍必须报错（不静默回退）。

use zen_core::constants::LOCAL_ENDPOINT_HOST;
use zen_core::types::ReqInfo;
use zen_rules::modifier::redirect::Redirect;
use zen_rules::rule::Rule;
use zen_rules::NetworkRules;

fn local(path: &str) -> String {
    format!("http://{}/{}", LOCAL_ENDPOINT_HOST, path)
}

fn redirect_of(rule_text: &str) -> Redirect {
    let rule = Rule::parse(rule_text, None)
        .unwrap_or_else(|err| panic!("解析失败 {rule_text:?}: {err}"));
    rule.actions()
        .iter()
        .find_map(|action| action.redirect())
        .cloned()
        .expect("应有 redirect 动作")
}

#[test]
fn real_list_chartbeat_js_falls_back_to_noop_js() {
    let net = NetworkRules::new();
    net.parse_rule(
        "||static.chartbeat.com/js/chartbeat.js$redirect=chartbeat.js,script",
        Some("easylist"),
    )
    .expect("chartbeat.js 应能被扩展名兜底解析");
    net.parse_rule(
        "||static.chartbeat.com/js/chartbeat_mab.js$redirect=chartbeat.js,script",
        Some("easylist"),
    )
    .expect("chartbeat.js 应能被扩展名兜底解析");

    for url in [
        "https://static.chartbeat.com/js/chartbeat.js",
        "https://static.chartbeat.com/js/chartbeat_mab.js",
    ] {
        let mut req = ReqInfo::get(url);
        // 规则带 `,script` 条件：补 fetch 元数据让 content-type 条件成立。
        req.set_header("Sec-Fetch-Dest", "script");
        assert_eq!(
            net.modify_req(&mut req).redirect_url,
            Some(local("noop.js")),
            "{url} 应被兜底重定向到 noop.js"
        );
    }
    assert_eq!(net.fallback_redirect_count(), 2);
}

#[test]
fn extension_table_maps_data_media_and_text() {
    let cases: &[(&str, &str)] = &[
        ("ad.xml", "noop.json"),
        ("ad.vast", "noop.json"),
        ("ad.vmap", "noop.json"),
        ("ad.json", "noop.json"),
        ("tracker.mjs", "noop.js"),
        ("page.htm", "noop.html"),
        ("note.text", "noop.txt"),
        ("pixel.png", "1x1.gif"),
        ("pixel.webp", "1x1.gif"),
        ("pixel.jpeg", "1x1.gif"),
        ("clip.webm", "noop.mp4"),
        ("audio.mp3", "noop.mp4"),
        ("seg.m4s", "noop.mp4"),
    ];
    for (value, path) in cases {
        let redirect = redirect_of(&format!("||example.com^$redirect={value}"));
        assert!(redirect.is_fallback_resource(), "{value} 应标记为扩展名兜底");
        assert_eq!(
            redirect.target(None).as_deref(),
            Some(local(path).as_str()),
            "$redirect={value}"
        );
    }
}

#[test]
fn query_string_and_case_are_tolerated() {
    let cases: &[(&str, &str)] = &[
        ("CHARTBEAT.JS", "noop.js"),
        ("x.js?v=1", "noop.js"),
        ("style.Css?ver=2", "noop.css"),
        ("feed.xml?fmt=rss#frag", "noop.json"),
    ];
    for (value, path) in cases {
        let redirect = redirect_of(&format!("||example.com^$redirect={value}"));
        assert!(redirect.is_fallback_resource(), "{value} 应标记为扩展名兜底");
        assert_eq!(
            redirect.target(None).as_deref(),
            Some(local(path).as_str()),
            "$redirect={value}"
        );
    }
}

#[test]
fn alias_and_static_forms_are_not_marked_as_fallback() {
    let cases = [
        "||example.com^$redirect=noopjs",
        "||example.com^$redirect=blank-js",
        "||example.com^$redirect=blank",
        "||example.com^$redirect=about:blank",
        "||example.com^$redirect=https://cdn.example.com/empty.js",
        r"||example.com^$redirect=/ads\.js/clean.js/",
    ];
    for text in cases {
        let redirect = redirect_of(text);
        assert!(
            !redirect.is_fallback_resource(),
            "{text} 不应被标为扩展名兜底"
        );
    }
    // URL 即使带已知扩展名也必须原样保留（扩展名兜底不得抢在 URL 判定之前）。
    assert_eq!(
        redirect_of("||example.com^$redirect=https://cdn.example.com/a.js").target(None),
        Some("https://cdn.example.com/a.js".to_string())
    );
}

/// 未知扩展名 / 无扩展名的值：解析成功但**不产生 redirect 动作**（绝不静默回退成 blank），
/// 规则退化为"纯拦截"。
///
/// 2026-12-09 改判（原断言＝必须报错）：真实语料 AdGuard Base filter 里有 2000+ 条
/// `redirect=<本实现未打包的资源>`，报错会把整条规则丢掉，请求**完全不拦截**；
/// uBO 的语义是"替换失败仍拦截"。依据见 docs/BUGS.md BUG-18。
#[test]
fn unknown_or_extensionless_resource_degrades_to_block_only() {
    for value in [
        "nonsense",
        "noop",
        "abp-resource:nonsense",
        "empty.javascript",
        "x.tar.gz",
    ] {
        let text = format!("||example.com^$redirect={value}");
        let rule = Rule::parse(&text, None)
            .unwrap_or_else(|e| panic!("$redirect={value} 不得再报错（应退化为纯拦截）: {e:?}"));
        assert!(
            rule.actions().iter().all(|action| action.redirect().is_none()),
            "$redirect={value} 未命中资源表时不得回退成 blank 重定向"
        );
    }
}

#[test]
fn fallback_count_covers_rewrite_and_exception_rules() {
    let net = NetworkRules::new();
    net.parse_rule("||a.test^$redirect-rule=chartbeat.js", None)
        .expect("redirect-rule 兜底应解析成功");
    net.parse_rule("||b.test^$rewrite=abp-resource:tracker.js", None)
        .expect("rewrite 兜底应解析成功");
    net.parse_rule("||c.test^$redirect=noopjs", None)
        .expect("别名不应计入兜底");
    net.parse_rule("||d.test^$script", None)
        .expect("无重定向动作不应计入兜底");
    net.parse_rule("@@||e.test^$redirect=chartbeat.js", None)
        .expect("例外规则兜底应解析成功");

    assert_eq!(net.fallback_redirect_count(), 3);
    assert_eq!(net.rule_count(), 5);

    // 例外规则上的兜底目标同样生效（`$redirect-rule`/`$rewrite` 与 `$redirect` 同目标语义）。
    let rewrite = redirect_of("||example.com^$rewrite=abp-resource:tracker.js");
    assert!(rewrite.is_fallback_resource());
    assert_eq!(rewrite.target(None), Some(local("noop.js")));
}
