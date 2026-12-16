//! `$popup` 语义 + `$redirect`/`$redirect-rule`/`$rewrite` 资源名映射的回归测试。
//!
//! 全部走公开门面（`NetworkRules::parse_rule` / `modify_req` / `inert_count` 与
//! `Rule::should_match_*`），与 zen-filter / zen-net 的真实调用路径一致。
//!
//! 需求来源：2026-12-11 block_diff D 类修复——`$popup` 不再按"惰性"处理，而是按 Go
//! 语义（`internal/networkrules/rule/rule.go:36-42/578-585`）"只匹配顶层文档导航"；
//! `~popup` 仍归惰性。此前把它整条标惰性，导致 `||google.com/favicon.ico$popup`、
//! `/gtm.js?$popup` 这类规则在 Go 拦、Rust 不拦。②真实列表里的
//! uBO/AdGuard 资源别名（`noopjs`、`abp-resource:blank-js` 等）必须映射到本地端点 URL，
//! 未知资源名仍要报错。

use zen_core::constants::LOCAL_ENDPOINT_HOST;
use zen_core::types::{ReqInfo, ResInfo};
use zen_rules::rule::Rule;
use zen_rules::NetworkRules;

/// 本地端点 URL（主机名用常量拼，不写字面量）。
fn local(path: &str) -> String {
    format!("http://{}/{}", LOCAL_ENDPOINT_HOST, path)
}

fn engine(lines: &[&str]) -> NetworkRules {
    let net = NetworkRules::new();
    for line in lines {
        net.parse_rule(line, Some("test"))
            .unwrap_or_else(|err| panic!("解析失败 {line:?}: {err}"));
    }
    net
}

fn redirect_target(rule: &str, url: &str) -> Option<String> {
    let net = engine(&[rule]);
    let mut req = ReqInfo::get(url);
    net.modify_req(&mut req).redirect_url
}

// ---------------------------------------------------------------------------
// 任务 1：`$popup` = 只匹配顶层文档导航；`~popup` = 惰性
// ---------------------------------------------------------------------------

#[test]
fn popup_rules_match_document_navigations_only() {
    // Go 语义（rule.go:578-585）：`$popup` 规则只在 `Sec-Fetch-Dest == "document"` 时参与
    // 匹配；与其互斥的内容类型（`$subdocument`/`$script`）因此永不命中请求。
    let doc_nav = |url: &str| {
        let mut req = ReqInfo::get(url);
        req.set_header("Sec-Fetch-Dest", "document");
        req.set_header("Sec-Fetch-User", "?1");
        req
    };
    // (规则, 文档导航是否命中, 子资源是否命中)
    // v3.3（条目 3）修正旧断言：**v3.2.3 里 `document/doc` 是纯 flag**（rule.go
    // 的 flag 分支先 `continue`，contenttype 列表故意不含 document），所以老版本
    // `$document` 规则确实会对子资源命中；上游 e9f2455 把 document 并入
    // `contenttype.ParseModifier`（contenttype.go:48-64），掩码变成只含 Document
    // ⇒ 子资源不再命中（hosts 行因此必须改 `$all`，见条目 1）。
    let cases: &[(&str, bool, bool)] = &[
        ("||example.com^$popup", true, false),
        ("||example.com^$document,popup", true, false),
        // 与 popup 门槛互斥的内容类型：请求侧永不命中。
        ("||example.com^$subdocument,popup", false, false),
        ("||example.com^$popup,script", false, false),
        // 无 Referer 时 $third-party 不成立。
        ("||example.com^$popup,third-party", false, false),
        ("||example.com^$~popup", false, false),
    ];
    for (text, expect_doc_match, expect_sub_match) in cases {
        let rule = Rule::parse(text, Some("test"))
            .unwrap_or_else(|err| panic!("$popup 规则必须解析成功: {text}: {err}"));
        assert_eq!(
            rule.should_match_req(&doc_nav("https://example.com/ad.js")),
            *expect_doc_match,
            "{text} 文档导航命中面"
        );
        // 纯 popup 规则不命中子资源（Go rule.go:582-585）。
        let mut sub = ReqInfo::get("https://example.com/ad.js");
        sub.set_header("Sec-Fetch-Dest", "script");
        assert_eq!(
            rule.should_match_req(&sub),
            *expect_sub_match,
            "{text} 子资源命中面"
        );
        // `~popup` 取反仍归惰性（永不命中）。
        if text.contains("~popup") {
            assert!(rule.is_inert(), "{text} 应保持惰性");
        } else {
            assert!(!rule.is_inert(), "{text} 不应再是惰性规则");
        }
    }

    // NetworkRules 层：文档导航上 popup 规则必须能拦截（旧实现恒不拦 = Go/Rust 差异源）。
    let net = engine(&["||example.com^$popup"]);
    let mut req = doc_nav("https://example.com/ad.js");
    assert!(
        net.modify_req(&mut req).should_block,
        "popup 规则必须拦文档导航"
    );
}

#[test]
fn popup_rule_with_script_condition_matches_response_side_only() {
    // 响应侧 Go 没有 popup 门槛（rule.go:662-663 → ModifiersMatchResT 只判 ctTypes）：
    // `$script,popup` 的 Content-Type 条件在脚本响应对得上 ⇒ 命中；请求侧因
    // Dest 必须是 document 而与 `$script` 互斥 ⇒ 永不命中。
    let rule = Rule::parse("||example.com^$script,popup", None).expect("解析成功");
    let req = ReqInfo::get("https://example.com/ad.js");
    assert!(!rule.should_match_req(&req), "请求侧永不命中");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "application/javascript");
    assert!(rule.should_match_res(&res), "响应侧按 Content-Type 命中（Go 同）");
    let net = NetworkRules::new();
    net.parse_rule("||example.com^$script,popup", None)
        .expect("解析成功");
    let applied = net
        .modify_res(&req, &mut res)
        .expect("modify_res 不应报错");
    assert!(applied.is_empty(), "纯拦截规则没有响应动作，applied 必须为空");
}

#[test]
fn popup_rules_are_not_inert() {
    let net = NetworkRules::new();
    net.parse_rule("||a.test^$popup", None).expect("解析成功");
    net.parse_rule("||b.test^$popup,third-party", None)
        .expect("解析成功");
    net.parse_rule("@@||c.test^$popup", None).expect("解析成功");
    net.parse_rule("||d.test^$script", None).expect("解析成功");
    // `$badfilter` 是装载期指令，不是可匹配规则，不计入惰性数。
    net.parse_rule("||e.test^$popup,badfilter", None)
        .expect("解析成功");

    assert_eq!(
        net.inert_count(),
        0,
        "$popup 不再是惰性规则（Go rule.go:241-243/578-585）"
    );
    assert_eq!(net.rule_count(), 4, "badfilter 指令不建树");
}

#[test]
fn popup_exception_cancels_only_popup_rules() {
    // Go exceptionrule.go:239-243：`@@...$popup` 只取消 popup 规则，不解除普通拦截。
    let net = engine(&["||example.com^", "@@||example.com^$popup"]);
    let mut req = ReqInfo::get("https://example.com/ad.js");
    assert!(
        net.modify_req(&mut req).should_block,
        "非 popup 主规则不得被 $popup 例外解除"
    );
    assert_eq!(net.inert_count(), 0);

    // 主规则也是 popup 时，文档导航上被同一例外取消。
    let net = engine(&["||example.com^$popup", "@@||example.com^$popup"]);
    let mut req = ReqInfo::get("https://example.com/ad.js");
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-User", "?1");
    assert!(
        !net.modify_req(&mut req).should_block,
        "popup 例外必须取消 popup 规则"
    );
}

#[test]
fn popup_with_value_is_rejected() {
    let net = NetworkRules::new();
    let err = net
        .parse_rule("||example.com^$popup=1", None)
        .expect_err("popup 是 flag 型修饰符，带值必须报错");
    assert!(
        err.to_string().contains("popup"),
        "错误应指向 popup: {err}"
    );
}

// ---------------------------------------------------------------------------
// 任务 2：`$redirect` / `$redirect-rule` / `$rewrite` 资源名映射
// ---------------------------------------------------------------------------

#[test]
fn redirect_resource_aliases_map_to_local_endpoint() {
    let cases: &[(&str, &str)] = &[
        // JS
        ("noopjs", "noop.js"),
        ("noop.js", "noop.js"),
        ("blank-js", "noop.js"),
        ("abp-resource:blank-js", "noop.js"),
        ("empty.js", "noop.js"),
        // 文本
        ("noop.txt", "noop.txt"),
        ("nooptext", "noop.txt"),
        ("blank-text", "noop.txt"),
        ("abp-resource:blank-text", "noop.txt"),
        // JSON
        ("noopjson", "noop.json"),
        ("noop.json", "noop.json"),
        ("blank-json", "noop.json"),
        ("abp-resource:blank-json", "noop.json"),
        // CSS
        ("noopcss", "noop.css"),
        ("noop.css", "noop.css"),
        ("blank-css", "noop.css"),
        ("abp-resource:blank-css", "noop.css"),
        // HTML
        ("noopframe", "noop.html"),
        ("noop.html", "noop.html"),
        ("noophtml", "noop.html"),
        ("blank-html", "noop.html"),
        ("abp-resource:blank-html", "noop.html"),
        // GIF
        ("1x1.gif", "1x1.gif"),
        ("1x1-transparent-gif", "1x1.gif"),
        ("abp-resource:1x1-transparent-gif", "1x1.gif"),
        ("empty.gif", "1x1.gif"),
        // MP4
        ("noop-1s.mp4", "noop.mp4"),
        ("noop.mp4", "noop.mp4"),
        ("noopmp4-1s", "noop.mp4"),
        ("abp-resource:blank-mp4", "noop.mp4"),
    ];

    for (alias, path) in cases {
        let rule = format!("||example.com^$redirect={alias}");
        let net = engine(&[&rule]);
        let mut req = ReqInfo::get("https://example.com/ad.js");
        let result = net.modify_req(&mut req);
        assert!(!result.should_block, "{alias} 不应走 should_block 分支");
        assert_eq!(
            result.redirect_url.as_deref(),
            Some(local(path).as_str()),
            "$redirect={alias} 应映射到 {}",
            local(path)
        );
        assert_eq!(result.applied.len(), 1, "{alias} 应计入 applied");
    }
}

#[test]
fn redirect_resource_target_is_visible_through_rule_contract() {
    let rule = Rule::parse("||example.com^$redirect=noop.js", None).expect("解析成功");
    assert_eq!(rule.redirect_target(), Some(local("noop.js").as_str()));
    let redirect = rule
        .actions()
        .iter()
        .find_map(|action| action.redirect())
        .expect("应有 redirect 动作");
    assert_eq!(redirect.name(), "redirect");
    assert_eq!(redirect.kind(), zen_rules::modifier::redirect::RedirectKind::Redirect);
}

#[test]
fn redirect_resource_aliases_are_case_insensitive_and_trimmed() {
    let cases: &[(&str, &str)] = &[
        ("NOOPJS", "noop.js"),
        (" Noop.JS ", "noop.js"),
        ("Abp-Resource:Blank-Json", "noop.json"),
        ("1X1-TRANSPARENT-GIF", "1x1.gif"),
    ];
    for (alias, path) in cases {
        let rule = format!("||example.com^$redirect={alias}");
        assert_eq!(
            redirect_target(&rule, "https://example.com/ad.js").as_deref(),
            Some(local(path).as_str()),
            "$redirect={alias}"
        );
    }
}

#[test]
fn rewrite_abp_resource_maps_like_redirect() {
    let cases: &[(&str, &str)] = &[
        ("abp-resource:blank-js", "noop.js"),
        ("abp-resource:blank-text", "noop.txt"),
        ("abp-resource:1x1-transparent-gif", "1x1.gif"),
        ("ABP-RESOURCE:Blank-Mp4", "noop.mp4"),
    ];
    for (value, path) in cases {
        let rule = format!("||example.com^$rewrite={value}");
        assert_eq!(
            redirect_target(&rule, "https://example.com/ad.js").as_deref(),
            Some(local(path).as_str()),
            "$rewrite={value}"
        );
    }

    let rule = Rule::parse("||example.com^$rewrite=abp-resource:blank-js", None).expect("解析成功");
    let redirect = rule
        .actions()
        .iter()
        .find_map(|action| action.redirect())
        .expect("应有 redirect 动作");
    assert_eq!(redirect.name(), "rewrite");
}

#[test]
fn rewrite_with_non_abp_resource_value_is_rejected() {
    for value in [
        "blank",
        "noopjs",
        "https://cdn.example.com/empty.js",
        "abp-resource:nonsense",
        "abp-resource:",
    ] {
        let rule = format!("||example.com^$rewrite={value}");
        let net = NetworkRules::new();
        let err = net
            .parse_rule(&rule, None)
            .expect_err("$rewrite 的非 abp-resource 值必须报错");
        let text = err.to_string().to_lowercase();
        assert!(
            text.contains("rewrite") || text.contains("redirect"),
            "$rewrite={value} 的错误应可定位: {err}"
        );
    }
}

#[test]
fn redirect_rule_maps_like_redirect() {
    assert_eq!(
        redirect_target("||example.com^$redirect-rule=noopjs", "https://example.com/ad.js")
            .as_deref(),
        Some(local("noop.js").as_str())
    );
    assert_eq!(
        redirect_target("||example.com^$redirect-rule=about:blank", "https://example.com/ad.js")
            .as_deref(),
        Some("about:blank")
    );

    let rule = Rule::parse("||example.com^$redirect-rule=noopjs", None).expect("解析成功");
    let redirect = rule
        .actions()
        .iter()
        .find_map(|action| action.redirect())
        .expect("应有 redirect 动作");
    assert_eq!(redirect.name(), "redirect-rule");

    // 未知资源名：`$redirect-rule` 只负责替换、替换不了就该放行 ⇒ 归惰性（永不命中）。
    // 依据: 2026-12-09 实测 AdGuard 语料里大量 `redirect=<未打包资源>`；整条丢弃会让
    // `$redirect` 的拦截语义一起丢失（uBO：替换失败仍然拦截）。见 docs/BUGS.md BUG-18。
    let net = NetworkRules::new();
    net.parse_rule("||example.com^$redirect-rule=nonsense", None)
        .expect("$redirect-rule 的未知资源名不得再报错（退化为惰性）");
    assert_eq!(net.inert_count(), 1, "$redirect-rule 未知资源名应计入 inert");
}

#[test]
fn redirect_rule_and_redirect_with_same_target_do_not_cancel() {
    // 取消判定要求"同类修饰符"：`@@...$redirect=noopjs` 不应取消 `$redirect-rule=noopjs`。
    let net = engine(&[
        "||example.com^$redirect-rule=noopjs",
        "@@||example.com^$redirect=noopjs",
    ]);
    let mut req = ReqInfo::get("https://example.com/ad.js");
    let result = net.modify_req(&mut req);
    assert_eq!(
        result.redirect_url.as_deref(),
        Some(local("noop.js").as_str())
    );
}

/// 未知资源名：**不许**回退成 blank 重定向，但也不许把整条规则丢掉。
///
/// 2026-12-09 改判（原断言是"必须报错"）：真实语料 AdGuard Base filter 里
/// `redirect=<本实现未打包的资源>`（如 `googlesyndication-adsbygoogle`）有 2000+ 条，
/// 报错＝整条规则失效＝这些广告请求完全不被拦截；uBO 的语义是"替换失败仍拦截"。
/// 现在的行为：`$redirect` → 解析成功、无 redirect 动作、请求仍被拦截（见下方断言）。
/// 依据: docs/BUGS.md BUG-18。
#[test]
fn unknown_redirect_resource_keeps_rule_but_adds_no_redirect_action() {
    for value in [
        "noop.jss",
        "noop-js",
        "empty.javascript",
        "abp-resource:",
        "noop",
    ] {
        let rule_text = format!("||example.com^$redirect={value}");
        let rule = Rule::parse(&rule_text, None)
            .unwrap_or_else(|e| panic!("{rule_text} 不得报错（未知资源退化为纯拦截）: {e:?}"));
        assert!(
            rule.actions().iter().all(|a| a.redirect().is_none()),
            "$redirect={value} 未命中资源表时不得回退成 blank 重定向"
        );

        let net = NetworkRules::new();
        net.parse_rule(&rule_text, None).expect("装载成功");
        let mut req = ReqInfo::get("https://example.com/ad.js");
        assert!(
            net.modify_req(&mut req).should_block,
            "$redirect={value} 资源缺失时该请求仍必须被拦截"
        );
    }
}

#[test]
fn existing_redirect_forms_still_work_after_resource_table() {
    // blank / about:blank（既有行为保留）。
    for value in ["blank", "about:blank"] {
        let rule = format!("||example.com^$redirect={value}");
        assert_eq!(
            redirect_target(&rule, "https://example.com/ad.js").as_deref(),
            Some("about:blank"),
            "$redirect={value}"
        );
    }
    // 绝对 URL（既有行为保留）。
    assert_eq!(
        redirect_target(
            "||example.com^$redirect=https://cdn.example.com/empty.js",
            "https://example.com/ad.js"
        )
        .as_deref(),
        Some("https://cdn.example.com/empty.js")
    );
    // 正则替换（既有行为保留）。
    assert_eq!(
        redirect_target(
            r"||example.com^$redirect=/ads\.js/clean.js/",
            "https://example.com/ads.js"
        )
        .as_deref(),
        Some("https://example.com/clean.js")
    );
    // 裸 `$redirect`（无值）：真实语料出现过（用作"取消重定向"的例外），
    // 按惰性处理——解析成功但永不命中，语义等价于 Go 的整条丢弃。
    // 见 `docs/BUGS.md` BUG-15。
    let rules = NetworkRules::new();
    assert!(rules.parse_rule("||example.com^$redirect", None).is_ok());
    assert_eq!(rules.inert_count(), 1);
}
