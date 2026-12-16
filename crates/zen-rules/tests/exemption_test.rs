//! 元素隐藏例外（`$elemhide` / `$generichide` / `$specifichide` / `$jsinject`）语义测试。
//!
//! 对应 Go `internal/exemption/exemption.go`：`@@` 例外规则命中后把 `Exemption`
//! 交给注入器按类抑制。两条硬约束在这里固定下来：
//!
//! 1. 这些修饰符**只对文档请求**生效（`Sec-Fetch-Dest` ∈ document/iframe/frame）；
//! 2. 携带它们的例外规则**不得取消网络规则**（真实语料 `@@||jetzt.de^$generichide`
//!    若按普通例外处理，会把整站网络规则解禁，见 docs/BUGS.md BUG-14）。

use zen_core::exemption::Exemption;
use zen_core::types::{ReqInfo, ResInfo};
use zen_rules::NetworkRules;

/// 文档请求（`Sec-Fetch-Dest: document`）——只有它才有注入阶段。
fn doc_req(url: &str) -> ReqInfo {
    let mut req = ReqInfo::get(url);
    req.set_header("Sec-Fetch-Dest", "document");
    req
}

/// 建一个只装了给定规则的引擎（解析失败直接 panic，避免测试静默失去覆盖）。
fn rules(list: &[&str]) -> NetworkRules {
    let net = NetworkRules::new();
    for line in list {
        net.parse_rule(line, Some("test"))
            .unwrap_or_else(|e| panic!("{line} 必须解析成功: {e:?}"));
    }
    net
}

/// `@@` 例外规则带单个豁免修饰符时，只有对应标志为 true。
#[test]
fn each_exemption_flag_light_up_independently() {
    let cases = [
        (
            "@@||ad.example.com^$elemhide",
            Exemption {
                elemhide: true,
                ..Exemption::default()
            },
        ),
        (
            "@@||ad.example.com^$generichide",
            Exemption {
                generichide: true,
                ..Exemption::default()
            },
        ),
        (
            "@@||ad.example.com^$specifichide",
            Exemption {
                specifichide: true,
                ..Exemption::default()
            },
        ),
        (
            "@@||ad.example.com^$jsinject",
            Exemption {
                jsinject: true,
                ..Exemption::default()
            },
        ),
    ];
    for (rule, expected) in cases {
        let net = rules(&[rule]);
        let got = net.active_exemptions(&doc_req("https://ad.example.com/page"));
        assert_eq!(got, expected, "{rule} 的豁免位不对");
    }
}

/// 不带任何豁免修饰符的例外规则不产生豁免。
#[test]
fn plain_exception_has_no_exemption() {
    let net = rules(&["@@||ad.example.com^"]);
    let got = net.active_exemptions(&doc_req("https://ad.example.com/page"));
    assert_eq!(got, Exemption::NONE, "普通例外不得产生元素隐藏豁免");
}

/// 多个豁免标记合并成一位集合（`$elemhide,generichide`）。
#[test]
fn combined_flags_are_unioned() {
    let net = rules(&["@@||ad.example.com^$elemhide,generichide"]);
    let got = net.active_exemptions(&doc_req("https://ad.example.com/page"));
    assert!(got.elemhide && got.generichide);
    assert!(!got.specifichide && !got.jsinject);
}

/// `$document` 例外隐含 `elemhide + jsinject`（AdGuard KB 的别名语义）。
#[test]
fn document_exception_implies_elemhide_and_jsinject() {
    let net = rules(&["@@||example.com^$document"]);
    let got = net.active_exemptions(&doc_req("https://example.com/page"));
    assert_eq!(
        got,
        Exemption {
            elemhide: true,
            jsinject: true,
            ..Exemption::default()
        }
    );
}

/// 非文档请求不应用豁免（Go `IsDocumentDest` 只认 document/iframe/frame）。
#[test]
fn non_document_requests_ignore_exemption() {
    let net = rules(&["@@||ad.example.com^$elemhide,generichide,jsinject"]);

    for dest in ["script", "image", "empty", "style"] {
        let mut req = ReqInfo::get("https://ad.example.com/page");
        req.set_header("Sec-Fetch-Dest", dest);
        assert_eq!(
            net.active_exemptions(&req),
            Exemption::NONE,
            "Sec-Fetch-Dest={dest} 不是文档请求，必须无豁免"
        );
    }
    // 完全没有 `Sec-Fetch-Dest`（旧浏览器/明文 http）同样不应用豁免。
    let req = ReqInfo::get("http://ad.example.com/page");
    assert_eq!(net.active_exemptions(&req), Exemption::NONE);

    // iframe / frame 算文档请求（Go 的实现包含这两者）。
    for dest in ["iframe", "frame"] {
        let mut req = ReqInfo::get("https://ad.example.com/page");
        req.set_header("Sec-Fetch-Dest", dest);
        assert!(net.active_exemptions(&req).elemhide, "{dest} 应算文档请求");
    }
}

/// 携带豁免标记的例外规则**不得取消**网络规则（否则等于关掉该站拦截）。
#[test]
fn exemption_exception_never_cancels_network_rules() {
    // `$document` 拦截规则 + `$elemhide` 例外：文档请求仍必须被拦。
    let net = rules(&["||ad.example.com^$document", "@@||ad.example.com^$elemhide"]);
    let mut req = doc_req("https://ad.example.com/page");
    assert!(
        net.modify_req(&mut req).should_block,
        "$elemhide 例外只影响注入，不得解禁网络规则"
    );

    // 子资源规则同理：`$jsinject` 例外不得让脚本请求溜掉。
    let net = rules(&["||track.example.net^", "@@||track.example.net^$jsinject"]);
    let mut req = ReqInfo::get("https://track.example.net/t.js");
    req.set_header("Sec-Fetch-Dest", "script");
    assert!(
        net.modify_req(&mut req).should_block,
        "$jsinject 例外只影响注入，不得解禁网络规则"
    );
}

/// 主规则携带豁免修饰符时仍按"解析成功但永不命中"处理（不得变成整站拦截）。
#[test]
fn primary_rule_with_exemption_modifier_stays_inert() {
    let net = rules(&["||example.org^$jsinject"]);
    assert_eq!(net.inert_count(), 1, "主规则的豁免修饰符必须计入惰性计数");
    let mut req = ReqInfo::get("https://example.org/app.js");
    req.set_header("Sec-Fetch-Dest", "script");
    assert!(
        !net.modify_req(&mut req).should_block,
        "主规则上的 $jsinject 不是拦截语义"
    );
    assert_eq!(
        net.active_exemptions(&doc_req("https://example.org/page")),
        Exemption::NONE,
        "主规则不产生豁免（豁免只来自 @@ 例外）"
    );
}

/// `~elemhide` 这类取反写法不是合法语义：整条归惰性，绝不因此打开豁免。
#[test]
fn negated_exemption_modifier_falls_back_to_inert() {
    let net = rules(&["@@||ad.example.com^$~elemhide"]);
    assert_eq!(net.inert_count(), 1);
    assert_eq!(
        net.active_exemptions(&doc_req("https://ad.example.com/page")),
        Exemption::NONE
    );
}

/// 携带豁免标记的例外规则不参与覆盖去重（Go `covRecordException` 的同款护栏）。
///
/// 反例（护栏缺失时）：`@@||example.com^$generichide` 成为 example.com 的 owner，
/// pass 2 把 `@@||sub.example.com^` 判为"被祖先覆盖"删掉 —— 子域的真例外消失，
/// 子域的 `$document` 拦截规则反而生效（误拦）。这里同时断言去重数为 0 且子域
/// 例外仍然有效。
#[test]
fn exemption_exception_is_not_a_coverage_owner() {
    let net = rules(&[
        "||sub.example.com^$document",
        "@@||example.com^$generichide",
        "@@||sub.example.com^",
    ]);
    let removed = net.dedup();
    assert_eq!(removed, 0, "豁免例外不得成为覆盖 owner 删除子域例外");
    let mut req = doc_req("https://sub.example.com/page");
    assert!(
        !net.modify_req(&mut req).should_block,
        "子域例外必须仍然生效"
    );
}

/// `$badfilter` 能禁用携带豁免标记的例外规则（按原文匹配，含修饰符）。
#[test]
fn badfilter_can_disable_exemption_exception() {
    let net = rules(&[
        "@@||ad.example.com^$elemhide",
        "@@||ad.example.com^$elemhide,badfilter",
    ]);
    net.apply_badfilters();
    assert_eq!(
        net.active_exemptions(&doc_req("https://ad.example.com/page")),
        Exemption::NONE,
        "被 $badfilter 禁用的例外不得继续产生豁免"
    );
}

/// 真实缓存语料里的复合形态也必须工作（样本取自本机 Zen 缓存列表，2026-12-09 实测）：
/// `@@$generichide,domain=…` 与 `@@||ad.12306.cn^$elemhide,subdocument,domain=…`。
#[test]
fn real_corpus_exemption_shapes_are_recognized() {
    // 裸模式 + 域名条件（语料里 28 条带 domain 的豁免例外都是这种形态）。
    let net = rules(&["@@$generichide,domain=news.example.com"]);
    let mut req = doc_req("https://news.example.com/article");
    req.set_header("Referer", "https://news.example.com/list");
    assert!(net.active_exemptions(&req).generichide);

    // 内容类型 + 域名组合：子帧文档请求命中豁免，但**不得**取消网络规则。
    let net = rules(&[
        "||ad.12306.cn^",
        "@@||ad.12306.cn^$elemhide,subdocument,domain=95306.cn",
    ]);
    let mut sub = ReqInfo::get("https://ad.12306.cn/x");
    sub.set_header("Sec-Fetch-Dest", "iframe");
    sub.set_header("Referer", "https://95306.cn/page");
    assert!(net.active_exemptions(&sub).elemhide, "子帧文档请求应命中该例外");
    assert!(
        net.modify_req(&mut sub).should_block,
        "带 $elemhide 的例外不得解禁网络规则"
    );
}

/// 豁免例外在**响应侧**同样不取消网络规则（`modify_res` 复用 `cancels`，护栏必须同效）。
#[test]
fn exemption_exception_never_cancels_response_side_rules() {
    let net = rules(&[
        "||example.org^$cookie=tracker",
        "@@||example.org^$elemhide",
    ]);
    let req = doc_req("https://example.org/page");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html");
    res.set_header("Set-Cookie", "tracker=1; Path=/; Max-Age=3600");
    let applied = net.modify_res(&req, &mut res).expect("modify_res 不应报错");
    assert_eq!(
        applied.len(),
        1,
        "$elemhide 例外只压注入，响应侧 $cookie 改写必须继续生效"
    );
    assert_eq!(
        res.header("Set-Cookie"),
        Some("tracker=1; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
    );
}

/// F1 回归（docs/EXEMPT_BUG.md）：`@@$doc,removeparam=…` 这类"空 pattern + `$document`
/// + 查询修饰符"的例外**不得**给任意文档请求授予 `eh.ji`。
///
/// 真实语料里这 2 条（`@@$doc,removeparam=/^.*_dest_url=.*$/`）的意思是"保留 `_dest_url`
/// 参数"，不是"全站关掉元素隐藏"；旧实现让**所有**顶层导航都拿到 `eh.ji`，把整站
/// cosmetic/scriptlet 注入压掉（sa-dh-guard 观测：exempt_urls=51482、exempt_hosts=2964）。
#[test]
fn document_exception_with_query_modifiers_grants_no_exemption() {
    let net = rules(&[
        "@@$doc,removeparam=/^.*_dest_url=.*$/",
        "||ads.example.com^",
    ]);
    for url in [
        "https://example.org/",
        "https://example.net/page",
        "https://www.youtube.com/",
    ] {
        assert_eq!(
            net.active_exemptions(&doc_req(url)),
            Exemption::NONE,
            "{url} 不得因为 removeparam 例外被授予整页豁免"
        );
    }

    // 纯 `$document` 白名单仍是整页豁免（对照：同一 pattern，只多/少一个动作修饰符）。
    let pure = rules(&["@@||example.org^$document"]);
    let got = pure.active_exemptions(&doc_req("https://example.org/page"));
    assert!(got.elemhide && got.jsinject, "纯 $document 例外必须仍是 eh.ji");
}

/// 域限定版（真实语料 `@@$removeparam,doc,domain=archive.today|…`）只作用于其域，
/// 且同样不受 `$document` 隐含位影响：只有 archive 站命中，且命中结果不得凭空打开 eh/ji。
#[test]
fn domain_scoped_document_exception_only_matches_its_domains() {
    let net = rules(&[
        "@@$removeparam,doc,domain=archive.today|archive.is",
        "||archive.today^",
    ]);
    assert_eq!(
        net.active_exemptions(&doc_req("https://example.org/")),
        Exemption::NONE,
        "域外站点不得命中"
    );
    assert_eq!(
        net.active_exemptions(&doc_req("https://archive.today/abc")),
        Exemption::NONE,
        "域内命中也不得因 $document + removeparam 打开 eh/ji"
    );
}
