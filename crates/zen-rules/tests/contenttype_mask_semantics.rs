//! v3.3 条目 3（contenttype 位掩码 + 响应侧条件修饰符）语义回归。
//!
//! 上游锚点：`internal/networkrules/contenttype/contenttype.go:10-46`（Type/Mask/Matches）、
//! `rule/rule.go:116-145/189-203`（掩码合成、`$all` 保持零掩码）、
//! `networkrules_test.go:702-738`（`$document` 不拦子资源、hosts 条目拦 script/无 Fetch
//! Metadata、document 例外不取消 hosts 条目对 script 的拦截）、
//! `rulemodifiers/{method,thirdparty,domain}.go`（响应侧条件委托请求侧）。
//!
//! 旧断言为何失效：v3.3 之前内容类型是 `Condition::ContentType` 的 OR 列表，`$document`
//! 只是导航门标志、不带类型限制，于是 `||x^$document` 会顺带命中 XHR/图片（碰巧行为，
//! 上游一直是"只拦文档"）；改成位掩码后类型收窄成为真实语义。

use zen_core::types::{ReqInfo, ResInfo};
use zen_rules::modifier::contenttype;
use zen_rules::{NetworkRules, Rule};

fn engine(lines: &[&str]) -> NetworkRules {
    let net = NetworkRules::new();
    for line in lines {
        net.parse_rule(line, Some("test"))
            .unwrap_or_else(|err| panic!("解析失败 {line:?}: {err}"));
    }
    net
}

/// 构造请求并跑请求侧判定（`should_block`）。
fn blocked(net: &NetworkRules, url: &str, headers: &[(&str, &str)]) -> bool {
    let mut req = ReqInfo::get(url);
    for (name, value) in headers {
        req.set_header(name, value);
    }
    net.modify_req(&mut req).should_block
}

fn nav_headers() -> [(&'static str, &'static str); 2] {
    [("Sec-Fetch-User", "?1"), ("Sec-Fetch-Dest", "document")]
}

#[test]
fn document_rule_only_blocks_document_type() {
    // 上游 networkrules_test.go:702-738 "document rule does not block image"。
    let net = engine(&["||example.com^$document"]);
    assert!(
        blocked(&net, "https://example.com/page", &nav_headers()),
        "文档导航应命中 $document"
    );
    // 旧 port：`$document` 无类型位 ⇒ 这两条会被拦；上游一直是只拦文档。
    assert!(
        !blocked(&net, "https://example.com/pic.png", &[("Sec-Fetch-Dest", "image")]),
        "$document 不拦图片（上游类型收窄）"
    );
    assert!(
        !blocked(&net, "https://example.com/api", &[("Sec-Fetch-Dest", "empty")]),
        "$document 不拦 XHR（旧 port 的宽语义已移除）"
    );
}

#[test]
fn typed_rules_only_match_their_type() {
    let net = engine(&["||example.com^$script"]);
    assert!(blocked(&net, "https://example.com/app.js", &[("Sec-Fetch-Dest", "script")]));
    assert!(!blocked(&net, "https://example.com/pic.png", &[("Sec-Fetch-Dest", "image")]));
    assert!(!blocked(&net, "https://example.com/api", &[("Sec-Fetch-Dest", "empty")]));

    let net = engine(&["||example.com^$image"]);
    assert!(blocked(&net, "https://example.com/pic.png", &[("Sec-Fetch-Dest", "image")]));
    assert!(!blocked(&net, "https://example.com/app.js", &[("Sec-Fetch-Dest", "script")]));
}

#[test]
fn negated_content_type_covers_every_other_type() {
    // 上游 rule.go:190-195：只有取反类型时补全集再相减（"a rule with only negated
    // types applies to every other type"）。
    let net = engine(&["||example.com^$~script"]);
    assert!(!blocked(&net, "https://example.com/app.js", &[("Sec-Fetch-Dest", "script")]));
    assert!(blocked(&net, "https://example.com/pic.png", &[("Sec-Fetch-Dest", "image")]));
    assert!(blocked(&net, "https://example.com/page", &[("Sec-Fetch-Dest", "document")]));

    let rule = Rule::parse("||example.com^$~script", None).expect("解析成功");
    assert_eq!(rule.content_types(), contenttype::ALL & !contenttype::SCRIPT);
}

#[test]
fn all_rule_matches_unknown_traffic() {
    // 上游 rule.go:139-145：`$all` 保持零掩码，因为 "Unknown has no bit and hosts
    // entries and $all rules must keep blocking native apps"。
    let net = engine(&["||example.com^$all"]);
    assert!(
        blocked(&net, "https://example.com/native", &[]),
        "无 Fetch Metadata ⇒ Unknown，$all（零掩码）必须命中"
    );
    assert!(blocked(&net, "https://example.com/pic.png", &[("Sec-Fetch-Dest", "image")]));
    let rule = Rule::parse("||example.com^$all", None).expect("解析成功");
    assert_eq!(rule.content_types(), 0, "$all 的掩码保持 0");
}

#[test]
fn hosts_entries_block_unknown_traffic() {
    // 条目 1 的交叉：hosts 行展开成 `$all` 后，既拦子资源也拦无 Fetch Metadata 流量。
    let net = engine(&["0.0.0.0 ads.example.com"]);
    assert!(blocked(&net, "https://ads.example.com/x", &[]));
    assert!(blocked(&net, "https://ads.example.com/x", &[("Sec-Fetch-Dest", "image")]));
}

#[test]
fn negated_types_excluding_everything_are_rejected() {
    // 上游 rule.go:196-199：零掩码会变成"匹配一切"，所以全排除必须报错丢弃整条规则。
    let err = Rule::parse("||example.com^$script,~script", None).unwrap_err();
    assert!(
        err.to_string()
            .contains("negated content types exclude every included type"),
        "错误文案应与上游一致：{err}"
    );
    let all_negated = "||example.com^$~document,~subdocument,~script,~stylesheet,~image,\
                       ~font,~media,~object,~xmlhttprequest,~websocket,~ping,~other";
    assert!(
        Rule::parse(all_negated, None).is_err(),
        "全类型取反也必须拒绝"
    );
}

#[test]
fn document_exception_does_not_cancel_hosts_entry_on_script() {
    // 上游 networkrules_test.go:702-738 "document exception does not cancel hosts
    // entry on script"：例外自身类型不匹配该请求 ⇒ 不参与取消。
    let net = engine(&["0.0.0.0 example.com", "@@||example.com^$document"]);
    assert!(
        blocked(&net, "https://example.com/app.js", &[("Sec-Fetch-Dest", "script")]),
        "document 例外不得取消 hosts 条目对 script 的拦截"
    );
    assert!(
        !blocked(&net, "https://example.com/", &nav_headers()),
        "导航文档上例外应放行"
    );
}

#[test]
fn response_side_content_type_uses_mime_when_request_has_no_type() {
    // 上游 contenttype.go:125-144：请求给不出类型 ⇒ 看响应 MIME；未识别 ⇒ Other。
    let rule = Rule::parse("||example.com^$script", None).expect("解析成功");
    let req = ReqInfo::get("https://example.com/app.js");
    let mut js = ResInfo::new(200);
    js.set_header("Content-Type", "application/javascript; charset=utf-8");
    assert!(
        rule.should_match_res_with_req(Some(&req), &js),
        "无 Fetch Metadata 时按响应 MIME 命中 $script"
    );
    let mut html = ResInfo::new(200);
    html.set_header("Content-Type", "text/html");
    assert!(
        !rule.should_match_res_with_req(Some(&req), &html),
        "text/html 不是 script 类型"
    );
}

#[test]
fn response_side_method_and_third_party_conditions_delegate_to_request() {
    // 上游 method.go:59-67 / thirdparty.go:37-45：响应侧条件复用请求侧逻辑，
    // 响应无关联请求时 false。
    let res = ResInfo::new(200);

    let method_rule = Rule::parse("||example.com^$method=post", None).expect("解析成功");
    let mut post = ReqInfo::get("https://example.com/api");
    post.method = "POST".parse().expect("合法方法名");
    assert!(method_rule.should_match_res_with_req(Some(&post), &res));
    let get = ReqInfo::get("https://example.com/api");
    assert!(
        !method_rule.should_match_res_with_req(Some(&get), &res),
        "GET 请求不命中 $method=post"
    );
    assert!(
        !method_rule.should_match_res(&res),
        "响应没有关联请求时条件无法判定 ⇒ false（上游 res.Request == nil 分支）"
    );

    let third_party_rule = Rule::parse("||example.com^$third-party", None).expect("解析成功");
    let mut cross = ReqInfo::get("https://example.com/api");
    cross.set_header("Sec-Fetch-Site", "cross-site");
    assert!(third_party_rule.should_match_res_with_req(Some(&cross), &res));
    let mut same = ReqInfo::get("https://example.com/api");
    same.set_header("Sec-Fetch-Site", "same-origin");
    assert!(!third_party_rule.should_match_res_with_req(Some(&same), &res));
}

#[test]
fn negated_all_is_rejected() {
    // 2026-12-16 Go zen-plus 对齐（873a144 `internal/networkrules/rule/rule.go:312-315`）：
    // Go 只接受正向 `$all`，`$~all` 报错并整条丢弃。旧实现 `cut_modifier_name` 剥掉 `~`
    // 后照样命中 `all`，`||example.com^$~all` 被当成 `$all` 误拦一切（含无 Fetch Metadata 流量）。
    assert!(
        Rule::parse("||example.com^$~all", None).is_err(),
        "$~all 必须解析失败（Go rule.go:312-315）"
    );

    let net = NetworkRules::new();
    assert!(
        net.parse_rule("||example.com^$~all", Some("test")).is_err(),
        "装载期也必须拒绝 $~all（整条丢弃）"
    );
    assert!(
        !blocked(&net, "https://example.com/native", &[]),
        "$~all 不得被当成 $all 拦截无 Fetch Metadata 流量"
    );
    assert!(
        !blocked(&net, "https://example.com/page", &nav_headers()),
        "$~all 不得拦截导航"
    );

    // 防误伤：正向 `$all` 仍保持「拦一切」。
    let net = engine(&["||example.com^$all"]);
    assert!(blocked(&net, "https://example.com/native", &[]));
    assert!(blocked(&net, "https://example.com/page", &nav_headers()));
}
