//! 2026-12-16 `$cookie` 精确名反查索引回归测试（分支 `opt/cookie-index`）。
//!
//! 覆盖：
//! - 请求侧：`$cookie=<exact>` 仅当 `Cookie` 头出现同名时命中（`;` 分段、无 `=` 整段、名字
//!   trim、值内 `=`、多行 `Cookie`、非 UTF-8 行跳过），与 `Cookie::modify_req` 同口径；
//! - 响应侧：`$cookie=<exact>` 按全部 `Set-Cookie` 行名字命中（多行、无 `=` 行失配）；
//! - generic/regexp `$cookie`、`$cookie` 与查询修饰符或其它动作混用的规则仍走扫描面恒评；
//! - `@@$cookie=...` 例外、`$badfilter`、负向 `$domain`（进名字索引）与 B05 linked 正向
//!   `$domain`（any 桶）语义不变。
//!
//! 索引只是候选超集，命中仍由完整 prefilter/finish 复核；`ZEN_COOKIE_INDEX=0/1` 的 33k/5k
//! 对拍与性能数据见 `final/engine_opt/cookie/`。

use http::{HeaderValue, Method};
use zen_core::types::{ReqInfo, ResInfo};
use zen_rules::NetworkRules;

fn req_with_cookie_lines(url: &str, lines: &[&str]) -> ReqInfo {
    let mut r = ReqInfo::new(Method::GET, url);
    for line in lines {
        r.headers
            .append("Cookie", HeaderValue::from_str(line).unwrap());
    }
    r
}

fn req_with_cookie(url: &str, cookie: &str) -> ReqInfo {
    req_with_cookie_lines(url, &[cookie])
}

fn cookie_lines(req: &ReqInfo) -> Vec<String> {
    req.headers
        .get_all("Cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

fn res_with_set_cookies(lines: &[&str]) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    for line in lines {
        res.headers
            .append("Set-Cookie", HeaderValue::from_str(line).unwrap());
    }
    res
}

fn set_cookie_lines(res: &ResInfo) -> Vec<String> {
    res.headers
        .get_all("Set-Cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

fn net_with(rules: &[&str]) -> NetworkRules {
    let net = NetworkRules::new();
    for rule in rules {
        net.parse_rule(rule, Some("test")).expect("parse rule");
    }
    net.compact();
    net
}

// ---------------------------------------------------------------------------
// 请求侧
// ---------------------------------------------------------------------------

#[test]
fn request_exact_cookie_hit_and_miss() {
    let net = net_with(&["$cookie=tracker", "$cookie=__obref"]);

    // 命中：Cookie 头有 tracker → 候选经名字索引进入，规则生效。
    let mut r = req_with_cookie("https://site.example/a", "tracker=1; keep=2");
    let out = net.modify_req(&mut r);
    assert_eq!(out.applied.len(), 1, "tracker 命中 exact $cookie");
    assert_eq!(cookie_lines(&r), vec!["keep=2"]);

    // 未命中：Cookie 头只有无关名字 → 索引不取该规则，Cookie 原样。
    let mut r = req_with_cookie("https://site.example/a", "keep=2; other=3");
    let out = net.modify_req(&mut r);
    assert_eq!(out.applied.len(), 0);
    assert_eq!(cookie_lines(&r), vec!["keep=2; other=3"]);

    // 无 Cookie 头 → 不命中。
    let mut r = ReqInfo::new(Method::GET, "https://site.example/a");
    assert_eq!(net.modify_req(&mut r).applied.len(), 0);

    // 两条规则同时命中：tracker 删掉后剩 __obref，再删 __obref → 整头移除。
    let mut r = req_with_cookie("https://site.example/a", "__obref=1; tracker=2");
    let out = net.modify_req(&mut r);
    assert_eq!(out.applied.len(), 2);
    assert!(
        r.headers.get("Cookie").is_none(),
        "两条都删后应移除 Cookie 头"
    );
}

#[test]
fn request_exact_cookie_name_parsing_matches_modify_req() {
    let net = net_with(&["$cookie=tracker"]);

    // 名字 trim、值含 `=`、无 `=` 整段：均按 modify_req 口径命中。
    let mut r = req_with_cookie("https://site.example/a", " tracker = 1 ; keep=2");
    assert_eq!(net.modify_req(&mut r).applied.len(), 1);
    assert_eq!(cookie_lines(&r), vec!["keep=2"]);

    let mut r = req_with_cookie("https://site.example/a", "tracker");
    assert_eq!(net.modify_req(&mut r).applied.len(), 1);
    assert!(
        r.headers.get("Cookie").is_none(),
        "无 `=` 整段名字 tracker 应被删"
    );

    let mut r = req_with_cookie("https://site.example/a", "a=b=c; tracker=x=y");
    let out = net.modify_req(&mut r);
    assert_eq!(out.applied.len(), 1);
    assert_eq!(cookie_lines(&r), vec!["a=b=c"]);

    // 空名 / 畸形不误命中。
    let mut r = req_with_cookie("https://site.example/a", "=novalue; keep=1");
    assert_eq!(net.modify_req(&mut r).applied.len(), 0);
    assert_eq!(cookie_lines(&r), vec!["=novalue; keep=1"]);

    // 多行 Cookie：两行都收集，只删匹配行。
    let mut r = req_with_cookie_lines("https://site.example/a", &["tracker=1", "keep=2"]);
    let out = net.modify_req(&mut r);
    assert_eq!(out.applied.len(), 1);
    assert_eq!(cookie_lines(&r), vec!["keep=2"]);
}

#[test]
fn request_exact_cookie_skips_non_utf8_line_like_modify_req() {
    let net = net_with(&["$cookie=tracker"]);
    let mut r = ReqInfo::new(Method::GET, "https://site.example/a");
    r.headers.append(
        "Cookie",
        HeaderValue::from_bytes(b"tracker=1; bad=\xff").unwrap(),
    );
    let before = r.headers.get("Cookie").unwrap().as_bytes().to_vec();
    // 该行 to_str 失败：modify_req 跳过它，索引 helper 同样跳过 → 不命中、原样保留。
    assert_eq!(net.modify_req(&mut r).applied.len(), 0);
    assert_eq!(r.headers.get("Cookie").unwrap().as_bytes(), before.as_slice());
}

// ---------------------------------------------------------------------------
// 响应侧
// ---------------------------------------------------------------------------

#[test]
fn response_exact_cookie_hit_and_miss() {
    let net = net_with(&["$cookie=tracker"]);
    let r = ReqInfo::new(Method::GET, "https://site.example/a");

    // 命中：Set-Cookie 出现 tracker → 改写该行（Max-Age=0 + 过期 Expires），其余行原样。
    let mut res = res_with_set_cookies(&["tracker=1; Path=/; HttpOnly", "other=2; Path=/"]);
    let applied = net.modify_res(&r, &mut res).expect("modify_res");
    assert_eq!(applied.len(), 1);
    let lines = set_cookie_lines(&res);
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0],
        "tracker=1; Path=/; HttpOnly; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        "改写形态应与 Cookie::modify_res 一致"
    );
    assert_eq!(lines[1], "other=2; Path=/");

    // 未命中：名字不在 Set-Cookie → 不改写。
    let mut res = res_with_set_cookies(&["other=2; Path=/", "noeq"]);
    let before = set_cookie_lines(&res);
    let applied = net.modify_res(&r, &mut res).expect("modify_res");
    assert_eq!(applied.len(), 0);
    assert_eq!(set_cookie_lines(&res), before);
}

#[test]
fn response_exact_cookie_multi_line_and_attr_parsing() {
    let net = net_with(&["$cookie=tracker", "$cookie=__obref"]);
    let r = ReqInfo::new(Method::GET, "https://site.example/a");
    let mut res = res_with_set_cookies(&[
        "tracker=1; Path=/",
        "noeq",
        "  __obref = x ; Secure",
        "keep=2",
    ]);
    let applied = net.modify_res(&r, &mut res).expect("modify_res");
    assert_eq!(applied.len(), 2, "两行分别命中 tracker/__obref");
    let lines = set_cookie_lines(&res);
    assert_eq!(lines.len(), 4);
    assert_eq!(
        lines[0],
        "tracker=1; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
    );
    assert_eq!(lines[1], "noeq");
    assert_eq!(
        lines[2],
        "__obref = x; Secure; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        "trim 后名字应命中"
    );
    assert_eq!(lines[3], "keep=2");
}

#[test]
fn generic_and_regexp_cookie_rules_remain_evaluated() {
    let r = ReqInfo::new(Method::GET, "https://site.example/a");
    let net = net_with(&["$cookie=/^tr/", "$cookie"]);
    let mut res = res_with_set_cookies(&["tracker=1; Path=/", "other=2"]);
    let applied = net.modify_res(&r, &mut res).expect("modify_res");
    assert_eq!(applied.len(), 2, "regexp 与 generic 规则都应按扫描面求值");
    assert!(set_cookie_lines(&res).iter().all(|l| l.contains("Max-Age=0")));

    let net2 = net_with(&["$cookie=/^tr/"]);
    let mut q = req_with_cookie("https://site.example/a", "other=1");
    assert_eq!(net2.modify_req(&mut q).applied.len(), 0);
    let mut q = req_with_cookie("https://site.example/a", "tracker=1; other=2");
    assert_eq!(net2.modify_req(&mut q).applied.len(), 1);
    assert_eq!(cookie_lines(&q), vec!["other=2"]);
}

// ---------------------------------------------------------------------------
// 保守面：混用修饰符 / badfilter / 例外 / 条件
// ---------------------------------------------------------------------------

#[test]
fn cookie_mixed_with_query_modifier_is_not_indexed_but_still_applies() {
    // `$cookie=tracker,removeparam=utm_source`：queries 非空 → 不建名字索引（保守），
    // 留在 always_rest 恒评；请求有 cookie 时两步都生效。
    let net = net_with(&["$cookie=tracker,removeparam=utm_source"]);
    let mut r = req_with_cookie(
        "https://site.example/a?utm_source=x&keep=1",
        "tracker=1; keep=2",
    );
    let out = net.modify_req(&mut r);
    assert_eq!(out.applied.len(), 1);
    assert_eq!(r.full_url(), "https://site.example/a?keep=1");
    assert_eq!(cookie_lines(&r), vec!["keep=2"]);

    // 无 Cookie 头：仍应删 query（证明该规则没被索引漏掉）。
    let mut r = ReqInfo::new(Method::GET, "https://site.example/a?utm_source=x&keep=1");
    let out = net.modify_req(&mut r);
    assert_eq!(out.applied.len(), 1);
    assert_eq!(r.full_url(), "https://site.example/a?keep=1");
}

#[test]
fn cookie_mixed_with_other_action_is_not_indexed_but_still_applies() {
    let net = net_with(&["$cookie=tracker,removeheader=request:X-Test"]);

    // 无 tracker、只有 X-Test：动作仍应生效（规则在 rest 扫描面，不依赖名字索引）。
    let mut r = ReqInfo::new(Method::GET, "https://site.example/a");
    r.set_header("X-Test", "1");
    let out = net.modify_req(&mut r);
    assert_eq!(out.applied.len(), 1);
    assert!(r.headers.get("X-Test").is_none());

    // 有 tracker + X-Test：两者都生效。
    let mut r = req_with_cookie("https://site.example/a", "tracker=1; keep=2");
    r.set_header("X-Test", "1");
    let out = net.modify_req(&mut r);
    assert_eq!(out.applied.len(), 1);
    assert!(r.headers.get("X-Test").is_none());
    assert_eq!(cookie_lines(&r), vec!["keep=2"]);
}

#[test]
fn badfilter_and_exception_keep_semantics() {
    let net = NetworkRules::new();
    net.parse_rule("$cookie=tracker", Some("a")).unwrap();
    net.parse_rule("$cookie=tracker,badfilter", Some("b")).unwrap();
    net.apply_badfilters();
    net.compact();
    let mut r = req_with_cookie("https://site.example/a", "tracker=1; keep=2");
    assert_eq!(
        net.modify_req(&mut r).applied.len(),
        0,
        "badfilter 应禁用同名 $cookie 规则"
    );
    assert_eq!(cookie_lines(&r), vec!["tracker=1; keep=2"]);

    // 例外 `@@$cookie=tracker` 取消同名主规则（cancels 语义不变）。
    let net = net_with(&["$cookie=tracker", "@@$cookie=tracker"]);
    let mut r = req_with_cookie("https://site.example/a", "tracker=1; keep=2");
    assert_eq!(net.modify_req(&mut r).applied.len(), 0);
    assert_eq!(cookie_lines(&r), vec!["tracker=1; keep=2"]);
}

#[test]
fn indexed_cookie_respects_negative_domain_condition() {
    // 负向 domain 的 match-all exact cookie 规则在 generic_always（进名字索引）：
    // 命中名字后仍必须过 prefilter 的 domain 条件。
    let net = net_with(&["$cookie=tracker,domain=~excluded.example"]);
    let mut r = req_with_cookie("https://excluded.example/a", "tracker=1");
    assert_eq!(net.modify_req(&mut r).applied.len(), 0, "被排除域不应应用");
    assert_eq!(cookie_lines(&r), vec!["tracker=1"]);

    let mut r = req_with_cookie("https://other.example/a", "tracker=1");
    assert_eq!(net.modify_req(&mut r).applied.len(), 1);
    assert!(r.headers.get("Cookie").is_none());
}

#[test]
fn domain_linked_cookie_survives_b05_target_bucket() {
    // 正向 domain（B05 linked）：规则在 any 桶（不进 cookie_by_name），target 命中仍要应用。
    let net = net_with(&["$cookie=tracker,domain=src.example"]);
    // 目标主机命中、无 Referer。
    let mut r = req_with_cookie("https://src.example/api", "tracker=1; keep=2");
    let out = net.modify_req(&mut r);
    assert_eq!(out.applied.len(), 1);
    assert_eq!(cookie_lines(&r), vec!["keep=2"]);
    // Referer 命中、目标主机不命中。
    let mut r = req_with_cookie("https://target.example/api", "tracker=1; keep=2");
    r.set_header("Referer", "https://src.example/page");
    assert_eq!(net.modify_req(&mut r).applied.len(), 1);
    // 两者都不命中：有 cookie 也不应用。
    let mut r = req_with_cookie("https://target.example/api", "tracker=1; keep=2");
    assert_eq!(net.modify_req(&mut r).applied.len(), 0);
    assert_eq!(cookie_lines(&r), vec!["tracker=1; keep=2"]);
}
