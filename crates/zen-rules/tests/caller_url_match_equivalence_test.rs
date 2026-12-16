// theme=ruleline status=active date=2026-12-16
//! 回归：调用方不再重复 `matches_url` 后，三类候选（generic 空模式 / tree / regexp）的
//! 命中与改写结果必须与存储层 URL 匹配语义一致（building 与 frozen 两条路径都覆盖）。
//!
//! 背景：`networkrules.rs` 的 `modify_req_{frozen,building}` 原先在 store 返回候选后再
//! `primary.retain(|rule| rule.matches_url(&url))`，而 tree/regexp 候选已在 store 内判过
//! （`store.rs` 的 `fill_tree_and_regexp` / `get_filtered`），generic 候选模式恒为空
//! （`RuleStore::insert` 只把空模式放进 generic），空模式恒真。去掉这层重复过滤后，
//! 本测试钉住：generic（`$domain` 条件、`$removeparam` 动作、`$script`/`$third-party`
//! 条件）、树规则、正则规则在到达 `finish_modify_req` 前都仍被正确筛选。

use http::Method;
use zen_core::types::{ReqInfo, RequestType};
use zen_rules::NetworkRules;

fn plain(url: &str) -> ReqInfo {
    ReqInfo::new(Method::GET, url)
}

/// 复刻 bench 的 full_x 请求形状：Script + Referer + Sec-Fetch-Dest + cross-site。
fn script_req(url: &str, referer: &str, site: &str) -> ReqInfo {
    let mut req = ReqInfo::new(Method::GET, url);
    req.req_type = RequestType::Script;
    req.referer = Some(referer.to_string());
    req.set_header("Referer", referer);
    req.set_header("Sec-Fetch-Dest", "script");
    req.set_header("Sec-Fetch-Site", site);
    req
}

fn load(rules: &NetworkRules, lines: &[&str]) {
    for line in lines {
        rules
            .parse_rule(line, Some("test"))
            .unwrap_or_else(|e| panic!("规则应能解析：{line} -> {e}"));
    }
}

fn assert_engine(label: &str, rules: &NetworkRules) {
    // 1) generic 空模式 + $domain 条件（无动作 ⇒ 拦截）：仅命中 $domain 覆盖的主机
    for hit in ["https://news.example/a", "https://sub.news.example/a"] {
        let mut req = plain(hit);
        let out = rules.modify_req(&mut req);
        assert!(out.should_block, "[{label}] $domain=news.example 应拦 {hit}");
    }
    for miss in ["https://other.example/a", "https://news.example.evil.test/a"] {
        let mut req = plain(miss);
        let out = rules.modify_req(&mut req);
        assert!(
            !out.should_block,
            "[{label}] $domain=news.example 不应拦 {miss}"
        );
    }

    // 2) generic 空模式 + $removeparam 动作（Exact）：只在 query 含该参数时命中并改写
    let mut req = plain("https://shop.example/?utm_source=ad&keep=1");
    let out = rules.modify_req(&mut req);
    assert_eq!(
        out.applied.len(),
        1,
        "[{label}] $removeparam=utm_source 应只命中 1 条，实际 {:?}",
        out.applied.iter().map(|r| r.raw()).collect::<Vec<_>>()
    );
    assert!(
        out.applied[0].raw().contains("removeparam=utm_source"),
        "[{label}] 命中的应是 $removeparam=utm_source 规则"
    );
    let rewritten = req.full_url();
    assert!(
        !rewritten.contains("utm_source") && rewritten.contains("keep=1"),
        "[{label}] 改写后应删掉 utm_source 并保留 keep=1：{rewritten}"
    );
    let mut req = plain("https://shop.example/?keep=1");
    let out = rules.modify_req(&mut req);
    assert!(
        out.applied.is_empty(),
        "[{label}] 无 utm_source 时 $removeparam 不应命中"
    );

    // 3) generic 空模式 + $script + $third-party + $domain 组合条件
    //    注意 $domain 的文档主机语义：有 Referer 时取 Referer 主机（rule.rs request_domain_host），
    //    所以 hit 用 Referer=track.example、目标=cdn.other.example（跨站）。
    let mut req = script_req("https://cdn.other.example/p.js", "https://track.example/", "cross-site");
    assert!(
        rules.modify_req(&mut req).should_block,
        "[{label}] script+cross-site+Referer(track.example) 应命中 generic 组合条件规则"
    );
    // 裸请求（Other、无 Referer/Sec-Fetch-Dest）：不应命中 $script
    let mut req = plain("https://cdn.other.example/p.js");
    assert!(
        !rules.modify_req(&mut req).should_block,
        "[{label}] 裸请求不应命中 $script 规则"
    );
    // Referer 主机不在 $domain 内
    let mut req = script_req("https://cdn.other.example/p.js", "https://example.com/", "cross-site");
    assert!(
        !rules.modify_req(&mut req).should_block,
        "[{label}] $domain=track.example 不应命中 Referer=example.com"
    );
    // 同站（Referer 与目标同站 ⇒ $third-party 不成立；$domain 仍满足）
    let mut req = script_req("https://cdn.track.example/p.js", "https://track.example/", "same-origin");
    assert!(
        !rules.modify_req(&mut req).should_block,
        "[{label}] 同站请求不应命中 $third-party 规则"
    );

    // 4) tree 规则：只命中 URL 匹配的请求（URL 过滤必须仍生效）
    let mut req = plain("https://ads.example/x.js");
    assert!(
        rules.modify_req(&mut req).should_block,
        "[{label}] 树规则 ||ads.example^ 应拦 ads.example"
    );
    for miss in ["https://cdn.example/x.js", "https://ads.example.evil.test/x.js"] {
        let mut req = plain(miss);
        assert!(
            !rules.modify_req(&mut req).should_block,
            "[{label}] 树规则 ||ads.example^ 不应拦 {miss}"
        );
    }

    // 5) regexp 规则：只命中正则匹配的 URL
    let mut req = plain("https://cdn.example/banner42.js");
    assert!(
        rules.modify_req(&mut req).should_block,
        "[{label}] 正则规则 /\\/banner\\d+/ 应拦 /banner42.js"
    );
    let mut req = plain("https://cdn.example/news.js");
    assert!(
        !rules.modify_req(&mut req).should_block,
        "[{label}] 正则规则不应拦 /news.js"
    );

    // 6) may_modify_response：generic 空模式 + 响应体改写动作 ⇒ true；普通动作 ⇒ false
    assert!(
        rules.may_modify_response(&plain("https://anything.test/x")),
        "[{label}] generic $jsonprune 规则应触发响应缓冲"
    );
}

#[test]
fn decisions_hold_without_caller_retain_building_and_frozen() {
    let rules = NetworkRules::new();
    load(
        &rules,
        &[
            "||ads.example^",
            "/\\/banner\\d+/",
            "$domain=news.example",
            "$removeparam=utm_source",
            "$script,third-party,domain=track.example",
            "$jsonprune=$.adPlacements",
        ],
    );
    // 装载期路径（RuleStore::get_filtered）
    assert_engine("building", &rules);
    // 生产热路径（FrozenRuleStore::get_filtered_hosts）
    rules.dedup();
    assert_engine("frozen", &rules);
    // 响应体缓冲：普通动作不应误触发（与上面 same_engine 区分；$jsonprune 是响应体改写）
    let rules2 = NetworkRules::new();
    load(&rules2, &["$removeparam=utm_source", "||ads.example^"]);
    rules2.dedup();
    assert!(
        !rules2.may_modify_response(&plain("https://anything.test/?utm_source=1")),
        "非响应体改写规则不应触发响应缓冲"
    );
}
