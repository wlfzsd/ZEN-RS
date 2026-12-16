// theme=ruleline status=oneoff date=2026-12-13
//! `NetworkRules::may_modify_response` 的单元测试（2026-12-13，YT 广告线）。
//!
//! 语义：只有「响应体改写类」规则（`$jsonprune` / `$replace` / `$remove-js-constant` /
//! `$scramblejs`）命中请求时才返回 true；block / redirect / 头类动作都不应触发缓冲。
//! 代理侧据此决定非文档响应要不要整段缓冲（`crates/zen-net/src/proxy/server.rs`
//! 的 `precise_body_buffer_policy`）。

use http::Method;
use zen_core::types::{ReqInfo, RequestType};
use zen_rules::NetworkRules;

fn req(url: &str, referer: Option<&str>) -> ReqInfo {
    let mut req = ReqInfo::new(Method::GET, url);
    req.req_type = RequestType::XmlHttpRequest;
    if let Some(referer) = referer {
        req.referer = Some(referer.to_string());
        req.set_header("Referer", referer);
    }
    req
}

fn load(rules: &NetworkRules, lines: &[&str]) {
    let results = rules.parse_rules_batch(lines, Some("test"));
    for result in results {
        result.expect("规则应能解析");
    }
}

#[test]
fn jsonprune_requests_body_other_actions_do_not() {
    let rules = NetworkRules::new();
    load(
        &rules,
        &[
            "||api.example^$jsonprune=$.adPlacements",
            "||block.example^",
            "||hdr.example^$removeheader=set-cookie",
            "||csp.example^$csp=script-src 'none'",
            "||redirect.example^$redirect=noop.js",
        ],
    );
    let referer = Some("https://www.youtube.com/watch?v=J4acceu5pks");

    assert!(
        rules.may_modify_response(&req("https://api.example/v1/player", referer)),
        "$jsonprune 规则必须请求响应体"
    );
    for url in [
        "https://block.example/x",
        "https://hdr.example/x",
        "https://csp.example/x",
        "https://redirect.example/x",
    ] {
        assert!(
            !rules.may_modify_response(&req(url, referer)),
            "非正文改写类动作不应请求响应体：{url}"
        );
    }
    assert!(
        !rules.may_modify_response(&req("https://unrelated.example/x", referer)),
        "没有规则命中时不应请求响应体"
    );
}

#[test]
fn replace_and_js_actions_request_body() {
    let rules = NetworkRules::new();
    load(
        &rules,
        &[
            "||text.example^$replace=/ad-//g",
            "||js.example^$remove-js-constant=addEventListener",
            "||scramble.example^$scramblejs=1",
        ],
    );
    for url in [
        "https://text.example/app.js",
        "https://js.example/app.js",
        "https://scramble.example/app.js",
    ] {
        assert!(
            rules.may_modify_response(&req(url, Some("https://www.youtube.com/"))),
            "正文改写类动作必须请求响应体：{url}"
        );
    }
}

#[test]
fn domain_condition_gates_the_answer() {
    let rules = NetworkRules::new();
    load(&rules, &["||gated.example^$jsonprune=$.ads,domain=example.org"]);
    assert!(
        rules.may_modify_response(&req(
            "https://gated.example/api",
            Some("https://player.example.org/watch")
        )),
        "页面域命中 $domain 时应请求响应体"
    );
    assert!(
        !rules.may_modify_response(&req(
            "https://gated.example/api",
            Some("https://other.test/watch")
        )),
        "页面域不命中 $domain 时不应请求响应体"
    );
}

#[test]
fn answer_is_stable_across_build_and_compact() {
    let rules = NetworkRules::new();
    load(&rules, &["||api.example^$jsonprune=$.adPlacements"]);
    let request = req("https://api.example/v1/player", Some("https://www.youtube.com/"));
    assert!(rules.may_modify_response(&request), "装载期（未 compact）应返回 true");
    rules.compact();
    assert!(rules.may_modify_response(&request), "compact 后应保持 true");
}

/// 生产链路会 `dedup()` 冻结快照（走 `may_modify_response_frozen`），与装载期分支
/// 是两套实现——这里必须单独覆盖，否则"单测绿、线上 false"的漂移抓不住。
#[test]
fn answer_survives_freeze() {
    let rules = NetworkRules::new();
    load(
        &rules,
        &[
            "||api.example^$jsonprune=$.adPlacements",
            "||127.0.0.1^$jsonprune=$.ads",
            "$jsonprune=$.matchall",
        ],
    );
    rules.dedup();
    let referer = Some("https://www.youtube.com/watch?v=J4acceu5pks");
    for url in [
        "https://api.example/v1/player",
        "http://127.0.0.1:18090/api/player",
        "http://127.0.0.1/api/player",
        "https://anything.test/x",
    ] {
        assert!(
            rules.may_modify_response(&req(url, referer)),
            "冻结后必须与装载期同答：{url}"
        );
    }
}
