// theme=ruleline status=active date=2026-12-16
//! 回归：请求候选集按"请求侧是否可能产生可观察结果"精确剔除无效规则后，请求判定结果必须
//! 逐项不变：拦截、`$removeheader` 请求头改写、`$removeparam` 查询改写、`$cookie` 请求头
//! 过滤、`$redirect` 重定向、例外取消、以及响应侧缓冲判定（`may_modify_response`）都仍按原
//! 语义工作；而对本请求必然无改动的规则（纯响应侧动作、无 `Cookie` 头的 `$cookie`、响应侧
//! 或头不存在的 `$removeheader`）不再进入 `finish_modify_req` 空转。
//!
//! 背景：`Rule::may_affect_request` 是 `modify_req_{frozen,building}` 候选闸门新增的第一道
//! 过滤；corpus-app11 实测 435 条候选/请求全部是通用 `$cookie=<name>` 规则（请求无 `Cookie`
//! 头时 `Cookie::modify_req` 恒 false）。该判定逐动作复用 `modify_req` 的前置条件，故只剔除
//! 必然无改动的规则。

use http::Method;
use zen_core::types::ReqInfo;
use zen_rules::NetworkRules;

fn plain(url: &str) -> ReqInfo {
    ReqInfo::new(Method::GET, url)
}

fn load(rules: &NetworkRules, lines: &[&str]) {
    for line in lines {
        rules
            .parse_rule(line, Some("test"))
            .unwrap_or_else(|e| panic!("规则应能解析：{line} -> {e}"));
    }
}

fn assert_engine(label: &str, rules: &NetworkRules) {
    // 1) 纯响应侧动作规则：请求侧不拦截、不改写、不重定向、不进 applied。
    let mut req = plain("https://ads.example/x.js");
    let out = rules.modify_req(&mut req);
    assert!(!out.should_block, "[{label}] $csp 规则不应拦截请求");
    assert!(
        out.applied.is_empty(),
        "[{label}] $csp 规则不应进入请求 applied，实际 {:?}",
        out.applied.iter().map(|r| r.raw()).collect::<Vec<_>>()
    );
    assert!(out.redirect_url.is_none(), "[{label}] $csp 规则不应产生重定向");
    assert_eq!(req.full_url(), "https://ads.example/x.js", "[{label}] $csp 规则不应改写 URL");

    // 2) 请求头改写（$removeheader=request:...）仍生效并进入 applied。
    let mut req = plain("https://ads.example/x.js");
    req.set_header("x-ads", "1");
    let out = rules.modify_req(&mut req);
    assert!(!out.should_block, "[{label}] removeheader 规则不应拦截");
    assert_eq!(
        out.applied.len(),
        1,
        "[{label}] removeheader 应命中 1 条，实际 {:?}",
        out.applied.iter().map(|r| r.raw()).collect::<Vec<_>>()
    );
    assert!(out.applied[0].raw().contains("removeheader=request:x-ads"));
    assert!(
        req.header("x-ads").is_none(),
        "[{label}] x-ads 请求头应已删除（仍存在则说明请求动作规则被误剔除）"
    );

    // 3) 混合动作规则（响应动作 + 请求动作）：请求侧仍生效，且不被当成纯响应规则剔除。
    let mut req = plain("https://mix.example/x.js");
    req.set_header("x-ads", "1");
    let out = rules.modify_req(&mut req);
    assert_eq!(out.applied.len(), 1, "[{label}] 混合动作规则应命中 1 条");
    assert!(out.applied[0].raw().contains("removeheader=request:x-ads"));
    assert!(req.header("x-ads").is_none(), "[{label}] 混合动作规则应删除 x-ads");
    // 请求里没有 x-ads 头时，$removeheader=request 规则不应产生改写（前置判定与实际一致）。
    let mut req = plain("https://mix.example/x.js");
    let out = rules.modify_req(&mut req);
    assert!(
        out.applied.is_empty(),
        "[{label}] 无 x-ads 头时不应用 removeheader 规则，实际 {:?}",
        out.applied.iter().map(|r| r.raw()).collect::<Vec<_>>()
    );
    assert!(!out.should_block, "[{label}] removeheader 规则不应拦截");

    // 3b) 响应侧 $removeheader：即使请求带同名头也不得改动请求（side=Response ⇒ modify_req 恒 false）。
    let mut req = plain("https://res.example/x.js");
    req.set_header("x-resp", "1");
    let out = rules.modify_req(&mut req);
    assert!(!out.should_block, "[{label}] 响应侧 removeheader 不应拦截");
    assert!(
        out.applied.is_empty(),
        "[{label}] 响应侧 removeheader 不应进入请求 applied，实际 {:?}",
        out.applied.iter().map(|r| r.raw()).collect::<Vec<_>>()
    );
    assert_eq!(req.header("x-resp"), Some("1"), "[{label}] 响应侧 removeheader 不应删请求头");

    // 3c) 通用 $cookie=<name>：无 Cookie 头时不改写；带 Cookie 头时仍正常按名过滤。
    let mut req = plain("https://cookie.example/x.js");
    let out = rules.modify_req(&mut req);
    assert!(!out.should_block, "[{label}] $cookie 规则不应拦截");
    assert!(out.applied.is_empty(), "[{label}] 无 Cookie 头时 $cookie 规则不应进入 applied");
    let mut req = plain("https://cookie.example/x.js");
    req.set_header("Cookie", "a=1; tracker=2");
    let out = rules.modify_req(&mut req);
    assert_eq!(
        out.applied.len(),
        1,
        "[{label}] 带 Cookie 头时 $cookie=tracker 应命中 1 条，实际 {:?}",
        out.applied.iter().map(|r| r.raw()).collect::<Vec<_>>()
    );
    assert!(out.applied[0].raw().contains("cookie=tracker"));
    let cookie = req.header("Cookie").unwrap_or("");
    assert!(
        cookie.contains("a=1") && !cookie.contains("tracker"),
        "[{label}] 应删 tracker 保留 a=1：{cookie:?}"
    );

    // 4) $redirect 仍产生重定向并进入 applied。
    let mut req = plain("https://redir.example/x.js");
    let out = rules.modify_req(&mut req);
    assert!(
        out.redirect_url.is_some(),
        "[{label}] $redirect 规则应产生重定向目标"
    );
    assert_eq!(out.applied.len(), 1, "[{label}] $redirect 规则应命中 1 条");
    assert!(out.applied[0].raw().contains("redirect=noop.js"));

    // 5) 裸拦截规则（无动作无查询）仍拦截；带裸例外时仍被取消。
    let mut req = plain("https://block.example/x.js");
    assert!(rules.modify_req(&mut req).should_block, "[{label}] tree 拦截规则应拦截");
    let mut req = plain("https://white.example/x.js");
    assert!(
        !rules.modify_req(&mut req).should_block,
        "[{label}] 裸例外 @@||white.example^ 应取消 ||white.example^"
    );

    // 6) 仅查询修饰符（$removeparam）仍命中并改写查询。
    let mut req = plain("https://query.example/?utm_source=ad&keep=1");
    let out = rules.modify_req(&mut req);
    assert_eq!(out.applied.len(), 1, "[{label}] $removeparam 应命中 1 条");
    assert!(!out.should_block, "[{label}] $removeparam 规则不是拦截规则");
    let rewritten = req.full_url();
    assert!(
        !rewritten.contains("utm_source") && rewritten.contains("keep=1"),
        "[{label}] 查询应删 utm_source 保留 keep=1：{rewritten}"
    );
    let mut req = plain("https://query.example/?keep=1");
    assert!(
        rules.modify_req(&mut req).applied.is_empty(),
        "[{label}] 无 utm_source 时 $removeparam 不应命中"
    );

    // 7) 响应侧路径不受影响：$jsonprune 仍触发响应体缓冲判定（规则仍在响应候选里）。
    assert!(
        rules.may_modify_response(&plain("https://body.example/x")),
        "[{label}] $jsonprune 规则应仍触发响应体缓冲"
    );
    assert!(
        !rules.may_modify_response(&plain("https://ads.example/x")),
        "[{label}] $csp 不是响应体改写，不应触发响应体缓冲"
    );
}

#[test]
fn response_only_action_rules_are_filtered_from_request_candidates() {
    let rules = NetworkRules::new();
    load(
        &rules,
        &[
            "||ads.example^$csp=script-src 'none'",
            "||body.example^$jsonprune=$.ad",
            "||ads.example^$removeheader=request:x-ads",
            "||mix.example^$csp=script-src 'none',removeheader=request:x-ads",
            "||res.example^$removeheader=x-resp",
            "$cookie=tracker",
            "||redir.example^$redirect=noop.js",
            "||block.example^",
            "||white.example^",
            "@@||white.example^",
            "||query.example^$removeparam=utm_source",
        ],
    );
    // 装载期路径（RuleStore::get_filtered）
    assert_engine("building", &rules);
    // 生产热路径（FrozenRuleStore::get_filtered_hosts）
    rules.dedup();
    assert_engine("frozen", &rules);
}
