//! 「有实现、无入口」六类修饰符的接线测试（lead 追加要求）。
//!
//! Go 快照里 `rule/rule.go` 只接线了 8 个参数化 + 11 个 flag 修饰符，
//! `$cookie` / `$csp` / `$permissions` / `$replace` / `$denyallow` /
//! `$strict-first-party,$strict-third-party` 虽然各有 `rulemodifiers/*.go` 实现，
//! 却从未被构造（规则在 default 分支整条丢弃）。这里逐类验证：
//! 1) 解析入口存在（`parse_rule` 不报 unknown modifier）；
//! 2) 命中与不命中各一条。

use std::sync::Arc;

use zen_core::types::{ReqInfo, ResInfo};
use zen_rules::NetworkRules;

fn engine(lines: &[&str]) -> Arc<NetworkRules> {
    let net = Arc::new(NetworkRules::new());
    for line in lines {
        net.parse_rule(line, Some("wiring"))
            .unwrap_or_else(|err| panic!("解析失败 {line:?}: {err}"));
    }
    net
}

fn response(content_type: &str) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", content_type);
    res
}

// ---------- $cookie ----------

#[test]
fn cookie_request_side_strips_named_cookie() {
    let net = engine(&["||example.com^$cookie=tracker"]);
    let mut request = ReqInfo::get("https://example.com/page");
    request.set_header("Cookie", "tracker=1; keep=2");
    let result = net.modify_req(&mut request);
    assert_eq!(result.applied.len(), 1);
    assert_eq!(request.header("Cookie"), Some("keep=2"));
}

#[test]
fn cookie_request_side_leaves_other_cookies_alone() {
    let net = engine(&["||example.com^$cookie=tracker"]);
    let mut request = ReqInfo::get("https://example.com/page");
    request.set_header("Cookie", "keep=2");
    let result = net.modify_req(&mut request);
    assert!(result.applied.is_empty());
    assert_eq!(request.header("Cookie"), Some("keep=2"));
}

#[test]
fn cookie_response_side_rewrites_set_cookie() {
    let net = engine(&["||example.com^$cookie=tracker"]);
    let request = ReqInfo::get("https://example.com/page");
    let mut res = response("text/html");
    res.set_header("Set-Cookie", "tracker=1; Path=/; Max-Age=3600");
    let applied = net.modify_res(&request, &mut res).expect("modify_res");
    assert_eq!(applied.len(), 1);
    assert_eq!(
        res.header("Set-Cookie"),
        Some("tracker=1; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
    );

    // 反例：名字不匹配 → 不改写（cookie.go:175 的 matchesName）。
    let net = engine(&["||example.com^$cookie=tracker"]);
    let request = ReqInfo::get("https://example.com/page");
    let mut res = response("text/html");
    res.set_header("Set-Cookie", "session=abc; Path=/");
    let applied = net.modify_res(&request, &mut res).expect("modify_res");
    assert!(applied.is_empty());
    assert_eq!(res.header("Set-Cookie"), Some("session=abc; Path=/"));
}

// ---------- $csp ----------

#[test]
fn csp_adds_header_on_matching_response() {
    let net = engine(&["||example.com^$csp=script-src 'none'"]);
    let request = ReqInfo::get("https://example.com/page");
    let mut res = response("text/html");
    let applied = net.modify_res(&request, &mut res).expect("modify_res");
    assert_eq!(applied.len(), 1);
    assert_eq!(
        res.header("Content-Security-Policy"),
        Some("script-src 'none'")
    );
}

#[test]
fn csp_does_not_touch_other_hosts() {
    let net = engine(&["||example.com^$csp=script-src 'none'"]);
    let request = ReqInfo::get("https://other.example/page");
    let mut res = response("text/html");
    let applied = net.modify_res(&request, &mut res).expect("modify_res");
    assert!(applied.is_empty());
    assert!(res.header("Content-Security-Policy").is_none());
}

// ---------- $permissions ----------

#[test]
fn permissions_adds_header_for_document_response() {
    let net = engine(&["||example.com^$permissions=geolocation=()"]);
    let mut request = ReqInfo::get("https://example.com/page");
    request.set_header("Sec-Fetch-Dest", "document");
    let mut res = response("text/html");
    let applied = net.modify_res(&request, &mut res).expect("modify_res");
    assert_eq!(applied.len(), 1);
    assert_eq!(res.header("Permissions-Policy"), Some("geolocation=()"));
}

#[test]
fn permissions_skipped_when_request_is_not_frame_load() {
    let net = engine(&["||example.com^$permissions=geolocation=()"]);
    let mut request = ReqInfo::get("https://example.com/app.js");
    request.set_header("Sec-Fetch-Dest", "script");
    let mut res = response("application/javascript");
    let applied = net.modify_res(&request, &mut res).expect("modify_res");
    assert!(applied.is_empty());
    assert!(res.header("Permissions-Policy").is_none());
}

// ---------- $replace ----------

#[test]
fn replace_rewrites_html_body() {
    let net = engine(&["||example.com^$replace=/ads/AD/"]);
    let request = ReqInfo::get("https://example.com/page");
    let mut res = response("text/html");
    res.body = b"<div>ads here</div>".to_vec();
    let applied = net.modify_res(&request, &mut res).expect("modify_res");
    assert_eq!(applied.len(), 1);
    assert_eq!(String::from_utf8_lossy(&res.body), "<div>AD here</div>");
}

#[test]
fn replace_skipped_for_binary_response() {
    let net = engine(&["||example.com^$replace=/ads/AD/"]);
    let request = ReqInfo::get("https://example.com/pixel.png");
    let mut res = response("image/png");
    res.body = b"ads".to_vec();
    let applied = net.modify_res(&request, &mut res).expect("modify_res");
    assert!(applied.is_empty());
    assert_eq!(String::from_utf8_lossy(&res.body), "ads");
}

// ---------- $denyallow ----------

#[test]
fn denyallow_blocks_every_host_but_allowed() {
    let net = engine(&["*$script,denyallow=allowed.example"]);
    let mut request = ReqInfo::get("https://other.example/app.js");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(net.modify_req(&mut request).should_block);
}

#[test]
fn denyallow_exempts_allowed_host_and_subdomains() {
    let net = engine(&["*$script,denyallow=allowed.example"]);
    let mut request = ReqInfo::get("https://cdn.allowed.example/app.js");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(!net.modify_req(&mut request).should_block);
}

// ---------- $strict1p / $strict3p ----------

#[test]
fn strict_first_party_matches_same_site_referer() {
    let net = engine(&["||example.com^$strict1p"]);
    let mut request = ReqInfo::get("https://example.com/app.js");
    request.set_header("Referer", "https://example.com/page");
    assert!(net.modify_req(&mut request).should_block);
}

#[test]
fn strict_first_party_rejects_cross_site_referer() {
    let net = engine(&["||example.com^$strict1p"]);
    let mut request = ReqInfo::get("https://example.com/app.js");
    request.set_header("Referer", "https://other.com/page");
    assert!(!net.modify_req(&mut request).should_block);
}

#[test]
fn strict_third_party_matches_cross_site_referer() {
    let net = engine(&["||example.com^$strict3p"]);
    let mut request = ReqInfo::get("https://example.com/app.js");
    request.set_header("Referer", "https://other.com/page");
    assert!(net.modify_req(&mut request).should_block);

    let mut request = ReqInfo::get("https://example.com/app.js");
    request.set_header("Referer", "https://example.com/page");
    assert!(!net.modify_req(&mut request).should_block);
}
