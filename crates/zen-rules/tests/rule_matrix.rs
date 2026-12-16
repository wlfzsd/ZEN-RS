//! 规则矩阵：每类修饰符 / 模式形态至少 1 条正例 + 1 条反例。
//!
//! 全部通过 `Arc<NetworkRules>` + `ReqInfo::get(...)` 走公开门面，和 zen-filter /
//! zen-net 的真实调用路径一致（不是直接调修饰符内部 API）。

use std::sync::Arc;

use zen_core::types::{ReqInfo, RequestType, ResInfo};
use zen_rules::rule::Rule;
use zen_rules::NetworkRules;

// ---------- 通用夹具 ----------

fn engine(lines: &[&str]) -> Arc<NetworkRules> {
    let rules = Arc::new(NetworkRules::new());
    for line in lines {
        rules
            .parse_rule(line, Some("matrix"))
            .unwrap_or_else(|err| panic!("解析失败 {line:?}: {err}"));
    }
    rules
}

fn get(url: &str) -> ReqInfo {
    ReqInfo::get(url)
}

fn blocked(net: &NetworkRules, url: &str) -> bool {
    let mut request = get(url);
    net.modify_req(&mut request).should_block
}

fn applied_req(net: &NetworkRules, request: &mut ReqInfo) -> zen_rules::ApplyReqResult {
    net.modify_req(request)
}

fn response(content_type: &str) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", content_type);
    res
}

fn applied_res(net: &NetworkRules, request: &ReqInfo, res: &mut ResInfo) -> Vec<zen_rules::RuleHandle> {
    net.modify_res(request, res).expect("modify_res 不应报错")
}

fn body_text(res: &ResInfo) -> String {
    String::from_utf8_lossy(&res.body).into_owned()
}

// ---------- 模式形态 ----------

#[test]
fn pattern_domain_anchor_blocks_subdomain_and_domain() {
    let net = engine(&["||ads.example.com^"]);
    assert!(blocked(&net, "https://ads.example.com/banner.js"));
    assert!(blocked(&net, "http://ads.example.com/"));
    // 反例：别的域 / 查询串里出现该域名都不算。
    assert!(!blocked(&net, "https://example.com/banner.js"));
    assert!(!blocked(&net, "https://example.com/?u=ads.example.com"));
}

#[test]
fn pattern_path_substring_matches_inside_url() {
    let net = engine(&["/adframe.js"]);
    assert!(blocked(&net, "https://example.com/js/adframe.js"));
    assert!(!blocked(&net, "https://example.com/js/frame.js"));
}

#[test]
fn pattern_wildcard_matches_any_segment() {
    let net = engine(&["*/ads/*.png"]);
    assert!(blocked(&net, "https://example.com/ads/banner.png"));
    assert!(!blocked(&net, "https://example.com/img/banner.png"));
}

#[test]
fn pattern_start_anchor_pins_url_start() {
    let net = engine(&["|https://ads.example.com/"]);
    assert!(blocked(&net, "https://ads.example.com/x"));
    assert!(!blocked(&net, "http://ads.example.com/x"));
    assert!(!blocked(&net, "https://other.com/https://ads.example.com/"));
}

#[test]
fn pattern_end_anchor_pins_url_end() {
    let net = engine(&["/ad.js|"]);
    assert!(blocked(&net, "https://example.com/ad.js"));
    // 反例：尾部还有查询串 → 尾锚不成立。
    assert!(!blocked(&net, "https://example.com/ad.js?v=1"));
}

#[test]
fn pattern_regexp_form() {
    let net = engine(&[r"/ads\d+\.js/"]);
    assert!(blocked(&net, "https://example.com/ads42.js"));
    assert!(!blocked(&net, "https://example.com/ads.js"));
}

#[test]
fn pattern_regexp_invalid_is_rejected_not_silently_kept() {
    let net = Arc::new(NetworkRules::new());
    let err = net.parse_rule(r"/[/$script", None).unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("regexp"),
        "错误应说明正则问题: {err}"
    );
    // 空正则 `//` 同样必须报错（Go rulestore.go 的 "empty regexp rule"）。
    let err = net.parse_rule("//$script", None).unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("empty regexp"),
        "错误应说明空正则: {err}"
    );
}

// ---------- 例外规则 `@@` ----------

#[test]
fn exception_cancels_same_modifier_rule() {
    let net = engine(&["||example.com^$script", "@@||example.com^$script"]);
    let mut request = get("https://example.com/app.js");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(!applied_req(&net, &mut request).should_block);

    // 没有例外时必须拦。
    let net = engine(&["||example.com^$script"]);
    let mut request = get("https://example.com/app.js");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(applied_req(&net, &mut request).should_block);
}

#[test]
fn exception_with_different_modifier_does_not_cancel() {
    let net = engine(&["||example.com^$script", "@@||example.com^$image"]);
    let mut request = get("https://example.com/app.js");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(applied_req(&net, &mut request).should_block);
}

#[test]
fn bare_exception_cancels_document_rule() {
    let net = engine(&["||example.com^$document", "@@||example.com^"]);
    let mut request = get("https://example.com/");
    request.set_header("Sec-Fetch-Dest", "document");
    request.set_header("Sec-Fetch-User", "?1");
    assert!(!applied_req(&net, &mut request).should_block);

    let net = engine(&["||example.com^$document"]);
    let mut request = get("https://example.com/");
    request.set_header("Sec-Fetch-Dest", "document");
    request.set_header("Sec-Fetch-User", "?1");
    assert!(applied_req(&net, &mut request).should_block);
}

#[test]
fn regexp_exception_cancels_tree_rule() {
    let net = engine(&["||example.com^", "@@/example\\.com\\/allowed/"]);
    assert!(blocked(&net, "https://example.com/blocked"));
    assert!(!blocked(&net, "https://example.com/allowed/page"));
}

// ---------- hosts 行 ----------

#[test]
fn hosts_line_zero_blocks_apex_and_subdomain() {
    let net = engine(&["0.0.0.0 tracker.example.com"]);
    assert!(blocked(&net, "https://tracker.example.com/a"));
    assert!(blocked(&net, "https://sub.tracker.example.com/a"));
    assert!(!blocked(&net, "https://other.com/a"));
}

#[test]
fn hosts_line_loopback_blocks_and_multiple_domains_on_one_line() {
    let net = engine(&["127.0.0.1 telemetry.example.org metrics.example.org"]);
    assert!(blocked(&net, "https://telemetry.example.org/a"));
    assert!(blocked(&net, "https://metrics.example.org/a"));
    assert!(!blocked(&net, "https://example.org/a"));
}

#[test]
fn hosts_line_ignores_comments_and_placeholder_names() {
    // `# 注释` 与 `localhost` 这类占位名不产生规则。
    let net = engine(&["0.0.0.0 real.example.com # 这是注释"]);
    assert!(blocked(&net, "https://real.example.com/a"));
    assert_eq!(net.rule_count(), 1);

    let net = engine(&["0.0.0.0 localhost"]);
    assert_eq!(net.rule_count(), 0);
}

// ---------- $third-party ----------

#[test]
fn third_party_matches_cross_site_referer() {
    let net = engine(&["||cdn.example.com^$third-party"]);
    let mut request = get("https://cdn.example.com/lib.js");
    request.set_header("Referer", "https://publisher.com/page");
    assert!(applied_req(&net, &mut request).should_block);
}

#[test]
fn third_party_rejects_same_site_referer() {
    let net = engine(&["||cdn.example.com^$third-party"]);
    let mut request = get("https://cdn.example.com/lib.js");
    request.set_header("Referer", "https://cdn.example.com/page");
    assert!(!applied_req(&net, &mut request).should_block);
}

// ---------- $domain= ----------

#[test]
fn domain_modifier_matches_referer_domain() {
    let net = engine(&["||example.com^$domain=allowed.com"]);
    let mut request = get("https://example.com/ad.js");
    request.set_header("Referer", "https://allowed.com/page");
    assert!(applied_req(&net, &mut request).should_block);
}

#[test]
fn domain_modifier_rejects_other_referer_domain() {
    let net = engine(&["||example.com^$domain=allowed.com"]);
    let mut request = get("https://example.com/ad.js");
    request.set_header("Referer", "https://other.com/page");
    assert!(!applied_req(&net, &mut request).should_block);
}

// ---------- $method= ----------

#[test]
fn method_modifier_blocks_post() {
    let net = engine(&["||api.example.com^$method=POST"]);
    let mut request = get("https://api.example.com/v1");
    request.method = http::Method::POST;
    assert!(applied_req(&net, &mut request).should_block);
}

#[test]
fn method_modifier_rejects_get() {
    let net = engine(&["||api.example.com^$method=POST"]);
    let mut request = get("https://api.example.com/v1");
    request.method = http::Method::GET;
    assert!(!applied_req(&net, &mut request).should_block);
}

// ---------- $removeparam ----------

#[test]
fn removeparam_exact_drops_query_pair() {
    let net = engine(&["||example.com^$removeparam=utm_source"]);
    let mut request = get("https://example.com/p?utm_source=x&a=1");
    let result = applied_req(&net, &mut request);
    assert!(!result.should_block);
    assert_eq!(result.applied.len(), 1);
    // 改写后的 URL 通过 redirect_url 返回（Go networkrules.go:105-110 的语义）。
    assert_eq!(
        result.redirect_url.as_deref(),
        Some("https://example.com/p?a=1")
    );
}

#[test]
fn removeparam_keeps_url_when_no_pair_matches() {
    let net = engine(&["||example.com^$removeparam=utm_source"]);
    let mut request = get("https://example.com/p?a=1");
    let result = applied_req(&net, &mut request);
    assert!(result.applied.is_empty());
    assert!(result.redirect_url.is_none());
}

#[test]
fn removeparam_regexp_drops_all_matching_pairs() {
    let net = engine(&["||example.com^$removeparam=/^utm_/"]);
    let mut request = get("https://example.com/p?utm_source=x&utm_medium=y&a=1");
    let result = applied_req(&net, &mut request);
    assert_eq!(
        result.redirect_url.as_deref(),
        Some("https://example.com/p?a=1")
    );
}

// ---------- $removeheader（响应侧） ----------

#[test]
fn removeheader_response_drops_header() {
    let net = engine(&["||example.com^$removeheader=X-Test"]);
    let request = get("https://example.com/page");
    let mut res = response("text/html");
    res.set_header("X-Test", "1");
    let applied = applied_res(&net, &request, &mut res);
    assert_eq!(applied.len(), 1);
    assert!(res.header("X-Test").is_none());
}

#[test]
fn removeheader_response_not_applied_without_header() {
    let net = engine(&["||example.com^$removeheader=X-Test"]);
    let request = get("https://example.com/page");
    let mut res = response("text/html");
    let applied = applied_res(&net, &request, &mut res);
    assert!(applied.is_empty());
}

#[test]
fn removeheader_forbidden_header_is_rejected() {
    let net = Arc::new(NetworkRules::new());
    // Go 禁用表里的 Strict-Transport-Security（removeheader.go:17-60）。
    let err = net
        .parse_rule("||example.com^$removeheader=Strict-Transport-Security", None)
        .unwrap_err();
    // Go: ErrForbiddenHeader（removeheader.go:113-118）——这里整条规则报错，
    // 由上层计数告警，不静默丢修饰符。
    assert!(
        err.to_string().to_lowercase().contains("forbidden"),
        "错误应说明禁用头: {err}"
    );
}

// ---------- $header=（响应侧条件） ----------

#[test]
fn header_condition_matches_response_header() {
    // `$header` 是**条件**（Go header.go:68 的 ShouldMatchReq 恒 false），
    // 必须配一个动作才能观察到 applied。
    let net = engine(&["||example.com^$header=x-ad,removeheader=Y-Test"]);
    let request = get("https://example.com/page");
    let mut res = response("text/html");
    res.set_header("X-Ad", "1");
    res.set_header("Y-Test", "1");
    let applied = applied_res(&net, &request, &mut res);
    assert_eq!(applied.len(), 1);
    assert!(res.header("Y-Test").is_none());
}

#[test]
fn header_condition_rejects_response_without_header() {
    let net = engine(&["||example.com^$header=x-ad,removeheader=Y-Test"]);
    let request = get("https://example.com/page");
    let mut res = response("text/html");
    res.set_header("Y-Test", "1");
    let applied = applied_res(&net, &request, &mut res);
    assert!(applied.is_empty());
    assert_eq!(res.header("Y-Test"), Some("1"));
}

// ---------- $jsonprune ----------

#[test]
fn jsonprune_deletes_json_key() {
    let net = engine(&["||example.com^$jsonprune=$.ads"]);
    let request = get("https://example.com/api");
    let mut res = response("application/json");
    res.body = br#"{"ads":1,"keep":2}"#.to_vec();
    let applied = applied_res(&net, &request, &mut res);
    assert_eq!(applied.len(), 1);
    assert_eq!(body_text(&res), r#"{"keep":2}"#);
}

#[test]
fn jsonprune_no_match_keeps_body() {
    let net = engine(&["||example.com^$jsonprune=$.ads"]);
    let request = get("https://example.com/api");
    let mut res = response("application/json");
    res.body = br#"{"keep":2}"#.to_vec();
    let applied = applied_res(&net, &request, &mut res);
    assert!(applied.is_empty());
    assert_eq!(body_text(&res), r#"{"keep":2}"#);
}

// ---------- $csp ----------

#[test]
fn csp_appends_content_security_policy_header() {
    let net = engine(&["||example.com^$csp=script-src 'none'"]);
    let request = get("https://example.com/page");
    let mut res = response("text/html");
    let applied = applied_res(&net, &request, &mut res);
    assert_eq!(applied.len(), 1);
    assert_eq!(res.header("Content-Security-Policy"), Some("script-src 'none'"));
}

#[test]
fn csp_exception_with_bare_modifier_cancels() {
    let net = engine(&["||example.com^$csp=script-src 'none'", "@@||example.com^$csp"]);
    let request = get("https://example.com/page");
    let mut res = response("text/html");
    let applied = applied_res(&net, &request, &mut res);
    assert!(applied.is_empty());
    assert!(res.header("Content-Security-Policy").is_none());
}

// ---------- $permissions ----------

#[test]
fn permissions_appends_header_on_document_request() {
    let net = engine(&["||example.com^$permissions=geolocation=()"]);
    let mut request = get("https://example.com/page");
    request.set_header("Sec-Fetch-Dest", "document");
    let mut res = response("text/html");
    let applied = applied_res(&net, &request, &mut res);
    assert_eq!(applied.len(), 1);
    assert_eq!(res.header("Permissions-Policy"), Some("geolocation=()"));
}

#[test]
fn permissions_skipped_for_non_frame_request() {
    // 帧限定：非 document/iframe/frame 的响应不改（permissions.go:50）。
    let net = engine(&["||example.com^$permissions=geolocation=()"]);
    let mut request = get("https://example.com/page");
    request.set_header("Sec-Fetch-Dest", "script");
    let mut res = response("text/html");
    let applied = applied_res(&net, &request, &mut res);
    assert!(applied.is_empty());
    assert!(res.header("Permissions-Policy").is_none());
}

// ---------- $redirect ----------

#[test]
fn redirect_about_blank() {
    let net = engine(&["||example.com/ad.js$redirect=about:blank"]);
    let mut request = get("https://example.com/ad.js");
    let result = applied_req(&net, &mut request);
    assert!(!result.should_block);
    assert_eq!(result.redirect_url.as_deref(), Some("about:blank"));
    assert_eq!(result.applied.len(), 1);
}

#[test]
fn redirect_static_url() {
    let net = engine(&["||example.com/ad.js$redirect=https://cdn.example.com/empty.js"]);
    let mut request = get("https://example.com/ad.js");
    let result = applied_req(&net, &mut request);
    assert_eq!(
        result.redirect_url.as_deref(),
        Some("https://cdn.example.com/empty.js")
    );
}

#[test]
fn redirect_regexp_rewrites_request_url() {
    let net = engine(&[r"||example.com^$redirect=/ads\.js/clean-ads.js/"]);
    let mut request = get("https://example.com/ads.js");
    let result = applied_req(&net, &mut request);
    assert_eq!(
        result.redirect_url.as_deref(),
        Some("https://example.com/clean-ads.js")
    );
}

#[test]
fn redirect_invalid_value_is_rejected() {
    // 2026-12-09 改判：未知资源名不再让整条规则失效，而是退化为"纯拦截"
    // （不产生 redirect 动作）。理由见 docs/BUGS.md BUG-18：真实语料里 2000+ 条
    // `redirect=<未打包资源>`，报错＝这些广告请求完全不拦。
    let net = Arc::new(NetworkRules::new());
    net.parse_rule("||example.com^$redirect=nonsense", None)
        .expect("未知 redirect 资源必须退化而不是报错");
    let mut request = get("https://example.com/ad.js");
    let result = net.modify_req(&mut request);
    assert!(
        result.should_block,
        "未知 redirect 资源时该请求仍应被拦截（uBO 语义）"
    );
    assert!(
        result.redirect_url.is_none(),
        "未知资源名不得回退成 blank 重定向"
    );
}

#[test]
fn redirect_without_redirect_rule_yields_none() {
    let net = engine(&["||example.com^$script"]);
    let mut request = get("https://example.com/ad.js");
    request.set_header("Sec-Fetch-Dest", "script");
    let result = applied_req(&net, &mut request);
    assert!(result.redirect_url.is_none());
}

// ---------- $important ----------

#[test]
fn important_rule_survives_bare_exception() {
    let net = engine(&["||example.com^$important", "@@||example.com^"]);
    assert!(blocked(&net, "https://example.com/ad.js"));
}

#[test]
fn important_exception_cancels_important_rule() {
    let net = engine(&["||example.com^$important", "@@||example.com^$important"]);
    assert!(!blocked(&net, "https://example.com/ad.js"));
}

// ---------- $document ----------

#[test]
fn document_modifier_only_matches_navigation_request() {
    // `$document` 缺省时，带 Sec-Fetch-User: ?1 的导航请求不应命中普通规则。
    let net = engine(&["||example.com^"]);
    let mut request = get("https://example.com/");
    request.set_header("Sec-Fetch-Dest", "document");
    request.set_header("Sec-Fetch-User", "?1");
    assert!(!applied_req(&net, &mut request).should_block);

    let net = engine(&["||example.com^$document"]);
    let mut request = get("https://example.com/");
    request.set_header("Sec-Fetch-Dest", "document");
    request.set_header("Sec-Fetch-User", "?1");
    assert!(applied_req(&net, &mut request).should_block);
}

// ---------- content type 类 ----------

#[test]
fn content_type_script_matches_script_only() {
    let net = engine(&["||example.com^$script"]);
    let mut request = get("https://example.com/a");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(applied_req(&net, &mut request).should_block);

    let mut request = get("https://example.com/a");
    request.set_header("Sec-Fetch-Dest", "image");
    assert!(!applied_req(&net, &mut request).should_block);
}

#[test]
fn content_type_image_matches_image_only() {
    let net = engine(&["||example.com^$image"]);
    let mut request = get("https://example.com/p.png");
    request.set_header("Sec-Fetch-Dest", "image");
    assert!(applied_req(&net, &mut request).should_block);

    let mut request = get("https://example.com/p.js");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(!applied_req(&net, &mut request).should_block);
}

#[test]
fn content_type_xmlhttprequest_matches_fetch_dest_empty() {
    let net = engine(&["||example.com^$xmlhttprequest"]);
    // 浏览器对 XHR/fetch 发送 `Sec-Fetch-Dest: empty`。
    let mut request = get("https://example.com/api");
    request.set_header("Sec-Fetch-Dest", "empty");
    assert!(applied_req(&net, &mut request).should_block);

    let mut request = get("https://example.com/api");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(!applied_req(&net, &mut request).should_block);
}

#[test]
fn content_type_inverted_matches_everything_else() {
    let net = engine(&["||example.com^$~script"]);
    let mut request = get("https://example.com/a");
    request.set_header("Sec-Fetch-Dest", "image");
    assert!(applied_req(&net, &mut request).should_block);

    let mut request = get("https://example.com/a");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(!applied_req(&net, &mut request).should_block);
}

// ---------- $badfilter ----------

#[test]
fn badfilter_disables_target_rule() {
    let net = engine(&["||ads.example.net^", "||ads.example.net^$badfilter"]);
    assert!(blocked(&net, "https://ads.example.net/x"));
    assert_eq!(net.badfilter_count(), 1);

    let disabled = net.apply_badfilters();
    assert_eq!(disabled, 1);
    assert!(!blocked(&net, "https://ads.example.net/x"));
    assert_eq!(net.rule_count(), 0);
}

#[test]
fn badfilter_partial_domain_disables_for_that_document_only() {
    // 基本规则覆盖两个文档域；badfilter 只禁用 partner.example 这一个。
    let base = "||ads.example.net^$domain=partner.example|other.example";
    let badfilter = "||ads.example.net^$domain=partner.example,badfilter";
    let net = engine(&[base, badfilter]);
    net.apply_badfilters();

    // 文档域 = partner.example（badfilter 指定域）→ 禁用。
    let mut request = get("https://ads.example.net/x");
    request.set_header("Referer", "https://partner.example/page");
    assert!(!applied_req(&net, &mut request).should_block);

    // 文档域 = other.example → 规则照旧生效。
    let mut request = get("https://ads.example.net/x");
    request.set_header("Referer", "https://other.example/page");
    assert!(applied_req(&net, &mut request).should_block);
}

#[test]
fn badfilter_disables_exception_rule_too() {
    let net = engine(&[
        "||example.com^$script",
        "@@||example.com^$script",
        // 要禁用例外规则，badfilter 规则本身也必须带 `@@`（归一化文本带前缀）。
        "@@||example.com^$script,badfilter",
    ]);
    let mut request = get("https://example.com/app.js");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(!applied_req(&net, &mut request).should_block);

    let disabled = net.apply_badfilters();
    assert_eq!(disabled, 1, "只应禁用例外规则，主规则完好");
    // 例外没了 → 主规则重新生效。
    let mut request = get("https://example.com/app.js");
    request.set_header("Sec-Fetch-Dest", "script");
    assert!(applied_req(&net, &mut request).should_block);
}

// ---------- 去重 ----------

#[test]
fn dedup_counts_repeated_rule() {
    let net = engine(&["||dup.example.com^", "||dup.example.com^"]);
    assert_eq!(net.rule_count(), 1, "同文本规则只入树一次");
    assert_eq!(net.dedup(), 1, "重复计数应被 dedup 报告");
}

#[test]
fn coverage_dedup_drops_child_domain_under_parent() {
    let net = engine(&["||child.example.com^", "||example.com^"]);
    assert_eq!(net.rule_count(), 2);
    assert_eq!(net.dedup(), 1, "子域裸规则被父域裸规则覆盖");
    assert_eq!(net.rule_count(), 1);
    // 父域规则仍覆盖子域。
    assert!(blocked(&net, "https://child.example.com/x"));
}

// ============ docs/RULE_MATRIX.md 的 A / B / C 组逐项覆盖 ============

// ---------- A 组：模式语法 ----------

#[test]
fn matrix_a2_domain_anchor_matches_subdomain() {
    let net = engine(&["||example.com^"]);
    assert!(blocked(&net, "https://sub.example.com/x"));
}

#[test]
fn matrix_a3_domain_anchor_rejects_unrelated_host() {
    let net = engine(&["||example.com^"]);
    assert!(!blocked(&net, "https://notexample.com/"));
}

#[test]
fn matrix_a4_domain_anchor_requires_host_tail_boundary() {
    let net = engine(&["||example.com^"]);
    // `.` 不是分隔符：`example.com.evil.test` 的域尾不对齐。
    assert!(!blocked(&net, "https://example.com.evil.test/"));
}

#[test]
fn matrix_a6_start_anchor_not_matched_inside_query() {
    let net = engine(&["|https://example.com/ad"]);
    assert!(!blocked(&net, "https://x.test/?u=https://example.com/ad"));
}

#[test]
fn matrix_a9_wildcard_between_domain_and_path() {
    let net = engine(&["||example.com/*/ads/*"]);
    assert!(blocked(&net, "https://example.com/a/ads/b.png"));
    assert!(!blocked(&net, "https://example.com/a/img/b.png"));
}

#[test]
fn matrix_a10_separator_token_matches_slash() {
    let net = engine(&["example.com^ads"]);
    assert!(blocked(&net, "https://example.com/ads/x"));
}

#[test]
fn matrix_a11_separator_token_does_not_match_letter() {
    let net = engine(&["example.com^ads"]);
    assert!(!blocked(&net, "https://example.comads/x"));
}

#[test]
fn matrix_a18_filter_list_comments_are_skipped() {
    let net = engine(&["! comment", "[Adblock Plus 2.0]", "# comment"]);
    assert_eq!(net.rule_count(), 0, "注释/列表头不得产生规则");
    assert!(!blocked(&net, "https://example.com/"));
}

#[test]
fn matrix_a19_generic_empty_pattern_with_third_party() {
    let net = engine(&["$third-party"]);
    assert_eq!(net.rule_count(), 1);

    let mut request = get("https://cdn.test/lib.js");
    request.set_header("Referer", "https://publisher.test/page");
    assert!(applied_req(&net, &mut request).should_block, "generic 桶应命中");

    let mut request = get("https://publisher.test/a.js");
    request.set_header("Referer", "https://publisher.test/page");
    assert!(!applied_req(&net, &mut request).should_block);
}

#[test]
fn matrix_a20_domain_boundary_in_middle_is_rejected() {
    let net = Arc::new(NetworkRules::new());
    let err = net.parse_rule("||ex||ample.com", None).unwrap_err();
    assert!(
        err.to_string().contains("must be at the start"),
        "`||` 出现在中间应显式报错: {err}"
    );
}

// ---------- B 组：修饰符 ----------

#[test]
fn matrix_b4_content_type_from_request_type_fallback() {
    // RULE_MATRIX B4：无 Sec-Fetch-Dest 时按 ReqInfo.req_type（由代理层从 Accept/
    // URL 推断）判内容类型。
    let net = engine(&["||x.test^$script"]);
    let mut request = get("https://x.test/a.js");
    request.req_type = RequestType::Script;
    assert!(applied_req(&net, &mut request).should_block);
}

#[test]
fn matrix_b5_content_type_mismatch_passes() {
    let net = engine(&["||x.test^$image"]);
    let mut request = get("https://x.test/a.js");
    request.req_type = RequestType::Script;
    assert!(!applied_req(&net, &mut request).should_block);
}

#[test]
fn matrix_b9_domain_modifier_supports_exclusion_entry() {
    // RULE_MATRIX B9：`$domain=a.test|~b.a.test` 从 b.a.test 发起不命中。
    let net = engine(&["||x.test^$domain=a.test|~b.a.test"]);
    let mut request = get("https://x.test/ad.js");
    request.set_header("Referer", "https://b.a.test/page");
    assert!(!applied_req(&net, &mut request).should_block);

    let mut request = get("https://x.test/ad.js");
    request.set_header("Referer", "https://c.a.test/page");
    assert!(applied_req(&net, &mut request).should_block);
}

#[test]
fn matrix_b12_header_condition_with_exact_value() {
    // `$header=X-Test:1` 是条件；用 Rule 级判定（没有动作时 applied 恒空）。
    let rule = Rule::parse("||x.test^$header=X-Test:1", None).unwrap();
    let mut res = response("text/html");
    res.set_header("X-Test", "1");
    assert!(rule.should_match_res(&res));

    let mut res = response("text/html");
    res.set_header("X-Test", "2");
    assert!(!rule.should_match_res(&res));
}

#[test]
fn matrix_b13_removeheader_deletes_set_cookie() {
    let net = engine(&["||x.test^$removeheader=Set-Cookie"]);
    let request = get("https://x.test/page");
    let mut res = response("text/html");
    res.set_header("Set-Cookie", "a=1");
    let applied = applied_res(&net, &request, &mut res);
    assert_eq!(applied.len(), 1);
    assert!(res.header("Set-Cookie").is_none());
}

#[test]
fn matrix_b15_bare_removeparam_drops_entire_query() {
    let net = engine(&["||x.test^$removeparam"]);
    let mut request = get("https://x.test/p?a=1&b=2");
    let result = applied_req(&net, &mut request);
    assert_eq!(result.applied.len(), 1);
    assert_eq!(result.redirect_url.as_deref(), Some("https://x.test/p"));
}

#[test]
fn matrix_b16_jsonprune_relative_path_without_dollar() {
    let net = engine(&["||x.test^$jsonprune=.a"]);
    let request = get("https://x.test/api");
    let mut res = response("application/json");
    res.body = br#"{"a":1,"b":2}"#.to_vec();
    let applied = applied_res(&net, &request, &mut res);
    assert_eq!(applied.len(), 1);
    assert_eq!(body_text(&res), r#"{"b":2}"#);
}

#[test]
fn matrix_b17_scramblejs_rewrites_identifier() {
    let net = engine(&["||x.test^$scramblejs=tracker"]);
    let request = get("https://x.test/app.js");
    let mut res = response("text/javascript");
    res.body = b"var tracker = 1;".to_vec();
    let applied = applied_res(&net, &request, &mut res);
    assert_eq!(applied.len(), 1);
    assert!(!body_text(&res).contains("tracker"), "标识符应被替换");
}

#[test]
fn matrix_b18_remove_js_constant_rewrites_js() {
    let net = engine(&["||x.test^$remove-js-constant=dbg"]);
    let request = get("https://x.test/app.js");
    let mut res = response("text/javascript");
    res.body = b"var dbg = {a: 1};\nvar keep = 2;".to_vec();
    let applied = applied_res(&net, &request, &mut res);
    assert_eq!(applied.len(), 1);
    assert_ne!(body_text(&res), "var dbg = {a: 1};\nvar keep = 2;");
    assert!(body_text(&res).contains("keep"), "其它语句必须保留");
}

#[test]
fn matrix_b20_bare_cookie_strips_all_cookies() {
    let net = engine(&["||x.test^$cookie"]);
    let mut request = get("https://x.test/page");
    request.set_header("Cookie", "a=1; b=2");
    let result = applied_req(&net, &mut request);
    assert_eq!(result.applied.len(), 1);
    assert!(request.header("Cookie").is_none(), "全部 cookie 应被剥掉");
}

#[test]
fn matrix_b24_denyallow_exempts_target_host() {
    let net = engine(&["||x.test^$denyallow=x.test"]);
    assert!(!blocked(&net, "https://x.test/ad.js"));

    let net = engine(&["||x.test^$denyallow=other.test"]);
    assert!(blocked(&net, "https://x.test/ad.js"));
}

#[test]
fn matrix_b27_unknown_modifier_is_parse_error() {
    let net = Arc::new(NetworkRules::new());
    let err = net.parse_rule("||x.test^$未知修饰符", None).unwrap_err();
    assert!(err.to_string().contains("unknown modifier"), "{err}");
}

#[test]
fn matrix_b28_empty_modifier_is_parse_error() {
    let net = Arc::new(NetworkRules::new());
    let err = net.parse_rule("||x.test^$", None).unwrap_err();
    assert!(err.to_string().contains("empty modifier"), "{err}");
}

#[test]
fn matrix_b29_underscore_is_noop_and_rule_stays_valid() {
    let net = engine(&["||x.test^$_"]);
    assert_eq!(net.rule_count(), 1);
    assert!(blocked(&net, "https://x.test/ad.js"));
}

// ---------- C 组：例外/取消 ----------

#[test]
fn matrix_c2_document_exception_cancels_everything_on_matched_request() {
    let net = engine(&["||x.test^", "@@||x.test^$document"]);
    // 上游真源 `networkrules_test.go:317-336`：「document exception cancels all primary」
    // 用 document 导航请求；例外**先按请求匹配**（contenttype 位掩码 + 条件），命中后
    // `Cancels` 才只比 Action/Query（exceptionrule.go:9-46）。所以"与请求类型无关"
    // 是错的：上游 `networkrules_test.go:851-856`（documentExceptionRules 用例）
    // 明确 script 子资源上 document 例外不匹配 ⇒ 主规则照拦（wantBlock:true）。
    let mut doc = ReqInfo::get("https://x.test/page");
    doc.set_header("Sec-Fetch-Dest", "document");
    doc.set_header("Sec-Fetch-User", "?1");
    assert!(
        !net.modify_req(&mut doc).should_block,
        "document 导航上 $document 例外必须取消主规则"
    );
    assert!(
        blocked(&net, "https://x.test/ad.js"),
        "$document 例外不匹配 script 子资源 ⇒ 主规则仍然拦截（上游 networkrules_test.go:851-856）"
    );
}

#[test]
fn matrix_c3_exception_parse_failure_does_not_affect_main_rule() {
    let net = engine(&["||x.test^"]);
    let err = net.parse_rule("@@/[/$script", None).unwrap_err();
    assert!(err.to_string().to_lowercase().contains("regexp"), "{err}");
    assert!(blocked(&net, "https://x.test/ad.js"));
    assert_eq!(net.rule_count(), 1);
}
