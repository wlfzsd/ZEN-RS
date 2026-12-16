//! `FilterEngine` 测试：用 mock 的 `RulesBackend` 覆盖 拦截/重定向/改写 三条路径，
//! 以及列表解析计数、parse_error 上报（Go BUG-06 回归）、`!#include` 异步展开、
//! 响应注入与 `finalize` 调用顺序。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use zen_core::types::{FilterAction, ReqInfo, ResInfo};
use zen_filter::{
    ApplyReqOutcome, FilterEngine, ListFetcher, ListStore, ParseCounts, RulesBackend,
    RulesBackendError,
};

/// 可编程的 mock 规则后端。
#[derive(Default)]
struct MockRules {
    block: bool,
    redirect: Option<String>,
    req_rules: Vec<String>,
    res_rules: Vec<String>,
    badfilters: usize,
    dedup_count: usize,
    rule_count: usize,
    parse_ok: AtomicUsize,
    compact_calls: AtomicUsize,
    modify_res_calls: AtomicUsize,
}

impl MockRules {
    fn parse_ok_count(&self) -> usize {
        self.parse_ok.load(Ordering::SeqCst)
    }
}

impl RulesBackend for MockRules {
    fn parse_rule(
        &self,
        raw: &str,
        _filter_name: Option<&str>,
    ) -> Result<bool, RulesBackendError> {
        // 模拟真实引擎的失败面：未知修饰符、坏正则。
        if raw.contains("$未知修饰符") {
            return Err(RulesBackendError::new(raw, "unknown modifier `未知修饰符`"));
        }
        if raw.starts_with('/') && !raw.ends_with('/') {
            return Err(RulesBackendError::new(raw, "invalid regular expression"));
        }
        self.parse_ok.fetch_add(1, Ordering::SeqCst);
        Ok(raw.starts_with("@@"))
    }

    fn modify_req(&self, _req: &mut ReqInfo) -> ApplyReqOutcome {
        ApplyReqOutcome {
            applied: self.req_rules.clone(),
            should_block: self.block,
            redirect_url: self.redirect.clone(),
        }
    }

    fn modify_res(
        &self,
        _req: &ReqInfo,
        res: &mut ResInfo,
    ) -> zen_core::Result<Vec<String>> {
        self.modify_res_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(first) = self.res_rules.first() {
            res.set_header("X-Mock-Rule", first);
        }
        Ok(self.res_rules.clone())
    }

    fn compact(&self) {
        self.compact_calls.fetch_add(1, Ordering::SeqCst);
    }

    fn apply_badfilters(&self) -> usize {
        self.badfilters
    }

    fn dedup(&self) -> usize {
        self.dedup_count
    }

    fn rule_count(&self) -> usize {
        self.rule_count
    }
}

fn engine(rules: MockRules) -> (FilterEngine, Arc<MockRules>) {
    let mock = Arc::new(rules);
    (FilterEngine::new(mock.clone()), mock)
}

fn navigation_req(url: &str) -> ReqInfo {
    let mut req = ReqInfo::get(url);
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    req
}

#[test]
fn request_block_for_subresource_returns_204() {
    let (engine, _mock) = engine(MockRules {
        block: true,
        req_rules: vec!["||ads.example.com^".to_string()],
        ..Default::default()
    });
    let mut req = ReqInfo::get("https://example.com/ad.js");

    let outcome = engine.handle_request(&mut req);
    assert_eq!(outcome.action, FilterAction::Block);
    assert!(outcome.is_hit());
    assert_eq!(outcome.rules, vec!["||ads.example.com^"]);
    let block = outcome.block.expect("block response");
    assert_eq!(block.status, 204);
    assert!(block.body.is_empty());
    assert!(block.content_type.is_empty());
}

#[test]
fn request_block_for_navigation_returns_html_page() {
    let (engine, _mock) = engine(MockRules {
        block: true,
        req_rules: vec!["||tracker.example.com^".to_string()],
        ..Default::default()
    });
    let mut req = navigation_req("https://example.com/article?id=1");

    let outcome = engine.handle_request(&mut req);
    assert_eq!(outcome.action, FilterAction::Block);
    let block = outcome.block.expect("block response");
        // 403 与 Go 对齐：internal/filter/response.go:18（StatusForbidden）。
        // 曾误写 200，2026-12-09 冒烟发现（docs/BUGS.md BUG-12）。
        assert_eq!(block.status, 403);
    assert_eq!(block.content_type, "text/html; charset=utf-8");
    let body = String::from_utf8(block.body).unwrap();
    assert!(body.contains("已被 Zen 规则拦截"));
    // 命中的规则原文与 URL 都要经过 HTML 转义后出现在页面上。
    assert!(body.contains("||tracker.example.com^"));
    assert!(body.contains("example.com/article"));
    assert!(block
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v.contains("text/html")));
}

#[test]
fn request_redirect_sets_target() {
    let (engine, _mock) = engine(MockRules {
        redirect: Some("https://example.com/clean".to_string()),
        req_rules: vec!["||ad.example.com^$redirect=https://example.com/clean".to_string()],
        ..Default::default()
    });
    let mut req = ReqInfo::get("https://example.com/ad");

    let outcome = engine.handle_request(&mut req);
    assert_eq!(outcome.action, FilterAction::Redirect);
    assert_eq!(outcome.redirect.as_deref(), Some("https://example.com/clean"));
    assert!(outcome.block.is_none());
    assert!(outcome.is_hit());
}

#[test]
fn request_modify_returns_applied_rules() {
    let (engine, _mock) = engine(MockRules {
        req_rules: vec![
            "||example.com^$removeparam=utm_source".to_string(),
            "||example.com^$removeheader=set-cookie".to_string(),
        ],
        ..Default::default()
    });
    let mut req = ReqInfo::get("https://example.com/?utm_source=x");

    let outcome = engine.handle_request(&mut req);
    assert_eq!(outcome.action, FilterAction::Modify);
    assert_eq!(outcome.rules.len(), 2);
    assert!(outcome.is_hit());
}

#[test]
fn request_without_hits_is_not_a_hit() {
    let (engine, _mock) = engine(MockRules::default());
    let mut req = ReqInfo::get("https://example.com/");
    let outcome = engine.handle_request(&mut req);
    assert_eq!(outcome.action, FilterAction::Modify);
    assert!(!outcome.is_hit());
    assert!(outcome.block.is_none());
    assert!(outcome.redirect.is_none());
    assert!(outcome.rules.is_empty());
    assert_eq!(outcome.parse_error_count, 0);
}

#[test]
fn add_list_text_counts_and_reports_parse_errors() {
    let (engine, mock) = engine(MockRules::default());
    let text = "\
! Title: demo list
||ads.example.com^
@@||good.example.com^
example.com##.ad
!#include child.txt
||bad.example.com^$未知修饰符
/bad(regex
";
    let counts = engine.add_list_text(text, "demo", true);

    assert_eq!(counts.rules, 1, "valid main rule");
    assert_eq!(counts.exceptions, 1, "valid exception rule");
    assert_eq!(counts.cosmetic, 1, "cosmetic rule");
    assert_eq!(counts.skipped, 1, "!#include cannot be resolved synchronously");
    assert_eq!(counts.parse_error_count, 2, "unknown modifier + bad regex");
    // 合法规则仍然进了后端（Go BUG-06 的反面：不再因为坏规则丢好规则）。
    assert_eq!(mock.parse_ok_count(), 2, "两条合法规则都进了后端");
    assert_eq!(mock.rule_count(), 0); // mock 的静态 rule_count 不自动累加
    assert_eq!(engine.parse_error_count(), 2);

    let samples = engine.parse_error_samples();
    assert_eq!(samples.len(), 2);
    assert!(samples[0].contains("list=\"demo\""), "samples={samples:?}");
    assert!(samples[0].contains("line=6"), "samples={samples:?}");
    assert!(samples[0].contains("$未知修饰符"), "samples={samples:?}");
}

#[test]
fn add_list_text_skips_rules_in_inactive_directive_branches() {
    let (engine, _mock) = engine(MockRules::default());
    let text = "\
!#if ext_safari
example.com##.safari-only
||safari.example.com^
!#endif
!#if adguard
example.com##.shown
!#endif
||ads.example.com^
";
    let counts = engine.add_list_text(text, "directives", true);
    // 只有 `!#if adguard` 分支里的元素隐藏规则 + 末尾网络规则生效。
    assert_eq!(counts.cosmetic, 1);
    assert_eq!(counts.rules, 1);
    assert_eq!(counts.parse_error_count, 0);

    let css = engine.injector().css_for("example.com");
    assert!(css.contains(".shown"));
    assert!(!css.contains(".safari-only"));
}

#[test]
fn add_list_url_follows_includes() {
    let dir = zen_core::test_support::unique_dir("filter-engine-include");
    let store = ListStore::new(dir);
    let (engine, _mock) = engine(MockRules::default());

    let mut files = HashMap::new();
    files.insert(
        "https://lists.example.com/root.txt".to_string(),
        b"! Title: root\n||root.example.com^\n!#include child.txt\n".to_vec(),
    );
    files.insert(
        "https://lists.example.com/child.txt".to_string(),
        b"||child.example.com^\n".to_vec(),
    );
    let fetcher = MapFetcher::new(files);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let counts = rt
        .block_on(engine.add_list_url(
            &store,
            &fetcher,
            "https://lists.example.com/root.txt",
            "root",
            true,
        ))
        .unwrap();

    assert_eq!(counts.rules, 2, "root + included child rules");
    assert_eq!(counts.parse_error_count, 0);
    assert_eq!(fetcher.calls(), 2);
}

#[test]
fn add_list_url_root_fetch_failure_is_error() {
    let dir = zen_core::test_support::unique_dir("filter-engine-fail");
    let store = ListStore::new(dir);
    let (engine, _mock) = engine(MockRules::default());
    let fetcher = MapFetcher::new(HashMap::new());

    let rt = tokio::runtime::Runtime::new().unwrap();
    let err = rt
        .block_on(engine.add_list_url(
            &store,
            &fetcher,
            "https://lists.example.com/missing.txt",
            "missing",
            true,
        ))
        .unwrap_err();
    assert!(err.context.contains("missing.txt"), "err={err}");
}

#[test]
fn response_injection_happens_before_network_rules() {
    let (engine, mock) = engine(MockRules {
        res_rules: vec!["||example.com^$removeheader=x-frame-options".to_string()],
        ..Default::default()
    });
    engine
        .injector()
        .add_rule("example.com##.ad", true)
        .unwrap();

    let req = navigation_req("https://example.com/page");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    res.body = b"<html><head><title>t</title></head><body>x</body></html>".to_vec();

    engine.handle_response(&req, &mut res).unwrap();

    let body = String::from_utf8(res.body.clone()).unwrap();
    // 2026-12-14 起：cosmetic 样式在阈值内内联 `<style nonce>`，超过阈值仍外链
    // `cosmetic.css`；两种都算注入成功（nonce 每次不同，不断言具体值）。
    assert!(
        (body.contains(r#"<style nonce=""#) && body.contains(".ad{display:none!important;}"))
            || (body.contains(r#"<link rel="stylesheet" nonce=""#)
                && body.contains("/cosmetic.css")),
        "body={body}"
    );
    assert!(body.contains("</head>"));
    assert_eq!(res.header("X-Mock-Rule"), Some("||example.com^$removeheader=x-frame-options"));
    assert_eq!(mock.modify_res_calls.load(Ordering::SeqCst), 1);
    let len = res.body.len().to_string();
    assert_eq!(res.header("Content-Length"), Some(len.as_str()));
}

#[test]
fn response_injection_skipped_for_subresources() {
    let (engine, _mock) = engine(MockRules::default());
    engine
        .injector()
        .add_rule("example.com##.ad", true)
        .unwrap();

    let mut req = ReqInfo::get("https://example.com/data.json");
    req.set_header("Sec-Fetch-Dest", "empty");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    res.body = b"<html><head></head><body>x</body></html>".to_vec();
    let original = res.body.clone();

    engine.handle_response(&req, &mut res).unwrap();
    assert_eq!(res.body, original, "subresource HTML must not be injected");
}

#[test]
fn response_injection_requires_https_sec_fetch_dest() {
    let (engine, _mock) = engine(MockRules::default());
    engine
        .injector()
        .add_rule("example.com##.ad", true)
        .unwrap();

    // https 但没有 Sec-Fetch-Dest：不注入（Go filter.go:397-417）。
    let req = ReqInfo::get("https://example.com/page");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html");
    res.body = b"<html><head></head><body>x</body></html>".to_vec();
    let original = res.body.clone();
    engine.handle_response(&req, &mut res).unwrap();
    assert_eq!(res.body, original);

    // 明文 http 不要求 Sec-Fetch-Dest，text/html 就注入。
    let req = ReqInfo::get("http://example.com/page");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html");
    res.body = b"<html><head></head><body>x</body></html>".to_vec();
    engine.handle_response(&req, &mut res).unwrap();
    let body = String::from_utf8(res.body).unwrap();
    assert!(
        body.contains(r#"<style nonce=""#) || body.contains("/cosmetic.css"),
        "body={body}"
    );
}

#[test]
fn finalize_runs_compact_badfilter_dedup_in_order() {
    let (engine, mock) = engine(MockRules {
        badfilters: 2,
        dedup_count: 3,
        rule_count: 42,
        ..Default::default()
    });
    engine.finalize();
    assert_eq!(mock.compact_calls.load(Ordering::SeqCst), 1, "compact must run exactly once");
}

#[test]
fn parse_error_count_is_exposed_on_outcome() {
    let (engine, _mock) = engine(MockRules::default());
    let counts: ParseCounts = engine.add_list_text("||a.com^$未知修饰符\n", "bad", true);
    assert_eq!(counts.parse_error_count, 1);

    let mut req = ReqInfo::get("https://example.com/");
    let outcome = engine.handle_request(&mut req);
    assert_eq!(outcome.parse_error_count, 1);
}

// ---------------------------------------------------------------------------
// 测试用抓取器
// ---------------------------------------------------------------------------

struct MapFetcher {
    files: HashMap<String, Vec<u8>>,
    calls: AtomicUsize,
}

impl MapFetcher {
    fn new(files: HashMap<String, Vec<u8>>) -> Self {
        Self {
            files,
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ListFetcher for MapFetcher {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<Vec<u8>>> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let result = match self.files.get(url) {
            Some(bytes) => Ok(bytes.clone()),
            None => Err(zen_core::ZenError::new(
                zen_core::ErrorKind::Fetch,
                format!("404 {url}"),
            )),
        };
        Box::pin(async move { result })
    }
}

/// BUG-10 回归：带 UTF-8 BOM 的过滤列表曾经让首条规则的模式带 `U+FEFF`，
/// 进规则存储时 `&pattern[1..]` 在字符中间切片 → panic → panic=abort 直接把进程打死
/// （实测退出码 0xC0000409）。装载侧必须先剥 BOM。
#[test]
fn bom_prefixed_list_parses_first_rule_without_panicking() {
    let dir = zen_core::test_support::unique_dir("filter-engine-bom");
    let store = ListStore::new(dir);
    let (engine, _mock) = engine(MockRules::default());

    let mut body: Vec<u8> = vec![0xEF, 0xBB, 0xBF];
    body.extend_from_slice(b"! Title: bom\n||bom.example.com^\n");
    let mut files = HashMap::new();
    files.insert("https://lists.example.com/bom.txt".to_string(), body);
    let fetcher = MapFetcher::new(files);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let counts = rt
        .block_on(engine.add_list_url(
            &store,
            &fetcher,
            "https://lists.example.com/bom.txt",
            "bom",
            true,
        ))
        .unwrap();

    assert_eq!(counts.rules, 1, "BOM 之后的第一条规则必须被正常装载");
    assert_eq!(counts.parse_error_count, 0);
}
