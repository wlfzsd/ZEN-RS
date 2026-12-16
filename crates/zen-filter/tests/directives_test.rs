//! `!#include` / `!#if` 指令测试（对照 Go `internal/filter/directives_test.go` 与 `filter_test.go`）。

use std::collections::{HashMap, HashSet};
use url::Url;
use zen_filter::{
    eval_condition, expand_includes_sync, resolve_include, scan_stream, DirectiveState,
};

/// 按 Go 测试的方式跑一遍状态机：逐行 trim → skip_line → 收集未跳过的行。
fn run_directives(list: &str) -> (Vec<String>, bool, usize) {
    let mut state = DirectiveState::new();
    let mut kept = Vec::new();
    let mut had_error = false;
    for line in list.split('\n') {
        let line = line.trim();
        let (skip, err) = state.skip_line(line);
        had_error |= err.is_some();
        if !skip {
            kept.push(line.to_string());
        }
    }
    (kept, had_error, state.open_blocks())
}

// Go `TestEvalCondition`（directives_test.go:9-51）。
#[test]
fn eval_condition_matches_go_semantics() {
    let cases: &[(&str, bool)] = &[
        (" adguard", true),
        (" !adguard", false),
        (" (adguard && adguard_app_ios)", false),
        (" ext_abp", false),
        (" !ext_abp", true),
        (" !!ext_abp", false),
        (
            " (adguard_ext_safari || adguard_app_ios || adguard_ext_android_cb)",
            false,
        ),
        (" (!adguard_app_windows && !adguard_app_mac)", true),
        (" !a || b && c", true),
        (" !a && b || !c", true),
        (" !(a || b)", true),
        (" a || b", false),
        ("(!ext_ublock)", true),
        (" ext_2x", false),
        ("\t(ext_abp ||\tadguard)", true),
    ];
    for (expr, want) in cases {
        assert_eq!(eval_condition(expr).unwrap(), *want, "expr={expr:?}");
    }

    let errors: Vec<String> = vec![
        "".to_string(),
        " (a".to_string(),
        " a)".to_string(),
        " a & b".to_string(),
        " a || ".to_string(),
        " !".to_string(),
        format!(" {}a", "!".repeat(zen_filter::MAX_CONDITION_DEPTH + 1)),
    ];
    for expr in &errors {
        assert!(
            eval_condition(expr).is_err(),
            "expr={expr:?} should be a syntax error"
        );
    }
}

#[test]
fn true_block_with_else_keeps_only_kept_lines() {
    let (kept, err, open) = run_directives("!#if !ext_abp\nkept\n!#else\nskipped\n!#endif\nafter");
    assert_eq!(kept, vec!["kept", "after"]);
    assert!(!err);
    assert_eq!(open, 0);
}

#[test]
fn false_block_with_else_keeps_else_branch() {
    let (kept, err, open) = run_directives("!#if ext_abp\nskipped\n!#else\nkept\n!#endif\nafter");
    assert_eq!(kept, vec!["kept", "after"]);
    assert!(!err);
    assert_eq!(open, 0);
}

#[test]
fn nested_in_false_branch_stays_hidden() {
    // 内部 !#endif 只能关内层块，外层假块继续保持隐藏（Go directives_test.go:73-79）。
    let (kept, err, open) = run_directives(
        "!#if ext_abp\n!#if !ext_abp\nskipped 1\n!#endif\nskipped 2\n!#endif\nafter",
    );
    assert_eq!(kept, vec!["after"]);
    assert!(!err);
    assert_eq!(open, 0);
}

#[test]
fn nested_in_true_branch_and_else_under_inactive_parent() {
    let (kept, _, open) = run_directives(
        "!#if !ext_abp\n!#if ext_abp\nskipped\n!#else\nkept\n!#endif\n!#endif",
    );
    assert_eq!(kept, vec!["kept"]);
    assert_eq!(open, 0);

    let (kept, _, open) = run_directives(
        "!#if ext_abp\n!#if ext_abp\nskipped 1\n!#else\nskipped 2\n!#endif\n!#endif\nafter",
    );
    assert_eq!(kept, vec!["after"]);
    assert_eq!(open, 0);
}

#[test]
fn stray_else_and_endif_are_ignored() {
    let (kept, err, open) = run_directives("!#else\nkept 1\n!#endif\nkept 2");
    assert_eq!(kept, vec!["kept 1", "kept 2"]);
    assert!(!err);
    assert_eq!(open, 0);
}

#[test]
fn malformed_condition_skips_block_but_reports_error() {
    let (kept, err, open) = run_directives("!#if (ext_abp\nskipped\n!#endif\nafter");
    assert_eq!(kept, vec!["after"]);
    assert!(err, "malformed condition must be reported");
    assert_eq!(open, 0);

    let (kept, err, _) = run_directives("!#if !(ext_abp\nskipped\n!#else\nkept\n!#endif");
    assert_eq!(kept, vec!["kept"]);
    assert!(err);
}

#[test]
fn unclosed_blocks_are_counted() {
    let (kept, _, open) = run_directives("!#if ext_abp\nskipped 1\nskipped 2");
    assert!(kept.is_empty());
    assert_eq!(open, 1);

    let (kept, _, open) = run_directives("!#if adguard\nkept\n!#if ext_abp\nskipped");
    assert_eq!(kept, vec!["kept"]);
    assert_eq!(open, 2);
}

#[test]
fn non_directives_and_space_handling() {
    let (kept, _, _) = run_directives("!# if ext_abp\n!#iframe\n!+ PLATFORM(ios)\nkept");
    assert_eq!(
        kept,
        vec!["!# if ext_abp", "!#iframe", "!+ PLATFORM(ios)", "kept"]
    );

    // `!#if!ext_abp` 没有空格也成立（Go strings.CutPrefix 语义）。
    let (kept, _, _) = run_directives("!#if!ext_abp\nkept\n!#endif");
    assert_eq!(kept, vec!["kept"]);

    // `!#endif ! iOS only` 的尾巴不影响识别。
    let (kept, _, _) = run_directives("!#if ext_abp\nskipped\n!#endif ! iOS only\nafter");
    assert_eq!(kept, vec!["after"]);
}

#[test]
fn resolve_include_relative_and_same_origin() {
    let base = Url::parse("https://example.com/lists/root.txt").unwrap();
    assert_eq!(
        resolve_include(Some(&base), "child.txt").unwrap(),
        "https://example.com/lists/child.txt"
    );
    assert_eq!(
        resolve_include(Some(&base), "/other.txt").unwrap(),
        "https://example.com/other.txt"
    );
    // 同主机（含 scheme 变化）允许。
    assert_eq!(
        resolve_include(Some(&base), "https://example.com/abs.txt").unwrap(),
        "https://example.com/abs.txt"
    );
    assert_eq!(
        resolve_include(Some(&base), "http://example.com/abs.txt").unwrap(),
        "http://example.com/abs.txt"
    );
}

#[test]
fn resolve_include_rejects_cross_origin_and_empty() {
    let base = Url::parse("https://example.com/lists/root.txt").unwrap();
    assert!(resolve_include(Some(&base), "https://evil.example.org/x.txt").is_err());
    assert!(resolve_include(Some(&base), "https://example.com:8443/x.txt").is_err());
    assert!(resolve_include(Some(&base), "  ").is_err());
    assert!(resolve_include(None, "child.txt").is_err());
}

fn expand(
    root: &str,
    files: &[(&str, &str)],
) -> (
    Vec<zen_filter::ExpandedStream>,
    zen_filter::ExpansionReport,
    usize,
) {
    let map: HashMap<String, Vec<u8>> = files
        .iter()
        .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
        .collect();
    let fetched = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = fetched.clone();
    let (streams, report) = expand_includes_sync(root, move |url| {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        map.get(url)
            .cloned()
            .ok_or_else(|| format!("no such file: {url}"))
    });
    (
        streams,
        report,
        fetched.load(std::sync::atomic::Ordering::SeqCst),
    )
}

#[test]
fn include_expands_child_rules() {
    let (streams, report, fetched) = expand(
        "https://example.com/root.txt",
        &[
            (
                "https://example.com/root.txt",
                "||root-rule.com^\n!#include child.txt\n",
            ),
            (
                "https://example.com/child.txt",
                "||child-rule.com^\n",
            ),
        ],
    );

    assert_eq!(fetched, 2);
    assert_eq!(report.duplicates, 0);
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
    assert_eq!(streams.len(), 2);

    let all: Vec<&str> = streams
        .iter()
        .flat_map(|s| s.lines.iter().map(|l| l.text.as_str()))
        .collect();
    assert!(all.contains(&"||root-rule.com^"));
    assert!(all.contains(&"||child-rule.com^"));
}

#[test]
fn include_dedup_and_cycle_termination() {
    let (streams, report, fetched) = expand(
        "https://example.com/a.txt",
        &[
            (
                "https://example.com/a.txt",
                "!#include b.txt\n!#include b.txt\n",
            ),
            ("https://example.com/b.txt", "!#include a.txt\n||b.com^\n"),
        ],
    );
    assert_eq!(fetched, 2, "same URL must be fetched once");
    assert_eq!(streams.len(), 2);
    assert_eq!(report.duplicates, 2, "one dup include + one cycle back to a.txt");
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
}

#[test]
fn include_depth_limit_is_enforced() {
    // 链: /0.txt → /1.txt → ... → /21.txt；深度 21 超过 20。
    let mut files: Vec<(String, String)> = Vec::new();
    for i in 0..22 {
        let body = if i == 21 {
            "||leaf.com^\n".to_string()
        } else {
            format!("!#include /{}.txt\n", i + 1)
        };
        files.push((format!("https://example.com/{i}.txt"), body));
    }
    let dir: Vec<(&str, &str)> = files.iter().map(|(u, b)| (u.as_str(), b.as_str())).collect();
    let (streams, report, fetched) = expand("https://example.com/0.txt", &dir);

    assert!(report.too_deep.len() == 1, "too_deep={:?}", report.too_deep);
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
    assert_eq!(fetched, 21, "depth 0..=20 fetched, depth 21 rejected");
    assert_eq!(streams.len(), 21);
    let all: HashSet<&str> = streams
        .iter()
        .flat_map(|s| s.lines.iter().map(|l| l.text.as_str()))
        .collect();
    assert!(!all.contains("||leaf.com^"));
}

#[test]
fn if_endif_filters_includes_and_rules() {
    let (streams, report, fetched) = expand(
        "https://example.com/root.txt",
        &[
            (
                "https://example.com/root.txt",
                "!#if ext_safari\n!#include hidden.txt\nhidden-rule\n!#else\n!#include visible.txt\n!#endif\n",
            ),
            ("https://example.com/visible.txt", "||visible.com^\n"),
            ("https://example.com/hidden.txt", "||hidden.com^\n"),
        ],
    );

    assert_eq!(fetched, 2, "include inside skipped branch must not be fetched");
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
    let all: HashSet<&str> = streams
        .iter()
        .flat_map(|s| s.lines.iter().map(|l| l.text.as_str()))
        .collect();
    assert!(all.contains("||visible.com^"));
    assert!(!all.contains("hidden-rule"));
    assert!(!all.contains("||hidden.com^"));
}

#[test]
fn scan_stream_reports_line_numbers_and_comment_filtering() {
    let text = "! Title: demo\n[Adblock Plus 2.0]\n\n# comment\n##.generic\n||ads.com^\n";
    let scan = scan_stream(text, None);
    let lines: Vec<(&str, usize)> = scan
        .kept
        .iter()
        .map(|l| (l.text.as_str(), l.line_no))
        .collect();
    assert_eq!(lines, vec![("##.generic", 5), ("||ads.com^", 6)]);
    assert!(!scan.oversized);
}

#[test]
fn scan_stream_stops_at_oversized_line() {
    let big = "a".repeat(zen_filter::MAX_RULE_LENGTH + 1);
    let text = format!("||before.com^\n{big}\n||after.com^\n");
    let scan = scan_stream(&text, None);
    assert!(scan.oversized);
    let texts: Vec<&str> = scan.kept.iter().map(|l| l.text.as_str()).collect();
    assert_eq!(texts, vec!["||before.com^"], "rest of list must be skipped");
}

#[test]
fn skip_line_does_not_swallow_plain_comments() {
    // 普通注释/列表头不是指令，状态机不跳它们；由 scan_stream 的注释过滤负责。
    let mut state = DirectiveState::new();
    for line in ["! comment", "[Adblock Plus 2.0]", "# plain"] {
        let (skip, err) = state.skip_line(line);
        assert!(!skip, "line {line:?} should not be skipped by directives");
        assert!(err.is_none());
    }
}
