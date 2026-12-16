//! 边查找索引化（2026-12-11，S2 有界扫描改造）配套的三条常驻面：
//! ① 失败路径（空规则集 / 同前缀不同后继 / 分隔符不满足 / 相对 URL 的既有 panic 契约）；
//! ② 边界输入（多字节主机、U+2028/U+2029/U+0085、百分号编码、IPv6、userinfo、10 万字节长 URL）；
//! ③ 共享状态消费者（真实门面 `Arc<NetworkRules>` + `ReqInfo::get` 的判定不变）。
//!
//! 走公开门面，和 zen-filter / zen-net 的真实调用路径一致；不直接碰 ruletree 内部 API。
//!
//! 两条如实说明：
//! - `0xFA..=0xFF` 的「转义对前缀」分支只能由非 UTF-8 字节 URL 触发，公开门面吃 `&str`
//!   时不可达，故此处不构造（树的等价性由 detail/verdict 哈希对拍覆盖）。
//! - `ReqInfo::get` 对相对 URL 是 **panic 契约**（`crates/zen-core/src/types.rs:140`
//!   `Url::parse(url).expect("valid url")`，上游保证绝对 URL），不是返回 Err——
//!   这里用 `catch_unwind` 把这个契约钉住，防止有人误以为边查找要负责容错。

use std::sync::Arc;

use zen_core::types::ReqInfo;
use zen_rules::NetworkRules;

fn engine(lines: &[&str]) -> Arc<NetworkRules> {
    let rules = Arc::new(NetworkRules::new());
    for line in lines {
        rules
            .parse_rule(line, Some("edge-index-boundary"))
            .unwrap_or_else(|err| panic!("解析失败 {line:?}: {err}"));
    }
    rules
}

fn blocked(net: &NetworkRules, url: &str) -> bool {
    let mut request = ReqInfo::get(url);
    net.modify_req(&mut request).should_block
}

/// 失败路径：没有任何规则命中时必须返回「不拦」；相对 URL 仍是上层契约里的 panic。
#[test]
fn miss_paths_return_false() {
    println!("MISS_OK");

    let empty = engine(&[]);
    for url in [
        "https://a.example.com/x",
        "https://例子.测试/路径",
        "http://example.com/",
    ] {
        assert!(!blocked(&empty, url), "空规则集不应拦截 {url:?}");
    }

    let net = engine(&["||ads.example.com^", "|https://exact.example/path|"]);
    // 同前缀不同后继 / 分隔符不满足 / 结尾锚点不满足 / 后缀相似但不同域
    for url in [
        "https://ads.example.com.evil.net/x",
        "https://notads.example.com/x",
        "https://exact.example/path/sub",
        "https://exact.example/other",
        "https://example.com/banner.js",
    ] {
        assert!(!blocked(&net, url), "不该命中 {url:?}");
    }

    // 契约钉住：相对 URL 在 types.rs:140 panic，不是静默不拦（上层负责绝对 URL）。
    let relative = std::panic::catch_unwind(|| ReqInfo::get("not-a-absolute-url"));
    assert!(relative.is_err(), "相对 URL 必须 panic（types.rs:140 的既有契约）");
}

/// 边界输入：多字节/行分隔符/编码/IPv6/超长 URL 全部安全，长 URL 仍能被规则命中。
#[test]
fn boundary_inputs_are_safe() {
    println!("BOUNDARY_OK");

    let net = engine(&["||example.com^"]);
    let odd = [
        "https://example.com/",
        "https://example.com/#frag",
        "https://example.com:8443/path?q=1#f",
        "https://example.com/?q=%00",
        "https://example.com/\u{2028}x\u{2029}y\u{0085}z",
        "https://u:p@example.com/x",
        "https://[::1]/x",
        "https://a/x",
    ];
    for url in odd {
        let _ = blocked(&net, url);
    }

    // 资源边界：10 万字节路径仍能命中（且不 panic）。
    let long = format!("https://example.com/{}", "a".repeat(100_000));
    assert!(blocked(&net, &long), "长 URL 应被 ||example.com^ 命中");
}

/// 共享状态消费者：修边查找前后，门面判定必须逐条一致。
#[test]
fn consumers_agree_with_optimized_index() {
    println!("CONSUMER_OK");

    let net = engine(&[
        "||ads.example.com^",
        "|https://exact.example/path|",
        "/banner/*/ad.js",
        "||api.example.org^v1^",
    ]);
    let cases: &[(&str, bool)] = &[
        ("https://ads.example.com/banner.js", true),
        ("http://ads.example.com", true),
        ("https://sub.ads.example.com/x", true),
        ("https://example.com/banner.js", false),
        ("https://exact.example/path", true),
        ("https://exact.example/path/sub", false),
        ("https://x.example/banner/anything/ad.js", true),
        ("https://x.example/img/ad.js", false),
        ("https://api.example.org/v1/x", true),
        ("https://api.example.org/v2/x", false),
    ];
    for (url, want) in cases {
        assert_eq!(blocked(&net, url), *want, "判定不一致 {url}");
    }
}