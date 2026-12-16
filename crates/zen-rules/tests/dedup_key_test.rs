// theme=w3-dedup status=active date=2026-12-10
//! W3 跨列表去重键（`规范化规则文本 + 修饰符`）语义测试。
//!
//! 目的：在**不改 Rule::eq/hash** 的前提下先把"键"钉死，并用反例测试证明
//! "规范化不会把不同语义的规则合并"（lead 解禁硬条件③）。

use zen_rules::Rule;

fn key_eq(a: &str, b: &str, fa: Option<&str>, fb: Option<&str>) -> bool {
    let ra = Rule::parse(a, fa).unwrap_or_else(|e| panic!("parse {a:?}: {e}"));
    let rb = Rule::parse(b, fb).unwrap_or_else(|e| panic!("parse {b:?}: {e}"));
    ra.same_dedup_key(&rb)
}

#[test]
fn default_rule_folds_ascii_case() {
    // 默认匹配大小写不敏感 ⇒ 大写模式与大写模式归一后可合并。
    assert!(key_eq("||EXAMPLE.COM^$third-party", "||example.com^$third-party", Some("A"), Some("B")));
}

#[test]
fn match_case_is_never_folded() {
    // `$match-case` 是大小写敏感的：两个不同大小写的规则语义不同，必须不合并。
    assert!(!key_eq("||ABC.com^$match-case", "||abc.com^$match-case", Some("A"), Some("A")));
}

#[test]
fn regex_rule_is_never_folded() {
    // 正则规则不折叠（fancy-regex 默认是否大小写敏感由实现决定，保守按原文）。
    assert!(!key_eq("/ABC/", "/abc/", Some("A"), Some("A")));
}

#[test]
fn modifier_value_case_is_preserved() {
    // 修饰符区的值（`$replace=/A/B/`）大小写敏感 ⇒ 不得归一。
    assert!(!key_eq("||a.com^$replace=/A/B/", "||a.com^$replace=/a/b/", Some("A"), Some("A")));
}

#[test]
fn non_ascii_case_is_not_folded() {
    // 非 ASCII 大小写（Ü/ü）不归一：避免不同代码页/Unicode 大小写折叠差异造成误合并。
    assert!(!key_eq("||CAFÉ.com^", "||café.com^", Some("A"), Some("A")));
}

#[test]
fn different_modifiers_are_not_merged() {
    assert!(!key_eq("||a.com^", "||a.com^$script", Some("A"), Some("A")));
}

#[test]
fn same_text_different_filter_shares_key() {
    // 键忽略来源列表（W3 的核心前提）；但 `Rule::eq` 仍按 filter 区分（阶段2 才改）。
    let a = Rule::parse("||a.com^", Some("A")).unwrap();
    let b = Rule::parse("||a.com^", Some("B")).unwrap();
    assert!(a.same_dedup_key(&b));
    // 阶段2（2026-12-10）：`Rule::eq` 已换到新键 ⇒ 同文本跨列表被视为同一逻辑规则。
    assert_eq!(a, b, "阶段2：身份忽略来源列表，来源差异由 SourceSet 记录");
}

#[test]
fn hash_matches_key_equality() {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let a = Rule::parse("||EXAMPLE.COM^$third-party", Some("A")).unwrap();
    let b = Rule::parse("||example.com^$third-party", Some("B")).unwrap();
    assert!(a.same_dedup_key(&b));

    let mut ha = DefaultHasher::new();
    a.hash_dedup_key(&mut ha);
    let mut hb = DefaultHasher::new();
    b.hash_dedup_key(&mut hb);
    assert_eq!(ha.finish(), hb.finish(), "相等键必须同哈希");

    // 反例：match-case 与默认规则即便文本同形也不得同键/同哈希。
    let c = Rule::parse("||example.com^", Some("A")).unwrap();
    let d = Rule::parse("||example.com^$match-case", Some("A")).unwrap();
    assert!(!c.same_dedup_key(&d));
}
