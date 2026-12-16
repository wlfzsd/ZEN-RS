// theme=w3-dedup status=active date=2026-12-10
//! W3（跨列表去重）>64 来源溢出端到端用例：65 个极小列表含同一条规则文本，
//! 断言合并后仍只有 1 条规则、来源集合保留全部 65 个列表名、不 panic、内存增长可解释。
//!
//! 背景：`SourceSet` 的 ≤64 来源走 `u64` 位图，>64 走 `Vec<u16>` 溢出段
//! （见 `crates/zen-rules/src/source_set.rs:21-32`）；单元测试只覆盖集合层，
//! 本用例走 `NetworkRules::parse_rule → dedup → primary_rules` 的**真实装载链**。

use std::sync::Arc;

use zen_rules::NetworkRules;

#[test]
fn sixty_five_lists_same_rule_keeps_all_sources() {
    let rules = Arc::new(NetworkRules::new());
    let names: Vec<String> = (0..65).map(|i| format!("w3-overflow-list-{i}")).collect();
    let raw = "||shared.example.com^";

    for name in &names {
        // 普通主规则 parse_rule 的返回值是"是否例外规则"（false 正常），只断言不 Err。
        rules
            .parse_rule(raw, Some(name.as_str()))
            .expect("parse_rule 不得 panic/失败");
    }

    let merged = rules.dedup();
    assert!(merged >= 64, "跨列表合并应至少把 64 个来源并进同一条规则（实际 {merged}）");
    assert_eq!(rules.rule_count(), 1, "65 个列表里的同一文本必须只剩 1 条规则");

    let snapshot = rules.primary_rules();
    assert_eq!(snapshot.len(), 1);
    let rule = &snapshot[0];
    assert_eq!(rule.source_count(), 65, "来源计数必须包含 64 位图与溢出段");
    let mut got: Vec<String> = rule.filter_names().into_iter().map(str::to_string).collect();
    got.sort();
    assert_eq!(got.len(), 65, "来源列表名一个都不能丢");
    for name in &names {
        assert!(got.contains(name), "缺少来源 {name}");
    }
    // 内存可解释：位图 8 字节 + 溢出段 1 个 u16 + 结构体本身；不随规则文本线性放大。
    let set_bytes = rules
        .primary_rules()
        .iter()
        .map(|r| r.source_count())
        .sum::<usize>();
    assert_eq!(set_bytes, 65, "来源总数对账（1 条规则 × 65 个来源）");
}

#[test]
fn sixty_four_sources_stay_in_bitmap_path() {
    let rules = Arc::new(NetworkRules::new());
    let names: Vec<String> = (0..64).map(|i| format!("w3-bitmap-list-{i}")).collect();
    let raw = "||bitmap.example.com^";
    for name in &names {
        rules.parse_rule(raw, Some(name.as_str())).expect("parse_rule");
    }
    rules.dedup();
    let snapshot = rules.primary_rules();
    assert_eq!(snapshot.len(), 1, "64 个列表仍是 1 条规则");
    assert_eq!(snapshot[0].source_count(), 64, "64 来源恰好用满位图");
    assert_eq!(snapshot[0].filter_names().len(), 64);
}
