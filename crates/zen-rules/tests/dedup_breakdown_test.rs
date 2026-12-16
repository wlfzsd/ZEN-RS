// theme=w3-dedup status=active date=2026-12-10
//! W3 第 4 类拆账（`DedupBreakdown`）等式单测：`removed` 总数 == 三类之和，
//! 且 `badfilter_disabled` 与 `apply_badfilters()` 返回值一致。
//!
//! 背景：lead 2026-12-10 批准在 `networkrules.rs` 加**只读**聚合方法拆"列表内重复"这第 4 类，
//! 硬约束是不改任何判定路径，并用一条单测证明"加了它之后 removed 总数与各类之和仍相等"。

use std::sync::Arc;

use zen_rules::NetworkRules;

#[test]
fn breakdown_matches_removed_total_and_badfilter_count() {
    let rules = Arc::new(NetworkRules::new());

    // 列表 A：一条规则写两遍 ⇒ 列表内重复（store 的 duplicate 计数）。
    rules
        .parse_rule("||dup.example.com^", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("||dup.example.com^", Some("list-a"))
        .expect("parse");

    // 列表 B/C：同一条文本跨两个列表 ⇒ 跨列表折叠 1 次。
    rules
        .parse_rule("||cross.example.com^", Some("list-b"))
        .expect("parse");
    rules
        .parse_rule("||cross.example.com^", Some("list-c"))
        .expect("parse");

    // badfilter：先装被禁用的规则，再装 `$badfilter` 声明 ⇒ apply_badfilters 摘除。
    rules
        .parse_rule("||bf.example.com^", Some("list-d"))
        .expect("parse");
    rules
        .parse_rule("||bf.example.com^$badfilter", Some("list-d"))
        .expect("parse");

    // 覆盖去重：主规则 + 同域名的 `@@` 例外（覆盖去重会摘掉冗余的一条）。
    rules
        .parse_rule("||cover.example.com^", Some("list-e"))
        .expect("parse");
    rules
        .parse_rule("@@||cover.example.com^", Some("list-e"))
        .expect("parse");

    // 冻结前：拆账快照必须为 None（只读访问器不提前结算）。
    assert!(rules.dedup_breakdown().is_none(), "dedup 前不应有拆账快照");

    let badfilter_disabled = rules.apply_badfilters();
    let removed = rules.dedup();

    let breakdown = rules.dedup_breakdown().expect("dedup 后必须有拆账快照");
    assert_eq!(
        breakdown.removed_total(),
        removed,
        "三类之和（跨列表折叠＋列表内重复＋覆盖去重）必须等于 dedup() 返回值；breakdown={breakdown:?} removed={removed}"
    );
    assert_eq!(
        breakdown.badfilter_disabled, badfilter_disabled,
        "badfilter 禁用数必须与 apply_badfilters() 返回值一致"
    );
    assert_eq!(
        rules.duplicate_count(),
        breakdown.line_duplicate_merged,
        "只读 accessor 与快照的列表内重复数必须同口径"
    );
    // 用例本身要至少覆盖到三类中的两类，避免"全 0 等式"空转。
    assert!(breakdown.cross_list_merged >= 1, "跨列表折叠应 ≥1：{breakdown:?}");
    assert!(
        breakdown.line_duplicate_merged >= 1,
        "列表内重复应 ≥1：{breakdown:?}"
    );
    assert!(
        breakdown.badfilter_disabled >= 1,
        "badfilter 禁用应 ≥1：{breakdown:?}"
    );
    // dup 合并 1 条、cross 合并 1 条、badfilter 摘 1 条、cover 主规则 + @@ 例外各自保留。
    assert!(
        rules.rule_count() >= 3,
        "最少应剩 dup/cross/cover 三条以上，实际 {}",
        rules.rule_count()
    );
}

#[test]
fn breakdown_is_none_before_freeze_and_duplicate_count_reads_live_state() {
    let rules = Arc::new(NetworkRules::new());
    rules
        .parse_rule("||live.example.com^", Some("list-x"))
        .expect("parse");
    rules
        .parse_rule("||live.example.com^", Some("list-x"))
        .expect("parse");
    assert!(rules.dedup_breakdown().is_none());
    assert_eq!(
        rules.duplicate_count(),
        1,
        "未冻结时 accessor 走 store 的只读计数（与 take 口径一致）"
    );
}
