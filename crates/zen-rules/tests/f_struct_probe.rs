// theme=bench status=oneoff date=2026-12-16
//! 原逻辑存证探针（F：`retain_by_identity` 延迟树剪枝）：对照 eager 剪枝（基线
//! `c438074`）与延迟剪枝（工作树 B+F）在 freeze 前/后 `store_stats()` 的结构计数
//! （nodes / edges / prefix_bytes / leaf_lists / leaf_values）。
//!
//! 运行：`cargo test --release -p zen-rules --test f_struct_probe -- --nocapture --test-threads=1`
//! 输出行以 `F_STRUCT` 开头，便于 base/new 对拍。探针不改行为，仅打印。

use zen_rules::NetworkRules;

fn parse_all(rules: &NetworkRules, lines: &[&str]) {
    for line in lines {
        rules.parse_rule(line, Some("list-a")).expect("parse");
    }
}

fn stats_line(tag: &str, rules: &NetworkRules) {
    let (primary, exceptions) = rules.store_stats();
    println!(
        "F_STRUCT {tag} primary={{nodes={} edges={} prefix_bytes={} prefix_tokens={} leaf_lists={} leaf_values={} frozen={}}} exceptions={{nodes={} edges={} prefix_bytes={} leaf_lists={} leaf_values={} frozen={}}} rule_count={} duplicate_count={}",
        primary.nodes,
        primary.edges,
        primary.prefix_bytes,
        primary.prefix_tokens,
        primary.leaf_lists,
        primary.leaf_values,
        primary.frozen_arena,
        exceptions.nodes,
        exceptions.edges,
        exceptions.prefix_bytes,
        exceptions.leaf_lists,
        exceptions.leaf_values,
        exceptions.frozen_arena,
        rules.rule_count(),
        rules.duplicate_count(),
    );
}

#[test]
fn f_struct_probe() {
    // S1: 仅 badfilter 摘 1 条（freeze 前不读 store_stats，直接 dedup 触发 freeze）。
    {
        let rules = NetworkRules::new();
        parse_all(
            &rules,
            &["||bf.test^", "||keep.test^", "||bf.test^$badfilter"],
        );
        let disabled = rules.apply_badfilters();
        let removed = rules.dedup();
        println!(
            "F_STRUCT S1_badfilter_only disabled={disabled} dedup_removed={removed}"
        );
        stats_line("S1_badfilter_only post", &rules);
    }

    // S2: 仅覆盖去重摘 1 条（子域被父域覆盖）。
    {
        let rules = NetworkRules::new();
        parse_all(&rules, &["||child.example.com^", "||example.com^"]);
        let removed = rules.dedup();
        println!("F_STRUCT S2_coverage_only dedup_removed={removed}");
        stats_line("S2_coverage_only post", &rules);
    }

    // S3: badfilter 摘除 + retain 后直接插入（B 的 rebuild_seen + F 的 tree_keep 同场）。
    {
        let rules = NetworkRules::new();
        parse_all(&rules, &["||bf.test^", "||keep.test^", "||bf.test^$badfilter"]);
        let disabled = rules.apply_badfilters();
        rules.parse_rule("||keep.test^", Some("list-b")).expect("parse");
        rules.parse_rule("||after.test^", Some("list-b")).expect("parse");
        let removed = rules.dedup();
        println!("F_STRUCT S3_badfilter_then_insert disabled={disabled} dedup_removed={removed}");
        stats_line("S3_badfilter_then_insert post", &rules);
    }

    // S4: badfilter 后、freeze 前读 store_stats（F 的 flush_pending_tree_prune 路径），再 freeze。
    {
        let rules = NetworkRules::new();
        parse_all(&rules, &["||bf.test^", "||keep.test^", "||bf.test^$badfilter"]);
        let disabled = rules.apply_badfilters();
        print!("F_STRUCT S4_prefreeze_stats disabled={disabled} ");
        stats_line("pre", &rules);
        let removed = rules.dedup();
        println!("F_STRUCT S4_prefreeze_stats dedup_removed={removed}");
        stats_line("S4_prefreeze_stats post", &rules);
    }

    // S5: 装饰性不在场：只有 dedup 覆盖剪枝 + freeze 前读 store_stats（此时没有 pending 剪枝）。
    {
        let rules = NetworkRules::new();
        parse_all(&rules, &["||child.example.com^", "||example.com^"]);
        print!("F_STRUCT S5_coverage_prefreeze_stats ");
        stats_line("pre", &rules);
        let removed = rules.dedup();
        println!("F_STRUCT S5_coverage_prefreeze_stats dedup_removed={removed}");
        stats_line("S5_coverage_prefreeze_stats post", &rules);
    }
}
