// theme=engine-memory status=active date=2026-12-16
//! 1b-B（2026-12-16）flat-first 装载路径的公开入口回归：跨列表暂存区启用时
//! `RuleStore` 先以 flat 态灌入（不建树），badfilter/coverage 在 `all` 列表上删除，
//! 幸存者由 `freeze()`/`ensure_tree()` 按装载序一次建树。
//!
//! 钉住的语义/反例（见 `final/engine_arch/FLATFIRST_DESIGN.md` §3.3–3.4）：
//! 1. 纯 flat 到 freeze：badfilter 摘除 + coverage 覆盖后，冻结叶值/视图/判定/首现序与 F 一致；
//! 2. 冻结前请求判定（`modify_req`）触发物化：被 badfilter 摘除的规则不得命中，幸存者命中；
//! 3. 冻结前诊断读（`store_stats`）触发物化：叶值=存活数，物化后 freeze 节点数不变；
//! 4. 冻结前响应判定（`may_modify_response` / `modify_res`）触发物化；
//! 5. 混合路径：flat 期直插（重复/新规则/`seen` 重建）+ coverage，物化前后两态各一组；
//! 6. 边界：全部主规则被摘除、空规则集；
//! 7. legacy（`ZEN_CROSS_LIST_DEDUP=0`）逐位不变（子进程隔离 env）。

use zen_core::types::{ReqInfo, ResInfo};
use zen_rules::NetworkRules;

fn blocked(net: &NetworkRules, url: &str) -> bool {
    let mut req = ReqInfo::get(url);
    net.modify_req(&mut req).should_block
}

/// 1：纯 flat → freeze；badfilter 摘除 + coverage 覆盖后的叶值/视图/判定/首现序。
#[test]
fn flat_initial_freeze_matches_survivors() {
    let rules = NetworkRules::new();
    for (line, list) in [
        ("||bf.test^", "list-a"),
        ("||keep.test^", "list-a"),
        ("||bf.test^$badfilter", "list-c"),
        ("||child.example.com^", "list-b"),
        ("||example.com^", "list-b"),
    ] {
        rules.parse_rule(line, Some(list)).expect("parse");
    }
    assert_eq!(rules.apply_badfilters(), 1, "badfilter 摘除 bf.test");
    // 不触发任何冻结前读：dedup 直接在 flat 态跑 coverage，再 freeze 一次建树。
    let removed = rules.dedup();
    assert_eq!(removed, 1, "coverage 摘除被父域覆盖的 child");
    assert_eq!(rules.rule_count(), 2, "bf 被 badfilter 摘除、child 被 coverage 覆盖 ⇒ keep+example");

    let (post, exc) = rules.store_stats();
    assert!(post.frozen_arena, "dedup 后已冻结");
    assert_eq!(post.leaf_values, 2, "冻结叶值=存活规则数");
    assert_eq!(exc.leaf_values, 0);

    assert!(!blocked(&rules, "https://bf.test/x"), "被禁规则不得命中");
    assert!(blocked(&rules, "https://keep.test/x"));
    assert!(blocked(&rules, "https://example.com/x"));
    assert!(blocked(&rules, "https://child.example.com/x"), "父域仍覆盖子域");
    assert!(!blocked(&rules, "https://missing.test/x"));

    let primary = rules.primary_rules();
    let mut raws: Vec<&str> = primary.iter().map(|r| r.raw()).collect();
    raws.sort_unstable();
    assert_eq!(raws, vec!["||example.com^", "||keep.test^"], "primary_rules 无被禁/被覆盖残留");

    let bd = rules.dedup_breakdown().expect("冻结后应有拆账");
    assert_eq!(bd.badfilter_disabled, 1);
    assert_eq!(bd.coverage_removed, 1);
}

/// 2：badfilter 后、freeze 前的 `modify_req` 触发物化；被禁规则不可命中。
#[test]
fn prefreeze_modify_req_materializes_tree_and_hides_removed() {
    let rules = NetworkRules::new();
    for line in ["||bf.test^", "||keep.test^", "||bf.test^$badfilter"] {
        rules.parse_rule(line, Some("list-a")).expect("parse");
    }
    assert_eq!(rules.apply_badfilters(), 1);
    assert_eq!(rules.rule_count(), 1, "all 立即收缩：仅 keep");

    // 首次冻结前请求判定：flat 态在此物化树（按当前幸存 all）。
    assert!(!blocked(&rules, "https://bf.test/x"), "物化后树不得含被禁规则");
    assert!(blocked(&rules, "https://keep.test/x"));
    assert!(!blocked(&rules, "https://other.test/x"));

    // 物化后 store_stats 精确（无退化），freeze 后叶值/节点数不变（同 F 路径口径）。
    let (pre, _) = rules.store_stats();
    assert!(!pre.frozen_arena, "尚未 freeze");
    assert_eq!(pre.leaf_values, 1);
    assert_eq!(rules.dedup(), 0);
    let (post, _) = rules.store_stats();
    assert!(post.frozen_arena);
    assert_eq!(post.leaf_values, 1);
    assert_eq!(post.nodes, pre.nodes, "物化后 freeze 不改变结构节点数");
    let primary = rules.primary_rules();
    let raws: Vec<&str> = primary.iter().map(|r| r.raw()).collect();
    assert_eq!(raws, vec!["||keep.test^"]);
}

/// 3：badfilter 后直接 `store_stats()`（不先走请求判定）→ `flush_pending_tree_prune` 物化；
/// 之后再 coverage retain（Built 态走 F `tree_keep`）复合生效。
#[test]
fn prefreeze_store_stats_materializes_then_second_retain_compounds() {
    let rules = NetworkRules::new();
    for (line, list) in [
        ("||bf.test^", "list-a"),
        ("||keep.test^", "list-a"),
        ("||example.com^", "list-a"),
        ("||sub.example.com^", "list-b"),
        ("||late.test^", "list-b"),
        ("||bf.test^$badfilter", "list-c"),
    ] {
        rules.parse_rule(line, Some(list)).expect("parse");
    }
    assert_eq!(rules.apply_badfilters(), 1);
    assert_eq!(rules.rule_count(), 4, "keep/example/sub/late");

    // 冻结前诊断读：flat → 物化为 Built 树（幸存 4 条，含尚未被 coverage 覆盖的 sub）。
    let (pre, _) = rules.store_stats();
    assert!(!pre.frozen_arena);
    assert_eq!(pre.leaf_values, 4, "flush 后叶值=4（含待覆盖的 sub）");
    // 幂等。
    let (again, _) = rules.store_stats();
    assert_eq!(again.nodes, pre.nodes);
    assert_eq!(again.leaf_values, 4);

    // Built 态第二次 retain（coverage）：`||example.com^` 覆盖 `||sub.example.com^`。
    let removed = rules.dedup();
    assert_eq!(removed, 1, "coverage 摘除子域 1 条");
    assert_eq!(rules.rule_count(), 3);
    let (post, _) = rules.store_stats();
    assert!(post.frozen_arena);
    assert_eq!(post.leaf_values, 3, "两谓词复合后叶值=存活 3 条");
    assert_eq!(post.nodes, pre.nodes, "Built 态 freeze_filtered 不删空壳节点（F 口径）");
    assert_eq!(
        rules.all_rule_texts(),
        vec![
            "||keep.test^".to_string(),
            "||example.com^".to_string(),
            "||late.test^".to_string(),
        ],
        "装载首现序保持"
    );
    assert!(!blocked(&rules, "https://bf.test/x"));
    assert!(blocked(&rules, "https://keep.test/x"));
    assert!(blocked(&rules, "https://sub.example.com/x"), "父域保留仍覆盖子域");
    assert!(blocked(&rules, "https://late.test/x"));
}

/// 4：冻结前响应判定入口（`may_modify_response`、`modify_res`）也必须先物化树。
#[test]
fn prefreeze_response_paths_materialize_tree() {
    let rules = NetworkRules::new();
    for (line, list) in [
        ("||body.test^$jsonprune=$.ad", "list-a"),
        ("||block.test^", "list-a"),
        ("||bf.test^", "list-b"),
        ("||bf.test^$badfilter", "list-c"),
    ] {
        rules.parse_rule(line, Some(list)).expect("parse");
    }
    assert_eq!(rules.apply_badfilters(), 1);

    let req = ReqInfo::get("https://body.test/x");
    assert!(
        rules.may_modify_response(&req),
        "flat 态响应判定入口须物化后看到 $jsonprune 规则"
    );
    let mut res = ResInfo::new(200);
    rules.modify_res(&req, &mut res).expect("modify_res 不应报错");

    assert!(!blocked(&rules, "https://bf.test/x"), "被禁规则仍不得命中");
    assert!(blocked(&rules, "https://block.test/x"), "保留的阻塞规则仍命中");
    assert_eq!(rules.dedup(), 0);
    let (post, _) = rules.store_stats();
    assert!(post.frozen_arena);
    assert_eq!(post.leaf_values, 2, "body + block（bf 被 badfilter 摘除）⇒ 存活 2");
    let primary = rules.primary_rules();
    let mut raws: Vec<&str> = primary.iter().map(|r| r.raw()).collect();
    raws.sort_unstable();
    assert_eq!(raws, vec!["||block.test^", "||body.test^$jsonprune=$.ad"]);
}

/// 5a：flat 期直插（coverage 前不物化）：`seen` 重建、重复计数、新规则与 coverage 同批冻结。
#[test]
fn mixed_direct_insert_and_coverage_in_flat_mode() {
    let rules = NetworkRules::new();
    for (line, list) in [
        ("||bf.test^", "list-a"),
        ("||keep.test^", "list-a"),
        ("||bf.test^$badfilter", "list-c"),
        ("||child.example.com^", "list-b"),
        ("||example.com^", "list-b"),
    ] {
        rules.parse_rule(line, Some(list)).expect("parse");
    }
    assert_eq!(rules.apply_badfilters(), 1, "publish 后暂存区关闭，后续直插走 insert");

    // 直插重复：`seen_stale` 触发 rebuild_seen；重复被拦并计数。
    rules.parse_rule("||keep.test^", Some("list-b")).expect("parse");
    assert_eq!(rules.duplicate_count(), 1, "直插重复计入 duplicate_count");
    assert_eq!(rules.rule_count(), 3, "keep/child/example（重复不入 all）");
    rules.parse_rule("||late.test^", Some("list-b")).expect("parse");
    assert_eq!(rules.rule_count(), 4);

    let removed = rules.dedup();
    assert_eq!(removed, 2, "直插重复 1 + coverage 1");
    assert_eq!(rules.rule_count(), 3, "keep/example/late");
    let (post, _) = rules.store_stats();
    assert!(post.frozen_arena);
    assert_eq!(post.leaf_values, 3);
    assert!(!blocked(&rules, "https://bf.test/x"));
    assert!(blocked(&rules, "https://keep.test/x"));
    assert!(blocked(&rules, "https://child.example.com/x"), "父域覆盖子域");
    assert!(blocked(&rules, "https://late.test/x"), "flat 期直插新规则冻结后命中");
    let bd = rules.dedup_breakdown().expect("拆账");
    assert_eq!(bd.badfilter_disabled, 1);
    assert_eq!(bd.coverage_removed, 1);
    assert_eq!(bd.line_duplicate_merged, 1);
}

/// 5b：先 store_stats 物化（Built 态）再直插 + coverage：两态语义一致。
#[test]
fn mixed_direct_insert_and_coverage_in_materialized_mode() {
    let rules = NetworkRules::new();
    for (line, list) in [
        ("||bf.test^", "list-a"),
        ("||keep.test^", "list-a"),
        ("||bf.test^$badfilter", "list-c"),
        ("||child.example.com^", "list-b"),
        ("||example.com^", "list-b"),
    ] {
        rules.parse_rule(line, Some(list)).expect("parse");
    }
    assert_eq!(rules.apply_badfilters(), 1);
    let (pre, _) = rules.store_stats();
    assert_eq!(pre.leaf_values, 3, "keep/child/example（bf 已摘）");

    rules.parse_rule("||keep.test^", Some("list-b")).expect("parse");
    assert_eq!(rules.duplicate_count(), 1);
    rules.parse_rule("||late.test^", Some("list-b")).expect("parse");
    assert_eq!(rules.rule_count(), 4);
    let (built, _) = rules.store_stats();
    assert_eq!(built.leaf_values, 4, "keep/child/example/late（直插新规则已入树）");

    let removed = rules.dedup();
    assert_eq!(removed, 2, "直插重复 1 + coverage 1");
    assert_eq!(rules.rule_count(), 3);
    let (post, _) = rules.store_stats();
    assert_eq!(post.leaf_values, 3);
    assert_eq!(
        post.nodes, built.nodes,
        "Built 态 freeze_filtered 不删空壳节点（与直插后、dedup 前的 Built 树节点数相等）"
    );
    assert!(!blocked(&rules, "https://bf.test/x"));
    assert!(blocked(&rules, "https://keep.test/x"));
    assert!(blocked(&rules, "https://child.example.com/x"));
    assert!(blocked(&rules, "https://late.test/x"));
}

/// 6：边界——主规则全部被 badfilter 摘除、空规则集。
#[test]
fn flat_all_removed_and_empty_store_edges() {
    // 全部摘除。
    let rules = NetworkRules::new();
    for line in ["||x.test^", "||x.test^$badfilter"] {
        rules.parse_rule(line, Some("list-a")).expect("parse");
    }
    assert_eq!(rules.apply_badfilters(), 1);
    assert_eq!(rules.rule_count(), 0);
    let (pre, _) = rules.store_stats();
    assert_eq!(pre.leaf_values, 0, "全删后叶值 0");
    assert!(!blocked(&rules, "https://x.test/x"));
    assert_eq!(rules.dedup(), 0);
    let (post, _) = rules.store_stats();
    assert!(post.frozen_arena);
    assert_eq!(post.leaf_values, 0);
    assert!(!blocked(&rules, "https://x.test/x"));

    // 空规则集。
    let empty = NetworkRules::new();
    assert_eq!(empty.dedup(), 0);
    let (es, _) = empty.store_stats();
    assert!(es.frozen_arena);
    assert_eq!(es.leaf_values, 0);
    assert!(!blocked(&empty, "https://anything.test/x"));
}

/// 7：legacy 路径（`ZEN_CROSS_LIST_DEDUP=0`）逐位不变：不做 flat（树随插建），
/// F 的 retain/freeze 语义照旧。子进程隔离环境变量。
#[test]
fn legacy_cross_list_dedup_0_unchanged() {
    if std::env::var_os("ZEN_FLAT_FIRST_CHILD").is_none() {
        let exe = std::env::current_exe().expect("current_exe");
        let status = std::process::Command::new(exe)
            .args(["--exact", "legacy_cross_list_dedup_0_unchanged", "--nocapture"])
            .env("ZEN_CROSS_LIST_DEDUP", "0")
            .env("ZEN_FLAT_FIRST_CHILD", "1")
            .status()
            .expect("spawn child test");
        assert!(status.success(), "ZEN_CROSS_LIST_DEDUP=0 子进程用例失败");
        return;
    }
    assert_eq!(
        std::env::var("ZEN_CROSS_LIST_DEDUP").as_deref(),
        Ok("0"),
        "子进程必须看到 ZEN_CROSS_LIST_DEDUP=0"
    );
    let rules = NetworkRules::new();
    for (line, list) in [
        ("||bf.test^", "list-a"),
        ("||keep.test^", "list-a"),
        ("||dup.test^", "list-a"),
        ("||dup.test^", "list-b"),
        ("||child.example.com^", "list-b"),
        ("||example.com^", "list-b"),
        ("||bf.test^$badfilter", "list-c"),
    ] {
        rules.parse_rule(line, Some(list)).expect("parse");
    }
    // legacy：每次 parse 直插（树随插建）；同文本重复被 `seen` 拦并计数。
    assert_eq!(rules.duplicate_count(), 1, "legacy 路径重复插入计数保持");
    assert_eq!(rules.apply_badfilters(), 1, "badfilter 照常摘除");
    assert_eq!(rules.rule_count(), 4, "keep/dup/child/example（bf 摘除）");
    // legacy 下 F 的 retain_by_identity 走 tree_keep（flat=false）。
    let removed = rules.dedup();
    assert_eq!(removed, 2, "重复 1 + coverage 1");
    assert_eq!(rules.rule_count(), 3);
    let (post, _) = rules.store_stats();
    assert!(post.frozen_arena);
    assert_eq!(post.leaf_values, 3);
    assert!(!blocked(&rules, "https://bf.test/x"));
    assert!(blocked(&rules, "https://keep.test/x"));
    assert!(blocked(&rules, "https://child.example.com/x"));
    let bd = rules.dedup_breakdown().expect("拆账");
    assert_eq!(bd.badfilter_disabled, 1);
    assert_eq!(bd.coverage_removed, 1);
    assert_eq!(bd.line_duplicate_merged, 1);
}
