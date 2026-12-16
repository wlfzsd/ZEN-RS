// theme=engine-memory status=active date=2026-12-16
//! F 候选（延迟树剪枝 `retain_by_identity` → `freeze_filtered`/`flush_pending_tree_prune`）的
//! 公开入口回归：把 F 的 5 个反例/场景钉在 `NetworkRules` 公开 API 上（不依赖内部
//! `store` 细节；内部结构对拍见 `f_struct_probe.rs` 与 `final/engine_arch/` 的 ABBA）。
//!
//! 5 个场景（见 `final/engine_arch/ORIGINAL_INTENT_GATE_engine_architect.md` §5）：
//! 1. **freeze 前可见性**：badfilter `retain_by_identity` 后、`dedup()/freeze()` 前，
//!    树查询（`modify_req` → `RuleStore::get_filtered`）必须按 `tree_keep` 过滤 → 被禁规则不命中；
//! 2. **freeze 前统计口径**：`store_stats()` 读结构统计前先 `flush_pending_tree_prune`，
//!    `leaf_values` 必须与存活规则数一致（不把待剪枝叶值算进去）；
//! 3. **freeze 后叶值/视图/判定**：`dedup()` 后 `leaf_values == rule_count`、`primary_rules`
//!    无被禁/被覆盖项、`blocked` 判定逐项；
//! 4. **多次 retain 复合**：badfilter retain（先 flush 过一次）→ 直插新规则 → coverage retain
//!    （第二次 `tree_keep`）→ freeze，两个谓词必须同时生效（不能后者覆盖前者）；
//! 5. **装载序**：`all_rule_texts()`（首现序，无重复/无被禁/无被覆盖）与冻结后结构计数、
//!    判定一致；无 retain 的普通 freeze 路径不变。

use zen_core::types::ReqInfo;
use zen_rules::NetworkRules;

fn blocked(net: &NetworkRules, url: &str) -> bool {
    let mut req = ReqInfo::get(url);
    net.modify_req(&mut req).should_block
}

/// 场景 1+2+3：badfilter retain 后 freeze 前查询/统计 + freeze 后叶值/视图/判定。
#[test]
fn prefreeze_query_stats_and_frozen_leaf_values_after_badfilter_retain() {
    let rules = NetworkRules::new();
    for line in ["||bf.test^", "||keep.test^", "||bf.test^$badfilter"] {
        rules.parse_rule(line, Some("list-a")).expect("parse list-a");
    }
    let disabled = rules.apply_badfilters();
    assert_eq!(disabled, 1, "badfilter 摘除 bf.test");

    // —— freeze 前（未 dedup）：树里仍有 bf.test 叶值，但 tree_keep 谓词必须过滤 ——
    assert_eq!(rules.rule_count(), 1, "all 立即收缩：仅有 keep（bf 被 badfilter 摘除）");
    assert!(
        !blocked(&rules, "https://bf.test/x"),
        "场景1：freeze 前树查询不得命中被 badfilter 摘除的规则"
    );
    assert!(
        blocked(&rules, "https://keep.test/x"),
        "场景1：freeze 前保留规则仍命中"
    );
    assert!(!blocked(&rules, "https://other.test/x"));

    // —— 场景2：freeze 前 store_stats 必须反映暂存剪枝（flush），且尚未冻结 ——
    let (pre_primary, pre_exceptions) = rules.store_stats();
    assert!(!pre_primary.frozen_arena, "尚未 freeze");
    assert_eq!(pre_primary.leaf_values, 1, "freeze 前 leaf_values=存活数");
    assert_eq!(pre_exceptions.leaf_values, 0);
    // 再读一次（已无 pending，幂等）。
    let (again_primary, _) = rules.store_stats();
    assert_eq!(again_primary.leaf_values, 1, "store_stats 幂等");
    assert_eq!(again_primary.nodes, pre_primary.nodes);

    // —— 场景3：freeze 后叶值/视图/判定 ——
    let removed = rules.dedup();
    assert_eq!(removed, 0, "无覆盖/无重复：dedup 只做 freeze");
    let (post_primary, post_exceptions) = rules.store_stats();
    assert!(post_primary.frozen_arena, "dedup 后已冻结");
    assert_eq!(post_primary.leaf_values, 1, "freeze 后 leaf_values=存活数");
    assert_eq!(
        post_primary.nodes, pre_primary.nodes,
        "flush 与 freeze 结构节点数一致"
    );
    assert_eq!(post_primary.edges, pre_primary.edges);
    assert_eq!(post_primary.prefix_bytes, pre_primary.prefix_bytes);
    assert_eq!(post_primary.leaf_lists, pre_primary.leaf_lists);
    assert_eq!(post_exceptions.leaf_values, 0);

    let primary = rules.primary_rules();
    let mut raws: Vec<&str> = primary.iter().map(|r| r.raw()).collect();
    raws.sort_unstable();
    assert_eq!(raws, vec!["||keep.test^"], "被禁规则不出现于 primary_rules");
    assert!(!blocked(&rules, "https://bf.test/x"));
    assert!(blocked(&rules, "https://keep.test/x"));
}

/// 场景 4：先 flush（读统计）后再次 retain（coverage）→ 两个谓词必须复合生效。
#[test]
fn prefreeze_stats_then_second_retain_compounds_predicates() {
    let rules = NetworkRules::new();
    for line in ["||bf.test^", "||keep.test^", "||example.com^"] {
        rules.parse_rule(line, Some("list-a")).expect("parse list-a");
    }
    for line in ["||sub.example.com^", "||late.test^"] {
        rules.parse_rule(line, Some("list-b")).expect("parse list-b");
    }
    rules
        .parse_rule("||bf.test^$badfilter", Some("list-c"))
        .expect("parse badfilter");

    let disabled = rules.apply_badfilters();
    assert_eq!(disabled, 1, "badfilter 摘除 bf.test");
    assert_eq!(rules.rule_count(), 4, "keep/example/sub/late 共 4 条");

    // 第一次 retain（badfilter）后读 stats → flush，清空 tree_keep。
    let (pre_primary, _) = rules.store_stats();
    assert_eq!(pre_primary.leaf_values, 4, "flush 后 leaf_values=4");
    assert!(!pre_primary.frozen_arena);

    // 第二次 retain（coverage，dedup 内）：`||example.com^` 覆盖 `||sub.example.com^`。
    let removed = rules.dedup();
    assert_eq!(removed, 1, "coverage 摘除被覆盖子域 1 条");
    assert_eq!(rules.rule_count(), 3, "keep/example/late");

    let bd = rules.dedup_breakdown().expect("冻结后应有拆账");
    assert_eq!(bd.badfilter_disabled, 1);
    assert_eq!(bd.coverage_removed, 1);
    assert_eq!(bd.line_duplicate_merged, 0);
    assert_eq!(bd.cross_list_merged, 0);

    let (post_primary, _) = rules.store_stats();
    assert!(post_primary.frozen_arena);
    assert_eq!(
        post_primary.leaf_values, 3,
        "场景4：badfilter + coverage 两谓词复合后 leaf_values=存活 3 条（不能被后者覆盖）"
    );

    assert_eq!(
        rules.all_rule_texts(),
        vec![
            "||keep.test^".to_string(),
            "||example.com^".to_string(),
            "||late.test^".to_string(),
        ],
        "场景5：装载首现序保持（bf 被禁、sub 被覆盖）"
    );
    let primary = rules.primary_rules();
    let mut raws: Vec<&str> = primary.iter().map(|r| r.raw()).collect();
    raws.sort_unstable();
    assert_eq!(
        raws,
        vec!["||example.com^", "||keep.test^", "||late.test^"],
        "primary_rules 无被禁/被覆盖残留"
    );

    // 判定：bf 不命中；sub 因父域 example 保留而命中；其余保留。
    assert!(!blocked(&rules, "https://bf.test/x"));
    assert!(blocked(&rules, "https://keep.test/x"));
    assert!(blocked(&rules, "https://example.com/x"));
    assert!(blocked(&rules, "https://sub.example.com/x"));
    assert!(blocked(&rules, "https://late.test/x"));
    assert!(!blocked(&rules, "https://missing.example/x"));
}

/// 场景 5 补：无 retain 的普通装载/冻结路径（`tree_keep` 为空）统计不变。
#[test]
fn plain_freeze_without_retain_keeps_counts() {
    let rules = NetworkRules::new();
    for line in ["||a.test^", "||b.test^", "||c.test/path"] {
        rules.parse_rule(line, Some("list-a")).expect("parse list-a");
    }
    // compact 先把暂存区发布进树（未冻结）；不经过任何 retain，tree_keep 为空。
    rules.compact();
    let (pre_primary, _) = rules.store_stats();
    assert!(!pre_primary.frozen_arena);
    assert_eq!(pre_primary.leaf_values, 3);
    assert_eq!(rules.dedup(), 0);
    let (post_primary, _) = rules.store_stats();
    assert!(post_primary.frozen_arena);
    assert_eq!(post_primary.leaf_values, 3);
    assert_eq!(post_primary.nodes, pre_primary.nodes);
    assert_eq!(post_primary.edges, pre_primary.edges);
    assert!(blocked(&rules, "https://a.test/x"));
    assert!(blocked(&rules, "https://b.test/x"));
    assert!(blocked(&rules, "https://c.test/path/x"));
    assert!(!blocked(&rules, "https://missing.test/x"));
}
