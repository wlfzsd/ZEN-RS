// theme=engine-memory status=active date=2026-12-16
//! B（提交 c438074）**release** 不变量与可见性回归：`RuleStore::insert_prevalidated_unique`
//! 只写 `all`/索引，**不写 `seen`**（`seen_stale = true`），"暂存区按 `dedup_key` 两两不同"
//! 只是 `debug_assert`（`crates/zen-rules/src/store.rs:705-714`）。release 下若不变量被
//! 破坏，重复条目会静默进入 `all`/树/`primary_rules`；若 `seen_stale` 未在直插前重建，
//! publish 之后的重复规则会绕过列表内去重。
//!
//! 本文件从**公开装载入口**走真实暂存/发布路径（跨列表 staging → `apply_badfilters` 内的
//! `publish_primary_staged` → `insert_prevalidated_unique` → badfilter retain），再叠加
//! "publish 后直插 / coverage 去重 / freeze"，与 `publish_seen_semantics.rs`（串行路径）
//! 互补，钉住以下可见性/顺序不变量：
//! 1. 跨列表合并 + 列表内重复合并 + badfilter 摘除后：`rule_count`、`all_rule_texts`
//!    顺序（=首次出现序，无重复、无被禁项）、`dedup_breakdown` 分项计数；
//! 2. publish/retain 后直插重复被 `seen` 重建（`SEEN_REBUILDS` 递增）拦截并计入
//!    `duplicate_count`；直插新规则冻结后可见；
//! 3. coverage 去重（dedup 内触发 retain）+ freeze：`store_stats` 叶值、`primary_rules`、
//!    `blocked` 判定三者一致；被禁/被覆盖/被合并条目均不出现；
//! 4. 与"跨列表去重关闭"的旧直插路径（子进程 `ZEN_CROSS_LIST_DEDUP=0`）对照：
//!    同一输入集合 → 同一存活集合与同一判定。

use zen_core::types::ReqInfo;
use zen_rules::NetworkRules;
use zen_rules::store::SEEN_REBUILDS;

fn blocked(net: &NetworkRules, url: &str) -> bool {
    let mut req = ReqInfo::get(url);
    net.modify_req(&mut req).should_block
}

/// 跨列表 staging → apply_badfilters（publish + badfilter retain）→ 直插（触发
/// rebuild_seen）→ coverage 去重 + freeze（dedup）→ 终态可见性/顺序/计数。
#[test]
fn staged_publish_then_insert_retain_freeze_release_visibility() {
    let rules = NetworkRules::new();
    // list-a：跨列表重复 shared（也在 list-b）、列表内重复 dup-in-a、被 badfilter 禁用的 bf。
    for line in [
        "||shared.test^",
        "||keep.test^",
        "||dup-in-a.test^",
        "||dup-in-a.test^",
        "||bf.test^",
    ] {
        rules.parse_rule(line, Some("list-a")).expect("parse list-a");
    }
    // list-b：shared 与 list-a 跨列表重复；only-b 独有。
    for line in ["||shared.test^", "||only-b.test^"] {
        rules.parse_rule(line, Some("list-b")).expect("parse list-b");
    }
    // list-c：badfilter 指令（在任何 publish 之前解析）。
    rules
        .parse_rule("||bf.test^$badfilter", Some("list-c"))
        .expect("parse badfilter");

    // apply_badfilters：先 publish_primary_staged（staging 路径：insert_prevalidated_unique），
    // 再按 badfilter 摘除 bf.test（retain_by_identity）。
    let disabled = rules.apply_badfilters();
    assert_eq!(disabled, 1, "badfilter 应摘除 bf.test");
    assert_eq!(rules.rule_count(), 4, "存活：shared/keep/dup-in-a/only-b");
    assert_eq!(
        rules.all_rule_texts(),
        vec![
            "||shared.test^".to_string(),
            "||keep.test^".to_string(),
            "||dup-in-a.test^".to_string(),
            "||only-b.test^".to_string(),
        ],
        "staging 灌入后的装载序 = 首次出现序，且无重复/无被禁项"
    );
    // release 可见性：暂存区灌入的规则必须可匹配（不依赖 seen）。
    assert!(blocked(&rules, "https://shared.test/x"));
    assert!(blocked(&rules, "https://only-b.test/x"));
    assert!(!blocked(&rules, "https://bf.test/x"), "badfilter 摘除的规则已不可命中");
    assert!(!blocked(&rules, "https://missing.test/x"));

    // publish 之后直插重复：必须触发 rebuild_seen 并被拦；直插新规则必须落地。
    let rebuilds_before = SEEN_REBUILDS.load(std::sync::atomic::Ordering::Relaxed);
    rules
        .parse_rule("||only-b.test^", Some("list-d"))
        .expect("parse dup after publish");
    let rebuilds_after = SEEN_REBUILDS.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        rebuilds_after > rebuilds_before,
        "release 下 publish 后直插应重建 seen（before={rebuilds_before} after={rebuilds_after}）"
    );
    assert_eq!(rules.rule_count(), 4, "publish 后直插重复仍被去重");
    // 注：`duplicate_count()` 在"暂存区已 publish 但 dedup 未跑"时会把暂存期同列表合并
    // 计两次（staged_same_list 快照 + staged_merged_same_list 现值），是既有只读访问器
    // 口径（非 B 引入）；冻结后的权威口径见下面 dedup_breakdown.line_duplicate_merged。
    rules
        .parse_rule("||after.test^", Some("list-d"))
        .expect("parse new after publish");
    assert_eq!(rules.rule_count(), 5, "publish 后直插新规则落地");
    // 直插一条会被父域裸规则覆盖的子域规则（coverage 去重发生在 dedup 内 retain）。
    rules
        .parse_rule("||sub.only-b.test^", Some("list-d"))
        .expect("parse covered subdomain");
    assert_eq!(rules.rule_count(), 6);

    // dedup = 冻结点：coverage 去重（摘 sub.only-b）+ compact + freeze。
    let removed = rules.dedup();
    assert_eq!(
        (removed, rules.rule_count()),
        (4, 5),
        "removed = 列表内/直插重复 2 + 跨列表 1 + coverage 1；存活 5 条"
    );
    let bd = rules.dedup_breakdown().expect("dedup 后应有拆账");
    assert_eq!(bd.badfilter_disabled, 1, "badfilter 摘除 1");
    assert_eq!(bd.cross_list_merged, 1, "shared 跨列表合并 1");
    assert_eq!(
        bd.line_duplicate_merged, 2,
        "list-a 内 dup-in-a 重复 1 + publish 后直插重复 1"
    );
    assert_eq!(bd.coverage_removed, 1, "coverage 摘除 sub.only-b 1");
    assert_eq!(rules.duplicate_count(), 2, "冻结后 duplicate_count = line_duplicate_merged 2");

    // 冻结后判定：
    assert!(!blocked(&rules, "https://bf.test/x"), "被 badfilter 摘除的规则不得命中");
    assert!(blocked(&rules, "https://shared.test/x"));
    assert!(blocked(&rules, "https://dup-in-a.test/x"));
    assert!(blocked(&rules, "https://only-b.test/x"));
    assert!(blocked(&rules, "https://after.test/x"), "publish 后直插的新规则冻结后命中");
    assert!(blocked(&rules, "https://sub.only-b.test/x"), "父域裸规则仍覆盖被摘子域");
    assert!(!blocked(&rules, "https://missing.test/x"));

    let views = rules.primary_rules();
    let mut raws: Vec<&str> = views.iter().map(|r| r.raw()).collect();
    raws.sort_unstable();
    assert_eq!(
        raws,
        vec![
            "||after.test^",
            "||dup-in-a.test^",
            "||keep.test^",
            "||only-b.test^",
            "||shared.test^",
        ],
        "primary_rules 只含存活规则（无重复/无被禁/无被覆盖）"
    );
    assert_eq!(
        rules.store_stats().0.leaf_values,
        5,
        "freeze 摊平过滤后树内叶值数 = 存活主规则数（被禁/被合并/被覆盖条目不得残留）"
    );
}

/// 对照旧直插路径（`ZEN_CROSS_LIST_DEDUP=0`，子进程隔离环境变量）：
/// 同一输入集合必须得到同一存活规则集合与同一判定。
#[test]
fn cross_list_off_legacy_path_same_surviving_set_and_verdicts() {
    if std::env::var_os("ZEN_SEEN_LEGACY_CHILD").is_some() {
        // 子进程内：ZEN_CROSS_LIST_DEDUP=0 已由父进程设置。
        let rules = NetworkRules::new();
        for line in [
            "||shared.test^",
            "||keep.test^",
            "||dup-in-a.test^",
            "||dup-in-a.test^",
            "||bf.test^",
        ] {
            rules.parse_rule(line, Some("list-a")).expect("parse list-a");
        }
        for line in ["||shared.test^", "||only-b.test^"] {
            rules.parse_rule(line, Some("list-b")).expect("parse list-b");
        }
        rules
            .parse_rule("||bf.test^$badfilter", Some("list-c"))
            .expect("parse badfilter");
        assert_eq!(rules.apply_badfilters(), 1, "旧路径同样摘除 bf.test");
        assert_eq!(rules.rule_count(), 4, "旧路径同样只剩 4 条唯一规则");
        assert_eq!(rules.duplicate_count(), 2, "列表内 1 + 跨列表 1 由 seen 拦下");
        rules
            .parse_rule("||only-b.test^", Some("list-d"))
            .expect("parse dup after publish");
        assert_eq!(rules.rule_count(), 4, "旧路径 post-publish 重复同样被去重");
        rules
            .parse_rule("||after.test^", Some("list-d"))
            .expect("parse after");
        rules
            .parse_rule("||sub.only-b.test^", Some("list-d"))
            .expect("parse sub");
        // 旧直插路径把"跨列表重复 shared"也计入 store 重复（staging 路径计入
        // cross_list_merged），故 `dedup()` 返回值拆账不同、存活集与判定必须相同。
        let removed_legacy = rules.dedup();
        assert!(removed_legacy >= 1, "旧路径同样摘除被覆盖子域（removed={removed_legacy}）");
        assert_eq!(rules.rule_count(), 5);
        assert!(blocked(&rules, "https://shared.test/x"));
        assert!(blocked(&rules, "https://only-b.test/x"));
        assert!(blocked(&rules, "https://after.test/x"));
        assert!(blocked(&rules, "https://sub.only-b.test/x"));
        assert!(!blocked(&rules, "https://bf.test/x"));
        assert_eq!(rules.store_stats().0.leaf_values, 5, "旧路径叶值数同样为 5");
        return;
    }

    // 父进程：用同一可执行文件起子进程并置环境变量（不污染本进程其它测试）。
    let exe = std::env::current_exe().expect("current_exe");
    let output = std::process::Command::new(&exe)
        .arg("--exact")
        .arg("cross_list_off_legacy_path_same_surviving_set_and_verdicts")
        .arg("--nocapture")
        .env("ZEN_SEEN_LEGACY_CHILD", "1")
        .env("ZEN_CROSS_LIST_DEDUP", "0")
        .output()
        .expect("spawn child test");
    assert!(
        output.status.success(),
        "legacy 子进程失败：stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
