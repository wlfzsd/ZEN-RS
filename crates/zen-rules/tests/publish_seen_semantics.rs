// theme=engine-memory status=active date=2026-12-16
//! B/F（2026-12-16）回归锚点：`publish_primary_staged` 跳过 `seen` 写入后，任何
//! "publish 之后”的直接 `insert` 必须先按 `all` 重建 `seen`（B）；`retain_by_identity`
//! 的树剪枝延迟到 freeze 摊平时过滤（F）。
//!
//! 覆盖：
//! 1. publish 后直接插入重复规则：仍被去重且计入 `duplicate_count`；
//! 2. publish 后新增规则：可匹配、可冻结，重复仍被拦；
//! 3. badfilter 摘除（触发 retain，F 的 tree_keep）+ 之后直接插入 + freeze：被禁规则
//!    冻结后不得命中，保留规则与新增规则命中，被禁条目不出现在 `primary_rules`；
//! 4. 覆盖去重（coverage retain，F）+ freeze：`store_stats` 叶值与 `primary_rules` 一致，
//!    父域仍覆盖子域；
//! 6. freeze 前 `store_stats` 也按旧口径反映已摘除规则（触发提前剪枝，`tree_keep` 清空）；
//! 7. `ZEN_CROSS_LIST_DEDUP=0` 旧路径（`cross=None`，直接 `insert`）语义不变：
//!    子进程隔离环境变量，避免并发测试互相污染。

use zen_core::types::ReqInfo;
use zen_rules::NetworkRules;

fn blocked(net: &NetworkRules, url: &str) -> bool {
    let mut req = ReqInfo::get(url);
    net.modify_req(&mut req).should_block
}

#[test]
fn publish_then_duplicate_insert_still_deduped_and_counted() {
    let rules = NetworkRules::new();
    rules
        .parse_rule("||example.com^", Some("list-a"))
        .expect("parse");
    // apply_badfilters 内部会先 publish_primary_staged（badfilter 注册表为空也照样落地）。
    assert_eq!(rules.apply_badfilters(), 0);
    assert_eq!(rules.rule_count(), 1, "publish 后应有 1 条");

    // 暂存区已落地 ⇒ 这次走 RuleStore::insert 直插路径；B 要求先 rebuild_seen 再判重。
    rules
        .parse_rule("||example.com^", Some("list-b"))
        .expect("parse");
    assert_eq!(rules.rule_count(), 1, "publish 后的重复插入仍须被去重");
    assert_eq!(
        rules.duplicate_count(),
        1,
        "publish 后的重复插入仍须计入列表内重复计数"
    );

    rules
        .parse_rule("||other.com^", Some("list-b"))
        .expect("parse");
    assert_eq!(rules.rule_count(), 2, "新规则照常入 store");
}

#[test]
fn publish_then_new_rule_matches_after_freeze() {
    let rules = NetworkRules::new();
    rules
        .parse_rule("||first.test^", Some("list-a"))
        .expect("parse");
    rules.apply_badfilters();

    rules
        .parse_rule("||second.test^", Some("list-b"))
        .expect("parse");
    rules
        .parse_rule("||second.test^", Some("list-c"))
        .expect("parse");
    let removed = rules.dedup();
    assert_eq!(removed, 1, "publish 后直插的重复应被 dedup 计入 line_duplicate_merged");
    assert_eq!(rules.rule_count(), 2);

    assert!(blocked(&rules, "https://first.test/x"), "publish 前暂存的规则仍生效");
    assert!(blocked(&rules, "https://second.test/x"), "publish 后新增的规则冻结后生效");
    assert!(!blocked(&rules, "https://third.test/x"));
}

#[test]
fn badfilter_retain_then_insert_and_freeze_filters_tree_leaves() {
    let rules = NetworkRules::new();
    rules
        .parse_rule("||bf.test^", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("||keep.test^", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("||bf.test^$badfilter", Some("list-a"))
        .expect("parse");
    let disabled = rules.apply_badfilters();
    assert_eq!(disabled, 1, "badfilter 应摘除 1 条（并触发 retain_by_identity）");
    assert_eq!(rules.rule_count(), 1, "被禁规则立即从 store 视图消失");

    // retain 之后、freeze 之前的直接插入：B 的 rebuild_seen + F 的 tree_keep 同时在场。
    rules
        .parse_rule("||keep.test^", Some("list-b"))
        .expect("parse");
    assert_eq!(rules.rule_count(), 1, "retain 后重复插入仍被去重");
    assert_eq!(rules.duplicate_count(), 1);
    rules
        .parse_rule("||after.test^", Some("list-b"))
        .expect("parse");
    assert_eq!(rules.rule_count(), 2);

    rules.dedup();
    assert_eq!(rules.rule_count(), 2);
    assert!(!blocked(&rules, "https://bf.test/x"), "badfilter 禁用的规则冻结后不得命中");
    assert!(blocked(&rules, "https://keep.test/x"), "保留规则仍命中");
    assert!(blocked(&rules, "https://after.test/x"), "retain 后新增规则仍命中");

    let views = rules.primary_rules();
    let raws: Vec<&str> = views.iter().map(|r| r.raw()).collect();
    assert!(
        !raws.iter().any(|raw| raw.contains("bf.test")),
        "被禁规则不得出现在 primary_rules：{raws:?}"
    );
    assert_eq!(
        rules.store_stats().0.leaf_values,
        2,
        "F：freeze 摊平过滤后树内叶值数应等于存活规则数（删除的条目不出现在 arena）"
    );
}

#[test]
fn coverage_retain_then_freeze_filters_tree_leaves() {
    let rules = NetworkRules::new();
    rules
        .parse_rule("||child.example.com^", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("||example.com^", Some("list-a"))
        .expect("parse");
    assert_eq!(rules.rule_count(), 2);
    let removed = rules.dedup();
    assert_eq!(removed, 1, "子域裸规则被父域裸规则覆盖（coverage retain）");
    assert_eq!(rules.rule_count(), 1, "被覆盖规则从 all 视图消失");
    assert_eq!(
        rules.store_stats().0.leaf_values,
        1,
        "F：覆盖去重延迟剪枝，arena 叶值只含存活规则"
    );
    assert!(blocked(&rules, "https://child.example.com/x"), "父域仍覆盖子域");
    assert!(blocked(&rules, "https://example.com/x"));
    let views = rules.primary_rules();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].raw(), "||example.com^");
}

#[test]
fn badfilter_retain_prefreeze_query_hides_removed_rules() {
    // F 的风险点：树剪枝延迟到 freeze，freeze 之前树里仍留着被摘除的叶值；
    // 装载期读路径（modify_req / active_exemptions）必须看不到它们。
    let rules = NetworkRules::new();
    rules
        .parse_rule("||bf.test^", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("||keep.test^", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("||bf.test^$badfilter", Some("list-a"))
        .expect("parse");
    assert_eq!(rules.apply_badfilters(), 1);
    // 此处尚未 dedup()/freeze：走 RuleStore::get_filtered。
    assert!(
        !blocked(&rules, "https://bf.test/x"),
        "freeze 前被 badfilter 摘除的主规则也不得命中"
    );
    assert!(blocked(&rules, "https://keep.test/x"));

    rules
        .parse_rule("@@||keep.test^$elemhide", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("@@||adm.test^$elemhide", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("@@||adm.test^$elemhide,badfilter", Some("list-a"))
        .expect("parse");
    assert_eq!(rules.apply_badfilters(), 1, "例外形态 badfilter 摘 1 条");
    let mut req = ReqInfo::get("https://adm.test/x");
    req.set_header("Sec-Fetch-Dest", "document");
    assert!(
        !rules.active_exemptions(&req).elemhide,
        "freeze 前被禁例外不得产生豁免"
    );
    let mut req = ReqInfo::get("https://keep.test/x");
    req.set_header("Sec-Fetch-Dest", "document");
    assert!(
        rules.active_exemptions(&req).elemhide,
        "未被禁的例外仍生效"
    );
}

#[test]
fn prefreeze_store_stats_reflects_removed_rules() {
    // F 的树剪枝延迟到 freeze：装载期诊断读 `store_stats` 必须先落成真实剪枝，
    // 否则 `tree_stats` 口径（leaf_values/nodes）会与旧实现不一致。
    let rules = NetworkRules::new();
    rules
        .parse_rule("||bf.test^", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("||keep.test^", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("||bf.test^$badfilter", Some("list-a"))
        .expect("parse");
    assert_eq!(rules.apply_badfilters(), 1);
    let (primary, exceptions) = rules.store_stats();
    assert_eq!(primary.leaf_values, 1, "被禁规则不应计入 freeze 前叶值数");
    assert_eq!(primary.leaf_lists, 1);
    assert_eq!(exceptions.leaf_values, 0);
    // 提前剪枝后语义不变，且 freeze 仍正常。
    assert!(!blocked(&rules, "https://bf.test/x"));
    assert!(blocked(&rules, "https://keep.test/x"));
    assert_eq!(rules.dedup(), 0);
    assert_eq!(rules.rule_count(), 1);
    assert_eq!(rules.store_stats().0.leaf_values, 1);
    assert!(blocked(&rules, "https://keep.test/x"));
}

#[test]
fn cross_list_dedup_disabled_legacy_path_keeps_seen_semantics() {
    // 子进程隔离 `ZEN_CROSS_LIST_DEDUP=0`：其它测试并发读该环境变量时互不干扰。
    if std::env::var_os("ZEN_PUBLISH_SEEN_CHILD").is_none() {
        let exe = std::env::current_exe().expect("current_exe");
        let status = std::process::Command::new(exe)
            .args([
                "--exact",
                "cross_list_dedup_disabled_legacy_path_keeps_seen_semantics",
                "--nocapture",
            ])
            .env("ZEN_CROSS_LIST_DEDUP", "0")
            .env("ZEN_PUBLISH_SEEN_CHILD", "1")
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
    // legacy 路径：staging 关闭（cross=None），每次 parse_rule 直接走 RuleStore::insert。
    let rules = NetworkRules::new();
    rules
        .parse_rule("||legacy.test^", Some("list-a"))
        .expect("parse");
    rules
        .parse_rule("||legacy.test^", Some("list-b"))
        .expect("parse");
    rules
        .parse_rule("||other.test^", Some("list-b"))
        .expect("parse");
    assert_eq!(rules.apply_badfilters(), 0);
    assert_eq!(rules.rule_count(), 2, "legacy 路径同文本仍只入一次");
    assert_eq!(rules.duplicate_count(), 1, "legacy 路径列表内重复计数仍为 1");
    let removed = rules.dedup();
    assert_eq!(removed, 1, "legacy 路径 dedup 报告该重复");
    assert_eq!(rules.rule_count(), 2);
    assert!(blocked(&rules, "https://legacy.test/x"));
    assert!(blocked(&rules, "https://other.test/x"));
}
