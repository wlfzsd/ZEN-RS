//! 规则集指纹 dump（`--dump-rules` 采集通道）的单测：小语料 fixture → 生产同链装载 → dump → 断言口径。
//!
//! `real-rules` 是 zen-filter 的可选 feature（默认构建不编译 zen-rules），因此本测试只在
//! 带 feature 时编译。运行：
//!
//! ```text
//! pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 test -p zen-filter `
//!   --features real-rules --test rules_dump_test -- --nocapture
//! ```
//!
//! 不联网、不读用户目录：fixture 写在 `CARGO_TARGET_TMPDIR`（cargo 给集成测试的专用临时目录）。

#![cfg(feature = "real-rules")]

use std::fs;
use std::path::{Path, PathBuf};

use zen_filter::rules_dump::{dump_rules_from_cache_dir, dump_rules_to_json};

/// 现成小语料（与 `tests/real_rules_test.rs` 同风格的极小内联语料），覆盖：
/// 普通规则 / 例外规则 / `$badfilter` 整条禁用 / 未知修饰符（parse_errors）/
/// 主规则带元素隐藏例外修饰符（`$jsinject` ⇒ inert）。
const FIXTURE_LISTS: &[(&str, &str)] = &[
    (
        "01-ads",
        "! Title: rules-dump fixture 01\n\
         ||ads.example.com^\n\
         ||tracker.example.net^$third-party\n\
         @@||ads.example.com^$document\n\
         ||disabled.example.org^$third-party\n\
         ||disabled.example.org^$third-party,badfilter\n",
    ),
    (
        "02-extra",
        "||extra.example.com^\n\
         ||inert.example.com^$jsinject\n\
         ||bad.example.com^$未知修饰符\n",
    ),
];

fn fixture_dir(tag: &str) -> PathBuf {
    // CARGO_TARGET_TMPDIR 是 cargo 为集成测试建的专用目录（不写系统 %TEMP%、不碰用户目录）。
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rules-dump-{tag}"));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("清理上一轮 fixture 目录");
    }
    fs::create_dir_all(&dir).expect("创建 fixture 目录");
    dir
}

fn write_lists(dir: &Path, lists: &[(&str, &str)]) {
    for (id, text) in lists {
        fs::write(dir.join(format!("{id}.cache.txt")), text).expect("写 fixture 列表");
    }
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

#[test]
fn dump_reports_hash_counts_and_list_consistency() {
    let dir = fixture_dir("main");
    write_lists(&dir, FIXTURE_LISTS);

    let dump = dump_rules_from_cache_dir(&dir).expect("小语料 fixture 应能装载并 dump");

    // 1) rules_hash 必须是 16 位小写 hex（与生产 `ZEN_RELOAD_DIAG_HASH` 的 u64 口径一致）。
    assert!(
        is_lower_hex(&dump.rules_hash, 16),
        "rules_hash 应为 16 位小写 hex：{:?}",
        dump.rules_hash
    );
    // 2) 装载计数：parsed>0，且 finalize 之后的条数＝参与哈希的条数。
    assert!(dump.parsed > 0, "parsed 应 >0：{dump:?}");
    assert_eq!(
        dump.rule_texts, dump.finalize,
        "rule_texts（参与哈希）必须等于 finalize（finalize 后规则数）"
    );
    // 3) lists 求和必须与 rule_texts 一致（归属统计不丢规则）。
    let summed: usize = dump.lists.iter().map(|list| list.entries).sum();
    assert_eq!(
        summed, dump.rule_texts,
        "lists[].entries 求和必须等于 rule_texts"
    );
    assert_eq!(dump.lists.len(), 2, "fixture 有 2 个列表：{:?}", dump.lists);
    for list in &dump.lists {
        assert!(is_lower_hex(&list.hash, 16), "列表 hash 应为 16 位小写 hex：{list:?}");
        assert!(
            is_lower_hex(&list.sha256, 64),
            "列表 sha256 应为 64 位小写 hex：{list:?}"
        );
        assert!(list.entries > 0, "两个列表都应至少归属 1 条规则：{list:?}");
    }
    // 4) 分类计数：fixture 里 badfilter 禁用 1 条、`$jsinject` 惰性 1 条、坏规则 ≥1 条。
    assert_eq!(dump.badfilter, 1, "`$badfilter` 应整条禁用 1 条：{dump:?}");
    assert!(dump.inert >= 1, "`$jsinject` 主规则应计入 inert：{dump:?}");
    assert!(dump.parse_errors >= 1, "未知修饰符应计入 parse_errors：{dump:?}");
    // 5) engine_version 与 --version 同源、非空。
    assert_eq!(dump.engine_version, zen_core::constants::VERSION);

    // 6) 确定性：同目录再跑一次，结果必须逐字段相同（哈希跨进程稳定）。
    let again = dump_rules_from_cache_dir(&dir).expect("第二次 dump 应成功");
    assert_eq!(dump, again, "同输入两次 dump 必须完全一致");

    // 7) JSON 输出包含约定的全部字段（缺一即失败）。
    let json = dump_rules_to_json(&dump);
    for key in [
        "\"rules_hash\"",
        "\"rule_texts\"",
        "\"lists\"",
        "\"parsed\"",
        "\"finalize\"",
        "\"badfilter\"",
        "\"dedup\"",
        "\"inert\"",
        "\"parse_errors\"",
        "\"engine_version\"",
        "\"id\"",
        "\"entries\"",
        "\"hash\"",
    ] {
        assert!(json.contains(key), "dump JSON 缺字段 {key}：{json}");
    }
}

#[test]
fn dump_hash_changes_only_for_changed_list() {
    let base = fixture_dir("base");
    write_lists(&base, FIXTURE_LISTS);
    let base_dump = dump_rules_from_cache_dir(&base).expect("base dump");

    // 只在 02-extra 末尾追加一条规则：全局哈希与 02 的列表哈希必须变，01 的不变。
    let mut changed: Vec<(String, String)> = FIXTURE_LISTS
        .iter()
        .map(|(id, text)| (id.to_string(), text.to_string()))
        .collect();
    changed[1].1.push_str("||changed.example.com^\n");
    let changed_dir = fixture_dir("changed");
    for (id, text) in &changed {
        fs::write(changed_dir.join(format!("{id}.cache.txt")), text).expect("写 changed fixture");
    }
    let changed_dump = dump_rules_from_cache_dir(&changed_dir).expect("changed dump");

    assert_ne!(
        base_dump.rules_hash, changed_dump.rules_hash,
        "规则集变了，全局 rules_hash 必须变"
    );
    assert_eq!(
        base_dump.lists[0].hash, changed_dump.lists[0].hash,
        "01-ads 未变，列表哈希不应变"
    );
    assert_ne!(
        base_dump.lists[1].hash, changed_dump.lists[1].hash,
        "02-extra 变了，列表哈希必须变"
    );
    assert_eq!(
        changed_dump.rule_texts,
        base_dump.rule_texts + 1,
        "新增 1 条规则后 rule_texts 必须 +1"
    );
}

#[test]
fn dump_rejects_missing_or_empty_cache_dir() {
    let empty = fixture_dir("empty");
    assert!(
        dump_rules_from_cache_dir(&empty).is_err(),
        "空目录必须报错，不能静默吐 parsed=0 的空 dump"
    );
    let missing = Path::new(env!("CARGO_TARGET_TMPDIR")).join("rules-dump-does-not-exist");
    assert!(
        dump_rules_from_cache_dir(&missing).is_err(),
        "不存在的目录必须报错"
    );
}
