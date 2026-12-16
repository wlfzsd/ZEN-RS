//! 配置迁移验收测试（独立集成测试，避免与 `src/migrations.rs` 内置单测双写）。
//!
//! 覆盖 lead 要求的三件事：
//! 1. 18 条迁移**逐条幂等**：第一次按夹具迁移，第二次断言 `Config` 快照相等；
//! 2. `last_migration` 版本门：旧版本只跑更新版本、等于/大于跳过、非法标记整轮跳过；
//! 3. 未知字段原样保留 + 标记只升不降（对应 `docs/BUGS.md` BUG-19（P1 老配置丢规则）/
//!    BUG-20（P2 marker 降级）/BUG-21（P3 未知字段丢失）；2026-12-09 实现已修，本文件常开验收）。
//!
//! 依据：`zen-desktop/internal/config/legacy_migrations.go`（18 条 legacy 表、
//! `runLegacyMigrations` 与 `writeLastMigration`；v0.31.2/master 同）、
//! `crates/zen-core/src/migrations.rs`（表/执行器/逐条实现）、
//! `crates/zen-core/src/config.rs`（`run_startup_migrations`）。

use zen_core::config::{
    Config, ConfigStore, FilterList, FilterListType, RoutingConfig, RoutingMode, UpdatePolicy,
};
use zen_core::config_apps::AppRuleConfig;
use zen_core::migrations::{self, CONFIG_COMPAT_VERSION, PRE_MIGRATION_VERSION};

fn unique_dir(tag: &str) -> std::path::PathBuf {
    zen_core::test_support::unique_dir(tag)
}

fn apply_result(cfg: &mut Config, version: &str) -> zen_core::Result<()> {
    let migration = migrations::migrations()
        .iter()
        .find(|m| m.version == version)
        .unwrap_or_else(|| panic!("migration {version} not found"));
    let mut effects = Vec::new();
    (migration.apply)(cfg, &mut effects)
}

fn apply(cfg: &mut Config, version: &str) {
    let _ = apply_result(cfg, version);
}

/// 第二次运行必须不改配置（值幂等）；v0.3/v0.10/v0.11/v0.18 的重复 URL 错误
/// （Go `AddFilterList` 同款）不视为幂等失败，只要配置不变即可。
fn assert_second_run_no_change(cfg: &mut Config, version: &str) {
    let snapshot = cfg.clone();
    let second = apply_result(cfg, version);
    assert_eq!(
        *cfg, snapshot,
        "{version} 第二次运行不得改动配置（幂等）；第二次结果={second:?}"
    );
}

fn list(url: &str, kind: FilterListType, enabled: bool) -> FilterList {
    FilterList {
        name: String::new(),
        kind,
        url: url.to_string(),
        enabled,
        trusted: false,
        locales: Vec::new(),
    }
}

const BASE: &str =
    "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_2_Base/filter.txt";
const SPYWARE: &str =
    "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_3_Spyware/filter.txt";
const OLD_EASYLIST: &str =
    "https://easylist-downloads.adblockplus.org/easylist_noelemhide.txt";
const OLD_HU: &str = "https://raw.githubusercontent.com/hufilter/hufilter/master/hufilter.txt";
const NEW_HU: &str = "https://filters.hufilter.hu/hufilter-adguard.txt";
const OLD_IS: &str = "https://adblock.gardar.net/is.abp.txt";
const NEW_IS: &str = "https://raw.githubusercontent.com/brave/adblock-lists/master/custom/is.txt";
const OLD_RU: &str = "https://easylist-downloads.adblockplus.org/ruadlist.txt";
const OLD_PHISHING: &str =
    "https://malware-filter.gitlab.io/malware-filter/phishing-filter.txt";
const ZEN_ADS_OLD: &str =
    "https://raw.githubusercontent.com/ZenPrivacy/filter-lists/master/ads/ads.txt";
const ZEN_PRIVACY_OLD: &str =
    "https://raw.githubusercontent.com/ZenPrivacy/filter-lists/master/privacy/privacy.txt";
const ZEN_ADS_JSDELIVR: &str =
    "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/ads/ads.txt";
const YT_MAIN: &str =
    "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/no-doomscroll/youtube/main-zen.txt";
const YT_SHORTS: &str =
    "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/no-doomscroll/youtube/shorts-zen.txt";
const STALE_ANTI_ADBLOCK: &str =
    "https://raw.githubusercontent.com/olegwukr/polish-privacy-filters/master/anti-adblock.txt";

// ---------------------------------------------------------------------------
// 1) 18 条迁移逐条幂等
// ---------------------------------------------------------------------------

#[test]
fn v0_3_0_idempotent() {
    let mut c = Config::default();
    apply(&mut c, "v0.3.0");
    assert_eq!(c.filter.filter_lists.len(), 1);
    assert_second_run_no_change(&mut c, "v0.3.0");
}

#[test]
fn v0_6_0_idempotent() {
    let mut c = Config::default();
    c.filter.filter_lists = vec![list(BASE, FilterListType::Ads, false)];
    apply(&mut c, "v0.6.0");
    assert!(c.filter.filter_lists[0].enabled);
    assert_second_run_no_change(&mut c, "v0.6.0");
}

#[test]
fn v0_7_0_idempotent() {
    let mut c = Config::default();
    c.filter.filter_lists = vec![
        list(BASE, FilterListType::Ads, true),
        list(SPYWARE, FilterListType::Privacy, true),
        list(OLD_EASYLIST, FilterListType::Ads, true),
    ];
    apply(&mut c, "v0.7.0");
    assert!(c.filter.filter_lists[0].trusted);
    assert!(c.filter.filter_lists[1].trusted);
    assert_eq!(c.filter.filter_lists[2].url, "https://easylist.to/easylist/easylist.txt");
    assert_second_run_no_change(&mut c, "v0.7.0");
}

#[test]
fn v0_9_0_idempotent() {
    let mut c = Config::default();
    c.update_policy = UpdatePolicy::Disabled;
    apply(&mut c, "v0.9.0");
    assert_eq!(c.update_policy, UpdatePolicy::Prompt);
    assert_second_run_no_change(&mut c, "v0.9.0");
}

#[test]
fn v0_10_0_idempotent() {
    let mut c = Config::default();
    c.filter.filter_lists = vec![list(OLD_HU, FilterListType::Regional, false)];
    apply(&mut c, "v0.10.0");
    assert_eq!(c.filter.filter_lists[0].url, NEW_HU);
    assert_eq!(c.filter.filter_lists.len(), 2);
    assert_second_run_no_change(&mut c, "v0.10.0");
}

#[test]
fn v0_11_0_idempotent() {
    let mut c = Config::default();
    c.filter.filter_lists = vec![
        list(OLD_IS, FilterListType::Regional, false),
        list(OLD_RU, FilterListType::Regional, false),
    ];
    apply(&mut c, "v0.11.0");
    assert_eq!(c.filter.filter_lists[0].url, NEW_IS);
    assert_eq!(c.filter.filter_lists.len(), 3);
    assert_second_run_no_change(&mut c, "v0.11.0");
}

#[test]
fn v0_11_3_idempotent() {
    let mut c = Config::default();
    c.filter.filter_lists = vec![list(OLD_PHISHING, FilterListType::Malware, true)];
    apply(&mut c, "v0.11.3");
    assert_eq!(
        c.filter.filter_lists[0].url,
        "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt"
    );
    assert_second_run_no_change(&mut c, "v0.11.3");
}

#[test]
fn v0_12_0_idempotent_windows_noop() {
    let mut c = Config::default();
    assert!(apply_result(&mut c, "v0.12.0").is_ok(), "Windows 上 v0.12.0 应为 no-op");
    assert_second_run_no_change(&mut c, "v0.12.0");
}

#[test]
fn v0_13_0_idempotent() {
    let mut c = Config::default();
    c.update_policy = UpdatePolicy::Prompt;
    apply(&mut c, "v0.13.0");
    assert_eq!(c.update_policy, UpdatePolicy::Automatic);
    assert_second_run_no_change(&mut c, "v0.13.0");
}

#[test]
fn v0_16_0_idempotent() {
    let mut c = Config::default();
    c.filter.my_rules = vec!["||a.example^".to_string()];
    c.filter.rules = vec!["||old.example^".to_string()];
    apply(&mut c, "v0.16.0");
    assert_eq!(c.filter.rules, vec!["||a.example^".to_string()]);
    assert_second_run_no_change(&mut c, "v0.16.0");
}

#[test]
fn v0_17_0_idempotent() {
    let mut c = Config::default();
    apply(&mut c, "v0.17.0");
    assert_eq!(c.filter.asset_port, 26514);
    assert_second_run_no_change(&mut c, "v0.17.0");
}

#[test]
fn v0_18_0_idempotent() {
    let mut c = Config::default();
    apply(&mut c, "v0.18.0");
    assert_eq!(c.filter.filter_lists.len(), 9);
    assert_second_run_no_change(&mut c, "v0.18.0");
}

#[test]
fn v0_19_0_idempotent() {
    let mut c = Config::default();
    c.filter.filter_lists = vec![
        list(ZEN_ADS_OLD, FilterListType::Ads, false),
        list(YT_MAIN, FilterListType::DigitalWellbeing, false),
        list(ZEN_PRIVACY_OLD, FilterListType::Privacy, true),
        list(YT_SHORTS, FilterListType::DigitalWellbeing, true),
    ];
    apply(&mut c, "v0.19.0");
    assert_eq!(c.filter.filter_lists[0].url, ZEN_ADS_JSDELIVR);
    assert!(!c.filter.filter_lists[0].enabled);
    assert!(c.filter.filter_lists[1].enabled);
    assert_second_run_no_change(&mut c, "v0.19.0");
}

#[test]
fn v0_21_0_idempotent() {
    let mut c = Config::default();
    c.filter.filter_lists = vec![list(ZEN_ADS_JSDELIVR, FilterListType::Ads, true)];
    c.proxy.routing = RoutingConfig {
        mode: RoutingMode::Allowlist,
        app_paths: vec!["C:\\Tools\\app.exe".to_string()],
        apps: Vec::new(),
    };
    apply(&mut c, "v0.21.0");
    assert_eq!(
        c.filter.filter_lists[0].url,
        "https://cdn.jsdelivr.net/gh/irbis-sh/filter-lists@master/ads/ads.txt"
    );
    assert_eq!(c.proxy.routing, RoutingConfig::default());
    assert_second_run_no_change(&mut c, "v0.21.0");
}

#[test]
fn v0_22_0_idempotent() {
    let mut c = Config::default();
    c.filter.filter_lists = vec![
        list("https://example.invalid/keep.txt", FilterListType::Custom, true),
        list(STALE_ANTI_ADBLOCK, FilterListType::Privacy, true),
        list(STALE_ANTI_ADBLOCK, FilterListType::Privacy, true),
    ];
    apply(&mut c, "v0.22.0");
    assert_eq!(c.filter.filter_lists.len(), 1);
    assert_second_run_no_change(&mut c, "v0.22.0");
}

#[test]
fn v0_25_0_idempotent_windows_noop() {
    let mut c = Config::default();
    assert!(apply_result(&mut c, "v0.25.0").is_ok(), "Windows 上 v0.25.0 应为 no-op");
    assert_second_run_no_change(&mut c, "v0.25.0");
}

#[test]
fn v0_26_1_idempotent_noop() {
    // 官方 v0.26.1 给缺 keyStorage 的配置补 "disk"；Rust 无该字段（硬件密钥未实现），
    // 迁移条目保留为空操作，只推进版本门。
    let mut c = Config::default();
    assert!(apply_result(&mut c, "v0.26.1").is_ok(), "v0.26.1 应为 no-op");
    assert_second_run_no_change(&mut c, "v0.26.1");
}

#[test]
fn v0_27_0_idempotent_migrates_urls_and_dedupes() {
    let mut c = Config::default();
    c.filter.filter_lists = vec![
        list(BASE, FilterListType::Ads, true),
        list(SPYWARE, FilterListType::Privacy, true),
        list("https://example.invalid/keep.txt", FilterListType::Custom, true),
    ];
    apply(&mut c, "v0.27.0");
    assert_eq!(
        c.filter.filter_lists[0].url,
        "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/windows/filters/2.txt"
    );
    assert!(c.filter.filter_lists[0].enabled);
    assert_eq!(
        c.filter.filter_lists[1].url,
        "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/windows/filters/3.txt"
    );
    assert_eq!(c.filter.filter_lists[2].url, "https://example.invalid/keep.txt");
    assert_second_run_no_change(&mut c, "v0.27.0");
}

// ---------------------------------------------------------------------------
// 2) last_migration 版本门
// ---------------------------------------------------------------------------

#[test]
fn gate_old_marker_runs_only_newer_versions() {
    let mut c = Config::default();
    let run = migrations::run_migrations(&mut c, "v0.19.0");
    assert!(run.parsed);
    assert_eq!(run.applied, vec!["v0.21.0", "v0.22.0", "v0.25.0", "v0.26.1", "v0.27.0"]);
    assert!(run.failed.is_empty());
}

#[test]
fn gate_equal_marker_skips_all() {
    let mut c = Config::default();
    let run = migrations::run_migrations(&mut c, CONFIG_COMPAT_VERSION);
    assert!(run.parsed);
    assert!(run.applied.is_empty());
    assert_eq!(c, Config::default());
}

#[test]
fn gate_newer_marker_skips_all() {
    let mut c = Config::default();
    let run = migrations::run_migrations(&mut c, "v0.30.0");
    assert!(run.parsed);
    assert!(run.applied.is_empty());
    assert_eq!(c, Config::default());
}

#[test]
fn gate_invalid_marker_skips_all() {
    let mut c = Config::default();
    let run = migrations::run_migrations(&mut c, "development");
    assert!(!run.parsed);
    assert!(run.applied.is_empty());
    assert_eq!(c, Config::default());
}

#[test]
fn gate_pre_migration_version_runs_all_18() {
    let mut c = Config::default();
    let run = migrations::run_migrations(&mut c, PRE_MIGRATION_VERSION);
    assert_eq!(run.applied.len(), 18, "18 条迁移都应执行");
    assert!(run.failed.is_empty(), "空配置上不应失败: {:?}", run.failed);
}

#[test]
fn store_first_launch_skips_and_writes_compat_marker() {
    let dir = unique_dir("migrations-it-first");
    let store = ConfigStore::load_from(&dir).expect("load");
    assert!(store.first_launch());
    let run = store.run_startup_migrations();
    assert!(run.applied.is_empty(), "首启不得执行迁移");
    assert_eq!(
        std::fs::read_to_string(dir.join("last_migration")).unwrap().trim(),
        CONFIG_COMPAT_VERSION
    );
}

#[test]
fn store_old_config_migrates_once_then_second_run_is_noop() {
    let dir = unique_dir("migrations-it-once");
    let legacy = serde_json::json!({
        "filter": {"filterLists": [
            {"name": "hufilter", "type": "regional", "url": OLD_HU, "enabled": false}
        ]}
    });
    std::fs::write(
        dir.join("config.json"),
        serde_json::to_string(&legacy).unwrap(),
    )
    .unwrap();
    let store = ConfigStore::load_from(&dir).expect("load");
    assert!(!store.first_launch());
    let run1 = store.run_startup_migrations();
    assert!(!run1.applied.is_empty(), "缺 marker 应从 v0.0.0 起跑迁移");
    assert!(store
        .snapshot()
        .filter
        .filter_lists
        .iter()
        .any(|l| l.url == NEW_HU));
    let bytes_after_first = std::fs::read(dir.join("config.json")).unwrap();
    let run2 = store.run_startup_migrations();
    assert!(run2.applied.is_empty(), "标记已到当前版本，第二次不得再迁移");
    assert_eq!(
        bytes_after_first,
        std::fs::read(dir.join("config.json")).unwrap(),
        "第二次运行不得改写配置"
    );
}

// ---------------------------------------------------------------------------
// 3) 已修复缺陷回归（BUG-19/20/21；2026-12-09 属主修复后转常开）
// ---------------------------------------------------------------------------

/// P1：`config.rs` 的 `load_from` 仍调用旧 `migrate()`（先 drain myRules 并清空），
/// 导致版本门执行 v0.16.0 时 `rules = my_rules`（空）把用户规则覆盖为空。
/// Go 期望：v0.16.0 执行后 `rules == 迁移前的 myRules`。
#[test]
fn old_config_keeps_rules_through_myrules_migration() {
    let dir = unique_dir("migrations-it-p1");
    let legacy = serde_json::json!({
        "filter": {
            "myRules": ["||a.example^"],
            "rules": ["||b.example^"]
        }
    });
    std::fs::write(
        dir.join("config.json"),
        serde_json::to_string(&legacy).unwrap(),
    )
    .unwrap();
    let store = ConfigStore::load_from(&dir).expect("load");
    let run = store.run_startup_migrations();
    assert!(!run.applied.is_empty());
    let cfg = store.snapshot();
    assert_eq!(
        cfg.filter.rules,
        vec!["||a.example^".to_string()],
        "v0.16.0 应把 myRules 复制进 rules（Go `migrations.go:176-181`）"
    );
}

/// P0-2（2026-12-09 用户裁决；**唯一偏离 Go 处**）：缺 `last_migration` 会从
/// `v0.0.0` 重放迁移；此时若 `myRules` 缺失而 `rules` 非空，`v0.16.0` 不得清空
/// `rules`（Go `migrations.go:176-180` 会清空，但"从备份恢复 JSON 没带 marker"
/// 场景下丢用户规则不可接受），且必须落一行 WARN 留痕。
#[test]
fn v0_16_0_keeps_rules_when_myrules_missing() {
    let dir = unique_dir("migrations-it-p0-2");
    let legacy = serde_json::json!({
        "filter": {
            "rules": ["||keep.example^", "||keep2.example^"]
        }
    });
    std::fs::write(
        dir.join("config.json"),
        serde_json::to_string(&legacy).unwrap(),
    )
    .unwrap();

    let store = ConfigStore::load_from(&dir).expect("load");
    let run = store.run_startup_migrations();
    assert!(!run.applied.is_empty(), "缺 marker 应触发迁移重放");
    let cfg = store.snapshot();
    assert_eq!(
        cfg.filter.rules,
        vec!["||keep.example^".to_string(), "||keep2.example^".to_string()],
        "缺 myRules 时 v0.16.0 必须保留既有 rules"
    );
    let saved: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        saved["filter"]["rules"].as_array().unwrap().len(),
        2,
        "落盘后规则条数不得减少"
    );
    let warned = zen_core::log::recent(400)
        .iter()
        .any(|line| line.contains("已保留现有 rules"));
    assert!(warned, "缺 myRules 时必须留 WARN 一行（含“已保留现有 rules”）");
}

/// P2：`run_startup_migrations` 结尾无条件写 `CONFIG_COMPAT_VERSION`，
/// 会把更高版本的 marker（Go v0.30.0）降级；Go 在解析失败时也不写标记。
#[test]
fn newer_marker_is_not_downgraded_by_startup_migrations() {
    let dir = unique_dir("migrations-it-p2");
    let raw = serde_json::json!({
        "filter": {"filterLists": [
            {"name": "hufilter", "type": "regional", "url": OLD_HU, "enabled": false}
        ]}
    });
    std::fs::write(dir.join("config.json"), serde_json::to_string(&raw).unwrap()).unwrap();
    std::fs::write(dir.join("last_migration"), "v0.30.0").unwrap();

    let before = std::fs::read(dir.join("config.json")).unwrap();
    let store = ConfigStore::load_from(&dir).expect("load");
    let run = store.run_startup_migrations();
    assert!(run.applied.is_empty(), "更高 marker 不应触发迁移");
    assert_eq!(
        std::fs::read_to_string(dir.join("last_migration")).unwrap().trim(),
        "v0.30.0",
        "只升不降：更高版本 marker 不得被写回 v0.27.0"
    );
    assert_eq!(before, std::fs::read(dir.join("config.json")).unwrap());
}

/// 官方 v0.27.0 的升级路径验收：Go/官方 v0.25.x–v0.26.x 写出的 `last_migration=v0.26.0`
/// 配置启动时必须经过 v0.26.1（no-op）与 v0.27.0（URL 迁移），且升级只发生一次。
#[test]
fn store_upgrade_from_v0260_replaces_adguard_urls_once() {
    let dir = unique_dir("migrations-it-v0270-store");
    let legacy = serde_json::json!({
        "filter": {"filterLists": [
            {"name": "AdGuard Base filter", "type": "ads", "url": BASE, "enabled": true, "trusted": true},
            {"name": "AdGuard Spyware filter", "type": "privacy", "url": SPYWARE, "enabled": true}
        ]}
    });
    std::fs::write(dir.join("config.json"), serde_json::to_vec(&legacy).unwrap()).unwrap();
    std::fs::write(dir.join("last_migration"), "v0.26.0").unwrap();

    let store = ConfigStore::load_from(&dir).expect("load");
    let run = store.run_startup_migrations();
    assert_eq!(run.applied, vec!["v0.26.1", "v0.27.0"]);
    assert!(run.failed.is_empty());
    let cfg = store.snapshot();
    assert_eq!(
        cfg.filter.filter_lists[0].url,
        "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/windows/filters/2.txt"
    );
    assert_eq!(cfg.filter.filter_lists[0].name, "AdGuard Base filter");
    assert!(cfg.filter.filter_lists[0].trusted);
    assert_eq!(
        cfg.filter.filter_lists[1].url,
        "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/windows/filters/3.txt"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("last_migration")).unwrap().trim(),
        "v0.27.0"
    );
    let rerun = store.run_startup_migrations();
    assert!(rerun.applied.is_empty(), "升级后不得二次迁移");
}

/// P3：`save_locked` 直接 `serde_json::to_vec(Config)`，加载文档里的未知键在迁移落盘时丢失。
/// 真实场景：旧 Zen 写下的新字段 / 未来版本字段，Rust 迁移一次后必须原样保留。
#[test]
fn unknown_fields_survive_migration_save() {
    let dir = unique_dir("migrations-it-p3");
    let legacy = serde_json::json!({
        "filter": {
            "filterLists": [
                {"name": "keep", "type": "custom", "url": "https://example.invalid/keep.txt",
                 "enabled": true, "futureItemField": {"a": 1}},
                {"name": "hufilter", "type": "regional", "url": OLD_HU, "enabled": false}
            ],
            "myRules": [],
            "futureFilterKey": 42
        },
        "proxy": {"port": 8080, "futureProxyKey": {"nested": true}},
        "futureTop": "keep-me"
    });
    std::fs::write(
        dir.join("config.json"),
        serde_json::to_string_pretty(&legacy).unwrap(),
    )
    .unwrap();

    let store = ConfigStore::load_from(&dir).expect("load");
    let run = store.run_startup_migrations();
    assert!(!run.applied.is_empty());

    let saved: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(saved["futureTop"].as_str(), Some("keep-me"));
    assert_eq!(saved["filter"]["futureFilterKey"].as_i64(), Some(42));
    assert_eq!(saved["proxy"]["futureProxyKey"]["nested"].as_bool(), Some(true));
    let keep = saved["filter"]["filterLists"]
        .as_array()
        .expect("filter lists")
        .iter()
        .find(|l| l["url"].as_str() == Some("https://example.invalid/keep.txt"))
        .expect("unmigrated list still present");
    assert_eq!(keep["futureItemField"]["a"].as_i64(), Some(1));
}

// ---------------------------------------------------------------------------
// 4) 2026-12-12 迁移丢数据回归：重放只填空缺字段，不得覆盖用户已有字段
// ---------------------------------------------------------------------------

/// 真实形状的 v0.15 配置（`config.json` 存在但缺 `last_migration` ⇒ 从 `v0.0.0` 重放全部
/// 18 条迁移），跑完必须：
/// - `routing.apps` / `routing.mode` / `ignoredHosts` / 自定义端口 / `rules` /
///   `filterLists` / `regexFallback` / `upstream` 逐值不变；
/// - 只有迁移新增的字段被填（`filter.assetPort`、新增列表）；
/// - 迁移前把原文件备份一份（`config.json.bak-<版本>-<unix秒>`），第二次不迁移不再备份。
///
/// 缺陷史：`crates/zen-core/src/migrations.rs` 旧 `v0_21_0` 用整对象赋值重建
/// `proxy.routing`，把 `routing.apps` 清空并落盘（实测 `测试临时/func-verify-20261212/C`，
/// 启动自报「按应用分流：未启用（生效规则 0 条；来源=default…）」）。
#[test]
fn full_replay_keeps_user_fields_and_only_fills_new_ones() {
    let dir = unique_dir("migrations-it-v015-shape");
    let legacy = serde_json::json!({
        "filter": {
            "filterLists": [
                {"name": "keep", "type": "custom",
                 "url": "https://example.invalid/keep.txt", "enabled": true}
            ],
            "myRules": [],
            "rules": ["||127.0.0.1^"],
            "regexFallback": false
        },
        "locale": "zh-CN",
        "proxy": {
            "ignoredHosts": ["example.invalid", "*.local"],
            "pacPort": 0,
            "port": 4512,
            "routing": {
                "appPaths": [],
                "apps": [
                    {"process": "curl.exe", "mode": "direct"},
                    {"process": "chrome.exe", "mode": "block"}
                ],
                "mode": "blocklist"
            },
            "upstream": {
                "enabled": true,
                "type": "http",
                "host": "10.9.8.7",
                "port": 3128,
                "username": "user1",
                "password": "p4ss",
                "tls": {"ca_file": "", "insecure": false}
            }
        }
    });
    std::fs::write(dir.join("config.json"), serde_json::to_vec(&legacy).unwrap()).unwrap();
    let original_bytes = std::fs::read(dir.join("config.json")).unwrap();

    let store = ConfigStore::load_from(&dir).expect("load");
    assert!(!store.first_launch(), "config.json 已存在 ⇒ 非首启，会跑迁移");
    let run = store.run_startup_migrations();
    assert!(!run.applied.is_empty(), "缺 marker 应重放全部迁移");
    assert!(run.failed.is_empty(), "重放不应有失败: {:?}", run.failed);

    let cfg = store.snapshot();
    // —— 用户已有字段：逐值不变 ——
    assert_eq!(
        cfg.proxy.routing.apps,
        vec![
            AppRuleConfig::new("curl.exe", "direct"),
            AppRuleConfig::new("chrome.exe", "block"),
        ],
        "routing.apps 被迁移改动（2026-12-12 缺陷：v0.21.0 整对象重建 routing）"
    );
    assert_eq!(cfg.proxy.routing.mode, RoutingMode::Blocklist);
    assert!(cfg.proxy.routing.app_paths.is_empty());
    assert_eq!(
        cfg.proxy.ignored_hosts,
        vec!["example.invalid".to_string(), "*.local".to_string()],
        "ignoredHosts 不得被迁移改写"
    );
    assert_eq!(cfg.proxy.port, 4512, "自定义端口不得被迁移改写");
    assert_eq!(
        cfg.filter.rules,
        vec!["||127.0.0.1^".to_string()],
        "缺 myRules 时 rules 不得被清空"
    );
    assert!(!cfg.filter.regex_fallback, "用户关掉的 regexFallback 不得被重置");
    assert_eq!(cfg.locale, "zh-CN");
    assert_eq!(cfg.proxy.upstream.host, "10.9.8.7", "upstream 不得被迁移改写");
    assert_eq!(cfg.proxy.upstream.port, 3128);
    assert!(cfg.proxy.upstream.enabled);

    // —— 迁移的本职：只填补新增字段 ——
    assert_eq!(cfg.filter.asset_port, 26514, "v0.17.0 应填 filter.assetPort");
    assert!(
        cfg.filter
            .filter_lists
            .iter()
            .any(|l| l.url == "https://example.invalid/keep.txt"),
        "用户自有列表必须保留"
    );
    assert!(
        cfg.filter.filter_lists.len() > 1,
        "v0.18.0 等应追加新列表（新增字段填充生效）"
    );

    // —— 落盘结果同样是保留后的值 ——
    let saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("config.json")).unwrap()).unwrap();
    assert_eq!(
        saved["proxy"]["routing"]["apps"].as_array().map(|a| a.len()),
        Some(2),
        "落盘后 routing.apps 条数不得减少"
    );
    assert_eq!(saved["proxy"]["port"].as_i64(), Some(4512));
    assert_eq!(saved["proxy"]["upstream"]["host"].as_str(), Some("10.9.8.7"));

    // —— 附加防线：迁移前备份，且只留一份、内容＝迁移前原文 ——
    let backups: Vec<String> = std::fs::read_dir(&dir)
        .expect("read cfg dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("config.json.bak-"))
        .collect();
    assert_eq!(backups.len(), 1, "迁移后应只留一份备份: {backups:?}");
    assert_eq!(
        std::fs::read(dir.join(&backups[0])).unwrap(),
        original_bytes,
        "备份内容必须是迁移前的 config.json 原文"
    );

    // —— 幂等：第二次启动不再迁移、配置逐字节不变、不再产生新备份 ——
    let bytes_after_first = std::fs::read(dir.join("config.json")).unwrap();
    let run2 = store.run_startup_migrations();
    assert!(run2.applied.is_empty(), "标记已到当前版本，第二次不得再迁移");
    assert_eq!(
        bytes_after_first,
        std::fs::read(dir.join("config.json")).unwrap(),
        "第二次运行不得改写配置"
    );
    let backups_after_second = std::fs::read_dir(&dir)
        .expect("read cfg dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("config.json.bak-"))
        .count();
    assert_eq!(backups_after_second, 1, "第二次不迁移，不得再多出备份");
}

/// 失败路径（S3 预检①）：迁移前备份读不到原文件时，只落日志、不阻断迁移，也不 panic。
///
/// 触发方式：`ConfigStore::load_from` 之后、迁移之前把 `config.json` 换成目录——
/// 备份的 `std::fs::read` 必然失败，但迁移本身（纯内存）必须照常完成。
#[test]
fn backup_read_failure_does_not_block_migration() {
    let dir = unique_dir("migrations-it-backup-fail");
    let legacy = serde_json::json!({"filter": {"rules": ["||keep.example^"]}});
    std::fs::write(dir.join("config.json"), serde_json::to_vec(&legacy).unwrap()).unwrap();
    let store = ConfigStore::load_from(&dir).expect("load");
    assert!(!store.first_launch());
    std::fs::remove_file(dir.join("config.json")).expect("remove config.json");
    std::fs::create_dir(dir.join("config.json")).expect("mkdir config.json to break backup read");

    let run = store.run_startup_migrations();
    assert!(!run.applied.is_empty(), "备份失败不得阻断迁移");
    assert!(run.failed.is_empty(), "迁移本身不应失败: {:?}", run.failed);
    assert_eq!(
        store.snapshot().filter.rules,
        vec!["||keep.example^".to_string()],
        "迁移在内存中的结果必须完整"
    );
    let logged = zen_core::log::recent(400)
        .iter()
        .any(|line| line.contains("迁移前备份：读取") && line.contains("失败"));
    assert!(logged, "备份读取失败必须落日志（禁止静默失败）");
    println!("PREFLIGHT_FAILPATH_OK applied={}", run.applied.len());
}

/// 边界输入（S3 预检②）：`apps` 缺失 / 为 `null`（Go 写出的真旧配置形状之一）时必须回落空表，
/// 且 v0.21.0 仍按 Go 语义重置 `mode`/`app_paths`——防止守卫被写成"一刀切不迁移"。
#[test]
fn v210_boundary_apps_missing_or_null_still_resets() {
    let missing: Config = serde_json::from_value(serde_json::json!({
        "proxy": {"routing": {"mode": "allowlist", "appPaths": ["C:\\Tools\\a.exe"]}}
    }))
    .expect("deserialize routing without apps key");
    let mut c = missing;
    assert!(c.proxy.routing.apps.is_empty(), "缺 apps 键应回落空表");
    apply(&mut c, "v0.21.0");
    assert_eq!(c.proxy.routing.mode, RoutingMode::Blocklist, "缺 apps 时仍按 Go 重置 mode");
    assert!(c.proxy.routing.app_paths.is_empty(), "缺 apps 时仍按 Go 重置 appPaths");

    let null_apps: Config = serde_json::from_value(serde_json::json!({
        "proxy": {"routing": {"mode": "allowlist", "apps": null}}
    }))
    .expect("deserialize routing with null apps");
    let mut c2 = null_apps;
    assert!(c2.proxy.routing.apps.is_empty(), "apps=null 应回落空表");
    apply(&mut c2, "v0.21.0");
    assert_eq!(c2.proxy.routing.mode, RoutingMode::Blocklist);
    println!("PREFLIGHT_BOUNDARY_OK missing_and_null_reset_to_blocklist");
}

/// 共享状态消费者（S3 预检③）：迁移后 `ConfigStore::routing()` 与 `snapshot()` 的读者看到的
/// `apps` 仍是配置里的值。消费方：`crates/zen-net/src/app.rs` 启动期一次性读它建分流表。
#[test]
fn consumer_reads_routing_apps_after_replay() {
    let dir = unique_dir("migrations-it-consumer");
    let legacy = serde_json::json!({
        "proxy": {"routing": {
            "mode": "blocklist",
            "apps": [{"process": "curl.exe", "mode": "direct"}]
        }}
    });
    std::fs::write(dir.join("config.json"), serde_json::to_vec(&legacy).unwrap()).unwrap();
    let store = ConfigStore::load_from(&dir).expect("load");
    let run = store.run_startup_migrations();
    assert!(!run.applied.is_empty(), "缺 marker 应重放迁移");
    let via_store = store.routing();
    assert_eq!(
        via_store.apps,
        vec![AppRuleConfig::new("curl.exe", "direct")],
        "ConfigStore::routing() 读到的 apps 被迁移清空"
    );
    assert_eq!(store.snapshot().proxy.routing.apps.len(), 1);
    println!("PREFLIGHT_CONSUMER_OK apps={}", via_store.apps.len());
}
