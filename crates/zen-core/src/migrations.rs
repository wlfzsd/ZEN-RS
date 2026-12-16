//! 配置版本迁移，逐条对应官方 `internal/config/legacy_migrations.go`（v0.3.0–v0.27.0，
//! 官方 master 已在 v0.29 起把该表冻结、新迁移改走 `migrations.go` 的计数模型）。
//!
//! Go 版的行为模型（官方 v0.31.2/master 仍先跑 legacy 表）：
//! 1. 启动时 `RunMigrations()` 读 `ConfigDir/last_migration`；首启（配置文件由本次进程创建）
//!    不迁移、直接写 [`CONFIG_COMPAT_VERSION`]（官方 `writeLastMigration()` 写
//!    legacy 表最后一条版本 `v0.27.0`）；老配置缺该文件视为 `v0.0.0`。
//! 2. 按版本顺序，只运行**标记版本之后**的迁移；每条迁移在 Go 里用 `Config.update()` 立即落盘
//!    （Rust 由 `ConfigStore::run_startup_migrations` 在本轮成功后统一落盘一次，结果等价）。
//! 3. 单条迁移失败只记日志并继续下一条；无论成败，结尾都把当前版本写回标记文件。
//! 4. 版本比较用 `semver.ParseTolerant`（容忍 `v` 前缀、空格、`-pre` 后缀）。
//! 5. 开发版（`Version == "development"`）整体跳过迁移。
//!
//! Rust 侧的差异（有意为之，均不影响配置结果）：
//! - 版本标记写的是 [`CONFIG_COMPAT_VERSION`]（官方 legacy 表末版 `v0.27.0`），而不是 crate
//!   版本 `0.1.0`。写 `v0.27.0` 与官方 `writeLastMigration()` 写出的值一致，Go/Rust 可互换启动。
//! - 官方 v0.31.2 起 `applied_migrations` 计数模型只含 1 条 Linux 旧目录清理迁移（Windows 上
//!   直接 no-op）；Rust 未接该计数机制与 Linux 专用迁移，见报告「剩余缺口」。
//! - autostart 相关副作用（v0.9.0 的"禁用再启用"、v0.12.0 的 darwin 分支、v0.25.0 的
//!   linux 分支）在 zen-core 里不能直接执行（依赖方向禁止回指 zen-net）。迁移函数把副作用
//!   作为 [`MigrationEffect`] 返回，由 `zen-net::app` 启动时用真实 autostart 管理器执行。
//! - `v0.12.0`/`v0.25.0` 是 macOS/Linux 专用迁移，本移植只发 Windows 版：按 Go 在 Windows
//!   上的行为，它们是 no-op，函数体里保留原语义注释以便日后扩平台。
//! - `v0.26.1`（官方给缺失的 `certmanager.keyStorage` 补 `"disk"`）在 Rust 无对应字段
//!   （硬件密钥存储未实现，见 gap register 的 OF-HWKEY/G14），迁移条目保留为空操作以推进
//!   版本门，不伪造 `keyStorage` 配置键。

use crate::config::{Config, FilterList, FilterListType, RoutingConfig, RoutingMode, UpdatePolicy};
use crate::error::{ErrorKind, Result, ZenError};
use crate::{zlog_error, zlog_info, zlog_warn};

/// 迁移标记写入的"当前版本"。取值依据：官方 `internal/config/legacy_migrations.go:451`
/// `lastLegacyVersion = legacyMigrations[len-1].version` = `v0.27.0`（`writeLastMigration()`
/// 首启与收尾都写该值；v0.31.2 与 master 同）。旧值 `v0.25.1` 是 2026-12 前的审计基线。
pub const CONFIG_COMPAT_VERSION: &str = "v0.27.0";

/// 缺 `last_migration` 文件时的起点（`migrations.go:424`）。
pub const PRE_MIGRATION_VERSION: &str = "v0.0.0";

/// 迁移可能产生的配置外副作用；由上层（zen-net）执行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationEffect {
    /// v0.9.0（Windows/Linux）：开机自启已开启时禁用再启用，以刷新自启命令。
    ///
    /// Go 依据：`migrations.go:69-82`（`runtime.GOOS != "darwin"` 分支）。
    ReenableAutostart,
}

/// 一条版本迁移。
pub struct Migration {
    pub version: &'static str,
    /// 参数：配置 + 副作用收集器。失败时上层只记日志、继续后续迁移（同 Go）。
    pub apply: fn(&mut Config, &mut Vec<MigrationEffect>) -> Result<()>,
}

/// 迁移表，顺序与 Go `migrations.go:26-402` 完全一致；禁止重排。
pub fn migrations() -> &'static [Migration] {
    &MIGRATIONS
}

static MIGRATIONS: [Migration; 18] = [
    Migration { version: "v0.3.0", apply: v0_3_0 },
    Migration { version: "v0.6.0", apply: v0_6_0 },
    Migration { version: "v0.7.0", apply: v0_7_0 },
    Migration { version: "v0.9.0", apply: v0_9_0 },
    Migration { version: "v0.10.0", apply: v0_10_0 },
    Migration { version: "v0.11.0", apply: v0_11_0 },
    Migration { version: "v0.11.3", apply: v0_11_3 },
    Migration { version: "v0.12.0", apply: v0_12_0 },
    Migration { version: "v0.13.0", apply: v0_13_0 },
    Migration { version: "v0.16.0", apply: v0_16_0 },
    Migration { version: "v0.17.0", apply: v0_17_0 },
    Migration { version: "v0.18.0", apply: v0_18_0 },
    Migration { version: "v0.19.0", apply: v0_19_0 },
    Migration { version: "v0.21.0", apply: v0_21_0 },
    Migration { version: "v0.22.0", apply: v0_22_0 },
    Migration { version: "v0.25.0", apply: v0_25_0 },
    Migration { version: "v0.26.1", apply: v0_26_1 },
    Migration { version: "v0.27.0", apply: v0_27_0 },
];

// ---------------------------------------------------------------------------
// 版本比较（Go `semver.ParseTolerant` 的等价实现）
// ---------------------------------------------------------------------------

/// 宽松解析版本为 `(major, minor, patch)`；实现在 [`crate::version`]，供更新检查共用。
///
/// 容忍：首尾空白、`v`/`V` 前缀、1-3 段数字（缺省段补 0）、`-prerelease`/`+build` 后缀。
/// 无法解析返回 `None`（Go 侧记日志后放弃迁移，不猜）。
pub use crate::version::parse_version_tolerant;

// ---------------------------------------------------------------------------
// 迁移执行
// ---------------------------------------------------------------------------

/// 一次迁移运行的结果（供调用方执行副作用与写审计日志）。
#[derive(Debug, Default)]
pub struct MigrationRun {
    /// 成功执行的迁移版本。
    pub applied: Vec<&'static str>,
    /// 失败的迁移及错误文本（失败不阻断后续迁移，同 Go）。
    pub failed: Vec<(&'static str, String)>,
    /// 需要上层执行的副作用。
    pub effects: Vec<MigrationEffect>,
    /// 是否解析成功；false 表示标记版本非法，整轮未运行。
    pub parsed: bool,
}

/// 只运行版本大于 `last_version` 的迁移（纯内存，不落盘；由调用方负责持久化）。
///
/// `last_version` 语义同 Go：首启应传 [`CONFIG_COMPAT_VERSION`]（不迁移），
/// 缺标记文件传 [`PRE_MIGRATION_VERSION`]。
pub fn run_migrations(cfg: &mut Config, last_version: &str) -> MigrationRun {
    let mut run = MigrationRun::default();
    let Some(last) = parse_version_tolerant(last_version) else {
        zlog_error!("迁移标记版本无法解析（{last_version}），跳过全部迁移");
        return run;
    };
    run.parsed = true;
    for m in migrations() {
        let Some(current) = parse_version_tolerant(m.version) else {
            zlog_error!("迁移表版本无法解析（{}），跳过该条", m.version);
            continue;
        };
        if !((last.0, last.1, last.2) < (current.0, current.1, current.2)) {
            continue;
        }
        match (m.apply)(cfg, &mut run.effects) {
            Ok(()) => {
                zlog_info!("已执行配置迁移 {}", m.version);
                run.applied.push(m.version);
            }
            Err(e) => {
                zlog_error!("配置迁移 {} 失败（继续后续迁移）: {}", m.version, e);
                run.failed.push((m.version, e.to_string()));
            }
        }
    }
    run
}

// ---------------------------------------------------------------------------
// 迁移实现（逐条对应 Go 原函数；URL 为 Go 源码原文，不允许改写成新默认值）
// ---------------------------------------------------------------------------

/// Go `v0.3.0`：新增 DandelionSprout's URL Shortener 列表。
fn v0_3_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    add_list(
        cfg,
        FilterList {
            name: "DandelionSprout's URL Shortener".to_string(),
            kind: FilterListType::Privacy,
            url: "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/LegitimateURLShortener.txt".to_string(),
            enabled: true,
            trusted: false,
            locales: Vec::new(),
        },
    )
}

/// Go `v0.6.0`：重新启用 AdGuard Base filter（issue #146）。
fn v0_6_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    set_enabled(
        cfg,
        "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_2_Base/filter.txt",
        true,
    );
    Ok(())
}

/// Go `v0.7.0`：基础/反间谍列表标为 trusted；EasyList 改用新 URL。
fn v0_7_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    const BASE: &str = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_2_Base/filter.txt";
    const SPYWARE: &str = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_3_Spyware/filter.txt";
    const OLD_EASYLIST: &str = "https://easylist-downloads.adblockplus.org/easylist_noelemhide.txt";
    const NEW_EASYLIST: &str = "https://easylist.to/easylist/easylist.txt";
    for list in cfg.filter.filter_lists.iter_mut() {
        if list.url == BASE || list.url == SPYWARE {
            list.trusted = true;
        }
        if list.url == OLD_EASYLIST {
            list.url = NEW_EASYLIST.to_string();
        }
    }
    Ok(())
}

/// Go `v0.9.0`：更新策略改为 prompt；非 darwin 平台刷新自启命令。
fn v0_9_0(cfg: &mut Config, fx: &mut Vec<MigrationEffect>) -> Result<()> {
    cfg.update_policy = UpdatePolicy::Prompt;
    // Go 用 `runtime.GOOS != "darwin"`：Windows/Linux 都会走到；Windows 上等价于
    // "已开启自启 → 禁用再启用"（`autostart.Manager` 在 Windows 写 HKCU Run）。
    if !cfg!(target_os = "macos") {
        fx.push(MigrationEffect::ReenableAutostart);
    }
    Ok(())
}

/// Go `v0.10.0`：更新匈牙利列表 URL；新增 Zen - Ads。
fn v0_10_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    const OLD_HU: &str = "https://raw.githubusercontent.com/hufilter/hufilter/master/hufilter.txt";
    const NEW_HU: &str = "https://filters.hufilter.hu/hufilter-adguard.txt";
    for list in cfg.filter.filter_lists.iter_mut() {
        if list.url == OLD_HU {
            list.url = NEW_HU.to_string();
        }
    }
    add_list(
        cfg,
        FilterList {
            name: "Zen - Ads".to_string(),
            kind: FilterListType::Ads,
            url: "https://raw.githubusercontent.com/ZenPrivacy/filter-lists/master/ads/ads.txt".to_string(),
            enabled: true,
            trusted: false,
            locales: Vec::new(),
        },
    )
}

/// Go `v0.11.0`：更新冰岛/RU AdList 的 URL（冰岛同时改名称）；新增 Zen - Privacy。
fn v0_11_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    const OLD_IS: &str = "https://adblock.gardar.net/is.abp.txt";
    const NEW_IS: &str = "https://raw.githubusercontent.com/brave/adblock-lists/master/custom/is.txt";
    const IS_NAME: &str = "🇮🇸IS: Adblock listi fyrir íslenskar vefsíður";
    const OLD_RU: &str = "https://easylist-downloads.adblockplus.org/ruadlist.txt";
    const NEW_RU: &str = "https://raw.githubusercontent.com/dimisa-RUAdList/RUAdListCDN/refs/heads/main/lists/ruadlist.ubo.min.txt";
    for list in cfg.filter.filter_lists.iter_mut() {
        if list.url == OLD_IS {
            list.url = NEW_IS.to_string();
            list.name = IS_NAME.to_string();
        }
        if list.url == OLD_RU {
            list.url = NEW_RU.to_string();
        }
    }
    add_list(
        cfg,
        FilterList {
            name: "Zen - Privacy".to_string(),
            kind: FilterListType::Privacy,
            url: "https://raw.githubusercontent.com/ZenPrivacy/filter-lists/master/privacy/privacy.txt".to_string(),
            enabled: true,
            trusted: false,
            locales: Vec::new(),
        },
    )
}

/// Go `v0.11.3`：钓鱼列表由 .txt 换成 hosts 版本。
fn v0_11_3(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    const OLD: &str = "https://malware-filter.gitlab.io/malware-filter/phishing-filter.txt";
    const NEW: &str = "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt";
    for list in cfg.filter.filter_lists.iter_mut() {
        if list.url == OLD {
            list.url = NEW.to_string();
        }
    }
    Ok(())
}

/// Go `v0.12.0`：darwin 专用——刷新自启 `ProgramArguments`。Windows 上 Go 本身是 no-op。
fn v0_12_0(_cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    if cfg!(target_os = "macos") {
        // 本移植未发布 macOS 版；保留语义占位，扩平台时在此推送自启刷新副作用。
        return Err(ZenError::new(
            ErrorKind::Unsupported,
            "v0.12.0 autostart migration is not ported for macOS",
        ));
    }
    Ok(())
}

/// Go `v0.13.0`：prompt → automatic。
fn v0_13_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    if cfg.update_policy == UpdatePolicy::Prompt {
        cfg.update_policy = UpdatePolicy::Automatic;
    }
    Ok(())
}

/// Go `v0.16.0`：`myRules` 复制到 `rules`。
///
/// 与 Go 的**唯一已知差异**（2026-12-09 用户裁决，见
/// `docs/CONFIG_CAPABILITIES.md`「与 Go 的已知差异」）：Go 无条件复制，
/// 而缺 `last_migration` 时本次会话会从 `v0.0.0` 重放全部迁移——`myRules`
/// 缺失（例如从备份恢复了 JSON、marker 没跟着恢复）就会把用户 `rules` 清空。
/// 数据丢失的代价远大于"严格对齐 Go"，因此 `myRules` 空而 `rules` 非空时
/// 保留 `rules` 并告警；真正的旧版配置（`myRules` 非空）仍按 Go 语义复制。
fn v0_16_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    if cfg.filter.my_rules.is_empty() && !cfg.filter.rules.is_empty() {
        zlog_warn!(
            "配置迁移 v0.16.0：检测到旧版数据缺 myRules，已保留现有 rules（{} 条）",
            cfg.filter.rules.len()
        );
        return Ok(());
    }
    cfg.filter.rules = cfg.filter.my_rules.clone();
    Ok(())
}

/// Go `v0.17.0`：写入资源端口（已废弃字段，只为标记版本）。
fn v0_17_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    cfg.filter.asset_port = 26514;
    Ok(())
}

/// Go `v0.18.0`：新增 9 条 no-doomscroll 列表（全部默认不启用）。
fn v0_18_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    const BASE: &str = "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/no-doomscroll";
    let specs = [
        ("no-doomscroll - All", format!("{BASE}/main-zen.txt")),
        ("no-doomscroll - YouTube", format!("{BASE}/youtube/main-zen.txt")),
        ("no-doomscroll - TikTok", format!("{BASE}/tiktok/main-zen.txt")),
        ("no-doomscroll - Instagram", format!("{BASE}/instagram/main-zen.txt")),
        ("no-doomscroll - X", format!("{BASE}/x/main-zen.txt")),
        ("no-doomscroll - Reddit", format!("{BASE}/reddit/main-zen.txt")),
        ("no-doomscroll - Bluesky", format!("{BASE}/bluesky/main-zen.txt")),
        ("no-doomscroll - LinkedIn", format!("{BASE}/linkedin/main-zen.txt")),
        ("no-doomscroll - Twitch", format!("{BASE}/twitch/main-zen.txt")),
    ];
    for (name, url) in specs {
        add_list(
            cfg,
            FilterList {
                name: name.to_string(),
                kind: FilterListType::DigitalWellbeing,
                url,
                enabled: false,
                trusted: false,
                locales: Vec::new(),
            },
        )
        .map_err(|e| ZenError::new(ErrorKind::Invalid, format!("add no-doomscroll list {name:?}: {e}")))?;
    }
    Ok(())
}

/// Go `v0.19.0`：Zen 列表换 jsDelivr URL 并移到最前；YouTube Shorts 插在 YouTube 列表后。
fn v0_19_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    const OLD_ADS: &str = "https://raw.githubusercontent.com/ZenPrivacy/filter-lists/master/ads/ads.txt";
    const NEW_ADS: &str = "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/ads/ads.txt";
    const OLD_PRIVACY: &str = "https://raw.githubusercontent.com/ZenPrivacy/filter-lists/master/privacy/privacy.txt";
    const NEW_PRIVACY: &str = "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/privacy/privacy.txt";
    const YT_SHORTS: &str = "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/no-doomscroll/youtube/shorts-zen.txt";
    const YT_MAIN: &str = "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/no-doomscroll/youtube/main-zen.txt";

    let mut zen_ads_enabled = true;
    let mut zen_privacy_enabled = true;
    let mut yt_shorts_enabled = false;

    let mut filtered: Vec<FilterList> = Vec::new();
    for list in cfg.filter.filter_lists.drain(..) {
        if list.url == OLD_ADS || list.url == NEW_ADS {
            zen_ads_enabled = list.enabled;
            continue;
        }
        if list.url == OLD_PRIVACY || list.url == NEW_PRIVACY {
            zen_privacy_enabled = list.enabled;
            continue;
        }
        if list.url == YT_SHORTS {
            yt_shorts_enabled = list.enabled;
            continue;
        }
        filtered.push(list);
    }

    let mut lists = vec![
        FilterList {
            name: "Zen - Ads".to_string(),
            kind: FilterListType::Ads,
            url: NEW_ADS.to_string(),
            enabled: zen_ads_enabled,
            trusted: false,
            locales: Vec::new(),
        },
        FilterList {
            name: "Zen - Privacy".to_string(),
            kind: FilterListType::Privacy,
            url: NEW_PRIVACY.to_string(),
            enabled: zen_privacy_enabled,
            trusted: false,
            locales: Vec::new(),
        },
    ];
    lists.extend(filtered);
    cfg.filter.filter_lists = lists;

    let shorts = FilterList {
        name: "no-doomscroll - YouTube Shorts".to_string(),
        kind: FilterListType::DigitalWellbeing,
        url: YT_SHORTS.to_string(),
        enabled: yt_shorts_enabled,
        trusted: false,
        locales: Vec::new(),
    };
    let insert_at = cfg
        .filter
        .filter_lists
        .iter()
        .position(|l| l.url == YT_MAIN)
        .map(|i| i + 1);
    match insert_at {
        Some(i) => cfg.filter.filter_lists.insert(i, shorts),
        None => cfg.filter.filter_lists.push(shorts),
    }
    Ok(())
}

/// Go `v0.21.0`：Zen 列表域名换成 irbis-sh 镜像；重置按应用路由为 blocklist/空。
///
/// 与 Go 的差异（缺陷修复，2026-12-12；取向同 [`v0_16_0`] 守卫）：
/// Go 的 `RoutingConfig` 只有 `Mode`/`AppPaths`，`apps` 是本移植新增字段
/// （Go 侧无同名结构，见 `crate::config_apps`）。旧实现用
/// `cfg.proxy.routing = RoutingConfig { .., apps: Vec::new() }` **整对象重建**，
/// 于是"缺 `last_migration` → 从 v0.0.0 重放全部迁移"这条路径上会把用户已写好的
/// `routing.apps` 静默清空并落盘（实测：`测试临时/func-verify-20261212/C`，
/// 启动自报「按应用分流：未启用（生效规则 0 条；来源=default…）」）。
///
/// 判定依据：`apps` 非空只可能来自本移植写盘（Go 从不写该键），即该配置必然晚于
/// v0.21.0——本次"重置按应用路由"不是它的本意，因此整个 `routing` 原样保留并告警。
/// `apps` 为空时仍按 Go 语义重置 `mode`/`app_paths`：对真旧配置（Go 写盘，绝无
/// `apps`）行为零变化；`apps` 本身在任何分支都不由迁移写入。
fn v0_21_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    const OLD_PREFIX: &str = "https://cdn.jsdelivr.net/gh/ZenPrivacy";
    const NEW_PREFIX: &str = "https://cdn.jsdelivr.net/gh/irbis-sh";
    for list in cfg.filter.filter_lists.iter_mut() {
        if let Some(rest) = list.url.strip_prefix(OLD_PREFIX) {
            list.url = format!("{NEW_PREFIX}{rest}");
        }
    }
    if !cfg.proxy.routing.apps.is_empty() {
        zlog_warn!(
            "配置迁移 v0.21.0：检测到配置已含 routing.apps（{} 条；本移植新增字段、Go v0.21.0 时代不存在），已保留现有按应用路由（mode/appPaths/apps 均不改）",
            cfg.proxy.routing.apps.len()
        );
        return Ok(());
    }
    // Go `migrations.go:334-337` 只重置 `Mode`/`AppPaths`。这里显式把 `apps` 原值带回，
    // 是为了让"迁移不写 apps"成为代码事实，防止以后又被改回整对象重建。
    let apps = cfg.proxy.routing.apps.clone();
    cfg.proxy.routing = RoutingConfig {
        mode: RoutingMode::Blocklist,
        app_paths: Vec::new(),
        apps,
    };
    Ok(())
}

/// Go `v0.22.0`：移除失效的 anti-adblock 列表（全部重复副本）。
fn v0_22_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    const REMOVED: &str =
        "https://raw.githubusercontent.com/olegwukr/polish-privacy-filters/master/anti-adblock.txt";
    let before = cfg.filter.filter_lists.len();
    cfg.filter.filter_lists.retain(|l| l.url != REMOVED);
    let removed = before - cfg.filter.filter_lists.len();
    if removed > 0 {
        zlog_info!("v0.22.0 迁移：移除 {removed} 条失效 anti-adblock 列表");
    }
    Ok(())
}

/// Go `v0.25.0`：Linux 专用——把旧路径的自启桌面文件迁到 autostart 目录。Windows 上 no-op。
fn v0_25_0(_cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    if cfg!(target_os = "linux") {
        // 本移植未发布 Linux 版；扩平台时在此实现 Go `migrations.go:361-401` 的搬迁逻辑。
        return Err(ZenError::new(
            ErrorKind::Unsupported,
            "v0.25.0 legacy autostart migration is not ported for Linux",
        ));
    }
    Ok(())
}

/// 官方 `v0.26.1`（`legacy_migrations.go:402-411`）：给 v0.26.0 前写出、缺 `keyStorage` 的配置
/// 补 `certmanager.keyStorage = "disk"`（`"hardware"` 保留）。
///
/// Rust 侧有意空操作：`CertManagerConfig` 无 `keyStorage` 字段（硬件密钥/TPM 存储未实现，
/// 见 gap register 的 OF-HWKEY/G14；lead m00390 裁决不硬加字段以免误导/漂移）。条目保留在
/// 表内以推进 `last_migration` 版本门（v0.25.x 配置升级时会经过它再到 v0.27.0）。
fn v0_26_1(_cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    Ok(())
}

/// 官方 `v0.27.0`（`legacy_migrations.go:412-445`）：把 AdGuard Base/Spyware 列表从
/// 未编译源（FiltersRegistry `filters/filter_2_Base|filter_3_Spyware`）迁到 AdGuard Windows
/// 构建（`platforms/windows/filters/2.txt|3.txt`）；若新 URL 已在列表中则移除旧条目（避免重复）。
fn v0_27_0(cfg: &mut Config, _fx: &mut Vec<MigrationEffect>) -> Result<()> {
    const OLD_BASE: &str = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_2_Base/filter.txt";
    const NEW_BASE: &str = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/windows/filters/2.txt";
    const OLD_SPYWARE: &str = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_3_Spyware/filter.txt";
    const NEW_SPYWARE: &str = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/windows/filters/3.txt";

    // 与 Go 相同的预扫描：present 记录迁移前所有 URL，目标 URL 已存在则只删旧条目。
    let mut present: std::collections::HashSet<String> = cfg
        .filter
        .filter_lists
        .iter()
        .map(|l| l.url.clone())
        .collect();
    let mut filtered: Vec<FilterList> = Vec::with_capacity(cfg.filter.filter_lists.len());
    for mut list in cfg.filter.filter_lists.drain(..) {
        let new_url = match list.url.as_str() {
            OLD_BASE => Some(NEW_BASE),
            OLD_SPYWARE => Some(NEW_SPYWARE),
            _ => None,
        };
        if let Some(new_url) = new_url {
            if present.contains(new_url) {
                zlog_info!("v0.27.0 迁移：移除旧列表 {}（已存在 {}）", list.url, new_url);
                continue;
            }
            zlog_info!("v0.27.0 迁移：{} → {}", list.url, new_url);
            list.url = new_url.to_string();
            present.insert(new_url.to_string());
        }
        filtered.push(list);
    }
    cfg.filter.filter_lists = filtered;
    Ok(())
}

// ---------------------------------------------------------------------------
// 内部工具
// ---------------------------------------------------------------------------

/// 对应 Go `Config.AddFilterList`：URL 重复即报错（`config.go:227-238`）。
fn add_list(cfg: &mut Config, list: FilterList) -> Result<()> {
    if cfg.filter.filter_lists.iter().any(|l| l.url == list.url) {
        // 幂等（缺陷2，2026-12-10）：URL 已存在 = 该迁移想要的目标状态已达成，
        // 视为迁移成功并跳过。旧实现返回 Err，缺/旧 `last_migration` 的配置全量
        // 重放时每轮报 "filter list ... already exists" ERROR
        // （证据：`docs/REALWEB_TEST.md` 8.6、REALWEB 日志 :2）。
        // 只跳过重复添加，不删除/不改写既有条目；持久化去重由读取层负责。
        return Ok(());
    }
    cfg.filter.filter_lists.push(list);
    Ok(())
}

/// 对应 Go `Config.ToggleFilterList`：找不到就什么都不改，也不报错。
fn set_enabled(cfg: &mut Config, url: &str, enabled: bool) {
    if let Some(list) = cfg.filter.filter_lists.iter_mut().find(|l| l.url == url) {
        list.enabled = enabled;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> Config {
        Config::default()
    }

    fn urls(cfg: &Config) -> Vec<&str> {
        cfg.filter.filter_lists.iter().map(|l| l.url.as_str()).collect()
    }

    fn run_by_version(cfg: &mut Config, version: &str) -> Result<()> {
        let m = migrations()
            .iter()
            .find(|m| m.version == version)
            .unwrap_or_else(|| panic!("migration {version} not found"));
        let mut effects = Vec::new();
        (m.apply)(cfg, &mut effects)
    }

    #[test]
    fn migration_table_matches_go() {
        let versions: Vec<&str> = migrations().iter().map(|m| m.version).collect();
        assert_eq!(
            versions,
            vec![
                "v0.3.0", "v0.6.0", "v0.7.0", "v0.9.0", "v0.10.0", "v0.11.0", "v0.11.3",
                "v0.12.0", "v0.13.0", "v0.16.0", "v0.17.0", "v0.18.0", "v0.19.0", "v0.21.0",
                "v0.22.0", "v0.25.0", "v0.26.1", "v0.27.0"
            ],
            "18 条迁移的顺序与官方 legacy_migrations.go 必须一致"
        );
    }

    #[test]
    fn tolerant_version_parsing() {
        assert_eq!(parse_version_tolerant("v0.25.1"), Some((0, 25, 1)));
        assert_eq!(parse_version_tolerant(" 0.3.0 "), Some((0, 3, 0)));
        assert_eq!(parse_version_tolerant("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_version_tolerant("1"), Some((1, 0, 0)));
        assert_eq!(parse_version_tolerant("0.25.0-beta.1"), Some((0, 25, 0)));
        assert_eq!(parse_version_tolerant("development"), None);
        assert_eq!(parse_version_tolerant(""), None);
        assert_eq!(parse_version_tolerant("1.2.3.4"), None);
    }

    #[test]
    fn v030_adds_shortener_idempotently() {
        let mut c = empty();
        run_by_version(&mut c, "v0.3.0").unwrap();
        assert_eq!(c.filter.filter_lists.len(), 1);
        assert_eq!(c.filter.filter_lists[0].name, "DandelionSprout's URL Shortener");
        // 再跑一次 → 幂等（缺陷2，2026-12-10）：URL 已存在视为目标状态已达成，不再报错。
        // 旧实现按 Go AddFilterList 语义返回 Err，缺/旧 last_migration 的配置每轮重放都
        // 打 "already exists" ERROR（证据 docs/REALWEB_TEST.md 8.6）。
        assert!(run_by_version(&mut c, "v0.3.0").is_ok());
        assert_eq!(c.filter.filter_lists.len(), 1, "重复跑不得重复添加列表");
    }

    #[test]
    fn v070_trusts_lists_and_rewrites_easylist() {
        let mut c = empty();
        c.filter.filter_lists = vec![
            FilterList {
                url: "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_2_Base/filter.txt".into(),
                ..FilterList::default()
            },
            FilterList {
                url: "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_3_Spyware/filter.txt".into(),
                ..FilterList::default()
            },
            FilterList {
                url: "https://easylist-downloads.adblockplus.org/easylist_noelemhide.txt".into(),
                ..FilterList::default()
            },
        ];
        run_by_version(&mut c, "v0.7.0").unwrap();
        assert!(c.filter.filter_lists[0].trusted);
        assert!(c.filter.filter_lists[1].trusted);
        assert_eq!(c.filter.filter_lists[2].url, "https://easylist.to/easylist/easylist.txt");
    }

    #[test]
    fn v090_policy_and_autostart_effect() {
        let mut c = empty();
        c.update_policy = UpdatePolicy::Disabled;
        let mut effects = Vec::new();
        (migrations()[3].apply)(&mut c, &mut effects);
        assert_eq!(c.update_policy, UpdatePolicy::Prompt);
        if !cfg!(target_os = "macos") {
            assert_eq!(effects, vec![MigrationEffect::ReenableAutostart]);
        }
    }

    #[test]
    fn v100_to_v113_url_updates_and_new_lists() {
        let mut c = empty();
        c.filter.filter_lists = vec![
            FilterList { url: "https://raw.githubusercontent.com/hufilter/hufilter/master/hufilter.txt".into(), ..FilterList::default() },
            FilterList { url: "https://adblock.gardar.net/is.abp.txt".into(), ..FilterList::default() },
            FilterList { url: "https://easylist-downloads.adblockplus.org/ruadlist.txt".into(), ..FilterList::default() },
            FilterList { url: "https://malware-filter.gitlab.io/malware-filter/phishing-filter.txt".into(), ..FilterList::default() },
        ];
        run_by_version(&mut c, "v0.10.0").unwrap();
        run_by_version(&mut c, "v0.11.0").unwrap();
        run_by_version(&mut c, "v0.11.3").unwrap();
        let got = urls(&c);
        assert!(got.contains(&"https://filters.hufilter.hu/hufilter-adguard.txt"));
        assert!(got.contains(&"https://raw.githubusercontent.com/brave/adblock-lists/master/custom/is.txt"));
        assert!(got.contains(&"https://raw.githubusercontent.com/dimisa-RUAdList/RUAdListCDN/refs/heads/main/lists/ruadlist.ubo.min.txt"));
        assert!(got.contains(&"https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt"));
        assert!(got.contains(&"https://raw.githubusercontent.com/ZenPrivacy/filter-lists/master/ads/ads.txt"));
        assert!(got.contains(&"https://raw.githubusercontent.com/ZenPrivacy/filter-lists/master/privacy/privacy.txt"));
        let is = c.filter.filter_lists.iter().find(|l| l.url.contains("custom/is.txt")).unwrap();
        assert_eq!(is.name, "🇮🇸IS: Adblock listi fyrir íslenskar vefsíður");
    }

    #[test]
    fn v130_only_upgrades_prompt() {
        let mut c = empty();
        c.update_policy = UpdatePolicy::Prompt;
        run_by_version(&mut c, "v0.13.0").unwrap();
        assert_eq!(c.update_policy, UpdatePolicy::Automatic);

        c.update_policy = UpdatePolicy::Disabled;
        run_by_version(&mut c, "v0.13.0").unwrap();
        assert_eq!(c.update_policy, UpdatePolicy::Disabled);
    }

    #[test]
    fn v160_copies_my_rules() {
        let mut c = empty();
        c.filter.my_rules = vec!["||a.com^".into(), "||b.com^".into()];
        c.filter.rules = vec!["||old.com^".into()];
        run_by_version(&mut c, "v0.16.0").unwrap();
        assert_eq!(c.filter.rules, vec!["||a.com^".to_string(), "||b.com^".to_string()]);
    }

    /// 「与 Go 的已知差异」守卫：myRules 缺失而 rules 非空 ⇒ 不得清空，且必须留 WARN。
    #[test]
    fn v160_keeps_rules_when_my_rules_missing() {
        let mut c = empty();
        c.filter.rules = vec!["||keep.com^".into()];
        run_by_version(&mut c, "v0.16.0").unwrap();
        assert_eq!(c.filter.rules, vec!["||keep.com^".to_string()]);
        let warned = crate::log::recent(200)
            .iter()
            .any(|line| line.contains("已保留现有 rules"));
        assert!(warned, "缺 myRules 时必须打 WARN（日志里带“已保留现有 rules”）");
    }

    #[test]
    fn v170_asset_port() {
        let mut c = empty();
        run_by_version(&mut c, "v0.17.0").unwrap();
        assert_eq!(c.filter.asset_port, 26514);
    }

    #[test]
    fn v180_adds_nine_lists() {
        let mut c = empty();
        run_by_version(&mut c, "v0.18.0").unwrap();
        assert_eq!(c.filter.filter_lists.len(), 9);
        assert!(c.filter.filter_lists.iter().all(|l| !l.enabled));
        assert!(c.filter.filter_lists.iter().all(|l| l.kind == FilterListType::DigitalWellbeing));
        // 重复跑：幂等（缺陷2）——URL 已存在直接跳过，列表数不变
        assert!(run_by_version(&mut c, "v0.18.0").is_ok());
        assert_eq!(c.filter.filter_lists.len(), 9);
    }

    #[test]
    fn v190_reorders_and_preserves_enabled() {
        let mut c = empty();
        c.filter.filter_lists = vec![
            FilterList { url: "https://example.com/keep.txt".into(), name: "keep".into(), ..FilterList::default() },
            FilterList { url: "https://raw.githubusercontent.com/ZenPrivacy/filter-lists/master/ads/ads.txt".into(), enabled: false, ..FilterList::default() },
            FilterList { url: "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/no-doomscroll/youtube/main-zen.txt".into(), ..FilterList::default() },
            FilterList { url: "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/privacy/privacy.txt".into(), enabled: true, ..FilterList::default() },
        ];
        run_by_version(&mut c, "v0.19.0").unwrap();
        // 2 条 Zen 列表被移到最前 + 1 条 keep + 1 条 YouTube main + 1 条插入的 Shorts = 5。
        assert_eq!(c.filter.filter_lists.len(), 5);
        assert_eq!(c.filter.filter_lists[0].url, "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/ads/ads.txt");
        assert!(!c.filter.filter_lists[0].enabled, "旧 Ads 列表的 enabled 状态必须保留");
        assert_eq!(c.filter.filter_lists[1].url, "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/privacy/privacy.txt");
        assert!(c.filter.filter_lists[1].enabled);
        assert_eq!(c.filter.filter_lists[2].url, "https://example.com/keep.txt");
        // Shorts 插在 YouTube main 之后
        let yt = c.filter.filter_lists.iter().position(|l| l.url.contains("youtube/main-zen.txt")).unwrap();
        assert_eq!(c.filter.filter_lists[yt + 1].url, "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/no-doomscroll/youtube/shorts-zen.txt");

        // 重复跑：应保持同样顺序与开关（幂等）
        run_by_version(&mut c, "v0.19.0").unwrap();
        assert_eq!(urls(&c), vec![
            "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/ads/ads.txt",
            "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/privacy/privacy.txt",
            "https://example.com/keep.txt",
            "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/no-doomscroll/youtube/main-zen.txt",
            "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/no-doomscroll/youtube/shorts-zen.txt",
        ]);
    }

    #[test]
    fn v210_rewrites_prefix_and_resets_routing() {
        let mut c = empty();
        c.filter.filter_lists = vec![FilterList {
            url: "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/ads/ads.txt".into(),
            ..FilterList::default()
        }];
        c.proxy.routing = RoutingConfig {
            mode: RoutingMode::Allowlist,
            app_paths: vec!["C:\\a.exe".into()],
            apps: Vec::new(),
        };
        run_by_version(&mut c, "v0.21.0").unwrap();
        assert_eq!(c.filter.filter_lists[0].url, "https://cdn.jsdelivr.net/gh/irbis-sh/filter-lists@master/ads/ads.txt");
        assert_eq!(c.proxy.routing.mode, RoutingMode::Blocklist);
        assert!(c.proxy.routing.app_paths.is_empty());
    }

    /// 2026-12-12 缺陷修复：`apps` 非空时 v0.21.0 不得动整个 `routing`。
    ///
    /// 复现路径：`config.json` 已存在但缺 `last_migration` 时从 `v0.0.0` 重放全部迁移；
    /// 旧实现整对象重建 `proxy.routing`，把用户 `routing.apps` 静默清空（实测
    /// `测试临时/func-verify-20261212/C`，启动自报「生效规则 0 条；来源=default」）。
    #[test]
    fn v210_keeps_whole_routing_when_apps_present() {
        let mut c = empty();
        c.filter.filter_lists = vec![FilterList {
            url: "https://cdn.jsdelivr.net/gh/ZenPrivacy/filter-lists@master/ads/ads.txt".into(),
            ..FilterList::default()
        }];
        c.proxy.routing = RoutingConfig {
            mode: RoutingMode::Allowlist,
            app_paths: vec!["C:\\Tools\\a.exe".into()],
            apps: vec![
                crate::config_apps::AppRuleConfig::new("curl.exe", "direct"),
                crate::config_apps::AppRuleConfig::new("chrome.exe", "block"),
            ],
        };
        let before = c.proxy.routing.clone();
        run_by_version(&mut c, "v0.21.0").unwrap();
        assert_eq!(
            c.proxy.routing, before,
            "apps 非空＝该配置晚于 v0.21.0，整个 routing 必须原样保留（旧实现清空 apps）"
        );
        // 镜像 URL 改写仍生效（与被重置的 routing 无关，保持 Go 语义）。
        assert_eq!(
            c.filter.filter_lists[0].url,
            "https://cdn.jsdelivr.net/gh/irbis-sh/filter-lists@master/ads/ads.txt"
        );
        let warned = crate::log::recent(200)
            .iter()
            .any(|line| line.contains("已保留现有按应用路由"));
        assert!(warned, "跳过重置时必须留 WARN（含“已保留现有按应用路由”）");
    }

    /// 对照分支：`apps` 为空（Go 写出的真旧配置形状）时仍按 Go 语义重置
    /// `mode`/`app_paths`，避免"一刀切不迁移"。
    #[test]
    fn v210_still_resets_mode_and_app_paths_without_apps() {
        let mut c = empty();
        c.proxy.routing = RoutingConfig {
            mode: RoutingMode::Allowlist,
            app_paths: vec!["C:\\a.exe".into()],
            apps: Vec::new(),
        };
        run_by_version(&mut c, "v0.21.0").unwrap();
        assert_eq!(c.proxy.routing.mode, RoutingMode::Blocklist);
        assert!(c.proxy.routing.app_paths.is_empty());
        assert!(c.proxy.routing.apps.is_empty(), "迁移不得写入 apps");
    }

    #[test]
    fn v220_removes_stale_list_copies() {
        let mut c = empty();
        const KEEP: &str = "https://example.com/keep.txt";
        const REMOVED: &str = "https://raw.githubusercontent.com/olegwukr/polish-privacy-filters/master/anti-adblock.txt";
        c.filter.filter_lists = vec![
            FilterList { url: KEEP.into(), ..FilterList::default() },
            FilterList { url: REMOVED.into(), ..FilterList::default() },
            FilterList { url: REMOVED.into(), ..FilterList::default() },
        ];
        run_by_version(&mut c, "v0.22.0").unwrap();
        assert_eq!(urls(&c), vec![KEEP]);
    }

    #[test]
    fn runner_only_applies_migrations_after_marker() {
        let mut c = empty();
        let run = run_migrations(&mut c, "v0.19.0");
        assert!(run.parsed);
        let applied = run.applied;
        assert_eq!(applied, vec!["v0.21.0", "v0.22.0", "v0.25.0", "v0.26.1", "v0.27.0"]);
        // v0.21.0 已把路由重置过一次；v0.22.0 移除空集不报错。
        assert!(c.proxy.routing.app_paths.is_empty());
    }

    #[test]
    fn runner_from_zero_applies_everything() {
        let mut c = empty();
        let run = run_migrations(&mut c, PRE_MIGRATION_VERSION);
        assert!(run.parsed);
        // 空配置上全部 18 条都应成功（v0.12.0/v0.25.0 在 Windows 是 no-op）。
        assert!(run.failed.is_empty(), "空配置上 18 条迁移不应失败: {:?}", run.failed);
        assert_eq!(run.applied.len(), 18, "18 条迁移应全部执行");
        // v0.19.0 会把 Zen Ads/Privacy 放最前，Shorts 追加末尾。
        assert_eq!(c.filter.filter_lists[0].name, "Zen - Ads");
        assert_eq!(c.filter.filter_lists[1].name, "Zen - Privacy");
    }

    /// 官方 v0.27.0 迁移：旧 Base/Spyware URL 迁到 Windows 构建，保留名称/开关/信任；
    /// 目标 URL 已存在时移除旧条目（Go `legacy_migrations.go:424-442` 同语义）。
    #[test]
    fn v270_moves_adguard_lists_to_windows_builds() {
        const OLD_BASE: &str = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_2_Base/filter.txt";
        const NEW_BASE: &str = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/windows/filters/2.txt";
        const OLD_SPYWARE: &str = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_3_Spyware/filter.txt";
        const NEW_SPYWARE: &str = "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/windows/filters/3.txt";
        const OTHER: &str = "https://example.com/other.txt";

        let mut c = empty();
        c.filter.filter_lists = vec![
            FilterList { name: "AdGuard Base filter".into(), url: OLD_BASE.into(), enabled: true, trusted: true, kind: FilterListType::Ads, ..FilterList::default() },
            FilterList { url: OTHER.into(), ..FilterList::default() },
            FilterList { url: OLD_SPYWARE.into(), enabled: true, ..FilterList::default() },
            FilterList { url: NEW_SPYWARE.into(), enabled: false, ..FilterList::default() },
        ];
        run_by_version(&mut c, "v0.27.0").unwrap();
        assert_eq!(c.filter.filter_lists.len(), 3);
        assert_eq!(c.filter.filter_lists[0].url, NEW_BASE);
        assert_eq!(c.filter.filter_lists[0].name, "AdGuard Base filter");
        assert!(c.filter.filter_lists[0].enabled);
        assert!(c.filter.filter_lists[0].trusted);
        assert_eq!(c.filter.filter_lists[1].url, OTHER);
        assert_eq!(c.filter.filter_lists[2].url, NEW_SPYWARE);
        assert!(!c.filter.filter_lists[2].enabled);

        // 幂等：再跑一次不再改动。
        let snap = c.clone();
        run_by_version(&mut c, "v0.27.0").unwrap();
        assert_eq!(c, snap);
    }

    /// v0.26.1 在 Rust 为 no-op（无 keyStorage 字段）；v0.25.1 标记的旧配置升级时
    /// 必须经过 v0.26.1 并执行 v0.27.0 URL 迁移，且只执行一次。
    #[test]
    fn upgrade_from_v0251_runs_v0261_and_v0270_once() {
        let mut c = empty();
        c.filter.filter_lists = vec![FilterList {
            url: "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/filters/filter_2_Base/filter.txt".into(),
            ..FilterList::default()
        }];
        let run = run_migrations(&mut c, "v0.25.1");
        assert_eq!(run.applied, vec!["v0.26.1", "v0.27.0"]);
        assert_eq!(
            c.filter.filter_lists[0].url,
            "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/windows/filters/2.txt"
        );
        let again = run_migrations(&mut c, "v0.27.0");
        assert!(again.applied.is_empty());
    }

    #[test]
    fn runner_first_launch_version_skips_all() {
        let mut c = empty();
        let run = run_migrations(&mut c, CONFIG_COMPAT_VERSION);
        assert!(run.applied.is_empty(), "首启标记版本不应触发任何迁移");
    }

    #[test]
    fn runner_invalid_marker_runs_nothing() {
        let mut c = empty();
        let run = run_migrations(&mut c, "development");
        assert!(!run.parsed);
        assert!(run.applied.is_empty());
    }

    /// 连续两次全量重放：用户配置字段（`routing.apps`/`rules`/端口/`ignoredHosts`）两轮都
    /// 必须逐值原样（缺陷史：旧 v0.21.0 每次重放都会清空 `routing.apps`）。
    ///
    /// 边界（如实）：列表条目在"无 marker 连续重放两轮"下会因 v0.10.0/v0.18.0 的"新增列表"
    /// 逻辑重复追加——`add_list` 只在 URL 完全相同时跳过，而这些 URL 先后被 v0.19.0/v0.21.0
    /// 改写，于是第二轮视作新条目。这是既有行为（`docs/CONFIG_CAPABILITIES.md:149` 记录的
    /// 「列表 57→69」同源），与本次缺陷无关；真实启动靠 `last_migration` 只重放一次
    /// （store 级幂等见 `crates/zen-core/tests/migrations_it.rs` 的
    /// `full_replay_keeps_user_fields_and_only_fills_new_ones`）。本用例只守用户字段。
    #[test]
    fn full_replay_twice_keeps_user_fields() {
        let mut c = empty();
        c.filter.filter_lists = vec![FilterList {
            name: "keep".into(),
            kind: FilterListType::Custom,
            url: "https://example.invalid/keep.txt".into(),
            enabled: true,
            trusted: false,
            locales: Vec::new(),
        }];
        c.filter.rules = vec!["||127.0.0.1^".into()];
        c.proxy.port = 4512;
        c.proxy.ignored_hosts = vec!["example.invalid".into(), "*.local".into()];
        c.proxy.routing = RoutingConfig {
            mode: RoutingMode::Allowlist,
            app_paths: vec!["C:\\Tools\\a.exe".into()],
            apps: vec![
                crate::config_apps::AppRuleConfig::new("curl.exe", "direct"),
                crate::config_apps::AppRuleConfig::new("chrome.exe", "block"),
            ],
        };
        let before_routing = c.proxy.routing.clone();

        let run1 = run_migrations(&mut c, PRE_MIGRATION_VERSION);
        assert!(run1.failed.is_empty(), "重放不应失败: {:?}", run1.failed);
        assert_eq!(run1.applied.len(), 18, "缺 marker 应跑满 18 条");
        assert_eq!(c.proxy.routing, before_routing, "第一轮就不得改动 routing（含 apps）");
        assert_eq!(c.filter.rules, vec!["||127.0.0.1^".to_string()]);
        assert_eq!(c.proxy.port, 4512);
        assert_eq!(
            c.proxy.ignored_hosts,
            vec!["example.invalid".to_string(), "*.local".to_string()]
        );

        let run2 = run_migrations(&mut c, PRE_MIGRATION_VERSION);
        assert!(run2.failed.is_empty(), "第二轮不应失败: {:?}", run2.failed);
        assert_eq!(c.proxy.routing, before_routing, "第二轮同样不得改动 routing（含 apps）");
        assert_eq!(c.filter.rules, vec!["||127.0.0.1^".to_string()]);
        assert_eq!(c.proxy.port, 4512);
        assert_eq!(
            c.proxy.ignored_hosts,
            vec!["example.invalid".to_string(), "*.local".to_string()]
        );
    }
}
