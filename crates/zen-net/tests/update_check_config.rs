//! 更新检查：配置门、版本比较与失败路径的独立测试。
//!
//! 需求（lead m00002，逐字）：
//! - "解析 JSON（`{version, url, notes, sha256}`），与 `zen_core::constants::VERSION` 比较"
//! - "网络失败、JSON 解析失败、版本无法比较都必须落原文日志且不 panic"
//! - "加单测：版本比较（大于/等于/小于/非法串）、JSON 解析失败路径"
//!
//! 这里只测纯逻辑（不联网）：默认空 manifest → 走内置 GitHub Releases 默认源（不再等于“不检查”）；
//! 显式配置 → 走该 manifest；版本大于/等于/小于/非法；JSON 失败保留原文。

use std::cmp::Ordering;

use zen_core::update::{
    compare_versions, manifest_setting, parse_manifest, update_source, SettingSource, UpdateCheck,
    UpdateSource,
};

/// 版本比较：清单版本相对 `constants::VERSION` 的大/等/小都要能判定。
#[test]
fn version_compare_greater_equal_less() {
    // 大于：清单 0.1.1 > 当前 0.1.0
    assert_eq!(
        compare_versions("0.1.0", "0.1.1"),
        Ok(Ordering::Greater),
        "清单版本更新时应返回 Greater"
    );
    // 等于
    assert_eq!(compare_versions("0.1.0", "0.1.0"), Ok(Ordering::Equal));
    // 小于：清单 0.0.9 < 当前 0.1.0
    assert_eq!(
        compare_versions("0.1.0", "0.0.9"),
        Ok(Ordering::Less),
        "清单版本更旧时应返回 Less（不提示更新）"
    );
    // 宽松形式（v 前缀/空白）与 Go semver.ParseTolerant 对齐
    assert_eq!(
        compare_versions(" v0.1.0 ", "V0.2.0"),
        Ok(Ordering::Greater)
    );
}

/// 非法版本串：返回带原文的错误，不 panic、不猜。
#[test]
fn version_compare_invalid_strings_keep_raw_text() {
    let err = compare_versions("0.1.0", "not-a-version").expect_err("清单版本非法应报错");
    assert!(err.contains("not-a-version"), "错误必须带原文：{err}");

    let err = compare_versions("garbage", "0.2.0").expect_err("当前版本非法应报错");
    assert!(err.contains("garbage"), "错误必须带原文：{err}");

    // 空串/多段也不能 panic
    assert!(compare_versions("", "0.2.0").is_err());
    assert!(compare_versions("0.1.0", "1.2.3.4").is_err());
}

/// 配置门：默认空 manifest → `manifest_setting` 仍为空，但生效来源是内置 GitHub Releases；
/// 显式配置 → 该来源生效并标记来源 config。
#[test]
fn manifest_setting_default_empty_uses_github_source() {
    let mut config = zen_core::config::Config::default();

    let setting = manifest_setting(&config);
    assert_eq!(setting.manifest_url, None, "默认没有显式 manifest 覆盖");
    assert_eq!(setting.source, SettingSource::Default);
    assert_eq!(
        update_source(&config),
        UpdateSource::GitHubRelease,
        "默认（update.manifestUrl 为空）走内置 GitHub Releases 来源"
    );
    assert_eq!(
        setting.compare_with,
        zen_core::constants::VERSION,
        "比较基准必须是 constants::VERSION"
    );

    config.update.manifest_url = "  https://example.test/manifest.json  ".into();
    let setting = manifest_setting(&config);
    assert_eq!(
        setting.manifest_url.as_deref(),
        Some("https://example.test/manifest.json"),
        "配置值应去首尾空白后生效"
    );
    assert_eq!(setting.source, SettingSource::Config);
    assert_eq!(
        update_source(&config),
        UpdateSource::Manifest("https://example.test/manifest.json".into()),
        "显式 manifest 覆盖默认 GitHub 来源"
    );

    // 仅空白也按“空”处理 → 回落到内置 GitHub 默认源。
    config.update.manifest_url = "   ".into();
    assert_eq!(manifest_setting(&config).manifest_url, None);
    assert_eq!(update_source(&config), UpdateSource::GitHubRelease);
}

/// JSON 解析失败：错误信息保留解析器原文（含位置），不 panic。
#[test]
fn parse_manifest_invalid_json_keeps_original_error() {
    let err = parse_manifest(b"{\"version\": ").expect_err("截断 JSON 必须解析失败");
    let text = err.to_string();
    assert!(text.contains("更新 manifest 解析失败"), "{text}");
    // serde_json 原文包含 “EOF” 或 “line/column” 定位信息。
    assert!(
        text.contains("EOF") || text.to_ascii_lowercase().contains("line"),
        "错误必须保留 serde 原文/位置：{text}"
    );

    // 非 UTF-8 也不能 panic。
    assert!(parse_manifest(&[0xff, 0xfe]).is_err());
}

/// 评估结果：大于 → 有更新；等于/小于 → 无更新；清单版本非法 → 带原文错误、不 panic。
#[test]
fn evaluate_against_constants_version() {
    let manifest = |version: &str| {
        format!(
            r#"{{"version":"{version}","url":"https://example.test/zen.zip","notes":"说明","sha256":"ab"}}"#
        )
    };

    // 2026-12-17 v0.3.0：固定取一个大于当前 VERSION 的高版本（99.0.0），不再写死旧版本号——
    // 否则版本 bump 后“清单 0.2.0 应判定有更新”会变成同/旧版本而误报。
    let newer_version = "99.0.0";
    let newer = parse_manifest(manifest(newer_version).as_bytes()).expect("parse newer");
    assert_eq!(newer.asset_url, "https://example.test/zen.zip");
    assert_eq!(newer.description, "说明", "notes 键应映射到 description");
    let check = UpdateCheck::evaluate(newer, 1);
    assert!(check.update_available, "清单 {newer_version} 应判定有更新");
    assert_eq!(check.current_version, zen_core::constants::VERSION);
    assert!(check.error.is_none());
    assert!(check.status_text().contains(newer_version), "{}", check.status_text());

    let equal = parse_manifest(manifest(zen_core::constants::VERSION).as_bytes()).expect("parse");
    assert!(!UpdateCheck::evaluate(equal, 2).update_available, "同版本不算更新");

    let older = parse_manifest(manifest("0.0.1").as_bytes()).expect("parse older");
    assert!(!UpdateCheck::evaluate(older, 3).update_available, "更旧版本不算更新");

    // 版本无法比较：必须落原文错误，而不是 panic（Go 侧 Sscanf 失败同样不判更新）。
    let invalid = parse_manifest(manifest("dev").as_bytes()).expect("parse invalid-version json");
    let check = UpdateCheck::evaluate(invalid, 4);
    assert!(!check.update_available);
    assert!(
        check.error.as_deref().unwrap_or("").contains("dev"),
        "错误必须带清单原版本串：{:?}",
        check.error
    );
}

/// Disabled 策略的结果必须明确“不检查”，且不是失败态（避免错误弹窗）。
#[test]
fn disabled_result_is_not_an_error() {
    let check = UpdateCheck::disabled();
    assert!(check.error.is_none(), "未配置不是失败");
    assert!(!check.update_available);
    assert!(check.latest.is_none());
    let text = check.status_text();
    assert!(
        text.contains("不检查") || text.contains("未配置"),
        "状态文案要说明默认不检查：{text}"
    );
}
