//! P6 配置能力验收测试（独立集成测试，风格同 `tests/migrations_it.rs`）。
//!
//! 对应 `docs/CONFIG_CAPABILITIES.md` 四项能力里"配置迁移/兼容"这条硬要求：
//! 新增的 `filter.filterUpdateIntervalHours` 与 `proxy.upstream` **缺失时必须按默认值加载**，
//! 老配置（Go v0.27 形状）不得因缺字段而加载失败；旧 `upstream-proxy.txt` 导入在
//! "设置里已有启用上游"时按设置优先。
//!
//! 依据：
//! - Go `internal/config/config.go:131-134`（`filterUpdateIntervalHours` 字段）、
//!   `:253-266`（`GetFilterUpdateIntervalHours`：`<= 0` → Go 默认 1 小时；本移植按用户令
//!   m01156 把缺省值定为 2 小时，缺省/非正仍统一回落到同一常量）；
//! - Go `internal/app/app.go:164-199`（`importLegacyUpstreamConfig`：空内容跳过、
//!   `:187-190` 已有启用上游时设置优先且不改名、`:191-197` 成功后改名 `.migrated`）；
//! - Rust `crates/zen-core/src/config.rs`（字段、`ConfigStore::filter_update_interval` /
//!   `resolve_upstream` / `import_legacy_upstream_file`）。

use zen_core::config::{
    ConfigStore, ConfigValueSource, LegacyUpstreamImport, UpstreamProxyConfig, UpstreamProxyType,
    UpstreamSource, DEFAULT_FILTER_UPDATE_INTERVAL_HOURS,
};

fn unique_dir(tag: &str) -> std::path::PathBuf {
    zen_core::test_support::unique_dir(tag)
}

/// 写一份"Go v0.27 时代"的老配置：**没有** `filterUpdateIntervalHours`，
/// 也没有 `proxy.upstream`（上游关闭时 Go 的 `omitempty` 会省掉它）。
fn write_old_go_config(dir: &std::path::Path, upstream: bool) {
    std::fs::create_dir_all(dir).expect("mkdir");
    let upstream_json = if upstream {
        r#""upstream": {"enabled": true, "type": "http", "host": "192.0.2.44", "port": 8081}"#
    } else {
        r#""upstream": {"enabled": false}"#
    };
    let json = format!(
        r#"{{
  "filter": {{
    "filterLists": [
      {{"url": "https://example.test/ads.txt", "name": "Go Ads", "enabled": true, "type": "ads"}}
    ],
    "myRules": null,
    "rules": ["||ads.example^"],
    "assetPort": 0
  }},
  "certmanager": {{"caInstalled": false}},
  "proxy": {{
    "port": 0,
    "pacPort": 0,
    "routing": {{"mode": "blocklist", "appPaths": []}},
    {upstream_json}
  }},
  "updatePolicy": "automatic",
  "locale": "en",
  "lastMigration": "0.27.0"
}}"#
    );
    std::fs::write(dir.join("config.json"), json).expect("write old config");
}

/// 老配置缺两个新键：必须能加载，且两个能力都回落到默认值。
#[test]
fn old_go_config_without_new_keys_loads_with_defaults() {
    let t = unique_dir("cfgcap-old-config");
    write_old_go_config(&t, false);
    let store = ConfigStore::load_from(&t).expect("老配置必须能加载");

    // 配置本体确实读进来了（不是"空配置兜底"式假通过）。
    assert_eq!(store.filter_lists().len(), 1, "老配置的列表必须读出来");
    assert!(!store.first_launch(), "已有 config.json 不算首次启动");

    // 新键 1：刷新间隔缺省 → 本移植默认 2 小时（用户令 m01156），来源 default。
    let interval = store.filter_update_interval();
    assert_eq!(interval.hours, DEFAULT_FILTER_UPDATE_INTERVAL_HOURS);
    assert_eq!(interval.hours, 2, "用户令 m01156：默认 2 小时");
    assert_eq!(interval.source, ConfigValueSource::Default);

    // 新键 2：上游未配置 → 无值、来源 default。
    assert_eq!(store.upstream_url(), None);
    assert_eq!(store.resolve_upstream().source, UpstreamSource::Default);
}

/// 显式设置的间隔：原样生效（不夹紧）、落盘为 camelCase、重新加载仍是它。
#[test]
fn explicit_interval_persists_and_survives_reload() {
    let t = unique_dir("cfgcap-interval");
    write_old_go_config(&t, false);
    let store = ConfigStore::load_from(&t).expect("load");
    store
        .update(|c| {
            c.filter.update_interval_hours = 6;
            Ok(())
        })
        .expect("set interval");

    let raw = std::fs::read_to_string(t.join("config.json")).expect("read config");
    assert!(
        // 落盘是紧凑 JSON（`ConfigStore` 用 `serde_json::to_vec`），键名对齐 Go。
        raw.contains("\"filterUpdateIntervalHours\":6"),
        "必须写成 Go 同款 camelCase 键：{raw}"
    );

    let reloaded = ConfigStore::load_from(&t).expect("reload");
    let interval = reloaded.filter_update_interval();
    assert_eq!((interval.hours, interval.source), (6, ConfigValueSource::Config));

    // 显式写 0（Go 的 omitempty + `<=0` 语义）：仍能加载，生效值回落默认。
    let mut value: serde_json::Value =
        serde_json::from_str(&raw).expect("config 必须是合法 JSON");
    value["filter"]["filterUpdateIntervalHours"] = serde_json::json!(0);
    std::fs::write(
        t.join("config.json"),
        serde_json::to_string_pretty(&value).expect("serialize"),
    )
    .expect("write zero interval");
    let reloaded = ConfigStore::load_from(&t).expect("0 也不能让配置加载失败");
    let interval = reloaded.filter_update_interval();
    assert_eq!(interval.hours, DEFAULT_FILTER_UPDATE_INTERVAL_HOURS);
    assert_eq!(interval.source, ConfigValueSource::Default);
}

/// 旧 `upstream-proxy.txt`（老装机目录遗留）：导入设置并改名，重启不重复导入。
#[test]
fn legacy_upstream_txt_imports_once() {
    let t = unique_dir("cfgcap-legacy-import");
    write_old_go_config(&t, false);
    std::fs::write(t.join("upstream-proxy.txt"), "10.1.2.3:7890\n").expect("write legacy");
    let store = ConfigStore::load_from(&t).expect("load");

    let result = store.import_legacy_upstream_file(&t);
    assert!(
        matches!(result, LegacyUpstreamImport::Imported { renamed: true, .. }),
        "{result:?}"
    );
    assert_eq!(
        store.upstream_url().as_deref(),
        Some("http://10.1.2.3:7890"),
        "裸 host:port 按 Go 补 http://"
    );
    assert_eq!(store.resolve_upstream().source, UpstreamSource::Config);
    assert!(t.join("upstream-proxy.txt.migrated").exists());

    // 重启（重新 load）后：文件已改名，不会二次导入；值仍在配置里。
    let restarted = ConfigStore::load_from(&t).expect("reload");
    assert_eq!(
        restarted.import_legacy_upstream_file(&t),
        LegacyUpstreamImport::NotFound
    );
    assert_eq!(
        restarted.upstream_url().as_deref(),
        Some("http://10.1.2.3:7890")
    );
}

/// 冲突：设置里已有启用上游 → 设置优先，旧文件不导入、不改名（Go app.go:187-190）。
#[test]
fn legacy_upstream_txt_conflict_prefers_settings() {
    let t = unique_dir("cfgcap-legacy-conflict");
    write_old_go_config(&t, true);
    std::fs::write(t.join("upstream-proxy.txt"), "10.9.9.9:7890\n").expect("write legacy");
    let store = ConfigStore::load_from(&t).expect("load");
    assert_eq!(store.upstream().host, "192.0.2.44", "老配置里的上游应先读出来");

    assert_eq!(
        store.import_legacy_upstream_file(&t),
        LegacyUpstreamImport::SettingsWin
    );
    // 设置赢：地址不变、文件保留原样（下次设置被关闭后仍可导入，Go 同款）。
    assert_eq!(store.upstream().host, "192.0.2.44");
    assert_eq!(store.upstream().port, 8081);
    assert!(t.join("upstream-proxy.txt").exists());
}

/// 显式写上（Go 形状的）上游配置：老配置读得出来，且不依赖 env。
#[test]
fn explicit_upstream_config_is_readable() {
    let t = unique_dir("cfgcap-upstream-read");
    write_old_go_config(&t, true);
    let store = ConfigStore::load_from(&t).expect("load");
    let up = store.upstream();
    assert!(up.enabled);
    assert_eq!(up.kind, Some(UpstreamProxyType::Http));
    assert_eq!((up.host.as_str(), up.port), ("192.0.2.44", 8081));
    // `resolve_upstream` 在无环境变量时走配置；环境变量优先级由
    // `crates/zen-core/src/config.rs` 的 `upstream_resolution_env_wins_over_config` 覆盖。
    if std::env::var(zen_core::config::UPSTREAM_PROXY_ENV).is_err() {
        assert_eq!(store.resolve_upstream().source, UpstreamSource::Config);
    }

    // 关掉上游后保留其余字段（Go `enabled=false` 仍保留 host/port），避免设置丢失。
    store
        .set_upstream(UpstreamProxyConfig {
            enabled: false,
            ..store.upstream()
        })
        .expect("disable upstream");
    let reloaded = ConfigStore::load_from(&t).expect("reload");
    assert!(!reloaded.upstream().enabled);
    assert_eq!(reloaded.upstream().host, "192.0.2.44");
}
