//! 只读的"检查更新"，对齐 Go `internal/selfupdate/selfupdate.go` 的**检查侧**语义。
//!
//! 范围（用户要求：先做只读检查，不实现自替换）：
//! - 已完成：可配置 manifest URL、6h 周期、超时、release JSON 解析、版本比较、禁用开关。
//! - 未实现（本模块刻意不碰）：下载资产、SHA-256 校验、替换 exe、重启进程（Go
//!   `downloadAndVerifyFile`/`applyUpdate*`）。这些属破坏性操作，待单独波次并需用户授权。
//!
//! 配置与判定口径（2026-12-09 lead 裁决，覆盖此前设计）：
//! - 配置项 `update.manifestUrl` **默认留空 = 不检查更新、不联网**；非空才抓取该 URL；
//! - "是否有新版本"固定与 [`crate::constants::VERSION`] 比较；
//!   [`UPSTREAM_BASELINE_VERSION`] 只作展示/诊断，不参与判定；
//! - 旧内置 Go manifest 地址 [`manifest_url`] 仅保留给诊断/对照，默认路径不再使用。

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

/// 发布轨道（Go `releaseTrack`，`selfupdate.go:26`）。
pub const RELEASE_TRACK: &str = "stable";
/// manifest 服务根（Go `manifestsBaseURL`，`selfupdate.go:28`）。
pub const MANIFESTS_BASE_URL: &str = "https://update-manifests.zenprivacy.net";
/// 自动检查周期（Go `checkInterval`，`selfupdate.go:30`）：6 小时。
pub const CHECK_INTERVAL_SECS: u64 = 6 * 60 * 60;
/// 单次 HTTP 超时（Go `httpTimeout`，`selfupdate.go:31`）：5 分钟。
pub const HTTP_TIMEOUT_SECS: u64 = 5 * 60;
/// manifest 正文上限（防御异常响应；正常 manifest < 1KB）。
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// 自动检查在启动后的延迟：Go 在 goroutine 里立刻查；这里给 10s，避免与代理启动
/// （同样要联网/握 TLS）抢带宽和 CPU。检查本身在后台任务里，不影响可用性。
pub const AUTO_CHECK_INITIAL_DELAY_SECS: u64 = 10;
/// 本移植已对齐的上游 Zen 版本（Go `wails.json` productVersion=0.31.2，release `16cbee0`；master `cda33d2` 同）。
pub const UPSTREAM_BASELINE_VERSION: &str = "v0.31.2";
/// changelog/发布页（设置页"更新日志"链接；本项目发布页 `wlfzsd/ZEN-RS`，官方上游为 `irbis-sh/zen-desktop`）。
pub const CHANGELOG_URL: &str = "https://github.com/wlfzsd/ZEN-RS/releases";

/// 构建期禁用自更新（Go 用 ldflags 注入 `NoSelfUpdate="true"`，`selfupdate.go:24`）。
///
/// Rust 侧对应 `option_env!`：打包分发（包管理器）版本可设 `ZEN_NO_SELF_UPDATE=true`
/// 编译，行为与 Go 一致（不排期自动检查；手动检查仍允许）。
pub fn no_self_update() -> bool {
    matches!(option_env!("ZEN_NO_SELF_UPDATE"), Some("true"))
}

/// manifest 目标：Go 用 `runtime.GOOS/GOARCH`，这里按编译目标映射成同样的字符串。
pub fn target_platform() -> Option<(&'static str, &'static str)> {
    let os = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        return None;
    };
    let arch = if cfg!(target_arch = "x86_64") {
        "amd64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "x86") {
        "386"
    } else {
        return None;
    };
    Some((os, arch))
}

/// manifest URL（Go `checkForUpdates`，`selfupdate.go:175-203`）。
pub fn manifest_url() -> Option<String> {
    let (os, arch) = target_platform()?;
    Some(format!(
        "{MANIFESTS_BASE_URL}/{RELEASE_TRACK}/{os}/{arch}/manifest.json"
    ))
}

/// manifest 正文（Go `release` 结构，`selfupdate.go:37-42`）。
///
/// 字段别名：需求格式为 `{version, url, notes, sha256}`；同时兼容 Go 原生的
/// `assetURL`/`description` 键（两者都接受，序列化仍按 Go 键名输出）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    #[serde(default, alias = "notes")]
    pub description: String,
    #[serde(rename = "assetURL", alias = "url", default)]
    pub asset_url: String,
    #[serde(default)]
    pub sha256: String,
}

/// 清单 URL 来源（启动自报口径：`来源=config|default`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingSource {
    /// 配置文件里显式配置了非空 `update.manifestUrl`。
    Config,
    /// 未配置/空：默认不检查、不联网。
    Default,
}

impl SettingSource {
    pub fn as_str(self) -> &'static str {
        match self {
            SettingSource::Config => "config",
            SettingSource::Default => "default",
        }
    }
}

/// 生效的更新清单设置（启动日志与检查入口共用，避免两处口径漂移）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestSetting {
    /// 生效 URL；`None` = 未配置，完全不发请求。
    pub manifest_url: Option<String>,
    pub source: SettingSource,
    /// 判定基准（固定 `constants::VERSION`；显式列出便于日志自报）。
    pub compare_with: &'static str,
}

/// 从 `update` 段计算生效设置：空/纯空白 → `None`（默认，不联网）；非空去首尾空白后生效。
///
/// 2026-12-16 dup-ops L3：调用方只需传 `ConfigStore::update_config()`（小结构），
/// 不必为了取 `manifestUrl` 克隆整份 `Config`；与 [`manifest_setting`] 输出逐字段相同。
pub fn manifest_setting_of(update: &crate::config::UpdateConfig) -> ManifestSetting {
    let trimmed = update.manifest_url.trim();
    if trimmed.is_empty() {
        ManifestSetting {
            manifest_url: None,
            source: SettingSource::Default,
            compare_with: crate::constants::VERSION,
        }
    } else {
        ManifestSetting {
            manifest_url: Some(trimmed.to_string()),
            source: SettingSource::Config,
            compare_with: crate::constants::VERSION,
        }
    }
}

/// 从配置计算生效设置：空/纯空白 → `None`（默认，不联网）；非空去首尾空白后生效。
///
/// 保留原签名/语义（等价于 `manifest_setting_of(&config.update)`）。
pub fn manifest_setting(config: &crate::config::Config) -> ManifestSetting {
    manifest_setting_of(&config.update)
}

/// 版本比较：清单版本 `candidate` 相对当前 `current` 的顺序（`Greater`＝有新版本）。
///
/// 任一版本无法解析 → 返回含原文的错误串（调用方落日志后判失败，禁止 panic/猜）。
pub fn compare_versions(current: &str, candidate: &str) -> Result<Ordering, String> {
    let current_parsed = crate::version::parse_version_tolerant(current)
        .ok_or_else(|| format!("当前版本无法解析：{current:?}"))?;
    let candidate_parsed = crate::version::parse_version_tolerant(candidate)
        .ok_or_else(|| format!("清单版本无法解析：{candidate:?}"))?;
    Ok(candidate_parsed.cmp(&current_parsed))
}

/// 一次检查的结果（可序列化，供 GUI/调试数据复用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheck {
    /// 本移植的 crate 版本（`constants::VERSION`）。
    pub current_version: String,
    /// 已对齐的上游基线版本。
    pub upstream_baseline: String,
    /// manifest 内容；请求/解析失败为 `None`。
    pub latest: Option<Release>,
    /// manifest 版本是否严格新于基线。
    pub update_available: bool,
    /// 检查失败原因（成功为 `None`）。
    pub error: Option<String>,
    /// 是否因未配置 URL 而跳过检查（不是失败态，GUI 不应弹错误）。
    #[serde(default)]
    pub disabled: bool,
    /// 检查完成时刻（毫秒）。
    pub checked_at_ms: u64,
}

impl UpdateCheck {
    /// 检查失败结果。
    pub fn failed(error: impl Into<String>, checked_at_ms: u64) -> Self {
        Self {
            current_version: crate::constants::VERSION.to_string(),
            upstream_baseline: UPSTREAM_BASELINE_VERSION.to_string(),
            latest: None,
            update_available: false,
            error: Some(error.into()),
            disabled: false,
            checked_at_ms,
        }
    }

    /// 解析成功后的评估：判定基准为 `constants::VERSION`（lead 2026-12-09 裁决）；
    /// `upstream_baseline` 仅展示/诊断。版本无法比较时写 `error`（含原文），不 panic。
    pub fn evaluate(latest: Release, checked_at_ms: u64) -> Self {
        let (update_available, error) =
            match compare_versions(crate::constants::VERSION, &latest.version) {
                Ok(Ordering::Greater) => (true, None),
                Ok(_) => (false, None),
                Err(message) => (false, Some(format!("版本无法比较：{message}"))),
            };
        Self {
            current_version: crate::constants::VERSION.to_string(),
            upstream_baseline: UPSTREAM_BASELINE_VERSION.to_string(),
            latest: Some(latest),
            update_available,
            error,
            disabled: false,
            checked_at_ms,
        }
    }

    /// 未配置清单 URL：默认不检查、不联网（不是错误态）。
    pub fn disabled() -> Self {
        Self {
            current_version: crate::constants::VERSION.to_string(),
            upstream_baseline: UPSTREAM_BASELINE_VERSION.to_string(),
            latest: None,
            update_available: false,
            error: None,
            disabled: true,
            checked_at_ms: now_ms(),
        }
    }

    /// 一行可读状态（GUI/日志共用；不引入界面字符串到 core 的其它地方）。
    pub fn status_text(&self) -> String {
        if self.disabled {
            return "未配置 update.manifestUrl（默认不检查更新、不联网）".to_string();
        }
        if let Some(err) = &self.error {
            return format!("检查更新失败：{err}");
        }
        match &self.latest {
            Some(release) if self.update_available => format!(
                "发现新版本 {}（当前 {}；说明：{}）",
                release.version,
                self.current_version,
                if release.description.is_empty() { "无说明" } else { &release.description }
            ),
            Some(release) => format!(
                "已是最新（清单 {}，当前 {}）",
                release.version, self.current_version
            ),
            None => "尚未检查".to_string(),
        }
    }
}

/// 解析 manifest 正文（失败带原文片段，便于定位上游格式变化）。
pub fn parse_manifest(body: &[u8]) -> crate::error::Result<Release> {
    let text = std::str::from_utf8(body).map_err(|e| {
        crate::error::ZenError::with_source(
            crate::error::ErrorKind::Invalid,
            "更新 manifest 不是 UTF-8",
            e,
        )
    })?;
    serde_json::from_str::<Release>(text).map_err(|e| {
        let snippet: String = text.chars().take(200).collect();
        crate::error::ZenError::with_source(
            crate::error::ErrorKind::Invalid,
            format!("更新 manifest 解析失败（正文前 200 字符：{snippet}）"),
            e,
        )
    })
}

/// 是否应排期自动检查（Go `RunScheduledUpdateChecks`，`selfupdate.go:98`）：
/// 仅 `UpdatePolicyAutomatic` 且构建未禁用自更新。
pub fn should_auto_check(policy: crate::config::UpdatePolicy) -> bool {
    matches!(policy, crate::config::UpdatePolicy::Automatic) && !no_self_update()
}

/// 当前毫秒时间戳。
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UpdatePolicy;

    fn sample_manifest(version: &str) -> String {
        format!(
            r#"{{"version":"{version}","description":"fix things","assetURL":"https://example.test/zen.zip","sha256":"abc"}}"#
        )
    }

    #[test]
    fn manifest_url_matches_go_layout() {
        let url = manifest_url().expect("当前平台应可映射");
        assert!(
            url.starts_with("https://update-manifests.zenprivacy.net/stable/"),
            "{url}"
        );
        assert!(url.ends_with("/manifest.json"), "{url}");
        // Windows 构建必须与 Go 的 runtime.GOOS 对齐，否则查的是别人家的 manifest。
        if cfg!(target_os = "windows") {
            assert!(url.contains("/windows/"), "{url}");
        }
    }

    #[test]
    fn parse_and_evaluate_newer() {
        let release = parse_manifest(sample_manifest("v0.26.0").as_bytes()).expect("parse");
        assert_eq!(release.version, "v0.26.0");
        assert_eq!(release.description, "fix things");
        assert_eq!(release.asset_url, "https://example.test/zen.zip");
        assert_eq!(release.sha256, "abc");

        let check = UpdateCheck::evaluate(release.clone(), 123);
        assert!(check.update_available);
        assert_eq!(check.upstream_baseline, UPSTREAM_BASELINE_VERSION);
        assert!(check.status_text().contains("v0.26.0"), "{}", check.status_text());

        let same = UpdateCheck::evaluate(
            Release {
                version: crate::constants::VERSION.to_string(),
                ..release
            },
            124,
        );
        assert!(!same.update_available);
        assert!(same.status_text().contains("已是最新"), "{}", same.status_text());
        // 上游基线只展示、不参与判定（lead 2026-12-09 裁决）。
        assert_eq!(same.upstream_baseline, UPSTREAM_BASELINE_VERSION);
    }

    #[test]
    fn evaluate_invalid_version_reports_raw_not_panic() {
        let release = Release {
            version: "not-a-version".to_string(),
            description: String::new(),
            asset_url: String::new(),
            sha256: String::new(),
        };
        let check = UpdateCheck::evaluate(release, 1);
        assert!(!check.update_available);
        let error = check.error.clone().expect("版本非法必须落错误");
        assert!(error.contains("not-a-version"), "{error}");
        assert!(check.status_text().contains("not-a-version"), "{}", check.status_text());
    }

    #[test]
    fn default_config_means_disabled_no_network() {
        let config = crate::config::Config::default();
        let setting = manifest_setting(&config);
        assert_eq!(setting.manifest_url, None, "默认空必须完全不发请求");
        assert_eq!(setting.source, SettingSource::Default);
        assert_eq!(setting.compare_with, crate::constants::VERSION);
        assert!(UpdateCheck::disabled().status_text().contains("不检查"));
    }

    #[test]
    fn parse_rejects_garbage_and_keeps_snippet() {
        let err = parse_manifest(b"not json at all").expect_err("应解析失败");
        let text = err.to_string();
        assert!(text.contains("更新 manifest 解析失败"), "{text}");
        assert!(text.contains("not json at all"), "{text}");

        // 非法 UTF-8 也必须报错而不是 panic
        assert!(parse_manifest(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn update_policy_gating() {
        // 自动策略才排自动检查；其余两个策略都不排（手动检查不受影响）。
        assert!(should_auto_check(UpdatePolicy::Automatic));
        assert!(!should_auto_check(UpdatePolicy::Prompt));
        assert!(!should_auto_check(UpdatePolicy::Disabled));
    }

    #[test]
    fn failed_check_is_visible_not_silent() {
        let check = UpdateCheck::failed("网络不可用", 1);
        assert!(check.latest.is_none());
        assert!(!check.update_available);
        assert!(check.status_text().contains("网络不可用"), "{}", check.status_text());
    }

    /// 2026-12-16 dup-ops L3：`manifest_setting_of(&update_config())` 与旧
    /// `manifest_setting(&config.snapshot())` 逐字段等价（空/空白/带空白/正常）。
    #[test]
    fn dup_ops_manifest_setting_of_matches_manifest_setting() {
        let mut cfg = crate::config::Config::default();
        for (url, expect_source) in [
            ("", "default"),
            ("   ", "default"),
            ("https://a.example/u.json", "config"),
            ("  https://b.example/u.json  ", "config"),
        ] {
            cfg.update.manifest_url = url.to_string();
            let via_cfg = manifest_setting(&cfg);
            let via_seg = manifest_setting_of(&cfg.update);
            assert_eq!(via_cfg.manifest_url, via_seg.manifest_url, "url={url:?}");
            assert_eq!(via_cfg.source.as_str(), via_seg.source.as_str(), "url={url:?}");
            assert_eq!(via_cfg.compare_with, via_seg.compare_with, "url={url:?}");
            assert_eq!(via_cfg.source.as_str(), expect_source, "url={url:?}");
        }
        assert_eq!(
            manifest_setting_of(&cfg.update).manifest_url.as_deref(),
            Some("https://b.example/u.json"),
            "非空 URL 应去首尾空白后生效"
        );
    }
}
