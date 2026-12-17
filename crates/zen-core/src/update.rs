//! 更新检查 + GitHub Releases 自动下载 + SHA-256 校验 + 本地暂存。
//!
//! 范围（2026-12-17，lead m00002；取代 2026-12-09「只读检查」口径）：
//! - **默认更新源**：`update.manifestUrl` 为空（默认；GUI 无该入口）时查本仓库
//!   `wlfzsd/ZEN-RS` 的 GitHub Releases 最新正式版；非空时沿用 Go 式 manifest 只读检查
//!   （兼容已有配置/测试，manifest 路径不下载）。
//! - **策略语义**（`UpdatePolicy`）：
//!   * `Automatic`（设置页「自动下载更新」开关开）＝ 启动检查；有新版且 SHA-256 凭据可得时
//!     自动下载并校验，写入本地暂存目录；
//!   * `Prompt`（默认）/其它 ＝ 只检查并向界面报告有新版，不下载；
//!   * `Disabled` ＝ 不检查、不联网。
//! - **完整性凭据**：Release asset 元数据 `digest`（`sha256:...`）优先；否则下载同 Release 的
//!   `SHA256SUMS.txt` 解析对应 exe 条目；两者都没有 ⇒ 标「无法校验」并拒绝自动下载。
//! - **已实现**：版本比较（复用 [`compare_versions`]，`v` 前缀归一）、Release/资产解析、
//!   SHA-256 凭据解析、下载后校验、`updates\<version>\staged.json` 状态记录。
//! - **未实现（刻意不碰，破坏性动作）**：自动替换运行中的 exe、重启进程、代码签名验证、
//!   增量更新。`staged.json` 只表示「已下载并校验」，**不代表已安装**。
//!
//! 隐私：GitHub 路径只发送公开的 GET（`api.github.com` 最新正式版、资产下载、`SHA256SUMS.txt`），
//! 不带本机标识、不发送配置/统计；User-Agent 仅固定产品名+版本。

use std::cmp::Ordering;
use std::path::{Path, PathBuf};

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

// ---------------------------------------------------------------------------
// 默认更新源：GitHub Releases（wlfzsd/ZEN-RS）
// ---------------------------------------------------------------------------

/// 本仓库 GitHub 仓库名（`owner/repo`）。
pub const GITHUB_REPO: &str = "wlfzsd/ZEN-RS";
/// 最新正式版 API（`/releases/latest` 天然排除草稿与预发布）。
pub const GITHUB_LATEST_RELEASE_API_URL: &str =
    "https://api.github.com/repos/wlfzsd/ZEN-RS/releases/latest";
/// 发布页（无 `html_url` 时的回退展示链接）。
pub const GITHUB_RELEASES_PAGE_URL: &str = "https://github.com/wlfzsd/ZEN-RS/releases";
/// GitHub API 要求的 Accept 头。
pub const GITHUB_API_ACCEPT: &str = "application/vnd.github+json";
/// 校验文件资产名（release 发布时与 exe 同 Release 上传）。
pub const CHECKSUM_ASSET_NAME: &str = "SHA256SUMS.txt";
/// 校验文件正文上限（正常 < 1KB）。
pub const MAX_CHECKSUM_BYTES: usize = 64 * 1024;
/// GitHub Release JSON 正文上限（body 可能较长；防御异常响应）。
pub const MAX_GITHUB_RELEASE_BYTES: usize = 2 * 1024 * 1024;
/// 自动下载的 exe 资产大小上限：128 MiB（当前 exe 约 20MB；超过即拒绝，不落盘）。
pub const MAX_UPDATE_ASSET_BYTES: u64 = 128 * 1024 * 1024;
/// GitHub API/校验文件请求超时（秒）。
pub const GITHUB_API_TIMEOUT_SECS: u64 = 30;
/// 资产下载总超时（秒）。
pub const ASSET_DOWNLOAD_TIMEOUT_SECS: u64 = 10 * 60;
/// 暂存目录名（在应用数据目录下：`%LOCALAPPDATA%\Zen\updates`，或 `ZEN_PLUS_DATA_DIR` 覆盖）。
pub const UPDATES_DIR_NAME: &str = "updates";
/// 暂存状态记录文件名（每个版本目录一份）。
pub const STAGED_RECORD_FILE: &str = "staged.json";
/// 更新检查来源：默认 GitHub Releases。
pub const SOURCE_GITHUB_RELEASE: &str = "github-release";
/// 更新检查来源：配置的 Go 式 manifest。
pub const SOURCE_MANIFEST: &str = "manifest";
/// 更新检查来源：策略 Disabled（未检查）。
pub const SOURCE_DISABLED: &str = "disabled";
/// 摘要来源：Release asset 元数据 `digest`。
pub const DIGEST_SOURCE_RELEASE: &str = "release-digest";
/// 摘要来源：同 Release 的 `SHA256SUMS.txt`。
pub const DIGEST_SOURCE_SUMS: &str = "sha256sums";
/// 摘要来源：无（无法校验）。
pub const DIGEST_SOURCE_NONE: &str = "none";

/// 更新请求使用的 User-Agent（GitHub API 强制要求非空 UA；清晰标识产品与版本）。
pub fn update_user_agent() -> String {
    format!(
        "Zen/{} (zen-plus-rs self-update; +{GITHUB_RELEASES_PAGE_URL})",
        crate::constants::VERSION
    )
}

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
    /// 未配置/空：使用内置默认源（GitHub Releases，见 [`UpdateSource::GitHubRelease`]）。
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
    /// 配置的显式 manifest URL；`None` = 未配置（此时默认源为 GitHub Releases，不是“不联网”）。
    pub manifest_url: Option<String>,
    pub source: SettingSource,
    /// 判定基准（固定 `constants::VERSION`；显式列出便于日志自报）。
    pub compare_with: &'static str,
}

/// 从 `update` 段计算生效设置：空/纯空白 → `None`（未配置显式 manifest，走默认 GitHub 源）；
/// 非空去首尾空白后生效。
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

/// 从配置计算生效设置：空/纯空白 → `None`（未配置显式 manifest）；非空去首尾空白后生效。
///
/// 保留原签名/语义（等价于 `manifest_setting_of(&config.update)`）。
pub fn manifest_setting(config: &crate::config::Config) -> ManifestSetting {
    manifest_setting_of(&config.update)
}

/// 一次更新检查实际使用的来源。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateSource {
    /// 显式配置的 Go 式 manifest（只读检查，不下载）。
    Manifest(String),
    /// 默认：`wlfzsd/ZEN-RS` GitHub Releases 最新正式版（支持自动下载+校验）。
    GitHubRelease,
}

impl UpdateSource {
    pub fn kind(&self) -> &'static str {
        match self {
            UpdateSource::Manifest(_) => SOURCE_MANIFEST,
            UpdateSource::GitHubRelease => SOURCE_GITHUB_RELEASE,
        }
    }
}

/// 解析更新来源：`update.manifestUrl` 非空 → 该 URL（兼容旧行为）；空/空白 → GitHub Releases。
pub fn update_source_of(update: &crate::config::UpdateConfig) -> UpdateSource {
    match manifest_setting_of(update).manifest_url {
        Some(url) => UpdateSource::Manifest(url),
        None => UpdateSource::GitHubRelease,
    }
}

/// 从整份配置解析更新来源（等价于 `update_source_of(&config.update)`）。
pub fn update_source(config: &crate::config::Config) -> UpdateSource {
    update_source_of(&config.update)
}

/// 版本比较：清单版本 `candidate` 相对当前 `current` 的顺序（`Greater`＝有新版本）。
///
/// 任一版本无法解析 → 返回含原文的错误串（调用方落日志后判失败，禁止 panic/猜）。
/// `v`/`V` 前缀与首尾空白由 [`crate::version::parse_version_tolerant`] 归一。
pub fn compare_versions(current: &str, candidate: &str) -> Result<Ordering, String> {
    let current_parsed = crate::version::parse_version_tolerant(current)
        .ok_or_else(|| format!("当前版本无法解析：{current:?}"))?;
    let candidate_parsed = crate::version::parse_version_tolerant(candidate)
        .ok_or_else(|| format!("清单版本无法解析：{candidate:?}"))?;
    Ok(candidate_parsed.cmp(&current_parsed))
}

// ---------------------------------------------------------------------------
// GitHub Release 解析 / 资产选择 / SHA-256 凭据
// ---------------------------------------------------------------------------

/// GitHub Release 资产（只取本模块需要的字段；未知字段忽略）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubAsset {
    pub name: String,
    #[serde(default)]
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
    /// 新版 GitHub API 提供的完整性摘要，形如 `sha256:<64hex>`；旧 Release 可能缺失/null。
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
}

/// GitHub Release（`/repos/{owner}/{repo}/releases/latest` 响应子集）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRelease {
    #[serde(default)]
    pub tag_name: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub assets: Vec<GitHubAsset>,
}

/// 解析 Go 式 manifest 正文（`update.manifestUrl` 显式配置时走此路径；失败带正文前 200 字符）。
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

/// 解析 GitHub Release JSON（失败带正文前 200 字符，便于定位上游格式变化）。
pub fn parse_github_release(body: &[u8]) -> crate::Result<GitHubRelease> {
    let text = std::str::from_utf8(body).map_err(|e| {
        crate::error::ZenError::with_source(
            crate::error::ErrorKind::Invalid,
            "GitHub Release 响应不是 UTF-8",
            e,
        )
    })?;
    serde_json::from_str::<GitHubRelease>(text).map_err(|e| {
        let snippet: String = text.chars().take(200).collect();
        crate::error::ZenError::with_source(
            crate::error::ErrorKind::Invalid,
            format!("GitHub Release 解析失败（正文前 200 字符：{snippet}）"),
            e,
        )
    })
}

/// 资产名是否像校验/签名文件（`.exe` 选择时排除；不区分大小写）。
pub fn is_checksum_asset_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "sha256sums.txt"
        || n == "sha256sums"
        || n.ends_with("sha256sums.txt")
        || n.ends_with(".sha256")
        || n.ends_with(".sha256sum")
        || n.ends_with(".sig")
        || n.ends_with(".asc")
}

/// 资产名是否是 Windows x64 的 exe（`*windows*x64*.exe`，接受 `x86_64`/`amd64` 写法）。
pub fn is_windows_x64_exe_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".exe")
        && !is_checksum_asset_name(name)
        && n.contains("windows")
        && (n.contains("x64") || n.contains("x86_64") || n.contains("amd64"))
}

/// 挑选要下载的 exe 资产：优先 `*windows*x64*.exe`；没有时回退到任意非校验/签名的 `.exe`。
///
/// 找不到返回 `None`（调用方报「无适用资产」并把资产名列表写进错误，便于排查命名变化）。
pub fn select_windows_x64_asset(assets: &[GitHubAsset]) -> Option<&GitHubAsset> {
    assets
        .iter()
        .find(|a| is_windows_x64_exe_name(&a.name))
        .or_else(|| {
            assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.ends_with(".exe") && !is_checksum_asset_name(&a.name)
            })
        })
}

/// 找同 Release 的 `SHA256SUMS.txt` 资产（大小写不敏感；兼容 `sha256sums.txt` 命名）。
pub fn checksum_asset(assets: &[GitHubAsset]) -> Option<&GitHubAsset> {
    assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(CHECKSUM_ASSET_NAME))
        .or_else(|| {
            assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.ends_with("sha256sums.txt") || n == "sha256sums"
            })
        })
}

/// 归一化 SHA-256 凭据：接受 `sha256:<64hex>`（GitHub `digest`）或裸 64 位 hex；
/// 其它算法（`sha512:` 等）/长度不对 → `None`（不猜、不截断）。输出小写。
pub fn normalize_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let hex = match lower.strip_prefix("sha256:") {
        Some(rest) => rest.trim(),
        None => lower.as_str(),
    };
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_string())
    } else {
        None
    }
}

/// 从 Release asset 元数据取 `digest` 的 SHA-256（`sha256:...`；无/非法 → `None`）。
pub fn release_digest_sha256(asset: &GitHubAsset) -> Option<String> {
    asset.digest.as_deref().and_then(normalize_sha256)
}

/// 解析 `sha256sums` 文本，返回 `asset_name` 对应条目的 SHA-256（小写）。
///
/// 支持 `sha256sum` 标准格式：`<64hex>  <name>` / `<64hex> *<name>`、CRLF、`#` 注释与空行；
/// 文件名按 basename 比较（不区分大小写）。找不到/文件里没有合法条目 → `None`。
pub fn parse_sha256sums(text: &str, asset_name: &str) -> Option<String> {
    let want = asset_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(asset_name)
        .trim();
    for line in text.lines() {
        let line = crate::strip_bom(line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash_raw) = parts.next() else {
            continue;
        };
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let Some(hash) = normalize_sha256(hash_raw) else {
            continue;
        };
        let name = name_raw
            .trim_start_matches('*')
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim();
        if name.eq_ignore_ascii_case(want) {
            return Some(hash);
        }
    }
    None
}

/// 解析期望的 SHA-256：Release asset `digest` 优先；没有时用 `SHA256SUMS.txt` 文本。
/// 返回 `(sha256, 来源标签)`；两者都不可得 → `None`。
pub fn resolve_sha256(
    asset: &GitHubAsset,
    sums_text: Option<&str>,
) -> Option<(String, &'static str)> {
    if let Some(digest) = release_digest_sha256(asset) {
        return Some((digest, DIGEST_SOURCE_RELEASE));
    }
    if let Some(text) = sums_text {
        if let Some(sum) = parse_sha256sums(text, &asset.name) {
            return Some((sum, DIGEST_SOURCE_SUMS));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 更新暂存：`<data_dir>/updates/<version>/{exe, staged.json}`
// ---------------------------------------------------------------------------

/// 与本次检查对应的资产信息（界面/日志/诊断用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
    /// 期望 SHA-256（Release digest 或 SHA256SUMS.txt 解析值；无法校验时为 `None`）。
    #[serde(default)]
    pub expected_sha256: Option<String>,
    /// `release-digest` / `sha256sums` / `none`。
    #[serde(default)]
    pub digest_source: String,
}

/// 已下载并校验通过的本地暂存记录（`staged.json`；**不代表已安装**）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedUpdate {
    pub version: String,
    pub asset_name: String,
    pub asset_url: String,
    pub sha256: String,
    pub size: u64,
    /// 暂存 exe 的绝对路径。
    pub path: String,
    pub release_url: String,
    /// 来源（目前仅 `github-release`）。
    pub source: String,
    /// 是否通过 SHA-256 校验（只持久化 `true` 的记录）。
    pub verified: bool,
    pub downloaded_at_ms: u64,
}

/// 更新暂存根目录：`<应用数据目录>/updates`（Windows 默认 `%LOCALAPPDATA%\Zen\updates`；
/// 测试/多实例可用 `ZEN_PLUS_DATA_DIR` 覆盖）。不写仓库目录、不写系统 TEMP。
pub fn updates_dir_path() -> crate::Result<PathBuf> {
    Ok(crate::paths::data_dir_path()?.join(UPDATES_DIR_NAME))
}

/// 版本号 → 安全的目录名（只保留 ASCII 字母数字与 `._-`，去掉首尾 `.`，空则回落占位名）。
pub fn version_dir_name(version: &str) -> String {
    let sanitized: String = version
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let sanitized = sanitized.trim_matches('.').to_string();
    if sanitized.is_empty() {
        "unknown-version".to_string()
    } else {
        sanitized
    }
}

/// 某版本的暂存目录：`<updates_root>/<安全版本目录名>`。
pub fn version_staging_dir(updates_root: &Path, version: &str) -> PathBuf {
    updates_root.join(version_dir_name(version))
}

/// `staged.json` 路径。
pub fn staged_record_path(version_dir: &Path) -> PathBuf {
    version_dir.join(STAGED_RECORD_FILE)
}

/// 资产名 → 安全的本地文件名（只取 basename，只保留 ASCII 字母数字与 `._-`）。
/// 非法（空 / `.` / `..` / 清洗后为空）返回 `None`。
pub fn safe_asset_file_name(asset_name: &str) -> Option<String> {
    let base = asset_name.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty() || base == "." || base == ".." {
        return None;
    }
    let sanitized: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let sanitized = sanitized.trim_matches('.').to_string();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        None
    } else {
        Some(sanitized)
    }
}

/// 读取某版本目录的 `staged.json`；不存在/解析失败/未通过校验 → `None`。
pub fn read_staged_record(version_dir: &Path) -> Option<StagedUpdate> {
    let raw = std::fs::read(staged_record_path(version_dir)).ok()?;
    let record: StagedUpdate = serde_json::from_slice(&raw).ok()?;
    if record.verified && !record.path.trim().is_empty() {
        Some(record)
    } else {
        None
    }
}

/// 写 `staged.json`（先写 `staged.json.tmp` 再 rename，避免半截文件被当成有效记录）。
pub fn write_staged_record(version_dir: &Path, record: &StagedUpdate) -> crate::Result<PathBuf> {
    std::fs::create_dir_all(version_dir).map_err(|e| {
        crate::error::ZenError::with_source(
            crate::error::ErrorKind::Io,
            format!("创建更新暂存目录失败：{}", version_dir.display()),
            e,
        )
    })?;
    let path = staged_record_path(version_dir);
    let tmp = version_dir.join(format!("{STAGED_RECORD_FILE}.tmp"));
    let data = serde_json::to_vec_pretty(record).map_err(|e| {
        crate::error::ZenError::with_source(
            crate::error::ErrorKind::Invalid,
            "序列化 staged.json 失败",
            e,
        )
    })?;
    std::fs::write(&tmp, &data).map_err(|e| {
        crate::error::ZenError::with_source(
            crate::error::ErrorKind::Io,
            format!("写入 {} 失败", tmp.display()),
            e,
        )
    })?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        crate::error::ZenError::with_source(
            crate::error::ErrorKind::Io,
            format!("提交 {} 失败", path.display()),
            e,
        )
    })?;
    Ok(path)
}

// ---------------------------------------------------------------------------
// 检查结果
// ---------------------------------------------------------------------------

/// 一次检查的结果（可序列化，供 GUI/调试数据复用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheck {
    /// 本移植的 crate 版本（`constants::VERSION`）。
    pub current_version: String,
    /// 已对齐的上游基线版本。
    pub upstream_baseline: String,
    /// 已发现的最新版本信息；请求/解析失败为 `None`。
    pub latest: Option<Release>,
    /// 最新版本是否严格新于当前版本。
    pub update_available: bool,
    /// 检查失败原因（成功为 `None`）。
    pub error: Option<String>,
    /// 是否因更新策略 Disabled 而跳过检查（不是失败态，GUI 不应弹错误）。
    #[serde(default)]
    pub disabled: bool,
    /// 检查完成时刻（毫秒）。
    pub checked_at_ms: u64,
    /// 来源：`github-release` / `manifest` / `disabled`。
    #[serde(default)]
    pub source: String,
    /// 选中的资产信息（GitHub 源；找不到为 `None`）。
    #[serde(default)]
    pub asset: Option<UpdateAsset>,
    /// 已下载并校验的暂存记录（成功才有；**不代表已安装**）。
    #[serde(default)]
    pub staged: Option<StagedUpdate>,
    /// 自动下载/校验失败原因（有新版但没下载成功时；无则 `None`）。
    #[serde(default)]
    pub download_error: Option<String>,
    /// 本次检查是否处于「自动下载」策略（`Automatic`）；用于调度合并判定。
    #[serde(default)]
    pub auto_download: bool,
}

/// 说明文字摘要：取第一行非空内容，最多 120 字符（避免 GitHub Release 长 body 撑爆 toast）。
fn brief_note(text: &str) -> Option<String> {
    let first = text.lines().map(str::trim).find(|l| !l.is_empty())?;
    let mut out: String = first.chars().take(120).collect();
    if first.chars().count() > 120 {
        out.push('…');
    }
    Some(out)
}

impl UpdateCheck {
    /// 检查失败结果（来源未知，例如本地 manifest 网络错误）。
    pub fn failed(error: impl Into<String>, checked_at_ms: u64) -> Self {
        Self {
            current_version: crate::constants::VERSION.to_string(),
            upstream_baseline: UPSTREAM_BASELINE_VERSION.to_string(),
            latest: None,
            update_available: false,
            error: Some(error.into()),
            disabled: false,
            checked_at_ms,
            source: String::new(),
            asset: None,
            staged: None,
            download_error: None,
            auto_download: false,
        }
    }

    /// 带来源标注的检查失败结果。
    pub fn failed_with_source(
        error: impl Into<String>,
        source: &str,
        checked_at_ms: u64,
    ) -> Self {
        let mut check = Self::failed(error, checked_at_ms);
        check.source = source.to_string();
        check
    }

    /// 解析成功后的评估（旧 manifest 口径；判定基准为 `constants::VERSION`）。
    pub fn evaluate(latest: Release, checked_at_ms: u64) -> Self {
        Self::evaluate_with_source(latest, SOURCE_MANIFEST, checked_at_ms)
    }

    /// 解析成功后的评估：判定基准为 `constants::VERSION`（lead 2026-12-09 裁决）；
    /// `upstream_baseline` 仅展示/诊断。版本无法比较时写 `error`（含原文），不 panic。
    pub fn evaluate_with_source(latest: Release, source: &str, checked_at_ms: u64) -> Self {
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
            source: source.to_string(),
            asset: None,
            staged: None,
            download_error: None,
            auto_download: false,
        }
    }

    /// 策略 Disabled：不检查、不联网（不是错误态）。
    pub fn disabled() -> Self {
        Self {
            current_version: crate::constants::VERSION.to_string(),
            upstream_baseline: UPSTREAM_BASELINE_VERSION.to_string(),
            latest: None,
            update_available: false,
            error: None,
            disabled: true,
            checked_at_ms: now_ms(),
            source: SOURCE_DISABLED.to_string(),
            asset: None,
            staged: None,
            download_error: None,
            auto_download: false,
        }
    }

    /// 是否有任何失败需要用户可见（检查失败或自动下载/校验失败）。
    pub fn has_failure(&self) -> bool {
        self.error.is_some() || self.download_error.is_some()
    }

    /// 是否已有「已下载并校验」的暂存文件。
    pub fn is_staged(&self) -> bool {
        self.staged.as_ref().is_some_and(|s| s.verified)
    }

    /// 一行可读状态（GUI/日志共用；不引入界面字符串到 core 的其它地方）。
    pub fn status_text(&self) -> String {
        if self.disabled {
            return "更新检查已关闭（更新策略=disabled；不检查、不联网）".to_string();
        }
        if let Some(err) = &self.error {
            return format!("检查更新失败：{err}");
        }
        match &self.latest {
            Some(release) if self.update_available => {
                let mut text = format!(
                    "发现新版本 {}（当前 {}）",
                    release.version, self.current_version
                );
                if let Some(note) = brief_note(&release.description) {
                    text.push_str(&format!("；说明：{note}"));
                }
                if let Some(staged) = &self.staged {
                    if staged.verified {
                        text.push_str(&format!(
                            "；已下载并校验 SHA-256，暂存路径：{}；尚未安装（不会自动替换正在运行的 exe，本版本未实现自动替换/重启）",
                            staged.path
                        ));
                    } else {
                        text.push_str("；暂存记录未通过校验，不会运行");
                    }
                } else if let Some(err) = &self.download_error {
                    text.push_str(&format!("；自动下载/校验失败：{err}"));
                } else if self.auto_download {
                    text.push_str("；已开启自动下载，但本次未生成暂存文件");
                } else {
                    text.push_str("；未自动下载（自动下载更新未开启）");
                }
                text
            }
            Some(release) => format!(
                "已是最新版本（{}，当前 {}）",
                release.version, self.current_version
            ),
            None => "尚未检查".to_string(),
        }
    }
}

/// 是否应排期自动检查（Go `RunScheduledUpdateChecks`，`selfupdate.go:98`）：
/// 仅 `UpdatePolicyAutomatic` 且构建未禁用自更新。
pub fn should_auto_check(policy: crate::config::UpdatePolicy) -> bool {
    matches!(policy, crate::config::UpdatePolicy::Automatic) && !no_self_update()
}

/// 是否允许自动下载：仅 `Automatic` 且构建未禁用自更新。
/// `Prompt` 只报告有新版，`Disabled` 不检查。
pub fn should_auto_download(policy: crate::config::UpdatePolicy) -> bool {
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

    const SHA_A: &str = "3aa8af1dd415915bb55d6e731fc0886bfb1a00b251fa73f7bbe190096ad8bb97";
    const SHA_B: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// 测试专用临时目录：落在 `CARGO_TARGET_DIR/test-tmp`（缺省 `<workspace>/target/test-tmp`），
    /// 不写 `%TEMP%`/用户目录（本机 `%LOCALAPPDATA%\Temp` 可能 PermissionDenied，见 `test_support.rs`）。
    fn scratch_graph(tag: &str) -> PathBuf {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("..")
                    .join("..")
                    .join("target")
            });
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base
            .join("test-tmp")
            .join("selfupdate-core")
            .join(format!("{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create scratch dir under CARGO_TARGET_DIR/test-tmp");
        dir
    }

    fn sample_github_release() -> String {
        format!(
            r###"{{
  "tag_name": "v0.2.0",
  "body": "## 更新说明\n- 自更新：检查 + 自动下载 + SHA-256 校验\n- 其它修复",
  "html_url": "https://github.com/wlfzsd/ZEN-RS/releases/tag/v0.2.0",
  "draft": false,
  "prerelease": false,
  "assets": [
    {{"name":"SHA256SUMS.txt","browser_download_url":"https://example.test/SHA256SUMS.txt","size":102,"digest":null,"content_type":"text/plain"}},
    {{"name":"zen-plus-rs-v0.2.0-windows-x64.exe","browser_download_url":"https://example.test/zen-plus-rs-v0.2.0-windows-x64.exe","size":20359680,"digest":"sha256:{SHA_A}","content_type":"application/octet-stream"}},
    {{"name":"zen-plus-rs-v0.2.0-sha256.txt","browser_download_url":"https://example.test/zen-plus-rs-v0.2.0-sha256.txt","size":66,"digest":null}}
  ]
}}"###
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
        assert_eq!(check.source, SOURCE_MANIFEST);
        assert_eq!(check.upstream_baseline, UPSTREAM_BASELINE_VERSION);
        assert!(check.status_text().contains("v0.26.0"), "{}", check.status_text());
        assert!(check.status_text().contains("未自动下载"), "{}", check.status_text());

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
    fn default_config_uses_github_releases_source() {
        let config = crate::config::Config::default();
        let setting = manifest_setting(&config);
        assert_eq!(setting.manifest_url, None, "默认没有显式 manifest 覆盖");
        assert_eq!(setting.source, SettingSource::Default);
        assert_eq!(setting.compare_with, crate::constants::VERSION);
        // 2026-12-17 新语义：默认不再是“不联网”，而是查 GitHub Releases 最新正式版。
        assert_eq!(update_source(&config), UpdateSource::GitHubRelease);
        assert!(UpdateCheck::disabled().status_text().contains("不检查"));
    }

    #[test]
    fn explicit_manifest_url_overrides_default_source() {
        let mut cfg = crate::config::Config::default();
        cfg.update.manifest_url = "  https://example.test/manifest.json  ".into();
        assert_eq!(
            update_source(&cfg),
            UpdateSource::Manifest("https://example.test/manifest.json".to_string())
        );
        cfg.update.manifest_url = "   ".into();
        assert_eq!(update_source(&cfg), UpdateSource::GitHubRelease);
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
        // 自动策略才排自动检查与自动下载；Prompt 只报告；Disabled 不检查。
        assert!(should_auto_check(UpdatePolicy::Automatic));
        assert!(!should_auto_check(UpdatePolicy::Prompt));
        assert!(!should_auto_check(UpdatePolicy::Disabled));
        assert!(should_auto_download(UpdatePolicy::Automatic));
        assert!(!should_auto_download(UpdatePolicy::Prompt));
        assert!(!should_auto_download(UpdatePolicy::Disabled));
    }

    #[test]
    fn failed_check_is_visible_not_silent() {
        let check = UpdateCheck::failed("网络不可用", 1);
        assert!(check.latest.is_none());
        assert!(!check.update_available);
        assert!(check.has_failure());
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

    // ---------------- GitHub Release 解析 / 资产选择 / 摘要 ----------------

    #[test]
    fn github_release_json_parses_tag_body_and_assets() {
        let rel = parse_github_release(sample_github_release().as_bytes()).expect("parse");
        assert_eq!(rel.tag_name, "v0.2.0");
        assert!(rel.body.contains("自动下载"));
        assert!(!rel.draft && !rel.prerelease);
        assert_eq!(rel.assets.len(), 3);
        assert_eq!(rel.html_url, "https://github.com/wlfzsd/ZEN-RS/releases/tag/v0.2.0");
        // digest 缺失/null 不报错，解析为 None。
        assert!(rel.assets[0].digest.is_none());
        assert_eq!(
            rel.assets[1].digest.as_deref(),
            Some(format!("sha256:{SHA_A}").as_str())
        );

        // 非法 JSON / 非 UTF-8 保留原文片段，不 panic。
        let err = parse_github_release(b"{\"tag_name\": ").expect_err("截断 JSON 应失败");
        let text = err.to_string();
        assert!(text.contains("GitHub Release 解析失败"), "{text}");
        assert!(text.contains("EOF") || text.to_ascii_lowercase().contains("line"), "{text}");
        assert!(parse_github_release(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn github_tag_v_prefix_compares_like_semver() {
        // 版本号升级后夹具不能写死旧版本号：用远高于当前 VERSION 的 v99.0.0 验证「有更新」。
        let rel = parse_github_release(
            sample_github_release().replace("v0.2.0", "v99.0.0").as_bytes(),
        )
        .expect("parse");
        // 当前 constants::VERSION 视为旧版；v99.0.0 必须判为更新（v 前缀归一）。
        assert_eq!(
            compare_versions(crate::constants::VERSION, &rel.tag_name),
            Ok(Ordering::Greater)
        );
        assert_eq!(compare_versions("v0.2.0", "0.2.0"), Ok(Ordering::Equal));
        assert_eq!(compare_versions("0.2.0", "V0.2.0"), Ok(Ordering::Equal));
        assert_eq!(compare_versions("v0.2.0", "v0.1.9"), Ok(Ordering::Less));
        // 非法 tag 不猜：带原文报错。
        let bad = parse_github_release(br#"{"tag_name":"nightly","assets":[]}"#).expect("parse");
        assert!(compare_versions(crate::constants::VERSION, &bad.tag_name).is_err());
    }

    #[test]
    fn asset_selection_prefers_windows_x64_exe_and_excludes_checksums() {
        let rel = parse_github_release(sample_github_release().as_bytes()).expect("parse");
        let picked = select_windows_x64_asset(&rel.assets).expect("应选出 exe");
        assert_eq!(picked.name, "zen-plus-rs-v0.2.0-windows-x64.exe");
        assert_eq!(picked.size, 20359680);
        // 各种写法都算 Windows x64 exe。
        for name in [
            "zen-plus-rs-v0.2.0-windows-x64.exe",
            "ZEN-Windows-AMD64.EXE",
            "app_windows_x86_64.exe",
        ] {
            assert!(is_windows_x64_exe_name(name), "{name} 应识别为 windows x64 exe");
        }
        for name in [
            "SHA256SUMS.txt",
            "zen-plus-rs-v0.2.0-windows-x64.exe.sha256",
            "zen-plus-rs-v0.2.0-windows-x64.exe.sig",
            "zen-plus-rs-v0.2.0-windows-x64.zip",
            "zen-plus-rs-v0.2.0-linux-x64",
        ] {
            assert!(!is_windows_x64_exe_name(name), "{name} 不应被选为 exe");
        }
        // 只有非 windows 命名的 exe 时回退到任意 .exe；校验/签名文件仍被排除。
        let fallback = vec![
            GitHubAsset {
                name: "SHA256SUMS.txt".into(),
                browser_download_url: "https://example.test/SHA256SUMS.txt".into(),
                size: 10,
                digest: None,
                content_type: None,
            },
            GitHubAsset {
                name: "zen-plus-rs-v0.2.0-portable.exe".into(),
                browser_download_url: "https://example.test/portable.exe".into(),
                size: 10,
                digest: None,
                content_type: None,
            },
        ];
        assert_eq!(
            select_windows_x64_asset(&fallback).map(|a| a.name.as_str()),
            Some("zen-plus-rs-v0.2.0-portable.exe")
        );
        // 无任何 exe → None（调用方报「无适用资产」）。
        assert!(select_windows_x64_asset(&rel.assets[..1]).is_none());
    }

    #[test]
    fn checksum_asset_found_by_name() {
        let rel = parse_github_release(sample_github_release().as_bytes()).expect("parse");
        let sums = checksum_asset(&rel.assets).expect("应找到 SHA256SUMS.txt");
        assert_eq!(sums.name, "SHA256SUMS.txt");
        let renamed = vec![GitHubAsset {
            name: "sha256sums.txt".into(),
            browser_download_url: "https://example.test/s.txt".into(),
            size: 10,
            digest: None,
            content_type: None,
        }];
        assert!(checksum_asset(&renamed).is_some());
    }

    #[test]
    fn sha256sums_parser_handles_standard_and_crlf_variants() {
        let text = format!(
            "# comment\r\n{SHA_B}  other.exe\r\n{SHA_A}  zen-plus-rs-v0.2.0-windows-x64.exe\r\n{SHA_B} *zen-plus-rs-v0.2.0-windows-x64.exe\r\ngarbage line\r\n"
        );
        assert_eq!(
            parse_sha256sums(&text, "zen-plus-rs-v0.2.0-windows-x64.exe").as_deref(),
            Some(SHA_A)
        );
        // `*` 前缀（二进制模式）与 basename 比较；大小写不敏感。
        assert_eq!(
            parse_sha256sums(
                &format!("{SHA_B} *ZEN-PLUS-RS-V0.2.0-WINDOWS-X64.EXE\n"),
                "zen-plus-rs-v0.2.0-windows-x64.exe"
            )
            .as_deref(),
            Some(SHA_B)
        );
        assert_eq!(
            parse_sha256sums(&format!("{SHA_A}  dir/zen.exe\n"), "zen.exe").as_deref(),
            Some(SHA_A)
        );
        // 不存在的资产、空文本、非法 hash 行 → None（不猜）。
        assert!(parse_sha256sums(&text, "missing.exe").is_none());
        assert!(parse_sha256sums("", "zen.exe").is_none());
        assert!(parse_sha256sums("xyz  zen.exe\n", "zen.exe").is_none());
        // 大写 hash 归一为小写。
        assert_eq!(
            parse_sha256sums(&format!("{}  zen.exe\n", SHA_A.to_ascii_uppercase()), "zen.exe")
                .as_deref(),
            Some(SHA_A)
        );
    }

    #[test]
    fn digest_normalization_accepts_sha256_only() {
        assert_eq!(normalize_sha256(&format!("sha256:{}", SHA_A.to_uppercase())).as_deref(), Some(SHA_A));
        assert_eq!(normalize_sha256(SHA_A).as_deref(), Some(SHA_A));
        assert_eq!(normalize_sha256(&format!("  sha256:{SHA_A}  ")).as_deref(), Some(SHA_A));
        // 其它算法/长度不对/空 → None。
        assert!(normalize_sha256(&format!("sha512:{SHA_A}")).is_none());
        assert!(normalize_sha256("sha256:abc").is_none());
        assert!(normalize_sha256("").is_none());
        assert!(normalize_sha256(&format!("sha256:{}", "z".repeat(64))).is_none());
    }

    #[test]
    fn digest_takes_priority_over_sha256sums() {
        let rel = parse_github_release(sample_github_release().as_bytes()).expect("parse");
        let asset = select_windows_x64_asset(&rel.assets).expect("exe");
        let sums_text = format!("{SHA_B}  {}\n", asset.name);
        // asset.digest 存在 → 用 digest（SHA_A），忽略 SHA256SUMS 中的 SHA_B。
        let (got, source) = resolve_sha256(asset, Some(&sums_text)).expect("resolve");
        assert_eq!(got, SHA_A);
        assert_eq!(source, DIGEST_SOURCE_RELEASE);

        // digest 缺失 → 回退 SHA256SUMS。
        let mut no_digest = asset.clone();
        no_digest.digest = None;
        let (got, source) = resolve_sha256(&no_digest, Some(&sums_text)).expect("resolve");
        assert_eq!(got, SHA_B);
        assert_eq!(source, DIGEST_SOURCE_SUMS);

        // digest 非法（非 sha256）→ 回退 SHA256SUMS。
        let mut bad_digest = asset.clone();
        bad_digest.digest = Some(format!("sha512:{SHA_A}"));
        let (got, source) = resolve_sha256(&bad_digest, Some(&sums_text)).expect("resolve");
        assert_eq!(got, SHA_B);
        assert_eq!(source, DIGEST_SOURCE_SUMS);

        // 两者都不可得 → None（调用方必须拒绝自动下载）。
        assert!(resolve_sha256(&no_digest, None).is_none());
        let mut no_digest_asset = no_digest.clone();
        no_digest_asset.name = "other.exe".into();
        assert!(resolve_sha256(&no_digest_asset, Some(&sums_text)).is_none());
    }

    // ---------------- 暂存路径 / staged.json / 状态文案 ----------------

    #[test]
    fn version_dir_and_asset_names_are_sanitized_against_traversal() {
        assert_eq!(version_dir_name("v0.2.0"), "v0.2.0");
        assert_eq!(version_dir_name("  v0.2.0-rc1  "), "v0.2.0-rc1");
        // 路径分隔符被清洗为下划线，结果只是普通目录名（不含 `/`、不是 `..`）。
        assert_eq!(version_dir_name("../../evil"), "_.._evil");
        assert_eq!(version_dir_name(".."), "unknown-version");
        assert_eq!(version_dir_name(""), "unknown-version");
        assert!(!version_dir_name("a/b\\c").contains(['/', '\\']));

        assert_eq!(
            safe_asset_file_name("zen-plus-rs-v0.2.0-windows-x64.exe").as_deref(),
            Some("zen-plus-rs-v0.2.0-windows-x64.exe")
        );
        // 只取 basename：`../evil.exe` → `evil.exe`（仍落在暂存目录内，不会穿越）。
        assert_eq!(safe_asset_file_name("../evil.exe").as_deref(), Some("evil.exe"));
        assert_eq!(safe_asset_file_name("..\\evil.exe").as_deref(), Some("evil.exe"));
        assert_eq!(safe_asset_file_name("a/b/c.exe").as_deref(), Some("c.exe"));
        assert_eq!(safe_asset_file_name("").as_deref(), None);
        assert_eq!(safe_asset_file_name(".").as_deref(), None);
    }

    #[test]
    fn staged_record_roundtrip_and_atomic_write() {
        let tmp = scratch_graph("staged");
        let root = tmp.join("updates");
        let version_dir = version_staging_dir(&root, "v0.2.0");
        assert_eq!(version_dir, root.join("v0.2.0"));

        let record = StagedUpdate {
            version: "v0.2.0".into(),
            asset_name: "zen-plus-rs-v0.2.0-windows-x64.exe".into(),
            asset_url: "https://example.test/zen.exe".into(),
            sha256: SHA_A.into(),
            size: 20359680,
            path: version_dir
                .join("zen-plus-rs-v0.2.0-windows-x64.exe")
                .display()
                .to_string(),
            release_url: "https://github.com/wlfzsd/ZEN-RS/releases/tag/v0.2.0".into(),
            source: SOURCE_GITHUB_RELEASE.into(),
            verified: true,
            downloaded_at_ms: 1234567890,
        };
        // 目录不存在时 write_staged_record 自己创建。
        let path = write_staged_record(&version_dir, &record).expect("write");
        assert_eq!(path, version_dir.join("staged.json"));
        assert!(path.is_file(), "staged.json 应落盘");
        assert!(!version_dir.join("staged.json.tmp").exists(), "临时文件应已 rename");
        let raw = std::fs::read_to_string(&path).expect("read");
        for key in ["version", "asset_name", "sha256", "path", "release_url", "asset_url", "verified", "downloaded_at_ms"] {
            assert!(raw.contains(key), "staged.json 缺字段 {key}: {raw}");
        }
        let back = read_staged_record(&version_dir).expect("roundtrip");
        assert_eq!(back, record);

        // 未通过校验的记录不认。
        let mut bad = record.clone();
        bad.verified = false;
        write_staged_record(&version_dir, &bad).expect("write bad");
        assert!(read_staged_record(&version_dir).is_none());
        // 缺失/损坏 → None，不 panic。
        let empty_dir = tmp.join("empty");
        assert!(read_staged_record(&empty_dir).is_none());
    }

    #[test]
    fn status_text_covers_staged_prompt_download_failure_and_latest() {
        // 版本号升级后夹具不能写死旧版本号：用远高于当前 VERSION 的 v99.0.0 验证「发现新版本」文案。
        let release = Release {
            version: "v99.0.0".into(),
            description: "## 更新说明\n- 检查 + 自动下载 + 校验\n- 长说明".into(),
            asset_url: "https://example.test/zen.exe".into(),
            sha256: SHA_A.into(),
        };

        // Prompt：有新版、仅提示、不下载。
        let mut prompt = UpdateCheck::evaluate_with_source(release.clone(), SOURCE_GITHUB_RELEASE, 1);
        prompt.auto_download = false;
        let text = prompt.status_text();
        assert!(text.contains("发现新版本 v99.0.0"), "{text}");
        assert!(text.contains("未自动下载"), "{text}");
        assert!(text.contains("说明：## 更新说明"), "{text}");

        // Automatic + 暂存成功：能看到“已下载并校验”与路径，并明确“尚未安装”。
        let mut staged = UpdateCheck::evaluate_with_source(release.clone(), SOURCE_GITHUB_RELEASE, 2);
        staged.auto_download = true;
        staged.staged = Some(StagedUpdate {
            version: "v99.0.0".into(),
            asset_name: "zen-plus-rs-v99.0.0-windows-x64.exe".into(),
            asset_url: "https://example.test/zen.exe".into(),
            sha256: SHA_A.into(),
            size: 20359680,
            path: r"C:\Users\me\AppData\Local\Zen\updates\v99.0.0\zen-plus-rs-v99.0.0-windows-x64.exe".into(),
            release_url: "https://github.com/wlfzsd/ZEN-RS/releases/tag/v99.0.0".into(),
            source: SOURCE_GITHUB_RELEASE.into(),
            verified: true,
            downloaded_at_ms: 3,
        });
        let text = staged.status_text();
        assert!(text.contains("已下载并校验 SHA-256"), "{text}");
        assert!(text.contains("暂存路径：C:\\Users\\me\\AppData\\Local\\Zen\\updates\\v99.0.0"), "{text}");
        assert!(text.contains("尚未安装"), "{text}");
        assert!(text.contains("不会自动替换正在运行的 exe"), "{text}");
        assert!(!text.contains("已安装"), "不能谎称已安装：{text}");
        assert!(staged.is_staged());

        // Automatic + 下载/校验失败：错误原文必须出现在状态文案里。
        let mut failed = UpdateCheck::evaluate_with_source(release.clone(), SOURCE_GITHUB_RELEASE, 3);
        failed.auto_download = true;
        failed.download_error = Some("SHA-256 校验失败：期望 aaaa，实际 bbbb".into());
        assert!(failed.has_failure());
        let text = failed.status_text();
        assert!(text.contains("自动下载/校验失败"), "{text}");
        assert!(text.contains("SHA-256 校验失败：期望 aaaa，实际 bbbb"), "{text}");

        // 无新版：已是最新版本。
        let latest = UpdateCheck::evaluate_with_source(
            Release {
                version: crate::constants::VERSION.to_string(),
                ..release
            },
            SOURCE_GITHUB_RELEASE,
            4,
        );
        assert!(latest.status_text().contains("已是最新版本"), "{}", latest.status_text());

        // 长 body 的说明只取首行摘要（不撑爆 toast）。
        let long = Release {
            version: "v9.9.9".into(),
            description: format!("短说明\n{}", "长".repeat(500)),
            asset_url: String::new(),
            sha256: String::new(),
        };
        let check = UpdateCheck::evaluate_with_source(long, SOURCE_GITHUB_RELEASE, 5);
        let text = check.status_text();
        assert!(text.contains("说明：短说明"), "{text}");
        assert!(text.chars().count() < 400, "状态文案不应包含整段长 body：{} 字", text.chars().count());
    }
}
