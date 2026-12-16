//! zen-plus-rs 基础层：与网络、规则语法无关的通用设施。
//!
//! 依赖方向（单向，禁止回指）：
//! `zen-core` ← `zen-rules` ← `zen-filter` ← `zen-net` ← `zen-gui`
//!
//! 模块对应关系（Go 侧 `zen-desktop/internal/`）：
//! - [`config`]   ← `internal/config`
//! - [`paths`]    ← `internal/config/systemdirs_windows.go`
//! - [`ruletree`] ← `internal/ruletree`
//! - [`log`]      ← `internal/logger`
//! - [`stats`]    ← 新增（替代 Wails 事件推送）
//! - [`types`]    ← 新增（与 hyper 解耦的请求/响应视图）

pub mod config;
pub mod config_apps;
pub mod error;
pub mod exemption;
pub mod log;
pub mod migrations;
pub mod netcheck;
pub mod paths;
pub mod ruletree;
pub mod stats;
pub mod test_support;
pub mod types;
pub mod update;
pub mod version;

pub use error::{ErrorKind, Result, ZenError};
pub use exemption::{is_document_dest, Exemption};

/// 去掉文本开头的 UTF-8 BOM（`U+FEFF`）。
///
/// 依据: 2026-12-09 实测（docs/BUGS.md BUG-10）——带 BOM 的过滤列表会让
/// `&pattern[1..]` 在字符中间切片而 panic（`start byte index 1 is not a char
/// boundary`）。所有外部文本（过滤列表、导入的规则集）在切行前都必须过这里。
pub fn strip_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// 应用常量，对应 Go 侧 `internal/constants`。
pub mod constants {
    /// 应用名（Windows 上同时用于配置目录名与注册表项）。
    pub const APP_NAME: &str = "Zen";
    pub const APP_NAME_LOWERCASE: &str = "zen";
    /// 单实例锁 ID。
    pub const INSTANCE_ID: &str = "zen-plus-rs-single-instance";
    /// 代理自身注入资源的本地域名，对应 Go 侧 `local.irbis.sh`。
    pub const LOCAL_ENDPOINT_HOST: &str = "local.irbis.sh";
    /// 版本号。
    pub const VERSION: &str = env!("CARGO_PKG_VERSION");
    /// 默认代理端口（与 Go 侧首启动默认一致：0 = 随机可用端口）。
    pub const DEFAULT_PROXY_PORT: i32 = 0;
    /// 代理窗口尺寸（与 Go 侧 `main.go` 的 450x670 一致）。
    pub const WINDOW_WIDTH: f32 = 450.0;
    pub const WINDOW_HEIGHT: f32 = 670.0;
}
