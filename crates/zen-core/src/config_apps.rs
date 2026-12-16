//! 按应用分流（`proxy.routing.apps`）的配置项。
//!
//! 为什么单独一个模块：`config.rs` 已有 977 行且正被并行的迁移任务改（本轮只允许
//! 增量加字段），把新类型放独立文件可以让"字段"与"类型定义"解耦，冲突面最小。
//!
//! 对应 Go 侧无同名结构（Go `internal/routing/policy.go:50-64` 只读
//! `RoutingConfig.mode` + `appPaths`，一个进程只能"命中/不命中"）。本移植按任务书②
//! 扩展成三态：`proxy`（默认）/ `direct`（直连放行）/ `block`（拒绝）。

use serde::{Deserialize, Serialize};

/// 一条按应用分流规则。
///
/// - `process`：进程文件名（`chrome.exe`，可省略 `.exe`，大小写不敏感）或完整路径；
///   以路径分隔符结尾时按目录前缀匹配（对应 Go `policy.go:87-91` 的 `pathRoots`）。
/// - `mode`：`proxy` / `direct` / `block`。未知值不会被静默丢弃——启动时由
///   `zen_net::approute::AppRouter::from_pairs` 收进告警并写日志。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppRuleConfig {
    pub process: String,
    pub mode: String,
}

impl AppRuleConfig {
    pub fn new(process: impl Into<String>, mode: impl Into<String>) -> Self {
        Self {
            process: process.into(),
            mode: mode.into(),
        }
    }
}