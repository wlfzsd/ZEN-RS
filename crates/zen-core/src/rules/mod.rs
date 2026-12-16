//! 规则引擎（对应 Go `internal/networkrules`）。
//!
//! 实施顺序与范围见 `docs/PORT_PLAN.md` P3–P5；本文件是模块入口，
//! 子模块由 S3 实施阶段填充。

/// 规则解析与修饰符。
pub mod rules;
/// 规则存储、token 反查索引、`$badfilter`、覆盖去重与对外的 NetworkRules 门面。
pub mod store;
/// 例外规则（`@@`）。
pub mod exception;

pub use exception::ExceptionRule;
pub use rules::{Rule, RuleError};
pub use store::NetworkRules;
