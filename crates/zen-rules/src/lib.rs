//! 网络规则引擎，移植自 Go 侧 `zen-desktop/internal/networkrules`。
//!
//! 模块对应关系：
//! - [`parse`]         ← `internal/networkrules/parse.go`（`$` 切分、`/正则/` 形态、`splitModifiers`）
//! - [`rule`]          ← `internal/networkrules/rule/rule.go`（修饰符分类、命中与改写入口）
//! - [`modifier`]      ← `internal/networkrules/rulemodifiers/*`（每种修饰符一个文件）
//! - [`exception`]     ← `internal/networkrules/exceptionrule/exceptionrule.go`（`@@` 与 `cancels`）
//! - [`store`]         ← `internal/networkrules/rulestore.go`（前缀树 + 通用/正则规则）
//! - [`badfilter`]     ← `internal/networkrules/badfilter.go`（`$badfilter` 装载后禁用）
//! - [`dedup`]         ← `internal/networkrules/coveragededup.go`（覆盖去重）
//! - [`networkrules`]  ← `internal/networkrules/networkrules.go`（对外门面）
//!
//! 与 Go 源的已知差异（全部在实现处用 `防御:` / `差异:` 注释标注，并在交付报告列出）：
//! 1. Go 快照里 `rule/rule.go` 的 `ParseModifiers` 未接线 `$csp/$permissions/$replace/$cookie/`
//!    `$denyallow/$strict1p/$strict3p/$badfilter/$redirect`，但同目录 `rulemodifiers/*.go`
//!    已实现前 6 个；本移植按 `docs/INTERFACES.md` 契约把全部修饰符接进 `Rule::parse`。
//! 2. Go 快照本身不能编译（`cookie.go:148` 的 `case len(parts):` 不是常量、
//!    `strictparty.go:59` 与 `denyallow.go:63` 的 `ShouldMatchRes` 签名与
//!    `ConditionModifier` 不一致）；本移植按接口注释表达的意图实现，不照抄错误。
//! 3. 性能优化（`fastshape.go`/`tokenindex.go`/`textarena.go`/`actionindex.go`/
//!    `treegate.go`/`modshare.go` 的共享与门控）未移植——任务书 P1 明确"语义等价即可"。

pub mod badfilter;
pub mod dedup;
pub mod error;
pub mod exception;
pub mod filter_intern;
pub mod modifier;
pub mod networkrules;
pub mod parse;
pub mod regex_fallback;
pub mod regex_hints;
pub mod regex_intern;
pub mod rule;
pub mod source_set;
pub mod store;
pub mod text_arena;

pub use error::RuleError;
pub use exception::ExceptionRule;
pub use networkrules::{ApplyReqResult, NetworkRules};
pub use rule::{Rule, RuleHandle};
