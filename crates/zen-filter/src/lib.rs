//! 过滤器：过滤列表获取/缓存/解析、`!#include` 展开、元素隐藏与脚本注入。
//!
//! 对应 Go 侧三个包（只读参考 `zen-desktop`，严禁修改）：
//!
//! | 本 crate 模块 | Go 侧来源 |
//! |---|---|
//! | [`directives`] | `internal/filter/filter.go`（`!#include`）、`internal/filter/include.go`、`internal/filter/directives.go` |
//! | [`list_store`] | `internal/filterliststore/filterliststore.go`、`cachingreader.go`、`fetchreader.go`、`diskcache/cache.go`、`parseexpires.go` |
//! | [`engine`] | `internal/filter/filter.go`（`Filter`） |
//! | [`injector`] | `internal/asset/engine.go`、`asset/cosmetic/*.go`、`asset/scriptlet/*.go`、`asset/extendedcss/*.go` |
//! | [`scriptlets`] | `internal/asset/scriptlet/parseargs.go`、`arglist.go`、`addrule.go` |
//! | [`httprewrite`] | `internal/httprewrite/html.go`、`rawbody.go` |
//! | [`hostmatch`] | `internal/hostmatch/hostmatcher.go`、`triestore.go` |
//!
//! # 与 `docs/INTERFACES.md` 的差异（需要 lead 接线时注意）
//!
//! 1. `FilterEngine::new` 接受 `Arc<dyn RulesBackend>` 而不是 `Arc<zen_rules::NetworkRules>`：
//!    这样引擎可以用 mock 后端做单测，也避免把 `zen-rules` 的类型泄漏到 zen-net。
//!    真实适配器 [`rules_backend::ZenRulesBackend`] 已按契约实现并在 `real-rules` feature 后面，
//!    `zen-rules` 当前已落地；`cargo check/test -p zen-filter --features real-rules` 通过，
//!    `tests/real_rules_test.rs` 覆盖 block/例外/redirect/解析失败/finalize 五条路径。
//!    生产接线：`FilterEngine::new(Arc::new(ZenRulesBackend::new(network_rules)))`。
//! 2. `FilterEngine::rules()`（契约返回 `&Arc<NetworkRules>`）改为 `backend()`；同理新增
//!    `injector()`，供 zen-net 记录命中规则文本（`FilterOutcome.rules` 已经是规则原文）。
//! 3. `handle_request` 返回 [`engine::FilterOutcome`]（契约 116-117 行的写法），而不是
//!    `Option<BlockResponse>`：拦截/重定向/改写三条路径统一返回动作 + 命中规则 + 可选响应体，
//!    由 zen-net 负责写回连接（本 crate 不产生 `http::Response`，避免把 hyper 拖进来）。
//! 4. `ListStore::get` 的 `force: bool` 替代 Go 的 `FetchMode` 三态；`force` 只表示“跳过缓存
//!    新鲜度判断强制联网”，失败时仍回退到磁盘副本（`stale=true`），与 Go 的手动刷新语义一致。
//!
//! # 安全边界
//!
//! * 注入 HTML 的 CSS/JS 全部在本 crate 内生成，选择器先过 [`injector`] 的清洗器
//!   （拒绝 `</style>`、`{`/`}`/`;`/`@`、不平衡引号/括号），scriptlet 参数用 JSON 字面量并转义
//!   `</`，避免提前终止 `<script>`/`<style>`。
//! * 过滤列表内容按不可信输入处理：单行超过 [`engine::MAX_RULE_LENGTH`] 停止解析剩余行，
//!   单列表超过 [`list_store::MAX_LIST_BYTES`] 直接拒绝缓存。

pub mod directives;
pub mod charset;
pub mod csp;
pub mod engine;
pub mod hostmatch;
pub mod httprewrite;
pub mod injector;
pub mod list_store;
pub mod rules_backend;
/// 规则集指纹 dump（采集通道；需要真实 zen-rules 后端，`real-rules` feature）。
#[cfg(feature = "real-rules")]
pub mod rules_dump;
pub mod scriptlets;

pub use directives::{
    expand_includes_sync, eval_condition, resolve_include, scan_stream, ConditionError,
    DirectiveState, ExpansionReport, ExpandedStream, IncludeError, IncludePlan, IncludeVisit,
    RuleLine, ScannedInclude, StreamScan, MAX_CONDITION_DEPTH, MAX_INCLUDE_DEPTH,
};
pub use charset::CharsetPlan;
pub use csp::{new_nonce, patch_headers, patch_meta_html, CspKind, CspPatch};
pub use engine::{
    list_cache_digests, list_sources_changed, BlockResponse, FilterEngine, FilterOutcome,
    ListCacheDigest, ParseCounts, RuleLineOutcome, MAX_RULE_LENGTH, BLOCK_PAGE_CONTENT_TYPE,
    BLOCK_PAGE_STATUS,
};
pub use hostmatch::{HostMatchError, HostMatcher};
pub use httprewrite::{
    append_head_contents, decode_body, find_ascii_case_insensitive, prepend_body_contents,
    ContentCoding, DecodedBody, RawBodyError, RewriteResult,
};
pub use injector::{
    has_extended_pseudo_class, split_cosmetic_rule, AddRuleOutcome, CosmeticInjector,
    CosmeticKind, InjectionReport,
};
pub use list_store::{
    cache_key, parse_cache_ttl, parse_expires, CacheMeta, ExpiresError, ListFetcher, ListSource,
    ListStore, DEFAULT_TTL_SECS, MAX_LIST_BYTES,
};
pub use rules_backend::{ApplyReqOutcome, RulesBackend, RulesBackendError};
#[cfg(feature = "real-rules")]
pub use rules_backend::ZenRulesBackend;
pub use scriptlets::{
    encode_args, generate_call_js, generate_injection_js, is_bundle_scriptlet, is_scriptlet_rule,
    is_supported, normalize_name, parse_canonical_arg_list, parse_scriptlet_rule,
    parse_ubo_arg_list, ParsedScriptlet, ScriptletCall, ScriptletError, BUNDLE_SCRIPTLET_NAMES,
    SUPPORTED_SCRIPTLETS,
};
