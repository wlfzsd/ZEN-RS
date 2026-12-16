//! 规则引擎后端抽象：把 `zen-filter` 与 `zen-rules` 解耦。
//!
//! # 为什么需要这一层
//!
//! `docs/INTERFACES.md` 规定 `FilterEngine::new(Arc<zen_rules::NetworkRules>)`，但引擎直接
//! 依赖具体类型会让单测被迫启动真实规则引擎、也把 `zen-rules` 的类型泄漏给 zen-net。
//! 做法：本文件定义 [`RulesBackend`] trait（方法逐一对应 `NetworkRules`），引擎只依赖
//! trait；[`ZenRulesBackend`] 是真实适配器，放在 `real-rules` feature 后面，签名按契约
//! `docs/INTERFACES.md` 写死。`zen-rules` 已落地，`cargo check/test -p zen-filter
//! --features real-rules` 通过，`tests/real_rules_test.rs` 覆盖五条路径；生产入口由 lead
//! 把 `FilterEngine::new` 的实参换成 `Arc::new(ZenRulesBackend::new(nr))` 即可。
//!
//! # 为什么返回 `Vec<String>` 而不是 `Vec<Arc<zen_rules::Rule>>`
//!
//! `FilterOutcome.rules` 与 `BlockResponse` 只需要规则**原文**；适配器在真实实现里把
//! `Arc<Rule>` 的 `raw` 拷出来即可。这样 trait 不泄漏 `zen_rules` 类型，mock 后端
//! （`tests/engine_test.rs`）实现起来也只有几行。

use std::fmt;
use zen_core::exemption::Exemption;
use zen_core::types::{ReqInfo, ResInfo};

#[cfg(feature = "real-rules")]
use std::sync::Arc;

/// 规则解析失败的描述。`raw` 是原始规则行（日志/样本要能回放出问题规则）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesBackendError {
    pub raw: String,
    pub message: String,
}

impl RulesBackendError {
    pub fn new(raw: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            raw: raw.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for RulesBackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "parse rule {:?}: {}", self.raw, self.message)
    }
}

impl std::error::Error for RulesBackendError {}

/// `modify_req` 的结果，对应 `zen_rules::ApplyReqResult`，但只保留引擎需要的字段。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyReqOutcome {
    /// 命中的规则原文（按命中顺序；重复命中可能重复出现）。
    pub applied: Vec<String>,
    /// 是否应拦截该请求。
    pub should_block: bool,
    /// 重定向目标（`$redirect`/`$redirect-rule` 修饰符）。
    pub redirect_url: Option<String>,
}

/// 规则引擎后端。实现必须可并发只读使用（`Send + Sync`）。
pub trait RulesBackend: Send + Sync {
    /// 解析并加入一条网络规则；`Ok(true)` 表示例外规则（`@@`）。
    ///
    /// 解析失败必须返回 `Err`（不要静默丢弃）：引擎据此累计 `parse_error_count`
    /// （修复 Go `internal/filter/filter.go:148-163` 把日志注释掉、错误静默丢失的缺陷）。
    fn parse_rule(
        &self,
        raw: &str,
        filter_name: Option<&str>,
    ) -> Result<bool, RulesBackendError>;

    /// 批量解析并加入一整块网络规则行，返回与 `lines` **下标一一对应**的结果。
    ///
    /// 默认实现逐条调 [`Self::parse_rule`]（mock 后端不必改）。真实适配器覆写成
    /// `NetworkRules::parse_rules_batch`：并行解析、按输入顺序提交，语义与逐条等价。
    /// 调用方必须按顺序消费结果，否则计数与错误样本顺序会变。
    fn parse_rules_batch(
        &self,
        lines: &[&str],
        filter_name: Option<&str>,
    ) -> Vec<Result<bool, RulesBackendError>> {
        lines
            .iter()
            .map(|line| self.parse_rule(line, filter_name))
            .collect()
    }

    /// 对请求应用规则：拦截 / 重定向 / 改写。
    fn modify_req(&self, req: &mut ReqInfo) -> ApplyReqOutcome;

    /// 对响应应用规则（`$removeparam`、`$header`、`$csp` 等），返回命中规则原文。
    fn modify_res(
        &self,
        req: &ReqInfo,
        res: &mut ResInfo,
    ) -> zen_core::Result<Vec<String>>;

    /// 2026-12-13（YT 广告线）：该请求是否**可能触发响应体改写**。
    ///
    /// 代理据此决定非文档响应要不要整段缓冲（`zen-net` 的
    /// `ZEN_BODY_BUFFER_POLICY=precise` 档）。默认 `false`：mock/测试替身不请求缓冲，
    /// 保持既有行为不变。
    fn may_modify_response(&self, _req: &ReqInfo) -> bool {
        false
    }

    /// 压缩规则树（解析全部完成后调用一次）。
    fn compact(&self);

    /// 应用 `$badfilter` 反向剔除；返回被剔除的规则数。
    fn apply_badfilters(&self) -> usize {
        0
    }

    /// 去重；返回被去掉的重复规则数。
    fn dedup(&self) -> usize {
        0
    }

    /// W3（2026-12-10）：把装载期的跨列表暂存区落地，返回被折叠的实例数。
    ///
    /// 真实适配器转发 `zen_rules::NetworkRules::dedup_cross_list`；mock 后端默认 0
    /// （没有暂存区，装载期就按插入期去重）。只用于诊断/内存探针，不参与匹配判定。
    fn dedup_cross_list(&self) -> usize {
        0
    }

    /// 已加载网络规则数（`@@` 例外也计入）。
    fn rule_count(&self) -> usize;

    /// 本次请求命中的元素隐藏例外（`@@...$elemhide` / `$generichide` /
    /// `$specifichide` / `$jsinject`）。
    ///
    /// 默认无豁免，让 mock 后端不必实现；真实适配器转发
    /// `zen_rules::NetworkRules::active_exemptions`（非文档请求在那里就返回
    /// [`Exemption::NONE`]）。零豁免时注入行为与本语义实现前逐字节一致。
    fn active_exemptions(&self, _req: &ReqInfo) -> Exemption {
        Exemption::NONE
    }

    /// 惰性规则条数（解析成功但永不匹配，如 `$popup`）。
    ///
    /// zen-rules 侧对 `$popup` 的实现是"认下来但不匹配"（详见
    /// `crates/zen-rules/src/modifier/mod.rs` 的 `Inert`）；如果这条计数没人读，
    /// 用户就会看到"规则装载成功却完全不生效"却没有任何提示。默认实现给 0，
    /// 让 mock 后端不必关心。
    fn inert_count(&self) -> usize {
        0
    }

    /// `$redirect` 里"按扩展名兜底"的条数（别名表不命中时映射到同类空资源）。
    ///
    /// 这类规则**会生效**（拦截仍然存在，只是替换成的资源是同类空文件），
    /// 所以要单独披露，避免"以为用的是 uBO 原版资源"的误解。默认 0。
    fn fallback_redirect_count(&self) -> usize {
        0
    }
}

/// 真实 `zen-rules` 适配器（`--features real-rules` 才编译）。
///
/// 依赖 `docs/INTERFACES.md` 的签名：
/// * `NetworkRules::parse_rule(raw: &str, filter_name: Option<&str>) -> Result<bool, RuleError>`
/// * `NetworkRules::modify_req(&self, req: &mut ReqInfo) -> ApplyReqResult`
/// * `NetworkRules::modify_res(&self, req: &ReqInfo, res: &mut ResInfo) -> Result<Vec<Arc<Rule>>>`
/// * `RuleError { raw, message }`、`Rule { raw, .. }`、`ApplyReqResult { applied, should_block, redirect_url }`
#[cfg(feature = "real-rules")]
pub struct ZenRulesBackend {
    inner: Arc<zen_rules::NetworkRules>,
}

#[cfg(feature = "real-rules")]
impl ZenRulesBackend {
    pub fn new(inner: Arc<zen_rules::NetworkRules>) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> &Arc<zen_rules::NetworkRules> {
        &self.inner
    }
}

#[cfg(feature = "real-rules")]
impl RulesBackend for ZenRulesBackend {
    fn parse_rule(
        &self,
        raw: &str,
        filter_name: Option<&str>,
    ) -> Result<bool, RulesBackendError> {
        self.inner
            .parse_rule(raw, filter_name)
            .map_err(|e| RulesBackendError {
                raw: e.raw.clone(),
                message: e.message.clone(),
            })
    }

    fn parse_rules_batch(
        &self,
        lines: &[&str],
        filter_name: Option<&str>,
    ) -> Vec<Result<bool, RulesBackendError>> {
        self.inner
            .parse_rules_batch(lines, filter_name)
            .into_iter()
            .map(|result| {
                result.map_err(|e| RulesBackendError {
                    raw: e.raw.clone(),
                    message: e.message.clone(),
                })
            })
            .collect()
    }

    fn modify_req(&self, req: &mut ReqInfo) -> ApplyReqOutcome {
        let result = self.inner.modify_req(req);
        ApplyReqOutcome {
            applied: result
                .applied
                .iter()
                .map(|r| r.raw().to_string())
                .collect(),
            should_block: result.should_block,
            redirect_url: result.redirect_url,
        }
    }

    fn may_modify_response(&self, req: &ReqInfo) -> bool {
        self.inner.may_modify_response(req)
    }

    fn modify_res(
        &self,
        req: &ReqInfo,
        res: &mut ResInfo,
    ) -> zen_core::Result<Vec<String>> {
        let rules = self.inner.modify_res(req, res)?;
        Ok(rules.iter().map(|r| r.raw().to_string()).collect())
    }

    fn compact(&self) {
        self.inner.compact();
    }

    fn apply_badfilters(&self) -> usize {
        self.inner.apply_badfilters()
    }

    fn dedup(&self) -> usize {
        self.inner.dedup()
    }

    fn dedup_cross_list(&self) -> usize {
        self.inner.dedup_cross_list()
    }

    fn rule_count(&self) -> usize {
        self.inner.rule_count()
    }

    fn active_exemptions(&self, req: &ReqInfo) -> Exemption {
        self.inner.active_exemptions(req)
    }

    fn inert_count(&self) -> usize {
        self.inner.inert_count()
    }

    fn fallback_redirect_count(&self) -> usize {
        self.inner.fallback_redirect_count()
    }
}
