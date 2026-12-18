//! 过滤引擎：列表加载 → 规则解析 → 请求/响应处理 → 收尾压缩。
//!
//! Go 侧来源：`internal/filter/filter.go`（`Filter.AddURL/AddReader/addRule/HandleRequest/
//! HandleResponse/Finalize`）。本文件保留同样的阶段划分，但把“网络规则引擎”收在
//! [`RulesBackend`] 后面，见 [`crate::rules_backend`] 的说明。
//!
//! # 处理顺序（与 Go 一致）
//!
//! 1. **每行先给元素隐藏注入器**（[`crate::injector::CosmeticInjector::add_rule`]）：
//!    `##`/`#@#`/`##+js`/`%#` 这类规则网络引擎解析不了，必须由 asset 层接手；
//!    返回“不是我的规则”才交给网络规则引擎（Go `filter.go:167-183`）。
//! 2. 网络规则解析失败 → 计入 [`ParseCounts::parse_error_count`] + 记日志（含列表名、行号、
//!    原因、前 3 条样本）。Go 在这里把日志注释掉了（`filter.go:148-163`、`:297-300`），
//!    规则静默消失，是 lead 记录的 BUG-06；Rust 侧不照抄。
//! 3. `finalize`：`compact` → `apply_badfilters` → `dedup`（任务要求三步；
//!    Go `Finalize` 只做 `Compact`，`filter.go:373-386`）。
//!
//! # 与契约的差异
//!
//! * `FilterEngine::new` 收 `Arc<dyn RulesBackend>`，不是 `Arc<zen_rules::NetworkRules>`
//!   （理由见 `crate::rules_backend` 模块文档）。
//! * `handle_request` 返回 [`FilterOutcome`]（拦截/重定向/改写三路统一结构）而不是
//!   `Option<BlockResponse>`；响应头/状态原文给 zen-net 写连接。
//! * `FilterOutcome.parse_error_count` 是**累计解析错误数**（诊断用，不参与动作判定），
//!   满足 lead 要求“ParseCounts/FilterOutcome 暴露 parse_error_count”。

use crate::directives::{
    scan_stream, IncludePlan, IncludeVisit, RuleLine,
    MAX_RULE_LENGTH as DIRECTIVES_MAX_RULE_LENGTH,
};
use crate::injector::{AddRuleOutcome, ClassifiedRule, CosmeticInjector};
use crate::list_store::{ListFetcher, ListStore};
use crate::rules_backend::RulesBackend;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use url::Url;
use zen_core::types::{FilterAction, ReqInfo, ResInfo, Scheme};

/// 单行最大字节数（与 [`crate::directives::MAX_RULE_LENGTH`] 同一个值，供调用方从
/// `zen_filter::MAX_RULE_LENGTH` 直接取）。
pub const MAX_RULE_LENGTH: usize = DIRECTIVES_MAX_RULE_LENGTH;

/// 拦截页 HTTP 状态码（Go 用 200 + HTML 正文，让浏览器直接渲染提示页）。
/// 拦截页状态码：403（不是 200）。
///
/// 依据: Go `internal/filter/response.go:18`（`StatusCode: http.StatusForbidden`）。
/// 2026-12-09 端到端冒烟发现本移植原来写的是 200，导致"被拦截的导航页"对浏览器
/// 表现为一次成功响应（docs/BUGS.md BUG-12）| 移除: 无，语义固定。
pub const BLOCK_PAGE_STATUS: u16 = 403;

/// 拦截页 Content-Type。
pub const BLOCK_PAGE_CONTENT_TYPE: &str = "text/html; charset=utf-8";

/// 单个列表最多打多少条“规则解析失败”warn 日志；超出只计数，靠汇总日志体现。
const MAX_PARSE_WARNINGS_PER_LIST: usize = 20;

/// 解析计数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParseCounts {
    /// 进入网络规则引擎的主规则数。
    pub rules: usize,
    /// 进入网络规则引擎的例外规则（`@@`）数。
    pub exceptions: usize,
    /// 被跳过的行/规则数（`!#include` 无法抓取、未实现语法等）。
    pub skipped: usize,
    /// 元素隐藏类规则数（含 `#?#` 扩展选择器，后者当前不注入）。
    pub cosmetic: usize,
    /// 解析失败数（修复 Go BUG-06：不再静默丢弃）。
    pub parse_error_count: usize,
}

impl ParseCounts {
    pub fn merge(&mut self, other: &ParseCounts) {
        self.rules += other.rules;
        self.exceptions += other.exceptions;
        self.skipped += other.skipped;
        self.cosmetic += other.cosmetic;
        self.parse_error_count += other.parse_error_count;
    }

    /// 是否一条规则都没成功加载（诊断用）。
    pub fn is_empty(&self) -> bool {
        self.rules == 0 && self.exceptions == 0 && self.cosmetic == 0
    }
}

/// 单行解析结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleLineOutcome {
    /// 网络规则主规则。
    Rule,
    /// 网络规则例外规则。
    Exception,
    /// 元素隐藏主规则 / 例外规则（`##`、`#@#`、`##+js`）。
    Cosmetic,
    /// 扩展选择器（`#?#`）：已存储，当前不注入。
    ExtendedCosmetic,
    /// 认得出但不支持、跳过（例如 `#$#`、非 scriptlet 的 `#%#`）。
    UnsupportedSkipped,
    /// 解析失败（已计入 `parse_error_count` + 日志）。
    ParseError,
}

/// 请求处理结果。`action == Modify` 且 `rules` 为空表示“未命中任何规则”，
/// 用 [`FilterOutcome::is_hit`] 区分。
#[derive(Debug, Clone)]
pub struct FilterOutcome {
    pub action: FilterAction,
    /// 命中的规则原文（网络规则；元素隐藏不走这里）。
    pub rules: Vec<String>,
    /// 重定向目标（`action == Redirect` 时非空）。
    pub redirect: Option<String>,
    /// 需要直接写回连接的响应（拦截时非空）。
    pub block: Option<BlockResponse>,
    /// 截至本次请求的累计规则解析失败数（诊断；不参与动作判定）。
    pub parse_error_count: usize,
}

impl FilterOutcome {
    /// 未命中任何规则。
    pub fn none() -> Self {
        Self {
            action: FilterAction::Modify,
            rules: Vec::new(),
            redirect: None,
            block: None,
            parse_error_count: 0,
        }
    }

    /// 是否真的命中了什么（拦截/重定向/改写任一）。
    pub fn is_hit(&self) -> bool {
        self.block.is_some() || self.redirect.is_some() || !self.rules.is_empty()
    }
}

/// 拦截响应（由 zen-net 写回连接；本 crate 不依赖 hyper）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
}

impl BlockResponse {
    /// 204 空响应（子资源被拦截；不返回正文，浏览器不会看到错误页）。
    pub fn no_content() -> Self {
        Self {
            status: 204,
            body: Vec::new(),
            content_type: String::new(),
            headers: Vec::new(),
        }
    }

    /// HTML 拦截页（用户导航被拦截）。
    pub fn block_page(body: Vec<u8>) -> Self {
        Self {
            status: BLOCK_PAGE_STATUS,
            body,
            content_type: BLOCK_PAGE_CONTENT_TYPE.to_string(),
            headers: vec![
                ("Content-Type".to_string(), BLOCK_PAGE_CONTENT_TYPE.to_string()),
                ("Cache-Control".to_string(), "no-store".to_string()),
            ],
        }
    }
}

/// 解析失败样本（最多 3 条；只在装载期写、诊断时读）。
///
/// W1（2026-12-10）：计数已挪到 [`FilterEngine::parse_errors`] 的原子字段——
/// 旧实现让**每个请求**在 `handle_request` 里抢一次 `parse_log` 互斥锁，这是请求热路径上
/// 最后一处"每请求全局锁"。
#[derive(Default)]
struct ParseErrorLog {
    samples: Vec<String>,
}

/// W1 取证用：`parse_log` 互斥锁的进入次数（仅测试构建；生产不编译这段计数）。
///
/// 请求热路径 `handle_request` 必须一次都不进入它（计数走 `parse_errors` 原子）；
/// 单元测试 `w1_lock_tests::handle_request_does_not_lock_parse_log` 断言增量 0。
#[cfg(test)]
pub(crate) static PARSE_LOG_LOCKS: AtomicUsize = AtomicUsize::new(0);

/// 一次列表加载的解析上下文（行号/警告配额/样本）。
struct ParseContext<'a> {
    name: &'a str,
    trusted: bool,
    counts: ParseCounts,
    line_no: usize,
    warned: usize,
    suppressed: usize,
    samples: Vec<String>,
}

impl<'a> ParseContext<'a> {
    fn new(name: &'a str, trusted: bool) -> Self {
        Self {
            name,
            trusted,
            counts: ParseCounts::default(),
            line_no: 0,
            warned: 0,
            suppressed: 0,
            samples: Vec::new(),
        }
    }

    fn record_error(&mut self, engine: &FilterEngine, line: &str, reason: &str) {
        self.counts.parse_error_count += 1;
        let sample = format!(
            "list={:?} line={} rule={:?} -> {reason}",
            self.name,
            self.line_no,
            truncate_chars(line, 120)
        );
        if self.samples.len() < 3 {
            self.samples.push(sample.clone());
        }
        {
            engine.parse_errors.fetch_add(1, Ordering::Relaxed);
            #[cfg(test)]
            PARSE_LOG_LOCKS.fetch_add(1, Ordering::Relaxed);
            let mut log = engine.parse_log.lock();
            if log.samples.len() < 3 {
                log.samples.push(sample.clone());
            }
        }
        if self.warned < MAX_PARSE_WARNINGS_PER_LIST {
            self.warned += 1;
            zen_core::zlog_warn!("filter rule parse failed: {sample}");
        } else {
            self.suppressed += 1;
        }
    }
}

/// 过滤引擎。
pub struct FilterEngine {
    backend: Arc<dyn RulesBackend>,
    injector: Arc<CosmeticInjector>,
    /// 累计解析失败数（请求热路径只做一次 relaxed load）。
    parse_errors: AtomicUsize,
    /// 前 3 条失败样本（装载期写；请求路径不碰）。
    parse_log: Mutex<ParseErrorLog>,
}

impl FilterEngine {
    /// 用网络规则后端创建引擎（元素隐藏注入器用默认实现）。
    pub fn new(backend: Arc<dyn RulesBackend>) -> Self {
        Self {
            backend,
            injector: Arc::new(CosmeticInjector::new()),
            parse_errors: AtomicUsize::new(0),
            parse_log: Mutex::new(ParseErrorLog::default()),
        }
    }

    /// 用现成的注入器创建（调用方可能在加载列表前就持有它）。
    pub fn with_injector(
        backend: Arc<dyn RulesBackend>,
        injector: Arc<CosmeticInjector>,
    ) -> Self {
        Self {
            backend,
            injector,
            parse_errors: AtomicUsize::new(0),
            parse_log: Mutex::new(ParseErrorLog::default()),
        }
    }

    /// 网络规则后端（替代契约里的 `rules()`，见模块文档）。
    pub fn backend(&self) -> &Arc<dyn RulesBackend> {
        &self.backend
    }

    /// 2026-12-13（YT 广告线）：该请求是否可能触发响应体改写。
    ///
    /// `zen-net` 用它决定非文档响应要不要整段缓冲（见
    /// `crates/zen-net/src/proxy/server.rs` 的 `precise_body_buffer_policy`）。
    pub fn may_modify_response(&self, req: &ReqInfo) -> bool {
        self.backend.may_modify_response(req)
    }

    /// 2026-12-15 用户令：S-B5 T2/C1——该请求是否可能触发**文档导航响应**的正文/注入改动
    /// （`zen-net` 据此决定文档导航要不要整段缓冲；`false` 时保持流式）。
    ///
    /// 保守上界＝正文改写类网络规则（[`Self::may_modify_response`]，如 `$replace`/`$jsonprune`）
    /// **或** 本主机在 `active_exemptions` 口径下存在注入资产（[`CosmeticInjector::has_injection_assets`]）。
    /// `is_html` 限定注入只在 `text/html` 文档导航发生（与 `inject_into_response_with_exemption`
    /// 只看 media type 一致）：`application/xhtml+xml` 等只有正文规则命中时才缓冲。
    /// 上界与 `handle_response` 的实际注入不一致时宁可多缓冲（返回 `true`），不可漏注入。
    pub fn may_modify_document_body(&self, req: &ReqInfo, is_html: bool) -> bool {
        self.may_modify_response(req)
            || (is_html
                && self
                    .injector
                    .has_injection_assets(req.host(), self.backend.active_exemptions(req)))
    }

    /// 元素隐藏/scriptlet 注入器。
    pub fn injector(&self) -> &Arc<CosmeticInjector> {
        &self.injector
    }

    /// 本地端点资产（`/cosmetic.css` 等 5 条路径）。
    ///
    /// `exemption` 来自资产 URL 的 `?ex=` 参数（见 [`zen_core::exemption`]）；
    /// 零豁免时与 Go `asset.Engine.assetBytes` 的取用口径一致。
    pub fn asset(
        &self,
        hostname: &str,
        path: &str,
        exemption: zen_core::exemption::Exemption,
    ) -> Option<Vec<u8>> {
        self.injector
            .asset_bytes_with_exemption(hostname, path, exemption)
    }

    /// 累计规则解析失败数（跨列表）。
    pub fn parse_error_count(&self) -> usize {
        self.parse_errors.load(Ordering::Relaxed)
    }

    /// 前 3 条解析失败样本（列表名 + 行号 + 规则 + 原因）。
    pub fn parse_error_samples(&self) -> Vec<String> {
        #[cfg(test)]
        PARSE_LOG_LOCKS.fetch_add(1, Ordering::Relaxed);
        self.parse_log.lock().samples.clone()
    }

    /// 解析一段列表文本（无来源 URL，无法处理 `!#include`）。
    ///
    /// 与 Go 的差异：Go `AddReader` 完全不看条件指令；这里应用 `!#if` 分支过滤
    /// （修正 Go `directives.go` 死代码缺陷，见 [`crate::directives`]）。
    pub fn add_list_text(&self, text: &str, name: &str, trusted: bool) -> ParseCounts {
        let mut ctx = ParseContext::new(name, trusted);
        let scan = scan_stream(text, None);

        for err in &scan.condition_errors {
            zen_core::zlog_warn!("filter list {name:?}: {err}");
        }
        if scan.oversized {
            zen_core::zlog_warn!(
                "filter list {name:?} contains a line over {MAX_RULE_LENGTH} bytes, \
                 skipping the rest of the list"
            );
        }
        if scan.open_blocks > 0 {
            zen_core::zlog_warn!(
                "filter list {name:?} ended with {} unclosed !#if block(s)",
                scan.open_blocks
            );
        }
        for inc in &scan.includes {
            ctx.counts.skipped += 1;
            zen_core::zlog_warn!(
                "filter list {name:?}: !#include {:?} skipped in add_list_text \
                 (no fetcher available; use add_list_url)",
                inc.raw
            );
        }

        self.add_kept_lines(&scan.kept, &mut ctx);
        self.finish_load(&ctx);
        ctx.counts
    }

    /// 抓取并解析一个列表 URL（含递归 `!#include`）。
    ///
    /// 根列表抓取失败 → `Err`；include 列表抓取失败 → 记日志 + `skipped`，不中断加载
    /// （Go `filter.go:158-164` 同样是“记 Outcome 继续”）。
    pub async fn add_list_url(
        &self,
        store: &ListStore,
        fetcher: &dyn ListFetcher,
        url: &str,
        name: &str,
        trusted: bool,
    ) -> zen_core::Result<ParseCounts> {
        if url.is_empty() {
            return Err(zen_core::ZenError::new(
                zen_core::ErrorKind::Invalid,
                "filter list url is empty",
            ));
        }
        let mut ctx = ParseContext::new(name, trusted);
        let mut plan = IncludePlan::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        queue.push_back((url.to_string(), 0));

        while let Some((current, depth)) = queue.pop_front() {
            match plan.visit(&current, depth) {
                IncludeVisit::Duplicate => continue,
                IncludeVisit::TooDeep => {
                    zen_core::zlog_warn!(
                        "filter list {name:?}: !#include depth exceeds {} at {current}",
                        crate::directives::MAX_INCLUDE_DEPTH
                    );
                    ctx.counts.skipped += 1;
                    continue;
                }
                IncludeVisit::New => {}
            }

            let is_root = current == url;
            let source = match store.get(fetcher, &current, false).await {
                Ok(s) => s,
                Err(e) => {
                    if is_root {
                        return Err(e);
                    }
                    zen_core::zlog_warn!(
                        "filter list {name:?}: include {current} fetch failed: {e}"
                    );
                    ctx.counts.skipped += 1;
                    continue;
                }
            };
            if source.stale {
                zen_core::zlog_warn!(
                    "filter list {name:?}: served stale cache copy for {current}"
                );
            }

            let decoded = String::from_utf8_lossy(&source.bytes);
            // 去 BOM：否则首条规则的模式会带 U+FEFF，进 zen-rules 的前缀树时可能踩到
            // 字符中间的字节切片（docs/BUGS.md BUG-10）。
            let text = zen_core::strip_bom(&decoded);
            let base = Url::parse(&current).ok();
            let scan = scan_stream(&text, base.as_ref());

            for err in &scan.condition_errors {
                zen_core::zlog_warn!("filter list {name:?} ({current}): {err}");
            }
            if scan.oversized {
                zen_core::zlog_warn!(
                    "filter list {name:?} ({current}) contains a line over \
                     {MAX_RULE_LENGTH} bytes, skipping the rest of the list"
                );
            }
            if scan.open_blocks > 0 {
                zen_core::zlog_warn!(
                    "filter list {name:?} ({current}) ended with {} unclosed !#if block(s)",
                    scan.open_blocks
                );
            }

            for inc in &scan.includes {
                match &inc.resolved {
                    Ok(target) => match Url::parse(target) {
                        Ok(u) => queue.push_back((u.to_string(), depth + 1)),
                        Err(e) => {
                            zen_core::zlog_warn!(
                                "filter list {name:?}: bad include target {target:?}: {e}"
                            );
                            ctx.counts.skipped += 1;
                        }
                    },
                    Err(e) => {
                        zen_core::zlog_warn!(
                            "filter list {name:?}: cannot resolve include {:?}: {e}",
                            inc.raw
                        );
                        ctx.counts.skipped += 1;
                    }
                }
            }

            self.add_kept_lines(&scan.kept, &mut ctx);
        }

        self.finish_load(&ctx);
        Ok(ctx.counts)
    }

    /// 单条规则（GUI 规则编辑器用）。返回解析结果与本次单行的计数。
    pub fn add_rule_line(
        &self,
        line: &str,
        name: &str,
        trusted: bool,
    ) -> (RuleLineOutcome, ParseCounts) {
        let mut ctx = ParseContext::new(name, trusted);
        let outcome = self.add_rule_line_with_ctx(line, &mut ctx);
        (outcome, ctx.counts)
    }

    fn add_rule_line_with_ctx(
        &self,
        line: &str,
        ctx: &mut ParseContext<'_>,
    ) -> RuleLineOutcome {
        match self.injector.add_rule(line, ctx.trusted) {
            Ok(AddRuleOutcome::Primary) | Ok(AddRuleOutcome::Exception) => {
                ctx.counts.cosmetic += 1;
                RuleLineOutcome::Cosmetic
            }
            Ok(AddRuleOutcome::ExtendedCss) => {
                ctx.counts.cosmetic += 1;
                RuleLineOutcome::ExtendedCosmetic
            }
            Ok(AddRuleOutcome::RecognizedUnsupported) => {
                ctx.counts.skipped += 1;
                RuleLineOutcome::UnsupportedSkipped
            }
            Ok(AddRuleOutcome::Unsupported) => match self.backend.parse_rule(line, Some(ctx.name))
            {
                Ok(true) => {
                    ctx.counts.exceptions += 1;
                    RuleLineOutcome::Exception
                }
                Ok(false) => {
                    ctx.counts.rules += 1;
                    RuleLineOutcome::Rule
                }
                Err(e) => {
                    ctx.record_error(self, line, &e.to_string());
                    RuleLineOutcome::ParseError
                }
            },
            Err(e) => {
                // 元素隐藏规则语法错（scriptlet 参数表坏、选择器非法、域名为空等）
                ctx.record_error(self, line, &e.to_string());
                RuleLineOutcome::ParseError
            }
        }
    }

    /// 逐行装载一块已扫描的行：元素隐藏规则串行判定，网络规则**整块**交后端批量解析，
    /// 最后按**原始行序**回放计数与错误采样（与逐行路径逐字等价）。
    ///
    /// 为什么能批：网络规则解析不碰任何装载期共享状态（并行安全），提交仍按装载序串行；
    /// 为什么必须回放：`ParseCounts` 与"前 3 条错误样本"依赖行序（`record_error` 按序截断
    /// 且在配额用尽后只累加 `suppressed`）。
    fn add_kept_lines(&self, kept: &[RuleLine], ctx: &mut ParseContext<'_>) {
        // A/B 对照开关：`ZEN_FILTER_BATCH=0` 时走改造前的逐行路径（同一进程、同一语料，
        // 只用来量"批量 vs 逐行"的差；生产默认走批量）。依据: docs/LOAD_PARALLEL_IMPL.md §2②
        // | 移除: 批量路径在真实大配置上稳定后（判据见该文档 §6）。
        if std::env::var_os("ZEN_FILTER_BATCH").is_some_and(|v| v == "0") {
            for line in kept {
                ctx.line_no = line.line_no;
                let _ = self.add_rule_line_with_ctx(&line.text, ctx);
            }
            return;
        }

        /// 装载并行度：`ZEN_PARSE_THREADS` 覆盖，默认 `min(核数, 8)`。
        ///
        /// 填多少用多少（不夹紧），填 0 或非法值才回默认。8 是实测拐点（4/8/18 线程
        /// 端到端数据见 `docs/LOAD_PARALLEL_IMPL.md` §2②）。
        // 防御: 环境变量解析失败必须回默认而不是 0 线程（0 会让装载直接空转）｜
        // 依据: crates/zen-rules/src/networkrules.rs:1265 同口径默认 min(核数, 8)｜
        // 移除: 并行装载有独立配置项且带校验时删掉这个兜底。
        fn parse_threads() -> usize {
            /// 实测拐点：超过 8 线程后提交段串行与内存峰值抵掉并行收益。
            const DEFAULT_MAX: usize = 8;
            if let Some(n) = std::env::var("ZEN_PARSE_THREADS")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|n| *n > 0)
            {
                return n;
            }
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(DEFAULT_MAX)
        }

        /// 并行纯分类一块行：按并行度切块、逐块 `classify_rule`，按块序拼接。
        ///
        /// 为什么按块而不是逐元素派任务：单行分类只有几十纳秒，任务太细时线程调度
        /// 会吃掉全部收益；块数＝并行度，块内顺序不变，所以拼接后仍是原行序。
        fn classify_parallel(kept: &[RuleLine], trusted: bool) -> Vec<ClassifiedRule<'_>> {
            /// 低于此行数不启线程：测试/内置列表很小，线程开销大于收益。
            const MIN_LINES: usize = 512;
            let threads = parse_threads();
            if threads <= 1 || kept.len() < MIN_LINES {
                return kept
                    .iter()
                    .map(|l| CosmeticInjector::classify_rule(&l.text, trusted))
                    .collect();
            }
            let chunk = kept.len().div_ceil(threads);
            let mut parts: Vec<Vec<ClassifiedRule<'_>>> = Vec::with_capacity(threads);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(threads);
                for start in (0..kept.len()).step_by(chunk) {
                    let end = (start + chunk).min(kept.len());
                    handles.push(scope.spawn(move || {
                        kept[start..end]
                            .iter()
                            .map(|l| CosmeticInjector::classify_rule(&l.text, trusted))
                            .collect::<Vec<_>>()
                    }));
                }
                for handle in handles {
                    // 子线程 panic 是程序 bug，直接向上传播；绝不静默变成"少算几行"，
                    // 否则分类结果与 `kept` 错位、后面按序回放会出现张冠李戴的计数。
                    match handle.join() {
                        Ok(part) => parts.push(part),
                        Err(payload) => std::panic::resume_unwind(payload),
                    }
                }
            });
            parts.into_iter().flatten().collect()
        }
        // 阶段一：**纯分类并行**（`classify_rule` 不取锁、不碰任何共享状态）。
        let classified = classify_parallel(kept, ctx.trusted);
        // 阶段二：按原行序挑出要交给网络规则引擎的行（顺序＝装载序，不能乱）。
        let mut network_lines: Vec<&str> = Vec::new();
        let mut network_index: Vec<Option<usize>> = Vec::with_capacity(kept.len());
        for (i, class) in classified.iter().enumerate() {
            if matches!(class, ClassifiedRule::Unsupported) {
                network_index.push(Some(network_lines.len()));
                network_lines.push(kept[i].text.as_str());
            } else {
                network_index.push(None);
            }
        }
        // 网络规则整块交给后端：真实后端按块并行解析、按输入序提交；mock 后端逐条等价。
        let batch = if network_lines.is_empty() {
            Vec::new()
        } else {
            self.backend.parse_rules_batch(&network_lines, Some(ctx.name))
        };
        // 阶段三：按**原始行序**串行入库并回放计数/错误样本——顺序与逐行路径逐字一致。
        for (i, class) in classified.into_iter().enumerate() {
            let line = &kept[i];
            ctx.line_no = line.line_no;
            if let Some(net_index) = network_index[i] {
                match &batch[net_index] {
                    Ok(true) => ctx.counts.exceptions += 1,
                    Ok(false) => ctx.counts.rules += 1,
                    Err(e) => ctx.record_error(self, &line.text, &e.to_string()),
                }
                continue;
            }
            match self.injector.apply_classified(class, ctx.trusted) {
                Ok(
                    AddRuleOutcome::Primary
                    | AddRuleOutcome::Exception
                    | AddRuleOutcome::ExtendedCss,
                ) => ctx.counts.cosmetic += 1,
                Ok(AddRuleOutcome::RecognizedUnsupported) => ctx.counts.skipped += 1,
                // 分类阶段已把 `Unsupported` 分流进批量通道，此处不可达。
                Ok(AddRuleOutcome::Unsupported) => {}
                Err(e) => ctx.record_error(self, &line.text, &e.to_string()),
            }
        }
    }

    fn finish_load(&self, ctx: &ParseContext<'_>) {
        let c = &ctx.counts;
        if c.parse_error_count > 0 {
            let mut msg = format!(
                "filter list {:?}: {} rule(s) failed to parse",
                ctx.name, c.parse_error_count
            );
            if ctx.suppressed > 0 {
                msg.push_str(&format!(
                    " ({} further warning(s) suppressed)",
                    ctx.suppressed
                ));
            }
            msg.push_str(&format!("; samples: {}", ctx.samples.join(" | ")));
            zen_core::zlog_warn!("{msg}");
        }
        zen_core::zlog_info!(
            "filter list {:?}: rules={} exceptions={} cosmetic={} skipped={} parse_errors={}",
            ctx.name,
            c.rules,
            c.exceptions,
            c.cosmetic,
            c.skipped,
            c.parse_error_count
        );
    }

    /// 处理请求：拦截 / 重定向 / 改写。
    pub fn handle_request(&self, req: &mut ReqInfo) -> FilterOutcome {
        let result = self.backend.modify_req(req);
        let parse_error_count = self.parse_error_count();

        if result.should_block {
            let block = if is_user_navigation(req) {
                BlockResponse::block_page(render_block_page(req, &result.applied))
            } else {
                BlockResponse::no_content()
            };
            return FilterOutcome {
                action: FilterAction::Block,
                rules: result.applied,
                redirect: None,
                block: Some(block),
                parse_error_count,
            };
        }

        if let Some(target) = result.redirect_url.filter(|u| !u.is_empty()) {
            return FilterOutcome {
                action: FilterAction::Redirect,
                rules: result.applied,
                redirect: Some(target),
                block: None,
                parse_error_count,
            };
        }

        if !result.applied.is_empty() {
            return FilterOutcome {
                action: FilterAction::Modify,
                rules: result.applied,
                redirect: None,
                block: None,
                parse_error_count,
            };
        }

        FilterOutcome {
            action: FilterAction::Modify,
            rules: Vec::new(),
            redirect: None,
            block: None,
            parse_error_count,
        }
    }

    /// 处理响应：文档导航 + `text/html` 时先注入元素隐藏 CSS/JS，再应用网络规则。
    ///
    /// 返回本次命中的**响应级规则原文**（可能为空）。2026-12-13（用户令 m00641 ②）：
    /// 旧版返回 `Result<()>` 把 `applied` 丢掉 ⇒ 请求日志「规则」列永远空白，
    /// 用户无法判断规则到底命中没有。
    pub fn handle_response(
        &self,
        req: &ReqInfo,
        res: &mut ResInfo,
    ) -> zen_core::Result<Vec<String>> {
        if is_document_navigation(req, res) {
            // 元素隐藏例外：`@@...$elemhide` 等例外规则命中后按类抑制注入
            // （非文档请求在 zen-rules 侧就返回零豁免，与 Go `IsDocumentDest` 一致）。
            let exemption = self.backend.active_exemptions(req);
            match self
                .injector
                .inject_into_response_with_exemption(req.host(), res, exemption)
            {
                Ok(report) => {
                    if report.inserted {
                        zen_core::zlog_info!(
                            "cosmetic injection into {}{}: anchor={:?} selectors={} scriptlets={}",
                            req.url.origin().ascii_serialization(),
                            req.url.path(),
                            report.anchor,
                            report.css_selectors,
                            report.scriptlets
                        );
                        if !report.skipped_scriptlets.is_empty() {
                            zen_core::zlog_debug!(
                                "unsupported scriptlets skipped on {}: {:?}",
                                req.host(),
                                report.skipped_scriptlets
                            );
                        }
                    } else if let Some(reason) = report.skipped_reason {
                        zen_core::zlog_debug!(
                            "cosmetic injection skipped for {}: {reason}",
                            req.full_url()
                        );
                    }
                }
                Err(e) => {
                    // 注入失败可恢复：Go filter.go:378-384 也只记日志，响应继续处理。
                    zen_core::zlog_warn!(
                        "cosmetic injection failed for {}: {e}",
                        req.full_url()
                    );
                }
            }
        }

        // 2026-12-15 用户令：S-B6 F-B6.4/F-B6.5b——正文级规则路径（压缩响应先解码；
        // 正文确实变化后刷新 ETag/Cache-Control，见 `apply_response_rules`）。
        let applied = self.apply_response_rules(req, res)?;
        if !applied.is_empty() {
            zen_core::zlog_info!(
                "response rules applied for {}: {}",
                req.full_url(),
                applied.len()
            );
        }
        Ok(applied)
    }

    /// 2026-12-15 用户令：S-B6 F-B6.4/F-B6.5b——应用响应级网络规则（含压缩响应解码）。
    ///
    /// 背景：`replace.rs:121-125` 的 `$replace` 与 `jsonprune.rs:358-366` 的 `$jsonprune`
    /// 直接对 `ResInfo.body` 做 UTF-8/JSON 解析；`server.rs` 缓冲路径交来的是**线上原字节**，
    /// 压缩响应（`Content-Encoding: gzip/br/zstd/deflate`）此前只有 HTML 注入路径
    /// （`injector.rs` 的 decode/re-encode）会解压，XHTML/JSON 等不走注入的压缩响应
    /// 因此正文规则空转（`filter_extra_steps.md` §14.4 第 3 条；`assert_h2_body.py` T2/T3）。
    ///
    /// 2026-12-16 Go zen-plus 对齐：非 UTF-8 字符集（GBK/Shift_JIS/windows-125x/UTF-16）
    /// 与压缩响应走同一条「解码 → `modify_res` → 仅正文变化才重编码」路径
    /// （Go `internal/httprewrite/rawbody.go:224-323`；`decode_body`/`encode_with_plan`）。
    ///
    /// 行为：
    /// * 无正文级规则候选（`may_modify_response` 为假）或空 body（流式路径）：直接
    ///   `modify_res`，不做任何解码/哈希，no-hit 零额外开销与零字节差异；
    /// * identity UTF-8 正文：`modify_res` 前后各算一次 sha256，**仅当正文变化**时刷新
    ///   ETag/Cache-Control（F-B6.5b）；
    /// * 带非 identity `Content-Encoding` 或非 UTF-8 字符集：按原编码链/charset 解码 →
    ///   `modify_res` → 仅当正文变化时按原链+字符集重编码（旧式编码保留原 Content-Type；
    ///   UTF-16/嗅探转 UTF-8 改标 charset）；未变化/解码失败/重编码失败一律保留线上
    ///   原始字节（与 `httprewrite` 的「失败不替换响应」同口径）。
    fn apply_response_rules(
        &self,
        req: &ReqInfo,
        res: &mut ResInfo,
    ) -> zen_core::Result<Vec<String>> {
        let body_rules_possible = self.backend.may_modify_response(req);
        if body_rules_possible && !res.body.is_empty() {
            let charset = crate::charset::resolve_plan_for_response(res, &res.body);
            if has_non_identity_content_encoding(res)
                || charset != crate::charset::CharsetPlan::Keep
            {
                return self.apply_response_rules_decoding(req, res);
            }
        }
        if !body_rules_possible || res.body.is_empty() {
            // 头级规则路径（含未被判定为正文改写候选的响应）：正文不会变，无需哈希。
            return self
                .backend
                .modify_res(req, res)
                .map_err(|e| e.wrap(format!("modify response for {}", req.full_url())));
        }
        let before = crate::list_store::sha256_hex(&res.body);
        let applied = self
            .backend
            .modify_res(req, res)
            .map_err(|e| e.wrap(format!("modify response for {}", req.full_url())))?;
        if crate::list_store::sha256_hex(&res.body) != before {
            crate::httprewrite::refresh_rewritten_validators(res);
        }
        Ok(applied)
    }

    /// 压缩/非 UTF-8 响应正文规则路径（F-B6.4 T2/T3 + Go zen-plus 字符集对齐）：
    /// 解码 → `modify_res` → 仅正文变化时重编码。
    ///
    /// 不变量：
    /// * 正文未变：`res.body` 恢复为**线上原始字节**（逐字节一致，不重编码）；
    /// * 解码失败（不支持的编码/损坏/超限/严格 UTF-8 校验失败）：打 debug 日志后按原字节
    ///   走 `modify_res`（与改造前一致——正文规则对压缩字节自然不命中；头级规则仍生效）；
    /// * 重编码失败（含旧式字符集不可表示改写后文本）：打 warn 日志并恢复线上原始字节
    ///   （绝不让 `Content-Encoding`/charset 与 body 字节不匹配）。
    fn apply_response_rules_decoding(
        &self,
        req: &ReqInfo,
        res: &mut ResInfo,
    ) -> zen_core::Result<Vec<String>> {
        let decoded = match crate::httprewrite::decode_body(res) {
            Ok(decoded) => decoded,
            Err(e) => {
                zen_core::zlog_debug!("body-rule decode skipped for {}: {e}", req.full_url());
                return self
                    .backend
                    .modify_res(req, res)
                    .map_err(|err| err.wrap(format!("modify response for {}", req.full_url())));
            }
        };
        let crate::httprewrite::DecodedBody {
            text,
            codings,
            charset,
        } = decoded;
        let original = std::mem::replace(&mut res.body, text.into_bytes());
        let before = crate::list_store::sha256_hex(&res.body);
        let applied = match self.backend.modify_res(req, res) {
            Ok(applied) => applied,
            Err(e) => {
                res.body = original;
                return Err(e.wrap(format!("modify response for {}", req.full_url())));
            }
        };
        if crate::list_store::sha256_hex(&res.body) == before {
            // 正文未变：恢复线上原始字节，逐字节一致（no-hit/T4/T5 字节级不变）。
            res.body = original;
            return Ok(applied);
        }
        match crate::httprewrite::encode_with_plan(&codings, charset, std::mem::take(&mut res.body))
        {
            Ok(encoded) => {
                res.body = encoded;
                if let Some(ct) =
                    crate::charset::relabeled_content_type(res.header("Content-Type"), charset)
                {
                    res.set_header("Content-Type", &ct);
                }
                crate::httprewrite::refresh_rewritten_validators(res);
            }
            Err(e) => {
                // 防御: 重编码失败必须还原线上原始字节，不能把未压缩/未转码内容配原编码头
                // | 依据: crates/zen-filter/src/httprewrite.rs:28-30（失败不替换响应）
                // | 移除: 能证明 encode 只剩 OOM 一种失败之后
                zen_core::zlog_warn!(
                    "body-rule re-encode failed for {}: {e}; keeping original body",
                    req.full_url()
                );
                res.body = original;
            }
        }
        Ok(applied)
    }

    /// 收尾：压缩规则树 + `$badfilter` + 去重（任务要求；Go `Finalize` 只 `Compact`）。
    pub fn finalize(&self) {
        self.backend.compact();
        let badfilters = self.backend.apply_badfilters();
        if badfilters > 0 {
            zen_core::zlog_info!("filter finalize: $badfilter removed {badfilters} rule(s)");
        }
        let duplicates = self.backend.dedup();
        if duplicates > 0 {
            zen_core::zlog_info!("filter finalize: dedup removed {duplicates} rule(s)");
        }
        let parse_errors = self.parse_error_count();
        if parse_errors > 0 {
            zen_core::zlog_warn!(
                "filter finalize: {parse_errors} rule(s) failed to parse in total; samples: {}",
                self.parse_error_samples().join(" | ")
            );
        }
        zen_core::zlog_info!(
            "filter finalize: {} network rule(s), {} cosmetic rule(s), {} scriptlet rule(s), \
             {} extended css rule(s) (parsed, not injected)",
            self.backend.rule_count(),
            self.injector.cosmetic_rule_count(),
            self.injector.scriptlet_rule_count(),
            self.injector.extended_rule_count()
        );
        let inert = self.backend.inert_count();
        if inert > 0 {
            zen_core::zlog_info!(
                "filter finalize: {inert} rule(s) are inert by design (e.g. $popup: parsed but never matches)"
            );
        }
        let fallback_redirects = self.backend.fallback_redirect_count();
        if fallback_redirects > 0 {
            zen_core::zlog_info!(
                "filter finalize: {fallback_redirects} rule(s) use an extension-fallback redirect target \
                 (unknown uBO resource name mapped to the blank resource of the same media type)"
            );
        }
    }
}

/// 是否用户导航（`fetchmeta.IsUserNavigation`，`internal/fetchmeta/fetchmeta.go:16-22`）。
///
/// 只有“浏览器地址栏/链接点击进入的文档”才返回自定义拦截页；子资源返回 204，
/// 否则图片/脚本被拦时浏览器会渲染一张 HTML 错误图。
pub fn is_user_navigation(req: &ReqInfo) -> bool {
    let dest = req.header("Sec-Fetch-Dest");
    let mode = req.header("Sec-Fetch-Mode");
    let user = req.header("Sec-Fetch-User");
    dest == Some("document") && (mode == Some("navigate") || user == Some("?1"))
}

/// 是否文档导航（Go `filter.go:397-417` 的 `isDocumentNavigation`）。
///
/// * `https` 请求必须有 `Sec-Fetch-Dest: document|iframe`（防把 XHR/图片的
///   `text/html` 响应也注入）；
/// * 媒体类型必须严格等于 `text/html`（`application/xhtml+xml` 不算，与 Go 一致）；
/// * `http` 明文请求不要求 `Sec-Fetch-*`（老浏览器的 `Sec-Fetch-*` 可能缺失）。
pub fn is_document_navigation(req: &ReqInfo, res: &ResInfo) -> bool {
    if req.scheme == Scheme::Https {
        let dest = req.header("Sec-Fetch-Dest");
        if dest != Some("document") && dest != Some("iframe") {
            return false;
        }
    }
    res.media_type().as_deref() == Some("text/html")
}

/// 响应是否带非 identity 的 `Content-Encoding`（空 token / `identity` 忽略）。
///
/// 2026-12-15 用户令：S-B6 F-B6.4——`apply_response_rules` 仅在确有压缩编码层或
/// 非 UTF-8 字符集时才走解码/重编码路径；identity UTF-8 响应保持原「直接 modify_res」
/// 时序与字节（不引入额外 sha256 之外的任何行为变化）。
fn has_non_identity_content_encoding(res: &ResInfo) -> bool {
    res.header("Content-Encoding")
        .map(|raw| {
            raw.split(',').any(|part| {
                let token = part.trim();
                !token.is_empty() && !token.eq_ignore_ascii_case("identity")
            })
        })
        .unwrap_or(false)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// 生成拦截页 HTML（自包含，无外部资源）。
///
/// `ALLOW_URL_PLACEHOLDER` 由 zen-net 在返回响应前替换成真实的本地白名单服务地址
/// （Go `internal/filter/whitelistserver/blockpage.html` 用 JS 拼 `http://127.0.0.1:<port>/allow-rule`，
/// 这里改成占位符，让渲染方无需知道运行时端口）。
pub const ALLOW_URL_PLACEHOLDER: &str = "{{ALLOW_URL}}";

fn render_block_page(req: &ReqInfo, rules: &[String]) -> Vec<u8> {
    let url = escape_html(&req.full_url());
    let mut rules_html = String::new();
    let mut allow_html = String::new();
    for rule in rules.iter().take(10) {
        rules_html.push_str("<li><code>");
        rules_html.push_str(&escape_html(rule));
        rules_html.push_str("</code></li>");
    }
    // 只给第一条命中规则一个"临时放行"入口：Go 的拦截页一次只允许放行当前规则。
    if let Some(rule) = rules.first() {
        allow_html.push_str(&format!(
            "<p class=\"hint\">如果你认为这是误拦，可<a href=\"{ALLOW_URL_PLACEHOLDER}\">临时放行本条规则</a>\
             （仅本次运行生效，刷新后重试），或到控制面板关闭对应列表。</p>\
             <p class=\"hint rule\">放行规则：<code>{}</code></p>",
            escape_html(rule)
        ));
    }
    if rules.is_empty() {
        rules_html.push_str("<li>（无匹配规则详情）</li>");
    }
    let html = format!(
        "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>已被 Zen 拦截</title>\
         <style>body{{font-family:system-ui,\"Segoe UI\",sans-serif;background:#1b1d21;color:#e8e8e8;\
         margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center}}\
         main{{max-width:640px;padding:32px}}h1{{font-size:22px;margin:0 0 12px}}\
         p{{line-height:1.6;color:#b9bcc4}}code{{background:#2a2d33;padding:2px 6px;border-radius:4px;\
         word-break:break-all;font-size:13px}}ul{{padding-left:20px}}\
         .hint{{margin-top:18px;font-size:13px;color:#8a8f99}}</style></head><body><main>\
         <h1>请求已被 Zen 规则拦截</h1>\
         <p>URL：<code>{url}</code></p>\
         <p>命中规则（最多显示 10 条）：</p><ul>{rules_html}</ul>\
         {allow_html}\
         </main></body></html>"
    );
    html.into_bytes()
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// 判断"按 [`FilterEngine::add_list_url`] 同一份来源集合重建，规则会不会变"：
/// 沿 include 链逐列表调 [`ListStore::get`]，汇总各来源的
/// [`crate::ListSource::changed`]；**不解析规则、不注入、不建树**。
///
/// 用途（内存峰值修复，docs/MEM_PEAK_FIX.md）：后台刷新若发现所有来源都没变化，就跳过
/// 整树重建——旧引擎在构建期仍被共享槽持有，再建一套完整引擎会让工作集峰值≈2 倍
/// （95 万条实测 834MB→1517MB）。这里与 `add_list_url` 用**同一套 include 遍历**
/// （同 [`IncludePlan`]、同深度上限、同相对 URL 解析），避免"只比根文本"漏掉子列表更新。
///
/// 失败语义与加载路径对齐：根列表不可得 → `Err`（调用方按"需要重建"处理）；
/// include 子列表不可得/超深 → 返回 `true`（无法证明未变化 ⇒ 保守重建，宁可多建一次，
/// 也不静默漏更新）。
/// 本地/回环/非 http(s) 来源判定：这类列表用户可随时手改（本地文件、`127.0.0.1`/`localhost`
/// 上的自建服务、`file://`），若沿用缓存 TTL，改动在 TTL 到期（默认 24h）前永不生效
/// （BUG-25b：用户视角＝"改了规则不生效"）。远程 HTTP(S) 列表不在此列，仍按 TTL 复用缓存。
fn is_local_list_url(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        // 防御: 解析失败的 URL 无法证明是"远程且内容不可手改"，按本地处理强制拉取
        //       （最差多抓一次）；若走 TTL 复用，可能把用户的本地改动静默吞掉。
        // | 依据: crates/zen-filter/src/engine.rs:831（旧实现 force_refresh=false）
        // | 移除: URL 解析失败的来源被加载路径拒绝（不会进列表集合）之后
        return true;
    };
    match parsed.scheme() {
        "http" | "https" => {}
        // file:// 等本地方案：直接读本地，强制刷新
        _ => return true,
    }
    let Some(host) = parsed.host_str() else {
        return true;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback() || ip.is_unspecified(),
        // 域名形式的远程来源：按 TTL 复用缓存
        Err(_) => false,
    }
}

/// 列表中 `!#include` 指令的原始字节标记（与 [`scan_stream`] 的 `strip_prefix("!#include")` 一致）。
///
/// 2026-12-16 dup-ops L1b：`list_sources_changed` / `list_cache_digests` 只消费
/// `scan_stream` 的 `includes`，而 include 行经 `line.trim()` 后必须以 `!#include` 开头
/// ⇒ 正文（按字节）不含该子串时 includes 必为空，可跳过 UTF-8 解码与整份文本扫描。
const INCLUDE_DIRECTIVE_BYTES: &[u8] = b"!#include";

/// 收集一份列表正文中的 `!#include` 目标（解析后的绝对 URL 字符串，顺序与旧实现一致）。
///
/// 2026-12-16 dup-ops L1b：`!bytes.contains("!#include")` 是 includes 为空的**必要条件**
/// （`!#include` 是纯 ASCII，`from_utf8_lossy` 不会凭空造出它；`strip_bom` 只剥文件头 BOM，
/// 不影响该子串），因此字节门控只跳过"必然无 include"的整篇解码+逐行扫描，不改变任何
/// include 语义（条件块内 include、`!#included` 边界错误、相对路径解析仍全部交给 `scan_stream`）。
fn include_targets(bytes: &[u8], current: &str) -> Vec<String> {
    if !bytes
        .windows(INCLUDE_DIRECTIVE_BYTES.len())
        .any(|w| w == INCLUDE_DIRECTIVE_BYTES)
    {
        return Vec::new();
    }
    let decoded = String::from_utf8_lossy(bytes);
    let text = zen_core::strip_bom(&decoded);
    let base = Url::parse(current).ok();
    let scan = scan_stream(&text, base.as_ref());
    let mut targets = Vec::new();
    for inc in &scan.includes {
        if let Ok(target) = &inc.resolved {
            if let Ok(u) = Url::parse(target) {
                targets.push(u.to_string());
            }
        }
    }
    targets
}

pub async fn list_sources_changed(
    store: &ListStore,
    fetcher: &dyn ListFetcher,
    url: &str,
) -> zen_core::Result<bool> {
    if url.is_empty() {
        return Err(zen_core::ZenError::new(
            zen_core::ErrorKind::Invalid,
            "filter list url is empty",
        ));
    }
    let mut plan = IncludePlan::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    queue.push_back((url.to_string(), 0));
    let mut changed = false;

    while let Some((current, depth)) = queue.pop_front() {
        match plan.visit(&current, depth) {
            IncludeVisit::Duplicate => continue,
            IncludeVisit::TooDeep => {
                // 防御: 加载路径对超深 include 只记 skipped 继续（engine.rs:354-361），
                //       这里无法确定被跳过的子列表是否变化 ⇒ 按"可能变化"处理才不漏更新。
                // | 依据: crates/zen-filter/src/engine.rs:354-361
                // | 移除: 能证明超深 include 分支内容与当前引擎一致之后
                changed = true;
                continue;
            }
            IncludeVisit::New => {}
        }

        let is_root = current == url;
        // BUG-25b（用户手改本地/回环列表后，缓存 TTL 24h 内刷新判"未变化"、改动不生效）：
        // 这类来源用户可随时手改，不能复用缓存新鲜度，必须强制拉取并与旧副本逐字节比对；
        // 远程列表仍按 TTL 复用缓存（避免每次刷新把 12 张列表全部重下）。
        let force = is_local_list_url(&current);
        let source = match store.get(fetcher, &current, force).await {
            Ok(source) => source,
            Err(e) => {
                if is_root {
                    return Err(e);
                }
                // 防御: include 子列表不可得时无法证明它没变（加载路径只记 skipped 继续），
                //       保守按"需要重建"处理，避免静默漏掉子列表更新。
                // | 依据: crates/zen-filter/src/engine.rs:366-378
                // | 移除: 子列表抓取失败也能证明其缓存内容未变之后
                zen_core::zlog_warn!(
                    "过滤列表预检：include {current} 不可得（按需要重建处理）: {e}"
                );
                changed = true;
                continue;
            }
        };

        changed |= source.changed;

        for target in include_targets(&source.bytes, &current) {
            queue.push_back((target, depth + 1));
        }
    }

    Ok(changed)
}

/// 单个列表来源的磁盘缓存指纹：内容长度 + 内容哈希。
///
/// 只在进程内比较用（哈希算法不保证跨 Rust 版本稳定，也不落盘），语义是
/// "两个指纹相等 ⇒ 两次读到的正文逐字节相同"（64 位哈希碰撞概率可忽略，且这里
/// 只是 fail-safe 判据：判"不同"就多重重建一次，判"相同"也还有长度兜底）。
///
/// 正文读不出（缺失等）时记 `len == u64::MAX, hash == 0` 的缺失标记（url 保留）：
/// 两次快照同 URL 都是标记 ⇒ "仍读不出"这一状态相同；标记不可能等于真实文件长度/哈希，
/// 缓存恢复后必与标记不等 ⇒ 调用方按输入已变重建。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListCacheDigest {
    pub url: String,
    pub len: u64,
    pub hash: u64,
}

/// 只读磁盘：给出 `url` 及其 `!#include` 子列表**当前缓存正文**的指纹（不联网、不解析规则）。
///
/// 用途（内存峰值修复的 fail-safe 判据，docs/MEM_PEAK_FIX.md）：引擎建好之后记一份指纹；
/// 下次后台刷新再取一次，两者不一致就说明**缓存里已经有当前引擎没装载过的内容**
/// （例如别的写入方只写缓存不换引擎、上次建引擎时某列表缺失、或缓存被外部工具改写），
/// 此时必须重建。只比较"本次下载 vs 刷新前缓存"是不够的——那样比的是缓存自己，
/// 漏掉"缓存领先于引擎"的情况（2026-12-10 实测：预检因此误判"未变化"并跳过重建）。
///
/// 某节点正文缺失/读不出来 → 该节点记 `u64::MAX/0` 缺失标记并继续遍历；
/// 只有空 URL 或 include 过深（会被装载路径跳过、无法纳入指纹）仍返回 `Err`。
pub fn list_cache_digests(store: &ListStore, url: &str) -> zen_core::Result<Vec<ListCacheDigest>> {
    if url.is_empty() {
        return Err(zen_core::ZenError::new(
            zen_core::ErrorKind::Invalid,
            "filter list url is empty",
        ));
    }
    let mut plan = IncludePlan::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    queue.push_back((url.to_string(), 0));
    let mut digests: Vec<ListCacheDigest> = Vec::new();

    while let Some((current, depth)) = queue.pop_front() {
        match plan.visit(&current, depth) {
            IncludeVisit::Duplicate => continue,
            IncludeVisit::TooDeep => {
                // 防御: 加载路径对超深 include 只记 skipped（engine.rs:354-361），被跳过的
                //       子列表内容不在指纹里 ⇒ 无法证明"引擎装载的内容没变"，返回 Err。
                // | 依据: crates/zen-filter/src/engine.rs:354-361
                // | 移除: 超深 include 分支的内容也能纳入指纹之后
                return Err(zen_core::ZenError::new(
                    zen_core::ErrorKind::Fetch,
                    format!("filter list include chain too deep at {current}"),
                ));
            }
            IncludeVisit::New => {}
        }

        let path = store.content_path(&current);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(_) => {
                // 缺缓存是 CacheOnly 的合法降级：记缺失标记而非把整份指纹变成 None；
                // 同 URL 仍缺时快照可相等，文件出现后 len/hash 变真实值会触发重建。
                digests.push(ListCacheDigest {
                    url: current.clone(),
                    len: u64::MAX,
                    hash: 0,
                });
                continue;
            }
        };
        let hash = {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            bytes.hash(&mut hasher);
            hasher.finish()
        };
        digests.push(ListCacheDigest {
            url: current.clone(),
            len: bytes.len() as u64,
            hash,
        });

        for target in include_targets(&bytes, &current) {
            queue.push_back((target, depth + 1));
        }
    }

    Ok(digests)
}

// ---------------------------------------------------------------------------
// W1 取证：请求热路径不得进入 `parse_log` 互斥锁（计数走原子）
// ---------------------------------------------------------------------------
#[cfg(test)]
mod w1_lock_tests {
    use super::*;
    use crate::rules_backend::{ApplyReqOutcome, RulesBackend, RulesBackendError};

    /// 最小后端：`modify_req` 恒拦，用于压 `handle_request` 热路径。
    struct BlockingBackend;

    impl RulesBackend for BlockingBackend {
        fn parse_rule(
            &self,
            _raw: &str,
            _filter_name: Option<&str>,
        ) -> Result<bool, RulesBackendError> {
            Ok(false)
        }

        fn modify_req(&self, _req: &mut ReqInfo) -> ApplyReqOutcome {
            ApplyReqOutcome {
                applied: Vec::new(),
                should_block: true,
                redirect_url: None,
            }
        }

        fn modify_res(
            &self,
            _req: &ReqInfo,
            _res: &mut ResInfo,
        ) -> zen_core::Result<Vec<String>> {
            Ok(Vec::new())
        }

        fn compact(&self) {}

        fn rule_count(&self) -> usize {
            1
        }
    }

    #[test]
    #[ignore = "进程级计数器会被并行测试污染；取证时用 --exact --test-threads=1 单跑"]
    fn handle_request_does_not_lock_parse_log() {
        let engine = FilterEngine::new(Arc::new(BlockingBackend));
        let before = PARSE_LOG_LOCKS.load(Ordering::Relaxed);
        for i in 0..2000 {
            let mut req = ReqInfo::get(&format!("https://x.test/{i}"));
            let outcome = engine.handle_request(&mut req);
            assert!(matches!(outcome.action, FilterAction::Block));
            assert_eq!(outcome.parse_error_count, 0);
        }
        let after = PARSE_LOG_LOCKS.load(Ordering::Relaxed);
        println!("W1LOCK parse_log_delta={} requests=2000", after - before);
        assert_eq!(
            after,
            before,
            "handle_request 热路径进入了 parse_log 互斥锁 {} 次：W1 要求每请求零锁",
            after - before
        );
    }
}

/// 2026-12-16 dup-ops L1b 回归：`include_targets` 字节门控与旧实现（全量解码 + `scan_stream`）
/// 在 include 语法全语料上产出完全一致的 include 目标集合。
#[cfg(test)]
mod dup_ops_include_gate_tests {
    use super::*;

    /// 改动前两处调用点的逐字实现（对照基线）。
    fn legacy_include_targets(bytes: &[u8], current: &str) -> Vec<String> {
        let decoded = String::from_utf8_lossy(bytes);
        let text = zen_core::strip_bom(&decoded);
        let base = Url::parse(current).ok();
        let scan = scan_stream(&text, base.as_ref());
        let mut targets = Vec::new();
        for inc in &scan.includes {
            if let Ok(target) = &inc.resolved {
                if let Ok(u) = Url::parse(target) {
                    targets.push(u.to_string());
                }
            }
        }
        targets
    }

    fn has_marker(bytes: &[u8]) -> bool {
        bytes
            .windows(b"!#include".len())
            .any(|w| w == b"!#include")
    }

    #[test]
    fn include_gate_matches_legacy_across_full_syntax_corpus() {
        let base = "https://lists.example/dir/root.txt";
        // 覆盖：无 include / 非法 UTF-8 / BOM / 缩进 / CRLF / 条件块（0 与 1）/
        // `!#included` 边界错误 / 大小写 / 正文中出现字样 / 根相对与父相对 / 重复 include /
        // 空目标 / 非法 UTF-8 紧邻标记 / 编码后的 U+FFFD。
        let corpus: [(&str, &[u8]); 16] = [
            ("plain-no-include", b"! Title: list\n||example.com^\n"),
            ("invalid-utf8-no-include", b"\xff\xfe ||example.com^\n"),
            ("bom-then-include", b"\xEF\xBB\xBF!#include https://lists.example/sub.txt\n"),
            ("indented-relative", b"  !#include sub.txt\n||x.com^\n"),
            ("crlf", b"!#include https://lists.example/a.txt\r\n||x.com^\r\n"),
            ("inside-if-0", b"!#if 0\n!#include https://lists.example/hidden.txt\n!#endif\n"),
            ("inside-if-1", b"!#if 1\n!#include https://lists.example/on.txt\n!#endif\n"),
            ("boundary-error", b"!#included https://lists.example/x.txt\n"),
            ("uppercase-not-include", b"!#INCLUDE https://lists.example/upper.txt\n"),
            ("marker-mid-line", b"||example.com^$comment=!#include\n"),
            ("root-relative", b"!#include /root-relative.txt\n"),
            ("parent-relative", b"!#include ../up.txt\n"),
            ("duplicate-includes", b"!#include https://lists.example/a.txt\n!#include https://lists.example/a.txt\n"),
            ("empty-target", b"!#include\n"),
            ("invalid-byte-before-marker", b"\xff!#include https://lists.example/z.txt\n"),
            ("replacement-char-before-marker", b"\xEF\xBF\xBD!#include https://lists.example/r.txt\n"),
        ];
        for (name, bytes) in corpus {
            let legacy = legacy_include_targets(bytes, base);
            let now = include_targets(bytes, base);
            assert_eq!(now, legacy, "{name}: include 集合应与旧实现全等");
            // 门控不变量：字节不含标记 ⇒ 必然无 include；且"字节含标记" ⇔ 解码文本含标记
            //（`!#include` 为纯 ASCII，`from_utf8_lossy` 不会凭空造出/破坏该子串）。
            let decoded_has_marker = String::from_utf8_lossy(bytes).contains("!#include");
            assert_eq!(has_marker(bytes), decoded_has_marker, "{name}: 字节门控与解码后含标记应等价");
            if has_marker(bytes) {
                // 有标记不一定有 include（条件块/正文/边界错误/大小写），交由 scan_stream 原语义。
            } else {
                assert!(now.is_empty(), "{name}: 无标记必须直接空");
                assert!(legacy.is_empty(), "{name}: 旧实现也不应有 include");
            }
        }
    }

    #[test]
    fn include_gate_keeps_relative_resolution_and_order() {
        let base = "https://lists.example/dir/root.txt";
        let bytes = b"!#include a.txt\n!#include ../b.txt\n!#include https://lists.example/other/c.txt\n";
        let got = include_targets(bytes, base);
        assert_eq!(
            got,
            vec![
                "https://lists.example/dir/a.txt".to_string(),
                "https://lists.example/b.txt".to_string(),
                "https://lists.example/other/c.txt".to_string(),
            ],
            "相对路径解析与 include 顺序必须与旧实现一致"
        );
        assert_eq!(got, legacy_include_targets(bytes, base));
        // 跨域绝对 include 是错误项（`resolve_include` 判 forbidden cross-origin），
        // 新旧实现都不产出目标（`!#include` 语法门控不改变该判定）。
        let cross = include_targets(b"!#include https://other.example/c.txt\n", base);
        assert!(cross.is_empty(), "跨域 include 不应产出目标：{cross:?}");
        assert_eq!(cross, legacy_include_targets(b"!#include https://other.example/c.txt\n", base));
    }
}
