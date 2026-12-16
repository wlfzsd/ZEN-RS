//! 规则存储，对应 Go `internal/networkrules/rulestore.go`。
//!
//! 三路存储（与 Go 一致）：
//! - 前缀树 [`TreeBuilder`]/[`Tree`]：可被 token 化表达的模式（绝大多数规则）；
//! - `generic`：空模式（如纯 `$document` 规则）；
//! - `regexp`：`/…/` 形态，按装载序遍历并逐条正则匹配。
//!
//! `Get` 的返回顺序＝generic → tree → regexp（Go `rulestore.go:60-80` 的顺序）。
//! 另维护一份装载序全量列表 `all`：`zen_core::ruletree::Tree` 只提供 insert/get/
//! compact/prune_values，没有遍历接口，而 badfilter 与覆盖去重需要全量扫描
//! （Go 用 actionIdx/tokenIndex 加速，本移植按 P1 从简）。
//!
//! # W1：可变构建态 + 冻结态（2026-12-10）
//!
//! 旧实现每条规则读取路径上都有 4 把读写锁（generic/regexp/all/seen），配合前缀树
//! 的全局互斥锁，一次请求要几十次加解锁。现拆成两型：
//!
//! - [`RuleStore`]：装载期可变（`insert`/`retain`/`compact` 全要 `&mut self`），**无内部同步**；
//! - [`FrozenRuleStore`]：冻结后只读（`&self`），内部是只读切片 + 冻结树，**无锁字段**。
//!
//! `freeze()` 丢弃 `seen` 集合（只用于装载期去重，冻结后无用，顺带省内存）。
//! 静态护栏见 [`tests::store_source_contains_no_locks`]。

use std::sync::Arc;

use zen_core::ruletree::{IdentityTreeScratch, Tree, TreeBuilder, TreeStats};
use zen_core::types::{ReqInfo, ResInfo};

use crate::exception::ExceptionRule;
use crate::rule::{ReqCtx, Rule, RuleHandle};

/// 2026-12-16 `$cookie` 精确名索引的可索引规则上限：超过即回退旧全扫（防病态配置让
/// HashMap 装载/查询成本高于线性扫描；Go `actionindex.go` 亦有容量上限约束）。
const COOKIE_INDEX_MAX_RULES: usize = 4096;

/// 存储层需要的规则能力（`Rule` 与 `ExceptionRule` 各一份实现）。
/// `primary_store` 区间四段计时/计分配（仅 `cfg(test)` 编译，供探针打印）。
///
/// 分段口径：
/// 1. `bucket`：桶候选装配（`cand` 的 extend/sort/dedup）；
/// 2. `generic`：桶内 `prefilter` 循环（含 `out` 的 push/clone）；
/// 3. `tree`：`tree.get` 遍历＋去重＋`matches_url`；
/// 4. `regexp`：正则段（字面量预筛＋prefilter＋`is_match`）。
///
/// 每段同时累计纳秒与分配次数（分配来自 `crate::networkrules::fastpath_probe::alloc_peek()`）。
#[cfg(test)]
pub(crate) mod store_seg {
    use std::sync::atomic::{AtomicU64, Ordering};

    /// 四段：0=bucket、1=generic、2=tree、3=regexp。
    pub(crate) static NS: [AtomicU64; 4] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    pub(crate) static ALLOCS: [AtomicU64; 4] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    /// `get_filtered*` 调用次数。
    pub(crate) static REQS: AtomicU64 = AtomicU64::new(0);
    /// 正则段实际求值次数：0＝非 fancy、1＝fancy（`FLAG_REGEX_FALLBACK`）。
    pub(crate) static RE_EVALS: [AtomicU64; 2] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    /// 树段原始条目数（`tree.get(url)` 迭代到的项，`prefilter` 之前）。
    ///
    /// 2026-12-11 归因用：回答"每请求 1,666 条候选从哪来"——先看树直接吐出多少条
    /// （`networkrules.rs` 的 finish 回收计数在同一批输出里对照）。
    pub(crate) static TREE_ITEMS: AtomicU64 = AtomicU64::new(0);

    // ── v2 细粒度（2026-12-12 候选画像：把 508.5µs 拆到函数级）─────────────────
    //
    // 目的：把「树段」再拆成 `tree.get`（纯遍历）与逐条判定（prefilter/去重/glob），
    // 把正则段再拆成 eval 与字面量扫描；同时给出每段的调用次数，供「次数 × 单价比」。
    // 全部只加计数器/计时器，不改判定：`note2`/`bump` 只写原子量。

    /// 子段纳秒：0=tree.get（纯遍历），1=tree 内层循环（prefilter+去重+glob），
    /// 2=正则 eval（不含字面量扫描与 prefilter）。
    pub(crate) static NS2: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    pub(crate) const TREE_GET: usize = 0;
    pub(crate) const TREE_LOOP: usize = 1;
    pub(crate) const RE_EVAL: usize = 2;

    /// 树段内「去重键已存在」次数（`seen.insert` 返回 false）。
    pub(crate) static TREE_DEDUP_SKIPS: AtomicU64 = AtomicU64::new(0);
    /// 树段内真正调用 `matches_url` 的次数与命中数。
    pub(crate) static TREE_MATCH_CALLS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static TREE_MATCH_HITS: AtomicU64 = AtomicU64::new(0);

    /// 正则槽总数（每次 `fill_tree_and_regexp` 累加 `regexp.len()`）。
    pub(crate) static RE_SLOTS: AtomicU64 = AtomicU64::new(0);
    /// 正则段：字面量预筛淘汰数 / 通过数 / 通过后被 prefilter 淘汰数 / 命中数。
    pub(crate) static RE_LIT_REJECTS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static RE_LIT_PASSES: AtomicU64 = AtomicU64::new(0);
    pub(crate) static RE_PF_REJECTS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static RE_HITS: AtomicU64 = AtomicU64::new(0);
    /// 正则段 eval 次数（与 `RE_EVAL` 纳秒同口径，用于算单次 eval 代价）。
    pub(crate) static RE_EVAL_CALLS: AtomicU64 = AtomicU64::new(0);
    /// fancy 正则 eval 的纳秒小计（与 `RE_EVALS[1]` 同口径，用于算 fancy 单次代价）。
    pub(crate) static RE_EVAL_FANCY_NS: AtomicU64 = AtomicU64::new(0);

    /// generic 段每请求候选条目数（2026-12-12 候选画像：generic 池是否被全量扫）。
    ///
    /// 只记录、不参与判定；由 `get_filtered_hosts` 在循环外用一次 `fetch_add` 累加
    /// （循环内每候选一次原子写会污染计时口径）。
    pub(crate) static GENERIC_CANDS: AtomicU64 = AtomicU64::new(0);

    #[inline]
    pub(crate) fn note2(idx: usize, ns: u64) {
        NS2[idx].fetch_add(ns, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn bump(stat: &AtomicU64) {
        stat.fetch_add(1, Ordering::Relaxed);
    }

    /// v2 细粒度快照：探针在每段前后各取一次，用 `delta_from` 得到该段增量。
    #[derive(Clone, Copy, Default)]
    pub(crate) struct Fine {
        pub(crate) tree_get_ns: u64,
        pub(crate) tree_loop_ns: u64,
        pub(crate) re_eval_ns: u64,
        pub(crate) re_eval_fancy_ns: u64,
        pub(crate) tree_dedup_skips: u64,
        pub(crate) tree_match_calls: u64,
        pub(crate) tree_match_hits: u64,
        pub(crate) re_slots: u64,
        pub(crate) re_lit_rejects: u64,
        pub(crate) re_lit_passes: u64,
        pub(crate) re_pf_rejects: u64,
        pub(crate) re_hits: u64,
        pub(crate) re_eval_calls: u64,
    }

    impl Fine {
        pub(crate) fn now() -> Self {
            Self {
                tree_get_ns: NS2[TREE_GET].load(Ordering::Relaxed),
                tree_loop_ns: NS2[TREE_LOOP].load(Ordering::Relaxed),
                re_eval_ns: NS2[RE_EVAL].load(Ordering::Relaxed),
                re_eval_fancy_ns: RE_EVAL_FANCY_NS.load(Ordering::Relaxed),
                tree_dedup_skips: TREE_DEDUP_SKIPS.load(Ordering::Relaxed),
                tree_match_calls: TREE_MATCH_CALLS.load(Ordering::Relaxed),
                tree_match_hits: TREE_MATCH_HITS.load(Ordering::Relaxed),
                re_slots: RE_SLOTS.load(Ordering::Relaxed),
                re_lit_rejects: RE_LIT_REJECTS.load(Ordering::Relaxed),
                re_lit_passes: RE_LIT_PASSES.load(Ordering::Relaxed),
                re_pf_rejects: RE_PF_REJECTS.load(Ordering::Relaxed),
                re_hits: RE_HITS.load(Ordering::Relaxed),
                re_eval_calls: RE_EVAL_CALLS.load(Ordering::Relaxed),
            }
        }

        /// `self - older`（逐字段饱和减，避免计数器在不同 pass 间回绕）。
        pub(crate) fn delta_from(&self, older: &Fine) -> Fine {
            Fine {
                tree_get_ns: self.tree_get_ns.saturating_sub(older.tree_get_ns),
                tree_loop_ns: self.tree_loop_ns.saturating_sub(older.tree_loop_ns),
                re_eval_ns: self.re_eval_ns.saturating_sub(older.re_eval_ns),
                re_eval_fancy_ns: self
                    .re_eval_fancy_ns
                    .saturating_sub(older.re_eval_fancy_ns),
                tree_dedup_skips: self
                    .tree_dedup_skips
                    .saturating_sub(older.tree_dedup_skips),
                tree_match_calls: self
                    .tree_match_calls
                    .saturating_sub(older.tree_match_calls),
                tree_match_hits: self.tree_match_hits.saturating_sub(older.tree_match_hits),
                re_slots: self.re_slots.saturating_sub(older.re_slots),
                re_lit_rejects: self.re_lit_rejects.saturating_sub(older.re_lit_rejects),
                re_lit_passes: self.re_lit_passes.saturating_sub(older.re_lit_passes),
                re_pf_rejects: self.re_pf_rejects.saturating_sub(older.re_pf_rejects),
                re_hits: self.re_hits.saturating_sub(older.re_hits),
                re_eval_calls: self.re_eval_calls.saturating_sub(older.re_eval_calls),
            }
        }

        /// 累加另一段增量（探针按段收集后汇总）。
        pub(crate) fn add_from(&mut self, other: &Fine) {
            self.tree_get_ns += other.tree_get_ns;
            self.tree_loop_ns += other.tree_loop_ns;
            self.re_eval_ns += other.re_eval_ns;
            self.re_eval_fancy_ns += other.re_eval_fancy_ns;
            self.tree_dedup_skips += other.tree_dedup_skips;
            self.tree_match_calls += other.tree_match_calls;
            self.tree_match_hits += other.tree_match_hits;
            self.re_slots += other.re_slots;
            self.re_lit_rejects += other.re_lit_rejects;
            self.re_lit_passes += other.re_lit_passes;
            self.re_pf_rejects += other.re_pf_rejects;
            self.re_hits += other.re_hits;
            self.re_eval_calls += other.re_eval_calls;
        }
    }

    pub(crate) const BUCKET: usize = 0;
    pub(crate) const GENERIC: usize = 1;
    pub(crate) const TREE: usize = 2;
    pub(crate) const REGEXP: usize = 3;

    pub(crate) fn note(idx: usize, ns: u64, allocs: u64) {
        NS[idx].fetch_add(ns, Ordering::Relaxed);
        ALLOCS[idx].fetch_add(allocs, Ordering::Relaxed);
    }

    pub(crate) fn count_eval(is_fancy: bool) {
        RE_EVALS[usize::from(is_fancy)].fetch_add(1, Ordering::Relaxed);
    }

    /// 树段每迭代一个原始条目记一次。
    pub(crate) fn count_tree_item() {
        TREE_ITEMS.fetch_add(1, Ordering::Relaxed);
    }

    /// 树段原始条目总数。
    pub(crate) fn tree_items() -> u64 {
        TREE_ITEMS.load(Ordering::Relaxed)
    }

    /// 返回 `[(ns, allocs); 4]` 与请求数。
    pub(crate) fn snapshot() -> ([(u64, u64); 4], u64) {
        let mut out = [(0u64, 0u64); 4];
        for i in 0..4 {
            out[i] = (
                NS[i].load(Ordering::Relaxed),
                ALLOCS[i].load(Ordering::Relaxed),
            );
        }
        (out, REQS.load(Ordering::Relaxed))
    }

    /// `(非 fancy 求值数, fancy 求值数)`。
    pub(crate) fn eval_counts() -> (u64, u64) {
        (
            RE_EVALS[0].load(Ordering::Relaxed),
            RE_EVALS[1].load(Ordering::Relaxed),
        )
    }
}

pub trait PatternedRule: Clone + Eq + std::hash::Hash + Send + Sync + 'static {
    /// 请求内去重用的身份键。
    ///
    /// 旧实现用 `HashSet<T>`，其哈希走 `T` 的 `Hash`——对 `RuleHandle` 即**规则全文**
    /// （`rule.rs:1041` 的 `impl Hash for Rule`），每请求 `O(候选数 × 规则长度)`。
    /// 这里改成只比身份（`Arc::as_ptr`）：同一规则的所有克隆共享同一指针，
    /// 装载期 `seen`/跨列表去重已保证"同内容规则只有一份"，故集合语义不变而代价降到 `O(1)`。
    fn dedup_key(&self) -> usize;

    /// 树收集用的身份键缓冲（结果 / 临时 / 去重集三块），跨请求复用。
    ///
    /// 生产两型各持一份 `thread_local!`（见 [`RuleStore`] 的实现），请求路径零分配；
    /// 默认实现每次新建，只占 `zero_item_start` 之外的诊断路径与测试 mock 使用。
    /// 缓冲内容跨请求复用是安全的：每次 `Tree::get_into_identity` 都会先清空三块。
    fn with_identity_scratch<R>(f: impl FnOnce(&mut IdentityTreeScratch<Self>) -> R) -> R
    where
        Self: Sized,
    {
        let mut scratch = IdentityTreeScratch::<Self>::new();
        let result = f(&mut scratch);
        scratch.trim();
        result
    }

    /// 匹配模式（不含修饰符）。
    fn pattern(&self) -> &str;
    /// 模式是否匹配 URL。
    fn matches_url(&self, url: &str) -> bool;
    /// 请求侧廉价预筛：返回 false ⇒ 该规则不可能命中此请求（默认 true＝不预筛）。
    ///
    /// 存储层在昂贵匹配（`/正则/` 求值）**之前**调用它，见 `get_filtered`。
    /// 2026-12-10 B2：入参从 `&ReqInfo` 换成每请求构建一次的 [`ReqCtx`]，
    /// 使 `$domain` / `$third-party` 等条件不必"每规则一次"重解析请求头。
    fn prefilter_req(&self, _ctx: &ReqCtx<'_>) -> bool {
        true
    }
    /// 响应侧廉价预筛：返回 false ⇒ 该规则不可能命中此响应（默认 true＝不预筛）。
    fn prefilter_res(&self, _req: Option<&ReqCtx<'_>>, _res: &ResInfo) -> bool {
        true
    }

    /// `$domain` 正向条目能否作为分片键：`(kind, key)`，kind 0=域名后缀、1=TLD 标签。
    ///
    /// 返回 `false` ⇒ 本条规则不可分片（无 `$domain`／只有否定项／含正向正则项），
    /// 冻结期放进 `generic_always` 桶，按原样全扫。
    /// **语义安全前提**：分片只是把"不可能命中"的规则提前排除，判定仍由 `prefilter` 复核，
    /// 因此分片键必须是"命中集合"的**超集**来源（见 `FrozenRuleStore::get_filtered_hosts`）。
    fn domain_bucket_keys(&self, _out: &mut Vec<(u8, String)>) -> bool {
        false
    }

    /// 2026-12-12 `$removeparam` 参数名反查键（`true` ＋ `out` 非空⇒ 可按 query 参数名直达候选）。
    ///
    /// 只对**"模式 match-all（空或 `*`）＋ 无动作修饰符 ＋ 全部查询修饰符都是 Exact
    /// `$removeparam`"**的规则返回 `true`：这类规则的"能否改动"完全由
    /// `Rule::may_modify_req` 决定，而后者对 Exact 形态等价于"存在某个 query 段，其
    /// 名字部分（首个 `=` 之前，参数名不含 `=` 时）恰好等于参数名"
    /// （`modifier/removeparam.rs:131-143` 的 `may_modify` ＋ `segment_dropped`）。
    /// 因此按参数名建反向索引得到的是候选**超集**，漏取不可能、多取由 `prefilter` 复核，
    /// 结果集不变（拆分安全性同 [`Self::domain_bucket_keys`]）。
    /// 返回 `false` ⇒ 留在 `generic_always` 桶按原样全扫（保守）。
    fn removeparam_index_keys<'a>(&'a self, _out: &mut Vec<&'a str>) -> bool {
        false
    }

    /// 2026-12-16 `$cookie` 精确名反查键（Go `actionindex.go` 的 cookie 半）：
    /// `true` ＋ `out` 非空 ⇒ 该规则可按 cookie 名直达候选。
    ///
    /// 仅对**"模式 match-all（空或 `*`）＋ 无查询修饰符 ＋ 动作修饰符非空且全部是 Exact
    /// `$cookie=<name>`"**的规则返回 `true`（与 [`Self::removeparam_index_keys`] 同构）。
    /// 安全性：这类规则请求侧能改动 ⇔ 请求 `Cookie` 头出现同名 cookie（`Cookie::matches_name`
    /// 对 Exact 是精确比较）；响应侧能改写 ⇔ 响应 `Set-Cookie` 出现同名（`set_cookie_name` 同
    /// 口径）。故按名取候选是超集、漏取不可能，多取由完整 `prefilter` 复核。
    /// `$cookie` 混合了其它动作、带查询修饰符（如 `$cookie=a,removeparam=b`）、或 match-all
    /// 但不纯（generic/regexp cookie）的规则返回 `false`，留在扫描面恒评（保守）。
    fn cookie_index_keys<'a>(&'a self, _out: &mut Vec<&'a str>) -> bool {
        false
    }

    /// 2026-12-16：规则是否含任意 `$cookie` 动作（供冻结期把不可精确索引的 cookie 规则
    /// 归入 `cookie_any` 恒评面；仅与 [`Self::cookie_index_keys`] 配合使用）。
    fn has_cookie_action(&self) -> bool {
        false
    }

    /// 2026-12-17 响应路径优化：规则在响应侧是否还有 `$cookie` 以外的有效动作
    /// （`$redirect` 在 `modify_res` 里是 no-op，不算）。默认 false＝保持旧行为
    /// （不参与「无 Set-Cookie 响应跳过纯 cookie」的剪枝）。
    fn has_non_cookie_res_action(&self) -> bool {
        false
    }

    /// 该规则的正则是否走 fancy-regex 兜底（仅诊断用，默认 false）。
    fn is_fancy_regex(&self) -> bool {
        false
    }
}

impl PatternedRule for RuleHandle {
    fn dedup_key(&self) -> usize {
        std::sync::Arc::as_ptr(self) as usize
    }

    fn with_identity_scratch<R>(f: impl FnOnce(&mut IdentityTreeScratch<Self>) -> R) -> R {
        // 生产热路径：每线程一份、跨请求复用（三块缓冲一次分配、之后零分配）。
        // 线程本地 ⇒ 无需加锁；容量超限由 `trim()` 丢弃重建，保证长命线程内存有界。
        // 不可重入：`fill_tree_and_regexp` 的 prefilter / `matches_url` 都不回调存储层，
        // 同线程重复进入会撞 `RefCell` 借用（真出现即属调用链变更，应改为独立缓冲）。
        thread_local! {
            static TREE_SCRATCH: std::cell::RefCell<IdentityTreeScratch<RuleHandle>> =
                std::cell::RefCell::new(IdentityTreeScratch::new());
        }
        TREE_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let result = f(&mut scratch);
            scratch.trim();
            result
        })
    }

    fn is_fancy_regex(&self) -> bool {
        Rule::is_regex_fallback(self)
    }

    fn pattern(&self) -> &str {
        Rule::pattern(self)
    }

    fn removeparam_index_keys<'a>(&'a self, out: &mut Vec<&'a str>) -> bool {
        let pattern = Rule::pattern(self);
        if !(pattern.is_empty() || pattern == "*") || Rule::is_regex_fallback(self) {
            return false;
        }
        if !Rule::actions(self).is_empty() || Rule::queries(self).is_empty() {
            return false;
        }
        out.clear();
        for query in Rule::queries(self) {
            match query {
                crate::modifier::QueryModifier::RemoveParam(rp) => {
                    if rp.kind() != crate::modifier::removeparam::RemoveParamKind::Exact {
                        return false;
                    }
                    let param = rp.param();
                    if param.is_empty() || param.contains('=') || param.contains('&') {
                        return false;
                    }
                    out.push(param);
                }
            }
        }
        !out.is_empty()
    }

    fn cookie_index_keys<'a>(&'a self, out: &mut Vec<&'a str>) -> bool {
        let pattern = Rule::pattern(self);
        if !(pattern.is_empty() || pattern == "*") || Rule::is_regex_fallback(self) {
            return false;
        }
        let actions = Rule::actions(self);
        if actions.is_empty() || !Rule::queries(self).is_empty() {
            return false;
        }
        out.clear();
        for action in actions {
            match action {
                crate::modifier::Action::Cookie(cookie) => {
                    if cookie.kind() != crate::modifier::cookie::CookieKind::Exact
                        || cookie.name().is_empty()
                    {
                        return false;
                    }
                    out.push(cookie.name());
                }
                _ => return false,
            }
        }
        !out.is_empty()
    }

    fn has_cookie_action(&self) -> bool {
        Rule::actions(self)
            .iter()
            .any(|action| matches!(action, crate::modifier::Action::Cookie(_)))
    }

    fn has_non_cookie_res_action(&self) -> bool {
        Rule::has_non_cookie_res_action(self)
    }

    fn matches_url(&self, url: &str) -> bool {
        Rule::matches_url(self, url)
    }

    fn prefilter_req(&self, ctx: &ReqCtx<'_>) -> bool {
        Rule::prefilter_req_ctx(self, ctx)
    }

    fn prefilter_res(&self, req: Option<&ReqCtx<'_>>, res: &ResInfo) -> bool {
        Rule::prefilter_res_ctx(self, req, res)
    }

    fn domain_bucket_keys(&self, out: &mut Vec<(u8, String)>) -> bool {
        let Some(cond) = Rule::domain_condition(self) else {
            return false;
        };
        let crate::modifier::Condition::Domain(domain) = cond else {
            return false;
        };
        let mut bucketable = false;
        for entry in domain.entries() {
            if entry.is_negative() {
                continue;
            }
            match entry.kind() {
                crate::modifier::domain::DomainEntryKind::Regular(host) => {
                    out.push((0, host.to_ascii_lowercase()));
                    bucketable = true;
                }
                crate::modifier::domain::DomainEntryKind::Tld(tld) => {
                    out.push((1, tld.to_ascii_lowercase()));
                    bucketable = true;
                }
                // 正向正则项无法用桶表示；只要存在一条，整条规则进 always（保证不漏）。
                crate::modifier::domain::DomainEntryKind::Regexp(_) => {
                    out.clear();
                    return false;
                }
            }
        }
        // 只有否定项（`$domain=~a.com`）＝"除 a.com 外都匹配"，不可分片。
        bucketable
    }
}

impl PatternedRule for Arc<ExceptionRule> {
    fn dedup_key(&self) -> usize {
        std::sync::Arc::as_ptr(self) as usize
    }

    fn with_identity_scratch<R>(f: impl FnOnce(&mut IdentityTreeScratch<Self>) -> R) -> R {
        // 例外树与主树各持一份线程本地缓冲（类型不同 ⇒ 静态变量不同，互不串用）。
        thread_local! {
            static EXC_TREE_SCRATCH: std::cell::RefCell<IdentityTreeScratch<Arc<ExceptionRule>>> =
                std::cell::RefCell::new(IdentityTreeScratch::new());
        }
        EXC_TREE_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            let result = f(&mut scratch);
            scratch.trim();
            result
        })
    }

    fn pattern(&self) -> &str {
        self.rule.pattern()
    }

    fn matches_url(&self, url: &str) -> bool {
        ExceptionRule::matches_url(self, url)
    }

    fn prefilter_req(&self, ctx: &ReqCtx<'_>) -> bool {
        ExceptionRule::should_match_req_ctx(self, ctx)
    }

    fn prefilter_res(&self, req: Option<&ReqCtx<'_>>, res: &ResInfo) -> bool {
        ExceptionRule::should_match_res_with_req_ctx(self, req, res)
    }
}

#[cfg(test)]
impl FrozenRuleStore<RuleHandle> {
    /// 2026-12-12 候选画像：generic 池静态普查（回答"每请求 2,025 次 prefilter 从哪来"）。
    ///
    /// 返回：(generic 总数, always 分片数, always 中 match-all 数, always 中"仅查询修饰符"数,
    /// always 中"仅 Exact `$removeparam`"数, always 中带动作数, always 中带 And 条件数)。
    /// 只读、只用于画像（`#[cfg(test)]`，生产路径零调用）。
    pub(crate) fn generic_pool_census(&self) -> (usize, usize, usize, usize, usize, usize, usize) {
        let mut always = 0usize;
        let mut match_all = 0usize;
        let mut q_only = 0usize;
        let mut exact_rp = 0usize;
        let mut with_actions = 0usize;
        let mut with_conds = 0usize;
        for idx in self.generic_always.iter() {
            let rule = &self.generic[*idx as usize];
            always += 1;
            let pattern = rule.pattern();
            if pattern.is_empty() || pattern == "*" {
                match_all += 1;
            }
            let queries = rule.queries();
            let actions = rule.actions();
            if !queries.is_empty() && actions.is_empty() {
                q_only += 1;
            }
            if actions.is_empty()
                && !queries.is_empty()
                && queries.iter().all(|q| match q {
                    crate::modifier::QueryModifier::RemoveParam(rp) => {
                        rp.kind() == crate::modifier::removeparam::RemoveParamKind::Exact
                    }
                })
            {
                exact_rp += 1;
            }
            if !actions.is_empty() {
                with_actions += 1;
            }
            if !rule.conditions_and().is_empty() {
                with_conds += 1;
            }
        }
        (
            self.generic.len(),
            always,
            match_all,
            q_only,
            exact_rp,
            with_actions,
            with_conds,
        )
    }
}

/// 一条 `/正则/` 规则 ＋ 它的预筛字面量。
///
/// 为什么要预筛（2026-12-09 实测）：全库 940k 规则里正则规则按装载序**逐条**跑
/// `Regex::is_match`，一个被拦截请求要付 ~12ms CPU（命中 204 的 p50 延迟 14.3ms，
/// 空规则集时只要 1.7ms）。用"命中必然包含"的字面量先做一次 `contains` 过滤，
/// 绝大多数正则连编译好的自动机都不用进。
struct RegexSlot<T> {
    /// 命中 URL 必然包含的字面量（小写）；`None` ＝没有可提取的固定前缀，照常逐条评估。
    literal: Option<String>,
    item: T,
}

/// 从正则体里提取"命中 URL 必然包含"的字面量（纯性能优化，不参与判定）。
///
/// 只取**开头**的固定字符段：先跳过 `^`、`\b`、`\B`、`.*`、`.+` 这类零宽或可空前缀，
/// 再取最长 `[A-Za-z0-9_]` 连续段；若段后紧跟量词（`?`/`*`/`+`/`{`）说明最后一个字符
/// 可缺失，去掉它；剩余长度 < 4 或中途遇到正则元字符则返回 `None`。
///
/// 正确性论证：非锚定正则的每一次命中都在某个位置按字面逐字匹配这段前缀，所以命中
/// 文本必然包含该字面量（大小写用 URL 小写副本做包含判断，只会更宽松、不会误杀）。
fn extract_required_literal(body: &str) -> Option<String> {
    let mut rest = body;
    loop {
        if let Some(r) = rest.strip_prefix(".+") {
            rest = r;
            continue;
        }
        if let Some(r) = rest.strip_prefix(".*") {
            rest = r;
            continue;
        }
        if let Some(r) = rest.strip_prefix("\\b") {
            rest = r;
            continue;
        }
        if let Some(r) = rest.strip_prefix("\\B") {
            rest = r;
            continue;
        }
        if let Some(r) = rest.strip_prefix('^') {
            rest = r;
            continue;
        }
        break;
    }
    let mut end = 0;
    let mut next_char = '\0';
    for (i, ch) in rest.char_indices() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            end = i + ch.len_utf8();
        } else {
            next_char = ch;
            break;
        }
    }
    // 末尾字符被量词修饰（`https?`、`ab*`、`x{2}`）时它不是必需的，收紧一个字。
    if matches!(next_char, '?' | '*' | '+' | '{') && end > 0 {
        end -= 1;
    }
    if end < 4 {
        return None;
    }
    Some(rest[..end].to_ascii_lowercase())
}

/// 装载期可变的规则存储（本 crate 内部/测试用；`NetworkRules` 把它的写入面收在冻结之前）。
///
/// 与旧实现相比：所有写方法改成 `&mut self`，内部不再持有任何读写锁。
pub struct RuleStore<T: PatternedRule> {
    tree: TreeBuilder<T>,
    /// 空模式规则。
    generic: Vec<T>,
    /// `/正则/` 规则。
    regexp: Vec<RegexSlot<T>>,
    /// 装载序全量列表（遍历用）。
    all: Vec<T>,
    /// 已装载集合（完全相同文本在插入期去重）。
    seen: std::collections::HashSet<T>,
    /// 被插入期去重丢弃的重复条数。
    duplicates: usize,
    /// B（2026-12-16）：`seen` 是否落后于 `all`。
    ///
    /// 跨列表暂存区灌入时（`insert_prevalidated_unique`）规则已按 `dedup_key` 唯一，
    /// 跳过 `seen` 插入（省掉 85 万次 `Rule` 的 Hash/Eq 重算与哈希表扩容）；若此后
    /// 还有直接 `insert`（暂存区已落地，如装载中途被物化后再补规则），先按 `all`
    /// 重建 `seen`，语义与旧路径逐位一致（见 `rebuild_seen`）。
    seen_stale: bool,
    /// F（2026-12-16）：延迟到 `freeze()` 摊平时执行的"保留谓词"。
    ///
    /// `retain_by_identity` 不再立刻全树 `prune_values`（1.24M 个盒装节点随机访存，
    /// 装载期 badfilter + 覆盖去重各一次）；谓词记在这里，由 [`Self::freeze`] 在
    /// `Arena::from_roots` 拷贝叶值时过滤。`all`/`generic`/`regexp` 仍立即收缩，
    /// 故 `len`/`collect_all`/`rule_views`/`insert` 所见与旧实现逐位一致；
    /// freeze 前的读取路径（`get_filtered`/`store_stats`）按同一谓词过滤/提前剪枝。
    tree_keep: Vec<Box<dyn Fn(&T) -> bool + Send + Sync>>,
    /// 1b-B（2026-12-16）：装载期"扁平"模式——跨列表暂存区启用时树不在插入期建，
    /// `insert*` 只入 `all`/`generic`/`regexp`；badfilter/coverage 的删除在列表上做完，
    /// 幸存者由 `freeze()`/`ensure_tree()` 按装载序一次建树（省掉被删规则的树插入与
    /// 逐叶过滤）。`flat=false` 后一切走 F 延迟剪枝原路径。
    flat: bool,
}

/// B/F 诊断计数：`rebuild_seen` 被触发的次数（`ZEN_SEEN_PROFILE=1` 时随 freeze 打印）。
///
/// 生产语料装载应恒为 0（暂存区灌入后不再直接 `insert`）；非 0 说明走了"publish 后
/// 追加"的低频路径，`seen` 重建保持了旧语义但会多一次 O(n) 扫描。
pub static SEEN_REBUILDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl<T: PatternedRule> Default for RuleStore<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// 规则模式入树前的统一校验（`RuleStore::insert` 与 W3 跨列表暂存区共用）。
///
/// `||` 只能出现在首位（域锚）：中间出现时 Go 的 patterntree 会**静默忽略**整条规则
/// （装载成功但永不命中），这里显式报错让上层计入 parse_error（`docs/RULE_MATRIX.md` A20）；
/// 正则模式豁免（`||` 可能是正则内容）。用 `match_indices` 而不是 `&pattern[1..]`：
/// 模式的第一个字符可能不是 1 字节（BOM `U+FEFF` = 3 字节），按字节切会 panic
/// （`docs/BUGS.md` BUG-10 实测崩溃）。空正则体（`//`）同样报错。
///
/// 2026-12-10 W3 跨列表去重引入：装载期走暂存区时绕过了 `RuleStore::insert`，
/// 若不在暂存入口复用同一份校验，非法模式会「装载成功但永不命中」。
/// 依据: crates/zen-rules/src/store.rs:198-206（校验原文）｜移除: 暂存区下线后并入 insert。
pub fn validate_pattern(pattern: &str) -> Result<(), String> {
    if !crate::parse::is_regexp_pattern(pattern)
        && pattern.match_indices("||").any(|(idx, _)| idx != 0)
    {
        return Err(format!("invalid pattern {pattern:?}: '||' must be at the start"));
    }
    if crate::parse::is_regexp_pattern(pattern)
        && crate::parse::regexp_pattern_body(pattern).is_empty()
    {
        return Err("empty regexp rule".to_string());
    }
    Ok(())
}

/// A2-full（2026-12-17）回退开关：`ZEN_POOL_BUILD=0` 强制走旧盒装树路径；未设或其他值启用。
/// 只认字面 `0` 关闭（无夹紧、无其他阈值；配置值缺席时取默认启用）。
fn pool_build_enabled() -> bool {
    !matches!(std::env::var("ZEN_POOL_BUILD"), Ok(ref v) if v == "0")
}

impl<T: PatternedRule> RuleStore<T> {
    pub fn new() -> Self {
        Self {
            tree: TreeBuilder::new(),
            generic: Vec::new(),
            regexp: Vec::new(),
            all: Vec::new(),
            seen: std::collections::HashSet::new(),
            duplicates: 0,
            seen_stale: false,
            tree_keep: Vec::new(),
            flat: false,
        }
    }

    /// 1b-B（2026-12-16）：装载期扁平模式（不随插入建树；freeze/ensure_tree 一次物化）。
    pub(crate) fn new_flat() -> Self {
        let mut store = Self::new();
        store.flat = true;
        store
    }

    /// Go: `ruleStore.Insert`（rulestore.go:30）：空模式进 generic，`/…/` 进 regexp，
    /// 其余进前缀树。
    ///
    /// 差异: 完全相同文本在插入期去重（Go 在树里允许重复，靠后续覆盖去重清理）。
    /// 依据: coveragededup.go:1-40「重复规则只影响内存不影响匹配」| 移除: 需要精确
    /// 还原 Go 的重复规则计数时去掉 `seen` 判重。
    pub fn insert(&mut self, item: T) -> Result<(), String> {
        // B（2026-12-16）：暂存区灌入的规则未写 `seen`；任何直接 insert 前先补齐，
        // 保持"与已发布规则去重、重复计数"旧语义。常规装载（暂存区路径）不触发。
        if self.seen_stale {
            self.rebuild_seen();
        }
        // 2026-12-10 装载侧性能（`docs/LOAD_PERF.md`）：旧实现每条规则先
        // `item.pattern().to_string()` 一次（全量 435k 条 ≈ 435k 次堆分配）。
        // 这里改为借用 `pattern`；真正需要 `&str` 又同时要移动 `item` 的树插入处，
        // 用一次 `T: Clone`（`RuleHandle` = `Arc`，只加引用计数）替代字符串分配。
        let pattern = item.pattern();
        validate_pattern(pattern)?;

        if !self.seen.insert(item.clone()) {
            self.duplicates += 1;
            return Ok(());
        }

        self.all.push(item.clone());

        if pattern.is_empty() {
            self.generic.push(item);
            return Ok(());
        }
        if crate::parse::is_regexp_pattern(pattern) {
            let body = crate::parse::regexp_pattern_body(pattern);
            let literal = extract_required_literal(body);
            self.regexp.push(RegexSlot { literal, item });
            return Ok(());
        }
        if self.flat {
            // 1b-B（2026-12-16）：flat 态不建树；规则已入 `all`，树由 freeze/ensure_tree 重建。
            return Ok(());
        }
        // W1 编译修正：`item.pattern()` 借用了 `item`，树插入又要移动它；沿用本函数
        // 上游注释里的口径——`T: Clone` 只加一次 `Arc` 引用计数，不分配字符串。
        let pattern = item.pattern();
        self.tree.insert(pattern, item.clone());
        Ok(())
    }

    /// B（2026-12-16）：供跨列表暂存区灌入使用——规则已通过 `validate_pattern`，
    /// 且与暂存区其它规则按 `dedup_key` 两两不同。
    ///
    /// 与 `insert` 的唯一差别：不重跑 `validate_pattern`、不写 `seen`（只把
    /// `seen_stale` 置真，后续直接 `insert` 时重建）。`all`/`generic`/`regexp`/树
    /// 的落点与顺序与 `insert` 逐行相同（`duplicates` 不变：暂存区唯一键在旧路径
    /// 下 `seen.insert` 也恒为真）。
    pub(crate) fn insert_prevalidated_unique(&mut self, item: T) {
        let pattern = item.pattern();
        debug_assert!(
            validate_pattern(pattern).is_ok(),
            "staged rule must have been validated before publish"
        );
        self.all.push(item.clone());
        if pattern.is_empty() {
            self.seen_stale = true;
            self.generic.push(item);
            return;
        }
        if crate::parse::is_regexp_pattern(pattern) {
            let body = crate::parse::regexp_pattern_body(pattern);
            let literal = extract_required_literal(body);
            self.seen_stale = true;
            self.regexp.push(RegexSlot { literal, item });
            return;
        }
        if self.flat {
            // 1b-B（2026-12-16）：暂存区灌入期不建树；`all`/`generic`/`regexp`/`seen_stale`
            // 落点与旧路径一致（树由 freeze/ensure_tree 按 `all` 重建）。
            self.seen_stale = true;
            return;
        }
        let pattern = item.pattern();
        self.tree.insert(pattern, item.clone());
        self.seen_stale = true;
    }

    /// B：按当前 `all` 重建 `seen`（只有"暂存区已灌入、之后又有直接 insert"的
    /// 低频路径会走到；生产装载在 publish 后不再插主规则，不触发）。
    fn rebuild_seen(&mut self) {
        SEEN_REBUILDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if std::env::var_os("ZEN_SEEN_PROFILE").is_some() {
            eprintln!("[rebuild_seen] all={}", self.all.len());
        }
        self.seen = self.all.iter().cloned().collect();
        self.seen_stale = false;
    }

    /// Go: `ruleStore.Get`（rulestore.go:52）：generic + tree + regexp，稳定去重。
    ///
    /// 不做请求侧预筛（只按 URL 匹配）；需要预筛的调用方用 [`RuleStore::get_filtered`]。
    pub fn get(&self, url: &str) -> Vec<T> {
        self.get_filtered(url, |_| true)
    }

    /// 带请求侧预筛的 `Get`：`prefilter` 先于昂贵匹配执行（语义见 [`FrozenRuleStore::get_filtered`]）。
    pub fn get_filtered<F>(&self, url: &str, prefilter: F) -> Vec<T>
    where
        F: Fn(&T) -> bool,
    {
        // 1b-B（2026-12-16）：flat 态树未物化；调用方必须先 `ensure_tree()`（装载期读入口
        // 已接好），否则早失败而非静默漏掉树规则。
        assert!(
            !self.flat,
            "RuleStore::get_filtered called while flat (tree deferred): call ensure_tree() first"
        );
        // 装载期的临时读取路径（与冻结态同一套判定顺序；这里直接复用只读实现思路）。
        // 热路径在冻结态上，这里是装载期/测试用；拷贝一次切片引用即可。
        let mut out: Vec<T> = Vec::new();
        let mut seen: std::collections::HashSet<T> = std::collections::HashSet::new();
        let mut url_lower: Option<String> = None;

        for item in self.generic.iter() {
            if prefilter(item) {
                out.push(item.clone());
            }
        }

        for item in self.tree.get(url) {
            // F（2026-12-16）：`retain_by_identity` 把树剪枝延迟到 freeze；freeze 之前
            // 树里仍留着已摘除的叶值（`active_exemptions` 等装载期读路径会经过这里）。
            // 用同一份保留谓词在读取结果上过滤，保证"`all` 里没有的规则查不到"。
            if !self.tree_keep.is_empty()
                && !self.tree_keep.iter().all(|keep| keep(&item))
            {
                continue;
            }
            if !prefilter(&item) {
                continue;
            }
            if seen.insert(item.clone()) && item.matches_url(url) {
                out.push(item);
            }
        }

        for slot in self.regexp.iter() {
            if let Some(literal) = &slot.literal {
                let hay = url_lower.get_or_insert_with(|| url.to_ascii_lowercase());
                if !hay.contains(literal.as_str()) {
                    continue;
                }
            }
            if !prefilter(&slot.item) {
                continue;
            }
            if slot.item.matches_url(url) {
                out.push(slot.item.clone());
            }
        }

        out
    }

    /// 保留满足条件的规则，返回被移除的条数（badfilter 与覆盖去重共用）。
    pub fn retain<F: Fn(&T) -> bool>(&mut self, keep: F) -> usize {
        if self.flat {
            // 1b-B（2026-12-16）：flat 态树不含被删项也无待剪枝；树将由幸存 `all` 重建，
            // 移除数 = `all` 减少量（与 F 的 retain_by_identity 口径一致）。
            let before = self.all.len();
            self.generic.retain(|item| keep(item));
            self.regexp.retain(|slot| keep(&slot.item));
            self.all.retain(|item| keep(item));
            self.seen.retain(|item| keep(item));
            return before - self.all.len();
        }
        let mut removed = self.tree.prune_values(|item| !keep(item));
        let before = self.generic.len();
        self.generic.retain(|item| keep(item));
        removed += before - self.generic.len();
        let before = self.regexp.len();
        self.regexp.retain(|slot| keep(&slot.item));
        removed += before - self.regexp.len();
        self.all.retain(|item| keep(item));
        self.seen.retain(|item| keep(item));
        removed
    }

    /// 保留满足条件的规则，返回被移除的条数——按**元素身份**判定（"保留这条吗？"）。
    ///
    /// 2026-12-10 装载侧性能（`docs/LOAD_PERF.md`）：badfilter 与覆盖去重的 `retain` 要遍历
    /// 五个集合（≈125 万次判定）。用文本判（`rule.raw()` / `item.pattern()`）时每次都解引用
    /// 到独立的 `Rule` 堆对象（随机访存，实测 badfilter 的 retain 一段就占 211ms）。
    /// 身份判定把谓词退化成一次"指针值 → 小集合"查表：`identity` 由调用方提供
    /// （`Arc::as_ptr`），树/列表/`seen` 里的克隆共享同一 `Arc` 指针，所以身份跨集合一致。
    ///
    /// 语义约束：`identity` 必须在同一 [`RuleStore`] 内对"同一条已装载规则的所有克隆"返回
    /// 相同的值，且对"不同的规则"返回不同的值；`keep` 只按身份决定去留。
    /// F（2026-12-16）：**树剪枝延迟到 freeze**。旧实现先 `tree.prune_values`（全树
    /// 1.24M 节点随机访存，实测 140ms/次，装载期两次）；这里改为：
    /// - `all`/`generic`/`regexp`/`seen` 立即 `retain`（判定与旧实现同源）；
    /// - 树值不动，把"保留谓词"压进 `tree_keep`，`freeze()` 摊平 arena 时逐叶值过滤；
    /// - 返回的移除数 = `all` 的减少量（`all` 恰是树+generic+regexp 的不相交并，
    ///   等于旧实现 `tree_pruned + generic_removed + regexp_removed`）。
    pub fn retain_by_identity<I, F>(&mut self, identity: I, keep: F) -> usize
    where
        I: Fn(&T) -> usize + Send + Sync + 'static,
        F: Fn(usize) -> bool + Send + Sync + 'static,
    {
        let all_before = self.all.len();
        self.all.retain(|item| keep(identity(item)));
        let removed = all_before - self.all.len();
        let before = self.generic.len();
        self.generic.retain(|item| keep(identity(item)));
        debug_assert!(before >= self.generic.len());
        let before = self.regexp.len();
        self.regexp.retain(|slot| keep(identity(&slot.item)));
        debug_assert!(before >= self.regexp.len());
        self.seen.retain(|item| keep(identity(item)));
        if self.flat {
            // 1b-B（2026-12-16）：flat 态树尚未物化（或已物化则不会回 flat）；幸存者留在
            // `all`，由 freeze/ensure_tree 按装载序重建，无需 `tree_keep` 谓词。
            return removed;
        }
        // 谓词按元素身份判：`identity` + `keep` 都只依赖值本身，跨集合一致。
        self.tree_keep
            .push(Box::new(move |item: &T| keep(identity(item))));
        removed
    }

    /// F（2026-12-16）：把延迟的树剪枝提前执行（仅装载期诊断读 `tree_stats` 需要
    /// 精确结构计数时调用；请求热路径不经过）。执行后 `tree_keep` 清空，`freeze()`
    /// 走普通路径；之后若再有 `retain_by_identity` 会重新记谓词。
    pub fn flush_pending_tree_prune(&mut self) {
        if self.flat {
            // 1b-B：flat 态无待剪枝（树由当前幸存 `all` 重建即等价于精确结构）。
            self.ensure_tree();
            return;
        }
        if self.tree_keep.is_empty() {
            return;
        }
        let keeps = std::mem::take(&mut self.tree_keep);
        let _ = self
            .tree
            .prune_values(|item| !keeps.iter().all(|keep| keep(item)));
    }

    /// Go: `ruleStore.Compact`（rulestore.go:96）：树收缩 + 列表收缩。
    pub fn compact(&mut self) {
        if self.flat {
            // 1b-B：树未物化，只收缩列表（树在 freeze 建完后摊平释放，不单独 compact）。
            self.generic.shrink_to_fit();
            self.regexp.shrink_to_fit();
            self.all.shrink_to_fit();
            return;
        }
        self.tree.compact();
        self.generic.shrink_to_fit();
        self.regexp.shrink_to_fit();
        self.all.shrink_to_fit();
    }

    /// 规则总数。
    pub fn len(&self) -> usize {
        self.all.len()
    }

    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    /// 全量快照（装载序）。
    pub fn collect_all(&self) -> Vec<T> {
        self.all.clone()
    }

    /// 1b-C（2026-12-16）：借用全量视图（装载序）——badfilter/coverage 扫描直接遍历，
    /// 省掉 `collect_all()` 的 865k `Arc` clone 与 `Vec` 分配（判定/顺序不变）。
    pub(crate) fn all_slice(&self) -> &[T] {
        &self.all
    }

    /// 取走"插入期去重丢弃"的计数（覆盖去重报告用）。
    pub fn take_duplicate_count(&mut self) -> usize {
        std::mem::take(&mut self.duplicates)
    }

    /// W3（2026-12-10）只读版本的重复计数（诊断/拆账用；不消耗计数，语义同
    /// `take_duplicate_count` 的当前值）。
    pub fn duplicate_count(&self) -> usize {
        self.duplicates
    }

    /// 前缀树结构统计（诊断用：判断树 vs 规则对象的内存构成）。
    pub fn tree_stats(&self) -> TreeStats {
        assert!(
            !self.flat,
            "RuleStore::tree_stats called while flat (tree deferred): call ensure_tree()/flush_pending_tree_prune() first"
        );
        self.tree.mem_stats()
    }

    /// 1b-B（2026-12-16）：把 flat 装载态的树按当前幸存 `all` 一次物化（装载序）。
    ///
    /// 语义 = F 的"先建全树、再按 `tree_keep` 延迟到 freeze 过滤"的最终叶值集合：
    /// - 只插非空、非 `/…/` 模式（与 `insert*` 落点一致；generic/regexp 不进树）；
    /// - `all` 只含幸存者且保持装载序，故叶值多重集/顺序与 F 过滤后相同；
    /// - 物化后 `flat=false`、`tree_keep` 为空，后续 `retain_by_identity`/`freeze`/
    ///   `get_filtered` 全走 F 原路径（冻结前读一次物化，行为等价）。
    ///
    /// 不在物化时 `tree.compact()`：树随即由 `freeze()` 摊平释放，省一次全树收缩；
    /// 峰值是否受影响见 `engine-arch` 峰值探针记录（如峰值升则在 `freeze()` 前加）。
    pub(crate) fn ensure_tree(&mut self) {
        if !self.flat {
            return;
        }
        let mut tree = TreeBuilder::<T>::new();
        for item in self.all.iter() {
            let pattern = item.pattern();
            if pattern.is_empty() || crate::parse::is_regexp_pattern(pattern) {
                continue;
            }
            tree.insert(pattern, item.clone());
        }
        self.tree = tree;
        self.flat = false;
    }

    /// 冻结成只读存储（零拷贝：树直接移动，列表转 `Box<[T]>`；`seen` 丢弃）。
    pub fn freeze(mut self) -> FrozenRuleStore<T> {
        // 1b-B（2026-12-16）：flat 装载态在冻结前物化一次树（按当前幸存 `all`）；
        // 此后 `flat=false`、`tree_keep` 空 → 走普通 `tree.freeze()`（无逐叶谓词）。
        // A2-full（2026-12-17）：flat 装载态且无逐叶过滤谓词（primary 常规路径）时，直接从
        // `all` 池化构建冻结 arena，跳过盒装树物化＋BFS 摊平；其余形态（`tree_keep` 非空、
        // 非 flat、`ZEN_POOL_BUILD=0`）保持旧路径。插入集合/顺序与 `ensure_tree` 一致：
        // 非空且非正则模式按 `all` 顺序插入。
        let pooled_tree = if self.flat && self.tree_keep.is_empty() && pool_build_enabled() {
            Some(zen_core::ruletree::build_tree_pooled(&self.all, |item| {
                let pattern = item.pattern();
                if pattern.is_empty() || crate::parse::is_regexp_pattern(pattern) {
                    None
                } else {
                    Some(pattern)
                }
            }))
        } else {
            None
        };
        if pooled_tree.is_none() {
            self.ensure_tree();
        }
        let RuleStore {
            tree,
            generic,
            regexp,
            all,
            seen: _seen,
            duplicates,
            seen_stale: _seen_stale,
            tree_keep,
            flat: _flat,
        } = self;
        if std::env::var_os("ZEN_SEEN_PROFILE").is_some() {
            eprintln!(
                "[freeze-store] all={} tree_keep={} seen_rebuilds={}",
                all.len(),
                tree_keep.len(),
                SEEN_REBUILDS.load(std::sync::atomic::Ordering::Relaxed)
            );
        }
        let tree = if let Some(pooled) = pooled_tree {
            pooled
        } else {
            if tree_keep.is_empty() {
                tree.freeze()
            } else {
                tree.freeze_filtered(move |item: &T| tree_keep.iter().all(|keep| keep(item)))
            }
        };
        let generic = generic.into_boxed_slice();
        let (generic_always, generic_by_suffix, generic_by_tld) = build_generic_index(&generic);
        // 2026-12-12：把"match-all＋纯 Exact `$removeparam`"的 generic 规则按参数名建反查表，
        // 请求期只按 query 里出现的参数名取候选（与 Go `actionindex.go` 的
        // `collectRemoveparamCandidates` 同构）。语料实测（corpus-app11）：generic_always
        // 1,664 条**全部**是 match-all，其中 1,103 条是纯 Exact `$removeparam`。
        // 2026-12-16：同一循环里再按 cookie 名拆一层（Go `actionindex.go` 的 cookie 半）：
        // - 纯 Exact `$cookie`（match-all、无查询修饰符、动作全是 `$cookie=<name>`）→
        //   `cookie_by_name`，请求/响应期按 Cookie/Set-Cookie 头里出现的名字取候选；
        // - 其余含 `$cookie` 动作的 generic_always 规则（generic/regexp `$cookie`、混合动作、
        //   带查询修饰符）→ `cookie_any` 恒评面（保守，仍走完整 prefilter）；
        // - 余下规则 → `always_rest`（原扫描面）。
        // `ZEN_COOKIE_INDEX=0` 关闭索引（等价旧行为，供 ON/OFF 对拍）；可索引规则超过
        // `COOKIE_INDEX_MAX_RULES` 时整体回退旧扫描面。
        let cookie_index_enabled = match std::env::var_os("ZEN_COOKIE_INDEX") {
            Some(v) => v != std::ffi::OsStr::new("0"),
            None => true,
        };
        let mut removeparam_by_param: std::collections::HashMap<Box<str>, Vec<u32>> =
            std::collections::HashMap::new();
        let mut cookie_by_name: std::collections::HashMap<Box<str>, Vec<u32>> =
            std::collections::HashMap::new();
        let mut cookie_any: Vec<u32> = Vec::new();
        let mut cookie_any_resp_non_cookie: Vec<u32> = Vec::new();
        let mut cookie_indexed: usize = 0;
        let mut cookie_over_limit = false;
        let mut always_rest: Vec<u32> = Vec::with_capacity(generic_always.len());
        let mut keys: Vec<&str> = Vec::new();
        for &idx in generic_always.iter() {
            keys.clear();
            if generic[idx as usize].removeparam_index_keys(&mut keys) {
                for key in keys.drain(..) {
                    removeparam_by_param.entry(key.into()).or_default().push(idx);
                }
            } else if cookie_index_enabled
                && !cookie_over_limit
                && generic[idx as usize].cookie_index_keys(&mut keys)
            {
                for key in keys.drain(..) {
                    cookie_by_name.entry(key.into()).or_default().push(idx);
                }
                cookie_indexed += 1;
                if cookie_indexed > COOKIE_INDEX_MAX_RULES {
                    cookie_over_limit = true;
                }
            } else if cookie_index_enabled && generic[idx as usize].has_cookie_action() {
                cookie_any.push(idx);
                if generic[idx as usize].has_non_cookie_res_action() {
                    cookie_any_resp_non_cookie.push(idx);
                }
            } else {
                always_rest.push(idx);
            }
        }
        if cookie_over_limit {
            // 回退说明（>4096）：大索引的装载/查询成本可能高于全扫，宁可退回旧行为。
            // 已建好的 removeparam_by_param 保留，仅重建扫描面。
            cookie_by_name.clear();
            cookie_any.clear();
            cookie_any_resp_non_cookie.clear();
            cookie_indexed = 0;
            always_rest.clear();
            for &idx in generic_always.iter() {
                keys.clear();
                if !generic[idx as usize].removeparam_index_keys(&mut keys) {
                    always_rest.push(idx);
                }
            }
        }
        FrozenRuleStore {
            tree,
            generic,
            regexp: regexp.into_boxed_slice(),
            all: all.into_boxed_slice(),
            duplicates,
            generic_always,
            generic_always_rest: always_rest.into_boxed_slice(),
            removeparam_by_param: removeparam_by_param
                .into_iter()
                .map(|(k, v)| (k, v.into_boxed_slice()))
                .collect(),
            cookie_by_name: cookie_by_name
                .into_iter()
                .map(|(k, v)| (k, v.into_boxed_slice()))
                .collect(),
            cookie_any: cookie_any.into_boxed_slice(),
            cookie_any_resp_non_cookie: cookie_any_resp_non_cookie.into_boxed_slice(),
            cookie_indexed,
            generic_by_suffix,
            generic_by_tld,
        }
    }
}

/// 冻结期构建 generic 分片索引（`$domain` 后缀桶 / TLD 桶 / always 桶）。
///
/// 桶内保存 `u32` 下标并**按装载序升序**，查询时合并后升序迭代 ⇒ 命中顺序与全扫完全一致。
fn build_generic_index<T: PatternedRule>(
    generic: &[T],
) -> (
    Box<[u32]>,
    std::collections::HashMap<Box<str>, Box<[u32]>>,
    std::collections::HashMap<Box<str>, Box<[u32]>>,
) {
    let mut always: Vec<u32> = Vec::new();
    let mut by_suffix: std::collections::HashMap<String, Vec<u32>> =
        std::collections::HashMap::new();
    let mut by_tld: std::collections::HashMap<String, Vec<u32>> = std::collections::HashMap::new();
    let mut keys: Vec<(u8, String)> = Vec::new();
    for (idx, item) in generic.iter().enumerate() {
        keys.clear();
        if !item.domain_bucket_keys(&mut keys) {
            always.push(idx as u32);
            continue;
        }
        for (kind, key) in keys.drain(..) {
            let map = if kind == 0 { &mut by_suffix } else { &mut by_tld };
            map.entry(key).or_default().push(idx as u32);
        }
    }
    let into_boxed = |m: std::collections::HashMap<String, Vec<u32>>| {
        m.into_iter()
            .map(|(k, v)| (k.into_boxed_str(), v.into_boxed_slice()))
            .collect()
    };
    (always.into_boxed_slice(), into_boxed(by_suffix), into_boxed(by_tld))
}

// --- W1-FROZEN-STORE-BEGIN：冻结态存储定义与只读实现，不得出现任何注入同步原语 ---

/// 冻结后的规则存储：只读、无锁。
///
/// 由 [`RuleStore::freeze`] 产生；`NetworkRules` 把它放进一次发布、之后只读的引擎快照里。
pub struct FrozenRuleStore<T: PatternedRule> {
    tree: Tree<T>,
    generic: Box<[T]>,
    regexp: Box<[RegexSlot<T>]>,
    all: Box<[T]>,
    duplicates: usize,
    /// `generic` 里不可分片的规则下标（无 `$domain`／仅否定／含正向正则）。
    generic_always: Box<[u32]>,
    /// `generic_always` 的请求期扫描面（剔除已进 `removeparam_by_param` 的下标）。
    generic_always_rest: Box<[u32]>,
    /// `$removeparam` 参数名 → `generic` 下标（match-all＋纯 Exact 形态）。
    ///
    /// 见 [`PatternedRule::removeparam_index_keys`]；请求期只按 query 里出现的参数名取候选。
    removeparam_by_param: std::collections::HashMap<Box<str>, Box<[u32]>>,
    /// 2026-12-16 `$cookie` 精确名 → `generic` 下标（match-all＋纯 Exact `$cookie` 动作）。
    /// 候选超集，命中仍由完整 prefilter 复核；见 [`PatternedRule::cookie_index_keys`]。
    cookie_by_name: std::collections::HashMap<Box<str>, Box<[u32]>>,
    /// 2026-12-16：不可精确索引的 `$cookie` 规则（generic/regexp/混合动作/带查询修饰符）
    /// 恒评面；原在 `generic_always_rest` 中。
    cookie_any: Box<[u32]>,
    /// 2026-12-17 响应路径优化：`cookie_any` 中除 `$cookie`/`$redirect` 外仍有其它响应
    /// 动作的规则（混合动作）。无 `Set-Cookie` 时纯 cookie 规则必为 no-op，只恒评本批。
    cookie_any_resp_non_cookie: Box<[u32]>,
    /// 2026-12-16：已进 `cookie_by_name` 的规则数（回退/关闭时为 0）。
    cookie_indexed: usize,
    /// `$domain=foo.com` 桶：键为域名原文（小写）。
    generic_by_suffix: std::collections::HashMap<Box<str>, Box<[u32]>>,
    /// `$domain=foo.*` 桶：键为 TLD 前一段（小写）。
    generic_by_tld: std::collections::HashMap<Box<str>, Box<[u32]>>,
}

impl<T: PatternedRule> FrozenRuleStore<T> {
    /// 2026-12-12 候选画像：正则段字面量预筛的独立微基准（`cfg(test)` 专用）。
    ///
    /// 对 `regexp` 全部槽位各做一次 `contains(literal)`（与生产同式），返回
    /// `(槽数, 带字面量的槽数, 扫描总纳秒, 字面量命中数)`。用于把"每 URL 的多次
    /// 求值"里被字面量挡掉与真正跑正则的比例、以及单次扫描单价分开。
    /// 小写化在计时区之外（生产每请求也只做一次）。
    #[cfg(test)]
    pub(crate) fn bench_regexp_literal_scan(&self, hay: &str) -> (usize, usize, u64, u64) {
        let lower = hay.to_ascii_lowercase();
        let mut with_lit = 0usize;
        let mut hits = 0u64;
        let t = std::time::Instant::now();
        for slot in self.regexp.iter() {
            if let Some(literal) = &slot.literal {
                with_lit += 1;
                if lower.contains(literal.as_str()) {
                    hits += 1;
                }
            }
        }
        (
            self.regexp.len(),
            with_lit,
            t.elapsed().as_nanos() as u64,
            hits,
        )
    }

    /// 2026-12-12 候选画像：干净测 `tree.get(url)`（一次计时器包整段，无逐元素噪声）。
    ///
    /// 返回 `(总纳秒, 总条目数)`；条目数用于算"每条目单价"，与 `tree_items/请求` 互校。
    #[cfg(test)]
    pub(crate) fn bench_tree_get(&self, urls: &[&str]) -> (u64, u64) {
        let mut items = 0u64;
        let t = std::time::Instant::now();
        for url in urls {
            let got = self.tree.get(url);
            items += got.len() as u64;
            std::hint::black_box(&got);
        }
        (t.elapsed().as_nanos() as u64, items)
    }

    /// 2026-12-12：树收集（与 `Tree::get` **同顺序同集合**），去重键＝`dedup_key()`。
    ///
    /// 生产路径已改走 [`Tree::get_into_identity`]（调用方复用三块缓冲，零分配）；
    /// 本函数保留为 `cfg(test)` 诊断/对照入口（`bench_tree_get_fast` 与 PASS I 的
    /// 顺序对拍），内部用一次性缓冲，**不代表生产分配口径**。
    #[cfg(test)]
    pub(crate) fn tree_get_ordered(
        &self,
        url: &str,
        out: &mut Vec<T>,
        seen: &mut std::collections::HashSet<usize>,
    ) {
        let mut scratch = IdentityTreeScratch::<T>::new();
        self.tree
            .get_into_identity(url, &mut scratch, |item| item.dedup_key());
        out.clear();
        out.extend(scratch.items().iter().cloned());
        seen.clear();
        seen.extend(out.iter().map(|item| item.dedup_key()));
    }

    /// 2026-12-12 候选画像：干净测身份键去重的树收集（对照 `bench_tree_get`）。
    #[cfg(test)]
    pub(crate) fn bench_tree_get_fast(&self, urls: &[&str]) -> (u64, u64) {
        let mut out: Vec<T> = Vec::new();
        let mut seen: std::collections::HashSet<usize> = std::collections::HashSet::new();
        let mut items = 0u64;
        let t = std::time::Instant::now();
        for url in urls {
            self.tree_get_ordered(url, &mut out, &mut seen);
            items += out.len() as u64;
            std::hint::black_box(&out);
        }
        (t.elapsed().as_nanos() as u64, items)
    }

    /// 带请求侧预筛的 `Get`：`prefilter` 先于昂贵匹配执行。
    ///
    /// `prefilter` 必须是"最终命中"的**必要**条件：不满足它的规则不可能命中该请求，
    /// 因此提前丢弃不改变结果集。它被安排在正则求值**之前**，杜绝
    /// "先跑 1–5KB 负向前瞻、再被 `$domain`/`$third-party` 否掉"的浪费
    /// （2026-12-09 实测：8 并发下每请求 9.068 条兜底命中全落在域名不覆盖的规则上，
    /// 见 `docs/PERF_RERUN.md` 候选 ② 与 `docs/PERF_OPT.md`）。
    ///
    /// 零锁：三个集合都是只读切片/冻结树。
    pub fn get_filtered<F>(&self, url: &str, prefilter: F) -> Vec<T>
    where
        F: Fn(&T) -> bool,
    {
        let mut out: Vec<T> = Vec::new();
        for item in self.generic.iter() {
            if prefilter(item) {
                out.push(item.clone());
            }
        }
        self.fill_tree_and_regexp(url, &mut out, &prefilter);
        out
    }

    /// 2026-12-16 请求侧 `$cookie` 反查：把请求 `Cookie` 头里出现的名字命中的 `generic` 下标
    /// 追加进 `out`（顺序未排序，由 [`Self::get_filtered_hosts_with_extra`] 统一排序去重）。
    /// 索引关闭/为空时零开销直接返回。
    pub fn request_cookie_candidates(&self, req: &ReqInfo, out: &mut Vec<u32>) {
        if self.cookie_by_name.is_empty() {
            return;
        }
        let mut names: Vec<&str> = Vec::new();
        crate::modifier::cookie::request_cookie_names(req, &mut names);
        for name in names {
            if let Some(bucket) = self.cookie_by_name.get(name) {
                out.extend_from_slice(bucket);
            }
        }
    }

    /// 2026-12-16 响应侧 `$cookie` 反查：遍历全部 `Set-Cookie` 行取名字，命中下标追加进 `out`。
    pub fn response_cookie_candidates(&self, res: &ResInfo, out: &mut Vec<u32>) {
        if self.cookie_by_name.is_empty() {
            return;
        }
        let mut names: Vec<&str> = Vec::new();
        crate::modifier::cookie::response_cookie_names(res, &mut names);
        for name in names {
            if let Some(bucket) = self.cookie_by_name.get(name) {
                out.extend_from_slice(bucket);
            }
        }
    }

    /// 2026-12-16 `$cookie` 索引画像（诊断/测试/基准用）：
    /// `(已索引规则数, 名字桶数, cookie_any 规则数, rest 规则数)`。
    pub fn cookie_index_census(&self) -> (usize, usize, usize, usize) {
        (
            self.cookie_indexed,
            self.cookie_by_name.len(),
            self.cookie_any.len(),
            self.generic_always_rest.len(),
        )
    }

    /// 带文档主机提示的 `get_filtered`：generic 段按 `$domain` 分片直达候选。
    ///
    /// `doc_host` 必须与 `$domain` 判定所用主机一致（`ReqCtx::request_domain_host`：
    /// 有 Referer 用 Referer 主机，否则目标主机）；传 `None` 时退化为全扫（语义不变）。
    ///
    /// 正确性：分片只用于**缩小候选**，prefilter 仍逐条复核，且候选按装载序升序迭代，
    /// 因此结果集与顺序与 `get_filtered` 完全一致（`REVERSE128` + parity 哈希验收）。
    pub fn get_filtered_hosts<F>(&self, url: &str, doc_host: Option<&str>, prefilter: F) -> Vec<T>
    where
        F: Fn(&T) -> bool,
    {
        self.get_filtered_hosts_with_extra(url, doc_host, prefilter, &[])
    }

    /// 2026-12-16 `$cookie` 名字反查版：同 [`Self::get_filtered_hosts`]，并把 `extra`
    /// （`cookie_by_name` 命中的 `generic` 下标）并入候选集。
    ///
    /// `extra` 在 `sort_unstable()+dedup()` 之前追加，因此候选仍按装载序升序、重复下标被
    /// 去重，`prefilter` 逐条复核 ⇒ 结果集与顺序同全扫（见 `cookie_index_keys` 的超集论证）。
    ///
    /// 集成预演（B05 隔离版，2026-12-16）：本分支基于 d610294（不含 B05），故无
    /// `target_host` 参数与 `generic_by_*_any` 目标域桶查询；若 B05 获批合入，需在此恢复
    /// `target_host` 参数、`let target = ...` 与 any 桶查询（见 final/INTEGRATION_NEXT_TOPOLOGY.md）。
    pub fn get_filtered_hosts_with_extra<F>(
        &self,
        url: &str,
        doc_host: Option<&str>,
        prefilter: F,
        extra: &[u32],
    ) -> Vec<T>
    where
        F: Fn(&T) -> bool,
    {
        self.get_filtered_hosts_inner(url, doc_host, prefilter, extra, true, true)
    }

    /// 2026-12-17 响应路径优化：响应侧（`modify_res_frozen`）专用候选查询。
    ///
    /// 返回的是 [`Self::get_filtered_hosts_with_extra`] 的**子集**（顺序保持），不是
    /// 完全相同的集合；仅跳过对响应不可能生效的候选（均由 prefilter 复核兜底，剪枝
    /// 只减多取）：
    /// - `removeparam_by_param` 桶只含「match-all＋无动作修饰符＋查询修饰符全为 Exact
    ///   removeparam」的规则（`removeparam_index_keys` 的判据）；`modify_res` 不看查询、
    ///   且 `may_modify_res()` 为 false ⇒ 即便进候选也会被 prefilter 拒绝。响应侧跳过
    ///   query 分段扫描。
    /// - `res_has_set_cookie == false` 时跳过 `cookie_any` 里的纯 cookie 规则（`actions`
    ///   为空或仅 `Cookie`/`Redirect`）：`Cookie::modify_res` 在无合法 `Set-Cookie` 行时
    ///   直接返回 false、`Redirect` 响应侧 no-op；因此**无 Set-Cookie 响应下本函数不会
    ///   返回这些纯 cookie 规则**（结果集比全量查询少它们）；唯一调用方
    ///   `finish_modify_res` 的响应语义不受影响（prefilter 的 `may_modify_res` 也未放宽）。
    ///   混合动作规则（`cookie_any_resp_non_cookie`）仍进候选。
    pub fn get_filtered_hosts_response<F>(
        &self,
        url: &str,
        doc_host: Option<&str>,
        prefilter: F,
        extra: &[u32],
        res_has_set_cookie: bool,
    ) -> Vec<T>
    where
        F: Fn(&T) -> bool,
    {
        self.get_filtered_hosts_inner(
            url,
            doc_host,
            prefilter,
            extra,
            false,
            res_has_set_cookie,
        )
    }

    fn get_filtered_hosts_inner<F>(
        &self,
        url: &str,
        doc_host: Option<&str>,
        prefilter: F,
        extra: &[u32],
        include_query_candidates: bool,
        include_all_cookie_any: bool,
    ) -> Vec<T>
    where
        F: Fn(&T) -> bool,
    {
        let Some(host) = doc_host else {
            return self.get_filtered(url, prefilter);
        };
        #[cfg(test)]
        let __seg_a0 = crate::networkrules::fastpath_probe::alloc_peek();
        #[cfg(test)]
        let __seg_t0 = std::time::Instant::now();
        let host = host.to_ascii_lowercase();
        let mut cand: Vec<u32> =
            Vec::with_capacity(self.generic_always_rest.len() + extra.len() + 64);
        cand.extend_from_slice(&self.generic_always_rest);
        // 2026-12-16 `$cookie`：恒评面（generic/regexp/混合/带查询修饰符的 cookie 规则）＋
        // 名字反查命中的精确 cookie 规则。二者与 `generic_always_rest` 的并集＝旧扫描面。
        if !self.cookie_any.is_empty() {
            if include_all_cookie_any {
                cand.extend_from_slice(&self.cookie_any);
            } else if !self.cookie_any_resp_non_cookie.is_empty() {
                cand.extend_from_slice(&self.cookie_any_resp_non_cookie);
            }
        }
        if !extra.is_empty() {
            cand.extend_from_slice(extra);
        }

        // 2026-12-12：match-all＋纯 Exact `$removeparam` 的 generic 规则按 query 参数名反查
        // （Go `actionindex.go` 的 `collectRemoveparamCandidates` 同构）。超集安全：这些规则
        // 若要改动本请求，必然存在某个 query 段的名字部分（首个 `=` 之前）等于参数名，
        // 故漏取不可能；多取（如 URL 里 `#fragment` 含 `&`）由 prefilter 复核，结果集不变。
        if include_query_candidates && !self.removeparam_by_param.is_empty() {
            if let Some((_, raw_query)) = url.split_once('?') {
                if !raw_query.is_empty() {
                    for segment in raw_query.split('&') {
                        if segment.is_empty() {
                            continue;
                        }
                        let name = match segment.find('=') {
                            Some(eq) => &segment[..eq],
                            None => segment,
                        };
                        if let Some(bucket) = self.removeparam_by_param.get(name) {
                            cand.extend_from_slice(bucket);
                        }
                    }
                }
            }
        }

        // 后缀桶：host 自身及其每一级父域（`a.b.com` → `a.b.com` / `b.com` / `com`）。
        // `DomainEntryKind::Regular(r)` 的匹配式是 `host == r || host.ends_with(".r")`，
        // 枚举父域正好覆盖这两种情形。
        let mut rest: &str = &host;
        loop {
            if let Some(bucket) = self.generic_by_suffix.get(rest) {
                cand.extend_from_slice(bucket);
            }
            match rest.find('.') {
                Some(pos) => rest = &rest[pos + 1..],
                None => break,
            }
        }

        // TLD 桶：`DomainEntryKind::Tld(t)` 用 eTLD+1 的第一段比较（domain.rs:235-241）。
        if let Some(suffix) = crate::modifier::domain::effective_tld_plus_one(&host) {
            if let Some(pos) = suffix.find('.') {
                if let Some(bucket) = self.generic_by_tld.get(&suffix[..pos]) {
                    cand.extend_from_slice(bucket);
                }
            }
        }

        cand.sort_unstable();
        cand.dedup();
        #[cfg(test)]
        {
            crate::store::store_seg::note(
                crate::store::store_seg::BUCKET,
                __seg_t0.elapsed().as_nanos() as u64,
                crate::networkrules::fastpath_probe::alloc_peek().saturating_sub(__seg_a0),
            );
        }
        #[cfg(test)]
        let __seg_a1 = crate::networkrules::fastpath_probe::alloc_peek();
        #[cfg(test)]
        let __seg_t1 = std::time::Instant::now();
        let mut out: Vec<T> = Vec::with_capacity(cand.len());
        #[cfg(test)]
        crate::store::store_seg::GENERIC_CANDS.fetch_add(
            cand.len() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        for idx in cand {
            let item = &self.generic[idx as usize];
            if prefilter(item) {
                out.push(item.clone());
            }
        }
        #[cfg(test)]
        {
            crate::store::store_seg::note(
                crate::store::store_seg::GENERIC,
                __seg_t1.elapsed().as_nanos() as u64,
                crate::networkrules::fastpath_probe::alloc_peek().saturating_sub(__seg_a1),
            );
            crate::store::store_seg::REQS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.fill_tree_and_regexp(url, &mut out, &prefilter);
        out
    }

    /// 树段 + 正则段（`get_filtered` / `get_filtered_hosts` 共用，保持结果顺序）。
    fn fill_tree_and_regexp<F>(&self, url: &str, out: &mut Vec<T>, prefilter: &F)
    where
        F: Fn(&T) -> bool,
    {
        // 正则预筛用的 URL 小写副本：每个请求只做一次（约 200 字节），
        // 换来的是绝大多数正则不需要进 `is_match`。
        let mut url_lower: Option<String> = None;

        #[cfg(test)]
        let __tree_a0 = crate::networkrules::fastpath_probe::alloc_peek();
        // 2026-12-12 候选画像主攻块：树收集走 core 身份键＋调用方缓冲
        // （`Tree::get_into_identity` → `Roots::get_into_by`：`Arc::as_ptr` 去重、
        // 无操作哈希器、临时缓冲跨遍历起点复用），顺序/集合与 `Tree::get` 逐位一致。
        T::with_identity_scratch(|scratch| {
            #[cfg(test)]
            let __tree_t0 = std::time::Instant::now();
            let skipped = self
                .tree
                .get_into_identity(url, scratch, |item| item.dedup_key());
            #[cfg(test)]
            let __tree_get_ns = __tree_t0.elapsed().as_nanos() as u64;
            #[cfg(test)]
            crate::store::store_seg::TREE_DEDUP_SKIPS.fetch_add(
                skipped as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
            #[cfg(not(test))]
            let _ = skipped;
            #[cfg(test)]
            let __tree_t1 = std::time::Instant::now();
            for item in scratch.items() {
                #[cfg(test)]
                crate::store::store_seg::count_tree_item();
                // 2026-12-16 顺序再次对调（实测驱动，两谓词都是纯函数 ⇒ 结果集与输出顺序不变）：
                // 树候选先跑 `prefilter`（请求条件裁剪），过条件的才进 `matches_url`（含模式
                // tokenize 分配与比较，探针实测 ~100ns/条）。
                // 依据：corpus-app11 5k full 探针——树候选 53.43 条/请求里全部通过 `matches_url`，
                // 但只有 0.36 条通过 prefilter，等于每请求白付 53 次 `matches_url`；旧语料
                // （docs/CAND_PROFILE.md：1,699 候选/请求、0.82 双关通过）下"先 matches_url"
                // 的前提已不成立。
                if !prefilter(item) {
                    continue;
                }
                #[cfg(test)]
                crate::store::store_seg::bump(&crate::store::store_seg::TREE_MATCH_CALLS);
                if !item.matches_url(url) {
                    continue;
                }
                #[cfg(test)]
                crate::store::store_seg::bump(&crate::store::store_seg::TREE_MATCH_HITS);
                out.push(item.clone());
            }
            #[cfg(test)]
            {
                crate::store::store_seg::note2(crate::store::store_seg::TREE_GET, __tree_get_ns);
                crate::store::store_seg::note2(
                    crate::store::store_seg::TREE_LOOP,
                    __tree_t1.elapsed().as_nanos() as u64,
                );
                crate::store::store_seg::note(
                    crate::store::store_seg::TREE,
                    __tree_t0.elapsed().as_nanos() as u64,
                    crate::networkrules::fastpath_probe::alloc_peek().saturating_sub(__tree_a0),
                );
            }
        });
        #[cfg(test)]
        let __re_a0 = crate::networkrules::fastpath_probe::alloc_peek();
        #[cfg(test)]
        let __re_t0 = std::time::Instant::now();

        for slot in self.regexp.iter() {
            #[cfg(test)]
            crate::store::store_seg::bump(&crate::store::store_seg::RE_SLOTS);
            if let Some(literal) = &slot.literal {
                let hay = url_lower.get_or_insert_with(|| url.to_ascii_lowercase());
                if !hay.contains(literal.as_str()) {
                    #[cfg(test)]
                    crate::store::store_seg::bump(&crate::store::store_seg::RE_LIT_REJECTS);
                    continue;
                }
                #[cfg(test)]
                crate::store::store_seg::bump(&crate::store::store_seg::RE_LIT_PASSES);
            }
            // 顺序：字面量预筛（最便宜）→ 请求条件预筛（廉价）→ 正则求值（昂贵）。
            if !prefilter(&slot.item) {
                #[cfg(test)]
                crate::store::store_seg::bump(&crate::store::store_seg::RE_PF_REJECTS);
                continue;
            }
            // 同上：regexp 集合内无重复，去掉多出来的那次哈希插入。
            #[cfg(test)]
            crate::store::store_seg::count_eval(slot.item.is_fancy_regex());
            #[cfg(test)]
            crate::store::store_seg::bump(&crate::store::store_seg::RE_EVAL_CALLS);
            #[cfg(test)]
            let __ev_t0 = std::time::Instant::now();
            let hit = slot.item.matches_url(url);
            #[cfg(test)]
            {
                let __ev_ns = __ev_t0.elapsed().as_nanos() as u64;
                crate::store::store_seg::note2(crate::store::store_seg::RE_EVAL, __ev_ns);
                if slot.item.is_fancy_regex() {
                    crate::store::store_seg::RE_EVAL_FANCY_NS
                        .fetch_add(__ev_ns, std::sync::atomic::Ordering::Relaxed);
                }
                if hit {
                    crate::store::store_seg::bump(&crate::store::store_seg::RE_HITS);
                }
            }
            if hit {
                out.push(slot.item.clone());
            }
        }
        #[cfg(test)]
        {
            crate::store::store_seg::note(
                crate::store::store_seg::REGEXP,
                __re_t0.elapsed().as_nanos() as u64,
                crate::networkrules::fastpath_probe::alloc_peek().saturating_sub(__re_a0),
            );
        }
    }

    /// 规则总数。
    pub fn len(&self) -> usize {
        self.all.len()
    }

    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    /// 全量快照（装载序）。
    pub fn collect_all(&self) -> Vec<T> {
        self.all.to_vec()
    }

    /// 插入期去重丢弃的条数（冻结时随快照带走，供诊断）。
    pub fn duplicate_count(&self) -> usize {
        self.duplicates
    }

    /// 前缀树结构统计（诊断用）。
    pub fn tree_stats(&self) -> TreeStats {
        self.tree.mem_stats()
    }

    /// 探针用：冻结树的主根（普通模式树）只读引用，永不为 `None`。
    ///
    /// 只读、无副作用、不进匹配路径；配合 zen-core `tree-probe` 的
    /// `probe::sample_addrs` 量节点地址分布。类型按本 store 的泛型参数 `T` 写。
    pub fn tree_root(&self) -> Option<&zen_core::ruletree::Node<T>> {
        Some(self.tree.root())
    }

    /// 探针用：冻结树本身（只读），用于按生产同序驱动 `Tree::get` 统计遍历成本。
    pub fn tree(&self) -> &Tree<T> {
        &self.tree
    }
}
// --- W1-FROZEN-STORE-END ---

#[cfg(test)]
mod literal_tests {
    use super::extract_required_literal;

    #[test]
    fn literal_prefix_is_extracted_from_plain_regex() {
        assert_eq!(
            extract_required_literal("doubleclick\\.net\\/ads").as_deref(),
            Some("doubleclick")
        );
        assert_eq!(
            extract_required_literal("^https?:\\/\\/ads\\.").as_deref(),
            Some("http")
        );
    }

    #[test]
    fn quantifier_on_last_char_is_not_required() {
        // `https?` 只保证 "http"：把可缺失的 's' 去掉（不能把 "https" 当必需）。
        assert_eq!(extract_required_literal("https?").as_deref(), Some("http"));
        assert_eq!(
            extract_required_literal("tracker?abc").as_deref(),
            Some("tracke")
        );
    }

    #[test]
    fn skippable_prefixes_are_skipped() {
        assert_eq!(
            extract_required_literal(".*advert").as_deref(),
            Some("advert")
        );
        assert_eq!(
            extract_required_literal("^https:\\/\\/static").as_deref(),
            Some("https")
        );
    }

    #[test]
    fn short_or_meta_leading_patterns_have_no_literal() {
        assert_eq!(extract_required_literal("a[0-9]bc"), None);
        assert_eq!(extract_required_literal("(?:foo|bar)").as_deref(), None);
        assert_eq!(extract_required_literal("\\d{4}").as_deref(), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 最小实现：只验证"插入期校验"，不参与匹配。
    #[derive(Clone, PartialEq, Eq, Hash)]
    struct Probe {
        pattern: String,
    }

    impl PatternedRule for Probe {
        fn dedup_key(&self) -> usize {
            self as *const Self as usize
        }

        fn pattern(&self) -> &str {
            &self.pattern
        }

        fn matches_url(&self, _url: &str) -> bool {
            false
        }
    }

    fn probe(pattern: &str) -> Probe {
        Probe {
            pattern: pattern.to_string(),
        }
    }

    /// BUG-10 回归：以前用 `&pattern[1..]` 检查中间的 `||`，模式首字符是多字节时
    /// （BOM `U+FEFF` = 3 字节）会在字符中间切片而 panic。
    #[test]
    fn insert_pattern_with_leading_bom_does_not_panic() {
        let mut store = RuleStore::<Probe>::new();
        let result = store.insert(probe("\u{feff}example.com^"));
        assert!(result.is_ok(), "带 BOM 的模式应可插入：{result:?}");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn insert_accepts_domain_anchor_at_start() {
        let mut store = RuleStore::<Probe>::new();
        assert!(store.insert(probe("||example.com^")).is_ok());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn insert_rejects_double_pipe_in_the_middle() {
        let mut store = RuleStore::<Probe>::new();
        let result = store.insert(probe("/path||other^"));
        assert!(result.is_err(), "中间的 || 必须报错（RULE_MATRIX A20）");
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn insert_regexp_pattern_exempt_from_double_pipe_rule() {
        let mut store = RuleStore::<Probe>::new();
        assert!(store.insert(probe("/a||b/")).is_ok());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn freeze_keeps_len_and_collect_all_order() {
        let mut store = RuleStore::<Probe>::new();
        for pattern in ["||a.test^", "/re/", "||b.test^"] {
            store.insert(probe(pattern)).expect("插入");
        }
        let before = store.collect_all();
        let frozen = store.freeze();
        assert_eq!(frozen.len(), 3);
        let after = frozen.collect_all();
        assert_eq!(
            before.iter().map(|p| p.pattern()).collect::<Vec<_>>(),
            after.iter().map(|p| p.pattern()).collect::<Vec<_>>(),
            "冻结不得改变装载序"
        );
    }

    /// W1 静态护栏：存储层源码（构建态 + 冻结态）不得出现任何注入同步原语。
    #[test]
    fn store_source_contains_no_locks() {
        const SRC: &str = include_str!("store.rs");
        // 自检规避：禁用词拆开再拼，避免本测试自身的源码把自己命中。
        let forbidden_types = [["Mu", "tex"].concat(), ["Rw", "Lock"].concat()];
        for pattern in &forbidden_types {
            assert!(
                !SRC.contains(pattern.as_str()),
                "存储层出现同步原语类型 {pattern:?}：W1 后不得再有锁"
            );
        }
        // 冻结态区间额外禁止锁方法调用（构建态本来也没有）。
        let begin = SRC
            .find("W1-FROZEN-STORE-BEGIN")
            .expect("缺少冻结态存储区间起始标记");
        let end = SRC
            .find("W1-FROZEN-STORE-END")
            .expect("缺少冻结态存储区间结束标记");
        let frozen = &SRC[begin..end];
        for pattern in [".lock(", ".read(", ".write("] {
            assert!(
                !frozen.contains(pattern),
                "冻结态存储区间出现同步调用 {pattern:?}"
            );
        }
    }
}

/// 验收项 ②：修饰符前置后，同一组请求的兜底正则求值次数必须显著下降。
#[cfg(test)]
mod prefilter_tests {
    use super::*;
    use crate::rule::Rule;
    use zen_core::types::ReqInfo;

    /// 构造 `count` 条"命中任意 URL"的兜底正则（负向前瞻 → fancy-regex），
    /// `$domain` 都不覆盖被测主机 127.0.0.1。旧顺序下每条规则每个请求都跑一次正则。
    fn store_with_fallback_rules(count: usize) -> RuleStore<RuleHandle> {
        crate::regex_fallback::set_override(Some(true));
        let mut store = RuleStore::<RuleHandle>::new();
        for i in 0..count {
            let text = format!("/^(?!.*(no-such-{i})).*$/$domain=example.com");
            let rule = Rule::parse(&text, None).expect("兜底正则应能编译");
            assert!(rule.is_regex_fallback(), "{text} 必须走 fancy-regex 兜底");
            store.insert(Arc::new(rule)).expect("规则应能插入");
        }
        store
    }

    #[test]
    fn prefilter_skips_fallback_regex_before_evaluation() {
        let _guard = crate::regex_fallback::eval_assert_lock();
        const RULES: usize = 6;
        const REQUESTS: usize = 20;
        let store = store_with_fallback_rules(RULES);
        let url = "http://127.0.0.1/ad/x.js";
        // 文档域＝127.0.0.1，不在 `$domain=example.com` 里：规则对请求"必不命中"。
        let req = ReqInfo::get(url);
        let ctx = ReqCtx::new(&req);

        // 旧顺序（无预筛）：每条兜底正则每个请求都求值一次。
        let before = crate::regex_fallback::evals();
        for _ in 0..REQUESTS {
            let _ = store.get(url);
        }
        let without_prefilter = crate::regex_fallback::evals() - before;
        assert_eq!(
            without_prefilter,
            (RULES * REQUESTS) as u64,
            "无预筛时每条兜底正则每个请求都要求值"
        );

        // 新顺序（预筛在前）：域名不覆盖 ⇒ 一次正则都不跑。
        let before = crate::regex_fallback::evals();
        for _ in 0..REQUESTS {
            let hits = store.get_filtered(url, |rule| rule.prefilter_req(&ctx));
            assert!(hits.is_empty(), "domain 不覆盖的规则不得进入结果集");
        }
        let with_prefilter = crate::regex_fallback::evals() - before;
        assert_eq!(
            with_prefilter, 0,
            "预筛必须在正则之前：{REQUESTS} 个请求的兜底求值次数应为 0，实际 {with_prefilter}"
        );

        crate::regex_fallback::set_override(None);
    }

    #[test]
    fn prefilter_keeps_matching_rules() {
        let _guard = crate::regex_fallback::eval_assert_lock();
        let store = store_with_fallback_rules(2);
        let url = "http://example.com/ad/x.js";
        let req = ReqInfo::get(url);
        let ctx = ReqCtx::new(&req);
        let hits = store.get_filtered(url, |rule| rule.prefilter_req(&ctx));
        assert_eq!(hits.len(), 2, "domain 覆盖时必须照常命中（预筛不得误杀）");
        crate::regex_fallback::set_override(None);
    }

    /// 冻结态与构建态对同一组请求必须给出同一结果（W1 语义等价的最小自证）。
    #[test]
    fn frozen_store_matches_builder_store() {
        let _guard = crate::regex_fallback::eval_assert_lock();
        let store = store_with_fallback_rules(2);
        let url = "http://example.com/ad/x.js";
        let req = ReqInfo::get(url);
        let ctx = ReqCtx::new(&req);
        let before: Vec<String> = store
            .get_filtered(url, |rule| rule.prefilter_req(&ctx))
            .iter()
            .map(|rule| rule.raw().to_string())
            .collect();
        let frozen = store.freeze();
        let after: Vec<String> = frozen
            .get_filtered(url, |rule| rule.prefilter_req(&ctx))
            .iter()
            .map(|rule| rule.raw().to_string())
            .collect();
        assert_eq!(before, after, "冻结前后的命中集合必须逐条一致");
        crate::regex_fallback::set_override(None);
    }
}

/// 正则段三问判别（不参与验收，仅诊断）：fancy 占比、每次求值分配、分组单位耗时。
///
/// 复跑：`$env:W1_BENCH_LISTS=...; $env:W1_BENCH_URLS=...; pwsh -NoProfile -File build.ps1 test -p zen-rules --release --lib -- --ignored --nocapture regexp_group_stats`
#[cfg(test)]
mod regexp_group_probe {
    use super::*;
    use crate::NetworkRules;
    use std::path::PathBuf;

    fn env_path(key: &str, default: PathBuf) -> PathBuf {
        match std::env::var_os(key) {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => default,
        }
    }

    #[test]
    #[ignore = "诊断用：需显式设置 W1_BENCH_LISTS/W1_BENCH_URLS"]
    fn regexp_group_stats() {
        let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.pop();
        root.pop();
        let dir = env_path(
            "W1_BENCH_LISTS",
            root.join("测试临时").join("bigcfg-20261210-0407").join("data").join("filters"),
        );
        let urls_path = env_path(
            "W1_BENCH_URLS",
            root.join("测试临时").join("ab_bench").join("corpus").join("urls.txt"),
        );
        let net = NetworkRules::new();
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map(|es| es.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect())
            .unwrap_or_default();
        files.sort();
        for path in &files {
            let text = String::from_utf8_lossy(&std::fs::read(path).expect("读语料失败")).to_string();
            let name = path.to_string_lossy();
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('!') || t.starts_with('[') {
                    continue;
                }
                let _ = net.parse_rule(t, Some(name.as_ref()));
            }
        }
        net.dedup();
        net.apply_badfilters();
        let snapshot = net.snapshot().expect("冻结失败");
        let slots = &snapshot.primary.regexp;
        let fancy_slots = slots.iter().filter(|s| s.item.is_regex_fallback()).count();
        let literal_slots = slots.iter().filter(|s| s.literal.is_some()).count();
        // 26 条 fancy 的逐条现场：是否有字面量预筛、原始规则文本（诊断用，不截断）。
        for (i, slot) in slots.iter().enumerate() {
            if !slot.item.is_regex_fallback() {
                continue;
            }
            println!(
                "FANCY_SLOT idx={i} literal={:?} raw={}",
                slot.literal,
                slot.item.raw()
            );
        }

        let limit: usize = std::env::var("W1_PROBE_LIMIT")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(2000);
        let urls: Vec<String> = std::fs::read_to_string(&urls_path)
            .expect("读 urls 失败")
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .take(limit)
            .collect();

        let bench = |want_fancy: bool| -> (u64, u128, u64) {
            let (mut evals, mut ns, mut allocs) = (0u64, 0u128, 0u64);
            for slot in slots.iter() {
                if slot.item.is_regex_fallback() != want_fancy {
                    continue;
                }
                for url in &urls {
                    let a0 = crate::networkrules::fastpath_probe::alloc_peek();
                    let t0 = std::time::Instant::now();
                    let _ = slot.item.matches_url(url);
                    ns += t0.elapsed().as_nanos();
                    allocs += crate::networkrules::fastpath_probe::alloc_peek().saturating_sub(a0);
                    evals += 1;
                }
            }
            (evals, ns, allocs)
        };
        let (nf_n, nf_ns, nf_al) = bench(false);
        let (f_n, f_ns, f_al) = bench(true);
        println!(
            "REGEXP_GROUP slots={} fancy_slots={} literal_slots={} urls={} | nonfancy_evals={} nonfancy_ns_per_eval={:.1} nonfancy_alloc_per_eval={:.3} | fancy_evals={} fancy_ns_per_eval={:.1} fancy_alloc_per_eval={:.3}",
            slots.len(),
            fancy_slots,
            literal_slots,
            urls.len(),
            nf_n,
            if nf_n > 0 { nf_ns as f64 / nf_n as f64 } else { 0.0 },
            if nf_n > 0 { nf_al as f64 / nf_n as f64 } else { 0.0 },
            f_n,
            if f_n > 0 { f_ns as f64 / f_n as f64 } else { 0.0 },
            if f_n > 0 { f_al as f64 / f_n as f64 } else { 0.0 },
        );
    }
}

/// 正则段"两段实测 + 残差"判别（不改变被测逻辑，仅在整段边界计时）。
///
/// 段定义：
/// 1. `literal`：444 槽的字面量 `contains`（无字面量的槽直接放行）；
/// 2. `eval`：通过字面量预筛的槽跑 `matches_url`；
/// 3. 残差 = store 实测的 `regexp_us` − 上述两段 − 4×`Instant` 开销 ⇒ 归为"槽骨架 + prefilter"。
///
/// 复跑：`$env:W1_BENCH_LISTS=...; $env:W1_BENCH_URLS=...; pwsh -NoProfile -File build.ps1 test -p zen-rules --release --lib -- --ignored --nocapture regexp_phase_split`
#[cfg(test)]
mod regexp_phase_probe {
    use super::*;
    use crate::NetworkRules;
    use std::path::PathBuf;

    fn env_path(key: &str, default: PathBuf) -> PathBuf {
        match std::env::var_os(key) {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => default,
        }
    }

    #[test]
    #[ignore = "诊断用：需显式设置 W1_BENCH_LISTS/W1_BENCH_URLS"]
    fn regexp_phase_split() {
        let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.pop();
        root.pop();
        let dir = env_path(
            "W1_BENCH_LISTS",
            root.join("测试临时").join("bigcfg-20261210-0407").join("data").join("filters"),
        );
        let urls_path = env_path(
            "W1_BENCH_URLS",
            root.join("测试临时").join("ab_bench").join("corpus").join("urls.txt"),
        );
        let net = NetworkRules::new();
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map(|es| es.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect())
            .unwrap_or_default();
        files.sort();
        for path in &files {
            let text = String::from_utf8_lossy(&std::fs::read(path).expect("读语料失败")).to_string();
            let name = path.to_string_lossy();
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('!') || t.starts_with('[') {
                    continue;
                }
                let _ = net.parse_rule(t, Some(name.as_ref()));
            }
        }
        net.dedup();
        net.apply_badfilters();
        let snapshot = net.snapshot().expect("冻结失败");
        let slots = &snapshot.primary.regexp;
        let urls: Vec<String> = std::fs::read_to_string(&urls_path)
            .expect("读 urls 失败")
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .take(2000)
            .collect();

        let mut lit_ns = 0u128;
        let mut eval_ns = 0u128;
        let mut lit_pass = 0u64;
        let mut none_slots = 0u64;
        for url in &urls {
            let hay = url.to_ascii_lowercase();
            let t0 = std::time::Instant::now();
            let mut pass: Vec<usize> = Vec::with_capacity(slots.len());
            for (i, slot) in slots.iter().enumerate() {
                match &slot.literal {
                    Some(lit) => {
                        if hay.contains(lit.as_str()) {
                            pass.push(i);
                        }
                    }
                    None => {
                        none_slots += 1;
                        pass.push(i);
                    }
                }
            }
            lit_ns += t0.elapsed().as_nanos();
            lit_pass += pass.len() as u64;
            let t1 = std::time::Instant::now();
            for &i in &pass {
                let _ = slots[i].item.matches_url(url);
            }
            eval_ns += t1.elapsed().as_nanos();
        }
        let n = urls.len() as f64;
        println!(
            "REGEXP_PHASE_SPLIT urls={} slots={} none_slots_per_req={:.1} | literal_ns_per_url={:.1} literal_pass_per_req={:.1} | eval_ns_per_url={:.1}",
            urls.len(),
            slots.len(),
            none_slots as f64 / n,
            lit_ns as f64 / n,
            lit_pass as f64 / n,
            eval_ns as f64 / n,
        );
    }
}
