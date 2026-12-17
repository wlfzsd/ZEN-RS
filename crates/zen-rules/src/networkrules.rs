//! 对外门面 `NetworkRules`，对应 Go `internal/networkrules/networkrules.go`。
//!
//! 职责：解析规则文本（含 hosts 行改写、`@@` 例外、`$badfilter` 收集）、维护主/例外
//! 两棵规则存储、按契约提供 `modify_req` / `modify_res` / `compact` /
//! `apply_badfilters` / `dedup` / `rule_count`。
//!
//! 与 Go 的差异：
//! 1. `$redirect` 是任务书要求、Go 源没有的修饰符（见 [`crate::modifier::redirect`]）；
//! 2. 解析错误带完整原文返回给调用方（Go `filter.go:152` 静默吞掉，lead 明确要求修）；
//! 3. badfilter 与覆盖去重按 P1 简化（见 [`crate::dedup`] 模块注释）；
//! 4. `$popup`/`~popup` 规则解析成功但永不命中（Go 侧整条丢弃并报
//!    `unknown modifier`），条数由 [`NetworkRules::inert_count`] 披露。

use std::collections::HashMap;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use zen_core::exemption::{is_document_dest, Exemption};
use zen_core::ruletree::TreeStats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_core::{ErrorKind, ZenError};

use crate::badfilter::BadfilterRegistry;
use crate::dedup::{coverage_dedup_store, coverage_info_ref, FnvBuild};
use crate::error::RuleError;
use crate::exception::ExceptionRule;
use crate::modifier::cookie::CookieBatch;
use crate::modifier::{Condition, Domain};
use crate::rule::{join_pattern_modifiers, ReqCtx, Rule, RuleHandle};
use crate::store::{FrozenRuleStore, RuleStore};
#[cfg(test)]
use crate::store::PatternedRule;
use crate::text_arena::{TextArena, TextArenaStats};

/// W1 取证用：builder 互斥锁的获取次数（仅测试构建；生产不编译这段计数）。
///
/// 冻结态读路径（`modify_req`/`modify_res`/`active_exemptions`/诊断读）必须一次都不碰它，
/// 单元测试 `w1_lock_tests::frozen_read_path_takes_no_builder_lock` 用本计数器断言增量 0。
#[cfg(test)]
pub(crate) static BUILDER_LOCK_ACQUIRES: AtomicUsize = AtomicUsize::new(0);

/// `modify_req` 的结果（契约 `ApplyReqResult`）。
#[derive(Debug, Clone, Default)]
pub struct ApplyReqResult {
    /// 实际生效的规则（装载序）。
    pub applied: Vec<RuleHandle>,
    /// 是否拦截该请求。
    pub should_block: bool,
    /// 要改写/跳转到的 URL（`$redirect` 目标或查询改写后的 URL）。
    pub redirect_url: Option<String>,
}

/// 命中规则 → `(来源列表名, 规则原文)`（请求详情面板「规则」区用）。
///
/// 2026-12-13（用户令）：详情卡要显示 `[列表名] 规则内容`，而命中路径原先只把规则原文
/// 带出去（`ApplyReqResult.applied` 是 `Vec<RuleHandle>`，来源在 `Rule::filter_names`）。
/// 跨列表去重合并后的规则可能来自多张列表，用 ` / ` 连接；拿不到来源时留空串（GUI 写「未知列表」）。
fn rule_source_of(rule: &Rule) -> zen_core::types::RuleSource {
    zen_core::types::RuleSource {
        list_name: rule.filter_names().join(" / "),
        rule: rule.raw().to_string(),
    }
}

/// 规则引擎门面。
///
/// # W1 结构（2026-12-10）：装载期可变 → 冻结 → 一次发布 → 请求期零锁
///
/// 旧实现把"主/例外存储 + badfilter 结算结果"直接挂在门面上，每个请求的读取路径要取
/// 1 把树互斥锁 + 每存储 4 把读写锁。现在拆成两层：
///
/// - [`BuildState`]：**只**在 finalize 之前可写（装载期独占），冻结点用 `take()` 收走；
/// - [`EngineSnapshot`]：冻结后由 [`EngineSnapshot::publish`] 一次发布，读路径经
///   `OnceLock::get()` 的一次原子 load 拿到 `&EngineSnapshot`，之后全程只读、
///   零锁零原子写（与 Go `internal/networkrules` 的读路径一致）。
///
/// 兼容：冻结之前的读取（测试/诊断/未 finalize 的引擎）走 builder 慢路径，语义与旧实现
/// 逐条相同；`finalize()` 里 `dedup()` 是冻结点，之后所有请求走冻结快路径。
pub struct NetworkRules {
    /// 装载期可变状态；冻结后为 `None`（此后不再触碰，读路径也不再取这把锁）。
    builder: Mutex<Option<BuildState>>,
    /// 一次发布的冻结快照。
    published: OnceLock<Arc<EngineSnapshot>>,
    /// 覆盖去重只允许执行一次（Go: `CAS` armed 语义）。
    dedup_done: AtomicBool,
    /// 惰性规则数（解析成功但永不命中，当前只有 `$popup`/`~popup`）。
    /// 装载期累加，供上层日志披露"解析成功但不会生效"的规则量。
    inert: AtomicUsize,
    /// 按扩展名兜底解析的重定向规则数（`chartbeat.js`→`noop.js` 这类资源名）。
    /// 装载期累加，供上层日志披露"有多少条走了扩展名降级"，不改变匹配语义。
    fallback_redirects: AtomicUsize,
    /// W3（2026-12-10）冻结时的去重四类拆账（lead 要求：跨列表折叠／列表内重复／覆盖去重／
    /// badfilter 禁用）。只读快照，`dedup()` 时写入一次；未冻结时为 `None`。
    dedup_breakdown: Mutex<Option<DedupBreakdown>>,
}

/// W3：`dedup()` 的四类"规则减少量"拆账快照（只读；`None` 表示尚未冻结）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DedupBreakdown {
    /// `$badfilter` 整条禁用在装载期摘除的规则数（`apply_badfilters()` 的返回值口径）。
    pub badfilter_disabled: usize,
    /// 同一列表内重复行（跨列表暂存区同列表合并 + `RuleStore` 插入期重复）。
    pub line_duplicate_merged: usize,
    /// 跨列表同文本折叠掉的实例数。
    pub cross_list_merged: usize,
    /// 覆盖去重摘除的规则数（`coverage_dedup_store` 两趟之和）。
    pub coverage_removed: usize,
}

impl DedupBreakdown {
    /// `dedup()` 返回值口径：列表内重复＋跨列表折叠＋覆盖去重（不含 badfilter 禁用）。
    pub fn removed_total(&self) -> usize {
        self.line_duplicate_merged + self.cross_list_merged + self.coverage_removed
    }
}

/// 装载期可变状态（只在 `builder` 锁内被独占访问）。冻结点把它整体 `take()` 走。
struct BuildState {
    /// 主规则存储。
    primary: RuleStore<RuleHandle>,
    /// 例外规则存储。
    exceptions: RuleStore<Arc<ExceptionRule>>,
    /// 收集到的 `$badfilter` 规则（解析期不建树）。
    badfilter_rules: Vec<RuleHandle>,
    /// 规则原文 arena（对齐 Go `textarena.go`；装载期 bump 分配、冻结后只读）。
    ///
    /// 2026-12-12：装 92 万条原文的小对象洪水就靠它消灭——`insert_primary` 在
    /// "确认这条规则要留下"时把原文搬进来（见 [`BuildState::insert_primary`]）。
    arena: Arc<TextArena>,
    /// badfilter 结算结果：整条禁用 + 域级部分禁用。
    disable: DisableState,
    /// 是否执行过 badfilter 结算（避免每次查询都判断空表）。
    has_disable: bool,
    /// `apply_badfilters()` 摘除的规则数（供 `dedup()` 写进 [`DedupBreakdown`]）。
    badfilter_disabled: usize,
    /// W3（2026-12-10）跨列表同文本去重暂存区；冻结前把规则先按键归一，冻结点一次性灌进 store。
    cross: Option<CrossListStaging>,
    /// 已灌进 store 的折叠实例累计数（含被提前 materialize 消耗的那部分）；
     /// 拆成"同列表重复"与"跨列表折叠"两本账（供 `DedupBreakdown`）。
    staged_merged_same_list: usize,
    staged_merged_cross_list: usize,
}

impl BuildState {
    fn new() -> Self {
        // 探针/对照用：`ZEN_CROSS_LIST_DEDUP=0` 时退回"每实例一条规则"的旧口径
        // （只影响装载期内存构成，不改变产线默认；产线不设该变量即为去重口径）。
        let legacy = std::env::var("ZEN_CROSS_LIST_DEDUP")
            .map(|v| v == "0")
            .unwrap_or(false);
        Self {
            // 1b-B（2026-12-16）：暂存区启用时主存储走 flat（树延迟到 freeze/ensure_tree
            // 一次建）；legacy 旧口径（`ZEN_CROSS_LIST_DEDUP=0`）逐位不变。
            primary: if legacy {
                RuleStore::new()
            } else {
                RuleStore::new_flat()
            },
            exceptions: RuleStore::new(),
            badfilter_rules: Vec::new(),
            arena: Arc::new(TextArena::new()),
            disable: DisableState::default(),
            has_disable: false,
            badfilter_disabled: 0,
            staged_merged_same_list: 0,
            staged_merged_cross_list: 0,
            cross: if legacy {
                None
            } else {
                Some(CrossListStaging::default())
            },
        }
    }

    /// W3：装载期插入主规则——跨列表同文本只保留一条，来源并入来源集合。
    ///
    /// 为什么不在 `RuleStore` 里做：`RuleStore` 的插入期去重会**丢弃后到的实例**，
    /// 而跨列表去重必须**保留归属**（否则 `applied`/请求日志会丢掉来源列表）。
    ///
    /// 2026-12-12：**原文进 arena 的唯一入口**。解析期规则还带着自有 `Box<str>`
    /// （`Rule::parse` 的公共语义不变），只有确认"要留下"时才 `arenaize`：
    /// 实测有 1,691,137 条实例在暂存区被折叠掉，若在解析期就入 arena，会白留
    /// 约 120MB 死文本（稳态只需 42.9MB）。被折叠的实例在这里直接连同自己的
    /// `Box<str>` 一起丢掉——原文一次都不进 arena。
    fn insert_primary(&mut self, mut rule: Rule) -> Result<(), String> {
        let Some(staging) = self.cross.as_mut() else {
            rule.arenaize(&self.arena);
            return self.primary.insert(Arc::new(rule));
        };
        // 2026-12-10 W3：暂存区绕过了 `RuleStore::insert`，非法模式必须在这里同样报错，
        // 否则会「装载成功但永不命中」（docs/RULE_MATRIX.md A20）。
        crate::store::validate_pattern(rule.pattern())?;
        let hash = dedup_hash(&rule);
        if let Some(index) = staging.find(hash, &rule) {
            staging.merge_into(index, rule.first_filter_id());
            return Ok(());
        }
        // 唯一键：原文搬进 arena（此后 `raw()`/`pattern()` 从 arena 取）。
        rule.arenaize(&self.arena);
        staging.push(Arc::new(rule), hash);
        Ok(())
    }

    /// W3：把暂存区灌进 `RuleStore`（每唯一键一条），返回被折叠的实例数。
    fn publish_primary_staged(&mut self) -> usize {
        let Some(staging) = self.cross.take() else {
            return 0;
        };
        let CrossListStaging {
            staged,
            by_hash,
            collisions,
            merged_same_list,
            merged_cross_list,
        } = staging;
        let merged = merged_same_list + merged_cross_list;
        self.staged_merged_same_list += merged_same_list;
        self.staged_merged_cross_list += merged_cross_list;
        // B（2026-12-16）：先释放去重索引再灌入——`by_hash` 约 17MB（85 万条 × 16B
        // 槽位 + 控制字节）与 `collisions` 在灌入阶段已不需要（唯一键由暂存区保证），
        // 提前 drop 让堆块供规则树/`all` 扩容复用，压低 finalize 峰值。
        drop(by_hash);
        drop(collisions);
        for rule in staged {
            // 校验不变量：所有进暂存区的规则都已校验——串行路在 `insert_primary`
            // （见该函数 `validate_pattern`），批量路在 `parse_rule_pending` 的
            // `prepare_key` 分支（只有它产出哈希）；暂存区按 `same_dedup_key`
            // 两两不同，因此无需再走 `RuleStore::insert` 的校验与 `seen` 查重
            // （`seen` 延迟到后续直接 insert 时按 `all` 重建）。
            self.primary.insert_prevalidated_unique(rule);
        }
        merged
    }

    /// 装载期插入主规则：**模式校验与去重键已由解析段预完成**（批量装载的第二刀）。
    ///
    /// 与 [`Self::insert_primary`] 语义逐位一致，只是省掉 `validate_pattern`（串行 97ms）
    /// 与 `dedup_key_text`（串行 191.8ms）——两者都是纯函数（只用 `raw`/`pattern_end`/
    /// `FLAG_KEY_FOLD`，与 `mark_inert` 改的标志位无关），因此可以搬进并行解析段。
    /// 调用方必须先做同样的校验与取键（见 [`Self::parse_rule_pending`] 的 `prepare_key`），
    /// 键与校验都由同一份规则文本算出，故结果与在串行段现算相同。
    fn insert_primary_prepared(&mut self, mut rule: Rule, hash: u64) -> Result<(), String> {
        let Some(staging) = self.cross.as_mut() else {
            // 与 `insert_primary` 的"暂存区关闭"分支逐位一致（预取的哈希直接丢弃）。
            rule.arenaize(&self.arena);
            return self.primary.insert(Arc::new(rule));
        };
        if let Some(index) = staging.find(hash, &rule) {
            staging.merge_into(index, rule.first_filter_id());
            return Ok(());
        }
        rule.arenaize(&self.arena);
        staging.push(Arc::new(rule), hash);
        Ok(())
    }

    /// 跨列表去重暂存区是否启用：决定解析段要不要预取去重键（关闭时两张表都不跑）。
    fn staging_enabled(&self) -> bool {
        self.cross.is_some()
    }
}

/// W3（2026-12-10）跨列表去重的装载期暂存区（只在 `BuildState` 的 builder 锁内访问）。
#[derive(Default)]
struct CrossListStaging {
    /// 每个唯一键当前的代表规则（来源集合随合并更新）。
    staged: Vec<RuleHandle>,
    /// 去重键的**哈希** → `staged` 下标。
    ///
    /// 哈希器换成 FNV-1a：键是 40–80 字节的规则文本，标准 SipHash 每条约 1.2ns/字节，
    /// 3.06M 次查表实测占提交段 1.2s 里的约 1/3（2026-12-13 `ZEN_BATCH_PROFILE=1` 实测）。
    /// 键只存 u64（并行段算好）而不是完整文本：省掉 3.06M 次 `String` 分配，也省掉
    /// 提交段对 40–80 字节字符串的重哈希。相等性仍用完整文本复核（见 [`Self::find`]），
    /// 因此哈希碰撞只会退化为多一次比较，不改变任何结果。
    by_hash: std::collections::HashMap<u64, u32, std::hash::BuildHasherDefault<Fnv1a64>>,
    /// 真哈希碰撞链（同哈希但文本不同；实测 0 条，只为正确性保留）。
    collisions: std::collections::HashMap<u64, Vec<u32>, std::hash::BuildHasherDefault<Fnv1a64>>,
    /// 被折叠（并入已有条目）的实例数。
    merged_same_list: usize,
    /// 被折叠的跨列表实例数。
    merged_cross_list: usize,
}

impl CrossListStaging {
    /// 按规范化文本找已暂存的代表条目：先按哈希定位，再用完整文本复核
    /// （`same_dedup_key` 与旧的 `dedup_key_text` 键等价，见其文档）。
    fn find(&self, hash: u64, rule: &Rule) -> Option<usize> {
        let first = *self.by_hash.get(&hash)? as usize;
        if self.staged[first].same_dedup_key(rule) {
            return Some(first);
        }
        self.collisions
            .get(&hash)?
            .iter()
            .map(|&index| index as usize)
            .find(|&index| self.staged[index].same_dedup_key(rule))
    }

    /// 把来源并进已暂存的代表规则。
    ///
    /// 原地改 `filter` 字段：暂存区是唯一持有者，`make_mut` 不拷贝。旧写法每条折叠都
    /// 深拷贝一次 `raw` 并新建 `Arc`（2026-12-13 实测 1.86M 次，占暂存段大头）。
    fn merge_into(&mut self, index: usize, filter_id: u32) {
        // 同列表重复 vs 跨列表折叠：看已有条目是否已经归属"本规则的来源列表"。
        let same_list = self.staged[index].has_source(filter_id);
        Arc::make_mut(&mut self.staged[index]).merge_extra_source(filter_id);
        if same_list {
            self.merged_same_list += 1;
        } else {
            self.merged_cross_list += 1;
        }
    }

    /// 追加一条新键（同哈希不同文本时登记进碰撞链）。
    fn push(&mut self, rule: RuleHandle, hash: u64) {
        let index = self.staged.len() as u32;
        // 必须在 `rule` 被移进 `staged` 之前取旧条目（`find` 已确认没有同文本条目）。
        let first = self.by_hash.get(&hash).copied();
        self.staged.push(rule);
        if first.is_some() {
            self.collisions.entry(hash).or_default().push(index);
        } else {
            self.by_hash.insert(hash, index);
        }
    }
}

/// 去重键的哈希：FNV-1a over 规范化文本（与 [`Rule::same_dedup_key`] 同源）。
fn dedup_hash(rule: &Rule) -> u64 {
    use std::hash::Hasher;
    let mut hasher = Fnv1a64::default();
    rule.hash_dedup_key(&mut hasher);
    hasher.finish()
}

/// 装载期去重表用的小哈希器（FNV-1a 64）。
///
/// 为什么不用默认 SipHash：键是规则文本（40–80 字节），SipHash 每字节约 1.2ns，
/// 3.06M 次查表 ≈ 300–400ms，全部落在**串行提交段**；FNV-1a 每字节约 0.35ns，
/// 实测把提交段压掉约 1/4。安全性不要求（键来自本地规则文件，且命中后仍用完整
/// 文本做相等比较，哈希碰撞只退化为多一次比较，不改变任何结果）。
struct Fnv1a64(u64);

impl Default for Fnv1a64 {
    fn default() -> Self {
        // FNV-1a 64 的偏移基准（`Hasher::default()` 的起点必须是它，不能是 0）。
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl std::hash::Hasher for Fnv1a64 {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut hash = self.0;
        for &byte in bytes {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        self.0 = hash;
    }
}

/// 冻结后的引擎快照：请求热路径的全部数据都在这里，字段全只读。
///
/// 唯一的可变项是 [`Self::live`]——冻结后新增的例外规则（白名单 `@@` 放行）。
/// 它用一次原子指针前插发布：节点只增不减、不移动，快照 Drop 时统一释放，
/// 因此读侧遍历不会遇到悬垂指针，也不需要任何锁。
pub struct EngineSnapshot {
    pub(crate) primary: FrozenRuleStore<RuleHandle>,
    exceptions: FrozenRuleStore<Arc<ExceptionRule>>,
    disable: DisableState,
    has_disable: bool,
    /// 冻结时已收集的 `$badfilter` 条数（诊断用；冻结后 builder 已消失）。
    badfilter_count: usize,
    /// 冻结后追加的例外（白名单放行）。
    live: AtomicPtr<LiveException>,
    /// 冻结后追加的例外条数（只写一次原子加；`rule_count` 诊断用）。
    live_count: AtomicUsize,
    /// 装载期原文 arena（对齐 Go `textarena.go`）。
    ///
    /// 规则自己已持有 `Arc<TextArena>`，这里保留一份只为诊断/探针读数
    /// （[`NetworkRules::text_arena_stats`]）；不参与匹配语义。
    text_arena: Arc<TextArena>,
}

/// 冻结后追加的一条例外规则节点（单向链表，`next` 用原子指针发布）。
struct LiveException {
    item: Arc<ExceptionRule>,
    next: AtomicPtr<LiveException>,
}

impl EngineSnapshot {
    /// 冻结后追加一条例外规则（白名单放行用）。线程安全：CAS 前插。
    ///
    /// 节点永不回收（直到快照 Drop），所以已经在遍历的读者无论如何都能走完。
    fn push_live_exception(&self, item: Arc<ExceptionRule>) {
        self.live_count.fetch_add(1, Ordering::Relaxed);
        let node_ptr = Box::into_raw(Box::new(LiveException {
            item,
            next: AtomicPtr::new(ptr::null_mut()),
        }));
        let mut head = self.live.load(Ordering::Acquire);
        loop {
            // SAFETY: `node_ptr` 由本函数独占（`Box::into_raw` 后未泄漏给其它人），
            // 失败重试时仍由本函数持有；只有 CAS 成功才正式发布出去。
            unsafe {
                (*node_ptr).next.store(head, Ordering::Relaxed);
            }
            match self.live.compare_exchange_weak(
                head,
                node_ptr,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => head = actual,
            }
        }
    }

    /// 当前冻结后追加的例外规则（白名单通常只有个位数，直接收集成 `Vec`）。
    fn live_exceptions(&self) -> Vec<Arc<ExceptionRule>> {
        let mut out = Vec::new();
        let mut cursor = self.live.load(Ordering::Acquire);
        while !cursor.is_null() {
            // SAFETY: 节点由 `Box::into_raw` 创建、只在快照 Drop 时回收，
            // 快照存活期间指针有效且节点写入后不再移动。
            let node = unsafe { &*cursor };
            out.push(node.item.clone());
            cursor = node.next.load(Ordering::Acquire);
        }
        out
    }

    /// 冻结后追加的例外条数。
    fn live_count(&self) -> usize {
        self.live_count.load(Ordering::Relaxed)
    }
}

impl Drop for EngineSnapshot {
    fn drop(&mut self) {
        let mut cursor = *self.live.get_mut();
        while !cursor.is_null() {
            // SAFETY: 与 `push_live_exception` 的 `Box::into_raw` 配对；
            // 每个节点只被本函数回收一次（快照 Drop 只发生一次）。
            let mut node = unsafe { Box::from_raw(cursor) };
            cursor = *node.next.get_mut();
        }
    }
}

impl Default for NetworkRules {
    fn default() -> Self {
        Self::new()
    }
}

/// badfilter 结算状态。
#[derive(Debug, Default)]
struct DisableState {
    /// 被整条禁用的规则文本（`text_without_badfilter`）。
    ///
    /// **只在装载期用**：这些规则随后会被 [`NetworkRules::apply_badfilters`] 从存储里
    /// `retain` 掉，请求期不可能再遇到它们，所以 [`.is_disabled`] 不再查这一项。
    full: std::collections::HashSet<String>,
    /// 域级部分禁用：`Rule::disable_key` → 该键下登记的（归一化文本, 生效域集合）。
    ///
    /// 键是 `text_without_domain()` 的流式指纹、装载期算一次；请求期查表 O(1)，不再每候选
    /// 重拼两份 `String`（docs/RULES_AUDIT.md B1/A4：644 微秒/请求 → 目标 ≤100 微秒）。
    /// 键命中后仍回比 `text`，32 位碰撞只多一次字符串比较、不改变判定。
    partial: std::collections::HashMap<u32, Vec<PartialDisable>>,
}

/// 一条"域级部分禁用"登记（`$domain` 生效域集合）。
#[derive(Debug, Clone)]
struct PartialDisable {
    /// `Rule::text_without_domain()`（指纹碰撞校验用）。
    text: String,
    /// 生效域集合（来自 `$badfilter` 规则自己的 `$domain=`）。
    domains: Vec<Domain>,
}

// ── badfilter 并行扫描（O2，loadopt-safe 2026-12-17）：只读扫描搬进工作线程，落账/摘除仍在主线程按原顺序执行。
//
// 串行扫描段（[`NetworkRules::apply_badfilters`]）对每条主规则做：
// `fnv1a32(raw)` + `full_by_key` 查表（整条禁用），未命中再 `disable_key()` + `partial_by_key` 查表。
// 两项输入（`Rule` 切片、`registry`/两张索引表）都是只读共享，命中结果只携带
// `Arc::as_ptr` 身份 / 原文借用 / 域级 `(key, text, domains)`，由主线程逐一落账，
// 保持 `state.full` 内容、`state.partial` 各键下的 push 顺序与原串行循环逐位一致。

/// 单条规则的 badfilter 扫描结果（`'a` 借用被扫规则的原文，避免命中前就 `to_string`）。
enum BadfilterScanHit<'a> {
    None,
    Full { id: usize, raw: &'a str },
    Partial { key: u32, text: String, domains: Vec<Domain> },
}

/// 扫描一条规则（与串行循环内联的两段判定逐行等价；`id` 为 `retain_by_identity` 用的元素身份）。
fn scan_badfilter_rule<'a>(
    id: usize,
    rule: &'a Rule,
    full_by_key: &HashMap<u32, Vec<usize>, FnvBuild>,
    partial_by_key: &HashMap<u32, Vec<usize>, FnvBuild>,
    registry: &BadfilterRegistry,
) -> BadfilterScanHit<'a> {
    let raw = rule.raw();
    if !full_by_key.is_empty() {
        if let Some(indices) = full_by_key.get(&crate::rule::fnv1a32(raw.as_bytes(), 0x811c_9dc5)) {
            if indices.iter().any(|&index| registry.entries()[index].full_text == raw) {
                return BadfilterScanHit::Full { id, raw };
            }
        }
    }
    if !partial_by_key.is_empty() {
        let key = rule.disable_key();
        if let Some(indices) = partial_by_key.get(&key) {
            if let Some((text, domains)) = NetworkRules::match_partial(registry, indices, rule) {
                return BadfilterScanHit::Partial { key, text, domains };
            }
        }
    }
    BadfilterScanHit::None
}

/// `ZEN_BADFILTER_THREADS`：并行 badfilter 扫描线程数；未设用 `available_parallelism`（上限 8）。
/// `ZEN_BADFILTER_PARALLEL=0` 强制走原串行路径（对照/回退开关）。
const BADFILTER_PARALLEL_MIN: usize = 8192;

fn badfilter_threads() -> usize {
    if std::env::var_os("ZEN_BADFILTER_PARALLEL").is_some_and(|v| v == "0") {
        return 1;
    }
    match std::env::var("ZEN_BADFILTER_THREADS") {
        Ok(text) => text.parse::<usize>().unwrap_or(1).clamp(1, 64),
        Err(_) => std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(8),
    }
}

impl DisableState {
    /// 该规则对该主机是否被 badfilter 域级禁用（请求期热路径）。
    fn is_disabled(&self, rule: &Rule, host: &str) -> bool {
        if self.partial.is_empty() {
            return false;
        }
        let Some(entries) = self.partial.get(&rule.disable_key()) else {
            return false;
        };
        let mut normalized: Option<String> = None;
        for entry in entries {
            if !entry
                .domains
                .iter()
                .any(|domain| domain.matches_host_entries(host))
            {
                continue;
            }
            // 指纹命中：回比归一化原文，排除 32 位碰撞（见 PartialDisable 注释）。
            let text = normalized.get_or_insert_with(|| rule.text_without_domain());
            if entry.text == *text {
                return true;
            }
        }
        false
    }
}

/// [`NetworkRules::disable_guard`] 的禁用视图：一次请求取一次，之后逐规则查表。
///
/// W1 之后请求热路径走冻结态（`Frozen` 分支＝一个 `&DisableState`，零锁）；
/// 装载/测试阶段走 `Building` 分支（持有 builder 锁，读到装载中的结算结果）。
pub struct DisableGuard<'a> {
    state: DisableGuardState<'a>,
}

enum DisableGuardState<'a> {
    /// 冻结态：直接借快照里的只读结算结果。
    Frozen(&'a DisableState),
    /// 装载期：持有 builder 锁，读 `BuildState::disable`。
    Building(MutexGuard<'a, Option<BuildState>>),
}

impl DisableGuard<'_> {
    /// 该规则对该主机是否被 badfilter 域级禁用。
    pub fn disabled(&self, rule: &Rule, host: &str) -> bool {
        match &self.state {
            DisableGuardState::Frozen(state) => state.is_disabled(rule, host),
            DisableGuardState::Building(build) => build
                .as_ref()
                .map(|build| build.disable.is_disabled(rule, host))
                .unwrap_or(false),
        }
    }
}

/// 单个请求的"域级禁用视图"：**预先**把本请求真正被禁用的登记项解析出来。
///
/// 2026-12-10 B1 第二步：`partial` 登记在真实配置里只有 28 条，而每请求候选规则约 1922 条。
/// 逐个候选查表的写法虽然已是 O(1) 哈希，但每个候选仍要触碰一条 `Rule`（随机堆对象）并做
/// 一次 32 位哈希；本视图把它倒过来——每请求只遍历登记表（O(登记数)），候选侧退化为一次
/// "小列表是否为空"的短路检查（常见情形一次比较都不做）。判定语义与
/// [`DisableState::is_disabled`] 逐条等价：键命中且归一化文本相等才算禁用。
#[derive(Debug, Default)]
pub struct DisabledKeys {
    /// 本请求命中的（`Rule::disable_key`, `Rule::text_without_domain`）。
    entries: Vec<(u32, String)>,
}

impl DisabledKeys {
    /// 本请求没有任何域级禁用（真实配置的绝大多数请求走这里）。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 该规则在本请求里是否被域级禁用。
    pub fn matches(&self, rule: &Rule) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        let key = rule.disable_key();
        let mut normalized: Option<String> = None;
        for (entry_key, text) in &self.entries {
            if *entry_key != key {
                continue;
            }
            // 指纹命中：回比归一化原文，排除 32 位碰撞（见 `PartialDisable` 注释）。
            let text_of_rule = normalized.get_or_insert_with(|| rule.text_without_domain());
            if text_of_rule == text {
                return true;
            }
        }
        false
    }
}

/// 该规则是否含"按扩展名兜底"的重定向动作（装载期计数用，不改匹配语义）。
fn has_fallback_redirect(rule: &Rule) -> bool {
    rule.actions()
        .iter()
        .filter_map(|action| action.redirect())
        .any(|redirect| redirect.is_fallback_resource())
}

impl NetworkRules {
    /// 新建空引擎。
    pub fn new() -> Self {
        Self {
            builder: Mutex::new(Some(BuildState::new())),
            published: OnceLock::new(),
            dedup_done: AtomicBool::new(false),
            inert: AtomicUsize::new(0),
            fallback_redirects: AtomicUsize::new(0),
            dedup_breakdown: Mutex::new(None),
        }
    }

    /// 冻结后的快照（请求热路径的唯一入口：一次原子 load，之后零锁）。
    pub(crate) fn snapshot(&self) -> Option<&EngineSnapshot> {
        self.published.get().map(|snapshot| snapshot.as_ref())
    }

    /// 规则原文 arena 的占用快照（诊断/探针用；冻结前后都可读）。
    ///
    /// 口径：`capacity_bytes` 是**已分配分块容量**（请求字节，含每块尾部未用余量），
    /// `used_bytes` 是 Σ 已搬进 arena 的原文长度，`chunks` 是分块数。
    pub fn text_arena_stats(&self) -> Option<TextArenaStats> {
        if let Some(snapshot) = self.snapshot() {
            return Some(snapshot.text_arena.stats());
        }
        self.builder_lock()
            .as_ref()
            .map(|build| build.arena.stats())
    }

    /// 取装载期状态（仅 label 阶段/慢路径使用）。
    fn builder_lock(&self) -> MutexGuard<'_, Option<BuildState>> {
        #[cfg(test)]
        BUILDER_LOCK_ACQUIRES.fetch_add(1, Ordering::Relaxed);
        self.builder.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 冻结并一次发布：装载期写入面在此关闭。
    ///
    /// `OnceLock` 只接受第一次写入（冻结只可能发生一次），重复调用直接忽略。
    fn publish(&self, build: BuildState) {
        let mut disable = build.disable;
        // `full` 只在 badfilter 结算期用（见 `DisableState::full` 注释）；冻结后
        // 请求期只查 `partial`，这里清掉省一份 HashSet 内存。
        disable.full = std::collections::HashSet::new();
        let snapshot = EngineSnapshot {
            primary: build.primary.freeze(),
            exceptions: build.exceptions.freeze(),
            text_arena: Arc::clone(&build.arena),
            disable,
            has_disable: build.has_disable,
            badfilter_count: build.badfilter_rules.len(),
            live: AtomicPtr::new(ptr::null_mut()),
            live_count: AtomicUsize::new(0),
        };
        // 防御: 冻结只发生一次（dedup 由 CAS 守卫），若 future 代码重复 publish，
        // 这里不覆盖已发布快照而是保留第一份，避免读侧看到回退的数据。
        // | 依据: crates/zen-rules/src/networkrules.rs:dedup（CAS armed 语义）
        // | 移除: 出现"运行期重建引擎"需求并改成一替换式发布时
        if self.published.set(Arc::new(snapshot)).is_err() {
            zen_core::zlog_debug!("network rules already frozen: publish ignored");
        }
    }

    /// 解析并装载一条规则（含 hosts 行与 `@@` 例外）。
    ///
    /// 返回 `Ok(true)` 表示这是例外规则（`@@`），`Ok(false)` 表示主规则或
    /// `$badfilter` 指令（后者装载期不生效、留给 [`Self::apply_badfilters`]）。
    /// 解析错误里带**完整原文**，上层应统计并告警而不是静默丢弃。
    pub fn parse_rule(&self, raw: &str, filter_name: Option<&str>) -> Result<bool, RuleError> {
        {
            let mut guard = self.builder_lock();
            if let Some(build) = guard.as_mut() {
                return self.parse_rule_into(build, raw, filter_name);
            }
        }
        self.parse_rule_after_freeze(raw, filter_name)
    }

    /// finalize 之前的解析路径：把规则写进 `build`（builder 锁由调用方持有）。
    fn parse_rule_into(
        &self,
        build: &mut BuildState,
        raw: &str,
        filter_name: Option<&str>,
    ) -> Result<bool, RuleError> {
        // 单条路径：列表名驻留照旧每行一次（批量路径见 [`Self::parse_rules_batch`]）。
        let filter = crate::rule::filter_set_of(filter_name);
        let pending = Self::parse_rule_pending(raw, filter, false)?;
        self.commit_pending(build, pending)
    }

    /// 批量装载：按输入顺序解析一整块规则行，返回与 `lines` 下标一一对应的结果。
    ///
    /// **语义与逐条 [`Self::parse_rule`] 逐位等价**（同语料、同顺序 ⇒ 同规则树、
    /// 同 arena 布局、同去重结果）：
    ///
    /// * 并行段只做**纯解析**（[`Self::parse_rule_pending`]）：不碰 `BuildState`、
    ///   不碰 [`TextArena`]、不碰规则树，因此并发安全，也不改变任何顺序敏感状态；
    /// * 提交段在 builder 锁内**按输入顺序串行**执行：原文进 arena 的顺序、规则树插入
    ///   顺序、跨列表去重暂存区的代表条目都在这里定序（"输出顺序＝装载序"的落点）；
    /// * 列表名驻留（`filter_intern` 全局 `RwLock` ＋ 来源集合驻留池）从"每行一次"
    ///   降为"每批一次"。2026-12-12 实测这就是解析段并行的天花板：不前置时 18 线程
    ///   只有 1.86×，前置后 6.71×（`docs/LOAD_PARALLEL_PROBE.md` §3）。
    ///
    /// 并行度：`ZEN_PARSE_THREADS`（默认 `min(可用核数, 8)`）；行数 < 512 或单线程时
    /// 走串行路径（线程启动/汇总开销大于收益）。冻结之后同样退回逐条路径——冻结后
    /// 只允许追加 `@@` 例外，那条路径要拿已发布快照、必须逐条在锁内执行。
    pub fn parse_rules_batch(
        &self,
        lines: &[&str],
        filter_name: Option<&str>,
    ) -> Vec<Result<bool, RuleError>> {
        let threads = batch_threads();
        if threads <= 1 || lines.len() < BATCH_MIN_LINES || self.builder_lock().is_none() {
            return lines
                .iter()
                .map(|line| self.parse_rule(line, filter_name))
                .collect();
        }
        // 整批只驻留一次：并行工作线程里因此没有任何全局锁（6.71× 的前提）。
        let filter = crate::rule::filter_set_of(filter_name);
        // 第二刀：串行提交段不再做 `validate_pattern`/`dedup_key_text`，改在并行段预取。
        // 暂存区关闭时这两步本来就不跑（`insert_primary` 的 else 分支），故只在启用时预取。
        let prepare_key = self
            .builder_lock()
            .as_ref()
            .map(BuildState::staging_enabled)
            .unwrap_or(false);
        let chunk = batch_chunk_size(lines.len(), threads);
        // 剖析开关：`ZEN_BATCH_PROFILE=1` 时把"并行段/提交段"耗时打到 stderr（默认关，
        // 生产不产生任何输出；两次 `Instant::now()` 对整批可忽略）。
        let profile = std::env::var_os("ZEN_BATCH_PROFILE").is_some();
        let parallel_started = std::time::Instant::now();
        let parsed: Vec<Vec<Result<PendingRule<'_>, RuleError>>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(lines.len().div_ceil(chunk));
            for chunk_lines in lines.chunks(chunk) {
                handles.push(scope.spawn(move || {
                    chunk_lines
                        .iter()
                        .map(|line| Self::parse_rule_pending(line, filter, prepare_key))
                        .collect::<Vec<_>>()
                }));
            }
            handles
                .into_iter()
                .map(|handle| {
                    handle.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
                .collect()
        });
        let parallel_ms = parallel_started.elapsed().as_millis();
        let commit_started = std::time::Instant::now();
        let mut outcomes = Vec::with_capacity(lines.len());
        let mut guard = self.builder_lock();
        let Some(build) = guard.as_mut() else {
            // 竞态：确认未冻结之后、拿锁之前被别的线程冻结了（并发 dedup 的极端情形）。
            // 退回逐条路径，让 `parse_rule_after_freeze` 按其语义处理。
            drop(guard);
            return lines
                .iter()
                .map(|line| self.parse_rule(line, filter_name))
                .collect();
        };
        // 容量预算：唯一键约为行数的 1/3（实测 3.06M 行 → 992k 唯一键），按此预分配
        // 省掉暂存两张表的多次扩容重哈希（整数倍增长时会把 99 万条目反复搬几遍）。
        if let Some(staging) = build.cross.as_mut() {
            let predicted = lines.len() / 3 + 1;
            staging.by_hash.reserve(predicted);
            staging.staged.reserve(predicted);
        }
        for result in parsed.into_iter().flatten() {
            outcomes.push(match result {
                Ok(pending) => self.commit_pending(build, pending),
                Err(err) => Err(err),
            });
        }
        drop(guard);
        if profile {
            eprintln!(
                "[batch] lines={} threads={} prepare_key={} parallel_ms={} commit_ms={}",
                lines.len(),
                threads,
                prepare_key,
                parallel_ms,
                commit_started.elapsed().as_millis()
            );
        }
        outcomes
    }

    /// 纯解析一行：只产出 [`PendingRule`]，不碰 `BuildState`／arena／规则树（可并发）。
    ///
    /// 判定顺序与改造前的 `parse_rule_into` 逐条一致：注释/列表头 → `$$` HTML 过滤 →
    /// hosts 行 → `@@` 例外 → 普通规则 → `$badfilter`。
    fn parse_rule_pending(
        raw: &str,
        filter: u32,
        prepare_key: bool,
    ) -> Result<PendingRule<'_>, RuleError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(RuleError::new(raw, "empty rule"));
        }

        // 0) 注释与列表头：`! 注释`、`# 注释`、`[Adblock Plus 2.0]`。
        // Go 在 filter 装载层过滤这些行；zen-rules 直接收单行，故在此跳过，
        // 既不产生规则也不报错（docs/RULE_MATRIX.md A18）。
        if raw.starts_with('!') || raw.starts_with('#') || raw.starts_with('[') {
            return Ok(PendingRule {
                raw,
                hash: None,
                kind: PendingKind::Skip,
            });
        }

        // 0.5) AdGuard 的 HTML 过滤语法：`domains$$script[wildcard="…"]`、
        // `domains$$script:contains(…)`、`domains$$div[...]`。条件对象是页面元素 /
        // 脚本文本，网络层拿不到 ⇒ 这些规则在网络层永不命中（等价 Go 侧整条丢弃）。
        // 在这里**直接归惰性**而不是让修饰符解析报错，原因：`$$script[wildcard="…, …"]`
        // 里的逗号/引号会把修饰符切成碎片，逐个报 unknown modifier 等于刷几千条
        // "解析失败"日志，把真正的解析缺陷（如 C-05 的 `$network`）埋掉。
        // 依据: 2026-12-09 实测 AdGuard Base filter 有 `$$script[...]`、AdGuard Spyware
        // filter 有 `$$script:contains(...)`，均报 `unknown modifier`。
        // 移除: 引入 HTML 过滤 / 脚本注入能力后按真实语义实现。
        if raw.contains("$$") {
            return Ok(PendingRule {
                raw,
                hash: None,
                kind: PendingKind::InertHtmlFilter,
            });
        }

        // 1) hosts 行：`0.0.0.0 domain` / `127.0.0.1 domain`（Go parse.go:60-90）。
        if let Some(domains) = parse_hosts_line(raw) {
            let mut rules = Vec::with_capacity(domains.len());
            for domain in domains {
                // 必须带 `^`：Go `parse.go:35` 展开 hosts 行用的是 `||%s^`。
                // 少了 caret 就变成「主机名以该域名开头」，`0.0.0.0 google.com`
                // 会连 `google.com.au` 一起拦掉（C-04，bh-core 审计）。
                //
                // 2026-12-11 v3.3 语义对齐（条目 1）：上游 e9f2455 `parse.go:35-46`
                // 把 hosts 展开从 `$document` 改成 `||<host>^$all`，语义＝拦一切内容
                // 类型（含 XHR 与无 Fetch Metadata 的 Unknown 流量）。
                // 我方旧写法 `$document` 只是"文档门"标志位（rule.rs document_gate_ok_ctx），
                // 本身不带内容类型掩码，所以旧行为碰巧也拦 XHR；条目 3 把内容类型收敛成
                // 掩码后 `$document` 会真正变成"只拦文档"，hosts 名单将漏拦 XHR/子资源。
                // 故此处必须与上游同步改用 `$all`（`$all` 在本移植里＝FLAG_ALL|FLAG_POPUP，
                // 内容类型掩码为 0＝匹配一切）。
                // 依据: 上游 internal/networkrules/parse.go:35-46（e9f2455）
                // | 移除: 上游若改回 hosts 行限定 `$document`（当前无此计划）。
                let text = format!("||{}^$all", domain);
                let rule = Rule::parse_with_filter_set(&text, filter)
                    .map_err(|e| RuleError::new(raw, e.message))?;
                rules.push(rule);
            }
            return Ok(PendingRule {
                raw,
                hash: None,
                kind: PendingKind::Hosts(rules),
            });
        }

        // 2) `@@` 例外（Go parse.go:95-120）。
        if raw.starts_with("@@") {
            let exception = ExceptionRule::parse_with_filter_set(raw, filter)?;
            let kind = if exception.rule.is_badfilter() {
                // 例外形态的 badfilter 同样只是装载期指令。
                PendingKind::BadfilterException(Box::new(exception))
            } else {
                PendingKind::Exception(Box::new(exception))
            };
            return Ok(PendingRule {
                raw,
                hash: None,
                kind,
            });
        }

        // 3) 普通规则；`$badfilter` 只收集不建树。
        let rule = Rule::parse_with_filter_set(raw, filter)?;
        if rule.is_badfilter() {
            return Ok(PendingRule {
                raw,
                hash: None,
                kind: PendingKind::BadfilterPrimary(Box::new(rule)),
            });
        }
        // 第二刀：把 `insert_primary` 里两步纯函数搬到并行段（串行段约 290ms 的来源）。
        // 校验必须在取哈希之前、与 `insert_primary` 的既有顺序一致（错误优先级不变）；
        // 只带 8 字节哈希过去、不带字符串——3.06M 行因此省掉 3.06M 次 `String` 分配。
        let hash = if prepare_key {
            crate::store::validate_pattern(rule.pattern()).map_err(|e| RuleError::new(raw, e))?;
            Some(dedup_hash(&rule))
        } else {
            None
        };
        Ok(PendingRule {
            raw,
            hash,
            kind: PendingKind::Primary(Box::new(rule)),
        })
    }

    /// 提交一条已解析规则：进 arena（仅"要留下"的规则）、进规则树/例外表、记计数。
    ///
    /// 必须在持有 builder 锁、且**按装载顺序**调用——arena 偏移、树插入顺序、
    /// 跨列表去重暂存区的代表条目都由调用顺序决定。
    fn commit_pending(
        &self,
        build: &mut BuildState,
        pending: PendingRule<'_>,
    ) -> Result<bool, RuleError> {
        let PendingRule { raw, kind, hash } = pending;
        match kind {
            PendingKind::Skip => Ok(false),
            PendingKind::InertHtmlFilter => {
                self.inert.fetch_add(1, Ordering::Relaxed);
                Ok(false)
            }
            PendingKind::Hosts(rules) => {
                for rule in rules {
                    build
                        .insert_primary(rule)
                        .map_err(|e| RuleError::new(raw, e))?;
                }
                Ok(false)
            }
            PendingKind::BadfilterException(exception) => {
                let mut exception = *exception;
                // 例外形态的 badfilter 同样只是装载期指令。
                exception.rule.arenaize(&build.arena);
                build.badfilter_rules.push(Arc::new(exception.rule));
                Ok(true)
            }
            PendingKind::Exception(exception) => {
                let mut exception = *exception;
                // 惰性例外规则（`@@...$popup`）永不命中，`ExceptionRule::should_match_*`
                // 会因此恒 false，不会取消任何主规则；这里只计数供日志披露。
                if exception.rule.is_inert() {
                    self.inert.fetch_add(1, Ordering::Relaxed);
                }
                if has_fallback_redirect(&exception.rule) {
                    self.fallback_redirects.fetch_add(1, Ordering::Relaxed);
                }
                // 原文搬进 arena（`promote_to_exception` 之后＝完整原文，含 `@@`）。
                exception.rule.arenaize(&build.arena);
                build
                    .exceptions
                    .insert(Arc::new(exception))
                    .map_err(|e| RuleError::new(raw, e))?;
                Ok(true)
            }
            PendingKind::BadfilterPrimary(rule) => {
                let mut rule = *rule;
                rule.arenaize(&build.arena);
                build.badfilter_rules.push(Arc::new(rule));
                Ok(false)
            }
            PendingKind::Primary(rule) => {
                let mut rule = *rule;
                // 主规则带元素隐藏例外修饰符（`||example.org^$jsinject`）：uBO/AdGuard 里这些
                // 修饰符只对 `@@` 例外规则有意义，主规则按"解析成功但永不命中"处理——与本次
                // 改动前的行为一致。若不标 inert，`should_block_req` 会让它变成整站拦截规则。
                if rule.has_exemptions() {
                    rule.mark_inert();
                }
                // 惰性规则（`$popup`/`~popup`）：解析成功但永不命中，计入 inert 供日志披露。
                if rule.is_inert() {
                    self.inert.fetch_add(1, Ordering::Relaxed);
                }
                // 扩展名兜底的重定向同样计数：真实列表里大量 uBO 资源名（`chartbeat.js`）
                // 只能按扩展名降级到同类空资源，需要让"降级了多少条"可观测。
                if has_fallback_redirect(&rule) {
                    self.fallback_redirects.fetch_add(1, Ordering::Relaxed);
                }
                // 预取过键就走"已准备"分支，否则回落到原路径（单条装载/暂存区关闭）。
                let inserted = match hash {
                    Some(hash) => build.insert_primary_prepared(rule, hash),
                    None => build.insert_primary(rule),
                };
                inserted.map_err(|e| RuleError::new(raw, e))?;
                Ok(false)
            }
        }
    }

    /// 冻结之后的解析路径：只接受 `@@` 例外（白名单放行的真实链路：
    /// `zen-net/src/app.rs` 的 `FilterAdapter::allow_rule` 在引擎 finalize 之后
    /// 追加 `@@<rule>`）。主规则与 `$badfilter` 是装载期产物，冻结后无法安全追加
    /// （快照是只读结构，重建会翻倍内存峰值），这里显式报错而不是静默丢规则。
    fn parse_rule_after_freeze(
        &self,
        raw: &str,
        filter_name: Option<&str>,
    ) -> Result<bool, RuleError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(RuleError::new(raw, "empty rule"));
        }
        if raw.starts_with('!') || raw.starts_with('#') || raw.starts_with('[') {
            return Ok(false);
        }
        // `$$script[...]` 这类 HTML 过滤语法：冻结前后都是"认下来但不生效"。
        if raw.contains("$$") {
            self.inert.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        if parse_hosts_line(raw).is_some() {
            return Err(RuleError::new(
                raw,
                "rules engine is frozen: hosts rules can only be loaded before finalize",
            ));
        }
        if raw.starts_with("@@") {
            let exception = ExceptionRule::parse(raw, filter_name)?;
            if exception.rule.is_badfilter() {
                return Err(RuleError::new(
                    raw,
                    "rules engine is frozen: $badfilter can only be loaded before finalize",
                ));
            }
            if exception.rule.is_inert() {
                self.inert.fetch_add(1, Ordering::Relaxed);
            }
            if has_fallback_redirect(&exception.rule) {
                self.fallback_redirects.fetch_add(1, Ordering::Relaxed);
            }
            let Some(snapshot) = self.snapshot() else {
                return Err(RuleError::new(raw, "rules engine has no published snapshot"));
            };
            snapshot.push_live_exception(Arc::new(exception));
            return Ok(true);
        }
        Err(RuleError::new(
            raw,
            "rules engine is frozen: block rules can only be loaded before finalize \
             (only @@ exception rules may be appended at runtime)",
        ))
    }

    /// 计算本次请求命中的元素隐藏例外（Go `NetworkRules.ActiveExceptions` 的注入侧形态）。
    ///
    /// 只有**文档请求**才有注入阶段：`Sec-Fetch-Dest` 缺失或不是 document / iframe /
    /// frame 时恒返回 [`Exemption::NONE`]（Go `exemption.IsDocumentDest`，
    /// `zen-desktop/internal/exemption/exemption.go:78`）。多条例外命中时按位取并集；
    /// 被 `$badfilter` 禁用的例外规则跳过（判定口径与 [`Self::modify_req`] 一致）。
    pub fn active_exemptions(&self, req: &ReqInfo) -> Exemption {
        // 防御: 非文档请求没有注入阶段，若在此汇总豁免位，下游无法区分"没有豁免"与
        // "这个请求本来就不该用豁免" | 依据: zen-desktop/internal/exemption/exemption.go:78
        // | 移除: 注入阶段能拿到独立于 Sec-Fetch-Dest 的文档上下文之后
        let Some(dest) = req.header("Sec-Fetch-Dest") else {
            return Exemption::NONE;
        };
        if !is_document_dest(dest) {
            return Exemption::NONE;
        }

        match self.snapshot() {
            Some(snapshot) => Self::active_exemptions_frozen(snapshot, req),
            None => {
        let mut guard = self.builder_lock();
        match guard.as_mut() {
            Some(build) => {
                build.publish_primary_staged();
                Self::active_exemptions_building(build, req)
            }
            None => Exemption::NONE,
        }
            }
        }
    }

    /// 冻结态：零锁（一次原子 load 拿快照，之后只读）。
    fn active_exemptions_frozen(snapshot: &EngineSnapshot, req: &ReqInfo) -> Exemption {
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let disabled = snapshot.has_disable.then_some(&snapshot.disable);

        let mut exemption = Exemption::NONE;
        for exception in snapshot.exceptions.get_filtered(&url, |exception| {
            exception.should_match_req_ctx(&ctx)
                && !disabled.is_some_and(|state| {
                    state.is_disabled(&exception.rule, ctx.document_host())
                })
        }) {
            // 旧实现这里还会再调一次 `should_match_req`；`prefilter_req`（本处谓词）就是
            // 同一个"只判修饰符"的谓词，重复调用只增不改结果（docs/RULES_AUDIT.md A3）。
            exemption = exemption.union(exception.exemption());
        }
        // 冻结后追加的例外（白名单放行）：同样参与豁免汇总。
        for exception in snapshot.live_exceptions() {
            if exception.should_match_req_ctx(&ctx)
                && !disabled.is_some_and(|state| {
                    state.is_disabled(&exception.rule, ctx.document_host())
                })
            {
                exemption = exemption.union(exception.exemption());
            }
        }
        exemption
    }

    /// 装载期：持有 builder 锁读，语义与旧实现逐条相同。
    fn active_exemptions_building(build: &BuildState, req: &ReqInfo) -> Exemption {
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let disabled = build.has_disable.then_some(&build.disable);

        let mut exemption = Exemption::NONE;
        for exception in build.exceptions.get_filtered(&url, |exception| {
            exception.should_match_req_ctx(&ctx)
                && !disabled.is_some_and(|state| {
                    state.is_disabled(&exception.rule, ctx.document_host())
                })
        }) {
            exemption = exemption.union(exception.exemption());
        }
        exemption
    }

    /// Go: `NetworkRules.ModifyReq`（networkrules.go:60）。
    pub fn modify_req(&self, req: &mut ReqInfo) -> ApplyReqResult {
        // 详情面板：每次判定重新收集命中来源，早退分支不会留下上一次的残留值。
        req.rule_sources.clear();
        match self.snapshot() {
            Some(snapshot) => Self::modify_req_frozen(snapshot, req),
            None => {
        let mut guard = self.builder_lock();
        match guard.as_mut() {
            Some(build) => {
                build.publish_primary_staged();
                Self::modify_req_building(build, req)
            }
            None => ApplyReqResult::default(),
        }
            }
        }
    }

    /// 冻结态请求判定：请求热路径，只有一次原子 load，之后零锁。
    fn modify_req_frozen(snapshot: &EngineSnapshot, req: &mut ReqInfo) -> ApplyReqResult {
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let disabled = snapshot.has_disable.then_some(&snapshot.disable);
        let initial_url = req.full_url();
        // 原始 query（`finish_modify_req` 改它之前）：本地可改闸门拿它判断 `$removeparam`
        // 有没有东西可删。空 query 视同无 query（尾段也是 `filter(|raw| !raw.is_empty())`）。
        let raw_query = req.url.query().filter(|raw| !raw.is_empty());

        // 判定顺序：本地可改闸门 → 廉价必要条件（$document 门＋修饰符）→ 部分禁用 →
        // URL/正则匹配。都是纯谓词、都是合取项，顺序不影响结果集。
        // URL/正则匹配已由存储层完成：tree 候选在 store.rs:1149 判过 `matches_url`，
        // regexp 候选在 store.rs:1206 判过；generic 候选的模式恒为空（唯一样本来源
        // store.rs:653-655），空模式 `pattern_matches` 恒真（rule.rs:1616-1617）。
        // 因此调用方不再重复 `matches_url`（原 `primary.retain(...)` 对每条候选恒真）。
        // 第一道闸门对齐上游 #887：只读规则自身修饰符集合（零分配、不碰 URL），把默认列表
        // 里那批"跑了也删不到参数的通用规则"挡在完整判定之外。
        // `may_affect_request` 进一步剔除请求侧必然无改动的规则：纯响应侧动作
        // （`$csp/$permissions/$replace/$remove-js-constant/$scramblejs/$jsonprune`）与
        // 本请求上不可能生效的动作（请求无对应头的 `$removeheader`、无 `Cookie` 头或带
        // `max_age` 的 `$cookie`）。它们在 `finish_modify_req` 中既不拦截、不改写请求也不
        // 重定向，只会被逐条空转（corpus-app11 实测 435 条候选/请求全部是通用 `$cookie`
        // 规则）；按 `rule.rs` 的 `may_affect_request` 说明，请求侧结果与保留全部候选时逐位相同。
        // 2026-12-16 `$cookie` 精确名反查：仅当请求 `Cookie` 头出现同名 cookie 时才把
        // `cookie_by_name` 命中的 generic 下标并入候选（`ZEN_COOKIE_INDEX=0` 时表为空、恒不
        // 追加）；其余规则（非精确/混合/带查询修饰符的 `$cookie` 及非 cookie 规则）仍走原
        // 候选面。候选仍走同一排序去重与完整 prefilter，结果集与全扫逐位一致。
        let mut cookie_extra: Vec<u32> = Vec::new();
        snapshot
            .primary
            .request_cookie_candidates(req, &mut cookie_extra);
        let primary: Vec<RuleHandle> = snapshot
            .primary
            .get_filtered_hosts_with_extra(
                &url,
                ctx.request_domain_host(),
                |rule| {
                    rule.may_affect_request(req)
                        && rule.may_modify_req(raw_query)
                        && rule.prefilter_req_ctx(&ctx)
                        && !disabled.is_some_and(|state| state.is_disabled(rule, ctx.document_host()))
                },
                &cookie_extra,
            );

        if primary.is_empty() {
            return ApplyReqResult::default();
        }

        // 例外规则的 `should_match_req` 本身就是"只判修饰符"（URL 匹配由存储层完成），
        // 旧实现把它调了两次，判定结果不变、只多花一遍修饰符求值（A3）。
        let mut exceptions: Vec<Arc<ExceptionRule>> =
            snapshot.exceptions.get_filtered(&url, |exception| {
                exception.should_match_req_ctx(&ctx)
                    && !disabled.is_some_and(|state| {
                        state.is_disabled(&exception.rule, ctx.document_host())
                    })
            });
        // 冻结后追加的例外（白名单放行）：与既有例外同权参与取消。
        for exception in snapshot.live_exceptions() {
            if exception.should_match_req_ctx(&ctx)
                && !disabled.is_some_and(|state| {
                    state.is_disabled(&exception.rule, ctx.document_host())
                })
            {
                exceptions.push(exception);
            }
        }

        Self::finish_modify_req(req, initial_url, primary, exceptions)
    }

    /// 「该请求是否可能触发**响应体改写**」——代理据此决定是否缓冲响应正文。
    ///
    /// 语义：存在一条会改正文的规则（[`Rule::may_rewrite_body`]），其请求侧条件
    /// （修饰符 / 部分禁用 / URL）能命中该请求。
    ///
    /// 实现复用命中路径的候选索引：与 [`Self::modify_req`] 同一套 `get_filtered_hosts`，
    /// URL 匹配由存储层完成（tree/regexp 在 store 内匹配，generic 空模式恒真，见
    /// `modify_req_frozen` 注释），只把候选闸门从 `may_modify_req` 换成
    /// `may_rewrite_body`，因此开销是 O(前缀候选) 而不是全量 N 条
    /// （实测单次耗时见 `docs/YOUTUBE_ADS_20261213.md`）。
    ///
    /// **保守上界**：不看例外取消。`@@` 例外只会让改写不生效，返回 `true` 只是让代理
    /// 多缓冲一次正文，不会造成漏改写；反过来因例外返回 `false` 才是错的。
    pub fn may_modify_response(&self, req: &ReqInfo) -> bool {
        match self.snapshot() {
            Some(snapshot) => Self::may_modify_response_frozen(snapshot, req),
            None => {
                let mut guard = self.builder_lock();
                match guard.as_mut() {
                    Some(build) => Self::may_modify_response_building(build, req),
                    None => false,
                }
            }
        }
    }

    /// 冻结态：复用 [`Self::modify_req_frozen`] 的候选路径（零锁，一次原子 load）。
    fn may_modify_response_frozen(snapshot: &EngineSnapshot, req: &ReqInfo) -> bool {
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let disabled = snapshot.has_disable.then_some(&snapshot.disable);
        !snapshot
            .primary
            .get_filtered_hosts(&url, ctx.request_domain_host(), |rule| {
                rule.may_rewrite_body()
                    && rule.prefilter_req_ctx(&ctx)
                    && !disabled.is_some_and(|state| state.is_disabled(rule, ctx.document_host()))
            })
            .is_empty()
    }

    /// 装载期（未 finalize）：与冻结态逐条一致，读 builder（持锁）。
    fn may_modify_response_building(build: &mut BuildState, req: &ReqInfo) -> bool {
        // W3（2026-12-10）：装载期规则先落在跨列表暂存区，`get_filtered` 看不到；
        // 与 `rule_views` 的装载期分支同口径先落地，否则"刚解析、还没 finalize"的请求
        // 会被误判为无需缓冲。生产链只在 finalize 之后读（走 `snapshot()` 分支），
        // 不受这一步影响；去重计数照旧累加（与 `rule_views` 完全一致）。
        build.publish_primary_staged();
        // 1b-B（2026-12-16）：flat 装载态在响应判定读 `primary` 前物化树（候选集同冻结态）。
        build.primary.ensure_tree();
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let disabled = build.has_disable.then_some(&build.disable);
        !build
            .primary
            .get_filtered(&url, |rule| {
                rule.may_rewrite_body()
                    && rule.prefilter_req_ctx(&ctx)
                    && !disabled.is_some_and(|state| state.is_disabled(rule, ctx.document_host()))
            })
            .is_empty()
    }

    /// 装载期请求判定：与旧实现逐条相同，读 builder（持锁）。
    fn modify_req_building(build: &mut BuildState, req: &mut ReqInfo) -> ApplyReqResult {
        // 1b-B（2026-12-16）：flat 装载态在首次请求判定前把树按当前幸存者物化
        // （调用点已 publish；物化后走 F 同一查询/保留逻辑，语义等价）。
        build.primary.ensure_tree();
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let disabled = build.has_disable.then_some(&build.disable);
        let initial_url = req.full_url();
        // 与冻结态同一个闸门：装载期路径必须与冻结态判定逐条一致。
        let raw_query = req.url.query().filter(|raw| !raw.is_empty());

        // URL 匹配同冻结态：tree/regexp 由 `RuleStore::get_filtered` 判（store.rs:698,713），
        // generic 空模式恒真；不再在调用方重复 `matches_url`。
        let primary: Vec<RuleHandle> = build.primary.get_filtered(&url, |rule| {
            rule.may_affect_request(req)
                && rule.may_modify_req(raw_query)
                && rule.prefilter_req_ctx(&ctx)
                && !disabled.is_some_and(|state| state.is_disabled(rule, ctx.document_host()))
        });

        if primary.is_empty() {
            return ApplyReqResult::default();
        }

        let exceptions: Vec<Arc<ExceptionRule>> =
            build.exceptions.get_filtered(&url, |exception| {
                exception.should_match_req_ctx(&ctx)
                    && !disabled.is_some_and(|state| {
                        state.is_disabled(&exception.rule, ctx.document_host())
                    })
            });

        Self::finish_modify_req(req, initial_url, primary, exceptions)
    }

    /// Go `RemoveParamEligible` 的 body 判据（`ContentLength != 0`）：
    /// Rust 侧按 `Content-Length` 头与 `Transfer-Encoding: chunked` 还原
    /// （chunked 在 Go 里是 `ContentLength == -1`，同样 != 0，即视为有 body）。
    fn request_has_body(req: &ReqInfo) -> bool {
        if let Some(raw) = req.header("content-length") {
            if let Ok(len) = raw.trim().parse::<u64>() {
                return len != 0;
            }
        }
        req.header("transfer-encoding")
            .map(|value| {
                value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            })
            .unwrap_or(false)
    }

    /// 请求候选集（主规则＋例外规则）已就绪后的公共判定尾段。
    fn finish_modify_req(
        req: &mut ReqInfo,
        initial_url: String,
        primary: Vec<RuleHandle>,
        exceptions: Vec<Arc<ExceptionRule>>,
    ) -> ApplyReqResult {

        // Go B7：查询改写只删**原始编码段**，不重排、不重编码（networkrules.go:402-406）。
        // `RawQuery==""` 时给 `None`，对应 Go 的 `qs == nil`（不适用）。
        //
        // 惰性拆段（2026-12-11）：此前在进规则循环**之前**无条件把 query 拆成
        // `Vec<String>`，没有候选规则带查询修饰符时白付一次分配；探针实测因此多出
        // 864 次分配/请求（`docs\ENGINE_CORE_DESIGN.md` §9.8）。现在改为"真出现
        // 带查询修饰符的候选规则时才拆一次"，与 Go 的 `QueryState` 按需 acquire 同序。
        let mut segments: Option<Vec<String>> = None;

        // Go: 方法 / body 白名单在整轮 ModifyReq 前统一判定（RemoveParamEligible，
        // removeparam.go:80-96）；不合规时 `$removeparam` 全部不生效。
        let method = req.method.as_str().to_string();
        let has_body = Self::request_has_body(req);

        let mut applied: Vec<RuleHandle> = Vec::new();
        let mut should_block = false;
        let mut redirect_url: Option<String> = None;
        let mut query_modified = false;

        // 取消表预计算（2026-12-11 落地）：`ReqCtx` 的每个字段都是 req 的纯函数
        // （rule.rs:969-973），因此 req 未被改写前，整轮取消结果只与「初始 req」有关
        // ⇒ 一次算完与逐候重建等价（A/B 同批 p50 868.33→645.23 µs，哈希逐位不变）。
        // 一旦某条规则改写了 req（`modified`），后面的规则必须按新 req 重算（与 Go 的惰性
        // `ex.Cancels(r)` 同序），故置 `cancels_valid=false` 回退到逐候重建。
        let cancel_table: Option<Vec<bool>> = if exceptions.is_empty() {
            None
        } else {
            #[cfg(test)]
            fastpath_probe::ctx_build_note();
            let ctx = ReqCtx::new(req);
            Some(
                primary
                    .iter()
                    .map(|rule| exceptions.iter().any(|e| e.cancels_ctx(rule, &ctx, false)))
                    .collect(),
            )
        };
        let mut cancels_valid = cancel_table.is_some();

        for (cancel_idx, rule) in primary.into_iter().enumerate() {
            #[cfg(test)]
            fastpath_probe::cand_tally(&rule, exceptions.is_empty());
            let a = fastpath_probe::alloc_peek();
            // 例外取消改成 Go B2/H3 的**按请求**阶梯（`ExceptionRule::cancels_ctx`）。
            // `ReqCtx` 借用 `&ReqInfo`，而循环内要用 `&mut req` 改 URL；有改写时按末迭代重建。
            let cancelled = if exceptions.is_empty() {
                false
            } else if cancels_valid {
                cancel_table
                    .as_ref()
                    .map(|table| table[cancel_idx])
                    .unwrap_or(false)
            } else {
                #[cfg(test)]
                fastpath_probe::ctx_build_note();
                let ctx = ReqCtx::new(req);
                exceptions.iter().any(|e| e.cancels_ctx(&rule, &ctx, false))
            };
            fastpath_probe::finish_note(0, a);
            if cancelled {
                continue;
            }
            // Go: 无动作无查询 → 直接拦截并结束（networkrules.go:84-88）。
            if rule.should_block_req() {
                applied.push(rule);
                should_block = true;
                break;
            }

            let a = fastpath_probe::alloc_peek();
            let mut modified = rule.modify_req(req);
            fastpath_probe::finish_note(1, a);
            // 惰性：只有该规则真的带查询修饰符（当前仅 `$removeparam`）时才拆段；
            // `RemoveParam::modify_query` 对空列表恒返回 false（removeparam.rs:127-129），
            // 因此"无 query"与"拆成空列表"行为等价。
            let a = fastpath_probe::alloc_peek();
            let mut split_slot_done = false;
            if !rule.queries().is_empty() {
                let segments = segments.get_or_insert_with(|| {
                    req.url
                        .query()
                        .filter(|raw| !raw.is_empty())
                        .map(|raw| raw.split('&').map(|seg| seg.to_string()).collect::<Vec<_>>())
                        .unwrap_or_default()
                });
                fastpath_probe::finish_note(2, a);
                split_slot_done = true;
                let a_query = fastpath_probe::alloc_peek();
                if rule.modify_req_query(segments, &method, has_body) {
                    query_modified = true;
                    // Go networkrules.go:59-68：查询被改写同样算 modified，
                    // 规则要计入 applied（只删参数的规则没有其它副作用）。
                    modified = true;
                }
                fastpath_probe::finish_note(5, a_query);
            }
            if !split_slot_done {
                fastpath_probe::finish_note(2, a);
            }
            // 规则改写了 req（URL/头/方法）⇒ 预计算取消表作废，后续规则回到逐候重建。
            if modified {
                cancels_valid = false;
            }
            let a = fastpath_probe::alloc_peek();
            if rule.has_redirect() {
                if let Some(target) = rule.resolve_redirect(&initial_url) {
                    redirect_url = Some(target);
                }
            }
            fastpath_probe::finish_note(3, a);
            let a = fastpath_probe::alloc_peek();
            if modified || rule.has_redirect() {
                applied.push(rule);
            }
            fastpath_probe::finish_note(4, a);
        }

        if query_modified {
            if let Some(segments) = &segments {
                let raw = segments.join("&");
                if raw.is_empty() {
                    req.url.set_query(None);
                } else {
                    req.url.set_query(Some(&raw));
                }
            }
        }

        // Go: 最终 URL 与初始不同则返回新 URL（networkrules.go:105-110）。
        if !should_block && redirect_url.is_none() {
            let final_url = req.full_url();
            if final_url != initial_url {
                redirect_url = Some(final_url);
            }
        }

        // 2026-12-13（用户令）：把命中规则的来源列表名随判定结果带下去，供请求详情面板
        // 逐行显示 `[列表名] 规则`（顺序与 `applied` 一致，engine 侧 `rules` 文本同序）。
        req.rule_sources = applied.iter().map(|rule| rule_source_of(rule)).collect();

        ApplyReqResult {
            applied,
            should_block,
            redirect_url,
        }
    }

    /// Go: `NetworkRules.ModifyRes`（networkrules.go:115）。
    pub fn modify_res(&self, req: &ReqInfo, res: &mut ResInfo) -> zen_core::Result<Vec<RuleHandle>> {
        // 详情面板：每次判定重新收集命中来源，早退分支不会留下上一次的残留值。
        res.rule_sources.clear();
        match self.snapshot() {
            Some(snapshot) => Self::modify_res_frozen(snapshot, req, res),
            None => {
        let mut guard = self.builder_lock();
        match guard.as_mut() {
            Some(build) => {
                build.publish_primary_staged();
                Self::modify_res_building(build, req, res)
            }
            None => Ok(Vec::new()),
        }
            }
        }
    }

    /// 冻结态响应判定：零锁。
    fn modify_res_frozen(
        snapshot: &EngineSnapshot,
        req: &ReqInfo,
        res: &mut ResInfo,
    ) -> zen_core::Result<Vec<RuleHandle>> {
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let disabled = snapshot.has_disable.then_some(&snapshot.disable);

        // 响应条件预筛 → 部分禁用 → URL 匹配（URL 匹配已由存储层完成，不再在调用方
        // 重复 `matches_url`；tree/regexp 在 store 内匹配，generic 空模式恒真）。
        // 上游 #851 的 action 前置闸门：响应侧只有动作修饰符能改响应，无 action 的主规则
        // 既不改写、也不会让 `finish_modify_res` 提前返回（取消逻辑在尾段），跳过它们等价。
        // 例外规则**不加**这道限制（`@@` 必须能取消任意主规则）。
        // 2026-12-16 `$cookie` 精确名反查（响应侧）：遍历全部 `Set-Cookie` 取名字，命中
        // `cookie_by_name` 的下标并入候选；非精确/混合的 `$cookie` 规则在 `cookie_any` 恒评。
        let mut cookie_extra: Vec<u32> = Vec::new();
        snapshot
            .primary
            .response_cookie_candidates(res, &mut cookie_extra);
        // 2026-12-17 响应路径优化（P2）：响应侧跳过纯查询候选（`removeparam_by_param` 桶
        // 只含 `actions.is_empty()` 的规则，见 `store.rs` `removeparam_index_keys`）；
        // 无 `Set-Cookie` 时 `cookie_any` 中纯 cookie 规则不必恒评（混合动作仍保留）。
        let has_set_cookie = res.headers.contains_key("Set-Cookie");
        let primary: Vec<RuleHandle> = snapshot
            .primary
            .get_filtered_hosts_response(
                &url,
                ctx.request_domain_host(),
                |rule| {
                    rule.may_modify_res()
                        && rule.prefilter_res_ctx(Some(&ctx), res)
                        && !disabled.is_some_and(|state| state.is_disabled(rule, ctx.document_host()))
                },
                &cookie_extra,
                has_set_cookie,
            );

        if primary.is_empty() {
            return Ok(Vec::new());
        }

        // `should_match_res_with_req` 已包含响应条件 + URL 匹配，旧实现重复调用了两次。
        let mut exceptions: Vec<Arc<ExceptionRule>> =
            snapshot.exceptions.get_filtered(&url, |exception| {
                exception.should_match_res_with_req_ctx(Some(&ctx), res)
                    && !disabled.is_some_and(|state| {
                        state.is_disabled(&exception.rule, ctx.document_host())
                    })
            });
        // 冻结后追加的例外（白名单放行）：与既有例外同权参与取消。
        for exception in snapshot.live_exceptions() {
            if exception.should_match_res_with_req_ctx(Some(&ctx), res)
                && !disabled.is_some_and(|state| {
                    state.is_disabled(&exception.rule, ctx.document_host())
                })
            {
                exceptions.push(exception);
            }
        }

        Self::finish_modify_res(req, res, primary, exceptions)
    }

    /// 装载期响应判定：与旧实现逐条相同，读 builder（持锁）。
    fn modify_res_building(
        build: &mut BuildState,
        req: &ReqInfo,
        res: &mut ResInfo,
    ) -> zen_core::Result<Vec<RuleHandle>> {
        // 1b-B（2026-12-16）：flat 装载态首次响应判定前物化树（调用点已 publish）。
        build.primary.ensure_tree();
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let disabled = build.has_disable.then_some(&build.disable);

        let primary: Vec<RuleHandle> = build.primary.get_filtered(&url, |rule| {
            rule.may_modify_res()
                && rule.prefilter_res_ctx(Some(&ctx), res)
                && !disabled.is_some_and(|state| state.is_disabled(rule, ctx.document_host()))
        });

        if primary.is_empty() {
            return Ok(Vec::new());
        }

        let exceptions: Vec<Arc<ExceptionRule>> =
            build.exceptions.get_filtered(&url, |exception| {
                exception.should_match_res_with_req_ctx(Some(&ctx), res)
                    && !disabled.is_some_and(|state| {
                        state.is_disabled(&exception.rule, ctx.document_host())
                    })
            });

        Self::finish_modify_res(req, res, primary, exceptions)
    }

    /// 响应候选集已就绪后的公共判定尾段（候选顺序与旧实现一致）。
    fn finish_modify_res(
        req: &ReqInfo,
        res: &mut ResInfo,
        primary: Vec<RuleHandle>,
        exceptions: Vec<Arc<ExceptionRule>>,
    ) -> zen_core::Result<Vec<RuleHandle>> {
        let mut applied: Vec<RuleHandle> = Vec::new();
        // 响应侧例外取消同样走按请求阶梯（参考 Go `ModifyRes` 的 CancelsRes 前置门；
        // 这里用请求侧 `cancels_ctx`，`$document`/裸例外/条件型例外同样生效）。
        let ctx = ReqCtx::new(req);
        // 2026-12-17 响应路径优化（P1）：连续/相邻的纯 `$cookie` 规则合并成一次
        // Set-Cookie 快照 + 逐条串行重写 + 一次回写。每条规则改写后立即按 HeaderValue
        // 校验并丢弃非法行（与旧逐条路径时序一致：后续规则看不到被丢弃的行，applied/
        // rule_sources 也不计入）；遇到任何非纯 cookie 规则先把批次物化回 `res`，保证
        // 该规则看到与逐条 `modify_res` 相同的头状态（如 `$removeheader=set-cookie`）。
        let mut cookie_batch: Option<CookieBatch> = None;
        for rule in primary {
            if exceptions.iter().any(|e| e.cancels_ctx(&rule, &ctx, false)) {
                continue;
            }
            if let Some(cookie) = rule.pure_cookie_action() {
                let batch = cookie_batch.get_or_insert_with(|| CookieBatch::capture(res));
                if batch.apply(cookie) {
                    applied.push(rule);
                }
                continue;
            }
            if let Some(batch) = cookie_batch.take() {
                batch.flush(res);
            }
            let modified = rule
                .modify_res(req, res)
                .map_err(|e| {
                    ZenError::new(ErrorKind::RuleParse, format!("{}: {}", rule.raw(), e))
                })?;
            if modified {
                applied.push(rule);
            }
        }
        if let Some(batch) = cookie_batch.take() {
            batch.flush(res);
        }
        // 2026-12-13（用户令）：响应级命中的来源列表名随结果带下去（详情面板用）。
        res.rule_sources = applied.iter().map(|rule| rule_source_of(rule)).collect();
        Ok(applied)
    }

    /// 取一次 badfilter 结算视图（未结算过 ⇒ `None`，热路径零成本）。
    ///
    /// W1 之后冻结态直接借快照里的只读结算结果（零锁）；只有装载期才会持有 builder 锁。
    pub fn disable_guard(&self) -> Option<DisableGuard<'_>> {
        match self.snapshot() {
            Some(snapshot) => snapshot.has_disable.then(|| DisableGuard {
                state: DisableGuardState::Frozen(&snapshot.disable),
            }),
            None => {
                let guard = self.builder_lock();
                let has_disable = guard
                    .as_ref()
                    .is_some_and(|build| build.has_disable);
                has_disable.then(|| DisableGuard {
                    state: DisableGuardState::Building(guard),
                })
            }
        }
    }

    /// 解析本请求的域级禁用视图（[`DisabledKeys`]）：只遍历 `partial` 登记表，不动候选规则。
    ///
    /// 未结算过 badfilter（`has_disable == false`）或登记表为空时返回空视图，零分配、零查表。
    pub fn disabled_keys(&self, host: &str) -> DisabledKeys {
        match self.snapshot() {
            Some(snapshot) => {
                if !snapshot.has_disable {
                    return DisabledKeys::default();
                }
                Self::disabled_keys_of(&snapshot.disable, host)
            }
            None => {
                let guard = self.builder_lock();
                let Some(build) = guard.as_ref() else {
                    return DisabledKeys::default();
                };
                if !build.has_disable {
                    return DisabledKeys::default();
                }
                Self::disabled_keys_of(&build.disable, host)
            }
        }
    }

    fn disabled_keys_of(state: &DisableState, host: &str) -> DisabledKeys {
        let mut entries: Vec<(u32, String)> = Vec::new();
        for (key, partials) in &state.partial {
            for partial in partials {
                if partial
                    .domains
                    .iter()
                    .any(|domain| domain.matches_host_entries(host))
                {
                    entries.push((*key, partial.text.clone()));
                }
            }
        }
        DisabledKeys { entries }
    }

    /// 单次判定（测试/外部查询用；请求热路径请用 [`Self::disable_guard`] 复用读锁）。
    pub fn rule_disabled_for(&self, rule: &Rule, host: &str) -> bool {
        self.disable_guard()
            .map(|guard| guard.disabled(rule, host))
            .unwrap_or(false)
    }

    /// 结算全部 `$badfilter`（Go `applyBadfilters`）：返回被整条禁用并移除的规则数。
    /// 域级部分禁用不删除规则，而是记录生效域，查询期过滤。
    ///
    /// 2026-12-10 装载侧性能（`docs/LOAD_PERF.md`）：旧实现对 435k 条已装载规则**每条**
    /// 拼两份 `String`（`text_without_badfilter()` / `text_without_domain()`）再查表，
    /// 结算完的 `retain` 里还要再拼一遍（实测 badfilter 阶段 490ms）。现改为：
    /// 1) 整条禁用：直接借用 `raw()` 查 `full_texts`；
    /// 2) 域级部分禁用：用已算好的 `Rule::disable_key()`（u32 流式指纹）建
    ///    `key → 登记项下标` 映射，命中后才回比 `text_without_domain()` 原文；
    /// 3) `retain` 同样只查不拼。
    ///
    /// 等值前提：**已装载规则不可能带 `$badfilter` 修饰符**——`parse_rule` 解析后立刻把
    /// 它分流给 [`Self::record_badfilter`]，不插入存储；因此
    /// `text_without_badfilter() == raw()`。反证：同数据全量 425,827 条逐条真算比对
    /// `primary_mismatch=0 / exception_mismatch=0`（探针 `INVARIANT` 行，
    /// `测试临时\loadperf-20261210_0305\logs\probe_before_*.log`）。
    pub fn apply_badfilters(&self) -> usize {
        // 冻结后快照只读：`$badfilter` 是装载期指令，这里显式跳过（不静默重建快照）。
        let mut guard = self.builder_lock();
        let Some(build) = guard.as_mut() else {
            zen_core::zlog_debug!("apply_badfilters after freeze: skipped");
            return 0;
        };
        // W3：badfilter 结算要读主规则集，之前先把跨列表暂存区灌进 store。
        build.publish_primary_staged();
        let rules: Vec<RuleHandle> = build.badfilter_rules.clone();

        let mut registry = BadfilterRegistry::default();
        for rule in &rules {
            registry.add(rule);
        }
        if registry.is_empty() {
            return 0;
        }

        // 1b-C（2026-12-16）：badfilter 扫描收束（判定与顺序逐条不变）：
        // - 整条禁用改 `full_by_key`（FNV-1a 32 ← `full_text` 字节）：装载期只对 122 条
        //   登记键算指纹，扫描期每条规则只算一次 `raw()` 的 FNV 并查 u32 表；命中后回比
        //   `entries[index].full_text == raw` 原文（32 位碰撞只多一次字符串比较）；
        // - 域级部分禁用 `partial_by_key` 改 `FnvBuild`（u32 键）；
        // - `drop_ids` 改 `FnvBuild`（usize 键，retain 里 ~85 万次查表）；
        // - 扫描直接借 `all_slice()`，省掉 `collect_all()` 的 865k Arc 克隆 / Vec 分配。
        let entries = registry.entries();
        let mut full_by_key: HashMap<u32, Vec<usize>, FnvBuild> = HashMap::with_hasher(FnvBuild);
        for (index, entry) in entries.iter().enumerate() {
            full_by_key
                .entry(crate::rule::fnv1a32(entry.full_text.as_bytes(), 0x811c_9dc5))
                .or_default()
                .push(index);
        }
        let mut partial_by_key: HashMap<u32, Vec<usize>, FnvBuild> = HashMap::with_hasher(FnvBuild);
        for (index, rule) in rules.iter().enumerate() {
            if entries[index].domains.is_some() {
                partial_by_key
                    .entry(rule.disable_key())
                    .or_default()
                    .push(index);
            }
        }

        let mut state = DisableState::default();
        let mut disabled = 0usize;
        // 待摘除规则的元素身份（`Arc::as_ptr`）：`retain` 要扫五个集合（≈125 万次判定），
        // 按文本判会逐次解引用独立的 `Rule` 堆对象（随机访存），按身份判只是一次查表。
        let mut drop_ids: std::collections::HashSet<usize, FnvBuild> =
            std::collections::HashSet::with_hasher(FnvBuild);

        // O2（loadopt-safe 2026-12-17）：规则数够多且线程数 >1 时把只读扫描搬进工作线程；
        // 命中按 chunk 顺序回主线程落账，`state.full` 内容与 `state.partial` 各键下顺序与串行逐位一致。
        let scan_threads = badfilter_threads();
        let primary_all = build.primary.all_slice();
        if scan_threads > 1 && primary_all.len() >= BADFILTER_PARALLEL_MIN {
            let chunk = primary_all
                .len()
                .div_ceil(scan_threads.saturating_mul(4))
                .max(512);
            let hits: Vec<Vec<BadfilterScanHit<'_>>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(primary_all.len().div_ceil(chunk));
                for chunk_rules in primary_all.chunks(chunk) {
                    let full_by_key = &full_by_key;
                    let partial_by_key = &partial_by_key;
                    let registry = &registry;
                    handles.push(scope.spawn(move || {
                        // 稀疏回传：只带命中项（本语料 45/865k），不把 ~53 万条 None 占位
                        // 跨线程搬回（会多占 ~12–13MB 瞬时峰值）。
                        chunk_rules
                            .iter()
                            .filter_map(|rule| {
                                match scan_badfilter_rule(
                                    Arc::as_ptr(rule) as usize,
                                    rule,
                                    full_by_key,
                                    partial_by_key,
                                    registry,
                                ) {
                                    BadfilterScanHit::None => None,
                                    hit => Some(hit),
                                }
                            })
                            .collect::<Vec<_>>()
                    }));
                }
                handles
                    .into_iter()
                    .map(|handle| {
                        handle.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    })
                    .collect()
            });
            for hit in hits.into_iter().flatten() {
                match hit {
                    BadfilterScanHit::None => {}
                    BadfilterScanHit::Full { id, raw } => {
                        drop_ids.insert(id);
                        state.full.insert(raw.to_string());
                        disabled += 1;
                    }
                    BadfilterScanHit::Partial { key, text, domains } => {
                        state
                            .partial
                            .entry(key)
                            .or_default()
                            .push(PartialDisable { text, domains });
                    }
                }
            }
        } else {
            for rule in primary_all {
                match scan_badfilter_rule(
                    Arc::as_ptr(rule) as usize,
                    rule,
                    &full_by_key,
                    &partial_by_key,
                    &registry,
                ) {
                    BadfilterScanHit::None => {}
                    BadfilterScanHit::Full { id, raw } => {
                        drop_ids.insert(id);
                        state.full.insert(raw.to_string());
                        disabled += 1;
                    }
                    BadfilterScanHit::Partial { key, text, domains } => {
                        state
                            .partial
                            .entry(key)
                            .or_default()
                            .push(PartialDisable { text, domains });
                    }
                }
            }
        }

        for exception in build.exceptions.all_slice() {
            let rule = &exception.rule;
            let raw = rule.raw();
            if !full_by_key.is_empty() {
                if let Some(indices) =
                    full_by_key.get(&crate::rule::fnv1a32(raw.as_bytes(), 0x811c_9dc5))
                {
                    if indices.iter().any(|&index| entries[index].full_text == raw) {
                        drop_ids.insert(Arc::as_ptr(exception) as usize);
                        state.full.insert(raw.to_string());
                        disabled += 1;
                        continue;
                    }
                }
            }
            if !partial_by_key.is_empty() {
                if let Some(indices) = partial_by_key.get(&rule.disable_key()) {
                    if let Some((text, domains)) = Self::match_partial(&registry, indices, rule) {
                        state
                            .partial
                            .entry(rule.disable_key())
                            .or_default()
                            .push(PartialDisable { text, domains });
                    }
                }
            }
        }

        // 整条禁用的规则直接从存储移除（Go 是打标记，语义等价且省内存）。
        //
        // 摘除按元素身份查 `drop_ids`：不解引用 `Rule`、不拼文本、不取锁。
        let removed = if disabled > 0 {
            // F（2026-12-16）：树剪枝延迟到 freeze，保留谓词需 `'static` → 共享只读集合。
            let drop_ids = std::sync::Arc::new(drop_ids);
            let primary_ids = std::sync::Arc::clone(&drop_ids);
            let mut removed = build.primary.retain_by_identity(
                |rule| Arc::as_ptr(rule) as usize,
                move |id| !primary_ids.contains(&id),
            );
            let exception_ids = std::sync::Arc::clone(&drop_ids);
            removed += build.exceptions.retain_by_identity(
                |exception| Arc::as_ptr(exception) as usize,
                move |id| !exception_ids.contains(&id),
            );
            removed
        } else {
            0
        };
        build.disable = state;
        build.has_disable = true;
        build.badfilter_disabled = removed;
        removed
    }

    /// 域级部分禁用回比（只在 `disable_key` 命中时调用，命中率极低）：
    /// 返回该规则的（归一化原文, 生效域集合）；`None` ＝指纹碰撞或没有匹配登记项。
    fn match_partial(
        registry: &BadfilterRegistry,
        indices: &[usize],
        rule: &Rule,
    ) -> Option<(String, Vec<Domain>)> {
        let mut normalized: Option<String> = None;
        let mut domains: Vec<Domain> = Vec::new();
        for &index in indices {
            let entry = &registry.entries()[index];
            let text = normalized.get_or_insert_with(|| rule.text_without_domain());
            if entry.normalized_text == *text {
                domains.extend(entry.domains.clone());
            }
        }
        if domains.is_empty() {
            return None;
        }
        Some((normalized.unwrap_or_else(|| rule.text_without_domain()), domains))
    }

    /// 覆盖去重（Go `NetworkRules.Dedup`），只执行一次；返回删除条数。
    ///
    /// **W1 冻结点**：去重是装载期的最后一站，这里把 builder 收走、冻成
    /// [`EngineSnapshot`] 并一次发布——之后所有请求走零锁快路径。
    pub fn dedup(&self) -> usize {
        if self.dedup_done.swap(true, Ordering::AcqRel) {
            return 0;
        }

        let mut guard = self.builder_lock();
        let Some(mut build) = guard.take() else {
            drop(guard);
            // 防御: CAS 与 builder 状态理论上同步（冻结只在 dedup 里发生）；
            // 万一被 future 代码改成"先 publish 后 dedup"，这里不重复去重。
            // | 依据: crates/zen-rules/src/networkrules.rs:dedup（CAS armed 语义）
            // | 移除: 出现第二个冻结入口时统一它
            return 0;
        };
        drop(guard);

        // W3（2026-12-10）跨列表同文本去重：把装载期暂存区灌进 store，
        // 累计折叠实例数（含装载期已被 materialize 消耗的部分）计入 `removed`。
        build.publish_primary_staged();
        let cross_merged = build.staged_merged_cross_list;
        let store_duplicates = build.primary.take_duplicate_count()
            + build.exceptions.take_duplicate_count();
        let line_duplicate_merged = build.staged_merged_same_list + store_duplicates;
        let mut removed = line_duplicate_merged + cross_merged;

        // 2026-12-10 装载侧性能：借用视图（`coverage_info_ref`）代替每趟分配 String 的
        // `coverage_info`；摘除按元素身份（`Arc::as_ptr`）而不是重新解析 pattern。
        // 判定与保留顺序不变（`docs/LOAD_PERF.md`）。
        let coverage_primary = coverage_dedup_store(
            &mut build.primary,
            |rule| coverage_info_ref(rule),
            |rule| Arc::as_ptr(rule) as usize,
        );
        let coverage_exceptions = coverage_dedup_store(
            &mut build.exceptions,
            |exception| coverage_info_ref(&exception.rule),
            |exception| Arc::as_ptr(exception) as usize,
        );
        let coverage_removed = coverage_primary + coverage_exceptions;
        removed += coverage_removed;

        // W3：把四类拆账快照写进只读字段（供探针/诊断拆 `removed`，不改判定路径）。
        let breakdown = DedupBreakdown {
            badfilter_disabled: build.badfilter_disabled,
            line_duplicate_merged,
            cross_list_merged: cross_merged,
            coverage_removed,
        };
        *self
            .dedup_breakdown
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(breakdown);

        // 生产链路（`zen-net/src/app.rs`）里 `finalize()` 的 compact 在 dedup 之后才调用，
        // 冻结后结构只读，再也收不回来；这里把收缩提前到冻结点之前，等价且不丢收益。
        build.primary.compact();
        build.exceptions.compact();
        // 装载期结束：arena 关闭写入（之后追加的 `@@` 白名单例外走自有 `Box<str>`）。
        // 正确性不依赖这一步（分块地址固定、arena 由每条规则的 `Arc` 钉住），它只是把
        // "冻结后不再增长"变成 `debug_assert` 可检查的状态。
        build.arena.freeze();
        self.publish(build);
        removed
    }

    /// W3（2026-12-10）：去重四类拆账快照（`None` ＝ 尚未冻结/未执行 `dedup()`）。
    ///
    /// 只读访问器，不触发任何结算；`removed_total()` 等于 `dedup()` 的返回值口径
    /// （跨列表折叠＋列表内重复＋覆盖去重），`badfilter_disabled` 单独来自
    /// [`NetworkRules::apply_badfilters`] 的返回值。
    pub fn dedup_breakdown(&self) -> Option<DedupBreakdown> {
        *self
            .dedup_breakdown
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// W3（2026-12-10）：列表内完全相同的重复规则数（只读访问器）。
    ///
    /// 冻结后直接读 [`DedupBreakdown`] 快照；未冻结时先落地暂存区再读 store 的
    /// `duplicate_count`（与 `take_duplicate_count` 同口径、但不消耗计数）。
    pub fn duplicate_count(&self) -> usize {
        if let Some(breakdown) = self.dedup_breakdown() {
            return breakdown.line_duplicate_merged;
        }
        let mut guard = self.builder_lock();
        match guard.as_mut() {
            Some(build) => {
                let staged_same_list = build.staged_merged_same_list;
                build.publish_primary_staged();
                staged_same_list
                    + build.staged_merged_same_list
                    + build.primary.duplicate_count()
                    + build.exceptions.duplicate_count()
            }
            None => 0,
        }
    }

    /// 收缩存储（Go `Compact`：压缩树 + 结算 badfilter 后收缩）。
    pub fn compact(&self) {
        // Go: Compact 时一并执行 badfilter 结算；本移植按契约把它拆成显式调用，
        // 但 compact 仍会确保未结算的 badfilter 生效。
        // 差异: 不在 compact 内重复结算 | 依据: networkrules.go:130-140
        // | 移除: 上层忘记调用 apply_badfilters 时可把它并回 compact。
        // 冻结后存储已是紧致的 `Box<[T]>`，无法也不需要在原址收缩。
        let mut guard = self.builder_lock();
        if let Some(build) = guard.as_mut() {
            // W3：compact 可能先于 dedup 被调用（诊断/测试路径），先保证暂存区已灌入。
            build.publish_primary_staged();
            build.primary.compact();
            build.exceptions.compact();
        }
    }

    /// W3（2026-12-10）：跨列表同文本去重的显式入口（`dedup()` 内部也会自动调用，幂等）。
    ///
    /// 返回本次合并掉的实例数；冻结后调用返回 0（快照只读、不再重建）。
    ///
    /// 为什么单独暴露：`zen-net` 的刷新链在 `finalize()` 之前可能只调 `apply_badfilters`／
    /// `compact`，需要一个"只做去重、不发布快照"的入口来探针测量本次合并量。
    pub fn dedup_cross_list(&self) -> usize {
        let mut guard = self.builder_lock();
        match guard.as_mut() {
            Some(build) => build.publish_primary_staged(),
            None => 0,
        }
    }

    /// 规则总数（主规则 + 例外规则；`$badfilter` 指令不计）。
    pub fn rule_count(&self) -> usize {
        match self.snapshot() {
            Some(snapshot) => {
                snapshot.primary.len() + snapshot.exceptions.len() + snapshot.live_count()
            }
            None => {
        let mut guard = self.builder_lock();
        guard
            .as_mut()
            .map(|build| {
                build.publish_primary_staged();
                build.primary.len() + build.exceptions.len()
            })
            .unwrap_or(0)
            }
        }
    }

    /// 惰性规则条数（解析成功但永不命中的规则）。
    ///
    /// 语义：`$popup` 在网络层无法实现（uBO 靠注入脚本拦截 `window.open`）；主规则上
    /// 的元素隐藏例外修饰符（`||x^$jsinject` 等）只对 `@@` 例外有意义，也按"解析成功、
    /// 永不命中"处理。该计数供 zen-filter 在装载日志里披露，避免出现"解析成功但静默失效"
    /// 的规则。`$badfilter` 指令不计入。
    pub fn inert_count(&self) -> usize {
        self.inert.load(Ordering::Relaxed)
    }

    /// 按扩展名兜底解析的重定向规则条数（主规则＋例外规则；`$badfilter` 不计）。
    ///
    /// 语义：uBO/AdGuard 资源库里除少量空资源别名的具体资源名（`chartbeat.js`、
    /// `x.xml`、`x.vmap` 等）不可能内置整库，本引擎按扩展名降级到同类空资源；
    /// 该计数供上层日志披露"有多少条是降级命中"而不是精确别名。
    pub fn fallback_redirect_count(&self) -> usize {
        self.fallback_redirects.load(Ordering::Relaxed)
    }

    /// 已收集但尚未结算的 `$badfilter` 条数（诊断用）。
    pub fn badfilter_count(&self) -> usize {
        match self.snapshot() {
            Some(snapshot) => snapshot.badfilter_count,
            None => {
                let guard = self.builder_lock();
                guard
                    .as_ref()
                    .map(|build| build.badfilter_rules.len())
                    .unwrap_or(0)
            }
        }
    }

    /// 全部已装载规则文本（诊断/测试用，装载序）。
    pub fn all_rule_texts(&self) -> Vec<String> {
        let (primary, exceptions) = self.rule_views();
        let mut out: Vec<String> = primary
            .iter()
            .map(|r| r.raw().to_string())
            .collect();
        out.extend(
            exceptions
                .iter()
                .map(|e| e.rule.raw().to_string()),
        );
        out
    }

    /// 主规则里带 `$domain` 的规则（badfilter 域级测试用）。
    pub fn find_rule(&self, raw: &str) -> Option<RuleHandle> {
        let (primary, exceptions) = self.rule_views();
        primary
            .into_iter()
            .find(|r| r.raw() == raw)
            .or_else(|| {
                exceptions
                    .into_iter()
                    .find(|e| e.rule.raw() == raw)
                    .map(|e| Arc::new(e.rule.clone()))
            })
    }

    /// 主规则快照（测试/诊断）。
    pub fn primary_rules(&self) -> Vec<RuleHandle> {
        self.rule_views().0
    }

    /// 例外规则快照（测试/诊断）。
    pub fn exception_rules(&self) -> Vec<Arc<ExceptionRule>> {
        self.rule_views().1
    }

    /// 主/例外规则前缀树的规模统计（诊断用，只读；用于定位内存构成）。
    pub fn store_stats(&self) -> (TreeStats, TreeStats) {
        match self.snapshot() {
            Some(snapshot) => (
                snapshot.primary.tree_stats(),
                snapshot.exceptions.tree_stats(),
            ),
            None => {
                let mut guard = self.builder_lock();
                match guard.as_mut() {
                    Some(build) => {
                        // F（2026-12-16）：树剪枝延迟到 freeze；装载期诊断读结构统计前
                        // 先把待剪枝谓词落成真实剪枝，保证 `store_stats` 口径与旧实现一致。
                        build.primary.flush_pending_tree_prune();
                        build.exceptions.flush_pending_tree_prune();
                        (build.primary.tree_stats(), build.exceptions.tree_stats())
                    }
                    None => Default::default(),
                }
            }
        }
    }

    /// 探针用：冻结后的主规则存储（只读；未冻结返回 `None`）。
    ///
    /// 只做一次 `OnceLock` 读取，不触发任何结算/重建；供 `tests/tree_probe.rs`
    /// 读前缀树。生产热路径不走这里。
    pub fn frozen_primary_store(&self) -> Option<&FrozenRuleStore<RuleHandle>> {
        self.snapshot().map(|snapshot| &snapshot.primary)
    }

    /// 冻结态/装载态统一的规则视图（诊断/测试用，会复制一份 `Vec`）。
    fn rule_views(&self) -> (Vec<RuleHandle>, Vec<Arc<ExceptionRule>>) {
        match self.snapshot() {
            Some(snapshot) => (snapshot.primary.collect_all(), snapshot.exceptions.collect_all()),
            None => {
                let mut guard = self.builder_lock();
                match guard.as_mut() {
                    Some(build) => {
                        // W3（2026-12-10）：装载期只读视图要先把跨列表暂存区落地，
                        // 否则"刚解析、还没 finalize"的规则在诊断/测试视图里不可见。
                        // 生产链路只在 finalize 之后读（走 `snapshot()` 分支），不受影响。
                        build.publish_primary_staged();
                        (build.primary.collect_all(), build.exceptions.collect_all())
                    }
                    None => (Vec::new(), Vec::new()),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 批量解析：并行度与纯解析产物（装载并行化，2026-12-13）
// ---------------------------------------------------------------------------

/// 批量解析默认并行度上限（`ZEN_PARSE_THREADS` 可覆盖）。
///
/// 8 而不是可用核数：2026-12-12 实测 18 核机器上 4 线程已到 1.72×、8 线程 1.77×，
/// 再往上收益被内存带宽吃平（`docs/LOAD_PARALLEL_PROBE.md` §3）。机器只有 2 核时
/// 取 `min(核数, 8)`，不硬凑线程数。
const BATCH_MAX_THREADS: usize = 8;

/// 行数低于此值时直接走串行路径：线程启动＋结果汇总的开销大于收益（实测拐点在千行级）。
const BATCH_MIN_LINES: usize = 512;

/// 实际并行度：显式 `ZEN_PARSE_THREADS` 优先，否则 `min(可用核数, 8)`，至少 1。
fn batch_threads() -> usize {
    if let Ok(value) = std::env::var("ZEN_PARSE_THREADS") {
        if let Ok(threads) = value.trim().parse::<usize>() {
            if threads > 0 {
                return threads.min(64);
            }
        }
    }
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .min(BATCH_MAX_THREADS)
}

/// 每块行数：目标"每线程 4 块"（尾块更均匀），且块不小于 128 行（摊薄调度开销）。
fn batch_chunk_size(total: usize, threads: usize) -> usize {
    total.div_ceil(threads.saturating_mul(4)).max(128)
}

/// 纯解析产物：**还没进 arena、没碰 builder/规则树**。
///
/// 拆成"解析"与"提交"两段是并行的前提：解析段无共享状态可并发，提交段按装载顺序串行。
struct PendingRule<'a> {
    /// 完整原文（错误信息要用，与既有 `RuleError::raw` 口径一致）。
    raw: &'a str,
    /// 预取的去重键哈希（仅主规则且在批量并行段算过时非空）。
    hash: Option<u64>,
    kind: PendingKind,
}

/// 纯解析产物的分类（对应改造前 `parse_rule_into` 里的各条分支）。
enum PendingKind {
    /// 注释/列表头：不产生规则也不报错。
    Skip,
    /// `$$` HTML 过滤语法：认下来但永不命中（计入 inert）。
    InertHtmlFilter,
    /// hosts 行展开后的多条 `||domain^$all`。
    Hosts(Vec<Rule>),
    /// `@@` 例外。
    Exception(Box<ExceptionRule>),
    /// `@@...$badfilter`：只收集、不建树。
    BadfilterException(Box<ExceptionRule>),
    /// 普通主规则。
    Primary(Box<Rule>),
    /// `$badfilter` 主规则：只收集、不建树。
    BadfilterPrimary(Box<Rule>),
}

// ---------------------------------------------------------------------------
// hosts 行解析（Go parse.go:23-95）
// ---------------------------------------------------------------------------

/// hosts 行里出现的"本机名"忽略表（Go `reHostsIgnore`）。
const HOSTS_IGNORE: &[&str] = &[
    "0.0.0.0",
    "broadcasthost",
    "local",
    "localhost",
    "localhost.localdomain",
];

/// 解析 hosts 行，返回需要拦截的域名列表；不是 hosts 行时返回 `None`。
///
/// 支持 `0.0.0.0 domain` 与 `127.0.0.1 domain` 两种前缀；`#` 之后是注释；
/// 一行可有多个域名（Go 用 `strings.Fields`）。
pub fn parse_hosts_line(raw: &str) -> Option<Vec<String>> {
    let mut rest = None;
    for prefix in ["0.0.0.0", "127.0.0.1"] {
        if let Some(after) = raw.strip_prefix(prefix) {
            if after.starts_with(char::is_whitespace) {
                rest = Some(after.trim_start());
                break;
            }
        }
    }
    let rest = rest?;

    let content = match rest.find('#') {
        Some(index) => &rest[..index],
        None => rest,
    };

    let mut domains: Vec<String> = Vec::new();
    for field in content.split_whitespace() {
        let field = field.trim();
        if field.is_empty() {
            continue;
        }
        if HOSTS_IGNORE.contains(&field) {
            continue;
        }
        if field.starts_with("ip6-") {
            continue;
        }
        domains.push(field.to_string());
    }

    // 空 hosts 行（如 `0.0.0.0`）按"无域名"处理，返回空列表（调用方不插入规则）。
    Some(domains)
}

// ---------------------------------------------------------------------------
// 查询参数（Go `net/url` 的 url.Values 语义）
// ---------------------------------------------------------------------------

/// 解析查询串为保序 (名, 值) 列表（重复参数保留多份，与 `url.Values` 一致）。
pub fn parse_query(raw: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(raw.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

/// 编码查询串：Go `url.Values.Encode` 会按键名**排序**，同键多值保持插入序。
pub fn encode_query(pairs: &[(String, String)]) -> String {
    let mut keys: Vec<&String> = pairs.iter().map(|(key, _)| key).collect();
    keys.sort();
    keys.dedup();

    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for key in keys {
        for (pair_key, value) in pairs {
            if pair_key == key {
                serializer.append_pair(pair_key, value);
            }
        }
    }
    serializer.finish()
}

/// 把规则的模式与修饰符拼回文本（测试辅助；等价 [`join_pattern_modifiers`]）。
pub fn rebuild_rule_text(pattern: &str, modifiers: &[String]) -> String {
    let refs: Vec<&str> = modifiers.iter().map(|s| s.as_str()).collect();
    join_pattern_modifiers(pattern, &refs)
}

/// `$domain=` 条件取值的便捷访问（诊断用）。
pub fn domain_condition(rule: &Rule) -> Option<&Condition> {
    rule.domain_condition()
}

// ---------------------------------------------------------------------------
// B1：badfilter 域级部分禁用（指纹查表）与旧"字符串重拼"查表的差分测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod disable_state_tests {
    use super::*;

    /// 旧实现复刻（docs/RULES_AUDIT.md B1 的 644 微秒形态）：
    /// `partial: HashMap<String, Vec<Domain>>`，每候选 `text_without_domain()` 重拼一次再查表。
    fn old_is_disabled(
        partial: &std::collections::HashMap<String, Vec<Domain>>,
        rule: &Rule,
        host: &str,
    ) -> bool {
        match partial.get(&rule.text_without_domain()) {
            Some(domains) => domains.iter().any(|domain| domain.matches_host_entries(host)),
            None => false,
        }
    }

    /// 由新形态反推旧形态（同一批 badfilter 登记）——用于逐对比较两种查表口径。
    fn replica_of_partial(
        state: &DisableState,
    ) -> std::collections::HashMap<String, Vec<Domain>> {
        let mut out: std::collections::HashMap<String, Vec<Domain>> =
            std::collections::HashMap::new();
        for entries in state.partial.values() {
            for entry in entries {
                out.entry(entry.text.clone())
                    .or_default()
                    .extend(entry.domains.iter().cloned());
            }
        }
        out
    }

    /// 目标规则（无 `$domain`）＋带 `$domain` 的 badfilter ⇒ 域级部分禁用（不是整条禁用）。
    const TARGET: &str = "||ads.example.com^$third-party";
    const BADFILTER: &str = "||ads.example.com^$third-party,badfilter,domain=site.test";
    const TARGET2: &str = "||tracker.test^$script";
    const BADFILTER2: &str = "||tracker.test^$script,badfilter,domain=a.test|b.test";

    fn network_with_partial_disables() -> NetworkRules {
        let rules = NetworkRules::new();
        for line in [TARGET, TARGET2, BADFILTER, BADFILTER2] {
            rules.parse_rule(line, None).expect("规则应能解析");
        }
        let removed = rules.apply_badfilters();
        assert_eq!(removed, 0, "这两组都应是域级部分禁用，不得整条删除");
        rules
    }

    /// B1 差分锚点：新的"指纹查表"与旧的"每候选重拼文本查表"对同一批 (规则, 主机)
    /// 逐对一致（命中集合差分必须为 0）。
    #[test]
    fn fingerprint_lookup_agrees_with_string_lookup() {
        let rules = network_with_partial_disables();
        // W1：冻结前读 builder 里的结算结果（一次取锁，循环内不再取，避免自死锁）。
        let primary_rules = rules.primary_rules();
        let guard = rules.builder_lock();
        let state = &guard.as_ref().expect("装载期 builder 应存在").disable;
        assert!(
            !state.partial.is_empty(),
            "合成配置必须产生域级部分禁用登记（否则本差分测试是空转）"
        );
        let replica = replica_of_partial(state);

        let hosts = [
            "site.test",
            "sub.site.test",
            "other.test",
            "a.test",
            "x.a.test",
            "b.test",
            "ads.example.com",
            "",
        ];
        for rule in primary_rules {
            for host in hosts {
                assert_eq!(
                    state.is_disabled(&rule, host),
                    old_is_disabled(&replica, &rule, host),
                    "指纹查表与字符串查表分叉：rule={} host={host}",
                    rule.raw()
                );
            }
        }
    }

    /// 语义锚点：`$domain=site.test` 的 badfilter 只禁用该域（含子域），别处照常生效。
    #[test]
    fn partial_disable_only_covers_its_domains() {
        let rules = network_with_partial_disables();
        let target = rules.find_rule(TARGET).expect("目标规则应仍在存储里");
        assert!(rules.rule_disabled_for(&target, "site.test"));
        assert!(rules.rule_disabled_for(&target, "sub.site.test"));
        assert!(!rules.rule_disabled_for(&target, "other.test"));
        assert!(!rules.rule_disabled_for(&target, "ads.example.com"));
        assert!(!rules.rule_disabled_for(&target, "example.com"));

        let target2 = rules.find_rule(TARGET2).expect("目标规则应仍在存储里");
        assert!(rules.rule_disabled_for(&target2, "a.test"));
        assert!(rules.rule_disabled_for(&target2, "b.test"));
        assert!(rules.rule_disabled_for(&target2, "deep.b.test"));
        assert!(!rules.rule_disabled_for(&target2, "site.test"));
    }

    /// 没有 badfilter 时不结算：热路径必须走 `None`（不取读锁），且判定恒为 false。
    #[test]
    fn disable_guard_is_none_without_badfilters() {
        let rules = NetworkRules::new();
        rules.parse_rule(TARGET, None).expect("规则应能解析");
        assert!(rules.disable_guard().is_none(), "未结算时不得取读锁");
        let rule = rules.find_rule(TARGET).expect("规则应在存储里");
        assert!(!rules.rule_disabled_for(&rule, "site.test"));
    }

    /// 请求热路径复用一个读锁：一次 `disable_guard()` 可连续判多条规则/多个主机。
    #[test]
    fn one_guard_answers_many_lookups() {
        let rules = network_with_partial_disables();
        let target = rules.find_rule(TARGET).expect("目标规则应仍在存储里");
        let target2 = rules.find_rule(TARGET2).expect("目标规则应仍在存储里");
        let guard = rules.disable_guard().expect("有 badfilter 时应有读锁守卫");
        assert!(guard.disabled(&target, "site.test"));
        assert!(!guard.disabled(&target, "other.test"));
        assert!(guard.disabled(&target2, "a.test"));
    }

    /// B1 第二步：每请求预解析的 [`DisabledKeys`] 视图与逐条守卫查表逐对一致
    /// （命中集合差分必须为 0；生产热路径走前者）。
    #[test]
    fn disabled_keys_view_agrees_with_guard_lookup() {
        let rules = network_with_partial_disables();
        let hosts = [
            "site.test",
            "sub.site.test",
            "other.test",
            "a.test",
            "x.a.test",
            "b.test",
            "deep.b.test",
            "ads.example.com",
            "",
            "SITE.TEST",
        ];
        for rule in rules.primary_rules() {
            for host in hosts {
                let view = rules.disabled_keys(host);
                assert_eq!(
                    view.matches(&rule),
                    rules.rule_disabled_for(&rule, host),
                    "预解析视图与守卫查表分叉：rule={} host={host}",
                    rule.raw()
                );
            }
        }

        // 未命中任何登记表的主机：视图必须为空并短路返回 false（不触碰规则文本）。
        let empty = rules.disabled_keys("no-such-host.test");
        assert!(empty.is_empty(), "无登记命中时视图必须为空");
        let any_rule = rules
            .primary_rules()
            .into_iter()
            .next()
            .expect("存储里至少有一条规则");
        assert!(!empty.matches(&any_rule));
    }
}

// ---------------------------------------------------------------------------
// W1 取证：冻结后请求热路径零锁（builder 互斥锁增量必须为 0）
// ---------------------------------------------------------------------------
#[cfg(test)]
mod w1_lock_tests {
    use super::*;

    /// 冻结态读路径（modify_req / modify_res / active_exemptions / 诊断读）不得再取
    /// builder 锁：2000 次请求后 [`BUILDER_LOCK_ACQUIRES`] 增量必须为 0。
    ///
    /// 计数器是**进程级**静态量，被并行跑的其它单测污染，所以标 `#[ignore]`，
    /// 取证时用单测试串行跑（其它测试不并发，增量即本测试贡献）：
    /// `cargo test -p zen-rules --lib -- --exact networkrules::w1_lock_tests::frozen_read_path_takes_no_builder_lock --ignored --test-threads=1`
    #[test]
    #[ignore = "进程级计数器会被并行测试污染；取证时用 --exact --test-threads=1 单跑"]
    fn frozen_read_path_takes_no_builder_lock() {
        let rules = NetworkRules::new();
        for line in ["||ads.test^", "@@||ok.test^", "||trk.test^$third-party"] {
            rules.parse_rule(line, None).expect("规则应能解析");
        }
        assert_eq!(rules.dedup(), 0, "无重复/无覆盖时应为 0（同时完成冻结）");

        let before = BUILDER_LOCK_ACQUIRES.load(Ordering::Relaxed);
        for i in 0..2000 {
            let mut req = ReqInfo::get(&format!("https://ads.test/p{i}"));
            let out = rules.modify_req(&mut req);
            assert!(out.should_block, "冻结后主规则必须仍然生效");
            let _ = rules.active_exemptions(&req);
            let mut res = zen_core::types::ResInfo::new(200);
            let _ = rules.modify_res(&req, &mut res);
        }
        let after = BUILDER_LOCK_ACQUIRES.load(Ordering::Relaxed);
        println!(
            "W1LOCK builder_lock_delta={} requests=2000",
            after - before
        );
        assert_eq!(
            after,
            before,
            "冻结态读路径取了 builder 锁 {} 次：W1 要求每请求零锁",
            after - before
        );
        assert_eq!(rules.rule_count(), 3);
        assert_eq!(rules.badfilter_count(), 0);
        let stats = rules.store_stats();
        assert!(stats.0.nodes > 0);
    }

    /// 冻结后追加 `@@` 例外必须立即生效（白名单放行链路）：主规则被例外取消。
    #[test]
    fn live_exception_appended_after_freeze_cancels_block() {
        let rules = NetworkRules::new();
        rules.parse_rule("||ads.test^", None).expect("主规则解析");
        rules.dedup();

        let mut req = ReqInfo::get("https://ads.test/x.js");
        assert!(rules.modify_req(&mut req).should_block);

        let added = rules
            .parse_rule("@@||ads.test^", Some("Allowlist"))
            .expect("冻结后应允许追加 @@ 例外");
        assert!(added, "@@ 解析应返回 true（例外规则）");

        let mut req = ReqInfo::get("https://ads.test/x.js");
        assert!(
            !rules.modify_req(&mut req).should_block,
            "冻结后追加的例外必须立即取消拦截"
        );
        assert_eq!(rules.rule_count(), 2, "例外计入规则总数（主规则 1 + 例外 1）");
    }
}

// ---------------------------------------------------------------------------
// W1 并发压测与决策哈希（`#[ignore]`，只在显式跑时执行）
//
// 目的（docs/ENGINE_REWRITE_PLAN.md §2 W1 判据）：
// * 同一批 URL 单线程 vs 8 线程的 QPS 比值（目标 ≥ 6×）；
// * 同一语料的决策哈希（"改结构不改语义"的自证；与 sa-dh-guard 的 Go 基线对拍前的
//   我方前后对比）；
// * P50/P95 单请求延迟。
//
// 用法（release 下才有意义）：
//   $env:W1_BENCH_LISTS = "…\data\filters";   # 目录下的 *.cache.txt 全部当列表装载
//   cargo test -p zen-rules --release --lib -- --ignored --nocapture w1_bench
// ---------------------------------------------------------------------------
#[cfg(test)]
mod w1_bench {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Instant;
    use zen_core::types::ReqInfo;

    /// FNV-1a（决策哈希用；不落盘、只做进程内比较）。
    fn fnv1a(hash: &mut u64, bytes: &[u8]) {
        for byte in bytes {
            *hash ^= u64::from(*byte);
            *hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }

    fn bench_dir() -> Option<PathBuf> {
        std::env::var_os("W1_BENCH_LISTS").map(PathBuf::from)
    }

    /// 装载目录下所有 `*.cache.txt`（真实列表缓存）到一台新引擎。
    fn load_engine(dir: &std::path::Path) -> (Arc<NetworkRules>, usize, usize, u128) {
        let started = Instant::now();
        let net = Arc::new(NetworkRules::new());
        let mut lines = 0usize;
        let mut errors = 0usize;
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
            .expect("read bench dir")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".cache.txt"))
            })
            .collect();
        paths.sort();
        for path in paths {
            let text = match std::fs::read_to_string(&path) {
                Ok(text) => text,
                Err(_) => continue,
            };
            for line in text.lines() {
                lines += 1;
                if net.parse_rule(line, Some("w1-bench")).is_err() {
                    errors += 1;
                }
            }
        }
        // 与 `zen_filter::FilterEngine::finalize` 同序：compact → apply_badfilters → dedup。
        net.compact();
        let _ = net.apply_badfilters();
        let _ = net.dedup();
        (net, lines, errors, started.elapsed().as_millis())
    }

    /// 从已装载规则里按固定步长取样，拼出一批"确实会命中规则"的 URL
    /// （`||host^` → `https://host/`；`*` → `x`；`^` → `/`）。
    fn sample_urls(net: &NetworkRules, want: usize) -> Vec<String> {
        let rules = net.primary_rules();
        let mut out: Vec<String> = Vec::new();
        let target = want.saturating_sub(16);
        if !rules.is_empty() {
            let step = (rules.len() / target.max(1)).max(1);
            for rule in rules.iter().step_by(step) {
                if out.len() >= target {
                    break;
                }
                let pattern = rule.pattern();
                if pattern.is_empty() {
                    continue;
                }
                let mut rest = pattern;
                let mut host_anchor = false;
                if let Some(r) = rest.strip_prefix("||") {
                    host_anchor = true;
                    rest = r;
                } else if let Some(r) = rest.strip_prefix('|') {
                    rest = r;
                }
                let mut url = String::new();
                if host_anchor || rest.starts_with("http") {
                    url.push_str("https://");
                } else {
                    url.push_str("https://site.test");
                }
                if rest.ends_with('/') && rest.len() > 1 {
                    continue;
                }
                for ch in rest.chars() {
                    match ch {
                        '^' => url.push('/'),
                        '*' => url.push('x'),
                        '|' => {}
                        c if c.is_ascii() && !c.is_control() => url.push(c),
                        _ => {}
                    }
                }
                if url.len() > 2048 || url::Url::parse(&url).is_err() {
                    continue;
                }
                out.push(url);
            }
        }
        for host in [
            "example.com",
            "news.site",
            "shop.site",
            "video.site",
            "docs.site",
            "cdn.site",
            "api.site",
            "img.site",
        ] {
            out.push(format!("https://{host}/assets/app.js?v=1"));
            out.push(format!("https://{host}/api/data.json"));
        }
        out.truncate(want);
        out
    }

    fn hash_decision(hash: &mut u64, url: &str, result: &ApplyReqResult) {
        fnv1a(hash, url.as_bytes());
        fnv1a(hash, if result.should_block { b"B" } else { b"-" });
        if let Some(target) = &result.redirect_url {
            fnv1a(hash, b"R");
            fnv1a(hash, target.as_bytes());
        }
        for rule in &result.applied {
            fnv1a(hash, rule.raw().as_bytes());
            fnv1a(hash, b"\0");
        }
        fnv1a(hash, b"\x01");
    }

    /// 跑 `ops` 次匹配：返回（耗时纳秒, 每请求纳秒）。
    fn run_batch(net: &NetworkRules, urls: &[String], ops: usize) -> (u128, Vec<u32>) {
        let mut latencies = Vec::with_capacity(ops);
        let started = Instant::now();
        for i in 0..ops {
            let url = &urls[i % urls.len()];
            let mut req = ReqInfo::get(url);
            let at = Instant::now();
            let result = net.modify_req(&mut req);
            latencies.push(at.elapsed().as_nanos().min(u32::MAX as u128) as u32);
            std::hint::black_box(result);
        }
        (started.elapsed().as_nanos(), latencies)
    }

    fn percentile(sorted: &[u32], p: f64) -> u32 {
        if sorted.is_empty() {
            return 0;
        }
        let index = ((sorted.len() - 1) as f64 * p).round() as usize;
        sorted[index]
    }

    #[test]
    #[ignore = "并发压测：显式设置 W1_BENCH_LISTS 后手动跑"]
    fn w1_bench_real_lists() {
        let Some(dir) = bench_dir() else {
            eprintln!("W1_BENCH_LISTS 未设置，跳过");
            return;
        };
        let (net, lines, errors, load_ms) = load_engine(&dir);
        let rules = net.rule_count();
        let (stats_primary, _) = net.store_stats();
        eprintln!(
            "W1BENCH load lines={lines} rules={rules} parse_errors={errors} load_ms={load_ms} nodes={}",
            stats_primary.nodes
        );
        assert!(rules > 1000, "语料太小（rules={rules}），压测无意义");

        let urls = sample_urls(&net, 2000);
        eprintln!(
            "W1BENCH urls={} sample0={}",
            urls.len(),
            urls.first().map(String::as_str).unwrap_or("")
        );

        // 决策哈希（单线程固定语料；改结构前后必须一致）。
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for url in &urls {
            let mut req = ReqInfo::get(url);
            let result = net.modify_req(&mut req);
            hash_decision(&mut hash, url, &result);
        }
        eprintln!("W1BENCH decision_hash={hash:016x} urls={}", urls.len());

        const OPS_PER_THREAD: usize = 4000;
        const THREADS: usize = 8;

        // 预热（让规则对象/正则页进缓存）。
        run_batch(&net, &urls, 200);

        // 单线程基准。
        let (single_nanos, single_lat) = run_batch(&net, &urls, OPS_PER_THREAD);
        let mut single_lat_sorted = single_lat;
        single_lat_sorted.sort_unstable();
        let single_qps = OPS_PER_THREAD as f64 / (single_nanos as f64 / 1e9);

        // 8 线程：同一批 URL，各自独立跑 OPS_PER_THREAD 次。
        let barrier = Arc::new(std::sync::Barrier::new(THREADS));
        let wall = Instant::now();
        let mut handles = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            let net = net.clone();
            let urls = urls.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                run_batch(&net, &urls, OPS_PER_THREAD)
            }));
        }
        let mut total_lat: Vec<u32> = Vec::with_capacity(THREADS * OPS_PER_THREAD);
        for handle in handles {
            let (_, lat) = handle.join().expect("worker panicked");
            total_lat.extend(lat);
        }
        let wall_nanos = wall.elapsed().as_nanos();
        total_lat.sort_unstable();
        let multi_qps = (THREADS * OPS_PER_THREAD) as f64 / (wall_nanos as f64 / 1e9);

        eprintln!(
            "W1BENCH single qps={single_qps:.0} p50_us={:.1} p95_us={:.1}",
            percentile(&single_lat_sorted, 0.50) as f64 / 1000.0,
            percentile(&single_lat_sorted, 0.95) as f64 / 1000.0
        );
        eprintln!(
            "W1BENCH multi8 qps={multi_qps:.0} p50_us={:.1} p95_us={:.1}",
            percentile(&total_lat, 0.50) as f64 / 1000.0,
            percentile(&total_lat, 0.95) as f64 / 1000.0
        );
        eprintln!(
            "W1BENCH ratio8={:.2}x (target >= 6x) wall_ms={:.1} rules={rules}",
            multi_qps / single_qps,
            wall_nanos as f64 / 1e6
        );
    }
}

// ---------------------------------------------------------------------------
// 请求判定路径分解探针（2026-12-11；只读测量，`#[cfg(test)]`，不进生产构建）
//
// 目的：把一次 `modify_req` 拆成 ①URL 解析/规范化 ②树查找 ③修饰符/generic 遍历
// ④结果聚合 ⑤每请求分配次数，输出每段 µs、占比与每请求分配量。**只测量，不改判定**：
// 探针按 `modify_req_frozen`（本文件 748-788 行）的调用序列原样重放并计时。
//
// 用法（release 下才有意义；E: 盘高占用时不要并发跑别的构建）：
//   $env:W1_BENCH_LISTS = "...\测试临时\bigcfg-20261210-0407\data\filters"   # *.cache.txt
//   $env:W1_BENCH_URLS  = "...\测试临时\wt_probe\internal\ruletree\testdata\urls.txt"
//   $env:CARGO_TARGET_DIR = 'E:\zen-target'
//   pwsh -NoProfile -File build.ps1 test --release -p zen-rules --lib -- --ignored --nocapture fastpath_probe
//
// 采样口径与 docs/PARITY_HARNESS.md §3 一致：前 2000 个 URL × 2 变体 × 5 轮 = 20,000 样本；
// 变体 S（子资源）/ N（顶层导航，带 Sec-Fetch-* 头）构造同 parity_engine.rs:242-251。
// 分配统计用本模块内的计数分配器（只在"分配 pass"打开，关闭时每次分配 1 次 relaxed load）。
// ---------------------------------------------------------------------------
/// 生产/集成测试构建（`cfg(test)=false`）下的空实现：`finish_modify_req` 的分配分解钩子
/// 只在探针构建里计数，业务构建零开销。
/// 由来：2026-12-11 集成测试 13 个 `E0433`——lib 作为依赖编译时看不到 `#[cfg(test)]` 模块。
#[cfg(not(test))]
mod fastpath_probe {
    #[inline]
    pub(crate) fn alloc_peek() -> u64 {
        0
    }

    #[inline]
    pub(crate) fn finish_note(_slot: usize, _before: u64) {}
}

#[cfg(test)]
pub(crate) mod fastpath_probe {
    use super::*;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AOrd};
    use std::time::Instant;
    use zen_core::types::{ReqInfo, RequestType};

    fn bench_dir() -> Option<PathBuf> {
        std::env::var_os("W1_BENCH_LISTS").map(PathBuf::from)
    }

    /// 与 `FilterEngine::add_list_text` 对齐的最小行分流：注释/表头/cosmetic 行不交给
    /// `parse_rule`（否则会把部分 cosmetic 行当网络规则收下，规则集比 parity 大 6%）。
    /// cosmetic 标记覆盖 uBO 形态：`##` / `#@#` / `#$#` / `#@$#` / `#?#` / `#@?#` /
    /// `#%#` / `#@%#` / `#^#` / `#@^#` / `#$?#`。
    fn is_cosmetic_line(line: &str) -> bool {
        const MARKERS: [&str; 11] = [
            "##", "#@#", "#$#", "#@$#", "#?#", "#@?#", "#%#", "#@%#", "#^#", "#@^#", "#$?#",
        ];
        MARKERS.iter().any(|marker| line.contains(marker))
    }

    /// 装载目录下所有 `*.cache.txt`（与 `w1_bench::load_engine` 同口径：
    /// 逐行 `parse_rule` + compact → apply_badfilters → dedup，与 `FilterEngine::finalize` 同序）。
    /// 注释/表头/cosmetic 行按 parity 装载口径先行分流（见 `is_cosmetic_line`）。
    #[allow(clippy::type_complexity)]
    fn load_engine(dir: &std::path::Path) -> (Arc<NetworkRules>, [usize; 5], u128) {
        // [总行数, 空行, 注释行, 表头行, cosmetic 行]
        let started = Instant::now();
        let net = Arc::new(NetworkRules::new());
        let mut counts = [0usize; 5];
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
            .expect("read bench dir")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".cache.txt"))
            })
            .collect();
        paths.sort();
        for path in paths {
            let text = match std::fs::read_to_string(&path) {
                Ok(text) => text,
                Err(_) => continue,
            };
            for line in text.lines() {
                counts[0] += 1;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    counts[1] += 1;
                    continue;
                }
                if trimmed.starts_with('!') {
                    counts[2] += 1;
                    continue;
                }
                if trimmed.starts_with('[') && trimmed.ends_with(']') {
                    counts[3] += 1;
                    continue;
                }
                if is_cosmetic_line(trimmed) {
                    counts[4] += 1;
                    continue;
                }
                let _ = net.parse_rule(trimmed, Some("fastpath-probe"));
            }
        }
        net.compact();
        let _ = net.apply_badfilters();
        let _ = net.dedup();
        (net, counts, started.elapsed().as_millis())
    }

    /// 计数分配器。仅探针的分配统计 pass 打开（ALLOC_ON），其余时间只多一次 relaxed load。
    pub struct CountingAlloc;
    static ALLOC_ON: AtomicBool = AtomicBool::new(false);
    static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
    static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

    /// `finish_modify_req` 内部按子步归属的分配计数（仅探针计数遍有效，业务路径零开销）。
    /// 槽位：0 `cancels` 判定 / 1 `modify_req` / 2 惰性拆 query / 3 重定向 / 4 收尾 / 5 `modify_req_query`
    /// （applied push + query 回写 + 最终 URL 比较）。
    static FINISH_PARTS: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];

    /// 候选池画像（2026-12-11 归因）：`finish_modify_req` 每迭代一条候选记一次。
    ///
    /// 槽位：0 总迭代 / 1 触发 block（会 break） / 2 带 redirect / 3 带查询修饰符
    /// / 4 带 actions / 5 无 action 且无 query（若 not block 则纯空转）。
    static CAND_KIND: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];
    /// `exceptions` 非空时，每候选重建一次 `ReqCtx`（`finish_modify_req` 内）。
    static CTX_REBUILDS: AtomicU64 = AtomicU64::new(0);

    /// 记录一条候选的类别（仅测试构建；业务路径零调用）。
    pub(crate) fn cand_tally(rule: &super::RuleHandle, _exceptions_empty: bool) {
        let has_actions = !rule.actions().is_empty();
        let has_queries = !rule.queries().is_empty();
        let block = rule.should_block_req();
        CAND_KIND[0].fetch_add(1, AOrd::Relaxed);
        if block {
            CAND_KIND[1].fetch_add(1, AOrd::Relaxed);
        }
        if rule.has_redirect() {
            CAND_KIND[2].fetch_add(1, AOrd::Relaxed);
        }
        if has_queries {
            CAND_KIND[3].fetch_add(1, AOrd::Relaxed);
        }
        if has_actions {
            CAND_KIND[4].fetch_add(1, AOrd::Relaxed);
        }
        if !has_actions && !has_queries && !block {
            CAND_KIND[5].fetch_add(1, AOrd::Relaxed);
        }
    }

    /// 记一次真实的 `ReqCtx::new`（原型期：用来验证"每候选重建"降到"每请求一次"）。
    pub(crate) fn ctx_build_note() {
        CTX_REBUILDS.fetch_add(1, AOrd::Relaxed);
    }

    /// `(CAND_KIND 快照, ReqCtx 重建次数)`。
    pub(crate) fn cand_snapshot() -> ([u64; 6], u64) {
        let mut out = [0u64; 6];
        for i in 0..6 {
            out[i] = CAND_KIND[i].load(AOrd::Relaxed);
        }
        (out, CTX_REBUILDS.load(AOrd::Relaxed))
    }

    /// 树段原始条目累计（给复验/归因输出用）。
    pub(crate) fn tree_items_total() -> u64 {
        crate::store::store_seg::tree_items()
    }

    /// 读分配计数；未开计数遍时返回 0（业务路径只多一次 relaxed load）。
    pub(crate) fn alloc_peek() -> u64 {
        if ALLOC_ON.load(AOrd::Relaxed) {
            ALLOC_COUNT.load(AOrd::Relaxed)
        } else {
            0
        }
    }

    /// 把 `before` 之后的分配增量记到 `slot`；未开计数遍时直接返回。
    pub(crate) fn finish_note(slot: usize, before: u64) {
        if !ALLOC_ON.load(AOrd::Relaxed) {
            return;
        }
        let now = ALLOC_COUNT.load(AOrd::Relaxed);
        FINISH_PARTS[slot].fetch_add(now.saturating_sub(before), AOrd::Relaxed);
    }

    /// 槽 6 专用：`RemoveParam::modify_query` 自身的分配增量（用于分清"是本函数还是别处"）。
    pub(crate) fn rp_note(before: u64) {
        finish_note(6, before);
    }

    pub(crate) fn reset_finish_parts() {
        for part in &FINISH_PARTS {
            part.store(0, AOrd::Relaxed);
        }
    }

    pub(crate) fn finish_parts() -> [u64; 7] {
        let mut out = [0u64; 7];
        for (idx, part) in FINISH_PARTS.iter().enumerate() {
            out[idx] = part.load(AOrd::Relaxed);
        }
        out
    }
    static FREED_COUNT: AtomicU64 = AtomicU64::new(0);

    #[global_allocator]
    static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

    unsafe impl GlobalAlloc for CountingAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if ALLOC_ON.load(AOrd::Relaxed) {
                ALLOC_COUNT.fetch_add(1, AOrd::Relaxed);
                ALLOC_BYTES.fetch_add(layout.size() as u64, AOrd::Relaxed);
            }
            unsafe { System.alloc(layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if ALLOC_ON.load(AOrd::Relaxed) {
                ALLOC_COUNT.fetch_add(1, AOrd::Relaxed);
                ALLOC_BYTES.fetch_add(layout.size() as u64, AOrd::Relaxed);
            }
            unsafe { System.alloc_zeroed(layout) }
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            if ALLOC_ON.load(AOrd::Relaxed) {
                ALLOC_COUNT.fetch_add(1, AOrd::Relaxed);
                ALLOC_BYTES.fetch_add(
                    new_size.saturating_sub(layout.size()) as u64,
                    AOrd::Relaxed,
                );
            }
            unsafe { System.realloc(ptr, layout, new_size) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if ALLOC_ON.load(AOrd::Relaxed) {
                FREED_COUNT.fetch_add(1, AOrd::Relaxed);
            }
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    // ── 段索引（分配归属同索引）───────────────────────────────────────────
    const PH_NEW_REQ: usize = 0; // ①a ReqInfo 构造（url crate 解析 + HeaderMap/ClientInfo）
    const PH_URL_NO_PORT: usize = 1; // ①b url_without_port（String 分配）
    const PH_REQ_CTX: usize = 2; // ①c ReqCtx::new（头缓存/主机小写）
    const PH_FULL_URL: usize = 3; // ①d full_url（String 分配）
    const PH_PRIMARY_STORE: usize = 4; // ② 主规则 get_filtered（树遍历 + generic/regexp + 内层 matches_url）
    const PH_RETAIN: usize = 5; // ③b retain(matches_url)；与 store 内层重复
    const PH_EXC_STORE: usize = 6; // ③c 例外 get_filtered
    const PH_LIVE_EXC: usize = 7; // ③d 冻结后追加例外（通常空）
    const PH_FINISH: usize = 8; // ④ finish_modify_req（规则生效/查询改写/redirect 聚合）
    const PH_COUNT: usize = 9;

    #[derive(Default)]
    struct Acc {
        ns: [u64; PH_COUNT],
        ph_allocs: [u64; PH_COUNT],
        /// ③a 主规则预筛（闭包内累计；含计时器自身开销，报告时按候选数扣除）
        prefilter_ns: u64,
        /// ③c 例外预筛（同上）
        exc_prefilter_ns: u64,
        candidates_primary: u64,
        candidates_exc: u64,
        primary_after_store: u64,
        primary_retained: u64,
        exc_after_store: u64,
        live_exc: u64,
        early_empty_primary: u64,
        /// 本地可改闸门（上游 #887）：闭包内候选迭代次数 / 被闸门判"不可能改动"跳过次数。
        /// `candidates_primary` 在加闸门后只统计**真正调用了预筛**的候选（闸门放行数）。
        may_modify_checks: u64,
        may_modify_skipped: u64,
        /// v2 细粒度（2026-12-12）：主规则 / 例外规则两段 store 的子段计时与计数增量。
        fine_primary: crate::store::store_seg::Fine,
        fine_exc: crate::store::store_seg::Fine,
        reqs: u64,
        allocs_total: u64,
        alloc_bytes_total: u64,
        freed_total: u64,
        blocked: u64,
        redirected: u64,
        applied: u64,
        samples_total: Vec<u64>,
    }

    /// 干净分解（PASS C）：每请求「候选收集」与「预筛重放」各只 1 次计时器，
    /// 避免 PASS A 逐候选计时器的 ~40-60ns/次 自身开销污染 ③ 段。
    #[derive(Default)]
    struct CleanAcc {
        new_req_ns: u64,
        url_views_ns: u64,
        store_ns: u64,
        prefilter_ns: u64,
        retain_ns: u64,
        exc_store_ns: u64,
        exc_prefilter_ns: u64,
        live_ns: u64,
        finish_ns: u64,
        store_candidates: u64,
        retained: u64,
        retained_final: u64,
        exc_candidates: u64,
        exc_retained: u64,
        /// 本地可改闸门（上游 #887）：重放阶段迭代次数 / 跳过次数 / 实际预筛调用次数。
        may_modify_checks: u64,
        may_modify_skipped: u64,
        prefilter_calls: u64,
        reqs: u64,
        /// 分配归属槽：0 make_req / 1 url_views / 2 store 结构层 / 3 预筛重放 / 4 retain /
        /// 5 exc store 结构层 / 6 exc 预筛 / 7 live_exc / 8 finish / 9 探针自身开销
        alloc_parts: [u64; 10],
        samples_total: Vec<u64>,
    }

    /// PASS C/D 单请求：候选收集（恒真闭包，结构层计时）→ 预筛整批重放 → retain → 例外 → finish。
    /// `counted=true` 时同时按 `alloc_parts` 归属分配次数（该遍的计时值不可用于分段口径）。
    fn clean_one(net: &NetworkRules, req: &mut ReqInfo, clean: &mut CleanAcc, counted: bool) {
        let snapshot = net.snapshot().expect("探针要求已冻结的引擎");
        let disabled = snapshot.has_disable.then_some(&snapshot.disable);

        // 1 四段 URL 视图
        let before = alloc_now(counted);
        let timer = Instant::now();
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let initial_url = req.full_url();
        clean.url_views_ns += timer.elapsed().as_nanos() as u64;
        mark_clean(clean, 1, counted, before);

        // 2 结构层：候选收集（闭包恒真，不含修饰符判定）
        let before = alloc_now(counted);
        let timer = Instant::now();
        let candidates: Vec<RuleHandle> = snapshot.primary.get_filtered(&url, |_| true);
        clean.store_ns += timer.elapsed().as_nanos() as u64;
        clean.store_candidates += candidates.len() as u64;
        mark_clean(clean, 2, counted, before);

        // 3 修饰符 / generic 预筛（整批一次计时器，无逐候选计时开销）
        let before = alloc_now(counted);
        let timer = Instant::now();
        // 本地可改闸门（上游 #887）用的原始 query：重放阶段与生产路径同口径。
        let raw_query = req.url.query().filter(|raw| !raw.is_empty());
        let mut retained: Vec<RuleHandle> = Vec::with_capacity(candidates.len());
        for rule in &candidates {
            clean.may_modify_checks += 1;
            if !rule.may_modify_req(raw_query) {
                clean.may_modify_skipped += 1;
                continue;
            }
            clean.prefilter_calls += 1;
            if rule.prefilter_req_ctx(&ctx)
                && !disabled.is_some_and(|state| state.is_disabled(rule, ctx.document_host()))
            {
                retained.push(rule.clone());
            }
        }
        clean.prefilter_ns += timer.elapsed().as_nanos() as u64;
        clean.retained += retained.len() as u64;
        mark_clean(clean, 3, counted, before);

        // 4 retain(matches_url)
        let before = alloc_now(counted);
        let timer = Instant::now();
        retained.retain(|rule| rule.matches_url(&url));
        clean.retained_final += retained.len() as u64;
        clean.retain_ns += timer.elapsed().as_nanos() as u64;
        mark_clean(clean, 4, counted, before);

        // 5 例外结构层
        let before = alloc_now(counted);
        let timer = Instant::now();
        let exc_candidates: Vec<Arc<ExceptionRule>> =
            snapshot.exceptions.get_filtered(&url, |_| true);
        clean.exc_store_ns += timer.elapsed().as_nanos() as u64;
        clean.exc_candidates += exc_candidates.len() as u64;
        mark_clean(clean, 5, counted, before);

        // 6 例外汇总（should_match_req_ctx）
        let before = alloc_now(counted);
        let timer = Instant::now();
        let mut exc_keep: Vec<Arc<ExceptionRule>> = Vec::with_capacity(exc_candidates.len());
        for exception in &exc_candidates {
            if exception.should_match_req_ctx(&ctx)
                && !disabled.is_some_and(|state| {
                    state.is_disabled(&exception.rule, ctx.document_host())
                })
            {
                exc_keep.push(exception.clone());
            }
        }
        clean.exc_prefilter_ns += timer.elapsed().as_nanos() as u64;
        clean.exc_retained += exc_keep.len() as u64;
        mark_clean(clean, 6, counted, before);

        // 7 冻结后追加例外
        let before = alloc_now(counted);
        let timer = Instant::now();
        for exception in snapshot.live_exceptions() {
            if exception.should_match_req_ctx(&ctx)
                && !disabled.is_some_and(|state| {
                    state.is_disabled(&exception.rule, ctx.document_host())
                })
            {
                exc_keep.push(exception);
            }
        }
        clean.live_ns += timer.elapsed().as_nanos() as u64;
        mark_clean(clean, 7, counted, before);

        // 8 聚合尾段
        let before = alloc_now(counted);
        let timer = Instant::now();
        let _result = NetworkRules::finish_modify_req(req, initial_url, retained, exc_keep);
        clean.finish_ns += timer.elapsed().as_nanos() as u64;
        mark_clean(clean, 8, counted, before);
    }

    fn mark_clean(clean: &mut CleanAcc, idx: usize, counted: bool, before: u64) {
        if counted {
            clean.alloc_parts[idx] += ALLOC_COUNT.load(AOrd::Relaxed) - before;
        }
    }

    /// 条件槽位：[thirdparty, strictparty, domain, method, header, denyallow]。
    ///
    /// v3.3（条目 3）：内容类型已从条件列表改成 `contenttype.Mask` 位掩码，
    /// 不再是 `Condition`，故槽位表去掉 contenttype（0 号位让给 thirdparty）。
    fn condition_slot(condition: &crate::modifier::Condition) -> usize {
        use crate::modifier::Condition;
        match condition {
            Condition::ThirdParty(_) => 0,
            Condition::StrictParty(_) => 1,
            Condition::Domain(_) => 2,
            Condition::Method(_) => 3,
            Condition::Header(_) => 4,
            Condition::DenyAllow(_) => 5,
        }
    }

    fn alloc_now(counted: bool) -> u64 {
        if counted {
            ALLOC_COUNT.load(AOrd::Relaxed)
        } else {
            0
        }
    }

    fn mark(acc: &mut Acc, idx: usize, counted: bool, before: u64) {
        if counted {
            acc.ph_allocs[idx] += ALLOC_COUNT
                .load(AOrd::Relaxed)
                .saturating_sub(before);
        }
    }

    /// 与 parity_engine.rs:242-251 相同的请求构造（S=子资源 / N=顶层导航）。
    fn make_req(url: &str, navigation: bool) -> ReqInfo {
        let mut req = ReqInfo::get(url);
        if navigation {
            req.set_header("Sec-Fetch-Dest", "document");
            req.set_header("Sec-Fetch-Mode", "navigate");
            req.set_header("Sec-Fetch-User", "?1");
            req.req_type = RequestType::Document;
        }
        req
    }

    /// 单个 URL 的存储层候选数（长尾画像用；`|_| true` 只量候选集合大小）。
    fn cands_for(net: &NetworkRules, spec: (&str, bool)) -> usize {
        let (url, nav) = spec;
        let mut req = make_req(url, nav);
        let u = req.url_without_port();
        let ctx = ReqCtx::new(&req);
        net.snapshot()
            .expect("冻结")
            .primary
            .get_filtered_hosts(&u, ctx.request_domain_host(), |_| true)
            .len()
    }

    /// 按 `modify_req_frozen` 的序列重放并逐段计时。
    fn probe_one(
        net: &NetworkRules,
        req: &mut ReqInfo,
        acc: &mut Acc,
        counted: bool,
    ) -> ApplyReqResult {
        let snapshot = net.snapshot().expect("探针要求已冻结的引擎");
        let disabled = snapshot.has_disable.then_some(&snapshot.disable);

        // ①b url_without_port
        let a = alloc_now(counted);
        let t = Instant::now();
        let url = req.url_without_port();
        acc.ns[PH_URL_NO_PORT] += t.elapsed().as_nanos() as u64;
        mark(acc, PH_URL_NO_PORT, counted, a);

        // ①c ReqCtx::new
        let a = alloc_now(counted);
        let t = Instant::now();
        let ctx = ReqCtx::new(req);
        acc.ns[PH_REQ_CTX] += t.elapsed().as_nanos() as u64;
        mark(acc, PH_REQ_CTX, counted, a);

        // ①d full_url（聚合尾段比较用）
        let a = alloc_now(counted);
        let t = Instant::now();
        let initial_url = req.full_url();
        acc.ns[PH_FULL_URL] += t.elapsed().as_nanos() as u64;
        mark(acc, PH_FULL_URL, counted, a);

        // ② + ③a 主规则存储查询（闭包内时间＝本地可改闸门＋修饰符/generic 预筛）
        //
        // 2026-12-11 上游 #887 对齐：闭包先过 `may_modify_req`（只读规则自身修饰符集合、
        // 零分配），过闸门的才算真正跑了一次预筛；被挡掉的只计"候选迭代"。
        let raw_query = req.url.query().filter(|raw| !raw.is_empty());
        let pf_ns = Cell::new(0u64);
        let cand = Cell::new(0u64);
        let gate_checks = Cell::new(0u64);
        let gate_skips = Cell::new(0u64);
        let a = alloc_now(counted);
        let t = Instant::now();
        let __fine0 = crate::store::store_seg::Fine::now();
        let mut primary: Vec<RuleHandle> = snapshot.primary.get_filtered_hosts(&url, ctx.request_domain_host(), |rule| {
            let at = Instant::now();
            gate_checks.set(gate_checks.get() + 1);
            let may = rule.may_modify_req(raw_query);
            if !may {
                gate_skips.set(gate_skips.get() + 1);
            }
            let ok = may
                && rule.prefilter_req_ctx(&ctx)
                && !disabled.is_some_and(|state| state.is_disabled(rule, ctx.document_host()));
            if may {
                cand.set(cand.get() + 1);
            }
            pf_ns.set(pf_ns.get() + at.elapsed().as_nanos() as u64);
            ok
        });
        acc.ns[PH_PRIMARY_STORE] += t.elapsed().as_nanos() as u64;
        acc.prefilter_ns += pf_ns.get();
        acc.candidates_primary += cand.get();
        acc.may_modify_checks += gate_checks.get();
        acc.may_modify_skipped += gate_skips.get();
        acc.primary_after_store += primary.len() as u64;
        acc.fine_primary
            .add_from(&crate::store::store_seg::Fine::now().delta_from(&__fine0));
        mark(acc, PH_PRIMARY_STORE, counted, a);

        // ③b retain(matches_url)
        let a = alloc_now(counted);
        let t = Instant::now();
        primary.retain(|rule| rule.matches_url(&url));
        acc.ns[PH_RETAIN] += t.elapsed().as_nanos() as u64;
        acc.primary_retained += primary.len() as u64;
        mark(acc, PH_RETAIN, counted, a);

        if primary.is_empty() {
            acc.early_empty_primary += 1;
            return ApplyReqResult::default();
        }

        // ③c 例外存储查询
        let exc_pf_ns = Cell::new(0u64);
        let exc_cand = Cell::new(0u64);
        let a = alloc_now(counted);
        let t = Instant::now();
        let __fine0_exc = crate::store::store_seg::Fine::now();
        let mut exceptions: Vec<Arc<ExceptionRule>> =
            snapshot.exceptions.get_filtered(&url, |exception| {
                let at = Instant::now();
                let ok = exception.should_match_req_ctx(&ctx)
                    && !disabled.is_some_and(|state| {
                        state.is_disabled(&exception.rule, ctx.document_host())
                    });
                exc_pf_ns.set(exc_pf_ns.get() + at.elapsed().as_nanos() as u64);
                exc_cand.set(exc_cand.get() + 1);
                ok
            });
        acc.ns[PH_EXC_STORE] += t.elapsed().as_nanos() as u64;
        acc.exc_prefilter_ns += exc_pf_ns.get();
        acc.candidates_exc += exc_cand.get();
        acc.exc_after_store += exceptions.len() as u64;
        acc.fine_exc
            .add_from(&crate::store::store_seg::Fine::now().delta_from(&__fine0_exc));
        mark(acc, PH_EXC_STORE, counted, a);

        // ③d 冻结后追加例外（白名单放行；真实配置通常为 0）
        let a = alloc_now(counted);
        let t = Instant::now();
        for exception in snapshot.live_exceptions() {
            if exception.should_match_req_ctx(&ctx)
                && !disabled.is_some_and(|state| {
                    state.is_disabled(&exception.rule, ctx.document_host())
                })
            {
                exceptions.push(exception);
            }
        }
        acc.ns[PH_LIVE_EXC] += t.elapsed().as_nanos() as u64;
        acc.live_exc += snapshot.live_count() as u64;
        mark(acc, PH_LIVE_EXC, counted, a);

        // ④ 聚合尾段
        let a = alloc_now(counted);
        let t = Instant::now();
        let result = NetworkRules::finish_modify_req(req, initial_url, primary, exceptions);
        acc.ns[PH_FINISH] += t.elapsed().as_nanos() as u64;
        mark(acc, PH_FINISH, counted, a);
        result
    }

    fn percentile(sorted: &[u64], p: f64) -> f64 {
        if sorted.is_empty() {
            return 0.0;
        }
        let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
        sorted[idx] as f64 / 1000.0
    }

    /// 统计某 store 的组成：generic（空模式）/ regexp（`/…/`）/ tree。
    fn classify_primary(store: &FrozenRuleStore<RuleHandle>) -> (usize, usize, usize) {
        let all = store.collect_all();
        let (mut generic, mut regexp, mut tree) = (0usize, 0usize, 0usize);
        for handle in &all {
            let p = handle.pattern();
            if p.is_empty() {
                generic += 1;
            } else if p.starts_with('/') && p.ends_with('/') {
                regexp += 1;
            } else {
                tree += 1;
            }
        }
        (generic, regexp, tree)
    }

    fn classify_exceptions(store: &FrozenRuleStore<Arc<ExceptionRule>>) -> (usize, usize, usize) {
        let all = store.collect_all();
        let (mut generic, mut regexp, mut tree) = (0usize, 0usize, 0usize);
        for exception in &all {
            let p = exception.rule.pattern();
            if p.is_empty() {
                generic += 1;
            } else if p.starts_with('/') && p.ends_with('/') {
                regexp += 1;
            } else {
                tree += 1;
            }
        }
        (generic, regexp, tree)
    }

    fn env_usize(name: &str, default: usize) -> usize {
        std::env::var(name)
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n: &usize| *n > 0)
            .unwrap_or(default)
    }

    #[test]
    #[ignore = "耗时/分配分解探针：显式设置 W1_BENCH_LISTS 与 W1_BENCH_URLS 后手动跑"]
    fn fastpath_probe() {
        let Some(corpus_dir) = bench_dir() else {
            eprintln!("W1_BENCH_LISTS 未设置，跳过");
            return;
        };
        let urls_path = match std::env::var_os("W1_BENCH_URLS") {
            Some(path) => PathBuf::from(path),
            None => {
                eprintln!("W1_BENCH_URLS 未设置，跳过");
                return;
            }
        };
        let limit = env_usize("W1_PROBE_LIMIT", 2000);
        let rounds = env_usize("W1_PROBE_ROUNDS", 5);

        // ---- 装载（与 parity 同语料；装载口径见 load_engine 注释）----
        let (net, line_counts, load_ms) = load_engine(&corpus_dir);
        let snapshot = net.snapshot().expect("冻结失败");
        let primary_rules = snapshot.primary.len();
        let exception_rules = snapshot.exceptions.len();
        let (gen_p, re_p, tree_p) = classify_primary(&snapshot.primary);
        let (gen_e, re_e, tree_e) = classify_exceptions(&snapshot.exceptions);
        let has_disable = snapshot.has_disable;
        let partial_disable = snapshot.disable.partial.len();

        // ---- URL 集合（前 limit 个 URL × S/N 两变体）----
        let urls_text = std::fs::read_to_string(&urls_path).expect("读 URL 清单失败");
        let mut urls: Vec<&str> = urls_text.lines().filter(|l| !l.trim().is_empty()).collect();
        let urls_total = urls.len();
        if urls.len() > limit {
            urls.truncate(limit);
        }
        let specs: Vec<(&str, bool)> = urls
            .iter()
            .flat_map(|url| [(*url, false), (*url, true)])
            .collect();

        // ---- 预热 ----
        for _ in 0..2 {
            for (url, nav) in &specs {
                let mut req = make_req(url, *nav);
                let _ = net.modify_req(&mut req);
            }
        }

        // ---- 计时器 double-now 的固定开销（用于扣除闭包内计时开销）----
        const OH_N: usize = 1_000_000;
        let mut oh_sum = 0u128;
        let mut oh_v = 0u64;
        for _ in 0..OH_N {
            let a = Instant::now();
            let b = Instant::now();
            oh_sum += b.duration_since(a).as_nanos();
            oh_v = oh_v.wrapping_add(1);
        }
        let instant_pair_ns = oh_sum as f64 / OH_N as f64;
        std::hint::black_box(oh_v);

        // ---- PASS A：计时（不计数分配）----
        let mut acc = Acc {
            samples_total: Vec::with_capacity(specs.len() * rounds),
            ..Acc::default()
        };
        for _ in 0..rounds {
            for (url, nav) in &specs {
                let t0 = Instant::now();
                let mut req = make_req(url, *nav);
                acc.ns[PH_NEW_REQ] += t0.elapsed().as_nanos() as u64;
                let result = probe_one(&net, &mut req, &mut acc, false);
                acc.samples_total.push(t0.elapsed().as_nanos() as u64);
                acc.reqs += 1;
                if result.should_block {
                    acc.blocked += 1;
                }
                if result.redirect_url.is_some() {
                    acc.redirected += 1;
                }
                acc.applied += result.applied.len() as u64;
            }
        }

        // ---- 生产入口交叉核对：同一批请求直接走 modify_req（1 轮）----
        let mut prod_samples: Vec<u64> = Vec::with_capacity(specs.len());
        for (url, nav) in &specs {
            let t0 = Instant::now();
            let mut req = make_req(url, *nav);
            let _result = net.modify_req(&mut req);
            prod_samples.push(t0.elapsed().as_nanos() as u64);
        }

        // ---- PASS T：长尾画像（2026-12-12 目标改为砍 p95/均值）----
        // 逐 URL 计时（生产入口），给出 p50 段与 p95 段的平均耗时＋平均存储候选数，
        // 用来回答"尾巴是不是候选爆炸"。候选数只抽 8 个样本量（不拖慢整轮）。
        {
            let mut per_url_ns: Vec<(u64, usize)> = Vec::with_capacity(specs.len());
            for (i, (url, nav)) in specs.iter().enumerate() {
                let mut req = make_req(url, *nav);
                let t0 = Instant::now();
                let _ = net.modify_req(&mut req);
                per_url_ns.push((t0.elapsed().as_nanos() as u64, i));
            }
            per_url_ns.sort_unstable();
            let n = per_url_ns.len().max(1);
            let band = |lo: f64, hi: f64| -> (f64, f64, Vec<String>) {
                let a = ((lo * n as f64) as usize).min(n - 1);
                let b = ((hi * n as f64) as usize).max(a + 1).min(n);
                let slice = &per_url_ns[a..b];
                let mean_us =
                    slice.iter().map(|x| x.0).sum::<u64>() as f64 / slice.len() as f64 / 1000.0;
                let sampled: Vec<&(u64, usize)> = slice.iter().take(8).collect();
                let mean_cands = sampled
                    .iter()
                    .map(|&&(_, i)| {
                        let (url, nav) = specs[i];
                        let mut req = make_req(url, nav);
                        let u = req.url_without_port();
                        let ctx = ReqCtx::new(&req);
                        net.snapshot()
                            .expect("冻结")
                            .primary
                            .get_filtered_hosts(&u, ctx.request_domain_host(), |_| true)
                            .len()
                    })
                    .sum::<usize>() as f64
                    / sampled.len().max(1) as f64;
                let sample: Vec<String> = slice
                    .iter()
                    .rev()
                    .take(2)
                    .map(|&(ns, i)| format!("{:.0}us/{}cand", ns as f64 / 1000.0, cands_for(&net, specs[i])))
                    .collect();
                (mean_us, mean_cands, sample)
            };
            let (mid_us, mid_c, mid_sample) = band(0.50, 0.60);
            let (tail_us, tail_c, tail_sample) = band(0.95, 1.00);
            println!(
                "FASTPATH tail_profile {{\"p50band_us\":{mid_us:.1},\"p50band_cands\":{mid_c:.1},\"p95band_us\":{tail_us:.1},\"p95band_cands\":{tail_c:.1},\"p50band_top\":{mid_sample:?},\"p95band_top\":{tail_sample:?}}}"
            );
            for &(ns, i) in per_url_ns.iter().rev().take(5) {
                println!(
                    "FASTPATH tail_top {:.0}us cands={} url={}",
                    ns as f64 / 1000.0,
                    cands_for(&net, specs[i]),
                    specs[i].0
                );
            }
        }

        // ---- 空规则集基线（①固定开销：ReqInfo 构造 + 4 段 URL 视图 + 空存储遍历）----
        let empty = NetworkRules::new();
        let _ = empty.dedup();
        let mut empty_acc = Acc {
            samples_total: Vec::with_capacity(specs.len()),
            ..Acc::default()
        };
        for (url, nav) in &specs {
            let t0 = Instant::now();
            let mut req = make_req(url, *nav);
            empty_acc.ns[PH_NEW_REQ] += t0.elapsed().as_nanos() as u64;
            probe_one(&empty, &mut req, &mut empty_acc, false);
            empty_acc.samples_total.push(t0.elapsed().as_nanos() as u64);
        }

        // ---- PASS B：分配计数（1 轮，不参与计时口径）----
        ALLOC_COUNT.store(0, AOrd::Relaxed);
        ALLOC_BYTES.store(0, AOrd::Relaxed);
        FREED_COUNT.store(0, AOrd::Relaxed);
        ALLOC_ON.store(true, AOrd::Relaxed);
        let mut alloc_acc = Acc::default();
        for (url, nav) in &specs {
            let a0 = ALLOC_COUNT.load(AOrd::Relaxed);
            let b0 = ALLOC_BYTES.load(AOrd::Relaxed);
            let f0 = FREED_COUNT.load(AOrd::Relaxed);
            let mut req = make_req(url, *nav);
            let _result = probe_one(&net, &mut req, &mut alloc_acc, true);
            alloc_acc.allocs_total += ALLOC_COUNT.load(AOrd::Relaxed) - a0;
            alloc_acc.alloc_bytes_total += ALLOC_BYTES.load(AOrd::Relaxed) - b0;
            alloc_acc.freed_total += FREED_COUNT.load(AOrd::Relaxed) - f0;
            alloc_acc.reqs += 1;
        }
        ALLOC_ON.store(false, AOrd::Relaxed);

        // ---- PASS C：干净分解（每段只 1 次计时器；候选收集用恒真闭包 + 预筛整批重放）----
        // 该遍刻意重放两遍存储查询（收集 + 重放），故 replay_total 会高于生产路径，仅作自检。
        let mut clean = CleanAcc {
            samples_total: Vec::with_capacity(specs.len()),
            ..CleanAcc::default()
        };
        for (url, nav) in &specs {
            let sample_start = Instant::now();
            let tr = Instant::now();
            let mut req = make_req(url, *nav);
            clean.new_req_ns += tr.elapsed().as_nanos() as u64;
            clean_one(&net, &mut req, &mut clean, false);
            clean.samples_total.push(sample_start.elapsed().as_nanos() as u64);
            clean.reqs += 1;
        }

        // ---- PASS D：分配归属（同一条分解路径，只计数不取时）----
        ALLOC_COUNT.store(0, AOrd::Relaxed);
        ALLOC_BYTES.store(0, AOrd::Relaxed);
        FREED_COUNT.store(0, AOrd::Relaxed);
        ALLOC_ON.store(true, AOrd::Relaxed);
        let mut clean_alloc = CleanAcc {
            samples_total: Vec::with_capacity(specs.len()),
            ..CleanAcc::default()
        };
        for (url, nav) in &specs {
            let before = ALLOC_COUNT.load(AOrd::Relaxed);
            let mut req = make_req(url, *nav);
            clean_alloc.alloc_parts[0] += ALLOC_COUNT.load(AOrd::Relaxed) - before;
            clean_one(&net, &mut req, &mut clean_alloc, true);
            clean_alloc.reqs += 1;
        }
        ALLOC_ON.store(false, AOrd::Relaxed);
        let clean_alloc_total: u64 = clean_alloc.alloc_parts.iter().sum();

        // ---- PASS E：预筛分配来源微基准（按条件类型逐类计分配/调用）----
        // 目的：把 ③ 段的「每候选 ~3.9 次分配」定位到具体修饰符实现，而不是停在聚合数。
        let census_rules = snapshot.primary.collect_all();
        let mut cond_census = [0u64; 6];
        for rule in &census_rules {
            for condition in rule.conditions_and() {
                cond_census[condition_slot(condition)] += 1;
            }
        }
        let mut sample_req = ReqInfo::get(
            specs
                .first()
                .map(|(url, _)| *url)
                .unwrap_or("https://example.com/"),
        );
        sample_req.set_header("Sec-Fetch-Site", "cross-site");
        sample_req.set_header("Referer", "https://referer.example.org/page");
        let sample_ctx = ReqCtx::new(&sample_req);
        let mut cond_calls = [0u64; 6];
        let mut cond_allocs = [0u64; 6];
        ALLOC_COUNT.store(0, AOrd::Relaxed);
        ALLOC_ON.store(true, AOrd::Relaxed);
        for rule in &census_rules {
            for condition in rule.conditions_and() {
                let slot = condition_slot(condition);
                let before = ALLOC_COUNT.load(AOrd::Relaxed);
                std::hint::black_box(condition.matches_req_ctx(&sample_ctx));
                cond_calls[slot] += 1;
                cond_allocs[slot] += ALLOC_COUNT.load(AOrd::Relaxed) - before;
            }
        }
        ALLOC_ON.store(false, AOrd::Relaxed);
        // ---- PASS F：`finish_modify_req` 内部分解（拆段 / cancels / modify_req / 重定向 / 收尾）----
        // 只计数不取时；`clean_one` 的其它段同样落在 counted 区，但 FINISH_PARTS 只收
        // finish_modify_req 内部的增量，互不干扰。
        reset_finish_parts();
        ALLOC_COUNT.store(0, AOrd::Relaxed);
        ALLOC_ON.store(true, AOrd::Relaxed);
        let mut fin_reqs = 0u64;
        let mut fin_acc = CleanAcc::default();
        for (url, nav) in &specs {
            let mut req = make_req(url, *nav);
            clean_one(&net, &mut req, &mut fin_acc, true);
            fin_reqs += 1;
        }
        ALLOC_ON.store(false, AOrd::Relaxed);
        let fin_parts = finish_parts();
        let fin_parts_per_req: Vec<f64> = fin_parts
            .iter()
            .map(|v| *v as f64 / fin_reqs.max(1) as f64)
            .collect();
        println!(
            "FASTPATH finish_parts_per_req {}",
            serde_json::json!({
                "cancels": fin_parts_per_req[0],
                "modify_req": fin_parts_per_req[1],
                "query_split": fin_parts_per_req[2],
                "redirect": fin_parts_per_req[3],
                "tail": fin_parts_per_req[4],
            "modify_req_query": fin_parts_per_req[5],
            "rp_modify_query": fin_parts_per_req[6],
                "sum": fin_parts_per_req.iter().sum::<f64>(),
                "requests": fin_reqs,
            })
        );

        // ---- PASS G：单次代价微基准（2026-12-12 候选画像）----
        //
        // 目的：把「次数 × 单次代价」里的**单次代价**量出来，与 store_fine 段内计时互校。
        // 口径：从 92 万主规则里等步长抽 2 万条（覆盖面优先于绝对精确），样本请求用
        // urls 里第一条 URL；每个子项只开一次计时器包整段循环，避免逐次 Instant 噪声。
        let micro_all: Vec<RuleHandle> = snapshot.primary.collect_all();
        let g_step = (micro_all.len() / 20_000).max(1);
        let micro_rules: Vec<RuleHandle> = micro_all
            .iter()
            .step_by(g_step)
            .take(20_000)
            .cloned()
            .collect();
        let sample_url_g = specs.first().map(|(url, _)| *url).unwrap_or("https://example.com/");
        let greq = make_req(sample_url_g, false);
        let gctx = ReqCtx::new(&greq);
        let raw_query_g = greq.url.query().filter(|raw| !raw.is_empty());

        // G1 `may_modify_req`（请求侧候选闸门；区分"快分支"与"查询分支"占比）
        let mut g_gate_calls = 0u64;
        let mut g_gate_query_path = 0u64;
        let t = Instant::now();
        for _ in 0..4 {
            for rule in &micro_rules {
                if rule.actions().is_empty() && !rule.queries().is_empty() {
                    g_gate_query_path += 1;
                }
                std::hint::black_box(rule.may_modify_req(raw_query_g));
                g_gate_calls += 1;
            }
        }
        let g_gate_ns = t.elapsed().as_nanos() as u64;

        // G2 `prefilter_req_ctx`（文档闸门 + 类型位 + 逐条件）
        let mut g_pf_hits = 0u64;
        let t = Instant::now();
        for _ in 0..4 {
            for rule in &micro_rules {
                if rule.prefilter_req_ctx(&gctx) {
                    g_pf_hits += 1;
                }
            }
        }
        let g_pf_ns = t.elapsed().as_nanos() as u64;

        // G3 `matches_url`（全类混合；含树规则的 glob）
        let mut g_mu_hits = 0u64;
        let t = Instant::now();
        for _ in 0..4 {
            for rule in &micro_rules {
                if rule.matches_url(sample_url_g) {
                    g_mu_hits += 1;
                }
            }
        }
        let g_mu_ns = t.elapsed().as_nanos() as u64;

        // G4 fancy 正则单次求值（最贵的一类，单独拉出来对比）
        let fancy_rules: Vec<&RuleHandle> = micro_rules
            .iter()
            .filter(|rule| rule.is_fancy_regex())
            .take(500)
            .collect();
        let mut g_fancy_hits = 0u64;
        let t = Instant::now();
        if !fancy_rules.is_empty() {
            for _ in 0..2 {
                for rule in &fancy_rules {
                    if rule.matches_url(sample_url_g) {
                        g_fancy_hits += 1;
                    }
                }
            }
        }
        let g_fancy_ns = t.elapsed().as_nanos() as u64;

        // G5 逐类条件判定（按类聚合，整段一次计时 → 单价无 Instant 噪声）
        let mut cond_refs: [Vec<&crate::modifier::Condition>; 6] =
            std::array::from_fn(|_| Vec::new());
        for rule in &census_rules {
            for condition in rule.conditions_and() {
                cond_refs[condition_slot(condition)].push(condition);
            }
        }
        let mut g_cond_ns = [0u64; 6];
        let mut g_cond_hits = [0u64; 6];
        for (slot, refs) in cond_refs.iter().enumerate() {
            if refs.is_empty() {
                continue;
            }
            let t = Instant::now();
            for _ in 0..8 {
                for condition in refs {
                    if condition.matches_req_ctx(&gctx) {
                        g_cond_hits[slot] += 1;
                    }
                }
            }
            g_cond_ns[slot] = t.elapsed().as_nanos() as u64;
        }

        // G6 正则段字面量扫描（与生产同式的 `contains`，小写化不计入）
        let (g_re_slots, g_re_lit_slots, g_lit_ns, g_lit_hits) =
            snapshot.primary.bench_regexp_literal_scan(sample_url_g);

        // G7 `is_disabled`（禁用表查询；只在语料带 disable 时才有意义）
        let mut g_dis_calls = 0u64;
        let mut g_dis_hits = 0u64;
        let mut g_dis_ns = 0u64;
        if let Some(state) = snapshot.has_disable.then_some(&snapshot.disable) {
            let doc_host = gctx.document_host();
            let t = Instant::now();
            for _ in 0..4 {
                for rule in &micro_rules {
                    if state.is_disabled(rule.as_ref(), doc_host) {
                        g_dis_hits += 1;
                    }
                    g_dis_calls += 1;
                }
            }
            g_dis_ns = t.elapsed().as_nanos() as u64;
        }

        // ---- PASS H：树节点访问计数（临时开 tree-probe；只计数不取时）----
        //
        // 目的：把 `tree_get` 的耗时归因到"访问多少节点/多少次边比较"，而不是停在聚合数。
        // 放在所有计时段之后跑，probe 的 fetch_add 开销不污染前面任何一段。
        zen_core::ruletree::probe::reset();
        zen_core::ruletree::probe::ON.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut tp_reqs = 0u64;
        for (url, nav) in &specs {
            let mut req = make_req(url, *nav);
            let _ = net.modify_req(&mut req);
            tp_reqs += 1;
        }
        zen_core::ruletree::probe::ON.store(false, std::sync::atomic::Ordering::Relaxed);
        let tp_q = tp_reqs.max(1) as f64;
        let g_tree_probe = serde_json::json!({
            "requests": tp_reqs,
            "visits": zen_core::ruletree::probe::VISITS.load(std::sync::atomic::Ordering::Relaxed) as f64 / tp_q,
            "depth_max": zen_core::ruletree::probe::DEPTH_MAX.load(std::sync::atomic::Ordering::Relaxed),
            "lit_cmps": zen_core::ruletree::probe::LIT_CMPS.load(std::sync::atomic::Ordering::Relaxed) as f64 / tp_q,
            "lit_bytes": zen_core::ruletree::probe::LIT_BYTES.load(std::sync::atomic::Ordering::Relaxed) as f64 / tp_q,
            "edge_cmps": zen_core::ruletree::probe::EDGE_CMPS.load(std::sync::atomic::Ordering::Relaxed) as f64 / tp_q,
        });

        // ---- PASS I：干净整段基准（整段只开一次计时器）----
        //
        // PASS A 的段内计时受"逐候选取时"扰动（闭包内 Instant::now 两次 × 913 次/请求）。
        // 这里用一次计时器包整段，量两个端到端数字：
        //  ① `tree.get(url)` 纯遍历（含 TreeScratch 新建与 push_dedup）
        //  ② `get_filtered_hosts(url, host, |_| true)`（只量存储层壳，不动候选判定）
        // 二者相减即 generic 分片 + 正则段的壳开销，用来给 PASS A 的段内数字定标。
        let urls_only: Vec<&str> = specs.iter().map(|(url, _)| *url).collect();
        let (g_tree_get_ns, g_tree_get_items) = snapshot.primary.bench_tree_get(&urls_only);
        // 身份键去重版（与 `Tree::get` 同序同集合）：用于验证"CAND_PROFILE 主攻块"的收益。
        let (g_fast_ns, g_fast_items) = snapshot.primary.bench_tree_get_fast(&urls_only);
        // 语义前置检查：身份键版与 `Tree::get` 的**集合 + 顺序**逐位比对（前 200 条 URL）。
        // 只比 `Arc` 指针（`RuleHandle` 的 `dedup_key`），不比重解释，速度足够。
        let mut g_order_mismatch = 0u64;
        {
            let mut cmp_out: Vec<RuleHandle> = Vec::new();
            let mut cmp_seen: std::collections::HashSet<usize> = std::collections::HashSet::new();
            for url in urls_only.iter().take(200) {
                let core_items = snapshot.primary.tree().get(url);
                snapshot
                    .primary
                    .tree_get_ordered(url, &mut cmp_out, &mut cmp_seen);
                let same = core_items.len() == cmp_out.len()
                    && core_items
                        .iter()
                        .zip(cmp_out.iter())
                        .all(|(a, b)| std::sync::Arc::ptr_eq(a, b));
                if !same {
                    g_order_mismatch += 1;
                }
            }
        }
        let hosts: Vec<Option<String>> = specs
            .iter()
            .map(|(url, nav)| {
                let r = make_req(url, *nav);
                ReqCtx::new(&r).request_domain_host().map(|h| h.to_string())
            })
            .collect();
        let mut g_store_items = 0u64;
        let t = Instant::now();
        for ((url, _), host) in specs.iter().zip(hosts.iter()) {
            let got = snapshot
                .primary
                .get_filtered_hosts(url, host.as_deref(), |_| true);
            g_store_items += got.len() as u64;
            std::hint::black_box(&got);
        }
        let g_store_ns = t.elapsed().as_nanos() as u64;
        let g_i_reqs = specs.len().max(1) as f64;

        // ---- PASS J：树遍历画像（起点字节 × 耗时 × 产出；热/冷对照；例外树对照）----
        //
        // 用 zen-core 公开 API（`Tree::roots` / `Node::traverse` / `Node::get_edge`）复刻
        // `Roots::get_into` 的起点选择，逐起点计时，回答"1656 次节点访问花在哪类起点上"。
        // `traverse` 每次新建 Vec（约 1 次分配/起点），这部分开销两端同口径，只影响绝对值
        // 约几十 ns/请求，不影响"哪类起点最贵"的相对判断。
        let roots_j = snapshot.primary.tree().roots();
        let [root_j, domain_j, anchor_j] = roots_j;
        let tok = zen_core::ruletree::TOKEN_WILDCARD;
        let tok_sep = zen_core::ruletree::TOKEN_SEPARATOR;
        let tok_anchor = zen_core::ruletree::TOKEN_ANCHOR;
        let root_edges = serde_json::json!({
            "has_wildcard": root_j.get_edge(tok).is_some(),
            "has_separator": root_j.get_edge(tok_sep).is_some(),
            "has_anchor": root_j.get_edge(tok_anchor).is_some(),
            "domain_has_wildcard": domain_j.get_edge(tok).is_some(),
            "anchor_has_wildcard": anchor_j.get_edge(tok).is_some(),
        });
        let mut pos_ns = [0u64; 256];
        let mut pos_starts = [0u64; 256];
        let mut pos_items = [0u64; 256];
        let mut seg_j_ns = [0u64; 4]; // 0=anchor_root，1=root(全 URL)，2=root 多起点，3=domain_boundary
        let mut tp_reqs_j = 0u64;
        for (url, _nav) in specs.iter() {
            let t = Instant::now();
            let v = anchor_j.traverse(url);
            seg_j_ns[0] += t.elapsed().as_nanos() as u64;
            std::hint::black_box(v.len());
            let t = Instant::now();
            let v = root_j.traverse(url);
            seg_j_ns[1] += t.elapsed().as_nanos() as u64;
            std::hint::black_box(v.len());

            let bytes = url.as_bytes();
            let scheme_end = url.find("://");
            let host_start = match scheme_end {
                Some(i) => i + 3,
                None => 0,
            };
            let host_end = url[host_start.min(url.len())..]
                .find(|c| c == '/' || c == '?')
                .map(|i| i + host_start);
            let mut traverse_next = false;
            for i in 1..bytes.len() {
                let c = bytes[i];
                let start_here = if traverse_next {
                    traverse_next = zen_core::ruletree::is_traversal_marker(c);
                    true
                } else if zen_core::ruletree::is_traversal_marker(c) {
                    traverse_next = true;
                    true
                } else {
                    false
                };
                if start_here {
                    let t = Instant::now();
                    let v = root_j.traverse(&url[i..]);
                    let ns = t.elapsed().as_nanos() as u64;
                    seg_j_ns[2] += ns;
                    pos_ns[c as usize] += ns;
                    pos_starts[c as usize] += 1;
                    pos_items[c as usize] += v.len() as u64;
                    std::hint::black_box(&v);
                }
                if i == host_start {
                    let t = Instant::now();
                    let v = domain_j.traverse(&url[i..]);
                    seg_j_ns[3] += t.elapsed().as_nanos() as u64;
                    std::hint::black_box(v.len());
                }
                if i > host_start && (host_end.is_none() || Some(i) < host_end) && c == b'.' {
                    let t = Instant::now();
                    let v = domain_j.traverse(&url[i + 1..]);
                    seg_j_ns[3] += t.elapsed().as_nanos() as u64;
                    std::hint::black_box(v.len());
                }
            }
            tp_reqs_j += 1;
        }
        let tp_q_j = tp_reqs_j.max(1) as f64;
        let mut pos_rank: Vec<(usize, u64, u64, u64)> = (0..256)
            .map(|b| (b, pos_ns[b], pos_starts[b], pos_items[b]))
            .filter(|(_, ns, starts, _)| *starts > 0)
            .collect();
        pos_rank.sort_unstable_by_key(|(_, ns, _, _)| std::cmp::Reverse(*ns));
        let pos_top: Vec<serde_json::Value> = pos_rank
            .iter()
            .take(10)
            .map(|(b, ns, starts, items)| {
                serde_json::json!({
                    "byte": *b,
                    "char": (*b as u8 as char).to_string(),
                    "us_per_req": *ns as f64 / tp_q_j / 1000.0,
                    "starts_per_req": *starts as f64 / tp_q_j,
                    "items_per_req": *items as f64 / tp_q_j,
                })
            })
            .collect();
        let pos_starts_total: u64 = pos_starts.iter().sum();
        let pos_zero_item_ns: u64 = (0..256)
            .filter(|b| pos_items[*b] == 0)
            .map(|b| pos_ns[b])
            .sum();
        let hot_list: Vec<&str> = std::iter::repeat(urls_only[0])
            .take(urls_only.len())
            .collect();
        let (g_hot_ns, g_hot_items) = snapshot.primary.bench_tree_get(&hot_list);
        let (g_exc_ns, g_exc_items) = snapshot.exceptions.bench_tree_get(&urls_only);
        let g_traversal = serde_json::json!({
            "root_edges": root_edges,
            "anchor_root_us": seg_j_ns[0] as f64 / tp_q_j / 1000.0,
            "root_full_url_us": seg_j_ns[1] as f64 / tp_q_j / 1000.0,
            "root_multistart_us": seg_j_ns[2] as f64 / tp_q_j / 1000.0,
            "domain_boundary_us": seg_j_ns[3] as f64 / tp_q_j / 1000.0,
            "starts_per_req": pos_starts_total as f64 / tp_q_j,
            "zero_item_start_ns_share_pct": if seg_j_ns[2] == 0 { 0.0 } else {
                pos_zero_item_ns as f64 / seg_j_ns[2] as f64 * 100.0
            },
            "top_start_bytes": pos_top,
            "hot_url_tree_get_us": g_hot_ns as f64 / tp_q_j / 1000.0,
            "hot_url_items_per_req": g_hot_items as f64 / tp_q_j,
            "exc_tree_get_us": g_exc_ns as f64 / tp_q_j / 1000.0,
            "exc_tree_items_per_req": g_exc_items as f64 / tp_q_j,
        });

        // ---- PASS G/H 汇总输出（与主 JSON 分开，便于逐项对照）----
        let g_calls = g_gate_calls.max(1) as f64;
        let g_pf_calls = (micro_rules.len() * 4).max(1) as f64;
        let g_dis_calls_f = g_dis_calls.max(1) as f64;
        let cond_names_g = ["thirdparty", "strictparty", "domain", "method", "header", "denyallow"];
        let mut g_cond_json = serde_json::Map::new();
        for (idx, name) in cond_names_g.iter().enumerate() {
            let calls = (cond_refs[idx].len() * 8).max(1) as f64;
            g_cond_json.insert(
                name.to_string(),
                serde_json::json!({
                    "calls_per_pass": cond_refs[idx].len(),
                    "ns_per_call": g_cond_ns[idx] as f64 / calls,
                    "hits": g_cond_hits[idx],
                }),
            );
        }
        println!(
            "FASTPATH micro_ns_per_call {}",
            serde_json::json!({
                "may_modify_req": g_gate_ns as f64 / g_calls,
                "may_modify_query_path_pct": g_gate_query_path as f64 / g_calls * 100.0,
                "prefilter_req_ctx": g_pf_ns as f64 / g_pf_calls,
                "prefilter_hit_pct": g_pf_hits as f64 / g_pf_calls * 100.0,
                "matches_url_all": g_mu_ns as f64 / g_pf_calls,
                "matches_url_hit_pct": g_mu_hits as f64 / g_pf_calls * 100.0,
                "matches_url_fancy": if fancy_rules.is_empty() { 0.0 } else {
                    g_fancy_ns as f64 / (fancy_rules.len() * 2) as f64
                },
                "fancy_rules_sampled": fancy_rules.len(),
                "regexp_slots": g_re_slots,
                "regexp_literal_slots": g_re_lit_slots,
                "regexp_literal_ns_per_slot": if g_re_lit_slots == 0 { 0.0 } else {
                    g_lit_ns as f64 / g_re_lit_slots as f64
                },
                "regexp_literal_hit_pct": if g_re_lit_slots == 0 { 0.0 } else {
                    g_lit_hits as f64 / g_re_lit_slots as f64 * 100.0
                },
                "is_disabled": g_dis_ns as f64 / g_dis_calls_f,
                "is_disabled_hit_pct": g_dis_hits as f64 / g_dis_calls_f * 100.0,
                "conditions": g_cond_json,
                "tree_probe": g_tree_probe,
                "clean_tree_get_us": g_tree_get_ns as f64 / g_i_reqs / 1000.0,
                "clean_tree_items_per_req": g_tree_get_items as f64 / g_i_reqs,
                "clean_tree_get_fast_us": g_fast_ns as f64 / g_i_reqs / 1000.0,
                "clean_tree_get_fast_items_per_req": g_fast_items as f64 / g_i_reqs,
                "tree_order_mismatch_200": g_order_mismatch,
                "clean_store_hosts_us": g_store_ns as f64 / g_i_reqs / 1000.0,
                "clean_store_items_per_req": g_store_items as f64 / g_i_reqs,
                "traversal": g_traversal,
            })
        );

        let cond_names = [
            "thirdparty",
            "strictparty",
            "domain",
            "method",
            "header",
            "denyallow",
        ];
        let mut cond_census_json = serde_json::Map::new();
        let mut cond_calls_json = serde_json::Map::new();
        let mut cond_allocs_json = serde_json::Map::new();
        let mut cond_per_call_json = serde_json::Map::new();
        for (idx, name) in cond_names.iter().enumerate() {
            cond_census_json.insert(name.to_string(), cond_census[idx].into());
            cond_calls_json.insert(name.to_string(), cond_calls[idx].into());
            cond_allocs_json.insert(name.to_string(), cond_allocs[idx].into());
            let per_call = if cond_calls[idx] == 0 {
                0.0
            } else {
                cond_allocs[idx] as f64 / cond_calls[idx] as f64
            };
            cond_per_call_json.insert(name.to_string(), serde_json::json!(per_call));
        }

        // ---- 汇总 ----
        let mut sorted = acc.samples_total.clone();
        sorted.sort_unstable();
        let mut prod_sorted = prod_samples.clone();
        prod_sorted.sort_unstable();
        let mut empty_sorted = empty_acc.samples_total.clone();
        empty_sorted.sort_unstable();
        let mut clean_sorted = clean.samples_total.clone();
        clean_sorted.sort_unstable();
        let c_reqs = clean.reqs.max(1);
        let c_per_req = |ns: u64| ns as f64 / 1000.0 / c_reqs as f64;
        let d_reqs = clean_alloc.reqs.max(1) as f64;
        let d_per_req = |n: u64| n as f64 / d_reqs;
        let clean_url_ns = clean.new_req_ns + clean.url_views_ns;
        let clean_tree_ns = clean.store_ns + clean.exc_store_ns;
        let clean_modifier_ns =
            clean.prefilter_ns + clean.retain_ns + clean.exc_prefilter_ns + clean.live_ns;
        let clean_sum_ns = clean_url_ns + clean_tree_ns + clean_modifier_ns + clean.finish_ns;
        let clean_share = |ns: u64| {
            if clean_sum_ns == 0 {
                0.0
            } else {
                ns as f64 / clean_sum_ns as f64 * 100.0
            }
        };
        let store_cand_per_req = clean.store_candidates as f64 / c_reqs as f64;
        let prefilter_ns_per_cand = if clean.store_candidates == 0 {
            0.0
        } else {
            clean.prefilter_ns as f64 / clean.store_candidates as f64
        };
        let retain_ns_per_rule = if clean.retained == 0 {
            0.0
        } else {
            clean.retain_ns as f64 / clean.retained as f64
        };

        let to_us = |ns: u64| ns as f64 / 1000.0;
        let per_req = |ns: u64| to_us(ns) / acc.reqs.max(1) as f64;
        let phase_sum_ns: u64 = acc.ns.iter().sum();
        let share = |ns: u64| {
            if phase_sum_ns == 0 {
                0.0
            } else {
                ns as f64 / phase_sum_ns as f64 * 100.0
            }
        };
        let pf_primary_us = per_req(acc.prefilter_ns);
        let pf_corrected_ns =
            acc.prefilter_ns as f64 - acc.candidates_primary as f64 * instant_pair_ns;
        let pf_exc_corrected_ns =
            acc.exc_prefilter_ns as f64 - acc.candidates_exc as f64 * instant_pair_ns;
        let candidates_per_req = acc.candidates_primary as f64 / acc.reqs.max(1) as f64;
        let stored_per_req = acc.primary_after_store as f64 / acc.reqs.max(1) as f64;
        let retained_per_req = acc.primary_retained as f64 / acc.reqs.max(1) as f64;
        let exc_per_req = acc.exc_after_store as f64 / acc.reqs.max(1) as f64;
        let allocs_per_req = alloc_acc.allocs_total as f64 / alloc_acc.reqs.max(1) as f64;
        let alloc_bytes_per_req = alloc_acc.alloc_bytes_total as f64 / alloc_acc.reqs.max(1) as f64;
        let ph_allocs_per_req: Vec<f64> = alloc_acc
            .ph_allocs
            .iter()
            .map(|n| *n as f64 / alloc_acc.reqs.max(1) as f64)
            .collect();

        // 树查找段（②）＝ store 总时间 − 预筛时间；修饰符/generic（③）＝ 预筛 + retain + 例外汇总。
        let tree_ns = acc.ns[PH_PRIMARY_STORE].saturating_sub(acc.prefilter_ns)
            + acc.ns[PH_EXC_STORE].saturating_sub(acc.exc_prefilter_ns);
        let modifier_ns = pf_corrected_ns.max(0.0) as u64
            + pf_exc_corrected_ns.max(0.0) as u64
            + acc.ns[PH_RETAIN]
            + acc.ns[PH_LIVE_EXC];
        let url_ns = acc.ns[PH_NEW_REQ]
            + acc.ns[PH_URL_NO_PORT]
            + acc.ns[PH_REQ_CTX]
            + acc.ns[PH_FULL_URL];

        let json = serde_json::json!({
            "engine": "rust",
            "corpus_dir": corpus_dir.display().to_string(),
            "corpus_lines": line_counts[0],
            "loader_skip": {
                "blank": line_counts[1],
                "comment": line_counts[2],
                "header": line_counts[3],
                "cosmetic": line_counts[4],
            },
            "load_ms": load_ms,
            "stored": {
                "primary": primary_rules,
                "exceptions": exception_rules,
                "primary_generic": gen_p,
                "primary_regexp": re_p,
                "primary_tree": tree_p,
                "exception_generic": gen_e,
                "exception_regexp": re_e,
                "exception_tree": tree_e,
                "has_disable": has_disable,
                "partial_disable_entries": partial_disable,
            },
            "urls_total": urls_total,
            "urls_used": urls.len(),
            "rounds": rounds,
            "samples": acc.reqs,
            "latency_us": {
                "p50": percentile(&sorted, 0.50),
                "p95": percentile(&sorted, 0.95),
                "mean": sorted.iter().map(|n| *n as f64).sum::<f64>() / sorted.len().max(1) as f64 / 1000.0,
                "production_p50": percentile(&prod_sorted, 0.50),
                "production_p95": percentile(&prod_sorted, 0.95),
                "production_mean": prod_sorted.iter().map(|n| *n as f64).sum::<f64>() / prod_sorted.len().max(1) as f64 / 1000.0,
                "empty_engine_p50": percentile(&empty_sorted, 0.50),
                "empty_engine_mean": empty_sorted.iter().map(|n| *n as f64).sum::<f64>() / empty_sorted.len().max(1) as f64 / 1000.0,
            },
            "phase_us_per_req": {
                "new_req": per_req(acc.ns[PH_NEW_REQ]),
                "url_without_port": per_req(acc.ns[PH_URL_NO_PORT]),
                "req_ctx": per_req(acc.ns[PH_REQ_CTX]),
                "full_url": per_req(acc.ns[PH_FULL_URL]),
                "primary_store_total": per_req(acc.ns[PH_PRIMARY_STORE]),
                "primary_store_prefilter": pf_primary_us,
                "primary_store_regexp_minus_prefilter": per_req(acc.ns[PH_PRIMARY_STORE].saturating_sub(acc.prefilter_ns)),
                "retain_url_match": per_req(acc.ns[PH_RETAIN]),
                "exc_store_total": per_req(acc.ns[PH_EXC_STORE]),
                "exc_prefilter": per_req(acc.exc_prefilter_ns),
                "live_exc": per_req(acc.ns[PH_LIVE_EXC]),
                "finish_aggregate": per_req(acc.ns[PH_FINISH]),
                "sum_of_phases": to_us(phase_sum_ns) / acc.reqs.max(1) as f64,
            },
            // 2026-12-12 候选画像：把 `primary_store_regexp_minus_prefilter` 拆到子段。
            // - `tree_get`：`tree.get(url)` 纯遍历（含多起点 + push_dedup）
            // - `tree_loop`：树内层循环（prefilter + matches_url + 去重），其中含被树规则
            //   计入的 eval；`re_eval` 只统计正则段（`self.regexp`）的求值
            // - 正则段余量 = phase 的 regexp_minus_prefilter − tree_get − tree_loop
            //   （即字面量扫描 + 槽级 prefilter + 壳开销），由 PASS G 的单价交叉验证
            "store_fine_us_per_req": {
                "tree_get": per_req(acc.fine_primary.tree_get_ns),
                "tree_loop": per_req(acc.fine_primary.tree_loop_ns),
                "tree_loop_minus_re_eval": per_req(
                    acc.fine_primary.tree_loop_ns.saturating_sub(acc.fine_primary.re_eval_ns),
                ),
                "re_eval": per_req(acc.fine_primary.re_eval_ns),
                "re_eval_fancy": per_req(acc.fine_primary.re_eval_fancy_ns),
                "exc_tree_loop": per_req(acc.fine_exc.tree_loop_ns),
                "exc_re_eval": per_req(acc.fine_exc.re_eval_ns),
            },
            "store_fine_calls_per_req": {
                "tree_items": (acc.fine_primary.tree_dedup_skips
                    + acc.fine_primary.tree_match_calls) as f64
                    / acc.reqs.max(1) as f64,
                "tree_match_calls": acc.fine_primary.tree_match_calls as f64
                    / acc.reqs.max(1) as f64,
                "tree_match_hits": acc.fine_primary.tree_match_hits as f64
                    / acc.reqs.max(1) as f64,
                "tree_dedup_skips": acc.fine_primary.tree_dedup_skips as f64
                    / acc.reqs.max(1) as f64,
                "re_slots": acc.fine_primary.re_slots as f64 / acc.reqs.max(1) as f64,
                "re_lit_rejects": acc.fine_primary.re_lit_rejects as f64
                    / acc.reqs.max(1) as f64,
                "re_lit_passes": acc.fine_primary.re_lit_passes as f64
                    / acc.reqs.max(1) as f64,
                "re_pf_rejects": acc.fine_primary.re_pf_rejects as f64
                    / acc.reqs.max(1) as f64,
                "re_eval_calls": acc.fine_primary.re_eval_calls as f64
                    / acc.reqs.max(1) as f64,
                "re_hits": acc.fine_primary.re_hits as f64 / acc.reqs.max(1) as f64,
            },
            "store_fine_ns_per_call": {
                "re_eval": acc.fine_primary.re_eval_ns as f64
                    / acc.fine_primary.re_eval_calls.max(1) as f64,
                "re_eval_avg": acc.fine_primary.re_eval_ns as f64
                    / acc.fine_primary.re_eval_calls.max(1) as f64,
                "tree_match_vs_tree_loop": acc.fine_primary.tree_loop_ns as f64
                    / (acc.fine_primary.tree_dedup_skips + acc.fine_primary.tree_match_calls)
                        .max(1) as f64,
            },
            "group_us_per_req": {
                "url_normalize": per_req(url_ns),
                "tree_lookup": per_req(tree_ns),
                "modifier_generic_sweep": per_req(modifier_ns),
                "aggregate": per_req(acc.ns[PH_FINISH]),
            },
            "group_share_pct": {
                "url_normalize": url_ns as f64 / phase_sum_ns.max(1) as f64 * 100.0,
                "tree_lookup": tree_ns as f64 / phase_sum_ns.max(1) as f64 * 100.0,
                "modifier_generic_sweep": modifier_ns as f64 / phase_sum_ns.max(1) as f64 * 100.0,
                "aggregate": acc.ns[PH_FINISH] as f64 / phase_sum_ns.max(1) as f64 * 100.0,
            },
            "candidates_per_req": {
                "prefilter_calls_primary": candidates_per_req,
                "primary_after_store": stored_per_req,
                "primary_retained": retained_per_req,
                "exc_after_store": exc_per_req,
                "prefilter_calls_exc": acc.candidates_exc as f64 / acc.reqs.max(1) as f64,
                "live_exc": acc.live_exc as f64 / acc.reqs.max(1) as f64,
                "early_empty_primary_pct": acc.early_empty_primary as f64 / acc.reqs.max(1) as f64 * 100.0,
                "may_modify_checks": acc.may_modify_checks as f64 / acc.reqs.max(1) as f64,
                "may_modify_skipped": acc.may_modify_skipped as f64 / acc.reqs.max(1) as f64,
                "may_modify_skip_pct": acc.may_modify_skipped as f64 / acc.may_modify_checks.max(1) as f64 * 100.0,
            },
            "clean_us_per_req": {
                "new_req": c_per_req(clean.new_req_ns),
                "url_views": c_per_req(clean.url_views_ns),
                "store_structural": c_per_req(clean.store_ns),
                "prefilter_replay": c_per_req(clean.prefilter_ns),
                "retain": c_per_req(clean.retain_ns),
                "exc_store_structural": c_per_req(clean.exc_store_ns),
                "exc_prefilter_replay": c_per_req(clean.exc_prefilter_ns),
                "live_exc": c_per_req(clean.live_ns),
                "finish": c_per_req(clean.finish_ns),
                "reconstructed_sum": c_per_req(clean_sum_ns),
                "replay_total_p50": percentile(&clean_sorted, 0.50),
                "replay_total_mean": clean_sorted.iter().map(|n| *n as f64).sum::<f64>() / clean_sorted.len().max(1) as f64 / 1000.0,
            },
            "clean_group_us_per_req": {
                "url_normalize": c_per_req(clean_url_ns),
                "tree_lookup": c_per_req(clean_tree_ns),
                "modifier_generic_sweep": c_per_req(clean_modifier_ns),
                "aggregate": c_per_req(clean.finish_ns),
                "sum": c_per_req(clean_sum_ns),
            },
            "clean_group_share_pct": {
                "url_normalize": clean_share(clean_url_ns),
                "tree_lookup": clean_share(clean_tree_ns),
                "modifier_generic_sweep": clean_share(clean_modifier_ns),
                "aggregate": clean_share(clean.finish_ns),
            },
            "clean_candidates_per_req": {
                "store_candidates": store_cand_per_req,
                "retained_after_prefilter": clean.retained as f64 / c_reqs as f64,
                "retained_after_matches_url": clean.retained_final as f64 / c_reqs as f64,
                "exc_candidates": clean.exc_candidates as f64 / c_reqs as f64,
                "exc_retained": clean.exc_retained as f64 / c_reqs as f64,
                "prefilter_ns_per_candidate": prefilter_ns_per_cand,
                "retain_ns_per_rule": retain_ns_per_rule,
                "may_modify_checks": clean.may_modify_checks as f64 / c_reqs as f64,
                "may_modify_skipped": clean.may_modify_skipped as f64 / c_reqs as f64,
                "gate_prefilter_calls": clean.prefilter_calls as f64 / c_reqs as f64,
                "may_modify_skip_pct": clean.may_modify_skipped as f64 / clean.may_modify_checks.max(1) as f64 * 100.0,
            },
            "alloc_attribution_per_req": {
                "make_req": d_per_req(clean_alloc.alloc_parts[0]),
                "url_views": d_per_req(clean_alloc.alloc_parts[1]),
                "store_structural": d_per_req(clean_alloc.alloc_parts[2]),
                "prefilter_replay": d_per_req(clean_alloc.alloc_parts[3]),
                "retain": d_per_req(clean_alloc.alloc_parts[4]),
                "exc_store_structural": d_per_req(clean_alloc.alloc_parts[5]),
                "exc_prefilter_replay": d_per_req(clean_alloc.alloc_parts[6]),
                "live_exc": d_per_req(clean_alloc.alloc_parts[7]),
                "finish": d_per_req(clean_alloc.alloc_parts[8]),
                "sum": d_per_req(clean_alloc_total),
            },
            "condition_census": cond_census_json,
            "condition_alloc_probe": {
                "calls": cond_calls_json,
                "allocs": cond_allocs_json,
                "alloc_per_call": cond_per_call_json,
            },
            "timer_overhead_ns": {
                "instant_pair": instant_pair_ns,
                "prefilter_timer_ns_per_req": candidates_per_req * instant_pair_ns,
            },
            "alloc_per_req": {
                "count": allocs_per_req,
                "bytes": alloc_bytes_per_req,
                "frees": alloc_acc.freed_total as f64 / alloc_acc.reqs.max(1) as f64,
                "per_phase": {
                    "new_req": ph_allocs_per_req[PH_NEW_REQ],
                    "url_without_port": ph_allocs_per_req[PH_URL_NO_PORT],
                    "req_ctx": ph_allocs_per_req[PH_REQ_CTX],
                    "full_url": ph_allocs_per_req[PH_FULL_URL],
                    "primary_store": ph_allocs_per_req[PH_PRIMARY_STORE],
                    "retain": ph_allocs_per_req[PH_RETAIN],
                    "exc_store": ph_allocs_per_req[PH_EXC_STORE],
                    "live_exc": ph_allocs_per_req[PH_LIVE_EXC],
                    "finish": ph_allocs_per_req[PH_FINISH],
                },
                "requests": alloc_acc.reqs,
            },
            "decisions": {
                "blocked": acc.blocked,
                "redirected": acc.redirected,
                "applied": acc.applied,
            },
            "phase_share_pct": {
                "new_req": share(acc.ns[PH_NEW_REQ]),
                "url_without_port": share(acc.ns[PH_URL_NO_PORT]),
                "req_ctx": share(acc.ns[PH_REQ_CTX]),
                "full_url": share(acc.ns[PH_FULL_URL]),
                "primary_store": share(acc.ns[PH_PRIMARY_STORE]),
                "retain": share(acc.ns[PH_RETAIN]),
                "exc_store": share(acc.ns[PH_EXC_STORE]),
                "live_exc": share(acc.ns[PH_LIVE_EXC]),
                "finish": share(acc.ns[PH_FINISH]),
            },
        });
        println!("FASTPATH_JSON {}", serde_json::to_string(&json).expect("序列化"));
        {
            let (seg, reqs) = crate::store::store_seg::snapshot();
            let q = reqs.max(1) as f64;
            let cell = |i: usize| (seg[i].0 as f64 / q / 1000.0, seg[i].1 as f64 / q);
            let (b_us, b_al) = cell(crate::store::store_seg::BUCKET);
            let (g_us, g_al) = cell(crate::store::store_seg::GENERIC);
            let (t_us, t_al) = cell(crate::store::store_seg::TREE);
            let (r_us, r_al) = cell(crate::store::store_seg::REGEXP);
            let (re_nf, re_f) = crate::store::store_seg::eval_counts();
            println!(
                "FASTPATH store_seg_us_alloc {{\"reqs\":{reqs},\"bucket_us\":{b_us:.3},\"bucket_alloc\":{b_al:.3},\"generic_us\":{g_us:.3},\"generic_alloc\":{g_al:.3},\"tree_us\":{t_us:.3},\"tree_alloc\":{t_al:.3},\"regexp_us\":{r_us:.3},\"regexp_alloc\":{r_al:.3},\"re_evals_nonfancy\":{re_nf},\"re_evals_fancy\":{re_f}}}"
            );
        }
        {
            // 2026-12-12 候选画像：generic 池形状＋每请求 generic 候选条目数。
            let c = snapshot.primary.generic_pool_census();
            println!(
                "FASTPATH generic_census {{\"generic_total\":{},\"always\":{},\"match_all\":{},\"q_only\":{},\"exact_rp_only\":{},\"with_actions\":{},\"with_conds\":{},\"cands_total\":{},\"store_reqs\":{}}}",
                c.0,
                c.1,
                c.2,
                c.3,
                c.4,
                c.5,
                c.6,
                crate::store::store_seg::GENERIC_CANDS
                    .load(std::sync::atomic::Ordering::Relaxed),
                crate::store::store_seg::REQS.load(std::sync::atomic::Ordering::Relaxed),
            );
            // 2026-12-16 `$cookie` 反查索引画像：indexed=进名字表规则数、name_keys=名字桶数、
            // cookie_any=恒评 cookie 规则数、rest=余下扫描面。
            let cc = snapshot.primary.cookie_index_census();
            println!(
                "FASTPATH cookie_index_census {{\"indexed\":{},\"name_keys\":{},\"cookie_any\":{},\"rest\":{}}}",
                cc.0, cc.1, cc.2, cc.3
            );
        }
        {
            // 候选池画像（2026-12-11）：回答"每请求 1,666 条候选从哪来、都是些什么规则"。
            let (ck, ctxr) = fastpath_probe::cand_snapshot();
            let tree_items = fastpath_probe::tree_items_total();
            println!(
                "FASTPATH cand_pool {{\"iter\":{},\"block\":{},\"redirect\":{},\"query\":{},\"actions\":{},\"noop\":{},\"ctx_rebuilds\":{},\"tree_items\":{}}}",
                ck[0], ck[1], ck[2], ck[3], ck[4], ck[5], ctxr, tree_items
            );
        }
        println!(
            "FASTPATH phase_us_per_req {}",
            serde_json::to_string(&json["phase_us_per_req"]).expect("序列化")
        );
        println!(
            "FASTPATH group_us_per_req {}",
            serde_json::to_string(&json["group_us_per_req"]).expect("序列化")
        );
        println!(
            "FASTPATH alloc_per_req {}",
            serde_json::to_string(&json["alloc_per_req"]).expect("序列化")
        );
        println!(
            "FASTPATH latency_us {}",
            serde_json::to_string(&json["latency_us"]).expect("序列化")
        );
        println!(
            "FASTPATH candidates_per_req {}",
            serde_json::to_string(&json["candidates_per_req"]).expect("序列化")
        );
        println!(
            "FASTPATH clean_group_us_per_req {}",
            serde_json::to_string(&json["clean_group_us_per_req"]).expect("序列化")
        );
        println!(
            "FASTPATH clean_us_per_req {}",
            serde_json::to_string(&json["clean_us_per_req"]).expect("序列化")
        );
        println!(
            "FASTPATH clean_candidates_per_req {}",
            serde_json::to_string(&json["clean_candidates_per_req"]).expect("序列化")
        );
        println!(
            "FASTPATH alloc_attribution_per_req {}",
            serde_json::to_string(&json["alloc_attribution_per_req"]).expect("序列化")
        );
        println!(
            "FASTPATH condition_alloc_probe {}",
            serde_json::to_string(&json["condition_alloc_probe"]).expect("序列化")
        );
        println!(
            "FASTPATH condition_census {}",
            serde_json::to_string(&json["condition_census"]).expect("序列化")
        );
    }
}

// ---------------------------------------------------------------------------
// 本地可改闸门等价性差分（对齐上游 a848b3d #887 / f655b88 #851 的自证）
//
// 判据：加闸门后的 `modify_req` / `modify_res` 结果必须与"把闸门拆掉、按加闸门之前的
// 序列重放"逐字段相同（`should_block` / `applied` 序列 / `redirect_url` / 改写后 URL /
// 响应头）。任一不等 ⇒ 闸门漏放了本该产生改动的规则。
// ---------------------------------------------------------------------------
#[cfg(test)]
mod generic_gate_equivalence_tests {
    use super::*;
    use http::Method;
    use std::sync::Arc;
    use zen_core::types::{ReqInfo, RequestType, ResInfo};

    /// 混合语料：裸模式规则、动作规则、四种 `$removeparam` 形态、`$important`、
    /// `$domain` 限定、`$redirect`、`$removeheader`，以及两类例外
    /// （裸 `$removeparam` 例外必须能取消任意 removeparam 主规则——这正是例外侧
    /// 不许加 action 限制的原因）。
    const RULES: &[&str] = &[
        "||ads.test^",
        "||ads.test^$script",
        "||track.test^$third-party",
        "*$removeparam",
        "*$removeparam=a",
        "*$removeparam=~a",
        "*$removeparam=/^utm_/",
        "*$removeparam=utm_source",
        "*$important",
        "||query.test^$removeheader=x-rq",
        "||redir.test^$redirect=noop.js",
        "||dom.test^$domain=dom.test,removeparam=b",
        "||res.test^$removeheader=set-cookie",
        "@@||ads.test^$document",
        "@@$removeparam=a",
    ];

    const URLS: &[&str] = &[
        "https://ads.test/x.js",
        "https://ads.test/",
        "https://track.test/a.gif?utm_source=1&a=2",
        "https://query.test/p?b=2",
        "https://query.test/p?b=2&c=",
        "https://dom.test/p?b=2&a=1",
        "https://redir.test/x?utm_medium=1",
        "https://res.test/x.js",
        "https://other.test/?a=1&utm_x=2",
        "https://other.test/",
        "https://other.test/p?%61=1",
        "https://other.test/p?a",
        "https://other.test/p?a=",
    ];

    fn build_engine() -> NetworkRules {
        let rules = NetworkRules::new();
        for line in RULES {
            rules
                .parse_rule(line, Some("gate-equiv"))
                .unwrap_or_else(|error| panic!("规则 {line} 应能解析：{error}"));
        }
        rules.dedup();
        rules
    }

    fn raws(applied: &[RuleHandle]) -> Vec<String> {
        applied.iter().map(|rule| rule.raw().to_string()).collect()
    }

    /// **加闸门之前**的请求判定序列（唯一差异：没有 `may_modify_req` 那一道）。
    fn ungated_modify_req(net: &NetworkRules, req: &mut ReqInfo) -> ApplyReqResult {
        let snapshot = net.snapshot().expect("测试要求已冻结的引擎");
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let disabled = snapshot.has_disable.then_some(&snapshot.disable);
        let initial_url = req.full_url();
        let mut primary: Vec<RuleHandle> =
            snapshot
                .primary
                .get_filtered_hosts(&url, ctx.request_domain_host(), |rule| {
                    rule.prefilter_req_ctx(&ctx)
                        && !disabled
                            .is_some_and(|state| state.is_disabled(rule, ctx.document_host()))
                });
        primary.retain(|rule| rule.matches_url(&url));
        if primary.is_empty() {
            return ApplyReqResult::default();
        }
        let mut exceptions: Vec<Arc<ExceptionRule>> =
            snapshot.exceptions.get_filtered(&url, |exception| {
                exception.should_match_req_ctx(&ctx)
                    && !disabled.is_some_and(|state| {
                        state.is_disabled(&exception.rule, ctx.document_host())
                    })
            });
        for exception in snapshot.live_exceptions() {
            if exception.should_match_req_ctx(&ctx)
                && !disabled.is_some_and(|state| {
                    state.is_disabled(&exception.rule, ctx.document_host())
                })
            {
                exceptions.push(exception);
            }
        }
        NetworkRules::finish_modify_req(req, initial_url, primary, exceptions)
    }

    /// **加闸门之前**的响应判定序列（唯一差异：没有 `may_modify_res` 那一道）。
    fn ungated_modify_res(
        net: &NetworkRules,
        req: &ReqInfo,
        res: &mut ResInfo,
    ) -> zen_core::Result<Vec<RuleHandle>> {
        let snapshot = net.snapshot().expect("测试要求已冻结的引擎");
        let url = req.url_without_port();
        let ctx = ReqCtx::new(req);
        let disabled = snapshot.has_disable.then_some(&snapshot.disable);
        let mut primary: Vec<RuleHandle> =
            snapshot
                .primary
                .get_filtered_hosts(&url, ctx.request_domain_host(), |rule| {
                    rule.prefilter_res_ctx(Some(&ctx), res)
                        && !disabled
                            .is_some_and(|state| state.is_disabled(rule, ctx.document_host()))
                });
        primary.retain(|rule| rule.matches_url(&url));
        if primary.is_empty() {
            return Ok(Vec::new());
        }
        let mut exceptions: Vec<Arc<ExceptionRule>> =
            snapshot.exceptions.get_filtered(&url, |exception| {
                exception.should_match_res_with_req_ctx(Some(&ctx), res)
                    && !disabled.is_some_and(|state| {
                        state.is_disabled(&exception.rule, ctx.document_host())
                    })
            });
        for exception in snapshot.live_exceptions() {
            if exception.should_match_res_with_req_ctx(Some(&ctx), res)
                && !disabled.is_some_and(|state| {
                    state.is_disabled(&exception.rule, ctx.document_host())
                })
            {
                exceptions.push(exception);
            }
        }
        NetworkRules::finish_modify_res(req, res, primary, exceptions)
    }

    /// 同一 URL 的四档请求：GET / HEAD / POST / `Sec-Fetch-User: ?1` 的用户导航。
    fn req_variants(url: &str) -> Vec<ReqInfo> {
        let mut out = vec![
            ReqInfo::new(Method::GET, url),
            ReqInfo::new(Method::HEAD, url),
            ReqInfo::new(Method::POST, url),
        ];
        let mut navigation = ReqInfo::get(url);
        navigation.set_header("Sec-Fetch-Dest", "document");
        navigation.set_header("Sec-Fetch-Mode", "navigate");
        navigation.set_header("Sec-Fetch-User", "?1");
        navigation.req_type = RequestType::Document;
        out.push(navigation);
        out
    }

    /// 请求侧：闸门版 vs 无闸门版逐字段等价。
    #[test]
    fn gated_and_ungated_request_paths_agree() {
        let net = build_engine();
        let mut checked = 0usize;
        let mut applied_cases = 0usize;
        for url in URLS {
            for request in req_variants(url) {
                let mut gated = request.clone();
                let mut ungated = request;
                let gated_out = net.modify_req(&mut gated);
                let ungated_out = ungated_modify_req(&net, &mut ungated);
                assert_eq!(
                    gated_out.should_block, ungated_out.should_block,
                    "should_block 不一致：{url}"
                );
                assert_eq!(
                    gated_out.redirect_url, ungated_out.redirect_url,
                    "redirect_url 不一致：{url}"
                );
                assert_eq!(
                    raws(&gated_out.applied),
                    raws(&ungated_out.applied),
                    "applied 规则序列不一致：{url}"
                );
                assert_eq!(gated.url, ungated.url, "改写后的请求 URL 不一致：{url}");
                if !gated_out.applied.is_empty() {
                    applied_cases += 1;
                }
                checked += 1;
            }
        }
        println!("GATEGATE request_pairs={checked} non_empty_applied={applied_cases}");
        assert_eq!(checked, URLS.len() * 4);
        assert!(
            applied_cases > 0,
            "语料必须至少有一档真的产生改动（否则等价测试空转）"
        );
    }

    /// 响应侧：闸门版 vs 无闸门版逐字段等价。
    #[test]
    fn gated_and_ungated_response_paths_agree() {
        let net = build_engine();
        let mut checked = 0usize;
        let mut applied_cases = 0usize;
        for url in URLS {
            for request in req_variants(url) {
                let mut gated_res = ResInfo::new(200);
                gated_res.set_header("set-cookie", "sid=1");
                gated_res.set_header("content-type", "text/html");
                let mut ungated_res = gated_res.clone();
                let gated_out = net.modify_res(&request, &mut gated_res).expect("响应判定");
                let ungated_out =
                    ungated_modify_res(&net, &request, &mut ungated_res).expect("响应判定");
                assert_eq!(
                    raws(&gated_out),
                    raws(&ungated_out),
                    "响应 applied 序列不一致：{url}"
                );
                assert_eq!(
                    format!("{:?}", gated_res.headers),
                    format!("{:?}", ungated_res.headers),
                    "响应头改写不一致：{url}"
                );
                if !gated_out.is_empty() {
                    applied_cases += 1;
                }
                checked += 1;
            }
        }
        println!("GATEGATE response_pairs={checked} non_empty_applied={applied_cases}");
        assert_eq!(checked, URLS.len() * 4);
        assert!(
            applied_cases > 0,
            "响应语料必须至少有一档真的产生改写（否则等价测试空转）"
        );
    }

    // 2026-12-17 B1 回归探针（来自独立 S4 `s4_resppath_20261217`）：
    // `CookieBatch` 必须保持旧逐规则路径「每条规则改写后立即按 HeaderValue 校验并丢弃
    // 非法行」的时序；后续同名纯 `$cookie` 规则不得看到/修复旧实现已丢弃的行。
    const B1_INVALID_RULE: &str = "||example.com^$cookie=tracker;samesite=中文;maxage=0";
    const B1_REPAIR_RULE: &str = "||example.com^$cookie=tracker;samesite=Lax";
    const B1_REAPPLY_RULE: &str = "||example.com^$cookie=tracker";

    fn response_rule_engine(rules: &[&str], freeze: bool) -> NetworkRules {
        let net = NetworkRules::new();
        for line in rules {
            net.parse_rule(line, Some("resp-regression"))
                .unwrap_or_else(|error| panic!("规则 {line} 应能解析：{error}"));
        }
        if freeze {
            net.dedup();
        }
        net
    }

    /// 返回 `(applied raw 列表, rule_sources.rule 列表, 可解码 Set-Cookie 行, Set-Cookie 原始字节)`。
    fn response_rule_outcome(
        rules: &[&str],
        set_cookies: &[&str],
        freeze: bool,
    ) -> (Vec<String>, Vec<String>, Vec<String>, Vec<Vec<u8>>) {
        let net = response_rule_engine(rules, freeze);
        let req = ReqInfo::new(Method::GET, "https://example.com/");
        let mut res = ResInfo::new(200);
        for line in set_cookies {
            res.headers
                .append("Set-Cookie", http::HeaderValue::from_str(line).unwrap());
        }
        let applied = net.modify_res(&req, &mut res).expect("modify_res");
        let applied_raw = raws(&applied);
        let sources: Vec<String> = res
            .rule_sources
            .iter()
            .map(|source| source.rule.clone())
            .collect();
        let sc_text: Vec<String> = res
            .headers
            .get_all("Set-Cookie")
            .iter()
            .map(|value| value.to_str().unwrap_or("<non-utf8>").to_string())
            .collect();
        let sc_bytes: Vec<Vec<u8>> = res
            .headers
            .get_all("Set-Cookie")
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect();
        (applied_raw, sources, sc_text, sc_bytes)
    }

    #[test]
    fn b1_invalid_cookie_rows_dropped_before_following_cookie_rules_both_modes() {
        let response = ["tracker=1; Path=/", "keep=2; Path=/"];
        for freeze in [false, true] {
            // ① repair：r1 产出非 ASCII SameSite → 立即丢弃；r2 不得“修复”该行。
            let (applied, sources, sc, _) = response_rule_outcome(
                &[B1_INVALID_RULE, B1_REPAIR_RULE],
                &response,
                freeze,
            );
            assert_eq!(
                applied,
                vec![B1_INVALID_RULE.to_string()],
                "freeze={freeze} repair applied"
            );
            assert_eq!(sources, applied, "freeze={freeze} repair rule_sources");
            assert_eq!(
                sc,
                vec!["keep=2; Path=/".to_string()],
                "freeze={freeze} repair Set-Cookie"
            );

            // ② reapply：r2 仍非法 → 最终头同旧实现，applied/rule_sources 不得多计 r2。
            let (applied, sources, sc, _) = response_rule_outcome(
                &[B1_INVALID_RULE, B1_REAPPLY_RULE],
                &response,
                freeze,
            );
            assert_eq!(
                applied,
                vec![B1_INVALID_RULE.to_string()],
                "freeze={freeze} reapply applied"
            );
            assert_eq!(sources, applied, "freeze={freeze} reapply rule_sources");
            assert_eq!(
                sc,
                vec!["keep=2; Path=/".to_string()],
                "freeze={freeze} reapply Set-Cookie"
            );

            // ③ 同名多值 + 顺序：两条 tracker 都应在 r1 后丢弃，keep 位置/字节不变。
            let (applied, sources, sc, _) = response_rule_outcome(
                &[B1_INVALID_RULE, B1_REPAIR_RULE],
                &["tracker=1; Path=/", "keep=2; Path=/", "tracker=3; Secure"],
                freeze,
            );
            assert_eq!(
                applied,
                vec![B1_INVALID_RULE.to_string()],
                "freeze={freeze} multi-value applied"
            );
            assert_eq!(sources, applied, "freeze={freeze} multi-value rule_sources");
            assert_eq!(
                sc,
                vec!["keep=2; Path=/".to_string()],
                "freeze={freeze} multi-value Set-Cookie"
            );
        }
    }

    #[test]
    fn b1_response_cookie_batch_edge_cases_both_modes() {
        for freeze in [false, true] {
            // 无 Set-Cookie：不命中、不改头、无 applied/rule_sources。
            let (applied, sources, sc, bytes) = response_rule_outcome(
                &[B1_INVALID_RULE, B1_REPAIR_RULE],
                &[],
                freeze,
            );
            assert!(applied.is_empty(), "freeze={freeze} empty applied");
            assert!(sources.is_empty(), "freeze={freeze} empty sources");
            assert!(sc.is_empty() && bytes.is_empty(), "freeze={freeze} empty headers");

            // 无 '=' 行：不参与匹配；其它行被丢弃/回写时按原顺序保留。
            let (applied, sources, sc, _) = response_rule_outcome(
                &[B1_INVALID_RULE, B1_REPAIR_RULE],
                &["noeq", "tracker=1; Path=/", "keep=2; Path=/"],
                freeze,
            );
            assert_eq!(
                applied,
                vec![B1_INVALID_RULE.to_string()],
                "freeze={freeze} no-eq applied"
            );
            assert_eq!(sources, applied, "freeze={freeze} no-eq rule_sources");
            assert_eq!(
                sc,
                vec!["noeq".to_string(), "keep=2; Path=/".to_string()],
                "freeze={freeze} no-eq Set-Cookie"
            );

            // 混合动作顺序：cookie 批 → removeheader 前先 flush，随后整头被删，
            // 后续纯 cookie 规则无行可见。
            let removeheader = "||example.com^$removeheader=set-cookie";
            let (applied, sources, sc, bytes) = response_rule_outcome(
                &[B1_REPAIR_RULE, removeheader, B1_REAPPLY_RULE],
                &["tracker=1; Path=/", "keep=2; Path=/"],
                freeze,
            );
            assert_eq!(
                applied,
                vec![B1_REPAIR_RULE.to_string(), removeheader.to_string()],
                "freeze={freeze} mixed applied"
            );
            assert_eq!(sources, applied, "freeze={freeze} mixed rule_sources");
            assert!(
                sc.is_empty() && bytes.is_empty(),
                "freeze={freeze} mixed Set-Cookie must be removed"
            );

            // 非法 UTF-8 行：to_str() 失败不参与名字匹配；无规则命中时原样保留。
            let net = response_rule_engine(&[B1_REAPPLY_RULE], freeze);
            let req = ReqInfo::new(Method::GET, "https://example.com/");
            let mut res = ResInfo::new(200);
            res.headers.append(
                "Set-Cookie",
                http::HeaderValue::from_bytes(b"tracker=1; x=\xff").unwrap(),
            );
            res.headers.append(
                "Set-Cookie",
                http::HeaderValue::from_str("keep=2; Path=/").unwrap(),
            );
            let applied = net.modify_res(&req, &mut res).expect("modify_res");
            assert!(applied.is_empty(), "freeze={freeze} invalid-utf8 no match");
            assert_eq!(
                res.headers.get_all("Set-Cookie").iter().count(),
                2,
                "freeze={freeze} invalid-utf8 must stay untouched without a match"
            );

            // 有其它合法行命中并触发回写时：非法 UTF-8 行随旧实现整表重建被丢弃。
            let keep_rule = "||example.com^$cookie=keep;samesite=Lax";
            let net = response_rule_engine(&[keep_rule], freeze);
            let mut res = ResInfo::new(200);
            res.headers.append(
                "Set-Cookie",
                http::HeaderValue::from_bytes(b"tracker=1; x=\xff").unwrap(),
            );
            res.headers.append(
                "Set-Cookie",
                http::HeaderValue::from_str("keep=2; Path=/").unwrap(),
            );
            let applied = net.modify_res(&req, &mut res).expect("modify_res");
            assert_eq!(raws(&applied), vec![keep_rule.to_string()], "freeze={freeze} utf8 rebuild applied");
            let sc: Vec<Vec<u8>> = res
                .headers
                .get_all("Set-Cookie")
                .iter()
                .map(|value| value.as_bytes().to_vec())
                .collect();
            assert_eq!(sc.len(), 1, "freeze={freeze} utf8 rebuild drops invalid row");
            assert!(
                sc[0].starts_with(b"keep=2; Path=/; Max-Age=0;"),
                "freeze={freeze} utf8 rebuild keeps rewritten valid row: {:?}",
                String::from_utf8_lossy(&sc[0])
            );
        }
    }

    /// 闸门为假 ⇒ 该规则对这条请求**确实**什么都改不了（与 `finish_modify_req` 用到的
    /// 四个入口逐一对照）。这条是闸门安全性的直接证据，不依赖引擎输出。
    #[test]
    fn gate_false_implies_rule_cannot_modify() {
        let net = build_engine();
        let snapshot = net.snapshot().expect("测试要求已冻结的引擎");
        let mut gate_false = 0usize;
        let mut gate_true = 0usize;
        for url in URLS {
            for request in req_variants(url) {
                let raw_query = request.url.query().filter(|raw| !raw.is_empty());
                let segments: Vec<String> = raw_query
                    .map(|raw| raw.split('&').map(str::to_string).collect())
                    .unwrap_or_default();
                let method = request.method.as_str().to_string();
                let url_view = request.url_without_port();
                for rule in snapshot.primary.get_filtered(&url_view, |_| true) {
                    if rule.may_modify_req(raw_query) {
                        gate_true += 1;
                        continue;
                    }
                    gate_false += 1;
                    assert!(
                        !rule.should_block_req(),
                        "闸门为假却会拦请求：{} @ {url}",
                        rule.raw()
                    );
                    assert!(
                        !rule.has_redirect(),
                        "闸门为假却带重定向：{} @ {url}",
                        rule.raw()
                    );
                    let mut probe_req = request.clone();
                    assert!(
                        !rule.modify_req(&mut probe_req),
                        "闸门为假却改了请求：{} @ {url}",
                        rule.raw()
                    );
                    let mut probe_segments = segments.clone();
                    assert!(
                        !rule.modify_req_query(&mut probe_segments, &method, false),
                        "闸门为假却改了 query：{} @ {url}",
                        rule.raw()
                    );
                }
            }
        }
        println!("GATEGATE gate_true={gate_true} gate_false={gate_false}");
        assert!(
            gate_false > 0,
            "闸门必须真的挡掉一部分候选（否则等价测试空转）"
        );
        assert!(gate_true > 0, "闸门必须放行一部分候选");
    }
}

#[cfg(test)]
mod rule_sources_tests {
    //! 2026-12-13（用户令）：请求详情面板显示 `[列表名] 规则内容`。
    //! 命中路径必须把"这条规则来自哪张列表"随 `ReqInfo/ResInfo.rule_sources` 带下去，
    //! 否则 GUI 只能显示「未知列表」。这里直接验证数据源（GUI 侧格式另有 status.rs 单测）。

    use super::*;
    use zen_core::types::{ReqInfo, ResInfo};

    fn engine(lines: &[&str], list_name: &str) -> NetworkRules {
        let net = NetworkRules::new();
        for line in lines {
            net.parse_rule(line, Some(list_name))
                .unwrap_or_else(|err| panic!("解析失败 {line:?}: {err}"));
        }
        net
    }

    #[test]
    fn modify_req_records_hit_rule_source() {
        let net = engine(&["||ads.example^"], "EasyPrivacy");
        let mut req = ReqInfo::get("http://ads.example/x");
        let result = net.modify_req(&mut req);
        assert!(result.should_block);
        assert_eq!(req.rule_sources.len(), 1);
        assert_eq!(req.rule_sources[0].list_name, "EasyPrivacy");
        assert_eq!(req.rule_sources[0].rule, "||ads.example^");
    }

    #[test]
    fn modify_req_keeps_local_rules_name() {
        // 用户手写规则在 zen-net 装载时用的列表名是 `My rules`（GUI 映射成「本地规则」）。
        let net = engine(&["||my.example^"], "My rules");
        let mut req = ReqInfo::get("http://my.example/");
        let _ = net.modify_req(&mut req);
        assert_eq!(req.rule_sources.len(), 1);
        assert_eq!(req.rule_sources[0].list_name, "My rules");
    }

    #[test]
    fn modify_req_clears_stale_sources() {
        // 未命中的判定不得残留上一次的来源（条目复用/连续判定场景）。
        let net = engine(&["||ads.example^"], "EasyList");
        let mut req = ReqInfo::get("http://ads.example/x");
        let _ = net.modify_req(&mut req);
        assert_eq!(req.rule_sources.len(), 1);
        let mut reused = ReqInfo::get("http://clean.example/");
        reused.rule_sources = req.rule_sources.clone();
        let _ = net.modify_req(&mut reused);
        assert!(reused.rule_sources.is_empty());
    }

    #[test]
    fn modify_res_records_hit_rule_source() {
        let net = engine(&["||example.com^$removeheader=x-ads"], "AdGuard");
        let req = ReqInfo::get("http://example.com/page");
        let mut res = ResInfo::new(200);
        res.set_header("x-ads", "1");
        let applied = net.modify_res(&req, &mut res).expect("modify_res");
        assert_eq!(applied.len(), 1);
        assert_eq!(res.rule_sources.len(), 1);
        assert_eq!(res.rule_sources[0].list_name, "AdGuard");
    }
}
