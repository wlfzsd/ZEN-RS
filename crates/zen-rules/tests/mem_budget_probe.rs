// theme=mem-budget status=active date=2026-12-11
//! zen-rules **内存预算探针**：把 31 张真实列表 / 92 万条规则装载后的活堆拆成
//! 「按类别可加总」的预算表，并给每一项标「可消除 / 必须保留 / 禁改区」。
//!
//! 为什么需要它：`docs/MEMORY_ATTRIBUTION.md` 的归因表只覆盖 11 张列表 / 42.6 万条，
//! 且残差是按"余额反推"补的；本探针走**生产同序装载**（parse → compact → apply_badfilters
//! → dedup/publish）并逐类直测，回答"92 万条这条线上到底哪一项最大、哪一项动得动"。
//!
//! 口径（并列、禁止换算）：
//! - `live_heap`：本探针 `#[global_allocator]` 计数的**请求字节**（不含分配器头/对齐）；
//! - 每规则 B：`live_heap / stored_total`，`stored_total` 取 `NetworkRules::rule_count()`；
//! - 本探针只量 **zen-rules 引擎**，不含 zen-filter 的元素隐藏注入器；注入器实占由
//!   `parity_engine` 的 live_heap 与本探针 steady 的差值给出（见输出末尾交叉核对段）。
//!
//! 分类的"实测依据"（不是余额反推）：
//! - 规则对象：`size_of::<Rule>()` × 条数 + `Arc` 控制块 16B × 条数（strong+weak）；
//! - 规则独占堆：逐条 `Rule::clone()` 的活堆增量求和（raw/条件/动作/查询/extras 全在内）；
//! - 字符串：逐条 `raw().len()` / `redirect_target().len()` 求和（`Box<str>` 精确长度分配）；
//! - 树：`TreeStats::estimated_bytes::<T>()`（**冻结态 arena**：节点 20B/个 + 边 6B/条 +
//!   打包前缀池 + 叶值池；2026-12-12 起树已摊平成 SoA，见 `docs/MEM_ARENA.md`）；
//! - 正则编译：对每个**不同** `/正文/` 单独编译一次取活堆增量，再按规则条数累加；
//! - 来源集合/驻留表：`interned_source_set_count()` 逐个 `estimated_bytes()` 求和 + 列表名驻留表；
//! - 索引/映射：`FrozenRuleStore.all`（`len()` × 指针宽）+ 正则槽（条数 × 槽宽）；
//! - 残差：`steady − 已归因`，不许当成"已知"（残差大＝还有未定位的结构）。
//!
//! 运行（单命令复跑；release 必需，debug 会慢一个数量级）：
//! ```text
//! $env:CARGO_TARGET_DIR='E:\zen-target'
//! pwsh -NoProfile -File build.ps1 test -p zen-rules --release --test mem_budget_probe -- --ignored --nocapture --test-threads=1
//! ```
//! 环境变量：
//! - `ZEN_MEM_LISTS`：语料目录（默认 `<workspace>/测试临时/bigcfg-20261210-0407/data/filters`，
//!   与 `scripts/parity_engine.ps1` 同源；枚举 `*.cache.txt` 按文件名排序）；
//! - `ZEN_MEM_PARITY_LIVE`：同语料 `parity_engine` 的 live_heap 基线字节数（默认取
//!   2026-12-11 11:04:26 的 s4 基线 657647925；换了语料必须同步换这个数）；
//! - `ZEN_MEM_JSON`：把 `BUDGET_JSON` 一行额外写到该路径（默认不写盘）。
//!
//! 只读：不联网、不改业务源码、默认不写盘。

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde_json::json;
use zen_core::ruletree::{ARENA_EDGE_BYTES, ARENA_NODE_BYTES};
use zen_rules::filter_intern::interned_filter_name_count;
use zen_rules::modifier::{Action, Condition, QueryModifier};
use zen_rules::parse::{is_regexp_pattern, regexp_pattern_body};
use zen_rules::rule::RuleHandle;
use zen_rules::source_set;
use zen_rules::text_arena::CHUNK_SIZE as TEXT_ARENA_CHUNK_SIZE;
use zen_rules::{ExceptionRule, NetworkRules, Rule};

/// `FrozenRuleStore` 里 `RegexSlot<RuleHandle>` 的槽宽估算：`literal: Option<String>`（24B）
/// + `item: T`（8B）= 32B。`RegexSlot` 是 `store.rs` 私有类型（本代理禁改，拿不到
/// `size_of`），所以这里按字段布局给常量；量级只有 8 × 正则条数。
const REGEX_SLOT_BYTES: usize = 32;

// ---------------------------------------------------------------------------
// 计数分配器：活字节 + 峰值（与 crates/zen-filter/examples/parity_engine.rs 同法）
// ---------------------------------------------------------------------------
struct CountingAlloc;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// ---------------------------------------------------------------------------
// 分配尺寸直方图（只读计数，碎片证据）
// ---------------------------------------------------------------------------
// 为什么需要它：本探针的 `live_heap` 只计**请求字节**，看不到"86 万条规则各一个
// 独立小分配"这类碎片——每条 `Box<str>` 的分配器头／size-class 取整都不进账。
// 这里按请求尺寸分桶统计**当前存活**的分配个数与字节，`<=64B` 桶的计数就是
// "小对象碎片"的直接证据（Go textarena.go 消灭的正是这一类）。
//
// 口径：`HIST_LIVE*` 随 alloc/dealloc/realloc 增减（=快照时刻存活）；
// `ALLOC_CALLS`/`SMALL_ALLOC_CALLS` 只增不减（=累计次数，用于装载期 churn）。
const HIST_BUCKETS: usize = 8;
const HIST_LABELS: [&str; HIST_BUCKETS] = [
    "<=16",
    "<=32",
    "<=64",
    "<=128",
    "<=256",
    "<=1024",
    "<=4096",
    ">4096",
];
static HIST_LIVE: [AtomicUsize; HIST_BUCKETS] = [const { AtomicUsize::new(0) }; HIST_BUCKETS];
static HIST_LIVE_BYTES: [AtomicUsize; HIST_BUCKETS] =
    [const { AtomicUsize::new(0) }; HIST_BUCKETS];
static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static SMALL_ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static SMALL_ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

/// `<=64B` 的边界桶下标（`HIST_LABELS[2]`）。
const SMALL_BUCKET_END: usize = 3;

#[inline]
fn hist_bucket(size: usize) -> usize {
    if size <= 16 {
        0
    } else if size <= 32 {
        1
    } else if size <= 64 {
        2
    } else if size <= 128 {
        3
    } else if size <= 256 {
        4
    } else if size <= 1024 {
        5
    } else if size <= 4096 {
        6
    } else {
        7
    }
}

#[inline]
fn hist_add(size: usize) {
    let bucket = hist_bucket(size);
    HIST_LIVE[bucket].fetch_add(1, Ordering::Relaxed);
    HIST_LIVE_BYTES[bucket].fetch_add(size, Ordering::Relaxed);
    ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
    if bucket < SMALL_BUCKET_END {
        SMALL_ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        SMALL_ALLOC_BYTES.fetch_add(size, Ordering::Relaxed);
    }
}

#[inline]
fn hist_sub(size: usize) {
    let bucket = hist_bucket(size);
    HIST_LIVE[bucket].fetch_sub(1, Ordering::Relaxed);
    HIST_LIVE_BYTES[bucket].fetch_sub(size, Ordering::Relaxed);
}

/// 存活分配快照：`(累计分配次数, 累计<=64B 次数, 累计<=64B 字节, 各桶存活个数, 各桶存活字节)`。
#[derive(Clone)]
struct AllocSnapshot {
    calls: usize,
    small_calls: usize,
    small_bytes: usize,
    live_counts: [usize; HIST_BUCKETS],
    live_bytes: [usize; HIST_BUCKETS],
}

fn alloc_snapshot() -> AllocSnapshot {
    let mut live_counts = [0usize; HIST_BUCKETS];
    let mut live_bytes = [0usize; HIST_BUCKETS];
    for index in 0..HIST_BUCKETS {
        live_counts[index] = HIST_LIVE[index].load(Ordering::Relaxed);
        live_bytes[index] = HIST_LIVE_BYTES[index].load(Ordering::Relaxed);
    }
    AllocSnapshot {
        calls: ALLOC_CALLS.load(Ordering::Relaxed),
        small_calls: SMALL_ALLOC_CALLS.load(Ordering::Relaxed),
        small_bytes: SMALL_ALLOC_BYTES.load(Ordering::Relaxed),
        live_counts,
        live_bytes,
    }
}

#[inline]
fn bump_peak(candidate: usize) {
    let mut peak = PEAK.load(Ordering::Relaxed);
    while candidate > peak {
        match PEAK.compare_exchange_weak(peak, candidate, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => peak = observed,
        }
    }
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            bump_peak(live);
            hist_add(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        hist_sub(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
            hist_sub(layout.size());
            hist_add(new_size);
            if new_size >= layout.size() {
                let live = LIVE.fetch_add(new_size - layout.size(), Ordering::Relaxed)
                    + (new_size - layout.size());
                bump_peak(live);
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn live() -> usize {
    LIVE.load(Ordering::Relaxed)
}

fn peak() -> usize {
    PEAK.load(Ordering::Relaxed)
}

fn mb(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn elapsed_ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

// ---------------------------------------------------------------------------
// 语料路径（与 scripts/parity_engine.ps1、tests/reverse_parity.rs 同一份）
// ---------------------------------------------------------------------------
/// `crates\zen-rules` → 上三级 = 工作区根（`Zen上游代理插件`）。
fn workspace_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| manifest.to_path_buf())
}

fn default_lists_dir() -> PathBuf {
    workspace_root()
        .join("测试临时")
        .join("bigcfg-20261210-0407")
        .join("data")
        .join("filters")
}

fn env_path(key: &str, default: PathBuf) -> PathBuf {
    match std::env::var_os(key) {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => default,
    }
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(default)
}

fn collect_cache_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => panic!("读不到语料目录 {}：{error}", dir.display()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_cache_txt = path
            .file_name()
            .map(|name| name.to_string_lossy().ends_with(".cache.txt"))
            .unwrap_or(false);
        if path.is_file() && is_cache_txt {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn list_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().replace(".cache.txt", ""))
        .unwrap_or_else(|| path.display().to_string())
}

/// 与 `FilterEngine::add_list_text` 的分流口径一致（不喂给网络引擎的行）：
/// 空行 / 注释 / 列表头 / 元素隐藏与脚本注入（`##`、`#@`、`#$`、`#?`、`#%`）。
/// 依据：`crates/zen-filter/src/engine.rs:473-490` 把 cosmetic 交给 injector，
/// `crates/zen-filter/src/directives.rs` 的 scan_stream 另行剥注释。
fn is_skippable(line: &str) -> bool {
    if line.is_empty() || line.starts_with('!') || line.starts_with('[') || line.starts_with('#') {
        return true;
    }
    line.contains("##")
        || line.contains("#@")
        || line.contains("#$")
        || line.contains("#?")
        || line.contains("#%")
}

// ---------------------------------------------------------------------------
// 阶段快照
// ---------------------------------------------------------------------------
struct StageRow {
    name: &'static str,
    live_after: usize,
    peak_after: usize,
    delta: usize,
    ms: f64,
}

fn push_stage(rows: &mut Vec<StageRow>, name: &'static str, live_after: usize, ms: f64) {
    let previous = rows.last().map(|row| row.live_after).unwrap_or(0);
    rows.push(StageRow {
        name,
        live_after,
        peak_after: peak(),
        delta: live_after.saturating_sub(previous),
        ms,
    });
}

fn stage_ms(rows: &[StageRow], name: &str) -> f64 {
    rows.iter()
        .find(|row| row.name == name)
        .map(|row| row.ms)
        .unwrap_or(0.0)
}

// ---------------------------------------------------------------------------
// 逐规则直测的累加器
// ---------------------------------------------------------------------------
#[derive(Default)]
struct RuleSums {
    count: usize,
    primary: usize,
    exceptions: usize,
    /// `Σ raw().len()`（`Box<str>` 精确长度分配）。
    raw_bytes: usize,
    /// `Σ raw().len()` 里**仍在自有 `Box<[u8]>`** 的部分（非 arena 规则）。
    raw_bytes_owned: usize,
    /// `Σ raw().len()` 里**已搬进文本 arena** 的部分（正文口径，实际占用见 arena capacity）。
    raw_bytes_arena: usize,
    /// 原文走 arena 的规则条数（生产装载链应≈全部）。
    arena_rules: usize,
    /// `Σ redirect_target().len()`（`Option<String>` 精确长度分配）。
    redirect_bytes: usize,
    /// `Σ Rule::clone()` 活堆增量 = 该规则独占堆（raw + 条件 + 动作 + 查询 + extras）。
    owned_bytes: usize,
    cond_slots: usize,
    action_slots: usize,
    query_slots: usize,
    extras_rules: usize,
    regex_rules: usize,
    /// `/正文/` → 该正文编译一次实测的活堆字节（同正文只编译一次，后面按条数累加）。
    regex_body_bytes: HashMap<String, usize>,
    /// 深拷贝增量与 raw 长度之差的极值（校验"除 raw 外没有隐藏大堆"用的观测值）。
    clone_overhead_min: usize,
    clone_overhead_max: usize,
    /// `Σ（条件+动作+查询）槽字节`（`Box<[Condition]>` / 稀疏 Vec 的精确长度分配）。
    slot_bytes: usize,
    /// `Σ (clone 增量 − raw − 重定向 − 槽字节)`：对 extras 规则应恒等于 `size_of::<RuleExtras>()`。
    extras_struct_bytes: usize,
    extras_struct_min: usize,
    extras_struct_max: usize,
    /// 触发 `extras` 的字段分布——判断 extras 是否真的能省掉。
    ///
    /// v3.3（条目 3）：内容类型改成位掩码后不再进 extras，这里记录"带类型收窄"的规则数。
    rules_with_content_types: usize,
    rules_with_actions: usize,
    rules_with_queries: usize,
    rules_with_redirect: usize,
}

fn measure_rule(rule: &Rule, sums: &mut RuleSums) {
    sums.count += 1;
    let raw_len = rule.raw().len();
    // 2026-12-12 文本 arena：规则原文不再各自一条 `Box<[u8]>`，逐条 clone 增量里
    // 也就**不含** raw 字节；这部分内存统一记在 arena 分块（capacity）名下。
    let raw_in_arena = rule.raw_in_arena();
    let raw_owned_len = if raw_in_arena { 0 } else { raw_len };
    let redirect_len = rule.redirect_target().map(str::len).unwrap_or(0);
    sums.raw_bytes += raw_len;
    sums.raw_bytes_owned += raw_owned_len;
    if raw_in_arena {
        sums.raw_bytes_arena += raw_len;
        sums.arena_rules += 1;
    }
    sums.redirect_bytes += redirect_len;
    sums.cond_slots += rule.conditions_and().len();
    sums.action_slots += rule.actions().len();
    sums.query_slots += rule.queries().len();
    if rule.content_types() != 0 {
        sums.rules_with_content_types += 1;
    }
    if !rule.actions().is_empty() {
        sums.rules_with_actions += 1;
    }
    if !rule.queries().is_empty() {
        sums.rules_with_queries += 1;
    }
    if rule.redirect_target().is_some() {
        sums.rules_with_redirect += 1;
    }
    if !rule.actions().is_empty()
        || !rule.queries().is_empty()
        || rule.redirect_target().is_some()
    {
        sums.extras_rules += 1;
    }
    let pattern = rule.pattern();
    if is_regexp_pattern(pattern) {
        sums.regex_rules += 1;
        sums.regex_body_bytes
            .entry(regexp_pattern_body(pattern).to_string())
            .or_insert(usize::MAX);
    }

    // 逐条深拷贝：活堆增量 = 该规则独占的堆（不含内联结构体本身与 Arc 控制块）。
    let before = live();
    let clone = rule.clone();
    let delta = live().saturating_sub(before);
    // 精确拆分：raw + 重定向串 + 槽字节 之外的部分就是 Box<RuleExtras> 本身。
    let slot_bytes = rule.conditions_and().len() * size_of::<Condition>()
        + rule.actions().len() * size_of::<Action>()
        + rule.queries().len() * size_of::<QueryModifier>();
    let extras_struct = delta.saturating_sub(raw_owned_len + redirect_len + slot_bytes);
    sums.slot_bytes += slot_bytes;
    sums.extras_struct_bytes += extras_struct;
    if sums.count == 1 || extras_struct < sums.extras_struct_min {
        sums.extras_struct_min = extras_struct;
    }
    if extras_struct > sums.extras_struct_max {
        sums.extras_struct_max = extras_struct;
    }
    drop(clone);
    sums.owned_bytes += delta;
    let overhead = delta.saturating_sub(raw_len);
    if sums.count == 1 || overhead < sums.clone_overhead_min {
        sums.clone_overhead_min = overhead;
    }
    if overhead > sums.clone_overhead_max {
        sums.clone_overhead_max = overhead;
    }
}

// ---------------------------------------------------------------------------
// 主探针
// ---------------------------------------------------------------------------
#[test]
#[ignore = "重型：装载 31 张真实列表（约 92 万条），release 下约 20-40 秒；手动复跑"]
fn mem_budget_probe() {
    let lists_dir = env_path("ZEN_MEM_LISTS", default_lists_dir());
    if !lists_dir.is_dir() {
        eprintln!(
            "SKIP mem_budget_probe：语料目录不存在 {}（用 ZEN_MEM_LISTS 覆盖）",
            lists_dir.display()
        );
        return;
    }
    let files = collect_cache_files(&lists_dir);
    if files.is_empty() {
        eprintln!(
            "SKIP mem_budget_probe：目录里没有 *.cache.txt：{}",
            lists_dir.display()
        );
        return;
    }

    println!("BUDGET probe=zen-rules dir={}", lists_dir.display());
    // 树已是冻结态 arena：节点/边是定宽 SoA（20B/6B），不再有 `Node<RuleHandle>`（48B）这种东西。
    println!(
        "BUDGET sizes Rule={}B ArcInnerHeader=16B Condition={}B Action={}B QueryModifier={}B \
         ArenaNode={}B ArenaEdge={}B RegexSlot≈{}B Option<Regex>={}B Option<FancyRegex>={}B",
        size_of::<Rule>(),
        size_of::<Condition>(),
        size_of::<Action>(),
        size_of::<QueryModifier>(),
        ARENA_NODE_BYTES,
        ARENA_EDGE_BYTES,
        REGEX_SLOT_BYTES,
        size_of::<Option<regex::Regex>>(),
        size_of::<Option<fancy_regex::Regex>>(),
    );

    let base_live = live();
    let alloc_base = alloc_snapshot();
    let mut stages: Vec<StageRow> = Vec::new();
    push_stage(&mut stages, "probe-base", base_live, 0.0);

    // ---- 1) 装载（生产同序：逐列表 parse_rule）----
    let engine_new_started = Instant::now();
    let rules = NetworkRules::new();
    push_stage(&mut stages, "engine-new", live(), elapsed_ms(engine_new_started));

    let load_started = Instant::now();
    // (列表名, 列表字节, 规则数, 例外数, 解析错误, 净增字节, 毫秒)
    let mut per_list: Vec<(String, usize, usize, usize, usize, usize, f64)> = Vec::new();
    let mut parsed_primary = 0usize;
    let mut parsed_exceptions = 0usize;
    let mut parse_errors = 0usize;
    let mut corpus_bytes = 0usize;
    for path in &files {
        let name = list_name(path);
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("跳过 {}：{error}", path.display());
                continue;
            }
        };
        let list_bytes = bytes.len();
        corpus_bytes += list_bytes;
        let before = live();
        let started = Instant::now();
        let mut list_primary = 0usize;
        let mut list_exceptions = 0usize;
        let mut list_errors = 0usize;
        {
            let text = String::from_utf8_lossy(&bytes);
            for line in text.lines() {
                let line = line.trim_start_matches('\u{feff}').trim();
                if is_skippable(line) {
                    continue;
                }
                match rules.parse_rule(line, Some(&name)) {
                    Ok(true) => {
                        parsed_exceptions += 1;
                        list_exceptions += 1;
                    }
                    Ok(false) => {
                        parsed_primary += 1;
                        list_primary += 1;
                    }
                    Err(_) => {
                        parse_errors += 1;
                        list_errors += 1;
                    }
                }
            }
        }
        drop(bytes);
        let delta = live().saturating_sub(before);
        per_list.push((
            name,
            list_bytes,
            list_primary,
            list_exceptions,
            list_errors,
            delta,
            started.elapsed().as_secs_f64() * 1000.0,
        ));
    }
    let load_ms = load_started.elapsed().as_secs_f64() * 1000.0;
    push_stage(&mut stages, "load-done", live(), load_ms);

    // ---- 2) 冻结链（与 FilterEngine::finalize 同序：compact → badfilter → dedup）----
    let compact_started = Instant::now();
    rules.compact();
    push_stage(&mut stages, "compact-done", live(), elapsed_ms(compact_started));

    let badfilter_started = Instant::now();
    let badfilter_disabled = rules.apply_badfilters();
    push_stage(&mut stages, "badfilter-done", live(), elapsed_ms(badfilter_started));

    let dedup_started = Instant::now();
    let dedup_removed = rules.dedup();
    let dedup_ms = dedup_started.elapsed().as_secs_f64() * 1000.0;
    push_stage(&mut stages, "dedup-done(steady)", live(), dedup_ms);

    let steady_live = live();
    let alloc_steady = alloc_snapshot();
    let steady_peak = peak();
    let stored_total = rules.rule_count();
    assert!(stored_total > 0, "冻结后 rule_count=0，装载链没生效");
    let (primary_stats, exception_stats) = rules.store_stats();
    // 2026-12-12 文本 arena：原文不再逐条 `Box<str>`，而是 1 MiB 分块 bump 分配。
    // 这里的 capacity 是**请求字节**（＝计数字段的活堆增量，含每块尾部未用余量）。
    let text_arena = rules
        .text_arena_stats()
        .expect("冻结后必须能读到文本 arena 统计");
    let breakdown = rules.dedup_breakdown();
    let coverage_removed = breakdown.map(|b| b.coverage_removed).unwrap_or(0);
    // 暂存区唯一键数：跨列表折叠后、覆盖去重前的条数（覆盖去重只在冻结点发生）。
    let staged_unique = stored_total + coverage_removed;

    // ---- 3) 逐规则直测（对 frozen 快照再拆一层）----
    let views_before = live();
    let primary: Vec<RuleHandle> = rules.primary_rules();
    let exceptions: Vec<Arc<ExceptionRule>> = rules.exception_rules();
    let views_live = live();

    let measure_started = Instant::now();
    let mut sums = RuleSums::default();
    for rule in &primary {
        measure_rule(rule, &mut sums);
        sums.primary += 1;
    }
    for exception in &exceptions {
        measure_rule(&exception.rule, &mut sums);
        sums.exceptions += 1;
    }
    let measure_ms = measure_started.elapsed().as_secs_f64() * 1000.0;

    // ---- 4) 正则编译产物：每个不同正文编译一次取活堆增量（逐规则累加）----
    let regex_started = Instant::now();
    let mut regex_bodies: Vec<String> = sums.regex_body_bytes.keys().cloned().collect();
    regex_bodies.sort();
    for body in &regex_bodies {
        let before = live();
        let compiled = regex::Regex::new(body);
        let size = match compiled {
            Ok(regex) => {
                let delta = live().saturating_sub(before);
                drop(regex);
                delta
            }
            Err(_) => {
                // `regex` 不支持 → fancy-regex 兜底（与 rule.rs 的 FLAG_REGEX_FALLBACK 同路径）。
                match fancy_regex::Regex::new(body) {
                    Ok(regex) => {
                        let delta = live().saturating_sub(before);
                        drop(regex);
                        delta
                    }
                    Err(_) => 0,
                }
            }
        };
        if let Some(slot) = sums.regex_body_bytes.get_mut(body) {
            *slot = size;
        }
    }
    let regex_bytes: usize = sums.regex_body_bytes.values().sum();
    let regex_distinct_bodies = sums.regex_body_bytes.len();
    let regex_ms = regex_started.elapsed().as_secs_f64() * 1000.0;
    drop(regex_bodies);
    sums.regex_body_bytes.clear();

    drop(primary);
    drop(exceptions);
    let after_views_dropped = live();

    // ---- 5) 归因（每类都有实测依据；残差单列）----
    let count = sums.count;
    let arc_header_bytes = count * 16; // ArcInner: 8B strong + 8B weak
    let rule_inline_bytes = count * size_of::<Rule>();
    // 原文口径：自有分配那份逐条计（进逐条增量校验）；进了 arena 的那份统一按
    // arena 分块容量计（在 `attributed` 与分类表里替代逐条 `Box<[u8]>` 那一项）。
    let raw_owned_bytes = sums.raw_bytes_owned;
    let raw_bytes = raw_owned_bytes + text_arena.capacity_bytes;
    let redirect_bytes = sums.redirect_bytes;
    let arena_tail_bytes = text_arena
        .capacity_bytes
        .saturating_sub(text_arena.used_bytes);
    let owned_bytes = sums.owned_bytes;
    let owned_other_bytes = owned_bytes.saturating_sub(raw_owned_bytes + redirect_bytes);
    debug_assert_eq!(
        owned_other_bytes,
        sums.slot_bytes + sums.extras_struct_bytes,
        "逐条增量拆分不平：owned_other={owned_other_bytes} slot={} extras={}",
        sums.slot_bytes,
        sums.extras_struct_bytes
    );
    let tree_bytes_primary = primary_stats.estimated_bytes::<RuleHandle>();
    let tree_bytes_exceptions = exception_stats.estimated_bytes::<Arc<ExceptionRule>>();
    let tree_bytes = tree_bytes_primary + tree_bytes_exceptions;
    let intern_bytes = source_set_bytes() + filter_name_bytes();
    let all_index_bytes = count * size_of::<RuleHandle>(); // FrozenRuleStore.all：每条一个指针
    let regex_slot_bytes = sums.regex_rules * REGEX_SLOT_BYTES;
    let attributed = arc_header_bytes
        + rule_inline_bytes
        + raw_bytes
        + redirect_bytes
        + sums.slot_bytes
        + sums.extras_struct_bytes
        + tree_bytes
        + intern_bytes
        + all_index_bytes
        + regex_slot_bytes
        + regex_bytes;
    let residual = steady_live.saturating_sub(attributed);
    let per_rule = |bytes: usize| -> f64 {
        if stored_total == 0 {
            0.0
        } else {
            bytes as f64 / stored_total as f64
        }
    };

    // ---- 6) 输出：阶段表 ----
    println!();
    println!(
        "BUDGET corpus files={} bytes={} parsed_primary={} parsed_exceptions={} parse_errors={}",
        files.len(),
        corpus_bytes,
        parsed_primary,
        parsed_exceptions,
        parse_errors
    );
    println!(
        "BUDGET stored total={} primary={} exceptions={} badfilter_disabled={} dedup_removed={} \
         coverage_removed={} staged_unique≈{}",
        stored_total,
        sums.primary,
        sums.exceptions,
        badfilter_disabled,
        dedup_removed,
        coverage_removed,
        staged_unique
    );
    println!();
    println!("BUDGET 阶段表（live=请求字节；peak=进程内峰值；per_rule=delta/stored）");
    println!("stage\tdelta_MB\tlive_MB\tpeak_MB\tper_rule_B\tms");
    for stage in &stages {
        println!(
            "{}\t{:.1}\t{:.1}\t{:.1}\t{:.1}\t{:.0}",
            stage.name,
            mb(stage.delta),
            mb(stage.live_after),
            mb(stage.peak_after),
            per_rule(stage.delta),
            stage.ms
        );
    }
    println!();
    println!(
        "BUDGET 每列表（delta=该列表装载净增，含跨列表暂存区）共 {} 张：",
        per_list.len()
    );
    for (name, list_bytes, primary_count, exception_count, error_count, delta, ms) in &per_list {
        println!(
            "  {name}\tbytes={list_bytes}\trules={primary_count}\texc={exception_count}\terr={error_count}\tdelta={:.1}MB\tms={:.0}",
            mb(*delta),
            ms
        );
    }

    // ---- 7) 输出：稳态预算分解表 ----
    println!();
    println!(
        "BUDGET 稳态活堆 {:.1}MB / 峰值 {:.1}MB / 每规则 live {:.1}B（stored={stored_total}）",
        mb(steady_live),
        mb(steady_peak),
        per_rule(steady_live)
    );
    println!("category\tbytes\tMB\tper_rule_B\tverdict\tnote");
    let categories: Vec<(&str, usize, &str, String)> = vec![
        (
            "规则对象·内联结构",
            rule_inline_bytes,
            "必须保留",
            format!(
                "size_of::<Rule>()={}B × {count} 条（含 raw 的 16B 胖指针，不含堆内容）",
                size_of::<Rule>()
            ),
        ),
        (
            "规则对象·Arc 控制块",
            arc_header_bytes,
            "可消除(禁改区)",
            format!("16B（strong+weak）× {count} 条；去 Arc 需改 store.rs 的 RuleHandle（本代理禁改）"),
        ),
        (
            "字符串·规则原文",
            raw_bytes,
            "必须保留",
            format!(
                "Σ raw().len()={}B 正文；其中 {}B 已进文本 arena（{} 条），{}B 仍是自有 Box<[u8]>；arena 容量 {}B（{} 块 × {}B，块尾余量 {arena_tail_bytes}B）",
                sums.raw_bytes,
                sums.raw_bytes_arena,
                sums.arena_rules,
                sums.raw_bytes_owned,
                text_arena.capacity_bytes,
                text_arena.chunks,
                TEXT_ARENA_CHUNK_SIZE
            ),
        ),
        (
            "字符串·静态重定向",
            redirect_bytes,
            "必须保留",
            format!("Σ redirect_target().len()={redirect_bytes}B"),
        ),
        (
            "条件/动作/查询槽（堆）",
            sums.slot_bytes,
            "部分可消除(本代理可改)",
            format!(
                "条件槽 {} × {}B、动作槽 {} × {}B、查询槽 {} × {}B；Condition 收缩（String 载荷装箱）可再省",
                sums.cond_slots,
                size_of::<Condition>(),
                sums.action_slots,
                size_of::<Action>(),
                sums.query_slots,
                size_of::<QueryModifier>()
            ),
        ),
        (
            "extras 结构体 Box<RuleExtras>",
            sums.extras_struct_bytes,
            "部分可消除(本代理可改)",
            format!(
                "逐条实测：clone 增量 − raw − 重定向 − 槽字节 = size_of::<RuleExtras>()；extras {} 条、单条 {}~{}B；触发分布 content_types={} actions={} queries={} redirect={}",
                sums.extras_rules,
                sums.extras_struct_min,
                sums.extras_struct_max,
                sums.rules_with_content_types,
                sums.rules_with_actions,
                sums.rules_with_queries,
                sums.rules_with_redirect
            ),
        ),
        (
            "规则独占堆·合计（校验行）",
            owned_other_bytes,
            "校验",
            format!(
                "= 槽 {} + extras {}（应等于逐条 clone 增量减 raw/重定向）；上面两行才是可动的",
                sums.slot_bytes, sums.extras_struct_bytes
            ),
        ),
        (
            "树节点/前缀/边/叶值",
            tree_bytes,
            "已优化(arena 落地 2026-12-12)",
            format!(
                "primary nodes={} prefix_bytes={} edges={} leaf_values={}；exceptions nodes={} prefix_bytes={} edges={} leaf_values={}（TreeStats::estimated_bytes，arena 口径：节点 {ARENA_NODE_BYTES}B/个、边 {ARENA_EDGE_BYTES}B/条）；改造前同语料 112,403,589B → 62,028,189B",
                primary_stats.nodes,
                primary_stats.prefix_bytes,
                primary_stats.edges,
                primary_stats.leaf_values,
                exception_stats.nodes,
                exception_stats.prefix_bytes,
                exception_stats.edges,
                exception_stats.leaf_values
            ),
        ),
        (
            "正则编译产物",
            regex_bytes,
            "可消除(本代理可改)",
            format!(
                "{} 条 /regexp/ 规则、{} 种不同正文；按正文编译实测增量×规则条数累加（懒编译可省）",
                sums.regex_rules, regex_distinct_bodies
            ),
        ),
        (
            "索引·全量规则表 all",
            all_index_bytes,
            "可消除(禁改区)",
            format!("FrozenRuleStore.all：8B × {count} 条；仅诊断/collect_all 用，需改 store.rs"),
        ),
        (
            "索引·正则槽",
            regex_slot_bytes,
            "必须保留",
            format!(
                "RegexSlot<RuleHandle>≈{REGEX_SLOT_BYTES}B × {} 条（含 Option<String> 字面量预筛）",
                sums.regex_rules
            ),
        ),
        (
            "来源集合/列表名驻留",
            intern_bytes,
            "必须保留(已驻留)",
            format!(
                "来源集合 {} 个 + 列表名 {} 个（全局驻留表，与规则条数无关）",
                source_set::interned_source_set_count(),
                interned_filter_name_count()
            ),
        ),
        (
            "残差·未归因",
            residual,
            "待定位",
            "steady − 已归因；候选：generic 索引/域分片 map、DisableState、引擎外壳、分配器头（口径不含）"
                .to_string(),
        ),
    ];
    for (name, bytes, verdict, note) in &categories {
        println!(
            "{name}\t{bytes}\t{:.1}\t{:.1}\t{verdict}\t{note}",
            mb(*bytes),
            per_rule(*bytes)
        );
    }
    let attributed_ratio = if steady_live == 0 {
        0.0
    } else {
        attributed as f64 / steady_live as f64
    };
    println!(
        "BUDGET 已归因 {:.1}MB = {:.1}% / 残差 {:.1}MB = {:.1}%",
        mb(attributed),
        attributed_ratio * 100.0,
        mb(residual),
        (1.0 - attributed_ratio) * 100.0
    );

    // ---- 7.5) 输出：分配尺寸直方图（碎片证据）----
    // `live` 列＝快照时刻存活分配数；`delta_calls`＝装载链（probe-base→steady）
    // 期间累计发生的 alloc 调用次数（churn，不受释放抵消）。
    let small_live_count: usize = alloc_steady.live_counts[..SMALL_BUCKET_END].iter().sum();
    let small_live_bytes: usize = alloc_steady.live_bytes[..SMALL_BUCKET_END].iter().sum();
    println!();
    println!("BUDGET 分配尺寸直方图（live=快照时刻存活分配数；calls=装载链累计 alloc 调用）");
    println!("bucket\tlive_count\tlive_bytes\tsmall_cum_count\tsmall_cum_bytes");
    let mut cumulative_count = 0usize;
    let mut cumulative_bytes = 0usize;
    for index in 0..HIST_BUCKETS {
        if index == SMALL_BUCKET_END {
            cumulative_count = alloc_steady.small_calls.saturating_sub(alloc_base.small_calls);
            cumulative_bytes = alloc_steady.small_bytes.saturating_sub(alloc_base.small_bytes);
        }
        println!(
            "{}\t{}\t{}\t{}\t{}",
            HIST_LABELS[index],
            alloc_steady.live_counts[index],
            alloc_steady.live_bytes[index],
            cumulative_count,
            cumulative_bytes
        );
    }
    println!(
        "BUDGET 小对象碎片证据：存活的 <=64B 分配 {} 个（合计 {}B）；装载链累计 alloc 调用 {} 次（其中 <=64B {} 次 / {}B）；稳态每规则 {:.2} 个 <=64B 存活分配",
        small_live_count,
        small_live_bytes,
        alloc_steady.calls.saturating_sub(alloc_base.calls),
        alloc_steady
            .small_calls
            .saturating_sub(alloc_base.small_calls),
        alloc_steady
            .small_bytes
            .saturating_sub(alloc_base.small_bytes),
        if stored_total == 0 {
            0.0
        } else {
            small_live_count as f64 / stored_total as f64
        }
    );
    println!(
        "BUDGET 文本 arena：{} 块 × {}B = {}B 容量（{}MB）；已写正文 {}B（{}MB）、块尾余量 {}B；{} 条规则的原文在 arena（{} 条仍自有分配）；put 次数 {}；每块分摊 {:.2} 条规则",
        text_arena.chunks,
        TEXT_ARENA_CHUNK_SIZE,
        text_arena.capacity_bytes,
        mb(text_arena.capacity_bytes),
        text_arena.used_bytes,
        mb(text_arena.used_bytes),
        arena_tail_bytes,
        sums.arena_rules,
        sums.count.saturating_sub(sums.arena_rules),
        text_arena.puts,
        if text_arena.chunks == 0 {
            0.0
        } else {
            sums.arena_rules as f64 / text_arena.chunks as f64
        }
    );

    // ---- 8) 输出：候选改造表（禁改区单列，避免把不可动的算进收益）----
    println!();
    println!("candidate\test_saving_MB\tsaving_per_rule_B\tscope\tnote");
    let candidates: Vec<(&str, usize, &str, String)> = vec![
        (
            "去掉 Arc 控制头（RuleHandle 改内联/索引）",
            arc_header_bytes,
            "禁改区(store.rs)",
            "需改 store.rs 的 RuleHandle；树侧已不需要为它让路（arena 已落地）".to_string(),
        ),
        (
            "原文 arena（Box<str> → arena 分块）",
            0,
            "已实施(rule.rs/text_arena.rs 2026-12-12)",
            format!(
                "已落地：{} 条原文进 arena（{} 块 × {}B ＝ {}B 容量），消灭 {} 次逐条小分配；逐条活堆口径的原文从 {}B 变为 {}B（容量含块尾余量 {}B）",
                sums.arena_rules,
                text_arena.chunks,
                TEXT_ARENA_CHUNK_SIZE,
                text_arena.capacity_bytes,
                sums.arena_rules,
                sums.raw_bytes,
                text_arena.capacity_bytes,
                arena_tail_bytes
            ),
        ),
        (
            "懒编译正则（首用再编译）",
            regex_bytes,
            "已评估·不实施(rule.rs)",
            format!(
                "{} 条正则规则；代价是改首命中延迟与解析期错误报告时机（行为语义变化），lead 2026-12-12 裁定不做；将来要动必须先证明报错时机不变且有对拍装置",
                sums.regex_rules
            ),
        ),
        (
            "装载期暂存区去 String 键（u64 哈希 + 同键回比）",
            staged_unique * (24 + 44 + 17),
            "本代理可改(networkrules.rs)",
            format!(
                "staged_unique≈{staged_unique} 条 ×（String 24B＋正文约 44B＋桶/分配头约 17B，估算）；只降装载峰值与工作集，不改稳态活堆"
            ),
        ),
        (
            "去掉 FrozenRuleStore.all 全量表",
            all_index_bytes,
            "禁改区(store.rs)",
            "8B × 条数".to_string(),
        ),
        (
            "树节点 arena 化/预分配（已完成）",
            0,
            "已完成(zen-core/ruletree 2026-12-12)",
            "实测：树 112,403,589B → 62,028,189B（−50,375,400B）；节点 48B→20B、边 16B→6B、去掉每节点 4 次分配；预分配不当时曾多占 39.7MB。不要再重复做，见 docs/MEM_ARENA.md".to_string(),
        ),
    ];
    for (name, saving, scope, note) in &candidates {
        println!(
            "{name}\t{:.1}\t{:.1}\t{scope}\t{note}",
            mb(*saving),
            per_rule(*saving)
        );
    }

    // ---- 9) 交叉核对 + 机器可读 JSON ----
    let parity_live_bytes = env_usize("ZEN_MEM_PARITY_LIVE", 657_647_925);
    let injector_gap = parity_live_bytes.saturating_sub(steady_live);
    println!();
    println!(
        "BUDGET 交叉核对：parity_engine 同语料 live_heap={:.1}MB（2026-12-11 11:04:26 s4 基线，可用 ZEN_MEM_PARITY_LIVE 覆盖）− 本探针 steady={:.1}MB ⇒ 注入器/外壳 ≈ {:.1}MB（{:.0}B/规则）",
        mb(parity_live_bytes),
        mb(steady_live),
        mb(injector_gap),
        per_rule(injector_gap)
    );
    println!(
        "BUDGET 视图开销：views=+{:.1}MB（primary_rules()+exception_rules() 的 Vec）；drop 后回到 {:.1}MB（steady={:.1}MB）",
        mb(views_live.saturating_sub(views_before)),
        mb(after_views_dropped),
        mb(steady_live)
    );
    println!(
        "BUDGET 计时：load={load_ms:.0}ms compact={:.0}ms badfilter={:.0}ms dedup={dedup_ms:.0}ms measure={measure_ms:.0}ms regex={regex_ms:.0}ms",
        stage_ms(&stages, "compact-done"),
        stage_ms(&stages, "badfilter-done"),
    );
    let json = json!({
        "probe": "zen-rules-mem-budget",
        "lists_dir": lists_dir.display().to_string(),
        "corpus": { "files": files.len(), "bytes": corpus_bytes },
        "load": {
            "parsed_primary": parsed_primary,
            "parsed_exceptions": parsed_exceptions,
            "parse_errors": parse_errors,
            "badfilter_disabled": badfilter_disabled,
            "dedup_removed": dedup_removed,
            "coverage_removed": coverage_removed,
            "staged_unique_estimate": staged_unique,
        },
        "stored": {
            "total": stored_total,
            "primary": sums.primary,
            "exceptions": sums.exceptions,
        },
        "text_arena": {
            "chunk_size": TEXT_ARENA_CHUNK_SIZE,
            "chunks": text_arena.chunks,
            "capacity_bytes": text_arena.capacity_bytes,
            "used_bytes": text_arena.used_bytes,
            "tail_bytes": arena_tail_bytes,
            "puts": text_arena.puts,
            "rules_in_arena": sums.arena_rules,
            "rules_owned": sums.count.saturating_sub(sums.arena_rules),
            "raw_text_bytes": sums.raw_bytes,
        },
        "heap": {
            "base": base_live,
            "steady": steady_live,
            "peak": steady_peak,
            "views": views_live.saturating_sub(views_before),
            "after_views_dropped": after_views_dropped,
            "per_rule_live": per_rule(steady_live),
        },
        "alloc_hist": {
            "buckets": HIST_LABELS,
            "live_counts": alloc_steady.live_counts,
            "live_bytes": alloc_steady.live_bytes,
            "small_live_count": small_live_count,
            "small_live_bytes": small_live_bytes,
            "load_alloc_calls": alloc_steady.calls.saturating_sub(alloc_base.calls),
            "load_small_alloc_calls": alloc_steady.small_calls.saturating_sub(alloc_base.small_calls),
            "load_small_alloc_bytes": alloc_steady.small_bytes.saturating_sub(alloc_base.small_bytes),
            "small_live_per_rule": if stored_total == 0 { 0.0 } else { small_live_count as f64 / stored_total as f64 },
        },
        "timings_ms": {
            "load": load_ms,
            "compact": stage_ms(&stages, "compact-done"),
            "badfilter": stage_ms(&stages, "badfilter-done"),
            "dedup": dedup_ms,
            "measure": measure_ms,
            "regex": regex_ms,
        },
        "categories": categories.iter().map(|(name, bytes, verdict, note)| json!({
            "name": name,
            "bytes": bytes,
            "per_rule": per_rule(*bytes),
            "verdict": verdict,
            "note": note,
        })).collect::<Vec<_>>(),
        "candidates": candidates.iter().map(|(name, saving, scope, note)| json!({
            "name": name,
            "est_saving_bytes": saving,
            "est_saving_per_rule": per_rule(*saving),
            "scope": scope,
            "note": note,
        })).collect::<Vec<_>>(),
        "attribution": {
            "attributed": attributed,
            "residual": residual,
            "attributed_ratio": attributed_ratio,
        },
        "cross_check": {
            "parity_live_heap_baseline": parity_live_bytes,
            "injector_and_shell_estimate": injector_gap,
            "injector_per_rule": per_rule(injector_gap),
        },
        "tree": {
            "primary": { "nodes": primary_stats.nodes, "prefix_bytes": primary_stats.prefix_bytes, "edges": primary_stats.edges, "leaf_values": primary_stats.leaf_values, "bytes": tree_bytes_primary },
            "exceptions": { "nodes": exception_stats.nodes, "prefix_bytes": exception_stats.prefix_bytes, "edges": exception_stats.edges, "leaf_values": exception_stats.leaf_values, "bytes": tree_bytes_exceptions },
        },
        "regex": { "rules": sums.regex_rules, "distinct_bodies": regex_distinct_bodies, "bytes": regex_bytes },
        "sizes": {
            "rule": size_of::<Rule>(),
            "condition": size_of::<Condition>(),
            "action": size_of::<Action>(),
            "query": size_of::<QueryModifier>(),
            "arena_node": ARENA_NODE_BYTES,
            "arena_edge": ARENA_EDGE_BYTES,
            "regex_slot": REGEX_SLOT_BYTES,
        },
        "clone_overhead": {
            "min": sums.clone_overhead_min,
            "max": sums.clone_overhead_max,
        },
        "rule_extras": {
            "struct_bytes_per_rule_min": sums.extras_struct_min,
            "struct_bytes_per_rule_max": sums.extras_struct_max,
            "struct_bytes_total": sums.extras_struct_bytes,
            "rules_with_extras": sums.extras_rules,
            "trigger": {
                "content_types": sums.rules_with_content_types,
                "actions": sums.rules_with_actions,
                "queries": sums.rules_with_queries,
                "redirect": sums.rules_with_redirect,
            },
        },
        "slot_bytes": {
            "total": sums.slot_bytes,
            "conditions": sums.cond_slots * size_of::<Condition>(),
            "actions": sums.action_slots * size_of::<Action>(),
            "queries": sums.query_slots * size_of::<QueryModifier>(),
        },
        "option_sizes": {
            "regex": size_of::<Option<regex::Regex>>(),
            "fancy_regex": size_of::<Option<fancy_regex::Regex>>(),
        },
    });
    let json_line = format!(
        "BUDGET_JSON {}",
        serde_json::to_string(&json).unwrap_or_default()
    );
    println!("{json_line}");
    if let Some(path) = std::env::var_os("ZEN_MEM_JSON") {
        if let Err(error) = std::fs::write(&path, format!("{json_line}\n")) {
            eprintln!("写 JSON 失败 {}：{error}", PathBuf::from(path).display());
        }
    }

    // ---- 10) 自检（防"表看着满、其实全是残差"）----
    assert!(
        after_views_dropped.abs_diff(steady_live) <= steady_live / 50,
        "视图释放后活堆未回落：steady={steady_live} after={after_views_dropped}（有泄漏或残留持有）"
    );
    assert!(
        count == stored_total,
        "逐规则直测条数 {count} ≠ rule_count {stored_total}"
    );
    if attributed_ratio < 0.70 {
        println!(
            "WARN 已归因仅 {:.1}%（<70%）：残差 {:.1}MB 未定位，先补归因再据此下结论",
            attributed_ratio * 100.0,
            mb(residual)
        );
    }
}

/// 来源集合驻留表的估算占用（逐 id 取回 `SourceSet::estimated_bytes`）。
fn source_set_bytes() -> usize {
    let mut total = 0usize;
    for id in 0..source_set::interned_source_set_count() {
        if let Some(set) = source_set::source_set(id as u32) {
            total += set.estimated_bytes();
        }
    }
    total
}

/// 列表名驻留表（名字已 `Box::leak`）：名字字节 + `Box<str>` 头。
fn filter_name_bytes() -> usize {
    let mut total = 0usize;
    for id in 0..interned_filter_name_count() {
        if let Some(name) = zen_rules::filter_intern::filter_name_by_id(id as u32) {
            total += name.len() + 16;
        }
    }
    total
}
