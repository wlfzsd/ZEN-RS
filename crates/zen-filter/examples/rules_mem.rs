//! theme=diagnostics status=active date=2026-12-09
//! 规则内存诊断：按生产配置装载真实过滤列表缓存，报告**堆占用**（计数分配器）与
//! 规则树/规则对象的结构统计，用于定位内存构成并对比优化前后。
//!
//! 与 `load_lists` 的区别：后者面向"解析计数"，本工具面向"内存归因"：
//! - 全局计数分配器给出精确的当前/峰值堆字节（不依赖任务管理器的工作集噪声）；
//! - 阶段打印每张列表装载后的堆增量，能看出是哪张列表/哪个阶段吃内存；
//! - 输出 `Tree::mem_stats()` 的节点数、prefix token 数、叶值数、字面边数，
//!   并估算"规则树结构"与"规则间共享的 Arc 指针"各占多少。
//!
//! 用法（不需要联网，直接读本机 Zen 的 filters 缓存；可用参数覆盖缓存目录）：
//! ```text
//! build.ps1 run --release -p zen-filter --features real-rules --example rules_mem
//! build.ps1 run --release -p zen-filter --features real-rules --example rules_mem -- "D:\cache"
//! ```
//! 退出码：0 正常；2 配置/缓存目录读不到。

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use zen_filter::{cache_key, FilterEngine, ZenRulesBackend};

// ---------------------------------------------------------------------------
// 计数分配器：只统计通过全局分配器走的堆内存（与任务管理器的工作集口径不同，
// 但胜在可归因、可复现；真实进程数字另有外部 Get-Process 采样）。
// ---------------------------------------------------------------------------
struct CountingAlloc;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// 存活分配按"请求字节数"精确分桶（诊断用：看出哪个尺寸的分配是大头）。
const BUCKETS: usize = 1024;
static HIST_COUNT: [AtomicUsize; BUCKETS] = [const { AtomicUsize::new(0) }; BUCKETS];
static HIST_BYTES: [AtomicUsize; BUCKETS] = [const { AtomicUsize::new(0) }; BUCKETS];

fn hist(size: usize, add: bool) {
    let bucket = size.min(BUCKETS - 1);
    if add {
        HIST_COUNT[bucket].fetch_add(1, Ordering::Relaxed);
        HIST_BYTES[bucket].fetch_add(size, Ordering::Relaxed);
    } else {
        HIST_COUNT[bucket].fetch_sub(1, Ordering::Relaxed);
        HIST_BYTES[bucket].fetch_sub(size, Ordering::Relaxed);
    }
}

fn bump_peak() {
    let current = LIVE.load(Ordering::Relaxed);
    let mut peak = PEAK.load(Ordering::Relaxed);
    while current > peak {
        match PEAK.compare_exchange_weak(peak, current, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(next) => peak = next,
        }
    }
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size(), Ordering::Relaxed);
            hist(layout.size(), true);
            bump_peak();
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        hist(layout.size(), false);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
            hist(layout.size(), false);
            hist(new_size, true);
            if new_size >= layout.size() {
                LIVE.fetch_add(new_size - layout.size(), Ordering::Relaxed);
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
            bump_peak();
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn heap_mb() -> f64 {
    LIVE.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0)
}

fn peak_mb() -> f64 {
    PEAK.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0)
}

fn main() {
    let arg = std::env::args().nth(1);
    let cache_dir = match arg {
        Some(dir) => std::path::PathBuf::from(dir),
        None => match zen_core::paths::filters_cache_dir() {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("读不到 filters 缓存目录：{e}");
                std::process::exit(2);
            }
        },
    };
    let config = match zen_core::config::ConfigStore::load() {
        Ok(config) => config,
        Err(e) => {
            eprintln!("读不到配置：{e}");
            std::process::exit(2);
        }
    };

    println!(
        "config lists: enabled={} cache_dir={}",
        config.filter_lists().iter().filter(|l| l.enabled).count(),
        cache_dir.display()
    );
    println!(
        "size_of Rule={} bytes, Arc<Rule>={} bytes, Node<Arc<Rule>>={} bytes, Token={} bytes",
        std::mem::size_of::<zen_rules::Rule>(),
        std::mem::size_of::<Arc<zen_rules::Rule>>(),
        std::mem::size_of::<zen_core::ruletree::Node<Arc<zen_rules::Rule>>>(),
        std::mem::size_of::<zen_core::ruletree::Token>(),
    );
    println!(
        "size_of Condition={} Action={} QueryModifier={} Exemption={} Option<Regex>={}",
        std::mem::size_of::<zen_rules::modifier::Condition>(),
        std::mem::size_of::<zen_rules::modifier::Action>(),
        std::mem::size_of::<zen_rules::modifier::QueryModifier>(),
        std::mem::size_of::<zen_core::exemption::Exemption>(),
        std::mem::size_of::<Option<regex::Regex>>(),
    );

    let rules = Arc::new(zen_rules::NetworkRules::new());
    let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(rules.clone())));

    let mut loaded = 0usize;
    let mut missing = 0usize;
    let mut per_list: BTreeMap<String, f64> = BTreeMap::new();
    for list in config.filter_lists().iter().filter(|l| l.enabled) {
        let path = cache_dir.join(format!("{}.cache.txt", cache_key(&list.url)));
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) => {
                eprintln!("跳过 {:?}（缓存缺失 {}：{e}）", list.name, path.display());
                missing += 1;
                continue;
            }
        };
        let before = heap_mb();
        let started = Instant::now();
        let counts = engine.add_list_text(&text, &list.name, list.trusted);
        let ms = started.elapsed().as_millis();
        let delta = heap_mb() - before;
        per_list.insert(list.name.clone(), delta);
        loaded += 1;
        println!(
            "STAGE {:<40} bytes={:<9} rules={:<7} exc={:<6} heap={:8.1}MB delta={:8.1}MB ms={}",
            list.name,
            text.len(),
            counts.rules,
            counts.exceptions,
            heap_mb(),
            delta,
            ms
        );
    }

    let finalize_started = Instant::now();
    let backend = engine.backend().clone();
    let badfilters = backend.apply_badfilters();
    let deduped = backend.dedup();
    backend.compact();
    engine.finalize();
    let finalize_ms = finalize_started.elapsed().as_millis();
    let rule_count = backend.rule_count();

    println!(
        "FINAL lists={} missing={} rules={} badfilter_disabled={} dedup_removed={} finalize_ms={}",
        loaded, missing, rule_count, badfilters, deduped, finalize_ms
    );
    println!(
        "HEAP live={:.1}MB peak={:.1}MB bytes_per_rule={:.0}",
        heap_mb(),
        peak_mb(),
        LIVE.load(Ordering::Relaxed) as f64 / rule_count.max(1) as f64
    );

    let (primary, exceptions) = rules.store_stats();
    let primary_bytes = primary.estimated_bytes::<Arc<zen_rules::Rule>>();
    let exception_bytes = exceptions.estimated_bytes::<Arc<zen_rules::ExceptionRule>>();
    println!(
        "TREE primary: nodes={} prefix_tokens={} prefix_cap={} leaf_lists={} leaf_values={} leaf_cap={} edges={} edge_cap={} est={:.1}MB",
        primary.nodes,
        primary.prefix_tokens,
        primary.prefix_capacity,
        primary.leaf_lists,
        primary.leaf_values,
        primary.leaf_capacity,
        primary.edges,
        primary.edge_capacity,
        primary_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "TREE exceptions: nodes={} prefix_tokens={} prefix_cap={} leaf_lists={} leaf_values={} leaf_cap={} edges={} edge_cap={} est={:.1}MB",
        exceptions.nodes,
        exceptions.prefix_tokens,
        exceptions.prefix_capacity,
        exceptions.leaf_lists,
        exceptions.leaf_values,
        exceptions.leaf_capacity,
        exceptions.edges,
        exceptions.edge_capacity,
        exception_bytes as f64 / (1024.0 * 1024.0)
    );

    // 规则对象画像：多少条带修饰符（决定 Extras 外置的收益上限）。
    let mut with_modifiers = 0usize;
    let mut with_conditions = 0usize;
    let mut with_actions = 0usize;
    let mut with_queries = 0usize;
    let mut with_regexp = 0usize;
    let mut with_redirect = 0usize;
    let mut exception_rules = 0usize;
    let mut raw_bytes = 0usize;
    let mut pattern_bytes = 0usize;
    let mut filter_bytes = 0usize;
    let mut modifier_text_bytes = 0usize;
    let mut modifier_count = 0usize;
    let mut condition_count = 0usize;
    let mut unique_raw: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let snapshot = rules.primary_rules();
    for rule in &snapshot {
        raw_bytes += rule.raw().len();
        pattern_bytes += rule.pattern().len();
        filter_bytes += rule.filter_name().map(|s| s.len()).unwrap_or(0);
        unique_raw.insert(rule.raw());
        let modifier_texts = rule.modifier_texts();
        for modifier in &modifier_texts {
            modifier_count += 1;
            modifier_text_bytes += modifier.len();
        }
        // v3.3（条目 3）：内容类型已从条件列表改成位掩码，按"是否带类型收窄"计数。
        condition_count += rule.conditions_and().len() + usize::from(rule.content_types() != 0);
        if !modifier_texts.is_empty() {
            with_modifiers += 1;
        }
        if !rule.conditions_and().is_empty() || rule.content_types() != 0 {
            with_conditions += 1;
        }
        if !rule.actions().is_empty() {
            with_actions += 1;
        }
        if !rule.queries().is_empty() {
            with_queries += 1;
        }
        if rule.redirect_target().is_some() || rule.has_redirect() {
            with_redirect += 1;
        }
        // 正则规则：`raw` 以 `/` 开头且以 `/`（可带修饰符）结尾，这里只看模式首尾。
        let pattern = rule.pattern();
        if pattern.starts_with('/') && pattern.len() > 1 {
            with_regexp += 1;
        }
    }
    for exception in rules.exception_rules() {
        if !exception.rule.modifier_texts().is_empty() {
            with_modifiers += 1;
        }
        exception_rules += 1;
    }
    println!(
        "PROFILE primary_snapshot={} exceptions={} with_modifiers={} with_conditions={} with_actions={} with_queries={} with_redirect={} regexp_like={}",
        snapshot.len(),
        exception_rules,
        with_modifiers,
        with_conditions,
        with_actions,
        with_queries,
        with_redirect,
        with_regexp
    );
    println!(
        "STRINGS raw_bytes={} pattern_bytes={} filter_bytes={} modifiers={} modifier_text_bytes={} conditions={} unique_primary_raw={}",
        raw_bytes,
        pattern_bytes,
        filter_bytes,
        modifier_count,
        modifier_text_bytes,
        condition_count,
        unique_raw.len()
    );
    drop(snapshot);

    // 归因：元素隐藏 / scriptlet 注入器单独占多少（不进网络规则树的另一大块）。
    let injector = zen_filter::CosmeticInjector::new();
    let injector_before = heap_mb();
    for list in config.filter_lists().iter().filter(|l| l.enabled) {
        let path = cache_dir.join(format!("{}.cache.txt", cache_key(&list.url)));
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let _ = injector.add_rule(trimmed, list.trusted);
        }
    }
    println!(
        "INJECTOR_HEAP delta={:.1}MB cosmetic={} scriptlet={} extended={}",
        heap_mb() - injector_before,
        injector.cosmetic_rule_count(),
        injector.scriptlet_rule_count(),
        injector.extended_rule_count()
    );
    drop(injector);
    println!("INJECTOR_DROP heap={:.1}MB", heap_mb());
    for (name, mb) in &per_list {
        println!("LIST_HEAP {name} -> {mb:.1}MB");
    }

    // 存活分配尺寸直方图（按字节降序，前 15 个尺寸桶）。
    let mut buckets: Vec<(usize, usize, usize)> = (0..BUCKETS)
        .map(|i| {
            (
                i,
                HIST_COUNT[i].load(Ordering::Relaxed),
                HIST_BYTES[i].load(Ordering::Relaxed),
            )
        })
        .filter(|(_, count, _)| *count > 0)
        .collect();
    buckets.sort_by_key(|(_, _, bytes)| std::cmp::Reverse(*bytes));
    println!("ALLOC_HIST top exact sizes (size, live_count, live_bytes_mb):");
    for (size, count, bytes) in buckets.into_iter().take(20) {
        println!(
            "  size={:<6} count={:<9} bytes={:.1}MB",
            size,
            count,
            bytes as f64 / (1024.0 * 1024.0)
        );
    }
    println!("ALLOC_HIST big allocations (size>=2000 exact, count):");
    for i in 2000..BUCKETS {
        let count = HIST_COUNT[i].load(Ordering::Relaxed);
        if count > 0 {
            println!(
                "  size={:<6} count={:<6} bytes={:.2}MB",
                i,
                count,
                (HIST_BYTES[i].load(Ordering::Relaxed)) as f64 / (1024.0 * 1024.0)
            );
        }
    }
    println!(
        "ALLOC_HIST overflow(>=1024B) count={} bytes={:.2}MB",
        HIST_COUNT[BUCKETS - 1].load(Ordering::Relaxed),
        (HIST_BYTES[BUCKETS - 1].load(Ordering::Relaxed)) as f64 / (1024.0 * 1024.0)
    );
}
