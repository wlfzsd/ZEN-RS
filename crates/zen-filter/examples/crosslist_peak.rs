//! theme=w3-dedup status=oneoff date=2026-12-10
//! W3 跨列表同文本去重的**内存/条数探针**（与生产同一条 `FilterEngine::add_list_text` 链，
//! 每个列表用**自己的列表名**装载，因此去重只能在"跨列表"发生，不在"同列表重复"上作弊）。
//!
//! 用途：给 `docs/W3_DEDUP.md` 与 `docs/W2_MEMORY_DESIGN.md` §2.5.1 的预算表出**实测**数字：
//! - 跨列表折叠实例数（`CROSS_MERGED`）
//! - finalize 后条数（`FINAL rules=`）
//! - 装载期/重建期堆峰值（计数分配器，精确到全局分配器字节）
//!
//! 用法（缓存目录 = 每个 `*.cache.txt` 视为一张列表，文件名即列表名）：
//! ```text
//! build.ps1 run -p zen-filter --example crosslist_peak -- "<缓存目录>"
//! ```
//! 退出码：0 正常；2 目录不可读。
//!
//! 说明：生产路径的列表名来自配置；本探针用文件名模拟（跨列表键相同即可复现折叠），
//! 列表名只影响 `applied` 的归属输出，不影响去重键与内存口径。

use std::alloc::{GlobalAlloc, Layout, System};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use zen_filter::{FilterEngine, ZenRulesBackend};

struct CountingAlloc;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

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
            bump_peak();
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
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

fn mb(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn main() {
    let dir = match std::env::args().nth(1) {
        Some(dir) => PathBuf::from(dir),
        None => {
            eprintln!("用法: crosslist_peak <缓存目录>");
            std::process::exit(2);
        }
    };
    let mut files: Vec<PathBuf> = match std::fs::read_dir(&dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".cache.txt"))
            })
            .collect(),
        Err(e) => {
            eprintln!("读不到缓存目录 {}: {e}", dir.display());
            std::process::exit(2);
        }
    };
    files.sort();

    let rules = Arc::new(zen_rules::NetworkRules::new());
    let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(Arc::clone(&rules))));
    let mut lines_total = 0usize;
    let mut bytes_total = 0usize;
    let load_started = Instant::now();
    for path in &files {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) => {
                eprintln!("跳过 {}（读失败: {e}）", path.display());
                continue;
            }
        };
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("list")
            .trim_end_matches(".cache.txt")
            .to_string();
        lines_total += text.lines().count();
        bytes_total += text.len();
        engine.add_list_text(&text, &name, false);
    }
    let load_ms = load_started.elapsed().as_millis();
    println!(
        "LOAD files={} bytes={} lines={} heap={:.1}MB peak={:.1}MB ms={}",
        files.len(),
        bytes_total,
        lines_total,
        mb(LIVE.load(Ordering::Relaxed)),
        mb(PEAK.load(Ordering::Relaxed)),
        load_ms
    );

    let backend = engine.backend().clone();
    // 先落地暂存区，单独报"跨列表折叠实例数"（与整树重建的覆盖去重分开计）。
    let cross_merged = backend.dedup_cross_list();
    println!(
        "CROSS_MERGED={} heap_after_materialize={:.1}MB peak={:.1}MB",
        cross_merged,
        mb(LIVE.load(Ordering::Relaxed)),
        mb(PEAK.load(Ordering::Relaxed))
    );

    let finalize_started = Instant::now();
    let badfilters = backend.apply_badfilters();
    let removed = backend.dedup();
    backend.compact();
    engine.finalize();
    let finalize_ms = finalize_started.elapsed().as_millis();
    let rule_count = backend.rule_count();
    println!(
        "FINAL rules={} badfilter_disabled={} removed={} finalize_ms={}",
        rule_count, badfilters, removed, finalize_ms
    );
    // 拆账（lead 要求）：四类分开——badfilter 禁用／列表内重复／跨列表折叠／覆盖去重。
    // 数据来自只读快照 `NetworkRules::dedup_breakdown()`（与 `dedup()` 返回值同源）。
    match rules.dedup_breakdown() {
        Some(b) => {
            // 四类之和必须等于 dedup() 返回值（badfilter 禁用不计入 dedup 返回，单列）。
            let sum_ok = b.removed_total() == removed;
            println!(
                "DEDUP_BREAKDOWN badfilter_disabled={} line_duplicate_merged={} cross_list_merged={} coverage_removed={} removed_total={} dedup_returned={} SUM_OK={} total_with_badfilter={}",
                b.badfilter_disabled,
                b.line_duplicate_merged,
                b.cross_list_merged,
                b.coverage_removed,
                b.removed_total(),
                removed,
                sum_ok,
                removed + b.badfilter_disabled
            );
        }
        None => println!("DEDUP_BREAKDOWN unavailable (dedup() did not run)"),
    }
    let (primary, exceptions) = rules.store_stats();
    println!(
        "TREE primary nodes={} leaf_values={} est={:.1}MB exceptions_leaf={} est={:.1}MB",
        primary.nodes,
        primary.leaf_values,
        primary.estimated_bytes::<Arc<zen_rules::Rule>>() as f64 / (1024.0 * 1024.0),
        exceptions.leaf_values,
        exceptions.estimated_bytes::<Arc<zen_rules::ExceptionRule>>() as f64 / (1024.0 * 1024.0)
    );
    let live = LIVE.load(Ordering::Relaxed);
    let peak = PEAK.load(Ordering::Relaxed);
    println!(
        "HEAP live={:.1}MB peak={:.1}MB bytes_per_rule={:.1}",
        mb(live),
        mb(peak),
        live as f64 / rule_count.max(1) as f64
    );
    // 来源集合分布：跨列表去重后一条规则可能归属多个列表（lead 要求的 MAX/AVG）。
    let snapshot = rules.primary_rules();
    let mut max_sources = 0usize;
    let mut sum_sources = 0usize;
    let mut one = 0usize;
    let mut two = 0usize;
    let mut three = 0usize;
    let mut four_plus = 0usize;
    for rule in &snapshot {
        let n = rule.source_count();
        max_sources = max_sources.max(n);
        sum_sources += n;
        match n {
            0 => {}
            1 => one += 1,
            2 => two += 1,
            3 => three += 1,
            _ => four_plus += 1,
        }
    }
    println!(
        "SOURCES primary={} max={} avg={:.2} one={} two={} three={} four_plus={}",
        snapshot.len(),
        max_sources,
        sum_sources as f64 / snapshot.len().max(1) as f64,
        one,
        two,
        three,
        four_plus
    );
}
