// theme=w3-dedup status=active date=2026-12-10
//! W3 跨列表同文本去重的**内存对照探针**（读缓存正文，不联网、不改产线默认）。
//!
//! 用途：量出"去重口径 vs 旧口径（每实例一条规则）"的装载期**峰值堆**与**冻结后稳态堆**，
//! 作为 `docs/W3_DEDUP.md §5` 要求的"峰值内存实测"证据（lead 2026-12-10 特别要求）。
//!
//! 用法：
//! ```text
//! build.ps1 run -p zen-rules --example crosslist_peak -- "<缓存目录>"
//! ```
//! 对照档：先设环境变量 `ZEN_CROSS_LIST_DEDUP=0`（退回每实例一条规则的旧口径）。
//! 输出：`FILES/LINES/PARSED/PARSE_ERRORS / LOAD_PEAK_MB / AFTER_DEDUP_LIVE_MB / AFTER_DEDUP_PEAK_MB / MERGED`
//! 退出码：0 正常；2 目录读不到。
//!
//! 口径说明（与 `dedup_scan` 的区别）：
//! - 本工具**真装载**（走 `NetworkRules::parse_rule` → `dedup()` 冻结点），堆数字来自计数分配器，
//!   不是 417.1 B/实例的估算外推；
//! - 计数分配器只统计走全局分配器的堆内存，不含栈/线程/TLS 等（与任务管理器工作集口径不同）。

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingAlloc;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn bump_peak(current: usize) {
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
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            bump_peak(live);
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

fn mb(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn main() {
    let dir = match std::env::args().nth(1) {
        Some(dir) => std::path::PathBuf::from(dir),
        None => {
            eprintln!("用法：crosslist_peak <缓存目录>");
            std::process::exit(2);
        }
    };
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) => {
            eprintln!("读不到目录 {}: {e}", dir.display());
            std::process::exit(2);
        }
    };
    let mut files: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.to_string_lossy().ends_with(".cache.txt"))
        .collect();
    files.sort();
    if files.is_empty() {
        eprintln!("目录里没有 *.cache.txt：{}", dir.display());
        std::process::exit(2);
    }

    let mode = if std::env::var("ZEN_CROSS_LIST_DEDUP").as_deref() == Ok("0") {
        "legacy(每实例一条)"
    } else {
        "dedup(跨列表合并)"
    };
    println!("MODE {mode} DIR {}", dir.display());

    let rules = zen_rules::NetworkRules::new();
    let mut lines = 0usize;
    let mut parsed = 0usize;
    let mut parse_errors = 0usize;
    let load_peak_after_each = |mark: &str, lines: usize| {
        println!(
            "  {} lines={} live={:.1}MB peak={:.1}MB",
            mark,
            lines,
            mb(LIVE.load(Ordering::Relaxed)),
            mb(PEAK.load(Ordering::Relaxed))
        );
    };

    for file in &files {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| file.display().to_string());
        let text = match std::fs::read_to_string(file) {
            Ok(text) => text,
            Err(e) => {
                eprintln!("跳过 {}: {e}", file.display());
                continue;
            }
        };
        for line in text.lines() {
            lines += 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match rules.parse_rule(trimmed, Some(&name)) {
                Ok(_) => parsed += 1,
                Err(_) => parse_errors += 1,
            }
        }
        load_peak_after_each("after-list", lines);
    }

    let load_peak = mb(PEAK.load(Ordering::Relaxed));
    let load_live = mb(LIVE.load(Ordering::Relaxed));
    println!(
        "LOAD files={} lines={} parsed={} parse_errors={} live={load_live:.1}MB peak={load_peak:.1}MB",
        files.len(),
        lines,
        parsed,
        parse_errors
    );

    let merged = rules.dedup_cross_list();
    println!("MERGED {merged}");

    // 冻结点（coverage dedup + compact + 一次发布）。
    let rules_removed = rules.dedup();
    let after_live = mb(LIVE.load(Ordering::Relaxed));
    let after_peak = mb(PEAK.load(Ordering::Relaxed));
    println!("RULE_COUNT {}", rules.rule_count());
    println!("DEDUP_REMOVED {rules_removed}");
    println!(
        "AFTER_DEDUP live={after_live:.1}MB peak={after_peak:.1}MB (load_peak={load_peak:.1}MB)"
    );
}
