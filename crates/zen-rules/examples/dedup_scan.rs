// theme=w3-dedup status=active date=2026-12-10
//! W3 跨列表同文本去重的**离线实测**工具（只读缓存语料，不联网、不改引擎）。
//!
//! 用途：在真实语料上量出"可折叠实例数/去重后条数/预计省内存"，作为
//! `docs/W2_MEMORY_DESIGN.md §2.5.1` 原型数字的独立复核（键实现不同，结论应一致）。
//!
//! 用法：
//! ```text
//! build.ps1 run -p zen-rules --example dedup_scan -- "<缓存目录>"
//! ```
//! 参数：一个目录，读其中所有 `*.cache.txt`（Zen 的过滤列表缓存正文）。
//! 输出：`FILES/LINES/PARSED/UNIQUE/DUP_INSTANCES/AVG_SOURCES/EST_SAVED_MB`。
//! 退出码：0 正常；2 目录读不到。
//!
//! 口径说明：
//! - "去重键"＝规范化规则文本＋修饰符（`Rule::dedup_key_text`），与装载期口径同源；
//! - 同一键的多条实例＝可折叠实例数；预计省内存按 §2.5.1 的**每去重实例 417.1 字节**折算；
//! - 本工具**不**计算工作集/引擎堆（那需要真实装载，见 W0 基线流程）。

use std::collections::HashMap;

use zen_rules::filter_intern::intern_filter_id;
use zen_rules::source_set::{intern_single, intern_union, source_set};
use zen_rules::Rule;

fn main() {
    let dir = match std::env::args().nth(1) {
        Some(dir) => std::path::PathBuf::from(dir),
        None => {
            eprintln!("用法：dedup_scan <缓存目录>");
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

    let mut lines = 0usize;
    let mut parsed = 0usize;
    let mut parse_errors = 0usize;
    let mut map: HashMap<String, u32> = HashMap::new(); // 去重键 -> 来源集合 id

    for file in &files {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| file.display().to_string());
        let list_id = intern_filter_id(&name);
        let text = match std::fs::read_to_string(file) {
            Ok(text) => text,
            Err(e) => {
                eprintln!("跳过 {}: {e}", file.display());
                continue;
            }
        };
        for line in text.lines() {
            let trimmed = line.trim();
            lines += 1;
            if trimmed.is_empty() {
                continue;
            }
            let rule = match Rule::parse(trimmed, Some(&name)) {
                Ok(rule) => rule,
                Err(_) => {
                    parse_errors += 1;
                    continue;
                }
            };
            parsed += 1;
            let key = rule.dedup_key_text().to_string();
            match map.get_mut(&key) {
                Some(set_id) => *set_id = intern_union(*set_id, list_id),
                None => {
                    map.insert(key, intern_single(list_id));
                }
            }
        }
    }

    let unique = map.len();
    let dup_instances = parsed.saturating_sub(unique);
    let mut multi_source = 0usize;
    let mut max_sources = 0usize;
    let mut total_sources = 0usize;
    for set_id in map.values().copied() {
        if let Some(set) = source_set(set_id) {
            let n = set.len();
            total_sources += n;
            max_sources = max_sources.max(n);
            if n > 1 {
                multi_source += 1;
            }
        }
    }
    let avg_sources = if unique == 0 {
        0.0
    } else {
        total_sources as f64 / unique as f64
    };
    // §2.5.1 原型口径：每去重实例 417.1 字节（规则对象+树边摊销，实测得来）。
    let est_saved_mb = dup_instances as f64 * 417.1 / (1024.0 * 1024.0);

    println!("DIR {}", dir.display());
    println!("FILES {} LINES {} PARSED {} PARSE_ERRORS {}", files.len(), lines, parsed, parse_errors);
    println!(
        "UNIQUE {} DUP_INSTANCES {} MULTI_SOURCE {} MAX_SOURCES {} AVG_SOURCES {:.2}",
        unique, dup_instances, multi_source, max_sources, avg_sources
    );
    println!(
        "EST_SAVED_MB {:.2}  (417.1B/去重实例，§2.5.1 原型口径)",
        est_saved_mb
    );
}
