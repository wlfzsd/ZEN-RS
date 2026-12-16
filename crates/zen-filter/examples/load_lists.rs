//! 用**真实过滤列表**验证装载链路：解析计数、耗时、去重后规则数。
//!
//! 用法（PowerShell）：
//! ```text
//! build.ps1 run -p zen-filter --features real-rules --example load_lists -- "E:\zen-smoke\<时间戳>\data\filters"
//! ```
//! 参数可以是文件，也可以是目录（取目录下所有 `*.cache.txt` / `*.txt`）。
//! 输出最后一行固定为 `RESULT files=<n> rules=<n> exceptions=<n> cosmetic=<n> skipped=<n> parse_errors=<n> final_rules=<n> ms=<n>`，
//! 便于脚本核对。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use zen_filter::rules_backend::ZenRulesBackend;
use zen_filter::FilterEngine;

fn collect_files(args: &[String]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for arg in args {
        let path = Path::new(arg);
        if path.is_dir() {
            let entries = match std::fs::read_dir(path) {
                Ok(entries) => entries,
                Err(err) => {
                    eprintln!("跳过目录 {arg}：{err}");
                    continue;
                }
            };
            for entry in entries.flatten() {
                let p = entry.path();
                let is_list = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.ends_with(".cache.txt") || n.ends_with(".txt"))
                    .unwrap_or(false);
                if p.is_file() && is_list {
                    files.push(p);
                }
            }
        } else if path.is_file() {
            files.push(path.to_path_buf());
        } else {
            eprintln!("跳过不存在的路径：{arg}");
        }
    }
    files.sort();
    files
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("用法：load_lists <列表文件或目录>…");
        std::process::exit(2);
    }

    let files = collect_files(&args);
    if files.is_empty() {
        eprintln!("没有可装载的列表文件");
        std::process::exit(2);
    }

    let rules = Arc::new(zen_rules::NetworkRules::new());
    let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(rules)));

    let mut total_rules = 0usize;
    let mut total_exceptions = 0usize;
    let mut total_cosmetic = 0usize;
    let mut total_skipped = 0usize;
    let mut total_errors = 0usize;
    let mut total_bytes = 0usize;
    let started = Instant::now();

    for file in &files {
        let bytes = match std::fs::read(file) {
            Ok(bytes) => bytes,
            Err(err) => {
                eprintln!("读取失败 {}：{err}", file.display());
                continue;
            }
        };
        let name = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("<unknown>")
            .to_string();
        // 先绑定 Cow 再取 &str：直接写成 strip_bom(&String::from_utf8_lossy(..))
        // 会让临时值在语句结束时被丢弃（E0716）。
        let decoded = String::from_utf8_lossy(&bytes);
        let text = zen_core::strip_bom(&decoded);
        let t0 = Instant::now();
        let counts = engine.add_list_text(text, &name, false);
        let elapsed = t0.elapsed().as_millis();
        total_bytes += bytes.len();
        total_rules += counts.rules;
        total_exceptions += counts.exceptions;
        total_cosmetic += counts.cosmetic;
        total_skipped += counts.skipped;
        total_errors += counts.parse_error_count;
        println!(
            "{:<28} bytes={:<9} rules={:<7} exceptions={:<6} cosmetic={:<7} skipped={:<4} parse_errors={:<5} ms={}",
            name,
            bytes.len(),
            counts.rules,
            counts.exceptions,
            counts.cosmetic,
            counts.skipped,
            counts.parse_error_count,
            elapsed
        );
    }

    let finalize_started = Instant::now();
    engine.finalize();
    let finalize_ms = finalize_started.elapsed().as_millis();
    let final_rules = engine.backend().rule_count();
    let total_ms = started.elapsed().as_millis();

    println!(
        "finalize: ms={finalize_ms} final_rules={final_rules} duplicate_or_badfilter_dropped={}",
        total_rules.saturating_sub(final_rules)
    );
    // 解析失败样本：用来判断"还缺哪些修饰符"，避免只看计数看不出类型。
    let samples = engine.parse_error_samples();
    if !samples.is_empty() {
        println!("parse_error_samples (最多每列表 3 条):");
        for sample in &samples {
            println!("  - {sample}");
        }
    }
    // 按错误类型聚合：只看总计数看不出"还缺哪种能力"，聚合后才能定优先级。
    let mut kinds: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for sample in &samples {
        let Some((_, message)) = sample.rsplit_once("-> ") else {
            continue;
        };
        let kind = if let Some(rest) = message.split_once("unknown modifier \"").map(|(_, r)| r) {
            format!("unknown modifier \"{}\"", rest.trim_end_matches('"'))
        } else if message.contains("found dangerous character") {
            let ch = message
                .rsplit_once("found dangerous character '")
                .and_then(|(_, r)| r.split_once('\''))
                .map(|(c, _)| c.to_string())
                .unwrap_or_else(|| "?".to_string());
            format!("cosmetic selector: dangerous character '{ch}'")
        } else if message.contains("invalid redirect") || message.contains("redirect") {
            "redirect modifier".to_string()
        } else {
            message.chars().take(48).collect::<String>()
        };
        *kinds.entry(kind).or_default() += 1;
    }
    if !kinds.is_empty() {
        println!("parse_error_kinds (按样本聚类，非全量计数):");
        for (kind, count) in &kinds {
            println!("  [{count}] {kind}");
        }
    }
    println!(
        "RESULT files={} rules={} exceptions={} cosmetic={} skipped={} parse_errors={} final_rules={} ms={}",
        files.len(),
        total_rules,
        total_exceptions,
        total_cosmetic,
        total_skipped,
        total_errors,
        final_rules,
        total_ms
    );
    println!("总字节数={total_bytes}");
}
