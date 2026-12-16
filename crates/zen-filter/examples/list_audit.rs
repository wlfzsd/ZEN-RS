//! 清单审计：把本地缓存的过滤列表逐行灌进真实解析链，按失败原因分组计数。
//!
//! 为什么要有这个工具：运行时日志只保留 20 条样本（`finish_load` 的抑制机制），
//! 看不出"到底哪些修饰符/语法没实现、各多少条"。移植项目的核心验收项之一就是
//! "源码逻辑是否都实现了"，需要一份**可复跑的数量清单**，而不是凭日志抽样下结论。
//!
//! 用法（缓存目录默认取本机 Zen 的 filters 目录）：
//! ```text
//! cargo run -p zen-filter --example list_audit -- "%LOCALAPPDATA%\Zen\filters"
//! ```
//! 输出：总行数 / 解析失败数 / 失败原因分组（前 40 组，每组带一条真实样本）。
//! 退出码：0 表示完成（不代表 0 失败），1 表示目录读不到。

use std::collections::HashMap;
use std::sync::Arc;

use zen_filter::{FilterEngine, RuleLineOutcome, RulesBackend, ZenRulesBackend};

fn main() {
    let default_dir = std::env::var_os("LOCALAPPDATA")
        .map(|p| {
            std::path::PathBuf::from(p)
                .join("Zen")
                .join("filters")
                .to_string_lossy()
                .into_owned()
        })
        .unwrap_or_else(|| "filters".to_string());
    let dir = std::env::args().nth(1).unwrap_or(default_dir);
    let backend = Arc::new(ZenRulesBackend::new(Arc::new(zen_rules::NetworkRules::new())));
    let engine = FilterEngine::new(backend.clone());

    let entries = match std::fs::read_dir(&dir) {
        Ok(iter) => iter,
        Err(e) => {
            eprintln!("读不到目录 {dir}: {e}");
            std::process::exit(1);
        }
    };
    let mut files: Vec<_> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .map(|ext| ext.eq_ignore_ascii_case("txt"))
                .unwrap_or(false)
        })
        .collect();
    files.sort();

    let mut total = 0usize;
    let mut failed = 0usize;
    let mut groups: HashMap<String, (usize, String)> = HashMap::new();

    for path in &files {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) => {
                eprintln!("跳过 {}: {e}", path.display());
                continue;
            }
        };
        // 走真实装载路径的预处理：`scan_stream` 会按 `!#if` 条件块过滤、丢掉注释/列表头
        // 并解析 `!#include`；直接 `text.lines()` 会把 `! Good: example.org###rek`
        // 这种注释当成元素隐藏规则报错（审计结果里曾因此多出 20 条假失败）。
        let scan = zen_filter::scan_stream(&text, None);
        for kept in &scan.kept {
            let line = kept.text.trim();
            if line.is_empty() {
                continue;
            }
            total += 1;
            let (outcome, _counts) = engine.add_rule_line(line, "audit", true);
            if !matches!(outcome, RuleLineOutcome::ParseError) {
                continue;
            }
            failed += 1;
            // 引擎内部把错误文本记进了私有日志；这里再用同一后端复算一次拿原因。
            let reason = match backend.parse_rule(line, Some("audit")) {
                Err(e) => normalize(&e.to_string()),
                Ok(_) => "cosmetic_parse_error".to_string(),
            };
            let entry = groups.entry(reason).or_insert((0, line.to_string()));
            entry.0 += 1;
        }
    }

    println!(
        "files={} lines={} parse_errors={}",
        files.len(),
        total,
        failed
    );
    let mut list: Vec<_> = groups.into_iter().collect();
    list.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| a.0.cmp(&b.0)));
    for (reason, (count, sample)) in list.into_iter().take(40) {
        println!("{count:6}  {reason}\n        样本: {}", truncate(&sample, 150));
    }
}

/// 把具体规则文本从错误里剥掉，只留"原因"，便于分组。
fn normalize(message: &str) -> String {
    if let Some(pos) = message.find("unknown modifier") {
        // 只保留修饰符**名字**（`stealth=referrer|webrtc` 与 `stealth=ip` 应归一组），
        // 否则同一个未实现修饰符会被拆成几十组，看不出规模。
        let tail = message[pos + "unknown modifier".len()..].trim();
        let tail = tail.trim_start_matches('"').trim_start_matches('$');
        let name: String = tail
            .chars()
            .take_while(|ch| *ch != '=' && *ch != '"' && *ch != ' ')
            .collect();
        return format!("unknown_modifier: {name}");
    }
    let lower = message.to_ascii_lowercase();
    if lower.contains("regex parse error") || lower.contains("compile regex") {
        return "regex_incompat（RE2 不支持该正则方言）".to_string();
    }
    if lower.contains("invalid redirect") || lower.contains("unknown ubo/adguard resource") {
        return "redirect_resource_unknown".to_string();
    }
    truncate(message, 110)
}

fn truncate(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (index, ch) in text.chars().enumerate() {
        if index >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}
