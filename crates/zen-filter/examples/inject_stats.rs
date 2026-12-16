//! theme=diagnostics status=active date=2026-12-09
//! 元素隐藏 / scriptlet 注入能力的真实语料统计（可复跑）。
//!
//! 用法：
//! ```text
//! build.ps1 run --release -p zen-filter --example inject_stats -- "<file-or-dir>" ["trusted=<file-or-dir>"] ...
//! ```
//! 每个位置参数可以是 `*.cache.txt` 文件或目录（目录展开为其中所有 `.cache.txt`）；
//! 前缀 `trusted=` 表示该文件来自受信列表——`#$#` / `#%#` 只有受信列表才被资产引擎接受。
//! 规则行先过 [`zen_filter::scan_stream`]（生产装载同一条预处理：`!#if` 条件块、
//! `!#include`、注释/列表头），保证统计与真实装载看到的是同一批行。
//!
//! 统计口径：
//! * `INJECTABLE before` = 任务书描述的旧能力：常规 `##`/`#@#` 元素隐藏 + 纯 Rust 10 个 scriptlet；
//! * `INJECTABLE after` = 现网外部资产能力：cosmetic + extended（`#?#`/`#$?#`）+ Go bundle 26 个 scriptlet。
//!
//! 输出每行 `KEY value`，便于脚本化取数；退出码 0=完成（不代表 0 解析失败），2=参数/IO 错误。

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use zen_filter::{
    is_bundle_scriptlet, is_scriptlet_rule, is_supported, parse_scriptlet_rule, scan_stream,
    split_cosmetic_rule, AddRuleOutcome, CosmeticInjector, CosmeticKind, BUNDLE_SCRIPTLET_NAMES,
    SUPPORTED_SCRIPTLETS,
};

/// 一个待统计的缓存文件与它是否来自受信列表。
struct Input {
    trusted: bool,
    path: PathBuf,
}

fn main() {
    let mut inputs: Vec<Input> = Vec::new();
    for arg in std::env::args().skip(1) {
        let (trusted, raw) = match arg.strip_prefix("trusted=") {
            Some(rest) => (true, rest),
            None => (false, arg.as_str()),
        };
        let path = Path::new(raw);
        if path.is_dir() {
            let entries = match std::fs::read_dir(path) {
                Ok(entries) => entries,
                Err(e) => {
                    eprintln!("读不到目录 {}: {e}", path.display());
                    std::process::exit(2);
                }
            };
            let mut files: Vec<PathBuf> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|p| {
                    p.extension()
                        .map(|ext| ext.eq_ignore_ascii_case("txt"))
                        .unwrap_or(false)
                })
                .collect();
            files.sort();
            for file in files {
                inputs.push(Input { trusted, path: file });
            }
        } else {
            inputs.push(Input {
                trusted,
                path: path.to_path_buf(),
            });
        }
    }
    if inputs.is_empty() {
        eprintln!(
            "用法: inject_stats <file-or-dir> [trusted=<file-or-dir>] ...\n\
             例: inject_stats \"%LOCALAPPDATA%\\Zen\\filters\\abc.cache.txt\""
        );
        std::process::exit(2);
    }

    let injector = CosmeticInjector::new();
    let mut lines_kept = 0usize;
    let mut markers: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut cosmetic_primary = 0usize;
    let mut cosmetic_exception = 0usize;
    let mut extended_primary = 0usize;
    let mut extended_exception = 0usize;
    let mut css_primary = 0usize;
    let mut js_primary = 0usize;
    let mut unsupported = 0usize;
    let mut errors = 0usize;
    let mut legacy_cosmetic_primary = 0usize;

    let mut sc_rules = 0usize;
    let mut sc_primary = 0usize;
    let mut sc_exception = 0usize;
    let mut sc_parse_errors = 0usize;
    let mut sc_bundle_supported_primary = 0usize;
    let mut sc_bundle_unknown_primary = 0usize;
    let mut sc_bundle_unknown_rules = 0usize;
    let mut sc_pure_supported_primary = 0usize;
    let mut sc_names: BTreeSet<String> = BTreeSet::new();
    let mut sc_unknown_names: BTreeSet<String> = BTreeSet::new();

    // 按标记统计"实际路由"：cosmetic=普通 display:none 桶，extended=extendedcss 资产桶，
    // exception=例外条数（不参与可注入计数，只用于核对）。
    let mut routed: BTreeMap<&'static str, [usize; 3]> = BTreeMap::new();
    let mut unknown_name_counts: BTreeMap<String, usize> = BTreeMap::new();

    for input in &inputs {
        let text = match std::fs::read_to_string(&input.path) {
            Ok(text) => text,
            Err(e) => {
                eprintln!("跳过 {}: {e}", input.path.display());
                continue;
            }
        };
        let scan = scan_stream(&text, None);
        for kept in &scan.kept {
            let line = kept.text.trim();
            if line.is_empty() {
                continue;
            }
            lines_kept += 1;

            // scriptlet 规则先单独统计名字覆盖（add_rule 对它们返回 Primary，不能混进 cosmetic）。
            if is_scriptlet_rule(line) {
                sc_rules += 1;
                match parse_scriptlet_rule(line) {
                    Some(Ok(parsed)) => {
                        if parsed.exception {
                            sc_exception += 1;
                        } else {
                            sc_primary += 1;
                        }
                        if let Some(name) = parsed.args.first() {
                            sc_names.insert(name.clone());
                            let bundle_ok = is_bundle_scriptlet(name);
                            if !bundle_ok {
                                sc_bundle_unknown_rules += 1;
                                sc_unknown_names.insert(name.clone());
                                *unknown_name_counts.entry(name.clone()).or_insert(0) += 1;
                                if !parsed.exception {
                                    sc_bundle_unknown_primary += 1;
                                }
                            } else if !parsed.exception {
                                sc_bundle_supported_primary += 1;
                            }
                            if !parsed.exception && is_supported(name) {
                                sc_pure_supported_primary += 1;
                            }
                        }
                    }
                    Some(Err(_)) | None => sc_parse_errors += 1,
                }
                if let Err(e) = injector.add_rule(line, input.trusted) {
                    let _ = e;
                    errors += 1;
                }
                continue;
            }

            let Some((kind, marker, _host, body)) = split_cosmetic_rule(line) else {
                // 不是元素隐藏语法：交给网络规则解析器（本统计不关心）。
                let _ = injector.add_rule(line, input.trusted);
                continue;
            };
            *markers.entry(marker).or_insert(0) += 1;
            let has_ext = zen_filter::has_extended_pseudo_class(body);
            let routed_extended = matches!(
                kind,
                CosmeticKind::ExtendedInjectionPrimary | CosmeticKind::ExtendedInjectionException
            ) || (matches!(
                kind,
                CosmeticKind::Primary
                    | CosmeticKind::Exception
                    | CosmeticKind::ExtendedPrimary
                    | CosmeticKind::ExtendedException
            ) && has_ext);
            let slot = routed.entry(marker).or_insert([0, 0, 0]);
            if matches!(
                kind,
                CosmeticKind::Exception
                    | CosmeticKind::ExtendedException
                    | CosmeticKind::ExtendedInjectionException
                    | CosmeticKind::CssInjectionException
                    | CosmeticKind::JsException
            ) {
                slot[2] += 1;
            } else if routed_extended {
                slot[1] += 1;
            } else {
                slot[0] += 1;
            }
            let outcome = injector.add_rule(line, input.trusted);
            match outcome {
                Ok(AddRuleOutcome::Primary) => {
                    cosmetic_primary += 1;
                    // 旧能力只覆盖常规 `##`（不含扩展伪类，也不含 `#?#`）。
                    if matches!(kind, CosmeticKind::Primary) && !has_ext {
                        legacy_cosmetic_primary += 1;
                    }
                }
                Ok(AddRuleOutcome::Exception) => cosmetic_exception += 1,
                Ok(AddRuleOutcome::ExtendedCss) => match kind {
                    CosmeticKind::ExtendedPrimary
                    | CosmeticKind::ExtendedInjectionPrimary
                    | CosmeticKind::CssInjectionPrimary
                    | CosmeticKind::JsPrimary => {
                        if matches!(kind, CosmeticKind::CssInjectionPrimary) {
                            css_primary += 1;
                        } else if matches!(kind, CosmeticKind::JsPrimary) {
                            js_primary += 1;
                        } else {
                            extended_primary += 1;
                        }
                    }
                    CosmeticKind::ExtendedException
                    | CosmeticKind::ExtendedInjectionException
                    | CosmeticKind::CssInjectionException
                    | CosmeticKind::JsException => extended_exception += 1,
                    // 规则体带扩展伪类的 `##` 主规则走 extended 资产；例外单列。
                    CosmeticKind::Primary => extended_primary += 1,
                    CosmeticKind::Exception => extended_exception += 1,
                },
                Ok(AddRuleOutcome::RecognizedUnsupported) => unsupported += 1,
                Ok(AddRuleOutcome::Unsupported) => unsupported += 1,
                Err(_) => errors += 1,
            }
        }
    }

    let before = legacy_cosmetic_primary + sc_pure_supported_primary;
    let after = cosmetic_primary + extended_primary + sc_bundle_supported_primary;

    println!("FILES {}", inputs.len());
    println!("LINES {}", lines_kept);
    for marker in ["##", "#@#", "#?#", "#@?#", "#$?#", "#@$?#", "#$#", "#@$#", "#%#", "#@%#"] {
        println!(
            "MARKER {marker} {}",
            markers.get(marker).copied().unwrap_or(0)
        );
    }
    let hash_marker_total = markers.get("#?#").copied().unwrap_or(0)
        + markers.get("#@?#").copied().unwrap_or(0);
    let dollar_marker_total = markers.get("#$?#").copied().unwrap_or(0)
        + markers.get("#@$?#").copied().unwrap_or(0);
    println!("HASH_MARKER_TOTAL {hash_marker_total}");
    println!("DOLLAR_HASH_MARKER_TOTAL {dollar_marker_total}");
    println!(
        "OUTCOMES cosmetic_primary={cosmetic_primary} cosmetic_exception={cosmetic_exception} \
         extended_primary={extended_primary} extended_exception={extended_exception} \
         css_primary={css_primary} js_primary={js_primary} unsupported={unsupported} errors={errors}"
    );
    println!(
        "SCRIPTLET rules={sc_rules} primary={sc_primary} exception={sc_exception} \
         parse_errors={sc_parse_errors} distinct_names={} bundle_supported_primary={sc_bundle_supported_primary} \
         bundle_unknown_primary={sc_bundle_unknown_primary} bundle_unknown_rules={sc_bundle_unknown_rules} \
         pure_rust_supported_primary={sc_pure_supported_primary}",
        sc_names.len()
    );
    println!(
        "REGISTRY bundle_names={} pure_rust_names={}",
        BUNDLE_SCRIPTLET_NAMES.len(),
        SUPPORTED_SCRIPTLETS.len()
    );
    println!("INJECTABLE before={before} after={after} delta={}", after.saturating_sub(before));
    println!(
        "INJECTOR cosmetic_rules={} extended_rules={} scriptlet_rules={} unknown_scriptlet_rules={} unknown_scriptlet_names={}",
        injector.cosmetic_rule_count(),
        injector.extended_rule_count(),
        injector.scriptlet_rule_count(),
        injector.unknown_scriptlet_rule_count(),
        injector.unknown_scriptlet_names().len()
    );
    println!("UNKNOWN_SCRIPTLET_NAMES {}", sc_unknown_names.len());
    let mut unknown_sorted: Vec<(&String, &usize)> = unknown_name_counts.iter().collect();
    unknown_sorted.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    for (name, count) in unknown_sorted.iter().take(80) {
        println!("UNKNOWN_SCRIPTLET {name} {count}");
    }
    for marker in ["##", "#@#", "#?#", "#@?#", "#$?#", "#$#", "#%#"] {
        if let Some([cosmetic, extended, exception]) = routed.get(marker) {
            println!(
                "ROUTED marker={marker} cosmetic={cosmetic} extended={extended} exception={exception}"
            );
        }
    }
}
