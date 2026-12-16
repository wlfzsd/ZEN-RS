// theme=engine-parity status=active date=2026-12-11
//! REVERSE128 双向全量对拍：**树查询结果** vs **逐条 glob 匹配**，用于证明树/索引改造
//! 没有让任何一条规则"该命中却没命中"。
//!
//! 移植自一次性探针 `测试临时\rules-audit-20261209-2348\probe\src\main.rs:510-541`
//! （原为 `REVERSE128` 输出），本测试是 `docs\ENGINE_CORE_DESIGN.md` Step 0 的附加动作：
//! 没有它，四步改造里"每步复跑 110M 对拍"是空话。
//!
//! 判据（两个方向都查）：
//! - `tree_missed`（树没返回、glob 命中）= **必须 0**，这是"漏拦"方向，硬失败；
//! - `tree_hit_but_glob_reject`（树返回、glob 不命中）= 保守方向超匹配，基线是 121 对 /
//!   **仅 1 条 distinct 规则**（A8 已修的 glob 误判，树是对的），断言 `distinct ≤ 1`。
//!
//! 运行（release；全量约 1 分钟量级，debug 会慢一个数量级）：
//! ```text
//! cargo test -p zen-rules --release --test reverse_parity -- --ignored --nocapture
//! ```
//! 输入（默认指向工作区语料，可用环境变量覆盖）：
//! - `ZEN_REVERSE_LISTS`：规则目录（默认 `<workspace>/测试临时/bigcfg-20261210-0407/data/filters`，枚举 `*`）
//! - `ZEN_REVERSE_URLS`：URL 清单（默认 `<workspace>/测试临时/wt_probe/internal/ruletree/testdata/urls.txt`）
//! - `ZEN_REVERSE_LIMIT`：只取前 N 条模式（冒烟用，默认 0＝全量）
//! - `ZEN_REVERSE_URL_LIMIT`：只取前 N 条 URL（默认 **128**＝原始 `REVERSE128` 口径，约 5.3e7 对；
//!   设 0 表示全量 33,303 条 → 约 1.4e10 对，勿在 CI 跑）
//!
//! ⚠ 后续步骤联动：Step ②(2.1) hostSplit 把 `||host^` 形态规则移出树后，本测试必须同步改为
//! "树 + host 表"两路取候选再对比（否则会把出树规则误报成 `tree_missed`）。改动点见
//! `docs\ENGINE_CORE_DESIGN.md` §9 的 2.1 条目。

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use zen_core::ruletree::TreeBuilder;
use zen_rules::parse::is_regexp_pattern;
use zen_rules::rule::{pattern_matches, Rule};

/// `crates\zen-rules` → 上三级 = 工作区根（`Zen上游代理插件`）。
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .canonicalize()
        .unwrap_or_else(|_| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("..")
                .to_path_buf()
        })
}

fn default_lists_dir() -> PathBuf {
    workspace_root().join("测试临时").join("bigcfg-20261210-0407").join("data").join("filters")
}

fn default_urls_file() -> PathBuf {
    workspace_root()
        .join("测试临时")
        .join("wt_probe")
        .join("internal")
        .join("ruletree")
        .join("testdata")
        .join("urls.txt")
}

fn env_path(key: &str, default: PathBuf) -> PathBuf {
    match std::env::var_os(key) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => default,
    }
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

/// 修饰符/元素隐藏/注释行：与生产 `FilterEngine::add_list_text` 的分流口径一致，不喂给树。
fn is_skippable(line: &str) -> bool {
    if line.is_empty() || line.starts_with('!') || line.starts_with('[') || line.starts_with('#') {
        return true;
    }
    // 元素隐藏 / scriptlet / 响应体修饰：含 `##` 或 `#@`/`#$`/`#?`/`#%` 分隔符。
    if line.contains("##") || line.contains("#@") || line.contains("#$") || line.contains("#?") || line.contains("#%") {
        return true;
    }
    false
}

/// 读目录下所有列表文件（按文件名排序保证确定性；非递归）。
fn read_list_files(dir: &Path) -> Vec<(PathBuf, Vec<String>)> {
    let mut files: Vec<PathBuf> = Vec::new();
    match std::fs::read_dir(dir) {
        Ok(rd) => {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_file() {
                    files.push(p);
                }
            }
        }
        Err(e) => panic!("无法读取规则目录 {}：{e}", dir.display()),
    }
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p)
                .unwrap_or_else(|e| panic!("读取 {} 失败：{e}", p.display()));
            (p, text.lines().map(|l| l.to_string()).collect())
        })
        .collect()
}

#[test]
#[ignore = "重型对拍（约 5e7 次 glob 匹配）；Step 0/每次树改造后手动跑，release 下约 1 分钟"]
fn reverse_parity() {
    let lists_dir = env_path("ZEN_REVERSE_LISTS", default_lists_dir());
    let urls_file = env_path("ZEN_REVERSE_URLS", default_urls_file());
    let pattern_limit = env_usize("ZEN_REVERSE_LIMIT", 0);
    // 原始 REVERSE128 口径＝128 个 URL（41.5 万模式 × 128 ≈ 5.3e7 对）。默认沿用，避免全量 3.3 万 URL
    // 把对拍放大到 1.4e10 对（数小时）。
    let url_limit = env_usize("ZEN_REVERSE_URL_LIMIT", 128);

    let files = read_list_files(&lists_dir);
    assert!(!files.is_empty(), "规则目录为空：{}", lists_dir.display());

    // 解析：保留全部可解析网络规则（含正则），树只收非空非正则模式。
    let mut rules: Vec<Rule> = Vec::new();
    let mut parsed_lines = 0usize;
    for (_path, lines) in &files {
        for line in lines {
            let line = line.trim_start_matches('\u{feff}').trim();
            if is_skippable(line) {
                continue;
            }
            parsed_lines += 1;
            if let Ok(rule) = Rule::parse(line, None) {
                rules.push(rule);
            }
        }
    }
    assert!(!rules.is_empty(), "没有解析出任何规则（目录 {}）", lists_dir.display());

    let mut tree: TreeBuilder<usize> = TreeBuilder::new();
    let mut tree_patterns = 0usize;
    let mut distinct_patterns: HashSet<&str> = HashSet::new();
    for (i, rule) in rules.iter().enumerate() {
        let p = rule.pattern();
        if p.is_empty() || is_regexp_pattern(p) {
            continue;
        }
        if pattern_limit > 0 && distinct_patterns.len() >= pattern_limit {
            break;
        }
        distinct_patterns.insert(p);
        tree.insert(p, i);
        tree_patterns += 1;
    }
    let tree = tree.freeze();

    let urls_text = std::fs::read_to_string(&urls_file)
        .unwrap_or_else(|e| panic!("读取 URL 清单 {} 失败：{e}", urls_file.display()));
    let mut urls: Vec<&str> = urls_text
        .lines()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .collect();
    if url_limit > 0 && urls.len() > url_limit {
        urls.truncate(url_limit);
    }
    assert!(!urls.is_empty(), "URL 清单为空：{}", urls_file.display());

    let mut pairs_checked = 0usize;
    let mut tree_missed = 0usize;
    let mut tree_hit_but_glob_reject = 0usize;
    let mut missed_samples: Vec<String> = Vec::new();
    let mut extra_rules: HashSet<&str> = HashSet::new();

    for url in &urls {
        let cand: HashSet<usize> = tree.get(url).into_iter().collect();
        for (i, rule) in rules.iter().enumerate() {
            let p = rule.pattern();
            if p.is_empty() || is_regexp_pattern(p) || !distinct_patterns.contains(p) {
                continue;
            }
            pairs_checked += 1;
            let in_tree = cand.contains(&i);
            let by_glob = pattern_matches(p, url);
            if !in_tree && by_glob {
                tree_missed += 1;
                if missed_samples.len() < 5 {
                    missed_samples.push(rule.raw().to_string());
                }
            } else if in_tree && !by_glob {
                tree_hit_but_glob_reject += 1;
                extra_rules.insert(rule.raw());
            }
        }
    }

    println!(
        "REVERSE_PARITY lists={} rules_parsed={} (lines_seen={}) tree_patterns={} urls={} \
         pairs_checked={} tree_missed={} tree_hit_but_glob_reject={} distinct_extra_rules={}",
        files.len(),
        rules.len(),
        parsed_lines,
        tree_patterns,
        urls.len(),
        pairs_checked,
        tree_missed,
        tree_hit_but_glob_reject,
        extra_rules.len()
    );
    for s in &missed_samples {
        println!("  MISSED sample: {s}");
    }

    // 硬判据：树漏 = 0（漏拦方向，任何一条都是缺陷）。
    assert_eq!(
        tree_missed, 0,
        "树漏 {tree_missed} 对（样本见上）：树查询比 glob 少的命中＝会漏拦，禁止合入"
    );
    // 保守方向：树比 glob 宽是"多拦"，基线仅 1 条 distinct 规则（A8 已知 glob 误判，树正确）。
    assert!(
        extra_rules.len() <= 1,
        "树独有规则 {} 条（基线 ≤1，A8 那条已知误判）：新增的树比 glob 宽会多拦，先核对再放行",
        extra_rules.len()
    );
}
