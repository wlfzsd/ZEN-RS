//! 前缀树遍历计数探针（只读数数：不写方案、不做性能结论、不改匹配语义）。
//!
//! 口径：装载真实规则目录 → 与生产同序冻结（`compact` → `apply_badfilters` -->
//! `dedup`）→ 对 `urls.txt` 里**全部** URL 按生产同序走 `Tree::get`
//! （内部即三棵根的多起点 `traverse_prefix`），读取 zen-core `ruletree::probe`
//! 的五个确定性计数器。
//!
//! 运行：`cargo test -p zen-rules --test tree_probe -- --nocapture`
//! （`tree-probe` feature 由本 crate 的 dev-dependencies 打开，默认构建不含。）
//!
//! 输出口径（全部是本次运行内的累计值，与墙钟/机器无关 ⇒ 可复跑逐字比对）：
//! - `VISITS_PER_REQ`  节点访问数 / URL 数
//! - `DEPTH_MAX`       `traverse_prefix` 最大递归深度
//! - `LIT_CMPS` / `LIT_BYTES` / `LIT_AVG_LEN`  字面量比较次数 / 字节数 / 字节每次
//! - `EDGE_CMPS`       边查找比较次数
//! - `ADDR_SPAN_MINMAX` 地址跨度**只输出可复跑的判定** `span_gt_tree_node_bytes`
//!   （采样节点最大/最小地址之差 > (节点数+1)×节点大小；+1 是索引表末尾哨兵），不输出原始地址：实测两次
//!   运行的（最小,最大）为 `0x0/0xd300630` 与 `0x0/0x1ec63950` —— Windows 堆段
//!   随机放置导致绝对地址每次不同（树结构与其余计数完全相同），连"最小地址是否
//!   等于主根"都会翻转（实测 true/false 各出现过），原始值无法满足"两次运行逐字
//!   相同"判据；但"跨度 ≫ 节点连续化下限"四次运行全部成立。
//! - `COUNT_URLS`      参与遍历的 URL 条数
//!
//! 旁证行（同样确定性）：`LISTS` / `LINES_SEEN` / `RULE_COUNT` / `TREE_NODES` /
//! `HITS_TOTAL` / `ADDR_SAMPLE_N`。

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;

use zen_core::ruletree::probe;
use zen_rules::NetworkRules;

// ---------------------------------------------------------------------------
// 语料路径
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

/// 规则目录探测顺序（派单指定）：`E:\zen-accept\realcfg-20261010-0407` →
/// 工作区 `测试临时\bigcfg-20261210-0407` → `E:\zen-accept\*\data\filters` 里
/// 任意一份含 `urls.txt` 的。`ZEN_TREE_LISTS` 可覆盖。
fn resolve_lists_dir() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os("ZEN_TREE_LISTS") {
        if !value.is_empty() {
            return Some(PathBuf::from(value));
        }
    }
    let accept = PathBuf::from(r"E:\zen-accept\realcfg-20261010-0407\data\filters");
    if accept.is_dir() {
        return Some(accept);
    }
    let bigcfg = workspace_root()
        .join("测试临时")
        .join("bigcfg-20261210-0407")
        .join("data")
        .join("filters");
    if bigcfg.is_dir() {
        return Some(bigcfg);
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(r"E:\zen-accept") {
        for entry in entries.flatten() {
            let candidate = entry.path().join("data").join("filters");
            if candidate.join("urls.txt").is_file() {
                candidates.push(candidate);
            }
        }
    }
    candidates.sort();
    candidates.into_iter().next()
}

/// URL 清单：`ZEN_TREE_URLS` > 规则目录自带 `urls.txt` > 工作区
/// `测试临时\wt_probe\internal\ruletree\testdata\urls.txt`（与 `reverse_parity.rs` 同一份）。
fn urls_file(lists_dir: &Path) -> PathBuf {
    if let Some(value) = std::env::var_os("ZEN_TREE_URLS") {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    let in_dir = lists_dir.join("urls.txt");
    if in_dir.is_file() {
        return in_dir;
    }
    workspace_root()
        .join("测试临时")
        .join("wt_probe")
        .join("internal")
        .join("ruletree")
        .join("testdata")
        .join("urls.txt")
}

// ---------------------------------------------------------------------------
// 装载口径（与 `mem_budget_probe.rs` / `reverse_parity.rs` / 生产分流一致）
// ---------------------------------------------------------------------------
/// 空行 / 注释 / 列表头 / 元素隐藏与脚本注入（`##`、`#@`、`#$`、`#?`、`#%`）
/// 不喂给树：依据 `crates/zen-filter/src/engine.rs:473-490` 的分流。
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

fn collect_cache_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("读不到规则目录 {}：{error}", dir.display()));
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

// ---------------------------------------------------------------------------
// 探针
// ---------------------------------------------------------------------------
#[test]
#[ignore = "需外部规则语料（ZEN_TREE_LISTS / E:\\zen-accept\\realcfg-* / 测试临时\\bigcfg-*）：\
            干净导出树必然无绿（v33 残留 R1 实测 panic 于本文件 L147）；\
            手动跑 `cargo test -p zen-rules --test tree_probe -- --ignored --nocapture`，debug 约 52s"]
fn tree_traverse_counts() {
    let lists_dir = resolve_lists_dir().unwrap_or_else(|| {
        panic!(
            "找不到规则目录：ZEN_TREE_LISTS / E:\\zen-accept\\realcfg-20261010-0407 / \
             测试临时\\bigcfg-20261210-0407 均不可用"
        )
    });
    let files = collect_cache_files(&lists_dir);
    assert!(
        !files.is_empty(),
        "规则目录里没有 *.cache.txt：{}",
        lists_dir.display()
    );

    // ---- 1) 装载：与生产同序（parse → compact → badfilter → dedup=冻结点）----
    let rules = NetworkRules::new();
    let mut lines_seen = 0usize;
    for path in &files {
        let name = list_name(path);
        let bytes = std::fs::read(path)
            .unwrap_or_else(|error| panic!("读取 {} 失败：{error}", path.display()));
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            let line = line.trim_start_matches('\u{feff}').trim();
            if is_skippable(line) {
                continue;
            }
            lines_seen += 1;
            // 解析错误由生产链路上层计数；本探针只测已入树的模式。
            let _ = rules.parse_rule(line, Some(&name));
        }
    }
    rules.compact();
    rules.apply_badfilters();
    rules.dedup();

    let rule_count = rules.rule_count();
    assert!(rule_count > 0, "冻结后 rule_count=0，装载链没生效");
    let store = rules
        .frozen_primary_store()
        .expect("dedup() 之后冻结主存储不可用");
    let tree = store.tree();
    // arena 化后节点数由冻结期算好、O(1) 取；不再持有 `Node` 根（store.tree_root 已无意义）。
    let tree_nodes = tree.node_count();

    // ---- 2) URL 清单（全量，不截断）----
    let urls_path = urls_file(&lists_dir);
    let urls_text = std::fs::read_to_string(&urls_path)
        .unwrap_or_else(|error| panic!("读取 URL 清单 {} 失败：{error}", urls_path.display()));
    let urls: Vec<&str> = urls_text
        .lines()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .collect();
    assert!(!urls.is_empty(), "URL 清单为空：{}", urls_path.display());

    // ---- 3) 只统计纯遍历（装载期的边查找不算）----
    probe::ON.store(false, Relaxed);
    probe::reset();
    probe::ON.store(true, Relaxed);
    let mut hits_total = 0usize;
    for url in &urls {
        // 生产同序：`FrozenRuleStore::fill_tree_and_regexp` 调的就是 `self.tree.get(url)`；
        // 本行只驱动树段，正则段不参与（计数器只覆盖 traverse_prefix/edge_index）。
        hits_total += tree.get(url).len();
    }
    probe::ON.store(false, Relaxed);

    let visits = probe::VISITS.load(Relaxed);
    let depth_max = probe::DEPTH_MAX.load(Relaxed);
    let lit_cmps = probe::LIT_CMPS.load(Relaxed);
    let lit_bytes = probe::LIT_BYTES.load(Relaxed);
    let edge_cmps = probe::EDGE_CMPS.load(Relaxed);

    // ---- 4) 节点表地址分布（arena 化后节点在定宽 SoA 表里，不再是逐节点 Box）----
    // 原始地址受 ASLR 影响，只打印可复跑判定：节点表跨度是否超过"节点结构字节数"。
    let (addr_lo, addr_hi) = tree.node_table_span().unwrap_or((0, 0));
    let sampled = if addr_hi > addr_lo { tree_nodes } else { 0 };
    let node_size = zen_core::ruletree::ARENA_NODE_BYTES;
    let edge_size = zen_core::ruletree::ARENA_EDGE_BYTES;
    // 三张节点索引表各带 1 个末尾哨兵 ⇒ 行数 = 节点数+1。
    let tree_node_bytes = node_size * (tree_nodes + 1);
    let span_gt_tree_node_bytes = addr_hi.saturating_sub(addr_lo) > tree_node_bytes;

    // ---- 5) 打印（顺序与格式固定，供两次运行逐字比对）----
    println!("LISTS={}", files.len());
    println!("LINES_SEEN={lines_seen}");
    println!("RULE_COUNT={rule_count}");
    println!("TREE_NODES={tree_nodes}");
    println!("COUNT_URLS={}", urls.len());
    println!("VISITS_PER_REQ={:.6}", visits as f64 / urls.len() as f64);
    println!("DEPTH_MAX={depth_max}");
    println!("LIT_CMPS={lit_cmps}");
    println!("LIT_BYTES={lit_bytes}");
    println!(
        "LIT_AVG_LEN={:.6}",
        if lit_cmps == 0 {
            0.0
        } else {
            lit_bytes as f64 / lit_cmps as f64
        }
    );
    println!("EDGE_CMPS={edge_cmps}");
    println!("HITS_TOTAL={hits_total}");
    println!("NODE_SIZE={node_size}");
    println!("EDGE_SIZE={edge_size}");
    println!("TREE_NODE_BYTES={tree_node_bytes}");
    println!("ADDR_SAMPLE_N={sampled}");
    println!(
        "ADDR_SPAN_MINMAX=ASLR_DEPENDENT;span_gt_tree_node_bytes={span_gt_tree_node_bytes}"
    );
}
