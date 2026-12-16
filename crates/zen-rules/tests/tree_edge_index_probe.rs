// theme=rules status=active date=2026-12-11
//! 边查找诊断探针（只读测量）：扇出分布 + 边比较的来源分桶。
//!
//! 用途：给「把边查找改成 O(1) 索引」定方案——先回答两个问题：
//! 1) 树的**静态扇出分布**（多少节点扇出 1/2/3/…/25+），据此算索引结构的内存增量；
//! 2) `EDGE_CMPS` 的**动态来源**（按 label 类别 × 扇出分桶），据此算各方案能拿掉多少比较。
//!
//! 口径与 `tree_probe.rs` 完全一致（同装载链、同顺序、同 URL 清单、只统计查询期），
//! 只是把计数拆到分桶。运行：
//! `cargo test -p zen-rules --release --test tree_edge_index_probe -- --ignored --nocapture --test-threads=1`

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;

use zen_core::ruletree::{probe, Data};
use zen_rules::NetworkRules;

// ---------------------------------------------------------------------------
// 语料路径（与 tree_probe.rs 同口径）
// ---------------------------------------------------------------------------
fn workspace_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest
        .ancestors()
        .nth(3)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| manifest.to_path_buf())
}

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
    None
}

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
// 静态扇出分布
// ---------------------------------------------------------------------------
struct Walk {
    hist: [u64; 300],
    nodes: u64,
    edges: u64,
    prefix_bytes: u64,
}

impl Default for Walk {
    fn default() -> Self {
        Self {
            hist: [0; 300],
            nodes: 0,
            edges: 0,
            prefix_bytes: 0,
        }
    }
}

/// 走一遍冻结态 arena（BFS/DFS 都行，这里用显式栈，避免 130 万节点递归爆栈）。
///
/// arena 化后节点不再是 `Node` 指针：从 `root_ids` 出发，用 `node_fanout` /
/// `node_child_ids` / `node_prefix_len` 定位，统计口径与旧 `walk_node` 逐项相同。
fn walk_arena<T: Data>(tree: &zen_core::ruletree::Tree<T>, out: &mut Walk) {
    let mut stack: Vec<u32> = tree.root_ids().to_vec();
    while let Some(id) = stack.pop() {
        out.nodes += 1;
        let fanout = tree.node_fanout(id);
        out.edges += fanout as u64;
        out.prefix_bytes += tree.node_prefix_len(id) as u64;
        out.hist[fanout.min(out.hist.len() - 1)] += 1;
        stack.extend(tree.node_child_ids(id));
    }
}

#[test]
#[ignore = "重型诊断（装载 92 万条规则 + 全 URL 遍历，release 约 55 秒）；树改造前后手动跑"]
fn tree_edge_index_diagnosis() {
    let lists_dir = resolve_lists_dir().expect("找不到规则目录（ZEN_TREE_LISTS 可覆盖）");
    let files = collect_cache_files(&lists_dir);
    assert!(!files.is_empty(), "规则目录里没有 *.cache.txt");

    // ---- 1) 装载（与生产同序）----
    let rules = NetworkRules::new();
    for path in &files {
        let name = list_name(path);
        let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("读取失败：{error}"));
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            let line = line.trim_start_matches('\u{feff}').trim();
            if is_skippable(line) {
                continue;
            }
            let _ = rules.parse_rule(line, Some(&name));
        }
    }
    rules.compact();
    rules.apply_badfilters();
    rules.dedup();

    let store = rules.frozen_primary_store().expect("冻结主存储不可用");
    let tree = store.tree();
    let tree_stats = store.tree_stats();

    // ---- 2) 静态扇出分布（三棵根合计）----
    let mut walk = Walk::default();
    walk_arena(tree, &mut walk);
    let node_size = zen_core::ruletree::ARENA_NODE_BYTES;
    let edge_size = zen_core::ruletree::ARENA_EDGE_BYTES;
    println!("TREE_NODES_STATS={}", tree_stats.nodes);
    println!("TREE_NODES_WALK={}", walk.nodes);
    println!("TREE_EDGES_WALK={}", walk.edges);
    println!("NODE_SIZE={node_size}");
    println!("EDGE_SIZE={edge_size}");
    println!(
        "ARENA_BYTES_WALK={}",
        walk.nodes as usize * node_size
            + walk.edges as usize * edge_size
            + walk.prefix_bytes as usize
    );
    println!("PREFIX_BYTES_WALK={}", walk.prefix_bytes);

    let bucket_edges: [(usize, usize, &str); 8] = [
        (0, 0, "0"),
        (1, 1, "1"),
        (2, 2, "2"),
        (3, 3, "3"),
        (4, 7, "4-7"),
        (8, 15, "8-15"),
        (16, 24, "16-24"),
        (25, usize::MAX, "25+"),
    ];
    let mut per_bucket = [0u64; 8];
    let mut per_bucket_edges = [0u64; 8];
    for (i, (lo, hi, label)) in bucket_edges.iter().enumerate() {
        let mut nodes = 0u64;
        let mut edges = 0u64;
        let top = (*hi).min(walk.hist.len() - 1);
        for fanout in *lo..=top {
            nodes += walk.hist[fanout];
            edges += walk.hist[fanout] * fanout as u64;
        }
        per_bucket[i] = nodes;
        per_bucket_edges[i] = edges;
        println!("FANOUT_BUCKET fanout={label} nodes={nodes} edges={edges}");
    }
    let ge = |k: usize| -> u64 { walk.hist.iter().skip(k).sum() };
    println!(
        "FANOUT_CUM nodes_ge1={} nodes_ge2={} nodes_ge4={} nodes_ge8={} nodes_gt24={}",
        ge(1),
        ge(2),
        ge(4),
        ge(8),
        ge(25)
    );
    // 索引结构内存增量（结构字节，未计分配器对齐/头部；按"参与索引的节点数"计）：
    for (name, bytes_per_node) in [("MASK256B", 32usize), ("MASK64B", 8usize)] {
        println!("MEM_{name}_ALL_NODES={}", walk.nodes as usize * bytes_per_node);
        println!("MEM_{name}_NODES_GE1={}", ge(1) as usize * bytes_per_node);
        println!("MEM_{name}_NODES_GE2={}", ge(2) as usize * bytes_per_node);
        println!("MEM_{name}_NODES_GE4={}", ge(4) as usize * bytes_per_node);
        println!("MEM_{name}_NODES_GE8={}", ge(8) as usize * bytes_per_node);
        println!("MEM_{name}_NODES_GT24={}", ge(25) as usize * bytes_per_node);
    }
    println!("MEM_NODE_FIELD8B_ALL={}", walk.nodes as usize * 8);

    // ---- 3) 动态：跑全部 URL，读分桶计数 ----
    let urls_path = urls_file(&lists_dir);
    let urls_text = std::fs::read_to_string(&urls_path)
        .unwrap_or_else(|error| panic!("读取 URL 清单 {} 失败：{error}", urls_path.display()));
    let urls: Vec<&str> = urls_text
        .lines()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .collect();
    assert!(!urls.is_empty());

    probe::ON.store(false, Relaxed);
    probe::reset();
    probe::ON.store(true, Relaxed);
    let mut hits_total = 0usize;
    for url in &urls {
        hits_total += tree.get(url).len();
    }
    probe::ON.store(false, Relaxed);

    println!("COUNT_URLS={}", urls.len());
    println!("VISITS={}", probe::VISITS.load(Relaxed));
    println!("LIT_CMPS={}", probe::LIT_CMPS.load(Relaxed));
    println!("LIT_BYTES={}", probe::LIT_BYTES.load(Relaxed));
    println!("EDGE_CMPS={}", probe::EDGE_CMPS.load(Relaxed));
    println!("HITS_TOTAL={hits_total}");

    let kinds = ["literal", "anchor", "wildcard", "separator", "special_batch"];
    let total = |arr: &[std::sync::atomic::AtomicU64]| -> u64 {
        arr.iter().map(|c| c.load(Relaxed)).sum()
    };
    println!("EDGE_LOOKUPS_TOTAL={}", total(&probe::LOOKUPS));
    println!("EDGE_HITS_TOTAL={}", total(&probe::HITS));
    println!("EDGE_CMPS_TOTAL_CHECK={}", total(&probe::CMPS));
    for (k, name) in kinds.iter().enumerate() {
        let base = k * probe::FANOUT_BUCKETS;
        let lookups: u64 = (0..probe::FANOUT_BUCKETS)
            .map(|b| probe::LOOKUPS[base + b].load(Relaxed))
            .sum();
        let hits: u64 = (0..probe::FANOUT_BUCKETS)
            .map(|b| probe::HITS[base + b].load(Relaxed))
            .sum();
        let cmps: u64 = (0..probe::FANOUT_BUCKETS)
            .map(|b| probe::CMPS[base + b].load(Relaxed))
            .sum();
        println!("KIND kind={name} lookups={lookups} hits={hits} cmps={cmps}");
        for (b, (_, _, label)) in bucket_edges.iter().enumerate() {
            let lookups_at = probe::LOOKUPS[base + b].load(Relaxed);
            let hits_at = probe::HITS[base + b].load(Relaxed);
            let cmps_at = probe::CMPS[base + b].load(Relaxed);
            if lookups_at != 0 || cmps_at != 0 {
                println!(
                    "KIND_BUCKET kind={name} fanout={label} lookups={lookups_at} hits={hits_at} cmps={cmps_at}"
                );
            }
        }
    }
    for (b, (_, _, label)) in bucket_edges.iter().enumerate() {
        println!(
            "VISITS_FANOUT fanout={label} nodes={} visits={}",
            per_bucket[b],
            probe::VISITS_BY_FANOUT[b].load(Relaxed)
        );
    }
    let mut fanout_cmps = [0u64; 8];
    for k in 0..probe::KINDS {
        for b in 0..probe::FANOUT_BUCKETS {
            fanout_cmps[b] += probe::CMPS[k * probe::FANOUT_BUCKETS + b].load(Relaxed);
        }
    }
    for (b, (_, _, label)) in bucket_edges.iter().enumerate() {
        println!("CMPS_FANOUT fanout={label} cmps={}", fanout_cmps[b]);
    }
}
