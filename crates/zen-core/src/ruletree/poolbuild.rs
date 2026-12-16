//! A2-full（2026-12-17）：从装载态规则**直接池化构建**冻结态 [`Arena`]，跳过盒装树。
//!
//! # 为什么需要
//!
//! 现行路径（F/1b-B flat-first）在 `freeze()` 里做两件事：
//! 1. `ensure_tree()`：逐条 `tree.insert()`——每条新边/重复叶都重建 `Box<[LitEdge]>`/`Box<[T]>`，
//!    每条新节点/前缀/叶各一次堆分配，30k 规则 5k 语料实测「建树」~450 ms；
//! 2. `tree.freeze()`：BFS 摊平成 arena，把 124 万节点的 `Box<Node>` 逐个搬进定宽数组并释放，
//!    实测再 ~260 ms。两步都只做一次「插入→最终形状」的工作，中间盒装形态在冻结后即被丢弃。
//!
//! 本模块把两步合一：用**定宽池**（`Vec<PNode>` 24 B、`Vec<PEdge>` 12 B、前缀 `Vec<u8>`、
//! 叶值链表块）增量建树，边按 label 升序单链表、叶值按出现顺序链表；插入只做下标读写与
//! 池尾追加，零 per-node 堆分配；建完按 BFS 直接发射成 [`Arena`]（一次精确预分配）。
//!
//! # 语义对齐（与 `TreeBuilder::insert` / `Node::insert_packed` 逐条等价）
//!
//! - 根选择：`tokens[1..]` 含 `||` → 忽略；首 token 为 `||` → 域根、其余 `tokens[1..]`；
//!   首 token 为 `|` → 行锚根、其余 `tokens[1..]`；否则普通根、全部 token。
//! - 打包编码与公共前缀切分复用 [`compact`]（转义对不切开）。
//! - 分裂：子节点前缀 `[common..]` 留给旧子节点；新包装节点前缀 `packed[pos..pos+common]`，
//!   旧子节点挂 `old_label` 边；若恰好到模式末尾则包装节点带叶 `[value]`，否则再挂
//!   `new_label → 新叶节点`。边始终按 label 升序（与 `Node::edge_index` 的线性/二分前提一致）。
//! - 重复模式：同一节点叶值按插入顺序追加（链表保序）；BFS 发射时叶值顺序与盒装树一致。
//! - BFS 发射：根 0/1/2 → 子节点 id 恒为 `ROOT_COUNT + 边下标`（与 `from_roots_with` 同构），
//!   三张节点索引表带 1 格哨兵。
//!
//! 仅用于「无逐叶过滤谓词」的冻结（`tree_keep` 为空，primary 常规路径）；带 `keep` 的
//! `freeze_filtered`（exceptions，量小）仍走盒装树旧路径。

use std::collections::VecDeque;
use std::mem;

use super::arena::Arena;
use super::compact::{common_prefix_len, pack_into, token_at, token_count};
use super::tokenize::{
    tokenize_into, Token, TOKEN_ANCHOR, TOKEN_DOMAIN_BOUNDARY, TOKEN_SEPARATOR, TOKEN_WILDCARD,
};
use super::TreeStats;

/// 空下标哨兵（`u32::MAX`；节点数/边数/叶块数远小于 4e9）。
const NONE: u32 = u32::MAX;

/// 桶键里的「根叶」伪标签（`||` / `|` 这类 rest 为空的模式；非真实树 token）。
const ROOT_LEAF_TOKEN: Token = 260;

/// 并行池化构建的最小条目数（低于它串行更省，与 `classify_parallel` 的 512 同为经验阈值）。
const PARALLEL_MIN_ITEMS: usize = 4096;

/// 池化节点：24 B（6×u32 无填充；`Vec<PNode>` 连续存）。
#[derive(Clone, Copy)]
struct PNode {
    /// 前缀在 `prefix` 池的起点（分裂时旧子节点原地后移）。
    prefix_off: u32,
    /// 前缀字节数。
    prefix_len: u32,
    /// 叶值链表头（`NONE` = 无叶）。
    leaf_head: u32,
    /// 叶值链表尾（追加用）。
    leaf_tail: u32,
    /// 首条边下标（`NONE` = 无子边）。
    first_edge: u32,
}

impl PNode {
    fn empty() -> Self {
        PNode {
            prefix_off: 0,
            prefix_len: 0,
            leaf_head: NONE,
            leaf_tail: NONE,
            first_edge: NONE,
        }
    }
}

/// 池化边：12 B；同节点内按 `label` 升序的单链表。
#[derive(Clone, Copy)]
struct PEdge {
    label: Token,
    child: u32,
    next: u32,
}

/// 叶值链表块：`value` + 下一块下标（保证同节点叶值以插入顺序连续发射）。
/// `value` 用 `Option<T>` 以便 BFS 发射时**移出**（`take`）而非克隆（Arc 克隆=原子加）。
struct LeafChunk<T> {
    value: Option<T>,
    next: u32,
}

/// 池化前缀树构建器（仅插入 + 冻结发射；不提供查询/剪枝/压缩——flat 路径不需要）。
pub(crate) struct PoolBuilder<T> {
    nodes: Vec<PNode>,
    edges: Vec<PEdge>,
    prefix: Vec<u8>,
    leaf_chunks: Vec<LeafChunk<T>>,
    /// 复用 token 缓冲（每条模式一次 `tokenize_into`）。
    tokens: Vec<Token>,
    /// 复用打包缓冲（每条模式一次 `pack_into`）。
    packed: Vec<u8>,
}

/// 与 `Roots::insert` 相同的根选择：返回 `(根槽 0/1/2, 余下 token 起点)`；`None` = 忽略该模式。
fn root_and_rest(tokens: &[Token]) -> Option<(usize, usize)> {
    if tokens.is_empty() {
        return None;
    }
    if tokens[1..].contains(&TOKEN_DOMAIN_BOUNDARY) {
        return None;
    }
    match tokens[0] {
        TOKEN_DOMAIN_BOUNDARY => Some((1, 1)),
        TOKEN_ANCHOR => Some((2, 1)),
        _ => Some((0, 0)),
    }
}

/// 并行分桶键（纯字节扫描，语义与 `root_and_rest` + `tokenize` 一致）：
/// 返回 `(根槽, 根下首标签)`；`None` = 该模式会被建树器忽略（入桶前丢弃，等价串行丢弃）。
///
/// 同一 `(根, 首标签)` ⇒ 根边的首标签相同（或落在同一根叶链）；不同桶在根层互不相交，
/// 因此各 worker 可独立建树、合并时只需按 label 归并根边，叶值顺序不跨桶混排。
fn bucket_key(pattern: &str) -> Option<(usize, Token)> {
    let b = pattern.as_bytes();
    if b.is_empty() {
        return None;
    }
    let (root, rest): (usize, &[u8]) = if b.len() >= 2 && b[0] == b'|' && b[1] == b'|' {
        (1, &b[2..])
    } else if b[0] == b'|' {
        (2, &b[1..])
    } else {
        (0, b)
    };
    // 根之后出现 `||` → 整条模式被忽略（同 `root_and_rest` 的 `tokens[1..].contains(DOMAIN)`）。
    if rest.windows(2).any(|w| w == b"||") {
        return None;
    }
    if rest.is_empty() {
        return Some((root, ROOT_LEAF_TOKEN));
    }
    let first = match rest[0] {
        b'*' => TOKEN_WILDCARD,
        b'^' => TOKEN_SEPARATOR,
        b'|' => TOKEN_ANCHOR,
        x => x as Token,
    };
    Some((root, first))
}

impl<T: Clone> PoolBuilder<T> {
    pub(crate) fn new() -> Self {
        PoolBuilder {
            // 0=普通根，1=`||` 域根，2=`|` 行锚根。
            nodes: vec![PNode::empty(); 3],
            edges: Vec::new(),
            prefix: Vec::new(),
            leaf_chunks: Vec::new(),
            tokens: Vec::new(),
            packed: Vec::new(),
        }
    }

    /// 插入一条模式（值随节点叶值顺序保存；重复模式追加到同一节点）。
    pub(crate) fn insert_pattern(&mut self, pattern: &str, value: T) {
        let mut tokens = mem::take(&mut self.tokens);
        tokenize_into(pattern, &mut tokens);
        if let Some((root, start)) = root_and_rest(&tokens) {
            let mut packed = mem::take(&mut self.packed);
            pack_into(&tokens[start..], &mut packed);
            if packed.is_empty() {
                // 仅 `||` 这类余下 token 为空的模式会落根叶（与 `insert_rec` 的
                // 空 rest 处理一致：直接把值挂到根节点叶上）。
                self.append_leaf(root as u32, value);
            } else {
                self.insert_packed(root, &packed, value);
            }
            self.packed = packed;
        }
        self.tokens = tokens;
    }

    /// 在 `root` 根上插入打包串 `packed`（非空）。迭代实现：不递归、不分配。
    fn insert_packed(&mut self, root: usize, packed: &[u8], value: T) {
        let mut node_idx = root as u32;
        let mut pos = 0usize;
        loop {
            if pos == packed.len() {
                self.append_leaf(node_idx, value);
                return;
            }
            let label = token_at(packed, pos);
            // 在有序边链表中定位：prev < label <= cur。
            let mut prev = NONE;
            let mut cur = self.nodes[node_idx as usize].first_edge;
            while cur != NONE && self.edges[cur as usize].label < label {
                prev = cur;
                cur = self.edges[cur as usize].next;
            }
            if cur != NONE && self.edges[cur as usize].label == label {
                let child = self.edges[cur as usize].child;
                let child_node = self.nodes[child as usize];
                let clen = child_node.prefix_len as usize;
                let cpref = &self.prefix
                    [child_node.prefix_off as usize..child_node.prefix_off as usize + clen];
                let common = common_prefix_len(&packed[pos..], cpref);
                if common == clen {
                    // 子节点前缀完全匹配：下钻。
                    node_idx = child;
                    pos += common;
                    continue;
                }
                // 在子节点前缀中间分裂（`common ∈ (0, clen)`，token 边界）。
                debug_assert!(
                    common > 0 && common < clen,
                    "前缀分裂必须落在 token 边界且非整段: common={common} clen={clen}"
                );
                let old_label = token_at(cpref, common);
                // 旧子节点只保留后缀（前缀字节在后缀池原地复用）。
                self.nodes[child as usize].prefix_off = child_node.prefix_off + common as u32;
                self.nodes[child as usize].prefix_len = (clen - common) as u32;
                // 包装节点：前缀 = 公共段；先挂旧子节点（旧标签），再按需挂新叶节点。
                let wrapper = self.new_node(&packed[pos..pos + common]);
                self.push_edge_to(wrapper, old_label, child);
                let after = pos + common;
                if after == packed.len() {
                    self.append_leaf(wrapper, value);
                } else {
                    let new_label = token_at(packed, after);
                    let leaf_node = self.new_node(&packed[after..]);
                    self.append_leaf(leaf_node, value);
                    self.insert_edge_sorted(wrapper, new_label, leaf_node);
                }
                // 父边标签未变，只换子节点。
                self.edges[cur as usize].child = wrapper;
                return;
            }
            // 无匹配边：新叶节点 + 新边（插到 prev 与 cur 之间）。
            let child = self.new_node(&packed[pos..]);
            self.append_leaf(child, value);
            let e = self.edges.len() as u32;
            self.edges.push(PEdge {
                label,
                child,
                next: cur,
            });
            if prev == NONE {
                self.nodes[node_idx as usize].first_edge = e;
            } else {
                self.edges[prev as usize].next = e;
            }
            return;
        }
    }

    /// 新建节点（前缀追加进池），返回节点下标。
    fn new_node(&mut self, prefix: &[u8]) -> u32 {
        let prefix_off = u32::try_from(self.prefix.len()).expect("规则树前缀池超过 4 GiB");
        self.prefix.extend_from_slice(prefix);
        let id = u32::try_from(self.nodes.len()).expect("规则树节点数超过 u32");
        let prefix_len = u32::try_from(prefix.len()).expect("规则树前缀长度超过 u32");
        self.nodes.push(PNode {
            prefix_off,
            prefix_len,
            leaf_head: NONE,
            leaf_tail: NONE,
            first_edge: NONE,
        });
        id
    }

    /// 给节点追加一个叶值（链表尾插，保序）。
    fn append_leaf(&mut self, node_idx: u32, value: T) {
        let chunk_idx =
            u32::try_from(self.leaf_chunks.len()).expect("规则树叶值总数超过 u32");
        self.leaf_chunks.push(LeafChunk {
            value: Some(value),
            next: NONE,
        });
        let (head, tail) = {
            let n = &self.nodes[node_idx as usize];
            (n.leaf_head, n.leaf_tail)
        };
        if head == NONE {
            let n = &mut self.nodes[node_idx as usize];
            n.leaf_head = chunk_idx;
            n.leaf_tail = chunk_idx;
        } else {
            self.leaf_chunks[tail as usize].next = chunk_idx;
            self.nodes[node_idx as usize].leaf_tail = chunk_idx;
        }
    }

    /// 给空边表的节点挂第一条边（包装节点用：新节点必无子边）。
    fn push_edge_to(&mut self, node_idx: u32, label: Token, child: u32) {
        debug_assert_eq!(self.nodes[node_idx as usize].first_edge, NONE);
        let e = self.edges.len() as u32;
        self.edges.push(PEdge {
            label,
            child,
            next: NONE,
        });
        self.nodes[node_idx as usize].first_edge = e;
    }

    /// 按 label 升序插入一条边（重复 label 不应出现；出现则 debug 断言）。
    fn insert_edge_sorted(&mut self, node_idx: u32, label: Token, child: u32) {
        let mut prev = NONE;
        let mut cur = self.nodes[node_idx as usize].first_edge;
        while cur != NONE && self.edges[cur as usize].label < label {
            prev = cur;
            cur = self.edges[cur as usize].next;
        }
        debug_assert!(
            cur == NONE || self.edges[cur as usize].label != label,
            "同一节点出现重复边标签"
        );
        let e = self.edges.len() as u32;
        self.edges.push(PEdge {
            label,
            child,
            next: cur,
        });
        if prev == NONE {
            self.nodes[node_idx as usize].first_edge = e;
        } else {
            self.edges[prev as usize].next = e;
        }
    }

    /// BFS 发射为冻结 [`Arena`]（根 id 固定 `[0,1,2]`；子节点 id = 3 + 边下标）。
    pub(crate) fn finish(self) -> (Arena<T>, TreeStats) {
        let PoolBuilder {
            nodes,
            edges,
            prefix,
            mut leaf_chunks,
            ..
        } = self;
        let mut prefix_off: Vec<u32> = Vec::with_capacity(nodes.len() + 1);
        let mut child_start: Vec<u32> = Vec::with_capacity(nodes.len() + 1);
        let mut leaf_off: Vec<u32> = Vec::with_capacity(nodes.len() + 1);
        let mut edge_label: Vec<Token> = Vec::with_capacity(edges.len());
        // 池化 `prefix` 里含分裂留下的旧前缀残段（不回收），不能拿它的 len 当发射容量：
        // 只按当前各节点前缀长度之和精确预分配（否则 arena 前缀 Vec 容量虚高 ≈ 残段字节数）。
        let exact_prefix_bytes: usize = nodes.iter().map(|n| n.prefix_len as usize).sum();
        let mut out_prefix: Vec<u8> = Vec::with_capacity(exact_prefix_bytes);
        let mut out_leaf: Vec<T> = Vec::with_capacity(leaf_chunks.len());
        let mut stats = TreeStats {
            frozen_arena: true,
            ..Default::default()
        };
        let mut queue: VecDeque<u32> = VecDeque::with_capacity(64);
        queue.push_back(0);
        queue.push_back(1);
        queue.push_back(2);
        while let Some(nid) = queue.pop_front() {
            let n = nodes[nid as usize];
            let off = n.prefix_off as usize;
            let len = n.prefix_len as usize;
            let pref = &prefix[off..off + len];
            prefix_off.push(u32::try_from(out_prefix.len()).expect("规则树前缀池超过 4 GiB"));
            stats.nodes += 1;
            stats.prefix_tokens += token_count(pref);
            stats.prefix_bytes += len;
            out_prefix.extend_from_slice(pref);
            leaf_off.push(u32::try_from(out_leaf.len()).expect("规则树叶值池超过 4 GiB"));
            if n.leaf_head != NONE {
                stats.leaf_lists += 1;
                let mut c = n.leaf_head;
                while c != NONE {
                    let chunk = &mut leaf_chunks[c as usize];
                    let next = chunk.next;
                    if let Some(value) = chunk.value.take() {
                        out_leaf.push(value);
                        stats.leaf_values += 1;
                    } else {
                        debug_assert!(false, "叶值块被重复发射");
                    }
                    c = next;
                }
            }
            child_start.push(u32::try_from(edge_label.len()).expect("规则树边表超过 4 GiB"));
            let mut e = n.first_edge;
            while e != NONE {
                let pe = edges[e as usize];
                edge_label.push(pe.label);
                stats.edges += 1;
                queue.push_back(pe.child);
                e = pe.next;
            }
        }
        // 三张索引表各补 1 格尾哨兵（与 `Arena::from_roots_with` 布局一致）。
        prefix_off.push(u32::try_from(out_prefix.len()).expect("规则树前缀池超过 4 GiB"));
        child_start.push(u32::try_from(edge_label.len()).expect("规则树边表超过 4 GiB"));
        leaf_off.push(u32::try_from(out_leaf.len()).expect("规则树叶值池超过 4 GiB"));
        debug_assert_eq!(prefix_off.len(), stats.nodes + 1);
        debug_assert_eq!(child_start.len(), stats.nodes + 1);
        debug_assert_eq!(leaf_off.len(), stats.nodes + 1);
        // Box<[T]> 口径：容量 = 长度（同 from_roots_with 收尾）。
        stats.prefix_capacity = stats.prefix_tokens;
        stats.leaf_capacity = stats.leaf_values;
        stats.edge_capacity = stats.edges;
        let arena = Arena {
            prefix_off,
            child_start,
            leaf_off,
            edge_label,
            prefix: out_prefix,
            leaf: out_leaf,
        };
        (arena, stats)
    }
}

/// 解析 `ZEN_POOL_THREADS`：未设 = `min(available_parallelism, 8)`；`0`/`1` = 串行；
/// `2..=64` 按值（不夹紧）；其他 = 默认 + 告警（不静默）。
pub(crate) fn pool_threads() -> usize {
    let default = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8);
    match std::env::var("ZEN_POOL_THREADS") {
        Ok(v) => match v.parse::<usize>() {
            Ok(0) | Ok(1) => 1,
            Ok(n) if (2..=64).contains(&n) => n,
            _ => {
                eprintln!(
                    "[poolbuild] invalid ZEN_POOL_THREADS={:?}: expected 0/1 (serial) or 2..=64; using default {}",
                    v, default
                );
                default
            }
        },
        Err(_) => default,
    }
}

/// 并行池化构建入口：分桶 → LPT 分 worker → 每 worker 独立 `PoolBuilder` 插入 → 合并原型池 →
/// 统一 BFS 发射 arena。小输入或 `threads<=1` 走串行（同一套插入/发射代码）。
pub(crate) fn build<T, F>(items: &[T], pattern_of: &F, threads: usize) -> (Arena<T>, TreeStats)
where
    T: Clone + Send + Sync,
    F: Fn(&T) -> Option<&str> + Sync,
{
    use std::time::Instant;

    let profile = std::env::var_os("ZEN_POOL_PROFILE").is_some();
    let total_started = Instant::now();

    if threads <= 1 || items.len() < PARALLEL_MIN_ITEMS {
        let insert_started = Instant::now();
        let mut builder = PoolBuilder::<T>::new();
        for item in items {
            if let Some(pattern) = pattern_of(item) {
                builder.insert_pattern(pattern, item.clone());
            }
        }
        let insert_ms = insert_started.elapsed().as_secs_f64() * 1000.0;
        let finish_started = Instant::now();
        let (arena, stats) = builder.finish();
        if profile {
            eprintln!(
                "[poolbuild] mode=serial threads=1 items={} insert_ms={:.1} finish_ms={:.1} total_ms={:.1} nodes={} edges={} prefix_bytes={} leaf_values={}",
                items.len(),
                insert_ms,
                finish_started.elapsed().as_secs_f64() * 1000.0,
                total_started.elapsed().as_secs_f64() * 1000.0,
                stats.nodes,
                stats.edges,
                stats.prefix_bytes,
                stats.leaf_values
            );
        }
        return (arena, stats);
    }

    // 1) 分桶（单线程一次扫描；桶键路由与 `root_and_rest` 字节级一致）。
    let bucket_started = Instant::now();
    let mut buckets: Vec<Vec<u32>> = vec![Vec::new(); 3 * 261];
    // 权重＝模式字节数之和（插入代价近似随模式长度/深度线性增长，比纯条数均衡更接近实测）。
    let mut weights: Vec<usize> = vec![0; 3 * 261];
    for (idx, item) in items.iter().enumerate() {
        if let Some(pattern) = pattern_of(item) {
            if let Some((root, label)) = bucket_key(pattern) {
                let key = root * 261 + label as usize;
                buckets[key].push(idx as u32);
                weights[key] += pattern.len();
            }
        }
    }
    // 2) LPT：桶按权重降序贪心分到当前权重最小的 worker（条数只作平局键）。
    let mut order: Vec<usize> = (0..buckets.len())
        .filter(|&k| !buckets[k].is_empty())
        .collect();
    order.sort_by(|&a, &b| {
        weights[b]
            .cmp(&weights[a])
            .then_with(|| buckets[b].len().cmp(&buckets[a].len()))
    });
    if profile {
        let top: Vec<String> = order
            .iter()
            .take(8)
            .map(|&k| format!("({}..{},n={},w={})", k / 261, k % 261, buckets[k].len(), weights[k]))
            .collect();
        eprintln!("[poolbuild] top_buckets={}", top.join(", "));
    }
    let nworkers = threads.min(order.len()).max(1);
    let mut bins: Vec<Vec<u32>> = vec![Vec::new(); nworkers];
    let mut loads: Vec<usize> = vec![0; nworkers];
    for &k in &order {
        let w = (0..nworkers).min_by_key(|&i| loads[i]).unwrap_or(0);
        loads[w] += weights[k];
        bins[w].extend_from_slice(&buckets[k]);
    }
    drop(buckets);
    drop(weights);
    let bucket_ms = bucket_started.elapsed().as_secs_f64() * 1000.0;

    // 3) 各 worker 独立池化插入（零逐节点堆分配；各写各的大 Vec，无共享写、无锁）。
    let insert_started = Instant::now();
    let workers_out: Vec<(PoolBuilder<T>, f64)> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(nworkers);
        for bin in bins.into_iter() {
            let pattern_of = &pattern_of;
            handles.push(scope.spawn(move || {
                let t0 = Instant::now();
                let mut builder = PoolBuilder::<T>::new();
                for idx in bin {
                    let item = &items[idx as usize];
                    if let Some(pattern) = pattern_of(item) {
                        builder.insert_pattern(pattern, item.clone());
                    }
                }
                (builder, t0.elapsed().as_secs_f64() * 1000.0)
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| panic!("池化构建 worker 线程 panic")))
            .collect()
    });
    let insert_wall_ms = insert_started.elapsed().as_secs_f64() * 1000.0;
    let worker_ms: Vec<f64> = workers_out.iter().map(|(_, ms)| *ms).collect();

    // 4) 合并原型池（根边按 label 归并；子节点/边/前缀/叶块下标统一重映射）。
    let merge_started = Instant::now();
    let merged = merge_parts(workers_out.into_iter().map(|(b, _)| b).collect());
    let merge_ms = merge_started.elapsed().as_secs_f64() * 1000.0;

    // 5) BFS 发射（与串行同一函数；池化布局 ⇒ 输出 arena 与串行逐项同构）。
    let finish_started = Instant::now();
    let (arena, stats) = merged.finish();
    let finish_ms = finish_started.elapsed().as_secs_f64() * 1000.0;
    if profile {
        let rounded: Vec<f64> = worker_ms.iter().map(|v| (v * 10.0).round() / 10.0).collect();
        eprintln!(
            "[poolbuild] mode=parallel threads={} workers={} items={} bucket_ms={:.1} insert_wall_ms={:.1} worker_ms={:?} merge_ms={:.1} finish_ms={:.1} total_ms={:.1} nodes={} edges={} prefix_bytes={} leaf_values={}",
            threads,
            nworkers,
            items.len(),
            bucket_ms,
            insert_wall_ms,
            rounded,
            merge_ms,
            finish_ms,
            total_started.elapsed().as_secs_f64() * 1000.0,
            stats.nodes,
            stats.edges,
            stats.prefix_bytes,
            stats.leaf_values
        );
    }
    (arena, stats)
}

/// 合并各 worker 的 `PoolBuilder` 原型池。前提：worker 间根边标签集合互斥（分桶键保证）。
fn merge_parts<T>(parts: Vec<PoolBuilder<T>>) -> PoolBuilder<T> {
    let total_nodes_extra: usize = parts.iter().map(|p| p.nodes.len().saturating_sub(3)).sum();
    let total_edges: usize = parts.iter().map(|p| p.edges.len()).sum();
    let total_prefix: usize = parts.iter().map(|p| p.prefix.len()).sum();
    let total_leaves: usize = parts.iter().map(|p| p.leaf_chunks.len()).sum();
    let mut nodes: Vec<PNode> = Vec::with_capacity(3 + total_nodes_extra);
    nodes.extend_from_slice(&[PNode::empty(), PNode::empty(), PNode::empty()]);
    let mut edges: Vec<PEdge> = Vec::with_capacity(total_edges);
    let mut prefix: Vec<u8> = Vec::with_capacity(total_prefix);
    let mut leaf_chunks: Vec<LeafChunk<T>> = Vec::with_capacity(total_leaves);
    // 每根收集根边 `(label, 重映射 child, 合并后边下标)`；合并后按 label 升序重链。
    let mut root_edges: [Vec<(Token, u32, u32)>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    // 根叶链（`||` / `|`）：同一根至多一个 worker 有根叶；多 worker 时按 worker 顺序拼接。
    let mut root_leaf: [(u32, u32); 3] = [(NONE, NONE); 3];
    let mut node_shift: u32 = 0;
    for part in parts {
        let PoolBuilder {
            nodes: part_nodes,
            edges: part_edges,
            prefix: part_prefix,
            leaf_chunks: part_leaf,
            ..
        } = part;
        debug_assert!(part_nodes.len() >= 3, "worker 必须保留三根");
        let edge_shift = u32::try_from(edges.len()).expect("合并后边数超过 u32");
        let leaf_shift = u32::try_from(leaf_chunks.len()).expect("合并后叶值数超过 u32");
        let prefix_shift = u32::try_from(prefix.len()).expect("合并后前缀池超过 4 GiB");
        let part_node_count = part_nodes.len();
        // 根边与根叶：先收集，等所有 worker 追加完再统一重链。
        for r in 0..3 {
            let mut e = part_nodes[r].first_edge;
            while e != NONE {
                let pe = part_edges[e as usize];
                debug_assert!(pe.child >= 3, "根边不得指向根节点");
                root_edges[r].push((pe.label, pe.child + node_shift, e + edge_shift));
                e = pe.next;
            }
            if part_nodes[r].leaf_head != NONE {
                let h = part_nodes[r].leaf_head + leaf_shift;
                let t = part_nodes[r].leaf_tail + leaf_shift;
                let (mh, mt) = root_leaf[r];
                if mh == NONE {
                    root_leaf[r] = (h, t);
                } else {
                    leaf_chunks[mt as usize].next = h;
                    root_leaf[r] = (mh, t);
                }
            }
        }
        // 非根节点：前缀/叶/首边下标重映射；根节点 0..2 不复制（合并后重建）。
        for mut n in part_nodes.into_iter().skip(3) {
            n.prefix_off += prefix_shift;
            if n.leaf_head != NONE {
                n.leaf_head += leaf_shift;
                n.leaf_tail += leaf_shift;
            }
            if n.first_edge != NONE {
                n.first_edge += edge_shift;
            }
            nodes.push(n);
        }
        // 全部边：child ≥ 3 的加 node_shift；next 加 edge_shift（根边 next 稍后被覆盖）。
        for mut e in part_edges {
            if e.child >= 3 {
                e.child += node_shift;
            }
            if e.next != NONE {
                e.next += edge_shift;
            }
            edges.push(e);
        }
        // 叶块：next 重映射（根叶块与非根叶块一视同仁）。
        for mut c in part_leaf {
            if c.next != NONE {
                c.next += leaf_shift;
            }
            leaf_chunks.push(c);
        }
        prefix.extend_from_slice(&part_prefix);
        node_shift += u32::try_from(part_node_count - 3).expect("worker 节点数超过 u32");
    }
    // 根边重链：label 升序（worker 内已有升序，跨 worker 按 label 归并）；写 child；末边 next=NONE。
    for r in 0..3 {
        root_edges[r].sort_by_key(|x| x.0);
        let len = root_edges[r].len();
        for i in 0..len {
            let (label, child, idx) = root_edges[r][i];
            let next = if i + 1 < len { root_edges[r][i + 1].2 } else { NONE };
            let edge = &mut edges[idx as usize];
            edge.label = label;
            edge.child = child;
            edge.next = next;
        }
        nodes[r].first_edge = if len > 0 { root_edges[r][0].2 } else { NONE };
        nodes[r].leaf_head = root_leaf[r].0;
        nodes[r].leaf_tail = root_leaf[r].1;
    }
    PoolBuilder {
        nodes,
        edges,
        prefix,
        leaf_chunks,
        tokens: Vec::new(),
        packed: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ruletree::{Tree, TreeBuilder};

    /// 测试里的筛选口径：空模式不进树（本模块测试模式均非正则形态）。
    fn is_tree_pattern(p: &str) -> bool {
        !p.is_empty()
    }

    /// 盒装参照：`TreeBuilder::insert`（含正则/空跳过由调用方做）。
    fn boxed_tree(patterns: &[&str]) -> Tree<String> {
        let mut b = TreeBuilder::<String>::new();
        for p in patterns {
            if is_tree_pattern(p) {
                b.insert(p, (*p).to_string());
            }
        }
        b.freeze()
    }

    fn pooled_tree(patterns: &[&str]) -> Tree<String> {
        let items: Vec<String> = patterns.iter().map(|p| p.to_string()).collect();
        crate::ruletree::build_tree_pooled(&items, |s| {
            if is_tree_pattern(s) {
                Some(s.as_str())
            } else {
                None
            }
        })
    }

    fn mem_stats<T: crate::ruletree::Data>(t: &Tree<T>) -> TreeStats {
        t.mem_stats()
    }

    #[test]
    fn pooled_matches_boxed_stats_and_lookup() {
        let patterns = [
            "||example.com^",
            "||example.com/path*",
            "||sub.example.com^$third-party",
            "|http://example.com/",
            "|http://example.com/ads*",
            "/banner/*",
            "*ads*",
            "||a.com^",
            "||a.com^",
            "||ab.com^",
            "||a.b.com^",
            "^foo^bar",
            "||example.com/a||b",
            "||x.com/^",
            "||x.com/*/ad",
        ];
        let boxed = boxed_tree(&patterns);
        let pooled = pooled_tree(&patterns);
        let bs = mem_stats(&boxed);
        let ps = mem_stats(&pooled);
        assert_eq!(bs.nodes, ps.nodes, "节点数");
        assert_eq!(bs.edges, ps.edges, "边数");
        assert_eq!(bs.prefix_tokens, ps.prefix_tokens, "前缀 token 数");
        assert_eq!(bs.prefix_bytes, ps.prefix_bytes, "前缀字节数");
        assert_eq!(bs.leaf_lists, ps.leaf_lists, "叶列表数");
        assert_eq!(bs.leaf_values, ps.leaf_values, "叶值数");
        assert_eq!(bs.estimated_bytes::<String>(), ps.estimated_bytes::<String>());
        assert_eq!(bs.frozen_arena, ps.frozen_arena);

        let urls = [
            "http://example.com/",
            "http://example.com/path/x",
            "http://sub.example.com/a",
            "http://a.com/",
            "https://ab.com/zz",
            "http://a.b.com/",
            "http://x.com/foo/ad",
            "http://nothing.test/banner/1",
            "https://ads.example.org/x",
        ];
        for url in urls {
            let b: Vec<String> = boxed.get(url);
            let p: Vec<String> = pooled.get(url);
            assert_eq!(b, p, "查询结果不一致: {url}");
        }
    }

    #[test]
    fn pooled_root_leaf_and_duplicate_order() {
        // `||` 落域根叶；重复模式保序；`|` 根。
        let patterns = ["||", "||example.com^", "||example.com^", "|", "|http://a.com/"];
        let boxed = boxed_tree(&patterns);
        let pooled = pooled_tree(&patterns);
        let bs = mem_stats(&boxed);
        let ps = mem_stats(&pooled);
        assert_eq!(
            (bs.nodes, bs.edges, bs.leaf_lists, bs.leaf_values),
            (ps.nodes, ps.edges, ps.leaf_lists, ps.leaf_values)
        );
        for url in ["http://example.com/", "http://a.com/", "http://other/"] {
            let b: Vec<String> = boxed.get(url);
            let p: Vec<String> = pooled.get(url);
            assert_eq!(b, p, "查询结果不一致: {url}");
        }
    }

    #[test]
    fn pooled_handles_many_randomish_patterns() {
        // 伪随机生成 ~4000 条规则（不引依赖）：覆盖分裂/重复/通配/域锚/行锚。
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let hosts = ["a.com", "ab.com", "abc.com", "cdn.a.com", "b.org", "x.y.net"];
        let paths = ["/", "/ad", "/ads/", "/img/*", "/a^b", "/*.js", "/p?q"];
        let mut items: Vec<String> = Vec::new();
        for i in 0..6000u32 {
            let r = next();
            let host = hosts[(r as usize) % hosts.len()];
            let path = paths[((r >> 8) as usize + i as usize) % paths.len()];
            let item = match r % 4 {
                0 => format!("||{host}{path}"),
                1 => format!("|http://{host}{path}"),
                2 => format!("||{host}^$third-party"),
                _ => format!("{path}*"),
            };
            items.push(item);
        }
        // 追加重复项，检验同节点叶值保序。
        for k in 0..50 {
            items.push(items[k * 7 % items.len()].clone());
        }
        let refs: Vec<&str> = items.iter().map(|s| s.as_str()).collect();
        let boxed = boxed_tree(&refs);
        let pooled = pooled_tree(&refs);
        let bs = mem_stats(&boxed);
        let ps = mem_stats(&pooled);
        assert_eq!(bs.nodes, ps.nodes);
        assert_eq!(bs.edges, ps.edges);
        assert_eq!(bs.prefix_bytes, ps.prefix_bytes);
        assert_eq!(bs.leaf_lists, ps.leaf_lists);
        assert_eq!(bs.leaf_values, ps.leaf_values);
        let mut urls: Vec<String> = Vec::new();
        for host in hosts {
            for path in ["/", "/ad", "/ads/x", "/img/1.png", "/a/b", "/app.js", "/p?q=1"] {
                urls.push(format!("http://{host}{path}"));
                urls.push(format!("https://{host}{path}"));
            }
        }
        for url in &urls {
            let b: Vec<String> = boxed.get(url);
            let p: Vec<String> = pooled.get(url);
            assert_eq!(b, p, "查询结果不一致: {url}");
        }
    }

    #[test]
    fn bucket_key_matches_tokenize_routing() {
        use super::super::compact::pack;
        use super::super::tokenize::tokenize;

        let mut patterns: Vec<String> = vec![
            "".into(),
            "||".into(),
            "|".into(),
            "***".into(),
            "|||".into(),
            "|||a".into(),
            "||a||b".into(),
            "a||b".into(),
            "|a||b".into(),
            "a|||b".into(),
            "*|a".into(),
            "^a".into(),
            "|^a".into(),
            "||*".into(),
            "a".into(),
            "\u{00fa}".into(),
            "|\u{00fb}".into(),
            "||\u{00fa}.com^".into(),
            "||a|b".into(),
            "||a||".into(),
            "a||".into(),
        ];
        for b in 0x20u8..=0x7eu8 {
            let c = b as char;
            for suffix in ["", "a", "||b", "|b", "*x", "^y", "\u{00fa}"] {
                patterns.push(format!("{c}{suffix}"));
                patterns.push(format!("|{c}{suffix}"));
                patterns.push(format!("||{c}{suffix}"));
            }
        }
        for p in &patterns {
            let toks = tokenize(p);
            let expected = root_and_rest(&toks).map(|(root, start)| {
                let rest = &toks[start..];
                let label = if rest.is_empty() {
                    ROOT_LEAF_TOKEN
                } else {
                    let packed = pack(rest);
                    token_at(&packed, 0)
                };
                (root, label)
            });
            assert_eq!(bucket_key(p), expected, "pattern={p:?}");
        }
    }

    #[test]
    fn parallel_build_matches_serial_arena() {
        // 并行（4 worker）与串行（1）的 arena 内容逐项相同（含重复叶值顺序）。
        let hosts = ["a.com", "ab.com", "abc.com", "cdn.a.com", "b.org", "x.y.net"];
        let paths = ["/", "/ad", "/ads/", "/img/*", "/a^b", "/*.js", "/p?q"];
        let mut items: Vec<String> = Vec::new();
        for i in 0..5000u32 {
            let host = hosts[(i as usize * 7 + 3) % hosts.len()];
            let path = paths[(i as usize * 5 + 1) % paths.len()];
            let s = match i % 6 {
                0 => format!("||{host}{path}"),
                1 => format!("|http://{host}{path}"),
                2 => format!("||{host}^$third-party"),
                3 => format!("{path}*"),
                4 => format!("||{host}"),
                _ => format!("^http://{host}{path}"),
            };
            items.push(s);
        }
        for k in 0..80 {
            items.push(items[k * 11 % 5000].clone());
        }
        // 根叶桶（|| 与 |）。
        items.push("||".into());
        items.push("||".into());
        items.push("|".into());
        fn f(s: &String) -> Option<&str> {
            if !s.is_empty() && !s.contains("||x") {
                Some(s.as_str())
            } else {
                None
            }
        }
        let (a1, s1) = build(&items, &f, 1);
        let (a4, s4) = build(&items, &f, 4);
        let (a8, s8) = build(&items, &f, 8);
        for (label, s) in [("4", &s4), ("8", &s8)] {
            assert_eq!(s.nodes, s1.nodes, "nodes ({label})");
            assert_eq!(s.edges, s1.edges, "edges ({label})");
            assert_eq!(s.prefix_tokens, s1.prefix_tokens, "prefix_tokens ({label})");
            assert_eq!(s.prefix_bytes, s1.prefix_bytes, "prefix_bytes ({label})");
            assert_eq!(s.leaf_lists, s1.leaf_lists, "leaf_lists ({label})");
            assert_eq!(s.leaf_values, s1.leaf_values, "leaf_values ({label})");
            assert_eq!(s.prefix_capacity, s1.prefix_capacity, "prefix_capacity ({label})");
            assert_eq!(s.leaf_capacity, s1.leaf_capacity, "leaf_capacity ({label})");
            assert_eq!(s.edge_capacity, s1.edge_capacity, "edge_capacity ({label})");
        }
        assert_eq!(a1.prefix_off, a4.prefix_off);
        assert_eq!(a1.child_start, a4.child_start);
        assert_eq!(a1.leaf_off, a4.leaf_off);
        assert_eq!(a1.edge_label, a4.edge_label);
        assert_eq!(a1.prefix, a4.prefix);
        assert_eq!(a1.leaf, a4.leaf);
        assert_eq!(a1.prefix_off, a8.prefix_off);
        assert_eq!(a1.child_start, a8.child_start);
        assert_eq!(a1.leaf_off, a8.leaf_off);
        assert_eq!(a1.edge_label, a8.edge_label);
        assert_eq!(a1.prefix, a8.prefix);
        assert_eq!(a1.leaf, a8.leaf);
    }

    #[test]
    fn pooled_handles_escape_bytes_and_anchor_rules() {
        // 0xFA..=0xFF 字面字节（转义对）+ 特殊 token 交织。
        let patterns = ["||a\\xfa.com^", "||a\\xfb.com^", "||a\\xfa.com/x*"];
        let items: Vec<String> = patterns
            .iter()
            .map(|p| p.replace("\\xfa", "\u{00fa}").replace("\\xfb", "\u{00fb}"))
            .collect();
        let refs: Vec<&str> = items.iter().map(|s| s.as_str()).collect();
        let boxed = boxed_tree(&refs);
        let pooled = pooled_tree(&refs);
        assert_eq!(mem_stats(&boxed).nodes, mem_stats(&pooled).nodes);
        assert_eq!(mem_stats(&boxed).edges, mem_stats(&pooled).edges);
        for url in ["http://a\u{00fa}.com/", "http://a\u{00fb}.com/", "http://a\u{00fa}.com/x1"] {
            let b: Vec<String> = boxed.get(url);
            let p: Vec<String> = pooled.get(url);
            assert_eq!(b, p, "查询结果不一致: {url}");
        }
    }
}
