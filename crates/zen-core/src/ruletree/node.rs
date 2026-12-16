//! 前缀树节点与匹配遍历，对应 Go 侧 `ruletree/node.go` / `compact.go` / `prune.go`。
//!
//! # 布局（2026-12-10，见 `docs/TREE_COMPACT.md`）
//!
//! 两处对齐 Go 的紧凑化，节点从 72 B 降到 48 B、前缀从每 token 2 B 降到约 1 B：
//!
//! 1. **三类特殊子并入排序边**（对齐 `node.go:16-36`）：旧布局给 `*`/`^`/`|` 各留一个
//!    `Option<Box<Node>>` 槽（各 8 B）。现在它们和字面边共用一条按 `label` 升序的
//!    `edges` 数组：字面 label 0..=255，特殊 token 256..=259，因此特殊边天然排在后面。
//! 2. **前缀 1 字节打包**（对齐 `compact.go`，见 [`super::compact`]）：`prefix: Box<[u8]>`。
//!
//! 附带收益：旧 `PruneValues` 要为三类特殊边单独维护"处理到第几个槽"的状态
//! （BUG-03 就是这里只剩字面边判活导致的漏摘/误摘）；合并后剪枝只有一条边数组，
//! 该类缺陷在结构上不再可能出现。
//!
//! # 遍历顺序是行为契约
//!
//! 候选顺序决定 `applied` 序列与阻断胜者（`zen-rules/src/networkrules.rs` 的
//! `finish_modify_req` 按候选序取首条阻断规则），因此特殊边的访问顺序必须与旧布局逐条一致：
//! URL 已耗尽 → `|`(anchor)、`*`(wildcard)、`^`(separator)；
//! URL 未耗尽 → `^`(separator，仅当首字节是分隔符)、`*`(wildcard)、字面边。
//!
//! # 与 Go 的差异
//!
//! - 本移植的每个子节点 `prefix[0]` 与父边的 `label` **重复存一次**（旧设计沿用），
//!   遍历时靠这次重复比较把边标签吃掉的字节补回来；Go 的 `litEdge.label` 与
//!   `node.prefix` 不重复。这是本移植比 Go 多出的一小块（实测约 133 万 token
//!   ≈ 1.3 MB），改动会同时动分裂/遍历两处语义，故本轮不动，记在 `TREE_COMPACT.md` 差异项。
//!   遍历侧已消除这次重复比较：字面边命中后走 `traverse_into_after_literal`，
//!   直接跳过 `prefix[0]`（值已由边查找证明相等）。
//! - Go 的 `getEdge` 扇出 ≤24 走线性扫（`node.go:82`），这里照做（见下节）。
//!
//! # 边查找（2026-12-11，S2 有界扫描；内存增量 0 B/节点）
//!
//! 实测（`crates/zen-rules/tests/tree_edge_index_probe.rs`，1,308,760 节点 / 33,303 URL）：
//!
//! - 扇出分布极度偏斜：扇出 0 占 68.1%（891,621 个）、扇出 2 占 20.3%（266,094）、
//!   扇出 3 占 4.8%（62,352）、扇出 ≥4 仅 83,130 个（6.4%）。每节点 256 槽直接索引
//!   （S1 的 `[u16;256]`）＝ 512 B × 131 万 ≈ 670 MB；退一步的 256 位掩码 + 秩映射
//!   ＝ 32 B × 131 万 ≈ 42 MB —— 两者是"≤8 B/节点（≤10 MB）"预算的 4–67 倍，不批。
//! - 旧实现里真正 O(扇出) 的只有**特殊边**（`*`/`^`/`|`）查找：边按 label 升序正向扫，
//!   找 `*`(256) 必须跨过全部字面边，三次特殊查找合计占全部边比较的 47%。
//!
//! 因此采用 S2：**保留"有序边 + 小扇出线性扫 + 大扇出二分"，只把特殊边查找改成尾部
//! 反向扫描**（特殊边天然排在最后、最多 3 条 ⇒ 比较次数上界 4、与扇出无关，O(1)），
//! 并让无子边的叶子节点跳过边查找。`size_of::<Node>()` 仍为 48 B。

use super::compact::{
    common_prefix_len, token_at, token_count, token_width, PACK_ANCHOR, PACK_ESCAPE,
    PACK_SEPARATOR, PACK_WILDCARD,
};
use super::tokenize::{
    is_separator, ByteSet, Token, TOKEN_ANCHOR, TOKEN_SEPARATOR, TOKEN_WILDCARD,
};
use super::TreeStats;
use std::hash::Hash;

/// 边线性扫描阈值，对齐 Go `node.go:82` 的 `edgeLinearScanMax`。
const EDGE_LINEAR_SCAN_MAX: usize = 24;

/// `special_children()` 返回数组的下标：特殊标签 256..=259 减去 256。
const SP_WILDCARD: usize = (TOKEN_WILDCARD - 256) as usize; // `*`
const SP_SEPARATOR: usize = (TOKEN_SEPARATOR - 256) as usize; // `^`
const SP_ANCHOR: usize = (TOKEN_ANCHOR - 256) as usize; // `|`

/// 只读计数探针（`cfg(test)` 或 `feature = "tree-probe"`，默认构建不进二进制）：
/// 节点访问数、最深路径、比较次数与比较字节数，用于判定"树段瓶颈是缓存局部性
/// 还是比较成本"。`tree-probe` 只在测试构建里由 `zen-rules` 的 dev-dependency 打开。
#[cfg(any(test, feature = "tree-probe"))]
pub mod probe {
    use super::{Data, Node};
    use crate::ruletree::tokenize::Token;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};

    pub static ON: AtomicBool = AtomicBool::new(false);
    pub static VISITS: AtomicU64 = AtomicU64::new(0);
    pub static DEPTH_MAX: AtomicUsize = AtomicUsize::new(0);
    pub static LIT_CMPS: AtomicU64 = AtomicU64::new(0);
    pub static LIT_BYTES: AtomicU64 = AtomicU64::new(0);
    pub static EDGE_CMPS: AtomicU64 = AtomicU64::new(0);

    // --- 边查找诊断分桶（2026-12-11，tree-probe 专用；默认构建不编译）---
    //
    // 目的：把 `EDGE_CMPS` 拆成"哪种 label × 多大扇出"，判定 5779 次/请求
    // 的边比较到底来自字面边还是 `*`/`^`/`|` 特殊边，以及高扇出节点占多少。
    // 口径与 `EDGE_CMPS` 完全相同：每次"取出一条边的 label 与目标比较"记 1 次
    // （线性扫描与二分查找都记，前者即旧 `EDGE_CMPS` 的全部来源）。

    /// 查找类别：字面 / 锚点(`|`) / 通配(`*`) / 分隔符(`^`)。
    pub const KIND_LITERAL: usize = 0;
    pub const KIND_ANCHOR: usize = 1;
    pub const KIND_WILDCARD: usize = 2;
    pub const KIND_SEPARATOR: usize = 3;
    /// 一次取回尾部全部特殊边（`special_children`）——不计单个 label，按批记。
    pub const KIND_SPECIAL_BATCH: usize = 4;
    pub const KINDS: usize = 5;

    /// 扇出分桶：0 / 1 / 2 / 3 / 4-7 / 8-15 / 16-24 / 25+。
    pub const FANOUT_BUCKETS: usize = 8;

    /// 全部"边 label 比较"次数，按 `kind * FANOUT_BUCKETS + bucket` 分桶。
    pub static CMPS: [AtomicU64; KINDS * FANOUT_BUCKETS] =
        [const { AtomicU64::new(0) }; KINDS * FANOUT_BUCKETS];
    /// 全部边查找次数（`edge_index` 入口），同分桶。
    pub static LOOKUPS: [AtomicU64; KINDS * FANOUT_BUCKETS] =
        [const { AtomicU64::new(0) }; KINDS * FANOUT_BUCKETS];
    /// 边查找命中次数（label 找到），同分桶。
    pub static HITS: [AtomicU64; KINDS * FANOUT_BUCKETS] =
        [const { AtomicU64::new(0) }; KINDS * FANOUT_BUCKETS];
    /// 节点访问次数按扇出分桶（判定"访问落在多大扇出的节点上"）。
    pub static VISITS_BY_FANOUT: [AtomicU64; FANOUT_BUCKETS] =
        [const { AtomicU64::new(0) }; FANOUT_BUCKETS];

    #[inline]
    pub fn fanout_bucket(n: usize) -> usize {
        match n {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            4..=7 => 4,
            8..=15 => 5,
            16..=24 => 6,
            _ => 7,
        }
    }

    #[inline]
    pub fn kind_of(label: Token) -> usize {
        use super::super::tokenize::{TOKEN_ANCHOR, TOKEN_SEPARATOR, TOKEN_WILDCARD};
        match label {
            TOKEN_ANCHOR => KIND_ANCHOR,
            TOKEN_WILDCARD => KIND_WILDCARD,
            TOKEN_SEPARATOR => KIND_SEPARATOR,
            _ => KIND_LITERAL,
        }
    }

    /// 批量取特殊边时读一条边 label（与边界 256 比较）记一次。
    #[inline]
    pub fn special_batch_cmp(fanout: usize) {
        EDGE_CMPS.fetch_add(1, Relaxed);
        CMPS[KIND_SPECIAL_BATCH * FANOUT_BUCKETS + fanout_bucket(fanout)].fetch_add(1, Relaxed);
    }

    /// 批量取特殊边调用一次（一个节点一次）。
    #[inline]
    pub fn special_batch_lookup(fanout: usize) {
        LOOKUPS[KIND_SPECIAL_BATCH * FANOUT_BUCKETS + fanout_bucket(fanout)].fetch_add(1, Relaxed);
    }

    /// `edge_index` 入口：记一次查找（按 label 类别 × 扇出分桶）。
    #[inline]
    pub fn edge_lookup(label: Token, fanout: usize) {
        LOOKUPS[kind_of(label) * FANOUT_BUCKETS + fanout_bucket(fanout)].fetch_add(1, Relaxed);
    }

    /// 一次"边 label 比较"（线性扫描的逐条比较、二分查找的每次探测都算）。
    #[inline]
    pub fn edge_cmp_at(label: Token, fanout: usize) {
        EDGE_CMPS.fetch_add(1, Relaxed);
        CMPS[kind_of(label) * FANOUT_BUCKETS + fanout_bucket(fanout)].fetch_add(1, Relaxed);
    }

    /// 边查找命中。
    #[inline]
    pub fn edge_hit(label: Token, fanout: usize) {
        HITS[kind_of(label) * FANOUT_BUCKETS + fanout_bucket(fanout)].fetch_add(1, Relaxed);
    }

    std::thread_local! {
        static DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[inline]
    pub fn on() -> bool {
        ON.load(Relaxed)
    }

    pub fn reset() {
        VISITS.store(0, Relaxed);
        DEPTH_MAX.store(0, Relaxed);
        LIT_CMPS.store(0, Relaxed);
        LIT_BYTES.store(0, Relaxed);
        EDGE_CMPS.store(0, Relaxed);
        for c in CMPS.iter() {
            c.store(0, Relaxed);
        }
        for c in LOOKUPS.iter() {
            c.store(0, Relaxed);
        }
        for c in HITS.iter() {
            c.store(0, Relaxed);
        }
        for c in VISITS_BY_FANOUT.iter() {
            c.store(0, Relaxed);
        }
    }

    #[inline]
    pub fn visit(fanout: usize) {
        VISITS.fetch_add(1, Relaxed);
        VISITS_BY_FANOUT[fanout_bucket(fanout)].fetch_add(1, Relaxed);
        DEPTH.with(|d| {
            let v = d.get() + 1;
            d.set(v);
            if v > DEPTH_MAX.load(Relaxed) {
                DEPTH_MAX.store(v, Relaxed);
            }
        });
    }

    #[inline]
    pub fn leave() {
        DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }

    #[inline]
    pub fn edge_cmp() {
        EDGE_CMPS.fetch_add(1, Relaxed);
    }

    #[inline]
    pub fn lit_cmp(bytes: u64) {
        LIT_CMPS.fetch_add(1, Relaxed);
        LIT_BYTES.fetch_add(bytes, Relaxed);
    }

    /// 进入 `traverse_prefix` 时压栈、离开时弹栈（Drop 保证所有 return 路径都记到）。
    pub struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            leave();
        }
    }

    #[inline]
    pub fn enter(fanout: usize) -> Option<Guard> {
        if ON.load(Relaxed) {
            visit(fanout);
            Some(Guard)
        } else {
            None
        }
    }

    /// 抽 `limit` 个节点地址，返回（最小地址、最大地址、样本数）。
    pub fn sample_addrs<T: Data>(root: &Node<T>, limit: usize) -> (usize, usize, usize) {
        fn walk<T: Data>(n: &Node<T>, out: &mut Vec<usize>, limit: usize) {
            if out.len() >= limit {
                return;
            }
            out.push(n as *const Node<T> as usize);
            for e in n.edges.iter() {
                if out.len() >= limit {
                    return;
                }
                walk(&e.node, out, limit);
            }
        }
        let mut v = Vec::new();
        walk(root, &mut v, limit);
        let lo = v.iter().copied().min().unwrap_or(0);
        let hi = v.iter().copied().max().unwrap_or(0);
        (lo, hi, v.len())
    }
}

/// 树中可存储的数据：需可判等去重。
pub trait Data: Clone + Eq + Hash {}
impl<T: Clone + Eq + Hash> Data for T {}

/// 一条边：label 为 token（字面 0..=255，特殊 256..=259），按 label 升序排列。
pub struct LitEdge<T: Data> {
    pub label: Token,
    pub node: Box<Node<T>>,
}

/// 前缀树节点。
///
/// 内存布局（2026-12-10 改）：三个变长数组都用 `Box<[T]>` 而不是 `Vec<T>`
/// （`Vec` 三件套 24 B、`Box<[T]>` 两件套 16 B，每节点省 8 B），prefix 用 1 字节打包。
/// 代价：构建期插入/删除要重建一次数组（`into_vec()` → 改 → `into_boxed_slice()`），
/// 只发生在装载与剪枝阶段；前缀拆分要复制剩余字节。
pub struct Node<T: Data> {
    /// 叶值（同一模式可挂多条规则）。
    pub leaf: Option<Box<[T]>>,
    /// 公共前缀，1 字节打包编码（[`super::compact`]）。
    pub prefix: Box<[u8]>,
    /// 子边：字面 label 0..=255 升序在前，特殊 token 256..=259 在后。
    pub edges: Box<[LitEdge<T>]>,
}

impl<T: Data> Default for Node<T> {
    fn default() -> Self {
        Self {
            leaf: None,
            prefix: Box::default(),
            edges: Box::default(),
        }
    }
}

impl<T: Data> Node<T> {
    pub fn is_leaf(&self) -> bool {
        self.leaf.is_some()
    }

    /// 一次反向扫描取回尾部全部特殊子边（`*`/`^`/`|`），下标＝`标签 - 256`。
    ///
    /// 依据构建期不变量：`edges` 按 `label` 升序，特殊标签 256..=259 全排在字面边之后，
    /// 且特殊边最多 3 条（`||` 257 不入树）。因此反向扫描遇到第一条字面边即停，
    /// **比较次数上界 4 且与扇出无关（O(1)）**；旧实现按 label 从小到大正向扫三次，
    /// 找 `*`(256) 必须跨过全部字面边，成本 3×O(扇出)——实测占全部边比较的 47%。
    #[inline]
    fn special_children(&self) -> [Option<&Node<T>>; 4] {
        #[cfg(any(test, feature = "tree-probe"))]
        if probe::on() {
            probe::special_batch_lookup(self.edges.len());
        }
        let mut out: [Option<&Node<T>>; 4] = [None; 4];
        for e in self.edges.iter().rev() {
            #[cfg(any(test, feature = "tree-probe"))]
            if probe::on() {
                probe::special_batch_cmp(self.edges.len());
            }
            if e.label < 256 {
                break;
            }
            out[(e.label - 256) as usize] = Some(e.node.as_ref());
        }
        out
    }

    fn edge_index(&self, label: Token) -> std::result::Result<usize, usize> {
        #[cfg(any(test, feature = "tree-probe"))]
        if probe::on() {
            probe::edge_lookup(label, self.edges.len());
        }
        // 小扇出线性扫（Go node.go:82：≤24 条线性比二分快）；大扇出二分。
        if self.edges.len() <= EDGE_LINEAR_SCAN_MAX {
            for (i, e) in self.edges.iter().enumerate() {
                #[cfg(any(test, feature = "tree-probe"))]
                if probe::on() {
                    probe::edge_cmp_at(label, self.edges.len());
                }
                if e.label == label {
                    #[cfg(any(test, feature = "tree-probe"))]
                    if probe::on() {
                        probe::edge_hit(label, self.edges.len());
                    }
                    return Ok(i);
                }
                if e.label > label {
                    return Err(i);
                }
            }
            return Err(self.edges.len());
        }
        // 大扇出：手写二分（与 `binary_search_by_key` 同语义，只为能把每次探测计入探针）。
        let mut lo = 0usize;
        let mut hi = self.edges.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            #[cfg(any(test, feature = "tree-probe"))]
            if probe::on() {
                probe::edge_cmp_at(label, self.edges.len());
            }
            if self.edges[mid].label < label {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < self.edges.len() && self.edges[lo].label == label {
            #[cfg(any(test, feature = "tree-probe"))]
            if probe::on() {
                probe::edge_hit(label, self.edges.len());
            }
            Ok(lo)
        } else {
            Err(lo)
        }
    }

    pub fn get_edge(&self, label: Token) -> Option<&Node<T>> {
        self.edge_index(label)
            .ok()
            .map(|i| self.edges[i].node.as_ref())
    }

    fn add_edge(&mut self, label: Token, node: Box<Node<T>>) {
        match self.edge_index(label) {
            Ok(i) => self.edges[i].node = node,
            Err(i) => {
                // Box<[T]> 无容量，插入需重建一次数组（仅装载期发生）。
                let mut v = std::mem::take(&mut self.edges).into_vec();
                v.insert(i, LitEdge { label, node });
                self.edges = v.into_boxed_slice();
            }
        }
    }

    /// 收集本节点子树下全部叶值（诊断用）。
    pub fn value_count(&self) -> usize {
        let mut n = self.leaf.as_ref().map(|l| l.len()).unwrap_or(0);
        for e in self.edges.iter() {
            n += e.node.value_count();
        }
        n
    }

    /// 收集本节点子树的规模统计（诊断用，只读）。
    pub fn stats(&self) -> TreeStats {
        let tokens = token_count(&self.prefix);
        let mut stats = TreeStats {
            nodes: 1,
            prefix_tokens: tokens,
            // Box<[T]> 没有独立容量：容量恒等于长度（装载尾部已精确分配）。
            prefix_capacity: tokens,
            prefix_bytes: self.prefix.len(),
            edges: self.edges.len(),
            edge_capacity: self.edges.len(),
            ..Default::default()
        };
        if let Some(leaf) = self.leaf.as_ref() {
            stats.leaf_lists = 1;
            stats.leaf_values = leaf.len();
            stats.leaf_capacity = leaf.len();
        }
        for edge in self.edges.iter() {
            stats.merge(&edge.node.stats());
        }
        stats
    }

    /// 对应 Go 的 `Compact`。本移植的变长数组已是 `Box<[T]>`（精确尺寸），
    /// 这里不再有容量可收缩，仅保留递归遍历以维持既有调用契约。
    pub fn compact(&mut self) {
        for e in self.edges.iter_mut() {
            e.node.compact();
        }
    }

    /// 追加匹配项到调用方缓冲（零分配：不新建 `Vec`）。
    ///
    /// 与 `traverse` 结果同序同集合：`traverse` 只是"新 `Vec` ＋ 调用本函数"的包装。
    /// 请求热路径（`Tree::get_into_identity`）按遍历起点复用它，把"每起点一次分配"
    /// 降到"每线程一次分配"。
    pub fn traverse_into(&self, url: &str, out: &mut Vec<T>) {
        self.traverse_bytes_into(url.as_bytes(), out);
    }

    pub fn traverse(&self, url: &str) -> Vec<T> {
        let mut out = Vec::new();
        // 按字节遍历：URL 是 &str，但模式 token 是字节，且通配回溯要在**每个字节位置**
        // 重开一次匹配。用 `&str` 切片时位置落在多字节字符中间会 panic（实测：
        // `/*/` 类通配模式 + 含非 ASCII 的 URL）。字节切片语义与逐字符一致，
        // 因为 `^` 分隔符集合只含 ASCII，不可能在 UTF-8 尾字节上成立。
        self.traverse_bytes_into(url.as_bytes(), &mut out);
        out
    }

    fn traverse_bytes_into(&self, url: &[u8], out: &mut Vec<T>) {
        let mut t = Traverser { n: self, data: out };
        t.traverse_prefix(&self.prefix, url);
    }

    /// 从"父边 label 已与 `url[0]` 比较命中"的位置进入**字面**子节点。
    ///
    /// 不变量：子节点 `prefix[0]` 必等于父边 label（`insert_packed` 直接以整段
    /// `packed` 建前缀、`split_or_descend` 以 `token_at(child.prefix, common)` 作边 label），
    /// 且该 label 已由边查找证明等于 `url[0]`。因此这里跳过一次**必然成立**的重复比较
    /// （旧实现每次都把同一字节再比一遍，占 `LIT_CMPS` 的约 20%）。
    fn traverse_into_after_literal(&self, url: &[u8], out: &mut Vec<T>) {
        debug_assert!(!self.prefix.is_empty(), "子节点 prefix 必以父边 label 开头");
        debug_assert!(!url.is_empty(), "字面边命中必然吃掉一个 URL 字节");
        let skip = token_width(&self.prefix, 0);
        let mut t = Traverser { n: self, data: out };
        t.traverse_prefix(&self.prefix[skip..], &url[1..]);
    }
}

struct Traverser<'a, T: Data> {
    n: &'a Node<T>,
    data: &'a mut Vec<T>,
}

impl<'a, T: Data> Traverser<'a, T> {
    fn traverse_prefix(&mut self, prefix: &[u8], url: &[u8]) {
        #[cfg(any(test, feature = "tree-probe"))]
        let _probe_guard = probe::enter(self.n.edges.len());
        // 字面量快进：打包字节 <0xFA 的都是可直接比较的字面量（对齐 Go traversePrefix 的
        // `prefix[0] < packWildcard` 循环）。
        let mut p = 0usize;
        let mut u = 0usize;
        while p < prefix.len() && u < url.len() && prefix[p] < PACK_WILDCARD {
            #[cfg(any(test, feature = "tree-probe"))]
            if probe::on() {
                probe::lit_cmp(1);
            }
            if prefix[p] != url[u] {
                return;
            }
            p += 1;
            u += 1;
        }
        let prefix = &prefix[p..];
        let url = &url[u..];

        if prefix.is_empty() {
            if let Some(leaf) = self.n.leaf.as_ref() {
                self.data.extend(leaf.iter().cloned());
            }
            // 68% 的节点是叶子（无子边）：先判空，省掉最多 3 次必然落空的边查找
            // （实测每次请求 3797 次节点访问里有 1443 次落在这类节点上）。
            if self.n.edges.is_empty() {
                return;
            }
            // 特殊边只扫一次尾部（≤3 条，见 `special_children`），代替最多 3 次正向全程扫。
            let specials = self.n.special_children();
            if url.is_empty() {
                // 顺序固定：anchor(`|`) → wildcard(`*`) → separator(`^`)。
                if let Some(c) = specials[SP_ANCHOR] {
                    c.traverse_bytes_into(&[], self.data);
                }
                if let Some(c) = specials[SP_WILDCARD] {
                    c.traverse_bytes_into(&[], self.data);
                }
                if let Some(c) = specials[SP_SEPARATOR] {
                    c.traverse_bytes_into(&[], self.data);
                }
            } else {
                let first = url[0];
                // 顺序固定：separator(若首字节是分隔符) → wildcard → 字面边。
                if is_separator(first) {
                    if let Some(c) = specials[SP_SEPARATOR] {
                        c.traverse_bytes_into(url, self.data);
                    }
                }
                if let Some(c) = specials[SP_WILDCARD] {
                    c.traverse_bytes_into(url, self.data);
                }
                if let Some(c) = self.n.get_edge(first as Token) {
                    c.traverse_into_after_literal(url, self.data);
                }
            }
            return;
        }

        if url.is_empty() {
            // 尾部的特殊 token（`^`/`|`/`*`）可以匹配串尾。
            if self.n.is_leaf()
                && prefix.len() == 1
                && (prefix[0] == PACK_ANCHOR
                    || prefix[0] == PACK_SEPARATOR
                    || prefix[0] == PACK_WILDCARD)
            {
                if let Some(leaf) = self.n.leaf.as_ref() {
                    self.data.extend(leaf.iter().cloned());
                }
            }
            return;
        }

        match prefix[0] {
            PACK_WILDCARD => {
                if prefix.len() == 1 {
                    self.traverse_wildcard_tail(url);
                } else {
                    match prefix[1] {
                        PACK_ANCHOR => self.traverse_prefix(&prefix[1..], &[]),
                        PACK_SEPARATOR => {
                            for i in 0..url.len() {
                                if is_separator(url[i]) {
                                    self.traverse_prefix(&prefix[1..], &url[i..]);
                                }
                            }
                        }
                        _ => {
                            // 目标字面字节：转义对取第二个字节。
                            let target = if prefix[1] == PACK_ESCAPE {
                                prefix[2]
                            } else {
                                prefix[1]
                            };
                            let mut off = 0usize;
                            while off < url.len() {
                                match url[off..].iter().position(|&b| b == target) {
                                    None => break,
                                    Some(idx) => {
                                        self.traverse_prefix(&prefix[1..], &url[off + idx..]);
                                        off += idx + 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            PACK_SEPARATOR => {
                if !is_separator(url[0]) {
                    return;
                }
                let mut i = 1usize;
                while i < url.len() && is_separator(url[i]) {
                    i += 1;
                }
                self.traverse_prefix(&prefix[1..], &url[1..]);
                if i > 1 {
                    self.traverse_prefix(&prefix[1..], &url[i..]);
                }
            }
            PACK_ESCAPE => {
                // 0xFA..=0xFF 的字面字节：整对比。
                if url[0] == prefix[1] {
                    self.traverse_prefix(&prefix[2..], &url[1..]);
                }
            }
            // PACK_ANCHOR / PACK_DOMAIN：只出现在模式首或串尾，串中不可能匹配。
            _ => {}
        }
    }

    /// `*` 位于 prefix 末尾：只在实际可能出现子边起点处分发，避免 O(n²)。
    fn traverse_wildcard_tail(&mut self, url: &[u8]) {
        // 通配吞掉整个剩余串。
        self.traverse_prefix(&[], &[]);

        let n = self.n;
        if n.edges.is_empty() {
            return;
        }
        // 特殊边一次反向扫描取回（≤3 条），代替两次从头正向扫。
        let specials = n.special_children();
        let sep = specials[SP_SEPARATOR];
        let wild = specials[SP_WILDCARD];
        // 字面边集合用 256 位 bitmap（栈上，无分配）；旧实现每次调用建一个 HashSet。
        let mut literal = ByteSet::new();
        for e in n.edges.iter() {
            if e.label < 256 {
                literal.add(e.label as u8);
            }
        }

        for i in 0..url.len() {
            let ch = url[i];
            if let Some(c) = sep {
                if is_separator(ch) {
                    c.traverse_bytes_into(&url[i..], self.data);
                }
            }
            if let Some(c) = wild {
                c.traverse_bytes_into(&url[i..], self.data);
            }
            if literal.has(ch) {
                if let Some(child) = n.get_edge(ch as Token) {
                    child.traverse_into_after_literal(&url[i..], self.data);
                }
            }
        }
    }
}

/// 插入入口：把 token 序列打包后走 [`insert_packed`]。
pub fn insert_rec<T: Data>(node: &mut Node<T>, tokens: &[Token], value: T) {
    let packed = super::compact::pack(tokens);
    insert_packed(node, &packed, value);
}

/// 插入的递归实现（Go 用 parent/child 指针循环，这里用递归 + `mem::take` 等价）。
///
/// `packed` 是 1 字节打包后的 token 序列；`packed[0]` 对应的 token 就是本层边标签。
fn insert_packed<T: Data>(node: &mut Node<T>, packed: &[u8], value: T) {
    if packed.is_empty() {
        match node.leaf.as_mut() {
            Some(leaf) => {
                // 同一模式重复出现时追加一次值（仅装载期，实测只占叶池的 ~18%）。
                let mut v = std::mem::take(leaf).into_vec();
                v.push(value);
                *leaf = v.into_boxed_slice();
            }
            None => node.leaf = Some(vec![value].into_boxed_slice()),
        }
        return;
    }

    let label = token_at(packed, 0);
    let idx = match node.edge_index(label) {
        Ok(i) => i,
        Err(i) => {
            // 新边：整段剩余 token 直接成为子节点前缀（前缀压缩）。
            let mut v = std::mem::take(&mut node.edges).into_vec();
            v.insert(
                i,
                LitEdge {
                    label,
                    node: Box::new(Node {
                        prefix: packed.to_vec().into_boxed_slice(),
                        leaf: Some(vec![value].into_boxed_slice()),
                        ..Default::default()
                    }),
                },
            );
            node.edges = v.into_boxed_slice();
            return;
        }
    };
    split_or_descend(node.edges[idx].node.as_mut(), packed, value);
}

fn split_or_descend<T: Data>(child: &mut Node<T>, packed: &[u8], value: T) {
    let common = common_prefix_len(packed, &child.prefix);
    if common == child.prefix.len() {
        insert_packed(child, &packed[common..], value);
        return;
    }

    // 需要分裂：把 child 换成一个共享前缀的包装节点。
    // 注意 `common` 一定 ≥ 1 且落在 token 边界上（进入本层前已按首 token 匹配过边标签，
    // 且 `common_prefix_len` 不会切开转义对），所以包装节点的 `prefix[0]` 仍等于父边 label。
    let mut wrapper = Node {
        prefix: packed[..common].to_vec().into_boxed_slice(),
        ..Default::default()
    };
    let old_label = token_at(&child.prefix, common);
    let rest_prefix = child.prefix[common..].to_vec().into_boxed_slice();

    let mut old = std::mem::take(child);
    old.prefix = rest_prefix;
    wrapper.add_edge(old_label, Box::new(old));

    if common == packed.len() {
        wrapper.leaf = Some(vec![value].into_boxed_slice());
    } else {
        let new_label = token_at(packed, common);
        wrapper.add_edge(
            new_label,
            Box::new(Node {
                prefix: packed[common..].to_vec().into_boxed_slice(),
                leaf: Some(vec![value].into_boxed_slice()),
                ..Default::default()
            }),
        );
    }
    *child = wrapper;
}

/// 后序剪枝的栈帧。
struct PruneFrame<T: Data> {
    node: *mut Node<T>,
    parent: *mut Node<T>,
    /// 下一条待访问的边下标（父帧里就是"刚进过的子边"的下一个位置）。
    next_edge: usize,
}

/// 按值剪枝并摘除空节点，返回删除的值个数。
///
/// 合并特殊边之后只剩一条边数组：帧里不再需要"处理到第几个特殊槽"的状态，
/// 摘边一律按 `parent.next_edge - 1` 回退，BUG-03 那类"特殊子树被漏判死"的结构性
/// 隐患同时消失（`leaf.is_none() && edges.is_empty()` 就是完整的存活判定）。
pub fn prune_subtree<T: Data, F>(root: &mut Node<T>, drop_value: &F) -> usize
where
    F: Fn(&T) -> bool,
{
    let mut removed = 0usize;
    let mut stack: Vec<PruneFrame<T>> = Vec::with_capacity(64);
    stack.push(PruneFrame {
        node: root as *mut Node<T>,
        parent: std::ptr::null_mut(),
        next_edge: 0,
    });

    while !stack.is_empty() {
        let top = stack.len() - 1;
        // SAFETY: 栈中每个指针都指向本树内仍存活的节点；节点只在它自己的帧出栈时
        // 摘除，摘除后不再访问其指针（父帧只摘边、不进节点）。
        unsafe {
            let cur = stack[top].node;
            let next_edge = stack[top].next_edge;
            // 显式取引用：`Box<[T]>` 的 `len()` 会让 `(*cur).edges.len()` 触发
            // `dangerous_implicit_autorefs`（对裸指针目标隐式建引用）。
            let edges_ref: &mut Box<[LitEdge<T>]> = &mut (*cur).edges;
            if next_edge < edges_ref.len() {
                stack[top].next_edge += 1;
                let child_ptr = edges_ref[next_edge].node.as_mut() as *mut Node<T>;
                stack.push(PruneFrame {
                    node: child_ptr,
                    parent: cur,
                    next_edge: 0,
                });
                continue;
            }

            // 所有子树处理完：过滤本节点叶值
            if let Some(leaf) = (&mut (*cur).leaf).as_mut() {
                let old = std::mem::take(leaf).into_vec();
                let mut kept = Vec::with_capacity(old.len());
                for v in old {
                    if drop_value(&v) {
                        removed += 1;
                    } else {
                        kept.push(v);
                    }
                }
                (*cur).leaf = if kept.is_empty() {
                    None
                } else {
                    Some(kept.into_boxed_slice())
                };
            }

            let edges_empty = (&(*cur).edges).is_empty();
            let cur_leaf_none = (&(*cur).leaf).is_none();
            let dead = cur_leaf_none && edges_empty;
            let parent = stack[top].parent;
            stack.pop();

            if dead && !parent.is_null() {
                if let Some(p) = stack.last_mut() {
                    if p.next_edge > 0 {
                        let mut v = std::mem::take(&mut (*parent).edges).into_vec();
                        v.remove(p.next_edge - 1);
                        (*parent).edges = v.into_boxed_slice();
                        p.next_edge -= 1;
                    }
                }
            }
        }
    }
    removed
}
