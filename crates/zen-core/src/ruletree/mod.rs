//! 规则前缀树，对应 Go 侧 `internal/ruletree`。
//!
//! 结构：
//! - [`tokenize`]：把 adblock 模式拆成 token；`*`、`||`、`^`、`|` 是特殊 token，
//!   其它字符按字节作为字面 token。
//! - [`Node`]/[`Tree`]：三棵根（普通 / `||` 域边界 / `|` 行锚），带公共前缀压缩。
//! - [`Tree::get`]：对一条 URL 做多起点遍历（协议边界、`/`、`.`、其它遍历标记）。
//!
//! # W1：可变构建态 + 冻结态（2026-12-10）
//!
//! 旧实现是 `Tree { inner: Mutex<Roots<T>> }`，`get()` 每个请求都要取一次全局互斥锁。
//! Go 侧的契约是「`Insert`/`Compact` 不得与 `Get` 并发」（`zen-desktop/internal/ruletree/
//! ruletree.go:52-53`），本移植照此拆成两型：
//!
//! - [`TreeBuilder`]：装载期独占，写入方法全部要 `&mut self`，**没有内部同步**；
//! - [`Tree`]：冻结后只读，只有 `&self` 方法，**没有任何锁字段**。
//!
//! 发布方式由上层（`zen_rules::NetworkRules`）用原子指针完成：装载期可变 → [`TreeBuilder::freeze`]
//! → 冻结态被 `Arc` 持有并一次发布，请求期只做 `&` 共享读。
//!
//! 与 Go 侧的差异（见 `docs/BUGS.md`）：
//! - Go 的 `Get` 用 `map` 去重后遍历，返回顺序是随机的（映射迭代顺序），
//!   因此同一条请求命中的多条规则"谁先谁后"不可复现；本移植改为**按首次
//!   出现顺序稳定去重**，让拦截优先级可复现（BUG-02）。

mod node;
mod tokenize;
/// 前缀 1 字节打包编码（对齐 Go `compact.go`）。私有模块：对外只经 `Node` 体现。
mod compact;
/// 冻结态扁平 arena（节点/边/前缀/叶值四个池 + u32 索引）。
mod arena;
/// A2-full（2026-12-17）：池化构建器，直接产出冻结 arena（跳过盒装树）。
mod poolbuild;

pub use node::{Data, LitEdge, Node};
/// 冻结态 arena 的节点/边结构宽度（探针按此算真实占用）。
pub use arena::{EDGE_BYTES as ARENA_EDGE_BYTES, NODE_BYTES as ARENA_NODE_BYTES};
/// 遍历计数探针（`cfg(test)` 或 `feature = "tree-probe"`）。
#[cfg(any(test, feature = "tree-probe"))]
pub use node::probe;
pub use tokenize::{
    is_separator, is_traversal_marker, tokenize, Token, TOKEN_ANCHOR, TOKEN_DOMAIN_BOUNDARY,
    TOKEN_SEPARATOR, TOKEN_WILDCARD,
};

use std::collections::HashSet;
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher};

/// 树结构的规模统计（诊断用，不参与匹配；用于定位内存构成）。
#[derive(Debug, Default, Clone, Copy)]
pub struct TreeStats {
    /// 节点数（三棵根合计）。
    pub nodes: usize,
    /// 节点 `prefix` 实际长度合计（token 数）。
    pub prefix_tokens: usize,
    /// 节点 `prefix` 容量合计（token 数，用于估算堆占用）。
    pub prefix_capacity: usize,
    /// 节点 `prefix` 实际占用的堆字节合计。
    ///
    /// 与 `prefix_capacity`（逻辑 token 数）分开记：2026-12-10 前缀改 1 字节打包后，
    /// 一个 token 不再固定占 `size_of::<Token>()` 字节（字面量 1B、0xFA-0xFF 转义 2B），
    /// 只有这个字段是真实堆占用。`rules_mem` 打印的 `prefix_cap` 仍是 token 数。
    pub prefix_bytes: usize,
    /// 叶子列表个数（`leaf: Some(Vec)` 的个数）。
    pub leaf_lists: usize,
    /// 叶值总个数。
    pub leaf_values: usize,
    /// 叶值容量合计。
    pub leaf_capacity: usize,
    /// 字面边个数。
    pub edges: usize,
    /// 字面边容量合计。
    pub edge_capacity: usize,
    /// 统计对象是**冻结态 arena**（`true`）还是**盒装构建态**（`false`）。
    ///
    /// `estimated_bytes` 两种形态的单节点/单边宽度不同（arena 12 B/2 B + 哨兵，盒装 48 B/16 B），
    /// 因此显式记形态而不是靠调用方记。
    pub frozen_arena: bool,
}

impl TreeStats {
    fn merge(&mut self, other: &Self) {
        self.nodes += other.nodes;
        self.prefix_tokens += other.prefix_tokens;
        self.prefix_capacity += other.prefix_capacity;
        self.prefix_bytes += other.prefix_bytes;
        self.leaf_lists += other.leaf_lists;
        self.leaf_values += other.leaf_values;
        self.leaf_capacity += other.leaf_capacity;
        self.edges += other.edges;
        self.edge_capacity += other.edge_capacity;
        self.frozen_arena |= other.frozen_arena;
    }

    /// 按结构估算的堆字节数（不含分配器头部/对齐开销）：节点结构体 + prefix 数组
    /// + 叶子 Vec + 字面边 Vec。用于判断"规则树 vs 规则对象"谁是内存大头。
    pub fn estimated_bytes<T: Data>(&self) -> usize {
        if self.frozen_arena {
            // 冻结态：节点/边是 Arena 的定宽 SoA 数组（无对齐填充、无 per-node 分配）。
            // 三张节点索引表各带 1 个 u32 哨兵（长度 = 节点数+1），故按节点数×12 B 之外
            // 再加一次哨兵字节（与 `Arena::from_roots` 的预分配口径一致）。
            self.nodes * arena::NODE_BYTES
                + arena::NODE_TABLES_SENTINEL_BYTES
                + self.prefix_bytes
                + self.leaf_values * std::mem::size_of::<T>()
                + self.edges * arena::EDGE_BYTES
        } else {
            self.nodes * std::mem::size_of::<Node<T>>()
                + self.prefix_bytes
                + self.leaf_capacity * std::mem::size_of::<T>()
                + self.edge_capacity * std::mem::size_of::<LitEdge<T>>()
        }
    }
}

// --- W1-FROZEN-BEGIN：以下是冻结态定义与只读实现，源码不得出现任何注入同步原语的类型/方法 ---
// （静态断言见 tests::frozen_tree_source_contains_no_locks）

/// 三棵根：普通模式 / `||` 域边界 / `|` 行锚。构建态与冻结态共用同一份结构。
struct Roots<T: Data> {
    root: Node<T>,
    /// 以 `||` 开头的模式。
    domain_boundary_root: Node<T>,
    /// 以 `|` 开头的模式。
    anchor_root: Node<T>,
}

/// 查询用的可复用缓冲：去重集、临时 traverse 输出、最终结果。
///
/// 目的：`Roots::get` 原先每次请求都新建 `Vec`＋`HashSet`，且**每个遍历起点**
/// 又各新建一个 `Vec`（一段 URL 里有十几个分隔符 ⇒ 十几个分配/请求）。
/// 这三块缓冲由调用方持有并跨请求复用（例如 `crates\zen-rules\src\store.rs` 的
/// `thread_local!`），因此请求路径上不再分配。
///
/// 与线程的关系：缓冲是**线程本地**的——一个代理工作线程一份，互不共享、无需加锁。
/// 容量有界：单块容量超过 `CAP` 时在下次使用前丢弃重建（防线程池长命线程无限增长）。
#[derive(Debug)]
pub struct TreeScratch<T> {
    out: Vec<T>,
    seen: HashSet<T>,
    tmp: Vec<T>,
}

impl<T: Data> TreeScratch<T> {
    /// 缓冲容量上限（条目数）。超过后丢弃重建，避免长命线程持有超大缓冲。
    pub const CAP: usize = 8192;

    pub fn new() -> Self {
        Self {
            out: Vec::new(),
            seen: HashSet::new(),
            tmp: Vec::new(),
        }
    }

    /// 结果条目（`Tree::get_into` 调用后有效）。
    pub fn items(&self) -> &[T] {
        &self.out
    }

    /// 容量回收：超过上限就换新缓冲（下一次分配，换取有界内存）。
    pub fn trim(&mut self) {
        if self.out.capacity() > Self::CAP {
            self.out = Vec::new();
        }
        if self.tmp.capacity() > Self::CAP {
            self.tmp = Vec::new();
        }
        if self.seen.capacity() > Self::CAP {
            self.seen = HashSet::new();
        }
    }
}

impl<T: Data> Default for TreeScratch<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// `usize` 身份键（`Arc::as_ptr`）专用哈希器：一次移位＋乘法，取代默认 SipHash13。
///
/// 键是**指针地址**而非用户输入：不存在哈希洪水攻击面，故无需随机化；
/// `Arc` 分配按 16 字节对齐 ⇒ 低 4 位恒为 0，先右移再乘黄金比把熵扩散到低位
/// （hashbrown 用低位选桶）。
#[derive(Default)]
struct PtrHasher(u64);

impl Hasher for PtrHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    /// 回退路径：`Hash for usize` 只应走 [`PtrHasher::write_usize`]；其它写入按
    /// FNV-1a 混入，保持 `Hasher` 契约（不改变任何去重结果，只影响桶分布）。
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    fn write_usize(&mut self, n: usize) {
        self.0 = ((n as u64) >> 4).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

/// 身份键去重缓冲：`seen` 只存 `Arc::as_ptr as usize`，**不再哈希规则正文**。
///
/// 与 [`TreeScratch`] 的区别只在去重键：键由调用方经
/// [`Tree::get_into_identity`] 的 `key` 闭包提供（规则存储传 `PatternedRule::dedup_key`），
/// 集合语义由调用方保证（"内容相等的元素是同一个 `Arc`"）。三块缓冲由调用方持有、
/// 跨请求复用，请求路径零分配；`seen` 用 [`PtrHasher`]（无操作哈希，只保留扩散乘法）。
pub struct IdentityTreeScratch<T> {
    out: Vec<T>,
    tmp: Vec<T>,
    seen: HashSet<usize, BuildHasherDefault<PtrHasher>>,
}

impl<T> IdentityTreeScratch<T> {
    /// 缓冲容量上限（条目数）。超过后丢弃重建，避免长命线程持有超大缓冲。
    pub const CAP: usize = 8192;

    pub fn new() -> Self {
        Self {
            out: Vec::new(),
            tmp: Vec::new(),
            seen: HashSet::default(),
        }
    }

    /// 结果条目（`Tree::get_into_identity` 调用后有效）。
    pub fn items(&self) -> &[T] {
        &self.out
    }

    /// 容量回收：超过上限就换新缓冲（下一次分配，换取有界内存）。
    pub fn trim(&mut self) {
        if self.out.capacity() > Self::CAP {
            self.out = Vec::new();
        }
        if self.tmp.capacity() > Self::CAP {
            self.tmp = Vec::new();
        }
        if self.seen.capacity() > Self::CAP {
            self.seen = HashSet::default();
        }
    }
}

impl<T> Default for IdentityTreeScratch<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// 去重后追加（保持首次出现顺序，与 `Roots::get` 原语义一致）。
///
/// 去重键由 `key` 给出：泛型路径传 `T::clone`（内容相等，语义与旧实现逐位等价），
/// 规则存储热路径传身份键（`Arc::as_ptr as usize`，见 `Tree::get_into_identity`）。
fn push_dedup<T, K, S, F>(seen: &mut HashSet<K, S>, out: &mut Vec<T>, items: &[T], key: &F) -> usize
where
    T: Clone,
    K: Eq + Hash,
    S: BuildHasher,
    F: Fn(&T) -> K,
{
    let mut skipped = 0usize;
    for it in items {
        if seen.insert(key(it)) {
            out.push(it.clone());
        } else {
            skipped += 1;
        }
    }
    skipped
}

impl<T: Data> Roots<T> {
    fn new() -> Self {
        Self {
            root: Node::default(),
            domain_boundary_root: Node::default(),
            anchor_root: Node::default(),
        }
    }

    /// 查询与 URL 匹配的全部数据（稳定去重，按首次出现顺序）。
    ///
    /// 零锁：只读结构。W1 之前这里每次调用都要取一次全局互斥锁。
    fn get(&self, url: &str) -> Vec<T> {
        let mut scratch = TreeScratch::new();
        self.get_into(url, &mut scratch);
        scratch.out
    }

    /// 与 [`Roots::get`] 同语义，但把结果写进可复用的 `scratch`（零分配）。
    fn get_into(&self, url: &str, scratch: &mut TreeScratch<T>) {
        let TreeScratch { out, seen, tmp } = scratch;
        // 泛型路径：去重键仍是元素自身（内容相等）——与旧 `HashSet<T>` 实现逐位等价。
        let _ = self.get_into_by(url, out, tmp, seen, T::clone);
    }

    /// 与 [`Roots::get_into`] 同语义，但去重键由 `key` 提供（身份键路径）。
    ///
    /// 返回值＝被去重跳过的候选条数（诊断用，与 `out` 长度相加＝候选总数）。
    fn get_into_by<K, S, F>(
        &self,
        url: &str,
        out: &mut Vec<T>,
        tmp: &mut Vec<T>,
        seen: &mut HashSet<K, S>,
        key: F,
    ) -> usize
    where
        K: Eq + Hash,
        S: BuildHasher,
        F: Fn(&T) -> K,
    {
        let mut skipped = 0usize;
        seen.clear();
        out.clear();
        tmp.clear();

        self.anchor_root.traverse_into(url, tmp);
        skipped += push_dedup(seen, out, tmp, &key);
        tmp.clear();
        self.root.traverse_into(url, tmp);
        skipped += push_dedup(seen, out, tmp, &key);

        // 遍历起点：`scheme://` 之后的 host 起点，以及各类分隔符。
        let scheme_end = url.find("://");
        let host_start = match scheme_end {
            Some(i) => i + 3,
            None => 0,
        };
        let host_end = url[host_start.min(url.len())..]
            .find(|c| c == '/' || c == '?')
            .map(|i| i + host_start);

        let bytes = url.as_bytes();
        let mut traverse_next = false;
        for i in 1..bytes.len() {
            let c = bytes[i];
            if traverse_next {
                tmp.clear();
                self.root.traverse_into(&url[i..], tmp);
                skipped += push_dedup(seen, out, tmp, &key);
                traverse_next = is_traversal_marker(c);
            } else if is_traversal_marker(c) {
                tmp.clear();
                self.root.traverse_into(&url[i..], tmp);
                skipped += push_dedup(seen, out, tmp, &key);
                traverse_next = true;
            }

            if i == host_start {
                tmp.clear();
                self.domain_boundary_root.traverse_into(&url[i..], tmp);
                skipped += push_dedup(seen, out, tmp, &key);
            }
            if i > host_start && (host_end.is_none() || Some(i) < host_end) {
                if c == b'.' {
                    tmp.clear();
                    self.domain_boundary_root
                        .traverse_into(&url[i + 1..], tmp);
                    skipped += push_dedup(seen, out, tmp, &key);
                }
            }
        }
        skipped
    }

    fn insert(&mut self, pattern: &str, value: T) {
        if pattern.is_empty() {
            return;
        }
        let tokens = tokenize(pattern);
        if tokens.is_empty() {
            return;
        }
        if tokens[1..].contains(&TOKEN_DOMAIN_BOUNDARY) {
            return;
        }
        let (start, rest): (&mut Node<T>, &[Token]) = match tokens[0] {
            TOKEN_DOMAIN_BOUNDARY => (&mut self.domain_boundary_root, &tokens[1..]),
            TOKEN_ANCHOR => (&mut self.anchor_root, &tokens[1..]),
            _ => (&mut self.root, &tokens[..]),
        };
        node::insert_rec(start, rest, value);
    }

    fn compact(&mut self) {
        self.root.compact();
        self.domain_boundary_root.compact();
        self.anchor_root.compact();
    }

    fn prune_values<F>(&mut self, drop: F) -> usize
    where
        F: Fn(&T) -> bool,
    {
        let mut removed = 0usize;
        removed += node::prune_subtree(&mut self.anchor_root, &drop);
        removed += node::prune_subtree(&mut self.domain_boundary_root, &drop);
        removed += node::prune_subtree(&mut self.root, &drop);
        removed
    }

    fn value_count(&self) -> usize {
        self.root.value_count()
            + self.domain_boundary_root.value_count()
            + self.anchor_root.value_count()
    }

    fn mem_stats(&self) -> TreeStats {
        let mut stats = TreeStats::default();
        stats.merge(&self.root.stats());
        stats.merge(&self.domain_boundary_root.stats());
        stats.merge(&self.anchor_root.stats());
        stats
    }
}

/// 冻结态规则前缀树：结构在冻结之后**永不变化**，匹配路径只有 `&self`。
///
/// 并发契约（与 Go `ruletree.go:52-53` 一致）：`Get` 可被任意多线程并发调用；
/// 写入只能发生在冻结之前的 [`TreeBuilder`] 上。
///
/// # 内存形态（2026-12-12）
///
/// 冻结时把三棵盒装树**摊平成 [`arena::Arena`]**（节点 12 B/个 + 3×4 B 哨兵、边 2 B/条 + 前缀池 +
/// 叶值池，全部定宽 SoA 数组），原 `Box<Node>` 递归树在转换过程中被逐个释放。
/// 同一语料树片段 112.4 MB → 61.9 MB（−45%），判定逐位不变（`parity_engine` 哈希同 HEAD）。
/// 拆账与失效条件见 `docs/MEM_ARENA.md`。
pub struct Tree<T: Data> {
    arena: arena::Arena<T>,
    /// 三棵根在 arena 里的节点 id，顺序同 [`Roots`] 字段声明：
    /// `[普通模式根, `||` 域边界根, `|` 行锚根]`。
    root_ids: [u32; 3],
    /// 冻结期算好的结构统计（`mem_stats` 直接返回，不再遍历）。
    stats: TreeStats,
    /// **兼容壳**：arena 化后 `Tree` 已不持有 `Node`，但 `zen_rules::store::FrozenRuleStore::
    /// tree_root()`（诊断 API，仅 `tests/tree_probe.rs` 用）签名是 `Option<&Node<T>>`。
    /// 这里保留一个空节点让它继续编译；新代码改用 [`Tree::root_ids`] / [`Tree::node_count`]
    /// 等 arena 访问器。删掉 store.rs 的 `tree_root()` 后本字段一并删除。
    compat_root: Node<T>,
}

/// 冻结态单棵根的只读视图：`(arena, 节点 id)` 的轻量包装。
///
/// 存在的理由：`networkrules.rs` 的 PASS J 遍历画像用 `tree.roots()` 逐起点计时
/// （`root_j.traverse(url)` / `root_j.get_edge(token)`）。arena 化后不能返回 `&Node`，
/// 用本视图保持那两处调用点**零改动**。
pub struct RootView<'a, T: Data> {
    arena: &'a arena::Arena<T>,
    id: u32,
}

impl<T: Data> RootView<'_, T> {
    /// 从本根整段前缀遍历，返回命中项（与旧 `Node::traverse` 同序同集合）。
    pub fn traverse(&self, url: &str) -> Vec<T> {
        let mut out = Vec::new();
        self.arena.traverse_into(self.id, url, &mut out);
        out
    }

    /// 同 [`RootView::traverse`]，结果追加进调用方缓冲（零分配）。
    pub fn traverse_into(&self, url: &str, out: &mut Vec<T>) {
        self.arena.traverse_into(self.id, url, out);
    }

    /// 子边查找：返回子节点 id（无该边返回 `None`）。对应旧 `Node::get_edge`。
    pub fn get_edge(&self, label: Token) -> Option<u32> {
        self.arena.get_edge(self.id, label)
    }
}

impl<T: Data> Tree<T> {
    /// 查询与 URL 匹配的全部数据（稳定去重，按首次出现顺序）。零锁、零原子写。
    pub fn get(&self, url: &str) -> Vec<T> {
        let mut scratch = TreeScratch::new();
        self.get_into(url, &mut scratch);
        scratch.out
    }

    /// 与 [`Tree::get`] 同语义，结果写进调用方复用的 `scratch`（请求路径零分配）。
    pub fn get_into(&self, url: &str, scratch: &mut TreeScratch<T>) {
        let TreeScratch { out, seen, tmp } = scratch;
        self.arena
            .get_into_by(&self.root_ids, url, out, tmp, seen, T::clone);
    }

    /// 身份键去重版 [`Tree::get_into`]：结果写进可复用的 `scratch`，去重键由 `key` 提供。
    ///
    /// 顺序/集合与 [`Tree::get_into`] 完全一致，**前提**：`key` 对"会被内容去重判为同一条"
    /// 的元素返回相同键（规则存储传 `Arc::as_ptr as usize`：装载期已按内容去重，
    /// 同内容规则在规则集里只有一份，故身份集合语义＝内容集合语义）。
    ///
    /// 为什么单列一个方法：`Data` 是 blanket impl（`T: Clone + Eq + Hash`），无法按类型
    /// 特化去重键；把键作为参数传入既保住 [`Tree::get`] 的泛型内容语义，又让规则存储
    /// 走 `O(1)` 身份键。
    /// 返回值＝被去重跳过的候选条数（诊断用；不参与语义）。
    pub fn get_into_identity<F>(&self, url: &str, scratch: &mut IdentityTreeScratch<T>, key: F) -> usize
    where
        F: Fn(&T) -> usize,
    {
        let IdentityTreeScratch { out, tmp, seen } = scratch;
        self.arena
            .get_into_by(&self.root_ids, url, out, tmp, seen, key)
    }

    /// 叶值总数（诊断用）。
    pub fn value_count(&self) -> usize {
        self.stats.leaf_values
    }

    /// 结构规模统计（诊断用；冻结期已算好，这里 O(1) 返回）。
    pub fn mem_stats(&self) -> TreeStats {
        self.stats
    }

    /// 兼容壳：返回空节点（arena 化后 `Tree` 不再持有盒装根）。
    ///
    /// 仅用于让 `zen_rules::store::FrozenRuleStore::tree_root()` 继续编译；
    /// 探针请改用 [`Tree::root_ids`] / [`Tree::node_count`] / [`Tree::node_table_span`]。
    /// 删掉 store.rs 的 `tree_root()` 后本方法一并删除。
    #[doc(hidden)]
    pub fn root(&self) -> &Node<T> {
        &self.compat_root
    }

    /// 探针用：三棵根（普通 / `||` / `|`）的只读视图，顺序同 `Roots` 字段声明。
    pub fn roots(&self) -> [RootView<'_, T>; 3] {
        [
            RootView {
                arena: &self.arena,
                id: self.root_ids[0],
            },
            RootView {
                arena: &self.arena,
                id: self.root_ids[1],
            },
            RootView {
                arena: &self.arena,
                id: self.root_ids[2],
            },
        ]
    }

    /// 三棵根在 arena 里的节点 id（顺序同 `Roots` 字段声明）。
    pub fn root_ids(&self) -> [u32; 3] {
        self.root_ids
    }

    /// 冻结态节点数。
    pub fn node_count(&self) -> usize {
        self.arena.node_count()
    }

    /// 冻结态边数。
    pub fn edge_count(&self) -> usize {
        self.arena.edge_count()
    }

    /// 前缀池字节数。
    pub fn prefix_bytes(&self) -> usize {
        self.arena.prefix_bytes()
    }

    /// 叶值总数（O(1)）。
    pub fn leaf_value_count(&self) -> usize {
        self.arena.leaf_value_count()
    }

    /// 探针用：`id` 节点的子边条数（扇出）。
    pub fn node_fanout(&self, id: u32) -> usize {
        self.arena.fanout(id)
    }

    /// 探针用：`id` 节点的叶值条数（0＝无叶）。
    pub fn node_leaf_len(&self, id: u32) -> usize {
        self.arena.leaf_len(id)
    }

    /// 探针用：节点表各数组的地址跨度 `(最低基址, 最高基址+长度)`。
    pub fn node_table_span(&self) -> Option<(usize, usize)> {
        self.arena.node_table_span()
    }

    /// 探针用：`id` 节点的打包前缀字节数。
    pub fn node_prefix_len(&self, id: u32) -> usize {
        self.arena.prefix_packed_len(id)
    }

    /// 探针用：`id` 节点的子节点 id 迭代器（按 label 升序）。
    pub fn node_child_ids(&self, id: u32) -> impl Iterator<Item = u32> + '_ {
        self.arena.child_ids(id)
    }
}
// --- W1-FROZEN-END ---

/// 可变构建态规则前缀树：装载期独占使用，写入方法全要 `&mut self`。
///
/// 与 [`Tree`] 的区别：这里没有任何内部同步（旧实现在此藏了一个互斥锁），
/// 调用方必须在单线程/独占上下文中驱动它，写完后 [`TreeBuilder::freeze`] 转成只读态。
pub struct TreeBuilder<T: Data> {
    roots: Roots<T>,
}

impl<T: Data> Default for TreeBuilder<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Data> TreeBuilder<T> {
    pub fn new() -> Self {
        Self {
            roots: Roots::new(),
        }
    }

    /// 插入一条模式（adblock 语法）与关联数据。
    ///
    /// 规则（与 Go 一致）：
    /// - 空模式忽略；
    /// - 除首位外再出现 `||` 的模式无法被树表达，直接忽略。
    pub fn insert(&mut self, pattern: &str, value: T) {
        self.roots.insert(pattern, value);
    }

    /// 只读查询（冻结前的临时读取，例如装载期测试/诊断；请求热路径不会走到这里）。
    pub fn get(&self, url: &str) -> Vec<T> {
        self.roots.get(url)
    }

    /// 收缩容量，减少内存占用（对应 Go 的 `Compact`）。
    pub fn compact(&mut self) {
        self.roots.compact();
    }

    /// 按值剪枝：`drop` 返回 true 的值被删除，随后自底向上摘除空节点。
    /// 返回删除的值个数。对应 Go 的 `PruneValues`。
    pub fn prune_values<F>(&mut self, drop: F) -> usize
    where
        F: Fn(&T) -> bool,
    {
        self.roots.prune_values(drop)
    }

    /// 叶值总数（诊断用）。
    pub fn value_count(&self) -> usize {
        self.roots.value_count()
    }

    /// 结构规模统计（诊断用；遍历整棵树，只读）。
    pub fn mem_stats(&self) -> TreeStats {
        self.roots.mem_stats()
    }

    /// 冻结成只读态（零拷贝：三棵根直接移动进 [`Tree`]）。
    ///
    /// 冻结后对 [`Tree`] 的匹配调用不会触碰任何锁/原子写；需要再装载时构建新的 builder。
    pub fn freeze(self) -> Tree<T> {
        self.freeze_inner(None)
    }

    /// F（2026-12-16）：冻结时用 `keep` 过滤叶值（`retain_by_identity` 延迟剪枝的落点）。
    pub fn freeze_filtered<K: Fn(&T) -> bool>(self, keep: K) -> Tree<T> {
        self.freeze_inner(Some(&keep))
    }

    fn freeze_inner(self, keep: Option<&dyn Fn(&T) -> bool>) -> Tree<T> {
        let Roots {
            root,
            domain_boundary_root,
            anchor_root,
        } = self.roots;
        // 摊平前先数一遍精确规模（约 10 ms/130 万节点）：arena 的 8 个 `Vec` 一次性
        // `with_capacity` 到位，避免倍增扩容留下的空余（不预分配实测多占 39.7 MB）。
        let measured = arena::Arena::<T>::measure(&[&root, &domain_boundary_root, &anchor_root]);
        let (arena, root_ids, stats) = arena::Arena::from_roots_with(
            [root, domain_boundary_root, anchor_root],
            measured,
            keep,
        );
        Tree {
            arena,
            root_ids,
            stats,
            compat_root: Node::default(),
        }
    }
}

/// A2-full（2026-12-17）：直落冻结 [`Tree`] 的池化构建入口（跳过盒装树）。
///
/// 与 `RuleStore::ensure_tree` + `Tree::freeze` 的插入集合/顺序同构：`pattern_of(item)`
/// 返回 `None` 的条目不进树（空模式、正则模式由调用方在此过滤）；返回 `Some(pattern)`
/// 的条目按 `items` 顺序插入（重复模式叶值保持插入顺序）。输出 arena 的节点布局与
/// 盒装树摊平逐项一致（BFS 编号、`child_id = ROOT_COUNT + 边下标`、三哨兵）。
///
/// 仅用于无逐叶过滤（`keep = None`）的冻结；`freeze_filtered` 仍走盒装树。
/// 是否由池化构建器接管（`flat && tree_keep.is_empty()`），以及线程数由
/// `poolbuild::pool_threads()`（`ZEN_POOL_THREADS`）决定；构建失败/小输入走串行同构路径。
#[doc(hidden)]
pub fn build_tree_pooled<T, F>(items: &[T], pattern_of: F) -> Tree<T>
where
    T: Data + Send + Sync,
    F: Fn(&T) -> Option<&str> + Sync,
{
    let threads = poolbuild::pool_threads();
    let (arena, stats) = poolbuild::build(items, &pattern_of, threads);
    Tree {
        arena,
        root_ids: [0, 1, 2],
        stats,
        compat_root: Node::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builder_with(patterns: &[&str]) -> TreeBuilder<String> {
        let mut builder = TreeBuilder::new();
        for p in patterns {
            builder.insert(p, (*p).to_string());
        }
        builder
    }

    fn tree_with(patterns: &[&str]) -> Tree<String> {
        builder_with(patterns).freeze()
    }

    #[test]
    fn domain_boundary_matches_domain_and_subdomains() {
        let t = tree_with(&["||example.com^"]);
        assert!(t.get("https://example.com/").contains(&"||example.com^".to_string()));
        assert!(t.get("https://ads.example.com/x").contains(&"||example.com^".to_string()));
        // 不是子域名边界的后缀不算匹配
        assert!(!t.get("https://notexample.com/").contains(&"||example.com^".to_string()));
        assert!(!t.get("https://example.com.evil.net/").contains(&"||example.com^".to_string()));
    }

    #[test]
    fn path_pattern_matches_anywhere() {
        let t = tree_with(&["/ads/banner."]);
        assert!(t.get("https://site.test/ads/banner.png").contains(&"/ads/banner.".to_string()));
        assert!(!t.get("https://site.test/logo.png").contains(&"/ads/banner.".to_string()));
    }

    #[test]
    fn separator_token() {
        // `^` 匹配分隔符或串尾
        let t = tree_with(&["||example.com^"]);
        assert!(!t.get("https://example.com").contains(&"||example.com^".to_string()) == false);
        assert!(t.get("https://example.com/path").contains(&"||example.com^".to_string()));
        assert!(t.get("https://example.com:8080/").contains(&"||example.com^".to_string()));
        // 字母紧邻不构成边界
        assert!(!t.get("https://example.company/").contains(&"||example.com^".to_string()));
    }

    #[test]
    fn wildcard_matches_anything() {
        let t = tree_with(&["/ad*img"]);
        assert!(t.get("https://x.test/ad/1/img.png").contains(&"/ad*img".to_string()));
        assert!(t.get("https://x.test/adimg").contains(&"/ad*img".to_string()));
        assert!(!t.get("https://x.test/ad/1/pic.png").contains(&"/ad*img".to_string()));
    }

    #[test]
    fn anchor_both_ends() {
        let t = tree_with(&["|https://exact.test/x|"]);
        assert!(t.get("https://exact.test/x").contains(&"|https://exact.test/x|".to_string()));
        assert!(!t.get("https://exact.test/xx").contains(&"|https://exact.test/x|".to_string()));
    }

    #[test]
    fn double_column_in_middle_is_rejected() {
        let mut builder = TreeBuilder::new();
        builder.insert("||a.com||b", "x".to_string());
        assert_eq!(builder.value_count(), 0);
        assert_eq!(builder.freeze().value_count(), 0);
    }

    #[test]
    fn get_is_stable_and_deduped() {
        let t = tree_with(&["||example.com^", "example"]);
        let a = t.get("https://example.com/");
        let b = t.get("https://example.com/");
        assert_eq!(a, b, "get must be deterministic");
        let mut deduped = a.clone();
        deduped.sort();
        deduped.dedup();
        assert_eq!(deduped.len(), a.len(), "no duplicates");
    }

    #[test]
    fn prune_removes_values_and_nodes() {
        let mut builder = builder_with(&["||a.test^", "||b.test^"]);
        let removed = builder.prune_values(|v| v.contains("a.test"));
        assert_eq!(removed, 1);
        let t = builder.freeze();
        assert!(t.get("https://a.test/").is_empty());
        assert_eq!(t.get("https://b.test/").len(), 1);
        assert_eq!(t.value_count(), 1);
    }

    #[test]
    fn compact_keeps_semantics() {
        let mut builder = builder_with(&["||one.test^", "/path/x", "|https://anchor.test/"]);
        builder.compact();
        let t = builder.freeze();
        assert_eq!(t.get("https://one.test/").len(), 1);
        assert_eq!(t.get("https://z.test/path/x").len(), 1);
        assert_eq!(t.get("https://anchor.test/").len(), 1);
    }

    /// BUG-03 回归：兄弟字面边被剪掉后，父节点只剩 `*` 子边。
    /// Go 的 `PruneValues` 会把这个父节点判"死"并摘除，导致 `/ad*banner` 整条规则消失；
    /// 本移植把"有任意子节点"计入存活，子树必须保留且仍能命中。
    #[test]
    fn prune_keeps_wildcard_subtree_after_sibling_removed() {
        let mut builder = builder_with(&["/ad*banner", "/ad"]);
        // "/ad" 与 "/ad*banner" 共享前缀 "/ad"，父节点上同时挂着字面边与 wildcard 边。
        let removed = builder.prune_values(|v| v == "/ad");
        assert_eq!(removed, 1, "只删 /ad");
        let t = builder.freeze();
        // wildcard 子树必须还在，且能命中
        assert_eq!(
            t.get("https://x.test/ad/1/banner.png"),
            vec!["/ad*banner".to_string()],
            "BUG-03: 剪枝后 * 子树被丢掉"
        );
        assert!(t.get("https://x.test/ad").is_empty(), "被删的值不应再命中");
    }

    /// BUG-03 另一半：剪枝必须能进入 `*`/`^`/`|` 子树删值（Go 漏删）。
    #[test]
    fn prune_visits_special_edges() {
        let mut builder = builder_with(&["/ad*banner"]);
        let removed = builder.prune_values(|v| v == "/ad*banner");
        assert_eq!(removed, 1);
        let t = builder.freeze();
        assert!(t.get("https://x.test/ad-1-banner.png").is_empty());
        assert_eq!(t.value_count(), 0);
    }

    // -----------------------------------------------------------------------
    // W1 编译期护栏：冻结态路径不得出现任何注入同步原语的类型或方法。
    //
    // 判据：`Tree` 定义区间（W1-FROZEN-BEGIN…END）源码不得出现锁类型/锁方法；
    // 一旦有人往冻结态里塞回锁，本测试立刻失败。`node.rs`/`tokenize.rs` 是冻结态
    // 的组成部分，同样纳入扫描（它们本来就没有锁，属于不变量而非巧合）。
    // -----------------------------------------------------------------------
    #[test]
    fn frozen_tree_source_contains_no_locks() {
        let sources: [(&str, &str); 3] = [
            ("arena.rs", include_str!("arena.rs")),
            ("node.rs", include_str!("node.rs")),
            ("tokenize.rs", include_str!("tokenize.rs")),
        ];
        for (name, src) in sources {
            for pattern in ["Mutex", "RwLock", ".lock(", ".read(", ".write("] {
                assert!(
                    !src.contains(pattern),
                    "冻结态源码 {name} 出现同步原语 {pattern:?}：Tree 必须零锁"
                );
            }
        }

        const SRC: &str = include_str!("mod.rs");
        let begin = SRC
            .find("W1-FROZEN-BEGIN")
            .expect("缺少冻结态区间起始标记");
        let end = SRC.find("W1-FROZEN-END").expect("缺少冻结态区间结束标记");
        let frozen = &SRC[begin..end];
        for pattern in ["Mutex", "RwLock", ".lock(", ".read(", ".write("] {
            assert!(
                !frozen.contains(pattern),
                "冻结态区间出现同步原语 {pattern:?}：Tree 必须零锁"
            );
        }
    }

    /// 冻结态必须可跨线程共享只读（`&Tree` 并发 `get` 的前提）。
    #[test]
    fn frozen_tree_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Tree<String>>();
        assert_send_sync::<TreeBuilder<String>>();
    }
}
