//! 冻结态前缀树的**扁平 arena**：定宽 SoA 节点表 + 边表 + 两个变长池。
//!
//! # 为什么（内存口径，2026-12-12）
//!
//! 冻结前的 [`Node`] 是"每节点三个 `Box<[T]>`"的递归树：`Node` 48 B（`leaf` 16 B +
//! `prefix` 16 B + `edges` 16 B），每条边 `LitEdge` 16 B（`Box<Node>` 8 B + `label`
//! 2 B + 对齐 6 B），且每个节点/前缀/边数组/叶数组各是一次独立分配。
//! 实测 31 张真实列表（923,143 条规则）：1,325,670 节点 + 1,325,664 边，
//! 树占 **112.4 MB**（= 48×节点 + 16×边 + 前缀 20.2 MB + 叶值 7.4 MB）。
//!
//! arena 化之后：节点 20 B/个、边 6 B/条（SoA 无对齐填充）、前缀与叶值仍按精确长度
//! 放在两个连续池里，**节点地址不再逐个分配**。同一语料实测 112.4 MB → 61.9 MB。
//!
//! # 布局（二阶压缩，2026-12-16 架构线 `opt/engine-memory`）
//!
//! `节点 id = 行号`；BFS 编号下有两个不变量，二阶压缩把"可由别的列推导"的列全部去掉：
//!
//! 1. **边的追加顺序＝子节点 id 顺序**：BFS 出队一个节点时按序给它的每条边分配下一个
//!    id 并追加一条边，而三个根占 id `0..=2` ⇒ 第 `e` 条边创建的子节点 id 恒等于
//!    `ROOT_COUNT + e`（`ROOT_COUNT = 3`）。边表只存标签列，不再存 `edge_child`。
//! 2. **三张索引表的起点按节点 id 单调**：`prefix` 池／边表／`leaf` 池都按出队（＝id）
//!    顺序追加，因此节点 `id` 的区间长度＝相邻两项之差。每张索引表末尾补 1 个哨兵
//!    （全树合计 3×4 B），`prefix_len`/`child_count`/`leaf_len` 三列随之消失。
//!
//! | 数组 | 宽度×长度 | 含义 |
//! |---|---|---|
//! | `prefix_off` | u32 × (节点数+1) | 前缀在 `prefix` 池里的起点（末项＝池长） |
//! | `child_start` | u32 × (节点数+1) | 子边在边表里的起点（末项＝边数） |
//! | `leaf_off` | u32 × (节点数+1) | 叶值在 `leaf` 池里的起点（末项＝叶值总数） |
//! | `edge_label` | u16 × 边数 | 边标签（字面 0..=255，特殊 256..=259；每节点内升序） |
//!
//! 节点结构字节 = 4+4+4 = **12 B**（原 20 B）；边 = **2 B**（原 6 B）。
//! 已知失效条件（写进 `docs/MEM_ARENA.md`）：三个池各 ≤ 4 GiB（u32 偏移）、节点数
//! ≤ `u32::MAX`、且根数必须恰为 [`ROOT_COUNT`] = 3（`from_roots` 内部 `debug_assert`）。
//! 旧版"单节点前缀 ≤ 65535 B / 单节点边数 ≤ 65535"的 u16 上限随 `prefix_len`/
//! `child_count` 两列一起解除（现语料远未触及）。
//!
//! # 语义契约
//!
//! 冻结态遍历与旧递归实现**逐位同序同集合**：本文件是 `node.rs` 的遍历代码逐行搬运，
//! 只把 `&Node<T>` 换成 `id`、把 `e.node.as_ref()` 换成 `edge_child(e)`。
//! 判定对拍（`parity_engine` 的 `verdict_hash`/`detail_hash`）是硬门。

use super::compact::{token_count, token_width};
use super::node::{Data, Node};
use super::tokenize::{is_separator, ByteSet, Token, TOKEN_ANCHOR, TOKEN_SEPARATOR, TOKEN_WILDCARD};
use super::TreeStats;
use std::collections::VecDeque;

/// 三个根在 arena 里的固定 id：`0`＝普通根、`1`＝`||` 域边界根、`2`＝`|` 行锚根。
///
/// 子节点 id 由边下标推导（`ROOT_COUNT + e`），因此它必须是编译期常量 `3`，
/// 且 [`Arena::from_roots`] 必须按 `[普通根, 域边界根, 锚根]` 顺序入队。
const ROOT_COUNT: u32 = 3;

/// 三张节点索引表末尾各 1 个 u32 哨兵的合计字节数（`TreeStats::estimated_bytes` 计入）。
pub(crate) const NODE_TABLES_SENTINEL_BYTES: usize = 3 * std::mem::size_of::<u32>();

/// 冻结态节点的**结构字节数**：`prefix_off` 4 + `child_start` 4 + `leaf_off` 4
/// （SoA 三列；长度/条数由相邻两项之差得到，哨兵另计 [`NODE_TABLES_SENTINEL_BYTES`]）。
pub const NODE_BYTES: usize = 12;
/// 冻结态边的结构字节数：`edge_label` 2（子节点 id = [`ROOT_COUNT`] + 边下标）。
pub const EDGE_BYTES: usize = 2;

/// 节点不存在（`special_children` 的"该特殊边缺失"哨兵）。
const NONE: u32 = u32::MAX;

/// 边线性扫描阈值，对齐 Go `node.go:82` 与 `node.rs`。
const EDGE_LINEAR_SCAN_MAX: usize = 24;

/// `special_children()` 返回数组的下标：特殊标签 256..=259 减去 256。
const SP_WILDCARD: usize = (TOKEN_WILDCARD - 256) as usize; // `*`
const SP_SEPARATOR: usize = (TOKEN_SEPARATOR - 256) as usize; // `^`
const SP_ANCHOR: usize = (TOKEN_ANCHOR - 256) as usize; // `|`

/// 冻结态前缀树的三棵根 + 全部节点/边/前缀/叶值。
pub(crate) struct Arena<T> {
    /// 节点行的前缀起点（`prefix` 池下标）；长度＝节点数+1，末项＝池长。
    pub(super) prefix_off: Vec<u32>,
    /// 节点行的子边段起点（边表下标）；长度＝节点数+1，末项＝边数。
    pub(super) child_start: Vec<u32>,
    /// 节点行的叶值起点（`leaf` 池下标）；长度＝节点数+1，末项＝叶值总数。
    /// 按节点 id 单调（无叶节点与下一节点同起点）⇒ 条数＝相邻两项之差。
    pub(super) leaf_off: Vec<u32>,
    /// 边标签（字面 0..=255，特殊 256..=259；每节点内升序）。
    /// 第 `e` 条边的子节点 id 恒为 `ROOT_COUNT + e`。
    pub(super) edge_label: Vec<Token>,
    /// 打包前缀池（1 字节/token，0xFA-0xFF 转义成 2 字节）。
    pub(super) prefix: Vec<u8>,
    /// 叶值池（三棵树共用；同一节点的值连续）。
    pub(super) leaf: Vec<T>,
}

impl<T: Data> Arena<T> {
    /// 摊平**前**在盒装树上数精确规模：`(节点数, 边数, 前缀字节, 叶值数)`。
    ///
    /// 只读、按引用走，不动原树；用来给 [`Arena::from_roots`] 做一次性预分配。
    /// 计数口径与 `from_roots` 填池口径逐项相同（`prefix.len()` / `leaf.len()`）。
    pub(crate) fn measure(roots: &[&Node<T>]) -> (usize, usize, usize, usize) {
        let mut nodes = 0usize;
        let mut edges = 0usize;
        let mut prefix_bytes = 0usize;
        let mut leaf_values = 0usize;
        let mut stack: Vec<&Node<T>> = roots.iter().rev().copied().collect();
        while let Some(node) = stack.pop() {
            nodes += 1;
            prefix_bytes += node.prefix.len();
            if let Some(leaf) = node.leaf.as_ref() {
                leaf_values += leaf.len();
            }
            edges += node.edges.len();
            for edge in node.edges.iter().rev() {
                stack.push(edge.node.as_ref());
            }
        }
        (nodes, edges, prefix_bytes, leaf_values)
    }

    /// 由三棵盒装根**原地摊平**成 arena，并返回 `(arena, 三根 id, 结构统计)`。
    ///
    /// 编号用 BFS：出队顺序即 id 顺序 ⇒ 同一节点的子节点 id 连续；边表按出队顺序
    /// 追加 ⇒ `child_start` 单调。每个出队节点取出字段后立即释放（`VecDeque` 只持有
    /// 前沿层的 `Box<Node>`），因此转换期峰值 ≈ 原树 + 前沿，不会出现"整棵树复制一份"。
    ///
    /// `exact` 是**摊平前**从盒装树数出来的精确规模 `(节点数, 边数, 前缀字节, 叶值数)`，
    /// 用来一次性 `with_capacity` 预分配。**必须**预分配：不预分配时 8 个 `Vec` 各按倍增
    /// 扩容，实测多占 39.7 MB（稳态 275.9 MB 而非 236 MB）——`estimated_bytes` 算的是
    /// `len`，扩容空余不会出现在估算里，属于"拆账对不上"的典型来源（2026-12-12 实测）。
    pub(crate) fn from_roots(
        roots: [Node<T>; 3],
        exact: (usize, usize, usize, usize),
    ) -> (Self, [u32; 3], TreeStats) {
        Self::from_roots_with(roots, exact, None)
    }

    /// F（2026-12-16）：与 [`Self::from_roots`] 相同，但拷贝叶值时用 `keep` 过滤。
    ///
    /// `RuleStore::retain_by_identity` 把树剪枝延迟到这里：被弃规则仍在盒装树里，
    /// 摊平时不拷进 arena。`exact` 仍是未过滤的**上界**（`measure` 不做谓词判定）：
    /// 节点/边/前缀数必须精确相等，叶值数只需 ≤ 上界（容量空余 = 弃置条数 × size_of::<T>()，
    /// corpus-app11 约 1.2 万条 ≈ 96KB）。`stats.leaf_values`/`leaf_lists` 报过滤后的实数。
    pub(crate) fn from_roots_with(
        roots: [Node<T>; 3],
        exact: (usize, usize, usize, usize),
        keep: Option<&dyn Fn(&T) -> bool>,
    ) -> (Self, [u32; 3], TreeStats) {
        let (exact_nodes, exact_edges, exact_prefix_bytes, exact_leaf_values) = exact;
        // 三张索引表各多 1 格哨兵（见模块文档不变量 2）。
        let mut arena = Arena {
            prefix_off: Vec::with_capacity(exact_nodes + 1),
            child_start: Vec::with_capacity(exact_nodes + 1),
            leaf_off: Vec::with_capacity(exact_nodes + 1),
            edge_label: Vec::with_capacity(exact_edges),
            prefix: Vec::with_capacity(exact_prefix_bytes),
            leaf: Vec::with_capacity(exact_leaf_values),
        };
        let mut stats = TreeStats {
            frozen_arena: true,
            ..Default::default()
        };
        let mut queue: VecDeque<(u32, Node<T>)> = VecDeque::new();
        let mut next_id: u32 = 0;
        let mut root_ids = [0u32; 3];
        for (slot, root) in roots.into_iter().enumerate() {
            root_ids[slot] = next_id;
            next_id = next_id
                .checked_add(1)
                .expect("规则树节点数超过 u32::MAX，arena 无法编号");
            queue.push_back((root_ids[slot], root));
        }
        debug_assert_eq!(
            next_id, ROOT_COUNT,
            "根数必须恰为 ROOT_COUNT（子节点 id 由边下标推导的前提）"
        );

        while let Some((id, node)) = queue.pop_front() {
            debug_assert_eq!(
                id as usize,
                arena.prefix_off.len(),
                "BFS 出队顺序必须与 id 顺序一致"
            );
            let Node {
                leaf,
                prefix,
                edges,
            } = node;

            arena.prefix_off.push(
                u32::try_from(arena.prefix.len()).expect("规则树前缀池超过 4 GiB"),
            );
            stats.prefix_tokens += token_count(&prefix);
            stats.prefix_bytes += prefix.len();
            arena.prefix.extend_from_slice(&prefix);

            arena
                .leaf_off
                .push(u32::try_from(arena.leaf.len()).expect("规则树叶值池超过 4 GiB"));
            match leaf {
                Some(values) => {
                    let values = values.into_vec();
                    let before = arena.leaf.len();
                    match keep {
                        Some(keep) => {
                            for value in values {
                                if keep(&value) {
                                    arena.leaf.push(value);
                                }
                            }
                        }
                        None => arena.leaf.extend(values),
                    }
                    let kept = arena.leaf.len() - before;
                    if kept > 0 {
                        stats.leaf_lists += 1;
                        stats.leaf_values += kept;
                    }
                }
                None => {}
            }

            let child_start = u32::try_from(arena.edge_label.len()).expect("规则树边表超过 4 GiB");
            arena.child_start.push(child_start);
            let mut child_count = 0usize;
            for edge in edges.into_vec() {
                let child_id = next_id;
                next_id = next_id
                    .checked_add(1)
                    .expect("规则树节点数超过 u32::MAX，arena 无法编号");
                // 不变量 1：边下标 ⇔ 子节点 id 一一对应（`ROOT_COUNT + e`）。
                debug_assert_eq!(
                    child_id,
                    ROOT_COUNT + arena.edge_label.len() as u32,
                    "边的追加顺序必须与子节点 id 分配顺序一致"
                );
                arena.edge_label.push(edge.label);
                queue.push_back((child_id, *edge.node));
                child_count += 1;
            }

            stats.nodes += 1;
            stats.edges += child_count;
        }

        // 三张索引表的末尾哨兵：让最后一个节点也能用 `off[id+1] - off[id]` 取长度。
        arena
            .prefix_off
            .push(u32::try_from(arena.prefix.len()).expect("规则树前缀池超过 4 GiB"));
        arena
            .child_start
            .push(u32::try_from(arena.edge_label.len()).expect("规则树边表超过 4 GiB"));
        arena
            .leaf_off
            .push(u32::try_from(arena.leaf.len()).expect("规则树叶值池超过 4 GiB"));

        assert_eq!(
            arena.prefix_off.len(),
            exact_nodes + 1,
            "摊平后的节点数与摊平前计数不符（arena 预分配规模算错）"
        );
        assert_eq!(arena.child_start.len(), exact_nodes + 1);
        assert_eq!(arena.leaf_off.len(), exact_nodes + 1);
        assert_eq!(
            arena.edge_label.len(),
            exact_edges,
            "摊平后的边数与摊平前计数不符"
        );
        assert_eq!(
            arena.prefix.len(),
            exact_prefix_bytes,
            "摊平后的前缀字节数与摊平前计数不符"
        );
        if keep.is_none() {
            assert_eq!(
                arena.leaf.len(),
                exact_leaf_values,
                "摊平后的叶值数与摊平前计数不符"
            );
        } else {
            assert!(
                arena.leaf.len() <= exact_leaf_values,
                "过滤后叶值数超过摊平前上界（measure/from_roots 口径不一致）"
            );
        }

        // Box<[T]> 没有独立容量：队列里的叶数组长度即真实占用（与 TreeStats 旧口径一致）。
        stats.prefix_capacity = stats.prefix_tokens;
        stats.leaf_capacity = stats.leaf_values;
        stats.edge_capacity = stats.edges;
        (arena, root_ids, stats)
    }

    /// 节点数。
    ///
    /// A 补丁（2026-12-16）：V2 把 `prefix_off` 改成带 1 个尾哨兵的 `nodes + 1` 长度
    /// （见 `from_roots` 的 `assert_eq!(arena.child_start.len(), exact_nodes + 1)`），
    /// 这里必须减 1 才与旧布局 `node_count()` 的语义（真实节点数）及
    /// `Tree::node_count()` 的文档/探针口径一致；否则调用方按 `0..node_count()`
    /// 遍历节点会越界到哨兵槽（`arena_v2_limits` 回归测试即由此暴露）。
    #[inline]
    pub(crate) fn node_count(&self) -> usize {
        self.prefix_off.len().saturating_sub(1)
    }

    /// 边数。
    #[inline]
    pub(crate) fn edge_count(&self) -> usize {
        self.edge_label.len()
    }

    /// 前缀池字节数。
    #[inline]
    pub(crate) fn prefix_bytes(&self) -> usize {
        self.prefix.len()
    }

    /// 叶值总数。
    #[inline]
    pub(crate) fn leaf_value_count(&self) -> usize {
        self.leaf.len()
    }

    /// `id` 节点的打包前缀。
    #[inline]
    fn prefix(&self, id: u32) -> &[u8] {
        let i = id as usize;
        let start = self.prefix_off[i] as usize;
        let end = self.prefix_off[i + 1] as usize;
        &self.prefix[start..end]
    }

    /// `id` 节点的子边条数。
    #[inline]
    pub(crate) fn fanout(&self, id: u32) -> usize {
        let i = id as usize;
        (self.child_start[i + 1] - self.child_start[i]) as usize
    }

    /// `id` 节点的叶值条数（0＝无叶）。
    #[inline]
    pub(crate) fn leaf_len(&self, id: u32) -> usize {
        let i = id as usize;
        (self.leaf_off[i + 1] - self.leaf_off[i]) as usize
    }

    /// `id` 节点的叶值切片。
    #[inline]
    fn leaf_values(&self, id: u32) -> &[T] {
        let i = id as usize;
        let start = self.leaf_off[i] as usize;
        let end = self.leaf_off[i + 1] as usize;
        &self.leaf[start..end]
    }

    /// `id` 节点的子边段（`(label, child_id)` 按 label 升序）。
    #[inline]
    fn children(&self, id: u32) -> impl Iterator<Item = (Token, u32)> + '_ {
        let i = id as usize;
        let start = self.child_start[i] as usize;
        let end = self.child_start[i + 1] as usize;
        (start..end).map(move |e| (self.edge_label[e], ROOT_COUNT + e as u32))
    }

    /// 探针用：`id` 节点的打包前缀字节数。
    #[inline]
    pub(crate) fn prefix_packed_len(&self, id: u32) -> usize {
        let i = id as usize;
        (self.prefix_off[i + 1] - self.prefix_off[i]) as usize
    }

    /// 探针用：`id` 节点的子节点 id 迭代器（按 label 升序）。
    #[inline]
    pub(crate) fn child_ids(&self, id: u32) -> impl Iterator<Item = u32> + '_ {
        self.children(id).map(|(_, child)| child)
    }

    /// 一次反向扫描取回尾部全部特殊子边（`*`/`^`/`|`），下标＝`标签 - 256`。
    ///
    /// 与 `Node::special_children` 逐行同义：构建期不变量是边按 label 升序、
    /// 特殊边（256..=259）排在字面边之后且最多 3 条 ⇒ 反向扫到第一条字面边即停。
    #[inline]
    fn special_children(&self, id: u32) -> [u32; 4] {
        let fanout = self.fanout(id);
        #[cfg(any(test, feature = "tree-probe"))]
        if super::probe::on() {
            super::probe::special_batch_lookup(fanout);
        }
        let mut out = [NONE; 4];
        let idx = id as usize;
        let start = self.child_start[idx] as usize;
        let mut i = self.child_start[idx + 1] as usize;
        while i > start {
            i -= 1;
            #[cfg(any(test, feature = "tree-probe"))]
            if super::probe::on() {
                super::probe::special_batch_cmp(fanout);
            }
            let label = self.edge_label[i];
            if label < 256 {
                break;
            }
            out[(label - 256) as usize] = ROOT_COUNT + i as u32;
        }
        out
    }

    /// 子边查找：返回边表全局下标，找不到返回插入点。
    ///
    /// 与 `Node::edge_index` 同算法（≤24 条线性扫、大扇出二分），比较次数一并计入探针。
    fn edge_index(&self, id: u32, label: Token) -> Result<usize, usize> {
        let idx = id as usize;
        let start = self.child_start[idx] as usize;
        let count = (self.child_start[idx + 1] - self.child_start[idx]) as usize;
        #[cfg(any(test, feature = "tree-probe"))]
        if super::probe::on() {
            super::probe::edge_lookup(label, count);
        }
        if count <= EDGE_LINEAR_SCAN_MAX {
            for i in 0..count {
                #[cfg(any(test, feature = "tree-probe"))]
                if super::probe::on() {
                    super::probe::edge_cmp_at(label, count);
                }
                if self.edge_label[start + i] == label {
                    #[cfg(any(test, feature = "tree-probe"))]
                    if super::probe::on() {
                        super::probe::edge_hit(label, count);
                    }
                    return Ok(start + i);
                }
                if self.edge_label[start + i] > label {
                    return Err(start + i);
                }
            }
            return Err(start + count);
        }
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            #[cfg(any(test, feature = "tree-probe"))]
            if super::probe::on() {
                super::probe::edge_cmp_at(label, count);
            }
            if self.edge_label[start + mid] < label {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < count && self.edge_label[start + lo] == label {
            #[cfg(any(test, feature = "tree-probe"))]
            if super::probe::on() {
                super::probe::edge_hit(label, count);
            }
            Ok(start + lo)
        } else {
            Err(start + lo)
        }
    }

    /// 子边查找（取子节点 id）。
    #[inline]
    pub(crate) fn get_edge(&self, id: u32, label: Token) -> Option<u32> {
        self.edge_index(id, label)
            .ok()
            .map(|e| ROOT_COUNT + e as u32)
    }

    // -----------------------------------------------------------------------
    // 多起点查询（与 `Roots::get_into_by` 同序：|根 → 普通根 → 域边界根）
    // -----------------------------------------------------------------------

    /// 与 `Roots::get_into_by` 同语义：三棵根按固定顺序遍历、稳定去重。
    pub(crate) fn get_into_by<K, S, F>(
        &self,
        roots: &[u32; 3],
        url: &str,
        out: &mut Vec<T>,
        tmp: &mut Vec<T>,
        seen: &mut std::collections::HashSet<K, S>,
        key: F,
    ) -> usize
    where
        K: Eq + std::hash::Hash,
        S: std::hash::BuildHasher,
        F: Fn(&T) -> K,
    {
        self.get_into_by_cfg(roots, url, out, tmp, seen, key, true)
    }

    /// [`Arena::get_into_by`] 的实现体；`use_memo=false` 时关闭长 URL 的"重复整段分发跳过"
    /// （仅供等价性单测把两条路径逐项对比，生产路径恒为 `true`）。
    fn get_into_by_cfg<K, S, F>(
        &self,
        roots: &[u32; 3],
        url: &str,
        out: &mut Vec<T>,
        tmp: &mut Vec<T>,
        seen: &mut std::collections::HashSet<K, S>,
        key: F,
        use_memo: bool,
    ) -> usize
    where
        K: Eq + std::hash::Hash,
        S: std::hash::BuildHasher,
        F: Fn(&T) -> K,
    {
        let mut skipped = 0usize;
        seen.clear();
        out.clear();
        tmp.clear();

        // 顺序必须与旧实现逐条一致：anchor_root → root → domain_boundary_root。
        #[cfg(feature = "tree-probe")]
        let (mut t_full_us, mut t_loop_us, mut t_db_us, mut n_starts, mut n_items) =
            (0u128, 0u128, 0u128, 0usize, 0usize);
        #[cfg(feature = "tree-probe")]
        let probe_on = std::env::var_os("ZEN_TREE_SECTION_PROBE").is_some();
        #[cfg(feature = "tree-probe")]
        let t_anchor = std::time::Instant::now();
        self.traverse_into(roots[2], url, tmp);
        #[cfg(feature = "tree-probe")]
        let t_full_start = std::time::Instant::now();
        skipped += super::push_dedup(seen, out, tmp, &key);
        tmp.clear();
        self.traverse_into(roots[0], url, tmp);
        #[cfg(feature = "tree-probe")]
        {
            t_full_us = t_full_start.elapsed().as_micros();
        }
        skipped += super::push_dedup(seen, out, tmp, &key);

        let scheme_end = url.find("://");
        let host_start = match scheme_end {
            Some(i) => i + 3,
            None => 0,
        };
        let host_end = url[host_start.min(url.len())..]
            .find(|c| c == '/' || c == '?')
            .map(|i| i + host_start);

        let bytes = url.as_bytes();
        // 多起点加速（2026-12-12 长尾攻坚 · O(起点数×URL长度) → O(URL长度)）：
        //
        // 上面的 `self.traverse_into(roots[0], url, tmp)` 已从**整条** URL（起点 0）走过一遍根节点。
        // 根节点的 wildcard 子边（`*`）对**任意**首字节都会展开，且其子树遍历只消费 `url[k..]` 的
        // 后缀（逐位置分发 / IndexByte 找字面目标 / 找分隔符），因此起点 i>0 在 wildcard 子树里能
        // 产出的每一项，在起点 0 时都必然已产出过（`url[i..]` 是 `url` 的后缀 ⇒ 位置集合是子集）。
        // 那些项在起点 0 的那一遍里已经进了 `seen`，后续每次到达都只会被 `push_dedup` 判成重复、
        // **不写 `out`**。⇒ 跳过起点 i>0 的 wildcard 分发：
        //   ① `out`（元素与顺序）逐位不变；② 只是不再重复枚举那些注定被去重掉的项。
        // 前置：根节点 prefix 必须为空（否则起点 i 可能因 prefix 匹配与否而改变 wildcard 是否可达，
        // 该前提不成立时本优化自动关闭，行为回落到逐起点全量遍历）。
        let root_id = roots[0];
        let multistart_skip_wildcard = self.prefix(root_id).is_empty();
        let multistart_skip_wildcard = multistart_skip_wildcard && use_memo;
        let mut traverse_next = false;
        #[cfg(feature = "tree-probe")]
        let t_loop_start = std::time::Instant::now();
        #[cfg(feature = "tree-probe")]
        let mut slowest = (0usize, 0u8, 0u128);
        for i in 1..bytes.len() {
            let c = bytes[i];
            if traverse_next {
                #[cfg(feature = "tree-probe")]
                let t_one = std::time::Instant::now();
                tmp.clear();
                if multistart_skip_wildcard {
                    self.traverse_into_cfg(roots[0], &url[i..], tmp, true, true);
                } else {
                    self.traverse_into_cfg(roots[0], &url[i..], tmp, false, use_memo);
                }
                #[cfg(feature = "tree-probe")]
                {
                    n_starts += 1;
                    n_items += tmp.len();
                    let el = t_one.elapsed().as_micros();
                    if el > slowest.2 {
                        slowest = (i, c, el);
                    }
                }
                skipped += super::push_dedup(seen, out, tmp, &key);
                traverse_next = super::is_traversal_marker(c);
            } else if super::is_traversal_marker(c) {
                #[cfg(feature = "tree-probe")]
                let t_one = std::time::Instant::now();
                tmp.clear();
                if multistart_skip_wildcard {
                    self.traverse_into_cfg(roots[0], &url[i..], tmp, true, true);
                } else {
                    self.traverse_into_cfg(roots[0], &url[i..], tmp, false, use_memo);
                }
                #[cfg(feature = "tree-probe")]
                {
                    n_starts += 1;
                    n_items += tmp.len();
                    let el = t_one.elapsed().as_micros();
                    if el > slowest.2 {
                        slowest = (i, c, el);
                    }
                }
                skipped += super::push_dedup(seen, out, tmp, &key);
                traverse_next = true;
            }

            if i == host_start {
                #[cfg(feature = "tree-probe")]
                let t_db = std::time::Instant::now();
                tmp.clear();
                self.traverse_into(roots[1], &url[i..], tmp);
                #[cfg(feature = "tree-probe")]
                {
                    t_db_us += t_db.elapsed().as_micros();
                    n_items += tmp.len();
                }
                skipped += super::push_dedup(seen, out, tmp, &key);
            }
            if i > host_start && (host_end.is_none() || Some(i) < host_end) {
                if c == b'.' {
                    #[cfg(feature = "tree-probe")]
                    let t_db = std::time::Instant::now();
                    tmp.clear();
                    self.traverse_into(roots[1], &url[i + 1..], tmp);
                    #[cfg(feature = "tree-probe")]
                    {
                        t_db_us += t_db.elapsed().as_micros();
                        n_items += tmp.len();
                    }
                    skipped += super::push_dedup(seen, out, tmp, &key);
                }
            }
        }
        #[cfg(feature = "tree-probe")]
        {
            t_loop_us = t_loop_start.elapsed().as_micros();
            if probe_on {
                eprintln!(
                    "TREE_SECTION_PROBE anchor_us={} full_us={} loop_us={} db_us={} starts={} items={} slowest=(i={},byte={},us={}) url_len={}",
                    t_anchor.elapsed().as_micros(),
                    t_full_us,
                    t_loop_us,
                    t_db_us,
                    n_starts,
                    n_items,
                    slowest.0,
                    slowest.1,
                    slowest.2,
                    bytes.len()
                );
            }
        }
        #[cfg(feature = "tree-probe")]
        if std::env::var_os("ZEN_TREE_START_PROBE").is_some() {
            eprintln!(
                "TREE_START_PROBE root_prefix_empty={} multistart_skip_wildcard={} root_fanout={} url_len={}",
                self.prefix(root_id).is_empty(),
                multistart_skip_wildcard,
                self.fanout(root_id),
                bytes.len()
            );
        }
        skipped
    }

    /// 从节点 `id` 的整段前缀开始遍历（对应 `Node::traverse_bytes_into`）。
    pub(crate) fn traverse_into(&self, id: u32, url: &str, out: &mut Vec<T>) {
        self.traverse_into_cfg(id, url, out, false, true);
    }

    /// 遍历一次的通用实现：`skip_root_wildcard` 关闭根节点 wildcard 子边展开，
    /// `use_memo` 关闭/开启长 URL 的"重复整段分发跳过"（后者只在单测里为 `false`）。
    fn traverse_into_cfg(
        &self,
        id: u32,
        url: &str,
        out: &mut Vec<T>,
        skip_root_wildcard: bool,
        use_memo: bool,
    ) {
        let mut t = Traverser {
            arena: self,
            data: out,
            skip_wildcard_at: if skip_root_wildcard { id } else { NONE },
            // 超长 URL 才开"重复分发跳过"（短 URL 上省掉一次 HashMap 分配）：
            // 它只删掉注定被去重掉的重复枚举，不改变产出（见 `wild_repeat`）。
            wild_min_pos: if use_memo && url.len() > 512 {
                Some(std::collections::HashMap::new())
            } else {
                None
            },
            base: url.as_ptr(),
        };
        let prefix = self.prefix(id);
        t.traverse_prefix(id, prefix, url.as_bytes());
    }

    /// 同 [`Arena::traverse_into`]，但**不展开根节点自己的 wildcard 子边**（`*`）。
    ///
    /// 仅用于多起点查询的重复起点：调用方保证"该根节点已用**更长**的 URL 遍历过同一棵树"，
    /// 于是 wildcard 子树的产出全部是已见过的重复项（见 `get_into_by` 的论证）。
    pub(crate) fn traverse_into_skip_root_wildcard(&self, id: u32, url: &str, out: &mut Vec<T>) {
        self.traverse_into_cfg(id, url, out, true, true);
    }

    /// 探针用：节点表各数组的地址跨度 `(最低基址, 最高基址+长度)`。
    ///
    /// arena 化后节点行是定宽连续数组，跨度必然 ≤ 节点数 × [`NODE_BYTES`]；
    /// 旧实现每节点独立 `Box`，跨度远大于该值（`tree_probe` 的判据）。
    pub(crate) fn node_table_span(&self) -> Option<(usize, usize)> {
        let mut lo = usize::MAX;
        let mut hi = 0usize;
        let mut take = |base: usize, len: usize, stride: usize| {
            if len == 0 {
                return;
            }
            lo = lo.min(base);
            hi = hi.max(base + len * stride);
        };
        take(self.prefix_off.as_ptr() as usize, self.prefix_off.len(), 4);
        take(self.child_start.as_ptr() as usize, self.child_start.len(), 4);
        take(self.leaf_off.as_ptr() as usize, self.leaf_off.len(), 4);
        if lo == usize::MAX {
            None
        } else {
            Some((lo, hi))
        }
    }

}

/// 遍历器：与 `node.rs` 的 `Traverser` 逐行同义，只把节点引用换成 arena 下标。
struct Traverser<'a, T: Data> {
    arena: &'a Arena<T>,
    data: &'a mut Vec<T>,
    /// 若等于某个节点 id，则该节点在 prefix 为空、url 非空的"根分发"位置上**不展开 wildcard 子边**
    /// （`NONE` = 关闭）。用途与论证见 [`Arena::traverse_into_skip_root_wildcard`]。
    skip_wildcard_at: u32,
    /// 本次遍历里"某节点的整段 O(n) 分发"已经展开过的最靠前 URL 位置（`None` = 关闭）。
    /// 语义见 [`Traverser::wild_repeat`]。
    wild_min_pos: Option<std::collections::HashMap<u32, u32>>,
    /// 本次遍历 URL 的基址，用于把任意子切片换算回同一个绝对位置。
    base: *const u8,
}

impl<'a, T: Data> Traverser<'a, T> {
    /// 长 URL 上的"重复整段分发"跳过。
    ///
    /// 三类节点（`*` 尾巴 / `*` + `^` / `*` + 字面目标）都要对 `url` 的**每个位置**分发一次，
    /// 是 O(剩余长度) 的。而这类分发对位置是**单调**的：同一个节点用 `url[p..]` 分发得到的
    /// 每一项，都必然已经在该节点用更靠前的 `url[p'..]`（p' ≤ p）分发时产出过（位置集合是超集，
    /// 且分发顺序按绝对位置升序）。⇒ 对同一节点，只要曾经用更靠前的位置展开过，后来这次
    /// 展开的产出**全是重复项**，会被 `push_dedup` 判重丢弃，**不写入 `out`**；直接跳过不改变
    /// `out` 的元素与顺序。
    ///
    /// 这正是长尾的来源：一个含多个 `*` 的模式在数 KB URL 上会把同一个节点按 O(n) 次位置重复
    /// 展开（O(n²)），而实际产出的候选只有个位数。
    fn wild_repeat(&mut self, id: u32, url: &[u8]) -> bool {
        if url.is_empty() {
            return false;
        }
        let base = self.base;
        let Some(memo) = self.wild_min_pos.as_mut() else {
            return false;
        };
        let pos = url.as_ptr() as usize - base as usize;
        let pos = pos as u32;
        match memo.get_mut(&id) {
            Some(min) => {
                if pos >= *min {
                    true
                } else {
                    *min = pos;
                    false
                }
            }
            None => {
                memo.insert(id, pos);
                false
            }
        }
    }

    fn traverse_prefix(&mut self, id: u32, prefix: &[u8], url: &[u8]) {
        #[cfg(any(test, feature = "tree-probe"))]
        let _probe_guard = super::probe::enter(self.arena.fanout(id));
        let mut p = 0usize;
        let mut u = 0usize;
        while p < prefix.len() && u < url.len() && prefix[p] < super::compact::PACK_WILDCARD {
            #[cfg(any(test, feature = "tree-probe"))]
            if super::probe::on() {
                super::probe::lit_cmp(1);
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
            if self.arena.leaf_len(id) != 0 {
                let values = self.arena.leaf_values(id);
                self.data.extend_from_slice(values);
            }
            if self.arena.fanout(id) == 0 {
                return;
            }
            let specials = self.arena.special_children(id);
            if url.is_empty() {
                // 顺序固定：anchor(`|`) → wildcard(`*`) → separator(`^`)。
                if specials[SP_ANCHOR] != NONE {
                    self.traverse_into_special(specials[SP_ANCHOR], &[]);
                }
                if specials[SP_WILDCARD] != NONE {
                    self.traverse_into_special(specials[SP_WILDCARD], &[]);
                }
                if specials[SP_SEPARATOR] != NONE {
                    self.traverse_into_special(specials[SP_SEPARATOR], &[]);
                }
            } else {
                let first = url[0];
                // 顺序固定：separator(若首字节是分隔符) → wildcard → 字面边。
                if is_separator(first) {
                    if specials[SP_SEPARATOR] != NONE {
                        self.traverse_into_special(specials[SP_SEPARATOR], url);
                    }
                }
                if specials[SP_WILDCARD] != NONE {
                    if self.skip_wildcard_at != id {
                        self.traverse_into_special(specials[SP_WILDCARD], url);
                    }
                }
                if let Some(child) = self.arena.get_edge(id, first as Token) {
                    self.traverse_after_literal(child, url);
                }
            }
            return;
        }

        if url.is_empty() {
            // 尾部的特殊 token（`^`/`|`/`*`）可以匹配串尾。
            if self.arena.leaf_len(id) != 0
                && prefix.len() == 1
                && (prefix[0] == super::compact::PACK_ANCHOR
                    || prefix[0] == super::compact::PACK_SEPARATOR
                    || prefix[0] == super::compact::PACK_WILDCARD)
            {
                let values = self.arena.leaf_values(id);
                self.data.extend_from_slice(values);
            }
            return;
        }

        match prefix[0] {
            super::compact::PACK_WILDCARD => {
                if prefix.len() == 1 {
                    if !self.wild_repeat(id, url) {
                        self.traverse_wildcard_tail(id, url);
                    }
                } else {
                    match prefix[1] {
                        super::compact::PACK_ANCHOR => self.traverse_prefix(id, &prefix[1..], &[]),
                        super::compact::PACK_SEPARATOR => {
                            if !self.wild_repeat(id, url) {
                                for i in 0..url.len() {
                                    if is_separator(url[i]) {
                                        self.traverse_prefix(id, &prefix[1..], &url[i..]);
                                    }
                                }
                            }
                        }
                        _ => {
                            // 目标字面字节：转义对取第二个字节。
                            let target = if prefix[1] == super::compact::PACK_ESCAPE {
                                prefix[2]
                            } else {
                                prefix[1]
                            };
                            if !self.wild_repeat(id, url) {
                                let mut off = 0usize;
                                while off < url.len() {
                                    match url[off..].iter().position(|&b| b == target) {
                                        None => break,
                                        Some(idx) => {
                                            self.traverse_prefix(id, &prefix[1..], &url[off + idx..]);
                                            off += idx + 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            super::compact::PACK_SEPARATOR => {
                if !is_separator(url[0]) {
                    return;
                }
                let mut i = 1usize;
                while i < url.len() && is_separator(url[i]) {
                    i += 1;
                }
                self.traverse_prefix(id, &prefix[1..], &url[1..]);
                if i > 1 {
                    self.traverse_prefix(id, &prefix[1..], &url[i..]);
                }
            }
            super::compact::PACK_ESCAPE => {
                // 0xFA..=0xFF 的字面字节：整对比。
                if url[0] == prefix[1] {
                    self.traverse_prefix(id, &prefix[2..], &url[1..]);
                }
            }
            // PACK_ANCHOR / PACK_DOMAIN：只出现在模式首或串尾，串中不可能匹配。
            _ => {}
        }
    }

    /// 特殊子边（`|`/`*`/`^`）入口：从子节点整段前缀开始（对应 `c.traverse_bytes_into`）。
    fn traverse_into_special(&mut self, id: u32, url: &[u8]) {
        let prefix = self.arena.prefix(id);
        self.traverse_prefix(id, prefix, url);
    }

    /// 从"父边 label 已与 `url[0]` 比较命中"的位置进入**字面**子节点。
    ///
    /// 与 `Node::traverse_into_after_literal` 同义：跳过子节点前缀的首 token
    /// （该 token 已由边查找证明等于 `url[0]`）。
    fn traverse_after_literal(&mut self, id: u32, url: &[u8]) {
        let prefix = self.arena.prefix(id);
        debug_assert!(!prefix.is_empty(), "子节点 prefix 必以父边 label 开头");
        debug_assert!(!url.is_empty(), "字面边命中必然吃掉一个 URL 字节");
        let skip = token_width(prefix, 0);
        self.traverse_prefix(id, &prefix[skip..], &url[1..]);
    }

    /// `*` 位于 prefix 末尾：只在实际可能出现子边起点处分发，避免 O(n²)。
    fn traverse_wildcard_tail(&mut self, id: u32, url: &[u8]) {
        // 通配吞掉整个剩余串。
        self.traverse_prefix(id, &[], &[]);

        if self.arena.fanout(id) == 0 {
            return;
        }
        let specials = self.arena.special_children(id);
        let sep = specials[SP_SEPARATOR];
        let wild = specials[SP_WILDCARD];
        let mut literal = ByteSet::new();
        for (label, _) in self.arena.children(id) {
            if label < 256 {
                literal.add(label as u8);
            }
        }

        for i in 0..url.len() {
            let ch = url[i];
            if sep != NONE && is_separator(ch) {
                self.traverse_into_special(sep, &url[i..]);
            }
            if wild != NONE {
                self.traverse_into_special(wild, &url[i..]);
            }
            if literal.has(ch) {
                if let Some(child) = self.arena.get_edge(id, ch as Token) {
                    self.traverse_after_literal(child, &url[i..]);
                }
            }
        }
    }
}

/// 供 arena 单元测试：把 `id` 节点的 token 序列解出来（验证摊平不改 token 序列）。
#[cfg(test)]
impl<T: Data> Arena<T> {
    pub(crate) fn prefix_tokens(&self, id: u32) -> Vec<Token> {
        use super::compact::token_at;
        let mut out = Vec::new();
        let packed = self.prefix(id);
        let mut i = 0usize;
        while i < packed.len() {
            out.push(token_at(packed, i));
            i += token_width(packed, i);
        }
        out
    }
}

/// 长尾攻坚（2026-12-12）的等价性单测。
///
/// 覆盖两项优化的**语义零变化**：①多起点里根节点 wildcard 子边的重复展开（起点 i>0）；
/// ②长 URL 上同一节点 O(n) 分发的重复展开（`Traverser::wild_repeat`）。判据都是与
/// `get_into_by_cfg(..., use_memo=false)` 的旧路径**逐项同序**相等，而不是"看起来命中对了"。
#[cfg(test)]
mod multistart_long_url_tests {
    use crate::ruletree::TreeBuilder;
    use super::*;

    fn tree_of(patterns: &[&str]) -> crate::ruletree::Tree<String> {
        let mut b = TreeBuilder::new();
        for p in patterns {
            b.insert(p, (*p).to_string());
        }
        b.freeze()
    }

    /// `Tree::get`（生产路径）与关闭优化后的旧路径必须同序同集合。
    fn assert_same_as_legacy(patterns: &[&str], urls: &[String]) {
        let tree = tree_of(patterns);
        for url in urls {
            let got = tree.get(url);
            let mut legacy: Vec<String> = Vec::new();
            let mut tmp: Vec<String> = Vec::new();
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            tree.arena.get_into_by_cfg(
                &tree.root_ids,
                url,
                &mut legacy,
                &mut tmp,
                &mut seen,
                |v: &String| v.clone(),
                false,
            );
            assert_eq!(
                got, legacy,
                "开优化与旧路径必须逐项同序（url_len={}）",
                url.len()
            );
        }
    }

    /// 5.7 KB 级尾 URL（与 `docs/REQUEST_TAIL_20261212.md` 的 tail_top 同形）：
    /// `%`/`-`/`:` 密集 ⇒ 多起点 1,600+ 个，规则集里含多个 `*`。
    fn tail_urls() -> Vec<String> {
        let body = "-b1-desktop-btf-grid-1-visible:".repeat(120);
        let pct = "%2Frd%2Fuedata%3F".repeat(200);
        vec![
            format!("https://fls-na.amazon.com/1/batch/1/OP/ATVPDKIKX0DER:145-5773299-7545922$uedata=s:{pct}"),
            format!("https://fls-na.amazon.com/1/batch/1/OP/A1X2Y3Z4Q5W6E7F8:{body}"),
            format!(
                "https://fls-na.amazon.com{x}{body}{pct}",
                x = "/1/batch/1/OP/x".repeat(40)
            ),
        ]
    }

    #[test]
    fn long_url_memo_matches_legacy_path() {
        // 注意：这里刻意**只用单 `*` 规则**——双 `*` 规则在旧路径上是 O(n²)（本测试要跑旧路径
        // 做对照），数 KB URL 会把单测本身跑成分钟级。双 `*` 的顺序稳定性见下一条测试。
        let patterns = [
            "*uedata*",
            "/1/batch/*OP",
            "*desktop*",
            "%2Frd%2F*",
            "*:145-",
            "|https://fls-na.amazon.com/1/batch/1/OP/",
            "||amazon.com^",
        ];
        let urls = tail_urls();
        assert!(urls.iter().all(|u| u.len() > 2048), "必须都超过长 URL 阈值");
        assert_same_as_legacy(&patterns, &urls);
    }

    #[test]
    fn unreachable_start_positions_yield_nothing() {
        // 根节点只有 `e`（example）、`o`（only）、`/`（ad…banner）三条字面路径；
        // URL 里除开头外全是标记字符 ⇒ 这些起点对根节点必然 0 项。跳过它们不得改结果、不得 panic。
        let patterns = ["||example.com^", "|https://only.test/x|", "/ad*banner"];
        let urls = vec![
            format!(
                "https://example.com/{}{}",
                "-%3A-".repeat(400),
                "%2F".repeat(200)
            ),
            format!("{}{}", "-._~:/?#[]@!$&'()*+,;%=".repeat(60), "//ad-zz-banner"),
            String::from("https://only.test/x"),
            String::from("u"),
        ];
        assert_same_as_legacy(&patterns, &urls);
        let tree = tree_of(&patterns);
        // 纯标记串：没有 ad…banner 结构 ⇒ 不命中；两次调用必须一致
        let marker_url = "-._~:/?#[]@!$&'()*+,;%=".repeat(128);
        assert!(tree.get(&marker_url).is_empty());
        assert_eq!(tree.get(&marker_url), tree.get(&marker_url));
    }

    #[test]
    fn repeat_dispatch_order_is_stable_on_long_url() {
        // 同一个 `*` 尾巴节点会在长 URL 上被按上千个位置反复展开：跳过重复展开必须保持
        // 首次出现顺序。双 `*` 规则在旧路径上 O(n²)，故"与旧路径同序"只在短 URL 上对照。
        let patterns = ["*x*y", "*b", "*a*b*c", "/-a-"];
        let url = format!(
            "https://site.test/{}{}",
            "-a-b-c-x-y-".repeat(300),
            "%2Fa%2Fb%2Fc".repeat(120)
        );
        assert!(url.len() > 2048);
        let tree = tree_of(&patterns);
        let first = tree.get(&url);
        assert_eq!(first, tree.get(&url), "同 URL 两次结果必须逐项一致");
        let mut dedup = first.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(dedup.len(), first.len(), "结果不得含重复项");
        // 短 URL（< 长 URL 阈值 ⇒ 关 memo）上仍与旧路径逐项同序
        let short = "https://site.test/-a-b-c-x-y-a-b-c-x-y-ad";
        assert_same_as_legacy(&patterns, &[String::from(short)]);
    }
}
