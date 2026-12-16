// theme=w3-dedup status=active date=2026-12-10
//! W3（2026-12-10）跨列表去重的**来源集合**与全局驻留表。
//!
//! 设计（见 `docs/W2_MEMORY_DESIGN.md §2.5.1`）：
//! - 键＝`(规范化规则文本, 修饰符)`，多条同文本规则**合并为一条**，来源列表用集合记录；
//! - 集合表示：≤64 个来源用 `u64` 位图（8 字节），超过 64 才退化为 `Vec<u16>` 尾部溢出；
//! - 位序＝[`crate::filter_intern`] 的列表名驻留 id（该 id 本身就是从 0 起的稠密序号，
//!   见 `filter_intern.rs:53`），因此 `filter id < 64` 直接落位图，不额外建稠密表；
//! - 集合本身**全局驻留**（同一批来源只存一份），`Rule` 里仍只有 4 字节 `u32` id。
//!
//! 生命周期：与 `filter_intern` 一致，进程级静态表、泄漏有界（来源组合数远小于规则数）。
//!
//! 与 Go 源差异：Go 侧无"来源集合"概念（每条规则只记一个 FilterName）；
//! 本模块是 W3 新增语义，Go 对照代码不存在，故无移植对应物。

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

use crate::filter_intern::{filter_name_by_id, FILTER_NONE};

/// 位图能装的来源数量上限；超过则进 `extra`。
pub const BITS_CAPACITY: usize = 64;

/// 一组来源列表（跨列表去重后的归属集合）。
///
/// 不可变语义：构造后不再修改；`u64` 位图＋`Vec<u16>` 溢出段保证 ≤64 列表时零分配。
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SourceSet {
    bits: u64,
    /// 溢出来源：存的是 `(filter_id - 64)`，即"第几个 64 之后的序号"。
    extra: Vec<u16>,
}

impl SourceSet {
    /// 空集合（无来源）。
    pub fn empty() -> Self {
        Self {
            bits: 0,
            extra: Vec::new(),
        }
    }

    /// 单来源集合；`FILTER_NONE` 返回空集合。
    pub fn single(filter_id: u32) -> Self {
        let mut set = Self::empty();
        set.insert(filter_id);
        set
    }

    /// 并入一个来源（重复并入是幂等的）。
    pub fn insert(&mut self, filter_id: u32) {
        if filter_id == FILTER_NONE {
            return;
        }
        if (filter_id as usize) < BITS_CAPACITY {
            self.bits |= 1u64 << filter_id;
        } else {
            let tail = (filter_id as usize - BITS_CAPACITY) as u16;
            if !self.extra.contains(&tail) {
                self.extra.push(tail);
            }
        }
    }

    /// 是否包含某来源。
    pub fn contains(&self, filter_id: u32) -> bool {
        if filter_id == FILTER_NONE {
            return false;
        }
        if (filter_id as usize) < BITS_CAPACITY {
            self.bits >> filter_id & 1 == 1
        } else {
            self.extra.contains(&((filter_id as usize - BITS_CAPACITY) as u16))
        }
    }

    /// 合并另一组来源（幂等、保持顺序：先位图后溢出段）。
    pub fn union(&mut self, other: &SourceSet) {
        self.bits |= other.bits;
        for &tail in &other.extra {
            if !self.extra.contains(&tail) {
                self.extra.push(tail);
            }
        }
    }

    /// 来源个数。
    pub fn len(&self) -> usize {
        self.bits.count_ones() as usize + self.extra.len()
    }

    /// 是否无来源。
    pub fn is_empty(&self) -> bool {
        self.bits == 0 && self.extra.is_empty()
    }

    /// 遍历来源的 `filter_id`（位图升序，再溢出段插入序）。
    pub fn filter_ids(&self) -> impl Iterator<Item = u32> + '_ {
        let bits = self.bits;
        let dense = (0..BITS_CAPACITY as u32).filter(move |id| bits >> id & 1 == 1);
        dense.chain(
            self.extra
                .iter()
                .map(|tail| *tail as u32 + BITS_CAPACITY as u32),
        )
    }

    /// 遍历来源列表名（解析不到的 id 跳过）。
    pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.filter_ids().filter_map(filter_name_by_id)
    }

    /// 估算自身占用（诊断/内存预算用）：结构体＋溢出段容量。
    pub fn estimated_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.extra.capacity() * std::mem::size_of::<u16>()
    }
}

/// 全局来源集合驻留表（与 `filter_intern` 同代）：同一批来源只驻留一份。
struct Pool {
    sets: Vec<SourceSet>,
    by_set: HashMap<SourceSet, u32>,
}

static POOL: OnceLock<RwLock<Pool>> = OnceLock::new();

fn pool() -> &'static RwLock<Pool> {
    POOL.get_or_init(|| {
        RwLock::new(Pool {
            sets: Vec::new(),
            by_set: HashMap::new(),
        })
    })
}

/// 驻留一个来源集合，返回其 id（内容相同返回同一个 id）。
pub fn intern_source_set(set: SourceSet) -> u32 {
    if let Some(id) = pool()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .by_set
        .get(&set)
    {
        return *id;
    }
    let mut inner = pool().write().unwrap_or_else(|e| e.into_inner());
    // 双检：拿写锁前可能已有别的线程插入。
    if let Some(id) = inner.by_set.get(&set) {
        return *id;
    }
    let id = inner.sets.len() as u32;
    inner.by_set.insert(set.clone(), id);
    inner.sets.push(set);
    id
}

/// 驻留"单来源集合"（装载期每条规则一次调用；同列表只算一次）。
pub fn intern_single(filter_id: u32) -> u32 {
    intern_source_set(SourceSet::single(filter_id))
}

/// 把 `filter_id` 并入已驻留集合，返回新集合的 id。
///
/// 说明：集合不可变，合并产生新集合；同组合会被驻留表折叠，故重复合并不涨内存。
pub fn intern_union(set_id: u32, filter_id: u32) -> u32 {
    let mut set = source_set(set_id).unwrap_or_else(SourceSet::empty);
    if !set.contains(filter_id) {
        set.insert(filter_id);
    }
    intern_source_set(set)
}

/// 按 id 取回集合（未知 id 返回 `None`）。
pub fn source_set(id: u32) -> Option<SourceSet> {
    pool()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .sets
        .get(id as usize)
        .cloned()
}

/// 按 id 取回集合的名字迭代器（借用版本，避免每请求克隆）。
pub fn with_source_set<R>(id: u32, f: impl FnOnce(Option<&SourceSet>) -> R) -> R {
    let inner = pool().read().unwrap_or_else(|e| e.into_inner());
    f(inner.sets.get(id as usize))
}

/// 当前驻留的集合个数（诊断/测试用）。
pub fn interned_source_set_count() -> usize {
    pool()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .sets
        .len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter_intern::intern_filter_id;

    #[test]
    fn single_and_contains_roundtrip() {
        let set = SourceSet::single(3);
        assert_eq!(set.len(), 1);
        assert!(set.contains(3));
        assert!(!set.contains(4));
        assert!(!set.contains(FILTER_NONE));
    }

    #[test]
    fn union_is_idempotent_and_order_stable() {
        let mut set = SourceSet::single(0);
        set.union(&SourceSet::single(5));
        set.union(&SourceSet::single(5));
        set.union(&SourceSet::single(0));
        assert_eq!(set.len(), 2);
        let ids: Vec<u32> = set.filter_ids().collect();
        assert_eq!(ids, vec![0, 5]);
    }

    #[test]
    fn overflow_path_beyond_64_sources() {
        // 合成 65 个列表名，最后两个走溢出段（>64）。
        let mut set = SourceSet::empty();
        let mut names_added = 0usize;
        for i in 0..65u32 {
            let name = format!("w3 synth list {i}");
            let id = intern_filter_id(&name);
            set.insert(id);
            names_added += 1;
        }
        assert_eq!(set.len(), names_added);
        let last = intern_filter_id("w3 synth list 64");
        assert!(set.contains(last), "第 65 个来源必须落在溢出段且可查到");
        assert!(set.estimated_bytes() >= std::mem::size_of::<SourceSet>());
    }

    #[test]
    fn intern_same_set_shares_id() {
        let a = intern_source_set(SourceSet::single(7));
        let b = intern_source_set(SourceSet::single(7));
        assert_eq!(a, b);
        assert_eq!(source_set(a).map(|s| s.len()), Some(1));
    }

    #[test]
    fn intern_union_folds_without_growth() {
        // 必须用"真实驻留过的列表名 id"，否则 `filter_name_by_id` 解析不到（名字表里没有该 id）。
        let list_a = intern_filter_id("w3 union list A");
        let list_b = intern_filter_id("w3 union list B");
        let base = intern_single(list_a);
        let once = intern_union(base, list_b);
        let twice = intern_union(base, list_b);
        assert_eq!(once, twice, "同一组合必须驻留成同一个 id");
        let set = source_set(once).expect("set exists");
        assert_eq!(set.len(), 2);
        let names: Vec<&str> = set.names().collect();
        assert_eq!(names, vec!["w3 union list A", "w3 union list B"]);
    }
}
