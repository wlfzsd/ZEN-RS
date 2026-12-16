//! 列表名（`Rule.filter_name`）全局驻留表。
//!
//! 2026-12-09 内存优化：全量语料 94 万条规则只来自 10 个列表，每条规则各存一份
//! `String` 列表名是纯浪费（实测 `filter_bytes=20406740`＋每条一次堆分配，约 35MB）。
//! 这里把列表名驻留成进程内唯一 `&'static str`，规则只存 `u32` id（4 字节）。
//!
//! 生命周期：驻留表是进程级静态表，名字集合很小（现网 10 条），泄漏量有界；
//! 名字本身按 `&'static str` 存放（`Box::leak`），保证 `Rule` 里的 id 解析永不悬垂。
//!
//! 语义：id 是列表名文本的单射编码，`Rule::eq/hash` 比 id 与比文本等价；
//! `FILTER_NONE` 表示"无来源"（原 `None`）。

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

/// "没有来源列表"的哨兵 id（对应原来的 `None`）。
pub const FILTER_NONE: u32 = u32::MAX;

struct Interner {
    by_name: HashMap<&'static str, u32>,
    names: Vec<&'static str>,
}

static FILTER_NAMES: OnceLock<RwLock<Interner>> = OnceLock::new();

fn table() -> &'static RwLock<Interner> {
    FILTER_NAMES.get_or_init(|| {
        RwLock::new(Interner {
            by_name: HashMap::new(),
            names: Vec::new(),
        })
    })
}

/// 驻留一个列表名，返回其 id（同名返回同一个 id）。
pub fn intern_filter_id(name: &str) -> u32 {
    // 快路径：读锁命中。
    if let Some(id) = table()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .by_name
        .get(name)
    {
        return *id;
    }

    let mut interner = table().write().unwrap_or_else(|e| e.into_inner());
    // 双检：拿到写锁前可能有别的线程已插入。
    if let Some(id) = interner.by_name.get(name) {
        return *id;
    }
    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
    let id = interner.names.len() as u32;
    interner.names.push(leaked);
    interner.by_name.insert(leaked, id);
    id
}

/// 按 id 取回列表名；`FILTER_NONE` 或未知 id 返回 `None`。
pub fn filter_name_by_id(id: u32) -> Option<&'static str> {
    if id == FILTER_NONE {
        return None;
    }
    table()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .names
        .get(id as usize)
        .copied()
}

/// 当前驻留的列表名个数（诊断/测试用）。
pub fn interned_filter_name_count() -> usize {
    table()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .names
        .len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_name_shares_one_id() {
        let a = intern_filter_id("AdGuard Spyware filter");
        let b = intern_filter_id("AdGuard Spyware filter");
        assert_eq!(a, b);
        assert_eq!(filter_name_by_id(a), Some("AdGuard Spyware filter"));
    }

    #[test]
    fn distinct_names_are_kept_apart() {
        let a = intern_filter_id("EasyList");
        let b = intern_filter_id("EasyPrivacy");
        assert_ne!(a, b);
    }

    #[test]
    fn none_sentinel_roundtrip() {
        assert_eq!(filter_name_by_id(FILTER_NONE), None);
        assert_eq!(filter_name_by_id(u32::MAX - 1), None);
    }
}
