//! 规则原文 arena：把每条规则的原始文本搬进 **1 MiB 分块字节区**，消灭"每条规则一个
//! `Box<str>`"的小对象洪水。
//!
//! 对齐对象：Go `zen-desktop/internal/networkrules/textarena.go`（`textArena`）——
//! 它的注释写明了动机（逐字）："装载期每条规则一个独立小字符串对象（56.6 万个），与装载期
//! 垃圾交错散布在堆 span 里——E1 实测 live 130.7MB 而 heapSys 303.8MB（173MB span 碎片
//! 保留，FreeOSMemory 实测无效）"。本模块补的正是这一半：节点/边已摊平成
//! `zen_core::ruletree` 的 arena（提交 `a512fac`），原文此前仍是每条一个 `Box<str>`
//! （`crates/zen-rules/src/rule.rs` 的 `Rule.raw`）。
//!
//! 本移植的口径（与 Go 版的三处差异，均有理由）：
//!
//! 1. **不外借 `'static` 生命周期**。Go 用 `unsafe.String` 把 chunk 里的字节重指成
//!    `string` 存进每条规则；本移植让规则持有 `(Arc<TextArena>, TextRef)`，取文本走
//!    [`TextArena::get`]，返回值生命周期绑在 `&self` 上——**调用方拿不到 `'static`
//!    文本，也不存在"arena 已释放、规则还在用"的悬垂窗口**。每条规则为这个 `Arc`
//!    付 8 字节，与它替换掉的 `Box<str>` 胖指针（16 字节）里的长度字相抵后，
//!    `size_of::<Rule>()` 仍是 56 字节（见 `rule.rs` 的 `RawText` 类型注释＋静态断言）。
//! 2. **文本入 arena 的时点＝"确认要留下"时，不是解析时**。装载链先解析 260 万条、
//!    再按去重键折成 92 万条（实测 `dedup_removed=1,691,137`），被折掉的实例原文与
//!    留存的重复。若在解析时 `put`，arena 会留下 260 万份文本（约 120MB）而稳态只需
//!    42.9MB——反而涨内存。所以 `put` 由 `BuildState::insert_primary` 在"这条规则要
//!    进暂存区"时调用（见 `networkrules.rs`）：只有真正留存的 92 万条文本进 arena，
//!    无死文本、无需去重表。
//! 3. **分块地址固定、表固定、arena 冻结后不再增长**：`chunks` 是定长槽位表
//!    （`Box<[AtomicPtr<u8>]>`，指向 `Box<[u8]>` 的字节区），槽位一旦分配就**不会**
//!    被移动或重新分配（不是 `Vec` 扩容），因此已发出的 [`TextRef`] 永远指向同一段
//!    字节；`put` 之后的写入只发生在更高的偏移，与已发出的区间**不重叠**。
//!
//! 为什么不是 UB（逐条对应）：
//! - **不重叠**：区间 `[pos, pos+len)` 由 `cursor` 的 CAS 唯一分配，两两不相交；
//! - **不被释放**：字节区由 arena 独占持有，只有在最后一个 `Arc<TextArena>` 归零时
//!   才在 `Drop` 里整块释放——而规则自己就持有那个 `Arc`，所以规则活着 ⇒ 字节活着；
//! - **不移动**：分块用 `Box<[u8]>`（堆地址固定），槽位表本身变长也不会带着字节搬家；
//! - **写入先于发布**：`TextRef` 在字节写完之后才返回，读侧只有在拿到 `TextRef`
//!   之后才可能读（同线程顺序 / `Arc` 发布提供 happens-before）。
//!
//! 只读不变量（`debug_assert` 覆盖）：`put` 返回后立刻 `get` 必须逐字节回读一致
//! （见 `TextArena::put` 末尾的断言与 `tests` 里的 `old_ref_still_valid_after_more_puts`）。

use std::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};

/// 分块大小：1 MiB。
///
/// 实测依据（2026-12-12，`mem_budget_probe`：923,143 条规则、Σ 原文 42,879,302B、
/// 平均 46.4B/条）：
/// - **尾部浪费只与"放不下那一条"有关**，与块大小无关：bump 分配把块填到放不下为止，
///   每块尾部余量 < 最长文本 ⇒ 1 MiB 块（约 43 块）总浪费 ≈ 几百字节；
/// - 块越大，**分配次数越少**（1 MiB → ~43 次；256 KiB → ~170 次），碎片面越小；
/// - 4 GiB 总容量上限由 `u32` 位置字段决定（4096 槽 × 1 MiB），实际语料只用 1%。
///
/// 所以按"分配次数最少、浪费可忽略"取 1 MiB；256 KiB 的唯一优势是末尾块更大时
/// 浪费更小，而这里浪费本来就在百字节量级，不构成理由。
pub const CHUNK_SIZE: usize = 1 << 20;

/// `CHUNK_SIZE` 的位宽（1 MiB = 2^20）。
const CHUNK_BITS: u32 = 20;

/// 槽位数上限（× 1 MiB ＝ 4 GiB 可寻址正文）。
pub const SLOT_COUNT: usize = 4096;

/// 一条规则原文在 arena 里的位置：**8 字节**（＝一个 `Box<str>` 胖指针的一半）。
///
/// `pos` 是**全局字节偏移**（`分块下标 << 20 | 块内偏移`），`len` 是 UTF-8 字节长度。
/// 8 字节是刻意的：`Rule` 里换成 `TextRef` + `Arc<TextArena>` 共 16 字节，与原来的
/// `Box<str>`（16 字节）同宽，`size_of::<Rule>()` 保持不变（56B）。
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct TextRef {
    /// 全局字节偏移：高 12 位＝槽位下标，低 20 位＝块内偏移。
    pos: u32,
    /// 字节长度（UTF-8；`0` ＝空文本）。
    len: u32,
}

impl TextRef {
    /// 由编码构造（`rule.rs` 的 `RawText` 用位域存本结构，需要往返编解码）。
    pub(crate) fn from_parts(pos: u32, len: u32) -> Self {
        Self { pos, len }
    }

    /// 拆成 `(pos, len)`（与 [`TextRef::from_parts`] 互逆）。
    pub(crate) fn parts(&self) -> (u32, u32) {
        (self.pos, self.len)
    }

    /// 字节长度。
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// 是否空文本。
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 全局字节偏移（诊断用；不参与语义）。
    pub fn pos(&self) -> usize {
        self.pos as usize
    }
}

/// 原文 arena 的占用快照（诊断/探针用）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TextArenaStats {
    /// 已分配的分块数。
    pub chunks: usize,
    /// 已分配容量（`chunks × CHUNK_SIZE`：请求字节，含每块尾部未用余量）。
    pub capacity_bytes: usize,
    /// 已写入的正文字节（≈ `Σ raw().len()`）。
    pub used_bytes: usize,
    /// 已 `put` 的文本条数（含重复文本；当前实现按"留存规则"计数，不含被折叠实例）。
    pub puts: usize,
}

/// 定长槽位表 + 单向 bump 游标的字节区（对齐 Go `textArena`）。
///
/// **类型不变量**（违反任意一条都会让已发出的 [`TextRef`] 失去意义）：
/// 1. 槽位一旦写入非空指针，**永不改写、永不释放**（只在 `Drop` 里整块释放一次）；
/// 2. `cursor` 只增不减；`pos` 一旦被 `put` 返回，其区间 `[pos, pos+len)` 不再被写；
/// 3. `freeze` 之后不再 `put`（`debug_assert` 检查；正式构建不依赖它做正确性）。
pub struct TextArena {
    /// 分块指针表（定长；每格对应 `CHUNK_SIZE` 字节的分块，按需分配）。
    slots: Box<[AtomicPtr<u8>]>,
    /// 下一个可写字节的全局偏移（bump 游标）。
    cursor: AtomicU32,
    /// 已写入正文字节（统计）。
    written: AtomicUsize,
    /// `put` 次数（统计）。
    puts: AtomicUsize,
    /// 已分配分块数（统计 + `Drop` 只需扫到它之前的槽位）。
    chunk_count: AtomicU32,
    /// 冻结标记（`put` 里的 `debug_assert` 用；见类型不变量 ③）。
    frozen: std::sync::atomic::AtomicBool,
}

impl TextArena {
    /// 新建一个空 arena（槽位表 4096 × 8B ＝ 32 KiB，正文按需分配）。
    pub fn new() -> Self {
        let slots: Vec<AtomicPtr<u8>> = (0..SLOT_COUNT)
            .map(|_| AtomicPtr::new(std::ptr::null_mut()))
            .collect();
        Self {
            slots: slots.into_boxed_slice(),
            cursor: AtomicU32::new(0),
            written: AtomicUsize::new(0),
            puts: AtomicUsize::new(0),
            chunk_count: AtomicU32::new(0),
            frozen: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// 冻结：此后不再 `put`（装载期结束的显式信号）。
    ///
    /// 注意：**正确性不依赖冻结**——已发出的 `TextRef` 本来就有效（块地址固定、
    /// 区间不重叠、arena 由 `Arc` 钉住）；冻结只是把"装载期已结束"写成可断言状态，
    /// 让 future 代码若在请求期误 `put` 时立刻炸掉（`debug_assert`）。
    pub fn freeze(&self) {
        self.frozen.store(true, Ordering::Release);
    }

    /// 是否已冻结。
    pub fn is_frozen(&self) -> bool {
        self.frozen.load(Ordering::Acquire)
    }

    /// 把一段文本放进 arena，返回 8 字节位置引用。
    ///
    /// 返回 `None` 的两种情形（调用方应退回自有 `Box<str>`，语义不变）：
    /// - 文本长度 > [`CHUNK_SIZE`]（单条规则文本不可能这么长，防御性拒绝）；
    /// - 4 GiB 正文上限用尽。
    pub fn put(&self, text: &str) -> Option<TextRef> {
        let len = text.len();
        if len == 0 {
            return Some(TextRef { pos: 0, len: 0 });
        }
        debug_assert!(
            !self.is_frozen(),
            "TextArena 已冻结：冻结后不得再 put（装载期已结束，规则应走自有 Box<str>）"
        );
        if len > CHUNK_SIZE {
            return None;
        }
        let len_u32 = u32::try_from(len).ok()?;

        loop {
            let cursor = self.cursor.load(Ordering::Relaxed);
            let slot = (cursor >> CHUNK_BITS) as usize;
            let offset = (cursor as usize) & (CHUNK_SIZE - 1);
            if slot >= SLOT_COUNT {
                return None;
            }
            if offset + len > CHUNK_SIZE {
                // 当前分块放不下这一条：把游标推到下一块起点（尾部余量 < 本条文长度）。
                let next = ((slot as u32) + 1) << CHUNK_BITS;
                let _ = self.cursor.compare_exchange_weak(
                    cursor,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                continue;
            }
            let base = self.chunk_for(slot)?;
            // 抢占 [cursor, cursor+len)：CAS 成功才拥有这段区间（区间两两不相交）。
            if self
                .cursor
                .compare_exchange_weak(
                    cursor,
                    cursor + len_u32,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_err()
            {
                continue;
            }
            // SAFETY: `base` 指向一块 `CHUNK_SIZE` 字节的存活分配（槽位一旦分配不再改写
            // 或释放），`offset + len <= CHUNK_SIZE` 已在上方检查，且这段区间由游标 CAS
            // 唯一归属本线程 ⇒ 与任何已发出的 TextRef 区间不重叠。
            unsafe {
                std::ptr::copy_nonoverlapping(text.as_ptr(), base.add(offset), len);
            }
            self.written.fetch_add(len, Ordering::Relaxed);
            self.puts.fetch_add(1, Ordering::Relaxed);
            let text_ref = TextRef {
                pos: cursor,
                len: len_u32,
            };
            // 不变量自检：put 返回前必须能逐字节回读（块下标/偏移编码错了立刻炸）。
            debug_assert_eq!(
                self.get(text_ref),
                text,
                "put 之后立即回读不一致：pos={cursor} len={len} slot={slot} offset={offset}"
            );
            return Some(text_ref);
        }
    }

    /// 取回文本（生命周期绑在 `&self` 上，**不外借 `'static`**）。
    ///
    /// # Panics
    /// `text_ref` 不属于本 arena，或指向未分配的槽位时 panic（越界即 bug）。
    pub fn get(&self, text_ref: TextRef) -> &str {
        let len = text_ref.len as usize;
        if len == 0 {
            return "";
        }
        let slot = (text_ref.pos >> CHUNK_BITS) as usize;
        let offset = (text_ref.pos as usize) & (CHUNK_SIZE - 1);
        let base = self.slots[slot].load(Ordering::Acquire);
        assert!(
            !base.is_null(),
            "TextRef 指向未分配的 arena 槽位：slot={slot} pos={}",
            text_ref.pos
        );
        assert!(
            offset + len <= CHUNK_SIZE,
            "TextRef 越出分块：slot={slot} offset={offset} len={len}"
        );
        // SAFETY: 见类型不变量——`base` 是 CHUNK_SIZE 字节的存活分配；区间在块内；
        // 字节只写一次且写入发生在返回 TextRef 之前（同线程顺序），之后不再改写。
        // 内容由 `put(&str)` 写入 ⇒ 必然是合法 UTF-8，跳过校验。
        let bytes = unsafe { std::slice::from_raw_parts(base.add(offset) as *const u8, len) };
        unsafe { std::str::from_utf8_unchecked(bytes) }
    }

    /// 占用快照（诊断用）。
    pub fn stats(&self) -> TextArenaStats {
        let chunks = self.chunk_count.load(Ordering::Relaxed) as usize;
        TextArenaStats {
            chunks,
            capacity_bytes: chunks * CHUNK_SIZE,
            used_bytes: self.written.load(Ordering::Relaxed),
            puts: self.puts.load(Ordering::Relaxed),
        }
    }

    /// 取（或按需分配）第 `slot` 块，返回块首地址。
    ///
    /// 每块只分配一次：`compare_exchange` 抢位置，抢输的一方立刻释放自己刚分配的块。
    fn chunk_for(&self, slot: usize) -> Option<*mut u8> {
        let existing = self.slots[slot].load(Ordering::Acquire);
        if !existing.is_null() {
            return Some(existing);
        }
        // 零初始化：块内未写入区域保持 0（读侧只会读已写入区间，这里只是不留
        // 未初始化内存，避免任何"读到未初始化字节"的争论；41 块共 43MB memset
        // 实测 < 10ms，占装载时间 <0.1%）。
        let chunk = vec![0u8; CHUNK_SIZE].into_boxed_slice();
        let raw = Box::into_raw(chunk) as *mut u8;
        match self.slots[slot].compare_exchange(
            std::ptr::null_mut(),
            raw,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                self.chunk_count.fetch_add(1, Ordering::Relaxed);
                Some(raw)
            }
            Err(winner) => {
                // 别人先分配了同一槽位（单写者路径下不会发生）：回收自己这份。
                // SAFETY: `raw` 由本函数刚通过 `Box::into_raw` 交出，唯一所有权在此。
                unsafe {
                    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                        raw, CHUNK_SIZE,
                    )));
                }
                Some(winner)
            }
        }
    }
}

impl Default for TextArena {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TextArena {
    fn drop(&mut self) {
        for slot in self.slots.iter_mut() {
            let base = *slot.get_mut();
            if base.is_null() {
                continue;
            }
            // SAFETY: 指针由 `chunk_for` 里的 `Box::into_raw(Box<[u8]>)` 交出，
            // 长度为 CHUNK_SIZE，且 `&mut self` 保证此刻没有其它访问者。
            unsafe {
                drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                    base,
                    CHUNK_SIZE,
                )));
            }
        }
    }
}

impl std::fmt::Debug for TextArena {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stats = self.stats();
        formatter
            .debug_struct("TextArena")
            .field("chunks", &stats.chunks)
            .field("capacity_bytes", &stats.capacity_bytes)
            .field("used_bytes", &stats.used_bytes)
            .field("puts", &stats.puts)
            .field("frozen", &self.is_frozen())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn put_get_roundtrip() {
        let arena = TextArena::new();
        let refs: Vec<TextRef> = ["", "||ads.example^", "a", &"x".repeat(1000)]
            .iter()
            .map(|text| arena.put(text).expect("短文本必须能进 arena"))
            .collect();
        assert_eq!(arena.get(refs[0]), "");
        assert_eq!(arena.get(refs[1]), "||ads.example^");
        assert_eq!(arena.get(refs[2]), "a");
        assert_eq!(arena.get(refs[3]).len(), 1000);
        assert!(refs[3].pos() >= 11, "偏移必须按写入顺序递增");
        let stats = arena.stats();
        assert_eq!(stats.chunks, 1, "1 KiB 文本远没有跨 1 MiB 块");
        // 空串占 0 字节且走快路径（不计 puts）：14("||ads.example^") + 1("a") + 1000("x"×1000) = 1015。
        assert_eq!(stats.used_bytes, 14 + 1 + 1000);
        assert_eq!(stats.puts, 3, "空串走快路径不入块，不计 put 次数");
    }

    #[test]
    fn old_ref_still_valid_after_more_puts() {
        // lead 要求的 debug 断言：put 之后再取旧 ref 仍有效——这里跨多块、跨 1 MiB 边界验证。
        let arena = TextArena::new();
        let first = arena.put("||first.example^").expect("首条");
        let mut kept: Vec<(TextRef, String)> = vec![(first, "||first.example^".to_string())];
        for index in 0..6000usize {
            let text = format!("||rule{index}.example^$third-party");
            let text_ref = arena.put(&text).expect("常规规则必须能进 arena");
            kept.push((text_ref, text));
        }
        // 6000 条 × ~35B ≈ 210KB → 仍在一块内；再灌 5 万条强制跨块。
        for index in 0..50_000usize {
            let text = format!("||bulk{index}.example^");
            let text_ref = arena.put(&text).expect("批量文本必须能进 arena");
            kept.push((text_ref, text));
        }
        assert!(arena.stats().chunks >= 2, "必须跨块（否则没测到跨块失效）");
        for (text_ref, expected) in &kept {
            assert_eq!(&arena.get(*text_ref), expected, "旧 TextRef 必须仍然有效");
        }
    }

    #[test]
    fn oversized_text_rejected() {
        let arena = TextArena::new();
        let huge = "y".repeat(CHUNK_SIZE + 1);
        assert!(arena.put(&huge).is_none(), "超长文本必须被拒绝（走自有 Box<str>）");
        assert_eq!(arena.stats().chunks, 0, "被拒绝的文本不得占用分块");
    }

    #[test]
    fn drop_releases_chunks() {
        let arena = Arc::new(TextArena::new());
        let text_ref = arena.put("||drop.example^").expect("常规规则");
        let stats = arena.stats();
        assert_eq!(stats.chunks, 1);
        drop(arena);
        // 没有 UAF 检查器时的替代：重新分配同样大小不应 panic（Drop 正确释放则堆仍健康）。
        let again = TextArena::new();
        assert_eq!(again.get(again.put("||drop.example^").expect("常规规则")), "||drop.example^");
        assert!(text_ref.len() > 0);
    }

    #[test]
    fn concurrent_readers_after_freeze() {
        // 冻结后多线程读：只读路径无锁，验证 Send/Sync 与内容稳定。
        let arena = Arc::new(TextArena::new());
        let mut expected = Vec::new();
        for index in 0..2000usize {
            let text = format!("||c{index}.example^");
            expected.push((arena.put(&text).expect("常规规则"), text));
        }
        arena.freeze();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let arena = Arc::clone(&arena);
                let expected = expected.clone();
                std::thread::spawn(move || {
                    for (text_ref, text) in &expected {
                        assert_eq!(&arena.get(*text_ref), text);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("读线程不得 panic");
        }
    }
}
