//! `Rule` 模型与命中/改写入口，对应 Go `internal/networkrules/rule/rule.go`。
//!
//! 关键语义（逐条对齐 Go）：
//! - 修饰符分三类：条件（全部命中）、动作、查询参数；**内容类型**已独立成
//!   `contenttype.Mask` 位掩码（上游 e9f2455 contenttype.go:10-46，见
//!   [`Rule::content_types`]），不再混在条件列表里；
//! - `$document` 门：带 `Sec-Fetch-User: ?1` 且 `Sec-Fetch-Dest: document` 的导航请求，
//!   除非规则自带 `$document`，否则不命中（rule.go:157-163）；
//! - `ShouldBlockReq`：没有任何动作与查询修饰符才"拦截"（rule.go:212-215）；
//! - 模式匹配：`||` 域锚、`|` 首尾锚、`*` 通配、`^` 分隔符、`/正则/`。
//! - `$popup` / `~popup` 是**惰性修饰符**：解析成功，但整条规则永不命中
//!   （网络层无法实现 `window.open` 拦截），见 [`Rule::is_inert`] 与
//!   [`crate::NetworkRules::inert_count`]。
//!
//! 响应侧：契约给的是 `should_match_res(&ResInfo)`，而 `ResInfo` 不含 URL——URL 与
//! 请求侧条件（`$domain`/`$method`/内容类型）只能靠请求对象判定，因此额外提供
//! [`Rule::should_match_res_with_req`]（规则存储层用它）；`should_match_res` 退化为
//! "只看响应侧条件"的形态并在注释里标明。

use std::hash::{Hash, Hasher};
use std::sync::Arc;

use regex::Regex;
use zen_core::exemption::Exemption;
use zen_core::types::{ReqInfo, ResInfo};
use zen_core::Result as ZenResult;

use crate::error::RuleError;
use crate::filter_intern::{intern_filter_id, FILTER_NONE};
use crate::source_set::{intern_single, intern_union, with_source_set as with_source_set_pool};
use crate::modifier::{contenttype, parse_modifier, Action, Condition, ParsedModifier, QueryModifier};
use crate::parse::parse_rule_parts;
use crate::text_arena::{TextArena, TextRef};

/// 规则句柄（契约 `RuleHandle`）。
pub type RuleHandle = Arc<Rule>;

// 位标志（`Rule::meta` 低 9 位）：把 5 个 bool 压进位域，缩小规则内联尺寸。
const FLAG_DOCUMENT: u32 = 1 << 0;
const FLAG_IMPORTANT: u32 = 1 << 1;
const FLAG_EXCEPTION: u32 = 1 << 2;
const FLAG_INERT: u32 = 1 << 3;
const FLAG_BADFILTER: u32 = 1 << 4;
/// 该规则的 `/正则/` 是 fancy-regex 兜底编译的（`regex` 不支持其语法）。
const FLAG_REGEX_FALLBACK: u32 = 1 << 5;

/// W3（2026-12-10）跨列表去重键的大小写折叠位：装载期一次性判定，不增结构体尺寸。
///
/// 仅当"模式区不含 `$match-case`、不是 `/正则/`、且模式区含大写 ASCII"时置位——
/// 此时"规范化键"＝模式区转小写＋修饰符区原样；其余情况规范化键＝原文（保守优先）。
const FLAG_KEY_FOLD: u32 = 1 << 6;
/// `$popup`：只匹配顶层文档导航的拦截规则（Go `Rule.Popup`，rule.go:36-42/578-585）。
const FLAG_POPUP: u32 = 1 << 7;

/// 是否带 `$all`。Go `Rule.All`（rule.go:312-321）：独立于 `$document` 的位，
/// `$all` 同时带 Popup（rule.go:320-321），但**不**带 Document。
const FLAG_ALL: u32 = 1 << 8;

/// 元素隐藏例外位的起始位（4 bit，见 [`exemption_bits`]）。
const EXEMPT_SHIFT: u32 = 9;
/// 元素隐藏例外位的掩码。
const EXEMPT_MASK: u32 = 0xF << EXEMPT_SHIFT;

/// 内容类型掩码的起始位（12 bit，见 [`Rule::content_types`]）。
///
/// v3.3（条目 3，2026-12-11）：上游把内容类型从条件列表改成 `contenttype.Mask`
/// （contenttype.go:10-46）；位域复用原 `flags`＋`exempt_bits` 的 padding，
/// `size_of::<Rule>()` 未因它变化（2026-12-17 起是 32 字节，见 [`Rule`] 的类型注释）。
const CT_SHIFT: u32 = 13;
/// 内容类型掩码的掩码。
const CT_MASK: u32 = 0xFFF << CT_SHIFT;

/// 来源集合 id 的压缩位域（`meta` 的 bits 25..=31，共 7 bit）。
///
/// 0..=125 直接存来源集合 id；126 = 无来源（[`FILTER_NONE`]）；127 = 溢出，
/// 真实 u32 来源 id 放在 `RuleTail::spill_filter`（仅来源集合 id >= 126 的规则才分配 tail）。
const FILTER_SHIFT: u32 = 25;
const FILTER_MASK: u32 = 0x7F << FILTER_SHIFT;
const FILTER_CODE_NONE: u32 = 126;
const FILTER_CODE_SPILL: u32 = 127;

/// 规则里的"少见字段"（按需外置，让主结构体内联尺寸最小）。
///
/// 2026-12-09 内存优化：把这些 `Vec`/`Option` 内联在每条规则里会让每条多付 ~96 字节；
/// 现在只有真正用到它们的规则才分配这一块（`Box<RuleExtras>`）。
/// 实测分布（92.3 万条）：**v3.3 后 `Or` 条件已删除（内容类型改位掩码）**，
/// 带动作/查询/正则/静态重定向的合计不到 4 千条 ⇒ extras 分配面大幅收窄。
#[derive(Debug, Clone, Default)]
struct RuleExtras {
    /// 动作修饰符。
    actions: Vec<Action>,
    /// 查询参数修饰符。
    queries: Vec<QueryModifier>,
    /// `/正则/` 编译产物（只有 493 条 `/正则/` 规则有值；见 [`RegexData`]）。
    regex: Option<Box<RegexData>>,
    /// 静态重定向目标（`blank` / 固定 URL）；正则形态在匹配时计算。
    redirect_static: Option<String>,
}

/// `/正则/` 规则的编译产物（`regex` 主引擎 ＋ 可选 fancy-regex 兜底）。
///
/// 2026-12-11 内存优化（实测来源：`crates/zen-rules/tests/mem_budget_probe.rs`）：
/// 这两个 `Option` 内联在 [`RuleExtras`] 里时占 160B（`Option<Regex>` 32B +
/// `Option<fancy_regex::Regex>` 128B），使 414,101 条带 extras 的规则每条白付
/// 160B，而真正用到它们的只有 493 条。改为按需 `Box` 后探针实测：
/// `RuleExtras` 单条 274.8B → 123.0B，引擎活堆 465.5B/条 → 397.4B/条（−14.6%）。
#[derive(Debug, Clone)]
struct RegexData {
    /// `regex` 主引擎的编译结果（fancy 兜底路径下为 `None`）。
    primary: Option<Regex>,
    /// `regex` 编译失败但 fancy-regex 能编译时的兜底引擎。
    fallback: Option<fancy_regex::Regex>,
    /// 2026-12-17 请求热路径：编译期提取的廉价必要性门控（见 [`crate::regex_hints`]）。
    /// 无法安全解析的正则为 `None`（不做门控，走原引擎）。
    hints: Option<crate::regex_hints::RegexHints>,
}

/// 规则原文的两种存放形态（2026-12-12 内存优化，对齐 Go `textarena.go`）。
///
/// 为什么要有两种：生产装载链上的 92 万条规则原文改走共享 arena（[`TextArena`]），
/// 消灭"每条规则一个 `Box<str>`"的 92 万次分配；但有两类规则拿不到 arena——
/// `Rule::parse` 的直建调用方（单测/工具）与**冻结后追加的 `@@` 白名单例外**
/// （`NetworkRules::parse_rule_after_freeze`，此时装载期 arena 已冻结），它们保留自有
/// 堆分配。两形态的 `raw()`/`pattern()` 语义完全一致（同一段 UTF-8 字节）。
///
/// **为什么手写 16 字节布局而不用 `enum`**：`enum RawText { Owned(Box<str>),
/// Arena(Arc<TextArena>, TextRef) }` 实测 `size_of` = **24**（rustc 1.100.1 实测矩阵见
/// `测试临时\textarena-20261212\size3.rs`：只有"另一变体恰是单指针"时才 16 字节，
/// 如 `enum{A(Box<str>),B(Arc<u32>)}`）。24 字节会让 `Rule` 从 56B 涨到 64B
/// （92 万条 ＝ +7.4MB），与内存优化方向相反。所以用两字结构＋**数值判别位**代替枚举：
/// - `ptr`：`Owned` 时是 `Box<[u8]>` 的数据指针；`Arena` 时是 `Arc<TextArena>` 的裸指针；
/// - `second`：`Owned` 时是字节长度；`Arena` 时是 `ARENA_FLAG | len << 32 | pos`。
///
/// 判别位放在 `second` 的最高位、**不碰指针**，因此两种形态的 `ptr` 都是
/// `Box::into_raw` / `Arc::into_raw` 原样取回的指针，provenance 干净。
///
/// **生命周期**：`Arena` 形态在 `ptr` 里持有一个 `Arc<TextArena>` **强引用**（`Drop` 归还），
/// `raw()` 返回的 `&str` 生命周期绑在 `&self` 上——**不外借 `'static`**；规则活着 ⇒
/// arena 活着 ⇒ 字节不被释放。
///
/// # Safety（全 crate 唯一以裸指针持有所有权的类型）
/// 不变量：`(ptr, second)` 必须成对来自 [`RawText::owned`] 或 [`RawText::arena`]，
/// 之后只允许经 `Clone`/`Drop`/`as_str`/`arc` 访问（字段私有，模块内仅此四处读写）。
struct RawText {
    /// 见类型注释：数据指针（自带长度）或 `Arc<TextArena>` 裸指针。
    ptr: *mut u8,
    /// 见类型注释：`len`/`pattern_end`/`pos` 的打包位域。
    second: usize,
}

/// `second` 最高位：`1` ＝ `Arena` 形态；`0` ＝ `Owned` 形态。
///
/// 2026-12-17（`Rule` 40B→32B）后的 64 位编码：
/// * Arena：`bit63=1 | pattern_end[14:0]@48..=62 | len[15:0]@32..=47 | pos[31:0]@0..=31`；
/// * Owned：`bit63=0 | len[30:0]@32..=62 | pattern_end[31:0]@0..=31`。
///
/// 因此 Arena 形态要求 `len <= 65535` 且 `pattern_end <= 32767`；超出时
/// [`Rule::arenaize`] / [`Rule::promote_to_exception`] 回退 Owned（语义不变），
/// [`Rule::build`] 另行拒绝 `raw.len() >= 2^31` 的规则（Owned 的 len 位域上限）。
const ARENA_FLAG: usize = 1 << 63;
const ARENA_POS_MASK: usize = 0xFFFF_FFFF;
const ARENA_LEN_MASK: usize = 0xFFFF;
const ARENA_PATTERN_END_MASK: usize = 0x7FFF;
const OWNED_PATTERN_END_MASK: usize = 0xFFFF_FFFF;
pub(crate) const OWNED_LEN_MAX: usize = (1 << 31) - 1;

/// 校验完整规则原文长度能否由 32B `Rule` 的 Owned 形态无损表示。
///
/// 超过 `OWNED_LEN_MAX` 时 `len << 32` 会占最高位（`ARENA_FLAG`），`RawText::is_arena()`
/// 会把它误判成 Arena 指针并在 `Drop`/`as_str` 里解引用 → UB。因此所有可能把**完整原文**
/// 写进 `RawText` 的入口（`Rule::build`、`ExceptionRule::parse_with_filter_set`，
/// 以及 `promote_to_exception` 的兜底断言）都必须先过这道长度门；例外规则必须先按
/// 含 `@@` 的完整 `raw.len()` 判，不能只看去掉前缀后的内层长度。
pub(crate) fn check_owned_len(len: usize) -> Result<(), String> {
    if len > OWNED_LEN_MAX {
        Err(format!(
            "规则原文过长：{} 字节，超过 32B Rule 布局上限 {} 字节",
            len, OWNED_LEN_MAX
        ))
    } else {
        Ok(())
    }
}

// SAFETY: `RawText` 语义上持有 `Box<[u8]>`（Send+Sync）或 `Arc<TextArena>` 的一个强引用
// （`TextArena` 内部只有原子与不可变数据，见 text_arena.rs 类型不变量），原文只读；
// 裸指针只是布局手段，不引入共享可变状态。故 `Rule`（含 `RawText`）可跨线程共享。
unsafe impl Send for RawText {}
unsafe impl Sync for RawText {}

impl RawText {
    /// 自有堆分配形态：一次性分配精确长度的 `Box<[u8]>`（与改前 `Box::<str>::from(raw)`
    /// 同为 1 次分配，长度精确）。
    fn owned(text: &str) -> Self {
        Self::owned_with_pattern_end(text, 0)
    }

    /// 自有堆分配形态（带 `pattern_end` 打包；供 `Rule::build` 与回退路径用）。
    fn owned_with_pattern_end(text: &str, pattern_end: u32) -> Self {
        let bytes: Box<[u8]> = text.as_bytes().to_vec().into_boxed_slice();
        let len = bytes.len();
        // 安全不变量：`len` 最高位必须为 0，否则 `second` 的 bit63 会被置成 ARENA_FLAG，
        // `is_arena()` 误判后把 `Box<[u8]>` 当 `Arc<TextArena>` 解引用（UB）。这里用
        // 硬 assert 而不是 debug_assert：任何漏掉入口长度检查的新调用方都必须在这里
        // 以 panic 暴露，而不能在 release 里静默退化成 UB。
        assert!(
            len <= OWNED_LEN_MAX,
            "自有原文长度 {len} 超过 32B Rule 布局上限 {OWNED_LEN_MAX}（会置 ARENA_FLAG 导致 UB）"
        );
        debug_assert!(
            pattern_end as usize <= len,
            "pattern_end 不能超过原文长度：pattern_end={pattern_end} len={len}"
        );
        Self {
            ptr: Box::into_raw(bytes) as *mut u8,
            second: ((len as usize) << 32) | (pattern_end as usize),
        }
    }

    /// arena 形态：`Arc` 强引用计数 +1 后存裸指针（`Drop` 里 -1）。
    fn arena(arena: &Arc<TextArena>, text_ref: TextRef, pattern_end: u32) -> Self {
        let (pos, len) = text_ref.parts();
        debug_assert!(
            Self::fits_arena(len as usize, pattern_end),
            "arena 形态放不下：len={len} pattern_end={pattern_end}"
        );
        Self {
            ptr: Arc::into_raw(Arc::clone(arena)) as *mut u8,
            second: ARENA_FLAG
                | ((len as usize) << 32)
                | ((pattern_end as usize) << 48)
                | (pos as usize),
        }
    }

    /// 当前打包能力能否容纳 `(len, pattern_end)`；放不下时调用方回退 Owned。
    #[inline]
    fn fits_arena(len: usize, pattern_end: u32) -> bool {
        len <= ARENA_LEN_MASK && (pattern_end as usize) <= ARENA_PATTERN_END_MASK
    }

    /// 是否 arena 形态（诊断与分支用）。
    #[inline]
    fn is_arena(&self) -> bool {
        self.second & ARENA_FLAG != 0
    }

    /// 原文字节长度（从 `second` 解码；两种形态编码不同）。
    #[inline]
    fn len(&self) -> usize {
        if self.is_arena() {
            (self.second >> 32) & ARENA_LEN_MASK
        } else {
            self.second >> 32
        }
    }

    /// `pattern` 在 `raw` 里的结束偏移（打包在 `RawText.second`，不额外占 Rule 字段）。
    #[inline]
    fn pattern_end(&self) -> u32 {
        if self.is_arena() {
            ((self.second >> 48) & ARENA_PATTERN_END_MASK) as u32
        } else {
            (self.second & OWNED_PATTERN_END_MASK) as u32
        }
    }

    /// 取原文：`Arena` 形态查一次分块下标；`Owned` 形态直接借字节。
    #[inline]
    fn as_str(&self) -> &str {
        if self.is_arena() {
            let pos = (self.second & ARENA_POS_MASK) as u32;
            let len = self.len() as u32;
            // SAFETY: 见类型注释——`ptr` 是 `arena()` 里 `Arc::into_raw` 交出、且由本结构
            // 持有强引用的 `TextArena`；`&self` 存活期内它不会被释放。
            let arena = unsafe { &*(self.ptr as *const TextArena) };
            arena.get(TextRef::from_parts(pos, len))
        } else {
            // SAFETY: 见类型注释——`ptr`/`second` 来自 `owned()` 的 `Box<[u8]>`，
            // 区间 `[ptr, ptr+len)` 由本结构独占持有（写入内容恒为合法 UTF-8）。
            let bytes = unsafe { std::slice::from_raw_parts(self.ptr, self.len()) };
            unsafe { std::str::from_utf8_unchecked(bytes) }
        }
    }

    /// `Arena` 形态时克隆出 arena 句柄（`promote_to_exception` 往同一 arena 追加用）。
    fn arc(&self) -> Option<Arc<TextArena>> {
        if !self.is_arena() {
            return None;
        }
        // SAFETY: 同 `as_str`：`ptr` 是有效 `TextArena`；先加一个强引用再 `from_raw`
        // 交出一个由调用方拥有的 `Arc`（净增 1）。
        unsafe {
            let raw = self.ptr as *const TextArena;
            Arc::increment_strong_count(raw);
            Some(Arc::from_raw(raw))
        }
    }
}

impl Clone for RawText {
    fn clone(&self) -> Self {
        if self.is_arena() {
            // SAFETY: `ptr` 是有效 `TextArena`；强引用 +1 与 `arc()` 同法。
            unsafe { Arc::increment_strong_count(self.ptr as *const TextArena) };
            Self {
                ptr: self.ptr,
                second: self.second,
            }
        } else {
            // 与改前 `Box<str>` 的 Clone 等价：1 次分配 + 一次拷贝。
            Self::owned_with_pattern_end(self.as_str(), self.pattern_end())
        }
    }
}

impl Drop for RawText {
    fn drop(&mut self) {
        if self.is_arena() {
            // SAFETY: 强引用计数由本结构持有，这里归还一个。
            unsafe { Arc::decrement_strong_count(self.ptr as *const TextArena) };
        } else {
            let len = self.len();
            // SAFETY: `ptr`/`len` 来自 `owned()` 的 `Box::into_raw(Box<[u8]>)`，
            // 与本结构一一对应、只释放一次（`len == 0` 时 slice 的 Drop 不 dealloc）。
            unsafe {
                drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                    self.ptr, len,
                )));
            }
        }
    }
}

impl std::fmt::Debug for RawText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RawText")
            .field("in_arena", &self.is_arena())
            .field("text", &self.as_str())
            .finish()
    }
}

// 尺寸契约（改布局即编译失败）：`RawText` 必须仍是 16 字节——
// 否则 92 万条规则每多 8B 就是 +7.4MB，与"内存优化"的方向相反。
// （`Rule` 的总尺寸由文件末尾 `raw_text_tests::raw_text_is_sixteen_bytes` 的断言锁住。）
const _: () = assert!(
    std::mem::size_of::<RawText>() == 16,
    "RawText 必须与改前的 Box<str> 同宽（16B）"
);

/// 条件数组与少见字段的侧挂数据：**有内容才分配一次**，主结构体只留一个 8B 的
/// `Option<Box<RuleTail>>`（`Box` 的 niche 让 `Option` 仍是 8B）。
///
/// 2026-12-12 内存优化（`Rule` 56B → 40B，实测值见 `raw_text_tests` 里的尺寸断言）：
/// 改前 `conditions_and: Box<[Condition]>`（16B）＋ `extras: Option<Box<RuleExtras>>`（8B）
/// 内联在**每条**规则里，而 92 万条里带这两样的只有约 2.7 万条。合成一块侧挂数据后
/// 每条规则固定省 16B（92.3 万条 ＝ −14.8MB），代价是那 2.7 万条各多一次
/// 24B 的分配（≈−1.3MB 的抵消项）。
///
/// 2026-12-17（`Rule` 40B→32B）：为让 `Rule.meta` 的 7-bit filter 码能无损溢出，
/// 本结构体追加 `spill_filter: u32`（24B→32B，仅分配了 tail 的规则各 +8B）。
/// 只有来源集合 id ≥126（或 spill 后与 conditions/extras 共存）的规则才会用到该槽。
///
/// 语义零变化：两个字段都只在 [`Rule::build`] 里写一次，此后全部只读；判定期只经
/// [`Rule::conditions_and`] / [`Rule::extras`] 访问。
#[derive(Debug, Clone)]
struct RuleTail {
    /// `And` 条件：全部命中才算命中（无条件时这里是空切片）。
    conditions_and: Box<[Condition]>,
    /// 少见字段（动作/查询修饰符/正则/静态重定向）。
    extras: Option<Box<RuleExtras>>,
    /// 只有当 `Rule.meta` 的 filter 码是 `FILTER_CODE_SPILL(127)` 时才有意义：
    /// 真实的 u32 来源集合 id（来源集合 id 全局单调增长，>=126 时走这里）。
    spill_filter: u32,
}

/// 一条网络规则。
///
/// 2026-12-09 内存优化（实测：940,059 条规则、`size_of::<Rule>()` 264B、
/// 规则对象合计 251MB）：
/// * `pattern` 不再单独分配——它就是 `raw` 的一段（`pattern_end` 记结束偏移；
///   `@@` 例外规则的起点固定是 2），省下 94 万次 `String` 分配（改前实测 38.4MB 正文）；
/// * `modifiers: Vec<String>` 删除——修饰符文本就是 `raw` 里 `$` 之后那段，按需切分
///   （改前每个带修饰符的规则都有一条容量 4 的 `Vec`，实测 62MB）；
/// * 5 个 bool 收进 `flags`，4 个 `Vec`/`Option<Regex>`/`Option<String>` 外置到
///   [`RuleExtras`]；条件数组用 `Box<[Condition]>` 精确长度（改前 `Vec` 初始容量 4 →
///   单条件规则也分配 320 字节，实测 129MB 里大部分是这种浪费）。
///
/// 2026-12-12 内存优化 2（56B → 40B）：
/// 条件数组（16B）与 `extras`（8B）合成一块按需分配的 [`RuleTail`]，主结构体只剩
/// 一个 8B 指针。
///
/// 2026-12-17 内存优化 3（40B → **32B**，每规则 −8B；实测凑整后 −7.79B/条）：
/// `pattern_end` 打包进 [`RawText::second`]，`filter` 放进 `meta` 的 bits 25..=31；
/// `raw`(16) + `tail`(8) + `disable_key`(4) + `meta`(4) = 32B。
/// 边界：Arena 形态 `len <= 65535`、`pattern_end <= 32767`，超出自动回退 Owned；
/// 来源集合 id ≥126 时走 `RuleTail::spill_filter` 溢出槽（按需分配/释放 tail）。
/// 取值路径见 [`RawText::as_str`]、[`Rule::pattern`]、[`Rule::filter_id`]；
/// 布局/边界单测见 `raw_text_tests`。
#[derive(Debug, Clone)]
pub struct Rule {
    /// 原始规则文本（hosts 行会被改写成 `||host^$document` 形态，与 Go 一致）。
    /// 同时承载 `pattern` 与修饰符文本；装载期规则指向共享 [`TextArena`]。
    raw: RawText,
    /// badfilter 域级部分禁用的查表键（`text_without_domain()` 的流式指纹）。
    ///
    /// 2026-12-10 B1：装载期算一次，请求期 O(1) 查表，替代"每候选重拼两次字符串"。
    disable_key: u32,
    /// 位域：`FLAG_*`（0-8）＋ 元素隐藏例外位（9-12）＋ 内容类型掩码（13-24）
    /// ＋ 来源集合 id 压缩码（25-31）。
    ///
    /// v3.3（条目 3）：`flags: u16`+`exempt_bits: u8` 合并成 `meta: u32`，
    /// 腾出的位放内容类型掩码，结构体内联尺寸不变。
    meta: u32,
    /// 条件数组与少见字段的侧挂数据；`None` ⇒ 两者都为空（绝大多数规则，零分配）。
    tail: Option<Box<RuleTail>>,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            raw: RawText::owned(""),
            disable_key: 0,
            meta: FILTER_CODE_NONE << FILTER_SHIFT,
            tail: None,
        }
    }
}

/// 列表名 → 来源集合 id（`None` ＝ 无来源）。
///
/// 每次调用要做两次全局驻留（`filter_intern` ＋ 来源集合池），所以只在**单条**
/// 解析路径或**每批一次**的批量路径上调用；不要放回 `Rule::build` 里逐条调用。
pub(crate) fn filter_set_of(filter_name: Option<&str>) -> u32 {
    match filter_name {
        Some(name) => intern_single(intern_filter_id(name)),
        None => FILTER_NONE,
    }
}

impl Rule {
    /// 从 `meta` bits25..=31 解出来源集合 id（`FILTER_NONE` 表示无来源；溢出码读 tail）。
    #[inline]
    pub(crate) fn filter_id(&self) -> u32 {
        match (self.meta & FILTER_MASK) >> FILTER_SHIFT {
            FILTER_CODE_NONE => FILTER_NONE,
            FILTER_CODE_SPILL => match self.tail.as_deref() {
                Some(tail) => tail.spill_filter,
                None => {
                    debug_assert!(false, "filter 溢出码 127 必须有 RuleTail.spill_filter");
                    FILTER_NONE
                }
            },
            code => code,
        }
    }

    /// 把来源集合 id 编码进 `meta` 位域；返回 7-bit 码。溢出时在 tail 里维护 spill 槽。
    ///
    /// 0..=125 直接编码；`FILTER_NONE`→126；其余（来源集合 id >=126，全局池单调增长才可能出现）
    /// →127 并在 `RuleTail::spill_filter` 写真实 id（无 tail 则按需分配一个仅含溢出槽的 tail）。
    fn encode_filter(filter: u32, tail: &mut Option<Box<RuleTail>>) -> u32 {
        let code = if filter == FILTER_NONE {
            FILTER_CODE_NONE
        } else if filter < FILTER_CODE_NONE {
            filter
        } else {
            FILTER_CODE_SPILL
        };
        if code == FILTER_CODE_SPILL {
            let spill_tail = tail.get_or_insert_with(|| {
                Box::new(RuleTail {
                    conditions_and: Vec::new().into_boxed_slice(),
                    extras: None,
                    spill_filter: 0,
                })
            });
            spill_tail.spill_filter = filter;
        } else {
            // 仅因溢出而分配的 tail（无 conditions、无 extras）在回到可编码范围后释放。
            let spill_only = tail
                .as_deref()
                .is_some_and(|t| t.conditions_and.is_empty() && t.extras.is_none());
            if spill_only {
                *tail = None;
            } else if let Some(t) = tail.as_deref_mut() {
                t.spill_filter = 0;
            }
        }
        code
    }

    /// 原地替换来源集合 id（维护 meta 压缩码与 tail 溢出槽）。
    fn set_filter(&mut self, filter: u32) {
        let mut tail = self.tail.take();
        let code = Self::encode_filter(filter, &mut tail);
        self.meta = (self.meta & !FILTER_MASK) | (code << FILTER_SHIFT);
        self.tail = tail;
    }

    /// 解析一条规则（不含 `@@` 前缀——那是 [`crate::ExceptionRule`] 的事）。
    ///
    /// Go: `rule.ParseModifiers` + 构造 `Rule`。错误里带**完整原文**，供上层统计告警
    /// （lead 要求：解析错误不得静默丢弃）。
    pub fn parse(raw: &str, filter_name: Option<&str>) -> Result<Self, RuleError> {
        Self::parse_with_filter_set(raw, filter_set_of(filter_name))
    }

    /// 解析一条规则，**来源集合 id 由调用方直接给**（批量装载用）。
    ///
    /// 2026-12-13（装载并行化）：单条路径每次都要做两次全局驻留
    /// （`filter_intern` 的 `RwLock` ＋ 来源集合驻留池的 `RwLock`，见 [`filter_set_of`]），
    /// 94 万条规则＝约 188 万次锁往返，实测占解析段约 7%（`docs/LOAD_PARALLEL_PROBE.md`）。
    /// 批量装载时调用方每批只算一次，这里只做纯解析——**这也是解析段能并行的前提**
    /// （并行工作线程因此不碰任何全局锁）。
    pub fn parse_with_filter_set(raw: &str, filter: u32) -> Result<Self, RuleError> {
        let (pattern, modifiers) = parse_rule_parts(raw);
        match Self::build(raw, filter, &pattern, &modifiers) {
            Ok(rule) => Ok(rule),
            Err(first_error) => {
                // 语料里存在 `$` 出现在模式内部的写法（真实样例：
                // `||raw.githubusercontent.com/.../setup_m0_freebsd.sh?t=$(date^$all`）。
                // 首选"第一个 `$`"切法失败时，退回"后面的 `$`"再试（uBO 的取向是
                // 尽量把尾巴当修饰符）；仍然失败才报第一次的错误，保证错误文案稳定。
                Self::retry_split_at_later_dollar(raw, filter).ok_or(first_error)
            }
        }
    }

    /// 从右往左尝试用后面的 `$` 切分修饰符，第一个能解析成功的结果胜出。
    fn retry_split_at_later_dollar(raw: &str, filter: u32) -> Option<Self> {
        let first = raw.find('$')?;
        let mut indices: Vec<usize> = raw.match_indices('$').map(|(idx, _)| idx).collect();
        indices.retain(|idx| *idx > first);
        for idx in indices.into_iter().rev() {
            let (pattern, modifiers) = crate::parse::parse_rule_parts_at(raw, idx);
            if let Ok(rule) = Self::build(raw, filter, &pattern, &modifiers) {
                return Some(rule);
            }
        }
        None
    }

    fn build(
        raw: &str,
        filter: u32,
        pattern: &str,
        modifiers: &[String],
    ) -> Result<Self, RuleError> {
        // 32B 布局的 Owned 形态用 31 bit 存 len（见 `RawText::second` 编码）；超过上限时
        // 无法无损表示，返回解析错误而不是截断长度（截断会让 Drop/切片越界）。
        if let Err(message) = check_owned_len(raw.len()) {
            return Err(RuleError::new(raw, message));
        }
        // 断言"pattern 是 raw 的前缀"——整套零拷贝布局依赖这一点，破坏了要立刻炸。
        debug_assert!(
            raw.starts_with(pattern),
            "pattern 必须是 raw 的前缀：raw={raw:?} pattern={pattern:?}"
        );

        let mut flags = 0u32;
        let mut exemptions = Exemption::NONE;
        let mut conditions_and: Vec<Condition> = Vec::new();
        let mut actions: Vec<Action> = Vec::new();
        let mut queries: Vec<QueryModifier> = Vec::new();
        // 内容类型掩码的收集（上游 rule.go:116-128）：正位 / 取反位 / `$all`。
        let mut ct_included: u16 = 0;
        let mut ct_excluded: u16 = 0;
        let mut ct_all = false;

        for modifier in modifiers {
            match parse_modifier(modifier).map_err(|e| RuleError::new(raw, e.message))? {
                ParsedModifier::ContentType { ty, negated } => {
                    if negated {
                        ct_excluded |= ty;
                    } else {
                        ct_included |= ty;
                        if ty == contenttype::DOCUMENT {
                            // `$document` 同时是"可拦导航"标志（上游 rule.go:123-125）。
                            flags |= FLAG_DOCUMENT;
                        }
                    }
                }
                ParsedModifier::Important => flags |= FLAG_IMPORTANT,
                ParsedModifier::Popup => flags |= FLAG_POPUP,
                // `$all`：内容类型保持零掩码＝匹配一切（含 Unknown，上游 rule.go:139-145），
                // 本移植另置 ALL/POPUP 两位表达匹配面与取消面。
                ParsedModifier::All => {
                    flags |= FLAG_ALL | FLAG_POPUP;
                    ct_all = true;
                }
                ParsedModifier::ConditionAnd(c) => conditions_and.push(c),
                ParsedModifier::Action(a) => actions.push(a),
                ParsedModifier::Query(q) => queries.push(q),
                ParsedModifier::Exemption(bits) => {
                    exemptions = exemptions.union(bits);
                }
                ParsedModifier::Inert => flags |= FLAG_INERT,
                ParsedModifier::Noop => {}
            }
        }

        // 内容类型掩码合成（上游 rule.go:189-203）：
        // * 有取反 ⇒ included 为空（或 `$all`）时补全集再相减；
        // * 减完为零 ⇒ 该规则会把所有类型都排除；上游直接报错丢弃，因为零掩码的
        //   含义是"匹配一切"（rule.go:196-199），留着会变成反向拦截；
        // * `$all` 且无取反 ⇒ 掩码保持 0（匹配一切，含 Unknown）。
        let content_types = if ct_excluded != 0 {
            let mut included = ct_included;
            if included == 0 || ct_all {
                included = contenttype::ALL;
            }
            let mask = included & !ct_excluded;
            if mask == 0 {
                return Err(RuleError::new(
                    raw,
                    "negated content types exclude every included type",
                ));
            }
            mask
        } else if ct_all {
            0
        } else {
            ct_included
        };

        // `$badfilter` 是装载期指令，不进条件/动作集合，但要从"归一化文本"里去掉。
        if modifiers.iter().any(|m| m == "badfilter") {
            flags |= FLAG_BADFILTER;
        }
        // `$match-case` 在 Go 侧无实现（模式匹配本来就大小写敏感），接受但不改变行为。
        // 防御: 语料里带 $match-case 的规则不应整条被拒 | 依据: rule.go:58-113 无该分支
        // | 移除: 引入大小写不敏感匹配后按该 flag 分流。

        // `/正则/` 形态：编译结果外置到 extras（只有 6,694 条规则会用到）。
        //
        // 2026-12-09 A 项：`regex` 编译失败（前瞻/后顾/反向引用）时，若开关开着
        // （`filter.regexFallback`，默认开）就用 fancy-regex 兜底编译，规则不再被整条丢弃。
        let mut regex_data: Option<Box<RegexData>> = None;
        if crate::parse::is_regexp_pattern(pattern) {
            let body = crate::parse::regexp_pattern_body(pattern);
            if body.is_empty() {
                return Err(RuleError::new(raw, "empty regexp rule"));
            }
            match Regex::new(body) {
                Ok(compiled) => {
                    // 2026-12-17 B1 修复：必要性门控只在引擎成功编译之后提取——
                    // 非法/超深度正则不会被 analyzer 看到（独立语义审计复现：无界递归
                    // 在 `Regex::new` 之前分析 1450 层分组会栈溢出；`analyze` 现在另有
                    // 深度上限 ≤250，超限返回 None 回退全量求值）。
                    let hints = crate::regex_hints::RegexHints::analyze(body);
                    regex_data = Some(Box::new(RegexData {
                        primary: Some(compiled),
                        fallback: None,
                        hints,
                    }));
                }
                Err(primary) => {
                    if !crate::regex_fallback::enabled() {
                        return Err(RuleError::new(
                            raw,
                            format!("compile regexp rule: {}", primary),
                        ));
                    }
                    match fancy_regex::Regex::new(body) {
                        Ok(compiled) => {
                            // 同上：编译成功后才提取，失败路径（fancy 也拒绝）不触发分析。
                            let hints = crate::regex_hints::RegexHints::analyze(body);
                            regex_data = Some(Box::new(RegexData {
                                primary: None,
                                fallback: Some(compiled),
                                hints,
                            }));
                            flags |= FLAG_REGEX_FALLBACK;
                            zen_core::zlog_info!(
                                "filter=regex_fallback 编译成功（regex 不支持，已用 fancy-regex 兜底）：rule={:?}",
                                raw
                            );
                        }
                        Err(fallback_error) => {
                            return Err(RuleError::new(
                                raw,
                                format!(
                                    "compile regexp rule: {}（fancy-regex 兜底也失败：{}）",
                                    primary, fallback_error
                                ),
                            ));
                        }
                    }
                }
            }
        }

        // 静态重定向目标：`blank`/固定 URL 在解析期就能定；`/re/` 形态要等请求 URL。
        let redirect_static = actions
            .iter()
            .find_map(|a| a.redirect())
            .and_then(|r| r.target(None));

        let extras = if actions.is_empty()
            && queries.is_empty()
            && regex_data.is_none()
        {
            None
        } else {
            Some(Box::new(RuleExtras {
                actions,
                queries,
                regex: regex_data,
                redirect_static,
            }))
        };

        // 条件数组与 extras 合成一块侧挂数据：两者都空 ⇒ `tail = None`（零分配）。
        let mut tail = if conditions_and.is_empty() && extras.is_none() {
            None
        } else {
            Some(Box::new(RuleTail {
                conditions_and: conditions_and.into_boxed_slice(),
                extras,
                spill_filter: 0,
            }))
        };
        let filter_code = Self::encode_filter(filter, &mut tail);

        let mut rule = Self {
            raw: RawText::owned_with_pattern_end(raw, pattern.len() as u32),
            // W3（2026-12-10）：来源集合 id（单来源时集合只含该列表）。
            // `filter_name()` 仍返回首个列表名，故对外行为不变；多来源见 `filter_names()`。
            // 2026-12-13（装载并行化）：id 由调用方算好传入（见 [`Self::parse_with_filter_set`]），
            // 批量装载时列表名驻留从"每行一次"降为"每批一次"。
            disable_key: 0,
            meta: flags
                | exemption_bits(exemptions)
                | (u32::from(content_types) << CT_SHIFT)
                | (filter_code << FILTER_SHIFT),
            tail,
        };
        // 部分禁用键要等 `raw` / `pattern_end` / `flags` 就位后才能算（它读这三者）。
        // 装载期一次性成本（42.5 万条规则实测 +12ms，<1.5% 装载时间）。
        rule.disable_key = rule.compute_disable_key();
        // W3（2026-12-10）：跨列表去重键的大小写折叠位。
        // 只折叠"模式区"（修饰符值大小写敏感，见 tests/dedup_key_test.rs 反例测试）；
        // `$match-case`/`/正则/` 一律不折叠；含大写 ASCII 才需要标记。
        if !pattern.starts_with('/')
            && !modifiers.iter().any(|m| m.eq_ignore_ascii_case("match-case"))
            && pattern.as_bytes().iter().any(|b| b.is_ascii_uppercase())
        {
            rule.meta |= FLAG_KEY_FOLD;
        }
        Ok(rule)
    }

    /// 模式是否匹配该 URL（对应 Go 树命中后的完整比对）。
    pub fn matches_url(&self, url: &str) -> bool {
        // 2026-12-17 请求热路径：先用编译期提取的必要条件（字面量/后缀/长度）剪枝，
        // `quick_pass == false` 时原引擎必然不匹配，直接返回 false；返回 true 仍走原
        // 求值路径，判定结果与未加门控完全一致（见 `regex_hints` 模块文档）。
        if let Some(re) = self.regexp() {
            if let Some(hints) = self.regexp_hints() {
                if !hints.quick_pass(url) {
                    return false;
                }
            }
            return re.is_match(url);
        }
        if let Some(re) = self.regexp_fallback() {
            if let Some(hints) = self.regexp_hints() {
                if !hints.quick_pass(url) {
                    return false;
                }
            }
            // 2026-12-09 性能回归修复（docs/PERF_OPT.md）：
            // ① 先记"求值次数"——它是"修饰符前置到底省掉多少次昂贵匹配"的观测口径；
            // ② 命中日志不再逐条 INFO（实测 9.068 条/请求、100.43 MB/分钟写盘），改为
            //    "进程首条 INFO ＋ 逐条 DEBUG ＋ 每 10 秒一行聚合"，
            //    实现见 [`crate::regex_fallback::HitReport`]。
            crate::regex_fallback::record_eval();
            let hit = re.is_match(url).unwrap_or(false);
            if hit {
                crate::regex_fallback::note_hit(self.raw.as_str(), url);
            }
            return hit;
        }
        pattern_matches(self.pattern(), url)
    }

    /// Go: `Rule.ShouldMatchReq`（rule.go:157）。
    ///
    /// 惰性规则（`$popup`/`~popup`）恒 false，见 [`Self::is_inert`]。
    ///
    /// 判定顺序（2026-12-09 性能修复）：**先** [`Self::prefilter_req`]（`$document` 门＋
    /// 修饰符，都是廉价字符串/请求头比较），**后** [`Self::matches_url`]（可能是 1–5KB
    /// 负向前瞻，单次几十微秒）。旧顺序是"先跑正则、再被 `$domain` 否掉"：实测 8 并发下
    /// 每请求 9.068 条兜底命中，全部落在"域名根本不覆盖该请求"的规则上
    /// （`docs/PERF_RERUN.md` 候选 ②）。
    pub fn should_match_req(&self, req: &ReqInfo) -> bool {
        self.should_match_req_ctx(&ReqCtx::new(req))
    }

    /// [`Self::should_match_req`] 的上下文版（每请求构建一次 [`ReqCtx`]，所有规则复用）。
    pub fn should_match_req_ctx(&self, ctx: &ReqCtx<'_>) -> bool {
        self.prefilter_req_ctx(ctx) && self.matches_url(&ctx.req().url_without_port())
    }

    /// 请求侧**廉价必要判定**：返回 false ⇒ [`Self::should_match_req`] 必然 false。
    ///
    /// 必要性：`should_match_req = 文档门 ∧ matches_url ∧ modifiers_match_req`，
    /// 本方法只取其中两个合取项，所以提前丢弃规则不改变结果集（两个谓词都只读）。
    /// 规则存储层（[`crate::store::RuleStore::get_filtered`]）用它把判定提到正则求值之前。
    pub fn prefilter_req(&self, req: &ReqInfo) -> bool {
        self.prefilter_req_ctx(&ReqCtx::new(req))
    }

    /// 请求侧**廉价必要判定**（[`ReqCtx`] 版，热路径用它）。
    ///
    /// 与 [`Self::prefilter_req`] 判定完全等价；差别只是 `$domain` / `$third-party` /
    /// `$strict-party` / `$denyallow` 复用上下文里已解析好的主机与头，不再"每规则一次"
    /// header 查找 / `Url::parse` / 主机小写化（docs/RULES_AUDIT.md B2，实测 421 微秒/请求）。
    pub fn prefilter_req_ctx(&self, ctx: &ReqCtx<'_>) -> bool {
        self.document_gate_ok_ctx(ctx) && self.modifiers_match_req_ctx(ctx)
    }

    /// 文档门：带 `Sec-Fetch-User: ?1` 且 `Sec-Fetch-Dest: document` 的导航请求，
    /// 只有 `$document` / `$popup` / `$all` **或改写类规则**才放行
    /// （Go `ShouldMatchReqNavT`，rule.go:566-588＋`hasRewriteAction` :598-600）。
    /// 不带 `$document`/`$all` 的 `$popup` 规则只在 `Sec-Fetch-Dest == document` 时匹配
    /// （Go rule.go:582-585），子资源请求一律不匹配。
    fn document_gate_ok_ctx(&self, ctx: &ReqCtx<'_>) -> bool {
        if ctx.is_document_nav() {
            return self.is_document() || self.is_popup() || self.has_rewrite_action();
        }
        // Go rule.go:582：`Popup && !Document && !All && Dest != "document"` ⇒ 不匹配。
        if self.is_popup()
            && !self.is_document()
            && !self.is_all()
            && !ctx.dest_is_document()
        {
            return false;
        }
        true
    }

    /// 响应侧**廉价必要判定**：返回 false ⇒ [`Self::should_match_res_with_req`] 必然 false。
    ///
    /// 注意与请求侧的差异：响应侧 `$domain` 的语义是"referer 域或目标域任一命中"
    /// （见 `modifier/domain.rs::Domain::matches_res`），比请求侧宽松，因此这里只能复用
    /// `modifiers_match_res`，不能复用 [`Self::prefilter_req`]（更严格会误杀）。
    pub fn prefilter_res(&self, req: Option<&ReqInfo>, res: &ResInfo) -> bool {
        match req {
            Some(req) => self.prefilter_res_ctx(Some(&ReqCtx::new(req)), res),
            None => self.modifiers_match_res_ctx(None, res),
        }
    }

    /// 响应侧**廉价必要判定**（[`ReqCtx`] 版，热路径用它）：与 [`Self::prefilter_res`]
    /// 判定等价，请求相关的解析复用上下文。
    pub fn prefilter_res_ctx(&self, req: Option<&ReqCtx<'_>>, res: &ResInfo) -> bool {
        self.modifiers_match_res_ctx(req, res)
    }

    /// 契约形态：只有响应对象时只能判响应侧条件（无 URL、无请求头）。
    ///
    /// 惰性规则（`$popup`/`~popup`）恒 false，见 [`Self::is_inert`]。
    ///
    /// 差异: Go `ShouldMatchRes(res)` 也是纯响应侧（response_domain_test.go 的 B10
    /// 回归要求补上请求上下文）| 依据: rule.go:187-190 | 移除: 下游统一改用
    /// [`Rule::should_match_res_with_req`] 后可删。
    pub fn should_match_res(&self, res: &ResInfo) -> bool {
        self.modifiers_match_res_ctx(None, res)
    }

    /// 响应侧完整判定：URL + 条件（`And` 全中 / `Or` 任一）+ 响应。
    ///
    /// 顺序同请求侧：先 [`Self::prefilter_res`]（响应条件，廉价），再 `matches_url`。
    pub fn should_match_res_with_req(&self, req: Option<&ReqInfo>, res: &ResInfo) -> bool {
        match req {
            Some(req) => self.should_match_res_with_req_ctx(Some(&ReqCtx::new(req)), res),
            None => self.modifiers_match_res_ctx(None, res),
        }
    }

    /// [`Self::should_match_res_with_req`] 的上下文版（热路径用它）。
    pub fn should_match_res_with_req_ctx(
        &self,
        req: Option<&ReqCtx<'_>>,
        res: &ResInfo,
    ) -> bool {
        match req {
            Some(ctx) => {
                self.prefilter_res_ctx(Some(ctx), res)
                    && self.matches_url(&ctx.req().url_without_port())
            }
            None => self.modifiers_match_res_ctx(None, res),
        }
    }

    /// Go: `Rule.ModifiersMatchReq`（rule.go:166）。
    pub fn modifiers_match_req(&self, req: &ReqInfo) -> bool {
        self.modifiers_match_req_ctx(&ReqCtx::new(req))
    }

    /// [`Self::modifiers_match_req`] 的上下文版（热路径用它）。
    pub fn modifiers_match_req_ctx(&self, ctx: &ReqCtx<'_>) -> bool {
        // 惰性规则永不命中（`$popup` / `~popup`）。放在最前面短路：
        // `Rule::should_match_req` 与 `ExceptionRule::should_match_req`（同样调用
        // 本方法）都会得到 false，从而惰性例外规则不会取消任何主规则。
        if self.is_inert() {
            return false;
        }
        // 类型位掩码先判（上游 rule.go:279-303：`types().Matches(t) && conditions`）：
        // 零掩码不限类型；非零掩码与请求类型无交集 ⇒ 整条规则不命中。
        if !contenttype::mask_matches(self.content_types(), ctx.content_type()) {
            return false;
        }
        for condition in self.conditions_and() {
            if !condition.matches_req_ctx(ctx) {
                return false;
            }
        }
        true
    }

    /// Go: `Rule.ModifiersMatchRes`（rule.go:193）。
    pub fn modifiers_match_res(&self, req: Option<&ReqInfo>, res: &ResInfo) -> bool {
        match req {
            Some(req) => self.modifiers_match_res_ctx(Some(&ReqCtx::new(req)), res),
            None => self.modifiers_match_res_ctx(None, res),
        }
    }

    /// [`Self::modifiers_match_res`] 的上下文版（热路径用它）。
    pub fn modifiers_match_res_ctx(&self, req: Option<&ReqCtx<'_>>, res: &ResInfo) -> bool {
        // 同 `modifiers_match_req`：惰性规则永不命中。
        if self.is_inert() {
            return false;
        }
        // 响应侧类型判定（上游 contenttype.go:125-144）：请求给不出类型时看响应 MIME。
        if !contenttype::mask_matches(
            self.content_types(),
            contenttype::from_response(req.map(|ctx| ctx.req()), res),
        ) {
            return false;
        }
        for condition in self.conditions_and() {
            if !condition.matches_res_ctx(req, res) {
                return false;
            }
        }
        true
    }

    /// Go: `Rule.ShouldBlockReq`（rule.go:213）。
    pub fn should_block_req(&self) -> bool {
        self.actions().is_empty() && self.queries().is_empty()
    }

    /// 是否携带改写类动作（Go `Rule.hasRewriteAction`，rule.go:598-600）。
    ///
    /// Go 定义＝`len(ActionModifiers())>0 || len(QueryModifiers())>0`；文档门据此在
    /// 用户导航上放行 `$removeparam` 等改写规则（B7，rule.go:566-576）。
    ///
    /// 注意 `$redirect` 必须排除：Go 侧 `redirect` 是**未识别修饰符**（rule.go
    /// `ParseModifiers` 落到 `unknown modifier` 分支），带它的规则整条解析失败、
    /// 根本不在 Go 的规则集里；若把 Redirect 算作改写动作，纯 `$redirect` 规则会在
    /// 用户导航上放行并把请求改写成 `local.irbis.sh/noop.*`（对拍新增 81 条
    /// `redirect_go_none_rust_has`，2026-12-11 实测）。
    pub fn has_rewrite_action(&self) -> bool {
        !self.queries().is_empty()
            || self
                .actions()
                .iter()
                .any(|action| !matches!(action, Action::Redirect(_)))
    }

    /// Go: `Rule.ModifyReq`（rule.go:218）。
    pub fn modify_req(&self, req: &mut ReqInfo) -> bool {
        let mut modified = false;
        for action in self.actions() {
            if action.modify_req(req) {
                modified = true;
            }
        }
        modified
    }

    /// Go: `Rule.ModifyReqQuery`（rule.go:229）。
    ///
    /// `method` / `has_body` 透传给 `$removeparam` 的方法白名单判定
    /// （Go `RemoveParamEligible`，removeparam.go:80-96）。
    pub fn modify_req_query(&self, segments: &mut Vec<String>, method: &str, has_body: bool) -> bool {
        let mut modified = false;
        for m in self.queries() {
            if m.modify_query(segments, method, has_body) {
                modified = true;
            }
        }
        modified
    }

    /// Go: `Rule.ModifyRes`（rule.go:240）。
    pub fn modify_res(&self, req: &ReqInfo, res: &mut ResInfo) -> ZenResult<bool> {
        let mut modified = false;
        for action in self.actions() {
            if action.modify_res(Some(req), res) {
                modified = true;
            }
        }
        Ok(modified)
    }

    /// 静态重定向目标（契约 `redirect_target`）。正则形态需要请求 URL，
    /// 用 [`Rule::resolve_redirect`]。
    pub fn redirect_target(&self) -> Option<&str> {
        self.extras()
            .and_then(|extras| extras.redirect_static.as_deref())
    }

    /// 计算该规则对某请求的重定向目标（正则形态按请求 URL 替换）。
    pub fn resolve_redirect(&self, request_url: &str) -> Option<String> {
        let redirect = self.actions().iter().find_map(|a| a.redirect())?;
        redirect.target(Some(request_url))
    }

    pub fn has_redirect(&self) -> bool {
        self.actions().iter().any(|a| a.redirect().is_some())
    }

    /// 是否 `$badfilter` 规则。
    pub fn is_badfilter(&self) -> bool {
        self.meta & FLAG_BADFILTER != 0
    }

    /// 是否惰性规则（`$popup` / `~popup`）：解析成功但永不命中。
    ///
    /// 这类规则仍会进入规则存储（便于 `$badfilter` 按原文定位与诊断），但
    /// [`Rule::should_match_req`] / [`Rule::should_match_res`] 恒为 false。
    pub fn is_inert(&self) -> bool {
        self.meta & FLAG_INERT != 0
    }

    /// 是否带 `$document`。
    pub fn is_document(&self) -> bool {
        self.meta & FLAG_DOCUMENT != 0
    }

    /// 是否为 `$popup` 规则（只匹配顶层文档导航的拦截规则）。
    ///
    /// Go `Rule.Popup`（rule.go:36-42）：`$popup` 规则"带文档内容类型 + 特殊标记"，
    /// 只在 `Sec-Fetch-Dest == "document"` 时参与匹配（rule.go:578-585）；`$all` 也带
    /// 该位（rule.go:316-321）。
    pub fn is_popup(&self) -> bool {
        self.meta & FLAG_POPUP != 0
    }

    /// 是否带 `$all`（Go `Rule.All`）：对任何请求都匹配，且不受 popup-only 门槛限制。
    pub fn is_all(&self) -> bool {
        self.meta & FLAG_ALL != 0
    }

    /// 是否带 `$important`。
    pub fn is_important(&self) -> bool {
        self.meta & FLAG_IMPORTANT != 0
    }

    /// 是否 `@@` 例外规则。
    pub fn is_exception(&self) -> bool {
        self.meta & FLAG_EXCEPTION != 0
    }

    /// 本规则携带的元素隐藏例外位（只有 `@@` 例外规则会真正用它）。
    pub fn exemptions(&self) -> Exemption {
        let bits = (self.meta & EXEMPT_MASK) >> EXEMPT_SHIFT;
        Exemption {
            elemhide: bits & (1 << 0) != 0,
            generichide: bits & (1 << 1) != 0,
            specifichide: bits & (1 << 2) != 0,
            jsinject: bits & (1 << 3) != 0,
        }
    }

    /// 是否携带任何元素隐藏例外位。
    pub fn has_exemptions(&self) -> bool {
        self.meta & EXEMPT_MASK != 0
    }

    /// 把规则标成惰性（解析成功但永不命中）。
    ///
    /// 用于主规则带元素隐藏例外修饰符的写法（`||example.org^$jsinject`）：uBO/AdGuard
    /// 里这些修饰符只在 `@@` 例外上有意义，`NetworkRules::parse_rule` 因此把它按
    /// "解析成功、永不命中"处理（与本次改动前的行为一致），否则会退化成整站拦截。
    pub(crate) fn mark_inert(&mut self) {
        self.meta |= FLAG_INERT;
    }

    /// 例外规则归一化：把 `raw` 换成含 `@@` 的完整原文并把 `pattern` 起点后移。
    ///
    /// 2026-12-09 内存优化：`pattern` 不再单独存，改为 `raw` 的切片。例外规则先在
    /// `Rule::parse(inner)` 里按无 `@@` 的文本解析，这里再把完整原文放回去、偏移 +2。
    pub(crate) fn promote_to_exception(&mut self, full_raw: &str) {
        // 入口已在 `ExceptionRule::parse_with_filter_set` 按含 `@@` 的完整 raw 长度拒绝；
        // 这里再硬断言一次：直接调用方若绕过入口，也不能让超长 Owned len 置 ARENA_FLAG（UB）。
        assert!(
            check_owned_len(full_raw.len()).is_ok(),
            "promote_to_exception 收到超长完整原文：{} 字节（必须在 ExceptionRule 入口先拒绝）",
            full_raw.len()
        );
        let prefix_len = if full_raw.starts_with("@@") { 2 } else { 0 };
        debug_assert!(
            full_raw[prefix_len..].starts_with(self.pattern()),
            "例外规则原文必须以 pattern 为前缀：full_raw={full_raw:?} pattern={:?}",
            self.pattern()
        );
        let new_pattern_end = self.raw.pattern_end() + prefix_len as u32;
        // arena 规则：把完整原文（含 `@@`）也放进同一个 arena（装载期，arena 未冻结）；
        // arena 满/超长则退回自有分配，语义不变（见 `RawText` 注释）。
        let replaced = self.raw.arc().and_then(|arena| {
            if !RawText::fits_arena(full_raw.len(), new_pattern_end) {
                return None;
            }
            arena.put(full_raw).map(|text_ref| (arena, text_ref))
        });
        self.raw = match replaced {
            Some((arena, text_ref)) => RawText::arena(&arena, text_ref, new_pattern_end),
            None => RawText::owned_with_pattern_end(full_raw, new_pattern_end),
        };
        self.meta |= FLAG_EXCEPTION;
        // 例外形态的归一化文本带 `@@` 前缀（见 ExceptionRule::parse 的注释），
        // 所以部分禁用键必须在这里按新形态重算，否则与 badfilter 侧的键对不上。
        self.disable_key = self.compute_disable_key();
    }

    /// 原始规则文本（含 `$修饰符`；例外规则含 `@@`）。
    pub fn raw(&self) -> &str {
        self.raw.as_str()
    }

    /// 匹配模式（不含 `$修饰符`）：`raw` 的一段。
    pub fn pattern(&self) -> &str {
        let raw = self.raw.as_str();
        &raw[self.pattern_start()..self.raw.pattern_end() as usize]
    }

    /// `pattern` 在 `raw` 里的起点：`@@` 例外规则是 2，其余是 0。
    fn pattern_start(&self) -> usize {
        if self.is_exception() && self.raw.as_str().starts_with("@@") {
            2
        } else {
            0
        }
    }

    /// `raw` 里 `$` 之后的修饰符文本（无修饰符时 `None`）。
    fn modifier_slice(&self) -> Option<&str> {
        let end = self.raw.pattern_end() as usize;
        self.raw.as_str()[end..].strip_prefix('$')
    }

    /// 原文是否已搬进共享 [`TextArena`]（诊断/探针用；不参与语义）。
    ///
    /// 生产装载链上恒为 `true`（冻结后追加的 `@@` 例外与直建规则为 `false`）。
    pub fn raw_in_arena(&self) -> bool {
        self.raw.is_arena()
    }

    /// 把自有分配的原文搬进 `arena`（装载期"确认这条规则要留下"时调用一次）。
    ///
    /// 只在 `Box<str>` 形态上生效（已是 arena 形态则幂等返回）；arena 拒绝
    /// （超长/容量用尽）时保持自有分配，语义不变。
    pub(crate) fn arenaize(&mut self, arena: &Arc<TextArena>) {
        if self.raw.is_arena() {
            return;
        }
        let pattern_end = self.raw.pattern_end();
        let text_ref = {
            let text = self.raw.as_str();
            if !RawText::fits_arena(text.len(), pattern_end) {
                return;
            }
            arena.put(text)
        };
        if let Some(text_ref) = text_ref {
            // 先换形态、后释放旧 Box<str>（`self.raw` 赋值时旧值自动 drop）。
            self.raw = RawText::arena(arena, text_ref, pattern_end);
        }
    }

    /// 列表名（来源订阅），对应 Go `Rule.FilterName`。
    ///
    /// W3 后 `filter` 存的是来源集合 id，本方法返回集合里**第一个**列表名（兼容旧调用方）；
    /// 需要完整归属时用 [`Rule::filter_names`]。
    pub fn filter_name(&self) -> Option<&'static str> {
        let filter = self.filter_id();
        if filter == FILTER_NONE {
            return None;
        }
        with_source_set_pool(filter, |set| set.and_then(|s| s.names().next()))
    }

    /// W3：来源集合里的**第一个** `filter` id（装载期合并来源用；无来源时 `FILTER_NONE`）。
    pub fn first_filter_id(&self) -> u32 {
        let filter = self.filter_id();
        if filter == FILTER_NONE {
            return FILTER_NONE;
        }
        with_source_set_pool(
            filter,
            |set| set.and_then(|s| s.filter_ids().next()).unwrap_or(FILTER_NONE),
        )
    }

    /// W3（2026-12-10）：该规则命中的**全部来源列表名**（跨列表去重后可能有多个）。
    pub fn filter_names(&self) -> Vec<&'static str> {
        let filter = self.filter_id();
        if filter == FILTER_NONE {
            return Vec::new();
        }
        with_source_set_pool(
            filter,
            |set| match set {
                Some(s) => s.names().collect(),
                None => Vec::new(),
            },
        )
    }

    /// W3（2026-12-10）：该规则的来源集合里是否包含某个 `filter_id`（只读、不分配）。
    ///
    /// 用于装载期判断"这次合并是同列表重复还是跨列表折叠"，与 `filter_names()` 同源。
    pub fn has_source(&self, filter_id: u32) -> bool {
        let filter = self.filter_id();
        if filter == FILTER_NONE || filter_id == FILTER_NONE {
            return false;
        }
        with_source_set_pool(filter, |set| {
            set.is_some_and(|s| s.contains(filter_id))
        })
    }

    /// W3（2026-12-10）：该规则的**来源列表个数**（跨列表去重后 ≥1；`FILTER_NONE` = 0）。
    ///
    /// 与 [`Rule::filter_names`] 的区别：本方法只读位图计数、不分配 `Vec`，适合全量统计
    /// （探针 `crates/zen-filter/examples/crosslist_peak.rs` 用它算 `MAX_SOURCES`/`AVG_SOURCES`）。
    pub fn source_count(&self) -> usize {
        let filter = self.filter_id();
        if filter == FILTER_NONE {
            return 0;
        }
        with_source_set_pool(
            filter,
            |set| set.map_or(0, |s| s.len()),
        )
    }

    /// W3：复制一条规则并替换来源集合（`raw` 深拷贝；只在装载期合并来源时用）。
    pub fn with_source_set(&self, set_id: u32) -> Rule {
        let mut tail = self.tail.clone();
        let code = Self::encode_filter(set_id, &mut tail);
        Rule {
            raw: self.raw.clone(),
            disable_key: self.disable_key,
            meta: (self.meta & !FILTER_MASK) | (code << FILTER_SHIFT),
            tail,
        }
    }

    /// 把另一来源并入本规则的来源集合，返回新规则（装载期合并用，幂等）。
    pub fn with_extra_source(&self, filter_id: u32) -> Rule {
        let current = self.filter_id();
        let merged = intern_union(current, filter_id);
        if merged == current {
            return self.with_source_set(merged);
        }
        self.with_source_set(merged)
    }

    /// 装载期**原地**并入来源（跨列表去重折叠时用，幂等）。
    ///
    /// 与 [`Self::with_extra_source`] 语义相同，但只改 `filter` 字段：装载期折叠
    /// 1.86M 次时，`with_extra_source` 每次都要深拷贝 `raw` 并新建一条 `Rule`
    /// （实测占去重暂存段 533ms 的大头）。原地版本要求调用方持有唯一引用
    /// （`Arc::make_mut` 已保证），因此不改变任何可观察语义。
    pub(crate) fn merge_extra_source(&mut self, filter_id: u32) {
        let merged = intern_union(self.filter_id(), filter_id);
        self.set_filter(merged);
    }

    /// W3：去重键的文本形态（`规范化规则文本`：模式区折叠＋修饰符区原样）。
    ///
    /// 用作 `HashMap<String, _>` 的键（跨列表合并），与 [`Rule::same_dedup_key`] 同源：
    /// 折叠位为 0 时直接借用 `raw`，否则构造折叠后的字符串。
    pub fn dedup_key_text(&self) -> std::borrow::Cow<'_, str> {
        use std::borrow::Cow;
        let raw = self.raw.as_str();
        if self.meta & FLAG_KEY_FOLD == 0 {
            return Cow::Borrowed(raw);
        }
        let end = self.raw.pattern_end() as usize;
        let mut out = String::with_capacity(raw.len());
        out.push_str(&raw[..end].to_ascii_lowercase());
        out.push_str(&raw[end..]);
        Cow::Owned(out)
    }

    /// W3（2026-12-10）：跨列表同文本去重键的**相等判定**（`规范化规则文本 + 修饰符`）。
    ///
    /// 键**忽略来源列表**（`filter`），但**不忽略修饰符**；与 `PartialEq` 的区别：
    /// - `PartialEq`＝`raw` 全等且 `filter` 相等（2026-12-10 前的身份，阶段2 才会换成键）；
    /// - 本方法是"同文本跨列表可折叠"的判据，供阶段2 装载期合并来源集合使用。
    ///
    /// 规范化只允许**匹配语义等价**的变换（ABP/AdGuard 默认大小写不敏感）：
    /// 模式区按 ASCII 大小写折叠；修饰符区原样（`$replace` 等值大小写敏感）。
    /// 不可折叠的三种情形（见 [`FLAG_KEY_FOLD`]）：`$match-case`、`/正则/`、无大写 ASCII。
    pub fn same_dedup_key(&self, other: &Self) -> bool {
        let raw_a = self.raw.as_str();
        let raw_b = other.raw.as_str();
        let end_a = self.raw.pattern_end() as usize;
        let end_b = other.raw.pattern_end() as usize;
        if raw_a[end_a..] != raw_b[end_b..] {
            return false;
        }
        let fold = self.meta & FLAG_KEY_FOLD != 0 || other.meta & FLAG_KEY_FOLD != 0;
        if fold {
            raw_a[..end_a]
                .as_bytes()
                .eq_ignore_ascii_case(raw_b[..end_b].as_bytes())
        } else {
            raw_a[..end_a] == raw_b[..end_b]
        }
    }

    /// W3：去重键的哈希（与 [`Rule::same_dedup_key`] 严格一致）。
    ///
    /// 折叠规则与相等判定同源：折叠位置位时逐字节小写后再写入哈希；
    /// 两键相等 ⇒ 哈希相等（见 `tests/dedup_key_test.rs::hash_matches_key_equality`）。
    pub fn hash_dedup_key<H: std::hash::Hasher>(&self, state: &mut H) {
        let raw = self.raw.as_str();
        let end = self.raw.pattern_end() as usize;
        if self.meta & FLAG_KEY_FOLD != 0 {
            for b in raw[..end].bytes() {
                state.write_u8(b.to_ascii_lowercase());
            }
        } else {
            state.write(raw[..end].as_bytes());
        }
        state.write(raw[end..].as_bytes());
    }

    /// `/正则/` 形态的编译结果（其余规则返回 `None`）。
    fn regexp(&self) -> Option<&Regex> {
        self.extras()
            .and_then(|extras| extras.regex.as_deref())
            .and_then(|data| data.primary.as_ref())
    }

    /// `/正则/` 由 fancy-regex 兜底编译时的编译结果（2026-12-09 A 项；其余规则返回 `None`）。
    fn regexp_fallback(&self) -> Option<&fancy_regex::Regex> {
        self.extras()
            .and_then(|extras| extras.regex.as_deref())
            .and_then(|data| data.fallback.as_ref())
    }

    /// `/正则/` 规则的快速门控提示（2026-12-17；无法安全提取时为 `None`）。
    fn regexp_hints(&self) -> Option<&crate::regex_hints::RegexHints> {
        self.extras()
            .and_then(|extras| extras.regex.as_deref())
            .and_then(|data| data.hints.as_ref())
    }

    /// 该规则是否走了 `filter=regex_fallback` 兜底（日志/诊断用）。
    pub fn is_regex_fallback(&self) -> bool {
        self.meta & FLAG_REGEX_FALLBACK != 0
    }

    pub fn conditions_and(&self) -> &[Condition] {
        self.tail
            .as_deref()
            .map_or(&[][..], |tail| &tail.conditions_and)
    }

    /// 侧挂的少见字段（`None` ⇒ 无动作/查询修饰符/正则/静态重定向）。
    fn extras(&self) -> Option<&RuleExtras> {
        self.tail.as_deref().and_then(|tail| tail.extras.as_deref())
    }

    /// 内容类型掩码（上游 `Rule.types()`，rule.go:59-61）。
    ///
    /// 零掩码＝不限类型（匹配一切，含无类型位的 `Unknown` 流量）；非零掩码＝请求
    /// 类型位必须有交集（[`contenttype::mask_matches`]）。合成规则见 [`Rule::build`]。
    pub fn content_types(&self) -> u16 {
        ((self.meta & CT_MASK) >> CT_SHIFT) as u16
    }

    pub fn actions(&self) -> &[Action] {
        self.extras()
            .map_or(&[][..], |extras| extras.actions.as_slice())
    }

    pub fn queries(&self) -> &[QueryModifier] {
        self.extras()
            .map_or(&[][..], |extras| extras.queries.as_slice())
    }

    /// 上游对齐：`Rule.MayModifyReq`（zen-desktop a848b3d，#887）——请求侧候选闸门。
    ///
    /// 只看**规则自身的修饰符集合**能不能改动请求：不做 URL 匹配、不做 domain 匹配、
    /// 不分配。返回 `false` ⇒ 本规则对这条请求的 [`Self::modify_req`] /
    /// [`Self::modify_req_query`] / [`Self::should_block_req`] / [`Self::has_redirect`]
    /// 全部恒为"无改动"，可以在完整判定之前直接跳过。
    ///
    /// 判据与上游原式逐字一致（`len(ActionModifiers()) > 0 || len(QueryModifiers()) == 0`），
    /// 两个放行分支的理由：
    /// - 带动作修饰符 ⇒ 可能改头 / 重写 / 重定向，与 query 无关，必须放行；
    /// - 无 query 修饰符 ⇒ 可能是**拦截规则**（[`Self::should_block_req`] 要求 actions 与
    ///   queries **都为空**，裸模式规则正是这一类），跳过它会漏拦，所以整类放行。
    /// 只有"有 query 修饰符、无动作修饰符"时，才由 [`QueryModifier::may_modify`] 决定能否跳过。
    ///
    /// `raw_query` 必须是**调用 `finish_modify_req` 之前的原始 query**；`Some("")` 与
    /// `None` 等价（无 query 时 `$removeparam` 无从删起）。
    pub fn may_modify_req(&self, raw_query: Option<&str>) -> bool {
        if !self.actions().is_empty() || self.queries().is_empty() {
            return true;
        }
        let Some(raw) = raw_query.filter(|raw| !raw.is_empty()) else {
            return false;
        };
        self.queries()
            .iter()
            .any(|query| query.may_modify(raw.split('&')))
    }

    /// 该规则在**请求侧**是否可能产生任何可观察结果：拦截、请求头/查询改写或重定向。
    ///
    /// [`Self::may_modify_req`] 是上游 `MayModifyReq` 的保守闸门（带任何动作修饰符都放行）。
    /// 但动作修饰符里有一批只在**响应侧**生效：`$csp`/`$permissions`/`$replace`/
    /// `$remove-js-constant`/`$scramblejs`（各自 `modify_req` 恒返回 false，见
    /// `modifier/{csp,permissions,replace,removejsconstant,scramblejs}.rs`）与 `$jsonprune`
    /// （`modifier/mod.rs:255`）。它们的规则若留在请求候选集里，会在 `finish_modify_req`
    /// 中逐条空转；corpus-app11 实测 435 条候选/请求全部是通用 `$cookie=<name>` 规则
    /// （请求无 `Cookie` 头时 `Cookie::modify_req` 恒 false），另有若干纯响应动作规则。
    ///
    /// 本判定是**精确**的"不可能"过滤，逐动作复用其 `modify_req` 的前置条件：
    /// - `RemoveHeader`：仅请求侧且请求里存在该头才可能改动（[`RemoveHeader::may_modify_req`]）；
    /// - `Cookie`：`max_age == 0` 且请求有合法 `Cookie` 头才可能改动（[`Cookie::may_modify_req`]）；
    /// - `Redirect`：不改写 req，但产生重定向（`has_redirect`），保留；
    /// - 其余动作的 `modify_req` 恒 false。
    ///
    /// 返回 false 的规则在 `finish_modify_req` 中既不会拦截（`should_block_req` 要求动作与
    /// 查询均为空，而这里动作非空）、不会改写请求、不会重定向，也不进 `applied`；例外取消只
    /// 决定该规则自身是否执行，故提前剔除与保留全部候选时请求侧结果逐位相同。
    pub fn may_affect_request(&self, req: &ReqInfo) -> bool {
        let actions = self.actions();
        if actions.is_empty() {
            // 无动作：拦截规则（actions 与 queries 皆空）或仅带查询修饰符的规则，均保留。
            return true;
        }
        if !self.queries().is_empty() {
            return true;
        }
        actions.iter().any(|action| match action {
            Action::RemoveHeader(m) => m.may_modify_req(req),
            Action::Cookie(m) => m.may_modify_req(req),
            Action::Redirect(_) => true,
            Action::RemoveJsConstant(_)
            | Action::ScrambleJs(_)
            | Action::JsonPrune(_)
            | Action::Csp(_)
            | Action::Permissions(_)
            | Action::Replace(_) => false,
        })
    }

    /// 上游对齐：`rule.Rule.ModifyRes` 的 action 前置闸门（zen-desktop f655b88，#851）。
    ///
    /// 响应侧只有动作修饰符能改响应：[`Self::modify_res`] 只遍历 [`Self::actions`]。
    /// 返回 `false` ⇒ 该主规则对响应的改写结果恒为空，可以跳过完整判定。
    /// **例外规则不用它**：`@@` 例外必须能取消任意主规则（含纯 `$removeparam` 的）。
    pub fn may_modify_res(&self) -> bool {
        !self.actions().is_empty()
    }

    /// 2026-12-17 响应路径优化：除 `$cookie` / `$redirect`（响应侧 no-op）外，是否还有
    /// 其它响应动作。无 `Set-Cookie` 时纯 cookie 规则不可能改写响应（`Cookie::modify_res`
    /// 在合法 Set-Cookie 行为空时直接返回 false），响应候选可跳过恒评面里的纯 cookie 项。
    pub fn has_non_cookie_res_action(&self) -> bool {
        self.actions()
            .iter()
            .any(|action| !matches!(action, Action::Cookie(_) | Action::Redirect(_)))
    }

    /// 2026-12-17 响应路径优化（P1）：规则只有唯一动作且为 `$cookie` 时返回该动作，
    /// 供 `finish_modify_res` 走批量改写快路径；多动作/其它动作规则仍走原逐条路径。
    pub(crate) fn pure_cookie_action(&self) -> Option<&crate::modifier::Cookie> {
        let actions = self.actions();
        if actions.len() == 1 {
            if let Action::Cookie(cookie) = &actions[0] {
                return Some(cookie);
            }
        }
        None
    }

    /// 2026-12-13（YT 广告线）：本规则是否会改写**响应正文**。
    ///
    /// 只有四类动作算：`$jsonprune`（JSON 正文）、`$replace`（正文文本）、
    /// `$remove-js-constant` / `$scramblejs`（JS 正文）。头类动作（`$csp`、`$permissions`、
    /// `$removeheader`、`$cookie`）与 `$redirect` 不算——它们在响应头阶段即可完成，
    /// 不需要代理把正文读进内存。
    ///
    /// 用途：代理据此决定「非文档响应要不要整段缓冲」（`zen-net`
    /// `ZEN_BODY_BUFFER_POLICY=precise` 档）。该集合是**保守上界**：多返回 `true`
    /// 只会多缓冲一次正文，不会漏改写。
    pub fn may_rewrite_body(&self) -> bool {
        self.actions().iter().any(|action| {
            matches!(
                action,
                Action::JsonPrune(_)
                    | Action::Replace(_)
                    | Action::RemoveJsConstant(_)
                    | Action::ScrambleJs(_)
            )
        })
    }

    /// 原始修饰符文本（按 `raw` 现切；`badfilter` 归一化与诊断用）。
    pub fn modifier_texts(&self) -> Vec<&str> {
        match self.modifier_slice() {
            Some(text) => text.split(',').collect(),
            None => Vec::new(),
        }
    }

    /// 按"保留谓词"从 `raw` 重拼规则文本（`pattern$kept`，例外规则带 `@@`）。
    fn rebuild_text(&self, keep: impl Fn(&str) -> bool) -> String {
        let mut out = String::with_capacity(self.raw.as_str().len() + 2);
        if self.is_exception() {
            out.push_str("@@");
        }
        out.push_str(self.pattern());
        if let Some(modifier_text) = self.modifier_slice() {
            let kept: Vec<&str> = modifier_text.split(',').filter(|m| keep(m)).collect();
            if !kept.is_empty() {
                out.push('$');
                out.push_str(&kept.join(","));
            }
        }
        out
    }

    /// 去掉 `$badfilter` 修饰符后的规则文本（`$badfilter` 的匹配键）。
    pub fn text_without_badfilter(&self) -> String {
        self.rebuild_text(|m| m != "badfilter")
    }

    /// 去掉 `$domain`（及 `$badfilter`）后的规则文本（域级部分禁用 + 覆盖去重键）。
    pub fn text_without_domain(&self) -> String {
        self.rebuild_text(|m| {
            m != "badfilter" && crate::modifier::cut_modifier_name(m).0 != "domain"
        })
    }

    /// 该规则的 `$domain=` 修饰符（若有）。
    pub fn domain_condition(&self) -> Option<&Condition> {
        self.conditions_and()
            .iter()
            .find(|c| matches!(c, Condition::Domain(_)))
    }

    /// badfilter 域级部分禁用的查表键（装载期算好，见 [`Self::compute_disable_key`]）。
    pub fn disable_key(&self) -> u32 {
        self.disable_key
    }

    /// 重算 [`Self::disable_key`]：`text_without_domain()` 的**流式**指纹（FNV-1a 32，不分配）。
    ///
    /// 键与 [`Self::text_without_domain`] 同源：`@@` 形态位 + pattern + 去掉
    /// `$badfilter` / `$domain` 后的修饰符序列。它只是"定位候选"的哈希桶键、**不参与正确性**
    /// ——命中后仍回比 `text_without_domain()` 原文，32 位碰撞只会多一次字符串比较。
    ///
    /// 为什么要有它（docs/RULES_AUDIT.md B1/A4）：旧实现每次判定都要
    /// `text_without_badfilter()` + `text_without_domain()` 各拼一个 `String`（每候选两次
    /// 分配，实测 22MB/请求临时文本、644 微秒/请求）。改后请求期是一次 u32 查表。
    fn compute_disable_key(&self) -> u32 {
        let mut hash = fnv1a32(&[u8::from(self.is_exception())], 0x811c_9dc5);
        hash = fnv1a32(self.pattern().as_bytes(), hash);
        if let Some(modifier_text) = self.modifier_slice() {
            for modifier in modifier_text.split(',') {
                if modifier == "badfilter"
                    || crate::modifier::cut_modifier_name(modifier).0 == "domain"
                {
                    continue;
                }
                // 分隔符也入哈希，避免 `a,bc` 与 `ab,c` 拼成同一序列。
                hash = fnv1a32(&[b','], hash);
                hash = fnv1a32(modifier.as_bytes(), hash);
            }
        }
        hash
    }
}

/// FNV-1a 32 位（只用于 [`Rule::disable_key`] 的分布，不参与正确性判定）。
/// 1b-C（2026-12-16）：`pub(crate)` 供 `apply_badfilters` 的 badfilter 查表指纹复用（同一哈希族）。
pub(crate) fn fnv1a32(bytes: &[u8], seed: u32) -> u32 {
    let mut hash = seed;
    for &byte in bytes {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

// ---------------------------------------------------------------------------
// 单请求判定上下文（2026-12-10 B2：把"每规则一次"的请求解析提到"每请求一次"）
// ---------------------------------------------------------------------------

/// 单请求的廉价判定上下文。
///
/// 动机（docs/RULES_AUDIT.md B2/A3，实测 421 微秒/请求）：`$domain` / `$third-party` /
/// `$strict-party` / `$denyallow` 的 `matches_req` 每次调用都要做 `req.header(…)` 查找、
/// `to_ascii_lowercase()` 分配，有 Referer 时还要 `Url::parse`；而空模式（generic）规则有
/// 1,864 条且**不被 URL 过滤**，于是每请求把同样的解析重复上千次。
///
/// 这里的每个字段都是请求的**纯函数**（不随规则、不随时间变化），所以"每请求算一次再复用"
/// 与"每规则重算"结果完全等价；等价性由 `hit_set_tests` 的差分单测锚定。
pub struct ReqCtx<'a> {
    req: &'a ReqInfo,
    /// 请求内容类型位（`contenttype::Mask` 的类型位，`Unknown` = 0）。
    ///
    /// 每请求算一次，供所有规则的掩码判定复用（`$script` 等规则占语料大头）。
    content_type: u16,
    /// 导航文档请求：`Sec-Fetch-User: ?1` 且 `Sec-Fetch-Dest: document`。
    document_nav: bool,
    /// `Sec-Fetch-Dest`（原样；`$popup` 只认 "document"，见 Go rule.go:582-585）。
    dest: Option<&'a str>,
    /// `Sec-Fetch-Site`（已小写）。
    fetch_site: Option<String>,
    /// `Referer` 头（非空时原样切片）——`$domain` / `$strict-party` 只看这个头。
    referer_raw: Option<&'a str>,
    /// `Referer` 头解析出的主机（小写）；头存在但解析失败 ⇒ None。
    referer_header_host: Option<String>,
    /// `ReqInfo::referer_host()`：内部 referer 字段 → `Referer` 头 → `Origin` 头。
    any_referer_host: Option<String>,
    /// 目标主机（小写）。
    target_host: String,
}

impl<'a> ReqCtx<'a> {
    /// 为一次请求构建上下文（每次请求一次，之后所有规则共用）。
    pub fn new(req: &'a ReqInfo) -> Self {
        let document_nav = req.header("Sec-Fetch-User") == Some("?1")
            && req.header("Sec-Fetch-Dest") == Some("document");
        let dest = req.header("Sec-Fetch-Dest");
        let fetch_site = req
            .header("Sec-Fetch-Site")
            .map(|site| site.to_ascii_lowercase());
        let referer_raw = req.header("Referer").filter(|raw| !raw.is_empty());
        let referer_header_host = referer_raw.and_then(crate::modifier::domain::host_of);
        let any_referer_host = req.referer_host();
        let target_host = req.host().to_ascii_lowercase();
        Self {
            req,
            content_type: contenttype::from_request(req),
            document_nav,
            dest,
            fetch_site,
            referer_raw,
            referer_header_host,
            any_referer_host,
            target_host,
        }
    }

    /// 原始请求（`$method` / `$content-type` / `$header` 等仍直接读它）。
    pub fn req(&self) -> &'a ReqInfo {
        self.req
    }

    /// 请求内容类型位（`$script` 等规则的掩码判定用）。
    pub fn content_type(&self) -> u16 {
        self.content_type
    }

    /// 是否导航文档请求（`$document` 门用）。
    pub fn is_document_nav(&self) -> bool {
        self.document_nav
    }

    /// `Sec-Fetch-Dest == "document"`（`$popup` 门槛用；Go rule.go:582-585 不做大小写归一）。
    pub fn dest_is_document(&self) -> bool {
        self.dest == Some("document")
    }

    /// `Sec-Fetch-Site`（小写）。
    pub fn fetch_site(&self) -> Option<&str> {
        self.fetch_site.as_deref()
    }

    /// 是否有非空 `Referer` 头。
    pub fn has_referer_header(&self) -> bool {
        self.referer_raw.is_some()
    }

    /// `Referer` 头解析出的主机（小写）；无头或解析失败 ⇒ None。
    pub fn referer_header_host(&self) -> Option<&str> {
        self.referer_header_host.as_deref()
    }

    /// `ReqInfo::referer_host()` 的缓存（含 `Origin` 回退）。
    pub fn any_referer_host(&self) -> Option<&str> {
        self.any_referer_host.as_deref()
    }

    /// 目标主机（小写）。
    pub fn target_host(&self) -> &str {
        &self.target_host
    }

    /// `$domain` 请求侧语义的"文档主机"：有非空 Referer ⇒ 只用 Referer 主机
    /// （解析失败返回 `None` ⇒ 不匹配）；无 Referer ⇒ 目标主机。
    pub fn request_domain_host(&self) -> Option<&str> {
        if self.referer_raw.is_some() {
            self.referer_header_host()
        } else {
            Some(self.target_host())
        }
    }

    /// badfilter 域级部分禁用用的"文档域"：有 `referer_host()` 用它，否则目标主机。
    pub fn document_host(&self) -> &str {
        self.any_referer_host()
            .unwrap_or_else(|| self.target_host())
    }
}

/// 拼回"模式+修饰符"文本（`$` 只在有修饰符时出现，与 Go `splitModifierText` 一致）。
pub fn join_pattern_modifiers(pattern: &str, modifiers: &[&str]) -> String {
    if modifiers.is_empty() {
        pattern.to_string()
    } else {
        format!("{}${}", pattern, modifiers.join(","))
    }
}

/// 元素隐藏豁免位打包成 4 个 bit（`Rule::exempt_bits`）。
fn exemption_bits(exemptions: Exemption) -> u32 {
    ((exemptions.elemhide as u32)
        | ((exemptions.generichide as u32) << 1)
        | ((exemptions.specifichide as u32) << 2)
        | ((exemptions.jsinject as u32) << 3))
        << EXEMPT_SHIFT
}

/// `Rule` 的相等性以原文为键：树里 `Arc<Rule>` 去重需要 `Eq + Hash`，
/// 而 `Regex` 不实现它们，故手写（同文本规则视为同一条）。
impl PartialEq for Rule {
    fn eq(&self, other: &Self) -> bool {
        // W3（2026-12-10）：身份＝跨列表同文本去重键（`规范化规则文本 + 修饰符`），
        // **不再**包含来源列表——同文本跨列表规则视为同一条逻辑规则（来源进 `SourceSet`）。
        // 反例与语义边界见 `tests/dedup_key_test.rs` 与 `docs/W3_DEDUP.md` §2。
        self.same_dedup_key(other)
    }
}

impl Eq for Rule {}

impl Hash for Rule {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // 与 `PartialEq` 严格同源（折叠位共用 `FLAG_KEY_FOLD`）。
        self.hash_dedup_key(state);
    }
}

// ---------------------------------------------------------------------------
// adblock 模式匹配（与 zen_core::ruletree 的 token 语义保持一致）
// ---------------------------------------------------------------------------

/// 模式里的特殊 token。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Literal(u8),
    Wildcard,
    Separator,
}

/// 把模式切成 [`Tok`]（与 `zen_core::ruletree::tokenize` 同语义）。
fn tokenize_pattern(pattern: &str) -> Vec<Tok> {
    let bytes = pattern.as_bytes();
    let mut out: Vec<Tok> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'*' => {
                if out.last() != Some(&Tok::Wildcard) {
                    out.push(Tok::Wildcard);
                }
            }
            b'^' => out.push(Tok::Separator),
            b => out.push(Tok::Literal(b)),
        }
        i += 1;
    }
    out
}

/// `^` 视为分隔符的字符集合（`zen_core::ruletree::is_separator`）。
fn is_separator_byte(b: u8) -> bool {
    matches!(
        b,
        b'~' | b':'
            | b'/'
            | b'?'
            | b'#'
            | b'['
            | b']'
            | b'@'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
    )
}

/// 判断模式是否匹配 URL。
pub fn pattern_matches(pattern: &str, url: &str) -> bool {
    let url_bytes = url.as_bytes();

    // `||` 域锚：只在 host 起点或子域边界上尝试。
    if let Some(rest) = pattern.strip_prefix("||") {
        let (body, require_end) = match rest.strip_suffix('|') {
            Some(stripped) => (stripped, true),
            None => (rest, false),
        };
        let tokens = tokenize_pattern(body);
        let scheme_end = url.find("://").map(|i| i + 3).unwrap_or(0);
        let host_end = url[scheme_end..]
            .find(['/', '?'])
            .map(|i| i + scheme_end)
            .unwrap_or(url.len());

        // 起始位点用栈数组（host 的 `.` 数极少），避免每个候选一次 `vec!` 分配；
        // 超过 16 个点时回退堆（语义不变，仅极端长域名走慢路径）。
        let mut inline = [0usize; 16];
        inline[0] = scheme_end;
        let mut n = 1usize;
        let mut spill: Vec<usize> = Vec::new();
        for i in scheme_end + 1..host_end {
            if url_bytes.get(i) == Some(&b'.') {
                if n < inline.len() {
                    inline[n] = i + 1;
                    n += 1;
                } else {
                    spill.push(i + 1);
                }
            }
        }
        return inline[..n]
            .iter()
            .chain(spill.iter())
            .any(|&start| glob_match(&tokens, url_bytes, start, require_end));
    }

    // 首锚 `|`。
    if let Some(rest) = pattern.strip_prefix('|') {
        let (body, require_end) = match rest.strip_suffix('|') {
            Some(stripped) => (stripped, true),
            None => (rest, false),
        };
        let tokens = tokenize_pattern(body);
        return glob_match(&tokens, url_bytes, 0, require_end);
    }

    // 尾锚 `|`。
    let (body, require_end) = match pattern.strip_suffix('|') {
        Some(stripped) => (stripped, true),
        None => (pattern, false),
    };
    let tokens = tokenize_pattern(body);

    // 无通配/分隔符时退化为子串查找（快路径）。
    //
    // 2026-12-10 A8 修复：尾锚（`require_end`）**不能**用"首次出现的结束位置"判末尾——
    // 子串可能在 URL 中间先出现一次、再在末尾出现一次。旧写法 `url.find(body)` 只看首个
    // 位置，于是"以 body 结尾但 body 前面也出现过"的 URL 被判成不命中：最典型的是模式
    // `/|`（body=`/`）对 `https://a.com/`（`find` 命中 `://` 里的 `/`，位置不在末尾）。
    // 实测 53,089,920 对双向对拍里 121 对分叉、distinct 规则 1 条：树侧命中而这里拒绝
    // ⇒ 生产丢该条规则、比 Go 少拦（docs/RULES_AUDIT.md A8）。
    // `glob_match` 对无通配模式的语义是"从任意起点消费到末尾"，等价写法就是
    // `ends_with`（尾锚）/ `contains`（非尾锚），与 URL 中该子串出现的次数无关。
    if !body.contains('*') && !body.contains('^') {
        if body.is_empty() {
            return true;
        }
        return if require_end {
            url.ends_with(body)
        } else {
            url.contains(body)
        };
    }

    (0..=url_bytes.len()).any(|start| glob_match(&tokens, url_bytes, start, require_end))
}

/// 从 `start` 起按 token 做 glob 匹配。
///
/// 非尾锚模式（`require_end == false`）只要消费完全部 token 就算命中（子串语义）；
/// 尾锚模式要求同时消费到 URL 末尾。
fn glob_match(tokens: &[Tok], url: &[u8], start: usize, require_end: bool) -> bool {
    if start > url.len() {
        return false;
    }
    let mut ti = 0usize;
    let mut si = start;
    let mut star: Option<(usize, usize)> = None;

    while si < url.len() {
        if ti >= tokens.len() {
            // token 用完但 URL 还有字符：非尾锚 = 子串命中；尾锚 = 失败。
            return !require_end;
        }
        match tokens[ti] {
            Tok::Wildcard => {
                star = Some((ti, si));
                ti += 1;
                continue;
            }
            Tok::Separator => {
                if is_separator_byte(url[si]) {
                    ti += 1;
                    si += 1;
                    continue;
                }
            }
            Tok::Literal(b) => {
                if url[si] == b {
                    ti += 1;
                    si += 1;
                    continue;
                }
            }
        }

        match star {
            Some((sti, ssi)) => {
                ti = sti + 1;
                si = ssi + 1;
                star = Some((sti, ssi + 1));
            }
            None => return false,
        }
    }

    // URL 用完：剩余 token 只能是通配符，或一个可匹配"串尾"的分隔符。
    while ti < tokens.len() && tokens[ti] == Tok::Wildcard {
        ti += 1;
    }
    if ti < tokens.len() && tokens[ti] == Tok::Separator {
        ti += 1;
    }
    while ti < tokens.len() && tokens[ti] == Tok::Wildcard {
        ti += 1;
    }

    ti == tokens.len()
}

// ---------------------------------------------------------------------------
// 文本 arena（2026-12-12）：`RawText` 两种形态的等价性锚点
// ---------------------------------------------------------------------------

#[cfg(test)]
mod raw_text_tests {
    use super::*;

    #[test]
    fn raw_text_is_sixteen_bytes() {
        assert_eq!(std::mem::size_of::<RawText>(), 16, "RawText 必须与改前 Box<str> 同宽");
        // 2026-12-17 B1b：pattern_end 打包进 RawText.second、filter 进 meta bits25..31 后 40 → 32。
        assert_eq!(
            std::mem::size_of::<Rule>(),
            32,
            "Rule 必须是 32 字节（raw 16 + tail 8 + disable_key 4 + meta 4）"
        );
    }

    #[test]
    fn owned_and_arena_roundtrip_identical() {
        let texts = [
            "",
            "||ads.example^",
            "@@||whitelist.example^",
            "||中文域名.example^$third-party",
            "/^https?:\\/\\/ads\\.example\\/.*/$script",
        ];
        let arena = Arc::new(TextArena::new());
        for text in texts {
            let owned = RawText::owned(text);
            assert!(!owned.is_arena());
            assert_eq!(owned.as_str(), text, "自有点形态必须逐字节回读");

            let reference = arena.put(text).expect("短文本必须能进 arena");
            let in_arena = RawText::arena(&arena, reference, 0);
            assert!(in_arena.is_arena());
            assert_eq!(in_arena.as_str(), text, "arena 形态必须逐字节回读");
            assert_eq!(in_arena.as_str(), owned.as_str(), "两形态文本必须完全一致");

            // clone / drop 各走一遍（arena 形态＝引用计数，自有形态＝深拷贝）。
            let cloned_arena = in_arena.clone();
            let cloned_owned = owned.clone();
            assert_eq!(cloned_arena.as_str(), text);
            assert_eq!(cloned_owned.as_str(), text);
        }
    }

    #[test]
    fn arena_survives_original_handle_drop() {
        // 生命周期契约：规则自己持有 arena 强引用 ⇒ 库侧把 arena 句柄丢了也不悬垂。
        let arena = Arc::new(TextArena::new());
        let reference = arena.put("||keepalive.example^").expect("常规规则");
        let in_arena = RawText::arena(&arena, reference, 0);
        drop(arena);
        assert_eq!(in_arena.as_str(), "||keepalive.example^", "arena 必须由规则钉住");
    }

    #[test]
    fn arenaize_keeps_semantics() {
        let arena = Arc::new(TextArena::new());
        let mut rule = Rule::parse("||ads.example^$third-party,script", None).expect("合法规则");
        let raw_before = rule.raw().to_string();
        let pattern_before = rule.pattern().to_string();
        assert!(!rule.raw_in_arena(), "解析后是自有分配（公共 parse 语义不变）");
        rule.arenaize(&arena);
        assert!(rule.raw_in_arena(), "arenaize 之后必须走 arena");
        assert_eq!(rule.raw(), raw_before, "raw() 文本必须逐字节不变");
        assert_eq!(rule.pattern(), pattern_before, "pattern() 必须逐字节不变");
        assert_eq!(arena.stats().puts, 1, "只 put 一次");
    }

    #[test]
    fn arenaize_then_promote_to_exception_keeps_full_text() {
        // `@@` 例外：先 arenaize 再 promote（装载链顺序）——两形态混用必须都对。
        let arena = Arc::new(TextArena::new());
        let mut rule = Rule::parse("||ads.example^$third-party", None).expect("合法规则");
        rule.arenaize(&arena);
        assert!(rule.raw_in_arena());
        rule.promote_to_exception("@@||ads.example^$third-party");
        assert!(rule.raw_in_arena(), "promote 应复用同一 arena");
        assert!(rule.is_exception());
        assert_eq!(rule.raw(), "@@||ads.example^$third-party");
        assert_eq!(rule.pattern(), "||ads.example^", "pattern 起点要跳过 `@@`");
    }

    #[test]
    fn pattern_end_packing_roundtrip_and_fallback_boundaries() {
        let text = "||ads.example^$third-party,script";
        let pattern_end = "||ads.example^".len() as u32;
        let owned = RawText::owned_with_pattern_end(text, pattern_end);
        assert_eq!(owned.as_str(), text);
        assert_eq!(owned.len(), text.len());
        assert_eq!(owned.pattern_end(), pattern_end);
        let cloned = owned.clone();
        assert_eq!(cloned.as_str(), text);
        assert_eq!(cloned.pattern_end(), pattern_end);

        let arena = Arc::new(TextArena::new());
        let text_ref = arena.put(text).expect("短文本");
        let in_arena = RawText::arena(&arena, text_ref, pattern_end);
        assert!(in_arena.is_arena());
        assert_eq!(in_arena.as_str(), text);
        assert_eq!(in_arena.pattern_end(), pattern_end);
        let cloned_arena = in_arena.clone();
        assert_eq!(cloned_arena.as_str(), text);
        assert_eq!(cloned_arena.pattern_end(), pattern_end);

        assert!(RawText::fits_arena(0xFFFF, 0x7FFF));
        assert!(!RawText::fits_arena(0x1_0000, 0));
        assert!(!RawText::fits_arena(0, 0x8000));
        let arena2 = Arc::new(TextArena::new());
        // pattern_end 精确边界：32767 仍可进 arena；32768 必须回退 Owned。
        let pattern_of_len = |len: usize| {
            let prefix = "||example.com/";
            format!("{prefix}{}^$script", "a".repeat(len - prefix.len() - 1))
        };
        let p32767 = pattern_of_len(0x7FFF);
        let mut r = Rule::parse(&p32767, None).expect("pattern_end=32767 规则");
        assert_eq!(r.pattern().len(), 0x7FFF);
        r.arenaize(&arena2);
        assert!(r.raw_in_arena(), "pattern_end=32767 必须仍可进 arena");
        assert_eq!(r.raw(), p32767.as_str());
        let p32768 = pattern_of_len(0x8000);
        let mut r = Rule::parse(&p32768, None).expect("pattern_end=32768 规则");
        r.arenaize(&arena2);
        assert!(!r.raw_in_arena(), "pattern_end=32768 超出 15-bit 位域必须回退 Owned");
        assert_eq!(r.raw(), p32768.as_str());
        assert_eq!(r.pattern(), p32768.split('$').next().unwrap());
        // len 精确边界：65535 可进 arena；65536 必须回退 Owned。用 $domain 列表把 raw
        // 撑到边界而 pattern_end 保持很小（pattern 区只有 `||example.com^`）。
        let long_domain_rule = |target_len: usize| {
            let prefix = "||example.com^$domain=";
            let mut list = String::from("a.co");
            while prefix.len() + list.len() + 1 + "a.co".len() <= target_len {
                list.push('|');
                list.push_str("a.co");
            }
            list.push_str(&"a".repeat(target_len - prefix.len() - list.len()));
            let raw = format!("{prefix}{list}");
            assert_eq!(raw.len(), target_len);
            raw
        };
        let raw65535 = long_domain_rule(0xFFFF);
        let mut r = Rule::parse(&raw65535, None).expect("len=65535 规则");
        r.arenaize(&arena2);
        assert!(r.raw_in_arena(), "len=65535 且 pattern_end 小必须可进 arena");
        assert_eq!(r.raw().len(), 0xFFFF);
        assert_eq!(r.pattern(), "||example.com^");
        assert_eq!(r.conditions_and().len(), 1, "domain 条件不得丢失");
        let raw65536 = long_domain_rule(0x1_0000);
        let mut r = Rule::parse(&raw65536, None).expect("len=65536 规则");
        r.arenaize(&arena2);
        assert!(!r.raw_in_arena(), "len=65536 超出 16-bit len 位域必须回退 Owned");
        assert_eq!(r.raw().len(), 0x1_0000);
        assert_eq!(r.pattern(), "||example.com^");
        assert_eq!(r.conditions_and().len(), 1);
    }

    #[test]
    fn filter_code_roundtrip_and_spill_fallback() {
        for id in [0u32, 1, 28, 125, 126, 127, 200, u32::MAX] {
            let rule = Rule::parse_with_filter_set("||ads.example^$third-party", id).expect("合法规则");
            assert_eq!(rule.filter_id(), id, "filter id 必须无损往返：{id}");
            let round = rule.with_source_set(id);
            assert_eq!(round.filter_id(), id, "with_source_set 往返：{id}");
        }
        // 溢出槽只在该规则上分配；回到可编码范围后仅溢出用的 tail 应被清理。
        let spill = Rule::parse_with_filter_set("||ads.example^", 200).expect("合法规则");
        assert_eq!(spill.filter_id(), 200);
        assert!(spill.tail.is_some(), "溢出 id 必须分配 spill tail");
        let back = spill.with_source_set(5);
        assert_eq!(back.filter_id(), 5);
        assert!(back.tail.is_none(), "仅溢出用的 tail 回到普通 id 后应释放");
        let none = spill.with_source_set(FILTER_NONE);
        assert_eq!(none.filter_id(), FILTER_NONE);
        assert!(none.tail.is_none());
        // 带 conditions/extras 的规则在溢出槽往返时不丢语义字段。
        let mut rich =
            Rule::parse(
                "||ads.example^$third-party,script,removeparam=utm,domain=a.example",
                Some("list-a"),
            )
            .expect("合法规则");
        assert!(rich.tail.is_some(), "该规则有 conditions/extras");
        let spill_rich = rich.with_source_set(300);
        assert_eq!(spill_rich.filter_id(), 300);
        assert_eq!(spill_rich.raw(), rich.raw());
        assert_eq!(spill_rich.pattern(), rich.pattern());
        assert_eq!(spill_rich.conditions_and().len(), rich.conditions_and().len());
        assert!(spill_rich.extras().is_some());
        let same = rich.first_filter_id();
        rich.merge_extra_source(same);
        assert_eq!(rich.filter_id(), rich.filter_id());
    }

    #[test]
    fn one_mebibyte_rule_roundtrip_owned_fallback_and_clone() {
        // 1 MiB 级模式正文：Owned 的 len[30:0]/pattern_end[31:0] 必须无损往返，且不得进
        // arena（arena 形态 len 仅 16 bit）；clone/去重键/spill filter 都要保持语义。
        let prefix = "||example.com/";
        let pattern_len = 1_048_576usize;
        let pattern = format!("{prefix}{}^", "a".repeat(pattern_len - prefix.len() - 1));
        let raw = format!("{pattern}$third-party,script,removeparam=utm");
        assert!(raw.len() > 1_048_576);
        let rule = Rule::parse(&raw, Some("list-mib")).expect("1MiB 级规则应可解析");
        assert!(!rule.raw_in_arena(), "超 65535 的规则不进 arena");
        assert_eq!(rule.raw(), raw.as_str());
        assert_eq!(rule.raw().len(), raw.len());
        assert_eq!(rule.pattern().len(), pattern_len);
        assert_eq!(rule.pattern(), pattern.as_str());
        assert_eq!(rule.filter_name(), Some("list-mib"));
        assert_eq!(rule.conditions_and().len(), 1, "$third-party 条件保留");
        assert!(rule.extras().is_some(), "removeparam 查询修饰符保留");
        assert_ne!(rule.content_types(), 0, "$script 内容类型保留");

        let arena = Arc::new(TextArena::new());
        let mut rule2 = rule.clone();
        rule2.arenaize(&arena);
        assert!(!rule2.raw_in_arena(), "1MiB 规则 arenaize 后仍是 Owned");
        assert_eq!(arena.stats().puts, 0, "arena 不接收该规则");
        assert_eq!(rule2.raw(), raw.as_str());
        assert_eq!(rule2.pattern(), pattern.as_str());
        assert_eq!(rule2.filter_name(), Some("list-mib"));

        // 去重键/哈希对长 pattern 仍与短路径同口径。
        assert_eq!(rule2.dedup_key_text().as_ref(), raw.as_str());
        assert!(rule.same_dedup_key(&rule2));
        let mut h1 = std::collections::hash_map::DefaultHasher::new();
        let mut h2 = std::collections::hash_map::DefaultHasher::new();
        rule.hash_dedup_key(&mut h1);
        rule2.hash_dedup_key(&mut h2);
        assert_eq!(h1.finish(), h2.finish());

        // 溢出槽与超长原文共存：tail 已存在时复用并写 spill_filter，不丢条件/动作。
        let spill = rule.with_source_set(200);
        assert_eq!(spill.filter_id(), 200);
        assert_eq!(spill.raw(), raw.as_str());
        assert_eq!(spill.pattern(), pattern.as_str());
        assert_eq!(spill.conditions_and().len(), 1);
        assert!(spill.extras().is_some());
    }

    #[test]
    fn multi_round_reload_filter_spill_and_identity() {
        // 多轮装载（每轮新建 NetworkRules + 独立 dedup 发布）：每轮 40 个单列表 + 10 个
        // 列表共享同一条规则。来源集合池全局单调递增，4 轮后 filter id 必然越过 125，
        // 从而实跑 spill 槽；重载后 raw/pattern/来源集合（含多来源合并）必须保持不变。
        use crate::NetworkRules;
        let mut saw_spill = false;
        for round in 0..4usize {
            let net = NetworkRules::new();
            let mut expected: Vec<(String, String, String)> = Vec::new();
            for list in 0..40usize {
                let list_name = format!("layout32b-r{round}-l{list}");
                let pattern = format!("||r{round}-l{list}.example^");
                let raw = format!("{pattern}$third-party,script");
                let is_exception = net.parse_rule(&raw, Some(&list_name)).expect("合法规则");
                assert!(!is_exception);
                expected.push((raw, pattern, list_name));
            }
            let shared_raw = format!("||shared-r{round}.example^$third-party");
            for list in 0..10usize {
                let list_name = format!("layout32b-r{round}-shared-{list}");
                net.parse_rule(&shared_raw, Some(&list_name)).expect("共享规则");
            }
            net.compact();
            let _ = net.apply_badfilters();
            let _removed = net.dedup();
            assert_eq!(net.primary_rules().len(), 41, "round {round}: 40 单规则 + 1 条合并后的共享规则");

            for (raw, pattern, list_name) in &expected {
                let rule = net
                    .find_rule(raw)
                    .unwrap_or_else(|| panic!("round {round} 回读不到 {raw}"));
                assert_eq!(rule.raw(), raw.as_str());
                assert_eq!(rule.pattern(), pattern.as_str());
                assert_eq!(rule.filter_name(), Some(list_name.as_str()), "round {round} 来源归属");
                assert!(rule.raw_in_arena(), "round {round}: 常规长度规则应进 arena");
                assert_eq!(rule.conditions_and().len(), 1);
                assert_ne!(rule.content_types(), 0, "$script 内容类型保留");
                let id = rule.filter_id();
                let tail = rule.tail.as_deref().expect("该规则带 conditions/extras，必有 tail");
                if id >= 126 {
                    assert_eq!(tail.spill_filter, id, "spill 槽必须与 filter_id 一致");
                    saw_spill = true;
                } else {
                    assert_eq!(tail.spill_filter, 0, "非溢出规则 spill 槽必须清零");
                }
            }
            let shared = net.find_rule(&shared_raw).expect("共享规则应被合并保留");
            assert_eq!(shared.source_count(), 10, "round {round}: 10 个列表应合并为 10 个来源");
            assert_eq!(shared.filter_names().len(), 10);
            assert!(
                shared.filter_names().iter().all(|n| n.starts_with(&format!("layout32b-r{round}-shared-"))),
                "round {round}: 来源列表名必须全部保留"
            );
            let shared_id = shared.filter_id();
            if shared_id >= 126 {
                saw_spill = true;
                assert_eq!(shared.tail.as_deref().map(|t| t.spill_filter), Some(shared_id));
            }
        }
        assert!(saw_spill, "4 轮共 200 个来源集合后必须至少出现一次 filter id >= 126 的 spill");
    }

    /// R1（S4 复验 2026-12-17 发现）：`@@` 例外规则先在 `ExceptionRule` 里去掉 `@@`
    /// 再调 `Rule::build`，长度门只看内层；补回 `@@` 后完整原文可比内层多 2 字节，
    /// 若内层恰在 `OWNED_LEN_MAX` 附近，`full_raw.len()` 会是 `2^31` 或 `2^31+1`，
    /// 使 `len << 32` 置 bit63（ARENA_FLAG）→ `is_arena()` 误判 → UB。
    /// 这里验证长度门的边界算术与 `@@` 场景的溢出位；完整 2 GiB 字符串不实际分配。
    #[test]
    fn owned_len_guard_covers_exception_full_raw_overflow() {
        assert_eq!(OWNED_LEN_MAX, (1usize << 31) - 1);
        assert!(check_owned_len(0).is_ok());
        assert!(check_owned_len(OWNED_LEN_MAX - 2).is_ok());
        assert!(check_owned_len(OWNED_LEN_MAX).is_ok());
        let over_one = check_owned_len(OWNED_LEN_MAX + 1).expect_err("2^31 必须被长度门拒绝");
        assert!(over_one.contains("超过 32B Rule 布局上限"), "错误文案：{over_one}");
        let over_two = check_owned_len(OWNED_LEN_MAX + 2).expect_err("2^31+1 必须被长度门拒绝");
        assert!(over_two.contains(&format!("{} 字节", OWNED_LEN_MAX + 2)));
        // 若绕过长度门：内层取 OWNED_LEN_MAX-1 时，补回 `@@` 后完整原文 = OWNED_LEN_MAX+1；
        // 它的 Owned 编码 len<<32 恰会置 bit63 → is_arena() 为真。这证明入口必须按完整 raw
        // （含 `@@`）判长，而不是只判内层。
        let inner_at_limit = OWNED_LEN_MAX - 1;
        let full_after_promote = inner_at_limit + 2;
        assert!(check_owned_len(inner_at_limit).is_ok());
        assert!(check_owned_len(full_after_promote).is_err());
        assert_ne!((full_after_promote << 32) & ARENA_FLAG, 0);
        assert_eq!((OWNED_LEN_MAX << 32) & ARENA_FLAG, 0);
    }
}

// ---------------------------------------------------------------------------
// 判定顺序与"廉价必要条件"不变量（2026-12-09 性能回归修复的单测锚点）
// ---------------------------------------------------------------------------

#[cfg(test)]
mod perf_order_tests {
    use super::*;

    /// 兜底正则规则：负向前瞻让 `regex` 编译失败 → 走 fancy-regex；`$domain` 指向与
    /// 负载 URL 无关的域（复现"先跑正则、再被 domain 否掉"的回归形态）。
    const FALLBACK_RULE: &str = "/^(?!.*(no-such-rule)).*$/$domain=example.com";

    fn fallback_rule() -> Rule {
        // 兜底开关是进程级配置：显式打开，避免依赖本机 config.json。
        crate::regex_fallback::set_override(Some(true));
        let rule = Rule::parse(FALLBACK_RULE, None).expect("兜底正则应能编译");
        assert!(rule.is_regex_fallback(), "该规则必须走 fancy-regex 兜底");
        rule
    }

    /// 验收项 ②（单规则形态）：域名不覆盖时 `should_match_req` 不得进入正则求值。
    #[test]
    fn should_match_req_checks_modifiers_before_regex() {
        let _guard = crate::regex_fallback::eval_assert_lock();
        let rule = fallback_rule();

        let outside = ReqInfo::get("http://127.0.0.1/ad/x.js");
        let before = crate::regex_fallback::evals();
        assert!(!rule.should_match_req(&outside), "domain 不覆盖 ⇒ 不命中");
        assert_eq!(
            crate::regex_fallback::evals(),
            before,
            "domain 不覆盖时必须被廉价判定提前否掉，不得进入正则求值"
        );

        // 反向方向：domain 覆盖时仍然命中（换顺序不改变结果）。
        let inside = ReqInfo::get("http://example.com/ad/x.js");
        assert!(rule.should_match_req(&inside), "domain 覆盖 ⇒ 仍应命中");
        assert_eq!(
            crate::regex_fallback::evals(),
            before + 1,
            "domain 覆盖时正好求值一次"
        );

        crate::regex_fallback::set_override(None);
    }

    /// `prefilter_req` 必须是 `should_match_req` 的必要条件（顺序化的正确性前提）。
    #[test]
    fn prefilter_is_necessary_condition_of_should_match_req() {
        // 与断言 `evals()` 增量的用例共用串行锁：本用例会真的跑兜底正则。
        let _guard = crate::regex_fallback::eval_assert_lock();
        crate::regex_fallback::set_override(Some(true));
        let texts = [
            FALLBACK_RULE,
            "||example.com^$third-party",
            "||example.com^$document",
            "/^(?!.*(x)).*$/$script",
        ];
        let urls = [
            "http://127.0.0.1/a.js",
            "http://example.com/a.js",
            "https://example.com/nav/page",
        ];
        for text in texts {
            let rule = Rule::parse(text, None).expect("规则应能解析");
            for url in urls {
                let req = ReqInfo::get(url);
                if rule.should_match_req(&req) {
                    assert!(
                        rule.prefilter_req(&req),
                        "{text} 命中 {url} 但未通过 prefilter（违反必要条件，会误杀）"
                    );
                }
            }
        }
        crate::regex_fallback::set_override(None);
    }

    // ===== A8：尾锚快路径 vs 通用 glob 路径（docs/RULES_AUDIT.md A8）=====

    /// 通用实现（A8 之前的路径）：保留"锚点 → token → `glob_match`"三步，但**不**走
    /// 无通配模式的子串快路径。作为 A8 对拍基准（与 `pattern_matches` 的锚点语义逐行一致）。
    fn generic_pattern_matches(pattern: &str, url: &str) -> bool {
        let url_bytes = url.as_bytes();

        if let Some(rest) = pattern.strip_prefix("||") {
            let (body, require_end) = match rest.strip_suffix('|') {
                Some(stripped) => (stripped, true),
                None => (rest, false),
            };
            let tokens = tokenize_pattern(body);
            let scheme_end = url.find("://").map(|i| i + 3).unwrap_or(0);
            let host_end = url[scheme_end..]
                .find(['/', '?'])
                .map(|i| i + scheme_end)
                .unwrap_or(url.len());
            let mut positions = vec![scheme_end];
            for i in scheme_end + 1..host_end {
                if url_bytes.get(i) == Some(&b'.') {
                    positions.push(i + 1);
                }
            }
            return positions
                .into_iter()
                .any(|start| glob_match(&tokens, url_bytes, start, require_end));
        }

        if let Some(rest) = pattern.strip_prefix('|') {
            let (body, require_end) = match rest.strip_suffix('|') {
                Some(stripped) => (stripped, true),
                None => (rest, false),
            };
            let tokens = tokenize_pattern(body);
            return glob_match(&tokens, url_bytes, 0, require_end);
        }

        let (body, require_end) = match pattern.strip_suffix('|') {
            Some(stripped) => (stripped, true),
            None => (pattern, false),
        };
        let tokens = tokenize_pattern(body);
        (0..=url_bytes.len()).any(|start| glob_match(&tokens, url_bytes, start, require_end))
    }

    /// 尾锚快路径必须与通用 `glob_match` 逐对一致。
    ///
    /// A8 事故就是这两条路径在"以斜杠结尾的 URL"上分叉：`/|` 旧快路径用
    /// `url.find(body)` 首次出现位置判尾，对 `https://putlocker.best/` 返回 false，
    /// 因而比 Go 少拦 1 条规则（全量对拍 53,089,920 对里 121 对分叉、distinct 1 条）。
    #[test]
    fn tail_anchor_fast_path_agrees_with_full_glob() {
        let patterns = [
            "/|",
            "ad.js|",
            "||example.com/|",
            "example.com/path/|",
            "|https://example.com/|",
            "tracker",
            "||example.com^",
            "|https://example.com/a|",
        ];
        let urls = [
            "https://putlocker.best/",
            "https://putlocker.best/x",
            "http://example.com/ad.js",
            "http://example.com/ad.js?x=1",
            "https://example.com/",
            "https://example.com/path/",
            "https://example.com/path/x",
            "https://example.com/nav/page",
            "https://other.test/",
            "https://other.test/tracker",
        ];
        for pattern in patterns {
            for url in urls {
                assert_eq!(
                    pattern_matches(pattern, url),
                    generic_pattern_matches(pattern, url),
                    "快路径与通用 glob 分叉：pattern={pattern} url={url}"
                );
            }
        }
    }

    /// A8 回归锚点：`/|` 对"以斜杠结尾的 URL"必须命中（这是原先比 Go 少拦的那 1 条）。
    #[test]
    fn tail_anchor_matches_url_ending_with_slash() {
        assert!(
            pattern_matches("/|", "https://putlocker.best/"),
            "尾锚 /| 必须命中以斜杠结尾的 URL（A8）"
        );
        assert!(
            !pattern_matches("/|", "https://putlocker.best/x"),
            "尾锚 /| 不得命中不以斜杠结尾的 URL"
        );
        assert_eq!(
            pattern_matches("/|", "https://putlocker.best/"),
            generic_pattern_matches("/|", "https://putlocker.best/"),
            "两条路径必须同判"
        );
    }

    // ===== B1：badfilter 指纹与整条/域级禁用的文本口径一致 =====

    /// 规则与其 `$badfilter` 版本的指纹必须相等，否则域级部分禁用永远不命中
    /// （`apply_badfilters` 按 badfilter 规则的指纹登记、请求期按候选规则的指纹查表）。
    #[test]
    fn badfilter_key_matches_its_target() {
        let pairs = [
            (
                "||ads.example.com^$third-party,domain=site.test",
                "||ads.example.com^$third-party,badfilter,domain=site.test",
            ),
            (
                "||ads.example.com^$script,domain=a.test|b.test",
                "||ads.example.com^$badfilter,script,domain=a.test|b.test",
            ),
            (
                "@@||ads.example.com^$script,domain=a.test",
                "@@||ads.example.com^$script,badfilter,domain=a.test",
            ),
        ];
        for (target, bad) in pairs {
            let target_rule = Rule::parse(target, None).expect("目标规则应能解析");
            let bad_rule = Rule::parse(bad, None).expect("badfilter 规则应能解析");
            assert!(bad_rule.is_badfilter(), "{bad} 必须被识别为 badfilter");
            assert_eq!(
                bad_rule.disable_key(),
                target_rule.disable_key(),
                "{bad} 的指纹必须等于 {target}（否则域级部分禁用失效）"
            );
            // 指纹只是索引：真正判定仍回比归一化文本，二者口径必须一致。
            assert_eq!(
                bad_rule.text_without_badfilter(),
                target_rule.text_without_badfilter(),
                "{bad} 的 text_without_badfilter 必须等于 {target}"
            );
            assert_eq!(
                bad_rule.text_without_domain(),
                target_rule.text_without_domain(),
                "{bad} 的 text_without_domain 必须等于 {target}"
            );
        }

        // 不同规则的指纹不应相同（这里顺带锚定两条明显不同的规则）。
        let a = Rule::parse("||ads.example.com^$third-party", None).expect("规则应能解析");
        let b = Rule::parse("||track.example.com^$third-party", None).expect("规则应能解析");
        assert_ne!(a.disable_key(), b.disable_key());
    }

    // ===== B2：ReqCtx 版判定与直判版逐对一致（命中集合差分必须为 0）=====

    /// `ReqCtx` 版判定必须与"每规则用 `ReqInfo` 直判"的旧口径逐对一致。
    ///
    /// 覆盖面：`$domain` / `$third-party` / `$strict-third-party` / `$denyallow` /
    /// `$document` / `$xmlhttprequest` 六类条件 × 有无 Referer × Referer 主机是否同站 ×
    /// Sec-Fetch-Site 五种取值 × 是否文档导航。
    #[test]
    fn req_ctx_methods_agree_with_direct_req_methods() {
        let texts = [
            "||ads.example.com^$domain=example.com",
            "||ads.example.com^$third-party",
            "||ads.example.com^$third-party,domain=example.com",
            "||ads.example.com^$strict-third-party",
            "||ads.example.com^$denyallow=cdn.example.org",
            "||ads.example.com^$document",
            "||ads.example.com^$xmlhttprequest",
        ];
        let urls = [
            "https://ads.example.com/ad.js",
            "https://other.test/ad.js",
        ];
        let referers = [
            None,
            Some("https://example.com/page"),
            Some("https://example.com/"),
            Some("https://other.test/x"),
            Some("not a url"),
        ];
        let fetch_sites = [
            None,
            Some("cross-site"),
            Some("same-origin"),
            Some("same-site"),
            Some("none"),
        ];
        let document_navs = [false, true];

        for text in texts {
            let rule = Rule::parse(text, None).expect("规则应能解析");
            for url in urls {
                for referer in referers {
                    for site in fetch_sites {
                        for document_nav in document_navs {
                            let mut req = ReqInfo::get(url);
                            if let Some(referer) = referer {
                                req.set_header("Referer", referer);
                            }
                            if let Some(site) = site {
                                req.set_header("Sec-Fetch-Site", site);
                            }
                            if document_nav {
                                req.set_header("Sec-Fetch-Dest", "document");
                                req.set_header("Sec-Fetch-User", "?1");
                            }
                            let ctx = ReqCtx::new(&req);
                            let key = format!(
                                "text={text} url={url} referer={referer:?} site={site:?} doc={document_nav}"
                            );
                            assert_eq!(
                                rule.should_match_req(&req),
                                rule.should_match_req_ctx(&ctx),
                                "should_match_req 差分：{key}"
                            );
                            assert_eq!(
                                rule.prefilter_req(&req),
                                rule.prefilter_req_ctx(&ctx),
                                "prefilter_req 差分：{key}"
                            );
                            assert_eq!(
                                rule.modifiers_match_req(&req),
                                rule.modifiers_match_req_ctx(&ctx),
                                "modifiers_match_req 差分：{key}"
                            );

                            // 响应侧：三种内容类型下与 `$domain` / `$content-type` 相关判定。
                            for content_type in [
                                "text/html",
                                "application/javascript",
                                "application/json",
                            ] {
                                let mut res = ResInfo::new(200);
                                res.set_header("Content-Type", content_type);
                                assert_eq!(
                                    rule.should_match_res_with_req(Some(&req), &res),
                                    rule.should_match_res_with_req_ctx(Some(&ctx), &res),
                                    "should_match_res_with_req 差分：{key} ct={content_type}"
                                );
                                assert_eq!(
                                    rule.prefilter_res(Some(&req), &res),
                                    rule.prefilter_res_ctx(Some(&ctx), &res),
                                    "prefilter_res 差分：{key} ct={content_type}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// 闸门 `may_modify_req`（上游 a848b3d 对齐）：只读规则自身修饰符集合，不做 URL /
    /// domain 匹配、不分配；判假必须对应"确实什么都改不了"。
    #[test]
    fn may_modify_req_only_considers_own_modifiers() {
        let block = Rule::parse("||ads.test^", None).expect("裸模式规则");
        assert!(
            block.may_modify_req(None),
            "裸模式规则是拦截规则（actions 与 queries 都空），必须放行"
        );
        assert!(block.may_modify_req(Some("a=1")));
        assert!(!block.may_modify_res(), "无动作的主规则不参与响应改写");

        let important = Rule::parse("||ads.test^$important", None).expect("$important 规则");
        assert!(
            important.may_modify_req(None),
            "$important 是 flag 不是 action、queries 为空 ⇒ 仍可能是拦截规则，必须放行"
        );

        let removeparam = Rule::parse("*$removeparam=a", None).expect("$removeparam 规则");
        assert!(removeparam.may_modify_req(Some("a=1")), "命中参数名 ⇒ 可能改动");
        assert!(!removeparam.may_modify_req(Some("b=2")), "无此参数 ⇒ 确定不改");
        assert!(!removeparam.may_modify_req(Some("")), "空 query ⇒ 无从删起");
        assert!(!removeparam.may_modify_req(None));
        assert!(!removeparam.may_modify_res());

        let bare = Rule::parse("*$removeparam", None).expect("裸 $removeparam");
        assert!(
            bare.may_modify_req(Some("b=2")),
            "裸 removeparam 删全部 ⇒ 有 query 就可能改"
        );
        assert!(!bare.may_modify_req(Some("")));

        let action = Rule::parse("||ads.test^$removeheader=x-a", None).expect("动作规则");
        assert!(action.may_modify_req(None), "动作修饰符不依赖 query");
        assert!(action.may_modify_res(), "有动作 ⇒ 响应侧放行");
    }
}
