//! 主机名模式匹配：元素隐藏/scriptlet 规则按域名检索。
//!
//! Go 侧来源：`internal/hostmatch/hostmatcher.go`（通用规则 + 例外合并）与
//! `internal/hostmatch/triestore.go`（按 `.` 分段的前缀树、`*` 通配）。
//!
//! # 与 Go 的差异
//!
//! * Go 用分段 trie 存储；这里保留“模式段向量 + 递归段匹配”的条目表，并另建
//!   **完整标签后缀哈希索引**剪枝候选（2026-12-17）：语义对齐 Go 的反向段 trie
//!   （按 TLD 向下、共享后缀前缀），但不复制模式段；候选最终仍由
//!   [`PatternEntry::matches`] 逐条复验。为了不让一条恶意规则（大量 `*`）把匹配
//!   拖成指数级，匹配过程带步数预算（[`MATCH_STEP_BUDGET`]），超预算按“不匹配”
//!   处理并只影响该条规则。
//! * 主机名与模式统一转小写：DNS 主机名大小写不敏感，而 Go 的 matcher 原样比较
//!   （`triestore.go:64-83`），过滤列表里偶见大写域名时会漏配。这是修正而非照抄。
//! * 空模式（`##selector` 的前缀）对应 Go 的 `generic`/`genericExceptions` 两个列表
//!   （`hostmatcher.go:36-43`、`69-75`），逐条规则生效、仍然可被例外规则抵消。
//!
//! # 规则语法
//!
//! * `example.com,foo.com##.ad`：逗号分隔多个模式；
//! * `~example.com##.ad`：**排除**该域（Go `hostmatcher.go:50-58` 把它登记进例外表）；
//! * `*.example.com`：显式子域通配；
//! * `example.com`：登记一条 `example.com` 条目并置 `wildcard` 标志，匹配时等价于
//!   Go 的 `example.com` + `*.example.com` 两条（`hostmatcher.go:60-64`）。
//!
//! # 内存形态（2026-12-12；2026-12-17 索引）
//!
//! 旧实现给每个模式**再插一条** `*.pattern` 条目并克隆一份数据（Go 的 trie 是共享
//! 节点，Rust 侧成了两份存储）。同语料（52.4MB / 86.5 万条）实测注入器堆 60.2MiB，
//! 其中通配副本使条目 / 段 / 数据文本各翻倍。现在改为单条目 + `wildcard` 标志，
//! `data` 用 `Arc<T>` 在同规则多模式间共享，匹配期用
//! [`segments_match_leading_wildcard`] 复现旧语义（等价性对拍见 `tests` 模块）。
//! 2026-12-17 再加懒建后缀哈希索引：只存 `u32` 条目下标，不复制模式段/数据；
//! 12 列表语料实测索引常驻约 3.5 MiB（详见 `final/domain_index_20261217/` 报告）。

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::sync::{Arc, OnceLock};

/// 单次主机名匹配允许的最大递归步数；超限视为不匹配。
///
/// 为什么需要：模式里可以出现任意多个 `*`，递归 `(1..=n)` 分支的最坏复杂度是
/// 指数级。真实规则几乎不用通配符（`hostmatcher.go` 的 trie 也只有单个 `*` 节点
/// 参与），预算只用来防止恶意列表拖垮页面注入路径。
const MATCH_STEP_BUDGET: usize = 512;

/// 主机名模式错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostMatchError {
    pub message: String,
}

impl fmt::Display for HostMatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HostMatchError {}

// 主机名索引：完整标签后缀哈希表 —— 与 Go 反向段 trie 同构的路径压缩：
// 把模式（忽略可选前导 `*.`）当整体后缀做键，查询枚举主机的每个带标签后缀
// （含 1 段）。索引只决定“哪些条目可能命中”，最终结果一律由
// [`PatternEntry::matches`] 逐条复验，模式表与匹配语义不变。

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv_mix(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h ^= b as u64;
        *h = h.wrapping_mul(FNV_PRIME);
    }
}

/// 标签序列指纹：段内容逐字节 FNV-1a，段间用 0xFF 分隔（标签内不含 0xFF）。
fn hash_labels(labels: &[String]) -> u64 {
    let mut h = FNV_OFFSET;
    for label in labels {
        fnv_mix(&mut h, label.as_bytes());
        fnv_mix(&mut h, &[0xff]);
    }
    h
}

/// 模式表索引：只存条目下标，不复制模式段/数据；命中与否一律回查原条目复验。
///
/// 覆盖范围（按真实 12 列表语料形状设计，见 `final/domain_index_20261217`）：
/// * 纯字面模式（可带前导 `*.`）→ 完整标签后缀哈希桶；
/// * 尾部恰为 `*` 且其余段全字面（可带前导 `*.`）→ `(前缀段数, 前缀指纹)` 桶，
///   查询枚举主机中所有长度足够、后面至少留 1 段的连续段前缀（`example.*` 这类）；
/// * 其它含 `*` 形状（内部通配、孤立 `*` 等）→ `fallback` 线性回退，保正确性。
#[derive(Debug, Clone, Default)]
struct PatternIndex {
    /// 纯字面模式（忽略可选前导 `*.`）的完整标签后缀 → 下标。
    suffix: HashMap<u64, Vec<u32>>,
    /// 尾部 `*` 模式：(前缀标签数, 前缀指纹) → 下标。
    star_tail: HashMap<(u8, u64), Vec<u32>>,
    /// 其它含 `*` 形状：线性回退下标。
    fallback: Vec<u32>,
    /// `star_tail` 出现过的前缀标签数（升序去重；查询只枚举这些长度）。
    star_prefix_lens: Vec<u8>,
}

impl PatternIndex {
    fn build<T>(entries: &[PatternEntry<T>]) -> Self {
        let mut idx = Self::default();
        for (i, entry) in entries.iter().enumerate() {
            let i = i as u32;
            let segs = &entry.segments;
            // `*.` 前导：wildcard=false 且首段是 `*`；索引键忽略它，顶点是否允许交给复验。
            let leading_star = !entry.wildcard && segs.first().is_some_and(|s| s == "*");
            let start = usize::from(leading_star);
            let tail_star = segs.len() > start + 1
                && segs.last().is_some_and(|s| s == "*")
                && segs[start..segs.len() - 1].iter().all(|s| s != "*");
            if tail_star {
                let prefix = &segs[start..segs.len() - 1];
                idx.star_tail
                    .entry((prefix.len() as u8, hash_labels(prefix)))
                    .or_default()
                    .push(i);
                continue;
            }
            let literal = &segs[start..];
            if !literal.is_empty() && literal.iter().all(|s| s != "*") {
                idx.suffix
                    .entry(hash_labels(literal))
                    .or_default()
                    .push(i);
                continue;
            }
            idx.fallback.push(i);
        }
        let mut lens: Vec<u8> = idx.star_tail.keys().map(|(len, _)| *len).collect();
        lens.sort_unstable();
        lens.dedup();
        idx.star_prefix_lens = lens;
        idx
    }

    /// 候选条目下标：超集、升序去重；可能含假阳性，调用方必须逐条 `entry.matches` 复验。
    fn candidates(&self, host: &[String]) -> Vec<u32> {
        let n = host.len();
        let mut cand: Vec<u32> = Vec::new();
        if !self.fallback.is_empty() {
            cand.extend_from_slice(&self.fallback);
        }
        for len in 1..=n {
            if let Some(v) = self.suffix.get(&hash_labels(&host[n - len..])) {
                cand.extend_from_slice(v);
            }
        }
        if !self.star_tail.is_empty() && n >= 2 {
            for &k8 in &self.star_prefix_lens {
                let k = k8 as usize;
                if k + 1 > n {
                    continue;
                }
                for start in 0..=(n - k - 1) {
                    if let Some(v) = self
                        .star_tail
                        .get(&(k8, hash_labels(&host[start..start + k])))
                    {
                        cand.extend_from_slice(v);
                    }
                }
            }
        }
        cand.sort_unstable();
        cand.dedup();
        cand
    }
}

#[derive(Debug, Clone)]
struct PatternEntry<T> {
    /// 已小写化的段（按 `.` 切分）；`*` 段表示“至少消费一个段”。
    segments: Vec<String>,
    /// 是否同时按 `*.` 前缀语义匹配（等价于 Go 自动补的 `*.pattern` 条目）。
    ///
    /// 内存优化（2026-12-12）：旧实现把这条 `*.pattern` 当独立条目存下来，
    /// 现在只在查询期现算，见 [`segments_match_leading_wildcard`]。
    wildcard: bool,
    /// 同一规则的多个模式共享同一份数据（`Arc`），规则文本只存一份。
    data: Arc<T>,
}

/// 主机名 → 数据 的匹配器，语义对齐 Go 的 `HostMatcher[T]`。
#[derive(Debug, Clone)]
pub struct HostMatcher<T> {
    generic: Vec<T>,
    generic_exceptions: Vec<T>,
    primary: Vec<PatternEntry<T>>,
    exceptions: Vec<PatternEntry<T>>,
    /// 懒构建；`add_*` 追加规则后重置（`&mut self` 直接赋新值）。
    primary_index: OnceLock<PatternIndex>,
    exception_index: OnceLock<PatternIndex>,
}

impl<T> HostMatcher<T> {
    fn empty() -> Self {
        Self {
            generic: Vec::new(),
            generic_exceptions: Vec::new(),
            primary: Vec::new(),
            exceptions: Vec::new(),
            primary_index: OnceLock::new(),
            exception_index: OnceLock::new(),
        }
    }

    fn reset_indexes(&mut self) {
        self.primary_index = OnceLock::new();
        self.exception_index = OnceLock::new();
    }
}

impl<T> Default for HostMatcher<T> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<T: Clone> HostMatcher<T> {
    pub fn new() -> Self {
        Self::default()
    }

    /// 添加主规则；`hostname_patterns` 为空表示“所有站点”（generic）。
    pub fn add_primary_rule(
        &mut self,
        hostname_patterns: &str,
        data: T,
    ) -> Result<(), HostMatchError> {
        self.reset_indexes();
        if hostname_patterns.is_empty() {
            self.generic.push(data);
            return Ok(());
        }
        let patterns = split_patterns(hostname_patterns)?;
        // Go 把 `~domain##rule` 只登记进例外表、不登记 generic，结果“所有站点除 X”
        // 这条规则哪都不生效（hostmatcher.go:50-58）。uBO/AdGuard 的语义是
        // “全部站点，除这些域”，所以当模式**全是**取反时先登记一条 generic。
        // 混合模式（`a.com,~b.com`）保持原语义：只对 a.com 生效、在 b.com 被例外抵消。
        if patterns.iter().all(|p| p.starts_with('~')) {
            self.generic.push(data.clone());
        }
        let data = Arc::new(data);
        for pattern in patterns {
            if let Some(rest) = pattern.strip_prefix('~') {
                // `~domain`：Go 把“非该域”实现成例外表条目（hostmatcher.go:50-58）。
                add_pattern_entry(&mut self.exceptions, rest, &data);
                continue;
            }
            add_pattern_entry(&mut self.primary, &pattern, &data);
        }
        Ok(())
    }

    /// 添加例外规则（`#@#` / `#@#+js`）：抵消同数据的已存主规则。
    ///
    /// `hostname_patterns` 为空表示“所有站点的例外”（generic exception）。
    pub fn add_exception_rule(
        &mut self,
        hostname_patterns: &str,
        data: T,
    ) -> Result<(), HostMatchError> {
        self.reset_indexes();
        if hostname_patterns.is_empty() {
            self.generic_exceptions.push(data);
            return Ok(());
        }
        let patterns = split_patterns(hostname_patterns)?;
        let data = Arc::new(data);
        for pattern in patterns {
            add_pattern_entry(&mut self.exceptions, &pattern, &data);
        }
        Ok(())
    }
}

/// 不克隆数据的匹配结果（借用 `self` 的生命周期；调用方须在释放 `self` 前用完）。
///
/// 2026-12-17 域名索引二期：`assets_for` / `injection_assets` 只需要按顺序遍历命中
/// 选择器拼 CSS，不需要 `Vec<String>` 的克隆副本。`generic` 与 `specific` 的分组
/// 顺序与 [`HostMatcher::get_filtered`] 的输出完全一致（generic 在前、specific 在后）。
/// `host_exceptions` 是命中主机例外的引用列表，供调用方判断“这些例外是否删掉了
/// 通用条目”（决定通用 CSS 缓存是否仍可用）。
#[derive(Debug)]
pub struct MatchedRefs<'a, T> {
    /// 通用列表命中（仅 `include_generic` 且被请求收集时非空；已按全部例外过滤）。
    pub generic: Vec<&'a T>,
    /// 特定列表命中（`include_specific` 时；已按全部例外过滤）。
    pub specific: Vec<&'a T>,
    /// 是否有主机特定例外（`exceptions` 表）命中。`false` 时 generic 只受
    /// `generic_exceptions` 影响，与具体主机无关，可供通用 CSS 缓存复用。
    pub host_exceptions_matched: bool,
    /// 命中的主机特定例外引用（`exceptions` 表；不含 `generic_exceptions`）。
    pub host_exceptions: Vec<&'a T>,
}

impl<T: Clone + Eq + Hash> HostMatcher<T> {
    /// 取某主机名下生效的数据（generic 在前，域名规则在后；例外按值抵消）。
    pub fn get(&self, hostname: &str) -> Vec<T> {
        self.get_filtered(hostname, true, true)
    }

    /// 按"通用 / 特定"两类分别取舍的 [`Self::get`]。
    ///
    /// `include_generic` 控制 generic 列表（`hostname_patterns` 为空，即不限域名的规则），
    /// `include_specific` 控制带域名的 primary 列表；例外（`#@#`）对两者一视同仁。
    /// 元素隐藏例外用它实现 `$generichide` / `$specifichide`（见
    /// `crates/zen-core/src/exemption.rs`）。`(true, true)` 与 [`Self::get`] 逐项相同。
    pub fn get_filtered(
        &self,
        hostname: &str,
        include_generic: bool,
        include_specific: bool,
    ) -> Vec<T> {
        let host = normalize_host(hostname);
        let host_segments = split_host(&host);

        let matched_primary = if include_specific {
            matched_indices(&self.primary, &self.primary_index, &host_segments)
        } else {
            Vec::new()
        };
        let mut primary: Vec<T> = Vec::with_capacity(matched_primary.len());
        for i in matched_primary {
            primary.push((*self.primary[i as usize].data).clone());
        }
        if !include_generic && primary.is_empty() {
            return Vec::new();
        }

        let mut exceptions: Vec<T> = self.generic_exceptions.clone();
        for i in matched_indices(&self.exceptions, &self.exception_index, &host_segments) {
            exceptions.push((*self.exceptions[i as usize].data).clone());
        }

        if exceptions.is_empty() {
            let mut out = Vec::with_capacity(self.generic.len() + primary.len());
            if include_generic {
                out.extend(self.generic.iter().cloned());
            }
            out.extend(primary);
            return out;
        }

        let excluded: HashSet<&T> = exceptions.iter().collect();
        let mut out = Vec::with_capacity(self.generic.len() + primary.len());
        if include_generic {
            for item in &self.generic {
                if !excluded.contains(item) {
                    out.push(item.clone());
                }
            }
        }
        for item in &primary {
            if !excluded.contains(item) {
                out.push(item.clone());
            }
        }
        out
    }

    /// 是否存在至少一个匹配且未被例外抵消的数据，语义等价于
    /// `!self.get_filtered(hostname, include_generic, include_specific).is_empty()`，
    /// 但不克隆任何 `T`（`has_injection_assets` 只问“有没有”，不需要资产正文）。
    ///
    /// `pred` 用来表达“该类数据是否算有效资产”，例如 scriptlet 只算 Go bundle
    /// 注册表认识的名字（与 `split_supported_calls` 同口径）。
    pub fn any_matched(
        &self,
        hostname: &str,
        include_generic: bool,
        include_specific: bool,
        mut pred: impl FnMut(&T) -> bool,
    ) -> bool {
        if !include_generic && !include_specific {
            return false;
        }
        let host = normalize_host(hostname);
        let host_segments = split_host(&host);
        let matched_primary = if include_specific {
            matched_indices(&self.primary, &self.primary_index, &host_segments)
        } else {
            Vec::new()
        };
        if !include_generic && matched_primary.is_empty() {
            return false;
        }
        let matched_exceptions =
            matched_indices(&self.exceptions, &self.exception_index, &host_segments);
        // 常见快路径：没有任何例外生效 —— 不必构造排除集，也不必逐条克隆。
        if matched_exceptions.is_empty() && self.generic_exceptions.is_empty() {
            if include_generic && self.generic.iter().any(|g| pred(g)) {
                return true;
            }
            return matched_primary
                .iter()
                .any(|&i| pred(self.primary[i as usize].data.as_ref()));
        }
        let mut exc_refs: Vec<&T> = self.generic_exceptions.iter().collect();
        for i in matched_exceptions {
            exc_refs.push(self.exceptions[i as usize].data.as_ref());
        }
        let excluded: HashSet<&T> = exc_refs.into_iter().collect();
        if include_generic
            && self
                .generic
                .iter()
                .any(|g| !excluded.contains(g) && pred(g))
        {
            return true;
        }
        matched_primary.iter().any(|&i| {
            let item: &T = self.primary[i as usize].data.as_ref();
            !excluded.contains(item) && pred(item)
        })
    }

    /// 不克隆数据的 [`Self::get_filtered`] 等价物（仅收集引用）。
    ///
    /// * `collect_generic=true`：`generic` 收集为 `generic` 扣除 `generic_exceptions`
    ///   与命中主机例外后的有效列表（与 `get_filtered` 一致）；缓存关闭路径用。
    /// * `collect_generic=false`：`generic` 返回空，由调用方决定是否使用通用 CSS 缓存；
    ///   若主机例外删掉了通用条目，可调 [`Self::generic_refs_excluding`] 补收。
    /// * `host_exceptions` 始终返回命中主机例外的引用，供调用方做上述判断。
    pub fn matched_refs<'a>(
        &'a self,
        hostname: &str,
        include_generic: bool,
        include_specific: bool,
        collect_generic: bool,
    ) -> MatchedRefs<'a, T> {
        let host = normalize_host(hostname);
        let host_segments = split_host(&host);
        let matched_primary = if include_specific {
            matched_indices(&self.primary, &self.primary_index, &host_segments)
        } else {
            Vec::new()
        };
        let matched_exceptions =
            matched_indices(&self.exceptions, &self.exception_index, &host_segments);
        let host_exceptions: Vec<&T> = matched_exceptions
            .iter()
            .map(|&i| self.exceptions[i as usize].data.as_ref())
            .collect();
        let host_exceptions_matched = !host_exceptions.is_empty();
        let collect_generic_eff = include_generic && collect_generic;

        if host_exceptions.is_empty() && self.generic_exceptions.is_empty() {
            let specific: Vec<&T> = matched_primary
                .iter()
                .map(|&i| self.primary[i as usize].data.as_ref())
                .collect();
            let generic: Vec<&T> = if collect_generic_eff {
                self.generic.iter().collect()
            } else {
                Vec::new()
            };
            return MatchedRefs {
                generic,
                specific,
                host_exceptions_matched,
                host_exceptions,
            };
        }

        let mut excluded: HashSet<&T> = self.generic_exceptions.iter().collect();
        for item in &host_exceptions {
            excluded.insert(*item);
        }
        let generic: Vec<&T> = if collect_generic_eff {
            self.generic
                .iter()
                .filter(|g| !excluded.contains(g))
                .collect()
        } else {
            Vec::new()
        };
        let specific: Vec<&T> = matched_primary
            .iter()
            .map(|&i| self.primary[i as usize].data.as_ref())
            .filter(|item| !excluded.contains(item))
            .collect();
        MatchedRefs {
            generic,
            specific,
            host_exceptions_matched,
            host_exceptions,
        }
    }

    /// `generic` 扣除值相等的 `generic_exceptions` 与给定主机例外后的有效条目。
    /// 借用引用，供通用 CSS 缓存构建 / 主机例外回退路径使用。
    pub fn generic_refs_excluding(&self, excluded_host: &[&T]) -> Vec<&T> {
        if self.generic_exceptions.is_empty() && excluded_host.is_empty() {
            return self.generic.iter().collect();
        }
        let mut excluded: HashSet<&T> = self.generic_exceptions.iter().collect();
        for item in excluded_host {
            excluded.insert(*item);
        }
        self.generic
            .iter()
            .filter(|g| !excluded.contains(g))
            .collect()
    }

    /// 通用列表在“无主机特定例外命中”时的有效条目：`generic` 扣除值相等的
    /// `generic_exceptions`。借用引用，供通用 CSS 缓存构建使用；与
    /// `get_filtered(host, true, false)` 在 `host_exceptions_matched=false` 时逐项一致。
    pub fn generic_effective_refs(&self) -> Vec<&T> {
        self.generic_refs_excluding(&[])
    }

    /// 主规则条数（generic 计 1 条/次添加；诊断用）。
    pub fn primary_rule_count(&self) -> usize {
        self.generic.len() + self.primary.len()
    }

    /// 例外规则条数。
    pub fn exception_rule_count(&self) -> usize {
        self.generic_exceptions.len() + self.exceptions.len()
    }
}

fn split_host(host: &str) -> Vec<String> {
    if host.is_empty() {
        Vec::new()
    } else {
        host.split('.').map(|s| s.to_string()).collect()
    }
}

/// 返回按原表顺序升序排列的命中条目下标。
fn matched_indices<T>(
    list: &[PatternEntry<T>],
    index: &OnceLock<PatternIndex>,
    host: &[String],
) -> Vec<u32> {
    let idx = index.get_or_init(|| PatternIndex::build(list));
    idx.candidates(host)
        .into_iter()
        .filter(|&i| list[i as usize].matches(host))
        .collect()
}

fn split_patterns(hostname_patterns: &str) -> Result<Vec<String>, HostMatchError> {
    // 兼容网络规则写法：`||example.com^##.ad` / `|example.com|##.ad` 在列表里常见
    // （uBO/AdGuard 用户手写、部分第三方列表也这么写）。`##` 左侧是域名模式，
    // 里面的 `||` / `^` 是 URL 锚点语法，不归一化就会整条规则永不命中
    // （回归用例：`||example.test##.horizontal-block` 在顶点域和子域都不生效）。
    let mut patterns: Vec<String> = Vec::new();
    for raw in hostname_patterns.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(HostMatchError {
                message: "empty hostname pattern in comma-separated list".to_string(),
            });
        }
        let (negated, body) = match trimmed.strip_prefix('~') {
            Some(rest) => (true, rest),
            None => (false, trimmed),
        };
        let body = body.trim_start_matches('|').trim_end_matches('^');
        if body.is_empty() {
            return Err(HostMatchError {
                message: format!("anchor-only hostname pattern: {trimmed}"),
            });
        }
        if negated {
            patterns.push(format!("~{body}"));
        } else {
            patterns.push(body.to_string());
        }
    }
    Ok(patterns)
}

fn add_pattern_entry<T>(list: &mut Vec<PatternEntry<T>>, pattern: &str, data: &Arc<T>) {
    let segments = pattern
        .to_ascii_lowercase()
        .split('.')
        .map(|s| s.to_string())
        .collect();
    list.push(PatternEntry {
        segments,
        // Go 对未以 `*.` 开头的模式自动补 `*.pattern`（hostmatcher.go:60-64）；
        // 这里只记标志，条目本身不再复制。
        wildcard: !pattern.starts_with("*."),
        data: Arc::clone(data),
    });
}

/// 主机名规范化：去尾部点、小写。
fn normalize_host(hostname: &str) -> String {
    hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// 按 `.` 分段匹配：`*` 至少消费一个段（Go trie 的 `*` 节点语义）。
fn segments_match(pattern: &[String], host: &[String]) -> bool {
    let mut budget = MATCH_STEP_BUDGET;
    segments_match_budgeted(pattern, host, &mut budget)
}

fn segments_match_budgeted(pattern: &[String], host: &[String], budget: &mut usize) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;

    match pattern.split_first() {
        None => host.is_empty(),
        Some((first, rest)) if first == "*" => {
            if host.is_empty() {
                return false;
            }
            for take in 1..=host.len() {
                if segments_match_budgeted(rest, &host[take..], budget) {
                    return true;
                }
            }
            false
        }
        Some((first, rest)) => match host.split_first() {
            None => false,
            Some((host_head, host_rest)) => {
                first == host_head && segments_match_budgeted(rest, host_rest, budget)
            }
        },
    }
}

impl<T> PatternEntry<T> {
    /// 该条目是否命中主机段；`wildcard` 时追加“首段 `*`”语义。
    fn matches(&self, host: &[String]) -> bool {
        segments_match(&self.segments, host)
            || (self.wildcard && segments_match_leading_wildcard(&self.segments, host))
    }
}

/// 等价于 `segments_match(&["*"] ++ pattern, host)`：`*` 至少消费一个段。
///
/// 旧实现把它作为独立条目存储（条目 / 段 / 数据文本各多一份）；现在查询期现算。
/// 首段是字面量时只在该段与 host 对应位置相等时才递归，避免无谓尝试。
fn segments_match_leading_wildcard(pattern: &[String], host: &[String]) -> bool {
    let mut budget = MATCH_STEP_BUDGET;
    match pattern.first() {
        Some(first) if first != "*" => {
            for take in 1..host.len() {
                if &host[take] == first
                    && segments_match_budgeted(pattern, &host[take..], &mut budget)
                {
                    return true;
                }
            }
            false
        }
        _ => {
            for take in 1..=host.len() {
                if segments_match_budgeted(pattern, &host[take..], &mut budget) {
                    return true;
                }
            }
            false
        }
    }
}

/// 模式表中被登记的数据个数（测试诊断用）。
pub fn pattern_counts<T>(matcher: &HostMatcher<T>) -> HashMap<&'static str, usize> {
    let mut out = HashMap::new();
    out.insert("primary", matcher.primary.len());
    out.insert("exceptions", matcher.exceptions.len());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segments_of(hostname: &str) -> Vec<String> {
        let host = normalize_host(hostname);
        if host.is_empty() {
            Vec::new()
        } else {
            host.split('.').map(|s| s.to_string()).collect()
        }
    }

    /// 旧存储形态参照：`pattern` 与 Go 自动补的 `*.pattern` 各一条段向量。
    fn legacy_variants(pattern: &str) -> Vec<Vec<String>> {
        let exact: Vec<String> = pattern
            .to_ascii_lowercase()
            .split('.')
            .map(|s| s.to_string())
            .collect();
        if pattern.starts_with("*.") {
            return vec![exact];
        }
        let mut wildcard = Vec::with_capacity(exact.len() + 1);
        wildcard.push("*".to_string());
        wildcard.extend(exact.iter().cloned());
        vec![exact, wildcard]
    }

    const PATTERNS: [&str; 10] = [
        "example.com",
        "*.example.com",
        "a.example.com,b.example.com",
        "example.com,~sub.example.com",
        "*.a.example.com,~b.example.com",
        "ad.*.example.com",
        "*.Example.COM",
        "cn",
        "deep.sub.example.com",
        "x*y.example.com",
    ];

    const HOSTS: [&str; 17] = [
        "example.com",
        "www.example.com",
        "a.b.example.com",
        "b.example.com",
        "sub.b.example.com",
        "x.a.example.com",
        "ad.tracker.example.com",
        "ad.example.com",
        "cn",
        "www.cn",
        "example.com.",
        "WWW.EXAMPLE.COM",
        "",
        "example.org",
        "sub.deep.sub.example.com",
        "xaay.example.com",
        "xyy.example.com",
    ];

    #[test]
    fn wildcard_variant_equivalence() {
        for pattern in PATTERNS {
            // 逗号分隔的多模式在这里拆开逐条对拍；`~` 模式只登记例外条目。
            for single in pattern.split(',') {
                let negated = single.starts_with('~');
                let bare = single.strip_prefix('~').unwrap_or(single);
                let mut matcher: HostMatcher<String> = HostMatcher::new();
                matcher
                    .add_primary_rule(single, format!("data:{single}"))
                    .unwrap();
                let entry = if negated {
                    assert_eq!(matcher.exceptions.len(), 1, "单模式只应存 1 条例外条目: {single}");
                    &matcher.exceptions[0]
                } else {
                    assert_eq!(matcher.primary.len(), 1, "单模式只应存 1 个条目: {single}");
                    &matcher.primary[0]
                };
                for host in HOSTS {
                    let host_segments = segments_of(host);
                    let got = entry.matches(&host_segments);
                    let want = legacy_variants(bare)
                        .iter()
                        .any(|variant| segments_match(variant, &host_segments));
                    assert_eq!(got, want, "pattern={single} host={host}");
                }
            }
        }
    }

    #[test]
    fn get_matches_legacy_variants() {
        for patterns in [
            "example.com",
            "*.example.com",
            "a.example.com,b.example.com",
            "ad.*.example.com",
        ] {
            let mut matcher: HostMatcher<String> = HostMatcher::new();
            matcher
                .add_primary_rule(patterns, format!("data:{patterns}"))
                .unwrap();
            for host in HOSTS {
                let host_segments = segments_of(host);
                let mut got = matcher.get(host);
                got.sort();
                let mut want: Vec<String> = patterns
                    .split(',')
                    .flat_map(|pattern| {
                        legacy_variants(pattern)
                            .iter()
                            .filter(|variant| segments_match(variant, &host_segments))
                            .map(|_| format!("data:{patterns}"))
                            .collect::<Vec<_>>()
                    })
                    .collect();
                want.sort();
                assert_eq!(got, want, "patterns={patterns} host={host}");
            }
        }
    }

    #[test]
    fn rule_data_shared_between_patterns() {
        let mut matcher: HostMatcher<String> = HostMatcher::new();
        matcher
            .add_primary_rule("a.example.com,b.example.com", "sel".to_string())
            .unwrap();
        assert_eq!(matcher.primary.len(), 2);
        assert!(
            Arc::ptr_eq(&matcher.primary[0].data, &matcher.primary[1].data),
            "同一规则的多条模式应共享同一份 data"
        );
    }

    #[test]
    fn wildcard_flag_and_exception_cancel() {
        let mut matcher: HostMatcher<String> = HostMatcher::new();
        matcher
            .add_primary_rule("*.example.com", "s".to_string())
            .unwrap();
        assert!(!matcher.primary[0].wildcard, "显式 *. 模式不再补通配分支");
        matcher
            .add_exception_rule("sub.example.com", "s".to_string())
            .unwrap();
        assert!(matcher.exceptions[0].wildcard);
        assert!(matcher.get("sub.example.com").is_empty());
        assert!(matcher.get("x.sub.example.com").is_empty());
        assert_eq!(matcher.get("other.example.com"), vec!["s".to_string()]);
    }

    const INDEX_PATTERNS: [&str; 22] = [
        "example.com",
        "*.example.com",
        "example.*",
        "ad.example.*",
        "www.baidu.com",
        "baidu.com",
        "co.uk",
        "*.co.uk",
        "a.co.uk",
        "shop.co.uk",
        "com",
        "*.com",
        "cn",
        "ad.*.example.com",
        "x*y.example.com",
        "*",
        "deep.sub.example.com",
        "a.b.*",
        "*.a.example.*",
        "example.com,~sub.example.com",
        "~blocked.example.com",
        "example.net,example.org",
    ];

    const INDEX_HOSTS: [&str; 36] = [
        "example.com",
        "www.example.com",
        "sub.example.com",
        "a.b.example.com",
        "example.org",
        "www.example.org",
        "a.example.*",
        "ad.example.co.uk",
        "ad.example.com",
        "ad.tracker.example.com",
        "a.b.co.uk",
        "shop.co.uk",
        "co.uk",
        "sub.co.uk",
        "www.baidu.com",
        "map.baidu.com",
        "baidu.com",
        "www.baidu.com.cn",
        "x.a.b.example.com",
        "a.b.example",
        "x.a.b.example",
        "EXAMPLE.COM.",
        "",
        "example.net",
        "example.cn",
        "www.cn",
        "cn",
        "com",
        "www.com",
        "a.com",
        "x.y.z",
        "sub.a.example.com",
        "example.*",
        "excluded.test",
        "sub.excluded.test",
        "blocked.example.com",
    ];

    fn build_indexed_matcher() -> HostMatcher<String> {
        let mut m = HostMatcher::new();
        for (i, p) in INDEX_PATTERNS.iter().enumerate() {
            m.add_primary_rule(p, format!("p{i}:{p}")).unwrap();
        }
        m.add_primary_rule("a.example.com,b.example.com", "shared".to_string())
            .unwrap();
        m.add_exception_rule("sub.example.com", "p0:example.com".to_string())
            .unwrap();
        m.add_exception_rule("*.excluded.test", "shared".to_string())
            .unwrap();
        m.add_primary_rule("", "gen-a".to_string()).unwrap();
        m.add_primary_rule("", "gen-b".to_string()).unwrap();
        m.add_primary_rule("", "gen-c".to_string()).unwrap();
        m.add_exception_rule("", "gen-c".to_string()).unwrap();
        m.add_exception_rule("www.example.com", "gen-b".to_string())
            .unwrap();
        m
    }

    /// 测试专用线性参照：旧实现的逐条扫描逻辑（生产路径不保留线性分支）。
    /// 子模块可访问父模块私有字段；命中判定复用同一 `PatternEntry::matches`。
    fn linear_get_filtered<T: Clone + Eq + Hash>(
        m: &HostMatcher<T>,
        hostname: &str,
        include_generic: bool,
        include_specific: bool,
    ) -> Vec<T> {
        let host = normalize_host(hostname);
        let host_segments = split_host(&host);
        let mut primary: Vec<T> = Vec::new();
        if include_specific {
            for entry in &m.primary {
                if entry.matches(&host_segments) {
                    primary.push((*entry.data).clone());
                }
            }
        }
        if !include_generic && primary.is_empty() {
            return Vec::new();
        }
        let mut exceptions: Vec<T> = m.generic_exceptions.clone();
        for entry in &m.exceptions {
            if entry.matches(&host_segments) {
                exceptions.push((*entry.data).clone());
            }
        }
        let mut out = Vec::with_capacity(m.generic.len() + primary.len());
        if exceptions.is_empty() {
            if include_generic {
                out.extend(m.generic.iter().cloned());
            }
            out.extend(primary);
            return out;
        }
        let excluded: HashSet<&T> = exceptions.iter().collect();
        if include_generic {
            for item in &m.generic {
                if !excluded.contains(item) {
                    out.push(item.clone());
                }
            }
        }
        for item in &primary {
            if !excluded.contains(item) {
                out.push(item.clone());
            }
        }
        out
    }

    /// 确定性棘手模式 × 主机上，`get` / `get_filtered`（4 种取舍）/
    /// `any_matched`（含过滤谓词）/ `matched_refs` 都必须与线性参照逐项一致（含顺序）。
    #[test]
    fn index_matches_linear_reference_on_tricky_corpus() {
        let m = build_indexed_matcher();
        for host in INDEX_HOSTS {
            let want = linear_get_filtered(&m, host, true, true);
            assert_eq!(m.get(host), want, "get host={host}");
            let want_gen = want.iter().any(|s| s.starts_with("gen"));
            let want_shared = want.iter().any(|s| s == "shared");
            for &(ig, is) in &[(true, true), (true, false), (false, true), (false, false)] {
                let expected = linear_get_filtered(&m, host, ig, is);
                assert_eq!(
                    m.get_filtered(host, ig, is),
                    expected,
                    "get_filtered host={host} include_generic={ig} include_specific={is}"
                );
                assert_eq!(
                    m.any_matched(host, ig, is, |_| true),
                    !expected.is_empty(),
                    "any_matched host={host} include_generic={ig} include_specific={is}"
                );
                let refs = m.matched_refs(host, ig, is, true);
                let mut got_refs: Vec<String> = refs.generic.iter().map(|s| (*s).clone()).collect();
                got_refs.extend(refs.specific.iter().map(|s| (*s).clone()));
                assert_eq!(
                    got_refs, expected,
                    "matched_refs host={host} include_generic={ig} include_specific={is}"
                );
            }
            assert_eq!(
                m.any_matched(host, true, true, |s| s.starts_with("gen")),
                want_gen,
                "any_matched(gen) host={host}"
            );
            assert_eq!(
                m.any_matched(host, true, true, |s| s == "shared"),
                want_shared,
                "any_matched(shared) host={host}"
            );
            // `gen-c` 被 generic 例外永久排除，不应算作有效资产。
            assert!(!m.any_matched(host, true, true, |s| s == "gen-c"));
        }
    }

    /// 随机差分：随机标签模式（含前导 `*.`、尾部 `.*`、内部 `*`、单标签、负模式）
    /// 与随机主机，索引结果逐项对拍线性参照。
    #[test]
    fn index_matches_linear_reference_randomized() {
        let pat_labels = [
            "a", "b", "c", "com", "cn", "co", "uk", "example", "www", "ad", "x",
        ];
        let host_labels = [
            "a", "b", "c", "com", "cn", "co", "uk", "example", "www", "ad", "x", "y", "z",
            "baidu",
        ];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..40u32 {
            let mut patterns: Vec<String> = Vec::new();
            for _ in 0..30 {
                let len = 1 + (next() % 4) as usize;
                let mut segs: Vec<&str> = (0..len)
                    .map(|_| pat_labels[(next() as usize) % pat_labels.len()])
                    .collect();
                match next() % 12 {
                    0 => segs.push("*"),
                    1 if len >= 2 => segs[0] = "*",
                    2 => {
                        let pos = (next() as usize) % segs.len();
                        segs[pos] = "*";
                    }
                    _ => {}
                }
                patterns.push(segs.join("."));
            }
            let mut m: HostMatcher<String> = HostMatcher::new();
            for (i, p) in patterns.iter().enumerate() {
                m.add_primary_rule(p, format!("{round}:{i}:{p}")).unwrap();
            }
            m.add_primary_rule("", "gen".to_string()).unwrap();
            m.add_primary_rule("", "gen2".to_string()).unwrap();
            m.add_exception_rule("", "gen2".to_string()).unwrap();
            m.add_exception_rule("a.example.com", "gen".to_string())
                .unwrap();
            m.add_exception_rule("b.com", format!("{round}:0:{}", patterns[0]))
                .unwrap();
            m.add_exception_rule("*.co.uk", format!("{round}:1:{}", patterns[1]))
                .unwrap();
            for _ in 0..40 {
                let hlen = 1 + (next() % 5) as usize;
                let host = (0..hlen)
                    .map(|_| host_labels[(next() as usize) % host_labels.len()])
                    .collect::<Vec<_>>()
                    .join(".");
                let want = linear_get_filtered(&m, &host, true, true);
                assert_eq!(
                    m.get(&host),
                    want,
                    "round={round} host={host} patterns={patterns:?}"
                );
                for &(ig, is) in &[(true, true), (true, false), (false, true), (false, false)] {
                    let expected = linear_get_filtered(&m, &host, ig, is);
                    assert_eq!(
                        m.get_filtered(&host, ig, is),
                        expected,
                        "round={round} host={host} filtered=({ig},{is})"
                    );
                    assert_eq!(
                        m.any_matched(&host, ig, is, |_| true),
                        !expected.is_empty(),
                        "round={round} host={host} any=({ig},{is})"
                    );
                    let refs = m.matched_refs(&host, ig, is, true);
                    let mut got_refs: Vec<String> =
                        refs.generic.iter().map(|s| (*s).clone()).collect();
                    got_refs.extend(refs.specific.iter().map(|s| (*s).clone()));
                    assert_eq!(
                        got_refs, expected,
                        "round={round} host={host} refs=({ig},{is}) patterns={patterns:?}"
                    );
                }
                assert_eq!(
                    m.any_matched(&host, true, true, |s| s.starts_with("gen")),
                    want.iter().any(|s| s.starts_with("gen")),
                    "round={round} host={host} any(gen)"
                );
                assert!(!m.any_matched(&host, true, true, |s| s == "gen2"));
            }
        }
    }
}
