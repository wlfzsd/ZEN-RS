//! 主机名模式匹配：元素隐藏/scriptlet 规则按域名检索。
//!
//! Go 侧来源：`internal/hostmatch/hostmatcher.go`（通用规则 + 例外合并）与
//! `internal/hostmatch/triestore.go`（按 `.` 分段的前缀树、`*` 通配）。
//!
//! # 与 Go 的差异
//!
//! * Go 用分段 trie 存储；这里用“模式段向量 + 递归段匹配”，语义对齐但常数不同。
//!   为了不让一条恶意规则（大量 `*`）把匹配拖成指数级，匹配过程带步数预算
//!   （[`MATCH_STEP_BUDGET`]），超预算按“不匹配”处理并只影响该条规则。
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
//! # 内存形态（2026-12-12）
//!
//! 旧实现给每个模式**再插一条** `*.pattern` 条目并克隆一份数据（Go 的 trie 是共享
//! 节点，Rust 侧成了两份存储）。同语料（52.4MB / 86.5 万条）实测注入器堆 60.2MiB，
//! 其中通配副本使条目 / 段 / 数据文本各翻倍。现在改为单条目 + `wildcard` 标志，
//! `data` 用 `Arc<T>` 在同规则多模式间共享，匹配期用
//! [`segments_match_leading_wildcard`] 复现旧语义（等价性对拍见 `tests` 模块）。

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::sync::Arc;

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
}

impl<T> Default for HostMatcher<T> {
    fn default() -> Self {
        Self {
            generic: Vec::new(),
            generic_exceptions: Vec::new(),
            primary: Vec::new(),
            exceptions: Vec::new(),
        }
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
        let host_segments: Vec<String> = if host.is_empty() {
            Vec::new()
        } else {
            host.split('.').map(|s| s.to_string()).collect()
        };

        let mut primary: Vec<T> = Vec::new();
        if include_specific {
            for entry in &self.primary {
                if entry.matches(&host_segments) {
                    primary.push((*entry.data).clone());
                }
            }
        }
        if !include_generic && primary.is_empty() {
            return Vec::new();
        }

        let mut exceptions: Vec<T> = self.generic_exceptions.clone();
        for entry in &self.exceptions {
            if entry.matches(&host_segments) {
                exceptions.push((*entry.data).clone());
            }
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

    /// 主规则条数（generic 计 1 条/次添加；诊断用）。
    pub fn primary_rule_count(&self) -> usize {
        self.generic.len() + self.primary.len()
    }

    /// 例外规则条数。
    pub fn exception_rule_count(&self) -> usize {
        self.generic_exceptions.len() + self.exceptions.len()
    }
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
}
