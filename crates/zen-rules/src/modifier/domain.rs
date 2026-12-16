//! `$domain=` / `$domain=~`，对应 Go `rulemodifiers/domain.go`。
//!
//! 三种条目形态：普通域名（含子域）、`*.` 通配 TLD（`example.*`）、`/正则/`。
//!
//! 差异: Go `DomainModifier.ShouldMatchRes`（domain.go:83）恒返回 false，但
//! `zen-desktop/internal/networkrules/response_domain_test.go:1-120`（B10 回归）
//! 要求 `$domain` 在响应路径按 referer / 目标域生效——本移植按回归测试实现
//! （referer 主机或目标主机命中即算匹配），Go 侧恒 false 是快照未接线导致的缺陷。

use regex::Regex;
use url::Url;
use zen_core::types::{ReqInfo, ResInfo};

use crate::error::RuleError;
use crate::modifier::parseregexp::parse_regexp;

/// 常见的"注册局二级"后缀，用于近似 publicsuffix.EffectiveTLDPlusOne。
/// Go 用完整 PSL；本移植只覆盖高频项，未命中时按最后两段处理。
/// 差异: 未移植完整 PSL 库（避免新依赖） | 依据: domain.go:24 | 移除: 引入 PSL 表。
const TWO_LEVEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "com.cn", "net.cn", "org.cn",
    "gov.cn", "edu.cn", "ac.cn", "com.tw", "org.tw", "com.hk", "com.au", "net.au", "org.au",
    "co.jp", "or.jp", "ne.jp", "co.kr", "or.kr", "co.in", "net.in", "org.in", "com.br",
    "com.mx", "com.ar", "co.nz", "org.nz", "co.za", "com.sg", "com.my", "co.id", "com.tr",
    "com.ua", "co.il", "com.es", "com.pl", "com.vn", "com.ph",
];

/// `$domain=` 修饰符。
#[derive(Debug, Clone, Default)]
pub struct Domain {
    entries: Vec<DomainEntry>,
    /// 是否含正向条目（无正向条目时语义为"除排除项外全部匹配"）。
    has_positive: bool,
    /// 是否含排除条目；没有时 `matches_hostname` 可单遍、命中即返回。
    has_negative: bool,
}

impl Domain {
    /// Go: `DomainModifier.Parse`（domain.go:38）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let Some(eq_index) = modifier.find('=') else {
            return Err(RuleError::new(modifier, "domain modifier must contain a value"));
        };
        if eq_index + 1 >= modifier.len() {
            return Err(RuleError::new(modifier, "invalid domain modifier"));
        }
        let value = &modifier[eq_index + 1..];

        let raw_entries = split_domain_entries(value);
        if raw_entries.is_empty() {
            return Err(RuleError::new(modifier, "invalid domain modifier"));
        }

        let mut entries: Vec<DomainEntry> = Vec::with_capacity(raw_entries.len());
        for mut entry in raw_entries {
            let negative = entry.starts_with('~');
            if negative {
                entry.remove(0);
            }
            entries.push(DomainEntry {
                negative,
                kind: DomainEntryKind::parse(&entry)?,
            });
        }

        let has_positive = entries.iter().any(|e| !e.negative);
        let has_negative = entries.iter().any(|e| e.negative);
        Ok(Self {
            entries,
            has_positive,
            has_negative,
        })
    }

    pub fn entries(&self) -> &[DomainEntry] {
        &self.entries
    }

    /// 是否整表取反（uBO 写法 `$domain=~a.com`）。判定以首个条目为准，
    /// 与 Go `strings.HasPrefix(value, "~")`（domain.go:36）一致。
    pub fn is_inverted(&self) -> bool {
        self.entries.first().map(|e| e.negative).unwrap_or(false)
    }

    /// 主机名是否落在本修饰符的**正向**条目上。
    /// 供 badfilter 域级部分禁用使用（Go `DomainModifier` 的条目匹配；
    /// 排除型条目不能用来"禁用目标规则"）。
    pub fn matches_host_entries(&self, hostname: &str) -> bool {
        self.entries
            .iter()
            .any(|e| !e.negative && e.kind.matches_domain(hostname))
    }

    /// Go: `DomainModifier.ShouldMatchReq`（domain.go:67）：有 Referer 时只看 Referer
    /// 主机（解析失败即不匹配），否则看目标主机。
    pub fn matches_req(&self, req: &ReqInfo) -> bool {
        self.matches_req_ctx(&crate::rule::ReqCtx::new(req))
    }

    /// [`Self::matches_req`] 的上下文版（热路径）：文档主机来自 [`crate::rule::ReqCtx`]，
    /// 不再每规则做一次 `header("Referer")` 查找 / `Url::parse` / `to_ascii_lowercase()` 分配。
    pub fn matches_req_ctx(&self, ctx: &crate::rule::ReqCtx<'_>) -> bool {
        match ctx.request_domain_host() {
            Some(hostname) => self.matches_hostname(hostname),
            // Referer 存在但不可解析 ⇒ 请求侧 $domain 一律不匹配（Go domain.go:67）。
            None => false,
        }
    }

    /// 响应侧：referer 主机或目标主机任一命中都算匹配（见模块头注释的差异说明）。
    pub fn matches_res(&self, req: Option<&ReqInfo>, _res: &ResInfo) -> bool {
        match req {
            Some(req) => self.matches_res_ctx(Some(&crate::rule::ReqCtx::new(req)), _res),
            None => false,
        }
    }

    /// [`Self::matches_res`] 的上下文版（热路径）。
    pub fn matches_res_ctx(
        &self,
        req: Option<&crate::rule::ReqCtx<'_>>,
        _res: &ResInfo,
    ) -> bool {
        let Some(ctx) = req else {
            return false;
        };
        // 文档域：有 Referer 用 Referer，否则用目标域；两者任一命中即可。
        let document_host = ctx.referer_header_host().unwrap_or_else(|| ctx.target_host());
        self.matches_hostname(document_host) || self.matches_hostname(ctx.target_host())
    }

    fn matches_hostname(&self, hostname: &str) -> bool {
        // uBO `$domain=a.com|~b.a.com` 语义：排除项优先，正向项任一命中即可；
        // 只有排除项（`$domain=~a.com`）= "除 a.com 以外都匹配"。
        // 差异: Go domain.go:41-43 对混合取反直接报错（`a.com|~b.a.com` 无法表达），
        // `docs/RULE_MATRIX.md` B9 要求支持排除项 | 依据: RULE_MATRIX.md:44
        // | 移除: 上游 Go 支持逐条排除后回退到整表取反。
        // 热路径：语料里 7250/7385 条 `$domain` 无排除项 ⇒ 单遍扫描、命中即返回；
        // 含排除项时先扫排除项（命中即 false），再扫正向项。结果与原三遍写法逐例等价
        // （tests::matrix_matches_legacy 对拍）。
        if !self.has_negative {
            if !self.has_positive {
                return true;
            }
            return self.entries.iter().any(|e| e.kind.matches_domain(hostname));
        }
        if self
            .entries
            .iter()
            .any(|e| e.negative && e.kind.matches_domain(hostname))
        {
            return false;
        }
        if self.has_positive {
            self.entries
                .iter()
                .any(|e| !e.negative && e.kind.matches_domain(hostname))
        } else {
            true
        }
    }

    /// Go: `DomainModifier.Cancels`（domain.go:105）：长度相同 + 取反一致 +
    /// 条目按**多重集**相等（Go 用逐项标记法，不是位置比较）。
    pub fn cancels(&self, other: &Domain) -> bool {
        if self.entries.len() != other.entries.len() || self.is_inverted() != other.is_inverted() {
            return false;
        }
        let mut used = vec![false; other.entries.len()];
        for entry in &self.entries {
            let mut found = false;
            for (i, candidate) in other.entries.iter().enumerate() {
                if used[i] {
                    continue;
                }
                if entry.equal(candidate) {
                    used[i] = true;
                    found = true;
                    break;
                }
            }
            if !found {
                return false;
            }
        }
        true
    }
}

/// 单个域名条目。
#[derive(Debug, Clone)]
pub struct DomainEntry {
    /// `~` 前缀：排除项（uBO 写法）。
    negative: bool,
    kind: DomainEntryKind,
}

impl DomainEntry {
    pub fn is_negative(&self) -> bool {
        self.negative
    }

    pub fn kind(&self) -> &DomainEntryKind {
        &self.kind
    }

    fn equal(&self, other: &DomainEntry) -> bool {
        self.negative == other.negative && self.kind.equal(&other.kind)
    }
}

/// 条目形态。
#[derive(Debug, Clone)]
pub enum DomainEntryKind {
    /// 普通域名：等值或以 `.` 为边界的后缀。
    Regular(String),
    /// `example.*`：公共后缀前一段相等。
    Tld(String),
    /// `/正则/`：直接匹配主机名。
    Regexp(Regex),
}

impl DomainEntryKind {
    /// Go: `DomainEntry.Parse`（domain.go:141）。
    fn parse(entry: &str) -> Result<Self, RuleError> {
        if entry.is_empty() {
            return Err(RuleError::new(entry, "empty domain entry"));
        }

        if let Some(re) = parse_regexp(entry).map_err(|e| RuleError::new(entry, e))? {
            return Ok(Self::Regexp(re));
        }

        if let Some(tld) = entry.strip_suffix(".*") {
            if tld.is_empty() {
                return Err(RuleError::new(entry, "empty tld"));
            }
            return Ok(Self::Tld(tld.to_string()));
        }

        Ok(Self::Regular(entry.to_string()))
    }

    /// Go: `DomainEntry.MatchDomain`（domain.go:157）。
    fn matches_domain(&self, domain: &str) -> bool {
        match self {
            Self::Regular(regular) => {
                // 等价于 `domain == regular || domain.ends_with(&format!(".{regular}"))`，
                // 但不做每次比较一次的字符串分配（与 denyallow.rs 同式）。
                let d = domain.as_bytes();
                let r = regular.as_bytes();
                if d == r {
                    return true;
                }
                d.len() > r.len()
                    && d[d.len() - r.len() - 1] == b'.'
                    && &d[d.len() - r.len()..] == r
            }
            Self::Tld(tld) => match effective_tld_plus_one(domain) {
                Some(suffix) => match suffix.find('.') {
                    Some(index) => &suffix[..index] == tld.as_str(),
                    None => false,
                },
                None => false,
            },
            Self::Regexp(re) => re.is_match(domain),
        }
    }

    fn equal(&self, other: &DomainEntryKind) -> bool {
        match (self, other) {
            (Self::Regular(a), Self::Regular(b)) => a == b,
            (Self::Tld(a), Self::Tld(b)) => a == b,
            (Self::Regexp(a), Self::Regexp(b)) => a.as_str() == b.as_str(),
            _ => false,
        }
    }
}

/// 把 `$domain=` 的值拆成条目。Go 用 `domainModifierRegex` 的 `FindAllString`
/// （从左到下个 `|` 之外的最长匹配），这里用等价的手写扫描，避免正则回溯差异。
fn split_domain_entries(value: &str) -> Vec<String> {
    let bytes = value.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'|' {
            i += 1;
            continue;
        }

        let start = i;
        let body = if bytes[i] == b'~' { i + 1 } else { i };

        // 正则条目：`~?/.../`，贪婪取剩余串里最后一个 '/'（与 Go `(/.*)` 等价）。
        if body < bytes.len() && bytes[body] == b'/' {
            if let Some(last) = value[body..].rfind('/') {
                let end = body + last;
                out.push(value[start..=end].to_string());
                i = end + 1;
                continue;
            }
            // 防御: 没有闭合斜杠时按普通片段处理，与 Go 分支回退 `[^|]+` 一致
            // | 依据: domain.go:27 | 移除: 语料里出现未闭合正则条目时改为报错。
        }

        let mut end = body;
        while end < bytes.len() && bytes[end] != b'|' {
            end += 1;
        }
        out.push(value[start..end].to_string());
        i = end;
    }

    out
}

/// 近似 `publicsuffix.EffectiveTLDPlusOne`：`www.example.co.uk` → `example.co.uk`。
///
/// 返回 `domain` 的借用切片（不分配）；调用方按 `&str` 使用。
pub(crate) fn effective_tld_plus_one(domain: &str) -> Option<&str> {
    let domain = domain.trim_end_matches('.');
    let last_dot = domain.rfind('.')?;
    // 最后两段的起点：最后一个 '.' 之前的那个 '.' 之后（没有则从 0 开始）。
    let last_two_start = domain[..last_dot].rfind('.').map(|i| i + 1).unwrap_or(0);
    let last_two = &domain[last_two_start..];
    if !TWO_LEVEL_SUFFIXES.contains(&last_two) {
        return Some(last_two);
    }
    if last_two_start == 0 {
        // 只有两段（如 `co.uk`）⇒ 无 eTLD+1。
        return None;
    }
    // 三段起取最后三段；原实现 `labels.len() < 3` 判空与 `.` 前缀等边界由上述切片对齐。
    let before = &domain[..last_two_start - 1];
    let third_start = before.rfind('.').map(|i| i + 1).unwrap_or(0);
    Some(&domain[third_start..])
}

/// 取 URL 主机名（小写）。Go: `RefererHostname`（domain.go:196）。
pub(crate) fn host_of(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    parsed.host_str().map(|h| h.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::ReqCtx;
    use http::Method;
    use zen_core::types::ReqInfo;

    fn dom(spec: &str) -> Domain {
        Domain::parse(&format!("domain={spec}")).expect("domain 解析应成功")
    }

    /// 参考实现（优化前的三遍扫描 + `format!` 版本），用于逐例对拍新实现语义。
    fn legacy_effective_tld_plus_one(domain: &str) -> Option<String> {
        let domain = domain.trim_end_matches('.');
        let labels: Vec<&str> = domain.split('.').collect();
        if labels.len() < 2 {
            return None;
        }
        let last_two = labels[labels.len() - 2..].join(".");
        if TWO_LEVEL_SUFFIXES.contains(&last_two.as_str()) {
            if labels.len() < 3 {
                return None;
            }
            return Some(labels[labels.len() - 3..].join("."));
        }
        Some(last_two)
    }

    fn legacy_matches_domain(kind: &DomainEntryKind, domain: &str) -> bool {
        match kind {
            DomainEntryKind::Regular(regular) => {
                domain == regular || domain.ends_with(&format!(".{}", regular))
            }
            DomainEntryKind::Tld(tld) => match legacy_effective_tld_plus_one(domain) {
                Some(suffix) => match suffix.find('.') {
                    Some(index) => &suffix[..index] == tld.as_str(),
                    None => false,
                },
                None => false,
            },
            DomainEntryKind::Regexp(re) => re.is_match(domain),
        }
    }

    fn legacy_matches_hostname(d: &Domain, hostname: &str) -> bool {
        let has_positive = d.entries.iter().any(|e| !e.negative);
        let positive_match = d
            .entries
            .iter()
            .any(|e| !e.negative && legacy_matches_domain(&e.kind, hostname));
        let negative_match = d
            .entries
            .iter()
            .any(|e| e.negative && legacy_matches_domain(&e.kind, hostname));
        if negative_match {
            return false;
        }
        if has_positive {
            positive_match
        } else {
            true
        }
    }

    #[test]
    fn regular_exact_and_subdomain_boundary() {
        let d = dom("example.com");
        assert!(d.matches_hostname("example.com"));
        assert!(d.matches_hostname("www.example.com"));
        assert!(d.matches_hostname("a.b.example.com"));
        assert!(!d.matches_hostname("notexample.com"));
        assert!(!d.matches_hostname("example.com.evil.org"));
        assert!(!d.matches_hostname("example.co"));
        assert!(!d.matches_hostname("example.co.uk"));
        assert!(!d.matches_hostname(""));
        assert!(!d.matches_hostname("."));
        // 原始 matches_hostname 对大小写敏感（大小写归一由 ReqCtx 的目标主机负责）。
        assert!(!d.matches_hostname("EXAMPLE.COM"));
        assert!(!d.matches_hostname("www.EXAMPLE.com"));
    }

    #[test]
    fn regular_trailing_dot_is_not_a_boundary() {
        let d = dom("example.com");
        assert!(!d.matches_hostname("www.example.com."));
        assert!(!d.matches_hostname("example.com."));
        // 条目本身带尾点时仍按字面等值/后缀语义。
        let d2 = dom("example.com.");
        assert!(d2.matches_hostname("example.com."));
        assert!(d2.matches_hostname("www.example.com."));
        assert!(!d2.matches_hostname("www.example.com"));
    }

    #[test]
    fn tld_wildcard_uses_effective_tld_plus_one() {
        let d = dom("example.*");
        assert!(d.matches_hostname("example.com"));
        assert!(d.matches_hostname("www.example.com"));
        assert!(d.matches_hostname("example.co.uk"));
        assert!(d.matches_hostname("www.example.co.uk"));
        assert!(d.matches_hostname("example.co.jp"));
        // 尾点：eTLD+1 计算前先 trim 尾点。
        assert!(d.matches_hostname("www.example.com."));
        // 公共后缀两段但没有第三段 ⇒ 无 eTLD+1。
        assert!(!d.matches_hostname("co.uk"));
        assert!(!d.matches_hostname("com"));
        assert!(!d.matches_hostname("example"));
        assert!(!d.matches_hostname("notexample.com"));
        assert!(!d.matches_hostname("example.com.evil.org"));
        assert!(!d.matches_hostname("www.example.com.evil.co.uk"));
    }

    #[test]
    fn regexp_entry_matches_hostname_directly() {
        let d = dom(r"/^ads\./");
        assert!(d.matches_hostname("ads.example.com"));
        assert!(!d.matches_hostname("x.ads.example.com"));
        assert!(!d.matches_hostname("example.com"));
        let d2 = dom("/tracker/");
        assert!(d2.matches_hostname("cdn.tracker.net"));
        assert!(!d2.matches_hostname("cdn.example.com"));
    }

    #[test]
    fn negation_only_inverts_and_overrides() {
        let d = dom("~example.com");
        assert!(!d.matches_hostname("example.com"));
        assert!(!d.matches_hostname("www.example.com"));
        assert!(d.matches_hostname("other.com"));
        assert!(d.matches_hostname("notexample.com"));

        let d2 = dom("~a.com|~b.com");
        assert!(!d2.matches_hostname("a.com"));
        assert!(!d2.matches_hostname("x.b.com"));
        assert!(d2.matches_hostname("c.com"));

        // 混合：排除项优先于正向项（RULE_MATRIX B9）。
        let d3 = dom("example.com|~sub.example.com");
        assert!(d3.matches_hostname("example.com"));
        assert!(d3.matches_hostname("www.example.com"));
        assert!(!d3.matches_hostname("sub.example.com"));
        assert!(!d3.matches_hostname("deep.sub.example.com"));
        assert!(!d3.matches_hostname("other.com"));

        // 默认构造（空条目表）：按旧语义视为全匹配。
        assert!(Domain::default().matches_hostname("anything.example"));
    }

    #[test]
    fn idn_and_multibyte_entries_do_not_panic() {
        let d = dom("bücher.de");
        assert!(d.matches_hostname("bücher.de"));
        assert!(d.matches_hostname("www.bücher.de"));
        assert!(!d.matches_hostname("xbücher.de"));
        assert!(!d.matches_hostname("www.xn--bcher-kva.de"));

        let d2 = dom("例え.jp");
        assert!(d2.matches_hostname("例え.jp"));
        assert!(d2.matches_hostname("www.例え.jp"));
        assert!(!d2.matches_hostname("a例え.jp"));
        assert!(!d2.matches_hostname("例え.jp.evil.org"));

        let d3 = dom("xn--bcher-kva.de");
        assert!(d3.matches_hostname("www.xn--bcher-kva.de"));

        let d4 = dom("例え.*");
        assert!(d4.matches_hostname("www.例え.jp"));
        assert!(d4.matches_hostname("www.例え.co.uk"));
        assert!(!d4.matches_hostname("www.別.jp"));
    }

    #[test]
    fn matches_host_entries_ignores_negative_entries() {
        let d = dom("a.com|~b.a.com");
        assert!(d.matches_host_entries("a.com"));
        assert!(d.matches_host_entries("x.a.com"));
        assert!(d.matches_host_entries("b.a.com"));
        assert!(!d.matches_host_entries("c.com"));
        let only_neg = dom("~example.com");
        assert!(!only_neg.matches_host_entries("example.com"));
        assert!(!only_neg.matches_host_entries("www.example.com"));
    }

    #[test]
    fn effective_tld_plus_one_borrowed_matches_legacy() {
        let inputs = [
            "www.example.co.uk",
            "co.uk",
            "a.b.c",
            "x",
            ".com",
            "..co.uk",
            "a..co.uk",
            "www.example.com.",
            "a.b.",
            "com",
            "",
            "www.co.uk",
            "x.y.co.uk",
            "example.co.uk",
            "foo.com",
            "a.b.com",
            "foo.bar.co.uk.",
            "com.",
            "a.",
            "a..b",
            "...",
            "a.b.c.d",
            "www.example.com.cn",
            "例え.jp",
            "www.例え.co.uk",
        ];
        for input in inputs {
            let got = effective_tld_plus_one(input).map(str::to_string);
            let want = legacy_effective_tld_plus_one(input);
            assert_eq!(got, want, "eTLD+1 对 {input:?} 不一致");
        }
    }

    #[test]
    fn matrix_matches_legacy() {
        let specs = [
            "example.com",
            "a.com|b.com|sub.c.org",
            "example.com|~sub.example.com",
            "~example.com",
            "~a.com|~b.com|x.org",
            "example.*",
            "example.*|~ads.example.*|other.com",
            "co.uk|example.co.uk",
            r"/^ads\./",
            r"~x.example|/^ads\./",
            "bücher.de|例え.jp",
            "xn--bcher-kva.de",
            "example.com|www.example.com|a.b.example.com|sub.example.com|deep.sub.example.com|\
             other.com|x.other.com|ads.example.com|ads.example.co.uk|x.ads.example.com|tracker.ads.example.com",
        ];
        let hosts = [
            "example.com",
            "www.example.com",
            "a.b.example.com",
            "notexample.com",
            "example.com.evil",
            "example.co",
            "example.co.uk",
            "example.com.evil.org",
            "example.com.0.0.1",
            "example",
            "co.uk",
            "www.example.co.uk",
            "sub.example.co.uk",
            "example.co.jp",
            "example.com.",
            "www.example.com.",
            "EXAMPLE.COM",
            "WWW.EXAMPLE.COM",
            "a.com",
            "x.a.com",
            "b.com",
            "b.a.com",
            "sub.c.org",
            "c.org",
            "sub.example.com",
            "deep.sub.example.com",
            "other.com",
            "x.other.com",
            "ads.example.com",
            "x.ads.example.com",
            "ads.example.co.uk",
            "tracker.ads.example.com",
            "cdn.tracker.net",
            "bücher.de",
            "www.bücher.de",
            "xbücher.de",
            "例え.jp",
            "www.例え.jp",
            "a例え.jp",
            "xn--bcher-kva.de",
            "www.xn--bcher-kva.de",
            "x.example",
            "",
            ".",
            "..",
        ];
        for spec in specs {
            let d = dom(spec);
            for host in hosts {
                assert_eq!(
                    d.matches_hostname(host),
                    legacy_matches_hostname(&d, host),
                    "spec={spec:?} host={host:?} 新旧语义不一致"
                );
                assert_eq!(
                    d.matches_host_entries(host),
                    d.entries
                        .iter()
                        .any(|e| !e.negative && legacy_matches_domain(&e.kind, host)),
                    "spec={spec:?} host={host:?} matches_host_entries 语义不一致"
                );
            }
        }
    }

    #[test]
    fn matches_req_ctx_case_referer_and_invalid_referer() {
        // 目标主机大小写归一（ReqCtx 负责小写），无 Referer 时按目标主机判。
        let req = ReqInfo::new(Method::GET, "https://WWW.Example.COM/ads.js");
        let ctx = ReqCtx::new(&req);
        assert!(dom("example.com").matches_req_ctx(&ctx));
        assert!(dom("www.example.com").matches_req_ctx(&ctx));
        assert!(!dom("other.com").matches_req_ctx(&ctx));

        // 有 Referer 时只看 Referer 主机（子域命中父域条目）。
        let mut req_ref = ReqInfo::new(Method::GET, "https://target.test/ads.js");
        req_ref.set_header("Referer", "https://Sub.Example.COM/page");
        let ctx_ref = ReqCtx::new(&req_ref);
        assert!(dom("sub.example.com").matches_req_ctx(&ctx_ref));
        assert!(dom("example.com").matches_req_ctx(&ctx_ref));
        assert!(!dom("target.test").matches_req_ctx(&ctx_ref));
        assert!(!dom("other.com").matches_req_ctx(&ctx_ref));

        // Referer 存在但不可解析 ⇒ 请求侧 `$domain` 一律不匹配（Go domain.go:67）。
        let mut req_bad = ReqInfo::new(Method::GET, "https://example.com/ads.js");
        req_bad.set_header("Referer", "not a url");
        let ctx_bad = ReqCtx::new(&req_bad);
        assert!(!dom("example.com").matches_req_ctx(&ctx_bad));

        // 有 Referer 但为空串 ⇒ 视同无 Referer，回退目标主机。
        let mut req_empty = ReqInfo::new(Method::GET, "https://example.com/ads.js");
        req_empty.set_header("Referer", "");
        let ctx_empty = ReqCtx::new(&req_empty);
        assert!(dom("example.com").matches_req_ctx(&ctx_empty));
    }
}
