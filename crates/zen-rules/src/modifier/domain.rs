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

        Ok(Self { entries })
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
        let has_positive = self.entries.iter().any(|e| !e.negative);
        let positive_match = self
            .entries
            .iter()
            .any(|e| !e.negative && e.kind.matches_domain(hostname));
        let negative_match = self
            .entries
            .iter()
            .any(|e| e.negative && e.kind.matches_domain(hostname));

        if negative_match {
            return false;
        }
        if has_positive {
            positive_match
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
                domain == regular || domain.ends_with(&format!(".{}", regular))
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
pub(crate) fn effective_tld_plus_one(domain: &str) -> Option<String> {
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

/// 取 URL 主机名（小写）。Go: `RefererHostname`（domain.go:196）。
pub(crate) fn host_of(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    parsed.host_str().map(|h| h.to_ascii_lowercase())
}
