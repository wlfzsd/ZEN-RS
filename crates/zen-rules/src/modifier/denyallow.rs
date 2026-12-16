//! `$denyallow=`，对应 Go `rulemodifiers/denyallow.go`。
//!
//! 语义：`$denyallow=a.com|b.com` 表示"这条规则对 a.com/b.com 及其子域不生效"，
//! 即使模式本身（如 `*$script,denyallow=a.com`）匹配了它们。

use once_cell::sync::Lazy;
use regex::Regex;
use zen_core::types::ReqInfo;

use crate::error::RuleError;

/// Go: `denyallowDomainRegex=^[0-9a-z._-]+$`（denyallow.go:15）。
static DENYALLOW_DOMAIN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[0-9a-z._-]+$").expect("静态正则必然可编译")
});

/// `$denyallow=` 修饰符。
#[derive(Debug, Clone, Default)]
pub struct DenyAllow {
    domains: Vec<String>,
}

impl DenyAllow {    /// Go: `DenyAllowModifier.Parse`（denyallow.go:23）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let Some(eq_index) = modifier.find('=') else {
            return Err(RuleError::new(modifier, "invalid denyallow modifier"));
        };
        let value = &modifier[eq_index + 1..];

        let mut domains: Vec<String> = Vec::new();
        for part in value.split('|') {
            let part = part.trim();
            if part.is_empty() {
                return Err(RuleError::new(modifier, "empty domain"));
            }
            if !DENYALLOW_DOMAIN_RE.is_match(part) {
                return Err(RuleError::new(
                    modifier,
                    format!("invalid domain {:?}", part),
                ));
            }
            domains.push(part.to_string());
        }

        Ok(Self { domains })
    }

    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    /// Go: `DenyAllowModifier.ShouldMatchReq`（denyallow.go:52）：任一 domain 与
    /// 请求主机相同或是其后缀 → 返回 false（本规则对该域不生效）。
    pub fn matches_req(&self, req: &ReqInfo) -> bool {
        self.matches_req_ctx(&crate::rule::ReqCtx::new(req))
    }

    /// [`Self::matches_req`] 的上下文版（热路径）：主机已小写，且后缀判断不再 `format!` 分配。
    pub fn matches_req_ctx(&self, ctx: &crate::rule::ReqCtx<'_>) -> bool {
        let hostname = ctx.target_host();
        for domain in &self.domains {
            if hostname == domain.as_str() {
                return false;
            }
            // 等价于 `hostname.ends_with(&format!(".{domain}"))`，但不分配：
            // 长度必须严格大于 domain，且多出的那个字节正好是 '.'。
            if hostname.len() > domain.len()
                && hostname.ends_with(domain.as_str())
                && hostname.as_bytes()[hostname.len() - domain.len() - 1] == b'.'
            {
                return false;
            }
        }
        true
    }

    /// 响应侧：referer 可能指向被 deny 的域，但动作目标仍是请求主机——按目标主机判。
    /// 差异: Go `DenyAllowModifier.ShouldMatchRes`（denyallow.go:63）签名与接口冲突且恒
    /// false；本移植按"与请求侧同语义"实现，让 `$denyallow` 在响应动作上生效 | 依据:
    /// denyallow.go:52-63 | 移除: Go 侧修正签名后按修正版对齐。
    pub fn matches_res(&self, req: Option<&ReqInfo>, _res: &zen_core::types::ResInfo) -> bool {
        match req {
            Some(req) => self.matches_req(req),
            None => true,
        }
    }

    /// Go: `DenyAllowModifier.Cancels`（denyallow.go:74）：多重集相等。
    pub fn cancels(&self, other: &DenyAllow) -> bool {
        if self.domains.len() != other.domains.len() {
            return false;
        }
        let mut used = vec![false; other.domains.len()];
        for domain in &self.domains {
            let mut found = false;
            for (i, candidate) in other.domains.iter().enumerate() {
                if used[i] {
                    continue;
                }
                if domain == candidate {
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
