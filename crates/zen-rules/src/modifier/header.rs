//! `$header=`，对应 Go `rulemodifiers/header.go`。
//!
//! 只在**响应**侧命中：`$header=name` 表示"响应里有这个头"，`$header=name:value`
//! 再加值约束（精确或 `/正则/`）。

use regex::Regex;
use std::sync::Arc;
use zen_core::types::ResInfo;

use crate::error::RuleError;
use crate::modifier::parseregexp::parse_regexp_shared;

/// `$header=` 修饰符。
#[derive(Debug, Clone, Default)]
pub struct Header {
    name: String,
    exact: String,
    /// 编译体共享（`regex_intern`）：同正文多规则共用一份 `Regex`。
    regexp: Option<Arc<Regex>>,
}

impl Header {
    /// Go: `HeaderModifier.Parse`（header.go:34）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let Some(eq_index) = modifier.find('=') else {
            return Err(RuleError::new(modifier, "modifier must contain a specifier"));
        };
        if eq_index + 1 >= modifier.len() {
            return Err(RuleError::new(modifier, "modifier must contain a specifier"));
        }
        let specifier = &modifier[eq_index + 1..];

        let parts: Vec<&str> = specifier.split(':').collect();
        let mut header = Self::default();

        match parts.len() {
            1 => {
                header.name = canonical_header_name(parts[0]);
            }
            2 => {
                header.name = canonical_header_name(parts[0]);
                if let Some(re) =
                    parse_regexp_shared(parts[1]).map_err(|e| RuleError::new(modifier, e))?
                {
                    header.regexp = Some(re);
                } else {
                    header.exact = parts[1].to_string();
                }
            }
            _ => {
                return Err(RuleError::new(
                    modifier,
                    "invalid specifier: header name cannot contain ':'",
                ))
            }
        }

        Ok(header)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn exact(&self) -> &str {
        &self.exact
    }

    pub fn regexp(&self) -> Option<&Regex> {
        self.regexp.as_deref()
    }

    /// Go: `HeaderModifier.ShouldMatchReq`（header.go:68）恒 false。
    pub fn matches_req(&self, _req: &zen_core::types::ReqInfo) -> bool {
        false
    }

    /// Go: `HeaderModifier.ShouldMatchRes`（header.go:73）。
    pub fn matches_res(&self, res: &ResInfo) -> bool {
        for raw in res.headers.get_all(&self.name).iter() {
            let Ok(value) = raw.to_str() else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            if let Some(re) = &self.regexp {
                if re.is_match(value) {
                    return true;
                }
                continue;
            }
            if !self.exact.is_empty() && value != self.exact {
                continue;
            }
            return true;
        }
        false
    }

    /// Go: `HeaderModifier.Cancels`（header.go:92）。
    pub fn cancels(&self, other: &Header) -> bool {
        if self.name != other.name || self.exact != other.exact {
            return false;
        }
        match (&self.regexp, &other.regexp) {
            (None, None) => true,
            (Some(a), Some(b)) => a.as_str() == b.as_str(),
            _ => false,
        }
    }
}

/// Go: `textproto.CanonicalMIMEHeaderKey` 的等价实现。
pub(crate) fn canonical_header_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for ch in name.chars() {
        if upper {
            out.extend(ch.to_uppercase());
        } else {
            out.extend(ch.to_lowercase());
        }
        upper = ch == '-';
    }
    out
}
