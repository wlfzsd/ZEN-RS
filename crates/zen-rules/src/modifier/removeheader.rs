//! `$removeheader=`，对应 Go `rulemodifiers/removeheader.go` 与
//! `internal/networkrules/rulemodifiers_windows.go`（禁改头清单）。
//!
//! `$removeheader=request:name` 删请求头，`$removeheader=name` 删响应头。
//! 命中禁用清单时不报错、只记 WARNING 并放弃该修饰符（Go 的 ErrForbiddenHeader 语义）。

use once_cell::sync::Lazy;
use std::collections::HashSet;
use zen_core::types::{ReqInfo, ResInfo};

use crate::error::RuleError;
use crate::modifier::header::canonical_header_name;

/// Go: `forbiddenHeaders`（removeheader.go:32-90）。
static FORBIDDEN_HEADERS: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        "Access-Control-Allow-Origin",
        "Access-Control-Allow-Credentials",
        "Access-Control-Allow-Headers",
        "Access-Control-Allow-Methods",
        "Access-Control-Expose-Headers",
        "Access-Control-Max-Age",
        "Access-Control-Request-Headers",
        "Access-Control-Request-Method",
        "Origin",
        "Timing-Allow-Origin",
        "Allow",
        "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Opener-Policy",
        "Cross-Origin-Resource-Policy",
        "Content-Security-Policy",
        "Content-Security-Policy-Report-Only",
        "Expect-CT",
        "Feature-Policy",
        "Permissions-Policy",
        "Origin-Isolation",
        "Strict-Transport-Security",
        "Upgrade-Insecure-Requests",
        "X-Content-Type-Options",
        "X-Download-Options",
        "X-Frame-Options",
        "X-Permitted-Cross-Domain-Policies",
        "X-Powered-By",
        "X-XSS-Protection",
        "Public-Key-Pins",
        "Public-Key-Pins-Report-Only",
        "Sec-WebSocket-Key",
        "Sec-WebSocket-Extensions",
        "Sec-WebSocket-Accept",
        "Sec-WebSocket-Protocol",
        "Sec-WebSocket-Version",
        "Sec-Fetch-Mode",
        "Sec-Fetch-Dest",
        "Sec-Fetch-Site",
        "Sec-Fetch-User",
        "Referrer-Policy",
        "Content-Type",
        "Content-Length",
        "Accept",
        "Accept-Encoding",
        "Host",
        "Connection",
        "Transfer-Encoding",
        "Upgrade",
        "P3P",
    ]
    .into_iter()
    .collect()
});

/// 删头修饰符的目标侧。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderSide {
    Request,
    Response,
}

/// `$removeheader=` 修饰符。
#[derive(Debug, Clone)]
pub struct RemoveHeader {
    name: String,
    side: HeaderSide,
}

impl RemoveHeader {
    /// Go: `RemoveHeaderModifier.Parse`（removeheader.go:95）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let Some(value) = modifier.strip_prefix("removeheader=") else {
            return Err(RuleError::new(
                modifier,
                "modifier must start with removeheader=",
            ));
        };
        if value.is_empty() {
            return Err(RuleError::new(modifier, "empty header name"));
        }

        let (side, name) = match value.strip_prefix("request:") {
            Some(rest) => (HeaderSide::Request, rest),
            None => (HeaderSide::Response, value),
        };
        let name = canonical_header_name(name);

        if FORBIDDEN_HEADERS.contains(name.as_str()) {
            // Go 返回 ErrForbiddenHeader，上层只记 WARNING 并丢掉该修饰符
            // （removeheader.go:113-118）；这里同样用 Err 表达，由 rule 层降级为告警。
            return Err(RuleError::new(
                modifier,
                format!("cannot remove forbidden header: {}", name),
            ));
        }

        Ok(Self { name, side })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn side(&self) -> HeaderSide {
        self.side
    }

    /// 请求侧是否**有可能**改动（[`Self::modify_req`] 的零分配前置判定，与其前两行逐字对应）：
    /// 响应侧动作或请求里根本没有该头时恒无改动。供请求候选集提前剔除无效规则。
    pub fn may_modify_req(&self, req: &ReqInfo) -> bool {
        self.side == HeaderSide::Request && req.headers.get(&self.name).is_some()
    }

    /// Go: `RemoveHeaderModifier.ModifyReq`（removeheader.go:130）。
    pub fn modify_req(&self, req: &mut ReqInfo) -> bool {
        if self.side != HeaderSide::Request {
            return false;
        }
        if req.headers.get(&self.name).is_none() {
            return false;
        }
        req.headers.remove(&self.name);
        true
    }

    /// Go: `RemoveHeaderModifier.ModifyRes`（removeheader.go:141）。
    pub fn modify_res(&self, res: &mut ResInfo) -> bool {
        if self.side != HeaderSide::Response {
            return false;
        }
        if res.headers.get(&self.name).is_none() {
            return false;
        }
        res.headers.remove(&self.name);
        true
    }

    /// Go: `RemoveHeaderModifier.Cancels`（removeheader.go:152）。
    pub fn cancels(&self, other: &RemoveHeader) -> bool {
        self.side == other.side && self.name == other.name
    }
}
