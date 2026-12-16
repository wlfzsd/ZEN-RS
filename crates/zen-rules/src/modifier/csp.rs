//! `$csp=`，对应 Go `rulemodifiers/csp.go`。
//!
//! - `$csp=<value>`：给响应**追加**一条 `Content-Security-Policy` 头；
//! - 裸 `$csp`：只在例外（`@@`）里有意义——表示取消同 pattern 的 csp 动作；
//! - `report-*` 指令一律拒绝（会造成浏览器上报风暴），与 Go 一致。

use zen_core::types::{ReqInfo, ResInfo};

use crate::error::RuleError;

/// CSP 头名。
pub const CSP_HEADER_NAME: &str = "Content-Security-Policy";

/// `$csp=` 修饰符。
#[derive(Debug, Clone, Default)]
pub struct Csp {
    value: String,
    cancel_all: bool,
}

impl Csp {
    /// Go: `CspModifier.Parse`（csp.go:22）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        if modifier == "csp" {
            return Ok(Self {
                value: String::new(),
                cancel_all: true,
            });
        }

        let Some(value) = modifier.strip_prefix("csp=") else {
            return Err(RuleError::new(modifier, "invalid csp modifier format"));
        };
        if value.is_empty() {
            return Err(RuleError::new(modifier, "empty csp value"));
        }
        if value.contains(',') || value.contains('$') {
            return Err(RuleError::new(
                modifier,
                "forbidden character in csp value",
            ));
        }

        // 拒绝 report-* 指令（csp.go:38-50）。
        for directive in value.split(';') {
            let name = directive.trim().to_ascii_lowercase();
            if name.starts_with("report-") {
                return Err(RuleError::new(
                    modifier,
                    "report-* directives are not allowed in csp value",
                ));
            }
        }

        Ok(Self {
            value: value.to_string(),
            cancel_all: false,
        })
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn is_cancel_all(&self) -> bool {
        self.cancel_all
    }

    /// Go: `CspModifier.ModifyReq`（csp.go:55）恒 false——csp 只作用于响应。
    pub fn modify_req(&self, _req: &mut ReqInfo) -> bool {
        false
    }

    /// Go: `CspModifier.ModifyRes`（csp.go:60）。
    pub fn modify_res(&self, res: &mut ResInfo) -> bool {
        if self.cancel_all {
            return false;
        }
        if let Ok(value) = http::HeaderValue::from_str(&self.value) {
            res.headers.append(CSP_HEADER_NAME, value);
            return true;
        }
        // 防御: 值里有非法头字符时放弃追加而不是 panic | 依据: csp.go:60-70 无此分支，
        // 上述 Parse 已挡掉 ','/'$' | 移除: 换成严格校验并在 Parse 期报错。
        false
    }

    /// Go: `CspModifier.Cancels`（csp.go:79）。
    pub fn cancels(&self, other: &Csp) -> bool {
        if self.cancel_all {
            return true;
        }
        self.value == other.value
    }
}
