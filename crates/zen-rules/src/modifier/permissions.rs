//! `$permissions=`，对应 Go `rulemodifiers/permissions.go`。
//!
//! 与 `$csp` 同构：`$permissions=<value>` 追加 `Permissions-Policy` 头，裸
//! `$permissions` 只在例外里表示取消。差异：该修饰符**帧限定**（`IsFrameScoped`），
//! 只在 HTTPS 顶层文档/iframe 请求的响应上生效，避免对 XHR 响应乱加头。

use zen_core::types::{ReqInfo, ResInfo};

use crate::error::RuleError;

/// Permissions-Policy 头名。
pub const PERMISSIONS_HEADER_NAME: &str = "Permissions-Policy";

/// `$permissions=` 修饰符。
#[derive(Debug, Clone, Default)]
pub struct Permissions {
    value: String,
    cancel_all: bool,
}

impl Permissions {
    /// Go: `PermissionsModifier.Parse`（permissions.go:22）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        if modifier == "permissions" {
            return Ok(Self {
                value: String::new(),
                cancel_all: true,
            });
        }

        let Some(value) = modifier.strip_prefix("permissions=") else {
            return Err(RuleError::new(
                modifier,
                "invalid permissions modifier format",
            ));
        };
        if value.is_empty() {
            return Err(RuleError::new(modifier, "empty permissions value"));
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

    /// Go: `PermissionsModifier.IsFrameScoped`（permissions.go:44）恒 true。
    pub fn is_frame_scoped(&self) -> bool {
        true
    }

    /// Go: `PermissionsModifier.IsFrameLoad`（permissions.go:50）：
    /// 非 https / 缺 URL 时 fail-open；否则只认 document/frame/iframe。
    pub fn is_frame_load(&self, req: Option<&ReqInfo>) -> bool {
        let Some(req) = req else {
            return true;
        };
        if req.url.scheme() != "https" {
            return true;
        }
        match req.header("Sec-Fetch-Dest") {
            Some(dest) => matches!(dest.to_ascii_lowercase().as_str(), "document" | "iframe" | "frame"),
            None => false,
        }
    }

    /// Go: `PermissionsModifier.ModifyReq`（permissions.go:65）恒 false。
    pub fn modify_req(&self, _req: &mut ReqInfo) -> bool {
        false
    }

    /// Go: `PermissionsModifier.ModifyRes`（permissions.go:70）。
    pub fn modify_res(&self, res: &mut ResInfo) -> bool {
        if self.cancel_all {
            return false;
        }
        if let Ok(value) = http::HeaderValue::from_str(&self.value) {
            res.headers.append(PERMISSIONS_HEADER_NAME, value);
            return true;
        }
        // 防御: 非法头字符时放弃追加而不是 panic | 依据: permissions.go:70-80
        // | 移除: Parse 期加 HeaderValue 校验。
        false
    }

    /// Go: `PermissionsModifier.Cancels`（permissions.go:89）。
    pub fn cancels(&self, other: &Permissions) -> bool {
        if self.cancel_all {
            return true;
        }
        self.value == other.value
    }
}
