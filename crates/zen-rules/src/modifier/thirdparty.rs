//! `$third-party` / `$~third-party`，对应 Go `rulemodifiers/thirdparty.go`。
//!
//! Go 只认 `Sec-Fetch-Site`；本移植在没有该头时用 Referer 主机与目标主机比对做
//! 回退（zen-net 不保证补 fetch 元数据），无 Referer 视为第一方。

use zen_core::types::ReqInfo;

use crate::error::RuleError;

/// 第三方修饰符。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ThirdParty {
    inverted: bool,
}

impl ThirdParty {
    /// Go: `ThirdPartyModifier.Parse`（thirdparty.go:14）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        Ok(Self {
            inverted: modifier.starts_with('~'),
        })
    }

    pub fn is_inverted(&self) -> bool {
        self.inverted
    }

    /// Go: `ThirdPartyModifier.ShouldMatchReq`（thirdparty.go:21）。
    pub fn matches_req(&self, req: &ReqInfo) -> bool {
        self.matches_req_ctx(&crate::rule::ReqCtx::new(req))
    }

    /// [`Self::matches_req`] 的上下文版（热路径）：`Sec-Fetch-Site` 已小写、Referer 主机
    /// 已在上下文里解析好，不再每规则 `to_ascii_lowercase()` / `Url::parse`。
    pub fn matches_req_ctx(&self, ctx: &crate::rule::ReqCtx<'_>) -> bool {
        if let Some(site) = ctx.fetch_site() {
            return match site {
                "cross-site" => !self.inverted,
                "same-origin" | "same-site" => self.inverted,
                _ => false,
            };
        }

        // 防御: Go 在缺 Sec-Fetch-Site 时返回 false，会让 $third-party 规则在
        // zen-net 不补头的流量上整类失效 | 依据: thirdparty.go:21-31
        // | 移除: 代理层确认所有请求都带 Sec-Fetch-Site。
        match ctx.any_referer_host() {
            Some(referer_host) => {
                let third_party = !referer_host.eq_ignore_ascii_case(ctx.target_host());
                if self.inverted {
                    !third_party
                } else {
                    third_party
                }
            }
            // 无来源头按第一方处理（与 $strict-first-party 文档口径一致）。
            None => self.inverted,
        }
    }

    /// Go: `ThirdPartyModifier.ShouldMatchRes`（上游 thirdparty.go:37-45）：委托请求侧。
    ///
    /// v3.3（条目 3）：旧实现恒 false，响应侧 `$third-party` 永不命中；上游改为复用
    /// 请求侧逻辑（响应无关联请求时 false），与 `$method` / `$domain` 一致。
    pub fn matches_res(&self, req: Option<&ReqInfo>) -> bool {
        match req {
            Some(req) => self.matches_req(req),
            None => false,
        }
    }

    /// Go: `ThirdPartyModifier.Cancels`（thirdparty.go:37）。
    pub fn cancels(&self, other: &ThirdParty) -> bool {
        self.inverted == other.inverted
    }
}
