//! `$strict-first-party`/`$strict1p`、`$strict-third-party`/`$strict3p`，
//! 对应 Go `rulemodifiers/strictparty.go`（2026-10-08 B6）。
//!
//! 与 `$third-party` 的区别：按 referer 与目标主机的**完全相等**判，而不是
//! `Sec-Fetch-Site`——`sub.domain.com → domain.com` 属于 strict-third-party。

use url::Url;
use zen_core::types::ReqInfo;

use crate::error::RuleError;

/// 严格派对修饰符。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictParty {
    first_party: bool,
}

impl StrictParty {
    /// Go: `StrictPartyModifier.Parse`（strictparty.go:27）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        match modifier {
            "strict-first-party" | "strict1p" => Ok(Self { first_party: true }),
            "strict-third-party" | "strict3p" => Ok(Self { first_party: false }),
            other => Err(RuleError::new(
                other,
                format!("unexpected strict-party modifier {:?}", other),
            )),
        }
    }

    pub fn is_first_party(&self) -> bool {
        self.first_party
    }

    /// Go: `StrictPartyModifier.ShouldMatchReq`（strictparty.go:39）。
    pub fn matches_req(&self, req: &ReqInfo) -> bool {
        self.matches_req_ctx(&crate::rule::ReqCtx::new(req))
    }

    /// [`Self::matches_req`] 的上下文版（热路径）：Referer 主机已在上下文里解析好，
    /// 不再每规则做一次 `Url::parse` / `to_ascii_lowercase()`。
    pub fn matches_req_ctx(&self, ctx: &crate::rule::ReqCtx<'_>) -> bool {
        if !ctx.has_referer_header() {
            // 无 referer 视为第一方（AdGuard doc #strict-first-party-modifier）。
            return self.first_party;
        }
        let Some(host) = ctx.referer_header_host() else {
            // referer 不可解析时按"无 referer"处理（strictparty.go:47-50）。
            return self.first_party;
        };

        let same = host.eq_ignore_ascii_case(ctx.target_host());
        if self.first_party {
            same
        } else {
            !same
        }
    }

    /// Go: `StrictPartyModifier.ShouldMatchRes`（strictparty.go:59）恒 false。
    /// （Go 快照这里的签名与 `ConditionModifier` 接口不一致，见交付报告 BUG 候选 #2。）
    pub fn matches_res(&self, _req: Option<&ReqInfo>) -> bool {
        false
    }

    /// Go: `StrictPartyModifier.Cancels`（strictparty.go:64）。
    pub fn cancels(&self, other: &StrictParty) -> bool {
        self.first_party == other.first_party
    }
}

/// 取 URL 的主机名（小写）。Go: `RefererHostname`（strictparty.go:46）。
fn host_of_url(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    parsed.host_str().map(|h| h.to_ascii_lowercase())
}
