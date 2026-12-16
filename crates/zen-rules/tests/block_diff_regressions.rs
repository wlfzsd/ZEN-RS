//! 2026-12-11 block_diff D 类（Go 与 Rust 拦截判定不一致）回归测试。
//!
//! 每条用例对应一类已定位根因，Go 侧真源＝`测试临时/wt_probe`：
//! 1. 覆盖去重把"惰性修饰符（`$stealth` 等）例外"当成宽覆盖 owner，吞掉窄的真例外
//!    （`internal/networkrules/coveragededup.go` covEligible）；
//! 2. 内容类型分类缺 "document"／无 Fetch Metadata 时应归 `Other`
//!    （`internal/networkrules/contenttype/contenttype.go:116-138`）；
//! 3. 条件型例外改为按请求白名单，取消所有已匹配主规则
//!    （`internal/networkrules/exceptionrule/exceptionrule.go:175-269`，B2/H3）。

use zen_core::types::ReqInfo;
use zen_rules::modifier::contenttype;
use zen_rules::NetworkRules;

fn engine(lines: &[&str]) -> NetworkRules {
    let net = NetworkRules::new();
    for line in lines {
        net.parse_rule(line, Some("test"))
            .unwrap_or_else(|err| panic!("解析失败 {line:?}: {err}"));
    }
    net
}

/// 走完整装载链（compact → badfilter → dedup），覆盖去重才有机会发生。
fn frozen_engine(lines: &[&str]) -> NetworkRules {
    let net = engine(lines);
    net.compact();
    net.apply_badfilters();
    net.dedup();
    net
}

#[test]
fn inert_modifier_exception_does_not_swallow_real_exception() {
    // 实测语料形态：`@@||bing.com^$stealth=ip|referrer|push`（惰性修饰符，永不命中网络层）
    // 曾被覆盖去重当成 `bing.com` 的 PureCaret owner，把
    // `@@||bing.com/fd/ls/GLinkPing.aspx?` 判为"被覆盖"删掉 ⇒ Rust 拦截、Go 放行。
    let net = frozen_engine(&[
        "||bing.com/fd/ls/GLinkPing.aspx?",
        "@@||bing.com^$stealth=ip|referrer|push",
        "@@||bing.com/fd/ls/GLinkPing.aspx?",
    ]);
    let mut req = ReqInfo::get("https://www.bing.com/fd/ls/GLinkPing.aspx?IG=1");
    assert!(
        !net.modify_req(&mut req).should_block,
        "真例外必须活着：惰性修饰符规则不得参与覆盖去重"
    );
}

#[test]
fn other_content_type_matches_request_without_fetch_metadata() {
    // Go：无 Fetch Metadata 的流量分类为 `Other`（contenttype.go:136-137），
    // 所以 `$other` 命中、`$image` 不命中；`Sec-Fetch-Dest: document` 分类为 Document，
    // `$other` 必须不命中（旧实现恰好相反：无头全 false、文档导航误命中）。
    let other = contenttype::parse_modifier("other").expect("$other 解析成功");
    let plain = ReqInfo::get("https://www.google.com/client_204?atyp=1&ei=425");
    // v3.3（条目 3）：单个 ContentType 结构体已并入位掩码；无 Fetch Metadata 时
    // 本移植按 `ReqInfo.req_type` 回退（block_diff D 类修复口径，见 contenttype::from_request）。
    assert!(
        contenttype::mask_matches(other, contenttype::from_request(&plain)),
        "无 Fetch Metadata ⇒ 归 Other"
    );

    let mut doc = ReqInfo::get("https://www.google.com/client_204?atyp=1&ei=425");
    doc.set_header("Sec-Fetch-Dest", "document");
    assert!(
        !contenttype::mask_matches(other, contenttype::from_request(&doc)),
        "文档导航不命中 $other"
    );

    let image = contenttype::parse_modifier("image").expect("$image 解析成功");
    assert!(
        !contenttype::mask_matches(image, contenttype::from_request(&plain)),
        "无 Fetch Metadata 不命中 $image"
    );
}

#[test]
fn condition_only_exception_cancels_every_matched_rule() {
    // Go B2/H3（exceptionrule.go:259-262）：`@@...$domain=` 这类条件型例外是**按请求
    // 白名单**——取消该请求上所有已匹配主规则，不要求主规则也带同款条件。
    // 旧结构性匹配要求"主规则也有 $domain"⇒ Rust 拦、Go 放行（bbc dotcom-ads.js 实测）。
    let net = engine(&[
        "||bbc.com/ngas/latest/dotcom-ads.js",
        "@@||gn-web-assets.api.bbc.com/ngas/*/dotcom-ads.js$domain=bbc.com",
    ]);
    let mut req = ReqInfo::get("https://gn-web-assets.api.bbc.com/ngas/latest/dotcom-ads.js");
    assert!(
        !net.modify_req(&mut req).should_block,
        "条件型例外必须按请求取消已匹配主规则"
    );
}

#[test]
fn important_rule_outranks_plain_exception() {
    // 反向看护：例外阶梯的第一道门（$important 优先级）不能被放宽。
    let net = engine(&[
        "||ads.test^$important",
        "@@||ads.test^",
    ]);
    let mut req = ReqInfo::get("https://ads.test/x.js");
    assert!(
        net.modify_req(&mut req).should_block,
        "$important 主规则必须压过不带 $important 的裸例外"
    );
}
