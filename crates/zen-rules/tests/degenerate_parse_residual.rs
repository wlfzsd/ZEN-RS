//! 退化规则（空/仅锚点 pattern、空修饰符值）解析口径取证（V33 残留项 R3）。
//!
//! 目的：复验者指出「退化规则（空 pattern）被接受，未与上游逐条对核」。本文件**只观测**我方
//! 解析器/引擎对退化输入的处置（接受/丢弃、接受成什么、对哪些请求命中、是否全局放行），不做
//! 裁决；口径对照表与上游 Go 源码锚点见 `docs/V33_RESIDUAL.md` R3 节，本文件是该表的可复跑
//! 取证入口。
//!
//! 运行：
//! ```text
//! build.ps1 test -p zen-rules --test degenerate_parse_residual -- --nocapture
//! ```
//!
//! 上游对照锚点（Go 只读，`internal/` 下）：
//! * `ruletree/ruletree.go:60-62` 空 pattern 在 `insertTree` 被静默丢弃（但空 pattern 更早在
//!   `rulestore.go:41` 进 `generic`，所以永远到不了这里）；`ruletree.go:68-71` `||`→
//!   `domainBoundaryRoot`、`|`→`anchorRoot`；`ruletree.go:82-88` 空 token 列表把值挂根节点自身；
//!   `ruletree.go:143` / `:164-165` 匹配时无条件遍历两个根 → 后果是「命中一切 URL」。
//! * `rulestore.go:41-44` `Trim(pattern,"*")==""` → `generic`（匹配一切）。
//! * `networkrules.go:61` `if clickedLink && !r.BlocksNavigations() { continue }`：`|`/`||` 无
//!   修饰符 → 不拦「用户点击的顶层导航」，`$all` 置了该标志 → 连导航一起拦。
//! * `rulemodifiers/domain.go:28`、`rulemodifiers/removeparam.go:36`：`=` 在末位 → 报错丢弃。

use zen_core::types::ReqInfo;
use zen_rules::NetworkRules;

/// 6 类退化输入（题面逐字）＋复验报告 §3.5 提到的同类旁证样本。
const CASES: &[(&str, &str)] = &[
    ("R3-1", "||^"),
    ("R3-2", "|||"),
    ("R3-3", "|"),
    ("R3-4", "@@"),
    ("R3-5", "$domain="),
    ("R3-6", "||example.com^$removeparam="),
    ("X-1", "||"),
    ("X-2", "@@||"),
    ("X-3", "$all"),
    ("X-4", "||example.com^$unknownmodifier"),
    ("X-5", "||example.com^$~"),
    ("X-6", "||example.com^$removeparam=~"),
    ("X-7", "//"),
];

const PROBE_URLS: &[&str] = &[
    "https://example.com/page?a=1&dsh=x",
    "https://other.org/deep/path?ref=y",
    "http://sub.example.com/",
];

/// 观察单条输入：解析结果、入库后原文形态、对 3 个探针 URL 的实际效果。
fn probe_once(tag: &str, line: &str) {
    let net = NetworkRules::new();
    match net.parse_rule(line, Some("degenerate")) {
        Ok(is_exception) => {
            let texts = net.all_rule_texts();
            let mut effects = Vec::new();
            for url in PROBE_URLS {
                let mut req = ReqInfo::get(url);
                let applied = net.modify_req(&mut req);
                let exempt = net.active_exemptions(&ReqInfo::get(url));
                effects.push(format!(
                    "{url} => blocked={} redirect={:?} exempt_empty={}",
                    applied.should_block,
                    applied.redirect_url,
                    exempt.is_empty()
                ));
            }
            println!(
                "[{tag}] input={line:?} => Ok(exception={is_exception}) stored={texts:?} \
                 primary={} exception_rules={} effects={}",
                net.primary_rules().len(),
                net.exception_rules().len(),
                effects.join(" ; ")
            );
        }
        Err(err) => println!("[{tag}] input={line:?} => Err({err})"),
    }
}

/// 组合场景：先放一条正常拦截规则，再看退化规则是否把它抵消/放大。
fn probe_combo(tag: &str, lines: &[&str], url: &str, nav: bool) -> String {
    let net = NetworkRules::new();
    for line in lines {
        if let Err(err) = net.parse_rule(line, Some("combo")) {
            return format!("[{tag}] 规则 {line:?} 解析失败: {err}");
        }
    }
    let mut req = ReqInfo::get(url);
    if nav {
        req.set_header("Sec-Fetch-User", "?1");
        req.set_header("Sec-Fetch-Dest", "document");
    }
    let applied = net.modify_req(&mut req);
    let exempt = net.active_exemptions(&ReqInfo::get(url));
    format!(
        "[{tag}] rules={lines:?} url={url} nav={nav} => blocked={} redirect={:?} \
         exempt(elemhide/generichide/specifichide/jsinject)={}/{}/{}/{}",
        applied.should_block,
        applied.redirect_url,
        exempt.elemhide,
        exempt.generichide,
        exempt.specifichide,
        exempt.jsinject
    )
}

#[test]
fn degenerate_inputs_observed() {
    println!("=== degenerate parse observation (ours) ===");
    for (tag, line) in CASES {
        probe_once(tag, line);
    }
    println!("=== combo: 退化例外是否全局放行 / 空 pattern 是否连导航一起拦 ===");
    let target = "https://ads.example.com/x?y=1";
    for (tag, lines) in [
        ("C-1", &["||ads.example.com^", "@@"][..]),
        ("C-2", &["||ads.example.com^", "@@||"][..]),
        ("C-3", &["||ads.example.com^", "@@$important"][..]),
    ] {
        println!("{}", probe_combo(tag, lines, target, false));
    }
    for (tag, lines) in [
        ("C-4", &["|"][..]),
        ("C-5", &["||"][..]),
        ("C-6", &["$all"][..]),
        ("C-7", &["||example.com^"][..]),
    ] {
        println!("{}", probe_combo(&format!("{tag}-plain"), lines, target, false));
        println!("{}", probe_combo(&format!("{tag}-nav"), lines, target, true));
    }
    println!("=== end ===");
}
