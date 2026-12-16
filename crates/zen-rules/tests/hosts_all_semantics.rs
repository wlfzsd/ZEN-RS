//! v3.3 语义对齐（条目 1）：hosts 行展开成 `||<host>^$all`，语义＝拦一切内容类型。
//!
//! 上游锚点（e9f2455）：`internal/networkrules/parse.go:35-46` —— hosts 行解析出 host
//! 后拼 `"||"+host+"^"+modifiers`，modifiers 固定为 `"$all"`；上游测试
//! `internal/networkrules/networkrules_test.go:702-738` 的 "hosts entry blocks
//! clicked link / script / no-fetch-metadata" 三例。
//!
//! 我方旧锚点：`crates/zen-rules/src/networkrules.rs:529-543`（旧实现拼 `$document`）。
//!
//! `$document` 旧语义的显式说明（对应任务书"若上游彻底移除该语义"的核对结论）：
//! **上游没有移除 `$document`**，`contenttype.go` 仍把它定义为 Document 内容类型位；
//! 改变的只是 hosts 行的展开结果。我方 `$document` 目前只是"文档门"标志
//! （`rule.rs:385-398 document_gate_ok_ctx`），**不带内容类型掩码**，所以旧行为也拦
//! XHR——属"碰巧一致"。v3.3 条目 3 把内容类型收敛成掩码后，`$document` 会真正变成
//! "只拦文档"，因此 hosts 必须改用 `$all` 才能继续"拦一切"；本文件的断言就是这个
//! 语义的守卫（条目 3 落地后仍然必须全绿）。

use zen_core::types::ReqInfo;
use zen_rules::NetworkRules;

fn net_with_hosts_line() -> NetworkRules {
    let net = NetworkRules::new();
    net.parse_rule("0.0.0.0 ads.example.com", Some("hosts-test"))
        .expect("hosts 行必须能解析");
    net
}

fn req_with_dest(url: &str, dest: &str) -> ReqInfo {
    let mut req = ReqInfo::get(url);
    req.set_header("Sec-Fetch-Dest", dest);
    req
}

#[test]
fn hosts_entry_expands_to_all_modifier() {
    let net = net_with_hosts_line();
    let texts = net.all_rule_texts();
    assert!(
        texts.iter().any(|t| t == "||ads.example.com^$all"),
        "hosts 行必须按上游展开成 `||<host>^$all`（上游 parse.go:35-46）；实际规则：{texts:?}"
    );
}

#[test]
fn hosts_entry_blocks_xhr_request() {
    let net = net_with_hosts_line();
    // `Sec-Fetch-Dest: empty` 是 Fetch/XHR 的取值（contenttype.FromRequest 归 Other）；
    // 上游用例 "hosts entry blocks clicked link/script" 的同一语义。
    let mut req = req_with_dest("https://ads.example.com/collect", "empty");
    assert!(
        net.modify_req(&mut req).should_block,
        "hosts 名单条目必须拦 XHR（上游 $all 语义）"
    );
}

#[test]
fn hosts_entry_blocks_subresource_types() {
    let net = net_with_hosts_line();
    for (dest, url) in [
        ("script", "https://ads.example.com/a.js"),
        ("image", "https://ads.example.com/a.png"),
        ("stylesheet", "https://ads.example.com/a.css"),
        ("iframe", "https://ads.example.com/frame"),
    ] {
        let mut req = req_with_dest(url, dest);
        assert!(
            net.modify_req(&mut req).should_block,
            "hosts 名单条目必须拦 Sec-Fetch-Dest={dest} 的子资源"
        );
    }
}

#[test]
fn hosts_entry_blocks_request_without_fetch_metadata() {
    let net = net_with_hosts_line();
    // 没有任何 Fetch Metadata 头 ⇒ contenttype 归 Unknown；`$all` 掩码为 0，必须命中。
    let mut req = ReqInfo::get("https://ads.example.com/beacon");
    assert!(
        net.modify_req(&mut req).should_block,
        "hosts 名单条目必须拦无 Fetch Metadata 的请求（上游 $all 含 Unknown）"
    );
}

#[test]
fn hosts_entry_blocks_user_navigation() {
    let net = net_with_hosts_line();
    let mut req = req_with_dest("https://ads.example.com/", "document");
    req.set_header("Sec-Fetch-User", "?1");
    assert!(
        net.modify_req(&mut req).should_block,
        "hosts 名单条目必须拦顶层导航（$all 的文档门放行）"
    );
}

#[test]
fn hosts_entry_keeps_caret_boundary() {
    let net = net_with_hosts_line();
    for sibling in ["https://ads.example.com.au/", "https://example.com/"] {
        let mut req = ReqInfo::get(sibling);
        assert!(
            !net.modify_req(&mut req).should_block,
            "`||ads.example.com^` 不应拦 {sibling}（caret 边界）"
        );
    }
}
