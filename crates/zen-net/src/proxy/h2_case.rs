//! 2026-12-16 用户令（m03973 没有死参数）：h2 入站→h1 出站回退路径的头名大小写合成表。
//!
//! 依据：`测试临时/11183_probe/sa_fidelity/h2_case_plan.md` §3.2 第 5 条 + 冻结表
//! `h2_case/mapping_table.json`（sha256 `677e99fe52431502…`；主线程 2026-12-15 17:08 裁决）：
//! - 标准/浏览器常见头按表 Title-Case；`content-type` 默认 `Content-Type`（裁决口径）；
//! - `sec-ch-ua*` 固定小写；`te` 回补时固定写 `TE`（`TE: trailers`）；
//! - 其余未知/自定义（作者）头保持小写（h2 线上本就是小写，调用方在 h1 的写法不可还原，
//!   属 allowed_diff）；Host/Connection 由合成前缀固定 `Host`/`Connection`。
//!
//! 性质：这是"按浏览器 h1 直连基准合成"，不是"还原原头大小写"（h2 线上恒小写，无大小写可还原）。
//! 落地（写通道 B1，不 fork 写侧）：把合成表放进请求扩展 `hyper::ext::HeaderCaseMap`，
//! hyper h1 客户端编码时按 `get_all` 逐值取原大小写（vendor hyper
//! `proto/h1/role.rs:1264` / `write_headers_original_case:1659`），未命中项回退
//! `title_case_headers`。h2→h2 不经过本表（h2 出站头名恒小写，原样保留线序与 `priority`）。
//! 表冻结：改表须按 `h2_case_plan.md` §11.4 走变更记录并重跑离线模型。

use http::header::HeaderName;
use http::HeaderMap;
use hyper::ext::HeaderCaseMap;

/// 冻结表 `mapping_table.json` → `canonical_case` 全量条目（小写名 → 合成原文）。
/// 未列入的未知/自定义头按规则保持小写（见 [`case_for`]）；`te` 单独处理为 `TE`。
const CANONICAL_CASE: &[(&str, &str)] = &[
    ("accept", "Accept"),
    ("accept-encoding", "Accept-Encoding"),
    ("accept-language", "Accept-Language"),
    ("access-control-request-headers", "Access-Control-Request-Headers"),
    ("access-control-request-method", "Access-Control-Request-Method"),
    ("cache-control", "Cache-Control"),
    ("connection", "Connection"),
    ("content-length", "Content-Length"),
    ("content-type", "Content-Type"),
    ("cookie", "Cookie"),
    ("host", "Host"),
    ("origin", "Origin"),
    ("pragma", "Pragma"),
    ("referer", "Referer"),
    ("sec-ch-ua", "sec-ch-ua"),
    ("sec-ch-ua-mobile", "sec-ch-ua-mobile"),
    ("sec-ch-ua-platform", "sec-ch-ua-platform"),
    ("sec-fetch-dest", "Sec-Fetch-Dest"),
    ("sec-fetch-mode", "Sec-Fetch-Mode"),
    ("sec-fetch-site", "Sec-Fetch-Site"),
    ("sec-fetch-user", "Sec-Fetch-User"),
    ("sec-websocket-extensions", "Sec-WebSocket-Extensions"),
    ("sec-websocket-key", "Sec-WebSocket-Key"),
    ("sec-websocket-version", "Sec-WebSocket-Version"),
    ("upgrade", "Upgrade"),
    ("upgrade-insecure-requests", "Upgrade-Insecure-Requests"),
    ("user-agent", "User-Agent"),
    ("x-alpha", "x-alpha"),
    ("x-cors-test", "x-cors-test"),
    ("x-dup", "x-dup"),
    ("x-mixed-case", "x-mixed-case"),
    ("x-zeta", "x-zeta"),
];

/// h2→h1 合成时该头名应写成的原文。`name` 是 `HeaderName`（恒小写）。
///
/// `te` 固定返回 `"TE"`（h2_case_plan §3.2 第 2 条：h2→h1 的 `te` 回补写 `TE: trailers`；
/// 该头不在冻结表内，若按未知头小写会写出 `te: trailers`，与验收 U2/F1–F5 的固定值不符）。
pub(crate) fn case_for(name: &HeaderName) -> String {
    let lower = name.as_str();
    if lower == "te" {
        return "TE".to_string();
    }
    for (key, value) in CANONICAL_CASE {
        if *key == lower {
            return (*value).to_string();
        }
    }
    lower.to_string()
}

/// 生成 `(头名, 合成原文)` 列表：同名多值各得一项，与 hyper `get_all` 逐值配对语义一致
/// （`write_headers_original_case` 对每个值 `names.next()` 取一个原文）。
pub(crate) fn synthetic_case_entries(headers: &HeaderMap) -> Vec<(HeaderName, String)> {
    let mut out = Vec::new();
    for name in headers.keys() {
        let count = headers.get_all(name).iter().count();
        let orig = case_for(name);
        for _ in 0..count {
            out.push((name.clone(), orig.clone()));
        }
    }
    out
}

/// 构造合成 `HeaderCaseMap`（供 `server::build_h1_request` 在 h2 入站、无入站头名大小写时注入）。
pub(crate) fn build_synthetic_case_map(headers: &HeaderMap) -> HeaderCaseMap {
    let mut map = HeaderCaseMap::synthesized();
    for (name, orig) in synthetic_case_entries(headers) {
        map.push_synthesized_case(name, &orig);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn h(name: &'static str) -> HeaderName {
        HeaderName::from_static(name)
    }

    /// H2-C1 表单元：冻结表逐项（Title / 固定小写 / content-type 裁决 / 未知小写 / TE）。
    #[test]
    fn table_matches_frozen_mapping_rules() {
        for (low, expect) in [
            ("user-agent", "User-Agent"),
            ("accept", "Accept"),
            ("accept-encoding", "Accept-Encoding"),
            ("accept-language", "Accept-Language"),
            ("cookie", "Cookie"),
            ("pragma", "Pragma"),
            ("cache-control", "Cache-Control"),
            ("content-length", "Content-Length"),
            ("content-type", "Content-Type"),
            ("origin", "Origin"),
            ("referer", "Referer"),
            ("upgrade-insecure-requests", "Upgrade-Insecure-Requests"),
            ("access-control-request-method", "Access-Control-Request-Method"),
            ("access-control-request-headers", "Access-Control-Request-Headers"),
            ("sec-fetch-site", "Sec-Fetch-Site"),
            ("sec-fetch-mode", "Sec-Fetch-Mode"),
            ("sec-fetch-user", "Sec-Fetch-User"),
            ("sec-fetch-dest", "Sec-Fetch-Dest"),
            ("sec-websocket-key", "Sec-WebSocket-Key"),
            ("sec-websocket-version", "Sec-WebSocket-Version"),
            ("sec-websocket-extensions", "Sec-WebSocket-Extensions"),
            ("upgrade", "Upgrade"),
            ("host", "Host"),
            ("connection", "Connection"),
            ("te", "TE"),
        ] {
            assert_eq!(case_for(&h(low)), expect, "表项 {low}");
        }
        for low in [
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "sec-ch-ua-full-version-list",
        ] {
            assert_eq!(case_for(&h(low)), low, "固定小写 {low}");
        }
        for low in [
            "x-dup",
            "x-mixed-case",
            "x-requested-with",
            "x-api-key",
            "x-alpha",
            "x-zeta",
            "priority",
            "priority-hint",
        ] {
            assert_eq!(case_for(&h(low)), low, "未知/自定义小写 {low}");
        }
    }

    /// 同名多值按值个数重复；头名顺序保持 `HeaderMap` 键序（h2 入站=线序）。
    #[test]
    fn synthetic_entries_repeat_per_value_and_preserve_name_order() {
        let mut hm = HeaderMap::new();
        hm.append(h("sec-ch-ua"), HeaderValue::from_static("v"));
        hm.append(h("accept"), HeaderValue::from_static("*/*"));
        hm.append(h("x-dup"), HeaderValue::from_static("one"));
        hm.append(h("x-dup"), HeaderValue::from_static("two"));
        hm.append(h("content-type"), HeaderValue::from_static("text/plain"));
        let entries = synthetic_case_entries(&hm);
        assert_eq!(
            entries,
            vec![
                (h("sec-ch-ua"), "sec-ch-ua".to_string()),
                (h("accept"), "Accept".to_string()),
                (h("x-dup"), "x-dup".to_string()),
                (h("x-dup"), "x-dup".to_string()),
                (h("content-type"), "Content-Type".to_string()),
            ]
        );
        // 空头集不 panic、映射为空。
        assert!(synthetic_case_entries(&HeaderMap::new()).is_empty());
    }

    /// 合成表可构造且不 panic（空集/单值/多值）；实际线上大小写由产品级回环测试验。
    #[test]
    fn build_synthetic_case_map_does_not_panic_on_empty_or_values() {
        let _ = build_synthetic_case_map(&HeaderMap::new());
        let mut hm = HeaderMap::new();
        hm.insert(h("host"), HeaderValue::from_static("localhost"));
        hm.insert(h("te"), HeaderValue::from_static("trailers"));
        let _ = build_synthetic_case_map(&hm);
    }
}
