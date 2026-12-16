//! S-B6 residual E2E 夹具：压缩文档注入组合 + F-B6.5b 响应头矩阵（`--features real-rules`）。
//!
//! 2026-12-15 用户令：11183 原请求保真 S4 residual 第 7 项（`s4_verify_report.md` §8.7：
//! 「压缩文档注入组合/no-store/private/弱 ETag 的端到端夹具未覆盖，仅 real-rules 10/10 与
//! validators 单测；`s3_b6_assert` 夹具仅 `max-age=60`」）。
//!
//! 覆盖面（5 内容形态 × 3 命中场景 × 7 响应头组合 = 105 格）：
//! * 内容形态：JS（identity）、XHTML gzip、JSON gzip、HTML（identity）、HTML gzip；
//! * 命中场景：`HitChanged`（命中规则且正文改写/注入）、`HitNoToken`（命中主机但正文无 token：
//!   非 HTML 正文不变；HTML 仅元素隐藏注入）、`NoHitArm`（规则只匹配 other.invalid：字节级不动）；
//! * 响应头组合：强 ETag `"abc"`、弱 ETag `W/"abc"`、`Cache-Control: private, max-age=60`、
//!   `Cache-Control: no-store`、无 ETag、无 Cache-Control、裸响应（无 ETag 且无 Cache-Control）。
//!
//! 判据（F-B6.5b，`crates/zen-filter/src/httprewrite.rs:462-514`）：
//! * 命中且正文变化：ETag 存在→按最终线上字节重算（弱 ETag 保留 `W/`）；Cache-Control 存在且
//!   不含 `no-store`→`no-cache`（含 `private` 时 `no-cache, private`）；`no-store` 原值不动；
//!   缺失的头不新增；
//! * 未命中或正文未变：正文逐字节不动、ETag/Cache-Control/Content-Encoding 原样不动；
//! * gzip：解压后必须含改写/注入内容，`Content-Encoding: gzip` 保留，解压长度与期望一致；
//!   注入路径的 `Content-Length` 与线上 body 字节数一致（正文规则改写路径的 framing 由
//!   `crates/zen-net/src/proxy/server.rs:3744-3750` 在 `body_changed` 时重算，引擎层不设置 CL）。
//!
//! 运行：`cargo test -p zen-filter --features real-rules --test s3_b6_compression_e2e_test`

#![cfg(feature = "real-rules")]

use std::io::{Read, Write};
use std::sync::Arc;

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use zen_core::types::{ReqInfo, ResInfo};
use zen_filter::rules_backend::ZenRulesBackend;
use zen_filter::FilterEngine;

const XHTML_PLAIN: &str = r#"<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml"><head><title>t</title></head><body><p>XADMARK</p></body></html>"#;
const XHTML_NO_TOKEN: &str = r#"<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml"><head><title>t</title></head><body><p>plain</p></body></html>"#;
const XHTML_REPLACED: &str = r#"<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml"><head><title>t</title></head><body><p>XREPLACED</p></body></html>"#;
const JSON_PLAIN: &str = r#"{"ad":{"id":1},"keep":"KEEP"}"#;
const JSON_NO_TOKEN: &str = r#"{"keep":"KEEP"}"#;
const JS_PLAIN: &str = r#"var marker = "JADMARK";"#;
const JS_NO_TOKEN: &str = r#"var marker = "JNONE";"#;
const JS_REPLACED: &str = r#"var marker = "JREPLACED";"#;
const HTML_PLAIN: &str = r#"<!doctype html><html><head></head><body>HADMARK</body></html>"#;
const HTML_NO_TOKEN: &str = r#"<!doctype html><html><head></head><body>HTMLNONE</body></html>"#;

const HIT_RULES: &[&str] = &[
    "||localhost^$replace=/XADMARK/XREPLACED/g",
    "||localhost^$replace=/JADMARK/JREPLACED/g",
    "||localhost^$replace=/HADMARK/HREPLACED/g",
    "||localhost^$jsonprune=$.ad",
    "localhost##.ad",
];
const NOHIT_RULES: &[&str] = &[
    "||other.invalid^$replace=/XADMARK/XREPLACED/g",
    "||other.invalid^$replace=/JADMARK/JREPLACED/g",
    "||other.invalid^$replace=/HADMARK/HREPLACED/g",
    "||other.invalid^$jsonprune=$.ad",
    "other.invalid##.ad",
];

fn engine_with_rules(rules: &[&str]) -> FilterEngine {
    let backend = Arc::new(zen_rules::NetworkRules::new());
    let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(backend)));
    let text: String = rules.iter().map(|rule| format!("{rule}\n")).collect();
    let counts = engine.add_list_text(&text, "s3-b6-residual", false);
    assert_eq!(
        counts.rules, 4,
        "4 条网络规则应全部解析成功: {counts:?}"
    );
    assert_eq!(counts.cosmetic, 1, "1 条元素隐藏规则应解析成功: {counts:?}");
    assert_eq!(counts.parse_error_count, 0, "测试规则不应解析失败: {counts:?}");
    engine.finalize();
    engine
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn gunzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    MultiGzDecoder::new(data)
        .read_to_end(&mut out)
        .expect("gzip read");
    out
}

fn short_hash(bytes: &[u8]) -> String {
    zen_filter::list_store::sha256_hex(bytes)[..16].to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Js,
    XhtmlGzip,
    JsonGzip,
    Html,
    HtmlGzip,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Js => "js(identity)",
            Kind::XhtmlGzip => "xhtml(gzip)",
            Kind::JsonGzip => "json(gzip)",
            Kind::Html => "html(identity)",
            Kind::HtmlGzip => "html(gzip)",
        }
    }

    fn is_gzip(self) -> bool {
        matches!(self, Kind::XhtmlGzip | Kind::JsonGzip | Kind::HtmlGzip)
    }

    fn is_html_document(self) -> bool {
        matches!(self, Kind::Html | Kind::HtmlGzip)
    }

    fn content_type(self) -> &'static str {
        match self {
            Kind::Js => "application/javascript",
            Kind::XhtmlGzip => "application/xhtml+xml; charset=utf-8",
            Kind::JsonGzip => "application/json",
            Kind::Html | Kind::HtmlGzip => "text/html; charset=utf-8",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Kind::Js => "/js-replace",
            Kind::XhtmlGzip => "/xhtml-replace-gzip",
            Kind::JsonGzip => "/json-prune-gzip",
            Kind::Html => "/html-replace",
            Kind::HtmlGzip => "/html-replace-gzip",
        }
    }

    fn request(self, host: &str) -> ReqInfo {
        let mut req = ReqInfo::get(&format!("https://{host}{}", self.path()));
        let (dest, mode) = match self {
            Kind::Js => ("script", "no-cors"),
            Kind::XhtmlGzip | Kind::Html | Kind::HtmlGzip => ("document", "navigate"),
            Kind::JsonGzip => ("empty", "cors"),
        };
        req.set_header("Sec-Fetch-Dest", dest);
        req.set_header("Sec-Fetch-Mode", mode);
        if self.is_gzip() {
            req.set_header("Accept-Encoding", "gzip");
        }
        req
    }

    /// 未命中/无 token 场景的明文正文（用于 `HitNoToken` 与 `NoHitArm` 的初始响应）。
    fn plain_for(self, variant: Variant) -> &'static str {
        match (self, variant) {
            (Kind::Js, Variant::HitNoToken) => JS_NO_TOKEN,
            (Kind::Js, _) => JS_PLAIN,
            (Kind::XhtmlGzip, Variant::HitNoToken) => XHTML_NO_TOKEN,
            (Kind::XhtmlGzip, _) => XHTML_PLAIN,
            (Kind::JsonGzip, Variant::HitNoToken) => JSON_NO_TOKEN,
            (Kind::JsonGzip, _) => JSON_PLAIN,
            (Kind::Html | Kind::HtmlGzip, Variant::HitNoToken) => HTML_NO_TOKEN,
            (Kind::Html | Kind::HtmlGzip, _) => HTML_PLAIN,
        }
    }

    /// 构造线上原始响应体（gzip 形态按 gzip 压缩；identity 形态为原文 UTF-8 字节）。
    fn original_body(self, variant: Variant) -> Vec<u8> {
        let plain = self.plain_for(variant).as_bytes();
        if self.is_gzip() {
            gzip_bytes(plain)
        } else {
            plain.to_vec()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    /// 命中规则且正文变化：非 HTML 为 `$replace`/`$jsonprune` 改写；HTML 为元素隐藏注入 + `$replace`。
    HitChanged,
    /// 命中主机但正文无 token：非 HTML 正文不变；HTML 仅元素隐藏注入（正文因注入而变化）。
    HitNoToken,
    /// 规则只匹配 `other.invalid`（no-hit 臂）：无任何改写/注入。
    NoHitArm,
}

impl Variant {
    const ALL: [Variant; 3] = [Variant::HitChanged, Variant::HitNoToken, Variant::NoHitArm];

    fn name(self) -> &'static str {
        match self {
            Variant::HitChanged => "hit-changed",
            Variant::HitNoToken => "hit-no-token",
            Variant::NoHitArm => "nohit-arm",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EtagExpect {
    /// 重算为强校验器 `"<sha256[:16]>"`。
    Strong,
    /// 弱 ETag 保留 `W/` 前缀：`W/"<sha256[:16]>"`。
    Weak,
    /// 原响应没有 ETag：不得新增。
    Absent,
}

struct HeaderCase {
    name: &'static str,
    etag: Option<&'static str>,
    cache_control: Option<&'static str>,
    /// 命中且正文变化时的 ETag 期望。
    changed_etag: EtagExpect,
    /// 命中且正文变化时的 Cache-Control 期望。
    changed_cache_control: Option<&'static str>,
}

/// 7 组响应头组合（覆盖任务要求的强/弱 ETag、no-store、private、no-ETag、no-Cache-Control）。
const HEADER_CASES: &[HeaderCase] = &[
    HeaderCase {
        name: "strong-etag+max-age=60",
        etag: Some("\"abc\""),
        cache_control: Some("max-age=60"),
        changed_etag: EtagExpect::Strong,
        changed_cache_control: Some("no-cache"),
    },
    HeaderCase {
        name: "weak-etag+max-age=60",
        etag: Some("W/\"abc\""),
        cache_control: Some("max-age=60"),
        changed_etag: EtagExpect::Weak,
        changed_cache_control: Some("no-cache"),
    },
    HeaderCase {
        name: "strong-etag+private",
        etag: Some("\"abc\""),
        cache_control: Some("private, max-age=60"),
        changed_etag: EtagExpect::Strong,
        changed_cache_control: Some("no-cache, private"),
    },
    HeaderCase {
        name: "strong-etag+no-store",
        etag: Some("\"abc\""),
        cache_control: Some("no-store"),
        changed_etag: EtagExpect::Strong,
        changed_cache_control: Some("no-store"),
    },
    HeaderCase {
        name: "no-etag+max-age=60",
        etag: None,
        cache_control: Some("max-age=60"),
        changed_etag: EtagExpect::Absent,
        changed_cache_control: Some("no-cache"),
    },
    HeaderCase {
        name: "strong-etag+no-cc",
        etag: Some("\"abc\""),
        cache_control: None,
        changed_etag: EtagExpect::Strong,
        changed_cache_control: None,
    },
    HeaderCase {
        name: "bare(no-etag,no-cc)",
        etag: None,
        cache_control: None,
        changed_etag: EtagExpect::Absent,
        changed_cache_control: None,
    },
];

/// 该 (内容形态, 场景) 下，`FilterEngine::handle_response` 之后正文是否应发生变化。
fn body_changes(kind: Kind, variant: Variant) -> bool {
    match variant {
        Variant::HitChanged => true,
        // 只有 `text/html` 文档导航会被元素隐藏注入（`is_document_navigation`，
        // `crates/zen-filter/src/engine.rs:971-979`）；其余形态正文不变。
        Variant::HitNoToken => kind.is_html_document(),
        Variant::NoHitArm => false,
    }
}

fn expected_etag(changed: bool, hc: &HeaderCase, wire_body: &[u8]) -> Option<String> {
    if !changed {
        return hc.etag.map(str::to_string);
    }
    match hc.changed_etag {
        EtagExpect::Strong => Some(format!("\"{}\"", short_hash(wire_body))),
        EtagExpect::Weak => Some(format!("W/\"{}\"", short_hash(wire_body))),
        EtagExpect::Absent => None,
    }
}

fn expected_cache_control(changed: bool, hc: &HeaderCase) -> Option<String> {
    if changed {
        hc.changed_cache_control.map(str::to_string)
    } else {
        hc.cache_control.map(str::to_string)
    }
}

fn build_response(kind: Kind, variant: Variant, hc: &HeaderCase) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", kind.content_type());
    if kind.is_gzip() {
        res.set_header("Content-Encoding", "gzip");
    }
    if let Some(etag) = hc.etag {
        res.set_header("ETag", etag);
    }
    if let Some(cc) = hc.cache_control {
        res.set_header("Cache-Control", cc);
    }
    res.body = kind.original_body(variant);
    res
}

/// 断言 gzip 解压后的正文内容（`HitChanged` 与 HTML `HitNoToken` 注入路径共用）。
fn assert_decoded_content(kind: Kind, variant: Variant, decoded: &[u8], cell: &str) {
    let text = String::from_utf8(decoded.to_vec()).unwrap_or_else(|e| panic!("{cell}: 解码后非 UTF-8: {e}"));
    match (kind, variant) {
        (Kind::Js, Variant::HitChanged) => {
            assert_eq!(text, JS_REPLACED, "{cell}: JS 正文应精确替换为 JREPLACED");
        }
        (Kind::XhtmlGzip, Variant::HitChanged) => {
            assert_eq!(text, XHTML_REPLACED, "{cell}: XHTML 应精确替换 XADMARK→XREPLACED");
            assert!(
                !text.contains("/cosmetic.css"),
                "{cell}: XHTML 不是 text/html 文档导航，不应注入元素隐藏资产: {text}"
            );
        }
        (Kind::JsonGzip, Variant::HitChanged) => {
            let parsed: serde_json::Value =
                serde_json::from_str(&text).unwrap_or_else(|e| panic!("{cell}: 改写后 JSON 非法: {e}: {text}"));
            assert!(parsed.get("ad").is_none(), "{cell}: $.ad 应被 $jsonprune 删除: {text}");
            assert_eq!(parsed["keep"], "KEEP", "{cell}: 其它字段应保留: {text}");
        }
        (Kind::Html | Kind::HtmlGzip, Variant::HitChanged) => {
            assert!(
                text.contains("HREPLACED"),
                "{cell}: HTML 应含 $replace 改写结果 HREPLACED: {text}"
            );
            assert!(!text.contains("HADMARK"), "{cell}: 旧 token HADMARK 不应残留: {text}");
            assert!(
                text.contains("/cosmetic.css"),
                "{cell}: HTML 文档导航应注入元素隐藏资产 /cosmetic.css: {text}"
            );
        }
        (Kind::Html | Kind::HtmlGzip, Variant::HitNoToken) => {
            assert!(
                text.contains("HTMLNONE"),
                "{cell}: 无 token 时原正文应保留: {text}"
            );
            assert!(
                text.contains("/cosmetic.css"),
                "{cell}: 无 token 的 HTML 文档仍应注入元素隐藏资产: {text}"
            );
        }
        other => panic!("{cell}: 未预期的内容断言分支: {other:?}"),
    }
}

/// 跑一格断言并返回线上正文长度（供跨格长度对照）。
fn check_cell(
    kind: Kind,
    variant: Variant,
    hc: &HeaderCase,
    hit_engine: &FilterEngine,
    nohit_engine: &FilterEngine,
) -> usize {
    let cell = format!("[{} × {} × {}]", kind.name(), variant.name(), hc.name);
    let engine = if variant == Variant::NoHitArm {
        nohit_engine
    } else {
        hit_engine
    };
    // 两个臂的请求主机都用 `localhost`：hit 臂规则匹配 `||localhost^`；no-hit 臂规则只匹配
    // `other.invalid`，因此同一请求在 no-hit 引擎上不命中任何规则/注入资产。
    let req = kind.request("localhost");
    let mut res = build_response(kind, variant, hc);
    let original_body = res.body.clone();
    let original_ct = res.header("Content-Type").map(str::to_string);

    let applied = engine
        .handle_response(&req, &mut res)
        .unwrap_or_else(|e| panic!("{cell}: handle_response 失败: {e}"));

    let changed = body_changes(kind, variant);

    // 命中规则回传：HitChanged 必须非空；其他场景命中主机但无 token / no-hit 臂允许为空。
    if kind == Kind::Js && variant == Variant::HitChanged {
        assert!(
            applied.iter().any(|rule| rule.contains("JADMARK")),
            "{cell}: 应回传命中的 $replace 规则原文: {applied:?}"
        );
    }
    if kind == Kind::JsonGzip && variant == Variant::HitChanged {
        assert!(
            applied.iter().any(|rule| rule.contains("jsonprune")),
            "{cell}: 应回传命中的 $jsonprune 规则原文: {applied:?}"
        );
    }
    if kind == Kind::Html || kind == Kind::HtmlGzip {
        if variant == Variant::HitChanged {
            assert!(
                applied.iter().any(|rule| rule.contains("HADMARK")),
                "{cell}: 应回传命中的 $replace 规则原文: {applied:?}"
            );
        }
    }

    // 正文与编码。
    if changed {
        assert_ne!(res.body, original_body, "{cell}: 命中且正文变化，线上字节必须变化");
    } else {
        assert_eq!(
            res.body, original_body,
            "{cell}: 未命中/正文未变，线上字节必须逐字节保留（含 gzip 原始字节）"
        );
    }
    let orig_ce = if kind.is_gzip() { Some("gzip") } else { None };
    assert_eq!(
        res.header("Content-Encoding"),
        orig_ce,
        "{cell}: Content-Encoding 必须保留原编码链"
    );

    if kind.is_gzip() {
        let decoded = gunzip_bytes(&res.body);
        if changed {
            assert_decoded_content(kind, variant, &decoded, &cell);
            // 长度一致性：解压后正文非空，且改写/注入后的明文长度与原始明文的关系符合预期
            // （HTML 注入必然使正文变长；JSON 只删不加；JS/XHTML 为已知替换结果由内容断言覆盖）。
            let orig_plain_len = kind.plain_for(variant).len();
            if kind.is_html_document() {
                assert!(
                    decoded.len() > orig_plain_len,
                    "{cell}: HTML 注入后明文长度应大于原始明文（{} ≤ {}）",
                    decoded.len(),
                    orig_plain_len
                );
            } else if kind == Kind::JsonGzip {
                assert!(
                    decoded.len() <= orig_plain_len,
                    "{cell}: $jsonprune 只删不加，明文长度不应变大（{} > {}）",
                    decoded.len(),
                    orig_plain_len
                );
            }
        } else {
            let expected_plain = kind.plain_for(variant).as_bytes();
            assert_eq!(
                decoded, expected_plain,
                "{cell}: 未变场景 gzip 解压后应仍为原始明文"
            );
            assert_eq!(
                decoded.len(),
                expected_plain.len(),
                "{cell}: 未变场景解码长度应与原始明文一致"
            );
        }
    } else if changed {
        let plain = kind.plain_for(variant).as_bytes();
        assert_ne!(
            res.body.len(),
            0,
            "{cell}: identity 改写后正文不得为空（原长 {}）",
            plain.len()
        );
        if kind.is_html_document() {
            assert!(
                res.body.len() > plain.len(),
                "{cell}: HTML 注入后正文长度应大于原始明文（{} ≤ {}）",
                res.body.len(),
                plain.len()
            );
        }
    }

    // F-B6.5b：ETag / Cache-Control。
    let exp_etag = expected_etag(changed, hc, &res.body);
    assert_eq!(
        res.header("ETag").map(str::to_string),
        exp_etag,
        "{cell}: ETag 不符合 F-B6.5b（changed={changed}）"
    );
    let exp_cc = expected_cache_control(changed, hc);
    assert_eq!(
        res.header("Cache-Control").map(str::to_string),
        exp_cc,
        "{cell}: Cache-Control 不符合 F-B6.5b（changed={changed}）"
    );

    // 内容类型：HTML 注入后由注入器规范为 text/html; charset=utf-8；其余形态保持原值。
    let exp_ct = if kind.is_html_document() && changed {
        "text/html; charset=utf-8".to_string()
    } else {
        original_ct.clone().unwrap_or_default()
    };
    assert_eq!(
        res.header("Content-Type").map(str::to_string),
        Some(exp_ct),
        "{cell}: Content-Type 不符合预期"
    );

    // 长度/编码一致性：
    // * 引擎层不为正文规则改写路径写/改 Content-Length（framing 归 server：
    //   `crates/zen-net/src/proxy/server.rs:3744-3750` 在 `body_changed` 时按新 body 重算；
    //   h2 入站且源站原本有 CL 时 `:3713-3720` 同步重算）。因此非注入路径不构造 CL，也不在
    //   引擎层断言 CL == 新 body 长度（最终 wire 一致性由 `s3_b6_assert.py` 的
    //   `Content-Length == 线上字节数` 断言覆盖）。
    // * HTML 注入路径由注入器写 CL（`injector.rs:921`）：
    //   - 仅注入（HitNoToken，后续正文规则未改字节）：CL 必须等于线上 body 长度；
    //   - 注入 + `$replace`（HitChanged）：注入器写的是注入时刻长度，引擎层不再更新
    //     （实测 identity CL=191 / wire=193；gzip CL=178–182 / wire=181–183，差 1–2B），
    //     由 server 重算；夹具只校验 CL 已写入且为正。
    match res.header("Content-Length") {
        Some(cl) => {
            let cl: usize = cl.parse().unwrap_or_else(|e| panic!("{cell}: Content-Length 非数字: {e}"));
            assert!(cl > 0, "{cell}: Content-Length 必须为正");
            if variant == Variant::HitNoToken && kind.is_html_document() {
                assert_eq!(cl, res.body.len(), "{cell}: 注入后 CL 必须等于线上 body 长度");
            } else if variant == Variant::HitChanged && kind.is_html_document() {
                // 注入 + 改写组合：CL 为注入时刻长度，引擎层不更新（见上方注释与报告）。
            } else if variant == Variant::NoHitArm {
                panic!("{cell}: no-hit 臂不应出现 Content-Length: {cl}");
            } else {
                panic!("{cell}: 非注入路径不应出现 Content-Length: {cl}");
            }
        }
        None => {
            if kind.is_html_document() && changed {
                panic!("{cell}: HTML 注入路径应写入 Content-Length");
            }
        }
    }

    res.body.len()
}

fn run_kind_matrix(kind: Kind) {
    let hit_engine = engine_with_rules(HIT_RULES);
    let nohit_engine = engine_with_rules(NOHIT_RULES);
    for variant in Variant::ALL {
        for hc in HEADER_CASES {
            check_cell(kind, variant, hc, &hit_engine, &nohit_engine);
        }
    }
}

#[test]
fn matrix_js_identity() {
    run_kind_matrix(Kind::Js);
}

#[test]
fn matrix_xhtml_gzip() {
    run_kind_matrix(Kind::XhtmlGzip);
}

#[test]
fn matrix_json_gzip() {
    run_kind_matrix(Kind::JsonGzip);
}

#[test]
fn matrix_html_identity() {
    run_kind_matrix(Kind::Html);
}

#[test]
fn matrix_html_gzip() {
    run_kind_matrix(Kind::HtmlGzip);
}
