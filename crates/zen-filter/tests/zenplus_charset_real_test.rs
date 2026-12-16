//! Go zen-plus 字符集对齐的引擎级回归（`--features real-rules`，真实 `$replace` 规则）：
//! 非 UTF-8 响应（GBK identity/gzip、UTF-16、`<meta>` 嗅探）正文规则改写与 Content-Type 口径，
//! 以及旧式编码不可表示字符的失败路径（必须保留线上原始字节）。
//!
//! 运行：`cargo test -p zen-filter --features real-rules --test zenplus_charset_real_test`。

#![cfg(feature = "real-rules")]

use std::io::{Read, Write};
use std::sync::Arc;

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use zen_core::types::{ReqInfo, ResInfo};
use zen_filter::charset::{decode_to_utf8, encode_from_utf8, resolve_plan};
use zen_filter::rules_backend::ZenRulesBackend;
use zen_filter::FilterEngine;

const GBK_CT: &str = "text/html; charset=gbk";

const HIT_RULES: &[&str] = &[
    "||localhost^$replace=/XADMARK/XREPLACED/g",
    "||localhost^$replace=/广告/已移除/g",
];

fn engine_with_rules(rules: &[&str]) -> FilterEngine {
    let backend = Arc::new(zen_rules::NetworkRules::new());
    let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(backend)));
    let text: String = rules.iter().map(|rule| format!("{rule}\n")).collect();
    let counts = engine.add_list_text(&text, "zenplus-charset", false);
    assert_eq!(counts.rules, rules.len(), "测试规则应全部解析成功: {counts:?}");
    assert_eq!(counts.parse_error_count, 0, "测试规则不应解析失败: {counts:?}");
    engine.finalize();
    engine
}

fn gbk_plan() -> zen_filter::CharsetPlan {
    resolve_plan(Some(GBK_CT), b"")
}

fn gbk_bytes(text: &str) -> Vec<u8> {
    encode_from_utf8(gbk_plan(), text).expect("GBK 编码")
}

fn gbk_decode(bytes: &[u8]) -> String {
    decode_to_utf8(gbk_plan(), bytes.to_vec()).expect("GBK 解码")
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    MultiGzDecoder::new(data)
        .read_to_end(&mut out)
        .expect("gzip read");
    out
}

fn utf16le_with_bom(text: &str) -> Vec<u8> {
    let mut out = vec![0xFFu8, 0xFE];
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn short_hash(bytes: &[u8]) -> String {
    zen_filter::list_store::sha256_hex(bytes)[..16].to_string()
}

fn quoted(hash: &str) -> String {
    format!("\"{hash}\"")
}

fn doc_req(url: &str) -> ReqInfo {
    let mut req = ReqInfo::get(url);
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    req
}

const GBK_PAGE: &str =
    "<html><head><title>中文标题</title></head><body><p>XADMARK 广告内容</p></body></html>";
const GBK_PAGE_NOHIT: &str =
    "<html><head><title>中文标题</title></head><body><p>普通内容</p></body></html>";

#[test]
fn gbk_identity_replace_preserves_content_type_and_refreshes_validators() {
    let engine = engine_with_rules(HIT_RULES);
    let req = doc_req("https://localhost/gbk-identity");
    let original_gbk = gbk_bytes(GBK_PAGE);
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", GBK_CT);
    res.set_header("ETag", "\"etag-gbk-identity\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = original_gbk.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(
        applied.iter().any(|rule| rule.contains("XADMARK")),
        "ASCII token 规则应命中: {applied:?}"
    );
    assert!(
        applied.iter().any(|rule| rule.contains("广告")),
        "中文 token 规则应命中（证明正文按 GBK 解码成正确 UTF-8）: {applied:?}"
    );
    assert_eq!(
        res.header("Content-Type"),
        Some(GBK_CT),
        "旧式编码必须保留原 Content-Type（Go bodyCharsetCodec）"
    );
    assert_eq!(res.header("Content-Encoding"), None);
    assert_ne!(res.body, original_gbk, "命中改写后 GBK 字节应变化");
    let rewritten = gbk_decode(&res.body);
    assert!(rewritten.contains("XREPLACED"), "ASCII 替换应生效: {rewritten}");
    assert!(rewritten.contains("已移除"), "中文替换应生效: {rewritten}");
    assert!(
        !rewritten.contains("XADMARK") && !rewritten.contains("广告"),
        "旧 token 不应残留: {rewritten}"
    );
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(
        res.header("ETag"),
        Some(expected_etag.as_str()),
        "ETag 必须按改写后线上字节重算"
    );
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn gbk_gzip_replace_preserves_encoding_and_content_type() {
    let engine = engine_with_rules(HIT_RULES);
    let req = doc_req("https://localhost/gbk-gzip");
    let original_gz = gzip(&gbk_bytes(GBK_PAGE));
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", GBK_CT);
    res.set_header("Content-Encoding", "gzip");
    res.set_header("ETag", "\"etag-gbk-gzip\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = original_gz.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(applied.iter().any(|rule| rule.contains("XADMARK")));
    assert_eq!(res.header("Content-Encoding"), Some("gzip"), "编码链必须保留");
    assert_eq!(res.header("Content-Type"), Some(GBK_CT), "旧式编码 CT 必须保留");
    assert_ne!(res.body, original_gz);
    let rewritten = gbk_decode(&gunzip(&res.body));
    assert!(rewritten.contains("XREPLACED") && rewritten.contains("已移除"));
    assert!(!rewritten.contains("XADMARK") && !rewritten.contains("广告"));
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(res.header("ETag"), Some(expected_etag.as_str()));
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn gbk_nohit_keeps_original_bytes_and_headers() {
    let engine = engine_with_rules(HIT_RULES);
    let req = doc_req("https://localhost/gbk-nohit");
    let original_gbk = gbk_bytes(GBK_PAGE_NOHIT);
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", GBK_CT);
    res.set_header("ETag", "\"etag-gbk-nohit\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = original_gbk.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(applied.is_empty(), "无 token 不应有规则命中: {applied:?}");
    assert_eq!(res.body, original_gbk, "未命中必须逐字节保留原始 GBK 字节");
    assert_eq!(res.header("Content-Type"), Some(GBK_CT));
    assert_eq!(res.header("ETag"), Some("\"etag-gbk-nohit\""));
    assert_eq!(res.header("Cache-Control"), Some("max-age=60"));
}

#[test]
fn utf16_html_replace_relabels_content_type_to_utf8() {
    let engine = engine_with_rules(HIT_RULES);
    let req = doc_req("https://localhost/utf16");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-16le");
    res.set_header("ETag", "\"etag-utf16\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = utf16le_with_bom(GBK_PAGE);
    let original = res.body.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(applied.iter().any(|rule| rule.contains("XADMARK")));
    assert_ne!(res.body, original, "UTF-16 改写后应变为 UTF-8 字节");
    assert_eq!(
        res.header("Content-Type"),
        Some("text/html; charset=utf-8"),
        "UTF-16 转 UTF-8 后必须改标 charset=utf-8（Go bodyCharsetCodec）"
    );
    let rewritten = String::from_utf8(res.body.clone()).expect("改写后应为 UTF-8");
    assert!(rewritten.contains("XREPLACED") && rewritten.contains("已移除"), "{rewritten}");
    assert!(rewritten.contains("中文标题"), "中文内容不得损坏: {rewritten}");
    assert!(!rewritten.contains("XADMARK") && !rewritten.contains("广告"));
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(res.header("ETag"), Some(expected_etag.as_str()));
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn meta_sniffed_gbk_without_ct_charset_relabels_to_utf8() {
    let engine = engine_with_rules(HIT_RULES);
    let req = doc_req("https://localhost/meta-gbk");
    let page = "<html><head><meta charset=\"gbk\"><title>中文标题</title></head><body><p>XADMARK 广告内容</p></body></html>";
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html"); // 无 charset，靠 <meta> 嗅探
    res.set_header("ETag", "\"etag-meta-gbk\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = gbk_bytes(page);

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(applied.iter().any(|rule| rule.contains("XADMARK")));
    assert_eq!(
        res.header("Content-Type"),
        Some("text/html; charset=utf-8"),
        "嗅探命中 GBK → 改标 utf-8（Go sniff 分支）"
    );
    let rewritten = String::from_utf8(res.body.clone()).expect("改写后应为 UTF-8");
    assert!(rewritten.contains("XREPLACED") && rewritten.contains("已移除"), "{rewritten}");
    assert!(rewritten.contains("中文标题"), "{rewritten}");
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(res.header("ETag"), Some(expected_etag.as_str()));
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn gbk_unmappable_replacement_keeps_original_bytes_and_headers() {
    // 失败路径：规则把 ASCII token 换成 GBK 表示不了的 emoji → 重编码失败 →
    // 必须放弃改写、逐字节保留原始 GBK 字节与全部头（不能发半截/错编码内容）。
    let engine = engine_with_rules(&["||localhost^$replace=/XADMARK/😀/g"]);
    let req = doc_req("https://localhost/gbk-unmappable");
    let original_gbk = gbk_bytes(GBK_PAGE);
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", GBK_CT);
    res.set_header("ETag", "\"etag-gbk-unmappable\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = original_gbk.clone();

    engine
        .handle_response(&req, &mut res)
        .expect("重编码失败必须可恢复，不返回 Err");
    assert_eq!(res.body, original_gbk, "重编码失败必须恢复线上原始 GBK 字节");
    assert_eq!(res.header("Content-Type"), Some(GBK_CT));
    assert_eq!(res.header("ETag"), Some("\"etag-gbk-unmappable\""));
    assert_eq!(res.header("Cache-Control"), Some("max-age=60"));
}
