//! S-B6 过滤缺口回归（`--features real-rules`，真实 `$replace`/`$jsonprune` 规则）：
//! F-B6.4 T2/T3 压缩响应正文规则路径 + F-B6.5b 命中改写后 ETag/Cache-Control 更新。
//!
//! 2026-12-15 用户令：S-B6。夹具镜像 `filter_extra/origin_h2_server.py` 与
//! `assert_h2_body.py` 的 hit/nohit 两臂（`||localhost^...` vs `||other.invalid^...`）；
//! 运行：`cargo test -p zen-filter --features real-rules --test s3_b6_body_rules_real_test`。

#![cfg(feature = "real-rules")]

use std::io::{Read, Write};
use std::sync::Arc;

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use zen_core::types::{ReqInfo, ResInfo};
use zen_filter::rules_backend::ZenRulesBackend;
use zen_filter::FilterEngine;

const XHTML_PLAIN: &str =
    r#"<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml"><head><title>t</title></head><body><p>XADMARK</p></body></html>"#;
const XHTML_NOHIT: &str =
    r#"<!DOCTYPE html><html xmlns="http://www.w3.org/1999/xhtml"><head><title>t</title></head><body><p>plain</p></body></html>"#;
const JSON_PLAIN: &str = r#"{"ad":{"id":1},"keep":"KEEP"}"#;
const JS_PLAIN: &str = r#"var marker = "JADMARK";"#;
const HTML_PLAIN: &str = r#"<!doctype html><html><head></head><body>HADMARK</body></html>"#;

const HIT_RULES: &[&str] = &[
    "||localhost^$replace=/XADMARK/XREPLACED/g",
    "||localhost^$replace=/JADMARK/JREPLACED/g",
    "||localhost^$replace=/HADMARK/HREPLACED/g",
    "||localhost^$jsonprune=$.ad",
];
const NOHIT_RULES: &[&str] = &[
    "||other.invalid^$replace=/XADMARK/XREPLACED/g",
    "||other.invalid^$replace=/JADMARK/JREPLACED/g",
    "||other.invalid^$replace=/HADMARK/HREPLACED/g",
    "||other.invalid^$jsonprune=$.ad",
];

fn engine_with_rules(rules: &[&str]) -> FilterEngine {
    let backend = Arc::new(zen_rules::NetworkRules::new());
    let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(backend)));
    let text: String = rules.iter().map(|rule| format!("{rule}\n")).collect();
    let counts = engine.add_list_text(&text, "s3-b6", false);
    assert_eq!(counts.rules, rules.len(), "测试规则应全部解析成功: {counts:?}");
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

fn brotli_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
        enc.write_all(data).expect("brotli write");
    }
    out
}

fn unbrotli_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    brotli::Decompressor::new(data, 4096)
        .read_to_end(&mut out)
        .expect("brotli read");
    out
}

fn short_hash(bytes: &[u8]) -> String {
    zen_filter::list_store::sha256_hex(bytes)[..16].to_string()
}

fn quoted(hash: &str) -> String {
    format!("\"{hash}\"")
}

fn xhtml_gzip_res(plain: &str) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "application/xhtml+xml; charset=utf-8");
    res.set_header("Content-Encoding", "gzip");
    res.set_header("ETag", "\"etag-xhtml-replace-gzip\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = gzip_bytes(plain.as_bytes());
    res
}

#[test]
fn real_xhtml_gzip_replace_and_headers_refresh() {
    let engine = engine_with_rules(HIT_RULES);
    let mut req = ReqInfo::get("https://localhost/xhtml-replace-gzip");
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    let mut res = xhtml_gzip_res(XHTML_PLAIN);
    let original_gzip = res.body.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(
        applied.iter().any(|rule| rule.contains("XADMARK")),
        "应回传命中的 $replace 规则原文: {applied:?}"
    );
    assert_eq!(res.header("Content-Encoding"), Some("gzip"), "编码链必须保留");
    assert_ne!(res.body, original_gzip, "命中改写后压缩字节应变化");
    let decoded = String::from_utf8(gunzip_bytes(&res.body)).expect("重编码后仍是合法 gzip/UTF-8");
    assert!(decoded.contains("XREPLACED"), "替换应生效: {decoded}");
    assert!(!decoded.contains("XADMARK"), "旧 token 不应残留: {decoded}");
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(
        res.header("ETag"),
        Some(expected_etag.as_str()),
        "ETag 必须与改写后正文一致（按线上 gzip 字节算）"
    );
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn real_xhtml_gzip_nohit_keeps_original_bytes_and_headers() {
    // hit 臂规则命中主机（may_modify_response=true），但正文无 token：
    // 解码→未命中→必须恢复原始 gzip 字节逐字节一致，ETag/Cache-Control 不变。
    let engine = engine_with_rules(HIT_RULES);
    let mut req = ReqInfo::get("https://localhost/xhtml-nohit");
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    let mut res = xhtml_gzip_res(XHTML_NOHIT);
    res.set_header("ETag", "\"etag-xhtml-nohit\"");
    let original_gzip = res.body.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(applied.is_empty(), "无 token 不应有规则命中: {applied:?}");
    assert_eq!(res.body, original_gzip, "正文未变必须逐字节保留原始压缩字节");
    assert_eq!(res.header("ETag"), Some("\"etag-xhtml-nohit\""));
    assert_eq!(res.header("Cache-Control"), Some("max-age=60"));
    assert_eq!(res.header("Content-Encoding"), Some("gzip"));
}

#[test]
fn real_json_gzip_jsonprune_and_headers_refresh() {
    let engine = engine_with_rules(HIT_RULES);
    let mut req = ReqInfo::get("https://localhost/json-prune-gzip");
    req.set_header("Sec-Fetch-Dest", "empty");
    req.set_header("Sec-Fetch-Mode", "cors");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "application/json");
    res.set_header("Content-Encoding", "gzip");
    res.set_header("ETag", "\"etag-json-gzip\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = gzip_bytes(JSON_PLAIN.as_bytes());
    let original_gzip = res.body.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(
        applied.iter().any(|rule| rule.contains("jsonprune")),
        "应回传命中的 $jsonprune 规则原文: {applied:?}"
    );
    assert_eq!(res.header("Content-Encoding"), Some("gzip"));
    assert_ne!(res.body, original_gzip, "命中删除字段后压缩字节应变化");
    let decoded = String::from_utf8(gunzip_bytes(&res.body)).expect("重编码后仍是合法 gzip/UTF-8");
    let parsed: serde_json::Value = serde_json::from_str(&decoded).expect("改写后仍是合法 JSON");
    assert!(parsed.get("ad").is_none(), "ad 应被删除: {decoded}");
    assert_eq!(parsed["keep"], "KEEP", "其它字段应保留: {decoded}");
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(res.header("ETag"), Some(expected_etag.as_str()));
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn real_json_identity_jsonprune_keeps_working_and_refreshes_validators() {
    // identity JSON 路径在改造前已可用：确保行为不退化且校验器按 F-B6.5b 更新。
    let engine = engine_with_rules(HIT_RULES);
    let req = ReqInfo::get("https://localhost/json-prune");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "application/json");
    res.set_header("ETag", "\"etag-json-prune\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = JSON_PLAIN.as_bytes().to_vec();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(applied.iter().any(|rule| rule.contains("jsonprune")));
    let parsed: serde_json::Value =
        serde_json::from_slice(&res.body).expect("改写后仍是合法 JSON");
    assert!(parsed.get("ad").is_none());
    assert_eq!(parsed["keep"], "KEEP");
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(res.header("ETag"), Some(expected_etag.as_str()));
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn real_js_identity_replace_applies_and_refreshes_validators() {
    // F-B6.4 T1 的引擎层：JS identity 正文（server.rs 缓冲补丁由 zen-net 侧合入后即通）。
    let engine = engine_with_rules(HIT_RULES);
    let mut req = ReqInfo::get("https://localhost/js-replace");
    req.set_header("Sec-Fetch-Dest", "script");
    req.set_header("Sec-Fetch-Mode", "no-cors");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "application/javascript");
    res.set_header("ETag", "\"etag-js-replace\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = JS_PLAIN.as_bytes().to_vec();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(
        applied.iter().any(|rule| rule.contains("JADMARK")),
        "应回传命中的 $replace 规则原文: {applied:?}"
    );
    let body = String::from_utf8(res.body.clone()).expect("JS 应为 UTF-8");
    assert!(body.contains("JREPLACED"), "替换应生效: {body}");
    assert!(!body.contains("JADMARK"), "旧 token 不应残留: {body}");
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(res.header("ETag"), Some(expected_etag.as_str()));
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn real_html_identity_replace_applies_and_refreshes_validators() {
    let engine = engine_with_rules(HIT_RULES);
    let mut req = ReqInfo::get("https://localhost/html-replace");
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    res.set_header("ETag", "\"etag-html-replace\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = HTML_PLAIN.as_bytes().to_vec();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(
        applied.iter().any(|rule| rule.contains("HADMARK")),
        "应回传命中的 $replace 规则原文: {applied:?}"
    );
    let body = String::from_utf8(res.body.clone()).expect("HTML 应为 UTF-8");
    assert!(body.contains("HREPLACED"), "替换应生效: {body}");
    assert!(!body.contains("HADMARK"), "旧 token 不应残留: {body}");
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(res.header("ETag"), Some(expected_etag.as_str()));
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn real_nohit_arm_rules_keep_compressed_bytes_and_headers() {
    // no-hit 臂（规则只匹配 other.invalid）：may_modify_response=false → 不解码、不改字节、不改头。
    let engine = engine_with_rules(NOHIT_RULES);
    let mut req = ReqInfo::get("https://localhost/xhtml-replace-gzip");
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    let mut res = xhtml_gzip_res(XHTML_PLAIN);
    let original_gzip = res.body.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(applied.is_empty());
    assert_eq!(res.body, original_gzip, "no-hit 必须逐字节透传原始压缩体");
    assert_eq!(res.header("Content-Encoding"), Some("gzip"));
    assert_eq!(res.header("ETag"), Some("\"etag-xhtml-replace-gzip\""));
    assert_eq!(res.header("Cache-Control"), Some("max-age=60"));
}

#[test]
fn real_weak_etag_stays_weak_after_rewrite() {
    let engine = engine_with_rules(HIT_RULES);
    let mut req = ReqInfo::get("https://localhost/xhtml-replace-gzip");
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    let mut res = xhtml_gzip_res(XHTML_PLAIN);
    res.set_header("ETag", "W/\"etag-weak-origin\"");

    engine.handle_response(&req, &mut res).expect("handle_response");
    let expected = format!("W/\"{}\"", short_hash(&res.body));
    assert_eq!(res.header("ETag"), Some(expected.as_str()));
}

#[test]
fn real_brotli_xhtml_replace_and_headers_refresh() {
    // br 走同一解码/重编码机制（gzip 之外的编码回归）。
    let engine = engine_with_rules(HIT_RULES);
    let mut req = ReqInfo::get("https://localhost/xhtml-replace-br");
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "application/xhtml+xml; charset=utf-8");
    res.set_header("Content-Encoding", "br");
    res.set_header("ETag", "\"etag-xhtml-br\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = brotli_bytes(XHTML_PLAIN.as_bytes());
    let original_br = res.body.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(applied.iter().any(|rule| rule.contains("XADMARK")));
    assert_eq!(res.header("Content-Encoding"), Some("br"));
    assert_ne!(res.body, original_br);
    let decoded = String::from_utf8(unbrotli_bytes(&res.body)).expect("重编码后仍是合法 br/UTF-8");
    assert!(decoded.contains("XREPLACED") && !decoded.contains("XADMARK"));
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(res.header("ETag"), Some(expected_etag.as_str()));
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn real_invalid_gzip_passthrough_keeps_bytes_and_validators() {
    let engine = engine_with_rules(HIT_RULES);
    let mut req = ReqInfo::get("https://localhost/xhtml-broken-gzip");
    req.set_header("Sec-Fetch-Dest", "document");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "application/xhtml+xml; charset=utf-8");
    res.set_header("Content-Encoding", "gzip");
    res.set_header("ETag", "\"etag-broken\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = b"not-a-valid-gzip-stream".to_vec();
    let original = res.body.clone();

    engine
        .handle_response(&req, &mut res)
        .expect("解码失败必须可恢复，不返回 Err");
    assert_eq!(res.body, original);
    assert_eq!(res.header("Content-Encoding"), Some("gzip"));
    assert_eq!(res.header("ETag"), Some("\"etag-broken\""));
    assert_eq!(res.header("Cache-Control"), Some("max-age=60"));
}
