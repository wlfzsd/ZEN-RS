//! `Content-Encoding` 解压/重编码测试：gzip / x-gzip / deflate(zlib+raw) / br / zstd /
//! 多重编码链 / 坏数据原样透传 / 头字段一致性。
//!
//! Go 侧对照：`zen-desktop/internal/httprewrite/rawbody.go:110-136`（单层解压）、
//! `:56-64`（解码失败向上返回、不替换响应）。Rust 侧按任务要求补齐多层编码链与
//! 同编码重压缩，因此断言里既要「改写成功」也要「编码/长度头与重压缩结果一致」。

use std::io::{Read, Write};

use zen_core::types::ResInfo;
use zen_filter::CosmeticInjector;

const HTML: &str = r#"<html><head><title>t</title></head><body><div class="ad">AD</div><p>content</p></body></html>"#;

fn injector() -> CosmeticInjector {
    let inj = CosmeticInjector::new();
    inj.add_rule("example.com##.ad", true).unwrap();
    inj
}

fn html_res(encoding: Option<&str>, body: Vec<u8>) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    if let Some(enc) = encoding {
        res.set_header("Content-Encoding", enc);
    }
    res.body = body;
    res
}

// ---------------------------------------------------------------------------
// 独立编码器/解码器（测试侧实现，避免用被测代码生成 fixture）
// ---------------------------------------------------------------------------

fn gzip_encode(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn gzip_decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(data)
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn zlib_encode(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn zlib_decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn deflate_raw_encode(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn deflate_raw_decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(data)
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn brotli_encode(data: &[u8]) -> Vec<u8> {
    let mut e = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn brotli_decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    brotli::Decompressor::new(data, 4096)
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn zstd_encode(data: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(data, 3).unwrap()
}

fn zstd_decode(data: &[u8]) -> Vec<u8> {
    zstd::stream::decode_all(data).unwrap()
}

// ---------------------------------------------------------------------------
// 断言：注入成功 + 输出仍是原编码 + Content-Length 与重压缩字节数一致
// ---------------------------------------------------------------------------

fn inject_and_check(encoding: &str, mut res: ResInfo, decode: impl Fn(&[u8]) -> Vec<u8>) {
    let inj = injector();
    let report = inj
        .inject_into_response("example.com", &mut res)
        .expect("injection must not raise (failures are reported via skipped_reason)");
    assert!(
        report.inserted,
        "{encoding}: injection was skipped: {:?}",
        report.skipped_reason
    );

    // 1) 输出编码头必须与原始响应完全一致（多层编码保留原顺序/写法）。
    assert_eq!(
        res.header("Content-Encoding"),
        Some(encoding),
        "{encoding}: Content-Encoding must be preserved"
    );

    // 2) Content-Length 必须等于重编码后的真实字节数。
    let expected_len = res.body.len().to_string();
    assert_eq!(
        res.header("Content-Length"),
        Some(expected_len.as_str()),
        "{encoding}: Content-Length must match recompressed body size"
    );

    // 3) 用独立解码器解回 HTML：样式统一走外链 `cosmetic.css`（自带 `?h=`），
    //    要求资源标签落在 </head> 前。
    let html = String::from_utf8(decode(&res.body)).expect("decoded body must be UTF-8");
    assert!(
        html.contains("cosmetic.css"),
        "{encoding}: missing cosmetic asset link: {html}"
    );
    assert!(
        html.contains(r#"<div class="ad">AD</div>"#),
        "{encoding}: original body content must be preserved: {html}"
    );
    let link = html
        .find("cosmetic.css")
        .expect("injected cosmetic style link present");
    let head_close = html.find("</head>").expect("</head> present");
    assert!(
        link < head_close,
        "{encoding}: cosmetic link must be injected before </head>: {html}"
    );
    // 广告选择器仍由 cosmetic 资源覆盖（原内联断言迁移到资源内容上）。
    let css = inj
        .asset_bytes("example.com", "/cosmetic.css")
        .expect("cosmetic asset must be served");
    let css = String::from_utf8(css).expect("cosmetic asset must be UTF-8");
    assert!(
        css.contains(".ad{display:none!important;}"),
        "{encoding}: cosmetic asset missing ad-hiding rule: {css}"
    );
}

// ---------------------------------------------------------------------------
// 每种单层编码各一条
// ---------------------------------------------------------------------------

#[test]
fn gzip_roundtrip_keeps_gzip() {
    inject_and_check(
        "gzip",
        html_res(Some("gzip"), gzip_encode(HTML.as_bytes())),
        gzip_decode,
    );
}

#[test]
fn x_gzip_alias_roundtrip_keeps_alias() {
    inject_and_check(
        "x-gzip",
        html_res(Some("x-gzip"), gzip_encode(HTML.as_bytes())),
        gzip_decode,
    );
}

#[test]
fn deflate_zlib_wrapped_roundtrip() {
    inject_and_check(
        "deflate",
        html_res(Some("deflate"), zlib_encode(HTML.as_bytes())),
        zlib_decode,
    );
}

#[test]
fn deflate_raw_roundtrip() {
    inject_and_check(
        "deflate",
        html_res(Some("deflate"), deflate_raw_encode(HTML.as_bytes())),
        deflate_raw_decode,
    );
}

#[test]
fn brotli_roundtrip_keeps_br() {
    inject_and_check(
        "br",
        html_res(Some("br"), brotli_encode(HTML.as_bytes())),
        brotli_decode,
    );
}

#[test]
fn zstd_roundtrip_keeps_zstd() {
    inject_and_check(
        "zstd",
        html_res(Some("zstd"), zstd_encode(HTML.as_bytes())),
        zstd_decode,
    );
}

// ---------------------------------------------------------------------------
// 多重编码（按 HTTP 语义：从右到左解、从左到右重编码）
// ---------------------------------------------------------------------------

#[test]
fn multi_encoding_gzip_then_brotli_roundtrip() {
    // Content-Encoding: gzip, br 表示先 gzip 后 br，所以压缩顺序是 br(gzip(html))。
    let body = brotli_encode(&gzip_encode(HTML.as_bytes()));
    inject_and_check("gzip, br", html_res(Some("gzip, br"), body), |data| {
        gzip_decode(&brotli_decode(data))
    });
}

#[test]
fn multi_encoding_brotli_then_gzip_roundtrip() {
    // 反向顺序验证：br, gzip → gzip(br(html))，解码必须先 gzip 再 br。
    let body = gzip_encode(&brotli_encode(HTML.as_bytes()));
    inject_and_check("br, gzip", html_res(Some("br, gzip"), body), |data| {
        brotli_decode(&gzip_decode(data))
    });
}

// ---------------------------------------------------------------------------
// 坏数据：不得改写、不得 panic、必须原样透传
// ---------------------------------------------------------------------------

#[test]
fn truncated_gzip_passes_through_unchanged() {
    let compressed = gzip_encode(HTML.as_bytes());
    // 砍掉 gzip 尾部（CRC32 + ISIZE 共 8 字节 + 部分 deflate 数据），制造截断流。
    let truncated = compressed[..compressed.len() - 8].to_vec();
    assert!(truncated.len() > 8);
    let mut res = html_res(Some("gzip"), truncated.clone());
    let inj = injector();
    let report = inj.inject_into_response("example.com", &mut res).unwrap();
    assert!(!report.inserted, "truncated gzip must not be rewritten");
    let reason = report.skipped_reason.as_deref().unwrap_or_default();
    assert!(
        reason.contains("content-encoding"),
        "skip reason should name the encoding, got {reason:?}"
    );
    assert_eq!(res.body, truncated, "original bytes must pass through exactly");
    assert_eq!(res.header("Content-Encoding"), Some("gzip"));
}

#[test]
fn unsupported_encoding_passes_through_unchanged() {
    let original = HTML.as_bytes().to_vec();
    let mut res = html_res(Some("snappy"), original.clone());
    let inj = injector();
    let report = inj.inject_into_response("example.com", &mut res).unwrap();
    assert!(!report.inserted, "unsupported encoding must not be rewritten");
    let reason = report.skipped_reason.as_deref().unwrap_or_default();
    assert!(
        reason.contains("unsupported content-encoding"),
        "skip reason should name unsupported encoding, got {reason:?}"
    );
    assert_eq!(res.body, original, "original bytes must pass through exactly");
    assert_eq!(res.header("Content-Encoding"), Some("snappy"));
}
