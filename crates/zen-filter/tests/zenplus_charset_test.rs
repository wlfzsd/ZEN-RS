//! Go zen-plus 字符集对齐回归（873a144 `internal/httprewrite/rawbody.go:224-323`）：
//! `resolve_plan` 判定表、旧式编码（GBK）解码/重编码、UTF-16 改标、`<meta>` 嗅探、
//! 以及 `decode_body` 的字节往返与安全边界。
//!
//! 运行：`cargo test -p zen-filter --test zenplus_charset_test`（无需 real-rules）。

use std::io::{Read, Write};

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use zen_core::types::ResInfo;
use zen_filter::charset::{
    decode_to_utf8, encode_from_utf8, relabeled_content_type, resolve_plan, CharsetPlan,
};
use zen_filter::httprewrite::{decode_body, ContentCoding, RawBodyError};

fn gbk_plan() -> CharsetPlan {
    resolve_plan(Some("text/html; charset=gbk"), b"")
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

#[test]
fn plan_resolution_matches_go_body_charset_codec() {
    // 声明 UTF-8 → Keep（不转码，严格 UTF-8 校验）。
    assert_eq!(
        resolve_plan(Some("text/html; charset=UTF-8"), b""),
        CharsetPlan::Keep
    );
    assert_eq!(
        resolve_plan(Some("text/html; charset=\"utf-8\""), b""),
        CharsetPlan::Keep
    );
    // 声明旧式编码 → Legacy（解码供改写，写出重编码回原字符集，保留原 CT）。
    // WHATWG 映射：gb2312/gbk → GBK；shift_jis → Shift_JIS；windows-1252 保持。
    assert!(
        matches!(resolve_plan(Some("text/html; charset=gb2312"), b""), CharsetPlan::Legacy(e) if e.name() == "GBK"),
        "gb2312 应映射到 WHATWG GBK"
    );
    assert!(
        matches!(resolve_plan(Some("text/html; charset=shift_jis"), b""), CharsetPlan::Legacy(e) if e.name() == "Shift_JIS")
    );
    assert!(
        matches!(resolve_plan(Some("text/html; charset=windows-1252"), b""), CharsetPlan::Legacy(e) if e.name() == "windows-1252")
    );
    // 声明 UTF-16 → ToUtf8（去 BOM 解码成 UTF-8，改标 utf-8）。
    assert!(matches!(
        resolve_plan(Some("text/html; charset=utf-16le"), b""),
        CharsetPlan::ToUtf8 { .. }
    ));
    assert!(matches!(
        resolve_plan(Some("text/html; charset=utf-16"), b""),
        CharsetPlan::ToUtf8 { .. }
    ));
    // 缺失/未知 charset → 嗅探（BOM → 前 1024 字节 <meta>）：检出旧式编码 → ToUtf8。
    let meta_gbk = b"<!doctype html><html><head><meta charset=\"gbk\"><title>t</title></head><body>\xD6\xD0\xCE\xC4</body></html>";
    assert!(
        matches!(resolve_plan(None, meta_gbk), CharsetPlan::ToUtf8 { .. }),
        "无 CT + <meta charset=gbk> 应嗅探为 ToUtf8"
    );
    assert!(
        matches!(
            resolve_plan(Some("text/html; charset=bogus"), meta_gbk),
            CharsetPlan::ToUtf8 { .. }
        ),
        "未知 charset 标签应回落嗅探（Go charset.Lookup nil 分支）"
    );
    // 嗅探不到、又不是 UTF-8：保持 Keep（严格 UTF-8 校验，不盲改标——安全边界差异见模块头）。
    assert_eq!(
        resolve_plan(Some("text/html; charset=bogus"), b"<html>plain</html>"),
        CharsetPlan::Keep
    );
    assert_eq!(
        resolve_plan(None, b"<html>plain</html>"),
        CharsetPlan::Keep
    );
    // <meta charset="utf-8"> 嗅探结果也是 Keep。
    assert_eq!(
        resolve_plan(None, b"<html><head><meta charset=\"utf-8\"></head></html>"),
        CharsetPlan::Keep
    );
}

#[test]
fn gbk_decode_encode_roundtrip() {
    let original = "<html><head><title>中文标题</title></head><body><p>广告内容</p></body></html>";
    let bytes = gbk_bytes(original);
    assert_eq!(gbk_decode(&bytes), original);
    assert_ne!(bytes, original.as_bytes(), "GBK 字节不应等于 UTF-8 字节");

    let rewritten = original.replace("广告", "已移除");
    let reencoded = encode_from_utf8(gbk_plan(), &rewritten).expect("重编码回 GBK");
    assert_ne!(reencoded, bytes);
    assert_eq!(gbk_decode(&reencoded), rewritten);
}

#[test]
fn decode_body_gbk_identity_and_encode() {
    let original = "<html><head><title>中文标题</title></head><body><p>广告内容</p></body></html>";
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=gbk");
    res.body = gbk_bytes(original);

    let decoded = decode_body(&res).expect("GBK identity 响应应可解码");
    assert_eq!(decoded.text, original, "GBK 应解码成正确 UTF-8");
    assert!(decoded.codings.is_empty());
    assert_eq!(decoded.charset, gbk_plan());
    assert!(decoded.charset.preserves_legacy());

    let rewritten = original.replace("广告", "已移除");
    let encoded = decoded.encode(rewritten.as_bytes().to_vec()).expect("重编码回 GBK");
    assert_eq!(gbk_decode(&encoded), rewritten);
}

#[test]
fn decode_body_gbk_gzip_and_encode_roundtrip() {
    let original = "<html><head><title>中文标题</title></head><body><p>广告内容</p></body></html>";
    let gz = gzip(&gbk_bytes(original));
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=gbk");
    res.set_header("Content-Encoding", "gzip");
    res.body = gz;

    let decoded = decode_body(&res).expect("GBK + gzip 应可解码");
    assert_eq!(decoded.text, original);
    assert_eq!(decoded.codings, vec![ContentCoding::Gzip]);
    assert_eq!(decoded.charset, gbk_plan());

    let rewritten = original.replace("广告", "已移除");
    let encoded = decoded.encode(rewritten.as_bytes().to_vec()).expect("重编码回 gzip+GBK");
    assert_eq!(gbk_decode(&gunzip(&encoded)), rewritten);
    // decode_body 不修改响应头；调用方按原链回写（见 engine/injector）。
    assert_eq!(res.header("Content-Encoding"), Some("gzip"));
    assert_eq!(res.header("Content-Type"), Some("text/html; charset=gbk"));
}

#[test]
fn utf16_declared_decodes_to_utf8_and_relabels() {
    let original = "<html><head><title>中文标题</title></head><body><p>广告内容</p></body></html>";
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-16le");
    res.body = utf16le_with_bom(original);

    let decoded = decode_body(&res).expect("UTF-16 应可解码");
    assert_eq!(decoded.text, original, "BOM 应被移除且内容为正确 UTF-8");
    assert!(matches!(decoded.charset, CharsetPlan::ToUtf8 { .. }));
    assert!(!decoded.charset.preserves_legacy());
    assert_eq!(
        relabeled_content_type(res.header("Content-Type"), decoded.charset).as_deref(),
        Some("text/html; charset=utf-8")
    );

    let rewritten = original.replace("广告", "已移除");
    let encoded = decoded.encode(rewritten.as_bytes().to_vec()).expect("UTF-8 写出");
    assert_eq!(String::from_utf8(encoded).expect("UTF-8"), rewritten);
}

#[test]
fn meta_sniffed_gbk_decodes_and_relabels_without_ct_charset() {
    let original =
        "<html><head><meta charset=\"gbk\"><title>中文标题</title></head><body><p>广告内容</p></body></html>";
    let bytes = gbk_bytes(original);
    assert!(
        bytes.len() > 1024 || String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]).contains("meta"),
        "meta 必须落在 1024 字节嗅探窗内"
    );
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html"); // 无 charset
    res.body = bytes;

    let decoded = decode_body(&res).expect("meta 嗅探 GBK 应可解码");
    assert_eq!(decoded.text, original);
    assert!(matches!(decoded.charset, CharsetPlan::ToUtf8 { .. }));
    assert_eq!(
        relabeled_content_type(res.header("Content-Type"), decoded.charset).as_deref(),
        Some("text/html; charset=utf-8")
    );
    let rewritten = original.replace("广告", "已移除");
    assert_eq!(
        decoded.encode(rewritten.as_bytes().to_vec()).expect("UTF-8 写出"),
        rewritten.as_bytes()
    );
}

#[test]
fn unmappable_char_in_legacy_encoding_is_rejected() {
    // GBK 表示不了 emoji：encoding_rs 默认会写 HTML 数字字符引用（在 <script> 里是坏数据），
    // 本实现检测 had_unmappable 后返回 EncodeFailed，调用方必须放弃改写、原样透传。
    let err = encode_from_utf8(gbk_plan(), "广告 😀").unwrap_err();
    match err {
        RawBodyError::EncodeFailed { encoding, detail } => {
            assert!(encoding.contains("GBK"), "encoding={encoding}");
            assert!(detail.contains("not representable"), "detail={detail}");
        }
        other => panic!("应返回 EncodeFailed，实际: {other:?}"),
    }

    // 经 DecodedBody::encode 同样拒绝（调用方据此恢复原始字节）。
    let original = "<html><body>广告</body></html>";
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=gbk");
    res.body = gbk_bytes(original);
    let decoded = decode_body(&res).expect("解码");
    assert!(matches!(
        decoded.encode("广告 😀".as_bytes().to_vec()),
        Err(RawBodyError::EncodeFailed { .. })
    ));
}

#[test]
fn safety_boundaries_strict_utf8_without_declared_legacy_charset() {
    // 声明 utf-8 但字节非法：Keep → 严格 UTF-8 拒绝（不猜、不乱码改写）。
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    res.body = vec![0xFF, 0xFE, 0x80];
    assert_eq!(decode_body(&res).unwrap_err(), RawBodyError::InvalidUtf8);

    // 无 charset、无 meta、字节也不是 UTF-8：按严格 UTF-8 拒绝且不改头
    // （Go 在 sniff 失败时会把原字节直通并改标 utf-8；本实现选择不盲改标，见模块头）。
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html");
    res.body = vec![0xD6, 0xD0, 0xCE, 0xC4];
    assert_eq!(decode_body(&res).unwrap_err(), RawBodyError::InvalidUtf8);
}

#[test]
fn relabeled_content_type_only_for_to_utf8_plans() {
    let legacy = resolve_plan(Some("text/html; charset=gbk"), b"");
    assert_eq!(relabeled_content_type(Some("text/html; charset=gbk"), legacy), None);
    assert_eq!(relabeled_content_type(Some("text/html; charset=gbk"), CharsetPlan::Keep), None);

    let utf16 = resolve_plan(Some("application/xhtml+xml; charset=utf-16"), b"");
    assert_eq!(
        relabeled_content_type(Some("application/xhtml+xml; charset=utf-16"), utf16).as_deref(),
        Some("application/xhtml+xml; charset=utf-8")
    );
    assert_eq!(
        relabeled_content_type(None, utf16).as_deref(),
        Some("text/html; charset=utf-8"),
        "缺 Content-Type 时回落 text/html"
    );
}
