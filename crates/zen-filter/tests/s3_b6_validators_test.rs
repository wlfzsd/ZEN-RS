//! S-B6 过滤缺口回归（默认 feature，mock 后端）：F-B6.4 压缩响应正文规则路径与
//! F-B6.5b 命中改写后 ETag/Cache-Control 更新。
//!
//! 2026-12-15 用户令：S-B6。真实规则（`$replace`/`$jsonprune` + gzip）端到端覆盖在
//! `s3_b6_body_rules_real_test.rs`（`--features real-rules`）。

use std::io::{Read, Write};
use std::sync::Arc;

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use zen_core::types::{ReqInfo, ResInfo};
use zen_filter::httprewrite::refresh_rewritten_validators;
use zen_filter::{ApplyReqOutcome, CosmeticInjector, FilterEngine, RulesBackend, RulesBackendError};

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

fn quoted(hash: &str) -> String {
    format!("\"{hash}\"")
}

/// 可编程 mock：`may_modify_response` 模拟「该请求可能触发正文级规则」；
/// `modify_res` 只在**拿到的字节**里做一次字面替换（拿到的若是压缩字节则自然不命中，
/// 可据此验证是否真的解码）。
struct MockBackend {
    may_modify: bool,
    replace: Option<(Vec<u8>, Vec<u8>)>,
    applied: Vec<String>,
}

impl RulesBackend for MockBackend {
    fn parse_rule(
        &self,
        _raw: &str,
        _filter_name: Option<&str>,
    ) -> Result<bool, RulesBackendError> {
        Ok(false)
    }

    fn modify_req(&self, _req: &mut ReqInfo) -> ApplyReqOutcome {
        ApplyReqOutcome::default()
    }

    fn modify_res(&self, _req: &ReqInfo, res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        if let Some((from, to)) = self.replace.as_ref() {
            if let Some(pos) = res
                .body
                .windows(from.len())
                .position(|window| window == from.as_slice())
            {
                let mut next = Vec::with_capacity(res.body.len() - from.len() + to.len());
                next.extend_from_slice(&res.body[..pos]);
                next.extend_from_slice(to);
                next.extend_from_slice(&res.body[pos + from.len()..]);
                res.body = next;
            }
        }
        Ok(self.applied.clone())
    }

    fn may_modify_response(&self, _req: &ReqInfo) -> bool {
        self.may_modify
    }

    fn compact(&self) {}

    fn rule_count(&self) -> usize {
        0
    }
}

fn engine(backend: MockBackend) -> FilterEngine {
    FilterEngine::new(Arc::new(backend))
}

fn gzip_xhtml_res(body: &[u8]) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "application/xhtml+xml; charset=utf-8");
    res.set_header("Content-Encoding", "gzip");
    res.set_header("ETag", "\"etag-xhtml-replace\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = gzip_bytes(body);
    res
}

#[test]
fn refresh_validators_updates_etag_and_cache_control() {
    let mut res = ResInfo::new(200);
    res.body = b"hello world".to_vec();
    res.set_header("ETag", "\"origin-etag\"");
    res.set_header("Cache-Control", "public, max-age=3600");
    refresh_rewritten_validators(&mut res);
    let expected = quoted(&short_hash(b"hello world"));
    assert_eq!(res.header("ETag"), Some(expected.as_str()));
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
    assert_ne!(res.header("ETag"), Some("\"origin-etag\""));

    // 正文再变：新 ETag 必须随正文变化（不沿用旧值）。
    let first = res.header("ETag").unwrap().to_string();
    res.body = b"hello world, rewritten".to_vec();
    refresh_rewritten_validators(&mut res);
    assert_ne!(res.header("ETag").unwrap(), first.as_str());
    assert_eq!(
        res.header("ETag"),
        Some(quoted(&short_hash(b"hello world, rewritten")).as_str())
    );
}

#[test]
fn refresh_validators_keeps_weak_prefix_and_no_store_and_absent_headers() {
    // 弱校验器保持弱前缀。
    let mut weak = ResInfo::new(200);
    weak.body = b"payload".to_vec();
    weak.set_header("ETag", "W/\"etag-origin-weak\"");
    refresh_rewritten_validators(&mut weak);
    assert_eq!(
        weak.header("ETag"),
        Some(format!("W/\"{}\"", short_hash(b"payload")).as_str())
    );

    // private 保留：no-cache, private（不把私密响应放进共享缓存）。
    let mut private = ResInfo::new(200);
    private.body = b"payload".to_vec();
    private.set_header("Cache-Control", "private, max-age=60");
    refresh_rewritten_validators(&mut private);
    assert_eq!(private.header("Cache-Control"), Some("no-cache, private"));

    // no-store 本就不可缓存：保持原值（不改写为 no-cache）。
    let mut no_store = ResInfo::new(200);
    no_store.body = b"payload".to_vec();
    no_store.set_header("Cache-Control", "no-store, max-age=0");
    refresh_rewritten_validators(&mut no_store);
    assert_eq!(no_store.header("Cache-Control"), Some("no-store, max-age=0"));

    // 原本没有 ETag/Cache-Control：不新增。
    let mut bare = ResInfo::new(200);
    bare.body = b"payload".to_vec();
    refresh_rewritten_validators(&mut bare);
    assert_eq!(bare.header("ETag"), None);
    assert_eq!(bare.header("Cache-Control"), None);
}

#[test]
fn gzip_body_rule_decodes_modifies_reencodes_and_refreshes_validators() {
    let plain = b"<html><body>XADMARK</body></html>";
    let engine = engine(MockBackend {
        may_modify: true,
        replace: Some((b"XADMARK".to_vec(), b"XREPLACED".to_vec())),
        applied: vec!["||localhost^$replace=/XADMARK/XREPLACED/g".to_string()],
    });
    let req = ReqInfo::get("https://localhost/xhtml-replace-gzip");
    let mut res = gzip_xhtml_res(plain);
    let original_gzip = res.body.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert_eq!(applied.len(), 1, "命中规则原文应回传");
    assert_eq!(res.header("Content-Encoding"), Some("gzip"), "编码链必须保留");
    assert_ne!(res.body, original_gzip, "正文确实改了：压缩字节应变化");
    assert_eq!(
        String::from_utf8(gunzip_bytes(&res.body)).expect("重编码后仍是合法 gzip/UTF-8"),
        "<html><body>XREPLACED</body></html>"
    );
    let expected_etag = quoted(&short_hash(&res.body));
    assert_eq!(res.header("ETag"), Some(expected_etag.as_str()));
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));
}

#[test]
fn gzip_body_unchanged_preserves_original_bytes_and_validators() {
    // 规则候选存在（may_modify=true）但正文无 token：解码→未命中→必须恢复原始 gzip 字节，
    // 不重编码、不动 ETag/Cache-Control（对应 hit 臂 xhtml-nohit / 无 token 压缩响应）。
    let plain = b"<html><body>no token here</body></html>";
    let engine = engine(MockBackend {
        may_modify: true,
        replace: Some((b"XADMARK".to_vec(), b"XREPLACED".to_vec())),
        applied: vec!["||localhost^$header=cache-control:/x/".to_string()],
    });
    let req = ReqInfo::get("https://localhost/xhtml-nohit");
    let mut res = gzip_xhtml_res(plain);
    let original_gzip = res.body.clone();

    let applied = engine.handle_response(&req, &mut res).expect("handle_response");
    assert_eq!(applied.len(), 1, "头级规则仍应上报命中");
    assert_eq!(res.body, original_gzip, "正文未变必须逐字节保留原始压缩字节");
    assert_eq!(res.header("ETag"), Some("\"etag-xhtml-replace\""));
    assert_eq!(res.header("Cache-Control"), Some("max-age=60"));
    assert_eq!(res.header("Content-Encoding"), Some("gzip"));
}

#[test]
fn gzip_decode_failure_preserves_original_bytes_and_validators() {
    let engine = engine(MockBackend {
        may_modify: true,
        replace: Some((b"XADMARK".to_vec(), b"XREPLACED".to_vec())),
        applied: vec!["||localhost^$replace=/XADMARK/XREPLACED/g".to_string()],
    });
    let req = ReqInfo::get("https://localhost/broken-gzip");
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
    assert_eq!(res.body, original, "解不开必须原样透传原始字节");
    assert_eq!(res.header("Content-Encoding"), Some("gzip"));
    assert_eq!(res.header("ETag"), Some("\"etag-broken\""), "未改写正文不得改 ETag");
    assert_eq!(res.header("Cache-Control"), Some("max-age=60"));
}

#[test]
fn identity_body_rule_change_refreshes_validators_and_noop_does_not() {
    let engine = engine(MockBackend {
        may_modify: true,
        replace: Some((b"XADMARK".to_vec(), b"XREPLACED".to_vec())),
        applied: vec!["||localhost^$replace=/XADMARK/XREPLACED/g".to_string()],
    });
    let req = ReqInfo::get("https://localhost/xhtml-replace");

    // 命中：identity 正文改写 → ETag/Cache-Control 刷新。
    let mut hit = ResInfo::new(200);
    hit.set_header("Content-Type", "application/xhtml+xml; charset=utf-8");
    hit.set_header("ETag", "\"etag-xhtml-replace\"");
    hit.set_header("Cache-Control", "max-age=60");
    hit.body = b"<html><body>XADMARK</body></html>".to_vec();
    engine.handle_response(&req, &mut hit).expect("handle_response");
    assert_eq!(
        String::from_utf8(hit.body.clone()).unwrap(),
        "<html><body>XREPLACED</body></html>"
    );
    let expected_etag = quoted(&short_hash(&hit.body));
    assert_eq!(hit.header("ETag"), Some(expected_etag.as_str()));
    assert_eq!(hit.header("Cache-Control"), Some("no-cache"));

    // 未命中（无 token）：正文不变 → 头原样。
    let mut miss = ResInfo::new(200);
    miss.set_header("Content-Type", "application/xhtml+xml; charset=utf-8");
    miss.set_header("ETag", "\"etag-xhtml-nohit\"");
    miss.set_header("Cache-Control", "max-age=60");
    miss.body = b"<html><body>plain</body></html>".to_vec();
    engine.handle_response(&req, &mut miss).expect("handle_response");
    assert_eq!(miss.body, b"<html><body>plain</body></html>");
    assert_eq!(miss.header("ETag"), Some("\"etag-xhtml-nohit\""));
    assert_eq!(miss.header("Cache-Control"), Some("max-age=60"));
}

#[test]
fn empty_body_stream_path_does_not_touch_validators() {
    let engine = engine(MockBackend {
        may_modify: true,
        replace: Some((b"XADMARK".to_vec(), b"XREPLACED".to_vec())),
        applied: vec!["||localhost^$replace=/XADMARK/XREPLACED/g".to_string()],
    });
    let req = ReqInfo::get("https://localhost/streamed");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "application/xhtml+xml; charset=utf-8");
    res.set_header("ETag", "\"etag-stream\"");
    res.set_header("Cache-Control", "max-age=60");

    engine.handle_response(&req, &mut res).expect("handle_response");
    assert!(res.body.is_empty());
    assert_eq!(res.header("ETag"), Some("\"etag-stream\""));
    assert_eq!(res.header("Cache-Control"), Some("max-age=60"));
}

#[test]
fn may_modify_false_keeps_plain_modify_res_without_decoding() {
    // 旧行为保持：无正文规则候选时，压缩字节直接交给 modify_res（不解压、不重编码、不改头）。
    let engine = engine(MockBackend {
        may_modify: false,
        replace: Some((b"XADMARK".to_vec(), b"XREPLACED".to_vec())),
        applied: vec![],
    });
    let req = ReqInfo::get("https://localhost/xhtml-replace-gzip");
    let mut res = gzip_xhtml_res(b"<html><body>XADMARK</body></html>");
    let original_gzip = res.body.clone();

    engine.handle_response(&req, &mut res).expect("handle_response");
    assert_eq!(res.body, original_gzip);
    assert_eq!(res.header("ETag"), Some("\"etag-xhtml-replace\""));
    assert_eq!(res.header("Cache-Control"), Some("max-age=60"));
}

#[test]
fn injection_success_refreshes_validators_and_miss_does_not() {
    let inj = CosmeticInjector::new();
    inj.add_rule("example.com##.ad", true).unwrap();

    // 命中注入（identity HTML）：ETag/Cache-Control 更新，弱 ETag 保持弱前缀。
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    res.set_header("ETag", "W/\"etag-html-weak\"");
    res.set_header("Cache-Control", "max-age=60");
    res.body = b"<html><head></head><body>hi</body></html>".to_vec();
    let report = inj.inject_into_response("example.com", &mut res).unwrap();
    assert!(report.inserted);
    assert_eq!(
        res.header("ETag"),
        Some(format!("W/\"{}\"", short_hash(&res.body)).as_str())
    );
    assert_eq!(res.header("Cache-Control"), Some("no-cache"));

    // 命中注入（gzip HTML）：校验器按重编码后的线上字节计算，Content-Encoding 保留。
    let mut gz = ResInfo::new(200);
    gz.set_header("Content-Type", "text/html; charset=utf-8");
    gz.set_header("Content-Encoding", "gzip");
    gz.set_header("ETag", "\"etag-html-gzip\"");
    gz.set_header("Cache-Control", "public, max-age=300");
    gz.body = gzip_bytes(b"<html><head></head><body>hi</body></html>");
    let report = inj.inject_into_response("example.com", &mut gz).unwrap();
    assert!(report.inserted);
    assert_eq!(gz.header("Content-Encoding"), Some("gzip"));
    let decoded = String::from_utf8(gunzip_bytes(&gz.body)).expect("注入后仍是合法 gzip");
    assert!(
        decoded.contains("cosmetic.css"),
        "应注入 CSS 资产标签: {decoded}"
    );
    let expected_etag = quoted(&short_hash(&gz.body));
    assert_eq!(gz.header("ETag"), Some(expected_etag.as_str()));
    assert_ne!(gz.header("ETag"), Some("\"etag-html-gzip\""));
    assert_eq!(gz.header("Cache-Control"), Some("no-cache"));

    // 未命中（该主机无资产）：不注入、头原样。
    let mut miss = ResInfo::new(200);
    miss.set_header("Content-Type", "text/html; charset=utf-8");
    miss.set_header("ETag", "\"etag-other\"");
    miss.set_header("Cache-Control", "max-age=60");
    miss.body = b"<html><head></head><body>hi</body></html>".to_vec();
    let report = inj.inject_into_response("other.example", &mut miss).unwrap();
    assert!(!report.inserted);
    assert_eq!(miss.header("ETag"), Some("\"etag-other\""));
    assert_eq!(miss.header("Cache-Control"), Some("max-age=60"));
}
