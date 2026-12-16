//! zstd 解码窗口上限（`ZEN_ZSTD_WINDOW_LOG_MAX`，默认 23 = 8 MiB）的默认行为端到端测试。
//!
//! 覆盖：
//! * 正常小窗口帧（标准单段帧与 window_log=23 流式帧）在默认上限下逐字节解出；
//! * 声明 window_log=24（16 MiB 窗口）的帧被 `decode_body` 拒绝为
//!   `RawBodyError::DecodeFailed{encoding:"zstd"}`；
//! * injector 与 engine 沿用现有 fail-open：原字节透传 / 跳过注入，响应头与正文不变。
//!
//! 环境变量 `=0`（旧行为）、自定义值、非法值见同目录 `zstd_window_env_*_test.rs`
//! （每个测试文件是独立进程，进程级环境变量不串扰）。

use std::io::Write;
use std::sync::{Arc, Mutex};

use zen_core::exemption::Exemption;
use zen_core::types::{ReqInfo, ResInfo};
use zen_filter::httprewrite::{decode_body, ContentCoding, RawBodyError};
use zen_filter::injector::CosmeticInjector;
use zen_filter::{ApplyReqOutcome, FilterEngine, RulesBackend, RulesBackendError};

const HTML: &str = r#"<html><head><title>t</title></head><body><div class="ad">AD</div><p>content</p></body></html>"#;

fn html_res(encoding: Option<&str>, body: Vec<u8>) -> ResInfo {
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "text/html; charset=utf-8");
    if let Some(enc) = encoding {
        res.set_header("Content-Encoding", enc);
    }
    res.body = body;
    res
}

/// 用流式编码器构造声明 `window_log` 的 zstd 帧（未知内容长度 → 帧头带 Window_Descriptor）。
///
/// 与 `encode_all`（单段帧，窗口 = 内容长度）不同，流式帧的窗口由 `window_log` 决定，
/// 因此可以用很小的 payload 构造出声明大窗口的合法帧。
fn zstd_frame_with_window_log(data: &[u8], window_log: u32) -> Vec<u8> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).expect("zstd encoder");
    enc.window_log(window_log).expect("set encoder window_log");
    enc.write_all(data).expect("write payload");
    enc.finish().expect("finish zstd frame")
}

/// 独立解析 zstd 帧头（不依赖被测代码）：返回 `(single_segment, 窗口指数下界)`。
///
/// 帧格式：4 字节 magic + 1 字节 Frame_Header_Descriptor；`Single_Segment=0` 时下一字节为
/// Window_Descriptor（高 5 位为 exponent，窗口大小 ≥ 2^(10+exponent)）。
fn frame_header_window_log(frame: &[u8]) -> (bool, Option<u32>) {
    assert_eq!(&frame[..4], &[0x28, 0xb5, 0x2f, 0xfd], "zstd magic");
    let fhd = frame[4];
    let single_segment = (fhd >> 5) & 1 == 1;
    if single_segment {
        (true, None)
    } else {
        (false, Some(10 + u32::from(frame[5] >> 3)))
    }
}

/// 外部环境已预设该开关时（例如做 A/B 运行），默认值断言不适用：跳过并说明。
fn env_preset() -> bool {
    if std::env::var_os("ZEN_ZSTD_WINDOW_LOG_MAX").is_some() {
        eprintln!(
            "note: ZEN_ZSTD_WINDOW_LOG_MAX is preset in the environment; skipping default-limit assertions"
        );
        true
    } else {
        false
    }
}

#[test]
fn frame_builder_really_declares_large_window() {
    let frame = zstd_frame_with_window_log(HTML.as_bytes(), 24);
    let (single_segment, window_log) = frame_header_window_log(&frame);
    assert!(!single_segment, "streaming frame must carry a window descriptor");
    let wl = window_log.expect("window descriptor present");
    assert!(
        wl >= 24,
        "frame must declare window > 8 MiB (window_log >= 24), got {wl}"
    );
    // 帧本身合法：zstd 默认上限 27 可解。
    assert_eq!(zstd::stream::decode_all(frame.as_slice()).unwrap(), HTML.as_bytes());
}

#[test]
fn default_limit_accepts_small_window_frames_byte_for_byte() {
    if env_preset() {
        return;
    }
    // ① 标准单段帧（`encode_all`）：逐字节解出。
    let small = zstd::stream::encode_all(HTML.as_bytes(), 3).unwrap();
    let decoded = decode_body(&html_res(Some("zstd"), small))
        .expect("small-window zstd frame must decode under the default cap");
    assert_eq!(decoded.text, HTML);
    assert_eq!(decoded.codings, vec![ContentCoding::Zstd]);

    // ② 流式帧 window_log=23（正好等于默认上限）：接受且正文逐字节同。
    let at_cap = zstd_frame_with_window_log(HTML.as_bytes(), 23);
    assert_eq!(frame_header_window_log(&at_cap).1, Some(23));
    let decoded = decode_body(&html_res(Some("zstd"), at_cap))
        .expect("window_log=23 must be accepted under the default cap");
    assert_eq!(decoded.text, HTML);
}

#[test]
fn default_limit_rejects_window_log_24_with_decode_failed() {
    if env_preset() {
        return;
    }
    let frame = zstd_frame_with_window_log(HTML.as_bytes(), 24);
    assert!(frame_header_window_log(&frame).1.unwrap() >= 24);
    let err = decode_body(&html_res(Some("zstd"), frame))
        .expect_err("window_log=24 frame must be rejected under the default 23 cap");
    match err {
        RawBodyError::DecodeFailed { encoding, detail } => {
            assert_eq!(encoding, "zstd");
            assert!(!detail.is_empty(), "detail must carry the zstd error");
        }
        other => panic!("expected RawBodyError::DecodeFailed, got {other:?}"),
    }
}

#[test]
fn injector_skips_big_window_zstd_and_passes_original_bytes_through() {
    if env_preset() {
        return;
    }
    let frame = zstd_frame_with_window_log(HTML.as_bytes(), 24);
    let len = frame.len().to_string();
    let mut res = html_res(Some("zstd"), frame.clone());
    res.set_header("Content-Length", &len);
    let inj = CosmeticInjector::new();
    inj.add_rule("example.com##.ad", true).unwrap();
    let report = inj
        .inject_into_response("example.com", &mut res)
        .expect("inject must not raise (decode failure is reported via skipped_reason)");
    assert!(!report.inserted, "big-window zstd must not be rewritten");
    let reason = report.skipped_reason.as_deref().unwrap_or_default();
    assert!(
        reason.contains("content-encoding") && reason.contains("zstd"),
        "skip reason should name the zstd decode failure, got {reason:?}"
    );
    assert_eq!(res.body, frame, "original zstd bytes must pass through unchanged");
    assert_eq!(res.header("Content-Encoding"), Some("zstd"));
    assert_eq!(res.header("Content-Length"), Some(len.as_str()));
}

/// 最小 mock 后端：`may_modify_response=true`，`modify_res` 记录看到的正文并报告命中。
struct RecordBodyBackend {
    seen_body: Mutex<Option<Vec<u8>>>,
}

impl RulesBackend for RecordBodyBackend {
    fn parse_rule(
        &self,
        _raw: &str,
        _filter_name: Option<&str>,
    ) -> Result<bool, RulesBackendError> {
        Ok(false)
    }

    fn modify_req(&self, _req: &mut ReqInfo) -> ApplyReqOutcome {
        ApplyReqOutcome {
            applied: Vec::new(),
            should_block: false,
            redirect_url: None,
        }
    }

    fn modify_res(&self, _req: &ReqInfo, res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        *self.seen_body.lock().unwrap() = Some(res.body.clone());
        Ok(vec!["mock-response-rule".to_string()])
    }

    fn may_modify_response(&self, _req: &ReqInfo) -> bool {
        true
    }

    fn active_exemptions(&self, _req: &ReqInfo) -> Exemption {
        Exemption::NONE
    }

    fn compact(&self) {}

    fn rule_count(&self) -> usize {
        0
    }
}

#[test]
fn engine_body_rule_path_passes_original_bytes_through_on_rejected_zstd() {
    if env_preset() {
        return;
    }
    let frame = zstd_frame_with_window_log(HTML.as_bytes(), 24);
    let backend = Arc::new(RecordBodyBackend {
        seen_body: Mutex::new(None),
    });
    let engine = FilterEngine::new(backend.clone());
    let req = ReqInfo::get("https://example.com/data.json");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", "application/json");
    res.set_header("Content-Encoding", "zstd");
    res.body = frame.clone();

    let applied = engine
        .handle_response(&req, &mut res)
        .expect("handle_response must not fail on decode error (fail-open)");
    assert_eq!(applied, vec!["mock-response-rule".to_string()]);
    assert_eq!(
        *backend.seen_body.lock().unwrap(),
        Some(frame.clone()),
        "body-rule backend must receive the original wire bytes when decode is rejected"
    );
    assert_eq!(res.body, frame, "decode failure must leave the wire bytes untouched");
    assert_eq!(res.header("Content-Encoding"), Some("zstd"));
}
