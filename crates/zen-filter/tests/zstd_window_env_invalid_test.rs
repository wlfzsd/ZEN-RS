//! 非法 `ZEN_ZSTD_WINDOW_LOG_MAX=28`（越上界）：回退默认上限 23（8 MiB）并告警，不 panic。
//!
//! 独立测试文件 = 独立进程：进程级环境变量不会串到其它测试二进制。
//! 其它非法输入（`abc`/空串/负值/`1`/`9`/`31` 等）的解析语义见
//! `src/httprewrite.rs` 的 `zstd_window_setting_rejects_out_of_range_and_garbage` 单测。

use std::io::Write;

use zen_core::types::ResInfo;
use zen_filter::httprewrite::{decode_body, RawBodyError};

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

fn zstd_frame_with_window_log(data: &[u8], window_log: u32) -> Vec<u8> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).expect("zstd encoder");
    enc.window_log(window_log).expect("set encoder window_log");
    enc.write_all(data).expect("write payload");
    enc.finish().expect("finish zstd frame")
}

#[test]
fn out_of_range_env_falls_back_to_default_cap() {
    std::env::set_var("ZEN_ZSTD_WINDOW_LOG_MAX", "28");

    // 回退默认 23：正好 23 的帧接受。
    let frame23 = zstd_frame_with_window_log(HTML.as_bytes(), 23);
    assert_eq!(10 + u32::from(frame23[5] >> 3), 23);
    let decoded = decode_body(&html_res(Some("zstd"), frame23))
        .expect("window_log=23 must be accepted under the fallback default cap");
    assert_eq!(decoded.text, HTML);

    // 24 的帧拒绝（若 28 被误当成合法值/不限，这里会失败）。
    let frame24 = zstd_frame_with_window_log(HTML.as_bytes(), 24);
    let err = decode_body(&html_res(Some("zstd"), frame24))
        .expect_err("window_log=24 must be rejected after invalid env falls back to default 23");
    assert!(
        matches!(err, RawBodyError::DecodeFailed { ref encoding, .. } if encoding == "zstd"),
        "expected DecodeFailed(zstd), got {err:?}"
    );
}
