//! 自定义 `ZEN_ZSTD_WINDOW_LOG_MAX=24`：配置值按值生效（不夹回默认 23、也不是不限）。
//!
//! 独立测试文件 = 独立进程：进程级环境变量不会串到其它测试二进制。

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
fn env_value_is_applied_without_clamping() {
    std::env::set_var("ZEN_ZSTD_WINDOW_LOG_MAX", "24");

    // window_log=24（16 MiB 窗口）正好等于配置上限：接受。
    // 若配置被夹回默认 23，这一档会失败，因此它同时证明「配置按值生效」。
    let frame24 = zstd_frame_with_window_log(HTML.as_bytes(), 24);
    assert_eq!(10 + u32::from(frame24[5] >> 3), 24);
    let decoded = decode_body(&html_res(Some("zstd"), frame24))
        .expect("window_log=24 must be accepted when ZEN_ZSTD_WINDOW_LOG_MAX=24");
    assert_eq!(decoded.text, HTML);

    // window_log=25（32 MiB 窗口）> 配置上限：拒绝（证明配置值 24 确实是上限，而非不限）。
    let frame25 = zstd_frame_with_window_log(HTML.as_bytes(), 25);
    assert_eq!(10 + u32::from(frame25[5] >> 3), 25);
    let err = decode_body(&html_res(Some("zstd"), frame25))
        .expect_err("window_log=25 must be rejected when ZEN_ZSTD_WINDOW_LOG_MAX=24");
    match err {
        RawBodyError::DecodeFailed { encoding, detail } => {
            assert_eq!(encoding, "zstd");
            assert!(!detail.is_empty());
        }
        other => panic!("expected RawBodyError::DecodeFailed, got {other:?}"),
    }
}
