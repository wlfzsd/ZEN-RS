//! `ZEN_ZSTD_WINDOW_LOG_MAX=0` = 关闭窗口上限（旧行为）：window_log=24 的帧应能解出并注入。
//!
//! 独立测试文件 = 独立进程：进程级环境变量不会串到其它测试二进制。
//! 写法参考 `rawbody_codec_test.rs`（独立编码器构造 fixture，避免用被测代码生成输入）。

use std::io::Write;

use zen_core::types::ResInfo;
use zen_filter::httprewrite::{decode_body, ContentCoding};
use zen_filter::injector::CosmeticInjector;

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
fn env_zero_disables_cap_legacy_behavior() {
    std::env::set_var("ZEN_ZSTD_WINDOW_LOG_MAX", "0");
    let frame = zstd_frame_with_window_log(HTML.as_bytes(), 24);
    assert_eq!(10 + u32::from(frame[5] >> 3), 24, "frame must declare window_log=24");

    // 旧行为：不设 window_log_max → zstd 默认上限 27 → 16 MiB 窗口帧可解。
    let decoded = decode_body(&html_res(Some("zstd"), frame.clone()))
        .expect("ZEN_ZSTD_WINDOW_LOG_MAX=0 must disable the cap (legacy behavior)");
    assert_eq!(decoded.text, HTML);
    assert_eq!(decoded.codings, vec![ContentCoding::Zstd]);

    // 旧行为下注入也能成功：解码 → 注入 → 按原编码重编码，Content-Encoding 保持 zstd。
    let inj = CosmeticInjector::new();
    inj.add_rule("example.com##.ad", true).unwrap();
    let mut inj_res = html_res(Some("zstd"), frame);
    let report = inj
        .inject_into_response("example.com", &mut inj_res)
        .expect("inject must not raise");
    assert!(
        report.inserted,
        "injection must succeed when the cap is off: {:?}",
        report.skipped_reason
    );
    assert_eq!(inj_res.header("Content-Encoding"), Some("zstd"));
    let html = String::from_utf8(zstd::stream::decode_all(inj_res.body.as_slice()).unwrap()).unwrap();
    assert!(
        html.contains("cosmetic.css") || html.contains(".ad{display:none!important;}"),
        "injected HTML missing cosmetic asset/style: {html}"
    );
    assert!(
        html.contains(r#"<div class="ad">AD</div>"#),
        "original content must remain: {html}"
    );
}
