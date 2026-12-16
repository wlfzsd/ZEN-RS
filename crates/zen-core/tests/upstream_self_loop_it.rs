//! 真机（进程级）验证：保存自指上游必须被拒、日志有原文、配置文件不被改写。
//!
//! 覆盖 lead 验收「把上游填成本程序端口 → 保存被拒且日志有原文」的保存期路径：
//! 真实 `ConfigStore`、真实 `config.json` 落盘、真实 `zen_core::log` 写文件。
//! 运行期兜底（手改 config.json 绕过保存期时仍返回 502）的真机证据见
//! `docs/SYSTEM_PROXY_LOOP.md`。

use zen_core::config::{ConfigStore, UpstreamProxyConfig, UpstreamProxyType};

fn upstream(host: &str, port: u16) -> UpstreamProxyConfig {
    UpstreamProxyConfig {
        enabled: true,
        kind: Some(UpstreamProxyType::Http),
        host: host.into(),
        port,
        ..Default::default()
    }
}

#[test]
fn saving_self_loop_upstream_is_rejected_with_log_and_file_untouched() {
    let dir = zen_core::test_support::unique_dir("upstream-selfloop-it");
    let log_dir = dir.join("logs");
    zen_core::log::init(&log_dir).expect("初始化日志文件");

    let store = ConfigStore::load_from(&dir).expect("加载配置");
    store.set_port(17970).expect("设置监听端口");

    // 先落一个合法上游（本机其它端口），保证 config.json 存在、有可比对的改前字节。
    store
        .set_upstream(upstream("127.0.0.1", 1080))
        .expect("合法上游应保存成功");
    let cfg_path = dir.join("config.json");
    let before = std::fs::read(&cfg_path).expect("读改前 config.json");

    // 真机保存动作：把上游填成本程序端口（127.0.0.1:17970）→ 必须被拒。
    let err = store
        .set_upstream(upstream("127.0.0.1", 17970))
        .expect_err("自指上游必须被拒绝");
    let msg = err.to_string();
    assert!(msg.contains("本程序自身"), "错误需可读：{msg}");
    assert!(msg.contains("127.0.0.1:17970"), "错误需含 host:port：{msg}");

    // 被拒的保存不得改写配置文件（逐字节比对）。
    let after = std::fs::read(&cfg_path).expect("读改后 config.json");
    assert_eq!(before, after, "被拒绝的保存不得改写 config.json");

    // 日志原文（真实 logger → 文件；flush 后读取）。
    zen_core::log::flush();
    let log_path = log_dir.join("zen-plus-rs.log");
    let log = std::fs::read_to_string(&log_path).expect("读日志文件");
    assert!(log.contains("拒绝保存上游代理"), "日志需有拒绝原文：{log}");
    assert!(log.contains("127.0.0.1:17970"), "日志需含 host:port：{log}");
    assert!(log.contains("本程序自身"), "日志需含判定原因：{log}");
}
