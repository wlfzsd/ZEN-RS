//! 系统代理残留判定的纯逻辑测试（不写注册表、不动用户系统设置）。
//!
//! 背景（2026-12-10 用户实测投诉）：注册表 `AutoConfigURL` 停在
//! `http://127.0.0.1:<port>/proxy.pac` 而该端口早已没人监听，浏览器走 PAC 失败。
//! 自愈判据必须同时满足三条（`sysproxy::restore_system_proxy`）：
//! ① URL 是 Zen 形状；② 端口明确无人监听；③ 本进程数据目录无快照（有快照则先还原）。
//! 这里用真值表 + 真实 TCP 监听者（反例控制组）把判据钉死。

use std::net::TcpListener;

use zen_net::sysproxy::{
    decide_residue_action, detect_zen_residue, parse_zen_pac_url, ResidueDecision,
};

/// 残迹判定真值表：只有「Zen 形状 + 端口无人监听」才清；其余一律不动。
#[test]
fn zen_pac_url_truth_table() {
    // Zen 自己的 PAC 形状：127.0.0.1 与 localhost 都算（`pac::pac_url` 固定前者）。
    assert_eq!(
        parse_zen_pac_url("http://127.0.0.1:65001/proxy.pac"),
        Some(65001)
    );
    assert_eq!(
        parse_zen_pac_url("  http://localhost:65001/proxy.pac  "),
        Some(65001)
    );
    assert_eq!(
        parse_zen_pac_url("HTTP://LOCALHOST:65001/proxy.pac"),
        Some(65001),
        "scheme/host 大小写不敏感"
    );

    // 非 Zen 形状：一律不得认领（宁缺不错，避免误清用户自己的 PAC）。
    for url in [
        "https://127.0.0.1:65001/proxy.pac", // 非 http
        "http://127.0.0.1:65001/other.pac",  // 路径不对
        "http://127.0.0.1:65001/proxy.pac?x=1", // 带 query
        "http://127.0.0.1:65001/proxy.pac#frag", // 带 fragment
        "http://example.com:65001/proxy.pac", // 非回环主机
        "http://10.0.0.1:65001/proxy.pac",    // 非回环主机
        "http://127.0.0.1/proxy.pac",         // 没有显式端口
        "http://127.0.0.1:0/proxy.pac",       // 端口 0 非法
        "http://wpad/proxy.pac",              // 用户自己的 WPAD
        "proxy.pac",                          // 不是 URL
        "",                                   // 空
    ] {
        assert_eq!(parse_zen_pac_url(url), None, "不得认领：{url}");
    }

    // 判定层：无快照 + Zen 形状 + 端口明确无人监听 ⇒ 清理，且带回被清理的 URL/端口。
    assert_eq!(
        decide_residue_action(false, &Some("http://127.0.0.1:65001/proxy.pac".into()), true),
        ResidueDecision::ClearResidue {
            url: "http://127.0.0.1:65001/proxy.pac".into(),
            port: 65001,
        }
    );
    // 端口仍有人监听 / 非 Zen 形状 / 没有 AutoConfigURL：都不动。
    assert_eq!(
        decide_residue_action(false, &Some("http://127.0.0.1:65001/proxy.pac".into()), false),
        ResidueDecision::Nothing
    );
    assert_eq!(
        decide_residue_action(false, &Some("http://wpad/proxy.pac".into()), true),
        ResidueDecision::Nothing
    );
    assert_eq!(
        decide_residue_action(false, &None, true),
        ResidueDecision::Nothing
    );
}

/// 快照优先于残迹：只要有快照，无论注册表里 PAC 长什么样、端口是否在监听，都先按快照还原。
#[test]
fn snapshot_restore_takes_priority_over_residue() {
    let zen = Some("http://127.0.0.1:65001/proxy.pac".into());
    assert_eq!(
        decide_residue_action(true, &zen, true),
        ResidueDecision::RestoreSnapshot,
        "有快照时不能被「清残迹」抢走（快照才是用户原值）"
    );
    assert_eq!(
        decide_residue_action(true, &zen, false),
        ResidueDecision::RestoreSnapshot
    );
    assert_eq!(
        decide_residue_action(true, &Some("http://wpad/proxy.pac".into()), false),
        ResidueDecision::RestoreSnapshot
    );
    assert_eq!(
        decide_residue_action(true, &None, false),
        ResidueDecision::RestoreSnapshot
    );
}

/// 反例控制组：同形状 PAC 地址，但端口真的有监听者时必须不动。
///
/// 这正是「非 Zen 的 PAC 不得被清」的边界：用户/其它工具可能在本机跑自己的 PAC 服务，
/// 形状与 Zen 相同（`/proxy.pac`），只能靠「端口是否有人监听」区分。
#[test]
fn non_zen_pac_with_live_listener_is_never_claimed() {
    // 优先用 8080（用户令里点名的例子）；被占用就退回系统分配端口。
    let listener = TcpListener::bind(("127.0.0.1", 8080))
        .or_else(|_| TcpListener::bind(("127.0.0.1", 0)))
        .expect("绑定一个本地监听端口");
    let port = listener.local_addr().expect("读取监听端口").port();
    let url = format!("http://127.0.0.1:{port}/proxy.pac");

    assert_eq!(
        detect_zen_residue(Some(&url)),
        None,
        "端口 {port} 有监听者，绝不能判成 Zen 残留"
    );
    assert_eq!(
        decide_residue_action(false, &Some(url.clone()), false),
        ResidueDecision::Nothing
    );
    // 监听者仍在（listener 未 drop），端口探测必须稳定返回「有人监听」。
    assert!(!zen_net::sysproxy::loopback_port_is_unlistened(port));
}

/// 正例控制组：绑过又释放的端口（确实无人监听）必须被判为残留。
#[test]
fn closed_loopback_port_is_detected_as_residue() {
    for _ in 0..5 {
        // bind 后立刻释放：端口在当前机器上无人监听（极小概率被别的进程抢到，故重试）。
        let port = {
            let probe = TcpListener::bind(("127.0.0.1", 0)).expect("探测空闲端口");
            probe.local_addr().expect("读取探测端口").port()
        };
        let url = format!("http://127.0.0.1:{port}/proxy.pac");
        if detect_zen_residue(Some(&url)) == Some(port) {
            // localhost 变体与 127.0.0.1 等价（同一端口、同一探测）。
            let localhost_url = format!("http://localhost:{port}/proxy.pac");
            assert_eq!(detect_zen_residue(Some(&localhost_url)), Some(port));
            return;
        }
    }
    panic!("连续 5 次都没把刚释放的空闲端口判为残留");
}
