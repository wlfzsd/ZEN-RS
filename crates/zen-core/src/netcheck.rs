//! 本机地址判定（上游代理自指/回环防护用；不引入新依赖）。
//!
//! 判定「host 是否本机地址」分三层，**不做每次请求的 DNS**：
//! - 字面量 `localhost`；
//! - 字面量 IP：回环/未指定 → 本机；其它 IP 用「在本机绑定该 IP 的 0 端口」探测
//!   （本机已分配的网卡/别名 IP 才能 bind 成功，无需维护网段白名单）；
//! - 其它主机名：由调用方在**初始化时解析一次**（[`resolve_host_local`]），对解析出的每个
//!   `SocketAddr` 做 scope 感知的本机探测（覆盖 `DESKTOP-xxx` 解析到本机 IPv6 链路本地地址的情形）。
//!   解析失败返回 `None`＝未知，由调用方记 WARN 说明未做自指判断（不静默放行也不静默拒绝）。
//!
//! 上游 `host:port` 与本程序监听端口相同且 host 是本机地址 ⇒ 请求会转给自己（回环）。
//! 运行期判断是**兜底**；根因拦截在 `ConfigStore::set_upstream`（保存配置时）。

use std::net::{IpAddr, SocketAddr, TcpListener, ToSocketAddrs};

/// 去掉 IPv6 的方括号（调用方可能给 `[::1]`；`url` crate 的 host_str 会带括号）。
fn strip_brackets(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

/// 带 scope 的套接字地址是否是本机可绑定地址（IPv6 链路本地地址需要 scope_id 才能 bind）。
fn addr_is_local(addr: SocketAddr) -> bool {
    match addr.ip() {
        ip if ip.is_loopback() || ip.is_unspecified() => true,
        _ => TcpListener::bind(addr).is_ok(),
    }
}

fn ip_is_local(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    // 非回环 IP：能在这台机器上 bind 才说明是本机地址（网卡/别名）。
    TcpListener::bind(SocketAddr::new(ip, 0)).is_ok()
}

/// host 是否是本机地址（**只做字面量判断，不解析 DNS**）。
///
/// 非字面量主机名一律返回 `false`：保存配置时不能因 DNS 卡住或随网络环境误判。
/// 需要覆盖主机名时用 [`resolve_host_local`]（初始化时调用一次）。
pub fn host_is_local(host: &str) -> bool {
    let host = strip_brackets(host);
    if host.is_empty() {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let Ok(ip) = host.parse::<IpAddr>() else {
        return false;
    };
    ip_is_local(ip)
}

/// 主机是否本机地址（含主机名解析）。
///
/// 返回：`Some(true)`＝本机、`Some(false)`＝确定不是本机、`None`＝解析失败/未知。
/// **调用约定**：主机名解析只应在初始化（适配器装配、保存配置）时调用一次，不要放进请求热路径。
pub fn resolve_host_local(host: &str) -> Option<bool> {
    let host = strip_brackets(host);
    if host.is_empty() {
        return Some(false);
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Some(true);
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip_is_local(ip));
    }
    match (host, 0u16).to_socket_addrs() {
        Ok(addrs) => {
            let mut seen = 0usize;
            for addr in addrs {
                seen += 1;
                if addr_is_local(addr) {
                    return Some(true);
                }
            }
            if seen == 0 {
                None
            } else {
                Some(false)
            }
        }
        Err(_) => None,
    }
}

/// 上游 `host:port` 指向本程序监听地址时返回可读原因（否则 `None`）。
///
/// `host_local` 是 host 是否本机地址的判定结果（`Some(false)`/`None` 均不拦；`None` 由调用方记 WARN）。
/// `listen_port == 0`（端口由系统分配、此刻未知）时不做判断。
pub fn self_loop_reason_with(
    host: &str,
    port: u16,
    listen_port: u16,
    host_local: Option<bool>,
) -> Option<String> {
    if listen_port == 0 || port != listen_port || host_local != Some(true) {
        return None;
    }
    Some(format!(
        "上游代理不能指向本程序自身（{host}:{port}）：该地址是本机地址，且端口等于本程序监听端口 {listen_port}（请求会转给自己 → 无限递归）"
    ))
}

/// 字面量版本（不解析 DNS）：配置期字面量校验用。
pub fn self_loop_reason(host: &str, port: u16, listen_port: u16) -> Option<String> {
    self_loop_reason_with(host, port, listen_port, Some(host_is_local(host)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_is_local_truth_table() {
        assert!(host_is_local("localhost"));
        assert!(host_is_local("LOCALHOST"));
        assert!(host_is_local(" 127.0.0.1 "));
        assert!(host_is_local("127.0.0.1"));
        assert!(host_is_local("::1"));
        assert!(host_is_local("[::1]"));
        assert!(host_is_local("0.0.0.0"));
        assert!(!host_is_local("example.com"));
        assert!(!host_is_local("upstream.internal"));
        assert!(!host_is_local(""));
        // TEST-NET-3（203.0.113.0/24）保证不是本机已分配地址
        assert!(!host_is_local("203.0.113.1"));
    }

    #[test]
    fn self_loop_truth_table() {
        // 本机地址 + 与监听端口相同 → 拦住
        for host in ["127.0.0.1", "localhost", "::1", "[::1]", "0.0.0.0"] {
            let reason = self_loop_reason(host, 19997, 19997);
            assert!(reason.is_some(), "host={host} 应判自指");
            let reason = reason.unwrap();
            assert!(reason.contains(host), "原因需含 host：{reason}");
            assert!(reason.contains("19997"), "原因需含端口：{reason}");
        }
        // 端口不同 → 放行（本机上的其它代理服务是合法上游）
        assert!(self_loop_reason("127.0.0.1", 1080, 19997).is_none());
        assert!(self_loop_reason("localhost", 1080, 19997).is_none());
        // 外部主机 → 放行
        assert!(self_loop_reason("example.com", 19997, 19997).is_none());
        // 监听端口未知（0）→ 不做判断
        assert!(self_loop_reason("127.0.0.1", 19997, 0).is_none());
        // host_local=未知/非本机 → 一律不拦（未知由初始化处记 WARN）
        assert!(self_loop_reason_with("127.0.0.1", 19997, 19997, None).is_none());
        assert!(self_loop_reason_with("127.0.0.1", 19997, 19997, Some(false)).is_none());
    }

    #[test]
    fn local_nic_ip_is_recognized_when_available() {
        // 用一个不做实际收发的 UDP connect 取本机主网卡地址；拿不到就跳过（CI/无网环境）。
        let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") else {
            return;
        };
        if sock.connect("1.1.1.1:80").is_err() {
            return;
        }
        let Ok(local) = sock.local_addr() else {
            return;
        };
        if local.ip().is_loopback() || local.ip().is_unspecified() {
            return;
        }
        assert!(
            host_is_local(&local.ip().to_string()),
            "本机网卡地址 {local} 应判为本机"
        );
    }

    #[test]
    fn resolve_host_classes_five() {
        // ① localhost（字面量，不查 DNS）
        assert_eq!(resolve_host_local("localhost"), Some(true));

        // ② 本机名（真实解析；本项目机器名必须能解析，否则运行期无法判自指）
        let name = std::env::var("COMPUTERNAME").unwrap_or_default();
        if !name.is_empty() {
            assert_eq!(
                resolve_host_local(&name),
                Some(true),
                "本机名 {name} 必须解析为本机（否则自指防护失效）"
            );
        }

        // ③ 本机 IPv6 字面量
        assert_eq!(resolve_host_local("::1"), Some(true));
        assert_eq!(resolve_host_local("[::1]"), Some(true));
        // 无 scope 的链路本地字面量无法证明属于本机 → 不判本机（局限见文档）
        assert_eq!(resolve_host_local("fe80::1"), Some(false));

        // ④ 外部域名：绝不能被判成本机（解析失败也算未知，但不得 Some(true)）
        let ext = resolve_host_local("example.com");
        assert_ne!(ext, Some(true), "外部域名不得判本机：{ext:?}");

        // ⑤ 解析失败：未知（None），调用方按 WARN 处理而不是静默拦/放
        let missing = format!("zen-no-such-host-{}.invalid", std::process::id());
        assert_eq!(resolve_host_local(&missing), None, "解析失败必须是 None");
    }
}
