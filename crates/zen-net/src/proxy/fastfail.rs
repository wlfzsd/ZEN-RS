// theme=zen-net status=active date=2026-12-11
//! Windows 回环目标「连接被拒」快速失败（对齐 Go `net/fd_windows.go`）。
//!
//! 背景（2026-12-11，说明见 `docs/SLOW_FAIL.md`）：上游配 `127.0.0.1:1` 时一次 502 要
//! ~2.06s，Go 原版 ~22ms。根因：Windows 普通 `connect()`（tokio/mio 走这条）在**回环**目标
//! 端口被拒时要等 SYN 重传窗口才报 ECONNREFUSED；Go 在 ConnectEx 前对回环目标设置
//! `SIO_TCP_INITIAL_RTO`（`MaxSynRetransmissions=254`，Win10.0.16299+ 的
//! `TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS`），RST 立即返回。
//!
//! 本机实测证据：同一个 Go 进程内 `net.Dial`（ConnectEx）=0-1ms vs `syscall.Connect`
//! （普通 connect）=2029ms；Python 对同一 socket 先套这个 ioctl 后阻塞 connect 0-15ms。
//!
//! 约定：**只对回环目标**生效（与 Go 作用域一致）；ioctl 失败不算连接失败（Go 同样只把它
//! 当优化），继续普通连接；非 Windows 平台是 no-op。

use std::net::SocketAddr;

/// 启动自报用的一句话（规则30：生效值＋来源）。
pub(crate) fn mode_label() -> &'static str {
    #[cfg(windows)]
    {
        "windows SIO_TCP_INITIAL_RTO(MaxSynRetransmissions=254/回退1，仅回环；来源=Go net/fd_windows.go:150-164)"
    }
    #[cfg(not(windows))]
    {
        "非Windows 不适用（普通 connect 路径未变）"
    }
}

/// 对**回环目标**在建连前做「拒绝即报」调优；返回实际采用的重传次数（`None`＝未调优）。
///
/// 为什么只对回环目标：Windows 普通 connect 在回环被拒端口上会等 SYN 重传窗口
/// （Go 的注释与实测均如此），而 Go 也只对回环目标设这个选项（`net/fd_windows.go:141-148`）。
/// 对非回环目标强行设置会改变「不可达/黑洞」的失败语义（Go 也没有这么做）。
pub(crate) fn tune_loopback_connect(
    socket: &tokio::net::TcpSocket,
    target: SocketAddr,
) -> Option<u8> {
    if !target.ip().is_loopback() {
        return None;
    }
    #[cfg(windows)]
    let tuned = imp::tune(socket);
    #[cfg(not(windows))]
    let tuned = {
        let _ = socket;
        None
    };
    report_once(tuned)
}

/// 首次使用自报一次调优结果（规则30 的「启动/首用自报」；成功与不可用都报）。
fn report_once(value: Option<u8>) -> Option<u8> {
    use std::sync::Once;
    static REPORT: Once = Once::new();
    REPORT.call_once(|| match value {
        Some(v) => zen_core::zlog_info!(
            "回环建连快速失败已启用：SIO_TCP_INITIAL_RTO MaxSynRetransmissions={v}（来源=Go net/fd_windows.go:150-164；仅回环目标，非回环路径未改）"
        ),
        None => zen_core::zlog_debug!(
            "回环建连快速失败未启用：WSAIoctl(SIO_TCP_INITIAL_RTO) 不可用（按 Go 策略只视为优化失败，连接照常）"
        ),
    });
    value
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawSocket;

    use tokio::net::TcpSocket;

    /// `SIO_TCP_INITIAL_RTO = IOC_IN(0x80000000) | IOC_VENDOR(0x18000000) | 17`。
    /// 依据: Go `internal/syscall/windows/net_windows.go:23-31` 同一常量。
    const SIO_TCP_INITIAL_RTO: u32 = 0x9800_0011;
    /// `TCP_INITIAL_RTO_UNSPECIFIED_RTT = ^uint16(0)`：交给系统选初始 RTT（Go 同值）。
    const TCP_INITIAL_RTO_UNSPECIFIED_RTT: u16 = u16::MAX;
    /// `TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS = ^uint8(1) = 254`（Win10.0.16299+）。
    /// 依据: Go `net/fd_windows.go:150-164` 使用同一值。
    const TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS: u8 = 254;
    /// 旧系统回退值：Go 的 `MaxSynRetransmissions: 1` 分支（`net/fd_windows.go:141-148`）。
    const FALLBACK_MAX_SYN_RETRANSMISSIONS: u8 = 1;

    /// `TCP_INITIAL_RTO_PARAMETERS`（`_TCP_INITIAL_RTO_PARAMETERS`，Windows 文档同布局）。
    #[repr(C)]
    struct TcpInitialRtoParameters {
        rtt: u16,
        max_syn_retransmissions: u8,
    }

    /// 自声明 `WSAIoctl`：crate 已启 `Win32_Networking_WinSock`，但 windows-sys 的该函数签名
    /// 引用未启用的 `Win32_System_IO::OVERLAPPED`；这里只传空指针，ABI 等价即可
    /// （依据 windows-sys 0.101.0 `WinSock/mod.rs:129`）。
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            socket: usize,
            io_control_code: u32,
            in_buffer: *const c_void,
            in_buffer_len: u32,
            out_buffer: *mut c_void,
            out_buffer_len: u32,
            bytes_returned: *mut u32,
            overlapped: *mut c_void,
            completion_routine: *const c_void,
        ) -> i32;
    }

    pub(super) fn tune(socket: &TcpSocket) -> Option<u8> {
        let raw = socket.as_raw_socket() as usize;
        if apply(raw, TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS) {
            return Some(TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS);
        }
        // 防御: 旧系统不认「不发 SYN 重传」值，按 Go 的编译期回退分支降到 1 次重传｜
        // 依据: Go net/fd_windows.go:141-148（TargetSupportsTCPInitialRTONoSYNRetransmissions 分支）｜
        // 移除: 项目最低支持系统 >= Win10 1809 且实测 ioctl(254) 必成功时删除
        if apply(raw, FALLBACK_MAX_SYN_RETRANSMISSIONS) {
            return Some(FALLBACK_MAX_SYN_RETRANSMISSIONS);
        }
        None
    }

    fn apply(raw: usize, max_syn_retransmissions: u8) -> bool {
        let params = TcpInitialRtoParameters {
            rtt: TCP_INITIAL_RTO_UNSPECIFIED_RTT,
            max_syn_retransmissions,
        };
        let mut bytes_returned = 0u32;
        // SAFETY: 参数块按 Windows 文档布局（u16+u8，#[repr(C)]）；输出参数传空指针合法；
        // raw 来自调用期间存活的 tokio socket。
        let rc = unsafe {
            WSAIoctl(
                raw,
                SIO_TCP_INITIAL_RTO,
                &params as *const TcpInitialRtoParameters as *const c_void,
                std::mem::size_of::<TcpInitialRtoParameters>() as u32,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        rc == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 作用域锁：调优只对回环目标生效；非回环目标必须返回 `None`（不改黑洞语义）。
    #[test]
    fn tuning_is_scoped_to_loopback_only() {
        let socket = tokio::net::TcpSocket::new_v4().expect("建 socket 失败");
        let non_loopback: SocketAddr = "8.8.8.8:80".parse().unwrap();
        assert_eq!(
            tune_loopback_connect(&socket, non_loopback),
            None,
            "非回环目标不得套 SIO_TCP_INITIAL_RTO（否则黑洞会变成秒失败）"
        );
        let loopback: SocketAddr = "127.0.0.1:1".parse().unwrap();
        #[cfg(windows)]
        assert_eq!(
            tune_loopback_connect(&socket, loopback),
            Some(254),
            "Win10.0.16299+ 应使用 NO_SYN_RETRANSMISSIONS=254（若本机较旧会回退 1，见实现）"
        );
        #[cfg(not(windows))]
        assert_eq!(
            tune_loopback_connect(&socket, loopback),
            None,
            "非 Windows 是 no-op"
        );
    }
}
