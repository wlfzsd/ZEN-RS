//! 托盘/唤醒「显示窗口」的原生兜底（Windows）与自测状态探针。
//!
//! 背景（v0.4.1，用户令 m04778）：
//! - `show_window` 原来只在同一逻辑帧里发 `Visible(true) → Minimized(false) → Focus`。
//!   在 eframe 0.38 里这些命令确实同步、按序执行（`glow_integration.rs:742-746` →
//!   `egui-winit-0.38.0/src/lib.rs:2033,2075-2078,2126-2130`），但 `Focus` 依赖 winit 的
//!   `has_focus` 缓存与前台锁（`winit-0.30.13/src/platform_impl/windows/window.rs:1016-1026`）；
//!   前台窗口属于管理员/UIPI 或缓存未及时更新时可能拿不到前台，`Visible+Minimized`
//!   也只是 `ShowWindow` 的封装，隐藏+最小化组合在部分窗口状态下可能只恢复任务栏按钮。
//! - 因此 `show_window` 之后由 `app.rs::poll_pending_show` 在**后续逻辑帧**里补做：
//!   1) 重新发 `ViewportCommand::Focus`（winit 侧；`has_focus` 缓存是异步更新的）；
//!   2) 用 Win32 原生 API 保证窗口 visible + 非最小化 + 前台，并且**绝不留 TOPMOST**：
//!      仅在 `SetForegroundWindow` 被前台锁拒绝时临时 `HWND_TOPMOST → HWND_NOTOPMOST` 翻转，
//!      最后再核对 `GWL_EXSTYLE & WS_EX_TOPMOST == 0`。
//!
//! 安全边界：所有 `unsafe` 调用只操作本进程 eframe 主窗口的 HWND（来自
//! `eframe::Frame` 的 `HasWindowHandle`，`raw-window-handle 0.6`），不按标题/进程名查找
//! 其它窗口；没有 HWND（离屏测试/窗口尚未创建）时调用方直接跳过，不 panic。
//! 句柄只是整数，窗口销毁后再传回 User32 只会得到 0/false，不解引用裸指针。

use std::time::Duration;

/// 相邻两次原生恢复/置前尝试的间隔（也是等待下一次逻辑帧的节流值）。
pub(crate) const SHOW_RETRY_INTERVAL: Duration = Duration::from_millis(16);
/// 第一次满足条件后再观察一帧（确认没有被后续命令/系统抢回前台，且 TOPMOST 不残留）。
pub(crate) const SHOW_CONFIRM_INTERVAL: Duration = Duration::from_millis(120);
/// 最多尝试次数（约 8 帧）。
pub(crate) const SHOW_MAX_ATTEMPTS: u32 = 8;
/// 超过此时长仍未完全成功即停止重试并如实告警（不忙等、不无限重试）。
pub(crate) const SHOW_DEADLINE: Duration = Duration::from_millis(1600);

/// 窗口原生状态快照（自测日志/重试判定都用这一份，避免多处各查一套）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ShowState {
    pub visible: bool,
    pub iconic: bool,
    pub foreground: bool,
    pub topmost: bool,
    pub foreground_pid: u32,
}

impl ShowState {
    /// 是否已达到「托盘显示」目标：可见、非最小化、自己在前台、不带 TOPMOST。
    pub(crate) fn settled(&self) -> bool {
        self.visible && !self.iconic && self.foreground && !self.topmost
    }

    /// 固定字段顺序的机读摘要（日志/自测脚本按此 grep）。
    pub(crate) fn summary(&self) -> String {
        format!(
            "visible={} iconic={} foreground={} topmost={} fg_pid={}",
            u8::from(self.visible),
            u8::from(self.iconic),
            u8::from(self.foreground),
            u8::from(self.topmost),
            self.foreground_pid
        )
    }
}

/// 一次原生兜底里实际用到了哪些手段（用于日志说明"谁把窗口拉回来的"）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct NativeActions {
    /// 调过 `ShowWindow(SW_RESTORE)`（最小化/隐藏+最小化恢复）。
    pub restored: bool,
    /// 调过 `ShowWindow(SW_SHOWNORMAL)`（仅隐藏）。
    pub shown: bool,
    /// 调过 `BringWindowToTop`/`SetForegroundWindow`（直接尝试）。
    pub foreground_set: bool,
    /// 调过 `AttachThreadInput` 且已配对分离。
    pub attach_input: bool,
    /// 临时 `HWND_TOPMOST → HWND_NOTOPMOST` 翻转。
    pub topmost_flip: bool,
}

impl NativeActions {
    pub(crate) fn summary(&self) -> String {
        format!(
            "restored={} shown={} foreground_set={} attach_input={} topmost_flip={}",
            u8::from(self.restored),
            u8::from(self.shown),
            u8::from(self.foreground_set),
            u8::from(self.attach_input),
            u8::from(self.topmost_flip)
        )
    }
}

/// 从 eframe 的 `Frame` 取本进程主窗口 HWND（`eframe-0.38.0/src/epi.rs:797` 实现
/// `HasWindowHandle`；`raw-window-handle 0.6` 的 Win32 句柄是 `NonZeroIsize`）。
#[cfg(windows)]
pub(crate) fn hwnd_from_frame(frame: &eframe::Frame) -> Option<isize> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match frame.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(handle) => Some(handle.hwnd.get()),
        _ => None,
    }
}

#[cfg(not(windows))]
pub(crate) fn hwnd_from_frame(_frame: &eframe::Frame) -> Option<isize> {
    None
}

/// 查询窗口原生状态（只读；不修改窗口）。
#[cfg(windows)]
pub(crate) fn probe(hwnd: isize) -> ShowState {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowLongW, GetWindowThreadProcessId, IsIconic, IsWindow,
        IsWindowVisible, GWL_EXSTYLE, WS_EX_TOPMOST,
    };

    // SAFETY: hwnd 是本进程 eframe 主窗口的 HWND 整数值；下面全部是只读查询 API，
    // 传入无效句柄时返回 0/空，不解引用指针、不写内存。
    unsafe {
        if IsWindow(hwnd as _) == 0 {
            let fg = GetForegroundWindow();
            let mut pid = 0u32;
            if !fg.is_null() {
                GetWindowThreadProcessId(fg, &mut pid);
            }
            return ShowState {
                foreground_pid: pid,
                ..ShowState::default()
            };
        }
        let fg = GetForegroundWindow();
        let mut pid = 0u32;
        if !fg.is_null() {
            GetWindowThreadProcessId(fg, &mut pid);
        }
        let ex_style = GetWindowLongW(hwnd as _, GWL_EXSTYLE) as u32;
        ShowState {
            visible: IsWindowVisible(hwnd as _) != 0,
            iconic: IsIconic(hwnd as _) != 0,
            foreground: fg == hwnd as _,
            topmost: (ex_style & WS_EX_TOPMOST) != 0,
            foreground_pid: pid,
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn probe(_hwnd: isize) -> ShowState {
    ShowState {
        visible: true,
        iconic: false,
        foreground: true,
        topmost: false,
        foreground_pid: 0,
    }
}

/// 句柄是否仍指向一个存在的窗口（`IsWindow`；不区分可见性）。
#[cfg(windows)]
pub(crate) fn window_alive(hwnd: isize) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::IsWindow;
    // SAFETY: 只读查询；无效句柄返回 0，不解引用指针。
    unsafe { IsWindow(hwnd as _) != 0 }
}

#[cfg(not(windows))]
pub(crate) fn window_alive(_hwnd: isize) -> bool {
    false
}

/// 一次原生兜底：恢复显示 → 争取前台（直接 → AttachThreadInput → 临时 TOPMOST 翻转）→
/// 最终保证不带 `WS_EX_TOPMOST`。返回最后一次观测状态与实际使用的手段。
///
/// 幂等：窗口已可见/非最小化/已前台时不调用任何会改变 Z 序/前台的操作；
/// 仅当 `topmost` 为真时才调 `SetWindowPos(HWND_NOTOPMOST)` 清除。
#[cfg(windows)]
pub(crate) fn ensure_shown_and_foreground(hwnd: isize, _attempt: u32) -> (ShowState, NativeActions) {
    use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, GetForegroundWindow, GetWindowThreadProcessId, HWND_NOTOPMOST,
        HWND_TOPMOST, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_RESTORE,
        SW_SHOWNORMAL, SetForegroundWindow, SetWindowPos, ShowWindow,
    };

    let h = hwnd as _;
    let mut actions = NativeActions::default();
    let mut s = probe(hwnd);

    // 1) 恢复/显示：最小化 → SW_RESTORE；仅隐藏 → SW_SHOWNORMAL。
    if s.iconic {
        actions.restored = true;
        // SAFETY: hwnd 是本进程主窗口句柄；ShowWindow 只切换该窗口的显示状态。
        unsafe {
            let _ = ShowWindow(h, SW_RESTORE);
        }
        s = probe(hwnd);
    } else if !s.visible {
        actions.shown = true;
        // SAFETY: 同上；SW_SHOWNORMAL 对隐藏窗口显示并激活到原始大小/位置。
        unsafe {
            let _ = ShowWindow(h, SW_SHOWNORMAL);
        }
        s = probe(hwnd);
    }
    // 复核：隐藏+最小化组合下单次调用可能只恢复一半（仍 ICONIC 或仍不可见），按需补齐。
    if s.iconic {
        actions.restored = true;
        // SAFETY: 同上；SW_RESTORE 显示并恢复最小化窗口。
        unsafe {
            let _ = ShowWindow(h, SW_RESTORE);
        }
        s = probe(hwnd);
    }
    if !s.visible {
        actions.shown = true;
        // SAFETY: 同上；SW_SHOWNORMAL 显示窗口。
        unsafe {
            let _ = ShowWindow(h, SW_SHOWNORMAL);
        }
        s = probe(hwnd);
    }

    // 2) 前台：直接 BringWindowToTop + SetForegroundWindow。
    if !s.foreground {
        actions.foreground_set = true;
        // SAFETY: 同前；前台相关 API 只影响本进程主窗口的 Z 序/激活状态。
        unsafe {
            let _ = BringWindowToTop(h);
            let _ = SetForegroundWindow(h);
        }
        s = probe(hwnd);
    }

    // 3) 仍非前台（前台锁）：把本线程输入队列临时挂到当前前台窗口线程，
    //    SetForegroundWindow 之后**无论成败都立刻分离**，避免本线程输入队列被长期挂接。
    if !s.foreground {
        let cur_tid = unsafe { GetCurrentThreadId() };
        let fg = unsafe { GetForegroundWindow() };
        let mut fg_tid = 0u32;
        if !fg.is_null() {
            // SAFETY: fg 是系统返回的当前前台窗口句柄，只读取其线程 id。
            unsafe {
                GetWindowThreadProcessId(fg, &mut fg_tid);
            }
        }
        // 防御: 只在前台线程不同且有效时挂接，避免自挂接/无效参数｜依据: Win32 AttachThreadInput 文档｜移除: 不再需要绕过前台锁时
        let attached = fg_tid != 0
            && fg_tid != cur_tid
            && unsafe { AttachThreadInput(cur_tid, fg_tid, 1) } != 0;
        actions.attach_input = attached;
        actions.foreground_set = true;
        // SAFETY: 同前；AttachThreadInput 只影响本线程输入队列的挂接关系。
        unsafe {
            let _ = BringWindowToTop(h);
            let _ = SetForegroundWindow(h);
        }
        // 防御: AttachThreadInput 必须成对分离（这里紧随其后、无提前 return），否则本线程输入队列会一直挂在别的线程上｜依据: Win32 AttachThreadInput 文档（挂接必须配对分离）｜移除: 改为不需要挂接的前台方案后
        if attached {
            // SAFETY: 与上面的挂接成对；参数相同、方向相反。
            unsafe {
                let _ = AttachThreadInput(cur_tid, fg_tid, 0);
            }
        }
        s = probe(hwnd);
    }

    // 4) 仍非前台：临时把窗口置顶到 Z 序顶 + 取前台，然后**立即**恢复 NOTOPMOST。
    //    即使 SetForegroundWindow 失败也不会停留 TOPMOST（下一行无条件恢复）。
    if !s.foreground {
        actions.topmost_flip = true;
        // SAFETY: 同前；只对 hwnd 做 SWP_NOMOVE|SWP_NOSIZE 的 Z 序切换，不改变大小/位置/所有权。
        unsafe {
            let _ = SetWindowPos(
                h,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
            );
            let _ = SetForegroundWindow(h);
            let _ = SetWindowPos(
                h,
                HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
            );
        }
        s = probe(hwnd);
    }

    // 5) 最终保证不保留 WS_EX_TOPMOST（含翻转中途失败/窗口原本被置顶的情况）。
    if s.topmost {
        // SAFETY: 同前；只取消置顶，不移动/不缩放、不激活其它窗口。
        unsafe {
            let _ = SetWindowPos(
                h,
                HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
        }
        s = probe(hwnd);
    }

    (s, actions)
}

#[cfg(not(windows))]
pub(crate) fn ensure_shown_and_foreground(_hwnd: isize, _attempt: u32) -> (ShowState, NativeActions) {
    (probe(0), NativeActions::default())
}

/// 仅在调试自测里使用：原生最小化本进程测试窗口（等价用户点标题栏最小化）。
#[cfg(windows)]
pub(crate) fn minimize_for_selftest(hwnd: isize) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_MINIMIZE};
    // SAFETY: hwnd 是本进程主窗口句柄；SW_MINIMIZE 只最小化该窗口。
    unsafe {
        let _ = ShowWindow(hwnd as _, SW_MINIMIZE);
    }
}

#[cfg(not(windows))]
pub(crate) fn minimize_for_selftest(_hwnd: isize) {}

/// 重试全部失败后闪一下任务栏按钮提醒用户（不抢前台、不改窗口状态）。
#[cfg(windows)]
pub(crate) fn flash_taskbar(hwnd: isize) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FlashWindowEx, FLASHWINFO, FLASHW_ALL, FLASHW_TIMERNOFG,
    };
    let info = FLASHWINFO {
        cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
        hwnd: hwnd as _,
        dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
        uCount: 3,
        dwTimeout: 0,
    };
    // SAFETY: 只读结构体传给 FlashWindowEx；hwnd 为本进程主窗口句柄。
    unsafe {
        let _ = FlashWindowEx(&info);
    }
}

#[cfg(not(windows))]
pub(crate) fn flash_taskbar(_hwnd: isize) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settled_requires_all_four_conditions() {
        let ok = ShowState {
            visible: true,
            iconic: false,
            foreground: true,
            topmost: false,
            foreground_pid: 42,
        };
        assert!(ok.settled(), "可见+非最小化+前台+非 TOPMOST 才算达标");
        for bad in [
            ShowState { visible: false, ..ok },
            ShowState { iconic: true, ..ok },
            ShowState { foreground: false, ..ok },
            ShowState { topmost: true, ..ok },
        ] {
            assert!(!bad.settled(), "{bad:?} 不应判达标");
        }
        assert!(!ShowState::default().settled());
    }

    #[test]
    fn summary_is_fixed_field_order_and_machine_readable() {
        let s = ShowState {
            visible: true,
            iconic: false,
            foreground: true,
            topmost: false,
            foreground_pid: 1234,
        };
        assert_eq!(
            s.summary(),
            "visible=1 iconic=0 foreground=1 topmost=0 fg_pid=1234"
        );
        let a = NativeActions {
            restored: true,
            shown: false,
            foreground_set: true,
            attach_input: false,
            topmost_flip: true,
        };
        assert_eq!(
            a.summary(),
            "restored=1 shown=0 foreground_set=1 attach_input=0 topmost_flip=1"
        );
    }
}
