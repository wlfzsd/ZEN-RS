//! 系统托盘图标 + 右键菜单（Windows：`tray-icon` crate → Shell_NotifyIconW）。
//!
//! 设计要点（都是读 registry 源码确认过的，改前请重新核对版本）：
//! - **必须在 UI 线程创建**：tray-icon 在 Windows 上建一个隐藏窗口，托盘回调/菜单命令靠
//!   该线程的消息泵派发；eframe/winit 的事件循环正好在同一线程泵消息（`main.rs::run_gui`）。
//!   依据：tray-icon-0.24.2/src/lib.rs:225-335（TrayIconBuilder）。
//! - **菜单事件不阻塞 UI**：`MenuEvent::receiver().try_recv()` 轮询（muda-0.19.3/src/lib.rs:505），
//!   由 `GuiApp::logic` 每个逻辑帧调一次；窗口隐藏时 eframe 仍会跑 `logic`（只是不跑绘制）。
//! - **图标内嵌**：`include_bytes!` 打包 `assets/zen_tray_32.png`（2026-12-16 换成新盾牌
//!   简化稿，32×32 RGBA），运行时不依赖外部文件；用 `png` crate 解码（版本与
//!   eframe→image→png 一致，不新增传递依赖树）。
//!
//! 非 Windows 平台只提供空实现（本项目只发 Windows 版，此分支保证 `cargo check` 不炸）。

/// 托盘菜单/图标点击触发的高层动作，在 UI 线程消费。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    /// 显示并激活窗口。
    Show,
    /// 隐藏窗口（代理继续运行）。
    Hide,
    /// 启动代理。
    StartProxy,
    /// 停止代理。
    StopProxy,
    /// 退出整个进程（先停代理/还原系统代理，再关窗）。
    Quit,
}

#[cfg(windows)]
mod imp {
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

    use super::TrayAction;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// 内嵌托盘图标：32x32 RGBA PNG（新盾牌简化稿，生成方式见 `docs/TRAY_REPORT.md`）。
    const ICON_PNG: &[u8] = include_bytes!("../assets/zen_tray_32.png");

    /// 托盘图标 + 菜单句柄。
    pub struct Tray {
        /// 持有图标本体：Drop 时 tray-icon 调 `Shell_NotifyIconW(NIM_DELETE)`，
        /// 通知区不会留"幽灵图标"。
        _icon: TrayIcon,
        /// 后台监视线程收集到的待处理动作（poll 时取走）。
        ///
        /// 为什么不让界面每帧自己轮询：`logic` 在窗口隐藏时只按 1s 心跳跑，
        /// 菜单点击要等到下一次 tick 才被消费 —— 用户实测"托盘每个按钮都要等好几秒"。
        /// 改成独立线程 30ms 轮询事件通道，收到即 `request_repaint()` 唤醒界面。
        pending: Arc<Mutex<VecDeque<TrayAction>>>,
    }

    impl Tray {
        /// 创建托盘图标与菜单。必须在 GUI 主线程调用（见模块文档）。
        pub fn create(ctx: egui::Context) -> Result<Self, String> {
            let show = MenuItem::new("显示窗口", true, None);
            let hide = MenuItem::new("隐藏窗口", true, None);
            let start = MenuItem::new("启动代理", true, None);
            let stop = MenuItem::new("停止代理", true, None);
            let quit = MenuItem::new("退出", true, None);
            let sep = PredefinedMenuItem::separator();

            // 先取 id（MenuId 是 String 包装，克隆廉价），菜单本体随后整体交给 TrayIcon 持有。
            let show_id = show.id().clone();
            let hide_id = hide.id().clone();
            let start_id = start.id().clone();
            let stop_id = stop.id().clone();
            let quit_id = quit.id().clone();

            let menu = Menu::new();
            menu.append_items(&[&show, &hide, &start, &stop, &sep, &quit])
                .map_err(|err| format!("构建托盘菜单失败：{err}"))?;

            let (rgba, width, height) = load_icon_rgba()?;
            let icon =
                Icon::from_rgba(rgba, width, height).map_err(|err| format!("构造托盘图标失败：{err}"))?;

            let tray = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip(format!("Zen {}", zen_core::constants::VERSION))
                .with_icon(icon)
                // 左键单击直接唤起窗口（见 poll 的 Click 分支），右键出菜单。
                .with_menu_on_left_click(false)
                .build()
                .map_err(|err| format!("创建托盘图标失败：{err}"))?;

            let pending: Arc<Mutex<VecDeque<TrayAction>>> = Arc::new(Mutex::new(VecDeque::new()));
            let queue = Arc::clone(&pending);
            std::thread::Builder::new()
                .name("zen-tray-events".to_string())
                .spawn(move || loop {
                    let mut touched = false;
                    while let Ok(event) = MenuEvent::receiver().try_recv() {
                        let id = event.id();
                        let action = if id == &show_id {
                            Some(TrayAction::Show)
                        } else if id == &hide_id {
                            Some(TrayAction::Hide)
                        } else if id == &start_id {
                            Some(TrayAction::StartProxy)
                        } else if id == &stop_id {
                            Some(TrayAction::StopProxy)
                        } else if id == &quit_id {
                            Some(TrayAction::Quit)
                        } else {
                            None
                        };
                        if let Some(action) = action {
                            if let Ok(mut q) = queue.lock() {
                                q.push_back(action);
                            }
                            touched = true;
                        }
                    }
                    while let Ok(event) = TrayIconEvent::receiver().try_recv() {
                        if let TrayIconEvent::Click {
                            button: tray_icon::MouseButton::Left,
                            button_state: tray_icon::MouseButtonState::Up,
                            ..
                        } = event
                        {
                            if let Ok(mut q) = queue.lock() {
                                q.push_back(TrayAction::Show);
                            }
                            touched = true;
                        }
                    }
                    if touched {
                        // 立即唤醒界面帧，不等 1s 心跳。
                        ctx.request_repaint();
                    }
                    std::thread::sleep(Duration::from_millis(30));
                })
                .map_err(|err| format!("创建托盘事件线程失败：{err}"))?;

            Ok(Self { _icon: tray, pending })
        }

        /// 非阻塞取一个待处理动作；没有事件返回 `None`（每次最多取一个，其余留到下个 tick）。
        pub fn poll(&self) -> Option<TrayAction> {
            match self.pending.lock() {
                Ok(mut q) => q.pop_front(),
                // 防御: 事件线程若 panic 会毒化互斥量，此时不能把整个界面拖死｜依据: tray.rs 事件线程本文件｜移除: 事件线程改为无锁通道后删掉
                Err(_) => None,
            }
        }

        /// 自测钩子（仅 `ZEN_DEBUG_TRAY_SELFTEST=1` 且 `--debug-instance` 的调试实例用）：
        /// 把动作放进**与真实托盘事件相同的 pending 队列**，由 `poll` → `handle_tray_action`
        /// 原路径消费——不合成鼠标、不另起一条测试专用分支。
        pub fn inject_for_selftest(&self, action: TrayAction) -> bool {
            match self.pending.lock() {
                Ok(mut q) => {
                    q.push_back(action);
                    true
                }
                // 防御: 事件线程若 panic 毒化互斥量，自测如实报失败而不是 panic｜依据: tray.rs:146 同款毒化处理｜移除: 事件线程改为无锁通道后删掉
                Err(_) => false,
            }
        }
    }

    /// 解码内嵌 PNG → (RGBA8 字节, 宽, 高)。
    ///
    /// 只接受 32 位 RGBA8：图标是仓库内的固定资源，若被换成别的格式应当立刻报错，
    /// 而不是运行时静默显示一个错色图标。
    fn load_icon_rgba() -> Result<(Vec<u8>, u32, u32), String> {
        let mut reader = png::Decoder::new(std::io::Cursor::new(ICON_PNG))
            .read_info()
            .map_err(|err| format!("解码内嵌托盘图标失败：{err}"))?;
        let size = reader
            .output_buffer_size()
            .ok_or_else(|| "内嵌托盘图标尺寸非法".to_string())?;
        let mut buf = vec![0u8; size];
        let info = reader
            .next_frame(&mut buf)
            .map_err(|err| format!("解码内嵌托盘图标失败：{err}"))?;
        if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
            return Err(format!(
                "内嵌托盘图标必须是 32 位 RGBA PNG（实际 {:?}/{:?}）",
                info.color_type, info.bit_depth
            ));
        }
        buf.truncate(info.buffer_size());
        Ok((buf, info.width, info.height))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn embedded_icon_is_32x32_rgba() {
            let (rgba, width, height) = load_icon_rgba().expect("内嵌托盘图标应可解码");
            assert_eq!((width, height), (32, 32), "托盘图标尺寸应为 32x32");
            assert_eq!(rgba.len(), 32 * 32 * 4, "RGBA 字节数应为 宽*高*4");
            // 图标不该是全透明（否则通知区看不见任何东西）
            assert!(rgba.chunks_exact(4).any(|px| px[3] > 0), "托盘图标不能全透明");
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::TrayAction;

    /// 非 Windows 平台：托盘未实现（本项目只发 Windows 版）。
    pub struct Tray;

    impl Tray {
        pub fn create(_ctx: egui::Context) -> Result<Self, String> {
            Err("系统托盘只支持 Windows".to_string())
        }

        pub fn poll(&self) -> Option<TrayAction> {
            None
        }

        /// 非 Windows 无托盘：自测注入如实返回 false（调用方据此记 FAIL，不静默）。
        pub fn inject_for_selftest(&self, _action: TrayAction) -> bool {
            false
        }
    }
}

pub use imp::Tray;
