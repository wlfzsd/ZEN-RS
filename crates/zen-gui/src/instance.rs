//! 单实例锁 + "唤醒已运行实例"通道的 GUI 侧封装。
//!
//! 底层实现在 `crates/zen-net/src/single_instance.rs`（命名互斥量 + 命名唤醒事件），
//! 本模块只做三件事：
//! - [`acquire`]：抢单实例锁。锁名＝`zen_core::constants::INSTANCE_ID`
//!   （`crates/zen-net/src/single_instance.rs:26`；同文件单测
//!   `default_mutex_name_uses_instance_id` 钉住"默认互斥量名就是实例 id"这一语义），
//!   所以第二个 GUI 会拿到 [`SingleInstance::Duplicate`]；
//! - [`WakeWatch`]：第一实例持有，非阻塞轮询"另一个实例要我显示窗口"；
//! - [`notify_existing`]：第二个实例调用，唤醒第一实例的窗口后自己退出。
//!
//! 语义边界（避免误伤既有行为）：
//! - 锁只在 **GUI 模式**启用；`--headless/--hidden/--uninstall-ca` 不抢锁，保持可多开
//!   （既有 smoke 脚本与并行测试依赖这一行为，见 `crates/zen-gui/src/main.rs` 的调用点）。
//! - 唤醒事件与 `--quit` 的退出事件**分开**：两者都是命名事件但语义相反，合用一个会让
//!   "再开一个实例"变成"把窗口关掉"（退出事件见 `crate::quit`）。

/// 单实例查询/抢锁结果。
pub enum SingleInstance {
    /// 抢到锁：本实例是第一实例（守卫存活期间锁有效，Drop 即释放）。
    Primary(Guard),
    /// 已有另一个实例持锁。
    Duplicate,
    /// 抢锁失败：不阻塞启动，调用方只告警后继续（例如权限受限）。
    Unavailable(String),
}

#[cfg(feature = "real-backend")]
mod imp {
    use std::sync::Arc;
    use std::time::Duration;

    use zen_net::single_instance::{InstanceGuard, WakeEvent, WakeOutcome};

    use super::SingleInstance;

    /// 单实例守卫（Windows 互斥量句柄，Drop 时释放）。
    pub type Guard = InstanceGuard;

    /// 抢单实例锁：`Primary`＝本进程是第一实例；`Duplicate`＝已有实例；失败只上报不阻塞。
    pub fn acquire() -> SingleInstance {
        match InstanceGuard::try_acquire() {
            Ok(Some(guard)) => SingleInstance::Primary(guard),
            Ok(None) => SingleInstance::Duplicate,
            Err(err) => SingleInstance::Unavailable(err.to_string()),
        }
    }

    /// 唤醒已经运行的实例（第二个实例调用）。
    ///
    /// `Ok(false)`＝对方没有在等唤醒（唤醒事件还不存在，例如它刚启动还没建好事件）；
    /// 调用方可以短暂重试。
    pub fn notify_existing() -> Result<bool, String> {
        zen_net::single_instance::notify_existing().map_err(|err| err.to_string())
    }

    /// 第一实例持有的唤醒监听器（命名事件，进程存活期间一直存在）。
    pub struct WakeWatch {
        event: Arc<WakeEvent>,
    }

    impl WakeWatch {
        /// 创建（或打开已存在的）命名唤醒事件。**必须在 GUI 启动时调用一次**。
        pub fn create() -> Result<Self, String> {
            WakeEvent::create()
                .map(|event| Self { event })
                .map_err(|err| format!("创建唤醒事件失败：{err}"))
        }

        /// 非阻塞轮询：`true` ＝另一个实例要求把窗口显示出来。
        ///
        /// 用 0 毫秒超时的 `WaitForSingleObject`（`crates/zen-net/src/single_instance.rs:102`），
        /// 不阻塞 UI 线程；auto-reset 事件被消费后自动复位，不会重复触发。
        pub fn poll(&self) -> bool {
            matches!(
                self.event.wait(Duration::ZERO),
                Ok(WakeOutcome::Signaled | WakeOutcome::Abandoned)
            )
        }
    }
}

#[cfg(not(feature = "real-backend"))]
mod imp {
    use super::SingleInstance;

    /// 单实例守卫（未启用 real-backend 时的空类型）。
    pub struct Guard;

    /// 未启用 real-backend 时无法抢锁：按"不可用"处理，启动照常继续。
    pub fn acquire() -> SingleInstance {
        SingleInstance::Unavailable(
            "当前构建未启用 real-backend（zen-net），单实例锁不可用".to_string(),
        )
    }

    pub fn notify_existing() -> Result<bool, String> {
        Err("当前构建未启用 real-backend（zen-net），无法唤醒已运行实例".to_string())
    }

    /// 唤醒监听器（未启用 real-backend 时的空实现）。
    pub struct WakeWatch;

    impl WakeWatch {
        pub fn create() -> Result<Self, String> {
            Err("唤醒通道需要 real-backend 特性（zen-net）".to_string())
        }

        pub fn poll(&self) -> bool {
            false
        }
    }
}

pub use imp::{acquire, notify_existing, Guard, WakeWatch};
