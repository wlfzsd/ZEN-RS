//! 单实例互斥 + 唤醒已运行实例。
//!
//! 对应 Go 侧：Wails `SingleInstanceLock{UniqueId: constants.InstanceID}`（`main.go:75-78`，
//! Wails 内部用同名命名互斥量实现）。这里用 Windows 命名内核对象：
//! - 互斥量名 = `zen_core::constants::INSTANCE_ID`（`zen-plus-rs-single-instance`）；
//! - 唤醒事件名 = `<INSTANCE_ID>-wake`。
//!
//! 唤醒方式取舍：Go/Wails 的第二个实例由 Wails 框架自己找到第一个实例的窗口并激活；
//! 这里不依赖 GUI 窗口类（本 crate 同时支持 `--headless`，headless 下根本没有窗口），
//! 改用**命名事件**（`CreateEventW` / `OpenEventW` + `SetEvent`）：
//! - 第一实例 `WakeEvent::create()` 创建事件并等待（可在 GUI 事件循环或 headless 的
//!   tokio 任务里 `wait`），收到通知后再由上层把窗口提到前台/继续处理；
//! - 第二实例 `notify_existing()` 打开事件并 `SetEvent`，无事件时返回 `Ok(false)`。
//! 比 `FindWindowW` + `PostMessageW` 简单、与窗口系统解耦，也不写临时文件（避免清理
//! 与并发竞态）。代价：上层必须真的去 wait 事件，否则通知静默丢失（已在文档注明）。
//!
//! 互斥量只在**当前登录会话**内有效（不加 `Global\` 前缀），与 Wails 语义一致：
//! 多用户同时登录各自可以跑一份。

use std::sync::Arc;
use std::time::Duration;

use zen_core::error::Result;

/// 互斥量名（Wails `UniqueId` 的等价物）。
pub const MUTEX_NAME: &str = zen_core::constants::INSTANCE_ID;

/// 唤醒事件名。
pub const WAKE_EVENT_NAME: &str = "zen-plus-rs-single-instance-wake";

/// 是否有另一个实例正在运行（只读查询，不创建互斥量）。
///
/// 说明：存在极小的竞态窗口（查询返回 false 后另一个实例可能刚好启动），真实“抢占”
/// 请用 [`InstanceGuard::try_acquire`]。
pub fn already_running() -> Result<bool> {
    already_running_named(MUTEX_NAME)
}

pub(crate) fn already_running_named(name: &str) -> Result<bool> {
    imp::mutex_exists(name)
}

/// 单实例守卫：持有期间本进程是唯一实例；Drop 时关闭互斥量句柄。
#[derive(Debug)]
pub struct InstanceGuard {
    handle: imp::RawHandle,
}

impl InstanceGuard {
    /// 尝试成为唯一实例；已有实例时返回 `Ok(None)`（不报错）。
    pub fn try_acquire() -> Result<Option<Self>> {
        Self::try_acquire_named(MUTEX_NAME)
    }

    pub(crate) fn try_acquire_named(name: &str) -> Result<Option<Self>> {
        imp::create_mutex(name).map(|handle| handle.map(|handle| Self { handle }))
    }
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        imp::close_handle(self.handle);
    }
}

// SAFETY: 互斥量句柄是内核对象句柄，Windows 允许跨线程使用/关闭；本类型只持有句柄，
// 不提供任何 &mut 别名访问（关闭只发生在 Drop，且 InstanceGuard 不 Clone）。
unsafe impl Send for InstanceGuard {}
unsafe impl Sync for InstanceGuard {}

/// 唤醒等待结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeOutcome {
    /// 收到了唤醒信号。
    Signaled,
    /// 超时未收到信号。
    TimedOut,
    /// 上一个持有者异常退出（Windows `WAIT_ABANDONED`）；仍视为“可继续”。
    Abandoned,
}

/// 第一实例持有的唤醒事件（auto-reset：一次 `SetEvent` 唤醒一次 wait）。
#[derive(Debug)]
pub struct WakeEvent {
    handle: imp::RawHandle,
}

impl WakeEvent {
    /// 创建（或打开已存在的）唤醒事件。
    pub fn create() -> Result<Arc<Self>> {
        Self::create_named(WAKE_EVENT_NAME)
    }

    pub(crate) fn create_named(name: &str) -> Result<Arc<Self>> {
        imp::create_event(name).map(|handle| Arc::new(Self { handle }))
    }

    /// 阻塞等待唤醒（最多 `timeout`）。
    ///
    /// 这是同步 Win32 等待；在 tokio 里请放进 `spawn_blocking`，或上层自行用
    /// `notify_existing` 轮询以外的机制（本 crate 不替上层决定 runtime 绑定）。
    pub fn wait(&self, timeout: Duration) -> Result<WakeOutcome> {
        imp::wait_event(self.handle, timeout)
    }
}

impl Drop for WakeEvent {
    fn drop(&mut self) {
        imp::close_handle(self.handle);
    }
}

// SAFETY: 事件句柄是内核对象句柄，`WaitForSingleObject`/`SetEvent` 均可跨线程调用；
// 本类型共享方式为 Arc，`wait` 只读句柄，Drop 只在最后一个 Arc 释放时关句柄。
unsafe impl Send for WakeEvent {}
unsafe impl Sync for WakeEvent {}

/// 唤醒已运行的第一实例；没有实例在监听时返回 `Ok(false)`。
///
/// 事件不存在（第一实例没启动或已退出）不是错误——第二实例通常会直接退出，
/// 让用户重新启动即可。
pub fn notify_existing() -> Result<bool> {
    notify_existing_named(WAKE_EVENT_NAME)
}

pub(crate) fn notify_existing_named(name: &str) -> Result<bool> {
    imp::set_event(name)
}

#[cfg(windows)]
mod imp {
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, HANDLE,
        WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, OpenEventW, OpenMutexW, SetEvent, WaitForSingleObject,
        EVENT_MODIFY_STATE, SYNCHRONIZATION_SYNCHRONIZE,
    };

    use super::WakeOutcome;
    use crate::sysproxy::reg::wide;
    use zen_core::error::{ErrorKind, Result, ZenError};

    pub(super) type RawHandle = HANDLE;

    fn null_handle() -> HANDLE {
        std::ptr::null_mut()
    }

    fn is_invalid(handle: HANDLE) -> bool {
        handle.is_null()
    }

    /// 关闭句柄（空句柄是 no-op）。
    pub(super) fn close_handle(handle: HANDLE) {
        if !is_invalid(handle) {
            // SAFETY: 句柄由本模块 Create*/Open* 成功返回，且只关闭一次（Drop）。
            unsafe { CloseHandle(handle) };
        }
    }

    /// 命名互斥量是否已存在（`OpenMutexW` 只读探测，不持有所有权）。
    pub(super) fn mutex_exists(name: &str) -> Result<bool> {
        let name_w = wide(name);
        // SAFETY: name 为 NUL 结尾宽字符串。
        let handle = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name_w.as_ptr()) };
        if !is_invalid(handle) {
            close_handle(handle);
            return Ok(true);
        }
        // SAFETY: 紧接失败调用后读取 last error。
        let code = unsafe { GetLastError() };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        Err(ZenError::new(
            ErrorKind::System,
            format!("single_instance: OpenMutexW({name}) failed: code {code}"),
        ))
    }

    /// 创建互斥量；已存在时返回 `Ok(None)`。
    pub(super) fn create_mutex(name: &str) -> Result<Option<HANDLE>> {
        let name_w = wide(name);
        // SAFETY: name 为 NUL 结尾宽字符串；不要求初始所有权（binitialowner=0）。
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name_w.as_ptr()) };
        if is_invalid(handle) {
            // SAFETY: 紧接失败调用后读取 last error。
            let code = unsafe { GetLastError() };
            return Err(ZenError::new(
                ErrorKind::System,
                format!("single_instance: CreateMutexW({name}) failed: code {code}"),
            ));
        }
        // SAFETY: 紧接 CreateMutexW 后读取 last error（该 API 用它报告“已存在”）。
        let code = unsafe { GetLastError() };
        if code == ERROR_ALREADY_EXISTS {
            close_handle(handle);
            return Ok(None);
        }
        Ok(Some(handle))
    }

    /// 创建 auto-reset 事件；已存在则打开现有事件（都返回可用句柄）。
    pub(super) fn create_event(name: &str) -> Result<HANDLE> {
        let name_w = wide(name);
        // bManualReset=0（auto-reset）、bInitialState=0（未触发）。
        // SAFETY: name 为 NUL 结尾宽字符串。
        let handle = unsafe { CreateEventW(std::ptr::null(), 0, 0, name_w.as_ptr()) };
        if is_invalid(handle) {
            // SAFETY: 紧接失败调用后读取 last error。
            let code = unsafe { GetLastError() };
            return Err(ZenError::new(
                ErrorKind::System,
                format!("single_instance: CreateEventW({name}) failed: code {code}"),
            ));
        }
        Ok(handle)
    }

    /// 打开事件并置位；事件不存在时返回 `Ok(false)`。
    pub(super) fn set_event(name: &str) -> Result<bool> {
        let name_w = wide(name);
        // SAFETY: name 为 NUL 结尾宽字符串。
        let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name_w.as_ptr()) };
        if is_invalid(handle) {
            // SAFETY: 紧接失败调用后读取 last error。
            let code = unsafe { GetLastError() };
            if code == ERROR_FILE_NOT_FOUND {
                return Ok(false);
            }
            return Err(ZenError::new(
                ErrorKind::System,
                format!("single_instance: OpenEventW({name}) failed: code {code}"),
            ));
        }
        // SAFETY: handle 有效且具备 EVENT_MODIFY_STATE。
        let ok = unsafe { SetEvent(handle) };
        let code = unsafe { GetLastError() };
        close_handle(handle);
        if ok == 0 {
            return Err(ZenError::new(
                ErrorKind::System,
                format!("single_instance: SetEvent({name}) failed: code {code}"),
            ));
        }
        Ok(true)
    }

    pub(super) fn wait_event(handle: HANDLE, timeout: Duration) -> Result<WakeOutcome> {
        let millis = timeout.as_millis().min(u128::from(u32::MAX)) as u32;
        // SAFETY: handle 由 CreateEventW 成功返回，且 WakeEvent 存活期间有效。
        let rc = unsafe { WaitForSingleObject(handle, millis) };
        match rc {
            WAIT_OBJECT_0 => Ok(WakeOutcome::Signaled),
            WAIT_TIMEOUT => Ok(WakeOutcome::TimedOut),
            WAIT_ABANDONED => Ok(WakeOutcome::Abandoned),
            other => Err(ZenError::new(
                ErrorKind::System,
                format!("single_instance: WaitForSingleObject returned {other}"),
            )),
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::time::Duration;

    use super::WakeOutcome;
    use zen_core::error::{ErrorKind, Result, ZenError};

    pub(super) type RawHandle = ();

    fn unsupported(what: &str) -> ZenError {
        ZenError::new(
            ErrorKind::Unsupported,
            format!("{what} is only implemented on Windows"),
        )
    }

    pub(super) fn close_handle(_handle: RawHandle) {}

    pub(super) fn mutex_exists(_name: &str) -> Result<bool> {
        Ok(false)
    }
    pub(super) fn create_mutex(_name: &str) -> Result<Option<RawHandle>> {
        Ok(Some(()))
    }
    pub(super) fn create_event(_name: &str) -> Result<RawHandle> {
        Err(unsupported("single instance wake event"))
    }
    pub(super) fn set_event(_name: &str) -> Result<bool> {
        Ok(false)
    }
    pub(super) fn wait_event(_handle: RawHandle, _timeout: Duration) -> Result<WakeOutcome> {
        Err(unsupported("single instance wait"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用名字（带 pid，避免与真实实例/并行测试互撞）。
    fn test_name(tag: &str) -> String {
        format!("zen-plus-rs-test-{tag}-{}", std::process::id())
    }

    #[cfg(windows)]
    #[test]
    fn guard_is_exclusive_and_released_on_drop() {
        let name = test_name("mutex");
        let guard = InstanceGuard::try_acquire_named(&name)
            .expect("acquire")
            .expect("首个实例应拿到互斥量");
        assert!(
            InstanceGuard::try_acquire_named(&name).expect("second acquire").is_none(),
            "同名互斥量第二次创建必须失败（已有实例）"
        );
        assert!(already_running_named(&name).expect("query"));
        drop(guard);
        assert!(!already_running_named(&name).expect("query after drop"));
        // 释放后可以重新抢占。
        let _again = InstanceGuard::try_acquire_named(&name)
            .expect("re-acquire")
            .expect("释放后应可重新抢占");
    }

    #[cfg(windows)]
    #[test]
    fn default_mutex_name_uses_instance_id() {
        assert_eq!(MUTEX_NAME, zen_core::constants::INSTANCE_ID);
        assert_eq!(MUTEX_NAME, "zen-plus-rs-single-instance");
    }

    #[cfg(windows)]
    #[test]
    fn notify_wakes_waiter() {
        let name = test_name("wake");
        let event = WakeEvent::create_named(&name).expect("create event");
        let waiter = {
            let event = Arc::clone(&event);
            std::thread::spawn(move || event.wait(Duration::from_secs(5)))
        };
        // 给等待线程一点时间进入 WaitForSingleObject（不是必须：auto-reset 事件
        // 在 wait 之前置位也会被下一次 wait 立刻消费）。
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            notify_existing_named(&name).expect("set event"),
            "事件存在时必须返回 true"
        );
        let outcome = waiter.join().expect("waiter panicked").expect("wait");
        assert_eq!(outcome, WakeOutcome::Signaled);
    }

    #[cfg(windows)]
    #[test]
    fn notify_without_listener_returns_false() {
        let name = test_name("no-listener");
        assert!(!notify_existing_named(&name).expect("missing event 不是错误"));
    }

    #[cfg(windows)]
    #[test]
    fn wait_times_out() {
        let name = test_name("timeout");
        let event = WakeEvent::create_named(&name).expect("create event");
        let outcome = event
            .wait(Duration::from_millis(20))
            .expect("wait should not error");
        assert_eq!(outcome, WakeOutcome::TimedOut);
    }
}
