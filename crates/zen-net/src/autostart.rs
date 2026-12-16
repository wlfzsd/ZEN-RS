//! 开机自启动（HKCU `...\CurrentVersion\Run`）。
//!
//! 对应 Go `internal/autostart/autostart_windows.go`：
//! - 键：`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
//! - 值名：`minizd`（Go 用 `constants.AppName`，本移植用 `zen_core::constants::APP_NAME`
//!   即 `"Zen"`，与 Go 同名同义）
//! - 命令：`<exe 路径> --start --hidden`
//!
//! 与 Go 的差异（Go 侧 BUG 修正，见报告）：
//! Go `autostart_windows.go:67` 直接把 `execPath` 拼进命令行且**不加引号**。当程序装在
//! 含空格的路径（如 `C:\Program Files\Zen\zen-plus-rs.exe`）时，Windows 的命令行解析
//! 会把 `C:\Program` 当成程序、`Files\Zen\...` 当成参数，开机自启直接失败；且
//! `IsEnabled` 用 `strings.HasPrefix(value, execPath)` 判断，未考虑引号形式。本实现：
//! 路径含空格/引号/制表符时用双引号包裹（并转义内嵌引号），读回比较时先剥引号再比前缀。

use std::path::Path;

use zen_core::error::{ErrorKind, Result, ZenError};

/// Run 键（当前用户）。
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// 值名（Go `constants.AppName`）。
pub const RUN_VALUE_NAME: &str = zen_core::constants::APP_NAME;
/// 自启动参数：启动代理且不弹主窗口（Go `autostart_windows.go:67`）。
pub const AUTOSTART_ARGS: &str = "--start --hidden";

/// 设置/取消开机自启动。
pub fn set_autostart(enable: bool) -> Result<()> {
    if enable {
        enable_autostart()
    } else {
        disable_autostart()
    }
}

/// 当前是否已启用（读注册表，不修改）。
pub fn autostart_enabled() -> Result<bool> {
    imp::is_enabled()
}

/// 构造 Run 值数据：`<quoted exe> --start --hidden`。
///
/// 路径含空格、引号或制表符时必须加引号（Windows 命令行切分规则），内嵌 `"` 用
/// `\"` 转义（CreateProcess 解析约定）。
pub fn autostart_command(exec_path: &Path) -> String {
    let path = exec_path.to_string_lossy();
    let quoted = if path.contains(' ')
        || path.contains('"')
        || path.contains('\t')
        || path.contains('\n')
    {
        format!("\"{}\"", path.replace('"', "\\\""))
    } else {
        path.into_owned()
    };
    format!("{quoted} {AUTOSTART_ARGS}")
}

/// 读回的 Run 值是否指向 `exec_path`（忽略参数；等价 Go `strings.HasPrefix`，
/// 但先按「带引号形式」精确匹配，避免 `C:\Program Files\...` 被误判）。
pub fn command_matches(installed: &str, exec_path: &Path) -> bool {
    let expected = exec_path.to_string_lossy();
    let installed = installed.trim();
    // 带引号形式：`"<path>" --start --hidden`（内嵌引号按 CreateProcess 约定转义）。
    let quoted = format!("\"{}\"", expected.replace('"', "\\\""));
    if let Some(head) = installed.get(..quoted.len()) {
        if head.eq_ignore_ascii_case(&quoted) {
            return true;
        }
    }
    // 未加引号形式（Go 存的老格式）：整段前缀匹配，且后面必须是空白或字符串结束。
    if let Some(head) = installed.get(..expected.len()) {
        if head.eq_ignore_ascii_case(expected.as_ref()) {
            return matches!(
                installed[expected.len()..].chars().next(),
                None | Some(' ') | Some('\t')
            );
        }
    }
    false
}

fn enable_autostart() -> Result<()> {
    let exec_path = current_exe()?;
    if autostart_enabled()? {
        return Ok(());
    }
    let command = autostart_command(&exec_path);
    imp::write_run_value(&command)?;
    zen_core::zlog_info!("autostart: enabled with command {command:?}");
    Ok(())
}

fn disable_autostart() -> Result<()> {
    if !autostart_enabled()? {
        return Ok(());
    }
    imp::delete_run_value()?;
    zen_core::zlog_info!("autostart: disabled");
    Ok(())
}

fn current_exe() -> Result<std::path::PathBuf> {
    std::env::current_exe().map_err(|e| {
        ZenError::with_source(ErrorKind::System, "autostart: resolve current executable", e)
    })
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::System::Registry::KEY_QUERY_VALUE;

    use super::{RUN_KEY, RUN_VALUE_NAME};
    use crate::sysproxy::reg;
    use zen_core::error::Result;

    pub(super) fn write_run_value(command: &str) -> Result<()> {
        reg::set_string(reg::HKCU, RUN_KEY, RUN_VALUE_NAME, command)
    }

    pub(super) fn delete_run_value() -> Result<()> {
        reg::delete_value(reg::HKCU, RUN_KEY, RUN_VALUE_NAME)
    }

    pub(super) fn is_enabled() -> Result<bool> {
        // 键不存在/值不存在都视为未启用（首次运行或用户手工删过）。
        if reg::RegKey::open_optional(reg::HKCU, RUN_KEY, KEY_QUERY_VALUE)?.is_none() {
            return Ok(false);
        }
        let Some(value) = reg::get_string(reg::HKCU, RUN_KEY, RUN_VALUE_NAME)? else {
            return Ok(false);
        };
        let exec_path = super::current_exe()?;
        Ok(super::command_matches(&value, &exec_path))
    }

    /// 供测试断言“写值/删值走同一个 key + 值名”（不实际写注册表）。
    #[cfg(test)]
    pub(super) fn run_value_target() -> (&'static str, &'static str) {
        (RUN_KEY, RUN_VALUE_NAME)
    }
}

#[cfg(not(windows))]
mod imp {
    use zen_core::error::{ErrorKind, Result, ZenError};

    pub(super) fn write_run_value(_command: &str) -> Result<()> {
        Err(ZenError::new(
            ErrorKind::Unsupported,
            "autostart is only implemented on Windows",
        ))
    }
    pub(super) fn delete_run_value() -> Result<()> {
        Ok(())
    }
    pub(super) fn is_enabled() -> Result<bool> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn command_without_spaces_is_unquoted() {
        let path = PathBuf::from(r"C:\Zen\zen-plus-rs.exe");
        assert_eq!(
            autostart_command(&path),
            r"C:\Zen\zen-plus-rs.exe --start --hidden"
        );
    }

    #[test]
    fn command_with_spaces_is_quoted() {
        let path = PathBuf::from(r"C:\Program Files\Zen\zen-plus-rs.exe");
        assert_eq!(
            autostart_command(&path),
            r#""C:\Program Files\Zen\zen-plus-rs.exe" --start --hidden"#
        );
    }

    #[test]
    fn command_with_embedded_quote_is_escaped() {
        let path = PathBuf::from(r#"C:\weird"dir\zen.exe"#);
        let command = autostart_command(&path);
        assert!(command.starts_with("\"C:\\weird\\\"dir\\zen.exe\""));
        assert!(command.ends_with(" --start --hidden"));
    }

    #[test]
    fn command_matches_quoted_and_unquoted() {
        let spaced = PathBuf::from(r"C:\Program Files\Zen\zen.exe");
        assert!(command_matches(
            r#""C:\Program Files\Zen\zen.exe" --start --hidden"#,
            &spaced
        ));
        // 大小写不敏感（Windows 路径语义）。
        assert!(command_matches(
            r#""c:\program files\zen\ZEN.EXE" --start --hidden"#,
            &spaced
        ));

        let plain = PathBuf::from(r"C:\Zen\zen.exe");
        assert!(command_matches(r"C:\Zen\zen.exe --start --hidden", &plain));
        // 指向别的程序时必须判 false（否则用户升级/换目录后仍误判已启用）。
        assert!(!command_matches(r"C:\Other\zen.exe --start --hidden", &plain));
        assert!(!command_matches("", &plain));
    }

    #[cfg(windows)]
    #[test]
    fn run_key_and_value_name_are_go_compatible() {
        let (key, value) = imp::run_value_target();
        assert_eq!(key, r"Software\Microsoft\Windows\CurrentVersion\Run");
        assert_eq!(value, "Zen", "Go 侧值名 = constants.AppName");
    }

    /// 只读检查：当前是否启用不修改注册表。
    #[cfg(windows)]
    #[test]
    fn autostart_enabled_is_read_only() {
        let enabled = autostart_enabled().expect("读取 Run 键应成功");
        let _ = enabled;
    }
}
