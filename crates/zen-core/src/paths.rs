//! 应用目录解析，对应 Go 侧 `internal/config/systemdirs_windows.go`。
//!
//! Windows 约定：
//! - 配置目录：`%AppData%\<AppName>`（Go 用 `os.UserConfigDir`）
//! - 数据目录：`%LocalAppData%\<AppName>`（Go 用 `os.UserCacheDir` + AppName + `filters`）
//!
//! 为便于测试与多实例共存，两个目录都允许用环境变量覆盖：
//! `ZEN_PLUS_CONFIG_DIR` / `ZEN_PLUS_DATA_DIR`（只读进程环境，不写系统环境变量）。
//!
//! CA 目录例外（2026-12-11 用户铁则：全机只保留一张 Zen Personal CA）：
//! 固定为**全机共享**的 `%LocalAppData%\Zen\ca`（见 [`ca_dir_path`]），
//! 不随数据目录/配置目录变化；可用 `--ca-dir` / `ZEN_PLUS_CA_DIR` 显式覆盖。
//!
//! 解析（`*_path`）与创建（无后缀函数）分开：测试只解析路径，不真的在用户目录下建目录
//! （本机 `%AppData%` 对测试进程是拒绝访问的，见 `docs/BUGS.md` 备注）。
//!
//! Go 原版配置目录（`%LocalAppData%\Zen\Config`）只用于**只读导入**，
//! 见 [`go_config_dir_path`] / [`go_config_file_path`]；本程序的读写永远走自己的
//! [`config_dir_path`]，绝不写 Go 目录。

use crate::error::{ErrorKind, Result, ZenError};
use std::path::{Path, PathBuf};

const ENV_CONFIG_DIR: &str = "ZEN_PLUS_CONFIG_DIR";
const ENV_DATA_DIR: &str = "ZEN_PLUS_DATA_DIR";
/// Go 原版配置目录的进程级覆盖（`ZEN_PLUS_GO_CONFIG_DIR`；测试/读拷贝时用；
/// 只读进程环境，绝不写系统环境变量）。
pub const ENV_GO_CONFIG_DIR: &str = "ZEN_PLUS_GO_CONFIG_DIR";
/// CA 目录的进程级覆盖（`--ca-dir` 写入；测试/脚本隔离用；绝不写系统环境变量）。
pub const ENV_CA_DIR: &str = "ZEN_PLUS_CA_DIR";

fn env_override(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
}

/// 配置目录路径（不创建）。
pub fn config_dir_path() -> Result<PathBuf> {
    if let Some(dir) = env_override(ENV_CONFIG_DIR) {
        return Ok(dir);
    }
    let base = dirs::config_dir().ok_or_else(|| {
        ZenError::new(ErrorKind::System, "cannot resolve %AppData% (dirs::config_dir)")
    })?;
    Ok(base.join(crate::constants::APP_NAME))
}

/// 数据目录路径（不创建）。
pub fn data_dir_path() -> Result<PathBuf> {
    if let Some(dir) = env_override(ENV_DATA_DIR) {
        return Ok(dir);
    }
    let base = dirs::data_local_dir().ok_or_else(|| {
        ZenError::new(ErrorKind::System, "cannot resolve %LocalAppData% (dirs::data_local_dir)")
    })?;
    Ok(base.join(crate::constants::APP_NAME))
}

/// 配置目录（确保存在）。
pub fn config_dir() -> Result<PathBuf> {
    ensure_dir(config_dir_path()?)
}

/// 数据目录（确保存在）。
pub fn data_dir() -> Result<PathBuf> {
    ensure_dir(data_dir_path()?)
}

/// Go 原版配置目录（**只读**；`%LocalAppData%\Zen\Config`）。
///
/// 依据 Go `internal/config/systemdirs_windows.go:13-25`：Windows 上 Go 用
/// `%LOCALAPPDATA%\Zen\Config`（不是 `%APPDATA%`），所以本程序默认的
/// [`config_dir_path`]（`%AppData%\Zen`）与它**不是同一个目录**——要兼容 Go 配置只能显式读它。
///
/// 返回 `None` 的情形：非 Windows（Go 各平台目录不同，本移植未覆盖）或解析不到
/// `%LocalAppData%`。`ZEN_PLUS_GO_CONFIG_DIR` 可覆盖（进程级）。
pub fn go_config_dir_path() -> Option<PathBuf> {
    if let Some(dir) = env_override(ENV_GO_CONFIG_DIR) {
        return Some(dir);
    }
    #[cfg(windows)]
    {
        let base = dirs::data_local_dir()?;
        Some(base.join(crate::constants::APP_NAME).join("Config"))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Go 原版 `config.json` 路径（**只读**，不创建目录；见 [`go_config_dir_path`]）。
pub fn go_config_file_path() -> Option<PathBuf> {
    go_config_dir_path().map(|dir| dir.join("config.json"))
}

/// 配置目录是否被进程级环境变量显式覆盖（供 [`crate::config::ConfigStore::load`]
/// 决定是否自动导入 Go 配置：隔离目录不把本机 Go 配置拖进来）。
pub fn config_dir_overridden() -> bool {
    env_override(ENV_CONFIG_DIR).is_some()
}

/// Go 配置目录是否被进程级环境变量显式覆盖。
pub fn go_config_dir_overridden() -> bool {
    env_override(ENV_GO_CONFIG_DIR).is_some()
}

/// 过滤列表缓存目录（Go：`GetCacheDir()` → `<cache>/<AppName>/filters`）。
pub fn filters_cache_dir() -> Result<PathBuf> {
    ensure_dir(data_dir()?.join("filters"))
}

/// 日志目录（Go：`internal/logger` 写在数据目录下的 `logs`）。
pub fn logs_dir() -> Result<PathBuf> {
    ensure_dir(data_dir()?.join("logs"))
}

/// 共享 CA 目录路径（不创建）。
///
/// 2026-12-11 用户铁则：**全机只保留一张 Zen Personal CA，CA 不随数据目录变化**。
/// 解析顺序（lead 裁决，按此实现）：
/// 1. 显式覆盖：`--ca-dir`（进程级写入 [`ENV_CA_DIR`]；测试/脚本隔离用）；
/// 2. 固定共享目录 `%LocalAppData%\Zen\ca`——既有权威 CA 就在这里，
///    `ZEN_PLUS_DATA_DIR` 只影响缓存/日志/快照，**不影响本路径**。
///
/// 目录不存在由 [`ca_dir`] 创建；CA 文件缺失时由证书层生成一次（见
/// `zen_net::cert::prepare_shared_ca_dir`）。
pub fn ca_dir_path() -> Result<PathBuf> {
    if let Some(dir) = env_override(ENV_CA_DIR) {
        return Ok(dir);
    }
    let base = dirs::data_local_dir().ok_or_else(|| {
        ZenError::new(
            ErrorKind::System,
            "cannot resolve %LocalAppData% (dirs::data_local_dir)",
        )
    })?;
    Ok(base.join(crate::constants::APP_NAME).join("ca"))
}

/// `--ca-dir` 的落地：设置进程级覆盖（等价 `ZEN_PLUS_CA_DIR`，不写系统环境变量）。
pub fn set_ca_dir_override(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Err(ZenError::new(
            ErrorKind::Invalid,
            "CA directory must not be empty",
        ));
    }
    std::env::set_var(ENV_CA_DIR, dir);
    Ok(())
}

/// 共享 CA 目录（确保存在）。
///
/// **不再**使用 `<data_dir>/ca`：数据目录里残留的 `ca/` 不参与解析（避免回到
/// “每个数据目录各生成一张”的旧行为）。它只在 [`legacy_ca_dir`] 里作一次性迁移来源。
pub fn ca_dir() -> Result<PathBuf> {
    let dir = ca_dir_path()?;
    // 2026-12-11 用户裁决 R3：父目录不存在时保留自动创建，但必须留下可核日志；
    // 不可写/父路径被文件占住等失败仍由 ensure_dir 返回错误（不静默退回默认目录）。
    if !dir.exists() {
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                crate::zlog_info!("[info] 已创建 CA 目录父级 {}", display(parent));
            }
        }
    }
    ensure_dir(dir)
}

/// 旧版“CA 随数据目录”位置（`<data_dir>/ca`）：**只作迁移来源**，不再作为生效路径。
///
/// 2026-12-11 前旧版可能把 CA 生成在自定义数据目录（`ZEN_PLUS_DATA_DIR`）里；共享目录
/// 缺 CA 时由证书层从这里拷贝复用，不重新生成（见 `zen_net::cert::prepare_shared_ca_dir`）。
pub fn legacy_ca_dir() -> Result<PathBuf> {
    Ok(data_dir_path()?.join("ca"))
}

fn ensure_dir(dir: PathBuf) -> Result<PathBuf> {
    if !dir.exists() {
        std::fs::create_dir_all(&dir).map_err(|e| {
            ZenError::with_source(ErrorKind::Io, format!("create dir {}", dir.display()), e)
        })?;
    }
    if !dir.is_dir() {
        return Err(ZenError::new(
            ErrorKind::Io,
            format!("{} is not a directory", dir.display()),
        ));
    }
    Ok(dir)
}

/// 把路径渲染成可打印字符串（Windows 反斜杠）。
pub fn display(p: &Path) -> String {
    p.to_string_lossy().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    // 环境变量是进程级全局状态，cargo test 默认多线程并行跑测试函数：
    // 三个用例各自 set/remove 同一个变量会互相踩（实测过一次偶发失败）。
    // 因此把这些断言合并进**一个**测试函数，串行执行。
    #[test]
    fn env_overrides_and_defaults() {
        // 1) 默认值：配置目录以应用名结尾
        std::env::remove_var(ENV_CONFIG_DIR);
        assert!(!config_dir_overridden(), "未设置覆盖时不得报告被覆盖");
        let got = config_dir_path().unwrap();
        assert!(got.ends_with(crate::constants::APP_NAME), "got {}", got.display());

        // 2) 环境变量覆盖优先
        let tmp = std::env::temp_dir().join("zen-paths-test-cfg");
        std::env::set_var(ENV_CONFIG_DIR, &tmp);
        let got = config_dir_path().unwrap();
        assert_eq!(got, tmp);

        // 3) 数据目录覆盖
        let tmp_data = std::env::temp_dir().join("zen-paths-test-data");
        std::env::set_var(ENV_DATA_DIR, &tmp_data);
        let got = data_dir_path().unwrap();
        assert_eq!(got, tmp_data);

        // 4) 共享 CA 目录：固定 %LocalAppData%\Zen\ca，数据目录覆盖不得影响它；
        //    数据目录里残留的 ca/ 也不优先（只作迁移来源）。
        let shared_ca = dirs::data_local_dir()
            .unwrap()
            .join(crate::constants::APP_NAME)
            .join("ca");
        assert_eq!(ca_dir_path().unwrap(), shared_ca, "CA 目录必须与数据目录无关");
        assert_ne!(ca_dir_path().unwrap(), tmp_data.join("ca"));
        assert_eq!(legacy_ca_dir().unwrap(), tmp_data.join("ca"));

        // 5) --ca-dir / ZEN_PLUS_CA_DIR 显式覆盖
        let tmp_ca = std::env::temp_dir().join("zen-paths-test-ca");
        set_ca_dir_override(&tmp_ca).unwrap();
        assert_eq!(ca_dir_path().unwrap(), tmp_ca);

        // 6) Go 原版配置目录（只读导入源）：`%LocalAppData%\Zen\Config`，
        //    与 %AppData% 的配置目录**不同**（Go systemdirs_windows.go:13-25）。
        std::env::remove_var(ENV_GO_CONFIG_DIR);
        #[cfg(windows)]
        {
            let go = go_config_dir_path().expect("Windows 必须能解析 Go 配置目录");
            assert!(
                go.ends_with(std::path::Path::new(crate::constants::APP_NAME).join("Config")),
                "got {}",
                go.display()
            );
            assert_ne!(go, config_dir_path().unwrap(), "Go 目录不得与 %AppData% 配置目录相同");
        }
        let tmp_go = std::env::temp_dir().join("zen-paths-test-go");
        std::env::set_var(ENV_GO_CONFIG_DIR, &tmp_go);
        assert_eq!(go_config_dir_path().unwrap(), tmp_go);
        assert_eq!(go_config_file_path().unwrap(), tmp_go.join("config.json"));

        // 收尾：清掉环境，避免影响同进程内其它用例
        std::env::remove_var(ENV_CONFIG_DIR);
        std::env::remove_var(ENV_DATA_DIR);
        std::env::remove_var(ENV_CA_DIR);
        std::env::remove_var(ENV_GO_CONFIG_DIR);
    }
}
