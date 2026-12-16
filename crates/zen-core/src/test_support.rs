//! 测试辅助：把临时目录固定在工作区内（`target/test-tmp/`）。
//!
//! 为什么不直接用 `tempfile::tempdir()`：本机测试进程写 `%LOCALAPPDATA%\Temp`
//! 会被拒绝（`Os { code: 5, kind: PermissionDenied }`），实测见 `docs/BUGS.md` 备注。
//! 写在工作区 `target/` 下既不受限，也不会污染用户目录。

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// 创建一个唯一的临时目录（位于 `<workspace>/target/test-tmp/` 下）。
pub fn unique_dir(tag: &str) -> PathBuf {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("test-tmp");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("{}-{}-{}-{}", tag, std::process::id(), nanos, n));
    std::fs::create_dir_all(&dir).expect("create test dir under target/test-tmp");
    dir
}
