//! 构建脚本：用 Windows SDK 的 rc.exe 把 assets/zen.ico 编成 .res 并链入可执行文件。
//!
//! 为什么需要：Windows 上 eframe 运行期设置的窗口图标（src/main.rs 的 `.with_icon`）只覆盖
//! 运行中的标题栏/任务栏/Alt+Tab；资源管理器、桌面快捷方式和固定到任务栏读取的是 exe 的
//! 静态图标资源。没有这一步，exe 文件仍显示默认图标。
//!
//! 找不到 rc.exe 时直接让构建失败（不静默产出无图标 exe）；可用环境变量 ZEN_RC 指定路径。

use std::path::PathBuf;
use std::process::Command;

fn find_rc() -> Option<PathBuf> {
    if let Some(rc) = std::env::var_os("ZEN_RC") {
        let path = PathBuf::from(rc);
        if path.is_file() {
            return Some(path);
        }
        panic!("ZEN_RC 指向的 rc.exe 不存在：{}", path.display());
    }
    // 优先 PATH（build.ps1 已把 Windows SDK 的 bin 加进来时可直接命中）。
    if let Ok(out) = Command::new("where.exe").arg("rc.exe").output() {
        if out.status.success() {
            let first = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = first.lines().next() {
                let path = PathBuf::from(line.trim());
                if path.is_file() {
                    return Some(path);
                }
            }
        }
    }
    // 再看 Windows Kits\10\bin\<版本>\x64\rc.exe（本机 vcvars 探测不到 SDK 时的兜底）。
    let mut roots: Vec<PathBuf> = Vec::new();
    for key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(base) = std::env::var_os(key) {
            roots.push(PathBuf::from(&base).join("Windows Kits\\10\\bin"));
        }
    }
    let mut versions: Vec<PathBuf> = Vec::new();
    for root in roots {
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let dir = entry.path();
                if dir.is_dir() {
                    versions.push(dir);
                }
            }
        }
    }
    versions.sort();
    for ver in versions.iter().rev() {
        for arch in ["x64", "x86", "arm64"] {
            let cand = ver.join(arch).join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=assets/zen.ico");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=ZEN_RC");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let ico = manifest_dir.join("assets").join("zen.ico");
    if !ico.is_file() {
        panic!("缺少图标资产：{}", ico.display());
    }
    let rc_exe = find_rc()
        .unwrap_or_else(|| panic!("未找到 rc.exe：请安装 Windows SDK（含 rc.exe），或用 ZEN_RC 指定路径"));
    // 复制到 OUT_DIR 下用 ASCII 文件名写 .rc 脚本（源路径可能含中文，rc 脚本按本地代码页解析）。
    let work_ico = out_dir.join("zen_icon.ico");
    std::fs::copy(&ico, &work_ico)
        .unwrap_or_else(|err| panic!("复制 zen.ico 到 OUT_DIR 失败：{err}"));
    let rc_file = out_dir.join("zen_icon.rc");
    std::fs::write(&rc_file, "1 ICON \"zen_icon.ico\"\n")
        .unwrap_or_else(|err| panic!("写 zen_icon.rc 失败：{err}"));
    let res_file = out_dir.join("zen_icon.res");
    let status = Command::new(&rc_exe)
        .current_dir(&out_dir)
        .arg("/nologo")
        .arg("/fo")
        .arg("zen_icon.res")
        .arg("zen_icon.rc")
        .status()
        .unwrap_or_else(|err| panic!("启动 rc.exe 失败（{}）：{err}", rc_exe.display()));
    if !status.success() {
        panic!("rc.exe 汇编 zen.ico 失败（退出码 {status}）：rc={}", rc_exe.display());
    }
    println!("cargo:rustc-link-arg-bins={}", res_file.display());
}
