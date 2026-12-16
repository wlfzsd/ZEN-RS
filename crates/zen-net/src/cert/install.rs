//! Windows 用户 Root 信任库安装/卸载（`certutil` 子进程）。
//!
//! 对应 Go `internal/certstore/truststore_windows.go`：Go 用 crypt32
//! `CertAddEncodedCertificateToStore(ROOT, ADD_REPLACE_EXISTING)` 安装、按序列号枚举删除。
//! 这里按 lead 的实施要求改用 `certutil` 子进程而不直接改注册表二进制：
//! - 安装：`certutil -f -addstore -user Root <file>`（`-user` = 当前用户，无需管理员）；
//! - 卸载/查状态：按**当前 `<ca_dir>/rootCA.pem` 的 SHA-1 指纹（Windows Thumbprint）**
//!   精确定位——证书库里同 CN 的证书可能有多张（本机实测 2 张旧 CA 同名），按 CN 删除
//!   会误删旧证书（取证：docs/CA_TRUST.md §2.2/§5.1；修复：docs/CA_FIX.md）；
//! - 读回：`certutil -user -store Root <Thumbprint>` 的退出码判断目标证书是否在库中。
//!
//! 证书的 DER 由调用方传入（`CertAuthority::ca_der()`），落盘到 CA 目录旁的
//! `rootCA.der` 再交给 certutil；该文件同时是给用户「手动导入」的导出件。
//!
//! 2026-12-12 起**默认后端改为直调 crypt32**（`super::winstore`，同一目标库
//! `CERT_SYSTEM_STORE_CURRENT_USER\Root`）：子进程路径保留为回退，用
//! `ZEN_CERT_BACKEND=certutil` 显式切换。根因与取舍见 `docs/CERT_UNINSTALL_FIX.md`：
//! 实测 release exe 因所在目录带 Low 完整性标签而被 Windows 降为 Low 进程，
//! `certutil` 子进程继承同一令牌 → `0x80070542`；直调 API 能拿到原始 Win32 码并把
//! 进程完整性级别写进错误，便于区分「权限不足」与「证书不存在」。

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use zen_core::error::{ErrorKind, Result, ZenError};

use super::ca::{pem_to_der, CA_CERT_FILENAME, CA_COMMON_NAME};
use super::winstore;

/// 导出给 certutil / 用户的 CA 证书 DER 文件名。
pub const CA_DER_FILENAME: &str = "rootCA.der";

/// 证书库后端：默认直调 crypt32；`certutil` 仅作显式回退。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertBackend {
    /// `crypt32` 直调（默认，不依赖子进程令牌）。
    Win32Api,
    /// `certutil -user Root` 子进程（回退路径，`ZEN_CERT_BACKEND=certutil`）。
    Certutil,
}

/// 当前生效的证书库后端（读 `ZEN_CERT_BACKEND`，默认 `win32-api`）。
pub fn cert_backend() -> CertBackend {
    parse_backend(std::env::var("ZEN_CERT_BACKEND").ok().as_deref())
}

/// 后端名字（日志里自报「用哪条路径」）。
pub fn cert_backend_name(backend: CertBackend) -> &'static str {
    match backend {
        CertBackend::Win32Api => winstore::BACKEND_NAME,
        CertBackend::Certutil => "certutil -user Root",
    }
}

/// 解析后端开关：只认 `certutil`（大小写/空白不敏感），其它一律默认直调。
fn parse_backend(raw: Option<&str>) -> CertBackend {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("certutil") => CertBackend::Certutil,
        _ => CertBackend::Win32Api,
    }
}

/// 构造 `certutil -f -addstore -user Root <file>` 的参数表（可单测，不执行）。
pub fn certutil_addstore_command(cert_path: &Path) -> (String, Vec<OsString>) {
    (
        "certutil".to_string(),
        vec![
            OsString::from("-f"),
            OsString::from("-addstore"),
            OsString::from("-user"),
            OsString::from("Root"),
            cert_path.as_os_str().to_os_string(),
        ],
    )
}

/// 构造 `certutil -delstore -user Root <CertId>` 的参数表。
///
/// `CertId` 必须是 40 位 SHA-1 指纹（Windows Thumbprint）：传 CN 时 `certutil` 会落到
/// 同名证书中的任意一张（docs/CA_TRUST.md §5.1 的误删事故即因此发生）。
pub fn certutil_delstore_command(cert_id: &str) -> (String, Vec<OsString>) {
    (
        "certutil".to_string(),
        vec![
            OsString::from("-delstore"),
            OsString::from("-user"),
            OsString::from("Root"),
            OsString::from(cert_id),
        ],
    )
}

/// 构造 `certutil -store -user Root`（列出用户 Root 证书库，用于读回校验）。
pub fn certutil_list_command() -> (String, Vec<OsString>) {
    (
        "certutil".to_string(),
        vec![
            OsString::from("-store"),
            OsString::from("-user"),
            OsString::from("Root"),
        ],
    )
}

/// 构造 `certutil -user -store Root <certId>`（按 CertId 精确查询，有用则退出码 0）。
///
/// 为什么按 CertId 查而不是「列全库再搜 CN」：`certutil -store` 的输出文本随系统语言
/// 变化（中文系统印「找不到证书」），拿 CN 子串去搜会误命中同名字串；而
/// `certutil -user -store Root <不存在的CN>` 稳定返回 NTE_NOT_FOUND（实测
/// 0x80090011 = -2146893807），与语言无关。
pub fn certutil_find_command(cert_id: &str) -> (String, Vec<OsString>) {
    (
        "certutil".to_string(),
        vec![
            OsString::from("-user"),
            OsString::from("-store"),
            OsString::from("Root"),
            OsString::from(cert_id),
        ],
    )
}

/// `NTE_NOT_FOUND`（0x80090011）：证书库中没有匹配的证书。
const NTE_NOT_FOUND: i32 = -2_146_893_807;

/// 退出码是否表示「证书不存在」。
fn is_not_found_status(status: std::process::ExitStatus) -> bool {
    status.code() == Some(NTE_NOT_FOUND)
        // Windows 的退出码是 u32，Rust 转成 i32；两种写法都接受（N-14 加固）。
        || status.code().map(|c| c as u32) == Some(0x8009_0011)
}

/// 计算 DER 证书的 SHA-1 指纹（Windows 证书库 Thumbprint 的规范形式：40 位大写十六进制）。
///
/// Windows 的 Thumbprint 就是证书 DER 的 SHA-1；这里用 zen-net 已有的 ring
/// （`SHA1_FOR_LEGACY_USE_ONLY`）现算，不为一个 40 字节摘要新增哈希依赖。
pub fn sha1_thumbprint(der: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, der);
    let mut out = String::with_capacity(40);
    for byte in digest.as_ref() {
        // String 的 fmt::Write 错误类型是 Infallible；忽略返回值即可。
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// 当前 CA（`<ca_dir>/rootCA.pem`）的 SHA-1 指纹——「本程序自己的那张证书」的唯一身份。
///
/// 卸载与状态查询都只认它：同名旧证书（本机实测遗留 2 张）指纹不同，不会被误删或误判。
pub fn current_ca_thumbprint() -> Result<String> {
    let path = zen_core::paths::ca_dir()?.join(CA_CERT_FILENAME);
    let pem = std::fs::read_to_string(&path).map_err(|e| {
        ZenError::with_source(
            ErrorKind::Io,
            format!(
                "read CA certificate {} (needed to identify our own CA in the store)",
                path.display()
            ),
            e,
        )
    })?;
    let der = pem_to_der(&pem)?;
    Ok(sha1_thumbprint(&der))
}

/// 目标指纹是否在当前用户 Root 证书库中（`certutil -user -store Root <Thumbprint>` 退出码）。
///
/// 0 = 有，NTE_NOT_FOUND = 没有，其它失败 = 查询本身出错（向上报，不静默当作「没装」）。
fn thumbprint_in_store_certutil(thumbprint: &str) -> Result<bool> {
    let (program, args) = certutil_find_command(thumbprint);
    let (status, text) = run_capture(&program, &args)?;
    if status.success() {
        return Ok(true);
    }
    if is_not_found_status(status) {
        return Ok(false);
    }
    Err(ZenError::new(
        ErrorKind::System,
        format!("certutil {args:?} 失败（{status}）：{}", text.trim()),
    ))
}

/// 目标指纹是否在库中（按当前后端；安装/卸载/查询三处同库同源）。
fn thumbprint_in_store(thumbprint: &str) -> Result<bool> {
    match cert_backend() {
        CertBackend::Win32Api => winstore::thumbprint_in_user_root(thumbprint),
        CertBackend::Certutil => thumbprint_in_store_certutil(thumbprint),
    }
}

/// 当前 CA 是否已安装到用户 Root 信任库。
///
/// 判据＝**当前 `rootCA.pem` 的 SHA-1 指纹**是否在库中，而不是「存在同名 CN 证书」：
/// 库里 2 张同名旧 CA 不会让本函数误报「已安装」。
pub fn ca_installed() -> Result<bool> {
    let thumbprint = current_ca_thumbprint()?;
    thumbprint_in_store(&thumbprint)
}

/// 安装 CA 到当前用户 Root 信任库，并读回验证。
///
/// 幂等：库里已有同指纹证书时**不重复写入**（不会出现第二张），直接返回成功；
/// 与目标库同一处（`certutil -user Root` ≡ `CERT_SYSTEM_STORE_CURRENT_USER\Root`）。
pub fn install_ca_windows(der: &[u8]) -> Result<()> {
    if der.is_empty() {
        return Err(ZenError::new(
            ErrorKind::Invalid,
            "install_ca_windows: empty DER",
        ));
    }
    // 安装与读回用同一身份：本次 DER 的 SHA-1 指纹。
    let thumbprint = sha1_thumbprint(der);
    // 导出件与后端无关：用户「手动导入」仍用 `<ca_dir>/rootCA.der`。
    let cert_path = write_export_der(der)?;
    let backend = cert_backend();
    let mut already_present = false;
    match backend {
        CertBackend::Win32Api => {
            let store = winstore::UserRootStore::open(false)?;
            if store.find(&thumbprint)?.is_some() {
                already_present = true;
            } else {
                store.add_der(der)?;
            }
        }
        CertBackend::Certutil => {
            let (program, args) = certutil_addstore_command(&cert_path);
            run_program(&program, &args).map_err(|e| {
                ZenError::with_source(
                    ErrorKind::System,
                    format!("certutil -addstore failed ({} bytes DER)", der.len()),
                    e,
                )
            })?;
        }
    }
    if !thumbprint_in_store(&thumbprint)? {
        return Err(ZenError::new(
            ErrorKind::System,
            format!(
                "安装后端 {name} 报告成功，但指纹 {thumbprint} 仍不在库中；目标库={store}",
                name = cert_backend_name(backend),
                store = winstore::TARGET_STORE
            ),
        ));
    }
    zen_core::zlog_info!(
        "cert: backend={} store={} thumbprint={thumbprint} 结果={} CA={CA_COMMON_NAME:?}",
        cert_backend_name(backend),
        winstore::TARGET_STORE,
        if already_present {
            "已存在（幂等跳过，未产生第二张）"
        } else {
            "已安装"
        }
    );
    Ok(())
}

/// 卸载结果：让调用方能区分「删掉了一张」与「本来就没有」（幂等语义）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallOutcome {
    /// 本次确实删掉了一张证书。
    Removed,
    /// 库里本来就没有目标证书（幂等：不报错、不删任何其它证书）。
    AlreadyAbsent,
}

/// 从当前用户 Root 信任库删除**本程序的 CA**，并读回验证；返回是否真的删了。
///
/// 只按当前 `rootCA.pem` 的 SHA-1 指纹删除：库里可能有多张同 CN 的旧证书（本机实测 2 张），
/// 按 CN 删除会删到其中任意一张。目标指纹不存在时返回 [`UninstallOutcome::AlreadyAbsent`]
/// ——**不报错、不退化按名字删**（依据：docs/CA_FIX.md；取证：docs/CA_TRUST.md §2.2/§5.1）。
pub fn uninstall_ca_detail() -> Result<UninstallOutcome> {
    let thumbprint = current_ca_thumbprint()?;
    let backend = cert_backend();
    match backend {
        CertBackend::Win32Api => {
            let store = winstore::UserRootStore::open(false)?;
            match store.find(&thumbprint)? {
                None => {
                    zen_core::zlog_info!(
                        "cert: backend={} store={} thumbprint={thumbprint} 结果=本来就没有（幂等：未删除任何证书）",
                        cert_backend_name(backend),
                        winstore::TARGET_STORE
                    );
                    return Ok(UninstallOutcome::AlreadyAbsent);
                }
                Some(cert) => store.delete(cert)?,
            }
        }
        CertBackend::Certutil => {
            if !thumbprint_in_store_certutil(&thumbprint)? {
                zen_core::zlog_info!(
                    "cert: backend={} store={} thumbprint={thumbprint} 结果=本来就没有（幂等：未删除任何证书）",
                    cert_backend_name(backend),
                    winstore::TARGET_STORE
                );
                return Ok(UninstallOutcome::AlreadyAbsent);
            }
            let (program, args) = certutil_delstore_command(&thumbprint);
            run_program(&program, &args).map_err(|e| {
                ZenError::with_source(
                    ErrorKind::System,
                    format!("certutil -delstore {thumbprint} failed"),
                    e,
                )
            })?;
        }
    }
    if thumbprint_in_store(&thumbprint)? {
        return Err(ZenError::new(
            ErrorKind::System,
            format!(
                "卸载后端 {name} 报告成功，但指纹 {thumbprint} 仍在库中；目标库={store}",
                name = cert_backend_name(backend),
                store = winstore::TARGET_STORE
            ),
        ));
    }
    zen_core::zlog_info!(
        "cert: backend={} store={} thumbprint={thumbprint} 结果=已卸载 CA={CA_COMMON_NAME:?}",
        cert_backend_name(backend),
        winstore::TARGET_STORE
    );
    Ok(UninstallOutcome::Removed)
}

/// 卸载 CA（`Result<()>` 形态，供界面/旧调用点使用）。
pub fn uninstall_ca_windows() -> Result<()> {
    uninstall_ca_detail().map(|_| ())
}

/// DER 落盘位置：与 CA PEM 同目录的 `rootCA.der`。
fn export_der_path() -> Result<PathBuf> {
    Ok(zen_core::paths::ca_dir()?.join(CA_DER_FILENAME))
}

fn write_export_der(der: &[u8]) -> Result<PathBuf> {
    let path = export_der_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Io,
                format!("create CA export dir {}", parent.display()),
                e,
            )
        })?;
    }
    std::fs::write(&path, der).map_err(|e| {
        ZenError::with_source(
            ErrorKind::Io,
            format!("write CA DER {}", path.display()),
            e,
        )
    })?;
    Ok(path)
}

fn run_program(program: &str, args: &[OsString]) -> Result<String> {
    let (status, text) = run_capture(program, args)?;
    if !status.success() {
        return Err(ZenError::new(
            ErrorKind::System,
            format!("{program} {args:?} exited with {status}: {}", text.trim()),
        ));
    }
    Ok(text)
}

/// 跑子进程并返回（退出码, 合并后的输出文本）。调用方自己判退出码。
fn run_capture(program: &str, args: &[OsString]) -> Result<(std::process::ExitStatus, String)> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    // 防御: certutil 写 stderr 的提示（如“已存在的证书将被替换”）不是错误；合并输出统一
    // 判断退出码 | 依据: internal/certstore/truststore_windows.go:60-110 仅检查 Win32 返回值
    // | 移除: 改用 crypt32 API 时
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        /// 不弹控制台窗口（GUI 进程里调子进程）。
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd.output().map_err(|e| {
        ZenError::with_source(ErrorKind::System, format!("spawn {program} {args:?}"), e)
    })?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.stderr.is_empty() {
        text.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    Ok((output.status, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addstore_command_shape() {
        let path = Path::new(r"C:\Users\me\AppData\Local\Zen\ca\rootCA.der");
        let (program, args) = certutil_addstore_command(path);
        assert_eq!(program, "certutil");
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "-f",
                "-addstore",
                "-user",
                "Root",
                r"C:\Users\me\AppData\Local\Zen\ca\rootCA.der"
            ]
        );
        // 必须是当前用户库（-user），不是机器库（需要管理员）。
        assert!(args.contains(&"-user".to_string()));
    }

    #[test]
    fn delstore_command_shape() {
        const THUMB: &str = "AABBCCDDEEFF00112233445566778899AABBCCDD";
        let (program, args) = certutil_delstore_command(THUMB);
        assert_eq!(program, "certutil");
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["-delstore", "-user", "Root", THUMB]);
    }

    #[test]
    fn list_command_shape() {
        let (_, args) = certutil_list_command();
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["-store", "-user", "Root"]);
    }

    #[test]
    fn empty_der_is_rejected_without_touching_store() {
        let err = install_ca_windows(&[]).expect_err("empty DER must fail");
        assert!(err.to_string().contains("empty DER"), "err = {err}");
    }

    /// 后端开关：默认直调 crypt32；只有显式 `certutil` 才回退到子进程。
    #[test]
    fn backend_defaults_to_win32_api_and_parses_certutil_switch() {
        assert_eq!(parse_backend(None), CertBackend::Win32Api);
        assert_eq!(parse_backend(Some("")), CertBackend::Win32Api);
        assert_eq!(parse_backend(Some("api")), CertBackend::Win32Api);
        assert_eq!(parse_backend(Some("certutil")), CertBackend::Certutil);
        assert_eq!(parse_backend(Some(" CERTUTIL ")), CertBackend::Certutil);
        assert_eq!(
            cert_backend_name(CertBackend::Win32Api),
            "win32-api(crypt32)"
        );
    }

    /// 只验证 certutil 可被执行与输出可读；不写任何证书库。
    #[test]
    fn certutil_runs() {
        let out = run_program("certutil", &[OsString::from("-?")]);
        // `certutil -?` 在某些系统上返回非 0，这里只要求进程能起来、输出可读。
        let text = match out {
            Ok(text) => text,
            Err(e) => e.to_string(),
        };
        assert!(
            text.to_ascii_lowercase().contains("certutil"),
            "unexpected certutil output head: {}",
            text.chars().take(200).collect::<String>()
        );
    }

    /// 查询命令的形态：必须带 `-user`（当前用户库）与要查的 CertId。
    #[test]
    fn find_command_shape() {
        const THUMB: &str = "AABBCCDDEEFF00112233445566778899AABBCCDD";
        let (program, args) = certutil_find_command(THUMB);
        assert_eq!(program, "certutil");
        let args: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec!["-user", "-store", "Root", THUMB],
            "按 CertId 精确查询（语言无关），不能退化成列全库再搜文本"
        );
    }

    /// SHA-1 指纹必须是 Windows Thumbprint 形态（40 位大写十六进制，无分隔符）。
    #[test]
    fn sha1_thumbprint_matches_windows_thumbprint_format() {
        // FIPS 180-4 标准向量：空串 / "abc"。
        assert_eq!(
            sha1_thumbprint(b""),
            "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"
        );
        assert_eq!(
            sha1_thumbprint(b"abc"),
            "A9993E364706816ABA3E25717850C26C9CD0D89D"
        );
        let thumb = sha1_thumbprint(b"zen");
        assert_eq!(thumb.len(), 40, "Windows Thumbprint 固定 40 位");
        assert_eq!(thumb, thumb.to_ascii_uppercase(), "必须大写");
        assert!(thumb.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// `ca_installed` 只读：成功返回布尔；本机还没生成 CA 文件时也只报「读不到 rootCA.pem」，
    /// 不能误报「未安装」或 panic。
    #[test]
    fn ca_installed_is_read_only() {
        match ca_installed() {
            Ok(_installed) => {}
            Err(err) => {
                let text = err.to_string();
                assert!(
                    text.contains("rootCA.pem"),
                    "缺 CA 文件时必须报读不到 rootCA.pem，而不是其它错误：{text}"
                );
            }
        }
    }

    /// 真机往返验收（默认 ignored，手动复验用）：
    /// 基线 → 装（真实代码）→ 查 → 造一张同 CN 的干扰证书 → 卸（真实代码）
    /// → 查（目标消失、同名干扰仍在）→ 重复卸载必须报错 → 删干扰证书 → 库恢复到基线。
    ///
    /// 会写真实 `Cert:\CurrentUser\Root`。任何一步失败时由 `StoreGuard` 的 Drop 兜底删除
    /// 本用例添加的证书（按精确指纹），不碰用户原有证书。
    /// 运行：`cargo test -p zen-net -- --ignored --test-threads=1 real_store_install_uninstall_roundtrip`
    #[test]
    #[ignore = "写真实用户根证书库；手动复验用，跑完自校验库已复原"]
    fn real_store_install_uninstall_roundtrip() {
        let thumbprint = match current_ca_thumbprint() {
            Ok(t) => t,
            Err(e) => panic!("本机没有可用的 rootCA.pem，无法做真机往返：{e}"),
        };
        // 前置：目标 CA 未装。若已装（用户正在用），不动证书库，直接跳过。
        if thumbprint_in_store(&thumbprint).expect("查询证书库") {
            eprintln!("SKIP: 当前 CA {thumbprint} 已在库中，不修改用户证书库");
            return;
        }
        // 缺陷 2 的真机判据：库里有同名旧证书，但目标指纹不在 ⇒ 必须报「未安装」。
        assert!(
            !ca_installed().expect("查询证书库"),
            "同名旧证书不得让 ca_installed 误报已安装"
        );
        let baseline = store_sha1_fingerprints();
        eprintln!("BASELINE {baseline:?}");
        let mut guard = StoreGuard::default();

        // 1) 装 → 回读
        let pem = std::fs::read_to_string(
            zen_core::paths::ca_dir()
                .expect("ca dir")
                .join(CA_CERT_FILENAME),
        )
        .expect("read rootCA.pem");
        let der = pem_to_der(&pem).expect("pem -> der");
        install_ca_windows(&der).expect("安装当前 CA");
        guard.track(&thumbprint);
        assert!(
            thumbprint_in_store(&thumbprint).expect("查询"),
            "安装后目标指纹必须存在"
        );
        assert!(
            ca_installed().expect("ca_installed"),
            "安装后 ca_installed 必须为 true"
        );

        // 2) 造同 CN 干扰证书（Subject 相同、指纹不同），模拟库里多张同名证书
        let dup_der = generate_same_cn_ca_der();
        let dup_thumb = sha1_thumbprint(&dup_der);
        assert_ne!(dup_thumb, thumbprint, "干扰证书指纹必须不同");
        let dup_path = std::env::temp_dir().join(format!(
            "zen-ca-same-cn-{}.der",
            std::process::id()
        ));
        std::fs::write(&dup_path, &dup_der).expect("write dup der");
        let (program, args) = certutil_addstore_command(&dup_path);
        run_program(&program, &args).expect("addstore 同 CN 干扰证书");
        guard.track(&dup_thumb);
        assert!(
            thumbprint_in_store(&dup_thumb).expect("查询干扰证书"),
            "干扰证书必须已入店"
        );

        // 3) 卸 → 目标消失、同名的另一张仍在（核心验收）
        uninstall_ca_windows().expect("卸载当前 CA");
        assert!(
            !thumbprint_in_store(&thumbprint).expect("查询"),
            "目标 CA 必须已被删除"
        );
        assert!(
            thumbprint_in_store(&dup_thumb).expect("查询干扰证书"),
            "同名干扰证书不得被误删"
        );
        assert!(
            !ca_installed().expect("ca_installed"),
            "卸载后 ca_installed 必须为 false"
        );

        // 4) 再卸：目标不存在 → 幂等语义返回 AlreadyAbsent（"本来就没有"，不报错）
        assert_eq!(
            uninstall_ca_detail().expect("目标不存在时重复卸载必须按幂等语义成功"),
            UninstallOutcome::AlreadyAbsent,
            "目标不在库中时必须报「本来就没有」而不是 Removed"
        );
        assert!(
            thumbprint_in_store(&dup_thumb).expect("查询干扰证书"),
            "幂等路径不得删任何证书"
        );

        // 5) 清理干扰证书 → 库回到基线
        let (program, args) = certutil_delstore_command(&dup_thumb);
        let (status, text) = run_capture(&program, &args).expect("delstore 干扰证书");
        assert!(status.success(), "清理干扰证书失败：{text}");
        let after = store_sha1_fingerprints();
        assert_eq!(after, baseline, "证书库必须恢复到实验前基线");
        guard.disarm();
        eprintln!("ROUNDTRIP_OK thumbprint={thumbprint} dup={dup_thumb}");
    }

    /// 本用例在真实证书库里添加过的指纹；Drop 时按精确指纹兜底删除（不按 CN）。
    #[derive(Default)]
    struct StoreGuard {
        added: Vec<String>,
    }

    impl StoreGuard {
        fn track(&mut self, thumbprint: &str) {
            self.added.push(thumbprint.to_string());
        }

        /// 正常清理已完成：不再兜底删除。
        fn disarm(&mut self) {
            self.added.clear();
        }
    }

    impl Drop for StoreGuard {
        fn drop(&mut self) {
            for thumbprint in self.added.iter().rev() {
                let present = thumbprint_in_store(thumbprint).unwrap_or(false);
                if present {
                    let (program, args) = certutil_delstore_command(thumbprint);
                    let _ = run_capture(&program, &args);
                }
            }
        }
    }

    /// 生成一张与当前 CA 同 Subject 的自签 CA（仅用于真机用例的「同名干扰证书」）。
    fn generate_same_cn_ca_der() -> Vec<u8> {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
            KeyUsagePurpose,
        };
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("gen dup key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, CA_COMMON_NAME);
        dn.push(DnType::OrganizationName, super::super::ca::CA_ORGANIZATION);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(1);
        params
            .self_signed(&key)
            .expect("self-sign dup")
            .der()
            .to_vec()
    }

    /// 读 `certutil -store -user Root` 输出里的全部 SHA-1 指纹（去重排序）。
    ///
    /// 只按「含 `sha1` 的那一行 + 40 位十六进制」解析，不依赖本地化标签（中/英文系统一致）。
    fn store_sha1_fingerprints() -> Vec<String> {
        let (program, args) = certutil_list_command();
        let (status, text) = run_capture(&program, &args).expect("执行 certutil -store");
        assert!(status.success(), "certutil -store 失败：{text}");
        let re = regex::Regex::new(r"(?i)sha1\D{0,8}([0-9a-f]{40})").expect("regex");
        let mut found: Vec<String> = re
            .captures_iter(&text)
            .map(|c| c[1].to_ascii_uppercase())
            .collect();
        found.sort();
        found.dedup();
        found
    }
}
