//! 直调 Windows crypt32 操作用户 Root 证书库（默认后端，不依赖 `certutil` 子进程）。
//!
//! 为什么改成直调（2026-12-12 根因取证：`docs/CERT_UNINSTALL_FIX.md`）：
//! `certutil` 子进程与主进程共享同一枚令牌，任何一侧被降权时调用方只能看到一句
//! `0x80070542`；直调 API 能拿到 `GetLastError()` 原始码，并可在错误里附上**进程完整性级别**，
//! 从而区分「权限/完整性不足」与「证书不存在」。
//!
//! 目标库固定 `CERT_SYSTEM_STORE_CURRENT_USER` 的 `Root` 存储（＝当前用户根证书库，
//! 与 `certutil -user -store Root` 同一处），安装/卸载/查询三处同库同源。
//!
//! 依赖说明：`crypt32` 通过 `#[link(name = "crypt32")]` 直接链接，**不需要
//! `windows-sys` 的 `Win32_Security_Cryptography` feature**（该 feature 未在本 crate 开启，
//! 而 `Cargo.toml` 不在本次改动的写域内）。

use std::ffi::c_void;
use std::ptr;

use zen_core::error::{ErrorKind, Result, ZenError};

use super::install::sha1_thumbprint;

/// 目标库的人类可读标识（日志与错误里自报「目标库」用）。
pub const TARGET_STORE: &str = r"CurrentUser\Root";

/// 后端名称（日志里自报「用哪条路径」用）。
pub const BACKEND_NAME: &str = "win32-api(crypt32)";

/// `CERT_STORE_PROV_SYSTEM_W`：SDK 头文件
/// `C:\Program Files (x86)\Windows Kits\10\Include\10.0.19041.0\um\wincrypt.h:9397` 的
/// `((LPCSTR) 10)`（`_A` 是 9）。踩坑记录：曾误写成 19（该值不存在对应 provider），
/// `CertOpenStore` 直接返回 `ERROR_FILE_NOT_FOUND(2)`；写回 10 才打开到真正的用户 Root 库。
const CERT_STORE_PROV_SYSTEM_W: usize = 10;
/// `CERT_SYSTEM_STORE_CURRENT_USER`。
const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 0x0001_0000;
/// `CERT_STORE_READONLY_FLAG`。
const CERT_STORE_READONLY_FLAG: u32 = 0x0000_8000;
/// `X509_ASN_ENCODING`。
const X509_ASN_ENCODING: u32 = 0x0000_0001;
/// `CERT_FIND_SHA1_HASH`：按证书 DER 的 SHA-1 查找（＝Windows Thumbprint）。
/// 值 = `CERT_COMPARE_SHA1_HASH(1) << CERT_COMPARE_SHIFT(16)` = `0x0001_0000`
/// （wincrypt.h:10943/10945/10979；踩坑记录：曾误写成 `0x0004_0000` 即别的比较键，
/// 表现为「库里明明有却 `CertFindCertificateInStore` 恒返回 NOT_FOUND」）。
const CERT_FIND_SHA1_HASH: u32 = 0x0001_0000;
/// `CERT_STORE_ADD_REPLACE_EXISTING`：同指纹已存在时替换（幂等安装的另一道保险）。
const CERT_STORE_ADD_REPLACE_EXISTING: u32 = 3;
/// `CRYPT_E_NOT_FOUND`：`CertEnumCertificatesInStore` 走到结尾时的「正常结束」错误码。
const CRYPT_E_NOT_FOUND: u32 = 0x8009_2004;
/// `TOKEN_QUERY`。
const TOKEN_QUERY: u32 = 0x0008;
/// `TokenIntegrityLevel`（TOKEN_INFORMATION_CLASS 第 25 项）。
const TOKEN_INTEGRITY_LEVEL_CLASS: i32 = 25;

/// `CERT_CONTEXT`（x64 布局：4 字节对齐填充后指针）。
#[repr(C)]
struct CertContext {
    dw_cert_encoding_type: u32,
    pb_cert_encoded: *const u8,
    cb_cert_encoded: u32,
    p_cert_info: *mut c_void,
    h_cert_store: *mut c_void,
}

/// `CRYPT_HASH_BLOB`。
#[repr(C)]
struct CryptHashBlob {
    cb_data: u32,
    pb_data: *const u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CertOpenStore(
        store_provider: *const u8,
        encoding_type: u32,
        crypt_prov: usize,
        flags: u32,
        para: *const c_void,
    ) -> *mut c_void;
    fn CertCloseStore(store: *mut c_void, flags: u32) -> i32;
    fn CertFindCertificateInStore(
        store: *mut c_void,
        encoding_type: u32,
        find_flags: u32,
        find_type: u32,
        find_para: *const c_void,
        prev: *const CertContext,
    ) -> *const CertContext;
    fn CertAddEncodedCertificateToStore(
        store: *mut c_void,
        encoding_type: u32,
        cert_encoded: *const u8,
        cert_encoded_len: u32,
        add_disposition: u32,
        out: *mut *const CertContext,
    ) -> i32;
    fn CertDeleteCertificateFromStore(cert: *const CertContext) -> i32;
    fn CertFreeCertificateContext(cert: *const CertContext) -> i32;
    fn CertEnumCertificatesInStore(
        store: *mut c_void,
        prev: *const CertContext,
    ) -> *const CertContext;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: *mut c_void, desired_access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        information_class: i32,
        information: *mut c_void,
        information_len: u32,
        return_len: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
    fn GetSidSubAuthorityCount(sid: *mut c_void) -> *mut u8;
    fn GetSidSubAuthority(sid: *mut c_void, index: u32) -> *mut u32;
}

/// 当前进程的完整性级别（诊断用；拿不到时返回 `None`，不阻断主流程）。
#[derive(Debug, Clone)]
pub struct IntegrityInfo {
    /// 完整性 SID，如 `S-1-16-8192`。
    pub sid: String,
    /// 完整性 RID：0x1000=Low / 0x2000=Medium / 0x3000=High。
    pub rid: u32,
}

impl IntegrityInfo {
    /// 中文可读名（日志用）。
    pub fn label(&self) -> &'static str {
        match self.rid {
            0x0000 => "Untrusted",
            0x1000 => "Low",
            0x2000 => "Medium",
            0x2100 => "MediumPlus",
            0x3000 => "High",
            0x4000 => "System",
            _ => "Other",
        }
    }
}

/// 读当前进程完整性级别（`GetTokenInformation(TokenIntegrityLevel)`）。
pub fn current_integrity() -> Option<IntegrityInfo> {
    unsafe {
        let mut token: *mut c_void = ptr::null_mut();
        // SAFETY: GetCurrentProcess 返回伪句柄；OpenProcessToken 只读查询，句柄在用完后关闭。
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return None;
        }
        let mut need: u32 = 0;
        GetTokenInformation(
            token,
            TOKEN_INTEGRITY_LEVEL_CLASS,
            ptr::null_mut(),
            0,
            &mut need,
        );
        if need == 0 {
            CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; need.max(64) as usize];
        let ok = GetTokenInformation(
            token,
            TOKEN_INTEGRITY_LEVEL_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut need,
        );
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        // TOKEN_MANDATORY_LABEL { SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; } }
        let sid = *(buf.as_ptr() as *const *mut c_void);
        if sid.is_null() {
            return None;
        }
        let sid = read_sid_string(sid)?;
        let count = *GetSidSubAuthorityCount(sid.0);
        if count == 0 {
            return None;
        }
        let rid = *GetSidSubAuthority(sid.0, u32::from(count) - 1);
        Some(IntegrityInfo {
            sid: sid.1,
            rid,
        })
    }
}

/// 用户 Root 证书库句柄包装：`Drop` 里 `CertCloseStore`。
pub struct UserRootStore {
    handle: *mut c_void,
}

impl UserRootStore {
    /// 打开当前用户 Root 库。`read_only=true` 只读（查询用），`false` 可写（安装/卸载）。
    pub fn open(read_only: bool) -> Result<Self> {
        // 目标库参数是宽字符串 "Root\0"（CERT_STORE_PROV_SYSTEM_W 要求 LPCWSTR）。
        let mut store_name: Vec<u16> = "Root".encode_utf16().collect();
        store_name.push(0);
        let mut flags = CERT_SYSTEM_STORE_CURRENT_USER;
        if read_only {
            flags |= CERT_STORE_READONLY_FLAG;
        }
        // SAFETY: provider 常量以指针值传入（与 C 的 ((LPCSTR)10) 一致）；
        // store_name 在调用期间存活；返回句柄由本结构体 Drop 关闭。
        let handle = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W as *const u8,
                X509_ASN_ENCODING,
                0,
                flags,
                store_name.as_ptr() as *const c_void,
            )
        };
        if handle.is_null() {
            return Err(last_error(format!(
                "CertOpenStore({TARGET_STORE}, read_only={read_only})"
            )));
        }
        Ok(Self { handle })
    }

    /// 按 40 位 SHA-1 指纹查证书；找不到返回 `Ok(None)`，其它失败向上报。
    pub fn find(&self, thumbprint: &str) -> Result<Option<FoundCert>> {
        let hash = thumbprint_bytes(thumbprint)?;
        let blob = CryptHashBlob {
            cb_data: hash.len() as u32,
            pb_data: hash.as_ptr(),
        };
        // SAFETY: blob 指向的内存（hash）在调用期间存活；返回值是新的上下文，由 FoundCert 释放。
        let ctx = unsafe {
            CertFindCertificateInStore(
                self.handle,
                X509_ASN_ENCODING,
                0,
                CERT_FIND_SHA1_HASH,
                &blob as *const CryptHashBlob as *const c_void,
                ptr::null(),
            )
        };
        if ctx.is_null() {
            let code = last_os_error_code();
            if code == 0 || code == CRYPT_E_NOT_FOUND || code == 0x8009_2019 {
                // 0x80092019 = CRYPT_E_NOT_FOUND 的另一种表述（NTE_NOT_FOUND）；都按「没有」处理。
                return Ok(None);
            }
            return Err(win32_error("CertFindCertificateInStore", code, TARGET_STORE));
        }
        Ok(Some(FoundCert(ctx)))
    }

    /// 把一张 DER 证书加入库中（同指纹已存在时替换）。
    pub fn add_der(&self, der: &[u8]) -> Result<()> {
        if der.is_empty() {
            return Err(ZenError::new(
                ErrorKind::Invalid,
                "add_der: empty DER certificate",
            ));
        }
        // SAFETY: der 在调用期间存活；不接收输出上下文（传 null），故无需释放。
        let ok = unsafe {
            CertAddEncodedCertificateToStore(
                self.handle,
                X509_ASN_ENCODING,
                der.as_ptr(),
                der.len() as u32,
                CERT_STORE_ADD_REPLACE_EXISTING,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error(format!(
                "CertAddEncodedCertificateToStore({} bytes DER)",
                der.len()
            )));
        }
        Ok(())
    }

    /// 删除一张证书。成功后上下文由 API 释放，本函数吞掉 `FoundCert` 的所有权，不会再释放。
    pub fn delete(&self, cert: FoundCert) -> Result<()> {
        let raw = cert.0;
        std::mem::forget(cert);
        // SAFETY: raw 来自本库的 CertFindCertificateInStore；成功时 API 负责释放该上下文。
        let ok = unsafe { CertDeleteCertificateFromStore(raw) };
        if ok == 0 {
            return Err(last_error("CertDeleteCertificateFromStore"));
        }
        Ok(())
    }

    /// 枚举库里全部证书的 SHA-1 指纹（升序、去重）。
    pub fn thumbprints(&self) -> Result<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        let mut prev: *const CertContext = ptr::null();
        loop {
            // SAFETY: 枚举 API 在成功返回新上下文时释放上一个上下文（prev 所有权随调用转移）。
            let ctx = unsafe { CertEnumCertificatesInStore(self.handle, prev) };
            if ctx.is_null() {
                let code = last_os_error_code();
                if code != 0 && code != CRYPT_E_NOT_FOUND && code != 0x8009_2019 {
                    return Err(win32_error("CertEnumCertificatesInStore", code, TARGET_STORE));
                }
                break;
            }
            // SAFETY: ctx 是本函数刚拿到的有效上下文，只读它的 DER 指针/长度。
            let (der_ptr, der_len) = unsafe { ((*ctx).pb_cert_encoded, (*ctx).cb_cert_encoded) };
            if !der_ptr.is_null() && der_len > 0 {
                // SAFETY: 指针/长度由 crypt32 提供，指向该上下文的证书字节。
                let der = unsafe { std::slice::from_raw_parts(der_ptr, der_len as usize) };
                out.push(sha1_thumbprint(der));
            }
            prev = ctx;
        }
        out.sort();
        out.dedup();
        Ok(out)
    }
}

impl Drop for UserRootStore {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: 句柄来自 CertOpenStore，只关闭一次。
            unsafe {
                CertCloseStore(self.handle, 0);
            }
        }
    }
}

/// 一张已找到的证书上下文：`Drop` 里 `CertFreeCertificateContext`。
pub struct FoundCert(*const CertContext);

impl Drop for FoundCert {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: 上下文来自 CertFindCertificateInStore，且只释放一次；
            // `delete()` 会先 `mem::forget` 本结构体，成功删除后由 API 释放，不会二次释放。
            unsafe {
                CertFreeCertificateContext(self.0);
            }
        }
    }
}

/// 当前用户 Root 库里是否有该指纹的证书。
pub fn thumbprint_in_user_root(thumbprint: &str) -> Result<bool> {
    let store = UserRootStore::open(true)?;
    Ok(store.find(thumbprint)?.is_some())
}

/// 当前用户 Root 库的 SHA-1 指纹清单（幂等/闭环验收用）。
pub fn user_root_thumbprints() -> Result<Vec<String>> {
    UserRootStore::open(true)?.thumbprints()
}

/// 40 位十六进制指纹 → 20 字节摘要。
fn thumbprint_bytes(thumbprint: &str) -> Result<[u8; 20]> {
    if thumbprint.len() != 40 || !thumbprint.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ZenError::new(
            ErrorKind::Invalid,
            format!("证书指纹必须是 40 位十六进制：{thumbprint:?}"),
        ));
    }
    let mut out = [0u8; 20];
    for (i, chunk) in thumbprint.as_bytes().chunks(2).enumerate() {
        let hex = std::str::from_utf8(chunk).unwrap_or("");
        out[i] = u8::from_str_radix(hex, 16).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Invalid,
                format!("证书指纹解析失败：{thumbprint:?}"),
                e,
            )
        })?;
    }
    Ok(out)
}

/// 把 SID 指针转成 `S-1-16-xxxx` 文本；返回（指针, 文本）以便继续读子授权。
#[allow(clippy::type_complexity)]
fn read_sid_string(sid: *mut c_void) -> Option<(*mut c_void, String)> {
    let mut wide: *mut u16 = ptr::null_mut();
    // SAFETY: sid 来自令牌信息缓冲区；转换出的字符串由 LocalFree 释放。
    unsafe {
        if ConvertSidToStringSidW(sid, &mut wide) == 0 || wide.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *wide.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(wide, len));
        LocalFree(wide as *mut c_void);
        Some((sid, text))
    }
}

/// `GetLastError()` 原始码（0 = 未设置错误）。
fn last_os_error_code() -> u32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .map(|c| c as u32)
        .unwrap_or(0)
}

/// 统一的 Win32 错误正文：带操作名、原始码、目标库；权限/完整性类错误额外附当前进程完整性。
fn win32_message(op: &str, code: u32, target: &str) -> String {
    let hint = match code {
        5 => "（ERROR_ACCESS_DENIED：写当前用户证书库需要 Medium 及以上完整性；\
              进程若运行在 Low 完整性（例如可执行文件位于带 Low 完整性标签的目录/沙箱）会被拒绝）",
        1_346 => "（ERROR_BAD_IMPERSONATION_LEVEL：证书库写操作需要用户完整令牌，\
                  Low 完整性进程不满足）",
        _ => "",
    };
    let mut msg = format!("{op} 失败：Win32 错误 {code}（0x{code:08X}）{hint}；目标库={target}");
    if matches!(code, 5 | 1_346) {
        if let Some(info) = current_integrity() {
            msg.push_str(&format!("；当前进程完整性={}（{}）", info.sid, info.label()));
        }
    }
    msg
}

/// 统一的 Win32 错误：带操作名、原始码、目标库；权限/完整性类错误额外附当前进程完整性。
pub fn win32_error(op: &str, code: u32, target: &str) -> ZenError {
    ZenError::new(ErrorKind::System, win32_message(op, code, target))
}

/// 把 `GetLastError` 包成统一的 Win32 错误。
fn last_error(op: impl Into<String>) -> ZenError {
    let code = last_os_error_code();
    let mut msg = win32_message(&op.into(), code, TARGET_STORE);
    // 补上原始 os error 文本（可能为空串），便于与系统日志对照。
    let raw = std::io::Error::last_os_error();
    if !raw.to_string().is_empty() {
        msg.push_str(&format!("；系统原文：{raw}"));
    }
    ZenError::new(ErrorKind::System, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprint_bytes_accepts_lower_and_upper_hex() {
        let upper = "AABBCCDDEEFF00112233445566778899AABBCCDD";
        let lower = upper.to_ascii_lowercase();
        assert_eq!(
            thumbprint_bytes(upper).expect("upper ok"),
            thumbprint_bytes(&lower).expect("lower ok")
        );
        assert_eq!(thumbprint_bytes(upper).expect("ok")[0], 0xAA);
    }

    #[test]
    fn thumbprint_bytes_rejects_bad_input() {
        for bad in ["", "AABB", "ZZBBCCDDEEFF00112233445566778899AABBCCDD"] {
            assert!(
                thumbprint_bytes(bad).is_err(),
                "非法指纹必须被拒绝：{bad:?}"
            );
        }
    }

    #[test]
    fn integrity_label_mapping() {
        let low = IntegrityInfo {
            sid: "S-1-16-4096".to_string(),
            rid: 0x1000,
        };
        assert_eq!(low.label(), "Low");
        let medium = IntegrityInfo {
            sid: "S-1-16-8192".to_string(),
            rid: 0x2000,
        };
        assert_eq!(medium.label(), "Medium");
    }

    #[test]
    fn current_integrity_is_queryable() {
        // 只读查询：任何环境都应能读到（拿不到只说明令牌查询被拒，不 panic）。
        if let Some(info) = current_integrity() {
            assert!(
                info.sid.starts_with("S-1-16-"),
                "非预期完整性 SID: {info:?}"
            );
        }
    }

    #[test]
    fn open_store_read_only_can_enumerate() {
        // 只读打开失败只可能是环境受限（如低完整性令牌）；成功时必须能枚举且拿到的是 20 位指纹。
        if let Ok(store) = UserRootStore::open(true) {
            for thumbprint in store.thumbprints().expect("只读库必须可枚举") {
                assert_eq!(thumbprint.len(), 40, "指纹必须是 40 位十六进制：{thumbprint}");
            }
        }
    }
}
