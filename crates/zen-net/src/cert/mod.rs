//! CA 与叶证书（SA4 实施）：自签 CA、按域名签发、内存 LRU、PEM 导出、Windows 信任库安装。
//!
//! 对应 Go 侧：
//! - `internal/certgen/{certgen.go,get.go,lru.go}`：叶证书签发与 LRU 缓存；
//! - `internal/certstore/diskcertstore.go`：CA 生成/落盘（`<data>/Certs/rootCA*.pem`）；
//! - `internal/certstore/truststore_windows.go`：Windows 用户 Root 信任库安装。
//!
//! 与 Go 的差异（均已在下游实现处注明）：
//! - 密钥算法：Go 的 CA 用 RSA-3072、叶证书用 ECDSA P-256；Rust 侧 `rustls` 的 ring
//!   后端只能**生成** ECDSA（RSA 生成需额外 `rsa` crate，未在依赖清单内），因此 CA 与
//!   叶证书统一用 ECDSA P-256（SHA-256）。Windows 10+/Chrome/Firefox/Edge 均原生支持。
//! - CA 目录：Go 在 `<dataDir>/Certs`；Rust 侧 2026-12-11 起固定为**全机共享**的
//!   `%LocalAppData%\Zen\ca`（`zen_core::paths::ca_dir()`，可用 `--ca-dir` 覆盖），
//!   **不随数据目录/配置目录变化**；文件名沿用 `rootCA.pem` / `rootCA-key.pem`。
//! - Go 与 Rust 的 CA 各自独立：Go 用 RSA-3072、Rust 用 ECDSA P-256，ring 无法用
//!   RSA 私钥签发，技术上不能共用同一张 CA。

mod ca;
mod install;
mod winstore;

pub use ca::{
    CacheStats, CertAuthority, CA_CERT_FILENAME, CA_COMMON_NAME, CA_KEY_FILENAME, CA_ORGANIZATION,
    LEAF_CACHE_CAPACITY, LEAF_RENEW_BEFORE_SECS, LEAF_TTL_SECS,
};
pub use install::{
    ca_installed, certutil_addstore_command, certutil_delstore_command, certutil_list_command,
    cert_backend, cert_backend_name, install_ca_windows, uninstall_ca_detail, uninstall_ca_windows,
    CertBackend, UninstallOutcome, CA_DER_FILENAME,
};
pub use winstore::{current_integrity, user_root_thumbprints, IntegrityInfo};
pub use ca::{prepare_shared_ca_dir, sha256_hex};
