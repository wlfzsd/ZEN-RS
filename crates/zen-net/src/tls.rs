//! rustls 的 `CryptoProvider` 与配置构建器（显式 provider 版）。
//!
//! ## 为什么需要这一层
//!
//! rustls 0.23.49 起，`ClientConfig::builder()` / `ServerConfig::builder()` /
//! `builder_with_protocol_versions()` / `WebPkiServerVerifier::builder()` /
//! `WebPkiClientVerifier::builder()` 全部被标记 deprecated——它们隐式使用进程级默认
//! `CryptoProvider`，而 rustls 无法在库内确认那到底是哪个后端。官方迁移路径是改用
//! `builder_with_provider(provider)` 显式传入 provider（`docs/LIB_AUDIT.md` §3.1②）。
//!
//! 本模块把"显式 provider + 默认协议版本"收敛成四个与旧 API 等价的构造函数，
//! 全仓库的 rustls 配置构建只走这里：调用点不各自拼装、也不用 `#[allow(deprecated)]`
//! 遮盖任何一处 builder 弃用警告。
//!
//! ## 为什么 provider 固定 ring（而不是 aws-lc-rs）
//!
//! TLS 指纹镜像线（`proxy::tls_mimic`）自持记录层与 TLS1.2/1.3 握手，AEAD/HKDF/HMAC/
//! ECDH 全部直接调 ring 0.17 原语；rustls 这一侧必须同后端，证书链与签名校验才与镜像层
//! 是同一套实现（`docs/LIB_AUDIT.md` §3.1③④）。换 aws-lc-rs 需要重写整条镜像线，本轮不做。
//! 代价是 `rustls::crypto::ring::default_provider()` 自 0.23.48 起被标 deprecated
//! （理由：ring 不支持后量子算法）。全仓库只在 [`RING_PROVIDER`] 一处抑制它，属既定的
//! "中期风险、本轮不迁移"决定（同 `docs/LIB_AUDIT.md` §3.1④）。

use std::sync::Arc;

use once_cell::sync::Lazy;
use rustls::crypto::CryptoProvider;
use rustls::server::ProducesTickets;
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, SupportedProtocolVersion, WantsVerifier};
use zen_core::zlog_warn;

/// 取 rustls 的 ring 后端 provider。
///
/// 单独成函数是为了让 `#[allow(deprecated)]` 只落在这一处声明上：ring 后端被上游标弃用
/// 是既定事实（缺少后量子算法），本项目按 `docs/LIB_AUDIT.md` §3.1④ 已记档为"中期风险，
/// 本轮不迁移"。换 aws-lc-rs 要重写镜像线，不在本次依赖升级范围内。
#[allow(deprecated)]
fn ring_default_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// 全进程唯一的 ring `CryptoProvider`（同一份实例，`Arc` 共享）。
static RING_PROVIDER: Lazy<Arc<CryptoProvider>> = Lazy::new(|| Arc::new(ring_default_provider()));

/// ring provider 的共享句柄，直接喂给 `builder_with_provider()`。
pub fn ring_provider() -> Arc<CryptoProvider> {
    Arc::clone(&RING_PROVIDER)
}

/// 等价于 rustls 0.23.49 之前的 `ClientConfig::builder()`：
/// ring provider + 默认协议版本（TLS1.3；开了 `tls12` 特性则含 TLS1.2）。
pub fn client_config_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .expect("ring provider 必须支持 rustls 默认协议版本")
}

/// 等价于旧 `ClientConfig::builder_with_protocol_versions(versions)`。
pub fn client_config_builder_with_versions(
    versions: &[&'static SupportedProtocolVersion],
) -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(versions)
        .expect("ring provider 必须支持调用方指定的协议版本")
}

/// 等价于 rustls 0.23.49 之前的 `ServerConfig::builder()`。
pub fn server_config_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .expect("ring provider 必须支持 rustls 默认协议版本")
}

/// 等价于旧 `ServerConfig::builder_with_protocol_versions(versions)`。
pub fn server_config_builder_with_versions(
    versions: &[&'static SupportedProtocolVersion],
) -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(versions)
        .expect("ring provider 必须支持调用方指定的协议版本")
}

/// 全进程共享的入站 TLS1.3 ticket 加密器。
///
/// 必须共享同一实例：`mitm_server_config` 每条新连接都会重建 `ServerConfig`，若每次新建
/// ticketer，浏览器拿到的上一张 ticket 在新配置里无法解密，恢复握手永远失败。
static TLS13_TICKETER: Lazy<Option<Arc<dyn ProducesTickets>>> = Lazy::new(|| {
    match rustls::crypto::ring::Ticketer::new() {
        Ok(t) => Some(t),
        Err(e) => {
            zlog_warn!("TLS1.3 入站 ticket 加密器初始化失败，入站将不发 ticket: {e}");
            None
        }
    }
});

/// 给入站 `ServerConfig` 装上共享 ticket 加密器：每条入站连接与源站一样发 2 张
/// TLS1.3 NewSessionTicket，这样 Chrome 恢复连接时会在末尾带 pre_shared_key(0x29)，
/// 与出站镜像的真实 Chrome 恢复握手结构一致（出站缓存见 `proxy::tls_mimic`）。
pub fn apply_inbound_tls13_tickets(config: &mut ServerConfig) {
    match TLS13_TICKETER.as_ref() {
        Some(ticketer) => {
            config.ticketer = Arc::clone(ticketer);
            config.send_tls13_tickets = 2;
        }
        None => {
            config.send_tls13_tickets = 0;
        }
    }
}
