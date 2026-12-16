//! 网络层：HTTP/HTTPS 代理、MITM、上游代理链、证书、系统代理、PAC。
//! 模块归属见 `docs/INTERFACES.md`（SA3：proxy 核心/app；SA4：cert/sysproxy/pac/upstream）。

pub mod app;
pub mod approute;
pub mod cert;
pub mod clientinfo;
pub mod pac;
pub mod proxy;
pub mod single_instance;
// rustls 的显式 `CryptoProvider` 与配置构建器：全 crate 的 rustls 配置都从这里构建
// （rustls 0.23.49 起 `builder()` 系列隐式依赖进程默认 provider，已 deprecated）。
pub mod tls;
pub mod sysproxy;
pub mod autostart;
pub mod whitelist;

// 对外门面：GUI（zen-gui）只依赖这几个名字，避免写死模块路径。
pub use app::App;
