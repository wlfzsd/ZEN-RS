//! 代理核心（SA3）：监听、普通 HTTP 代理请求、CONNECT/MITM、错误页、WebSocket。
//!
//! 对应 Go 侧 `internal/proxy/proxy.go`（主流程）+ `listener.go`/`websocket.go`/`errorpage.go`。
//!
//! 结构差异（有意为之）：
//! - Go 用 `http.Server` + `Hijacker`；hyper 1 没有 Hijacker，CONNECT 通过
//!   `hyper::upgrade::on` + 返回 2xx 响应完成升级（hyper 对 CONNECT 2xx 与 101 都走升级路径，
//!   见 hyper-1.13.1 `src/proto/h1/role.rs:406`、`:521`）。
//! - 过滤器、证书、上游链在这里是 **注入的 trait**（[`RequestFilter`]/[`TlsTerminator`]/[`UpstreamTunnel`]），
//!   代理核心只依赖 `zen-core` 的纯数据视图。生产实现由 `crate::app` 适配
//!   （`zen_filter::FilterEngine`、`cert::CertAuthority`、`proxy::upstream::UpstreamProxy`），
//!   测试用 `tests/*.rs` 里的替身。这样代理核心的测试不依赖 cert/zen-filter/zen-rules 的完整实现。
//!   代价：`ProxyOptions` 的字段类型来自 `docs/INTERFACES.md` 的契约但收敛为 trait 对象；
//!   契约若变，只需改 `crate::app` 的适配实现与本文件的 trait 定义两处。

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use zen_core::types::{FilterAction, ReqInfo, ResInfo};

pub mod connect;
pub mod egress;
pub(crate) mod fastfail;
pub mod errorpage;
pub(crate) mod h2_case;
pub mod latch_fallback;
pub mod local_endpoint;
pub mod mitm;
pub mod server;
pub mod websocket;

// SA4 维护的模块：本文件只保留声明，不要改动它们的实现。
pub mod reorigin;
pub mod upstream;

pub use server::{ProxyHandle, ProxyOptions};

/// TLS 终止能力（MITM 服务端密钥材料）。
///
/// 生产适配：`cert::CertAuthority`（`server_config()` / `ca_pem()`）。
/// 测试可传 `None` 给 [`ProxyOptions::ca`]，此时 CONNECT 一律走纯隧道（不做 MITM）。
pub trait TlsTerminator: Send + Sync {
    /// 供 `tokio_rustls::TlsAcceptor` 使用的服务端配置。
    ///
    /// 注：rustls 的 `ServerConfig` 不可 Clone；`mitm.rs` 会基于该配置重建一份
    /// 只协商 `http/1.1` 的副本（代理的 MITM 内层只支持 HTTP/1.1，见 mitm.rs 注释）。
    fn server_config(&self) -> Arc<rustls::ServerConfig>;

    /// CA 证书 PEM（GUI "安装证书"用）。
    fn ca_pem(&self) -> String;
}

/// 上游代理隧道。参数是目标 `(host, port)`（IPv6 传 `::1` 这种裸字面量，
/// 由实现方决定是否加方括号）。
///
/// 生产适配：`proxy::upstream::UpstreamProxy::connect_tunnel(host, port)
/// -> zen_core::Result<UpstreamStream>`（见 `crates/zen-net/src/proxy/upstream.rs:159`）。
pub trait UpstreamTunnel: Send + Sync {
    fn connect_tunnel<'a>(
        &'a self,
        target_host: &'a str,
        target_port: u16,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<BoxedStream>> + Send + 'a>>;

    /// 该目标是否必须**绕开**上游直连（默认不绕）。
    ///
    /// 与 Go `internal/proxy/upstreamchain.go:313-331` 的 `skipChain` 对应：
    /// 回环目标经远端上游必然不可达；「上游自己的地址」再走上游会自我递归。
    /// 默认实现返回 `false`（测试替身/未知实现不改变行为），生产实现
    /// [`crate::proxy::upstream::UpstreamProxy`] 覆盖它。
    fn should_bypass(&self, _target_host: &str, _target_port: u16) -> bool {
        false
    }

    /// 明文 HTTP 的 **forward** 通道：连到上游代理**本身**，由调用方按 absolute-form
    /// （`GET http://host/path HTTP/1.1`）发请求，响应原样回给客户端。
    ///
    /// 为什么需要（Go 对照）：Go 把上游写进 `http.Transport.Proxy`
    /// （`internal/proxy/upstreamchain.go:146`），明文请求由 Transport 直接以 absolute-form
    /// 发给上游，**只有 https/CONNECT 才建隧道**。Rust 侧原先一律 CONNECT，遇到"只支持
    /// forward 的上游"（对 CONNECT 回 405）就全断——实测 Rust 502 / Go 200
    /// （`docs/FEATURE_DETAIL_AUDIT.md` A13）。
    ///
    /// 返回 `Ok(None)` 表示该实现不支持 forward（SOCKS5 无此语义、测试替身），调用方
    /// 回退到 [`Self::connect_tunnel`] 的隧道语义。默认实现返回 `None`：既有实现行为不变。
    fn plain_forward<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<Option<PlainForward>>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }
}

/// 明文 HTTP forward 通道（[`UpstreamTunnel::plain_forward`] 的产物）。
pub struct PlainForward {
    /// 已连到上游代理本身的字节流：`http` 上游是明文 TCP，`https` 上游是到上游的 TLS。
    pub stream: BoxedStream,
    /// forward 请求要附加的 `Proxy-Authorization` 头值（无认证配置时为 `None`）。
    pub authorization: Option<String>,
}

/// 代理内可用的双向字节流（TCP / TLS / 上游隧道）。
pub trait TunnelStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> TunnelStream for T {}

pub type BoxedStream = Box<dyn TunnelStream>;

/// 被拦截请求的响应体（与 `zen_filter::BlockResponse` 字段一一对应）。
///
/// 不直接依赖 zen-filter：代理核心要能独立测试（见本模块头部说明）。
pub struct BlockPage {
    pub status: u16,
    pub body: Vec<u8>,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
}

/// 一次请求过滤的结果。
#[derive(Default)]
pub struct FilterDecision {
    /// 命中类别（None 表示未命中）。
    pub action: Option<FilterAction>,
    /// 命中的规则原文（GUI 日志用）。
    pub rules: Vec<String>,
    /// `$redirect` 目标（命中时直接回 302）。
    pub redirect: Option<String>,
    /// 拦截响应（Some 表示需要直接返回该响应、不再转发）。
    pub block: Option<BlockPage>,
    /// 是否改写了请求（`$header`/`$removeparam` 等）。
    pub modified: bool,
}

impl FilterDecision {
    /// 未命中任何规则的默认结果。
    pub fn none() -> Self {
        Self::default()
    }

    /// 推导命中类别：显式 `action` 优先，否则按 redirect/block/modified 推断。
    pub fn effective_action(&self) -> Option<FilterAction> {
        if self.action.is_some() {
            return self.action;
        }
        if self.block.is_some() {
            Some(FilterAction::Block)
        } else if self.redirect.is_some() {
            Some(FilterAction::Redirect)
        } else if self.modified {
            Some(FilterAction::Modify)
        } else {
            None
        }
    }
}

/// 过滤器能力（请求阶段 + 响应阶段）。
///
/// 生产适配：`zen_filter::FilterEngine`；调用方负责统计记录（见 `docs/INTERFACES.md`
/// 第 116-117 行：由 zen-net 调用方记录）。
pub trait RequestFilter: Send + Sync {
    fn handle_request(&self, req: &mut ReqInfo) -> FilterDecision;
    /// 返回本次命中的**响应级规则原文**（可能为空），供请求日志展示「规则」列。
    fn handle_response(
        &self,
        req: &ReqInfo,
        res: &mut ResInfo,
    ) -> zen_core::Result<Vec<String>>;

    /// 2026-12-13（YT 广告线）：该请求是否可能触发**响应体改写**。
    ///
    /// 代理据此决定非文档响应要不要整段缓冲（`ZEN_BODY_BUFFER_POLICY=precise` 档）：
    /// 只有返回 `true` 才为 JSON/XML 正文走缓冲路径，其余保持流式。默认 `false`，
    /// 测试替身（`PassFilter` 等）不实现也不会被静默启用。
    fn may_modify_response(&self, _req: &ReqInfo) -> bool {
        false
    }

    /// 2026-12-15 用户令：S-B5 T2/C1——该请求是否可能触发**文档导航响应**的正文/注入改动。
    ///
    /// 返回 `true` 时代理才对文档导航响应整段缓冲（交给 `handle_response` 做正文级改写与
    /// 元素隐藏/脚本注入）；`false` 时文档导航保持流式（无规则/仅头级规则不再整段缓冲）。
    /// 必须是保守上界（宁可多缓冲，不可漏注入）；默认 `true` 让测试替身/未知实现保持原有
    /// 缓冲行为，生产 `FilterAdapter` 委托给真实引擎的上界查询。
    ///
    /// `is_html`：响应 media type 是否为 `text/html`（注入只在该类文档导航发生；XHTML 等
    /// 仅当正文级网络规则可能改写时才缓冲）。
    fn may_modify_document_body(&self, _req: &ReqInfo, _is_html: bool) -> bool {
        true
    }

    /// 本地端点资产（元素隐藏 CSS / scriptlet / 扩展 CSS / css-rule / js-rule）。
    ///
    /// 默认实现返回 `None`：只有真正的过滤器引擎能提供资产；测试用的 PassFilter 等
    /// 保持零实现即可。`exemption` 由资产 URL 的 `?ex=` 参数解码（Go `exemption.QueryValue`）。
    fn asset(
        &self,
        _host: &str,
        _path: &str,
        _exemption: zen_core::exemption::Exemption,
    ) -> Option<Vec<u8>> {
        None
    }

    /// 运行时加入一条例外规则（拦截页"临时放行"用，Go
    /// `internal/filter/whitelistserver/server.go:52-68` 的 `ParseRule("@@…")`）。
    ///
    /// 默认返回错误：只有真实引擎能改规则；测试替身/PassFilter 不实现也不会静默成功。
    fn allow_rule(&self, _raw: &str) -> std::result::Result<bool, String> {
        Err("当前过滤器不支持运行时放行".to_string())
    }
}

/// `hyper::upgrade::Upgraded` → tokio 的 `AsyncRead/AsyncWrite` 适配器。
///
/// 为什么需要：hyper 1 的 `Upgraded` 只实现 hyper 自己的 `rt::Read`/`rt::Write`
/// （hyper-1.13.1 `src/upgrade.rs:168`/`:178`），而 `tokio::io::copy_bidirectional`、
/// `tokio_rustls::TlsAcceptor::accept` 要 tokio 的 IO trait。
pub(crate) struct UpgradedIo {
    inner: hyper::upgrade::Upgraded,
}

impl UpgradedIo {
    pub(crate) fn new(upgraded: hyper::upgrade::Upgraded) -> Self {
        Self { inner: upgraded }
    }
}

impl tokio::io::AsyncRead for UpgradedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // hyper 的 ReadBuf 只能基于 `&mut [u8]` 构造，而 tokio 传入的是 ReadBuf；
        // 先按 `buf.remaining()` 申请临时缓冲，读取成功后再 `put_slice` 拷回。
        let mut scratch = vec![0u8; buf.remaining()];
        let mut read_buf = hyper::rt::ReadBuf::new(&mut scratch);
        match hyper::rt::Read::poll_read(Pin::new(&mut self.inner), cx, read_buf.unfilled()) {
            std::task::Poll::Ready(Ok(())) => {
                let filled = read_buf.filled().len();
                buf.put_slice(&scratch[..filled]);
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl tokio::io::AsyncWrite for UpgradedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        hyper::rt::Write::poll_write(Pin::new(&mut self.inner), cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_flush(Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        hyper::rt::Write::poll_shutdown(Pin::new(&mut self.inner), cx)
    }
}

/// 构造空的响应体。
pub(crate) fn empty_body() -> server::RespBody {
    use http_body_util::{BodyExt, Full};
    Full::new(bytes::Bytes::new())
        .map_err(|e: std::convert::Infallible| -> server::BoxErr { match e {} })
        .boxed()
}
