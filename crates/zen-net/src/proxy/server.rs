//! 代理监听与请求处理（SA3）。
//!
//! 对应 Go `internal/proxy/proxy.go` 的 `ServeHTTP` / `proxyHTTP` / `proxyConnect` / `tunnel`
//! 与 `writeResp` / `writeUpstreamError`。与 Go 的结构差异见 `mod.rs` 头部；
//! 本节额外有三处移植上的取舍（都写在对应代码旁）：
//! 1) 出站请求按"一请求一连接"发送（Go 用 `http.Transport` 连接池）；
//! 2) 小响应整体缓冲后交过滤器（`handle_response` 需要 body 才能做 `$jsonprune` 等），
//!    大响应/未知长度流式转发、只做头级过滤；
//! 3) CONNECT 的 2xx 升级依赖 hyper 的 CONNECT 特判（`src/proto/h1/role.rs:406`）。

use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{
    ACCEPT, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, REFERER, TE, TRAILER,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as _, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use url::Url;
use zen_core::error::{ErrorKind, ZenError};
use zen_core::stats::Stats;
use zen_core::types::{
    ClientInfo, FilterAction, ReqInfo, RequestLogEntry, RequestType, ResInfo, Scheme,
};
use zen_core::{zlog_debug, zlog_info, zlog_warn};

use super::connect;
use super::egress;
use super::errorpage::{self, ErrorPage};
use super::h2_case;
use super::latch_fallback;
use super::local_endpoint;
use super::mitm;
use super::websocket;
use super::{
    empty_body, BlockPage, BoxedStream, FilterDecision, PlainForward, RequestFilter,
    TlsTerminator, UpstreamTunnel, UpgradedIo,
};
use crate::approute::AppDecision;
use crate::clientinfo::ClientCache;

// 镜像 ClientHello 的自持 TLS 客户端（`tls_mimic.rs`，对齐 Go
// `internal/proxy/uptls.go`）。用 `#[path]` 在这里声明、不写进 `proxy/mod.rs`：
// `mod.rs` 同时被"上游纯转发"那条改造写入，共用同一文件会互相覆盖；两条改造合并时
// 把这三行换成 `mod.rs` 里的一行 `pub(crate) mod tls_mimic;` 即可。
#[path = "tls_mimic.rs"]
pub(crate) mod tls_mimic;

// h2 出站最小实现（P1）：镜像 TLS 之后按源站协商出的 ALPN 说 HTTP/2。
// 同样用 `#[path]` 在这里声明，不动被另一路改造占用的 `proxy/mod.rs`。
#[path = "h2_egress.rs"]
pub mod h2_egress;

// P2：入站 h2 的帧级头顺序观察（FIFO 旁路，出站时经 `HeaderOrder` 扩展注入）。
#[path = "h2_style.rs"]
pub mod h2_style;

// 2026-12-11 出站连接池（owner: `sa-net-pool`）：h1 空闲连接复用 + h2 多路复用。
// 同样用 `#[path]` 在这里声明，不动被另一路改造占用的 `proxy/mod.rs`。
#[path = "pool.rs"]
pub(crate) mod pool;

// 2026-12-15 用户令（S-B1.0 入站 h1 原始头捕获）：在 hyper 解析之前按连接旁路抓一份
// 原始请求头字节（大小写/顺序/重复行都在里面）；本批只记录并挂到请求扩展，不改出站
// 字节（写侧原样发送见 S-B1.1）。同样用 `#[path]` 在这里声明，不动被另一路改造占用的
// `proxy/mod.rs`。
#[path = "raw_head.rs"]
pub mod raw_head;

/// 2026-12-15 用户令（S-B3 首发预检）：预检成功留下的源站 TLS 流 → 本连接首个真实
/// 请求复用（不浪费这条预检握手）。
///
/// 为什么用 task_local：与 `tls_mimic::with_spec` / `h2_egress::with_prefs` 同一条约束
/// ——hyper 的 h2 服务端把每个流的 service future 另起 tokio 任务
/// （hyper-1.13.1/src/proto/h2/server.rs:319），作用域必须套在 service future 上才在
/// h1/h2 两条路径都生效。
pub(crate) mod alpn_reuse {
    use std::cell::RefCell;

    use super::tls_mimic::MirrorStream;
    use super::BoxedStream;

    tokio::task_local! {
        static PRECONNECTED: RefCell<Option<PreconnectedOrigin>>;
    }

    /// 预检握手成功留下的源站 TLS 流（含目标，取用时按 host/port 核对）。
    pub(crate) struct PreconnectedOrigin {
        pub(crate) host: String,
        pub(crate) port: u16,
        pub(crate) stream: MirrorStream<BoxedStream>,
    }

    /// 在 `fut` 执行期间挂上预检流作用域。
    pub(crate) async fn with_preconnected<F: std::future::Future>(
        pre: Option<PreconnectedOrigin>,
        fut: F,
    ) -> F::Output {
        PRECONNECTED.scope(RefCell::new(pre), fut).await
    }

    /// 取走与 `host:port` 匹配的预检流（只能被消费一次；不匹配/已被取走返回 None）。
    pub(crate) fn take_for(host: &str, port: u16) -> Option<MirrorStream<BoxedStream>> {
        PRECONNECTED
            .try_with(|slot| {
                let mut slot = slot.borrow_mut();
                match slot.as_ref() {
                    Some(pre) if pre.host.eq_ignore_ascii_case(host) && pre.port == port => {
                        slot.take().map(|pre| pre.stream)
                    }
                    _ => None,
                }
            })
            .ok()
            .flatten()
    }
}

/// 出站 TLS 流的两种形态：镜像 ClientHello 的自持实现，或 rustls 默认实现。
///
/// 为什么用枚举而不是 `Box<dyn ...>`：两个调用点（`server.rs:1055` 与
/// `websocket.rs:108`）已经把 `tls_connect` 的返回值 `Box::new(..)` 成 `BoxedStream`，
/// 返回一个具体类型可以让调用点零改动；而 `tokio_rustls::client::TlsStream` 与
/// `tls_mimic::MirrorStream` 是两个不同的泛型类型，只能靠枚举统一。
/// 内层都装箱，保证 `Send`（`Box<dyn TunnelStream>` 本身满足）。
pub(crate) enum OutboundTls {
    Rustls(Box<tokio_rustls::client::TlsStream<BoxedStream>>),
    Mirror(Box<tls_mimic::MirrorStream<BoxedStream>>),
}

impl tokio::io::AsyncRead for OutboundTls {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Self::Mirror(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for OutboundTls {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Rustls(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Self::Mirror(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Self::Mirror(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Self::Mirror(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// 代理内部使用的箱式错误（hyper 服务/客户端都要求 `Into<Box<dyn Error + Send + Sync>>`）。
pub(crate) type BoxErr = Box<dyn std::error::Error + Send + Sync>;

/// CONNECT 解密判定（三态）：解密 / 纯隧道 / 拒绝解密。
///
/// `Rejected` 用于熔断：同 host 在窗口内 MITM 失败次数过多时回 502 错误页，
/// **不得退化为纯隧道**——纯隧道会让该站过滤失效、客户端看到源站证书。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MitmDecision {
    Mitm,
    Tunnel,
    Rejected,
}

/// 代理回给客户端的响应体（流式或已缓冲，统一成 `BoxBody` 便于动态选择）。
pub(crate) type RespBody = BoxBody<Bytes, BoxErr>;

type ZResult<T> = zen_core::error::Result<T>;
type StdResult<T, E = BoxErr> = std::result::Result<T, E>;

/// 需要整体缓冲的响应体上限（字节）。
///
/// 为什么要缓冲：`FilterEngine::handle_response` 的签名是 `(&ReqInfo, &mut ResInfo)`，
/// 其中 `ResInfo::body` 已经是字节数组（`docs/INTERFACES.md:113`）——过滤器要改正文
/// （`$jsonprune`/`$removeparam` 响应侧等）就必须先拿到完整正文。Go 侧 `writeResp`
/// （`internal/proxy/proxy.go:495-517`）对流式响应（`Content-Length: -1`）直接边读边写、
/// 只对 headers 做处理，因此这里对超大/未知长度响应保留流式路径。
///
/// 防御: 8 MiB 上限是内存占用与"能过滤正文"的折中 | 依据: `docs/INTERFACES.md:108-113`
/// （`handle_response(&ReqInfo,&mut ResInfo)->Result<()>`，body 在 ResInfo 里）与 Go
/// `internal/proxy/proxy.go:495-517` 的流式分支 | 移除: 过滤器接口改为流式
/// （例如 `handle_response_stream(&mut ResBody)`）之后。
pub(crate) const MAX_BUFFERED_RESPONSE: usize = 8 * 1024 * 1024;

/// 代理各阶段超时（全部对齐 Go 侧常量）。
///
/// 为什么要有一张表：Go 的各档超时是**内建**在 `http.Transport` / `http.Server` 里的
/// （`internal/proxy/proxy.go:24-28,128,398`、`internal/proxy/upstreamchain.go:48`），
/// Rust 的 hyper/tokio 默认**永不超时**。少了它们，一个黑洞 IP 就能把连接、
/// 一次卡的源站响应就能把请求永久挂住（实测：慢速滴入 35s 仍未收口）。
/// 这里把 Go 的数值逐条搬过来，测试可传更小的值加速。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// 出站 TCP 连接超时（Go `dialTimeout = 60s`，proxy.go:24）。
    pub dial: std::time::Duration,
    /// 出站 TLS 握手超时（Go `tlsHandshakeTimeout = 20s`，proxy.go:26）。
    pub tls_handshake: std::time::Duration,
    /// 等源站响应头超时（Go `responseHeaderTimeout = 3min`，proxy.go:27；
    /// 经上游链路时用 `chainedResponseHeaderTimeout = 30s`，upstreamchain.go:62）。
    pub response_header: std::time::Duration,
    /// 入站（客户端）请求头读取超时（Go `ReadHeaderTimeout = 10s`，proxy.go:128）。
    pub inbound_header: std::time::Duration,
    /// MITM 内层（解密后的客户端）请求头读取超时（Go proxy.go:398 用 20s）。
    pub inbound_header_mitm: std::time::Duration,
    /// 上游 CONNECT/SOCKS 握手超时（Go `connectHandshakeTimeout = 30s`，upstreamchain.go:48）。
    pub upstream_connect: std::time::Duration,
    /// 2026-12-15 用户令（S-B3 首发预检）：MITM 入站首探源站 ALPN 的握手超时；
    /// `None`＝关闭预检（库/测试默认关，行为与改动前一致；生产由 `app.rs` 默认开启
    /// 500ms，可用 `ZEN_ALPN_PREFLIGHT_TIMEOUT_MS` 配；不做夹紧，规则30）。
    pub alpn_preflight: Option<std::time::Duration>,
}

impl Default for Timeouts {
    fn default() -> Self {
        use std::time::Duration;
        Self {
            dial: Duration::from_secs(60),
            tls_handshake: Duration::from_secs(20),
            response_header: Duration::from_secs(180),
            inbound_header: Duration::from_secs(10),
            inbound_header_mitm: Duration::from_secs(20),
            upstream_connect: Duration::from_secs(30),
            alpn_preflight: None,
        }
    }
}

/// hop-by-hop 头（与 Go `internal/proxy/proxy.go:701-711` 的 `hopHeaders` 一致）。
///
/// 注意 `proxy-authenticate` 也在其中（Go `proxy.go:705`）：它被删掉后 407 的认证语义
/// 就丢了，所以 `finalize_response` 对上游 407 先备份、删完再放回（见 `relay_proxy_auth`）。
pub(crate) const HOP_HEADERS: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// 代理启动参数。
///
/// 与 `docs/INTERFACES.md:155` 的契约字段一一对应，但把 `ca`/`upstream`/`filter`
/// 收敛成 trait 对象以便代理核心独立测试（见 `proxy/mod.rs` 头部说明）。
pub struct ProxyOptions {
    /// 监听端口；`0` 表示由系统分配（真实端口用 [`ProxyHandle::port`] 读回）。
    pub port: u16,
    /// 不做 MITM/不解密的主机列表（CONNECT 直接纯隧道）。
    pub ignored_hosts: Vec<String>,
    /// 证书能力；`None` 时所有 CONNECT 都走纯隧道（测试/未装 CA 场景）。
    pub ca: Option<Arc<dyn TlsTerminator>>,
    /// 上游代理；`None` 表示直连。
    pub upstream: Option<Arc<dyn UpstreamTunnel>>,
    /// 各阶段超时（缺省对齐 Go 常量；测试传小值以缩短用例时间）。
    pub timeouts: Timeouts,
    /// 规则引擎（请求 + 响应过滤）。
    pub filter: Arc<dyn RequestFilter>,
    /// 统计计数与请求日志。
    pub stats: Arc<Stats>,
    /// 按应用分流（`routing.apps`，见 `crate::approute`）。
    ///
    /// `None`＝不启用：accept 后不做任何进程查询，行为与本字段引入前完全一致
    /// （GUI 未配置 `routing.apps` 或配置为空时都是 `None`，零开销）。
    pub app_routing: Option<Arc<crate::approute::AppRouting>>,
}

/// 运行中的代理句柄。
pub struct ProxyHandle {
    actual_port: u16,
    shutdown_tx: watch::Sender<bool>,
    /// 运行期共享状态（测试用实例级开关：严格禁止降级）。
    ctx: Arc<ProxyCtx>,
    /// accept 循环的 JoinHandle。`shutdown` 要等它真正退出，否则监听 socket 仍被占用
    /// （同一端口立刻重启会 `Address in use`，也是 C-04 的根因）。
    accept_task: tokio::task::JoinHandle<()>,
}

impl ProxyHandle {
    /// 启动代理：绑定 `127.0.0.1:port`（与 Go 侧 `proxy.go:130` 一致，避免把 MITM 代理暴露到局域网）并在后台任务里 accept。
    ///
    /// 必须在 tokio 运行时内调用。
    pub async fn start(opts: ProxyOptions) -> ZResult<Self> {
        // rustls 的进程级默认 crypto provider 只需安装一次；证书模块（SA4）也依赖它。
        // provider 实例统一来自 `crate::tls`（ring 后端被 rustls 标 deprecated 的唯一抑制点
        // 在那里）；workspace 只启用 ring 一个 provider，安装默认 provider 是幂等的兼容动作。
        let _ = crate::tls::ring_provider().as_ref().clone().install_default();

        let bind_port = opts.port;
        let listener = TcpListener::bind(("127.0.0.1", bind_port)).await.map_err(|e| {
            ZenError::with_source(
                ErrorKind::Network,
                format!("代理监听 127.0.0.1:{bind_port} 失败"),
                e,
            )
        })?;
        let actual_port = listener
            .local_addr()
            .map_err(|e| ZenError::with_source(ErrorKind::Network, "读取代理监听端口失败", e))?
            .port();

        let ctx = Arc::new(ProxyCtx::new(opts, actual_port));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let accept_ctx = ctx.clone();
        let accept_task = tokio::spawn(async move {
            accept_loop(listener, accept_ctx, shutdown_rx).await;
        });

        zlog_info!(
            "代理已监听 127.0.0.1:{actual_port}（配置端口={bind_port}，0=系统分配）"
        );
        Ok(Self {
            actual_port,
            shutdown_tx,
            ctx,
            accept_task,
        })
    }

    /// 真实监听端口（`port=0` 时是系统分配的端口）。
    pub fn port(&self) -> u16 {
        self.actual_port
    }

    /// 实例级覆写 `egress_strict_no_downgrade`（测试用；生产由 `app` 在启动前写进程级默认）。
    pub fn set_egress_strict_no_downgrade(&self, on: bool) {
        self.ctx
            .strict_no_downgrade
            .store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// 优雅关闭：通知 accept 循环退出并等待其释放监听 socket。
    ///
    /// 已经建立的连接不强制中断（它们会随客户端/源站的一方关闭而结束）——
    /// 这是与 Go `http.Server.Shutdown`（会等活动连接结束）的有意差异：
    /// GUI 的"停止代理"必须立即返回，而不是被长连接（SSE/WebSocket）卡住。
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        // 等 accept 任务真的结束（它退出时会 drop(listener)）——不能只 yield：
        // yield 只保证本任务让出一次，不保证 accept 循环已经跑完 select 分支。
        // 超时兜底：accept 循环里若有阻塞分支，也不该让"停止代理"永久卡住。
        let Self {
            shutdown_tx: _,
            accept_task,
            ..
        } = self;
        match tokio::time::timeout(std::time::Duration::from_secs(2), accept_task).await {
            Ok(Ok(())) => {}
            Ok(Err(join_err)) => {
                zlog_warn!("accept 循环异常结束：{join_err}");
            }
            Err(_) => {
                zlog_warn!("accept 循环 2 秒内未退出：监听 socket 可能仍被占用");
            }
        }
    }
}

/// 代理运行期共享状态。
pub(crate) struct ProxyCtx {
    pub(crate) opts: ProxyOptions,
    /// 本代理的监听端口。按应用分流要在系统 TCP 表里按「服务端口」匹配四元组，
    /// 所以必须记住真实端口（`port=0` 时是系统分配的）。
    pub(crate) listen_port: u16,
    /// 客户端进程信息缓存（请求详情面板用；pid 键、TTL 60 秒、上限 512 条）。
    pub(crate) client_cache: Arc<ClientCache>,
    /// HTTPS 出站用的 rustls 客户端配置（懒加载，根证书取系统信任库）。
    tls_client: OnceLock<Arc<rustls::ClientConfig>>,
    /// 运行期"透明"主机列表：MITM 建 TLS 失败的 host 之后不再 MITM。
    /// 对应 Go `Proxy.transparentHosts`（`internal/proxy/proxy.go:520-540`），但这里是
    /// **带错误分型 + 退避 TTL 的租约**（`latch_fallback.rs`）：瞬时错误单次不降级、
    /// 到期自动重试 MITM、成功即清除——修复"一次失败即永久 fail-open"。
    transparent: latch_fallback::TransparentLatch,
    /// `proxy.egressStrictNoDowngrade` 的本实例生效值（初始取自进程级配置）。
    strict_no_downgrade: std::sync::atomic::AtomicBool,
    /// 2026-12-15 用户令（S-B3 首发预检）：按「域名:端口」的内存 ALPN 结论缓存 +
    /// singleflight 合流（纯内存、不落盘；实例级，随 ProxyCtx 生命周期）。
    pub(crate) alpn_cache: Arc<mitm::AlpnCache>,
}

impl ProxyCtx {
    fn new(opts: ProxyOptions, listen_port: u16) -> Self {
        Self {
            opts,
            listen_port,
            client_cache: Arc::new(ClientCache::new()),
            tls_client: OnceLock::new(),
            transparent: latch_fallback::TransparentLatch::default(),
            strict_no_downgrade: std::sync::atomic::AtomicBool::new(
                h2_egress::process_strict_no_downgrade(),
            ),
            alpn_cache: Arc::new(mitm::AlpnCache::new()),
        }
    }

    /// 本连接发起方的进程信息（请求详情面板显示「进程名 / PID / 路径」）。
    ///
    /// 每条连接查一次系统 TCP 表（`GetExtendedTcpTable` 是同步阻塞调用，放进
    /// `spawn_blocking`，与 [`Self::app_decision`] 同一处理方式）；结果按 pid 在
    /// [`ClientCache`] 里缓存 60 秒，同一进程的多条连接只有第一条真正查表。
    /// 拿不到进程时返回 [`ClientInfo::unknown`]，GUI 显示固定文案（不空白）。
    pub(crate) async fn client_info(&self, peer: std::net::SocketAddr) -> ClientInfo {
        let cache = self.client_cache.clone();
        let listen_port = self.listen_port;
        let info = match tokio::task::spawn_blocking(move || {
            cache.resolve_connection(listen_port, peer)
        })
        .await
        {
            Ok(Some(info)) => info,
            Ok(None) => ClientInfo::unknown(),
            Err(e) => {
                // 防御: 查询任务是纯 syscall，正常不会 panic；真出事也不能让连接失败。
                //   依据: 同 `app_decision` 对 JoinError 的处理（不能把连接路径打断），
                //   移除: spawn_blocking 的 JoinError 在代理生命周期内不可能出现时。
                zlog_warn!("客户端进程识别任务异常结束（{e}），本次按未知处理");
                ClientInfo::unknown()
            }
        };
        // 日志锚点（验收脚本按 `pid=... name=...` 抓）：DEBUG 级，默认 INFO 不写盘。
        zlog_debug!(
            "客户端进程识别：peer={peer} pid={} name={} path={}",
            info.pid,
            info.name,
            info.path
        );
        info
    }

    /// 按应用分流：对一条入站连接做决定。
    ///
    /// 未配置 `routing.apps` 时直接返回 `Proxy`（不查系统 TCP 表）。
    /// `GetExtendedTcpTable`/`OpenProcess` 是同步阻塞调用（Go 版同样是同步的，
    /// 见 `internal/process/net_windows.go:12-40`），放进 `spawn_blocking`，
    /// 避免一条慢查询占住 tokio 的 worker 线程。
    pub(crate) async fn app_decision(&self, peer: std::net::SocketAddr) -> AppDecision {
        let Some(routing) = self.opts.app_routing.clone() else {
            return AppDecision::Proxy;
        };
        if !routing.is_active() {
            return AppDecision::Proxy;
        }
        let listen_port = self.listen_port;
        match tokio::task::spawn_blocking(move || routing.decide_for_connection(listen_port, peer))
            .await
        {
            Ok(decision) => decision,
            Err(e) => {
                // 防御: 查询任务是纯 syscall，正常不会 panic；真出事也不能让连接失败，
                //   依据: 本任务书③「拿不到 PID 时按默认放行并落日志」，与
                //   `zen-desktop/internal/sysproxy/manager.go:126-132` 失败只记日志同向，
                //   移除: spawn_blocking 的 JoinError 在代理生命周期内不可能出现时。
                zlog_warn!("按应用分流：进程查询任务异常结束（{e}），按默认放行（proxy）");
                AppDecision::Proxy
            }
        }
    }

    /// CONNECT 的三态判定：解密 / 纯隧道 / 拒绝（失败过多时回 502）。
    ///
    /// 顺序与 Go `proxyConnect` 一致：无证书能力/忽略列表/IP 字面量/运行期透明列表。
    /// 运行期透明列表是**带 TTL 的租约**：只有命中未过期窗口才跳过 MITM，窗口到期自动
    /// 重试（见 `latch_fallback.rs`）。失败次数达熔断上限时返回 [`MitmDecision::Rejected`]，
    /// 由调用方回 502 错误页——**绝不静默降级为纯隧道**（那等于该站过滤失效且客户端
    /// 会看到源站证书，正是本次要修掉的 fail-open 形态）。
    pub(crate) fn mitm_decision(&self, host: &str) -> MitmDecision {
        if self.opts.ca.is_none() {
            return MitmDecision::Tunnel;
        }
        if connect::is_ip_literal(host) {
            // Go 侧对 IP 目标一律不 MITM（证书 CN 校验没有意义），见 proxy.go:324。
            return MitmDecision::Tunnel;
        }
        if connect::is_ignored_host(host, &self.opts.ignored_hosts) {
            return MitmDecision::Tunnel;
        }
        // 子域也算透明：Go 修复版用 `HasSuffix("."+host)` 判定（`proxy.go:735-748`）。
        match self.transparent.gate(&host_key(host), host) {
            latch_fallback::MitmGate::Allow => MitmDecision::Mitm,
            latch_fallback::MitmGate::Skip => MitmDecision::Tunnel,
            latch_fallback::MitmGate::Reject => MitmDecision::Rejected,
        }
    }

    /// 记录一次 MITM 失败：按错误分型决定是否临时降级（带退避 TTL）。
    ///
    /// `transient=true`＝瞬时传输错误（连接重置/提前 EOF/超时）：同 host 60s 内第 2 次
    /// 失败才降级；`transient=false`＝确定性失败（源站明确拒绝镜像/证书固定）：立即降级。
    /// 对应 Go 修复版 `addTransparentHost`（`proxy.go:750-785`）。
    pub(crate) fn latch_transparent(&self, host: &str, reason: &str, transient: bool) {
        // 对齐 Go `proxy.go:364-376` 的 `!isLocal` 守卫：本地端点由 Zen 自己应答，
        // 客户端握手失败与"该站不可镜像"无关，不能污染透明列表（`proxy_test.go:230`
        // `TestLocalEndpointTLSFailureDoesNotDisableMITM` 的同一语义）。
        if local_endpoint::is_local_endpoint_host(host) {
            return;
        }
        let _ = self
            .transparent
            .record_failure(&host_key(host), host, reason, !transient);
    }

    /// MITM 转发成功后清除该 host 的透明租约（对齐 Go 修复版 `clearLatch`）。
    pub(crate) fn clear_transparent(&self, host: &str) {
        self.transparent.clear(&host_key(host));
    }

    /// 直连或经上游代理建立到 `host:port` 的字节流。
    pub(crate) async fn dial_target(&self, host: &str, port: u16) -> StdResult<BoxedStream> {
        // 与 Go `upstreamchain.go:313-331` 的 `skipChain` 一致：回环目标经远端上游必然
        // 不可达，而「上游自己的地址」再走上游会自我递归——这两类必须直连。
        if let Some(upstream) = &self.opts.upstream {
            if !upstream.should_bypass(host, port) {
                let timeout = self.opts.timeouts.upstream_connect;
                let started = std::time::Instant::now();
                return match tokio::time::timeout(timeout, upstream.connect_tunnel(host, port)).await
                {
                    Ok(Ok(stream)) => {
                        // 诊断旁路（默认关）：上游隧道（含到上游的 DNS/TCP/TLS/CONNECT）耗时。
                        if egress::timing_enabled() {
                            zlog_info!(
                                "egress_timing stage=upstream host={host} port={port} ms={}",
                                started.elapsed().as_millis()
                            );
                        }
                        Ok(stream)
                    }
                    Ok(Err(e)) => Err(Box::new(ZenError::with_source(
                        ErrorKind::Network,
                        format!("经上游代理连接 {host}:{port} 失败"),
                        e,
                    )) as BoxErr),
                    Err(_) => Err(boxed_err(format!(
                        "经上游代理连接 {host}:{port} 超时（{}s）",
                        timeout.as_secs()
                    ))),
                };
            }
            zlog_debug!("目标 {host}:{port} 属于 skipChain（回环/上游自身），改为直连");
        }
        let dial_host = connect::host_for_dial(host);
        // 缺陷1（2026-12-10）：DNS 解析与 TCP 连接分成两步，各自在产生处打阶段标签。
        // 旧实现把 `TcpStream::connect((host, port))` 的错误原样上抛，DNS 解析失败会一路
        // 被误报成"镜像 TLS 握手失败"（证据：`docs/REALWEB_TEST.md` E3/8.4）。
        let timeout = self.opts.timeouts.dial;
        let dns_started = std::time::Instant::now();
        let addrs =
            match tokio::time::timeout(timeout, egress::resolve_host(dial_host, port, host)).await {
                Ok(result) => result?,
                Err(_) => return Err(Box::new(egress::dns_timeout(host, port, timeout))),
            };
        let dns_ms = dns_started.elapsed().as_millis();
        let tcp_started = std::time::Instant::now();
        let stream = egress::tcp_connect_addrs(&addrs, host, port, timeout).await?;
        // 诊断旁路（默认关）：见 `server.rs::tls_connect` 同段说明。
        if egress::timing_enabled() {
            zlog_info!(
                "egress_timing stage=dial host={host} port={port} via=chain-fallback dns_ms={dns_ms} tcp_ms={}",
                tcp_started.elapsed().as_millis()
            );
        }
        Ok(Box::new(stream))
    }

    /// 明文 HTTP 的 forward 通道（Go `internal/proxy/upstreamchain.go:146` 的
    /// `http.Transport.Proxy` 语义：请求以 absolute-form 直接发给上游，不建隧道）。
    ///
    /// 返回 `Ok(None)` ＝ 本次请求不走 forward，调用方回退既有路径（直连或 CONNECT 隧道）：
    /// 未配置上游 / 目标属于 skipChain（回环、上游自身）/ 上游没有 forward 能力
    /// （SOCKS5、测试替身）。
    pub(crate) async fn plain_forward(
        &self,
        host: &str,
        port: u16,
    ) -> StdResult<Option<PlainForward>> {
        let Some(upstream) = &self.opts.upstream else {
            return Ok(None);
        };
        if upstream.should_bypass(host, port) {
            // 与 `dial_target` 的 skipChain 保持一致：回环目标直连，不上送上游。
            return Ok(None);
        }
        let timeout = self.opts.timeouts.upstream_connect;
        match tokio::time::timeout(timeout, upstream.plain_forward()).await {
            Ok(Ok(forward)) => Ok(forward),
            Ok(Err(e)) => Err(Box::new(ZenError::with_source(
                ErrorKind::Network,
                format!("经上游代理转发 {host}:{port} 失败"),
                e,
            )) as BoxErr),
            Err(_) => Err(boxed_err(format!(
                "经上游代理转发 {host}:{port} 超时（{}s）",
                timeout.as_secs()
            ))),
        }
    }

    /// 直连模式（按应用分流 `direct`）建立到 `host:port` 的字节流。
    ///
    /// 与 [`Self::dial_target`] 的唯一差异：**绝不**走上游链——被标为 direct 的应用
    /// 必须完全绕过 Zen 的过滤与上游，否则"直连"名不副实（Go 侧 direct 的应用连
    /// 代理端口都不该被使用，这里兼容"客户端仍把流量送来"的场景）。
    pub(crate) async fn dial_direct(&self, host: &str, port: u16) -> StdResult<BoxedStream> {
        let dial_host = connect::host_for_dial(host);
        let timeout = self.opts.timeouts.dial;
        let dns_started = std::time::Instant::now();
        let addrs =
            match tokio::time::timeout(timeout, egress::resolve_host(dial_host, port, host)).await {
                Ok(result) => result?,
                Err(_) => return Err(Box::new(egress::dns_timeout(host, port, timeout))),
            };
        let dns_ms = dns_started.elapsed().as_millis();
        let tcp_started = std::time::Instant::now();
        let stream = egress::tcp_connect_addrs(&addrs, host, port, timeout).await?;
        // 诊断旁路（默认关）：见 `server.rs::tls_connect` 同段说明。
        if egress::timing_enabled() {
            zlog_info!(
                "egress_timing stage=dial host={host} port={port} via=direct-app dns_ms={dns_ms} tcp_ms={}",
                tcp_started.elapsed().as_millis()
            );
        }
        Ok(Box::new(stream))
    }

    /// 在已建立的字节流上做 TLS 客户端握手（SNI/hostname 校验用 `host`）。
    pub(crate) async fn tls_connect(
        &self,
        stream: BoxedStream,
        host: &str,
        port: u16,
    ) -> StdResult<OutboundTls> {
        let started = std::time::Instant::now();
        let timeout = self.opts.timeouts.tls_handshake;
        let outbound = self.tls_connect_with_timeout(stream, host, port, timeout).await;
        // 诊断旁路（默认关）：代理日志原本没有 TLS 阶段耗时，"慢在哪一段"无法从外部测量。
        // 只多一次 env 判定，不改变任何时序与结果。
        if egress::timing_enabled() {
            let alpn = match &outbound {
                Ok(OutboundTls::Mirror(s)) => s
                    .alpn_protocol()
                    .map(|p| String::from_utf8_lossy(p).into_owned()),
                Ok(OutboundTls::Rustls(_)) => None,
                Err(_) => None,
            };
            zlog_info!(
                "egress_timing stage=tls host={host} ms={} ok={} mirror={} alpn={:?}",
                started.elapsed().as_millis(),
                outbound.is_ok(),
                tls_mimic::current_spec().is_some(),
                alpn
            );
        }
        outbound
    }

    /// 同 [`Self::tls_connect`]，但握手超时由调用方给定。
    ///
    /// 唯一调用方是 [`Self::tls_retry`]：重试只允许吃"总预算减掉首次已用"的剩余值，
    /// 不许再新开一份完整 `tls_handshake`（否则 20s 超时会让单个请求拖到 40s）。
    pub(crate) async fn tls_connect_with_timeout(
        &self,
        stream: BoxedStream,
        host: &str,
        port: u16,
        timeout: std::time::Duration,
    ) -> StdResult<OutboundTls> {
        // 对齐 Go `uptls.go:258-267 dialUpstreamMimicTLS`：入站 ClientHello 抓到指纹时
        // **重放同一份 ClientHello** 去连源站；抓不到（或裁剪后为空）才回落 rustls 默认。
        // 本函数只做**一次**握手（保持 Go 的单次语义）；失败后的 1 次有界重试在
        // [`Self::tls_retry`] 里（由调用方 `forward` / `websocket` 触发）。
        if let Some(spec) = tls_mimic::current_spec() {
            // lead 裁决（2026-12-12）：出站 ALPN **按入站原样透传**（改齐 Go）——
            // 入站带什么列表就发什么列表；入站没有 ALPN 时出站也不带扩展。
            // 依据: gosrc reoriginate.go:390（h2 腿 keepH2=true 原样）、uptls.go:129-131
            //       ＋`:224-249`（h1 腿剔 h2，剔空则无 ALPN 扩展）。
            let inbound_alpn = spec.alpn().to_vec();
            let offer: Vec<&[u8]> = inbound_alpn.iter().map(|p| p.as_slice()).collect();
            let spec = tls_mimic::MirrorSpec::spec_with_alpn(&spec, &offer);
            zlog_debug!(
                "出站 TLS 使用镜像 ClientHello：JA3={} 扩展={} 套件={} alpn={:?}",
                spec.ja3_string(true),
                spec.extensions().len(),
                spec.cipher_suites().len(),
                offer
            );
            match tokio::time::timeout(timeout, tls_mimic::connect(stream, &spec, host, port)).await {
                Ok(Ok(stream)) => return Ok(OutboundTls::Mirror(Box::new(stream))),
                Ok(Err(e)) => {
                    return Err(Box::new(egress::StageError::with_source(
                        egress::EgressStage::Tls,
                        host,
                        0,
                        format!("镜像 TLS 握手 {host} 失败: {e}"),
                        e,
                    )) as BoxErr)
                }
                Err(_) => {
                    return Err(Box::new(egress::StageError::new(
                        egress::EgressStage::Tls,
                        host,
                        0,
                        format!("镜像 TLS 握手 {host} 超时（{}s）", timeout.as_secs()),
                    )) as BoxErr)
                }
            }
        }
        // 无镜像 ClientHello（解析失败等）时没有入站列表可透传：h2 入站仍广告
        // ["h2","http/1.1"]（保持 h2 可达）；其余情况不带 ALPN（入站未提供 ⇒ 不新增）。
        let mut cfg = (*self.tls_client_config()).clone();
        cfg.alpn_protocols = if h2_egress::inbound_is_h2() {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            Vec::new()
        };
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| {
            Box::new(egress::StageError::new(
                egress::EgressStage::Tls,
                host,
                0,
                format!("非法 TLS 服务器名 {host}: {e}"),
            )) as BoxErr
        })?;
        match tokio::time::timeout(timeout, connector.connect(server_name, stream)).await {
            Ok(Ok(stream)) => Ok(OutboundTls::Rustls(Box::new(stream))),
            Ok(Err(e)) => Err(Box::new(egress::StageError::with_source(
                egress::EgressStage::Tls,
                host,
                0,
                format!("TLS 握手 {host} 失败: {e}"),
                e,
            )) as BoxErr),
            Err(_) => Err(Box::new(egress::StageError::new(
                egress::EgressStage::Tls,
                host,
                0,
                format!("TLS 握手 {host} 超时（{}s）", timeout.as_secs()),
            )) as BoxErr),
        }
    }

    /// 镜像 TLS 握手失败后的**有界重试（只 1 次）**。
    ///
    /// 背景：真机 21 次 HTTPS 里 1 次 502（`docs/PERF_RERUN.md:204-207`），错误原文
    /// `镜像 TLS 握手 <host> 失败: ...`。原实现（对齐 Go `uptls.go`）握手失败即失败，
    /// 一次偶发（网络抖动/源站提前关闭/系统根证书短暂不可读）就让用户看到 502。
    ///
    /// 语义约束（任务口径）：
    /// - **有界**：只重试 1 次，且只对镜像路径生效（非镜像失败原样返回）；
    /// - **不降级指纹**：重试仍用同一份 Chrome 镜像参数 [`MirrorSpec`]（含 GREASE/
    ///   ALPS/ECH 等），`key_share` 与随机数每次握手现生成；不再使用
    ///   [`MirrorSpec::conservative`]——降级后的 ClientHello 明显不是 Chrome，会被指纹识别；
    /// - **不掩盖失败**：两次都失败时返回的错误串同时带首次与重试原因，日志也分别记录；
    /// - **有总上限**：重试只拿握手预算的 1/4（默认 5s），首握＋重拨＋重试合计不超过
    ///   1.25×`timeouts.tls_handshake`（默认 25s）。改前首握超时后重试仍给全额 20s，
    ///   两次都失败时单请求 40s（`docs/GOOGLEVIDEO_STALL.md:158`）。依据（2026-12-11 实测）：
    ///   23 个成功重试全部 ≤3.6s，2 个"首握 20s 超时"样本的重试都在 0.3s 内成功——
    ///   重试值的是"快",不是"久"；给 5s 既保住这些成功、又把 40s 尾部压到 ≤25s。
    pub(crate) async fn tls_retry(
        &self,
        host: &str,
        port: u16,
        direct: bool,
        first: BoxErr,
        first_elapsed: std::time::Duration,
    ) -> StdResult<OutboundTls> {
        /// 剩余预算低于此值就不再重试：重拨＋重握手至少要这点时间才有意义。
        /// 这不是对配置的夹紧——总预算仍来自 `timeouts.tls_handshake`，本常量只在
        /// "必然超时"时省掉一次必败尝试（规则30：不做隐式下限）。
        const RETRY_MIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
        // 只有镜像路径有"换一份 ClientHello"的语义；rustls 默认路径没有 spec 可换。
        let Some(spec) = tls_mimic::current_spec() else {
            // 经上游隧道时，TLS 失败常见于上游在 CONNECT 后关闭（REALWEB E3 的 DNS 失败即表现为此），
            // 这里只追加可读提示，不改变阶段标签（Zen 观测不到上游侧的真实原因）。
            return Err(upstream_tls_hint(first, host, direct));
        };
        let budget = self.opts.timeouts.tls_handshake;
        // 重试预算＝握手预算的 1/4（默认 20s ⇒ 5s）；总上限＝1.25×budget（默认 25s）。
        // 依据：2026-12-11 真机窗口 23 个成功重试全部 ≤3.6s，2 个"首握 20s 超时"样本的
        // 重试都在 0.3s 内成功（30 host 实测 e2c4.gcp.gvt2.com rep0/rep1）。用比例而非
        // 写死秒数：用户把 `tls_handshake` 配大时重试预算同比放大，不是新加隐式下限（规则30）。
        let retry_cap = budget / 4;
        let total_left = (budget + retry_cap).saturating_sub(first_elapsed);
        if total_left < RETRY_MIN_BUDGET {
            zlog_warn!(
                "镜像 TLS 握手 {host} 首次失败已用 {}ms（总上限 {}ms，只剩 {}ms），不再重试: {first}",
                first_elapsed.as_millis(),
                (budget + retry_cap).as_millis(),
                RETRY_MIN_BUDGET.as_millis()
            );
            let stage = egress::restage(first.as_ref(), egress::EgressStage::Tls);
            return Err(Box::new(egress::StageError::with_boxed_source(
                stage,
                host,
                port,
                format!(
                    "镜像 TLS 握手 {host} 首次失败: {first}；重试预算已用尽（首次耗时 {}ms，总上限 {}ms），未重试",
                    first_elapsed.as_millis(),
                    (budget + retry_cap).as_millis()
                ),
                first,
            )) as BoxErr);
        }
        let retry_budget = retry_cap.min(total_left);
        zlog_warn!("镜像 TLS 握手 {host} 首次失败，准备同款镜像 ClientHello（强制完整握手）重拨重试 1 次: {first}");
        // 重试必须重拨：失败握手已把旧字节流写脏，不能在同一条流上重来。
        // 重拨与重试握手都吃同一份剩余预算：超了就按超时如实报错，不叠加新预算。
        let redial_started = std::time::Instant::now();
        let redial = tokio::time::timeout(retry_budget, async {
            if direct {
                self.dial_direct(host, port).await
            } else {
                self.dial_target(host, port).await
            }
        })
        .await;
        let stream = match redial {
            Ok(Ok(stream)) => stream,
            Ok(Err(dial_err)) => {
                zlog_warn!("镜像 TLS 握手 {host} 重拨失败，放弃重试: {dial_err}（首次原因: {first}）");
                // 阶段以重拨失败那一层为准（DNS/TCP），TLS 只作兜底。
                let stage = egress::restage(dial_err.as_ref(), egress::EgressStage::Tls);
                return Err(Box::new(egress::StageError::with_boxed_source(
                    stage,
                    host,
                    port,
                    format!(
                        "镜像 TLS 握手 {host} 首次失败: {first}；重拨失败（无法重试）: {dial_err}"
                    ),
                    dial_err,
                )) as BoxErr);
            }
            Err(_) => {
                zlog_warn!(
                    "镜像 TLS 握手 {host} 重拨超出重试预算 {}ms，放弃重试: {first}",
                    retry_budget.as_millis()
                );
                let stage = egress::restage(first.as_ref(), egress::EgressStage::Tls);
                return Err(Box::new(egress::StageError::with_boxed_source(
                    stage,
                    host,
                    port,
                    format!(
                        "镜像 TLS 握手 {host} 首次失败: {first}；重拨超出重试预算（{}ms），未重试",
                        retry_budget.as_millis()
                    ),
                    first,
                )) as BoxErr);
            }
        };
        let handshake_budget = retry_budget.saturating_sub(redial_started.elapsed());
        let retry_started = std::time::Instant::now();
        // 重拨是新的连接：不复用入站恢复语义，强制走完整握手，避免再次消耗源站票据。
        let retry_spec = Arc::new(spec.for_fresh_retry());
        let retry_result = tls_mimic::with_spec(
            Some(retry_spec),
            self.tls_connect_with_timeout(stream, host, port, handshake_budget),
        )
        .await;
        // 诊断旁路（默认关）：重试握手单独计时，用来区分"首握慢"与"重试慢"。
        if egress::timing_enabled() {
            zlog_info!(
                "egress_timing stage=tls-retry host={host} ms={} ok={} budget_ms={}",
                retry_started.elapsed().as_millis(),
                retry_result.is_ok(),
                handshake_budget.as_millis()
            );
        }
        match retry_result {
            Ok(tls) => {
                zlog_warn!("镜像 TLS 握手 {host} 重试成功（首次失败原因: {first}）");
                Ok(tls)
            }
            Err(second) => {
                zlog_warn!("镜像 TLS 握手 {host} 重试仍失败: {second}（首次失败原因: {first}）");
                // 如实上报：错误串保留两条原因，便于用户/日志判读"偶发"还是"持续失败"。
                let stage = egress::restage(second.as_ref(), egress::EgressStage::Tls);
                let hint = if direct {
                    ""
                } else {
                    "；经上游隧道时，这通常是上游在 CONNECT 后关闭连接（常见原因是上游无法解析目标域名）"
                };
                Err(Box::new(egress::StageError::with_boxed_source(
                    stage,
                    host,
                    port,
                    format!(
                        "镜像 TLS 握手 {host} 首次失败: {first}；重试（同款 Chrome 镜像 ClientHello）仍失败: {second}{hint}"
                    ),
                    second,
                )) as BoxErr)
            }
        }
    }

    fn tls_client_config(&self) -> Arc<rustls::ClientConfig> {
        self.tls_client
            .get_or_init(|| {
                let mut roots = rustls::RootCertStore::empty();
                let native = rustls_native_certs::load_native_certs();
                for cert in native.certs {
                    let _ = roots.add(cert);
                }
                for err in native.errors {
                    zlog_warn!("读取系统根证书失败一项: {err}");
                }
                let mut cfg = crate::tls::client_config_builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                Arc::new(cfg)
            })
            .clone()
    }
}

pub(crate) fn host_key(host: &str) -> String {
    connect::host_for_dial(host)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// 经上游隧道时给 TLS 类错误追加"可能是上游在 CONNECT 后断开"的提示（缺陷1/E3 诊断增强）。
///
/// 只改文案、不改阶段：上游侧 DNS 解析失败在 Zen 这层只能看到隧道后立刻 EOF/10054，
/// 硬归因成 DNS 就成了另一种误报（本缺陷的教训）。
fn upstream_tls_hint(err: BoxErr, host: &str, direct: bool) -> BoxErr {
    if direct || egress::stage_of(err.as_ref()) != Some(egress::EgressStage::Tls) {
        return err;
    }
    Box::new(egress::StageError::with_boxed_source(
        egress::EgressStage::Tls,
        host,
        0,
        format!(
            "{err}；经上游隧道时，这通常是上游在 CONNECT 后关闭连接（常见原因是上游无法解析目标域名）"
        ),
        err,
    ))
}

pub(crate) fn boxed_err(context: impl std::fmt::Display) -> BoxErr {
    Box::new(std::io::Error::other(context.to_string()))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn accept_loop(listener: TcpListener, ctx: Arc<ProxyCtx>, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                zlog_debug!("代理监听循环收到关闭信号，停止 accept");
                return;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let ctx = ctx.clone();
                        tokio::spawn(async move {
                            // 按应用分流：先认进程（未配置时是零开销的立即返回），
                            // 再把这个决定随连接传下去，避免每个请求重复查询。
                            let app = ctx.app_decision(peer).await;
                            // 请求详情面板用的客户端进程信息：同样每连接一次，随连接传下去。
                            let client = ctx.client_info(peer).await;
                            serve_client(stream, ctx, peer, app, client).await;
                        });
                    }
                    Err(e) => {
                        // 防御: accept 失败多为瞬时资源问题（EMFILE 等），
                        //   依据: Go ServeHTTP 层由 net/http 自行处理 accept 错误
                        //   （internal/proxy/proxy.go:62-96 的 Start/Stop 只关心 listener 生命周期），
                        //   移除: 引入连接上限/背压后可改为计数降级。
                        zlog_warn!("代理 accept 失败: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

/// 2026-12-16 用户令（m02490 动态化收尾）：明文入站原始头捕获的 IO 旁路（同 `mitm.rs` 的
/// `InboundRecordingIo` h1 模式：读到的字节同时喂给 `RawHeadCapture`，完全不改字节）。
struct PlainCaptureIo<T> {
    inner: T,
    capture: Arc<raw_head::RawHeadCapture>,
}

impl<T> PlainCaptureIo<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            capture: Arc::new(raw_head::RawHeadCapture::new()),
        }
    }

    fn capture(&self) -> Arc<raw_head::RawHeadCapture> {
        self.capture.clone()
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PlainCaptureIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let new_bytes = &buf.filled()[before..];
            if !new_bytes.is_empty() {
                self.capture.feed(new_bytes);
            }
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PlainCaptureIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 2026-12-16 用户令（m02490 动态化收尾）：过滤前把 headers/url 快照放进请求扩展，
/// 供 `forward` 用 `classify_filter_change` 判断过滤器是否改了请求头（原字节重放要跟着改）。
fn snapshot_before_filter(info: &mut ReqInfo) {
    info.extensions.insert(raw_head::RawFilterSnapshot {
        headers: info.headers.clone(),
        before_url: info.url.to_string(),
    });
}

async fn serve_client(
    stream: TcpStream,
    ctx: Arc<ProxyCtx>,
    peer: std::net::SocketAddr,
    app: AppDecision,
    client: ClientInfo,
) {
    let _ = stream.set_nodelay(true);
    // 2026-12-16 用户令（m02490 动态化收尾）：明文入站旁路捕获原始请求头（不改变任何字节）。
    let capture_io = PlainCaptureIo::new(stream);
    let capture_ctl = capture_io.capture();
    let io = TokioIo::new(capture_io);
    let header_timeout = ctx.opts.timeouts.inbound_header;
    // 2026-12-16 用户令（m00900）：记录本连接是否已处理过请求；仅 h1 首请求可被断连。
    let first_request = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let service = service_fn(move |req: Request<Incoming>| {
        let ctx = ctx.clone();
        let client = client.clone();
        let raw_head = capture_ctl.take_head();
        // 2026-12-16 用户令（m00001 测试站判定，m00900 通用网站复审）：只有 `fetch(HEAD, no-cors)`
        // 不透明探测才在传输层断开（见 maybe_abort_blocked_head）；h1 还要求它是本连接第一条请求，
        // 否则浏览器会因“复用连接在响应前关闭”自动重发（Chrome 实测 2–3 次）。
        let is_opaque_head = is_opaque_head_probe(req.method(), req.headers());
        let is_first_on_conn = first_request.swap(false, Ordering::Relaxed);
        async move {
            let response = dispatch(ctx, req, peer, app, client, raw_head).await;
            maybe_abort_blocked_head(is_opaque_head, is_first_on_conn, response)
        }
    });
    // with_upgrades：CONNECT 2xx 与 WebSocket 101 都需要把连接从 hyper 手里取出来。
    if let Err(e) = hyper::server::conn::http1::Builder::new()
        // 2026-12-15 用户令：S-B5 T1 不自动补 Date——源站没给 Date 就保持没有，源站已有的
        // Date 原样透传（hyper 默认在响应缺 Date 时按当前时间补一个）。
        .auto_date_header(false)
        // hyper 的 header_read_timeout 需要一个 Timer 实现；hyper 自带例子里只给了
        // 文档示例，真正可用的实现在 hyper-util（`rt::TokioTimer`）。
        // 不注入它，任何带超时的连接都会 panic（`common/time.rs` 取不到 timer）。
        .timer(hyper_util::rt::TokioTimer::new())
        // Go `http.Server.ReadHeaderTimeout = 10s`（proxy.go:128）：慢速滴入的请求头
        // 必须在有限时间内收口，否则一条连接就能永久占住一个任务。
        .header_read_timeout(Some(header_timeout))
        // 2026-12-15 用户令（S-B1.1 原样转发）：明文入站同样保留头名大小写到 HeaderCaseMap
        // （forward 的 A3 重建依赖它；h2 入站无此扩展按 Title-Case 兜底）。
        .preserve_header_case(true)
        .serve_connection(io, service)
        .with_upgrades()
        .await
    {
        zlog_debug!("客户端连接 {peer} 结束: {e}");
    }
}

async fn dispatch(
    ctx: Arc<ProxyCtx>,
    req: Request<Incoming>,
    peer: std::net::SocketAddr,
    app: AppDecision,
    client: ClientInfo,
    raw_head: Option<raw_head::RawHead>,
) -> Response<RespBody> {
    if app == AppDecision::Block {
        // 整条连接拒绝：不 dial、不 MITM、不进过滤器。
        ctx.opts.stats.record_request();
        zlog_info!(
            "按应用分流：{peer} 按 routing.apps=block 拒绝（{} {}）",
            req.method(),
            req.uri()
        );
        return app_block_response();
    }
    if req.method() == Method::CONNECT {
        return handle_connect(ctx, req, peer, app, client).await;
    }
    handle_plain(ctx, req, app, client, raw_head).await
}

/// CONNECT 处理：纯隧道 或 MITM（`mitm.rs` 负责解密部分）。
async fn handle_connect(
    ctx: Arc<ProxyCtx>,
    req: Request<Incoming>,
    peer: std::net::SocketAddr,
    app: AppDecision,
    client: ClientInfo,
) -> Response<RespBody> {
    let authority = req
        .uri()
        .authority()
        .map(|a| a.to_string())
        .or_else(|| {
            req.headers()
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();

    let (host, port) = match connect::parse_connect_target(&authority) {
        Ok(target) => target,
        Err(e) => {
            zlog_warn!("来自 {peer} 的 CONNECT 目标非法（{authority}）: {e}");
            return plain_response(StatusCode::BAD_REQUEST, "Zen: CONNECT 目标非法");
        }
    };

    // 本地端点：在一切"会 dial 上游"的分支之前短路（任务书三条路径的总拦截点）。
    // 依据: zen-desktop/internal/proxy/proxy.go:312-329——isLocal 在 shouldProxy 与
    //   shouldMITM 的隧道判定之前先判，避免隧道把 local.irbis.sh 当真去 dial（公网无解析）。
    if local_endpoint::is_local_endpoint_host(&host) {
        return handle_local_connect(ctx, req, host, port, peer, client).await;
    }

    // 按应用分流 direct：纯隧道直连，不 MITM（因此也不进过滤器）、不经上游链。
    // 放在 local_endpoint 之后：本地端点由 Zen 自己应答，与"该应用是否被代理"无关
    // （Go proxy.go:312-329 同样是先判本地端点再判 shouldProxy）。
    if app == AppDecision::Direct {
        return handle_connect_direct(ctx, req, host, port, peer).await;
    }

    match ctx.mitm_decision(&host) {
        MitmDecision::Tunnel => {
            let origin = match ctx.dial_target(&host, port).await {
                Ok(stream) => stream,
                Err(e) => {
                    zlog_warn!("CONNECT {host}:{port} 隧道连接失败: {e}");
                    ctx.opts.stats.errors.fetch_add(1, Ordering::Relaxed);
                    return plain_response(StatusCode::BAD_GATEWAY, "Zen: 无法连接上游（502）");
                }
            };
            // 必须在返回 200 之前把 OnUpgrade 取出来并 spawn：升级只在响应写完后完成，
            // 在 handler 里 await 它会死锁。
            let on_upgrade = hyper::upgrade::on(req);
            let host_for_log = host.clone();
            tokio::spawn(async move {
                match on_upgrade.await {
                    Ok(upgraded) => {
                        let mut client = UpgradedIo::new(upgraded);
                        let mut origin = origin;
                        if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut origin).await
                        {
                            zlog_debug!("隧道 {host_for_log}:{port} 结束: {e}");
                        }
                    }
                    Err(e) => zlog_warn!("隧道 {host_for_log}:{port} 升级失败: {e}"),
                }
            });
            zlog_debug!("CONNECT {host}:{port} 纯隧道（MITM 已跳过）");
            return established_response();
        }
        MitmDecision::Rejected => {
            // 熔断：回错误页而不是静默转纯隧道（后者＝该站过滤失效 + 客户端证书报错）。
            ctx.opts.stats.errors.fetch_add(1, Ordering::Relaxed);
            zlog_warn!(
                "CONNECT {host}:{port} MITM 连续失败过多，本窗口拒绝解密（回 502，不降级为纯隧道）"
            );
            return plain_response(
                StatusCode::BAD_GATEWAY,
                "Zen: 该主机解密连续失败，已暂停解密 60 秒（过滤仍生效；稍后自动重试）",
            );
        }
        MitmDecision::Mitm => {}
    }

    // MITM：由 mitm.rs 完成客户端的 TLS 服务端握手，返回 200 后连接交给它。
    match mitm::start(ctx.clone(), req, host.clone(), port, peer, client).await {
        Ok(resp) => resp,
        Err(e) => {
            zlog_warn!("MITM {host}:{port} 启动失败，回退为错误响应: {e}");
            ctx.opts.stats.errors.fetch_add(1, Ordering::Relaxed);
            plain_response(StatusCode::BAD_GATEWAY, "Zen: 建立解密通道失败（502）")
        }
    }
}

/// 按应用分流 direct 的 CONNECT：纯隧道直连目标，不 MITM、不进过滤器、不经上游链。
///
/// 为什么不走 `should_tunnel`/MITM：MITM 会用本地 CA 解密，而 direct 的语义是
/// "完全绕过 Zen"——解密后再转发既违背语义，也会让该应用的流量重新进入过滤器。
async fn handle_connect_direct(
    ctx: Arc<ProxyCtx>,
    req: Request<Incoming>,
    host: String,
    port: u16,
    peer: std::net::SocketAddr,
) -> Response<RespBody> {
    let origin = match ctx.dial_direct(&host, port).await {
        Ok(stream) => stream,
        Err(e) => {
            zlog_warn!("直连应用 CONNECT {host}:{port}（来自 {peer}）连接失败: {e}");
            ctx.opts.stats.errors.fetch_add(1, Ordering::Relaxed);
            return plain_response(StatusCode::BAD_GATEWAY, "Zen: 直连应用无法连接目标（502）");
        }
    };
    // 与 should_tunnel 分支同一约束：必须在返回 200 之前取出 OnUpgrade 并 spawn。
    let on_upgrade = hyper::upgrade::on(req);
    let host_for_log = host.clone();
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let mut client = UpgradedIo::new(upgraded);
                let mut origin = origin;
                if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut origin).await {
                    zlog_debug!("直连隧道 {host_for_log}:{port} 结束: {e}");
                }
            }
            Err(e) => zlog_warn!("直连隧道 {host_for_log}:{port} 升级失败: {e}"),
        }
    });
    zlog_debug!("CONNECT {host}:{port} 直连（按应用分流 direct：跳过 MITM/过滤器/上游链）");
    established_response()
}

/// 按应用分流 block 的响应：403 + 明确文案（被拒原因见代理日志的同一时刻记录）。
fn app_block_response() -> Response<RespBody> {
    let mut resp = plain_response(
        StatusCode::FORBIDDEN,
        "Zen: 该应用被 routing.apps 规则禁止经代理访问（block）",
    );
    // 不让客户端复用这条连接继续发请求：block 是按连接判定的，复用会绕过再次判定。
    resp.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    resp
}

/// `CONNECT local.irbis.sh:443`：不 dial 上游，按可用能力选择 MITM 或隧道内 HTTP/1.1。
///
/// 两条子路径都不调用 [`ProxyCtx::dial_target`]：
/// - MITM（有证书能力且该 host 不在忽略/透明列表）：`mitm::start` 用本地 CA 现签叶证书，
///   客户端 TLS 握手后由 [`handle_mitm_request`] 应答；不需要、也不会获取任何上游证书。
/// - 纯隧道（无证书能力 / 忽略列表命中）：返回 200 后在升级出的连接上跑本地 HTTP/1.1。
///   客户端若坚持在该隧道里发 TLS，会在本进程握手失败并关闭连接——这是任务书路径 3 的
///   既定取舍：宁可连不上，也不把 local.irbis.sh 交给 DNS/上游。
///
/// 依据: zen-desktop/internal/proxy/proxy.go:312-329（先判本地端点）、`:380-388`
///   （解密内层直接挂本地处理器，跳过过滤器）。
async fn handle_local_connect(
    ctx: Arc<ProxyCtx>,
    req: Request<Incoming>,
    host: String,
    port: u16,
    peer: std::net::SocketAddr,
    client: ClientInfo,
) -> Response<RespBody> {
    if ctx.mitm_decision(&host) == MitmDecision::Mitm {
        return match mitm::start(ctx.clone(), req, host.clone(), port, peer, client).await {
            Ok(resp) => resp,
            Err(e) => {
                zlog_warn!("本地端点 MITM {host}:{port} 启动失败，回退为错误响应: {e}");
                ctx.opts.stats.errors.fetch_add(1, Ordering::Relaxed);
                plain_response(StatusCode::BAD_GATEWAY, "Zen: 建立解密通道失败（502）")
            }
        };
    }

    // 必须在返回 200 之前把 OnUpgrade 取出来并 spawn：升级只在响应写完后完成，
    // 在 handler 里 await 它会死锁（与下方纯隧道分支同一约束）。
    let on_upgrade = hyper::upgrade::on(req);
    let host_for_log = host.clone();
    let local_filter = ctx.opts.filter.clone();
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => serve_local_tunnel(upgraded, local_filter).await,
            Err(e) => zlog_warn!("本地端点隧道 {host_for_log}:{port} 升级失败: {e}"),
        }
    });
    zlog_debug!("CONNECT {host}:{port} 本地端点（隧道内 HTTP/1.1，不连上游）");
    established_response()
}

/// 在 CONNECT 升级出的字节流上跑一个只服务本地端点的 HTTP/1.1 连接。
///
/// 不做 `with_upgrades()`：本地端点不会在隧道内再发起 CONNECT/WebSocket 升级。
async fn serve_local_tunnel(
    upgraded: hyper::upgrade::Upgraded,
    filter: std::sync::Arc<dyn RequestFilter>,
) {
    let io = TokioIo::new(UpgradedIo::new(upgraded));
    let service = service_fn(move |request: Request<Incoming>| {
        let filter = std::sync::Arc::clone(&filter);
        async move {
            let target = match request.uri().path_and_query() {
                Some(pq) => pq.as_str().to_string(),
                None => "/".to_string(),
            };
            Ok::<Response<RespBody>, std::convert::Infallible>(
                local_endpoint::respond_with_filter(
                    filter.as_ref(),
                    request.method(),
                    &target,
                    request.headers(),
                ),
            )
        }
    });
    if let Err(e) = hyper::server::conn::http1::Builder::new()
        .serve_connection(io, service)
        .await
    {
        zlog_debug!("本地端点隧道内 HTTP 连接结束: {e}");
    }
}

/// 普通 HTTP 代理请求（绝对 URI，明文）。
async fn handle_plain(
    ctx: Arc<ProxyCtx>,
    req: Request<Incoming>,
    app: AppDecision,
    client: ClientInfo,
    raw_head: Option<raw_head::RawHead>,
) -> Response<RespBody> {
    let (mut parts, body) = req.into_parts();
    // 2026-12-16 用户令（m02490 动态化收尾）：明文入站同样摘原始头（`PlainCaptureIo` 旁路捕获），
    // 挂到请求扩展：过滤器未改头时经上游转发可原字节重放；重建路径用原序摆 Host/Connection。
    if let Some(captured) = raw_head.clone() {
        parts.extensions.insert(captured);
    }
    let absolute = parts.uri.to_string();
    let url = match Url::parse(&absolute) {
        Ok(url) => url,
        Err(e) => {
            zlog_warn!("代理请求不是合法绝对 URI（{absolute}）: {e}");
            return plain_response(
                StatusCode::BAD_REQUEST,
                "Zen: 只接受绝对 URI 的 HTTP 代理请求（https 请用 CONNECT）",
            );
        }
    };
    if url.scheme() != "http" {
        return plain_response(
            StatusCode::BAD_REQUEST,
            "Zen: 明文代理通道只接受 http:// 绝对 URI（https 走 CONNECT）",
        );
    }

    // 本地端点（明文）：在过滤器与上游之前直接应答，保证不做 DNS、不 dial。
    // 依据: zen-desktop/internal/proxy/proxy.go:200-206——proxyHTTP 先判本地端点，命中即由
    //   本地处理器服务并跳过过滤器（任何规则都挡不住 Zen 自己的资源）。
    if local_endpoint::is_local_endpoint_host(url.host_str().unwrap_or_default()) {
        let target = match url.query() {
            Some(q) => format!("{}?{}", url.path(), q),
            None => url.path().to_string(),
        };
        return local_endpoint::respond_with_filter(
            ctx.opts.filter.as_ref(),
            &parts.method,
            &target,
            &parts.headers,
        );
    }

    // 按应用分流 direct：不进过滤器、不经上游链，直接转发到源站。
    // 与 `forward` 的普通路径共用同一条出站代码，仅拨号方式与过滤器分支不同。
    if app == AppDecision::Direct {
        ctx.opts.stats.record_request();
        let mut info = build_req_info(&parts, &url, &client);
        info.scheme = Scheme::Http;
        info.intercepted = false;
        snapshot_before_filter(&mut info);
        let req = Request::from_parts(parts, body);
        if websocket::is_websocket(req.headers()) {
            let port = url.port_or_known_default().unwrap_or(80);
            return websocket::handle(
                ctx,
                req,
                websocket::Target {
                    host: info.host().to_string(),
                    port,
                    secure: false,
                },
                true,
            )
            .await;
        }
        return forward(ctx, info, req.into_body(), false, true, raw_head).await;
    }

    // 非本地端点：走过滤器 → 上游转发。本地端点已在上面拦截，不会到达这里。
    let mut info = build_req_info(&parts, &url, &client);
    info.scheme = Scheme::Http;
    info.intercepted = false;
    snapshot_before_filter(&mut info);

    let decision = ctx.opts.filter.handle_request(&mut info);
    record_decision(&ctx, &info, &decision);
    if let Some(block) = decision.block {
        return block_response(block);
    }
    if let Some(location) = decision.redirect {
        return redirect_response(&location, &parts.headers);
    }

    let req = Request::from_parts(parts, body);
    if websocket::is_websocket(req.headers()) {
        let port = url.port_or_known_default().unwrap_or(80);
        return websocket::handle(
            ctx,
            req,
            websocket::Target {
                host: info.host().to_string(),
                port,
                secure: false,
            },
            false,
        )
        .await;
    }
    forward(ctx, info, req.into_body(), false, false, raw_head).await
}

/// MITM 内层（解密后）的 HTTP 请求处理，由 `mitm.rs` 的 hyper 服务调用。
pub(crate) async fn handle_mitm_request(
    ctx: Arc<ProxyCtx>,
    req: Request<Incoming>,
    host: &str,
    port: u16,
    client: ClientInfo,
    raw_head: Option<raw_head::RawHead>,
) -> Response<RespBody> {
    let (mut parts, body) = req.into_parts();

    // 2026-12-15 用户令（S-B1.0 入站 h1 原始头捕获）：只记录并挂到请求扩展，不改出站
    // 字节；写侧替换（S-B1.1）从 `forward` 的 `raw_head` 参数消费。h2 入站恒为 None。
    // 日志只记方法/路径（query 截掉）/长度/framing/连接令牌名，不记任何头值或 body。
    if let Some(captured) = raw_head.clone() {
        let meta = &captured.meta;
        let path_only = meta
            .target
            .split(|&b| b == b'?')
            .next()
            .unwrap_or(&meta.target);
        zlog_info!(
            "event=raw_head_captured host={host} port={port} method={} target={} head_len={} framing={} connection_tokens={} has_upgrade={} has_expect={} host_count={}",
            String::from_utf8_lossy(&meta.method),
            truncate_for_log(&String::from_utf8_lossy(path_only), 120),
            captured.bytes.len(),
            meta.framing.label(),
            meta.connection_tokens.join(","),
            meta.has_upgrade,
            meta.has_expect,
            meta.host_count
        );
        parts.extensions.insert(captured);
    }

    // 本地端点（MITM 解密后）：直接应答，不构造上游 URL、不过滤器、不 forward。
    // 依据: zen-desktop/internal/proxy/proxy.go:380-388——解密内层对本地端点挂
    //   localHandler 并跳过过滤器；证书由本地 CA 为 local.irbis.sh 现签（见 mitm.rs）。
    if local_endpoint::is_local_endpoint_host(host) {
        let target = match parts.uri.path_and_query() {
            Some(pq) => pq.as_str().to_string(),
            None => "/".to_string(),
        };
        return local_endpoint::respond_with_filter(
            ctx.opts.filter.as_ref(),
            &parts.method,
            &target,
            &parts.headers,
        );
    }

    let raw_target = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        // 防御: 解密后的请求理论上必有路径，空 URI 时按 "/" 处理，
        //   依据: Go proxyConnect 用 req.URL 构造，空路径等价 "/"（net/http 语义），
        //   移除: 不再出现 origin-form 请求（例如内层改成 h2）。
        .filter(|p| !p.is_empty());
    // 2026-12-15 用户令（S-B4a `OPTIONS *` 照转）：asterisk-form 不是路径，不能拼成
    // `https://host*`（Url 解析失败会 400）；ReqInfo.url 记源站根，原始目标 `*` 经
    // `raw_target` 带到出站请求行。
    let is_asterisk = raw_target.as_deref() == Some("*");
    let path_q = if is_asterisk {
        "/".to_string()
    } else {
        raw_target.unwrap_or_else(|| "/".to_string())
    };
    let authority = connect::format_authority(host, port, 443);
    let url_string = format!("https://{authority}{path_q}");
    let url = match Url::parse(&url_string) {
        Ok(url) => url,
        Err(e) => {
            zlog_warn!("MITM 请求 URL 构造失败（{url_string}）: {e}");
            return plain_response(StatusCode::BAD_REQUEST, "Zen: 解密后的请求 URL 非法");
        }
    };

    let mut info = build_req_info(&parts, &url, &client);
    info.scheme = Scheme::Https;
    info.intercepted = true;
    // 2026-12-16 用户令（m02490 动态化收尾）：过滤前快照（供 `forward` 判定过滤器改了哪些请求头/URL）。
    snapshot_before_filter(&mut info);

    let decision = ctx.opts.filter.handle_request(&mut info);
    record_decision(&ctx, &info, &decision);
    if let Some(block) = decision.block {
        return block_response(block);
    }
    if let Some(location) = decision.redirect {
        return redirect_response(&location, &parts.headers);
    }

    let req = Request::from_parts(parts, body);
    if websocket::is_websocket(req.headers()) {
        return websocket::handle(
            ctx,
            req,
            websocket::Target {
                host: host.to_string(),
                port,
                secure: true,
            },
            false,
        )
        .await;
    }
    forward(ctx, info, req.into_body(), true, false, raw_head).await
}

fn build_req_info(parts: &http::request::Parts, url: &Url, client: &ClientInfo) -> ReqInfo {
    // 这里的 `url` 已由调用方解析（绝对 URI / CONNECT 目标）；直接复用解析结果，
    // 不再经 `ReqInfo::new(.., url.as_str())` 二次 `Url::parse`。
    let mut info = ReqInfo::new_with_url(parts.method.clone(), url.clone());
    info.headers = parts.headers.clone();
    info.req_type = infer_request_type(&parts.headers);
    // 请求详情面板：把连接建立时反查到的客户端进程信息（pid/名称/路径）带进本次请求，
    // 由 `record_decision` 写进 `RequestLogEntry`。
    info.client = client.clone();
    info.referer = parts
        .headers
        .get(REFERER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    // 2026-12-15 用户令（S-B1.1 原样转发）：把请求扩展（hyper `HeaderCaseMap` 等）随
    // ReqInfo 带到出站 h1 编码器，让 A2/A3 重建也能还原入站头名大小写。
    info.extensions = parts.extensions.clone();
    // 2026-12-15 用户令（S-B4a 请求目标保真）：记录入站原始请求目标（`OPTIONS *` 时是 `*`）；
    // 出站请求行/`:path` 在过滤器未改写 URL 时优先回放它，避免 Url 归一化改写 `.`/`..`、
    // 反斜杠、原始 UTF-8 百分号编码。
    info.raw_target = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .filter(|p| !p.is_empty());
    // 2026-12-15 用户令（S-B4b Host 原值/`:authority`/显式端口）：h1 取 `Host` 头原字节；
    // h2 取 `:authority`（hyper 把伪头 `:authority` 放进 `parts.uri.authority()`）；都没有则
    // 留 None，出站按 URL 的 host:port 兜底合成。拨号目标始终用 URL/CONNECT 主机，不随它变。
    let host_header = parts.headers.get(HOST).cloned();
    let uri_authority = parts
        .uri
        .authority()
        .map(|a| a.as_str().to_string())
        .filter(|a| !a.is_empty());
    info.original_host = host_header.or_else(|| {
        uri_authority
            .as_deref()
            .and_then(|a| HeaderValue::from_str(a).ok())
    });
    info.original_authority = info
        .original_host
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .or(uri_authority);
    info
}

/// 请求类型推断：`Sec-Fetch-Dest` 优先，缺失时回退 `Accept`。
/// 与 Go `internal/proxy/httptap.go`（资源类型进入 `ReqInfo` 的判定顺序）一致。
fn infer_request_type(headers: &HeaderMap) -> RequestType {
    if let Some(dest) = headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok()) {
        if let Some(req_type) = RequestType::from_sec_fetch_dest(dest) {
            return req_type;
        }
    }
    if let Some(accept) = headers.get(ACCEPT).and_then(|v| v.to_str().ok()) {
        return RequestType::from_accept(accept);
    }
    RequestType::Other
}

/// 日志用截断：按**字符**截（不是字节），避免把 UTF-8 多字节切断成乱码。
///
/// 只用于日志展示，不参与任何判定。
fn truncate_for_log(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// 把一次过滤决定写入统计/请求日志。
///
/// 命中规则时走 `Stats::record`（它同时累加 total 与 block/modify/redirect 分类并写日志）；
/// 未命中的请求走 `record_request`（只累加 total）——两者互斥，避免 total 重复计数。
fn record_decision(ctx: &ProxyCtx, info: &ReqInfo, decision: &FilterDecision) {
    match decision.effective_action() {
        Some(action) => {
            // pid=0 表示没认出来（`ClientInfo::unknown`）：两个新字段都保持 None，
            // GUI 按固定文案「未知（可能是系统进程）」展示，不留空白。
            let client_pid = (info.client.pid != 0).then_some(info.client.pid);
            let client_path = match (client_pid, info.client.path.is_empty()) {
                (Some(_), false) => Some(info.client.path.clone()),
                _ => None,
            };
            let entry = RequestLogEntry {
                action,
                method: info.method_str().to_string(),
                url: info.full_url(),
                referer: info.referer.clone().unwrap_or_default(),
                rules: decision.rules.clone(),
                client_name: info.client.name.clone(),
                client_pid,
                client_path,
                // 详情面板「规则」区：逐条带来源列表名（zen-rules 命中路径写入）。
                rule_sources: info.rule_sources.clone(),
                timestamp_ms: now_ms(),
            };
            // 2026-12-13：命中决策此前只进 GUI 统计、**不落文件日志**，导致排查
            // "YouTube 广告为什么没被拦" 时无法区分「没命中规则」与「命中了但放行」。
            // 这里补一条 info：action＋命中规则原文＋URL，足够回答"引擎到底判了什么"。
            // 只记命中（block/modify/redirect），未命中的请求不记，避免日志被放行流量淹没。
            zen_core::zlog_info!(
                "决策 action={:?} rules={} url={}",
                action,
                if entry.rules.is_empty() {
                    "-".to_string()
                } else {
                    entry.rules.join(" | ")
                },
                truncate_for_log(&entry.url, 200)
            );
            ctx.opts.stats.record(entry);
        }
        None => ctx.opts.stats.record_request(),
    }
}

/// 把**响应级**命中的规则写进请求日志（2026-12-13，用户令 m00641 ②）。
///
/// 为什么单独一个函数：`record_decision` 只处理请求阶段的决定；响应改写发生在
/// `finalize_response` 里，之前只写文件日志（`response rules applied …: N`）而不带规则原文，
/// 于是界面「规则」列永远是「（无命中规则）」。这里把规则名按同一条请求记录补进去。
fn record_response_rules(
    ctx: &ProxyCtx,
    info: &ReqInfo,
    rules: Vec<String>,
    rule_sources: &[zen_core::types::RuleSource],
) {
    if rules.is_empty() {
        return;
    }
    let client_pid = (info.client.pid != 0).then_some(info.client.pid);
    let entry = RequestLogEntry {
        action: FilterAction::Modify,
        method: info.method_str().to_string(),
        url: info.full_url(),
        referer: info.referer.clone().unwrap_or_default(),
        rules,
        client_name: info.client.name.clone(),
        client_pid,
        client_path: match (client_pid, info.client.path.is_empty()) {
            (Some(_), false) => Some(info.client.path.clone()),
            _ => None,
        },
        rule_sources: rule_sources.to_vec(),
        timestamp_ms: now_ms(),
    };
    zen_core::zlog_info!(
        "响应改写 rules={} url={}",
        entry.rules.join(" | "),
        truncate_for_log(&entry.url, 200)
    );
    ctx.opts.stats.record(entry);
}

/// 转发一个请求到目标：建连（含可选 TLS 或上游 forward）→ 发请求 → 处理响应。
async fn forward(
    ctx: Arc<ProxyCtx>,
    info: ReqInfo,
    body: Incoming,
    secure: bool,
    direct: bool,
    captured_head: Option<raw_head::RawHead>,
) -> Response<RespBody> {
    let host = info.host().to_string();
    let default_port = if secure { 443 } else { 80 };
    let port = info.url.port_or_known_default().unwrap_or(default_port);
    // 诊断计时起点（lead 裁决②）：只读旁路，不改变控制流。
    let t_forward_start = std::time::Instant::now();
    // 入站协议标记：只在 h2 入站时为 true（由 `mitm.rs` 的 `with_prefs` 作用域写入）。
    // 用途是选择入站 h2 的 SETTINGS/头序镜像参数；**不**用于限制出站协议——
    // 出站说 h2 还是 h1 由镜像握手与源站的 ALPN 协商结果决定（对齐最新版 Go）。
    let inbound_h2 = h2_egress::inbound_is_h2();

    // 出站连接池命中（2026-12-11）：在 dial/TLS **之前**尝试复用同一
    // (上游身份, scheme, host, port, ALPN, 客户端指纹) 的连接。命中即跳过
    // TCP+TLS(+h2) 握手；未命中或复用失败返回 None，继续走下面的新建路径。
    // 只对空体请求开放：复用失败可安全回退，避免不可重放请求被重发。
    // 2026-12-15 用户令（S-B1.1 原样转发）：需要原样重放原始头的请求（重复头/非规范空白/
    // Connection 带自定义令牌等，见 `raw_requires_passthrough`）必须走新建连接，由
    // `RawHeadRewriteIo` 把入站原始头原字节换上去；池里的发送句柄只能由 hyper 自己序列化
    // 请求头，做不到原字节 → 这类请求跳过池复用。
    let raw_passthrough = captured_head
        .as_ref()
        .is_some_and(raw_head::raw_requires_passthrough);
    // 2026-12-16 用户令（m02490 动态化收尾）：过滤器是否改了请求头/URL（过滤前快照在请求扩展）。
    // 只允许"删头 + 单 Cookie 值替换"在原字节重放上原地表达（`FilterHeaderDelta`）；新增头/其它
    // 头值变化/Host 变化/authority 变化 → Unsupported，raw_plan 置空回退重建（重建用过滤器改后
    // 的头，过滤器结果一定生效；重建路径同时按入站原序摆 Host/Connection，见 `build_h1_request`）。
    // 2026-12-16 用户令（m03973 没有死参数）：同 authority 的 URL 变化（如 `$removeparam`）不算
    // Unsupported——写侧只重写请求行、头行原样重放（见 `plan_raw_rewrite_with_delta`）。
    let filter_change = info
        .extensions
        .get::<raw_head::RawFilterSnapshot>()
        .map(|snapshot| {
            raw_head::classify_filter_change(
                &snapshot.headers,
                &info.headers,
                &snapshot.before_url,
                &info.url.to_string(),
            )
        })
        .unwrap_or(raw_head::FilterHeaderChange::Unchanged);
    let filter_blocks_raw = matches!(filter_change, raw_head::FilterHeaderChange::Unsupported);
    let filter_delta: Option<&raw_head::FilterHeaderDelta> = match &filter_change {
        raw_head::FilterHeaderChange::Supported(delta) => Some(delta),
        _ => None,
    };
    // 2026-12-15 用户令：S-B5 T5-部分 + T5 / S-B5.2——1xx 中间响应队列（`mitm.rs` 的 h1 入站
    // 为连接级、h2 入站为每流独立，均挂到请求扩展；明文入站无此扩展 → 1xx 不回传）。
    let interim_queue = info.extensions.get::<Arc<InterimQueue>>().cloned();

    // P2：明文 `http://` 经上游时走 **absolute-form forward**（Go `Transport.Proxy` 语义），
    // 只有 https/CONNECT 才建隧道。依据：`internal/proxy/upstreamchain.go:146` 把上游写进
    // `http.Transport.Proxy`，明文请求由 Transport 直接以 `GET http://host/path HTTP/1.1`
    // 发给上游；原"一律 CONNECT"会让只支持 forward 的上游全断
    // （`docs/FEATURE_DETAIL_AUDIT.md` A13：Rust 502 / Go 200）。
    // 2026-12-15 用户令：S-B4d C5 明文非转发出站池化——把 forward 判定提前到池复用之前，
    // 以判断该明文请求是否走上游（转发走上游的明文路径保持一次性发送、不入池复用）。
    let forward = if secure || direct {
        None
    } else {
        match ctx.plain_forward(&host, port).await {
            Ok(forward) => forward,
            Err(e) => {
                let raw = os_error_code(&e);
                return upstream_error_response(&ctx, &info, &e, raw);
            }
        }
    };
    // 2026-12-15 用户令：S-B4d T10 幂等门——池复用只允许 GET/HEAD/OPTIONS（其余方法复用失败
    // 回退新建时可能重发非幂等请求；POST 等仍可新建连接发送，只是不复用池连接）。
    // C5：明文只对「非转发、非 app-direct、未走上游」开放池复用（`forward.is_none()`）；
    // 明文经上游 forward 的路径仍走一次性连接（`send_origin_request_with_raw`）。
    let pool_reuse_eligible =
        pool_reuse_eligible(&info.method, raw_passthrough, secure, direct, forward.is_some());
    if pool_reuse_eligible {
        if let Some(response) = try_pooled_reuse(
            ctx.clone(),
            &info,
            &host,
            port,
            secure,
            direct,
            body.is_end_stream(),
        )
        .await
        {
            return response;
        }
        // 2026-12-16 用户令（T5 / S-B5.2 补丁）：池复用尝试失败（已捕获的 1xx 还留在队列）→
        // 回退新建连接前清空，避免失败尝试的 1xx 与新建连接重试收到的同一 1xx 重复下发。
        // 池未命中时队列为空，clear 无副作用（此处之前没有任何 1xx 捕获点）。
        if let Some(queue) = &interim_queue {
            queue.clear();
        }
    }

    let mut forwarding = false;
    let mut proxy_authorization = None;
    let stream: BoxedStream = match forward {
        Some(forward) => {
            forwarding = true;
            proxy_authorization = forward.authorization;
            forward.stream
        }
        None => {
            // 2026-12-15 用户令（S-B3 首发预检）：预检握手成功留下的源站 TLS 流，供本
            // 连接首个真实请求复用（明文/直连应用不取）。取不到就按原路拨号。
            let preconnected = if secure && !direct {
                alpn_reuse::take_for(&host, port)
            } else {
                None
            };
            if !secure {
                // 明文请求：与改动前一致（先拨号，无 TLS 分支）。
                match if direct {
                    ctx.dial_direct(&host, port).await
                } else {
                    ctx.dial_target(&host, port).await
                } {
                    Ok(stream) => stream,
                    Err(e) => {
                        let raw = os_error_code(&e);
                        return upstream_error_response(&ctx, &info, &e, raw);
                    }
                }
            } else {
                let tls: StdResult<OutboundTls> = if let Some(stream) = preconnected {
                    // 预检流复用：TLS 已在预检时握手完成，跳过 dial + 镜像握手
                    // （首请求源站 TLS 握手数=1，alpn_parity.md §5 A-3）。
                    zlog_debug!(
                        "event=alpn_preflight_reuse host={host}:{port} alpn={}",
                        mitm::selected_label(stream.alpn_protocol())
                    );
                    Ok(OutboundTls::Mirror(Box::new(stream)))
                } else {
                    // direct＝按应用分流的直连应用：绝不走上游链（见 `ProxyCtx::dial_direct`）。
                    let stream = match if direct {
                        ctx.dial_direct(&host, port).await
                    } else {
                        ctx.dial_target(&host, port).await
                    } {
                        Ok(stream) => stream,
                        Err(e) => {
                            let raw = os_error_code(&e);
                            return upstream_error_response(&ctx, &info, &e, raw);
                        }
                    };
                    // 首次镜像握手失败时，`tls_retry` 会重拨 + 换保守 ClientHello 再试 1 次；
                    // 非镜像失败原样返回（不重试）。两次都失败才走下面的透明列表 + 502。
                    let handshake_started = std::time::Instant::now();
                    match ctx.tls_connect(stream, &host, port).await {
                        Ok(tls) => Ok(tls),
                        Err(first) => {
                            ctx.tls_retry(&host, port, direct, first, handshake_started.elapsed())
                                .await
                        }
                    }
                };
                match tls {
                    // 协议选择对齐最新版 Go（`internal/proxy/clienthello.go:233-263`，origin/master
                    // e9f2455）：只做**一次镜像握手**，ALPN 提供 ["h2","http/1.1"]；握手后按源站
                    // 协商结果选协议——h2 → h2 客户端；http/1.1 或 None → h1 客户端。全程不 502、
                    // 不按站点闩 host（旧版 reoriginate.go 的"两条腿切换/记忆 host"已在最新版删除）。
                    // h2 出站失败本身仍原样报错（见 `forward_h2` 的 `h2_egress_failed`），
                    // 不在同一请求上重试 h1——协议选择只有握手协商这一次。
                    Ok(OutboundTls::Mirror(stream)) if stream.alpn_protocol() == Some(b"h2") => {
                        // 2026-12-15 用户令（S-B3）：真实源站握手成功也算成功结论 → 写/刷新
                        // 域名缓存（真实握手永远优先于缓存）。
                        ctx.alpn_cache
                            .record_from_origin_handshake(&host, port, Some(&b"h2"[..]));
                        zlog_info!(
                            "event=alpn_cache_update host={host}:{port} selected=h2 source=origin_handshake"
                        );
                        return forward_h2(ctx, info, body, direct, *stream).await;
                    }
                    Ok(tls) => {
                        let origin_alpn = match &tls {
                            OutboundTls::Mirror(stream) => stream.alpn_protocol(),
                            OutboundTls::Rustls(_) => None,
                        };
                        // 2026-12-15 用户令（S-B3）：只有镜像握手（真实源站 ALPN 结论）才写
                        // 缓存；`OutboundTls::Rustls` 回退路径没有可信 ALPN 结论，不写。
                        if matches!(&tls, OutboundTls::Mirror(_)) {
                            ctx.alpn_cache
                                .record_from_origin_handshake(&host, port, origin_alpn);
                            zlog_info!(
                                "event=alpn_cache_update host={host}:{port} selected={} source=origin_handshake",
                                mitm::selected_label(origin_alpn)
                            );
                        }
                        let strict = ctx
                            .strict_no_downgrade
                            .load(std::sync::atomic::Ordering::Relaxed);
                        if inbound_h2 {
                            // 用户令（2026-12-11，m00948）＋lead 裁决：默认按协商结果走 h1，
                            // 但每次必须记一行；strict=true 时回 502 并记 fallback=denied。
                            match h2_egress::decide_no_h2(inbound_h2, origin_alpn, strict) {
                                h2_egress::NoH2Action::AllowH1 => {
                                    zlog_info!(
                                        "event=alpn_no_h2 host={host}:{port} origin_alpn={:?} h2_offered=true strict=false",
                                        origin_alpn.map(|p| String::from_utf8_lossy(p).into_owned())
                                    );
                                }
                                h2_egress::NoH2Action::Deny => {
                                    let origin_alpn = origin_alpn
                                        .map(|p| String::from_utf8_lossy(p).into_owned());
                                    zlog_warn!(
                                        "event=alpn_no_h2 host={host}:{port} origin_alpn={origin_alpn:?} h2_offered=true strict=true fallback=denied"
                                    );
                                    let err = boxed_err(format!(
                                        "源站 {host}:{port} 未协商 h2（origin_alpn={origin_alpn:?}），egress_strict_no_downgrade=true 拒绝降级到 h1"
                                    ));
                                    let raw = os_error_code(&err);
                                    let mut resp = upstream_error_response(&ctx, &info, &err, raw);
                                    resp.headers_mut().insert(
                                        CONNECTION,
                                        HeaderValue::from_static("close"),
                                    );
                                    return resp;
                                }
                            }
                        }
                        Box::new(tls)
                    }
                    Err(e) => {
                        // 对齐 Go 修复版 `proxy.go:750-785` 的 addTransparentHost，但**按错误分型**：
                        // 瞬时错误（10054/early eof/超时）单次不降级——同 host 60s 内二次失败才降；
                        // 确定性失败（源站明确拒绝镜像/证书固定）立即降级。降级带退避 TTL 且会
                        // 自愈（`latch_fallback.rs`），不再永久 fail-open。
                        // direct 应用没有 MITM 通道，不写透明列表（也不该影响其它应用）。
                        if !direct {
                            let transient = latch_fallback::is_transient_mitm_failure(e.as_ref());
                            ctx.latch_transparent(&host, &e.to_string(), transient);
                        }
                        let raw = os_error_code(&e);
                        let mut resp = upstream_error_response(&ctx, &info, &e, raw);
                        // Go writeUpstreamError 对 TLS 错误额外加 Connection: close（强制客户端重开连接）。
                        resp.headers_mut()
                            .insert(CONNECTION, HeaderValue::from_static("close"));
                        return resp;
                    }
                }
            }
        }
    };

    // 建连（含 TLS 握手 / 上游 forward）完成时刻：诊断只读。
    let t_connect_done = t_forward_start.elapsed();
    let is_head = info.method == Method::HEAD;
    let mut outbound = match if forwarding {
        build_forward_request(&info, boxed_incoming(body), proxy_authorization.as_deref())
    } else {
        build_outbound_request(&info, boxed_incoming(body), secure)
    } {
        // 2026-12-15 用户令（S-B1.1）：`Connection` 行改由 builder 按 ConnPolicy 决定
        // （普通请求 keep-alive 第二行；forward 不再强制 close（D13）；池关闭/入站 close 才 close）。
        Ok(request) => request,
        Err(e) => {
            zlog_warn!("构造到 {host}:{port} 的出站请求失败: {e}");
            return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Zen: 构造出站请求失败");
        }
    };
    // 2026-12-15 用户令：S-B5 T5-部分 + T5 / S-B5.2——新连接 h1 出站请求挂 1xx 回调（复用
    // 连接在 try_pooled_reuse 里另挂；h2 出站由 `h2_egress::send_on` 轮询 `poll_informational`）。
    // 入站带 `Expect: 100-continue` 时只对 h1 入站去重（hyper h1 服务端已自动回 100）；h2 入站
    // 不去重（h2 服务端不会自动回 100，见 `attach_interim_capture`）。
    attach_interim_capture(
        &mut outbound,
        interim_queue,
        inbound_expect_continue(&info),
        inbound_h2,
    );

    // 等响应头的超时按路径分开（Go 对照）：
    // - 无上游的 `requestTransport`：`responseHeaderTimeout = 3min`（`internal/proxy/proxy.go:27`）；
    // - 经上游的 chained Transport：`chainedResponseHeaderTimeout = 30s`
    //   （`internal/proxy/upstreamchain.go:62`，落在 `:200` 的 `t.ResponseHeaderTimeout`）。
    // 为什么必须分开：明文 forward 之后"上游接上但不回包"（审计 A8）如果沿用 3min，
    // 请求会一直挂着（实测客户端 50s 超时、且不再有 30s 收口的 502）。
    // 取两者较小值：只会收紧不会放宽——用户把 `response_header` 配得比 30s 更小时仍以用户配置为准
    // （规则 30：这里不是给配置加下限）。
    let header_timeout = if forwarding {
        ctx.opts
            .timeouts
            .upstream_connect
            .min(ctx.opts.timeouts.response_header)
    } else {
        ctx.opts.timeouts.response_header
    };
    // 诊断：出站请求是否带 `Connection: close`（当前恒为 1，作为“无复用”的计数锚点）。
    let uses_close = outbound
        .headers()
        .get(CONNECTION)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
    // 2026-12-11 出站连接池：新连接发送后把连接交给池（响应体完整读完自动归还）；
    // 池关闭 / 明文经上游 forward 时保持旧的一次性发送。
    let egress_pool = pool::global();
    let pool_key = pool_key(&ctx, &host, port, secure, direct);
    let h1_pool_key = format!("{pool_key}|alpn=h1|spec={}", spec_fingerprint());
    // 2026-12-15 用户令（S-B1.1 原样转发）：h1→h1 出站新建连接优先把入站原始头按原字节
    // 重放（首行/顺序/大小写/重复行/OWS）；算不出计划（h2 入站、HTTP/1.0、转发时
    // scheme/host/port 被改、升级请求等）则回退 A2/A3 重建，不改变既有行为。
    // 2026-12-16 用户令（m03973 没有死参数）：同 authority 的 URL 改写只重写请求行、头行照放。
    let raw_plan = captured_head.as_ref().and_then(|raw| {
        if filter_blocks_raw {
            return None;
        }
        // 2026-12-15 用户令（S-B4a 请求目标保真）：非转发用入站原始目标（过滤器未改写 URL
        // 时），转发用当前 absolute-form 目标；URL 被改写才回退归一化后的 URL。
        let expected = raw_expected_target(&info, forwarding).unwrap_or_else(|| {
            if forwarding {
                absolute_form(&info.url)
            } else {
                path_and_query(&info.url)
            }
        });
        raw_head::plan_raw_rewrite_with_delta(
            raw,
            forwarding,
            proxy_authorization.as_deref(),
            !forwarding && !egress_pool.enabled(),
            &expected,
            filter_delta,
        )
    });
    let response = match if forwarding || !egress_pool.enabled() {
        send_origin_request_with_raw(stream, outbound, header_timeout, raw_plan)
            .await
            .map(|response| response.map(boxed_incoming))
    } else {
        egress_pool.start_sweeper();
        egress_pool
            .send_h1_new(stream, h1_pool_key, outbound, header_timeout, raw_plan)
            .await
    } {
        // 统一成 `Response<RespBody>`：h1（Incoming）与 h2（RecvStream 包装）走同一个
        // [`finalize_response`]，不复制响应处理逻辑。
        Ok(response) => {
            log_req_timing(
                &info,
                &host,
                port,
                "h1",
                Some(t_connect_done),
                t_forward_start.elapsed(),
                None,
                uses_close,
                "none",
            );
            let (parts, body) = response.into_parts();
            let body = with_ttfb_probe(
                body,
                TtfbProbe::for_request(
                    &info,
                    &host,
                    port,
                    "h1",
                    t_forward_start,
                    Some(t_connect_done),
                    uses_close,
                ),
            );
            Response::from_parts(parts, body)
        }
        Err(e) => {
            log_req_timing(
                &info,
                &host,
                port,
                "h1",
                Some(t_connect_done),
                t_forward_start.elapsed(),
                None,
                uses_close,
                req_timing_err_kind(&e.to_string()),
            );
            let raw = os_error_code(&e);
            let mut response = upstream_error_response(&ctx, &info, &e, raw);
            // 2026-12-15 用户令（T5 / S-B5.2）：上游先回 1xx 再失败时，已捕获的 1xx 随错误响应挂出。
            attach_h2_interims_for_info(&mut response, &info);
            return response;
        }
    };
    // forward 模式下响应来自上游代理本身（可能带 407 的 `Proxy-Authenticate`）→ 原样中继。
    // 到这里说明该 host 的 MITM 出站链路是通的：清掉可能残留的透明租约（成功即自愈）。
    ctx.clear_transparent(&host);
    finalize_response(ctx, info, response, is_head, forwarding).await
}

// ===========================================================================
// 2026-12-11 出站连接池（owner: `sa-net-pool`）：池键与命中路径
// ===========================================================================

/// 池键的「上游身份 + scheme + host:port」段。
///
/// - `direct`：直连源站；
/// - `app-direct`：按应用分流的直连应用（`ProxyCtx::dial_direct`）；
/// - `chain:<host>:<port>`：经上游链（同一目标 host 经不同上游=不同连接，绝不混用）。
fn pool_key(ctx: &Arc<ProxyCtx>, host: &str, port: u16, secure: bool, direct: bool) -> String {
    let scheme = if secure { "https" } else { "http" };
    let scope = if direct {
        "app-direct".to_string()
    } else {
        match ctx.opts.upstream.as_ref() {
            Some(upstream) if !upstream.should_bypass(host, port) => {
                // 上游身份：`UpstreamTunnel` trait 没暴露配置地址，这里用隧道对象的
                // 进程内地址作身份。进程内唯一；配置热重载会建新对象→自动换新键，
                // 不会把旧上游的连接借给新上游。
                format!("chain:{:p}", Arc::as_ptr(upstream))
            }
            _ => "direct".to_string(),
        }
    };
    format!("{scope}|{scheme}|{host}:{port}")
}

/// 池复用资格（纯函数，便于单测）。2026-12-15 用户令：S-B4d T10 幂等门 + C5 明文池化。
///
/// * `raw_passthrough`：S-B4a 原始头透传路径不走池（保持既有行为）；
/// * T10：只允许幂等方法 `GET`/`HEAD`/`OPTIONS`（复用失败回退新建时不会重发非幂等请求；
///   `try_pooled_reuse` 里另有同样的兜底门）；
/// * C5：https（`secure`）始终可复用；明文只在「非 app-direct 且未走上游 forward」时复用
///   （明文经上游 forward 走一次性连接，不入池）。
fn pool_reuse_eligible(
    method: &Method,
    raw_passthrough: bool,
    secure: bool,
    direct: bool,
    plain_forwarding: bool,
) -> bool {
    !raw_passthrough
        && matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
        && (secure || (!direct && !plain_forwarding))
}

/// 当前任务作用域内的镜像 ClientHello 指纹（JA3）。规格不同的连接不互相复用，
/// 避免"把 A 客户端的 TLS 指纹连接借给 B 客户端"造成指纹语义漂移。
fn spec_fingerprint() -> String {
    tls_mimic::current_spec()
        .map(|spec| spec.ja3_hash())
        .unwrap_or_else(|| "no-spec".to_string())
}

/// 出站池命中尝试（dial/TLS 之前）：成功直接返回最终响应；未命中/复用失败返回 `None`，
/// 调用方继续走原有「新建连接」路径。只允许空体请求进入——失败可安全回退。
///
/// 2026-12-16 dup-ops H2：`info`/`host` 改为借用——未命中/复用失败路径不再克隆整个
/// `ReqInfo`（含 headers/extensions）与 host；只有真正命中、需要把所有权交给
/// [`finish_pool_hit`] 时才克隆一次 `info`（host 由 [`TtfbProbe::for_request`] 按字段拷贝）。
async fn try_pooled_reuse(
    ctx: Arc<ProxyCtx>,
    info: &ReqInfo,
    host: &str,
    port: u16,
    secure: bool,
    direct: bool,
    body_empty: bool,
) -> Option<Response<RespBody>> {
    // 2026-12-15 用户令：S-B4d T10 幂等门（调用方已门控；这里再守一层，防后续新增调用点绕过）：
    // 只有 GET/HEAD/OPTIONS 允许复用池连接（复用失败回退新建时不会重发非幂等请求）。
    if !matches!(info.method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return None;
    }
    if !body_empty {
        return None;
    }
    let egress_pool = pool::global();
    if !egress_pool.enabled() {
        return None;
    }
    egress_pool.start_sweeper();
    let is_head = info.method == Method::HEAD;
    let t_start = std::time::Instant::now();
    // 2026-12-15 用户令：S-B4d C5——`secure` 由调用方传入：明文键为 `...|http|...|alpn=h1|
    // spec=no-spec`，与 `forward` 新连接入池时的 `h1_pool_key` 同式（旧实现固定 secure=true
    // ⇒ 明文永远匹配不上池键，复用从未生效）。
    let base = pool_key(&ctx, host, port, secure, direct);
    let spec = spec_fingerprint();
    let header_timeout = ctx.opts.timeouts.response_header;

    // 1) h2：源站此前与该指纹规格协商过 h2 → 直接多路复用（跳过 TCP+TLS+h2 握手）。
    // 入站 h2 用与新建路径完全相同的参数解析（含 Chrome 预设回退），否则池键对不上。
    // 明文没有 h2 语义，仅 secure 路径尝试 h2 池复用（C5）。
    if secure {
        // 2026-12-16 用户令（m03973 没有死参数）：h1 入站也按界面配置解析 h2 池键——原实现用
        // `H2Prefs::default()` 拼键、而新建路径用 `resolved_prefs()`（Chrome 预设/配置），
        // 两键永不相等 → h1 入站→h2 池复用是死路径。统一用 `resolved_prefs()`。
        let prefs = h2_egress::resolved_prefs();
        let h2_key = format!("{base}|alpn=h2|spec={spec}|prefs={prefs:?}");
        if let Some(conn) = egress_pool.h2_acquire(&h2_key) {
            let mut request = match build_h2_request(&info, empty_body()) {
                Ok(request) => request,
                Err(e) => {
                    zlog_debug!("出站池：构造 h2 请求失败（回退新建）: {e}");
                    return None;
                }
            };
            if let Some(style) =
                h2_style::current_style().or_else(|| h2_style::fallback_style(&prefs))
            {
                // 池化路径只接受空体请求（见函数头 `body_empty` 门），因此固定不注入 PRIORITY
                // 字段（2026-12-14 根因修复，见 `docs/H2_RST_ROOTCAUSE.md`）。
                request
                    .extensions_mut()
                    .insert(style.to_h2_order_with(false));
            }
            match egress_pool
                .send_h2_conn(&conn, request, header_timeout, true)
                .await
            {
                Ok(response) => {
                    return Some(
                        finish_pool_hit(ctx, info.clone(), host, port, "h2", t_start, is_head, response)
                            .await,
                    );
                }
                Err(e) => {
                    // 复用失败：淘汰这条连接，回退新建（请求体为空，可安全重发）。
                    egress_pool.h2_remove(&conn);
                    zlog_debug!("出站池：h2 复用失败已淘汰，回退新建: {e}");
                    return None;
                }
            }
        }
    }

    // 2) h1：源站此前协商出 h1（同指纹规格）→ 复用空闲连接。池里存在 h1 连接本身
    // 就是"该源站在同指纹下协商过 h1"的证据，入站 h2 复用它等同于握手协商出 h1
    // （最新版 Go 交给 `http.Transport` 池化时同样会复用 h1 连接），不是降级。
    // 2026-12-15 用户令：S-B4d C5——明文（`secure=false`）池键由 `base` 的 scheme 段区分，
    // 构造出站请求也按 `secure` 走（旧实现固定 true，明文复用会按 https 默认端口/语义构造）。
    let h1_key = format!("{base}|alpn=h1|spec={spec}");
    if let Some(sender) = egress_pool.h1_acquire(&h1_key) {
        // 2026-12-16 用户令（m02490 动态化收尾）：复用连接的第 2+ 请求（重建路径）也由
        // `build_outbound_request` 从请求扩展里的入站 `RawHead` 还原 Host/Connection 与其余头原序；
        // 过滤器已把改后的 headers 写进 `info.headers`，重建即生效（参数签名不变）。
        let mut request = match build_outbound_request(&info, empty_body(), secure) {
            Ok(request) => request,
            Err(e) => {
                zlog_debug!("出站池：构造 h1 请求失败（回退新建）: {e}");
                return None;
            }
        };
        // 2026-12-15 用户令：S-B5 T5-部分 + T5 / S-B5.2——复用连接的请求同样挂 1xx 回调（回调在
        // 请求扩展上，hyper 客户端连接逐请求读取它）；h2 入站走结构化队列，按 `inbound_is_h2()`。
        attach_interim_capture(
            &mut request,
            info.extensions.get::<Arc<InterimQueue>>().cloned(),
            inbound_expect_continue(&info),
            h2_egress::inbound_is_h2(),
        );
        match egress_pool
            .send_h1_reused(sender, h1_key, request, header_timeout)
            .await
        {
            Ok(response) => {
                return Some(
                    finish_pool_hit(ctx, info.clone(), host, port, "h1", t_start, is_head, response)
                        .await,
                );
            }
            Err(e) => {
                zlog_debug!("出站池：h1 复用失败已丢弃，回退新建: {e}");
                return None;
            }
        }
    }

    None
}

/// 池命中后的收尾：计时日志（建连耗时按 0 记）→ TTFB 探针 → 清透明租约 → 统一响应处理。
///
/// 2026-12-16 dup-ops H2：`host` 改为借用（探针按字段拷一份）；信息只保留一次所有权，
/// 不再为探针克隆整份 `ReqInfo`。
async fn finish_pool_hit(
    ctx: Arc<ProxyCtx>,
    info: ReqInfo,
    host: &str,
    port: u16,
    proto: &'static str,
    t_start: std::time::Instant,
    is_head: bool,
    response: Response<RespBody>,
) -> Response<RespBody> {
    log_req_timing(
        &info,
        &host,
        port,
        proto,
        Some(std::time::Duration::ZERO),
        t_start.elapsed(),
        None,
        false,
        "none",
    );
    let (parts, body) = response.into_parts();
    let body = with_ttfb_probe(
        body,
        TtfbProbe::for_request(
            &info,
            host,
            port,
            proto,
            t_start,
            Some(std::time::Duration::ZERO),
            false,
        ),
    );
    let response = Response::from_parts(parts, body);
    ctx.clear_transparent(host);
    finalize_response(ctx, info, response, is_head, false).await
}

/// P1：h2 出站路径——发一次 HTTP/2 请求并把响应交回统一的响应处理。
///
/// 与 h1 路径的差别只有两处：请求用绝对 URI（h2 从中生成 `:scheme`/`:authority`/`:path`），
/// 以及响应头阶段的计时器（`header_timeout`，语义同 `send_origin_request`）。
async fn forward_h2(
    ctx: Arc<ProxyCtx>,
    info: ReqInfo,
    body: Incoming,
    direct: bool,
    stream: tls_mimic::MirrorStream<BoxedStream>,
) -> Response<RespBody> {
    let host = info.host().to_string();
    let port = info.url.port_or_known_default().unwrap_or(443);
    let is_head = info.method == Method::HEAD;
    // 诊断计时起点（lead 裁决②）：h2 出站路径；建连已在 `forward` 内完成，故 t_connect_ms 记 `-`。
    let t_h2_start = std::time::Instant::now();
    // P2 回退可行性：`Incoming` 不可克隆，只有空体请求能安全重放（实测触发 alert 的全是
    // GET；带体请求失败时如实 502，不静默重发可能非幂等的方法）。
    // GET/HEAD 即使 `is_end_stream()` 尚未为真也按可重放处理：浏览器 GET 不带请求体，
    // 这是 Chrome 场景里 99% 的请求；带体的 POST 不在回退范围（不静默重发非幂等请求）。
    let replayable =
        body.is_end_stream() || matches!(info.method, Method::GET | Method::HEAD);
    // P1（2026-12-14）：上游 RST 后"换连接重试一次"的适用判据。
    // 比 `replayable` 更紧：重试要用 `empty_body()` 重建请求，所以必须**已经确认没有请求体**
    // （`is_end_stream()` 为真），否则重放会把请求体丢掉；方法限 GET/HEAD（幂等、无体）。
    let retryable_body =
        body.is_end_stream() && matches!(info.method, Method::GET | Method::HEAD);
    // 入站 SETTINGS 没采集到时退回 Chrome 预设（仍走 h2，不退回 h1——源站已选 h2）。
    // 用 Chrome 预设代替 h2 crate 的空 SETTINGS，见 `docs/H2_FP_PRESETS.md` 的预设表。
    let prefs = h2_egress::resolved_prefs();
    // 2026-12-14（P1 根因修复）：无请求体的请求把 END_STREAM 并入 HEADERS，且不注入
    // HEADERS PRIORITY 字段——两者都是 B 站 CDN 回 RST_STREAM(INTERNAL_ERROR) 的独立触发因素
    // （帧级实测见 `docs/H2_RST_ROOTCAUSE.md`）。有体请求路径保持原样（HEADERS + DATA）。
    let no_request_body = body.is_end_stream();
    let mut request = match build_h2_request(&info, boxed_incoming(body)) {
        Ok(request) => request,
        Err(e) => {
            zlog_warn!("构造到 {host}:{port} 的 h2 出站请求失败: {e}");
            return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Zen: 构造出站请求失败");
        }
    };
    // P2：把入站 HEADERS 观察到的伪头/常规头顺序与优先级字段带给 vendor 版 h2 的编码器
    // （`HeaderOrder` 扩展）。抽成函数是为了让 P1 的 RST 重试路径与主路径用同一份注入逻辑
    // （含 `ZEN_H2_NO_STYLE` 诊断开关），否则重试请求会悄悄丢掉镜像样式、A/B 不可比。
    // 2026-12-29：END_STREAM 并入 HEADERS 的根因修复已在位，恢复 Chrome 的 HEADERS
    // PRIORITY 字段（无体请求也带），与 Chrome 实测一致；RST 回归见指纹审计文档。
    apply_h2_style(&mut request, &prefs, true);
    zlog_debug!(
        "出站 HTTP/2 到 {host}:{port}（源站 ALPN=h2，SETTINGS 跟随入站: {:?}）",
        prefs
    );
    // 经上游链的 h2 出站与 h1 同口径收紧（Go `upstreamchain.go:62 chainedResponseHeaderTimeout=30s`）。
    // 旧实现沿用无链路的 3min：上游接上但不回包时，h2 请求会比 h1 多挂 150s，
    // 客户端早已 pending 超时、代理还在等（真机 `timeout_pending` 的主要挂起源之一）。
    // 取 min 只会收紧、不会放宽：用户把 `response_header` 配得比链式值更小时仍以用户配置为准（规则30）。
    let via_upstream_chain = !direct
        && ctx
            .opts
            .upstream
            .as_ref()
            .is_some_and(|u| !u.should_bypass(&host, port));
    let header_timeout = if via_upstream_chain {
        ctx.opts
            .timeouts
            .upstream_connect
            .min(ctx.opts.timeouts.response_header)
    } else {
        ctx.opts.timeouts.response_header
    };
    // 诊断探针开关（默认关闭，不属于任何失败路径的自动动作）：显式设置 `ZEN_H1_ONLY=1`
    // 时把 h2 出站请求改走"镜像 TLS + HTTP/1.1"，用于判定"同一源站 h1 能通、h2 不通"。
    // 注意：它发生在握手已协商出 h2 之后，是人工判别实验，不是协议降级策略。
    if std::env::var_os("ZEN_H1_ONLY").is_some() {
        zlog_warn!(
            "[probe] ZEN_H1_ONLY 生效：{host}:{port} 强制 HTTP/1.1 出站（镜像 ClientHello + ALPN=http/1.1；仅诊断用）"
        );
        let attempt = h1_egress_forced(&ctx, &info, &host, port, direct, header_timeout).await;
        return match attempt {
            Ok(response) => finalize_response(ctx, info, response, is_head, false).await,
            Err(e) => {
                zlog_warn!("[probe] 强制 h1 失败原文: {e:?}");
                let raw = os_error_code(&e);
                let mut response = upstream_error_response(&ctx, &info, &e, raw);
                // 2026-12-15 用户令（T5 / S-B5.2）：诊断通道已捕获的 1xx 随错误响应挂出，不丢。
                attach_h2_interims_for_info(&mut response, &info);
                response
            }
        };
    }
    // 帧级对拍诊断（`ZEN_H2_DUMP=<dir>`）：把写向源站的 h2 明文原样落盘（纯旁路；
    // 未设置该变量时 `file=None`，只多一层零开销转发，不改变任何时序）。
    let dump = h2_egress::open_egress_dump(&format!("{host}-{port}"));
    let (stream, frame_trace) = h2_egress::EgressTap::new(stream, dump);
    // 2026-12-11 出站连接池：新建的 h2 连接交给池（一条连接可并发多流），
    // 后续请求可在 dial/TLS 之前直接命中池，跳过整段握手。
    let egress_pool = pool::global();
    let h2_pool_key = format!(
        "{}|alpn=h2|spec={}|prefs={:?}",
        pool_key(&ctx, &host, port, true, direct),
        spec_fingerprint(),
        prefs
    );
    egress_pool.start_sweeper();
    let send_result = async {
        let mut sender = tokio::time::timeout(header_timeout, h2_egress::connect(stream, &prefs))
            .await
            .map_err(|_| {
                boxed_err(format!("h2 出站等待响应头超时（{header_timeout:?}）"))
            })??;
        let pooled = egress_pool.h2_insert(h2_pool_key, sender.clone());
        let result = egress_pool
            .send_h2_new(&mut sender, request, header_timeout, no_request_body)
            .await;
        if result.is_err() {
            if let Some(conn) = pooled {
                egress_pool.h2_remove(&conn);
            }
        }
        result
    }
    .await;
    // P1（2026-12-14）：上游发起的 RST_STREAM（`remote=true`）后，对可安全重放的空体
    // GET/HEAD **换一条新连接重试一次**。不重试超时 / IO / 库内判定类错误（重试无意义），
    // 不重放带体请求与非幂等方法。失败连接已在上面的 `result.is_err()` 分支里 `h2_remove`。
    let send_result = match send_result {
        Err(e) if retryable_body && h2_egress::is_remote_rst(e.as_ref()) => {
            // 2026-12-16 用户令（T5 / S-B5.2 补丁）：重试前清除失败尝试已捕获的 1xx——重试沿用
            // 同一队列，不清会把首次尝试的 103 与重试再收到的 103 一起下发（[103,103]）；
            // 重试也失败时 502 只带重试那次已捕获的 1xx（不重复、不丢）。
            if let Some(queue) = info.extensions.get::<Arc<InterimQueue>>() {
                queue.clear();
            }
            zlog_warn!(
                "event=h2_rst_retry host={host}:{port} url={} reason={e}",
                info.url
            );
            h2_retry_after_rst(&ctx, &info, &prefs, &host, port, direct, header_timeout).await
        }
        other => other,
    };
    let response = match send_result {
        Ok(response) => {
            log_req_timing(
                &info,
                &host,
                port,
                "h2",
                None,
                t_h2_start.elapsed(),
                None,
                false,
                "none",
            );
            let (parts, body) = response.into_parts();
            let body = with_ttfb_probe(
                body,
                TtfbProbe::for_request(&info, &host, port, "h2", t_h2_start, None, false),
            );
            Response::from_parts(parts, body)
        }
        Err(e) => {
            // 用户令（2026-12-10）：「禁止 h2 回退，这样会造成一些疑难杂症很难被发现」。
            // h2 试过且失败（帧错误/GOAWAY/alert/流控卡死/超时）一律**原样报错**：
            // 不换握手、不换协议、不记忆站点；stage/reason/host/错误码/可重放性全部进日志，
            // 让故障在日志与错误页里可见，而不是被悄悄改说 h1 掩盖。
            let stage = h2_egress::failure_stage(e.as_ref());
            let raw = os_error_code(&e);
            // 用户令（2026-12-11，m00977）：入站 h2 已选 h2 通道后失败，**禁止回退 h1**；
            // 固定记 `event=h2_egress_failed ... fallback=denied`，便于日志检索与验收断言。
            zlog_warn!(
                "event=h2_egress_failed stage={stage} host={host}:{port} origin_alpn=Some(\"h2\") raw={raw:?} replayable={replayable} reason={e} fallback=denied"
            );
            // 帧级对拍（info 级、脱敏）：只记帧类型序列，不含头值/载荷。
            // 用途：`wrong_frame_sequence` 等"对端判定我们帧序非法"的错误，靠这两行即可
            // 判断差异出在协商（SETTINGS/WU）还是请求（HEADERS/DATA）阶段。
            zlog_info!(
                "h2_egress_frames host={host}:{port} out={} in={}",
                frame_trace.outbound_summary(),
                frame_trace.inbound_summary()
            );
            log_req_timing(
                &info,
                &host,
                port,
                "h2",
                None,
                t_h2_start.elapsed(),
                None,
                false,
                "h2",
            );
            let mut response = upstream_error_response(&ctx, &info, &e, raw);
            // 2026-12-15 用户令（T5 / S-B5.2）：同 `forward` 错误分支，已捕获的 1xx 不丢。
            attach_h2_interims_for_info(&mut response, &info);
            return response;
        }
    };
    // h2 出站成功＝该 host 的 MITM 链路通畅，清掉可能残留的透明租约（成功即自愈）。
    ctx.clear_transparent(&host);
    finalize_response(ctx, info, response, is_head, false).await
}





/// P2 HeaderOrder 注入：把入站观察到的伪头/常规头顺序与 HEADERS 优先级字段交给 vendor h2 编码器。
///
/// 并发流 FIFO 错位导致样式没采到时，对 Chrome 参数回退到 Chrome 默认形态（伪头序 +
/// HEADERS 优先级字段）；其他浏览器保持 h2 默认顺序。
/// 诊断探针（2026-12-14）：`ZEN_H2_NO_STYLE=1` 时跳过注入（不镜像伪头序/常规头序/HEADERS
/// 优先级字段），用于判定 bilibili s1 的 `RST_STREAM(INTERNAL_ERROR)` 是否由优先级字段触发。
/// 默认不设＝行为不变。
///
/// `with_priority`：2026-12-14 曾因无体请求约 12% RST 而传 `false`（`docs/H2_RST_ROOTCAUSE.md`）；
/// 当时 END_STREAM 并入 HEADERS 的根因修复已落地，2026-12-29 起恢复 `true`（Chrome 的
/// HEADERS 带 PRIORITY 字段），RST 是否复发按真机实测复核。
fn apply_h2_style<B>(request: &mut Request<B>, prefs: &h2_egress::H2Prefs, with_priority: bool) {
    if std::env::var_os("ZEN_H2_NO_STYLE").is_none() {
        if let Some(style) = h2_style::current_style().or_else(|| h2_style::fallback_style(prefs)) {
            request
                .extensions_mut()
                .insert(style.to_h2_order_with(with_priority));
        }
    }
}

/// P1（2026-12-14）：上游 `RST_STREAM` 后的一次性重试——重拨 + 镜像握手 + **新建** h2 连接。
///
/// 与主路径的差异只有两条：①永远新建连接、不碰池（失败的那条已被 `h2_remove` 淘汰）；
/// ②重试连接若没协商出 h2，直接失败返回——**不在这里降级 h1**（用户令 2026-12-10：
/// h2 失败必须原样报错，不能让协议切换掩盖故障）。
async fn h2_retry_after_rst(
    ctx: &Arc<ProxyCtx>,
    info: &ReqInfo,
    prefs: &h2_egress::H2Prefs,
    host: &str,
    port: u16,
    direct: bool,
    header_timeout: std::time::Duration,
) -> StdResult<Response<RespBody>> {
    let stream = dial_for_retry(ctx, host, port, direct).await?;
    let tls = ctx.tls_connect(stream, host, port).await?;
    let io: tls_mimic::MirrorStream<BoxedStream> = match tls {
        OutboundTls::Mirror(stream) if stream.alpn_protocol() == Some(b"h2") => *stream,
        other => {
            let alpn = match &other {
                OutboundTls::Mirror(stream) => stream
                    .alpn_protocol()
                    .map(|proto| String::from_utf8_lossy(proto).into_owned()),
                OutboundTls::Rustls(_) => None,
            };
            return Err(boxed_err(format!(
                "h2 RST 重试：{host}:{port} 重连未协商出 h2（alpn={alpn:?}），不降级、不二次重试"
            )));
        }
    };
    let mut sender = tokio::time::timeout(header_timeout, h2_egress::connect(io, prefs))
        .await
        .map_err(|_| boxed_err(format!("h2 RST 重试等待 h2 握手超时（{header_timeout:?}）")))??;
    let mut request = build_h2_request(info, empty_body())?;
    // 重试只对空体 GET/HEAD 生效（调用方判据 `retryable_body`）；样式与主路径一致（含 PRIORITY）。
    apply_h2_style(&mut request, prefs, true);
    match tokio::time::timeout(
        header_timeout,
        h2_egress::send_on(&mut sender, request, None, true),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(boxed_err(format!(
            "h2 RST 重试等待响应头超时（{header_timeout:?}）"
        ))),
    }
}

/// 强制 h1 诊断通道（**只给 `ZEN_H1_ONLY` 手工开关用；默认路径没有调用点**）。
///
/// 用户令（2026-12-10）：h2 请求失败必须原样报错——不在同一请求上重试/改说 HTTP/1.1
/// （协议选择只在镜像握手时按源站 ALPN 协商结果做一次，见 `forward` 的 match 分支）。
/// 本函数因此只剩一个入口：显式设置 `ZEN_H1_ONLY=1` 时把请求改走 HTTP/1.1，用于判别实验
/// （"同一源站 h1 能通、h2 不通"）；它不是任何失败分支的自动动作。
///
/// 实现要点：**镜像 ClientHello + ALPN 只留 `http/1.1`**（`MirrorSpec::spec_with_alpn`），
/// 保留镜像指纹；用 rustls 默认 hello 会被源站/中间层按非 h1 回（实测 7 例里 4 例
/// `invalid HTTP version parsed`）。
async fn h1_egress_forced(
    ctx: &Arc<ProxyCtx>,
    info: &ReqInfo,
    host: &str,
    port: u16,
    direct: bool,
    header_timeout: std::time::Duration,
) -> StdResult<Response<RespBody>> {
    let stream = dial_for_retry(ctx, host, port, direct).await?;
    // P2-③：**镜像 ClientHello + ALPN 只留 http/1.1**。不能用 `with_spec(None)`（rustls 默认
    // hello）去说 h1——2026-12-10 实测那样 7 例里 4 例返回 `invalid HTTP version parsed`
    // （指纹一变源站/中间层的响应就不按 h1 回），而且丢了镜像指纹。
    let Some(spec) = tls_mimic::current_spec() else {
        return Err(boxed_err(
            "h1 诊断通道：当前任务作用域内没有镜像 ClientHello 可改 ALPN（非 MITM 路径）",
        ));
    };
    let h1_spec = Arc::new(tls_mimic::MirrorSpec::spec_with_alpn(
        spec.as_ref(),
        &[b"http/1.1"],
    ));
    let tls = tls_mimic::with_spec(Some(h1_spec), ctx.tls_connect(stream, host, port)).await?;
    zlog_debug!(
        "h1 诊断通道到 {host}:{port} 的镜像握手完成（ALPN={:?}）",
        match &tls {
            OutboundTls::Mirror(s) => s.alpn_protocol().map(|p| String::from_utf8_lossy(p).to_string()),
            OutboundTls::Rustls(_) => None,
        }
    );
    // 2026-12-15 用户令（S-B1.1）：Connection 行由 builder 策略给出（强制重拨诊断通道用 close）。
    let mut request = build_h1_request(
        info,
        empty_body(),
        true,
        false,
        None,
        ConnPolicy::Close,
        h2_egress::inbound_is_h2(),
    )?;
    // 2026-12-15 用户令：S-B5 T5-部分——诊断 h1 通道同样挂 1xx 回调（与主路径一致）。
    attach_interim_capture(
        &mut request,
        info.extensions.get::<Arc<InterimQueue>>().cloned(),
        inbound_expect_continue(info),
        h2_egress::inbound_is_h2(),
    );
    let response = send_origin_request(Box::new(tls), request, header_timeout).await?;
    Ok(response.map(boxed_incoming))
}

/// 回退路径的重拨：与主路径同一上游/直连语义（direct 应用绝不走上游链）。
async fn dial_for_retry(
    ctx: &Arc<ProxyCtx>,
    host: &str,
    port: u16,
    direct: bool,
) -> StdResult<BoxedStream> {
    if direct {
        ctx.dial_direct(host, port).await
    } else {
        ctx.dial_target(host, port).await
    }
}

/// 构造 h2 出站请求：绝对 URI 承担 `:scheme`/`:authority`/`:path`，因此不再写 `Host`
/// 头（否则 h2 会同时发 `:authority` 与 `host` 两个来源），并清掉连接级专用头。
fn build_h2_request(info: &ReqInfo, body: RespBody) -> StdResult<Request<RespBody>> {
    let mut headers = info.headers.clone();
    // 2026-12-15 用户令：S-B5 G1——h2 出站不能照搬 `remove_hop_headers`：RFC 9113 允许
    // `TE: trailers` 与 `Trailer`（h2 上游用它们协商/声明 trailers），旧实现把两者一并删掉
    // 导致 h2 出站丢失 trailers 语义。这里改为逐项过滤：`Trailer` 保留；`TE` 仅当其值只含
    // `trailers`（逗号分隔、trim、大小写不敏感）时保留，其余值（如 gzip）删除；其余逐跳头
    // 与 `Connection` 列名照删；`remove_hop_headers` 本身不动（其它路径复用）。
    let connection_listed: Vec<HeaderName> = headers
        .get(CONNECTION)
        .and_then(|value| value.to_str().ok())
        .map(|raw| {
            raw.split(',')
                .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
                .collect()
        })
        .unwrap_or_default();
    for name in connection_listed {
        headers.remove(name);
    }
    for hop in HOP_HEADERS {
        if hop == "te" || hop == "trailer" {
            continue;
        }
        headers.remove(hop);
    }
    let te_values: Vec<HeaderValue> = headers.get_all(TE).iter().cloned().collect();
    headers.remove(TE);
    for value in te_values {
        if te_value_is_only_trailers(&value) {
            headers.append(TE, value);
        }
    }
    headers.remove(HOST);
    // 2026-12-15 用户令（S-B4a 请求目标保真）：h2 出站 `:path` 也用原始目标（仅 origin-form，
    // 例如 h1 入站带 `.`/`..` 时）；原始目标无法构成合法绝对 URI（反斜杠/非 ASCII 等）回退 URL。
    let scheme = info.url.scheme();
    // 2026-12-16 用户令（m03973 没有死参数）：`OPTIONS *` 的 `:path` 必须是 `*`（RFC 9113
    // §8.3.1），不能被 `starts_with('/')` 过滤成 `/`；用无路径的 scheme://authority 构造 Uri，
    // h2 客户端（h2 crate `Pseudo::request`）对 OPTIONS 且无 path_and_query 的 URI 会发 `:path: *`。
    let options_star = info.method == Method::OPTIONS
        && raw_expected_target(info, false).as_deref() == Some("*");
    let raw_path = if options_star {
        String::new()
    } else {
        raw_expected_target(info, false)
            .filter(|t| t.starts_with('/'))
            .unwrap_or_else(|| path_and_query(&info.url))
    };
    // 2026-12-15 用户令（S-B4b Host 原值/`:authority`/显式端口）：`:authority` 优先回放入站
    // Host/`:authority` 原值（Go http2 Transport 用 `req.Host` 作 `:authority`）；含空白或
    // 无法构成合法 URI 时回退 URL 的 host:port（不因 :authority 异常而拒绝请求）。
    let original_uri = info
        .original_authority
        .as_deref()
        .map(str::trim)
        .filter(|a| {
            !a.is_empty() && !a.bytes().any(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        })
        .and_then(|authority| {
            format!("{scheme}://{authority}{raw_path}")
                .parse::<http::Uri>()
                .ok()
        });
    let uri: http::Uri = match original_uri {
        Some(uri) => uri,
        None => {
            let host = info.url.host_str().unwrap_or_default();
            let authority = match info.url.port() {
                Some(p) => format!("{host}:{p}"),
                None => host.to_string(),
            };
            format!("{scheme}://{authority}{raw_path}")
                .parse::<http::Uri>()
                .or_else(|_| info.url.as_str().parse::<http::Uri>())
                .map_err(|e| boxed_err(format!("h2 出站 URL 非法（{}）: {e}", info.url)))?
        }
    };
    let mut builder = Request::builder()
        .method(info.method.clone())
        .uri(uri)
        .version(Version::HTTP_2);
    for (name, value) in headers.iter() {
        builder = builder.header(name, value);
    }
    let mut request = builder
        .body(body)
        .map_err(|e| boxed_err(format!("构造 h2 出站请求失败: {e}")))?;
    if options_star {
        // 2026-12-16 用户令（m03973 没有死参数）：`OPTIONS *` 在 h2 出站要发 `:path: *`；`http::Uri`
        // 不能表达"带 authority 的空路径"（会被补成 `/`），故用 vendor h2 的 `ext::PathStar`
        // 在 h2 客户端 encode 时把 `:path` 盖成 `*`（见 `third_party/h2-0.4.21/src/ext.rs`）。
        request.extensions_mut().insert(h2::ext::PathStar);
    }
    // 2026-12-15 用户令（T5 / S-B5.2）：把本请求的 1xx 队列随出站 h2 请求带给
    // `h2_egress::send_on`（等响应头期间轮询 `poll_informational` 并追加 1xx）。
    if let Some(queue) = info.extensions.get::<Arc<InterimQueue>>() {
        request.extensions_mut().insert(queue.clone());
    }
    Ok(request)
}

/// 把 `hyper::body::Incoming` 包成统一的 `BoxBody`（保留流式特性，不整体缓冲请求体）。
pub(crate) fn boxed_incoming(body: Incoming) -> RespBody {
    body.map_err(|e| -> BoxErr { Box::new(e) }).boxed()
}

/// 出站 h1 请求头里 `Connection` 行的策略（2026-12-15 用户令：S-B1.1 原样转发）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnPolicy {
    /// 浏览器习惯：`Connection: keep-alive` 放在第二行。
    KeepAlive,
    /// 明确告知源站用完即关（池关闭 / 强制重拨 / 入站 close）。
    Close,
    /// 入站本来就没有 `Connection` 行（如最小合成客户端）：不凭空新增，
    /// 保持与直连一致的头部形状（多送一个直连没发过的头会被对拍记为差异）。
    Omit,
}

impl ConnPolicy {
    fn as_str(self) -> Option<&'static str> {
        match self {
            ConnPolicy::KeepAlive => Some("keep-alive"),
            ConnPolicy::Close => Some("close"),
            ConnPolicy::Omit => None,
        }
    }
}

/// 计算本次出站 h1 请求该带什么 `Connection` 行。
///
/// 2026-12-16 用户令（m03973 没有死参数 + 极尽可能使用原请求细节）：只有入站/协议确实需要
/// 才写 Connection，不再因池关闭/转发而替原请求改值或补行：
/// - h2 入站：没有 Connection 头，但浏览器走 h2 时对应 h1 直连基线就是 `keep-alive` → 生成；
/// - h1 入站有 Connection：含 `close` 令牌 → `close`；否则 `keep-alive`（入站就是持久语义）；
/// - h1 入站没有 Connection：`Omit`（HTTP/1.1 默认持久连接；原请求没写就不补，池关闭时
///   也用后即关由客户端侧负责，不再改写成 close）。
fn choose_conn_policy(info: &ReqInfo, inbound_h2: bool) -> ConnPolicy {
    let mut has_conn = false;
    let mut wants_close = false;
    for value in info.headers.get_all(CONNECTION).iter() {
        has_conn = true;
        if let Ok(text) = value.to_str() {
            if text
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
            {
                wants_close = true;
            }
        }
    }
    if inbound_h2 {
        return ConnPolicy::KeepAlive;
    }
    if has_conn {
        if wants_close {
            ConnPolicy::Close
        } else {
            ConnPolicy::KeepAlive
        }
    } else {
        ConnPolicy::Omit
    }
}

/// 出站请求行/`:path` 的目标选择（2026-12-15 用户令：S-B4a 请求目标保真）。
///
/// 仅当入站原始目标归一化后与当前 `info.url` 完全一致（过滤器没有改写 URL）才返回原目标：
/// - 非转发：`/a/../b/./c?x=1`、含反斜杠、原始 UTF-8 路径逐字节回放；`OPTIONS *` 返回 `*`
///   （仅当 URL 仍为源站根，过滤器改成别的路径后不再回放）；
/// - 转发：返回 `absolute_form(&info.url)`（命中时 `plan_raw_rewrite` 保留原 absolute-form 行）。
///
/// 返回 None 表示 URL 已被改写或没有原始目标，调用方回退 `path_and_query(&info.url)`。
fn raw_expected_target(info: &ReqInfo, forwarding: bool) -> Option<String> {
    if forwarding {
        return Some(absolute_form(&info.url));
    }
    let raw = info.raw_target.as_deref()?;
    if raw == "*" {
        return (info.url.path() == "/" && info.url.query().is_none()).then(|| "*".to_string());
    }
    if !raw.starts_with('/') || raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == b' ') {
        return None;
    }
    // 对账：把原始目标按当前 scheme/authority 重新拼 URL，归一化后必须等于当前 info.url，
    // 才证明过滤器没有改写 URL（此时回放原目标不会偏离 rewrite 结果）。
    let scheme = info.url.scheme();
    let host = info.url.host_str()?;
    let authority = match info.url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let candidate = format!("{scheme}://{authority}{raw}");
    match Url::parse(&candidate) {
        Ok(parsed) if parsed == info.url => Some(raw.to_string()),
        _ => None,
    }
}

/// 出站 h1 请求的公共构造（A2 保序 + Connection 策略 + A3 扩展搬运）。
fn build_h1_request(
    info: &ReqInfo,
    body: RespBody,
    secure: bool,
    forwarding: bool,
    proxy_authorization: Option<&str>,
    policy: ConnPolicy,
    inbound_h2: bool,
) -> StdResult<Request<RespBody>> {
    let default_port = if secure { 443 } else { 80 };
    let port = info.url.port_or_known_default().unwrap_or(default_port);
    let host = info.host().to_string();

    // 2026-12-16 用户令（m02490 动态化收尾）：有入站 `RawHead`（h1 入站：池复用第 2+ 请求、
    // 过滤器改动后的回退等）时，Host/Connection 与其余头都按入站原始行序摆（Host 在原来的
    // 位置，不再强制首行）；h2 入站无原始行序，保持 Host 首行、Connection 次行、其余按入站头序，
    // 并按 Chrome h1 直连基准丢 `priority`、回补 `TE: trailers`、按 `h2_case` 表合成头名大小写
    // （2026-12-16 用户令 m03973「没有死参数」）。
    // 过滤器改后的 headers 以 `info.headers` 为准（删/改/增都在原位或末尾）；逐跳头照旧剔除。
    let ordered = info
        .extensions
        .get::<raw_head::RawHead>()
        .and_then(raw_head::raw_header_name_order);
    let header_fields: Vec<(HeaderName, HeaderValue)> = match ordered {
        Some(order) => ordered_h1_headers(info, &host, port, default_port, policy, &order)?,
        None => {
            // 2026-12-16 用户令（m03973 没有死参数）：h2 入站有 h2 线序（h2_style）时按线序
            // （重复头交错位保持）输出；无 style 复用 HeaderMap 迭代序＋priority/TE 规则。
            let (host_value, list) = if inbound_h2 {
                ordered_h2_headers(info, &host, port, default_port)?
            } else {
                ordered_non_hop_headers(info, &host, port, default_port, false)?
            };
            let mut fields: Vec<(HeaderName, HeaderValue)> = Vec::with_capacity(list.len() + 2);
            fields.push((HOST, host_value));
            if let Some(conn) = policy.as_str() {
                fields.push((CONNECTION, HeaderValue::from_static(conn)));
            }
            fields.extend(list);
            fields
        }
    };
    // 2026-12-15 用户令（S-B4a 请求目标保真）：池复用/无原始头回退 A2 时也回放原始目标
    // （`.`/`..`、反斜杠、原始 UTF-8、`OPTIONS *`）；过滤器改写 URL 后回退归一化后的 URL。
    let target = raw_expected_target(info, forwarding).unwrap_or_else(|| {
        if forwarding {
            absolute_form(&info.url)
        } else {
            path_and_query(&info.url)
        }
    });
    let mut builder = Request::builder()
        .method(info.method.clone())
        .uri(target)
        .version(Version::HTTP_11);
    for (name, value) in header_fields {
        builder = builder.header(name, value);
    }
    if forwarding {
        if let Some(value) = proxy_authorization {
            builder = builder.header(
                HeaderName::from_static("proxy-authorization"),
                HeaderValue::from_str(value)
                    .map_err(|e| boxed_err(format!("Proxy-Authorization 头非法: {e}")))?,
            );
        }
    }
    let mut request = builder
        .body(body)
        .map_err(|e| boxed_err(format!("构造出站请求失败: {e}")))?;
    // 2026-12-15 用户令（S-B1.1 A3）：入站请求的扩展（hyper `HeaderCaseMap` 等）整包带到
    // 出站编码器；配合出站握手 `title_case_headers(true)`，h1→h1 可保持原头名大小写。
    let mut extensions = info.extensions.clone();
    // 2026-12-16 用户令（m03973 没有死参数）：h2 入站没有头名大小写（h2 线上恒小写）；h2→h1
    // 回退按冻结表 `h2_case/mapping_table.json` 合成 Chrome h1 直连形状（同 `h2_case_plan.md`
    // §3.2 第 5 条）；h1 入站保留 hyper `HeaderCaseMap`（`preserve_header_case(true)`）不动。
    if inbound_h2 && extensions.get::<hyper::ext::HeaderCaseMap>().is_none() {
        extensions.insert(h2_case::build_synthetic_case_map(&info.headers));
    }
    *request.extensions_mut() = extensions;
    Ok(request)
}

/// 用改写后的 `ReqInfo` 重建出站请求（h1 入站按原始行序；h2 入站 Host 首行 + Connection 次行，
/// 丢弃 `priority`、`te` 回补 `TE: trailers`、头名大小写按 `h2_case` 表合成）。
pub(crate) fn build_outbound_request(
    info: &ReqInfo,
    body: RespBody,
    secure: bool,
) -> StdResult<Request<RespBody>> {
    let policy = choose_conn_policy(info, h2_egress::inbound_is_h2());
    build_h1_request(info, body, secure, false, None, policy, h2_egress::inbound_is_h2())
}

/// origin-form 的 path + query（出站请求行用）。
pub(crate) fn path_and_query(url: &Url) -> String {
    let mut out = String::with_capacity(url.path().len() + 8);
    if url.path().is_empty() {
        out.push('/');
    } else {
        out.push_str(url.path());
    }
    if let Some(query) = url.query() {
        out.push('?');
        out.push_str(query);
    }
    out
}

/// 构造 **absolute-form** 的出站请求（明文 HTTP 经上游 forward，Go `Transport.Proxy` 语义）。
///
/// 与 [`build_outbound_request`] 的差异只有两处：请求行用完整 URL
/// （`GET http://host/path HTTP/1.1`），并附加上游自己的 `Proxy-Authorization`。
/// 客户端自带的 `Proxy-Authorization` 是给 Zen 的、不属于上游：
/// [`remove_hop_headers`] 已把它清掉，随后只写上游配置里的凭据。
pub(crate) fn build_forward_request(
    info: &ReqInfo,
    body: RespBody,
    proxy_authorization: Option<&str>,
) -> StdResult<Request<RespBody>> {
    // 2026-12-16 用户令（m03973 没有死参数）：forward 不再强制 close，也不替无 Connection 的
    // 原请求补 keep-alive；入站写了什么按什么（h1 重建路径由 choose_conn_policy 决定）。
    let policy = choose_conn_policy(info, false);
    build_h1_request(info, body, false, true, proxy_authorization, policy, false)
}

/// absolute-form 请求目标：`http://host[:port]/path?query`。
///
/// 不含 userinfo 与 fragment：客户端若在绝对 URI 里塞了 `user:pass@`，不能把它外泄给上游。
pub(crate) fn absolute_form(url: &Url) -> String {
    let default_port = 80;
    let host = url.host_str().unwrap_or_default();
    let port = url.port_or_known_default().unwrap_or(default_port);
    format!(
        "http://{}{}",
        connect::format_authority(host, port, default_port),
        path_and_query(url)
    )
}

/// 用一条一次性连接把请求发给源站，返回响应头与流式响应体。
///
/// `header_timeout` 覆盖「握手 + 写请求 + 等响应头」三段的合计耗时，对应
/// Go `Transport.ResponseHeaderTimeout`（proxy.go:27 = 3min；经上游链路 30s）。
/// 少了它，源站接受连接却永不回包的场景会永久挂住这条请求。
pub(crate) async fn send_origin_request(
    stream: BoxedStream,
    request: Request<RespBody>,
    header_timeout: std::time::Duration,
) -> StdResult<Response<Incoming>> {
    send_origin_request_with_raw(stream, request, header_timeout, None).await
}

/// 同 [`send_origin_request`]，但可在新连接首个请求上重放原始头字节（2026-12-15 用户令 S-B1.1）。
pub(crate) async fn send_origin_request_with_raw(
    stream: BoxedStream,
    request: Request<RespBody>,
    header_timeout: std::time::Duration,
    raw_plan: Option<Vec<u8>>,
) -> StdResult<Response<Incoming>> {
    let io = TokioIo::new(raw_head::RawHeadRewriteIo::new(stream, raw_plan));
    let exchange = async move {
        // 2026-12-15 用户令（S-B1.1 A3）：无原头可重放（h2 入站等）时按 Title-Case 输出；
        // 有入站 HeaderCaseMap 扩展时 hyper 优先用原大小写（hyper role.rs Client::encode）。
        let mut hb = hyper::client::conn::http1::Builder::new();
        hb.title_case_headers(true);
        let (mut sender, connection) = hb
            .handshake::<_, RespBody>(io)
            .await
            .map_err(|e| {
                Box::new(ZenError::with_source(
                    ErrorKind::Network,
                    "与源站建立 HTTP/1.1 连接失败",
                    e,
                )) as BoxErr
            })?;
        // 连接驱动任务独立跑：101/WebSocket 升级也必须靠它持续 poll。
        tokio::spawn(async move {
            if let Err(e) = connection.with_upgrades().await {
                zlog_debug!("源站连接结束: {e}");
            }
        });
        sender.send_request(request).await.map_err(|e| {
            Box::new(ZenError::with_source(
                ErrorKind::Network,
                "发送请求到源站失败",
                e,
            )) as BoxErr
        })
    };
    match tokio::time::timeout(header_timeout, exchange).await {
        Ok(result) => result,
        Err(_) => Err(boxed_err(format!(
            "等待源站响应头超时（{}s）",
            header_timeout.as_secs()
        ))),
    }
}

/// 读完整正文但最多 `limit` 字节；超限即截断并返回 `true`（调用方负责告警）。
///
/// 为什么不直接用 `BodyExt::collect`：`collect` 对端给多少读多少，
/// 一个 500MB 的拒绝响应就能把内存吃光（N-13：WebSocket 非 101 分支曾如此）。
pub(crate) async fn collect_incoming_capped(
    body: Incoming,
    limit: usize,
    what: &str,
) -> (bytes::Bytes, bool) {
    use http_body_util::BodyExt;
    let mut body = body;
    let mut buf: Vec<u8> = Vec::new();
    let mut truncated = false;
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(frame) => {
                if let Ok(data) = frame.into_data() {
                    let room = limit.saturating_sub(buf.len());
                    if data.len() > room {
                        buf.extend_from_slice(&data[..room]);
                        truncated = true;
                        break;
                    }
                    buf.extend_from_slice(&data);
                }
            }
            Err(e) => {
                zlog_warn!("读取{what}正文失败: {e}");
                break;
            }
        }
    }
    (bytes::Bytes::from(buf), truncated)
}

/// 需要整段正文的响应类型：**只有 main-frame 文档导航 + HTML 类**。
///
/// 依据（Go 原版为准；2026-12-11 lead 裁决①：按真源对齐，不走“放弃正文过滤”那条路）：
/// - `zen-desktop/internal/filter/filter.go:378-395`：`isDocumentNavigation` 成立才读正文做注入；
/// - `zen-desktop/internal/networkrules/networkrules.go:86-95`：`ModifyRes` 无候选响应规则
///   就直接返回、根本不读正文；
/// - `zen-desktop/internal/proxy/proxy.go:583-597`：`writeResp` 先 `WriteHeader` 再 `io.Copy`
///   流式拷正文，默认不缓冲。
///
/// 因此判据从"按 media type 白名单"收紧为"**文档导航**才缓冲"：播放器 JS、`youtubei/v1` JSON、
/// 图片、分片等子资源一律流式——这些正是首帧比直连慢 2.70 倍的来源（真机实测 2026-12-11）。
///
/// 例外与移除条件：响应体级改写规则（`$csp` / `$replace` / `jsonprune`）若将来进入装载列表，
/// 需在 [`response_needs_body_for_filter`] 补"命中响应侧规则"判定，否则它们会被流式跳过；
/// 当前装载列表里此类规则 0 条（实测 grep `$(csp|replace|jsonprune)` 0 命中）。
const BODY_FILTERABLE_MEDIA_TYPES: &[&str] = &["text/html", "application/xhtml+xml"];

/// 缓冲路径的正文空闲超时：连续这么久收不到任何正文帧就判失败。
///
/// 为什么必须有时限：`BodyExt::collect` 没有超时，正文读一旦卡住（经上游隧道被黑洞丢包、
/// 对端半开连接），缓冲路径会永久等下去——而缓冲路径是"读完整段才回包"，客户端连响应头
/// 都收不到，表现为浏览器侧"无响应"（真机 15 轮 124 条 `timeout_pending` 正是这样：
/// 既不报错也不打日志）。Go 侧有 `ResponseHeaderTimeout=3min` 与连接池活性探测兜底，
/// 不会无限挂。取 20s：先于 Chrome 自身约 30s 量级的 socket 空闲判定给出可诊断日志。
const BUFFERED_BODY_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// 该响应是否需要整段正文才能做正文级过滤（见 [`BODY_FILTERABLE_MEDIA_TYPES`]）。
///
/// 双条件（lead 2026-12-11 裁决①）：**main-frame 文档导航** 且响应是 HTML 类。
/// 导航判定用请求侧 `Sec-Fetch-Dest: document` / `Sec-Fetch-Mode: navigate`，
/// 缺失时回退 `Accept: text/html`——该回退已由 [`infer_request_type`] 落在
/// `info.req_type == RequestType::Document` 上，这里只消费结论。
fn response_needs_body_for_filter(
    headers: &HeaderMap,
    is_head: bool,
    is_document_navigation: bool,
) -> bool {
    // HEAD 无正文，缓冲只会白等。
    if is_head {
        return false;
    }
    // 非文档导航：一律流式（Go `filter.go:378-395` 只在文档导航读正文）。
    if !is_document_navigation {
        return false;
    }
    let Some(content_type) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    // media type = `;` 之前的部分；Go `mime.ParseMediaType` 同样忽略大小写与参数。
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    BODY_FILTERABLE_MEDIA_TYPES.iter().any(|t| *t == media)
}

/// 响应 media type 是否为 `text/html`（取 `;` 前、trim、忽略大小写；缺失/非法→false）。
///
/// 2026-12-15 用户令：S-B5 T2/C1——注入只发生在 `text/html` 文档导航；
/// `may_modify_document_body` 用 `is_html` 区分 HTML 与 XHTML（后者仅当正文级网络规则
/// 如 `$replace` 可能改写时才缓冲，避免 `application/xhtml+xml` 被通用元素隐藏规则误缓冲）。
fn response_is_html(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|content_type| {
            content_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("text/html")
        })
        .unwrap_or(false)
}

/// 正文级规则缓冲的体积上限（2026-12-13，YT 广告线）。
///
/// 与文档缓冲同一口径（[`MAX_BUFFERED_RESPONSE`] = 8 MB）：超过这个体量的 JSON/XML
/// 不缓冲、继续流式，避免把内存与首字节时延风险扩大到任意大响应。单列一个常量是为了
/// 将来只调这一档而不影响文档路径。
const MAX_BUFFERED_BODY_FOR_RULES: usize = MAX_BUFFERED_RESPONSE;

/// 响应体缓冲策略（2026-12-13，YT 广告线；`ZEN_BODY_BUFFER_POLICY` 可切换，便于 A/B 与回滚）。
///
/// - `precise`（默认）：文档 HTML **或**「本请求可能触发响应体改写」的 JSON/XML 都缓冲。
/// - `doc-only`：保持 2026-12-11 裁决① 的历史行为，只缓冲 main-frame 文档 HTML。
fn precise_body_buffer_policy() -> bool {
    static POLICY: OnceLock<bool> = OnceLock::new();
    *POLICY.get_or_init(|| parse_body_buffer_policy(std::env::var("ZEN_BODY_BUFFER_POLICY").ok().as_deref()))
}

/// `ZEN_BODY_BUFFER_POLICY` 的解析（纯函数，便于单测；缺省/无法识别 ⇒ `precise`）。
fn parse_body_buffer_policy(raw: Option<&str>) -> bool {
    match raw.map(|value| value.trim().to_ascii_lowercase()) {
        Some(value) if value == "doc-only" || value == "doc_only" => false,
        _ => true,
    }
}

/// 非文档响应里「可能被正文级规则改写」的媒体类型：JSON 家族与 XML 家族。
///
/// `$jsonprune` 只认 `application/json`（`crates/zen-rules/src/modifier/jsonprune.rs:357-366`）；
/// `$replace` 作用于文本正文，JSON/XML 都在其射程内。HTML 家族走文档路径，不在这里重复。
/// 2026-12-15 用户令：S-B6 F-B6.4 T1（b6-filter 请求合入）——JS 家族（`Sec-Fetch-Dest: script`
/// 等非文档请求）也纳入：`$replace` 的射程含 `application/javascript` 等 JS MIME
/// （`crates/zen-rules/src/modifier/replace.rs:275-298`）；只加 JS 常用 5 个 MIME，不扩到全部 `text/*`。
fn response_media_type_may_need_body(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media == "application/json"
        || media.ends_with("+json")
        || media == "text/xml"
        || media == "application/xml"
        // F-B6.4 T1：JS 正文规则（$replace）需要缓冲。
        || media == "application/javascript"
        || media == "application/x-javascript"
        || media == "text/javascript"
        || media == "application/ecmascript"
        || media == "text/ecmascript"
}

/// 2026-12-16 用户令（m02490 动态化收尾）：`req_timing` 日志 URL 脱敏。
///
/// 只保留 `scheme://host[:port]/path`：去掉 query（可能含 token 等敏感值）与 fragment，
/// 也不输出 userinfo（用户名/密码）；IPv6 主机的 `Url::host_str` 自带方括号。
/// 入参直接复用 `ReqInfo` 里**已解析**的 `Url`：旧实现收字符串并 `Url::parse` 一遍，
/// 而同一请求在构建 `ReqInfo` 时已经解析过（`ReqInfo::new_with_url`），日志这里再解析
/// 一次纯属重复。只影响日志文本，不改请求转发（源站仍收到完整 query，见
/// `crates/zen-net/tests/log_redaction_test.rs`）；脱敏输出与原实现逐字符一致
/// （`ReqInfo::url` 必来自成功解析，旧实现的"解析失败退化"分支不可达）。
fn redact_url_for_log(parsed: &Url) -> String {
    let mut out = format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""));
    if let Some(port) = parsed.port() {
        out.push_str(&format!(":{port}"));
    }
    out.push_str(parsed.path());
    out
}

/// 请求阶段计时日志（诊断旁路，lead 2026-12-11 裁决②授权）：只写日志，不改变任何控制流。
///
/// 用途：把真机 `timeout_pending` 里"响应头都没回来"的那批再分型
/// （`tcp` / `tls` / `headers_timeout` / `h2` / `refused` / `other`）。
/// `t_connect_ms` 为 `-` 表示走 h2 出站（建连在进入 [`forward_h2`] 之前完成，不在本函数计时范围内）。
#[allow(clippy::too_many_arguments)]
fn log_req_timing(
    info: &ReqInfo,
    host: &str,
    port: u16,
    proto: &str,
    t_connect: Option<std::time::Duration>,
    t_headers: std::time::Duration,
    t_ttfb: Option<std::time::Duration>,
    uses_close: bool,
    err_kind: &str,
) {
    // 2026-12-16 dup-ops H2：本函数实际只消费 `info.url`（脱敏后写 `url=`）；探测路径把
    // "已脱敏 URL + host 等字段"装进 `TtfbProbe`，避免为一行日志克隆整份 `ReqInfo`。
    let url = redact_url_for_log(&info.url);
    log_req_timing_line(
        &url,
        host,
        port,
        proto,
        t_connect,
        t_headers,
        t_ttfb,
        uses_close,
        err_kind,
    );
}

/// `req_timing` 行格式的唯一落点（`log_req_timing` 与 [`TtfbProbe`] 共用；逐字符不变）。
#[allow(clippy::too_many_arguments)]
fn log_req_timing_line(
    url: &str,
    host: &str,
    port: u16,
    proto: &str,
    t_connect: Option<std::time::Duration>,
    t_headers: std::time::Duration,
    t_ttfb: Option<std::time::Duration>,
    uses_close: bool,
    err_kind: &str,
) {
    let connect_ms = match t_connect {
        Some(d) => d.as_millis().to_string(),
        None => "-".to_string(),
    };
    let ttfb_ms = match t_ttfb {
        Some(d) => d.as_millis().to_string(),
        None => "-".to_string(),
    };
    zlog_info!(
        "req_timing proto={} host={}:{} t_connect_ms={} t_headers_ms={} t_ttfb_ms={} uses_close={} err_kind={} url={}",
        proto,
        host,
        port,
        connect_ms,
        t_headers.as_millis(),
        ttfb_ms,
        u8::from(uses_close),
        err_kind,
        url
    );
}

/// TTFB 探针的载荷：**只携带 `log_req_timing` 实际使用的字段**（脱敏 URL、host、port、
/// proto、计时起点、建连耗时、uses_close）；不再持有整份 [`ReqInfo`]。
///
/// 2026-12-16 dup-ops H2：旧实现 `with_ttfb_probe(body, info.clone(), host.clone(), ...)`
/// 在每次成功响应（h1 新建/h2 新建/池命中）都克隆整份 `ReqInfo`（含 headers 与 extensions
/// 的 Arc 表），而首帧只用到 `url=` 一个字段。
struct TtfbProbe {
    /// 已脱敏的 URL（与 `log_req_timing` 里 `redact_url_for_log(&info.url)` 同值）。
    url: String,
    host: String,
    port: u16,
    proto: &'static str,
    started: std::time::Instant,
    t_connect: Option<std::time::Duration>,
    uses_close: bool,
}

impl TtfbProbe {
    /// 从请求上下文提取探针所需字段；`url` 在此刻脱敏（URL 在响应阶段不再变化，等价于
    /// 旧实现首帧时才做脱敏）。
    fn for_request(
        info: &ReqInfo,
        host: &str,
        port: u16,
        proto: &'static str,
        started: std::time::Instant,
        t_connect: Option<std::time::Duration>,
        uses_close: bool,
    ) -> Self {
        Self {
            url: redact_url_for_log(&info.url),
            host: host.to_string(),
            port,
            proto,
            started,
            t_connect,
            uses_close,
        }
    }

    /// 首帧到达时记一行 `req_timing`（与旧 `with_ttfb_probe` 同序：先取 t_headers 再取 t_ttfb）。
    fn log_first_frame(&self) {
        let t_headers = self.started.elapsed();
        let t_ttfb = Some(self.started.elapsed());
        log_req_timing_line(
            &self.url,
            &self.host,
            self.port,
            self.proto,
            self.t_connect,
            t_headers,
            t_ttfb,
            self.uses_close,
            "none",
        );
    }
}

/// 给响应体套一层「上游首字节（TTFB）计时」探针：**只观测，不改数据/错误/控制流**。
///
/// 为什么需要：`stage=upstream` 记的是隧道/建连耗时（`server.rs` 里 `upstream_error_response`
/// 的分段），没有真正"等源站第一字节"的计时点，上游慢时无法与"我们慢"分离（lead 2026-12-11）。
fn with_ttfb_probe(body: RespBody, probe: TtfbProbe) -> RespBody {
    let mut logged = false;
    body.map_frame(move |frame| {
        if !logged {
            logged = true;
            probe.log_first_frame();
        }
        frame
    })
    .boxed()
}

/// 失败阶段归类（只用于诊断日志，不参与控制流）。
fn req_timing_err_kind(text: &str) -> &'static str {
    if text.contains("TCP 连接") {
        "tcp"
    } else if text.contains("TLS 握手") {
        "tls"
    } else if text.contains("响应头") && text.contains("超时") {
        "headers_timeout"
    } else if text.contains("连接被拒") || text.contains("10061") {
        "refused"
    } else if text.contains("h2") || text.contains("HTTP/2") {
        "h2"
    } else {
        "other"
    }
}

/// 读完整段正文，且**每一帧都套空闲超时**：连续 `idle` 没有任何新帧即返回错误。
///
/// 与 `BodyExt::collect` 的唯一差别是：卡住的正文不会把请求永久挂住。
/// 调用方只在 `Content-Length ≤ MAX_BUFFERED_RESPONSE` 且类型命中白名单时调用，
/// 因此这里不再做上限截断（有上限的丢弃语义由 `collect_incoming_capped` 负责）。
///
/// 2026-12-15 用户令：S-B5 T4——同时收集 trailers 帧（旧实现只收 data 帧，缓冲路径的
/// trailers 全部丢失）。
pub(crate) async fn collect_body_with_idle_timeout(
    body: RespBody,
    idle: std::time::Duration,
    what: &str,
) -> StdResult<CollectedResponseBody, BoxErr> {
    use http_body_util::BodyExt;
    let mut body = body;
    let mut buf: Vec<u8> = Vec::new();
    let mut collected_trailers: Option<HeaderMap> = None;
    loop {
        match tokio::time::timeout(idle, body.frame()).await {
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => buf.extend_from_slice(&data),
                Err(frame) => {
                    // 保留下来的非 data 帧只可能是 trailers；其它未知帧类型按原行为忽略。
                    if let Ok(trailers) = frame.into_trailers() {
                        collected_trailers = Some(trailers);
                    }
                }
            },
            Ok(Some(Err(e))) => {
                return Err(boxed_err(format!("读取源站响应体帧失败（{what}）: {e}")));
            }
            Ok(None) => break,
            Err(_) => {
                // 失败前一定留日志原文：改造前这类失败全程静默（真机 15 轮仅 4 条日志）。
                return Err(boxed_err(format!(
                    "等待源站响应体空闲超时（{}s 无任何数据，已收 {} 字节）（{what}）",
                    idle.as_secs(),
                    buf.len()
                )));
            }
        }
    }
    // 2026-12-13（用户令 m00948）：直接交还 `Vec<u8>`，调用方不再复制一份
    // （每份文档响应原本多拷约 1.5 MB，是运行内存被抬高的一部分）。
    Ok(CollectedResponseBody {
        data: buf,
        trailers: collected_trailers,
    })
}

/// 2026-12-15 用户令：S-B5 T4——缓冲路径的采集结果（正文 + 可选 trailers）。
///
/// 旧 `collect_body_with_idle_timeout` 只收 data 帧、非 data 帧一律丢弃，缓冲路径的
/// trailers 因此全部丢失；T4 条件透传需要把 trailers 帧一并保留。
pub(crate) struct CollectedResponseBody {
    pub(crate) data: Vec<u8>,
    pub(crate) trailers: Option<HeaderMap>,
}

/// 2026-12-15 用户令：S-B5 T5-部分——1xx 中间响应队列（h1 字节 + h2 结构化条目统一载体）。
///
/// 创建与挂载（`mitm.rs`）：
/// - h1 入站：每连接一个，随请求扩展带给 `forward`/`try_pooled_reuse` 与 `InboundRecordingIo`；
/// - h2 入站：**每流一个**（并发多流各用各的，不串流），随请求扩展带给出站捕获点与
///   `finalize_response`。
///
/// 捕获侧（上游 → 队列）：
/// - h1 出站 `on_informational` 回调（[`attach_interim_capture`]）：h1 入站写进 `bytes`
///   （序列化后由 `InboundRecordingIo` 在最终响应前写出）；h2 入站写进 `h2`（结构化）；
/// - h2 出站（`h2_egress::send_on` 等响应头期间轮询 `poll_informational`）：写进 `h2`。
///
/// 下发侧（队列 → 客户端）：
/// - h1 入站：[`InterimQueue::take_h1_bytes`]（`h2` 条目在此按 h1 序列化，覆盖「h1 入站 +
///   h2 源站」组合）；
/// - h2 入站：[`InterimQueue::take_h2`] 转成 `hyper::ext::InformationalResponses` 挂到最终响应
///   扩展（vendor hyper 的 h2 服务端在发最终响应前逐条 `send_informational`）。
pub(crate) struct InterimQueue {
    state: std::sync::Mutex<InterimState>,
}

#[derive(Default)]
struct InterimState {
    /// 已按 h1 线格式序列化的待写字节（h1 入站）。
    bytes: Vec<u8>,
    /// 结构化 1xx 条目（状态码 + 原始头；发送前由 hyper 按 h2 规则剔除逐跳头）。
    h2: Vec<(StatusCode, HeaderMap)>,
}

impl InterimQueue {
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(InterimState::default()),
        }
    }

    /// 取状态锁；锁中毒时取回内层数据（项目既有约定，避免 1xx 回传静默丢失）。
    ///
    /// 防御: 锁中毒时取回内层数据，避免 1xx 回传静默丢失｜依据:
    ///   crates/zen-net/src/proxy/mitm.rs:925 既有 `unwrap_or_else(|poisoned| poisoned.into_inner())` 约定
    /// 移除: 无（锁中毒恢复是项目既有约定）
    fn lock(&self) -> std::sync::MutexGuard<'_, InterimState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// h1 入站：追加已序列化的 1xx 字节（由 h1 写侧写出）。
    pub(crate) fn push_h1_bytes(&self, bytes: &[u8]) {
        let mut state = self.lock();
        state.bytes.extend_from_slice(bytes);
    }

    /// 追加一条结构化 1xx（h2 入站最终响应扩展；或 h1 入站由写侧序列化）。
    ///
    /// 只接收 1xx 且排除 101：HTTP/2 禁止 101（RFC 9113 §8.1），其余非 1xx 值不是中间响应。
    pub(crate) fn push_h2(&self, status: StatusCode, headers: HeaderMap) {
        if !status.is_informational() || status == StatusCode::SWITCHING_PROTOCOLS {
            zlog_debug!(
                "event=interim_skipped status={} reason=not-forwardable-interim",
                status.as_u16()
            );
            return;
        }
        let mut state = self.lock();
        state.h2.push((status, headers));
    }

    /// h1 入站写侧：取走当前全部待写 1xx（结构化条目先按 h1 序列化），并清空队列。
    ///
    /// 每次 `poll_write` 都取走全部：keep-alive 下一请求的 1xx 不会泄漏到上一请求。
    pub(crate) fn take_h1_bytes(&self, out: &mut Vec<u8>) {
        let mut state = self.lock();
        let h2_items: Vec<(StatusCode, HeaderMap)> = state.h2.drain(..).collect();
        let bytes = std::mem::take(&mut state.bytes);
        drop(state);
        for (status, headers) in h2_items {
            out.extend_from_slice(&serialize_interim_response(status, &headers));
        }
        out.extend_from_slice(&bytes);
    }

    /// h2 入站：取走当前全部结构化 1xx（保持捕获顺序）并清空；没有条目时返回 `None`。
    pub(crate) fn take_h2(&self) -> Option<hyper::ext::InformationalResponses> {
        let mut state = self.lock();
        if state.h2.is_empty() {
            return None;
        }
        let items = state
            .h2
            .drain(..)
            .map(|(status, headers)| hyper::ext::InformationalResponse::new(status, headers))
            .collect();
        Some(hyper::ext::InformationalResponses::new(items))
    }

    /// 丢弃当前尚未下发的全部 1xx（h1 字节与 h2 结构化条目一并清空）。
    ///
    /// 2026-12-16 用户令（T5 / S-B5.2 补丁）：同一请求的重试/回退共享同一个队列——
    /// `forward_h2` 的上游 RST 重试与 `try_pooled_reuse` 失败回退新建在换连接重试前调用本方法；
    /// 否则失败尝试已捕获的 1xx 会与重试收到的同一 1xx 一起下发（客户端看到两条 103）。
    pub(crate) fn clear(&self) {
        let mut state = self.lock();
        state.bytes.clear();
        state.h2.clear();
    }
}

/// 响应是否允许携带 trailers（HEAD/204/304/1xx 无正文语义，不得出现 `Trailer`/trailers）。
fn response_allows_trailers(status: StatusCode, is_head: bool) -> bool {
    !is_head
        && !status.is_informational()
        && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
}

/// 解析上游响应 `Trailer` 头里的字段名单（逗号分隔；无效名、`Content-Length` 与逐跳头名
/// 丢弃，去重保序）。2026-12-15 用户令：S-B5 T4 条件透传只重建这份名单。
fn response_trailer_names(headers: &HeaderMap) -> Vec<HeaderName> {
    let mut names: Vec<HeaderName> = Vec::new();
    for value in headers.get_all(TRAILER) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for token in raw.split(',') {
            let token = token.trim().trim_matches('"').trim();
            if token.is_empty() {
                continue;
            }
            let Ok(name) = HeaderName::from_bytes(token.as_bytes()) else {
                continue;
            };
            if name == CONTENT_LENGTH
                || HOP_HEADERS
                    .iter()
                    .any(|hop| name.as_str().eq_ignore_ascii_case(hop))
            {
                continue;
            }
            if !names.iter().any(|existing| *existing == name) {
                names.push(name);
            }
        }
    }
    names
}

/// 入站 h1 请求是否带 `TE: trailers`（hyper h1 服务端写响应 trailers 的第二道硬门槛：
/// `hyper-1.13.1/src/proto/h1/conn.rs:333` 用 `te_is_trailers` 置位，
/// `:767-770` 在服务端未置位时直接丢弃 trailers 帧）。
fn request_te_trailers(headers: &HeaderMap) -> bool {
    headers.get_all(TE).iter().any(|value| {
        value
            .to_str()
            .map(|raw| {
                raw.split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("trailers"))
            })
            .unwrap_or(false)
    })
}

/// `TE` 值是否只含 `trailers`（RFC 9113 §8.2.2：h2 的 TE 只允许 trailers；大小写不敏感、
/// 逗号分隔、忽略空项）。2026-12-15 用户令：S-B5 G1。
fn te_value_is_only_trailers(value: &HeaderValue) -> bool {
    let Ok(raw) = value.to_str() else {
        return false;
    };
    let mut any = false;
    for token in raw.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        any = true;
        if !token.eq_ignore_ascii_case("trailers") {
            return false;
        }
    }
    any
}

/// 未知长度 body 包装（`size_hint` 非精确）：让 hyper h1 输出 `Transfer-Encoding: chunked`
/// ——流式/分块 framing 恢复（T3）与有 trailers 的响应（T4）都要求 h1 不写 `Content-Length`。
/// 帧（含 trailers 帧）原样转发。
struct UnknownLengthBody {
    inner: RespBody,
}

impl hyper::body::Body for UnknownLengthBody {
    type Data = Bytes;
    type Error = BoxErr;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<StdResult<Frame<Bytes>, BoxErr>>> {
        Pin::new(&mut self.get_mut().inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// 把 body 包成未知长度（h1 自动 chunked，不写 CL）。2026-12-15 用户令：S-B5 T3/T4。
fn unknown_length_body(body: RespBody) -> RespBody {
    BoxBody::new(UnknownLengthBody { inner: body })
}

/// 缓冲路径带 trailers 的 body：先一帧 Data（非空时），再一帧 trailers（非空时），最后结束。
/// `size_hint` 固定未知——h1 有 trailers 必须分块，不能写 `Content-Length`。
struct BufferedTrailersBody {
    data: Bytes,
    trailers: Option<HeaderMap>,
}

impl hyper::body::Body for BufferedTrailersBody {
    type Data = Bytes;
    type Error = BoxErr;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<StdResult<Frame<Bytes>, BoxErr>>> {
        let this = self.get_mut();
        if !this.data.is_empty() {
            return Poll::Ready(Some(Ok(Frame::data(std::mem::take(&mut this.data)))));
        }
        if let Some(trailers) = this.trailers.take() {
            if !trailers.is_empty() {
                return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
            }
        }
        Poll::Ready(None)
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// 缓冲正文 + trailers 的 body 包装。2026-12-15 用户令：S-B5 T4。
fn full_body_with_trailers(bytes: Bytes, trailers: Option<HeaderMap>) -> RespBody {
    BoxBody::new(BufferedTrailersBody {
        data: bytes,
        trailers,
    })
}

/// 内容长度头值（正文改写后按新长度重算用）。2026-12-15 用户令：S-B5 T3。
fn content_length_value(len: usize) -> HeaderValue {
    // 防御: `usize` 十进制格式必为合法 ASCII，`from_str` 不会失败；兜底 0 仅为满足类型｜依据:
    //   crates/zen-net/src/proxy/server.rs:3228 既有同式写法｜移除: 无（保留同口径）
    HeaderValue::from_str(&len.to_string()).unwrap_or(HeaderValue::from_static("0"))
}

/// 把 1xx 中间响应序列化为 h1 线上字节：状态行 + Title-Case 头 + 空行。
///
/// 头过滤与最终响应同一口径：`Connection` 列名与 `HOP_HEADERS`（含 `Transfer-Encoding`/
/// `Trailer`/`TE` 等）剔除，其余按原值输出；`101` 由 hyper 走升级路径不会进入该回调。
/// 2026-12-15 用户令：S-B5 T5-部分（h1→h1 1xx 回传）。
fn serialize_interim_response(status: StatusCode, headers: &HeaderMap) -> Vec<u8> {
    let mut connection_listed: Vec<HeaderName> = Vec::new();
    if let Some(connection) = headers.get(CONNECTION).and_then(|v| v.to_str().ok()) {
        for token in connection.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
                connection_listed.push(name);
            }
        }
    }
    let mut out = Vec::with_capacity(128);
    // 防御: 未知 1xx 状态码没有标准 reason phrase，按空串输出（RFC 9112 允许空 reason）｜依据:
    //   crates/zen-net/src/proxy/server.rs:3584 既有同式 `canonical_reason` 用法｜移除: 无
    let reason = status.canonical_reason().unwrap_or("");
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", status.as_u16(), reason).as_bytes());
    for (name, value) in headers.iter() {
        if connection_listed.iter().any(|listed| listed == name)
            || HOP_HEADERS
                .iter()
                .any(|hop| name.as_str().eq_ignore_ascii_case(hop))
        {
            continue;
        }
        out.extend_from_slice(title_case_header_name(name.as_str()).as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// 头名 Title-Case（`x-early` → `X-Early`）；1xx 头经 hyper 客户端解析后已无原始大小写。
fn title_case_header_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for ch in name.chars() {
        if upper {
            out.extend(ch.to_uppercase());
        } else {
            out.push(ch);
        }
        upper = ch == '-';
    }
    out
}

/// 给 h1 出站请求挂 `hyper::ext::on_informational` 回调：把上游 1xx 送进本请求的队列。
///
/// 仅在 `info.extensions` 带 [`InterimQueue`]（h1/h2 入站 MITM 连接）时生效；明文入站无队列
/// → 不挂回调。
/// - `capture_h2 == false`（h1 入站）：序列化成 h1 字节 → `push_h1_bytes`；入站带
///   `Expect: 100-continue` 时按 [`should_forward_interim`] 跳过上游 100（hyper h1 服务端已自动
///   回过 100）；
/// - `capture_h2 == true`（h2 入站）：结构化 `(status, headers)` → `push_h2`；h2 服务端不会自动
///   回 100（RFC 9113 无 100-continue 自动应答），因此上游的 100 照常转发给客户端（恰好一个）。
///
/// 2026-12-15 用户令：S-B5 T5-部分 + T5 / S-B5.2（h2 入站 1xx 回传）。
fn attach_interim_capture(
    request: &mut Request<RespBody>,
    queue: Option<Arc<InterimQueue>>,
    inbound_expect_continue: bool,
    capture_h2: bool,
) {
    let Some(queue) = queue else {
        return;
    };
    let expect_continue_dedup = inbound_expect_continue && !capture_h2;
    hyper::ext::on_informational(request, move |interim| {
        // 2026-12-15 用户令（S-B5 T5-部分 去重）：见函数头（只对 h1 入站生效）。
        if !should_forward_interim(interim.status(), expect_continue_dedup) {
            return;
        }
        if capture_h2 {
            zlog_debug!(
                "event=interim_captured status={} transport=h2-inbound",
                interim.status().as_u16()
            );
            queue.push_h2(interim.status(), interim.headers().clone());
            return;
        }
        let bytes = serialize_interim_response(interim.status(), interim.headers());
        if bytes.is_empty() {
            return;
        }
        zlog_debug!(
            "event=interim_captured status={} bytes={}",
            interim.status().as_u16(),
            bytes.len()
        );
        queue.push_h1_bytes(&bytes);
    });
}

/// 入站请求是否带 `Expect: 100-continue`。
///
/// 2026-12-15 用户令（S-B5 T5-部分 去重）：h1 入站带 Expect 时，hyper 服务端在读取请求体时
/// 自动向客户端发 `100 Continue`，上游源站的 100 若再转发会变成重复 100。
fn inbound_expect_continue(info: &ReqInfo) -> bool {
    info.headers
        .get(http::header::EXPECT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|raw| raw.trim().eq_ignore_ascii_case("100-continue"))
}

/// 上游 1xx 是否应转发给客户端：入站已由 hyper 自动回过 100 时，跳过上游的 100。
fn should_forward_interim(status: StatusCode, inbound_expect_continue: bool) -> bool {
    !(inbound_expect_continue && status == StatusCode::CONTINUE)
}

/// 响应处理入口：先走 [`finalize_response_inner`]（去 hop 头/缓冲/过滤/重建），再把本流捕获的
/// h2 1xx 挂到最终响应扩展（vendor hyper h2 服务端在 `send_response` 前逐条
/// `send_informational`）。
///
/// 2026-12-15 用户令（T5 / S-B5.2）：h1 入站的 1xx 已由写侧字节队列在 hyper 写响应前写出，
/// 这里只处理 h2 入站（`inbound_is_h2()`），避免误取 h1 连接队列里的条目。
async fn finalize_response(
    ctx: Arc<ProxyCtx>,
    info: ReqInfo,
    response: Response<RespBody>,
    is_head: bool,
    relay_proxy_auth: bool,
) -> Response<RespBody> {
    let interim_queue = if h2_egress::inbound_is_h2() {
        info.extensions.get::<Arc<InterimQueue>>().cloned()
    } else {
        None
    };
    let mut response = finalize_response_inner(ctx, info, response, is_head, relay_proxy_auth).await;
    attach_h2_interims(&mut response, interim_queue.as_deref());
    response
}

/// 把队列里已捕获的 h2 1xx 挂到最终响应扩展；无队列/无条目时不动响应。
fn attach_h2_interims(response: &mut Response<RespBody>, queue: Option<&InterimQueue>) {
    let Some(queue) = queue else {
        return;
    };
    let Some(interims) = queue.take_h2() else {
        return;
    };
    response.extensions_mut().insert(interims);
}

/// 上游失败路径（`forward`/`forward_h2` 的 Err 分支）也挂已捕获的 h2 1xx：上游先回 103 再
/// RST/超时时，客户端先收到 103 再收到代理生成的错误响应，不静默丢 1xx。
fn attach_h2_interims_for_info(response: &mut Response<RespBody>, info: &ReqInfo) {
    if !h2_egress::inbound_is_h2() {
        return;
    }
    let queue = info.extensions.get::<Arc<InterimQueue>>().cloned();
    attach_h2_interims(response, queue.as_deref());
}

/// 响应处理本体：去 hop 头 → 合适时缓冲正文并交过滤器 → 重建给客户端的响应。
async fn finalize_response_inner(
    ctx: Arc<ProxyCtx>,
    info: ReqInfo,
    response: Response<RespBody>,
    is_head: bool,
    relay_proxy_auth: bool,
) -> Response<RespBody> {
    let status = response.status();
    let mut headers = response.headers().clone();
    // 2026-12-15 用户令：S-B5 T3/T4——先保存原始 framing 与 trailers 名单，再做 hop 头剥离
    // （`remove_hop_headers` 会删 `Trailer`/`Transfer-Encoding`；这里存局部变量，不改该函数）。
    let original_content_length: Option<HeaderValue> = headers.get(CONTENT_LENGTH).cloned();
    let original_chunked = headers
        .get_all(http::header::TRANSFER_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|raw| raw.split(',').any(|token| token.trim().eq_ignore_ascii_case("chunked")));
    let inbound_h2 = h2_egress::inbound_is_h2();
    // T4 条件透传（S-B5.1，`t5_t4_decision.md` §2）：双门槛＝上游提前给出 trailer 字段名
    // （`Trailer` 头，h1 源站或 h2 源站可选 `trailer` 头）且下游 h1 客户端请求带
    // `TE: trailers`；h2 入站不重建 `Trailer` 头（h2 帧不依赖它，H2Body 已透传 trailers）。
    let trailer_names = if response_allows_trailers(status, is_head) {
        response_trailer_names(&headers)
    } else {
        Vec::new()
    };
    let trailers_allowed = !inbound_h2
        && !trailer_names.is_empty()
        && response_allows_trailers(status, is_head)
        && request_te_trailers(&info.headers);
    // P3：407 的 `Proxy-Authenticate` 是 hop-by-hop 头（`HOP_HEADERS` 会删）却是 407 唯一的
    // 认证语义载体——先备份、删完再原样放回（仅 forward 中继路径）。
    // 注：Go 侧 `hopHeaders` 连它一起删（`internal/proxy/proxy.go:705`），这里按 lead 口径
    // 保留，差异已在 `docs/UPSTREAM_FIX.md` 记录。
    let proxy_authenticate: Vec<HeaderValue> = if relay_proxy_auth {
        headers
            .get_all(http::header::PROXY_AUTHENTICATE)
            .iter()
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    remove_hop_headers(&mut headers);
    // 2026-12-11 回退：曾按 lead 裁决给源站 204 补 `content-length: 0`，实测不成立且不可行——
    // hyper 1.13.1 在 204 上按 RFC 9110 强制不写 CL（`proto/h1/role.rs:955-966,969`），
    // 同一 204 走 sing-box（A 侧）也不带该头（真机 h1/h2 双口径实测）。判据与结论见报告 §11.4。
    for value in proxy_authenticate {
        headers.append(http::header::PROXY_AUTHENTICATE, value);
    }
    // 2026-12-15 用户令：S-B5 T4——双门槛满足时重建 `Trailer` 响应头（只列上游声明的字段名；
    // 其它 hop 头不恢复）。hyper h1 服务端仅当响应头含 `Trailer` 且入站 `TE: trailers`
    // 时才写出 body trailers（hyper 1.13.1 `proto/h1/role.rs:879-919,1005-1008`、
    // `proto/h1/conn.rs:333,767-770`）。
    if trailers_allowed {
        let joined = trailer_names
            .iter()
            .map(|name| name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        match HeaderValue::from_str(&joined) {
            Ok(value) => {
                headers.insert(TRAILER, value);
            }
            Err(e) => {
                zlog_warn!(
                    "重建响应 Trailer 头失败（{}，名单 {joined}）: {e}",
                    info.full_url()
                );
            }
        }
    }

    let content_length = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    // 只有"需要正文级过滤的类型"才缓冲，其余流式（先发头、边收边发）。
    // 依据 Go `internal/proxy/proxy.go:583-597`（先 WriteHeader 再 io.Copy 流式）
    // 与 `internal/networkrules/networkrules.go:86-95`（无响应规则时不读正文）。
    // 改造前对**所有** `Content-Length ≤ 8MB` 的响应一律整段缓冲：视频分片/图片/二进制
    // 也要等整段下完才回第一个字节，正文一卡就无限挂（真机 124 条 timeout_pending 的载体）。
    // lead 裁决①：main-frame 文档导航整段缓冲；其余默认流式。
    // 2026-12-13（YT 广告线）：非文档响应也可能有**正文级规则**（`$jsonprune`/`$replace` 等），
    // 此时也必须缓冲——否则 `handle_response` 拿到空 body、规则空转
    // （依据：`docs/YOUTUBE_ADS_20261213.md` §5；lead 批准"精准缓冲"路线）。
    let is_document_navigation = info.req_type == RequestType::Document;
    // 2026-12-15 用户令：S-B5 T2/C1——文档导航只在确有可生效规则（正文改写规则或注入资产，
    // 由过滤器给出的保守上界 `may_modify_document_body`）时才整段缓冲；无规则/仅头级规则
    // 的文档导航保持流式，不再整段缓冲（`nohit`/`hit_header` 的 `/doc-chunked` framing 与
    // trailers 因此保持源站形态）。未知过滤器实现默认 `true`（维持旧行为，保守退化）。
    let document_needs_body =
        response_needs_body_for_filter(&headers, is_head, is_document_navigation)
            && ctx
                .opts
                .filter
                .may_modify_document_body(&info, response_is_html(&headers));
    let rules_need_body = !is_document_navigation
        && !is_head
        && precise_body_buffer_policy()
        && response_media_type_may_need_body(&headers)
        && ctx.opts.filter.may_modify_response(&info);
    let needs_body = document_needs_body || rules_need_body;
    // 2026-12-13（YT 广告线）：YouTube 的文档/JSON 响应实测不带 content-length（h2 与 h1.1 都缺），
    // 旧判据 `.unwrap_or(false)` 把它们一律排除在缓冲之外 ⇒ 正文级规则与元素隐藏注入在真实浏览里
    // 全部空转（对照实验：带 content-length 的同一 HTML 被改写、不带的不被改写）。改为「需要正文时，
    // 长度未知也缓冲」；已知长度仍守 8MB 上限，未知长度的实际体量由缓冲后的告警记录。
    let buffer_body = needs_body
        && content_length
            .map(|len| len <= MAX_BUFFERED_BODY_FOR_RULES as u64)
            // 防御: 无 content-length 时不再一律拒绝缓冲——YouTube 等流式文档/JSON 都缺该头，
            // 一律拒绝会让正文级规则永久空转｜依据: crates/zen-net/src/proxy/server.rs:2665
            // 移除: 上游普遍回 content-length，或缓冲改成流式 body 组合体（前缀＋剩余帧）之后
            .unwrap_or(true);
    if rules_need_body {
        // 诊断旁路：只写日志，不改变控制流（线上核对"是否走了规则缓冲"用）。
        zlog_debug!(
            "响应正文按规则缓冲 url={} content_length={:?}",
            info.full_url(),
            content_length
        );
    }

    if buffer_body {
        // 正文读取带空闲超时：卡住的正文快速失败并留日志原文，不再无限期挂住。
        // 2026-12-15 用户令：S-B5 T4——同时收集 trailers 帧（旧实现只收 data 帧，缓冲路径
        // 的 trailers 全部丢失）。
        let CollectedResponseBody {
            data: collected,
            trailers: collected_trailers,
        } = match collect_body_with_idle_timeout(
            response.into_body(),
            BUFFERED_BODY_IDLE_TIMEOUT,
            &info.full_url(),
        )
        .await
        {
            Ok(collected) => collected,
            Err(e) => {
                ctx.opts.stats.errors.fetch_add(1, Ordering::Relaxed);
                zlog_warn!("读取源站响应体失败（{}）: {e}", info.full_url());
                return plain_response(
                    StatusCode::BAD_GATEWAY,
                    "Zen: 读取源站响应失败（502）",
                );
            }
        };

        // 长度未知时没有事前上限可用：这里只做超限告警（不裁剪、不 502），让"意外的大响应"
        // 在日志里现形，而不是被静默吞掉或撑爆内存后无从定位。
        // 防御: 超限只告警不裁剪，避免静默截断响应体｜依据: crates/zen-net/src/proxy/server.rs:2693
        // 移除: 补上流式回退（已读前缀＋剩余帧拼接）之后
        if collected.len() > MAX_BUFFERED_BODY_FOR_RULES {
            zlog_warn!(
                "响应正文超过规则缓冲上限（{} > {} 字节，且无 content-length）：已整段缓冲并继续过滤 url={}",
                collected.len(),
                MAX_BUFFERED_BODY_FOR_RULES,
                info.full_url()
            );
        }
        let mut res = ResInfo {
            status: status.as_u16(),
            headers,
            body: collected,
            rule_sources: Vec::new(),
        };
        // 2026-12-15 用户令：S-B5 T3——保留一份原正文用于「这次过滤是否真的改了正文」判定
        // （逐字节精确比较，不用哈希，避免碰撞导致 framing 误判）；只在进入缓冲路径的响应上
        // 多一次拷贝，流式路径零开销。
        let original_body = res.body.clone();
        let applied = match ctx.opts.filter.handle_response(&info, &mut res) {
            Ok(applied) => applied,
            Err(e) => {
                ctx.opts.stats.errors.fetch_add(1, Ordering::Relaxed);
                zlog_warn!("过滤器处理响应失败（{}）: {e}", info.full_url());
                return error_response(errorpage::filter_error(&info, &e.to_string()));
            }
        };
        // 2026-12-13（用户令 m00641 ②）：响应级命中同样进请求日志，否则界面「规则」列空白。
        if !applied.is_empty() {
            record_response_rules(&ctx, &info, applied, &res.rule_sources);
        }
        let ResInfo {
            status: status_u16,
            mut headers,
            body,
            ..
        } = res;
        let body_changed = body != original_body;
        let body = Bytes::from(body);
        // 2026-12-15 用户令：S-B5 T3/T4——缓冲后按「原 framing × 正文是否改动 × trailers 条件」
        // 决定给客户端的 framing（替代旧实现无条件 remove+insert Content-Length）：
        //  - HEAD/204/304/1xx：无正文语义，不动 CL，也不得出现 Trailer/trailers；
        //  - h2 入站：无 chunked/CL 语义，仅当上游原本带 CL 才维护它（未变恢复原值、已变按新
        //    长度重算），原无 CL 时不新增 CL；trailers 交给 h2 帧（不写 Trailer 头）；
        //  - h1 入站 + T4 双门槛：必须分块（不写 CL）并保留 Trailer 头，trailers 随 body 写出；
        //  - h1 入站普通缓冲：正文逐字节未变时恢复原 framing（原 CL 原值；原 chunked/无 CL→
        //    未知长度 body 让 hyper 自动 chunked）；正文已变时原 chunked 仍分块，其余重算 CL。
        if !response_allows_trailers(status, is_head) {
            return build_response(status_u16, headers, full_body(body));
        }
        if inbound_h2 {
            // 2026-12-16 用户令（m02490 动态化收尾）：h2 入站缓冲后旧 `Content-Length` 一律先清掉——
            // 源站可能本无 CL（h2 入站无 CL 语义），或过滤器注入器写入的 CL（= 改前 body 长度）在
            // 正文被改写后已不符；只有上游原本带 CL 时才按「未变恢复原值 / 已变按新长度重算」维护。
            headers.remove(CONTENT_LENGTH);
            if let Some(original) = original_content_length.clone() {
                if body_changed {
                    headers.insert(CONTENT_LENGTH, content_length_value(body.len()));
                } else {
                    headers.insert(CONTENT_LENGTH, original);
                }
            }
            let buffered_trailers = collected_trailers.filter(|trailers| !trailers.is_empty());
            let out_body = if buffered_trailers.is_some() {
                full_body_with_trailers(body, buffered_trailers)
            } else {
                full_body(body)
            };
            return build_response(status_u16, headers, out_body);
        }
        if trailers_allowed {
            headers.remove(CONTENT_LENGTH);
            let buffered_trailers = collected_trailers.filter(|trailers| !trailers.is_empty());
            if buffered_trailers.is_some() {
                // 有 trailers 的响应必须分块：body 先产一帧 Data 再产 trailers 帧。
                return build_response(
                    status_u16,
                    headers,
                    full_body_with_trailers(body, buffered_trailers),
                );
            }
            // 上游声明了 Trailer 名单但没实际发 trailers 帧：仍按分块 + Trailer 头输出。
            return build_response(status_u16, headers, unknown_length_body(full_body(body)));
        }
        if body_changed {
            headers.remove(CONTENT_LENGTH);
            if original_chunked || original_content_length.is_none() {
                return build_response(status_u16, headers, unknown_length_body(full_body(body)));
            }
            headers.insert(CONTENT_LENGTH, content_length_value(body.len()));
            return build_response(status_u16, headers, full_body(body));
        }
        // 正文逐字节未变（T3）：恢复原 framing——原 CL 原值写回；原无 CL（h1 分块等）保持
        // 分块，不写 CL，由未知长度 body 让 hyper h1 自动输出 `Transfer-Encoding: chunked`。
        if let Some(original) = original_content_length.clone() {
            headers.remove(CONTENT_LENGTH);
            headers.insert(CONTENT_LENGTH, original);
            return build_response(status_u16, headers, full_body(body));
        }
        headers.remove(CONTENT_LENGTH);
        return build_response(status_u16, headers, unknown_length_body(full_body(body)));
    }

    // 流式路径：正文不落内存，只允许过滤器做头级处理。
    // 防御: 大响应/未知长度不缓冲，过滤器拿不到正文（与 Go writeResp 对
    //   ContentLength==-1 的处理一致）| 依据: `docs/INTERFACES.md:108-113` 的 ResInfo
    //   含 body，缓冲不了就不能保证正文级过滤 | 移除: handle_response 改为流式接口后。
    let mut res = ResInfo {
        status: status.as_u16(),
        headers,
        body: Vec::new(),
        rule_sources: Vec::new(),
    };
    match ctx.opts.filter.handle_response(&info, &mut res) {
        Ok(applied) => {
            if !applied.is_empty() {
                record_response_rules(&ctx, &info, applied, &res.rule_sources);
            }
        }
        Err(e) => {
            ctx.opts.stats.errors.fetch_add(1, Ordering::Relaxed);
            zlog_warn!("过滤器处理流式响应失败（{}）: {e}", info.full_url());
            return error_response(errorpage::filter_error(&info, &e.to_string()));
        }
    }
    let ResInfo {
        status: status_u16,
        mut headers,
        ..
    } = res;
    let stream_body = response.into_body();
    // 2026-12-15 用户令：S-B5 T4——流式路径条件透传 trailers：h1 入站且双门槛满足时必须
    // 分块（去掉 CL）并让 body 长度未知，hyper h1 才会按响应 `Trailer` 头写出 body trailers
    // （h2→h1 的 H2Body 长度未知；原 h2 响应若带 CL 需显式去掉；h1→h1 的 Incoming 已未知长度）。
    if trailers_allowed {
        headers.remove(CONTENT_LENGTH);
        return build_response(status_u16, headers, unknown_length_body(stream_body));
    }
    build_response(status_u16, headers, stream_body)
}

/// 上游失败响应（导航请求 HTML 错误页，其余纯文本）。
fn upstream_error_response(
    ctx: &ProxyCtx,
    info: &ReqInfo,
    err: &BoxErr,
    raw_os_error: Option<i32>,
) -> Response<RespBody> {
    ctx.opts.stats.errors.fetch_add(1, Ordering::Relaxed);
    let stage = egress::stage_of(err.as_ref());
    match stage {
        // 缺陷1：`stage=dns|tcp|tls|upstream` 直接可 grep；文案由 StageError::Display 给出。
        Some(stage) => zlog_warn!(
            "上游请求失败（{}）: [stage={}] {err}",
            info.full_url(),
            stage.as_str()
        ),
        None => zlog_warn!("上游请求失败（{}）: {err}", info.full_url()),
    };
    error_response(errorpage::upstream_error_with_stage(
        info,
        &err.to_string(),
        raw_os_error,
        stage,
    ))
}

/// 从错误链里取底层 OS 错误码（Windows 下对应 Winsock errno，如 10061）。
pub(crate) fn os_error_code(err: &BoxErr) -> Option<i32> {
    let mut current = err.source();
    if let Some(io) = err.downcast_ref::<std::io::Error>() {
        if let Some(code) = io.raw_os_error() {
            return Some(code);
        }
    }
    while let Some(source) = current {
        if let Some(io) = source.downcast_ref::<std::io::Error>() {
            if let Some(code) = io.raw_os_error() {
                return Some(code);
            }
        }
        current = source.source();
    }
    None
}

/// 按入站次序抽出可转发的头（跳过逐跳头与 `Connection` 列名），并取 Host 入站原值。
///
/// 2026-12-15 用户令（原样转发）：`remove_hop_headers` 的 `HeaderMap::remove` 是 swap_remove，
/// 删一个头会把末位头搬到被删位置，打乱出站头次序（h1_preview.md A1/A2 实测）。这里改为只读
/// 迭代过滤，不改变 `info.headers`；Host 用入站原值（含显式端口与大小写），缺失时才按 URL 合成。
fn ordered_non_hop_headers(
    info: &ReqInfo,
    host: &str,
    port: u16,
    default_port: u16,
    inbound_h2: bool,
) -> StdResult<(HeaderValue, Vec<(HeaderName, HeaderValue)>)> {
    // 2026-12-16 用户令（m02490 动态化收尾）：逐跳判定只按 RFC/Go 的 `HOP_HEADERS` 9 项；
    // `Connection` 里列出的自定义头（如 `X-Remove-Me`）不再删除——与原始头重放路径及直连基线
    // 一致（`Connection: keep-alive, X-Remove-Me` 与该头都原样转发；Connection 自身是逐跳头照删）。
    let is_hop = |name: &HeaderName| -> bool { HOP_HEADERS.iter().any(|h| name.as_str() == *h) };
    // 2026-12-16 用户令（m03973 没有死参数）：h2→h1 回退按 Chrome h1 直连基准处理——
    // `priority` 请求头丢弃（h2 线上 Chrome 带 `priority: u=0, i`，浏览器 h1 直连 18/18 不带；
    // 见 `h2_case_plan.md` §4；h2→h2 出站照旧保留）；`te` 按 token 语义回补固定单行
    // `TE: trailers`（§3.2 第 2 条；多值/多 token 合并）。h1 入站不走这里（`ordered_h1_headers`/
    // raw 重放保留原细节）。
    let mut te_emitted = false;

    // 2026-12-15 用户令（S-B4b Host 原值/`:authority`/显式端口）：优先用当前 `Host` 头
    // （尊重过滤器改值），其次入站原值（h2 的 `:authority` 原值，由 `build_req_info` 记进
    // `original_host`）；缺失时才按 URL 的 host:port 兜底合成。
    let mut host_value: Option<HeaderValue> = info
        .headers
        .get(HOST)
        .cloned()
        .or_else(|| info.original_host.clone());
    let mut out: Vec<(HeaderName, HeaderValue)> = Vec::with_capacity(info.headers.len());
    for (name, value) in info.headers.iter() {
        if *name == HOST {
            if host_value.is_none() {
                host_value = Some(value.clone());
            }
            continue;
        }
        if inbound_h2 && name.as_str() == "priority" {
            continue;
        }
        // 2026-12-15 用户令（S-B1.1 原样转发）：`Trailer` 声明与仅含 trailers 的 `TE` 是
        // 端到端语义（hyper 依靠出站请求上的 Trailer 头编码 chunked trailers；TE: trailers
        // 告知源站可回 trailers），不按逐跳头丢弃；其余逐跳头/Connection 列出的名字照旧跳过。
        if *name == TRAILER {
            out.push((name.clone(), value.clone()));
            continue;
        }
        if *name == TE {
            if inbound_h2 {
                if !te_emitted && te_has_trailers(&info.headers) {
                    out.push((TE, HeaderValue::from_static("trailers")));
                }
                te_emitted = true;
                continue;
            }
            let trailers_only = value
                .to_str()
                .map(|s| {
                    let s = s.trim();
                    !s.is_empty()
                        && s.split(',')
                            .all(|t| t.trim().eq_ignore_ascii_case("trailers"))
                })
                .unwrap_or(false);
            if trailers_only {
                out.push((name.clone(), value.clone()));
            }
            continue;
        }
        if is_hop(name) {
            continue;
        }
        out.push((name.clone(), value.clone()));
    }
    let host_value = match host_value {
        Some(v) => v,
        None => HeaderValue::from_str(&connect::format_authority(host, port, default_port))
            .map_err(|e| boxed_err(format!("Host 头非法（{host}:{port}）: {e}")))?,
    };
    Ok((host_value, out))
}

/// 2026-12-16 用户令（m03973 没有死参数）：h2→h1 的 `te` token 判定（逗号拆分、trim、忽略
/// 大小写找 `trailers`，对齐 Go `headerContains` 语义）。任一 `te` 值命中即回补。
fn te_has_trailers(headers: &HeaderMap) -> bool {
    headers.get_all(TE).iter().any(|value| {
        value
            .to_str()
            .map(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("trailers")))
            .unwrap_or(false)
    })
}

/// 2026-12-16 用户令（m03973 没有死参数）：h2→h1 回退的保序实现——按入站 h2 HEADERS 线序
/// （`h2_style::InboundHeaderStyle.fields`，含重复头交错位置）输出非逐跳头；Host 首行、
/// Connection 次行由调用方加在最前；`priority` 丢弃（Chrome h1 直连基准）、`te` 合并为单行
/// `TE: trailers`（`h2_case_plan.md` §3.2/§4）；`trailer` 保留原值。被过滤器删除/新增的头：
/// 按 `info.headers` 现值来（删掉的不输出、新增的追加在线序之后）。style 缺失时退回
/// `ordered_non_hop_headers`（HeaderMap 迭代序）。头名大小写由 `build_h1_request` 合成表补。
fn ordered_h2_headers(
    info: &ReqInfo,
    host: &str,
    port: u16,
    default_port: u16,
) -> StdResult<(HeaderValue, Vec<(HeaderName, HeaderValue)>)> {
    let Some(style) = h2_style::current_style() else {
        return ordered_non_hop_headers(info, host, port, default_port, true);
    };
    let host_value = match info.headers.get(HOST) {
        Some(value) => value.clone(),
        None => match info.original_host.clone() {
            Some(value) => value,
            None => HeaderValue::from_str(&connect::format_authority(host, port, default_port))
                .map_err(|e| boxed_err(format!("合成 Host 值非法: {e}")))?,
        },
    };
    let is_hop = |name: &HeaderName| -> bool { HOP_HEADERS.iter().any(|h| name.as_str() == *h) };
    let mut out: Vec<(HeaderName, HeaderValue)> = Vec::new();
    let mut used: Vec<(HeaderName, usize)> = Vec::new();
    let mut te_emitted = false;

    fn emit_h2_field(
        headers: &HeaderMap,
        name: HeaderName,
        out: &mut Vec<(HeaderName, HeaderValue)>,
        used: &mut Vec<(HeaderName, usize)>,
        te_emitted: &mut bool,
    ) {
        if name == TE {
            if !*te_emitted && te_has_trailers(headers) {
                out.push((TE, HeaderValue::from_static("trailers")));
            }
            *te_emitted = true;
            return;
        }
        let idx = match used.iter_mut().find(|(n, _)| *n == name) {
            Some((_, count)) => {
                let idx = *count;
                *count += 1;
                idx
            }
            None => {
                used.push((name.clone(), 1));
                0
            }
        };
        if let Some(value) = headers.get_all(&name).iter().nth(idx) {
            out.push((name, value.clone()));
        }
    }

    for field in &style.fields {
        let Ok(name) = HeaderName::from_bytes(field.as_bytes()) else {
            continue;
        };
        if name == HOST || name.as_str() == "priority" {
            continue;
        }
        if is_hop(&name) && name != TE && name != TRAILER {
            continue;
        }
        emit_h2_field(&info.headers, name, &mut out, &mut used, &mut te_emitted);
    }
    // 线序之外的头（过滤器新增、或 style 未记录的）：按 `info.headers` 迭代序追加。
    for name in info.headers.keys() {
        if name == HOST || name.as_str() == "priority" {
            continue;
        }
        if is_hop(name) && name != TE && name != TRAILER {
            continue;
        }
        let total = info.headers.get_all(name).iter().count();
        let used_count = used.iter().find(|(n, _)| n == name).map(|(_, c)| *c).unwrap_or(0);
        if used_count >= total {
            continue;
        }
        if *name == TE {
            if !te_emitted && te_has_trailers(&info.headers) {
                out.push((TE, HeaderValue::from_static("trailers")));
            }
            te_emitted = true;
            continue;
        }
        for value in info.headers.get_all(name).iter().skip(used_count) {
            out.push((name.clone(), value.clone()));
        }
    }
    Ok((host_value, out))
}

/// 2026-12-17 fidelity 审计修复：池复用/回退重建时，若入站 `Connection` 是单一且语义纯的
/// `keep-alive`/`close`（大小写不敏感），保留其原值字节（如 `Keep-Alive`），不再统一改写成
/// 小写；复合令牌/多行/策略不一致仍走策略合成值。仅作用于 h1 入站重建路径。
fn preserved_connection_value(info: &ReqInfo, policy: ConnPolicy) -> Option<HeaderValue> {
    let values: Vec<&HeaderValue> = info.headers.get_all(CONNECTION).iter().collect();
    let [value] = values.as_slice() else {
        return None;
    };
    let text = value.to_str().ok()?.trim();
    match policy {
        ConnPolicy::KeepAlive if text.eq_ignore_ascii_case("keep-alive") => Some((*value).clone()),
        ConnPolicy::Close if text.eq_ignore_ascii_case("close") => Some((*value).clone()),
        _ => None,
    }
}

/// 2026-12-16 用户令（m02490 动态化收尾）：有入站原始头序（h1 入站）时重建出站 h1 头列表——
/// Host/Connection 与其余头按原始行序摆（Host 在原来的位置，不再强制首行）；`Connection` 行
/// 由 `ConnPolicy` 重生成（`Omit` 时不写），其余行沿用当前 headers 的值（过滤器改后的值就地
/// 生效、被删的头不出现、新增的头追加在末尾）；`HOP_HEADERS` 逐跳头照旧剔除。
fn ordered_h1_headers(
    info: &ReqInfo,
    host: &str,
    port: u16,
    default_port: u16,
    policy: ConnPolicy,
    order: &[String],
) -> StdResult<Vec<(HeaderName, HeaderValue)>> {
    let mut host_value: Option<HeaderValue> = info
        .headers
        .get(HOST)
        .cloned()
        .or_else(|| info.original_host.clone());
    let mut used_host = false;
    let mut used_conn = false;
    let mut emitted: Vec<String> = Vec::with_capacity(order.len());
    let mut out: Vec<(HeaderName, HeaderValue)> = Vec::with_capacity(info.headers.len() + 2);
    let is_hop = |name: &HeaderName| -> bool { HOP_HEADERS.iter().any(|h| name.as_str() == *h) };
    let conn_value = HeaderValue::from_static(policy.as_str().unwrap_or("keep-alive"));
    let preserved_conn = preserved_connection_value(info, policy);
    for entry in order {
        match entry.as_str() {
            "host" => {
                if !used_host {
                    used_host = true;
                    let value = match host_value.take() {
                        Some(v) => v,
                        None => HeaderValue::from_str(&connect::format_authority(
                            host,
                            port,
                            default_port,
                        ))
                        .map_err(|e| boxed_err(format!("Host 头非法（{host}:{port}）: {e}")))?,
                    };
                    out.push((HOST, value));
                }
            }
            "connection" => {
                if !used_conn {
                    used_conn = true;
                    if policy.as_str().is_some() {
                        let value = preserved_conn
                            .clone()
                            .unwrap_or_else(|| conn_value.clone());
                        out.push((CONNECTION, value));
                    }
                }
            }
            "te" => {
                if !emitted.iter().any(|n| n == "te") {
                    emitted.push("te".to_string());
                    for value in info.headers.get_all(TE).iter() {
                        if te_value_is_only_trailers(value) {
                            out.push((TE, value.clone()));
                        }
                    }
                }
            }
            "trailer" => {
                if !emitted.iter().any(|n| n == "trailer") {
                    emitted.push("trailer".to_string());
                    for value in info.headers.get_all(TRAILER).iter() {
                        out.push((TRAILER, value.clone()));
                    }
                }
            }
            other => {
                if emitted.iter().any(|n| n == other) {
                    continue;
                }
                emitted.push(other.to_string());
                let Ok(name) = HeaderName::from_bytes(other.as_bytes()) else {
                    continue;
                };
                if is_hop(&name) {
                    continue;
                }
                for value in info.headers.get_all(&name).iter() {
                    out.push((name.clone(), value.clone()));
                }
            }
        }
    }
    if !used_host {
        let value = match host_value.take() {
            Some(v) => v,
            None => HeaderValue::from_str(&connect::format_authority(host, port, default_port))
                .map_err(|e| boxed_err(format!("Host 头非法（{host}:{port}）: {e}")))?,
        };
        out.push((HOST, value));
    }
    if policy.as_str().is_some() && !used_conn {
        // 原请求没有 Connection 行但策略要求显式写（池关闭 close / 无 RawHead 兜底等）：补在末尾。
        let value = preserved_conn.unwrap_or(conn_value);
        out.push((CONNECTION, value));
    }
    // 过滤器新增的头（原始行序里没有）：追加在末尾，保证过滤结果生效。
    for name in info.headers.keys() {
        let lower = name.as_str().to_ascii_lowercase();
        if emitted.iter().any(|n| *n == lower) || matches!(lower.as_str(), "host" | "connection") {
            continue;
        }
        if is_hop(name) {
            continue;
        }
        emitted.push(lower);
        for value in info.headers.get_all(name).iter() {
            out.push((name.clone(), value.clone()));
        }
    }
    Ok(out)
}

/// 删除 hop-by-hop 头（含 `Connection` 里列出的字段名），与 Go `removeHopHeaders` 一致。
pub(crate) fn remove_hop_headers(headers: &mut HeaderMap) {
    if let Some(connection) = headers
        .get(CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    {
        for token in connection.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
                headers.remove(name);
            }
        }
    }
    for name in HOP_HEADERS {
        headers.remove(name);
    }
}

pub(crate) fn full_body(bytes: Bytes) -> RespBody {
    Full::new(bytes)
        .map_err(|e: std::convert::Infallible| -> BoxErr { match e {} })
        .boxed()
}

/// 构造响应（状态码 + 给定的头 + 体）。
pub(crate) fn build_response(status: u16, headers: HeaderMap, body: RespBody) -> Response<RespBody> {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    for (name, value) in headers.iter() {
        builder = builder.header(name, value);
    }
    builder.body(body).unwrap_or_else(|e| {
        zlog_warn!("构造响应失败: {e}");
        plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Zen: 构造响应失败")
    })
}

/// 纯文本错误响应（不经过过滤器）。
pub(crate) fn plain_response(status: StatusCode, text: &str) -> Response<RespBody> {
    let mut response = Response::new(full_body(Bytes::from(text.to_string())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

/// CONNECT 建立成功的响应（纯隧道 200，或 MITM 200）。
pub(crate) fn established_response() -> Response<RespBody> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = StatusCode::from_u16(200).unwrap_or(StatusCode::OK);
    response
}

/// 拦截响应（规则命中时直接返回；`BlockResponse` → `BlockPage` 由 `app.rs` 适配）。
pub(crate) fn block_response(block: BlockPage) -> Response<RespBody> {
    let status = StatusCode::from_u16(block.status).unwrap_or(StatusCode::NO_CONTENT);
    let mut builder = Response::builder().status(status);
    if !block.content_type.is_empty() {
        builder = builder.header(CONTENT_TYPE, block.content_type);
    }
    for (name, value) in block.headers.iter() {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let body = if status == StatusCode::NO_CONTENT {
        // 204 不允许正文；测试用的拦截响应就是 204 空体。
        empty_body()
    } else {
        full_body(Bytes::from(block.body))
    };
    let mut response = builder
        .body(body)
        .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Zen: 构造拦截响应失败"));
    // 标记来源：只认过滤器拦截响应，不误伤源站自己返回的 204（见 maybe_abort_blocked_head）。
    response.extensions_mut().insert(BlockedByFilter);
    response
}

/// 过滤器拦截响应标记（只存在于内存响应扩展，不写到线上）。
#[derive(Clone, Copy, Debug)]
pub(crate) struct BlockedByFilter;

/// 被拦 HEAD 请求在传输层断开（不写 HTTP 响应）。
///
/// 2026-12-16 用户令（m00001）：两测试站只用 `fetch(HEAD, no-cors)` 的 reject 判 blocked，
/// 任何 HTTP 状态码都会 resolve；广告脚本的 GET/POST 仍走 204 成功响应，不受影响。
#[derive(Debug)]
pub(crate) struct AbortHead;

impl std::fmt::Display for AbortHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("filtered HEAD aborted before response")
    }
}

impl std::error::Error for AbortHead {}

/// 请求是否为 `fetch(HEAD, mode:"no-cors")` 这类不透明探测（两测试站判定用）。
///
/// 2026-12-16 用户令（m00001/m00900）：普通 HEAD（默认 cors / 同源 / 非浏览器工具无
/// Sec-Fetch-Mode）保持 204 原语义；只有不透明探测才走传输层断开，避免通用网站因网络错误重试。
pub(crate) fn is_opaque_head_probe(method: &Method, headers: &HeaderMap) -> bool {
    method == Method::HEAD
        && headers
            .get("sec-fetch-mode")
            .and_then(|value| value.to_str().ok())
            == Some("no-cors")
}

/// 被拦的不透明 HEAD 探测（过滤器 204）转为传输层错误；其它响应原样返回。
///
/// 2026-12-16 用户令（m00001/m00900）触发条件＝`is_opaque_head_probe` ＋ 过滤器 204（带
/// BlockedByFilter 标记）＋ 首请求（h2 传 true：RST_STREAM(INTERNAL_ERROR) 不触发 Chrome 的
/// h1 复用连接自动重发；h1 复用连接上的后续 HEAD 返回 204，Chrome 对“复用连接在响应前关闭”
/// 会立即重发 1–2 次，见 `测试临时\adblock-probe\h1_retry_probe.txt`：同源复用 3 次/跨源复用 2 次/新连接 1 次）。
///
/// h1：hyper `proto/h1/dispatch.rs:383-398` 在 write_head 前传播 service 错误 → 关连接无响应。
/// h2：hyper `proto/h2/server.rs:465-469` 发 `RST_STREAM(INTERNAL_ERROR)`（error.rs:353-359），
/// 只重置该流、连接保持（`server.rs:572-586` 的 H2Stream Output=()），不选可重试的
/// REFUSED_STREAM。
pub(crate) fn maybe_abort_blocked_head(
    is_opaque_head: bool,
    is_first_on_conn: bool,
    response: Response<RespBody>,
) -> Result<Response<RespBody>, AbortHead> {
    if is_opaque_head
        && is_first_on_conn
        && response.status() == StatusCode::NO_CONTENT
        && response.extensions().get::<BlockedByFilter>().is_some()
    {
        Err(AbortHead)
    } else {
        Ok(response)
    }
}

/// `$redirect` 命中：307 + Location，并按 Go 语义回显跨源请求的 Origin。
///
/// 对齐真源：`zen-desktop/internal/networkrules/response.go:78-95`
///   · 用 307 而非 308：308 会被客户端缓存，规则改动后旧跳转仍在生效（Go 注释原文如此）；
///   · 请求带 `Origin`（非空且非字面量 `null`）时回写 `Access-Control-Allow-Origin`，
///     否则页面里跨源 `fetch`/`XHR` 命中规则重定向后会被浏览器判 CORS 失败。
pub(crate) fn redirect_response(location: &str, req_headers: &http::HeaderMap) -> Response<RespBody> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
    match HeaderValue::from_str(location) {
        Ok(value) => {
            response.headers_mut().insert(LOCATION, value);
            response.headers_mut().insert(
                CONTENT_LENGTH,
                HeaderValue::from_static("0"),
            );
            if let Some(origin) = req_headers
                .get(http::header::ORIGIN)
                .and_then(|v| v.to_str().ok())
            {
                if !origin.is_empty() && origin != "null" {
                    if let Ok(v) = HeaderValue::from_str(origin) {
                        response
                            .headers_mut()
                            .insert(http::header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
                    } else {
                        zlog_warn!("Origin 头不是合法 HTTP 头值（{origin}），未回写 CORS 头");
                    }
                }
            }
        }
        Err(e) => {
            zlog_warn!("重定向目标不是合法 HTTP 头值（{location}）: {e}");
            return plain_response(StatusCode::BAD_GATEWAY, "Zen: 重定向目标非法");
        }
    }
    response
}

fn error_response(page: ErrorPage) -> Response<RespBody> {
    let status = StatusCode::from_u16(page.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, page.content_type);
    for (name, value) in page.extra_headers.iter() {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(full_body(Bytes::from(page.body)))
        .unwrap_or_else(|_| plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Zen: 错误页构造失败"))
}

/// `$redirect` 合成响应的跨源语义测试。
///
/// 真源：`zen-desktop/internal/networkrules/response.go:78-95`（307 + 回显 Origin 的 ACAO）。
/// 这组测试守的是"回退即红"：把状态改回 302、或删掉 ACAO 回显，这里必须失败。
#[cfg(test)]
mod cors_redirect_tests {
    use super::*;
    use http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN};

    fn headers_with_origin(origin: Option<&str>) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        if let Some(o) = origin {
            h.insert(ORIGIN, HeaderValue::from_str(o).expect("origin 头构造失败"));
        }
        h
    }

    #[test]
    fn redirect_with_origin_uses_307_and_echoes_acao() {
        let resp = redirect_response(
            "https://target.test/x",
            &headers_with_origin(Some("https://page.test")),
        );
        assert_eq!(
            resp.status(),
            StatusCode::TEMPORARY_REDIRECT,
            "必须用 307（308 会被缓存，302 与 Go 不一致）"
        );
        assert_ne!(resp.status(), StatusCode::FOUND, "不得退回 302");
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://page.test"),
            "跨源重定向必须回显 Origin，否则页面里 fetch 会判 CORS 失败"
        );
        assert_eq!(
            resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
            Some("https://target.test/x")
        );
    }

    #[test]
    fn redirect_with_origin_null_does_not_emit_acao() {
        let resp = redirect_response(
            "https://target.test/x",
            &headers_with_origin(Some("null")),
        );
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert!(
            resp.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
            "Origin: null 属于不可信来源（沙箱/文件页），不得回显"
        );
    }

    #[test]
    fn redirect_without_origin_does_not_emit_acao() {
        let resp = redirect_response("https://target.test/x", &headers_with_origin(None));
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert!(resp.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    }

    #[test]
    fn redirect_with_illegal_location_still_returns_502() {
        let resp = redirect_response("http://bad\r\nX: y", &headers_with_origin(Some("https://p.test")));
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "非法 Location 仍须 502，不得变成 307");
    }
}

/// 「非文档响应按规则缓冲」判定的单元测试（2026-12-13，YT 广告线）。
///
/// 守三件事：①`ZEN_BODY_BUFFER_POLICY` 只把 `doc-only`/`doc_only` 当旧行为，其余（含缺省、
/// 无法识别）都回落 `precise`；②只有 JSON/XML 家族媒体类型才可能走规则缓冲，HTML 走文档
/// 路径、图片/视频/文本不缓冲；③体积上限与文档口径一致，避免两条路径悄悄分叉。
#[cfg(test)]
mod yt_body_buffer_policy_tests {
    use super::*;

    fn headers_with_content_type(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_str(value).expect("Content-Type 构造失败"),
        );
        headers
    }

    #[test]
    fn policy_parses_only_doc_only_as_legacy() {
        assert!(!parse_body_buffer_policy(Some("doc-only")));
        assert!(!parse_body_buffer_policy(Some(" DOC_ONLY ")));
        assert!(parse_body_buffer_policy(Some("precise")));
        assert!(parse_body_buffer_policy(Some("")));
        assert!(parse_body_buffer_policy(Some("garbage")));
        assert!(parse_body_buffer_policy(None), "缺省必须是 precise");
    }

    #[test]
    fn json_and_xml_media_types_may_need_body() {
        for media in [
            "application/json",
            "application/json; charset=utf-8",
            "application/vnd.youtube.yt+json",
            "text/xml",
            "application/xml",
            "APPLICATION/JSON",
            // F-B6.4 T1：JS 正文规则（$replace）需要缓冲。
            "application/javascript",
            "application/x-javascript",
            "text/javascript",
            "application/ecmascript",
            "text/ecmascript",
        ] {
            assert!(
                response_media_type_may_need_body(&headers_with_content_type(media)),
                "应视为可改写正文：{media}"
            );
        }
        for media in [
            "text/html",
            "text/html; charset=utf-8",
            "text/plain",
            "text/css",
            "image/jpeg",
            "video/mp4",
            "application/octet-stream",
        ] {
            assert!(
                !response_media_type_may_need_body(&headers_with_content_type(media)),
                "不应走规则缓冲：{media}"
            );
        }
        assert!(!response_media_type_may_need_body(&HeaderMap::new()));
    }

    #[test]
    fn body_limit_matches_document_limit() {
        assert_eq!(MAX_BUFFERED_BODY_FOR_RULES, MAX_BUFFERED_RESPONSE);
    }
}

/// 请求目标保真（S-B4a）单元测试：原始目标回放、`OPTIONS *`、URL 被改写时回退。
#[cfg(test)]
mod request_target_tests {
    use super::*;

    fn req_with_raw(url: &str, raw: Option<&str>) -> ReqInfo {
        let mut info = ReqInfo::new(Method::GET, url);
        info.raw_target = raw.map(|s| s.to_string());
        info
    }

    #[test]
    fn raw_target_preserves_dot_segments_backslash_and_utf8() {
        let info = req_with_raw(
            "https://www.11183.com.cn/case/h1_path_dot/b/c?x=1",
            Some("/case/h1_path_dot/a/../b/./c?x=1"),
        );
        assert_eq!(
            raw_expected_target(&info, false).as_deref(),
            Some("/case/h1_path_dot/a/../b/./c?x=1")
        );
        let info = req_with_raw(
            "https://www.11183.com.cn/case/h1_path_backslash/a/b/c?x=1",
            Some("/case/h1_path_backslash/a\\b\\c?x=1"),
        );
        assert_eq!(
            raw_expected_target(&info, false).as_deref(),
            Some("/case/h1_path_backslash/a\\b\\c?x=1")
        );
        let info = req_with_raw(
            "https://www.11183.com.cn/case/h1_path_rawutf8/%E4%B8%AD?x=%E4%B8%AD",
            Some("/case/h1_path_rawutf8/中?x=中"),
        );
        assert_eq!(
            raw_expected_target(&info, false).as_deref(),
            Some("/case/h1_path_rawutf8/中?x=中")
        );
    }

    #[test]
    fn raw_target_asterisk_only_when_url_is_still_root() {
        let info = req_with_raw("https://www.11183.com.cn/", Some("*"));
        assert_eq!(raw_expected_target(&info, false).as_deref(), Some("*"));
        // 过滤器把 URL 改成 /foo 后不能再回放 `*`。
        let info = req_with_raw("https://www.11183.com.cn/foo", Some("*"));
        assert_eq!(raw_expected_target(&info, false), None);
    }

    #[test]
    fn raw_target_falls_back_when_url_rewritten_or_forwarding() {
        let info = req_with_raw(
            "https://www.11183.com.cn/case/rewritten?x=2",
            Some("/case/h1_path_dot/a/../b/./c?x=1"),
        );
        assert_eq!(raw_expected_target(&info, false), None);
        let info = req_with_raw(
            "http://www.11183.com.cn/case/h1_plain_forward?x=1",
            Some("/case/h1_plain_forward?x=1"),
        );
        assert_eq!(
            raw_expected_target(&info, true).as_deref(),
            Some("http://www.11183.com.cn/case/h1_plain_forward?x=1")
        );
    }

    #[test]
    fn h1_request_line_uses_raw_target_for_asterisk_and_dot_segments() {
        let info = req_with_raw("https://www.11183.com.cn/", Some("*"));
        let request =
            build_h1_request(&info, empty_body(), true, false, None, ConnPolicy::Omit, false).expect("构造");
        assert_eq!(request.uri().to_string(), "*");
        let info = req_with_raw(
            "https://www.11183.com.cn/case/h1_path_dot/b/c?x=1",
            Some("/case/h1_path_dot/a/../b/./c?x=1"),
        );
        let request =
            build_h1_request(&info, empty_body(), true, false, None, ConnPolicy::Omit, false).expect("构造");
        assert_eq!(
            request.uri().to_string(),
            "/case/h1_path_dot/a/../b/./c?x=1"
        );
    }
}

/// Host 原值 / `:authority` / 显式端口（S-B4b）单元测试。
#[cfg(test)]
mod host_authority_tests {
    use super::*;

    fn info_from(req: Request<()>, url: &str) -> ReqInfo {
        let (parts, _) = req.into_parts();
        build_req_info(&parts, &Url::parse(url).expect("valid url"), &ClientInfo::default())
    }

    #[test]
    fn h1_host_original_value_used_in_rebuilt_outbound() {
        let req = Request::builder()
            .method("GET")
            .uri("/x")
            .header("host", "EXAMPLE.com:443")
            .body(())
            .expect("request");
        let info = info_from(req, "https://example.com/x");
        assert_eq!(
            info.original_host.as_ref().and_then(|v| v.to_str().ok()),
            Some("EXAMPLE.com:443")
        );
        let out = build_h1_request(&info, empty_body(), true, false, None, ConnPolicy::Omit, false)
            .expect("build h1");
        assert_eq!(
            out.headers().get(HOST).and_then(|v| v.to_str().ok()),
            Some("EXAMPLE.com:443")
        );
    }

    #[test]
    fn h2_authority_original_used_as_host_in_h1_outbound() {
        // h2 入站没有 Host 头，`:authority` 在 parts.uri.authority()；出站 h1 Host 必须原样带回。
        let req = Request::builder()
            .method("GET")
            .uri("https://www.11183.com.cn:8443/x")
            .body(())
            .expect("request");
        let info = info_from(req, "https://www.11183.com.cn/x");
        assert_eq!(
            info.original_authority.as_deref(),
            Some("www.11183.com.cn:8443")
        );
        let out = build_h1_request(&info, empty_body(), true, false, None, ConnPolicy::Omit, false)
            .expect("build h1");
        assert_eq!(
            out.headers().get(HOST).and_then(|v| v.to_str().ok()),
            Some("www.11183.com.cn:8443")
        );
    }

    #[test]
    fn h2_outbound_authority_from_h1_host_original() {
        let req = Request::builder()
            .method("GET")
            .uri("/x")
            .header("host", "www.11183.com.cn:443")
            .body(())
            .expect("request");
        let info = info_from(req, "https://www.11183.com.cn/x");
        let out = build_h2_request(&info, empty_body()).expect("build h2");
        assert_eq!(
            out.uri().authority().map(|a| a.as_str()),
            Some("www.11183.com.cn:443")
        );
        assert_eq!(out.uri().path(), "/x");
    }

    #[test]
    fn h2_outbound_authority_from_h2_inbound_authority() {
        let req = Request::builder()
            .method("GET")
            .uri("https://example.com:8443/a?b=1")
            .body(())
            .expect("request");
        let info = info_from(req, "https://example.com/a?b=1");
        let out = build_h2_request(&info, empty_body()).expect("build h2");
        assert_eq!(
            out.uri().authority().map(|a| a.as_str()),
            Some("example.com:8443")
        );
        assert_eq!(out.uri().path_and_query().map(|p| p.as_str()), Some("/a?b=1"));
    }

    #[test]
    fn missing_original_host_falls_back_to_url_authority() {
        let mut info = ReqInfo::new(Method::GET, "https://example.com:443/x");
        let out = build_h1_request(&info, empty_body(), true, false, None, ConnPolicy::Omit, false)
            .expect("build h1");
        assert_eq!(
            out.headers().get(HOST).and_then(|v| v.to_str().ok()),
            Some("example.com")
        );
        let out = build_h2_request(&info, empty_body()).expect("build h2");
        assert_eq!(out.uri().authority().map(|a| a.as_str()), Some("example.com"));
        // 显式非默认端口：URL 兜底合成保留端口。
        info.url = Url::parse("https://example.com:8443/x").expect("url");
        let out = build_h2_request(&info, empty_body()).expect("build h2");
        assert_eq!(
            out.uri().authority().map(|a| a.as_str()),
            Some("example.com:8443")
        );
    }

    #[test]
    fn invalid_original_authority_falls_back_to_url_authority() {
        let mut info = ReqInfo::new(Method::GET, "https://example.com/x");
        info.original_authority = Some("bad host".to_string());
        let out = build_h2_request(&info, empty_body()).expect("build h2");
        assert_eq!(out.uri().authority().map(|a| a.as_str()), Some("example.com"));
        assert_eq!(out.uri().path(), "/x");
    }

    #[test]
    fn forward_plain_keeps_client_host_value() {
        let req = Request::builder()
            .method("GET")
            .uri("http://example.invalid/a?x=1")
            .header("host", "other.invalid:8080")
            .body(())
            .expect("request");
        let info = info_from(req, "http://example.invalid/a?x=1");
        let out = build_forward_request(&info, empty_body(), None).expect("build forward");
        assert_eq!(
            out.headers().get(HOST).and_then(|v| v.to_str().ok()),
            Some("other.invalid:8080")
        );
        assert_eq!(out.uri().to_string(), "http://example.invalid/a?x=1");
    }
}

/// 响应方向保真（S-B5：T1 辅助/T3 framing/T4 trailers/G1 h2 出站 TE/T5 序列化/T10+C5 门）单元测试。
#[cfg(test)]
mod response_fidelity_tests {
    use super::*;

    fn info_with(method: &str, url: &str, headers: &[(&str, &str)]) -> ReqInfo {
        let mut builder = Request::builder().method(method).uri("/x");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let req = builder.body(()).expect("request");
        let (parts, _) = req.into_parts();
        build_req_info(
            &parts,
            &Url::parse(url).expect("valid url"),
            &ClientInfo::default(),
        )
    }

    fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
        headers.get(name).and_then(|v| v.to_str().ok())
    }

    // ---- G1：h2 出站保留 `TE: trailers` 与 `Trailer`，其余逐跳头/Connection 列名照删 ----

    #[test]
    fn g1_h2_outbound_keeps_te_trailers_and_trailer_header() {
        let info = info_with(
            "GET",
            "https://other.example/x",
            &[
                ("host", "other.example"),
                ("connection", "keep-alive, x-listed"),
                ("x-listed", "drop-me"),
                ("te", "trailers"),
                ("trailer", "X-T"),
                ("x-custom", "keep-me"),
            ],
        );
        let out = build_h2_request(&info, empty_body()).expect("h2 request");
        assert_eq!(header_value(out.headers(), "te"), Some("trailers"));
        assert_eq!(header_value(out.headers(), "trailer"), Some("X-T"));
        assert_eq!(header_value(out.headers(), "x-custom"), Some("keep-me"));
        assert!(out.headers().get(CONNECTION).is_none(), "Connection 必须删");
        assert!(out.headers().get(HOST).is_none(), "Host 必须删（:authority 承担）");
        assert!(
            out.headers().get("x-listed").is_none(),
            "Connection 列出的头必须删"
        );
    }

    #[test]
    fn g1_h2_outbound_drops_te_values_other_than_trailers() {
        for raw in ["gzip", "trailers, gzip", "gzip, trailers", "trailers;q=1"] {
            let info = info_with(
                "GET",
                "https://other.example/x",
                &[("host", "other.example"), ("te", raw)],
            );
            let out = build_h2_request(&info, empty_body()).expect("h2 request");
            assert!(
                out.headers().get(TE).is_none(),
                "TE: {raw} 不应出现在 h2 出站请求"
            );
        }
        // 大小写不敏感、前后空白与多值纯 trailers 均保留。
        for raw in ["Trailers", " trailers ", "trailers, TRAILERS"] {
            let info = info_with(
                "GET",
                "https://other.example/x",
                &[("host", "other.example"), ("te", raw)],
            );
            let out = build_h2_request(&info, empty_body()).expect("h2 request");
            assert!(
                out.headers().get(TE).is_some(),
                "TE: {raw} 应保留在 h2 出站请求"
            );
        }
    }

    #[test]
    fn te_value_is_only_trailers_cases() {
        assert!(te_value_is_only_trailers(&HeaderValue::from_static("trailers")));
        assert!(te_value_is_only_trailers(&HeaderValue::from_static("Trailers")));
        assert!(te_value_is_only_trailers(&HeaderValue::from_static(
            " trailers , TRAILERS "
        )));
        assert!(!te_value_is_only_trailers(&HeaderValue::from_static("gzip")));
        assert!(!te_value_is_only_trailers(&HeaderValue::from_static(
            "trailers, gzip"
        )));
        assert!(!te_value_is_only_trailers(&HeaderValue::from_static("")));
        assert!(!te_value_is_only_trailers(&HeaderValue::from_static(",")));
    }

    // ---- T4：Trailer 名单解析 / TE 双门槛 / 无正文语义状态 ----

    #[test]
    fn response_trailer_names_parses_filters_and_dedups() {
        let mut headers = HeaderMap::new();
        headers.append(TRAILER, HeaderValue::from_static("X-Trailer, X-Other"));
        headers.append(
            TRAILER,
            HeaderValue::from_static("x-trailer, Content-Length, Keep-Alive, Bad Name, X-Trailer"),
        );
        let names = response_trailer_names(&headers);
        let names: Vec<&str> = names.iter().map(|n| n.as_str()).collect();
        assert_eq!(names, vec!["x-trailer", "x-other"]);
    }

    #[test]
    fn response_trailer_names_empty_when_no_header() {
        assert!(response_trailer_names(&HeaderMap::new()).is_empty());
    }

    #[test]
    fn request_te_trailers_cases() {
        let mut headers = HeaderMap::new();
        assert!(!request_te_trailers(&headers));
        headers.insert(TE, HeaderValue::from_static("gzip"));
        assert!(!request_te_trailers(&headers));
        headers.insert(TE, HeaderValue::from_static("gzip, Trailers"));
        assert!(request_te_trailers(&headers));
        headers.insert(TE, HeaderValue::from_static("trailers"));
        assert!(request_te_trailers(&headers));
    }

    #[test]
    fn response_allows_trailers_matrix() {
        assert!(response_allows_trailers(StatusCode::OK, false));
        assert!(response_allows_trailers(StatusCode::BAD_GATEWAY, false));
        assert!(!response_allows_trailers(StatusCode::OK, true), "HEAD 不得带 trailers");
        assert!(!response_allows_trailers(StatusCode::NO_CONTENT, false));
        assert!(!response_allows_trailers(StatusCode::NOT_MODIFIED, false));
        assert!(!response_allows_trailers(StatusCode::EARLY_HINTS, false));
    }

    // ---- T5-部分：1xx 序列化（状态行 + Title-Case 头 + 去 hop 头） ----

    #[test]
    fn serialize_interim_response_formats_and_filters_hop_headers() {
        let mut headers = HeaderMap::new();
        headers.append(
            http::header::LINK,
            HeaderValue::from_static("</style.css>; rel=preload; as=style"),
        );
        headers.insert("x-extra", HeaderValue::from_static("1"));
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive, x-hop"));
        headers.insert("x-hop", HeaderValue::from_static("secret"));
        headers.insert(http::header::TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        headers.insert(TRAILER, HeaderValue::from_static("X-T"));
        let bytes = serialize_interim_response(StatusCode::EARLY_HINTS, &headers);
        let text = String::from_utf8(bytes).expect("ascii");
        assert!(text.starts_with("HTTP/1.1 103 Early Hints\r\n"), "text={text:?}");
        assert!(text.ends_with("\r\n\r\n"), "text={text:?}");
        assert!(
            text.contains("Link: </style.css>; rel=preload; as=style\r\n"),
            "text={text:?}"
        );
        assert!(text.contains("X-Extra: 1\r\n"), "text={text:?}");
        assert!(!text.contains("Connection"), "text={text:?}");
        assert!(!text.contains("x-hop") && !text.contains("X-Hop"), "text={text:?}");
        assert!(!text.contains("Transfer-Encoding"), "text={text:?}");
        assert!(!text.contains("Trailer"), "text={text:?}");
    }

    #[test]
    fn serialize_interim_response_continue_has_empty_reason() {
        let bytes = serialize_interim_response(StatusCode::CONTINUE, &HeaderMap::new());
        assert_eq!(bytes, b"HTTP/1.1 100 Continue\r\n\r\n");
        let other = serialize_interim_response(StatusCode::from_u16(199).expect("199"), &HeaderMap::new());
        assert_eq!(other, b"HTTP/1.1 199 \r\n\r\n");
    }

    // ---- T5-部分：Expect: 100-continue 去重（入站已由 hyper 回 100 时不重复转发上游 100） ----

    #[test]
    fn interim_continue_is_suppressed_only_for_inbound_expect_continue() {
        assert!(
            !should_forward_interim(StatusCode::CONTINUE, true),
            "入站 Expect 已由 hyper 回 100，上游 100 不得重复转发"
        );
        assert!(
            should_forward_interim(StatusCode::CONTINUE, false),
            "入站无 Expect 时上游 100 照常转发"
        );
        assert!(
            should_forward_interim(StatusCode::EARLY_HINTS, true),
            "入站带 Expect 时 103 仍须转发"
        );
        assert!(should_forward_interim(StatusCode::EARLY_HINTS, false));
    }

    #[test]
    fn inbound_expect_continue_matches_header_value_case_insensitively() {
        let mut info = ReqInfo::new(Method::POST, "https://example.test/case");
        assert!(!inbound_expect_continue(&info), "无 Expect 头为 false");
        info.headers
            .insert(http::header::EXPECT, HeaderValue::from_static("100-continue"));
        assert!(inbound_expect_continue(&info));
        info.headers
            .insert(http::header::EXPECT, HeaderValue::from_static("  100-Continue "));
        assert!(inbound_expect_continue(&info), "大小写与 OWS 不敏感");
        info.headers
            .insert(http::header::EXPECT, HeaderValue::from_static("something-else"));
        assert!(!inbound_expect_continue(&info), "非 100-continue 的 Expect 不触发去重");
    }

    // ---- T5 / S-B5.2 补丁：重试/回退前清空 1xx 队列（防重复下发） ----

    #[test]
    fn interim_queue_clear_discards_pending_h1_and_h2_entries() {
        let queue = InterimQueue::new();
        queue.push_h1_bytes(b"HTTP/1.1 103 Early Hints\r\nX-Attempt: 1\r\n\r\n");
        queue.push_h2(StatusCode::EARLY_HINTS, HeaderMap::new());
        queue.clear();
        let mut out = Vec::new();
        queue.take_h1_bytes(&mut out);
        assert!(out.is_empty(), "clear 后不得残留 h1 1xx 字节: {out:?}");
        assert!(queue.take_h2().is_none(), "clear 后不得残留 h2 1xx 条目");
        // clear 只清旧条目：之后新捕获的 1xx 必须正常保留（不误伤重试/后续请求）。
        queue.push_h2(StatusCode::EARLY_HINTS, HeaderMap::new());
        let kept = queue.take_h2().expect("clear 之后新捕获的 1xx 应保留");
        assert_eq!(kept.len(), 1);
        // 空队列 clear 是幂等的 no-op。
        queue.clear();
        queue.clear();
        assert!(queue.take_h2().is_none());
    }

    // ---- T3/T4：body 包装（未知长度 / data+trailers 帧序） ----

    #[tokio::test]
    async fn unknown_length_body_is_not_exact_and_forwards_frames() {
        let wrapped = unknown_length_body(full_body(Bytes::from_static(b"hello")));
        let hint = hyper::body::Body::size_hint(&wrapped);
        assert!(hint.exact().is_none(), "未知长度包装的 size_hint 不能是精确值");
        let collected = wrapped.collect().await.expect("collect");
        assert!(collected.trailers().is_none());
        assert_eq!(collected.to_bytes().as_ref(), b"hello");
    }

    #[tokio::test]
    async fn buffered_trailers_body_emits_data_then_trailers() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-trailer", HeaderValue::from_static("tv"));
        let wrapped = full_body_with_trailers(Bytes::from_static(b"doc"), Some(trailers.clone()));
        assert!(
            hyper::body::Body::size_hint(&wrapped).exact().is_none(),
            "带 trailers 的缓冲 body 必须未知长度（h1 走分块）"
        );
        let collected = wrapped.collect().await.expect("collect");
        let trailers = collected.trailers().cloned().expect("trailers");
        assert_eq!(header_value(&trailers, "x-trailer"), Some("tv"));
        assert_eq!(collected.to_bytes().as_ref(), b"doc");
    }

    #[tokio::test]
    async fn buffered_trailers_body_empty_data_still_emits_trailers() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-trailer", HeaderValue::from_static("tv"));
        let wrapped = full_body_with_trailers(Bytes::new(), Some(trailers));
        let collected = wrapped.collect().await.expect("collect");
        let trailers = collected.trailers().cloned().expect("trailers");
        assert_eq!(header_value(&trailers, "x-trailer"), Some("tv"));
        assert!(collected.to_bytes().is_empty());
    }

    // ---- T10 + C5：池复用门（纯函数） ----

    #[test]
    fn pool_reuse_gate_methods_and_plain_forwarding() {
        // T10：非幂等方法一律不复用（https 也不复用）。
        for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
            assert!(
                !pool_reuse_eligible(&method, false, true, false, false),
                "{method} 不应允许池复用"
            );
            assert!(!pool_reuse_eligible(&method, false, false, false, false));
        }
        // 幂等方法：https 可复用；明文非转发/非 app-direct 可复用（C5）。
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(pool_reuse_eligible(&method, false, true, false, false));
            assert!(pool_reuse_eligible(&method, false, true, true, false));
            assert!(pool_reuse_eligible(&method, false, false, false, false));
        }
        // C5：明文经上游 forward / app-direct / raw 透传 / 非空体（调用方另门）之外不可复用。
        assert!(!pool_reuse_eligible(&Method::GET, false, false, false, true));
        assert!(!pool_reuse_eligible(&Method::GET, false, false, true, false));
        assert!(!pool_reuse_eligible(&Method::GET, true, true, false, false));
    }

    #[test]
    fn content_length_value_formats_decimal() {
        assert_eq!(content_length_value(0).to_str().ok(), Some("0"));
        assert_eq!(content_length_value(123456).to_str().ok(), Some("123456"));
    }
}

/// 2026-12-16 用户令（m03973 没有死参数）：h2→h1 回退的头序/重复交错/TE/priority 单元测试。
#[cfg(test)]
mod h2_fallback_tests {
    use super::*;

    fn h2_info(headers: &[(&'static str, &'static str)], orig_host: &str) -> ReqInfo {
        let mut req = Request::builder()
            .method("GET")
            .uri("https://localhost:8443/x")
            .body(())
            .expect("request");
        for (k, v) in headers {
            req.headers_mut()
                .append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        let (parts, _) = req.into_parts();
        let mut info = build_req_info(
            &parts,
            &Url::parse("https://localhost:8443/x").expect("url"),
            &ClientInfo::default(),
        );
        info.original_host = Some(HeaderValue::from_str(orig_host).expect("orig host"));
        info
    }

    fn pairs(fields: &[(HeaderName, HeaderValue)]) -> Vec<(String, String)> {
        fields
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_string(),
                    v.to_str().unwrap_or("").to_string(),
                )
            })
            .collect()
    }

    /// 线序（style.fields）保持：重复头按交错位置各取对应值；priority 丢；TE 单行合并；trailer 保留。
    #[tokio::test]
    async fn ordered_h2_headers_uses_wire_order_with_interleaved_duplicates() {
        let info = h2_info(
            &[
                ("x-dup", "one"),
                ("priority", "u=0, i"),
                ("x-other", "middle"),
                ("x-dup", "two"),
                ("accept", "*/*"),
                ("te", "trailers"),
                ("trailer", "X-T"),
                ("x-dup", "three"),
            ],
            "localhost:8443",
        );
        let style = Arc::new(h2_style::InboundHeaderStyle {
            fields: vec![
                "priority".to_string(),
                "x-dup".to_string(),
                "x-other".to_string(),
                "x-dup".to_string(),
                "accept".to_string(),
                "te".to_string(),
                "trailer".to_string(),
                "x-dup".to_string(),
            ],
            ..h2_style::InboundHeaderStyle::default()
        });
        let (host, fields) = h2_style::with_style(Some(style), async {
            ordered_h2_headers(&info, "localhost", 8443, 443)
        })
        .await
        .expect("ordered");
        assert_eq!(host.to_str().ok(), Some("localhost:8443"));
        assert_eq!(
            pairs(&fields),
            vec![
                ("x-dup".to_string(), "one".to_string()),
                ("x-other".to_string(), "middle".to_string()),
                ("x-dup".to_string(), "two".to_string()),
                ("accept".to_string(), "*/*".to_string()),
                ("te".to_string(), "trailers".to_string()),
                ("trailer".to_string(), "X-T".to_string()),
                ("x-dup".to_string(), "three".to_string()),
            ]
        );
    }

    /// 过滤器删除的头（style 有、info 无）跳过；新增的头（info 有、style 无）追加在线序之后；
    /// 不含 `trailers` 的 te 不回补；`te` 在原槽位输出。
    #[tokio::test]
    async fn ordered_h2_headers_respects_filter_delta_and_te_rules() {
        let info = h2_info(
            &[
                ("x-dup", "one"),
                ("x-keep", "k"),
                ("x-dup", "two"),
                ("te", "trailers"),
                ("x-added", "new"),
            ],
            "localhost:8443",
        );
        let style = Arc::new(h2_style::InboundHeaderStyle {
            fields: vec![
                "x-dup".to_string(),
                "x-removed".to_string(),
                "x-keep".to_string(),
                "x-dup".to_string(),
                "te".to_string(),
            ],
            ..h2_style::InboundHeaderStyle::default()
        });
        let (_, fields) = h2_style::with_style(Some(style), async {
            ordered_h2_headers(&info, "localhost", 8443, 443)
        })
        .await
        .expect("ordered");
        assert_eq!(
            pairs(&fields),
            vec![
                ("x-dup".to_string(), "one".to_string()),
                ("x-keep".to_string(), "k".to_string()),
                ("x-dup".to_string(), "two".to_string()),
                ("te".to_string(), "trailers".to_string()),
                ("x-added".to_string(), "new".to_string()),
            ]
        );

        // te 不含 trailers token → 整条丢弃（多个值合并判定：任一值含 trailers 才回补）。
        let info_gzip = h2_info(&[("te", "gzip"), ("accept", "*/*")], "localhost:8443");
        let style_gzip = Arc::new(h2_style::InboundHeaderStyle {
            fields: vec!["te".to_string(), "accept".to_string()],
            ..h2_style::InboundHeaderStyle::default()
        });
        let (_, fields_gzip) = h2_style::with_style(Some(style_gzip), async {
            ordered_h2_headers(&info_gzip, "localhost", 8443, 443)
        })
        .await
        .expect("ordered");
        assert_eq!(pairs(&fields_gzip), vec![("accept".to_string(), "*/*".to_string())]);

        // 多值 te（filter 合并后）：任一值含 trailers → 只在首个 te 槽位输出一行。
        let mut headers_multi = HeaderMap::new();
        headers_multi.append(TE, HeaderValue::from_static("gzip"));
        headers_multi.append(TE, HeaderValue::from_static("trailers, deflate"));
        assert!(te_has_trailers(&headers_multi));
        assert!(te_has_trailers(&{
            let mut h = HeaderMap::new();
            h.append(TE, HeaderValue::from_static(" trailers "));
            h
        }));
        assert!(!te_has_trailers(&{
            let mut h = HeaderMap::new();
            h.append(TE, HeaderValue::from_static("gzip, deflate"));
            h
        }));
    }

    /// style 缺失时退回 HeaderMap 序，但 priority 仍丢、TE 仍按 token 语义合并（不泄漏 priority）。
    #[tokio::test]
    async fn ordered_h2_headers_without_style_still_applies_priority_and_te_rules() {
        let info = h2_info(
            &[
                ("priority", "u=0, i"),
                ("accept", "*/*"),
                ("te", "trailers"),
                ("x-dup", "one"),
                ("x-dup", "two"),
            ],
            "localhost:8443",
        );
        let (host, fields) = ordered_h2_headers(&info, "localhost", 8443, 443).expect("ordered");
        assert_eq!(host.to_str().ok(), Some("localhost:8443"));
        assert_eq!(
            pairs(&fields),
            vec![
                ("accept".to_string(), "*/*".to_string()),
                ("te".to_string(), "trailers".to_string()),
                ("x-dup".to_string(), "one".to_string()),
                ("x-dup".to_string(), "two".to_string()),
            ]
        );
    }

    /// 2026-12-16 用户令（m03973 没有死参数）：h2 入站带 `:path *` 的 OPTIONS → 出站 h2 请求
    /// 必须是 `*`（用无路径的 scheme://authority Uri，让 h2 crate `Pseudo::request` 生成
    /// `:path: *`），不能被 `starts_with('/')` 滤成 `/`。
    #[test]
    fn build_h2_request_keeps_options_asterisk_form_path() {
        let mut info = ReqInfo::new(Method::OPTIONS, "https://example.test/");
        info.raw_target = Some("*".to_string());
        info.original_authority = Some("example.test".to_string());
        info.original_host = Some(HeaderValue::from_static("example.test"));
        let request = build_h2_request(&info, empty_body()).expect("构造 h2 请求");
        assert_eq!(request.method(), Method::OPTIONS);
        assert_eq!(request.uri().scheme_str(), Some("https"));
        assert_eq!(
            request.uri().authority().map(|a| a.as_str()),
            Some("example.test")
        );
        // http 1.6 会把"带 authority 的空路径"补成 `/`，所以手段是挂 `ext::PathStar` 扩展；
        // h2 客户端 encode 时对 OPTIONS 把 `:path` 覆盖成 `*`（见 vendor `client.rs`）。
        assert!(
            request.extensions().get::<h2::ext::PathStar>().is_some(),
            "OPTIONS * 必须挂 h2::ext::PathStar 扩展，否则 h2 客户端会发 :path /"
        );

        // 普通路径不受影响：仍带 /x。
        let mut normal = ReqInfo::new(Method::OPTIONS, "https://example.test/x");
        normal.raw_target = Some("/x".to_string());
        normal.original_authority = Some("example.test".to_string());
        let request = build_h2_request(&normal, empty_body()).expect("构造 h2 请求");
        assert_eq!(
            request.uri().path_and_query().map(|p| p.as_str()),
            Some("/x")
        );

        // raw_target 为 `*` 但方法不是 OPTIONS：不生成 *，回退 URL 路径 `/`。
        let mut get_star = ReqInfo::new(Method::GET, "https://example.test/");
        get_star.raw_target = Some("*".to_string());
        get_star.original_authority = Some("example.test".to_string());
        let request = build_h2_request(&get_star, empty_body()).expect("构造 h2 请求");
        assert!(
            request.extensions().get::<h2::ext::PathStar>().is_none(),
            "GET 的 `*` 不应触发 :path * 覆盖"
        );
        assert_eq!(
            request.uri().path_and_query().map(|p| p.as_str()),
            Some("/")
        );
    }

    /// 2026-12-16 用户令（m03973 没有死参数）：`choose_conn_policy` 不再替原请求补/改 Connection。
    #[test]
    fn choose_conn_policy_preserves_inbound_connection_semantics() {
        let no_conn = ReqInfo::new(Method::GET, "https://example.test/");
        assert_eq!(
            choose_conn_policy(&no_conn, false),
            ConnPolicy::Omit,
            "h1 入站无 Connection：不补也不改（HTTP/1.1 默认持久；池关闭亦然）"
        );
        let mut ka = ReqInfo::new(Method::GET, "https://example.test/");
        ka.headers
            .insert(CONNECTION, HeaderValue::from_static("keep-alive"));
        assert_eq!(choose_conn_policy(&ka, false), ConnPolicy::KeepAlive);
        let mut cl = ReqInfo::new(Method::GET, "https://example.test/");
        cl.headers
            .insert(CONNECTION, HeaderValue::from_static("keep-alive, Close"));
        assert_eq!(choose_conn_policy(&cl, false), ConnPolicy::Close);
        let mut h2_in = ReqInfo::new(Method::GET, "https://example.test/");
        assert_eq!(
            choose_conn_policy(&h2_in, true),
            ConnPolicy::KeepAlive,
            "h2 入站无 Connection；对应 h1 直连基线为 keep-alive"
        );
        // 防御性：h2 入站即便带了 Connection（协议非法、正常进不来）也按 h2 基线 keep-alive。
        h2_in
            .headers
            .insert(CONNECTION, HeaderValue::from_static("close"));
        assert_eq!(choose_conn_policy(&h2_in, true), ConnPolicy::KeepAlive);
    }
}

#[cfg(test)]
mod head_abort_tests {
    use super::*;

    fn marked_204() -> Response<RespBody> {
        let mut response = Response::new(empty_body());
        *response.status_mut() = StatusCode::NO_CONTENT;
        response.extensions_mut().insert(BlockedByFilter);
        response
    }

    fn headers_with_mode(mode: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(mode) = mode {
            headers.insert("sec-fetch-mode", HeaderValue::from_str(mode).unwrap());
        }
        headers
    }

    #[test]
    fn opaque_head_probe_requires_head_and_no_cors() {
        assert!(is_opaque_head_probe(
            &Method::HEAD,
            &headers_with_mode(Some("no-cors"))
        ));
        assert!(!is_opaque_head_probe(
            &Method::GET,
            &headers_with_mode(Some("no-cors"))
        ));
        assert!(!is_opaque_head_probe(
            &Method::HEAD,
            &headers_with_mode(Some("cors"))
        ));
        assert!(!is_opaque_head_probe(&Method::HEAD, &headers_with_mode(None)));
    }

    #[test]
    fn head_abort_opaque_head_first_on_conn_is_err() {
        assert!(maybe_abort_blocked_head(true, true, marked_204()).is_err());
    }

    #[test]
    fn head_abort_blocked_get_keeps_204() {
        let out = maybe_abort_blocked_head(false, true, marked_204());
        assert_eq!(out.expect("被拦 GET 不应断开").status(), StatusCode::NO_CONTENT);
    }

    #[test]
    fn head_abort_reused_connection_keeps_204() {
        let out = maybe_abort_blocked_head(true, false, marked_204());
        assert_eq!(
            out.expect("复用连接上的后续 HEAD 不应断开").status(),
            StatusCode::NO_CONTENT
        );
    }

    #[test]
    fn head_abort_origin_204_head_is_not_aborted() {
        let mut response = Response::new(empty_body());
        *response.status_mut() = StatusCode::NO_CONTENT;
        assert!(maybe_abort_blocked_head(true, true, response).is_ok());
    }

    #[test]
    fn head_abort_blocked_head_non_204_is_not_aborted() {
        let mut response = Response::new(empty_body());
        *response.status_mut() = StatusCode::FORBIDDEN;
        response.extensions_mut().insert(BlockedByFilter);
        assert!(maybe_abort_blocked_head(true, true, response).is_ok());
    }
}

/// H1（重复操作审计）：`redact_url_for_log` 改为直接复用 `ReqInfo.url` 解析结果后，
/// 脱敏输出必须与旧实现（`Url::parse(&info.full_url())` + 同格式）逐字符一致。
#[cfg(test)]
mod dup_ops_redact_tests {
    use super::*;

    /// 改动前 `redact_url_for_log` 的逐字实现副本（仅作对照基线）。
    fn legacy_redact_url_for_log(url: &str) -> String {
        match Url::parse(url) {
            Ok(parsed) => {
                let mut out = format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""));
                if let Some(port) = parsed.port() {
                    out.push_str(&format!(":{port}"));
                }
                out.push_str(parsed.path());
                out
            }
            Err(_) => url.split(['?', '#']).next().unwrap_or("").to_string(),
        }
    }

    #[test]
    fn redact_url_for_log_matches_legacy_and_drops_query_fragment_userinfo() {
        // 边界语料（Lead 16:57 批准要求）：空 query、空 path、IPv6 无端口、默认/显式端口、
        // 非 ASCII path、仅 user、多值 query、`@` 在 path、http 空 path。
        for raw in [
            "https://example.com/path?token=secret#frag",
            "http://user:pw@example.com:8080/a/b?x=1#y",
            "https://[::1]:8443/x?y=2",
            "http://example.com/",
            "https://example.com/%E4%B8%AD?q=%22",
            "https://example.com/path?",
            "http://example.com/a?b=1&c=2",
            "https://example.com/path?",
            "https://[::1]/x?y=2",
            "https://example.com:443/a?b=1",
            "http://example.com:80/a?b=1",
            "https://example.com:8443/a?b=1",
            "https://example.com/%E4%B8%AD%E6%96%87?q=1",
            "https://example.com/中文?q=1",
            "http://user@example.com/a?x=1",
            "https://example.com/a?b=1&c=2&d=3",
            "https://example.com/a@b?x=1",
            "https://example.com",
            "https://example.com?x=1",
            "http://example.com",
        ] {
            let info = ReqInfo::new(Method::GET, raw);
            // 旧实现：字符串重新解析；新实现：复用 info.url。
            let legacy = legacy_redact_url_for_log(&info.full_url());
            let now = redact_url_for_log(&info.url);
            assert_eq!(now, legacy, "raw={raw}");
            // 脱敏性质不变：query/fragment/userinfo 一个都不落。
            assert!(!now.contains('?'), "raw={raw} out={now}");
            assert!(!now.contains('#'), "raw={raw} out={now}");
            assert!(!now.contains("secret"), "raw={raw} out={now}");
            assert!(!now.contains("user"), "raw={raw} out={now}");
        }
        // 关键边界的具体期望值（逐字符钉住"源站仍收完整 query、日志只留 scheme://host[:port]/path"）。
        for (raw, expected) in [
            ("https://example.com", "https://example.com/"),
            ("https://example.com?x=1", "https://example.com/"),
            ("http://example.com", "http://example.com/"),
            ("https://example.com/path?", "https://example.com/path"),
            ("https://[::1]/x?y=2", "https://[::1]/x"),
            ("https://example.com:443/a?b=1", "https://example.com/a"),
            ("http://example.com:80/a?b=1", "http://example.com/a"),
            ("https://example.com:8443/a?b=1", "https://example.com:8443/a"),
            ("http://user@example.com/a?x=1", "http://example.com/a"),
            ("https://example.com/a?b=1&c=2&d=3", "https://example.com/a"),
            ("https://example.com/a@b?x=1", "https://example.com/a@b"),
            ("https://example.com/%E4%B8%AD%E6%96%87?q=1", "https://example.com/%E4%B8%AD%E6%96%87"),
        ] {
            let info = ReqInfo::new(Method::GET, raw);
            assert_eq!(redact_url_for_log(&info.url), expected, "raw={raw}");
            assert_eq!(
                redact_url_for_log(&info.url),
                legacy_redact_url_for_log(&info.full_url()),
                "raw={raw}"
            );
        }
    }
}

/// 2026-12-16 dup-ops H2 回归：`TtfbProbe` 与旧 `with_ttfb_probe` 的 `req_timing` 逐字符对照。
///
/// 覆盖 Lead 要求的 4 个成功路径（h1 新建 / h2 新建 / h1 池命中 / h2 池命中）的字段形态、
/// 无首帧（空体不记）、多帧只记首帧、错误路径逐字符不变、URL 脱敏不变。
#[cfg(test)]
mod dup_ops_ttfb_tests {
    use super::*;
    use http_body_util::{BodyExt, Empty};
    use hyper::body::Frame;
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    fn req_timing_lines(token: &str) -> Vec<String> {
        zen_core::log::recent(8000)
            .into_iter()
            .filter_map(|line| {
                let idx = line.find("req_timing proto=")?;
                let body = line[idx..].to_string();
                if body.contains(token) {
                    Some(body)
                } else {
                    None
                }
            })
            .collect()
    }

    fn strip_ts(line: &str) -> &str {
        line.find("req_timing proto=").map(|i| &line[i..]).unwrap_or(line)
    }

    /// 改动前 `with_ttfb_probe` 首帧日志的逐字参考实现（仅作对照基线）。
    fn legacy_ttfb_line(
        info: &ReqInfo,
        host: &str,
        port: u16,
        proto: &str,
        started: Instant,
        t_connect: Option<Duration>,
        uses_close: bool,
    ) -> String {
        let connect_ms = match t_connect {
            Some(d) => d.as_millis().to_string(),
            None => "-".to_string(),
        };
        let t_headers = started.elapsed();
        let t_ttfb = Some(started.elapsed());
        let ttfb_ms = match t_ttfb {
            Some(d) => d.as_millis().to_string(),
            None => "-".to_string(),
        };
        format!(
            "req_timing proto={} host={}:{} t_connect_ms={} t_headers_ms={} t_ttfb_ms={} uses_close={} err_kind={} url={}",
            proto,
            host,
            port,
            connect_ms,
            t_headers.as_millis(),
            ttfb_ms,
            u8::from(uses_close),
            "none",
            redact_url_for_log(&info.url)
        )
    }

    /// 计时数字在两次 `elapsed()` 里天然有 0–1ms 抖动；仅把这两个值归一化后逐字符比较，
    /// 其余字段/分隔符/顺序必须完全一致。
    fn normalize_timing(line: &str) -> String {
        let mut out = String::with_capacity(line.len());
        let mut rest = line;
        for key in ["t_headers_ms=", "t_ttfb_ms="] {
            if let Some(pos) = rest.find(key) {
                out.push_str(&rest[..pos + key.len()]);
                let after = &rest[pos + key.len()..];
                let digits = after.bytes().take_while(|b| b.is_ascii_digit()).count();
                if digits > 0 {
                    out.push('#');
                    rest = &after[digits..];
                } else {
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }

    fn field_ms(line: &str, key: &str) -> u64 {
        let pos = line.find(key).unwrap_or_else(|| panic!("缺少 {key}：{line}"));
        let after = &line[pos + key.len()..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u64>().unwrap_or_else(|e| panic!("{key} 不是数字：{line}（{e}）"))
    }

    /// Lead 要求：4 场景 `req_timing` 逐字符对照（h1 新建 / h2 新建 / h1 池命中 / h2 池命中）。
    #[tokio::test]
    async fn ttfb_probe_matches_legacy_in_four_paths() {
        let scenarios: [(&str, &str, &str, Option<Duration>, bool, &str); 4] = [
            ("h1-new", "ttfb-h1new.example", "h1", Some(Duration::from_millis(123)), true, "123"),
            ("h2-new", "ttfb-h2new.example", "h2", None, false, "-"),
            ("h1-pool", "ttfb-h1pool.example", "h1", Some(Duration::ZERO), false, "0"),
            ("h2-pool", "ttfb-h2pool.example", "h2", Some(Duration::ZERO), false, "0"),
        ];
        for (name, host, proto, t_connect, uses_close, expect_connect) in scenarios {
            let token = format!("host={host}:443 ");
            let info = ReqInfo::new(
                Method::GET,
                "https://example.com/p?token=secret",
            );
            let started = Instant::now() - Duration::from_millis(40);
            let legacy = legacy_ttfb_line(&info, host, 443, proto, started, t_connect, uses_close);
            let probe = TtfbProbe::for_request(&info, host, 443, proto, started, t_connect, uses_close);
            let body = with_ttfb_probe(full_body(Bytes::from_static(b"ok")), probe);
            let collected = body.collect().await.expect("收集探针响应体失败");
            assert_eq!(collected.to_bytes(), Bytes::from_static(b"ok"), "{name}: 探针不得改数据");

            let lines = req_timing_lines(&token);
            assert_eq!(lines.len(), 1, "{name}: 应恰好 1 行 req_timing；实际: {lines:?}");
            let now = &lines[0];
            assert_eq!(
                normalize_timing(now),
                normalize_timing(&legacy),
                "{name}: 新探针与旧实现输出应逐字符一致\n now   ={now}\n legacy={legacy}"
            );
            // 计时值仍合理（started 在 40ms 前）：t_headers 有值、t_ttfb 不小于 t_headers。
            let h = field_ms(now, "t_headers_ms=");
            let t = field_ms(now, "t_ttfb_ms=");
            assert!(h >= 30, "{name}: t_headers_ms 应约 40ms，实际 {h}：{now}");
            assert!(t >= h, "{name}: t_ttfb_ms({t}) 应 >= t_headers_ms({h})：{now}");
            assert!(
                now.contains(&format!("t_connect_ms={expect_connect} ")),
                "{name}: t_connect_ms 应为 {expect_connect}：{now}"
            );
            assert!(
                now.contains(&format!("uses_close={} ", u8::from(uses_close))),
                "{name}: uses_close 不符：{now}"
            );
            assert!(now.contains("err_kind=none "), "{name}: 首帧应记 err_kind=none：{now}");
            // 脱敏性质不变：query/fragment/userinfo 不落日志，url 仍是最后一个字段。
            assert!(now.ends_with("url=https://example.com/p"), "{name}: url 脱敏不符：{now}");
            assert!(!now.contains('?') && !now.contains('#') && !now.contains("secret"), "{name}: 泄漏 query：{now}");
        }
    }

    /// 错误路径（h1/h2 响应头前失败）仍走 `log_req_timing(&ReqInfo, ...)`：逐字符不变。
    #[test]
    fn error_path_log_req_timing_is_char_identical() {
        let cases: [(&str, &str, u16, &str, Option<Duration>, Duration, bool, &str, &str, &str); 2] = [
            (
                "ttfb-err-h1.example",
                "h1",
                443,
                "h1",
                Some(Duration::from_millis(12)),
                Duration::from_millis(37),
                true,
                "tcp",
                "http://user:pw@example.com:8080/a/b?x=1#frag",
                "url=http://example.com:8080/a/b",
            ),
            (
                "ttfb-err-h2.example",
                "h2",
                8443,
                "h2",
                None,
                Duration::from_millis(55),
                false,
                "h2",
                "https://example.com:8443/p?q=1",
                "url=https://example.com:8443/p",
            ),
        ];
        for (host, _tag, port, proto, t_connect, t_headers, uses_close, err_kind, raw, expect_url) in cases {
            let info = ReqInfo::new(Method::GET, raw);
            log_req_timing(&info, host, port, proto, t_connect, t_headers, None, uses_close, err_kind);
            let token = format!("host={host}:{port} ");
            let lines = req_timing_lines(&token);
            assert_eq!(lines.len(), 1, "{host}: 应恰好 1 行；实际: {lines:?}");
            let expected = format!(
                "req_timing proto={} host={}:{} t_connect_ms={} t_headers_ms={} t_ttfb_ms=- uses_close={} err_kind={} {}",
                proto,
                host,
                port,
                match t_connect { Some(d) => d.as_millis().to_string(), None => "-".to_string() },
                t_headers.as_millis(),
                u8::from(uses_close),
                err_kind,
                expect_url
            );
            assert_eq!(strip_ts(&lines[0]), expected, "{host}: 错误路径格式应逐字符不变");
        }
    }

    /// 无首帧：空响应体永不记 `req_timing`（旧实现同样只在首帧记）；探针不改控制流。
    #[tokio::test]
    async fn ttfb_probe_never_logs_for_empty_body() {
        let host = "ttfb-empty.example";
        let info = ReqInfo::new(Method::GET, "https://example.com/e?x=1");
        let probe = TtfbProbe::for_request(&info, host, 443, "h1", Instant::now(), None, false);
        let empty: RespBody = Empty::new()
            .map_err(|e: Infallible| -> BoxErr { match e {} })
            .boxed();
        let body = with_ttfb_probe(empty, probe);
        let collected = body.collect().await.expect("收集空响应体失败");
        assert!(collected.to_bytes().is_empty());
        let lines = req_timing_lines(&format!("host={host}:443 "));
        assert!(lines.is_empty(), "空体不应记 req_timing；实际: {lines:?}");
    }

    /// 多帧响应：只在首帧记一行（旧实现 `logged` 标志语义不变），后续帧原样透传。
    #[tokio::test]
    async fn ttfb_probe_logs_once_at_first_frame_and_passes_frames_through() {
        struct TwoFrames {
            remaining: u8,
        }
        impl hyper::body::Body for TwoFrames {
            type Data = Bytes;
            type Error = BoxErr;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, BoxErr>>> {
                if self.remaining == 0 {
                    return Poll::Ready(None);
                }
                self.remaining -= 1;
                let bytes = if self.remaining == 1 {
                    Bytes::from_static(b"first-")
                } else {
                    Bytes::from_static(b"second")
                };
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
        }
        let host = "ttfb-twoframes.example";
        let info = ReqInfo::new(Method::GET, "https://example.com/two?x=1");
        let probe = TtfbProbe::for_request(&info, host, 443, "h2", Instant::now(), None, false);
        let body = with_ttfb_probe(BoxBody::new(TwoFrames { remaining: 2 }), probe);
        let collected = body.collect().await.expect("收集多帧响应体失败");
        assert_eq!(collected.to_bytes(), Bytes::from_static(b"first-second"), "帧内容/顺序应原样透传");
        let lines = req_timing_lines(&format!("host={host}:443 "));
        assert_eq!(lines.len(), 1, "多帧只应在首帧记 1 行；实际: {lines:?}");
        assert!(lines[0].ends_with("url=https://example.com/two"), "首帧行脱敏不符：{}", lines[0]);
    }
}
