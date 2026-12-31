//! MITM（SA3）：CONNECT 之后在客户端连接上做 TLS 服务端，然后按 ALPN 跑 HTTP/2 或 HTTP/1.1 内层。
//!
//! 对应 Go `internal/proxy/proxy.go` 的 `proxyConnect` 解密分支（`:293-404`）：
//! 写 `200 Connection Established` → `tls.Server(clientConn, cert)` → `http.Server` 处理解密请求。
//!
//! 内层协议选择（与 Go 对齐）：
//! - 服务端 ALPN 列表 = `["h2", "http/1.1"]`，与 Go `proxy.go:357` 的 `NextProtos` 一致；
//! - 握手完成后读协商结果：`h2` → `hyper::server::conn::http2`；`http/1.1` 或客户端
//!   未提供 ALPN（协商结果为 `None`）→ 原有 `http1` 路径（行为与修复前完全一致）；
//! - 修复前这里只协商 `http/1.1`：偏好 h2 的客户端在 TLS 握手阶段收到
//!   `no_application_protocol` 告警而失败，随后 `add_transparent` 会把该主机记进透明列表，
//!   之后同一主机的 CONNECT 长期只能走纯隧道——这正是本次补齐的功能缺口。
//!
//! Rust 侧差异：
//! - hyper 1 没有 Hijacker，升级通过 `hyper::upgrade::on(req)` 完成（见 `server.rs`）；
//! - h2 内层没有 h1 式 `Upgrade`（WebSocket 的 h1 升级头在 h2 里是非法的连接级头），
//!   且未启用 RFC 8441 扩展 CONNECT（`enable_connect_protocol`）。因此浏览器在 h2 连接上
//!   发起 WebSocket 时会在内层失败并记 debug；是否回退 h1 由客户端决定（未在真实浏览器验证，
//!   见本次交付报告的未覆盖项）。

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http::{Request, Response};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zen_core::types::ClientInfo;
use zen_core::{zlog_debug, zlog_info, zlog_warn};

use super::local_endpoint;
use super::server::tls_mimic::{MirrorSpec, MirrorStream};
use super::server::{self, BoxErr, ProxyCtx, RespBody};
use super::{BoxedStream, TlsTerminator, UpgradedIo};

/// MITM 内层 ALPN 列表（顺序即服务端偏好：优先 h2）。
///
/// 依据: zen-desktop/internal/proxy/proxy.go:357——Go 侧
/// `NextProtos: []string{"h2", "http/1.1"}`；此前 Rust 只写 `http/1.1`，导致
/// 偏好/只支持 h2 的客户端握手失败（见本文件头部说明）。
const MITM_ALPN_PROTOCOLS: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// 2026-12-15 用户令（S-B3 首发预检）：预检握手默认超时。
///
/// 依据：需求契约第 8 条（首发即一致，用户 m01905：「最多就多20多毫秒，这个可以接受」）；
/// 本地源站预检段实测 1.6–18.8ms（测试临时/11183_probe/sa_fidelity/alpn_parity.md §6.4）。
/// 取 500ms：比本地实测高一个量级留余量，又远小于浏览器握手容忍窗口；生产可用
/// `ZEN_ALPN_PREFLIGHT_TIMEOUT_MS` 配（app.rs），不做夹紧（规则30）。
/// 移除：预检机制整体撤除时删。
pub(crate) const ALPN_PREFLIGHT_TIMEOUT_DEFAULT: Duration = Duration::from_millis(500);

/// S-B3 域名 ALPN 缓存容量上限（纯内存 LRU，不落盘；2026-12-15 用户令）。
/// 4096 条 × 约 100B ≈ 400KB 量级；待实测调参（s3_impl_slices.md §12）。
pub(crate) const ALPN_CACHE_MAX_ENTRIES: usize = 4096;

/// S-B3 域名 ALPN 缓存条目 TTL（2026-12-15 用户令；300s 起，待实测调参）。
pub(crate) const ALPN_CACHE_TTL: Duration = Duration::from_secs(300);

/// 2026-12-16 用户令（m02490 动态化收尾）：ALPN 缓存 / 预检的配置通道（环境变量）与解析。
///
/// 规则30：只做 `env ?? default`，**不做 max/min 夹紧**——配置值严格跟随（含小于默认的
/// 小值，如 TTL=250ms、上限=1、超时=50ms）。`TTL=0` 与 `上限=0` 均**合法＝不缓存**
/// （每次连接重新预检、缓存命中 0 次）；负/非数字/空/溢出回退默认并 WARN（带原值）。
/// 启动自报生效值＋来源由 `alpn_cache_report_line` / `alpn_preflight_report_line` 产出
/// （app.rs 启动时调用）；`AlpnCache::new` 在代理启动时按同一解析器取生效限额。
pub const ALPN_CACHE_TTL_ENV: &str = "ZEN_ALPN_CACHE_TTL_MS";
/// 缓存条数上限主名；兼容别名 `ZEN_ALPN_CACHE_MAX`（两者同设 → WARN 并以主名为准）。
pub const ALPN_CACHE_MAX_ENV: &str = "ZEN_ALPN_CACHE_MAX_ENTRIES";
/// 缓存条数上限兼容别名（历史/计划写法）；主名优先。
pub const ALPN_CACHE_MAX_ALIAS_ENV: &str = "ZEN_ALPN_CACHE_MAX";
/// 预检开关环境变量（0/off/false/no/disable/disabled=关闭）。
pub const ALPN_PREFLIGHT_ENV: &str = "ZEN_ALPN_PREFLIGHT";
/// 预检超时毫秒环境变量（≥0；0=关闭；非法回退默认 500ms）。
pub const ALPN_PREFLIGHT_TIMEOUT_ENV: &str = "ZEN_ALPN_PREFLIGHT_TIMEOUT_MS";

/// 解析后的 ALPN 缓存限额（TTL＋条数上限）及其来源/被回退原值（规则30 自报用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlpnCacheLimits {
    pub ttl: Duration,
    pub max_entries: usize,
    pub ttl_source: &'static str,
    pub max_source: &'static str,
    pub ttl_rejected_raw: Option<String>,
    pub max_rejected_raw: Option<String>,
    /// 上限实际采用的环境变量名（主名或兼容别名）；仅用于 WARN / 自报文案。
    pub max_env_key: &'static str,
}

impl AlpnCacheLimits {
    /// 缺省限额（未配置任何环境变量时）：TTL 300s、上限 4096 条。
    pub fn defaults() -> Self {
        Self {
            ttl: ALPN_CACHE_TTL,
            max_entries: ALPN_CACHE_MAX_ENTRIES,
            ttl_source: "default",
            max_source: "default",
            ttl_rejected_raw: None,
            max_rejected_raw: None,
            max_env_key: ALPN_CACHE_MAX_ENV,
        }
    }
}

/// 解析 `ZEN_ALPN_CACHE_TTL_MS` 与 `ZEN_ALPN_CACHE_MAX_ENTRIES`（兼容别名 `ZEN_ALPN_CACHE_MAX`）。
///
/// 2026-12-16 用户令（m02490 动态化收尾）：缺席 → 默认 300000ms / 4096 条（来源=default）；
/// 合法值严格跟随（不夹紧）；`0` 合法＝不缓存（TTL=0 立即过期 / 上限 0 不写缓存）；
/// 负/非数字/空/溢出 → WARN（带原值）并回退默认。上限主名与别名同设 → WARN，以主名为准。
pub fn resolve_alpn_cache_limits_from_env() -> AlpnCacheLimits {
    let mut limits = AlpnCacheLimits::defaults();

    if let Ok(raw) = std::env::var(ALPN_CACHE_TTL_ENV) {
        match raw.trim().parse::<u64>() {
            Ok(0) => {
                limits.ttl = Duration::ZERO;
                limits.ttl_source = "config(env ZEN_ALPN_CACHE_TTL_MS=0)";
            }
            Ok(ms) => {
                limits.ttl = Duration::from_millis(ms);
                limits.ttl_source = "config(env ZEN_ALPN_CACHE_TTL_MS)";
            }
            Err(_) => {
                zlog_warn!(
                    "ZEN_ALPN_CACHE_TTL_MS={raw} 非法（需 ≥0 的毫秒整数；0=不缓存），回退默认 {}ms（来源=default）",
                    ALPN_CACHE_TTL.as_millis()
                );
                limits.ttl_rejected_raw = Some(raw);
            }
        }
    }

    let primary = std::env::var(ALPN_CACHE_MAX_ENV).ok();
    let alias = std::env::var(ALPN_CACHE_MAX_ALIAS_ENV).ok();
    let (raw_opt, env_key) = match (primary, alias) {
        (Some(p), Some(a)) => {
            zlog_warn!(
                "ZEN_ALPN_CACHE_MAX_ENTRIES={p} 与兼容别名 ZEN_ALPN_CACHE_MAX={a} 同时设置，以主名 ZEN_ALPN_CACHE_MAX_ENTRIES 为准"
            );
            (Some(p), ALPN_CACHE_MAX_ENV)
        }
        (Some(p), None) => (Some(p), ALPN_CACHE_MAX_ENV),
        (None, Some(a)) => (Some(a), ALPN_CACHE_MAX_ALIAS_ENV),
        (None, None) => (None, ALPN_CACHE_MAX_ENV),
    };
    limits.max_env_key = env_key;
    if let Some(raw) = raw_opt {
        match raw.trim().parse::<usize>() {
            Ok(0) => {
                limits.max_entries = 0;
                limits.max_source = if env_key == ALPN_CACHE_MAX_ENV {
                    "config(env ZEN_ALPN_CACHE_MAX_ENTRIES=0)"
                } else {
                    "config(env ZEN_ALPN_CACHE_MAX=0)"
                };
            }
            Ok(n) => {
                limits.max_entries = n;
                limits.max_source = if env_key == ALPN_CACHE_MAX_ENV {
                    "config(env ZEN_ALPN_CACHE_MAX_ENTRIES)"
                } else {
                    "config(env ZEN_ALPN_CACHE_MAX)"
                };
            }
            Err(_) => {
                zlog_warn!(
                    "{env_key}={raw} 非法（需 ≥0 的整数；0=不缓存），回退默认 {} 条（来源=default）",
                    ALPN_CACHE_MAX_ENTRIES
                );
                limits.max_rejected_raw = Some(raw);
            }
        }
    }

    limits
}

/// ALPN 缓存生效值自报行（规则30 ③）：生效值＋来源（config/default）＋被回退配置原值。
pub fn alpn_cache_report_line(limits: &AlpnCacheLimits) -> String {
    let mut rejected = String::new();
    if let Some(raw) = &limits.ttl_rejected_raw {
        rejected.push_str(&format!(
            "；被回退配置 ZEN_ALPN_CACHE_TTL_MS={raw}→默认 {}ms",
            ALPN_CACHE_TTL.as_millis()
        ));
    }
    if let Some(raw) = &limits.max_rejected_raw {
        rejected.push_str(&format!(
            "；被回退配置 {}={raw}→默认 {} 条",
            limits.max_env_key, ALPN_CACHE_MAX_ENTRIES
        ));
    }
    format!(
        "ALPN 缓存生效值 TTL={}ms（来源={}） 上限={} 条（来源={}） 夹紧=none{}（内存 LRU 不落盘；env ZEN_ALPN_CACHE_TTL_MS / ZEN_ALPN_CACHE_MAX_ENTRIES，兼容别名 ZEN_ALPN_CACHE_MAX；0=不缓存；规则30 自报）",
        limits.ttl.as_millis(),
        limits.ttl_source,
        limits.max_entries,
        limits.max_source,
        rejected
    )
}

/// 解析后的 ALPN 首发预检开关/超时及其来源/被回退原值（规则30 自报用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlpnPreflightEnv {
    /// `None` = 预检关闭（`ZEN_ALPN_PREFLIGHT=off` 或 `TIMEOUT_MS=0`）。
    pub timeout: Option<Duration>,
    pub source: &'static str,
    pub rejected_raw: Option<String>,
}

/// 解析 `ZEN_ALPN_PREFLIGHT` / `ZEN_ALPN_PREFLIGHT_TIMEOUT_MS`（与 app.rs 既有行为逐条一致）。
///
/// 2026-12-16 用户令（m02490 动态化收尾）：从 app.rs 迁入本模块，供启动自报与测试直接复用；
/// 规则30：只做 `env ?? default`，不做夹紧（50ms < 默认 500ms 严格跟随）。
pub fn resolve_alpn_preflight_from_env() -> AlpnPreflightEnv {
    let default_timeout = ALPN_PREFLIGHT_TIMEOUT_DEFAULT;
    let off = match std::env::var(ALPN_PREFLIGHT_ENV) {
        Ok(raw) => matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "off" | "false" | "no" | "disable" | "disabled"
        ),
        Err(_) => false,
    };
    if off {
        return AlpnPreflightEnv {
            timeout: None,
            source: "config(env ZEN_ALPN_PREFLIGHT=off)",
            rejected_raw: None,
        };
    }
    match std::env::var(ALPN_PREFLIGHT_TIMEOUT_ENV) {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().parse::<u64>() {
            Ok(0) => AlpnPreflightEnv {
                timeout: None,
                source: "config(env ZEN_ALPN_PREFLIGHT_TIMEOUT_MS=0)",
                rejected_raw: None,
            },
            Ok(ms) => AlpnPreflightEnv {
                timeout: Some(Duration::from_millis(ms)),
                source: "config(env ZEN_ALPN_PREFLIGHT_TIMEOUT_MS)",
                rejected_raw: None,
            },
            Err(_) => {
                zlog_warn!(
                    "ZEN_ALPN_PREFLIGHT_TIMEOUT_MS={raw} 非法（需 ≥0 的毫秒整数），回退默认 {}ms（来源=default）",
                    default_timeout.as_millis()
                );
                AlpnPreflightEnv {
                    timeout: Some(default_timeout),
                    source: "default",
                    rejected_raw: Some(raw),
                }
            }
        },
        _ => AlpnPreflightEnv {
            timeout: Some(default_timeout),
            source: "default",
            rejected_raw: None,
        },
    }
}

/// ALPN 首发预检生效值自报行（规则30 ③）：生效值＋来源（config/default）＋被回退配置原值。
pub fn alpn_preflight_report_line(env: &AlpnPreflightEnv) -> String {
    let rejected = match &env.rejected_raw {
        Some(raw) => format!(
            "；被回退配置 ZEN_ALPN_PREFLIGHT_TIMEOUT_MS={raw}→默认 {}ms",
            ALPN_PREFLIGHT_TIMEOUT_DEFAULT.as_millis()
        ),
        None => String::new(),
    };
    format!(
        "ALPN 首发预检生效值={} 超时={}ms 来源={}{}（默认开启；env ZEN_ALPN_PREFLIGHT / ZEN_ALPN_PREFLIGHT_TIMEOUT_MS；缓存配置见下一行；规则30 自报）",
        if env.timeout.is_some() { "开启" } else { "关闭" },
        env.timeout
            .map(|d| d.as_millis().to_string())
            .unwrap_or_else(|| "-".to_string()),
        env.source,
        rejected
    )
}

/// h2 连接的 PING 保活间隔，用来顶替 h1 的 `header_read_timeout`。
///
/// 为什么要它：h2 的流是复用的，没有"读请求头超时"这个概念；对端进程已死但 TCP
/// 未断（或半开连接）时，若不发 PING，内层任务会永久挂住。hyper 收不到 PING ACK
/// 超过 `keep_alive_timeout` 就会关闭连接（默认 20s）。
/// 依据: Go 内层 `http.Server.ReadHeaderTimeout = 20s`（proxy.go:398）——取同一数值
///   作为 h2 的活性探测节奏，避免 h1/h2 两类连接的超时语义分裂。
/// 移除: Go 侧若改用 `http2.Server.ReadIdleTimeout` 并给出不同数值，同步改这里。
const H2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);

/// h2 单连接并发流上限。
///
/// 依据: Go 1.27 标准库 `net/http/internal/http2/server.go:61` 的
///   `defaultMaxStreams = 250`（内层 `http.Server` 的 HTTP/2 默认值）；
///   hyper-1.13.1 `src/server/conn/http2.rs:214` 注明其默认是 200 且不承诺稳定，
///   这里显式写成 250，避免与 Go 行为漂移。
const H2_MAX_CONCURRENT_STREAMS: u32 = 250;

/// h2 入站请求头列表上限（未压缩的 name + value + 每字段 32 字节）。
///
/// 依据: Go 原版内层 `http.Server.MaxHeaderBytes` 默认取 `http.DefaultMaxHeaderBytes`
///   = 1 MiB；x/net/http2 为 HTTP/2 的列表计权加 10×32，得 1,048,896 B
///   （golang.org/x/net@v0.56.0/http2/server.go:500-505、config.go:118-125）。
///   hyper-1.13.1 的默认只有 16 KiB（src/proto/h2/server.rs:40,76），会让 Go 原版
///   能接收的请求在到达过滤器前被本地 431 拒绝。
/// 保留显式上限：这是边界保护，不是取消限制；Go 原版同样有上限。
const H2_MAX_HEADER_LIST_SIZE: u32 = 1_048_896;

/// 启动 MITM：取出客户端连接升级句柄 → spawn TLS 服务端 → 返回 200。
///
/// 返回 `Ok(200 空体)` 后，hyper 会把 TCP 连接所有权交给 spawn 里的任务。
pub(crate) async fn start(
    ctx: Arc<ProxyCtx>,
    req: Request<Incoming>,
    host: String,
    port: u16,
    peer: std::net::SocketAddr,
    client: ClientInfo,
) -> Result<Response<RespBody>, BoxErr> {
    let ca = ctx
        .opts
        .ca
        .as_ref()
        .ok_or_else(|| server::boxed_err("MITM 需要证书能力，但 ProxyOptions.ca 为 None"))?
        .clone();
    let on_upgrade = hyper::upgrade::on(req);
    let header_timeout = ctx.opts.timeouts.inbound_header_mitm;

    zlog_debug!("CONNECT {host}:{port}（来自 {peer}）进入 MITM 解密");
    // 迁移到 spawn 内的日志需要一份独立副本（`host` 会被内层 service 闭包消费）。
    let host_for_log = host.clone();
    tokio::spawn(async move {
        let upgraded = match on_upgrade.await {
            Ok(upgraded) => upgraded,
            Err(e) => {
                zlog_warn!("MITM {host}:{port} 取连接升级句柄失败: {e}");
                return;
            }
        };

        // 对齐 Go `uptls.go:39-136`：TLS 终止**之前**先窥视入站 ClientHello，拿到可重放的
        // 指纹（套件顺序/扩展序/GREASE/ALPN/曲线）。`peeked` 会把读走的字节原样吐回，
        // 所以下游 TLS 终止不受影响；提取失败时 spec=None，出站回落 rustls 默认指纹
        // （与 Go 提取失败返回 nil spec 同义）。
        let (peeked, spec) = server::tls_mimic::peek_client_hello(UpgradedIo::new(upgraded)).await;
        let spec = match spec {
            Ok(spec) => {
                zlog_debug!(
                    "MITM {host}:{port} 入站 ClientHello 指纹：JA3={} 扩展={} 套件={} ALPN={:?}",
                    spec.ja3_string(true),
                    spec.extensions().len(),
                    spec.cipher_suites().len(),
                    spec.alpn()
                        .iter()
                        .map(|a| String::from_utf8_lossy(a))
                        .collect::<Vec<_>>()
                );
                Some(Arc::new(spec))
            }
            Err(e) => {
                zlog_debug!(
                    "MITM {host}:{port} 未提取到入站 ClientHello 指纹（出站用默认指纹）: {e}"
                );
                None
            }
        };

        // 2026-12-15 用户令（S-B3 首发预检 + 按域名内存缓存）：在浏览器侧 TLS 握手之前
        // 决定服务端 ALPN 列表——缓存 miss 时先向源站做一次 TLS 预检握手（不发任何
        // HTTP 请求字节），按源站选中的协议收窄浏览器侧 ALPN；预检成功的源站 TLS 流
        // 挂起，供本连接首个真实请求复用（`server::alpn_reuse`）。
        let browser_offered: Vec<Vec<u8>> = spec
            .as_ref()
            .map(|spec| spec.alpn().to_vec())
            .unwrap_or_default();
        let (alpn_decision, preconnected) =
            decide_inbound_alpn(&ctx, &host, port, spec.as_deref(), &browser_offered).await;
        zlog_debug!(
            "MITM {host}:{port} 入站 ALPN 决策={}（浏览器 offered={}）",
            alpn_decision.label(),
            alpn_label(&browser_offered)
        );
        let tls_config = mitm_server_config(ca.as_ref(), &alpn_decision);
        let acceptor = tokio_rustls::TlsAcceptor::from(tls_config);

        let tls_stream = match acceptor.accept(peeked).await {
            Ok(stream) => stream,
            Err(e) => {
                // 这里是客户端→Zen 的 TLS 握手失败（常见根因：客户端不信任 Zen CA、
                // 客户端与服务端的 ALPN 无交集、或客户端主动中断）。
                // 本条连接无法降级，但要把主机记进透明租约，否则后续 CONNECT 会一直
                // 重试 MITM、一直失败。与 Go 修复版 `proxy.go:750-785` 一致，但按错误分型：
                // 客户端主动中断/重置属瞬时错误（单次不降级），确定性失败（证书未信任/
                // ALPN 无交集）立即降级；租约带 TTL，到期自动重试 MITM（`latch_fallback.rs`）。
                let transient = super::latch_fallback::is_transient_mitm_failure(&e);
                ctx.latch_transparent(&host, &format!("客户端 TLS 握手失败: {e}"), transient);
                zlog_warn!("MITM {host}:{port} 客户端 TLS 握手失败（常见原因：证书未信任/ALPN 无交集）: {e}");
                return;
            }
        };

        // 协商结果由 rustls 在握手时写进 `ServerConnection`；顺序与 Go 一样由服务端
        // 偏好决定（`MITM_ALPN_PROTOCOLS` 里 h2 在前）。客户端没发 ALPN 时是 `None`，
        // 此时只能按 h1 服务（与修复前行为一致）。
        let alpn = tls_stream
            .get_ref()
            .1
            .alpn_protocol()
            .map(|protocol| protocol.to_vec());
        zlog_debug!(
            "MITM {host_for_log}:{port} TLS 握手完成，协商 ALPN={:?}",
            alpn.as_deref().map(String::from_utf8_lossy)
        );

        // P1/P2：记录入站**明文**（解密后的应用层字节）：`H2Prefs::parse` 取客户端 preface
        // 的 SETTINGS/连接窗口，`H2Tap` 按序解 HEADERS 取伪头/常规头顺序——出站 h2 要按
        // 这些值对齐。记录器必须放在 rustls 之上：放在 TLS 之下拿到的是密文，解析不了。
        let record = Arc::new(Mutex::new(server::h2_style::InboundH2Record::new(
            alpn.as_deref() == Some(b"h2"),
        )));

        // 2026-12-15 用户令（S-B1.0 入站 h1 原始头捕获）：h1 入站时在 hyper 解析前按连接
        // 旁路抓原始请求头字节（大小写/顺序/重复行都在里面）；h2 入站不走 h1 raw（h2 头
        // 顺序走 `h2_style`）。
        let h1_capture: Option<Arc<server::raw_head::RawHeadCapture>> =
            if alpn.as_deref() == Some(b"h2") {
                None
            } else {
                Some(Arc::new(server::raw_head::RawHeadCapture::new()))
            };

        // 镜像 spec 必须按**请求**（service future）下发，不能只套整条内层连接：
        // hyper 的 h2 服务端把每个流的 service future 交给 executor 另起 tokio 任务
        // （hyper-1.13.1/src/proto/h2/server.rs:319 → hyper-util-0.1.21/src/rt/tokio.rs:122
        // 的 `tokio::spawn`），而 tokio task_local 不跨任务继承——连接级作用域在 h2 路径上
        // 会静默失效（出站退回 rustls 默认 ClientHello）；h1 在连接任务内轮询 service
        // future（hyper-1.13.1/src/proto/h1/dispatch.rs:648），两种写法都生效。
        // 把作用域放在这个 h1/h2 共用的 service 闭包里之后，两条协议走同一条传递路径：
        // 唯一读取点是 `server.rs` 的 `tls_mimic::current_spec()`，出站 dial 全在
        // `handle_mitm_request` 内部完成（websocket 的 dial 也在其 spawn 之前，
        // 见 websocket.rs:92-124）。
        let alpn_for_service = alpn.clone();
        let record_for_service = record.clone();
        // 2026-12-15 用户令（S-B3 首发预检）：预检成功留下的源站 TLS 流，本连接首个真实
        // 请求在 `forward` 里取走（只能消费一次；取走后其余请求走正常拨号）。
        let pre_for_service = Arc::new(Mutex::new(preconnected));
        let h1_capture_for_service = h1_capture.clone();
        // 2026-12-15 用户令：S-B5 T5-部分——h1 入站连接级 1xx 中间响应队列（一份经请求扩展带给
        // `forward` 挂 `on_informational` 回调，一份交给 `InboundRecordingIo` 在 hyper 写最终响应
        // 前先写出）。h2 入站的 1xx 队列**每流独立**，在 service 内按请求创建（见下），
        // 由 `finalize_response` 挂到最终响应扩展交 vendor hyper 发送（T5 / S-B5.2）。
        let interim_sink: Option<Arc<server::InterimQueue>> = if alpn.as_deref() == Some(b"h2") {
            None
        } else {
            Some(Arc::new(server::InterimQueue::new()))
        };
        let interim_for_service = interim_sink.clone();
        // 2026-12-16 用户令（m00900）：h1 连接是否已处理过请求（仅 h1 首请求可被断连；h2 恒 true）。
        let first_request = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let service = service_fn(move |request: Request<Incoming>| {
            let ctx = ctx.clone();
            let host = host.clone();
            let spec = spec.clone();
            let alpn = alpn_for_service.clone();
            let record = record_for_service.clone();
            let pre_slot = pre_for_service.clone();
            let h1_capture = h1_capture_for_service.clone();
            let interim = interim_for_service.clone();
            // 请求详情面板的客户端进程信息：连接建立时已反查，这里只随每次内层请求透传。
            let client = client.clone();
            // 2026-12-16 用户令（m00001/m00900）：仅不透明 HEAD 探测走传输层断开；
            // h1 只允许本连接首请求（复用连接上断连会触发浏览器自动重发），h2 的流重置不触发重发。
            let is_opaque_head = server::is_opaque_head_probe(request.method(), request.headers());
            let is_first_on_conn = if alpn.as_deref() == Some(b"h2") {
                true
            } else {
                first_request.swap(false, std::sync::atomic::Ordering::Relaxed)
            };
            async move {
                let mut request = request;
                if alpn.as_deref() == Some(b"h2") {
                    // 2026-12-15 用户令（T5 / S-B5.2）：h2 入站——每个流独立 1xx 队列（并发多流
                    // 不串流），随请求扩展带给出站捕获点与 `finalize_response`。
                    request
                        .extensions_mut()
                        .insert(Arc::new(server::InterimQueue::new()));
                } else if let Some(queue) = &interim {
                    // 2026-12-15 用户令：S-B5 T5-部分——h1 入站把本连接 1xx 队列挂到请求扩展
                    // （`build_req_info` 会整包克隆到 `info.extensions`，`forward` 从中取用）。
                    request.extensions_mut().insert(queue.clone());
                }
                // S-B1.0：每个 h1 请求按 FIFO 取走自己的原始头（无论该请求之后走本地端点/
                // 过滤器/websocket 都必须取，否则队列与请求顺序错位）；h2 入站恒不捕获。
                let raw_head = if alpn.as_deref() == Some(b"h2") {
                    None
                } else {
                    h1_capture.as_ref().and_then(|capture| capture.take_head())
                };
                let preconnected = pre_slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                // P1：入站 h2 时解析客户端 preface 的 SETTINGS/WINDOW_UPDATE，交给
                // `server.rs` 的 h2 出站分支对齐；P2 同时取最早一个 HEADERS 的头顺序。
                // h1 入站没有 h2 参数（保持原行为）。
                let (prefs, style) = if alpn.as_deref() == Some(b"h2") {
                    // 2026-12-15 用户令（S-B2.1 按流对齐）：优先用 vendor 补丁注入的入站流号
                    // 取本流 HEADERS 样式；扩展缺失（未打补丁的 h2）才退回 FIFO 兜底并留日志。
                    let stream_id = request
                        .extensions()
                        .get::<h2::StreamId>()
                        .map(|id| id.as_u32());
                    let mut record = record
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let style = match stream_id {
                        Some(id) => record.take_style_for(id),
                        None => {
                            zlog_debug!(
                                "MITM {host}:{port} 入站 h2 请求缺 StreamId 扩展，头顺序样式退回 FIFO 兜底"
                            );
                            record.take_style()
                        }
                    };
                    (record.prefs(), style)
                } else {
                    (None, None)
                };
                let response = server::alpn_reuse::with_preconnected(
                    preconnected,
                    server::tls_mimic::with_spec(
                        spec,
                        server::h2_egress::with_prefs(
                            prefs,
                            server::h2_style::with_style(style, async move {
                                server::handle_mitm_request(
                                    ctx, request, &host, port, client, raw_head,
                                )
                                .await
                            }),
                        ),
                    ),
                )
                .await;
                // 与 serve_client 一致：被拦的不透明 HEAD 探测在传输层断开（h2 只 reset 该流）。
                server::maybe_abort_blocked_head(is_opaque_head, is_first_on_conn, response)
            }
        });

        if alpn.as_deref() == Some(b"h2") {
            // h2 内层：同一个 service（即同一个 handle_mitm_request），因此本地端点短路、
            // 过滤器、统计计数与 h1 路径完全共享，不存在两套逻辑。
            if let Err(e) =
                hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    // 2026-12-15 用户令：S-B5 T1 不自动补 Date——源站没给 Date 就保持没有，
                    // 源站已有的 Date 原样透传（hyper 默认在响应缺 Date 时补当前时间）。
                    .auto_date_header(false)
                    // keep_alive 需要 Timer，否则 hyper 在带超时的连接上取不到 timer 会 panic
                    // （与 server.rs:425-428 同一约束）。
                    .timer(hyper_util::rt::TokioTimer::new())
                    // 见 H2_KEEP_ALIVE_INTERVAL 的注释：替代 h1 的 header_read_timeout。
                    .keep_alive_interval(Some(H2_KEEP_ALIVE_INTERVAL))
                    .keep_alive_timeout(H2_KEEP_ALIVE_INTERVAL)
                    // 见 H2_MAX_CONCURRENT_STREAMS：对齐 Go 内层 HTTP/2 默认值 250。
                    .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
                    // 见 H2_MAX_HEADER_LIST_SIZE：保留上限并与 Go 内层默认值对齐。
                    .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
                    .serve_connection(
                        TokioIo::new(InboundRecordingIo {
                            inner: tls_stream,
                            record: record.clone(),
                            h1_raw: None,
                            interim: None,
                            interim_pending: Vec::new(),
                            interim_offset: 0,
                        }),
                        service,
                    )
                    .await
            {
                zlog_debug!("MITM {host_for_log}:{port} 内层 h2 连接结束: {e}");
            }
        } else if let Err(e) = hyper::server::conn::http1::Builder::new()
            // 2026-12-15 用户令：S-B5 T1 不自动补 Date——源站没给 Date 就保持没有，源站已有的
            // Date 原样透传（hyper 默认在响应缺 Date 时按当前时间补一个）。
            .auto_date_header(false)
            // 同 server.rs：带超时的连接必须注入 Timer，否则 hyper 会 panic。
            .timer(hyper_util::rt::TokioTimer::new())
            // 2026-12-15 用户令（S-B1.1 原样转发）：让 hyper 保留入站 h1 头名大小写到
            // `HeaderCaseMap` 扩展（出站重建时由 `build_req_info` 克隆扩展继续生效）。
            .preserve_header_case(true)
            // Go 对内层（解密后）服务用 ReadHeaderTimeout = 20s（proxy.go:398）。
            .header_read_timeout(Some(header_timeout))
            .serve_connection(
                TokioIo::new(InboundRecordingIo {
                    inner: tls_stream,
                    record: record.clone(),
                    h1_raw: h1_capture,
                    interim: interim_sink,
                    interim_pending: Vec::new(),
                    interim_offset: 0,
                }),
                service,
            )
            .with_upgrades()
            .await
        {
            zlog_debug!("MITM {host_for_log}:{port} 内层连接结束: {e}");
        }
    });

    Ok(server::established_response())
}

// ===========================================================================
// 2026-12-15 用户令（S-B3 首发预检 + 按域名内存缓存）
//
// 目标（需求契约第 8/9 条）：首次请求就让浏览器侧与源站侧协议一致——源站只认
// HTTP/1.1 时，浏览器→代理也协商 http/1.1（不再固定报 h2）；源站支持 h2 时协商 h2。
// 做法：缓存 miss 时在浏览器握手**之前**，用浏览器 ClientHello 的镜像 spec 向源站做
// 一次 TLS 预检握手（只握手读源站选中的 ALPN，**不发送任何 HTTP 请求字节**），按结果
// 把服务端 ALPN 收窄为源站选中的那一种；预检成功的 TLS 流留给本连接首个真实请求复用
// （不浪费这条握手）。结论按「域名:端口 + 入站 offered ALPN」放内存 LRU
// （不落盘、不跨进程）：2026-12-17 fidelity 审计修复——原先只按域名:端口缓存，h1-only
// 客户端先访问 h2 源站会把「http/1.1」弱结论写进缓存并收窄后续 Chrome 形态客户端；
// 不同 offered 画像也会合流同一 singleflight。键不含 JA3：源站 ALPN 选择只取决于 offered，
// 且 rustls/Chrome 每连接随机化扩展顺序会让 JA3 漂移（实测同一测试客户端两次 JA3 不同）。
// 缓存命中：浏览器 offered 含缓存协议 → 只留它；不含 → 回退固定 [h2,http/1.1]。
// 失败/超时/无交集：回退固定列表 + 日志，不写负缓存，不 502/断连。
// 同域名并发：singleflight（同时只 1 次预检握手，其余等结论；只共享结论不共享流）。
// 隐私取舍已由用户接受：首探会让源站先见到一次无 HTTP 内容的 TLS 连接
// （raw_passthrough/b3_privacy_semantics.md §7）。
// ===========================================================================

/// 浏览器侧入站 ALPN 决策（S-B3）。
#[derive(Clone, Debug, PartialEq, Eq)]
enum InboundAlpnDecision {
    /// 维持固定列表 `[h2, http/1.1]`（预检关闭/失败/超时/无交集/缓存与 offered 不相交）。
    Fixed,
    /// 只把这一种协议留给浏览器（已确认浏览器 offered 含它）。
    Narrow(Vec<u8>),
}

impl InboundAlpnDecision {
    fn protocols(&self) -> Vec<Vec<u8>> {
        match self {
            Self::Fixed => MITM_ALPN_PROTOCOLS.iter().map(|p| p.to_vec()).collect(),
            Self::Narrow(protocol) => vec![protocol.clone()],
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Fixed => "fixed(h2,http/1.1)".to_string(),
            Self::Narrow(protocol) => format!("narrow({})", String::from_utf8_lossy(protocol)),
        }
    }
}

/// 把「源站选中的 ALPN（None＝源站未选，按 HTTP/1.1）」映射成浏览器侧决策。
///
/// 三规则：①源站选中某协议 → 浏览器 offered 含它才收窄为它；②源站未选 → 源站就是
/// HTTP/1.1，浏览器 offered 含 http/1.1 则收窄为 http/1.1；③其余＝无交集 → None
/// （调用方回退固定列表，不写缓存，也不把浏览器逼进无交集失败）。
fn decision_from_selected(
    origin_selected: Option<&[u8]>,
    offered: &[Vec<u8>],
) -> Option<InboundAlpnDecision> {
    match origin_selected {
        Some(protocol) => {
            if offered.iter().any(|o| o.as_slice() == protocol) {
                Some(InboundAlpnDecision::Narrow(protocol.to_vec()))
            } else {
                None
            }
        }
        None => {
            if offered.iter().any(|o| o.as_slice() == &b"http/1.1"[..]) {
                Some(InboundAlpnDecision::Narrow(b"http/1.1".to_vec()))
            } else {
                None
            }
        }
    }
}

fn alpn_label(protocols: &[Vec<u8>]) -> String {
    protocols
        .iter()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect::<Vec<_>>()
        .join(",")
}

/// 日志/诊断用的 ALPN 协议名（`none`＝未协商）。不记 URL path/Cookie/Authorization/body。
pub(crate) fn selected_label(selected: Option<&[u8]>) -> String {
    selected
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .unwrap_or_else(|| "none".to_string())
}

struct AlpnCacheEntry {
    /// 源站 TLS 握手选中的 ALPN；None＝源站未选（按 HTTP/1.1 对齐）。
    selected: Option<Vec<u8>>,
    inserted_at: Instant,
    last_used: u64,
}

/// singleflight 里一次预检握手的共享结论（只共享结论，不共享 TLS 流）。
enum FlightOutcome {
    Running,
    Done(Option<Vec<u8>>),
    Failed,
}

/// 等待 leader 预检的结论；`TimedOut`＝等满上界仍无结论（回退固定列表）。
enum WaitOutcome {
    Done(Option<Vec<u8>>),
    Failed,
    TimedOut,
}

struct AlpnFlight {
    outcome: Mutex<FlightOutcome>,
    done: tokio::sync::Notify,
}

impl AlpnFlight {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(FlightOutcome::Running),
            done: tokio::sync::Notify::new(),
        }
    }

    fn finish(&self, outcome: FlightOutcome) {
        *self.outcome.lock().unwrap_or_else(|p| p.into_inner()) = outcome;
        self.done.notify_waiters();
    }

    /// 等 leader 的预检结论；先登记 waiter 再查状态，避免 leader 在两者之间 finish 丢通知。
    async fn wait(&self, timeout: Duration) -> WaitOutcome {
        let notified = self.done.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(outcome) = self.current_outcome() {
            return outcome;
        }
        match tokio::time::timeout(timeout, notified).await {
            Ok(()) => self.current_outcome().unwrap_or(WaitOutcome::Failed),
            Err(_) => WaitOutcome::TimedOut,
        }
    }

    fn current_outcome(&self) -> Option<WaitOutcome> {
        let state = self.outcome.lock().unwrap_or_else(|p| p.into_inner());
        match &*state {
            FlightOutcome::Running => None,
            FlightOutcome::Done(selected) => Some(WaitOutcome::Done(selected.clone())),
            FlightOutcome::Failed => Some(WaitOutcome::Failed),
        }
    }
}

/// S-B3 按「域名:端口 + offered ALPN 画像」缓存的源站 ALPN 结论 + singleflight 合流
/// （纯内存、不落盘；键含 offered 列表后不同客户端画像互不污染）。
///
/// 不放 JA3：源站按 offered 列表选 ALPN，与扩展顺序/套件无关；rustls 客户端每次握手都会
/// 随机化扩展顺序（实测同一测试客户端两次连接 JA3 不同），把 JA3 纳入键会让缓存恒 miss
/// 并把 singleflight 拆散。同一 offered 列表的客户端对 ALPN 的能力声明等价，共享结论安全。
pub(crate) struct AlpnCache {
    inner: Mutex<AlpnCacheInner>,
    /// 2026-12-16 用户令（m02490 动态化收尾）：启动时按 env 解析的 TTL / 条数上限（0=不缓存）。
    limits: AlpnCacheLimits,
}

struct AlpnCacheInner {
    entries: HashMap<String, AlpnCacheEntry>,
    flights: HashMap<String, Arc<AlpnFlight>>,
    clock: u64,
}

enum AlpnLookup {
    Hit(Option<Vec<u8>>),
    Leader(Arc<AlpnFlight>),
    Follower(Arc<AlpnFlight>),
}

impl AlpnCache {
    /// 2026-12-16 用户令（m02490 动态化收尾）：每次构造（代理实例启动）按 env 解析生效限额；
    /// 缺省 300s / 4096 条，配置值严格跟随，TTL=0 / 上限=0 合法＝不缓存（不夹紧）。
    pub(crate) fn new() -> Self {
        Self::with_limits(resolve_alpn_cache_limits_from_env())
    }

    fn with_limits(limits: AlpnCacheLimits) -> Self {
        Self {
            inner: Mutex::new(AlpnCacheInner {
                entries: HashMap::new(),
                flights: HashMap::new(),
                clock: 0,
            }),
            limits,
        }
    }

    fn key(host: &str, port: u16, offered: &[Vec<u8>]) -> String {
        // 与透明列表/忽略主机同一套主机归一化（去尾点、小写）。
        // offered 用带长度前缀的 SHA-256：ALPN 值任意字节且长度不受域名约束，避免键膨胀/分隔符歧义。
        use sha2::Digest as _;
        let mut hasher = sha2::Sha256::new();
        hasher.update((offered.len() as u32).to_le_bytes());
        for protocol in offered {
            hasher.update((protocol.len() as u32).to_le_bytes());
            hasher.update(protocol);
        }
        let offered_digest = hasher.finalize();
        let offered_hex: String = offered_digest.iter().map(|b| format!("{b:02x}")).collect();
        format!("{}:{}|alpn={}", server::host_key(host), port, offered_hex)
    }

    fn next_clock(inner: &mut AlpnCacheInner) -> u64 {
        inner.clock = inner.clock.wrapping_add(1);
        inner.clock
    }

    fn purge_expired(&self, inner: &mut AlpnCacheInner) {
        let ttl = self.limits.ttl;
        inner
            .entries
            .retain(|_, entry| entry.inserted_at.elapsed() <= ttl);
    }

    /// 写缓存（仅成功结论：预检成功或真实源站握手成功）；满员时淘汰最久未用条目。
    ///
    /// 返回是否真的写入：2026-12-16 用户令（m02490 动态化收尾）——TTL=0（立即过期）或
    /// 上限=0（不缓存）时按配置合法地不写，调用方据此决定是否记 `alpn_cache_update`。
    fn put(&self, key: &str, selected: Option<Vec<u8>>) -> bool {
        if self.limits.ttl.is_zero() || self.limits.max_entries == 0 {
            return false;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        // 顺手清过期条目，避免过期项占满容量。
        self.purge_expired(&mut inner);
        let clock = Self::next_clock(&mut inner);
        if !inner.entries.contains_key(key) && inner.entries.len() >= self.limits.max_entries {
            if let Some(oldest) = inner
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            {
                inner.entries.remove(&oldest);
            }
        }
        inner.entries.insert(
            key.to_string(),
            AlpnCacheEntry {
                selected,
                inserted_at: Instant::now(),
                last_used: clock,
            },
        );
        true
    }

    /// 真实源站握手成功后写缓存（`forward` 调用；真实握手永远优先于缓存）。
    pub(crate) fn record_from_origin_handshake(
        &self,
        host: &str,
        port: u16,
        origin_selected: Option<&[u8]>,
    ) {
        let Some(spec) = super::server::tls_mimic::current_spec() else {
            return;
        };
        self.put(
            &Self::key(host, port, spec.alpn()),
            origin_selected.map(|p| p.to_vec()),
        );
    }

    /// 查缓存或加入 singleflight（一次加锁完成，避免"刚 miss 完别人已写完"的重复预检）。
    fn lookup_or_join(&self, key: &str) -> AlpnLookup {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        self.purge_expired(&mut inner);
        let clock = Self::next_clock(&mut inner);
        if let Some(entry) = inner.entries.get_mut(key) {
            entry.last_used = clock;
            return AlpnLookup::Hit(entry.selected.clone());
        }
        if let Some(flight) = inner.flights.get(key) {
            return AlpnLookup::Follower(flight.clone());
        }
        let flight = Arc::new(AlpnFlight::new());
        inner.flights.insert(key.to_string(), flight.clone());
        AlpnLookup::Leader(flight)
    }

    /// leader 收尾：先移出合流表再唤醒等待者（顺序保证后来者不会加入已结束的 flight）。
    fn finish_flight(&self, key: &str, flight: &Arc<AlpnFlight>, outcome: FlightOutcome) {
        {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(current) = inner.flights.get(key) {
                if Arc::ptr_eq(current, flight) {
                    inner.flights.remove(key);
                }
            }
        }
        flight.finish(outcome);
    }
}

/// leader 结束保护：正常路径显式 `finish`；预检 future 被取消/panic 时 Drop 兜底把
/// flight 标 Failed 并移出合流表，避免同域名后续连接永远等不到结论、也避免白等一轮超时。
/// 防御: 取消/panic 时 follower 不能永久等待｜依据: mitm.rs:decide_inbound_alpn（flights 表）｜移除: 改成无需 leader 收尾的信号结构（如 watch channel）后删
struct AlpnLeaderGuard<'a> {
    cache: &'a AlpnCache,
    key: &'a str,
    flight: Arc<AlpnFlight>,
    finished: bool,
}

impl<'a> AlpnLeaderGuard<'a> {
    fn new(cache: &'a AlpnCache, key: &'a str, flight: Arc<AlpnFlight>) -> Self {
        Self {
            cache,
            key,
            flight,
            finished: false,
        }
    }

    fn finish(mut self, outcome: FlightOutcome) {
        self.finished = true;
        self.cache.finish_flight(self.key, &self.flight, outcome);
    }
}

impl Drop for AlpnLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.cache
                .finish_flight(self.key, &self.flight, FlightOutcome::Failed);
        }
    }
}

/// 2026-12-15 用户令（S-B3）：算出本次入站 MITM 的 ALPN 决策，并返回可复用的预检流。
///
/// 返回值第二项只在「本次成为 leader 且预检成功」时为 `Some`；follower / 缓存命中 /
/// 回退一律 `None`（绝不把别人的 TLS 流拿来用）。
async fn decide_inbound_alpn(
    ctx: &Arc<ProxyCtx>,
    host: &str,
    port: u16,
    spec: Option<&MirrorSpec>,
    offered: &[Vec<u8>],
) -> (InboundAlpnDecision, Option<server::alpn_reuse::PreconnectedOrigin>) {
    // 预检未启用（库/测试默认、或生产显式关闭）：行为与改动前完全一致。
    let Some(timeout) = ctx.opts.timeouts.alpn_preflight else {
        return (InboundAlpnDecision::Fixed, None);
    };
    // 本地端点（local.irbis.sh 等）不向源站拨号，不预检（本地服务不能被探）。
    if local_endpoint::is_local_endpoint_host(host) {
        return (InboundAlpnDecision::Fixed, None);
    }
    // 没有入站 ClientHello 指纹（提取失败）：拿不到浏览器 offered，无法构造镜像
    // ClientHello，只能回退固定列表。
    let Some(spec) = spec else {
        zlog_info!("event=alpn_preflight_skipped host={host}:{port} reason=no_client_spec");
        return (InboundAlpnDecision::Fixed, None);
    };
    // 浏览器没发 ALPN：服务端给什么它都不协商，收窄无意义；直接用固定列表（浏览器按 h1）。
    if offered.is_empty() {
        zlog_info!("event=alpn_preflight_skipped host={host}:{port} reason=client_no_alpn");
        return (InboundAlpnDecision::Fixed, None);
    }

    let offered_text = alpn_label(offered);
    let key = AlpnCache::key(host, port, offered);
    match ctx.alpn_cache.lookup_or_join(&key) {
        AlpnLookup::Hit(selected) => match decision_from_selected(selected.as_deref(), offered) {
            Some(decision) => {
                zlog_info!(
                    "event=alpn_cache_hit host={host}:{port} selected={} offered={offered_text} decision={}",
                    selected_label(selected.as_deref()),
                    decision.label()
                );
                (decision, None)
            }
            None => {
                // 缓存协议不在本次浏览器 offered 里：不收窄（收了会握手无交集），回退固定列表。
                zlog_info!(
                    "event=alpn_cache_hit host={host}:{port} selected={} offered={offered_text} action=offer_mismatch decision=fixed",
                    selected_label(selected.as_deref())
                );
                (InboundAlpnDecision::Fixed, None)
            }
        },
        AlpnLookup::Follower(flight) => {
            zlog_info!(
                "event=alpn_preflight_join host={host}:{port} offered={offered_text} role=follower"
            );
            // 等 leader 结论；上界＝leader 自己的预检超时 + 2s 余量，绝不让浏览器无限等。
            let wait = timeout + Duration::from_secs(2);
            match flight.wait(wait).await {
                WaitOutcome::Done(selected) => {
                    match decision_from_selected(selected.as_deref(), offered) {
                        Some(decision) => {
                            zlog_info!(
                                "event=alpn_preflight_ok host={host}:{port} selected={} offered={offered_text} source=joined decision={}",
                                selected_label(selected.as_deref()),
                                decision.label()
                            );
                            (decision, None)
                        }
                        None => {
                            zlog_info!(
                                "event=alpn_preflight_ok host={host}:{port} selected={} offered={offered_text} source=joined action=offer_mismatch decision=fixed",
                                selected_label(selected.as_deref())
                            );
                            (InboundAlpnDecision::Fixed, None)
                        }
                    }
                }
                WaitOutcome::Failed => {
                    zlog_info!(
                        "event=alpn_preflight_failed host={host}:{port} offered={offered_text} source=joined reason=leader_failed"
                    );
                    (InboundAlpnDecision::Fixed, None)
                }
                WaitOutcome::TimedOut => {
                    zlog_info!(
                        "event=alpn_preflight_failed host={host}:{port} offered={offered_text} source=joined reason=wait_timeout"
                    );
                    (InboundAlpnDecision::Fixed, None)
                }
            }
        }
        AlpnLookup::Leader(flight) => {
            // 结束保护：正常路径显式 finish；取消/panic 由 Drop 兜底。
            let guard = AlpnLeaderGuard::new(&ctx.alpn_cache, &key, flight);
            zlog_info!(
                "event=alpn_cache_miss host={host}:{port} offered={offered_text} role=leader"
            );
            zlog_info!(
                "event=alpn_preflight_start host={host}:{port} offered={offered_text} timeout_ms={}",
                timeout.as_millis()
            );
            let started = Instant::now();
            let result = preflight_origin_tls(ctx, host, port, spec, offered, timeout).await;
            let elapsed = started.elapsed();
            match result {
                Ok((selected, stream)) => {
                    // 源站选中协议与浏览器 offered 求交集：不相交（含源站选 None 而浏览器
                    // 不带 http/1.1）不能收窄，否则浏览器会握手失败 → 回退固定、不写缓存。
                    let Some(decision) = decision_from_selected(selected.as_deref(), offered) else {
                        zlog_info!(
                            "event=alpn_preflight_ok host={host}:{port} selected={} offered={offered_text} ms={} action=no_intersection decision=fixed",
                            selected_label(selected.as_deref()),
                            elapsed.as_millis()
                        );
                        guard.finish(FlightOutcome::Failed);
                        return (InboundAlpnDecision::Fixed, None);
                    };
                    // 成功预检 → 写正缓存（只存成功结论；无负缓存）。
                    // TTL=0 / 上限=0 时 put 返回 false（配置为「不缓存」），不记 cache_update。
                    let stored = ctx.alpn_cache.put(&key, selected.clone());
                    zlog_info!(
                        "event=alpn_preflight_ok host={host}:{port} selected={} offered={offered_text} ms={} decision={}",
                        selected_label(selected.as_deref()),
                        elapsed.as_millis(),
                        decision.label()
                    );
                    if stored {
                        zlog_info!(
                            "event=alpn_cache_update host={host}:{port} selected={} source=preflight",
                            selected_label(selected.as_deref())
                        );
                    }
                    guard.finish(FlightOutcome::Done(selected.clone()));
                    (
                        decision,
                        Some(server::alpn_reuse::PreconnectedOrigin {
                            host: host.to_string(),
                            port,
                            stream,
                        }),
                    )
                }
                Err(reason) => {
                    zlog_info!(
                        "event=alpn_preflight_failed host={host}:{port} offered={offered_text} ms={} reason={reason}",
                        elapsed.as_millis()
                    );
                    guard.finish(FlightOutcome::Failed);
                    (InboundAlpnDecision::Fixed, None)
                }
            }
        }
    }
}

/// 一次源站 TLS 预检握手：用浏览器 ClientHello 的镜像 spec（出站 ALPN 只保留浏览器
/// offered 的那些，JA3/扩展序不动）拨号并握手，**不发送任何 HTTP 请求字节**；返回
/// 源站选中的 ALPN 与这条 TLS 流（复用给首个真实请求）。超时由调用方参数控制。
async fn preflight_origin_tls(
    ctx: &Arc<ProxyCtx>,
    host: &str,
    port: u16,
    spec: &MirrorSpec,
    offered: &[Vec<u8>],
    timeout: Duration,
) -> Result<(Option<Vec<u8>>, MirrorStream<BoxedStream>), String> {
    let offer: Vec<&[u8]> = offered.iter().map(|p| p.as_slice()).collect();
    let probe_spec = MirrorSpec::spec_with_alpn(spec, &offer);
    let probe = async {
        // 与真实转发同一条拨号路径（直连 / 上游链），否则缓存键与真实路由不一致。
        let stream = ctx
            .dial_target(host, port)
            .await
            .map_err(|e| format!("拨号源站失败: {e}"))?;
        let stream = server::tls_mimic::connect(stream, &probe_spec, host, port)
            .await
            .map_err(|e| format!("镜像 TLS 预检握手失败: {e}"))?;
        let selected = stream.alpn_protocol().map(|p| p.to_vec());
        Ok::<(Option<Vec<u8>>, MirrorStream<BoxedStream>), String>((selected, stream))
    };
    match tokio::time::timeout(timeout, probe).await {
        Ok(Ok(pair)) => Ok(pair),
        Ok(Err(reason)) => Err(reason),
        Err(_) => Err(format!("预检超时（{}ms）", timeout.as_millis())),
    }
}

/// 基于证书模块的 `ServerConfig` 重建一份服务端配置，ALPN 列表取 `decision`。
///
/// 2026-12-15 用户令（S-B3 首发预检）：不再固定 `[h2, http/1.1]`——预检/缓存给出
/// 源站协议时只留那一种，让浏览器→代理与代理→源站协议一致；未启用/失败时仍为
/// `MITM_ALPN_PROTOCOLS`（预检关闭时行为与改动前完全一致）。
///
/// rustls 的 `ServerConfig` 不可 Clone，但 `cert_resolver`/`alpn_protocols` 是公开字段
/// （rustls-0.23.48 `src/server/server_conn.rs:338`），所以按同一套证书解析器重建即可。
fn mitm_server_config(
    ca: &dyn TlsTerminator,
    decision: &InboundAlpnDecision,
) -> Arc<rustls::ServerConfig> {
    let base = ca.server_config();
    let mut config = crate::tls::server_config_builder()
        .with_no_client_auth()
        .with_cert_resolver(base.cert_resolver.clone());
    config.alpn_protocols = decision.protocols();
    // 同 `ca.rs::server_config`：发 TLS1.3 ticket，but 必须复用全进程共享 ticketer，
    // 否则每次重建配置都会换 ticket 加密密钥，浏览器恢复握手必然失败。
    crate::tls::apply_inbound_tls13_tickets(&mut config);
    Arc::new(config)
}

/// 记录入站**明文**字节：包在 rustls 之上、hyper 之下。
///
/// 只包读方向：h2 客户端在 TLS 握手完成后立刻写 preface + SETTINGS + WINDOW_UPDATE，
/// 随后每个请求一条 HEADERS。这些字节解密后经过本层时交给 `InboundH2Record`：
/// `H2Prefs::parse` 取连接级参数，`H2Tap` 按序解 HEADERS 取头顺序，均不影响读路径。
struct InboundRecordingIo<S> {
    inner: S,
    record: Arc<Mutex<server::h2_style::InboundH2Record>>,
    /// h1 入站的原始头捕获器；h2 入站为 None（此时读到的明文喂 `record`）。
    h1_raw: Option<Arc<server::raw_head::RawHeadCapture>>,
    /// 2026-12-15 用户令：S-B5 T5-部分——h1 入站连接级 1xx 中间响应队列（h2 为 None：h2 的
    /// 1xx 由 `finalize_response` 挂最终响应扩展，不走写侧字节队列）。
    interim: Option<Arc<server::InterimQueue>>,
    /// 首次写最终响应前待写出的 1xx 字节与写出进度（partial write / Pending 续写用）。
    interim_pending: Vec<u8>,
    interim_offset: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for InboundRecordingIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                if after > before {
                    let plain = &buf.filled()[before..after];
                    // 2026-12-15（S-B1.0）：h1 明文喂原始头捕获器；h2 明文喂 H2 记录器。
                    // 二选一，不重复喂，避免同一连接双份内存与重复解析。
                    if let Some(capture) = &this.h1_raw {
                        capture.feed(plain);
                    } else if let Ok(mut record) = this.record.lock() {
                        record.feed(plain);
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

/// 2026-12-15 用户令：S-B5 T5-部分——1xx 队列的写出辅助（不属于 `AsyncWrite` trait）。
impl<S: AsyncWrite + Unpin> InboundRecordingIo<S> {
    /// 在 hyper 写响应字节之前，把本连接已捕获的 1xx 字节先写到 inner。
    ///
    /// 每次 `poll_write` 都先取走 sink 里当前已有的 1xx（同连接 keep-alive 的第 2 个请求
    /// 也可能带 1xx；`on_informational` 回调在本请求最终响应交给 hyper 之前已把字节追加进
    /// sink，所以顺序必然先于 hyper 的响应头）。返回 `Ready(Ok(()))` 表示队列已清空、可继续
    /// 写 hyper 自己的字节；`Pending` 表示 inner 暂时写不动（保留 `interim_offset`，下次调用
    /// 续写）；`Err` 透传底层错误。2026-12-15 用户令：S-B5 T5-部分（h1→h1 1xx 服务端写侧）。
    fn poll_flush_interim(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Some(queue) = &self.interim {
            // 2026-12-15 用户令（T5 / S-B5.2）：`take_h1_bytes` 取走当前全部 1xx（h1 序列化字节
            // + 结构化条目的 h1 序列化），并清空队列，keep-alive 下一请求不串 1xx。
            queue.take_h1_bytes(&mut self.interim_pending);
        }
        while self.interim_offset < self.interim_pending.len() {
            let rest = &self.interim_pending[self.interim_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, rest) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "写出 1xx 中间响应字节失败（底层写 0 字节）",
                    )));
                }
                Poll::Ready(Ok(written)) => self.interim_offset += written,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.interim_pending.clear();
        self.interim_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for InboundRecordingIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        // 2026-12-15 用户令：S-B5 T5-部分——首次写（hyper 写最终响应头）前先把 1xx 队列写出；
        // 返回给 hyper 的 consumed 只算 hyper 自己的 buf（1xx 字节不计入）。
        match this.poll_flush_interim(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_interim(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_interim(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// 2026-12-16 用户令（m02490 动态化收尾）：AlpnCache 的 TTL / 上限 / 键归一化单测。
///
/// 不依赖网络：直接构造 `AlpnCache::with_limits` 驱动 put / lookup_or_join，覆盖
/// TTL=0 不缓存、上限=0 不缓存、短 TTL 过期、MAX=1 淘汰、MAX=2 按 last_used 淘汰最近最少用、
/// 大写/尾点/IPv6 方括号键归一化；结合 `alpn_cache_edges_test.rs` 的端到端用例。
#[cfg(test)]
mod alpn_cache_unit_tests {
    use super::*;

    fn offered_h2_h1() -> Vec<Vec<u8>> {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    }

    fn key(host: &str, port: u16) -> String {
        AlpnCache::key(host, port, &offered_h2_h1())
    }

    fn test_limits(ttl_ms: u64, max_entries: usize) -> AlpnCacheLimits {
        AlpnCacheLimits {
            ttl: Duration::from_millis(ttl_ms),
            max_entries,
            ttl_source: "test",
            max_source: "test",
            ttl_rejected_raw: None,
            max_rejected_raw: None,
            max_env_key: ALPN_CACHE_MAX_ENV,
        }
    }

    fn lookup_hit(cache: &AlpnCache, host: &str, port: u16) -> Option<Option<Vec<u8>>> {
        let key = key(host, port);
        match cache.lookup_or_join(&key) {
            AlpnLookup::Hit(selected) => Some(selected),
            _ => None,
        }
    }

    #[test]
    fn ttl_zero_never_caches() {
        let cache = AlpnCache::with_limits(test_limits(0, 16));
        let key = key("localhost", 443);
        assert!(!cache.put(&key, Some(b"http/1.1".to_vec())), "TTL=0 时 put 应不写入");
        assert!(lookup_hit(&cache, "localhost", 443).is_none(), "TTL=0 时不得命中缓存");
        cache.record_from_origin_handshake("localhost", 443, Some(&b"http/1.1"[..]));
        assert!(lookup_hit(&cache, "localhost", 443).is_none(), "TTL=0 时真实握手也不得写入缓存");
    }

    #[test]
    fn max_zero_never_caches() {
        let cache = AlpnCache::with_limits(test_limits(300_000, 0));
        let key = key("localhost", 443);
        assert!(!cache.put(&key, Some(b"h2".to_vec())), "上限=0 时 put 应不写入");
        assert!(lookup_hit(&cache, "localhost", 443).is_none(), "上限=0 时不得命中缓存");
    }

    #[test]
    fn short_ttl_hits_before_expiry_and_misses_after() {
        let cache = AlpnCache::with_limits(test_limits(40, 16));
        let key = key("localhost", 443);
        assert!(cache.put(&key, Some(b"h2".to_vec())), "TTL>0 且上限>0 应写入");
        assert_eq!(
            lookup_hit(&cache, "localhost", 443),
            Some(Some(b"h2".to_vec())),
            "过期前应命中缓存"
        );
        std::thread::sleep(Duration::from_millis(70));
        assert!(
            lookup_hit(&cache, "localhost", 443).is_none(),
            "超过 TTL 后应过期（按 Leader/miss 重新预检）"
        );
    }

    #[test]
    fn max_one_evicts_oldest_entry() {
        let cache = AlpnCache::with_limits(test_limits(300_000, 1));
        let key_a = key("a.example", 443);
        let key_b = key("b.example", 443);
        assert!(cache.put(&key_a, Some(b"http/1.1".to_vec())));
        assert!(cache.put(&key_b, Some(b"h2".to_vec())));
        assert!(
            lookup_hit(&cache, "a.example", 443).is_none(),
            "MAX=1 时 A 应被 B 淘汰"
        );
        assert_eq!(
            lookup_hit(&cache, "b.example", 443),
            Some(Some(b"h2".to_vec())),
            "B 应保留"
        );
    }

    #[test]
    fn max_two_evicts_least_recently_used() {
        let cache = AlpnCache::with_limits(test_limits(300_000, 2));
        let key_a = key("a.example", 443);
        let key_b = key("b.example", 443);
        let key_c = key("c.example", 443);
        assert!(cache.put(&key_a, Some(b"h2".to_vec())));
        assert!(cache.put(&key_b, Some(b"http/1.1".to_vec())));
        // 访问 A 刷新 last_used → 满员时应淘汰 B（最久未用）而不是 A。
        assert_eq!(
            lookup_hit(&cache, "a.example", 443),
            Some(Some(b"h2".to_vec())),
            "A 应命中并刷新 last_used"
        );
        assert!(cache.put(&key_c, Some(b"h2".to_vec())));
        assert_eq!(
            lookup_hit(&cache, "a.example", 443),
            Some(Some(b"h2".to_vec())),
            "A 最近被用过，应保留"
        );
        assert!(
            lookup_hit(&cache, "b.example", 443).is_none(),
            "B 最久未用，应被 C 淘汰"
        );
        assert_eq!(
            lookup_hit(&cache, "c.example", 443),
            Some(Some(b"h2".to_vec())),
            "C 应保留"
        );
    }

    #[test]
    fn key_normalizes_case_trailing_dot_and_ipv6_brackets() {
        assert_eq!(
            key("LOCALHOST.", 443),
            key("localhost", 443),
            "大写与尾点域名应归一化为同一个键"
        );
        assert_eq!(
            key("[::1]", 8443),
            key("::1", 8443),
            "IPv6 方括号与裸地址应归一化为同一个键"
        );
        assert_ne!(
            key("localhost", 443),
            key("localhost", 8443),
            "不同端口必须隔离"
        );
    }

    #[test]
    fn key_includes_offered_profile_and_preserves_order() {
        let h1_only = vec![b"http/1.1".to_vec()];
        let h2_h1 = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let h1_h2 = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
        assert_ne!(
            AlpnCache::key("example.com", 443, &h1_only),
            AlpnCache::key("example.com", 443, &h2_h1),
            "h1-only 与 h2+http/1.1 画像必须隔离（否则 h1 弱结论污染 h2 客户端）"
        );
        assert_ne!(
            AlpnCache::key("example.com", 443, &h2_h1),
            AlpnCache::key("example.com", 443, &h1_h2),
            "offered 顺序不同可能改变源站选择，必须隔离"
        );
        assert_eq!(
            AlpnCache::key("example.com", 443, &h2_h1),
            AlpnCache::key("EXAMPLE.COM.", 443, &h2_h1),
            "同一画像 + 归一化主机应共用缓存键"
        );
    }
}
