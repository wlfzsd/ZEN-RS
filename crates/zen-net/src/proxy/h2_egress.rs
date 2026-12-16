//! h2 出站最小实现（P1）：镜像 TLS 之后按入站协商结果说 HTTP/2。
//!
//! 背景：镜像 TLS 出站过去固定按 HTTP/1.1 说话（`server.rs` 的 h1 分支），对只支持
//! h2 的源站（服务端 ALPN 只给 h2）必然失败。P1 让"h2 入站 → h2 出站"，并把出站
//! `SETTINGS` 六个参数与连接级窗口增量对齐入站客户端，使上游看到的 h2 连接特征与
//! 入站一致。
//!
//! 为什么直接用 `h2` crate 而不复用 hyper 的 h2 客户端：hyper 的公开 builder 只暴露
//! 窗口/帧大小/并发等子集，无法对齐 `SETTINGS_HEADER_TABLE_SIZE`、
//! `SETTINGS_ENABLE_PUSH`、`SETTINGS_MAX_HEADER_LIST_SIZE`，而这三项上游（网站/WAF）
//! 在 h2 指纹里直接可读。用 `h2` 的公开 API 才能把六个字段全部给足。
//!
//! 边界：伪头顺序、HEADERS 优先级字段、常规头顺序由 `h2_style` 从入站观察后镜像
//! （见 `docs/H2_EGRESS.md`）；入站参数/样式没采到时退回 **Chrome 预设**（[`chrome_preset`]，
//! 逐项来源见 `docs/H2_FP_PRESETS.md`），而不是 h2 crate 的空 SETTINGS。
//!
//! 另有两项诊断/策略能力也在本文件：
//! - [`inbound_is_h2`]：标记"当前请求来自 h2 入站"，`server.rs` 据此选择 SETTINGS/头序
//!   镜像参数与出站池键；**不**限制出站协议（协议由镜像握手与源站 ALPN 协商结果决定）；
//! - [`FrameTraceHandle`]：出站/入站前 20 个帧类型序列（脱敏），失败时随
//!   `h2_egress_failed` 日志一起输出，供 `wrong_frame_sequence` 一类对端协议错误对拍。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, TRANSFER_ENCODING, UPGRADE};
use http::{Request, Response};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use tokio::io::{AsyncRead, AsyncWrite};
use zen_core::{zlog_debug, zlog_warn};

use super::{boxed_err, BoxErr, RespBody};
use super::tls_mimic::MimicError;

/// h2 客户端连接 preface（RFC 9113 §3.4）。
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// 只解析连接开头的少量帧：SETTINGS 与 stream 0 的 WINDOW_UPDATE。
const MAX_PREFACE_FRAMES: usize = 8;

/// 错误链遍历深度上限（防御: 环式/超深错误链会让分类变慢 | 依据: `latch_fallback.rs:49`
/// 的同类上限 | 移除: 错误链由本 crate 完全构造、不存在深层包装之后）。
const MAX_ERR_DEPTH: usize = 8;

/// 入站客户端在 HTTP/2 preface 里声明的 `SETTINGS` 与连接级窗口增量。
///
/// 字段与 RFC 9113 §6.5.2 的 SETTINGS 标识一一对应；`None`＝客户端没发该项
/// （发送时保持协议默认值）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct H2Prefs {
    pub header_table_size: Option<u32>,
    pub enable_push: Option<u32>,
    pub max_concurrent_streams: Option<u32>,
    pub initial_window_size: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub max_header_list_size: Option<u32>,
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL`（RFC 8441，扩展 CONNECT）。
    pub enable_connect_protocol: Option<u32>,
    /// 连接级 `WINDOW_UPDATE`（stream 0）的增量；`None`＝入站没有扩连接窗口。
    pub connection_window_increment: Option<u32>,
}

impl H2Prefs {
    /// 从客户端写出的明文字节里解析入站 h2 参数。
    ///
    /// `buf` 是客户端在前 64 KiB 内写出的全部字节（由 `mitm.rs` 的记录 IO 收集）。
    /// 不满一个完整帧就返回已解析到的字段；preface 不全时返回 `None`（调用方按无偏好
    /// 处理，出站用协议默认 SETTINGS）。
    pub fn parse(buf: &[u8]) -> Option<H2Prefs> {
        if buf.len() < PREFACE.len() || &buf[..PREFACE.len()] != PREFACE {
            return None;
        }
        let mut prefs = H2Prefs::default();
        let mut offset = PREFACE.len();
        for _ in 0..MAX_PREFACE_FRAMES {
            if offset + 9 > buf.len() {
                break;
            }
            let length = ((buf[offset] as usize) << 16)
                | ((buf[offset + 1] as usize) << 8)
                | buf[offset + 2] as usize;
            let frame_type = buf[offset + 3];
            let stream = u32::from_be_bytes([
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
                buf[offset + 8],
            ]) & 0x7fff_ffff;
            let body_start = offset + 9;
            if body_start + length > buf.len() {
                break;
            }
            let body = &buf[body_start..body_start + length];
            match (frame_type, stream) {
                // SETTINGS（0x4），并不允 ACK（ACK 帧长度必须为 0，这里只取 payload）。
                (0x4, 0) => {
                    let mut cursor = 0usize;
                    while cursor + 6 <= body.len() {
                        let id = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
                        let value = u32::from_be_bytes([
                            body[cursor + 2],
                            body[cursor + 3],
                            body[cursor + 4],
                            body[cursor + 5],
                        ]);
                        match id {
                            1 => prefs.header_table_size = Some(value),
                            2 => prefs.enable_push = Some(value),
                            3 => prefs.max_concurrent_streams = Some(value),
                            4 => prefs.initial_window_size = Some(value),
                            5 => prefs.max_frame_size = Some(value),
                            6 => prefs.max_header_list_size = Some(value),
                            8 => prefs.enable_connect_protocol = Some(value),
                            _ => {}
                        }
                        cursor += 6;
                    }
                }
                // 连接级 WINDOW_UPDATE（0x8）。
                (0x8, 0) => {
                    if body.len() >= 4 {
                        let increment = u32::from_be_bytes([
                            body[0], body[1], body[2], body[3],
                        ]) & 0x7fff_ffff;
                        prefs.connection_window_increment = Some(increment);
                    }
                }
                _ => {}
            }
            offset = body_start + length;
        }
        Some(prefs)
    }
}

/// Chrome 的 h2 连接预设（SETTINGS + 连接级 WINDOW_UPDATE 增量）。
///
/// 用于"入站请求来自 h2、但 preface 参数没采到（解析失败/非 MITM 复用场景）"时回退：
/// 用真实 Chrome 形状代替 h2 crate 的空 SETTINGS（空 SETTINGS 是极显眼的非浏览器特征）。
///
/// 来源（逐项见 `docs/H2_FP_PRESETS.md`）：
/// - 本机 Chrome 158 实测：`测试临时/h2-spike-20261209-2135/evidence_chrome158_frames.log:2`
///   `settings=[(1,65536),(2,0),(4,6291456),(6,262144)] settings_order=[1,2,4,6]`
///   `window_updates=[(0,15663105)]`；
/// - impit `impit/src/fingerprint/database/chrome.rs:304-327`（Chrome 151 预设，数值同上）；
/// - azuretls-client `presets.go:62-88`（Go 实现，数值同上；WU=15663105）。
///
/// Chrome 不发 `SETTINGS_MAX_CONCURRENT_STREAMS`(3)、`MAX_FRAME_SIZE`(5)、
/// `ENABLE_CONNECT_PROTOCOL`(8)、`NO_RFC7540_PRIORITIES`(9)，故这些字段保持 `None`。
pub(crate) fn chrome_preset() -> H2Prefs {
    H2Prefs {
        header_table_size: Some(65_536),
        enable_push: Some(0),
        max_concurrent_streams: None,
        initial_window_size: Some(6_291_456),
        max_frame_size: None,
        max_header_list_size: Some(262_144),
        enable_connect_protocol: None,
        // 15728640（15 MiB 连接窗口）- 65535（默认窗口）= 线上 WINDOW_UPDATE 增量。
        connection_window_increment: Some(15_663_105),
    }
}

/// 当前请求实际要用的出站 h2 参数：优先入站观察值，采不到时退回 [`chrome_preset`]。
pub(crate) fn resolved_prefs() -> H2Prefs {
    current_prefs()
        .map(|prefs| (*prefs).clone())
        .unwrap_or_else(chrome_preset)
}

tokio::task_local! {
    /// 当前 MITM 请求对应的入站 h2 参数（仅 h2 入站时存在）。
    ///
    /// 与 `tls_mimic::MIRROR_SPEC` 同一约束：hyper 的 h2 服务端把每个流的 service
    /// future 交给 executor 另起 tokio 任务，task_local 不跨任务继承，所以作用域必须
    /// 套在 service future 上（`mitm.rs` 的 service 闭包内），不能套整条连接。
    static INBOUND_H2_PREFS: Option<std::sync::Arc<H2Prefs>>;
}

/// 取当前请求的入站 h2 参数（唯一读取点在 `server.rs` 的 h2 出站分支）。
pub(crate) fn current_prefs() -> Option<std::sync::Arc<H2Prefs>> {
    INBOUND_H2_PREFS
        .try_with(|prefs| prefs.clone())
        .ok()
        .flatten()
}

/// 在入站 h2 参数作用域内执行 future。
///
/// ⚠️ `mitm.rs` 对 **h1/h2 所有**内层请求都会调用本函数，h1 入站传 `None`。
/// 所以作用域存在 ≠ 入站是 h2；判断必须看 `prefs` 是否为 `Some`（见
/// [`inbound_is_h2`]）。
pub(crate) async fn with_prefs<F: Future>(prefs: Option<std::sync::Arc<H2Prefs>>, fut: F) -> F::Output {
    INBOUND_H2_PREFS.scope(prefs, fut).await
}

/// 当前请求是否来自 h2 入站（作用域外、h1 入站、以及 h2 preface 解析失败均为 `false`）。
///
/// 判据是"入站 preface 能解析出 h2 参数"：h1 明文里没有 `PRI * HTTP/2.0` 前言，
/// [`H2Prefs::parse`] 必返 `None`；h2 入站正常都能采到。解析失败时按"ALPN 未知"处理。
/// 用途是让出站 SETTINGS/头序镜像入站参数、以及区分出站池键；**不**用于限制出站协议
/// （对齐最新版 Go：出站说 h2 还是 h1 只看镜像握手与源站的 ALPN 协商结果）。
pub(crate) fn inbound_is_h2() -> bool {
    INBOUND_H2_PREFS
        .try_with(|prefs| prefs.is_some())
        .unwrap_or(false)
}

/// 进程级默认：`proxy.egressStrictNoDowngrade`（lead 2026-12-11 裁决，默认 `false`）。
///
/// 由 `app` 启动时按配置写一次；测试可经 `ProxyHandle` 的实例级覆写开关，
/// 不污染同进程的其它用例（每个 proxy 实例各自持有 [`crate::proxy::server::ProxyCtx`] 副本）。
static PROCESS_STRICT_NO_DOWNGRADE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// `app` 启动时按 `proxy.egressStrictNoDowngrade` 写一次（默认 false 不写也行）。
pub(crate) fn set_process_strict_no_downgrade(on: bool) {
    PROCESS_STRICT_NO_DOWNGRADE.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// 新代理实例的初始值（见 [`set_process_strict_no_downgrade`]）。
pub(crate) fn process_strict_no_downgrade() -> bool {
    PROCESS_STRICT_NO_DOWNGRADE.load(std::sync::atomic::Ordering::Relaxed)
}

/// 镜像握手之后「源站没协商出 h2」时的处置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoH2Action {
    /// 按协商结果走 h1（默认；入站 h1 时这也只是"原请求是 h1 就用 h1"）。
    AllowH1,
    /// `egressStrictNoDowngrade=true`：拒绝降级，回 502 并记 `fallback=denied`。
    Deny,
}

/// 纯决策函数（可单测，无 IO）：`inbound_h2=false` 永远是"原请求 h1 → h1"，不是降级。
pub(crate) fn decide_no_h2(
    inbound_h2: bool,
    origin_alpn: Option<&[u8]>,
    strict: bool,
) -> NoH2Action {
    if origin_alpn == Some(&b"h2"[..]) {
        // 调用方只在协商结果不是 h2 的分支调用本函数；防御上按"协商优先"放行。
        return NoH2Action::AllowH1;
    }
    if inbound_h2 && strict {
        NoH2Action::Deny
    } else {
        NoH2Action::AllowH1
    }
}

/// 把入站 SETTINGS 对齐到 h2 客户端 builder。
///
/// 各参数先按 RFC 合法区间收敛（客户端可故意发越界值）：窗口类 ≤ 2^31-1，
/// 帧大小 16384..=16777215，ENABLE_PUSH 只有 0/1。越界值忽略，不夹紧成某个"安全值"。
fn apply_prefs(builder: &mut h2::client::Builder, prefs: &H2Prefs) {
    const MAX_WINDOW: u32 = 0x7fff_ffff;
    if let Some(value) = prefs.header_table_size {
        builder.header_table_size(value);
    }
    if let Some(value) = prefs.enable_push {
        if value <= 1 {
            builder.enable_push(value != 0);
        }
    }
    if let Some(value) = prefs.max_concurrent_streams {
        builder.max_concurrent_streams(value);
    }
    if let Some(value) = prefs.initial_window_size.filter(|value| *value <= MAX_WINDOW) {
        builder.initial_window_size(value);
    }
    if let Some(value) = prefs
        .max_frame_size
        .filter(|value| (16_384..=16_777_215).contains(value))
    {
        builder.max_frame_size(value);
    }
    if let Some(value) = prefs.max_header_list_size {
        builder.max_header_list_size(value);
    }
    if let Some(increment) = prefs.connection_window_increment {
        // 出站连接级窗口目标 = 默认 65535 + 入站增量；超界忽略（保持默认）。
        if increment > 0 && increment <= MAX_WINDOW - 65_535 {
            builder.initial_connection_window_size(65_535 + increment);
        }
    }
    if prefs.enable_connect_protocol.is_some() {
        // 已知 gap：h2 0.4.21 的 `client::Builder` 没有 SETTINGS_ENABLE_CONNECT_PROTOCOL 的
        // setter（只有 `server::Builder` 有），这一项无法从客户端侧镜像。Chrome 的普通
        // GET/HEAD 本来也不发 id8，真实差异只出现在 WebSocket over h2（RFC 8441）；
        // 保留 debug 日志让该 gap 在发生时可见（见 `docs/H2_FP_PRESETS.md` 未镜像项）。
        zlog_debug!("入站声明了 SETTINGS_ENABLE_CONNECT_PROTOCOL，但 h2 client 无 setter，出站不镜像");
    }
}

/// h2 出站失败分类（**只用于日志分型**；按错误类型识别，不匹配错误文本）。
///
/// 用户令（2026-12-10）：「禁止 h2 回退，这样会造成一些疑难杂症很难被发现」——所以这个
/// 分类**不驱动任何路由决策**（换握手/换协议/记忆站点都被删掉了），只回答"失败长什么样"，
/// 供 `h2_egress_failed` 日志与错误页定位。历史依据：`docs/GOOGLEVIDEO_STALL.md` RC2 记录过
/// 源站在应用数据阶段回 `alert(level=2, unexpected_message(10))` 的实例。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum H2EgressFailure {
    /// 对端在 TLS 记录层回 alert（实测 `unexpected_message(10)`）＝ 本连接的
    /// "镜像 ClientHello + h2" 组合被源站拒绝。
    PeerAlert,
    /// 其余失败（IO/超时/协议/流控）。
    Other,
}

/// h2 出站错误：保留原始错误链（`source()`），使 [`classify_egress_failure`] 能按类型识别。
///
/// 为什么不用 `boxed_err`（`io::Error::other`）：那样会把原始错误压成字符串，源头
/// `MimicError::Protocol`（`tls_mimic.rs:2685-2694`）的类型信息丢失，P2 回退就无法
/// 区分"对端 alert"与"普通 IO 失败"。
#[derive(Debug)]
struct H2EgressError {
    kind: H2EgressFailure,
    context: String,
    source: BoxErr,
}

impl std::fmt::Display for H2EgressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 文案与改造前 `"{context}: {source}"` 保持一致（日志/错误页按原文检索）。
        write!(f, "{}: {}", self.context, self.source)
    }
}

impl std::error::Error for H2EgressError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

/// 构造带分类的 h2 出站错误。
fn egress_err(
    context: impl std::fmt::Display,
    source: impl std::error::Error + Send + Sync + 'static,
) -> BoxErr {
    let source: BoxErr = Box::new(source);
    let kind = classify_egress_failure(source.as_ref());
    Box::new(H2EgressError {
        kind,
        context: context.to_string(),
        source,
    })
}

/// 分类 h2 出站错误：错误链上出现 `MimicError::Protocol(…alert…)` 即 [`H2EgressFailure::PeerAlert`]。
///
/// 遍历链而不是只看顶层：h2 把 IO 错误包成 `h2::Error::Io`（`third_party/h2-0.4.21/src/error.rs:42`），
/// `io::Error` 再包 `MimicError`（`tls_mimic.rs:2685-2694` 的 `finish_record` 产出）。
pub(crate) fn classify_egress_failure(err: &(dyn std::error::Error + 'static)) -> H2EgressFailure {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    let mut depth = 0usize;
    while let Some(level) = cur {
        depth += 1;
        if depth > MAX_ERR_DEPTH {
            break;
        }
        // 本模块自己构造的错误：直接取构造时算好的分类（避免重复遍历）。
        if let Some(own) = level.downcast_ref::<H2EgressError>() {
            return own.kind;
        }
        if let Some(MimicError::Protocol(message)) = level.downcast_ref::<MimicError>() {
            // `finish_record` 的 alert 分支文案固定为"应用数据阶段收到 alert: …"。
            if message.contains("alert") {
                return H2EgressFailure::PeerAlert;
            }
        }
        // h2 的 `Error` 不实现 `source()`（`third_party/h2-0.4.21/src/error.rs:21-67` 只有
        // `is_io`/`get_io`），错误链在这里会断；显式取出内层 `io::Error` 继续向下找 `MimicError`。
        // 不走这一步的话，应用数据阶段的 alert 永远被归成 [`H2EgressFailure::Other`]
        // （2026-12-10 实测：Chrome h2 请求 0 次命中回退分支，日志无任何 P2 标记）。
        if let Some(h2_error) = level.downcast_ref::<h2::Error>() {
            if let Some(io_error) = h2_error.get_io() {
                cur = Some(io_error);
                continue;
            }
        }
        // `io::Error` 的内层错误（`MimicError`）有时被 `io::Error::new(err.into())` 之外的方式
        // 包裹，`source()` 拿不到类型；用 `get_ref()` 直接取出内层再判。
        if let Some(io_error) = level.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io_error.get_ref() {
                cur = Some(inner as &(dyn std::error::Error + 'static));
                continue;
            }
        }
        // 兜底: 链上任何一层的文案含 "alert" 即判对端告警（tls_mimic 的 alert 分支文案固定）
        // ｜依据: crates/zen-net/src/proxy/tls_mimic.rs:2685-2694
        // ｜移除: 分类改为 typed 匹配（`MimicError` 直接出现在链上）后删除。
        if level.to_string().contains("alert") {
            return H2EgressFailure::PeerAlert;
        }
        cur = level.source();
    }
    H2EgressFailure::Other
}

/// h2 出站失败发生在哪一段（**只用于日志分型，不驱动任何回退**）。
///
/// 用户令（2026-12-10）：禁止 h2 回退——失败必须原样报错并让故障可见。所以这里只回答
/// "错在握手告警/协议帧/超时/IO 哪一段"，写进 `h2_egress_failed stage=…`，不参与路由。
pub(crate) fn failure_stage(err: &(dyn std::error::Error + 'static)) -> &'static str {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    let mut depth = 0usize;
    let mut stage = "io";
    while let Some(level) = cur {
        depth += 1;
        if depth > MAX_ERR_DEPTH {
            break;
        }
        if let Some(MimicError::Protocol(message)) = level.downcast_ref::<MimicError>() {
            if message.contains("alert") {
                return "alert";
            }
        }
        if let Some(h2_error) = level.downcast_ref::<h2::Error>() {
            if let Some(io_error) = h2_error.get_io() {
                if matches!(
                    io_error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    stage = "timeout";
                }
                cur = Some(io_error);
                continue;
            }
            // 不是 IO 错误＝h2 协议层失败（帧错误 / GOAWAY / 流控），归 frame。
            return "frame";
        }
        if let Some(io_error) = level.downcast_ref::<std::io::Error>() {
            if matches!(
                io_error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) {
                stage = "timeout";
            }
            if let Some(inner) = io_error.get_ref() {
                cur = Some(inner as &(dyn std::error::Error + 'static));
                continue;
            }
        }
        cur = level.source();
    }
    stage
}

/// P1（2026-12-14）：一次 h2 出站请求的定位信息（host / URL / 起始时刻）。
///
/// 为什么在 `send_on` 里生成而不是由调用方传：上游 `RST_STREAM` 可能落在两个阶段
/// （响应头之前 / 响应体读取中），两处的错误都在本模块内；而调用方（`pool.rs`、
/// `server.rs`）手上没有统一的"这次请求的起点"。带上 trace 后，响应体阶段的重置也能打出
/// 与 Chrome netlog 对照的 host/url/耗时。
#[derive(Clone, Debug)]
struct EgressTrace {
    host: String,
    url: String,
    t_start: std::time::Instant,
}

impl EgressTrace {
    /// 泛型只为让单测能直接喂 `Request<()>`；生产路径都是 `Request<RespBody>`。
    fn from_request<B>(request: &Request<B>) -> Self {
        let uri = request.uri();
        Self {
            host: uri
                .authority()
                .map(|authority| authority.as_str().to_string())
                .unwrap_or_else(|| "-".to_string()),
            url: uri.to_string(),
            t_start: std::time::Instant::now(),
        }
    }

    fn elapsed_ms(&self) -> u128 {
        self.t_start.elapsed().as_millis()
    }
}

/// 上游 `RST_STREAM` 的可观测细节（P1；**只用于日志，不驱动任何回退**）。
struct RstInfo {
    /// 流 id。上游 h2 在 `h2::Error` 里隐藏了它，靠 vendor 补丁
    /// [`h2::Error::reset_stream_id`]（`third_party/h2-0.4.21/src/error.rs`）取出。
    stream: Option<u32>,
    /// RFC 9113 §7 的错误码名（`REFUSED_STREAM` / `INTERNAL_ERROR` / `CANCEL` …）。
    code: String,
    /// 是否**对端**发起（`true`＝上游发的 RST）。
    remote: bool,
    /// 是否由 h2 库自身判定发出（区别于对端发起）。
    library: bool,
}

/// 遍历错误链找 `h2::Error` 里的 `RST_STREAM`；不是流重置返回 `None`。
///
/// 链遍历与 [`failure_stage`] 同款：`egress_err` 把 h2 错误包在 `H2EgressError` 里，
/// 而 h2 的 `Error` 不实现 `source()`，命中后要显式取内层 `io::Error` 继续向下。
fn rst_info(err: &(dyn std::error::Error + 'static)) -> Option<RstInfo> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    let mut depth = 0usize;
    while let Some(level) = cur {
        depth += 1;
        if depth > MAX_ERR_DEPTH {
            break;
        }
        if let Some(h2_error) = level.downcast_ref::<h2::Error>() {
            if h2_error.is_reset() {
                return Some(RstInfo {
                    stream: h2_error.reset_stream_id(),
                    // RFC 9113 §7 的**错误码名**（`INTERNAL_ERROR`/`REFUSED_STREAM`…）。
                    // 用 `Debug` 而不是 `Display`：vendor h2 的 `Display` 输出的是
                    // `description()` 自然语言（"unexpected internal error encountered"），
                    // 日志检索与 netlog 对照都需要短码名。
                    code: h2_error
                        .reason()
                        .map(|reason| format!("{reason:?}"))
                        .unwrap_or_else(|| "unknown".to_string()),
                    remote: h2_error.is_remote(),
                    library: h2_error.is_library(),
                });
            }
            if let Some(io_error) = h2_error.get_io() {
                cur = Some(io_error);
                continue;
            }
        }
        cur = level.source();
    }
    None
}

/// 是否为**上游发起**的流重置——GET/HEAD 换连接重试的唯一判据。
///
/// 只认 `remote=true`：本端取消 / 库内判定（`CANCEL`、`STREAM_CLOSED`）重试没有意义，
/// 反而会把"我方已判定失败"的请求再打一遍源站。
pub(crate) fn is_remote_rst(err: &(dyn std::error::Error + 'static)) -> bool {
    rst_info(err).is_some_and(|info| info.remote)
}

/// P1：错误链上是上游 RST 时记一行 `event=h2_rst`（**只记日志，不改控制流**）。
///
/// 字段：`phase`（header/body）、`stream`、`code`、`remote`/`library`、`host`/`url`/
/// `elapsed_ms`——后三项用于与 Chrome netlog 的 `HTTP2_SESSION_*` 事件对照。
fn note_rst(phase: &str, trace: &EgressTrace, err: &(dyn std::error::Error + 'static)) {
    let Some(info) = rst_info(err) else {
        return;
    };
    zlog_warn!(
        "event=h2_rst phase={phase} stream={} code={} remote={} library={} host={} url={} elapsed_ms={}",
        info.stream
            .map(|id| id.to_string())
            .unwrap_or_else(|| "-".to_string()),
        info.code,
        info.remote,
        info.library,
        trace.host,
        trace.url,
        trace.elapsed_ms()
    );
}

/// 会话结束后的响应体：把 `h2::RecvStream` 包成 `RespBody`。
struct H2Body {
    stream: h2::RecvStream,
    /// 池内连接的"在途流"占位：与响应体同生共死，读完或丢弃即释放（见 `pool::InflightSlot`）。
    _slot: Option<super::pool::InflightSlot>,
    /// P1：本次出站请求的定位信息（响应体阶段识别上游 RST 用）。
    trace: EgressTrace,
}

impl Body for H2Body {
    type Data = Bytes;
    type Error = BoxErr;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        match this.stream.poll_data(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(data))) => {
                // 归还流控容量——RC1 根因修复（证据与机制链见 `docs/GOOGLEVIDEO_STALL.md` §3）。
                //
                // 为什么必须在这里归还：vendor h2 的 `poll_data`（`third_party/h2-0.4.21/src/
                // proto/streams/recv.rs:1246-1272`）只把 DATA 从 `pending_recv` 出队，**不回收
                // 容量**；容量只有经 `release_capacity`（`recv.rs:470-501`）才会累加成
                // `WINDOW_UPDATE`（`:505-525` 批量发帧）。不归还时流级接收窗口停在
                // `initial_window_size`（协议默认 65535），源站发满即永久等待 → 响应体卡在
                // 65535 字节且永不结束。
                //
                // 为什么在交出一帧**之前**归还：本 Body 一次只产出一帧，下游（hyper 服务端）
                // 把它写进客户端 socket 后才会 poll 下一帧，因此归还最多领先一帧，接收缓冲有界；
                // 若改成"攒 N 帧再归还"，快客户端+慢源站之外还会引入 N 帧的额外内存占用。
                let len = data.len();
                if let Err(e) = this.stream.flow_control().release_capacity(len) {
                    // 归还失败不得吞（项目规范「禁止静默失败」）：窗口不归还＝body 必然再次卡死，
                    // 必须把原文交给调用方，让它落到日志/错误页，而不是继续产出半截响应。
                    return Poll::Ready(Some(Err(boxed_err(format!(
                        "h2 出站归还流控窗口失败（len={len}）: {e}"
                    )))));
                }
                Poll::Ready(Some(Ok(Frame::data(data))))
            }
            Poll::Ready(Some(Err(e))) => {
                // P1：上游在响应体阶段发 RST_STREAM 时（Chrome 侧"200 + 协议错误"的主要
                // 形态），在这里留下 stream/code/url 证据——此前这一路径被 hyper 映射成
                // INTERNAL_ERROR、`req_timing` 记 `err_kind=none`，日志里完全看不见。
                let err = egress_err("h2 出站读响应体失败", e);
                note_rst("body", &this.trace, err.as_ref());
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => match this.stream.poll_trailers(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(Some(trailers))) => {
                    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                }
                Poll::Ready(Ok(None)) => Poll::Ready(None),
                Poll::Ready(Err(e)) => {
                    let err = egress_err("h2 出站读响应 trailers 失败", e);
                    note_rst("body", &this.trace, err.as_ref());
                    Poll::Ready(Some(Err(err)))
                }
            },
        }
    }
}

/// 已建立的 h2 出站发送句柄（`Clone` 廉价，多流共用一条连接）。
pub(crate) type SendHandle = h2::client::SendRequest<Bytes>;

/// 建立一条 h2 出站连接，返回可复用的发送句柄；连接驱动任务已 spawn。
///
/// 连接驱动与句柄解耦：池里只持有句柄，驱动任务在连接关闭后自然结束，因此句柄可以
/// 安全交给连接池反复复用（2026-12-11 出站连接池，`docs/EGRESS_POOL.md`）。
pub(crate) async fn connect<S>(io: S, prefs: &H2Prefs) -> Result<SendHandle, BoxErr>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::client::Builder::new();
    apply_prefs(&mut builder, prefs);
    let (send, conn) = builder
        .handshake::<_, Bytes>(io)
        .await
        .map_err(|e| egress_err("h2 出站握手失败", e))?;
    tokio::spawn(async move {
        match conn.await {
            Ok(()) => {}
            Err(e) => zlog_debug!("h2 出站连接结束: {e}"),
        }
    });
    Ok(send)
}

/// 在**既有** h2 连接上发一次请求，返回响应头 + 流式响应体。
///
/// 与 [`send_request`] 的差别：不建连、不含握手；超时由调用方包在
/// `tokio::time::timeout` 里（池化路径与新建路径各有一处）。
pub(crate) async fn send_on(
    sender: &mut SendHandle,
    request: Request<RespBody>,
    slot: Option<super::pool::InflightSlot>,
    // 2026-12-14（P1 根因修复）：`end_stream=true` 时把 END_STREAM 并入 HEADERS（无体请求的
    // 浏览器写法）；false 时走 HEADERS + DATA 流（有体请求）。只在请求体确认为空时传 true。
    end_stream: bool,
) -> Result<Response<RespBody>, BoxErr> {
    let mut slot = slot;
    // P1（2026-12-14）：先固定本次请求的 host/URL/起始时刻，供 header 与 body 两个阶段的
    // RST 日志使用（`request` 随后被 `into_parts` 消耗）。
    let trace = EgressTrace::from_request(&request);
    // 连接级专用头在 h2 里非法；h1 路径会插 `CONNECTION: close`，这里去掉。
    let (mut parts, mut body) = request.into_parts();
    // 2026-12-15 用户令（T5 / S-B5.2）：取出随出站 h2 请求带来的 1xx 队列（h2 入站每流独立；
    // h1 入站为连接级队列）。等响应头期间轮询 `poll_informational`，把上游 1xx 追加进去。
    let interim_queue = parts
        .extensions
        .get::<Arc<super::InterimQueue>>()
        .cloned();
    // 2026-12-15 用户令（T5 / S-B5.2 去重）：h1 入站带 `Expect: 100-continue` 时 hyper h1 服务端
    // 已自动回 100，h2 源站回的 100 不再转发（与 `attach_interim_capture` 的
    // `should_forward_interim` 同一口径）；h2 入站的 100 照常转发（hyper h2 服务端不会自动回 100）。
    let expect_continue_dedup = !inbound_is_h2()
        && parts
            .headers
            .get(http::header::EXPECT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|raw| raw.trim().eq_ignore_ascii_case("100-continue"));
    parts.headers.remove(CONNECTION);
    parts.headers.remove(TRANSFER_ENCODING);
    parts.headers.remove(UPGRADE);
    let head = Request::from_parts(parts, ());
    // RC2 判别探针 B（`ZEN_H2_REQ_EOS=1`）：无条件强制 HEADERS 带 END_STREAM（诊断覆盖，
    // 会把有体 POST 的 body 也丢掉，只用于单变量判别；生产语义由 `end_stream` 参数决定）。
    let eos_override = std::env::var_os("ZEN_H2_REQ_EOS").is_some();
    let end_stream_now = eos_override || end_stream;
    let (response_fut, mut send_stream) = sender
        .send_request(head, end_stream_now)
        .map_err(|e| egress_err("h2 出站发送请求头失败", e))?;

    if end_stream_now {
        // 2026-12-15 用户令（T5 / S-B5.2）：等响应头期间捕获上游 1xx（无队列时等价于直接 await）。
        let response =
            match await_response_with_interim(response_fut, interim_queue, expect_continue_dedup)
                .await
            {
            Ok(response) => response,
            Err(e) => {
                let err = egress_err("h2 出站等待响应头失败", e);
                note_rst("header", &trace, err.as_ref());
                return Err(err);
            }
        };
        let (parts, stream) = response.into_parts();
        let body: RespBody = H2Body {
            stream,
            _slot: slot.take(),
            trace: trace.clone(),
        }
        .boxed();
        return Ok::<Response<RespBody>, BoxErr>(Response::from_parts(parts, body));
    }

    let mut trailers_sent = false;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| boxed_err(format!("h2 出站读取请求体失败: {e}")))?;
        if frame.is_data() {
            let data = frame
                .into_data()
                .map_err(|_| boxed_err("h2 出站请求体帧类型异常"))?;
            if !data.is_empty() {
                send_stream
                    .send_data(data, false)
                    .map_err(|e| egress_err("h2 出站发送请求体失败", e))?;
            }
        } else if frame.is_trailers() {
            let trailers = frame
                .into_trailers()
                .map_err(|_| boxed_err("h2 出站请求帧类型异常"))?;
            send_stream
                .send_trailers(trailers)
                .map_err(|e| egress_err("h2 出站发送请求 trailers 失败", e))?;
            trailers_sent = true;
            break;
        }
    }
    if !trailers_sent {
        send_stream
            .send_data(Bytes::new(), true)
            .map_err(|e| egress_err("h2 出站结束请求体失败", e))?;
    }
    // 2026-12-15 用户令（T5 / S-B5.2）：同上，等响应头期间捕获上游 1xx。
    let response = match await_response_with_interim(response_fut, interim_queue, expect_continue_dedup)
        .await
    {
        Ok(response) => response,
        Err(e) => {
            let err = egress_err("h2 出站等待响应头失败", e);
            note_rst("header", &trace, err.as_ref());
            return Err(err);
        }
    };
    let (parts, stream) = response.into_parts();
    let body: RespBody = H2Body {
        stream,
        _slot: slot.take(),
        trace,
    }
    .boxed();
    Ok::<Response<RespBody>, BoxErr>(Response::from_parts(parts, body))
}

/// 2026-12-15 用户令（T5 / S-B5.2）：等待 h2 出站最终响应头，同时把上游 1xx 捕获进本请求队列。
///
/// `h2::client::ResponseFuture::poll_informational` 在 1xx 或最终响应头到达时唤醒：
/// - `Ready(Some(Ok))`＝一条 1xx（追加进队列后继续取，直到 `Pending`/`None`）；
/// - `Ready(None)`＝最终响应头（或流关闭）已到，再 poll 主 future 取最终响应（等价于直接
///   `await`）；
/// - `Pending`＝waker 已由 h2 登记在流上（`recv_task`），本任务被唤醒后重入。
///
/// 顺序保持：`poll_informational` 按到达顺序逐条 pop；每流独立（队列随请求扩展，h2 入站每流
/// 一个）。
async fn await_response_with_interim(
    response_fut: h2::client::ResponseFuture,
    interim: Option<Arc<super::InterimQueue>>,
    expect_continue_dedup: bool,
) -> Result<Response<h2::RecvStream>, h2::Error> {
    let Some(queue) = interim else {
        return response_fut.await;
    };
    let mut response_fut = Box::pin(response_fut);
    std::future::poll_fn(|cx| loop {
        match response_fut.as_mut().poll_informational(cx) {
            Poll::Ready(Some(Ok(interim))) => {
                // 2026-12-15 用户令（T5 / S-B5.2 去重）：h1 入站 Expect 已由 hyper 自动回 100，
                // 上游 h2 的 100 跳过（其余 1xx 照常转发）。
                if expect_continue_dedup && interim.status() == http::StatusCode::CONTINUE {
                    continue;
                }
                zlog_debug!(
                    "event=interim_captured status={} transport=h2-egress",
                    interim.status().as_u16()
                );
                queue.push_h2(interim.status(), interim.headers().clone());
            }
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
            Poll::Ready(None) => return response_fut.as_mut().poll(cx),
            Poll::Pending => return Poll::Pending,
        }
    })
    .await
}

/// 在已经完成 TLS 的流上按 HTTP/2 发一次请求，返回响应头 + 流式响应体。
///
/// `header_timeout` 覆盖整个"握手 + 发送请求头/体 + 等响应头"阶段，与 h1 路径的
/// `header_timeout` 语义一致；响应体继续流式产出，不再单独计时。
///
/// 2026-12-11 出站连接池接入后，生产路径改用 `connect()` + 池内 `send_on()` 复用连接，
/// 本函数保留作"一次性握手+发送"的兼容/诊断入口（当前无调用者，显式 allow 避免死代码告警消失时被误删）。
#[allow(dead_code)]
pub(crate) async fn send_request<S>(
    io: S,
    prefs: &H2Prefs,
    request: Request<RespBody>,
    header_timeout: Duration,
) -> Result<Response<RespBody>, BoxErr>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let exchange = async move {
        let mut send = connect(io, prefs).await?;
        // RC2 判别探针 A（`ZEN_H2_SILENT=1`）：握手完成后**一个 h2 字节都不发**，静默 2.5s。
        // 目的：区分"源站 alert 由我们的 h2 字节触发"与"由 TLS/ClientHello 触发"——若静默期
        // 内仍收到 alert，说明触发点在 TLS 层（H1/H3/ALPS 那一支），与 h2 帧无关。
        if std::env::var_os("ZEN_H2_SILENT").is_some() {
            tokio::time::sleep(Duration::from_millis(2500)).await;
            return Err(boxed_err(
                "probe: ZEN_H2_SILENT 已握手、未发任何 h2 字节，静默 2.5s 后主动结束",
            ));
        }
        // 2026-12-14：生产入口已改由 `end_stream` 参数决定落点；这里按请求体是否为空传给
        // `send_on`，保持诊断入口与生产语义一致（该函数当前无调用者）。
        let end_stream = request.body().is_end_stream();
        send_on(&mut send, request, None, end_stream).await
    };

    match tokio::time::timeout(header_timeout, exchange).await {
        Ok(result) => result,
        Err(_) => Err(boxed_err(format!(
            "h2 出站等待响应头超时（{header_timeout:?}）"
        ))),
    }
}

/// 帧级对拍用：打开出站明文落盘文件（`ZEN_H2_DUMP=<dir>`；未设置返回 None，零开销）。
///
/// 文件名 `out-<tag>-<pid>-<序号>.bin`，内容是 TLS 之上的 h2 明文
/// （preface + SETTINGS + WINDOW_UPDATE + HEADERS…），配合入站的 `in-*.bin` 做逐帧 diff。
/// 帧级对拍用：同时打开"我们写向源站"和"源站写向我们"两路明文落盘文件。
///
/// 为什么两路都要：GOAWAY(PROTOCOL_ERROR) 是**对端**判定我们帧序非法，只看我方字节无法
/// 知道对端在哪一帧之后触发；把 `srv-*.bin` 与 `out-*.bin` 按到达顺序对齐，才能定位
/// "哪个出站帧之后源站立刻回 GOAWAY"（2026-12-11 真机 `wrong_frame_sequence` 取证需要）。
pub(crate) fn open_egress_dump(
    tag: &str,
) -> Option<(std::fs::File, Option<std::fs::File>)> {
    let dir = std::env::var_os("ZEN_H2_DUMP")?;
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(&dir).ok()?;
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let safe: String = tag
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect();
    let pid = std::process::id();
    let out = std::fs::File::create(dir.join(format!("out-{safe}-{pid}-{seq}.bin"))).ok()?;
    // 服务端方向的落盘失败不影响出站方向（纯旁路）。
    let srv = std::fs::File::create(dir.join(format!("srv-{safe}-{pid}-{seq}.bin"))).ok();
    Some((out, srv))
}

/// 帧类型序列摘要上限（两个方向各记前 N 个帧）。
const FRAME_TRACE_LIMIT: usize = 20;
/// 摘要解析缓冲区上限：超过说明前 20 帧迟迟不齐（或帧流不可解析），停止记录，避免无界增长。
const FRAME_TRACE_BUF_LIMIT: usize = 64 * 1024;

/// 出站/入站帧类型序列摘要（诊断，脱敏：只记帧类型名与 ACK 位，不含头值与载荷）。
///
/// 为什么需要：`wrong_frame_sequence` 一类错误是**对端**判定我们的帧序非法，只有拿到
/// "我们发了哪 20 个帧 / 对端回了哪 20 个帧"才能对拍；旧实现只在 `ZEN_H2_DUMP` 开落盘时
/// 才有这个信息，线上不可能一直开。本结构常开（每方向解析满 20 帧即停，空转成本≈每帧 9 字节读），
/// 失败时由 `server.rs` 的 `h2_egress_failed` 日志输出。
#[derive(Debug)]
pub(crate) struct FrameTrace {
    outbound: FrameSeq,
    inbound: FrameSeq,
}

/// [`FrameTrace`] 的共享句柄：`EgressTap` 持有并喂字节，`server.rs` 在失败时读摘要。
#[derive(Clone, Debug)]
pub(crate) struct FrameTraceHandle(Arc<Mutex<FrameTrace>>);

impl FrameTraceHandle {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(FrameTrace {
            outbound: FrameSeq::new(true),
            inbound: FrameSeq::new(false),
        })))
    }

    fn feed_outbound(&self, bytes: &[u8]) {
        if let Ok(mut trace) = self.0.lock() {
            trace.outbound.feed(bytes);
        }
    }

    fn feed_inbound(&self, bytes: &[u8]) {
        if let Ok(mut trace) = self.0.lock() {
            trace.inbound.feed(bytes);
        }
    }

    /// 我方发出方向的前 20 个帧类型，如 `[SETTINGS,WINDOW_UPDATE,HEADERS,DATA,SETTINGS+ACK]`。
    pub(crate) fn outbound_summary(&self) -> String {
        self.0
            .lock()
            .map(|trace| trace.outbound.summary())
            .unwrap_or_else(|_| "<锁被毒化>".to_string())
    }

    /// 源站写回方向的前 20 个帧类型。
    pub(crate) fn inbound_summary(&self) -> String {
        self.0
            .lock()
            .map(|trace| trace.inbound.summary())
            .unwrap_or_else(|_| "<锁被毒化>".to_string())
    }
}

/// 单方向的帧类型序列（增量解析，最多记 [`FRAME_TRACE_LIMIT`] 个）。
#[derive(Debug)]
struct FrameSeq {
    pending: Vec<u8>,
    seen: Vec<&'static str>,
    /// 是否还要跳过客户端连接前言（只有出站方向有）。
    skip_preface: bool,
    done: bool,
}

impl FrameSeq {
    fn new(skip_preface: bool) -> Self {
        Self {
            pending: Vec::new(),
            seen: Vec::new(),
            skip_preface,
            done: false,
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        if self.done || bytes.is_empty() {
            return;
        }
        self.pending.extend_from_slice(bytes);
        if self.pending.len() > FRAME_TRACE_BUF_LIMIT {
            self.done = true;
            self.pending.clear();
            return;
        }
        loop {
            if self.skip_preface {
                if self.pending.len() < PREFACE.len() {
                    return;
                }
                if self.pending.starts_with(PREFACE) {
                    self.pending.drain(..PREFACE.len());
                }
                self.skip_preface = false;
            }
            if self.pending.len() < 9 {
                return;
            }
            let length = ((self.pending[0] as usize) << 16)
                | ((self.pending[1] as usize) << 8)
                | self.pending[2] as usize;
            if self.pending.len() < 9 + length {
                return;
            }
            let kind = self.pending[3];
            let flags = self.pending[4];
            self.pending.drain(..9 + length);
            self.seen.push(frame_type_name(kind, flags));
            if self.seen.len() >= FRAME_TRACE_LIMIT {
                self.done = true;
                self.pending.clear();
                return;
            }
        }
    }

    fn summary(&self) -> String {
        format!("[{}]", self.seen.join(","))
    }
}

/// 帧类型名（RFC 9113 §6）；SETTINGS/PING 的 ACK 位单独标注（帧序对拍时它标识方向确认）。
fn frame_type_name(kind: u8, flags: u8) -> &'static str {
    const ACK: u8 = 0x1;
    match kind {
        0x0 => "DATA",
        0x1 => "HEADERS",
        0x2 => "PRIORITY",
        0x3 => "RST_STREAM",
        0x4 if flags & ACK != 0 => "SETTINGS+ACK",
        0x4 => "SETTINGS",
        0x5 => "PUSH_PROMISE",
        0x6 if flags & ACK != 0 => "PING+ACK",
        0x6 => "PING",
        0x7 => "GOAWAY",
        0x8 => "WINDOW_UPDATE",
        0x9 => "CONTINUATION",
        _ => "UNKNOWN",
    }
}

/// 出站明文记录器（诊断用，纯旁路）：把写向源站的 h2 字节原样落盘，
/// 并始终维护两方向的 [`FrameTrace`] 帧类型序列。
pub(crate) struct EgressTap<S> {
    inner: S,
    file: Option<std::fs::File>,
    /// 源站→我们的明文（同一连接读方向）。
    srv_file: Option<std::fs::File>,
    trace: FrameTraceHandle,
}

impl<S> EgressTap<S> {
    /// 返回包装流 + 帧序摘要句柄（流随后被移进 h2 握手，句柄仍可读，用于失败日志）。
    pub(crate) fn new(
        inner: S,
        dump: Option<(std::fs::File, Option<std::fs::File>)>,
    ) -> (Self, FrameTraceHandle) {
        let trace = FrameTraceHandle::new();
        let (file, srv_file) = match dump {
            Some((file, srv_file)) => (Some(file), srv_file),
            None => (None, None),
        };
        (
            Self {
                inner,
                file,
                srv_file,
                trace: trace.clone(),
            },
            trace,
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for EgressTap<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let filled_before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                this.trace.feed_inbound(&buf.filled()[filled_before..]);
                if let Some(file) = this.srv_file.as_mut() {
                    use std::io::Write as _;
                    // 诊断落盘失败不影响转发（纯旁路）。
                    let _ = file.write_all(&buf.filled()[filled_before..]);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EgressTap<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.trace.feed_outbound(&buf[..n]);
                if let Some(file) = this.file.as_mut() {
                    use std::io::Write as _;
                    // 诊断落盘失败不影响转发（纯旁路）。
                    let _ = file.write_all(&buf[..n]);
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// 本地 h2 服务端：接受一个请求，回 `BODY_LEN` 字节 body，然后一直驱动连接直到客户端关。
    ///
    /// 为什么必须真起一个 h2 服务端：RC1 的缺陷在"接收窗口不归还 → 对端发满窗口后停发"，
    /// 只有真实对端才会按 WINDOW_UPDATE 节流；用桩 Body 测不出这段（`docs/GOOGLEVIDEO_STALL.md` §3）。
    async fn serve_one_h2_response(
        listener: tokio::net::TcpListener,
        body_len: usize,
    ) -> std::io::Result<()> {
        let (socket, _) = listener.accept().await?;
        let mut conn = h2::server::handshake(socket)
            .await
            .map_err(std::io::Error::other)?;
        let (request, mut respond) = match conn.accept().await {
            Some(Ok(pair)) => pair,
            Some(Err(e)) => return Err(std::io::Error::other(e)),
            None => return Ok(()),
        };
        // 请求体读空（本测试只发 GET，没有 body），读完才回响应，避免 RST。
        let mut request_body = request.into_body();
        tokio::spawn(async move {
            while let Some(Ok(_)) = request_body.data().await {}
        });
        tokio::spawn(async move {
            let response = Response::builder()
                .status(200u16)
                .body(())
                .expect("构造 h2 响应头");
            let Ok(mut send) = respond.send_response(response, false) else {
                return;
            };
            let chunk = Bytes::from(vec![0x61u8; 16 * 1024]);
            let mut sent = 0usize;
            while sent < body_len {
                let want = chunk.len().min(body_len - sent);
                send.reserve_capacity(want);
                let Some(capacity) = std::future::poll_fn(|cx| send.poll_capacity(cx)).await else {
                    return;
                };
                let Ok(capacity) = capacity else {
                    return;
                };
                let n = capacity.min(want);
                let end = sent + n == body_len;
                if send.send_data(chunk.slice(..n), end).is_err() {
                    return;
                }
                sent += n;
            }
            // 发送完毕后保持 SendStream 存活一小段时间，等客户端把最后几帧读完。
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        // 继续驱动连接（写帧 + 读 WINDOW_UPDATE 都靠它）。
        //
        // 注意：这里**不能**写成无边界的 `while let Some(..) = conn.accept().await`——客户端读完
        // body 后 h2 客户端连接可能仍持有 socket，accept 永不返回 None，测试就会在 `server.await`
        // 处死等（2026-12-10 实测：单测 >60s 不结束，拖挂 `cargo test -p zen-net` 全量）。
        // 改成"静默 500ms 即收工"，并让调用方 abort 该任务兜底。
        loop {
            match tokio::time::timeout(Duration::from_millis(500), conn.accept()).await {
                Ok(Some(Ok(_))) => continue,
                Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
            }
        }
        Ok(())
    }

    /// P1 回归：响应体大于 h2 默认初始窗口（65535）时必须完整收到并正常结束。
    ///
    /// 改前行为：`poll_frame` 不归还容量 → 对端发满 65535B 后停发 → 本测试在 5s 读帧超时处失败。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn body_larger_than_initial_window_is_complete() {
        const BODY_LEN: usize = 1024 * 1024;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_one_h2_response(listener, BODY_LEN));

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("http://127.0.0.1/")
            .body(crate::proxy::empty_body())
            .expect("构造请求");
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            send_request(stream, &H2Prefs::default(), request, Duration::from_secs(10)),
        )
        .await
        .expect("改前：连响应头都等不到（缓冲分支会卡在 65535B）")
        .expect("h2 出站失败");

        let mut body = response.into_body();
        let mut total = 0usize;
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
                .await
                .expect("改前：body 在 initial_window_size 处停住（5s 没有新帧）");
            match frame {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        total += data.len();
                    }
                }
                Some(Err(e)) => panic!("读响应体失败: {e}"),
                None => break,
            }
        }
        assert_eq!(
            total, BODY_LEN,
            "响应体必须完整（改前会停在 65535B 左右）"
        );
        // 不 await 服务端任务：它只在连接彻底关闭后才结束，而客户端侧 h2 连接可能拖住 socket；
        // 直接 abort，避免测试死等（见 `serve_one_h2_response` 的注释）。
        server.abort();
    }

    /// 用户令（2026-12-10）「禁止 h2 回退」的桩服务验证：源站在 h2 握手后立刻断开。
    ///
    /// 断言两件事：
    /// ①`send_request` **原样返回错误**（不吞、不换协议、不自动换握手重试）；
    /// ②桩服务只收到**一次** TCP 连接——证明失败路径没有再拨一次去"保守重试/改说 h1"。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn h2_failure_is_returned_without_retry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    // 握手完就断：客户端在 SETTINGS/HEADERS 阶段读到 EOF。
                    let Ok(mut conn) = h2::server::handshake(socket).await else {
                        return;
                    };
                    let _ = conn.accept().await;
                    drop(conn);
                });
            }
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = Request::builder()
            .method(http::Method::GET)
            .uri("http://127.0.0.1/")
            .body(crate::proxy::empty_body())
            .expect("构造请求");
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            send_request(stream, &H2Prefs::default(), request, Duration::from_secs(10)),
        )
        .await
        .expect("h2 出站对桩服务必须返回（不许挂住）")
        .expect_err("h2 出站失败必须原样返回错误（禁止回退/重试）");
        let stage = failure_stage(err.as_ref());
        assert!(
            matches!(stage, "io" | "frame" | "timeout"),
            "桩服务断开应归 io/frame/timeout，实际 stage={stage}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "失败路径只允许一次连接（回退会拨第二次）"
        );
        server.abort();
    }

    /// `failure_stage`（日志分型）：应用数据阶段的对端 alert 必须归成 `alert`。
    #[test]
    fn failure_stage_classifies_peer_alert() {
        let err: BoxErr = Box::new(MimicError::Protocol(
            "应用数据阶段收到 alert: level=2 unexpected_message(10)".to_string(),
        ));
        assert_eq!(failure_stage(err.as_ref()), "alert");
    }

    /// Chrome 预设必须与 `docs/H2_FP_PRESETS.md` §1/§2 的实测表逐项相等。
    ///
    /// 真值来源：本机 Chrome 158 实测 `evidence_chrome158_frames.log:2`
    /// （settings=[(1,65536),(2,0),(4,6291456),(6,262144)]、WU=(0,15663105)），
    /// 交叉核对 impit `chrome.rs:304-327` 与 azuretls-client `presets.go:62-88`。
    #[test]
    fn chrome_preset_matches_chrome_158_capture() {
        let prefs = chrome_preset();
        assert_eq!(prefs.header_table_size, Some(65_536), "SETTINGS 1");
        assert_eq!(prefs.enable_push, Some(0), "SETTINGS 2");
        assert_eq!(prefs.max_concurrent_streams, None, "Chrome 不发 SETTINGS 3");
        assert_eq!(prefs.initial_window_size, Some(6_291_456), "SETTINGS 4");
        assert_eq!(prefs.max_frame_size, None, "Chrome 不发 SETTINGS 5");
        assert_eq!(prefs.max_header_list_size, Some(262_144), "SETTINGS 6");
        assert_eq!(
            prefs.enable_connect_protocol, None,
            "普通 GET/HEAD 不发 SETTINGS 8"
        );
        assert_eq!(
            prefs.connection_window_increment,
            Some(15_663_105),
            "连接级 WINDOW_UPDATE 增量 = 15728640 - 65535"
        );
    }

    /// 帧序摘要：出站方向跳过客户端 preface、SETTINGS/PING 的 ACK 位单独标注、
    /// lead 2026-12-11 裁决：默认（strict=false）按协商走 h1；strict=true 拒绝降级。
    #[test]
    fn no_h2_decision_modes_match_lead_ruling() {
        assert_eq!(decide_no_h2(true, None, false), NoH2Action::AllowH1);
        assert_eq!(
            decide_no_h2(true, Some(&b"http/1.1"[..]), false),
            NoH2Action::AllowH1
        );
        assert_eq!(decide_no_h2(true, None, true), NoH2Action::Deny);
        assert_eq!(
            decide_no_h2(true, Some(&b"http/1.1"[..]), true),
            NoH2Action::Deny
        );
        assert_eq!(
            decide_no_h2(false, Some(&b"http/1.1"[..]), true),
            NoH2Action::AllowH1,
            "原请求 h1 → h1 不是降级"
        );
        assert_eq!(
            decide_no_h2(true, Some(&b"h2"[..]), true),
            NoH2Action::AllowH1,
            "已协商 h2 的调用方不走本分支；防御性放行"
        );
    }

    /// 帧序摘要：出站方向跳过客户端 preface、SETTINGS/PING 的 ACK 位单独标注、
    /// 每方向最多记 20 个帧（诊断常开的成本上界）。
    #[test]
    fn frame_trace_records_types_and_caps_at_limit() {
        fn frame(kind: u8, flags: u8, stream: u32, payload_len: usize) -> Vec<u8> {
            let mut out = vec![0u8; 9 + payload_len];
            out[0] = ((payload_len >> 16) & 0xff) as u8;
            out[1] = ((payload_len >> 8) & 0xff) as u8;
            out[2] = (payload_len & 0xff) as u8;
            out[3] = kind;
            out[4] = flags;
            out[5..9].copy_from_slice(&stream.to_be_bytes());
            out
        }

        let trace = FrameTraceHandle::new();
        let mut outbound = Vec::new();
        outbound.extend_from_slice(PREFACE);
        outbound.extend_from_slice(&frame(0x4, 0, 0, 24)); // SETTINGS
        outbound.extend_from_slice(&frame(0x8, 0, 0, 4)); // WINDOW_UPDATE
        outbound.extend_from_slice(&frame(0x1, 0x24, 1, 0)); // HEADERS
        outbound.extend_from_slice(&frame(0x0, 0x1, 1, 0)); // DATA
        outbound.extend_from_slice(&frame(0x4, 0x1, 0, 0)); // SETTINGS ACK
        trace.feed_outbound(&outbound);
        assert_eq!(
            trace.outbound_summary(),
            "[SETTINGS,WINDOW_UPDATE,HEADERS,DATA,SETTINGS+ACK]",
            "出站帧序摘要必须跳过 preface 并标注 ACK"
        );

        let mut inbound = Vec::new();
        inbound.extend_from_slice(&frame(0x4, 0, 0, 6)); // SETTINGS
        inbound.extend_from_slice(&frame(0x4, 0x1, 0, 0)); // SETTINGS ACK
        inbound.extend_from_slice(&frame(0x6, 0x1, 0, 0)); // PING ACK
        trace.feed_inbound(&inbound);
        assert_eq!(
            trace.inbound_summary(),
            "[SETTINGS,SETTINGS+ACK,PING+ACK]",
            "入站方向没有 preface，ACK 必须单独标注"
        );

        // 上限：25 个 DATA 只为摘要贡献前 20 个，且不再继续解析。
        let trace = FrameTraceHandle::new();
        let mut many = Vec::new();
        for _ in 0..25 {
            many.extend_from_slice(&frame(0x0, 0, 1, 0));
        }
        trace.feed_inbound(&many);
        let summary = trace.inbound_summary();
        assert_eq!(
            summary.matches("DATA").count(),
            20,
            "帧序摘要必须在上限处截断，实际: {summary}"
        );
    }

    /// P1（2026-12-14）：`EgressTrace` 必须从请求 URI 取出 host/url；相对 URI 不得 panic。
    ///
    /// 两档输入：绝对 URI（h2 出站主形态）与相对 URI（异常/本地构造请求）。
    /// 日志里 host 缺失会让 `event=h2_rst` 无法与 netlog 对齐，所以占位符必须是显式 `-`。
    #[test]
    fn egress_trace_extracts_host_and_tolerates_relative_uri() {
        let request = Request::builder()
            .uri("https://s1.hdslb.com/bfs/static/a.js?v=83ac2fbb95689e7d")
            .body(())
            .expect("构造绝对 URI 请求");
        let trace = EgressTrace::from_request(&request);
        assert_eq!(trace.host, "s1.hdslb.com");
        assert_eq!(
            trace.url,
            "https://s1.hdslb.com/bfs/static/a.js?v=83ac2fbb95689e7d"
        );
        assert!(trace.elapsed_ms() < 60_000, "耗时必须是毫秒量级");

        let relative = Request::builder()
            .uri("/local/cosmetic.css?h=example.test")
            .body(())
            .expect("构造相对 URI 请求");
        let trace = EgressTrace::from_request(&relative);
        assert_eq!(trace.host, "-", "无 authority 时用占位符，不能 panic");
        assert_eq!(trace.url, "/local/cosmetic.css?h=example.test");
    }

    /// P1（2026-12-14）：非 h2 错误不得被误判成 RST（否则日志与重试都会误触发）。
    #[test]
    fn rst_probe_ignores_non_h2_errors() {
        let err = super::super::boxed_err("普通错误，不是流重置");
        assert!(
            rst_info(err.as_ref()).is_none(),
            "非 h2 错误链必须返回 None"
        );
        assert!(
            !is_remote_rst(err.as_ref()),
            "非 h2 错误不得判成上游流重置"
        );
    }
}
