//! 入站 h1 原始请求头捕获（S-B1.0；设计见
//! `测试临时/11183_probe/sa_fidelity/raw_passthrough/raw_head_spec.md` §1.1–§1.2）。
//!
//! 2026-12-15 用户令（11183 原请求保真）：浏览器经代理发出的真实请求头字节（请求行、
//! 头名大小写、原顺序、重复行）会在 hyper 解析成 `HeaderMap` 时丢失；这里在 hyper 解析
//! 之前、按连接旁路抓一份，挂到请求上供后续写侧原样发送（S-B1.1）消费。
//!
//! 边界（S-B1.0）：
//! - 只读旁路：捕获不参与任何转发决策，也不改变出站字节；解析失败/超限/异常只把当前
//!   连接标为 tainted（本批只日志，后续请求不再捕获），绝不 panic、不阻断正常转发；
//! - 只处理 h1 入站：`mitm.rs` 的 `InboundRecordingIo` 在 h1 分支把解密后的明文喂给
//!   `feed`；h2 入站不经过本模块（h2 头顺序另走 `h2_style`）；
//! - 队列按 FIFO 与 h1 请求顺序一一对应：service future 每个请求调用一次 `take_head`
//!   （即使该请求走本地端点/过滤器/websocket 也必须取，否则后续请求会错位）。
//!
//! 2026-12-15（S-B1.0 实现）以 `raw_h1_proto` 隔离原型为参照，按产品约束改写：
//! 捕获器放产品源码目录内、独立模块 `proxy::raw_head`；`RawHeadCapture` 内部用
//! `std::sync::Mutex` 短临界区（`feed` 在 `poll_read` 同步调用，不能 await）。

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::HeaderMap;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use url::Url;
use zen_core::zlog_warn;

/// 单请求头上限（含请求行与结尾 CRLFCRLF）；超过即 taint(head_too_large)。
/// 保守上限，不是协议常量；超限只影响 raw 路径（回退重建），不影响正常转发。
pub const MAX_HEAD_BYTES: usize = 64 * 1024;
/// 同连接待取头队列上限；h1 请求按序取走，队列满说明消费端卡住/异常，taint(queue_full)。
pub const MAX_HEAD_QUEUE: usize = 8;
/// chunk-size 行上限（含 `;ext` 扩展）；超过即 taint(chunked_body)。
/// 2026-12-16 用户令（m03973 没有死参数）：chunked 请求改为边界重同步，不再整条连接 taint。
pub const MAX_CHUNK_LINE: usize = 4096;
/// chunked body trailer 段累计上限；超过即 taint(chunked_body)。
pub const MAX_CHUNK_TRAILER_BYTES: usize = 64 * 1024;

/// 原始请求头的 body 定界方式（`raw_head_spec.md` §1.1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    ContentLength(u64),
    Chunked,
    UntilClose,
}

impl BodyFraming {
    /// 日志用标签（不含任何头值）。
    pub fn label(&self) -> String {
        match self {
            BodyFraming::None => "none".to_string(),
            BodyFraming::ContentLength(n) => format!("content_length({n})"),
            BodyFraming::Chunked => "chunked".to_string(),
            BodyFraming::UntilClose => "until_close".to_string(),
        }
    }
}

/// raw 路径回退原因（`raw_head_spec.md` §3）；日志写 snake_case 名称。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawHeadFallback {
    NoHead,
    Tainted,
    HeadTooLarge,
    QueueFull,
    ObsFold,
    ChunkedBody,
    Trailers,
    Upgrade,
    Http10,
    Connect,
    HostMissingOrDup,
    HostChanged,
    UrlChanged,
    /// 历史保留：2026-12-16（m03973）起捕获不再因 absolute-form 目标 taint（写侧已支持）。
    #[allow(dead_code)]
    AbsoluteForm,
    UpstreamForward,
    FilterDeltaUnsupported,
    FramingMismatch,
    HeadParse,
    Poison,
    IoError,
    PoolNotRaw,
}

impl RawHeadFallback {
    pub fn as_str(&self) -> &'static str {
        match self {
            RawHeadFallback::NoHead => "no_head",
            RawHeadFallback::Tainted => "tainted",
            RawHeadFallback::HeadTooLarge => "head_too_large",
            RawHeadFallback::QueueFull => "queue_full",
            RawHeadFallback::ObsFold => "obs_fold",
            RawHeadFallback::ChunkedBody => "chunked_body",
            RawHeadFallback::Trailers => "trailers",
            RawHeadFallback::Upgrade => "upgrade",
            RawHeadFallback::Http10 => "http10",
            RawHeadFallback::Connect => "connect",
            RawHeadFallback::HostMissingOrDup => "host_missing_or_dup",
            RawHeadFallback::HostChanged => "host_changed",
            RawHeadFallback::UrlChanged => "url_changed",
            RawHeadFallback::AbsoluteForm => "absolute_form",
            RawHeadFallback::UpstreamForward => "upstream_forward",
            RawHeadFallback::FilterDeltaUnsupported => "filter_delta_unsupported",
            RawHeadFallback::FramingMismatch => "framing_mismatch",
            RawHeadFallback::HeadParse => "head_parse",
            RawHeadFallback::Poison => "poison",
            RawHeadFallback::IoError => "io_error",
            RawHeadFallback::PoolNotRaw => "pool_not_raw",
        }
    }
}

impl std::fmt::Display for RawHeadFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 捕获到的原始头元信息（`raw_head_spec.md` §1.1）；所有字段都是原始字节的只读视图/派生值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHeadMeta {
    /// 原样保存的 `METHOD SP target SP HTTP/x.y`（不含结尾 CRLF）。
    pub request_line: Bytes,
    pub method: Bytes,
    pub target: Bytes,
    pub version: Bytes,
    /// 整段原始头字节长度（含请求行与结尾 CRLFCRLF；即 body 起点偏移）。
    pub header_block_len: u32,
    pub framing: BodyFraming,
    /// `Connection` 头里列出的名字（小写、去空白；跨多行 `Connection` 合并）。
    pub connection_tokens: Vec<String>,
    pub has_upgrade: bool,
    pub has_expect: bool,
    pub host_count: u8,
}

/// 一个完整捕获的 h1 原始请求头（`raw_head_spec.md` §1.1）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHead {
    /// 精确原始请求头字节：自请求行首字节起，含结尾 CRLFCRLF，不含 body。
    pub bytes: Bytes,
    pub meta: RawHeadMeta,
}

// ===========================================================================
// 2026-12-16 用户令（m02490 动态化收尾）：过滤器请求头改动差分。
//
// 原样重放是"把入站原始头字节原封不动发给源站"；如果过滤器改了请求头（删头 `$removeheader`、
// 单 Cookie 值替换 `$cookie`），重放原字节会把过滤结果盖掉（缺口：h1→h1 新建连接重放原字节
// 时过滤器删头/改 Cookie 不生效，而复用连接/h2 路径生效）。这里在过滤前后各留一份快照做差分：
// - 允许的表达：删若干头 + 单个 Cookie 值替换 → 在原始头行上原地应用（保留其余行原字节）；
// - 其余任何改动（新增头、其它头值变化、Host 变化、URL 变化、多 Cookie 行）→ Unsupported，
//   调用方回退重建路径（用改后的 headers 重建，过滤器结果一定生效）。
// ===========================================================================

/// 过滤器对请求头做的、可在原字节重放上直接表达的改动（全部为小写头名）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FilterHeaderDelta {
    /// 过滤器删掉的头名（小写）；重放时把这些行去掉。
    pub removed: Vec<String>,
    /// 过滤器替换了单一 Cookie 值时的最终值（原行保留头名大小写与位置，只换值）。
    pub cookie: Option<Vec<u8>>,
}

/// 过滤器前后请求头的差分分类。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterHeaderChange {
    /// 过滤器没有改请求头（或没跑过滤器）：原样重放计划照常使用。
    Unchanged,
    /// 改动可在原字节上原地表达。
    Supported(FilterHeaderDelta),
    /// 改动无法安全表达：调用方回退重建路径（不得吞掉过滤结果）。
    Unsupported,
}

/// 过滤前快照（放进 `ReqInfo.extensions`；`forward` 用它与过滤后的 headers/url 对比）。
#[derive(Debug, Clone)]
pub struct RawFilterSnapshot {
    pub headers: HeaderMap,
    pub before_url: String,
}

/// 比较过滤前快照与过滤后的请求头/URL，分类能否在原样重放上表达。
///
/// 规则（`raw_head_spec.md` §1.3）：只允许"删头 + 单 Cookie 值替换"；新增头、其它头值变化、
/// Host 变化、Cookie 多值形态变化一律 Unsupported（调用方回退重建）。2026-12-16 用户令
/// （m03973）：同 authority 的 URL 变化（如 `$removeparam`）不算 Unsupported——写侧可只重写
/// 请求行、头行仍原样重放；authority 变化才回退重建。
pub fn classify_filter_change(
    before: &HeaderMap,
    after: &HeaderMap,
    before_url: &str,
    after_url: &str,
) -> FilterHeaderChange {
    if before_url != after_url {
        let same_authority = match (Url::parse(before_url), Url::parse(after_url)) {
            (Ok(before), Ok(after)) => {
                before.scheme() == after.scheme()
                    && before.host_str() == after.host_str()
                    && before.port_or_known_default() == after.port_or_known_default()
            }
            _ => false,
        };
        if !same_authority {
            return FilterHeaderChange::Unsupported;
        }
    }
    let mut delta = FilterHeaderDelta::default();
    let mut names: Vec<String> = Vec::new();
    for name in before.keys() {
        names.push(name.as_str().to_ascii_lowercase());
    }
    for name in after.keys() {
        let lower = name.as_str().to_ascii_lowercase();
        if !names.iter().any(|n| *n == lower) {
            names.push(lower);
        }
    }
    for lower in names {
        let before_vals: Vec<&[u8]> = before
            .get_all(lower.as_str())
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        let after_vals: Vec<&[u8]> = after
            .get_all(lower.as_str())
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        if before_vals.is_empty() && after_vals.is_empty() {
            continue;
        }
        if before_vals.is_empty() {
            // 过滤器新增头：原字节里没有对应行，不能安全原地插入。
            return FilterHeaderChange::Unsupported;
        }
        if after_vals.is_empty() {
            if lower == "host" {
                return FilterHeaderChange::Unsupported;
            }
            delta.removed.push(lower);
            continue;
        }
        if before_vals == after_vals {
            continue;
        }
        if lower == "cookie" && before_vals.len() == 1 && after_vals.len() == 1 {
            delta.cookie = Some(after_vals[0].to_vec());
            continue;
        }
        return FilterHeaderChange::Unsupported;
    }
    if delta.removed.is_empty() && delta.cookie.is_none() {
        FilterHeaderChange::Unchanged
    } else {
        FilterHeaderChange::Supported(delta)
    }
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// 正在找头结尾 CRLFCRLF；`scan_from` 是相对当前头起点的已扫描偏移（避免整段重扫）。
    Head { scan_from: usize },
    /// 正在跳过 `Content-Length` 指示的 body 字节（不缓存 body）。
    Body { remaining: u64 },
    /// 2026-12-16 用户令（m03973 没有死参数）：chunked body 边界重同步（不缓存 body；
    /// 解析 chunk-size/CRLF/trailers 直到 `0` 块结束，后续请求继续捕获，不再整条连接 taint）。
    Chunked { state: ChunkState },
}

/// chunked body 重同步子状态。
#[derive(Debug, Clone, Copy)]
enum ChunkState {
    /// 读 chunk-size 行（十六进制，可带 `;ext` 扩展），直到 CRLF。
    Size,
    /// 跳过 chunk 数据 `remaining` 字节。
    Data { remaining: u64 },
    /// 校验数据后的 CRLF。
    DataCrlf,
    /// 读 trailer 行直到空行（CRLF）。
    Trailers,
}

struct CaptureState {
    phase: Phase,
    buf: Vec<u8>,
    queue: VecDeque<RawHead>,
    tainted: Option<RawHeadFallback>,
    /// 当前 chunked body 的 trailer 段累计字节数（上限见 `MAX_CHUNK_TRAILER_BYTES`）。
    chunk_trailer_bytes: usize,
}

/// h1 入站原始头捕获器：每条入站连接一个（`Arc` 共享给 `InboundRecordingIo` 与 service）。
///
/// 线程安全：`feed` 在 `poll_read` 里同步调用、`take_head` 在 service future 里按请求
/// 顺序调用，两者可能不在同一线程 → 内部 `Mutex` 只做短临界区（拷贝/解析/入队）。
pub struct RawHeadCapture {
    state: Mutex<CaptureState>,
}

impl Default for RawHeadCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl RawHeadCapture {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(CaptureState {
                phase: Phase::Head { scan_from: 0 },
                buf: Vec::new(),
                queue: VecDeque::new(),
                tainted: None,
                chunk_trailer_bytes: 0,
            }),
        }
    }

    /// 喂入 h1 明文入站字节（可任意分片；可一次喂多个头 + body）。
    ///
    /// 不可 await：`InboundRecordingIo::poll_read` 在读到明文后同步调用。
    pub fn feed(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut st = match self.state.lock() {
            Ok(st) => st,
            Err(poisoned) => {
                // 防御: 捕获锁被 poison 时不得让读路径 panic；按规格 taint(poison) 并停止捕获。
                // 依据: 测试临时/11183_probe/sa_fidelity/raw_passthrough/raw_head_spec.md:70
                // 移除: 捕获状态改为无锁/不可能在持锁时 panic 之后。
                let mut st = poisoned.into_inner();
                if st.tainted.is_none() {
                    st.tainted = Some(RawHeadFallback::Poison);
                    zlog_warn!("event=raw_head_tainted reason=poison");
                }
                st.buf.clear();
                return;
            }
        };
        if st.tainted.is_some() {
            return;
        }

        // 把上次残余（未完整头/未完整 chunk 行）与新字节拼成一段待处理缓冲；消费掉的字节用 pos 推进。
        let mut pending = std::mem::take(&mut st.buf);
        pending.extend_from_slice(bytes);
        let mut pos = 0usize;

        loop {
            if pos >= pending.len() {
                break;
            }
            match st.phase {
                Phase::Body { remaining } => {
                    let avail = (pending.len() - pos) as u64;
                    if remaining > avail {
                        st.phase = Phase::Body {
                            remaining: remaining - avail,
                        };
                        pos = pending.len();
                    } else {
                        pos += remaining as usize;
                        st.phase = Phase::Head { scan_from: 0 };
                    }
                }
                Phase::Chunked { state } => match state {
                    ChunkState::Size => {
                        let Some(rel) = pending[pos..].windows(2).position(|w| w == b"\r\n") else {
                            if pending.len() - pos > MAX_CHUNK_LINE {
                                st.buf.clear();
                                taint_locked(&mut st, RawHeadFallback::ChunkedBody);
                                return;
                            }
                            break;
                        };
                        let line = &pending[pos..pos + rel];
                        if line.len() > MAX_CHUNK_LINE {
                            st.buf.clear();
                            taint_locked(&mut st, RawHeadFallback::ChunkedBody);
                            return;
                        }
                        let size = match parse_chunk_size(line) {
                            Some(size) => size,
                            None => {
                                st.buf.clear();
                                taint_locked(&mut st, RawHeadFallback::ChunkedBody);
                                return;
                            }
                        };
                        pos += rel + 2;
                        st.phase = if size == 0 {
                            st.chunk_trailer_bytes = 0;
                            Phase::Chunked {
                                state: ChunkState::Trailers,
                            }
                        } else {
                            Phase::Chunked {
                                state: ChunkState::Data { remaining: size },
                            }
                        };
                    }
                    ChunkState::Data { remaining } => {
                        let avail = (pending.len() - pos) as u64;
                        if remaining > avail {
                            st.phase = Phase::Chunked {
                                state: ChunkState::Data {
                                    remaining: remaining - avail,
                                },
                            };
                            pos = pending.len();
                        } else {
                            pos += remaining as usize;
                            st.phase = Phase::Chunked {
                                state: ChunkState::DataCrlf,
                            };
                        }
                    }
                    ChunkState::DataCrlf => {
                        if pending.len() - pos < 2 {
                            break;
                        }
                        if &pending[pos..pos + 2] != b"\r\n" {
                            st.buf.clear();
                            taint_locked(&mut st, RawHeadFallback::ChunkedBody);
                            return;
                        }
                        pos += 2;
                        st.phase = Phase::Chunked {
                            state: ChunkState::Size,
                        };
                    }
                    ChunkState::Trailers => {
                        let Some(rel) = pending[pos..].windows(2).position(|w| w == b"\r\n") else {
                            if st.chunk_trailer_bytes + (pending.len() - pos)
                                > MAX_CHUNK_TRAILER_BYTES
                            {
                                st.buf.clear();
                                taint_locked(&mut st, RawHeadFallback::ChunkedBody);
                                return;
                            }
                            break;
                        };
                        let line = &pending[pos..pos + rel];
                        pos += rel + 2;
                        if line.is_empty() {
                            st.chunk_trailer_bytes = 0;
                            st.phase = Phase::Head { scan_from: 0 };
                        } else {
                            st.chunk_trailer_bytes += line.len() + 2;
                            if st.chunk_trailer_bytes > MAX_CHUNK_TRAILER_BYTES {
                                st.buf.clear();
                                taint_locked(&mut st, RawHeadFallback::ChunkedBody);
                                return;
                            }
                        }
                    }
                },
                Phase::Head { scan_from } => {
                    let from = pos + scan_from.min(pending.len() - pos);
                    let found = pending[from..]
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|rel| from + rel);
                    match found {
                        None => {
                            let rem = pending.len() - pos;
                            if rem > MAX_HEAD_BYTES {
                                st.buf.clear();
                                taint_locked(&mut st, RawHeadFallback::HeadTooLarge);
                                return;
                            }
                            st.phase = Phase::Head {
                                scan_from: rem.saturating_sub(3),
                            };
                            st.buf = pending[pos..].to_vec();
                            return;
                        }
                        Some(start) => {
                            let head_end = start + 4;
                            let head_len = head_end - pos;
                            if head_len > MAX_HEAD_BYTES {
                                st.buf.clear();
                                taint_locked(&mut st, RawHeadFallback::HeadTooLarge);
                                return;
                            }
                            let head_bytes = &pending[pos..head_end];
                            pos = head_end;
                            st.phase = Phase::Head { scan_from: 0 };
                            match parse_head(head_bytes) {
                                Err(reason) => {
                                    st.buf.clear();
                                    taint_locked(&mut st, reason);
                                    return;
                                }
                                Ok(parsed) => {
                                    if st.queue.len() >= MAX_HEAD_QUEUE {
                                        st.buf.clear();
                                        taint_locked(&mut st, RawHeadFallback::QueueFull);
                                        return;
                                    }
                                    let taint_reason = parsed.taint;
                                    let framing = parsed.head.meta.framing;
                                    st.queue.push_back(parsed.head);
                                    if let Some(reason) = taint_reason {
                                        // 规格 §1.2：upgrade/HTTP1.0/CONNECT 当前头入队后
                                        // taint——当前请求仍可用该头，后续请求不再捕获。
                                        st.buf.clear();
                                        taint_locked(&mut st, reason);
                                        return;
                                    }
                                    match framing {
                                        BodyFraming::ContentLength(n) => {
                                            st.phase = Phase::Body { remaining: n };
                                        }
                                        BodyFraming::Chunked => {
                                            // 2026-12-16 用户令（m03973）：chunked body 按
                                            // chunk-size/trailers 边界重同步，后续请求继续捕获。
                                            st.chunk_trailer_bytes = 0;
                                            st.phase = Phase::Chunked {
                                                state: ChunkState::Size,
                                            };
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 循环正常结束：只剩未消费完的尾部（残缺头行/残缺 chunk 行/残缺 CRLF）；Body 与
        // Chunked-Data 阶段不缓冲 body 字节。
        st.buf.clear();
        if matches!(st.phase, Phase::Head { .. } | Phase::Chunked { .. }) {
            if pos < pending.len() {
                st.buf = pending[pos..].to_vec();
            }
        }
    }

    /// 按请求顺序取走下一个原始头（FIFO）；无头/已 poison 返回 None。
    pub fn take_head(&self) -> Option<RawHead> {
        match self.state.lock() {
            Ok(mut st) => st.queue.pop_front(),
            Err(poisoned) => {
                // 防御: 锁 poison 后不再返回队列内容（状态可能半更新），按规格回退重建。
                // 依据: 测试临时/11183_probe/sa_fidelity/raw_passthrough/raw_head_spec.md:70
                // 移除: 捕获状态无锁化或 poison 后状态仍可证明一致之后。
                let mut st = poisoned.into_inner();
                st.queue.clear();
                if st.tainted.is_none() {
                    st.tainted = Some(RawHeadFallback::Poison);
                }
                None
            }
        }
    }

    /// 标记当前连接不再捕获（显式回退；原因只记第一次；写侧/业务层也可主动调用）。
    pub fn taint(&self, reason: RawHeadFallback) {
        match self.state.lock() {
            Ok(mut st) => taint_locked(&mut st, reason),
            Err(poisoned) => {
                // 防御: poison 后仍要能记录"该连接已失效"，不得 panic。
                // 依据: 测试临时/11183_probe/sa_fidelity/raw_passthrough/raw_head_spec.md:70
                // 移除: 锁 poison 不可能发生之后。
                let mut st = poisoned.into_inner();
                if st.tainted.is_none() {
                    st.tainted = Some(RawHeadFallback::Poison);
                }
            }
        }
    }

    /// 当前连接是否已 taint（含锁 poison）。
    pub fn is_tainted(&self) -> bool {
        match self.state.lock() {
            Ok(st) => st.tainted.is_some(),
            Err(_) => true,
        }
    }

    /// 当前连接 taint 的原因（未 taint 返回 None；锁 poison 返回 Some(Poison)）。
    pub fn taint_reason(&self) -> Option<RawHeadFallback> {
        match self.state.lock() {
            Ok(st) => st.tainted,
            Err(_) => Some(RawHeadFallback::Poison),
        }
    }

    /// 仅测试用：在持锁时 panic，把内部锁打成 poison，验证 poison 路径不 panic。
    #[cfg(test)]
    fn poison_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.state.lock().expect("测试锁不应已 poison");
            panic!("remember to poison RawHeadCapture for test");
        }));
    }
}

fn taint_locked(st: &mut CaptureState, reason: RawHeadFallback) {
    if st.tainted.is_none() {
        st.tainted = Some(reason);
        zlog_warn!("event=raw_head_tainted reason={}", reason.as_str());
    }
}

struct ParsedHead {
    head: RawHead,
    /// 当前头可入队但本条连接后续不再捕获的原因（如 chunked/upgrade/HTTP1.0/CONNECT）。
    taint: Option<RawHeadFallback>,
}

/// 解析一个完整头（`head` 以 CRLFCRLF 结尾，长度 ≤ `MAX_HEAD_BYTES`）。
///
/// 返回 `Err(reason)` 表示当前头不可用（不入队，直接 taint）：obs-fold / 请求行或头行
/// 语法错误 / Content-Length 非法。`Ok(parsed)` 时当前头总会入队，`parsed.taint` 非空
/// 表示入队后停止后续捕获。
fn parse_head(head: &[u8]) -> Result<ParsedHead, RawHeadFallback> {
    if head.len() < 4 || !head.ends_with(b"\r\n\r\n") {
        return Err(RawHeadFallback::HeadParse);
    }
    let block = &head[..head.len() - 4];
    // 按 CRLF 切行；容忍最后一行无 CRLF 的块（正常头块末尾 CRLF 已随 CRLFCRLF 去掉）。
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    loop {
        if start >= block.len() {
            break;
        }
        match block[start..].windows(2).position(|w| w == b"\r\n") {
            Some(rel) => {
                lines.push(&block[start..start + rel]);
                start += rel + 2;
            }
            None => {
                lines.push(&block[start..]);
                break;
            }
        }
    }
    if lines.is_empty() {
        return Err(RawHeadFallback::HeadParse);
    }

    // 请求行：`METHOD SP target SP HTTP/x.y`（严格两个空格分隔，不多不少）。
    let rl = lines[0];
    let sp1 = rl
        .iter()
        .position(|&b| b == b' ')
        .ok_or(RawHeadFallback::HeadParse)?;
    let rest = &rl[sp1 + 1..];
    let sp2 = rest
        .iter()
        .position(|&b| b == b' ')
        .ok_or(RawHeadFallback::HeadParse)?;
    let method = &rl[..sp1];
    let target = &rest[..sp2];
    let version = &rest[sp2 + 1..];
    if method.is_empty() || target.is_empty() || version.is_empty() {
        return Err(RawHeadFallback::HeadParse);
    }
    if !version.starts_with(b"HTTP/") {
        return Err(RawHeadFallback::HeadParse);
    }

    let mut host_count: u8 = 0;
    let mut connection_tokens: Vec<String> = Vec::new();
    let mut has_te = false;
    let mut te_tokens: Vec<String> = Vec::new();
    let mut has_trailer_hdr = false;
    let mut has_upgrade_hdr = false;
    let mut has_expect = false;
    let mut content_length: Option<u64> = None;

    for &line in &lines[1..] {
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            // obs-fold（已废弃的折行语法）：不猜续行归属，当前头拒绝并停止捕获。
            return Err(RawHeadFallback::ObsFold);
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(RawHeadFallback::HeadParse)?;
        let name = &line[..colon];
        if name.is_empty() || name.iter().any(|&b| b == b' ' || b == b'\t') {
            return Err(RawHeadFallback::HeadParse);
        }
        let name_lower = name.to_ascii_lowercase();
        let value = &line[colon + 1..];
        match name_lower.as_slice() {
            b"host" => host_count = host_count.saturating_add(1),
            b"connection" => {
                for token in value.split(|&b| b == b',') {
                    let token = String::from_utf8_lossy(token).trim().to_ascii_lowercase();
                    if !token.is_empty() {
                        connection_tokens.push(token);
                    }
                }
            }
            b"transfer-encoding" => {
                has_te = true;
                for token in value.split(|&b| b == b',') {
                    let token = String::from_utf8_lossy(token)
                        .trim()
                        .to_ascii_lowercase();
                    if !token.is_empty() {
                        te_tokens.push(token);
                    }
                }
            }
            b"content-length" => {
                let trimmed = trim_ascii(value);
                let parsed = std::str::from_utf8(trimmed)
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or(RawHeadFallback::HeadParse)?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(RawHeadFallback::HeadParse);
                    }
                } else {
                    content_length = Some(parsed);
                }
            }
            b"trailer" => has_trailer_hdr = true,
            b"upgrade" => has_upgrade_hdr = true,
            b"expect" => has_expect = true,
            _ => {}
        }
    }

    let has_upgrade = has_upgrade_hdr || connection_tokens.iter().any(|t| t == "upgrade");
    // 2026-12-16 用户令（m03973 没有死参数）：只有 `Transfer-Encoding` 的最后一个编码是
    // `chunked` 时才能按 chunk 边界重同步；其它 TE（如 gzip）不猜边界，保留旧的回退。
    let te_chunked = te_tokens.last().is_some_and(|t| t == "chunked");
    let framing = if te_chunked {
        BodyFraming::Chunked
    } else if has_te {
        BodyFraming::UntilClose
    } else if let Some(n) = content_length {
        BodyFraming::ContentLength(n)
    } else {
        BodyFraming::None
    };

    // 入队后停止捕获的原因（按严重度取一个，只用于日志/回退判读）：
    // CONNECT 方法本身无 body 语义；非 HTTP/1.1 版本（HTTP/1.0/2.0）不按 h1 原样重发；
    // 非 chunked 的 Transfer-Encoding/Trailer 不猜 body 边界；Upgrade 走独立升级路径。
    // 2026-12-16 用户令（m03973）：chunked body 已可重同步、absolute-form 写侧已支持 → 不再 taint。
    let taint = if method.eq_ignore_ascii_case(b"CONNECT") {
        Some(RawHeadFallback::Connect)
    } else if version != b"HTTP/1.1" {
        Some(RawHeadFallback::Http10)
    } else if has_te && !te_chunked {
        Some(RawHeadFallback::ChunkedBody)
    } else if has_trailer_hdr && !te_chunked {
        Some(RawHeadFallback::Trailers)
    } else if has_upgrade {
        Some(RawHeadFallback::Upgrade)
    } else {
        None
    };

    let meta = RawHeadMeta {
        request_line: Bytes::copy_from_slice(rl),
        method: Bytes::copy_from_slice(method),
        target: Bytes::copy_from_slice(target),
        version: Bytes::copy_from_slice(version),
        header_block_len: head.len() as u32,
        framing,
        connection_tokens,
        has_upgrade,
        has_expect,
        host_count,
    };
    Ok(ParsedHead {
        head: RawHead {
            bytes: Bytes::copy_from_slice(head),
            meta,
        },
        taint,
    })
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while let Some((first, rest)) = value.split_first() {
        if first.is_ascii_whitespace() {
            value = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = value.split_last() {
        if last.is_ascii_whitespace() {
            value = rest;
        } else {
            break;
        }
    }
    value
}

/// 解析 chunk-size 行：`<hex>[;ext]`（扩展忽略）；空/非法/溢出返回 None。
fn parse_chunk_size(line: &[u8]) -> Option<u64> {
    let size_part = line
        .split(|&b| b == b';')
        .next()
        .unwrap_or(line);
    let size_part = trim_ascii(size_part);
    if size_part.is_empty() || size_part.len() > 16 {
        return None;
    }
    let mut value: u64 = 0;
    for &b in size_part {
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => (b - b'a' + 10) as u64,
            b'A'..=b'F' => (b - b'A' + 10) as u64,
            _ => return None,
        };
        value = value.checked_mul(16)?.checked_add(digit)?;
    }
    Some(value)
}

// ===========================================================================
// 2026-12-15 用户令（S-B1.1 写侧原样发送）：把入站 h1 原始头按原字节重放到出站 h1 连接。
//
// 目标（需求契约「尽量原编码转发、按原格式各个细节转发」）：出站请求行与头行保持入站原顺序、
// 原大小写、原重复行、原 OWS；只删真正的连接级头（见 [`plan_raw_rewrite`] 注释）。
// 用法：新建出站 h1 连接时 [`RawHeadRewriteIo`] 丢掉 hyper 自己序列化的请求头、换成 `plan`
// 字节（请求体仍由 hyper 按分帧规则流式写出）；复用连接（池命中）没有"新连接首请求"可换头，
// 由 `server.rs` 的 A2/A3 重建 + HeaderCaseMap 扩展等价实现——因此只有
// [`raw_requires_passthrough`] 为真的原始头才跳过池复用强制新建连接。
// ===========================================================================

/// 从原始入站头生成出站 h1 头字节（写侧原样重放计划）。
///
/// 语义（对齐"源站应看到什么 = 客户端直连时看到什么"；2026-12-16 用户令 m03973：没有死参数，
/// 极尽可能使用原请求细节，只有确实必须改写时才动）：
/// - 请求行：非转发（直连源站）目标未被过滤器改写时逐字节保留入站原行（含 `/a/../b`、
///   反斜杠、原始 UTF-8、`*`）；过滤器改写了 URL（同 authority 的 path/query 变化）时**只**
///   重写请求行到当前目标，头行仍按原字节重放。转发（明文经上游）原 absolute-form 目标的
///   规范化 URL 与当前目标等价时保留原行（含 host 大小写/显式 `:80`/dot-segments）；仅
///   path/query 变化时只重写请求行；scheme/host/port 变化时返回 None（回退重建改 Host）。
/// - 头行：按原字节、原顺序、原大小写、原 OWS、原重复行输出；去掉真正的连接级头
///   `Keep-Alive`/`Proxy-Connection`/`Proxy-Authenticate`/`Proxy-Authorization`/`Upgrade`；
///   `Connection` 行原样保留（含 Connection 里列出的自定义头，如 `X-Remove-Me`——直连基线
///   里源站就是收到它们的，删掉会与直连不一致）；入站没写 `Connection` 就不替它补/改
///   （HTTP/1.1 默认持久连接；连接用后即关由出站端负责，`force_close` 不再改动头行）；
///   `TE` 仅当值就是 `trailers` 时保留；`Transfer-Encoding`（最后编码须为 chunked）与
///   `Trailer` 原样保留（分帧与 trailers 声明，hyper 依赖出站请求上的 `Trailer` 头才会编码
///   trailers）。
/// - 转发时：入站 `Proxy-Authorization`（给 Zen 的凭据）不转发，末尾追加上游自己的
///   `Proxy-Authorization`（若有）。
///
/// 返回 None 表示不满足原样重放前提（非 HTTP/1.1、Upgrade/Connect 升级、Host 缺失或重复、
/// 转发时 scheme/host/port 被改、非 chunked Transfer-Encoding 等），调用方回退到 A2/A3 重建。
pub fn plan_raw_rewrite(
    raw: &RawHead,
    forwarding: bool,
    upstream_proxy_auth: Option<&str>,
    force_close: bool,
    expected_target: &str,
) -> Option<Vec<u8>> {
    plan_raw_rewrite_with_delta(
        raw,
        forwarding,
        upstream_proxy_auth,
        force_close,
        expected_target,
        None,
    )
}

/// 同 [`plan_raw_rewrite`]，并应用过滤器请求头差分（`classify_filter_change` 的 Supported 结果）：
/// 删除 `delta.removed` 列出的头行、把单一 Cookie 行的值替换为 `delta.cookie`。
pub fn plan_raw_rewrite_with_delta(
    raw: &RawHead,
    forwarding: bool,
    upstream_proxy_auth: Option<&str>,
    force_close: bool,
    expected_target: &str,
    delta: Option<&FilterHeaderDelta>,
) -> Option<Vec<u8>> {
    if raw.meta.version.as_ref() != b"HTTP/1.1" {
        return None;
    }
    if raw
        .meta
        .connection_tokens
        .iter()
        .any(|t| t == "upgrade" || t == "connect")
    {
        return None;
    }
    let block = raw.bytes.strip_suffix(&b"\r\n\r\n"[..])?;
    let lines = split_head_lines(block);
    if lines.is_empty() {
        return None;
    }
    let raw_target = &raw.meta.target;
    let is_absolute = raw_target.starts_with(b"http://") || raw_target.starts_with(b"https://");
    let exact_line = raw_target.as_ref() == expected_target.as_bytes();
    let request_line: Vec<u8> = if forwarding {
        if is_absolute {
            let raw_url = std::str::from_utf8(raw_target)
                .ok()
                .and_then(|s| Url::parse(s).ok());
            let expected_url = Url::parse(expected_target).ok();
            match (raw_url, expected_url) {
                (Some(raw_url), Some(expected_url)) if !has_userinfo(&raw_url) => {
                    if raw_url == expected_url {
                        // 规范化等价（host 大小写/显式 :80/dot-segments 等）：原行逐字节保留。
                        lines[0].to_vec()
                    } else if same_origin(&raw_url, &expected_url) {
                        // 仅 path/query 被改写：只重写请求行，头行原样（Host 未变）。
                        rewrite_request_line(&raw.meta.method, expected_target)?
                    } else {
                        // scheme/host/port 被改写：Host 头必须跟着变 → 回退重建。
                        return None;
                    }
                }
                _ => return None,
            }
        } else {
            rewrite_request_line(&raw.meta.method, expected_target)?
        }
    } else if is_absolute {
        // 2026-12-16 用户令（m03973 没有死参数）：明文代理入站是 absolute-form，源站要
        // origin-form；目标被过滤器改写也只重写请求行，头行仍按原字节重放。
        rewrite_request_line(&raw.meta.method, expected_target)?
    } else if exact_line {
        lines[0].to_vec()
    } else {
        // 2026-12-16 用户令（m03973）：过滤器改写 URL（同 authority）→ 只重写请求行，头行原样；
        // 不再整段回退重建丢掉原顺序/大小写/OWS/重复行。
        rewrite_request_line(&raw.meta.method, expected_target)?
    };

    let removed: &[String] = delta.map(|d| d.removed.as_slice()).unwrap_or(&[]);
    let cookie_delta: Option<&[u8]> = delta.and_then(|d| d.cookie.as_deref());
    if removed.iter().any(|n| n == "host") {
        return None;
    }
    let mut out = Vec::with_capacity(raw.bytes.len() + 32);
    out.extend_from_slice(&request_line);
    out.extend_from_slice(b"\r\n");
    let mut host_count = 0usize;
    let mut conn_seen = false;
    let mut cookie_seen = false;
    for line in &lines[1..] {
        let colon = line.iter().position(|&b| b == b':')?;
        let name = trim_ascii(&line[..colon]);
        if name.is_empty() {
            return None;
        }
        let lower = name.to_ascii_lowercase();
        if removed.iter().any(|n| n.as_bytes() == lower.as_slice()) {
            continue;
        }
        match lower.as_slice() {
            b"host" => {
                host_count += 1;
                if host_count > 1 {
                    return None;
                }
                out.extend_from_slice(line);
                out.extend_from_slice(b"\r\n");
            }
            b"connection" => {
                if conn_seen {
                    return None;
                }
                conn_seen = true;
                // 2026-12-16 用户令（m03973 没有死参数）：入站 Connection 行原样保留——不再因
                // 池关闭改写/补写 close（那会改掉原请求细节；用后即关由客户端侧负责）。
                out.extend_from_slice(line);
                out.extend_from_slice(b"\r\n");
            }
            b"cookie" if cookie_delta.is_some() => {
                if !cookie_seen {
                    cookie_seen = true;
                    out.extend_from_slice(&line[..=colon]);
                    out.push(b' ');
                    out.extend_from_slice(cookie_delta?);
                    out.extend_from_slice(b"\r\n");
                }
            }
            b"keep-alive" | b"proxy-connection" | b"proxy-authenticate" | b"proxy-authorization"
            | b"upgrade" => {}
            b"te" => {
                if trim_ascii(&line[colon + 1..]).eq_ignore_ascii_case(b"trailers") {
                    out.extend_from_slice(line);
                    out.extend_from_slice(b"\r\n");
                }
            }
            b"transfer-encoding" => {
                // 2026-12-16 用户令（m03973）：只重放 chunked 分帧（与捕获重同步/出站 hyper 分帧
                // 一致）；其它编码不重放原行，回退重建。
                let value = trim_ascii(&line[colon + 1..]);
                let last_token = value
                    .split(|&b| b == b',')
                    .next_back()
                    .map(trim_ascii)
                    .unwrap_or(value);
                if !last_token.eq_ignore_ascii_case(b"chunked") {
                    return None;
                }
                out.extend_from_slice(line);
                out.extend_from_slice(b"\r\n");
            }
            _ => {
                out.extend_from_slice(line);
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    if host_count == 0 {
        return None;
    }
    if cookie_delta.is_some() && !cookie_seen {
        return None;
    }
    // 2026-12-16 用户令（m03973 没有死参数）：`force_close` 不再补 `Connection: close`；
    // 转发时入站没写 Connection 也不补 `keep-alive`（原请求没有的细节不添加）。参数保留只作
    // 调用方语义占位，不影响头行。
    let _ = force_close;
    let _ = conn_seen;
    if forwarding {
        if let Some(auth) = upstream_proxy_auth {
            if auth.bytes().any(|b| b == b'\r' || b == b'\n') {
                return None;
            }
            out.extend_from_slice(b"Proxy-Authorization: ");
            out.extend_from_slice(auth.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    Some(out)
}

/// 请求行重写：`METHOD SP expected_target SP HTTP/1.1`；目标含空白/CR/LF 时返回 None。
fn rewrite_request_line(method: &[u8], expected_target: &str) -> Option<Vec<u8>> {
    if expected_target
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b' ')
    {
        return None;
    }
    let mut line = Vec::with_capacity(method.len() + expected_target.len() + 12);
    line.extend_from_slice(method);
    line.push(b' ');
    line.extend_from_slice(expected_target.as_bytes());
    line.extend_from_slice(b" HTTP/1.1");
    Some(line)
}

/// 两个 URL 是否同 scheme/host/port（仅 path/query 可不同）。
fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// URL 是否带 userinfo（`user:pass@`）；带 userinfo 的 absolute-form 不原样重放（防外泄）。
fn has_userinfo(u: &Url) -> bool {
    !u.username().is_empty() || u.password().is_some()
}

/// 原始请求头的头名顺序（小写、按原始行序，含 Host/Connection/自定义头）；解析失败返回 None。
///
/// 2026-12-16 用户令（m02490 动态化收尾）：重建路径（池复用第 2+ 请求、过滤器改动后回退等）
/// 用它在没有原字节可换的情况下把 Host/Connection 及其余头放回入站原来的位置。
pub fn raw_header_name_order(raw: &RawHead) -> Option<Vec<String>> {
    let block = raw.bytes.strip_suffix(&b"\r\n\r\n"[..])?;
    let lines = split_head_lines(block);
    if lines.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(lines.len().saturating_sub(1));
    for line in &lines[1..] {
        let colon = line.iter().position(|&b| b == b':')?;
        let name = trim_ascii(&line[..colon]);
        if name.is_empty() {
            return None;
        }
        out.push(String::from_utf8_lossy(&name.to_ascii_lowercase()).into_owned());
    }
    Some(out)
}

/// 该原始头是否必须走"原样重放"（A2/A3 重建无法等价表达，需跳过出站连接池复用、强制新建）：
/// 重复头名（含交错）、非规范 OWS/空值、`Connection` 值不是纯 keep-alive/close（含自定义
/// 令牌或带 TE）、或带 `TE`/`Trailer`/`Transfer-Encoding`/`Upgrade` 等需按原位置保留的头。
/// 简单规范头（Chrome/普通浏览器常见形态）返回 false：可继续复用出站连接池，由
/// A2/A3+HeaderCaseMap 等价重建。
pub fn raw_requires_passthrough(raw: &RawHead) -> bool {
    if raw.meta.version.as_ref() != b"HTTP/1.1" {
        return false;
    }
    let Some(block) = raw.bytes.strip_suffix(&b"\r\n\r\n"[..]) else {
        return true;
    };
    let lines = split_head_lines(block);
    if lines.is_empty() {
        return true;
    }
    let mut seen: Vec<Vec<u8>> = Vec::new();
    for line in &lines[1..] {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return true;
        };
        let name = trim_ascii(&line[..colon]);
        if name.is_empty() || name.len() != colon {
            return true;
        }
        let lower = name.to_ascii_lowercase();
        if seen.iter().any(|s| *s == lower) {
            return true;
        }
        seen.push(lower.clone());
        // 规范形态：冒号后恰一个空格，值非空、首尾无空白、第二个字节不是空白。
        let value = &line[colon + 1..];
        if value.len() < 2
            || value[0] != b' '
            || value[1] == b' '
            || value[1] == b'\t'
            || value.ends_with(b" ")
            || value.ends_with(b"\t")
        {
            return true;
        }
        match lower.as_slice() {
            b"connection" => {
                let v = trim_ascii(value);
                if !v.eq_ignore_ascii_case(b"keep-alive") && !v.eq_ignore_ascii_case(b"close") {
                    return true;
                }
            }
            b"te" | b"trailer" | b"transfer-encoding" | b"upgrade" => return true,
            _ => {}
        }
    }
    false
}

/// 在出站 h1 连接上把 hyper 序列化出的首个请求头替换为 `plan` 字节，之后字节透传。
///
/// `plan=None` 时完全直通（调用方没有可重放的原始头）。替换只发生在连接上**第一个**请求：
/// hyper 先把它的请求头写进来，这里丢弃并换成原始头字节；请求体与后续复用请求原样透传。
pub struct RawHeadRewriteIo<T> {
    inner: T,
    plan: Option<Vec<u8>>,
    /// 首请求头是否已处理完（`plan=None` 时初始化即为 true）。
    head_seen: bool,
    /// 首请求头已收但还没等到 CRLFCRLF 的 hyper 序列化字节。
    hyper_head: Vec<u8>,
    /// 待写给底层的字节（plan/leftover/透传体），`off` 是已写偏移。
    out: Vec<u8>,
    off: usize,
}

impl<T> RawHeadRewriteIo<T> {
    pub fn new(inner: T, plan: Option<Vec<u8>>) -> Self {
        let head_seen = plan.is_none();
        Self {
            inner,
            plan,
            head_seen,
            hyper_head: Vec::new(),
            out: Vec::new(),
            off: 0,
        }
    }

    /// 把 `out[off..]` 尽量写到底层；部分写入时保留进度，下次从 `off` 继续。
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>>
    where
        T: AsyncWrite + Unpin,
    {
        while self.off < self.out.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out[self.off..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "RawHeadRewriteIo: 底层连接写入返回 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.off += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.out.clear();
        self.off = 0;
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for RawHeadRewriteIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        // 无重放计划（h2 入站 / 捕获已 taint 等）：完全直通，不经过中间缓冲。
        if this.plan.is_none() {
            return Pin::new(&mut this.inner).poll_write(cx, input);
        }
        if !this.head_seen {
            // 首请求头：先把 hyper 自己的头字节攒到 CRLFCRLF，再整体换成 plan（丢弃 hyper 头）。
            this.hyper_head.extend_from_slice(input);
            if let Some(pos) = find_sub(&this.hyper_head, b"\r\n\r\n") {
                let head_end = pos + 4;
                let leftover = this.hyper_head[head_end..].to_vec();
                this.hyper_head.clear();
                this.head_seen = true;
                let plan = this.plan.take().unwrap_or_default();
                this.out.extend_from_slice(&plan);
                this.out.extend_from_slice(&leftover);
            }
            match this.poll_drain(cx) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                _ => return Poll::Ready(Ok(input.len())),
            }
        }
        // 头已处理：先把上次没写完的缓冲排空；排不空就不消费本次输入（返回 Pending），
        // 让 hyper 等可写事件后再来——避免请求体在缓冲里无限堆积（3MB 流式上传场景）。
        if this.off < this.out.len() {
            match this.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        this.out.extend_from_slice(input);
        match this.poll_drain(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            _ => Poll::Ready(Ok(input.len())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.plan.is_none() {
            return Pin::new(&mut this.inner).poll_flush(cx);
        }
        match this.poll_drain(cx) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.plan.is_none() {
            return Pin::new(&mut this.inner).poll_shutdown(cx);
        }
        match this.poll_drain(cx) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
            Poll::Pending => return Poll::Pending,
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for RawHeadRewriteIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 把去掉结尾 CRLFCRLF 的头块按行切开（每行不含结尾 CR）。
fn split_head_lines(block: &[u8]) -> Vec<&[u8]> {
    block
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(&b"\r"[..]).unwrap_or(line))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::{HeaderName, HeaderValue};

    const C0: &[u8] = b"GET /c0 HTTP/1.1\r\nHost: example.test\r\nX-Dup: one\r\nx-dup: two\r\nConnection: keep-alive\r\n\r\n";
    const C1: &[u8] = b"POST /c1 HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello";
    const C5: &[u8] = b"GET /c5 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\nX-Mixed-Case: AbC\r\n\r\n";

    fn feed_all(capture: &RawHeadCapture, bytes: &[u8]) {
        capture.feed(bytes);
    }

    #[test]
    fn capture_fragmented_single_head() {
        let capture = RawHeadCapture::new();
        let mut idx = 0usize;
        for chunk in [1usize, 3, 7] {
            let end = (idx + chunk).min(C0.len());
            capture.feed(&C0[idx..end]);
            idx = end;
            // 头未完整前不能取出。
            assert!(capture.take_head().is_none());
        }
        capture.feed(&C0[idx..]);
        assert!(!capture.is_tainted());
        let head = capture.take_head().expect("应捕获到完整头");
        assert_eq!(&head.bytes[..], C0);
        assert_eq!(&head.meta.request_line[..], b"GET /c0 HTTP/1.1");
        assert_eq!(&head.meta.method[..], b"GET");
        assert_eq!(&head.meta.target[..], b"/c0");
        assert_eq!(&head.meta.version[..], b"HTTP/1.1");
        assert_eq!(head.meta.header_block_len as usize, C0.len());
        assert_eq!(head.meta.framing, BodyFraming::None);
        assert_eq!(head.meta.connection_tokens, vec!["keep-alive".to_string()]);
        assert_eq!(head.meta.host_count, 1);
        assert!(!head.meta.has_upgrade);
        assert!(!head.meta.has_expect);
        assert!(capture.take_head().is_none());
    }

    #[test]
    fn capture_duplicates_case_cookie_empty() {
        // 重复头大小写混用、两条 Cookie、空值头、三重复头、close+重复头：全部逐字节保留。
        let cases: Vec<&[u8]> = vec![
            C0,
            C5,
            b"GET /c6 HTTP/1.1\r\nHost: example.test\r\nCookie: a=1\r\nCookie: b=2\r\nX-Empty:\r\n\r\n",
            b"GET /c8 HTTP/1.1\r\nHost: example.test\r\nX-Tri: 1\r\nX-Tri: 2\r\nX-Tri: 3\r\n\r\n",
        ];
        for raw in cases {
            let capture = RawHeadCapture::new();
            feed_all(&capture, raw);
            let head = capture.take_head().expect("应捕获到完整头");
            assert_eq!(&head.bytes[..], raw, "原始头字节必须逐字节一致");
            assert_eq!(head.meta.host_count, 1);
            assert_eq!(head.meta.framing, BodyFraming::None);
            assert!(capture.take_head().is_none());
            assert!(!capture.is_tainted());
        }
        // close 的 connection token。
        let capture = RawHeadCapture::new();
        feed_all(&capture, C5);
        let head = capture.take_head().unwrap();
        assert_eq!(head.meta.connection_tokens, vec!["close".to_string()]);
        assert_eq!(&head.meta.target[..], b"/c5");
    }

    #[test]
    fn capture_cl_body_skip_next_head() {
        // POST CL=5 + body "hello"，紧跟 GET 头（同一缓冲）。
        let mut wire = Vec::new();
        wire.extend_from_slice(C1);
        wire.extend_from_slice(
            b"GET /c2 HTTP/1.1\r\nHost: example.test\r\nX-Second: yes\r\n\r\n",
        );
        let capture = RawHeadCapture::new();
        feed_all(&capture, &wire);
        let first = capture.take_head().expect("第一个头");
        assert_eq!(&first.meta.target[..], b"/c1");
        assert_eq!(first.meta.framing, BodyFraming::ContentLength(5));
        assert_eq!(first.meta.header_block_len as usize, C1.len() - 5);
        let second = capture.take_head().expect("body 跳过后第二个头");
        assert_eq!(&second.meta.target[..], b"/c2");
        assert_eq!(&second.meta.method[..], b"GET");
        assert!(capture.take_head().is_none());
        assert!(!capture.is_tainted());

        // 分片喂：body 与下一个头跨 feed 边界。
        let capture = RawHeadCapture::new();
        for chunk in wire.chunks(7) {
            capture.feed(chunk);
        }
        assert_eq!(&capture.take_head().unwrap().meta.target[..], b"/c1");
        assert_eq!(&capture.take_head().unwrap().meta.target[..], b"/c2");
        assert!(capture.take_head().is_none());
    }

    #[test]
    fn capture_zero_cl_continues_to_next_head() {
        let mut wire = Vec::new();
        wire.extend_from_slice(
            b"POST /z0 HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n",
        );
        wire.extend_from_slice(b"GET /z1 HTTP/1.1\r\nHost: example.test\r\n\r\n");
        let capture = RawHeadCapture::new();
        feed_all(&capture, &wire);
        let first = capture.take_head().unwrap();
        assert_eq!(first.meta.framing, BodyFraming::ContentLength(0));
        let second = capture.take_head().unwrap();
        assert_eq!(&second.meta.target[..], b"/z1");
    }

    #[test]
    fn capture_chunked_body_resyncs_and_captures_following_requests() {
        // 2026-12-16 用户令（m03973 没有死参数）：chunked 请求不再整条连接 taint——按 chunk
        // 边界重同步后，body 里的 CRLFCRLF 不会误当头，后续请求照常捕获。
        let mut wire = Vec::new();
        wire.extend_from_slice(
            b"POST /chunk HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        // 数据 "he\r\n\r\nllo"（9 字节）里故意放 CRLFCRLF：若不再同步会被当成新头起点。
        wire.extend_from_slice(b"9\r\nhe\r\n\r\nllo\r\n0\r\n\r\n");
        wire.extend_from_slice(b"GET /after HTTP/1.1\r\nHost: example.test\r\n\r\n");
        let capture = RawHeadCapture::new();
        feed_all(&capture, &wire);
        assert!(
            !capture.is_tainted(),
            "合法 chunked 不应 taint: {:?}",
            capture.taint_reason()
        );
        let head = capture.take_head().expect("chunked 头入队");
        assert_eq!(&head.meta.target[..], b"/chunk");
        assert_eq!(head.meta.framing, BodyFraming::Chunked);
        let second = capture.take_head().expect("chunked 之后的 GET 应被捕获");
        assert_eq!(&second.meta.target[..], b"/after");
        assert!(capture.take_head().is_none());

        // 逐字节喂（最坏分片）：chunk-size/数据/CRLF/trailers 跨片仍能重同步。
        let capture = RawHeadCapture::new();
        let mut wire2 = Vec::new();
        wire2.extend_from_slice(
            b"POST /c2 HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n",
        );
        wire2.extend_from_slice(b"3;ext=1\r\nabc\r\nA\r\n0123456789\r\n0\r\nX-Sum: 42\r\n\r\n");
        wire2.extend_from_slice(b"GET /after2 HTTP/1.1\r\nHost: example.test\r\n\r\n");
        for b in &wire2 {
            capture.feed(std::slice::from_ref(b));
        }
        assert!(
            !capture.is_tainted(),
            "分片合法 chunked 不应 taint: {:?}",
            capture.taint_reason()
        );
        assert_eq!(&capture.take_head().unwrap().meta.target[..], b"/c2");
        assert_eq!(&capture.take_head().unwrap().meta.target[..], b"/after2");
        assert!(capture.take_head().is_none());
    }

    #[test]
    fn capture_malformed_or_non_chunked_te_still_taints() {
        // 畸形 chunked（size=5 但数据后不是 CRLF）：不猜边界，taint(chunked_body)。
        let mut wire = Vec::new();
        wire.extend_from_slice(
            b"POST /bad HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        wire.extend_from_slice(b"5\r\nhe\r\n\r\nllo\r\n0\r\n\r\n");
        wire.extend_from_slice(b"GET /after HTTP/1.1\r\nHost: example.test\r\n\r\n");
        let capture = RawHeadCapture::new();
        feed_all(&capture, &wire);
        assert!(capture.is_tainted());
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::ChunkedBody));
        let head = capture.take_head().expect("当前 chunked 头仍可取出");
        assert_eq!(&head.meta.target[..], b"/bad");
        assert!(capture.take_head().is_none(), "taint 后不得再形成头");

        // 非 chunked 的 Transfer-Encoding（如 gzip）：不猜边界，taint。
        let capture = RawHeadCapture::new();
        feed_all(
            &capture,
            b"POST /gz HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: gzip\r\n\r\nxx",
        );
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::ChunkedBody));
        assert!(capture.take_head().is_some());
        assert!(capture.take_head().is_none());
        // 复合 TE 以 chunked 结尾：仍可按 chunk 边界重同步。
        let capture = RawHeadCapture::new();
        feed_all(
            &capture,
            b"POST /gzc HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
        );
        assert!(!capture.is_tainted(), "以 chunked 结尾的 TE 应重同步");
        assert!(capture.take_head().is_some());
    }

    #[test]
    fn capture_malformed_chunked_resynchronises_no_stop() {
        // 再补一条：合法 chunked 之后同连接第 2 个请求仍是普通 GET（无 body）→ 正常捕获。
        let capture = RawHeadCapture::new();
        feed_all(
            &capture,
            b"POST /ok HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /next HTTP/1.1\r\nHost: example.test\r\n\r\n",
        );
        assert!(!capture.is_tainted());
        assert_eq!(&capture.take_head().unwrap().meta.target[..], b"/ok");
        assert_eq!(&capture.take_head().unwrap().meta.target[..], b"/next");
        assert!(capture.take_head().is_none());
    }

    #[test]
    fn capture_bounds_64k_and_queue_8() {
        // (a) 单个 >64KiB 头：taint(head_too_large)，当前头不提供。
        let mut big = Vec::new();
        big.extend_from_slice(b"GET /big HTTP/1.1\r\nHost: example.test\r\nX-Big: ");
        big.extend(std::iter::repeat(b'a').take(70_000));
        big.extend_from_slice(b"\r\n\r\n");
        let capture = RawHeadCapture::new();
        feed_all(&capture, &big);
        assert!(capture.is_tainted());
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::HeadTooLarge));
        assert!(capture.take_head().is_none());

        // 恰好 64KiB 的头允许捕获。
        let prefix = b"GET /exact HTTP/1.1\r\nHost: example.test\r\nX-Big: ";
        let suffix = b"\r\n\r\n";
        let pad_len = MAX_HEAD_BYTES - prefix.len() - suffix.len();
        let mut exact = Vec::new();
        exact.extend_from_slice(prefix);
        exact.extend(std::iter::repeat(b'b').take(pad_len));
        exact.extend_from_slice(suffix);
        assert_eq!(exact.len(), MAX_HEAD_BYTES);
        let capture = RawHeadCapture::new();
        feed_all(&capture, &exact);
        assert!(!capture.is_tainted());
        let head = capture.take_head().expect("恰好 64KiB 的头应可捕获");
        assert_eq!(head.meta.header_block_len as usize, MAX_HEAD_BYTES);

        // (b) 9 个完整头连续 feed：队列最多 8 条，第 9 个触发 queue_full。
        let mut nine = Vec::new();
        for i in 0..9 {
            nine.extend_from_slice(
                format!("GET /q{i} HTTP/1.1\r\nHost: example.test\r\n\r\n").as_bytes(),
            );
        }
        let capture = RawHeadCapture::new();
        feed_all(&capture, &nine);
        assert!(capture.is_tainted());
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::QueueFull));
        for i in 0..8 {
            let head = capture.take_head().expect("队列内 8 条应可取");
            assert_eq!(
                String::from_utf8_lossy(&head.meta.target),
                format!("/q{i}")
            );
        }
        assert!(capture.take_head().is_none(), "第 9 个头不得入队");
    }

    #[test]
    fn capture_obs_fold_rejected() {
        let capture = RawHeadCapture::new();
        feed_all(
            &capture,
            b"GET /fold HTTP/1.1\r\nHost: example.test\r\nX-A: 1\r\n continued\r\n\r\n",
        );
        assert!(capture.is_tainted());
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::ObsFold));
        assert!(capture.take_head().is_none(), "obs-fold 当前头应拒绝");
        capture.feed(b"GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n");
        assert!(capture.take_head().is_none());
    }

    #[test]
    fn capture_upgrade_http10_connect_taint() {
        // Upgrade：当前头入队，taint(upgrade)。
        let capture = RawHeadCapture::new();
        feed_all(
            &capture,
            b"GET /ws HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        );
        let head = capture.take_head().expect("当前 Upgrade 头可取出");
        assert!(head.meta.has_upgrade);
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::Upgrade));
        assert!(capture.take_head().is_none());

        // HTTP/1.0：当前头入队，taint(http10)。
        let capture = RawHeadCapture::new();
        feed_all(&capture, b"GET /old HTTP/1.0\r\nHost: example.test\r\n\r\n");
        let head = capture.take_head().expect("当前 HTTP/1.0 头可取出");
        assert_eq!(&head.meta.version[..], b"HTTP/1.0");
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::Http10));
        assert!(capture.take_head().is_none());

        // CONNECT：当前头入队，taint(connect)。
        let capture = RawHeadCapture::new();
        feed_all(
            &capture,
            b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n",
        );
        let head = capture.take_head().expect("当前 CONNECT 头可取出");
        assert_eq!(&head.meta.method[..], b"CONNECT");
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::Connect));
        assert!(capture.take_head().is_none());
    }

    #[test]
    fn capture_trailers_still_taints_but_absolute_form_no_longer_does() {
        // Trailer 头（即使无 chunked）也回退。
        let capture = RawHeadCapture::new();
        feed_all(
            &capture,
            b"GET /t HTTP/1.1\r\nHost: example.test\r\nTrailer: X-Sum\r\n\r\n",
        );
        assert_eq!(capture.take_head().unwrap().meta.framing, BodyFraming::None);
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::Trailers));

        // 2026-12-16 用户令（m03973 没有死参数）：absolute-form 目标不再 taint，写侧支持
        // 改写请求行；同连接后续请求继续捕获。
        let capture = RawHeadCapture::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(
            b"GET http://example.test/abs HTTP/1.1\r\nHost: example.test\r\n\r\n",
        );
        wire.extend_from_slice(b"GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n");
        feed_all(&capture, &wire);
        assert!(
            !capture.is_tainted(),
            "absolute-form 不应 taint: {:?}",
            capture.taint_reason()
        );
        let head = capture.take_head().unwrap();
        assert_eq!(&head.meta.target[..], b"http://example.test/abs");
        let next = capture
            .take_head()
            .expect("absolute-form 之后的请求应继续捕获");
        assert_eq!(&next.meta.target[..], b"/next");
    }

    #[test]
    fn capture_malformed_head_taints_head_parse() {
        // 请求行缺版本段。
        let capture = RawHeadCapture::new();
        feed_all(&capture, b"GET /\r\nHost: example.test\r\n\r\n");
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::HeadParse));
        assert!(capture.take_head().is_none());

        // 非法 Content-Length。
        let capture = RawHeadCapture::new();
        feed_all(
            &capture,
            b"POST /bad HTTP/1.1\r\nHost: example.test\r\nContent-Length: abc\r\n\r\n",
        );
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::HeadParse));
        assert!(capture.take_head().is_none());

        // 两条 Content-Length 值不一致。
        let capture = RawHeadCapture::new();
        feed_all(
            &capture,
            b"POST /bad2 HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        );
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::HeadParse));
        assert!(capture.take_head().is_none());
    }

    #[test]
    fn capture_empty_and_partial_feeds_are_safe() {
        let capture = RawHeadCapture::new();
        capture.feed(b"");
        assert!(!capture.is_tainted());
        assert!(capture.take_head().is_none());
        capture.feed(b"GET /p HTTP/1.1\r\nHost: exam");
        assert!(capture.take_head().is_none());
        assert!(!capture.is_tainted());
        capture.feed(b"ple.test\r\n\r\n");
        let head = capture.take_head().expect("分片补齐后可取");
        assert_eq!(&head.bytes[..], b"GET /p HTTP/1.1\r\nHost: example.test\r\n\r\n");
        // 误入的非头垃圾（无 CRLFCRLF 且不带 Host）：解析失败只 taint，不 panic。
        let capture = RawHeadCapture::new();
        feed_all(&capture, b"\x16\x03\x01\x00\x05garbage\r\n\r\n");
        assert!(capture.is_tainted());
        assert!(capture.take_head().is_none());
    }

    #[test]
    fn capture_lock_poison_no_panic() {
        let capture = RawHeadCapture::new();
        capture.poison_for_test();
        assert!(capture.is_tainted());
        assert_eq!(capture.taint_reason(), Some(RawHeadFallback::Poison));
        // 后续 feed/take/taint 均不得 panic。
        capture.feed(C0);
        assert!(capture.take_head().is_none());
        capture.taint(RawHeadFallback::IoError);
        assert!(capture.is_tainted());
    }

    // ===== 2026-12-15 用户令（S-B1.1 写侧原样发送）：plan_raw_rewrite/raw_requires_passthrough 单测 =====

    fn parse_raw(bytes: &[u8]) -> RawHead {
        let mut capture = RawHeadCapture::new();
        capture.feed(bytes);
        capture.take_head().expect("应能捕获原始头")
    }

    #[test]
    fn plan_rewrite_keeps_raw_order_case_dup_ows_and_connection_tokens() {
        let raw = parse_raw(
            b"GET /a HTTP/1.1\r\nHost: example.test\r\nX-Dup: one\r\nX-Middle: between\r\nx-dup: two\r\nX-Empty:\r\nX-Padded:   padded value   \r\nConnection: keep-alive, X-Remove-Me\r\nX-Remove-Me: must-keep\r\nKeep-Alive: timeout=5\r\nTE: trailers\r\nUpgrade: h2c\r\n\r\n",
        );
        assert!(
            raw_requires_passthrough(&raw),
            "重复头/非规范 OWS/Connection 带自定义令牌必须走原样重放"
        );
        let plan = plan_raw_rewrite(&raw, false, None, false, "/a").expect("应生成计划");
        assert_eq!(
            &plan[..],
            &b"GET /a HTTP/1.1\r\nHost: example.test\r\nX-Dup: one\r\nX-Middle: between\r\nx-dup: two\r\nX-Empty:\r\nX-Padded:   padded value   \r\nConnection: keep-alive, X-Remove-Me\r\nX-Remove-Me: must-keep\r\nTE: trailers\r\n\r\n"[..],
            "原顺序/大小写/重复行/OWS 保留；Connection 行与列出的自定义头、TE: trailers 保留；Keep-Alive/Upgrade 去掉"
        );
    }

    #[test]
    fn plan_rewrite_simple_chrome_head_is_not_passthrough() {
        let raw = parse_raw(
            b"GET /a HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nUser-Agent: fidelity-harness\r\nAccept: */*\r\n\r\n",
        );
        assert!(
            !raw_requires_passthrough(&raw),
            "规范简单头应允许池复用（A2/A3+HeaderCaseMap 等价重建）"
        );
        let plan = plan_raw_rewrite(&raw, false, None, false, "/a").expect("应生成计划");
        assert_eq!(
            &plan[..],
            &b"GET /a HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nUser-Agent: fidelity-harness\r\nAccept: */*\r\n\r\n"[..]
        );
    }

    #[test]
    fn plan_rewrite_force_close_and_forward_auth() {
        let raw = parse_raw(b"GET /a HTTP/1.1\r\nHost: example.test\r\nUser-Agent: u\r\n\r\n");
        assert!(!raw_requires_passthrough(&raw), "无 Connection 的规范头不算特殊");
        // 2026-12-16 用户令（m03973 没有死参数）：池关闭不再补 Connection: close；入站没有就保持没有。
        let plan = plan_raw_rewrite(&raw, false, None, true, "/a").expect("计划");
        assert_eq!(
            &plan[..],
            &b"GET /a HTTP/1.1\r\nHost: example.test\r\nUser-Agent: u\r\n\r\n"[..]
        );
        // 入站带 Connection: keep-alive 且池关闭：原行原样保留，不改写成 close。
        let raw_ka = parse_raw(
            b"GET /a HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nUser-Agent: u\r\n\r\n",
        );
        let plan = plan_raw_rewrite(&raw_ka, false, None, true, "/a").expect("计划");
        assert_eq!(
            &plan[..],
            &b"GET /a HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nUser-Agent: u\r\n\r\n"[..]
        );
        // 转发：absolute-form 原样保留；入站 Proxy-Authorization 不转发，只追加上游自己的凭据。
        let raw_abs = parse_raw(
            b"GET http://example.test/case/h1_plain_forward?x=1 HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nUser-Agent: u\r\nProxy-Authorization: Basic zen\r\n\r\n",
        );
        let target = "http://example.test/case/h1_plain_forward?x=1";
        let plan =
            plan_raw_rewrite(&raw_abs, true, Some("Basic upstream"), false, target).expect("计划");
        assert_eq!(
            &plan[..],
            &b"GET http://example.test/case/h1_plain_forward?x=1 HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\nUser-Agent: u\r\nProxy-Authorization: Basic upstream\r\n\r\n"[..]
        );
        // 入站 origin-form 经转发：请求行改写成 absolute-form，无 Connection 时补 keep-alive。
        let raw_org = parse_raw(b"GET /p?q=1 HTTP/1.1\r\nHost: example.test\r\n\r\n");
        let plan = plan_raw_rewrite(&raw_org, true, None, false, "http://example.test/p?q=1")
            .expect("计划");
        assert_eq!(
            &plan[..],
            &b"GET http://example.test/p?q=1 HTTP/1.1\r\nHost: example.test\r\n\r\n"[..],
            "转发时入站没写 Connection 也不补 keep-alive（m03973）"
        );
    }

    #[test]
    fn plan_rewrite_keeps_framing_and_trailer_declaration() {
        let raw = parse_raw(
            b"POST /t HTTP/1.1\r\nHost: example.test\r\nUser-Agent: u\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: X-Trailer-A, X-Trailer-B\r\nConnection: keep-alive\r\n\r\n",
        );
        assert!(raw_requires_passthrough(&raw), "带 TE/Trailer 分帧头必须走原样重放");
        let plan = plan_raw_rewrite(&raw, false, None, false, "/t").expect("计划");
        assert_eq!(
            &plan[..],
            &b"POST /t HTTP/1.1\r\nHost: example.test\r\nUser-Agent: u\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: X-Trailer-A, X-Trailer-B\r\nConnection: keep-alive\r\n\r\n"[..]
        );
    }

    #[test]
    fn plan_rewrite_rejects_http10_and_upgrade_but_rewrites_modified_target() {
        let raw10 = parse_raw(b"GET /a HTTP/1.0\r\nHost: example.test\r\n\r\n");
        assert!(
            plan_raw_rewrite(&raw10, false, None, false, "/a").is_none(),
            "HTTP/1.0 交给 A2/A3 重建（出站统一 1.1）"
        );
        let raw_up = parse_raw(
            b"GET /a HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        );
        assert!(raw_requires_passthrough(&raw_up));
        assert!(
            plan_raw_rewrite(&raw_up, false, None, false, "/a").is_none(),
            "Upgrade 升级请求不得走普通原样重放"
        );
        // 2026-12-16 用户令（m03973）：URL 被过滤器改写（同 authority）→ 只重写请求行，头行原样。
        let raw_mismatch = parse_raw(
            b"GET /a/../b HTTP/1.1\r\nHost: example.test\r\nX-Dup: 1\r\nx-dup: 2\r\n\r\n",
        );
        let plan = plan_raw_rewrite(&raw_mismatch, false, None, false, "/b")
            .expect("URL 改写应只重写请求行、保留原头行");
        assert_eq!(
            &plan[..],
            &b"GET /b HTTP/1.1\r\nHost: example.test\r\nX-Dup: 1\r\nx-dup: 2\r\n\r\n"[..]
        );
    }

    #[test]
    fn plan_rewrite_forward_absolute_line_only_when_target_matches() {
        // 2026-12-15 用户令（S-B4a）：过滤器改写 URL 后，转发请求行必须用新目标，
        // 不能把入站 absolute-form 旧目标原样发给上游。
        let raw_abs = parse_raw(
            b"GET http://example.test/old?a=1 HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\n\r\n",
        );
        let same = plan_raw_rewrite(&raw_abs, true, None, false, "http://example.test/old?a=1")
            .expect("目标一致应保留原请求行");
        assert_eq!(
            &same[..],
            &b"GET http://example.test/old?a=1 HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\n\r\n"[..]
        );
        let rewritten =
            plan_raw_rewrite(&raw_abs, true, None, false, "http://example.test/new?b=2")
                .expect("目标被改写应重写请求行");
        assert_eq!(
            &rewritten[..],
            &b"GET http://example.test/new?b=2 HTTP/1.1\r\nHost: example.test\r\nConnection: keep-alive\r\n\r\n"[..]
        );
        // 2026-12-16 用户令（m03973 没有死参数）：规范化等价的原始 absolute-form 逐字节保留
        // （host 大小写、显式 :80、dot-segments 不改写）。
        let raw_messy = parse_raw(
            b"GET http://Example.test:80/a/../b?x=1 HTTP/1.1\r\nHost: Example.test:80\r\nConnection: keep-alive\r\n\r\n",
        );
        let kept = plan_raw_rewrite(&raw_messy, true, None, false, "http://example.test/b?x=1")
            .expect("规范化等价应保留原请求行");
        assert_eq!(
            &kept[..],
            &b"GET http://Example.test:80/a/../b?x=1 HTTP/1.1\r\nHost: Example.test:80\r\nConnection: keep-alive\r\n\r\n"[..]
        );
        // host 被改写 → 不重放（Host 头必须跟着变，回退重建）。
        assert!(
            plan_raw_rewrite(&raw_abs, true, None, false, "http://other.test/old?a=1").is_none(),
            "host 改变只能回退重建"
        );
    }

    #[test]
    fn plan_rewrite_preserves_raw_dot_segments_backslash_utf8_and_asterisk() {
        // 2026-12-15 用户令（S-B4a 请求目标保真）：原目标与 expected_target 一致时逐字节回放。
        let cases: Vec<(&[u8], &str, &[u8])> = vec![
            (
                b"GET /case/h1_path_dot/a/../b/./c?x=1 HTTP/1.1\r\nHost: www.11183.com.cn\r\nUser-Agent: u\r\nAccept: */*\r\n\r\n",
                "/case/h1_path_dot/a/../b/./c?x=1",
                b"GET /case/h1_path_dot/a/../b/./c?x=1 HTTP/1.1\r\nHost: www.11183.com.cn\r\nUser-Agent: u\r\nAccept: */*\r\n\r\n",
            ),
            (
                b"GET /case/h1_path_backslash/a\\b\\c?x=1 HTTP/1.1\r\nHost: www.11183.com.cn\r\n\r\n",
                "/case/h1_path_backslash/a\\b\\c?x=1",
                b"GET /case/h1_path_backslash/a\\b\\c?x=1 HTTP/1.1\r\nHost: www.11183.com.cn\r\n\r\n",
            ),
            (
                "GET /case/h1_path_rawutf8/中?x=中 HTTP/1.1\r\nHost: www.11183.com.cn\r\n\r\n".as_bytes(),
                "/case/h1_path_rawutf8/中?x=中",
                "GET /case/h1_path_rawutf8/中?x=中 HTTP/1.1\r\nHost: www.11183.com.cn\r\n\r\n".as_bytes(),
            ),
            (
                b"OPTIONS * HTTP/1.1\r\nHost: www.11183.com.cn\r\nUser-Agent: u\r\nAccept: */*\r\n\r\n",
                "*",
                b"OPTIONS * HTTP/1.1\r\nHost: www.11183.com.cn\r\nUser-Agent: u\r\nAccept: */*\r\n\r\n",
            ),
        ];
        for (raw_bytes, expected, want) in cases {
            let raw = parse_raw(raw_bytes);
            let plan = plan_raw_rewrite(&raw, false, None, false, expected).unwrap_or_else(|| {
                panic!(
                    "应生成原样重放计划: {}",
                    String::from_utf8_lossy(raw_bytes)
                )
            });
            assert_eq!(&plan[..], want, "请求行与头字节必须逐字节一致");
        }
    }

    // ===== 2026-12-16 用户令（m02490 动态化收尾）：过滤器差分 / 明文 absolute→origin / 头名序 =====

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).expect("合法头名"),
                HeaderValue::from_str(value).expect("合法头值"),
            );
        }
        map
    }

    #[test]
    fn classify_filter_change_matrix() {
        let before = hm(&[
            ("host", "example.test"),
            ("user-agent", "u"),
            ("x-remove-me", "1"),
            ("cookie", "a=1"),
        ]);
        // 未改：Unchanged
        assert_eq!(
            classify_filter_change(&before, &before, "https://example.test/a", "https://example.test/a"),
            FilterHeaderChange::Unchanged
        );
        // 删头 + 单 Cookie 值替换：Supported
        let after = hm(&[
            ("host", "example.test"),
            ("user-agent", "u"),
            ("cookie", "a=2; b=3"),
        ]);
        assert_eq!(
            classify_filter_change(&before, &after, "https://example.test/a", "https://example.test/a"),
            FilterHeaderChange::Supported(FilterHeaderDelta {
                removed: vec!["x-remove-me".to_string()],
                cookie: Some(b"a=2; b=3".to_vec()),
            })
        );
        // 新增头：Unsupported
        let added = hm(&[
            ("host", "example.test"),
            ("user-agent", "u"),
            ("x-remove-me", "1"),
            ("cookie", "a=1"),
            ("x-new", "v"),
        ]);
        assert_eq!(
            classify_filter_change(&before, &added, "https://example.test/a", "https://example.test/a"),
            FilterHeaderChange::Unsupported
        );
        // 其它头值变化：Unsupported
        let changed = hm(&[
            ("host", "example.test"),
            ("user-agent", "v"),
            ("x-remove-me", "1"),
            ("cookie", "a=1"),
        ]);
        assert_eq!(
            classify_filter_change(&before, &changed, "https://example.test/a", "https://example.test/a"),
            FilterHeaderChange::Unsupported
        );
        // Host 变化：Unsupported
        let host_changed = hm(&[
            ("host", "other.test"),
            ("user-agent", "u"),
            ("x-remove-me", "1"),
            ("cookie", "a=1"),
        ]);
        assert_eq!(
            classify_filter_change(&before, &host_changed, "https://example.test/a", "https://example.test/a"),
            FilterHeaderChange::Unsupported
        );
        // URL 变化（同 authority，如 $removeparam 改 path/query）：仍可原样重放，头未变 → Unchanged。
        assert_eq!(
            classify_filter_change(&before, &before, "https://example.test/a", "https://example.test/b"),
            FilterHeaderChange::Unchanged
        );
        // 删头 + URL 同 authority 变化：Supported(delta)（写侧只重写请求行 + 应用 delta）。
        assert_eq!(
            classify_filter_change(&before, &after, "https://example.test/a?x=1", "https://example.test/a"),
            FilterHeaderChange::Supported(FilterHeaderDelta {
                removed: vec!["x-remove-me".to_string()],
                cookie: Some(b"a=2; b=3".to_vec()),
            })
        );
        // authority 变化（host 变了）：Unsupported（Host 头要跟着变，回退重建）。
        assert_eq!(
            classify_filter_change(&before, &before, "https://example.test/a", "https://other.test/a"),
            FilterHeaderChange::Unsupported
        );
        // Cookie 多值形态变化：Unsupported
        let mut before_two = before.clone();
        before_two.append(
            HeaderName::from_static("cookie"),
            HeaderValue::from_static("b=2"),
        );
        let after_one = hm(&[
            ("host", "example.test"),
            ("user-agent", "u"),
            ("x-remove-me", "1"),
            ("cookie", "a=2; b=3"),
        ]);
        assert_eq!(
            classify_filter_change(&before_two, &after_one, "https://example.test/a", "https://example.test/a"),
            FilterHeaderChange::Unsupported
        );
    }

    #[test]
    fn plan_rewrite_with_delta_applies_removed_and_cookie() {
        let raw = parse_raw(
            b"GET /a HTTP/1.1\r\nHost: example.test\r\nX-Remove-Me: 1\r\nCookie: a=1\r\nUser-Agent: u\r\nConnection: keep-alive\r\n\r\n",
        );
        let delta = FilterHeaderDelta {
            removed: vec!["x-remove-me".to_string()],
            cookie: Some(b"a=2; b=3".to_vec()),
        };
        let plan = plan_raw_rewrite_with_delta(&raw, false, None, false, "/a", Some(&delta))
            .expect("应生成计划");
        assert_eq!(
            &plan[..],
            &b"GET /a HTTP/1.1\r\nHost: example.test\r\nCookie: a=2; b=3\r\nUser-Agent: u\r\nConnection: keep-alive\r\n\r\n"[..],
            "删掉过滤头行、Cookie 原位置换值，其余行原字节不动"
        );
        // 原头没有 Cookie 行却要求替换 Cookie → 回退重建
        let raw_no_cookie = parse_raw(b"GET /a HTTP/1.1\r\nHost: example.test\r\nUser-Agent: u\r\n\r\n");
        assert!(
            plan_raw_rewrite_with_delta(&raw_no_cookie, false, None, false, "/a", Some(&delta)).is_none(),
            "缺 Cookie 行不能凭空插入"
        );
    }

    #[test]
    fn plan_rewrite_non_forwarding_absolute_form_rewrites_line_only() {
        // 明文代理入站 absolute-form → 源站 origin-form：请求行改写，头行原字节重放。
        let raw = parse_raw(
            b"GET http://example.test/p?q=1 HTTP/1.1\r\nHost: example.test\r\nX-Dup: one\r\nx-dup: two\r\nUser-Agent: u\r\n\r\n",
        );
        let plan = plan_raw_rewrite(&raw, false, None, false, "/p?q=1").expect("应生成计划");
        assert_eq!(
            &plan[..],
            &b"GET /p?q=1 HTTP/1.1\r\nHost: example.test\r\nX-Dup: one\r\nx-dup: two\r\nUser-Agent: u\r\n\r\n"[..],
            "请求行 absolute→origin，头行保持原顺序/大小写/重复行"
        );
        // 2026-12-16 用户令（m03973）：路径被改写只重写请求行，头行（含重复头）原样保留。
        let plan = plan_raw_rewrite(&raw, false, None, false, "/other").expect("应只重写请求行");
        assert_eq!(
            &plan[..],
            &b"GET /other HTTP/1.1\r\nHost: example.test\r\nX-Dup: one\r\nx-dup: two\r\nUser-Agent: u\r\n\r\n"[..]
        );
    }

    #[test]
    fn raw_header_name_order_keeps_wire_order() {
        let raw = parse_raw(
            b"GET /a HTTP/1.1\r\nX-Second: 2\r\nHost: example.test\r\nConnection: keep-alive\r\nx-first: 1\r\nX-Second: 3\r\n\r\n",
        );
        assert_eq!(
            raw_header_name_order(&raw),
            Some(vec![
                "x-second".to_string(),
                "host".to_string(),
                "connection".to_string(),
                "x-first".to_string(),
                "x-second".to_string(),
            ])
        );
    }
}
