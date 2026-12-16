//! 入站 h2 帧级头顺序观察（P2，见 `docs/H2_EGRESS.md`）。
//!
//! 为什么需要：真实浏览器的 HEADERS 伪头顺序、常规头顺序、HEADERS 优先级字段各不相同，
//! 而 h2 crate 默认把伪头顺序写死（method→scheme→authority→path）、常规头按
//! `http::HeaderMap` 的哈希序输出、且从不写 PRIORITY 字段。为了让镜像出站帧"看起来像
//! 入站客户端"，这里从入站明文里旁路抓一份顺序，出站时通过 vendor 版 h2 的
//! `HeaderOrder` 扩展注入（见 `third_party/h2-0.4.21` 各 `P2` 补丁注释）。
//!
//! 设计边界：
//! - 纯旁路：解析失败/不完整只丢样式（出站退回默认顺序），绝不改动转发结果；
//! - 按流对齐（2026-12-15 用户令 S-B2.1）：样式按入站流号归档，由 vendor 补丁写进请求
//!   扩展的 `h2::StreamId` 取回对应样式（原来 FIFO 队列在并发流/服务轮询顺序与线路顺序
//!   不同时会串头）；请求扩展里没有流号时（未打补丁的 h2）才退回到达顺序 FIFO；
//! - HPACK 解码依赖入站明文按连接序完整到达（记录器包在 rustls 之上、hyper 之下，
//!   见 `mitm.rs` 的 `InboundRecordingIo`）。

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::Cursor;
use std::ops::ControlFlow;
use std::sync::Arc;

use bytes::BytesMut;

use super::h2_egress::H2Prefs;

/// 入站 HEADERS 观察到的顺序（与 vendor 版 h2 的 `HeaderOrder` 同构）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct InboundHeaderStyle {
    pub(crate) pseudo: Vec<String>,
    pub(crate) fields: Vec<String>,
    pub(crate) priority: Option<(u32, u16, bool)>,
}

impl InboundHeaderStyle {
    /// 转成 vendor 版 h2 的扩展类型；随出站 `Request` 的 extensions 传给 h2 客户端。
    ///
    /// 2026-12-11 修复：依赖流号**归零**，只保留独占位与权重。
    /// 为什么：PRIORITY 的 31 bit 依赖流是**连接内**语义（入站连接是浏览器的流树，出站是
    /// 我们每请求新建的另一条连接，请求恒为 stream 1）。原样镜像 dep 会得到"stream 1
    /// 依赖自己"——RFC 7540 §5.3.1 明令必须按 PROTOCOL_ERROR 处理，实测对端回
    /// GOAWAY(PROTOCOL_ERROR)（国内 CDN）/ `stream error`（mmstat）/ Google QUICHE 报
    /// `wrong_frame_sequence`；dep>1 则指向出站连接里不存在的空闲流，同样无意义。
    /// 保留 excl+weight（Chrome 文档流实测形态 excl=1 dep=0 w=110），帧形状仍与浏览器同构。
    pub(crate) fn to_h2_order(&self) -> h2::HeaderOrder {
        self.to_h2_order_with(true)
    }

    /// 2026-12-14（P1 根因修复）：按需决定是否在出站 HEADERS 里带 PRIORITY 字段。
    ///
    /// 为什么需要：帧级实测（`docs/H2_RST_ROOTCAUSE.md`）显示同一 URL 上
    /// 「HEADERS 带 PRIORITY + END_STREAM 在 HEADERS」的形态对 s1.hdslb.com 仍有约 12% 的
    /// RST_STREAM(INTERNAL_ERROR)，而同一形态去掉 PRIORITY 后 200 次 0 条；对比组说明
    /// PRIORITY 字段是独立次因。无体请求的 END_STREAM 已并入 HEADERS 后，省略 PRIORITY
    /// 不改变帧合法性（RFC 7540 §6.2 PRIORITY 标志可选）。
    ///
    /// 移除条件：若对端 CDN 侧行为改变、或指纹验收要求保留 PRIORITY，则改回 `true`
    /// 并重新跑同一组判据（`测试临时\h2-rst-p1\h2_prio_probe.py`）。
    pub(crate) fn to_h2_order_with(&self, with_priority: bool) -> h2::HeaderOrder {
        h2::HeaderOrder {
            pseudo: self.pseudo.clone(),
            fields: self.fields.clone(),
            priority: if with_priority {
                self.priority
                    .map(|(_, weight, is_exclusive)| (0u32, weight, is_exclusive))
            } else {
                None
            },
        }
    }
}

tokio::task_local! {
    /// 当前 MITM 请求对应的入站 HEADERS 顺序（仅 h2 入站时存在）。
    ///
    /// 与 `h2_egress::INBOUND_H2_PREFS` 同一约束：作用域必须套在 service future 上
    /// （`mitm.rs` 的 service 闭包内），不能套整条内层连接——hyper 的 h2 服务端把每个流的
    /// service future 交给 executor 另起任务，task_local 不跨任务继承。
    static INBOUND_HEADER_STYLE: Option<Arc<InboundHeaderStyle>>;
}

/// 取当前请求的入站头顺序（唯一读取点在 `server.rs` 的 h2 出站分支）。
pub(crate) fn current_style() -> Option<Arc<InboundHeaderStyle>> {
    INBOUND_HEADER_STYLE
        .try_with(|style| style.clone())
        .ok()
        .flatten()
}

/// 在入站头顺序作用域内执行 future。
pub(crate) async fn with_style<F: Future>(
    style: Option<Arc<InboundHeaderStyle>>,
    fut: F,
) -> F::Output {
    INBOUND_HEADER_STYLE.scope(style, fut).await
}

/// Chrome 导航请求的 HEADERS 缺省形态（入站样式没采到时的回退）。
///
/// 来源（逐项见 `docs/H2_FP_PRESETS.md`）：
/// - 伪头顺序 `:method,:authority,:scheme,:path`：本机 Chrome 158 实测
///   `测试临时/h2-spike-20261209-2135/evidence_chrome158_frames.log:2`；impit
///   `impit/src/fingerprint/database/chrome.rs:306-313`（Chrome 151）；
/// - 常规头顺序：impit `impit/src/fingerprint/database/chrome.rs:331-344`
///   （Chrome 151 navigation 默认头集，含 `priority: u=0, i`）；
/// - HEADERS PRIORITY：本机实测 exclusive=true / dep=0 / wire weight=255（实际权重 256），
///   与 azuretls-client `presets.go:97-120` 的 Chrome 预设一致。
///
/// 只在"入站参数与 Chrome 预设逐项相等、且样式没采到"时使用；其他浏览器保持 h2 默认
/// 顺序——宁可缺形状，不把 Firefox 说成 Chrome。
pub(crate) fn chrome_default_style() -> InboundHeaderStyle {
    InboundHeaderStyle {
        pseudo: ["method", "authority", "scheme", "path"]
            .iter()
            .map(|name| (*name).to_string())
            .collect(),
        fields: [
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "upgrade-insecure-requests",
            "user-agent",
            "accept",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-user",
            "sec-fetch-dest",
            "accept-encoding",
            "accept-language",
            "priority",
        ]
        .iter()
        .map(|name| (*name).to_string())
        .collect(),
        priority: Some((0, 256, true)),
    }
}

/// 入站 SETTINGS 是否与 Chrome 预设逐项一致。
///
/// 判据取自本机 Chrome 158 实测与 impit Chrome 151 预设（两处数值完全一致，见
/// `docs/H2_FP_PRESETS.md` 的 diff 表）；任一字段不同即认为不是 Chrome，不做样式回退。
fn looks_like_chrome(prefs: &H2Prefs) -> bool {
    prefs.header_table_size == Some(65_536)
        && prefs.enable_push == Some(0)
        && prefs.initial_window_size == Some(6_291_456)
        && prefs.max_header_list_size == Some(262_144)
        && prefs.max_concurrent_streams.is_none()
        && prefs.max_frame_size.is_none()
        && prefs.connection_window_increment == Some(15_663_105)
}

/// 入站 HEADERS 样式没采到（并发流 FIFO 错位/解析失败）时的回退样式。
pub(crate) fn fallback_style(prefs: &H2Prefs) -> Option<Arc<InboundHeaderStyle>> {
    looks_like_chrome(prefs).then(|| Arc::new(chrome_default_style()))
}

/// 入站明文记录器：保存前 [`PREFACE_LIMIT`] 字节给 `H2Prefs`，并把全部字节喂给 `H2Tap`。
pub(crate) struct InboundH2Record {
    raw: Vec<u8>,
    remaining: usize,
    /// 本连接 ALPN 是否为 h2：不是 h2 时明文是 h1 文本，喂给帧解析只会产生垃圾。
    expect_h2: bool,
    tap: H2Tap,
}

/// 入站 preface 采集上限（够 SETTINGS + WINDOW_UPDATE + 首个 HEADERS）。
const PREFACE_LIMIT: usize = 64 * 1024;

impl InboundH2Record {
    pub(crate) fn new(expect_h2: bool) -> Self {
        Self {
            raw: Vec::new(),
            remaining: PREFACE_LIMIT,
            expect_h2,
            tap: H2Tap::new(),
        }
    }

    /// 记录一段入站明文（由 `mitm.rs` 的 `InboundRecordingIo` 在读方向调用）。
    pub(crate) fn feed(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.remaining > 0 {
            let take = bytes.len().min(self.remaining);
            self.raw.extend_from_slice(&bytes[..take]);
            self.remaining -= take;
        }
        if self.expect_h2 {
            self.tap.feed(bytes);
        }
    }

    /// 解析入站 preface 的 SETTINGS/连接窗口（复用 P1 的 `H2Prefs::parse`）。
    pub(crate) fn prefs(&self) -> Option<Arc<H2Prefs>> {
        H2Prefs::parse(&self.raw).map(Arc::new)
    }

    /// 2026-12-15 用户令（S-B2.1）：按入站流号取该流的 HEADERS 顺序。
    /// 该流没有记录时返回 None（出站用默认顺序/回退样式），不影响转发。
    pub(crate) fn take_style_for(&mut self, stream_id: u32) -> Option<Arc<InboundHeaderStyle>> {
        self.tap.take_style_for(stream_id).map(Arc::new)
    }

    /// 取最早一个请求的 HEADERS 顺序（FIFO 兜底：请求扩展里拿不到流号时用；无记录返回 None）。
    pub(crate) fn take_style(&mut self) -> Option<Arc<InboundHeaderStyle>> {
        self.tap.take_style().map(Arc::new)
    }
}

/// 从入站明文里逐帧旁路解析 HEADERS，记录头顺序与优先级字段。
#[derive(Debug)]
struct H2Tap {
    pending: Vec<u8>,
    /// 是否已跳过客户端连接前言（`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`）。
    preface_done: bool,
    decoder: h2::hpack::Decoder,
    /// 尚未收齐 CONTINUATION 的块：(流 id, 已收字节, 优先级字段)。
    continuation: Option<(u32, Vec<u8>, Option<(u32, u16, bool)>)>,
    /// 2026-12-15 用户令（S-B2.1）：样式按流号归档（原 FIFO 队列会跨流串头）；
    /// `order` 只记到达顺序，用于 16 条上限淘汰与流号缺失时的 FIFO 兜底。
    styles: HashMap<u32, InboundHeaderStyle>,
    order: VecDeque<u32>,
}

/// `pending` 上限：正常由 hyper 同步消费不会堆积；堆积说明解析已失步，丢弃头部避免无界增长。
const MAX_PENDING: usize = 256 * 1024;

impl H2Tap {
    fn new() -> Self {
        Self {
            pending: Vec::new(),
            preface_done: false,
            decoder: h2::hpack::Decoder::new(4096),
            continuation: None,
            styles: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
        if self.pending.len() > MAX_PENDING {
            let drop_len = self.pending.len() - MAX_PENDING;
            self.pending.drain(..drop_len);
            // 丢掉半截头块后 HPACK/incremental 状态已不可靠，本次及以下的样式不再采信。
            self.continuation = None;
            self.styles.clear();
            self.order.clear();
        }
        self.parse();
    }

    /// 按流号取样式（S-B2.1 主路径）：只取该流自己的那份，不受其他流到达/消费顺序影响。
    fn take_style_for(&mut self, stream_id: u32) -> Option<InboundHeaderStyle> {
        let style = self.styles.remove(&stream_id)?;
        self.order.retain(|id| *id != stream_id);
        Some(style)
    }

    /// 到达顺序 FIFO 兜底（仅当请求扩展里拿不到流号时用）。
    fn take_style(&mut self) -> Option<InboundHeaderStyle> {
        while let Some(id) = self.order.pop_front() {
            if let Some(style) = self.styles.remove(&id) {
                return Some(style);
            }
        }
        None
    }

    fn parse(&mut self) {
        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        const KIND_HEADERS: u8 = 0x1;
        const KIND_CONTINUATION: u8 = 0x9;
        const FLAG_END_HEADERS: u8 = 0x4;
        const FLAG_PADDED: u8 = 0x8;
        const FLAG_PRIORITY: u8 = 0x20;

        if !self.preface_done {
            if self.pending.len() < PREFACE.len() {
                return;
            }
            // 客户端前言不是 h2 帧，必须先跳过，否则会把 "PRI * ..." 当帧头解析。
            if self.pending.starts_with(PREFACE) {
                self.pending.drain(..PREFACE.len());
            }
            self.preface_done = true;
        }

        loop {
            if self.pending.len() < 9 {
                return;
            }
            let length = u32::from_be_bytes([
                0,
                self.pending[0],
                self.pending[1],
                self.pending[2],
            ]) as usize;
            if self.pending.len() < 9 + length {
                return;
            }
            let kind = self.pending[3];
            let flags = self.pending[4];
            let stream_id = u32::from_be_bytes([
                self.pending[5],
                self.pending[6],
                self.pending[7],
                self.pending[8],
            ]) & 0x7fff_ffff;
            let payload = self.pending[9..9 + length].to_vec();
            self.pending.drain(..9 + length);

            match kind {
                KIND_HEADERS => {
                    let mut offset = 0usize;
                    let mut padding = 0usize;
                    if flags & FLAG_PADDED != 0 && !payload.is_empty() {
                        padding = payload[0] as usize;
                        offset = 1;
                    }
                    let mut priority = None;
                    if flags & FLAG_PRIORITY != 0 && payload.len() >= offset + 5 {
                        let dependency_id = u32::from_be_bytes([
                            payload[offset],
                            payload[offset + 1],
                            payload[offset + 2],
                            payload[offset + 3],
                        ]) & 0x7fff_ffff;
                        let is_exclusive = payload[offset] & 0x80 != 0;
                        // wire 上的权重是 0..=255，实际权重是 +1（RFC 7540 §6.3）。
                        let weight = u16::from(payload[offset + 4]) + 1;
                        priority = Some((dependency_id, weight, is_exclusive));
                        offset += 5;
                    }
                    let end = payload.len().saturating_sub(padding);
                    if offset > end {
                        continue;
                    }
                    let block = payload[offset..end].to_vec();
                    if flags & FLAG_END_HEADERS != 0 {
                        self.decode_block(stream_id, &block, priority);
                    } else {
                        self.continuation = Some((stream_id, block, priority));
                    }
                }
                KIND_CONTINUATION => {
                    if let Some((pending_stream, mut block, priority)) = self.continuation.take()
                    {
                        if pending_stream == stream_id {
                            block.extend_from_slice(&payload);
                            if flags & FLAG_END_HEADERS != 0 {
                                self.decode_block(stream_id, &block, priority);
                            } else {
                                self.continuation = Some((pending_stream, block, priority));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn decode_block(
        &mut self,
        stream_id: u32,
        block: &[u8],
        priority: Option<(u32, u16, bool)>,
    ) {
        // 同一流的第一份 HEADERS 是请求头；后续同流 HEADERS 只可能是 trailers，
        // 不覆盖请求样式（按流号归档后这是唯一需要防的重复写入）。
        if block.is_empty() || self.styles.contains_key(&stream_id) {
            return;
        }
        let mut buf = BytesMut::from(block);
        let mut style = InboundHeaderStyle {
            pseudo: Vec::new(),
            fields: Vec::new(),
            priority,
        };
        let mut failed = false;
        {
            let mut cursor = Cursor::new(&mut buf);
            if self
                .decoder
                .decode(&mut cursor, |header| {
                    match header {
                        h2::hpack::Header::Field { name, .. } => {
                            style.fields.push(name.as_str().to_string());
                        }
                        h2::hpack::Header::Authority(_) => {
                            style.pseudo.push("authority".to_string());
                        }
                        h2::hpack::Header::Method(_) => style.pseudo.push("method".to_string()),
                        h2::hpack::Header::Scheme(_) => style.pseudo.push("scheme".to_string()),
                        h2::hpack::Header::Path(_) => style.pseudo.push("path".to_string()),
                        h2::hpack::Header::Protocol(_) => {
                            style.pseudo.push("protocol".to_string());
                        }
                        h2::hpack::Header::Status(_) => style.pseudo.push("status".to_string()),
                    }
                    ControlFlow::Continue(())
                })
                .is_err()
            {
                failed = true;
            }
        }
        if failed {
            // 解码失败：本次样式不可信，且后续块可能同样失步；清队列只影响样式，不影响转发。
            self.styles.clear();
            self.order.clear();
            return;
        }
        if style.pseudo.is_empty() && style.fields.is_empty() {
            return;
        }
        while self.order.len() >= 16 {
            if let Some(oldest) = self.order.pop_front() {
                self.styles.remove(&oldest);
            }
        }
        self.styles.insert(stream_id, style);
        self.order.push_back(stream_id);
    }
}

#[cfg(test)]
mod tests {
    use super::super::h2_egress::{chrome_preset, H2Prefs};
    use super::{fallback_style, H2Tap, InboundHeaderStyle};

    /// 构造一帧带 END_HEADERS 的 HEADERS 帧（含 9 字节帧头）。
    fn headers_frame(stream_id: u32, block: &[u8]) -> Vec<u8> {
        let len = block.len();
        let mut frame = Vec::with_capacity(9 + len);
        frame.push(((len >> 16) & 0xff) as u8);
        frame.push(((len >> 8) & 0xff) as u8);
        frame.push((len & 0xff) as u8);
        frame.push(0x1); // HEADERS
        frame.push(0x4); // END_HEADERS
        frame.extend_from_slice(&stream_id.to_be_bytes());
        frame.extend_from_slice(block);
        frame
    }

    /// 用 HPACK 编码一组常规头（顺序敏感）。
    fn encode_fields(enc: &mut h2::hpack::Encoder, fields: &[(&'static str, &'static str)]) -> Vec<u8> {
        use bytes::BytesMut;
        use http::header::{HeaderName, HeaderValue};
        let headers = fields.iter().map(|(name, value)| h2::hpack::Header::Field {
            name: Some(HeaderName::from_static(name)),
            value: HeaderValue::from_static(value),
        });
        let mut block = BytesMut::new();
        enc.encode(headers, &mut block);
        block.to_vec()
    }

    /// 2026-12-15 用户令（S-B2.1）：样式按流号归档——先取流 3 再取流 1，各得自己的字段顺序。
    /// 旧 FIFO 在服务轮询顺序与线路顺序相反时会把流 1 的样式给流 3（串头）。
    #[test]
    fn h2_tap_aligns_styles_by_stream_id_not_fifo() {
        use h2::hpack::Encoder;
        let mut enc = Encoder::new(4096, 0);
        let block_one = encode_fields(&mut enc, &[("x-order-a", "one-a"), ("x-order-b", "one-b")]);
        let block_three = encode_fields(&mut enc, &[("x-order-b", "two-b"), ("x-order-a", "two-a")]);
        let mut wire = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        wire.extend_from_slice(&headers_frame(1, &block_one));
        wire.extend_from_slice(&headers_frame(3, &block_three));

        let mut tap = H2Tap::new();
        tap.feed(&wire);
        // 服务先轮询流 3：必须拿到流 3 的顺序（x-order-b 在前），而不是线路首帧流 1 的。
        let style_three = tap.take_style_for(3).expect("流 3 样式应按流号取到");
        assert_eq!(style_three.fields, vec!["x-order-b", "x-order-a"]);
        let style_one = tap.take_style_for(1).expect("流 1 样式应按流号取到");
        assert_eq!(style_one.fields, vec!["x-order-a", "x-order-b"]);
        assert!(tap.take_style_for(1).is_none(), "同一流样式取走即删，不可重复取");
        assert!(tap.take_style().is_none(), "两个流都取走后 FIFO 兜底也为空");

        // 流号缺失兜底：仍按到达顺序给出（FIFO）。
        let mut tap = H2Tap::new();
        tap.feed(&wire);
        assert_eq!(
            tap.take_style().expect("缺失流号时按到达顺序兜底").fields,
            vec!["x-order-a", "x-order-b"]
        );
        assert_eq!(
            tap.take_style().expect("第二份按到达顺序兜底").fields,
            vec!["x-order-b", "x-order-a"]
        );
    }

    /// 同一流后续 HEADERS（trailers）不得覆盖请求样式；16 条上限按到达顺序淘汰最旧流。
    #[test]
    fn h2_tap_keeps_first_style_per_stream_and_evicts_oldest() {
        use h2::hpack::Encoder;
        let mut enc = Encoder::new(4096, 0);
        let block = encode_fields(&mut enc, &[("x-order-a", "one-a")]);
        let trailer = encode_fields(&mut enc, &[("x-trailer", "t")]);
        let mut wire = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        wire.extend_from_slice(&headers_frame(1, &block));
        wire.extend_from_slice(&headers_frame(1, &trailer));
        let mut tap = H2Tap::new();
        tap.feed(&wire);
        assert_eq!(
            tap.take_style_for(1).expect("同流第二份 HEADERS 不得覆盖").fields,
            vec!["x-order-a"]
        );

        // 16 个不同流之后再来第 17 个：最旧流 1 被淘汰，新流可取到。
        let mut wire = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        for i in 0..17u32 {
            let sid = 1 + i * 2;
            wire.extend_from_slice(&headers_frame(sid, &block));
        }
        let mut tap = H2Tap::new();
        tap.feed(&wire);
        assert!(tap.take_style_for(1).is_none(), "最旧流应被 16 条上限淘汰");
        assert!(tap.take_style_for(1 + 16 * 2).is_some(), "最新流必须保留");
    }

    /// 2026-12-11 回归：入站 PRIORITY 的依赖流号是**连接内**语义，绝不能跨连接镜像到出站。
    ///
    /// 出站连接是每请求新建的，请求恒为 stream 1；镜像 dep=1 就成了"stream 1 依赖自己"，
    /// RFC 7540 §5.3.1 要求按 PROTOCOL_ERROR 处理（真机日志实证：国内 CDN 回
    /// GOAWAY(PROTOCOL_ERROR)，Google 回 `wrong_frame_sequence`）。因此依赖强制归零，
    /// 独占位与权重照旧复刻。
    #[test]
    fn to_h2_order_forces_root_dependency() {
        let style = InboundHeaderStyle {
            pseudo: vec!["method".to_string(), "path".to_string()],
            fields: vec!["user-agent".to_string()],
            priority: Some((1, 183, true)),
        };
        let order = style.to_h2_order();
        assert_eq!(
            order.priority,
            Some((0, 183, true)),
            "依赖流号必须归零（自依赖/空闲流依赖均非法），独占位与权重保留"
        );
        assert_eq!(order.pseudo, style.pseudo);
        assert_eq!(order.fields, style.fields);

        // 入站不带 PRIORITY 时，出站也不凭空写（与浏览器一致）。
        assert_eq!(InboundHeaderStyle::default().to_h2_order().priority, None);
    }

    /// 样式没采到时的回退：Chrome 预设参数 → Chrome 形状（伪头序/优先级字段）。
    ///
    /// 依据：`docs/H2_FP_PRESETS.md`；参数真值来自本机 Chrome 158 实测与
    /// impit `chrome.rs:304-327`。
    #[test]
    fn fallback_style_is_chrome_only_for_chrome_prefs() {
        let chrome = chrome_preset();
        let style = fallback_style(&chrome).expect("Chrome 参数必须能回退到 Chrome 样式");
        assert_eq!(
            style.pseudo,
            vec![
                "method".to_string(),
                "authority".to_string(),
                "scheme".to_string(),
                "path".to_string()
            ],
            "Chrome 伪头顺序必须为 :method,:authority,:scheme,:path"
        );
        assert_eq!(
            style.to_h2_order().priority,
            Some((0, 256, true)),
            "Chrome HEADERS 优先级必须是 dep=0 / weight=256 / exclusive"
        );

        // 非 Chrome（Firefox 的 INITIAL_WINDOW_SIZE=131072）不得回退成 Chrome 形状。
        let mut firefox = H2Prefs::default();
        firefox.header_table_size = Some(65_536);
        firefox.enable_push = Some(0);
        firefox.initial_window_size = Some(131_072);
        assert!(
            fallback_style(&firefox).is_none(),
            "非 Chrome 参数不得套用 Chrome 头序/优先级"
        );
    }
}
