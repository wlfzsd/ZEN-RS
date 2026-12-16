//! Extensions specific to the HTTP/2 protocol.

use crate::hpack::BytesStr;

use bytes::Bytes;
use std::fmt;

/// Represents the `:protocol` pseudo-header used by
/// the [Extended CONNECT Protocol].
///
/// [Extended CONNECT Protocol]: https://datatracker.ietf.org/doc/html/rfc8441#section-4
#[derive(Clone, Eq, PartialEq)]
pub struct Protocol {
    value: BytesStr,
}

impl Protocol {
    /// Converts a static string to a protocol name.
    pub const fn from_static(value: &'static str) -> Self {
        Self {
            value: BytesStr::from_static(value),
        }
    }

    /// Returns a str representation of the header.
    pub fn as_str(&self) -> &str {
        self.value.as_str()
    }

    pub(crate) fn try_from(bytes: Bytes) -> Result<Self, std::str::Utf8Error> {
        Ok(Self {
            value: BytesStr::try_from(bytes)?,
        })
    }
}

impl<'a> From<&'a str> for Protocol {
    fn from(value: &'a str) -> Self {
        Self {
            value: BytesStr::from(value),
        }
    }
}

impl AsRef<[u8]> for Protocol {
    fn as_ref(&self) -> &[u8] {
        self.value.as_ref()
    }
}

impl fmt::Debug for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.value.fmt(f)
    }
}

/// 请求路径覆盖为 `:path: *`（`OPTIONS *`，RFC 9113 §8.3.1）——P2 vendor 补丁（2026-12-16
/// 用户令 m03973 没有死参数：`OPTIONS *` 原样转发）。上游 h2 0.4.21 无法从 `http::Uri` 表达
/// "带 scheme/authority 但空路径"的绝对 URI（`http` 1.6 会把 absolute URI 的空路径强行补成
/// `/`，见 `http::uri::parse_full`），`Pseudo::request` 也就发不出 `:path: *`。调用方把本类型
/// 放进 `Request::extensions()`，`proto::streams::Streams::send_request`（streams.rs）取出后
/// 传给 `Peer::convert_send_message`，对 OPTIONS 把 `:path` 置为 `*`。
/// 不插入时行为与上游完全一致。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PathStar;

/// 出站 HEADERS 的**帧内顺序与优先级**覆盖（P2 vendor 补丁，上游 h2 0.4.21 无此类型）。
///
/// 为什么需要：上游编码 HEADERS 时伪头顺序固定为 method→scheme→authority→path
/// （`frame/headers.rs` 的 `Iter`），常规头按 `http::HeaderMap` 的哈希顺序输出，且从不
/// 写 PRIORITY 字段（`Headers::encode` 的闭包是 `|_| {}`）。真实浏览器（Chrome/Firefox）
/// 的伪头顺序、常规头顺序与 HEADERS 优先级字段各不相同，对端指纹库能直接看到差异。
///
/// 用法：客户端把本类型放进 `Request::extensions()`，h2 的
/// `Peer::convert_send_message`（client.rs）会取出并交给 `Headers::encode`。
/// 不插入时行为与上游完全一致（顺序/优先级零改动）。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HeaderOrder {
    /// 伪头顺序，元素为不带冒号的名字（如 `method`/`path`）；未列出的伪头按默认顺序补齐。
    pub pseudo: Vec<String>,
    /// 常规头顺序；未列出或不存在的名字忽略，其余按 HeaderMap 原顺序追加。
    pub fields: Vec<String>,
    /// HEADERS 的 PRIORITY 字段：(依赖流 id, 权重 1..=256, 是否独占)；None=不写。
    pub priority: Option<(u32, u16, bool)>,
}
