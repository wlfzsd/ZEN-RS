//! 2026-12-15 用户令（T5 / S-B5.2）：HTTP/2 入站 1xx 中间响应回传 —— vendor 最小补丁新增类型。
//!
//! 背景：hyper 1.13.1 的 h2 服务端在 `proto/h2/server.rs::H2Stream` 里私有持有
//! `h2::server::SendResponse`，只在最终响应时调用 `send_response`，没有在最终响应前
//! 发送 1xx 中间响应的公开 API。本补丁只做两件事：
//! 1. 本模块提供可挂在**最终响应** `extensions` 上的 [`InformationalResponses`]（按序的一组
//!    [`InformationalResponse`]：状态码 + 头）；
//! 2. `proto/h2/server.rs` 在 `send_response` 之前取出该扩展，逐条调用
//!    `h2::server::SendResponse::send_informational`（每流独立、顺序保持、不改变流状态）。
//!
//! 仅 h2 服务端消费该扩展；h1 服务端忽略它（h1 入站 1xx 仍走既有 `on_informational` +
//! 入站写侧队列，不经过本类型）。

use http::{HeaderMap, StatusCode};

/// 单条 1xx 中间响应（状态码 + 头）。
#[derive(Clone, Debug)]
pub struct InformationalResponse {
    status: StatusCode,
    headers: HeaderMap,
}

impl InformationalResponse {
    /// 构造一条 1xx 中间响应（状态码原样保存，消费端再校验是否为 1xx 且非 101）。
    pub fn new(status: StatusCode, headers: HeaderMap) -> Self {
        Self { status, headers }
    }

    /// 状态码（100/103 等）。
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// 响应头（已按 h2 规则过滤逐跳头前的上游 1xx 头）。
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }
}

/// 挂在最终响应扩展上的一组 1xx 中间响应。
///
/// h2 服务端在发送最终响应之前按 `items` 顺序逐条发出；未附带本扩展（或为空）时行为与
/// stock hyper 完全一致。
#[derive(Clone, Debug, Default)]
pub struct InformationalResponses {
    items: Vec<InformationalResponse>,
}

impl InformationalResponses {
    /// 按给定顺序构造一组 1xx 中间响应。
    pub fn new(items: Vec<InformationalResponse>) -> Self {
        Self { items }
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// 条目数。
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// 按发送顺序遍历。
    pub fn iter(&self) -> impl Iterator<Item = &InformationalResponse> {
        self.items.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn informational_responses_preserve_order_and_headers() {
        let mut first = HeaderMap::new();
        first.insert("link", "</a.css>; rel=preload".parse().unwrap());
        let mut second = HeaderMap::new();
        second.insert("x-early", "1".parse().unwrap());
        let set = InformationalResponses::new(vec![
            InformationalResponse::new(StatusCode::EARLY_HINTS, first),
            InformationalResponse::new(StatusCode::CONTINUE, second),
        ]);
        assert_eq!(set.len(), 2);
        assert!(!set.is_empty());
        let statuses: Vec<u16> = set.iter().map(|item| item.status().as_u16()).collect();
        assert_eq!(statuses, vec![103, 100]);
        assert_eq!(
            set.iter().next().unwrap().headers().get("link").unwrap(),
            "</a.css>; rel=preload"
        );
    }
}
