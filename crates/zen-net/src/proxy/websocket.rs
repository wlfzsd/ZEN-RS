//! WebSocket 升级透传（SA3）。
//!
//! 对应 Go `internal/proxy/websocket.go`：
//! hijack 客户端连接 → 连源站（wss 时 TLS）→ 原样写握手请求 → 读后端响应 → 原样写回客户端 →
//! 双向字节透传。
//!
//! Rust/hyper 版：
//! - 客户端侧的升级用 `hyper::upgrade::on(&mut req)`（101 响应由 hyper 写完后完成）；
//! - 源站侧用 `hyper::upgrade::on(&mut resp)`（101 响应读完后完成）；
//! - 两侧都包成 [`UpgradedIo`] 再交给 `tokio::io::copy_bidirectional`；
//! - 后端拒绝升级（非 101）时，把后端响应原样回给客户端（与 Go `resp.Write` 一致）。
//!
//! 与 Go 的差异：Go 直接 hijack 后手写请求/响应；这里借助 hyper 客户端解析响应，
//! 但**出站握手头优先按入站原始字节重放**（h1 入站捕获到 [`RawHead`] 时只做协议必需的
//! 最小改写：请求行转 origin-form、去掉给代理的 `Proxy-*`，Host/头序/大小写/OWS/重复行/
//! `Connection`/`Upgrade` 原位原值保留）；无原始头或不可重放形态（h2 入站、HTTP/1.0、
//! 带请求体等）才回退重建，重建同样保留 Host 原值、`Connection`/`Upgrade` 原值和头名大小写。
//! 因此 `Connection`/`Upgrade` 等 hop-by-hop 头在握手请求/响应里必须保留（不能走
//! `remove_hop_headers`）。

use std::sync::Arc;

use http::header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING, UPGRADE};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version};
use hyper::body::Incoming;
use hyper::ext::HeaderCaseMap;
use zen_core::{zlog_debug, zlog_warn};

use super::connect;
use super::server::raw_head::{BodyFraming, RawHead};
use super::server::{self, BoxErr, ProxyCtx, RespBody};
use super::{BoxedStream, UpgradedIo};

/// WebSocket 握手的目标源站。
pub struct Target {
    pub host: String,
    pub port: u16,
    /// 是否用 TLS 连源站（`wss://`）。注意这与"客户端侧是否 MITM"无关：
    /// 明文 `ws://` 走代理时 `secure=false`；MITM 内层的 `wss://` 为 `true`。
    pub secure: bool,
}

/// `Connection: Upgrade` + `Upgrade: websocket`（大小写不敏感）。
///
/// 与 Go `internal/proxy/websocket.go:34-45` 的 `isWS` 一致。
pub fn is_websocket(headers: &HeaderMap) -> bool {
    let upgrade = headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let connection = headers
        .get(CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    upgrade.contains("websocket")
        && connection
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

/// 处理一次 WebSocket 握手（调用前请求已过 `handle_request` 过滤；`direct=true` 时
/// 调用方未调用过滤器——按应用分流 direct 的应用跳过过滤）。
///
/// `direct=true` 时源站用 [`ProxyCtx::dial_direct`] 拨号：完全不经过上游链。
pub(crate) async fn handle(
    ctx: Arc<ProxyCtx>,
    mut req: Request<Incoming>,
    target: Target,
    direct: bool,
) -> Response<RespBody> {
    // 客户端升级句柄：一旦 101 响应写回，hyper 会把底层 IO 交给这个 future。
    let on_client = hyper::upgrade::on(&mut req);
    let path_q = {
        let uri = req.uri();
        uri.path_and_query()
            .map(|p| p.as_str().to_string())
            // 防御: 握手请求理论上必有路径；空 URI 按 "/" 处理。
            //   依据: Go `internal/proxy/websocket.go:56` 用 req.URL 原样 Write，
            //   移除: 内层请求不再可能出现空 path。
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "/".to_string())
    };

    // 2026-12-16 用户令（m03973 没有死参数）：h1 入站捕获到原始握手头时按原字节重放（只做协议
    // 必需的最小改写：请求行转 origin-form、去掉给代理的 Proxy-*）；h2 入站/捕获缺失/不可重放
    // 形态（HTTP/1.0、带请求体等）回退重建。
    let raw = req.extensions().get::<RawHead>().cloned();
    let raw_plan = raw
        .as_ref()
        .and_then(|raw| build_raw_handshake_plan(raw, &path_q));

    let outbound = match build_handshake_request(
        req.method().clone(),
        req.headers(),
        &target,
        &path_q,
        req.extensions(),
    ) {
        Ok(request) => request,
        Err(e) => {
            zlog_warn!(
                "WebSocket 握手请求构造失败（{}:{}）: {e}",
                target.host, target.port
            );
            return server::plain_response(StatusCode::BAD_REQUEST, "Zen: WebSocket 握手请求非法");
        }
    };
    // WebSocket 握手没有正文（RFC 6455 §4.1）；与 Go `req.Write` 一致，不转发请求体。

    let stream = match if direct {
        ctx.dial_direct(&target.host, target.port).await
    } else {
        ctx.dial_target(&target.host, target.port).await
    } {
        Ok(stream) => stream,
        Err(e) => {
            zlog_warn!(
                "WebSocket 目标 {}:{} 连接失败: {e}",
                target.host, target.port
            );
            ctx.opts.stats.errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return server::plain_response(StatusCode::BAD_GATEWAY, "Zen: WebSocket 目标不可达（502）");
        }
    };
    let stream: BoxedStream = if target.secure {
        // 与 forward 的 https 分支一致：镜像握手失败后重拨 + 用同款 Chrome 镜像 ClientHello 重试 1 次。
        let handshake_started = std::time::Instant::now();
        let tls = match ctx.tls_connect(stream, &target.host, target.port).await {
            Ok(tls) => Ok(tls),
            Err(first) => {
                ctx.tls_retry(
                    &target.host,
                    target.port,
                    direct,
                    first,
                    handshake_started.elapsed(),
                )
                .await
            }
        };
        match tls {
            Ok(tls) => Box::new(tls),
            Err(e) => {
                zlog_warn!(
                    "WebSocket 目标 {}:{} 的 TLS 握手失败: {e}",
                    target.host, target.port
                );
                ctx.opts.stats.errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return server::plain_response(
                    StatusCode::BAD_GATEWAY,
                    "Zen: WebSocket 目标 TLS 连接失败（502）",
                );
            }
        }
    } else {
        stream
    };

    // 2026-12-16 用户令（m03973 没有死参数）：不再改写/挪动 Connection、Upgrade——原字节重放
    // 路径原位原值保留；重建路径同样保留入站原值（缺失时才按协议补 `Upgrade: websocket`）。
    let raw_bytes = raw_plan.as_ref().map(Vec::len);
    zlog_debug!(
        "WebSocket {}:{} 握手出站方式={}（头字节={}）",
        target.host,
        target.port,
        if raw_bytes.is_some() {
            "raw_replay"
        } else {
            "rebuild"
        },
        raw_bytes.unwrap_or(0)
    );

    let mut response = match server::send_origin_request_with_raw(
        stream,
        outbound,
        ctx.opts.timeouts.response_header,
        raw_plan,
    )
    .await
    {
        Ok(response) => response,
        Err(e) => {
            zlog_warn!(
                "WebSocket 握手转发到 {}:{} 失败: {e}",
                target.host, target.port
            );
            ctx.opts.stats.errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return server::plain_response(StatusCode::BAD_GATEWAY, "Zen: WebSocket 握手失败（502）");
        }
    };

    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        // 后端拒绝升级（例如 401/404）：按普通响应对待，去掉 hop-by-hop 头与正文长度后回给客户端。
        let status = response.status();
        let mut headers = response.headers().clone();
        server::remove_hop_headers(&mut headers);
        // 上限与普通响应一致（N-13）：拒升级的响应也可能是任意大体积，
        // 无上限 collect 会让对端用一条 101 之外的响应吃光内存。
        let (body, truncated) = server::collect_incoming_capped(
            response.into_body(),
            server::MAX_BUFFERED_RESPONSE,
            "WebSocket 拒绝响应",
        )
        .await;
        if truncated {
            zlog_warn!(
                "WebSocket 拒绝响应正文超过 {} 字节，已截断",
                server::MAX_BUFFERED_RESPONSE
            );
        }
        headers.remove(CONTENT_LENGTH);
        let body_len = body.len();
        if let Ok(value) = HeaderValue::from_str(&body_len.to_string()) {
            headers.insert(CONTENT_LENGTH, value);
        }
        return server::build_response(
            status.as_u16(),
            headers,
            server::full_body(body),
        );
    }

    // 101：复制后端握手响应头（保留 Upgrade/Connection/Sec-WebSocket-*）。
    let mut accept_headers = response.headers().clone();
    accept_headers.remove(CONTENT_LENGTH);
    accept_headers.remove(TRANSFER_ENCODING);
    let on_backend = hyper::upgrade::on(&mut response);

    let host = target.host.clone();
    let port = target.port;
    // spawn 会按值捕获 `host`；给 spawn 之后的日志留一份副本。
    let host_for_log = host.clone();
    tokio::spawn(async move {
        let client_upgraded = match on_client.await {
            Ok(upgraded) => upgraded,
            Err(e) => {
                zlog_warn!("WebSocket {host}:{port} 客户端升级失败: {e}");
                return;
            }
        };
        let backend_upgraded = match on_backend.await {
            Ok(upgraded) => upgraded,
            Err(e) => {
                zlog_warn!("WebSocket {host}:{port} 源站升级失败: {e}");
                return;
            }
        };
        let mut client = UpgradedIo::new(client_upgraded);
        let mut backend = UpgradedIo::new(backend_upgraded);
        match tokio::io::copy_bidirectional(&mut client, &mut backend).await {
            Ok((from_client, from_backend)) => zlog_debug!(
                "WebSocket {host}:{port} 关闭（客户端→源站 {from_client} 字节，源站→客户端 {from_backend} 字节）"
            ),
            Err(e) => zlog_debug!("WebSocket {host}:{port} 隧道结束: {e}"),
        }
    });

    zlog_debug!("WebSocket {host_for_log}:{port} 升级成功（101 透传）");
    let mut switching = Response::new(super::empty_body());
    *switching.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *switching.headers_mut() = accept_headers;
    switching
}

/// 构造发给源站的握手请求（origin-form），保留 Upgrade/Connection 等升级头。
///
/// 2026-12-16 用户令（m03973 没有死参数）：重建路径也尽量用原请求细节——
/// `Host` 有原值就原值保留（含显式端口/大小写/尾点），缺失才按目标补；
/// `Connection`/`Upgrade`/`Sec-WebSocket-*` 等原值原序保留（不再覆盖成 `Upgrade`/`websocket`、
/// 也不 remove+insert 挪位置）；只清代理专用头 `Proxy-*` 与握手无体的分帧头。
/// 入站 `HeaderCaseMap` 扩展随请求带给出站 h1 编码器，保留原头名大小写。
fn build_handshake_request(
    method: Method,
    headers: &HeaderMap,
    target: &Target,
    path_q: &str,
    extensions: &http::Extensions,
) -> Result<Request<RespBody>, BoxErr> {
    let default_port = if target.secure { 443 } else { 80 };
    let mut builder = Request::builder()
        .method(method)
        .uri(path_q.to_string())
        .version(Version::HTTP_11);
    if !headers.contains_key(HOST) {
        builder = builder.header(
            HOST,
            HeaderValue::from_str(&connect::format_authority(
                &target.host,
                target.port,
                default_port,
            ))
            .map_err(|e| server::boxed_err(format!("WebSocket Host 头非法: {e}")))?,
        );
    }
    for (name, value) in headers.iter() {
        // 只清理代理专用头与握手无体的分帧头；Connection/Upgrade/Sec-WebSocket-* 原样保留。
        if matches!(
            name.as_str(),
            "proxy-connection"
                | "proxy-authorization"
                | "proxy-authenticate"
                | "transfer-encoding"
                | "content-length"
        ) {
            continue;
        }
        builder = builder.header(name, value);
    }
    let mut request = builder
        .body(super::empty_body())
        .map_err(|e| server::boxed_err(format!("构造 WebSocket 握手请求失败: {e}")))?;
    // h1 入站（hyper `preserve_header_case(true)`）带原始头名大小写映射；h2 入站无此扩展时
    // hyper 按 Title-Case 输出（协议上 h2 头名恒小写，无法还原）。
    if let Some(case_map) = extensions.get::<HeaderCaseMap>() {
        request.extensions_mut().insert(case_map.clone());
    }
    Ok(request)
}

/// 从入站原始头构造发往源站的握手字节（原字节重放，只做协议必需的最小改写）。
///
/// 保留：请求行（origin-form 时逐字节；absolute-form 仅把目标换成 origin-form 的原始 path/query）、
/// `Host` 原值（含显式端口/大小写/尾点）、全部头行的原顺序/大小写/OWS/重复行、`Connection` 与
/// `Upgrade` 原位置原值、`Sec-WebSocket-*` 原值。
/// 仅去掉给代理的 `Proxy-Authorization`/`Proxy-Connection`/`Proxy-Authenticate`。
///
/// 返回 `None` 表示不满足原样重放前提（非 HTTP/1.1、Host 缺失或重复、带请求体、目标不可转
/// origin-form 或与 hyper 解析出的路径不一致）→ 调用方回退 [`build_handshake_request`] 重建。
fn build_raw_handshake_plan(raw: &RawHead, path_q: &str) -> Option<Vec<u8>> {
    if raw.meta.version.as_ref() != b"HTTP/1.1" {
        return None;
    }
    // 源站 HTTP/1.1 必须恰有一个 Host；缺失/重复交给重建路径（重建会按目标补 Host）。
    if raw.meta.host_count != 1 {
        return None;
    }
    // WebSocket 握手没有正文（RFC 6455 §4.1）；有体形态不原样重放（重建路径会去掉分帧头）。
    // `Content-Length: 0` 无体且原行保留无害。
    if !matches!(
        raw.meta.framing,
        BodyFraming::None | BodyFraming::ContentLength(0)
    ) {
        return None;
    }
    let target = raw.meta.target.as_ref();
    let is_absolute = is_absolute_form_target(target);
    let origin_target: Vec<u8> = if target.starts_with(b"/") {
        target.to_vec()
    } else if is_absolute {
        origin_form_from_absolute_target(target)?
    } else {
        // 非 origin-form/absolute-form（如 authority-form、`*`）：WebSocket 握手不用，回退重建。
        return None;
    };
    // 必须与 hyper 解析出的目标一致，防止发往与路由/校验不同的路径。
    if origin_target.as_slice() != path_q.as_bytes() {
        return None;
    }
    let block = raw.bytes.strip_suffix(&b"\r\n\r\n"[..])?;
    let lines = split_head_lines(block);
    if lines.is_empty() {
        return None;
    }
    let request_line: Vec<u8> = if is_absolute {
        // absolute-form → origin-form：只重写目标，保留 method 与 version 原字节。
        let mut line = Vec::with_capacity(raw.meta.method.len() + origin_target.len() + 12);
        line.extend_from_slice(&raw.meta.method);
        line.push(b' ');
        line.extend_from_slice(&origin_target);
        line.push(b' ');
        line.extend_from_slice(&raw.meta.version);
        line
    } else {
        // 已是 origin-form：请求行逐字节保留（方法/目标/版本/空格原样）。
        lines[0].to_vec()
    };
    let mut out = Vec::with_capacity(raw.bytes.len() + 16);
    out.extend_from_slice(&request_line);
    out.extend_from_slice(b"\r\n");
    for line in &lines[1..] {
        let colon = line.iter().position(|&b| b == b':')?;
        let name = trim_ascii(&line[..colon]);
        if name.is_empty() {
            return None;
        }
        let lower = name.to_ascii_lowercase();
        // 只去掉给代理的凭据/连接头；其余行（含重复行/非规范 OWS/空值）逐字节原位保留。
        if matches!(
            lower.as_slice(),
            b"proxy-authorization" | b"proxy-connection" | b"proxy-authenticate"
        ) {
            continue;
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Some(out)
}

/// 把 absolute-form 目标（`http://host[:port]/path?query`）转为 origin-form，保留原始
/// path/query 字节（不做 `.`/`..`、百分号编码或大小写归一化）。只接受 http/https。
fn origin_form_from_absolute_target(target: &[u8]) -> Option<Vec<u8>> {
    let scheme_end = target.windows(3).position(|w| w == b"://")?;
    let scheme = &target[..scheme_end];
    if !scheme.eq_ignore_ascii_case(b"http") && !scheme.eq_ignore_ascii_case(b"https") {
        return None;
    }
    let after = &target[scheme_end + 3..];
    // authority 到第一个 '/' 或 '?' 结束；空 authority（`http:///path`）不接受。
    match after.iter().position(|&b| b == b'/' || b == b'?') {
        Some(0) => None,
        Some(i) if after[i] == b'/' => Some(after[i..].to_vec()),
        Some(i) => {
            // 只有 query：origin-form 需要以 '/' 开头（`http://host?x` → `/?x`）。
            let mut out = Vec::with_capacity(after.len() - i + 1);
            out.push(b'/');
            out.extend_from_slice(&after[i..]);
            Some(out)
        }
        None => Some(b"/".to_vec()),
    }
}

/// 判断请求目标是否 absolute-form（`http(s)://...`，scheme 大小写不敏感）。
fn is_absolute_form_target(target: &[u8]) -> bool {
    let Some(scheme_end) = target.windows(3).position(|w| w == b"://") else {
        return false;
    };
    let scheme = &target[..scheme_end];
    scheme.eq_ignore_ascii_case(b"http") || scheme.eq_ignore_ascii_case(b"https")
}

/// 把去掉结尾 CRLFCRLF 的头块按行切开（每行不含结尾 CR）。
fn split_head_lines(block: &[u8]) -> Vec<&[u8]> {
    block
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(&b"\r"[..]).unwrap_or(line))
        .collect()
}

/// 去掉首尾 SP/HTAB（只用于解析头名边界，不改原始行字节）。
fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b' ' || first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::server::raw_head::RawHeadCapture;

    fn capture(raw: &[u8]) -> RawHead {
        let cap = RawHeadCapture::new();
        cap.feed(raw);
        cap.take_head().expect("fixture must yield a complete header")
    }

    const KEY: &str = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    const VER: &str = "Sec-WebSocket-Version: 13\r\n";

    #[test]
    fn raw_plan_origin_form_keeps_every_line_except_proxy_headers() {
        let raw = format!(
            "GET /ws?raw=../x%2Fy HTTP/1.1\r\n\
             Host: LocalHost:8080\r\n\
             X-Dup: 1\r\n\
             Connection: keep-alive, Upgrade\r\n\
             Upgrade: websocket\r\n\
             X-Dup: 2\r\n\
             X-Empty:\r\n\
             X-Padded:   padded value   \r\n\
             Proxy-Connection: keep-alive\r\n\
             Proxy-Authorization: Basic abc\r\n\
             PROXY-AUTHENTICATE: Basic\r\n\
             Cookie: a=b\r\n\
             {KEY}{VER}\r\n"
        );
        let head = capture(raw.as_bytes());
        let plan = build_raw_handshake_plan(&head, "/ws?raw=../x%2Fy").expect("raw replay plan");
        let expected = format!(
            "GET /ws?raw=../x%2Fy HTTP/1.1\r\n\
             Host: LocalHost:8080\r\n\
             X-Dup: 1\r\n\
             Connection: keep-alive, Upgrade\r\n\
             Upgrade: websocket\r\n\
             X-Dup: 2\r\n\
             X-Empty:\r\n\
             X-Padded:   padded value   \r\n\
             Cookie: a=b\r\n\
             {KEY}{VER}\r\n"
        );
        assert_eq!(String::from_utf8(plan).unwrap(), expected);
    }

    #[test]
    fn raw_plan_absolute_form_only_rewrites_target() {
        let raw = format!(
            "GET http://LocalHost:8080/a/../ws?raw=../x%2Fy HTTP/1.1\r\n\
             Host: LocalHost:8080\r\n\
             Connection: keep-alive, Upgrade\r\n\
             Upgrade: websocket\r\n\
             {KEY}{VER}\r\n"
        );
        let head = capture(raw.as_bytes());
        let plan = build_raw_handshake_plan(&head, "/a/../ws?raw=../x%2Fy").expect("plan");
        let expected = format!(
            "GET /a/../ws?raw=../x%2Fy HTTP/1.1\r\n\
             Host: LocalHost:8080\r\n\
             Connection: keep-alive, Upgrade\r\n\
             Upgrade: websocket\r\n\
             {KEY}{VER}\r\n"
        );
        assert_eq!(String::from_utf8(plan).unwrap(), expected);
    }

    #[test]
    fn raw_plan_accepts_uppercase_scheme_absolute_form() {
        let raw = format!(
            "GET HTTP://LocalHost:8080/x HTTP/1.1\r\n\
             Host: LocalHost:8080\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             {KEY}{VER}\r\n"
        );
        let head = capture(raw.as_bytes());
        let plan = build_raw_handshake_plan(&head, "/x").expect("plan");
        assert!(plan.starts_with(b"GET /x HTTP/1.1\r\nHost: LocalHost:8080\r\n"));
    }

    #[test]
    fn raw_plan_rejects_non_replayable_handshakes() {
        let cases: &[(&str, &str, &str)] = &[
            (
                "HTTP/1.0",
                &format!("GET /ws HTTP/1.0\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{KEY}{VER}\r\n"),
                "/ws",
            ),
            (
                "host missing",
                &format!("GET /ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{KEY}{VER}\r\n"),
                "/ws",
            ),
            (
                "host duplicated",
                &format!("GET /ws HTTP/1.1\r\nHost: a\r\nHost: b\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{KEY}{VER}\r\n"),
                "/ws",
            ),
            (
                "body framing",
                &format!("GET /ws HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{KEY}{VER}\r\n"),
                "/ws",
            ),
            (
                "target mismatch",
                &format!("GET /ws?x=1 HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{KEY}{VER}\r\n"),
                "/ws",
            ),
            (
                "asterisk-form",
                &format!("OPTIONS * HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{KEY}{VER}\r\n"),
                "*",
            ),
        ];
        for (label, raw, path_q) in cases {
            let head = capture(raw.as_bytes());
            assert!(
                build_raw_handshake_plan(&head, path_q).is_none(),
                "{label} 应回退重建"
            );
        }
    }

    #[test]
    fn raw_plan_keeps_zero_content_length_line() {
        let raw = format!(
            "GET /ws HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{KEY}{VER}\r\n"
        );
        let head = capture(raw.as_bytes());
        let plan = build_raw_handshake_plan(&head, "/ws").expect("Content-Length: 0 可原样重放");
        assert!(plan.starts_with(b"GET /ws HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n"));
    }

    #[test]
    fn absolute_target_to_origin_form_table() {
        let ok: &[(&[u8], &[u8])] = &[
            (b"http://h", b"/"),
            (b"http://h?x=1", b"/?x=1"),
            (b"https://h/a/../b?q=%2F", b"/a/../b?q=%2F"),
            (b"HTTP://h/p", b"/p"),
            (b"http://h/a://b", b"/a://b"),
            (b"http://[::1]:8443/ws", b"/ws"),
        ];
        for (input, want) in ok {
            assert_eq!(
                origin_form_from_absolute_target(input).as_deref(),
                Some(*want),
                "input={}",
                String::from_utf8_lossy(input)
            );
        }
        for bad in [&b"ws://h/p"[..], b"http:///p", b"/relative", b""] {
            assert!(
                origin_form_from_absolute_target(bad).is_none(),
                "bad={}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
