//! 上游不可达时的错误页（SA3）。
//!
//! 对应 Go 侧 `internal/proxy/errorpage.go` + `errorpage.html` + `errorpage_errno_windows.go`，
//! 以及 `internal/fetchmeta/fetchmeta.go` 的 `IsLikelyUserNavigation`（决定返回 HTML 还是纯文本）。
//!
//! 与 Go 版的差异：
//! - 文案改为中文（Go 版是英文；`docs/需求契约_移植.md` 要求界面/文案中文）。
//! - 错误分类不再依赖 `golang.org/x/sys/windows` 的 WSA 常量，而是用
//!   `io::Error::raw_os_error()` 与错误文本关键字共同判定（Windows 下 hyper 的错误链
//!   会把底层 Winsock 错误码保留在 source 链里，见 `server.rs::os_error_code`）。
//! - 错误码在页面上显式展示（Go 版只放在折叠的 Technical details 里）。

use http::HeaderMap;
use zen_core::types::ReqInfo;

use super::egress::EgressStage;

/// 一次错误响应（状态码 + Content-Type + 正文 + 额外响应头）。
pub struct ErrorPage {
    pub status: u16,
    pub content_type: String,
    pub body: String,
    pub extra_headers: Vec<(String, String)>,
}

/// 上游（源站）不可达时的响应。
///
/// `raw_os_error`：底层 OS 错误码（Windows 上是 Winsock errno，例如 10061 =
/// `WSAECONNREFUSED`）；拿不到时传 `None`，页面仍会展示分类码。
pub fn upstream_error(req: &ReqInfo, err: &str, raw_os_error: Option<i32>) -> ErrorPage {
    upstream_error_with_stage(req, err, raw_os_error, None)
}

/// 同上，但带出站阶段标签（缺陷1）：分类直接读类型字段，**不再靠错误文本猜**。
///
/// `stage` 来自 `server.rs::upstream_error_response` 对错误链的类型 downcast
/// （`egress::stage_of`）。有阶段时以阶段优先定分类码；`None` 时退回原文本分类。
pub fn upstream_error_with_stage(
    req: &ReqInfo,
    err: &str,
    raw_os_error: Option<i32>,
    stage: Option<EgressStage>,
) -> ErrorPage {
    if is_likely_navigation(&req.headers) {
        let (title, message, code) = classify_upstream_error_with_stage(err, raw_os_error, stage);
        return ErrorPage {
            status: 502,
            content_type: "text/html; charset=utf-8".to_string(),
            body: render_html(req, &title, &message, &code, err),
            extra_headers: vec![("Cache-Control".to_string(), "no-store".to_string())],
        };
    }

    // 非导航请求（XHR/图片/脚本等）只回纯文本，避免把 HTML 灌进非文档上下文。
    ErrorPage {
        status: 502,
        content_type: "text/plain; charset=utf-8".to_string(),
        body: format!("Zen 上游请求失败: {err}"),
        extra_headers: vec![("Cache-Control".to_string(), "no-store".to_string())],
    }
}

/// 过滤器处理响应时内部出错的响应（对应 Go `writeFilterError`）。
pub fn filter_error(req: &ReqInfo, err: &str) -> ErrorPage {
    if is_likely_navigation(&req.headers) {
        return ErrorPage {
            status: 502,
            content_type: "text/html; charset=utf-8".to_string(),
            body: render_html(
                req,
                "Zen 处理此页面时出错",
                "Zen 在过滤此页面时遇到了内部错误。重试一次通常可以恢复。",
                "FILTER_ERROR",
                err,
            ),
            extra_headers: vec![("Cache-Control".to_string(), "no-store".to_string())],
        };
    }

    ErrorPage {
        status: 502,
        content_type: "text/plain; charset=utf-8".to_string(),
        body: format!("Zen 过滤失败: {err}"),
        extra_headers: vec![("Cache-Control".to_string(), "no-store".to_string())],
    }
}

/// 是否"用户会看到渲染结果"的导航请求。
///
/// 与 Go `fetchmeta.IsLikelyUserNavigation`（`internal/fetchmeta/fetchmeta.go:33-46`）一致：
/// - `Sec-Fetch-Dest` 为 `document`/`iframe`/`frame` 且 `Sec-Fetch-Mode: navigate` 或
///   `Sec-Fetch-User: ?1`；
/// - 完全没有 `Sec-Fetch-Dest`（明文 HTTP 或旧浏览器）时退回 `Accept` 含 `text/html`。
pub fn is_likely_navigation(headers: &HeaderMap) -> bool {
    let dest = header_str(headers, "Sec-Fetch-Dest");
    let mode = header_str(headers, "Sec-Fetch-Mode");
    let user = header_str(headers, "Sec-Fetch-User");

    match dest {
        Some(d) => {
            let d = d.trim().to_ascii_lowercase();
            let mode_is_navigate = mode
                .map(|m| m.trim().eq_ignore_ascii_case("navigate"))
                .unwrap_or(false);
            let user_is_active = user.map(|u| u.trim() == "?1").unwrap_or(false);
            matches!(d.as_str(), "document" | "iframe" | "frame") && (mode_is_navigate || user_is_active)
        }
        None => headers
            .get("Accept")
            .and_then(|v| v.to_str().ok())
            .map(|a| a.to_ascii_lowercase().contains("text/html"))
            .unwrap_or(false),
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// 上游错误分类：返回 `(标题, 说明, 分类码)`。
///
/// 分类依据 Go `classifyUpstreamError`（`errorpage.go:67-97`），把
/// `windows.WSAECONNREFUSED = 10061` / `WSAECONNRESET = 10054` 以及
/// `std::io::ErrorKind` 的对应关系写在一起，避免依赖平台专用常量。
pub fn classify_upstream_error(err: &str, raw_os_error: Option<i32>) -> (String, String, String) {
    classify_upstream_error_with_stage(err, raw_os_error, None)
}

/// 带阶段标签的分类：`stage=Some(_)` 时按阶段直接定分类码（DNS/TCP/TLS/上游），
/// 不再依赖错误文本；`stage=None` 时保持原文本分类逻辑（兼容旧调用与测试）。
pub fn classify_upstream_error_with_stage(
    err: &str,
    raw_os_error: Option<i32>,
    stage: Option<EgressStage>,
) -> (String, String, String) {
    if let Some(stage) = stage {
        return stage_classification(stage, raw_os_error);
    }
    let lower = err.to_ascii_lowercase();

    // 顺序与 Go 版一致：先判超时，再判"找不到服务器"（两者在错误链里可能同时出现）。
    if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("deadline")
        || raw_os_error == Some(10060) // WSAETIMEDOUT
    {
        return (
            "此网站响应超时".to_string(),
            "服务器没有在限定时间内响应。它可能过载，或你的网络连接有问题。".to_string(),
            "TIMEOUT".to_string(),
        );
    }

    if lower.contains("dns")
        || lower.contains("failed to lookup")
        || lower.contains("name or service not known")
        || lower.contains("no such host")
        || raw_os_error == Some(11001) // WSAHOST_NOT_FOUND
    {
        return (
            "找不到服务器".to_string(),
            "Zen 无法在这个地址上找到服务器。请检查地址是否拼写正确，或稍后重试。".to_string(),
            "DNS_FAILED".to_string(),
        );
    }

    if lower.contains("refused")
        || raw_os_error == Some(10061) // WSAECONNREFUSED
    {
        return (
            "连接被拒绝".to_string(),
            "服务器拒绝了连接。该站点可能已宕机，或它不接受这个端口的连接。".to_string(),
            "CONN_REFUSED".to_string(),
        );
    }

    if lower.contains("reset") || raw_os_error == Some(10054) /* WSAECONNRESET */
    {
        return (
            "连接被重置".to_string(),
            "到服务器的连接被中断。这通常是临时性的，重试即可。".to_string(),
            "CONN_RESET".to_string(),
        );
    }

    if lower.contains("tls")
        || lower.contains("certificate")
        || lower.contains("handshake")
        || lower.contains("ssl")
    {
        return (
            "安全连接失败".to_string(),
            "Zen 无法与此站点建立安全连接。重试可能会以不经 Zen 过滤的方式重新连接。".to_string(),
            "TLS_FAILED".to_string(),
        );
    }

    (
        "无法访问此网站".to_string(),
        "Zen 无法连接到服务器。请检查你的网络连接，或稍后重试。".to_string(),
        "UPSTREAM_ERROR".to_string(),
    )
}

/// 四类出站阶段的错误页分类（标题、说明、分类码）。
fn stage_classification(
    stage: EgressStage,
    raw_os_error: Option<i32>,
) -> (String, String, String) {
    match stage {
        EgressStage::Dns => (
            "找不到服务器".to_string(),
            "DNS 解析失败：Zen 无法解析这个域名。请检查网址拼写、DNS 设置或网络连接。"
                .to_string(),
            "DNS_FAILED".to_string(),
        ),
        // TCP 阶段内部仍按**结构化 OS 码**细分（不靠错误文本）：
        // 10061=WSAECONNREFUSED、10060=WSAETIMEDOUT，其余归"连接失败"。
        EgressStage::Tcp => match raw_os_error {
            Some(10061) => (
                "连接被拒绝".to_string(),
                "服务器拒绝了连接。该站点可能已宕机，或它不接受这个端口的连接。".to_string(),
                "CONN_REFUSED".to_string(),
            ),
            Some(10060) => (
                "此网站响应超时".to_string(),
                "服务器没有在限定时间内响应。它可能过载，或你的网络连接有问题。".to_string(),
                "TIMEOUT".to_string(),
            ),
            _ => (
                "无法连接到服务器".to_string(),
                "域名解析成功，但 TCP 连接建立失败（端口未监听、被防火墙拦截或网络不可达）。"
                    .to_string(),
                "TCP_CONNECT_FAILED".to_string(),
            ),
        },
        EgressStage::Tls => (
            "安全连接失败".to_string(),
            "TCP 已建立，但 TLS 握手失败（证书不受信任、协议/ALPN 不匹配或对端中断）。"
                .to_string(),
            "TLS_FAILED".to_string(),
        ),
        EgressStage::Upstream => (
            "上游代理返回错误".to_string(),
            "Zen 的上游代理拒绝或中断了到该站点的通道（CONNECT 非 2xx 或响应异常）。"
                .to_string(),
            "UPSTREAM_ERROR".to_string(),
        ),
    }
}

/// 渲染中文错误页。含目标主机、分类码、URL 与原始错误文本。
fn render_html(
    req: &ReqInfo,
    title: &str,
    message: &str,
    code: &str,
    detail: &str,
) -> String {
    let host = req.host();
    let url = req.full_url();
    let method = req.method_str();
    let detail = html_escape(detail);
    let url_escaped = html_escape(&url);
    let host_escaped = html_escape(host);
    let title_escaped = html_escape(title);
    let message_escaped = html_escape(message);

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<title>{title}</title>
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Cache-Control" content="no-store" />
<style>
body {{ font-family: "Segoe UI", "Microsoft YaHei", -apple-system, sans-serif; background: #f6f7fb; margin: 0; color: #111; }}
.wrap {{ max-width: 760px; margin: 7vh auto; padding: 24px; }}
.card {{ background: #fff; border-radius: 12px; box-shadow: 0 2px 14px rgba(0,0,0,.06); padding: 28px; }}
h1 {{ margin: 0 0 12px; font-size: 22px; }}
code, pre {{ background: #f3f4f6; border-radius: 6px; padding: 2px 6px; }}
pre {{ padding: 10px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }}
details {{ margin-top: 16px; }}
summary {{ cursor: pointer; }}
.actions {{ margin-top: 24px; display: flex; gap: 12px; flex-wrap: wrap; }}
.btn {{ appearance: none; border: 0; border-radius: 8px; padding: 10px 14px; background: #2d6cdf; color: #fff; font: inherit; text-decoration: none; display: inline-block; cursor: pointer; }}
.btn.secondary {{ background: #e5e7eb; color: #111; }}
</style>
</head>
<body>
<div class="wrap"><div class="card">
<h1>{title}</h1>
<p>{message}</p>
<p><strong>目标主机：</strong><code>{host}</code></p>
<p><strong>错误码：</strong><code>{code}</code></p>
<div class="actions">
<a class="btn" href="{url}">重试</a>
<button type="button" class="btn secondary" onclick="window.history.back()">返回上一页</button>
</div>
<details>
<summary>技术细节</summary>
<pre>请求：{method} {url}
目标主机：{host}
分类码：{code}
原始错误：{detail}</pre>
</details>
</div></div>
</body>
</html>
"#,
        title = title_escaped,
        message = message_escaped,
        host = host_escaped,
        code = html_escape(code),
        url = url_escaped,
        method = html_escape(method),
        detail = detail,
    )
}

/// 最小 HTML 转义（错误文本/URL 可能含 `<`、`&` 等）。
fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use zen_core::types::ReqInfo;

    fn nav_req(url: &str) -> ReqInfo {
        let mut req = ReqInfo::get(url);
        req.set_header("Sec-Fetch-Dest", "document");
        req.set_header("Sec-Fetch-Mode", "navigate");
        req
    }

    #[test]
    fn navigation_html_contains_host_and_code() {
        let req = nav_req("http://broken.example.test:8081/page");
        let page = upstream_error(&req, "tcp connect error: Connection refused (os error 10061)", Some(10061));
        assert_eq!(page.status, 502);
        assert!(page.content_type.starts_with("text/html"));
        assert!(page.body.contains("broken.example.test"), "目标主机缺失");
        assert!(page.body.contains("CONN_REFUSED"), "分类码缺失");
        assert!(page.body.contains("连接被拒绝"), "中文标题缺失");
        assert!(page.body.contains("10061"), "原始错误码缺失");
    }

    #[test]
    fn non_navigation_is_plain_text() {
        let req = ReqInfo::get("http://broken.example.test/x.png");
        let page = upstream_error(&req, "connect failed", None);
        assert_eq!(page.status, 502);
        assert!(page.content_type.starts_with("text/plain"));
        assert!(page.body.contains("connect failed"));
    }

    #[test]
    fn accept_header_fallback_for_plain_http() {
        let mut req = ReqInfo::get("http://example.test/");
        req.set_header("Accept", "text/html,application/xhtml+xml");
        assert!(is_likely_navigation(&req.headers));
        let req2 = ReqInfo::get("http://example.test/");
        assert!(!is_likely_navigation(&req2.headers));
    }

    #[test]
    fn classification_follows_go_order() {
        assert_eq!(classify_upstream_error("operation timed out", None).2, "TIMEOUT");
        assert_eq!(classify_upstream_error("Connection refused", None).2, "CONN_REFUSED");
        assert_eq!(classify_upstream_error("dns error", None).2, "DNS_FAILED");
        assert_eq!(classify_upstream_error("tls handshake failure", None).2, "TLS_FAILED");
        assert_eq!(classify_upstream_error("boom", None).2, "UPSTREAM_ERROR");
    }
}
