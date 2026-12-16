//! 本地端点（`local.irbis.sh`）：代理自身直接应答的 noop 资源（SA3 扩展）。
//!
//! 背景：`zen-rules` 的 `$redirect=noopjs` 等修饰符会把命中的子资源改写成
//! 302 → `http://local.irbis.sh/noop.js`（约定见任务书与
//! `crates/zen-rules/src/modifier/redirect.rs`）。这个域名在公网没有解析，任何
//! DNS 查询 / 上游连接都会失败，因此必须由**代理本进程**应答。
//!
//! 对齐 Go 侧（`zen-desktop/internal/proxy/proxy.go`）：
//! - 明文请求先判本地端点，命中即由本地处理器服务并跳过过滤器（`:200-206`）；
//! - CONNECT 在一切"会 dial 上游"的分支之前先判本地端点（`:312-329`），MITM 内层
//!   直接挂本地处理器（`:380-388`）。
//!
//! 与 Go 的差异（任务书要求）：
//! - Go 的本地处理器只服务 asset（`internal/asset/handler.go`），本文件按任务约定新增
//!   `$redirect` 用的 noop 资源表；
//! - Go 的本地端点无条件 MITM；这里在"不应解密"（无证书能力 / 忽略列表 / 运行期透明
//!   列表）时退化为"纯隧道 + 本地 HTTP/1.1"（任务书路径 3），两条路径都不 dial 上游。
//!
//! 本模块只做纯映射（host / 请求目标 → 固定响应），不碰网络与过滤器，便于单元测试。

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderValue, Method, Response, StatusCode};
use zen_core::constants::LOCAL_ENDPOINT_HOST;
use zen_core::exemption::Exemption;

use super::empty_body;
use super::server::{full_body, RespBody};
use super::RequestFilter;

/// 1x1 全透明 GIF（GIF89a，43 字节）。
///
/// 结构（按 GIF89a 规范逐段，共 43 字节）：
/// 文件头 6（`GIF89a`）+ 逻辑屏描述符 7（宽 1 / 高 1 / 有全局调色板）+ 全局调色板 6
/// （黑、白两色）+ 图形控制扩展 8（GCE，置"透明色"标志、透明色索引 0）+ 图像描述符 10
/// （左上角 0,0 / 宽高 1x1 / 无局部调色板）+ LZW 图像数据 5（最小码长 2 + 2 字节数据 +
/// 块终止符）+ 文件尾 1（`0x3B`）。
///
/// 依据：GIF89a 规范（Graphic Control Extension 的 transparent color flag）手工构造，
/// 未从外部文件拷贝；`tests` 里断言长度 43、`GIF89a` 头与 `0x3B` 文件尾。
pub const TRANSPARENT_GIF_1X1: [u8; 43] = [
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, // "GIF89a"
    0x01, 0x00, // 逻辑屏宽 1
    0x01, 0x00, // 逻辑屏高 1
    0x80, 0x00, 0x00, // 全局调色板标志：2 色、每色 3 字节
    0x00, 0x00, 0x00, // 调色板[0]：黑
    0xFF, 0xFF, 0xFF, // 调色板[1]：白
    0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, // 图形控制扩展：透明色索引 0
    0x2C, // 图像描述符
    0x00, 0x00, 0x00, 0x00, // 图像左上角 (0,0)
    0x01, 0x00, 0x01, 0x00, // 图像宽高 1x1
    0x00, // 无局部调色板
    0x02, 0x02, 0x44, 0x01, 0x00, // LZW 最小码长 2 + 2 字节数据 + 块终止符
    0x3B, // 文件尾
];

/// 资源表里 `&'static [u8]` 需要的静态存储（`&const` 在 `static` 初始化里可读性差）。
static TRANSPARENT_GIF_BODY: [u8; 43] = TRANSPARENT_GIF_1X1;

/// 一个可应答的 noop 资源。
struct NoopAsset {
    path: &'static str,
    content_type: &'static str,
    body: &'static [u8],
}

/// 资源表：与任务书约定的路径 / Content-Type / 正文逐行对应。
///
/// `/noop.mp4` 刻意用 0 字节：播放器拿到空容器会报解码错误但不会崩溃（任务书允许）。
/// 伪造 `ftyp` 头只会把"格式错"变成"内容坏"，更难诊断，故不造假容器。
static NOOP_ASSETS: [NoopAsset; 7] = [
    NoopAsset {
        path: "/noop.js",
        content_type: "application/javascript",
        body: b"",
    },
    NoopAsset {
        path: "/noop.txt",
        content_type: "text/plain",
        body: b"",
    },
    NoopAsset {
        path: "/noop.json",
        content_type: "application/json",
        body: b"",
    },
    NoopAsset {
        path: "/noop.css",
        content_type: "text/css",
        body: b"",
    },
    NoopAsset {
        path: "/noop.html",
        content_type: "text/html",
        body: b"",
    },
    NoopAsset {
        path: "/noop.mp4",
        content_type: "video/mp4",
        body: b"",
    },
    NoopAsset {
        path: "/1x1.gif",
        content_type: "image/gif",
        body: &TRANSPARENT_GIF_BODY,
    },
];

/// 该 host 是否就是本地端点（忽略大小写、忽略端口）。
///
/// 入参可以是裸 host（`local.irbis.sh`）或带端口的 authority
/// （`Local.Irbis.Sh:8080`）。本域名是普通 DNS 名，不存在 IPv6 方括号形态；
/// 冒号只按"端口分隔符"处理，裸 IPv6 不会命中本域名。
pub fn is_local_endpoint_host(host_or_authority: &str) -> bool {
    let trimmed = host_or_authority.trim();
    // 忽略端口：只剥离"唯一一个冒号、且左侧不含冒号"的后缀。
    let host = match trimmed.rfind(':') {
        Some(idx) if !trimmed[..idx].contains(':') => &trimmed[..idx],
        _ => trimmed,
    };
    host.eq_ignore_ascii_case(LOCAL_ENDPOINT_HOST)
}

/// 为一个本地端点请求构造响应。
///
/// `target` 可以是 origin-form（`/noop.js?x=1`，MITM / 隧道内的请求）或绝对 URI
/// （`http://local.irbis.sh/noop.js`，防御性支持）；只取路径部分做**精确**匹配。
///
/// 约定（任务书）：
/// - 7 个已知路径 → 200 + 对应 Content-Type + 固定正文（空 / 43 字节 GIF）；
/// - 其它任何路径 → 204 No Content + `text/plain`；
/// - 全部响应都带 `Cache-Control: no-store`。
///
/// HEAD 与 GET 同头（含 `Content-Length`），正文由 hyper 按方法自动省略，
/// 依据: RFC 9110 §9.3.2（HEAD 的元数据必须与 GET 一致）。
pub fn respond(method: &Method, target: &str) -> Response<RespBody> {
    let path = path_only(target);
    let is_head = method == Method::HEAD;
    match NOOP_ASSETS.iter().find(|asset| asset.path == path) {
        Some(asset) => {
            let len = asset.body.len();
            let body = if is_head {
                empty_body()
            } else {
                full_body(Bytes::from_static(asset.body))
            };
            let mut response = Response::new(body);
            *response.status_mut() = StatusCode::OK;
            let headers = response.headers_mut();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            headers.insert(
                CONTENT_LENGTH,
                HeaderValue::from_str(&len.to_string())
                    .unwrap_or(HeaderValue::from_static("0")),
            );
            response
        }
        None => {
            // 防御: 204 不能再带正文/Content-Length（RFC 9110 §15.3.5），
            //   依据: 任务书"其它任何路径 → text/plain + 空 + 204"，
            //   移除: 若上游改为对未知路径回 404 再同步调整（会破坏部分播放器/脚本的
            //   "静默失败"预期，需任务书确认）。
            let mut response = Response::new(empty_body());
            *response.status_mut() = StatusCode::NO_CONTENT;
            let headers = response.headers_mut();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
    }
}

/// 本地端点 + 资产端点：先按 Zen 注入的 5 条资产路径应答，其余回落 noop 资源。
///
/// 对齐 Go `internal/asset/handler.go:22-108`：
/// * 只认 GET（其余 405）；
/// * `Referer`/`Origin` 缺失 → 400；URL 非法 → 400；
/// * 未知路径 → 404；该主机名没有对应资产 → 404；
/// * 命中 → 200 + Content-Type + `Cache-Control: no-store` + `X-Content-Type-Options: nosniff`
///   + `Cross-Origin-Resource-Policy: cross-origin` + Content-Length。
pub fn respond_with_filter(
    filter: &dyn RequestFilter,
    method: &Method,
    target: &str,
    headers: &http::HeaderMap,
) -> Response<RespBody> {
    let path = path_only(target);
    if !zen_filter::injector::ASSET_PATHS.contains(&path) {
        return respond(method, target);
    }
    if method != Method::GET {
        return asset_status(StatusCode::METHOD_NOT_ALLOWED);
    }

    // 站点身份：优先取注入 URL 自带的 `h`（`/cosmetic.css?h=<页面主机>`），缺失才回落
    // Referer/Origin。原因：`<meta name="referrer" content="same-origin">` 这类站点
    // 跨源取 stylesheet/script 时既无 Referer 也无 Origin，只靠请求头会整站 400。
    // | 依据: 2026-12-14 回归用例实测（无 Referer 400/0B、带 Referer 200/451678B）
    // | 移除: 站点身份改由签名 token 等更可靠载体承载之后
    let hostname = match query_param(target, "h") {
        Some(h) if is_valid_asset_host(&h) => h,
        Some(_) => return asset_status(StatusCode::BAD_REQUEST),
        None => {
            let referer = headers
                .get("referer")
                .and_then(|v| v.to_str().ok())
                .or_else(|| headers.get("origin").and_then(|v| v.to_str().ok()));
            let Some(raw) = referer else {
                return asset_status(StatusCode::BAD_REQUEST);
            };
            let Ok(url) = url::Url::parse(raw) else {
                return asset_status(StatusCode::BAD_REQUEST);
            };
            let host = url.host_str().unwrap_or_default().to_string();
            if host.is_empty() {
                return asset_status(StatusCode::BAD_REQUEST);
            }
            host
        }
    };

    let exemption = query_param(target, "ex")
        .map(|v| Exemption::from_query_value(&v))
        .unwrap_or(Exemption::NONE);
    let Some(body) = filter.asset(&hostname, path, exemption) else {
        return asset_status(StatusCode::NOT_FOUND);
    };
    if body.is_empty() {
        return asset_status(StatusCode::NOT_FOUND);
    }

    let content_type = asset_content_type(path);
    // 带 `v`（内容指纹）的网址可长期缓存：内容变则网址变，不需要时间窗；
    // 不带 `v` 的旧链接仍 no-store，避免规则更新后旧缓存一直生效。
    let cache_control = if query_param(target, "v").is_some() {
        HeaderValue::from_static("private, max-age=31536000, immutable")
    } else {
        HeaderValue::from_static("no-store")
    };
    let len = body.len();
    let mut response = Response::new(full_body(Bytes::from(body)));
    *response.status_mut() = StatusCode::OK;
    let h = response.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(CACHE_CONTROL, cache_control);
    h.insert(
        http::header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        http::header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    if let Ok(content_length) = HeaderValue::from_str(&len.to_string()) {
        h.insert(CONTENT_LENGTH, content_length);
    }
    response
}

fn asset_content_type(path: &str) -> &'static str {
    match path {
        "/cosmetic.css" | "/cssrule.css" => "text/css; charset=utf-8",
        _ => "application/javascript; charset=utf-8",
    }
}

/// 资产 URL `h` 参数校验：只接受主机名可用字符（字母数字、点、横线、下划线、
/// IPv6 的方括号与冒号），空串或含空白/路径分隔符一律拒绝并回 400。
fn is_valid_asset_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']')
        })
}

/// 资产端点错误响应：与 Go `asset/handler.go:37` 一致，**所有**响应（含 4xx/5xx）
/// 都带 `Cross-Origin-Resource-Policy: cross-origin`。
fn asset_status(status: StatusCode) -> Response<RespBody> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    response
}

/// 取查询参数（不做百分号解码：`ex` 的取值只有 `eh.gh.sh.ji` 与 `.`，无转义）。
fn query_param(target: &str, key: &str) -> Option<String> {
    let query = target.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// 从请求目标里取路径（去掉绝对 URI 的 scheme/authority 与查询串 / 片段）。
///
/// 依据: 明文代理请求的 URI 是 absolute-form（`server.rs` 的 `handle_plain`），
///   MITM / 隧道内是 origin-form（RFC 9112 §3.2.1），两种形态都要能匹配。
/// 移除: 若调用点保证只传 origin-form，可退化为 `target.split('?').next()`。
fn path_only(target: &str) -> &str {
    let trimmed = target.trim();
    let path_start = match trimmed.find("://") {
        Some(scheme_end) => {
            let rest = &trimmed[scheme_end + 3..];
            match rest.find('/') {
                Some(slash) => scheme_end + 3 + slash,
                None => trimmed.len(),
            }
        }
        None => 0,
    };
    let rest = &trimmed[path_start..];
    let path_end = rest
        .find(|c: char| c == '?' || c == '#')
        .unwrap_or(rest.len());
    let path = &rest[..path_end];
    if path.is_empty() {
        "/"
    } else {
        path
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;
    use crate::proxy::FilterDecision;

    /// 只提供 `/cosmetic.css` 静态资产的假过滤器：`asset(host, "/cosmetic.css", ex)`。
    struct FakeAssetFilter {
        host: &'static str,
    }

    impl RequestFilter for FakeAssetFilter {
        fn handle_request(
            &self,
            _req: &mut zen_core::types::ReqInfo,
        ) -> FilterDecision {
            FilterDecision::default()
        }

        fn handle_response(
            &self,
            _req: &zen_core::types::ReqInfo,
            _res: &mut zen_core::types::ResInfo,
        ) -> zen_core::Result<Vec<String>> {
            Ok(Vec::new())
        }

        fn asset(
            &self,
            host: &str,
            path: &str,
            exemption: Exemption,
        ) -> Option<Vec<u8>> {
            (host.eq_ignore_ascii_case(self.host) && path == "/cosmetic.css")
                .then(|| format!(".ad{{display:none}}#{}", exemption.query_value()).into_bytes())
        }
    }

    fn headers_with_referer(referer: &str) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert("referer", http::HeaderValue::from_str(referer).unwrap());
        headers
    }

    #[tokio::test]
    async fn asset_endpoint_serves_200_with_filter_asset_and_headers() {
        let filter = FakeAssetFilter {
            host: "example.com",
        };
        let headers = headers_with_referer("https://example.com/page");
        let response = respond_with_filter(
            &filter,
            &Method::GET,
            "/cosmetic.css",
            &headers,
        );
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            header(&response, CONTENT_TYPE),
            Some("text/css; charset=utf-8")
        );
        assert_eq!(header(&response, CACHE_CONTROL), Some("no-store"));
        assert_eq!(
            header(
                &response,
                http::header::HeaderName::from_static("x-content-type-options")
            ),
            Some("nosniff")
        );
        assert_eq!(
            header(
                &response,
                http::header::HeaderName::from_static("cross-origin-resource-policy")
            ),
            Some("cross-origin")
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b".ad{display:none}#");
    }

    #[tokio::test]
    async fn asset_endpoint_decodes_exemption_query() {
        let filter = FakeAssetFilter {
            host: "example.com",
        };
        let headers = headers_with_referer("https://example.com/page");
        let response = respond_with_filter(
            &filter,
            &Method::GET,
            "/cosmetic.css?ex=eh.gh",
            &headers,
        );
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b".ad{display:none}#eh.gh");
    }

    #[tokio::test]
    async fn asset_endpoint_accepts_host_query_without_referer() {
        // 浏览器在 same-origin referrer 策略下跨源取样式表时两级请求头都为空；
        // 只要 URL 自带 h，就必须照常返回资产（2026-12-14 回归点）。
        let filter = FakeAssetFilter {
            host: "example.com",
        };
        let empty = http::HeaderMap::new();
        let response = respond_with_filter(
            &filter,
            &Method::GET,
            "/cosmetic.css?h=example.com",
            &empty,
        );
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b".ad{display:none}#");
    }

    #[test]
    fn asset_endpoint_rejects_bad_host_query_and_prefers_host_over_referer() {
        let filter = FakeAssetFilter {
            host: "example.com",
        };
        let empty = http::HeaderMap::new();
        for target in [
            "/cosmetic.css?h=",
            "/cosmetic.css?h=bad host",
            "/cosmetic.css?h=../x",
        ] {
            assert_eq!(
                respond_with_filter(&filter, &Method::GET, target, &empty).status(),
                StatusCode::BAD_REQUEST,
                "{target}"
            );
        }
        // h 优先于 Referer：Referer 指向 other.com，仍按 h 取 example.com 的资产。
        let headers = headers_with_referer("https://other.com/page");
        let response = respond_with_filter(
            &filter,
            &Method::GET,
            "/cosmetic.css?h=example.com",
            &headers,
        );
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn asset_endpoint_rejects_missing_or_bad_referer_and_non_get() {
        let filter = FakeAssetFilter {
            host: "example.com",
        };
        let empty = http::HeaderMap::new();
        assert_eq!(
            respond_with_filter(&filter, &Method::GET, "/cosmetic.css", &empty).status(),
            StatusCode::BAD_REQUEST
        );
        let bad = headers_with_referer("not a url");
        assert_eq!(
            respond_with_filter(&filter, &Method::GET, "/cosmetic.css", &bad).status(),
            StatusCode::BAD_REQUEST
        );
        let good = headers_with_referer("https://example.com/page");
        assert_eq!(
            respond_with_filter(&filter, &Method::POST, "/cosmetic.css", &good).status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[test]
    fn asset_endpoint_is_404_for_other_host_and_unknown_path_falls_back_to_noop() {
        let filter = FakeAssetFilter {
            host: "example.com",
        };
        let headers = headers_with_referer("https://other.com/page");
        assert_eq!(
            respond_with_filter(&filter, &Method::GET, "/cosmetic.css", &headers).status(),
            StatusCode::NOT_FOUND
        );
        // 非资产路径仍走 noop 资源表。
        assert_eq!(
            respond_with_filter(&filter, &Method::GET, "/noop.js", &headers).status(),
            StatusCode::OK
        );
    }

    #[test]
    fn asset_endpoint_caches_forever_only_with_version_param() {
        let filter = FakeAssetFilter {
            host: "example.com",
        };
        let empty = http::HeaderMap::new();
        let plain = respond_with_filter(&filter, &Method::GET, "/cosmetic.css?h=example.com", &empty);
        assert_eq!(
            header(&plain, http::header::CACHE_CONTROL),
            Some("no-store"),
            "无版本号必须 no-store"
        );
        let versioned = respond_with_filter(
            &filter,
            &Method::GET,
            "/cosmetic.css?h=example.com&v=0123456789abcdef",
            &empty,
        );
        assert_eq!(versioned.status(), StatusCode::OK);
        assert_eq!(
            header(&versioned, http::header::CACHE_CONTROL),
            Some("private, max-age=31536000, immutable"),
            "带内容指纹才允许长期缓存"
        );
    }

    fn header<'a>(
        response: &'a Response<RespBody>,
        name: http::header::HeaderName,
    ) -> Option<&'a str> {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    }

    #[test]
    fn gif_constant_is_the_standard_43_byte_transparent_gif() {
        assert_eq!(TRANSPARENT_GIF_1X1.len(), 43, "1x1 GIF 必须是 43 字节");
        assert_eq!(&TRANSPARENT_GIF_1X1[..6], b"GIF89a", "GIF89a 文件头");
        assert_eq!(
            *TRANSPARENT_GIF_1X1.last().unwrap(),
            0x3B,
            "GIF 文件尾 0x3B"
        );
        // LZW 最小码长（图像数据段首字节）必须是 2：1x1、2 色调色板的最小合法值。
        assert_eq!(TRANSPARENT_GIF_1X1[37], 0x02);
    }

    #[test]
    fn host_matching_ignores_case_and_port() {
        for host in [
            "local.irbis.sh",
            "LOCAL.IRBIS.SH",
            "Local.Irbis.Sh",
            "local.irbis.sh:443",
            "Local.Irbis.Sh:8080",
            "  local.irbis.sh  ",
        ] {
            assert!(is_local_endpoint_host(host), "应命中本地端点: {host:?}");
        }
        for host in [
            "",
            "irbis.sh",
            "not-local.irbis.sh",
            "local.irbis.sh.evil.com",
            "evil.com/local.irbis.sh",
            "127.0.0.1",
            "::1",
        ] {
            assert!(!is_local_endpoint_host(host), "不应命中本地端点: {host:?}");
        }
    }

    #[test]
    fn asset_table_matches_contract() {
        // (路径, Content-Type, 正文长度)，逐行对齐任务书。
        let expected = [
            ("/noop.js", "application/javascript", 0usize),
            ("/noop.txt", "text/plain", 0),
            ("/noop.json", "application/json", 0),
            ("/noop.css", "text/css", 0),
            ("/noop.html", "text/html", 0),
            ("/noop.mp4", "video/mp4", 0),
            ("/1x1.gif", "image/gif", 43),
        ];
        for (path, content_type, len) in expected {
            let response = respond(&Method::GET, path);
            let expected_len = len.to_string();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(header(&response, CONTENT_TYPE), Some(content_type), "{path}");
            assert_eq!(
                header(&response, CACHE_CONTROL),
                Some("no-store"),
                "{path} 必须带 Cache-Control: no-store"
            );
            assert_eq!(
                header(&response, CONTENT_LENGTH),
                Some(expected_len.as_str()),
                "{path} 的 Content-Length 必须等于正文长度"
            );
        }
    }

    #[test]
    fn unknown_path_is_204_and_has_no_content_length() {
        for path in ["/", "/nope", "/noop.js/../secret", "/noop.JS", "/1x1.GIF"] {
            let response = respond(&Method::GET, path);
            assert_eq!(response.status(), StatusCode::NO_CONTENT, "{path}");
            assert_eq!(header(&response, CONTENT_TYPE), Some("text/plain"), "{path}");
            assert_eq!(header(&response, CACHE_CONTROL), Some("no-store"), "{path}");
            assert!(
                header(&response, CONTENT_LENGTH).is_none(),
                "204 不允许 Content-Length: {path}"
            );
        }
    }

    #[test]
    fn query_string_and_fragment_are_ignored() {
        assert_eq!(
            respond(&Method::GET, "/noop.css?v=2").status(),
            StatusCode::OK
        );
        assert_eq!(
            respond(&Method::GET, "/1x1.gif?cachebust=1#x").status(),
            StatusCode::OK
        );
        // 防御性：absolute-form 也要能取到路径。
        assert_eq!(
            respond(&Method::GET, "http://local.irbis.sh/noop.json?x=1").status(),
            StatusCode::OK
        );
        assert_eq!(
            respond(&Method::GET, "http://local.irbis.sh").status(),
            StatusCode::NO_CONTENT
        );
    }

    #[test]
    fn head_keeps_content_length_without_body() {
        let response = respond(&Method::HEAD, "/1x1.gif");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(header(&response, CONTENT_TYPE), Some("image/gif"));
        assert_eq!(header(&response, CONTENT_LENGTH), Some("43"));
    }
}
