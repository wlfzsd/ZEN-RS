//! 拦截页"临时放行"本地 HTTP 服务（Go `internal/filter/whitelistserver/server.go`）。
//!
//! 为什么必须是**独立监听**而不是走代理本地端点：浏览器对 `127.0.0.1` 默认直连
//! （系统代理的 bypass 列表包含回环地址），代理根本看不到这条请求；Go 因此单开一个
//! 随机端口的 loopback HTTP 服务，只做一件事：收到 `/allow-rule?rule=&returnTo=`
//! 就把 `@@<rule>` 作为例外规则塞进运行中的规则引擎，然后 303 跳回原页面。
//!
//! 与 Go 的差异：
//! * Go 由 `NetworkRules.ParseRule` 写入独立的 live exception store；Rust 的
//!   `RuleStore` 内部已是 RwLock，`parse_rule` 可在 compact 之后安全追加，所以直接
//!   复用同一个 `RulesBackend::parse_rule`（见 `FilterAdapter::allow_rule`）。
//! * 不校验 `returnTo` 的主机是否等于被拦页面（Go 也不校验，见 server.go 注释的
//!   G710）；只限制 scheme 为 http/https 且必须绝对 URL。

use std::sync::{Arc, RwLock};

use bytes::Bytes;
use http::header::{ALLOW, CACHE_CONTROL, EXPIRES, LOCATION, PRAGMA};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use url::Url;

use crate::proxy::RequestFilter;

/// 规则最大长度（Go `server.go:43`）。
pub const MAX_RULE_BYTES: usize = 2048;
/// 返回地址最大长度（Go `server.go:46`）。
pub const MAX_RETURN_TO_BYTES: usize = 4096;

/// 一个运行中的白名单服务句柄（端口 + 关闭信号 + 任务句柄）。
pub struct WhitelistServer {
    port: u16,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl WhitelistServer {
    pub fn port(&self) -> u16 {
        self.port
    }

    /// 关闭监听：先发信号，2 秒内没退出就 abort（与代理停止逻辑同款兜底）。
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if tokio::time::timeout(std::time::Duration::from_secs(2), &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
        }
    }
}

/// 启动服务：绑定 `127.0.0.1:0`（随机端口，与 Go `server.go:79` 相同）。
///
/// `filter` 是代理侧共享的过滤器槽——它与 `App::reload_rules` 热替换的是同一份，
/// 所以放行规则永远落到"当前"引擎，不会写进已经被替换掉的旧引擎。
pub async fn start(
    filter: Arc<RwLock<Arc<dyn RequestFilter>>>,
) -> zen_core::Result<WhitelistServer> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| {
            zen_core::ZenError::with_source(
                zen_core::ErrorKind::Network,
                "白名单服务监听失败",
                e,
            )
        })?;
    let port = listener
        .local_addr()
        .map_err(|e| {
            zen_core::ZenError::with_source(
                zen_core::ErrorKind::Network,
                "白名单服务端口读取失败",
                e,
            )
        })?
        .port();
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { continue };
                    let filter = filter.clone();
                    tokio::spawn(async move {
                        let service = service_fn(move |req: Request<Incoming>| {
                            let filter = filter.clone();
                            async move {
                                Ok::<_, std::convert::Infallible>(handle(req, filter))
                            }
                        });
                        // 单请求连接即可（拦截页只发一次跳转）；错误只影响这一条连接。
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
    zen_core::zlog_info!("白名单服务已启动：127.0.0.1:{port}/allow-rule");
    Ok(WhitelistServer {
        port,
        shutdown: Some(tx),
        task,
    })
}

/// 处理一条 HTTP 请求（纯函数，测试直接调）。
fn handle(
    req: Request<Incoming>,
    filter: Arc<RwLock<Arc<dyn RequestFilter>>>,
) -> Response<Full<Bytes>> {
    let mut response = if req.method() == Method::GET {
        handle_get(req.uri(), filter)
    } else if req.method() == Method::OPTIONS {
        Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .expect("204 response")
    } else {
        let mut res = text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        res.headers_mut()
            .insert(ALLOW, "GET, OPTIONS".parse().unwrap());
        res
    };
    // 与 Go 一致：任何分支都禁止缓存（放行后再刷新不能命中旧响应）。
    let headers = response.headers_mut();
    headers.insert(
        CACHE_CONTROL,
        "no-store, no-cache, must-revalidate, max-age=0"
            .parse()
            .unwrap(),
    );
    headers.insert(PRAGMA, "no-cache".parse().unwrap());
    headers.insert(EXPIRES, "0".parse().unwrap());
    response
}

fn handle_get(
    uri: &http::Uri,
    filter: Arc<RwLock<Arc<dyn RequestFilter>>>,
) -> Response<Full<Bytes>> {
    if uri.path() != "/allow-rule" {
        return text(StatusCode::NOT_FOUND, "not found");
    }
    let (rule, return_to) = match parse_target(uri.query()) {
        Ok(v) => v,
        Err((status, msg)) => return text(status, &msg),
    };
    let current = filter
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    match current.allow_rule(&rule) {
        Ok(_) => Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(LOCATION, return_to)
            .body(Full::new(Bytes::new()))
            .expect("303 response"),
        Err(e) => text(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("networkrules: {e}"),
        ),
    }
}

/// 解析并校验 `?rule=&returnTo=`（对齐 Go `server.go:36-70`）。
fn parse_target(query: Option<&str>) -> Result<(String, String), (StatusCode, String)> {
    let mut rule = None;
    let mut return_to = None;
    for (k, v) in url::form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
        match k.as_ref() {
            "rule" => rule = Some(v.into_owned()),
            "returnTo" => return_to = Some(v.into_owned()),
            _ => {}
        }
    }
    let rule = rule.ok_or((StatusCode::BAD_REQUEST, "missing rule".to_string()))?;
    let return_to = return_to.ok_or((StatusCode::BAD_REQUEST, "missing returnTo".to_string()))?;
    if rule.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "missing rule".to_string()));
    }
    if return_to.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "missing returnTo".to_string()));
    }
    if rule.len() > MAX_RULE_BYTES {
        return Err((StatusCode::BAD_REQUEST, "rule too long".to_string()));
    }
    if return_to.len() > MAX_RETURN_TO_BYTES {
        return Err((StatusCode::BAD_REQUEST, "return url too long".to_string()));
    }
    let parsed = Url::parse(&return_to)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid returnTo url".to_string()))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host().is_none() {
        return Err((StatusCode::BAD_REQUEST, "invalid returnTo url".to_string()));
    }
    Ok((rule, return_to))
}

fn text(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("text response")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    use zen_core::types::{ReqInfo, ResInfo};

    use crate::proxy::FilterDecision;

    struct FakeFilter {
        seen: std::sync::Mutex<Vec<String>>,
        fail: AtomicBool,
    }

    impl FakeFilter {
        fn new() -> Self {
            Self {
                seen: std::sync::Mutex::new(Vec::new()),
                fail: AtomicBool::new(false),
            }
        }
    }

    impl RequestFilter for FakeFilter {
        fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
            FilterDecision::none()
        }
        fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn allow_rule(&self, raw: &str) -> std::result::Result<bool, String> {
            self.seen.lock().unwrap().push(raw.to_string());
            if self.fail.load(Ordering::Relaxed) {
                Err("parse error".to_string())
            } else {
                Ok(true)
            }
        }
    }

    fn query(pair: &str) -> Option<&str> {
        pair.strip_prefix("/allow-rule?")
    }

    #[test]
    fn parse_requires_rule_and_return_to() {
        assert_eq!(
            parse_target(None).unwrap_err(),
            (StatusCode::BAD_REQUEST, "missing rule".to_string())
        );
        assert_eq!(
            parse_target(Some("rule=%7C%7Cads%5E")).unwrap_err(),
            (StatusCode::BAD_REQUEST, "missing returnTo".to_string())
        );
        assert_eq!(
            parse_target(Some("returnTo=https%3A%2F%2Fa.test%2F")).unwrap_err(),
            (StatusCode::BAD_REQUEST, "missing rule".to_string())
        );
    }

    #[test]
    fn parse_rejects_oversize_and_bad_return_url() {
        let long_rule = "x".repeat(MAX_RULE_BYTES + 1);
        let long_return = format!("https://a.test/{}", "y".repeat(MAX_RETURN_TO_BYTES));
        for (q, msg) in [
            (
                url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("rule", &long_rule)
                    .append_pair("returnTo", "https://a.test/")
                    .finish(),
                "rule too long",
            ),
            (
                url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("rule", "||ads^")
                    .append_pair("returnTo", &long_return)
                    .finish(),
                "return url too long",
            ),
        ] {
            let err = parse_target(Some(&q)).unwrap_err();
            assert_eq!(err.0, StatusCode::BAD_REQUEST);
            assert_eq!(err.1, msg);
        }
        for bad in ["file:///c:/x", "javascript:alert(1)", "/relative", "ftp://a.test/"] {
            let q = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("rule", "||ads^")
                .append_pair("returnTo", bad)
                .finish();
            assert_eq!(
                parse_target(Some(&q)),
                Err((StatusCode::BAD_REQUEST, "invalid returnTo url".to_string())),
                "bad returnTo={bad}"
            );
        }
    }

    #[test]
    fn get_valid_adds_exception_and_redirects() {
        let fake = Arc::new(FakeFilter::new());
        let filter = Arc::new(RwLock::new(fake.clone() as Arc<dyn RequestFilter>));
        let uri: http::Uri = "/allow-rule?rule=%7C%7Cads.test%5E&returnTo=https%3A%2F%2Fsite.test%2Fpage"
            .parse()
            .unwrap();
        let res = handle_get(&uri, filter.clone());
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            res.headers().get(LOCATION).unwrap().to_str().unwrap(),
            "https://site.test/page"
        );
        assert_eq!(fake.seen.lock().unwrap().as_slice(), ["||ads.test^".to_string()]);
    }

    #[test]
    fn get_propagates_filter_error_as_500() {
        let fake = Arc::new(FakeFilter::new());
        fake.fail.store(true, Ordering::Relaxed);
        let filter = Arc::new(RwLock::new(fake as Arc<dyn RequestFilter>));
        let uri: http::Uri = "/allow-rule?rule=bad&returnTo=https%3A%2F%2Fa.test%2F"
            .parse()
            .unwrap();
        let res = handle_get(&uri, filter);
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn unknown_path_is_404() {
        let filter = Arc::new(RwLock::new(
            Arc::new(FakeFilter::new()) as Arc<dyn RequestFilter>
        ));
        let uri: http::Uri = "/nope".parse().unwrap();
        assert_eq!(handle_get(&uri, filter).status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn round_trip_over_real_socket() {
        let fake = Arc::new(FakeFilter::new());
        let filter = Arc::new(RwLock::new(fake.clone() as Arc<dyn RequestFilter>));
        let server = start(filter.clone()).await.expect("start");
        let port = server.port();

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream
            .write_all(
                b"GET /allow-rule?rule=%7C%7Cads.test%5E&returnTo=https%3A%2F%2Fsite.test%2F HTTP/1.1\r\n\
                  Host: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut buf))
            .await
            .expect("read timeout")
            .expect("read");
        let head = String::from_utf8_lossy(&buf);
        assert!(head.starts_with("HTTP/1.1 303"), "{head}");
        assert!(head.contains("location: https://site.test/"), "{head}");
        assert_eq!(fake.seen.lock().unwrap().as_slice(), ["||ads.test^".to_string()]);

        server.shutdown().await;
    }

    #[test]
    fn query_helper_matches_documented_shape() {
        assert_eq!(query("/allow-rule?x=1"), Some("x=1"));
        assert_eq!(query("/other"), None);
    }
}
