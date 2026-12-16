//! PAC 脚本生成与最小 PAC HTTP 服务。
//!
//! 对应 Go `internal/sysproxy/{pac.go,manager.go}`：
//! - 脚本模板逐行对齐 `pac.go:17-29`：先判本地端点（`local.irbis.sh`，其分支不带
//!   `; DIRECT` 兜底，注释见 Go 原文），再按 `dnsDomainIs` 走直连白名单，最后
//!   `PROXY <host>:<port>; DIRECT`；
//! - 内嵌直连白名单来自 Go 的 `exclusions/common.txt` 与 `exclusions/windows.txt`
//!   （逐条照抄，含注释行语义：`#` 后忽略）；
//! - 链路模式（配置了上游代理）时丢弃内嵌敏感主机表，只保留用户配置项——理由同
//!   Go `pac.go:44-51`：被墙主机只能经上游链访问，PAC 里 DIRECT 会让浏览器完全绕过 Zen。
//!
//! 按「发起 PAC 请求的进程」返回透明 PAC（Go `manager.go:92-103` + `process.FindByRequest`）
//! 由 [`serve_pac_listener_with_app_routing`] 实现：accept 到 PAC 请求后，用
//! `GetExtendedTcpTable` + `OpenProcess` 认出对端进程（见 [`crate::approute`]），
//! 命中 `routing.apps` 的 `direct` 规则就返回 [`transparent_pac_script`]（全 DIRECT），
//! 其余一律返回按域名规则的正常脚本。
//!
//! 与 Go 的差异（有意）：Go 的 `ShouldProxy` 只有一个布尔（allowlist/blocklist），
//! 这里还有 `block` 模式——`block` 进程**不能**在 PAC 里返回 DIRECT（那样受禁应用
//! 会完全绕过代理，block 形同失效），所以 block 进程仍拿正常脚本、由代理侧 403 拒绝。
//! 取不到进程信息时按"按域名规则"的正常脚本处理，并落 warn（60 秒节流，见 approute）。

use std::convert::Infallible;
use std::sync::Arc;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use zen_core::error::{ErrorKind, Result, ZenError};

use crate::approute::{AppDecision, AppRule, AppRouting};

/// PAC 的 Content-Type（Go `manager.go:100` 同款）。
pub const PAC_CONTENT_TYPE: &str = "application/x-ns-proxy-autoconfig";

/// 本地端点主机名（Go `internal/constants` 的 `LocalEndpointHost`）。
pub const LOCAL_ENDPOINT_HOST: &str = zen_core::constants::LOCAL_ENDPOINT_HOST;

/// 内嵌直连白名单：`exclusions/common.txt`（Go 逐条照抄）。
const COMMON_EXCLUSIONS: &[&str] = &[
    // Sensitive
    "proton.me",
    // Login
    "auth.openai.com",
    "accounts.google.com",
    "login.coinbase.com",
    "appleid.apple.com",
    "account.apple.com",
    "accounts.binance.com",
    "connexion-mabanque.bnpparibas",
    // Government websites
    "gouv.fr",
    "egov.kz",
    "gov.kz",
    "gov.uk",
    "gov.ua",
    "usa.gov",
    "state.gov",
    "whitehouse.gov",
    "gov.ph",
    "gov.au",
    "e-estonia.com",
    "eesti.ee",
    // Password managers
    "1password.com",
    "lastpass.com",
    "passwords.google.com",
    "passwords.google",
    "bitwarden.com",
    "dashlane.com",
    // Banks & financial institutions
    "mabanque.bnpparibas",
    "credit-agricole.fr",
    "creditmutuel.fr",
    "sg.fr",
    "bankofamerica.com",
    "chase.com",
    "wellsfargo.com",
    "citibank.com",
    "usbank.com",
    "capitalone.com",
    "pnc.com",
    "revolut.com",
    "monzo.com",
    "kaspi.kz",
    "halykbank.kz",
    "bcc.kz",
    "bankffin.kz",
    "jusan.kz",
    "onlinebank.kz",
    "freedompay.kz",
    "wlp-acs.com",
    "homebank.kz",
    // Payment processors
    "paypal.com",
    "stripe.com",
    "m.stripe.network",
    "square.com",
    "venmo.com",
    "sis.redsys.es",
    "payu.com",
    "pay.amazon.com",
    "klarna.com",
    // Messengers
    "whatsapp.net",
    "whatsapp.com",
    "telegram.org",
    "signal.org",
    "discord.com",
    "slack.com",
    "messenger.com",
    // Digital infrastructure
    "cloudflare.com",
    "aws.amazon.com",
    "azure.microsoft.com",
    "cloud.google.com",
    "hetzner.com",
    "digitalocean.com",
    "linode.com",
    "vultr.com",
    "heroku.com",
    "netlify.com",
    "vercel.com",
    "fastly.com",
    "akamai.com",
    "ps.kz",
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "docker.com",
    "kubernetes.io",
    "npmjs.com",
    "pypi.org",
    "crates.io",
    "rubygems.org",
    "signpath.io",
    "developer.apple.com",
    "auth0.com",
    "hanko.io",
    "clerk.com",
    "workos.com",
    "zitadel.com",
    "stytch.com",
    "bunny.net",
    "dash.irbis.sh",
    // OpenAI network recommendations
    "ios.chat.openai.com",
    "ab.chatgpt.com",
    "oaiusercontent.com",
    "ws.chatgpt.com",
    // Issues (Go 注释里的引用链接语义不变，条目照抄)
    "account.booking.com",
    "updates.ghub.logitechg.com",
    "steamserver.net",
];

/// 内嵌直连白名单：`exclusions/windows.txt`。
const WINDOWS_EXCLUSIONS: &[&str] = &[
    // Windows Update and Microsoft services
    "eus-streaming-video-msn.com",
    "akamaized.net",
    "wns.windows.com",
    "live.com",
    "clientconfig.passport.net",
    "wustat.windows.com",
    "windowsupdate.com",
    "msftncsi.com",
    "microsoft.com",
    "msftconnecttest.com",
    // Xbox Live
    "device.ra.live.com",
    "login.live.com",
    "accounts.live.com",
    "device.auth.xboxlive.com",
    "title.mgt.xboxlive.com",
    "title.auth.xboxlive.com",
    "user.auth.xboxlive.com",
    "xsts.auth.xboxlive.com",
    "dlassets.xboxlive.com",
    "images-eds.xboxlive.com",
    "pf.directory.live.com",
    "privacy.xboxlive.com",
    "profile.xboxlive.com",
];

/// 透明 PAC：所有请求直连（Go `manager.go` 的 `transparentPAC`）。
pub fn transparent_pac_script() -> &'static str {
    r#"function FindProxyForURL(url, host) { return "DIRECT"; }"#
}

/// 生成 PAC 脚本（未配置上游链，含内嵌敏感主机表）。
pub fn pac_script(proxy_host: &str, proxy_port: u16, bypass: &[String]) -> String {
    pac_script_with_chain(proxy_host, proxy_port, bypass, false)
}

/// 生成 PAC 脚本。
///
/// `chain_active=true`（配置了上游代理）时丢弃内嵌敏感主机表，只保留用户 `bypass`
/// （Go `pac.go:44-51` 语义）。`proxy_host`/`proxy_port` 是 Zen 自己的本地代理端点。
pub fn pac_script_with_chain(
    proxy_host: &str,
    proxy_port: u16,
    bypass: &[String],
    chain_active: bool,
) -> String {
    pac_script_full(proxy_host, proxy_port, bypass, chain_active, &[])
}

/// 生成 PAC 脚本，并把「按应用分流」规则写进脚本头注释。
///
/// `app_rules` 只影响注释：PAC 是浏览器执行的静态 JS，执行期拿不到"是哪个进程在解析
/// 代理"，真正的按进程分流在 PAC 服务端做（见 [`serve_pac_listener_with_app_routing`]）。
/// 把规则写进脚本是为了排障时能一眼看出"当前脚本在按什么规则分流"。
pub fn pac_script_full(
    proxy_host: &str,
    proxy_port: u16,
    bypass: &[String],
    chain_active: bool,
    app_rules: &[AppRule],
) -> String {
    let proxy = format!("PROXY {proxy_host}:{proxy_port}");
    let mut hosts: Vec<&str> = Vec::new();
    if !chain_active {
        hosts.extend(COMMON_EXCLUSIONS.iter().copied());
        hosts.extend(WINDOWS_EXCLUSIONS.iter().copied());
    }
    hosts.extend(bypass.iter().map(String::as_str));
    let array = hosts
        .iter()
        .filter(|host| !host.trim().is_empty())
        .map(|host| js_string(host.trim()))
        .collect::<Vec<_>>()
        .join(",");
    let body = format!(
        "function FindProxyForURL(url, host) {{\n\
         \tif (host == \"{local}\") {{\n\
         \t\treturn \"{proxy}\";\n\
         \t}}\n\
         \tvar excludedHosts = [{array}];\n\
         \tfor (var i = 0; i < excludedHosts.length; i++) {{\n\
         \t\tif (dnsDomainIs(host, excludedHosts[i])) {{\n\
         \t\t\treturn \"DIRECT\";\n\
         \t\t}}\n\
         \t}}\n\
         \treturn \"{proxy}; DIRECT\";\n\
         }}",
        local = js_string_content(LOCAL_ENDPOINT_HOST),
        proxy = proxy,
        array = array,
    );
    format!("{}{body}", app_rules_comment(app_rules))
}

/// 渲染 PAC 头部的按应用分流注释（无规则时返回空串）。
///
/// 只写模式与进程名；`block` 进程标注清楚"仍用本脚本、由代理拒绝"——PAC 里给它
/// 返回 DIRECT 会让受禁应用完全绕过代理，block 就失效了。
fn app_rules_comment(app_rules: &[AppRule]) -> String {
    if app_rules.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "// Zen 按应用分流（routing.apps）：下列进程向本 PAC 服务取脚本时，服务端返回\n\
         // \"所有流量直连\"的透明脚本（direct）；block 进程仍用本脚本，由代理拒绝其请求。\n",
    );
    for rule in app_rules {
        out.push_str(&format!(
            "//   {} = {}\n",
            sanitize_comment(&rule.process),
            rule.mode.as_str()
        ));
    }
    out
}

/// 注释文本消毒：进程名来自配置文件，换行/控制字符会截断 JS 注释（甚至注入代码）。
fn sanitize_comment(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// 渲染 JS 字符串字面量（含引号），对 `\`、`"`、换行、控制字符与 JS 行分隔符转义。
fn js_string(raw: &str) -> String {
    format!("\"{}\"", js_string_content(raw))
}

fn js_string_content(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // U+2028/U+2029 在 JS 里是行终止符，裸放会截断脚本。
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// 启动 PAC HTTP 服务（绑定 127.0.0.1，与 Go `manager.go:110` 一致）。
///
/// `proxy_addr` 形如 `127.0.0.1:18080`，是 PAC 里 `PROXY` 指向的 Zen 本地代理端点。
/// `shutdown` 收到任意消息（或发送端被 drop）后停止接受新连接并返回。
///
/// 只服务 `/proxy.pac`；其余路径返回 404（Go 用 `http.ServeMux` 默认行为）。
pub async fn serve_pac(
    port: u16,
    proxy_addr: String,
    shutdown: oneshot::Receiver<()>,
) -> Result<()> {
    let (proxy_host, proxy_port) = split_host_port(&proxy_addr)?;
    let script = pac_script(&proxy_host, proxy_port, &[]);
    let listener = TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| {
        ZenError::with_source(
            ErrorKind::Network,
            format!("serve_pac: bind 127.0.0.1:{port}"),
            e,
        )
    })?;
    let bound = listener.local_addr().map_err(|e| {
        ZenError::with_source(ErrorKind::Network, "serve_pac: read bound address", e)
    })?;
    zen_core::zlog_info!(
        "pac: serving {PAC_CONTENT_TYPE} on http://{bound}/proxy.pac -> {proxy_host}:{proxy_port}"
    );
    serve_pac_listener(listener, script, shutdown).await
}

/// 供测试/上层复用的监听器版本（已 bind 的 listener）。
///
/// 对外暴露的理由：`serve_pac` 自己 bind 后不返回真实端口，调用方（`App` 需要把
/// `AutoConfigURL` 指向真实端口；测试要给 `pacPort=0` 的随机端口）只能先 bind 再用它。
pub async fn serve_pac_listener(
    listener: TcpListener,
    script: String,
    shutdown: oneshot::Receiver<()>,
) -> Result<()> {
    serve_pac_listener_inner(listener, script, None, shutdown).await
}

/// 带按应用分流的 PAC 服务：`direct` 进程拿 [`transparent_pac_script`]，其余进程拿 `script`。
///
/// 对应 Go `internal/sysproxy/manager.go:92-103`：Go 在 `ServeHTTP` 里按
/// `process.FindByRequest(r)` 认得进程，`!shouldProxy(path)` 时回 `transparentPAC`。
/// 这里同样逐连接判定（PAC 请求是普通 HTTP 请求，一条连接对应一次拉取）。
///
/// 取不到进程信息时**不**降级成 direct（那会静默改变用户的路由），而是按域名规则的
/// 正常脚本处理；原因由 `AppRouting` 按 60 秒节流写 warn。
pub async fn serve_pac_listener_with_app_routing(
    listener: TcpListener,
    script: String,
    app_routing: Arc<AppRouting>,
    shutdown: oneshot::Receiver<()>,
) -> Result<()> {
    serve_pac_listener_inner(listener, script, Some(app_routing), shutdown).await
}

async fn serve_pac_listener_inner(
    listener: TcpListener,
    script: String,
    app_routing: Option<Arc<AppRouting>>,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<()> {
    let script = Arc::new(script);
    let transparent = Arc::new(transparent_pac_script().to_string());
    // 监听端口：在系统 TCP 表里定位"客户端 → 本 PAC 服务"这条连接的归属进程。
    let listen_port = listener.local_addr().map(|addr| addr.port()).unwrap_or(0);
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                zen_core::zlog_info!("pac: shutdown requested");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, peer) = accepted.map_err(|e| {
                    ZenError::with_source(ErrorKind::Network, "pac: accept connection", e)
                })?;
                let script = Arc::clone(&script);
                let transparent = Arc::clone(&transparent);
                let routing = app_routing.clone();
                tokio::spawn(async move {
                    // 按进程选脚本：direct 进程拿透明 PAC（全 DIRECT），其余按域名规则。
                    let script_for_conn = match routing {
                        Some(routing) if routing.is_active() => {
                            let routing_for_query = Arc::clone(&routing);
                            let decision = match tokio::task::spawn_blocking(move || {
                                routing_for_query.decide_for_connection(listen_port, peer)
                            })
                            .await
                            {
                                Ok(decision) => decision,
                                Err(e) => {
                                    // 防御: 查询任务 panic 时不能改变用户路由，
                                    //   依据: lead 裁决「取不到进程信息必须走按域名规则分支并落日志」，
                                    //   移除: 代理生命周期内 spawn_blocking 不可能返回 JoinError 时。
                                    zen_core::zlog_warn!(
                                        "pac: 按进程查询任务异常结束（{e}），改用按域名规则脚本"
                                    );
                                    AppDecision::Proxy
                                }
                            };
                            if decision == AppDecision::Direct {
                                zen_core::zlog_info!(
                                    "pac: {peer} 命中 routing.apps 的 direct 规则，返回透明（全 DIRECT）PAC"
                                );
                                Arc::clone(&transparent)
                            } else {
                                Arc::clone(&script)
                            }
                        }
                        _ => Arc::clone(&script),
                    };
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let script = Arc::clone(&script_for_conn);
                        async move { handle_request(req, script) }
                    });
                    // 防御: PAC 是极简服务，单个连接出错（客户端提前断开/畸形请求）不应拖垮
                    // 整个服务 | 依据: internal/sysproxy/manager.go:117-121 对 Serve 错误只记日志
                    // | 移除: 需要每连接错误上报或限流时
                    if let Err(err) = http1::Builder::new().serve_connection(io, service).await {
                        zen_core::zlog_debug!("pac: connection from {peer} ended with error: {err}");
                    }
                });
            }
        }
    }
}

fn handle_request(
    req: Request<Incoming>,
    script: Arc<String>,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    if req.uri().path() != "/proxy.pac" {
        let mut resp = Response::new(Full::new(Bytes::from_static(b"not found")));
        *resp.status_mut() = StatusCode::NOT_FOUND;
        resp.headers_mut().insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("text/plain"),
        );
        return Ok(resp);
    }
    let mut resp = Response::new(Full::new(Bytes::from(script.as_str().to_string())));
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(PAC_CONTENT_TYPE),
    );
    // PAC 是按需拉取的配置：禁止缓存，避免设置变更后浏览器继续用旧脚本。
    resp.headers_mut().insert(
        hyper::header::CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
    Ok(resp)
}

/// 拆分 `host:port`（支持 `[::1]:8080`）；端口必须非 0。
fn split_host_port(addr: &str) -> Result<(String, u16)> {
    let addr = addr.trim();
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(|| {
            ZenError::new(ErrorKind::Invalid, format!("bad proxy addr {addr:?}"))
        })?;
        let port = tail.strip_prefix(':').ok_or_else(|| {
            ZenError::new(ErrorKind::Invalid, format!("proxy addr {addr:?} has no port"))
        })?;
        let port: u16 = port.parse().map_err(|_| {
            ZenError::new(ErrorKind::Invalid, format!("bad proxy port in {addr:?}"))
        })?;
        if port == 0 || host.is_empty() {
            return Err(ZenError::new(
                ErrorKind::Invalid,
                format!("bad proxy addr {addr:?}"),
            ));
        }
        return Ok((host.to_string(), port));
    }
    let (host, port) = addr.rsplit_once(':').ok_or_else(|| {
        ZenError::new(ErrorKind::Invalid, format!("proxy addr {addr:?} has no port"))
    })?;
    let port: u16 = port
        .parse()
        .map_err(|_| ZenError::new(ErrorKind::Invalid, format!("bad proxy port in {addr:?}")))?;
    if port == 0 || host.trim().is_empty() {
        return Err(ZenError::new(
            ErrorKind::Invalid,
            format!("bad proxy addr {addr:?}"),
        ));
    }
    Ok((host.trim().to_string(), port))
}

/// 判断 PAC 里是否把 `host` 判为直连（测试与诊断用，逻辑与生成脚本保持一致）。
pub(crate) fn is_embedded_exclusion(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    COMMON_EXCLUSIONS
        .iter()
        .chain(WINDOWS_EXCLUSIONS.iter())
        .any(|domain| domain.eq_ignore_ascii_case(host))
}

/// 构造 PAC 脚本的服务 URL（供 sysproxy 的 `set_pac_url` 使用）。
pub fn pac_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/proxy.pac")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn script_shape_matches_go_template() {
        let script = pac_script("127.0.0.1", 18080, &["example.com".to_string()]);
        assert!(script.starts_with("function FindProxyForURL(url, host) {"));
        assert!(script.contains("if (host == \"local.irbis.sh\") {"));
        assert!(script.contains("return \"PROXY 127.0.0.1:18080\";"));
        assert!(script.contains("var excludedHosts = ["));
        assert!(script.contains("\"example.com\""));
        assert!(script.contains("\"proton.me\""), "内嵌敏感主机表必须在");
        assert!(script.contains("dnsDomainIs(host, excludedHosts[i])"));
        assert!(script.contains("return \"PROXY 127.0.0.1:18080; DIRECT\";"));
        // 本地端点分支不能带 DIRECT 兜底（Go pac.go:22 注释）。
        let local_branch = script
            .split("if (host == \"local.irbis.sh\") {")
            .nth(1)
            .expect("local branch")
            .split("}\n\tvar excludedHosts")
            .next()
            .expect("branch body");
        assert!(!local_branch.contains("DIRECT"), "本地端点分支不得有 DIRECT");
    }

    #[test]
    fn chain_mode_drops_embedded_exclusions_keeps_user_bypass() {
        let script = pac_script_with_chain("127.0.0.1", 9000, &["keep.me".to_string()], true);
        assert!(!script.contains("\"proton.me\""), "链路模式必须丢弃内嵌表");
        assert!(script.contains("\"keep.me\""), "用户配置永远保留");
    }

    #[test]
    fn app_rules_are_emitted_as_header_comments() {
        let rules = vec![
            AppRule {
                process: "chrome.exe".to_string(),
                mode: crate::approute::AppRouteMode::Proxy,
            },
            AppRule {
                process: "steam.exe".to_string(),
                mode: crate::approute::AppRouteMode::Direct,
            },
        ];
        let script = pac_script_full("127.0.0.1", 18080, &[], false, &rules);
        assert!(script.contains("routing.apps"), "脚本头应说明按应用分流");
        assert!(script.contains("//   chrome.exe = proxy"));
        assert!(script.contains("//   steam.exe = direct"));
        let func_at = script.find("function FindProxyForURL").expect("入口函数");
        let rule_at = script.find("//   chrome.exe = proxy").expect("规则注释");
        assert!(rule_at < func_at, "规则注释应在入口函数之前");
        // 无规则时必须与旧版逐字一致（默认关闭＝行为零变化）。
        let plain = pac_script_full("127.0.0.1", 18080, &[], false, &[]);
        assert_eq!(plain, pac_script("127.0.0.1", 18080, &[]));
        assert!(!plain.contains("routing.apps"));
    }

    #[test]
    fn app_rule_comments_sanitize_control_chars() {
        let rules = vec![AppRule {
            process: "evil\ninject".to_string(),
            mode: crate::approute::AppRouteMode::Block,
        }];
        let script = pac_script_full("127.0.0.1", 18080, &[], false, &rules);
        assert!(
            !script.contains("evil\ninject"),
            "进程名里的换行必须被消毒，不能截断 JS 注释: {script}"
        );
        assert!(script.contains("evil inject = block"));
    }

    #[test]
    fn js_string_escaping_is_safe() {
        let nasty = vec![
            "evil\"); return \"DIRECT".to_string(),
            "back\\slash".to_string(),
            "line\nbreak".to_string(),
            "sep\u{2028}arator".to_string(),
            "tab\there".to_string(),
        ];
        let script = pac_script("127.0.0.1", 1, &nasty);
        assert!(script.contains("evil\\\"); return \\\"DIRECT"));
        assert!(script.contains("back\\\\slash"));
        assert!(script.contains("line\\nbreak"));
        assert!(script.contains("sep\\u2028arator"));
        assert!(script.contains("tab\\there"));
        // 生成结果里除模板自身的换行外不得出现裸 U+2028。
        assert!(!script.contains('\u{2028}'));
    }

    #[test]
    fn transparent_script_is_direct_only() {
        assert_eq!(
            transparent_pac_script(),
            r#"function FindProxyForURL(url, host) { return "DIRECT"; }"#
        );
    }

    #[test]
    fn host_port_split_variants() {
        assert_eq!(split_host_port("127.0.0.1:8080").unwrap(), ("127.0.0.1".to_string(), 8080));
        assert_eq!(split_host_port("[::1]:8080").unwrap(), ("::1".to_string(), 8080));
        assert!(split_host_port("127.0.0.1").is_err());
        assert!(split_host_port("127.0.0.1:0").is_err());
        assert!(split_host_port("").is_err());
    }

    #[test]
    fn embedded_lists_cover_go_files() {
        // 抽样断言两份 Go 清单都被完整收录（首/中/尾各一条）。
        for host in [
            "proton.me",
            "steamserver.net",
            "windowsupdate.com",
            "profile.xboxlive.com",
        ] {
            assert!(is_embedded_exclusion(host), "{host} 应内嵌");
        }
        assert!(!is_embedded_exclusion("not-excluded.example"));
        // 大小写与末尾点号不影响匹配（浏览器传入主机名大小写不定）。
        assert!(is_embedded_exclusion("PROTON.ME."));
    }

    #[tokio::test]
    async fn serves_pac_and_404() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(serve_pac_listener(
            listener,
            pac_script("127.0.0.1", 18080, &["example.com".to_string()]),
            rx,
        ));

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        stream
            .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "resp = {text}");
        assert!(
            text.to_ascii_lowercase()
                .contains("content-type: application/x-ns-proxy-autoconfig"),
            "resp = {text}"
        );
        assert!(text.contains("function FindProxyForURL"), "resp = {text}");

        // 非 /proxy.pac 路径返回 404。
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        stream
            .write_all(b"GET /other HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read");
        assert!(
            String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 404"),
            "{}",
            String::from_utf8_lossy(&raw)
        );

        // 关闭后服务任务应正常退出。
        let _ = tx.send(());
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("server shutdown timed out")
            .expect("server task panicked");
        assert!(result.is_ok(), "server returned {result:?}");
    }

    /// `serve_pac` 端到端：传入代理地址、绑定临时端口，验证脚本里的代理端点正确。
    #[tokio::test]
    async fn serve_pac_uses_proxy_addr() {
        // 先用端口 0 找到可用端口，再关掉，随后 serve_pac 用该端口（测试内无并发抢端口风险）。
        let probe = TcpListener::bind(("127.0.0.1", 0)).await.expect("probe bind");
        let port = probe.local_addr().expect("addr").port();
        drop(probe);
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(serve_pac(port, "127.0.0.1:23456".to_string(), rx));
        // 等监听就绪（最多 2 秒）。
        let mut connected = false;
        for _ in 0..40 {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(mut stream) => {
                    stream
                        .write_all(
                            b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .expect("write");
                    let mut raw = Vec::new();
                    stream.read_to_end(&mut raw).await.expect("read");
                    let text = String::from_utf8_lossy(&raw);
                    assert!(
                        text.contains("PROXY 127.0.0.1:23456"),
                        "PAC 未使用 proxy_addr: {text}"
                    );
                    connected = true;
                    break;
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            }
        }
        assert!(connected, "PAC 服务未在 2 秒内就绪");
        let _ = tx.send(());
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("shutdown timed out")
            .expect("panic");
        assert!(result.is_ok());
    }

    /// 用真实进程 `curl.exe` 拉 PAC，验证按进程分流选脚本：
    /// - `curl.exe = direct` → 透明脚本（全 DIRECT，Go manager.go:92-103 行为）；
    /// - `curl.exe = block` → 正常按域名脚本（Rust 有意差异：block 进程不能拿 DIRECT，否则绕过代理）；
    /// - 测试进程自己（未列入规则）→ 正常脚本。
    #[test]
    fn per_process_pac_script_selection() {
        use crate::approute::{AppRouteMode, AppRouter, AppRule};
        use std::process::Command;

        fn curl_get(url: &str) -> String {
            let out = Command::new("curl.exe")
                .args(["-sS", "-m", "10", url])
                .output()
                .expect("curl.exe 必须可用（Windows 10+ 自带）");
            assert!(
                out.status.success(),
                "curl.exe 失败（{:?}）：{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).to_string()
        }

        fn query_pac(port: u16) -> String {
            curl_get(&format!("http://127.0.0.1:{port}/proxy.pac"))
        }

        fn serve_with(mode: AppRouteMode) -> (u16, oneshot::Sender<()>, tokio::runtime::Runtime) {
            // 用同步入口建 listener：测试本身是普通 #[test]，避免嵌套 runtime。
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
            let port = listener.local_addr().expect("addr").port();
            listener.set_nonblocking(true).expect("nonblocking");
            let (tx, rx) = oneshot::channel();
            let routing = AppRouting::new(AppRouter::from_rules(vec![AppRule {
                process: "curl.exe".to_string(),
                mode,
            }]));
            let normal = pac_script("127.0.0.1", 18080, &[]);
            let rt = tokio::runtime::Runtime::new().expect("runtime");
            rt.spawn(async move {
                let listener = TcpListener::from_std(listener).expect("tokio listener");
                serve_pac_listener_with_app_routing(listener, normal, routing, rx).await
            });
            (port, tx, rt)
        }

        // direct：curl.exe 拿到透明 PAC。
        let (port, shutdown, rt) = serve_with(AppRouteMode::Direct);
        assert_eq!(
            query_pac(port).trim(),
            transparent_pac_script(),
            "direct 规则进程必须拿到全 DIRECT 透明脚本"
        );
        let _ = shutdown.send(());
        rt.shutdown_timeout(std::time::Duration::from_millis(500));

        // block：curl.exe 拿正常脚本（由代理侧 403），不得给 DIRECT。
        let (port, shutdown, rt) = serve_with(AppRouteMode::Block);
        let body = query_pac(port);
        assert!(
            body.contains("PROXY 127.0.0.1:18080"),
            "block 进程必须拿按域名脚本（否则绕过代理）: {body}"
        );
        assert!(
            body.trim() != transparent_pac_script(),
            "block 进程不得拿全 DIRECT 透明脚本: {body}"
        );
        let _ = shutdown.send(());
        rt.shutdown_timeout(std::time::Duration::from_millis(500));
        // 未列入规则的进程（测试进程自身）→ 正常脚本。
        let (port, shutdown, rt) = serve_with(AppRouteMode::Direct);
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        use std::io::{Read, Write};
        stream
            .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut raw = String::new();
        stream.read_to_string(&mut raw).expect("read");
        assert!(
            raw.contains("PROXY 127.0.0.1:18080"),
            "未列入规则的进程必须拿按域名脚本: {raw}"
        );
        let _ = shutdown.send(());
        rt.shutdown_timeout(std::time::Duration::from_millis(500));
    }
}
