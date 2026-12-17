//! 自更新网络层：GitHub Releases 最新正式版检查 + Automatic 自动下载 + SHA-256 校验 + 本地暂存。
//!
//! 设计要点（2026-12-17，lead m00002）：
//! - 只用 `hyper` 手写 GET（与 `app.rs` 的 `HyperFetcher` 同路线，不引入新依赖）；GitHub API 与资产
//!   共用同一套 TLS 根证书/超时/重定向上限，但**流式**下载资产（边下边写 `.part` + 边算 SHA-256），
//!   不在内存里攒整个 exe；字节上限 [`zen_core::update::MAX_UPDATE_ASSET_BYTES`]（128 MiB）。
//! - 校验凭据：Release asset `digest`（`sha256:...`）优先；缺失时才 GET 同 Release 的
//!   `SHA256SUMS.txt` 解析对应 exe 摘要；两者都拿不到 ⇒ 返回可读错误，**绝不**无校验下载。
//! - 下载成功：写 `<updates_root>/<version>/<asset>.part` → 校验通过 → rename 成正式文件名 →
//!   写 `staged.json`（`verified=true`）。校验失败：`.part` 隔离为
//!   `<asset>.sha256-mismatch-<ms>`（可恢复、不运行、不写 staged.json）。
//! - **不替换运行中的 exe、不重启、不建计划任务/启动项**（见 `docs/SELFUPDATE.md`）。
//! - `coalesce_check`：单飞锁 + 60s 短窗合并——GUI 启动检查与 zen-net 定时检查即使同时触发，
//!   也只会发一轮请求、只下载一次；失败结果不合并（失败后重试可立即重发）。
//!
//! 隐私：仅对公开的 `api.github.com` / `github.com`（资产重定向到 `objects.githubusercontent.com`）
//! 发 GET；只带固定 `Accept`、`X-GitHub-Api-Version` 与产品 User-Agent；不发送本机配置/统计信息。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderMap};
use http::{Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::proxy::connect;
use crate::proxy::server::{BoxErr, RespBody};
use zen_core::config::{ConfigStore, UpdatePolicy};
use zen_core::error::{ErrorKind, ZenError};
use zen_core::update::{self, GitHubAsset, GitHubRelease, StagedUpdate, UpdateAsset, UpdateCheck};
use zen_core::{zlog_debug, zlog_info, zlog_warn};

/// 重定向上限（GitHub 资产 `browser_download_url` 会 302 到 `objects.githubusercontent.com`）。
pub const MAX_REDIRECTS: usize = 5;
/// 成功检查结果的短窗合并时长：窗口内同口径（是否自动下载一致）的再次检查直接复用缓存。
/// 只用于消除「GUI 启动检查」与「zen-net 启动后 10s 首次排期检查」的重复请求；不合并失败结果。
pub const UPDATE_CHECK_COALESCE_MS: u64 = 60_000;
/// 错误响应正文最多读这么多字节用于诊断（不把整个错误页吞进内存）。
const MAX_ERROR_SNIPPET_BYTES: usize = 512;

/// 可注入的更新端点（生产用 [`UpdateEndpoints::default`]；测试注入本地 mock HTTP）。
#[derive(Debug, Clone)]
pub struct UpdateEndpoints {
    /// GitHub「最新正式版」API。
    pub github_latest_release_url: String,
    /// 无 `html_url` 时的发布页回退链接。
    pub github_releases_page_url: String,
    /// 暂存根目录；`None` = [`zen_core::update::updates_dir_path`]（应用数据目录下 `updates`）。
    pub staging_root: Option<PathBuf>,
}

impl Default for UpdateEndpoints {
    fn default() -> Self {
        Self {
            github_latest_release_url: update::GITHUB_LATEST_RELEASE_API_URL.to_string(),
            github_releases_page_url: update::GITHUB_RELEASES_PAGE_URL.to_string(),
            staging_root: None,
        }
    }
}

/// 超时与大小上限（生产默认值来自 `zen_core::update`；测试可调小以验证超时/上限路径）。
#[derive(Debug, Clone)]
pub struct UpdateHttpOptions {
    pub api_timeout: Duration,
    pub asset_timeout: Duration,
    pub max_release_bytes: usize,
    pub max_checksum_bytes: usize,
    pub max_asset_bytes: u64,
}

impl Default for UpdateHttpOptions {
    fn default() -> Self {
        Self {
            api_timeout: Duration::from_secs(update::GITHUB_API_TIMEOUT_SECS),
            asset_timeout: Duration::from_secs(update::ASSET_DOWNLOAD_TIMEOUT_SECS),
            max_release_bytes: update::MAX_GITHUB_RELEASE_BYTES,
            max_checksum_bytes: update::MAX_CHECKSUM_BYTES,
            max_asset_bytes: update::MAX_UPDATE_ASSET_BYTES,
        }
    }
}

// ---------------------------------------------------------------------------
// 更新 HTTP 客户端（仅 GET；流式下载）
// ---------------------------------------------------------------------------

struct UpdateHttp {
    tls: Option<Arc<rustls::ClientConfig>>,
}

impl UpdateHttp {
    fn new() -> Self {
        Self { tls: None }
    }

    /// 懒加载系统根证书（纯 http 的测试路径不加载；生产首次走 https 时加载一次）。
    fn tls_or_init(&mut self) -> zen_core::Result<Arc<rustls::ClientConfig>> {
        if let Some(tls) = &self.tls {
            return Ok(tls.clone());
        }
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        for err in native.errors {
            zlog_warn!("读取系统根证书失败一项（自更新）: {err}");
        }
        let mut cfg = crate::tls::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = Arc::new(cfg);
        self.tls = Some(tls.clone());
        Ok(tls)
    }

    /// 发一次 GET，返回状态、响应头与流式响应体（正文由调用方按上限读取）。
    async fn send(
        &mut self,
        url: &url::Url,
        extra_headers: &[(&str, &str)],
        label: &str,
    ) -> zen_core::Result<(StatusCode, HeaderMap, hyper::body::Incoming)> {
        let host = url
            .host_str()
            .ok_or_else(|| ZenError::new(ErrorKind::Fetch, format!("{label} URL 缺少主机名：{url}")))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let secure = url.scheme() == "https";
        let port = url.port_or_known_default().ok_or_else(|| {
            ZenError::new(ErrorKind::Fetch, format!("{label} URL 端口无法推导：{url}"))
        })?;
        let path_and_query = {
            let mut out = String::new();
            out.push_str(if url.path().is_empty() { "/" } else { url.path() });
            if let Some(query) = url.query() {
                out.push('?');
                out.push_str(query);
            }
            out
        };

        let raw_stream = TcpStream::connect((connect::host_for_dial(&host), port))
            .await
            .map_err(|e| {
                ZenError::with_source(
                    ErrorKind::Fetch,
                    format!("{label}连接 {host}:{port} 失败"),
                    e,
                )
            })?;
        let stream: crate::proxy::BoxedStream = if secure {
            let tls = self.tls_or_init()?;
            zlog_debug!("{label} TLS 握手 {host}:{port}");
            let connector = tokio_rustls::TlsConnector::from(tls);
            let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|e| ZenError::new(ErrorKind::Fetch, format!("{label} 非法 TLS 服务器名 {host}: {e}")))?;
            Box::new(
                connector
                    .connect(server_name, Box::new(raw_stream) as crate::proxy::BoxedStream)
                    .await
                    .map_err(|e| {
                        ZenError::with_source(
                            ErrorKind::Fetch,
                            format!("{label} TLS 握手 {host} 失败"),
                            e,
                        )
                    })?,
            )
        } else {
            Box::new(raw_stream)
        };

        let default_port = if secure { 443 } else { 80 };
        let authority = connect::format_authority(&host, port, default_port);
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(path_and_query)
            .version(Version::HTTP_11)
            .header(header::HOST, authority)
            .header(header::USER_AGENT, update::update_user_agent())
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::CONNECTION, "close");
        for (name, value) in extra_headers {
            builder = builder.header(*name, *value);
        }
        let request = builder
            .body(empty_body())
            .map_err(|e| ZenError::with_source(ErrorKind::Fetch, format!("构造{label}请求失败"), e))?;

        let io = TokioIo::new(stream);
        let (mut sender, connection) = hyper::client::conn::http1::handshake::<_, RespBody>(io)
            .await
            .map_err(|e| ZenError::with_source(ErrorKind::Fetch, format!("{label} HTTP 连接失败"), e))?;
        let label_for_task = label.to_string();
        tokio::spawn(async move {
            if let Err(e) = connection.with_upgrades().await {
                zlog_debug!("{label_for_task}连接结束: {e}");
            }
        });
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| ZenError::with_source(ErrorKind::Fetch, format!("{label}请求失败"), e))?;
        let status = response.status();
        let headers = response.headers().clone();
        Ok((status, headers, response.into_body()))
    }
}

fn empty_body() -> RespBody {
    Full::new(Bytes::new())
        .map_err(|e: std::convert::Infallible| -> BoxErr { match e {} })
        .boxed()
}

/// 读完整响应体并限制上限（用于 API JSON / 校验文件 / 错误摘要；资产下载走流式路径）。
async fn collect_limited(
    mut body: hyper::body::Incoming,
    max_bytes: usize,
    label: &str,
    url: &str,
) -> zen_core::Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| {
            ZenError::new(
                ErrorKind::Fetch,
                format!("读取{label}响应失败（{url}，已读 {} 字节）：{e}", out.len()),
            )
        })?;
        if let Ok(data) = frame.into_data() {
            if data.is_empty() {
                continue;
            }
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(ZenError::new(
                    ErrorKind::Fetch,
                    format!("{label}响应超过大小上限 {max_bytes} 字节（{url}）"),
                ));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

/// GET 小体积资源（自动跟随重定向、带总超时与大小上限），非 2xx 不在这里判错（由调用方按需读正文）。
async fn get_small(
    http: &mut UpdateHttp,
    raw_url: &str,
    extra_headers: &[(&str, &str)],
    label: &str,
    timeout: Duration,
    max_bytes: usize,
) -> zen_core::Result<(StatusCode, HeaderMap, Vec<u8>)> {
    let mut current = url::Url::parse(raw_url.trim()).map_err(|e| {
        ZenError::with_source(
            ErrorKind::Fetch,
            format!("{label} URL 非法：{raw_url}"),
            e,
        )
    })?;
    for _redirect in 0..=MAX_REDIRECTS {
        match current.scheme() {
            "http" | "https" => {}
            other => {
                return Err(ZenError::new(
                    ErrorKind::Fetch,
                    format!("{label}只支持 http/https，得到 {other}（{current}）"),
                ))
            }
        }
        let current_for_log = current.clone();
        let fut = async {
            let (status, resp_headers, body) = http.send(&current, extra_headers, label).await?;
            let bytes = collect_limited(body, max_bytes, label, current.as_str()).await?;
            Ok::<_, ZenError>((status, resp_headers, bytes))
        };
        let (status, resp_headers, bytes) = tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| {
                ZenError::new(
                    ErrorKind::Fetch,
                    format!(
                        "{label}超时（{}s）：{current_for_log}",
                        timeout.as_secs_f32()
                    ),
                )
            })??;
        if status.is_redirection() {
            if let Some(location) = resp_headers
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
            {
                let next = current.join(location).map_err(|e| {
                    ZenError::with_source(
                        ErrorKind::Fetch,
                        format!("{label}重定向目标非法（{location}）"),
                        e,
                    )
                })?;
                zlog_debug!("{label}重定向 {current} → {next}（HTTP {}）", status.as_u16());
                current = next;
                continue;
            }
            return Err(ZenError::new(
                ErrorKind::Fetch,
                format!("{label} HTTP {} 重定向缺少 Location（{current}）", status.as_u16()),
            ));
        }
        return Ok((status, resp_headers, bytes));
    }
    Err(ZenError::new(
        ErrorKind::Fetch,
        format!("{label}重定向超过 {MAX_REDIRECTS} 次：{raw_url}"),
    ))
}

/// 把错误响应正文压成一行摘要（最多 `limit` 字符；用于失败原因可见）。
fn response_snippet(body: &[u8], limit: usize) -> String {
    let text = String::from_utf8_lossy(body);
    let compact: String = text
        .chars()
        .map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c })
        .collect();
    let trimmed = compact.trim();
    let mut out: String = trimmed.chars().take(limit).collect();
    if trimmed.chars().count() > limit {
        out.push('…');
    }
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// 对外：GitHub Release 检查 + 自动下载
// ---------------------------------------------------------------------------

/// 取 GitHub 最新正式版原始 Release；失败时返回**已格式化、可直接给用户看**的错误串。
async fn fetch_github_release(
    endpoints: &UpdateEndpoints,
    opts: &UpdateHttpOptions,
) -> Result<GitHubRelease, String> {
    let mut http = UpdateHttp::new();
    let headers = [
        ("Accept", update::GITHUB_API_ACCEPT),
        ("X-GitHub-Api-Version", "2022-11-28"),
    ];
    let (status, _resp_headers, body) = get_small(
        &mut http,
        &endpoints.github_latest_release_url,
        &headers,
        "GitHub Releases API 请求",
        opts.api_timeout,
        opts.max_release_bytes,
    )
    .await
    .map_err(|e| e.to_string())?;
    if !status.is_success() {
        let snippet = response_snippet(&body, 200);
        return Err(match status.as_u16() {
            403 | 429 => format!(
                "GitHub Releases API HTTP {}（可能触发 GitHub 限流，请稍后重试）：{snippet}",
                status.as_u16()
            ),
            404 => format!(
                "GitHub Releases API HTTP 404（仓库 {repo} 暂无已发布的正式版 Release）：{snippet}",
                repo = update::GITHUB_REPO
            ),
            code => format!("GitHub Releases API HTTP {code}：{snippet}"),
        });
    }
    update::parse_github_release(&body).map_err(|e| e.to_string())
}

/// GitHub 源的完整流程：检查 →（仅 `Automatic` 且可更新且凭据可得时）下载+校验+暂存。
///
/// - `Disabled`：直接返回 [`UpdateCheck::disabled`]，**不发任何请求**。
/// - `Prompt`：只查发布信息并评估（附资产名/期望摘要，界面可提示），不下载。
/// - `Automatic`：有新版时按 digest → SHA256SUMS.txt 顺序解析摘要；无凭据/无资产/下载/校验失败
///   都写入 `download_error` 并落 warn 日志（界面可见），不会生成 `staged.json`。
pub async fn check_github_update(
    config: &ConfigStore,
    endpoints: &UpdateEndpoints,
    opts: &UpdateHttpOptions,
) -> UpdateCheck {
    let policy = config.update_policy();
    let auto_download = update::should_auto_download(policy);
    if matches!(policy, UpdatePolicy::Disabled) {
        zlog_info!("更新检查：更新策略=disabled，跳过（不检查、不联网）");
        return UpdateCheck::disabled();
    }
    let now = update::now_ms();

    let release = match fetch_github_release(endpoints, opts).await {
        Ok(release) => release,
        Err(message) => {
            zlog_warn!("更新检查失败（GitHub Releases，原文）：{message}");
            let mut check = UpdateCheck::failed_with_source(
                message,
                update::SOURCE_GITHUB_RELEASE,
                now,
            );
            check.auto_download = auto_download;
            return check;
        }
    };

    let release_page = if release.html_url.trim().is_empty() {
        endpoints.github_releases_page_url.clone()
    } else {
        release.html_url.trim().to_string()
    };
    let version = release.tag_name.trim().to_string();
    let manifest_like = update::Release {
        version: version.clone(),
        description: release.body.clone(),
        asset_url: release_page.clone(),
        sha256: String::new(),
    };
    let mut check = UpdateCheck::evaluate_with_source(
        manifest_like,
        update::SOURCE_GITHUB_RELEASE,
        now,
    );
    check.auto_download = auto_download;
    zlog_info!(
        "更新检查（来源=github-release，策略={}，自动下载={}）：tag={}，当前 {}，可更新={}",
        match policy {
            UpdatePolicy::Automatic => "automatic",
            UpdatePolicy::Prompt => "prompt",
            UpdatePolicy::Disabled => "disabled",
        },
        auto_download,
        version,
        check.current_version,
        check.update_available
    );
    if !check.update_available {
        return check;
    }
    if !auto_download {
        // Prompt：只报告有新版，不下载、不额外联网（SHA256SUMS 也不取）。
        // 仍告知选中的资产与 Release 元数据自带的 digest（若有），便于界面/诊断。
        if let Some(picked) = update::select_windows_x64_asset(&release.assets) {
            let digest = update::release_digest_sha256(picked);
            check.asset = Some(UpdateAsset {
                name: picked.name.clone(),
                url: picked.browser_download_url.trim().to_string(),
                size: picked.size,
                digest_source: if digest.is_some() {
                    update::DIGEST_SOURCE_RELEASE.to_string()
                } else {
                    update::DIGEST_SOURCE_NONE.to_string()
                },
                expected_sha256: digest,
            });
        }
        return check;
    }

    // 资产选择：Windows x64 exe（排除校验/签名文件）；找不到给出资产名列表（便于排查命名变化）。
    let picked: GitHubAsset = match update::select_windows_x64_asset(&release.assets) {
        Some(asset) => asset.clone(),
        None => {
            let names: Vec<&str> = release.assets.iter().map(|a| a.name.as_str()).collect();
            let message = format!(
                "Release {version} 无适用的 Windows x64 exe 资产（现有资产：{names:?}）"
            );
            zlog_warn!("更新自动下载失败：{message}");
            check.download_error = Some(message);
            return check;
        }
    };

    // 完整性凭据：digest 优先；没有 digest 才去取 SHA256SUMS.txt。
    let mut sums_text: Option<String> = None;
    let mut sums_error: Option<String> = None;
    if update::release_digest_sha256(&picked).is_none() {
        match update::checksum_asset(&release.assets) {
            Some(sums_asset) => {
                let sums_url = sums_asset.browser_download_url.trim().to_string();
                if sums_url.is_empty() {
                    sums_error = Some(format!(
                        "校验文件 {} 缺少 browser_download_url",
                        sums_asset.name
                    ));
                } else {
                    let mut http = UpdateHttp::new();
                    match get_small(
                        &mut http,
                        &sums_url,
                        &[],
                        "SHA256SUMS.txt 下载",
                        opts.api_timeout,
                        opts.max_checksum_bytes,
                    )
                    .await
                    {
                        Ok((status, _headers, body)) if status.is_success() => {
                            sums_text = Some(String::from_utf8_lossy(&body).into_owned());
                        }
                        Ok((status, _headers, body)) => {
                            sums_error = Some(format!(
                                "下载 {} 失败：HTTP {}（{}）",
                                sums_asset.name,
                                status.as_u16(),
                                response_snippet(&body, 120)
                            ));
                        }
                        Err(e) => {
                            sums_error = Some(format!("下载 {} 失败：{e}", sums_asset.name));
                        }
                    }
                }
            }
            None => {
                sums_error = Some(format!(
                    "Release 未提供 {} 资产",
                    update::CHECKSUM_ASSET_NAME
                ));
            }
        }
    }
    let (expected_sha256, digest_source) = match update::resolve_sha256(
        &picked,
        sums_text.as_deref(),
    ) {
        Some((sha, source)) => (sha, source),
        None => {
            let why = sums_error.unwrap_or_else(|| {
                "SHA256SUMS.txt 中未找到该资产对应摘要".to_string()
            });
            let message = format!(
                "无法校验 {} 的 SHA-256（Release asset 无 digest，且 {why}），已拒绝自动下载",
                picked.name
            );
            zlog_warn!("更新自动下载失败：{message}");
            check.asset = Some(UpdateAsset {
                name: picked.name.clone(),
                url: picked.browser_download_url.clone(),
                size: picked.size,
                expected_sha256: None,
                digest_source: update::DIGEST_SOURCE_NONE.to_string(),
            });
            check.download_error = Some(message);
            return check;
        }
    };
    check.asset = Some(UpdateAsset {
        name: picked.name.clone(),
        url: picked.browser_download_url.clone(),
        size: picked.size,
        expected_sha256: Some(expected_sha256.clone()),
        digest_source: digest_source.to_string(),
    });
    zlog_info!(
        "更新自动下载：{} → 资产 {}（{} 字节），SHA-256 来源={}，暂存根={}",
        version,
        picked.name,
        picked.size,
        digest_source,
        endpoints
            .staging_root
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<应用数据目录>/updates".to_string())
    );
    match download_and_stage(
        &picked,
        &version,
        &expected_sha256,
        &release_page,
        endpoints,
        opts,
    )
    .await
    {
        Ok(staged) => {
            zlog_info!(
                "自动更新已下载并校验 SHA-256：version={} asset={} size={} sha256={} path={}（仅暂存，未安装；不会自动替换运行中的 exe）",
                staged.version,
                staged.asset_name,
                staged.size,
                staged.sha256,
                staged.path
            );
            check.staged = Some(staged);
        }
        Err(e) => {
            let message = e.to_string();
            zlog_warn!("更新自动下载/校验失败（原文）：{message}");
            check.download_error = Some(message);
        }
    }
    check
}

/// 下载资产 + SHA-256 校验 + 原子落盘 + 写 `staged.json`。
///
/// 任何失败都不会留下被当作有效结果的 `staged.json`：校验不匹配的 `.part` 隔离为
/// `<asset>.sha256-mismatch-<ms>`；下载中断/超限/磁盘写失败清理 `.part`；最终 rename 失败清理 `.part`。
async fn download_and_stage(
    asset: &GitHubAsset,
    version: &str,
    expected_sha256: &str,
    release_page: &str,
    endpoints: &UpdateEndpoints,
    opts: &UpdateHttpOptions,
) -> zen_core::Result<StagedUpdate> {
    let asset_url = asset.browser_download_url.trim();
    if asset_url.is_empty() {
        return Err(ZenError::new(
            ErrorKind::Fetch,
            format!("资产 {} 缺少 browser_download_url，无法下载", asset.name),
        ));
    }
    if asset.size > opts.max_asset_bytes {
        return Err(ZenError::new(
            ErrorKind::Fetch,
            format!(
                "资产 {} 声明大小 {} 字节超过下载上限 {} 字节，拒绝下载",
                asset.name, asset.size, opts.max_asset_bytes
            ),
        ));
    }
    let file_name = update::safe_asset_file_name(&asset.name).ok_or_else(|| {
        ZenError::new(
            ErrorKind::Invalid,
            format!("资产名非法，无法安全落盘：{:?}", asset.name),
        )
    })?;
    let root = match &endpoints.staging_root {
        Some(root) => root.clone(),
        None => update::updates_dir_path()?,
    };
    let version_dir = update::version_staging_dir(&root, version);
    tokio::fs::create_dir_all(&version_dir).await.map_err(|e| {
        ZenError::with_source(
            ErrorKind::Io,
            format!("创建更新暂存目录失败：{}", version_dir.display()),
            e,
        )
    })?;
    let final_path = version_dir.join(&file_name);
    let part_path = version_dir.join(format!("{file_name}.part"));
    let part_path_for_task = part_path.clone();

    let download_fut = async move {
        let mut http = UpdateHttp::new();
        let mut current = url::Url::parse(asset_url).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Fetch,
                format!("更新资产 URL 非法：{asset_url}"),
                e,
            )
        })?;
        let mut hasher = Sha256::new();
        let mut written: u64 = 0;
        let mut final_url: Option<String> = None;
        for _redirect in 0..=MAX_REDIRECTS {
            match current.scheme() {
                "http" | "https" => {}
                other => {
                    return Err(ZenError::new(
                        ErrorKind::Fetch,
                        format!("更新资产下载只支持 http/https，得到 {other}（{current}）"),
                    ))
                }
            }
            let (status, headers, mut body) = http.send(&current, &[], "更新资产下载").await?;
            if status.is_redirection() {
                if let Some(location) = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()) {
                    let next = current.join(location).map_err(|e| {
                        ZenError::with_source(
                            ErrorKind::Fetch,
                            format!("更新资产重定向目标非法（{location}）"),
                            e,
                        )
                    })?;
                    zlog_debug!(
                        "更新资产重定向 {current} → {next}（HTTP {}）",
                        status.as_u16()
                    );
                    current = next;
                    continue;
                }
                return Err(ZenError::new(
                    ErrorKind::Fetch,
                    format!(
                        "更新资产下载 HTTP {} 重定向缺少 Location（{current}）",
                        status.as_u16()
                    ),
                ));
            }
            if !status.is_success() {
                let detail = match collect_limited(
                    body,
                    MAX_ERROR_SNIPPET_BYTES,
                    "更新资产错误响应",
                    current.as_str(),
                )
                .await
                {
                    Ok(bytes) => response_snippet(&bytes, 160),
                    Err(_) => String::new(),
                };
                return Err(ZenError::new(
                    ErrorKind::Fetch,
                    format!(
                        "更新资产下载 HTTP {}（{current}）：{detail}",
                        status.as_u16()
                    ),
                ));
            }
            if let Some(cl) = headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
            {
                if cl > opts.max_asset_bytes {
                    return Err(ZenError::new(
                        ErrorKind::Fetch,
                        format!(
                            "更新资产 Content-Length {cl} 字节超过下载上限 {} 字节，拒绝下载（{current}）",
                            opts.max_asset_bytes
                        ),
                    ));
                }
            }
            let mut f = tokio::fs::File::create(&part_path_for_task)
                .await
                .map_err(|e| {
                    ZenError::with_source(
                        ErrorKind::Io,
                        format!("创建下载临时文件失败：{}", part_path_for_task.display()),
                        e,
                    )
                })?;
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|e| {
                    ZenError::new(
                        ErrorKind::Fetch,
                        format!("下载更新资产中断（已写入 {written} 字节，{current}）：{e}"),
                    )
                })?;
                if let Ok(data) = frame.into_data() {
                    if data.is_empty() {
                        continue;
                    }
                    let new_total = written.saturating_add(data.len() as u64);
                    if new_total > opts.max_asset_bytes {
                        return Err(ZenError::new(
                            ErrorKind::Fetch,
                            format!(
                                "更新资产超过下载上限 {} 字节（已下载 {new_total} 字节），已中止",
                                opts.max_asset_bytes
                            ),
                        ));
                    }
                    hasher.update(&data);
                    f.write_all(&data).await.map_err(|e| {
                        ZenError::with_source(
                            ErrorKind::Io,
                            format!(
                                "写入更新资产失败（{}，已写入 {written} 字节）",
                                part_path_for_task.display()
                            ),
                            e,
                        )
                    })?;
                    written = new_total;
                }
            }
            f.flush().await.map_err(|e| {
                ZenError::with_source(
                    ErrorKind::Io,
                    format!("刷新更新资产文件失败：{}", part_path_for_task.display()),
                    e,
                )
            })?;
            drop(f);
            final_url = Some(current.as_str().to_string());
            break;
        }
        let final_url = final_url.ok_or_else(|| {
            ZenError::new(
                ErrorKind::Fetch,
                format!("更新资产下载重定向超过 {MAX_REDIRECTS} 次：{asset_url}"),
            )
        })?;
        Ok::<_, ZenError>((final_url, written, hex_lower(&hasher.finalize())))
    };

    let downloaded = match tokio::time::timeout(opts.asset_timeout, download_fut).await {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(e);
        }
        Err(_elapsed) => {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(ZenError::new(
                ErrorKind::Fetch,
                format!(
                    "更新资产下载超时（{}s）：{asset_url}",
                    opts.asset_timeout.as_secs()
                ),
            ));
        }
    };
    let (final_url, written, actual_sha256) = downloaded;
    if written == 0 {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(ZenError::new(
            ErrorKind::Fetch,
            format!("更新资产下载结果为空文件（0 字节）：{final_url}"),
        ));
    }
    if actual_sha256 != expected_sha256 {
        // 校验失败：隔离未通过校验的文件（可恢复、不运行），不写 staged.json。
        let quarantine = version_dir.join(format!(
            "{file_name}.sha256-mismatch-{}",
            update::now_ms()
        ));
        let note = match tokio::fs::rename(&part_path, &quarantine).await {
            Ok(()) => format!(
                "未通过校验的文件已隔离到 {}（不会运行）",
                quarantine.display()
            ),
            Err(e) => {
                let _ = tokio::fs::remove_file(&part_path).await;
                format!("隔离未通过校验的文件失败（{e}），已清理临时文件")
            }
        };
        return Err(ZenError::new(
            ErrorKind::Invalid,
            format!(
                "SHA-256 校验失败：期望 {expected_sha256}，实际 {actual_sha256}；{note}；未写入 staged.json"
            ),
        ));
    }
    if let Err(e) = tokio::fs::rename(&part_path, &final_path).await {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(ZenError::with_source(
            ErrorKind::Io,
            format!(
                "提交暂存 exe 失败：{} → {}",
                part_path.display(),
                final_path.display()
            ),
            e,
        ));
    }
    let stored_path = if final_path.is_absolute() {
        final_path.clone()
    } else {
        std::env::current_dir()
            .map(|dir| dir.join(&final_path))
            .unwrap_or_else(|_| final_path.clone())
    };
    let record = StagedUpdate {
        version: version.to_string(),
        asset_name: asset.name.clone(),
        asset_url: asset_url.to_string(),
        sha256: actual_sha256,
        size: written,
        path: stored_path.display().to_string(),
        release_url: release_page.to_string(),
        source: update::SOURCE_GITHUB_RELEASE.to_string(),
        verified: true,
        downloaded_at_ms: update::now_ms(),
    };
    if let Err(e) = update::write_staged_record(&version_dir, &record) {
        let _ = tokio::fs::remove_file(&final_path).await;
        return Err(ZenError::new(
            ErrorKind::Io,
            format!("写入暂存记录 staged.json 失败（已清理暂存 exe）：{e}"),
        ));
    }
    Ok(record)
}

// ---------------------------------------------------------------------------
// 单飞 + 短窗合并：避免 GUI 启动检查与 zen-net 定时检查重复并发
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct OkStamp {
    checked_at_ms: u64,
    auto_download: bool,
}

/// 更新检查合并器：单飞锁（同一时刻只允许一轮检查/下载）+ 最近一次成功结果的 60s 合并戳。
///
/// `coalesce_check` 失败（网络错误/下载失败）不写成功戳，下次触发立即重试；成功结果在
/// [`UPDATE_CHECK_COALESCE_MS`] 内且「是否自动下载」口径一致时直接复用缓存，不再发请求。
pub struct UpdateCheckRunner {
    gate: tokio::sync::Mutex<()>,
    last_ok: std::sync::Mutex<Option<OkStamp>>,
}

impl Default for UpdateCheckRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl UpdateCheckRunner {
    pub fn new() -> Self {
        Self {
            gate: tokio::sync::Mutex::new(()),
            last_ok: std::sync::Mutex::new(None),
        }
    }

    fn note_ok(&self, checked_at_ms: u64, auto_download: bool) {
        let mut guard = self.last_ok.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(OkStamp {
            checked_at_ms,
            auto_download,
        });
    }

    fn note_failure(&self) {
        let mut guard = self.last_ok.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    fn recent_ok(&self, now_ms: u64, auto_download: bool) -> Option<u64> {
        let guard = self.last_ok.lock().unwrap_or_else(|e| e.into_inner());
        let stamp = (*guard)?;
        if stamp.auto_download == auto_download
            && now_ms.saturating_sub(stamp.checked_at_ms) < UPDATE_CHECK_COALESCE_MS
        {
            Some(stamp.checked_at_ms)
        } else {
            None
        }
    }
}

/// 单飞+合并地跑一次检查：`run` 只在「没有可复用的近期同口径成功结果」时被调用一次。
///
/// 调用方（`App::check_for_update` 与 `schedule_update_checks`）共享同一个 `update` 槽与
/// `UpdateCheckRunner`，因此 GUI 启动检查与 zen-net 定时检查并发触发时只会真正请求一次。
pub async fn coalesce_check<F, Fut>(
    update: &parking_lot::Mutex<Option<UpdateCheck>>,
    runner: &UpdateCheckRunner,
    auto_download: bool,
    run: F,
) -> zen_core::Result<UpdateCheck>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = zen_core::Result<UpdateCheck>>,
{
    let _gate = runner.gate.lock().await;
    let now = update::now_ms();
    if let Some(stamped_at) = runner.recent_ok(now, auto_download) {
        let cached = update.lock().clone();
        if let Some(check) = cached {
            if check.auto_download == auto_download && !check.has_failure() && !check.disabled {
                zlog_info!(
                    "更新检查合并：{}ms 前已完成同口径成功检查（阈值 {}ms），复用缓存，不重复请求/下载",
                    now.saturating_sub(stamped_at),
                    UPDATE_CHECK_COALESCE_MS
                );
                return Ok(check);
            }
        }
    }
    let result = run().await;
    match &result {
        Ok(check) => {
            if check.has_failure() || check.disabled {
                runner.note_failure();
            } else {
                runner.note_ok(check.checked_at_ms.max(now), auto_download);
            }
            zlog_info!("{}", check.status_text());
            *update.lock() = Some(check.clone());
        }
        Err(e) => {
            runner.note_failure();
            zlog_warn!("检查更新失败（原文）：{e}");
            *update.lock() = Some(UpdateCheck::failed(e.to_string(), update::now_ms()));
        }
    }
    result
}

// ---------------------------------------------------------------------------
// 测试：本地 TcpListener mock HTTP（离线；不访问真实 GitHub）
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod test_server {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// mock 响应：状态码、附加头、正文、可选延迟/省略 Content-Length（close-delimited 流）。
    #[derive(Debug, Clone)]
    pub struct MockResponse {
        pub status: u16,
        pub reason: String,
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
        pub delay: Option<Duration>,
        pub omit_content_length: bool,
    }

    impl MockResponse {
        pub fn new(status: u16, reason: &str) -> Self {
            Self {
                status,
                reason: reason.to_string(),
                headers: Vec::new(),
                body: Vec::new(),
                delay: None,
                omit_content_length: false,
            }
        }

        pub fn ok_text(body: impl Into<String>) -> Self {
            let mut resp = Self::new(200, "OK");
            resp.headers
                .push(("Content-Type".into(), "text/plain; charset=utf-8".into()));
            resp.body = body.into().into_bytes();
            resp
        }

        pub fn ok_json(value: &serde_json::Value) -> Self {
            let mut resp = Self::new(200, "OK");
            resp.headers
                .push(("Content-Type".into(), "application/json".into()));
            resp.body = value.to_string().into_bytes();
            resp
        }

        pub fn ok_bytes(body: Vec<u8>) -> Self {
            let mut resp = Self::new(200, "OK");
            resp.headers
                .push(("Content-Type".into(), "application/octet-stream".into()));
            resp.body = body;
            resp
        }

        pub fn error(status: u16, reason: &str, body: impl Into<String>) -> Self {
            let mut resp = Self::new(status, reason);
            resp.headers
                .push(("Content-Type".into(), "application/json".into()));
            resp.body = body.into().into_bytes();
            resp
        }

        pub fn redirect(location: impl Into<String>) -> Self {
            let mut resp = Self::new(302, "Found");
            resp.headers.push(("Location".into(), location.into()));
            resp
        }

        pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
            self.headers.push((name.to_string(), value.into()));
            self
        }

        pub fn delay(mut self, delay: Duration) -> Self {
            self.delay = Some(delay);
            self
        }

        pub fn omit_content_length(mut self) -> Self {
            self.omit_content_length = true;
            self
        }
    }

    /// 极简 HTTP/1.1 mock 服务器：按 path 路由、记录完整请求（断言 Accept/User-Agent/次数）。
    pub struct MockServer {
        pub base: String,
        routes: Arc<Mutex<HashMap<String, MockResponse>>>,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockServer {
        pub fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("mock server bind");
            let port = listener.local_addr().expect("mock addr").port();
            listener
                .set_nonblocking(true)
                .expect("mock listener nonblocking");
            let routes: Arc<Mutex<HashMap<String, MockResponse>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let routes_thread = routes.clone();
            let requests_thread = requests.clone();
            let stop_thread = stop.clone();
            let handle = std::thread::spawn(move || {
                while !stop_thread.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _addr)) => {
                            let routes = routes_thread.clone();
                            let requests = requests_thread.clone();
                            std::thread::spawn(move || handle_conn(stream, routes, requests));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                base: format!("http://127.0.0.1:{port}"),
                routes,
                requests,
                stop,
                handle: Some(handle),
            }
        }

        pub fn url(&self, path: &str) -> String {
            format!("{}{}", self.base, path)
        }

        pub fn route(&self, path: &str, response: MockResponse) {
            self.routes
                .lock()
                .expect("routes lock")
                .insert(path.to_string(), response);
        }

        pub fn requests(&self) -> Vec<String> {
            self.requests.lock().expect("requests lock").clone()
        }

        pub fn request_count(&self) -> usize {
            self.requests.lock().expect("requests lock").len()
        }
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn handle_conn(
        mut stream: TcpStream,
        routes: Arc<Mutex<HashMap<String, MockResponse>>>,
        requests: Arc<Mutex<Vec<String>>>,
    ) {
        // 非阻塞 listener 在 Windows 上可能让 accept 出的流继承非阻塞模式：写响应会随机 WouldBlock
        // （客户端表现为 “connection error”）。这里显式切回阻塞 + 关 Nagle，保证 mock 稳定。
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > 64 * 1024 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if buf.is_empty() {
            return;
        }
        let request_text = String::from_utf8_lossy(&buf).into_owned();
        let first_line = request_text.lines().next().unwrap_or("").to_string();
        let path = first_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("/")
            .split('?')
            .next()
            .unwrap_or("/")
            .to_string();
        requests
            .lock()
            .expect("requests lock")
            .push(request_text.clone());
        let response = routes
            .lock()
            .expect("routes lock")
            .get(&path)
            .cloned()
            .unwrap_or_else(|| MockResponse::error(404, "Not Found", "{\"message\":\"Not Found\"}"));
        if let Some(delay) = response.delay {
            std::thread::sleep(delay);
        }
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nConnection: close\r\n",
            response.status, response.reason
        );
        for (name, value) in &response.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if !response.omit_content_length {
            head.push_str(&format!("Content-Length: {}\r\n", response.body.len()));
        }
        head.push_str("\r\n");
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&response.body);
        let _ = stream.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::test_server::{MockResponse, MockServer};
    use super::*;
    use serde_json::json;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    use zen_core::config::UpdatePolicy;

    /// mock GitHub API 路径（与 UpdateEndpoints 默认 URL 的路径一致，只把主机换成 127.0.0.1:port）。
    const API_PATH: &str = "/repos/wlfzsd/ZEN-RS/releases/latest";

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// 测试独占目录：放在 CARGO_TARGET_DIR/test-tmp 下（不写仓库、不写系统 TEMP、不写用户目录）。
    fn scratch_dir(tag: &str) -> PathBuf {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"));
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = SCRATCH_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let dir = base.join("test-tmp").join("selfupdate-net").join(format!(
            "{tag}-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hex_lower(&hasher.finalize())
    }

    fn config_store() -> ConfigStore {
        let dir = scratch_dir("config");
        ConfigStore::load_from(&dir).expect("load config store")
    }

    fn endpoints(server: &MockServer, staging_root: &Path) -> UpdateEndpoints {
        UpdateEndpoints {
            github_latest_release_url: server.url(API_PATH),
            github_releases_page_url: "https://github.com/wlfzsd/ZEN-RS/releases".to_string(),
            staging_root: Some(staging_root.to_path_buf()),
        }
    }

    fn fast_opts() -> UpdateHttpOptions {
        UpdateHttpOptions {
            // 并行跑全套测试时机器可能较忙；给 mock 留足余量（超时用例单独用 100ms 选项）。
            api_timeout: Duration::from_secs(8),
            asset_timeout: Duration::from_secs(15),
            ..Default::default()
        }
    }

    fn exe_bytes() -> Vec<u8> {
        // 含 NUL 的任意二进制，模拟 exe 载荷。
        let mut v = Vec::new();
        v.extend_from_slice(b"MZ\x90\x00\x03\x00\x00\x00");
        v.extend(std::iter::repeat_n(0xABu8, 4096));
        v.extend_from_slice(b"zen-selfupdate-test-payload");
        v
    }

    fn release_json(
        base: &str,
        exe_digest: Option<&str>,
        sums_text: Option<&str>,
        exe_name: &str,
        exe_path: &str,
    ) -> serde_json::Value {
        let mut assets = Vec::new();
        if let Some(sums) = sums_text {
            assets.push(json!({
                "name": "SHA256SUMS.txt",
                "browser_download_url": format!("{base}/download/SHA256SUMS.txt"),
                "size": sums.len() as u64,
                "digest": null,
                "content_type": "text/plain"
            }));
        }
        assets.push(json!({
            "name": exe_name,
            "browser_download_url": format!("{base}{exe_path}"),
            "size": 1234,
            "digest": exe_digest,
            "content_type": "application/octet-stream"
        }));
        json!({
            "tag_name": "v99.0.0",
            "body": "## 更新说明\n- 自更新：检查 + 自动下载 + SHA-256 校验",
            "html_url": "https://github.com/wlfzsd/ZEN-RS/releases/tag/v99.0.0",
            "draft": false,
            "prerelease": false,
            "assets": assets
        })
    }

    fn set_policy(config: &ConfigStore, policy: UpdatePolicy) {
        config.set_update_policy(policy).expect("set policy");
    }

    // -------------------- 1. Automatic：检查 + 下载 + 校验 + 落盘 + staged.json --------------------

    #[tokio::test]
    async fn automatic_downloads_verifies_and_stages_via_digest() {
        let server = MockServer::start();
        let bytes = exe_bytes();
        let hex = sha256_hex(&bytes);
        let digest = format!("sha256:{hex}");
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";
        // 资产 URL 先 302 到另一路径（模拟 GitHub → objects.githubusercontent.com），验证跟随重定向。
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(
                &server.base,
                Some(&digest),
                Some(&format!("{hex}  {exe_name}\n")),
                exe_name,
                "/download/zen-99.0.0.exe",
            )),
        );
        server.route(
            "/download/zen-99.0.0.exe",
            MockResponse::redirect(server.url("/blob/zen-99.0.0.exe")),
        );
        server.route("/blob/zen-99.0.0.exe", MockResponse::ok_bytes(bytes.clone()));

        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let staging_root = scratch_dir("stage-digest");
        let check = check_github_update(
            &config,
            &endpoints(&server, &staging_root),
            &fast_opts(),
        )
        .await;

        assert!(check.error.is_none(), "检查不应失败: {:?}", check.error);
        assert!(check.download_error.is_none(), "下载不应失败: {:?}", check.download_error);
        assert!(check.update_available);
        assert_eq!(check.source, update::SOURCE_GITHUB_RELEASE);
        assert_eq!(check.latest.as_ref().map(|l| l.version.as_str()), Some("v99.0.0"));
        assert!(check.auto_download);
        let asset = check.asset.as_ref().expect("应带资产信息");
        assert_eq!(asset.name, exe_name);
        assert_eq!(asset.digest_source, update::DIGEST_SOURCE_RELEASE);
        assert_eq!(asset.expected_sha256.as_deref(), Some(hex.as_str()));

        let staged = check.staged.as_ref().expect("应生成暂存记录");
        assert!(staged.verified);
        assert_eq!(staged.version, "v99.0.0");
        assert_eq!(staged.asset_name, exe_name);
        assert_eq!(staged.sha256, hex);
        assert_eq!(staged.size, bytes.len() as u64);
        assert_eq!(staged.source, update::SOURCE_GITHUB_RELEASE);
        assert_eq!(
            staged.release_url,
            "https://github.com/wlfzsd/ZEN-RS/releases/tag/v99.0.0"
        );
        let staged_path = PathBuf::from(&staged.path);
        assert_eq!(staged_path, staging_root.join("v99.0.0").join(exe_name));
        assert_eq!(std::fs::read(&staged_path).expect("read staged exe"), bytes);
        let version_dir = staging_root.join("v99.0.0");
        assert!(!version_dir.join(format!("{exe_name}.part")).exists(), "临时文件应已 rename");
        let raw_record =
            std::fs::read_to_string(version_dir.join(update::STAGED_RECORD_FILE)).expect("staged.json");
        for key in [
            "version",
            "asset_name",
            "asset_url",
            "sha256",
            "size",
            "path",
            "release_url",
            "source",
            "verified",
            "downloaded_at_ms",
        ] {
            assert!(raw_record.contains(key), "staged.json 缺字段 {key}: {raw_record}");
        }
        let back = update::read_staged_record(&version_dir).expect("read_staged_record");
        assert_eq!(&back, staged);

        // 状态文案：能看到“已下载并校验”和路径，并明确未安装。
        let text = check.status_text();
        assert!(text.contains("发现新版本 v99.0.0"), "{text}");
        assert!(text.contains("已下载并校验 SHA-256"), "{text}");
        assert!(
            text.contains(&staging_root.join("v99.0.0").join(exe_name).display().to_string()),
            "{text}"
        );
        assert!(text.contains("尚未安装"), "{text}");
        assert!(!text.contains("已安装"), "{text}");

        // 请求审计：API + 资产(302) + blob，共 3 次；未请求 SHA256SUMS.txt；带 Accept/User-Agent。
        let reqs = server.requests();
        assert_eq!(
            reqs.len(),
            3,
            "请求序列：{:?}",
            reqs.iter().map(|r| r.lines().next()).collect::<Vec<_>>()
        );
        assert!(!reqs.iter().any(|r| r.contains("SHA256SUMS.txt")), "digest 存在时不应下载校验文件");
        let api_req_lower = reqs[0].to_ascii_lowercase();
        assert!(
            api_req_lower.contains("accept: application/vnd.github+json"),
            "API 请求缺 Accept 头: {}",
            reqs[0]
        );
        assert!(
            api_req_lower.contains("user-agent: zen/"),
            "API 请求缺清晰 User-Agent: {}",
            reqs[0]
        );
        assert!(
            api_req_lower.contains("x-github-api-version: 2022-11-28"),
            "API 请求缺版本头: {}",
            reqs[0]
        );
    }

    // -------------------- 2. Prompt：只报告，不下载 --------------------

    #[tokio::test]
    async fn prompt_mode_reports_without_downloading() {
        let server = MockServer::start();
        let bytes = exe_bytes();
        let hex = sha256_hex(&bytes);
        let digest = format!("sha256:{hex}");
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(&server.base, Some(&digest), None, exe_name, "/download/zen.exe")),
        );
        server.route("/download/zen.exe", MockResponse::ok_bytes(bytes.clone()));

        let config = config_store();
        set_policy(&config, UpdatePolicy::Prompt);
        let staging_root = scratch_dir("stage-prompt");
        let check = check_github_update(&config, &endpoints(&server, &staging_root), &fast_opts()).await;

        assert!(check.error.is_none(), "{:?}", check.error);
        assert!(check.download_error.is_none(), "{:?}", check.download_error);
        assert!(check.update_available);
        assert!(!check.auto_download);
        assert!(check.staged.is_none(), "Prompt 不得下载");
        let asset = check.asset.as_ref().expect("应告知资产与期望摘要");
        assert_eq!(asset.expected_sha256.as_deref(), Some(hex.as_str()));
        assert_eq!(asset.digest_source, update::DIGEST_SOURCE_RELEASE);
        assert!(!staging_root.join("v99.0.0").exists(), "Prompt 不得创建暂存目录");
        let text = check.status_text();
        assert!(text.contains("发现新版本 v99.0.0"), "{text}");
        assert!(text.contains("未自动下载"), "{text}");
        assert!(!text.contains("已下载并校验"), "{text}");
        assert_eq!(server.request_count(), 1, "Prompt 只应请求一次 API");
        assert!(server.requests()[0].starts_with("GET /repos/wlfzsd/ZEN-RS/releases/latest "));
    }

    // -------------------- 3. Disabled：不检查、不联网 --------------------

    #[tokio::test]
    async fn disabled_policy_makes_no_request() {
        let server = MockServer::start();
        let config = config_store();
        set_policy(&config, UpdatePolicy::Disabled);
        let staging_root = scratch_dir("stage-disabled");
        let check = check_github_update(&config, &endpoints(&server, &staging_root), &fast_opts()).await;
        assert!(check.disabled);
        assert_eq!(check.source, update::SOURCE_DISABLED);
        assert!(check.latest.is_none() && !check.update_available);
        assert!(check.error.is_none() && check.download_error.is_none());
        assert!(check.staged.is_none());
        assert_eq!(server.request_count(), 0, "Disabled 不得发任何请求");
        assert!(check.status_text().contains("不检查"), "{}", check.status_text());
        assert!(!staging_root.join("v99.0.0").exists());
    }

    // -------------------- 4. digest 缺失 → 回退 SHA256SUMS.txt --------------------

    #[tokio::test]
    async fn sha256sums_fallback_used_when_digest_missing() {
        let server = MockServer::start();
        let bytes = exe_bytes();
        let hex = sha256_hex(&bytes);
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";
        let sums = format!("# checksums\n{hex}  {exe_name}\n");
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(&server.base, None, Some(&sums), exe_name, "/download/zen.exe")),
        );
        server.route("/download/SHA256SUMS.txt", MockResponse::ok_text(sums));
        server.route("/download/zen.exe", MockResponse::ok_bytes(bytes.clone()));

        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let staging_root = scratch_dir("stage-sums");
        let check = check_github_update(&config, &endpoints(&server, &staging_root), &fast_opts()).await;

        assert!(check.error.is_none(), "{:?}", check.error);
        assert!(check.download_error.is_none(), "{:?}", check.download_error);
        let asset = check.asset.as_ref().expect("asset");
        assert_eq!(asset.digest_source, update::DIGEST_SOURCE_SUMS);
        assert_eq!(asset.expected_sha256.as_deref(), Some(hex.as_str()));
        let staged = check.staged.as_ref().expect("应暂存成功");
        assert_eq!(staged.sha256, hex);
        assert_eq!(std::fs::read(&staged.path).expect("read exe"), bytes);
        // 请求顺序：API → SHA256SUMS.txt → exe。
        let reqs = server.requests();
        assert_eq!(reqs.len(), 3, "请求数：{}", reqs.len());
        assert!(reqs[1].starts_with("GET /download/SHA256SUMS.txt "));
        assert!(reqs[2].starts_with("GET /download/zen.exe "));
    }

    // -------------------- 5. digest 优先于 SHA256SUMS（即使 sums 里是错值） --------------------

    #[tokio::test]
    async fn digest_preferred_over_sha256sums_even_if_sums_wrong() {
        let server = MockServer::start();
        let bytes = exe_bytes();
        let hex = sha256_hex(&bytes);
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";
        let wrong = "0".repeat(64);
        let sums = format!("{wrong}  {exe_name}\n");
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(
                &server.base,
                Some(&format!("sha256:{hex}")),
                Some(&sums),
                exe_name,
                "/download/zen.exe",
            )),
        );
        server.route("/download/SHA256SUMS.txt", MockResponse::ok_text(sums));
        server.route("/download/zen.exe", MockResponse::ok_bytes(bytes.clone()));

        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let staging_root = scratch_dir("stage-digest-priority");
        let check = check_github_update(&config, &endpoints(&server, &staging_root), &fast_opts()).await;

        assert!(check.download_error.is_none(), "{:?}", check.download_error);
        let asset = check.asset.as_ref().expect("asset");
        assert_eq!(asset.digest_source, update::DIGEST_SOURCE_RELEASE);
        assert_eq!(asset.expected_sha256.as_deref(), Some(hex.as_str()));
        let staged = check.staged.as_ref().expect("应暂存成功");
        assert_eq!(staged.sha256, hex);
        let reqs = server.requests();
        assert_eq!(reqs.len(), 2, "digest 存在时不应下载 SHA256SUMS.txt");
        assert!(!reqs.iter().any(|r| r.contains("SHA256SUMS.txt")));
    }

    // -------------------- 6. SHA-256 不符：报错 + 隔离 + 不写 staged.json --------------------

    #[tokio::test]
    async fn sha_mismatch_rejects_quarantines_and_records_error() {
        let server = MockServer::start();
        let bytes = exe_bytes();
        let wrong_hex = "f".repeat(64);
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(
                &server.base,
                Some(&format!("sha256:{wrong_hex}")),
                None,
                exe_name,
                "/download/zen.exe",
            )),
        );
        server.route("/download/zen.exe", MockResponse::ok_bytes(bytes.clone()));

        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let staging_root = scratch_dir("stage-mismatch");
        let check = check_github_update(&config, &endpoints(&server, &staging_root), &fast_opts()).await;

        assert!(check.update_available);
        assert!(check.staged.is_none(), "校验失败不得产生 staged 记录");
        let err = check.download_error.clone().expect("必须报告下载/校验失败");
        assert!(err.contains("SHA-256 校验失败"), "{err}");
        assert!(err.contains(&wrong_hex), "错误应含期望摘要: {err}");
        assert!(err.contains(&sha256_hex(&bytes)), "错误应含实际摘要: {err}");
        assert!(err.contains("未写入 staged.json"), "{err}");
        let text = check.status_text();
        assert!(text.contains("自动下载/校验失败"), "{text}");
        assert!(text.contains("SHA-256 校验失败"), "{text}");
        assert!(!text.contains("已下载并校验"), "{text}");

        let version_dir = staging_root.join("v99.0.0");
        assert!(!version_dir.join(update::STAGED_RECORD_FILE).exists(), "不得写 staged.json");
        assert!(!version_dir.join(exe_name).exists(), "不得落正式文件名");
        assert!(!version_dir.join(format!("{exe_name}.part")).exists(), "不得留 .part");
        // 未通过校验的文件被隔离（可恢复），内容保留供诊断，但不会运行。
        let quarantined: Vec<PathBuf> = std::fs::read_dir(&version_dir)
            .expect("read version dir")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&format!("{exe_name}.sha256-mismatch-")))
            })
            .collect();
        assert_eq!(quarantined.len(), 1, "应有且仅有一个隔离文件: {quarantined:?}");
        assert_eq!(std::fs::read(&quarantined[0]).expect("read quarantine"), bytes);
        // 状态内存里的 record 也不应被读出。
        assert!(update::read_staged_record(&version_dir).is_none());
    }

    // -------------------- 7. 无 digest 且无 SHA256SUMS → 拒绝下载 --------------------

    #[tokio::test]
    async fn missing_digest_and_sums_refuses_download() {
        let server = MockServer::start();
        let bytes = exe_bytes();
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(&server.base, None, None, exe_name, "/download/zen.exe")),
        );
        server.route("/download/zen.exe", MockResponse::ok_bytes(bytes.clone()));

        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let staging_root = scratch_dir("stage-nodigest");
        let check = check_github_update(&config, &endpoints(&server, &staging_root), &fast_opts()).await;

        assert!(check.update_available, "仍应报告有新版");
        assert!(check.staged.is_none());
        let err = check.download_error.clone().expect("必须报告无法校验");
        assert!(err.contains("无法校验"), "{err}");
        assert!(err.contains("已拒绝自动下载"), "{err}");
        assert!(err.contains("SHA256SUMS.txt"), "应说明缺什么: {err}");
        let asset = check.asset.as_ref().expect("应告知资产信息");
        assert!(asset.expected_sha256.is_none());
        assert_eq!(asset.digest_source, update::DIGEST_SOURCE_NONE);
        assert_eq!(server.request_count(), 1, "无摘要时不得请求 exe 资产");
        assert!(!staging_root.join("v99.0.0").exists(), "拒绝下载时不应创建暂存目录");
        assert!(!check.status_text().contains("已下载并校验"), "{}", check.status_text());
    }

    // -------------------- 8. SHA256SUMS.txt 里没有该 exe 的条目 → 拒绝下载 --------------------

    #[tokio::test]
    async fn sha256sums_missing_entry_refuses_download() {
        let server = MockServer::start();
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";
        let sums = format!("{}  some-other-file.exe\n", "a".repeat(64));
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(&server.base, None, Some(&sums), exe_name, "/download/zen.exe")),
        );
        server.route("/download/SHA256SUMS.txt", MockResponse::ok_text(sums));
        server.route("/download/zen.exe", MockResponse::ok_bytes(exe_bytes()));

        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let staging_root = scratch_dir("stage-sums-missing-entry");
        let check = check_github_update(&config, &endpoints(&server, &staging_root), &fast_opts()).await;

        let err = check.download_error.clone().expect("必须报告无法校验");
        assert!(err.contains("无法校验"), "{err}");
        assert!(err.contains("未找到该资产对应摘要"), "{err}");
        assert!(check.staged.is_none());
        let reqs = server.requests();
        assert_eq!(reqs.len(), 2, "API + SHA256SUMS，共 2 次；不得请求 exe");
        assert!(reqs[1].starts_with("GET /download/SHA256SUMS.txt "));
    }

    // -------------------- 9. 错误可见：404 / 403 限流 / 超时 / 连接失败 --------------------

    #[tokio::test]
    async fn http_404_and_403_rate_limit_are_reported_with_body() {
        // 404：仓库暂无正式 Release。
        let server = MockServer::start();
        server.route(
            API_PATH,
            MockResponse::error(404, "Not Found", "{\"message\":\"Not Found\"}"),
        );
        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let staging_root = scratch_dir("stage-404");
        let check = check_github_update(&config, &endpoints(&server, &staging_root), &fast_opts()).await;
        assert!(check.latest.is_none());
        assert!(!check.update_available);
        let err = check.error.clone().expect("404 必须成为可见错误");
        assert!(err.contains("HTTP 404"), "{err}");
        assert!(err.contains("wlfzsd/ZEN-RS"), "{err}");
        assert!(err.contains("Not Found"), "应保留响应原文摘要: {err}");
        assert!(check.status_text().contains("检查更新失败"), "{}", check.status_text());
        assert!(check.staged.is_none());
        assert_eq!(server.request_count(), 1);

        // 403：GitHub 未认证限流（rate limit）→ 错误文案提示限流。
        let server403 = MockServer::start();
        server403.route(
            API_PATH,
            MockResponse::error(
                403,
                "Forbidden",
                "{\"message\":\"API rate limit exceeded for 1.2.3.4\"}",
            ),
        );
        let staging403 = scratch_dir("stage-403");
        let check403 = check_github_update(&config, &endpoints(&server403, &staging403), &fast_opts()).await;
        let err = check403.error.clone().expect("403 必须成为可见错误");
        assert!(err.contains("HTTP 403"), "{err}");
        assert!(err.contains("限流"), "{err}");
        assert!(err.contains("rate limit exceeded"), "应保留响应原文摘要: {err}");
        assert!(check403.status_text().contains("检查更新失败"), "{}", check403.status_text());
        assert!(check403.staged.is_none());
    }

    #[tokio::test]
    async fn api_timeout_is_reported_not_panicking() {
        let server = MockServer::start();
        let bytes = exe_bytes();
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(
                &server.base,
                Some(&format!("sha256:{}", sha256_hex(&bytes))),
                None,
                exe_name,
                "/download/zen.exe",
            ))
            .delay(Duration::from_millis(450)),
        );
        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let staging_root = scratch_dir("stage-timeout");
        let mut opts = fast_opts();
        opts.api_timeout = Duration::from_millis(100);
        let started = std::time::Instant::now();
        let check = check_github_update(&config, &endpoints(&server, &staging_root), &opts).await;
        assert!(started.elapsed() < Duration::from_millis(1200), "超时应及时返回");
        let err = check.error.clone().expect("超时必须成为可见错误");
        assert!(err.contains("超时"), "{err}");
        assert!(err.contains("GitHub Releases API"), "{err}");
        assert!(check.staged.is_none());
        assert!(check.status_text().contains("检查更新失败"), "{}", check.status_text());
    }

    #[tokio::test]
    async fn connection_refused_is_reported_as_check_failure() {
        // 绑一个端口后立刻释放，得到“拒绝连接”的本地端点。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        let endpoints = UpdateEndpoints {
            github_latest_release_url: format!("http://127.0.0.1:{port}/repos/wlfzsd/ZEN-RS/releases/latest"),
            github_releases_page_url: "https://github.com/wlfzsd/ZEN-RS/releases".to_string(),
            staging_root: Some(scratch_dir("stage-refused")),
        };
        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let check = check_github_update(&config, &endpoints, &fast_opts()).await;
        let err = check.error.clone().expect("连接失败必须可见");
        assert!(
            err.contains("连接") || err.contains("GitHub Releases API"),
            "错误应指出连接失败: {err}"
        );
        assert!(check.status_text().contains("检查更新失败"), "{}", check.status_text());
        assert!(check.staged.is_none());
    }

    // -------------------- 10. 大小上限：声明大小 / Content-Length / 流式超限 --------------------

    #[tokio::test]
    async fn oversized_asset_is_refused_by_metadata_and_stream_cap() {
        let bytes = exe_bytes();
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";

        // (a) Release 元数据声明 size=1234 > 上限 100：下载前直接拒绝。
        let server = MockServer::start();
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(
                &server.base,
                Some(&format!("sha256:{}", sha256_hex(&bytes))),
                None,
                exe_name,
                "/download/zen.exe",
            )),
        );
        server.route("/download/zen.exe", MockResponse::ok_bytes(bytes.clone()));
        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let mut opts = fast_opts();
        opts.max_asset_bytes = 100;
        let check = check_github_update(
            &config,
            &endpoints(&server, &scratch_dir("stage-oversize-meta")),
            &opts,
        )
        .await;
        let err = check.download_error.clone().expect("元数据超限应报错");
        assert!(err.contains("超过下载上限 100 字节"), "{err}");
        assert_eq!(server.request_count(), 1, "元数据已超限，不应发起资产请求");

        // (b) 声明 size 小、实际响应带超大 Content-Length：请求资产前拒绝（不下正文）。
        let server_cl = MockServer::start();
        server_cl.route(
            API_PATH,
            MockResponse::ok_json(&json!({
                "tag_name": "v99.0.0",
                "body": "x",
                "assets": [{
                    "name": exe_name,
                    "browser_download_url": format!("{}/download/zen.exe", server_cl.base),
                    "size": 10,
                    "digest": format!("sha256:{}", sha256_hex(&bytes))
                }]
            })),
        );
        server_cl.route(
            "/download/zen.exe",
            MockResponse::ok_bytes(bytes.clone())
                .omit_content_length()
                .header("Content-Length", "999999"),
        );
        let staging_cl = scratch_dir("stage-oversize-cl");
        let check_cl = check_github_update(&config, &endpoints(&server_cl, &staging_cl), &opts).await;
        let err = check_cl.download_error.clone().expect("Content-Length 超限应报错");
        assert!(err.contains("Content-Length 999999"), "{err}");
        assert!(err.contains("超过下载上限 100 字节"), "{err}");
        assert!(!staging_cl.join("v99.0.0").join(exe_name).exists());
        assert!(!staging_cl.join("v99.0.0").join(format!("{exe_name}.part")).exists());

        // (c) 无 Content-Length（close-delimited 流），正文超过上限：流式读到超限即中止并清理 .part。
        let server_stream = MockServer::start();
        server_stream.route(
            API_PATH,
            MockResponse::ok_json(&json!({
                "tag_name": "v99.0.0",
                "body": "x",
                "assets": [{
                    "name": exe_name,
                    "browser_download_url": format!("{}/download/zen.exe", server_stream.base),
                    "size": 10,
                    "digest": format!("sha256:{}", sha256_hex(&bytes))
                }]
            })),
        );
        server_stream.route(
            "/download/zen.exe",
            MockResponse::ok_bytes(bytes.clone()).omit_content_length(),
        );
        let staging_stream = scratch_dir("stage-oversize-stream");
        let check_stream =
            check_github_update(&config, &endpoints(&server_stream, &staging_stream), &opts).await;
        let err = check_stream.download_error.clone().expect("流式超限应报错");
        assert!(err.contains("超过下载上限 100 字节"), "{err}");
        assert!(!staging_stream.join("v99.0.0").join(exe_name).exists(), "超限不得落正式文件");
        assert!(
            !staging_stream.join("v99.0.0").join(format!("{exe_name}.part")).exists(),
            "超限后应清理 .part"
        );
        assert!(!staging_stream.join("v99.0.0").join(update::STAGED_RECORD_FILE).exists());
    }

    // -------------------- 11. 磁盘失败：暂存根不可创建 → 可见错误 --------------------

    #[tokio::test]
    async fn disk_failure_is_reported_and_not_staged() {
        let server = MockServer::start();
        let bytes = exe_bytes();
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(
                &server.base,
                Some(&format!("sha256:{}", sha256_hex(&bytes))),
                None,
                exe_name,
                "/download/zen.exe",
            )),
        );
        server.route("/download/zen.exe", MockResponse::ok_bytes(bytes.clone()));
        // 用一个普通文件充当“暂存根目录”，create_dir_all 必失败（磁盘/路径错误路径）。
        let root = scratch_dir("stage-disk-fail");
        let file_as_root = root.join("not-a-dir");
        std::fs::write(&file_as_root, b"occupied").expect("write blocker file");

        let config = config_store();
        set_policy(&config, UpdatePolicy::Automatic);
        let endpoints = UpdateEndpoints {
            github_latest_release_url: server.url(API_PATH),
            github_releases_page_url: "https://github.com/wlfzsd/ZEN-RS/releases".to_string(),
            staging_root: Some(file_as_root.clone()),
        };
        let check = check_github_update(&config, &endpoints, &fast_opts()).await;
        assert!(check.update_available);
        assert!(check.staged.is_none());
        let err = check.download_error.clone().expect("磁盘失败必须可见");
        assert!(err.contains("创建更新暂存目录失败"), "{err}");
        assert!(check.status_text().contains("自动下载/校验失败"), "{}", check.status_text());
        // 失败时不应留下 staged.json（也不可能写进“文件目录”）。
        assert!(update::read_staged_record(&file_as_root.join("v99.0.0")).is_none());
    }

    // -------------------- 12. 单飞 + 60s 合并：并发/连续触发只发一轮请求 --------------------

    #[tokio::test]
    async fn coalesce_check_dedupes_concurrent_and_back_to_back_checks() {
        let server = MockServer::start();
        let bytes = exe_bytes();
        let digest = format!("sha256:{}", sha256_hex(&bytes));
        let exe_name = "zen-plus-rs-v99.0.0-windows-x64.exe";
        server.route(
            API_PATH,
            MockResponse::ok_json(&release_json(&server.base, Some(&digest), None, exe_name, "/download/zen.exe")),
        );
        server.route("/download/zen.exe", MockResponse::ok_bytes(bytes.clone()));

        let config = Arc::new(config_store());
        set_policy(&config, UpdatePolicy::Automatic);
        let endpoints = endpoints(&server, &scratch_dir("stage-coalesce"));
        let opts = fast_opts();
        let update = parking_lot::Mutex::new(None::<UpdateCheck>);
        let runner = UpdateCheckRunner::new();

        // 两个并发调用（模拟 GUI 启动检查 + zen-net 定时检查同时到点）。
        let (cfg_a, cfg_b) = (config.clone(), config.clone());
        let (ep_a, ep_b) = (endpoints.clone(), endpoints.clone());
        let (op_a, op_b) = (opts.clone(), opts.clone());
        let (r_a, r_b) = tokio::join!(
            coalesce_check(&update, &runner, true, move || async move {
                Ok(check_github_update(&cfg_a, &ep_a, &op_a).await)
            }),
            coalesce_check(&update, &runner, true, move || async move {
                Ok(check_github_update(&cfg_b, &ep_b, &op_b).await)
            }),
        );
        let (a, b) = (r_a.expect("check a"), r_b.expect("check b"));
        assert!(a.is_staged(), "a 应下载并校验成功: error={:?} download_error={:?}", a.error, a.download_error);
        assert!(b.is_staged(), "b 应下载并校验成功: error={:?} download_error={:?}", b.error, b.download_error);
        assert_eq!(a.staged, b.staged, "两个调用应看到同一份暂存记录");
        // API(1) + exe(1) = 2 次；两个并发调用合计只发一轮。
        assert_eq!(
            server.request_count(),
            2,
            "并发触发不应重复请求/下载；实际请求：{:?}",
            server.requests().iter().map(|r| r.lines().next()).collect::<Vec<_>>()
        );
        // 再连续调用一次（窗口内）：命中缓存，不再发请求。
        let c = coalesce_check(&update, &runner, true, || async {
            Err::<UpdateCheck, ZenError>(ZenError::new(
                ErrorKind::Invalid,
                "窗口内不应再次执行 run 闭包/重复请求",
            ))
        })
        .await
        .expect("窗口内应命中缓存而非重新检查");
        assert!(c.is_staged());
        assert_eq!(server.request_count(), 2);
        assert!(update.lock().as_ref().is_some_and(|u| u.is_staged()));

        // 自动下载口径变化（Prompt）：不能复用 Automatic 的缓存结果，必须重新检查（但不下载）。
        let cfg_p = config.clone();
        let ep_p = endpoints.clone();
        let op_p = opts.clone();
        set_policy(&config, UpdatePolicy::Prompt);
        let d = coalesce_check(&update, &runner, false, move || async move {
            Ok(check_github_update(&cfg_p, &ep_p, &op_p).await)
        })
        .await
        .expect("prompt check");
        assert!(!d.auto_download);
        assert!(d.staged.is_none());
        assert_eq!(server.request_count(), 3, "口径变化应重新检查一次（仅 API）");
    }

    #[tokio::test]
    async fn coalesce_check_does_not_cache_failures() {
        let server = MockServer::start();
        server.route(
            API_PATH,
            MockResponse::error(404, "Not Found", "{\"message\":\"Not Found\"}"),
        );
        let config = Arc::new(config_store());
        set_policy(&config, UpdatePolicy::Automatic);
        let endpoints = endpoints(&server, &scratch_dir("stage-coalesce-fail"));
        let opts = fast_opts();
        let update = parking_lot::Mutex::new(None::<UpdateCheck>);
        let runner = UpdateCheckRunner::new();

        for _ in 0..2 {
            let cfg = config.clone();
            let ep = endpoints.clone();
            let op = opts.clone();
            let r = coalesce_check(&update, &runner, true, move || async move {
                Ok(check_github_update(&cfg, &ep, &op).await)
            })
            .await
            .expect("Ok(check with error)");
            assert!(!r.update_available);
            assert!(r.error.is_some());
        }
        // 失败结果不合并：两次触发各发一次 API 请求（便于用户重试/稍后自动重试）。
        assert_eq!(server.request_count(), 2, "失败结果不应被短窗缓存");
        // 槽位里是最近一次失败结果（界面可见失败原因）。
        let cached = update.lock().clone().expect("cached failure");
        assert!(cached.status_text().contains("检查更新失败"), "{}", cached.status_text());
    }

    // -------------------- 13. 暂存目录缺省：落在应用数据目录 updates 下（不写 TEMP/仓库） --------------------

    #[test]
    fn default_staging_root_is_under_app_data_updates() {
        // 不实际下载；只验证路径解析契约（updates_dir_path 取 data_dir/updates）。
        let updates = update::updates_dir_path().expect("updates dir");
        assert!(updates.ends_with("updates"), "{}", updates.display());
        let data = zen_core::paths::data_dir_path().expect("data dir");
        assert_eq!(updates, data.join("updates"));
        assert!(!updates.to_string_lossy().to_ascii_lowercase().contains("\\temp\\"));
        let staged = update::version_staging_dir(&updates, "v99.0.0");
        assert_eq!(staged, updates.join("v99.0.0"));
        assert_eq!(update::staged_record_path(&staged), staged.join("staged.json"));
    }

    #[test]
    fn user_agent_is_clear_and_non_empty() {
        let ua = update::update_user_agent();
        assert!(ua.starts_with("Zen/"), "{ua}");
        assert!(ua.contains("zen-plus-rs"), "{ua}");
        assert!(ua.contains("self-update"), "{ua}");
        assert!(!ua.contains('\n') && !ua.contains('\r'), "{ua}");
    }
}
