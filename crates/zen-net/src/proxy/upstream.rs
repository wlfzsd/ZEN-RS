//! 上游代理链：解析上游 URL、建立 CONNECT 隧道（HTTP/HTTPS 上游）与 SOCKS5 握手。
//!
//! 对应 Go `internal/proxy/{upstreamchain.go,uptls.go}` 的协议部分：
//! - HTTP 上游：`CONNECT host:port HTTP/1.1` + `Host:` + 可选 `Proxy-Authorization: Basic`；
//! - SOCKS5：RFC 1928（无认证 / 用户名密码）+ RFC 1929；
//! - Go 只支持 `http` scheme；本移植按 lead 要求扩展到 `https`（先 TLS 到上游再 CONNECT）
//!   与 `socks5`/`socks5h`。
//!
//! 未覆盖（Go 有、Rust 无等价依赖）：uTLS 抓取浏览器 ClientHello 原样重放、fhttp h2
//! 指纹重放（`uptls.go`）。本模块只做协议级隧道，不做 TLS 指纹镜像（报告已列）。
//!
//! 上游配置的持久化/校验复用 `zen_core::config::UpstreamProxyConfig`，本模块只消费
//! 渲染好的 URL（[`UpstreamProxy::from_url`]），不重复实现配置模型。

use std::sync::Arc;
use std::time::Duration;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use zen_core::config::ConfigValueSource;
use zen_core::error::{ErrorKind, Result, ZenError};

use super::egress::{self, EgressStage, StageError};

/// 与上游握手总超时（Go `upstreamchain.go` 用 30s）。
pub const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// 上游阶段错误文案里的 `host=` 占位。
///
/// 上游代理自身的地址只进日志（`connect_tunnel` 的 WARN 行），**不进用户可见的
/// 错误文本**——审计 P3 曾发现错误页把上游 IP:port 渲染给客户端。
const UPSTREAM_STAGE_HOST: &str = "上游代理";

/// CONNECT 响应头读取上限（防御：恶意/错误上游返回无限头）。
const MAX_CONNECT_RESPONSE_HEAD: usize = 64 * 1024;

/// 上游代理类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamKind {
    /// HTTP 代理（明文，`CONNECT` 建隧道）。
    Http,
    /// HTTPS 代理（先 TLS 到上游，再在其上发 `CONNECT`）。
    Https,
    /// SOCKS5（RFC 1928；`socks5h` 同义，域名由代理解析）。
    Socks5,
}

impl UpstreamKind {
    /// 该类型的默认端口（URL 未写端口时）。
    pub fn default_port(self) -> u16 {
        match self {
            UpstreamKind::Http => 80,
            UpstreamKind::Https => 443,
            UpstreamKind::Socks5 => 1080,
        }
    }

    fn from_scheme(scheme: &str) -> Option<Self> {
        match scheme {
            "http" => Some(UpstreamKind::Http),
            "https" => Some(UpstreamKind::Https),
            // socks5h = 让代理做域名解析，与本实现“域名原样发给代理”的行为一致。
            "socks5" | "socks5h" => Some(UpstreamKind::Socks5),
            _ => None,
        }
    }
}

/// 一条上游代理配置（已解析）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamProxy {
    pub kind: UpstreamKind,
    pub host: String,
    pub port: u16,
    /// `(username, password)`；`None` 表示无认证。
    pub auth: Option<(String, String)>,
    /// 上游 TLS 信任配置（`upstream.tls.*`；默认=系统根证书 + 正常校验）。
    pub tls: UpstreamTlsOptions,
}

/// 上游 TLS 信任配置（`upstream.tls.*`，lead 2026-12-09 派单）。
///
/// 两项默认都不启用——不配置时行为与原来完全一致：系统根证书 + 正常校验
/// （`rustls_native_certs`）。两项只影响"本进程到上游代理"这一跳，不影响出站到源站的 TLS。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTlsOptions {
    /// `upstream.tls.ca_file`：PEM 文件路径。**追加**进系统根存储（不清空系统根）。
    pub ca_file: Option<PathBuf>,
    /// `upstream.tls.insecure`：`true` 时关闭证书校验。自签代理调试的逃生门，**不是默认路径**。
    pub insecure: bool,
    /// 生效值来源（启动日志自报用；`default` = 未配置/用默认）。
    pub source: ConfigValueSource,
}

impl Default for UpstreamTlsOptions {
    fn default() -> Self {
        Self {
            ca_file: None,
            insecure: false,
            source: ConfigValueSource::Default,
        }
    }
}

impl UpstreamTlsOptions {
    /// 是否全部取默认值（系统根证书 + 正常校验）。
    pub fn is_default(&self) -> bool {
        self.ca_file.is_none() && !self.insecure
    }
}

impl UpstreamProxy {
    /// 从 URL 解析：`http://user:pass@host:port`、`https://...`、`socks5://...`。
    ///
    /// 兼容裸 `host:port`（按 `http`，与 zen-core `from_legacy_url` 的迁移语义一致）。
    /// 端口缺省按协议补 80/443/1080。
    pub fn from_url(url: &str) -> Result<Self> {
        let raw = url.trim();
        if raw.is_empty() {
            return Err(ZenError::new(ErrorKind::Invalid, "upstream URL is empty"));
        }
        let normalized = if raw.contains("://") {
            raw.to_string()
        } else {
            format!("http://{raw}")
        };
        let parsed = url::Url::parse(&normalized).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Invalid,
                format!("invalid upstream URL {raw:?}"),
                e,
            )
        })?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        let kind = UpstreamKind::from_scheme(&scheme).ok_or_else(|| {
            ZenError::new(
                ErrorKind::Unsupported,
                format!("unsupported upstream proxy scheme {scheme:?} (want http/https/socks5)"),
            )
        })?;
        let host = parsed.host_str().unwrap_or_default().trim().to_string();
        if host.is_empty() {
            return Err(ZenError::new(
                ErrorKind::Invalid,
                format!("upstream URL {raw:?} has no host"),
            ));
        }
        let port = parsed.port().unwrap_or_else(|| kind.default_port());
        // userinfo 存在才带认证；`http://:pass@host` 这种空用户名也保留（Go url.User != nil）。
        let auth = if parsed.username().is_empty() && parsed.password().is_none() {
            None
        } else {
            Some((
                percent_decode(parsed.username()),
                parsed
                    .password()
                    .map(percent_decode)
                    .unwrap_or_default(),
            ))
        };
        Ok(Self {
            kind,
            host,
            port,
            auth,
            tls: UpstreamTlsOptions::default(),
        })
    }

    /// 从 zen-core 的上游配置构造；未启用返回 `Ok(None)`。
    pub fn from_config(cfg: &zen_core::config::UpstreamProxyConfig) -> Result<Option<Self>> {
        if !cfg.enabled {
            return Ok(None);
        }
        let url = cfg.url().ok_or_else(|| {
            ZenError::new(
                ErrorKind::Invalid,
                "upstream config is enabled but produces no URL (missing kind/host/port)",
            )
        })?;
        Self::from_url(&url).map(Some)
    }

    /// 从 URL 构造并装上上游 TLS 信任配置（`upstream.tls.*`）。
    ///
    /// 这是**装配点**：装配时打一次生效值自报（规则30 ③），`insecure=true` 必打 WARN。
    /// `UpstreamProxy::from_url` 等价于"全部取默认值"，不触发这条日志。
    pub fn from_url_with_tls(url: &str, tls: UpstreamTlsOptions) -> Result<Self> {
        let mut proxy = Self::from_url(url)?;
        log_tls_effective(&tls);
        proxy.tls = tls;
        Ok(proxy)
    }

    /// `host:port`（日志/诊断用）。
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// 与上游建立到 `target_host:target_port` 的隧道。
    ///
    /// - HTTP 上游：明文 CONNECT，返回 [`UpstreamStream::Plain`]；
    /// - HTTPS 上游：TLS 到上游后 CONNECT，返回 [`UpstreamStream::Tls`]；
    /// - SOCKS5：完成 RFC 1928/1929 握手，返回 [`UpstreamStream::Plain`]。
    pub async fn connect_tunnel(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<UpstreamStream> {
        let result = self.connect_tunnel_inner(target_host, target_port).await;
        if let Err(e) = &result {
            // 上游地址只进日志、**不进面向用户的错误文本**：错误文本会被 server.rs 的
            // 502 错误页原样渲染给客户端（审计 P3：错误页曾把上游 IP:port 写进页面）。
            zen_core::zlog_warn!(
                "上游代理 {} 建立到 {}:{} 的通道失败: {e}",
                self.authority(),
                target_host,
                target_port
            );
        }
        result
    }

    async fn connect_tunnel_inner(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<UpstreamStream> {
        match self.kind {
            UpstreamKind::Http => {
                let mut stream = self.connect_tcp().await?;
                self.http_connect(&mut stream, target_host, target_port)
                    .await?;
                Ok(UpstreamStream::Plain(stream))
            }
            UpstreamKind::Https => {
                let tcp = self.connect_tcp().await?;
                let mut tls = self.tls_to_upstream(tcp).await?;
                self.http_connect(&mut tls, target_host, target_port).await?;
                Ok(UpstreamStream::Tls(tls))
            }
            UpstreamKind::Socks5 => {
                let mut stream = self.connect_tcp().await?;
                self.socks5_connect(&mut stream, target_host, target_port)
                    .await?;
                Ok(UpstreamStream::Plain(stream))
            }
        }
    }

    /// 使用指定 TLS 配置连 HTTPS 上游（企业自签代理/测试用；`None` 走系统根证书）。
    pub async fn connect_tunnel_with_tls(
        &self,
        target_host: &str,
        target_port: u16,
        tls_config: Arc<rustls::ClientConfig>,
    ) -> Result<UpstreamStream> {
        if self.kind != UpstreamKind::Https {
            return self.connect_tunnel(target_host, target_port).await;
        }
        let result: Result<UpstreamStream> = async {
            let tcp = self.connect_tcp().await?;
            let mut tls = self.tls_to_upstream_with(tcp, tls_config).await?;
            self.http_connect(&mut tls, target_host, target_port).await?;
            Ok(UpstreamStream::Tls(tls))
        }
        .await;
        if let Err(e) = &result {
            zen_core::zlog_warn!(
                "上游代理 {} 建立到 {}:{} 的 TLS 通道失败: {e}",
                self.authority(),
                target_host,
                target_port
            );
        }
        result
    }

    /// 该上游能否承载**明文 HTTP 的 forward 语义**（absolute-form 直接转发）。
    ///
    /// Go 对照：`internal/proxy/upstreamchain.go:146` 把上游写进 `http.Transport.Proxy`，
    /// Transport 对 `http://` 目标直接以 absolute-form 发给上游；`https://` 目标才 CONNECT。
    /// `http`/`https` 上游都支持（https 只是先 TLS 到上游）；SOCKS5 只有 CONNECT 类命令，
    /// 没有 forward 语义。
    pub fn supports_plain_forward(&self) -> bool {
        matches!(self.kind, UpstreamKind::Http | UpstreamKind::Https)
    }

    /// 打开一条**到上游代理本身**的连接，供明文 forward 使用（请求行由调用方写
    /// absolute-form）。`http` 上游＝明文 TCP，`https` 上游＝先 TLS 到上游。
    pub async fn open_forward_stream(&self) -> Result<UpstreamStream> {
        let opened = match self.kind {
            UpstreamKind::Http => Ok(UpstreamStream::Plain(self.connect_tcp().await?)),
            UpstreamKind::Https => {
                let tcp = self.connect_tcp().await?;
                Ok(UpstreamStream::Tls(self.tls_to_upstream(tcp).await?))
            }
            UpstreamKind::Socks5 => Err(ZenError::new(
                ErrorKind::Unsupported,
                "socks5 上游没有明文 forward 语义（只有 CONNECT 类命令）",
            )),
        };
        if let Err(e) = &opened {
            zen_core::zlog_warn!(
                "上游代理 {} 建立 forward 通道失败: {e}",
                self.authority()
            );
        }
        opened
    }

    /// forward 请求要附加的 `Proxy-Authorization` 头值（Basic；无认证配置为 `None`）。
    pub fn proxy_authorization(&self) -> Option<String> {
        self.auth
            .as_ref()
            .map(|(user, password)| basic_authorization(user, password))
    }

    async fn connect_tcp(&self) -> Result<TcpStream> {
        // 缺陷1（2026-12-10）：DNS 与 TCP 分开打阶段标签。上游地址只进日志，
        // 不进面向用户的错误文本（审计 P3：错误页曾把上游 IP:port 渲染给客户端）。
        let addrs = tokio::time::timeout(
            UPSTREAM_HANDSHAKE_TIMEOUT,
            egress::resolve_host(&self.host, self.port, UPSTREAM_STAGE_HOST),
        )
        .await
        .map_err(|_| {
            ZenError::with_source(
                ErrorKind::Network,
                "upstream proxy: DNS lookup timed out",
                StageError::new(
                    EgressStage::Dns,
                    UPSTREAM_STAGE_HOST,
                    0,
                    format!(
                        "上游代理地址 DNS 解析超时（{:?}）",
                        UPSTREAM_HANDSHAKE_TIMEOUT
                    ),
                ),
            )
        })?
        .map_err(|e| {
            ZenError::with_source(
                ErrorKind::Network,
                "upstream proxy: DNS lookup failed",
                StageError::with_boxed_source(
                    EgressStage::Dns,
                    UPSTREAM_STAGE_HOST,
                    0,
                    format!("上游代理地址 DNS 解析失败: {e}"),
                    e,
                ),
            )
        })?;
        let stream = egress::tcp_connect_addrs(
            &addrs,
            UPSTREAM_STAGE_HOST,
            0,
            UPSTREAM_HANDSHAKE_TIMEOUT,
        )
        .await
        .map_err(|e| {
            ZenError::with_source(
                ErrorKind::Network,
                "upstream proxy: TCP connect failed",
                StageError::with_boxed_source(
                    EgressStage::Tcp,
                    UPSTREAM_STAGE_HOST,
                    0,
                    format!("连接上游代理 TCP 失败: {e}"),
                    e,
                ),
            )
        })?;
        // 防御: TCP_NODELAY 只影响交互延迟、不影响正确性，设置失败不构成本次连接失败
        // | 依据: Go upstreamchain.go 经 net.Dialer 建连后默认开 Nagle，未把该调优当失败条件
        // | 移除: 当上游网络对 Nagle 敏感且实测出现握手超时，才改为记录/上报
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    async fn tls_to_upstream<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        tcp: T,
    ) -> Result<tokio_rustls::client::TlsStream<T>> {
        let config = build_tls_client_config(&self.tls)?;
        self.tls_to_upstream_with(tcp, config).await
    }

    async fn tls_to_upstream_with<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        tcp: T,
        config: Arc<rustls::ClientConfig>,
    ) -> Result<tokio_rustls::client::TlsStream<T>> {
        let server_name = ServerName::try_from(self.host.clone()).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Tls,
                format!("upstream TLS: invalid server name {:?}", self.host),
                StageError::with_source(
                    EgressStage::Tls,
                    UPSTREAM_STAGE_HOST,
                    0,
                    format!("上游代理 TLS 服务器名非法（{:?}）: {e}", self.host),
                    e,
                ),
            )
        })?;
        let connector = tokio_rustls::TlsConnector::from(config);
        tokio::time::timeout(UPSTREAM_HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| {
                ZenError::with_source(
                    ErrorKind::Tls,
                    "upstream proxy: TLS handshake timed out",
                    StageError::new(
                        EgressStage::Tls,
                        UPSTREAM_STAGE_HOST,
                        0,
                        format!(
                            "与上游代理的 TLS 握手超时（{:?}）",
                            UPSTREAM_HANDSHAKE_TIMEOUT
                        ),
                    ),
                )
            })?
            .map_err(|e| {
                ZenError::with_source(
                    ErrorKind::Tls,
                    "upstream proxy: TLS handshake failed",
                    StageError::with_source(
                        EgressStage::Tls,
                        UPSTREAM_STAGE_HOST,
                        0,
                        format!("与上游代理的 TLS 握手失败: {e}"),
                        e,
                    ),
                )
            })
    }

    /// 发 HTTP CONNECT 并校验 2xx。
    async fn http_connect<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut T,
        target_host: &str,
        target_port: u16,
    ) -> Result<()> {
        let target = authority(target_host, target_port);
        // 与 Go upstreamchain.go 的请求行/头顺序保持一致。
        let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let Some(value) = self.proxy_authorization() {
            request.push_str(&format!("Proxy-Authorization: {value}\r\n"));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await.map_err(|e| {
            ZenError::with_source(
                ErrorKind::Network,
                "upstream proxy: write CONNECT",
                StageError::with_source(
                    EgressStage::Upstream,
                    target_host,
                    target_port,
                    format!("写入上游 CONNECT 请求失败（{target}）: {e}"),
                    e,
                ),
            )
        })?;
        let head = read_head(stream).await.map_err(|e| {
            ZenError::with_source(
                ErrorKind::Network,
                format!("upstream proxy: read CONNECT response: {e}"),
                StageError::with_source(
                    EgressStage::Upstream,
                    target_host,
                    target_port,
                    format!("读取上游 CONNECT 响应失败（{target}）: {e}"),
                    e,
                ),
            )
        })?;
        let status = parse_http_status(&head).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Network,
                format!("upstream proxy: parse CONNECT response: {e}"),
                StageError::with_source(
                    EgressStage::Upstream,
                    target_host,
                    target_port,
                    format!("解析上游 CONNECT 响应失败（{target}）: {e}"),
                    e,
                ),
            )
        })?;
        if !(200..300).contains(&status) {
            return Err(ZenError::with_source(
                ErrorKind::Network,
                format!("upstream proxy: CONNECT {target} rejected with HTTP {status}"),
                StageError::new(
                    EgressStage::Upstream,
                    target_host,
                    target_port,
                    format!("CONNECT {target} 被上游代理拒绝（HTTP {status}）"),
                ),
            ));
        }
        Ok(())
    }

    /// SOCKS5 握手（RFC 1928 + RFC 1929）。
    async fn socks5_connect<T: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut T,
        target_host: &str,
        target_port: u16,
    ) -> Result<()> {
        // 1) 方法协商。
        let mut methods = vec![0x00u8]; // 无认证
        if self.auth.is_some() {
            methods.push(0x02); // 用户名/密码
        }
        let mut greeting = vec![0x05u8, methods.len() as u8];
        greeting.extend_from_slice(&methods);
        stream.write_all(&greeting).await.map_err(|e| {
            ZenError::with_source(ErrorKind::Network, "socks5: write greeting", e)
        })?;
        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await.map_err(|e| {
            ZenError::with_source(ErrorKind::Network, "socks5: read method choice", e)
        })?;
        if choice[0] != 0x05 {
            return Err(ZenError::new(
                ErrorKind::Network,
                format!("socks5: unexpected version byte {:#04x}", choice[0]),
            ));
        }
        match choice[1] {
            0x00 => {}
            0x02 => {
                let Some((user, pass)) = &self.auth else {
                    return Err(ZenError::new(
                        ErrorKind::Network,
                        "socks5: server requires username/password but no credentials configured",
                    ));
                };
                if user.len() > 255 || pass.len() > 255 {
                    return Err(ZenError::new(
                        ErrorKind::Invalid,
                        "socks5: username/password longer than 255 bytes",
                    ));
                }
                let mut auth = vec![0x01u8, user.len() as u8];
                auth.extend_from_slice(user.as_bytes());
                auth.push(pass.len() as u8);
                auth.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth).await.map_err(|e| {
                    ZenError::with_source(ErrorKind::Network, "socks5: write credentials", e)
                })?;
                let mut reply = [0u8; 2];
                stream.read_exact(&mut reply).await.map_err(|e| {
                    ZenError::with_source(ErrorKind::Network, "socks5: read auth reply", e)
                })?;
        if reply[0] != 0x01 || reply[1] != 0x00 {
                    return Err(ZenError::with_source(
                        ErrorKind::Network,
                        format!(
                            "socks5: authentication rejected (version {:#04x}, status {:#04x})",
                            reply[0], reply[1]
                        ),
                        StageError::new(
                            EgressStage::Upstream,
                            target_host,
                            target_port,
                            format!(
                                "SOCKS5 认证被上游拒绝（version {:#04x}, status {:#04x}）",
                                reply[0], reply[1]
                            ),
                        ),
                    ));
                }
            }
            0xff => {
                return Err(ZenError::with_source(
                    ErrorKind::Network,
                    "socks5: server rejected all offered authentication methods",
                    StageError::new(
                        EgressStage::Upstream,
                        target_host,
                        target_port,
                        "SOCKS5 上游拒绝了所有认证方式",
                    ),
                ))
            }
            other => {
                return Err(ZenError::new(
                    ErrorKind::Network,
                    format!("socks5: server chose unsupported auth method {other:#04x}"),
                ))
            }
        }

        // 2) CONNECT 请求。
        let mut request = vec![0x05u8, 0x01, 0x00];
        if let Ok(ip) = target_host.parse::<std::net::Ipv4Addr>() {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        } else if let Ok(ip) = target_host.parse::<std::net::Ipv6Addr>() {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        } else {
            let host = target_host.trim_start_matches('[').trim_end_matches(']');
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(ZenError::new(
                    ErrorKind::Invalid,
                    format!("socks5: target host {:?} is empty or longer than 255 bytes", target_host),
                ));
            }
            request.push(0x03);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
        }
        request.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&request).await.map_err(|e| {
            ZenError::with_source(ErrorKind::Network, "socks5: write CONNECT", e)
        })?;

        // 3) 应答：VER REP RSV ATYP [BND.ADDR] BND.PORT。
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await.map_err(|e| {
            ZenError::with_source(ErrorKind::Network, "socks5: read CONNECT reply", e)
        })?;
        if head[0] != 0x05 {
            return Err(ZenError::new(
                ErrorKind::Network,
                format!("socks5: unexpected reply version {:#04x}", head[0]),
            ));
        }
        if head[1] != 0x00 {
            return Err(ZenError::with_source(
                ErrorKind::Network,
                format!(
                    "socks5: CONNECT to {target_host}:{target_port} failed: {}",
                    socks5_reply_text(head[1])
                ),
                StageError::new(
                    EgressStage::Upstream,
                    target_host,
                    target_port,
                    format!(
                        "SOCKS5 CONNECT {target_host}:{target_port} 被上游拒绝: {}",
                        socks5_reply_text(head[1])
                    ),
                ),
            ));
        }
        let addr_len = match head[3] {
            0x01 => 4,
            0x04 => 16,
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await.map_err(|e| {
                    ZenError::with_source(ErrorKind::Network, "socks5: read BND.ADDR length", e)
                })?;
                len[0] as usize
            }
            other => {
                return Err(ZenError::new(
                    ErrorKind::Network,
                    format!("socks5: unknown reply address type {other:#04x}"),
                ))
            }
        };
        let mut skip = vec![0u8; addr_len + 2];
        stream.read_exact(&mut skip).await.map_err(|e| {
            ZenError::with_source(ErrorKind::Network, "socks5: read BND.ADDR/BND.PORT", e)
        })?;
        Ok(())
    }
}

fn socks5_reply_text(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 error",
    }
}

/// 上游连接（明文 TCP 或 到上游的 TLS），实现 AsyncRead/AsyncWrite 以便上层直接读写。
#[derive(Debug)]
pub enum UpstreamStream {
    Plain(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}

impl UpstreamStream {
    /// 是否是到上游的 TLS 流。
    pub fn is_tls(&self) -> bool {
        matches!(self, UpstreamStream::Tls(_))
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            UpstreamStream::Tls(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Plain(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            UpstreamStream::Tls(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            UpstreamStream::Tls(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            UpstreamStream::Tls(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// `host:port` 渲染（IPv6 加方括号）。
pub fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// `Basic` 认证头值（Go `upstreamchain.go:577 proxyAuthorization`）。
fn basic_authorization(user: &str, password: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{user}:{password}")))
}

/// 适配 SA3 代理核心的 [`crate::proxy::UpstreamTunnel`] 抽象（`proxy/mod.rs:56-62`
/// 的签名为 `(target_host, target_port)`），生产侧由 `crate::app` 直接使用。
impl crate::proxy::UpstreamTunnel for UpstreamProxy {
    fn connect_tunnel<'a>(
        &'a self,
        target_host: &'a str,
        target_port: u16,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<crate::proxy::BoxedStream>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            let stream = UpstreamProxy::connect_tunnel(self, target_host, target_port).await?;
            Ok(Box::new(stream) as crate::proxy::BoxedStream)
        })
    }

    /// Go `upstreamchain.go:313-331` 的 `skipChain`：
    /// 回环目标（`localhost`/`127.0.0.0/8`/`::1`）经远端上游必然不可达；
    /// 目标正是上游自己时再走上游会自我递归。
    fn should_bypass(&self, target_host: &str, target_port: u16) -> bool {
        use std::net::IpAddr;
        let host = target_host.trim().trim_start_matches('[').trim_end_matches(']');
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if ip.is_loopback() {
                return true;
            }
        }
        host.eq_ignore_ascii_case(&self.host) && (self.port == target_port)
    }

    /// 明文 HTTP forward（Go `http.Transport.Proxy` 语义）：连到上游本身，请求行由
    /// `server.rs` 写成 absolute-form。SOCKS5 返回 `None`（无 forward 语义）→ 调用方
    /// 回退 CONNECT 隧道。
    fn plain_forward<'a>(
        &'a self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Option<crate::proxy::PlainForward>>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if !self.supports_plain_forward() {
                return Ok(None);
            }
            let stream = self.open_forward_stream().await?;
            Ok(Some(crate::proxy::PlainForward {
                stream: Box::new(stream) as crate::proxy::BoxedStream,
                authorization: self.proxy_authorization(),
            }))
        })
    }
}

/// 解析 `host:port`（IPv6 可写成 `[::1]:8080`）。
pub fn split_authority(target: &str) -> Result<(String, u16)> {
    let target = target.trim();
    if let Some(rest) = target.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(|| {
            ZenError::new(
                ErrorKind::Invalid,
                format!("bad authority {target:?} (unterminated bracket)"),
            )
        })?;
        let port = tail.strip_prefix(':').ok_or_else(|| {
            ZenError::new(ErrorKind::Invalid, format!("authority {target:?} has no port"))
        })?;
        let port: u16 = port
            .parse()
            .map_err(|_| ZenError::new(ErrorKind::Invalid, format!("bad port in {target:?}")))?;
        if host.is_empty() || port == 0 {
            return Err(ZenError::new(
                ErrorKind::Invalid,
                format!("bad authority {target:?}"),
            ));
        }
        return Ok((host.to_string(), port));
    }
    let (host, port) = target.rsplit_once(':').ok_or_else(|| {
        ZenError::new(ErrorKind::Invalid, format!("authority {target:?} has no port"))
    })?;
    let port: u16 = port
        .parse()
        .map_err(|_| ZenError::new(ErrorKind::Invalid, format!("bad port in {target:?}")))?;
    if host.trim().is_empty() || port == 0 {
        return Err(ZenError::new(
            ErrorKind::Invalid,
            format!("bad authority {target:?}"),
        ));
    }
    Ok((host.trim().to_string(), port))
}

/// 读 HTTP 响应头（到 `\r\n\r\n` 为止，含）。
async fn read_head<T: AsyncRead + Unpin>(stream: &mut T) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.map_err(|e| {
            ZenError::with_source(ErrorKind::Network, "read CONNECT response head", e)
        })?;
        if n == 0 {
            return Err(ZenError::new(
                ErrorKind::Network,
                "upstream closed connection before CONNECT response head completed",
            ));
        }
        buf.push(byte[0]);
        if buf.len() > MAX_CONNECT_RESPONSE_HEAD {
            return Err(ZenError::new(
                ErrorKind::Network,
                format!("upstream CONNECT response head exceeds {MAX_CONNECT_RESPONSE_HEAD} bytes"),
            ));
        }
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

/// 解析状态行 `HTTP/1.x <code> ...`。
fn parse_http_status(head: &[u8]) -> Result<u16> {
    let text = std::str::from_utf8(head).map_err(|e| {
        ZenError::with_source(
            ErrorKind::Network,
            "upstream CONNECT response head is not valid UTF-8",
            e,
        )
    })?;
    let status_line = text.lines().next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/") {
        return Err(ZenError::new(
            ErrorKind::Network,
            format!("upstream returned non-HTTP status line {status_line:?}"),
        ));
    }
    let code = parts
        .next()
        .ok_or_else(|| ZenError::new(ErrorKind::Network, "upstream status line has no code"))?;
    code.parse::<u16>().map_err(|_| {
        ZenError::new(
            ErrorKind::Network,
            format!("upstream status code {code:?} is not a number"),
        )
    })
}

/// 系统根证书存储（读一遍；调用方决定追加还是缓存）。
fn native_root_store() -> Result<rustls::RootCertStore> {
    let loaded = rustls_native_certs::load_native_certs();
    if !loaded.errors.is_empty() {
        zen_core::zlog_warn!(
            "upstream: {} error(s) loading native root certificates (continuing with {} loaded)",
            loaded.errors.len(),
            loaded.certs.len()
        );
    }
    let mut roots = rustls::RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(loaded.certs);
    if added == 0 {
        return Err(ZenError::new(
            ErrorKind::Tls,
            format!("upstream TLS: no usable native root certificates found (ignored {ignored})"),
        ));
    }
    Ok(roots)
}

/// 系统根证书构造的 rustls 客户端配置（HTTPS 上游默认路径；进程内缓存一次）。
fn default_client_config() -> Result<Arc<rustls::ClientConfig>> {
    static CONFIG: once_cell::sync::Lazy<std::result::Result<Arc<rustls::ClientConfig>, String>> =
        once_cell::sync::Lazy::new(|| {
            let roots = native_root_store().map_err(|e| e.to_string())?;
            Ok(Arc::new(
                crate::tls::client_config_builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ))
        });
    match &*CONFIG {
        Ok(config) => Ok(Arc::clone(config)),
        Err(err) => Err(ZenError::new(
            ErrorKind::Tls,
            format!("upstream TLS: {err}"),
        )),
    }
}

/// 取 ring provider 的签名校验算法集（与 `crate::tls` 的 builder 同源）。
fn signature_verification_algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    crate::tls::ring_provider().signature_verification_algorithms
}

/// 无条件接受服务端证书（**仅** `upstream.tls.insecure=true` 使用；启动必打 WARN）。
#[derive(Debug)]
struct AcceptAnyServerCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // 校验关闭只针对"证书链是否可信"；签名算法仍按 rustls 默认策略校验，
        // 避免把协议层错误也一起放过（Go 的 `InsecureSkipVerify` 同范围）。
        rustls::crypto::verify_tls12_signature(message, cert, dss, &signature_verification_algorithms())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &signature_verification_algorithms())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        signature_verification_algorithms().supported_schemes()
    }
}

/// `insecure=true` 的客户端配置（关闭证书链校验）。
fn insecure_client_config() -> Arc<rustls::ClientConfig> {
    // 以默认配置为基底（保留系统根的协议版本/密码套件选择），只换掉证书校验器；
    // 系统根不可用时退回空根存储——insecure 的意义就是"不看证书链"，不该被根证书拖死。
    let mut config = match default_client_config() {
        Ok(config) => (*config).clone(),
        Err(_) => crate::tls::client_config_builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    };
    config
        .dangerous()
        .set_certificate_verifier(Arc::new(AcceptAnyServerCert));
    Arc::new(config)
}

/// `ca_file` 的客户端配置：系统根 **加上** 该 PEM 里的 CA（不清空系统根）。
fn ca_file_client_config(path: &std::path::Path) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = native_root_store()?;
    let pem = std::fs::read(path).map_err(|e| {
        ZenError::with_source(
            ErrorKind::Tls,
            format!(
                "upstream TLS: cannot read ca_file {} (no fallback to system roots)",
                path.display()
            ),
            e,
        )
    })?;
    // `rustls-pemfile` 已被 RustSec 判 unmaintained（RUSTSEC-2025-0134），改用
    // `rustls-pki-types` 的 PEM 解析（官方指路迁移落点）：`pem_slice_iter` 只产出
    // CERTIFICATE 段（其它段自动跳过），与旧 `rustls_pemfile::certs()` 语义一致。
    let certs = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| {
            ZenError::with_source(
                ErrorKind::Tls,
                format!(
                    "upstream TLS: ca_file {} is not valid PEM (no fallback to system roots)",
                    path.display()
                ),
                e,
            )
        })?;
    if certs.is_empty() {
        return Err(ZenError::new(
            ErrorKind::Tls,
            format!(
                "upstream TLS: ca_file {} contains no PEM certificate (no fallback to system roots)",
                path.display()
            ),
        ));
    }
    let (added, ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(ZenError::new(
            ErrorKind::Tls,
            format!(
                "upstream TLS: no usable certificate in ca_file {} (ignored {ignored}; no fallback to system roots)",
                path.display()
            ),
        ));
    }
    Ok(Arc::new(
        crate::tls::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

/// 按 [`UpstreamTlsOptions`] 选客户端配置（默认 / ca_file / insecure）。
fn build_tls_client_config(opts: &UpstreamTlsOptions) -> Result<Arc<rustls::ClientConfig>> {
    if opts.insecure {
        // insecure 优先：校验已关闭，再追加 CA 没有意义（启动日志另打一条 WARN 说明被忽略）。
        return Ok(insecure_client_config());
    }
    match &opts.ca_file {
        None => default_client_config(),
        Some(path) => ca_file_client_config(path),
    }
}

/// 启动自报上游 TLS 生效值（规则30 ③：让"默认"与"逃生门"都在日志里现形）。
///
/// - `insecure=true`：**必打 WARN**（含生效值、来源、被忽略的配置）；
/// - `ca_file` 配置但不可用：打 ERROR 并如实说明"不会回退系统根"（后续 https 上游会失败）；
/// - 默认：DEBUG 记一条，不污染常规日志。
pub fn log_tls_effective(tls: &UpstreamTlsOptions) {
    let source = tls.source.as_str();
    if tls.insecure {
        zen_core::zlog_warn!(
            "上游 TLS：证书校验已关闭（upstream.tls.insecure 生效值=true，来源={source}；\
             这是自签代理调试的逃生门，不是默认路径）"
        );
        if let Some(path) = &tls.ca_file {
            zen_core::zlog_warn!(
                "上游 TLS：insecure=true 时 ca_file 被忽略（生效值={}，来源={source}；校验已关闭，追加 CA 无意义）",
                path.display()
            );
        }
        return;
    }
    match &tls.ca_file {
        None => zen_core::zlog_debug!("上游 TLS：生效值=系统根证书 + 正常校验（来源={source}）"),
        Some(path) => match build_tls_client_config(tls) {
            Ok(_) => zen_core::zlog_info!(
                "上游 TLS：生效值 ca_file={}（来源={source}；在系统根之上追加该 CA，不清空系统根）",
                path.display()
            ),
            Err(err) => zen_core::zlog_error!(
                "上游 TLS：ca_file 不可用（生效值={}，来源={source}；不会回退系统根，https 上游将失败）: {err}",
                path.display()
            ),
        },
    }
}

/// 最小 percent-decoding（userinfo 用；`url` crate 返回的是未解码形式）。
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn read_until_double_crlf<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await.expect("read");
            assert_ne!(n, 0, "peer closed before header completed");
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                return buf;
            }
        }
    }

    #[test]
    fn from_url_kinds_and_ports() {
        let http = UpstreamProxy::from_url("http://proxy.local").unwrap();
        assert_eq!(http.kind, UpstreamKind::Http);
        assert_eq!(http.port, 80);
        assert_eq!(http.auth, None);

        let https = UpstreamProxy::from_url("https://proxy.local").unwrap();
        assert_eq!(https.kind, UpstreamKind::Https);
        assert_eq!(https.port, 443);

        let socks = UpstreamProxy::from_url("socks5://proxy.local").unwrap();
        assert_eq!(socks.kind, UpstreamKind::Socks5);
        assert_eq!(socks.port, 1080);

        let socksh = UpstreamProxy::from_url("SOCKS5H://proxy.local:1081").unwrap();
        assert_eq!(socksh.kind, UpstreamKind::Socks5);
        assert_eq!(socksh.port, 1081);
    }

    #[test]
    fn from_url_userinfo_is_percent_decoded() {
        let proxy = UpstreamProxy::from_url("http://us%40er:p%3Ass@proxy.local:8080").unwrap();
        assert_eq!(
            proxy.auth,
            Some(("us@er".to_string(), "p:ss".to_string()))
        );
        assert_eq!(proxy.authority(), "proxy.local:8080");
    }

    #[test]
    fn from_url_accepts_bare_host_port_and_rejects_bad() {
        let bare = UpstreamProxy::from_url("proxy.local:3128").unwrap();
        assert_eq!(bare.kind, UpstreamKind::Http);
        assert_eq!(bare.port, 3128);

        assert!(UpstreamProxy::from_url("").is_err());
        assert!(UpstreamProxy::from_url("ftp://proxy.local").is_err());
        assert!(UpstreamProxy::from_url("http://").is_err());
    }

    #[test]
    fn config_conversion_respects_enabled() {
        use zen_core::config::{UpstreamProxyConfig, UpstreamProxyType};
        let disabled = UpstreamProxyConfig {
            enabled: false,
            ..Default::default()
        };
        assert!(UpstreamProxy::from_config(&disabled).unwrap().is_none());

        let enabled = UpstreamProxyConfig {
            enabled: true,
            kind: Some(UpstreamProxyType::Socks5),
            host: "proxy.local".to_string(),
            port: 1080,
            username: "u".to_string(),
            password: "p".to_string(),
            ..Default::default()
        };
        let proxy = UpstreamProxy::from_config(&enabled)
            .unwrap()
            .expect("enabled config must produce proxy");
        assert_eq!(proxy.kind, UpstreamKind::Socks5);
        assert_eq!(proxy.auth, Some(("u".to_string(), "p".to_string())));
    }

    /// HTTP 上游：断言 CONNECT 请求行/认证头格式，并验证隧道建立后数据可透传。
    #[tokio::test]
    async fn http_upstream_connect_request_and_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let head = read_until_double_crlf(&mut stream).await;
            let text = String::from_utf8_lossy(&head).into_owned();
            assert!(
                text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"),
                "head = {text}"
            );
            assert!(text.contains("Host: example.com:443\r\n"), "head = {text}");
            // "user:pass" 的 base64 = dXNlcjpwYXNz
            assert!(
                text.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"),
                "head = {text}"
            );
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .expect("write 200");
            // 隧道后半段：回显 4 字节，证明流已交还给调用方。
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.expect("echo read");
            stream.write_all(&buf).await.expect("echo write");
        });

        let proxy = UpstreamProxy {
            kind: UpstreamKind::Http,
            host: addr.ip().to_string(),
            port: addr.port(),
            auth: Some(("user".to_string(), "pass".to_string())),
            tls: UpstreamTlsOptions::default(),
        };
        let mut tunnel = proxy
            .connect_tunnel("example.com", 443)
            .await
            .expect("tunnel");
        assert!(!tunnel.is_tls());
        tunnel.write_all(b"ping").await.expect("tunnel write");
        let mut buf = [0u8; 4];
        tunnel.read_exact(&mut buf).await.expect("tunnel read");
        assert_eq!(&buf, b"ping");
        server.await.expect("server");
    }

    #[tokio::test]
    async fn http_upstream_rejects_non_2xx() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _ = read_until_double_crlf(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .expect("write");
        });
        let proxy = UpstreamProxy {
            kind: UpstreamKind::Http,
            host: addr.ip().to_string(),
            port: addr.port(),
            auth: None,
            tls: UpstreamTlsOptions::default(),
        };
        let err = proxy
            .connect_tunnel("example.com", 80)
            .await
            .expect_err("407 must fail");
        assert!(err.to_string().contains("407"), "err = {err}");
        server.await.expect("server");
    }

    /// 审计 P3：上游地址只进日志，**不得**出现在交给错误页的错误文本里。
    /// 这里同时锁住"失败文本仍保留诊断要素（状态码/目标）"——去地址不等于丢信息。
    #[tokio::test]
    async fn connect_failure_text_has_no_upstream_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _ = read_until_double_crlf(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("write");
        });
        let proxy = UpstreamProxy {
            kind: UpstreamKind::Http,
            host: addr.ip().to_string(),
            port: addr.port(),
            auth: None,
            tls: UpstreamTlsOptions::default(),
        };
        let err = proxy
            .connect_tunnel("example.com", 80)
            .await
            .expect_err("405 must fail");
        let text = err.to_string();
        assert!(text.contains("405"), "失败文本应保留诊断要素: {text}");
        assert!(
            text.contains("example.com:80"),
            "失败文本应保留目标地址: {text}"
        );
        assert!(
            !text.contains(&format!("{}:{}", addr.ip(), addr.port())),
            "上游地址不得出现在面向用户的错误文本里: {text}"
        );
        server.await.expect("server");
    }

    /// 审计 P2 的传输层：forward 通道连的是**上游本身**（不发 CONNECT），
    /// 认证头值可直接用于 absolute-form 请求，上游响应字节原样可读回。
    #[tokio::test]
    async fn open_forward_stream_connects_to_upstream_without_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            // 上游第一句就是 absolute-form 请求行（不是 CONNECT）。
            let head = read_until_double_crlf(&mut stream).await;
            let text = String::from_utf8_lossy(&head).into_owned();
            assert!(
                text.starts_with("GET http://example.com:8080/hello HTTP/1.1\r\n"),
                "forward 通道必须直发 absolute-form（不得先 CONNECT）: {text}"
            );
            assert!(
                text.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"),
                "forward 请求要带上游自己的 Proxy-Authorization: {text}"
            );
            // 407 的 body 必须逐字节可读回（server.rs 负责原样中继）。
            stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"probe\"\r\n\
                      Content-Length: 19\r\n\r\nproxy auth required",
                )
                .await
                .expect("write 407");
        });

        let proxy = UpstreamProxy {
            kind: UpstreamKind::Http,
            host: addr.ip().to_string(),
            port: addr.port(),
            auth: Some(("user".to_string(), "pass".to_string())),
            tls: UpstreamTlsOptions::default(),
        };
        assert!(proxy.supports_plain_forward(), "http 上游必须支持 forward");
        assert_eq!(
            proxy.proxy_authorization().as_deref(),
            Some("Basic dXNlcjpwYXNz")
        );

        let mut stream = proxy.open_forward_stream().await.expect("forward stream");
        let request = format!(
            "GET http://example.com:8080/hello HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Authorization: {}\r\n\r\n",
            proxy.proxy_authorization().expect("auth")
        );
        stream.write_all(request.as_bytes()).await.expect("write");
        let head = read_until_double_crlf(&mut stream).await;
        let text = String::from_utf8_lossy(&head).into_owned();
        assert!(text.starts_with("HTTP/1.1 407"), "407 原样可读: {text}");
        assert!(
            text.contains("Proxy-Authenticate: Basic realm=\"probe\""),
            "Proxy-Authenticate 必须原样透传: {text}"
        );
        let mut body = [0u8; 19];
        stream.read_exact(&mut body).await.expect("body");
        assert_eq!(&body, b"proxy auth required");
        server.await.expect("server");
    }

    /// SOCKS5 没有 forward 语义：trait 的 `plain_forward` 必须回 `None`（回退 CONNECT），
    /// 而不是静默走进一条不存在的通道。
    #[tokio::test]
    async fn socks5_has_no_plain_forward() {
        use crate::proxy::UpstreamTunnel as _;
        let proxy = UpstreamProxy::from_url("socks5://127.0.0.1:1080").unwrap();
        assert!(!proxy.supports_plain_forward());
        assert!(proxy.plain_forward().await.unwrap().is_none());
    }

    /// SOCKS5 无认证：逐字节断言握手序列（RFC 1928）。
    #[tokio::test]
    async fn socks5_no_auth_handshake_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting, [0x05, 0x01, 0x00], "无认证时应只提供 0x00");
            stream.write_all(&[0x05, 0x00]).await.expect("method reply");

            // 域名形式 CONNECT：05 01 00 03 len bytes port。
            let mut head = [0u8; 4];
            stream.read_exact(&mut head).await.expect("connect head");
            assert_eq!(head, [0x05, 0x01, 0x00, 0x03]);
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.expect("domain len");
            assert_eq!(len[0], 11);
            let mut host = vec![0u8; 11];
            stream.read_exact(&mut host).await.expect("host");
            assert_eq!(&host, b"example.com");
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await.expect("port");
            assert_eq!(u16::from_be_bytes(port), 443);

            // 成功应答：05 00 00 01 127.0.0.1 0x1f90。
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90])
                .await
                .expect("connect reply");
            let mut buf = [0u8; 2];
            stream.read_exact(&mut buf).await.expect("echo read");
            stream.write_all(&buf).await.expect("echo write");
        });

        let proxy = UpstreamProxy {
            kind: UpstreamKind::Socks5,
            host: addr.ip().to_string(),
            port: addr.port(),
            auth: None,
            tls: UpstreamTlsOptions::default(),
        };
        let mut tunnel = proxy.connect_tunnel("example.com", 443).await.expect("socks5");
        tunnel.write_all(b"hi").await.expect("write");
        let mut buf = [0u8; 2];
        tunnel.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"hi");
        server.await.expect("server");
    }

    /// SOCKS5 用户名密码：断言 RFC 1929 子协商字节。
    #[tokio::test]
    async fn socks5_userpass_handshake_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 4];
            stream.read_exact(&mut greeting).await.expect("greeting");
            assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
            stream.write_all(&[0x05, 0x02]).await.expect("method reply");

            // RFC 1929: VER ULEN UNAME PLEN PASSWD
            let mut head = [0u8; 2];
            stream.read_exact(&mut head).await.expect("auth head");
            assert_eq!(head, [0x01, 0x02]);
            let mut user = [0u8; 2];
            stream.read_exact(&mut user).await.expect("user");
            assert_eq!(&user, b"ab");
            let mut plen = [0u8; 1];
            stream.read_exact(&mut plen).await.expect("plen");
            assert_eq!(plen[0], 2);
            let mut pass = [0u8; 2];
            stream.read_exact(&mut pass).await.expect("pass");
            assert_eq!(&pass, b"cd");
            stream.write_all(&[0x01, 0x00]).await.expect("auth ok");

            // IPv4 目标：05 01 00 01 7f 00 00 01 00 50。
            let mut connect = [0u8; 10];
            stream.read_exact(&mut connect).await.expect("connect");
            assert_eq!(connect, [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50]);
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .expect("reply");
        });

        let proxy = UpstreamProxy {
            kind: UpstreamKind::Socks5,
            host: addr.ip().to_string(),
            port: addr.port(),
            auth: Some(("ab".to_string(), "cd".to_string())),
            tls: UpstreamTlsOptions::default(),
        };
        let tunnel = proxy
            .connect_tunnel("127.0.0.1", 80)
            .await
            .expect("socks5 auth");
        drop(tunnel);
        server.await.expect("server");
    }

    #[tokio::test]
    async fn socks5_rejects_all_methods() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            stream.write_all(&[0x05, 0xff]).await.expect("reject");
        });
        let proxy = UpstreamProxy {
            kind: UpstreamKind::Socks5,
            host: addr.ip().to_string(),
            port: addr.port(),
            auth: None,
            tls: UpstreamTlsOptions::default(),
        };
        let err = proxy
            .connect_tunnel("example.com", 80)
            .await
            .expect_err("0xff must fail");
        assert!(err.to_string().contains("rejected"), "err = {err}");
    }

    #[tokio::test]
    async fn socks5_connect_error_maps_reply_code() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.expect("greeting");
            stream.write_all(&[0x05, 0x00]).await.expect("method");
            let mut head = [0u8; 4];
            stream.read_exact(&mut head).await.expect("head");
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.expect("len");
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await.expect("addr");
            // REP=0x05 (connection refused)，ATYP=IPv4。
            stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .expect("reply");
        });
        let proxy = UpstreamProxy {
            kind: UpstreamKind::Socks5,
            host: addr.ip().to_string(),
            port: addr.port(),
            auth: None,
            tls: UpstreamTlsOptions::default(),
        };
        let err = proxy
            .connect_tunnel("example.com", 80)
            .await
            .expect_err("REP=5 must fail");
        assert!(err.to_string().contains("connection refused"), "err = {err}");
    }

    /// HTTPS 上游：TLS 握手后在其上发 CONNECT（自签证书 + 注入 ClientConfig）。
    #[tokio::test]
    async fn https_upstream_tls_then_connect() {
        // 生成自签证书（localhost）。
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");
        let cert = params.self_signed(&key).expect("self-signed");
        let cert_der = cert.der().clone();
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());

        let server_cfg = crate::tls::server_config_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der.clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key_der),
            )
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("tls accept");
            let head = read_until_double_crlf(&mut tls).await;
            let text = String::from_utf8_lossy(&head).into_owned();
            assert!(
                text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"),
                "head = {text}"
            );
            tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .await
                .expect("write");
            tls.write_all(b"tls-tunnel").await.expect("write payload");
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("trust test cert");
        let client_cfg = Arc::new(
            crate::tls::client_config_builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let proxy = UpstreamProxy {
            kind: UpstreamKind::Https,
            host: "localhost".to_string(),
            port: addr.port(),
            auth: None,
            tls: UpstreamTlsOptions::default(),
        };
        let mut tunnel = proxy
            .connect_tunnel_with_tls("example.com", 443, client_cfg)
            .await
            .expect("https upstream tunnel");
        assert!(tunnel.is_tls(), "HTTPS 上游必须返回 TLS 流");
        let mut buf = [0u8; 10];
        tunnel.read_exact(&mut buf).await.expect("read tunneled data");
        assert_eq!(&buf, b"tls-tunnel");
        server.await.expect("server");
    }

    /// `skipChain` 三条件（Go `internal/proxy/upstreamchain.go:313-331`）逐条覆盖：
    /// ① 目标是 `localhost`；② 目标是回环 IP；③ 目标正是上游自身（否则自我递归）。
    ///
    /// Go 的 `skipChain` 只有这三条——**没有** `WebSocketConns`/`Debug` 条件
    /// （`git grep -n WebSocketConns -- internal/` 与
    /// `git grep -n '\.Debug\b' -- internal/proxy/` 均为空）；WebSocket 升级走
    /// `chainTLSDial`，是绕过 Transport 而非"跳过链路"。
    #[test]
    fn skip_chain_matches_go_three_conditions() {
        // `should_bypass` 是 trait `UpstreamTunnel` 的方法，需把 trait 引入作用域。
        use crate::proxy::UpstreamTunnel as _;
        // 上游自身用非回环主机名，才能单独验证第③条（回环会被①②先命中）。
        let proxy = UpstreamProxy::from_url("http://upstream.test:3128").expect("解析上游");
        assert!(
            proxy.should_bypass("upstream.test", 3128),
            "目标就是上游自身时必须直连（否则自我递归）"
        );
        assert!(
            !proxy.should_bypass("upstream.test", 3129),
            "端口不同就不是上游自身"
        );
        assert!(!proxy.should_bypass("other.test", 3128), "普通目标必须走上游");
        assert!(proxy.should_bypass("localhost", 8080), "localhost 必须直连");
        assert!(
            proxy.should_bypass("LOCALHOST", 8080),
            "host 比较大小写不敏感（Go 用 strings.EqualFold）"
        );
        assert!(proxy.should_bypass("127.0.0.1", 8080), "回环 IPv4 必须直连");
        assert!(
            proxy.should_bypass("127.5.5.5", 8080),
            "127.0.0.0/8 都是回环（Go ip.IsLoopback）"
        );
        assert!(proxy.should_bypass("[::1]", 8080), "回环 IPv6（带方括号）必须直连");
        assert!(proxy.should_bypass("::1", 8080), "回环 IPv6 必须直连");
        assert!(!proxy.should_bypass("8.8.8.8", 53), "非回环 IP 必须走上游");
    }

    #[test]
    fn authority_handles_ipv6() {
        assert_eq!(authority("example.com", 443), "example.com:443");
        assert_eq!(authority("::1", 8080), "[::1]:8080");
        assert_eq!(authority("[::1]", 8080), "[::1]:8080");
    }

    #[test]
    fn percent_decode_variants() {
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode("a%40b"), "a@b");
        assert_eq!(percent_decode("a%zzb"), "a%zzb");
        assert_eq!(percent_decode("%E4%B8%AD"), "中");
    }

    // ---- `upstream.tls.*`（lead 2026-12-09 派单：自签上游的显式逃生门）----------------

    /// 生成一张自签证书的 PEM（测试用 CA）。
    fn self_signed_ca_pem() -> String {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        params.self_signed(&key).expect("self-signed").pem()
    }

    fn tls_opts(ca_file: Option<PathBuf>, insecure: bool) -> UpstreamTlsOptions {
        UpstreamTlsOptions {
            ca_file,
            insecure,
            source: ConfigValueSource::Config,
        }
    }

    /// 默认：两项都不启用 → 系统根 + 正常校验（与改动前完全一致）。
    #[test]
    fn tls_options_default_uses_system_roots() {
        let opts = UpstreamTlsOptions::default();
        assert!(opts.is_default(), "默认必须两项都不启用");
        assert_eq!(opts.source, ConfigValueSource::Default);
        assert!(
            build_tls_client_config(&opts).is_ok(),
            "默认路径必须能从系统根构造 TLS 配置"
        );
    }

    /// `ca_file`：合法 PEM → 构造成功（系统根 + 追加 CA，不清空系统根）。
    #[test]
    fn tls_ca_file_appends_to_system_roots() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("upstream-ca.pem");
        std::fs::write(&path, self_signed_ca_pem()).expect("写 CA 文件");
        let opts = tls_opts(Some(path), false);
        assert!(!opts.is_default());
        assert!(
            build_tls_client_config(&opts).is_ok(),
            "合法 ca_file 必须构造成功"
        );
    }

    /// 反向预测（规则25）：坏 PEM **必须报错**，不许静默回退系统根。
    #[test]
    fn tls_ca_file_invalid_pem_errors_without_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bad = dir.path().join("bad.pem");
        std::fs::write(&bad, b"not a pem at all").expect("写坏文件");
        let err = build_tls_client_config(&tls_opts(Some(bad), false))
            .expect_err("坏 PEM 必须报错（不许回退系统根）");
        let msg = err.to_string();
        assert!(
            msg.contains("no fallback to system roots"),
            "错误信息必须说明不回退系统根，实际: {msg}"
        );
    }

    /// 文件不存在同样必须报错（不是静默走系统根）。
    #[test]
    fn tls_ca_file_missing_errors_without_fallback() {
        let opts = tls_opts(Some(PathBuf::from(r"Z:\no-such-dir\upstream-ca.pem")), false);
        let err = build_tls_client_config(&opts).expect_err("文件不存在必须报错");
        let msg = err.to_string();
        assert!(
            msg.contains("ca_file") && msg.contains("no fallback to system roots"),
            "实际: {msg}"
        );
    }

    /// `insecure=true`：能构造配置，且启动自报必须打 WARN（生效值＋来源）。
    #[test]
    fn tls_insecure_logs_warn_with_effective_value() {
        let opts = tls_opts(None, true);
        assert!(
            build_tls_client_config(&opts).is_ok(),
            "insecure 必须能构造 TLS 配置"
        );
        log_tls_effective(&opts);
        let logs = zen_core::log::recent(2000);
        assert!(
            logs.iter().any(|line| {
                line.contains("[WARN]")
                    && line.contains("upstream.tls.insecure 生效值=true")
                    && line.contains("来源=config")
            }),
            "insecure 启动自报必须含 WARN＋生效值＋来源，实际日志: {logs:?}"
        );
    }

    /// 默认配置的自报走 DEBUG，不污染常规日志（规则30：让默认在日志里现形但不刷 WARN）。
    #[test]
    fn tls_default_logs_debug_not_warn() {
        log_tls_effective(&UpstreamTlsOptions::default());
        let logs = zen_core::log::recent(2000);
        assert!(
            !logs
                .iter()
                .any(|line| line.contains("[WARN]") && line.contains("上游 TLS")),
            "默认配置不该产生上游 TLS 的 WARN: {logs:?}"
        );
    }

    /// 生产路径（`tls_to_upstream` → `build_tls_client_config`）：ca_file 配好后必须握手成功。
    #[tokio::test]
    async fn tls_ca_file_enables_production_handshake() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
        let cert = params.self_signed(&key).expect("self-signed");
        let cert_der = cert.der().clone();
        let server_cfg = crate::tls::server_config_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der.clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
                ),
            )
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("tls accept");
            let head = read_until_double_crlf(&mut tls).await;
            let text = String::from_utf8_lossy(&head).into_owned();
            assert!(text.starts_with("CONNECT example.com:443 HTTP/1.1"), "head = {text}");
            tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.expect("write");
            tls.write_all(b"ca-ok").await.expect("write payload");
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let ca_path = dir.path().join("upstream-ca.pem");
        std::fs::write(&ca_path, cert.pem()).expect("写 CA");
        let proxy = UpstreamProxy::from_url_with_tls(
            &format!("https://localhost:{}", addr.port()),
            tls_opts(Some(ca_path), false),
        )
        .expect("构造上游");
        let mut tunnel = proxy
            .connect_tunnel("example.com", 443)
            .await
            .expect("ca_file 配好后生产路径必须握手成功");
        let mut buf = [0u8; 5];
        tunnel.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ca-ok");
        server.await.expect("server");
    }
}
