//! 出站建连阶段错误（DNS / TCP / TLS / 上游代理）。
//!
//! 背景（2026-12-10 缺陷修复）：出站路径原来把 DNS 解析失败、TCP 连接失败、
//! TLS 握手失败、上游 CONNECT 被拒绝全部塞进"镜像 TLS 握手失败"一类文案
//! （证据：`docs/REALWEB_TEST.md` E3/8.4）。本模块在**错误产生处**给失败打阶段标签
//! （类型 `EgressStage`），日志/错误页直接读结构字段，**不靠错误文本做字符串匹配**。
//!
//! 约定：
//! - `Display` 第一段固定为 `stage=dns|tcp|tls|upstream`，便于 grep 与日志断言；
//! - 文案带 `host`、阶段名与原始错误原文；
//! - `source()` 保留底层错误链（`server.rs::os_error_code` 取 Winsock 码、
//!   `latch_fallback::is_transient_mitm_failure` 做瞬时/确定性分型都依赖它）。

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::{TcpStream, lookup_host};

/// 分阶段计时日志开关（诊断用；`ZEN_EGRESS_TIMING=1` 打开，默认关）。
///
/// 为什么需要：代理日志原先只有 TLS/上层错误，没有 DNS／TCP／TLS 各自的耗时，
/// "慢在建连哪一段"只能靠外部猜测。测量任务要求把建连拆成阶段（2026-12-11）。
/// 开关只读一次环境变量（`OnceLock`），未开启时每请求只多一次布尔判定，零日志。
pub(crate) fn timing_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("ZEN_EGRESS_TIMING").is_some())
}

/// 出站建连失败的阶段。产生点在各自函数里打标，**不从错误文本推断**。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressStage {
    /// 目标域名解析失败（`tokio::net::lookup_host` 返回错误或结果为空）。
    Dns,
    /// 拿到地址后 TCP 连接失败/超时。
    Tcp,
    /// TCP（或上游隧道）已建立，TLS 握手失败/超时。
    Tls,
    /// 上游代理拒绝/中断（CONNECT 非 2xx、CONNECT 响应不可解析、SOCKS5 拒绝等）。
    Upstream,
}

impl EgressStage {
    /// 日志/机器可读阶段名（`stage=dns` 等，供 grep 与单测锁定）。
    pub fn as_str(self) -> &'static str {
        match self {
            EgressStage::Dns => "dns",
            EgressStage::Tcp => "tcp",
            EgressStage::Tls => "tls",
            EgressStage::Upstream => "upstream",
        }
    }

    /// 中文阶段名（准确文案用）。
    pub fn label_zh(self) -> &'static str {
        match self {
            EgressStage::Dns => "DNS 解析失败",
            EgressStage::Tcp => "TCP 连接失败",
            EgressStage::Tls => "TLS 握手失败",
            EgressStage::Upstream => "上游返回错误",
        }
    }
}

/// 带阶段标签的出站错误。
#[derive(Debug)]
pub struct StageError {
    stage: EgressStage,
    host: String,
    port: u16,
    detail: String,
    source: Option<BoxErr>,
}

impl StageError {
    /// 无底层错误源（例如"解析结果为空"这类自造原因）。
    pub fn new(
        stage: EgressStage,
        host: impl Into<String>,
        port: u16,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            host: host.into(),
            port,
            detail: detail.into(),
            source: None,
        }
    }

    /// 带底层错误源（保留错误链，供 os_error_code / 瞬时分型使用）。
    pub fn with_source(
        stage: EgressStage,
        host: impl Into<String>,
        port: u16,
        detail: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self::with_boxed_source(stage, host, port, detail, Box::new(source))
    }

    /// 同上，但错误源已经是 `Box<dyn Error>`（重拨/重试路径用它保留完整错误链）。
    pub fn with_boxed_source(
        stage: EgressStage,
        host: impl Into<String>,
        port: u16,
        detail: impl Into<String>,
        source: BoxErr,
    ) -> Self {
        Self {
            stage,
            host: host.into(),
            port,
            detail: detail.into(),
            source: Some(source),
        }
    }

    pub fn stage(&self) -> EgressStage {
        self.stage
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }

    fn host_port(&self) -> String {
        if self.port == 0 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Display for StageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "stage={} {} host={} 原始错误: {}",
            self.stage.as_str(),
            self.stage.label_zh(),
            self.host_port(),
            self.detail
        )
    }
}

impl Error for StageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_ref()
            .map(|b| b.as_ref() as &(dyn Error + 'static))
    }
}

/// 沿错误链查找阶段标签（**只做类型 downcast，不匹配任何错误文本**）。
///
/// `server.rs::upstream_error_response` 用它决定日志前缀与错误页分类码；
/// 上游把 `StageError` 作为 `ZenError::source` 携带时同样能命中。
pub fn stage_of(err: &(dyn Error + 'static)) -> Option<EgressStage> {
    const MAX_DEPTH: usize = 8;
    let mut cur: Option<&(dyn Error + 'static)> = Some(err);
    let mut depth = 0;
    while let Some(level) = cur {
        depth += 1;
        if depth > MAX_DEPTH {
            break;
        }
        if let Some(stage_err) = level.downcast_ref::<StageError>() {
            return Some(stage_err.stage());
        }
        cur = level.source();
    }
    None
}

/// 把底层错误链里最深一层的阶段标签挂到外层错误上（用于"重拨/重试"路径）。
pub fn restage(err: &(dyn Error + 'static), fallback: EgressStage) -> EgressStage {
    stage_of(err).unwrap_or(fallback)
}

/// 结果里的错误类型（与 `server.rs::BoxErr` 同型，避免循环依赖）。
pub type BoxErr = Box<dyn Error + Send + Sync + 'static>;
type Res<T> = std::result::Result<T, BoxErr>;

/// DNS 阶段：解析 `host`（输入是已去掉 IPv6 方括号的可拨号主机名）。
///
/// 与旧的 `TcpStream::connect((host, port))` 相比，这里把解析单独成一步，
/// 于是"域名不存在"与"地址解析成功但连不上"能分别打 `dns` / `tcp` 标签。
pub async fn resolve_host(host_for_dial: &str, port: u16, host_for_log: &str) -> Res<Vec<SocketAddr>> {
    match lookup_host((host_for_dial, port)).await {
        Ok(addrs) => {
            let addrs: Vec<SocketAddr> = addrs.collect();
            if addrs.is_empty() {
                return Err(Box::new(StageError::new(
                    EgressStage::Dns,
                    host_for_log,
                    port,
                    format!("解析 {host_for_dial}:{port} 结果为空"),
                )));
            }
            Ok(addrs)
        }
        Err(e) => Err(Box::new(StageError::with_source(
            EgressStage::Dns,
            host_for_log,
            port,
            format!("DNS 解析 {host_for_log}:{port} 失败: {e}"),
            e,
        ))),
    }
}

/// DNS 超时（仍属 dns 阶段：还没拿到任何地址）。
pub fn dns_timeout(host_for_log: &str, port: u16, timeout: Duration) -> StageError {
    StageError::new(
        EgressStage::Dns,
        host_for_log,
        port,
        format!("DNS 解析 {host_for_log}:{port} 超时（{}s）", timeout.as_secs()),
    )
}

/// TCP 阶段：依次尝试已解析出的地址（第一个成功即返回，全失败取最后一个错误）。
///
/// 单地址建连见 [`connect_one`]：Windows 上对回环目标先做「拒绝即报」调优再 connect，
/// 把「回环上游端口被拒要等 ~2s」压到几十 ms（根因与 Go 对照见 `fastfail.rs`）。
pub async fn tcp_connect_addrs(
    addrs: &[SocketAddr],
    host_for_log: &str,
    port: u16,
    timeout: Duration,
) -> Res<TcpStream> {
    let connect = async {
        let mut last: Option<std::io::Error> = None;
        for addr in addrs {
            match connect_one(*addr).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| {
            std::io::Error::other(format!("{host_for_log}:{port} 无可尝试的地址"))
        }))
    };
    match tokio::time::timeout(timeout, connect).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        Ok(Err(e)) => Err(Box::new(StageError::with_source(
            EgressStage::Tcp,
            host_for_log,
            port,
            format!("TCP 连接 {host_for_log}:{port} 失败: {e}"),
            e,
        ))),
        Err(_) => Err(Box::new(StageError::new(
            EgressStage::Tcp,
            host_for_log,
            port,
            format!("TCP 连接 {host_for_log}:{port} 超时（{}s）", timeout.as_secs()),
        ))),
    }
}

/// 单地址建连（`tcp_connect_addrs` 的内部实现）。
///
/// 为什么用 `TcpSocket` 而不是 `TcpStream::connect`：需要在 connect **之前**拿到原始
/// socket 去调 `SIO_TCP_INITIAL_RTO`（Go 同构，`net/fd_windows.go:141-165`）。其它地址与
/// 其它平台路径等价（仍是普通 connect）；超时预算仍由调用方传入的 `timeout` 控制。
async fn connect_one(addr: SocketAddr) -> std::io::Result<TcpStream> {
    #[cfg(windows)]
    {
        let socket = if addr.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        super::fastfail::tune_loopback_connect(&socket, addr);
        socket.connect(addr).await
    }
    #[cfg(not(windows))]
    {
        TcpStream::connect(addr).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// 四类阶段的最小单测：文案必须同时带 `stage=`、host 与原始错误原文。
    #[test]
    fn four_stages_have_distinct_grep_able_text() {
        let dns = StageError::new(
            EgressStage::Dns,
            "no-such-host.invalid",
            443,
            "DNS 解析 no-such-host.invalid:443 失败: no such host",
        );
        let tcp = StageError::with_source(
            EgressStage::Tcp,
            "example.com",
            443,
            "TCP 连接 example.com:443 失败（os 10061）",
            std::io::Error::from_raw_os_error(10061),
        );
        let tls = StageError::with_source(
            EgressStage::Tls,
            "example.com",
            443,
            "TLS 握手 example.com:443 失败（os 10054）",
            std::io::Error::from_raw_os_error(10054),
        );
        let upstream = StageError::new(
            EgressStage::Upstream,
            "example.com",
            443,
            "CONNECT example.com:443 被上游拒绝（HTTP 405）",
        );
        assert!(
            dns.to_string().contains("stage=dns")
                && dns.to_string().contains("host=no-such-host.invalid:443")
                && dns.to_string().contains("no such host"),
            "dns 文案: {dns}"
        );
        assert!(
            tcp.to_string().contains("stage=tcp")
                && tcp.to_string().contains("host=example.com:443")
                && tcp.to_string().contains("10061"),
            "tcp 文案: {tcp}"
        );
        assert!(
            tls.to_string().contains("stage=tls")
                && tls.to_string().contains("host=example.com:443")
                && tls.to_string().contains("10054"),
            "tls 文案: {tls}"
        );
        assert!(
            upstream.to_string().contains("stage=upstream")
                && upstream.to_string().contains("host=example.com:443")
                && upstream.to_string().contains("405"),
            "upstream 文案: {upstream}"
        );
        // 四类的阶段对象互不相同（下游分类码依赖它，不允许都被归成一类）。
        assert_ne!(stage_of(&dns), stage_of(&tcp));
        assert_ne!(stage_of(&tcp), stage_of(&tls));
        assert_ne!(stage_of(&tls), stage_of(&upstream));
        assert_eq!(stage_of(&dns), Some(EgressStage::Dns));
        assert_eq!(stage_of(&tcp), Some(EgressStage::Tcp));
        assert_eq!(stage_of(&tls), Some(EgressStage::Tls));
        assert_eq!(stage_of(&upstream), Some(EgressStage::Upstream));
    }

    /// 生产点单测 1（DNS）：不存在的域名必须落 dns 阶段（真实解析调用，离线可跑）。
    #[tokio::test]
    async fn dns_resolution_failure_is_tagged_dns() {
        let err = resolve_host("no-such-host-smallfix.invalid", 443, "no-such-host-smallfix.invalid")
            .await
            .expect_err("不存在的域名必须解析失败");
        assert_eq!(stage_of(err.as_ref()), Some(EgressStage::Dns), "err = {err}");
    }

    /// 生产点单测 2（TCP）：地址解析成功但端口无人监听 → tcp 阶段。
    #[tokio::test]
    async fn tcp_refused_is_tagged_tcp() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener); // 端口立刻关闭，连接必被拒（Windows 上同样稳定）
        let addrs = resolve_host("127.0.0.1", addr.port(), "127.0.0.1")
            .await
            .expect("127.0.0.1 是字面量，解析不会失败");
        let err = tcp_connect_addrs(&addrs, "127.0.0.1", addr.port(), Duration::from_secs(3))
            .await
            .expect_err("端口已关闭，连接必须失败");
        assert_eq!(stage_of(err.as_ref()), Some(EgressStage::Tcp), "err = {err}");
    }

    /// 生产点单测 3（TLS）：TCP 通了但对面不说 TLS（直接写垃圾后关闭）→ tls 阶段。
    #[tokio::test]
    async fn tls_garbage_peer_is_tagged_tls() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _ = stream.write_all(b"this-is-not-a-tls-server\r\n").await;
            let _ = stream.shutdown().await;
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        let config = std::sync::Arc::new(
            crate::tls::client_config_builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(config);
        let stream = tokio::net::TcpStream::connect(addr).await.expect("tcp");
        let server_name =
            rustls::pki_types::ServerName::try_from("localhost".to_string()).expect("server name");
        let err = connector
            .connect(server_name, stream)
            .await
            .err()
            .expect("对面不是 TLS 服务，握手必须失败");
        let wrapped = StageError::with_source(
            EgressStage::Tls,
            "localhost",
            addr.port(),
            format!("TLS 握手 localhost:{} 失败", addr.port()),
            err,
        );
        assert_eq!(stage_of(&wrapped), Some(EgressStage::Tls));
    }

    /// 错误链保留：StageError::source() 必须是底层 io 错误（os_error_code 依赖）。
    #[test]
    fn source_chain_keeps_os_error_code() {
        let err: BoxErr = Box::new(StageError::with_source(
            EgressStage::Tcp,
            "example.com",
            443,
            "TCP 连接失败",
            std::io::Error::from_raw_os_error(10061),
        ));
        let source = err.source().expect("必须保留 source");
        let io = source.downcast_ref::<std::io::Error>().expect("source 应是 io::Error");
        assert_eq!(io.raw_os_error(), Some(10061));
    }
}
