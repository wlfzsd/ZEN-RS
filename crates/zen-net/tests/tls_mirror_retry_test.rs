//! 出站镜像 TLS 握手的**有界重试**回归用例（离线，纯 127.0.0.1）。
//!
//! 背景（真机，2026-12-09 性能复测 `docs/PERF_RERUN.md:204-207`）：21 次经代理的 HTTPS
//! 请求里 1 次返回 502，错误页原文是
//! `Zen 上游请求失败: [tls] 镜像 TLS 握手 <host> 失败: ...`。当时实现「握手失败即失败」
//! （与 Go 原版一致：`zen-desktop/internal/proxy/uptls.go` 没有重试）。真机根因后来定位为
//! 系统根证书偶发读取失败（详见 `docs/TLS_RETRY_FIX.md`），但也暴露了通用缺陷：
//! 一次偶发（网络抖动、源站提前关闭、证书存储短暂不可用）就会让用户看到 502。
//!
//! 本文件覆盖重试语义的两个分支：
//! 1. **首次握手失败、重试成功**：源站第一条 TCP 连接读完 ClientHello 就关闭，第二条正常
//!    提供 TLS 1.3；代理必须重拨并重试一次，最终返回 200 且响应体正确。
//! 2. **两次都失败**：源站对每条连接都关闭；代理必须如实返回 502，且在响应正文里给出
//!    「首次失败原因 + 重试失败原因」，不得拿重试掩盖真实失败。
//!
//! 注意：两个用例都依赖「失败后重拨并重试 1 次」的实现（`ProxyCtx::tls_retry`，
//! 见 `crates/zen-net/src/proxy/server.rs`）。

use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Empty};
use hyper::body::Bytes;
use hyper::Request;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

const ORIGIN_BODY: &[u8] = b"MIRROR-RETRY-OK";

/// 把 `CertAuthority` 适配成代理要求的证书能力（生产侧对应 `app.rs` 的 `CaTls`）。
struct TestCa {
    ca: CertAuthority,
}

impl TlsTerminator for TestCa {
    fn server_config(&self) -> Arc<rustls::ServerConfig> {
        self.ca.server_config()
    }

    fn ca_pem(&self) -> String {
        self.ca.ca_pem()
    }
}

/// 放行一切请求（本用例要真的拨号到本地 TLS 源站）。
struct PassFilter;

impl RequestFilter for PassFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// 生成「测试根 CA + localhost 叶证书」，返回 (CA 的 PEM, 叶证书 DER, 叶私钥的 PKCS8 DER)。
fn issue_localhost_cert() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("生成 CA 私钥失败");
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA 参数失败");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "zen-net 镜像重试测试 CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).expect("自签测试 CA 失败");

    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .expect("生成叶证书私钥失败");
    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("叶证书参数失败");
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    let leaf = leaf_params
        .signed_by(&leaf_key, &ca)
        .expect("签发 localhost 叶证书失败");
    (ca.pem().into_bytes(), leaf.der().to_vec(), leaf_key.serialize_der())
}

/// 进程级共享的测试 CA（含 `SSL_CERT_FILE` 的进程级设置）。
///
/// 为什么必须共享：`tls_mimic::verifier()` 用进程级缓存读系统根证书，一个测试二进制只读
/// 一次；若每个用例各建一份 CA，第二个用例的源站证书就不在已缓存的信任库里，镜像握手会
/// 以「证书校验失败」告终，与重试语义无关。
fn shared_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CA: std::sync::OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let (pem, cert, key) = issue_localhost_cert();
        let mut file = tempfile::NamedTempFile::new().expect("创建临时 CA 文件失败");
        file.write_all(&pem).expect("写临时 CA 文件失败");
        file.flush().expect("刷临时 CA 文件失败");
        // `keep()` 让文件活到进程结束：`SSL_CERT_FILE` 只被读一次，路径必须一直有效。
        let (_kept, path) = file.keep().expect("保留临时 CA 文件失败");
        std::env::set_var("SSL_CERT_FILE", path);
        (pem, cert, key)
    })
}

/// 起一个 TLS 1.3 源站；`fail_first` 指定**前 N 条 TCP 连接**读完 ClientHello 就关闭
/// （模拟镜像握手在记录层失败），之后的连接才正常完成 TLS 并返回 [`ORIGIN_BODY`]。
async fn spawn_flaky_origin(
    ca_pem: &[u8],
    cert_der: &[u8],
    key_der: &[u8],
    fail_first: usize,
) -> u16 {
    let key =
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            key_der.to_vec(),
        ));
    let mut cfg = zen_net::tls::server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.to_vec().into(), ca_pem.to_vec().into()], key)
        .expect("构造源站配置失败");
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut conn_no = 0usize;
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            conn_no += 1;
            if conn_no <= fail_first {
                // 读掉第一块（ClientHello）再关闭：让失败发生在出站镜像握手里，
                // 而不是 TCP 连接阶段（后者不会进入 tls_connect，测不到重试）。
                let mut sink = [0u8; 2048];
                let _ = tcp.read(&mut sink).await;
                drop(tcp);
                continue;
            }
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    ORIGIN_BODY.len()
                );
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(ORIGIN_BODY).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

/// 对代理发 `CONNECT localhost:<origin_port>`，读掉 200 响应头，返回被 MITM 接管的 TCP 流。
async fn connect_tunnel(proxy_port: u16, origin_port: u16) -> TcpStream {
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let target = format!("localhost:{origin_port}");
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    tcp.write_all(request.as_bytes())
        .await
        .expect("写 CONNECT 失败");
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = tcp.read(&mut buf).await.expect("读 CONNECT 响应失败");
        assert!(n > 0, "代理在返回 200 之前关闭了连接");
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    assert!(text.starts_with("HTTP/1.1 200"), "CONNECT 未返回 200: {text}");
    tcp
}

/// 走完整链路发一条请求，返回 (状态码, 响应体)：源站 → 代理 MITM（入站 TLS1.3）→ 出站镜像。
async fn request_through_proxy(
    proxy_port: u16,
    origin_port: u16,
    ca_der: &[u8],
) -> (hyper::StatusCode, Vec<u8>) {
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))
        .expect("把测试 MITM CA 加进信任库失败");
    let mut client_cfg = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("入站 TLS 握手失败");

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(hyper_util::rt::TokioIo::new(tls))
            .await
            .expect("h1 客户端握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = Request::builder()
        .method("GET")
        .uri("/mirror-retry-test")
        .header("host", format!("localhost:{origin_port}"))
        .body(Empty::<Bytes>::new())
        .expect("构造请求失败");
    let response = tokio::time::timeout(Duration::from_secs(20), sender.send_request(request))
        .await
        .expect("请求超时（出站镜像握手卡住或源站无响应）")
        .expect("请求失败");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("读响应体失败")
        .to_bytes();
    (status, body.to_vec())
}

async fn start_proxy() -> (ProxyHandle, Vec<u8>) {
    let ca_dir = tempfile::tempdir().expect("创建临时 MITM CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 MITM CA 失败");
    let ca_der = ca.ca_der();
    let proxy = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: None,
        timeouts: Default::default(),
        filter: Arc::new(PassFilter),
        stats: Arc::new(Stats::new()),
        app_routing: None,
    })
    .await
    .expect("代理启动失败");
    (proxy, ca_der)
}

/// 用例 1：首次出站镜像握手失败（源站关闭第一条连接），重拨重试后成功 → 200 + 正文正确。
#[tokio::test]
async fn mirror_handshake_retry_once_then_succeeds() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let origin_port = spawn_flaky_origin(&ca_pem, &cert_der, &key_der, 1).await;
    let (proxy, ca_der) = start_proxy().await;

    let (status, body) = request_through_proxy(proxy.port(), origin_port, &ca_der).await;
    assert_eq!(
        status, 200,
        "首次镜像握手失败后应重试一次并成功；实际 status={status} body={}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(&body[..], ORIGIN_BODY, "重试成功后的响应体必须与源站一致");

    proxy.shutdown().await;
}

/// 用例 2：两次都失败（源站关闭每条连接）→ 必须如实 502，正文同时带首次与重试原因。
#[tokio::test]
async fn mirror_handshake_fails_twice_reports_both_reasons() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let origin_port = spawn_flaky_origin(&ca_pem, &cert_der, &key_der, usize::MAX).await;
    let (proxy, ca_der) = start_proxy().await;

    let (status, body) = request_through_proxy(proxy.port(), origin_port, &ca_der).await;
    let text = String::from_utf8_lossy(&body);
    assert_eq!(status, 502, "两次都失败必须如实返回 502；实际 body={text}");
    assert!(
        text.contains("镜像 TLS 握手"),
        "502 正文必须带镜像握手失败原因；实际 body={text}"
    );
    assert!(
        text.contains("重试") && text.contains("首次"),
        "502 正文必须同时记录首次与重试的原因（不得用重试掩盖真实失败）；实际 body={text}"
    );

    proxy.shutdown().await;
}
