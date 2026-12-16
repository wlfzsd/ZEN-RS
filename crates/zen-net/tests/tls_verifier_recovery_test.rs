//! 出站镜像握手的**根证书加载失败恢复**回归用例（离线，纯 127.0.0.1）。
//!
//! 真机缺陷（2026-12-09，`测试临时/tlsmirror-20261210-0035/data/logs/zen-plus-rs.log:152`）：
//! `rustls_native_certs::load_native_certs()` 偶发读 Windows 当前用户证书存储失败
//! （`failed to open current user certificate store: 拒绝访问。 (os error 5)`），返回空根集，
//! 镜像握手的 `WebPkiServerVerifier` 构建报 `no root trust anchors were provided`；
//! 旧实现把这次**错误也缓存进进程级 Lazy**，于是该进程后续每个新 host 的首次请求都 502，
//! 失败 host 还会被加进透明列表（降级为纯隧道，绕过过滤），只有重启才恢复。
//!
//! 本文件用 `SSL_CERT_FILE` 精确复现「第一次读根证书失败、之后恢复」的场景：
//! 1. 指向 0 字节文件 → 根集为空 → 首个请求必须 502（如实报错，不允许静默放行）；
//! 2. 把同一路径改写为有效 CA PEM → **新开一个代理实例**再请求 → 必须 200，
//!    证明失败没有被永久缓存、下一次请求能自愈。
//!
//! 注意：本用例依赖「verifier 只缓存成功」的实现（`crates/zen-net/src/proxy/tls_mimic.rs`
//! 的 `verifier` / `build_verifier`）。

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

const ORIGIN_BODY: &[u8] = b"VERIFIER-RECOVERY-OK";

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
        .push(rcgen::DnType::CommonName, "zen-net 根证书恢复测试 CA");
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

/// 起一个 TLS 1.3 源站，返回端口。
async fn spawn_origin(ca_pem: &[u8], cert_der: &[u8], key_der: &[u8]) -> u16 {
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
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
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
        .uri("/verifier-recovery-test")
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

/// 用例：空根证书首请求 502（如实报错）；把根证书写成有效 CA 后新代理实例请求 200（自愈）。
#[tokio::test]
async fn verifier_failure_is_not_cached_and_recovers() {
    let (ca_pem, cert_der, key_der) = issue_localhost_cert();
    let origin_port = spawn_origin(&ca_pem, &cert_der, &key_der).await;

    // 阶段 1：根证书文件 0 字节 → 空根集 → 镜像握手必须失败（502），不能静默放行。
    let roots_file = tempfile::NamedTempFile::new().expect("创建根证书临时文件失败");
    let (_kept, roots_path) = roots_file.keep().expect("保留根证书临时文件失败");
    std::env::set_var("SSL_CERT_FILE", &roots_path);

    let (proxy_broken, ca_der) = start_proxy().await;
    let (status, body) = request_through_proxy(proxy_broken.port(), origin_port, &ca_der).await;
    let text = String::from_utf8_lossy(&body);
    assert_eq!(
        status, 502,
        "空根证书时首个镜像握手必须如实 502；实际 status={status} body={text}"
    );
    assert!(
        text.contains("no root trust anchors") || text.contains("镜像 TLS 握手"),
        "502 正文必须带真实原因（no root trust anchors / 镜像 TLS 握手）；实际 body={text}"
    );
    proxy_broken.shutdown().await;

    // 阶段 2：同一路径改写为有效 CA PEM（模拟证书存储恢复可读）→ 新代理实例必须 200。
    std::fs::write(&roots_path, &ca_pem).expect("改写根证书临时文件失败");
    let (proxy_ok, ca_der) = start_proxy().await;
    let (status, body) = request_through_proxy(proxy_ok.port(), origin_port, &ca_der).await;
    let text = String::from_utf8_lossy(&body);
    assert_eq!(
        status, 200,
        "根证书恢复可读后镜像握手必须成功（失败不得被永久缓存）；实际 status={status} body={text}"
    );
    assert_eq!(&body[..], ORIGIN_BODY, "自愈后的响应体必须与源站一致");
    proxy_ok.shutdown().await;
}
