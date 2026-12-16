//! TLS 1.2 入站 + 出站镜像握手的回归用例（离线，纯 127.0.0.1）。
//!
//! 缺陷（2026-12-09 真机）：入站用 TLS 1.2 时，出站镜像握手失败并回 502——
//! `镜像 TLS 握手 <host> 失败: 对端协议异常: 记录解密/校验失败`。记录层有两处把
//! TLS 1.2 的加密边界判错：
//!
//! 1) **握手期**：TLS 1.2 服务端在收到客户端 Finished 之后、发自己的
//!    ChangeCipherSpec **之前**，会先发一条**明文**握手记录——RFC 5077 §3.5 的
//!    NewSessionTicket（OpenSSL / rustls / tls.peet.ws 都这么做）。镜像客户端的
//!    记录层只要 `in_cipher` 就位就解密所有非 CCS 记录，于是把这条明文票据当密文解，
//!    报「记录解密/校验失败」。
//! 2) **应用数据期**：TLS 1.2 在 CCS 之后连 alert 都受记录层保护（RFC 5246 §6.2.1）。
//!    源站回完响应立刻发 `close_notify`（外层 0x15 + 密文），旧代码按外层 type 把它
//!    当明文 alert 解析，读出 `level=218` 的假 alert 并报错 → 响应已到也判失败（502）。
//!
//! 本文件两个用例：源站开/关 session ticket 各一档。开 ticket 时服务端必发那条明文
//! NewSessionTicket（覆盖缺陷 1）；两档都会在响应后发 `close_notify`（覆盖缺陷 2）。
//! 修复前两档都是 502，修复后都必须是 200 且响应体正确。
//!
//! 出站镜像握手的证书校验走系统根证书（`tls_mimic::verifier`），而
//! `rustls-native-certs` 支持用 `SSL_CERT_FILE` 指定 PEM 文件，故本用例把测试 CA
//! 写进临时 PEM 并设置该环境变量（进程级，不改系统证书库）。`verifier()` 是进程级
//! 缓存，所以同一测试二进制里的多个用例必须共用同一份 CA 与同一个 `SSL_CERT_FILE`
//! （见 [`shared_ca`]）。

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

const ORIGIN_BODY: &[u8] = b"TLS12-ORIGIN-OK";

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

/// 放行一切请求（本用例要真的拨号到本地 TLS1.2 源站）。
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
        .push(rcgen::DnType::CommonName, "zen-net tls1.2 测试 CA");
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
/// 为什么必须共享：`tls_mimic::verifier()` 用 `once_cell::Lazy` 缓存系统根证书，
/// 一个测试二进制只读一次。若每个用例各建一份 CA，第二个用例的源站证书就不在
/// 已缓存的信任库里，镜像握手会以「证书校验失败」告终，与缺陷无关。
fn shared_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CA: std::sync::OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    CA.get_or_init(|| {
        let (pem, cert, key) = issue_localhost_cert();
        let mut file = tempfile::NamedTempFile::new().expect("创建临时 CA 文件失败");
        file.write_all(&pem).expect("写临时 CA 文件失败");
        file.flush().expect("刷临时 CA 文件失败");
        // `keep()` 让文件活到进程结束：`ssl_cert_file` 只被读一次，路径必须一直有效。
        let (_kept, path) = file.keep().expect("保留临时 CA 文件失败");
        std::env::set_var("SSL_CERT_FILE", path);
        (pem, cert, key)
    })
}

/// 起一个**只支持 TLS 1.2** 的 HTTPS 源站，返回端口。
///
/// `with_ticket` 打开 `ServerConfig::ticketer`：TLS1.2 服务端会在自己的 CCS 之前
/// 发一条**明文** NewSessionTicket（RFC 5077 §3.5），这正是缺陷 1 的触发条件。
async fn spawn_tls12_origin(
    ca_pem: &[u8],
    cert_der: &[u8],
    key_der: &[u8],
    with_ticket: bool,
) -> u16 {
    let key =
        rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            key_der.to_vec(),
        ));
    let mut cfg = zen_net::tls::server_config_builder_with_versions(&[&rustls::version::TLS12])
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.to_vec().into(), ca_pem.to_vec().into()], key)
        .expect("构造 TLS1.2 源站配置失败");
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    if with_ticket {
        cfg.ticketer = rustls::crypto::ring::Ticketer::new().expect("构造 ticketer 失败");
    }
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
                // 模拟真实源站：回完立刻 close_notify（TLS1.2 下它是**加密** alert，
                // 覆盖缺陷 2——旧代码会把它当明文 alert 读出 level=218 并报错）。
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

/// 一条完整链路：本地 TLS1.2 源站 → 代理 MITM（入站强制 TLS1.2）→ 出站镜像 → 200。
async fn run_case(with_ticket: bool) {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let origin_port = spawn_tls12_origin(&ca_pem, &cert_der, &key_der, with_ticket).await;

    // 代理侧 MITM CA（入站叶证书由它动态签发）。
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
    let proxy_port = proxy.port();

    // 入站强制 TLS 1.2（缺陷触发条件）。
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 MITM CA 加进信任库失败");
    let mut client_cfg =
        zen_net::tls::client_config_builder_with_versions(&[&rustls::version::TLS12])
            .with_root_certificates(roots)
            .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("入站 TLS 1.2 握手失败");
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2),
        "入站必须协商成 TLS 1.2（本用例只在 1.2 下复现该缺陷）"
    );

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(hyper_util::rt::TokioIo::new(tls))
            .await
            .expect("h1 客户端握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = Request::builder()
        .method("GET")
        .uri("/tls12-mimic-test")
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
    if status != 200 {
        // 失败时把错误页正文打出来：里面带着镜像侧的真实原因（例如「记录解密/校验失败」）。
        eprintln!("status={status} body={}", String::from_utf8_lossy(&body));
    }
    assert_eq!(
        status,
        200,
        "TLS1.2 入站时应返回 200（with_ticket={with_ticket}；修复前为 502）"
    );
    assert_eq!(
        &body[..],
        ORIGIN_BODY,
        "响应体应与源站返回一致（TLS1.2 镜像通道上的应用数据未被破坏）"
    );

    proxy.shutdown().await;
}

#[tokio::test]
async fn tls12_inbound_with_ticket_returns_200() {
    run_case(true).await;
}

#[tokio::test]
async fn tls12_inbound_without_ticket_returns_200() {
    run_case(false).await;
}
