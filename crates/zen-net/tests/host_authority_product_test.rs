//! S-B4b 产品级回环测试：Host 原值 / `:authority` / 显式端口跨协议保真。
//!
//! 修复前的缺陷形态：出站 `Host`（h1）与 `:authority`（h2）按 CONNECT 目标（`ReqInfo.url`
//! 的 host:port）重算，入站请求携带的原始主机名/显式端口被抹成 `localhost:<origin_port>`。
//! 修法（`crates/zen-net/src/proxy/server.rs`）：`build_req_info` 记录入站 `Host` 头原字节
//! （h1）或 `:authority` 原值（h2）到 `original_host`/`original_authority`；
//! `build_h1_request` 的 `Host` 行与 `build_h2_request` 的 `:authority` 优先回放这两个原值，
//! 拨号目标仍用 URL/CONNECT 主机（不随原值变）。
//!
//! 本文件三个用例全程 127.0.0.1 离线：CONNECT 目标固定 `localhost:<origin_port>`，
//! `www.11183.com.cn:8443` 只作为入站 `Host`/`:authority` 原值出现，不触发任何 DNS 或真实外连。
//!
//! - 用例 A `h2_authority_preserved_as_h1_host`：h2 入站（`:authority=www.11183.com.cn:8443`）
//!   → 本地 h1-only TLS 源站（ALPN 只 `http/1.1`）。客户端 offer `[h2, http/1.1]`（浏览器同款），
//!   代理入站固定列表 `[h2, http/1.1]` 优选 h2 进入 MITM h2 入站；出站镜像 ClientHello 的 ALPN
//!   原样复制入站 offered `[h2, http/1.1]`，h1-only 源站选 `http/1.1` → h1 出站。断言源站收到的请求行是
//!   `GET /case/h2_authority_host HTTP/1.1`、`Host` 头原样为 `www.11183.com.cn:8443`。
//! - 用例 B1 `h1_host_preserved_as_h1_host`：h1 入站（`Host: www.11183.com.cn:8443`）
//!   → 本地 h1-only TLS 源站。客户端只 offer `http/1.1`，入站/出站均协商 `http/1.1`；
//!   断言源站收到的请求行是 `GET /case/h1_host_to_h1 HTTP/1.1`、`Host` 行原样为
//!   `www.11183.com.cn:8443`（请求行后第一个头）。
//! - 用例 B2 `h2_authority_preserved_as_h2_authority`：h2 入站（`:authority=www.11183.com.cn:8443`）
//!   → 本地 h2-only TLS 源站。客户端 offer `[h2, http/1.1]`，入站/出站均协商 h2；
//!   断言源站看到的 `:authority` 原样为 `www.11183.com.cn:8443`、path 为
//!   `/case/h2_authority_host`。
//!
//! 为什么没有「h1 入站 → h2 出站」用例（架构依据，供 S4 复核）：
//! 1) 出站镜像 ClientHello 的 ALPN＝入站 ClientHello 的 offered 列表原样复制
//!    （`server.rs` `spec_with_alpn(&spec, &offer)`；`tls_mimic` 不再裁剪 ALPN），入站侧
//!    MITM 服务端固定列表 `[h2, http/1.1]`（预检后收窄同理）优选 h2。因此客户端只 offer
//!    `http/1.1` → 出站也只 offer `http/1.1` → h2-only 源站必回 `no_application_protocol`；
//!    客户端 offer 含 `h2` → 入站必被优选为 h2（不会是 h1 入站）。
//! 2) 仅「h2 连接池复用」路径可能让 h1 入站请求走已池化的 h2 连接（同 JA3 指纹＋同
//!    `H2Prefs` 键命中），但那是连接复用的边界路径，不是本需求要求的「h1 入站 → 出站 h2 新建」。
//!
//! 边界：只验证跨协议一进一出各一请求；同协议 h1→h1 的原样头重放由 `raw_h1_product_test.rs`
//! 覆盖，h2→h2 的头序保真由 `h2_stream_id_product_test.rs` 覆盖。

use std::io::Write as _;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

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

/// 代理侧过滤器替身：一律放行（请求真正转发到本地源站）。
struct PassFilter;

impl RequestFilter for PassFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, _req: &ReqInfo, _res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        Ok(Vec::new())
    }
}

struct Proxy {
    handle: ProxyHandle,
    ca_der: Vec<u8>,
    _ca_dir: tempfile::TempDir,
}

/// 起代理：`timeouts: Default::default()`（库/测试默认，ALPN 预检关闭）。
/// 入站 ALPN 用固定列表 `[h2, http/1.1]`；出站协议由镜像握手与源站协商结果决定。
async fn start_proxy() -> Proxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 MITM CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 MITM CA 失败");
    let ca_der = ca.ca_der();
    let handle = ProxyHandle::start(ProxyOptions {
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
    Proxy {
        handle,
        ca_der,
        _ca_dir: ca_dir,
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
        .push(rcgen::DnType::CommonName, "zen-net host-authority 测试 CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).expect("自签测试 CA 失败");

    let leaf_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("生成叶证书私钥失败");
    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("叶证书参数失败");
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    let leaf = leaf_params
        .signed_by(&leaf_key, &ca)
        .expect("签发 localhost 叶证书失败");
    (
        ca.pem().into_bytes(),
        leaf.der().to_vec(),
        leaf_key.serialize_der(),
    )
}

/// 进程级共享测试 CA（`tls_mimic::verifier()` 每进程只读一次系统根，经 `SSL_CERT_FILE` 注入；
/// 同一测试二进制里的多个用例必须共用同一份 CA 与同一个 `SSL_CERT_FILE`）。
fn shared_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CA: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    CA.get_or_init(|| {
        let (pem, cert, key) = issue_localhost_cert();
        let mut file = tempfile::NamedTempFile::new().expect("创建临时 CA 文件失败");
        file.write_all(&pem).expect("写临时 CA 文件失败");
        file.flush().expect("刷临时 CA 文件失败");
        let (_kept, path) = file.keep().expect("保留临时 CA 文件失败");
        std::env::set_var("SSL_CERT_FILE", path);
        (pem, cert, key)
    })
}

/// 起一个 **h1-only** 的本地 TLS 源站（ALPN 只给 `http/1.1`），记录每条请求的原始请求头字节。
///
/// 只处理无请求体的 GET（本文件用例 A 只发 GET）；响应 `200 ok` 后保持连接等下一个请求。
async fn spawn_h1_only_origin(
    cert_der: &[u8],
    key_der: &[u8],
) -> (u16, Arc<Mutex<Vec<Vec<u8>>>>) {
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        key_der.to_vec(),
    ));
    let mut cfg = zen_net::tls::server_config_builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.to_vec())],
            key,
        )
        .expect("构造 h1 源站 TLS 配置失败");
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定 h1 源站失败");
    let port = listener.local_addr().unwrap().port();
    let records: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let records_task = records.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let records = records_task.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let head_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        match tls.read(&mut tmp).await {
                            Ok(0) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            Err(_) => return,
                        }
                    };
                    let head: Vec<u8> = buf.drain(..head_end).collect();
                    records.lock().expect("h1 源站记录锁被毒化").push(head);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if tls.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = tls.flush().await;
                }
            });
        }
    });
    (port, records)
}

/// 起一个 **h2-only** 的本地 TLS 源站（ALPN 只给 `h2`），记录每条请求的
/// `(:authority, path)`；响应 `200 ok`。
async fn spawn_h2_only_origin(
    ca_pem: &[u8],
    cert_der: &[u8],
    key_der: &[u8],
) -> (u16, Arc<Mutex<Vec<(Option<String>, String)>>>) {
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        key_der.to_vec(),
    ));
    let mut cfg = zen_net::tls::server_config_builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![
                rustls::pki_types::CertificateDer::from(cert_der.to_vec()),
                rustls::pki_types::CertificateDer::from(ca_pem.to_vec()),
            ],
            key,
        )
        .expect("构造 h2 源站 TLS 配置失败");
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定 h2 源站失败");
    let port = listener.local_addr().unwrap().port();
    let records: Arc<Mutex<Vec<(Option<String>, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let records_task = records.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let records = records_task.clone();
            tokio::spawn(async move {
                let tls = match acceptor.accept(tcp).await {
                    Ok(tls) => tls,
                    Err(_) => return,
                };
                let service = hyper::service::service_fn(
                    move |req: Request<hyper::body::Incoming>| {
                        let records = records.clone();
                        async move {
                            records.lock().expect("h2 源站记录锁被毒化").push((
                                req.uri().authority().map(|a| a.as_str().to_string()),
                                req.uri().path().to_string(),
                            ));
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from_static(b"ok"),
                            )))
                        }
                    },
                );
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .timer(TokioTimer::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (port, records)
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

/// 在隧道上做客户端 TLS 握手（SNI=localhost，信任测试 MITM CA，只 offer 指定 ALPN）。
async fn client_tls(
    tcp: TcpStream,
    ca_der: Vec<u8>,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 MITM CA 加进信任库失败");
    let mut config = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp))
        .await
        .expect("入站 TLS 握手超时")
        .expect("入站 TLS 握手失败")
}

/// 读一个 h1 响应（按 Content-Length 读满，缺省当 0），返回整段文本（头 + 体）。
async fn read_h1_response<S: tokio::io::AsyncRead + Unpin>(io: &mut S) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
            let cl = head
                .lines()
                .find_map(|l| {
                    l.strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if buf.len() >= pos + 4 + cl {
                return String::from_utf8_lossy(&buf).into_owned();
            }
        }
        let n = io.read(&mut tmp).await.expect("读响应失败");
        assert!(n > 0, "连接在响应完成前关闭");
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// 轮询源站记录直到条数达到 `expected`（最多 5 秒），返回当前快照。
async fn wait_for_records<T: Clone>(records: &Arc<Mutex<Vec<T>>>, expected: usize) -> Vec<T> {
    let mut snapshot = Vec::new();
    for _ in 0..250 {
        snapshot = records.lock().expect("源站记录锁被毒化").clone();
        if snapshot.len() >= expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    snapshot
}

/// 取原始请求头文本里某个头名（大小写不敏感）的全部值（已 trim）。
fn header_values(head: &str, name: &str) -> Vec<String> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(n, _)| n.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_string())
        .collect()
}

/// 用例 A：h2 入站 `:authority=www.11183.com.cn:8443` → h1 出站 `Host` 原样回放。
#[tokio::test]
async fn h2_authority_preserved_as_h1_host() {
    let (_, cert_der, key_der) = shared_ca().clone();
    let (origin_port, records) = spawn_h1_only_origin(&cert_der, &key_der).await;
    let proxy = start_proxy().await;
    let proxy_port = proxy.handle.port();

    // 客户端 offer [h2, http/1.1]（浏览器同款）：代理入站固定列表 [h2, http/1.1] 优选 h2，
    // 本次请求走 MITM h2 入站；出站镜像 offered 同为 [h2, http/1.1]，h1-only 源站选
    // http/1.1（h1 出站）。若客户端只 offer h2，出站镜像也只 offer h2，h1-only 源站会回
    // no_application_protocol(120)（见文件头「架构依据」）。
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let tls = client_tls(tcp, proxy.ca_der.clone(), &[b"h2", b"http/1.1"]).await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_ref()),
        "客户端 offer [h2, http/1.1]，代理侧必须优选 h2（进入 MITM h2 入站）"
    );

    let (mut sender, conn) = tokio::time::timeout(
        Duration::from_secs(10),
        h2::client::Builder::new().handshake::<_, Bytes>(tls),
    )
    .await
    .expect("入站 h2 握手超时")
    .expect("入站 h2 握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // URI authority 即 h2 的 `:authority`：真实域名＋显式 8443 端口，只作原值使用，不解析 DNS。
    let request = Request::builder()
        .method("GET")
        .uri("https://www.11183.com.cn:8443/case/h2_authority_host")
        .header("user-agent", "host-authority-test")
        .header("accept", "*/*")
        .body(())
        .expect("构造 h2 入站请求失败");
    let (response_fut, send_stream) = sender
        .send_request(request, true)
        .expect("发送 h2 入站请求失败");
    drop(send_stream);
    let response = tokio::time::timeout(Duration::from_secs(20), response_fut)
        .await
        .expect("h2 入站请求超时")
        .expect("h2 入站请求失败");
    assert_eq!(response.status(), 200, "代理必须返回 200");

    let heads = wait_for_records(&records, 1).await;
    assert_eq!(
        heads.len(),
        1,
        "h1 源站应收到且仅收到 1 个请求；实际记录={:?}",
        heads
            .iter()
            .map(|h| String::from_utf8_lossy(h).into_owned())
            .collect::<Vec<_>>()
    );
    let head_text = String::from_utf8_lossy(&heads[0]).into_owned();
    let first_line = head_text.split("\r\n").next().unwrap_or("");
    assert_eq!(
        first_line, "GET /case/h2_authority_host HTTP/1.1",
        "源站收到的请求行必须与入站 :path 一致；实际头={head_text:?}"
    );
    let hosts = header_values(&head_text, "host");
    assert_eq!(
        hosts,
        vec!["www.11183.com.cn:8443".to_string()],
        "Host 头必须原样回放 h2 入站 :authority（不得变成 localhost:{origin_port} 或丢 8443 端口）；实际头={head_text:?}"
    );

    proxy.handle.shutdown().await;
}

/// 用例 B1：h1 入站 `Host: www.11183.com.cn:8443` → h1 出站 `Host` 原值回放。
#[tokio::test]
async fn h1_host_preserved_as_h1_host() {
    let (_, cert_der, key_der) = shared_ca().clone();
    let (origin_port, records) = spawn_h1_only_origin(&cert_der, &key_der).await;
    let proxy = start_proxy().await;
    let proxy_port = proxy.handle.port();

    // 客户端只 offer http/1.1 → 入站协商 http/1.1（MITM h1 入站）；出站镜像 offered 同为
    // [http/1.1] → h1-only 源站选 http/1.1（h1 出站）。
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let mut tls = client_tls(tcp, proxy.ca_der.clone(), &[b"http/1.1"]).await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_ref()),
        "客户端只 offer http/1.1，代理侧必须协商 http/1.1（进入 MITM h1 入站）"
    );

    let request: &[u8] = b"GET /case/h1_host_to_h1 HTTP/1.1\r\nHost: www.11183.com.cn:8443\r\nUser-Agent: host-authority-test\r\nAccept: */*\r\n\r\n";
    tls.write_all(request)
        .await
        .expect("写 h1 入站请求失败");
    tls.flush().await.expect("flush h1 入站请求失败");
    let response = read_h1_response(&mut tls).await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "代理必须返回 200；实际响应={response:?}"
    );

    let heads = wait_for_records(&records, 1).await;
    assert_eq!(
        heads.len(),
        1,
        "h1 源站应收到且仅收到 1 个请求；实际记录={:?}",
        heads
            .iter()
            .map(|h| String::from_utf8_lossy(h).into_owned())
            .collect::<Vec<_>>()
    );
    let head_text = String::from_utf8_lossy(&heads[0]).into_owned();
    let first_line = head_text.split("\r\n").next().unwrap_or("");
    assert_eq!(
        first_line, "GET /case/h1_host_to_h1 HTTP/1.1",
        "源站收到的请求行必须与入站请求目标一致；实际头={head_text:?}"
    );
    let hosts = header_values(&head_text, "host");
    assert_eq!(
        hosts,
        vec!["www.11183.com.cn:8443".to_string()],
        "Host 头必须原样回放 h1 入站 Host（不得变成 localhost:{origin_port} 或丢 8443 端口）；实际头={head_text:?}"
    );
    let second_line = head_text.split("\r\n").nth(1).unwrap_or("");
    assert!(
        second_line.eq_ignore_ascii_case("Host: www.11183.com.cn:8443"),
        "Host 应为请求行后第一个头；实际第二行={second_line:?}，全部头={head_text:?}"
    );

    proxy.handle.shutdown().await;
}

/// 用例 B2：h2 入站 `:authority=www.11183.com.cn:8443` → h2 出站 `:authority` 原值回放。
#[tokio::test]
async fn h2_authority_preserved_as_h2_authority() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, records) = spawn_h2_only_origin(&ca_pem, &cert_der, &key_der).await;
    let proxy = start_proxy().await;
    let proxy_port = proxy.handle.port();

    // 客户端 offer [h2, http/1.1]：入站固定列表 [h2, http/1.1] 优选 h2 → MITM h2 入站；
    // 出站镜像 offered 同为 [h2, http/1.1] → h2-only 源站选 h2 → h2 出站。
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let tls = client_tls(tcp, proxy.ca_der.clone(), &[b"h2", b"http/1.1"]).await;
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_ref()),
        "客户端 offer [h2, http/1.1]，代理侧必须优选 h2（进入 MITM h2 入站）"
    );

    let (mut sender, conn) = tokio::time::timeout(
        Duration::from_secs(10),
        h2::client::Builder::new().handshake::<_, Bytes>(tls),
    )
    .await
    .expect("入站 h2 握手超时")
    .expect("入站 h2 握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = Request::builder()
        .method("GET")
        .uri("https://www.11183.com.cn:8443/case/h2_authority_host")
        .header("user-agent", "host-authority-test")
        .header("accept", "*/*")
        .body(())
        .expect("构造 h2 入站请求失败");
    let (response_fut, send_stream) = sender
        .send_request(request, true)
        .expect("发送 h2 入站请求失败");
    drop(send_stream);
    let response = tokio::time::timeout(Duration::from_secs(20), response_fut)
        .await
        .expect("h2 入站请求超时")
        .expect("h2 入站请求失败");
    assert_eq!(response.status(), 200, "代理必须返回 200");

    let seen = wait_for_records(&records, 1).await;
    assert_eq!(
        seen.len(),
        1,
        "h2 源站应收到且仅收到 1 个请求；实际记录={seen:?}"
    );
    let (authority, path) = &seen[0];
    assert_eq!(
        authority.as_deref(),
        Some("www.11183.com.cn:8443"),
        "h2 出站 :authority 必须原样回放 h2 入站 :authority（不得变成 localhost:{origin_port} 或丢 8443 端口）；实际记录={seen:?}"
    );
    assert_eq!(
        path, "/case/h2_authority_host",
        "h2 出站 :path 必须与入站 :path 一致；实际记录={seen:?}"
    );

    proxy.handle.shutdown().await;
}
