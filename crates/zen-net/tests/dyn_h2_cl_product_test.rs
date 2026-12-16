//! 2026-12-16 用户令（m02490 动态化收尾）D5：h2 入站 + 过滤器注入/改写后的 Content-Length 边界。
//!
//! 全程 127.0.0.1 离线：本地 h2-only TLS 源站（raw `h2` crate，可控制响应是否带 CL）+
//! 代理（ALPN 预检关闭、时间参数默认）+ h2 入站客户端（CONNECT 隧道 + MITM TLS ALPN=h2）。
//! 复现路径（`residual/unit/report.md` 疑似缺陷）：
//! - 源站响应**不带** `Content-Length`（h2 常见）；
//! - 过滤器先做元素隐藏注入（写 `Content-Length` = 注入后长度，`injector.rs:921`），
//!   随后正文规则再改写正文（长度变化）却没更新该 CL；
//! 断言：最终回给 h2 客户端的响应**不得携带陈旧 CL**（修前会带错值），正文完整；
//! 源站原本带 CL 时，最终 CL 必须按改写后正文重算。

use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

const HTML_BODY: &[u8] =
    b"<!doctype html><html><head><title>dyn</title></head><body>MARKER</body></html>";
const INJECTED_TAIL: &[u8] = b"<script src=\"/dyn.js\"></script>";

/// 模拟"注入器 + 正文规则"组合：先注入并写 CL（=注入后长度），再缩短正文不更新 CL。
struct InjectRewriteFilter;

impl RequestFilter for InjectRewriteFilter {
    fn handle_request(&self, _req: &mut ReqInfo) -> FilterDecision {
        FilterDecision::none()
    }

    fn handle_response(&self, req: &ReqInfo, res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        if !matches!(req.url.path(), "/dyn_cl" | "/dyn_cl_origin_cl") {
            return Ok(Vec::new());
        }
        // 1) 元素隐藏注入：正文追加脚本，并按注入器行为写 Content-Length（injector.rs:921）。
        let mut injected = res.body.clone();
        injected.extend_from_slice(INJECTED_TAIL);
        res.body = injected;
        res.set_header("Content-Length", &res.body.len().to_string());
        // 2) 后续正文规则改写：把 MARKER(6B) 换成 X(1B)，长度变短，但不更新 Content-Length。
        if let Some(pos) = res.body.windows(6).position(|w| w == b"MARKER") {
            res.body.splice(pos..pos + 6, b"X".iter().copied());
        }
        Ok(vec!["test-inject-rewrite".to_string()])
    }

    fn may_modify_response(&self, _req: &ReqInfo) -> bool {
        true
    }

    fn may_modify_document_body(&self, _req: &ReqInfo, _is_html: bool) -> bool {
        true
    }
}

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

struct Proxy {
    handle: ProxyHandle,
    ca_der: Vec<u8>,
    _ca_dir: tempfile::TempDir,
}

async fn start_proxy(filter: Arc<InjectRewriteFilter>) -> Proxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 CA 失败");
    let ca_der = ca.ca_der();
    let handle = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: None,
        timeouts: Timeouts::default(),
        filter,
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

fn local_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    use std::sync::OnceLock;
    static CA: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    CA.get_or_init(|| {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("生成 CA 私钥失败");
        let mut ca_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA 参数失败");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "zen-net D5 h2 CL 测试 CA");
        let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key)
            .expect("自签测试 CA 失败");
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("生成叶证书私钥失败");
        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("叶证书参数失败");
        leaf_params.is_ca = rcgen::IsCa::NoCa;
        let leaf = leaf_params
            .signed_by(&leaf_key, &ca)
            .expect("签发叶证书失败");
        let pem = ca.pem().into_bytes();
        let mut file = tempfile::NamedTempFile::new().expect("创建临时 CA 文件失败");
        file.write_all(&pem).expect("写临时 CA 文件失败");
        file.flush().expect("刷临时 CA 文件失败");
        let (_kept, path) = file.keep().expect("保留临时 CA 文件失败");
        std::env::set_var("SSL_CERT_FILE", path);
        (pem, leaf.der().to_vec(), leaf_key.serialize_der())
    })
}

struct H2Origin {
    port: u16,
    _task: tokio::task::JoinHandle<()>,
}

/// 本地 h2-only 源站：`/dyn_cl` 不带 CL（data 帧流式结束）；`/dyn_cl_origin_cl` 带原始 CL。
async fn spawn_h2_origin() -> H2Origin {
    let (_, cert_der, key_der) = local_ca();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key_der.clone()),
    );
    let mut cfg = zen_net::tls::server_config_builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
            key,
        )
        .expect("构造 h2 源站 TLS 配置失败");
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定 h2 源站失败");
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(result) = conn.accept().await {
                    let Ok((request, mut respond)) = result else {
                        break;
                    };
                    let path = request.uri().path().to_string();
                    let mut builder = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/html; charset=utf-8");
                    if path == "/dyn_cl_origin_cl" {
                        builder = builder.header("content-length", HTML_BODY.len().to_string());
                    }
                    let response = builder.body(()).expect("构造 h2 源站响应失败");
                    if let Ok(mut stream) = respond.send_response(response, false) {
                        let _ = stream.send_data(Bytes::from_static(HTML_BODY), true);
                    }
                }
            });
        }
    });
    H2Origin { port, _task: task }
}

async fn connect_tunnel(proxy_port: u16, host: &str, port: u16) -> TcpStream {
    let mut tcp = TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("连接代理失败");
    let target = format!("{host}:{port}");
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
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "CONNECT 未返回 200: {text}"
    );
    tcp
}

async fn tls_handshake_h2(
    tcp: TcpStream,
    ca_der: Vec<u8>,
    server_name: &str,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 CA 加进信任库失败");
    let mut config = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let server_name =
        rustls::pki_types::ServerName::try_from(server_name.to_string()).expect("非法测试域名");
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("客户端 TLS 握手失败");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "MITM 入站必须协商 h2"
    );
    tls
}

async fn h2_get(
    sender: &mut h2::client::SendRequest<Bytes>,
    origin_port: u16,
    path: &str,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let uri = format!("https://localhost:{origin_port}{path}");
    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .header("sec-fetch-dest", "document")
        .header("accept", "text/html,application/xhtml+xml")
        .header("accept-encoding", "identity")
        .body(())
        .expect("构造 h2 请求失败");
    let (response_fut, _send) = sender
        .send_request(request, true)
        .expect("h2 send_request 失败");
    let response = tokio::time::timeout(Duration::from_secs(10), response_fut)
        .await
        .expect("等待响应超时")
        .expect("等待响应失败");
    let status = response.status().as_u16();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let mut recv = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.expect("读取响应正文失败");
        let _ = recv.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    (status, headers, data)
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[tokio::test]
async fn dyn_h2_injected_stale_content_length_is_dropped_or_recomputed() {
    let _ = local_ca();
    let origin = spawn_h2_origin().await;
    let p = start_proxy(Arc::new(InjectRewriteFilter)).await;
    let tcp = connect_tunnel(p.handle.port(), "localhost", origin.port).await;
    let tls = tls_handshake_h2(tcp, p.ca_der.clone(), "localhost").await;
    let (mut sender, connection) = h2::client::handshake(tls).await.expect("h2 客户端握手失败");
    let _driver = tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut expected: Vec<u8> = HTML_BODY.to_vec();
    expected.extend_from_slice(INJECTED_TAIL);
    let pos = expected
        .windows(6)
        .position(|w| w == b"MARKER")
        .expect("夹具含 MARKER");
    expected.splice(pos..pos + 6, b"X".iter().copied());
    let injected_len = HTML_BODY.len() + INJECTED_TAIL.len();

    // ① 源站无 CL + 注入写 CL + 正文改写 → 最终不能带陈旧 CL（修前会带 injected_len 的 CL）。
    let (status, headers, body) = h2_get(&mut sender, origin.port, "/dyn_cl").await;
    assert_eq!(status, 200, "h2 请求应 200");
    assert_eq!(body, expected, "正文应为注入并改写后的结果");
    assert_ne!(
        body.len(),
        injected_len,
        "夹具必须让改写后的正文与注入器写入的 CL 不等长"
    );
    let expected_len = expected.len().to_string();
    // hyper h2 服务端对已知长度正文会补 `content-length`（`proto/h2/server.rs:551`）：
    // 修前保留注入器的陈旧值 109（=injected_len），修后 109 先清掉 → hyper 按最终正文补 104。
    assert_eq!(
        header(&headers, "content-length"),
        Some(expected_len.as_str()),
        "源站无 CL 且正文已改：不得保留注入器的陈旧 Content-Length（应为最终正文长度；headers={headers:?}）"
    );

    // ② 源站带原 CL + 改写 → 最终 CL 必须按改写后正文长度重算。
    let (status2, headers2, body2) = h2_get(&mut sender, origin.port, "/dyn_cl_origin_cl").await;
    assert_eq!(status2, 200, "h2 请求（源站带 CL）应 200");
    assert_eq!(body2, expected, "正文一致");
    assert_eq!(
        header(&headers2, "content-length"),
        Some(expected_len.as_str()),
        "源站带 CL 且正文已改：CL 必须重算为最终正文长度（headers={headers2:?}）"
    );
}
