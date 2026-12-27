//! h2 入站时 TLS 指纹镜像仍生效（P0 回归用例，离线，纯 127.0.0.1）。
//!
//! 缺陷（2026-12-10 真机）：MITM 内层协商为 h2 时，入站 ClientHello 已在
//! `mitm.rs` 解析成镜像 spec，但出站 dial 读不到它——连接级 `task_local` 作用域在
//! hyper h2 的每流 spawn 处断链，出站退回 rustls 默认 ClientHello（JA3 与入站不一致）。
//! h1 入站在同一任务内轮询 service future，因此没有这个现象。
//!
//! 本用例的判据不依赖固定 JA3 常量，而是**同一连接上的自比对**：
//! 1. 客户端把本连接上写出的字节记录下来（`ClientRecordingIo`）——这就是代理
//!    `peek_client_hello` 看到的入站 ClientHello；
//! 2. 客户端经 CONNECT → MITM → 出站镜像访问本地 TLS 源站；源站在握手中记录实际
//!    收到的 ClientHello（`RecordingStream`）；
//! 3. 断言：源站收到的套件顺序 == 客户端写出的套件顺序；扩展 id 序列 h1/h2 入站都
//!    完全相等（P1 起 `tls_mimic` 不再摘 h2，出站 ALPN 跟随入站协商）。
//!
//! 为什么不用"另起一条连接抓 ClientHello"当基准：rustls 的每个 ClientHello 用
//! `extension_order_seed`（`rustls-0.23.48/src/client/common.rs:40`、`hs.rs:127`）
//! 随机化扩展顺序，同一份 `ClientConfig` 两次连接的扩展顺序不同；只有同一连接上
//! 客户端写出的字节才等于代理实际 peek 到的入站 ClientHello。
//!
//! 反证：若出站退回 rustls 默认（修复前的缺陷形态），源站 ClientHello 会带 ALPN(16)
//! （h2 入站时）且扩展顺序来自代理自己的 ClientConfig，h2 用例的扩展序列断言必然失败。

use std::io::Write as _;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::{BodyExt as _, Empty};
use hyper::body::Bytes;
use hyper::Request;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

const ORIGIN_BODY: &[u8] = b"H2-MIRROR-OK";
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
        .push(rcgen::DnType::CommonName, "zen-net h2 镜像测试 CA");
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

/// 进程级共享的测试 CA（含 `SSL_CERT_FILE` 的进程级设置）。
///
/// 为什么必须共享：`tls_mimic::verifier()` 用 `once_cell::Lazy` 缓存系统根证书，
/// 一个测试二进制只读一次；两个用例各建一份 CA 会让第二份源站证书不被信任。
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

/// 记录 rustls 服务端从连接上读到的原始字节（用于取出源站实际收到的 ClientHello）。
struct RecordingStream {
    inner: TcpStream,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl tokio::io::AsyncRead for RecordingStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // `Self: Unpin`（TcpStream 与 Arc<Mutex<..>> 都是 Unpin），可安全 DerefMut。
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let after = buf.filled().len();
            if after > before {
                this.seen
                    .lock()
                    .expect("记录 ClientHello 的锁被毒化")
                    .extend_from_slice(&buf.filled()[before..after]);
            }
        }
        poll
    }
}

impl tokio::io::AsyncWrite for RecordingStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 记录 TLS 客户端在**本连接**上写出的原始字节（用于取出客户端实际发出的 ClientHello）。
///
/// 必须记录同一连接的写入：rustls 每个 ClientHello 的扩展顺序由随机种子决定（见文件头），
/// 另起一条连接抓到的顺序不可作为本连接的基准。
struct ClientRecordingIo {
    inner: TcpStream,
    written: Arc<Mutex<Vec<u8>>>,
}

impl tokio::io::AsyncRead for ClientRecordingIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ClientRecordingIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            this.written
                .lock()
                .expect("记录客户端写入的锁被毒化")
                .extend_from_slice(&buf[..*n]);
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 从记录缓冲里取出第一条 TLS 握手记录（ClientHello）。
fn first_client_hello(recorded: &[u8], who: &str) -> Vec<u8> {
    assert!(recorded.len() >= 5, "{who} 没有记录到完整 TLS 记录头");
    assert_eq!(
        recorded[0], 0x16,
        "{who} 首字节 0x{:02x} 不是 handshake 记录（应有 TLS ClientHello 打头）",
        recorded[0]
    );
    let len = u16::from_be_bytes([recorded[3], recorded[4]]) as usize;
    assert!(
        recorded.len() >= 5 + len,
        "{who} 记录的 ClientHello 不完整（声明 {len} 字节，实际 {}）",
        recorded.len() - 5
    );
    recorded[..5 + len].to_vec()
}

/// 起一个本地 HTTPS 源站（TLS1.3，HTTP/1.1），记录它收到的 ClientHello，返回 (端口, 记录缓冲)。
async fn spawn_recording_origin(
    ca_pem: &[u8],
    cert_der: &[u8],
    key_der: &[u8],
) -> (u16, Arc<Mutex<Vec<u8>>>) {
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
        .expect("构造源站配置失败");
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_for_task = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let seen = seen_for_task.clone();
            tokio::spawn(async move {
                let recorder = RecordingStream { inner: tcp, seen };
                let Ok(mut tls) = acceptor.accept(recorder).await else {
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
    (port, seen)
}

/// 解析 ClientHello 记录，返回（套件顺序, 扩展 id 顺序）。
fn parse_client_hello(record: &[u8]) -> (Vec<u16>, Vec<u16>) {
    assert!(record.len() >= 5, "记录短于 5 字节");
    assert_eq!(record[0], 0x16, "首记录必须是 handshake");
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let body = &record[5..5 + record_len];
    assert!(body.len() >= 4, "握手消息过短");
    assert_eq!(body[0], 0x01, "首个握手消息必须是 ClientHello");
    let mut p = 4usize;
    // legacy_version(2) + random(32)
    p += 2 + 32;
    let sid_len = *body.get(p).expect("缺 session_id 长度") as usize;
    p += 1 + sid_len;
    let cs_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    let ciphers = body[p..p + cs_len]
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect::<Vec<_>>();
    p += cs_len;
    let comp_len = *body.get(p).expect("缺压缩方法长度") as usize;
    p += 1 + comp_len;
    let ext_total = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    let ext_end = p + ext_total;
    assert!(ext_end <= body.len(), "扩展区越界（声明 {ext_total} 字节）");
    let mut ext_ids = Vec::new();
    while p + 4 <= ext_end {
        let id = u16::from_be_bytes([body[p], body[p + 1]]);
        let len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4 + len;
        ext_ids.push(id);
    }
    (ciphers, ext_ids)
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

/// 一条完整链路：本地 TLS 源站 ← 代理 MITM（入站 `inbound`）← 出站镜像，断言 200 与镜像 ClientHello。
async fn run_case(inbound: &str) {
    assert!(inbound == "h1" || inbound == "h2", "inbound 只支持 h1/h2");
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, origin_seen) = spawn_recording_origin(&ca_pem, &cert_der, &key_der).await;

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

    // 客户端配置：信任 MITM CA，入站 ALPN 由用例决定。
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 MITM CA 加进信任库失败");
    let mut client_cfg = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // h2 用例同时给 h2 与 http/1.1：入站由代理（偏好 h2）协商成 h2，而本用例的源站
    // 只支持 http/1.1——这样出站走 h1 分支，P0 用例只验证 spec 传递，不依赖 P1 的
    // h2 出站（h2 出站由 `h2_egress_test.rs` 单独覆盖）。
    client_cfg.alpn_protocols = if inbound == "h2" {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let client_cfg = Arc::new(client_cfg);

    // 经代理：CONNECT → 客户端 TLS（入站协议）→ 内层 HTTP 请求；同时记录客户端写出的字节。
    let tcp = connect_tunnel(proxy_port, origin_port).await;
    let written = Arc::new(Mutex::new(Vec::new()));
    let recording = ClientRecordingIo {
        inner: tcp,
        written: written.clone(),
    };
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, recording))
        .await
        .expect("入站 TLS 握手超时")
        .expect("入站 TLS 握手失败");
    let negotiated = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
    let expected_alpn: &[u8] = if inbound == "h2" { b"h2" } else { b"http/1.1" };
    assert_eq!(
        negotiated.as_deref(),
        Some(expected_alpn),
        "入站 ALPN 协商结果与用例不符"
    );

    if inbound == "h2" {
        let (mut sender, conn) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(tls),
        )
        .await
        .expect("h2 客户端握手失败");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = Request::builder()
            .method("GET")
            .uri(format!("https://localhost:{origin_port}/mirror-h2"))
            .body(Empty::<Bytes>::new())
            .expect("构造 h2 请求失败");
        let response = tokio::time::timeout(Duration::from_secs(20), sender.send_request(request))
            .await
            .expect("h2 请求超时")
            .expect("h2 请求失败");
        assert_eq!(response.status(), 200, "h2 入站经镜像出站应返回 200");
        let body = response
            .into_body()
            .collect()
            .await
            .expect("读 h2 响应体失败")
            .to_bytes();
        assert_eq!(&body[..], ORIGIN_BODY, "h2 响应体应与源站一致");
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(
            hyper_util::rt::TokioIo::new(tls),
        )
        .await
        .expect("h1 客户端握手失败");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = Request::builder()
            .method("GET")
            .uri("/mirror-h1")
            .header("host", format!("localhost:{origin_port}"))
            .body(Empty::<Bytes>::new())
            .expect("构造 h1 请求失败");
        let response = tokio::time::timeout(Duration::from_secs(20), sender.send_request(request))
            .await
            .expect("h1 请求超时")
            .expect("h1 请求失败");
        assert_eq!(response.status(), 200, "h1 入站经镜像出站应返回 200");
        let body = response
            .into_body()
            .collect()
            .await
            .expect("读 h1 响应体失败")
            .to_bytes();
        assert_eq!(&body[..], ORIGIN_BODY, "h1 响应体应与源站一致");
    }

    proxy.shutdown().await;

    // 取本连接上客户端写出的 ClientHello（代理 peek 到的就是这些字节）。
    let client_record = {
        let written = written.lock().expect("记录缓冲锁被毒化");
        first_client_hello(&written, "客户端")
    };
    // 取源站实际收到的 ClientHello 记录（首记录）。
    let origin_record = {
        let seen = origin_seen.lock().expect("记录缓冲锁被毒化");
        first_client_hello(&seen, "源站")
    };

    let (client_ciphers, client_exts) = parse_client_hello(&client_record);
    let (origin_ciphers, origin_exts) = parse_client_hello(&origin_record);

    assert_eq!(
        origin_ciphers, client_ciphers,
        "出站镜像的套件顺序必须等于入站客户端（{inbound}）"
    );
    assert_eq!(
        origin_exts, client_exts,
        "出站镜像的扩展 id 序列必须等于入站客户端（{inbound}）；\
         若出站退回 rustls 默认（h2 入站丢 spec 的缺陷形态），这里会看到默认序"
    );
}

#[tokio::test]
async fn h2_inbound_mirrors_client_hello_on_egress() {
    run_case("h2").await;
}

#[tokio::test]
async fn h1_inbound_mirrors_client_hello_on_egress() {
    run_case("h1").await;
}

#[tokio::test]
async fn h2_inbound_preserves_go_header_list_limit() {
    let (ca_pem, cert_der, key_der) = shared_ca().clone();
    let (origin_port, _origin_seen) =
        spawn_recording_origin(&ca_pem, &cert_der, &key_der).await;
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

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 MITM CA 加进信任库失败");
    let mut client_cfg = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    // 入站优先 h2；同时保留 http/1.1，让本用例的 h1-only 本地源站能完成镜像握手。
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = connect_tunnel(proxy.port(), origin_port).await;
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("非法测试域名");
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp))
        .await
        .expect("入站 TLS 握手超时")
        .expect("入站 TLS 握手失败");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "本用例必须覆盖 h2 入站"
    );

    let (mut sender, conn) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tls),
    )
    .await
    .expect("h2 客户端握手失败");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // RFC 9113 的列表大小按解码后的 name.len + value.len + 32 计；这里的
    // h2 客户端由 hyper 构造，不为这条 GET 补其它常规字段。total 因而能
    // 精确落在 hyper/h2 的 `>=` 比较边界上，而不是只测一个宽松的大数。
    let request_for = |path: &str, total: usize| {
        let host = format!("localhost:{origin_port}");
        // :method=GET、:scheme=https、:authority=host、:path=path
        let base = 42 + 44 + (10 + host.len() + 32) + (5 + path.len() + 32);
        let value_len = total
            .checked_sub(base + "x-zen-probe".len() + 32)
            .expect("列表总大小小于必有伪头与字段开销");
        Request::builder()
            .method("GET")
            .uri(format!("https://localhost:{origin_port}{path}"))
            .header("x-zen-probe", "a".repeat(value_len))
            .body(Empty::<Bytes>::new())
            .expect("构造 h2 请求失败")
    };

    // 16,384 是旧 hyper 默认首个触发 431 的列表大小；1,048,896 是 Go 默认
    // 传入 h2 的 SETTINGS 值，而 h2-0.4.21 用 `>=`，所以本端可收到 L-1。
    // 负例必须最后发送：431 由 h2 协议栈合成，并会重置该流。
    for (total, expected) in [
        (16_384usize, 200u16),
        (1_048_895, 200),
        (1_048_896, 431),
    ] {
        let response = tokio::time::timeout(
            Duration::from_secs(30),
            sender.send_request(request_for("/r431-header-limit", total)),
        )
        .await
        .unwrap_or_else(|_| panic!("列表大小 {total} 的 h2 请求超时"))
        .unwrap_or_else(|e| panic!("列表大小 {total} 的 h2 请求失败: {e}"));
        assert_eq!(
            response.status().as_u16(),
            expected,
            "解码后列表大小 {total} 的 HTTP 状态"
        );
        if expected == 200 {
            let body = response
                .into_body()
                .collect()
                .await
                .unwrap_or_else(|e| panic!("列表大小 {total} 读响应体失败: {e}"))
                .to_bytes();
            assert_eq!(
                &body[..],
                ORIGIN_BODY,
                "列表大小 {total} 的请求应经过完整链路到源站"
            );
        } else {
            assert!(
                response.headers().is_empty(),
                "h2 协议层 431 不应带任何响应头"
            );
        }
    }

    proxy.shutdown().await;
}
