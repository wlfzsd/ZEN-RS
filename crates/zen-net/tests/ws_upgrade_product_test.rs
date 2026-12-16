//! S4 residual 网络项：WebSocket 升级（h1 入站 + MITM 解密）post 样本。
//!
//! 全程 127.0.0.1 离线：本地 TLS h1 源站 + 代理（`Timeouts::default()` 的库默认，
//! ALPN 预检关闭，走既有 MITM 内层 h1 路径），客户端先 `CONNECT localhost:<port>`
//! 建隧道，再在 TLS 内层发真实 Upgrade 握手；验证：
//! 1) `/ws`：源站校验 `Upgrade: websocket` / `Connection: Upgrade` /
//!    `Sec-WebSocket-Key` / `Sec-WebSocket-Version: 13` 四项后回 `101 Switching
//!    Protocols` + 正确 `Sec-WebSocket-Accept`；客户端收到 101、Accept 头与
//!    RFC 6455 样例 key 的期望值一致；升级后双向文本帧回显（客户端→源站→客户端
//!    两帧）、close 1000 帧透传且源站收到 1000；
//! 2) `/ws-reject`：源站回 403，代理原样回 403/正文、不带升级头、无
//!    `Sec-WebSocket-Accept`；
//! 3) 反向样本：`Upgrade`/`Connection` 带齐但缺 `Sec-WebSocket-Key` 时源站校验不过
//!    回 400，代理不伪造升级头、不产生 101。
//!
//! 边界：只验证 h1 入站（MITM 解密）这一条 WebSocket 路径；h2 入站（RFC 8441）不在
//! 本轮范围（见 `raw_passthrough/s4_verify_report.md` residual 与 `mitm.rs:15-18`）。

use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use zen_core::stats::Stats;
use zen_core::types::{ReqInfo, ResInfo};
use zen_net::cert::CertAuthority;
use zen_net::proxy::server::{ProxyHandle, ProxyOptions, Timeouts};
use zen_net::proxy::{FilterDecision, RequestFilter, TlsTerminator};

/// RFC 6455 §1.3 的样例 key / accept：用国际标准向量交叉校验源站与代理。
const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const WS_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// 把 `CertAuthority` 适配成代理要求的证书能力（与 raw_h1_product_test.rs 同写法）。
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
struct PassThroughFilter;

impl RequestFilter for PassThroughFilter {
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

/// 起代理：`Timeouts::default()`（`alpn_preflight=None`，ALPN 预检关闭）。
async fn start_proxy() -> Proxy {
    let ca_dir = tempfile::tempdir().expect("创建临时 CA 目录失败");
    let ca = CertAuthority::load_or_create(ca_dir.path()).expect("生成测试 CA 失败");
    let ca_der = ca.ca_der();
    let handle = ProxyHandle::start(ProxyOptions {
        port: 0,
        ignored_hosts: Vec::new(),
        ca: Some(Arc::new(TestCa { ca })),
        upstream: None,
        timeouts: Timeouts::default(),
        filter: Arc::new(PassThroughFilter),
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

/// 测试源站叶证书 SAN：只用 `localhost`（离线、不触达任何真实域名）。
/// 与 raw_h1_product_test.rs 同做法：把测试 CA 写入临时文件并设 `SSL_CERT_FILE`，
/// 让代理出站 `tls_connect` 信任这张自签 CA。
fn local_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CA: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    CA.get_or_init(|| {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .expect("生成 CA 私钥失败");
        let mut ca_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA 参数失败");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "zen-net WS 升级测试 CA");
        let ca =
            rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).expect("自签测试 CA 失败");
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

// ===========================================================================
// 源站：h1 TLS；`/ws` 校验握手后 101 + 帧回显 + close 透传；`/ws-reject` 403
// ===========================================================================

/// 源站侧记录的一条握手（供断言代理转发是否保真）。
#[derive(Clone, Debug)]
struct WsHandshake {
    path: String,
    upgrade: String,
    connection: String,
    key: String,
    version: String,
    upgrade_ok: bool,
}

#[derive(Default)]
struct OriginState {
    requests: AtomicUsize,
    handshakes: Mutex<Vec<WsHandshake>>,
    texts: Mutex<Vec<String>>,
    closes: Mutex<Vec<Option<u16>>>,
}

struct Origin {
    port: u16,
    state: Arc<OriginState>,
    _task: tokio::task::JoinHandle<()>,
}

async fn spawn_ws_origin() -> Origin {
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
        .expect("构造源站 TLS 配置失败");
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(OriginState::default());
    let state_task = state.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let state = state_task.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                serve_ws_origin(tls, state).await;
            });
        }
    });
    Origin {
        port,
        state,
        _task: task,
    }
}

async fn serve_ws_origin(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    state: Arc<OriginState>,
) {
    let mut buf: Vec<u8> = Vec::new();
    let Some(head) = read_head(&mut tls, &mut buf).await else {
        return;
    };
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();
    let mut upgrade = String::new();
    let mut connection = String::new();
    let mut key = String::new();
    let mut version = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "upgrade" => upgrade = value.trim().to_string(),
                "connection" => connection = value.trim().to_string(),
                "sec-websocket-key" => key = value.trim().to_string(),
                "sec-websocket-version" => version = value.trim().to_string(),
                _ => {}
            }
        }
    }
    let connection_has_upgrade = connection
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    let upgrade_ok = upgrade.eq_ignore_ascii_case("websocket")
        && connection_has_upgrade
        && !key.is_empty()
        && version == "13";
    state.requests.fetch_add(1, Ordering::SeqCst);
    state.handshakes.lock().unwrap().push(WsHandshake {
        path: path.clone(),
        upgrade,
        connection,
        key: key.clone(),
        version,
        upgrade_ok,
    });

    if path == "/ws-reject" {
        let body = b"reject";
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = tls.write_all(resp.as_bytes()).await;
        let _ = tls.write_all(body).await;
        let _ = tls.flush().await;
        return;
    }
    if path != "/ws" || !upgrade_ok {
        let body = b"bad ws handshake";
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = tls.write_all(resp.as_bytes()).await;
        let _ = tls.write_all(body).await;
        let _ = tls.flush().await;
        return;
    }

    // 校验通过：按 RFC 6455 §4.2.2 计算 Sec-WebSocket-Accept 并回 101。
    let accept = ws_accept(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if tls.write_all(resp.as_bytes()).await.is_err() {
        return;
    }
    let _ = tls.flush().await;

    // 升级后：读客户端（带掩码）帧，文本帧原样回显（不带掩码），close 码透传。
    loop {
        let Some(frame) = read_ws_frame(&mut tls, &mut buf).await else {
            break;
        };
        match frame.opcode {
            0x1 => {
                let text = String::from_utf8_lossy(&frame.payload).into_owned();
                state.texts.lock().unwrap().push(text);
                if tls
                    .write_all(&ws_frame(0x1, &frame.payload, None))
                    .await
                    .is_err()
                {
                    break;
                }
                let _ = tls.flush().await;
            }
            0x8 => {
                let code = if frame.payload.len() >= 2 {
                    Some(u16::from_be_bytes([frame.payload[0], frame.payload[1]]))
                } else {
                    None
                };
                state.closes.lock().unwrap().push(code);
                let payload = match code {
                    Some(c) => c.to_be_bytes().to_vec(),
                    None => Vec::new(),
                };
                let _ = tls.write_all(&ws_frame(0x8, &payload, None)).await;
                let _ = tls.flush().await;
                // 给代理的 copy_bidirectional 一点时间把 close 帧转给客户端再收尾。
                tokio::time::sleep(Duration::from_millis(60)).await;
                return;
            }
            0x9 => {
                let _ = tls.write_all(&ws_frame(0xA, &frame.payload, None)).await;
                let _ = tls.flush().await;
            }
            _ => {}
        }
    }
}

// ===========================================================================
// WebSocket 帧编解码（RFC 6455 §5；只覆盖本测试用到的文本/close/ping/pong）
// ===========================================================================

struct WsFrame {
    opcode: u8,
    payload: Vec<u8>,
}

fn ws_accept(key: &str) -> String {
    const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut data = Vec::with_capacity(key.len() + GUID.len());
    data.extend_from_slice(key.trim().as_bytes());
    data.extend_from_slice(GUID);
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &data);
    base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
}

/// 编码一帧；`mask` 为 Some 时按 RFC 6455 客户端要求加掩码。
fn ws_frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    if payload.len() < 126 {
        out.push(mask_bit | payload.len() as u8);
    } else if payload.len() <= 0xffff {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    match mask {
        Some(m) => {
            out.extend_from_slice(&m);
            for (i, b) in payload.iter().enumerate() {
                out.push(b ^ m[i % 4]);
            }
        }
        None => out.extend_from_slice(payload),
    }
    out
}

async fn read_exact_io<S: AsyncRead + Unpin>(
    io: &mut S,
    buf: &mut Vec<u8>,
    n: usize,
) -> Option<Vec<u8>> {
    while buf.len() < n {
        let mut tmp = [0u8; 4096];
        match io.read(&mut tmp).await {
            Ok(0) => return None,
            Ok(k) => buf.extend_from_slice(&tmp[..k]),
            Err(_) => return None,
        }
    }
    let out = buf[..n].to_vec();
    buf.drain(..n);
    Some(out)
}

/// 读一个 HTTP 头块（到 `\r\n\r\n`，含结尾空行），剩余字节留在 `buf`。
async fn read_head<S: AsyncRead + Unpin>(io: &mut S, buf: &mut Vec<u8>) -> Option<String> {
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
            buf.drain(..pos + 4);
            return Some(head);
        }
        let mut tmp = [0u8; 4096];
        match io.read(&mut tmp).await {
            Ok(0) => return None,
            Ok(k) => buf.extend_from_slice(&tmp[..k]),
            Err(_) => return None,
        }
    }
}

async fn read_ws_frame<S: AsyncRead + Unpin>(io: &mut S, buf: &mut Vec<u8>) -> Option<WsFrame> {
    let head = read_exact_io(io, buf, 2).await?;
    let opcode = head[0] & 0x0f;
    let masked = head[1] & 0x80 != 0;
    let mut len = (head[1] & 0x7f) as usize;
    if len == 126 {
        let ext = read_exact_io(io, buf, 2).await?;
        len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    } else if len == 127 {
        let ext = read_exact_io(io, buf, 8).await?;
        len = u64::from_be_bytes(ext.try_into().ok()?) as usize;
    }
    let mask = if masked {
        Some(read_exact_io(io, buf, 4).await?)
    } else {
        None
    };
    let mut payload = read_exact_io(io, buf, len).await?;
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }
    Some(WsFrame { opcode, payload })
}

// ===========================================================================
// 客户端：CONNECT 建隧道 → TLS(h1) → 发 Upgrade 握手 → 读响应
// ===========================================================================

/// 对代理发 `CONNECT localhost:<port>`，读到 200 后返回仍由 MITM 接管的 TCP 流。
async fn connect_tunnel_to(proxy_port: u16, host: &str, port: u16) -> TcpStream {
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

/// 在隧道上做客户端 TLS 握手（指定 SNI 与 ALPN offered）。
async fn tls_handshake_to(
    tcp: TcpStream,
    ca_der: Vec<u8>,
    server_name: &str,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der))
        .expect("把测试 CA 加进信任库失败");
    let mut config = zen_net::tls::client_config_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name =
        rustls::pki_types::ServerName::try_from(server_name.to_string()).expect("非法测试域名");
    connector
        .connect(server_name, tcp)
        .await
        .expect("客户端 TLS 握手失败")
}

fn header_value(head: &str, name: &str) -> Option<String> {
    for line in head.split("\r\n").skip(1) {
        if let Some((n, v)) = line.split_once(':') {
            if n.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

async fn read_head_to<S: AsyncRead + Unpin>(
    io: &mut S,
    buf: &mut Vec<u8>,
    what: &str,
) -> String {
    match tokio::time::timeout(Duration::from_secs(10), read_head(io, buf)).await {
        Ok(Some(head)) => head,
        Ok(None) => panic!("{what}：连接在响应头完成前关闭"),
        Err(_) => panic!("{what}：等待响应头超时（10s）"),
    }
}

async fn read_ws_frame_to<S: AsyncRead + Unpin>(
    io: &mut S,
    buf: &mut Vec<u8>,
    what: &str,
) -> WsFrame {
    match tokio::time::timeout(Duration::from_secs(10), read_ws_frame(io, buf)).await {
        Ok(Some(frame)) => frame,
        Ok(None) => panic!("{what}：连接在读到 WebSocket 帧前关闭"),
        Err(_) => panic!("{what}：等待 WebSocket 帧超时（10s）"),
    }
}

/// 构造一帧客户端文本/close 帧（RFC 6455 要求客户端帧掩码）。
fn client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    ws_frame(opcode, payload, Some([0x37, 0xfa, 0x21, 0x3d]))
}

fn ws_handshake_request(port: u16, path: &str, key: Option<&str>) -> String {
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    );
    if let Some(k) = key {
        req.push_str(&format!("Sec-WebSocket-Key: {k}\r\n"));
    }
    req.push_str("Sec-WebSocket-Version: 13\r\n\r\n");
    req
}

/// 等源站记录落盘（异步处理最多等 3s）。
async fn wait_until<F: FnMut() -> bool>(what: &str, mut cond: F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("等待源站记录超时：{what}");
}

// ===========================================================================
// 用例
// ===========================================================================

/// ① `/ws`：握手被源站校验通过 → 101 + 正确 Accept → 双工文本回显 → close 1000。
#[tokio::test]
async fn ws_upgrade_echo_and_close_through_mitm_h1() {
    let _ = local_ca();
    let origin = spawn_ws_origin().await;
    let p = start_proxy().await;
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        connect_tunnel_to(p.handle.port(), "localhost", origin.port),
    )
    .await
    .expect("CONNECT 超时");
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;
    let mut buf: Vec<u8> = Vec::new();

    tls.write_all(ws_handshake_request(origin.port, "/ws", Some(WS_KEY)).as_bytes())
        .await
        .expect("写 Upgrade 请求失败");
    let head = read_head_to(&mut tls, &mut buf, "/ws").await;
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols"),
        "应回 101 Switching Protocols；实际头={head:?}"
    );
    let upgrade = header_value(&head, "upgrade").unwrap_or_default();
    assert!(
        upgrade.eq_ignore_ascii_case("websocket"),
        "101 应保留 Upgrade: websocket；实际={upgrade:?}；头={head:?}"
    );
    let connection = header_value(&head, "connection").unwrap_or_default();
    assert!(
        connection
            .split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade")),
        "101 应保留 Connection: Upgrade；实际={connection:?}；头={head:?}"
    );
    let accept = header_value(&head, "sec-websocket-accept").unwrap_or_default();
    assert_eq!(
        accept, WS_ACCEPT,
        "Sec-WebSocket-Accept 应为 RFC 6455 样例 key 的期望值；头={head:?}"
    );
    assert!(
        header_value(&head, "content-length").is_none(),
        "101 不应带 Content-Length；头={head:?}"
    );
    assert!(
        header_value(&head, "transfer-encoding").is_none(),
        "101 不应带 Transfer-Encoding；头={head:?}"
    );

    // 升级后：客户端发两帧文本（含多字节 UTF-8），源站原样回显。
    let msg1 = "hello-over-ws";
    tls.write_all(&client_frame(0x1, msg1.as_bytes()))
        .await
        .expect("写文本帧 1 失败");
    let echo1 = read_ws_frame_to(&mut tls, &mut buf, "echo1").await;
    assert_eq!(echo1.opcode, 0x1, "回显帧应为文本帧（opcode=1）");
    assert_eq!(
        String::from_utf8_lossy(&echo1.payload),
        msg1,
        "第一帧回显内容应原样一致"
    );

    let msg2 = "second-frame-中文-🚀";
    tls.write_all(&client_frame(0x1, msg2.as_bytes()))
        .await
        .expect("写文本帧 2 失败");
    let echo2 = read_ws_frame_to(&mut tls, &mut buf, "echo2").await;
    assert_eq!(echo2.opcode, 0x1, "第二帧回显应为文本帧");
    assert_eq!(
        String::from_utf8_lossy(&echo2.payload),
        msg2,
        "第二帧回显内容应原样一致（多字节 UTF-8 不被改写）"
    );

    // close 1000（含原因）→ 源站记录 1000，客户端收到 close 帧且码=1000。
    let mut close_payload = 1000u16.to_be_bytes().to_vec();
    close_payload.extend_from_slice(b"bye");
    tls.write_all(&client_frame(0x8, &close_payload))
        .await
        .expect("写 close 帧失败");
    let close = read_ws_frame_to(&mut tls, &mut buf, "close").await;
    assert_eq!(close.opcode, 0x8, "源站回帧应为 close（opcode=8）");
    assert!(
        close.payload.len() >= 2,
        "close 帧应带 2 字节状态码；实际 payload={:?}",
        close.payload
    );
    let close_code = u16::from_be_bytes([close.payload[0], close.payload[1]]);
    assert_eq!(close_code, 1000, "close 状态码应透传 1000");

    // 源站侧对账：握手头逐项保真、文本帧按序到达、close 码=1000。
    wait_until("handshake+frames", || {
        let hs = origin.state.handshakes.lock().unwrap();
        let texts = origin.state.texts.lock().unwrap();
        let closes = origin.state.closes.lock().unwrap();
        hs.len() >= 1 && texts.len() >= 2 && closes.len() >= 1
    })
    .await;
    {
        let hs = origin.state.handshakes.lock().unwrap();
        let h = &hs[0];
        assert_eq!(h.path, "/ws", "源站收到的路径");
        assert!(h.upgrade_ok, "源站四项握手校验应通过：{h:?}");
        assert_eq!(h.upgrade, "websocket", "Upgrade 头原值");
        assert!(
            h.connection
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade")),
            "Connection 应含 upgrade token；实际={:?}",
            h.connection
        );
        assert_eq!(h.key, WS_KEY, "Sec-WebSocket-Key 应原样转发");
        assert_eq!(h.version, "13", "Sec-WebSocket-Version 应为 13");
        let texts = origin.state.texts.lock().unwrap();
        assert_eq!(
            &texts[..],
            &[msg1.to_string(), msg2.to_string()],
            "源站收到的文本帧应与发送逐帧一致"
        );
        let closes = origin.state.closes.lock().unwrap();
        assert_eq!(closes[0], Some(1000), "源站收到的 close 码应为 1000");
    }
    assert_eq!(
        origin.state.requests.load(Ordering::SeqCst),
        1,
        "整个升级只应到达源站 1 个请求"
    );
}

/// ② `/ws-reject`：源站 403 → 代理原样回 403/正文，无升级头、无 Accept。
#[tokio::test]
async fn ws_reject_403_passthrough_without_upgrade() {
    let _ = local_ca();
    let origin = spawn_ws_origin().await;
    let p = start_proxy().await;
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        connect_tunnel_to(p.handle.port(), "localhost", origin.port),
    )
    .await
    .expect("CONNECT 超时");
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;
    let mut buf: Vec<u8> = Vec::new();

    tls.write_all(ws_handshake_request(origin.port, "/ws-reject", Some(WS_KEY)).as_bytes())
        .await
        .expect("写 Upgrade 请求失败");
    let head = read_head_to(&mut tls, &mut buf, "/ws-reject").await;
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "源站拒绝升级时应原样回 403；实际头={head:?}"
    );
    assert!(
        header_value(&head, "sec-websocket-accept").is_none(),
        "403 不应带 Sec-WebSocket-Accept；头={head:?}"
    );
    assert!(
        header_value(&head, "upgrade").is_none(),
        "403 不应带 Upgrade 头（hop-by-hop 应被去掉）；头={head:?}"
    );
    let cl: usize = header_value(&head, "content-length")
        .unwrap_or_else(|| panic!("403 应带 Content-Length；头={head:?}"))
        .parse()
        .expect("Content-Length 非法");
    assert_eq!(cl, 6, "403 正文应为 6 字节 'reject'");
    let body = tokio::time::timeout(Duration::from_secs(10), read_exact_io(&mut tls, &mut buf, cl))
        .await
        .expect("读 403 正文超时")
        .expect("连接在 403 正文完成前关闭");
    assert_eq!(body, b"reject", "403 正文应原样透传");

    wait_until("reject handshake", || {
        origin.state.handshakes.lock().unwrap().len() >= 1
    })
    .await;
    {
        let hs = origin.state.handshakes.lock().unwrap();
        let h = &hs[0];
        assert_eq!(h.path, "/ws-reject", "源站收到的路径");
        assert!(h.upgrade_ok, "拒绝升级的握手本身应是合法 Upgrade 请求：{h:?}");
    }
}

/// ③ 反向样本：`Upgrade`/`Connection` 带齐但缺 `Sec-WebSocket-Key` → 源站校验不过
/// 回 400，代理不伪造升级头、不产生 101。
#[tokio::test]
async fn ws_missing_key_is_rejected_by_origin_not_upgraded() {
    let _ = local_ca();
    let origin = spawn_ws_origin().await;
    let p = start_proxy().await;
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        connect_tunnel_to(p.handle.port(), "localhost", origin.port),
    )
    .await
    .expect("CONNECT 超时");
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;
    let mut buf: Vec<u8> = Vec::new();

    tls.write_all(ws_handshake_request(origin.port, "/ws", None).as_bytes())
        .await
        .expect("写 Upgrade 请求失败");
    let head = read_head_to(&mut tls, &mut buf, "/ws (missing key)").await;
    assert!(
        head.starts_with("HTTP/1.1 400"),
        "缺 Sec-WebSocket-Key 时源站应回 400、代理原样透传；实际头={head:?}"
    );
    assert!(
        !head.starts_with("HTTP/1.1 101"),
        "缺 key 不得被升级成 101；头={head:?}"
    );
    assert!(
        header_value(&head, "sec-websocket-accept").is_none(),
        "不得伪造 Sec-WebSocket-Accept；头={head:?}"
    );
    assert!(
        header_value(&head, "upgrade").is_none(),
        "400 响应不得带 Upgrade 头；头={head:?}"
    );
    let cl: usize = header_value(&head, "content-length")
        .unwrap_or_else(|| panic!("400 应带 Content-Length；头={head:?}"))
        .parse()
        .expect("Content-Length 非法");
    let body = tokio::time::timeout(Duration::from_secs(10), read_exact_io(&mut tls, &mut buf, cl))
        .await
        .expect("读 400 正文超时")
        .expect("连接在 400 正文完成前关闭");
    assert_eq!(body, b"bad ws handshake", "400 正文应原样透传");

    wait_until("bad handshake", || {
        origin.state.handshakes.lock().unwrap().len() >= 1
    })
    .await;
    {
        let hs = origin.state.handshakes.lock().unwrap();
        let h = &hs[0];
        assert_eq!(h.path, "/ws");
        assert!(!h.upgrade_ok, "缺 key 时源站校验必须判失败：{h:?}");
        assert!(!h.has_key(), "源站不应看到 Sec-WebSocket-Key");
    }
}

impl WsHandshake {
    fn has_key(&self) -> bool {
        !self.key.is_empty()
    }
}
