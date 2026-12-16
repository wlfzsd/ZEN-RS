//! S4 P1③ WebSocket 握手保真产品测（2026-12-16，用户令 m03973「没有死参数，极尽可能使用原请求细节」）。
//!
//! 目标：h1 入站 WebSocket 升级握手发往源站时尽量原样保留客户端原始字节——
//! - `Host` 原值（显式端口/大小写/尾点）、头序/大小写/OWS/重复行逐字节保留；
//! - `Connection`/`Upgrade` 原位原值、`Sec-WebSocket-*` 原值、Cookie/UA 不动；
//! - 只做协议必需的最小改写：请求行转 origin-form（path/query 原字节保留；目标一致时
//!   请求行原字节不动）、去掉给代理的 `Proxy-Authorization`/`Proxy-Connection`/`Proxy-Authenticate`。
//!
//! 用例：
//! 1) `ws_mitm_raw_handshake_bytes_preserved`：MITM h1（CONNECT + TLS 解密，origin-form 入站）。
//!    源站记录的握手字节必须与客户端原始字节逐字节一致（仅少三行 `Proxy-*`）；101 后帧回显仍通。
//! 2) `ws_plain_absolute_form_only_request_line_rewritten`：明文 `ws://`（absolute-form 入站）。
//!    源站收到的握手字节除请求行由 absolute-form 转 origin-form 外逐字节一致；
//!    原始目标 `/a/../ws?raw=../x%2Fy` 的字节原样保留（不归一化点段/百分号编码）。
//!
//! 边界（未覆盖，如实）：h2 入站 WebSocket（RFC 8441）不经过本路径（`mitm.rs` 既有边界）；
//! 过滤改头对 WS 的生效属 `server.rs` 调用侧（本轮写范围外）；HTTP/1.0/带请求体等不可重放
//! 形态走重建回退，本文件不单独断言其字节（既有 `ws_upgrade_product_test` 3 例覆盖主路径）。

use std::io::Write as _;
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

// ===========================================================================
// 代理与 CA（与 ws_upgrade_product_test.rs 同写法；本文件自带 helper，不改既有测试）
// ===========================================================================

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

/// 起代理：`Timeouts::default()`（`alpn_preflight=None`，ALPN 预检关闭 → MITM 内层 h1）。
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
/// 把测试 CA 写入临时文件并设 `SSL_CERT_FILE`，让代理出站 `tls_connect` 信任这张自签 CA。
fn local_ca() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static CA: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    CA.get_or_init(|| {
        let ca_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("生成 CA 私钥失败");
        let mut ca_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA 参数失败");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "zen-net WS handshake fidelity CA");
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
// 源站：记录收到的原始握手字节（含请求行与结尾 CRLFCRLF），合法 WS 握手回 101 并回显帧
// ===========================================================================

#[derive(Default)]
struct OriginState {
    /// 每个到达源站的握手请求头原始字节（原样，含 CRLFCRLF）。
    handshakes: Mutex<Vec<Vec<u8>>>,
}

struct Origin {
    port: u16,
    state: Arc<OriginState>,
    _task: tokio::task::JoinHandle<()>,
}

/// `tls=true`：TLS 源站（证书 SAN=localhost，ALPN=http/1.1，供 MITM 出站连接）；
/// `tls=false`：明文源站（供明文 ws:// 入站直连）。
async fn spawn_origin(tls: bool) -> Origin {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("绑定源站失败");
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(OriginState::default());
    let state_task = state.clone();
    let acceptor = if tls {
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
        Some(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
    } else {
        None
    };
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let state = state_task.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                match acceptor {
                    Some(acceptor) => {
                        if let Ok(tls_stream) = acceptor.accept(tcp).await {
                            serve_origin(tls_stream, state).await;
                        }
                    }
                    None => serve_origin(tcp, state).await,
                }
            });
        }
    });
    Origin {
        port,
        state,
        _task: task,
    }
}

async fn serve_origin<S: AsyncRead + AsyncWrite + Unpin>(mut io: S, state: Arc<OriginState>) {
    let mut buf: Vec<u8> = Vec::new();
    let Some(head) = read_head_raw(&mut io, &mut buf).await else {
        return;
    };
    state.handshakes.lock().unwrap().push(head.clone());
    let head_text = String::from_utf8_lossy(&head);
    let mut lines = head_text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let _path = req_line.split_whitespace().nth(1).unwrap_or("");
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
    let handshake_ok = upgrade.eq_ignore_ascii_case("websocket")
        && connection_has_upgrade
        && !key.is_empty()
        && version == "13";
    if !handshake_ok {
        let body = b"bad ws handshake";
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = io.write_all(resp.as_bytes()).await;
        let _ = io.write_all(body).await;
        let _ = io.flush().await;
        return;
    }

    let accept = ws_accept(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if io.write_all(resp.as_bytes()).await.is_err() {
        return;
    }
    let _ = io.flush().await;

    // 升级后：文本帧原样回显（不带掩码）、ping 回 pong、close 原码回显后收尾。
    loop {
        let Some(frame) = read_ws_frame(&mut io, &mut buf).await else {
            break;
        };
        match frame.opcode {
            0x1 => {
                if io.write_all(&ws_frame(0x1, &frame.payload, None)).await.is_err() {
                    break;
                }
                let _ = io.flush().await;
            }
            0x8 => {
                let _ = io.write_all(&ws_frame(0x8, &frame.payload, None)).await;
                let _ = io.flush().await;
                return;
            }
            0x9 => {
                let _ = io.write_all(&ws_frame(0xA, &frame.payload, None)).await;
                let _ = io.flush().await;
            }
            _ => {}
        }
    }
}

// ===========================================================================
// 帧编解码与原始头读取（只覆盖本测试用到的文本/close/ping）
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

fn client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    ws_frame(opcode, payload, Some([0x37, 0xfa, 0x21, 0x3d]))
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

/// 读一个 HTTP 头块（到 `\r\n\r\n`，含结尾空行），原始字节返回，剩余字节留在 `buf`。
async fn read_head_raw<S: AsyncRead + Unpin>(io: &mut S, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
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

async fn read_head_to<S: AsyncRead + Unpin>(
    io: &mut S,
    buf: &mut Vec<u8>,
    what: &str,
) -> String {
    match tokio::time::timeout(Duration::from_secs(10), read_head_raw(io, buf)).await {
        Ok(Some(head)) => String::from_utf8_lossy(&head).into_owned(),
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
// 客户端 helper：CONNECT 建隧道 + TLS（MITM），或直接明文连代理
// ===========================================================================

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
    assert!(text.starts_with("HTTP/1.1 200"), "CONNECT 未返回 200: {text}");
    tcp
}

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

// ===========================================================================
// 原始握手构造与断言 helper
// ===========================================================================

/// 握手请求头（故意混合大小写/重复行/交错/空值/非规范 OWS/Proxy-* 三头）。
/// `port` 为源站端口（Host 显式带端口且大小写混合，验证 Host 原值转发）。
fn handshake_headers(port: u16, key: &str) -> Vec<String> {
    vec![
        format!("Host: LocalHost:{port}"),
        "X-Mixed-Case: AbC".to_string(),
        "Connection: keep-alive, Upgrade".to_string(),
        "Upgrade: websocket".to_string(),
        format!("Sec-WebSocket-Key: {key}"),
        "Sec-WebSocket-Version: 13".to_string(),
        "X-Dup: one".to_string(),
        "X-Interleave: alpha".to_string(),
        "User-Agent: RawWs/1.0".to_string(),
        "X-Interleave: beta".to_string(),
        "Proxy-Authorization: Basic dXNlcjpwYXNz".to_string(),
        "Proxy-Connection: keep-alive".to_string(),
        "Proxy-Authenticate: Basic realm=\"zen\"".to_string(),
        "Cookie: sid=abc123; theme=dark".to_string(),
        "X-Dup: two".to_string(),
        "X-Empty:".to_string(),
        "X-Padded:   padded value   ".to_string(),
    ]
}

fn is_proxy_header(line: &str) -> bool {
    let name = line
        .split_once(':')
        .map(|(n, _)| n.trim().to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        name.as_str(),
        "proxy-authorization" | "proxy-connection" | "proxy-authenticate"
    )
}

fn build_raw_head(request_line: &str, headers: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(request_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for line in headers {
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn expected_without_proxy(request_line: &str, headers: &[String]) -> Vec<u8> {
    let kept: Vec<String> = headers
        .iter()
        .filter(|line| !is_proxy_header(line))
        .cloned()
        .collect();
    build_raw_head(request_line, &kept)
}

/// 按头名（大小写不敏感）取响应头值。
fn response_header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        if n.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

/// 断言 101 响应带 Upgrade/Connection/Accept，且无 Content-Length / Transfer-Encoding。
fn assert_101(head: &str, key: &str) {
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols"),
        "应回 101 Switching Protocols；实际头={head:?}"
    );
    let upgrade = response_header(head, "upgrade").unwrap_or_default();
    assert!(
        upgrade.eq_ignore_ascii_case("websocket"),
        "101 应保留 Upgrade: websocket；实际={upgrade:?}；头={head:?}"
    );
    let connection = response_header(head, "connection").unwrap_or_default();
    assert!(
        connection
            .split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade")),
        "101 应保留 Connection: Upgrade；实际={connection:?}；头={head:?}"
    );
    assert_eq!(
        response_header(head, "sec-websocket-accept"),
        Some(ws_accept(key).as_str()),
        "Sec-WebSocket-Accept 应与源站一致；头={head:?}"
    );
    assert!(
        response_header(head, "content-length").is_none(),
        "101 不应带 Content-Length；头={head:?}"
    );
    assert!(
        response_header(head, "transfer-encoding").is_none(),
        "101 不应带 Transfer-Encoding；头={head:?}"
    );
}

// ===========================================================================
// 用例
// ===========================================================================

/// ① MITM h1（CONNECT + TLS）：origin-form 握手原字节重放，仅去掉三行 `Proxy-*`。
#[tokio::test]
async fn ws_mitm_raw_handshake_bytes_preserved() {
    let _ = local_ca();
    let origin = spawn_origin(true).await;
    let p = start_proxy().await;
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        connect_tunnel_to(p.handle.port(), "localhost", origin.port),
    )
    .await
    .expect("CONNECT 超时");
    let mut tls = tls_handshake_to(tcp, p.ca_der.clone(), "localhost", &[b"http/1.1"]).await;
    let mut buf: Vec<u8> = Vec::new();

    // 目标带 `..` 与 `%2F`：MITM 入站已是 origin-form，请求行应逐字节保留。
    let request_line = "GET /ws?case=Keep%2Fraw&x=../a HTTP/1.1";
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let headers = handshake_headers(origin.port, key);
    let client_raw = build_raw_head(request_line, &headers);
    let expected = expected_without_proxy(request_line, &headers);

    tls.write_all(&client_raw)
        .await
        .expect("写 Upgrade 握手失败");
    let head = read_head_to(&mut tls, &mut buf, "MITM /ws").await;
    assert_101(&head, key);

    // 升级后双向透传仍工作（验证 raw 头替换与 hyper upgrade 组合无副作用）。
    tls.write_all(&client_frame(0x1, b"hello-raw"))
        .await
        .expect("写文本帧失败");
    let echo = read_ws_frame_to(&mut tls, &mut buf, "echo").await;
    assert_eq!(echo.opcode, 0x1, "回显帧应为文本帧");
    assert_eq!(echo.payload, b"hello-raw", "回显内容应原样一致");

    wait_until("origin handshake", || {
        origin.state.handshakes.lock().unwrap().len() >= 1
    })
    .await;
    let got = origin.state.handshakes.lock().unwrap()[0].clone();
    assert_eq!(
        got,
        expected,
        "源站收到的握手字节必须与客户端原始字节逐字节一致（仅少三行 Proxy-*）；\n实际={:?}\n期望={:?}",
        String::from_utf8_lossy(&got),
        String::from_utf8_lossy(&expected)
    );
    // 逐项锚点（失败时定位更直接）。
    let got_text = String::from_utf8_lossy(&got).into_owned();
    assert!(
        got_text.starts_with("GET /ws?case=Keep%2Fraw&x=../a HTTP/1.1\r\n"),
        "请求行应逐字节保留；实际={got_text:?}"
    );
    assert!(
        got_text.contains(&format!("\r\nHost: LocalHost:{}\r\n", origin.port)),
        "Host 原值（混合大小写+显式端口）应在原位保留；实际={got_text:?}"
    );
    assert!(
        got_text.contains("\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n"),
        "Connection/Upgrade 应原位原值保留（不改写、不挪末尾）；实际={got_text:?}"
    );
    assert!(
        got_text.contains("\r\nX-Dup: one\r\nX-Interleave: alpha\r\nUser-Agent: RawWs/1.0\r\nX-Interleave: beta\r\n"),
        "重复头交错顺序应保留；实际={got_text:?}"
    );
    assert!(
        got_text.contains("\r\nX-Dup: two\r\nX-Empty:\r\nX-Padded:   padded value   \r\n\r\n"),
        "重复行尾/空值/非规范 OWS 应逐字节保留；实际={got_text:?}"
    );
    assert!(
        !got_text.to_ascii_lowercase().contains("proxy-"),
        "Proxy-* 三头不得转发给源站；实际={got_text:?}"
    );
    assert_eq!(
        origin.state.handshakes.lock().unwrap().len(),
        1,
        "整个升级只应到达源站 1 个握手"
    );
}

/// ② 明文 ws://（absolute-form 入站）：只重写请求行目标为 origin-form，其余字节与头序全保留。
#[tokio::test]
async fn ws_plain_absolute_form_only_request_line_rewritten() {
    let origin = spawn_origin(false).await;
    let p = start_proxy().await;
    let mut client = TcpStream::connect(("127.0.0.1", p.handle.port()))
        .await
        .expect("连接代理失败");
    let mut buf: Vec<u8> = Vec::new();

    // 明文代理入站：absolute-form，目标 path 带 `..`、query 带 `%2F`；Host 头原值故意大小写混合。
    let client_line = format!(
        "GET http://LocalHost:{}/a/../ws?raw=../x%2Fy HTTP/1.1",
        origin.port
    );
    let expected_line = "GET /a/../ws?raw=../x%2Fy HTTP/1.1";
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let headers = handshake_headers(origin.port, key);
    let client_raw = build_raw_head(&client_line, &headers);
    let expected = expected_without_proxy(expected_line, &headers);

    client
        .write_all(&client_raw)
        .await
        .expect("写 Upgrade 握手失败");
    let head = read_head_to(&mut client, &mut buf, "plain ws").await;
    assert_101(&head, key);

    client
        .write_all(&client_frame(0x1, b"hello-plain"))
        .await
        .expect("写文本帧失败");
    let echo = read_ws_frame_to(&mut client, &mut buf, "echo").await;
    assert_eq!(echo.opcode, 0x1, "回显帧应为文本帧");
    assert_eq!(echo.payload, b"hello-plain", "回显内容应原样一致");

    wait_until("origin handshake", || {
        origin.state.handshakes.lock().unwrap().len() >= 1
    })
    .await;
    let got = origin.state.handshakes.lock().unwrap()[0].clone();
    assert_eq!(
        got,
        expected,
        "明文入站只允许请求行目标转 origin-form + 去 Proxy-*；其余字节必须一致；\n实际={:?}\n期望={:?}",
        String::from_utf8_lossy(&got),
        String::from_utf8_lossy(&expected)
    );
    let got_text = String::from_utf8_lossy(&got).into_owned();
    assert!(
        got_text.starts_with("GET /a/../ws?raw=../x%2Fy HTTP/1.1\r\n"),
        "origin-form 目标必须保留原始 path/query 字节（不归一化 `..`/`%2F`）；实际={got_text:?}"
    );
    assert!(
        got_text.contains(&format!("\r\nHost: LocalHost:{}\r\n", origin.port)),
        "Host 原值应保留（不按 URL 归一化成小写/省端口）；实际={got_text:?}"
    );
    assert!(
        !got_text.to_ascii_lowercase().contains("proxy-"),
        "Proxy-* 三头不得转发给源站；实际={got_text:?}"
    );
    assert_eq!(
        origin.state.handshakes.lock().unwrap().len(),
        1,
        "整个升级只应到达源站 1 个握手"
    );
}
