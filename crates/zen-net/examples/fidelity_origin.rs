//! 独立互通验证用的本地 TLS1.3 HTTP/1.1 源站（zen-net example，仅监听 127.0.0.1）。
//!
//! 每次启动在内存里生成一张临时 CA + `localhost` / `127.0.0.1` 叶证书，并把 CA 证书 PEM
//! 写到 `--ca-out` 指定文件（供待测代理进程用 `SSL_CERT_FILE` 信任）。CA 私钥只在内存，
//! 不落盘、不安装进系统信任库。
//!
//! 模式（`--mode`）：
//! * `normal`         ring 默认 provider（默认组，含 X25519）；完整握手；发 2 张 TLS1.3 ticket。
//! * `hrr`            仅保留 P-384（`SECP384R1`）作为密钥交换组：只发 X25519 / ML-KEM key_share
//!                    的客户端必然收到 HelloRetryRequest；其余套件/默认组不变。
//! * `keyupdate`      ring 默认组；握手完成后服务端主动发 `KeyUpdate(update_requested)`。
//! * `hrr-keyupdate`  `hrr` 的组限制 + `keyupdate` 的 KeyUpdate 行为。
//!
//! 用法：
//!   fidelity_origin.exe --port <u16> --ca-out <pem路径> --mode <normal|hrr|hrr-keyupdate|keyupdate> [--updates <u32>]
//!
//! `--updates` 默认 2，仅对含 keyupdate 的模式生效：
//! * 第一次 `refresh_traffic_keys()` 在 TLS 握手完成后立即执行（含 keyupdate 的模式总会发）；
//! * `--updates >= 2` 时，读完 HTTP/1.1 请求头（此时对端对第一条的 KeyUpdate 应答已到达并被
//!   rustls 处理）再执行第二次；`updates=` 打印实际执行的次数（1 或 2）。
//!
//! 输出（stdout）：
//!   listening 127.0.0.1:<实际端口>
//!   conn=<n> kind=<HandshakeKind Debug> version=<ProtocolVersion Debug> alpn=<...> mode=<mode> path=<请求行目标> updates=<n> resp=OK
//!   conn=<n> error=<err>          （单连接失败，不影响其它连接与服务循环）

use std::error::Error as StdError;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::crypto::CryptoProvider;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

type BoxError = Box<dyn StdError + Send + Sync>;

/// HTTP/1.1 请求头读取上限（超出且未见 CRLFCRLF 即判错）。
const MAX_REQUEST_HEAD: usize = 64 * 1024;
/// 握手与读取请求头的超时。
const IO_TIMEOUT: Duration = Duration::from_secs(20);
/// 固定响应（`Connection: close`，写完后关连接）。
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";

const USAGE: &str = "usage: fidelity_origin.exe --port <u16> --ca-out <pem-path> --mode <normal|hrr|hrr-keyupdate|keyupdate> [--updates <u32>]";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Normal,
    Hrr,
    KeyUpdate,
    HrrKeyUpdate,
}

impl Mode {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "normal" => Some(Self::Normal),
            "hrr" => Some(Self::Hrr),
            "keyupdate" => Some(Self::KeyUpdate),
            "hrr-keyupdate" => Some(Self::HrrKeyUpdate),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Hrr => "hrr",
            Self::KeyUpdate => "keyupdate",
            Self::HrrKeyUpdate => "hrr-keyupdate",
        }
    }

    /// hrr / hrr-keyupdate：只保留 P-384 密钥交换组。
    fn hrr(self) -> bool {
        matches!(self, Self::Hrr | Self::HrrKeyUpdate)
    }

    /// keyupdate / hrr-keyupdate：握手后由服务端主动发 KeyUpdate(update_requested)。
    fn keyupdate(self) -> bool {
        matches!(self, Self::KeyUpdate | Self::HrrKeyUpdate)
    }
}

struct Args {
    port: u16,
    ca_out: PathBuf,
    mode: Mode,
    updates: u32,
}

fn take_value(
    it: &mut impl Iterator<Item = String>,
    flag: &str,
    inline: Option<String>,
) -> Result<String, String> {
    match inline {
        Some(v) => Ok(v),
        None => it.next().ok_or_else(|| format!("missing value for {flag}")),
    }
}

fn parse_args() -> Result<Args, String> {
    let mut port: u16 = 0;
    let mut ca_out: Option<PathBuf> = None;
    let mut mode: Option<Mode> = None;
    let mut updates: u32 = 2;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg, None),
        };
        match flag.as_str() {
            "--port" => {
                let raw = take_value(&mut it, "--port", inline)?;
                port = raw
                    .parse()
                    .map_err(|_| format!("invalid --port {raw:?} (want u16)"))?;
            }
            "--ca-out" => {
                let raw = take_value(&mut it, "--ca-out", inline)?;
                if raw.is_empty() {
                    return Err("--ca-out must not be empty".to_string());
                }
                ca_out = Some(PathBuf::from(raw));
            }
            "--mode" => {
                let raw = take_value(&mut it, "--mode", inline)?;
                mode = Some(Mode::parse(&raw).ok_or_else(|| {
                    format!("invalid --mode {raw:?} (want normal|hrr|hrr-keyupdate|keyupdate)")
                })?);
            }
            "--updates" => {
                let raw = take_value(&mut it, "--updates", inline)?;
                updates = raw
                    .parse()
                    .map_err(|_| format!("invalid --updates {raw:?} (want u32)"))?;
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let ca_out = ca_out.ok_or_else(|| "missing required --ca-out <pem-path>".to_string())?;
    Ok(Args {
        port,
        ca_out,
        mode: mode.unwrap_or(Mode::Normal),
        updates,
    })
}

/// 生成内存 CA 与 `localhost` / `127.0.0.1` 叶证书。
///
/// API 用法对齐仓库既有实现 `crates/zen-net/src/cert/ca.rs:452-475`（CA：`KeyPair::generate_for`
/// + `CertificateParams::new` + `self_signed`）与 `ca.rs:344-380`（叶：`signed_by` +
/// `use_authority_key_identifier_extension`），Issuer 走 `Issuer::from_ca_cert_pem`（`ca.rs:249`）。
fn build_certs() -> Result<(String, Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), BoxError> {
    let now = OffsetDateTime::now_utc();

    // ---- 临时 CA（私钥只留在内存里，随 Issuer 存活到进程结束）----
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "zen fidelity origin ephemeral CA");
    ca_params
        .distinguished_name
        .push(DnType::OrganizationName, "zen-fidelity-origin");
    // pathlen=0：只允许直接签叶证书，不能再签下级 CA。
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params.not_before = now - time::Duration::minutes(5);
    ca_params.not_after = now + time::Duration::days(1);
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_pem = ca_cert.pem();

    // 与 cert/ca.rs:249 相同：从 CA PEM + 私钥重建 Issuer（rcgen 的 pem + x509-parser 特性已开）。
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key)?;

    // ---- 叶证书：SAN = localhost (DNS) + 127.0.0.1 (IP)，EKU = serverAuth ----
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut leaf_params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    leaf_params.distinguished_name = DistinguishedName::new();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    leaf_params
        .distinguished_name
        .push(DnType::OrganizationName, "zen-fidelity-origin");
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.not_before = now - time::Duration::minutes(5);
    leaf_params.not_after = now + time::Duration::days(1);
    // 叶证书带 AKI 指向 CA（同 ca.rs:366）。
    leaf_params.use_authority_key_identifier_extension = true;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

    let certs = vec![leaf_cert.der().clone()];
    // rcgen 的 KeyPair::serialize_der 输出 PKCS#8；rustls ring 后端按 DER 选择签名算法。
    let key_der = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
    Ok((ca_pem, certs, PrivateKeyDer::Pkcs8(key_der)))
}

#[allow(deprecated)] // ring::default_provider 自 rustls 0.23.48 起标弃用；本仓库既定用 ring 后端（见 src/tls.rs:15-22）
fn build_server_config(
    mode: Mode,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, BoxError> {
    let mut provider: CryptoProvider = rustls::crypto::ring::default_provider();
    if mode.hrr() {
        // 只保留 P-384：只发 X25519 / ML-KEM key_share 的客户端必然收到 HelloRetryRequest；
        // 套件、签名算法、ticket 等其余默认配置不变。
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP384R1];
    }
    let builder = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut config = builder.with_no_client_auth().with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // 每次启动新建 ticketer（全进程共用这一份）：同一次运行内的后续连接可凭票恢复。
    config.ticketer = rustls::crypto::ring::Ticketer::new()?;
    config.send_tls13_tickets = 2;
    Ok(config)
}

#[tokio::main]
async fn run(args: Args) -> Result<(), BoxError> {
    let (ca_pem, certs, key) = build_certs()?;
    let config = build_server_config(args.mode, certs, key)?;

    if let Some(parent) = args.ca_out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("create parent dir for {}: {e}", args.ca_out.display())
            })?;
        }
    }
    fs::write(&args.ca_out, ca_pem.as_bytes())
        .map_err(|e| format!("write CA PEM {}: {e}", args.ca_out.display()))?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, args.port))
        .await
        .map_err(|e| format!("bind 127.0.0.1:{}: {e}", args.port))?;
    let bound_port = listener.local_addr()?.port();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    println!("listening 127.0.0.1:{bound_port}");

    let next_conn = AtomicU64::new(1);
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let conn = next_conn.fetch_add(1, Ordering::Relaxed);
                let acceptor = acceptor.clone();
                let mode = args.mode;
                let updates = args.updates;
                tokio::spawn(async move {
                    if let Err(err) = serve_conn(stream, acceptor, mode, updates, conn).await {
                        println!("conn={conn} error={err}");
                    }
                });
            }
            Err(err) => {
                // 单次 accept 失败（例如对端在完成前复位）不退出服务；稍等避免错误风暴空转。
                println!("accept error={err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn serve_conn(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    mode: Mode,
    updates: u32,
    conn: u64,
) -> Result<(), BoxError> {
    let _ = stream.set_nodelay(true);

    // 1) TLS 握手（TLS1.3 only；hrr 模式下仅 P-384 组会触发 HelloRetryRequest）。
    let mut tls: TlsStream<TcpStream> = tokio::time::timeout(IO_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out after 20s"))??;

    // 2) keyupdate 模式：accept 后立刻发第一条 KeyUpdate(update_requested) 并 flush。
    let mut sent_updates: u32 = 0;
    if mode.keyupdate() {
        send_key_update(&mut tls).await?;
        sent_updates += 1;
    }

    // 3) 读 HTTP/1.1 请求头直到 CRLFCRLF（上限 64 KiB，超时 20s）。
    //    期间 tokio-rustls 会顺带处理对端对 KeyUpdate 的应答（更新接收密钥并排队回执）。
    let head = tokio::time::timeout(IO_TIMEOUT, read_request_head(&mut tls))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request read timed out after 20s"))??;

    // 4) --updates >= 2：对端回第一条的应答已随请求到达并被 rustls 处理，此刻再发第二条；
    //    不在对端回应第一条之前连发第二次。
    if mode.keyupdate() && updates >= 2 {
        send_key_update(&mut tls).await?;
        sent_updates += 1;
    }

    let path = request_target(&head).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP/1.1 request line")
    })?;

    // 握手结果快照：handshake_kind()/protocol_version() 返回 Option，按 Debug 原样打印。
    let (kind, version, alpn) = {
        let session = tls.get_ref().1;
        let alpn = session
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_else(|| "none".to_string());
        (
            format!("{:?}", session.handshake_kind()),
            format!("{:?}", session.protocol_version()),
            alpn,
        )
    };

    // 5) 固定 200 OK + OK，flush 后打印成功行，最后 shutdown（发 close_notify）。
    tls.write_all(RESPONSE).await?;
    tls.flush().await?;
    println!(
        "conn={conn} kind={kind} version={version} alpn={alpn} mode={} path={path} updates={sent_updates} resp=OK",
        mode.as_str()
    );
    tls.shutdown().await?;
    Ok(())
}

/// 调一次 `refresh_traffic_keys()`（排队 KeyUpdate update_requested 并更新发送密钥）再 flush。
async fn send_key_update(tls: &mut TlsStream<TcpStream>) -> Result<(), BoxError> {
    tls.get_mut().1.refresh_traffic_keys()?;
    tls.flush().await?;
    Ok(())
}

/// 读取直到出现 CRLFCRLF（含），返回请求头字节；超过 64 KiB 仍未结束即报错。
async fn read_request_head(tls: &mut TlsStream<TcpStream>) -> io::Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = find_head_end(&buf) {
            if end > MAX_REQUEST_HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("request head ({end} bytes) exceeds {MAX_REQUEST_HEAD} bytes"),
                ));
            }
            buf.truncate(end);
            return Ok(buf);
        }
        if buf.len() >= MAX_REQUEST_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("request head exceeds {MAX_REQUEST_HEAD} bytes without CRLFCRLF"),
            ));
        }
        let n = tls.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("eof before end of request head ({} bytes read)", buf.len()),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// 取请求行里的请求目标（request-target，第二段）；非 UTF-8 字节按 lossy 替换。
fn request_target(head: &[u8]) -> Option<String> {
    let line_end = head.windows(2).position(|w| w == b"\r\n")?;
    let line = String::from_utf8_lossy(&head[..line_end]);
    let mut parts = line.split(' ');
    let _method = parts.next()?;
    let target = parts.next()?;
    let _version = parts.next()?;
    if target.is_empty() {
        return None;
    }
    Some(target.to_string())
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("fidelity_origin: {err}\n{USAGE}");
            std::process::exit(2);
        }
    };
    if let Err(err) = run(args) {
        eprintln!("fidelity_origin: fatal: {err}");
        std::process::exit(1);
    }
}
