//! 自签 CA + 按域名签发叶证书 + 内存 LRU + rustls SNI 动态证书解析。
//!
//! 语义对照 Go 侧 `internal/certgen/get.go` 与 `internal/certstore/diskcertstore.go`：
//! - CA：CN=`Zen Personal CA`、O=`Irbis`、有效期 32 年、`KeyUsage=CertSign`、
//!   `BasicConstraints CA:TRUE pathlen:0`（`diskcertstore.go:180-196`）；
//! - 叶证书：TTL 24h、`KeyUsage=DigitalSignature`、`ExtKeyUsage=ServerAuth`、
//!   SAN=host（IP 字面量走 `IPAddress`，与 Go `get.go:56-60` 一致）；
//! - 缓存：容量 128（Go 侧 `cacheMaxSize=5800`，这里按 lead 要求取 128，足够覆盖
//!   单次浏览会话的域名数；命中计数暴露给测试断言）；过期前 5 分钟即视为过期
//!   （Go `get.go:85` 的 5 分钟余量），避免握手途中证书过期。

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use time::OffsetDateTime;

use zen_core::error::{ErrorKind, Result, ZenError};

/// CA 证书文件名（与 Go `diskcertstore.go:28` 一致）。
pub const CA_CERT_FILENAME: &str = "rootCA.pem";
/// CA 私钥文件名（与 Go `diskcertstore.go:30` 一致）。
pub const CA_KEY_FILENAME: &str = "rootCA-key.pem";
/// CA 证书 CN（与 Go `diskcertstore.go:32` 一致；安装/卸载/读回都按它匹配）。
pub const CA_COMMON_NAME: &str = "Zen Personal CA";
/// CA 证书 Organization（与 Go `internal/constants` 的 `OrgName` 一致）。
pub const CA_ORGANIZATION: &str = "Irbis";
/// CA 有效期（Go `diskcertstore.go:188`：32 年）。
pub const CA_VALIDITY_DAYS: i64 = 32 * 365;
/// 叶证书 TTL（Go `get.go:18`：24 小时）。
pub const LEAF_TTL_SECS: u64 = 24 * 60 * 60;
/// 叶证书缓存提前过期余量（Go `get.go:85`：5 分钟）。
pub const LEAF_RENEW_BEFORE_SECS: u64 = 5 * 60;
/// 叶证书缓存容量（lead 要求 128）。
pub const LEAF_CACHE_CAPACITY: usize = 128;
/// 主机名最大长度（DNS 规范 253 字节），超长直接拒绝，防伪造 SAN。
const MAX_HOST_LEN: usize = 253;

/// 叶证书缓存统计（测试与诊断用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// 命中次数（同一 host 再次请求）。
    pub hits: u64,
    /// 未命中次数（实际签发次数）。
    pub misses: u64,
    /// 当前缓存条目数。
    pub entries: usize,
}

struct CacheEntry {
    key: Arc<CertifiedKey>,
    /// 单调时钟过期时刻（`Instant` 不受系统时钟回拨影响）。
    expires_at: Instant,
}

struct LeafCache {
    map: HashMap<String, CacheEntry>,
    /// 最近使用顺序：`front` 为最新，`back` 为最久未用（LRU 淘汰端）。
    order: VecDeque<String>,
    capacity: usize,
    hits: u64,
    misses: u64,
}

impl LeafCache {
    fn new(capacity: usize) -> Self {
        Self {
            map: HashMap::with_capacity(capacity),
            order: VecDeque::with_capacity(capacity),
            capacity,
            hits: 0,
            misses: 0,
        }
    }

    fn get(&mut self, host: &str) -> Option<Arc<CertifiedKey>> {
        let expired = match self.map.get(host) {
            None => {
                self.misses += 1;
                return None;
            }
            Some(entry) => entry.expires_at <= Instant::now(),
        };
        if expired {
            self.remove(host);
            self.misses += 1;
            return None;
        }
        self.touch(host);
        self.hits += 1;
        self.map.get(host).map(|entry| Arc::clone(&entry.key))
    }

    fn put(&mut self, host: String, key: Arc<CertifiedKey>, ttl: Duration) {
        let expires_at = Instant::now() + ttl;
        if let Some(entry) = self.map.get_mut(&host) {
            entry.key = key;
            entry.expires_at = expires_at;
            self.touch(&host);
            return;
        }
        while self.map.len() >= self.capacity {
            let Some(victim) = self.order.pop_back() else {
                break;
            };
            self.map.remove(&victim);
        }
        self.order.push_front(host.clone());
        self.map.insert(
            host,
            CacheEntry {
                key,
                expires_at,
            },
        );
    }

    fn remove(&mut self, host: &str) {
        self.map.remove(host);
        self.order.retain(|h| h != host);
    }

    fn touch(&mut self, host: &str) {
        self.order.retain(|h| h != host);
        self.order.push_front(host.to_string());
    }

    fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits,
            misses: self.misses,
            entries: self.map.len(),
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

struct CaInner {
    ca_pem: String,
    ca_der: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
    cache: Mutex<LeafCache>,
}

/// 证书权威（自签 CA + 叶证书签发 + 缓存）。
///
/// `Clone` 是廉价 Arc 克隆；所有克隆共享同一份 CA 与缓存，便于把同一个实例同时
/// 交给 `server_config()` 的 SNI 解析器与上层代理（`ProxyOptions.ca`）。
#[derive(Clone)]
pub struct CertAuthority {
    inner: Arc<CaInner>,
}

impl fmt::Debug for CertAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertAuthority")
            .field("cn", &CA_COMMON_NAME)
            .field("cache", &self.cache_stats())
            .finish()
    }
}

impl CertAuthority {
    /// 从目录加载 CA；文件不存在时生成并落盘（对应 Go `DiskCertStore.Init` 的
    /// “未安装则新建”语义）。
    ///
    /// 防呆：两个文件都存在但内容损坏时**报错而不重建**——重建会让已装进系统
    /// 信任库的旧 CA 立刻失效（浏览器全部报证书错误），必须由上层显式删除后重建。
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Io,
                format!("create CA dir {}", dir.display()),
                e,
            )
        })?;
        let cert_path = dir.join(CA_CERT_FILENAME);
        let key_path = dir.join(CA_KEY_FILENAME);

        // 复用/生成判定（2026-12-11 用户铁则：全机共享一张 CA）：两个文件都在＝**原样复用**，
        // 绝不因数据目录/配置目录变化重新生成；缺失才生成一次并落盘。
        let existing = cert_path.is_file() && key_path.is_file();
        let (ca_pem, key_pem) = if existing {
            let ca_pem = std::fs::read_to_string(&cert_path).map_err(|e| {
                ZenError::with_source(
                    ErrorKind::Io,
                    format!("read CA cert {}", cert_path.display()),
                    e,
                )
            })?;
            let key_pem = std::fs::read_to_string(&key_path).map_err(|e| {
                ZenError::with_source(
                    ErrorKind::Io,
                    format!("read CA key {}", key_path.display()),
                    e,
                )
            })?;
            (ca_pem, key_pem)
        } else {
            // 防御: 只有单个文件存在=上次创建中断（首次生成后紧接着安装，未安装就不存在
            // 信任库残留），重新生成是安全的 | 依据: internal/certstore/diskcertstore.go:207-228
            // 先写 key 再写 cert，崩溃窗口只可能留下半个 CA | 移除: 改为事务式写入
            // （tmp+rename）或引入独立安装状态标记后
            if cert_path.exists() || key_path.exists() {
                zen_core::zlog_warn!(
                    "cert: incomplete CA files under {}, regenerating",
                    dir.display()
                );
            }
            let (cert_pem, key_pem) = generate_ca()?;
            write_private(&key_path, key_pem.as_bytes())?;
            std::fs::write(&cert_path, cert_pem.as_bytes()).map_err(|e| {
                ZenError::with_source(
                    ErrorKind::Io,
                    format!("write CA cert {}", cert_path.display()),
                    e,
                )
            })?;
            (cert_pem, key_pem)
        };

        let ca_der = pem_to_der(&ca_pem)?;
        let key_pair = KeyPair::from_pem(&key_pem).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Tls,
                format!(
                    "CA private key {} is not a valid PKCS#8 PEM (delete the CA dir to regenerate)",
                    key_path.display()
                ),
                e,
            )
        })?;
        let issuer = Issuer::from_ca_cert_pem(&ca_pem, key_pair).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Tls,
                format!("CA certificate {} is not a valid CA PEM", cert_path.display()),
                e,
            )
        })?;

        let sha256 = sha256_hex(&ca_der);
        // 启动自报一行（用户铁则的核对凭据）：路径 + 指纹 + 来源。
        // 要求：换数据目录/配置目录后，这一行的 ca_dir 与 sha256 必须不变。
        if existing {
            zen_core::zlog_info!(
                "cert: 复用已有 CA ca_dir={} sha256={} source=reused",
                zen_core::paths::display(dir),
                sha256
            );
        } else {
            zen_core::zlog_info!(
                "cert: 生成新 CA ca_dir={} sha256={} source=generated (共享目录原本没有完整 CA 文件)",
                zen_core::paths::display(dir),
                sha256
            );
        }

        Ok(Self {
            inner: Arc::new(CaInner {
                ca_pem,
                ca_der,
                issuer,
                cache: Mutex::new(LeafCache::new(LEAF_CACHE_CAPACITY)),
            }),
        })
    }

    /// CA 证书 PEM（安装到信任库前可落盘给 certutil 用）。
    pub fn ca_pem(&self) -> String {
        self.inner.ca_pem.clone()
    }

    /// CA 证书 DER。
    pub fn ca_der(&self) -> Vec<u8> {
        self.inner.ca_der.clone()
    }

    /// CA 证书 DER（rustls 客户端根池直接可用）。
    pub fn ca_cert_der(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.inner.ca_der.clone())
    }

    /// 按域名签发叶证书；同一 host 第二次起命中缓存。
    ///
    /// `host` 为 TLS SNI / CONNECT 目标主机名（也接受 IP 字面量）。大小写与末尾
    /// 点号会归一化，避免 `Example.com` / `example.com.` 各签一份。
    pub fn leaf_for(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let host = normalize_host(host)?;
        {
            let mut cache = self.inner.cache.lock();
            if let Some(key) = cache.get(&host) {
                return Ok(key);
            }
        }
        let key = self.sign_leaf(&host)?;
        let ttl = Duration::from_secs(LEAF_TTL_SECS.saturating_sub(LEAF_RENEW_BEFORE_SECS));
        self.inner.cache.lock().put(host, Arc::clone(&key), ttl);
        Ok(key)
    }

    /// 构建带 SNI 动态证书解析的 rustls 服务端配置。
    ///
    /// 每次 `resolve` 都走 `leaf_for`（命中缓存则零签发开销）；无法识别的 SNI
    /// 返回 `None` 让握手失败并记一条 WARN（不是静默兜底）。
    pub fn server_config(&self) -> Arc<ServerConfig> {
        let resolver = Arc::new(SniResolver {
            ca: self.inner.clone(),
        });
        let mut config = crate::tls::server_config_builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        // 不向入站客户端（Chrome）发 TLS1.3 session ticket：客户端拿不到票据就永远不会
        // 对代理发 PSK(0x29) 恢复握手，代理出站镜像的 Chrome ClientHello 与源站看到的
        // 始终是同一份"全新握手"指纹。若发 ticket，Chrome 恢复连接时入站带 PSK，而
        // 出站镜像必然丢掉 PSK（代理没有源站的 resumption secret）→ 出站扩展数/位置
        // 与 Chrome 真实恢复握手不一致（见 docs/FINGERPRINT_AUDIT_20261229.md）。
        config.send_tls13_tickets = 0;
        Arc::new(config)
    }

    /// 当前缓存统计（测试断言“第二次握手命中缓存”用）。
    pub fn cache_stats(&self) -> CacheStats {
        self.inner.cache.lock().stats()
    }

    /// 清空叶证书缓存（CA 重新安装/切换后调用）。
    pub fn clear_cache(&self) {
        self.inner.cache.lock().clear();
    }

    fn sign_leaf(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let mut params = CertificateParams::new(vec![host.to_string()]).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Tls,
                format!("invalid certificate SAN {host:?}"),
                e,
            )
        })?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, host.to_string());
        params
            .distinguished_name
            .push(DnType::OrganizationName, CA_ORGANIZATION);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        // 防时钟回拨：回溯 5 分钟，与 Go `get.go:48` 的 NotBefore=now 等价（留出容差）。
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(1);
        // 叶证书带 AKI 指向 CA（Go 由 x509 自动计算；rcgen 需显式开启）。
        params.use_authority_key_identifier_extension = true;

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| {
            ZenError::with_source(ErrorKind::Tls, "generate leaf private key", e)
        })?;
        let cert = params.signed_by(&leaf_key, &self.inner.issuer).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Tls,
                format!("sign leaf certificate for {host:?}"),
                e,
            )
        })?;

        // rcgen 的 KeyPair::serialize_der 输出 PKCS#8；rustls 的 ring 后端按 DER 选择签名算法。
        let key_der = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
            key_der,
        ))
        .map_err(|e| {
            ZenError::with_source(
                ErrorKind::Tls,
                format!("rustls rejected generated leaf key for {host:?}"),
                e,
            )
        })?;
        // 只发叶证书：客户端通过信任库里的 CA 验证（与 Go `tls.X509KeyPair(pemCert, pemKey)` 一致）。
        Ok(Arc::new(CertifiedKey::new(
            vec![cert.der().clone()],
            signing_key,
        )))
    }
}

/// rustls SNI 证书解析器：按 `ClientHello.server_name()` 查缓存/签发。
struct SniResolver {
    ca: Arc<CaInner>,
}

impl fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SniResolver").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello.server_name()?;
        let ca = CertAuthority {
            inner: Arc::clone(&self.ca),
        };
        match ca.leaf_for(host) {
            Ok(key) => Some(key),
            Err(err) => {
                zen_core::zlog_warn!("cert: refusing TLS handshake for SNI {host:?}: {err}");
                None
            }
        }
    }
}

/// 归一化主机名：去空白、转小写、去末尾点号、IPv6 字面量去方括号。
fn normalize_host(raw: &str) -> Result<String> {
    let mut host = raw.trim().to_ascii_lowercase();
    while host.ends_with('.') {
        host.pop();
    }
    if host.starts_with('[') && host.ends_with(']') && host.len() > 2 {
        host = host[1..host.len() - 1].to_string();
    } else if let Some(rest) = host.strip_prefix('[') {
        // 兼容 `[::1]:443` 形式：SNI 不会带端口，调用方误传时取方括号内地址。
        if let Some(end) = rest.find(']') {
            host = rest[..end].to_string();
        }
    }
    if host.is_empty() {
        return Err(ZenError::new(ErrorKind::Invalid, "certificate host is empty"));
    }
    if host.len() > MAX_HOST_LEN {
        return Err(ZenError::new(
            ErrorKind::Invalid,
            format!("certificate host exceeds {MAX_HOST_LEN} bytes"),
        ));
    }
    Ok(host)
}

fn generate_ca() -> Result<(String, String)> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| ZenError::with_source(ErrorKind::Tls, "generate CA private key", e))?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| ZenError::with_source(ErrorKind::Tls, "create CA params", e))?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, CA_COMMON_NAME);
    params
        .distinguished_name
        .push(DnType::OrganizationName, CA_ORGANIZATION);
    // 与 Go `diskcertstore.go:191-195` 对齐：CertSign + IsCA + pathlen=0。
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(CA_VALIDITY_DAYS);
    let cert = params
        .self_signed(&key)
        .map_err(|e| ZenError::with_source(ErrorKind::Tls, "self-sign CA certificate", e))?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// 从 PEM 证书串里取出第一张证书的 DER。
///
/// `pub(crate)`：`cert::install` 在卸载/查状态时需要从 `<ca_dir>/rootCA.pem` 重建 DER
/// 再算 SHA-1 指纹，复用这里的 PEM 解析，不另写一份。
pub(crate) fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    // `rustls-pemfile` 已被 RustSec 判 unmaintained（RUSTSEC-2025-0134），改用
    // `rustls-pki-types` 自带的 PEM 解析（官方指路的迁移落点）：`pem_slice_iter`
    // 同样只产出 CERTIFICATE 段（其它段自动跳过），与旧 `rustls_pemfile::certs()` 语义一致。
    let mut certs = CertificateDer::pem_slice_iter(pem.as_bytes());
    let first = certs.next().ok_or_else(|| {
        ZenError::new(ErrorKind::Tls, "CA PEM contains no CERTIFICATE block")
    })?;
    let der = first
        .map_err(|e| ZenError::with_source(ErrorKind::Tls, "parse CA certificate PEM", e))?;
    if certs.next().is_some() {
        zen_core::zlog_warn!("cert: CA PEM contains more than one certificate; using the first");
    }
    Ok(der.to_vec())
}

/// DER 证书的 SHA-256 指纹（64 位大写十六进制）。
///
/// 启动日志的 `sha256=` 与单测核对指纹都用它。注意与 Windows 证书库的 Thumbprint
/// （SHA-1，见 `install::sha1_thumbprint`）区分：两者用途不同。
pub fn sha256_hex(der: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    let mut out = String::with_capacity(64);
    for byte in digest.as_ref() {
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// 解析共享 CA 目录，并把“旧数据目录里的 CA”一次性迁进来复用（不重新生成）。
///
/// 共享路径 = [`zen_core::paths::ca_dir`]（`%LocalAppData%\Zen\ca`，或 `--ca-dir`）。
/// 迁移条件（同时成立）：共享目录里**两个 CA 文件都不存在**、旧 `<data_dir>/ca`
/// 里两个文件齐全、两者不是同一目录 ⇒ 原样拷贝（先 key 后 cert，与生成写序一致）。
/// 其它情况交给 [`CertAuthority::load_or_create`] 判定：文件齐全＝复用，缺＝生成。
///
/// 为什么需要迁移：2026-12-11 前旧版把 CA 生成在 `<data_dir>/ca`；用户用自定义
/// 数据目录跑过旧版时，新共享目录里没有 CA，直接生成会换掉已装进系统库的那张。
pub fn prepare_shared_ca_dir() -> Result<PathBuf> {
    let dir = zen_core::paths::ca_dir()?;
    let cert_path = dir.join(CA_CERT_FILENAME);
    let key_path = dir.join(CA_KEY_FILENAME);
    // 任一半文件存在就不迁移：不用旧 CA 覆盖共享目录里已有的半成品/新 CA。
    if cert_path.exists() || key_path.exists() {
        return Ok(dir);
    }
    let legacy = zen_core::paths::legacy_ca_dir()?;
    if legacy == dir {
        return Ok(dir);
    }
    let legacy_cert = legacy.join(CA_CERT_FILENAME);
    let legacy_key = legacy.join(CA_KEY_FILENAME);
    if legacy_cert.is_file() && legacy_key.is_file() {
        std::fs::copy(&legacy_key, &key_path).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Io,
                format!(
                    "migrate CA key {} -> {}",
                    legacy_key.display(),
                    key_path.display()
                ),
                e,
            )
        })?;
        std::fs::copy(&legacy_cert, &cert_path).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Io,
                format!(
                    "migrate CA cert {} -> {}",
                    legacy_cert.display(),
                    cert_path.display()
                ),
                e,
            )
        })?;
        zen_core::zlog_info!(
            "cert: 迁移复用旧数据目录 CA（拷贝，不重新生成）from={} to={}",
            zen_core::paths::display(&legacy),
            zen_core::paths::display(&dir)
        );
    }
    Ok(dir)
}

/// 写私钥：先写文件再尽量收紧 ACL。
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).map_err(|e| {
        ZenError::with_source(
            ErrorKind::Io,
            format!("write CA key {}", path.display()),
            e,
        )
    })?;
    restrict_private_acl(path);
    Ok(())
}

/// 尽量把私钥 ACL 收紧到当前用户（等价 Go `acl.Chmod(keyPath, 0600)`）。
///
/// 失败只告警不阻断：`zen_core::paths::ca_dir()` 位于 `%LocalAppData%\<App>\ca`，
/// NTFS 默认 DACL 本来只授予当前用户/Administrators/SYSTEM 读取。
#[cfg(windows)]
fn restrict_private_acl(path: &Path) {
    use std::os::windows::process::CommandExt;
    /// `CREATE_NO_WINDOW`：GUI 进程调用 icacls 时不弹控制台窗口。
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(user) = std::env::var("USERNAME") else {
        zen_core::zlog_warn!(
            "cert: USERNAME unset, skip ACL hardening for {}",
            path.display()
        );
        return;
    };
    if user.trim().is_empty() {
        zen_core::zlog_warn!(
            "cert: USERNAME empty, skip ACL hardening for {}",
            path.display()
        );
        return;
    }
    let status = std::process::Command::new("icacls")
        .arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(format!("{user}:F"))
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => zen_core::zlog_warn!(
            "cert: icacls failed for {} (exit {s}); relying on inherited DACL",
            path.display()
        ),
        Err(e) => zen_core::zlog_warn!(
            "cert: cannot run icacls for {}: {e}; relying on inherited DACL",
            path.display()
        ),
    }
}

#[cfg(not(windows))]
fn restrict_private_acl(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        zen_core::zlog_warn!("cert: chmod 0600 {} failed: {e}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        zen_core::test_support::unique_dir(tag)
    }

    #[test]
    fn ca_generated_persisted_and_reused() {
        let dir = temp_dir("cert-ca");
        let ca = CertAuthority::load_or_create(&dir).expect("create CA");
        assert!(dir.join(CA_CERT_FILENAME).is_file(), "rootCA.pem 落盘");
        assert!(dir.join(CA_KEY_FILENAME).is_file(), "rootCA-key.pem 落盘");
        assert!(ca.ca_pem().contains("BEGIN CERTIFICATE"));
        assert!(!ca.ca_der().is_empty());

        // 重新加载：同一份 CA（DER 完全一致），不能每次启动换 CA。
        let ca2 = CertAuthority::load_or_create(&dir).expect("reload CA");
        assert_eq!(ca.ca_der(), ca2.ca_der(), "重启后 CA 必须复用");
    }

    #[test]
    fn leaf_cache_hit_counts() {
        let dir = temp_dir("cert-cache");
        let ca = CertAuthority::load_or_create(&dir).expect("create CA");

        let first = ca.leaf_for("Example.com.").expect("issue leaf");
        assert_eq!(ca.cache_stats().misses, 1);
        assert_eq!(ca.cache_stats().hits, 0);

        // 同 host（大小写/末尾点号归一化后相同）第二次必须命中缓存同一份 Arc。
        let second = ca.leaf_for("example.com").expect("cached leaf");
        assert!(Arc::ptr_eq(&first, &second), "同 host 必须复用缓存对象");
        let stats = ca.cache_stats();
        assert_eq!(stats.hits, 1, "第二次命中缓存: {stats:?}");
        assert_eq!(stats.misses, 1, "只签发一次: {stats:?}");
        assert_eq!(stats.entries, 1);

        // 不同 host 另签一份。
        let other = ca.leaf_for("other.example").expect("issue other");
        assert!(!Arc::ptr_eq(&first, &other));
        assert_eq!(ca.cache_stats().misses, 2);
    }

    #[test]
    fn leaf_cache_evicts_lru_at_capacity() {
        let dir = temp_dir("cert-lru");
        let ca = CertAuthority::load_or_create(&dir).expect("create CA");
        // 填满容量（128），再塞第 129 个：最久未用的条目必须被淘汰。
        for i in 0..LEAF_CACHE_CAPACITY {
            ca.leaf_for(&format!("host-{i}.example")).expect("issue");
        }
        assert_eq!(ca.cache_stats().entries, LEAF_CACHE_CAPACITY);
        // 访问 host-0 使其变成最近使用，然后插入新 host 淘汰最久未用的 host-1。
        ca.leaf_for("host-0.example").expect("touch");
        ca.leaf_for("overflow.example").expect("issue");
        assert_eq!(ca.cache_stats().entries, LEAF_CACHE_CAPACITY);
        // host-0 仍命中；host-1 已被淘汰（再要会 miss 并重签）。
        let before = ca.cache_stats().hits;
        ca.leaf_for("host-0.example").expect("cached");
        assert_eq!(ca.cache_stats().hits, before + 1);
    }

    #[test]
    fn leaf_for_rejects_empty_host() {
        let dir = temp_dir("cert-invalid");
        let ca = CertAuthority::load_or_create(&dir).expect("create CA");
        assert!(ca.leaf_for("   ").is_err(), "空 host 必须报错");
        assert!(ca.leaf_for(&"a".repeat(MAX_HOST_LEN + 1)).is_err());
    }

    #[test]
    fn corrupt_ca_files_are_reported_not_silently_regenerated() {
        let dir = temp_dir("cert-corrupt");
        std::fs::write(dir.join(CA_CERT_FILENAME), b"not a pem").expect("write");
        std::fs::write(dir.join(CA_KEY_FILENAME), b"not a pem").expect("write");
        let err = CertAuthority::load_or_create(&dir).expect_err("corrupt CA must error");
        assert!(err.to_string().contains("CA"), "err = {err}");
        // 必须保留原文件（不能静默覆盖用户的 CA）。
        assert_eq!(
            std::fs::read(dir.join(CA_CERT_FILENAME)).expect("read"),
            b"not a pem"
        );
    }

    /// 真实 TLS 握手两轮：第一轮签发，第二轮必须命中缓存（SNI 解析器走 `leaf_for`）。
    #[tokio::test]
    async fn tls_handshake_reuses_cached_leaf() {
        let dir = temp_dir("cert-handshake");
        let ca = Arc::new(CertAuthority::load_or_create(&dir).expect("create CA"));
        let acceptor = TlsAcceptor::from(ca.server_config());

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(ca.ca_cert_der())
            .expect("trust test CA");
        let client_cfg = Arc::new(
            crate::tls::client_config_builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(client_cfg);

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept");
                let mut tls = acceptor.accept(stream).await.expect("server tls");
                tls.write_all(b"ok").await.expect("write");
                tls.shutdown().await.expect("shutdown");
            }
        });

        for _ in 0..2 {
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let name = rustls::pki_types::ServerName::try_from("example.com".to_string())
                .expect("server name");
            let mut tls = connector.connect(name, tcp).await.expect("client tls");
            let mut buf = [0u8; 2];
            tls.read_exact(&mut buf).await.expect("read");
            assert_eq!(&buf, b"ok");
        }
        server.await.expect("server task");

        let stats = ca.cache_stats();
        assert_eq!(stats.misses, 1, "首握手只签一次: {stats:?}");
        assert!(stats.hits >= 1, "第二次握手必须命中缓存: {stats:?}");
    }
}
