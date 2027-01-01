//! 出站 TLS 的 ClientHello 镜像（对齐 Go `zen-desktop/internal/proxy/uptls.go:17-345`）。
//!
//! ## 为什么有这个模块
//!
//! Go 原版不是"挑一个指纹档位"，而是把**入站 ClientHello 原样重放**到出站：
//! `peekClientHello`（`uptls.go:39-95`）在 TLS 终止前抓走第一个 handshake 记录，
//! `extractMimicSpec`（`uptls.go:119-136`）把记录解析成 spec 并做三处裁剪
//! （旧版为 ALPN 去 h2、丢 PSK/ECH、丢弃本端算不出密钥共享的组），拨出站时再
//! `ApplyPreset`（`uptls.go:280-295`）按 spec 重新生成 ClientHello。
//!
//! **2026-12-29 当前实际策略**（与旧版 Go 裁剪不同处均有实测/协议依据，见各方法注释）：
//! - ALPN 不裁（P1 起出站协议跟随入站协商结果，旧"去 h2"已不适用）；
//! - ALPS（`application_settings`）默认保留，旧码点 0x4469 改写为 0x44cd；源站回 ALPS 时
//!   按 RFC 发送客户端 EncryptedExtensions（HTTP/2 空设置）——Google/YouTube 与 Chrome 实测通过；
//! - PSK / early_data 丢弃；ECH 保留并改写为 GREASE 式载荷（对齐 Go utls 实测行为）；
//! - 曲线：入站 supported_groups 原样保留（P-521、FFDHE 等不裁剪）；出站只为入站 key_share 中
//!   本端能计算的组生成共享：X25519 / X25519MLKEM768(4588，RFC 10024) /
//!   X25519Kyber768Draft00(0x6399，draft-tls-westerbaan-xyber768d00-03) / P-256 / P-384 与 GREASE。
//!   两种混合组的客户端共享均为 1216 字节，但服务端共享与共享密钥的拼接顺序相反。
//!
//! rustls 做不到这件事：它的扩展集合由强类型 `ClientExtensions` 固定
//! （rustls-0.23.48 `src/msgs/handshake.rs:879-982`），顺序只能按 `order_seed`
//! 做伪随机（`src/msgs/handshake.rs:1044-1090`），全库没有 GREASE（只有 ECH-GREASE），
//! 也没有"附加任意未知扩展"的入口。要让 JA3 与客户端一致（也就是与 Go 镜像一致），
//! 必须自己发射 ClientHello。
//!
//! ## 本模块的边界
//!
//! - **自己写**：ClientHello 的字节组装、TLS 1.3 / TLS 1.2 的握手状态机、记录层加解密。
//! - **不自己写**：任何密码学原语（AEAD/HKDF/HMAC/ECDH 用 `ring`）、证书链与主机名校验
//!   （复用 `rustls::client::WebPkiServerVerifier`）、CertificateVerify /
//!   ServerKeyExchange 签名校验算法映射（复用 rustls 的
//!   `CryptoProvider::signature_verification_algorithms` + `webpki`）。
//!
//! ## 与 Go 的行为对齐点
//!
//! | 行为 | Go 真源 | 本模块 |
//! |---|---|---|
//! | 抓首个 handshake 记录、跨记录重组 | `uptls.go:39-95` | [`peek_client_hello`] |
//! | 只保留扩展/套件/曲线顺序 | `uptls.go:119-136` | [`MirrorSpec::parse`] |
//! | ALPN 保持客户端原样（P1 起出站协议跟随入站协商，不再摘 h2） | `uptls.go:228-247`（旧行为对应"出站固定 h1"，已不适用） | [`MirrorSpec::parse`] 不再裁剪 |
//! | 丢 PSK / early_data，保留 ECH（GREASE 化载荷） | `uptls.go:138-170`、`uptls.go:280-295` | [`MirrorSpec::drop_credentials`]、`grease_ech` |
//! | ALPS 默认保留（0x4469→0x44cd，回客户端 EncryptedExtensions） | 2026-12-29 实测；旧 502 根因是源站回 ALPS 后客户端未应答 | [`MirrorSpec::drop_application_settings`]、`tls13_finish` |
//! | 只留本端能算的组 | `uptls.go:178-214` | [`MirrorSpec::trim_groups`] |
//! | 每次握手重新生成 spec（keyshare 不能复用） | `uptls.go:326-337` | 每次 `connect` 都新建 `KeyShares` |
//! | 抓不到 hello → 回退本端默认 TLS | `uptls.go:331-337` | `server.rs::tls_connect` 的 `None` 分支 |
//!
//! ## 模块声明位置说明
//!
//! 本文件由 `server.rs` 里的 `#[path = "tls_mimic.rs"] pub(crate) mod tls_mimic;` 声明，
//! **没有**动 `proxy/mod.rs`：`mod.rs` 同时被另一路改造（上游纯转发）写入，共用文件会互相覆盖。
//! 后续若要归档到 `mod.rs`，把那一行 `#[path]` 声明换成 `mod.rs` 的一行 `pub mod tls_mimic;` 即可。

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zen_core::{zlog_debug, zlog_info};

// ===========================================================================
// 常量
// ===========================================================================

/// 抓取阶段最多读多少个 TLS 记录（Go `uptls.go:41` 的 `maxRecords`）。
const MAX_RECORDS: usize = 8;
/// ClientHello 上限（Go `uptls.go:42` 的 `maxHelloBodies`，64 KiB）。
const MAX_HELLO_BODIES: usize = 1 << 16;

const RECORD_HANDSHAKE: u8 = 0x16;
const RECORD_ALERT: u8 = 0x15;
const RECORD_CHANGE_CIPHER_SPEC: u8 = 0x14;
const RECORD_APPLICATION_DATA: u8 = 0x17;

 const HS_CLIENT_HELLO: u8 = 0x01;
 const HS_SERVER_HELLO: u8 = 0x02;
 const HS_NEW_SESSION_TICKET: u8 = 0x04;
 const HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HS_CERTIFICATE: u8 = 0x0b;
const HS_SERVER_KEY_EXCHANGE: u8 = 0x0c;
const HS_CERTIFICATE_REQUEST: u8 = 0x0d;
const HS_SERVER_HELLO_DONE: u8 = 0x0e;
const HS_CERTIFICATE_VERIFY: u8 = 0x0f;
const HS_CLIENT_KEY_EXCHANGE: u8 = 0x10;
const HS_FINISHED: u8 = 0x14;
const HS_CERTIFICATE_STATUS: u8 = 0x16;
const HS_KEY_UPDATE: u8 = 0x18;
/// TLS 1.3 的压缩证书消息（RFC 8879）。
const HS_COMPRESSED_CERTIFICATE: u8 = 0x19;

// 扩展号：只列本模块要"看懂"的；其余一律按原字节透传。
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_ALPN: u16 = 0x0010;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_PRE_SHARED_KEY: u16 = 0x0029;
/// early_data（RFC 8446 §4.2.10）：**只在同时提供 PSK 时才允许出现**（0-RTT）。
/// 我们丢弃 PSK 后无法兑现 0-RTT，故一并丢弃，避免发出协议非法的组合。
/// 2026-12-15 S-B7 实测：Chrome 158 真实 YouTube/Google 流量 93 次镜像握手出站 JA3 0 次出现 42。
const EXT_EARLY_DATA: u16 = 0x002a;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_COOKIE: u16 = 0x002c;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_ECH: u16 = 0xfe0d;
/// ALPS / `application_settings` 的两个历史 id：新 Chrome 用 0x44cd(17613)，旧 Chrome 用 0x4469(17513)。
/// 两者语义相同，都必须处理（见 `drop_application_settings`）。
const EXT_APPLICATION_SETTINGS: u16 = 0x44cd;
const EXT_APPLICATION_SETTINGS_OLD: u16 = 0x4469;

// 命名组（RFC 8446 / RFC 8448）
const GROUP_P256: u16 = 0x0017;
const GROUP_P384: u16 = 0x0018;
const GROUP_X25519: u16 = 0x001d;
/// X25519MLKEM768（RFC 10024；Chrome 158 默认首个非 GREASE 组）：0x11ec。
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
/// X25519Kyber768Draft00（draft-tls-westerbaan-xyber768d00-03；旧版 Chromium 仍在广告）：
/// 0x6399。与 0x11ec 不同，它是 X25519 临时公钥与草案版 Kyber768 的混合，线格式顺序见
/// `ShareKey::HybridKyberDraft00` 与 `agree`。
const GROUP_X25519_KYBER768_DRAFT00: u16 = 0x6399;

// TLS 1.3 套件
const TLS13_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS13_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS13_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

// TLS 1.3 HelloRetryRequest 的固定 random（RFC 8446 §4.1.3）
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// TLS 1.2 里本模块能完成的套件（ECDHE + AEAD）。
///
/// CBC 套件（`0xc009` 等）与 RSA 密钥交换套件（`0x009c` 等）不在此表：前者要写
/// CBC+HMAC 记录层，后者要拿到服务端证书公钥做 RSA 加密——现代浏览器已不发，
/// 命中它们时握手明确失败并记日志（不静默换指纹）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tls12Suite {
    EcdheEcdsaAes128GcmSha256,
    EcdheEcdsaAes256GcmSha384,
    EcdheRsaAes128GcmSha256,
    EcdheRsaAes256GcmSha384,
    EcdheRsaChaCha20Poly1305Sha256,
    EcdheEcdsaChaCha20Poly1305Sha256,
}

impl Tls12Suite {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            0xc02b => Some(Self::EcdheEcdsaAes128GcmSha256),
            0xc02c => Some(Self::EcdheEcdsaAes256GcmSha384),
            0xc02f => Some(Self::EcdheRsaAes128GcmSha256),
            0xc030 => Some(Self::EcdheRsaAes256GcmSha384),
            0xcca8 => Some(Self::EcdheRsaChaCha20Poly1305Sha256),
            0xcca9 => Some(Self::EcdheEcdsaChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn hash(self) -> Hash {
        match self {
            Self::EcdheEcdsaAes256GcmSha384 | Self::EcdheRsaAes256GcmSha384 => Hash::Sha384,
            _ => Hash::Sha256,
        }
    }

    fn aead(self) -> AeadKind {
        match self {
            Self::EcdheEcdsaAes128GcmSha256 | Self::EcdheRsaAes128GcmSha256 => AeadKind::Aes128Gcm,
            Self::EcdheEcdsaAes256GcmSha384 | Self::EcdheRsaAes256GcmSha384 => AeadKind::Aes256Gcm,
            Self::EcdheRsaChaCha20Poly1305Sha256 | Self::EcdheEcdsaChaCha20Poly1305Sha256 => {
                AeadKind::ChaCha20Poly1305
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        let alg = match self {
            Self::Sha256 => &ring::digest::SHA256,
            Self::Sha384 => &ring::digest::SHA384,
        };
        ring::digest::digest(alg, data).as_ref().to_vec()
    }

    fn zero_filled(self) -> Vec<u8> {
        vec![0u8; self.len()]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AeadKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadKind {
    fn alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128Gcm => &ring::aead::AES_128_GCM,
            Self::Aes256Gcm => &ring::aead::AES_256_GCM,
            Self::ChaCha20Poly1305 => &ring::aead::CHACHA20_POLY1305,
        }
    }

    /// AEAD 密钥长度（也是 TLS 1.2 key_block 里每个方向的 key 长度）。
    fn key_len(self) -> usize {
        self.alg().key_len()
    }

    /// TLS 1.3 的固定 IV 长度固定 12 字节；TLS 1.2 里 GCM 的固定部分只有 4 字节。
    fn tls13_iv_len(self) -> usize {
        12
    }
}

// ===========================================================================
// 错误
// ===========================================================================

/// 镜像链路上的失败。所有分支都必须带上"失败在哪一步"，因为剩下的选择只有
/// 502（与 Go `uptls.go:249-267` 一致：镜像不可用时**不**静默换成本端指纹）。
#[derive(Debug)]
pub(crate) enum MimicError {
    Io(io::Error),
    /// ClientHello 解析失败（抓到的记录不是合法 ClientHello）。
    Parse(String),
    /// 对端行为违反协议。
    Protocol(String),
    /// 本端实现未覆盖的算法/参数组合。
    Unsupported(String),
    /// 密码学原语调用失败。
    Crypto(String),
    /// 证书或签名校验失败。
    Verify(String),
}

impl std::fmt::Display for MimicError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "IO: {e}"),
            Self::Parse(m) => write!(f, "ClientHello 解析失败: {m}"),
            Self::Protocol(m) => write!(f, "对端协议异常: {m}"),
            Self::Unsupported(m) => write!(f, "镜像握手未覆盖: {m}"),
            Self::Crypto(m) => write!(f, "密码学调用失败: {m}"),
            Self::Verify(m) => write!(f, "证书/签名校验失败: {m}"),
        }
    }
}

impl std::error::Error for MimicError {}

impl From<io::Error> for MimicError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

type MResult<T> = std::result::Result<T, MimicError>;

// ===========================================================================
// 小工具：读缓冲、hex、GREASE 判定
// ===========================================================================

struct Reader<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.off)
    }

    fn bytes(&mut self, n: usize) -> MResult<&'a [u8]> {
        if self.remaining() < n {
            return Err(MimicError::Parse(format!(
                "需要 {n} 字节，剩余 {}",
                self.remaining()
            )));
        }
        let out = &self.buf[self.off..self.off + n];
        self.off += n;
        Ok(out)
    }

    fn u8(&mut self) -> MResult<u8> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> MResult<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> MResult<usize> {
        let b = self.bytes(3)?;
        Ok(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
    }

    /// 1 字节长度前缀的字节串。
    fn vec_u8(&mut self) -> MResult<&'a [u8]> {
        let n = self.u8()? as usize;
        self.bytes(n)
    }

    /// 2 字节长度前缀的字节串。
    fn vec_u16(&mut self) -> MResult<&'a [u8]> {
        let n = self.u16()? as usize;
        self.bytes(n)
    }
}

/// RFC 8701 的 GREASE 值（`?a?a`）。
fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

// ===========================================================================
// MirrorSpec：入站 ClientHello 的可重放形态
// ===========================================================================

/// 一条可重放的 ClientHello 参数集。
///
/// 字段全部来自入站 ClientHello，除了三处**显式裁剪**（见各 `trim_*` 方法）：
/// 裁剪是"本端能力边界"，不是"换个指纹"——被裁掉的东西本端本来也算不出/服务不了，
/// Go 侧做的是同样三件事（`uptls.go:152-247`）。
#[derive(Debug, Clone)]
pub(crate) struct MirrorSpec {
    /// 记录层 version（客户端第一个记录的版本，通常是 0x0301）。
    record_version: u16,
    /// ClientHello 体内的 legacy_version（通常是 0x0303）。
    legacy_version: u16,
    session_id: Vec<u8>,
    cipher_suites: Vec<u16>,
    compressions: Vec<u8>,
    /// 已裁剪的扩展，顺序＝原 ClientHello 顺序；`key_share`/`cookie` 的 payload 在发射时重建。
    extensions: Vec<(u16, Vec<u8>)>,
    /// 裁剪后的 key_share 请求顺序（决定要为本端生成几份密钥共享）。
    keyshare_groups: Vec<u16>,
    /// 裁剪后的 supported_groups（保留 GREASE 占位，顺序不变）。
    groups: Vec<u16>,
    /// 入站 SNI（出站沿用它；证书校验用实际拨号 host）。
    sni: Option<String>,
    /// 客户端是否提供了 TLS 1.3（supported_versions 含 0x0304）。
    offers_tls13: bool,
    /// 入站 ALPN 列表（P1 起不裁剪，原样带给出站；出站协议由源站协商结果决定）。
    alpn: Vec<Vec<u8>>,
    /// 客户端是否声明 extended_master_secret（TLS 1.2 用它派生主密钥）。
    ems: bool,
    /// 入站原始 ClientHello 是否带 pre_shared_key(0x29)。该扩展会被 `drop_credentials`
    /// 从镜像扩展列表移除，但出站是否尝试 PSK 恢复必须以入站真实行为为准：
    /// 入站是恢复握手才出站恢复，入站是全新握手（浏览器首次/票据过期被驱逐）则出站全新。
    saw_psk: bool,
}

/// P2-fix（YT502）：把入站 ECH 载荷换成"GREASE 式"载荷，长度与扩展 id 不变。
///
/// 为什么必须换：入站 ECH 密文的 AAD 是**原始 outer ClientHello**（RFC 9180 §7.1），
/// 出站重建 CH 后 random/keyshare/扩展顺序都变了，同一条密文在服务端解密必然认证失败。
/// 实测 Google 对"config_id 命中但密文解不开"回 `alert(level=2, unexpected_message=10)`，
/// 浏览器侧表现为 502；而按 §7.2 正常拒绝（config_id 未知）时连接继续用 outer CH。
///
/// 结构（RFC 9180 §6.1.2）：type(1) kdf_id(2) aead_id(2) config_id(1) enc<2> payload<2>。
/// 这里沿用 kdf_id/aead_id 与总长度，config_id 与 enc/payload 用本次握手的 `random` 派生，
/// 因此每次握手都不同。**config_id 必须避让入站原值**：随机字节有 1/256 概率撞上源站
/// 正在用的 config_id，此时服务端会真的尝试解密我们伪造的密文、认证失败后按 §7.2 回
/// `decrypt_error`（而非"未知配置"的正常拒绝路径），所以撞号时 +1 绕开。
/// 长度不足 42 字节（连 outer 结构都不完整）时退回原样（不改行为）；42 字节（空 payload）
/// 仍按同样结构改写。
fn grease_ech(data: &[u8], random: &[u8; 32]) -> Vec<u8> {
    const HEADER: usize = 1 + 2 + 2 + 1 + 2 + 32 + 2; // type+kdf+aead+config_id+enc_len+enc+payload_len
    const CONFIG_ID_AT: usize = 5;
    if data.len() < HEADER {
        return data.to_vec();
    }
    let payload_len = data.len() - HEADER;
    let mut out = Vec::with_capacity(data.len());
    out.push(0x00); // ClientECHType.outer
    out.extend_from_slice(&data[1..5]); // kdf_id/aead_id：沿用入站，保持结构合法
    // config_id：随机 → 服务端视为未知配置（§7.2）；撞上入站原值（1/256）时 +1 绕开。
    let mut config_id = random[0];
    if config_id == data[CONFIG_ID_AT] {
        config_id = config_id.wrapping_add(1);
    }
    out.push(config_id);
    out.extend_from_slice(&[0x00, 0x20]); // enc 长度 32（X25519 公钥）
    for i in 0..32usize {
        out.push(random[(i + 1) % 32].wrapping_mul(37).wrapping_add(i as u8));
    }
    out.extend_from_slice(&(payload_len as u16).to_be_bytes());
    for i in 0..payload_len {
        out.push(random[(i + 3) % 32].wrapping_mul(53).wrapping_add((i as u8).wrapping_mul(7)));
    }
    debug_assert_eq!(out.len(), data.len());
    out
}

impl MirrorSpec {
    /// 从"一条记录 + 一个 ClientHello 握手消息"解析。
    ///
    /// `record` 必须是 `peek_client_hello` 规整过的单记录形态（5 字节记录头 +
    /// 握手消息），与 Go `utls.Fingerprinter.RawClientHello` 的输入口径一致。
    pub(crate) fn parse_record(record: &[u8]) -> MResult<Self> {
        let mut spec = Self::parse_record_untrimmed(record)?;
        spec.finish_parse()?;
        Ok(spec)
    }

    /// 只解析与索引，不做任何裁剪（单测用来逐项覆盖裁剪策略；生产入口是 [`Self::parse_record`]）。
    fn parse_record_untrimmed(record: &[u8]) -> MResult<Self> {
        if record.len() < 5 {
            return Err(MimicError::Parse("记录短于 5 字节".into()));
        }
        if record[0] != RECORD_HANDSHAKE {
            return Err(MimicError::Parse(format!(
                "首记录不是 handshake（type=0x{:02x}）",
                record[0]
            )));
        }
        let record_version = u16::from_be_bytes([record[1], record[2]]);
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        if record.len() < 5 + len {
            return Err(MimicError::Parse(format!(
                "记录声明 {len} 字节，实际只有 {}",
                record.len() - 5
            )));
        }
        Self::parse_handshake_untrimmed(record_version, &record[5..5 + len])
    }

    /// 从记录头 version ＋ 拼接后的握手消息解析（`peek_client_hello` 内部用）。
    pub(crate) fn parse_handshake(record_version: u16, msg: &[u8]) -> MResult<Self> {
        let mut spec = Self::parse_handshake_untrimmed(record_version, msg)?;
        spec.finish_parse()?;
        Ok(spec)
    }

    fn parse_handshake_untrimmed(record_version: u16, msg: &[u8]) -> MResult<Self> {
        if msg.len() < 4 || msg[0] != HS_CLIENT_HELLO {
            return Err(MimicError::Parse(format!(
                "首个握手消息不是 ClientHello（type=0x{:02x}）",
                msg.first().copied().unwrap_or(0)
            )));
        }
        let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
        if msg.len() < 4 + body_len {
            return Err(MimicError::Parse(format!(
                "ClientHello 声明 {body_len} 字节，实际 {}",
                msg.len() - 4
            )));
        }

        let mut r = Reader::new(&msg[4..4 + body_len]);
        let legacy_version = r.u16()?;
        let _random = r.bytes(32)?;
        let session_id = r.vec_u8()?.to_vec();

        let cs_len = r.u16()? as usize;
        if cs_len % 2 != 0 {
            return Err(MimicError::Parse("cipher_suites 长度为奇数".into()));
        }
        let cs_raw = r.bytes(cs_len)?;
        let cipher_suites: Vec<u16> = cs_raw
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();

        let compressions = r.vec_u8()?.to_vec();

        let ext_total = r.u16()? as usize;
        let ext_raw = r.bytes(ext_total)?;
        let mut er = Reader::new(ext_raw);
        let mut extensions: Vec<(u16, Vec<u8>)> = Vec::new();
        while er.remaining() > 0 {
            let id = er.u16()?;
            let data = er.vec_u16()?.to_vec();
            extensions.push((id, data));
        }

        let saw_psk = extensions.iter().any(|(id, _)| *id == EXT_PRE_SHARED_KEY);
        let mut spec = Self {
            record_version,
            legacy_version,
            session_id,
            cipher_suites,
            compressions,
            extensions,
            keyshare_groups: Vec::new(),
            groups: Vec::new(),
            sni: None,
            offers_tls13: false,
            alpn: Vec::new(),
            ems: false,
            saw_psk,
        };
        spec.index_extensions()?;
        // S-B7 诊断留痕：入站原始 ClientHello（裁剪前的扩展 id / groups / keyshare / JA3 哈希），
        // 与出站 `出站 TLS 使用镜像 ClientHello` 日志对照即可看出 ALPS/PSK/ECH/曲线裁剪差异。
        zlog_debug!(
            "[hello] 入站 ClientHello：扩展ids={:?} groups={:?} keyshare={:?} ja3_hash={}",
            spec.extensions.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            spec.groups,
            spec.keyshare_groups,
            spec.ja3_hash()
        );
        Ok(spec)
    }

    /// 生产裁剪顺序：丢凭证（PSK/early_data）→ 裁曲线/keyshare → ALPS（默认 keep）。
    fn finish_parse(&mut self) -> MResult<()> {
        self.drop_credentials();
        // P1：ALPN 不裁剪（原来摘 h2 是因为出站固定 h1）。出站协议由源站协商结果
        // 决定（`server.rs` 的 h2 分支），所以入站客户端的 ALPN 列表必须原样带出。
        self.trim_groups()?;
        self.drop_application_settings();
        Ok(())
    }

    /// ★2026-12-10 RC2 根因修复：默认**丢弃 ALPS**（`application_settings`）扩展。
    ///
    /// 历史：只保留 ClientHello 的 ALPS 而不回客户端 EncryptedExtensions 时，BoringSSL 源站
    /// （Google/YouTube）会在握手刚完成时回 `alert(unexpected_message(10))`（实测整页 502）。
    /// 2026-12-29 起 `tls13_finish` 已按 ALPS 规范在服务端 Finished 后回客户端
    /// EncryptedExtensions（HTTP/2 空设置，与 Chrome 一致），默认改为 `keep` 以逐项镜像
    /// Chrome 的扩展列表（JA3/JA4 扩展数 17、含 17613）。
    ///
    /// 诊断开关 `ZEN_HELLO_ALPS=drop|empty|zerovec|keep`：不设＝`keep`（生产默认）；
    /// 诊断旧行为可设 `drop`（会少一项扩展，JA3/JA4 与 Chrome 不一致）。
    fn drop_application_settings(&mut self) {
        let mode = std::env::var("ZEN_HELLO_ALPS")
            .unwrap_or_else(|_| "keep".to_string())
            .to_lowercase();
        self.apply_alps_policy(&mode);
    }

    /// ALPS 策略本体（纯函数，单测直接覆盖；env 只在上面的 `drop_application_settings` 读）。
    ///
    /// - `keep`：原样保留（生产默认；配合 `tls13_finish` 的客户端 EncryptedExtensions 应答）；
    /// - `empty` / `zerovec`：清空 ALPS 载荷 / 置 `00 00`（仅诊断；Google 仍 502，见 `H2_EGRESS_RC2_ALPS.md`）；
    /// - 其它（含 `drop`）：移除 0x44cd 与 0x4469（旧行为/诊断）。
    ///
    /// 返回被移除的扩展个数。
    fn apply_alps_policy(&mut self, mode: &str) -> usize {
        let alps_ids = [EXT_APPLICATION_SETTINGS, EXT_APPLICATION_SETTINGS_OLD];
        match mode {
            "keep" => {
                zlog_debug!("[hello] ALPS 保留原样（ZEN_HELLO_ALPS=keep，ja3_hash={}）", self.ja3_hash());
                0
            }
            "empty" | "zerovec" => {
                for (id, data) in self.extensions.iter_mut() {
                    if alps_ids.contains(id) {
                        data.clear();
                        if mode == "zerovec" {
                            data.extend([0u8, 0u8]);
                        }
                    }
                }
                zlog_debug!("[hello] ALPS payload 按 {mode} 改写（ja3_hash={}）", self.ja3_hash());
                0
            }
            _ => {
                let before = self.extensions.len();
                self.extensions.retain(|(id, _)| !alps_ids.contains(id));
                let removed = before - self.extensions.len();
                zlog_debug!(
                    "[hello] ALPS 丢弃：移除 {removed} 个扩展，扩展数 {before}→{}，ja3_hash={}",
                    self.extensions.len(),
                    self.ja3_hash()
                );
                if removed == 0 {
                    zlog_debug!("[hello] ALPS 丢弃：本次 Hello 未带 ALPS（无需处理）");
                }
                removed
            }
        }
    }

    /// 读一遍扩展内容，填充 `sni`/`offers_tls13`/`alpn`/`ems`/原始 groups/keyshare 顺序。
    fn index_extensions(&mut self) -> MResult<()> {
        for (id, data) in &self.extensions {
            match *id {
                EXT_SERVER_NAME => {
                    // ServerNameList: u16 总长, [type(1)=0, u16 长, 主机名]
                    let mut r = Reader::new(data);
                    let list = r.vec_u16()?;
                    let mut lr = Reader::new(list);
                    while lr.remaining() > 0 {
                        let name_type = lr.u8()?;
                        let name = lr.vec_u16()?;
                        if name_type == 0 && self.sni.is_none() {
                            if let Ok(s) = std::str::from_utf8(name) {
                                self.sni = Some(s.to_ascii_lowercase());
                            }
                        }
                    }
                }
                EXT_SUPPORTED_GROUPS => {
                    let mut r = Reader::new(data);
                    let list = r.vec_u16()?;
                    self.groups = list
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                }
                EXT_KEY_SHARE => {
                    let mut r = Reader::new(data);
                    let list = r.vec_u16()?;
                    let mut lr = Reader::new(list);
                    while lr.remaining() > 0 {
                        let group = lr.u16()?;
                        let _key = lr.vec_u16()?;
                        self.keyshare_groups.push(group);
                    }
                }
                EXT_ALPN => {
                    let mut r = Reader::new(data);
                    let list = r.vec_u16()?;
                    let mut lr = Reader::new(list);
                    while lr.remaining() > 0 {
                        let proto = lr.vec_u8()?;
                        self.alpn.push(proto.to_vec());
                    }
                }
                EXT_SUPPORTED_VERSIONS => {
                    let mut r = Reader::new(data);
                    let list = r.vec_u8()?;
                    self.offers_tls13 = list
                        .chunks_exact(2)
                        .any(|c| u16::from_be_bytes([c[0], c[1]]) == 0x0304);
                }
                EXT_EXTENDED_MASTER_SECRET => self.ems = true,
                _ => {}
            }
        }
        Ok(())
    }

    /// 丢会话凭证类扩展：丢 PSK（0x29）与 early_data（0x2a），**ECH（0xfe0d）保留**。
    ///
    /// PSK 是会话恢复凭证，我们不复用客户端会话，必须丢。
    /// early_data：RFC 8446 §4.2.10 规定"客户端只在提供 PSK 时才能发送该扩展"；PSK 已丢，
    /// 0-RTT 不可能兑现，继续携带即协议非法组合，故一并丢（旧注释"无 PSK 时只是能力声明"
    /// 不符合 RFC，已更正）。Chrome 158 真实流量实测：出站 JA3 0/93 次出现 42，丢弃对真实
    /// Chrome 无行为变化；`0x2d psk_key_exchange_modes` 不丢（Chrome 非恢复 hello 也带它，
    /// 实测出站 16 项扩展里含 45，保留才与 Chrome 指纹一致）。
    ///
    /// 依据（真源 `uptls.go:138-170` `dropInvalidCredentials`）：原版按"类型"剔除——
    /// `utls.PreSharedKeyExtension` 整类丢、`*utls.GenericExtension` 且 Id==0xfe0d 才丢。
    /// 但本机 zen-desktop 锁定的 `refraction-networking/utls v1.6.7` 把 ECH 解析成
    /// **有类型的** `*GREASEEncryptedClientHelloExtension`（`u_tls_extensions.go:78-79`），
    /// 不走 `GenericExtension` 分支，所以原版**实际发射的 hello 里 ECH 仍在**。
    /// 实测（Go 侧探针，同一输入）：入站 hello JA3 `fd11e6…`，Go 出站仍是 `fd11e6…`
    /// 且长度 563→560 只少了 ALPN 里 h2 的 3 字节，即原版**没有**摘掉 ECH。
    ///
    /// 因此这里对齐"可观察行为"而不是注释意图：保留 ECH，否则出站 JA3 会比原版多一个
    /// 65037 的差异。风险（原版注释所述）是 ECH 密文用源站公钥加密、我们没有私钥，
    /// 严格源站可能回 `illegal_parameter`；实测 tls.peet.ws/Cloudflare 正常接受。
    ///
    fn drop_credentials(&mut self) {
        self.extensions
            .retain(|(id, _)| !matches!(*id, EXT_PRE_SHARED_KEY | EXT_EARLY_DATA));
    }

    /// 支持组保真：`supported_groups` 的原始载荷原样保留，不再按本端能力改动。
    ///
    /// 该扩展是 JA3/JA4/peetprint 直接可见的指纹维度；P-521、FFDHE 等组即使 ring 0.17
    /// 无法协商，也不能从广告列表里删掉（本端只对能算 ECDH 的组发 key_share，RFC 8446
    /// §4.2.8 允许只对 supported_groups 的子集提供共享）。真正被服务端 HRR 选中本端
    /// 算不出的组时，在 HRR 分支明确报 Unsupported，由上层重试，不静默改指纹。
    ///
    /// 仅裁剪出站 key_share 的生成清单（本端没有对应私钥的组无法生成共享）。
    /// 若裁完一个可用组都不剩 → 返回 `Err(Unsupported)`，上层按"抓不到可用 spec"
    /// 回退本端默认 TLS（与 Go `extractMimicSpec` 返回 nil 同一条路径）。
    fn trim_groups(&mut self) -> MResult<()> {
        let usable = |g: u16| -> bool { group_is_computable(g) || is_grease(g) };
        // 保留 self.groups 与 EXT_SUPPORTED_GROUPS 原始载荷（字节级镜像，不重写长度/顺序）。

        // GREASE 组保留（与 Go `uptls.go:184` 的 `usable()` 对齐：isGREASE 也算可用），
        // 出站 key_share 里会对应生成 1 字节填充——实测这 5 字节是"与 Go 出站逐字节同构"
        // 的最后一项差异。
        self.keyshare_groups.retain(|g| usable(*g));
        if self.keyshare_groups.is_empty() {
            // 客户端只给了本端算不出的共享（例如只有 X25519MLKEM768）：退到
            // supported_groups 里第一个真实可用组，仍按客户端的组顺序生成共享。
            if let Some(group) = self
                .groups
                .iter()
                .copied()
                .find(|g| group_is_computable(*g))
            {
                self.keyshare_groups.push(group);
            }
        }
        if self.keyshare_groups.iter().all(|g| is_grease(*g)) || self.keyshare_groups.is_empty() {
            return Err(MimicError::Unsupported(
                "客户端没有本端可计算的密钥共享组".into(),
            ));
        }
        Ok(())
    }

    // ---- 只读访问器（测试与日志用）----

    pub(crate) fn sni(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    pub(crate) fn offers_tls13(&self) -> bool {
        self.offers_tls13 || self.cipher_suites.iter().any(|c| {
            matches!(
                *c,
                TLS13_AES_128_GCM_SHA256 | TLS13_AES_256_GCM_SHA384 | TLS13_CHACHA20_POLY1305_SHA256
            )
        })
    }

    pub(crate) fn extension_ids(&self) -> Vec<u16> {
        self.extensions.iter().map(|(id, _)| *id).collect()
    }

    pub(crate) fn cipher_suites(&self) -> &[u16] {
        &self.cipher_suites
    }

    /// 裁剪后的扩展序列（顺序＝原 ClientHello 顺序）。只读访问器，供日志/抓包对比用。
    pub(crate) fn extensions(&self) -> &[(u16, Vec<u8>)] {
        &self.extensions
    }

    pub(crate) fn groups(&self) -> &[u16] {
        &self.groups
    }

    pub(crate) fn keyshare_groups(&self) -> &[u16] {
        &self.keyshare_groups
    }

    pub(crate) fn alpn(&self) -> &[Vec<u8>] {
        &self.alpn
    }

    /// ALPN 覆盖：克隆一份镜像参数，只把 ALPN 列表换成 `alpn`，其余扩展、顺序、
    /// session_id、套件与 GREASE 占位**一字不动**（仍是完整镜像 ClientHello）。
    ///
    /// `alpn` 为空表示**出站不带 ALPN 扩展**：调用方（`server.rs`）把入站捕获到的列表
    /// 原样传进来，入站没有 ALPN 时就是空切片——此时既不改写也不追加（lead 2026-12-12
    /// 裁决：改齐 Go `uptls.go:129-131`＋`:224-249` 的"无 ALPN 的 hello 保持无 ALPN"，
    /// 不再像旧实现那样补 `["http/1.1"]` 而让出站 JA3 多一个扩展 16）。
    /// 非空时只替换 ALPN 扩展体，不动其它任何字段（`grease_ech` 行为不变）。
    pub(crate) fn spec_with_alpn(spec: &MirrorSpec, alpn: &[&[u8]]) -> MirrorSpec {
        let list: Vec<Vec<u8>> = alpn.iter().map(|proto| proto.to_vec()).collect();
        if list.is_empty() {
            let mut out = spec.clone();
            out.extensions.retain(|(id, _)| *id != EXT_ALPN);
            out.alpn = Vec::new();
            return out;
        }
        let mut inner = Vec::new();
        for proto in &list {
            inner.push(proto.len() as u8);
            inner.extend_from_slice(proto);
        }
        let mut encoded = Vec::with_capacity(2 + inner.len());
        encoded.extend((inner.len() as u16).to_be_bytes());
        encoded.extend(inner);

        let mut out = spec.clone();
        let mut replaced = false;
        for (id, data) in out.extensions.iter_mut() {
            if *id == EXT_ALPN {
                *data = encoded.clone();
                replaced = true;
            }
        }
        if !replaced {
            // 入站 ClientHello 带了 ALPN、但镜像参数里没有该扩展（理论上不会发生）：
            // 按调用方给的列表补齐，保持"入站有什么就发什么"。
            out.extensions.push((EXT_ALPN, encoded));
        }
        out.alpn = list;
        out
    }

    /// 失败后重拨重试用：只清掉入站恢复标记，使重试不再取下一张源站票据、
    /// 固定走完整握手；其余镜像字段（扩展序、ALPN、套件、GREASE）原样保留。
    pub(crate) fn for_fresh_retry(&self) -> Self {
        let mut out = self.clone();
        out.saw_psk = false;
        out
    }

    pub(crate) fn record_version(&self) -> u16 {
        self.record_version
    }

    pub(crate) fn has_extension(&self, id: u16) -> bool {
        self.extensions.iter().any(|(eid, _)| *eid == id)
    }

    /// JA3 字符串（Salesforce 口径），默认剔除 GREASE（与 tls.peet.ws 的
    /// `ja3_hash` 口径一致；GREASE 值每条连接随机，不剔除的话哈希会漂）。
    pub(crate) fn ja3_string(&self, exclude_grease: bool) -> String {
        let keep = |v: u16| !exclude_grease || !is_grease(v);
        let ciphers = self
            .cipher_suites
            .iter()
            .filter(|c| keep(**c))
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join("-");
        let exts = self
            .extensions
            .iter()
            .filter(|(id, _)| keep(*id))
            .map(|(id, _)| id.to_string())
            .collect::<Vec<_>>()
            .join("-");
        let curves = self
            .groups
            .iter()
            .filter(|g| keep(**g))
            .map(|g| g.to_string())
            .collect::<Vec<_>>()
            .join("-");
        // EC point formats：浏览器默认只发 uncompressed(0)。
        let ecpf = self
            .extensions
            .iter()
            .find(|(id, _)| *id == EXT_EC_POINT_FORMATS)
            .map(|(_, data)| {
                let mut r = Reader::new(data);
                match r.vec_u8() {
                    Ok(list) => list
                        .iter()
                        .map(|b| b.to_string())
                        .collect::<Vec<_>>()
                        .join("-"),
                    Err(_) => String::new(),
                }
            })
            .unwrap_or_default();
        // Salesforce JA3 的规范串**不带空格**（`v,ciphers,exts,curves,formats`），
        // 与 tls.peet.ws / Scrapfly 等回显工具的 `ja3`/`ja3_hash` 口径一致；
        // 带空格的写法算出来的 md5 与外界对不上，不能用于跨实现对比。
        format!("{},{},{},{},{}", self.legacy_version, ciphers, exts, curves, ecpf)
    }

    pub(crate) fn ja3_hash(&self) -> String {
        hex(&md5(self.ja3_string(true).as_bytes()))
    }

    // ---- 发射 ----

    /// 组装一条完整 ClientHello 握手消息（含 4 字节握手头，不含记录头）。
    ///
    /// `random` 由调用方每次握手现生成（mirror 不复用 random）；`shares` 是
    /// "组 → 公钥"的本次生成结果，顺序由本函数按 `keyshare_groups` 排序，
    /// 因此同一条 spec 每次发射的字节只差 random 与公钥。
    pub(crate) fn build_handshake(
        &self,
        random: &[u8; 32],
        shares: &[(u16, Vec<u8>)],
        cookie: Option<&[u8]>,
    ) -> Vec<u8> {
        self.build_handshake_with(random, shares, cookie, None)
    }

    /// 同上，但可显式限定 key_share 里放哪些组（HelloRetryRequest 之后只放服务端要求的组，
    /// 见 RFC 8446 §4.1.2），并负责把 HRR 的 cookie 补进扩展列表（初始 ClientHello 里
    /// 通常没有 cookie 扩展）。
    pub(crate) fn build_handshake_with(
        &self,
        random: &[u8; 32],
        shares: &[(u16, Vec<u8>)],
        cookie: Option<&[u8]>,
        share_groups: Option<&[u16]>,
    ) -> Vec<u8> {
        self.build_handshake_core(random, shares, cookie, share_groups, &[])
    }

    /// 会话恢复 ClientHello：在镜像结构（扩展顺序/套件/曲线与入站一致）的**末尾**
    /// 追加 Chrome 真实恢复握手中的 `pre_shared_key`（RFC 8446 §4.2.11，必须是最后一个扩展），
    /// 并填写 binder（对截断后的 ClientHello 的 transcript 做 HMAC）。
    ///
    /// 真实 Chrome 159 恢复握手抓包（2026-12-30，resume-capture6/conn2、conn3，本地
    /// OpenSSL 1.3 服务器回 2 张 ticket）：扩展数 19→20，唯一新增项是末尾 0x0029；
    /// 其余扩展（ALPS/ECH-GREASE/keyshare 含 0x11ec+X25519/session_id 32B）保持原样。
    /// **绝不报价 `early_data`**：入站 rustls 未配置 `max_early_data_size`（浏览器→代理
    /// 的恢复握手不带 0x2a），且本端也不转发任何 0-RTT 应用数据；出站自造空 early_data
    /// 会多出 0x2a 并触发 EndOfEarlyData，偏离镜像保真。只保留 1-RTT PSK 恢复。
    pub(crate) fn build_resumption_handshake(
        &self,
        random: &[u8; 32],
        shares: &[(u16, Vec<u8>)],
        ticket: &CachedTicket,
    ) -> MResult<Vec<u8>> {
        self.build_resumption_handshake_with(random, shares, ticket, None, None, &[])
    }

    /// 会话恢复 ClientHello（可用于首次 CH1，也可用于 HelloRetryRequest 之后的 CH2）。
    ///
    /// - `cookie` / `share_groups` 与 [`Self::build_handshake_with`] 同义；HRR 后按需带 cookie、
    ///   只放 HRR 要求的单组 key_share；cookie-only HRR 时两者均为 `None`（沿用 CH1 的 shares）；
    /// - `binder_prefix`：CH1 传空；CH2 传 `message_hash(ClientHello1) || HelloRetryRequest 原文`，
    ///   按 RFC 8446 §4.2.11.2 计算 `HMAC(finished_key, Hash(prefix || Truncate(CH)))`。
    pub(crate) fn build_resumption_handshake_with(
        &self,
        random: &[u8; 32],
        shares: &[(u16, Vec<u8>)],
        ticket: &CachedTicket,
        cookie: Option<&[u8]>,
        share_groups: Option<&[u16]>,
        binder_prefix: &[u8],
    ) -> MResult<Vec<u8>> {
        let (hash, _) = tls13_suite(ticket.suite)?;
        let age = ticket.obfuscated_age_ms(Instant::now());
        let identity_len = 2 + ticket.ticket.len() + 4;
        let mut psk_payload = Vec::with_capacity(2 + identity_len + 2 + 1 + hash.len());
        psk_payload.extend((identity_len as u16).to_be_bytes());
        psk_payload.extend((ticket.ticket.len() as u16).to_be_bytes());
        psk_payload.extend(&ticket.ticket);
        psk_payload.extend(age.to_be_bytes());
        // binders<7..2^16-1>：1 个 binder，binder 长度为套件哈希长度（占位先填零）。
        psk_payload.extend(((1 + hash.len()) as u16).to_be_bytes());
        psk_payload.push(hash.len() as u8);
        psk_payload.extend(std::iter::repeat(0u8).take(hash.len()));
        // PSK 恒为最后一个扩展；不追加 early_data（见 build_resumption_handshake 文档）。
        let extra_exts: Vec<(u16, Vec<u8>)> = vec![(EXT_PRE_SHARED_KEY, psk_payload)];
        let mut hs = self.build_handshake_core(random, shares, cookie, share_groups, &extra_exts);
        fill_psk_binder(&mut hs, hash, &ticket.psk, binder_prefix)?;
        Ok(hs)
    }

    fn build_handshake_core(
        &self,
        random: &[u8; 32],
        shares: &[(u16, Vec<u8>)],
        cookie: Option<&[u8]>,
        share_groups: Option<&[u16]>,
        extra_exts: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let groups: &[u16] = share_groups.unwrap_or(&self.keyshare_groups);
        let mut body = Vec::with_capacity(512);
        body.extend(self.legacy_version.to_be_bytes());
        body.extend(random);
        body.push(self.session_id.len() as u8);
        body.extend(&self.session_id);

        body.extend(((self.cipher_suites.len() * 2) as u16).to_be_bytes());
        for cs in &self.cipher_suites {
            body.extend(cs.to_be_bytes());
        }

        body.push(self.compressions.len() as u8);
        body.extend(&self.compressions);

        let mut exts = Vec::with_capacity(512);
        let mut cookie_written = false;
        for (id, data) in &self.extensions {
            let payload: Vec<u8> = match *id {
                EXT_KEY_SHARE => {
                    let mut inner = Vec::new();
                    let mut entries: Vec<(u16, &[u8])> = Vec::new();
                    for group in groups {
                        if let Some((_, key)) = shares.iter().find(|(g, _)| g == group) {
                            entries.push((*group, key.as_slice()));
                        }
                    }
                    for (group, key) in entries {
                        inner.extend(group.to_be_bytes());
                        inner.extend((key.len() as u16).to_be_bytes());
                        inner.extend(key);
                    }
                    let mut payload = Vec::with_capacity(2 + inner.len());
                    payload.extend((inner.len() as u16).to_be_bytes());
                    payload.extend(inner);
                    payload
                }
                EXT_COOKIE if cookie.is_some() => {
                    cookie_written = true;
                    let c = cookie.unwrap_or_default();
                    let mut payload = Vec::with_capacity(2 + c.len());
                    payload.extend((c.len() as u16).to_be_bytes());
                    payload.extend(c);
                    payload
                }
                // P2-fix（YT502）：入站 ECH 密文的 AAD 覆盖"原始 outer ClientHello"的全部字节
                // （RFC 9180 §7.1 ClientHelloOuterAAD：random/session_id/套件/其余扩展顺序都在
                // 里面）。出站重建 CH 后 random、key_share、扩展顺序必然变化，服务端用同一条密文
                // 解密必然认证失败；实测 Google 对"config_id 命中但密文解不开"直接回
                // `alert(level=2, unexpected_message=10)` 中断连接（浏览器侧表现为 502），并不走
                // RFC 9180 §7.2 的"ECH 拒绝→继续用 outer CH"路径。
                // 这里改为 GREASE 式 ECH：保留扩展 id 与总长度（出站 JA3/JA3N 的 65037 不变），
                // config_id 与密文随机化，服务端按"未知 ECH 配置"忽略（§7.2 正常拒绝路径）。
                EXT_ECH => grease_ech(data, random),
                _ => data.clone(),
            };
            exts.extend(id.to_be_bytes());
            exts.extend((payload.len() as u16).to_be_bytes());
            exts.extend(payload);
        }
        // HRR 的 cookie 在初始 ClientHello 里通常不存在，按 RFC 8446 §4.1.2 追加即可
        // （扩展顺序对服务端解析无意义，只对 JA3 有意义，而重发 hello 不参与指纹对比）。
        if let (Some(c), false) = (cookie, cookie_written) {
            exts.extend(EXT_COOKIE.to_be_bytes());
            exts.extend(((c.len() + 2) as u16).to_be_bytes());
            exts.extend((c.len() as u16).to_be_bytes());
            exts.extend(c);
        }
        for (id, payload) in extra_exts {
            exts.extend(id.to_be_bytes());
            exts.extend((payload.len() as u16).to_be_bytes());
            exts.extend(payload);
        }
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend(exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(HS_CLIENT_HELLO);
        hs.push(((body.len() >> 16) & 0xff) as u8);
        hs.push(((body.len() >> 8) & 0xff) as u8);
        hs.push((body.len() & 0xff) as u8);
        hs.extend(body);
        hs
    }

    /// 把握手消息包成一条 TLS 记录（记录层 version 沿用客户端的）。
    pub(crate) fn wrap_record(&self, handshake: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + handshake.len());
        out.push(RECORD_HANDSHAKE);
        out.extend(self.record_version.to_be_bytes());
        out.extend((handshake.len() as u16).to_be_bytes());
        out.extend(handshake);
        out
    }

    /// 保守版镜像参数：保留作诊断/单测对照，**不参与正常路径与重试链路**。
    /// （重试若换成这份保守 hello 会丢掉 GREASE/ALPS/ECH 等，指纹立刻从 Chrome 变成
    ///   通用 TLS 客户端；`tls_retry` 现改为用同一份 Chrome 镜像 spec 重拨重试。）
    ///
    /// 为什么需要它：镜像 hello 逐字节重放客户端指纹，其中有些内容对"本端要连的那台
    /// 源站/中间盒"未必友好（GREASE 随机值、ECH 密文、compress_certificate、HRR
    /// cookie 等）。首次失败后用只做减法的保守 hello 重试，能覆盖"某台服务器不接受
    /// 指纹里的某个可选扩展"这一类失败，同时保持必需项与顺序不变：
    ///
    /// - 去 GREASE 扩展 / GREASE 密码套件 / GREASE 组（`supported_groups` 载荷同步重写）；
    /// - 去 `cookie`（首连不需要；带旧 HRR cookie 可能被判 `illegal_parameter`）；
    /// - 去 `compress_certificate`（RFC 8879，老服务端可能不认）；
    /// - 去 ECH `0xfe0d`（密文用源站公钥加密，非 ECH 服务端可能回 `illegal_parameter`）。
    ///
    /// 保留：SNI / supported_versions / key_share / signature_algorithms / ALPN /
    /// extended_master_secret 等握手必需项与原有顺序；`key_share` 每次握手仍现生成。
    pub(crate) fn conservative(&self) -> MirrorSpec {
        let mut out = self.clone();
        out.extensions.retain(|(id, _)| {
            !is_grease(*id)
                && !matches!(
                    *id,
                    EXT_COOKIE
                        | EXT_COMPRESS_CERTIFICATE
                        | EXT_ECH
                        | EXT_PRE_SHARED_KEY
                        | EXT_EARLY_DATA
                )
        });
        out.cipher_suites.retain(|cs| !is_grease(*cs));
        out.groups.retain(|g| !is_grease(*g));
        out.keyshare_groups.retain(|g| !is_grease(*g));
        if out.keyshare_groups.is_empty() {
            // 客户端只给了 GREASE 共享（极端定制品）：保留原列表，避免重试时无 key_share。
            out.keyshare_groups = self.keyshare_groups.clone();
        }
        if !out.groups.is_empty() {
            let mut payload = Vec::with_capacity(2 + out.groups.len() * 2);
            payload.extend(((out.groups.len() * 2) as u16).to_be_bytes());
            for group in &out.groups {
                payload.extend(group.to_be_bytes());
            }
            for (id, data) in out.extensions.iter_mut() {
                if *id == EXT_SUPPORTED_GROUPS {
                    *data = payload;
                    break;
                }
            }
        }
        out
    }
}

// ===========================================================================
// 抓取：peek 入站 ClientHello 并在原连接上重放
// ===========================================================================

/// 带前置缓冲的 IO 包装：把 peek 时读走的字节先吐回去，再转到底层连接。
pub(crate) struct Peeked<S> {
    inner: S,
    buf: Vec<u8>,
    off: usize,
}

impl<S> Peeked<S> {
    fn new(inner: S, buf: Vec<u8>) -> Self {
        Self { inner, buf, off: 0 }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Peeked<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.off < me.buf.len() {
            let n = std::cmp::min(out.remaining(), me.buf.len() - me.off);
            let start = me.off;
            out.put_slice(&me.buf[start..start + n]);
            me.off += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut me.inner).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Peeked<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 在 TLS 终止前读走客户端的第一条 ClientHello，并返回可重放同等字节的连接。
///
/// 与 Go `peekClientHello`（`uptls.go:39-95`）逐条对齐：
/// - 只接受首记录是 handshake 的连接；不是 handshake 时返还已读字节并报错，由调用方
///   继续按原路径处理（Go 亦然：错误只影响"有没有 spec"，不影响后续握手的字节）。
/// - 跨记录分片的 ClientHello 会被重组成单记录（记录边界不是指纹维度，
///   Go `uptls.go:76-87` 的注释与实现相同）。
/// - 解析失败时同样返还字节：**入站握手不能因为我们没解析出 spec 而失败**。
pub(crate) async fn peek_client_hello<S>(mut io: S) -> (Peeked<S>, MResult<MirrorSpec>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream: Vec<u8> = Vec::new();
    let mut bodies: Vec<u8> = Vec::new();
    let mut record_version = 0u16;

    for _ in 0..MAX_RECORDS {
        let mut head = [0u8; 5];
        // 逐段读满 5 B 记录头；失败时把已读到的前缀也交回 `stream`——上层还要把
        // `Peeked` 交给 rustls 完成握手，若这里吞掉已消费的字节，后续握手就会从
        // 记录中间开始读而必然失败。
        let mut got = 0usize;
        let mut read_err: Option<MimicError> = None;
        while got < head.len() {
            match io.read(&mut head[got..]).await {
                Ok(0) => {
                    read_err = Some(MimicError::Parse("记录头提前 EOF".into()));
                    break;
                }
                Ok(n) => got += n,
                Err(e) => {
                    read_err = Some(e.into());
                    break;
                }
            }
        }
        stream.extend_from_slice(&head[..got]);
        if let Some(e) = read_err {
            return (Peeked::new(io, stream), Err(e));
        }
        if head[0] != RECORD_HANDSHAKE {
            return (
                Peeked::new(io, stream),
                Err(MimicError::Parse(format!(
                    "首记录不是 handshake（type=0x{:02x}）",
                    head[0]
                ))),
            );
        }
        if record_version == 0 {
            record_version = u16::from_be_bytes([head[1], head[2]]);
        }
        let len = u16::from_be_bytes([head[3], head[4]]) as usize;
        if len == 0 {
            return (
                Peeked::new(io, stream),
                Err(MimicError::Parse("空 TLS 记录".into())),
            );
        }
        // 记录体直接读进 `stream` 的尾部：读失败时按实际读到的字节数截断，
        // 保证"已从 io 消费的字节 == `Peeked` 能回放的字节"。
        let body_start = stream.len();
        stream.resize(body_start + len, 0u8);
        let mut got = 0usize;
        let mut read_err: Option<MimicError> = None;
        while got < len {
            match io.read(&mut stream[body_start + got..]).await {
                Ok(0) => {
                    read_err = Some(MimicError::Parse("记录体提前 EOF".into()));
                    break;
                }
                Ok(n) => got += n,
                Err(e) => {
                    read_err = Some(e.into());
                    break;
                }
            }
        }
        if let Some(e) = read_err {
            stream.truncate(body_start + got);
            return (Peeked::new(io, stream), Err(e));
        }
        bodies.extend_from_slice(&stream[body_start..]);

        if bodies.len() > MAX_HELLO_BODIES {
            return (
                Peeked::new(io, stream),
                Err(MimicError::Parse(format!(
                    "ClientHello 超过 {MAX_HELLO_BODIES} 字节"
                ))),
            );
        }
        if bodies.len() < 4 {
            continue;
        }
        if bodies[0] != HS_CLIENT_HELLO {
            return (
                Peeked::new(io, stream),
                Err(MimicError::Parse(format!(
                    "首个握手消息不是 ClientHello（type=0x{:02x}）",
                    bodies[0]
                ))),
            );
        }
        let hello_len = ((bodies[1] as usize) << 16) | ((bodies[2] as usize) << 8) | bodies[3] as usize;
        if bodies.len() >= 4 + hello_len {
            let spec = MirrorSpec::parse_handshake(record_version, &bodies[..4 + hello_len]);
            return (Peeked::new(io, stream), spec);
        }
    }
    (
        Peeked::new(io, stream),
        Err(MimicError::Parse(format!("{MAX_RECORDS} 条记录内 ClientHello 仍不完整"))),
    )
}

// ===========================================================================
// 每条连接的镜像上下文（ClientHello → 出站 dial 的传递）
// ===========================================================================

tokio::task_local! {
    /// 当前 MITM 请求的 ClientHello 镜像参数。
    ///
    /// 为什么用 task_local 而不是给 `forward` 加参数：`handle_mitm_request` 被
    /// hyper 的 service 闭包调用，而 service 闭包建在 `mitm.rs` 的"每连接一次"位置；
    /// 出站 dial 发生在 `forward`（以及 websocket 分支）里。task_local 让"同一连接内
    /// 的所有请求"共享这份参数，且不改变任何跨模块函数签名。
    ///
    /// **作用域必须套在 service future 上**（`mitm.rs` 的 `service_fn` 闭包内），
    /// 不能只套整条内层连接：hyper 的 h2 服务端把每个流的 service future 交给 executor
    /// 另起 tokio 任务（hyper-1.13.1/src/proto/h2/server.rs:319 →
    /// hyper-util-0.1.21/src/rt/tokio.rs:122 的 `tokio::spawn`），而 tokio task_local
    /// 不跨任务继承——连接级作用域在 h2 上会静默失效（出站退回默认指纹，实测见
    /// docs/H2_P0_FIX.md）；h1 在连接任务内轮询 service future，看不出差异。
    pub(crate) static MIRROR_SPEC: Arc<MirrorSpec>;
}

/// 取当前任务作用域内的镜像参数；不在作用域内（非 MITM 连接）返回 `None`。
pub(crate) fn current_spec() -> Option<Arc<MirrorSpec>> {
    MIRROR_SPEC.try_with(|s| s.clone()).ok()
}

/// 在镜像参数作用域内执行一个 future。
pub(crate) async fn with_spec<F>(spec: Option<Arc<MirrorSpec>>, fut: F) -> F::Output
where
    F: std::future::Future,
{
    match spec {
        Some(spec) => MIRROR_SPEC.scope(spec, fut).await,
        None => fut.await,
    }
}

// ===========================================================================
// 证书校验：复用 rustls 的 webpki 校验器
// ===========================================================================

/// 进程内共享的服务端证书校验器（系统根证书）。
///
/// **只缓存成功**（2026-12-09 真机 502 的根因修复）：
/// `rustls_native_certs::load_native_certs()` 在 Windows 上会偶发返回错误
/// （实测 `failed to open current user certificate store: 拒绝访问。 (os error 5)`），
/// 此时根集为空、校验器构建失败。旧实现把这次 `Err` 和 `Ok` 一起塞进 `Lazy` 永久缓存，
/// 于是该进程之后**每个新 host 的首次镜像握手都失败**并回 502，只有重启才恢复
/// （`docs/TLS_RETRY_FIX.md`）。现在失败不写缓存，下一个请求会重新读取系统根证书。
fn verifier() -> MResult<Arc<WebPkiServerVerifier>> {
    static VERIFIER: std::sync::OnceLock<Arc<WebPkiServerVerifier>> = std::sync::OnceLock::new();

    if let Some(cached) = VERIFIER.get() {
        return Ok(cached.clone());
    }
    let built = build_verifier()?;
    // 并发下可能有两个请求同时构建：以先落者为准，后到者丢弃自己那份（语义等价）。
    let _ = VERIFIER.set(built.clone());
    Ok(VERIFIER.get().cloned().unwrap_or(built))
}

/// 从系统根证书构建校验器（失败不缓存，见 [`verifier`]）。
fn build_verifier() -> MResult<Arc<WebPkiServerVerifier>> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    for err in native.errors {
        zen_core::zlog_warn!("镜像 TLS 读取系统根证书失败一项: {err}");
    }
    build_verifier_from(roots)
}

/// 用给定根集构建校验器；抽出来是为了让"空根集必须报错"可被单测直接验证。
fn build_verifier_from(roots: rustls::RootCertStore) -> MResult<Arc<WebPkiServerVerifier>> {
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), crate::tls::ring_provider())
        .build()
        .map_err(|e| MimicError::Verify(format!("构建 webpki 校验器失败: {e}")))
}

/// 校验完整证书链 + 主机名（与 rustls 默认路径同一套代码）。
fn verify_chain(
    verifier: &WebPkiServerVerifier,
    chain: &[CertificateDer<'static>],
    server_name: &str,
) -> MResult<()> {
    use rustls::client::danger::ServerCertVerifier;

    let end_entity = chain
        .first()
        .ok_or_else(|| MimicError::Verify("源站没有发证书".into()))?;
    let intermediates = &chain[1..];
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|e| MimicError::Verify(format!("非法服务器名 {server_name}: {e}")))?;
    let now = UnixTime::now();
    verifier
        .verify_server_cert(end_entity, intermediates, &name, &[], now)
        .map(|_| ())
        .map_err(|e| MimicError::Verify(format!("证书链校验失败（{server_name}）: {e}")))
}

/// 校验 CertificateVerify / ServerKeyExchange 的签名。
///
/// 算法表直接取 rustls provider 的 `signature_verification_algorithms`，避免自己
/// 维护"TLS 签名方案 ↔ webpki 算法"的映射而漏掉某一档。
/// TLS `Finished` 消息的常量时间比较。
///
/// ring 0.17.14 把整个 `constant_time` 模块标成 deprecated（公开名就是
/// `deprecated_constant_time`，`ring::constant_time` 只是别名），函数实现未变、语义与
/// 安全性等价。换非弃用实现要换掉 ring 或自写常量时间比较，超出本次依赖升级范围
/// （`docs/LIB_AUDIT.md` §3.1④ 已记档）；故全仓库在本函数一处抑制该警告。
#[allow(deprecated)]
fn finished_matches(expected: &[u8], received: &[u8]) -> bool {
    ring::constant_time::verify_slices_are_equal(expected, received).is_ok()
}

fn verify_signature(scheme_id: u16, message: &[u8], cert_der: &[u8], sig: &[u8]) -> MResult<()> {
    use rustls::SignatureScheme;

    // provider 统一取自 `crate::tls`：全仓库唯一接触 ring 后端声明的落点
    // （rustls 0.23.48 起 `ring::default_provider` 已被标 deprecated）。
    static PROVIDER: once_cell::sync::Lazy<std::sync::Arc<rustls::crypto::CryptoProvider>> =
        once_cell::sync::Lazy::new(crate::tls::ring_provider);

    let want = SignatureScheme::from(scheme_id);
    let algs = PROVIDER
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == want)
        .map(|(_, algs)| *algs)
        .ok_or_else(|| {
            MimicError::Unsupported(format!("未支持的签名方案 0x{scheme_id:04x}（无 webpki 映射）"))
        })?;

    let der = CertificateDer::from(cert_der.to_vec());
    let cert = webpki::EndEntityCert::try_from(&der)
        .map_err(|e| MimicError::Verify(format!("解析证书公钥失败: {e}")))?;

    // 同一 scheme 可能对应多条同等算法（例如 RSA-PSS 的各档 salt 长度），逐条试；
    // 只要有一条验过即算通过（是否允许该 scheme 已由上面的 mapping 决定）。
    let mut last_err = String::new();
    for alg in algs {
        match cert.verify_signature(*alg, message, sig) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(MimicError::Verify(format!(
        "握手签名与证书公钥不匹配（scheme 0x{scheme_id:04x}）: {last_err}"
    )))
}

// ===========================================================================
// 记录层
// ===========================================================================

/// 一个方向的记录层密钥状态。
struct RecordCipher {
    key: ring::aead::LessSafeKey,
    iv: [u8; 12],
    seq: u64,
    kind: AeadKind,
    /// TLS 1.2 的 AEAD：GCM 要在记录里显式写 8 字节 nonce，ChaCha20 不写。
    tls12_gcm: bool,
    /// TLS 1.2 的 AAD 要带 seq/type/version/length，TLS 1.3 只带 5 字节记录头。
    aad_mode: AadMode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AadMode {
    Tls13,
    Tls12,
}

impl RecordCipher {
    fn new(kind: AeadKind, key: &[u8], iv: &[u8], tls12_gcm: bool, aad_mode: AadMode) -> MResult<Self> {
        let unbound = ring::aead::UnboundKey::new(kind.alg(), key)
            .map_err(|_| MimicError::Crypto("AEAD 密钥长度非法".into()))?;
        let mut iv12 = [0u8; 12];
        // TLS 1.2 的 ChaCha20 固定 IV 是 12 字节；GCM 是 4 字节 + 8 字节显式 nonce，
        // 这里只把 4 字节固定部分放进 iv，显式部分在 seal/open 时按 seq 生成。
        iv12[..iv.len()].copy_from_slice(iv);
        Ok(Self {
            key: ring::aead::LessSafeKey::new(unbound),
            iv: iv12,
            seq: 0,
            kind,
            tls12_gcm,
            aad_mode,
        })
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        match self.aad_mode {
            // TLS 1.3：iv XOR 左补零的 seq
            AadMode::Tls13 => {
                let seq = self.seq.to_be_bytes();
                for i in 0..8 {
                    nonce[4 + i] ^= seq[i];
                }
            }
            AadMode::Tls12 => {
                if self.tls12_gcm {
                    // 固定 4 字节已在 iv 的 [0..4]；显式 nonce 直接用 seq（写入记录时同值）
                    let seq = self.seq.to_be_bytes();
                    nonce[4..12].copy_from_slice(&seq);
                } else {
                    let seq = self.seq.to_be_bytes();
                    for i in 0..8 {
                        nonce[4 + i] ^= seq[i];
                    }
                }
            }
        }
        nonce
    }

    fn aad(&self, typ: u8, plain_len: usize) -> Vec<u8> {
        match self.aad_mode {
            AadMode::Tls13 => {
                // 记录头：type + 0x0303 + 密文长度（plain + tag）
                let mut aad = Vec::with_capacity(5);
                aad.push(typ);
                aad.extend([0x03, 0x03]);
                aad.extend(((plain_len + 16) as u16).to_be_bytes());
                aad
            }
            AadMode::Tls12 => {
                let mut aad = Vec::with_capacity(13);
                aad.extend(self.seq.to_be_bytes());
                aad.push(typ);
                aad.extend([0x03, 0x03]);
                aad.extend((plain_len as u16).to_be_bytes());
                aad
            }
        }
    }

    /// 加密一条记录，返回记录体（不含 5 字节记录头）。
    fn seal(&mut self, typ: u8, plaintext: &[u8]) -> MResult<Vec<u8>> {
        let nonce = self.nonce();
        let aad = self.aad(typ, plaintext.len());
        let mut sealed = Vec::with_capacity(plaintext.len() + 16);
        sealed.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(aad.as_slice()),
                &mut sealed,
            )
            .map_err(|_| MimicError::Crypto("记录加密失败".into()))?;
        // TLS 1.2 GCM 要求 8 字节显式 nonce 以明文放在密文之前（RFC 5288 §3）。
        let mut body = Vec::with_capacity(8 + sealed.len());
        if self.tls12_gcm {
            body.extend(self.seq.to_be_bytes());
        }
        body.extend(sealed);
        self.seq += 1;
        Ok(body)
    }

    /// 解密一条记录体（含显式 nonce 的形态由 `tls12_gcm` 决定）。
    fn open(&mut self, typ: u8, body: &[u8]) -> MResult<Vec<u8>> {
        let (nonce, payload) = if self.tls12_gcm {
            if body.len() < 8 + 16 {
                return Err(MimicError::Protocol("TLS1.2 GCM 记录过短".into()));
            }
            let mut nonce = self.iv;
            nonce[4..12].copy_from_slice(&body[..8]);
            (nonce, &body[8..])
        } else {
            (self.nonce(), body)
        };
        let plain_len = payload.len().saturating_sub(16);
        let aad = match self.aad_mode {
            AadMode::Tls13 => {
                let mut aad = Vec::with_capacity(5);
                aad.push(typ);
                aad.extend([0x03, 0x03]);
                aad.extend((payload.len() as u16).to_be_bytes());
                aad
            }
            AadMode::Tls12 => {
                let mut aad = Vec::with_capacity(13);
                aad.extend(self.seq.to_be_bytes());
                aad.push(typ);
                aad.extend([0x03, 0x03]);
                aad.extend((plain_len as u16).to_be_bytes());
                aad
            }
        };
        let mut buf = payload.to_vec();
        let plain = self
            .key
            .open_in_place(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(aad.as_slice()),
                &mut buf,
            )
            .map_err(|_| MimicError::Protocol("记录解密/校验失败".into()))?;
        self.seq += 1;
        Ok(plain.to_vec())
    }

    fn _kind(&self) -> AeadKind {
        self.kind
    }
}

// ===========================================================================
// HKDF / PRF 原语
// ===========================================================================

fn hmac(hash: Hash, key: &[u8], data: &[u8]) -> Vec<u8> {
    let alg = match hash {
        Hash::Sha256 => ring::hmac::HMAC_SHA256,
        Hash::Sha384 => ring::hmac::HMAC_SHA384,
    };
    let k = ring::hmac::Key::new(alg, key);
    ring::hmac::sign(&k, data).as_ref().to_vec()
}

fn hkdf_extract(hash: Hash, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hmac(hash, salt, ikm)
}

fn hkdf_expand(hash: Hash, prk: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut i: u8 = 1;
    while out.len() < out_len {
        let mut data = Vec::with_capacity(t.len() + info.len() + 1);
        data.extend_from_slice(&t);
        data.extend_from_slice(info);
        data.push(i);
        t = hmac(hash, prk, &data);
        out.extend_from_slice(&t);
        i = i.wrapping_add(1);
    }
    out.truncate(out_len);
    out
}

/// TLS 1.3 HKDF-Expand-Label（RFC 8446 §7.1）。
fn hkdf_expand_label(hash: Hash, secret: &[u8], label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let mut full_label = b"tls13 ".to_vec();
    full_label.extend_from_slice(label);
    let mut info = Vec::with_capacity(4 + full_label.len() + context.len());
    info.extend((out_len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend(&full_label);
    info.push(context.len() as u8);
    info.extend(context);
    hkdf_expand(hash, secret, &info, out_len)
}

/// TLS 1.3 Derive-Secret（RFC 8446 §7.1）。
fn derive_secret(hash: Hash, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    hkdf_expand_label(hash, secret, label, transcript_hash, hash.len())
}

/// TLS 1.2 PRF：P_hash（RFC 5246 §5）。
fn tls12_prf(hash: Hash, secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut label_seed = label.to_vec();
    label_seed.extend_from_slice(seed);
    let mut out = Vec::with_capacity(out_len);
    let mut a = hmac(hash, secret, &label_seed);
    while out.len() < out_len {
        let mut data = Vec::with_capacity(a.len() + label_seed.len());
        data.extend_from_slice(&a);
        data.extend_from_slice(&label_seed);
        out.extend_from_slice(&hmac(hash, secret, &data));
        a = hmac(hash, secret, &a);
    }
    out.truncate(out_len);
    out
}

// ===========================================================================
// 握手 IO：记录读写 / 握手消息重组 / transcript
// ===========================================================================

struct Conn<S> {
    io: S,
    in_cipher: Option<RecordCipher>,
    out_cipher: Option<RecordCipher>,
    /// 已解密但还没凑成完整握手消息的字节。
    plain: Vec<u8>,
    /// 全部握手消息原文（含 4 字节头），按发送/接收顺序。
    transcript: Vec<u8>,
    /// TLS 1.3：加密记录的外层类型恒为 application_data，真实类型是明文末尾那个
    /// 非零字节（RFC 8446 §5.2），其后的零是填充。
    tls13: bool,
    /// TLS 1.2：是否已收到对端的 ChangeCipherSpec。
    ///
    /// 本端发出 CCS 后 `in_cipher` 就位，但对端（服务端）在发自己的 CCS **之前**
    /// 还会发一条**明文**握手记录——RFC 5077 §3.5 的 NewSessionTicket（tls.peet.ws、
    /// OpenSSL、rustls 都这么发）。所以 1.2 下不能只看 `in_cipher` 就解密：
    /// 对端 CCS 之前的记录一律按明文处理，否则明文票据会被当密文解，
    /// 报「记录解密/校验失败」。
    peer_ccs_received: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    fn new(io: S) -> Self {
        Self {
            io,
            in_cipher: None,
            out_cipher: None,
            plain: Vec::new(),
            transcript: Vec::new(),
            tls13: false,
            peer_ccs_received: false,
        }
    }

    async fn read_record(&mut self) -> MResult<(u8, Vec<u8>)> {
        let mut head = [0u8; 5];
        self.io.read_exact(&mut head).await?;
        let typ = head[0];
        let len = u16::from_be_bytes([head[3], head[4]]) as usize;
        if len > 16384 + 2048 {
            return Err(MimicError::Protocol(format!("TLS 记录过长: {len}")));
        }
        let mut body = vec![0u8; len];
        self.io.read_exact(&mut body).await?;
        // CCS 永远明文（TLS 1.3 的中盒兼容 CCS 也是明文 1 字节）。
        if typ == RECORD_CHANGE_CIPHER_SPEC {
            self.peer_ccs_received = true;
            return Ok((typ, body));
        }
        // TLS 1.2：对端 CCS 之前的记录还是明文（见 `peer_ccs_received` 的说明）。
        // 只有在收到对端 CCS 之后，读方向的记录才由 `in_cipher` 解密。
        if !self.tls13 && !self.peer_ccs_received {
            return Ok((typ, body));
        }
        match self.in_cipher.as_mut() {
            Some(cipher) => {
                let plain = cipher.open(typ, &body)?;
                if self.tls13 {
                    let pos = plain.iter().rposition(|b| *b != 0).ok_or_else(|| {
                        MimicError::Protocol("TLS1.3 记录的明文内层为空".into())
                    })?;
                    let inner = plain[pos];
                    Ok((inner, plain[..pos].to_vec()))
                } else {
                    Ok((typ, plain))
                }
            }
            None => Ok((typ, body)),
        }
    }

    async fn write_record(&mut self, typ: u8, payload: &[u8]) -> MResult<()> {
        let mut out = Vec::with_capacity(payload.len() + 64);
        match self.out_cipher.as_mut() {
            Some(cipher) => {
                // TLS 1.3：明文末尾补内层类型，外层类型恒为 application_data。
                let (outer, mut buf) = if self.tls13 {
                    let mut v = payload.to_vec();
                    v.push(typ);
                    (RECORD_APPLICATION_DATA, v)
                } else {
                    (typ, payload.to_vec())
                };
                let body = cipher.seal(outer, &buf)?;
                out.push(outer);
                out.extend([0x03, 0x03]);
                out.extend((body.len() as u16).to_be_bytes());
                out.extend(body);
            }
            None => {
                out.push(typ);
                out.extend([0x03, 0x01]);
                out.extend((payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
            }
        }
        self.io.write_all(&out).await?;
        self.io.flush().await?;
        Ok(())
    }

    /// 读一条完整握手消息：返回 (类型, 消息体)；同时把消息原文追加进 transcript。
    async fn read_handshake(&mut self) -> MResult<(u8, Vec<u8>)> {
        loop {
            if self.plain.len() >= 4 {
                let len = ((self.plain[1] as usize) << 16)
                    | ((self.plain[2] as usize) << 8)
                    | self.plain[3] as usize;
                if self.plain.len() >= 4 + len {
                    let typ = self.plain[0];
                    let body = self.plain[4..4 + len].to_vec();
                    let raw = self.plain[..4 + len].to_vec();
                    self.plain.drain(..4 + len);
                    self.transcript.extend_from_slice(&raw);
                    return Ok((typ, body));
                }
            }
            let (typ, payload) = self.read_record().await?;
            match typ {
                RECORD_HANDSHAKE => self.plain.extend_from_slice(&payload),
                RECORD_CHANGE_CIPHER_SPEC => continue,
                RECORD_ALERT => {
                    return Err(MimicError::Protocol(format!(
                        "对端发来 alert: {}",
                        describe_alert(&payload)
                    )))
                }
                other => {
                    return Err(MimicError::Protocol(format!(
                        "握手阶段收到意外的记录类型 0x{other:02x}"
                    )))
                }
            }
        }
    }

    /// 发一条握手消息（自动分片到 ≤16 KiB 的记录），并追加进 transcript。
    async fn write_handshake(&mut self, typ: u8, body: &[u8]) -> MResult<()> {
        let mut msg = Vec::with_capacity(4 + body.len());
        msg.push(typ);
        msg.push(((body.len() >> 16) & 0xff) as u8);
        msg.push(((body.len() >> 8) & 0xff) as u8);
        msg.push((body.len() & 0xff) as u8);
        msg.extend_from_slice(body);
        for chunk in msg.chunks(16384) {
            self.write_record(RECORD_HANDSHAKE, chunk).await?;
        }
        self.transcript.extend_from_slice(&msg);
        Ok(())
    }

    fn transcript_hash(&self, hash: Hash) -> Vec<u8> {
        hash.digest(&self.transcript)
    }

    /// 升级读写密钥并重置序号。
    fn set_ciphers(&mut self, read: Option<RecordCipher>, write: Option<RecordCipher>) {
        self.in_cipher = read;
        self.out_cipher = write;
    }
}

fn describe_alert(payload: &[u8]) -> String {
    if payload.len() < 2 {
        return format!("{}", hex(payload));
    }
    let level = payload[0];
    let desc = payload[1];
    let name = match desc {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        120 => "no_application_protocol",
        _ => "unknown",
    };
    format!("level={level} {name}({desc})")
}

// ===========================================================================
// MD5（只用于 JA3 诊断，不参与任何安全判定）
// ===========================================================================

fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];

    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let k = ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32;
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(k).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut out = [0u8; 16];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

// ===========================================================================
// 密钥共享生成与协商
// ===========================================================================

/// 本端为镜像 ClientHello 生成的密钥共享（组 → 公钥字节）。
///
/// 为什么还要 `Grease` 一支：真实 Chrome（以及 uTLS 的 Chrome 预设）会在 key_share 里
/// 塞一个 GREASE 组 + 1 字节填充。Go 原版把 GREASE 也算"可用组"（`uptls.go:184
/// usable()` 里 `isGREASE` 返回 true），uTLS `ApplyPreset` 因此照样生成 GREASE 共享，
/// 出站 hello 比"只放真共享"多 5 字节（实测 551 vs 546）。这里对齐同一形态：
/// GREASE 组生成 1 字节随机填充，不参与协商（服务端永远不会选它）。
enum ShareKey {
    /// 真协商用的临时私钥。
    Ecdh(ring::agreement::EphemeralPrivateKey),
    /// X25519MLKEM768 混合组（RFC 10024，组号 0x11ec）：ML-KEM-768 解封装私钥＋
    /// X25519 临时私钥；`mlkem_public` 是已序列化的 ML-KEM-768 封装公钥（1184 字节）。
    Hybrid {
        mlkem_decap: Box<ml_kem::DecapsulationKey<ml_kem::MlKem768>>,
        mlkem_public: Vec<u8>,
        x25519: ring::agreement::EphemeralPrivateKey,
    },
    /// X25519Kyber768Draft00（draft-tls-westerbaan-xyber768d00-03，组号 0x6399）：
    /// X25519 临时私钥＋草案版 Kyber768 密钥对（NIST 第三轮 Kyber 参考实现的安全修补分支）。
    /// 注意线格式顺序与 RFC 10024 的 0x11ec 相反：客户端共享公钥在前，Kyber 在后。
    HybridKyberDraft00 {
        kyber: Box<safe_pqc_kyber::Keypair>,
        x25519: ring::agreement::EphemeralPrivateKey,
    },
    /// GREASE 占位：只有 1 字节随机填充。
    Grease(Vec<u8>),
}

struct KeyShares {
    /// 每个可用组的临时私钥，按组号索引。
    keys: Vec<(u16, ShareKey)>,
}

impl KeyShares {
    /// 为一组生成共享材料（`generate` 与 HRR 后的 `generate_group` 共用）。
    fn generate_one(group: u16, rng: &ring::rand::SystemRandom) -> MResult<ShareKey> {
        use ring::rand::SecureRandom as _;
        if is_grease(group) {
            // GREASE 共享：1 字节随机填充（uTLS/Chrome 的形态就是 1 字节）。
            let mut fill = [0u8; 1];
            rng.fill(&mut fill)
                .map_err(|_| MimicError::Crypto("生成 GREASE 填充失败".into()))?;
            return Ok(ShareKey::Grease(fill.to_vec()));
        }
        if group == GROUP_X25519_MLKEM768 {
            use ml_kem::kem::{Kem as _, KeyExport as _};
            let (mlkem_decap, mlkem_ek) = ml_kem::MlKem768::generate_keypair();
            let mlkem_public = mlkem_ek.to_bytes().as_slice().to_vec();
            let x25519 = ring::agreement::EphemeralPrivateKey::generate(
                &ring::agreement::X25519,
                rng,
            )
            .map_err(|_| MimicError::Crypto("生成 X25519 临时密钥失败".into()))?;
            return Ok(ShareKey::Hybrid {
                mlkem_decap: Box::new(mlkem_decap),
                mlkem_public,
                x25519,
            });
        }
        if group == GROUP_X25519_KYBER768_DRAFT00 {
            // 草案 §3：密钥对确定性派生自 64 字节种子（前 32 字节 d、后 32 字节 z）。
            // 种子取自 ring 的系统随机源；derive 只接受恰 64 字节，失败路径仅长度不符。
            let mut seed = [0u8; 64];
            rng.fill(&mut seed)
                .map_err(|_| MimicError::Crypto("生成 Kyber768Draft00 密钥种子失败".into()))?;
            let kyber = safe_pqc_kyber::derive(&seed)
                .map_err(|_| MimicError::Crypto("派生 Kyber768Draft00 密钥对失败".into()))?;
            let x25519 = ring::agreement::EphemeralPrivateKey::generate(
                &ring::agreement::X25519,
                rng,
            )
            .map_err(|_| MimicError::Crypto("生成 X25519 临时密钥失败".into()))?;
            return Ok(ShareKey::HybridKyberDraft00 {
                kyber: Box::new(kyber),
                x25519,
            });
        }
        let alg = group_agreement_alg(group).ok_or_else(|| {
            MimicError::Unsupported(format!("密钥共享组 0x{group:04x} 无可用算法"))
        })?;
        let key = ring::agreement::EphemeralPrivateKey::generate(alg, rng)
            .map_err(|_| MimicError::Crypto("生成临时密钥失败".into()))?;
        Ok(ShareKey::Ecdh(key))
    }

    /// 按 spec 的 key_share 请求顺序生成共享。
    fn generate(spec: &MirrorSpec) -> MResult<Self> {
        let rng = ring::rand::SystemRandom::new();
        let mut keys = Vec::new();
        for group in spec.keyshare_groups() {
            keys.push((*group, Self::generate_one(*group, &rng)?));
        }
        Ok(Self { keys })
    }

    /// 公钥列表（按 spec 的 keyshare 顺序）。
    fn public(&self) -> MResult<Vec<(u16, Vec<u8>)>> {
        let mut out = Vec::with_capacity(self.keys.len());
        for (group, key) in &self.keys {
            match key {
                ShareKey::Ecdh(key) => {
                    let pubkey = key
                        .compute_public_key()
                        .map_err(|_| MimicError::Crypto("计算公钥失败".into()))?;
                    out.push((*group, pubkey.as_ref().to_vec()));
                }
                ShareKey::Hybrid {
                    mlkem_public,
                    x25519,
                    ..
                } => {
                    // RFC 10024 §4：客户端共享 = ML-KEM-768 封装公钥(1184) || X25519 公钥(32)。
                    let x_pub = x25519
                        .compute_public_key()
                        .map_err(|_| MimicError::Crypto("计算 X25519 公钥失败".into()))?;
                    let mut pubkey =
                        Vec::with_capacity(mlkem_public.len() + x_pub.as_ref().len());
                    pubkey.extend_from_slice(mlkem_public);
                    pubkey.extend_from_slice(x_pub.as_ref());
                    out.push((*group, pubkey));
                }
                ShareKey::HybridKyberDraft00 { kyber, x25519 } => {
                    // 草案 §3：客户端共享 = X25519 临时公钥(32) || Kyber768 公钥(1184)。
                    let x_pub = x25519
                        .compute_public_key()
                        .map_err(|_| MimicError::Crypto("计算 X25519 公钥失败".into()))?;
                    let kyber_pub: &[u8] = &kyber.public;
                    let mut pubkey = Vec::with_capacity(x_pub.as_ref().len() + kyber_pub.len());
                    pubkey.extend_from_slice(x_pub.as_ref());
                    pubkey.extend_from_slice(kyber_pub);
                    out.push((*group, pubkey));
                }
                ShareKey::Grease(fill) => out.push((*group, fill.clone())),
            }
        }
        Ok(out)
    }

    /// 取出某一组的临时私钥（HRR 之后重新握手时也要用同一套逻辑）。
    fn take(&mut self, group: u16) -> Option<ShareKey> {
        let pos = self.keys.iter().position(|(g, _)| *g == group)?;
        match self.keys.remove(pos).1 {
            // GREASE 组没有私钥；服务端不会选它，走到这里说明服务端行为异常。
            ShareKey::Grease(_) => None,
            key => Some(key),
        }
    }

    fn contains(&self, group: u16) -> bool {
        self.keys.iter().any(|(g, _)| *g == group)
    }
}

/// 本端确实能生成临时共享并完成协商的组；GREASE 只是占位、不算可协商组。
fn group_is_computable(group: u16) -> bool {
    matches!(
        group,
        GROUP_X25519 | GROUP_X25519_MLKEM768 | GROUP_X25519_KYBER768_DRAFT00 | GROUP_P256 | GROUP_P384
    )
}

fn group_agreement_alg(group: u16) -> Option<&'static ring::agreement::Algorithm> {
    match group {
        GROUP_X25519 => Some(&ring::agreement::X25519),
        GROUP_P256 => Some(&ring::agreement::ECDH_P256),
        GROUP_P384 => Some(&ring::agreement::ECDH_P384),
        _ => None,
    }
}

fn agree(
    private: ShareKey,
    group: u16,
    peer_public: &[u8],
) -> MResult<Vec<u8>> {
    if let ShareKey::HybridKyberDraft00 { kyber, x25519 } = private {
        // 草案 §3：服务端共享 = X25519 公钥(32) || Kyber768 密文(1088)，共 1120 字节；
        // 共享密钥 = X25519 共享密钥(32) || Kyber 共享密钥(32)，共 64 字节。
        // 顺序与 RFC 10024（0x11ec）相反：这里 X25519 在前。
        const KYBER768_DRAFT00_CT_LEN: usize = 1088;
        if peer_public.len() != 32 + KYBER768_DRAFT00_CT_LEN {
            return Err(MimicError::Crypto(format!(
                "X25519Kyber768Draft00 服务端共享长度 {} 非法（应为 {}）",
                peer_public.len(),
                32 + KYBER768_DRAFT00_CT_LEN
            )));
        }
        let (x_peer, ct) = peer_public.split_at(32);
        // decapsulate 长度已预先校验；坏密文走隐式拒绝（返回与真实共享不同的 32 字节），不会 panic。
        let kyber_ss = safe_pqc_kyber::decapsulate(ct, &kyber.secret)
            .map_err(|_| MimicError::Crypto("X25519Kyber768Draft00 解封装失败".into()))?;
        let x_peer = ring::agreement::UnparsedPublicKey::new(&ring::agreement::X25519, x_peer);
        let x_ss = ring::agreement::agree_ephemeral(x25519, &x_peer, |secret| secret.to_vec())
            .map_err(|_| MimicError::Crypto("X25519 协商失败（X25519Kyber768Draft00）".into()))?;
        let mut shared = Vec::with_capacity(64);
        shared.extend_from_slice(&x_ss);
        shared.extend_from_slice(&kyber_ss);
        return Ok(shared);
    }
    if let ShareKey::Hybrid {
        mlkem_decap,
        x25519,
        ..
    } = private
    {
        // RFC 10024 §4：服务端共享 = ML-KEM-768 密文(1088) || X25519 公钥(32)，共 1120 字节；
        // 共享密钥 = ML-KEM 共享密钥(32) || X25519 共享密钥(32)，共 64 字节。
        const MLKEM_CT_LEN: usize = 1088;
        if peer_public.len() != MLKEM_CT_LEN + 32 {
            return Err(MimicError::Crypto(format!(
                "X25519MLKEM768 服务端共享长度 {} 非法（应为 {}）",
                peer_public.len(),
                MLKEM_CT_LEN + 32
            )));
        }
        use ml_kem::kem::Decapsulate as _;
        let (ct_bytes, x_peer) = peer_public.split_at(MLKEM_CT_LEN);
        let ct: ml_kem::Ciphertext<ml_kem::MlKem768> = ct_bytes
            .try_into()
            .map_err(|_| MimicError::Crypto("X25519MLKEM768 密文长度非法".into()))?;
        let mlkem_ss = mlkem_decap.decapsulate(&ct);
        let x_peer = ring::agreement::UnparsedPublicKey::new(&ring::agreement::X25519, x_peer);
        let x_ss = ring::agreement::agree_ephemeral(x25519, &x_peer, |secret| secret.to_vec())
            .map_err(|_| MimicError::Crypto("X25519 协商失败（X25519MLKEM768）".into()))?;
        let mut shared = Vec::with_capacity(64);
        shared.extend_from_slice(mlkem_ss.as_slice());
        shared.extend_from_slice(&x_ss);
        return Ok(shared);
    }
    let alg = group_agreement_alg(group)
        .ok_or_else(|| MimicError::Unsupported(format!("密钥共享组 0x{group:04x} 无可用算法")))?;
    let key = match private {
        ShareKey::Ecdh(key) => key,
        ShareKey::Grease(_) | ShareKey::Hybrid { .. } | ShareKey::HybridKyberDraft00 { .. } => {
            return Err(MimicError::Crypto(format!(
                "组 0x{group:04x} 没有可用的 ECDH 私钥"
            )))
        }
    };
    let peer = ring::agreement::UnparsedPublicKey::new(alg, peer_public);
    ring::agreement::agree_ephemeral(key, &peer, |secret| secret.to_vec())
        .map_err(|_| MimicError::Crypto(format!("ECDH 协商失败（组 0x{group:04x}）")))
}

use std::pin::Pin;
use std::task::{Context, Poll};

// ===========================================================================
// 握手消息解析：ServerHello / Certificate / CompressedCertificate
// ===========================================================================

/// 解析过的 ServerHello（TLS 1.2 / 1.3 共用，协议版本另由 supported_versions 判定）。
struct ServerHello {
    random: [u8; 32],
    session_id: Vec<u8>,
    suite: u16,
    extensions: Vec<(u16, Vec<u8>)>,
    legacy_version: u16,
}

impl ServerHello {
    fn ext(&self, id: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(i, _)| *i == id)
            .map(|(_, d)| d.as_slice())
    }

    fn supported_version(&self) -> Option<u16> {
        let data = self.ext(EXT_SUPPORTED_VERSIONS)?;
        if data.len() < 2 {
            return None;
        }
        Some(u16::from_be_bytes([data[0], data[1]]))
    }

    fn is_hello_retry_request(&self) -> bool {
        self.random == HRR_RANDOM
    }
}

fn parse_server_hello(body: &[u8]) -> MResult<ServerHello> {
    let mut r = Reader::new(body);
    let legacy_version = r.u16()?;
    let mut random = [0u8; 32];
    random.copy_from_slice(r.bytes(32)?);
    let session_id = r.vec_u8()?.to_vec();
    let suite = r.u16()?;
    let _compression = r.u8()?;
    let mut extensions = Vec::new();
    if r.remaining() >= 2 {
        let ext_len = r.u16()? as usize;
        let raw = r.bytes(ext_len)?;
        let mut er = Reader::new(raw);
        while er.remaining() > 0 {
            let id = er.u16()?;
            let data = er.vec_u16()?.to_vec();
            extensions.push((id, data));
        }
    }
    Ok(ServerHello {
        random,
        session_id,
        suite,
        extensions,
        legacy_version,
    })
}

/// TLS 1.3 Certificate：context + certificate_list（每项 u24 长度 + DER + u16 扩展）。
fn parse_certificate_13(body: &[u8]) -> MResult<Vec<CertificateDer<'static>>> {
    let mut r = Reader::new(body);
    let _context = r.vec_u8()?;
    let list_len = r.u24()?;
    let list = r.bytes(list_len)?;
    let mut lr = Reader::new(list);
    let mut out = Vec::new();
    while lr.remaining() > 0 {
        let der_len = lr.u24()?;
        let der = lr.bytes(der_len)?.to_vec();
        let ext_len = lr.u16()? as usize;
        let _ = lr.bytes(ext_len)?;
        out.push(CertificateDer::from(der));
    }
    Ok(out)
}

/// TLS 1.2 Certificate：certificate_list（每项 u24 长度 + DER），没有 context 与扩展。
fn parse_certificate_12(body: &[u8]) -> MResult<Vec<CertificateDer<'static>>> {
    let mut r = Reader::new(body);
    let list_len = r.u24()?;
    let list = r.bytes(list_len)?;
    let mut lr = Reader::new(list);
    let mut out = Vec::new();
    while lr.remaining() > 0 {
        let der_len = lr.u24()?;
        out.push(CertificateDer::from(lr.bytes(der_len)?.to_vec()));
    }
    Ok(out)
}

/// CompressedCertificate（RFC 8879）：`algorithm(2) + uncompressed_length(3) +
/// compressed_certificate_message<1..2^24-1>`，**没有** Certificate 消息的 `context` 字段。
fn parse_compressed_certificate(body: &[u8]) -> MResult<Vec<CertificateDer<'static>>> {
    let mut r = Reader::new(body);
    let algorithm = r.u16()?;
    let uncompressed_len = r.u24()?;
    let compressed_len = r.u24()?;
    let data = r.bytes(compressed_len)?;

    let raw = match algorithm {
        // RFC 8879 §3：brotli = 2, zstd = 3（浏览器只发这两档）。
        2 => {
            let mut out = Vec::with_capacity(uncompressed_len);
            let mut decoder = brotli::Decompressor::new(std::io::Cursor::new(data), 4096);
            std::io::Read::read_to_end(&mut decoder, &mut out)
                .map_err(|e| MimicError::Protocol(format!("brotli 解压 Certificate 失败: {e}")))?;
            out
        }
        3 => zstd::stream::decode_all(data)
            .map_err(|e| MimicError::Protocol(format!("zstd 解压 Certificate 失败: {e}")))?,
        other => {
            return Err(MimicError::Unsupported(format!(
                "源站用了本端未支持的证书压缩算法 {other}（RFC 8879）"
            )))
        }
    };
    if raw.len() != uncompressed_len {
        return Err(MimicError::Protocol(format!(
            "解压后长度 {} 与声明的 {uncompressed_len} 不一致",
            raw.len()
        )));
    }
    // 解压内容是否含 4 字节握手头，各家实现有分歧：两种形态都接受。
    let msg = if raw.len() >= 4 && raw[0] == HS_CERTIFICATE {
        &raw[4..]
    } else {
        &raw[..]
    };
    parse_certificate_13(msg).or_else(|_| parse_certificate_12(msg))
}

// ===========================================================================
// TLS 1.3 出站会话恢复缓存（2026-12-30；只在本进程内存中，不落盘）
// ===========================================================================

const TICKET_CACHE_MAX_HOSTS: usize = 128;
const TICKET_CACHE_MAX_PER_HOST: usize = 4;
/// 距过期不足该秒数的票据不再使用（避免网络往返后已过期）。
const TICKET_EXPIRY_SKEW_SECS: u32 = 30;

#[derive(Clone, Debug)]
pub(crate) struct CachedTicket {
    psk: Vec<u8>,
    ticket: Vec<u8>,
    age_add: u32,
    received: Instant,
    lifetime: u32,
    suite: u16,
    #[allow(dead_code)]
    max_early_data: u32,
}

impl CachedTicket {
    fn obfuscated_age_ms(&self, now: Instant) -> u32 {
        let elapsed_ms = now.duration_since(self.received).as_millis();
        let age = elapsed_ms.min(u32::MAX as u128) as u32;
        self.age_add.wrapping_add(age)
    }

    fn usable(&self, now: Instant) -> bool {
        let age = now.duration_since(self.received).as_secs();
        self.lifetime > TICKET_EXPIRY_SKEW_SECS
            && age < u64::from(self.lifetime.saturating_sub(TICKET_EXPIRY_SKEW_SECS))
    }
}

/// 出站票据缓存键＝源站主机名（小写）+ 端口 + 入站镜像 ALPN 列表（票据绑定 ALPN 协商结果）。
fn ticket_cache_key(server_name: &str, port: u16, spec: &MirrorSpec) -> String {
    let mut alpn = Vec::new();
    for proto in &spec.alpn {
        alpn.extend((proto.len() as u16).to_be_bytes());
        alpn.extend(proto);
    }
    format!("{}\n{}\n{}", server_name.to_ascii_lowercase(), port, hex(&alpn))
}

fn outbound_ticket_cache() -> &'static Mutex<HashMap<String, Vec<CachedTicket>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Vec<CachedTicket>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Default)]
struct TicketTakeReport {
    /// 取出后该 host 余量。
    remaining: usize,
    /// 本次清理掉的已过期/到期余量不足票据数。
    expired_removed: usize,
}

/// 取出一张可用票据（单次使用：取出即删除，握手失败也不会被反复重试），并返回缓存观测值。
/// 空列表同时从 map 移除，避免已耗尽的 host 占用 128 项容量。
fn take_cached_ticket_detailed(key: &str) -> (Option<CachedTicket>, TicketTakeReport) {
    let mut map = match outbound_ticket_cache().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let now = Instant::now();
    let Some(list) = map.get_mut(key) else {
        return (None, TicketTakeReport::default());
    };
    let before = list.len();
    list.retain(|t| t.usable(now));
    let expired_removed = before - list.len();
    let ticket = list.pop();
    let remaining = list.len();
    if list.is_empty() {
        map.remove(key);
    }
    (ticket, TicketTakeReport { remaining, expired_removed })
}

fn take_cached_ticket(key: &str) -> Option<CachedTicket> {
    take_cached_ticket_detailed(key).0
}

fn store_cached_ticket(key: String, ticket: CachedTicket) {
    let mut map = match outbound_ticket_cache().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if !map.contains_key(&key) && map.len() >= TICKET_CACHE_MAX_HOSTS {
        if let Some(oldest) = map.iter().min_by_key(|(_, v)| {
            v.iter()
                .map(|t| t.received)
                .min()
                .unwrap_or_else(Instant::now)
        }) {
            let oldest_key = oldest.0.clone();
            map.remove(&oldest_key);
        }
    }
    let list = map.entry(key).or_default();
    list.push(ticket);
    if list.len() > TICKET_CACHE_MAX_PER_HOST {
        let drop_n = list.len() - TICKET_CACHE_MAX_PER_HOST;
        list.drain(..drop_n);
    }
}

/// 会话恢复所需的客户端状态：resumption_master_secret、套件与缓存键。
/// 仅在 TLS1.3 握手成功后存在；TLS1.2（本端不支持 ticket 恢复）为 None。
struct ResumptionState {
    master: Vec<u8>,
    suite: u16,
    cache_key: String,
}

// ===========================================================================
// TLS 1.3 密钥调度（RFC 8446 §7.1）
// ===========================================================================

fn tls13_suite(id: u16) -> MResult<(Hash, AeadKind)> {
    match id {
        TLS13_AES_128_GCM_SHA256 => Ok((Hash::Sha256, AeadKind::Aes128Gcm)),
        TLS13_AES_256_GCM_SHA384 => Ok((Hash::Sha384, AeadKind::Aes256Gcm)),
        TLS13_CHACHA20_POLY1305_SHA256 => Ok((Hash::Sha256, AeadKind::ChaCha20Poly1305)),
        other => Err(MimicError::Unsupported(format!(
            "本端未支持的 TLS 1.3 套件 0x{other:04x}"
        ))),
    }
}

struct Tls13KeySchedule {
    hash: Hash,
    kind: AeadKind,
    master_secret: Vec<u8>,
    client_hs_secret: Vec<u8>,
    server_hs_secret: Vec<u8>,
}

impl Tls13KeySchedule {
    fn new(suite: u16, shared: &[u8], transcript_hash: &[u8]) -> MResult<Self> {
        Self::new_with_psk(suite, shared, transcript_hash, None)
    }

    /// RFC 8446 §7.1：PSK 恢复时 Early Secret = HKDF-Extract(0, PSK)；全新握手 PSK 位置是
    /// Hash.length 个 0 字节。其余派生与全新握手一致（handshake_secret 仍混入 ECDHE 共享）。
    fn new_with_psk(
        suite: u16,
        shared: &[u8],
        transcript_hash: &[u8],
        psk: Option<&[u8]>,
    ) -> MResult<Self> {
        let (hash, kind) = tls13_suite(suite)?;
        let zeros = hash.zero_filled();
        let empty_hash = hash.digest(&[]);
        let early_secret = hkdf_extract(hash, &zeros, psk.unwrap_or(&zeros));
        let derived = derive_secret(hash, &early_secret, b"derived", &empty_hash);
        let handshake_secret = hkdf_extract(hash, &derived, shared);
        let client_hs_secret =
            derive_secret(hash, &handshake_secret, b"c hs traffic", transcript_hash);
        let server_hs_secret =
            derive_secret(hash, &handshake_secret, b"s hs traffic", transcript_hash);
        let derived_2 = derive_secret(hash, &handshake_secret, b"derived", &empty_hash);
        let master_secret = hkdf_extract(hash, &derived_2, &zeros);
        Ok(Self {
            hash,
            kind,
            master_secret,
            client_hs_secret,
            server_hs_secret,
        })
    }

    fn cipher(&self, secret: &[u8]) -> MResult<RecordCipher> {
        let key = hkdf_expand_label(self.hash, secret, b"key", &[], self.kind.key_len());
        let iv = hkdf_expand_label(self.hash, secret, b"iv", &[], 12);
        RecordCipher::new(self.kind, &key, &iv, false, AadMode::Tls13)
    }

    fn finished(&self, base_secret: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        let key = hkdf_expand_label(self.hash, base_secret, b"finished", &[], self.hash.len());
        hmac(self.hash, &key, transcript_hash)
    }

    fn app_secret(&self, label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        derive_secret(self.hash, &self.master_secret, label, transcript_hash)
    }

}

/// HRR 之后的 transcript 前缀：`message_hash(ClientHello1)`（RFC 8446 §4.4.1）。
fn build_message_hash(hash: Hash, handshake: &[u8]) -> Vec<u8> {
    let digest = hash.digest(handshake);
    let mut out = Vec::with_capacity(4 + digest.len());
    out.push(254u8);
    out.push(0);
    out.extend((digest.len() as u16).to_be_bytes());
    out.extend(digest);
    out
}

/// RFC 8446 §4.2.11.2：`binder = HMAC(finished_key, Hash(transcript_prefix || Truncate(CH)))`。
/// `transcript_prefix` = CH1 时为空；HRR 后的 CH2 为 `message_hash(CH1) || HRR 原文`。
fn compute_psk_binder(
    hash: Hash,
    psk: &[u8],
    transcript_prefix: &[u8],
    truncated_hello: &[u8],
) -> Vec<u8> {
    let zeros = hash.zero_filled();
    let early_secret = hkdf_extract(hash, &zeros, psk);
    let empty_hash = hash.digest(&[]);
    let binder_key = derive_secret(hash, &early_secret, b"res binder", &empty_hash);
    let finished_key = hkdf_expand_label(hash, &binder_key, b"finished", &[], hash.len());
    let mut input = Vec::with_capacity(transcript_prefix.len() + truncated_hello.len());
    input.extend_from_slice(transcript_prefix);
    input.extend_from_slice(truncated_hello);
    hmac(hash, &finished_key, &hash.digest(&input))
}

/// 就地把单 identity／单 binder 的 ClientHello 末尾全零占位替换为真实 binder。
/// 截断口径：去掉末尾 binders 向量整体（2B 列表长度 + 1B binder 长度 + hash.len() 字节 binder），
/// 握手头里的整条 CH 长度保持不变。
fn fill_psk_binder(hs: &mut [u8], hash: Hash, psk: &[u8], transcript_prefix: &[u8]) -> MResult<()> {
    let binder_tail = 2 + 1 + hash.len();
    if hs.len() < binder_tail + 4 {
        return Err(MimicError::Crypto("ClientHello 过短，无法计算 PSK binder".into()));
    }
    let split = hs.len() - binder_tail;
    let binder = compute_psk_binder(hash, psk, transcript_prefix, &hs[..split]);
    hs[split + 3..].copy_from_slice(&binder);
    Ok(())
}

fn random_32() -> MResult<[u8; 32]> {
    let mut out = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut out)
        .map_err(|_| MimicError::Crypto("系统随机数生成失败".into()))?;
    Ok(out)
}

// ===========================================================================
// 握手 IO 的补充操作（明文记录 / 原始握手消息）
// ===========================================================================

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    /// 写一条**不加密**的记录，可指定记录层版本（TLS 1.2 的 CKE/CCS 要 0x0303）。
    async fn write_cleartext_record(&mut self, typ: u8, version: u16, payload: &[u8]) -> MResult<()> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(typ);
        out.extend(version.to_be_bytes());
        out.extend((payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        self.io.write_all(&out).await?;
        self.io.flush().await?;
        Ok(())
    }

    /// 写一条**不加密**的握手消息（TLS 1.2 的 ClientKeyExchange 用）。
    async fn write_cleartext_handshake(&mut self, typ: u8, body: &[u8]) -> MResult<()> {
        let mut msg = Vec::with_capacity(4 + body.len());
        msg.push(typ);
        msg.push(((body.len() >> 16) & 0xff) as u8);
        msg.push(((body.len() >> 8) & 0xff) as u8);
        msg.push((body.len() & 0xff) as u8);
        msg.extend_from_slice(body);
        for chunk in msg.chunks(16384) {
            self.write_cleartext_record(RECORD_HANDSHAKE, 0x0303, chunk).await?;
        }
        self.transcript.extend_from_slice(&msg);
        Ok(())
    }

    /// 写一条已带 4 字节握手头的消息（HRR 后的 ClientHello2），并记进 transcript。
    async fn write_handshake_raw(&mut self, msg: &[u8]) -> MResult<()> {
        for chunk in msg.chunks(16384) {
            // RFC 8446 §5.1：除初始 ClientHello 外，TLS1.3 明文记录 legacy_record_version=0x0303。
            self.write_cleartext_record(RECORD_HANDSHAKE, 0x0303, chunk).await?;
        }
        self.transcript.extend_from_slice(msg);
        Ok(())
    }
}

impl KeyShares {
    /// 只为一组生成临时密钥（HRR 之后重发 ClientHello2 用）。
    fn generate_group(group: u16) -> MResult<Self> {
        let rng = ring::rand::SystemRandom::new();
        let key = Self::generate_one(group, &rng)?;
        Ok(Self {
            keys: vec![(group, key)],
        })
    }
}

impl From<MimicError> for io::Error {
    fn from(e: MimicError) -> Self {
        match e {
            MimicError::Io(e) => e,
            other => io::Error::other(other.to_string()),
        }
    }
}

// ===========================================================================
// 对外入口：镜像握手
// ===========================================================================

/// 用入站 ClientHello 的指纹（`spec`）完成一次出站 TLS 握手，返回明文流。
///
/// 与 Go `dialWithHello`（`uptls.go:280-295`）对齐：不降级、不重试；本函数返回 `Err`
/// 时调用方按 502 处理（同 Go `dialUpstreamMimicTLS` 失败即失败）。
pub(crate) async fn connect<S>(
    io: S,
    spec: &MirrorSpec,
    server_name: &str,
    port: u16,
) -> MResult<MirrorStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let verifier = verifier()?;
    let mut conn = Conn::new(io);
    let random = random_32()?;
    let mut shares = KeyShares::generate(spec)?;
    let cache_key = ticket_cache_key(server_name, port, spec);
    // 单次使用：取出即从缓存删除；若远端拒绝票据/握手失败，下一次重试自动退回完整握手。
    // 只在入站浏览器本身带 PSK（真实恢复）时出站才尝试恢复；入站全新则出站也全新。
    let (cached_ticket, take_report) = if spec.saw_psk {
        take_cached_ticket_detailed(&cache_key)
    } else {
        (None, TicketTakeReport::default())
    };
    match (&cached_ticket, spec.saw_psk) {
        (Some(ticket), _) => {
            zlog_info!("[hello] 源站票据缓存命中 host={server_name} port={port} ticket_len={} remaining={} expired_removed={}", ticket.ticket.len(), take_report.remaining, take_report.expired_removed);
        }
        (None, true) => {
            zlog_info!("[hello] 入站为恢复握手但源站票据缓存无可用项 host={server_name} port={port} remaining=0 expired_removed={}，出站退回完整握手", take_report.expired_removed);
        }
        (None, false) => {}
    }
    let mut psk_offered = false;
    let publics = shares.public()?;
    let mut ch = match &cached_ticket {
        Some(ticket) => match spec.build_resumption_handshake(&random, &publics, ticket) {
            Ok(hs) => {
                psk_offered = true;
                zlog_info!(
                    "[hello] 出站尝试 TLS1.3 会话恢复 host={server_name} port={port} ticket_len={}",
                    ticket.ticket.len()
                );
                hs
            }
            Err(e) => {
                zlog_info!("[hello] 构造会话恢复 ClientHello 失败，退回完整握手: {e}");
                spec.build_handshake(&random, &publics, None)
            }
        },
        None => spec.build_handshake(&random, &publics, None),
    };
    conn.transcript.extend_from_slice(&ch);
    conn.write_record(RECORD_HANDSHAKE, &ch).await?;

    let mut hrr_count = 0u8;
    let mut hrr_suite: Option<u16> = None;
    let sh = loop {
        let (typ, body) = conn.read_handshake().await?;
        if typ != HS_SERVER_HELLO {
            return Err(MimicError::Protocol(format!(
                "握手首条消息不是 ServerHello（type=0x{typ:02x}）"
            )));
        }
        let sh = parse_server_hello(&body)?;
        if !sh.is_hello_retry_request() {
            break sh;
        }

        // ---- HelloRetryRequest（RFC 8446 §4.1.4）----
        hrr_count += 1;
        if hrr_count > 1 {
            return Err(MimicError::Protocol("收到第二次 HelloRetryRequest".into()));
        }
        if sh.supported_version() != Some(0x0304) {
            return Err(MimicError::Protocol(format!(
                "HelloRetryRequest 的 supported_versions 非 TLS1.3（0x{:04x}）",
                sh.supported_version().unwrap_or(0)
            )));
        }
        if sh.session_id != spec.session_id {
            return Err(MimicError::Protocol(
                "HelloRetryRequest 未回显 ClientHello1 的 session_id".into(),
            ));
        }
        if !spec.cipher_suites().contains(&sh.suite) {
            return Err(MimicError::Protocol(format!(
                "HelloRetryRequest 所选套件 0x{:04x} 不在 ClientHello1 报价内",
                sh.suite
            )));
        }
        let (hrr_hash, _) = tls13_suite(sh.suite)?;
        // cookie 扩展体是 u16 长度前缀 + 原始 cookie；传给构建器的是去掉前缀的原始值，
        // build_handshake_core 会自行补 u16 长度，避免双重前缀。
        let cookie: Option<Vec<u8>> = match sh.ext(EXT_COOKIE) {
            None => None,
            Some(data) => {
                let mut cr = Reader::new(data);
                let c = cr.vec_u16()?.to_vec();
                if cr.remaining() != 0 {
                    return Err(MimicError::Protocol(
                        "HelloRetryRequest cookie 扩展存在尾随字节".into(),
                    ));
                }
                if c.is_empty() {
                    return Err(MimicError::Protocol("HelloRetryRequest cookie 为空".into()));
                }
                Some(c)
            }
        };
        let requested_group: Option<u16> = match sh.ext(EXT_KEY_SHARE) {
            None => None,
            Some(data) => {
                // RFC 8446 §4.2.8：KeyShareHelloRetryRequest 为 struct { NamedGroup selected_group; }，
                // 扩展体恰好 2 字节组号，没有 key_exchange 长度字段。
                if data.len() != 2 {
                    return Err(MimicError::Protocol(format!(
                        "HelloRetryRequest key_share 长度非法: {}", data.len()
                    )));
                }
                let g = u16::from_be_bytes([data[0], data[1]]);
                // RFC 8446 §4.2.8 两项 MUST：所选组必须在 CH1 的 supported_groups 内，
                // 且不得是 CH1 的 key_share 已发送过的组（无 cookie 例外）。
                if !spec.groups().contains(&g) {
                    return Err(MimicError::Protocol(format!(
                        "HelloRetryRequest 所选组 0x{g:04x} 不在 ClientHello1 的 supported_groups 内"
                    )));
                }
                if spec.keyshare_groups().contains(&g) {
                    return Err(MimicError::Protocol(format!(
                        "HelloRetryRequest 所选组 0x{g:04x} 已在 ClientHello1 的 key_share 中发送"
                    )));
                }
                // 混合组 0x11ec / 0x6399 不走 group_agreement_alg，但 KeyShares::generate_group/agree 已支持；
                // HRR 校验必须与生成能力同表，否则会误拒服务端对已广告混合组的 CH2 请求。
                if !group_is_computable(g) {
                    return Err(MimicError::Unsupported(format!(
                        "HelloRetryRequest 要求本端不支持的组 0x{g:04x}"
                    )));
                }
                Some(g)
            }
        };
        if requested_group.is_none() && cookie.is_none() {
            return Err(MimicError::Protocol(
                "HelloRetryRequest 既未要求新 key_share 也未带 cookie".into(),
            ));
        }
        if let Some(g) = requested_group {
            zlog_info!(
                "[hello] 收到 HelloRetryRequest host={server_name} port={port} 要求新 key_share 组=0x{g:04x} has_cookie={}",
                cookie.is_some()
            );
        }
        // transcript = message_hash(ClientHello1) || HelloRetryRequest
        let hrr_raw = conn.transcript[ch.len()..].to_vec();
        let mut prefix = build_message_hash(hrr_hash, &ch);
        prefix.extend_from_slice(&hrr_raw);
        conn.transcript = prefix;
        hrr_suite = Some(sh.suite);

        let share_groups_vec: Option<Vec<u16>> = requested_group.map(|g| vec![g]);
        if let Some(g) = requested_group {
            shares = KeyShares::generate_group(g)?;
        }
        let publics = shares.public()?;
        // RFC 8446 §4.1.4：HRR 后仅保留与所选套件哈希一致的 PSK；同哈希时在
        // 同一连接上按 message_hash(CH1) || HRR || Truncate(CH2) 重算 binder，
        // CH2 不再携带 early_data（§4.2.10），只改 key_share／cookie／PSK 尾部。
        let psk_matches_hrr = match &cached_ticket {
            Some(ticket) => tls13_suite(ticket.suite)?.0 == hrr_hash,
            None => false,
        };
        if let Some(ticket) = cached_ticket.as_ref().filter(|_| psk_matches_hrr) {
            match spec.build_resumption_handshake_with(
                &random,
                &publics,
                ticket,
                cookie.as_deref(),
                share_groups_vec.as_deref(),
                &conn.transcript,
            ) {
                Ok(hs) => {
                    psk_offered = true;
                    zlog_info!(
                        "[hello] 会话恢复 ClientHello 收到 HelloRetryRequest：同连接按 PSK 重算 binder host={server_name} port={port} group={:?} cookie_len={}",
                        requested_group,
                        cookie.as_ref().map(|c| c.len()).unwrap_or(0)
                    );
                    ch = hs;
                }
                Err(e) => {
                    psk_offered = false;
                    zlog_info!(
                        "[hello] HRR 后构造 PSK ClientHello2 失败，改为完整握手 CH2 host={server_name} port={port}: {e}"
                    );
                    ch = spec.build_handshake_with(
                        &random,
                        &publics,
                        cookie.as_deref(),
                        share_groups_vec.as_deref(),
                    );
                }
            }
        } else {
            if cached_ticket.is_some() && !psk_matches_hrr {
                zlog_info!(
                    "[hello] HRR 所选套件哈希与票据套件不一致，CH2 放弃 PSK 改完整握手 host={server_name} port={port} hrr_suite=0x{:04x}",
                    sh.suite
                );
            }
            psk_offered = false;
            ch = spec.build_handshake_with(
                &random,
                &publics,
                cookie.as_deref(),
                share_groups_vec.as_deref(),
            );
        }
        conn.write_handshake_raw(&ch).await?;
    };

    let is_tls13 = sh.supported_version() == Some(0x0304);
    if hrr_suite.is_some() && !is_tls13 {
        return Err(MimicError::Protocol(
            "HelloRetryRequest 后 ServerHello 未协商 TLS1.3".into(),
        ));
    }
    if is_tls13 {
        if let Some(expected) = hrr_suite {
            if sh.suite != expected {
                return Err(MimicError::Protocol(format!(
                    "ServerHello 套件 0x{:04x} 与 HelloRetryRequest 所选 0x{expected:04x} 不一致",
                    sh.suite
                )));
            }
        }
        let ks_data = sh
            .ext(EXT_KEY_SHARE)
            .ok_or_else(|| MimicError::Protocol("TLS1.3 ServerHello 缺 key_share".into()))?;
        let mut r = Reader::new(ks_data);
        let group = r.u16()?;
        let n = r.u16()? as usize;
        let peer_public = r.bytes(n)?.to_vec();
        zlog_info!(
            "[hello] 出站 TLS1.3 ServerHello 选定 key_share 组 host={server_name} port={port} group=0x{group:04x} after_hrr={}",
            hrr_suite.is_some()
        );
        let private = shares.take(group).ok_or_else(|| {
            MimicError::Protocol(format!(
                "服务端选了本端未发送密钥共享的组 0x{group:04x}"
            ))
        })?;
        let shared = agree(private, group, &peer_public)?;
        let (hash, _) = tls13_suite(sh.suite)?;
        let th_sh = conn.transcript_hash(hash);
        let resumed = sh.ext(EXT_PRE_SHARED_KEY).is_some();
        if resumed && !psk_offered {
            return Err(MimicError::Protocol(
                "源站选择了本端未提供的 PSK identity".into(),
            ));
        }
        let psk_for_schedule = if resumed {
            let selected = sh
                .ext(EXT_PRE_SHARED_KEY)
                .map(|d| {
                    if d.len() != 2 {
                        return Err(MimicError::Protocol(
                            "ServerHello pre_shared_key 扩展长度非 2".into(),
                        ));
                    }
                    Ok(u16::from_be_bytes([d[0], d[1]]))
                })
                .transpose()?
                .unwrap_or(1);
            let ticket = cached_ticket.as_ref().ok_or_else(|| {
                MimicError::Protocol("源站选择了本端未提供的 PSK identity".into())
            })?;
            if selected != 0 {
                return Err(MimicError::Protocol(format!(
                    "ServerHello 选中的 PSK identity={selected} 超出本端提供的 1 个"
                )));
            }
            Some(ticket.psk.clone())
        } else {
            None
        };
        if psk_offered && !resumed {
            zlog_info!(
                "[hello] 源站未接受出站 PSK（declined），按完整握手继续 host={server_name} port={port} suite=0x{:04x}",
                sh.suite
            );
        }
        let ks = Tls13KeySchedule::new_with_psk(
            sh.suite,
            &shared,
            &th_sh,
            psk_for_schedule.as_deref(),
        )?;
        conn.tls13 = true;
        let read = ks.cipher(&ks.server_hs_secret)?;
        let write = ks.cipher(&ks.client_hs_secret)?;
        conn.set_ciphers(Some(read), Some(write));
        if resumed {
            zlog_info!(
                "[hello] 出站 TLS1.3 会话恢复成功 host={server_name} port={port} suite=0x{:04x}",
                sh.suite
            );
        }
        tls13_finish(
            conn,
            spec,
            server_name,
            &verifier,
            sh.suite,
            ks,
            cache_key,
        )
        .await
    } else {
        let _ = &sh.session_id;
        tls12_finish(conn, server_name, &verifier, sh, &random).await
    }
}

/// 解析 ALPN 扩展体（`u16` 列表长度 + 每项 `u8` 长度），只放行本端能说的协议。
///
/// `None`＝没有 ALPN 扩展。本端只会说 `h2` 与 `http/1.1`（P1 起点：出站协议跟随
/// 入站协商，镜像 ALPN 不再摘 h2），其他协议（如 `h3`）直接报协议错误。
fn parse_server_alpn(data: Option<&[u8]>) -> MResult<Option<Vec<u8>>> {
    let Some(data) = data else {
        return Ok(None);
    };
    let mut ar = Reader::new(data);
    let list = ar.vec_u16()?;
    let mut lr = Reader::new(list);
    let mut chosen = None;
    while lr.remaining() > 0 {
        let proto = lr.vec_u8()?;
        if proto != b"h2" && proto != b"http/1.1" {
            return Err(MimicError::Protocol(format!(
                "源站协商了本端不支持的 ALPN {:?}",
                String::from_utf8_lossy(proto)
            )));
        }
        chosen = Some(proto.to_vec());
    }
    Ok(chosen)
}

/// TLS 1.3 EncryptedExtensions 的解析结果。
struct EncryptedExtensions {
    /// 源站选中的 ALPN（`None`＝没回 ALPN）。
    alpn: Option<Vec<u8>>,
    /// 源站是否回了 application_settings（ALPS）及其使用的扩展码点。
    alps: Option<u16>,
}

/// 解析 TLS 1.3 EncryptedExtensions：ALPN 与 ALPS 应答。
///
/// P1 起出站协议跟随入站协商：镜像 ALPN 已与入站客户端一致（不再摘 h2），源站选
/// `h2` 就走 h2 出站，选 `http/1.1` 就走 h1。其他协议本端说不了，仍按协议错误失败。
///
/// ALPS（application_settings）：客户端在 ClientHello 里枚举支持 ALPS 的 ALPN
/// 协议，源站在 EncryptedExtensions 回 application_settings 后，客户端**必须**在
/// 服务端 Finished 之后、自己 Finished 之前回一条客户端 EncryptedExtensions
/// （见 `tls13_finish`）。不回会被 BoringSSL 源站判 unexpected_message。
fn check_encrypted_extensions(body: &[u8]) -> MResult<EncryptedExtensions> {
    let mut r = Reader::new(body);
    let total = r.u16()? as usize;
    let raw = r.bytes(total)?;
    let mut er = Reader::new(raw);
    let mut negotiated = None;
    let mut alps = None;
    while er.remaining() > 0 {
        let id = er.u16()?;
        let data = er.vec_u16()?;
        if id == EXT_ALPN {
            negotiated = parse_server_alpn(Some(data))?;
        } else if id == EXT_APPLICATION_SETTINGS || id == EXT_APPLICATION_SETTINGS_OLD {
            alps = Some(id);
        } else if id == EXT_EARLY_DATA {
            // 本端从不报价 early_data，源站无权回接受应答（无论空或非空）。
            return Err(MimicError::Protocol(
                "源站返回 early_data 接受应答，但本端未提供 0-RTT early_data".into(),
            ));
        }
    }
    Ok(EncryptedExtensions {
        alpn: negotiated,
        alps,
    })
}

/// TLS 1.3 服务端 flight：EncryptedExtensions / Certificate / CertificateVerify /
/// Finished，然后发客户端 Finished 并切到应用流量密钥。
async fn tls13_finish<S>(
    mut conn: Conn<S>,
    spec: &MirrorSpec,
    server_name: &str,
    verifier: &WebPkiServerVerifier,
    suite: u16,
    ks: Tls13KeySchedule,
    ticket_cache_key: String,
) -> MResult<MirrorStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !spec.cipher_suites().contains(&suite) {
        return Err(MimicError::Protocol(format!(
            "服务端选了客户端未提供的套件 0x{suite:04x}"
        )));
    }
    let hash = ks.hash;
    let mut leaf: Option<Vec<u8>> = None;
    let mut want_client_cert = false;
    // P1：源站 ALPN 决定出站协议（h2/h1），交给 `MirrorStream::alpn_protocol` 读取。
    let mut negotiated_alpn: Option<Vec<u8>> = None;
    // 源站回了 ALPS 时记下其码点，用于回客户端 EncryptedExtensions。
    let mut alps_ack: Option<u16> = None;

    loop {
        let th_before = conn.transcript_hash(hash);
        let (typ, body) = conn.read_handshake().await?;
        zlog_debug!(
            "[hello] TLS1.3 服务端握手消息 host={server_name} typ=0x{typ:02x} len={} head={}",
            body.len(),
            hex(&body[..body.len().min(16)])
        );
        match typ {
            HS_ENCRYPTED_EXTENSIONS => {
                let ee = check_encrypted_extensions(&body)?;
                negotiated_alpn = ee.alpn;
                alps_ack = ee.alps;
            }
            // 源站要客户端证书：本端没有，按 RFC 8446 §4.4.2 发空 Certificate。
            HS_CERTIFICATE_REQUEST => want_client_cert = true,
            HS_CERTIFICATE => {
                let chain = parse_certificate_13(&body)?;
                verify_chain(verifier, &chain, server_name)?;
                leaf = chain.first().map(|c| c.as_ref().to_vec());
            }
            HS_COMPRESSED_CERTIFICATE => {
                let chain = parse_compressed_certificate(&body)?;
                verify_chain(verifier, &chain, server_name)?;
                leaf = chain.first().map(|c| c.as_ref().to_vec());
            }
            HS_CERTIFICATE_STATUS => {}
            HS_CERTIFICATE_VERIFY => {
                let mut r = Reader::new(&body);
                let scheme = r.u16()?;
                let sig = r.vec_u16()?.to_vec();
                let der = leaf.as_deref().ok_or_else(|| {
                    MimicError::Protocol("CertificateVerify 之前没有收到证书".into())
                })?;
                // 签名内容 = 64 个 0x20 + 标签 + 0x00 + transcript_hash(CH..Certificate)
                let mut signed = Vec::with_capacity(64 + 33 + th_before.len());
                signed.extend(std::iter::repeat(0x20u8).take(64));
                signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
                signed.push(0x00);
                signed.extend_from_slice(&th_before);
                verify_signature(scheme, &signed, der, &sig)?;
            }
            HS_FINISHED => {
                let expected = ks.finished(&ks.server_hs_secret, &th_before);
                if !finished_matches(&expected, &body) {
                    return Err(MimicError::Verify("TLS1.3 服务端 Finished 校验失败".into()));
                }
                break;
            }
            other => {
                return Err(MimicError::Protocol(format!(
                    "TLS1.3 握手出现意外消息 0x{other:02x}"
                )))
            }
        }
    }

    // 应用流量密钥的 transcript 口径＝**服务端 Finished 之后**（RFC 8446 §7.1：
    // `[sender]_application_traffic_secret_0` 用 ServerFinished 处的 transcript hash）。
    // 必须在写客户端 EncryptedExtensions / Certificate / Finished **之前**取。
    let th_app = conn.transcript_hash(hash);

    if let Some(codepoint) = alps_ack {
        // ALPS：只有客户端 ClientHello 提供过该码点，源站才允许应答；应答后客户端
        // 必须回一条客户端 EncryptedExtensions：u16 扩展总长 + [u16 码点 + u16 长度 + 数据]。
        // Chrome for HTTP/2 的本地应用设置数据为空（Chromium http_network_session.cc：
        // `application_settings_[NextProto::kProtoHTTP2] = {}`），因此 body 为
        // `00 04 <码点> 00 00`。
        let offered = spec
            .extensions
            .iter()
            .any(|(id, _)| (*id == EXT_APPLICATION_SETTINGS || *id == EXT_APPLICATION_SETTINGS_OLD) && *id == codepoint);
        if !offered {
            return Err(MimicError::Protocol(format!(
                "源站回了客户端未提供的 application_settings 码点 0x{codepoint:04x}"
            )));
        }
        let mut body = Vec::with_capacity(6);
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&codepoint.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        conn.write_handshake(HS_ENCRYPTED_EXTENSIONS, &body).await?;
        zlog_info!(
            "[hello] ALPS 应答：host={server_name} 码点=0x{codepoint:04x}，已发送客户端 EncryptedExtensions"
        );
    }

    if want_client_cert {
        conn.write_handshake(HS_CERTIFICATE, &[0x00, 0x00, 0x00, 0x00])
            .await?;
    }
    let th = conn.transcript_hash(hash);
    let client_finished = ks.finished(&ks.client_hs_secret, &th);
    conn.write_handshake(HS_FINISHED, &client_finished).await?;
    // RFC 8446 §7.1：resumption_master_secret = Derive-Secret(Master Secret, "res master",
    // ClientHello...client Finished)，必须在客户端 Finished 写入 transcript 之后计算。
    let th_res = conn.transcript_hash(hash);
    let resumption_master_secret = ks.app_secret(b"res master", &th_res);

    let client_ap = ks.app_secret(b"c ap traffic", &th_app);
    let server_ap = ks.app_secret(b"s ap traffic", &th_app);
    let read = ks.cipher(&server_ap)?;
    let write = ks.cipher(&client_ap)?;
    conn.set_ciphers(Some(read), Some(write));
    Ok(MirrorStream::new(
        conn,
        true,
        hash,
        ks.kind,
        server_ap,
        client_ap,
        negotiated_alpn,
        Some(ResumptionState {
            master: resumption_master_secret,
            suite,
            cache_key: ticket_cache_key,
        }),
    ))
}

/// TLS 1.2 服务端 flight：Certificate / ServerKeyExchange / ServerHelloDone，
/// 然后 ClientKeyExchange / CCS / Finished，最后校验服务端 Finished。
async fn tls12_finish<S>(
    mut conn: Conn<S>,
    server_name: &str,
    verifier: &WebPkiServerVerifier,
    sh: ServerHello,
    client_random: &[u8; 32],
) -> MResult<MirrorStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let suite = Tls12Suite::from_id(sh.suite).ok_or_else(|| {
        MimicError::Unsupported(format!(
            "本端未支持的 TLS1.2 套件 0x{:04x}（只支持 ECDHE+AEAD）",
            sh.suite
        ))
    })?;
    let hash = suite.hash();
    let kind = suite.aead();

    let mut leaf: Option<Vec<u8>> = None;
    let mut group: Option<u16> = None;
    let mut peer_point: Option<Vec<u8>> = None;

    loop {
        let (typ, body) = conn.read_handshake().await?;
        match typ {
            HS_CERTIFICATE => {
                let chain = parse_certificate_12(&body)?;
                verify_chain(verifier, &chain, server_name)?;
                leaf = chain.first().map(|c| c.as_ref().to_vec());
            }
            HS_CERTIFICATE_STATUS => {}
            HS_SERVER_KEY_EXCHANGE => {
                let mut r = Reader::new(&body);
                let curve_type = r.u8()?;
                if curve_type != 0x03 {
                    return Err(MimicError::Unsupported(format!(
                        "TLS1.2 ServerKeyExchange 不是 named_curve（curve_type={curve_type}）"
                    )));
                }
                let g = r.u16()?;
                let n = r.u8()? as usize;
                let point = r.bytes(n)?.to_vec();
                // 签名前的参数长度：曲线类型 + 组 + 公钥，签名覆盖
                // client_random||server_random||这部分（RFC 4492 §5.4）。
                let params_len = body.len() - r.remaining();
                let scheme = r.u16()?;
                let sig = r.vec_u16()?.to_vec();
                let der = leaf.as_deref().ok_or_else(|| {
                    MimicError::Protocol("ServerKeyExchange 之前没有收到证书".into())
                })?;
                let mut signed = Vec::with_capacity(64 + params_len);
                signed.extend_from_slice(client_random);
                signed.extend_from_slice(&sh.random);
                signed.extend_from_slice(&body[..params_len]);
                verify_signature(scheme, &signed, der, &sig)?;
                group = Some(g);
                peer_point = Some(point);
            }
            HS_CERTIFICATE_REQUEST => {
                return Err(MimicError::Unsupported(
                    "源站要求客户端证书（本端无客户端证书，TLS1.2 客户端认证不做）".into(),
                ));
            }
            HS_SERVER_HELLO_DONE => break,
            other => {
                return Err(MimicError::Protocol(format!(
                    "TLS1.2 握手出现意外消息 0x{other:02x}"
                )))
            }
        }
    }

    let group = group.ok_or_else(|| {
        MimicError::Unsupported("TLS1.2 没有 ServerKeyExchange（非 ECDHE 套件不支持）".into())
    })?;
    let peer_point = peer_point.unwrap_or_default();
    let alg = group_agreement_alg(group)
        .ok_or_else(|| MimicError::Unsupported(format!("组 0x{group:04x} 无可用密钥协商算法")))?;
    let private =
        ring::agreement::EphemeralPrivateKey::generate(alg, &ring::rand::SystemRandom::new())
            .map_err(|_| MimicError::Crypto("生成临时密钥失败".into()))?;
    let public = private
        .compute_public_key()
        .map_err(|_| MimicError::Crypto("计算临时公钥失败".into()))?;
    let mut cke = Vec::with_capacity(1 + public.as_ref().len());
    cke.push(public.as_ref().len() as u8);
    cke.extend_from_slice(public.as_ref());
    conn.write_cleartext_handshake(HS_CLIENT_KEY_EXCHANGE, &cke)
        .await?;

    let shared = agree(ShareKey::Ecdh(private), group, &peer_point)?;
    let master = if sh.ext(EXT_EXTENDED_MASTER_SECRET).is_some() {
        // RFC 7627：session_hash = 到 ClientKeyExchange（含）为止的握手消息哈希。
        let session_hash = conn.transcript_hash(hash);
        tls12_prf(hash, &shared, b"extended master secret", &session_hash, 48)
    } else {
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(client_random);
        seed.extend_from_slice(&sh.random);
        tls12_prf(hash, &shared, b"master secret", &seed, 48)
    };

    // TLS 1.2 的 ALPN 在 ServerHello 扩展里（RFC 7301）：源站选中什么就按什么出站。
    let negotiated_alpn = parse_server_alpn(sh.ext(EXT_ALPN))?;

    let key_len = kind.key_len();
    let iv_len = match kind {
        AeadKind::ChaCha20Poly1305 => 12,
        _ => 4,
    };
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(&sh.random);
    seed.extend_from_slice(client_random);
    let key_block = tls12_prf(
        hash,
        &master,
        b"key expansion",
        &seed,
        key_len * 2 + iv_len * 2,
    );
    let client_key = &key_block[..key_len];
    let server_key = &key_block[key_len..key_len * 2];
    let client_iv = &key_block[key_len * 2..key_len * 2 + iv_len];
    let server_iv = &key_block[key_len * 2 + iv_len..key_len * 2 + iv_len * 2];
    // GCM 的固定 IV 是 4 字节（另 8 字节显式 nonce 写进记录）；ChaCha20 是 12 字节。
    let tls12_gcm = iv_len == 4;
    let write_cipher = RecordCipher::new(kind, client_key, client_iv, tls12_gcm, AadMode::Tls12)?;
    let read_cipher = RecordCipher::new(kind, server_key, server_iv, tls12_gcm, AadMode::Tls12)?;

    conn.write_cleartext_record(RECORD_CHANGE_CIPHER_SPEC, 0x0303, &[0x01])
        .await?;
    conn.set_ciphers(Some(read_cipher), Some(write_cipher));
    let client_verify = tls12_prf(
        hash,
        &master,
        b"client finished",
        &conn.transcript_hash(hash),
        12,
    );
    conn.write_handshake(HS_FINISHED, &client_verify).await?;

    loop {
        let th_before = conn.transcript_hash(hash);
        let (typ, body) = conn.read_handshake().await?;
        match typ {
            HS_NEW_SESSION_TICKET => {}
            HS_FINISHED => {
                let expected = tls12_prf(hash, &master, b"server finished", &th_before, 12);
                if !finished_matches(&expected, &body) {
                    return Err(MimicError::Verify("TLS1.2 服务端 Finished 校验失败".into()));
                }
                break;
            }
            other => {
                return Err(MimicError::Protocol(format!(
                    "TLS1.2 收尾阶段出现意外消息 0x{other:02x}"
                )))
            }
        }
    }

    Ok(MirrorStream::new(
        conn,
        false,
        hash,
        kind,
        master.clone(),
        master,
        negotiated_alpn,
        None,
    ))
}

// ===========================================================================
// 明文流：记录层加解密放进 AsyncRead/AsyncWrite 的 poll 状态机
// ===========================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadStage {
    Header,
    Body,
}

/// 镜像握手完成后的明文流。
///
/// 之所以自己写 poll 状态机而不是复用 `Conn` 的 `async fn`：`AsyncRead::poll_read`
/// 里不能 `.await`，而把 `&mut self` 的 future 存进结构体又会变成自引用。
pub(crate) struct MirrorStream<S> {
    conn: Conn<S>,
    tls13: bool,
    hash: Hash,
    kind: AeadKind,
    /// 当前读方向的 traffic secret（TLS 1.3 KeyUpdate 用）。
    read_secret: Vec<u8>,
    /// 当前写方向的 traffic secret（只用于诊断日志）。
    write_secret: Vec<u8>,
    /// 源站最终选中的 ALPN（P1：`None`＝源站未回 ALPN，按 h1 出站）。
    alpn: Option<Vec<u8>>,
    stage: ReadStage,
    head: [u8; 5],
    head_filled: usize,
    body: Vec<u8>,
    body_filled: usize,
    body_type: u8,
    /// 已解密、还没交给调用方的明文。
    read_pending: Vec<u8>,
    read_pos: usize,
    /// post-handshake 握手消息重组缓冲。
    hs_buf: Vec<u8>,
    /// 已加密、还没写出的字节。
    wire_out: Vec<u8>,
    wire_pos: usize,
    /// 还没加密的明文。
    plain_out: Vec<u8>,
    eof: bool,
    shutdown: bool,
    /// TLS1.3 resumption_master_secret 等（接收 NewSessionTicket 后派生 PSK 并缓存）。
    resumption: Option<ResumptionState>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> MirrorStream<S> {
    fn new(
        conn: Conn<S>,
        tls13: bool,
        hash: Hash,
        kind: AeadKind,
        read_secret: Vec<u8>,
        write_secret: Vec<u8>,
        alpn: Option<Vec<u8>>,
        resumption: Option<ResumptionState>,
    ) -> Self {
        Self {
            conn,
            tls13,
            hash,
            kind,
            read_secret,
            write_secret,
            alpn,
            stage: ReadStage::Header,
            head: [0u8; 5],
            head_filled: 0,
            body: Vec::new(),
            body_filled: 0,
            body_type: 0,
            read_pending: Vec::new(),
            read_pos: 0,
            hs_buf: Vec::new(),
            wire_out: Vec::new(),
            wire_pos: 0,
            plain_out: Vec::new(),
            eof: false,
            shutdown: false,
            resumption,
        }
    }

    /// 源站最终选中的 ALPN（`None`＝没协商出 ALPN）。
    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// 读满一条记录并解密/分类：应用数据进 `read_pending`，握手消息就地处理。
    fn poll_fill_record(&mut self, cx: &mut Context<'_>) -> Poll<MResult<()>> {
        loop {
            match self.stage {
                ReadStage::Header => {
                    let mut filled = self.head_filled;
                    while filled < 5 {
                        let mut rb = ReadBuf::new(&mut self.head[filled..]);
                        match Pin::new(&mut self.conn.io).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                self.head_filled = filled;
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    self.head_filled = filled;
                                    self.eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                filled += n;
                            }
                        }
                    }
                    self.head_filled = 0;
                    let len = u16::from_be_bytes([self.head[3], self.head[4]]) as usize;
                    if len > 16 * 1024 + 2048 {
                        return Poll::Ready(Err(MimicError::Protocol(format!(
                            "TLS 记录过长: {len}"
                        ))));
                    }
                    self.body_type = self.head[0];
                    self.body.clear();
                    self.body.resize(len, 0);
                    self.body_filled = 0;
                    self.stage = ReadStage::Body;
                    if len == 0 {
                        if let Err(e) = self.finish_record() {
                            return Poll::Ready(Err(e));
                        }
                        self.stage = ReadStage::Header;
                        // KeyUpdate 应答可能刚排入写队列；读侧轮询也立即尝试送出。
                        if self.wire_pos < self.wire_out.len() {
                            if let Poll::Ready(Err(e)) = self.poll_drain_writes(cx) {
                                return Poll::Ready(Err(e));
                            }
                        }
                    }
                }
                ReadStage::Body => {
                    let total = self.body.len();
                    let mut filled = self.body_filled;
                    while filled < total {
                        let mut rb = ReadBuf::new(&mut self.body[filled..]);
                        match Pin::new(&mut self.conn.io).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                self.body_filled = filled;
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    self.body_filled = filled;
                                    self.eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                filled += n;
                            }
                        }
                    }
                    self.body_filled = 0;
                    if let Err(e) = self.finish_record() {
                        return Poll::Ready(Err(e));
                    }
                    self.stage = ReadStage::Header;
                    // 源站要求 KeyUpdate 时本端可能暂时没有应用数据要写；不能把应答
                    // 扣在 wire_out 里等下一次 poll_write，读路径这里顺带把它发出去。
                    if self.wire_pos < self.wire_out.len() {
                        if let Poll::Ready(Err(e)) = self.poll_drain_writes(cx) {
                            return Poll::Ready(Err(e));
                        }
                    }
                }
            }
        }
    }

    fn finish_record(&mut self) -> MResult<()> {
        let typ = self.body_type;
        let body = std::mem::take(&mut self.body);
        // CCS 永远明文（TLS1.2 的切换标记、TLS1.3 的中盒兼容记录），忽略。
        if typ == RECORD_CHANGE_CIPHER_SPEC {
            return Ok(());
        }
        // 先解密、再按内层类型分发：TLS1.2 在 CCS 之后**连 alert 也受记录层保护**
        // （RFC 5246 §6.2.1）。只看外层 type 会把密文当明文解析——实测源站回完响应
        // 立刻发 close_notify（外层 0x15 + 26B 密文），旧逻辑读出 level=218 的假 alert
        // 并报错，整个响应被判失败（502）。TLS1.3 由 `decrypt` 取内层真实类型，同一分支即可。
        let (inner, content) = self.decrypt(typ, &body)?;
        match inner {
            RECORD_APPLICATION_DATA => {
                self.read_pending.extend_from_slice(&content);
                Ok(())
            }
            RECORD_HANDSHAKE => {
                self.hs_buf.extend_from_slice(&content);
                self.process_post_handshake()
            }
            RECORD_ALERT => {
                if content.get(1) == Some(&0) {
                    self.eof = true;
                    Ok(())
                } else {
                    Err(MimicError::Protocol(format!(
                        "应用数据阶段收到 alert: {}",
                        describe_alert(&content)
                    )))
                }
            }
            _ => Ok(()),
        }
    }

    fn decrypt(&mut self, outer_type: u8, body: &[u8]) -> MResult<(u8, Vec<u8>)> {
        let plain = match self.conn.in_cipher.as_mut() {
            Some(cipher) => cipher.open(outer_type, body)?,
            None => body.to_vec(),
        };
        if !self.tls13 {
            return Ok((outer_type, plain));
        }
        let pos = plain
            .iter()
            .rposition(|b| *b != 0)
            .ok_or_else(|| MimicError::Protocol("TLS1.3 记录的明文内层为空".into()))?;
        let inner = plain[pos];
        Ok((inner, plain[..pos].to_vec()))
    }

    /// 按 RFC 8446 §7.2 推进一代 traffic secret（标签 traffic upd，空上下文）。
    fn next_traffic_secret(&self, secret: &[u8]) -> Vec<u8> {
        hkdf_expand_label(self.hash, secret, b"traffic upd", &[], self.hash.len())
    }

    fn cipher_for_traffic_secret(&self, secret: &[u8]) -> MResult<RecordCipher> {
        let key = hkdf_expand_label(self.hash, secret, b"key", &[], self.kind.key_len());
        let iv = hkdf_expand_label(self.hash, secret, b"iv", &[], 12);
        RecordCipher::new(self.kind, &key, &iv, false, AadMode::Tls13)
    }

    /// 收到对端 KeyUpdate：立刻把接收密钥推进一代。
    fn advance_read_traffic(&mut self) -> MResult<()> {
        let next = self.next_traffic_secret(&self.read_secret);
        let cipher = self.cipher_for_traffic_secret(&next)?;
        self.read_secret = next;
        self.conn.in_cipher = Some(cipher);
        Ok(())
    }

    /// 应答 update_requested：RFC 8446 §4.6.3 要求自己的 KeyUpdate 用旧写密钥加密，
    /// 且其后所有应用流量切到下一代写密钥；request_update 回 update_not_requested(0)。
    fn send_key_update_reply(&mut self) -> MResult<()> {
        let msg = [HS_KEY_UPDATE, 0, 0, 1, 0];
        let record = self.encrypt_record(RECORD_HANDSHAKE, &msg)?;
        self.wire_out.extend_from_slice(&record);
        let next = self.next_traffic_secret(&self.write_secret);
        let cipher = self.cipher_for_traffic_secret(&next)?;
        self.write_secret = next;
        self.conn.out_cipher = Some(cipher);
        zlog_info!("[hello] 已应答源站 KeyUpdate：旧写密钥回 update_not_requested 并轮换写密钥");
        Ok(())
    }

    /// 处理 post-handshake 握手消息：NewSessionTicket 解析并缓存 PSK，KeyUpdate 双向轮换。
    fn process_post_handshake(&mut self) -> MResult<()> {
        let mut reply_needed = false;
        loop {
            if self.hs_buf.len() < 4 {
                break;
            }
            let len = ((self.hs_buf[1] as usize) << 16)
                | ((self.hs_buf[2] as usize) << 8)
                | self.hs_buf[3] as usize;
            if self.hs_buf.len() < 4 + len {
                break;
            }
            let typ = self.hs_buf[0];
            let body = self.hs_buf[4..4 + len].to_vec();
            self.hs_buf.drain(..4 + len);
            match typ {
                HS_NEW_SESSION_TICKET => self.handle_new_session_ticket(&body)?,
                HS_KEY_UPDATE => {
                    if !self.tls13 {
                        return Err(MimicError::Protocol("TLS1.2 连接收到 KeyUpdate".into()));
                    }
                    if body.len() != 1 {
                        return Err(MimicError::Protocol("KeyUpdate 长度非法".into()));
                    }
                    match body[0] {
                        0 => {}
                        1 => reply_needed = true,
                        other => {
                            return Err(MimicError::Protocol(format!(
                                "KeyUpdate request_update 非法: {other}"
                            )));
                        }
                    }
                    self.advance_read_traffic()?;
                }
                // 其余 post-handshake 消息（CertificateRequest 等）本端不处理。
                _ => {}
            }
        }
        // 连续收到的多个 update_requested 只应答一次（RFC 8446 §4.6.3 允许合并应答）；
        // 对端每发一个 KeyUpdate 都已各自切了一代发送密钥，本端读密钥在上面逐条推进。
        if reply_needed {
            self.send_key_update_reply()?;
        }
        Ok(())
    }

    /// 解析 TLS1.3 NewSessionTicket（RFC 8446 §4.6.1）并派生 PSK：
    /// PSK = HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce, Hash.length)。
    fn handle_new_session_ticket(&mut self, body: &[u8]) -> MResult<()> {
        let Some(res) = self.resumption.as_ref() else {
            return Ok(());
        };
        let mut r = Reader::new(body);
        let lifetime = {
            let b = r.bytes(4)?;
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        };
        let age_add = {
            let b = r.bytes(4)?;
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        };
        let nonce = r.vec_u8()?.to_vec();
        let ticket = r.vec_u16()?.to_vec();
        let exts_raw = r.vec_u16()?;
        let mut max_early_data = 0u32;
        let mut er = Reader::new(exts_raw);
        while er.remaining() > 0 {
            let id = er.u16()?;
            let data = er.vec_u16()?;
            if id == EXT_EARLY_DATA && data.len() == 4 {
                max_early_data = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            }
        }
        if lifetime == 0 || ticket.is_empty() {
            zlog_debug!(
                "[hello] 忽略无效 NewSessionTicket lifetime={lifetime} ticket_len={}",
                ticket.len()
            );
            return Ok(());
        }
        let (hash, _) = tls13_suite(res.suite)?;
        let psk = hkdf_expand_label(hash, &res.master, b"resumption", &nonce, hash.len());
        let cached = CachedTicket {
            psk,
            ticket: ticket.clone(),
            age_add,
            received: Instant::now(),
            lifetime,
            suite: res.suite,
            max_early_data,
        };
        zlog_info!(
            "[hello] 缓存源站会话票据 host_key_len={} lifetime={} ticket_len={} max_early_data={}",
            res.cache_key.len(),
            lifetime,
            ticket.len(),
            max_early_data
        );
        store_cached_ticket(res.cache_key.clone(), cached);
        Ok(())
    }

    fn encrypt_record(&mut self, typ: u8, plaintext: &[u8]) -> MResult<Vec<u8>> {
        let mut rec = Vec::with_capacity(plaintext.len() + 64);
        if self.tls13 {
            let mut inner = Vec::with_capacity(plaintext.len() + 1);
            inner.extend_from_slice(plaintext);
            inner.push(typ);
            let body = match self.conn.out_cipher.as_mut() {
                Some(cipher) => cipher.seal(RECORD_APPLICATION_DATA, &inner)?,
                None => {
                    return Err(MimicError::Crypto("TLS1.3 写方向没有密钥".into()));
                }
            };
            rec.push(RECORD_APPLICATION_DATA);
            rec.extend([0x03, 0x03]);
            rec.extend((body.len() as u16).to_be_bytes());
            rec.extend(body);
            return Ok(rec);
        }
        match self.conn.out_cipher.as_mut() {
            Some(cipher) => {
                let body = cipher.seal(typ, plaintext)?;
                rec.push(typ);
                rec.extend([0x03, 0x03]);
                rec.extend((body.len() as u16).to_be_bytes());
                rec.extend(body);
            }
            None => {
                rec.push(typ);
                rec.extend([0x03, 0x03]);
                rec.extend((plaintext.len() as u16).to_be_bytes());
                rec.extend_from_slice(plaintext);
            }
        }
        Ok(rec)
    }

    /// 把 `plain_out` 加密成记录并把 `wire_out` 尽量写出去。
    fn poll_drain_writes(&mut self, cx: &mut Context<'_>) -> Poll<MResult<()>> {
        loop {
            if self.wire_pos >= self.wire_out.len() && !self.plain_out.is_empty() {
                let n = self.plain_out.len().min(16 * 1024);
                let chunk: Vec<u8> = self.plain_out.drain(..n).collect();
                match self.encrypt_record(RECORD_APPLICATION_DATA, &chunk) {
                    Ok(rec) => {
                        self.wire_out = rec;
                        self.wire_pos = 0;
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            if self.wire_pos < self.wire_out.len() {
                let start = self.wire_pos;
                match Pin::new(&mut self.conn.io).poll_write(cx, &self.wire_out[start..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(MimicError::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "镜像 TLS 写出 0 字节",
                        ))))
                    }
                    Poll::Ready(Ok(n)) => self.wire_pos += n,
                }
                continue;
            }
            if self.plain_out.is_empty() {
                return Poll::Ready(Ok(()));
            }
        }
    }

    /// 发 close_notify（尽力而为，失败不覆盖已有错误）。
    fn queue_close_notify(&mut self) -> MResult<()> {
        let rec = self.encrypt_record(RECORD_ALERT, &[0x01, 0x00])?;
        self.wire_out = rec;
        self.wire_pos = 0;
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MirrorStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if me.read_pos < me.read_pending.len() {
                let avail = me.read_pending.len() - me.read_pos;
                let n = std::cmp::min(buf.remaining(), avail);
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                let start = me.read_pos;
                buf.put_slice(&me.read_pending[start..start + n]);
                me.read_pos += n;
                if me.read_pos == me.read_pending.len() {
                    me.read_pending.clear();
                    me.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if me.eof {
                return Poll::Ready(Ok(()));
            }
            match me.poll_fill_record(cx) {
                Poll::Pending => {
                    // 读方向可能已把记录解成明文（`read_pending` 非空），却因为下一条记录
                    // 还没到而返回 Pending。此时必须把明文交出去：若直接返回 Pending，调用方
                    // 会挂起，而源站可能已经不再发数据，就再也没有唤醒点——h2 出站曾因此
                    // 20s 等不到响应头（记录已解出但被 Pending 吞掉）。
                    if me.read_pos < me.read_pending.len() {
                        continue;
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(())) => {}
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MirrorStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        me.plain_out.extend_from_slice(buf);
        // 尽力把已缓冲的数据推出去；推不动不算错（AsyncWrite 允许缓冲）。
        match me.poll_drain_writes(cx) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
            _ => {}
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            match me.poll_drain_writes(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(())) => break,
            }
        }
        Pin::new(&mut me.conn.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.shutdown {
            match me.poll_drain_writes(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(())) => {}
            }
            if let Err(e) = me.queue_close_notify() {
                return Poll::Ready(Err(e.into()));
            }
            match me.poll_drain_writes(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(())) => {}
            }
            me.shutdown = true;
        }
        Pin::new(&mut me.conn.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn ext(id: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + payload.len());
        v.extend(id.to_be_bytes());
        v.extend((payload.len() as u16).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// 造一条 Chrome/Edge 形态的 ClientHello：GREASE 开头、19 个扩展、
    /// 带 ALPS(0x4469)/ECH(0xfe0d)/PSK(0x29)/early_data(0x2a)/compress_certificate(27)。
    fn build_test_hello() -> Vec<u8> {
        build_test_hello_for("example.com")
    }

    /// 同上，但 SNI 可指定：真实网络用例要让 SNI 等于拨号目标（证书校验按 `server_name`）。
    fn build_test_hello_for(sni_host: &str) -> Vec<u8> {
        build_test_hello_with_sni_groups(
            sni_host,
            &[0x0a0a, GROUP_X25519, GROUP_P256, GROUP_P384],
        )
    }

    /// SNI 与 supported_groups 列表可指定；其余结构同 Chrome 形态测试 hello。
    fn build_test_hello_with_sni_groups(sni_host: &str, groups: &[u16]) -> Vec<u8> {
        build_test_hello_with_sni_groups_and_keyshares(
            sni_host,
            groups,
            &[(GROUP_X25519, 32usize), (GROUP_P256, 65usize)],
        )
    }

    /// SNI、supported_groups 与入站 key_share 条目列表（组号, 声称长度）均可指定；
    /// 默认 key_share 仍是 X25519(32)+P-256(65)，既有用例字节不变。
    fn build_test_hello_with_sni_groups_and_keyshares(
        sni_host: &str,
        groups: &[u16],
        keyshares: &[(u16, usize)],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0x11u8; 32]); // random
        body.push(0x20); // session_id
        body.extend_from_slice(&[0x22u8; 32]);

        let suites: [u16; 12] = [
            0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
            0xc013, 0xc014,
        ];
        body.extend(((suites.len() * 2) as u16).to_be_bytes());
        for s in suites {
            body.extend(s.to_be_bytes());
        }
        body.push(1); // compression_methods
        body.push(0);

        let mut exts = Vec::new();
        // GREASE 扩展（JA3 要剔除，但字节层面必须保留）
        exts.extend(ext(0x0a0a, &[]));
        let host = sni_host.as_bytes();
        let mut sni = Vec::new();
        sni.extend(((host.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend((host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);
        exts.extend(ext(EXT_SERVER_NAME, &sni));
        exts.extend(ext(EXT_EXTENDED_MASTER_SECRET, &[]));
        exts.extend(ext(0xff01, &[0x00])); // renegotiation_info
        let mut sg = Vec::new();
        sg.extend(((groups.len() * 2) as u16).to_be_bytes());
        for g in groups.iter().copied() {
            sg.extend(g.to_be_bytes());
        }
        exts.extend(ext(EXT_SUPPORTED_GROUPS, &sg));
        exts.extend(ext(EXT_EC_POINT_FORMATS, &[0x01, 0x00]));
        exts.extend(ext(0x0023, &[])); // session_ticket
        let mut inner = Vec::new();
        for proto in [&b"h2"[..], &b"http/1.1"[..]] {
            inner.push(proto.len() as u8);
            inner.extend_from_slice(proto);
        }
        let mut alpn = Vec::new();
        alpn.extend((inner.len() as u16).to_be_bytes());
        alpn.extend(inner);
        exts.extend(ext(EXT_ALPN, &alpn));
        exts.extend(ext(0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]));
        exts.extend(ext(0x000d, &[0x00, 0x04, 0x04, 0x03, 0x08, 0x04]));
        exts.extend(ext(EXT_SUPPORTED_VERSIONS, &[0x04, 0x03, 0x04, 0x03, 0x03]));
        exts.extend(ext(0x002d, &[0x01, 0x01]));
        let mut ks_inner = Vec::new();
        for (g, len) in keyshares.iter().copied() {
            ks_inner.extend(g.to_be_bytes());
            ks_inner.extend((len as u16).to_be_bytes());
            ks_inner.extend(std::iter::repeat(0x33u8).take(len));
        }
        let mut ks = Vec::new();
        ks.extend((ks_inner.len() as u16).to_be_bytes());
        ks.extend(ks_inner);
        exts.extend(ext(EXT_KEY_SHARE, &ks));
        exts.extend(ext(EXT_COMPRESS_CERTIFICATE, &[0x02, 0x00, 0x02]));
        exts.extend(ext(0x4469, &[0x00, 0x03, 0x02, 0x68, 0x32])); // ALPS
        exts.extend(ext(EXT_ECH, &[0x00, 0x01, 0x00])); // ECH（要丢）
        exts.extend(ext(EXT_EARLY_DATA, &[])); // early_data（RFC 8446 §4.2.10：随 PSK 一起丢）
        exts.extend(ext(EXT_PRE_SHARED_KEY, &[0x00, 0x00, 0x00, 0x00])); // PSK（要丢）
        exts.extend(ext(0x1a1a, &[0x00])); // 收尾 GREASE
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend(exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(HS_CLIENT_HELLO);
        hs.push(((body.len() >> 16) & 0xff) as u8);
        hs.push(((body.len() >> 8) & 0xff) as u8);
        hs.push((body.len() & 0xff) as u8);
        hs.extend(body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.push(RECORD_HANDSHAKE);
        rec.extend([0x03, 0x01]);
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    /// 同 [`build_test_hello`]，但把 ALPS 扩展 id 换成 `alps_id`（0x4469 旧版 / 0x44cd 新版），
    /// 载荷与其余字节不变（0x4469 在测试 hello 里只出现一次）。
    fn build_test_hello_with_alps(alps_id: u16) -> Vec<u8> {
        let src = build_test_hello();
        let needle = [0x44u8, 0x69, 0x00, 0x05, 0x00, 0x03, 0x02, 0x68, 0x32];
        let pos = src
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("测试 hello 必须含 0x4469 ALPS 扩展");
        let mut out = src;
        out[pos] = (alps_id >> 8) as u8;
        out[pos + 1] = (alps_id & 0xff) as u8;
        out
    }

    /// 裁剪后的 JA3：GREASE 剔除、PSK 已丢（**ECH 保留**，对齐 Go 实测行为）、ALPN 原样保留、
    /// **ALPS 保留**（生产默认 keep：测试 hello 用旧码点 0x4469=17513，JA3 里带 17513；
    /// 与真实 Chrome 一致，Chrome 发 0x44cd=17613）。
    ///
    /// 规范串不带空格（Salesforce JA3 口径），因此与服务端回显的 `ja3` 可逐字对比；
    /// 实测 `ZEN_MIMIC_LIVE=1` 对 tls.peet.ws 的真实握手回显与本串完全一致。
    const EXPECTED_JA3: &str = concat!(
        "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172,",
        "0-23-65281-10-11-35-16-5-13-43-45-51-27-17513-65037,29-23-24,0"
    );
    /// 显式 `apply_alps_policy("drop")` 之后的 JA3（去掉 17513/17613 两个 ALPS 码点）。
    const EXPECTED_JA3_ALPS_DROPPED: &str = concat!(
        "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172,",
        "0-23-65281-10-11-35-16-5-13-43-45-51-27-65037,29-23-24,0"
    );

    #[test]
    fn ja3_of_trimmed_spec_is_stable() {
        let record = build_test_hello();
        let spec = MirrorSpec::parse_record(&record).expect("应能解析出 spec");
        assert_eq!(spec.ja3_string(true), EXPECTED_JA3);
        assert!(spec.ja3_string(false).len() > spec.ja3_string(true).len());
        assert_eq!(spec.ja3_hash(), hex(&md5(spec.ja3_string(true).as_bytes())));
    }

    #[test]
    fn spec_trim_keeps_grease_ech_alpn_drops_psk() {
        let record = build_test_hello();
        let spec = MirrorSpec::parse_record(&record).expect("应能解析出 spec");
        // 保留 ECH 是**对齐 Go 实测行为**（见 `drop_credentials` 的注释：utls v1.6.7 把
        // ECH 解析成有类型扩展，原版那条"丢 GenericExtension 里 id==0xfe0d"的分支不生效）。
        assert!(spec.has_extension(EXT_ECH), "ECH 必须保留（Go 实测保留）");
        assert!(!spec.has_extension(EXT_PRE_SHARED_KEY), "PSK 必须被丢弃");
        assert!(
            !spec.has_extension(EXT_EARLY_DATA),
            "early_data 必须随 PSK 一起丢弃（RFC 8446 §4.2.10 只在提供 PSK 时允许）"
        );
        assert!(
            spec.has_extension(0x002d),
            "psk_key_exchange_modes 保留（Chrome 非恢复 hello 也带 45）"
        );
        assert!(spec.has_extension(0x0a0a), "GREASE 扩展必须保留");
        // P1 起 ALPN 不再裁剪（原来摘 h2 是因为出站固定 h1）；出站协议跟随源站协商结果。
        assert_eq!(spec.alpn(), &[b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(spec.sni(), Some("example.com"));
        assert!(spec.offers_tls13());
        assert_eq!(spec.record_version(), 0x0301);
        assert_eq!(spec.keyshare_groups(), &[GROUP_X25519, GROUP_P256]);
    }

    #[test]
    fn build_handshake_roundtrip_preserves_order_and_grease() {
        let record = build_test_hello();
        let spec = MirrorSpec::parse_record(&record).expect("应能解析出 spec");
        let shares = vec![
            (GROUP_X25519, vec![0x11u8; 32]),
            (GROUP_P256, vec![0x22u8; 65]),
        ];
        let mut random = [0u8; 32];
        random[0] = 0x5a;
        let msg = spec.build_handshake(&random, &shares, None);

        // 握手头 4 字节 + legacy_version 2 字节之后就是 random，必须是本次新生成的。
        assert_eq!(msg[0], HS_CLIENT_HELLO);
        assert_eq!(&msg[6..38], &random[..]);

        let rec = spec.wrap_record(&msg);
        assert_eq!(rec[0], RECORD_HANDSHAKE);
        assert_eq!(u16::from_be_bytes([rec[1], rec[2]]), 0x0301);

        // 重新解析：扩展顺序、套件顺序、组顺序、指纹全部一致（裁剪幂等）
        let again = MirrorSpec::parse_record(&rec).expect("重建的 hello 应能被再次解析");
        assert_eq!(again.extension_ids(), spec.extension_ids());
        assert_eq!(again.keyshare_groups(), spec.keyshare_groups());
        assert_eq!(again.cipher_suites(), spec.cipher_suites());
        assert_eq!(again.ja3_string(true), spec.ja3_string(true));
    }

    #[test]
    fn md5_known_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex(&md5(b"hello")), "5d41402abc4b2a76b9719d911017c592");
    }

    #[test]
    fn hkdf_matches_rfc5869_case1() {
        let ikm = vec![0x0bu8; 22];
        let salt: Vec<u8> = (0u8..=12).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let prk = hkdf_extract(Hash::Sha256, &salt, &ikm);
        assert_eq!(
            hex(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_expand(Hash::Sha256, &prk, &info, 42);
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn x25519_agreement_is_symmetric() {
        let mut a = KeyShares::generate_group(GROUP_X25519).expect("生成失败");
        let mut b = KeyShares::generate_group(GROUP_X25519).expect("生成失败");
        let apub = a.public().expect("公钥失败");
        let bpub = b.public().expect("公钥失败");
        let apriv = a.take(GROUP_X25519).expect("取私钥失败");
        let bpriv = b.take(GROUP_X25519).expect("取私钥失败");
        let sa = agree(apriv, GROUP_X25519, &bpub[0].1).expect("协商失败");
        let sb = agree(bpriv, GROUP_X25519, &apub[0].1).expect("协商失败");
        assert_eq!(sa, sb);
        assert_eq!(sa.len(), 32);
    }

    #[test]
    fn tls12_prf_matches_phash_definition() {
        fn p_hash(hash: Hash, secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
            let mut out = Vec::new();
            let mut a = hmac(hash, secret, seed);
            while out.len() < out_len {
                let mut data = a.clone();
                data.extend_from_slice(seed);
                out.extend_from_slice(&hmac(hash, secret, &data));
                a = hmac(hash, secret, &a);
            }
            out.truncate(out_len);
            out
        }
        let secret = b"master secret for test";
        let seed = b"seed bytes";
        for hash in [Hash::Sha256, Hash::Sha384] {
            let mut das = Vec::new();
            das.extend_from_slice(b"my label");
            das.extend_from_slice(seed);
            let want = p_hash(hash, secret, &das, 72);
            let got = tls12_prf(hash, secret, b"my label", seed, 72);
            assert_eq!(got, want);
        }
    }

    #[tokio::test]
    async fn peek_returns_spec_and_replays_bytes() {
        let hello = build_test_hello();
        let expected = hello.clone();
        let (mut peer, server_side) = tokio::io::duplex(128 * 1024);
        let writer = tokio::spawn(async move {
            peer.write_all(&hello).await.expect("写 hello 失败");
            peer.flush().await.expect("flush 失败");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });
        let (mut peeked, spec) = peek_client_hello(server_side).await;
        let spec = spec.expect("应能解析出 ClientHello spec");
        assert_eq!(spec.ja3_string(true), EXPECTED_JA3);
        let mut replay = vec![0u8; expected.len()];
        peeked.read_exact(&mut replay).await.expect("重放应读满");
        assert_eq!(replay, expected);
        writer.await.expect("写端任务 panic");
    }

    /// 失败路径：首字节不是 handshake(0x16) 的记录必须被拒绝（对齐 `uptls.go:39` 的类型检查），
    /// 且已读字节仍要原样交回，不能让上层丢掉客户端已经发出来的数据。
    #[tokio::test]
    async fn peek_rejects_non_handshake_record() {
        let bogus = vec![0x17u8, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
        let expected = bogus.clone();
        let (mut peer, server_side) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            peer.write_all(&bogus).await.expect("写失败");
            peer.flush().await.expect("flush 失败");
            drop(peer);
        });
        let (mut peeked, spec) = peek_client_hello(server_side).await;
        assert!(spec.is_err(), "非 handshake 首字节的记录必须解析失败");
        let mut replay = Vec::new();
        peeked.read_to_end(&mut replay).await.expect("重放读失败");
        assert_eq!(replay, expected, "失败路径也要把已读字节原样交回");
        writer.await.expect("写端 panic");
    }

    /// 边界输入：记录头声称的 body 比实际到达的长（截断握手）→ 必须报错，
    /// 不能无限等待也不能越界读。
    #[tokio::test]
    async fn peek_rejects_truncated_hello() {
        // 记录头声称 200 字节 body，实际只给 3 字节就 EOF。
        let partial = vec![0x16u8, 0x03, 0x01, 0x00, 0xc8, 0x01, 0x00, 0x00];
        let expected = partial.clone();
        let (mut peer, server_side) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            peer.write_all(&partial).await.expect("写失败");
            peer.flush().await.expect("flush 失败");
            drop(peer);
        });
        let (mut peeked, spec) = peek_client_hello(server_side).await;
        assert!(spec.is_err(), "截断 hello 必须解析失败");
        let mut replay = Vec::new();
        peeked.read_to_end(&mut replay).await.expect("重放读失败");
        assert_eq!(replay, expected, "截断路径也要把已读字节原样交回");
        writer.await.expect("写端 panic");
    }

    /// 真实网络端到端用例（**默认跳过**，不影响离线 `cargo test`）：
    /// `ZEN_MIMIC_LIVE=1 cargo test -p zen-net --lib tls_mimic::tests::live -- --nocapture`
    ///
    /// 验三件事：
    /// 1) 自持 TLS 状态机对**真实站点**握手成功（不是自签自验）；
    /// 2) 发出去的 ClientHello 就是镜像 spec 构造的那一份（可字节级留证）；
    /// 3) 服务端（tls.peet.ws 的 JA3 回显）看到的 `ja3_hash` 与本地算的一致——
    ///    证明重放过程中扩展序/套件序没有被悄悄改写。
    #[tokio::test]
    async fn live_mirror_handshake_against_peet_ws() {
        if std::env::var("ZEN_MIMIC_LIVE").is_err() {
            eprintln!("跳过真实网络用例：设置 ZEN_MIMIC_LIVE=1 才跑");
            return;
        }
        // 给了 `ZEN_MIMIC_INPUT_HEX` 就用外部抓到的真实 hello（与 Go 侧探针同一输入做
        // 逐字节/JA3 对比）；否则用合成的 Chrome 形态 hello。
        let record = match std::env::var("ZEN_MIMIC_INPUT_HEX") {
            Ok(path) => {
                let text = std::fs::read_to_string(&path).expect("读 hello hex 文件失败");
                unhex(text.trim()).expect("hello hex 解码失败")
            }
            Err(_) => build_test_hello_for("tls.peet.ws"),
        };
        let spec = MirrorSpec::parse_record(&record).expect("应能解析出 spec");
        let local_ja3 = spec.ja3_string(true);
        let local_hash = spec.ja3_hash();

        let random = random_32().expect("random");
        let shares = KeyShares::generate(&spec).expect("生成密钥共享");
        let ch = spec.build_handshake(&random, &shares.public().expect("公钥"), None);
        println!("CLIENT_HELLO_HEX={}", hex(&ch));
        println!("CLIENT_HELLO_LEN={}", ch.len());
        println!("LOCAL_JA3={local_ja3}");
        println!("LOCAL_JA3_MD5={local_hash}");

        let tcp = tokio::net::TcpStream::connect("tls.peet.ws:443")
            .await
            .expect("TCP 连接 tls.peet.ws:443 失败（本用例需要外网）");
        let _ = tcp.set_nodelay(true);
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            connect(tcp, &spec, "tls.peet.ws", 443),
        )
        .await
        .expect("镜像握手超时")
        .expect("镜像握手失败");
        println!("TLS_HANDSHAKE=ok");

        stream
            .write_all(
                b"GET /api/all HTTP/1.1\r\nHost: tls.peet.ws\r\nUser-Agent: zen-mimic-probe/1\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("写请求失败");
        stream.flush().await.expect("flush 失败");
        let mut raw = Vec::new();
        let read_result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            stream.read_to_end(&mut raw),
        )
        .await;
        println!(
            "READ_RESULT={read_result:?} READ_BYTES={} eof={} tls13={} has_read_cipher={}",
            raw.len(),
            stream.eof,
            stream.tls13,
            stream.conn.in_cipher.is_some()
        );
        let text = String::from_utf8_lossy(&raw).to_string();
        let head_end = text.find("\r\n\r\n").map(|i| i + 4).unwrap_or(text.len());
        println!("HTTP_HEAD={}", &text[..head_end.min(400)]);
        println!("HTTP_TOTAL_LEN={}", text.len());
        let body_text = &text[head_end.min(text.len())..];
        println!(
            "HTTP_BODY_HEAD={}",
            &body_text[..body_text.len().min(1200)]
        );
        println!(
            "SERVER_JA3_HASH={}",
            extract_json_str(&text, "ja3_hash").unwrap_or_default()
        );
        println!(
            "SERVER_JA3={}",
            extract_json_str(&text, "ja3").unwrap_or_default()
        );

        let observed = extract_json_str(&text, "ja3_hash")
            .expect("响应里没有 ja3_hash（HTTP 状态或 JSON 结构变了）");
        let observed = observed.to_ascii_lowercase();
        assert_eq!(
            observed, local_hash,
            "服务端看到的 JA3 与本地算出的不一致（说明重放被改写）"
        );
    }

    /// 真实网络端到端（**默认跳过**）：`ZEN_MIMIC_LIVE_NSTBROWSER=1 cargo test -p zen-net --lib
    /// tls_mimic::tests::live_nstbrowser_xyber768d00 -- --nocapture`。
    ///
    /// 另需三个环境变量指向“真实 Chrome ClientHello 模板 / 最小改写记录”的二进制文件：
    /// - `ZEN_MIMIC_LIVE_CHROME_BASELINE`：原始模板（0x11ec 内联共享，用于回归确认既有 ML-KEM 路径）；
    /// - `ZEN_MIMIC_LIVE_CHROME_HRR`：supported_groups 把 0x11ec 换成 0x6399，并移除
    ///   0x11ec 的 key_share（CH1 只带 X25519/GREASE，迫使源站 HRR 点名 0x6399）；
    /// - `ZEN_MIMIC_LIVE_CHROME_DIRECT`：supported_groups 与 key_share 的组号都换成 0x6399
    ///   （CH1 直接内联 1216 字节共享）。
    ///
    /// 为什么不用 build_test_hello 合成模板：其扩展载荷是简化的（sigalgs 只有 2 项、旧 ALPS
    /// 假载荷、ECH 占位 3 字节），Cloudflare 会直接拒绝，不能作为真机样本。用真实浏览器模板
    /// 才能验证：本端重建的 ClientHello 经源站校验，三种模式都由源站实际选中目标组完成握手。
    /// 成功要求本端算出的共享密钥与真实源站一致（加密 Finished 校验通过）。
    #[tokio::test]
    async fn live_nstbrowser_xyber768d00_direct_and_hrr_handshake() {
        if std::env::var("ZEN_MIMIC_LIVE_NSTBROWSER").is_err() {
            eprintln!("跳过真实网络用例：设置 ZEN_MIMIC_LIVE_NSTBROWSER=1 才跑");
            return;
        }
        let host = "app.nstbrowser.io";
        let prev_log_level = zen_core::log::max_level_name();
        zen_core::log::set_max_level("debug");
        let baseline_path = std::env::var("ZEN_MIMIC_LIVE_CHROME_BASELINE")
            .expect("需设置 ZEN_MIMIC_LIVE_CHROME_BASELINE 指向原始模板记录文件");
        let hrr_path = std::env::var("ZEN_MIMIC_LIVE_CHROME_HRR")
            .expect("需设置 ZEN_MIMIC_LIVE_CHROME_HRR 指向 HRR 模板记录文件");
        let direct_path = std::env::var("ZEN_MIMIC_LIVE_CHROME_DIRECT")
            .expect("需设置 ZEN_MIMIC_LIVE_CHROME_DIRECT 指向内联模板记录文件");
        let cases = [
            ("baseline-0x11ec", baseline_path, GROUP_X25519_MLKEM768, false),
            ("hrr-0x6399", hrr_path, GROUP_X25519_KYBER768_DRAFT00, true),
            ("direct-0x6399", direct_path, GROUP_X25519_KYBER768_DRAFT00, false),
        ];
        for (name, path, expected_group, expect_hrr) in cases {
            let raw = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("case {name}: 读取模板 {path} 失败: {e}"));
            let spec = MirrorSpec::parse_record(&raw)
                .unwrap_or_else(|e| panic!("case {name}: 解析模板失败: {e}"));
            println!(
                "CASE={name} SPEC_GROUPS={:?} KEYSHARE_GROUPS={:?} EXT_COUNT={}",
                spec.groups(),
                spec.keyshare_groups(),
                spec.extensions.len()
            );
            assert_eq!(spec.sni(), Some(host), "case {name}: SNI 应为事故主机");
            assert!(spec.groups().contains(&expected_group));
            if expect_hrr {
                assert!(
                    !spec.keyshare_groups().contains(&expected_group),
                    "case {name}: CH1 不得预发目标组共享"
                );
            } else {
                assert!(
                    spec.keyshare_groups().contains(&expected_group),
                    "case {name}: CH1 应内联目标组共享"
                );
            }
            let ring_before = zen_core::log::recent(2000).len();
            let tcp = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                tokio::net::TcpStream::connect((host, 443)),
            )
            .await
            .expect("TCP 连接超时")
            .expect("TCP 连接 app.nstbrowser.io:443 失败");
            let _ = tcp.set_nodelay(true);
            let outcome = tokio::time::timeout(
                std::time::Duration::from_secs(25),
                connect(tcp, &spec, host, 443),
            )
            .await;
            if !matches!(outcome, Ok(Ok(_))) {
                let failed_logs = zen_core::log::recent(2000);
                let tail_start = failed_logs.len().saturating_sub(160);
                for l in failed_logs.iter().skip(tail_start) {
                    println!("CASE={name} FAIL_LOG={l}");
                }
            }
            let mut stream = match outcome {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => panic!("case {name}: 镜像握手失败: {e}"),
                Err(_) => panic!("case {name}: 镜像握手超时"),
            };
            println!(
                "CASE={name} TLS_HANDSHAKE=ok tls13={} alpn={:?} eof={} read_cipher={} write_cipher={}",
                stream.tls13,
                stream.alpn,
                stream.eof,
                stream.conn.in_cipher.is_some(),
                stream.conn.out_cipher.is_some()
            );
            assert!(stream.tls13, "case {name}: 应协商 TLS 1.3");
            let ring_after = zen_core::log::recent(2000);
            let new_logs: Vec<&String> = ring_after
                .iter()
                .skip(ring_before.min(ring_after.len()))
                .collect();
            let group_hex = format!("group=0x{expected_group:04x}");
            let hrr_group = format!("组=0x{expected_group:04x}");
            let hrr_logs: Vec<&&String> = new_logs
                .iter()
                .filter(|l| {
                    l.contains("收到 HelloRetryRequest")
                        && l.contains("host=app.nstbrowser.io")
                        && l.contains(&hrr_group)
                })
                .collect();
            let selected_logs: Vec<&&String> = new_logs
                .iter()
                .filter(|l| {
                    l.contains("选定 key_share 组")
                        && l.contains("host=app.nstbrowser.io")
                        && l.contains(&group_hex)
                })
                .collect();
            for l in &new_logs {
                if l.contains("HelloRetryRequest") || l.contains("选定 key_share 组") {
                    println!("CASE={name} LOG={l}");
                }
            }
            assert!(
                !selected_logs.is_empty(),
                "case {name}: 服务端必须选中 0x{expected_group:04x} 的密钥共享完成握手"
            );
            if expect_hrr {
                assert!( !hrr_logs.is_empty(), "case {name}: 源站必须先回 HelloRetryRequest 点名目标组");
                assert!(
                    selected_logs.iter().any(|l| l.contains("after_hrr=true")),
                    "case {name}: 选定目标组必须发生在 HRR 之后"
                );
            } else {
                assert!(hrr_logs.is_empty(), "case {name}: 已内联共享，不应再 HRR");
                assert!(
                    selected_logs.iter().any(|l| l.contains("after_hrr=false")),
                    "case {name}: 应直接内联选中目标组"
                );
            }
            if stream.alpn.as_deref() != Some(b"h2") {
                let req = format!(
                    "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: zen-mimic-probe/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(req.as_bytes()).await.expect("写 HTTP 请求失败");
                stream.flush().await.expect("flush 失败");
                let mut resp = Vec::new();
                let rr = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    stream.read_to_end(&mut resp),
                )
                .await;
                println!(
                    "CASE={name} HTTP_READ_OK={} BYTES={} HEAD={:?}",
                    rr.is_ok(),
                    resp.len(),
                    String::from_utf8_lossy(&resp[..resp.len().min(120)])
                );
                assert!(!resp.is_empty(), "case {name}: 服务端未返回应用数据");
            }
        }
        zen_core::log::set_max_level(prev_log_level);
    }

    /// 极简 JSON 字符串字段提取（只给探针用，不引入 serde 依赖）。
    fn extract_json_str(text: &str, key: &str) -> Option<String> {
        let pat = format!("\"{key}\"");
        let start = text.find(&pat)? + pat.len();
        let rest = &text[start..];
        let rest = rest[rest.find(':')? + 1..].trim_start();
        let rest = rest.strip_prefix('"')?;
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    }

    /// 真实网络用例（默认跳过）：测"改造前"的基线——`ProxyCtx::tls_client_config`
    /// 同款配置（系统根证书 + ALPN=http/1.1）下 rustls 默认 ClientHello 的 JA3，
    /// 由 tls.peet.ws 回显，用来和镜像后的 JA3 做前后对照。
    #[tokio::test]
    async fn live_rustls_default_ja3() {
        if std::env::var("ZEN_MIMIC_LIVE").is_err() {
            eprintln!("跳过真实网络用例：设置 ZEN_MIMIC_LIVE=1 才跑");
            return;
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        let mut cfg = crate::tls::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect("tls.peet.ws:443")
            .await
            .expect("TCP 连接 tls.peet.ws:443 失败");
        let name = rustls::pki_types::ServerName::try_from("tls.peet.ws").expect("server name");
        let mut stream = connector.connect(name, tcp).await.expect("rustls 默认握手失败");
        stream
            .write_all(
                b"GET /api/all HTTP/1.1\r\nHost: tls.peet.ws\r\nUser-Agent: zen-rustls-probe/1\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("写请求失败");
        stream.flush().await.expect("flush 失败");
        let mut raw = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            stream.read_to_end(&mut raw),
        )
        .await;
        let text = String::from_utf8_lossy(&raw).to_string();
        println!(
            "RUSTLS_DEFAULT_JA3_HASH={}",
            extract_json_str(&text, "ja3_hash").unwrap_or_default()
        );
        println!(
            "RUSTLS_DEFAULT_JA3={}",
            extract_json_str(&text, "ja3").unwrap_or_default()
        );
    }

    /// `with_spec` 作用域契约：作用域内 `current_spec()` 拿到同一份 spec，作用域外是 None。
    /// 这是 mitm.rs（入站窥视 → 出站重放）与 server.rs（`tls_connect` 取 spec）之间的
    /// 唯一接线，必须测到，否则出站会静默退回 rustls 默认指纹。
    #[tokio::test]
    async fn with_spec_scopes_current_spec() {
        assert!(current_spec().is_none(), "作用域外不应有 spec");
        let record = build_test_hello();
        let spec = std::sync::Arc::new(MirrorSpec::parse_record(&record).expect("解析 spec"));
        let inside = with_spec(Some(spec.clone()), async {
            let got = current_spec().expect("作用域内应能取到 spec");
            got.ja3_string(true)
        })
        .await;
        assert_eq!(inside, spec.ja3_string(true));
        assert!(current_spec().is_none(), "作用域结束后应清空");
        // None 时等价于直接执行（出站回落默认指纹的路径）。
        let value = with_spec(None, async { 7u8 }).await;
        assert_eq!(value, 7);
    }

    /// 空根集必须报错；且 `verifier()` 的缓存**只存成功**，失败不会污染后续调用。
    ///
    /// 真机事故（2026-12-09，`docs/TLS_RETRY_FIX.md`）：`load_native_certs` 偶发
    /// access denied → 空根 → 构建校验器失败；旧实现把 Err 永久缓存，进程内所有后续
    /// 镜像握手直接 502，只有重启恢复。这里锁住"空根必须报错 + 不缓存失败"两件事。
    #[test]
    fn verifier_rejects_empty_roots_and_does_not_cache_failure() {
        let err = build_verifier_from(rustls::RootCertStore::empty())
            .expect_err("空根集必须报错，不得静默放行（会变成不校验证书）");
        assert!(
            err.to_string().contains("no root trust anchors"),
            "错误必须点明空根集原因: {err}"
        );
        // 再取一次进程级 verifier（本机证书存储可读时应成功；不可读时也只是本次失败），
        // 关键约束是它不会因为上面的失败被永久钉死。
        let _ = verifier();
    }

    /// 保守 spec：去掉 GREASE/cookie/compress_certificate/ECH/PSK，保留 SNI 等必需项，
    /// 且 `supported_groups` 载荷与裁剪后的组表一致。
    #[test]
    fn conservative_spec_drops_optional_extensions_only() {
        let record = build_test_hello();
        let spec = MirrorSpec::parse_record(&record).expect("解析 spec");
        let conservative = spec.conservative();

        assert!(conservative.has_extension(EXT_SERVER_NAME), "SNI 必须保留");
        assert!(
            conservative.has_extension(EXT_SUPPORTED_VERSIONS),
            "supported_versions 必须保留"
        );
        assert!(conservative.has_extension(EXT_KEY_SHARE), "key_share 必须保留");
        for dropped in [
            EXT_COOKIE,
            EXT_COMPRESS_CERTIFICATE,
            EXT_ECH,
            EXT_PRE_SHARED_KEY,
            EXT_EARLY_DATA,
        ] {
            assert!(
                !conservative.has_extension(dropped),
                "保守 spec 必须去掉扩展 0x{dropped:04x}"
            );
        }
        assert!(
            conservative
                .extensions()
                .iter()
                .all(|(id, _)| !is_grease(*id)),
            "保守 spec 不得保留 GREASE 扩展"
        );
        assert!(
            conservative.cipher_suites().iter().all(|cs| !is_grease(*cs)),
            "保守 spec 不得保留 GREASE 密码套件"
        );
        // supported_groups 载荷 = 2 字节长度 + 组列表；须与裁剪后的组表逐字节一致。
        let groups = conservative.groups();
        let payload = conservative
            .extensions()
            .iter()
            .find(|(id, _)| *id == EXT_SUPPORTED_GROUPS)
            .map(|(_, data)| data.clone())
            .expect("supported_groups 应保留");
        assert_eq!(u16::from_be_bytes([payload[0], payload[1]]) as usize, groups.len() * 2);
        for (i, group) in groups.iter().enumerate() {
            let got = u16::from_be_bytes([payload[2 + i * 2], payload[3 + i * 2]]);
            assert_eq!(got, *group, "supported_groups 第 {i} 项不一致");
        }
        // 主 spec 不被保守化影响（重试不能改掉正常路径的指纹）。
        assert!(spec.has_extension(EXT_ECH), "正常 spec 不应被修改");
    }

    /// 默认策略（keep）保留 ALPS 原样；显式 `apply_alps_policy("drop")` 仍能把
    /// **新旧两个 ALPS id**（0x4469=17513 与 0x44cd=17613）都移除。
    #[test]
    fn alps_default_keep_preserves_both_ids_and_explicit_drop_removes_them() {
        for id in [EXT_APPLICATION_SETTINGS_OLD, EXT_APPLICATION_SETTINGS] {
            let record = build_test_hello_with_alps(id);
            // 未裁剪态确认测试 hello 真的带上了目标 id（否则断言为空转）。
            // JA3 里的扩展号是十进制：0x4469=17513、0x44cd=17613，两者不同。
            let raw = MirrorSpec::parse_record_untrimmed(&record).expect("未裁剪解析");
            assert!(raw.has_extension(id), "未裁剪态应带 ALPS 0x{id:04x}");
            let ja3_id = if id == EXT_APPLICATION_SETTINGS { 17613 } else { 17513 };
            assert!(
                raw.ja3_string(true).contains(&format!("-{ja3_id}-")),
                "未裁剪态 JA3 应含 {ja3_id}（0x{id:04x} 的 JA3 编号）"
            );
            // 生产入口：默认 keep（原样保留，JA3 必含该码点）。
            let spec = MirrorSpec::parse_record(&record).expect("默认裁剪解析");
            assert!(spec.has_extension(id), "默认模式必须保留 ALPS 0x{id:04x}");
            let expected_keep = EXPECTED_JA3.replace(
                "27-17513-65037",
                &format!("27-{ja3_id}-65037"),
            );
            assert_eq!(
                spec.ja3_string(true),
                expected_keep,
                "keep 后裁剪态 JA3 应只差 ALPS 码点本身（0x{id:04x}）"
            );
            assert!(
                spec.ja3_string(true).contains(&format!("-{ja3_id}-")),
                "keep 后 JA3 必含 {ja3_id}（0x{id:04x}）"
            );
            // 显式 drop 仍生效：移除 ALPS，JA3 回到无 ALPS 的形态。
            let mut again = spec;
            assert_eq!(again.apply_alps_policy("drop"), 1);
            assert!(!again.has_extension(EXT_APPLICATION_SETTINGS), "drop 后不得残留 0x44cd");
            assert!(!again.has_extension(EXT_APPLICATION_SETTINGS_OLD), "drop 后不得残留 0x4469");
            assert_eq!(
                again.ja3_string(true),
                EXPECTED_JA3_ALPS_DROPPED,
                "显式 drop ALPS(0x{id:04x}) 后 JA3 应等于 EXPECTED_JA3_ALPS_DROPPED"
            );
            // 幂等：已丢弃后再裁一次移除数为 0。
            assert_eq!(again.apply_alps_policy("drop"), 0);
        }
    }

    /// ALPS 诊断模式：keep 保留原样、empty 清空载荷、zerovec 置 00 00；未知值按 drop。
    #[test]
    fn alps_policy_modes_keep_empty_zerovec_and_fallback() {
        let record = build_test_hello_with_alps(EXT_APPLICATION_SETTINGS);
        // keep：保留扩展且 JA3 恢复 17613。
        let mut keep = MirrorSpec::parse_record_untrimmed(&record).expect("未裁剪解析");
        assert_eq!(keep.apply_alps_policy("keep"), 0);
        assert!(keep.has_extension(EXT_APPLICATION_SETTINGS), "keep 应保留 0x44cd");
        assert!(
            keep.ja3_string(true).contains("27-17613-65037"),
            "keep 的 JA3 应含 17613（顺序在预期位置）: {}",
            keep.ja3_string(true)
        );
        let payload = keep
            .extensions()
            .iter()
            .find(|(id, _)| *id == EXT_APPLICATION_SETTINGS)
            .map(|(_, d)| d.clone())
            .expect("keep 后应仍有 0x44cd");
        assert_eq!(payload, vec![0x00, 0x03, 0x02, 0x68, 0x32], "keep 不得改载荷");

        // empty：扩展保留、载荷为空。
        let mut empty = MirrorSpec::parse_record_untrimmed(&record).expect("未裁剪解析");
        assert_eq!(empty.apply_alps_policy("empty"), 0);
        let payload = empty
            .extensions()
            .iter()
            .find(|(id, _)| *id == EXT_APPLICATION_SETTINGS)
            .map(|(_, d)| d.clone())
            .expect("empty 后 0x44cd 应保留");
        assert!(payload.is_empty(), "empty 应清空 ALPS 载荷");
        assert!(empty.ja3_string(true).contains("-17613-"), "empty 不改 JA3 扩展号");
        // empty 之后再 drop：扩展被移除，计数 1。
        assert_eq!(empty.apply_alps_policy("drop"), 1);
        assert!(!empty.has_extension(EXT_APPLICATION_SETTINGS));

        // zerovec：载荷为 00 00。
        let mut zv = MirrorSpec::parse_record_untrimmed(&record).expect("未裁剪解析");
        assert_eq!(zv.apply_alps_policy("zerovec"), 0);
        let payload = zv
            .extensions()
            .iter()
            .find(|(id, _)| *id == EXT_APPLICATION_SETTINGS)
            .map(|(_, d)| d.clone())
            .expect("zerovec 后 0x44cd 应保留");
        assert_eq!(payload, vec![0u8, 0u8], "zerovec 应置 00 00");

        // 未知值（含大小写归一后的 drop）走默认丢弃。
        let mut unknown = MirrorSpec::parse_record_untrimmed(&record).expect("未裁剪解析");
        assert_eq!(unknown.apply_alps_policy("bogus"), 1);
        assert!(!unknown.has_extension(EXT_APPLICATION_SETTINGS));
        // 不带 ALPS 的 hello：drop 返回 0 且不 panic。
        let mut plain = MirrorSpec::parse_record_untrimmed(&record).expect("未裁剪解析");
        assert_eq!(plain.apply_alps_policy("drop"), 1);
        assert_eq!(plain.apply_alps_policy("drop"), 0);
    }

    /// ECH GREASE 改写：长度/结构不变、config_id 避让入站原值（含 256 个随机种子全扫）、
    /// 密文与 payload 不得原样透传；42 字节空 payload 可改写、41 字节原样退回。
    #[test]
    fn grease_ech_rewrites_length_preserved_and_avoids_original_config_id() {
        // 结构：type(1) kdf(2) aead(2) config_id(1) enc_len(2) enc(32) payload_len(2) payload。
        let mut data = vec![0x00u8]; // outer type
        data.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // kdf_id / aead_id
        data.push(0x5a); // 入站原 config_id
        data.extend_from_slice(&[0x00, 0x20]); // enc len = 32
        data.extend_from_slice(&[0x11u8; 32]); // enc
        data.extend_from_slice(&[0x00, 0x04]); // payload len = 4
        data.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]); // payload
        assert_eq!(data.len(), 42 + 4);

        let mut seen = std::collections::HashSet::new();
        for seed in 0u8..=255 {
            let mut random = [0u8; 32];
            random[0] = seed;
            random[1] = seed;
            random[2] = seed.wrapping_mul(31);
            random[3] = seed.wrapping_add(7);
            let out = grease_ech(&data, &random);
            assert_eq!(out.len(), data.len(), "总长必须不变（seed={seed}）");
            assert_eq!(out[0], 0x00, "type 必须是 outer");
            assert_eq!(&out[1..5], &data[1..5], "kdf/aead 沿用入站");
            assert_ne!(out[5], 0x5a, "config_id 必须避让入站原值（seed={seed}）");
            assert_eq!(&out[6..8], &[0x00, 0x20], "enc 长度保持 32");
            assert_eq!(
                u16::from_be_bytes([out[40], out[41]]) as usize,
                data.len() - 42,
                "payload_len 必须保持"
            );
            assert_ne!(&out[8..40], &data[8..40], "enc 不得原样透传（AAD 不匹配）");
            assert_ne!(&out[42..], &data[42..], "payload 不得原样透传");
            assert!(seen.insert(out.clone()), "不同 random 应产出不同字节（seed={seed}）");
        }

        // 边界：42 字节（空 payload）仍改写；41 字节（结构不全）原样退回。
        let mut random = [0u8; 32];
        random[0] = 0x5a; // 故意等于原 config_id：验证撞号 +1 绕开
        let out42 = grease_ech(&data[..42], &random);
        assert_eq!(out42.len(), 42);
        assert_eq!(out42[5], 0x5b, "撞上原 config_id 时应 +1 绕开");
        assert_eq!(&out42[40..42], &[0x00, 0x00], "空 payload 的 payload_len 为 0");
        let short = &data[..41];
        assert_eq!(grease_ech(short, &random), short.to_vec(), "不足 42 字节原样退回");

        // 撞号值 0xff + 1 回绕到 0x00（仍 ≠ 原值 0xff）。
        let mut d = data.clone();
        d[5] = 0xff;
        let mut random = [0u8; 32];
        random[0] = 0xff;
        let out = grease_ech(&d, &random);
        assert_eq!(out[5], 0x00, "0xff 撞号 +1 应回绕到 0x00");
    }

    /// CompressedCertificate（RFC 8879）线格式：algorithm(2)+uncompressed_length(3)+
    /// compressed_certificate_message(3 字节长度前缀 + brotli 数据)，没有 context 字节。
    /// 回归：此前误在开头读了 TLS 1.3 Certificate 的 context，导致 httpbin 等
    /// 返回压缩证书的站点被误判为“需要 585243 字节”。
    #[test]
    fn compressed_certificate_parses_rfc8879_brotli_without_context() {
        use std::io::Write;
        let der = b"FAKECERTDER-BYTES";
        let mut cert_body = vec![0x00u8]; // TLS 1.3 Certificate: empty request_context
        let mut entry = Vec::new();
        entry.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
        entry.extend_from_slice(der);
        entry.extend_from_slice(&[0x00, 0x00]); // 空扩展
        cert_body.extend_from_slice(&(entry.len() as u32).to_be_bytes()[1..]);
        cert_body.extend_from_slice(&entry);

        let mut comp = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut comp, 4096, 4, 22);
            w.write_all(&cert_body).expect("brotli 压缩");
        }
        let mut body = vec![0x00, 0x02]; // algorithm = brotli
        body.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
        body.extend_from_slice(&(comp.len() as u32).to_be_bytes()[1..]);
        body.extend_from_slice(&comp);

        let chain = parse_compressed_certificate(&body).expect("RFC 8879 压缩证书应可解析");
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].as_ref(), der);

        // 解压内容带 4 字节握手头时也接受（部分实现如此）。
        let mut with_header = vec![HS_CERTIFICATE];
        with_header.extend_from_slice(&(cert_body.len() as u32).to_be_bytes()[1..]);
        with_header.extend_from_slice(&cert_body);
        let mut comp2 = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut comp2, 4096, 4, 22);
            w.write_all(&with_header).expect("brotli 压缩");
        }
        let mut body2 = vec![0x00, 0x02];
        body2.extend_from_slice(&(with_header.len() as u32).to_be_bytes()[1..]);
        body2.extend_from_slice(&(comp2.len() as u32).to_be_bytes()[1..]);
        body2.extend_from_slice(&comp2);
        let chain2 = parse_compressed_certificate(&body2).expect("带握手头形态应可解析");
        assert_eq!(chain2[0].as_ref(), der);
    }

    #[test]
    fn resumption_hello_appends_psk_last_and_differs_from_fresh() {
        let raw = build_test_hello();
        let spec = MirrorSpec::parse_record(&raw).expect("解析测试 ClientHello");
        assert!(spec.saw_psk, "原始测试 Hello 带 PSK，解析后应记录 saw_psk");
        assert!(!spec.has_extension(EXT_PRE_SHARED_KEY), "镜像扩展列表仍须剔除入站 PSK");
        let shares = KeyShares::generate(&spec).expect("生成密钥共享").public().expect("公钥");
        let ticket = CachedTicket {
            psk: vec![0x5au8; 32],
            ticket: vec![0x33u8; 64],
            age_add: 0x1122_3344,
            received: Instant::now(),
            lifetime: 3600,
            suite: 0x1301,
            max_early_data: 0,
        };
        let random = [0x77u8; 32];
        let resumed = spec.build_resumption_handshake(&random, &shares, &ticket).expect("恢复 Hello");
        let fresh = spec.build_handshake(&random, &shares, None);
        // 尾部 PSK 扩展 = 4B 扩展头 + 2B identities_len + (2B ticket_len + 64B ticket + 4B age)
        // + 2B binders_len + (1B binder_len + 32B binder) = 111B。
        assert_eq!(resumed.len(), fresh.len() + 111, "恢复 Hello 只多尾部 PSK 扩展");
        let body_len = ((resumed[1] as usize) << 16) | ((resumed[2] as usize) << 8) | resumed[3] as usize;
        assert_eq!(resumed.len(), body_len + 4);
        // 最后一个扩展必须是 pre_shared_key(0x0029)
        let body = &resumed[4..];
        let mut off = 2 + 32;
        off += 1 + body[off] as usize; // session id
        off += 2 + u16::from_be_bytes([body[off], body[off + 1]]) as usize; // cipher suites
        off += 1 + body[off] as usize; // compression
        let extensions_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        let ext_start = off + 2;
        let mut p = ext_start;
        let mut last_id = 0u16;
        let mut count = 0usize;
        while p < ext_start + extensions_len {
            let id = u16::from_be_bytes([body[p], body[p + 1]]);
            let len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
            last_id = id;
            count += 1;
            p += 4 + len;
        }
        assert_eq!(last_id, EXT_PRE_SHARED_KEY, "pre_shared_key 必须是最后一个扩展");
        assert_eq!(count, spec.extensions.len() + 1);
        assert_ne!(resumed, fresh);
        assert!(resumed[resumed.len() - 32..].iter().any(|b| *b != 0), "binder 不能全零");
    }

    #[test]
    fn ticket_cache_max_per_host_and_single_use() {
        let key = format!("cache-test-{}.example\n00", std::process::id());
        let mk = |lifetime: u32| CachedTicket {
            psk: vec![1u8; 32],
            ticket: vec![2u8; 16],
            age_add: 7,
            received: Instant::now(),
            lifetime,
            suite: 0x1301,
            max_early_data: 0,
        };
        for i in 0..6u8 {
            let mut t = mk(3600);
            t.ticket = vec![i; 16];
            store_cached_ticket(key.clone(), t);
        }
        let map = outbound_ticket_cache().lock().unwrap();
        let list = map.get(&key).expect("key exists");
        assert_eq!(list.len(), TICKET_CACHE_MAX_PER_HOST);
        assert_eq!(list[0].ticket[0], 2, "超过上限淘汰最旧");
        drop(map);
        for expected in (2..6u8).rev() {
            let t = take_cached_ticket(&key).expect("应取到票据");
            assert_eq!(t.ticket[0], expected, "后进先出单次使用");
        }
        assert!(take_cached_ticket(&key).is_none(), "取空后不再可用");
        store_cached_ticket(key.clone(), mk(10));
        assert!(take_cached_ticket(&key).is_none(), "低于过期余量的票据不可用");
    }

    #[test]
    fn resumption_hello_never_offers_early_data_even_if_ticket_allows() {
        let raw = build_test_hello();
        let spec = MirrorSpec::parse_record(&raw).expect("解析测试 ClientHello");
        let shares = KeyShares::generate(&spec).expect("生成密钥共享").public().expect("公钥");
        let ticket = CachedTicket {
            psk: vec![0x5au8; 32],
            ticket: vec![0x33u8; 64],
            age_add: 0x1122_3344,
            received: Instant::now(),
            lifetime: 3600,
            suite: 0x1301,
            max_early_data: 14336,
        };
        let random = [0x78u8; 32];
        let resumed = spec.build_resumption_handshake(&random, &shares, &ticket).expect("恢复 Hello");
        let fresh = spec.build_handshake(&random, &shares, None);
        // 入站 rustls 未配置 max_early_data_size，出站绝不报价 early_data：
        // 即使源站票据允许 0-RTT，也只多尾部 PSK 扩展 111B，不含 0x002a。
        assert_eq!(resumed.len(), fresh.len() + 111);
        let body = &resumed[4..];
        let mut off = 2 + 32;
        off += 1 + body[off] as usize;
        off += 2 + u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        off += 1 + body[off] as usize;
        let extensions_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        let ext_start = off + 2;
        let mut p = ext_start;
        let mut ids: Vec<u16> = Vec::new();
        while p < ext_start + extensions_len {
            let id = u16::from_be_bytes([body[p], body[p + 1]]);
            let len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
            ids.push(id);
            p += 4 + len;
        }
        assert_eq!(ids.len(), spec.extensions.len() + 1);
        assert!(!ids.contains(&EXT_EARLY_DATA), "不得报价 early_data(0x002a)");
        assert_eq!(*ids.last().unwrap(), EXT_PRE_SHARED_KEY, "pre_shared_key 必须最后");
    }

    #[test]
    fn encrypted_extensions_rejects_early_data_acceptance() {
        // 本端从未报价 early_data：源站回空 / 非空 0x002a 都必须协议错误。
        assert!(check_encrypted_extensions(&[0x00, 0x04, 0x00, 0x2a, 0x00, 0x00]).is_err());
        assert!(check_encrypted_extensions(&[0x00, 0x05, 0x00, 0x2a, 0x00, 0x01, 0x00]).is_err());
        // 无扩展（空列表）正常解析。
        let ee = check_encrypted_extensions(&[0x00, 0x00]).expect("解析空 EE");
        assert!(ee.alpn.is_none());
        assert!(ee.alps.is_none());
    }
    fn parse_test_exts(hs: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let body = &hs[4..];
        let mut off = 34usize;
        off += 1 + body[off] as usize;
        off += 2 + u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        off += 1 + body[off] as usize;
        let ext_len = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
        let mut p = off + 2;
        let end = p + ext_len;
        let mut out = Vec::new();
        while p < end {
            let id = u16::from_be_bytes([body[p], body[p + 1]]);
            let len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
            out.push((id, body[p + 4..p + 4 + len].to_vec()));
            p += 4 + len;
        }
        assert_eq!(p, end, "扩展区必须恰好解析完");
        out
    }

    fn test_handshake_msg(typ: u8, body: &[u8]) -> Vec<u8> {
        let n = body.len();
        let mut msg = vec![typ, (n >> 16) as u8, (n >> 8) as u8, n as u8];
        msg.extend_from_slice(body);
        msg
    }

    fn assemble_test_hrr(spec: &MirrorSpec, suite: u16, exts: &[Vec<u8>]) -> Vec<u8> {
        let ext_bytes = exts.concat();
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&HRR_RANDOM);
        body.push(spec.session_id.len() as u8);
        body.extend_from_slice(&spec.session_id);
        body.extend(suite.to_be_bytes());
        body.push(0);
        body.extend((ext_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_bytes);
        test_handshake_msg(HS_SERVER_HELLO, &body)
    }

    /// 可注入任意 key_share 载荷的 HRR 构造器，供正向向量与畸形拒绝用例共用。
    fn build_test_hrr_with_ks_payload(
        spec: &MirrorSpec,
        suite: u16,
        ks_payload: Option<&[u8]>,
        cookie: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.push(ext(EXT_SUPPORTED_VERSIONS, &0x0304u16.to_be_bytes()));
        if let Some(p) = ks_payload {
            exts.push(ext(EXT_KEY_SHARE, p));
        }
        if let Some(c) = cookie {
            let mut ck = Vec::with_capacity(2 + c.len());
            ck.extend((c.len() as u16).to_be_bytes());
            ck.extend_from_slice(c);
            exts.push(ext(EXT_COOKIE, &ck));
        }
        assemble_test_hrr(spec, suite, &exts)
    }

    fn build_test_hrr(spec: &MirrorSpec, suite: u16, group: Option<u16>, cookie: Option<&[u8]>) -> Vec<u8> {
        // RFC 8446 §4.2.8：KeyShareHelloRetryRequest 只有 2 字节 NamedGroup。
        let gs = group.map(|g| g.to_be_bytes().to_vec());
        build_test_hrr_with_ks_payload(spec, suite, gs.as_deref(), cookie)
    }

    async fn read_plain_test_record<S>(s: &mut S) -> (u16, Vec<u8>)
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let mut h = [0u8; 5];
        s.read_exact(&mut h).await.expect("读取记录头失败");
        assert_eq!(h[0], RECORD_HANDSHAKE, "只接受握手记录");
        let ver = u16::from_be_bytes([h[1], h[2]]);
        let len = u16::from_be_bytes([h[3], h[4]]) as usize;
        let mut p = vec![0u8; len];
        s.read_exact(&mut p).await.expect("读取记录负载失败");
        (ver, p)
    }

    async fn write_plain_test_record<S>(s: &mut S, version: u16, payload: &[u8])
    where
        S: tokio::io::AsyncWrite + Unpin,
    {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(RECORD_HANDSHAKE);
        out.extend(version.to_be_bytes());
        out.extend((payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        s.write_all(&out).await.expect("写记录失败");
        s.flush().await.expect("flush 失败");
    }

    #[test]
    fn compute_psk_binder_binds_transcript_prefix_and_supports_sha384() {
        let psk = [0x5au8; 32];
        let hello = vec![0x11u8; 180];
        for hash in [Hash::Sha256, Hash::Sha384] {
            let empty = compute_psk_binder(hash, &psk, &[], &hello);
            assert_eq!(empty.len(), hash.len());
            assert!(empty.iter().any(|b| *b != 0));
            let mut prefix = vec![0xabu8; 7];
            let bound = compute_psk_binder(hash, &psk, &prefix, &hello);
            assert_ne!(empty, bound, "非空 HRR 前缀必须改变 binder");
            prefix[0] ^= 1;
            assert_ne!(bound, compute_psk_binder(hash, &psk, &prefix, &hello));
            // fill_psk_binder 只改末尾 hash.len() 字节 binder，截断口径是去掉 2+1+hash.len()。
            let mut hs = Vec::new();
            hs.extend_from_slice(&hello);
            hs.extend_from_slice(&[0u8; 2 + 1]);
            hs.extend_from_slice(&vec![0u8; hash.len()]);
            let orig_len = hs.len();
            fill_psk_binder(&mut hs, hash, &psk, &[]).expect("填 binder");
            assert_eq!(hs.len(), orig_len);
            assert_eq!(&hs[..hello.len()], &hello[..], "binder 之外不得改动");
            assert_eq!(&hs[hello.len() + 3..], empty.as_slice());
        }
    }

    #[test]
    fn ticket_cache_key_includes_port_and_fresh_retry_clears_psk_only() {
        let raw = build_test_hello();
        let spec = MirrorSpec::parse_record(&raw).expect("解析测试 ClientHello");
        assert!(spec.saw_psk);
        let a = ticket_cache_key("Example.COM", 443, &spec);
        assert_eq!(a, ticket_cache_key("example.com", 443, &spec));
        assert_ne!(a, ticket_cache_key("example.com", 8443, &spec), "端口不同不得共用票据缓存键");
        let retry = spec.for_fresh_retry();
        assert!(!retry.saw_psk, "重试分支必须强制完整握手");
        assert!(spec.saw_psk, "原 spec 不得被改动");
        assert_eq!(
            retry.extensions().iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            spec.extensions().iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            "除恢复标记外镜像指纹结构不变"
        );
        assert_eq!(retry.ja3_string(true), spec.ja3_string(true));
    }

    #[tokio::test]
    async fn connect_reuses_psk_across_hrr_and_rebinds_same_connection() {
        let raw = build_test_hello();
        let spec = MirrorSpec::parse_record(&raw).expect("解析测试 ClientHello");
        assert!(spec.saw_psk);
        let host = format!("hrr-rebind-{}.example", std::process::id());
        let port = 8443u16;
        let psk = vec![0x5au8; 32];
        let ticket_bytes = vec![0x33u8; 64];
        let max_early_data = 14336u32;
        let ticket = CachedTicket {
            psk: psk.clone(),
            ticket: ticket_bytes.clone(),
            age_add: 0x1122_3344,
            received: Instant::now(),
            lifetime: 3600,
            suite: 0x1301,
            max_early_data,
        };
        let key = ticket_cache_key(&host, port, &spec);
        store_cached_ticket(key.clone(), ticket);
        let cookie = vec![0xdeu8, 0xad, 0xbe, 0xef, 0x01, 0x02];
        let hrr = build_test_hrr(&spec, 0x1301, Some(GROUP_P384), Some(&cookie));
        let (client, mut server) = tokio::io::duplex(128 * 1024);
        let spec_for_server = spec.clone();
        let hrr_for_server = hrr.clone();
        let server_task = tokio::spawn(async move {
            let (v1, ch1) = read_plain_test_record(&mut server).await;
            write_plain_test_record(&mut server, 0x0303, &hrr_for_server).await;
            let (v2, ch2) = read_plain_test_record(&mut server).await;
            drop(server);
            (v1, ch1, v2, ch2, spec_for_server)
        });
        let result = connect(client, &spec, &host, port).await;
        assert!(result.is_err(), "mock 在 CH2 后挂断，connect 应报错而不是静默成功");
        let (v1, ch1, v2, ch2, _spec_srv) = server_task.await.expect("mock 任务不应 panic");
        assert_eq!(v1, 0x0301, "初始 ClientHello 记录版本保持 0x0301");
        assert_eq!(v2, 0x0303, "HRR 后的 ClientHello2 记录版本须为 0x0303");
        assert!(take_cached_ticket(&key).is_none());

        let e1 = parse_test_exts(&ch1);
        assert!(!e1.iter().any(|(id, _)| *id == EXT_EARLY_DATA), "CH1 不得报价 early_data");
        assert_eq!(e1.last().unwrap().0, EXT_PRE_SHARED_KEY, "CH1 PSK 必须最后");
        let e2 = parse_test_exts(&ch2);
        assert!(!e2.iter().any(|(id, _)| *id == EXT_EARLY_DATA), "CH2 不得报价 early_data");
        assert_eq!(e2.last().unwrap().0, EXT_PRE_SHARED_KEY, "CH2 同哈希 HRR 后 PSK 仍保留且最后");
        assert_eq!(e2.len(), spec.extensions().len() + 2, "CH2 = 镜像扩展 + cookie + PSK");

        let get = |exts: &[(u16, Vec<u8>)], id: u16| -> Option<Vec<u8>> {
            exts.iter().find(|(i, _)| *i == id).map(|(_, d)| d.clone())
        };
        let ck = get(&e2, EXT_COOKIE).expect("CH2 必须带 cookie");
        let mut want_ck = (cookie.len() as u16).to_be_bytes().to_vec();
        want_ck.extend_from_slice(&cookie);
        assert_eq!(ck, want_ck, "cookie 必须只有一层 u16 长度前缀");
        let ks2 = get(&e2, EXT_KEY_SHARE).expect("CH2 必须带 key_share");
        assert_eq!(u16::from_be_bytes([ks2[2], ks2[3]]), GROUP_P384);
        assert_eq!(ks2.len(), 2 + 2 + 2 + 97, "HRR 后只发送所要求的单个 P-384 共享");
        assert_eq!(ks2[0..2], ((ks2.len() - 2) as u16).to_be_bytes());
        assert_ne!(get(&e1, EXT_KEY_SHARE).unwrap(), ks2);

        // Random / legacy_session_id 与 CH1 相同；除 key_share/cookie/PSK 尾部外逐字节保形。
        assert_eq!(&ch1[6..38], &ch2[6..38], "random 必须沿用 CH1");
        assert_eq!(&ch1[38..71], &ch2[38..71], "session_id 必须沿用 CH1");
        for (id, d) in &e1 {
            if *id == EXT_KEY_SHARE || *id == EXT_COOKIE || *id == EXT_PRE_SHARED_KEY {
                continue;
            }
            assert_eq!(get(&e2, *id).as_ref(), Some(d), "扩展 0x{id:04x} 必须原样保形");
        }
        let ech1 = get(&e1, EXT_ECH).expect("测试 Hello 带 ECH");
        let ech2 = get(&e2, EXT_ECH).expect("CH2 带 ECH");
        assert_eq!(ech1, ech2, "同 random 下 GREASE ECH 逐字节不变");
        assert!(ch1.windows(ticket_bytes.len()).any(|w| w == ticket_bytes.as_slice()));
        assert!(ch2.windows(ticket_bytes.len()).any(|w| w == ticket_bytes.as_slice()), "CH2 复用同一票据 identity");

        // 独立重算：message_hash(SHA256, CH1) || HRR 原文 || Truncate(CH2)，HMAC 校验末尾 32B binder。
        let mut prefix = build_message_hash(Hash::Sha256, &ch1);
        prefix.extend_from_slice(&hrr);
        let split = ch2.len() - 35;
        assert_eq!(&ch2[split..split + 2], &[0x00, 0x21], "单 binder 列表长度 1+32=33");
        assert_eq!(ch2[split + 2], 32);
        let expected = compute_psk_binder(Hash::Sha256, &psk, &prefix, &ch2[..split]);
        assert_eq!(&ch2[ch2.len() - 32..], expected.as_slice(), "HRR 后 binder 必须覆盖 CH1+HRR");
        assert!(expected.iter().any(|b| *b != 0));
    }

    #[tokio::test]
    async fn connect_drops_psk_when_hrr_suite_hash_differs() {
        let raw = build_test_hello();
        let spec = MirrorSpec::parse_record(&raw).expect("解析测试 ClientHello");
        let host = format!("hrr-hash-{}.example", std::process::id());
        let port = 8444u16;
        let ticket = CachedTicket {
            psk: vec![0x6bu8; 32],
            ticket: vec![0x44u8; 64],
            age_add: 9,
            received: Instant::now(),
            lifetime: 3600,
            suite: 0x1301,
            max_early_data: 14336,
        };
        let key = ticket_cache_key(&host, port, &spec);
        store_cached_ticket(key.clone(), ticket);
        let cookie = vec![0x01u8, 0x03, 0x05, 0x07];
        // SHA256 票据遇到 SHA384 套件(0x1302)的 HRR：RFC 8446 §4.1.4 要求 CH2 不得带该 PSK。
        let hrr = build_test_hrr(&spec, 0x1302, Some(GROUP_P384), Some(&cookie));
        let (client, mut server) = tokio::io::duplex(128 * 1024);
        let server_task = tokio::spawn(async move {
            let (_v1, ch1) = read_plain_test_record(&mut server).await;
            write_plain_test_record(&mut server, 0x0303, &hrr).await;
            let (v2, ch2) = read_plain_test_record(&mut server).await;
            drop(server);
            (ch1, v2, ch2)
        });
        let result = connect(client, &spec, &host, port).await;
        assert!(result.is_err());
        let (ch1, v2, ch2) = server_task.await.expect("mock 任务不应 panic");
        assert_eq!(v2, 0x0303);
        let e1 = parse_test_exts(&ch1);
        assert_eq!(e1.last().unwrap().0, EXT_PRE_SHARED_KEY, "CH1 仍尝试恢复");
        let e2 = parse_test_exts(&ch2);
        assert!(!e2.iter().any(|(id, _)| *id == EXT_PRE_SHARED_KEY), "CH2 不得带哈希不匹配的 PSK");
        assert!(!e2.iter().any(|(id, _)| *id == EXT_EARLY_DATA));
        let ck = e2.iter().find(|(id, _)| *id == EXT_COOKIE).map(|(_, d)| d.clone()).expect("CH2 带 cookie");
        assert_eq!(&ck[..2], &(cookie.len() as u16).to_be_bytes());
        assert_eq!(&ck[2..], cookie.as_slice());
        let ks2 = e2.iter().find(|(id, _)| *id == EXT_KEY_SHARE).map(|(_, d)| d.clone()).expect("CH2 带 key_share");
        assert_eq!(ks2.len(), 2 + 2 + 2 + 97);
        assert_eq!(u16::from_be_bytes([ks2[2], ks2[3]]), GROUP_P384);
        assert!(take_cached_ticket(&key).is_none(), "票据单次使用，不回存");
    }

    /// 独立 binder 预言机：只用 ring 的摘要/HMAC 原语重算 RFC 8446 §4.2.11.2，
    /// 不复用生产的 HKDF/derive_secret/compute_psk_binder，避免同实现自证。
    fn independent_binder(
        hash: Hash,
        psk: &[u8],
        transcript_prefix: &[u8],
        truncated_hello: &[u8],
    ) -> Vec<u8> {
        let digest_alg: &'static ring::digest::Algorithm = match hash {
            Hash::Sha256 => &ring::digest::SHA256,
            Hash::Sha384 => &ring::digest::SHA384,
        };
        let hmac_alg: ring::hmac::Algorithm = match hash {
            Hash::Sha256 => ring::hmac::HMAC_SHA256,
            Hash::Sha384 => ring::hmac::HMAC_SHA384,
        };
        let hash_bytes = |data: &[u8]| ring::digest::digest(digest_alg, data).as_ref().to_vec();
        let mac = |key: &[u8], data: &[u8]| {
            ring::hmac::sign(&ring::hmac::Key::new(hmac_alg, key), data).as_ref().to_vec()
        };
        // HKDF-Extract(salt=Hash.length 个 0, IKM=PSK)。
        let hlen = hash_bytes(&[]).len();
        let zeros = vec![0u8; hlen];
        let early_secret = mac(&zeros, psk);
        // HKDF-Expand-Label，输出长度恰为 Hash.length ⇒ 只需 HKDF-Expand 的 T(1) 块。
        let expand_label = |secret: &[u8], label: &[u8], context: &[u8]| -> Vec<u8> {
            let mut info = Vec::new();
            info.extend((hlen as u16).to_be_bytes());
            info.push((6 + label.len()) as u8);
            info.extend_from_slice(b"tls13 ");
            info.extend_from_slice(label);
            info.push(context.len() as u8);
            info.extend_from_slice(context);
            info.push(1u8);
            mac(secret, &info)
        };
        let binder_key = expand_label(&early_secret, b"res binder", &hash_bytes(&[]));
        let finished_key = expand_label(&binder_key, b"finished", &[]);
        let mut transcript = transcript_prefix.to_vec();
        transcript.extend_from_slice(truncated_hello);
        mac(&finished_key, &hash_bytes(&transcript))
    }

    /// 独立 traffic upd 预言机：只用 ring HMAC 手写 HkdfLabel 并算单块 HKDF-Expand，
    /// 不复用生产 hkdf_expand_label/派生逻辑（RFC 8446 §7.1/§7.2）。
    fn independent_traffic_update(hash: Hash, secret: &[u8]) -> Vec<u8> {
        let hmac_alg: ring::hmac::Algorithm = match hash {
            Hash::Sha256 => ring::hmac::HMAC_SHA256,
            Hash::Sha384 => ring::hmac::HMAC_SHA384,
        };
        let hlen = hash.len();
        let mut info = Vec::new();
        info.extend((hlen as u16).to_be_bytes());
        let label = b"traffic upd";
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(0); // 空上下文
        info.push(1); // HKDF-Expand 的 T(1) 计数器
        ring::hmac::sign(&ring::hmac::Key::new(hmac_alg, secret), &info)
            .as_ref()
            .to_vec()
    }

    /// 仅用来扮演对端发包/收包的记录层，密钥派生与生产同源；被验证的密钥轮换本身
    /// 由独立预言机核对，真实互通由 rustls 源站端到端覆盖。
    fn test_cipher_for_secret(hash: Hash, kind: AeadKind, secret: &[u8]) -> RecordCipher {
        let key = hkdf_expand_label(hash, secret, b"key", &[], kind.key_len());
        let iv = hkdf_expand_label(hash, secret, b"iv", &[], 12);
        RecordCipher::new(kind, &key, &iv, false, AadMode::Tls13).expect("测试记录密钥")
    }

    fn build_test_server_hello(
        spec: &MirrorSpec,
        suite: u16,
        server_group: u16,
        server_pub: &[u8],
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.extend(ext(EXT_SUPPORTED_VERSIONS, &0x0304u16.to_be_bytes()));
        let mut ks = Vec::with_capacity(4 + server_pub.len());
        ks.extend(server_group.to_be_bytes());
        ks.extend((server_pub.len() as u16).to_be_bytes());
        ks.extend_from_slice(server_pub);
        exts.extend(ext(EXT_KEY_SHARE, &ks));
        exts.extend(ext(EXT_PRE_SHARED_KEY, &0u16.to_be_bytes()));
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x77u8; 32]);
        body.push(spec.session_id.len() as u8);
        body.extend_from_slice(&spec.session_id);
        body.extend(suite.to_be_bytes());
        body.push(0);
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        test_handshake_msg(HS_SERVER_HELLO, &body)
    }

    /// 完整成功路径：HRR → 同连接 PSK CH2 → 最终 ServerHello → 加密 EE/Finished →
    /// 客户端 Finished → 应用数据 ping/pong。mock 仅充当协议对端，全部密钥由 ring 原语
    /// 独立派生，并用独立 binder 预言机核对 CH1/CH2。
    async fn hrr_full_handshake_case(
        suite: u16,
        hrr_group: Option<u16>,
        cookie: Option<Vec<u8>>,
        server_group: u16,
        host: String,
        port: u16,
    ) {
        hrr_full_handshake_case_with_hello(
            build_test_hello(),
            suite,
            hrr_group,
            cookie,
            server_group,
            host,
            port,
        )
        .await;
    }

    /// 与 `hrr_full_handshake_case` 相同，但入站 ClientHello 可定制（supported_groups/key_share）。
    async fn hrr_full_handshake_case_with_hello(
        raw: Vec<u8>,
        suite: u16,
        hrr_group: Option<u16>,
        cookie: Option<Vec<u8>>,
        server_group: u16,
        host: String,
        port: u16,
    ) {
        let spec = MirrorSpec::parse_record(&raw).expect("解析测试 ClientHello");
        assert!(spec.saw_psk);
        let (hash, _) = tls13_suite(suite).expect("测试套件必须是 TLS1.3");
        let hlen = hash.len();
        let psk = vec![0x5au8; hlen];
        let ticket_bytes = vec![0x33u8; 64];
        let key = ticket_cache_key(&host, port, &spec);
        store_cached_ticket(
            key.clone(),
            CachedTicket {
                psk: psk.clone(),
                ticket: ticket_bytes.clone(),
                age_add: 0x1122_3344,
                received: Instant::now(),
                lifetime: 3600,
                suite,
                max_early_data: 14336,
            },
        );
        let hrr = build_test_hrr(&spec, suite, hrr_group, cookie.as_deref());
        let (client, mut server) = tokio::io::duplex(256 * 1024);
        let hrr_for_server = hrr.clone();
        let spec_for_server = spec.clone();
        let psk_for_server = psk.clone();
        let server_task = tokio::spawn(async move {
            let (v1, ch1) = read_plain_test_record(&mut server).await;
            assert_eq!(v1, 0x0301, "CH1 记录版本必须保持 0x0301");
            // 先独立核对 CH1 binder（无 HRR 前缀）。
            let split1 = ch1.len() - (2 + 1 + hlen);
            assert_eq!(ch1[split1 + 2] as usize, hlen);
            let want_ch1 = independent_binder(hash, &psk_for_server, &[], &ch1[..split1]);
            assert_eq!(&ch1[split1 + 3..], want_ch1.as_slice(), "独立预言机：CH1 binder");
            write_plain_test_record(&mut server, 0x0303, &hrr_for_server).await;
            let (v2, ch2) = read_plain_test_record(&mut server).await;
            assert_eq!(v2, 0x0303, "CH2 记录版本必须为 0x0303");
            let e2 = parse_test_exts(&ch2);
            assert!(!e2.iter().any(|(id, _)| *id == EXT_EARLY_DATA));
            assert_eq!(e2.last().map(|(id, _)| *id), Some(EXT_PRE_SHARED_KEY));
            // 服务器视角 transcript 前缀与独立 binder 校验。
            let mut prefix = build_message_hash(hash, &ch1);
            prefix.extend_from_slice(&hrr_for_server);
            let split2 = ch2.len() - (2 + 1 + hlen);
            assert_eq!(ch2[split2 + 2] as usize, hlen);
            let want_ch2 = independent_binder(hash, &psk_for_server, &prefix, &ch2[..split2]);
            assert_eq!(&ch2[split2 + 3..], want_ch2.as_slice(), "独立预言机：HRR 后 CH2 binder");
            assert_eq!(u16::from_be_bytes([ch2[split2], ch2[split2 + 1]]) as usize, 1 + hlen);
            // 从 CH2 取出客户端所选组的临时公钥，生成服务端临时密钥并协商共享密钥。
            let ks2 = e2
                .iter()
                .find(|(id, _)| *id == EXT_KEY_SHARE)
                .map(|(_, d)| d.clone())
                .expect("CH2 必须带 key_share");
            assert_eq!(u16::from_be_bytes([ks2[0], ks2[1]]) as usize + 2, ks2.len());
            let mut p = 2usize;
            let mut client_pub: Option<Vec<u8>> = None;
            while p < ks2.len() {
                assert!(p + 4 <= ks2.len(), "key_share 条目头被截断");
                let g = u16::from_be_bytes([ks2[p], ks2[p + 1]]);
                let n = u16::from_be_bytes([ks2[p + 2], ks2[p + 3]]) as usize;
                assert!(p + 4 + n <= ks2.len(), "key_share 公钥长度越界");
                if g == server_group {
                    client_pub = Some(ks2[p + 4..p + 4 + n].to_vec());
                }
                p += 4 + n;
            }
            assert_eq!(p, ks2.len(), "key_share 列表必须恰好解析完");
            let client_pub = client_pub.expect("CH2 必须含服务端所选组的密钥共享");
            let (shared, server_pub) = if server_group == GROUP_X25519_KYBER768_DRAFT00 {
                // 草案 §3：客户端共享 = X25519 公钥(32) || Kyber 公钥(1184)。
                assert_eq!(
                    client_pub.len(),
                    32 + safe_pqc_kyber::KYBER_PUBLICKEYBYTES,
                    "0x6399 客户端共享必须为 X25519 公钥(32)||Kyber 公钥(1184)"
                );
                let (client_x, client_kyber) = client_pub.split_at(32);
                let alg = &ring::agreement::X25519;
                let server_x = ring::agreement::EphemeralPrivateKey::generate(
                    alg,
                    &ring::rand::SystemRandom::new(),
                )
                .expect("生成服务端 X25519 临时密钥");
                let server_x_pub = server_x
                    .compute_public_key()
                    .expect("计算服务端 X25519 临时公钥")
                    .as_ref()
                    .to_vec();
                let mut rng = TestKyberRng(0x9e37_79b9_7f4a_7c15);
                let (ct, kyber_ss) = safe_pqc_kyber::encapsulate(client_kyber, &mut rng)
                    .expect("服务端对客户端 Kyber 公钥封装");
                assert_eq!(ct.len(), 1088);
                let x_ss = ring::agreement::agree_ephemeral(
                    server_x,
                    &ring::agreement::UnparsedPublicKey::new(alg, client_x),
                    |secret| secret.to_vec(),
                )
                .expect("服务端 X25519 协商");
                // 草案 §3：共享密钥 = X25519 共享(32) || Kyber 共享(32)。
                let mut shared = Vec::with_capacity(64);
                shared.extend_from_slice(&x_ss);
                shared.extend_from_slice(&kyber_ss);
                // 服务端共享 = X25519 公钥(32) || Kyber 密文(1088)。
                let mut server_pub = Vec::with_capacity(32 + ct.len());
                server_pub.extend_from_slice(&server_x_pub);
                server_pub.extend_from_slice(&ct);
                (shared, server_pub)
            } else {
                let alg = group_agreement_alg(server_group).expect("测试组须有 ECDH 算法");
                let server_priv = ring::agreement::EphemeralPrivateKey::generate(
                    alg,
                    &ring::rand::SystemRandom::new(),
                )
                .expect("生成服务端临时密钥");
                let server_pub = server_priv
                    .compute_public_key()
                    .expect("计算服务端临时公钥")
                    .as_ref()
                    .to_vec();
                let shared = ring::agreement::agree_ephemeral(
                    server_priv,
                    &ring::agreement::UnparsedPublicKey::new(alg, &client_pub),
                    |secret| secret.to_vec(),
                )
                .expect("服务端 ECDH 协商");
                (shared, server_pub)
            };
            let sh_msg = build_test_server_hello(&spec_for_server, suite, server_group, &server_pub);
            let mut th_input = prefix.clone();
            th_input.extend_from_slice(&ch2);
            th_input.extend_from_slice(&sh_msg);
            let th_sh = hash.digest(&th_input);
            let ks = Tls13KeySchedule::new_with_psk(suite, &shared, &th_sh, Some(psk_for_server.as_slice()))
                .expect("服务端派生握手密钥");
            // 最终 ServerHello 是明文握手记录；mock 之前漏发它会让客户端先读到加密记录。
            write_plain_test_record(&mut server, 0x0303, &sh_msg).await;
            let mut sconn = Conn::new(server);
            sconn.tls13 = true;
            sconn.transcript = prefix.clone();
            sconn.transcript.extend_from_slice(&ch2);
            sconn.transcript.extend_from_slice(&sh_msg);
            let c_hs = ks.cipher(&ks.client_hs_secret).expect("客户端握手密钥");
            let s_hs = ks.cipher(&ks.server_hs_secret).expect("服务端握手密钥");
            sconn.set_ciphers(Some(c_hs), Some(s_hs));
            sconn
                .write_handshake(HS_ENCRYPTED_EXTENSIONS, &[0x00, 0x00])
                .await
                .expect("发送加密 EncryptedExtensions");
            let th_before_sfin = sconn.transcript_hash(hash);
            let server_finished = ks.finished(&ks.server_hs_secret, &th_before_sfin);
            sconn
                .write_handshake(HS_FINISHED, &server_finished)
                .await
                .expect("发送服务端 Finished");
            let th_app = sconn.transcript_hash(hash);
            let (ctyp, cfin) = sconn.read_handshake().await.expect("读取客户端 Finished");
            assert_eq!(ctyp, HS_FINISHED, "客户端在 EE 后应发 Finished");
            assert_eq!(
                cfin,
                ks.finished(&ks.client_hs_secret, &th_app),
                "客户端 Finished 必须验证通过（服务端密钥 + transcript 一致）"
            );
            let c_ap = ks.app_secret(b"c ap traffic", &th_app);
            let s_ap = ks.app_secret(b"s ap traffic", &th_app);
            sconn.set_ciphers(
                Some(ks.cipher(&c_ap).expect("客户端应用密钥")),
                Some(ks.cipher(&s_ap).expect("服务端应用密钥")),
            );
            sconn
                .write_record(RECORD_APPLICATION_DATA, b"pong")
                .await
                .expect("服务端写应用数据 pong");
            let (rtyp, rpayload) = sconn.read_record().await.expect("服务端读客户端应用数据");
            assert_eq!(rtyp, RECORD_APPLICATION_DATA, "应用数据内层类型");
            assert_eq!(rpayload, b"ping", "服务端应用数据解密内容");
            drop(sconn);
            (v1, ch1, v2, ch2)
        });
        let mut stream = connect(client, &spec, &host, port)
            .await
            .expect("HRR 后应完成同一连接上的 PSK 恢复握手");
        stream.write_all(b"ping").await.expect("客户端写 ping");
        stream.flush().await.expect("flush ping");
        let mut pong = [0u8; 4];
        stream.read_exact(&mut pong).await.expect("客户端读 pong");
        assert_eq!(&pong, b"pong", "握手后应用数据双向可读");
        let (v1, ch1, v2, ch2) = server_task.await.expect("mock 服务端任务不应 panic");
        assert_eq!((v1, v2), (0x0301, 0x0303));
        assert!(take_cached_ticket(&key).is_none(), "同一票据只取出一次、不回存");

        let e1 = parse_test_exts(&ch1);
        let e2 = parse_test_exts(&ch2);
        assert!(e1.iter().all(|(id, _)| *id != EXT_EARLY_DATA));
        assert!(e2.iter().all(|(id, _)| *id != EXT_EARLY_DATA), "HRR 后也不得报价 early_data");
        assert_eq!(e1.last().map(|(id, _)| *id), Some(EXT_PRE_SHARED_KEY));
        assert_eq!(e2.last().map(|(id, _)| *id), Some(EXT_PRE_SHARED_KEY));
        assert_eq!(e2.len(), spec.extensions().len() + 1 + usize::from(cookie.is_some()));
        let get = |exts: &[(u16, Vec<u8>)], id: u16| -> Option<Vec<u8>> {
            exts.iter().find(|(i, _)| *i == id).map(|(_, d)| d.clone())
        };
        assert_eq!(&ch1[6..38], &ch2[6..38], "CH2 沿用 CH1 random");
        assert_eq!(&ch1[38..71], &ch2[38..71], "CH2 沿用 CH1 session_id");
        assert!(ch2.windows(ticket_bytes.len()).any(|w| w == ticket_bytes.as_slice()));
        let ech1 = get(&e1, EXT_ECH).expect("CH1 带 GREASE ECH");
        let ech2 = get(&e2, EXT_ECH).expect("CH2 带 GREASE ECH");
        assert_eq!(ech1, ech2, "同 random 下 GREASE ECH 逐字节保形");
        let ks1 = get(&e1, EXT_KEY_SHARE).expect("CH1 key_share");
        let ks2 = get(&e2, EXT_KEY_SHARE).expect("CH2 key_share");
        match hrr_group {
            Some(g) => {
                let pub_len = match g {
                    GROUP_P256 => 65usize,
                    GROUP_P384 => 97usize,
                    GROUP_X25519 => 32usize,
                    GROUP_X25519_KYBER768_DRAFT00 => 32 + safe_pqc_kyber::KYBER_PUBLICKEYBYTES,
                    other => panic!("未预期的测试组 0x{other:04x}"),
                };
                assert_eq!(ks2.len(), 2 + 2 + 2 + pub_len, "HRR 后只发所要求的单组共享");
                assert_eq!(u16::from_be_bytes([ks2[2], ks2[3]]), g);
                assert_eq!(u16::from_be_bytes([ks2[4], ks2[5]]) as usize, pub_len);
                assert_ne!(ks1, ks2, "重新生成的单组共享与 CH1 不同");
            }
            None => {
                assert_eq!(ks2, ks1, "cookie-only HRR 不更换/不裁剪原密钥共享");
            }
        }
        match &cookie {
            Some(c) => {
                let ck = get(&e2, EXT_COOKIE).expect("CH2 带 cookie");
                let mut want = (c.len() as u16).to_be_bytes().to_vec();
                want.extend_from_slice(c);
                assert_eq!(ck, want, "cookie 必须恰好一层 u16 长度前缀且内容一致");
            }
            None => assert!(get(&e2, EXT_COOKIE).is_none(), "无 cookie 的 HRR 不得自造 cookie"),
        }
        for (id, data) in &e1 {
            if [EXT_KEY_SHARE, EXT_COOKIE, EXT_PRE_SHARED_KEY].contains(id) {
                continue;
            }
            assert_eq!(get(&e2, *id).as_ref(), Some(data), "扩展 0x{id:04x} 必须原样保形");
        }
    }

    #[tokio::test]
    async fn connect_completes_cookie_and_key_share_hrr_with_resumed_handshake() {
        let pid = std::process::id();
        hrr_full_handshake_case(
            0x1301,
            // P-384 在 CH1 的 supported_groups 内、但未出现在 CH1 的 key_share 中，才是合法 HRR 目标。
            Some(GROUP_P384),
            Some(vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]),
            GROUP_P384,
            format!("hrr-fullp384c-{pid}.example"),
            8451,
        )
        .await;
    }

    #[tokio::test]
    async fn connect_completes_cookie_only_hrr_with_sha384_resumption() {
        let pid = std::process::id();
        hrr_full_handshake_case(
            0x1302,
            None,
            Some(vec![0xca, 0xfe, 0xba, 0xbe]),
            GROUP_P256,
            format!("hrr-full384-{pid}.example"),
            8452,
        )
        .await;
    }

    #[tokio::test]
    async fn connect_completes_key_share_only_hrr_with_p384_resumption() {
        let pid = std::process::id();
        hrr_full_handshake_case(
            0x1301,
            Some(GROUP_P384),
            None,
            GROUP_P384,
            format!("hrr-fullp384-{pid}.example"),
            8453,
        )
        .await;
    }

    async fn expect_hrr_rejected(hrr: Vec<u8>, host: &str, port: u16) -> String {
        let raw = build_test_hello();
        let spec = MirrorSpec::parse_record(&raw).expect("解析测试 ClientHello");
        let (client, mut server) = tokio::io::duplex(128 * 1024);
        let server_task = tokio::spawn(async move {
            let _ = read_plain_test_record(&mut server).await;
            write_plain_test_record(&mut server, 0x0303, &hrr).await;
            drop(server);
        });
        let result = connect(client, &spec, host, port).await;
        let _ = server_task.await;
        let err = result.err().expect("畸形 HRR 必须被协议层拒绝，而不是继续握手");
        err.to_string()
    }

    #[tokio::test]
    async fn hrr_rejects_malformed_key_share_and_trailing_cookie_bytes() {
        let raw = build_test_hello();
        let spec = MirrorSpec::parse_record(&raw).expect("解析测试 ClientHello");
        let pid = std::process::id();
        let cookie = vec![0x0a, 0x0b, 0x0c];
        // RFC 8446 §4.2.8：合法 HRR key_share 恰好 2 字节；1/3/4/5 字节（含旧误用的 4 字节形态）均畸形。
        let bad1 = [0x00u8];
        let bad3 = [0x00u8, 0x17, 0x00];
        let bad4 = [0x00u8, 0x17, 0x00, 0x00];
        let bad5 = [0x00u8, 0x17, 0x00, 0x01, 0xaa];
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            (
                "len1",
                build_test_hrr_with_ks_payload(&spec, 0x1301, Some(&bad1), Some(&cookie)),
                "长度非法",
            ),
            (
                "len3",
                build_test_hrr_with_ks_payload(&spec, 0x1301, Some(&bad3), Some(&cookie)),
                "长度非法",
            ),
            (
                "len4-legacy-format",
                build_test_hrr_with_ks_payload(&spec, 0x1301, Some(&bad4), Some(&cookie)),
                "长度非法",
            ),
            (
                "len5",
                build_test_hrr_with_ks_payload(&spec, 0x1301, Some(&bad5), Some(&cookie)),
                "长度非法",
            ),
            (
                "not-in-supported-groups",
                build_test_hrr(&spec, 0x1301, Some(0x0019), Some(&cookie)),
                "不在 ClientHello1 的 supported_groups 内",
            ),
            (
                "already-sent-even-with-cookie",
                build_test_hrr(&spec, 0x1301, Some(GROUP_P256), Some(&cookie)),
                "已在 ClientHello1 的 key_share 中发送",
            ),
        ];
        for (i, (name, hrr, frag)) in cases.into_iter().enumerate() {
            let msg = expect_hrr_rejected(
                hrr,
                &format!("hrr-bad-{pid}-{i}.example"),
                8460 + i as u16,
            )
            .await;
            assert!(msg.contains(frag), "case {name}: 错误 {msg:?} 应包含 {frag:?}");
        }
        let mut ck = Vec::new();
        ck.extend((cookie.len() as u16).to_be_bytes());
        ck.extend_from_slice(&cookie);
        ck.push(0xff);
        let exts = vec![
            ext(EXT_SUPPORTED_VERSIONS, &0x0304u16.to_be_bytes()),
            ext(EXT_COOKIE, &ck),
        ];
        let hrr = assemble_test_hrr(&spec, 0x1301, &exts);
        let msg = expect_hrr_rejected(hrr, &format!("hrr-bad-{pid}-cookie.example"), 8465).await;
        assert!(msg.contains("尾随字节"), "尾随 cookie 字节必须被拒绝: {msg:?}");
    }

    /// supported_groups 是 JA3/JA4 直接可见维度：入站广告 P-521/FFDHE 时，重建的
    /// ClientHello 必须逐字节保留原扩展载荷，只在本端能生成共享的组上少发 key_share。
    #[test]
    fn supported_groups_preserved_verbatim_and_only_keyshare_generation_trimmed() {
        let groups = [
            0x0a0a, 0x0019, GROUP_X25519, 0x0100, GROUP_P256, 0x0101, GROUP_P384,
            GROUP_X25519_MLKEM768,
        ];
        let record = build_test_hello_with_sni_groups("groups.example", &groups);
        let spec = MirrorSpec::parse_record(&record).expect("解析带 P-521/FFDHE 的 hello");
        assert_eq!(spec.groups(), &groups[..], "supported_groups 语义列表不得被裁剪");
        let mut raw_sg = Vec::new();
        raw_sg.extend(((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            raw_sg.extend(g.to_be_bytes());
        }
        let payload = spec
            .extensions()
            .iter()
            .find(|(id, _)| *id == EXT_SUPPORTED_GROUPS)
            .map(|(_, d)| d.clone())
            .expect("supported_groups 扩展应保留");
        assert_eq!(payload, raw_sg, "扩展原始载荷必须逐字节等于入站样本");
        assert_eq!(
            spec.keyshare_groups(),
            &[GROUP_X25519, GROUP_P256],
            "出站只为入站 key_share 中本端能算的组生成共享"
        );
        let shares = KeyShares::generate(&spec).expect("仍能生成共享");
        let publics = shares.public().expect("公钥");
        let ch = spec.build_handshake(&[0x44; 32], &publics, None);
        let exts = parse_test_exts(&ch);
        let rebuilt_sg = exts
            .iter()
            .find(|(id, _)| *id == EXT_SUPPORTED_GROUPS)
            .map(|(_, d)| d.clone())
            .expect("重建 CH 必带 supported_groups");
        assert_eq!(rebuilt_sg, raw_sg, "重建 ClientHello 的 supported_groups 必须原样输出");
        let ks = exts
            .iter()
            .find(|(id, _)| *id == EXT_KEY_SHARE)
            .map(|(_, d)| d.clone())
            .expect("key_share");
        assert_eq!(u16::from_be_bytes([ks[0], ks[1]]) as usize, ks.len() - 2);
        let mut off = 2;
        let mut got = Vec::new();
        while off < ks.len() {
            let g = u16::from_be_bytes([ks[off], ks[off + 1]]);
            let n = u16::from_be_bytes([ks[off + 2], ks[off + 3]]) as usize;
            got.push((g, n));
            off += 4 + n;
        }
        assert_eq!(
            got.iter().map(|(g, _)| *g).collect::<Vec<_>>(),
            vec![GROUP_X25519, GROUP_P256]
        );
        assert!(!got.iter().any(|(g, _)| *g == 0x0019 || *g == 0x0100));
    }

    /// 测试专用确定性随机源：只供 mock 服务端调用 `encapsulate`；封装结果不进入生产密钥。
    struct TestKyberRng(u64);

    impl safe_pqc_kyber::RngCore for TestKyberRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            // SplitMix64：固定种子可复现，足够生成测试用封装随机数。
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let v = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl safe_pqc_kyber::CryptoRng for TestKyberRng {}

    /// 0x6399 线格式与共享密钥顺序（draft-tls-westerbaan-xyber768d00-03 §3）：
    /// 客户端共享 = X25519 公钥(32)||Kyber 公钥(1184)；服务端共享 = X25519 公钥(32)||Kyber 密文(1088)；
    /// 共享密钥 = X25519 共享(32)||Kyber 共享(32)。用独立 ring+safe_pqc 对端交叉验证，不拿本端自洽当证明。
    #[test]
    fn xyber768d00_share_layout_and_shared_secret_order() {
        let mut shares = KeyShares::generate_group(GROUP_X25519_KYBER768_DRAFT00)
            .expect("必须能为 0x6399 生成密钥共享");
        assert!(shares.contains(GROUP_X25519_KYBER768_DRAFT00));
        let publics = shares.public().expect("0x6399 公钥");
        assert_eq!(publics.len(), 1);
        assert_eq!(publics[0].0, GROUP_X25519_KYBER768_DRAFT00);
        let client_share = &publics[0].1;
        assert_eq!(client_share.len(), 32 + safe_pqc_kyber::KYBER_PUBLICKEYBYTES);
        assert_eq!(client_share.len(), 1216);
        let (client_x, client_kyber) = client_share.split_at(32);

        // 独立对端：ring 生成 X25519 临时密钥，safe_pqc_kyber 对客户端 Kyber 公钥封装。
        let server_x = ring::agreement::EphemeralPrivateKey::generate(
            &ring::agreement::X25519,
            &ring::rand::SystemRandom::new(),
        )
        .expect("服务端 X25519 临时密钥");
        let server_x_pub = server_x
            .compute_public_key()
            .expect("服务端 X25519 公钥")
            .as_ref()
            .to_vec();
        assert_eq!(server_x_pub.len(), 32);
        let mut rng = TestKyberRng(0x0123_4567_89ab_cdef);
        let (ct, kyber_ss) = safe_pqc_kyber::encapsulate(client_kyber, &mut rng)
            .expect("独立对端封装必须接受本端 1184 字节 Kyber 公钥");
        assert_eq!(ct.len(), safe_pqc_kyber::KYBER_CIPHERTEXTBYTES);
        assert_eq!(ct.len(), 1088);
        let x_ss = ring::agreement::agree_ephemeral(
            server_x,
            &ring::agreement::UnparsedPublicKey::new(&ring::agreement::X25519, client_x),
            |secret| secret.to_vec(),
        )
        .expect("服务端 X25519 协商");
        assert_eq!(x_ss.len(), 32);
        let mut peer = Vec::with_capacity(32 + ct.len());
        peer.extend_from_slice(&server_x_pub);
        peer.extend_from_slice(&ct);
        assert_eq!(peer.len(), 1120);

        let private = shares.take(GROUP_X25519_KYBER768_DRAFT00).expect("取出私钥");
        let shared = agree(private, GROUP_X25519_KYBER768_DRAFT00, &peer).expect("0x6399 协商");
        assert_eq!(shared.len(), 64);
        assert_eq!(&shared[..32], x_ss.as_slice(), "前 32 字节必须是 X25519 共享密钥（草案顺序）");
        assert_eq!(&shared[32..], kyber_ss.as_slice(), "后 32 字节必须是 Kyber 共享密钥");
    }

    /// 失败路径：0x6399 服务端共享长度必须恰为 1120；错误长度必须显式失败而不是截断/补零。
    #[test]
    fn xyber768d00_agree_rejects_wrong_lengths_and_low_order_x25519() {
        for bad_len in [0usize, 31, 32, 64, 1088, 1119, 1121, 1216] {
            let mut shares = KeyShares::generate_group(GROUP_X25519_KYBER768_DRAFT00)
                .expect("生成 0x6399 共享");
            let private = shares.take(GROUP_X25519_KYBER768_DRAFT00).expect("取出私钥");
            let peer = vec![0x44u8; bad_len];
            let err = agree(private, GROUP_X25519_KYBER768_DRAFT00, &peer)
                .expect_err("非法长度必须报错");
            assert!(
                err.to_string().contains("长度"),
                "len={bad_len} 的错误应说明长度非法，实际: {err}"
            );
        }
        // 长度正确但 X25519 公钥为低阶全零：ring 必须拒绝协商（Kyber 部分全零密文走隐式拒绝，不 panic）。
        let mut shares = KeyShares::generate_group(GROUP_X25519_KYBER768_DRAFT00)
            .expect("生成 0x6399 共享");
        let private = shares.take(GROUP_X25519_KYBER768_DRAFT00).expect("取出私钥");
        let peer = vec![0u8; 1120];
        let err = agree(private, GROUP_X25519_KYBER768_DRAFT00, &peer)
            .expect_err("低阶 X25519 公钥必须被拒绝");
        assert!(err.to_string().contains("X25519"), "错误应指出 X25519 协商失败，实际: {err}");
    }

    /// 入站 key_share 带 0x6399 时：出站 key_share 必须真的生成 1216 字节 0x6399 共享（不再被裁掉），
    /// 同时 supported_groups 原始载荷逐字节不变；入站带 0x6399 仅广告、不带其 key_share 时仍只为已发共享组生成。
    #[test]
    fn xyber768d00_inline_key_share_generated_and_supported_groups_verbatim() {
        let groups = [
            0x0a0a,
            GROUP_X25519_KYBER768_DRAFT00,
            GROUP_X25519,
            GROUP_P256,
            GROUP_P384,
            0x0019,
            0x0100,
        ];
        let mut raw_sg = Vec::new();
        raw_sg.extend(((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            raw_sg.extend(g.to_be_bytes());
        }
        let inline = build_test_hello_with_sni_groups_and_keyshares(
            "xyber-inline.example",
            &groups,
            &[
                (GROUP_X25519_KYBER768_DRAFT00, 1216usize),
                (GROUP_X25519, 32usize),
                (GROUP_P256, 65usize),
            ],
        );
        let spec = MirrorSpec::parse_record(&inline).expect("解析带 0x6399 共享的 hello");
        assert_eq!(
            spec.groups(),
            &groups[..],
            "supported_groups 语义列表必须保留 0x6399、P-521、FFDHE"
        );
        assert_eq!(
            spec.keyshare_groups(),
            &[GROUP_X25519_KYBER768_DRAFT00, GROUP_X25519, GROUP_P256],
            "入站 0x6399 key_share 必须保留在生成清单"
        );
        let payload = spec
            .extensions()
            .iter()
            .find(|(id, _)| *id == EXT_SUPPORTED_GROUPS)
            .map(|(_, d)| d.clone())
            .expect("supported_groups 扩展应保留");
        assert_eq!(payload, raw_sg, "supported_groups 原始载荷必须逐字节等于入站样本");

        let shares = KeyShares::generate(&spec).expect("为含 0x6399 的 spec 生成共享");
        let publics = shares.public().expect("公钥");
        let got: Vec<(u16, usize)> = publics.iter().map(|(g, p)| (*g, p.len())).collect();
        assert_eq!(
            got,
            vec![
                (GROUP_X25519_KYBER768_DRAFT00, 1216),
                (GROUP_X25519, 32),
                (GROUP_P256, 65),
            ],
            "出站 key_share 必须含 1216 字节 0x6399 共享且顺序与入站一致"
        );
        let ch = spec.build_handshake(&[0x44; 32], &publics, None);
        let exts = parse_test_exts(&ch);
        let get = |id: u16| {
            exts.iter()
                .find(|(i, _)| *i == id)
                .map(|(_, d)| d.clone())
                .expect("重建 CH 必须带该扩展")
        };
        assert_eq!(get(EXT_SUPPORTED_GROUPS), raw_sg, "重建 CH 的 supported_groups 必须原样输出");
        let ks = get(EXT_KEY_SHARE);
        assert_eq!(u16::from_be_bytes([ks[0], ks[1]]) as usize, ks.len() - 2);
        let mut off = 2;
        let mut wire = Vec::new();
        while off < ks.len() {
            let g = u16::from_be_bytes([ks[off], ks[off + 1]]);
            let n = u16::from_be_bytes([ks[off + 2], ks[off + 3]]) as usize;
            wire.push((g, n));
            off += 4 + n;
        }
        assert_eq!(off, ks.len(), "key_share 列表必须恰好解析完");
        assert_eq!(
            wire,
            vec![
                (GROUP_X25519_KYBER768_DRAFT00, 1216),
                (GROUP_X25519, 32),
                (GROUP_P256, 65),
            ]
        );
        // 对照：只广告 0x6399、入站未发它的 key_share → 出站不主动多发，留待服务端 HRR。
        let advertised_only = build_test_hello_with_sni_groups("xyber-advertised-only.example", &groups);
        let spec2 = MirrorSpec::parse_record(&advertised_only).expect("解析只广告 0x6399 的 hello");
        assert_eq!(spec2.groups(), &groups[..]);
        assert_eq!(spec2.keyshare_groups(), &[GROUP_X25519, GROUP_P256]);
        let publics2 = KeyShares::generate(&spec2)
            .expect("生成共享")
            .public()
            .expect("公钥");
        assert!(publics2.iter().all(|(g, _)| *g != GROUP_X25519_KYBER768_DRAFT00));
    }

    /// 边界：入站 supported_groups 含 0x6399 但完全没带 key_share 条目时，回退选择也必须与
    /// `group_is_computable` 同表，优先选中 0x6399 并生成 1216 字节共享（不能因硬编码旧列表漏掉它）。
    #[test]
    fn xyber768d00_empty_keyshare_fallback_selects_draft_group() {
        let groups = [0x0a0a, GROUP_X25519_KYBER768_DRAFT00, GROUP_X25519, GROUP_P256];
        let record = build_test_hello_with_sni_groups_and_keyshares(
            "xyber-fallback.example",
            &groups,
            &[],
        );
        let spec = MirrorSpec::parse_record(&record).expect("解析无 key_share 条目的 hello");
        assert_eq!(spec.groups(), &groups[..]);
        assert_eq!(
            spec.keyshare_groups(),
            &[GROUP_X25519_KYBER768_DRAFT00],
            "回退必须按 supported_groups 顺序选中本端可计算的 0x6399"
        );
        let publics = KeyShares::generate(&spec)
            .expect("为回退选中的 0x6399 生成共享")
            .public()
            .expect("公钥");
        assert_eq!(publics.len(), 1);
        assert_eq!(publics[0].0, GROUP_X25519_KYBER768_DRAFT00);
        assert_eq!(publics[0].1.len(), 1216);
        let ch = spec.build_handshake(&[0x45; 32], &publics, None);
        let exts = parse_test_exts(&ch);
        let ks = exts
            .iter()
            .find(|(id, _)| *id == EXT_KEY_SHARE)
            .map(|(_, d)| d.clone())
            .expect("key_share");
        assert_eq!(u16::from_be_bytes([ks[0], ks[1]]) as usize, ks.len() - 2);
        assert_eq!(u16::from_be_bytes([ks[2], ks[3]]), GROUP_X25519_KYBER768_DRAFT00);
        assert_eq!(u16::from_be_bytes([ks[4], ks[5]]) as usize, 1216);
    }

    /// 端到端（mock 对端）：入站只广告 0x6399 未发其 key_share → 服务端 HRR 点名 0x6399 →
    /// 客户端同连接生成 1216 字节 CH2 共享 → 独立对端用 X25519+Kyber 封装派生同一共享密钥 →
    /// 加密 Finished 校验通过并完成应用数据往返。共享密钥拼接顺序错误会在这里直接失败。
    #[tokio::test]
    async fn connect_completes_xyber768d00_hrr_with_resumed_handshake() {
        let pid = std::process::id();
        let host = format!("hrr-xyber-{pid}.example");
        let groups = [
            0x0a0a,
            GROUP_X25519_KYBER768_DRAFT00,
            GROUP_X25519,
            GROUP_P256,
            GROUP_P384,
        ];
        let raw = build_test_hello_with_sni_groups(&host, &groups);
        let spec = MirrorSpec::parse_record(&raw).expect("解析测试 ClientHello");
        assert!(spec.saw_psk, "测试 hello 应带 PSK 以覆盖恢复路径");
        assert!(spec.groups().contains(&GROUP_X25519_KYBER768_DRAFT00));
        assert_eq!(
            spec.keyshare_groups(),
            &[GROUP_X25519, GROUP_P256],
            "CH1 不得预发 0x6399 共享，否则不构成 HRR 场景"
        );
        hrr_full_handshake_case_with_hello(
            raw,
            0x1301,
            Some(GROUP_X25519_KYBER768_DRAFT00),
            Some(vec![0x63, 0x99, 0x76, 0x8d]),
            GROUP_X25519_KYBER768_DRAFT00,
            host,
            8466,
        )
        .await;
    }

    fn test_mirror_stream_for_key_update(
        hash: Hash,
        kind: AeadKind,
        read_secret: Vec<u8>,
        write_secret: Vec<u8>,
        server_io: tokio::io::DuplexStream,
    ) -> MirrorStream<tokio::io::DuplexStream> {
        let read_cipher = test_cipher_for_secret(hash, kind, &read_secret);
        let write_cipher = test_cipher_for_secret(hash, kind, &write_secret);
        let mut conn = Conn::new(server_io);
        conn.tls13 = true;
        conn.set_ciphers(Some(read_cipher), Some(write_cipher));
        MirrorStream::new(conn, true, hash, kind, read_secret, write_secret, None, None)
    }

    /// 收到 update_requested(1) 后：读密钥立即推进；用旧写密钥回一条
    /// update_not_requested(0)，随后写密钥只推进一代，新流量用新一代密钥。
    #[tokio::test]
    async fn key_update_reply_rotates_both_directions_and_uses_old_write_key() {
        let (hash, kind) = tls13_suite(0x1301).unwrap();
        let read0 = vec![0x11u8; hash.len()];
        let write0 = vec![0x22u8; hash.len()];
        let (_client_io, server_io) = tokio::io::duplex(4096);
        let mut ms = test_mirror_stream_for_key_update(hash, kind, read0.clone(), write0.clone(), server_io);
        // 同一个记录里到达两条 KeyUpdate：先要求应答，再 update_not_requested。
        ms.hs_buf.extend_from_slice(&[HS_KEY_UPDATE, 0, 0, 1, 1]);
        ms.hs_buf.extend_from_slice(&[HS_KEY_UPDATE, 0, 0, 1, 0]);
        ms.process_post_handshake().expect("处理两条 KeyUpdate");
        let read1 = independent_traffic_update(hash, &read0);
        let read2 = independent_traffic_update(hash, &read1);
        assert_eq!(ms.read_secret, read2, "两条入站 KeyUpdate 各推进一代读密钥");
        let write1 = independent_traffic_update(hash, &write0);
        assert_eq!(ms.write_secret, write1, "只应答一次，写密钥只推进一代");
        assert!(!ms.wire_out.is_empty(), "应答记录应已排队");
        assert_eq!(ms.wire_pos, 0);
        let rec = ms.wire_out.clone();
        assert_eq!(rec[0], RECORD_APPLICATION_DATA);
        assert_eq!(&rec[1..3], &[0x03, 0x03]);
        let body_len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
        assert_eq!(rec.len(), 5 + body_len);
        // 应答必须用旧写密钥加密，明文为 KeyUpdate(update_not_requested)，内层类型 handshake。
        let mut old_write = test_cipher_for_secret(hash, kind, &write0);
        let opened = old_write.open(RECORD_APPLICATION_DATA, &rec[5..]).expect("旧写密钥可解应答");
        let pos = opened.iter().rposition(|b| *b != 0).expect("内层类型");
        assert_eq!(opened[pos], RECORD_HANDSHAKE);
        assert_eq!(&opened[..pos], &[HS_KEY_UPDATE, 0, 0, 1, 0]);
        // 读方向：用独立预言机推两代得到的密钥加密服务端新流量，本端应能解出应用数据。
        let mut server_new = test_cipher_for_secret(hash, kind, &read2);
        let mut inner = b"after-ku".to_vec();
        inner.push(RECORD_APPLICATION_DATA);
        let body = server_new.seal(RECORD_APPLICATION_DATA, &inner).unwrap();
        let (typ, plain) = ms.decrypt(RECORD_APPLICATION_DATA, &body).expect("新一代读密钥解密");
        assert_eq!(typ, RECORD_APPLICATION_DATA);
        assert_eq!(plain, b"after-ku");
        // 写方向：后续应用记录用新一代写密钥（seq 从 0 起），对端新密钥可解。
        let new_rec = ms.encrypt_record(RECORD_APPLICATION_DATA, b"hello-new").expect("新写密钥加密");
        let mut client_new = test_cipher_for_secret(hash, kind, &write1);
        let opened_new = client_new.open(RECORD_APPLICATION_DATA, &new_rec[5..]).expect("对端新密钥解密");
        let pos = opened_new.iter().rposition(|b| *b != 0).expect("内层类型");
        assert_eq!(opened_new[pos], RECORD_APPLICATION_DATA);
        assert_eq!(&opened_new[..pos], b"hello-new");
    }

    #[tokio::test]
    async fn key_update_without_request_only_rotates_read_direction() {
        let (hash, kind) = tls13_suite(0x1302).unwrap();
        let read0 = vec![0x33u8; hash.len()];
        let write0 = vec![0x44u8; hash.len()];
        let (_client_io, server_io) = tokio::io::duplex(4096);
        let mut ms = test_mirror_stream_for_key_update(hash, kind, read0.clone(), write0.clone(), server_io);
        ms.hs_buf.extend_from_slice(&[HS_KEY_UPDATE, 0, 0, 1, 0]);
        ms.process_post_handshake().expect("update_not_requested");
        let read1 = independent_traffic_update(hash, &read0);
        assert_eq!(ms.read_secret, read1, "SHA384 读密钥也须推进");
        assert_eq!(ms.read_secret.len(), 48);
        assert_eq!(ms.write_secret, write0, "未请求应答时写密钥不得改变");
        assert!(ms.wire_out.is_empty(), "未请求应答时不得发 KeyUpdate");
        let rec = ms.encrypt_record(RECORD_APPLICATION_DATA, b"old-write").expect("继续用旧写密钥");
        let mut client_old = test_cipher_for_secret(hash, kind, &write0);
        let opened = client_old.open(RECORD_APPLICATION_DATA, &rec[5..]).expect("旧写密钥仍有效");
        let pos = opened.iter().rposition(|b| *b != 0).expect("内层类型");
        assert_eq!(&opened[..pos], b"old-write");
    }

    #[tokio::test]
    async fn key_update_rejects_invalid_request_value_and_leaves_keys_untouched() {
        let (hash, kind) = tls13_suite(0x1301).unwrap();
        let read0 = vec![0x55u8; hash.len()];
        let write0 = vec![0x66u8; hash.len()];
        let (_client_io, server_io) = tokio::io::duplex(4096);
        let mut ms = test_mirror_stream_for_key_update(hash, kind, read0.clone(), write0.clone(), server_io);
        ms.hs_buf.extend_from_slice(&[HS_KEY_UPDATE, 0, 0, 1, 2]);
        let err = ms.process_post_handshake().expect_err("request_update=2 必须报错");
        assert!(err.to_string().contains("request_update 非法"), "错误应指出非法取值: {err}");
        assert_eq!(ms.read_secret, read0, "非法消息不得推进读密钥");
        assert_eq!(ms.write_secret, write0, "非法消息不得推进写密钥");
        assert!(ms.wire_out.is_empty());
    }

    #[test]
    fn ticket_cache_take_reports_remaining_and_expired_removal() {
        let key = format!("cache-report-{}.example\n443", std::process::id());
        let mk = |id: u8, lifetime: u32| CachedTicket {
            psk: vec![1u8; 32],
            ticket: vec![id; 16],
            age_add: 7,
            received: Instant::now(),
            lifetime,
            suite: 0x1301,
            max_early_data: 0,
        };
        store_cached_ticket(key.clone(), mk(1, 3600));
        store_cached_ticket(key.clone(), mk(2, 3600));
        let (t1, r1) = take_cached_ticket_detailed(&key);
        assert_eq!(t1.expect("应命中后进票据").ticket[0], 2);
        assert_eq!(r1.remaining, 1);
        assert_eq!(r1.expired_removed, 0);
        store_cached_ticket(key.clone(), mk(9, 10));
        let (t2, r2) = take_cached_ticket_detailed(&key);
        assert_eq!(t2.expect("应命中未过期票据").ticket[0], 1);
        assert_eq!(r2.expired_removed, 1, "到期余量不足的票据应计入清理数");
        assert_eq!(r2.remaining, 0);
        assert!(!outbound_ticket_cache().lock().unwrap().contains_key(&key), "空列表应回收键");
        let (t3, r3) = take_cached_ticket_detailed(&key);
        assert!(t3.is_none());
        assert_eq!(r3.remaining, 0);
        assert_eq!(r3.expired_removed, 0);
    }
}
