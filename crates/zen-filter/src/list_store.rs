//! 过滤列表磁盘缓存与 TTL 解析。
//!
//! Go 侧来源：
//! * `internal/filterliststore/filterliststore.go`：抓取/缓存编排、`! Expires` TTL、
//!   空响应/超大小/HTML 门户页判定、stale 回退
//! * `internal/filterliststore/parseexpires.go`：`! Expires: N days/hours/d/h`
//! * `internal/filterliststore/diskcache/cache.go`：磁盘缓存布局（内容 + 元数据）
//! * `internal/filterliststore/cachingreader.go`：下载完成才落缓存、空体/超限报错
//!
//! # 与 Go 的差异
//!
//! * 缓存键用 **sha256(url)**（Go 用 md5：`diskcache/cache.go:425-428`；md5 仅为
//!   哈希用途，但本 crate 的依赖清单已经带 `sha2`，用更强的哈希不改变语义）。
//! * Go 用单文件 `index.json` 汇总所有条目、内容文件 `<md5>.cache.txt`；这里改成
//!   **每 URL 两份文件**：`<sha256>.json`（元数据）+ `<sha256>.cache.txt`（内容）。
//!   好处是并发写不同 URL 不互相覆盖；代价是 Go 侧那次“索引与目录双向对账”
//!   （`diskcache/cache.go:182-199`）不再需要。
//! * Go 的 `ListFetcher` 等价物是带 HTTP 语义的 `fetchreader.go`（stall watchdog、
//!   content-length 校验、条件请求 304）；本 crate 只定义 [`ListFetcher`] trait，
//!   HTTP 细节由 zen-net 实现。因此**响应头相关的判定移到 ListStore**：
//!   空体、超大小、以及“正文像 HTML”的防门户页判定（Go 用 Content-Type，
//!   `filterliststore.go:468-472`；这里只能嗅探正文前缀）。
//! * 条件请求（ETag/Last-Modified/304）已移植（Go: `filterliststore.go:396-452`）：
//!   [`ListStore`] 把缓存里的验证器经 [`ListFetcher::fetch_conditional`] 传给实现方；
//!   304 只刷新元数据（有效期 + `last_checked_at`），正文文件不动；200 保存新验证器。
//!   请求头（`If-None-Match`/`If-Modified-Since`）由 `ListFetcher` 实现方（zen-net）构造；
//!   未覆写 [`ListFetcher::fetch_conditional`] 的旧实现走默认分支，退化为无条件 GET。
//! * 变更核对（2026-12-15，docs/SUB_SYNC.md）：[`ListStore::probe`] 只读元数据与正文长度，
//!   按「上次核对时间 + 间隔」节流，再依次尝试条件请求（304）、HEAD 比对、全量 GET 比
//!   正文哈希（元数据 `sha256`）；三种“未变”证据都不重写正文文件，正文只在内容确实
//!   变化时落盘。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use once_cell::sync::Lazy;
use regex::Regex;

/// 列表未声明 `! Expires` 时的默认 TTL（Go: `filterliststore.go:24`）。
pub const DEFAULT_TTL_SECS: u64 = 24 * 3600;

/// 单列表大小上限（Go: `filterliststore.go:42`，`maxListSize = 128 << 20`）。
pub const MAX_LIST_BYTES: usize = 128 << 20;

const META_EXT: &str = ".json";
const CONTENT_EXT: &str = ".cache.txt";

/// 可注入的当前时间源（Unix 秒）。测试用它把“过期”造出来，生产用系统时钟。
type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

/// 缓存验证器：条件请求要带的 `If-None-Match` / `If-Modified-Since` 值。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheValidators {
    /// 上次 200/304 响应里保存的 `ETag`。
    pub etag: Option<String>,
    /// 上次 200/304 响应里保存的 `Last-Modified`。
    pub last_modified: Option<String>,
}

impl CacheValidators {
    pub fn is_empty(&self) -> bool {
        self.etag.is_none() && self.last_modified.is_none()
    }
}

/// 一次（可能带条件的）列表请求结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchResponse {
    /// 200 的正文；304 时为空（调用方改用缓存副本）。
    pub bytes: Vec<u8>,
    /// 响应携带的新 `ETag`（304 时可能轮换；200 时可能缺失）。
    pub etag: Option<String>,
    /// 响应携带的新 `Last-Modified`。
    pub last_modified: Option<String>,
    /// 服务端返回 304。只有请求确实带了验证器时才可信
    /// （Go: `filterliststore.go:436-440`；无验证器的请求收到 304 是协议违规）。
    pub not_modified: bool,
}

/// HEAD 探测拿到的远端元信息（不取正文）。
///
/// 用于在“服务端没给验证器（ETag/Last-Modified）”时，先用一个 HEAD 判断正文是否变化，
/// 避免为了“核对”把几十 MB 的列表整份下载下来（用户令 m00001 ③）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteMeta {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// `Content-Length`（服务端未给或分块传输时为 `None`）。
    pub content_length: Option<u64>,
}

/// 一次「订阅核对」的结果；不携带正文（正文始终由缓存文件服务）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// 距上次核对不足最小间隔：本轮一个请求都没发。
    Skipped,
    /// 核对完成，内容未变（正文文件未被重写）。
    Unchanged,
    /// 核对完成，内容已变（正文与元数据已落盘一次）。
    Updated,
}

/// `fetch_and_store` 的两种成功结果。
enum FetchOutcome {
    /// 200：拿到的正文（已尝试落缓存）。
    Fresh(Vec<u8>),
    /// 304：正文未变，缓存元数据已刷新。
    NotModified,
}

/// 异步列表抓取器。zen-net 用 HTTP 实现；测试用假实现。
///
/// 基础签名与 `docs/INTERFACES.md` 的 `ListFetcher` 一致；
/// [`ListFetcher::fetch_conditional`] 是本次新增的兼容性扩展（默认实现退化为无条件
/// GET，旧实现无需改动即可编译）。实现方负责：
/// * 拒绝非 `http`/`https` scheme、处理重定向上限、超时；
/// * 把 [`CacheValidators`] 翻译成 `If-None-Match` / `If-Modified-Since` 请求头；
///   304 必须以 [`FetchResponse::not_modified`] 返回，不能当成错误；
/// * 不要把“HTML 门户页/空体”当成成功返回（`ListStore` 只做兜底判定）。
pub trait ListFetcher: Send + Sync {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<Vec<u8>>> + Send + 'a>>;

    /// 条件请求：把缓存验证器交给实现方，并允许以 304 结束
    /// （Go: `filterliststore.go:396-452`）。
    ///
    /// 默认实现忽略验证器、退化成 [`ListFetcher::fetch`]：未覆写本方法的 fetcher
    /// 仍可编译运行，只是拿不到 304 省流量。生产链路（zen-net 的 `HyperFetcher`）
    /// 已覆写本方法（`crates/zen-net/src/app.rs` 的 `fetch_conditional` 实现），
    /// 过期的列表会带 `If-None-Match` / `If-Modified-Since` 做条件请求。
    fn fetch_conditional<'a>(
        &'a self,
        url: &'a str,
        _validators: CacheValidators,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<FetchResponse>> + Send + 'a>> {
        // 防御: 未覆写本方法的实现（本次改动前的 zen-net HyperFetcher 等）拿不到 304；
        //       默认分支退化为无条件 GET，保证旧实现仍可编译运行——最差是全量下载，
        //       而不是编译失败或把带验证器的请求当成错误。
        // | 依据: docs/INTERFACES.md:82-85（契约只有无条件 fetch）、
        //        crates/zen-net/src/app.rs:806-812（现有实现只实现 fetch）
        // | 移除: 全仓所有 ListFetcher 实现都覆写本方法（含测试假实现）之后
        Box::pin(async move {
            let bytes = self.fetch(url).await?;
            Ok(FetchResponse {
                bytes,
                etag: None,
                last_modified: None,
                not_modified: false,
            })
        })
    }

    /// HEAD 探测远端列表的验证器与长度（默认不支持：返回 `Ok(None)`）。
    ///
    /// 语义约定：
    /// * 服务端不支持 HEAD（405/501）或实现方没有能力 → `Ok(None)`，调用方退化为全量 GET；
    /// * 网络/协议错误 → `Err`，调用方按失败退避，不再补发第二个请求。
    ///
    /// 默认实现返回 `Ok(None)`，旧实现无需改动即可编译。
    fn probe_meta<'a>(
        &'a self,
        _url: &'a str,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<Option<RemoteMeta>>> + Send + 'a>> {
        Box::pin(async move { Ok(None) })
    }
}

/// 一次取列表的结果：字节 + 是否来自已过期缓存。
///
/// `stale == true` 有两种来源：缓存已过期但网络失败（Go `SourceStaleCache`），
/// 或调用方 `force` 强制刷新失败后回退到磁盘副本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSource {
    pub bytes: Vec<u8>,
    pub stale: bool,
    /// 本次拿到的正文是否与"取之前的磁盘缓存副本"不同（内存峰值修复，docs/MEM_PEAK_FIX.md）。
    ///
    /// * 命中新鲜缓存 / 304 未修改 / 抓取失败回退旧缓存 ⇒ `false`（内容与缓存一致）；
    /// * 收到 200 且正文与旧缓存副本逐字节不同，或原本没有缓存 ⇒ `true`。
    ///
    /// 调用方据此决定"要不要为这份内容重建规则引擎"：全部启用列表都是 `false` 时，
    /// 重建出的规则与当前引擎完全一致，重建只会在构建期让新旧两套引擎同时驻留
    /// （95 万条实测工作集 834MB→1517MB），因此可以安全跳过重建与热替换。
    pub changed: bool,
}

/// 缓存条目元数据。
///
    /// 序列化后的字段是磁盘格式：改动字段名会让旧缓存失效（`version` 留作迁移锚点）。
    /// 新增字段一律带 `#[serde(default)]`，旧元数据缺字段时按 `None` 读取。
    #[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheMeta {
    /// 缓存格式版本（当前恒为 1）。
    pub version: u32,
    /// 原始 URL（仅用于诊断；缓存键是它的 sha256）。
    pub url: String,
    /// 过期时刻（Unix 秒）。
    pub expires_at: i64,
    /// 声明的 TTL（秒）；`! Expires: 0 days` 会被归一成默认 {@link DEFAULT_TTL_SECS}。
    pub ttl_secs: u64,
    /// 内容字节数（用于识别内容文件被截断/替换）。
    pub size: u64,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
    /// 上次成功检查上游的时间（Unix 秒；200 下载或 304 续期都会刷新）。
    ///
    /// Go 侧等价物是 `diskcache/cache.go:301-317` `Refresh` 里的 `ExpiresAt`
    /// 续期 + 私有 `LastAccess` 记账；Rust 缓存没有 GC 用的 LastAccess，
    /// 这里显式记录，供诊断与测试区分“刚下载”与“未变化”。
    #[serde(default)]
    pub last_checked_at: Option<i64>,
    /// 正文内容的 sha256（十六进制）。用于「200 但内容与缓存逐字节相同」时跳过写盘。
    ///
    /// 旧元数据没有这个字段：首次核对会按“未知”处理并补写一次（`changed` 判为变化），
    /// 之后即可用哈希判定。
    #[serde(default)]
    pub sha256: Option<String>,
    /// 上次**真正哈希过正文**的时间（Unix 秒）。
    ///
    /// 只有 HEAD 的 `Content-Length` 相等时才允许用它当“未变”证据；超过
    /// [`FULL_HASH_RECHECK_SECS`] 没有哈希过就强制做一次全量 GET 比对，防止
    /// “长度相同的替换”被永久漏检。
    #[serde(default)]
    pub hashed_at: Option<i64>,
}

impl CacheMeta {
    pub fn is_fresh(&self, now_unix: i64) -> bool {
        now_unix < self.expires_at
    }

    /// 条件请求验证器；两者都缺省时 [`CacheValidators::is_empty`] 为 true。
    fn validators(&self) -> CacheValidators {
        CacheValidators {
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
        }
    }
}

/// `! Expires:` 行的解析错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiresError {
    /// 不是 `! Expires:` 行（Go `errNotExpires`）。
    NotExpires,
    /// 单位不认识（如 `weeks`）。
    InvalidUnit,
}

impl fmt::Display for ExpiresError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExpiresError::NotExpires => f.write_str("not an expires line"),
            ExpiresError::InvalidUnit => f.write_str("invalid time unit"),
        }
    }
}

impl std::error::Error for ExpiresError {}

/// `(?i)^! Expires:\s*(\d+)\s*(days?|hours?|d|h)?`
///
/// 这里用 `[ \t]*` 而不是 `\s*`：Go 的 `\s` 只含 ASCII 空白，且行内不会有换行，
/// 两者对合法输入等价，但避免 Rust regex 的 Unicode 空白放宽匹配。
static EXPIRES_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)^! Expires:[ \t]*(\d+)[ \t]*(days?|hours?|d|h)?").expect("valid expires regex")
});

/// 解析一行 `! Expires: N days|hour|d|h`（Go: `parseexpires.go:19-43`）。
///
/// 返回 `Ok(dur)` 表示命中；`NotExpires` 表示不是 expires 行。
///
/// 单位缺省为 days（Go 注释的意图），但 Go 实现里 `len(matches) >= 3` 恒为真、
/// `matches[2]` 未参与匹配时是空串，于是 `unit` 被置成 `""` 掉进 default 分支——
/// 缺省单位实际上是**报错**（`parseexpires.go:29-33` 的缺陷，见 `docs/BUGS.md`）。
/// 这里按注释意图修正：无单位且有合法结尾 → days；但结尾还挂着无法识别的文本
/// （`! Expires: 10 weeks`）仍然报 [`ExpiresError::InvalidUnit`]，避免把垃圾当 10 天。
///
/// `0 days` 返回 0，由 [`parse_cache_ttl`] 归一到默认 TTL。
pub fn parse_expires(line: &str) -> Result<std::time::Duration, ExpiresError> {
    let caps = match EXPIRES_REGEX.captures(line) {
        Some(c) => c,
        None => return Err(ExpiresError::NotExpires),
    };
    let amount: u64 = caps
        .get(1)
        .and_then(|m| m.as_str().parse().ok())
        .ok_or(ExpiresError::InvalidUnit)?;
    // 整段匹配之后不能残留非空白文本：`10 weeks` / `4 days extra` 都要报非法单位，
    // 而不是被正则的前缀匹配悄悄当成 10 days / 4 days（Go 会静默接受后者）。
    let matched_end = caps.get(0).map(|m| m.end()).unwrap_or(line.len());
    if !line[matched_end..].trim().is_empty() {
        return Err(ExpiresError::InvalidUnit);
    }
    let unit = match caps.get(2) {
        Some(m) => m.as_str().to_ascii_lowercase(),
        None => "days".to_string(),
    };
    match unit.as_str() {
        "day" | "days" | "d" => Ok(std::time::Duration::from_secs(amount.saturating_mul(86400))),
        "hour" | "hours" | "h" => Ok(std::time::Duration::from_secs(amount.saturating_mul(3600))),
        _ => Err(ExpiresError::InvalidUnit),
    }
}

/// 从列表头部注释块里提取 TTL（秒）；0 表示未声明。
///
/// Go 的语义（`filterliststore.go:579-604`）：
/// * 只扫“头部注释块”：空行继续，遇到第一条既非空又不匹配 `ignoreLineRegex` 的行就停；
/// * 命中第一条 `! Expires` 即返回；
/// * 该行格式错（如 `10 weeks`）时 Go 直接按默认 TTL 处理并停止扫描。
pub fn parse_cache_ttl(bytes: &[u8]) -> u64 {
    // 去 BOM：否则首行 `! Expires` 的 `!` 前多一个不可见字符，整段注释块判定会错位。
    let decoded = String::from_utf8_lossy(bytes);
    let text = zen_core::strip_bom(&decoded);
    for raw in text.split('\n') {
        let line = raw.trim_end_matches('\r');
        if !line.is_empty() && !crate::directives::is_ignored_line(line) {
            break;
        }
        match parse_expires(line) {
            Err(ExpiresError::NotExpires) => continue,
            Err(ExpiresError::InvalidUnit) => {
                zen_core::zlog_warn!("failed to parse cache TTL from {line:?}, assuming default");
                return 0;
            }
            Ok(d) => return d.as_secs(),
        }
    }
    0
}

fn now_unix() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    }
}

/// 内容的十六进制 sha256 指纹（缓存文件名与正文校验共用）。
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `sha256(url)` 的十六进制串，用作缓存文件名。
pub fn cache_key(url: &str) -> String {
    sha256_hex(url.as_bytes())
}

/// 孤儿缓存回收的年龄闸门（对齐 Go `diskcache/cache.go:27` 的 `gcMaxAge = 90 天`：
/// 过期内容按最后访问时间回收，fresh 内容永不回收）。
///
/// 为什么需要：缓存目录是**跨实例、跨应用共享**的（用户实例、并行测试实例、Go 原版
/// 都写 `%LocalAppData%\Zen\filters`），"不在本进程配置里"并不等于"没人用"。
/// 实测 2026-12-13：一个使用不同配置的实例启动时，把用户配置仍在引用的 26 个缓存文件
/// （54 MB，含 EasyList/EasyPrivacy）移入 `.stale`；随后启动段 CacheOnly 无法回补，
/// EasyList 等表整个会话装载失败。只有超过 90 天未刷新的键才按孤儿回收。
pub const STALE_GC_MAX_AGE_SECS: u64 = 90 * 24 * 3600;

/// 只有「HEAD 的 Content-Length 与缓存一致」这一条证据时，允许把它当“未变”的最长时限。
///
/// 超过这个时限没真正哈希过正文，就强制全量 GET 一次并按 `sha256` 复核，防止
/// “长度相同的替换”被永久漏检（docs/SUB_SYNC.md §7 风险表）。
pub const FULL_HASH_RECHECK_SECS: i64 = 6 * 3600;

/// 清理「已不在任何配置列表里」的过期缓存文件（2026-12-13，用户令 m00641 ④）。
///
/// 为什么需要：缓存按 `<sha256(url)>.json` + `.cache.txt` 落盘，列表被删除或换了地址后
/// 旧文件永远不会被清理（实测缓存目录里混着配置中已不存在的键，累计 130 MB+）。
///
/// 安全边界（共享目录，宁可少清、不可误清）：
/// * 只处理文件名形如「64 位十六进制＋`.json`/`.cache.txt`」的 sha256 键，其它文件不碰；
/// * **32 位十六进制的 md5 键是 Go 原版写进同一目录的缓存**（本 crate 只写 sha256 键，
///   也读不了 md5），删掉只会让另一个正在运行的 Zen 丢缓存 ⇒ 一律不碰；
/// * 当前配置引用到的 URL（启用与停用都算）的 sha256 键永不回收；
/// * 只有**超过 [`STALE_GC_MAX_AGE_SECS`] 未刷新/未访问**的键才回收：共享目录里另一个
///   配置/进程刚写的新鲜缓存不能被当成孤儿；
/// * 被清理的文件**移入 `<cache_dir>/.stale/<unix 秒>/`**，不直接删除，误判可人工取回。
///
/// 返回 `(移出文件数, 移出字节数)`。
pub fn purge_stale_cache(
    cache_dir: &std::path::Path,
    keep_urls: &[String],
) -> zen_core::Result<(usize, u64)> {
    if !cache_dir.is_dir() {
        return Ok((0, 0));
    }
    let mut keep: std::collections::HashSet<String> = std::collections::HashSet::new();
    for url in keep_urls {
        let u = url.trim();
        if u.is_empty() {
            continue;
        }
        let k = cache_key(u);
        keep.insert(format!("{k}{META_EXT}"));
        keep.insert(format!("{k}{CONTENT_EXT}"));
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let trash = cache_dir.join(".stale").join(stamp.to_string());
    let (mut moved, mut bytes, mut trash_ready) = (0usize, 0u64, false);
    // 防御: 目录读不出来只说明"这次清不了"，不该让重载失败（缓存清理是附带动作）。
    // | 依据: crates/zen-filter/src/list_store.rs:337-341（调用方 reload_rules 只做 best-effort 清理）
    // | 移除: 缓存清理改为独立命令、且失败需要中止重载时
    let entries = match std::fs::read_dir(cache_dir) {
        Ok(e) => e,
        Err(e) => {
            zen_core::zlog_warn!("读过滤缓存目录失败（{}）: {e}", cache_dir.display());
            return Ok((0, 0));
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                zen_core::zlog_warn!("遍历过滤缓存目录失败: {e}");
                continue;
            }
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let hex = if let Some(h) = name.strip_suffix(META_EXT) {
            Some(h)
        } else {
            name.strip_suffix(CONTENT_EXT)
        };
        let Some(hex) = hex else { continue };
        let is_hex_key = |len: usize| {
            hex.len() == len && !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit())
        };
        let is_sha256 = is_hex_key(64);
        // 32 位 md5 键是 Go 原版写进同一目录的共享缓存：本 crate 既不写也读不了它，
        // 替另一个正在运行的 Zen 回收只会让它丢缓存 ⇒ 一律不碰。
        let is_legacy_md5 = is_hex_key(32);
        if (!is_sha256 && !is_legacy_md5) || keep.contains(name) || is_legacy_md5 {
            continue;
        }
        // 年龄闸门：缓存目录跨实例/跨应用共享，「不在本进程配置里」不等于「没人用」。
        // 只有超过 90 天未刷新的键才按孤儿回收（对齐 Go gcMaxAge）。
        // 读不出最后修改时间就不动——宁可少清，不可误清。
        let old_enough = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| stamp.saturating_sub(d.as_secs()) >= STALE_GC_MAX_AGE_SECS)
            .unwrap_or(false);
        if !old_enough {
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if !trash_ready {
            if let Err(e) = std::fs::create_dir_all(&trash) {
                zen_core::zlog_warn!("建过期缓存回收目录失败（{}）: {e}", trash.display());
                break;
            }
            trash_ready = true;
        }
        match std::fs::rename(&path, trash.join(name)) {
            Ok(()) => {
                moved += 1;
                bytes += size;
            }
            Err(e) => zen_core::zlog_warn!("过期过滤缓存移动失败（{}）: {e}", path.display()),
        }
    }
    Ok((moved, bytes))
}

/// 过滤列表磁盘缓存。
pub struct ListStore {
    dir: PathBuf,
    now: ClockFn,
    max_bytes: usize,
}

impl ListStore {
    /// 用默认上限和系统时钟创建缓存。
    pub fn new(cache_dir: PathBuf) -> Self {
        Self::with_clock(cache_dir, Arc::new(now_unix))
    }

    /// 用可注入时钟创建缓存（测试构造“已过期”条目用）。
    pub fn with_clock(cache_dir: PathBuf, now: ClockFn) -> Self {
        let store = Self {
            dir: cache_dir,
            now,
            max_bytes: MAX_LIST_BYTES,
        };
        store.ensure_dir();
        store
    }

    /// 额外可注入大小上限（测试用；生产用 [`MAX_LIST_BYTES`]）。
    pub fn with_limits(cache_dir: PathBuf, now: ClockFn, max_bytes: usize) -> Self {
        let mut store = Self::with_clock(cache_dir, now);
        store.max_bytes = max_bytes.max(1);
        store
    }

    /// 默认缓存目录：`%LocalAppData%\Zen\filters`（见 `zen_core::paths`）。
    pub fn default_cache() -> zen_core::Result<Self> {
        Ok(Self::new(zen_core::paths::filters_cache_dir()?))
    }

    pub fn cache_dir(&self) -> &Path {
        &self.dir
    }

    /// 元数据文件路径（诊断/测试用）。
    pub fn meta_path(&self, url: &str) -> PathBuf {
        self.dir.join(format!("{}{}", cache_key(url), META_EXT))
    }

    /// 内容文件路径（诊断/测试用）。
    pub fn content_path(&self, url: &str) -> PathBuf {
        self.dir.join(format!("{}{}", cache_key(url), CONTENT_EXT))
    }

    /// 读缓存元数据（不存在/损坏返回 `None`）。
    pub fn read_meta(&self, url: &str) -> Option<CacheMeta> {
        let data = std::fs::read(self.meta_path(url)).ok()?;
        match serde_json::from_slice::<CacheMeta>(&data) {
            Ok(m) => Some(m),
            Err(e) => {
                zen_core::zlog_warn!("filter cache meta for {url} is corrupt: {e}");
                None
            }
        }
    }

    fn ensure_dir(&self) {
        if let Err(e) = std::fs::create_dir_all(&self.dir) {
            zen_core::zlog_warn!(
                "failed to create filter cache dir {}: {e}",
                self.dir.display()
            );
        }
    }

    fn now(&self) -> i64 {
        (self.now)()
    }

    /// 取列表：新鲜缓存直接返回；过期则尝试联网，失败回退到过期副本并标记 `stale`；
    /// `force` 强制跳过缓存新鲜度判断。
    ///
    /// 联网时，若磁盘上有内容与元数据一致的副本，会带上它的 ETag/Last-Modified
    /// 做条件请求（Go: `filterliststore.go:396-452`）：
    /// * 304 → 复用该副本，只刷新元数据里的有效期与检查时间，正文文件不动；
    /// * 200 → 校验正文并落缓存（同时保存新验证器）；
    /// * 网络错误/非 200/正文损坏 → 保留旧缓存并回退（`stale = true`），绝不写坏缓存。
    ///
    /// 空正文、超过大小上限、正文像 HTML 门户页 → 视为抓取失败，**不写缓存**
    /// （Go: `cachingreader.go:81-89`、`filterliststore.go:454-472`）。
    pub async fn get(
        &self,
        fetcher: &dyn ListFetcher,
        url: &str,
        force: bool,
    ) -> zen_core::Result<ListSource> {
        if url.is_empty() {
            return Err(zen_core::ZenError::new(
                zen_core::ErrorKind::Invalid,
                "filter list url is empty",
            ));
        }

        // 先读缓存：新鲜判定、条件请求验证器、失败回退都基于同一份副本快照
        // （Go 的 staleEntry 也是先打开缓存内容再发条件请求，保证 304 有内容可服务，
        //   filterliststore.go:216-222）。
        let mut cached = self.load_cached(url);

        if !force {
            // 2026-12-16 dup-ops L1c：新鲜缓存直接 move 出 `bytes`（旧实现 `bytes.clone()`
            // 每次整列表复制一份）；非新鲜路径与 `force` 路径不取走 `cached`，下方 validators/
            // 304/失败回退逻辑完全不变。`take()` 后立即 return，无残留引用。
            let fresh = match &cached {
                Some((_, meta)) => meta.is_fresh(self.now()),
                None => false,
            };
            if fresh {
                if let Some((bytes, _meta)) = cached.take() {
                    return Ok(ListSource {
                        bytes,
                        stale: false,
                        changed: false,
                    });
                }
            }
        }

        // 只有可信副本（内容大小与元数据一致）才带验证器；load_cached 对不一致的
        // 副本会清空验证器，让它走无条件重下，避免 304 把坏内容固化成权威副本。
        let validators = cached
            .as_ref()
            .map(|(_, meta)| meta.validators())
            .unwrap_or_default();

        match self.fetch_and_store(fetcher, url, &validators).await {
            Ok(FetchOutcome::Fresh(bytes)) => {
                // 内容是否变化：与"发起抓取前读到的旧缓存副本"逐字节比较；没有旧副本
                // ⇒ 这是一份新内容（changed=true）。
                let changed = match &cached {
                    Some((old, _)) => old.as_slice() != bytes.as_slice(),
                    None => true,
                };
                Ok(ListSource {
                    bytes,
                    stale: false,
                    changed,
                })
            }
            Ok(FetchOutcome::NotModified) => match cached {
                // 304 已经刷新了元数据；正文用发起条件请求前读到的副本（内容未变）。
                Some((bytes, _)) => Ok(ListSource {
                    bytes,
                    stale: false,
                    changed: false,
                }),
                // 防御: 304 只在 validators 非空时被接受，而 validators 来自上面
                //       读到的缓存副本；走到这里说明缓存文件在请求期间被外部删掉，
                //       没有可复用的正文，按抓取失败处理而不是凭空造内容。
                // | 依据: zen-desktop/internal/filterliststore/filterliststore.go:216-222
                //        （staleEntry 持有正文，304 只对仍能服务的内容成立）
                // | 移除: 缓存目录被外部并发写/删的可能性消失（单进程独占缓存目录）之后
                None => Err(zen_core::ZenError::new(
                    zen_core::ErrorKind::Fetch,
                    format!(
                        "cache copy for filter list {url} disappeared during 304 revalidation"
                    ),
                )),
            },
            Err(err) => match cached {
                Some((bytes, _)) => {
                    zen_core::zlog_warn!(
                        "filter list {url} refresh failed, serving stale cache copy: {err}"
                    );
                    Ok(ListSource {
                        bytes,
                        stale: true,
                        changed: false,
                    })
                }
                None => Err(err),
            },
        }
    }

    /// 核对一条列表是否更新（**不返回正文**，不做全量读盘）。
    ///
    /// 判定顺序（每一层都尽量少花流量与磁盘 IO）：
    /// 1. `last_checked_at + min_interval_secs` 未到 ⇒ [`ProbeOutcome::Skipped`]（0 请求）；
    /// 2. 缓存不可信（元数据缺失/正文缺失/长度对不上）⇒ 全量 GET 一次；
    /// 3. 有验证器 ⇒ 条件 GET：304 ⇒ 只刷新元数据；200 ⇒ 校验后比 `sha256`；
    /// 4. 无验证器 ⇒ HEAD 比对 ETag/Last-Modified/Content-Length；一致 ⇒ 只刷新元数据；
    ///    不一致或 HEAD 不支持 ⇒ 全量 GET 后比 `sha256`；
    /// 5. 任何失败 ⇒ 返回 `Err`，**不动磁盘**（调用方按列表退避）。
    ///
    /// “只刷新元数据”= 写一份几十到几百字节的 `<key>.json`；正文文件
    /// （`<key>.cache.txt`）的 mtime 与内容保持原样，外部可据此区分“刚下载”与
    /// “只是确认未变化”（docs/SUB_SYNC.md N3）。
    pub async fn probe(
        &self,
        fetcher: &dyn ListFetcher,
        url: &str,
        min_interval_secs: i64,
    ) -> zen_core::Result<ProbeOutcome> {
        if url.is_empty() {
            return Err(zen_core::ZenError::new(
                zen_core::ErrorKind::Invalid,
                "filter list url is empty",
            ));
        }
        let now = self.now();
        let Some(meta) = self.read_meta(url) else {
            // 没有元数据 = 从没下载成功过（或缓存被清）：只能全量取一次。
            return self.probe_full(fetcher, url, None, now).await;
        };
        if let Some(checked) = meta.last_checked_at {
            if now.saturating_sub(checked) < min_interval_secs {
                return Ok(ProbeOutcome::Skipped);
            }
        }
        // 只 stat、不读正文：正文缺失或长度与元数据不符时缓存不可信，直接全量重下。
        // 传 `None`（不交验证器）而不是 `Some(meta)`：缓存已损坏时再带 `If-None-Match`，
        // 服务端会回 304，而 304 只会刷新元数据、修不好正文（2026-12-15 S4 复验 R1）。
        let content_len = std::fs::metadata(self.content_path(url))
            .map(|m| m.len())
            .ok();
        if content_len != Some(meta.size) || meta.size == 0 {
            return self.probe_full(fetcher, url, None, now).await;
        }

        let validators = meta.validators();
        if !validators.is_empty() {
            let response = fetcher
                .fetch_conditional(url, validators)
                .await
                .map_err(|e| e.wrap(format!("probe filter list {url}")))?;
            if response.not_modified {
                self.refresh_after_304(url, &response)?;
                return Ok(ProbeOutcome::Unchanged);
            }
            return self.settle_full_body(url, now, &meta, response);
        }

        // 没有验证器：先用 HEAD 判断，能判定“未变”就不下载正文。
        match fetcher.probe_meta(url).await {
            Ok(Some(remote)) => {
                if self.head_says_unchanged(&meta, &remote, now) {
                    self.refresh_meta_only(
                        url,
                        now,
                        Some(&remote),
                        meta.sha256.clone(),
                        meta.hashed_at,
                    )?;
                    return Ok(ProbeOutcome::Unchanged);
                }
                self.probe_full(fetcher, url, Some(meta), now).await
            }
            // 服务端不支持 HEAD：退化为全量 GET 后比哈希（不写盘，但花一次流量）。
            Ok(None) => self.probe_full(fetcher, url, Some(meta), now).await,
            Err(err) => Err(err.wrap(format!("probe filter list {url} (HEAD)"))),
        }
    }

    /// 全量 GET 一次并按 `sha256` 判定是否真的变化；调用方已确认缓存到期或不可信。
    async fn probe_full(
        &self,
        fetcher: &dyn ListFetcher,
        url: &str,
        meta: Option<CacheMeta>,
        now: i64,
    ) -> zen_core::Result<ProbeOutcome> {
        let validators = meta
            .as_ref()
            .map(CacheMeta::validators)
            .unwrap_or_default();
        let response = fetcher
            .fetch_conditional(url, validators)
            .await
            .map_err(|e| e.wrap(format!("fetch filter list {url}")))?;
        if response.not_modified {
            // 没有旧内容时收到 304 是协议违规（同 fetch_and_store 的防御）。
            if meta.is_none() {
                return Err(zen_core::ZenError::new(
                    zen_core::ErrorKind::Fetch,
                    format!("304 Not Modified without a cached copy for {url}"),
                ));
            }
            self.refresh_after_304(url, &response)?;
            return Ok(ProbeOutcome::Unchanged);
        }
        match meta {
            Some(meta) => self.settle_full_body(url, now, &meta, response),
            None => {
                let FetchResponse {
                    bytes,
                    etag,
                    last_modified,
                    ..
                } = response;
                self.validate_body(url, &bytes)?;
                let hash = sha256_hex(&bytes);
                self.store_hashed(url, &bytes, etag, last_modified, hash)?;
                Ok(ProbeOutcome::Updated)
            }
        }
    }

    /// 已拿到 200 正文：合法则按哈希决定“只刷新元数据”还是“写一次正文”。
    fn settle_full_body(
        &self,
        url: &str,
        now: i64,
        meta: &CacheMeta,
        response: FetchResponse,
    ) -> zen_core::Result<ProbeOutcome> {
        let FetchResponse {
            bytes,
            etag,
            last_modified,
            ..
        } = response;
        self.validate_body(url, &bytes)?;
        // 防御: 旧元数据没有 sha256（首个升级版本），无法证明正文未变；按“变化”多写一次，
        //       下一次起就能用哈希跳过。宁可多写一次，也不能把“未知”当成“未变”。
        // | 依据: crates/zen-filter/src/list_store.rs（CacheMeta.sha256 为本次新增，旧文件缺字段）
        // | 移除: 缓存格式升级满一轮、所有活跃列表元数据都带 sha256 之后（可统计 meta.sha256 缺失率）
        let unchanged = meta.sha256.as_deref() == Some(sha256_hex(&bytes).as_str());
        if unchanged {
            let remote = RemoteMeta {
                etag,
                last_modified,
                content_length: Some(bytes.len() as u64),
            };
            self.refresh_meta_only(url, now, Some(&remote), meta.sha256.clone(), Some(now))?;
            return Ok(ProbeOutcome::Unchanged);
        }
        self.store_hashed(url, &bytes, etag, last_modified, sha256_hex(&bytes))?;
        Ok(ProbeOutcome::Updated)
    }

    /// HEAD 是否足以证明“正文未变”。
    ///
    /// * ETag / Last-Modified 相等 ⇒ 未变（HTTP 语义：验证器变了才代表内容变了）；
    /// * 只有 `Content-Length` 相等 ⇒ 仅在 [`FULL_HASH_RECHECK_SECS`] 内真正哈希过正文时
    ///   才认，超期强制全量核对，防“长度相同的替换”被永久漏检。
    /// * 任何一项对不上 ⇒ 判为“需要全量核对”（下载后用哈希给最终答案）。
    fn head_says_unchanged(&self, meta: &CacheMeta, remote: &RemoteMeta, now: i64) -> bool {
        if let (Some(old), Some(new)) = (&meta.etag, &remote.etag) {
            return old == new;
        }
        if let (Some(old), Some(new)) = (&meta.last_modified, &remote.last_modified) {
            return old == new;
        }
        if let Some(len) = remote.content_length {
            if len == meta.size {
                return meta
                    .hashed_at
                    .map(|t| now.saturating_sub(t) < FULL_HASH_RECHECK_SECS)
                    .unwrap_or(false);
            }
        }
        false
    }

    /// 只写元数据（几十到几百字节），正文文件保持原样；核对路径的“未变”都走这里。
    fn refresh_meta_only(
        &self,
        url: &str,
        now: i64,
        remote: Option<&RemoteMeta>,
        sha256: Option<String>,
        hashed_at: Option<i64>,
    ) -> zen_core::Result<()> {
        let mut meta = self.read_meta(url).ok_or_else(|| {
            zen_core::ZenError::new(
                zen_core::ErrorKind::Fetch,
                format!("filter cache meta for {url} disappeared during probe"),
            )
        })?;
        let ttl = match meta.ttl_secs {
            0 => DEFAULT_TTL_SECS,
            ttl => ttl,
        };
        meta.expires_at = now.saturating_add(ttl as i64);
        meta.ttl_secs = ttl;
        meta.last_checked_at = Some(now);
        if let Some(remote) = remote {
            if remote.etag.is_some() {
                meta.etag = remote.etag.clone();
            }
            if remote.last_modified.is_some() {
                meta.last_modified = remote.last_modified.clone();
            }
            if let Some(len) = remote.content_length {
                // 正文长度以磁盘为准；这里只在长度一致时保持原值，避免把 HEAD 的压缩后
                // 长度写进元数据（不一致会在下一次核对被判为不可信）。
                if len == meta.size {
                    meta.size = len;
                }
            }
        }
        if sha256.is_some() {
            meta.sha256 = sha256;
        }
        if hashed_at.is_some() {
            meta.hashed_at = hashed_at;
        }
        let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|e| {
            zen_core::ZenError::new(
                zen_core::ErrorKind::Config,
                format!("serialize filter cache meta for {url}: {e}"),
            )
        })?;
        write_atomic(&self.meta_path(url), &meta_bytes)
    }

    /// 读磁盘缓存；内容与元数据 lengths 对不上时按“已过期”返回（仍可做失败回退）。
    fn load_cached(&self, url: &str) -> Option<(Vec<u8>, CacheMeta)> {
        let meta = self.read_meta(url)?;
        let bytes = match std::fs::read(self.content_path(url)) {
            Ok(b) => b,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    zen_core::zlog_warn!("failed to read filter cache content for {url}: {e}");
                }
                return None;
            }
        };
        let mut meta = meta;
        if meta.size as usize != bytes.len() {
            // 防御: 内容文件被外部截断/替换时，按过期处理触发重下，而不是把坏内容当新鲜数据
            // | 依据: zen-desktop/internal/filterliststore/diskcache/cache.go:251-263（内容缺失即视作无缓存）
            // | 移除: 磁盘缓存引入完整校验和（sha256 写进元数据）之后
            zen_core::zlog_warn!(
                "filter cache content size mismatch for {url}: meta {} vs actual {}, treating as stale",
                meta.size,
                bytes.len()
            );
            meta.expires_at = 0;
            // 防御: 正文与元数据对不上时，保存的验证器可能对应另一版内容；带上它发
            //       条件请求，上游回 304 会让这段坏副本被当作权威内容继续服务。
            //       清空验证器强制走无条件全量重下（Go 的 Load 对缺失内容直接不返回
            //       条目，请求因此也是无条件的）。
            // | 依据: zen-desktop/internal/filterliststore/diskcache/cache.go:251-263
            // | 移除: 元数据记录内容 sha256、能证明正文与验证器对应之后
            meta.etag = None;
            meta.last_modified = None;
        }
        Some((bytes, meta))
    }

    /// 发一次（可能带条件的）抓取，并把结果落盘。
    ///
    /// * 200：校验正文（空体/超限/HTML 门户页都算失败，不覆盖旧缓存）后写正文+元数据；
    /// * 304：只刷新元数据（有效期 + 检查时间 + 轮换后的验证器），正文文件保持原样；
    /// * `Err`/非 200：直接返回错误，不动磁盘（调用方负责回退到旧缓存）。
    async fn fetch_and_store(
        &self,
        fetcher: &dyn ListFetcher,
        url: &str,
        validators: &CacheValidators,
    ) -> zen_core::Result<FetchOutcome> {
        let response = fetcher
            .fetch_conditional(url, validators.clone())
            .await
            .map_err(|e| e.wrap(format!("fetch filter list {url}")))?;

        if response.not_modified {
            // 防御: 304 只对“确实带过验证器、且手上有可服务副本”的请求成立。无验证器
            //       的请求收到 304 是协议违规（Go 明确不认，见 filterliststore.go:436-440），
            //       若当成功续期会把未知内容固化成权威副本，因此按抓取失败走回退。
            // | 依据: zen-desktop/internal/filterliststore/filterliststore.go:410-424,436-452
            // | 移除: ListFetcher 契约能保证 not_modified 只在带验证器的请求上出现之后
            if validators.is_empty() {
                return Err(zen_core::ZenError::new(
                    zen_core::ErrorKind::Fetch,
                    format!("304 Not Modified for unconditional filter list request: {url}"),
                ));
            }
            self.refresh_after_304(url, &response)?;
            return Ok(FetchOutcome::NotModified);
        }

        let FetchResponse {
            bytes,
            etag,
            last_modified,
            ..
        } = response;
        self.validate_body(url, &bytes)?;
        // 缓存是 best-effort：写盘失败不影响调用方拿到内容（Go: filterliststore.go:474-478）。
        if let Err(e) = self.store(url, &bytes, etag, last_modified) {
            zen_core::zlog_warn!("failed to cache filter list {url}: {e}");
        }
        Ok(FetchOutcome::Fresh(bytes))
    }

    /// 304 之后只刷新元数据：延长有效期、记录检查时间，并接受 304 携带的轮换验证器。
    ///
    /// 关键语义（与 Go `diskcache/cache.go:299-323` `Refresh` 对齐）：
    /// * **不重写正文文件**。304 表示正文未变化；若重写正文（即使内容相同），
    ///   文件 mtime 会变成现在，外部（以及下一次读缓存的人）就无法区分
    ///   “刚下载”和“只是确认未变化”，会把 304 误当新下载。
    /// * TTL 沿用缓存里保存的值（304 不改变列表头声明的 TTL；Go 用的是 meta.TTL，
    ///   为 0 才回退默认值，见 `filterliststore.go:443-446`）。
    /// * 304 可能带轮换后的 ETag/Last-Modified；空值保留旧验证器
    ///   （Go: `diskcache/cache.go:310-316`）。响应里的空值在 [`FetchResponse`] 中
    ///   已经是 `None`，这里只在 `Some` 时覆盖。
    fn refresh_after_304(
        &self,
        url: &str,
        response: &FetchResponse,
    ) -> zen_core::Result<()> {
        let mut meta = self.read_meta(url).ok_or_else(|| {
            zen_core::ZenError::new(
                zen_core::ErrorKind::Fetch,
                format!("filter cache meta for {url} disappeared during 304 revalidation"),
            )
        })?;
        let ttl = match meta.ttl_secs {
            0 => DEFAULT_TTL_SECS,
            ttl => ttl,
        };
        let now = self.now();
        meta.expires_at = now.saturating_add(ttl as i64);
        meta.ttl_secs = ttl;
        meta.last_checked_at = Some(now);
        if response.etag.is_some() {
            meta.etag = response.etag.clone();
        }
        if response.last_modified.is_some() {
            meta.last_modified = response.last_modified.clone();
        }

        let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|e| {
            zen_core::ZenError::new(
                zen_core::ErrorKind::Config,
                format!("serialize filter cache meta for {url}: {e}"),
            )
        })?;
        // 只动元数据文件；正文文件的 mtime/内容都保持 304 之前的状态。
        write_atomic(&self.meta_path(url), &meta_bytes)
    }

    fn validate_body(&self, url: &str, bytes: &[u8]) -> zen_core::Result<()> {
        if bytes.is_empty() {
            // Go: cachingreader.go:81-84 `ErrEmptyBody` —— 空列表不是合法内容，
            // 提升为权威副本会让下次启动零规则。
            return Err(zen_core::ZenError::new(
                zen_core::ErrorKind::Fetch,
                format!("empty response body for filter list {url}"),
            ));
        }
        if bytes.len() > self.max_bytes {
            return Err(zen_core::ZenError::new(
                zen_core::ErrorKind::Fetch,
                format!(
                    "filter list {url} is too large: {} bytes > {} bytes",
                    bytes.len(),
                    self.max_bytes
                ),
            ));
        }
        if looks_like_html(bytes) {
            // 防御: 强制门户/误配镜像返回 200 + HTML 时，若按列表缓存会把门户页固化，
            //       之后每次启动都零规则且无法自愈
            // | 依据: zen-desktop/internal/filterliststore/filterliststore.go:460-472
            //        （Go 用 Content-Type: text/html 判定；本 trait 不暴露响应头，改为前缀嗅探）
            // | 移除: ListFetcher 能返回 Content-Type 后改由实现方判定
            return Err(zen_core::ZenError::new(
                zen_core::ErrorKind::Fetch,
                format!("response for filter list {url} looks like an HTML page, refusing to cache"),
            ));
        }
        Ok(())
    }

    /// 写内容 + 元数据。先写 `.tmp` 再 rename，保证读者永远看不到半截内容。
    fn store(
        &self,
        url: &str,
        bytes: &[u8],
        etag: Option<String>,
        last_modified: Option<String>,
    ) -> zen_core::Result<()> {
        self.store_hashed(url, bytes, etag, last_modified, sha256_hex(bytes))
    }

    /// 写内容 + 元数据；正文哈希由调用方（核对路径）算好传入，避免重复哈希几十 MB。
    fn store_hashed(
        &self,
        url: &str,
        bytes: &[u8],
        etag: Option<String>,
        last_modified: Option<String>,
        sha256: String,
    ) -> zen_core::Result<()> {
        self.ensure_dir();

        let ttl = match parse_cache_ttl(bytes) {
            0 => DEFAULT_TTL_SECS,
            ttl => ttl,
        };
        let now = self.now();
        let meta = CacheMeta {
            version: 1,
            url: url.to_string(),
            expires_at: now.saturating_add(ttl as i64),
            ttl_secs: ttl,
            size: bytes.len() as u64,
            // 200 会用响应携带的验证器覆盖旧值；响应没带就清空——不能沿用旧验证器，
            // 否则下次可能把这次的新正文和上一版验证器配对，得到错误的 304。
            etag,
            last_modified,
            last_checked_at: Some(now),
            sha256: Some(sha256),
            hashed_at: Some(now),
        };

        write_atomic(&self.content_path(url), bytes)?;
        let meta_bytes = serde_json::to_vec_pretty(&meta).map_err(|e| {
            zen_core::ZenError::new(
                zen_core::ErrorKind::Config,
                format!("serialize filter cache meta for {url}: {e}"),
            )
        })?;
        write_atomic(&self.meta_path(url), &meta_bytes)?;
        Ok(())
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> zen_core::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| {
        zen_core::ZenError::new(
            zen_core::ErrorKind::Io,
            format!("write {}: {e}", tmp.display()),
        )
    })?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        zen_core::ZenError::new(
            zen_core::ErrorKind::Io,
            format!("rename {} -> {}: {e}", tmp.display(), path.display()),
        )
    })
}

/// 正文是否像一个 HTML 文档（跳过 UTF-8 BOM 与前导空白后比较前缀）。
fn looks_like_html(bytes: &[u8]) -> bool {
    let mut start = 0usize;
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        start = 3;
    }
    while start < bytes.len() && matches!(bytes[start], b' ' | b'\t' | b'\r' | b'\n') {
        start += 1;
    }
    let head = &bytes[start..bytes.len().min(start + 32)];
    let lower: Vec<u8> = head.iter().map(|b| b.to_ascii_lowercase()).collect();
    lower.starts_with(b"<!doctype html") || lower.starts_with(b"<html")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    type TestClock = Arc<Mutex<i64>>;

    const URL_PATH: &str = "/list.txt";
    const LIST: &[u8] =
        b"! Title: conditional test\n! Expires: 1 hours\n||ads.example.com^\n";
    const ETAG_V1: &str = "\"etag-v1\"";
    const ETAG_V2: &str = "\"etag-v2\"";
    const LAST_MODIFIED: &str = "Wed, 03 Dec 2025 10:00:00 GMT";

    fn test_store(tag: &str, clock: &TestClock) -> ListStore {
        let dir = zen_core::test_support::unique_dir(tag);
        let clock = clock.clone();
        ListStore::with_clock(
            dir,
            Arc::new(move || *clock.lock().unwrap()) as Arc<dyn Fn() -> i64 + Send + Sync>,
        )
    }

    /// 本地假 HTTP 服务器的一次响应脚本。
    struct ScriptedResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl ScriptedResponse {
        fn ok(body: &[u8], etag: Option<&str>, last_modified: Option<&str>) -> Self {
            let mut headers = Vec::new();
            if let Some(value) = etag {
                headers.push(("ETag".to_string(), value.to_string()));
            }
            if let Some(value) = last_modified {
                headers.push(("Last-Modified".to_string(), value.to_string()));
            }
            Self {
                status: 200,
                headers,
                body: body.to_vec(),
            }
        }

        fn not_modified(etag: Option<&str>, last_modified: Option<&str>) -> Self {
            let mut headers = Vec::new();
            if let Some(value) = etag {
                headers.push(("ETag".to_string(), value.to_string()));
            }
            if let Some(value) = last_modified {
                headers.push(("Last-Modified".to_string(), value.to_string()));
            }
            Self {
                status: 304,
                headers,
                body: Vec::new(),
            }
        }

        fn status(status: u16) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: Vec::new(),
            }
        }
    }

    fn reason_phrase(status: u16) -> &'static str {
        match status {
            200 => "OK",
            304 => "Not Modified",
            500 => "Internal Server Error",
            _ => "Unknown",
        }
    }

    /// 只监听 `127.0.0.1:0` 的假 HTTP/1.1 服务器：按脚本顺序响应，并记录收到的请求头。
    struct FakeHttpServer {
        addr: std::net::SocketAddr,
        requests: Arc<Mutex<Vec<String>>>,
        accept_task: tokio::task::JoinHandle<()>,
    }

    impl FakeHttpServer {
        async fn spawn(script: Vec<ScriptedResponse>) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("bind fake http server");
            let addr = listener.local_addr().expect("fake http server local addr");
            let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let responses = Arc::new(Mutex::new(VecDeque::from(script)));
            let requests_for_task = Arc::clone(&requests);
            let accept_task = tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, _peer)) => {
                            let requests = Arc::clone(&requests_for_task);
                            let responses = Arc::clone(&responses);
                            tokio::spawn(async move {
                                serve_connection(stream, requests, responses).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                requests,
                accept_task,
            }
        }

        fn url(&self) -> String {
            format!("http://{}{}", self.addr, URL_PATH)
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for FakeHttpServer {
        fn drop(&mut self) {
            self.accept_task.abort();
        }
    }

    async fn serve_connection(
        mut stream: TcpStream,
        requests: Arc<Mutex<Vec<String>>>,
        responses: Arc<Mutex<VecDeque<ScriptedResponse>>>,
    ) {
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    head.extend_from_slice(&buf[..n]);
                    if head.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => return,
            }
        }
        requests
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(&head).to_string());

        let response = responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| ScriptedResponse::status(500));
        let mut out = format!(
            "HTTP/1.1 {} {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            response.status,
            reason_phrase(response.status),
            response.body.len()
        );
        for (name, value) in &response.headers {
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        out.push_str("\r\n");
        let _ = stream.write_all(out.as_bytes()).await;
        let _ = stream.write_all(&response.body).await;
        let _ = stream.shutdown().await;
    }

    /// 真走 HTTP/1.1 的测试 fetcher：把 [`CacheValidators`] 写进请求头。
    struct HttpListFetcher;

    impl ListFetcher for HttpListFetcher {
        fn fetch<'a>(
            &'a self,
            url: &'a str,
        ) -> Pin<Box<dyn Future<Output = zen_core::Result<Vec<u8>>> + Send + 'a>> {
            Box::pin(async move {
                let response = http_get(url, &CacheValidators::default()).await?;
                if response.not_modified {
                    return Err(zen_core::ZenError::new(
                        zen_core::ErrorKind::Fetch,
                        format!("unexpected 304 Not Modified for unconditional request: {url}"),
                    ));
                }
                Ok(response.bytes)
            })
        }

        fn fetch_conditional<'a>(
            &'a self,
            url: &'a str,
            validators: CacheValidators,
        ) -> Pin<Box<dyn Future<Output = zen_core::Result<FetchResponse>> + Send + 'a>> {
            Box::pin(async move { http_get(url, &validators).await })
        }
    }

    async fn http_get(
        url: &str,
        validators: &CacheValidators,
    ) -> zen_core::Result<FetchResponse> {
        let rest = url.strip_prefix("http://").ok_or_else(|| {
            zen_core::ZenError::new(
                zen_core::ErrorKind::Fetch,
                format!("test fetcher only speaks http://: {url}"),
            )
        })?;
        let (authority, path) = match rest.find('/') {
            Some(pos) => (&rest[..pos], &rest[pos..]),
            None => (rest, "/"),
        };
        let mut stream = TcpStream::connect(authority).await.map_err(|e| {
            zen_core::ZenError::with_source(
                zen_core::ErrorKind::Fetch,
                format!("connect test server {authority}"),
                e,
            )
        })?;

        let mut request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept: text/plain\r\n"
        );
        if let Some(etag) = &validators.etag {
            request.push_str(&format!("If-None-Match: {etag}\r\n"));
        }
        if let Some(last_modified) = &validators.last_modified {
            request.push_str(&format!("If-Modified-Since: {last_modified}\r\n"));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await.map_err(|e| {
            zen_core::ZenError::with_source(
                zen_core::ErrorKind::Fetch,
                format!("write request to test server {authority}"),
                e,
            )
        })?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.map_err(|e| {
            zen_core::ZenError::with_source(
                zen_core::ErrorKind::Fetch,
                format!("read response from test server {authority}"),
                e,
            )
        })?;
        let split = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or_else(|| {
                zen_core::ZenError::new(
                    zen_core::ErrorKind::Fetch,
                    format!("malformed HTTP response from test server for {url}"),
                )
            })?;
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let body = raw[split + 4..].to_vec();
        let status: u16 = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| {
                zen_core::ZenError::new(
                    zen_core::ErrorKind::Fetch,
                    format!("missing HTTP status from test server for {url}"),
                )
            })?;
        match status {
            200 => Ok(FetchResponse {
                bytes: body,
                etag: header_value(&head, "etag"),
                last_modified: header_value(&head, "last-modified"),
                not_modified: false,
            }),
            304 => Ok(FetchResponse {
                bytes: Vec::new(),
                etag: header_value(&head, "etag"),
                last_modified: header_value(&head, "last-modified"),
                not_modified: true,
            }),
            other => Err(zen_core::ZenError::new(
                zen_core::ErrorKind::Fetch,
                format!("HTTP status {other} for {url}"),
            )),
        }
    }

    fn header_value(head: &str, name: &str) -> Option<String> {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.trim().eq_ignore_ascii_case(name) {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
    }

    /// 旧缓存 API 兼容：未覆写 `fetch_conditional` 的 fetcher 仍工作，且可被计数。
    struct CountingFetcher {
        calls: AtomicUsize,
    }

    impl ListFetcher for CountingFetcher {
        fn fetch<'a>(
            &'a self,
            _url: &'a str,
        ) -> Pin<Box<dyn Future<Output = zen_core::Result<Vec<u8>>> + Send + 'a>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Err(zen_core::ZenError::new(
                    zen_core::ErrorKind::Fetch,
                    "network must not be used for a fresh legacy cache",
                ))
            })
        }
    }

    #[tokio::test]
    async fn first_200_caches_body_and_saves_etag() {
        let clock: TestClock = Arc::new(Mutex::new(1000));
        let store = test_store("filter-cond-200", &clock);
        let server = FakeHttpServer::spawn(vec![ScriptedResponse::ok(
            LIST,
            Some(ETAG_V1),
            Some(LAST_MODIFIED),
        )])
        .await;
        let url = server.url();
        let fetcher = HttpListFetcher;

        let first = store.get(&fetcher, &url, false).await.unwrap();
        assert!(!first.stale);
        assert_eq!(first.bytes, LIST);

        let meta = store.read_meta(&url).expect("cache meta written on 200");
        assert_eq!(meta.etag.as_deref(), Some(ETAG_V1));
        assert_eq!(meta.last_modified.as_deref(), Some(LAST_MODIFIED));
        assert_eq!(meta.last_checked_at, Some(1000));
        assert_eq!(meta.size, LIST.len() as u64);
        assert!(
            store.content_path(&url).exists(),
            "200 must write the content file"
        );

        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert!(
            !requests[0].to_ascii_lowercase().contains("if-none-match"),
            "first fetch has no cached validators yet"
        );
    }

    #[tokio::test]
    async fn expired_entry_sends_conditional_headers_and_honours_304() {
        let clock: TestClock = Arc::new(Mutex::new(1000));
        let store = test_store("filter-cond-304", &clock);
        let server = FakeHttpServer::spawn(vec![
            ScriptedResponse::ok(LIST, Some(ETAG_V1), Some(LAST_MODIFIED)),
            ScriptedResponse::not_modified(Some(ETAG_V2), None),
        ])
        .await;
        let url = server.url();
        let fetcher = HttpListFetcher;

        store.get(&fetcher, &url, false).await.unwrap();
        let content_mtime_before = std::fs::metadata(store.content_path(&url))
            .unwrap()
            .modified()
            .unwrap();
        let meta_before = store.read_meta(&url).unwrap();
        assert_eq!(meta_before.expires_at, 4600, "! Expires: 1 hours at t=1000");

        *clock.lock().unwrap() = 5000; // expires_at = 4600 → 已过期

        let after_304 = store.get(&fetcher, &url, false).await.unwrap();
        assert!(!after_304.stale, "304 revalidation serves cache as fresh");
        assert_eq!(
            after_304.bytes, LIST,
            "304 must reuse cached content instead of downloading"
        );

        let requests = server.requests();
        assert_eq!(
            requests.len(),
            2,
            "one download + one conditional revalidation, no extra download"
        );
        let second = requests[1].to_ascii_lowercase();
        assert!(
            second.contains(&format!(
                "if-none-match: {}",
                ETAG_V1.to_ascii_lowercase()
            )),
            "second request must carry If-None-Match: {ETAG_V1}, got: {}",
            requests[1]
        );
        assert!(
            second.contains(&format!(
                "if-modified-since: {}",
                LAST_MODIFIED.to_ascii_lowercase()
            )),
            "second request must carry If-Modified-Since: {LAST_MODIFIED}, got: {}",
            requests[1]
        );

        let meta = store.read_meta(&url).unwrap();
        assert_eq!(meta.last_checked_at, Some(5000), "304 refreshes last-check time");
        assert_eq!(
            meta.expires_at,
            5000 + 3600,
            "304 extends expiry from the stored TTL"
        );
        assert_eq!(
            meta.etag.as_deref(),
            Some(ETAG_V2),
            "304 may rotate validators"
        );
        assert_eq!(
            meta.last_modified.as_deref(),
            Some(LAST_MODIFIED),
            "empty validators keep stored values"
        );
        let content_mtime_after = std::fs::metadata(store.content_path(&url))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            content_mtime_before, content_mtime_after,
            "304 must not rewrite the content file (its mtime would look like a fresh download)"
        );
        assert_eq!(
            std::fs::read(store.content_path(&url)).unwrap(),
            LIST,
            "304 must leave the content file byte-identical"
        );
    }

    #[tokio::test]
    async fn cache_is_servable_after_304() {
        let clock: TestClock = Arc::new(Mutex::new(1000));
        let store = test_store("filter-cond-after-304", &clock);
        let server = FakeHttpServer::spawn(vec![
            ScriptedResponse::ok(LIST, Some(ETAG_V1), Some(LAST_MODIFIED)),
            ScriptedResponse::not_modified(None, None),
        ])
        .await;
        let url = server.url();
        let fetcher = HttpListFetcher;

        store.get(&fetcher, &url, false).await.unwrap();
        *clock.lock().unwrap() = 5000;
        let revalidated = store.get(&fetcher, &url, false).await.unwrap();
        assert_eq!(revalidated.bytes, LIST);
        assert!(!revalidated.stale);

        // 304 已把 expires_at 刷到 5000 + 3600，下一次必须直接命中缓存。
        let fresh = store.get(&fetcher, &url, false).await.unwrap();
        assert_eq!(fresh.bytes, LIST);
        assert!(!fresh.stale);
        assert_eq!(
            server.requests().len(),
            2,
            "fresh entry after 304 must not hit the network"
        );
    }

    #[tokio::test]
    async fn server_500_falls_back_to_old_cache_and_keeps_it() {
        let clock: TestClock = Arc::new(Mutex::new(1000));
        let store = test_store("filter-cond-500", &clock);
        let server = FakeHttpServer::spawn(vec![
            ScriptedResponse::ok(LIST, Some(ETAG_V1), Some(LAST_MODIFIED)),
            ScriptedResponse::status(500),
        ])
        .await;
        let url = server.url();
        let fetcher = HttpListFetcher;

        store.get(&fetcher, &url, false).await.unwrap();
        let meta_before = store.read_meta(&url).unwrap();
        *clock.lock().unwrap() = 5000;

        let stale = store.get(&fetcher, &url, false).await.unwrap();
        assert!(stale.stale, "5xx must be surfaced as a stale serve");
        assert_eq!(stale.bytes, LIST);
        assert_eq!(server.requests().len(), 2);
        assert!(
            server.requests()[1]
                .to_ascii_lowercase()
                .contains("if-none-match"),
            "failure path still revalidates with the stored validators"
        );

        let meta_after = store.read_meta(&url).unwrap();
        assert_eq!(
            meta_after.etag, meta_before.etag,
            "failed fetch must not wipe cached validators"
        );
        assert_eq!(
            meta_after.expires_at, meta_before.expires_at,
            "failed fetch must not rewrite expiry"
        );
        assert_eq!(
            std::fs::read(store.content_path(&url)).unwrap(),
            LIST,
            "failed fetch must keep the old content"
        );
    }

    #[tokio::test]
    async fn corrupt_200_keeps_old_cache() {
        let clock: TestClock = Arc::new(Mutex::new(1000));
        let store = test_store("filter-cond-corrupt-200", &clock);
        let server = FakeHttpServer::spawn(vec![
            ScriptedResponse::ok(LIST, Some(ETAG_V1), Some(LAST_MODIFIED)),
            ScriptedResponse::ok(b"", None, None),
        ])
        .await;
        let url = server.url();
        let fetcher = HttpListFetcher;

        store.get(&fetcher, &url, false).await.unwrap();
        let meta_before = store.read_meta(&url).unwrap();
        *clock.lock().unwrap() = 5000;

        let stale = store.get(&fetcher, &url, false).await.unwrap();
        assert!(stale.stale, "empty 200 body is a corrupt list and must fall back");
        assert_eq!(stale.bytes, LIST);

        let meta_after = store.read_meta(&url).unwrap();
        assert_eq!(
            meta_after.etag, meta_before.etag,
            "corrupt 200 must not overwrite cached validators"
        );
        assert_eq!(
            std::fs::read(store.content_path(&url)).unwrap(),
            LIST,
            "corrupt 200 must not overwrite cached content"
        );
    }

    #[tokio::test]
    async fn last_modified_only_entry_sends_if_modified_since() {
        let clock: TestClock = Arc::new(Mutex::new(1000));
        let store = test_store("filter-cond-last-mod", &clock);
        let server = FakeHttpServer::spawn(vec![
            ScriptedResponse::ok(LIST, None, Some(LAST_MODIFIED)),
            ScriptedResponse::not_modified(None, None),
        ])
        .await;
        let url = server.url();
        let fetcher = HttpListFetcher;

        store.get(&fetcher, &url, false).await.unwrap();
        let meta_before = store.read_meta(&url).unwrap();
        assert_eq!(meta_before.etag, None);
        *clock.lock().unwrap() = 5000;

        let revalidated = store.get(&fetcher, &url, false).await.unwrap();
        assert_eq!(revalidated.bytes, LIST);
        assert!(!revalidated.stale);

        let second = server.requests()[1].to_ascii_lowercase();
        assert!(
            second.contains(&format!(
                "if-modified-since: {}",
                LAST_MODIFIED.to_ascii_lowercase()
            )),
            "Last-Modified-only entry must send If-Modified-Since, got: {}",
            server.requests()[1]
        );
        assert!(
            !second.contains("if-none-match"),
            "no ETag stored means no If-None-Match"
        );

        let meta = store.read_meta(&url).unwrap();
        assert_eq!(meta.last_checked_at, Some(5000));
        assert_eq!(meta.etag, None);
        assert_eq!(meta.last_modified.as_deref(), Some(LAST_MODIFIED));
    }

    #[tokio::test]
    async fn legacy_meta_without_validator_fields_is_readable() {
        let clock: TestClock = Arc::new(Mutex::new(1000));
        let store = test_store("filter-cond-legacy", &clock);
        let url = "https://legacy.example.com/list.txt";

        std::fs::write(store.content_path(url), LIST).unwrap();
        let legacy_meta = format!(
            "{{\"version\":1,\"url\":\"{url}\",\"expires_at\":2000,\"ttl_secs\":3600,\"size\":{}}}",
            LIST.len()
        );
        std::fs::write(store.meta_path(url), legacy_meta).unwrap();

        let meta = store.read_meta(url).expect("legacy metadata must still deserialize");
        assert_eq!(meta.etag, None);
        assert_eq!(meta.last_modified, None);
        assert_eq!(meta.last_checked_at, None);

        // 旧格式缓存在新鲜期内可正常服务，且不会联网。
        let fetcher = CountingFetcher {
            calls: AtomicUsize::new(0),
        };
        let source = store.get(&fetcher, url, false).await.unwrap();
        assert_eq!(source.bytes, LIST);
        assert!(!source.stale);
        assert_eq!(
            fetcher.calls.load(Ordering::SeqCst),
            0,
            "fresh legacy cache must not hit the network"
        );
    }

    /// 2026-12-16 dup-ops L1c 回归：fresh 路径改为 move 出 `bytes` 后，
    /// 并发 `get` 仍各自拿到完整正文且不联网；`force=true` 仍绕过新鲜度走网络（旧语义不变）。
    #[tokio::test]
    async fn dup_ops_fresh_cache_concurrent_gets_are_complete_and_never_fetch() {
        let clock: TestClock = Arc::new(Mutex::new(1000));
        let store = Arc::new(test_store("dup-ops-fresh-concurrent", &clock));
        let server = FakeHttpServer::spawn(vec![
            ScriptedResponse::ok(LIST, Some(ETAG_V1), Some(LAST_MODIFIED)),
            ScriptedResponse::ok(LIST, Some(ETAG_V1), Some(LAST_MODIFIED)),
        ])
        .await;
        let url = server.url();
        let fetcher = HttpListFetcher;
        // 先写一份新鲜缓存（走网络一次）。
        let first = store.get(&fetcher, &url, false).await.unwrap();
        assert_eq!(first.bytes, LIST);

        // 并发 8 次 fresh get：全部拿到完整 LIST，且不再联网。
        let mut handles = Vec::new();
        for _ in 0..8 {
            let store = Arc::clone(&store);
            let url = url.clone();
            handles.push(tokio::spawn(async move {
                let fetcher = CountingFetcher {
                    calls: AtomicUsize::new(0),
                };
                let got = store.get(&fetcher, &url, false).await.unwrap();
                (
                    got.bytes,
                    got.stale,
                    got.changed,
                    fetcher.calls.load(Ordering::SeqCst),
                )
            }));
        }
        for h in handles {
            let (bytes, stale, changed, calls) = h.await.expect("并发 get 任务失败");
            assert_eq!(bytes, LIST, "fresh move 后并发 get 必须各自拿到完整正文");
            assert!(!stale && !changed, "fresh 命中语义不变");
            assert_eq!(calls, 0, "fresh 命中不得触发联网");
        }
        assert_eq!(server.requests().len(), 1, "并发 fresh get 不得新增网络请求");

        // force=true 仍绕过新鲜度走网络（旧语义不变）。
        let forced = store.get(&fetcher, &url, true).await.unwrap();
        assert_eq!(forced.bytes, LIST);
        assert_eq!(server.requests().len(), 2, "force=true 必须绕过 fresh 缓存");
    }
}
