//! `ListStore` 缓存/过期/强制刷新与 `! Expires` 解析测试。
//!
//! 临时目录用 `zen_core::test_support::unique_dir`（本机 `%LOCALAPPDATA%\Temp` 被拒，
//! `tempfile::tempdir()` 不可用）；时钟用可注入的 `Arc<Mutex<i64>>` 造过期。

use std::collections::VecDeque;
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use zen_core::ErrorKind;
use zen_filter::list_store::{
    CacheValidators, FetchResponse, ProbeOutcome, RemoteMeta, FULL_HASH_RECHECK_SECS,
};
use zen_filter::{parse_cache_ttl, parse_expires, ExpiresError, ListFetcher, ListSource, ListStore};

/// 按队列返回预设响应的假抓取器，并统计调用次数。
struct FakeFetcher {
    calls: AtomicUsize,
    responses: Mutex<VecDeque<Result<Vec<u8>, String>>>,
}

impl FakeFetcher {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            responses: Mutex::new(VecDeque::new()),
        }
    }

    fn push_ok(&self, bytes: &[u8]) {
        self.responses.lock().unwrap().push_back(Ok(bytes.to_vec()));
    }

    fn push_err(&self, msg: &str) {
        self.responses
            .lock()
            .unwrap()
            .push_back(Err(msg.to_string()));
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ListFetcher for FakeFetcher {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<Vec<u8>>> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let canned = self.responses.lock().unwrap().pop_front();
        let url = url.to_string();
        Box::pin(async move {
            match canned {
                Some(Ok(bytes)) => Ok(bytes),
                Some(Err(e)) => Err(zen_core::ZenError::new(ErrorKind::Fetch, e)),
                None => Err(zen_core::ZenError::new(
                    ErrorKind::Fetch,
                    format!("no canned response for {url}"),
                )),
            }
        })
    }
}

type Clock = Arc<Mutex<i64>>;

fn new_store(tag: &str, clock: &Clock) -> ListStore {
    let dir = zen_core::test_support::unique_dir(tag);
    let clock = clock.clone();
    ListStore::with_clock(
        dir,
        Arc::new(move || *clock.lock().unwrap()) as Arc<dyn Fn() -> i64 + Send + Sync>,
    )
}

const URL: &str = "https://lists.example.com/list.txt";
const LIST: &[u8] = b"! Title: test\n! Expires: 1 hours\n||ads.example.com^\n";

#[tokio::test]
async fn fresh_cache_is_served_without_network() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("filter-store-fresh", &clock);
    let fetcher = FakeFetcher::new();
    fetcher.push_ok(LIST);

    let first: ListSource = store.get(&fetcher, URL, false).await.unwrap();
    assert_eq!(fetcher.calls(), 1);
    assert!(!first.stale);
    assert_eq!(first.bytes, LIST);
    // 首次抓取（原本没有缓存副本）⇒ 这份内容对调用方是"新内容"。
    assert!(first.changed, "no previous cache copy ⇒ changed");

    let second = store.get(&fetcher, URL, false).await.unwrap();
    assert_eq!(fetcher.calls(), 1, "fresh cache must not hit the network");
    assert_eq!(second.bytes, LIST);
    assert!(!second.stale);
    assert!(!second.changed, "fresh cache hit ⇒ content unchanged");

    assert!(store.content_path(URL).exists());
    let meta = store.read_meta(URL).expect("meta json exists");
    assert_eq!(meta.ttl_secs, 3600, "! Expires: 1 hours");
    assert_eq!(meta.expires_at, 1_700_000_000 + 3600);
    assert_eq!(meta.size, LIST.len() as u64);
    assert_eq!(meta.url, URL);
}

#[tokio::test]
async fn expired_cache_refetches_and_returns_fresh_content() {
    let clock: Clock = Arc::new(Mutex::new(1000));
    let store = new_store("filter-store-expired", &clock);
    let fetcher = FakeFetcher::new();
    fetcher.push_ok(LIST);

    let first = store.get(&fetcher, URL, false).await.unwrap();
    assert!(!first.stale);

    // 写进缓存过期时刻 1000+3600；推进到过期之后。
    *clock.lock().unwrap() = 5000;
    let refreshed = b"! Expires: 1 hours\n||new.example.com^\n";
    fetcher.push_ok(refreshed);

    let second = store.get(&fetcher, URL, false).await.unwrap();
    assert_eq!(fetcher.calls(), 2);
    assert!(!second.stale);
    assert_eq!(second.bytes, refreshed);
    assert!(
        second.changed,
        "200 with different body must report changed (否则后台刷新会漏掉真实更新)"
    );
}

#[tokio::test]
async fn same_content_refetch_reports_unchanged() {
    let clock: Clock = Arc::new(Mutex::new(1000));
    let store = new_store("filter-store-same-body", &clock);
    let fetcher = FakeFetcher::new();
    fetcher.push_ok(LIST);

    let first = store.get(&fetcher, URL, false).await.unwrap();
    assert!(first.changed);

    // 缓存过期后重下，但正文与旧缓存逐字节相同 ⇒ changed=false（可跳过重建）。
    *clock.lock().unwrap() = 5000;
    fetcher.push_ok(LIST);
    let second = store.get(&fetcher, URL, false).await.unwrap();
    assert_eq!(fetcher.calls(), 2);
    assert!(!second.stale);
    assert!(
        !second.changed,
        "identical bytes must report unchanged (内存峰值修复依赖这个判据)"
    );
}

#[tokio::test]
async fn expired_cache_falls_back_to_stale_on_network_error() {
    let clock: Clock = Arc::new(Mutex::new(1000));
    let store = new_store("filter-store-stale", &clock);
    let fetcher = FakeFetcher::new();
    fetcher.push_ok(LIST);

    store.get(&fetcher, URL, false).await.unwrap();
    *clock.lock().unwrap() = 5000;
    fetcher.push_err("offline");

    let stale = store.get(&fetcher, URL, false).await.unwrap();
    assert_eq!(fetcher.calls(), 2, "expired entry must try the network once");
    assert!(stale.stale, "network failure must fall back to cached copy");
    assert_eq!(stale.bytes, LIST);
    assert!(
        !stale.changed,
        "fallback to cached copy must report unchanged (内容没变，不该重建)"
    );
}

#[tokio::test]
async fn force_refresh_ignores_fresh_cache() {
    let clock: Clock = Arc::new(Mutex::new(1000));
    let store = new_store("filter-store-force", &clock);
    let fetcher = FakeFetcher::new();
    fetcher.push_ok(LIST);

    store.get(&fetcher, URL, false).await.unwrap();
    assert_eq!(fetcher.calls(), 1);

    let updated = b"! Expires: 1 hours\n||forced.example.com^\n";
    fetcher.push_ok(updated);
    let forced = store.get(&fetcher, URL, true).await.unwrap();
    assert_eq!(fetcher.calls(), 2, "force must revalidate a fresh entry");
    assert!(!forced.stale);
    assert_eq!(forced.bytes, updated);

    // 强制刷新后的新 TTL 也要写回缓存。
    let meta = store.read_meta(URL).unwrap();
    assert_eq!(meta.expires_at, 1000 + 3600);
}

#[tokio::test]
async fn force_refresh_failure_falls_back_to_cache() {
    let clock: Clock = Arc::new(Mutex::new(1000));
    let store = new_store("filter-store-force-fail", &clock);
    let fetcher = FakeFetcher::new();
    fetcher.push_ok(LIST);
    store.get(&fetcher, URL, false).await.unwrap();

    fetcher.push_err("dns failure");
    let fallback = store.get(&fetcher, URL, true).await.unwrap();
    assert!(fallback.stale);
    assert_eq!(fallback.bytes, LIST);
}

#[tokio::test]
async fn empty_body_is_rejected_and_not_cached() {
    let clock: Clock = Arc::new(Mutex::new(1000));
    let store = new_store("filter-store-empty", &clock);
    let fetcher = FakeFetcher::new();
    fetcher.push_ok(b"");

    let err = store.get(&fetcher, URL, false).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Fetch);
    assert!(
        !store.meta_path(URL).exists(),
        "empty body must not be cached"
    );
}

#[tokio::test]
async fn oversized_body_is_rejected() {
    let clock: Clock = Arc::new(Mutex::new(1000));
    let dir = zen_core::test_support::unique_dir("filter-store-large");
    let clock_clone = clock.clone();
    let store = ListStore::with_limits(
        dir,
        Arc::new(move || *clock_clone.lock().unwrap()) as Arc<dyn Fn() -> i64 + Send + Sync>,
        16,
    );
    let fetcher = FakeFetcher::new();
    fetcher.push_ok(&[b'a'; 64]);

    let err = store.get(&fetcher, URL, false).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Fetch);
    assert!(err.context.contains("too large"), "err={err}");
}

#[tokio::test]
async fn html_body_is_rejected_as_captive_portal() {
    let clock: Clock = Arc::new(Mutex::new(1000));
    let store = new_store("filter-store-html", &clock);
    let fetcher = FakeFetcher::new();
    fetcher.push_ok(b"<!DOCTYPE html><html><body>hotel wifi login</body></html>");

    let err = store.get(&fetcher, URL, false).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Fetch);
    assert!(err.context.contains("HTML"), "err={err}");
}

#[tokio::test]
async fn html_detection_ignores_leading_whitespace_and_bom() {
    let clock: Clock = Arc::new(Mutex::new(1000));
    let store = new_store("filter-store-html-bom", &clock);
    let fetcher = FakeFetcher::new();
    let mut body = vec![0xEF, 0xBB, 0xBF];
    body.extend_from_slice(b"  \n  <html lang=\"en\">");
    fetcher.push_ok(&body);
    assert!(store.get(&fetcher, URL, false).await.is_err());
}

#[tokio::test]
async fn empty_url_is_invalid() {
    let clock: Clock = Arc::new(Mutex::new(1000));
    let store = new_store("filter-store-empty-url", &clock);
    let fetcher = FakeFetcher::new();
    let err = store.get(&fetcher, "", false).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Invalid);
}

#[test]
fn parse_expires_matches_go_table() {
    use std::time::Duration;
    let cases: &[(&str, Option<Duration>)] = &[
        ("! Expires: 4 days", Some(Duration::from_secs(4 * 86400))),
        ("! Expires: 4 day", Some(Duration::from_secs(4 * 86400))),
        ("! Expires: 12 hours", Some(Duration::from_secs(12 * 3600))),
        ("! Expires: 12 hour", Some(Duration::from_secs(12 * 3600))),
        ("! Expires: 5d", Some(Duration::from_secs(5 * 86400))),
        ("! Expires: 18h", Some(Duration::from_secs(18 * 3600))),
        ("! Expires: 0 days", Some(Duration::ZERO)),
    ];
    for (line, want) in cases {
        assert_eq!(parse_expires(line).unwrap(), want.unwrap(), "line={line:?}");
    }

    assert_eq!(parse_expires("no expires here"), Err(ExpiresError::NotExpires));
    assert_eq!(parse_expires("! Expires: 10 weeks"), Err(ExpiresError::InvalidUnit));
    // Go 实现里缺省单位实际会报错（`len(matches) >= 3` 恒真导致 default 分支），
    // 这里按 Go 注释意图修正为 days：
    assert_eq!(
        parse_expires("! Expires: 4").unwrap(),
        Duration::from_secs(4 * 86400)
    );
    // 单位后面还有无法识别的文本 → 仍然拒绝。
    assert_eq!(
        parse_expires("! Expires: 4 days extra"),
        Err(ExpiresError::InvalidUnit)
    );
    // Go 侧前置空格不匹配（regexp 以 `^!` 开头）。
    assert_eq!(
        parse_expires("   ! expires: 2 HOURS"),
        Err(ExpiresError::NotExpires)
    );
    // 大小写不敏感。
    assert_eq!(
        parse_expires("! EXPIRES: 2 HOURS").unwrap(),
        Duration::from_secs(2 * 3600)
    );
}

#[test]
fn parse_cache_ttl_scans_only_header_block() {
    assert_eq!(
        parse_cache_ttl(b"! Title: x\n! Expires: 12 hours\n||ads.com^\n"),
        12 * 3600
    );
    // 没有 Expires → 0（上层用默认 24h）。
    assert_eq!(parse_cache_ttl(b"! Title: x\n||ads.com^\n"), 0);
    // 头部块遇到第一条规则行就停，后面的 Expires 不算。
    assert_eq!(parse_cache_ttl(b"! Title: x\n||ads.com^\n! Expires: 4 days\n"), 0);
    // 非法单位 → 0（Go 按默认 TTL 处理）。
    assert_eq!(parse_cache_ttl(b"! Expires: 10 weeks\n"), 0);
    // 空行属于头部块，可以跨过。
    assert_eq!(parse_cache_ttl(b"! Title: x\n\n! Expires: 2 days\n"), 2 * 86400);
}

#[test]
fn cache_key_is_stable_sha256_hex() {
    let key = zen_filter::cache_key("https://example.com/list.txt");
    assert_eq!(key.len(), 64);
    assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(key, zen_filter::cache_key("https://example.com/list.txt"));
    assert_ne!(key, zen_filter::cache_key("https://example.com/other.txt"));
}

/// 回归（2026-12-13 用户令 m00641 ④ 事故）：清理只回收真正的孤儿。
///
/// 背景：`%LocalAppData%\Zen\filters` 是跨实例、跨应用共享的（用户实例、并行隔离实例、
/// Go 原版都写这里）。旧实现把「不在本进程配置里」一律当孤儿，一个使用不同配置的实例
/// 启动时会把用户仍在引用的 26 个缓存移入 `.stale`；启动段 CacheOnly 不再联网，于是
/// EasyList/EasyPrivacy 等表整个会话装不上。本用例锁定三条不变量：
/// ① 配置引用到的键（启用与停用都算）即使超龄也不回收；② 只有超过 90 天未刷新的
/// sha256 键才回收；③ Go 原版写的 32 位 md5 键一律不碰。全程不联网。
#[test]
fn purge_keeps_referenced_and_only_removes_old_orphans() {
    use std::fs;
    use std::time::{Duration, SystemTime};
    use zen_filter::list_store::{cache_key, purge_stale_cache, STALE_GC_MAX_AGE_SECS};

    let dir = zen_core::test_support::unique_dir("filter-store-purge");
    fs::create_dir_all(&dir).unwrap();

    let enabled = "https://lists.example.com/enabled.txt";
    let disabled = "https://lists.example.com/disabled.txt";
    let orphan = "https://lists.example.com/orphan.txt";
    let fresh_orphan = "https://lists.example.com/fresh-orphan.txt";

    let write_pair = |url: &str, body: &[u8]| {
        let k = cache_key(url);
        fs::write(dir.join(format!("{k}.json")), b"").unwrap();
        fs::write(dir.join(format!("{k}.cache.txt")), body).unwrap();
    };
    let age_pair = |url: &str, secs: u64| {
        let k = cache_key(url);
        let stamp = SystemTime::now() - Duration::from_secs(secs);
        for ext in [".json", ".cache.txt"] {
            let f = fs::OpenOptions::new()
                .write(true)
                .open(dir.join(format!("{k}{ext}")))
                .unwrap();
            f.set_modified(stamp).unwrap();
        }
    };

    write_pair(enabled, b"||enabled.example^\n");
    write_pair(disabled, b"||disabled.example^\n");
    write_pair(orphan, b"||orphan.example^\n");
    write_pair(fresh_orphan, b"||fresh.example^\n");
    // Go 原版共享目录里的 md5 键：本 crate 不写也读不了，不该由它回收。
    let md5_name = "0123456789abcdef0123456789abcdef.cache.txt";
    fs::write(dir.join(md5_name), b"||go.example^\n").unwrap();

    // 配置引用 + 超龄：年龄闸门与 keep 集合同时命中，keep 优先 → 必须保留。
    age_pair(enabled, 200 * 24 * 3600);
    age_pair(orphan, STALE_GC_MAX_AGE_SECS + 3600);
    age_pair(disabled, 3600);

    let keep = vec![enabled.to_string(), disabled.to_string()];
    let (moved, moved_bytes) = purge_stale_cache(&dir, &keep).unwrap();
    assert_eq!(moved, 2, "只应移出 1 个超龄孤儿的 meta 与正文两个文件");
    assert_eq!(moved_bytes, b"||orphan.example^\n".len() as u64);

    for url in [enabled, disabled, fresh_orphan] {
        let k = cache_key(url);
        assert!(
            dir.join(format!("{k}.json")).is_file(),
            "被配置引用/新鲜的缓存 meta 不得被清理: {url}"
        );
        assert!(
            dir.join(format!("{k}.cache.txt")).is_file(),
            "被配置引用/新鲜的缓存正文不得被清理: {url}"
        );
    }
    assert!(dir.join(md5_name).is_file(), "Go 原版 md5 键不得被本程序清理");

    let orphan_key = cache_key(orphan);
    assert!(!dir.join(format!("{orphan_key}.cache.txt")).exists());
    assert!(!dir.join(format!("{orphan_key}.json")).exists());

    let stale_roots: Vec<_> = fs::read_dir(dir.join(".stale"))
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(stale_roots.len(), 1, "移出文件应集中到一个 .stale/<unix> 目录");
    let stale_dir = stale_roots[0].path();
    assert!(stale_dir.join(format!("{orphan_key}.cache.txt")).is_file());
    assert!(stale_dir.join(format!("{orphan_key}.json")).is_file());
}

// ---------------------------------------------------------------------------
// 订阅核对（`ListStore::probe`，docs/SUB_SYNC.md）
//
// 用户令 m00001 的三条硬要求在这里变成断言：
// ① 默认 1 小时一次：间隔内 `Skipped`，**一个请求都不发**；
// ② 服务端没更新就跳过：304 / HEAD 判未变时**不读正文、不写正文**（正文 mtime 不变）；
// ③ 只有确认变化才落盘一次：正文变了才重写，且只重写一次。
// ---------------------------------------------------------------------------

/// probe 专用假 fetcher：分别记录「正文 GET / 条件 GET / HEAD」三种调用，
/// 并把收到的验证器回传给用例断言（证明 `If-None-Match` 的原料确实被交出去了）。
struct ProbeFetcher {
    fetch_calls: AtomicUsize,
    conditional_calls: AtomicUsize,
    head_calls: AtomicUsize,
    body: Mutex<Option<Vec<u8>>>,
    conditional: Mutex<Option<FetchResponse>>,
    conditional_err: Mutex<Option<String>>,
    head: Mutex<Option<RemoteMeta>>,
    head_err: Mutex<Option<String>>,
    seen_validators: Mutex<Option<CacheValidators>>,
}

impl ProbeFetcher {
    fn new(body: &[u8]) -> Self {
        Self {
            fetch_calls: AtomicUsize::new(0),
            conditional_calls: AtomicUsize::new(0),
            head_calls: AtomicUsize::new(0),
            body: Mutex::new(Some(body.to_vec())),
            conditional: Mutex::new(None),
            conditional_err: Mutex::new(None),
            head: Mutex::new(None),
            head_err: Mutex::new(None),
            seen_validators: Mutex::new(None),
        }
    }

    fn set_body(&self, body: &[u8]) {
        *self.body.lock().unwrap() = Some(body.to_vec());
    }

    fn set_conditional(&self, response: FetchResponse) {
        *self.conditional.lock().unwrap() = Some(response);
    }

    fn set_conditional_err(&self, message: &str) {
        *self.conditional_err.lock().unwrap() = Some(message.to_string());
    }

    fn set_head(&self, meta: RemoteMeta) {
        *self.head.lock().unwrap() = Some(meta);
    }

    fn set_head_err(&self, message: &str) {
        *self.head_err.lock().unwrap() = Some(message.to_string());
    }

    fn fetch_calls(&self) -> usize {
        self.fetch_calls.load(Ordering::SeqCst)
    }

    fn conditional_calls(&self) -> usize {
        self.conditional_calls.load(Ordering::SeqCst)
    }

    fn head_calls(&self) -> usize {
        self.head_calls.load(Ordering::SeqCst)
    }

    fn total_calls(&self) -> usize {
        self.fetch_calls() + self.conditional_calls() + self.head_calls()
    }
}

impl ListFetcher for ProbeFetcher {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<Vec<u8>>> + Send + 'a>> {
        self.fetch_calls.fetch_add(1, Ordering::SeqCst);
        let body = self.body.lock().unwrap().clone();
        let url = url.to_string();
        Box::pin(async move {
            body.ok_or_else(|| {
                zen_core::ZenError::new(ErrorKind::Fetch, format!("no body for {url}"))
            })
        })
    }

    fn fetch_conditional<'a>(
        &'a self,
        url: &'a str,
        validators: CacheValidators,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<FetchResponse>> + Send + 'a>> {
        self.conditional_calls.fetch_add(1, Ordering::SeqCst);
        *self.seen_validators.lock().unwrap() = Some(validators);
        let err = self.conditional_err.lock().unwrap().clone();
        let response = self.conditional.lock().unwrap().clone();
        let body = self.body.lock().unwrap().clone();
        let url = url.to_string();
        Box::pin(async move {
            if let Some(message) = err {
                return Err(zen_core::ZenError::new(ErrorKind::Fetch, message));
            }
            if let Some(response) = response {
                return Ok(response);
            }
            // 没脚本化条件响应时退化成无条件 200（与 trait 默认实现同语义），
            // 这样才能用同一个 fetcher 既铺缓存又测 probe。
            body.map(|bytes| FetchResponse {
                bytes,
                etag: None,
                last_modified: None,
                not_modified: false,
            })
            .ok_or_else(|| {
                zen_core::ZenError::new(ErrorKind::Fetch, format!("no conditional body for {url}"))
            })
        })
    }

    fn probe_meta<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<Option<RemoteMeta>>> + Send + 'a>> {
        self.head_calls.fetch_add(1, Ordering::SeqCst);
        let err = self.head_err.lock().unwrap().clone();
        let meta = self.head.lock().unwrap().clone();
        let url = url.to_string();
        Box::pin(async move {
            if let Some(message) = err {
                return Err(zen_core::ZenError::new(ErrorKind::Fetch, message));
            }
            // None＝服务端不支持 HEAD（调用方必须退化全量 GET）。
            Ok(meta)
        })
    }
}

/// 把缓存 meta 的 `etag` 从 null 改成给定值，用来模拟"上次 200 带了验证器"。
///
/// 只动测试自己的临时副本；生产侧 etag 由 `fetch_conditional` 的 200 响应写入。
fn seed_meta_etag(store: &ListStore, url: &str, etag: &str) {
    let path = store.meta_path(url);
    let text = fs::read_to_string(&path).expect("meta json exists");
    let patched = text.replace("\"etag\": null", &format!("\"etag\": \"{etag}\""));
    assert_ne!(text, patched, "meta 里必须有 etag 字段可替换：{text}");
    fs::write(&path, patched).unwrap();
}

fn content_mtime(store: &ListStore, url: &str) -> std::time::SystemTime {
    fs::metadata(store.content_path(url))
        .expect("content file exists")
        .modified()
        .expect("mtime")
}

/// ① 默认间隔内一个请求都不发（用户令 m00001 ③的前半句）。
#[tokio::test]
async fn probe_skips_when_inside_interval() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("filter-probe-skip", &clock);
    let fetcher = ProbeFetcher::new(LIST);
    store.get(&fetcher, URL, false).await.unwrap();
    assert_eq!(fetcher.conditional_calls(), 1);

    let outcome = store.probe(&fetcher, URL, 3600).await.unwrap();
    assert_eq!(outcome, ProbeOutcome::Skipped);
    assert_eq!(fetcher.total_calls(), 1, "间隔内核对不得发出任何请求");
}

/// ② 304：只刷新 meta，正文一个字节都不动（用户令 m00001 ②）。
#[tokio::test]
async fn probe_304_refreshes_meta_without_touching_body() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("filter-probe-304", &clock);
    let fetcher = ProbeFetcher::new(LIST);
    store.get(&fetcher, URL, false).await.unwrap();
    seed_meta_etag(&store, URL, "v1");

    let meta_before = store.read_meta(URL).expect("meta");
    let mtime_before = content_mtime(&store, URL);
    std::thread::sleep(std::time::Duration::from_millis(30));
    *clock.lock().unwrap() += 120;
    fetcher.set_conditional(FetchResponse {
        bytes: Vec::new(),
        etag: Some("v1".to_string()),
        last_modified: None,
        not_modified: true,
    });

    let outcome = store.probe(&fetcher, URL, 0).await.unwrap();
    assert_eq!(outcome, ProbeOutcome::Unchanged);
    assert_eq!(fetcher.conditional_calls(), 2);
    assert_eq!(fetcher.fetch_calls(), 0, "304 不得补发正文 GET");
    assert_eq!(fetcher.head_calls(), 0, "有验证器时不该再发 HEAD");
    let seen = fetcher
        .seen_validators
        .lock()
        .unwrap()
        .clone()
        .expect("条件请求必须带上缓存验证器");
    assert_eq!(seen.etag.as_deref(), Some("v1"), "ETag 必须交给实现方做 If-None-Match");
    assert_eq!(content_mtime(&store, URL), mtime_before, "304 不得重写正文文件");
    assert_eq!(fs::read(store.content_path(URL)).unwrap(), LIST);
    let meta_after = store.read_meta(URL).expect("meta");
    assert!(
        meta_after.last_checked_at.unwrap() > meta_before.last_checked_at.unwrap(),
        "核对时间必须推进，否则下一轮会被 1 小时间隔永远跳过"
    );
}

/// ② HEAD 判定未变：正文长度一致且在哈希窗口内 ⇒ 不读正文、不写正文。
#[tokio::test]
async fn probe_head_same_length_within_hash_window_is_unchanged() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("filter-probe-head-same", &clock);
    let fetcher = ProbeFetcher::new(LIST);
    store.get(&fetcher, URL, false).await.unwrap();
    assert_eq!(fetcher.conditional_calls(), 1);

    let mtime_before = content_mtime(&store, URL);
    std::thread::sleep(std::time::Duration::from_millis(30));
    *clock.lock().unwrap() += 120;
    fetcher.set_head(RemoteMeta {
        etag: None,
        last_modified: None,
        content_length: Some(LIST.len() as u64),
    });

    let outcome = store.probe(&fetcher, URL, 0).await.unwrap();
    assert_eq!(outcome, ProbeOutcome::Unchanged);
    assert_eq!(fetcher.head_calls(), 1);
    assert_eq!(fetcher.fetch_calls(), 0, "长度未变时不得为了核对整份下载");
    assert_eq!(content_mtime(&store, URL), mtime_before);
}

/// ② 但"同长度不同字节"最多只能骗过哈希窗口（6 小时）：
/// 超窗后必须退回全量 GET 重新算哈希，不能永远相信 Content-Length。
#[tokio::test]
async fn probe_head_same_length_after_hash_window_rehashes() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("filter-probe-head-window", &clock);
    let fetcher = ProbeFetcher::new(LIST);
    store.get(&fetcher, URL, false).await.unwrap();

    *clock.lock().unwrap() += FULL_HASH_RECHECK_SECS + 60;
    fetcher.set_head(RemoteMeta {
        etag: None,
        last_modified: None,
        content_length: Some(LIST.len() as u64),
    });

    let outcome = store.probe(&fetcher, URL, 0).await.unwrap();
    assert_eq!(outcome, ProbeOutcome::Unchanged);
    assert_eq!(fetcher.head_calls(), 1);
    assert_eq!(
        fetcher.conditional_calls(),
        2,
        "超过哈希窗口必须重新下载正文算哈希（同内容⇒仍然 Unchanged）"
    );
}

/// ③ 正文确实变了：落盘一次并报 Updated（用户令 m00001 ②/③）。
#[tokio::test]
async fn probe_changed_body_updates_content_once() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("filter-probe-changed", &clock);
    let fetcher = ProbeFetcher::new(LIST);
    store.get(&fetcher, URL, false).await.unwrap();

    let mtime_before = content_mtime(&store, URL);
    std::thread::sleep(std::time::Duration::from_millis(30));
    *clock.lock().unwrap() += 120;
    let changed = b"! Title: test\n! Expires: 1 hours\n||changed.example.com^\n";
    fetcher.set_head(RemoteMeta {
        etag: None,
        last_modified: None,
        content_length: Some(changed.len() as u64),
    });
    fetcher.set_body(changed);

    let outcome = store.probe(&fetcher, URL, 0).await.unwrap();
    assert_eq!(outcome, ProbeOutcome::Updated);
    assert_eq!(fetcher.conditional_calls(), 2);
    assert_eq!(fs::read(store.content_path(URL)).unwrap(), changed);
    assert!(content_mtime(&store, URL) > mtime_before, "变化时必须重写正文一次");
    let meta = store.read_meta(URL).expect("meta");
    assert_eq!(meta.size, changed.len() as u64);
    assert!(meta.sha256.is_some(), "落盘后必须记录内容哈希");
}

/// ③ 失败不污染缓存：核对失败要向上抛（调用方记退避），缓存与核对时间保持原样。
#[tokio::test]
async fn probe_failure_keeps_cache_and_propagates() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("filter-probe-fail", &clock);
    let fetcher = ProbeFetcher::new(LIST);
    store.get(&fetcher, URL, false).await.unwrap();
    seed_meta_etag(&store, URL, "v1");
    let meta_before = store.read_meta(URL).expect("meta");

    *clock.lock().unwrap() += 120;
    fetcher.set_conditional_err("connection reset");
    let err = store.probe(&fetcher, URL, 0).await.expect_err("必须报错");
    assert!(err.to_string().contains("connection reset"), "{err}");
    let meta_after = store.read_meta(URL).unwrap();
    assert_eq!(
        meta_after.last_checked_at, meta_before.last_checked_at,
        "失败不得推进核对时间（否则退避失效）"
    );
    assert_eq!(meta_after.sha256, meta_before.sha256);
    assert_eq!(fs::read(store.content_path(URL)).unwrap(), LIST);
}

/// 空 URL 是调用方 bug：直接 Invalid，不发任何请求。
#[tokio::test]
async fn probe_rejects_empty_url_without_network() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("filter-probe-empty", &clock);
    let fetcher = ProbeFetcher::new(LIST);
    let err = store.probe(&fetcher, "", 0).await.expect_err("空 URL 必须报错");
    assert_eq!(err.kind(), ErrorKind::Invalid);
    assert_eq!(fetcher.total_calls(), 0);
}

/// ③b 正文损坏（长度与元数据不符）时：不得再把验证器交出去——否则服务端回 304，
/// 只会刷新元数据，损坏正文永远修不好（2026-12-15 S4 复验 R1）。
#[tokio::test]
async fn probe_repairs_corrupt_body_without_sending_validators() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("filter-probe-corrupt", &clock);
    let fetcher = ProbeFetcher::new(LIST);
    store.get(&fetcher, URL, false).await.unwrap();
    seed_meta_etag(&store, URL, "v1");
    // 模拟磁盘上的正文被截断（磁盘损坏/外部改写）。
    fs::write(store.content_path(URL), b"broken").unwrap();

    *clock.lock().unwrap() += 120;
    fetcher.set_conditional(FetchResponse {
        bytes: LIST.to_vec(),
        etag: Some("v2".to_string()),
        last_modified: None,
        not_modified: false,
    });

    let outcome = store.probe(&fetcher, URL, 0).await.unwrap();
    assert_eq!(outcome, ProbeOutcome::Updated, "损坏缓存必须被重新下载");
    assert_eq!(fs::read(store.content_path(URL)).unwrap(), LIST);
    let seen = fetcher
        .seen_validators
        .lock()
        .unwrap()
        .clone()
        .expect("must issue one conditional request");
    assert!(
        seen.is_empty(),
        "正文不可信时不得携带验证器（否则可能被 304 糊过去）：{seen:?}"
    );
}
