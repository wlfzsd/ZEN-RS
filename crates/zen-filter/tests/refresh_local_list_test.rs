//! BUG-25b 回归：本地/回环过滤列表必须绕过缓存 TTL，强制拉取并检测内容变化。
//!
//! 背景（docs/BIGCFG_E2E.md §10.2）：旧实现 `list_sources_changed` 固定传入
//! `force_refresh=false`，缓存未过期（默认 TTL 24h，`list_store.rs` DEFAULT_TTL_SECS）
//! 时直接返回磁盘副本、`changed=false` ⇒ 用户手改本地列表/回环服务后，刷新仍判"未变化"、
//! 规则不重建（用户视角＝"改了规则不生效"）。
//!
//! 期望语义：
//! - 本地/回环/非 http(s) 来源：每次预检都真实抓取，正文变化即 `Ok(true)`；
//! - 远程 http(s) 来源：缓存有效期内不重下（`Ok(false)` 且不调用 fetcher），保持原行为。

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use zen_core::ErrorKind;
use zen_filter::{list_sources_changed, ListFetcher, ListStore};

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
    // 与 list_store_test.rs 同一落点约定：本机 %LOCALAPPDATA%\Temp 被拒，用项目测试目录
    let dir = zen_core::test_support::unique_dir(tag);
    let clock = clock.clone();
    ListStore::with_clock(
        dir,
        Arc::new(move || *clock.lock().unwrap()) as Arc<dyn Fn() -> i64 + Send + Sync>,
    )
}

const V1: &[u8] = b"! Title: repro\n||repro-local-v1.test^\n||repro-ad-v1.test^\n";
const V2: &[u8] = b"! Title: repro\n||repro-local-v1.test^\n||repro-ad-v1.test^\n||repro-refresh2.test^\n";

#[tokio::test]
async fn loopback_list_is_force_refetched_and_change_detected() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("refresh-loopback", &clock);
    let fetcher = FakeFetcher::new();
    const URL: &str = "http://127.0.0.1:9/l.txt";
    fetcher.push_ok(V1);
    let first = store.get(&fetcher, URL, false).await.unwrap();
    assert!(first.changed, "首次入库应视为新内容");
    assert_eq!(fetcher.calls(), 1);
    assert!(!first.bytes.is_empty());

    // 缓存此刻必然"新鲜"（无 ! Expires ⇒ 默认 TTL 24h）；旧实现会直接命中缓存返回 changed=false
    fetcher.push_ok(V2);
    let changed = list_sources_changed(&store, &fetcher, URL).await.unwrap();
    assert!(changed, "本地列表正文变化必须被检测到（BUG-25b）");
    assert_eq!(fetcher.calls(), 2, "本地列表预检必须真实抓取一次");
}

#[tokio::test]
async fn localhost_list_is_force_refetched() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("refresh-localhost", &clock);
    let fetcher = FakeFetcher::new();
    const URL: &str = "http://LOCALHOST:9/l.txt";
    fetcher.push_ok(V1);
    store.get(&fetcher, URL, false).await.unwrap();
    fetcher.push_ok(V2);
    let changed = list_sources_changed(&store, &fetcher, URL).await.unwrap();
    assert!(changed, "localhost 列表也要强制比对（大小写不敏感）");
}

#[tokio::test]
async fn remote_list_still_reuses_fresh_cache() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("refresh-remote", &clock);
    let fetcher = FakeFetcher::new();
    const URL: &str = "https://lists.example.com/list.txt";
    fetcher.push_ok(V1);
    store.get(&fetcher, URL, false).await.unwrap();
    assert_eq!(fetcher.calls(), 1);

    // 远程列表：缓存新鲜时预检不得发请求（保持 TTL 语义，不把 12 张列表每次全量重下）
    let changed = list_sources_changed(&store, &fetcher, URL).await.unwrap();
    assert!(!changed, "远程列表在缓存有效期内应按未变化处理");
    assert_eq!(fetcher.calls(), 1, "远程列表在 TTL 内不重下载");

    // 换一份新内容也不得被读到——证明它确实没发请求（若未来改成条件请求重校验，这条要同步收紧）
    fetcher.push_ok(V2);
    let changed = list_sources_changed(&store, &fetcher, URL).await.unwrap();
    assert!(!changed);
    assert_eq!(fetcher.calls(), 1);
}

#[tokio::test]
async fn non_http_scheme_is_force_refetched() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("refresh-file-scheme", &clock);
    let fetcher = FakeFetcher::new();
    const URL: &str = "file:///E:/tmp/l.txt";
    fetcher.push_ok(V1);
    store.get(&fetcher, URL, false).await.unwrap();
    fetcher.push_ok(V2);
    let changed = list_sources_changed(&store, &fetcher, URL).await.unwrap();
    assert!(changed, "非 http(s) 来源按本地处理，必须强制拉取比对");
}

/// 不变量：本地列表**内容没变**时，预检仍必须返回“未变化”，否则每次刷新都会白重建一次
/// （94.7s 重建 + 新旧两套引擎并存的内存峰值，见 docs/BIGCFG_E2E.md §9.5）。
#[tokio::test]
async fn loopback_list_unchanged_still_skips_rebuild() {
    let clock: Clock = Arc::new(Mutex::new(1_700_000_000));
    let store = new_store("refresh-loopback-unchanged", &clock);
    let fetcher = FakeFetcher::new();
    const URL: &str = "http://127.0.0.1:9/l.txt";
    fetcher.push_ok(V1);
    store.get(&fetcher, URL, false).await.unwrap();

    // 拉到同一份内容：强制抓取发生（calls 增加），但 changed 必须为 false
    fetcher.push_ok(V1);
    let changed = list_sources_changed(&store, &fetcher, URL).await.unwrap();
    assert!(!changed, "内容未变时不得触发重建（否则破坏 772MB 未变化档）");
    assert_eq!(fetcher.calls(), 2, "本地列表仍要真实抓一次才能判定未变");
}
