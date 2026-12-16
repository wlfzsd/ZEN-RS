//! 客户端进程信息缓存：请求详情面板显示「进程名 / PID / 可执行路径」。
//!
//! 对应 Go 侧 `zen-desktop/internal/process/net_windows.go:12-40`（按连接反查 PID）＋
//! `pid_windows.go:82-103`（PID → 路径）。底层 syscall 复用 [`crate::approute`] 的
//! `GetExtendedTcpTable` / `OpenProcess` + `QueryFullProcessImageNameW` 实现，本模块只做
//! **按 pid 的 TTL 缓存**：
//! - 浏览器/命令行工具一次访问会开多条连接，同一进程不必每条连接都查表；
//! - 进程退出后 PID 可能被复用，所以缓存 60 秒后强制重查（不做永久缓存）。
//!
//! 失败口径（GUI 详情面板依赖它，禁止空白）：PID 拿到但路径拿不到时
//! `name = UNKNOWN_PROCESS_NAME`、`path = ""`、`pid` 仍填；连 PID 都拿不到时由调用方
//! 走 [`ClientInfo::unknown`]（GUI 显示同一句固定文案）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zen_core::types::ClientInfo;

/// 缓存条目存活时间：60 秒后重新查询（进程可能已退出、PID 可能被复用）。
pub const CLIENT_CACHE_TTL: Duration = Duration::from_secs(60);
/// 缓存条目上限：防止长时间运行后无界增长（一个进程一条，512 覆盖常见浏览器进程树）。
pub const CLIENT_CACHE_MAX: usize = 512;
/// 反查不到路径时的固定文案（GUI 详情面板复用同一句，不许空白）。
pub const UNKNOWN_PROCESS_NAME: &str = "未知（可能是系统进程）";

/// PID → (进程名, 完整路径)。默认实现是系统查询；测试可替换以便断言缓存行为。
type Resolver = fn(u32) -> Option<(String, String)>;

fn default_resolver(pid: u32) -> Option<(String, String)> {
    crate::approute::process_image(pid)
}

struct CacheEntry {
    info: ClientInfo,
    /// 写入时刻（TTL 判据）。
    stored_at: Instant,
    /// 最近一次命中时刻（超上限时淘汰最久未使用的条目）。
    last_used: Instant,
}

/// pid → [`ClientInfo`] 的 TTL 缓存（线程安全，代理进程内共享一份）。
pub struct ClientCache {
    entries: Mutex<HashMap<u32, CacheEntry>>,
    ttl: Duration,
    max: usize,
    resolver: Resolver,
}

impl Default for ClientCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientCache {
    pub fn new() -> Self {
        Self::with_limits(CLIENT_CACHE_TTL, CLIENT_CACHE_MAX)
    }

    /// 可配置 TTL/上限（单元测试用短 TTL 验证过期；生产用 [`CLIENT_CACHE_TTL`]）。
    pub fn with_limits(ttl: Duration, max: usize) -> Self {
        Self::with_resolver(ttl, max, default_resolver)
    }

    fn with_resolver(ttl: Duration, max: usize, resolver: Resolver) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ttl,
            // 防御: 上限为 0 会让缓存永远不生效且每次插入都白淘汰一条；
            //   依据: 本模块唯一构造入口是 new()/with_limits()，0 只可能来自测试笔误，
            //   移除: 上限改为配置项且启动时校验 >0 后。
            max: max.max(1),
            resolver,
        }
    }

    /// 当前缓存条目数（测试/诊断用）。
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u32, CacheEntry>> {
        // 防御: 本模块不 panic 时不会中毒；中毒也只说明某线程在持锁期间崩了，
        //   恢复内表继续用比让整个代理拒绝服务安全（缓存本身可重建）。
        //   依据: 同项目 log.rs/stats.rs 对 Mutex 的一致处理方式，
        //   移除: 改用 parking_lot::Mutex（不产生中毒）后。
        self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 缓存命中（TTL 内）。过期条目直接删除并返回 `None`。
    pub fn get(&self, pid: u32) -> Option<ClientInfo> {
        let mut map = self.lock();
        let now = Instant::now();
        match map.get_mut(&pid) {
            Some(entry) if now.duration_since(entry.stored_at) < self.ttl => {
                entry.last_used = now;
                Some(entry.info.clone())
            }
            Some(_) => {
                map.remove(&pid);
                None
            }
            None => None,
        }
    }

    /// 写入一条 pid 结果；超上限时淘汰最久未使用的条目。
    pub fn insert(&self, pid: u32, info: ClientInfo) {
        let mut map = self.lock();
        let now = Instant::now();
        if !map.contains_key(&pid) && map.len() >= self.max {
            if let Some(victim) = map
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(pid, _)| *pid)
            {
                map.remove(&victim);
            }
        }
        map.insert(
            pid,
            CacheEntry {
                info,
                stored_at: now,
                last_used: now,
            },
        );
    }

    /// 一条入站连接 → 对端进程信息。
    ///
    /// `listen_port` 是本代理的监听端口；`peer` 是 accept 得到的对端地址（客户端临时端口）。
    /// 返回 `None`＝连 PID 都拿不到（调用方按 [`ClientInfo::unknown`] 处理）。
    pub fn resolve_connection(&self, listen_port: u16, peer: SocketAddr) -> Option<ClientInfo> {
        let pid = crate::approute::peer_pid(listen_port, peer)?;
        Some(self.resolve_pid(pid))
    }

    /// PID → 进程信息：TTL 内命中缓存则不查表；未命中才走系统查询并写缓存。
    ///
    /// 路径查不到时 `name = UNKNOWN_PROCESS_NAME`、`path = ""`，`pid` 仍填。
    pub fn resolve_pid(&self, pid: u32) -> ClientInfo {
        if let Some(hit) = self.get(pid) {
            return hit;
        }
        let info = match (self.resolver)(pid) {
            Some((name, path)) => ClientInfo { pid, name, path },
            None => ClientInfo {
                pid,
                name: UNKNOWN_PROCESS_NAME.to_string(),
                path: String::new(),
            },
        };
        self.insert(pid, info.clone());
        info
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// `ok_resolver` 的调用次数（只有两个测试用它，且都用 [`COUNT_LOCK`] 串行）。
    static RESOLVER_CALLS: AtomicUsize = AtomicUsize::new(0);
    /// `none_resolver` 的调用次数（只有 `path_lookup_failure_*` 用它）。
    static NONE_CALLS: AtomicUsize = AtomicUsize::new(0);
    /// 计数类断言必须串行：cargo test 默认并行跑测试，共享计数会被别的测试线程插一脚。
    static COUNT_LOCK: Mutex<()> = Mutex::new(());

    fn ok_resolver(pid: u32) -> Option<(String, String)> {
        RESOLVER_CALLS.fetch_add(1, Ordering::SeqCst);
        Some((format!("proc{pid}.exe"), format!("C:\\fake\\proc{pid}.exe")))
    }

    fn none_resolver(pid: u32) -> Option<(String, String)> {
        NONE_CALLS.fetch_add(1, Ordering::SeqCst);
        let _ = pid;
        None
    }

    #[test]
    fn hit_within_ttl_avoids_second_lookup() {
        let _guard = COUNT_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        RESOLVER_CALLS.store(0, Ordering::SeqCst);
        let cache = ClientCache::with_resolver(Duration::from_secs(60), 8, ok_resolver);
        let first = cache.resolve_pid(4242);
        assert_eq!(first.name, "proc4242.exe");
        assert_eq!(cache.resolve_pid(4242).path, "C:\\fake\\proc4242.exe");
        assert_eq!(RESOLVER_CALLS.load(Ordering::SeqCst), 1, "TTL 内第二次必须是缓存命中");
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn entry_expires_after_ttl() {
        let _guard = COUNT_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        RESOLVER_CALLS.store(0, Ordering::SeqCst);
        let cache = ClientCache::with_resolver(Duration::from_millis(20), 8, ok_resolver);
        assert!(cache.get(77).is_none(), "未写入时无命中");
        assert_eq!(cache.resolve_pid(77).pid, 77);
        assert!(cache.get(77).is_some());
        std::thread::sleep(Duration::from_millis(30));
        assert!(cache.get(77).is_none(), "过了 TTL 必须视为过期");
        assert_eq!(cache.len(), 0, "过期条目在查询时被删除");
        assert_eq!(cache.resolve_pid(77).pid, 77);
        assert_eq!(RESOLVER_CALLS.load(Ordering::SeqCst), 2, "过期后必须重查");
    }

    #[test]
    fn capacity_evicts_least_recently_used() {
        let cache = ClientCache::with_resolver(Duration::from_secs(60), 3, ok_resolver);
        for pid in 1..=3 {
            assert!(cache.get(pid).is_none());
            cache.insert(
                pid,
                ClientInfo {
                    pid,
                    name: format!("p{pid}.exe"),
                    path: String::new(),
                },
            );
        }
        // 让 1 成为最近使用过的一条，则最久未使用的是 2。
        assert!(cache.get(1).is_some());
        cache.insert(
            4,
            ClientInfo {
                pid: 4,
                name: "p4.exe".into(),
                path: String::new(),
            },
        );
        assert_eq!(cache.len(), 3, "上限 3 不得被突破");
        assert!(cache.get(2).is_none(), "最久未使用的条目被淘汰");
        assert!(cache.get(1).is_some(), "刚命中过的条目不淘汰");
        assert!(cache.get(4).is_some());
    }

    #[test]
    fn path_lookup_failure_keeps_pid_and_fixed_text() {
        let cache = ClientCache::with_resolver(Duration::from_secs(60), 8, none_resolver);
        let info = cache.resolve_pid(31337);
        assert_eq!(info.pid, 31337, "路径失败时 pid 仍填");
        assert_eq!(info.name, UNKNOWN_PROCESS_NAME);
        assert!(info.path.is_empty());
        // 注意：`ClientInfo::is_known()` 的判据只是 `pid != 0 && name != "unknown"`
        // （`zen-core/src/types.rs:104-107`），所以"pid 已拿到、名字用固定文案"在它眼里
        // 仍是 known——本模块的失败口径由 name/path 两个字段表达，不靠 is_known 区分。
        assert_eq!(NONE_CALLS.load(Ordering::SeqCst), 1, "失败结果只查一次");
        // 失败结果同样进缓存（避免对同一受保护进程反复 OpenProcess 失败）。
        assert!(cache.get(31337).is_some());
        assert_eq!(NONE_CALLS.load(Ordering::SeqCst), 1, "缓存命中不得重查");
    }

    #[test]
    fn unknown_client_has_pid_zero_and_blank_path() {
        let info = ClientInfo::unknown();
        assert_eq!(info.pid, 0);
        assert_eq!(info.name, "unknown");
        assert!(info.path.is_empty());
    }

    /// 真机反查：在本进程自己的监听端口上连接自己，`peer_pid` 必须返回本进程 PID。
    ///
    /// 不依赖产品代码里的代理：测试自己建 listener/连接，语义与代理 accept 后反查完全一致
    /// （listen_port=服务端口、peer=客户端临时端口）。两端同进程，因此无论匹配到哪一侧的
    /// TCP 表行，PID 都必须是 `std::process::id()`——这也让断言对"精确四元组 vs 只按本地端口"
    /// 两种匹配口径同时成立。
    #[cfg(windows)]
    #[test]
    fn peer_pid_resolves_current_process_on_own_listener() {
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind 本地端口");
        let listen_port = listener.local_addr().expect("local_addr").port();
        let worker = std::thread::spawn(move || {
            let (stream, peer) = listener.accept().expect("accept");
            let pid = crate::approute::peer_pid(listen_port, peer);
            drop(stream);
            pid
        });
        let client = TcpStream::connect(("127.0.0.1", listen_port)).expect("connect");
        let pid = worker.join().expect("join");
        drop(client);
        assert_eq!(pid, Some(std::process::id()), "端口→pid 反查必须命中本进程");
    }

    /// 非回环地址不做本机进程识别（与 `approute::peer_process` 同一平台边界）。
    #[test]
    fn peer_pid_rejects_non_loopback_peer() {
        let peer: SocketAddr = "192.0.2.10:5555".parse().expect("addr");
        assert_eq!(crate::approute::peer_pid(18080, peer), None);
    }
}
