//! 运行期统计与请求日志环形缓冲（GUI 状态页用）。
//!
//! Go 侧这些数据通过 Wails 事件推给前端（`internal/app/frontend_events_*.go`）；
//! 单进程 GUI 直接读共享内存即可，省掉事件序列化。

use crate::types::{FilterAction, RequestLogEntry};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

const LOG_CAPACITY: usize = 500;

/// 全局运行统计。
pub struct Stats {
    pub requests_total: AtomicU64,
    pub blocked: AtomicU64,
    pub modified: AtomicU64,
    pub redirected: AtomicU64,
    pub errors: AtomicU64,
    /// 规则表装载耗时（毫秒）。
    pub rules_load_ms: AtomicU64,
    /// 已装载规则条数。
    pub rule_count: AtomicU64,
    /// 过滤器列表条数（已启用）。
    pub filter_list_count: AtomicU64,
    running: AtomicBool,
    log: Mutex<VecDeque<RequestLogEntry>>,
    started_at: Mutex<Option<Instant>>,
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

impl Stats {
    pub fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            modified: AtomicU64::new(0),
            redirected: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            rules_load_ms: AtomicU64::new(0),
            rule_count: AtomicU64::new(0),
            filter_list_count: AtomicU64::new(0),
            running: AtomicBool::new(false),
            log: Mutex::new(VecDeque::with_capacity(LOG_CAPACITY)),
            started_at: Mutex::new(None),
        }
    }

    pub fn set_running(&self, running: bool) {
        self.running.store(running, Ordering::SeqCst);
        let mut started = self.started_at.lock();
        if running {
            if started.is_none() {
                *started = Some(Instant::now());
            }
        } else {
            *started = None;
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// 运行时长（秒）。
    pub fn uptime_secs(&self) -> u64 {
        self.started_at
            .lock()
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0)
    }

    /// 记一条过滤动作（同时进计数器与请求日志）。
    pub fn record(&self, entry: RequestLogEntry) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        match entry.action {
            FilterAction::Block => {
                self.blocked.fetch_add(1, Ordering::Relaxed);
            }
            FilterAction::Modify => {
                self.modified.fetch_add(1, Ordering::Relaxed);
            }
            FilterAction::Redirect => {
                self.redirected.fetch_add(1, Ordering::Relaxed);
            }
        }
        if !entry.url.is_empty() {
            let mut log = self.log.lock();
            if log.len() == LOG_CAPACITY {
                log.pop_front();
            }
            log.push_back(entry);
        }
    }

    /// 只记一条普通请求（未命中任何规则）。
    pub fn record_request(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn recent(&self, n: usize) -> Vec<RequestLogEntry> {
        let log = self.log.lock();
        let skip = log.len().saturating_sub(n);
        log.iter().skip(skip).cloned().collect()
    }

    pub fn clear_log(&self) {
        self.log.lock().clear();
    }

    /// 快照（GUI 每帧读取）。
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            blocked: self.blocked.load(Ordering::Relaxed),
            modified: self.modified.load(Ordering::Relaxed),
            redirected: self.redirected.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            rules_load_ms: self.rules_load_ms.load(Ordering::Relaxed),
            rule_count: self.rule_count.load(Ordering::Relaxed),
            filter_list_count: self.filter_list_count.load(Ordering::Relaxed),
            running: self.running.load(Ordering::SeqCst),
            uptime_secs: self.uptime_secs(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StatsSnapshot {
    pub requests_total: u64,
    pub blocked: u64,
    pub modified: u64,
    pub redirected: u64,
    pub errors: u64,
    pub rules_load_ms: u64,
    pub rule_count: u64,
    pub filter_list_count: u64,
    pub running: bool,
    pub uptime_secs: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(action: FilterAction) -> RequestLogEntry {
        RequestLogEntry {
            action,
            method: "GET".into(),
            url: "https://example.test/a".into(),
            referer: String::new(),
            rules: vec!["||example.test^".into()],
            client_name: "unknown".into(),
            client_pid: None,
            client_path: None,
            rule_sources: Vec::new(),
            timestamp_ms: 0,
        }
    }

    #[test]
    fn counters_and_log_ring() {
        let s = Stats::new();
        s.set_running(true);
        assert!(s.is_running());
        for _ in 0..3 {
            s.record(entry(FilterAction::Block));
        }
        s.record(entry(FilterAction::Modify));
        s.record(entry(FilterAction::Redirect));
        let snap = s.snapshot();
        assert_eq!(snap.blocked, 3);
        assert_eq!(snap.modified, 1);
        assert_eq!(snap.redirected, 1);
        assert_eq!(snap.requests_total, 5);
        assert_eq!(s.recent(10).len(), 5);
        s.clear_log();
        assert_eq!(s.recent(10).len(), 0);
        // 计数器不清零
        assert_eq!(s.snapshot().blocked, 3);
    }

    #[test]
    fn log_ring_caps() {
        let s = Stats::new();
        for _ in 0..(LOG_CAPACITY + 5) {
            s.record(entry(FilterAction::Block));
        }
        assert_eq!(s.recent(usize::MAX).len(), LOG_CAPACITY);
    }
}
