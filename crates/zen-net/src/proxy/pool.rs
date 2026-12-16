//! 出站连接池（2026-12-11，owner: `sa-net-pool`）。
//!
//! 目标：把「每请求新建 TCP+TLS(+h2) 连接」改成「按
//! (上游身份, scheme, host, port, ALPN, 客户端指纹规格) 复用连接」。
//! 改前基线：Chrome 打开 jd 首页 223 个请求 → 228 次出站建连；同 host 20 连 ttfb
//! 稳定在 45–58ms、无任何复用收益（见 `docs/EGRESS_POOL.md` 基线表）。
//!
//! 设计（稳定性优先）：
//! - **h1**：池里只存空闲的 [`hyper::client::conn::http1::SendRequest`]。响应体由
//!   [`PooledH1Body`] 包住，只有**完整读完**（`poll_frame` 返回 `None`）才把 sender 还池；
//!   错误 / 提前 Drop / 101 升级 / 响应头 `Connection: close` / HTTP/1.0 一律丢弃连接。
//! - **h2**：一条连接可并发多流，池里存 `h2::client::SendRequest<Bytes>` 句柄（Clone 廉价），
//!   每个请求克隆一个句柄发送；连接驱动任务在 `h2_egress::connect` 里独立跑；错误即淘汰。
//! - **复用尝试只对空体请求开放**（`Incoming::is_end_stream()`）：失败可安全回退到新建
//!   连接；带体请求（POST 等）不复用，避免不可重放。
//! - 空闲淘汰 / 单键上限 / 总量上限全部来自环境变量：缺省才用默认值、解析失败回默认、
//!   **不做 max/min 夹紧**（规则30）；首个使用请求时打印一次「生效值＋来源」。
//!
//! 参数默认值对齐 Go 原版 `internal/proxy/proxy.go`（commit 152761e
//! "retune outbound timeouts and connection pooling (#779)"）：
//! `maxIdleConns=512`（proxy.go:30）、`maxIdleConnsPerHost=16`（proxy.go:31）、
//! `idleConnTimeout=90s`（proxy.go:28）、上游链 `chainedIdleConnTimeout=30s`
//! （`upstreamchain.go:63`）。h2 单连接多流，单 host 只需 1–2 条，故 `max_h2_per_key`
//! 默认 2（这是协议形态差异，不是"自创更小值"）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::client::SendRequest as H2Sender;
use http::header::CONNECTION;
use http::{Request, Response, StatusCode, Version};
use http_body_util::combinators::BoxBody;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1::SendRequest as H1Sender;
use hyper_util::rt::TokioIo;

use super::h2_egress;
use super::{boxed_err, empty_body, RespBody};
use crate::proxy::BoxedStream;
use zen_core::{zlog_debug, zlog_info, zlog_warn};

// ===========================================================================
// 配置（规则30：缺席才用默认、解析失败回默认并告警、绝不夹紧、启动自报）
// ===========================================================================

#[derive(Debug, Clone)]
pub(crate) struct PoolConfig {
    pub enabled: bool,
    pub idle_direct: Duration,
    pub idle_chain: Duration,
    pub max_h1_per_key: usize,
    pub max_h2_per_key: usize,
    pub max_total: usize,
    /// 单条 h2 出站连接允许的在途响应流上限。
    ///
    /// 安全下限，依据是外部实测（2026-12-14）：源站 `s1.hdslb.com` 单连接 128 条并发
    /// 全过、129 条起被 `REFUSED_STREAM`。取 100 留 28 条余量给探测/免费 tier 抖动。
    /// 这不是夹紧：配置写多少用多少；移除条件＝上游改成按连接动态通告或不再限并发。
    pub max_inflight_per_h2: usize,
}

fn env_usize(name: &str, default: usize) -> (usize, &'static str) {
    match std::env::var(name) {
        Ok(raw) => match raw.trim().parse::<usize>() {
            Ok(v) => (v, "env"),
            Err(e) => {
                zlog_warn!("出站连接池：{name}={raw:?} 解析失败（{e}），回退默认值 {default}");
                (default, "default")
            }
        },
        Err(_) => (default, "default"),
    }
}

impl PoolConfig {
    fn from_env() -> Self {
        let (enabled, enabled_src) = match std::env::var("ZEN_EGRESS_POOL") {
            Ok(raw) => {
                let v = match raw.trim().to_ascii_lowercase().as_str() {
                    "0" | "off" | "false" | "no" => false,
                    "1" | "on" | "true" | "yes" => true,
                    other => {
                        zlog_warn!("出站连接池：ZEN_EGRESS_POOL={other:?} 不可识别，按默认 on 处理");
                        true
                    }
                };
                (v, "env")
            }
            Err(_) => (true, "default"),
        };
        // 默认值来源：Go `proxy.go:28 idleConnTimeout = 90s` / `upstreamchain.go:63 = 30s`。
        let (idle_direct, idle_direct_src) = env_usize("ZEN_EGRESS_POOL_IDLE_MS", 90_000);
        let (idle_chain, idle_chain_src) = env_usize("ZEN_EGRESS_POOL_CHAIN_IDLE_MS", 30_000);
        // 默认值来源：Go `proxy.go:31 maxIdleConnsPerHost = 16`（每 host 空闲 h1 连接）。
        let (max_h1_per_key, h1_src) = env_usize("ZEN_EGRESS_POOL_MAX_H1_PER_KEY", 16);
        // h2 单连接多流（协议形态差异，见文件头注释）。
        // 2026-12-14：由 2 提到 4——每 key 只允许 2 条时，180 条并发流会在第一条打满
        // 100 后等第二条建连，建连窗口内的请求仍会撞上限；4 条给建连留出重叠空间。
        let (max_h2_per_key, h2_src) = env_usize("ZEN_EGRESS_POOL_MAX_H2_PER_KEY", 4);
        // 默认值来源：Go `proxy.go:30 maxIdleConns = 512`。
        let (max_total, total_src) = env_usize("ZEN_EGRESS_POOL_MAX_TOTAL", 512);
        // 安全下限：源站单连接实测 128 条并发全过、129 条起 REFUSED_STREAM（2026-12-14
        // s1.hdslb.com 直连阈值实验）。取 100 留余量；配置写多少用多少，不做 max/min。
        let (max_inflight_per_h2, inflight_src) =
            env_usize("ZEN_EGRESS_POOL_MAX_INFLIGHT_PER_H2", 100);
        Self {
            enabled,
            idle_direct: Duration::from_millis(idle_direct as u64),
            idle_chain: Duration::from_millis(idle_chain as u64),
            max_h1_per_key,
            max_h2_per_key,
            max_total,
            max_inflight_per_h2,
        }
        .tap_report(
            enabled_src,
            idle_direct_src,
            idle_chain_src,
            h1_src,
            h2_src,
            total_src,
            inflight_src,
        )
    }

    /// 启动自报（规则30 ③）：生效值＋来源＋是否被夹紧（本实现无夹紧）。
    fn tap_report(
        self,
        enabled_src: &str,
        idle_direct_src: &str,
        idle_chain_src: &str,
        h1_src: &str,
        h2_src: &str,
        total_src: &str,
        inflight_src: &str,
    ) -> Self {
        zlog_info!(
            "出站连接池生效: enabled={}（来源={enabled_src}） idle_direct_ms={}（来源={idle_direct_src}；默认对齐 Go proxy.go:28） idle_chain_ms={}（来源={idle_chain_src}；默认对齐 Go upstreamchain.go:63） max_h1_per_key={}（来源={h1_src}；默认对齐 Go proxy.go:31） max_h2_per_key={}（来源={h2_src}） max_total={}（来源={total_src}；默认对齐 Go proxy.go:30） max_inflight_per_h2={}（来源={inflight_src}；安全下限=源站实测 128，取 100 留余量） 夹紧=none",
            u8::from(self.enabled),
            self.idle_direct.as_millis(),
            self.idle_chain.as_millis(),
            self.max_h1_per_key,
            self.max_h2_per_key,
            self.max_total,
            self.max_inflight_per_h2,
        );
        self
    }
}

// ===========================================================================
// 池本体
// ===========================================================================

struct IdleH1 {
    sender: H1Sender<RespBody>,
    since: Instant,
}

/// 一条可复用的 h2 连接（多路复用句柄 + 存活标记）。
pub(crate) struct H2Conn {
    sender: Mutex<H2Sender<Bytes>>,
    last_used: Mutex<Instant>,
    dead: AtomicBool,
    /// 该连接上尚未结束的响应流数（含"等响应头"与"正文正被下游消费"两段）。
    inflight: Arc<AtomicUsize>,
}

impl H2Conn {
    fn mark_dead(&self) {
        self.dead.store(true, Ordering::Relaxed);
    }
    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }
    fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }
    fn idle_for(&self) -> Duration {
        self.last_used.lock().unwrap().elapsed()
    }
    fn inflight_count(&self) -> usize {
        self.inflight.load(Ordering::Relaxed)
    }
}

/// 一条 h2 连接的"在途流"占位：`acquire` 时 +1，`Drop` 时 −1。
///
/// 为什么用 RAII 而不是手工加减：响应体可能在没被读完时被下游丢弃（客户端断连或
/// hyper 提前结束），手工路径必然漏减；计数只增不减会把连接永久判成"满"，
/// 表现为此后每个请求都新建连接。
pub(crate) struct InflightSlot(Arc<AtomicUsize>);

impl InflightSlot {
    pub(crate) fn acquire(conn: &Arc<H2Conn>) -> Self {
        conn.inflight.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(&conn.inflight))
    }
}

impl Drop for InflightSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct EgressPool {
    cfg: PoolConfig,
    h1: Mutex<HashMap<String, Vec<IdleH1>>>,
    h2: Mutex<HashMap<String, Vec<Arc<H2Conn>>>>,
    /// 当前池内总连接数（h1 空闲 + h2 全部）。
    total: AtomicU64,
    hits_h1: AtomicU64,
    hits_h2: AtomicU64,
    released_h1: AtomicU64,
    dialed_new: AtomicU64,
    evicted: AtomicU64,
    discarded: AtomicU64,
    ops: AtomicU64,
    sweeper_started: AtomicBool,
}

/// 进程级单例（`Arc` 便于后台淘汰任务持弱引用）。
pub(crate) fn global() -> Arc<EgressPool> {
    static POOL: OnceLock<Arc<EgressPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        Arc::new(EgressPool {
            cfg: PoolConfig::from_env(),
            h1: Mutex::new(HashMap::new()),
            h2: Mutex::new(HashMap::new()),
            total: AtomicU64::new(0),
            hits_h1: AtomicU64::new(0),
            hits_h2: AtomicU64::new(0),
            released_h1: AtomicU64::new(0),
            dialed_new: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            discarded: AtomicU64::new(0),
            ops: AtomicU64::new(0),
            sweeper_started: AtomicBool::new(false),
        })
    })
    .clone()
}

impl EgressPool {
    pub(crate) fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub(crate) fn idle_for_key(&self, key: &str) -> Duration {
        if key.starts_with("chain:") {
            self.cfg.idle_chain
        } else {
            self.cfg.idle_direct
        }
    }

    /// 周期诊断日志：每 100 次池操作打一行（供 500 请求泄漏/复用统计取证）。
    fn bump_ops(&self) {
        let n = self.ops.fetch_add(1, Ordering::Relaxed) + 1;
        if n % 100 == 0 {
            let (idle_h1, h2c) = {
                let h1 = self.h1.lock().unwrap();
                let h2 = self.h2.lock().unwrap();
                (
                    h1.values().map(|v| v.len()).sum::<usize>(),
                    h2.values().map(|v| v.len()).sum::<usize>(),
                )
            };
            zlog_debug!(
                "egress_pool_stats ops={n} hits_h1={} hits_h2={} released_h1={} dialed_new={} evicted={} discarded={} idle_h1={idle_h1} h2_conns={h2c} total={}",
                self.hits_h1.load(Ordering::Relaxed),
                self.hits_h2.load(Ordering::Relaxed),
                self.released_h1.load(Ordering::Relaxed),
                self.dialed_new.load(Ordering::Relaxed),
                self.evicted.load(Ordering::Relaxed),
                self.discarded.load(Ordering::Relaxed),
                self.total.load(Ordering::Relaxed),
            );
        }
    }

    // -------------------------------------------------------------------
    // h1
    // -------------------------------------------------------------------

    /// 取一条空闲 h1 连接；已关闭的顺手淘汰。
    pub(crate) fn h1_acquire(&self, key: &str) -> Option<H1Sender<RespBody>> {
        if !self.cfg.enabled {
            return None;
        }
        let mut map = self.h1.lock().unwrap();
        let mut picked: Option<IdleH1> = None;
        if let Some(list) = map.get_mut(key) {
            while let Some(entry) = list.pop() {
                if entry.sender.is_closed() {
                    self.total.fetch_sub(1, Ordering::Relaxed);
                    self.discarded.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                picked = Some(entry);
                break;
            }
        }
        if map.get(key).is_some_and(|list| list.is_empty()) {
            map.remove(key);
        }
        drop(map);
        let entry = picked?;
        self.total.fetch_sub(1, Ordering::Relaxed);
        self.hits_h1.fetch_add(1, Ordering::Relaxed);
        self.bump_ops();
        Some(entry.sender)
    }

    /// 归还一条 h1 连接（只在响应体**完整读完**后调用）。
    pub(crate) fn h1_release(&self, key: String, sender: H1Sender<RespBody>) {
        if !self.cfg.enabled || sender.is_closed() {
            self.discarded.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.total.load(Ordering::Relaxed) >= self.cfg.max_total as u64 {
            // 超总量上限：直接关掉这条连接（不排队、不夹具）。
            self.discarded.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut map = self.h1.lock().unwrap();
        let list = map.entry(key).or_default();
        if list.len() >= self.cfg.max_h1_per_key {
            self.discarded.fetch_add(1, Ordering::Relaxed);
            return;
        }
        list.push(IdleH1 {
            sender,
            since: Instant::now(),
        });
        self.total.fetch_add(1, Ordering::Relaxed);
        self.released_h1.fetch_add(1, Ordering::Relaxed);
        drop(map);
        self.bump_ops();
    }

    // -------------------------------------------------------------------
    // h2
    // -------------------------------------------------------------------

    /// 取一条可复用的 h2 连接；死连接顺手淘汰。
    ///
    /// **h2 是共享多路复用连接：取出时不能把它从池里摘走**（2026-12-11 实测：
    /// 最初按 h1 的"独占取出"实现，同 host 第 2 个请求就找不到连接，导致
    /// Chrome 首屏 1000 个请求里 900 个仍在重新建连）。这里只做 peek+Clone，
    /// 连接始终留在池中，由发送错误（`h2_remove`）或空闲淘汰负责移除。
    pub(crate) fn h2_acquire(&self, key: &str) -> Option<Arc<H2Conn>> {
        if !self.cfg.enabled {
            return None;
        }
        let mut map = self.h2.lock().unwrap();
        let mut picked: Option<Arc<H2Conn>> = None;
        let mut dropped_dead = 0u64;
        if let Some(list) = map.get_mut(key) {
            let before = list.len();
            list.retain(|conn| !conn.is_dead());
            dropped_dead = (before - list.len()) as u64;
            // 2026-12-14 修复：原先固定取 `list.last()`，同 host 的全部并发流压到同一条
            // 连接，超出源站单连接并发上限后溢出流被上游 `REFUSED_STREAM`，hyper 再把
            // 响应体错误统一发成 `INTERNAL_ERROR` —— Chrome 侧即「200 + 协议错误」。
            // 证据：`docs/H2_BILI_RST.md`（直连/纯 sing-box 得可重试的 REFUSED_STREAM，
            // 经本代理得不可重试的 INTERNAL_ERROR；源站单连接上限实测 128）。
            // 2026-12-15 用户令（S-B2 并发两流对拍）：选择策略改为优先复用列表里第一条
            // 未达在途上限的连接（对齐 Go http2.Transport 单连接多路复用语义）。原先
            // "挑在途最少"会在池里已有 2 条连接时，把同一客户端连接上的两条并发流拆到
            // 两条上游连接——源站看到的两条流号可能同为 stream 3，按流顺序校验失真；
            // 冲突记录 `pool.rs:367-378`。在途上限 cap 仍硬性生效：满 100 即溢出到下一
            // 连接或新建，不回归 12-14 的 REFUSED_STREAM 修复。
            let cap = self.cfg.max_inflight_per_h2;
            picked = list
                .iter()
                .find(|conn| conn.inflight_count() < cap)
                .cloned();
            if picked.is_none() {
                zlog_debug!(
                    "出站池 h2 连接均已达在途上限 cap={cap} key={key} 连接数={}",
                    list.len()
                );
            }
        }
        if picked.is_none() {
            zlog_debug!("出站池 h2 未命中 key={key} 已有键数={}", map.len());
        }
        if map.get(key).is_some_and(|list| list.is_empty()) {
            map.remove(key);
        }
        drop(map);
        if dropped_dead > 0 {
            self.total.fetch_sub(dropped_dead.min(self.total.load(Ordering::Relaxed)), Ordering::Relaxed);
            self.discarded.fetch_add(dropped_dead, Ordering::Relaxed);
        }
        let conn = picked?;
        conn.touch();
        self.hits_h2.fetch_add(1, Ordering::Relaxed);
        self.bump_ops();
        Some(conn)
    }

    /// 新建的 h2 连接入池；返回 `None` 表示达上限（本条连接用完即弃，不池化）。
    pub(crate) fn h2_insert(&self, key: String, sender: H2Sender<Bytes>) -> Option<Arc<H2Conn>> {
        if !self.cfg.enabled {
            return None;
        }
        if self.total.load(Ordering::Relaxed) >= self.cfg.max_total as u64 {
            self.discarded.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        zlog_debug!("出站池 h2 入池 key={key}");
        let conn = Arc::new(H2Conn {
            sender: Mutex::new(sender),
            last_used: Mutex::new(Instant::now()),
            dead: AtomicBool::new(false),
            inflight: Arc::new(AtomicUsize::new(0)),
        });
        let mut map = self.h2.lock().unwrap();
        let list = map.entry(key).or_default();
        list.retain(|c| !c.is_dead());
        if list.len() >= self.cfg.max_h2_per_key {
            self.discarded.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        list.push(conn.clone());
        self.total.fetch_add(1, Ordering::Relaxed);
        drop(map);
        self.bump_ops();
        Some(conn)
    }

    /// 连接级错误后淘汰（从池里移除并标死）。
    pub(crate) fn h2_remove(&self, conn: &Arc<H2Conn>) {
        conn.mark_dead();
        let mut removed = false;
        let mut map = self.h2.lock().unwrap();
        for list in map.values_mut() {
            if let Some(pos) = list.iter().position(|c| Arc::ptr_eq(c, conn)) {
                list.remove(pos);
                removed = true;
                break;
            }
        }
        if removed {
            self.total.fetch_sub(1, Ordering::Relaxed);
        }
        drop(map);
        self.evicted.fetch_add(1, Ordering::Relaxed);
    }

    /// 在已有 h2 连接上发一次请求（克隆句柄后发送，不长期持锁）。
    ///
    /// `end_stream` 语义见 `h2_egress::send_on`：无体请求为 true（END_STREAM 并入 HEADERS）。
    pub(crate) async fn send_h2_conn(
        &self,
        conn: &Arc<H2Conn>,
        request: Request<RespBody>,
        header_timeout: Duration,
        end_stream: bool,
    ) -> Result<Response<RespBody>, super::BoxErr> {
        let mut sender = conn.sender.lock().unwrap().clone();
        conn.touch();
        // 在途计数覆盖"等响应头 + 正文消费"整段；RAII 保证响应体被丢弃时也会减。
        let slot = InflightSlot::acquire(conn);
        match tokio::time::timeout(
            header_timeout,
            h2_egress::send_on(&mut sender, request, Some(slot), end_stream),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(boxed_err(format!(
                "h2 出站等待响应头超时（{header_timeout:?}）"
            ))),
        }
    }

    /// 在一条**新** h2 连接句柄上发一次请求（发送失败由调用方负责淘汰/丢弃）。
    pub(crate) async fn send_h2_new(
        &self,
        sender: &mut H2Sender<Bytes>,
        request: Request<RespBody>,
        header_timeout: Duration,
        end_stream: bool,
    ) -> Result<Response<RespBody>, super::BoxErr> {
        match tokio::time::timeout(
            header_timeout,
            h2_egress::send_on(sender, request, None, end_stream),
        )
        .await {
            Ok(result) => result,
            Err(_) => Err(boxed_err(format!(
                "h2 出站等待响应头超时（{header_timeout:?}）"
            ))),
        }
    }

    // -------------------------------------------------------------------
    // 空闲淘汰
    // -------------------------------------------------------------------

    fn evict_idle(&self) {
        let mut removed = 0usize;
        {
            let mut map = self.h1.lock().unwrap();
            let mut empty_keys = Vec::new();
            for (key, list) in map.iter_mut() {
                let idle = self.idle_for_key(key);
                let before = list.len();
                list.retain(|e| e.since.elapsed() < idle && !e.sender.is_closed());
                removed += before - list.len();
                if list.is_empty() {
                    empty_keys.push(key.clone());
                }
            }
            for key in empty_keys {
                map.remove(&key);
            }
        }
        {
            let mut map = self.h2.lock().unwrap();
            let mut empty_keys = Vec::new();
            for (key, list) in map.iter_mut() {
                let idle = self.idle_for_key(key);
                let before = list.len();
                list.retain(|c| !c.is_dead() && c.idle_for() < idle);
                removed += before - list.len();
                if list.is_empty() {
                    empty_keys.push(key.clone());
                }
            }
            for key in empty_keys {
                map.remove(&key);
            }
        }
        if removed > 0 {
            self.total
                .fetch_sub(removed as u64, Ordering::Relaxed);
            self.evicted
                .fetch_add(removed as u64, Ordering::Relaxed);
            zlog_debug!("出站连接池：空闲淘汰 {removed} 条连接（剩余 total={}）", self.total.load(Ordering::Relaxed));
        }
    }

    /// 后台淘汰任务（首次使用池时启动一次；弱引用避免拖住进程退出）。
    fn ensure_sweeper(self: &Arc<Self>) {
        if self.sweeper_started.swap(true, Ordering::Relaxed) {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                match weak.upgrade() {
                    Some(pool) => pool.evict_idle(),
                    None => break,
                }
            }
        });
    }

    /// 启动淘汰任务（在 async 上下文里调用；幂等）。
    pub(crate) fn start_sweeper(self: &Arc<Self>) {
        if self.cfg.enabled {
            self.ensure_sweeper();
        }
    }

    // -------------------------------------------------------------------
    // h1 发送
    // -------------------------------------------------------------------

    /// 在一条**新** h1 连接上发请求；响应体完整读完后自动把连接还池。
    /// `raw_plan`（2026-12-15 用户令 S-B1.1）：新连接首个请求要重放的原始头字节；
    /// `None` 表示由 hyper 按重建结果正常序列化。
    pub(crate) async fn send_h1_new(
        self: &Arc<Self>,
        stream: BoxedStream,
        key: String,
        request: Request<RespBody>,
        header_timeout: Duration,
        raw_plan: Option<Vec<u8>>,
    ) -> Result<Response<RespBody>, super::BoxErr> {
        self.dialed_new.fetch_add(1, Ordering::Relaxed);
        let this = self.clone();
        let exchange = async move {
            // 2026-12-15 用户令（S-B1.1 原样转发）：新连接首请求可原样重放入站原始头
            // （raw_plan）；握手开 title_case_headers：无原头（h2 入站等）时按 Title-Case
            // 输出，有入站 HeaderCaseMap 扩展时 hyper 优先用原大小写。
            let io = TokioIo::new(super::raw_head::RawHeadRewriteIo::new(stream, raw_plan));
            let mut hb = hyper::client::conn::http1::Builder::new();
            hb.title_case_headers(true);
            let (sender, connection) = hb
                .handshake::<_, RespBody>(io)
                .await
                .map_err(|e| boxed_err(format!("与源站建立 HTTP/1.1 连接失败: {e}")))?;
            // 连接驱动任务独立跑：101/WebSocket 升级也必须靠它持续 poll。
            tokio::spawn(async move {
                if let Err(e) = connection.with_upgrades().await {
                    zlog_debug!("源站连接结束: {e}");
                }
            });
            send_on_h1(&this, sender, key, request).await
        };
        match tokio::time::timeout(header_timeout, exchange).await {
            Ok(result) => result,
            Err(_) => Err(boxed_err(format!(
                "等待源站响应头超时（{}s）",
                header_timeout.as_secs()
            ))),
        }
    }

    /// 在一条**复用**的 h1 连接上发请求（失败由调用方丢弃连接并回退新建）。
    pub(crate) async fn send_h1_reused(
        self: &Arc<Self>,
        sender: H1Sender<RespBody>,
        key: String,
        request: Request<RespBody>,
        header_timeout: Duration,
    ) -> Result<Response<RespBody>, super::BoxErr> {
        match tokio::time::timeout(header_timeout, send_on_h1(self, sender, key, request)).await {
            Ok(result) => result,
            Err(_) => Err(boxed_err(format!(
                "等待源站响应头超时（{}s）",
                header_timeout.as_secs()
            ))),
        }
    }
}

/// 发送 + 组装带「读完归还」钩子的响应体。
async fn send_on_h1(
    pool: &Arc<EgressPool>,
    mut sender: H1Sender<RespBody>,
    key: String,
    request: Request<RespBody>,
) -> Result<Response<RespBody>, super::BoxErr> {
    let is_head = request.method() == http::Method::HEAD;
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| boxed_err(format!("发送请求到源站失败: {e}")))?;
    let discard = response.status() == StatusCode::SWITCHING_PROTOCOLS
        || response.version() == Version::HTTP_10
        || response
            .headers()
            .get(CONNECTION)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
    let (parts, incoming) = response.into_parts();
    // 2026-12-11 实测补丁：HEAD / 204 / 304 / Content-Length: 0 的响应在「响应头读完」
    // 时连接就已经空闲；hyper 下游通常**不会**再 poll 到 EOF，而是直接 Drop body——
    // 那样连接只能走 Drop 的丢弃分支（实测 released_h1=10 / discarded=397，池形同虚设）。
    // 因此对这类无响应体语义**立即归还**，并回一个空体（与 HEAD/304 语义一致）。
    let content_length = parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    let no_body = is_head
        || parts.status == StatusCode::NO_CONTENT
        || parts.status == StatusCode::NOT_MODIFIED
        || content_length == Some(0);
    if !discard && no_body {
        pool.h1_release(key, sender);
        return Ok(Response::from_parts(parts, empty_body()));
    }
    let body: RespBody = BoxBody::new(PooledH1Body {
        inner: incoming,
        key,
        pool: pool.clone(),
        sender: Some(sender),
        discard,
        remaining: content_length,
        read: 0,
    });
    Ok(Response::from_parts(parts, body))
}

// ===========================================================================
// h1 响应体包装：完整读完才归还
// ===========================================================================

struct PooledH1Body {
    inner: Incoming,
    key: String,
    pool: Arc<EgressPool>,
    sender: Option<H1Sender<RespBody>>,
    /// 响应语义上不允许复用（101 / close / HTTP/1.0）
    discard: bool,
    /// 响应声明的总长度（`Content-Length`）；`None` 表示 chunked/未知，读到 EOF 才归还。
    remaining: Option<u64>,
    /// 已向下游交付的数据字节数（与 `remaining` 对账用）。
    read: u64,
}

impl Body for PooledH1Body {
    type Data = Bytes;
    type Error = super::BoxErr;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match std::pin::Pin::new(&mut this.inner).poll_frame(cx) {
            std::task::Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.read += data.len() as u64;
                }
                // 数据已按 `Content-Length` 全量交付：连接此刻即空闲，立即归还。
                // （hyper 下游不会为「长度已满」的 body 再 poll 一次 EOF，见 send_on_h1 注释。）
                if let Some(total) = this.remaining {
                    if this.read >= total {
                        if let Some(sender) = this.sender.take() {
                            if !this.discard {
                                this.pool.h1_release(this.key.clone(), sender);
                            } else {
                                this.pool.discarded.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                std::task::Poll::Ready(Some(Ok(frame)))
            }
            std::task::Poll::Ready(Some(Err(e))) => {
                // 读体失败：连接状态未知，不归还。
                this.discard = true;
                this.sender = None;
                std::task::Poll::Ready(Some(Err(boxed_err(format!("读取出站响应体失败: {e}")))))
            }
            std::task::Poll::Ready(None) => {
                // 完整读完：没被标记丢弃才归还。
                if let Some(sender) = this.sender.take() {
                    if !this.discard {
                        this.pool.h1_release(this.key.clone(), sender);
                    } else {
                        this.pool.discarded.fetch_add(1, Ordering::Relaxed);
                    }
                }
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for PooledH1Body {
    fn drop(&mut self) {
        // 未读完就 Drop（客户端断开/上游取消）：连接状态未知，不归还。
        if self.sender.take().is_some() {
            self.pool.discarded.fetch_add(1, Ordering::Relaxed);
        }
    }
}
