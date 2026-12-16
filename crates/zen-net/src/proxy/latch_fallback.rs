//! MITM 失败后的"透明列表"降级：**带错误分型 + 退避 TTL 的租约**（latch）。
//!
//! theme=proxy status=active date=2026-12-10
//!
//! 背景（缺陷修复）：修复前 `ProxyCtx.transparent` 是永久 `Vec<String>`，一次瞬时
//! TLS 握手失败（如 `os error 10054` 对端重置）就把该 host 永久放行不过滤——
//! 用户以为还在拦广告，实际该站已纯隧道直通（fail-open）；客户端若只信任 Zen CA
//! 还会连续收到 `CERTIFICATE_VERIFY_FAILED`。定性与证据见
//! `docs/YOUTUBE_CERT_INVESTIGATION.md`；语义对齐 Go 修复版
//! （`测试临时/wt_probe/internal/proxy/proxy.go:40-55`、`:735-810`、`:864-880`）。
//!
//! 行为（对齐 `docs/TLS_FAILOPEN_FIX.md` 的分型表与"与 Go 原版差异"一节）：
//! 1. **错误分型**：[`is_transient_mitm_failure`] 判瞬时错误（连接重置/对端提前
//!    EOF/超时）→ 当次只走既有 `tls_retry` 的一次有界重试并回 502，**单次不降级**；
//! 2. **二次确认**：同一 host 在 [`TRANSIENT_WINDOW`] 内**第 2 次**瞬时失败才进透明列表
//!    （确定性失败——源站明确拒绝镜像/证书固定——则立即进）；同一突发窗口
//!    [`TRANSIENT_BURST_COALESCE`] 内的并发失败（如同一客户端事件同时取消多条连接）
//!    只计作一次尝试，不触发降级也不推高熔断窗口；
//! 3. **退避 TTL**：首次降级 60s，复降 5min，上限 30min；`retry_at` 到期自动重试 MITM；
//! 4. **会自愈**：MITM 转发成功即清除租约；超过 [`FORGET_AFTER`] 无活动的条目被清理；
//! 5. **防握手风暴**：同一 host 每 [`STORM_WINDOW`] 内最多 [`STORM_MAX_ATTEMPTS`] 次
//!    MITM 尝试，超出则该窗口内改走纯隧道（不写租约，窗口过后自动恢复）。

use std::collections::{HashMap, VecDeque};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use zen_core::{zlog_info, zlog_warn};

/// 首次降级的窗口：60 秒后重新尝试 MITM。
///
/// 取值依据：Go 修复版 `transparentHostRetryBase = time.Minute`
/// （`测试临时/wt_probe/internal/proxy/proxy.go:40-55`）。
/// 这里**没有配置项**，因此不存在"配置被夹紧"的问题（规则30）；将来若做成
/// `proxy.transparentTtl` 配置，取值路径须写 `cfg ?? BASE_TTL`，不得 clamp。
const BASE_TTL: Duration = Duration::from_secs(60);
/// 第二次降级的窗口：5 分钟。
const SECOND_TTL: Duration = Duration::from_secs(300);
/// 第三次及以后的窗口上限：30 分钟。
const MAX_TTL: Duration = Duration::from_secs(1800);
/// 瞬时失败的确认窗口：同一 host 在该窗口内第 2 次失败才降级。
const TRANSIENT_WINDOW: Duration = Duration::from_secs(60);
/// 瞬时失败的突发合并窗口：同一 host 在这段时间内的多次并发握手失败视为同一次
/// 客户端事件（如同一浏览器启动期同时取消多条在途连接），只计一次尝试——不触发
/// 二次确认降级，也不重复计入熔断窗口。
///
/// 依据（2026-12-16，真实 11183 复测 netlog）：Chrome 证书校验服务换代
/// （`Cert verifier changed`）在 ~0.7s 内同时关闭 preconnect 的 leader/follower
/// 两条 TLS 握手，代理把这两条同源取消计成"连续失败 2 次"→ 误降级 60s 纯隧道
/// （过滤失效）。该窗口覆盖同一突发内并发连接的失败间隔（实测两条相差 <50ms，
/// 首连→重试相隔数秒），远小于 `TRANSIENT_WINDOW`。
const TRANSIENT_BURST_COALESCE: Duration = Duration::from_millis(1000);
/// 超过这么久没有活动的条目直接清掉（防无界增长）。
const FORGET_AFTER: Duration = Duration::from_secs(3600);
/// 握手风暴窗口与上限：同 host 60s 内 MITM 尝试 ≤ 3 次。
const STORM_WINDOW: Duration = Duration::from_secs(60);
const STORM_MAX_ATTEMPTS: usize = 3;
/// 失败原因写进日志时的最大字符数（防止超长错误串刷屏）。
const REASON_MAX_CHARS: usize = 160;
/// 错误链遍历深度上限。
const MAX_ERR_DEPTH: usize = 8;

/// 判为"瞬时"的错误特征串（小写匹配，覆盖 Windows/Unix 两侧的常见文案）。
///
/// 依据：现场两条原始错误 `IO: 远程主机强迫关闭了一个现有的连接。 (os error 10054)`
/// 与 `IO: early eof`（`docs/YOUTUBE_CERT_INVESTIGATION.md` §1）——这类错误换一次
/// 连接往往就好，把它们当成"该站不可解密"正是本次缺陷的触发点。
const TRANSIENT_MARKERS: &[&str] = &[
    "10054",     // WSAECONNRESET：对端重置
    "10053",     // WSAECONNABORTED：本机中止
    "10060",     // WSAETIMEDOUT
    "early eof", // 对端在握手完成前关闭
    "unexpected eof",
    "connection reset",
    "reset by peer",
    "forcibly closed",
    "强制关闭",
    "timed out",
    "timeout",
    "broken pipe",
];

/// MITM 放行判定结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MitmGate {
    /// 允许尝试 MITM（本次已计入风暴窗口）。
    Allow,
    /// 本轮跳过 MITM（租约未到期 / 风暴上限），走纯隧道。
    Skip,
    /// 本窗口失败次数过多：**拒绝解密并回错误页**，不静默降级为纯隧道
    /// （降级＝该站过滤失效，是本次缺陷要消除的 fail-open 形态）。
    Reject,
}

/// 一个 host 的降级租约 + 尝试记录。
struct Lease {
    /// 透明窗口到期时刻（`Some` 且大于当前时刻＝正在降级）。
    retry_at: Option<Instant>,
    /// 当前窗口 TTL（日志用）。
    ttl: Duration,
    /// 累计降级次数（决定 TTL 阶梯）。
    latch_count: u32,
    /// 本次连续失败次数（日志用）。
    failures: u32,
    /// 瞬时失败的确认窗口起点与命中数。
    transient_window_start: Option<Instant>,
    transient_hits: u32,
    /// 最近一次瞬时失败时刻（用于把同一突发的并发失败合并为一次尝试）。
    last_transient_at: Option<Instant>,
    /// 最近 [`STORM_WINDOW`] 内的失败时刻（熔断判据）。
    failures_window: VecDeque<Instant>,
    /// 本降级窗口是否已打过"纯隧道"WARN。
    tunnel_logged: bool,
    /// 本熔断窗口是否已打过"失败次数超限"WARN。
    storm_logged: bool,
    /// 最近一次活动时刻（清理判据）。
    last_active: Instant,
}

impl Default for Lease {
    fn default() -> Self {
        Self {
            retry_at: None,
            ttl: BASE_TTL,
            latch_count: 0,
            failures: 0,
            transient_window_start: None,
            transient_hits: 0,
            last_transient_at: None,
            failures_window: VecDeque::new(),
            tunnel_logged: false,
            storm_logged: false,
            last_active: Instant::now(),
        }
    }
}

/// 透明列表（租约容器）。进程内共享，`ProxyCtx` 持有一个。
#[derive(Default)]
pub(crate) struct TransparentLatch {
    entries: RwLock<HashMap<String, Lease>>,
}

impl TransparentLatch {
    /// CONNECT 阶段的判定：该 host 本轮应解密、走隧道，还是直接回错误页。
    ///
    /// 三件事一次做完：①命中未过期租约 → Skip（本窗口首次打 WARN）；
    /// ②[`STORM_WINDOW`] 内失败次数已达 [`STORM_MAX_ATTEMPTS`] → **Reject**（回 502，
    /// 不静默转纯隧道——否则又是一次短时 fail-open）；③否则 Allow。
    pub(crate) fn gate(&self, key: &str, host_for_log: &str) -> MitmGate {
        let now = Instant::now();
        let Ok(mut map) = self.entries.write() else {
            // 防御: 锁中毒（持有者 panic）时按"不降级"放行 MITM——宁可多试一次解密，
            //   也不因为一次 panic 把该站永久变成不过滤；依据: 本模块语义第 4 条。
            //   移除: 容器改为无锁结构（如 dashmap）后。
            zlog_warn!("透明列表锁中毒，{host_for_log} 按不降级处理（继续 MITM）");
            return MitmGate::Allow;
        };
        // 精确命中，或祖先域命中（`a.example.com` 命中已降级的 `example.com`）。
        if let Some(latched_key) = latched_key(&map, key) {
            let mut remaining = 0u64;
            let mut first_in_window = false;
            let mut expired = false;
            if let Some(entry) = map.get_mut(&latched_key) {
                entry.last_active = now;
                match entry.retry_at {
                    Some(retry_at) if retry_at > now => {
                        remaining = retry_at.saturating_duration_since(now).as_secs();
                        first_in_window = !entry.tunnel_logged;
                        entry.tunnel_logged = true;
                    }
                    Some(_) => expired = true,
                    None => {}
                }
            }
            if remaining > 0 {
                if first_in_window {
                    zlog_warn!(
                        "CONNECT {host_for_log} 纯隧道（MITM 已临时跳过，约 {remaining}s 后自动重试解密）——该主机当前不过滤"
                    );
                }
                return MitmGate::Skip;
            }
            if expired {
                // 窗口已到期：清掉租约，下面重新尝试 MITM（成功则 clear 掉整条记录）。
                if let Some(entry) = map.get_mut(&latched_key) {
                    entry.retry_at = None;
                }
            }
        }

        let Some(entry) = map.get_mut(key) else {
            // 没有失败记录＝新 host，直接放行（不建空条目，避免 map 无界增长）。
            return MitmGate::Allow;
        };
        entry.last_active = now;
        entry
            .failures_window
            .retain(|t| now.saturating_duration_since(*t) < STORM_WINDOW);
        if entry.failures_window.len() >= STORM_MAX_ATTEMPTS {
            let first_in_window = !entry.storm_logged;
            entry.storm_logged = true;
            if first_in_window {
                zlog_warn!(
                    "主机 {host_for_log} 在 {}s 内 MITM 失败已达 {STORM_MAX_ATTEMPTS} 次，本窗口暂停解密（返回 502，不降级为纯隧道；{}s 后自动恢复尝试）",
                    STORM_WINDOW.as_secs(),
                    STORM_WINDOW.as_secs()
                );
            }
            return MitmGate::Reject;
        }
        entry.storm_logged = false;
        MitmGate::Allow
    }

    /// 记录一次 MITM 失败。`deterministic=true` 表示"该站确定不可镜像/需客户端证书"，
    /// 立即降级；`false` 表示瞬时传输错误，需在 [`TRANSIENT_WINDOW`] 内二次确认。
    ///
    /// 返回新窗口 TTL（`Some` ＝本次已进入/续租透明列表）。
    pub(crate) fn record_failure(
        &self,
        key: &str,
        host_for_log: &str,
        reason: &str,
        deterministic: bool,
    ) -> Option<Duration> {
        let now = Instant::now();
        let Ok(mut map) = self.entries.write() else {
            zlog_warn!("透明列表锁中毒，{host_for_log} 本次不降级（继续 MITM）");
            return None;
        };
        forget_stale(&mut map, now);
        let entry = map.entry(key.to_string()).or_default();
        entry.last_active = now;
        // 同一突发窗口内的并发瞬时失败只计一次尝试（见 TRANSIENT_BURST_COALESCE）。
        let same_burst = !deterministic
            && matches!(
                entry.last_transient_at,
                Some(t) if now.saturating_duration_since(t) < TRANSIENT_BURST_COALESCE
            );
        if !deterministic {
            entry.last_transient_at = Some(now);
        }
        if !same_burst {
            entry.failures = entry.failures.saturating_add(1);
            entry.failures_window.push_back(now);
        }
        entry
            .failures_window
            .retain(|t| now.saturating_duration_since(*t) < STORM_WINDOW);

        let due = if deterministic {
            true
        } else if same_burst {
            false
        } else if matches!(entry.transient_window_start, Some(t) if now.saturating_duration_since(t) < TRANSIENT_WINDOW)
        {
            entry.transient_hits = entry.transient_hits.saturating_add(1);
            entry.transient_hits >= 2 || entry.latch_count > 0
        } else {
            entry.transient_window_start = Some(now);
            entry.transient_hits = 1;
            // 已降级过的 host：单次瞬时失败即复降（避免"每次都要两次失败"才恢复降级）。
            entry.latch_count > 0
        };
        if !due {
            zlog_warn!(
                "MITM {host_for_log} 握手失败（瞬时错误，按分型不降级；{}s 内再次失败才降级）: {}",
                TRANSIENT_WINDOW.as_secs(),
                truncate_reason(reason)
            );
            return None;
        }

        entry.latch_count = entry.latch_count.saturating_add(1);
        let ttl = ttl_for(entry.latch_count);
        entry.ttl = ttl;
        entry.retry_at = Some(now + ttl);
        entry.tunnel_logged = false;
        entry.storm_logged = false;
        let failures = entry.failures;
        let latch_count = entry.latch_count;
        zlog_warn!(
            "主机 {host_for_log} 临时加入透明列表（降级为纯隧道、不再解密）：{}；本次窗口 {}s（第 {latch_count} 次降级，连续失败 {failures} 次，上限 {}s 后自动重试 MITM）",
            truncate_reason(reason),
            ttl.as_secs(),
            MAX_TTL.as_secs()
        );
        Some(ttl)
    }

    /// MITM 转发成功后清除该 host 的租约（对齐 Go 修复版 `clearLatch`）。
    pub(crate) fn clear(&self, key: &str) {
        let Ok(mut map) = self.entries.write() else {
            return;
        };
        let matched = matched_keys(&map, key);
        let mut was_latched = 0;
        let mut failures = 0;
        for k in matched {
            if let Some(entry) = map.remove(&k) {
                if entry.retry_at.is_some() {
                    was_latched += 1;
                }
                failures = failures.max(entry.failures);
            }
        }
        if was_latched > 0 {
            zlog_info!("主机 {key} 已恢复 MITM 解密（此前失败 {failures} 次）");
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.read().map(|m| m.len()).unwrap_or(0)
    }

    #[cfg(test)]
    fn force_expired(&self, key: &str) {
        if let Ok(mut map) = self.entries.write() {
            if let Some(entry) = map.get_mut(key) {
                entry.retry_at = Some(Instant::now() - Duration::from_secs(1));
            }
        }
    }

    /// 测试辅助：把突发合并时间戳回拨到合并窗口之外（模拟下一次独立重试）。
    #[cfg(test)]
    fn force_burst_separated(&self, key: &str) {
        if let Ok(mut map) = self.entries.write() {
            if let Some(entry) = map.get_mut(key) {
                entry.last_transient_at =
                    Some(Instant::now() - TRANSIENT_BURST_COALESCE - Duration::from_millis(1));
            }
        }
    }
}

/// 第 `latch_count` 次降级的窗口：60s → 5min → 30min 封顶。
fn ttl_for(latch_count: u32) -> Duration {
    match latch_count {
        0 | 1 => BASE_TTL,
        2 => SECOND_TTL,
        _ => MAX_TTL,
    }
}

/// 精确命中，或祖先域命中（`a.example.com` 命中 `example.com`）。
///
/// 与 Go `proxy.go:520-532` 的 `strings.HasSuffix("."+host)` 同向：证书对父域
/// 失败后，子域不应再各试一次 MITM。
fn matched_keys(map: &HashMap<String, Lease>, key: &str) -> Vec<String> {
    let suffix = format!(".{key}");
    map.keys()
        .filter(|k| k.as_str() == key || key.ends_with(&suffix))
        .cloned()
        .collect()
}

/// 命中键：精确，或该 host 的祖先域（降级只向下继承，与 Go 一致）。
fn latched_key(map: &HashMap<String, Lease>, key: &str) -> Option<String> {
    if map.contains_key(key) {
        return Some(key.to_string());
    }
    map.keys()
        .find(|k| key.len() > k.len() && key.ends_with(&format!(".{k}")))
        .cloned()
}

/// 清理长时间无活动的条目（租约已到期且超过 [`FORGET_AFTER`] 未再活动）。
fn forget_stale(map: &mut HashMap<String, Lease>, now: Instant) {
    map.retain(|_, entry| {
        if matches!(entry.retry_at, Some(retry_at) if retry_at > now) {
            return true;
        }
        now.saturating_duration_since(entry.last_active) < FORGET_AFTER
    });
}

/// 截断错误原因（按字符，不按字节——中文错误串按字节切会 panic）。
fn truncate_reason(reason: &str) -> String {
    let mut out = String::new();
    for (i, ch) in reason.chars().enumerate() {
        if i >= REASON_MAX_CHARS {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

/// 判定一次 MITM 失败是否属于**瞬时传输**错误（不该单次触发降级）。
///
/// 判据：错误链上任意一层命中 [`TRANSIENT_MARKERS`]，或底层 `std::io::Error`
/// 的 kind 属于连接重置/提前 EOF/超时类。
pub(crate) fn is_transient_mitm_failure(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    let mut depth = 0;
    while let Some(level) = cur {
        depth += 1;
        if depth > MAX_ERR_DEPTH {
            break;
        }
        if let Some(io) = level.downcast_ref::<std::io::Error>() {
            if matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::NotConnected
            ) {
                return true;
            }
        }
        let text = level.to_string().to_ascii_lowercase();
        if TRANSIENT_MARKERS.iter().any(|m| text.contains(m)) {
            return true;
        }
        cur = level.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_transient_failure_does_not_latch() {
        let latch = TransparentLatch::default();
        assert_eq!(
            latch.record_failure("www.youtube.com", "www.youtube.com", "reset", false),
            None
        );
        assert_eq!(
            latch.gate("www.youtube.com", "www.youtube.com"),
            MitmGate::Allow
        );
    }

    #[test]
    fn second_transient_failure_within_window_latches() {
        let latch = TransparentLatch::default();
        latch.record_failure("www.youtube.com", "www.youtube.com", "reset", false);
        latch.force_burst_separated("www.youtube.com");
        let ttl = latch.record_failure("www.youtube.com", "www.youtube.com", "reset", false);
        assert_eq!(ttl, Some(BASE_TTL));
        assert_eq!(
            latch.gate("www.youtube.com", "www.youtube.com"),
            MitmGate::Skip
        );
    }

    /// 2026-12-16 回归：Chrome 启动期证书校验服务换代（`Cert verifier changed`）同时
    /// 取消 leader/follower 两条握手 → 两次瞬时失败背靠背进来，只能算一次尝试。
    #[test]
    fn concurrent_transient_burst_counts_as_one_attempt() {
        let key = "www.11183.com.cn";
        let latch = TransparentLatch::default();
        assert_eq!(
            latch.record_failure(key, key, "tls handshake eof", false),
            None
        );
        assert_eq!(
            latch.record_failure(key, key, "tls handshake eof", false),
            None,
            "同一突发的并发失败不得直接降级"
        );
        assert_eq!(
            latch.gate(key, key),
            MitmGate::Allow,
            "突发后仍应继续 MITM 解密（过滤不失效）"
        );
        // 数秒后的独立重试失败，才构成 60s 窗口内的第 2 次尝试 → 降级。
        latch.force_burst_separated(key);
        assert_eq!(
            latch.record_failure(key, key, "tls handshake eof", false),
            Some(BASE_TTL)
        );
        assert_eq!(latch.gate(key, key), MitmGate::Skip);
    }

    /// 同一突发的并发失败也不得把熔断窗口推满（否则下一次重试会被 502 拒绝）。
    #[test]
    fn transient_burst_does_not_trip_storm_reject() {
        let key = "burst.example";
        let latch = TransparentLatch::default();
        for _ in 0..5 {
            assert_eq!(latch.record_failure(key, key, "early eof", false), None);
        }
        assert_eq!(
            latch.gate(key, key),
            MitmGate::Allow,
            "突发并发失败只计一次，不得触发 3 次熔断"
        );
    }

    #[test]
    fn deterministic_failure_latches_immediately() {
        let latch = TransparentLatch::default();
        let ttl = latch.record_failure("x.example", "x.example", "no_application_protocol", true);
        assert_eq!(ttl, Some(BASE_TTL));
        assert_eq!(latch.gate("x.example", "x.example"), MitmGate::Skip);
    }

    #[test]
    fn ttl_expires_and_mitm_is_retried() {
        let latch = TransparentLatch::default();
        latch.record_failure("www.youtube.com", "www.youtube.com", "reset", true);
        assert_eq!(
            latch.gate("www.youtube.com", "www.youtube.com"),
            MitmGate::Skip
        );
        latch.force_expired("www.youtube.com");
        assert_eq!(
            latch.gate("www.youtube.com", "www.youtube.com"),
            MitmGate::Allow,
            "租约到期后必须重新尝试 MITM"
        );
    }

    #[test]
    fn ttl_ladder_is_60s_5min_30min_capped() {
        assert_eq!(ttl_for(1), BASE_TTL);
        assert_eq!(ttl_for(2), SECOND_TTL);
        assert_eq!(ttl_for(3), MAX_TTL);
        assert_eq!(ttl_for(99), MAX_TTL);
    }

    #[test]
    fn re_degrade_after_expiry_is_immediate() {
        let latch = TransparentLatch::default();
        latch.record_failure("a.example", "a.example", "reset", true);
        latch.force_expired("a.example");
        assert_eq!(latch.gate("a.example", "a.example"), MitmGate::Allow);
        // 已降级过的 host：单次瞬时失败即复降，且窗口升到 5min。
        let ttl = latch.record_failure("a.example", "a.example", "reset", false);
        assert_eq!(ttl, Some(SECOND_TTL));
    }

    #[test]
    fn success_clears_lease() {
        let latch = TransparentLatch::default();
        latch.record_failure("www.youtube.com", "www.youtube.com", "reset", true);
        latch.clear("www.youtube.com");
        assert_eq!(latch.len(), 0);
        assert_eq!(
            latch.gate("www.youtube.com", "www.youtube.com"),
            MitmGate::Allow
        );
    }

    #[test]
    fn subdomain_inherits_parent_lease() {
        let latch = TransparentLatch::default();
        latch.record_failure("google.com", "google.com", "reset", true);
        assert_eq!(latch.gate("mail.google.com", "mail.google.com"), MitmGate::Skip);
        assert_eq!(latch.gate("example.com", "example.com"), MitmGate::Allow);
    }

    #[test]
    fn failure_burst_rejects_instead_of_tunneling() {
        let latch = TransparentLatch::default();
        // 连续 3 次确定性失败 → 降级租约；这里模拟"租约已被清掉但失败窗口仍满"的熔断路径。
        for _ in 0..STORM_MAX_ATTEMPTS {
            latch.record_failure("s.example", "s.example", "reset", true);
        }
        assert_eq!(latch.gate("s.example", "s.example"), MitmGate::Skip);
        if let Ok(mut map) = latch.entries.write() {
            if let Some(entry) = map.get_mut("s.example") {
                entry.retry_at = None;
            }
        }
        assert_eq!(
            latch.gate("s.example", "s.example"),
            MitmGate::Reject,
            "失败次数达上限时必须拒绝解密（回 502），不得静默转纯隧道"
        );
    }

    #[test]
    fn stale_entries_are_forgotten() {
        let latch = TransparentLatch::default();
        latch.record_failure("a.example", "a.example", "reset", true);
        if let Ok(mut map) = latch.entries.write() {
            if let Some(entry) = map.get_mut("a.example") {
                entry.retry_at = Some(Instant::now() - Duration::from_secs(1));
                entry.last_active = Instant::now() - FORGET_AFTER - Duration::from_secs(1);
            }
        }
        latch.record_failure("b.example", "b.example", "reset", true);
        assert_eq!(latch.len(), 1, "超过遗忘阈值的旧条目应被清理");
    }

    #[test]
    fn transient_errors_are_classified() {
        let reset = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        assert!(is_transient_mitm_failure(&reset));
        let eof: Box<dyn std::error::Error> = Box::new(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "early eof",
        ));
        assert!(is_transient_mitm_failure(eof.as_ref()));
        let text_only: Box<dyn std::error::Error> = Box::new(std::io::Error::other(
            "IO: 远程主机强迫关闭了一个现有的连接。 (os error 10054)",
        ));
        assert!(is_transient_mitm_failure(text_only.as_ref()));
        // 确定性失败：镜像 ClientHello 被源站以 protocol 错误拒绝。
        let deterministic = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "peer sent no_application_protocol alert",
        );
        assert!(!is_transient_mitm_failure(&deterministic));
    }

    #[test]
    fn reason_is_char_truncated() {
        let long = "错".repeat(REASON_MAX_CHARS + 10);
        let cut = truncate_reason(&long);
        assert_eq!(cut.chars().count(), REASON_MAX_CHARS + 1);
    }
}
