//! `regex` 编译失败的正则规则兜底（fancy-regex）。
//!
//! 2026-12-09（A 项，lead 拍板的最小形态）：真实配置的 AdGuard Base filter / AdGuard
//! Chinese Filter 里有 20 条正则规则带前瞻/后顾/反向引用，Rust `regex` 不支持这些语法，
//! 解析期整条丢弃（量化见 `docs/REGEX_AND_UPDATES.md` §1）。这里只做三件事：
//!
//! 1. 读开关 `filter.regexFallback`（默认开；关掉＝恢复"编译失败即丢弃"的旧行为）；
//! 2. 记命中计数（诊断与单测断言用）；
//! 3. 给单测/排障留运行时覆盖口。
//!
//! **主匹配路径不换引擎**：只有编译失败的这一小批规则走 fancy-regex，
//! 其余 42 万条仍是 `regex`（见 `docs/REGEX_AND_UPDATES.md` §1.3 的实测差异）。
//!
//! 2026-12-09 性能回归修复（见 `docs/PERF_OPT.md`）：命中日志从"逐条 INFO"改为
//! "首条 INFO ＋ 逐条 DEBUG ＋ 每 10 秒一行聚合"——逐条 INFO 在 8 并发下是
//! 9.068 条/请求、100.43 MB/分钟写盘，把 P95 从 119.35 ms 顶到 162.22 ms。

use std::sync::atomic::{AtomicBool, AtomicI8, AtomicU64, Ordering};
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};

/// 运行时覆盖：-1＝未指定（跟随配置），1＝强制开，0＝强制关。
static OVERRIDE: AtomicI8 = AtomicI8::new(-1);
/// 配置里的值（首次使用时读一次；读不到保留默认 true）。
static CONFIG_VALUE: AtomicBool = AtomicBool::new(true);
static CONFIG_LOADED: Once = Once::new();

/// 只读地取 `filter.regexFallback`：直接读 `config.json`，**不建目录、不写盘**。
///
/// 不用 `ConfigStore::load()` 是因为它首次启动会写默认配置——这里只需要一个开关，
/// 不该有落盘副作用。
fn read_config_value() -> Result<bool, String> {
    let dir = zen_core::paths::config_dir().map_err(|e| e.to_string())?;
    let path = dir.join("config.json");
    let data = std::fs::read_to_string(&path)
        .map_err(|e| format!("读 {} 失败：{}", path.display(), e))?;
    let cfg: zen_core::config::Config = serde_json::from_str(&data)
        .map_err(|e| format!("解析 {} 失败：{}", path.display(), e))?;
    Ok(cfg.filter.regex_fallback)
}

/// 首次调用时读一次开关；规则30 要求自报生效值与来源。
fn load_config_once() {
    CONFIG_LOADED.call_once(|| match read_config_value() {
        Ok(value) => {
            CONFIG_VALUE.store(value, Ordering::SeqCst);
            zen_core::zlog_info!(
                "regex_fallback 生效值={} 来源=config（键 filter.regexFallback；默认开，可关）",
                if value { "on" } else { "off" }
            );
        }
        Err(err) => {
            // 防御: 配置读不到时不能让兜底整体失效（否则 20 条规则又静默丢失）| 依据: crates/zen-core/src/paths.rs:63 配置目录可能不可读 | 移除: 引入启动期把开关显式下发的通道后
            zen_core::zlog_warn!(
                "regex_fallback 读配置失败（{}），按默认 on 生效（来源=default）",
                err
            );
        }
    });
}

/// 当前是否启用兜底（配置值，或被 [`set_override`] 覆盖）。
pub fn enabled() -> bool {
    load_config_once();
    match OVERRIDE.load(Ordering::SeqCst) {
        -1 => CONFIG_VALUE.load(Ordering::SeqCst),
        1 => true,
        _ => false,
    }
}

/// 运行时覆盖开关（单测与排障用；`None` 恢复跟随配置）。
pub fn set_override(value: Option<bool>) {
    OVERRIDE.store(
        match value {
            None => -1,
            Some(true) => 1,
            Some(false) => 0,
        },
        Ordering::SeqCst,
    );
}

// ---------------------------------------------------------------------------
// 命中日志：首条 INFO ＋ 默认 DEBUG ＋ 每 N 秒一行聚合（2026-12-09 性能回归修复）
// ---------------------------------------------------------------------------

/// 聚合窗口：窗口结束后的第一笔命中触发一行 INFO 汇总，然后重新开窗。
const SUMMARY_WINDOW: Duration = Duration::from_secs(10);
/// 汇总行保留的样例条数（够定位是哪条规则，不写整条 1–5KB 正则）。
const SAMPLE_LIMIT: usize = 3;
/// 样例行里 `rule` 指纹的最大字节数。
const FINGERPRINT_LIMIT: usize = 48;
/// 样例行里 URL 的最大字节数。
const URL_LIMIT: usize = 96;

/// 一条兜底命中日志的限频/聚合器。
///
/// 为什么需要（2026-12-09 实测，`docs/PERF_RERUN.md`）：默认 INFO 下兜底命中
/// **9.068 条/请求、写盘 100.43 MB/分钟**，8 并发稳态 P95 从旧基线 119.35 ms 恶化到
/// 162.22 ms；同一二进制关掉 INFO 后 P95 回到 109.06 ms——日志本身就是回归来源。
///
/// 现在的口径（三条同时成立）：
/// 1. 逐条明细降为 **DEBUG**（只有 `ZEN_LOG_LEVEL=debug` 才逐条写）；
/// 2. 每个 [`SUMMARY_WINDOW`] 最多写 **一行 INFO 汇总**（窗口内命中数＋样例 3 条）；
/// 3. 进程内**首次**命中仍立即写一条 INFO——不开 DEBUG 也能确认"兜底是否生效"。
///
/// 热路径成本：每命中一个原子自增 ＋ 一次短临界区（8 并发实测 ≤1500 次/秒，可忽略）。
pub struct HitReport {
    hits: AtomicU64,
    emitted: AtomicU64,
    summaries: AtomicU64,
    first_logged: AtomicBool,
    window: Mutex<HitWindow>,
}

struct HitWindow {
    opened: Instant,
    hits: u64,
    samples: Vec<String>,
}

impl Default for HitReport {
    fn default() -> Self {
        Self::new()
    }
}

impl HitReport {
    pub fn new() -> Self {
        Self {
            hits: AtomicU64::new(0),
            emitted: AtomicU64::new(0),
            summaries: AtomicU64::new(0),
            first_logged: AtomicBool::new(false),
            window: Mutex::new(HitWindow {
                opened: Instant::now(),
                hits: 0,
                samples: Vec::new(),
            }),
        }
    }

    /// 累计命中次数。
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// 实际写出的日志行数（首条＋窗口汇总＋DEBUG 明细）。
    ///
    /// 单测用它断言"连续 100 次命中只产出 ≤2 条日志"。
    pub fn emitted_lines(&self) -> u64 {
        self.emitted.load(Ordering::Relaxed)
    }

    /// 已结算的聚合窗口数（窗口是否按时间开合，单测断言用）。
    pub fn window_closures(&self) -> u64 {
        self.summaries.load(Ordering::Relaxed)
    }

    /// 记录一次兜底命中，并按"首条 INFO／逐条 DEBUG／每窗一行汇总"决定写什么。
    pub fn note(&self, rule: &str, url: &str) {
        self.hits.fetch_add(1, Ordering::Relaxed);

        // ③ 进程内首条立即写 INFO：确认"兜底到底生效没有"不需要先开 DEBUG。
        if !self.first_logged.swap(true, Ordering::Relaxed) && zen_core::log::enabled("INFO") {
            let msg = format!(
                "filter=regex_fallback first_hit：进程内首次兜底命中（之后按 {}s 最多一行汇总，逐条明细需 DEBUG）rule={} url={}",
                SUMMARY_WINDOW.as_secs(),
                fingerprint(rule),
                short_url(url)
            );
            zen_core::log::write("INFO", &msg);
            self.emitted.fetch_add(1, Ordering::Relaxed);
        }

        // ① 逐条明细降到 DEBUG（默认 INFO 下不产生任何写盘）。
        if zen_core::log::enabled("DEBUG") {
            let msg = format!(
                "filter=regex_fallback hit：rule={} url={}",
                fingerprint(rule),
                short_url(url)
            );
            zen_core::log::write("DEBUG", &msg);
            self.emitted.fetch_add(1, Ordering::Relaxed);
        }

        // ② 聚合：窗口到期时才写一行汇总。
        let (closed_hits, samples) = {
            let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
            window.hits += 1;
            if window.samples.len() < SAMPLE_LIMIT {
                window
                    .samples
                    .push(format!("rule={} url={}", fingerprint(rule), short_url(url)));
            }
            if window.opened.elapsed() < SUMMARY_WINDOW {
                return;
            }
            let closed = (window.hits, std::mem::take(&mut window.samples));
            window.opened = Instant::now();
            window.hits = 0;
            closed
        };
        self.summaries.fetch_add(1, Ordering::Relaxed);
        if zen_core::log::enabled("INFO") {
            let msg = format!(
                "filter=regex_fallback_summary：近 {}s 兜底命中 {} 条、累计 {} 条；样例 {} 条：{}",
                SUMMARY_WINDOW.as_secs(),
                closed_hits,
                self.hits(),
                samples.len(),
                samples.join(" | ")
            );
            zen_core::log::write("INFO", &msg);
            self.emitted.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// 规则指纹：长度＋前缀。命中规则正文是 1–5KB 的负向前瞻，写全文就是回归本身。
fn fingerprint(rule: &str) -> String {
    if rule.len() <= FINGERPRINT_LIMIT {
        return format!("{:?}({}B)", rule, rule.len());
    }
    let mut cut = FINGERPRINT_LIMIT;
    while !rule.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{:?}…({}B)", &rule[..cut], rule.len())
}

/// URL 截断（长 URL 会把一行汇总撑成几 KB）。
fn short_url(url: &str) -> String {
    if url.len() <= URL_LIMIT {
        return url.to_string();
    }
    let mut cut = URL_LIMIT;
    while !url.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &url[..cut])
}

/// 进程级命中日志器。
static REPORT: once_cell::sync::Lazy<HitReport> = once_cell::sync::Lazy::new(HitReport::new);

/// 记一次兜底命中（计数＋限频日志）。`rule`＝规则原文，`url`＝当前请求 URL。
pub fn note_hit(rule: &str, url: &str) {
    REPORT.note(rule, url);
}

/// 累计命中次数。
pub fn hits() -> u64 {
    REPORT.hits()
}

/// 累计写出的兜底日志行数（诊断用）。
pub fn emitted_lines() -> u64 {
    REPORT.emitted_lines()
}

/// 兜底正则**求值**次数：每跑一次 `fancy-regex` 的 `is_match` 计一次。
///
/// 这是"修饰符前置是否真的省掉昂贵匹配"的观测口径（见 `docs/PERF_OPT.md`）：
/// 前置前每请求 9.068 条命中都伴随一次求值，前置后域名不覆盖的规则不再求值。
static EVALS: AtomicU64 = AtomicU64::new(0);

/// 记一次兜底正则求值（不涉及日志，纯原子自增）。
pub fn record_eval() {
    EVALS.fetch_add(1, Ordering::Relaxed);
}

/// 累计求值次数。
pub fn evals() -> u64 {
    EVALS.load(Ordering::Relaxed)
}

/// 单测串行锁：多个用例会断言全局 [`evals`] 的增量，`cargo test` 并行执行会互踩。
#[cfg(test)]
pub(crate) fn eval_assert_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_RULE: &str = "/^(?!.*(no-such-rule)).*$/$domain=example.com";

    /// 验收项 ①：连续 100 次命中只允许 ≤2 条日志（首条 INFO ＋ 至多一次窗口汇总）。
    #[test]
    fn consecutive_hits_emit_at_most_two_log_lines() {
        let report = HitReport::new();
        for i in 0..100 {
            report.note(SAMPLE_RULE, &format!("http://127.0.0.1/ad/x.js?n={i}"));
        }
        assert_eq!(report.hits(), 100);
        assert!(
            report.emitted_lines() <= 2,
            "连续 100 次命中只允许 ≤2 行日志（首条＋至多一次汇总），实际 {}",
            report.emitted_lines()
        );
        assert_eq!(
            report.window_closures(),
            0,
            "10s 窗口内不得结算（100 次循环远快于窗口）"
        );
    }

    /// 窗口按时间结算：到期后第一笔命中写一行汇总，新窗口未到期不再写。
    #[test]
    fn window_closes_once_per_interval() {
        let report = HitReport::new();
        for _ in 0..5 {
            report.note(SAMPLE_RULE, "http://127.0.0.1/ad/x.js");
        }
        {
            let mut window = report.window.lock().unwrap_or_else(|e| e.into_inner());
            window.opened = Instant::now() - SUMMARY_WINDOW - Duration::from_millis(1);
        }
        report.note(SAMPLE_RULE, "http://127.0.0.1/ad/x.js");
        assert_eq!(report.window_closures(), 1, "过期窗口必须结算一次");
        let after_summary = report.emitted_lines();
        report.note(SAMPLE_RULE, "http://127.0.0.1/ad/x.js");
        assert_eq!(
            report.emitted_lines(),
            after_summary,
            "新窗口未到期不得再写汇总"
        );
    }

    /// 指纹与 URL 截断：长规则不得整条写进日志（回归前单条规则 1–5KB）。
    #[test]
    fn fingerprint_and_url_are_truncated() {
        let long_rule = format!("/^{}$/", "a".repeat(4096));
        let fp = fingerprint(&long_rule);
        assert!(fp.len() < 200, "指纹不得携带整条规则：{} 字节", fp.len());
        assert!(fp.contains("B)"), "指纹要带原长度：{fp}");
        let long_url = format!("http://h/{}", "b".repeat(1024));
        assert!(short_url(&long_url).len() <= URL_LIMIT + 4);
    }
}
