// theme=parity status=active date=2026-12-10
//! 同语料双引擎对拍（Rust 侧测量端，只读、不修改任何生产源码）。
//!
//! 设计依据：`docs/GO_ENGINE_ANATOMY.md` §7（同语料对拍方案）与 `docs/PARITY_HARNESS.md`
//! （本工具的口径定义）。装载走**生产入口** `FilterEngine::add_list_text` → finalize
//! （`compact → apply_badfilters → dedup`，与 `FilterEngine::finalize` 内部同序），
//! 不是探针直插（§7.1 明确禁止探针直插）。
//!
//! 输出一份单行 `PARITY_JSON {...}` 与若干可读行；五指标：
//!   ①存储条数（primary/exceptions/parse_ok/removed）②每规则字节（三种内存口径并列）
//!   ③决策哈希（固定 URL 集合的判定向量；verdict 可跨引擎比、detail 仅同引擎比）
//!   ④装载耗时（预读不计时；解析首行 → finalize 返回）⑤请求耗时 P50/P95。
//!
//! 三种内存口径**并列打印、禁止换算**：
//!   - live_heap      = 计数分配器活跃请求字节（引擎内堆，不含分配器头部/对齐）
//!   - private_ws     = Windows 进程私有字节（`PROCESS_MEMORY_COUNTERS_EX.PrivateUsage`）
//!   - working_set    = Windows 工作集（`WorkingSetSize`）
//!
//! 用法：
//! ```text
//! build.ps1 run --release -p zen-filter --features real-rules --example parity_engine -- \
//!   "<31列表缓存目录>" "<固定URL清单>" [轮数=10] [tag=rust]
//! ```
//! 退出码：0 正常；2 参数/目录读不到。
//!
//! 确定性纪律：计时/内存**绝不进哈希**（DECISION_HASH_GUARD.md:113-116 的教训）；
//! 哈希字段一律「u32 LE 长度 + 字节」，与 Go 侧 `zz_parity_harness_test.go` 同编码。

use std::alloc::{GlobalAlloc, Layout, System};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use http::Method;
use serde_json::json;
use sha2::{Digest, Sha256};
use zen_core::types::{ReqInfo, RequestType};
use zen_filter::{FilterEngine, ZenRulesBackend};

// ---------------------------------------------------------------------------
// 计数分配器：只统计走全局分配器的**请求字节**（与 W2 生产口径同法，见
// docs/W2_MEMORY_DESIGN.md:217 与 crates/zen-filter/examples/rules_mem.rs:26-95）。
// ---------------------------------------------------------------------------
struct CountingAlloc;

static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = System.realloc(ptr, layout, new_size);
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                LIVE.fetch_add(new_size - layout.size(), Ordering::Relaxed);
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn live_heap_bytes() -> usize {
    LIVE.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Windows 进程内存（三种口径并列；只读本进程，不改任何系统设置）。
// ---------------------------------------------------------------------------
#[repr(C)]
#[allow(non_snake_case)]
struct ProcessMemoryCountersEx {
    cb: u32,
    PageFaultCount: u32,
    PeakWorkingSetSize: usize,
    WorkingSetSize: usize,
    QuotaPeakPagedPoolUsage: usize,
    QuotaPagedPoolUsage: usize,
    QuotaPeakNonPagedPoolUsage: usize,
    QuotaNonPagedPoolUsage: usize,
    PagefileUsage: usize,
    PeakPagefileUsage: usize,
    PrivateUsage: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut std::ffi::c_void;
    fn K32GetProcessMemoryInfo(
        process: *mut std::ffi::c_void,
        counters: *mut ProcessMemoryCountersEx,
        cb: u32,
    ) -> i32;
}

/// 返回 (private_usage, working_set_size) 字节；调用失败返回 (0,0) 并在 JSON 里留 0，
/// **不做任何估算/换算**（失败就是失败，宁可 0 也不编数）。
fn win_process_memory() -> (usize, usize) {
    let mut pmc = ProcessMemoryCountersEx {
        cb: std::mem::size_of::<ProcessMemoryCountersEx>() as u32,
        PageFaultCount: 0,
        PeakWorkingSetSize: 0,
        WorkingSetSize: 0,
        QuotaPeakPagedPoolUsage: 0,
        QuotaPagedPoolUsage: 0,
        QuotaPeakNonPagedPoolUsage: 0,
        QuotaNonPagedPoolUsage: 0,
        PagefileUsage: 0,
        PeakPagefileUsage: 0,
        PrivateUsage: 0,
    };
    // SAFETY: 句柄是当前进程伪句柄；pmc 的生命周期覆盖本次调用；cb 按结构体实际大小填写。
    let ok = unsafe {
        let handle = GetCurrentProcess();
        K32GetProcessMemoryInfo(handle, &mut pmc, pmc.cb)
    };
    if ok == 0 {
        return (0, 0);
    }
    (pmc.PrivateUsage, pmc.WorkingSetSize)
}

// ---------------------------------------------------------------------------
// 哈希：SHA-256（清单/URL 清单）与 FNV-1a 64（决策向量）。
// ---------------------------------------------------------------------------
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest.iter() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// FNV-1a 64（与 Go `hash/fnv.New64a()` 同算法；字段编码见 `field()`）。
struct Fnv64(u64);

impl Fnv64 {
    fn new() -> Self {
        Fnv64(0xcbf2_9ce4_8422_2325)
    }

    fn update(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    /// 每个字段写成「u32 LE 长度 + 字节」，不同字段拼不出同一字节流
    /// （与 DECISION_HASH_GUARD.md §3 同编码）。
    fn field(&mut self, text: &str) {
        let len = text.len() as u32;
        self.update(&len.to_le_bytes());
        self.update(text.as_bytes());
    }
}

// ---------------------------------------------------------------------------
// 语料 / URL 清单
// ---------------------------------------------------------------------------
struct CorpusFile {
    name: String,
    bytes: Vec<u8>,
}

/// 收集 `.cache.txt`（按文件名字典序，与 Go 侧 `filepath.WalkDir` 顺序一致）。
fn collect_corpus(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("读不到目录 {}: {e}", dir.display()))?;
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .map(|name| name.to_string_lossy().ends_with(".cache.txt"))
                    .unwrap_or(false)
        })
        .collect();
    files.sort();
    if files.is_empty() {
        return Err(format!("目录里没有 *.cache.txt：{}", dir.display()));
    }
    Ok(files)
}

fn file_stem(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().replace(".cache.txt", ""))
        .unwrap_or_else(|| path.display().to_string())
}

/// 语料文本统计（归一化口径）：trim 后跳过空行与以 `!`/`[`/`#` 开头的注释/指令行，
/// 其余计入规则行。该谓词在 Go 侧逐字相同，用于「每规则字节 − 平均规则文本」归一化。
fn text_stats(text: &str) -> (u64, u64) {
    let mut lines = 0u64;
    let mut bytes = 0u64;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed.as_bytes().first(), Some(b'!') | Some(b'[') | Some(b'#')) {
            continue;
        }
        lines += 1;
        bytes += trimmed.len() as u64;
    }
    (lines, bytes)
}

fn usable_http_url(raw: &str) -> bool {
    match url::Url::parse(raw) {
        Ok(parsed) => {
            matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some()
        }
        Err(_) => false,
    }
}

/// 固定 URL 集合的请求视图：`variant=0` 为 S（子资源），`variant=1` 为 N（顶层导航）。
/// 变体定义对齐 `DECISION_HASH_GUARD.md` §3 与 Go `zz_golden_dump_test.go` 的请求形态。
fn make_req(url: &str, navigation: bool) -> ReqInfo {
    let mut req = ReqInfo::new(Method::GET, url);
    if navigation {
        req.set_header("Sec-Fetch-Dest", "document");
        req.set_header("Sec-Fetch-Mode", "navigate");
        req.set_header("Sec-Fetch-User", "?1");
        req.req_type = RequestType::Document;
    }
    req
}

fn percentile(sorted: &[u64], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() as f64 - 1.0) * fraction).round() as usize;
    sorted[index] as f64 / 1000.0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "用法：parity_engine <31列表缓存目录> <固定URL清单> [轮数=10] [tag=rust]"
        );
        std::process::exit(2);
    }
    let corpus_dir = PathBuf::from(&args[1]);
    let urls_path = PathBuf::from(&args[2]);
    let rounds: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(10);
    let tag = args.get(4).cloned().unwrap_or_else(|| "rust".to_string());
    // 请求耗时只用前 N 个 URL × 2 变体（决策哈希仍用全量）；N 由编排器统一注入，
    // 两侧必须相同才能比 P50/P95。2000 的取值理由见 docs/PARITY_HARNESS.md §3。
    let latency_url_limit: usize = std::env::var("ZEN_PARITY_LATENCY_LIMIT")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|n: &usize| *n > 0)
        .unwrap_or(2000);
    // 可选：把逐请求判定向量落成 TSV（variant\tblock\tredirect\turl），供编排器定位差异。
    let verdict_dump_path = std::env::var("ZEN_PARITY_VERDICTS").ok().filter(|s| !s.is_empty());

    // ---- 1) 预读语料（不计入装载耗时；计时从「解析首行」开始）----
    let files = match collect_corpus(&corpus_dir) {
        Ok(files) => files,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let mut corpus: Vec<CorpusFile> = Vec::with_capacity(files.len());
    let mut corpus_bytes = 0u64;
    let mut raw_lines = 0u64;
    let mut rule_lines = 0u64;
    let mut rule_text_bytes = 0u64;
    for path in &files {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("跳过 {}: {e}", path.display());
                continue;
            }
        };
        corpus_bytes += bytes.len() as u64;
        let text = String::from_utf8_lossy(&bytes);
        raw_lines += text.lines().count() as u64;
        let (lines, text_bytes) = text_stats(&text);
        rule_lines += lines;
        rule_text_bytes += text_bytes;
        corpus.push(CorpusFile {
            name: file_stem(path),
            bytes: bytes.to_vec(),
        });
    }
    if corpus.is_empty() {
        eprintln!("语料全部读取失败：{}", corpus_dir.display());
        std::process::exit(2);
    }

    // ---- 2) 清单哈希：逐文件 sha256 → 汇总（口径与 Go 侧逐字一致）----
    let mut manifest = Sha256::new();
    for file in &corpus {
        let digest = sha256_hex(&file.bytes);
        manifest.update(file.name.as_bytes());
        manifest.update(b"\t");
        manifest.update(digest.as_bytes());
        manifest.update(b"\n");
    }
    let manifest_sha256 = {
        let digest = manifest.finalize();
        let mut out = String::with_capacity(64);
        for byte in digest.iter() {
            let _ = write!(out, "{byte:02x}");
        }
        out
    };

    // ---- 3) 生产装载入口：FilterEngine::add_list_text（每列表独立名）→ finalize ----
    let rules = Arc::new(zen_rules::NetworkRules::new());
    let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(rules.clone())));

    let load_started = Instant::now();
    let mut parse_rules = 0u64;
    let mut parse_exceptions = 0u64;
    let mut parse_errors = 0u64;
    let mut parse_skipped = 0u64;
    let mut cosmetic = 0u64;
    for file in &corpus {
        let text: Cow<'_, str> = String::from_utf8_lossy(&file.bytes);
        let counts = engine.add_list_text(text.as_ref(), &file.name, false);
        parse_rules += counts.rules as u64;
        parse_exceptions += counts.exceptions as u64;
        parse_errors += counts.parse_error_count as u64;
        parse_skipped += counts.skipped as u64;
        cosmetic += counts.cosmetic as u64;
    }
    let load_ms = load_started.elapsed().as_secs_f64() * 1000.0;
    // 预读的语料字节在解析完成后即可释放；内存测量前必须丢，否则会把语料算进引擎堆。
    drop(corpus);

    // finalize：与 FilterEngine::finalize 内部同序（compact → apply_badfilters → dedup），
    // 手动调用是为了拿到 badfilter/dedup 分项返回数（engine.finalize 只打日志）。
    let finalize_started = Instant::now();
    let backend = engine.backend().clone();
    let stored_before_finalize = backend.rule_count();
    backend.compact();
    let badfilter_removed = backend.apply_badfilters() as u64;
    let dedup_removed = backend.dedup() as u64;
    let finalize_ms = finalize_started.elapsed().as_secs_f64() * 1000.0;

    let stored_total = backend.rule_count() as u64;
    let stored_exceptions = rules.exception_rules().len() as u64;
    let stored_primary = stored_total.saturating_sub(stored_exceptions);
    let removed_by_finalize = (stored_before_finalize as u64).saturating_sub(stored_total);
    let parsed_total = parse_rules + parse_exceptions;

    // ---- 4) 三种内存口径并列（测量点：finalize 返回后、URL 清单读入前）----
    let live_heap = live_heap_bytes();
    let (private_ws, working_set) = win_process_memory();
    let per_rule = |bytes: usize| -> f64 {
        if stored_total == 0 {
            0.0
        } else {
            bytes as f64 / stored_total as f64
        }
    };

    // ---- 5) 固定 URL 集合：sha256 + 判定向量（verdict/detail 两个哈希）----
    let urls_bytes = match std::fs::read(&urls_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("读不到 URL 清单 {}: {e}", urls_path.display());
            std::process::exit(2);
        }
    };
    let urls_sha256 = sha256_hex(&urls_bytes);
    let urls_text = String::from_utf8_lossy(&urls_bytes);
    let mut url_specs: Vec<(String, bool)> = Vec::new();
    let mut urls_total = 0u64;
    for line in urls_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        urls_total += 1;
        if !usable_http_url(trimmed) {
            continue;
        }
        url_specs.push((trimmed.to_string(), false));
        url_specs.push((trimmed.to_string(), true));
    }
    let urls_used = (url_specs.len() / 2) as u64;

    let mut verdict = Fnv64::new();
    let mut detail = Fnv64::new();
    let mut blocked = 0u64;
    let mut redirected = 0u64;
    let mut applied_total = 0u64;
    let mut requests = 0u64;
    let mut verdict_dump: Option<std::io::BufWriter<std::fs::File>> =
        match verdict_dump_path.as_deref() {
            Some(path) => match std::fs::File::create(path) {
                Ok(file) => Some(std::io::BufWriter::with_capacity(1 << 20, file)),
                Err(e) => {
                    eprintln!("无法创建判定向量文件 {path}: {e}");
                    std::process::exit(2);
                }
            },
            None => None,
        };
    for (url, navigation) in &url_specs {
        let mut req = make_req(url, *navigation);
        let result = rules.modify_req(&mut req);
        let variant = if *navigation { "N" } else { "S" };
        verdict.field("V");
        verdict.field(variant);
        verdict.field(url);
        verdict.field(if result.should_block { "1" } else { "0" });
        verdict.field(result.redirect_url.as_deref().unwrap_or(""));
        requests += 1;
        if result.should_block {
            blocked += 1;
        }
        if result.redirect_url.is_some() {
            redirected += 1;
        }
        applied_total += result.applied.len() as u64;
        for rule in &result.applied {
            detail.field("R");
            detail.field(rule.raw());
            detail.field(rule.filter_name().unwrap_or(""));
        }
        detail.field("V");
        detail.field(variant);
        detail.field(url);
        detail.field(if result.should_block { "1" } else { "0" });
        detail.field(result.redirect_url.as_deref().unwrap_or(""));
        if let Some(writer) = verdict_dump.as_mut() {
            use std::io::Write as _;
            let _ = writeln!(
                writer,
                "{variant}\t{}\t{}\t{url}",
                if result.should_block { 1 } else { 0 },
                result.redirect_url.as_deref().unwrap_or("")
            );
        }
    }
    if let Some(mut writer) = verdict_dump.take() {
        use std::io::Write as _;
        if let Err(e) = writer.flush() {
            eprintln!("写判定向量失败: {e}");
            std::process::exit(2);
        }
    }
    let verdict_hash = format!("{:016x}", verdict.0);
    let detail_hash = format!("{:016x}", detail.0);

    // ---- 6) 请求耗时 P50/P95（单线程；固定前 N 个 URL × 2 变体、轮数固定；含输入构造）----
    let latency_specs = if latency_url_limit.saturating_mul(2) < url_specs.len() {
        &url_specs[..latency_url_limit * 2]
    } else {
        &url_specs[..]
    };
    let mut samples: Vec<u64> = Vec::with_capacity(rounds * latency_specs.len());
    let mut checksum = 0u64; // 防优化：累计 applied 数，确保调用不可被消除
    for _ in 0..rounds {
        for (url, navigation) in latency_specs {
            let started = Instant::now();
            let mut req = make_req(url, *navigation);
            let result = rules.modify_req(&mut req);
            samples.push(started.elapsed().as_nanos() as u64);
            checksum += result.applied.len() as u64;
        }
    }
    let mut sorted = samples.clone();
    sorted.sort_unstable();
    let mean_us = if samples.is_empty() {
        0.0
    } else {
        samples.iter().sum::<u64>() as f64 / samples.len() as f64 / 1000.0
    };
    let p50_us = percentile(&sorted, 0.50);
    let p95_us = percentile(&sorted, 0.95);
    let sample_count = samples.len() as u64;

    // ---- 7) 输出：单行 JSON（CI 用）+ 可读行 ----
    let avg_rule_text = if rule_lines == 0 {
        0.0
    } else {
        rule_text_bytes as f64 / rule_lines as f64
    };
    let json = json!({
        "engine": "rust",
        "tag": tag,
        "corpus_dir": corpus_dir.display().to_string(),
        "corpus_files": files.len(),
        "corpus_bytes": corpus_bytes,
        "corpus_manifest_sha256": manifest_sha256,
        "corpus_raw_lines": raw_lines,
        "corpus_rule_lines": rule_lines,
        "corpus_rule_text_bytes": rule_text_bytes,
        "corpus_avg_rule_text_bytes": avg_rule_text,
        "urls_path": urls_path.display().to_string(),
        "urls_sha256": urls_sha256,
        "urls_total": urls_total,
        "urls_used": urls_used,
        "counts": {
            "parsed_primary": parse_rules,
            "parsed_exceptions": parse_exceptions,
            "parsed_total": parsed_total,
            "parse_errors": parse_errors,
            "skipped": parse_skipped,
            "cosmetic": cosmetic,
            "stored_before_finalize": stored_before_finalize as u64,
            "stored_primary": stored_primary,
            "stored_exceptions": stored_exceptions,
            "stored_total": stored_total,
            "removed_by_finalize": removed_by_finalize,
            "badfilter_removed": badfilter_removed,
            "dedup_removed": dedup_removed,
        },
        "timings_ms": {
            "load": load_ms,
            "finalize": finalize_ms,
            "total": load_ms + finalize_ms,
        },
        "memory_3": {
            "live_heap_bytes": live_heap,
            "private_workingset_bytes": private_ws,
            "workingset_bytes": working_set,
        },
        "bytes_per_rule_3": {
            "live_heap": per_rule(live_heap),
            "private_workingset": per_rule(private_ws),
            "workingset": per_rule(working_set),
        },
        "decision": {
            "verdict_hash": verdict_hash,
            "detail_hash": detail_hash,
            "requests": requests,
            "blocked": blocked,
            "redirected": redirected,
            "applied": applied_total,
            "verdict_dump": verdict_dump_path,
        },
        "latency_us": {
            "p50": p50_us,
            "p95": p95_us,
            "mean": mean_us,
            "samples": sample_count,
            "rounds": rounds as u64,
            "url_limit": latency_specs.len() as u64 / 2,
            "checksum": checksum,
        },
    });
    println!("PARITY_JSON {}", serde_json::to_string(&json).unwrap());

    println!(
        "RUST COUNT files={} bytes={} manifest={} stored={}p+{}e parse_errors={} badfilter={} dedup={}",
        files.len(),
        corpus_bytes,
        manifest_sha256,
        stored_primary,
        stored_exceptions,
        parse_errors,
        badfilter_removed,
        dedup_removed
    );
    println!(
        "RUST MEM live_heap={:.1}MB private_ws={:.1}MB working_set={:.1}MB per_rule_live={:.1}B units=stored_total",
        live_heap as f64 / 1048576.0,
        private_ws as f64 / 1048576.0,
        working_set as f64 / 1048576.0,
        per_rule(live_heap)
    );
    println!(
        "RUST TIME load={load_ms:.0}ms finalize={finalize_ms:.0}ms total={:.0}ms",
        load_ms + finalize_ms
    );
    println!(
        "RUST DECISION requests={requests} blocked={blocked} redirected={redirected} applied={applied_total} verdict={verdict_hash} detail={detail_hash}"
    );
    println!(
        "RUST LATENCY samples={sample_count} rounds={rounds} p50={p50_us:.2}us p95={p95_us:.2}us mean={mean_us:.2}us"
    );
}
