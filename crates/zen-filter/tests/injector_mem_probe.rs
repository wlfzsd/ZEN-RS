// theme=memory status=active date=2026-12-11
#![cfg(feature = "real-rules")]
//! **注入器层内存解剖探针**（zen-filter 侧，只读、不联网、不改源码行为）。
//!
//! 回答三个问题：
//! 1. 整机 live_heap 里「注入器层」到底是多少：用**同一进程、同一语料、同一计数分配器**
//!    分别量 `FilterEngine` 全量 / `FilterEngine` 去掉注入器行 / 注入器单独 / `NetworkRules`
//!    单独，四者互相减法，避免跨探针、跨版本、跨语料相减（`docs/ENGINE_AB_VS_GO.md:68`
//!    明确记着 219 MB 是差分值、注入器本体未解剖）。
//! 2. 注入器内部按类别拆账：cosmetic / extended / scriptlet / css-js 每类用独立注入器
//!    各装一遍，逐类实测量；再按 `HostMatcher` 的存储模型做结构估算（条目数/段数/
//!    字符数/data 副本），把「结构头」与「文本副本」分开。
//! 3. 重复存储：`HostMatcher::add_primary_rule` 对每个模式同时插 `pattern` 与
//!    `*.pattern` 两条（`crates/zen-filter/src/hostmatch.rs:98-106`），data 随之 clone
//!    （`hostmatch.rs:101-106` 的 `data.clone()`）；scriptlet 同时存 `args` 与
//!    `canonical`（`crates/zen-filter/src/scriptlets.rs:374-379`）。
//!
//! 运行（release 必需；debug 慢一个数量级）：
//! ```text
//! pwsh -NoProfile -File build.ps1 test -p zen-filter --release --features real-rules \
//!   --test injector_mem_probe -- --ignored --nocapture --test-threads=1
//! ```
//! 环境变量：
//! - `ZEN_MEM_LISTS`：语料目录（默认 `..\..\..\测试临时\engine-adv\corpus-app11`，
//!   与 `docs/ENGINE_AB_VS_GO.md` 同一批 11 个 `*.cache.txt`）；
//! - `ZEN_INJ_JSON`：把一行 `INJ_JSON` 额外写盘（默认不写）。
//!
//! 口径：`live_heap` = `#[global_allocator]` 计数的**请求字节**（不含分配器头/对齐）；
//! 与 `examples/parity_engine.rs` / `crates/zen-rules/tests/mem_budget_probe.rs` 同法。

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use zen_filter::{
    has_extended_pseudo_class, is_scriptlet_rule, parse_scriptlet_rule, scan_stream,
    split_cosmetic_rule, CosmeticInjector, CosmeticKind, FilterEngine, ZenRulesBackend,
};

// ---------------------------------------------------------------------------
// 计数分配器
// ---------------------------------------------------------------------------
struct CountingAlloc;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK_MAX: AtomicUsize = AtomicUsize::new(0);

fn bump_peak(current: usize) {
    PEAK_MAX.fetch_max(current, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let current = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            bump_peak(current);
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
            let current = if new_size >= layout.size() {
                LIVE.fetch_add(new_size - layout.size(), Ordering::Relaxed) + new_size - layout.size()
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed) - (layout.size() - new_size)
            };
            bump_peak(current);
        }
        new_ptr
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn live() -> usize {
    LIVE.load(Ordering::Relaxed)
}

fn mb(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

// ---------------------------------------------------------------------------
// 语料
// ---------------------------------------------------------------------------
fn default_lists_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("测试临时")
        .join("engine-adv")
        .join("corpus-app11")
}

fn env_path(key: &str, default: PathBuf) -> PathBuf {
    match std::env::var_os(key) {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => default,
    }
}

fn collect_cache_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => panic!("读不到语料目录 {}：{error}", dir.display()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_cache_txt = path
            .file_name()
            .map(|name| name.to_string_lossy().ends_with(".cache.txt"))
            .unwrap_or(false);
        if path.is_file() && is_cache_txt {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn list_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().replace(".cache.txt", ""))
        .unwrap_or_else(|| path.display().to_string())
}

fn read_corpus(files: &[PathBuf]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::with_capacity(files.len());
    for path in files {
        match std::fs::read(path) {
            Ok(bytes) => out.push((list_name(path), bytes)),
            Err(error) => eprintln!("跳过 {}：{error}", path.display()),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 与 FilterEngine::add_list_text 同一条行预处理：scan_stream 的 kept 行
// ---------------------------------------------------------------------------
fn kept_lines(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let scan = scan_stream(&text, None);
    scan.kept.iter().map(|line| line.text.clone()).collect()
}

/// mem_budget_probe 的跳过口径（网络规则只吃非元素隐藏行）。
fn is_skippable(line: &str) -> bool {
    if line.is_empty() || line.starts_with('!') || line.starts_with('[') || line.starts_with('#') {
        return true;
    }
    line.contains("##")
        || line.contains("#@")
        || line.contains("#$")
        || line.contains("#?")
        || line.contains("#%")
}

// ---------------------------------------------------------------------------
// 注入器分行：与 src/injector.rs:233-321 的 match 一一对应
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
enum Cat {
    Cosmetic,
    Extended,
    Scriptlet,
    CssJs,
}

const CATS: [Cat; 4] = [Cat::Cosmetic, Cat::Extended, Cat::Scriptlet, Cat::CssJs];

impl Cat {
    fn name(self) -> &'static str {
        match self {
            Cat::Cosmetic => "cosmetic",
            Cat::Extended => "extended",
            Cat::Scriptlet => "scriptlet",
            Cat::CssJs => "css_js",
        }
    }
}

fn classify(line: &str) -> Option<Cat> {
    if is_scriptlet_rule(line) {
        return Some(Cat::Scriptlet);
    }
    let Some((kind, _marker, _host, body)) = split_cosmetic_rule(line) else {
        return None;
    };
    let ext = has_extended_pseudo_class(body);
    Some(match kind {
        CosmeticKind::Primary
        | CosmeticKind::Exception
        | CosmeticKind::ExtendedPrimary
        | CosmeticKind::ExtendedException => {
            if ext {
                Cat::Extended
            } else {
                Cat::Cosmetic
            }
        }
        CosmeticKind::ExtendedInjectionPrimary | CosmeticKind::ExtendedInjectionException => {
            Cat::Extended
        }
        CosmeticKind::CssInjectionPrimary
        | CosmeticKind::CssInjectionException
        | CosmeticKind::JsPrimary
        | CosmeticKind::JsException => Cat::CssJs,
    })
}

// ---------------------------------------------------------------------------
// 结构估算：镜像 HostMatcher 的存储模型（hostmatch.rs:48-62 / 98-129 / 223-238）
// ---------------------------------------------------------------------------
#[derive(Default, Debug, Clone)]
struct Est {
    rules_primary: usize,
    rules_exception: usize,
    /// `PatternEntry` 条数（含 `*.pattern` 自动变体）。
    entries: usize,
    /// 其中由 `add_wildcard_variant` 自动补出来的条数。
    wildcard_extra: usize,
    /// 模式段（String）总数。
    segments: usize,
    /// 模式段文本字节合计。
    segment_text: usize,
    /// 每个条目里 data 的**副本**字节合计（同一规则多模式/多变体各存一份）。
    data_copies_bytes: usize,
    data_copies: usize,
    generic: usize,
    generic_exceptions: usize,
}

impl Est {
    /// 估算的活堆字节：条目结构 + 段 String 头 + 段文本 + data 副本文本。
    fn bytes(&self, t_size: usize) -> usize {
        self.entries * t_size
            + self.segments * size_of::<String>()
            + self.segment_text
            + self.data_copies_bytes
            + self.generic * t_size
            + self.generic_exceptions * t_size
    }

    fn merge(&mut self, other: &Est) {
        self.rules_primary += other.rules_primary;
        self.rules_exception += other.rules_exception;
        self.entries += other.entries;
        self.wildcard_extra += other.wildcard_extra;
        self.segments += other.segments;
        self.segment_text += other.segment_text;
        self.data_copies_bytes += other.data_copies_bytes;
        self.data_copies += other.data_copies;
        self.generic += other.generic;
        self.generic_exceptions += other.generic_exceptions;
    }
}

/// 把一条规则的域名模式串按 `HostMatcher::add_primary_rule` 的语义展开。
fn expand_patterns(patterns: &str, exception: bool, data_len: usize, est: &mut Est) {
    fn add_entry(pattern: &str, data_len: usize, est: &mut Est) {
        let parts: Vec<&str> = pattern.split('.').collect();
        est.entries += 1;
        est.segments += parts.len();
        est.segment_text += parts.iter().map(|p| p.len()).sum::<usize>();
        est.data_copies += 1;
        est.data_copies_bytes += data_len;
    }
    if patterns.is_empty() {
        if exception {
            est.generic_exceptions += 1;
        } else {
            est.generic += 1;
            est.data_copies += 1;
            est.data_copies_bytes += data_len;
        }
        return;
    }
    let all_tilde = patterns.split(',').all(|p| p.starts_with('~'));
    if !exception && all_tilde {
        est.generic += 1;
        est.data_copies += 1;
        est.data_copies_bytes += data_len;
    }
    for pattern in patterns.split(',') {
        let bare = pattern.strip_prefix('~').unwrap_or(pattern);
        add_entry(bare, data_len, est);
        if !bare.starts_with("*.") {
            est.entries += 1;
            est.wildcard_extra += 1;
            est.segments += bare.split('.').count() + 1;
            est.segment_text += bare.split('.').map(|p| p.len()).sum::<usize>() + 1;
            est.data_copies += 1;
            est.data_copies_bytes += data_len;
        }
    }
}

// ---------------------------------------------------------------------------
// 探针主流程
// ---------------------------------------------------------------------------
#[test]
#[ignore = "内存解剖探针：手动跑，--ignored --nocapture"]
fn injector_mem_probe() {
    let lists_dir = env_path("ZEN_MEM_LISTS", default_lists_dir());
    if !lists_dir.is_dir() {
        eprintln!(
            "SKIP injector_mem_probe：语料目录不存在 {}（用 ZEN_MEM_LISTS 覆盖）",
            lists_dir.display()
        );
        return;
    }
    let files = collect_cache_files(&lists_dir);
    if files.is_empty() {
        eprintln!(
            "SKIP injector_mem_probe：目录里没有 *.cache.txt：{}",
            lists_dir.display()
        );
        return;
    }

    println!("PROBE injector-mem dir={}", lists_dir.display());
    println!(
        "SIZES String={} ScriptletCall={}",
        size_of::<String>(),
        size_of::<zen_filter::ScriptletCall>(),
    );
    const PATTERN_ENTRY_STRING: usize = 24 + 24; // PatternEntry<String>
    const PATTERN_ENTRY_CALL: usize = 24 + 48; // PatternEntry<ScriptletCall>

    let corpus = read_corpus(&files);
    let corpus_bytes: usize = corpus.iter().map(|(_, bytes)| bytes.len()).sum();
    println!("CORPUS files={} bytes={}", corpus.len(), corpus_bytes);

    // ---- 0) 预热：把 Lazy 正则等一次性分配打掉，别算进任何阶段 ----
    {
        let warm = CosmeticInjector::new();
        let _ = warm.add_rule("example.com##.ad", false);
        let _ = warm.add_rule("example.com##+js(set, a, b)", false);
        let _ = warm.add_rule("example.com#?#div:has-text(x)", false);
        let _ = has_extended_pseudo_class("div:has-text(x)");
        let _ = is_scriptlet_rule("example.com##+js(set, a, b)");
        let _ = parse_scriptlet_rule("example.com##+js(set, a, b)");
        let _ = split_cosmetic_rule("example.com##.ad");
    }
    println!("WARM live={}", live());

    // ---- 1) 注入器整体（同一注入器吃全部 kept 行）----
    let mut total_kept = 0usize;
    let injector_all;
    {
        let base = live();
        let started = Instant::now();
        let injector = CosmeticInjector::new();
        for (_name, bytes) in &corpus {
            for line in kept_lines(bytes) {
                total_kept += 1;
                let _ = injector.add_rule(&line, false);
            }
        }
        injector_all = live().saturating_sub(base);
        println!(
            "INJ_ALL live={} ms={} kept_lines={} cosmetic={} extended={} scriptlet={} unknown_scriptlet={}",
            injector_all,
            started.elapsed().as_millis(),
            total_kept,
            injector.cosmetic_rule_count(),
            injector.extended_rule_count(),
            injector.scriptlet_rule_count(),
            injector.unknown_scriptlet_rule_count()
        );
    }
    println!("INJ_ALL_DROPPED live={}", live());

    // ---- 2) 按类别逐类装一遍（每类一个独立注入器，互不干扰）----
    let mut cat_lines: BTreeMap<Cat, usize> = BTreeMap::new();
    let mut cat_bytes: BTreeMap<Cat, usize> = BTreeMap::new();
    let mut estimates: BTreeMap<Cat, Est> = BTreeMap::new();
    for cat in CATS {
        // 结构统计（与内存测量分开跑，避免统计分配污染基线）
        let mut fed = 0usize;
        let mut est = Est::default();
        for (_name, bytes) in &corpus {
            for line in kept_lines(bytes) {
                if classify(&line) != Some(cat) {
                    continue;
                }
                fed += 1;
                if cat == Cat::Scriptlet {
                    if let Some(Ok(parsed)) = parse_scriptlet_rule(&line) {
                        let canonical = zen_filter::encode_args(&parsed.args).unwrap_or_default();
                        let data_len =
                            canonical.len() + parsed.args.iter().map(|a| a.len()).sum::<usize>();
                        if parsed.exception {
                            est.rules_exception += 1;
                        } else {
                            est.rules_primary += 1;
                        }
                        est.data_copies += 1;
                        est.data_copies_bytes += data_len;
                        expand_patterns(&parsed.hostname_patterns, parsed.exception, data_len, &mut est);
                    }
                } else {
                    let Some((kind, _marker, host, body)) = split_cosmetic_rule(&line) else {
                        continue;
                    };
                    let exception = matches!(
                        kind,
                        CosmeticKind::Exception
                            | CosmeticKind::ExtendedException
                            | CosmeticKind::ExtendedInjectionException
                            | CosmeticKind::CssInjectionException
                            | CosmeticKind::JsException
                    );
                    if exception {
                        est.rules_exception += 1;
                    } else {
                        est.rules_primary += 1;
                    }
                    expand_patterns(host, exception, body.len(), &mut est);
                }
            }
        }
        estimates.insert(cat, est);
        cat_lines.insert(cat, fed);

        let base = live();
        let started = Instant::now();
        let injector = CosmeticInjector::new();
        for (_name, bytes) in &corpus {
            for line in kept_lines(bytes) {
                if classify(&line) != Some(cat) {
                    continue;
                }
                let _ = injector.add_rule(&line, false);
            }
        }
        let used = live().saturating_sub(base);
        cat_bytes.insert(cat, used);
        println!(
            "INJ_CAT {} live={} ms={} fed={} stored_cosmetic={} stored_extended={} stored_scriptlet={} css_js_rules={}",
            cat.name(),
            used,
            started.elapsed().as_millis(),
            fed,
            injector.cosmetic_rule_count(),
            injector.extended_rule_count(),
            injector.scriptlet_rule_count(),
            injector.css_rule_count() + injector.js_rule_count()
        );
    }
    println!("INJ_CAT_DROPPED live={}", live());

    for cat in CATS {
        let est = &estimates[&cat];
        let measured = cat_bytes[&cat];
        let t_size = if cat == Cat::Scriptlet {
            PATTERN_ENTRY_CALL
        } else {
            PATTERN_ENTRY_STRING
        };
        let estimated = est.bytes(t_size);
        let rules = est.rules_primary + est.rules_exception;
        println!(
            "STRUCT {} fed={} rules={}+{} entries={} wildcard_extra={} segments={} segment_text={} data_copies={} data_copy_bytes={} generic={}+{} est={} measured={} residual={} est_per_rule={:.0}",
            cat.name(),
            cat_lines[&cat],
            est.rules_primary,
            est.rules_exception,
            est.entries,
            est.wildcard_extra,
            est.segments,
            est.segment_text,
            est.data_copies,
            est.data_copies_bytes,
            est.generic,
            est.generic_exceptions,
            estimated,
            measured,
            measured as i64 - estimated as i64,
            if rules > 0 { measured as f64 / rules as f64 } else { 0.0 }
        );
    }

    // ---- 3) FilterEngine 全量（与 parity_engine 同序）----
    let engine_live;
    let engine_peak;
    let engine_rules;
    {
        let base = live();
        PEAK_MAX.store(live(), Ordering::Relaxed);
        let started = Instant::now();
        let rules = Arc::new(zen_rules::NetworkRules::new());
        let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(rules.clone())));
        for (name, bytes) in &corpus {
            let text = String::from_utf8_lossy(bytes);
            engine.add_list_text(text.as_ref(), name, false);
        }
        let load_after = live().saturating_sub(base);
        let load_ms = started.elapsed().as_millis();
        let backend = engine.backend().clone();
        backend.compact();
        backend.apply_badfilters();
        backend.dedup();
        engine_live = live().saturating_sub(base);
        engine_peak = PEAK_MAX.load(Ordering::Relaxed).saturating_sub(base);
        engine_rules = backend.rule_count();
        println!(
            "ENGINE live={} peak={} load_after={} load_ms={} rules={} cosmetic={} scriptlet={} extended={}",
            engine_live,
            engine_peak,
            load_after,
            load_ms,
            engine_rules,
            engine.injector().cosmetic_rule_count(),
            engine.injector().scriptlet_rule_count(),
            engine.injector().extended_rule_count()
        );
    }
    println!("ENGINE_DROPPED live={}", live());

    // ---- 4) FilterEngine 去掉注入器负责的行（等价"zen-rules 经引擎路径"）----
    let engine_noinj_live;
    let engine_noinj_rules;
    {
        let base = live();
        PEAK_MAX.store(live(), Ordering::Relaxed);
        let started = Instant::now();
        let rules = Arc::new(zen_rules::NetworkRules::new());
        let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(rules.clone())));
        let mut skipped = 0usize;
        for (name, bytes) in &corpus {
            let text = String::from_utf8_lossy(bytes);
            let scan = scan_stream(&text, None);
            for line in &scan.kept {
                if classify(&line.text).is_some() {
                    skipped += 1;
                    continue;
                }
                let _ = engine.add_rule_line(&line.text, name, false);
            }
        }
        let backend = engine.backend().clone();
        backend.compact();
        backend.apply_badfilters();
        backend.dedup();
        engine_noinj_live = live().saturating_sub(base);
        engine_noinj_rules = backend.rule_count();
        println!(
            "ENGINE_NO_INJECTOR live={} ms={} skipped_lines={} rules={}",
            engine_noinj_live,
            started.elapsed().as_millis(),
            skipped,
            engine_noinj_rules
        );
    }
    println!("ENGINE_NOINJ_DROPPED live={}", live());

    // ---- 5) NetworkRules 直装（mem_budget_probe 口径）----
    let zenrules_live;
    let zenrules_rules;
    {
        let base = live();
        PEAK_MAX.store(live(), Ordering::Relaxed);
        let started = Instant::now();
        let rules = zen_rules::NetworkRules::new();
        for (name, bytes) in &corpus {
            let text = String::from_utf8_lossy(bytes);
            for raw in text.lines() {
                let line = raw.trim_start_matches('\u{feff}').trim();
                if is_skippable(line) {
                    continue;
                }
                let _ = rules.parse_rule(line, Some(name));
            }
        }
        rules.compact();
        rules.apply_badfilters();
        rules.dedup();
        zenrules_live = live().saturating_sub(base);
        zenrules_rules = rules.rule_count();
        println!(
            "ZENRULES live={} ms={} rules={}",
            zenrules_live,
            started.elapsed().as_millis(),
            zenrules_rules
        );
    }
    println!("ZENRULES_DROPPED live={}", live());

    // ---- 6) 对账 ----
    let injector_effective = engine_live as i64 - engine_noinj_live as i64;
    let inj_all: usize = cat_bytes.values().sum();
    let cross = engine_noinj_live as i64 - zenrules_live as i64;
    println!(
        "RECON engine={:.1}MB engine_no_injector={:.1}MB injector_effective={:.1}MB injector_sum_categories={:.1}MB injector_residual={:.1}MB zenrules_direct={:.1}MB engine_vs_zenrules={:.1}MB",
        mb(engine_live),
        mb(engine_noinj_live),
        mb(injector_effective.max(0) as usize),
        mb(inj_all),
        mb((injector_effective - inj_all as i64).max(0) as usize),
        mb(zenrules_live),
        mb(cross.max(0) as usize)
    );
    println!(
        "RECON2 engine_live - zenrules_direct = {:.1}MB（docs/ENGINE_AB_VS_GO.md:35 记 219.0MB）",
        mb(engine_live.saturating_sub(zenrules_live))
    );
    println!(
        "RECON3 injector_all_measured={:.1}MB injector_per_stored_rule={:.0}B",
        mb(injector_all),
        if total_kept > 0 { injector_all as f64 / total_kept as f64 } else { 0.0 }
    );

    if let Some(path) = std::env::var_os("ZEN_INJ_JSON") {
        let mut cats = String::new();
        for cat in CATS {
            if !cats.is_empty() {
                cats.push(',');
            }
            cats.push_str(&format!("\"{}\":{}", cat.name(), cat_bytes[&cat]));
        }
        let json = format!(
            "{{\"probe\":\"injector-mem\",\"files\":{},\"corpus_bytes\":{},\"kept_lines\":{},\"injector_all\":{},\"injector_categories\":{{{}}},\"engine\":{},\"engine_peak\":{},\"engine_no_injector\":{},\"engine_rules\":{},\"engine_no_injector_rules\":{},\"zenrules\":{},\"zenrules_rules\":{}}}",
            corpus.len(),
            corpus_bytes,
            total_kept,
            injector_all,
            cats,
            engine_live,
            engine_peak,
            engine_noinj_live,
            engine_rules,
            engine_noinj_rules,
            zenrules_live,
            zenrules_rules
        );
        println!("INJ_JSON {json}");
        if let Some(path) = path.to_str() {
            let _ = std::fs::write(path, format!("{json}\n"));
        }
    }
}