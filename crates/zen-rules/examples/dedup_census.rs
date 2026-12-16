// theme=w3-dedup status=oneoff date=2026-12-12
//! 覆盖去重（"吞并"）目的与收益 census：只读缓存语料，不联网、不改引擎。
//!
//! 与 `dedup_scan.rs` 的关键区别：本工具走**真实装载链**（`NetworkRules::parse_rule`
//! → `apply_badfilters` → `dedup`），条数可与引擎 `dedup_breakdown()` 逐项交叉核对，
//! 不是"离线估算"。覆盖去重的分组统计对**引擎当次看到的同一批规则**复刻
//! `dedup.rs::coverage_dedup_store` 的两趟算法，只多记"谁吞了它"。
//!
//! 三层口径：
//!   L1 跨列表完全重复（引擎 `cross_list_merged` + `line_duplicate_merged`）
//!   L2 覆盖去重（按 `CoverageKind` × 签名 × 存储 × 同域/祖先分层）
//!   L3 `$badfilter` 否决（"本来可删但 owner 被 badfilter 摘除"）
//!
//! 用法：
//! ```text
//! build.ps1 run --release -p zen-rules --example dedup_census -- <缓存目录> [urls.txt] [url样本数]
//! ```
//!
//! 字节口径三档都给，禁拿单一档冒充"省了多少"：
//!   `lean`  = Rule 壳 + Arc 头 + 存槽指针 + 原文（下界，不含树/索引/分配器头）
//!   `avg714`= 同语料实测 `live/rule=714.3B` 外推（上界，见 docs/W3_DEDUP.md §3）
//!   `text`  = 被删规则原文长度之和（精确）

use std::collections::{HashMap, HashSet};

use zen_rules::dedup::{coverage_info_ref, CoverageKind};
use zen_rules::rule::pattern_matches;
use zen_rules::{NetworkRules, Rule};

// ---- 计数分配器（只在 `mem` 模式下有意义；普通模式只多两次原子操作）----
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let now = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let out = System.realloc(ptr, layout, new_size);
        if !out.is_null() {
            if new_size >= layout.size() {
                let grow = new_size - layout.size();
                let now = LIVE.fetch_add(grow, Ordering::Relaxed) + grow;
                PEAK.fetch_max(now, Ordering::Relaxed);
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        out
    }
}

#[global_allocator]
static GLOBAL_COUNTING: Counting = Counting;

/// 覆盖签名（与 `dedup.rs::CoverageSignature` 三位一一对应）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
struct SigKey {
    document: bool,
    all: bool,
    important: bool,
}

struct Info {
    kind: CoverageKind,
    domain: String,
    sig: SigKey,
    labels: usize,
}

/// 一条规则的判定输入（借用引擎里那条 `Rule`，不复制规则对象）。
struct View<'a> {
    rule: &'a Rule,
    raw_len: usize,
    info: Option<Info>,
}

/// 一条被判定的删除：谁吞了它、怎么吞的。
#[derive(Clone, Copy)]
struct Drop {
    coverer: usize,
    same_domain: bool,
    hops: usize,
}

fn kind_name(kind: CoverageKind) -> &'static str {
    match kind {
        CoverageKind::PureCaret => "PureCaret",
        CoverageKind::PureBare => "PureBare",
        CoverageKind::DomainRest => "DomainRest",
    }
}

fn sig_name(sig: SigKey) -> String {
    format!(
        "doc{}all{}imp{}",
        sig.document as u8, sig.all as u8, sig.important as u8
    )
}

fn rule_id(rule: &Rule) -> usize {
    rule as *const Rule as usize
}

/// 真标签后缀祖先（近→远，与 `dedup.rs::Ancestors` 同序）。
fn ancestors(domain: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = domain;
    while let Some(index) = rest.find('.') {
        let tail = &rest[index + 1..];
        if tail.is_empty() {
            break;
        }
        out.push(tail);
        rest = tail;
    }
    out
}

fn build_views<'a>(rules: &[&'a Rule]) -> Vec<View<'a>> {
    rules
        .iter()
        .map(|rule| View {
            rule,
            raw_len: rule.raw().len(),
            info: coverage_info_ref(rule).map(|info| Info {
                kind: info.kind,
                domain: info.domain.to_string(),
                sig: SigKey {
                    document: info.signature.document,
                    all: info.signature.all,
                    important: info.signature.important,
                },
                labels: info.domain.split('.').count(),
            }),
        })
        .collect()
}

/// 逐条复刻 `dedup.rs::coverage_dedup_store` 的两趟算法，额外返回"谁吞了它"。
///
/// `skip_owner`：不许作为 owner 登记（L3 上界口径用；正常情况下为空）。
/// `skip_child`：不作为判定对象（引擎里已被 badfilter 摘除，根本不在 store 里）。
fn resolve(
    views: &[View<'_>],
    skip_owner: &HashSet<usize>,
    skip_child: &HashSet<usize>,
) -> Vec<Option<Drop>> {
    let mut caret: HashMap<(SigKey, String), usize> = HashMap::new();
    let mut bare: HashMap<(SigKey, String), usize> = HashMap::new();

    for (index, view) in views.iter().enumerate() {
        let Some(info) = view.info.as_ref() else { continue };
        if skip_owner.contains(&rule_id(view.rule)) {
            continue;
        }
        match info.kind {
            CoverageKind::PureCaret => {
                caret
                    .entry((info.sig, info.domain.clone()))
                    .or_insert(index);
            }
            CoverageKind::PureBare => {
                bare.entry((info.sig, info.domain.clone())).or_insert(index);
            }
            CoverageKind::DomainRest => {}
        }
    }

    let mut out: Vec<Option<Drop>> = vec![None; views.len()];
    for (index, view) in views.iter().enumerate() {
        let Some(info) = view.info.as_ref() else { continue };
        if skip_child.contains(&rule_id(view.rule)) {
            continue;
        }
        let sig = info.sig;
        let domain = info.domain.clone();
        let same_key =
            |map: &HashMap<(SigKey, String), usize>| map.get(&(sig, domain.clone())).copied();
        let anc = ancestors(&info.domain);
        let hit_anc = |map: &HashMap<(SigKey, String), usize>| -> Option<(usize, usize)> {
            for (hop, name) in anc.iter().enumerate() {
                if let Some(&owner) = map.get(&(sig, (*name).to_string())) {
                    return Some((owner, hop + 1));
                }
            }
            None
        };
        let from_anc = |map: &HashMap<(SigKey, String), usize>| -> Option<Drop> {
            hit_anc(map).map(|(coverer, hops)| Drop {
                coverer,
                same_domain: false,
                hops,
            })
        };
        let from_same = |map: &HashMap<(SigKey, String), usize>| -> Option<Drop> {
            same_key(map).map(|coverer| Drop {
                coverer,
                same_domain: true,
                hops: 0,
            })
        };
        out[index] = match info.kind {
            CoverageKind::PureCaret => from_anc(&caret).or_else(|| from_anc(&bare)),
            CoverageKind::PureBare => from_anc(&bare),
            CoverageKind::DomainRest => from_same(&caret)
                .or_else(|| from_same(&bare))
                .or_else(|| from_anc(&caret))
                .or_else(|| from_anc(&bare)),
        };
    }
    out
}

struct Report {
    label: &'static str,
    total: usize,
    dropped: usize,
    text_bytes: u64,
    same_domain: usize,
    ancestor: usize,
    by_kind: HashMap<&'static str, usize>,
    by_sig: HashMap<String, usize>,
    by_hops: HashMap<usize, usize>,
    by_labels: HashMap<usize, usize>,
    distinct_child_domains: HashSet<String>,
    distinct_coverers: HashSet<usize>,
    owner_also_dropped: usize,
    multi_source_children: usize,
}

fn summarize(views: &[View<'_>], drops: &[Option<Drop>], label: &'static str) -> Report {
    let mut report = Report {
        label,
        total: views.len(),
        dropped: 0,
        text_bytes: 0,
        same_domain: 0,
        ancestor: 0,
        by_kind: HashMap::new(),
        by_sig: HashMap::new(),
        by_hops: HashMap::new(),
        by_labels: HashMap::new(),
        distinct_child_domains: HashSet::new(),
        distinct_coverers: HashSet::new(),
        owner_also_dropped: 0,
        multi_source_children: 0,
    };
    for (index, drop) in drops.iter().enumerate() {
        let Some(drop) = drop else { continue };
        let view = &views[index];
        let info = view.info.as_ref().expect("dropped 必须 eligible");
        report.dropped += 1;
        report.text_bytes += view.raw_len as u64;
        *report.by_kind.entry(kind_name(info.kind)).or_default() += 1;
        *report.by_sig.entry(sig_name(info.sig)).or_default() += 1;
        if drop.same_domain {
            report.same_domain += 1;
        } else {
            report.ancestor += 1;
            *report.by_hops.entry(drop.hops).or_default() += 1;
        }
        *report.by_labels.entry(info.labels).or_default() += 1;
        report.distinct_child_domains.insert(info.domain.clone());
        report.distinct_coverers.insert(drop.coverer);
        if drops[drop.coverer].is_some() {
            report.owner_also_dropped += 1;
        }
        if view.rule.source_count() > 1 {
            report.multi_source_children += 1;
        }
    }
    report
}

fn print_report(report: &Report) {
    println!(
        "[{}] rules={} dropped={} text_bytes={} avg_text={:.1} same_domain={} ancestor={} owner_also_dropped={} multi_source_children={}",
        report.label,
        report.total,
        report.dropped,
        report.text_bytes,
        if report.dropped == 0 {
            0.0
        } else {
            report.text_bytes as f64 / report.dropped as f64
        },
        report.same_domain,
        report.ancestor,
        report.owner_also_dropped,
        report.multi_source_children
    );
    {
        let mut keys: Vec<&&str> = report.by_kind.keys().collect();
        keys.sort();
        let parts: Vec<String> = keys
            .iter()
            .map(|k| format!("{k}={}", report.by_kind.get(*k).copied().unwrap_or(0)))
            .collect();
        println!("[{}] BY_KIND {}", report.label, parts.join(" "));
    }
    {
        let mut keys: Vec<&String> = report.by_sig.keys().collect();
        keys.sort();
        let parts: Vec<String> = keys
            .iter()
            .map(|k| format!("{k}={}", report.by_sig.get(*k).copied().unwrap_or(0)))
            .collect();
        println!("[{}] BY_SIGNATURE {}", report.label, parts.join(" "));
    }
    {
        let mut keys: Vec<&usize> = report.by_hops.keys().collect();
        keys.sort();
        let parts: Vec<String> = keys
            .iter()
            .map(|k| format!("hops{k}={}", report.by_hops.get(*k).copied().unwrap_or(0)))
            .collect();
        println!("[{}] BY_ANCESTOR_HOPS {}", report.label, parts.join(" "));
    }
    {
        let mut keys: Vec<&usize> = report.by_labels.keys().collect();
        keys.sort();
        let parts: Vec<String> = keys
            .iter()
            .map(|k| format!("labels{k}={}", report.by_labels.get(*k).copied().unwrap_or(0)))
            .collect();
        println!("[{}] BY_CHILD_LABELS {}", report.label, parts.join(" "));
    }
    println!(
        "[{}] distinct_child_domains={} distinct_coverers={}",
        report.label,
        report.distinct_child_domains.len(),
        report.distinct_coverers.len()
    );
    let lean = report.dropped as f64 * (std::mem::size_of::<Rule>() as f64 + 16.0 + 8.0)
        + report.text_bytes as f64;
    let avg = report.dropped as f64 * 714.3;
    println!(
        "[{}] MEM lean_MB={:.2} avg714_MB={:.2}",
        report.label,
        lean / (1024.0 * 1024.0),
        avg / (1024.0 * 1024.0)
    );
}

fn candidate_hits(
    views: &[&[View<'_>]],
    drops: &[&[Option<Drop>]],
    url_limit: usize,
    urls_file: &Option<String>,
) -> (usize, u64, usize, HashMap<&'static str, u64>) {
    let mut url_count = 0usize;
    let mut hits = 0u64;
    let mut urls_with_hit = 0usize;
    let mut by_kind: HashMap<&'static str, u64> = HashMap::new();
    let Some(path) = urls_file else {
        return (0, 0, 0, by_kind);
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return (0, 0, 0, by_kind);
    };
    for (line_index, line) in text.lines().enumerate() {
        if line_index >= url_limit {
            break;
        }
        let url = line.trim();
        if url.is_empty() || !(url.starts_with("http://") || url.starts_with("https://")) {
            continue;
        }
        url_count += 1;
        let mut matched_any = false;
        for (view_set, drop_set) in views.iter().zip(drops.iter()) {
            for (index, drop) in drop_set.iter().enumerate() {
                if drop.is_none() {
                    continue;
                }
                let view = &view_set[index];
                let info = view.info.as_ref().expect("eligible");
                // 必要条件预筛：|| 形态命中都要求域名原文出现在 URL 里。
                if !url.contains(info.domain.as_str()) {
                    continue;
                }
                if pattern_matches(view.rule.pattern(), url) {
                    hits += 1;
                    matched_any = true;
                    *by_kind.entry(kind_name(info.kind)).or_default() += 1;
                }
            }
        }
        if matched_any {
            urls_with_hit += 1;
        }
    }
    (url_count, hits, urls_with_hit, by_kind)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(dir_arg) = args.get(1) else {
        eprintln!("用法：dedup_census <缓存目录> [urls.txt] [url样本数]");
        std::process::exit(2);
    };
    let urls_file = args.get(2).cloned();
    let url_limit: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5000);

    let dir = std::path::PathBuf::from(dir_arg);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) => {
            eprintln!("读不到目录 {}: {e}", dir.display());
            std::process::exit(2);
        }
    };
    let mut files: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.to_string_lossy().ends_with(".cache.txt"))
        .collect();
    files.sort();
    if files.is_empty() {
        eprintln!("目录里没有 *.cache.txt：{}", dir.display());
        std::process::exit(2);
    }

    // `mem` 模式：直测"再装 N 条同等形状的域名规则"要花多少堆（L2 内存上限的直接证据）。
    if args.get(4).map(|s| s.as_str()) == Some("mem") {
        mem_mode(&files);
        return;
    }

    // `equiv` 模式：V1 关系级等价性小样（对被删的每个 (child, owner) 对验 R⊆S）。
    if args.get(4).map(|s| s.as_str()) == Some("equiv") {
        equiv_mode(&files, &urls_file, url_limit);
        return;
    }

    // ---- 真实装载链：parse_rule 逐行（含 hosts 展开、cosmetic 过滤、badfilter 收集）----
    let rules = NetworkRules::new();
    let mut lines = 0usize;
    let mut accepted = 0usize;
    let mut skipped = 0usize;
    let mut errors = 0usize;
    let mut input_bytes = 0u64;
    for file in &files {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| file.display().to_string());
        let text = match std::fs::read_to_string(file) {
            Ok(text) => text,
            Err(e) => {
                eprintln!("跳过 {}: {e}", file.display());
                continue;
            }
        };
        for line in text.lines() {
            lines += 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            input_bytes += trimmed.len() as u64;
            match rules.parse_rule(trimmed, Some(&name)) {
                Ok(true) => accepted += 1,
                Ok(false) => skipped += 1,
                Err(_) => errors += 1,
            }
        }
    }

    // badfilter 之前的全量快照（L3 上界口径用）
    let full_primary = rules.primary_rules();
    let full_exc = rules.exception_rules();
    let full_primary_refs: Vec<&Rule> = full_primary.iter().map(|r| &**r).collect();
    let full_exc_refs: Vec<&Rule> = full_exc.iter().map(|e| &e.rule).collect();
    let full_primary_views = build_views(&full_primary_refs);
    let full_exc_views = build_views(&full_exc_refs);

    let bf_removed = rules.apply_badfilters();

    // badfilter 之后的快照 = 引擎做覆盖去重时看到的同一批规则
    let post_primary = rules.primary_rules();
    let post_exc = rules.exception_rules();
    let post_primary_refs: Vec<&Rule> = post_primary.iter().map(|r| &**r).collect();
    let post_exc_refs: Vec<&Rule> = post_exc.iter().map(|e| &e.rule).collect();
    let post_primary_views = build_views(&post_primary_refs);
    let post_exc_views = build_views(&post_exc_refs);

    let empty: HashSet<usize> = HashSet::new();
    let drops_primary = resolve(&post_primary_views, &empty, &empty);
    let drops_exc = resolve(&post_exc_views, &empty, &empty);

    let report_primary = summarize(&post_primary_views, &drops_primary, "L2-primary");
    let report_exc = summarize(&post_exc_views, &drops_exc, "L2-exceptions");

    // ---- L3：owner 允许用"badfilter 摘除前"的规则（上界口径）----
    let drops_primary_ideal = resolve(&full_primary_views, &empty, &empty);
    let drops_exc_ideal = resolve(&full_exc_views, &empty, &empty);
    let post_index: HashMap<usize, usize> = post_primary
        .iter()
        .enumerate()
        .map(|(i, r)| (rule_id(&r), i))
        .collect();
    let mut vetoed_primary: Vec<(usize, usize)> = Vec::new();
    for (index, drop) in drops_primary_ideal.iter().enumerate() {
        let Some(drop) = drop else { continue };
        let id = rule_id(full_primary_views[index].rule);
        // 自己就被 badfilter 摘除 ⇒ 不算"被否决"
        let Some(&post) = post_index.get(&id) else {
            continue;
        };
        if drops_primary[post].is_none() {
            vetoed_primary.push((index, drop.coverer));
        }
    }
    let post_exc_index: HashMap<usize, usize> = post_exc
        .iter()
        .enumerate()
        .map(|(i, e)| (rule_id(&e.rule), i))
        .collect();
    let mut vetoed_exc = 0usize;
    for (index, drop) in drops_exc_ideal.iter().enumerate() {
        if drop.is_none() {
            continue;
        }
        let id = rule_id(full_exc_views[index].rule);
        let Some(&post) = post_exc_index.get(&id) else {
            continue;
        };
        if drops_exc[post].is_none() {
            vetoed_exc += 1;
        }
    }

    // ---- 候选口径：被删规则在真实 URL 语料上命中多少（无修饰符 ⇒ 命中即候选）----
    let view_sets: [&[View<'_>]; 2] = [&post_primary_views, &post_exc_views];
    let drop_sets: [&[Option<Drop>]; 2] = [&drops_primary, &drops_exc];
    let (url_count, candidate_hits, urls_with_hit, hit_by_kind) =
        candidate_hits(&view_sets, &drop_sets, url_limit, &urls_file);

    // ---- 引擎自己的账（交叉核对）----
    let dedup_returned = rules.dedup();
    let breakdown = rules.dedup_breakdown();
    let final_count = rules.rule_count();
    let stored_text_bytes: u64 = rules
        .primary_rules()
        .iter()
        .map(|r| r.raw().len() as u64)
        .sum::<u64>()
        + rules
            .exception_rules()
            .iter()
            .map(|e| e.rule.raw().len() as u64)
            .sum::<u64>();

    // ---- 输出 ----
    println!("CENSUS corpus_dir={}", dir.display());
    println!(
        "FILES {} LINES {} ACCEPTED {} SKIPPED {} ERRORS {} INPUT_TRIMMED_BYTES {}",
        files.len(),
        lines,
        accepted,
        skipped,
        errors,
        input_bytes
    );
    println!(
        "SNAPSHOT full_primary={} full_exceptions={} bf_removed={} post_primary={} post_exceptions={}",
        full_primary_views.len(),
        full_exc_views.len(),
        bf_removed,
        post_primary_views.len(),
        post_exc_views.len()
    );
    if let Some(b) = breakdown {
        println!(
            "L1_ENGINE line_duplicate_merged={} cross_list_merged={} coverage_removed={} badfilter_disabled={} removed_total={}",
            b.line_duplicate_merged,
            b.cross_list_merged,
            b.coverage_removed,
            b.badfilter_disabled,
            b.removed_total()
        );
    } else {
        println!("L1_ENGINE breakdown=None");
    }
    println!(
        "ENGINE_TOTALS dedup_returned={} final_rule_count={} stored_text_bytes={} input_minus_stored_bytes={}",
        dedup_returned,
        final_count,
        stored_text_bytes,
        input_bytes as i128 - stored_text_bytes as i128
    );
    print_report(&report_primary);
    print_report(&report_exc);
    let dropped_total = report_primary.dropped + report_exc.dropped;
    let text_total = report_primary.text_bytes + report_exc.text_bytes;
    println!(
        "L2_TOTAL dropped={} text_bytes={} distinct_child_domains={}",
        dropped_total,
        text_total,
        report_primary
            .distinct_child_domains
            .union(&report_exc.distinct_child_domains)
            .count()
    );
    {
        let lean = dropped_total as f64
            * (std::mem::size_of::<Rule>() as f64 + 16.0 + 8.0)
            + text_total as f64;
        let avg = dropped_total as f64 * 714.3;
        println!(
            "L2_MEM rule_shell={} lean_MB={:.2} avg714_MB={:.2}",
            std::mem::size_of::<Rule>(),
            lean / (1024.0 * 1024.0),
            avg / (1024.0 * 1024.0)
        );
    }
    println!(
        "L3 vetoed_total={} primary={} exceptions={}",
        vetoed_primary.len() + vetoed_exc,
        vetoed_primary.len(),
        vetoed_exc
    );
    {
        let parts: Vec<String> = vetoed_primary
            .iter()
            .take(20)
            .map(|(child, coverer)| {
                format!(
                    "{} <== {}",
                    full_primary_views[*child].rule.raw(),
                    full_primary_views[*coverer].rule.raw()
                )
            })
            .collect();
        println!("L3_SAMPLES(first 20) {}", parts.join(" | "));
    }
    {
        let mut keys: Vec<&&str> = hit_by_kind.keys().collect();
        keys.sort();
        let parts: Vec<String> = keys
            .iter()
            .map(|k| format!("{k}={}", hit_by_kind.get(*k).copied().unwrap_or(0)))
            .collect();
        println!(
            "CANDIDATES urls={} hit_instances={} urls_with_hit={} hits_per_request={:.4} hit_by_kind {}",
            url_count,
            candidate_hits,
            urls_with_hit,
            if url_count == 0 {
                0.0
            } else {
                candidate_hits as f64 / url_count as f64
            },
            parts.join(" ")
        );
    }
}

// ---------------------------------------------------------------------------
// `mem` 模式：L2 内存上限的直接测量
//
// 做法：同一份语料装两遍引擎——
//   ① 只装语料（引擎自己会删掉覆盖去重的 N 条）；
//   ② 语料 + N 条**同长度/同标签数/同结尾形态**的合成域名规则（随机域名 ⇒ 不会被吞）。
// 两次稳态堆之差 ÷ N = "再装一条这种形状的规则"的边际堆成本，也就是"删掉一条"能拿回的
// 上界（真实删还有树节点空出来的差异，两者同向）。
// ---------------------------------------------------------------------------

struct Measured {
    heap: usize,
    peak: usize,
    count: usize,
    dropped: Vec<String>,
    dedup_ms: f64,
    total_ms: f64,
}

fn load_engine(files: &[std::path::PathBuf], extra: &[String]) -> Measured {
    PEAK.store(0, Ordering::Relaxed);
    let started = std::time::Instant::now();
    let rules = NetworkRules::new();
    for file in files {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| file.display().to_string());
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let _ = rules.parse_rule(trimmed, Some(&name));
        }
    }
    for line in extra {
        let _ = rules.parse_rule(line, Some("synthetic"));
    }
    let _ = rules.apply_badfilters();

    // 删前的同批规则快照：算出"引擎会删哪些"，作为合成规则的形状样本。
    let post_primary = rules.primary_rules();
    let post_exc = rules.exception_rules();
    let post_primary_refs: Vec<&Rule> = post_primary.iter().map(|r| &**r).collect();
    let post_exc_refs: Vec<&Rule> = post_exc.iter().map(|e| &e.rule).collect();
    let primary_views = build_views(&post_primary_refs);
    let exc_views = build_views(&post_exc_refs);
    let empty: HashSet<usize> = HashSet::new();
    let drops_primary = resolve(&primary_views, &empty, &empty);
    let drops_exc = resolve(&exc_views, &empty, &empty);
    let mut dropped: Vec<String> = Vec::new();
    for (views, drops) in [(&primary_views, &drops_primary), (&exc_views, &drops_exc)] {
        for (index, drop) in drops.iter().enumerate() {
            if drop.is_some() {
                dropped.push(views[index].rule.raw().to_string());
            }
        }
    }
    drop(primary_views);
    drop(exc_views);
    drop(post_primary);
    drop(post_exc);

    let dedup_started = std::time::Instant::now();
    let _ = rules.dedup();
    let dedup_ms = dedup_started.elapsed().as_secs_f64() * 1000.0;
    let total_ms = started.elapsed().as_secs_f64() * 1000.0;
    Measured {
        heap: LIVE.load(Ordering::Relaxed),
        peak: PEAK.load(Ordering::Relaxed),
        count: rules.rule_count(),
        dropped,
        dedup_ms,
        total_ms,
    }
}

/// 把 `||d^` / `||d` / `||d/rest` / `||d^$all` 的域名段换成同长度随机标签，结尾形态保留。
fn synth_rule(raw: &str, seed: usize) -> Option<String> {
    let rest = raw.strip_prefix("||")?;
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-'))
        .unwrap_or(rest.len());
    let domain = &rest[..end];
    let tail = &rest[end..];
    if domain.is_empty() {
        return None;
    }
    let mut state = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    let mut out = String::with_capacity(raw.len() + 2);
    out.push_str("||");
    for (index, label) in domain.split('.').enumerate() {
        if index > 0 {
            out.push('.');
        }
        for _ in 0..label.len() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let byte = b'a' + ((state >> 33) % 26) as u8;
            out.push(byte as char);
        }
    }
    out.push_str(tail);
    Some(out)
}

fn mem_mode(files: &[std::path::PathBuf]) {
    let base = load_engine(files, &[]);
    println!(
        "MEM base heap_B={} heap_MB={:.2} peak_MB={:.2} rules={} dropped={} dedup_ms={:.0} total_ms={:.0}",
        base.heap,
        base.heap as f64 / (1024.0 * 1024.0),
        base.peak as f64 / (1024.0 * 1024.0),
        base.count,
        base.dropped.len(),
        base.dedup_ms,
        base.total_ms
    );
    let mut synthetic: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (index, raw) in base.dropped.iter().enumerate() {
        if let Some(line) = synth_rule(raw, index) {
            if seen.insert(line.clone()) {
                synthetic.push(line);
            }
        }
    }
    println!("MEM synthetic_rules={}", synthetic.len());
    let with_extra = load_engine(files, &synthetic);
    println!(
        "MEM extra heap_B={} heap_MB={:.2} peak_MB={:.2} rules={} dropped={} dedup_ms={:.0} total_ms={:.0}",
        with_extra.heap,
        with_extra.heap as f64 / (1024.0 * 1024.0),
        with_extra.peak as f64 / (1024.0 * 1024.0),
        with_extra.count,
        with_extra.dropped.len(),
        with_extra.dedup_ms,
        with_extra.total_ms
    );
    let delta_rules = with_extra.count as i128 - base.count as i128;
    let delta_bytes = with_extra.heap as i128 - base.heap as i128;
    println!(
        "MEM delta_rules={} delta_bytes={} bytes_per_rule={:.1} delta_MB={:.2}",
        delta_rules,
        delta_bytes,
        if delta_rules > 0 {
            delta_bytes as f64 / delta_rules as f64
        } else {
            0.0
        },
        delta_bytes as f64 / (1024.0 * 1024.0)
    );
}

/// 从 pattern 反推"应该命中它"的 URL（`||d^` / `||d` / `||d/rest` 三种形态）。
fn probe_urls(pattern: &str, domain: &str) -> Vec<String> {
    let rest = pattern.strip_prefix("||").unwrap_or(pattern);
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-'))
        .unwrap_or(rest.len());
    let tail = &rest[end..];
    if tail.is_empty() || tail == "^" {
        vec![
            format!("https://{domain}/"),
            format!("https://{domain}"),
            format!("https://{domain}:8080/x"),
            format!("https://{domain}/p?q=1"),
        ]
    } else {
        let body = tail.trim_start_matches('/');
        let body = body.strip_suffix('^').unwrap_or(body);
        vec![
            format!("https://{domain}/{body}"),
            format!("https://{domain}/{body}?q=1"),
            format!("https://{domain}/{body}/x"),
        ]
    }
}

/// V1 关系级等价性：对被删的每个 (child, owner) 对，验 `match(child,u) ⇒ match(owner,u)`。
/// 任一反例即说明"这个吞并关系是错的"，整条线就该否掉。
fn equiv_mode(files: &[std::path::PathBuf], urls_file: &Option<String>, url_limit: usize) {
    let rules = NetworkRules::new();
    for file in files {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| file.display().to_string());
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let _ = rules.parse_rule(trimmed, Some(&name));
        }
    }
    let _ = rules.apply_badfilters();
    let post_primary = rules.primary_rules();
    let post_exc = rules.exception_rules();
    let post_primary_refs: Vec<&Rule> = post_primary.iter().map(|r| &**r).collect();
    let post_exc_refs: Vec<&Rule> = post_exc.iter().map(|e| &e.rule).collect();
    let primary_views = build_views(&post_primary_refs);
    let exc_views = build_views(&post_exc_refs);
    let empty: HashSet<usize> = HashSet::new();
    let drops_primary = resolve(&primary_views, &empty, &empty);
    let drops_exc = resolve(&exc_views, &empty, &empty);

    let mut pairs = 0usize;
    let mut probes = 0usize;
    let mut matched = 0usize;
    let mut violations = 0usize;
    let mut samples: Vec<String> = Vec::new();
    for (views, drops) in [(&primary_views, &drops_primary), (&exc_views, &drops_exc)] {
        for (index, drop) in drops.iter().enumerate() {
            let Some(drop) = drop else { continue };
            let child = &views[index];
            let owner = &views[drop.coverer];
            let child_pattern = child.rule.pattern();
            let owner_pattern = owner.rule.pattern();
            let domain = child
                .info
                .as_ref()
                .map(|i| i.domain.clone())
                .unwrap_or_default();
            pairs += 1;
            for url in probe_urls(child_pattern, &domain) {
                probes += 1;
                if !pattern_matches(child_pattern, &url) {
                    continue;
                }
                matched += 1;
                if !pattern_matches(owner_pattern, &url) {
                    violations += 1;
                    if samples.len() < 10 {
                        samples.push(format!("{url} :: child={child_pattern} owner={owner_pattern}"));
                    }
                }
            }
        }
    }

    // 语料侧：真实 URL 上"child 命中而 owner 不命中"的反例
    let mut corpus_urls = 0usize;
    let mut corpus_hits = 0u64;
    let mut corpus_violations = 0u64;
    if let Some(path) = urls_file.as_ref() {
        if let Ok(text) = std::fs::read_to_string(path) {
            for (line_index, line) in text.lines().enumerate() {
                if line_index >= url_limit {
                    break;
                }
                let url = line.trim();
                if url.is_empty() || !(url.starts_with("http://") || url.starts_with("https://")) {
                    continue;
                }
                corpus_urls += 1;
                for (views, drops) in [(&primary_views, &drops_primary), (&exc_views, &drops_exc)] {
                    for (index, drop) in drops.iter().enumerate() {
                        let Some(drop) = drop else { continue };
                        let child = &views[index];
                        let Some(info) = child.info.as_ref() else { continue };
                        if !url.contains(info.domain.as_str()) {
                            continue;
                        }
                        if !pattern_matches(child.rule.pattern(), url) {
                            continue;
                        }
                        corpus_hits += 1;
                        if !pattern_matches(views[drop.coverer].rule.pattern(), url) {
                            corpus_violations += 1;
                            if samples.len() < 10 {
                                samples.push(format!(
                                    "{url} :: child={} owner={}",
                                    child.rule.pattern(),
                                    views[drop.coverer].rule.pattern()
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    println!(
        "EQUIV pairs={} probes={} child_matched={} violations={} corpus_urls={} corpus_child_hits={} corpus_violations={}",
        pairs, probes, matched, violations, corpus_urls, corpus_hits, corpus_violations
    );
    println!("EQUIV violations_samples(first 10) {}", samples.join(" | "));
}
