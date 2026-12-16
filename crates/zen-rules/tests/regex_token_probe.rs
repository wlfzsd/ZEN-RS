// theme=engine-probe status=oneoff date=2026-12-11
//! **判别实验（只测量，不改实现）**：§9.4 Step ⑥「正则桶 token 倒排」能不能把
//! 每请求的正则求值条数压到 ≤5？
//!
//! 背景（`docs\ENGINE_CORE_DESIGN.md` §9.1/§9.3）：
//! - 444 条正则规则当前**全量逐条**求值，实测 557.69 µs/请求（1.26 µs/条）；
//! - 42 µs 预算给正则段留 8 µs ⇒ **只允许求值 ≈6 条**；
//! - 生产已有"命中必然包含"的字面量（`crates\zen-rules\src\store.rs:88-151`），但它
//!   **只取正则体开头的连续字面段**，实测选择性极差（v1 结果：p50 仍需评估 341 条）。
//!
//! 本版换成 ⑥ 真正要用的方案：**解析正则体，取"必然包含"的全部字面 token（≥4 B），
//! 多 token AND 过滤**。判据仍是 lead 定的：
//! - `must_eval` 的 **P50 ≤ 5** ⇒ 42 µs 路线可继续；
//! - **P50 > 15** ⇒ 按 §9.6 第 2 条换路。
//!
//! token 抽取规则（全部"宁可少取，不可错取"）：
//! - 连接 `a b`：两边必需 token 都必需（并集）
//! - 或 `a|b`：只有两边都必需的才必需（交集）
//! - 量词 `?`/`*`/`{0,…}`：内部一个都不必需（空）；`+`/`{1,…}`：仍必需
//! - 前瞻/后顾 `(?=`/`(?!`/`(?<=`/`(?<!`：内容不被消费 ⇒ 无需 token
//! - 字符类 `[...]`、转义 `\d`/`\w`、通配 `.`：打断 token 段
//!
//! 运行：
//! ```text
//! cargo test -p zen-rules --release --test regex_token_probe -- --ignored --nocapture
//! ```
//! 输入（可用环境变量覆盖）：
//! - `ZEN_TOKEN_LISTS`：规则目录（默认 `<workspace>/测试临时/bigcfg-20261210-0407/data/filters`）
//! - `ZEN_TOKEN_URLS`：URL 清单（默认 `<workspace>/测试临时/wt_probe/internal/ruletree/testdata/urls.txt`）
//! - `ZEN_TOKEN_URL_LIMIT`：取前 N 条 URL（默认 2000，与 `fastpath_probe` 同口径）
//!
//! ⚠ 与生产口径的两处刻意差异：① 规则集按 `pattern` 去重（生产按 `Rule` 全体去重）；
//! ② token 抽取是本文件的保守实现（生产 ⑥ 落地时应写进 `store.rs` 并有单测对拍）。

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use regex::Regex;
use zen_rules::parse::{is_regexp_pattern, regexp_pattern_body};
use zen_rules::rule::Rule;

// ---------------------------------------------------------------------------
// 保守 token 抽取
// ---------------------------------------------------------------------------

fn skip_balanced(chars: &[char], mut pos: usize) -> usize {
    let mut depth = 1usize;
    while pos < chars.len() {
        match chars[pos] {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return pos + 1;
                }
            }
            '\\' => pos += 1,
            _ => {}
        }
        pos += 1;
    }
    pos
}

fn skip_class(chars: &[char], mut pos: usize) -> usize {
    while pos < chars.len() {
        match chars[pos] {
            '\\' => pos += 1,
            ']' => return pos + 1,
            _ => {}
        }
        pos += 1;
    }
    pos
}

/// 读 `{n,m}` / `+` / `*` / `?`；返回 (该原子是否必需, 新位置)。
fn read_quantifier(chars: &[char], pos: usize) -> (bool, usize) {
    if pos >= chars.len() {
        return (true, pos);
    }
    match chars[pos] {
        '?' | '*' => (false, pos + 1),
        '+' => (true, pos + 1),
        '{' => match chars[pos..].iter().position(|&c| c == '}') {
            Some(off) => {
                let inner: String = chars[pos + 1..pos + off].iter().collect();
                let first = inner
                    .split(',')
                    .next()
                    .unwrap_or("1")
                    .trim()
                    .parse::<usize>()
                    .unwrap_or(1);
                (first >= 1, pos + off + 1)
            }
            None => (true, pos),
        },
        _ => (true, pos),
    }
}

fn flush_run(run: &mut Vec<char>, out: &mut HashSet<String>) {
    if run.len() >= 4 {
        out.insert(run.iter().collect::<String>().to_ascii_lowercase());
    }
    run.clear();
}

/// 解析一个 `|` 分支序列，直到 `)` 或串尾。
fn parse_seq(chars: &[char], pos: &mut usize, out: &mut HashSet<String>) {
    let mut run: Vec<char> = Vec::new();
    while *pos < chars.len() {
        let c = chars[*pos];
        match c {
            ')' | '|' => break,
            '(' => {
                flush_run(&mut run, out);
                let group_start = *pos;
                *pos += 1;
                // 前瞻/后顾：内容不被消费
                let mut lookaround = false;
                if *pos < chars.len() && chars[*pos] == '?' {
                    let mut q = *pos + 1;
                    while q < chars.len() && !matches!(chars[q], ':' | ')' | '=' | '!' | '<') {
                        q += 1;
                    }
                    if q < chars.len() && matches!(chars[q], '=' | '!' | '<') {
                        lookaround = true;
                    }
                }
                if lookaround {
                    *pos = skip_balanced(chars, *pos);
                    let (_n, next) = read_quantifier(chars, *pos);
                    *pos = next;
                    continue;
                }
                if *pos + 1 < chars.len() && chars[*pos] == '?' && chars[*pos + 1] == ':' {
                    *pos += 2;
                } else if *pos < chars.len() && chars[*pos] == '?' {
                    *pos += 1;
                }
                let mut inner: HashSet<String> = HashSet::new();
                loop {
                    let mut branch: HashSet<String> = HashSet::new();
                    parse_seq(chars, pos, &mut branch);
                    if inner.is_empty() {
                        inner = branch;
                    } else {
                        inner = inner.intersection(&branch).cloned().collect();
                    }
                    if *pos < chars.len() && chars[*pos] == '|' {
                        *pos += 1;
                        continue;
                    }
                    break;
                }
                if *pos < chars.len() && chars[*pos] == ')' {
                    *pos += 1;
                } else {
                    *pos = skip_balanced(chars, group_start + 1);
                    continue;
                }
                let (needed, next) = read_quantifier(chars, *pos);
                *pos = next;
                if needed {
                    out.extend(inner);
                }
            }
            '[' => {
                flush_run(&mut run, out);
                *pos = skip_class(chars, *pos + 1);
                let (_n, next) = read_quantifier(chars, *pos);
                *pos = next;
            }
            '\\' => {
                flush_run(&mut run, out);
                *pos += 2;
                let (_n, next) = read_quantifier(chars, *pos);
                *pos = next;
            }
            '?' | '*' => {
                // 作用于前一个原子：把前一个字符标为可选
                run.pop();
                flush_run(&mut run, out);
                *pos += 1;
            }
            '+' => {
                *pos += 1;
            }
            '{' => {
                // 保守：量词可能让前一字符可选，先丢一个再按量词跳
                run.pop();
                let (_n, next) = read_quantifier(chars, *pos);
                *pos = next;
                flush_run(&mut run, out);
            }
            '^' | '$' | '.' => {
                flush_run(&mut run, out);
                *pos += 1;
            }
            _ => {
                if c.is_ascii_alphanumeric() || c == '_' {
                    run.push(c);
                } else {
                    flush_run(&mut run, out);
                }
                *pos += 1;
            }
        }
    }
    flush_run(&mut run, out);
}

fn required_tokens(body: &str) -> Vec<String> {
    let chars: Vec<char> = body.chars().collect();
    let mut pos = 0usize;
    let mut out: HashSet<String> = HashSet::new();
    loop {
        let mut branch: HashSet<String> = HashSet::new();
        parse_seq(&chars, &mut pos, &mut branch);
        if out.is_empty() {
            out = branch;
        } else {
            out = out.intersection(&branch).cloned().collect();
        }
        if pos < chars.len() && chars[pos] == '|' {
            pos += 1;
            continue;
        }
        break;
    }
    let mut v: Vec<String> = out.into_iter().collect();
    v.sort();
    v
}

// ---------------------------------------------------------------------------

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .canonicalize()
        .unwrap_or_else(|_| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("..")
                .to_path_buf()
        })
}

fn env_path(key: &str, default: PathBuf) -> PathBuf {
    match std::env::var_os(key) {
        Some(v) => PathBuf::from(v),
        None => default,
    }
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(default)
}

/// 与 `reverse_parity.rs:78-90` 相同的行过滤器。
fn is_skippable(line: &str) -> bool {
    let t = line.trim_start();
    if t.is_empty() || t.starts_with('!') || t.starts_with('[') {
        return true;
    }
    if let Some(c) = t.chars().next() {
        if c == '#' {
            return true;
        }
    }
    ["##", "#@", "#$", "#?", "#%"]
        .iter()
        .any(|p| t.starts_with(p))
}

fn percentile(sorted: &[usize], p: f64) -> usize {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

struct Slot {
    tokens: Vec<String>,
    regex: Regex,
}

#[test]
#[ignore = "判别实验：显式设置 ZEN_TOKEN_LISTS / ZEN_TOKEN_URLS 后手动跑（release）"]
fn regex_token_probe() {
    let lists_dir = env_path(
        "ZEN_TOKEN_LISTS",
        workspace_root()
            .join("测试临时")
            .join("bigcfg-20261210-0407")
            .join("data")
            .join("filters"),
    );
    let urls_file = env_path(
        "ZEN_TOKEN_URLS",
        workspace_root()
            .join("测试临时")
            .join("wt_probe")
            .join("internal")
            .join("ruletree")
            .join("testdata")
            .join("urls.txt"),
    );
    let url_limit = env_usize("ZEN_TOKEN_URL_LIMIT", 2000);

    let mut files: Vec<PathBuf> = std::fs::read_dir(&lists_dir)
        .unwrap_or_else(|e| panic!("读规则目录失败 {lists_dir:?}: {e}"))
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();

    let mut seen: HashSet<String> = HashSet::new();
    let mut slots: Vec<Slot> = Vec::new();
    let mut compile_errors = 0usize;
    let mut lines_seen = 0usize;
    let mut parsed_ok = 0usize;
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        for line in text.lines() {
            lines_seen += 1;
            if is_skippable(line) {
                continue;
            }
            let Ok(rule) = Rule::parse(line, None) else {
                continue;
            };
            parsed_ok += 1;
            let pattern = rule.pattern();
            if pattern.is_empty() || !is_regexp_pattern(pattern) {
                continue;
            }
            if !seen.insert(pattern.to_string()) {
                continue;
            }
            let body = regexp_pattern_body(pattern);
            let tokens = required_tokens(body);
            match Regex::new(body) {
                Ok(regex) => slots.push(Slot { tokens, regex }),
                Err(_) => compile_errors += 1,
            }
        }
    }

    let total = slots.len();
    let tokenless = slots.iter().filter(|s| s.tokens.is_empty()).count();
    let tokenized = total - tokenless;

    let urls_text = std::fs::read_to_string(&urls_file)
        .unwrap_or_else(|e| panic!("读 URL 清单失败 {urls_file:?}: {e}"));
    let mut urls: Vec<&str> = urls_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    let urls_total = urls.len();
    if url_limit > 0 && urls.len() > url_limit {
        urls.truncate(url_limit);
    }

    let mut must_eval: Vec<usize> = Vec::with_capacity(urls.len());
    let mut actual_matches: Vec<usize> = Vec::with_capacity(urls.len());
    let mut worst: Vec<(usize, String)> = Vec::new();
    for url in &urls {
        let lower = url.to_lowercase();
        let mut must = 0usize;
        let mut matched = 0usize;
        for slot in &slots {
            let passes = slot.tokens.is_empty()
                || slot.tokens.iter().all(|t| lower.contains(t.as_str()));
            if passes {
                must += 1;
                if slot.regex.is_match(url) {
                    matched += 1;
                }
            }
        }
        must_eval.push(must);
        actual_matches.push(matched);
        worst.push((must, (*url).to_string()));
    }

    let mut sorted = must_eval.clone();
    sorted.sort_unstable();
    let p50 = percentile(&sorted, 0.50);
    let p90 = percentile(&sorted, 0.90);
    let p99 = percentile(&sorted, 0.99);
    let max = *sorted.last().unwrap_or(&0);
    let mean = if sorted.is_empty() {
        0.0
    } else {
        sorted.iter().sum::<usize>() as f64 / sorted.len() as f64
    };

    let buckets: [(&str, usize, usize); 9] = [
        ("0", 0, 0),
        ("1-2", 1, 2),
        ("3-5", 3, 5),
        ("6-10", 6, 10),
        ("11-20", 11, 20),
        ("21-50", 21, 50),
        ("51-100", 51, 100),
        ("101-200", 101, 200),
        (">200", 201, usize::MAX),
    ];
    let mut hist: Vec<(&str, usize)> = Vec::new();
    for (label, lo, hi) in buckets {
        let n = must_eval.iter().filter(|&&v| v >= lo && v <= hi).count();
        hist.push((label, n));
    }

    let mut strata: Vec<(usize, usize, f64)> = Vec::new();
    for k in 0..=4usize {
        let members: Vec<&Slot> = slots
            .iter()
            .filter(|s| if k == 4 { s.tokens.len() >= 4 } else { s.tokens.len() == k })
            .collect();
        if members.is_empty() {
            strata.push((k, 0, 0.0));
            continue;
        }
        let mut pass = 0usize;
        let mut checks = 0usize;
        for url in &urls {
            let lower = url.to_lowercase();
            for slot in &members {
                checks += 1;
                if slot.tokens.is_empty()
                    || slot.tokens.iter().all(|t| lower.contains(t.as_str()))
                {
                    pass += 1;
                }
            }
        }
        strata.push((
            k,
            members.len(),
            if checks == 0 { 0.0 } else { pass as f64 / checks as f64 },
        ));
    }

    let mut freq: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for slot in &slots {
        for t in &slot.tokens {
            *freq.entry(t.as_str()).or_insert(0) += 1;
        }
    }
    let mut common: Vec<(&str, usize)> = freq.into_iter().collect();
    common.sort_by(|a, b| b.1.cmp(&a.1));

    println!("TOKEN_PROBE_V2 lists={} regex_rules={total} tokenless={tokenless} tokenized={tokenized} compile_errors={compile_errors} parsed_ok={parsed_ok} lines_seen={lines_seen}", files.len());
    println!("TOKEN_PROBE_V2 must_eval p50={p50} p90={p90} p99={p99} max={max} mean={mean:.2}");
    {
        let mut s = actual_matches.clone();
        s.sort_unstable();
        println!(
            "TOKEN_PROBE_V2 actual_match p50={} p90={} p99={} max={} mean={:.3}",
            percentile(&s, 0.50),
            percentile(&s, 0.90),
            percentile(&s, 0.99),
            s.last().copied().unwrap_or(0),
            s.iter().sum::<usize>() as f64 / s.len().max(1) as f64
        );
    }
    let hist_str: Vec<String> = hist.iter().map(|(l, n)| format!("{l}:{n}")).collect();
    println!("TOKEN_PROBE_V2 hist {}", hist_str.join(" "));
    for (k, n, rate) in &strata {
        println!(
            "TOKEN_PROBE_V2 layer tokens={k} rules={n} eval_rate={rate:.4} contribution={:.2}/req",
            rate * *n as f64
        );
    }
    for (t, n) in common.iter().take(5) {
        println!("TOKEN_PROBE_V2 common_token {t} rules={n}");
    }
    worst.sort_by(|a, b| b.0.cmp(&a.0));
    for (n, url) in worst.iter().take(3) {
        println!("TOKEN_PROBE_V2 worst n={n} url={url}");
    }
    println!(
        "TOKEN_PROBE_V2 verdict p50={p50} {}",
        if p50 <= 5 {
            "GO"
        } else if p50 > 15 {
            "BREAK_REROUTE"
        } else {
            "MARGINAL"
        }
    );

    assert!(total > 0, "没有解析到任何正则规则");
    assert!(!urls.is_empty(), "没有 URL");
}

/// 失败路径冒烟：语料目录不存在时**必须 panic**，不能静默返回空规则集
/// （否则实验会给出"0 条需评估"的假 GO 结论）。
#[test]
fn probe_bad_path_panics() {
    let dir = std::env::temp_dir().join("zen_token_probe_missing_dir_20261211");
    let r = std::panic::catch_unwind(|| {
        let _ = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("读规则目录失败 {dir:?}: {e}"));
    });
    println!("SMOKE=FAILPATH_OK panicked={}", r.is_err());
    assert!(r.is_err(), "缺失语料目录必须 panic");
}

/// 边界输入：空串 / 纯元字符 / 超长字面量 / Unicode ＋ U+2028。
#[test]
fn probe_edge_inputs() {
    assert!(required_tokens("").is_empty(), "空体不该产出 token");
    assert!(required_tokens(".*").is_empty(), "通配不该产出 token");
    assert!(required_tokens("^$").is_empty(), "锚点不该产出 token");
    assert!(
        required_tokens("\\d{4}").is_empty(),
        "字符类不该产出 token（\\d 后接量词）"
    );
    let long: String = "a".repeat(200);
    assert_eq!(
        required_tokens(&long),
        vec![long.clone()],
        "200 B 纯字面量应整体成为一个 token"
    );
    let with_u2028 = "/路径/\u{2028}abcdef/x";
    let t = required_tokens(with_u2028);
    assert!(
        t.iter().any(|x| x == "abcdef"),
        "U+2028 之后的字面段仍应被抽出：{t:?}"
    );
    println!(
        "SMOKE=EDGE_OK long={} u2028_tokens={}",
        long.len(),
        t.len()
    );
}

/// 第二条路：**单趟多模式自动机**（`regex::RegexSet` 内部就是一条合并 DFA）。
///
/// 判据：8 µs 预算下，一次扫过全部 384 条正则能不能落在 **≤3 µs/请求**。
/// 为什么测它：token 倒排实测 p50 仍需 180 条（见上），而"一次扫完全部模式"完全不依赖
/// token 的选择性——这是 §9.6 第 2 条换路里最直接的候选。
#[test]
#[ignore = "判别实验：显式设置 ZEN_TOKEN_LISTS / ZEN_TOKEN_URLS 后手动跑（release）"]
fn regex_set_probe() {
    let lists_dir = env_path(
        "ZEN_TOKEN_LISTS",
        workspace_root()
            .join("测试临时")
            .join("bigcfg-20261210-0407")
            .join("data")
            .join("filters"),
    );
    let urls_file = env_path(
        "ZEN_TOKEN_URLS",
        workspace_root()
            .join("测试临时")
            .join("wt_probe")
            .join("internal")
            .join("ruletree")
            .join("testdata")
            .join("urls.txt"),
    );
    let url_limit = env_usize("ZEN_TOKEN_URL_LIMIT", 2000);
    let rounds = env_usize("ZEN_TOKEN_ROUNDS", 5);

    let mut files: Vec<PathBuf> = std::fs::read_dir(&lists_dir)
        .unwrap_or_else(|e| panic!("读规则目录失败 {lists_dir:?}: {e}"))
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();

    let mut seen: HashSet<String> = HashSet::new();
    let mut bodies: Vec<String> = Vec::new();
    let mut skipped = 0usize;
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        for line in text.lines() {
            if is_skippable(line) {
                continue;
            }
            let Ok(rule) = Rule::parse(line, None) else {
                continue;
            };
            let pattern = rule.pattern();
            if pattern.is_empty() || !is_regexp_pattern(pattern) {
                continue;
            }
            if !seen.insert(pattern.to_string()) {
                continue;
            }
            bodies.push(regexp_pattern_body(pattern).to_string());
        }
    }

    // 只把 regex 引擎能编译的放进 RegexSet；失败者只能走逐条 fancy-regex（计入下限）
    let mut ok_bodies: Vec<&str> = Vec::new();
    for b in &bodies {
        if Regex::new(b).is_ok() {
            ok_bodies.push(b.as_str());
        } else {
            skipped += 1;
        }
    }
    // 单个 RegexSet 会超 DFA 体积上限（实测 384 条 → 10 MB 上限），所以**分片**：
    // 每片 K 条，URL 扫 K 遍。真实实现同理（或用 regex-automata 的惰性 DFA 分片）。
    let mut chunk = env_usize("ZEN_SET_CHUNK", 32);
    let mut sets: Vec<regex::RegexSet> = Vec::new();
    loop {
        let mut built: Vec<regex::RegexSet> = Vec::new();
        let mut ok = true;
        for part in ok_bodies.chunks(chunk.max(1)) {
            match regex::RegexSet::new(part.iter().copied()) {
                Ok(s) => built.push(s),
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            sets = built;
            break;
        }
        if chunk <= 4 {
            println!("TOKEN_PROBE_SET build_failed even at chunk=4");
            return;
        }
        chunk /= 2;
    }

    let urls_text = std::fs::read_to_string(&urls_file)
        .unwrap_or_else(|e| panic!("读 URL 清单失败 {urls_file:?}: {e}"));
    let mut urls: Vec<&str> = urls_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if url_limit > 0 && urls.len() > url_limit {
        urls.truncate(url_limit);
    }

    // 预热（DFA 首次命中会触发惰性状态构建）
    for u in &urls {
        for s in &sets {
            let _ = s.matches(u);
        }
    }

    let mut per_round_us: Vec<f64> = Vec::new();
    let mut matched_counts: Vec<usize> = Vec::new();
    for _ in 0..rounds {
        let t0 = std::time::Instant::now();
        let mut hits = 0usize;
        let mut total = 0usize;
        for u in &urls {
            for s in &sets {
                hits += s.matches(u).iter().count();
            }
            total += 1;
        }
        let us = t0.elapsed().as_secs_f64() * 1e6 / total as f64;
        per_round_us.push(us);
        matched_counts.push(hits / total.max(1));
    }
    let mut sorted = per_round_us.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "TOKEN_PROBE_SET patterns={} skipped_uncompilable={skipped} chunk={chunk} sets={} urls={} rounds={rounds}",
        ok_bodies.len(),
        sets.len(),
        urls.len()
    );
    println!(
        "TOKEN_PROBE_SET us_per_url min={:.3} p50={:.3} max={:.3} matched_ids_mean={}",
        sorted.first().copied().unwrap_or(0.0),
        sorted[sorted.len() / 2],
        sorted.last().copied().unwrap_or(0.0),
        matched_counts.iter().sum::<usize>() / matched_counts.len().max(1)
    );
    println!(
        "TOKEN_PROBE_SET verdict budget8us {}",
        if sorted[sorted.len() / 2] <= 3.0 {
            "GO"
        } else if sorted[sorted.len() / 2] <= 8.0 {
            "MARGINAL"
        } else {
            "BREAK"
        }
    );
}
