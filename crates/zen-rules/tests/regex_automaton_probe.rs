// theme=engine-probe status=oneoff date=2026-12-11
//! **判别实验（只测量，不改业务码）(A)**：把 384 条正则装进**一个**多模式自动机
//! （`regex-automata` 的惰性 DFA（确定有限自动机）+ 字面量预筛），测量"每 URL 一次扫完"的耗时。
//!
//! 为什么测它：`docs\ENGINE_CORE_DESIGN.md` §9.6 已判定"逐条过滤"路线不成立
//! （token 倒排 p50 仍需评估 180 条；`regex::RegexSet` 分片 65.3 µs/URL）。若单自动机能
//! 落到 **≤8 µs/URL**，42 µs 目标重新成立；**>20 µs 则按 lead 裁决判死**，转 (B) 改规则集。
//!
//! 与既有探针的关系：规则集/URL 集/装载口径与 `regex_token_probe.rs` 完全一致
//! （同一 `is_skippable` 过滤器、同一 `regexp_pattern_body`），只换匹配引擎。
//!
//! 运行：
//! ```text
//! cargo test -p zen-rules --release --test regex_automaton_probe -- --ignored --nocapture
//! ```
//! 输入（可用环境变量覆盖）：
//! - `ZEN_TOKEN_LISTS`：规则目录（默认 `測試临时/bigcfg-20261210-0407/data/filters`）
//! - `ZEN_TOKEN_URLS`：URL 清单（默认 `测试临时/wt_probe/internal/ruletree/testdata/urls.txt`）
//! - `ZEN_TOKEN_URL_LIMIT`：取前 N 条 URL（默认 2000）
//! - `ZEN_TOKEN_ROUNDS`：计时轮数（默认 5）
//!
//! 判据：`us_per_url` 的 **P50 ≤ 8 µs = GO**；`≤ 20 µs = MARGINAL`；**`> 20 µs = BREAK_REROUTE`**。

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use regex_automata::{meta::Regex as MetaRegex, Input, PatternSet};
use zen_rules::parse::{is_regexp_pattern, regexp_pattern_body};
use zen_rules::rule::Rule;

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

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[test]
#[ignore = "判别实验：显式设置 ZEN_TOKEN_LISTS / ZEN_TOKEN_URLS 后手动跑（release）"]
fn regex_automaton_probe() {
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
    let mut compile_errors = 0usize;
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
            let body = regexp_pattern_body(pattern).to_string();
            // `regex` 编译不了的（前瞻/后顾等）在单自动机里同样无法表达，计入下限
            if regex::Regex::new(&body).is_ok() {
                bodies.push(body);
            } else {
                compile_errors += 1;
            }
        }
    }

    let t_build = std::time::Instant::now();
    let re = match MetaRegex::builder()
        .configure(
            MetaRegex::config()
                .nfa_size_limit(Some(64 * 1024 * 1024))
                .dfa_size_limit(Some(64 * 1024 * 1024)),
        )
        .build_many(&bodies)
    {
        Ok(re) => re,
        Err(e) => {
            println!("AUTOMATON build_failed {e}");
            panic!("自动机构建失败");
        }
    };
    let build_ms = t_build.elapsed().as_secs_f64() * 1e3;

    let urls_text = std::fs::read_to_string(&urls_file)
        .unwrap_or_else(|e| panic!("读 URL 清单失败 {urls_file:?}: {e}"));
    let mut urls: Vec<&str> = urls_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if url_limit > 0 && urls.len() > url_limit {
        urls.truncate(url_limit);
    }

    // 预热：惰性 DFA 在首次命中时构建状态
    let mut patset = PatternSet::new(re.pattern_len());
    for u in &urls {
        patset.clear();
        re.which_overlapping_matches(&Input::new(u), &mut patset);
    }

    let mut per_round: Vec<f64> = Vec::new();
    let mut matched_ids: Vec<usize> = Vec::new();
    for _ in 0..rounds {
        let t0 = std::time::Instant::now();
        let mut total_hits = 0usize;
        for u in &urls {
            patset.clear();
            re.which_overlapping_matches(&Input::new(u), &mut patset);
            total_hits += patset.iter().count();
        }
        per_round.push(t0.elapsed().as_secs_f64() * 1e6 / urls.len() as f64);
        matched_ids.push(total_hits / urls.len().max(1));
    }
    let mut sorted = per_round.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = percentile(&sorted, 0.50);
    println!(
        "AUTOMATON patterns={} skipped_uncompilable={compile_errors} sets=1 urls={} rounds={rounds} build_ms={build_ms:.1}",
        bodies.len(),
        urls.len()
    );
    println!(
        "AUTOMATON us_per_url min={:.3} p50={:.3} p90={:.3} max={:.3} matched_ids_mean={}",
        sorted.first().copied().unwrap_or(0.0),
        p50,
        percentile(&sorted, 0.90),
        sorted.last().copied().unwrap_or(0.0),
        matched_ids.iter().sum::<usize>() / matched_ids.len().max(1)
    );
    println!(
        "AUTOMATON verdict budget8us {}",
        if p50 <= 8.0 {
            "GO"
        } else if p50 <= 20.0 {
            "MARGINAL"
        } else {
            "BREAK_REROUTE"
        }
    );

    assert!(!urls.is_empty());
    assert!(!bodies.is_empty());
}

/// **判别实验（B，2026-12-11）**：`$domain` 分片后正则段还剩多少条、要多久。
///
/// 实测背景：单自动机扫 384 条 = **59.428 µs/URL**（§9.6 追加判定），超 8 µs 预算 7.4×。
/// 若先用 `$domain`（域条件）把与本请求无关的规则筛掉，存活条数会掉到多少？存活 k 条的
/// 自动机又有多快？——本探针只测量，不改业务码。
///
/// 1. 每条正则规则调 `Rule::prefilter_req_ctx`（`$domain`/`$method`/`$content-type` 的廉价
///    判定，**不含正则求值**），统计每 URL 存活条数分布；
/// 2. 取规则前 N 条建自动机（N = 4/8/16/32/64/128/384），测 `us_per_url`，得到"成本 ~ 条数"曲线；
/// 3. 用 ①的 p50 存活数在 ②的曲线上读出"分片后正则段成本"。
///
/// 运行：
/// ```text
/// cargo test -p zen-rules --release --test regex_automaton_probe -- --ignored --nocapture domain_shard_probe
/// ```
#[test]
#[ignore = "判别实验：domain 分片收益，手动跑（release）"]
fn domain_shard_probe() {
    use zen_rules::rule::ReqCtx;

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
    let mut rules: Vec<(Rule, String)> = Vec::new();
    let mut compile_errors = 0usize;
    let mut with_domain = 0usize;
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
            let body = regexp_pattern_body(pattern).to_string();
            if regex::Regex::new(&body).is_err() {
                compile_errors += 1;
                continue;
            }
            if rule.domain_condition().is_some() {
                with_domain += 1;
            }
            rules.push((rule, body));
        }
    }

    let urls_text = std::fs::read_to_string(&urls_file)
        .unwrap_or_else(|e| panic!("读 URL 清单失败 {urls_file:?}: {e}"));
    let mut urls: Vec<&str> = urls_text.lines().filter(|l| !l.trim().is_empty()).collect();
    if url_limit > 0 && urls.len() > url_limit {
        urls.truncate(url_limit);
    }

    // ① 存活条数：`$domain`/方法/内容类型预筛通过的正则规则数（不含正则求值）
    let mut survivors: Vec<usize> = Vec::with_capacity(urls.len());
    for u in &urls {
        let mut req = zen_core::types::ReqInfo::get(u);
        // 参考变体：真实浏览场景多数请求带 Referer，`$domain` 判定以 Referer 主机为准
        // （`rule.rs:994` `request_domain_host`）。默认同源作 Referer，`ZEN_SHARD_REFERER=0` 关闭。
        if env_usize("ZEN_SHARD_REFERER", 1) == 1 {
            if let Ok(parsed) = url::Url::parse(u) {
                if let Some(host) = parsed.host_str() {
                    let referer = format!("{}://{}/page", parsed.scheme(), host);
                    req.set_header("Referer", &referer);
                }
            }
        }
        let ctx = ReqCtx::new(&req);
        let n = rules
            .iter()
            .filter(|(rule, _)| rule.prefilter_req_ctx(&ctx))
            .count();
        survivors.push(n);
    }
    let mut s_sorted = survivors.clone();
    s_sorted.sort_unstable();
    let s_mean = survivors.iter().sum::<usize>() as f64 / survivors.len().max(1) as f64;
    println!(
        "SHARD rules_total={} with_domain_condition={} compile_skipped={compile_errors} urls={}",
        rules.len(),
        with_domain,
        urls.len()
    );
    println!(
        "SHARD survivors_per_url min={} p50={} p90={} max={} mean={:.2}",
        s_sorted.first().copied().unwrap_or(0),
        percentile_usize(&s_sorted, 0.50),
        percentile_usize(&s_sorted, 0.90),
        s_sorted.last().copied().unwrap_or(0),
        s_mean
    );

    // ② 成本 ~ 规则条数曲线（固定前缀切片，同一批 URL）
    for n in [4usize, 8, 16, 32, 64, 128, 384] {
        if n > rules.len() {
            continue;
        }
        let subset: Vec<&str> = rules.iter().take(n).map(|(_, b)| b.as_str()).collect();
        let re = match MetaRegex::builder()
            .configure(
                MetaRegex::config()
                    .nfa_size_limit(Some(64 * 1024 * 1024))
                    .dfa_size_limit(Some(64 * 1024 * 1024)),
            )
            .build_many(&subset)
        {
            Ok(re) => re,
            Err(e) => {
                println!("SHARD n={n} build_failed {e}");
                continue;
            }
        };
        let mut patset = PatternSet::new(re.pattern_len());
        for u in &urls {
            patset.clear();
            re.which_overlapping_matches(&Input::new(u), &mut patset);
        }
        let mut per_round: Vec<f64> = Vec::new();
        for _ in 0..rounds {
            let t0 = std::time::Instant::now();
            for u in &urls {
                patset.clear();
                re.which_overlapping_matches(&Input::new(u), &mut patset);
            }
            per_round.push(t0.elapsed().as_secs_f64() * 1e6 / urls.len() as f64);
        }
        let mut pr = per_round.clone();
        pr.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "SHARD cost n={n} us_per_url p50={:.3} min={:.3} max={:.3}",
            percentile(&pr, 0.50),
            pr.first().copied().unwrap_or(0.0),
            pr.last().copied().unwrap_or(0.0)
        );
    }

    // ③ 对照：同一批前缀切片改用 `regex::RegexSet`（regex 1.x 的合并自动机）再跑一遍
    for n in [4usize, 8, 16, 32, 64, 128] {
        if n > rules.len() {
            continue;
        }
        let subset: Vec<&str> = rules.iter().take(n).map(|(_, b)| b.as_str()).collect();
        let set = match regex::RegexSet::new(&subset) {
            Ok(set) => set,
            Err(e) => {
                println!("SHARD regexset n={n} build_failed {e}");
                continue;
            }
        };
        let mut per_round: Vec<f64> = Vec::new();
        for _ in 0..rounds {
            let t0 = std::time::Instant::now();
            for u in &urls {
                std::hint::black_box(set.matches(u).len());
            }
            per_round.push(t0.elapsed().as_secs_f64() * 1e6 / urls.len() as f64);
        }
        let mut pr = per_round.clone();
        pr.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "SHARD regexset n={n} us_per_url p50={:.3} min={:.3} max={:.3}",
            percentile(&pr, 0.50),
            pr.first().copied().unwrap_or(0.0),
            pr.last().copied().unwrap_or(0.0)
        );
    }

    assert!(!rules.is_empty());
}

fn percentile_usize(sorted: &[usize], p: f64) -> usize {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// **判别实验（C，2026-12-11）**：按**给定 host 列表 / 真实请求清单**统计 `$domain`
/// 分片后的正则存活条数分布。
///
/// 与 `domain_shard_probe` 的差别：那边按 benchmark URL 逐条统计（2,000 URL 各 1 个
/// 样本）；本变体按**文档主机**统计，用于把 benchmark 主机集与真实流量文档主机集放到
/// 同一口径下对比。`$domain` 的请求侧语义以文档主机为准（`request_domain_host`：
/// 有 Referer ⇒ Referer 主机，否则目标主机），所以"文档主机分布"就是域分片的输入分布。
///
/// 输入（环境变量，至少设一个）：
/// - `ZEN_SHARD_HOSTS`：host 清单（每行一个，允许 `host:port`、`#` 注释开头）；
///   每 host 构造同源请求 `https://<host>/` + `Referer: https://<host>/page`，
///   即"该 host 作为文档页"；每 host 计 1 个样本（不加权）。
/// - `ZEN_SHARD_REQUESTS`：真实请求 TSV（`target_host \t referer_host \t method`，
///   referer 为空＝无 Referer 头）；每行 1 个样本，天然按真实流量加权。
///
/// 输出四组分布（min/p50/p90/p99/max＋条数桶）：总存活、带 `$domain` 条件存活、
/// 仅 `$domain` 条件命中（不看 `$image`/`$script`/`$method` 等其它条件）、不带域条件存活
/// （后者是 `$domain` 分片压不动的硬底）。
///
/// 运行（示例）：
/// ```text
/// $env:ZEN_SHARD_HOSTS='E:\...\hosts_real_top100.txt'
/// $env:ZEN_SHARD_REQUESTS='E:\...\real_requests.tsv'
/// cargo test -p zen-rules --release --test regex_automaton_probe -- --ignored --nocapture domain_shard_hosts_probe
/// ```
#[test]
#[ignore = "判别实验：真实 host 分布下的 domain 分片存活条数，手动跑（release）"]
fn domain_shard_hosts_probe() {
    use zen_rules::rule::ReqCtx;

    let lists_dir = env_path(
        "ZEN_TOKEN_LISTS",
        workspace_root()
            .join("测试临时")
            .join("bigcfg-20261210-0407")
            .join("data")
            .join("filters"),
    );

    let mut files: Vec<PathBuf> = std::fs::read_dir(&lists_dir)
        .unwrap_or_else(|e| panic!("读规则目录失败 {lists_dir:?}: {e}"))
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();

    let mut seen: HashSet<String> = HashSet::new();
    let mut rules: Vec<(Rule, String)> = Vec::new();
    let mut compile_errors = 0usize;
    let mut with_domain = 0usize;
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
            let body = regexp_pattern_body(pattern).to_string();
            if regex::Regex::new(&body).is_err() {
                compile_errors += 1;
                continue;
            }
            if rule.domain_condition().is_some() {
                with_domain += 1;
            }
            rules.push((rule, body));
        }
    }

    println!(
        "SHARD_CORPUS rules_total={} with_domain_condition={} compile_skipped={compile_errors}",
        rules.len(),
        with_domain
    );

    // 返回 (总存活, 带 $domain 条件存活, 仅 $domain 条件命中数)
    // 第三项**只看 $domain 本身**（不看 $image/$script/$method 等其它条件），
    // 用来区分"域条件没命中"与"域条件命中了但被其它条件挡掉"——这是跨构建
    // （真实日志没有 content-type 字段）解释存活数时必须分开的两件事。
    let count = |req: &zen_core::types::ReqInfo| -> (usize, usize, usize) {
        let ctx = ReqCtx::new(req);
        let mut total = 0usize;
        let mut domain = 0usize;
        let mut domain_cond_match = 0usize;
        for (rule, _) in &rules {
            if let Some(cond) = rule.domain_condition() {
                if cond.matches_req_ctx(&ctx) {
                    domain_cond_match += 1;
                }
            }
            if rule.prefilter_req_ctx(&ctx) {
                total += 1;
                if rule.domain_condition().is_some() {
                    domain += 1;
                }
            }
        }
        (total, domain, domain_cond_match)
    };

    if let Some(path) = std::env::var_os("ZEN_SHARD_HOSTS").map(PathBuf::from) {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("读 host 清单失败 {path:?}: {e}"));
        let hosts: Vec<&str> = text
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();
        let mut totals = Vec::with_capacity(hosts.len());
        let mut domain_hits = Vec::with_capacity(hosts.len());
        let mut domain_cond_matches = Vec::with_capacity(hosts.len());
        for host in &hosts {
            let mut req = zen_core::types::ReqInfo::get(&format!("https://{host}/"));
            req.set_header("Referer", &format!("https://{host}/page"));
            let (total, domain, domain_cond_match) = count(&req);
            totals.push(total);
            domain_hits.push(domain);
            domain_cond_matches.push(domain_cond_match);
        }
        println!("SHARD_HOSTS hosts={} file={}", hosts.len(), path.display());
        print_survivor_dist("SHARD_HOSTS total", &totals);
        print_survivor_dist("SHARD_HOSTS with_domain", &domain_hits);
        print_survivor_dist("SHARD_HOSTS domain_cond_only", &domain_cond_matches);
        let plain: Vec<usize> = totals
            .iter()
            .zip(&domain_hits)
            .map(|(t, d)| t - d)
            .collect();
        print_survivor_dist("SHARD_HOSTS no_domain", &plain);
    }

    if let Some(path) = std::env::var_os("ZEN_SHARD_REQUESTS").map(PathBuf::from) {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("读请求清单失败 {path:?}: {e}"));
        let mut totals: Vec<usize> = Vec::new();
        let mut domain_hits: Vec<usize> = Vec::new();
        let mut domain_cond_matches: Vec<usize> = Vec::new();
        let mut bad = 0usize;
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let mut it = line.split('\t');
            let target = it.next().unwrap_or("").trim();
            let referer = it.next().unwrap_or("").trim();
            let method = it.next().unwrap_or("GET").trim();
            if target.is_empty() {
                bad += 1;
                continue;
            }
            let m = http::Method::from_bytes(method.as_bytes()).unwrap_or(http::Method::GET);
            let mut req = zen_core::types::ReqInfo::new(m, &format!("https://{target}/"));
            if !referer.is_empty() {
                req.set_header("Referer", &format!("https://{referer}/page"));
            }
            let (total, domain, domain_cond_match) = count(&req);
            totals.push(total);
            domain_hits.push(domain);
            domain_cond_matches.push(domain_cond_match);
        }
        println!(
            "SHARD_REQUESTS reqs={} bad={} file={}",
            totals.len(),
            bad,
            path.display()
        );
        print_survivor_dist("SHARD_REQUESTS total", &totals);
        print_survivor_dist("SHARD_REQUESTS with_domain", &domain_hits);
        print_survivor_dist("SHARD_REQUESTS domain_cond_only", &domain_cond_matches);
        let plain: Vec<usize> = totals
            .iter()
            .zip(&domain_hits)
            .map(|(t, d)| t - d)
            .collect();
        print_survivor_dist("SHARD_REQUESTS no_domain", &plain);
        let with_any = domain_hits.iter().filter(|d| **d > 0).count();
        println!(
            "SHARD_REQUESTS domain_shard_used reqs={} pct={:.2}",
            with_any,
            100.0 * with_any as f64 / totals.len().max(1) as f64
        );
    }

    assert!(!rules.is_empty());
}

fn print_survivor_dist(label: &str, values: &[usize]) {
    if values.is_empty() {
        println!("{label} n=0");
        return;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let len = sorted.len();
    let mean = values.iter().sum::<usize>() as f64 / len as f64;
    let mut buckets = [0usize; 5];
    for &v in values {
        let b = if v <= 31 {
            0
        } else if v <= 63 {
            1
        } else if v <= 127 {
            2
        } else if v <= 191 {
            3
        } else {
            4
        };
        buckets[b] += 1;
    }
    println!(
        "{label} n={len} min={} p50={} p90={} p99={} max={} mean={mean:.2}",
        sorted[0],
        percentile_usize(&sorted, 0.50),
        percentile_usize(&sorted, 0.90),
        percentile_usize(&sorted, 0.99),
        sorted[len - 1]
    );
    println!(
        "{label} buckets 0-31={} 32-63={} 64-127={} 128-191={} 192+={}",
        buckets[0], buckets[1], buckets[2], buckets[3], buckets[4]
    );
}
