// theme=parity status=oneoff date=2026-12-11
//! D 类 block 判定差异归因探针（Rust 侧测量端；**只读**，不修改任何生产源码）。
//!
//! 对 `blockdiff_urls.txt` 里的每个 URL × S/N 两变体，按对拍同构管线装载同一份语料，打印：
//!   ① 全库中"子资源视角 / 导航视角可命中"的主规则（含 block/document/inert/改写动作等标志）
//!   ② 命中的例外规则及其 `cancels` 结果
//!   ③ 生产入口 `NetworkRules::modify_req` 的最终判定
//!
//! 用法：
//! ```text
//! blockdiff_probe <语料目录> <URL清单>
//! ```
//! 退出码：0 正常；2 参数/目录读不到。

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use http::Method;
use zen_core::types::{ReqInfo, RequestType};
use zen_filter::{FilterEngine, RulesBackend, ZenRulesBackend};
use zen_rules::rule::ReqCtx;
use zen_rules::RuleHandle;

struct CorpusFile {
    name: String,
    bytes: Vec<u8>,
}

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

/// 与 parity_engine.rs:242-251 相同的请求构造（S=子资源 / N=顶层导航）。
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

fn b2i(v: bool) -> u8 {
    if v {
        1
    } else {
        0
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("用法：blockdiff_probe <语料目录> <URL清单>");
        std::process::exit(2);
    }
    let corpus_dir = PathBuf::from(&args[1]);
    let urls_path = PathBuf::from(&args[2]);

    let files = match collect_corpus(&corpus_dir) {
        Ok(files) => files,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let mut corpus: Vec<CorpusFile> = Vec::with_capacity(files.len());
    for path in &files {
        match std::fs::read(path) {
            Ok(bytes) => corpus.push(CorpusFile {
                name: file_stem(path),
                bytes,
            }),
            Err(e) => eprintln!("跳过 {}: {e}", path.display()),
        }
    }
    if corpus.is_empty() {
        eprintln!("语料全部读取失败：{}", corpus_dir.display());
        std::process::exit(2);
    }

    // 与 parity_engine.rs 相同的生产入口：add_list_text → compact → apply_badfilters → dedup。
    let rules = Arc::new(zen_rules::NetworkRules::new());
    let backend = Arc::new(ZenRulesBackend::new(rules.clone()));
    let engine = FilterEngine::new(backend.clone());
    // 语料里出现的全部 `@@` 原文（跨列表去重），用于回答"Rust 装载后少了哪些例外规则"。
    let mut corpus_exc: std::collections::HashSet<String> = std::collections::HashSet::new();
    for file in &corpus {
        let text: Cow<'_, str> = String::from_utf8_lossy(&file.bytes);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("@@") {
                corpus_exc.insert(trimmed.to_string());
            }
        }
        let _ = engine.add_list_text(text.as_ref(), &file.name, false);
    }
    backend.compact();
    let badfilter_removed = backend.apply_badfilters();
    let dedup_removed = backend.dedup();
    eprintln!(
        "LOADED stored={} badfilter_removed={} dedup_removed={}",
        backend.rule_count(),
        badfilter_removed,
        dedup_removed
    );

    let primaries: Vec<RuleHandle> = rules.primary_rules();
    let exceptions = rules.exception_rules();
    eprintln!("LOADED primaries={} exceptions={}", primaries.len(), exceptions.len());
    {
        let loaded: std::collections::HashSet<&str> =
            exceptions.iter().map(|e| e.rule.raw()).collect();
        let mut missing: Vec<&str> = corpus_exc
            .iter()
            .map(|s| s.as_str())
            .filter(|raw| !loaded.contains(raw))
            .collect();
        missing.sort_unstable();
        eprintln!(
            "EXCDIFF|corpus_distinct={}|loaded={}|missing={}",
            corpus_exc.len(),
            loaded.len(),
            missing.len()
        );
        for raw in missing.iter().take(20) {
            eprintln!("EXCMISS|{raw}");
        }
    }

    // 可选第三步参数：规则原文清单。用于回答"这条规则在 Rust 存储里到底有没有、
    // 被归成哪种形态（惰性/文档/改写），以及在本请求上 prefilter/URL 是否命中"。
    let mut probes: Vec<(String, Option<RuleHandle>)> = Vec::new();
    if let Some(texts_path) = args.get(3) {
        let bytes = match std::fs::read(texts_path) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("读不到规则原文清单 {texts_path}: {e}");
                std::process::exit(2);
            }
        };
        for line in String::from_utf8_lossy(&bytes).lines() {
            let text = line.trim();
            if text.is_empty() {
                continue;
            }
            probes.push((text.to_string(), rules.find_rule(text)));
            if text.starts_with("@@") {
                match zen_rules::ExceptionRule::parse(text, None) {
                    Ok(_) => eprintln!("BDXPARSE|{text}|ok"),
                    Err(e) => eprintln!("BDXPARSE|{text}|err={e:?}"),
                }
            }
        }
        eprintln!("PROBES resolved={}/{}", probes.iter().filter(|(_, h)| h.is_some()).count(), probes.len());
        for (i, (text, handle)) in probes.iter().enumerate() {
            eprintln!("BDXFOUND|{i}|found={}|rule={text}", b2i(handle.is_some()));
        }
        if let Some(bd) = rules.dedup_breakdown() {
            eprintln!(
                "DEDUPDETAIL|badfilter_disabled={}|line_dup={}|cross_list={}|coverage={}",
                bd.badfilter_disabled,
                bd.line_duplicate_merged,
                bd.cross_list_merged,
                bd.coverage_removed
            );
        }
        // 装载路径自检：按"主规则先、例外后"的顺序把探针文本逐条喂给一个全新的
        // NetworkRules，打印每条 parse_rule 的返回（Ok(true)=例外 / Err=被丢）。
        if std::env::var("ZEN_BD_SELFTEST").is_ok() {
            let fresh = zen_rules::NetworkRules::new();
            for (text, _) in &probes {
                if text.starts_with("@@") {
                    continue;
                }
                match fresh.parse_rule(text, Some("selftest")) {
                    Ok(flag) => eprintln!("SELFTEST|{text}|ok|exception={flag}"),
                    Err(e) => eprintln!("SELFTEST|{text}|err={}", e.to_string()),
                }
            }
            for (text, _) in &probes {
                if !text.starts_with("@@") {
                    continue;
                }
                match fresh.parse_rule(text, Some("selftest")) {
                    Ok(flag) => eprintln!("SELFTEST|{text}|ok|exception={flag}"),
                    Err(e) => eprintln!("SELFTEST|{text}|err={}", e.to_string()),
                }
            }
            eprintln!(
                "SELFTEST counts primaries={} exceptions={}",
                fresh.primary_rules().len(),
                fresh.exception_rules().len()
            );
            let probe_engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(
                Arc::new(zen_rules::NetworkRules::new()),
            )));
            for sample in [
                "@@||bing.com/fd/ls/GLinkPing.aspx?",
                "!+ PLATFORM(ios, ext_safari)\n@@||bing.com/fd/ls/GLinkPing.aspx?",
                "@@||gn-web-assets.api.bbc.com/ngas/*/dotcom-ads.js$domain=bbc.com",
            ] {
                let counts = probe_engine.add_list_text(sample, "synthetic", false);
                eprintln!(
                    "SELFTEST_TEXT|{}|rules={}|exceptions={}|skipped={}|cosmetic={}|parse_err={}",
                    sample.replace('\n', "\\n"),
                    counts.rules,
                    counts.exceptions,
                    counts.skipped,
                    counts.cosmetic,
                    counts.parse_error_count
                );
            }
        }
    }

    let urls_bytes = match std::fs::read(&urls_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("读不到 URL 清单 {}: {e}", urls_path.display());
            std::process::exit(2);
        }
    };
    let urls_text = String::from_utf8_lossy(&urls_bytes);
    let lookup_only = std::env::var("ZEN_BD_LOOKUP_ONLY").is_ok();
    for line in urls_text.lines() {
        let url = line.trim();
        if lookup_only {
            break;
        }
        if url.is_empty() {
            continue;
        }
        for navigation in [false, true] {
            let variant = if navigation { "N" } else { "S" };
            let mut verdict_req = make_req(url, navigation);
            let verdict = rules.modify_req(&mut verdict_req);

            let req = make_req(url, navigation);
            let match_url = req.url_without_port();
            let ctx = ReqCtx::new(&req);
            println!("BDQ|{variant}|{url}|req_type={:?}|doc_nav={}", req.req_type, ctx.is_document_nav());

            let mut effective: Vec<&RuleHandle> = Vec::new();
            let mut sub_hits = 0usize;
            let mut nav_hits = 0usize;
            for rule in &primaries {
                if !rule.modifiers_match_req_ctx(&ctx) || !rule.matches_url(&match_url) {
                    continue;
                }
                let sub = rule.prefilter_req_ctx(&ctx);
                // 导航视角：与 document_gate_ok_ctx 相反的条件（门必然放行 ⇒ 只看 URL+修饰符）。
                let nav = rule.is_document() || rule.has_rewrite_action();
                if sub {
                    sub_hits += 1;
                }
                if nav {
                    nav_hits += 1;
                }
                println!(
                    "BDM|{variant}|{url}|name={}|sub={}|nav_allowed={}|block={}|doc={}|inert={}|rewrite={}|actions={}|queries={}|conds={}|rule={}",
                    rule.filter_name().unwrap_or(""),
                    b2i(sub),
                    b2i(nav),
                    b2i(rule.should_block_req()),
                    b2i(rule.is_document()),
                    b2i(rule.is_inert()),
                    b2i(rule.has_rewrite_action()),
                    rule.actions().len(),
                    rule.queries().len(),
                    rule.conditions_and().len(),
                    rule.raw()
                );
                if (navigation && nav) || (!navigation && sub) {
                    effective.push(rule);
                }
            }
            println!("BDP|{variant}|{url}|primary_total={}|sub_hits={}|nav_hits={}", primaries.len(), sub_hits, nav_hits);

            for (text, handle) in &probes {
                match handle {
                    None => println!("BDX|{variant}|{url}|found=0|rule={text}"),
                    Some(rule) => {
                        let pre = rule.prefilter_req_ctx(&ctx);
                        let url_hit = rule.matches_url(&match_url);
                        println!(
                            "BDX|{variant}|{url}|found=1|prefilter={}|url={}|inert={}|doc={}|rewrite={}|block={}|acons={}|qcons={}|or={}|rule={text}",
                            b2i(pre),
                            b2i(url_hit),
                            b2i(rule.is_inert()),
                            b2i(rule.is_document()),
                            b2i(rule.has_rewrite_action()),
                            b2i(rule.should_block_req()),
                            rule.conditions_and().len(),
                            rule.queries().len(),
                            u32::from(rule.content_types().count_ones())
                        );
                        // v3.3（条目 3）：内容类型已是位掩码，直接打印掩码值。
                        if rule.content_types() != 0 {
                            println!(
                                "BDXO|{variant}|{url}|mask={:#06x}|rule={text}",
                                rule.content_types()
                            );
                        }
                    }
                }
            }

            for exception in &exceptions {
                if !exception.should_match_req_ctx(&ctx) || !exception.matches_url(&match_url) {
                    continue;
                }
                let mut cancels: Option<usize> = None;
                for (i, rule) in effective.iter().enumerate() {
                    if exception.cancels(rule) {
                        cancels = Some(i);
                        break;
                    }
                }
                println!(
                    "BDE|{variant}|{url}|cancels={}|rule={}",
                    cancels.map(|i| i as i64).unwrap_or(-1),
                    exception.rule.raw()
                );
            }

            println!(
                "BDV|{variant}|{url}|block={}|redir={}|applied={}",
                b2i(verdict.should_block),
                verdict.redirect_url.as_deref().unwrap_or(""),
                verdict.applied.len()
            );
        }
    }
}
