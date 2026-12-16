// theme=ruleline status=oneoff date=2026-12-13
//! 一次性探针：把"真实 YouTube 会话里经过代理的请求"离线重放到生产判定链路上，
//! 回答唯一问题——**这些请求到底被判了什么？是没命中规则，还是命中后被例外放行？**
//!
//! 判定链路与生产一致：`NetworkRules` + `ZenRulesBackend` + `FilterEngine`
//! （`crates/zen-net/src/app.rs` 的 `build_engine_impl` 同款装配），
//! 语料取**用户真实列表缓存**（`%LOCALAPPDATA%\Zen\filters\*.cache.txt`），
//! 列表范围取 `config.json` 里 `enabled=true` 的那些（与线上装载同一批）。
//!
//! 用法（环境变量，缺省即 SKIP，不影响常规测试）：
//! ```text
//! YT_PROBE_INPUT   TSV：kind \t method \t reqtype \t referer \t deep \t url
//! YT_PROBE_CORPUS  列表缓存目录（缺省 %LOCALAPPDATA%\Zen\filters）
//! YT_PROBE_CONFIG  config.json（缺省 %LOCALAPPDATA%\Zen\Config\config.json）
//! ```
//!
//! 运行：
//! ```text
//! pwsh -NoProfile -File build.ps1 test --release -p zen-filter --features real-rules \
//!      --test probe_yt_decisions -- --nocapture
//! ```

#![cfg(feature = "real-rules")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use http::Method;
use zen_core::types::{FilterAction, ReqInfo, RequestType};
use zen_filter::{FilterEngine, ZenRulesBackend};
use zen_rules::rule::ReqCtx;
use zen_rules::RuleHandle;

struct Case {
    kind: String,
    method: Method,
    req_type: RequestType,
    referer: String,
    deep: bool,
    url: String,
}

struct LoadedList {
    name: String,
    trusted: bool,
    file: PathBuf,
}

fn corpus_dir() -> PathBuf {
    match std::env::var("YT_PROBE_CORPUS") {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v),
        _ => {
            let base = std::env::var("LOCALAPPDATA").expect("LOCALAPPDATA");
            PathBuf::from(base).join("Zen").join("filters")
        }
    }
}

fn config_path() -> PathBuf {
    match std::env::var("YT_PROBE_CONFIG") {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v),
        _ => {
            let base = std::env::var("LOCALAPPDATA").expect("LOCALAPPDATA");
            PathBuf::from(base).join("Zen").join("Config").join("config.json")
        }
    }
}

/// 从 config.json 取启用列表（url/name/trusted），并用缓存目录里的 `<stem>.json`
/// 元数据把 url 映射到 `<stem>.cache.txt`（与 `ListStore` 的 cache_key=sha256(url) 同口径，
/// 但这里按元数据反查，避免在测试里重复实现哈希）。
fn enabled_lists(corpus: &Path) -> Vec<LoadedList> {
    let cfg_raw = std::fs::read_to_string(config_path()).expect("读 config.json");
    let cfg: serde_json::Value = serde_json::from_str(&cfg_raw).expect("解析 config.json");
    let mut meta: BTreeMap<String, String> = BTreeMap::new(); // url -> stem
    for entry in std::fs::read_dir(corpus).expect("读缓存目录") {
        let path = entry.expect("dir entry").path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        if !name.ends_with(".json") || name == "index.json" {
            continue;
        }
        let stem = name.trim_end_matches(".json").to_string();
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        if let Some(url) = v.get("url").and_then(|u| u.as_str()) {
            meta.insert(url.to_string(), stem);
        }
    }

    let mut out = Vec::new();
    let empty = Vec::new();
    let lists = cfg
        .get("filter")
        .and_then(|f| f.get("filterLists"))
        .and_then(|l| l.as_array())
        .unwrap_or(&empty);
    for list in lists {
        let enabled = list.get("enabled").and_then(|e| e.as_bool()).unwrap_or(false);
        if !enabled {
            continue;
        }
        let Some(url) = list.get("url").and_then(|u| u.as_str()) else { continue };
        let name = list
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("(unnamed)")
            .to_string();
        let trusted = list.get("trusted").and_then(|t| t.as_bool()).unwrap_or(false);
        // 优先按 config 里的 URL 精确匹配；配置 URL 与缓存元数据 URL 不一致时
        // （线上列表地址换过 / AdGuard 官方地址是平台变体），按列表名回退到官方过滤列表地址。
        let stem = meta.get(url).cloned().or_else(|| {
            let needle = if name.contains("Spyware") {
                "filter_3_Spyware"
            } else if name.contains("AdGuard Base") {
                "filter_2_Base"
            } else {
                ""
            };
            if needle.is_empty() {
                return None;
            }
            meta.iter()
                .find(|(u, _)| u.contains(needle))
                .map(|(_, s)| s.clone())
        });
        match stem {
            Some(stem) => {
                let file = corpus.join(format!("{stem}.cache.txt"));
                if file.is_file() {
                    println!("MAP|{name}|{stem}");
                    out.push(LoadedList { name, trusted, file });
                } else {
                    eprintln!("NO_CACHE|{name}|{url}");
                }
            }
            None => eprintln!("NO_META|{name}|{url}"),
        }
    }
    out
}

fn parse_cases(path: &Path) -> Vec<Case> {
    let raw = std::fs::read_to_string(path).expect("读 URL 清单");
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 {
            eprintln!("BAD_INPUT|{line}");
            continue;
        }
        let req_type = match cols[2] {
            "document" => RequestType::Document,
            "script" => RequestType::Script,
            "image" => RequestType::Image,
            "media" => RequestType::Media,
            "xhr" => RequestType::XmlHttpRequest,
            _ => RequestType::Other,
        };
        let method = if cols[1].eq_ignore_ascii_case("POST") { Method::POST } else { Method::GET };
        out.push(Case {
            kind: cols[0].to_string(),
            method,
            req_type,
            referer: cols[3].to_string(),
            deep: cols[4] == "1",
            url: cols[5].to_string(),
        });
    }
    out
}

/// 直接按目录装载全部 `*.cache.txt`（压测用：`YT_PROBE_RULES_DIR` 指向 `测试临时\dh-guard\rules`，
/// 即 876,586 条规则口径，用来验证「生产量级下 may_modify_response 的单次开销」）。
fn lists_from_dir(dir: &Path) -> Vec<LoadedList> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("读规则目录 {}: {e}", dir.display()))
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().and_then(|x| x.to_str()) == Some("txt"))
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".cache.txt"))
        })
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|file| {
            let name = file
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("list")
                .trim_end_matches(".cache.txt")
                .to_string();
            LoadedList {
                name,
                trusted: false,
                file,
            }
        })
        .collect()
}

/// 构造与线上 `build_req_info` 同形的请求：Sec-Fetch-Dest/Mode/User + Accept + Referer。
/// `Referer` 决定 `$third-party`/`$domain`/`$strict3p` 的判定（`modifier/thirdparty.rs`）。
fn make_req(case: &Case) -> ReqInfo {
    let mut req = ReqInfo::new(case.method.clone(), &case.url);
    req.req_type = case.req_type;
    req.referer = Some(case.referer.clone());
    req.set_header("Referer", &case.referer);
    match case.req_type {
        RequestType::Document => {
            req.set_header("Sec-Fetch-Dest", "document");
            req.set_header("Sec-Fetch-Mode", "navigate");
            req.set_header("Sec-Fetch-User", "?1");
            req.set_header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
        }
        RequestType::Script => {
            req.set_header("Sec-Fetch-Dest", "script");
            req.set_header("Sec-Fetch-Mode", "no-cors");
            req.set_header("Accept", "*/*");
        }
        RequestType::Image => {
            req.set_header("Sec-Fetch-Dest", "image");
            req.set_header("Sec-Fetch-Mode", "no-cors");
            req.set_header("Accept", "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8");
        }
        RequestType::Media => {
            req.set_header("Sec-Fetch-Dest", "video");
            req.set_header("Sec-Fetch-Mode", "no-cors");
            req.set_header("Accept", "*/*");
        }
        _ => {
            req.set_header("Sec-Fetch-Dest", "empty");
            req.set_header("Sec-Fetch-Mode", "cors");
            req.set_header("Accept", "*/*");
        }
    }
    req
}

fn short(url: &str) -> String {
    if url.chars().count() <= 160 {
        url.to_string()
    } else {
        let head: String = url.chars().take(160).collect();
        format!("{head}…(len={})", url.chars().count())
    }
}

fn main_probe() {
    let Ok(input) = std::env::var("YT_PROBE_INPUT") else {
        eprintln!("SKIP probe_yt_decisions：未设置 YT_PROBE_INPUT");
        return;
    };
    let corpus = corpus_dir();
    let cases = parse_cases(&PathBuf::from(&input));
    println!("INPUT|cases={}|corpus={}", cases.len(), corpus.display());

    let lists = match std::env::var("YT_PROBE_RULES_DIR") {
        Ok(dir) if !dir.trim().is_empty() => {
            let dir = PathBuf::from(dir.trim());
            println!("RULES_DIR|{}", dir.display());
            lists_from_dir(&dir)
        }
        _ => enabled_lists(&corpus),
    };
    println!("LISTS|enabled_loaded={}", lists.len());

    let rules = Arc::new(zen_rules::NetworkRules::new());
    let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(rules.clone())));
    let mut total_bytes = 0usize;
    let t0 = std::time::Instant::now();
    for list in &lists {
        let bytes = std::fs::read(&list.file).unwrap_or_else(|e| panic!("读 {}: {e}", list.file.display()));
        total_bytes += bytes.len();
        let text = String::from_utf8_lossy(&bytes);
        let counts = engine.add_list_text(text.as_ref(), &list.name, list.trusted);
        println!(
            "LIST|{}|bytes={}|rules={}|exceptions={}|cosmetic={}|skipped={}|parse_err={}",
            list.name,
            bytes.len(),
            counts.rules,
            counts.exceptions,
            counts.cosmetic,
            counts.skipped,
            counts.parse_error_count
        );
    }
    engine.finalize();
    let stored = engine.backend().rule_count();
    println!(
        "LOAD|lists={}|bytes={}|stored_rules={}|exceptions={}|elapsed_ms={}",
        lists.len(),
        total_bytes,
        stored,
        rules.exception_rules().len(),
        t0.elapsed().as_millis()
    );

    // 一次取出规则表用于"按规则逐条重扫"（与生产判定交叉核对）。
    let primaries: Vec<RuleHandle> = rules.primary_rules();
    let exceptions = rules.exception_rules();

    let mut n_block = 0usize;
    let mut n_exception = 0usize;
    let mut n_modify = 0usize;
    let mut n_miss = 0usize;
    let mut n_suspect = 0usize;

    for (i, case) in cases.iter().enumerate() {
        let mut req = make_req(case);
        let outcome = engine.handle_request(&mut req);
        let verdict = match outcome.action {
            FilterAction::Block => "Block",
            FilterAction::Redirect => "Redirect",
            FilterAction::Modify => "Modify",
            _ => "Other",
        };
        let block_status = outcome
            .block
            .as_ref()
            .map(|b| b.status.to_string())
            .unwrap_or_else(|| "-".to_string());
        let hit_rules: Vec<String> = outcome.rules.iter().map(|r| r.to_string()).collect();
        let hit_lists: Vec<String> = outcome
            .rules
            .iter()
            .map(|raw| {
                rules
                    .find_rule(raw)
                    .and_then(|h| h.filter_name().map(|s| s.to_string()))
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect();
        println!(
            "CASE|{i}|{}|{}|verdict={}|status={}|rules={}|lists={}|url={}",
            case.kind,
            case.req_type.as_str(),
            verdict,
            block_status,
            if hit_rules.is_empty() { "-".to_string() } else { hit_rules.join(" || ") },
            if hit_lists.is_empty() { "-".to_string() } else { hit_lists.join(" || ") },
            short(&case.url)
        );

        // 逐规则重扫（仅 deep 案例；其余只靠生产判定，避免 150×88 万次规则求值）。
        if !case.deep {
            match verdict {
                "Block" | "Redirect" => n_block += 1,
                _ if !hit_rules.is_empty() => n_modify += 1,
                _ => n_miss += 1,
            }
            continue;
        }

        let req2 = make_req(case);
        let match_url = req2.url_without_port();
        let ctx = ReqCtx::new(&req2);
        let mut cand = 0usize;
        let mut cand_block = 0usize;
        let mut printed = 0usize;
        for rule in &primaries {
            if !rule.modifiers_match_req_ctx(&ctx) || !rule.matches_url(&match_url) {
                continue;
            }
            cand += 1;
            let blocks = rule.should_block_req();
            if blocks {
                cand_block += 1;
            }
            let effective = rule.prefilter_req_ctx(&ctx);
            if printed < 6 {
                printed += 1;
                println!(
                    "DEEPRULE|{i}|sub_effective={}|block={}|doc={}|inert={}|rewrite={}|list={}|rule={}",
                    effective,
                    blocks,
                    rule.is_document(),
                    rule.is_inert(),
                    rule.has_rewrite_action(),
                    rule.filter_name().unwrap_or("-"),
                    rule.raw()
                );
            }
        }
        let mut exc = 0usize;
        let mut exc_cancels = 0usize;
        for e in &exceptions {
            if !e.should_match_req_ctx(&ctx) || !e.matches_url(&match_url) {
                continue;
            }
            exc += 1;
            let cancels = primaries
                .iter()
                .any(|r| r.should_block_req() && e.cancels(r));
            if cancels {
                exc_cancels += 1;
            }
            println!(
                "DEEPEXC|{i}|cancels_block={}|list={}|rule={}",
                cancels,
                e.rule.filter_name().unwrap_or("-"),
                e.rule.raw()
            );
        }
        println!(
            "DEEP|{i}|kind={}|candidates={}|candidate_block={}|exceptions_matching={}|exceptions_cancelling={}|engine={}",
            case.kind, cand, cand_block, exc, exc_cancels, verdict
        );

        // 交叉核对：手扫出的"有块规则候选且无例外取消"必须与引擎结论一致。
        let manual_block = cand_block > 0 && exc_cancels == 0;
        let engine_block = verdict == "Block";
        if manual_block != engine_block {
            n_suspect += 1;
            println!("SUSPECT|{i}|manual_block={manual_block}|engine_block={engine_block}|url={}", short(&case.url));
        }

        match verdict {
            "Block" | "Redirect" => n_block += 1,
            _ if exc_cancels > 0 && cand_block > 0 => n_exception += 1,
            _ if !hit_rules.is_empty() => n_modify += 1,
            _ if cand_block > 0 => n_suspect += 1,
            _ => n_miss += 1,
        }
    }

    println!(
        "SUMMARY|total={}|blocked={}|allowed_by_exception={}|modify={}|miss={}|suspect={}",
        cases.len(),
        n_block,
        n_exception,
        n_modify,
        n_miss,
        n_suspect
    );

    // ---- may_modify_response 单次开销（lead 验收项：88 万条规则下不能引入可感延迟）----
    // 引擎此刻已 finalize（冻结路径＝生产热路径），样本就是上面 150 条真实 URL。
    {
        let mut reqs: Vec<ReqInfo> = cases.iter().map(make_req).collect();
        let started = std::time::Instant::now();
        let mut hits = 0usize;
        for req in reqs.iter_mut() {
            if engine.may_modify_response(req) {
                hits += 1;
            }
        }
        let elapsed = started.elapsed();
        println!(
            "MAYMOD|n={}|hits={}|total_us={}|mean_us={:.3}",
            reqs.len(),
            hits,
            elapsed.as_micros(),
            elapsed.as_micros() as f64 / reqs.len().max(1) as f64
        );
    }

    // ---- 响应阶段（请求阶段拦不住时，广告只剩"改写响应"这一条路）----
    // 1) youtubei/v1/player 的 JSON：Zen - Ads 自带 `$jsonprune=$['adPlacements','adSlots','playerAds']`。
    {
        let player_case = Case {
            kind: "response_player_json".to_string(),
            method: Method::POST,
            req_type: RequestType::XmlHttpRequest,
            referer: "https://www.youtube.com/watch?v=J4acceu5pks".to_string(),
            deep: false,
            url: "https://www.youtube.com/youtubei/v1/player?prettyPrint=false".to_string(),
        };
        let req = make_req(&player_case);
        let mut res = zen_core::types::ResInfo::new(200);
        res.set_header("content-type", "application/json");
        res.body = br#"{"playerResponse":{"adPlacements":[{"ad":"x"}],"adSlots":[{"slot":"y"}]},"adPlacements":[{"a":1}],"adSlots":[{"b":2}],"playerAds":[{"c":3}],"streamingData":{"ok":true}}"#.to_vec();
        let before = String::from_utf8_lossy(&res.body).to_string();
        match engine.handle_response(&req, &mut res) {
            Ok(_) => {
                let after = String::from_utf8_lossy(&res.body).to_string();
                println!(
                    "RESP|player_json|changed={}|before_len={}|after_len={}|adPlacements_after={}|body_after={}",
                    before != after,
                    before.len(),
                    after.len(),
                    after.contains("adPlacements"),
                    after
                );
            }
            Err(e) => println!("RESP|player_json|error={e}"),
        }
    }

    // 2) watch 页 HTML：Zen - Ads 用 AdGuard 语法脚本把 `ytInitialPlayerResponse.adPlacements` 置 undefined。
    {
        let watch_case = Case {
            kind: "response_watch_html".to_string(),
            method: Method::GET,
            req_type: RequestType::Document,
            referer: "https://www.youtube.com/".to_string(),
            deep: false,
            url: "https://www.youtube.com/watch?v=J4acceu5pks".to_string(),
        };
        let req = make_req(&watch_case);
        let mut res = zen_core::types::ResInfo::new(200);
        res.set_header("content-type", "text/html; charset=utf-8");
        res.body = br#"<html><head><script>var ytInitialPlayerResponse = {"adPlacements":[{"ad":"x"}],"adSlots":[{"slot":"y"}],"playerAds":[{"c":3}]};</script></head><body>ok</body></html>"#.to_vec();
        let before_len = res.body.len();
        match engine.handle_response(&req, &mut res) {
            Ok(_) => {
                let after = String::from_utf8_lossy(&res.body).to_string();
                println!(
                    "RESP|watch_html|injected={}|before_len={}|after_len={}|has_set_constant={}|has_json_prune={}|adPlacements_present={}",
                    res.body.len() != before_len,
                    before_len,
                    res.body.len(),
                    after.contains("set-constant"),
                    after.contains("json-prune"),
                    after.contains("adPlacements")
                );
            }
            Err(e) => println!("RESP|watch_html|error={e}"),
        }
    }
}

#[test]
fn probe_yt_decisions() {
    main_probe();
}
