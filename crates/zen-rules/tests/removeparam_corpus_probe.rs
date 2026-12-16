// theme=engine-probe status=oneoff date=2026-12-11
//! **C 类 52 行复现探针**（`docs\REMOVEPARAM_PARITY.md:91`）：
//! `||www.google.*/search?$doc,removeparam=client` 在**全语料**下不生效、在**隔离语料**下生效。
//!
//! 本探针只复现差异（不做二分）：
//! 1. 载入全部 `*.cache.txt`（`测试临时\bigcfg-20261210-0407\data\filters`）→ `dedup` →
//!    `apply_badfilters` → 发 document 导航请求，看 `client` 是否被删、该规则是否进 `applied`；
//! 2. 只载入含该规则的单文件 → 同请求 → 再看一次。
//!
//! 运行：
//! ```text
//! cargo test -p zen-rules --release --test removeparam_corpus_probe -- --ignored --nocapture
//! ```
//! 输入（可环境变量覆盖）：`ZEN_RP_LISTS`（目录）、`ZEN_RP_URL`（请求 URL）、`ZEN_RP_SINGLE`（单文件）。

use std::path::{Path, PathBuf};

use zen_core::types::{ReqInfo, RequestType};
use zen_rules::NetworkRules;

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
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => default,
    }
}

fn make_doc_req(url: &str) -> ReqInfo {
    let mut req = ReqInfo::get(url);
    req.set_header("Sec-Fetch-User", "?1");
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    req.req_type = RequestType::Document;
    req
}

/// （是否仍带 client 参数, 是否应用了 removeparam=client 规则, applied 条数）
fn probe(net: &NetworkRules, url: &str) -> (bool, bool, usize) {
    let mut req = make_doc_req(url);
    let result = net.modify_req(&mut req);
    let still = req
        .url
        .query()
        .map(|q| q.split('&').any(|seg| seg.starts_with("client=")))
        .unwrap_or(false);
    let hit = result
        .applied
        .iter()
        .any(|rule| rule.raw().contains("removeparam=client"));
    (still, hit, result.applied.len())
}

fn load_files(net: &NetworkRules, files: &[PathBuf]) -> (usize, usize) {
    let mut parsed = 0usize;
    let mut errors = 0usize;
    for file in files {
        let name = file.file_name().and_then(|n| n.to_str()).map(|s| s.to_string());
        let text = String::from_utf8_lossy(&std::fs::read(file).unwrap_or_default()).into_owned();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('!') || trimmed.starts_with('[') {
                continue;
            }
            if trimmed.starts_with('#') {
                continue;
            }
            match net.parse_rule(trimmed, name.as_deref()) {
                Ok(true) => parsed += 1,
                Ok(false) => {}
                Err(_) => errors += 1,
            }
        }
    }
    (parsed, errors)
}

#[test]
#[ignore = "C 类复现探针：全语料 vs 单列表，手动跑（release）"]
fn removeparam_corpus_probe() {
    let lists_dir = env_path(
        "ZEN_RP_LISTS",
        workspace_root()
            .join("测试临时")
            .join("bigcfg-20261210-0407")
            .join("data")
            .join("filters"),
    );
    let url = std::env::var("ZEN_RP_URL")
        .unwrap_or_else(|_| "https://www.google.com/search?q=test&client=firefox-b-d".to_string());
    let single = env_path(
        "ZEN_RP_SINGLE",
        lists_dir.join("3b3a42975d289f6d61fcd0879203990565e118b9309724c464d98c50744eb2f8.cache.txt"),
    );

    // ---- 场景 1：全语料 ----
    let mut files: Vec<PathBuf> = std::fs::read_dir(&lists_dir)
        .unwrap_or_else(|e| panic!("读规则目录失败 {lists_dir:?}: {e}"))
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    let all = NetworkRules::new();
    let (parsed, errors) = load_files(&all, &files);
    let removed = all.dedup();
    all.apply_badfilters();
    let (still_all, hit_all, applied_all) = probe(&all, &url);

    // ---- 场景 2：只载入含该规则的单文件 ----
    let one = NetworkRules::new();
    let (parsed_one, errors_one) = load_files(&one, std::slice::from_ref(&single));
    let removed_one = one.dedup();
    one.apply_badfilters();
    let (still_one, hit_one, applied_one) = probe(&one, &url);

    println!(
        "RP_CORPUS files={} parsed={parsed} errors={errors} dedup_removed={removed} url={url}",
        files.len()
    );
    println!("RP_CORPUS full still_has_client={still_all} rule_applied={hit_all} applied={applied_all}");
    println!(
        "RP_CORPUS single file={} parsed={parsed_one} errors={errors_one} dedup_removed={removed_one}",
        single.file_name().and_then(|n| n.to_str()).unwrap_or("?")
    );
    println!("RP_CORPUS single still_has_client={still_one} rule_applied={hit_one} applied={applied_one}");
    println!(
        "RP_CORPUS verdict {} (full_deleted={} single_deleted={})",
        if still_all && !still_one {
            "REPRODUCED"
        } else if still_all == still_one {
            "SAME_BOTH"
        } else {
            "INVERTED"
        },
        !still_all,
        !still_one
    );

    assert!(!files.is_empty());
}
