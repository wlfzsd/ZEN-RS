//! 决策哈希对拍 v2（W0 语义护栏扩展版）。
//!
//! 口径来源：Go `zen-desktop/internal/networkrules/zz_golden_dump_test.go` 的
//! `TestZZGoldenDump`（命中规则序列＋block＋redirect，FNV-1a 64）。v2 在 v0 之上补三面：
//! * 请求决策：命中规则 `raw`/列表名/`disable_key`/动作与修饰符的**解析值**（Debug 展开，
//!   覆盖 `$csp=`、`$replace=`、`$jsonprune=`、`$removeheader=` 等取值，不只是名字）/条件值/
//!   `should_block`/`redirect_url`/modify 后 URL/`$document` 例外四位；
//! * 响应改写：走生产 `NetworkRules::modify_res`，把命中规则序列＋改写后响应头/正文一起摘要；
//! * 元素隐藏/scriptlet：按语料主机名走生产 `CosmeticInjector`，摘要生成 CSS/JS 与计数。
//! 并发确定性：同一语料 8 线程各跑一遍请求决策，哈希必须与单线程逐位相同。
//!
//! 为什么放在 `zen-filter/tests` 而不是 `zen-rules/tests`：规则集必须按生产装载口径进引擎
//! （`directives::scan_stream` 的 `!#if/!#else/!#endif` 状态机、`!#include`、cosmetic 行分流、
//! 1 MiB 超长行截断、BOM 处理）。`zen-rules` 是 `zen-filter` 的可选依赖，反向依赖会造成循环；
//! 把扫描器复制进测试会立刻产生"测试装载语义 vs 生产装载语义"的第二套实现。本文件**不修改
//! 任何生产源码**。
//!
//! 运行（必须带 `real-rules` feature）：
//! ```text
//! pwsh -NoProfile -File build.ps1 test -p zen-filter --features real-rules \
//!   --test decision_hash_test -- --nocapture --test-threads=1
//! ```
//! 输入来自仓库内 `测试临时/dh-guard/`（`gen_corpus.py` + `stage_rules.ps1` 生成）：
//! * `urls.txt`：每行一条 URL，去重、按码点排序；`data:`/`blob:` 行不喂引擎，只计数；
//! * `rules/*.cache.txt`：按文件名字典序装载，列表名 = 文件名去掉 `.cache.txt`。
//!
//! 环境变量：
//! * `DH_GUARD_DIR`：语料+规则目录（默认 `测试临时/dh-guard`）；
//! * `DH_ONLY_URLS`：只跑该文件里的 URL（快速迭代用；哈希口径不变，样本变小）；
//! * `DH_SKIP_CONC=1`：跳过 8 线程并发段（快速迭代用）；
//! * `DH_GUARD_DUMP`：逐 URL 累积哈希快照（两版 diff 定位差异 URL）。
#![cfg(feature = "real-rules")]

use std::fs;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use zen_core::types::{ReqInfo, ResInfo};
use zen_core::Exemption;
use zen_filter::engine::FilterEngine;
use zen_filter::rules_backend::ZenRulesBackend;
use zen_rules::NetworkRules;

/// 语料下限（验收：≥5 万条）。
const MIN_URLS: usize = 50_000;
/// 哈希口径版本：v0=仅请求决策（名字级），v1=去掉计时字段，v2=加入动作解析值/响应改写/元素隐藏。
const MODULE_VERSION: u32 = 2;
const CONCURRENCY_THREADS: usize = 8;

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// FNV-1a 64 流式哈希（Go `hash/fnv` 的 `fnv.New64a()`）。
///
/// 字段用"长度前缀 + 原文"编码：避免不同字段拼接产生同一字节流（例如 raw 里含 `|`
/// 时的歧义），保证同哈希＝同决策序列。
struct Fnv(u64);

impl Fnv {
    fn new() -> Self {
        Fnv(FNV_OFFSET)
    }

    fn byte(&mut self, b: u8) {
        self.0 ^= b as u64;
        self.0 = self.0.wrapping_mul(FNV_PRIME);
    }

    fn bytes(&mut self, data: &[u8]) {
        self.u32(data.len() as u32);
        for &b in data {
            self.byte(b);
        }
    }

    fn u32(&mut self, v: u32) {
        for b in v.to_le_bytes() {
            self.byte(b);
        }
    }

    fn u64(&mut self, v: u64) {
        for b in v.to_le_bytes() {
            self.byte(b);
        }
    }

    fn bool(&mut self, v: bool) {
        self.byte(if v { 1 } else { 0 });
    }

    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
}

fn guard_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("DH_GUARD_DIR") {
        return PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../测试临时/dh-guard")
        .to_path_buf()
}

fn list_name(path: &Path) -> String {
    let file = path.file_name().and_then(|n| n.to_str()).unwrap_or("list");
    let stem = file.strip_suffix(".cache.txt").unwrap_or(file);
    stem.to_string()
}

fn rule_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("读不到规则目录 {}：{e}", dir.display()))
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.to_string_lossy().ends_with(".cache.txt"))
        .collect();
    files.sort();
    files
}

fn read_corpus(path: &Path) -> Vec<String> {
    if let Ok(only) = std::env::var("DH_ONLY_URLS") {
        let text = fs::read_to_string(&only)
            .unwrap_or_else(|e| panic!("读不到 DH_ONLY_URLS={only}：{e}"));
        return text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
    }
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("读不到语料 {}：{e}", path.display()));
    let text = String::from_utf8_lossy(&bytes);
    let mut urls: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    urls.sort();
    urls.dedup();
    urls
}

#[derive(Default, Clone, Copy)]
struct ReqStats {
    applied: usize,
    blocked: usize,
    redirected: usize,
    exempted: usize,
}

fn document_req(url: &str) -> ReqInfo {
    let mut req = ReqInfo::get(url);
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    req.set_header("Sec-Fetch-User", "?1");
    req
}

/// 请求侧单变体：URL 原文 → 命中规则（含动作/修饰符/条件的**解析值**）→ 判定 → 例外。
fn hash_req_variant(net: &NetworkRules, hash: &mut Fnv, tag: &str, url: &str, navigation: bool) -> ReqStats {
    let mut req = if navigation { document_req(url) } else { ReqInfo::get(url) };
    let result = net.modify_req(&mut req);

    hash.str(tag);
    hash.str(url);
    hash.u32(result.applied.len() as u32);
    for rule in &result.applied {
        hash.str(rule.raw());
        hash.str(rule.filter_name().unwrap_or(""));
        hash.u32(rule.disable_key());
        hash.u32(rule.actions().len() as u32);
        for action in rule.actions() {
            hash.str(action.name());
            // 解析值（v2 关键）：Debug 展开包含正则原文、CSP 文本、cookie 参数等取值。
            hash.str(&format!("{action:?}"));
        }
        hash.u32(rule.queries().len() as u32);
        for query in rule.queries() {
            hash.str(query.name());
            hash.str(&format!("{query:?}"));
        }
        hash.u32(rule.conditions_and().len() as u32);
        for cond in rule.conditions_and() {
            hash.str(&format!("{cond:?}"));
        }
        // v3.3（条目 3）：内容类型从 Or 条件列表改成 `contenttype.Mask` 位掩码
        // （上游 contenttype.go:10-46），这里改记 12 位掩码值；细节哈希因此变化，
        // 变化原因映射见 docs/RULES_V33_ALIGN.md（条目 3）。
        hash.u32(u32::from(rule.content_types()));
    }
    hash.str("D");
    hash.bool(result.should_block);
    hash.str(result.redirect_url.as_deref().unwrap_or(""));
    hash.str("F");
    hash.str(&req.full_url());
    hash.str("X");
    let exemptions = net.active_exemptions(&req);
    hash.str(&exemptions.query_value());
    ReqStats {
        applied: result.applied.len(),
        blocked: result.should_block as usize,
        redirected: result.redirect_url.is_some() as usize,
        exempted: !exemptions.is_empty() as usize,
    }
}

/// 一次完整请求侧遍历（S=子资源，N=顶层导航）。8 线程并发段与单线程段共用本函数，
/// 因此"并发哈希 == 单线程哈希"就是逐条决策序列相同的证据。
fn request_pass(net: &NetworkRules, urls: &[String], hash: &mut Fnv, dump: &mut Option<BufWriter<File>>) -> (ReqStats, usize) {
    let mut total = ReqStats::default();
    let mut ignored = 0usize;
    for url in urls {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            ignored += 1;
            hash.str("Z");
            hash.str(url);
            continue;
        }
        // 形如 http(s) 但 url 解析器拒收的条目（如非法 IPv4 主机）：引擎的 ReqInfo::get 会
        // panic，语料里这类只可能来自合成样本。只把原文进哈希、不喂引擎，避免一个坏样本
        // 打断整轮基线；数量和原因在输出里以 ignored 一并体现。
        if url::Url::parse(url).is_err() {
            ignored += 1;
            hash.str("I");
            hash.str(url);
            continue;
        }
        let sub = hash_req_variant(net, hash, "S", url, false);
        if let Some(w) = dump.as_mut() {
            let _ = writeln!(
                w,
                "S\t{:016x}\tapplied={}\tblocked={}\tredirected={}\t{}",
                hash.0, sub.applied, sub.blocked, sub.redirected, url
            );
        }
        let nav = hash_req_variant(net, hash, "N", url, true);
        if let Some(w) = dump.as_mut() {
            let _ = writeln!(
                w,
                "N\t{:016x}\tapplied={}\tblocked={}\tredirected={}\t{}",
                hash.0, nav.applied, nav.blocked, nav.redirected, url
            );
        }
        total.applied += sub.applied + nav.applied;
        total.blocked += sub.blocked;
        total.redirected += sub.redirected;
        total.exempted += sub.exempted + nav.exempted;
    }
    (total, ignored)
}

fn headers_snapshot(res: &ResInfo) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = res
        .headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_ascii_lowercase(),
                String::from_utf8_lossy(value.as_bytes()).to_string(),
            )
        })
        .collect();
    headers.sort();
    headers
}

/// URL → 主机名（IPv6 字面量保留 `[...]`；端口剥掉）。语料里含 IPv6/端口形态，
/// 直接用 `split(':')` 会把 `[2001:db8::1]` 截成 `[2001`，再拼回 URL 就非法。
fn host_of(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = if authority.starts_with('[') {
        let end = authority.find(']')?;
        authority[..=end].to_string()
    } else {
        authority.split(':').next()?.to_string()
    };
    let host = host.to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// 一组"真实响应改写"样本：URL 与响应形态都取自规则集里真实存在的响应侧动作规则
/// （`$csp=`、`$replace=`、`$jsonprune=`、`$remove-js-constant=`）。
struct ResponseCase {
    id: &'static str,
    url: &'static str,
    content_type: &'static str,
    body: &'static str,
}

const RESPONSE_CASES: &[ResponseCase] = &[
    ResponseCase {
        id: "csp-hugo3c",
        url: "https://hugo3c.tw/",
        content_type: "text/html; charset=utf-8",
        body: "<html><head><title>t</title></head><body>ok</body></html>",
    },
    ResponseCase {
        id: "csp-zoukankan",
        url: "https://zoukankan.com/",
        content_type: "text/html; charset=utf-8",
        body: "<html><body>z</body></html>",
    },
    ResponseCase {
        id: "jsonprune-yt-player",
        url: "https://www.youtube.com/youtubei/v1/player",
        content_type: "application/json",
        body: r#"{"adPlacements":[{"a":1}],"adSlots":[{"b":2}],"playerAds":[{"c":3}],"streamingData":{"x":1}}"#,
    },
    ResponseCase {
        id: "remove-js-constant-yt",
        url: "https://www.youtube.com/watch?v=abc123",
        content_type: "text/html; charset=utf-8",
        body: "<script>var ytInitialPlayerResponse={playerConfig:{ssapConfig:1},adPlacements:[1]};</script>",
    },
    ResponseCase {
        id: "replace-filecr",
        url: "https://filecr.com/wp-content/cache/autoptimize/js/autoptimize_x1.js",
        content_type: "application/javascript",
        body: "var adsSrc='banner';var keep=1;",
    },
    ResponseCase {
        id: "replace-simpmusic",
        url: "https://simpmusic.org/_next/static/chunks/x1.js",
        content_type: "application/javascript",
        body: "(0,d.DetectAdblock)(t=>{console.error(\"ad\")});",
    },
    ResponseCase {
        id: "replace-simpmusic-body2",
        url: "https://simpmusic.org/_next/static/chunks/x1.js",
        content_type: "application/javascript",
        body: "(0,d.DetectAdblock)(()=>{console.error(\"ad\")});",
    },
    ResponseCase {
        id: "replace-mmdm",
        url: "https://mmdm.ru/static/users/js/login.x1.js",
        content_type: "application/javascript",
        body: "yaCounter12345.reachGoal('go');var x=1;",
    },
    ResponseCase {
        id: "replace-picoworkers",
        url: "https://picoworkers.com/login.php",
        content_type: "text/html; charset=utf-8",
        body: "<script src=\"/fingerprint2.js\" integrity=\"sha256-abc\"></script>",
    },
    ResponseCase {
        id: "no-match-control",
        url: "https://example.org/none",
        content_type: "text/html",
        body: "<html><body>control</body></html>",
    },
];

struct ResStats {
    cases: usize,
    modified: usize,
    header_changed: usize,
    body_changed: usize,
}

/// 响应侧摘要：走生产 `modify_res`，把命中序列 + 改写后的响应头/正文一起进哈希。
fn hash_response_case(net: &NetworkRules, hash: &mut Fnv, case: &ResponseCase) -> (bool, bool, bool) {
    let mut req = ReqInfo::get(case.url);
    req.set_header("Accept", "text/html");
    req.set_header("Sec-Fetch-Dest", "document");
    req.set_header("Sec-Fetch-Mode", "navigate");
    req.set_header("Sec-Fetch-User", "?1");
    let mut res = ResInfo::new(200);
    res.set_header("Content-Type", case.content_type);
    res.set_header("Cache-Control", "no-store");
    res.body = case.body.as_bytes().to_vec();

    let before_headers = headers_snapshot(&res);
    let before_body = res.body.clone();
    let applied = net.modify_res(&req, &mut res).unwrap_or_else(|e| {
        panic!("modify_res 失败 case={} url={} err={e:?}", case.id, case.url)
    });
    let after_headers = headers_snapshot(&res);

    hash.str("RES");
    hash.str(case.id);
    hash.str(case.url);
    hash.str(case.content_type);
    hash.u32(res.status as u32);
    hash.bytes(&before_body);
    hash.u32(applied.len() as u32);
    for rule in &applied {
        hash.str(rule.raw());
        hash.str(rule.filter_name().unwrap_or(""));
        hash.u32(rule.disable_key());
        for action in rule.actions() {
            hash.str(action.name());
            hash.str(&format!("{action:?}"));
        }
    }
    hash.u32(after_headers.len() as u32);
    for (name, value) in &after_headers {
        hash.str(name);
        hash.str(value);
    }
    hash.bytes(&res.body);

    let header_changed = before_headers != after_headers;
    let body_changed = before_body != res.body;
    (applied.len() > 0 || header_changed || body_changed, header_changed, body_changed)
}

struct CosmeticStats {
    hosts: usize,
    css_bytes: usize,
    js_bytes: usize,
    selectors: usize,
    scriptlet_calls: usize,
    skipped: usize,
    exempt_hosts: usize,
    cosmetic_rules: usize,
    scriptlet_rules: usize,
    extended_rules: usize,
    css_rule_rules: usize,
    js_rule_rules: usize,
    unknown_scriptlet_rules: usize,
    unknown_names: Vec<String>,
}

/// 元素隐藏/scriptlet 摘要：对语料里出现的每个主机名走生产注入器生成 CSS/JS，
/// 其 `$document` 例外也取自生产 `active_exemptions`（W2 主战场：注入器体积与语义）。
fn cosmetic_pass(engine: &FilterEngine, net: &NetworkRules, urls: &[String], hash: &mut Fnv) -> CosmeticStats {
    let injector = engine.injector();
    let mut hosts: Vec<String> = urls
        .iter()
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .filter_map(|u| host_of(u))
        // 语料里形如 `http://999.1.1.1/` 的合成样本 host 会被 url 解析器拒收，
        // 拼回 `https://host/` 再构造 ReqInfo 会 panic（ReqInfo::get 内部 expect）。
        // 这类主机不参与元素隐藏段：它们连请求侧都不喂引擎（见 request_pass 的 I 分支）。
        .filter(|h| url::Url::parse(&format!("https://{h}/")).is_ok())
        .collect();
    hosts.sort();
    hosts.dedup();

    let mut stats = CosmeticStats {
        hosts: hosts.len(),
        css_bytes: 0,
        js_bytes: 0,
        selectors: 0,
        scriptlet_calls: 0,
        skipped: 0,
        exempt_hosts: 0,
        cosmetic_rules: injector.cosmetic_rule_count(),
        scriptlet_rules: injector.scriptlet_rule_count(),
        extended_rules: injector.extended_rule_count(),
        css_rule_rules: injector.css_rule_count(),
        js_rule_rules: injector.js_rule_count(),
        unknown_scriptlet_rules: injector.unknown_scriptlet_rule_count(),
        unknown_names: injector.unknown_scriptlet_names(),
    };
    hash.str("COS");
    hash.u32(stats.hosts as u32);
    hash.u32(stats.cosmetic_rules as u32);
    hash.u32(stats.scriptlet_rules as u32);
    hash.u32(stats.extended_rules as u32);
    hash.u32(stats.css_rule_rules as u32);
    hash.u32(stats.js_rule_rules as u32);
    hash.u32(stats.unknown_scriptlet_rules as u32);
    for name in &stats.unknown_names {
        hash.str(name);
    }
    for host in &hosts {
        // 文档级例外：与请求侧 N 变体同一口径（`active_exemptions`）。
        let req = document_req(&format!("https://{host}/"));
        let exemption: Exemption = net.active_exemptions(&req);
        if !exemption.is_empty() {
            stats.exempt_hosts += 1;
        }
        // 生成侧用零例外：例外位本身已被真实规则集全站置为 eh+ji（见文档"已知问题 F1"），
        // 若把例外传进去，所有主机 CSS 都是空串，注入器生成能力就测不到了。
        // 例外值仍逐主机进哈希（下面 hash.str(&exemption.query_value())），分布变化照样可见。
        let bundle = injector.assets_for_with_exemption(host, Exemption::NONE);
        if std::env::var("DH_DEBUG_COSMETIC").is_ok() && stats.hosts <= 12 {
            println!(
                "COSDBG host={host} ex={} css_bytes={} selectors={} js_bytes={} scriptlets={}",
                exemption.query_value(),
                bundle.css.len(),
                bundle.css_selectors,
                bundle.js.len(),
                bundle.scriptlets
            );
        }
        hash.str(host);
        hash.str(&exemption.query_value());
        hash.str(&bundle.css);
        hash.str(&bundle.js);
        hash.u32(bundle.css_selectors as u32);
        hash.u32(bundle.scriptlets as u32);
        for skipped in &bundle.skipped_scriptlets {
            hash.str(skipped);
        }
        stats.css_bytes += bundle.css.len();
        stats.js_bytes += bundle.js.len();
        stats.selectors += bundle.css_selectors;
        stats.scriptlet_calls += bundle.scriptlets;
        stats.skipped += bundle.skipped_scriptlets.len();
    }
    stats
}

#[test]
fn decision_hash_is_deterministic_and_matches_baseline_reference() {
    let guard = guard_dir();
    let rules_dir = guard.join("rules");
    let corpus_path = guard.join("urls.txt");
    // 夹具是**机器本地输入**：规则集来自 %LOCALAPPDATA%\Zen\filters（stage_rules.ps1 的拷贝源）、
    // 语料来自 %LOCALAPPDATA%\Zen\Logs\decisions.jsonl（gen_corpus.py:18-20），且 测试临时/ 被
    // .gitignore 排除 ⇒ 干净检出（CI）没有任何可再生路径。缺夹具时**显式 SKIP** 而不是 FAIL：
    // 否则 clean checkout 的 `cargo test --workspace` 必红，真实回归反而被淹没
    // （docs/HARNESS_FIX.md、docs/ACCEPT_20261213.md §2.1）。这与仓库既有门约定同形——
    // docs/QUIT_CHANNEL_FIX.md §6：门未开时 quit_hidden 的 T1/T2/T4/T5 打印 SKIP 并按 ok 记。
    // 严格模式：CI 想强制跑该护栏时设 ZEN_DH_GUARD_STRICT=1（缺夹具即 FAIL）。
    if !rules_dir.is_dir() || !corpus_path.is_file() {
        let msg = format!(
            "缺夹具 rules={} urls={}：先跑 测试临时/dh-guard/stage_rules.ps1 + gen_corpus.py（源为本机 Go 客户端缓存/日志，不随仓库分发）",
            rules_dir.display(),
            corpus_path.display()
        );
        let strict = std::env::var("ZEN_DH_GUARD_STRICT")
            .map(|v| v != "0")
            .unwrap_or(false);
        if strict {
            panic!("{msg}（ZEN_DH_GUARD_STRICT=1：禁止跳过）");
        }
        // 默认 cargo 会把**通过用例**的 stdout 捕获不显示；看 SKIP 证据要加 -- --nocapture：
        //   cargo test -p zen-filter --features real-rules --test decision_hash_test -- --nocapture
        println!("DH_GUARD=SKIP {msg}");
        eprintln!("DH_GUARD=SKIP {msg}");
        return;
    }

    let started = Instant::now();

    // ---- 装载：与生产 FilterEngine::add_list_text + finalize 完全同一条链 ----
    let net = Arc::new(NetworkRules::new());
    let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(Arc::clone(&net))));
    let files = rule_files(&rules_dir);
    assert!(!files.is_empty(), "规则目录为空：{}", rules_dir.display());
    let mut parsed = 0usize;
    for file in &files {
        let bytes = fs::read(file).unwrap_or_else(|e| panic!("读不到 {}：{e}", file.display()));
        let decoded = String::from_utf8_lossy(&bytes);
        let text = zen_core::strip_bom(&decoded);
        let counts = engine.add_list_text(text, &list_name(file), false);
        parsed += counts.rules + counts.exceptions;
    }
    let load_ms = started.elapsed().as_millis();
    let rules_before_finalize = net.rule_count();
    engine.finalize();
    let rules = net.rule_count();
    let badfilters = rules_before_finalize.saturating_sub(rules);

    // ---- 语料 ----
    let corpus = read_corpus(&corpus_path);
    if std::env::var("DH_ONLY_URLS").is_err() {
        assert!(
            corpus.len() >= MIN_URLS,
            "语料不足：urls={} < {MIN_URLS}",
            corpus.len()
        );
    }

    // ---- ① 请求决策（含动作/修饰符解析值、$document 例外） ----
    let mut dump = std::env::var("DH_GUARD_DUMP").ok().map(|path| {
        let file = File::create(&path).unwrap_or_else(|e| panic!("创建 dump {path} 失败：{e}"));
        BufWriter::new(file)
    });
    let move_started = Instant::now();
    let mut req_hash = Fnv::new();
    let (req_stats, ignored) = request_pass(&net, &corpus, &mut req_hash, &mut dump);
    if let Some(mut w) = dump {
        let _ = w.flush();
    }
    let match_ms = move_started.elapsed().as_millis();

    // 决策哈希 = 全局装载计数 + 请求侧摘要（两级 FNV：第二级只喂 req_hash 的 8 字节）。
    let mut hash = Fnv::new();
    hash.str("G");
    hash.u32(MODULE_VERSION);
    hash.u32(files.len() as u32);
    hash.u32(rules as u32);
    hash.u32(parsed as u32);
    hash.u32(net.inert_count() as u32);
    hash.u32(net.fallback_redirect_count() as u32);
    hash.u32(engine.parse_error_count() as u32);
    hash.u32(corpus.len() as u32);
    hash.u64(req_hash.0);

    // ---- ② 响应改写（生产 modify_res） ----
    let mut res_hash = Fnv::new();
    let mut res_stats = ResStats {
        cases: RESPONSE_CASES.len(),
        modified: 0,
        header_changed: 0,
        body_changed: 0,
    };
    for case in RESPONSE_CASES {
        let (modified, header_changed, body_changed) = hash_response_case(&net, &mut res_hash, case);
        if modified {
            res_stats.modified += 1;
        }
        if header_changed {
            res_stats.header_changed += 1;
        }
        if body_changed {
            res_stats.body_changed += 1;
        }
    }

    // ---- ③ 元素隐藏/scriptlet 生成摘要 ----
    let cosmetic_started = Instant::now();
    let mut cosmetic_hash = Fnv::new();
    let cos = cosmetic_pass(&engine, &net, &corpus, &mut cosmetic_hash);
    let cosmetic_ms = cosmetic_started.elapsed().as_millis();

    // ---- ④ 并发确定性：8 线程各跑一遍请求侧，哈希必须与单线程逐位相同 ----
    let conc_started = Instant::now();
    let (conc_ok, conc_unique, conc_ms) = if std::env::var("DH_SKIP_CONC").is_ok() {
        (0usize, 0usize, 0u128)
    } else {
        let urls = Arc::new(corpus.clone());
        let mut handles = Vec::with_capacity(CONCURRENCY_THREADS);
        for _ in 0..CONCURRENCY_THREADS {
            let net = Arc::clone(&net);
            let urls = Arc::clone(&urls);
            handles.push(std::thread::spawn(move || {
                let mut h = Fnv::new();
                let mut no_dump: Option<BufWriter<File>> = None;
                let _ = request_pass(&net, &urls, &mut h, &mut no_dump);
                h.0
            }));
        }
        let mut hashes: Vec<u64> = Vec::with_capacity(CONCURRENCY_THREADS);
        for handle in handles {
            hashes.push(handle.join().expect("并发线程 panic"));
        }
        let ok = hashes.iter().filter(|&&h| h == req_hash.0).count();
        let mut unique = hashes.clone();
        unique.sort_unstable();
        unique.dedup();
        (ok, unique.len(), conc_started.elapsed().as_millis())
    };

    let elapsed_ms = started.elapsed().as_millis();

    // ---- 输出契约：单一可解析行（baseline 脚本按此前缀取值） ----
    println!(
        "DECISION_HASH={:016x} module={} urls={} rules={} ignored={} lists={} applied={} blocked={} redirects={} exempt_urls={} parse_errors={} load_ms={} match_ms={} elapsed_ms={}",
        hash.0,
        MODULE_VERSION,
        corpus.len() - ignored,
        rules,
        ignored,
        files.len(),
        req_stats.applied,
        req_stats.blocked,
        req_stats.redirected,
        req_stats.exempted,
        engine.parse_error_count(),
        load_ms,
        match_ms,
        elapsed_ms
    );
    println!(
        "REQ_HASH={:016x} req_only=1 (并发比对基准)",
        req_hash.0
    );
    println!(
        "MODIFY_RES_HASH={:016x} cases={} modified={} headers_changed={} body_changed={}",
        res_hash.0, res_stats.cases, res_stats.modified, res_stats.header_changed, res_stats.body_changed
    );
    println!(
        "COSMETIC_HASH={:016x} hosts={} cosmetic_rules={} extended_rules={} scriptlet_rules={} css_rules={} js_rules={} unknown_scriptlet_rules={} unknown_names={} selectors={} css_bytes={} js_bytes={} scriptlet_calls={} skipped={} exempt_hosts={} cosmetic_ms={}",
        cosmetic_hash.0,
        cos.hosts,
        cos.cosmetic_rules,
        cos.extended_rules,
        cos.scriptlet_rules,
        cos.css_rule_rules,
        cos.js_rule_rules,
        cos.unknown_scriptlet_rules,
        cos.unknown_names.len(),
        cos.selectors,
        cos.css_bytes,
        cos.js_bytes,
        cos.scriptlet_calls,
        cos.skipped,
        cos.exempt_hosts,
        cosmetic_ms
    );
    println!(
        "CONCURRENCY=threads={} ok={} unique={} hash={:016x} ms={}",
        CONCURRENCY_THREADS, conc_ok, conc_unique, req_hash.0, conc_ms
    );
    println!(
        "DECISION_HASH_META parsed_rules={parsed} rules_before_finalize={rules_before_finalize} badfilter_removed={badfilters} inert={} fallback_redirects={}",
        net.inert_count(),
        net.fallback_redirect_count()
    );

    // ---- 守卫：哈希必须真的覆盖到非空判定面（防"全 allow 空跑"假绿） ----
    assert!(rules > 0, "规则装载为 0 条：引擎或列表装载链异常");
    assert!(req_stats.applied > 0, "语料没有任何命中规则：语料/规则不匹配，哈希是空转");
    assert!(req_stats.blocked > 0, "语料没有任何 should_block=true：语料与规则不匹配");
    assert!(hash.0 != 0, "哈希为 0");
    assert!(
        req_stats.exempted > 0,
        "语料没有任何 $document 例外命中（v2 要求 ≥1 个非零样本，否则例外字段无判别力）"
    );
    assert!(
        res_stats.modified > 0,
        "响应改写样本全部未命中（modify_res 摘要无判别力）"
    );
    assert!(cos.css_bytes > 0, "cosmetic CSS 生成为空：注入器未被覆盖");
    assert!(
        std::env::var("DH_SKIP_CONC").is_ok() || (conc_ok == CONCURRENCY_THREADS && conc_unique == 1),
        "并发哈希与单线程不一致：ok={conc_ok}/{CONCURRENCY_THREADS} unique={conc_unique}"
    );

    // 可选的基线断言：CI/改动后对拍时设置 DH_GUARD_EXPECT_HASH。
    if let Ok(expected) = std::env::var("DH_GUARD_EXPECT_HASH") {
        let expected = expected.trim().trim_start_matches("0x").to_ascii_lowercase();
        let actual = format!("{:016x}", hash.0);
        assert_eq!(
            actual, expected,
            "决策哈希与基线不一致：actual={actual} expected={expected}"
        );
    }
}
