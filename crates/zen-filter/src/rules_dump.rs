//! 规则集指纹 dump（采集通道）：把「规则集内容哈希 + 规则文本条数 + 逐列表统计 + 装载计数」
//! 以结构化 JSON 吐出来，供 `scripts/hash_matrix.py` 的规则指纹对照从"推演级"变为"实测级"。
//!
//! 口径（与 `docs/DECISION_HASH_GUARD.md` §0.2 / §11.5 一致）：
//!
//! * `rules_hash`：与生产重载诊断**同一算法**——`NetworkRules::all_rule_texts()` 排序后逐条
//!   喂 `DefaultHasher`（固定键、跨进程稳定；生产实现见
//!   `crates/zen-net/src/app.rs:2143-2153` 的 `ZEN_RELOAD_DIAG_HASH` 分支），写成 16 位小写 hex；
//!   `rule_texts` = 参与哈希的规则条数。
//! * 装载走生产同一条链：`FilterEngine::add_list_text`（含 `!#if/!#else/!#endif` 状态机、
//!   `!#include` 跳过、cosmetic 行分流、BOM 剥除、1 MiB 超长行截断）→ `compact` →
//!   `apply_badfilters` → `dedup`。与 `crates/zen-filter/examples/parity_engine.rs:338-369`
//!   的"生产装载入口 → finalize 同序"完全一致；本模块不另写解析/统计逻辑。
//! * `lists[]`：`id`＝列表名（`<name>.cache.txt` 去掉 `.cache.txt`），`entries`＝finalize 后
//!   归属该列表的规则条数（求和恒等于 `rule_texts`，自检不过直接报错），`hash`＝该列表规则
//!   文本排序后的同一算法 16 位 hex；`sha256`/`bytes`/`raw_lines` 与
//!   `scripts/hash_matrix.py fingerprint` 的逐列表口径一致，可直接对拍。
//!
//! 边界（不要当成已覆盖）：只覆盖**规则输入侧**（缓存正文 → 引擎装载 → 统计）。不含
//! 墙钟计时、不含判定结果、不含配置里的 `trusted` 标记与用户规则（目录级语料口径，与
//! `parity_engine` 同口径）；`rules_hash` 只与同目录、同装载序的结果可比。

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::engine::FilterEngine;
use crate::rules_backend::ZenRulesBackend;

/// 缓存正文文件后缀（`ListStore::content_path` 同口径：`<cache_key>.cache.txt`）。
const CACHE_SUFFIX: &str = ".cache.txt";

/// 没有 `filter_name` 归属的规则统一记到这个名字下，保证 `lists[]` 求和恒等于 `rule_texts`。
const UNATTRIBUTED_LIST: &str = "(unattributed)";

/// 一个列表的 dump 结果（`id/entries/hash` 为约定字段；`sha256/bytes/raw_lines` 供指纹对拍）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RulesDumpList {
    /// 列表名（缓存文件名去掉 `.cache.txt`；与 `hash_matrix.py fingerprint` 的 `name` 同口径）。
    pub id: String,
    /// finalize 后归属该列表的规则条数。
    pub entries: usize,
    /// 该列表规则文本（排序后）的内容哈希，16 位小写 hex，算法同 `rules_hash`。
    pub hash: String,
    /// 缓存正文的 sha256（64 位小写 hex，同 `hash_matrix.py fingerprint` 的逐列表 `sha256`）。
    pub sha256: String,
    /// 缓存正文字节数。
    pub bytes: usize,
    /// 缓存正文行数（`str::lines().count()`，同 `parity_engine` 的 `raw_lines`）。
    pub raw_lines: usize,
}

/// 规则集指纹 dump（字段名与 `docs/DECISION_HASH_GUARD.md` §0.2 口径对齐）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RulesDump {
    /// 规则集内容哈希：`all_rule_texts()` 排序后逐条 `DefaultHasher`，16 位小写 hex。
    pub rules_hash: String,
    /// 参与 `rules_hash` 的规则条数（finalize 之后）。
    pub rule_texts: usize,
    /// 逐列表统计（按列表名字典序；`entries` 求和＝`rule_texts`）。
    pub lists: Vec<RulesDumpList>,
    /// 装载期解析出的规则条数（主规则＋例外，finalize 之前；对应 `parsed_total`）。
    pub parsed: usize,
    /// finalize 之后的规则条数（对应 §0.2 的 `stored_total`）。
    pub finalize: usize,
    /// `$badfilter` 整条禁用的规则数（对应 §0.2 的 `badfilter`）。
    pub badfilter: usize,
    /// 覆盖去重删除的规则数（对应 §0.2 的 `dedup`）。
    pub dedup: usize,
    /// 惰性规则条数（解析成功但永不命中，如 `$popup`；对应 §0.2/§0 的 `inert`）。
    pub inert: usize,
    /// 解析失败条数（跨列表累计；对应 §0.2 的 `parse_errors`）。
    pub parse_errors: usize,
    /// 引擎版本：与 `zen-plus-rs --version` 同源（`zen_core::constants::VERSION`）。
    pub engine_version: String,
}

/// 一个已装载列表的输入侧指纹（finalize 之前先记下来，供 `lists[]` 对拍）。
struct LoadedList {
    id: String,
    sha256: String,
    bytes: usize,
    raw_lines: usize,
}

/// 从规则缓存目录装载并生成 dump：只读 `*.cache.txt`，不联网、不占端口、不改判定。
///
/// 目录不存在 / 没有 `*.cache.txt` / 有读不出的文件都会返回 `Err`（不静默吐空 dump）。
pub fn dump_rules_from_cache_dir(cache_dir: &Path) -> zen_core::Result<RulesDump> {
    if !cache_dir.is_dir() {
        return Err(zen_core::ZenError::new(
            zen_core::ErrorKind::Io,
            format!(
                "规则缓存目录不存在或不是目录：{}（用 --data-dir 或 ZEN_PLUS_DATA_DIR 指定数据目录，规则在其 filters 子目录下）",
                cache_dir.display()
            ),
        ));
    }
    let files = collect_cache_files(cache_dir)?;
    if files.is_empty() {
        return Err(zen_core::ZenError::new(
            zen_core::ErrorKind::Io,
            format!("规则缓存目录里没有 *{CACHE_SUFFIX}：{}", cache_dir.display()),
        ));
    }

    // 生产同一条装载链：FilterEngine + 真实 zen-rules 后端。
    let rules = Arc::new(zen_rules::NetworkRules::new());
    let engine = FilterEngine::new(Arc::new(ZenRulesBackend::new(rules.clone())));

    let mut parsed = 0usize;
    let mut loaded: Vec<LoadedList> = Vec::with_capacity(files.len());
    for (id, path) in &files {
        let bytes = std::fs::read(path).map_err(|e| {
            zen_core::ZenError::with_source(
                zen_core::ErrorKind::Io,
                format!("读规则缓存正文失败：{}", path.display()),
                e,
            )
        })?;
        let sha256 = sha256_hex(&bytes);
        let text = String::from_utf8_lossy(&bytes);
        let raw_lines = text.lines().count();
        let counts = engine.add_list_text(text.as_ref(), id, false);
        parsed += counts.rules + counts.exceptions;
        loaded.push(LoadedList {
            id: id.clone(),
            sha256,
            bytes: bytes.len(),
            raw_lines,
        });
    }
    let parse_errors = engine.parse_error_count();

    // finalize 与生产同序（compact → apply_badfilters → dedup）；手动调用是为了拿到分项返回数
    // （`FilterEngine::finalize` 内部同序，但不返回计数）。
    let backend = engine.backend().clone();
    backend.compact();
    let badfilter = backend.apply_badfilters();
    let dedup = backend.dedup();
    let finalize = backend.rule_count();
    let inert = backend.inert_count();

    // 全局内容哈希：与生产重载诊断同一算法（排序后逐条 Hash）。
    let mut texts = rules.all_rule_texts();
    texts.sort_unstable();
    let rules_hash = hash_texts(&texts);
    let rule_texts = texts.len();

    let lists = attribute_lists(&loaded, &rules);
    let summed: usize = lists.iter().map(|list| list.entries).sum();
    if summed != rule_texts {
        return Err(zen_core::ZenError::new(
            zen_core::ErrorKind::System,
            format!(
                "rules dump 自检失败：lists 求和 {summed} != rule_texts {rule_texts}（归属统计与参与哈希的规则集不一致）"
            ),
        ));
    }

    Ok(RulesDump {
        rules_hash,
        rule_texts,
        lists,
        parsed,
        finalize,
        badfilter,
        dedup,
        inert,
        parse_errors,
        engine_version: zen_core::constants::VERSION.to_string(),
    })
}

/// 序列化成 JSON（不写文件：写盘由调用方决定，便于测试/守门脚本复用）。
pub fn dump_rules_to_json(dump: &RulesDump) -> String {
    // 防御: 结构体字段全是 usize/String 且无 NaN，序列化理论上不会失败；但失败时静默
    //       返回空串会让调用方写出非法 JSON，所以这里 panic 由测试/CLI 立即暴露。
    // | 依据: crates/zen-filter/src/rules_dump.rs 的 RulesDump 定义（无自定义 Serialize）
    // | 移除: 结构体开始出现可能序列化失败的字段（自定义 Serialize/浮点 NaN）时
    serde_json::to_string_pretty(dump).expect("rules dump JSON serialization cannot fail")
}

fn collect_cache_files(cache_dir: &Path) -> zen_core::Result<Vec<(String, PathBuf)>> {
    let entries = std::fs::read_dir(cache_dir).map_err(|e| {
        zen_core::ZenError::with_source(
            zen_core::ErrorKind::Io,
            format!("读规则缓存目录失败：{}", cache_dir.display()),
            e,
        )
    })?;
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            zen_core::ZenError::with_source(
                zen_core::ErrorKind::Io,
                format!("遍历规则缓存目录失败：{}", cache_dir.display()),
                e,
            )
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(file_name) = entry.file_name().into_string() else {
            zen_core::zlog_warn!(
                "规则缓存目录里有非 UTF-8 文件名，已跳过：{}",
                path.display()
            );
            continue;
        };
        let Some(stem) = file_name.strip_suffix(CACHE_SUFFIX) else {
            continue;
        };
        files.push((stem.to_string(), path));
    }
    // 装载序＝文件名字典序（与 docs/DECISION_HASH_GUARD.md §2 的"列表名序"口径一致）。
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

/// 按 `filter_name` 把 finalize 后的规则归属到各列表，并算逐列表内容哈希。
fn attribute_lists(loaded: &[LoadedList], rules: &Arc<zen_rules::NetworkRules>) -> Vec<RulesDumpList> {
    let mut per_list: BTreeMap<String, Vec<String>> = loaded
        .iter()
        .map(|list| (list.id.clone(), Vec::new()))
        .collect();
    for rule in rules.primary_rules() {
        push_rule_text(&mut per_list, rule.filter_name(), rule.raw());
    }
    for exception in rules.exception_rules() {
        push_rule_text(
            &mut per_list,
            exception.rule.filter_name(),
            exception.rule.raw(),
        );
    }

    let mut out: Vec<RulesDumpList> = loaded
        .iter()
        .map(|list| {
            let texts = per_list.get(&list.id).cloned().unwrap_or_default();
            RulesDumpList {
                id: list.id.clone(),
                entries: texts.len(),
                hash: hash_sorted_texts(&texts),
                sha256: list.sha256.clone(),
                bytes: list.bytes,
                raw_lines: list.raw_lines,
            }
        })
        .collect();
    if let Some(texts) = per_list.get(UNATTRIBUTED_LIST) {
        out.push(RulesDumpList {
            id: UNATTRIBUTED_LIST.to_string(),
            entries: texts.len(),
            hash: hash_sorted_texts(texts),
            sha256: String::new(),
            bytes: 0,
            raw_lines: 0,
        });
    }
    out
}

fn push_rule_text(per_list: &mut BTreeMap<String, Vec<String>>, name: Option<&'static str>, raw: &str) {
    let key = name.unwrap_or(UNATTRIBUTED_LIST).to_string();
    per_list.entry(key).or_default().push(raw.to_string());
}

/// 与生产同一算法：文本排序后逐条 `Hash` 进固定键 `DefaultHasher`，16 位小写 hex。
fn hash_sorted_texts(texts: &[String]) -> String {
    let mut sorted: Vec<&String> = texts.iter().collect();
    sorted.sort_unstable();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for text in sorted {
        text.hash(&mut hasher);
    }
    format!("{:016x}", hasher.finish())
}

/// 已排序文本的哈希（调用方保证顺序；与 `hash_sorted_texts` 同一算法）。
fn hash_texts(texts: &[String]) -> String {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for text in texts {
        text.hash(&mut hasher);
    }
    format!("{:016x}", hasher.finish())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest.iter() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
