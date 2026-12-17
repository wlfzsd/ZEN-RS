//! 多语言（i18n）：官方 zen-desktop v0.31.2 的 12 套 locale 词表。
//!
//! 来源与许可：<https://github.com/irbis-sh/zen-desktop> 标签 `v0.31.2` 的
//! `frontend/src/i18n/locales/*.json`（en-US / de-DE / kk-KZ / ru-RU / zh-CN / zh-TW /
//! ja-JP / it-IT / tr-TR / fr-FR / vi-VN / hu-HU，共 12 份；官方 `frontend/src/i18n/index.ts`
//! 的 `LOCALE_LABELS` 列出的就是这 12 个 locale）。上游为 MIT 许可（仓库根 README 已注明
//! 上游归属）；本目录 `locales/*.json` 与官方 v0.31.2 的**解析值逐项相等**（key/译文/占位符
//! 零差异；仅 JSON 格式化与字段顺序归一，故 raw sha256 与官方文件不同），未改任何译文，用
//! `include_str!` 编进二进制，不依赖运行时文件。
//!
//! ## 查找层 API（`t` / `ts` / `tr` 同语义）
//! - [`t`] / [`ts`] / [`tr`]：统一成对给「中文, 英文」——zh-CN 返回中文、en-US 返回英文（旧行为
//!   不变）；zh-TW 先按中文串（官方 zh-CN 值 + 别名）再按英文串（官方 en-US 值）反查官方 key，
//!   命中取官方 zh-TW 译文，未命中回退简体中文；其余 10 语种同样反查，命中取官方译文，未命中
//!   回退**英文**（绝不回退中文/空串）。未命中计入 [`fallback_misses`] 仅供观测。
//! - [`trf!`]：动态模板宏 `trf!(lang, "中文 {} 模板", "English {} template", args...)`：
//!   先按 [`tr`] 取模板，再顺序把 `{}` 替换为实参（`format!` 首参必须是字面量，故需要本宏）。
//! - [`tr_key`]：已知官方 key 时直接取译文；缺失返回 `None`。
//! - [`key_for_zh`]：中文串 → 官方 key（测试/报告审计用）。
//!
//! 官方词典是嵌套对象，这里 flatten 成点分 key（如 `settings.language.label`）。
//! `{{error}}` 等占位符原样保留、不做替换；`<strong>`/`<code>` 等 HTML 片段原样作为纯文本
//! 返回，不解析、不执行（egui 只按文本绘制）。
//!
//! ## 覆盖边界（如实声明）
//! 官方 v0.31.2 词表共 162 个 key，只覆盖上游原有界面；Rust 移植新增的界面（上游代理、
//! 证书安装/状态、Go 配置导入、规则页禁用提示、过滤列表增删、toast/运行日志带参文案等）
//! 在官方词表里没有 key：10 语种统一回退英文、zh-TW 回退简体中文，不做机器猜译。
//! UI 生产段裸中文已清零；残余（日志锚点/外围 CLI/托盘/系统集成错误串等）见 `docs/I18N.md`。

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

/// 官方 v0.31.2 `frontend/src/i18n/index.ts` 的 `LOCALE_LABELS` 数量（12，含 hu-HU）。
pub const OFFICIAL_LOCALE_COUNT: usize = 12;

/// 界面语言。默认中文（与 Go 侧默认 locale 一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    EnUs,
    DeDe,
    KkKz,
    RuRu,
    ZhCn,
    ZhTw,
    JaJp,
    ItIt,
    TrTr,
    FrFr,
    ViVn,
    HuHu,
}

impl Default for Lang {
    fn default() -> Self {
        Lang::ZhCn
    }
}

impl Lang {
    /// 从配置里的 locale 字符串解析；大小写/下划线/地区后缀容错，未知语言回落中文。
    ///
    /// - `en` / `en-GB` / `EN_us` → en-US；`de-AT` → de-DE；`zh-TW` / `zh-HK` / `zh-Hant` → zh-TW；
    /// - `zh` / `zh-CN` / `zh-SG` → zh-CN；其余未知值（空串、`pt-BR` 等）→ zh-CN。
    pub fn from_locale(locale: &str) -> Self {
        let norm = locale.trim().to_ascii_lowercase().replace('_', "-");
        let mut parts = norm.split('-');
        let primary = parts.next().unwrap_or("");
        match primary {
            "en" => Lang::EnUs,
            "de" => Lang::DeDe,
            "kk" => Lang::KkKz,
            "ru" => Lang::RuRu,
            "ja" => Lang::JaJp,
            "it" => Lang::ItIt,
            "tr" => Lang::TrTr,
            "fr" => Lang::FrFr,
            "vi" => Lang::ViVn,
            "hu" => Lang::HuHu,
            "zh" => {
                let traditional = parts.any(|s| matches!(s, "tw" | "hk" | "mo") || s.starts_with("hant"));
                if traditional {
                    Lang::ZhTw
                } else {
                    Lang::ZhCn
                }
            }
            _ => Lang::ZhCn,
        }
    }

    /// 写回配置用的 locale 字符串（与官方 `LOCALE_LABELS[].value` 一致）。
    pub fn locale(self) -> &'static str {
        match self {
            Lang::EnUs => "en-US",
            Lang::DeDe => "de-DE",
            Lang::KkKz => "kk-KZ",
            Lang::RuRu => "ru-RU",
            Lang::ZhCn => "zh-CN",
            Lang::ZhTw => "zh-TW",
            Lang::JaJp => "ja-JP",
            Lang::ItIt => "it-IT",
            Lang::TrTr => "tr-TR",
            Lang::FrFr => "fr-FR",
            Lang::ViVn => "vi-VN",
            Lang::HuHu => "hu-HU",
        }
    }

    /// 下拉框里显示的名字：该语言自称，逐字取自官方 `LOCALE_LABELS[].label`。
    pub fn display_name(self) -> &'static str {
        match self {
            Lang::EnUs => "English",
            Lang::DeDe => "Deutsch",
            Lang::KkKz => "Қазақша",
            Lang::RuRu => "Русский",
            Lang::ZhCn => "中文（简体）",
            Lang::ZhTw => "中文（繁體）",
            Lang::JaJp => "日本語",
            Lang::ItIt => "Italiano",
            Lang::TrTr => "Türkçe",
            Lang::FrFr => "Français",
            Lang::ViVn => "Tiếng Việt",
            Lang::HuHu => "Magyar",
        }
    }

    /// 全部语种，顺序与官方 `index.ts` 的 `LOCALE_LABELS` 声明一致（12 个，含 hu-HU）。
    pub fn all() -> [Lang; OFFICIAL_LOCALE_COUNT] {
        [
            Lang::EnUs,
            Lang::DeDe,
            Lang::KkKz,
            Lang::RuRu,
            Lang::ZhCn,
            Lang::ZhTw,
            Lang::JaJp,
            Lang::ItIt,
            Lang::TrTr,
            Lang::FrFr,
            Lang::ViVn,
            Lang::HuHu,
        ]
    }

    /// 该语种的官方词表原文（编译期嵌入）。
    fn raw_locale(self) -> &'static str {
        match self {
            Lang::EnUs => include_str!("locales/en-US.json"),
            Lang::DeDe => include_str!("locales/de-DE.json"),
            Lang::KkKz => include_str!("locales/kk-KZ.json"),
            Lang::RuRu => include_str!("locales/ru-RU.json"),
            Lang::ZhCn => include_str!("locales/zh-CN.json"),
            Lang::ZhTw => include_str!("locales/zh-TW.json"),
            Lang::JaJp => include_str!("locales/ja-JP.json"),
            Lang::ItIt => include_str!("locales/it-IT.json"),
            Lang::TrTr => include_str!("locales/tr-TR.json"),
            Lang::FrFr => include_str!("locales/fr-FR.json"),
            Lang::ViVn => include_str!("locales/vi-VN.json"),
            Lang::HuHu => include_str!("locales/hu-HU.json"),
        }
    }
}

/// 官方 zh-CN 词表没有、但界面沿用同义旧文案时手工登记的「中文 → 官方 key」别名。
/// 只登记语义一致、可直接复用官方译文的；不改官方 JSON 一个字节。
const ZH_ALIASES: &[(&str, &str)] = &[
    // rules.rs 的禁用提示旧文案「请停止代理以修改规则」对应官方 common.stopProxyToEditRules。
    ("请停止代理以修改规则", "common.stopProxyToEditRules"),
    // 主题下拉短文案「跟随系统」对应官方 settings.theme.system（官方 zh-CN 为「跟随系统主题」，
    // 语义一致；en-US 仍直接走 `t` 的英文参数 "System"，其余 10 语种取官方译文）。
    ("跟随系统", "settings.theme.system"),
];

/// 官方 zh-CN 词表里存在「多义中文同值」的 key（如「自定义」同时是 `dnsSettings.custom`
/// 与 `filterTypes.custom`，部分语种译文不同；「规则」同时是页签与请求日志单数/复数）。
/// `zh_to_key` 默认按 BTreeMap 字典序确定性地取第一个 key，但语境未必对；这里显式指定
/// 界面语境下的首选 key（覆盖默认），其余重名值仍走确定性字典序。
const ZH_PREFERRED_KEYS: &[(&str, &str)] = &[
    ("自定义", "filterTypes.custom"),
    ("规则", "app.tabs.rules"),
    ("关闭", "dnsStatusBar.close"),
];

/// 扁平化后的单语种词表：点分 key → 译文（BTreeMap 保证遍历顺序确定，重名反查可复现）。
type Catalog = BTreeMap<String, String>;

struct Tables {
    by_locale: HashMap<&'static str, Catalog>,
    /// 官方 zh-CN 译文 → key。构建时来源是 BTreeMap（按 key 字典序遍历，跨进程确定），
    /// 重名默认取字典序第一个；多义值再由 [`ZH_PREFERRED_KEYS`] 显式覆盖。
    zh_to_key: HashMap<String, String>,
    /// 官方 en-US 译文 → key（给 `t(lang, zh, en)` 的英文参数做第二路反查）。
    en_to_key: HashMap<String, String>,
}

/// 递归把官方嵌套 JSON 对象 flatten 成点分 key（只收字符串叶子）。
fn flatten(value: &serde_json::Value, prefix: &mut String, out: &mut Catalog) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let len = prefix.len();
                if !prefix.is_empty() {
                    prefix.push('.');
                }
                prefix.push_str(key);
                flatten(child, prefix, out);
                prefix.truncate(len);
            }
        }
        serde_json::Value::String(text) => {
            if !prefix.is_empty() {
                out.insert(prefix.clone(), text.clone());
            }
        }
        other => {
            // 防御: 官方词表结构若出现非字符串叶子，跳过该条而不是 panic/写乱码｜依据: 官方 12 份 JSON 单测断言 162 条全为字符串（crates/zen-gui/src/i18n.rs）｜移除: 词表校验移到编译期后
            eprintln!(
                "[i18n] 忽略非字符串词条 {}（类型 {}）",
                prefix,
                other.as_str().map(|_| "string").unwrap_or("non-string")
            );
        }
    }
}

/// 解析一份内嵌词表。解析失败时记录原始错误并返回空表（后续走中/英回退，界面不崩）。
fn parse_catalog(code: &'static str, raw: &'static str) -> Catalog {
    let mut out = Catalog::new();
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(value) => {
            let mut prefix = String::new();
            flatten(&value, &mut prefix, &mut out);
        }
        Err(err) => {
            // 防御: 内嵌官方 JSON 若损坏不能 panic/白屏，必须落日志原文并回退中/英｜依据: 官方 12 份 v0.31.2 JSON 已随 crate 嵌入并由单测逐份解析（crates/zen-gui/src/i18n.rs）｜移除: 改为 build.rs 编译期生成静态表后
            eprintln!("[i18n] 内嵌词表 {code} 解析失败（回退中/英）：{err}");
        }
    }
    out
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut by_locale: HashMap<&'static str, Catalog> = HashMap::new();
        for lang in Lang::all() {
            by_locale.insert(lang.locale(), parse_catalog(lang.locale(), lang.raw_locale()));
        }
        let mut zh_to_key: HashMap<String, String> = HashMap::new();
        if let Some(zh) = by_locale.get("zh-CN") {
            for (key, value) in zh {
                zh_to_key.entry(value.clone()).or_insert_with(|| key.clone());
            }
        }
        let mut en_to_key: HashMap<String, String> = HashMap::new();
        if let Some(en) = by_locale.get("en-US") {
            for (key, value) in en {
                en_to_key.entry(value.clone()).or_insert_with(|| key.clone());
            }
        }
        // 别名只在官方中文译文未占用该串时生效（官方原值优先）。
        for (zh_text, key) in ZH_ALIASES {
            zh_to_key.entry((*zh_text).to_string()).or_insert_with(|| (*key).to_string());
        }
        // 多义中文的显式首选 key（仅当该 key 的官方 zh-CN 值确实等于中文串时生效）。
        if let Some(zh_catalog) = by_locale.get("zh-CN") {
            for (zh_text, key) in ZH_PREFERRED_KEYS {
                if zh_catalog.get(*key).map(String::as_str) == Some(*zh_text) {
                    zh_to_key.insert((*zh_text).to_string(), (*key).to_string());
                }
            }
        }
        Tables {
            by_locale,
            zh_to_key,
            en_to_key,
        }
    })
}

/// 已知官方 key 取目标语种译文；缺失或空串返回 `None`（zh-CN 也走官方中文）。
pub fn tr_key(lang: Lang, key: &str) -> Option<&'static str> {
    let tables: &'static Tables = tables();
    let catalog = tables.by_locale.get(lang.locale())?;
    let value = catalog.get(key)?;
    if value.is_empty() {
        // 防御: 空译文等同缺失，避免界面出现空白｜依据: 官方 12 份词表单测断言无空串（crates/zen-gui/src/i18n.rs）｜移除: 词表非空校验改在编译期后
        return None;
    }
    Some(value.as_str())
}

/// 中文串 → 官方 key（含已登记别名的反查；测试/报告用）。
pub fn key_for_zh(zh: &str) -> Option<&'static str> {
    let tables: &'static Tables = tables();
    tables.zh_to_key.get(zh).map(String::as_str)
}

fn translate_zh(lang: Lang, zh: &str) -> Option<&'static str> {
    let tables: &'static Tables = tables();
    let key = tables.zh_to_key.get(zh)?;
    tr_key(lang, key)
}

fn translate_en(lang: Lang, en: &str) -> Option<&'static str> {
    let tables: &'static Tables = tables();
    let key = tables.en_to_key.get(en)?;
    tr_key(lang, key)
}

/// 官方词表反查：先按中文原串（官方 zh-CN 值 + 别名表），再按英文原串（官方 en-US 值）。
fn lookup_official(lang: Lang, zh: &str, en: &str) -> Option<&'static str> {
    if let Some(text) = translate_zh(lang, zh) {
        return Some(text);
    }
    translate_en(lang, en)
}

static FALLBACK_MISSES: AtomicUsize = AtomicUsize::new(0);

/// 非 zh-CN/en-US 目标语言查不到官方译文、发生回退（10 语种回退英文；zh-TW 回退简体中文）的累计次数。
/// 进程级只增计数，仅供测试与观测，不参与业务判断。
pub fn fallback_misses() -> usize {
    FALLBACK_MISSES.load(Ordering::Relaxed)
}

/// 统一文案选择（`t`/`ts`/`tr` 同语义，三者为同一实现的别名）：
/// - `zh-CN` → 中文原串 `zh`（旧行为不变）；
/// - `en-US` → 英文原串 `en`（旧行为不变）；
/// - `zh-TW` → 官方 zh-TW 反查（zh 再 en），未命中回退简体中文 `zh`；
/// - 其余 10 语种 → 官方目标语种反查（zh 再 en），未命中回退英文 `en`（不出现中文/空串）。
/// 官方词表未覆盖的移植新增文案不做机器猜译，统一由英文兜底。
pub fn t(lang: Lang, zh: &'static str, en: &'static str) -> &'static str {
    tr(lang, zh, en)
}

/// 同 [`t`]/[`tr`]：按「中文、英文」成对给文案；保留旧函数名供调用方按需选择。
pub fn ts(lang: Lang, zh: &'static str, en: &'static str) -> &'static str {
    tr(lang, zh, en)
}

/// 动态模板宏：按 [`tr`] 语义取当前语言模板，再按顺序用实参替换 `{}` 占位。
///
/// Rust 的 `format!` 要求首参是字面量，无法直接接 `tr(lang, zh, en)`，故提供等价宏：
/// `crate::trf!(lang, "已保存 {} 条", "Saved {} items", n)`。
/// 模板里的 `{}` 数量与实参一致时与 `format!` 等价；多余实参忽略（不 panic）。
#[macro_export]
macro_rules! trf {
    ($lang:expr, $zh:expr, $en:expr $(, $arg:expr)* $(,)?) => {{
        let mut __s = $crate::i18n::tr($lang, $zh, $en).to_string();
        $(
            if let Some(__i) = __s.find("{}") {
                __s.replace_range(__i..__i + 2, &format!("{}", $arg));
            }
        )*
        __s
    }};
}

/// 统一文案选择（见 [`t`] 的语义说明）。`tr` 要求同时给出中文与英文兜底：
/// 官方词表命中时取官方目标语种译文；未命中时 zh-TW 保留简体中文，其余非中文语种回退英文。
pub fn tr(lang: Lang, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        Lang::ZhCn => zh,
        Lang::EnUs => en,
        Lang::ZhTw => {
            if let Some(text) = lookup_official(lang, zh, en) {
                return text;
            }
            // 防御: zh-TW 未命中官方词表时回退简体中文（同文种可读），禁止空串｜依据: 官方 v0.31.2 仅 162 key 覆盖不到移植新增界面（crates/zen-gui/src/i18n.rs 单测逐 key 断言）｜移除: 官方/自建 zh-TW 词表补齐后
            FALLBACK_MISSES.fetch_add(1, Ordering::Relaxed);
            zh
        }
        _ => {
            if let Some(text) = lookup_official(lang, zh, en) {
                return text;
            }
            // 防御: 其余 10 语种未命中官方词表时回退英文参数，避免出现中文或空串｜依据: 官方 v0.31.2 仅 162 key 覆盖不到移植新增界面（crates/zen-gui/src/i18n.rs 单测逐 key 断言）｜移除: 官方/自建多语词表补齐后
            FALLBACK_MISSES.fetch_add(1, Ordering::Relaxed);
            en
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 官方各语种里与 zh-CN 译文完全相同的 key（Dos 等专有名词；zh-TW/ja 另有本就同形的词）。
    const SAME_AS_ZH_ALWAYS: &str = "settings.sections.dns";
    const SAME_AS_ZH_ZH_TW: &[&str] = &[
        "app.update.updateAvailable",
        "dnsSettings.label",
        "filterLists.more",
        "intro.buttons.next",
        "requestLog.method",
        "settings.about.version",
        "settings.caKeyStorage.cancel",
        "settings.caKeyStorage.learnMore",
        "settings.sections.dns",
        "settings.theme.dark",
        "startStopButton.stop",
    ];
    const SAME_AS_ZH_JA_JP: &[&str] = &["settings.sections.dns", "startStopButton.stop"];

    fn official(code: &str) -> Catalog {
        let lang = Lang::from_locale(code);
        assert_eq!(lang.locale(), code, "测试用 locale 必须精确对应枚举值");
        parse_catalog(lang.locale(), lang.raw_locale())
    }

    /// 提取 `{{name}}` 占位符（保持原文，不解析表达式）。
    fn placeholders(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("{{") {
            let after = &rest[start + 2..];
            if let Some(end) = after.find("}}") {
                out.push(&rest[start..start + 2 + end + 2]);
                rest = &after[end + 2..];
            } else {
                out.push(&rest[start..]);
                break;
            }
        }
        out.sort_unstable();
        out
    }

    /// 提取形如 `<tag ...>` / `</tag>` 的 HTML 片段（只识别以字母或 `/` 开头的尖括号内容）。
    fn html_tags(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find('<') {
            let after = &rest[start + 1..];
            if let Some(end) = after.find('>') {
                let inner = &after[..end];
                let first = inner.as_bytes().first().copied().unwrap_or(0);
                if first.is_ascii_alphabetic() || first == b'/' {
                    out.push(&rest[start..start + 1 + end + 1]);
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
        out.sort_unstable();
        out
    }

    #[test]
    fn locale_table_matches_official_index() {
        let expected = [
            (Lang::EnUs, "en-US", "English"),
            (Lang::DeDe, "de-DE", "Deutsch"),
            (Lang::KkKz, "kk-KZ", "Қазақша"),
            (Lang::RuRu, "ru-RU", "Русский"),
            (Lang::ZhCn, "zh-CN", "中文（简体）"),
            (Lang::ZhTw, "zh-TW", "中文（繁體）"),
            (Lang::JaJp, "ja-JP", "日本語"),
            (Lang::ItIt, "it-IT", "Italiano"),
            (Lang::TrTr, "tr-TR", "Türkçe"),
            (Lang::FrFr, "fr-FR", "Français"),
            (Lang::ViVn, "vi-VN", "Tiếng Việt"),
            (Lang::HuHu, "hu-HU", "Magyar"),
        ];
        assert_eq!(Lang::all().len(), OFFICIAL_LOCALE_COUNT);
        assert_eq!(OFFICIAL_LOCALE_COUNT, 12);
        for (index, lang) in Lang::all().into_iter().enumerate() {
            assert_eq!(lang.locale(), expected[index].1, "index {index}");
            assert_eq!(lang.display_name(), expected[index].2, "index {index}");
            // locale 往返 + 大小写/下划线容错
            assert_eq!(Lang::from_locale(lang.locale()), lang);
            assert_eq!(Lang::from_locale(&lang.locale().to_ascii_lowercase()), lang);
            assert_eq!(Lang::from_locale(&lang.locale().replace('-', "_")), lang);
            assert_eq!(Lang::from_locale(&format!(" {} ", lang.locale().to_ascii_uppercase())), lang);
        }
        assert_eq!(Lang::default(), Lang::ZhCn);
        // 前缀/地区容错
        assert_eq!(Lang::from_locale("en-GB"), Lang::EnUs);
        assert_eq!(Lang::from_locale("EN_us"), Lang::EnUs);
        assert_eq!(Lang::from_locale("en"), Lang::EnUs);
        assert_eq!(Lang::from_locale("de-AT"), Lang::DeDe);
        assert_eq!(Lang::from_locale("ja"), Lang::JaJp);
        assert_eq!(Lang::from_locale("kk"), Lang::KkKz);
        assert_eq!(Lang::from_locale("ru-RU"), Lang::RuRu);
        assert_eq!(Lang::from_locale("zh"), Lang::ZhCn);
        assert_eq!(Lang::from_locale("zh-SG"), Lang::ZhCn);
        assert_eq!(Lang::from_locale("zh-HK"), Lang::ZhTw);
        assert_eq!(Lang::from_locale("zh-Hant"), Lang::ZhTw);
        // 未知值回落中文（不是空白、不是 panic）
        assert_eq!(Lang::from_locale(""), Lang::ZhCn);
        assert_eq!(Lang::from_locale("pt-BR"), Lang::ZhCn);
        assert_eq!(Lang::from_locale("xx-YY"), Lang::ZhCn);
    }

    #[test]
    fn official_catalogs_parse_with_same_keys_and_no_empty_values() {
        let zh = official("zh-CN");
        assert_eq!(zh.len(), 162, "官方 v0.31.2 zh-CN 词表 key 数");
        for lang in Lang::all() {
            let catalog = parse_catalog(lang.locale(), lang.raw_locale());
            assert_eq!(catalog.len(), zh.len(), "{} key 数", lang.locale());
            assert_eq!(
                catalog.keys().collect::<Vec<_>>(),
                zh.keys().collect::<Vec<_>>(),
                "{} key 集合应与 zh-CN 完全一致",
                lang.locale()
            );
            for (key, value) in &catalog {
                assert!(!value.is_empty(), "{} {key} 译文为空", lang.locale());
                assert!(
                    !value.contains('\u{FFFD}') && !value.contains('\0'),
                    "{} {key} 含替换符/U+0000",
                    lang.locale()
                );
                assert!(!value.contains('\u{2028}') && !value.contains('\u{2029}') && !value.contains('\u{0085}'),
                    "{} {key} 含行分隔控制符", lang.locale());
            }
        }
        // tables() 延迟初始化后的词表与直接解析一致，并已知 key 取值正确
        assert_eq!(tables().by_locale.len(), 12);
        assert_eq!(tables().by_locale.get("zh-CN").map(Catalog::len), Some(162));
        assert_eq!(tr_key(Lang::ZhCn, "settings.language.label"), Some("语言"));
        assert_eq!(tr_key(Lang::EnUs, "settings.language.label"), Some("Language"));
        assert_eq!(tr_key(Lang::DeDe, "settings.language.label"), Some("Sprache"));
        assert_eq!(tr_key(Lang::JaJp, "settings.language.label"), Some("言語"));
        assert_eq!(tr_key(Lang::JaJp, "settings.language.label"), Some("言語"));
        assert_eq!(tr_key(Lang::HuHu, "settings.theme.light"), Some("Világos"));
        assert_eq!(tr_key(Lang::ZhTw, "app.tabs.settings"), Some("設定"));
        assert_eq!(tr_key(Lang::DeDe, "不存在.key"), None);
    }

    #[test]
    fn every_official_key_has_non_empty_translation_in_all_locales() {
        let zh = official("zh-CN");
        let same_allowed = |lang: Lang, key: &str| -> bool {
            if key == SAME_AS_ZH_ALWAYS {
                return true;
            }
            match lang {
                Lang::ZhTw => SAME_AS_ZH_ZH_TW.contains(&key),
                Lang::JaJp => SAME_AS_ZH_JA_JP.contains(&key),
                _ => false,
            }
        };
        for lang in Lang::all().into_iter().filter(|l| *l != Lang::ZhCn) {
            for (key, zh_value) in &zh {
                let target = tr_key(lang, key)
                    .unwrap_or_else(|| panic!("{} 缺 key {key}", lang.locale()));
                assert!(!target.is_empty(), "{} {key} 译文为空", lang.locale());
                let expected_same = same_allowed(lang, key);
                assert_eq!(
                    target == zh_value.as_str(),
                    expected_same,
                    "{} {key}：与中文同形={} 预期={}（target={target:?} zh={zh_value:?}）",
                    lang.locale(),
                    target == zh_value.as_str(),
                    expected_same
                );
            }
            // 反向映射：官方 zh-CN 译文 → key → 目标语种译文，必须非空且落在该中文值对应的官方译文集合内。
            let mut by_zh: HashMap<&str, Vec<&str>> = HashMap::new();
            for (key, value) in &zh {
                by_zh.entry(value.as_str()).or_default().push(key.as_str());
            }
            for (zh_value, keys) in &by_zh {
                let zh_static: &'static str = Box::leak(zh_value.to_string().into_boxed_str());
                // 反查验证：给英文兜底用该中文值首个 key 的官方 en-US 译文（en-US 时 tr 直接返回 en 参）
                let en_static: &'static str = Box::leak(
                    tr_key(Lang::EnUs, keys[0]).unwrap().to_string().into_boxed_str(),
                );
                let got = tr(lang, zh_static, en_static);
                assert!(!got.is_empty(), "{} zh={zh_value:?} 空译文", lang.locale());
                let expected: Vec<&str> = keys.iter().map(|k| tr_key(lang, k).unwrap()).collect();
                assert!(
                    expected.contains(&got),
                    "{} zh={zh_value:?} 得到 {got:?} 不在官方译文集合 {expected:?}",
                    lang.locale()
                );
            }
        }
        // zh-TW 与 ja-JP 中与简体同形的词条数（官方数据事实）
        assert_eq!(SAME_AS_ZH_ZH_TW.len(), 11);
        assert_eq!(SAME_AS_ZH_JA_JP.len(), 2);
    }

    #[test]
    fn placeholders_and_html_are_preserved_verbatim() {
        let zh = official("zh-CN");
        let keys_with_placeholders: usize = zh.values().filter(|v| v.contains("{{")).count();
        assert_eq!(keys_with_placeholders, 22, "官方 zh-CN 带 {{}} 占位符的 key 数");
        let mut html_mismatches: Vec<(&str, &str)> = Vec::new();
        for lang in Lang::all() {
            let catalog = parse_catalog(lang.locale(), lang.raw_locale());
            for (key, zh_value) in &zh {
                let target = catalog.get(key).expect("同 key 集已断言");
                assert_eq!(
                    placeholders(target),
                    placeholders(zh_value),
                    "{} {key} 占位符集合被改动",
                    lang.locale()
                );
                if html_tags(target) != html_tags(zh_value) {
                    html_mismatches.push((lang.locale(), key.as_str()));
                }
            }
        }
        // 官方词表里唯一的 HTML 标签差异：de-DE settings.ca.confirmTitle 多一个 <br />（上游原文如此）。
        // 纯文本渲染按原文显示，不解析不执行。
        assert_eq!(html_mismatches, vec![("de-DE", "settings.ca.confirmTitle")]);
        let err_key = tr_key(Lang::JaJp, "startStopButton.startError").unwrap();
        assert!(err_key.contains("{{error}}"), "ja 启动失败文案应保留占位符：{err_key}");
        let warn = tr_key(Lang::DeDe, "createFilterList.trustedListsWarning").unwrap();
        assert!(warn.contains("<code>trusted-</code>") && warn.contains("<strong>"));
        assert!(html_tags(warn).contains(&"<code>"));
    }

    #[test]
    fn compatibility_t_keeps_zh_en_and_translates_ui_labels_for_new_locales() {
        // 旧行为原样：zh-CN 取中文、en-US 取英文参数（既有界面断言不动）
        assert_eq!(t(Lang::ZhCn, "语言", "Language"), "语言");
        assert_eq!(t(Lang::EnUs, "语言", "Language"), "Language");
        assert_eq!(t(Lang::ZhCn, "状态", "Status"), "状态");
        assert_eq!(t(Lang::EnUs, "状态", "Status"), "Status");

        // 人话锚点：设置页/导航的常见标签
        assert_eq!(t(Lang::DeDe, "语言", "Language"), "Sprache");
        assert_eq!(t(Lang::JaJp, "语言", "Language"), "言語");
        assert_eq!(t(Lang::RuRu, "语言", "Language"), "Язык");
        assert_eq!(t(Lang::ZhTw, "设置", "Settings"), "設定");
        assert_eq!(t(Lang::JaJp, "设置", "Settings"), "設定");
        assert_eq!(t(Lang::DeDe, "应用", "Application"), "Anwendung");
        assert_eq!(t(Lang::FrFr, "应用", "Application"), tr_key(Lang::FrFr, "settings.sections.app").unwrap());

        let new_locales: Vec<Lang> = Lang::all()
            .into_iter()
            .filter(|l| !matches!(l, Lang::ZhCn | Lang::EnUs))
            .collect();
        assert_eq!(new_locales.len(), 10);

        // 设置页：面板里现有 t() 文案中能命中官方词表的标签
        let settings_labels: &[(&str, &str, &str)] = &[
            ("语言", "Language", "settings.language.label"),
            ("自动启动", "Start at login", "autoStartSwitch.label"),
            ("自动下载更新", "Automatically download updates", "settings.updates.automaticUpdates"),
            ("选择主题", "Choose theme", "settings.theme.chooseTheme"),
            ("导出日志", "Export logs", "exportLogsButton.label"),
            ("打开日志目录", "Open log directory", "exportLogsButton.tooltip"),
            ("导出调试数据", "Export debug data", "exportDebugDataButton.label"),
            ("将调试信息复制到剪贴板", "Copy debug info to clipboard", "exportDebugDataButton.tooltip"),
            ("代理端口", "Proxy port", "portInput.label"),
            ("PAC 服务器端口", "PAC server port", "pacPortInput.label"),
            ("忽略的主机", "Ignored hosts", "ignoredHostsInput.label"),
            ("应用路由", "App routing", "appRoutingSettings.label"),
            ("卸载 CA", "Uninstall CA", "settings.ca.uninstallButton"),
            ("取消", "Cancel", "settings.caKeyStorage.cancel"),
            ("版本", "Version", "settings.about.version"),
            ("跟随系统主题", "Follow system theme", "settings.theme.system"),
            ("浅色", "Light", "settings.theme.light"),
            ("深色", "Dark", "settings.theme.dark"),
        ];
        for lang in new_locales.iter().copied() {
            for (zh, en, key) in settings_labels {
                let expected = tr_key(lang, key).unwrap_or_else(|| panic!("{} 缺 {key}", lang.locale()));
                assert_eq!(t(lang, zh, en), expected, "{} {key}", lang.locale());
                assert!(!expected.is_empty());
            }
            // 状态页：请求卡片字段
            let status_labels: &[(&str, &str, &str)] = &[
                ("请求", "Request", "requestLog.request"),
                ("方法", "Method", "requestLog.method"),
                ("网址", "URL", "requestLog.url"),
                ("来源", "Source", "requestLog.referer"),
                ("进程", "Process", "requestLog.process"),
                ("规则", "Rules", "app.tabs.rules"),
            ];
            for (zh, en, key) in status_labels {
                let expected = tr_key(lang, key).unwrap();
                assert_eq!(t(lang, zh, en), expected, "{} 状态页 {key}", lang.locale());
                assert!(!expected.is_empty());
            }
            // 导航页签（app.rs 调用 t 的四个标签）
            assert_eq!(t(lang, "主页", "Home"), tr_key(lang, "app.tabs.home").unwrap());
            assert_eq!(t(lang, "过滤列表", "Filters"), tr_key(lang, "app.tabs.filterLists").unwrap());
            assert_eq!(t(lang, "规则", "Rules"), tr_key(lang, "app.tabs.rules").unwrap());
            assert_eq!(t(lang, "设置", "Settings"), tr_key(lang, "app.tabs.settings").unwrap());
        }
    }

    #[test]
    fn tr_translates_hardcoded_chinese_and_falls_back_by_locale() {
        // 命中的硬编码中文（过滤列表页/规则页/日志页/设置页）
        assert_eq!(tr(Lang::EnUs, "这是什么", "What is this"), "What is this");
        assert_eq!(
            tr(Lang::DeDe, "这是什么", "What is this"),
            tr_key(Lang::DeDe, "filterLists.whatIsThis").unwrap()
        );
        assert_eq!(tr(Lang::JaJp, "受信任", "Trusted"), "信頼済み");
        assert_eq!(
            tr(Lang::JaJp, "帮助", "Help"),
            tr_key(Lang::JaJp, "rules.help").unwrap()
        );
        assert_eq!(
            tr(Lang::ZhTw, "复制链接", "Copy link"),
            tr_key(Lang::ZhTw, "filterLists.copy").unwrap()
        );
        assert_eq!(
            tr(Lang::HuHu, "导出", "Export"),
            tr_key(Lang::HuHu, "exportFilterList.export").unwrap()
        );
        // 英文原串反查（zh 未命中时按官方 en-US 值找 key）
        assert_eq!(
            tr(Lang::DeDe, "官方中文里没有的别名X", "Help"),
            tr_key(Lang::DeDe, "rules.help").unwrap()
        );
        // zh-CN 原样返回（不查表、不计 miss）
        let before = fallback_misses();
        assert_eq!(tr(Lang::ZhCn, "这是什么", "What is this"), "这是什么");
        assert_eq!(tr(Lang::ZhCn, "官方词表绝无此文案", "Never in catalog"), "官方词表绝无此文案");
        assert_eq!(t(Lang::ZhCn, "这是什么", "What is this"), "这是什么");
        assert_eq!(fallback_misses(), before);
        // 别名：官方中文原串不同但语义一致（rules.rs 禁用提示）
        let alias = tr(Lang::DeDe, "请停止代理以修改规则", "Stop the proxy to edit rules");
        assert_eq!(alias, tr_key(Lang::DeDe, "common.stopProxyToEditRules").unwrap());
        assert_ne!(alias, "请停止代理以修改规则");
        // 未命中：其余 10 语种回退英文（禁止中文/空串），并计数
        let before = fallback_misses();
        let miss = tr(Lang::JaJp, "官方词表绝无此文案", "Never in official catalog");
        assert_eq!(miss, "Never in official catalog");
        assert!(!miss.is_empty());
        assert!(fallback_misses() > before, "tr 未命中应计数");
        for lang in Lang::all().into_iter().filter(|l| !matches!(l, Lang::ZhCn | Lang::ZhTw)) {
            assert_eq!(
                tr(lang, "官方词表绝无此文案", "Never in official catalog"),
                "Never in official catalog",
                "{lang:?} 未命中应回退英文"
            );
        }
        // zh-TW 未命中：回退简体中文（可读、不空）
        let before = fallback_misses();
        assert_eq!(
            tr(Lang::ZhTw, "官方词表绝无此文案", "Never in official catalog"),
            "官方词表绝无此文案"
        );
        assert!(fallback_misses() > before, "zh-TW 回退应计数");
        // 所有语种下 tr 都不返回空串
        for lang in Lang::all() {
            assert!(!tr(lang, "官方词表绝无此文案", "Never in official catalog").is_empty());
        }
        // key 反查
        assert_eq!(key_for_zh("语言"), Some("settings.language.label"));
        assert_eq!(key_for_zh("请停止代理以修改规则"), Some("common.stopProxyToEditRules"));
        assert_eq!(key_for_zh("官方词表绝无此文案"), None);
    }

    #[test]
    fn t_and_ts_fall_back_to_english_and_count_misses() {
        let before = fallback_misses();
        let got = t(Lang::JaJp, "官方词表绝无此文案T", "Not in official catalog T");
        assert_eq!(got, "Not in official catalog T");
        assert!(fallback_misses() > before, "t 未命中应计数");
        let before = fallback_misses();
        assert_eq!(ts(Lang::DeDe, "官方词表绝无此文案S", "Fallback S"), "Fallback S");
        assert!(fallback_misses() > before, "ts 未命中应计数");
        // t/ts/tr 语义统一：同参数下三者结果一致
        for lang in Lang::all() {
            let (zh, en) = ("官方词表绝无此文案T", "Fallback T");
            assert_eq!(t(lang, zh, en), ts(lang, zh, en), "{lang:?}");
            assert_eq!(t(lang, zh, en), tr(lang, zh, en), "{lang:?}");
        }
        // zh-TW：官方命中取官方；未命中回退简体中文
        assert_eq!(t(Lang::ZhTw, "设置", "Settings"), tr_key(Lang::ZhTw, "app.tabs.settings").unwrap());
        assert_eq!(t(Lang::ZhTw, "官方词表绝无此文案T", "Fallback T"), "官方词表绝无此文案T");
        // 10 语种：未命中回退英文（绝不含中文）
        for lang in Lang::all().into_iter().filter(|l| !matches!(l, Lang::ZhCn | Lang::EnUs | Lang::ZhTw)) {
            let got = t(lang, "官方词表绝无此文案T", "Fallback T");
            assert_eq!(got, "Fallback T", "{lang:?}");
            assert!(!got.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)), "{lang:?} {got}");
        }
        // ts 命中官方词表时与 t 一致
        assert_eq!(ts(Lang::DeDe, "语言", "Language"), "Sprache");
        // 未命中时绝不空串（入参本身非空；空入参是调用方错误，不在此断言）
        for lang in Lang::all() {
            let (zh, en) = ("官方词表绝无此文案T", "Fallback T");
            assert!(!t(lang, zh, en).is_empty(), "{lang:?}");
            assert!(!ts(lang, zh, en).is_empty(), "{lang:?}");
        }
    }

    #[test]
    fn trf_macro_interpolates_and_falls_back_by_locale() {
        assert_eq!(crate::trf!(Lang::ZhCn, "已更新 {} 条", "Updated {} items", 7), "已更新 7 条");
        assert_eq!(crate::trf!(Lang::EnUs, "已更新 {} 条", "Updated {} items", 7), "Updated 7 items");
        // 官方词表命中：纯官方中文「语言」= settings.language.label，de/ja/zh-TW 出官方译文
        assert_eq!(crate::trf!(Lang::DeDe, "语言", "Language"), "Sprache");
        assert_eq!(crate::trf!(Lang::JaJp, "语言", "Language"), "言語");
        assert_eq!(crate::trf!(Lang::ZhTw, "语言", "Language"), "語言");
        // 带 {} 的拼接模板无法逐字命中官方词表（官方占位是 {{var}} 语法）⇒ 按回退规则：
        // 10 语种回退英文、zh-TW 回退简体中文、zh-CN 用中文模板、en-US 用英文模板。
        assert_eq!(crate::trf!(Lang::DeDe, "语言：{}", "Language: {}", "Deutsch"), "Language: Deutsch");
        assert_eq!(crate::trf!(Lang::ZhTw, "语言：{}", "Language: {}", "繁體"), "语言：繁體");
        // 官方未命中：10 语种回退英文（不含中文）；zh-TW 回退简体中文
        for lang in Lang::all().into_iter().filter(|l| !matches!(l, Lang::ZhCn | Lang::EnUs | Lang::ZhTw)) {
            let s = crate::trf!(lang, "子项 {} / {}", "Item {} / {}", 1, 2);
            assert_eq!(s, "Item 1 / 2", "{lang:?}");
            assert!(!s.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)), "{lang:?} {s}");
        }
        assert_eq!(crate::trf!(Lang::ZhTw, "子项 {}", "Item {}", 3), "子项 3");
        assert_eq!(crate::trf!(Lang::DeDe, "子项 {}", "Item {}", 3), "Item 3");
        // 无占位模板原样返回；多余实参不 panic
        assert_eq!(crate::trf!(Lang::EnUs, "无占位", "No placeholder", 99), "No placeholder");
    }

    #[test]
    fn non_chinese_locales_have_no_chinese_on_official_keys() {
        let keys = [
            "app.tabs.home",
            "app.tabs.filterLists",
            "app.tabs.rules",
            "app.tabs.settings",
            "startStopButton.start",
            "startStopButton.stop",
            "settings.language.label",
            "settings.theme.light",
            "filterTypes.ads",
            "filterTypes.custom",
        ];
        // 说明：ja-JP 的官方译文本身含汉字（如 設定），不能按 CJK 码位判定「中文残留」；
        // 日语是否误用简体由 every_official_key... 的「与 zh-CN 同形白名单」断言约束（仅 2 个专名同形）。
        for lang in Lang::all().into_iter().filter(|l| !matches!(l, Lang::ZhCn | Lang::ZhTw | Lang::JaJp)) {
            for key in keys {
                let v = tr_key(lang, key).unwrap_or_else(|| panic!("{} 缺 {key}", lang.locale()));
                assert!(!v.is_empty(), "{} {key} 为空", lang.locale());
                assert!(
                    !v.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
                    "{} {key} 含中文：{v:?}",
                    lang.locale()
                );
            }
        }
    }

    #[test]
    fn theme_system_alias_uses_official_translations() {
        assert_eq!(key_for_zh("跟随系统"), Some("settings.theme.system"));
        assert_eq!(t(Lang::ZhCn, "跟随系统", "System"), "跟随系统");
        // en-US 直接取英文参数（旧行为不变）
        assert_eq!(t(Lang::EnUs, "跟随系统", "System"), "System");
        // 其余语种经别名命中官方 settings.theme.system
        for lang in Lang::all().into_iter().filter(|l| !matches!(l, Lang::ZhCn | Lang::EnUs)) {
            let expected = tr_key(lang, "settings.theme.system").unwrap();
            assert_eq!(t(lang, "跟随系统", "System"), expected, "{lang:?}");
        }
        assert_eq!(t(Lang::DeDe, "跟随系统", "System"), "Systemdesign verwenden");
    }

    #[test]
    fn duplicate_zh_values_resolve_deterministically_and_by_context() {
        // 6 组官方 zh-CN 同值中文：多义值走显式首选 key，其余走 BTreeMap 字典序（确定性）。
        assert_eq!(key_for_zh("自定义"), Some("filterTypes.custom"));
        assert_eq!(key_for_zh("规则"), Some("app.tabs.rules"));
        assert_eq!(key_for_zh("关闭"), Some("dnsStatusBar.close"));
        assert_eq!(key_for_zh("设置"), Some("app.tabs.settings"));
        assert_eq!(key_for_zh("过滤列表"), Some("app.tabs.filterLists"));
        // 多义值在语种间译文不同：显式首选必须落到正确的 key（而不是 dnsSettings.custom）
        assert_eq!(t(Lang::DeDe, "自定义", "Custom"), "Eigene");
        assert_eq!(t(Lang::RuRu, "自定义", "Custom"), "Пользовательские");
        assert_eq!(t(Lang::KkKz, "自定义", "Custom"), "Клиент");
        assert_eq!(t(Lang::DeDe, "规则", "Rules"), "Regeln");
        assert_eq!(t(Lang::DeDe, "关闭", "Close"), "Schließen");
        // 重复查询结果稳定（不依赖 HashMap 迭代顺序；同一进程内 64 次一致）
        for lang in Lang::all() {
            for zh in ["自定义", "规则", "关闭", "设置", "过滤列表"] {
                let first = t(lang, zh, "x");
                for _ in 0..64 {
                    assert_eq!(t(lang, zh, "x"), first, "{lang:?} {zh}");
                }
            }
        }
    }
}
