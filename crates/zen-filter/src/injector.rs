//! 元素隐藏/scriptlet 规则的解析、存储与注入。
//!
//! Go 侧来源：
//! * `internal/asset/engine.go:74-138`：规则分流（scriptlet → cosmetic → extendedcss →
//!   cssrule/jsrule）与 HTML 注入
//! * `internal/asset/cosmetic/injector.go`：`##` / `#@#` 切片、按域名取规则、每 100 条
//!   选择器合并成一个 `display:none!important` 规则块
//! * `internal/asset/cosmetic/sanitizer.go`：选择器清洗（`</style>`、危险字符、括号/引号平衡）
//! * `internal/asset/cosmetic/cosmetic.go` + `extendedcss/extendedcss.go`：判断规则归属
//! * `internal/asset/scriptlet/*`：见 [`crate::scriptlets`]
//! * `internal/asset/extendedcss/injector.go`：`#?#` / `#@?#` 扩展选择器
//!
//! # 与 Go 的差异
//!
//! * 对齐 Go `internal/asset/engine.go:108-138`：5 类资产作为**外部资源**注入
//!   （`https://local.irbis.sh/{cosmetic.css,cssrule.css,scriptlets.js,extendedcss.js,jsrule.js}`），
//!   每个资源分配独立 CSP nonce 并改写 `Content-Security-Policy` 头与页面 `<meta>`。
//!   资产正文由本地端点（zen-net `local_endpoint`）按请求的 `Referer`/`Origin` 主域名取用，
//!   与 Go `internal/asset/handler.go` 同语义。
//! * `#?#` / `#@?#` 扩展选择器使用 Go 仓 `internal/asset/extendedcss/bundle.js`（212,076 B，
//!   2026-12-16 同步自官方 master `cda33d2`，原样嵌入），`#?$#` 变体同样走扩展 CSS。
//! * `#$#` / `#@$#`（CSS 注入）与 `#%#` / `#@%#`（JS 注入）按 Go `engine.go:92-100` 只在
//!   **受信列表**接受；未受信列表返回 [`AddRuleOutcome::Unsupported`] 交给网络规则解析器。
//! * scriptlet 改为"完整 bundle + 调用表"：与 Go `scriptlet/injector.go:50-72` 相同，
//!   不再受内置 10 个实现限制；`scriptlets.rs` 的纯 Rust 实现保留作离线测试/诊断。
//! * 规则归属按 Go `cosmetic.IsRule`（`asset/cosmetic/cosmetic.go:10-22`）的语义：
//!   `##` / `#@#` / `#?#` / `#@?#` 的规则体命中 `extendedcss.ExtPseudoClassRegex`
//!   （`has-text` / `contains` / `matches-css` / `upward` / `xpath` / `remove` 等）时
//!   归 extendedcss，否则归普通元素隐藏；浏览器原生的 `:has()` 不算扩展伪类。
//!   例外：`:style(...)` 仍走本 crate 的 CSS 声明块归一（与 Go 交给扩展包的结果语义
//!   等价，且已有单测固定该行为），因此扩展伪类正则里不含 `style`。
//! * 名字不在 Go bundle 注册表（[`crate::scriptlets::BUNDLE_SCRIPTLET_NAMES`]，26 个）里的
//!   scriptlet 规则在注入资产里**安全跳过**，并在注入器里按规则计数一次；纯 Rust
//!   [`CosmeticInjector::assets_for`] 内联路径仍只实现 10 个并回传 `skipped_scriptlets`。
//! * Go `cosmetic.Injector.AddRule` 先试主规则再试例外规则，导致选择器以 `#` 开头的
//!   例外规则（如 `so-net.ne.jp#@##ad-p3`）被主规则正则吞掉（见
//!   `asset/cosmetic/injector.go:36-52`，`#@#` 被切在第二组）。这里改为“按最先出现的
//!   标记切分”，修正该 Go 缺陷（`docs/BUGS.md` 记录）。
//! * 例外规则的选择器不再二次清洗（与 Go 一致，保证与主规则存储值可比）；主规则清洗后
//!   与例外规则都按**原样文本**存储，因此例外只能精确抵消同写法的主规则。

use crate::hostmatch::{HostMatchError, HostMatcher};
use crate::csp::{new_nonce, patch_headers, patch_meta_html, CspKind, CspPatch};
use crate::httprewrite::{append_head_contents, decode_body};
use crate::scriptlets::{
    encode_args, is_bundle_scriptlet, is_scriptlet_rule, parse_scriptlet_rule, ScriptletCall,
    ScriptletError,
};
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use regex::Regex;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use zen_core::constants::LOCAL_ENDPOINT_HOST;
use zen_core::exemption::Exemption;
use zen_core::types::ResInfo;

/// scriptlet 完整运行时（Go `internal/asset/scriptlet/bundle.js`，68,779 B）。
const SCRIPTLET_BUNDLE: &[u8] = include_bytes!("../assets/scriptlets.js");
/// 扩展 CSS 运行时（Go `internal/asset/extendedcss/bundle.js`；官方 master cda33d2，212,076 B）。
const EXTENDED_CSS_BUNDLE: &[u8] = include_bytes!("../assets/extendedcss.js");

/// 扩展伪类（Go `internal/asset/extendedcss/extendedcss.go:9-11` 的 `ExtPseudoClassRegex`）。
///
/// 逐字镜像 Go 的正则，只去掉 `style`：本 crate 已把 `##sel:style(decls)` 归一成独立
/// CSS 声明块（[`split_style_selector`]），与 Go 交给 extendedcss bundle 的结果语义等价，
/// 去掉后不会让这类规则回流到扩展资产。`has`（浏览器原生 `:has()`）不在 Go 的扩展
/// 伪类表里，因此 `##div:has(> a)` 仍按普通选择器注入。
static EXTENDED_PSEUDO_CLASS_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r":(?:has-text|contains|matches-attr|matches-css(?:-before|-after)?|matches-media|matches-path|matches-prop(?:erty)?|min-text-length|others|upward|xpath|nth-ancestor|watch-attr|remove|-abp-(?:contains|has))",
    )
    .expect("valid extended pseudo-class regex")
});

pub const COSMETIC_CSS_PATH: &str = "/cosmetic.css";
pub const CSS_RULE_PATH: &str = "/cssrule.css";
pub const SCRIPTLETS_PATH: &str = "/scriptlets.js";
pub const EXTENDED_CSS_PATH: &str = "/extendedcss.js";
pub const JS_RULE_PATH: &str = "/jsrule.js";

/// 本地端点上的 5 个资产路径（顺序与 Go `asset/engine.go:18-24` 一致）。
pub const ASSET_PATHS: [&str; 5] = [
    COSMETIC_CSS_PATH,
    CSS_RULE_PATH,
    SCRIPTLETS_PATH,
    EXTENDED_CSS_PATH,
    JS_RULE_PATH,
];

/// 资产 URL：与 Go 一样固定 `https://<本地端点域名>`。
///
/// 非空豁免编码成 `?ex=eh.gh.sh.ji`（Go `exemption.QueryValue` 的编码规则）；
/// 零豁免保持无查询串，URL 与未实现该语义前逐字一致。
pub fn asset_url(path: &str) -> String {
    format!("https://{LOCAL_ENDPOINT_HOST}{path}")
}

/// 带豁免位的资产 URL。
pub fn asset_url_with(path: &str, exemption: Exemption) -> String {
    let ex = exemption.query_value();
    if ex.is_empty() {
        asset_url(path)
    } else {
        format!("https://{LOCAL_ENDPOINT_HOST}{path}?ex={ex}")
    }
}

/// 带站点身份的资产 URL：`?h=<页面主机>`，有豁免位时再拼 `&ex=`。
///
/// 站点身份由注入侧自带，不依赖浏览器 `Referer`/`Origin`：对
/// `<meta name="referrer" content="same-origin">` 这类压 referrer 的站点，浏览器跨源取
/// stylesheet/script 时两者皆空，资产端点只靠请求头会判 400，整站 `##` 规则一起失效。
/// | 依据: 2026-12-14 回归用例实测（无 Referer 400/0B、带 Referer 200/451678B）
/// | 移除: 站点身份改由签名 token 等更可靠载体承载之后
pub fn asset_url_with_host(path: &str, exemption: Exemption, host: &str) -> String {
    asset_url_with_version(path, exemption, host, None)
}

/// 带站点身份与规则版本号的资产 URL：`?h=<host>[&ex=..][&v=<16 位十六进制>]`。
///
/// 版本号来自资产正文的哈希：同一份规则内容永远同一个 `v`，规则一改 `v` 就变，
/// 于是浏览器可以按"网址"长期缓存，缓存失效完全由内容决定，不需要猜时间窗。
pub fn asset_url_with_version(
    path: &str,
    exemption: Exemption,
    host: &str,
    version: Option<u64>,
) -> String {
    let ex = exemption.query_value();
    let mut url = format!("https://{LOCAL_ENDPOINT_HOST}{path}?h={host}");
    if !ex.is_empty() {
        url.push_str("&ex=");
        url.push_str(&ex);
    }
    if let Some(v) = version {
        url.push_str("&v=");
        url.push_str(&format!("{v:016x}"));
    }
    url
}

/// 规则被接受后的类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddRuleOutcome {
    /// `##` 主规则（已清洗选择器）。
    Primary,
    /// `#@#` 例外规则。
    Exception,
    /// 扩展选择器（`#?#` / `#@?#` / `#$?#` / `#@$?#`）：已存储并经 `/extendedcss.js` 注入。
    ExtendedCss,
    /// 认得出是元素隐藏家族、但本 crate 未实现的语法（`#$#`、`#%#` 非 scriptlet）。
    RecognizedUnsupported,
    /// 不是本模块负责的规则，交给网络规则引擎。
    Unsupported,
}

/// 注入模块错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectorError {
    pub message: String,
}

impl InjectorError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for InjectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for InjectorError {}

impl From<ScriptletError> for InjectorError {
    fn from(e: ScriptletError) -> Self {
        Self::new(e.message)
    }
}

impl From<HostMatchError> for InjectorError {
    fn from(e: HostMatchError) -> Self {
        Self::new(e.message)
    }
}

/// 一次页面注入的产物（按主机名生成）。
#[derive(Debug, Clone, Default)]
pub struct AssetBundle {
    /// 合并后的元素隐藏 CSS（不含 `<style>` 标签）。
    pub css: String,
    /// scriptlet 注入 JS（不含 `<script>` 标签）；为空表示没有需要注入的脚本。
    pub js: String,
    /// 选择器条数。
    pub css_selectors: usize,
    /// 成功生成的 scriptlet 条数。
    pub scriptlets: usize,
    /// 未实现/被跳过的 scriptlet 名（去重后）。
    pub skipped_scriptlets: Vec<String>,
}

impl AssetBundle {
    pub fn is_empty(&self) -> bool {
        self.css.is_empty() && self.js.is_empty()
    }
}

/// 注入结果（诊断用，进日志）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InjectionReport {
    pub inserted: bool,
    /// 插入锚点：`head` / `html` / `body` / `prepend`。
    pub anchor: Option<&'static str>,
    pub css_selectors: usize,
    pub scriptlets: usize,
    pub skipped_scriptlets: Vec<String>,
    /// 未注入的原因（编码/字符集/无规则等）。
    pub skipped_reason: Option<String>,
}

#[derive(Default)]
struct InjectorState {
    cosmetic: HostMatcher<String>,
    scriptlets: HostMatcher<ScriptletCall>,
    /// `#?#` / `#?$#` 扩展选择器（原样存储，资产生成时拼成 JSON）。
    extended: HostMatcher<String>,
    /// `#$#` CSS 注入规则（仅受信列表）。
    css_rules: HostMatcher<String>,
    /// `#%#` JS 注入规则（仅受信列表）。
    js_rules: HostMatcher<String>,
    /// 已接受的主规则条数（按规则计，不按域名模式计）。
    ///
    /// 不能用 `HostMatcher::primary_rule_count()`：`example.com` 会被拆成
    /// `example.com` + `*.example.com` 两条模式，诊断数字会翻倍（Go 的
    /// `injector.go:88-92` 同样按规则计数，见 `len(injector.primaryRules)`）。
    cosmetic_rules: usize,
    scriptlet_rules: usize,
    extended_rules: usize,
    css_rule_rules: usize,
    js_rule_rules: usize,
    /// 名字不在 Go scriptlet bundle 注册表里的规则条数（含例外，按规则计一次）。
    unknown_scriptlet_rules: usize,
    /// 未知 scriptlet 名字（去重、按名字排序；用于日志与诊断）。
    unknown_scriptlet_names: BTreeSet<String>,
    /// 通用 cosmetic 选择器预生成 CSS（懒构建；任何 cosmetic 规则变更后重置）。
    /// `None` 表示通用部分超过 [`CSS_CACHE_MAX_BYTES`]，不缓存（退回零克隆按需生成）。
    cosmetic_generic_css: OnceLock<Option<GenericCosmeticCssCache>>,
    /// 测试诊断：generic CSS 缓存命中 / 主机特定例外导致回退 / 未请求 generic 的次数。
    cosmetic_cache_hits: AtomicU64,
    /// 诊断：命中主机特定例外、但例外只删特定条目（未动 generic）仍复用缓存的次数。
    cosmetic_cache_specific_exc_hits: AtomicU64,
    /// 诊断：主机特定例外删掉了 generic 条目、但走「缓存布局精确切片重组」的次数。
    cosmetic_cache_splice_hits: AtomicU64,
    /// 诊断：主机特定例外删掉了 generic 条目、且走旧「重新生成」回退的次数
    /// （缓存未建/超预算、或精确扫描与缓存对账不一致时的保守路径）。
    cosmetic_cache_host_exc_fallbacks: AtomicU64,
    cosmetic_cache_bypass_no_generic: AtomicU64,
}

/// 通用 cosmetic 选择器（`##selector` 无主机前缀）的预生成 CSS。
///
/// 这些选择器对几乎所有主机都一样（12 列表实测 28,498 条、约 452 KB），每次页面注入
/// 重新克隆 + 拼 100 条一批代价 ~1.2 ms + ~0.3 ms。这里按 [`generate_batched_css`]
/// 完全相同的变换预生成：
///
/// * `style_prefix`：generic 里 `:style(...)` 条目按原顺序拼出的声明块；
/// * `complete_plain`：前 `floor(plain/100)*100` 条普通选择器的完整批次；
/// * `tail_plain`：余下 `<100` 条普通选择器（逗号连接、不带规则后缀）——
///   它们必须与主机的特定选择器合并成同一批，才与旧输出逐字节一致。
///
/// 仅当没有主机特定例外命中（`MatchedRefs::host_exceptions_matched == false`）时使用；
/// 有主机例外时回退到全量零克隆生成，保证例外排除语义不变。
#[derive(Debug, Default)]
struct GenericCosmeticCssCache {
    style_prefix: String,
    complete_plain: String,
    tail_plain: String,
    plain_len: usize,
    /// 缓存覆盖的 generic 有效选择器条数（已扣除 generic 例外）。
    count: usize,
    /// 有效 generic 条目 `(FNV-1a 哈希, 有效下标)` 按 `(哈希, 下标)` 升序排列。
    /// 主机例外先用哈希定位候选，再与 [`Self::effective_entry_text`] 逐字节比对，
    /// 碰撞不会误删；先于缓存构建按原列表算好。
    hash_index: Vec<(u64, u32)>,
    /// 普通条目在输出里的字节切片：`(offset, len)`，下标即普通条目序号。
    /// 序号 `< plain_len - plain_len % 100` 的 offset 相对 `complete_plain`；
    /// 其余（尾批）相对 `tail_plain`。主机例外删 generic 时按切片重组，免重解码。
    plain_spans: Vec<(u32, u32)>,
    /// `:style` 条目在 base generic 列表中的下标（升序），与 `style_spans` 一一对应。
    style_base_indices: Vec<u32>,
    /// `:style` 条目在 `style_prefix` 中的字节切片。
    style_spans: Vec<(u32, u32)>,
    /// `:style` 条目的原始编码文本（用于主机例外精确比对），与 `style_orig_spans` 一一对应。
    style_orig: String,
    style_orig_spans: Vec<(u32, u32)>,
}

/// 单个 `InjectorState` 的通用 CSS 缓存字节预算（超出则不建缓存，退回零克隆生成）。
///
/// 预算口径：`style_prefix + complete_plain + tail_plain + hash_index + spans` 的字节数
/// （另加 ~64 B 结构体固定开销）；当前 12 列表实测 28,498 条 generic 约 0.72 MiB，
/// 4 MiB 留约 5.5× 余量，同时把极端列表的缓存常驻上限钉在单状态 ≤ 4 MiB。
/// 缓存挂在 `InjectorState`（每个 `CosmeticInjector` 一份）；正常只有一个活动状态，
/// 若同时持有 N 个实例则最坏为 N × 4 MiB，外加各自索引与规则本体。
const CSS_CACHE_MAX_BYTES: usize = 4 * 1024 * 1024;

impl GenericCosmeticCssCache {
    fn build(generic: &[&str]) -> Self {
        const BATCH_SIZE: usize = 100;
        const SUFFIX: &str = "{display:none!important;}";
        let mut style_prefix = String::new();
        let mut style_base_indices: Vec<u32> = Vec::new();
        let mut style_spans: Vec<(u32, u32)> = Vec::new();
        let mut style_orig = String::new();
        let mut style_orig_spans: Vec<(u32, u32)> = Vec::new();
        let mut plain: Vec<&str> = Vec::with_capacity(generic.len());
        for (base_idx, entry) in generic.iter().enumerate() {
            match decode_style_entry(entry) {
                Some((base, decls)) => {
                    let orig_off = style_orig.len() as u32;
                    style_orig.push_str(entry);
                    style_orig_spans.push((orig_off, style_orig.len() as u32 - orig_off));
                    let off = style_prefix.len() as u32;
                    style_prefix.push_str(base);
                    style_prefix.push('{');
                    style_prefix.push_str(decls);
                    style_prefix.push('}');
                    style_base_indices.push(base_idx as u32);
                    style_spans.push((off, style_prefix.len() as u32 - off));
                }
                None => plain.push(entry),
            }
        }
        let full = plain.len() / BATCH_SIZE * BATCH_SIZE;
        let mut complete_plain = String::new();
        let mut plain_spans: Vec<(u32, u32)> = Vec::with_capacity(plain.len());
        for chunk in plain[..full].chunks(BATCH_SIZE) {
            for (k, entry) in chunk.iter().enumerate() {
                if k > 0 {
                    complete_plain.push(',');
                }
                let off = complete_plain.len() as u32;
                complete_plain.push_str(entry);
                plain_spans.push((off, entry.len() as u32));
            }
            complete_plain.push_str(SUFFIX);
        }
        let mut tail_plain = String::new();
        for (k, entry) in plain[full..].iter().enumerate() {
            if k > 0 {
                tail_plain.push(',');
            }
            let off = tail_plain.len() as u32;
            tail_plain.push_str(entry);
            plain_spans.push((off, entry.len() as u32));
        }
        let mut hash_index: Vec<(u64, u32)> = generic
            .iter()
            .enumerate()
            .map(|(i, s)| (fnv64_str(s), i as u32))
            .collect();
        hash_index.sort_unstable();
        Self {
            style_prefix,
            complete_plain,
            tail_plain,
            plain_len: plain.len(),
            count: generic.len(),
            hash_index,
            plain_spans,
            style_base_indices,
            style_spans,
            style_orig,
            style_orig_spans,
        }
    }

    /// 主机例外 `entry` 是否删掉了某条 generic 有效条目。
    fn removes_generic(&self, entry: &str) -> bool {
        self.hash_index
            .binary_search_by_key(&fnv64_str(entry), |&(h, _)| h)
            .is_ok()
    }

    /// 有效下标 `idx` 对应的原始条目文本（普通条目取输出切片，`:style` 条目取原始编码文本）。
    fn effective_entry_text(&self, idx: u32) -> &str {
        let i = idx as usize;
        let s = self.style_base_indices.partition_point(|&x| (x as usize) < i);
        if self.style_base_indices.get(s) == Some(&idx) {
            let (off, len) = self.style_orig_spans[s];
            &self.style_orig[off as usize..(off + len) as usize]
        } else {
            let p = i - s;
            let (off, len) = self.plain_spans[p];
            let base = if p < self.plain_len / 100 * 100 {
                &self.complete_plain
            } else {
                &self.tail_plain
            };
            &base[off as usize..(off + len) as usize]
        }
    }

    /// 与 `needles` 逐字节相等的有效 generic 条目下标（升序、去重）。
    /// 先用哈希定位候选，再精确比对；主机例外通常只有 1–2 条命中，开销与命中数成正比。
    fn removed_effective_indices(&self, needles: &[&str]) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        for needle in needles {
            let h = fnv64_str(needle);
            let lo = self.hash_index.partition_point(|&(hh, _)| hh < h);
            for &(hh, idx) in &self.hash_index[lo..] {
                if hh != h {
                    break;
                }
                if self.effective_entry_text(idx) == *needle {
                    out.push(idx);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// 缓存载荷估算字节（容量口径见 [`CSS_CACHE_MAX_BYTES`]）。
    fn estimated_bytes(&self) -> usize {
        self.style_prefix.len()
            + self.complete_plain.len()
            + self.tail_plain.len()
            + self.hash_index.len() * std::mem::size_of::<(u64, u32)>()
            + self.plain_spans.len() * std::mem::size_of::<(u32, u32)>()
            + self.style_base_indices.len() * std::mem::size_of::<u32>()
            + self.style_spans.len() * std::mem::size_of::<(u32, u32)>()
            + self.style_orig.len()
            + self.style_orig_spans.len() * std::mem::size_of::<(u32, u32)>()
            + 64
    }

    /// 拼出「缓存 generic + 主机特定选择器」的 CSS；与
    /// `generate_batched_css(&[generic..., specific...])` 逐字节一致。
    fn append_specific(&self, specific: &[&str]) -> String {
        const BATCH_SIZE: usize = 100;
        const SUFFIX: &str = "{display:none!important;}";
        let cap = self.style_prefix.len()
            + self.complete_plain.len()
            + self.tail_plain.len()
            + specific.iter().map(|s| s.len() + 26).sum::<usize>()
            + 64;
        let mut out = String::with_capacity(cap);
        out.push_str(&self.style_prefix);
        let mut specific_plain: Vec<&str> = Vec::new();
        for entry in specific {
            match decode_style_entry(entry) {
                Some((base, decls)) => {
                    out.push_str(base);
                    out.push('{');
                    out.push_str(decls);
                    out.push('}');
                }
                None => specific_plain.push(entry),
            }
        }
        out.push_str(&self.complete_plain);
        let rem = self.plain_len % BATCH_SIZE;
        let mut rest: &[&str] = &specific_plain;
        if rem > 0 {
            out.push_str(&self.tail_plain);
            if rest.is_empty() {
                out.push_str(SUFFIX);
            } else {
                out.push(',');
                let take = (BATCH_SIZE - rem).min(rest.len());
                out.push_str(&rest[..take].join(","));
                out.push_str(SUFFIX);
                rest = &rest[take..];
            }
        }
        for chunk in rest.chunks(BATCH_SIZE) {
            out.push_str(&chunk.join(","));
            out.push_str(SUFFIX);
        }
        out
    }

    /// 拼出「缓存 generic 扣除 `removed` 后 + 主机特定选择器」的 CSS。
    ///
    /// `removed` 是按升序排列的 generic 有效条目下标（值相等才可删，由
    /// [`Self::removed_effective_indices`] 精确比对得出）。输出与
    /// `generate_batched_css(&[generic 删掉 removed..., specific...])` 逐字节一致：
    /// 样式块按原顺序跳过被删条目；普通选择器仍每 100 条一批，尾批与 specific 合并。
    /// 这里只按 [`Self::plain_spans`] 做字节切片 + 批次拼接，不再解码 generic 条目。
    fn append_filtered(&self, specific: &[&str], removed: &[u32]) -> String {
        const BATCH_SIZE: usize = 100;
        if removed.is_empty() {
            return self.append_specific(specific);
        }
        debug_assert!(removed.windows(2).all(|w| w[0] < w[1]));
        let mut out = String::with_capacity(
            self.style_prefix.len()
                + self.complete_plain.len()
                + self.tail_plain.len()
                + specific.iter().map(|s| s.len() + 26).sum::<usize>()
                + 64,
        );
        // 1) generic 样式块：按 base 序跳过被删的样式条目（base 下标在 removed 中）。
        for (si, &base_idx) in self.style_base_indices.iter().enumerate() {
            if removed.binary_search(&base_idx).is_ok() {
                continue;
            }
            let (off, len) = self.style_spans[si];
            out.push_str(&self.style_prefix[off as usize..(off + len) as usize]);
        }
        // 2) 主机特定样式块（与原 append_specific 相同，紧随 generic 样式之后）。
        let mut specific_plain: Vec<&str> = Vec::new();
        for entry in specific {
            match decode_style_entry(entry) {
                Some((base, decls)) => {
                    out.push_str(base);
                    out.push('{');
                    out.push_str(decls);
                    out.push('}');
                }
                None => specific_plain.push(entry),
            }
        }
        // 3) 被删的 base 下标换算成普通条目下标（base 值分区：style / plain）。
        let mut removed_plain: Vec<u32> = Vec::with_capacity(removed.len());
        for &b in removed {
            let style_before = self.style_base_indices.partition_point(|&s| s < b);
            if self.style_base_indices.get(style_before) == Some(&b) {
                continue; // 样式条目，已在第 1 步跳过
            }
            removed_plain.push(b - style_before as u32);
        }
        // 4) 普通条目：未受删除影响的连续区间整段拷贝 `complete_plain` 原始字节
        //（含区间内部逗号）；只有被删条目所在的原始批次才分两段发出。批次按「保留后的
        // 条数」每 100 条一组（与 generate_batched_css 的逐条 push 一致），所以删除会让
        // 后续批次边界前移，不能按原始批次整块拷贝；跨输出批次边界时由 emit_plain_run 切分。
        let full = self.plain_len / BATCH_SIZE * BATCH_SIZE;
        let mut rp = 0usize;
        let mut in_batch = 0usize;
        for b in 0..(full / BATCH_SIZE) {
            let s = b * BATCH_SIZE;
            let e = s + BATCH_SIZE;
            // 快速路径：本原始批次没有任何被删条目 ⇒ 整批 100 条一次发出，
            // 不逐条扫描（25%→不到 2% 的批次会走到下面的逐条分支）。
            if rp >= removed_plain.len() || removed_plain[rp] as usize >= e {
                self.emit_plain_run(&mut out, &mut in_batch, s, e - 1);
                continue;
            }
            let mut run: Option<(usize, usize)> = None;
            for i in s..e {
                if rp < removed_plain.len() && removed_plain[rp] as usize == i {
                    rp += 1;
                    if let Some((a, z)) = run.take() {
                        self.emit_plain_run(&mut out, &mut in_batch, a, z);
                    }
                } else {
                    run = Some(match run {
                        Some((a, _)) => (a, i),
                        None => (i, i),
                    });
                }
            }
            if let Some((a, z)) = run.take() {
                self.emit_plain_run(&mut out, &mut in_batch, a, z);
            }
        }
        // 尾批（<100 条）与主机特定普通条目接着当前批次续写（PlainBatchWriter 的
        // in_batch 计数跨两段延续，保证删除后批次边界仍与逐条重建一致）。
        let mut writer = PlainBatchWriter::with_in_batch(&mut out, in_batch);
        for i in full..self.plain_len {
            if rp < removed_plain.len() && removed_plain[rp] as usize == i {
                rp += 1;
                continue;
            }
            let (off, len) = self.plain_spans[i];
            writer.push(&self.tail_plain[off as usize..(off + len) as usize]);
        }
        for entry in &specific_plain {
            writer.push(entry);
        }
        writer.finish();
        debug_assert_eq!(rp, removed_plain.len());
        out
    }

    /// 把同一原始批次内的一段连续保留条目 `first..=last` 写入 `out`：整段字节切片
    /// 一次拷贝（区间内部逗号已含在 `complete_plain` 里），仅在跨输出 100 条批次
    /// 边界时切分并在批次末尾补 `{display:none!important;}`。进入时若当前输出批次
    /// 未满（`*in_batch > 0`）先补区间前逗号。
    fn emit_plain_run(&self, out: &mut String, in_batch: &mut usize, first: usize, last: usize) {
        const BATCH_SIZE: usize = 100;
        const SUFFIX: &str = "{display:none!important;}";
        let mut i = first;
        loop {
            if *in_batch > 0 {
                out.push(',');
            }
            let take = (BATCH_SIZE - *in_batch).min(last - i + 1);
            let (off, _) = self.plain_spans[i];
            let (last_off, last_len) = self.plain_spans[i + take - 1];
            out.push_str(&self.complete_plain[off as usize..last_off as usize + last_len as usize]);
            *in_batch += take;
            if *in_batch == BATCH_SIZE {
                out.push_str(SUFFIX);
                *in_batch = 0;
            }
            i += take;
            if i > last {
                break;
            }
        }
    }
}

/// 仅当缓存载荷不超过 `max_bytes` 时才构建并返回；超预算返回 `None`（不缓存）。
fn cache_within_budget(generic: &[&str], max_bytes: usize) -> Option<GenericCosmeticCssCache> {
    let cache = GenericCosmeticCssCache::build(generic);
    (cache.estimated_bytes() <= max_bytes).then_some(cache)
}

/// FNV-1a 64 位哈希（与 hostmatch 的标签哈希同族，仅用于通用条目成员判断）。
fn fnv64_str(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// 元素隐藏 / scriptlet 注入器。可跨线程共享（内部 `RwLock`）。
#[derive(Default)]
pub struct CosmeticInjector {
    inner: RwLock<InjectorState>,
}

impl CosmeticInjector {
    pub fn new() -> Self {
        Self::default()
    }

    /// 解析并存储一条元素隐藏类规则。
    ///
    /// 返回 [`AddRuleOutcome::Unsupported`] 表示不是本模块语法（调用方应转给网络规则引擎）；
    /// 返回 `Err` 表示是本模块语法但内容非法（例如 scriptlet 参数引号不配对）。
    pub fn add_rule(&self, rule: &str, trusted: bool) -> Result<AddRuleOutcome, InjectorError> {
        self.apply_classified(Self::classify_rule(rule, trusted), trusted)
    }

    /// 纯分类：**不取锁、不写任何状态**，可被多个线程同时调用。
    ///
    /// 2026-12-13 装载并行（`docs/LOAD_PARALLEL_IMPL.md` §5）：3,058,419 行里九成是网络
    /// 规则，逐行 `add_rule` 的耗时主体是这一段（`is_scriptlet_rule` /
    /// `split_cosmetic_rule` / `has_extended_pseudo_class`），它完全不碰内部状态；
    /// 拆出来后整块并行算，再用 [`Self::apply_classified`] 按**原行序**串行入库。
    pub fn classify_rule<'a>(rule: &'a str, trusted: bool) -> ClassifiedRule<'a> {
        if is_scriptlet_rule(rule) {
            return ClassifiedRule::Scriptlet(rule);
        }

        let Some((kind, _marker, host, body)) = split_cosmetic_rule(rule) else {
            return ClassifiedRule::Unsupported;
        };

        // Go `asset/engine.go:92-100`：`#$#`/`#%#` 只在**受信列表**才被资产引擎接受；
        // 未受信列表落到网络规则解析器（返回 Unsupported，与 Go 的 handled=false 同义）。
        if !trusted
            && matches!(
                kind,
                CosmeticKind::CssInjectionPrimary
                    | CosmeticKind::CssInjectionException
                    | CosmeticKind::JsPrimary
                    | CosmeticKind::JsException
            )
        {
            return ClassifiedRule::Unsupported;
        }

        // Go `cosmetic.IsRule` 先判规则体里的扩展伪类：命中就交给 extendedcss，
        // 否则按普通元素隐藏处理（`##div:has-text(x)` 归扩展，`##div:has(> a)` 归普通）。
        // `#?#`/`#@?#` 同语义（没有扩展伪类就落回普通元素隐藏，例外也能抵消同写法主规则）；
        // AdGuard `#$?#`/`#@$?#` 无条件走 extendedcss（它本就要求扩展选择器）。
        let extended = match kind {
            CosmeticKind::Primary
            | CosmeticKind::Exception
            | CosmeticKind::ExtendedPrimary
            | CosmeticKind::ExtendedException => has_extended_pseudo_class(body),
            _ => true,
        };
        ClassifiedRule::Cosmetic(CosmeticRule {
            kind,
            extended,
            host,
            body,
        })
    }

    /// 把 [`Self::classify_rule`] 的结果落到内部状态（只有这里取写锁）。
    pub fn apply_classified(
        &self,
        class: ClassifiedRule<'_>,
        trusted: bool,
    ) -> Result<AddRuleOutcome, InjectorError> {
        match class {
            ClassifiedRule::Unsupported => Ok(AddRuleOutcome::Unsupported),
            ClassifiedRule::Scriptlet(rule) => self.add_scriptlet_rule(rule, trusted),
            ClassifiedRule::Cosmetic(c) => match c.kind {
                CosmeticKind::Primary | CosmeticKind::ExtendedPrimary => {
                    if c.extended {
                        self.add_extended_primary(c.host, c.body)
                    } else {
                        self.add_cosmetic_primary(c.host, c.body)
                    }
                }
                CosmeticKind::Exception | CosmeticKind::ExtendedException => {
                    if c.extended {
                        self.add_extended_exception(c.host, c.body)
                    } else {
                        self.add_cosmetic_exception(c.host, c.body)
                    }
                }
                CosmeticKind::ExtendedInjectionPrimary => {
                    self.add_extended_primary(c.host, c.body)
                }
                CosmeticKind::ExtendedInjectionException => {
                    self.add_extended_exception(c.host, c.body)
                }
                CosmeticKind::CssInjectionPrimary => {
                    if !trusted {
                        return Ok(AddRuleOutcome::Unsupported);
                    }
                    let mut state = self.inner.write();
                    state.css_rules.add_primary_rule(c.host, c.body.to_string())?;
                    state.css_rule_rules += 1;
                    Ok(AddRuleOutcome::ExtendedCss)
                }
                CosmeticKind::CssInjectionException => {
                    if !trusted {
                        return Ok(AddRuleOutcome::Unsupported);
                    }
                    self.inner
                        .write()
                        .css_rules
                        .add_exception_rule(c.host, c.body.to_string())?;
                    Ok(AddRuleOutcome::ExtendedCss)
                }
                CosmeticKind::JsPrimary => {
                    if !trusted {
                        return Ok(AddRuleOutcome::Unsupported);
                    }
                    let mut state = self.inner.write();
                    state.js_rules.add_primary_rule(c.host, c.body.to_string())?;
                    state.js_rule_rules += 1;
                    Ok(AddRuleOutcome::ExtendedCss)
                }
                CosmeticKind::JsException => {
                    if !trusted {
                        return Ok(AddRuleOutcome::Unsupported);
                    }
                    self.inner
                        .write()
                        .js_rules
                        .add_exception_rule(c.host, c.body.to_string())?;
                    Ok(AddRuleOutcome::ExtendedCss)
                }
            },
        }
    }

    /// 普通元素隐藏主规则：清洗选择器、把 `:style(...)` / `{decls}` 归一成独立声明块。
    fn add_cosmetic_primary(
        &self,
        host: &str,
        body: &str,
    ) -> Result<AddRuleOutcome, InjectorError> {
        // AdGuard 风格 `##sel {decls}`（花括号声明块）先归一成 uBO 的
        // `sel:style(decls)`，再走同一套清洗/编码路径——两条都出现在真实列表里。
        let normalized = normalize_brace_style_rule(body);
        let candidate = normalized.as_deref().unwrap_or(body);
        let sanitized = sanitize_css_selector(candidate).map_err(InjectorError::new)?;
        // `##sel:style(a:b;c:d)` 是 EasyList/uBO 的合法写法（程序化样式），
        // 不能当成普通 `display:none` 选择器拼进同一个规则块——那样生成的
        // `sel:style(...){display:none}` 是无效 CSS，规则白装。
        // 这里改写成语义等价的 `sel{decls}`，并保留例外规则（`#@#`）的排除链。
        let stored = match split_style_selector(&sanitized) {
            Some((base, decls)) => {
                format!("{STYLE_ENTRY_PREFIX}{base}{STYLE_ENTRY_PREFIX}{decls}")
            }
            None => sanitized,
        };
        let mut state = self.inner.write();
        state.cosmetic.add_primary_rule(host, stored)?;
        // 通用/特定 cosmetic 集合变化 → 通用 CSS 缓存失效（下次按需重建）。
        state.cosmetic_generic_css = OnceLock::new();
        state.cosmetic_rules += 1;
        Ok(AddRuleOutcome::Primary)
    }

    /// 普通元素隐藏例外规则（与 Go 一致，例外选择器不二次清洗）。
    fn add_cosmetic_exception(
        &self,
        host: &str,
        body: &str,
    ) -> Result<AddRuleOutcome, InjectorError> {
        let mut state = self.inner.write();
        state.cosmetic.add_exception_rule(host, body.to_string())?;
        // 例外影响 generic 有效集合（generic 例外）或特定主机命中 → 缓存失效。
        state.cosmetic_generic_css = OnceLock::new();
        Ok(AddRuleOutcome::Exception)
    }

    /// 按豁免位取 cosmetic CSS + 选择器条数（零克隆 + generic CSS 缓存）。
    ///
    /// 输出与旧路径 `generate_batched_css(&state.cosmetic.get_filtered(host, g, s))`
    /// 逐字节一致。通用部分与主机无关，懒预生成在 [`GenericCosmeticCssCache`]；
    /// 主机特定例外没有删掉任何 generic 条目时直接复用缓存；删掉了 generic 条目时
    /// 优先走缓存布局的精确切片重组（[`GenericCosmeticCssCache::append_filtered`]）。
    /// 以下两种情况退回零克隆全量生成（不克隆数据、语义不变）：
    /// * 通用部分缓存载荷超过 [`CSS_CACHE_MAX_BYTES`]（此时不建缓存）；
    /// * 精确扫描与缓存条数对账不一致（理论上不会发生，保底走旧路径）。
    fn cosmetic_css_with_exemption(
        &self,
        state: &InjectorState,
        hostname: &str,
        exemption: Exemption,
    ) -> (String, usize) {
        if !exemption.allows_cosmetic() {
            return (String::new(), 0);
        }
        let include_generic = exemption.allows_generic_cosmetic();
        let include_specific = exemption.allows_specific_cosmetic();
        // generic 引用按需补收：缓存可用时不必逐条收集 2.8 万条通用引用。
        let refs = state
            .cosmetic
            .matched_refs(hostname, include_generic, include_specific, false);
        let specific: Vec<&str> = refs.specific.iter().map(|s| s.as_str()).collect();
        if include_generic {
            let cache = state.cosmetic_generic_css.get_or_init(|| {
                let generic = state.cosmetic.generic_effective_refs();
                let strs: Vec<&str> = generic.iter().map(|s| s.as_str()).collect();
                cache_within_budget(&strs, CSS_CACHE_MAX_BYTES)
            });
            if let Some(cache) = cache {
                // 主机特定例外若没有删掉任何 generic 条目，generic 部分仍可直接复用
                // 预生成缓存，只需追加过滤后的 specific。
                if !refs
                    .host_exceptions
                    .iter()
                    .any(|e| cache.removes_generic(e.as_str()))
                {
                    if refs.host_exceptions_matched {
                        state
                            .cosmetic_cache_specific_exc_hits
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        state.cosmetic_cache_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    let css = cache.append_specific(&specific);
                    return (css, cache.count + specific.len());
                }
                // 2026-12-17 回退降本：主机例外确实删掉了 generic 条目（语料里几乎都只删
                // 1–2 条）。不重新解码 2.8 万条 generic、也不重建整包：先按哈希定位候选并
                // 逐字节精确比对出有效下标（碰撞不会误删），再按缓存布局做字节切片重组。
                // 仅当其实一条都没删（哈希碰撞的保守后果）时才落到下面的旧回退路径。
                let exc_strs: Vec<&str> = refs
                    .host_exceptions
                    .iter()
                    .map(|e| e.as_str())
                    .collect();
                let removed = cache.removed_effective_indices(&exc_strs);
                if !removed.is_empty() {
                    state.cosmetic_cache_splice_hits.fetch_add(1, Ordering::Relaxed);
                    let css = cache.append_filtered(&specific, &removed);
                    return (css, cache.count - removed.len() + specific.len());
                }
            }
            // 主机例外删掉了 generic 条目但缓存不可用/对账不一致，或通用缓存超预算未建
            // → 零克隆重建 generic 部分（旧路径，保底）。
            state
                .cosmetic_cache_host_exc_fallbacks
                .fetch_add(1, Ordering::Relaxed);
            let generic_refs = state
                .cosmetic
                .generic_refs_excluding(&refs.host_exceptions);
            let generic: Vec<&str> = generic_refs.iter().map(|s| s.as_str()).collect();
            return (
                generate_batched_css_refs(&generic, &specific),
                generic.len() + specific.len(),
            );
        }
        state
            .cosmetic_cache_bypass_no_generic
            .fetch_add(1, Ordering::Relaxed);
        // 未请求 generic：`matched_refs` 已把所有例外（generic 例外 + 主机例外）
        // 应用到 specific 上；直接按同一生成器拼 specific 即可。
        (generate_batched_css_refs(&[], &specific), specific.len())
    }

    /// 扩展选择器主规则（原样存储，注入时交给 Go 的 extendedcss bundle）。
    fn add_extended_primary(
        &self,
        host: &str,
        body: &str,
    ) -> Result<AddRuleOutcome, InjectorError> {
        let mut state = self.inner.write();
        state.extended.add_primary_rule(host, body.to_string())?;
        state.extended_rules += 1;
        Ok(AddRuleOutcome::ExtendedCss)
    }

    /// 扩展选择器例外规则。
    fn add_extended_exception(
        &self,
        host: &str,
        body: &str,
    ) -> Result<AddRuleOutcome, InjectorError> {
        self.inner
            .write()
            .extended
            .add_exception_rule(host, body.to_string())?;
        Ok(AddRuleOutcome::ExtendedCss)
    }

    fn add_scriptlet_rule(
        &self,
        rule: &str,
        trusted: bool,
    ) -> Result<AddRuleOutcome, InjectorError> {
        let parsed = match parse_scriptlet_rule(rule) {
            None => return Ok(AddRuleOutcome::Unsupported),
            Some(Ok(p)) => p,
            Some(Err(e)) => return Err(e.into()),
        };
        // Go: addrule.go:60-62 —— 非受信列表不允许 `trusted-` 前缀脚本。
        if !trusted && parsed.args[0].starts_with("trusted-") {
            return Err(InjectorError::new(format!(
                "trusted scriptlet in an untrusted filter list: {}",
                parsed.args[0]
            )));
        }
        let canonical = encode_args(&parsed.args)?;
        // 未知名字（不在 Go bundle 注册表）：仍按 Go 一样存储（Go 不做名字校验），
        // 但注入资产生成时会安全跳过，并在这里按规则计数一次、名字去重后只记一条日志。
        let unknown_name = parsed
            .args
            .first()
            .map(|name| name.trim().to_string())
            .filter(|name| !is_bundle_scriptlet(name));
        let call = ScriptletCall {
            args: parsed.args,
            canonical,
        };
        {
            let mut state = self.inner.write();
            if let Some(name) = unknown_name {
                state.unknown_scriptlet_rules += 1;
                if state.unknown_scriptlet_names.insert(name.clone()) {
                    // 防御: 未知名逐条刷 debug 会淹没日志，只按名字记一次；资产侧已跳过
                    // | 依据: zen-desktop/internal/asset/scriptlet/bundle.js 的 rc.has(e) 精确匹配
                    // | 移除: Go bundle 注册表变化且 BUNDLE_SCRIPTLET_NAMES 已同步之后
                    zen_core::zlog_debug!(
                        "scriptlet {:?} is not in the Go bundle registry; skipped in injection assets",
                        name
                    );
                }
            }
            if parsed.exception {
                state
                    .scriptlets
                    .add_exception_rule(&parsed.hostname_patterns, call)?;
            } else {
                state
                    .scriptlets
                    .add_primary_rule(&parsed.hostname_patterns, call)?;
                state.scriptlet_rules += 1;
            }
        }
        Ok(if parsed.exception {
            AddRuleOutcome::Exception
        } else {
            AddRuleOutcome::Primary
        })
    }

    /// 某主机名需要的全部注入内容（无豁免）。
    pub fn assets_for(&self, hostname: &str) -> AssetBundle {
        self.assets_for_with_exemption(hostname, Exemption::NONE)
    }

    /// 按元素隐藏例外取舍后的注入内容。
    ///
    /// * `$elemhide`（[`Exemption::allows_cosmetic`] = false）：不生成任何 cosmetic CSS；
    /// * `$generichide`：跳过**通用** cosmetic 规则（`hostname_patterns` 为空，不限域名）；
    /// * `$specifichide`：跳过**特定** cosmetic 规则（带域名）；
    /// * `$jsinject`：不生成 scriptlet JS。
    ///
    /// "通用/特定"沿用 [`HostMatcher`] 的既有分类（generic 列表 vs primary 列表），
    /// 不另造判定。零豁免时与 [`Self::assets_for`] 逐字节相同。
    pub fn assets_for_with_exemption(&self, hostname: &str, exemption: Exemption) -> AssetBundle {
        let state = self.inner.read();
        let (css, css_selectors) =
            self.cosmetic_css_with_exemption(&state, hostname, exemption);
        // scriptlet 只受 `$jsinject` 抑制：`$elemhide` / `$generichide` / `$specifichide`
        // 是元素隐藏维度，Go 侧也由 jsinject 单独把关（exemption.go:22-24）。
        let calls = if exemption.allows_jsinject() {
            state.scriptlets.get(hostname)
        } else {
            Vec::new()
        };
        drop(state);

        let (js, skipped_scriptlets) = crate::scriptlets::generate_injection_js(&calls);
        AssetBundle {
            css,
            js,
            css_selectors,
            scriptlets: calls.len().saturating_sub(skipped_scriptlets.len()),
            skipped_scriptlets,
        }
    }

    /// 2026-12-15 用户令：S-B5 T2/C1——该主机名在给定豁免下是否**可能**产生任意注入资产
    /// （只查"有没有"，不生成 CSS/JS 字符串；供 `zen-net` 作文档导航是否整段缓冲的保守上界）。
    ///
    /// 与 [`Self::injection_assets`] 同口径、同 5 类资产与同一豁免规则：
    /// * `$elemhide`（`allows_cosmetic` = false）：cosmetic / extended / css_rules 都不算资产；
    /// * `$generichide` / `$specifichide`：cosmetic 按通用/特定两类取舍（与 `get_filtered` 一致）；
    /// * `$jsinject`（`allows_jsinject` = false）：scriptlet 与 js_rules 都不算资产；
    /// * scriptlet 只算 Go bundle 注册表认识的名字（`split_supported_calls` 会跳过未知名，
    ///   与注入时实际生成 JS 的集合一致）。
    ///
    /// 返回 `false` 时 `inject_into_response_with_exemption` 必不插入任何内容——调用方据此
    /// 跳过整段缓冲；返回 `true` 是保守上界（宁可多缓冲，不可漏注入）。
    ///
    /// 2026-12-17 域名索引：用 [`HostMatcher::any_matched`] 做存在性判断，不克隆
    /// 命中的数据（旧实现 `get_filtered(...)` 后直接丢弃 Vec，每次导航克隆约 1.6 万条
    /// generic selectors）。判定口径不变。
    pub fn has_injection_assets(&self, hostname: &str, exemption: Exemption) -> bool {
        let state = self.inner.read();
        let has_cosmetic = exemption.allows_cosmetic()
            && (state.cosmetic.any_matched(
                hostname,
                exemption.allows_generic_cosmetic(),
                exemption.allows_specific_cosmetic(),
                |_| true,
            ) || state.extended.any_matched(hostname, true, true, |_| true)
                || state.css_rules.any_matched(hostname, true, true, |_| true));
        let has_scriptlets = exemption.allows_jsinject()
            && state.scriptlets.any_matched(hostname, true, true, |call| {
                call.args
                    .first()
                    .is_some_and(|name| is_bundle_scriptlet(name))
            });
        let has_js_rules = exemption.allows_jsinject()
            && state.js_rules.any_matched(hostname, true, true, |_| true);
        has_cosmetic || has_scriptlets || has_js_rules
    }

    /// 按一次页面注入实际需要的 5 类资产（cosmetic/scriptlet 已按豁免过滤）。
    fn injection_assets(&self, hostname: &str, exemption: Exemption) -> InjectionAssets {
        let state = self.inner.read();
        let (cosmetic_css, css_selectors) =
            self.cosmetic_css_with_exemption(&state, hostname, exemption);
        // scriptlet 只把 Go bundle 注册表认识的名字放进调用表；未知名字安全跳过
        // （Go 的 bundle 对未注册名字本来也只是打一条 debug 日志后返回），并回传名字。
        let (scriptlets, skipped_scriptlets) = if exemption.allows_jsinject() {
            split_supported_calls(state.scriptlets.get(hostname))
        } else {
            (Vec::new(), Vec::new())
        };
        // `$elemhide` 同时抑制扩展 CSS 与 css-rule；`$jsinject` 同时抑制 js-rule
        // （见 zen-core `exemption.rs` 的语义表）。
        let (extended, css_rules) = if exemption.allows_cosmetic() {
            (state.extended.get(hostname), state.css_rules.get(hostname))
        } else {
            (Vec::new(), Vec::new())
        };
        let js_rules = if exemption.allows_jsinject() {
            state.js_rules.get(hostname)
        } else {
            Vec::new()
        };
        InjectionAssets {
            cosmetic_css,
            css_selectors,
            scriptlets,
            extended,
            css_rules,
            js_rules,
            skipped_scriptlets,
        }
    }

    /// 只取 CSS（测试/诊断）。
    pub fn css_for(&self, hostname: &str) -> String {
        let state = self.inner.read();
        self.cosmetic_css_with_exemption(&state, hostname, Exemption::NONE)
            .0
    }

    /// 按豁免位生成 cosmetic CSS（诊断/测试：与资产端点 `?ex=` 口径一致）。
    pub fn injection_css_for(&self, hostname: &str, exemption: Exemption) -> String {
        self.injection_assets(hostname, exemption).cosmetic_css
    }

    /// 只取 scriptlet JS（测试/诊断）。
    pub fn js_for(&self, hostname: &str) -> String {
        let calls = self.inner.read().scriptlets.get(hostname);
        crate::scriptlets::generate_injection_js(&calls).0
    }

    /// 本地端点资产：按路径取某主机名对应的资产正文；无规则返回 `None`（端点回 404）。
    ///
    /// 对齐 Go `internal/asset/engine.go:141-168 assetBytes` 与 `asset/handler.go:60-108`：
    /// 空资产 = 404，非空 = 200 + 对应 Content-Type（由端点层设置）。
    pub fn asset_bytes(&self, hostname: &str, path: &str) -> Option<Vec<u8>> {
        self.asset_bytes_with_exemption(hostname, path, Exemption::NONE)
    }

    /// 带豁免位的资产：端点从 `?ex=` 解码后传入，与注入时的过滤口径保持一致。
    pub fn asset_bytes_with_exemption(
        &self,
        hostname: &str,
        path: &str,
        exemption: Exemption,
    ) -> Option<Vec<u8>> {
        let state = self.inner.read();
        match path {
            COSMETIC_CSS_PATH => {
                if !exemption.allows_cosmetic() {
                    return None;
                }
                let (css, _) = self.cosmetic_css_with_exemption(&state, hostname, exemption);
                (!css.is_empty()).then(|| css.into_bytes())
            }
            CSS_RULE_PATH => {
                if !exemption.allows_cosmetic() {
                    return None;
                }
                let rules = state.css_rules.get(hostname);
                (!rules.is_empty()).then(|| rules.concat().into_bytes())
            }
            SCRIPTLETS_PATH => {
                if !exemption.allows_jsinject() {
                    return None;
                }
                let (calls, _skipped) = split_supported_calls(state.scriptlets.get(hostname));
                (!calls.is_empty()).then(|| scriptlet_asset(&calls))
            }
            EXTENDED_CSS_PATH => {
                if !exemption.allows_cosmetic() {
                    return None;
                }
                let rules = state.extended.get(hostname);
                (!rules.is_empty()).then(|| extended_css_asset(&rules))
            }
            JS_RULE_PATH => {
                if !exemption.allows_jsinject() {
                    return None;
                }
                let scripts = state.js_rules.get(hostname);
                (!scripts.is_empty()).then(|| js_rule_asset(&scripts))
            }
            _ => None,
        }
    }

    /// 已存储的 `#?#` 扩展选择器规则条数。
    pub fn extended_rule_count(&self) -> usize {
        self.inner.read().extended_rules
    }

    /// 已存储的 `#$#` CSS 注入规则条数。
    pub fn css_rule_count(&self) -> usize {
        self.inner.read().css_rule_rules
    }

    /// 已存储的 `#%#` JS 注入规则条数。
    pub fn js_rule_count(&self) -> usize {
        self.inner.read().js_rule_rules
    }

    /// 已存储的元素隐藏主规则数（含 generic）。
    pub fn cosmetic_rule_count(&self) -> usize {
        self.inner.read().cosmetic_rules
    }

    /// 诊断/测试：通用 CSS 缓存各路径计数：
    /// `(快速命中, 仅特定例外命中, 删除 generic 的精确切片重组, 删除 generic 的旧回退, 未请求 generic)`。
    /// 供探针、基准与回归断言读取；不改变任何业务语义，生产热路径不调用。
    #[doc(hidden)]
    pub fn cosmetic_css_cache_counts(&self) -> (u64, u64, u64, u64, u64) {
        let state = self.inner.read();
        (
            state.cosmetic_cache_hits.load(Ordering::Relaxed),
            state.cosmetic_cache_specific_exc_hits.load(Ordering::Relaxed),
            state.cosmetic_cache_splice_hits.load(Ordering::Relaxed),
            state.cosmetic_cache_host_exc_fallbacks.load(Ordering::Relaxed),
            state.cosmetic_cache_bypass_no_generic.load(Ordering::Relaxed),
        )
    }

    /// 已存储的 scriptlet 规则数。
    pub fn scriptlet_rule_count(&self) -> usize {
        self.inner.read().scriptlet_rules
    }

    /// 名字不在 Go scriptlet bundle 注册表里的规则条数（按规则计，含例外）。
    pub fn unknown_scriptlet_rule_count(&self) -> usize {
        self.inner.read().unknown_scriptlet_rules
    }

    /// 未知 scriptlet 名字（去重、按名字排序；生产注入时会安全跳过这些调用）。
    pub fn unknown_scriptlet_names(&self) -> Vec<String> {
        self.inner
            .read()
            .unknown_scriptlet_names
            .iter()
            .cloned()
            .collect()
    }

    /// 把元素隐藏 CSS/JS 注入到 HTML 响应（无豁免）。
    pub fn inject_into_response(
        &self,
        hostname: &str,
        res: &mut ResInfo,
    ) -> Result<InjectionReport, InjectorError> {
        self.inject_into_response_with_exemption(hostname, res, Exemption::NONE)
    }

    /// 带元素隐藏例外的注入：`@@...$elemhide` 等命中后按类跳过对应内容。
    ///
    /// 豁免只决定"生成哪些资产"，body 解码/重编码/锚点插入逻辑完全共用；零豁免
    /// （[`Exemption::NONE`]）与 [`Self::inject_into_response`] 逐字节一致。
    ///
    /// 压缩体（`Content-Encoding: gzip/deflate/br/zstd`，含多层）先按原编码链解压，
    /// 改写后按**同一条编码链**重编码，并保留原 `Content-Encoding` 头。
    /// 解不开（数据损坏/编码不支持/字符集不可表示）时返回 `Ok(report)` 且 `inserted=false`，
    /// 响应体保持原始字节原样透传：注入失败是**可恢复**的，不能让它把整条响应搞坏
    /// （Go: `internal/filter/filter.go:378-384` 只记日志继续；解码错误在
    /// `internal/httprewrite/rawbody.go:56-64` 也是向上返回后跳过改写）。
    pub fn inject_into_response_with_exemption(
        &self,
        hostname: &str,
        res: &mut ResInfo,
        exemption: Exemption,
    ) -> Result<InjectionReport, InjectorError> {
        if res.body.is_empty() {
            return Ok(InjectionReport {
                skipped_reason: Some("empty response body".to_string()),
                ..InjectionReport::default()
            });
        }

        // 先取规则：没有规则就不必付解压/重编码的 CPU 成本。
        let assets = self.injection_assets(hostname, exemption);
        if assets.is_empty() {
            // 豁免命中导致资产为空时给独立文案，避免和"该站真的没有规则"混为一谈；
            // 零豁免路径的文案保持原样（字节级兼容）。
            let reason = if exemption.is_empty() {
                "no injection rules for this host".to_string()
            } else {
                "cosmetic injection disabled by exception rule".to_string()
            };
            return Ok(InjectionReport {
                skipped_reason: Some(reason),
                ..InjectionReport::default()
            });
        }

        // 解压 + 字符集/UTF-8 校验。失败即放弃改写并原样透传（此时 res 尚未被修改）。
        let decoded = match decode_body(res) {
            Ok(decoded) => decoded,
            Err(e) => {
                let reason = e.to_string();
                // 防御: 压缩体解不开/编码不支持时不能让整页注入失败，只能原样透传原始字节
                // | 依据: Go internal/httprewrite/rawbody.go:56-64 解码/读取出错向上返回后跳过改写
                // | 移除: 客户端侧不再需要 HTML 注入（或上游全部改发 identity）之后
                zen_core::zlog_debug!("skip HTML injection for {hostname}: {reason}");
                return Ok(InjectionReport {
                    skipped_reason: Some(reason),
                    ..InjectionReport::default()
                });
            }
        };

        // 每个实际注入的资源分配独立 nonce，并改写响应头/meta 里的 CSP
        // （Go `internal/asset/engine.go:109-135` 的顺序：scriptlets → jsrule →
        // extendedcss → cosmetic.css → cssrule.css）。
        let mut payload = String::new();
        let mut ops: Vec<CspPatch> = Vec::new();
        // 样式资产带内容指纹：内容不变则网址不变（可长期缓存），内容一改网址就变。
        let css_version = if assets.cosmetic_css.is_empty() {
            None
        } else {
            Some(version_of(assets.cosmetic_css.as_bytes()))
        };
        if !assets.scriptlets.is_empty() {
            push_asset_tag(
                &mut payload,
                &mut ops,
                SCRIPTLETS_PATH,
                CspKind::Script,
                exemption,
                hostname,
                None,
            );
        }
        if !assets.js_rules.is_empty() {
            push_asset_tag(
                &mut payload,
                &mut ops,
                JS_RULE_PATH,
                CspKind::Script,
                exemption,
                hostname,
                None,
            );
        }
        if !assets.extended.is_empty() {
            push_asset_tag(
                &mut payload,
                &mut ops,
                EXTENDED_CSS_PATH,
                CspKind::Script,
                exemption,
                hostname,
                None,
            );
        }
        if !assets.cosmetic_css.is_empty() {
            // 统一外链：`?h=` 自带站点身份，不依赖来源头，也没有体积阈值这种会漂移的判断。
            push_asset_tag(
                &mut payload,
                &mut ops,
                COSMETIC_CSS_PATH,
                CspKind::Style,
                exemption,
                hostname,
                css_version,
            );
        }
        if !assets.css_rules.is_empty() {
            push_asset_tag(
                &mut payload,
                &mut ops,
                CSS_RULE_PATH,
                CspKind::Style,
                exemption,
                hostname,
                None,
            );
        }

        // meta 里的 CSP 同样会拦注入标签；改不动就保持原 HTML（fail-open，见 `csp.rs`）。
        // 2026-12-13（用户令：文档请求内存增量必须 < 4MB/3 次）：未命中 CSP 时**借用**原文本，
        // 不再 clone 整页。旧实现 `decoded.text.clone()` 让 1.5MB 文档多存活一整份（峰值 +1.5MB），
        // 而两支分支交给 `append_head_contents` 的字节完全相同（None ⇔ 原文）。
        let patched_html = patch_meta_html(&decoded.text, &ops);
        let html_for_inject: &[u8] = match patched_html.as_ref() {
            Some(html) => html.as_bytes(),
            None => decoded.text.as_bytes(),
        };
        let rewritten = append_head_contents(html_for_inject, payload.as_bytes());
        // 按与响应原编码相同的链重编码。编码失败同样放弃改写、原样透传，
        // 绝不把编码不匹配的字节发给客户端。
        // `encode` 消费入参：identity 时直接返回入参，压缩时以入参为新缓冲起点（原先再 `to_vec`
        // 一次，整页又多一份）。
        let encoded_body = match decoded.encode(rewritten.bytes) {
            Ok(body) => body,
            Err(e) => {
                let reason = e.to_string();
                // 防御: 重编码失败必须放弃改写并透传原文，不能发半截/错编码内容
                // | 依据: Go internal/httprewrite/rawbody.go:61-64 读取 body 失败即返回、不替换响应
                // | 移除: 能证明 encode 只剩 OOM 一种失败（此时进程本身已不可保）之后
                zen_core::zlog_debug!("skip HTML injection for {hostname}: {reason}");
                return Ok(InjectionReport {
                    skipped_reason: Some(reason),
                    ..InjectionReport::default()
                });
            }
        };

        let original_encoding = res.header("Content-Encoding").map(ToOwned::to_owned);
        res.body = encoded_body;
        res.set_header("Content-Length", &res.body.len().to_string());
        // 重编码保持原编码链，Content-Encoding 头原样回写（防未来上游误删）。
        if let Some(encoding) = original_encoding {
            res.set_header("Content-Encoding", &encoding);
        }
        // 字符集口径（Go zen-plus `internal/httprewrite/rawbody.go:285-314` `bodyCharsetCodec`）：
        // * 旧式编码（GBK/Shift_JIS/windows-125x 等）：正文已按原字符集重编码（`encode`），
        //   原 `Content-Type`（含 charset）**原样保留**；
        // * UTF-8 / UTF-16 转 UTF-8 / 嗅探转 UTF-8：改写后正文是 UTF-8，头规范为
        //   `text/html; charset=utf-8`（保持既有行为）。
        if !decoded.charset.preserves_legacy() {
            res.set_header("Content-Type", "text/html; charset=utf-8");
        }
        // 只在响应确实注入成功后才放宽 CSP：注入失败时绝不留下"策略变宽但没内容"的状态。
        patch_headers(res, &ops);
        // 2026-12-15 用户令：S-B6 F-B6.5b——注入改写正文后同步更新 ETag/Cache-Control
        // （强校验器必须与改写后正文一致；未命中/失败路径不经过这里，头值保持原样）。
        crate::httprewrite::refresh_rewritten_validators(res);

        Ok(InjectionReport {
            inserted: true,
            anchor: Some(rewritten.anchor),
            css_selectors: assets.css_selectors,
            scriptlets: assets.scriptlets.len(),
            skipped_scriptlets: assets.skipped_scriptlets.clone(),
            skipped_reason: None,
        })
    }
}

/// 一次页面注入实际需要的 5 类资产。
struct InjectionAssets {
    cosmetic_css: String,
    css_selectors: usize,
    scriptlets: Vec<ScriptletCall>,
    extended: Vec<String>,
    css_rules: Vec<String>,
    js_rules: Vec<String>,
    /// 资产里被安全跳过的 scriptlet 名（名字不在 Go bundle 注册表里）。
    skipped_scriptlets: Vec<String>,
}

impl InjectionAssets {
    fn is_empty(&self) -> bool {
        self.cosmetic_css.is_empty()
            && self.scriptlets.is_empty()
            && self.extended.is_empty()
            && self.css_rules.is_empty()
            && self.js_rules.is_empty()
    }
}

/// 追加一个外部资产标签，并记录对应的 CSP 放行操作。
///
/// 标签格式逐字对齐 Go `internal/asset/engine.go:170-176`。
fn push_asset_tag(
    payload: &mut String,
    ops: &mut Vec<CspPatch>,
    path: &str,
    kind: CspKind,
    exemption: Exemption,
    host: &str,
    version: Option<u64>,
) {
    let nonce = new_nonce();
    let url = asset_url_with_version(path, exemption, host, version);
    match kind {
        CspKind::Script => {
            payload.push_str(&format!(
                r#"<script nonce="{nonce}" src="{url}"></script>"#
            ));
        }
        CspKind::Style => {
            payload.push_str(&format!(
                r#"<link rel="stylesheet" nonce="{nonce}" href="{url}">"#
            ));
        }
    }
    ops.push(CspPatch {
        nonce,
        kind,
        resource_url: url,
    });
}

/// 资产内容指纹（64 位）。只在注入路径上对样式正文算一次，240 KB 量级约 0.1–0.2 毫秒。
fn version_of(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// scriptlet 资产：完整 bundle + 调用表（Go `scriptlet/injector.go:50-72`）。
fn scriptlet_asset(calls: &[ScriptletCall]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SCRIPTLET_BUNDLE.len() + calls.len() * 64);
    out.extend_from_slice(SCRIPTLET_BUNDLE);
    out.extend_from_slice(b"(()=>{");
    for call in calls {
        // `canonical` 是 JSON 数组（`["name","arg"]`）；去掉外层方括号即为 Go 的
        // `argList` 渲染形式，配合 bundle 的 `scriptlet(...)` 全局函数执行。
        let inner = call.canonical.trim_start_matches('[');
        let inner = inner.strip_suffix(']').unwrap_or(inner);
        out.extend_from_slice(
            format!("try{{scriptlet({inner})}}catch(ex){{console.error(ex);}}").as_bytes(),
        );
    }
    out.extend_from_slice(b"})();");
    out
}

/// 把 scriptlet 调用分成"Go bundle 支持 / 不支持"两组。
///
/// 不支持的名字**不进调用表**：Go 的 `bundle.js` 对未注册名字只打一条 debug 日志后返回
/// （末尾 `rc.has(e)` 分支），不执行任何代码；这里提前筛掉，既能避免无意义地加载/执行
/// 68 KB bundle 资产，也能把跳过的名字回填进注入报告。
fn split_supported_calls(calls: Vec<ScriptletCall>) -> (Vec<ScriptletCall>, Vec<String>) {
    let mut supported = Vec::with_capacity(calls.len());
    let mut skipped = Vec::new();
    for call in calls {
        match call.args.first() {
            Some(name) if is_bundle_scriptlet(name) => supported.push(call),
            Some(name) => skipped.push(name.clone()),
            // 解析层保证至少有一个参数（空参数表在 `parse_scriptlet_rule` 就报错）。
            None => {}
        }
    }
    (supported, skipped)
}

/// 扩展 CSS 资产：外层 IIFE 包 bundle + `extendedCSS("<规则串>")`（Go `extendedcss/injector.go:80-96`）。
///
/// 官方现行 bundle 不再挂 `window.extendedCSS` 全局；调用必须与 bundle 同处一个 IIFE
/// （`(()=>{ bundle\nextendedCSS("…")})();`，与 Go injector.go:88-95 逐字节一致）。
fn extended_css_asset(rules: &[String]) -> Vec<u8> {
    let joined = rules.join("\n");
    let encoded = serde_json::to_string(&joined).unwrap_or_else(|_| "\"\"".to_string());
    let mut out = Vec::with_capacity(EXTENDED_CSS_BUNDLE.len() + encoded.len() + 64);
    out.extend_from_slice(b"(()=>{");
    out.extend_from_slice(EXTENDED_CSS_BUNDLE);
    out.extend_from_slice(b"\nextendedCSS(");
    out.extend_from_slice(encoded.as_bytes());
    out.extend_from_slice(b")})();");
    out
}

/// JS 注入资产：`(function(){ ...; })();`，空脚本跳过、缺分号补齐
/// （Go `jsrule/injector.go:63-77`）。
fn js_rule_asset(scripts: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"(function(){");
    for script in scripts {
        out.extend_from_slice(script.as_bytes());
        if !script.ends_with(';') {
            out.push(b';');
        }
    }
    out.extend_from_slice(b"})();");
    out
}

/// 按 Go `cosmetic/injector.go:69-83` 生成合并 CSS：每 100 条选择器一个规则块。
///
/// `:style(...)` 规则以 [`STYLE_ENTRY_PREFIX`] 编码存放在同一个选择器表里（这样
/// 宿主域名匹配与 `#@#` 例外排除继续沿用同一套逻辑），这里解码成独立的 `sel{decls}`。
/// 每 100 条普通选择器一组的流式写入器（直接写进 `out`，不产生 `join` 临时串）。
struct PlainBatchWriter<'a> {
    out: &'a mut String,
    in_batch: usize,
}

impl<'a> PlainBatchWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self::with_in_batch(out, 0)
    }

    fn with_in_batch(out: &'a mut String, in_batch: usize) -> Self {
        Self { out, in_batch }
    }

    #[inline]
    fn push(&mut self, entry: &str) {
        if self.in_batch > 0 {
            self.out.push(',');
        }
        self.out.push_str(entry);
        self.in_batch += 1;
        if self.in_batch == 100 {
            self.out.push_str("{display:none!important;}");
            self.in_batch = 0;
        }
    }

    fn finish(self) {
        if self.in_batch > 0 {
            self.out.push_str("{display:none!important;}");
        }
    }
}

fn generate_batched_css<S: AsRef<str>>(selectors: &[S]) -> String {
    let mut out = String::with_capacity(selectors.len().saturating_mul(20) + 32);
    // 第一遍只写 `:style` 条目（旧实现也是所有 style 块先写、普通选择器后写）。
    for entry in selectors {
        if let Some((base, decls)) = decode_style_entry(entry.as_ref()) {
            out.push_str(base);
            out.push('{');
            out.push_str(decls);
            out.push('}');
        }
    }
    let mut writer = PlainBatchWriter::new(&mut out);
    for entry in selectors {
        let entry = entry.as_ref();
        if decode_style_entry(entry).is_none() {
            writer.push(entry);
        }
    }
    writer.finish();
    out
}

/// 把「generic 引用 + 主机特定引用」两段按旧顺序流式拼成一份 CSS（等价于把两段
/// `Vec<String>` 串接后调用 [`generate_batched_css`]，但不分配中间 `Vec`/`join` 串）。
fn generate_batched_css_refs(generic: &[&str], specific: &[&str]) -> String {
    let mut out =
        String::with_capacity((generic.len() + specific.len()).saturating_mul(20) + 32);
    for entry in generic.iter().chain(specific.iter()) {
        if let Some((base, decls)) = decode_style_entry(entry) {
            out.push_str(base);
            out.push('{');
            out.push_str(decls);
            out.push('}');
        }
    }
    let mut writer = PlainBatchWriter::new(&mut out);
    for entry in generic.iter().chain(specific.iter()) {
        if decode_style_entry(entry).is_none() {
            writer.push(entry);
        }
    }
    writer.finish();
    out
}

/// `:style(...)` 条目在存储时的分隔前缀（U+0001 不可能出现在合法的 CSS 选择器里）。
const STYLE_ENTRY_PREFIX: char = '\u{1}';

/// 把 `sel:style(decls)` 拆成 `(sel, decls)`。
///
/// 只认"最外层包裹整个尾巴"的 `:style(`：`sel:style(a:b)` ✔，
/// `sel:not(:style(x))` ✘（选择器里出现 `:style` 但没有以它结尾）。
fn split_style_selector(selector: &str) -> Option<(&str, &str)> {
    const MARKER: &str = ":style(";
    if !selector.ends_with(')') {
        return None;
    }
    let idx = selector.rfind(MARKER)?;
    let base = &selector[..idx];
    let decls = &selector[idx + MARKER.len()..selector.len() - 1];
    if base.is_empty() || decls.trim().is_empty() {
        return None;
    }
    // 括号必须正好在末尾闭合：`sel:style(a(b):c)` 里的 `)` 也可能是内层的。
    if !base_paren_balanced(&selector[idx + MARKER.len() - 1..]) {
        return None;
    }
    Some((base, decls))
}

fn base_paren_balanced(s: &str) -> bool {
    // 判据：开括号后深度回到 0 的位置**必须正好是字符串末尾**，否则 `:style(...)` 后面
    // 还挂着别的东西（例如 `:style(x) > div`），按声明块处理会生成非法 CSS。
    let chars: Vec<char> = s.chars().collect();
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &c) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
                if depth == 0 {
                    return i + 1 == chars.len();
                }
            }
            _ => {}
        }
    }
    depth == 0
}

/// 把 AdGuard 风格 `sel {a:b; c:d}` 归一成 `sel:style(a:b; c:d)`。
///
/// 真实语料里两种写法都存在（例如 `cyberchef.org###workspace-wrapper > [id][style*="height"]
/// {height: 100% !important}`）。只认"整条尾巴是一个花括号声明块"的形态：
/// 选择器部分本身不允许再出现花括号，声明块必须非空。
fn normalize_brace_style_rule(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if !trimmed.ends_with('}') {
        return None;
    }
    let idx = trimmed.rfind('{')?;
    let selector = trimmed[..idx].trim_end();
    let decls = trimmed[idx + 1..trimmed.len() - 1].trim();
    if selector.is_empty() || decls.is_empty() {
        return None;
    }
    if selector.contains('{') || selector.contains('}') {
        return None;
    }
    Some(format!("{selector}:style({decls})"))
}

fn decode_style_entry(entry: &str) -> Option<(&str, &str)> {
    let rest = entry.strip_prefix(STYLE_ENTRY_PREFIX)?;
    let (base, decls) = rest.split_once(STYLE_ENTRY_PREFIX)?;
    if base.is_empty() || decls.is_empty() {
        return None;
    }
    Some((base, decls))
}

#[cfg(test)]
mod style_selector_tests {
    use super::*;

    #[test]
    fn adguard_brace_style_rule_is_normalized() {
        // 真实语料：`cyberchef.org###workspace-wrapper > [id][style*="height"] {height: 100% !important}`
        let body = r#"#workspace-wrapper > [id][style*="height"] {height: 100% !important}"#;
        let normalized = normalize_brace_style_rule(body).expect("should normalize");
        assert_eq!(
            normalized,
            r#"#workspace-wrapper > [id][style*="height"]:style(height: 100% !important)"#
        );
        let sanitized = sanitize_css_selector(&normalized).expect("sanitized");
        let (base, decls) = split_style_selector(&sanitized).expect("split");
        assert!(base.starts_with("#workspace-wrapper"));
        assert_eq!(decls, "height: 100% !important");
        // 不含花括号的普通选择器不应被当成声明块
        assert!(normalize_brace_style_rule(".ad").is_none());
        assert!(normalize_brace_style_rule(".ad {  }").is_none());
    }

    #[test]
    fn style_declaration_with_semicolon_is_allowed() {
        // EasyList 真实写法：`anikore.jp##html[class^="loading"]:style(visibility:visible !important;)`
        let ok = sanitize_css_selector("html[class^=\"loading\"]:style(visibility: visible !important;)");
        assert!(ok.is_ok(), "`;` 出现在 :style() 里应当允许: {ok:?}");
        let selector = ok.expect("sanitized");
        let (base, decls) = split_style_selector(&selector).expect("should split style rule");
        assert_eq!(base, "html[class^=\"loading\"]");
        assert_eq!(decls, "visibility: visible !important;");
    }

    #[test]
    fn style_multi_declaration_renders_as_own_block() {
        let selector = sanitize_css_selector(".ad:style(opacity: 0; height: 0px)").expect("sanitized");
        let (base, decls) = split_style_selector(&selector).expect("split");
        let entry = format!("{STYLE_ENTRY_PREFIX}{base}{STYLE_ENTRY_PREFIX}{decls}");
        let css = generate_batched_css(&[entry, ".other".to_string()]);
        assert!(css.contains(".ad{opacity: 0; height: 0px}"), "css={css}");
        assert!(css.contains(".other{display:none!important;}"), "css={css}");
        // 普通选择器不能被塞进 style 块里
        assert!(!css.contains(".other{opacity"), "css={css}");
    }

    #[test]
    fn semicolon_outside_parentheses_is_still_rejected() {
        assert!(sanitize_css_selector("div;body{color:red}").is_err());
        assert!(sanitize_css_selector("div}").is_err());
        assert!(sanitize_css_selector("div@import").is_err());
    }

    #[test]
    fn escaped_style_tag_close_is_rejected_after_decoding() {
        // `</st\79le>` 解码后是 `</style>`，必须拒绝（否则能闭合 <style> 注入 HTML）。
        let escaped = format!("div</st{}le>", "\\79");
        assert!(sanitize_css_selector(&escaped).is_err(), "input={escaped}");
        assert!(sanitize_css_selector("div</STYLE>").is_err());
    }

    #[test]
    fn style_marker_not_at_tail_is_not_treated_as_style_rule() {
        // `:style(` 出现在中间时不按声明块处理，仍按普通选择器存储（这里断言不会被误拆）
        assert!(split_style_selector(".a:style(x) > div").is_none());
        assert!(split_style_selector(".a:style()").is_none());
        assert!(split_style_selector(":style(a:b)").is_none());
        assert!(split_style_selector(".a:has(.b)").is_none());
    }
}

/// [`CosmeticInjector::classify_rule`] 的纯分类结果：只借用规则文本，不持有任何状态。
///
/// 拆出它的唯一目的是让"分类"（可并行、无锁）与"入库"（串行、取写锁）分开，
/// 语义上的真源仍是 [`CosmeticInjector::apply_classified`]——`add_rule` 就是
/// `apply_classified(classify_rule(..))`，两条路径不会漂移。
#[derive(Debug, Clone, Copy)]
pub enum ClassifiedRule<'a> {
    /// 不是本模块语法（调用方应转给网络规则引擎）。
    Unsupported,
    /// scriptlet 类：整条原文交给 `add_scriptlet_rule`（解析留到入库阶段）。
    Scriptlet(&'a str),
    /// 元素隐藏类（普通 / 扩展 / CSS·JS 注入）。
    Cosmetic(CosmeticRule<'a>),
}

/// 一条元素隐藏类规则的纯分类产物（`host`/`body` 借用自规则原文）。
#[derive(Debug, Clone, Copy)]
pub struct CosmeticRule<'a> {
    /// 标记类别（决定走 `cosmetic` / `extended` / `css_rules` / `js_rules` 哪张表）。
    pub kind: CosmeticKind,
    /// 是否按扩展 CSS 处理（`##div:has-text(x)` 这类）。
    pub extended: bool,
    /// 域名模式部分（`##` 之类标记左侧）。
    pub host: &'a str,
    /// 选择器/正文部分（标记右侧）。
    pub body: &'a str,
}

/// 一条元素隐藏类规则的标记类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CosmeticKind {
    Primary,
    Exception,
    ExtendedPrimary,
    ExtendedException,
    /// `#$?#` 扩展 CSS 注入（AdGuard）：规则体带扩展选择器/声明，无条件走 extendedcss。
    ExtendedInjectionPrimary,
    /// `#@$?#`：`#$?#` 的例外。
    ExtendedInjectionException,
    CssInjectionPrimary,
    CssInjectionException,
    JsPrimary,
    JsException,
}

/// 在规则里找**最先出现**的标记并切分，返回 (类别, 标记, 域名模式, 选择器/正文)。
///
/// 为什么不是“先试主规则正则、失败再试例外正则”（Go 的做法）：`host#@##ad` 里第一个
/// `##` 属于 `#@#` 标记，Go 的主规则正则会把域名切成 `host#@`、选择器切成 `ad`
/// （`asset/cosmetic/injector.go:36-45`）。按位置取最先出现的标记不会再犯。
pub fn split_cosmetic_rule(
    rule: &str,
) -> Option<(CosmeticKind, &'static str, &str, &str)> {
    // 顺序无关紧要：取索引最小的那个；同索引取更长的标记（`#@?#` vs `#?#` 不会同索引）。
    const MARKERS: &[(&str, CosmeticKind)] = &[
        // AdGuard 的「扩展 CSS 注入」标记（`#$?#` / `#@$?#`）：语法上是 `#$#` 的 `?` 变体，
        // 语义是"带扩展选择器（`:has()` / `:upward()` / `{ remove: true; }`）的 CSS 注入"。
        // 必须排在 `#$#` / `#?#` **之前**（同起点时取更长标记），否则会被切错。
        // 依据: 2026-12-09 实测 AdGuard Base filter 2068 条解析失败里 2048 条是这一类
        // （样本 `codec.kyiv.ua#$?#style[id="mdpDeblocker-css"] { remove: true; }`），
        // 之前落到网络规则解析器上变成 `unknown modifier "?#style[...]"`。
        ("#@$?#", CosmeticKind::ExtendedInjectionException),
        ("#$?#", CosmeticKind::ExtendedInjectionPrimary),
        ("#@?#", CosmeticKind::ExtendedException),
        ("#?#", CosmeticKind::ExtendedPrimary),
        ("#@$#", CosmeticKind::CssInjectionException),
        ("#$#", CosmeticKind::CssInjectionPrimary),
        ("#@%#", CosmeticKind::JsException),
        ("#%#", CosmeticKind::JsPrimary),
        ("#@#", CosmeticKind::Exception),
        ("##", CosmeticKind::Primary),
    ];

    // (start, marker_len, marker, kind)
    let mut best: Option<(usize, usize, &'static str, CosmeticKind)> = None;
    for (marker, kind) in MARKERS {
        if let Some(pos) = rule.find(marker) {
            let candidate = (pos, marker.len(), *marker, *kind);
            best = match best {
                Some(current) if current.0 < candidate.0 => Some(current),
                Some(current) if current.0 == candidate.0 && current.1 >= candidate.1 => {
                    Some(current)
                }
                _ => Some(candidate),
            };
        }
    }

    let (start, marker_len, marker, kind) = best?;
    let host = &rule[..start];
    let body = &rule[start + marker_len..];
    if body.is_empty() {
        return None;
    }
    Some((kind, marker, host, body))
}

/// 规则体是否命中 Go 认定的扩展伪类（[`EXTENDED_PSEUDO_CLASS_REGEX`]）。
pub fn has_extended_pseudo_class(body: &str) -> bool {
    EXTENDED_PSEUDO_CLASS_REGEX.is_match(body)
}

// ---------------------------------------------------------------------------
// CSS 选择器清洗（Go: asset/cosmetic/sanitizer.go）
// ---------------------------------------------------------------------------

static UNICODE_ESCAPE_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\\[0-9A-Fa-f]{1,6}").expect("valid unicode escape regex"));

/// 校验并清洗一个元素隐藏选择器。
///
/// 直接决定 `display:none` 规则能否安全内联进 `<style>`，所以比 Go 更严一点：
/// `</style>` 判定大小写不敏感（HTML 标签名大小写不敏感，`</STYLE>` 同样能闭合标签）。
pub fn sanitize_css_selector(input: &str) -> Result<String, String> {
    reject_style_close(input)?;

    let selector = decode_unicode_escapes(input);
    // 解码后才判 `</style>`：`</st\79le>` 这类十六进制转义在解码前看不出来，
    // 但浏览器解码后同样能闭合 `<style>` 标签（XSS 面）。
    reject_style_close(&selector)?;
    if !has_balanced_quotes_and_brackets(&selector) {
        return Err("selector has unbalanced quotes or brackets".to_string());
    }
    validate_selector(&selector).map_err(|e| format!("sanitize selector: {e}"))?;
    Ok(selector)
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

/// 拒绝任何能闭合 `<style>` 的片段。
///
/// 只判 `</style>` 是不够的（C-01，bh-core 审计）：HTML 解析器允许 `</style >`、
/// `</style\n>`、`</style/>`、`</style\t>` —— 结束标签名后允许空白/斜杠再到 `>`。
/// 合法 CSS 选择器里不可能出现 `</style`，所以这里直接按前缀拒绝（多拒无害，
/// 少拒就是可注入脚本的 XSS 面）。
fn reject_style_close(input: &str) -> Result<(), String> {
    if contains_ascii_case_insensitive(input, "</style") {
        return Err("selector contains a '</style' sequence which is not allowed".to_string());
    }
    Ok(())
}

/// 把 CSS 的 `\XXXX` 十六进制转义解码成字符（Go: `sanitizer.go:32-41`）。
fn decode_unicode_escapes(s: &str) -> String {
    UNICODE_ESCAPE_REGEX
        .replace_all(s, |caps: &regex::Captures<'_>| {
            let hex = caps[0].trim_start_matches('\\');
            match u32::from_str_radix(hex, 16) {
                Ok(code) => char::from_u32(code).map(|c| c.to_string()).unwrap_or_else(|| caps[0].to_string()),
                Err(_) => caps[0].to_string(),
            }
        })
        .into_owned()
}

/// 引号/括号平衡（Go: `sanitizer.go:44-103`）。
fn has_balanced_quotes_and_brackets(s: &str) -> bool {
    let mut stack: Vec<char> = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for c in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            '(' | '[' | '{' => stack.push(c),
            ')' | ']' | '}' => {
                let Some(last) = stack.pop() else {
                    return false;
                };
                let ok = matches!(
                    (last, c),
                    ('(', ')') | ('[', ']') | ('{', '}')
                );
                if !ok {
                    return false;
                }
            }
            _ => {}
        }
    }

    !in_single && !in_double && !escaped && stack.is_empty()
}

/// 危险序列检查（Go: `sanitizer.go:106-165`）。
fn validate_selector(s: &str) -> Result<(), String> {
    let chars: Vec<char> = s.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    // 括号深度：`:style(...)` 的声明列表里 `;` 是分隔符，不是 CSS 注入。
    // 只有**括号外的** `;` 会跳出当前声明块，才是危险字符。
    let mut depth = 0i32;

    for (i, &c) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                continue;
            }
            '"' => {
                in_double = true;
                continue;
            }
            _ => {}
        }
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('*') {
            return Err("found '/*' outside of quotes".to_string());
        }
        if c == '*' && next == Some('/') {
            return Err("found '*/' outside of quotes".to_string());
        }
        if c == '(' {
            depth += 1;
            continue;
        }
        if c == ')' {
            depth -= 1;
            if depth < 0 {
                return Err("unbalanced parenthesis".to_string());
            }
            continue;
        }
        if matches!(c, '{' | '}' | '@') || (c == ';' && depth == 0) {
            return Err(format!("found dangerous character '{c}' outside of quotes"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod cosmetic_css_cache_tests {
    use super::*;

    /// 读取缓存计数（与生产同一组内部计数器；仅测试用）。
    fn cache_stats(inj: &CosmeticInjector) -> (u64, u64, u64, u64) {
        let state = inj.inner.read();
        (
            state.cosmetic_cache_hits.load(Ordering::Relaxed),
            state
                .cosmetic_cache_specific_exc_hits
                .load(Ordering::Relaxed),
            state
                .cosmetic_cache_host_exc_fallbacks
                .load(Ordering::Relaxed),
            state
                .cosmetic_cache_bypass_no_generic
                .load(Ordering::Relaxed),
        )
    }

    /// 旧路径参考实现：`get_filtered` 克隆 + `generate_batched_css`（不做任何缓存）。
    fn legacy_css(inj: &CosmeticInjector, hostname: &str, exemption: Exemption) -> (String, usize) {
        if !exemption.allows_cosmetic() {
            return (String::new(), 0);
        }
        let state = inj.inner.read();
        let selectors = state.cosmetic.get_filtered(
            hostname,
            exemption.allows_generic_cosmetic(),
            exemption.allows_specific_cosmetic(),
        );
        (generate_batched_css(&selectors), selectors.len())
    }

    fn style_entry(base: &str, decls: &str) -> String {
        format!("{STYLE_ENTRY_PREFIX}{base}{STYLE_ENTRY_PREFIX}{decls}")
    }

    fn exemptions() -> Vec<Exemption> {
        vec![
            Exemption::NONE,
            Exemption {
                generichide: true,
                ..Exemption::NONE
            },
            Exemption {
                specifichide: true,
                ..Exemption::NONE
            },
            Exemption {
                elemhide: true,
                ..Exemption::NONE
            },
            Exemption {
                jsinject: true,
                ..Exemption::NONE
            },
            Exemption {
                elemhide: true,
                generichide: true,
                jsinject: true,
                ..Exemption::NONE
            },
        ]
    }

    fn hosts() -> Vec<&'static str> {
        vec![
            "example.com",
            "sub.example.com",
            "a.b.example.com",
            "other.org",
            "example.org",
            "x.example.org",
            "example.net",
            "foo.example.co.uk",
            "notexample.com",
            "example.com.",
            "EXAMPLE.COM",
        ]
    }

    /// 纯函数边界：generic/specific 的各种条数、`:style` 穿插、余数合批，
    /// 缓存拼接结果必须与旧 `generate_batched_css(concat)` 逐字节一致。
    #[test]
    fn cache_append_matches_generate_batched_css_on_boundaries() {
        for &generic_plain in &[0usize, 1, 49, 50, 99, 100, 101, 199, 200, 250] {
            for &generic_styles in &[0usize, 1, 2] {
                for &specific_plain in &[0usize, 1, 49, 50, 99, 100, 101, 150] {
                    for &specific_styles in &[0usize, 1, 2] {
                        let mut generic_refs: Vec<String> = Vec::new();
                        // generic 里把 :style 混在普通选择器之间
                        for i in 0..generic_plain {
                            generic_refs.push(format!(".g{i}"));
                            if i < generic_styles {
                                generic_refs.push(style_entry(&format!(".gs{i}"), "color: red"));
                            }
                        }
                        for i in generic_refs.len()..generic_styles {
                            generic_refs.push(style_entry(&format!(".gs{i}"), "color: red"));
                        }
                        let mut specific_refs: Vec<String> = Vec::new();
                        for i in 0..specific_plain {
                            specific_refs.push(format!(".s{i}"));
                            if i < specific_styles {
                                specific_refs.push(style_entry(&format!(".ss{i}"), "opacity: 0"));
                            }
                        }
                        for i in specific_refs.len()..specific_styles {
                            specific_refs.push(style_entry(&format!(".ss{i}"), "opacity: 0"));
                        }

                        let generic_strs: Vec<&str> = generic_refs.iter().map(|s| s.as_str()).collect();
                        let specific_strs: Vec<&str> =
                            specific_refs.iter().map(|s| s.as_str()).collect();
                        let cache = GenericCosmeticCssCache::build(&generic_strs);
                        assert_eq!(cache.count, generic_refs.len());
                        let got = cache.append_specific(&specific_strs);

                        let mut all: Vec<String> = generic_refs.clone();
                        all.extend(specific_refs.iter().cloned());
                        let want = generate_batched_css(&all);
                        assert_eq!(
                            got, want,
                            "mismatch generic_plain={generic_plain} generic_styles={generic_styles} specific_plain={specific_plain} specific_styles={specific_styles}"
                        );
                    }
                }
            }
        }
    }

    fn fixture_injector() -> CosmeticInjector {
        let inj = CosmeticInjector::new();
        for i in 0..250 {
            inj.add_rule(&format!("##.g{i}"), true).unwrap();
        }
        inj.add_rule("##.gs0:style(color: red)", true).unwrap();
        inj.add_rule("##.gs1:style(opacity: 0.5)", true).unwrap();
        for i in 0..130 {
            inj.add_rule(&format!("example.com##.s{i}"), true).unwrap();
        }
        inj.add_rule("example.com##.ss0:style(display: block)", true)
            .unwrap();
        inj.add_rule("sub.example.com##.sub0", true).unwrap();
        inj.add_rule("example.*##.star0", true).unwrap();
        inj.add_rule("*.example.org##.lead0", true).unwrap();
        inj.add_rule("other.org##.other0", true).unwrap();
        // generic 例外（空主机）与主机特定例外（generic / specific 各一条）
        inj.add_rule("#@#.g3", true).unwrap();
        inj.add_rule("example.com#@#.g4", true).unwrap();
        inj.add_rule("example.com#@#.s5", true).unwrap();
        // 只删特定条目的主机例外：generic 部分仍应命中缓存
        inj.add_rule("other.org#@#.other0", true).unwrap();
        inj
    }

    /// 全部宿主 × 全部豁免位：cosmetic CSS、选择器条数、asset 字节都与旧克隆路径一致。
    #[test]
    fn cosmetic_paths_match_legacy_clone_path() {
        let inj = fixture_injector();
        for host in hosts() {
            for ex in exemptions() {
                let (want_css, want_len) = legacy_css(&inj, host, ex);

                let bundle = inj.assets_for_with_exemption(host, ex);
                assert_eq!(
                    bundle.css, want_css,
                    "assets_for css mismatch host={host} ex={ex:?}"
                );
                assert_eq!(
                    bundle.css_selectors, want_len,
                    "assets_for css_selectors mismatch host={host} ex={ex:?}"
                );

                assert_eq!(
                    inj.injection_css_for(host, ex),
                    want_css,
                    "injection_css_for mismatch host={host} ex={ex:?}"
                );

                let want_bytes = (!want_css.is_empty()).then(|| want_css.clone().into_bytes());
                assert_eq!(
                    inj.asset_bytes_with_exemption(host, COSMETIC_CSS_PATH, ex),
                    want_bytes,
                    "cosmetic asset bytes mismatch host={host} ex={ex:?}"
                );
            }
            let (want_css, _) = legacy_css(&inj, host, Exemption::NONE);
            assert_eq!(inj.css_for(host), want_css, "css_for mismatch host={host}");
        }
        let (hits, specific_exc_hits, splice_hits, fallbacks, bypass) =
            inj.cosmetic_css_cache_counts();
        assert!(hits > 0, "默认应走通用 CSS 缓存: hits={hits}");
        assert!(
            specific_exc_hits > 0,
            "other.org 只有特定例外（未删 generic），应仍复用缓存: specific_exc_hits={specific_exc_hits}"
        );
        assert!(
            splice_hits > 0,
            "example.com 的例外删掉 generic .g4，应走切片重组: splice_hits={splice_hits}"
        );
        assert_eq!(
            fallbacks, 0,
            "缓存未超预算且对账一致时不应走旧回退路径: fallbacks={fallbacks}"
        );
        assert!(
            bypass > 0,
            "generichide/elemhide 应走无 generic 分支: bypass={bypass}"
        );
    }

    /// 缓存失效：新增 generic / 主机特定规则、新增 generic / 主机例外后结果仍与旧路径一致。
    #[test]
    fn cache_invalidates_after_rule_changes() {
        let inj = CosmeticInjector::new();
        for i in 0..120 {
            inj.add_rule(&format!("##.g{i}"), true).unwrap();
        }
        inj.add_rule("example.com##.s0", true).unwrap();

        let check = |inj: &CosmeticInjector, tag: &str| {
            for host in ["example.com", "other.org", "sub.example.com"] {
                let (want, want_len) = legacy_css(inj, host, Exemption::NONE);
                let b = inj.assets_for_with_exemption(host, Exemption::NONE);
                assert_eq!(b.css, want, "{tag}: host={host}");
                assert_eq!(b.css_selectors, want_len, "{tag}: host={host}");
            }
        };
        check(&inj, "initial");
        let (hits, _, _, _) = cache_stats(&inj);
        assert!(hits > 0, "初始应已建缓存: hits={hits}");

        // 1) 新增 generic 规则 → 缓存必须失效并包含新选择器
        inj.add_rule("##.late-generic", true).unwrap();
        check(&inj, "after generic primary");
        let css = inj.css_for("other.org");
        assert!(css.contains(".late-generic"), "新 generic 未生效: {css}");

        // 2) 新增 generic 例外 → 缓存必须失效并排除该选择器
        inj.add_rule("#@#.g0", true).unwrap();
        check(&inj, "after generic exception");
        assert!(!inj.css_for("other.org").contains(".g0{"), "generic 例外未生效");

        // 3) 新增主机特定规则 → 缓存复用但 specific 追加正确
        inj.add_rule("example.com##.late-specific", true).unwrap();
        check(&inj, "after specific primary");
        assert!(inj.css_for("example.com").contains(".late-specific"));
        assert!(!inj.css_for("other.org").contains(".late-specific"));

        // 4) 新增主机特定例外 → 回退全量路径并排除指定 generic/特定项
        inj.add_rule("example.com#@#.g4", true).unwrap();
        inj.add_rule("example.com#@#.late-specific", true).unwrap();
        check(&inj, "after host exception");
        let css = inj.css_for("example.com");
        assert!(!css.contains(".g4,") && !css.contains(".g4{"), "主机例外未排除 generic");
        assert!(!css.contains(".late-specific"), "主机例外未排除 specific");
    }

    /// 大量主机交替查询（含不同豁免位）下，缓存与旧路径仍逐字节一致（重复查询稳定性）。
    #[test]
    fn cache_stable_across_repeated_mixed_queries() {
        let inj = fixture_injector();
        for round in 0..3 {
            for host in hosts() {
                for ex in exemptions() {
                    let (want, want_len) = legacy_css(&inj, host, ex);
                    let b = inj.assets_for_with_exemption(host, ex);
                    assert_eq!(b.css, want, "round={round} host={host} ex={ex:?}");
                    assert_eq!(b.css_selectors, want_len, "round={round} host={host} ex={ex:?}");
                }
            }
        }
    }

    /// 预算判定：相同 generic 列表在小预算下应拒绝建缓存，在默认预算下应接受。
    #[test]
    fn cache_budget_gate_accepts_normal_and_rejects_tiny_budget() {
        let generic: Vec<String> = (0..120).map(|i| format!(".g{i}")).collect();
        let refs: Vec<&str> = generic.iter().map(|s| s.as_str()).collect();
        assert!(
            cache_within_budget(&refs, CSS_CACHE_MAX_BYTES).is_some(),
            "120 条通用选择器远低于 4 MiB 预算，应缓存"
        );
        assert!(
            cache_within_budget(&refs, 8).is_none(),
            "8 B 预算不足以容纳缓存，应拒绝"
        );
    }

    /// 超预算：通用部分不建缓存、每次走零克隆回退，结果仍与旧克隆路径逐字节一致。
    /// 3,000 条、每条约 1.5 KB → 约 4.5 MiB > 4 MiB 预算。
    #[test]
    fn oversized_generic_cache_falls_back_without_caching() {
        let inj = CosmeticInjector::new();
        let pad = "a".repeat(1500);
        for i in 0..3000 {
            inj.add_rule(&format!("##.big{i}-{pad}"), true).unwrap();
        }
        inj.add_rule("example.com##.s", true).unwrap();
        for host in ["example.com", "other.org"] {
            let (want, want_len) = legacy_css(&inj, host, Exemption::NONE);
            let b = inj.assets_for_with_exemption(host, Exemption::NONE);
            assert_eq!(b.css, want, "oversized host={host}");
            assert_eq!(b.css_selectors, want_len, "oversized host={host}");
        }
        let (hits, _, fallbacks, _) = cache_stats(&inj);
        assert_eq!(hits, 0, "超预算不应命中缓存: hits={hits}");
        assert!(
            fallbacks > 0,
            "超预算应走零克隆回退: fallbacks={fallbacks}"
        );
    }

    /// `append_filtered`（主机例外删 generic 的切片重组）与全量重建逐字节一致：
    /// 覆盖批边界（99/100/101/199/200/201）、样式条目、删除首/尾/多条/全部。
    #[test]
    fn append_filtered_matches_full_rebuild_for_removals() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = |m: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed as usize) % m.max(1)
        };
        for case in 0..200 {
            let generic_plain = [0usize, 1, 2, 99, 100, 101, 199, 200, 201, 250][next(10)];
            let generic_styles = [0usize, 1, 2, 3][next(4)];
            let specific_plain = [0usize, 1, 2, 50, 99, 100, 101, 180][next(8)];
            let specific_styles = [0usize, 1, 2][next(3)];
            // 样式与普通条目交错，模拟真实 generic 列表（样式先写出、普通按原序分批）。
            let mut generic: Vec<String> = Vec::new();
            let mut plain_i = 0usize;
            let mut style_i = 0usize;
            while plain_i < generic_plain || style_i < generic_styles {
                if style_i < generic_styles && (plain_i >= generic_plain || next(3) == 0) {
                    generic.push(style_entry(&format!(".gs{style_i}"), "color: red"));
                    style_i += 1;
                } else {
                    generic.push(format!(".g{plain_i}"));
                    plain_i += 1;
                }
            }
            let mut specific: Vec<String> = Vec::new();
            for i in 0..specific_plain {
                specific.push(format!(".s{i}"));
                if i < specific_styles {
                    specific.push(style_entry(&format!(".ss{i}"), "opacity: 0"));
                }
            }
            for i in specific.len()..specific_styles {
                specific.push(style_entry(&format!(".ss{i}"), "opacity: 0"));
            }
            let generic_strs: Vec<&str> = generic.iter().map(|s| s.as_str()).collect();
            let specific_strs: Vec<&str> = specific.iter().map(|s| s.as_str()).collect();
            let cache = GenericCosmeticCssCache::build(&generic_strs);
            let mut removed: Vec<u32> = Vec::new();
            if !generic.is_empty() {
                let k = 1 + next(generic.len().min(6));
                for _ in 0..k {
                    let i = next(generic.len()) as u32;
                    if !removed.contains(&i) {
                        removed.push(i);
                    }
                }
                // 每 7 个 case 强制包含最后一个 base 下标（覆盖尾批/尾样式）。
                if case % 7 == 6 {
                    let last = generic.len() as u32 - 1;
                    if !removed.contains(&last) {
                        removed.push(last);
                    }
                }
            }
            removed.sort_unstable();
            let got = cache.append_filtered(&specific_strs, &removed);
            let mut all: Vec<String> = Vec::new();
            for (i, g) in generic.iter().enumerate() {
                if removed.binary_search(&(i as u32)).is_err() {
                    all.push(g.clone());
                }
            }
            all.extend(specific.iter().cloned());
            let want = generate_batched_css(&all);
            assert_eq!(
                got, want,
                "case={case} generic_plain={generic_plain} generic_styles={generic_styles} specific_plain={specific_plain} specific_styles={specific_styles} removed={removed:?}"
            );
        }
        // 全部 generic 被删（含样式条目）→ 等价于只拼 specific。
        let generic = ["x0", "x1", "x2"];
        let cache = GenericCosmeticCssCache::build(&generic);
        let got = cache.append_filtered(&[".s0", ".s1"], &[0, 1, 2]);
        assert_eq!(got, generate_batched_css(&[".s0", ".s1"]));
    }

    /// 集成路径：主机例外删 generic（1 条 / 跨批多条 / 尾批 / 不存在的条目）时，
    /// CSS/条数与旧克隆路径一致，且走切片重组而非旧回退；哈希未命中仍走快速路径。
    #[test]
    fn splice_path_matches_legacy_and_counts() {
        let inj = CosmeticInjector::new();
        for i in 0..250 {
            inj.add_rule(&format!("##.g{i}"), true).unwrap();
        }
        inj.add_rule("##.gs0:style(color: red)", true).unwrap();
        for i in 0..130 {
            inj.add_rule(&format!("example.com##.s{i}"), true).unwrap();
        }
        inj.add_rule("example.com##.ss0:style(display: block)", true)
            .unwrap();
        inj.add_rule("sub.example.com##.sub0", true).unwrap();
        for e in [
            "example.com#@#.g0",
            "example.com#@#.g99",
            "example.com#@#.g100",
            "example.com#@#.g149",
        ] {
            inj.add_rule(e, true).unwrap();
        }
        inj.add_rule("sub.example.com#@#.g249", true).unwrap();
        // 不存在的 generic：removes_generic 不命中 → 快速路径（仅特定例外命中计数）。
        inj.add_rule("other.org#@#.not-a-generic", true).unwrap();
        let mut splice_total = 0u64;
        for host in ["example.com", "sub.example.com", "other.org", "a.b.example.com"] {
            let (want, want_len) = legacy_css(&inj, host, Exemption::NONE);
            let b = inj.assets_for_with_exemption(host, Exemption::NONE);
            assert_eq!(b.css, want, "host={host}");
            assert_eq!(b.css_selectors, want_len, "host={host}");
            let (_, _, splice, fallbacks, _) = inj.cosmetic_css_cache_counts();
            assert_eq!(fallbacks, 0, "host={host} 不应走旧回退");
            splice_total = splice;
        }
        assert!(
            splice_total >= 2,
            "example.com 与 sub.example.com 应走切片重组: splice={splice_total}"
        );
        let (_, specific_exc_hits, _, _, _) = inj.cosmetic_css_cache_counts();
        assert!(
            specific_exc_hits > 0,
            "other.org 只删不存在的 generic 条目，应走快速路径: specific_exc_hits={specific_exc_hits}"
        );
    }
}
