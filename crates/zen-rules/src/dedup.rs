//! 覆盖去重，对应 Go `internal/networkrules/coveragededup.go`。
//!
//! **移植说明（重要）**：Go 的实现含"装载序 owner + 真标签后缀祖先覆盖 +
//! badfilter 感知链解析 + 位集签名"四层逻辑（coveragededup.go 全 500+ 行）。
//! 本移植实现**语义等价子集**（任务书允许简化，未覆盖部分在报告列出）：
//!
//! 1. 只有"无任何修饰符"的域名类规则参与去重（Go `covEligible`）；
//! 2. 模式分类：`||d`（PureBare）、`||d^`（PureCaret）、`||d/rest`（DomainRest）；
//! 3. 同一 (覆盖签名, 域) 的第一条为 owner；重复文本在插入期已去重；
//! 4. 覆盖规则：
//!    - `PureCaret` 被**祖先域**的 caret/bare 覆盖；
//!    - `PureBare` 被**祖先域**的 bare 覆盖（caret 比 bare 窄，不能覆盖 bare）；
//!    - `DomainRest` 被**同域**或**祖先域**的 caret/bare 覆盖（`||d^` 覆盖 `||d/rest`）。
//!
//! 未移植：badfilter 感知的"幸存者链"解析、`DomainRest` 的 rest 段相等校验、
//! 位集签名里的外观类标志（本移植只有 document/important 两位，因为其余标志
//! 在当前 crate 里没有解析入口）。这些差异只影响"少去重"，不影响命中正确性。
//!
//! 2026-12-10 装载侧性能（`docs/LOAD_PERF.md`）：判定语义、遍历顺序、保留哪一条规则
//! 全部不变，只把"每条规则拼 `String`"换成"借用 `pattern` 视图 + `&str` 查表"：
//! 旧实现 pass 1 / pass 2 / retain 共 3–4 趟，每趟 `classify` 都 `domain.to_string()`，
//! pass 2 每个祖先再 `to_string()` 一次，retain 命中判定又 `pattern.to_string()`
//! （全量百万级分配，实测 dedup 阶段 605ms）。新实现 `var`/`domain` 一律借用，
//! 只在"登记 owner"与"登记待删"时按唯一键分配（约十几万次，且已先去重）。

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};

use crate::rule::Rule;
use crate::store::{PatternedRule, RuleStore};

/// 覆盖签名：只有会改变"命中语义"的全局标志。
///
/// 2026-12-11 v3.3（条目 1）：补 `all` 位。Go `covSig`（v3.2.3
/// `coveragededup.go:52-57`）有 `{exc, doc, popup, all, imp}` 五位；本移植只保留
/// 与"请求匹配面"有关的三位。`$all` 规则（含 hosts 行展开结果）匹配一切请求且
/// 拦导航，与 `$document` 规则的匹配面不同，必须分开签名，否则会把"只拦文档"的
/// 窄规则当成可被 `$all` 覆盖而误删。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CoverageSignature {
    /// 是否拦导航（`$document` 或 `$all`：v3.2.3 里 `$all` 同样置 Document 位）。
    pub document: bool,
    /// `$all`：无内容类型限制且拦导航，覆盖面比 `$document` 更宽。
    pub all: bool,
    pub important: bool,
}

/// 域名类模式分类（Go `covKind`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoverageKind {
    /// `||domain^`
    PureCaret,
    /// `||domain`
    PureBare,
    /// `||domain/rest` 或 `||domain^rest`
    DomainRest,
}

/// 一条规则的覆盖信息。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CoverageInfo {
    pub signature: CoverageSignature,
    pub domain: String,
    pub kind: CoverageKind,
}

/// 借用形态的覆盖信息（零分配）：`domain` 直接指向规则 `pattern` 的一段。
///
/// 与 [`CoverageInfo`] 逐字段等价，只把 `String` 换成 `&str`——去重阶段同一条规则
/// 会被判定多趟，避免每趟各分配一个 `String`（2026-12-10 装载侧性能改造）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CoverageInfoRef<'a> {
    pub signature: CoverageSignature,
    pub domain: &'a str,
    pub kind: CoverageKind,
}

/// Go: `covEligible`（coveragededup.go:120）：没有任何修饰符才参与覆盖去重。
///
/// 惰性修饰符规则（`$stealth` / `$app` / `$content` / `$urltransform` …）在这里**必须**
/// 排除：Go 侧这些是例外专用/扩展修饰符，`covEligible` 因"有修饰符"直接 false；
/// 本移植把它们解析成 [`ParsedModifier::Inert`]（不留条件集），于是"看起来没有任何修饰符"，
/// 会当上宽覆盖 owner，把窄的真例外规则删掉——实测
/// `@@||bing.com^$stealth=ip|referrer|push`（惰性）吞掉
/// `@@||bing.com/fd/ls/GLinkPing.aspx?`（真例外），导致 Rust 拦截而 Go 放行。
/// `$popup` 规则同理不参与覆盖去重：真实语义下它是"只匹配文档导航"的窄规则。
/// 例外：`$all` 规则（含 hosts 行展开结果）虽然也置 popup 位，但它是"拦一切"
/// 的最宽规则，是合法覆盖 owner，故不排除（2026-12-11 v3.3 条目 1）。
///
/// 依据: `internal/networkrules/coveragededup.go` covEligible + `covRecordException` 排除表
/// | 移除: 惰性修饰符全部实现为真实语义、且覆盖签名补齐 popup/all 位之后。
fn coverage_eligible(rule: &Rule) -> bool {
    // `$all` 的 popup 位来自 `$all` 展开（rule.rs `$all` = ALL|POPUP 两位），
    // 它不是"只拦导航"的窄规则，因此不能按 popup 排除。
    if rule.is_inert() || (rule.is_popup() && !rule.is_all()) {
        return false;
    }
    rule.conditions_and().is_empty()
        // v3.3（条目 3）：内容类型改成位掩码后，非零掩码＝类型收窄规则，不参与覆盖去重
        //（上游 covEligible 要求"无修饰符"，类型修饰符同样算收窄）。
        && rule.content_types() == 0
        && rule.actions().is_empty()
        && rule.queries().is_empty()
}

/// Go: `classifyCovDomain`（coveragededup.go:60），借用形态。
///
/// 返回 `(域名, 分类)`，`domain` 借自 `pattern`（不分配）。与旧 [`classify`] 的字符
/// 判定逐字节相同，只是不再 `to_string()`。
pub fn classify_ref(pattern: &str) -> Option<(&str, CoverageKind)> {
    let rest = pattern.strip_prefix("||")?;
    let bytes = rest.as_bytes();
    let mut end = 0usize;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            end += 1;
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    let domain = &rest[..end];
    if end == bytes.len() {
        return Some((domain, CoverageKind::PureBare));
    }
    match bytes[end] {
        b'^' if end + 1 == bytes.len() => Some((domain, CoverageKind::PureCaret)),
        b'^' | b'/' => Some((domain, CoverageKind::DomainRest)),
        _ => None,
    }
}

/// Go: `classifyCovDomain`（coveragededup.go:60），拥有所有权的旧形态（保留公开 API）。
pub fn classify(pattern: &str) -> Option<(String, CoverageKind)> {
    classify_ref(pattern).map(|(domain, kind)| (domain.to_string(), kind))
}

/// 规则的覆盖信息（不满足条件时返回 `None`）。
pub fn coverage_info(rule: &Rule) -> Option<CoverageInfo> {
    coverage_info_ref(rule).map(|info| CoverageInfo {
        signature: info.signature,
        domain: info.domain.to_string(),
        kind: info.kind,
    })
}

/// 规则的覆盖信息，借用 `pattern`（零分配；语义与 [`coverage_info`] 相同）。
pub fn coverage_info_ref(rule: &Rule) -> Option<CoverageInfoRef<'_>> {
    if !coverage_eligible(rule) {
        return None;
    }
    // 携带元素隐藏豁免位的规则（`@@...$elemhide` 等）不参与覆盖去重：它只影响页面注入，
    // 不是"网络层覆盖 owner"。若让它当 owner，pass 2 会把子域的真例外规则删掉
    // （`@@||example.com^$generichide` ⇒ `@@||sub.example.com^` 被去重），子域反而被拦。
    // Go 基线 covRecordException 显式排除 generichide/elemhide/specifichide
    // （coveragededup.go:182-197），这里等价补齐。
    if rule.has_exemptions() {
        return None;
    }
    let (domain, kind) = classify_ref(rule.pattern())?;
    Some(CoverageInfoRef {
        signature: CoverageSignature {
            // v3.2.3 `covSigOf`：`$all` 同时置 doc 位（`$all` 含文档导航拦截）。
            document: rule.is_document() || rule.is_all(),
            all: rule.is_all(),
            important: rule.is_important(),
        },
        domain,
        kind,
    })
}

/// 真标签后缀祖先（`a.b.c` → `b.c`、`c`），迭代器形态（不分配 `Vec`）。
///
/// 与旧 `fn ancestors(domain: &str) -> Vec<&str>` 的产出逐项相同：
/// 只在遇到 `.` 且其后仍非空时才产出一段，末尾空段不产出。
struct Ancestors<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Ancestors<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let index = self.rest.find('.')?;
        let tail = &self.rest[index + 1..];
        self.rest = tail;
        if tail.is_empty() {
            None
        } else {
            Some(tail)
        }
    }
}

fn ancestors(domain: &str) -> Ancestors<'_> {
    Ancestors { rest: domain }
}

/// 对单个存储执行覆盖去重，返回删除条数。
///
/// `info_of` 返回借用形态（[`CoverageInfoRef`]）——调用方传 [`coverage_info_ref`] 即
/// 零分配；去重判定与旧实现逐条等价（同样的 owner 登记顺序、同样的覆盖判定、同样的
/// 待删键 = (pattern, 覆盖签名)），只是把 `String` 换成借用视图。
pub fn coverage_dedup_store<T: PatternedRule>(
    // W1（2026-12-10）：存储改成"构建态 `&mut` + 冻结态只读"两型后，去重只发生在
    // 冻结之前，签名同步收紧为 `&mut RuleStore<T>`（只影响唯一调用方 NetworkRules::dedup）。
    store: &mut RuleStore<T>,
    info_of: impl Fn(&T) -> Option<CoverageInfoRef<'_>>,
    identity_of: impl Fn(&T) -> usize + Send + Sync + 'static,
) -> usize {
    let profile = std::env::var_os("ZEN_DEDUP_PROFILE").is_some();
    let t0 = std::time::Instant::now();
    // 1b-C（2026-12-16）：只读借用 `all`（不再 clone 整条规则句柄 Vec≈14MB/6.4ms）。
    let all = store.all_slice();
    let all_len = all.len();
    let t_collect = t0.elapsed();

    // 已登记 owner 的域名：单表 `(签名, 域名) -> 覆盖种类位`（位 1=caret、位 2=bare）。
    //
    // 2026-12-16 装载侧优化（仍不改任何判定）：
    // - 域名借用 `all` 里规则的 `pattern` 切片（`&str`），**零 `String` 分配**——旧实现
    //   每条 eligible 规则先 `contains` 再 `to_string()` 分配，百万级规则期峰值涨 40MB+；
    // - 旧实现 caret/bare 两张 `HashMap<签名, HashSet<String>>`，pass 2 每个祖先要查 2 次
    //   外层表 + 2 次内层表；合并成一张 `(签名, &str)` 表后每个祖先只查 1 次；
    // - 哈希器换 FNV-1a：键是短域名/指针值，SipHash 的每字节 1.2ns 在 ~2M 次查表上白付。
    // 依据: 本函数 pass1/pass2 判定矩阵（同旧实现逐分支对照）；移除: 规则数降到可忽略或
    // 域名集合改成全局驻留时。
    let mut owners: HashMap<(CoverageSignature, &str), u8, FnvBuild> =
        HashMap::with_capacity_and_hasher(all_len / 3, FnvBuild);
    // 待删规则 = 元素身份（`Arc::as_ptr`）：只登记真正被覆盖的那 ~1 万条。
    //
    // 为什么不用 `(pattern, 签名)` 文本键：判定矩阵在 `retain` 里还要再扫五个集合
    // （≈125 万次），每次文本判定都要解引用到独立的 `Rule` 堆对象（随机访存，实测
    // retain 一段 281ms）。身份键把第三趟退化成"指针值 → 小集合"查表，且与哪些规则
    // 被覆盖完全一致（同一 `RuleStore` 内的克隆共享同一 `Arc`）。
    let mut drop_ids: HashSet<usize, FnvBuild> =
        HashSet::with_capacity_and_hasher(16 * 1024, FnvBuild);
    // pass1 → pass2 的紧凑信息表（仅本次调用栈上存活）：`tags[i]` 与 `all[i]` 对齐，
    // 0=不参与；否则 1 + (签名两位 << 2 | kind)，kind: 0=caret、1=bare、2=domain-rest。
    // 1b-C（2026-12-16）：`info_of` 判定（coverage_eligible 读多个 Rule 位 + classify +
    // 豁免位）只算一次；pass 2 复用本表，不再二次解引用 `Rule` 重算 `info_of`
    // （剖面 pass1=51.0ms/pass2=38.5ms，pass2 的 Rule 随机访存是大头；判定矩阵逐分支不变）。
    let mut tags: Vec<u8> = vec![0u8; all_len];
    let mut domains: Vec<&str> = Vec::with_capacity(all_len / 2);
    let mut n_elig = 0usize;

    // pass 1：登记 owner（装载序第一份）。
    for (idx, item) in all.iter().enumerate() {
        let Some(info) = info_of(item) else { continue };
        n_elig += 1;
        let sig = (info.signature.document as u8)
            | ((info.signature.all as u8) << 1)
            | ((info.signature.important as u8) << 2);
        let kind = match info.kind {
            CoverageKind::PureCaret => 0u8,
            CoverageKind::PureBare => 1u8,
            CoverageKind::DomainRest => 2u8,
        };
        tags[idx] = 1 + (sig << 2) + kind;
        domains.push(info.domain);
        let flag = match info.kind {
            CoverageKind::PureCaret => FLAG_CARET,
            CoverageKind::PureBare => FLAG_BARE,
            CoverageKind::DomainRest => continue,
        };
        *owners.entry((info.signature, info.domain)).or_insert(0) |= flag;
    }
    let t_pass1 = t0.elapsed();

    // pass 2：判定覆盖（祖先一律借用 `&str` 查表，零分配、每祖先一次查找）。
    // 1b-C：复用 pass 1 的 `tags`/`domains`，不重算 `info_of`；`Rule` 只在被覆盖时经
    // `identity_of` 读 `Arc::as_ptr`（句柄槽位，不触达独立堆对象）。
    let mut k = 0usize;
    for (idx, item) in all.iter().enumerate() {
        let packed = tags[idx];
        if packed == 0 {
            continue;
        }
        let tag = packed - 1;
        let kind = tag & 3;
        let sig = tag >> 2;
        let signature = CoverageSignature {
            document: sig & 1 != 0,
            all: sig & 2 != 0,
            important: sig & 4 != 0,
        };
        let domain = domains[k];
        k += 1;
        // 判定规则逐条对照旧实现（`CoverageKind` 分支）：
        //   PureCaret  ← 祖先域的 caret **或** bare
        //   PureBare   ← 祖先域的 bare（caret 比 bare 窄，不能覆盖）
        //   DomainRest ← 同域 caret/bare，或祖先域 caret/bare
        let covered = match kind {
            0 => ancestors(domain)
                .any(|ancestor| owners.get(&(signature, ancestor)).is_some_and(|flags| *flags != 0)),
            1 => ancestors(domain).any(|ancestor| {
                owners
                    .get(&(signature, ancestor))
                    .is_some_and(|flags| *flags & FLAG_BARE != 0)
            }),
            _ => {
                owners
                    .get(&(signature, domain))
                    .is_some_and(|flags| *flags != 0)
                    || ancestors(domain)
                        .any(|ancestor| owners.get(&(signature, ancestor)).is_some_and(|flags| *flags != 0))
            }
        };
        if covered {
            drop_ids.insert(identity_of(item));
        }
    }
    let t_pass2 = t0.elapsed();
    let n_owners = owners.len();
    // 释放借用 `all` 的临时表，随后才能 `&mut store` 做 retain（语义不受影响）。
    drop(owners);
    drop(domains);
    drop(tags);

    if drop_ids.is_empty() {
        return 0;
    }
    // retain 只按身份查待删集合：不解引用 `Rule`、不拼任何字符串。
    // F（2026-12-16）：树剪枝由 store 延迟到 freeze（谓词须 `'static`，克隆小集合）。
    // 1b-C（2026-12-16）：直接把 `drop_ids` 移进谓词（省一次 ~12k 条克隆与二次分配）。
    let dropped = drop_ids.len();
    let removed = store.retain_by_identity(identity_of, move |id| !drop_ids.contains(&id));
    if profile {
        eprintln!(
            "[dedup.rs] rules={} eligible={} owners={} drop_ids={} removed={} collect={:?} pass1={:?} pass2={:?} retain={:?} total={:?}",
            all_len,
            n_elig,
            n_owners,
            dropped,
            removed,
            t_collect,
            t_pass1 - t_collect,
            t_pass2 - t_pass1,
            t0.elapsed() - t_pass2,
            t0.elapsed()
        );
    }
    removed
}

/// owner 域名表里的覆盖种类位：`PureCaret` owner。
const FLAG_CARET: u8 = 1;
/// owner 域名表里的覆盖种类位：`PureBare` owner。
const FLAG_BARE: u8 = 2;

/// FNV-1a 64 的 `BuildHasher`（只用于装载期去重内部查表，键为短域名/指针身份）。
///
/// 为什么不沿用标准 SipHash：pass 2 对百万级规则的每个祖先各查一次表，域名平均
/// ~15 字节，SipHash 约 1.2ns/字节；FNV-1a 约 0.35ns/字节。表不对外暴露、
/// 不参与任何输出顺序（`drop_ids` 仅做成员判定），因此换哈希器不改变任何判定。
#[derive(Default, Clone, Copy)]
pub(crate) struct FnvBuild;

/// 见 [`FnvBuild`] 的说明。
pub(crate) struct FnvHasher(u64);

impl Default for FnvHasher {
    fn default() -> Self {
        // FNV-1a 64 偏移基准（`Hasher::default` 的起点必须是它，不能是 0）。
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Hasher for FnvHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut hash = self.0;
        for &byte in bytes {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        self.0 = hash;
    }
}

impl BuildHasher for FnvBuild {
    type Hasher = FnvHasher;

    fn build_hasher(&self) -> FnvHasher {
        FnvHasher::default()
    }
}
