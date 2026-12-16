//! `/正则/` 规则的廉价必要性门控（快速剪枝提示）。
//!
//! 背景（2026-12-17 请求热路径优化）：规则装载时已为 `/正则/` 规则提取过
//! "开头必需字面量"（`store.rs::extract_required_literal`，只认开头连续字母数字，
//! 多数只得到 `http`/`https`，对语料几乎零剪枝）。实测 33k full_x 形状下每请求
//! 约 85 个正则槽各求值 1 次，`regex`/`fancy-regex` 求值合计约 22 µs（占热路径
//! ~26%，其中 5 个 fancy 槽约 11.6 µs）。本模块在**不改判定逻辑**的前提下，给
//! 每条可解析的正则编译一份 [`RegexHints`]，在调用 `Regex::is_match` /
//! `fancy_regex::Regex::is_match` **之前**用 O(len) 的 `str::contains` /
//! `ends_with` / 长度比较剪掉"必然不匹配"的槽位。
//!
//! 正确性（必须保持）：
//! - 只接受能完整解析的语法；任何未知结构（内联 flag、命名组、反向引用、条件、
//!   未闭合量词/类等）⇒ [`RegexHints::analyze`] 返回 `None`，该规则不做任何门控，
//!   走原求值路径。
//! - 匹配语义按项目现状：Go 侧 `$match-case` 无操作，`regex` 规则按 `Regex::new(body)`
//!   大小写敏感编译、无内联 flag；因此字面量按**原始大小写**与原始 URL 做
//!   `contains`/`ends_with` 是必要条件，本模块不做小写化近似。
//! - 所有提取规则都只产生**必要条件**：
//!   * `all`：顶层串接中、不在可空量词/alternation 分支内的字面量连续段；
//!   * `any`：alternation 各分支都至少有 1 个必需字面量时，取每分支最长的必需字面量；
//!   * `suffix_any`：仅当顶层以 `$`/`\z` 结尾时，从尾部能连续确定的字面量后缀；
//!   * `min_len`：字节数下界（字面量取字节数、字符类/通配取 1、断言取 0、
//!     串接求和、alternation 取最小分支、量词取 `min * inner`）。
//! - `quick_pass(url) == false` ⇒ 原正则必然不匹配；`true` 时照常走原引擎，结果不变。
//! - 可选的"泛化字面量"过滤（`http`/`https`/`://` 等）只删除约束，不新增约束；
//!   删除后剪枝更弱但恒安全。

/// 字面量至少这么长才值得作为门控条件（更短的卵石剪枝收益低、增加检查次数）。
const MIN_LIT_BYTES: usize = 3;
/// alternation 派生的 `any` 集合数上限；超过则丢弃该集合（不影响安全性）。
const MAX_ANY_ALTS: usize = 64;
/// 单个 `any` 集合的成员数上限；超过则丢弃该集合（不影响安全性）。
const MAX_ANY_MEMBERS: usize = 16;
/// 后缀候选组合上限；超过则放弃后缀门控。
const MAX_SUFFIX_ALTS: usize = 64;
/// 仅剩长度门控时的最小长度阈值（低于此值的纯长度门控不值得 `Option` 分支开销）。
const MIN_LEN_ONLY_FLOOR: usize = 32;

/// 规则编译期提取的必要条件集合。
#[derive(Debug, Clone, Default)]
pub struct RegexHints {
    /// 每次匹配消耗的字节数下界。
    pub min_len: usize,
    /// 每个都必须出现在 URL 中的字面量（顺序已按长度降序，长的先剪）。
    pub all: Vec<String>,
    /// 每组内部"至少一个出现"的字面量（alternation 分支）。
    pub any: Vec<Vec<String>>,
    /// 仅当正则以 `$`/`\z` 结尾时的候选后缀（至少一个必须命中）。
    pub suffix_any: Option<Vec<String>>,
}

impl RegexHints {
    /// 解析正则体（不含两侧 `/`）并提取必要条件；无法安全解析时返回 `None`。
    pub fn analyze(body: &str) -> Option<RegexHints> {
        let chars: Vec<char> = body.chars().collect();
        let mut p = Parser { s: &chars, i: 0 };
        let node = p.parse_alt()?;
        if p.i != chars.len() {
            return None;
        }
        let mut items: Vec<Node> = match node {
            Node::Seq(v) => v,
            other => vec![other],
        };
        // 顶层结尾的 `$`/`\z`（零宽断言）剥离后，剩余部分才是实际消耗文本的内容。
        let mut anchored_end = false;
        while let Some(last) = items.last() {
            match last {
                Node::AssertEnd => {
                    anchored_end = true;
                    items.pop();
                }
                Node::Assert => {
                    items.pop();
                }
                _ => break,
            }
        }
        if items.is_empty() {
            return None;
        }
        let content = if items.len() == 1 {
            items.pop().unwrap()
        } else {
            Node::Seq(items)
        };
        let info = required(&content);
        // `all`：每个都必须出现。此处先**保留短字面量**（参与 any 集合的包含化简与
        // 恒真判定）；最终门控列表再丢弃短/泛化项——那只是削弱约束，恒安全。
        let mut all: Vec<String> = info.all;
        all.sort();
        all.dedup();
        let mut any: Vec<Vec<String>> = Vec::new();
        for mut set in info.any {
            set.sort();
            set.dedup();
            if set.is_empty() {
                continue;
            }
            if set.len() == 1 {
                let only = set.pop().unwrap();
                if !all.contains(&only) {
                    all.push(only);
                }
                continue;
            }
            // 集合里已有字面量被 `all` 覆盖 ⇒ 该 any-of 恒真，丢弃。
            if set.iter().any(|l| all.contains(l)) {
                continue;
            }
            // 存在包含关系：若每个候选都包含最短候选 s，则 any-of ≡ `contains(s)`，
            // 直接提升进 `all`（安全）；其它包含形态保守丢弃该集合。
            if let Some(short) = set.iter().min_by_key(|s| s.len()).cloned() {
                if set
                    .iter()
                    .all(|l| l == &short || l.contains(short.as_str()))
                {
                    if !all.contains(&short) {
                        all.push(short);
                    }
                    continue;
                }
                if set.len() > 1
                    && set
                        .iter()
                        .any(|a| set.iter().any(|b| a != b && b.contains(a.as_str())))
                {
                    continue;
                }
            }
            // any 集合成员**不得按长度过滤**（{短,长} 去掉短者会误加强），
            // 只在规模可控时保留；集合内任一成员命中即通过。
            if any.len() < MAX_ANY_ALTS && set.len() <= MAX_ANY_MEMBERS {
                any.push(set);
            }
        }
        // 性能过滤：<3 字节与泛化 scheme 字面量从 `all` 删除（只削弱，恒安全）。
        // 依据：33k 语料 `full_x` 中 99%+ URL 都是 http(s)://，这类字面量剪不掉任何请求却
        // 每次求值都要做一次 contains。
        all.retain(|s| s.len() >= MIN_LIT_BYTES && !is_generic_scheme_literal(s));
        all = prune_all(all);
        all.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        // any 集合：含泛化字面量者近乎恒真 ⇒ 丢弃（削弱而非增强）；成员保留原始长度。
        any.retain(|set| !set.iter().any(|s| is_generic_scheme_literal(s)));
        any.retain(|set| !set.iter().any(|l| all.contains(l)));
        any.sort_by(|a, b| {
            let la = a.iter().map(|s| s.len()).max().unwrap_or(0);
            let lb = b.iter().map(|s| s.len()).max().unwrap_or(0);
            lb.cmp(&la)
        });

        let suffix_any = if anchored_end {
            // 后缀候选集合必须**完整**：不得丢弃短候选或泛化候选（否则 any-of 被误加强）；
            // 含空串候选（可空匹配）⇒ 放弃后缀门控；无法确定的形态 ⇒ None。
            match suffix_of(&content) {
                Some(mut sfx) if !sfx.iter().any(|s| s.is_empty()) => {
                    sfx.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
                    sfx.dedup();
                    if sfx.is_empty() {
                        None
                    } else {
                        Some(sfx)
                    }
                }
                _ => None,
            }
        } else {
            None
        };

        if all.is_empty() && any.is_empty() && suffix_any.is_none() && info.min_len < MIN_LEN_ONLY_FLOOR
        {
            return None;
        }
        Some(RegexHints {
            min_len: info.min_len,
            all,
            any,
            suffix_any,
        })
    }

    /// 快速必要性门控：`false` ⇒ 该正则在该 URL 上必然不匹配（原引擎无需调用）。
    #[inline]
    pub fn quick_pass(&self, url: &str) -> bool {
        if url.len() < self.min_len {
            return false;
        }
        for lit in &self.all {
            if !url.contains(lit.as_str()) {
                return false;
            }
        }
        for set in &self.any {
            if !set.iter().any(|lit| url.contains(lit.as_str())) {
                return false;
            }
        }
        if let Some(sfx) = &self.suffix_any {
            if !sfx.iter().any(|s| url.ends_with(s.as_str())) {
                return false;
            }
        }
        true
    }
}

#[inline]
fn is_generic_scheme_literal(s: &str) -> bool {
    matches!(s, "http" | "https" | "://" | "http://" | "https://")
}

#[derive(Debug, Clone)]
enum Node {
    Lit(String),
    AnyChar,
    Assert,
    AssertEnd,
    Seq(Vec<Node>),
    Alt(Vec<Node>),
    Repeat(Box<Node>, u32, Option<u32>),
}

#[derive(Default)]
struct Info {
    all: Vec<String>,
    any: Vec<Vec<String>>,
    min_len: usize,
}

/// 计算「任何匹配必须满足」的字面量集合与最小长度。
fn required(node: &Node) -> Info {
    match node {
        Node::Lit(s) => Info {
            all: vec![s.clone()],
            any: Vec::new(),
            min_len: s.len(),
        },
        Node::AnyChar => Info {
            all: Vec::new(),
            any: Vec::new(),
            min_len: 1,
        },
        Node::Assert | Node::AssertEnd => Info::default(),
        Node::Seq(items) => {
            let mut out = Info::default();
            for it in items {
                let p = required(it);
                out.min_len += p.min_len;
                out.all.extend(p.all);
                out.any.extend(p.any);
            }
            // 去掉被其它必需字面量包含的冗余项：contains(b) 且 b 含 a ⇒ contains(a)。
            out.all = prune_all(out.all);
            out
        }
        Node::Alt(branches) => {
            let infos: Vec<Info> = branches.iter().map(required).collect();
            let min_len = infos.iter().map(|i| i.min_len).min().unwrap_or(0);
            let mut all: Vec<String> = Vec::new();
            // 所有分支共有的必需字面量（取各分支 all 的交集）。
            if let Some(first) = infos.first() {
                for lit in &first.all {
                    if infos.iter().all(|i| i.all.contains(lit)) {
                        all.push(lit.clone());
                    }
                }
            }
            let mut any: Vec<Vec<String>> = Vec::new();
            let reps: Option<Vec<String>> = infos
                .iter()
                .map(|i| i.all.iter().max_by_key(|s| s.len()).cloned())
                .collect();
            if let Some(rs) = reps {
                if rs.len() >= 2 {
                    let mut set: Vec<String> = rs;
                    set.sort();
                    set.dedup();
                    if set.len() == 1 {
                        all.push(set.pop().unwrap());
                    } else if set.len() <= MAX_ANY_ALTS {
                        any.push(set);
                    }
                }
            }
            Info {
                all,
                any,
                min_len,
            }
        }
        Node::Repeat(inner, min, _max) => {
            let p = required(inner);
            if *min == 0 {
                // 可空量词：匹配文本可以为空 ⇒ 内部字面量不再是必需条件；长度下界 0。
                Info::default()
            } else {
                Info {
                    all: p.all,
                    any: p.any,
                    min_len: p.min_len.saturating_mul(*min as usize),
                }
            }
        }
    }
}

fn prune_all(mut all: Vec<String>) -> Vec<String> {
    all.sort();
    all.dedup();
    let snapshot = all.clone();
    all.retain(|a| {
        !snapshot
            .iter()
            .any(|b| b.len() > a.len() && b.contains(a.as_str()))
    });
    all
}

/// 节点能否匹配空串。
fn nullable(node: &Node) -> bool {
    match node {
        Node::Lit(s) => s.is_empty(),
        Node::AnyChar => false,
        Node::Assert | Node::AssertEnd => true,
        Node::Seq(items) => items.iter().all(nullable),
        Node::Alt(branches) => branches.iter().any(nullable),
        Node::Repeat(inner, min, _) => *min == 0 || nullable(inner),
    }
}

/// 仅在匹配必在串尾结束时调用：返回「匹配文本必须以其中之一结尾」的候选集合。
///
/// 语义：`Some(S)` 表示每次成功匹配的文本都以 `S` 中某个字符串结尾；`S` 可能含空串
/// （可空匹配，调用方据此放弃后缀门控）；`None` 表示无法给出任何保证（不做后缀门控）。
///
/// 关键点（差分测试抓到的反例）：串接 `X·Y` 的结尾后缀由 **Y 的结尾**决定，不能把 X 的
/// 后缀拼到 Y 的后缀前面；只有 Y 可空时 X 的结尾才可能成为整体结尾。
fn suffix_of(node: &Node) -> Option<Vec<String>> {
    match node {
        Node::Lit(s) => Some(vec![s.clone()]),
        Node::Assert | Node::AssertEnd => Some(vec![String::new()]),
        Node::AnyChar => None,
        Node::Seq(items) => {
            let mut acc: Option<Vec<String>> = Some(vec![String::new()]);
            let mut nullable_rest = true;
            for it in items.iter().rev() {
                if nullable_rest {
                    match (suffix_of(it), acc) {
                        (Some(a), Some(b)) => {
                            let mut u = a;
                            u.extend(b);
                            u.sort();
                            u.dedup();
                            if u.len() > MAX_SUFFIX_ALTS * 4 {
                                return None;
                            }
                            acc = Some(u);
                        }
                        _ => return None,
                    }
                }
                nullable_rest = nullable_rest && nullable(it);
            }
            let mut out = acc?;
            if !nullable_rest {
                // 整体不可空 ⇒ 空串不是合法后缀候选（去掉不削弱约束：候选里至少一个非空串）。
                out.retain(|s| !s.is_empty());
            }
            out.sort();
            out.dedup();
            if out.is_empty() || out.len() > MAX_SUFFIX_ALTS {
                None
            } else {
                Some(out)
            }
        }
        Node::Alt(branches) => {
            let mut out: Vec<String> = Vec::new();
            for b in branches {
                let s = suffix_of(b)?;
                out.extend(s);
                if out.len() > MAX_SUFFIX_ALTS * 4 {
                    return None;
                }
            }
            out.sort();
            out.dedup();
            if out.is_empty() || out.len() > MAX_SUFFIX_ALTS {
                None
            } else {
                Some(out)
            }
        }
        Node::Repeat(inner, min, max) => {
            if *min == 0 || nullable(inner) {
                return None;
            }
            let lit = match &**inner {
                Node::Lit(s) => s,
                // 一般子式（至少 1 份且非空）：最后一份非空 ⇒ 整体以最后一份的结尾结尾。
                _ => return suffix_of(inner),
            };
            match max {
                // 有界 `{m,n}`：匹配文本以 lit 重复 k 次结尾，k ∈ [m,n]（全部候选）。
                // 候选数/长度有上限，超出则放弃后缀门控（其它门控不受影响）。
                Some(m) => {
                    if *m < *min || *m - *min > 8 || (*m as usize).saturating_mul(lit.len()) > 64 {
                        return None;
                    }
                    Some((*min..=*m).map(|k| lit.repeat(k as usize)).collect())
                }
                // 无界 `{m,}` / `+`：至少 1 个 lit ⇒ 必以 lit 结尾。
                None => Some(vec![lit.clone()]),
            }
        }
    }
}

struct Parser<'a> {
    s: &'a [char],
    i: usize,
}

impl<'a> Parser<'a> {
    #[inline]
    fn peek(&self) -> Option<char> {
        self.s.get(self.i).copied()
    }
    #[inline]
    fn peek_at(&self, off: usize) -> Option<char> {
        self.s.get(self.i + off).copied()
    }
    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn parse_alt(&mut self) -> Option<Node> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some('|') {
            self.i += 1;
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            Some(branches.pop().unwrap())
        } else {
            Some(Node::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> Option<Node> {
        let mut items: Vec<Node> = Vec::new();
        loop {
            match self.peek() {
                None | Some('|') | Some(')') => break,
                _ => {}
            }
            let atom = self.parse_atom()?;
            let atom = self.parse_quantifier(atom)?;
            match (items.last_mut(), atom) {
                (Some(Node::Lit(prev)), Node::Lit(more)) => prev.push_str(&more),
                (_, atom) => items.push(atom),
            }
        }
        Some(match items.len() {
            0 => Node::Seq(Vec::new()),
            1 => items.pop().unwrap(),
            _ => Node::Seq(items),
        })
    }

    fn parse_quantifier(&mut self, mut atom: Node) -> Option<Node> {
        loop {
            let (min, max) = match self.peek() {
                Some('*') => {
                    self.i += 1;
                    (0u32, None)
                }
                Some('+') => {
                    self.i += 1;
                    (1u32, None)
                }
                Some('?') => {
                    self.i += 1;
                    (0u32, Some(1u32))
                }
                Some('{') => {
                    self.i += 1;
                    let mut m: u32 = 0;
                    let mut got = false;
                    while let Some(c) = self.peek() {
                        if let Some(d) = c.to_digit(10) {
                            m = m.checked_mul(10)?.checked_add(d)?;
                            got = true;
                            self.i += 1;
                        } else {
                            break;
                        }
                    }
                    if !got {
                        return None;
                    }
                    if self.eat('}') {
                        (m, Some(m))
                    } else if self.eat(',') {
                        if self.eat('}') {
                            (m, None)
                        } else {
                            let mut n: u32 = 0;
                            let mut got2 = false;
                            while let Some(c) = self.peek() {
                                if let Some(d) = c.to_digit(10) {
                                    n = n.checked_mul(10)?.checked_add(d)?;
                                    got2 = true;
                                    self.i += 1;
                                } else {
                                    break;
                                }
                            }
                            if !got2 || !self.eat('}') || n < m {
                                return None;
                            }
                            (m, Some(n))
                        }
                    } else {
                        return None;
                    }
                }
                _ => break,
            };
            // 惰性量词 `*?` / `+?` / `??` / `{m,n}?`
            let _ = self.eat('?');
            atom = Node::Repeat(Box::new(atom), min, max);
            if matches!(self.peek(), Some('*') | Some('+') | Some('?') | Some('{')) {
                // 叠加量词/占有量词（`++`）不在支持范围：整条规则放弃门控。
                return None;
            }
        }
        Some(atom)
    }

    fn parse_atom(&mut self) -> Option<Node> {
        let c = self.peek()?;
        match c {
            '(' => {
                self.i += 1;
                if self.eat('?') {
                    match self.peek() {
                        Some(':') => {
                            self.i += 1;
                            let inner = self.parse_alt()?;
                            if !self.eat(')') {
                                return None;
                            }
                            Some(inner)
                        }
                        Some('=') | Some('!') => {
                            self.i += 1;
                            let _ = self.parse_alt()?;
                            if !self.eat(')') {
                                return None;
                            }
                            Some(Node::Assert)
                        }
                        Some('<') => {
                            self.i += 1;
                            if !matches!(self.peek(), Some('=') | Some('!')) {
                                return None; // 命名捕获组不支持
                            }
                            self.i += 1;
                            let _ = self.parse_alt()?;
                            if !self.eat(')') {
                                return None;
                            }
                            Some(Node::Assert)
                        }
                        _ => None, // 内联 flag / 其它组类型：整条规则放弃门控
                    }
                } else {
                    let inner = self.parse_alt()?;
                    if !self.eat(')') {
                        return None;
                    }
                    Some(inner)
                }
            }
            '[' => self.parse_class(),
            '.' => {
                self.i += 1;
                Some(Node::AnyChar)
            }
            '^' => {
                self.i += 1;
                Some(Node::Assert)
            }
            '$' => {
                self.i += 1;
                Some(Node::AssertEnd)
            }
            '\\' => self.parse_escape(),
            '*' | '+' | '?' | '{' | '}' | ']' => None,
            _ => {
                self.i += 1;
                Some(Node::Lit(c.to_string()))
            }
        }
    }

    fn parse_escape(&mut self) -> Option<Node> {
        self.i += 1; // backslash
        let c = self.peek()?;
        self.i += 1;
        match c {
            'd' | 'D' | 's' | 'S' | 'w' | 'W' => Some(Node::AnyChar),
            'b' | 'B' | 'A' => Some(Node::Assert),
            'z' => Some(Node::AssertEnd),
            'p' | 'P' => {
                if self.peek() == Some('{') {
                    while let Some(x) = self.peek() {
                        self.i += 1;
                        if x == '}' {
                            break;
                        }
                    }
                } else if self.peek().is_some() {
                    self.i += 1;
                }
                Some(Node::AnyChar)
            }
            'x' => {
                if self.peek() == Some('{') {
                    while let Some(x) = self.peek() {
                        self.i += 1;
                        if x == '}' {
                            break;
                        }
                    }
                } else {
                    for _ in 0..2 {
                        if self.peek().is_some() {
                            self.i += 1;
                        }
                    }
                }
                Some(Node::AnyChar)
            }
            'u' | 'U' => {
                if self.peek() == Some('{') {
                    while let Some(x) = self.peek() {
                        self.i += 1;
                        if x == '}' {
                            break;
                        }
                    }
                } else {
                    let n = if c == 'u' { 4 } else { 8 };
                    for _ in 0..n {
                        if self.peek().is_some() {
                            self.i += 1;
                        }
                    }
                }
                Some(Node::AnyChar)
            }
            'n' => Some(Node::Lit("\n".to_string())),
            'r' => Some(Node::Lit("\r".to_string())),
            't' => Some(Node::Lit("\t".to_string())),
            'f' => Some(Node::Lit("\x0c".to_string())),
            'v' => Some(Node::Lit("\x0b".to_string())),
            '0' | '1' | '2' | '3' | '4' | '5' | '6' | '7' | '8' | '9' | 'Q' | 'E' | 'k' => None,
            x if x.is_ascii_alphanumeric() => None,
            x => Some(Node::Lit(x.to_string())),
        }
    }

    fn parse_class(&mut self) -> Option<Node> {
        // self.i 指向 '['；处理可选 '^' 与"首位 ] 为字面量"的规则。
        self.i += 1;
        let _ = self.eat('^');
        let mut first = true;
        loop {
            let c = self.peek()?;
            if c == ']' && !first {
                self.i += 1;
                return Some(Node::AnyChar);
            }
            first = false;
            if c == '\\' {
                self.i += 1;
                let e = self.peek()?;
                self.i += 1;
                match e {
                    'p' | 'P' => {
                        if self.peek() == Some('{') {
                            while let Some(x) = self.peek() {
                                self.i += 1;
                                if x == '}' {
                                    break;
                                }
                            }
                        } else if self.peek().is_some() {
                            self.i += 1;
                        }
                    }
                    'x' => {
                        if self.peek() == Some('{') {
                            while let Some(x) = self.peek() {
                                self.i += 1;
                                if x == '}' {
                                    break;
                                }
                            }
                        } else {
                            for _ in 0..2 {
                                if self.peek().is_some() {
                                    self.i += 1;
                                }
                            }
                        }
                    }
                    'u' | 'U' => {
                        if self.peek() == Some('{') {
                            while let Some(x) = self.peek() {
                                self.i += 1;
                                if x == '}' {
                                    break;
                                }
                            }
                        } else {
                            let n = if e == 'u' { 4 } else { 8 };
                            for _ in 0..n {
                                if self.peek().is_some() {
                                    self.i += 1;
                                }
                            }
                        }
                    }
                    _ => {}
                }
                continue;
            }
            if c == '[' && self.peek_at(1) == Some(':') {
                // POSIX 类 `[:alpha:]`（出现在字符类内部时）。
                self.i += 2;
                while let Some(x) = self.peek() {
                    if x == ':' && self.peek_at(1) == Some(']') {
                        self.i += 2;
                        break;
                    }
                    self.i += 1;
                }
                continue;
            }
            self.i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hints(body: &str) -> Option<RegexHints> {
        RegexHints::analyze(body)
    }

    #[test]
    fn extracts_top_level_literals_and_length() {
        let h = hints(r"^https?:\/\/(?:[a-z]{3,4}\.)?[0-9a-z-]{6,}\.com\/script\/(?=[0-9a-z]{0,29}[A-Z])[0-9A-Za-z]{10,30}\.js$").unwrap();
        assert!(h.all.iter().any(|s| s == ".com/script/"));
        assert!(h.all.iter().any(|s| s == ".js"));
        assert_eq!(h.suffix_any.as_deref(), Some(&[".js".to_string()][..]));
        assert_eq!(h.min_len, 38);
        assert!(h.quick_pass("https://abcdef.com/script/abcdefghijK.js"));
        assert!(!h.quick_pass("https://abcdef.com/script/abcdefghijK.css"));
        assert!(!h.quick_pass("https://abcdef.com/other/abcdefghijK.js"));
    }

    #[test]
    fn generic_scheme_literals_are_dropped() {
        let h = hints(r"^https?:\/\/[a-z]{5,}\.example\/x\.js$").unwrap();
        assert!(!h.all.iter().any(|s| s == "http" || s == "https" || s == "://"));
        assert!(h.all.iter().any(|s| s == ".example/x.js"));
        assert!(h.quick_pass("https://abcde.example/x.js"));
        // 规则本身只匹配 https，但 hints 不得错误拒绝 http（只是更弱）：
        assert!(h.quick_pass("http://abcde.example/x.js"));
    }

    #[test]
    fn alternation_any_of_is_conservative() {
        // any-of 集合：{foo, bar} 至少一个出现。
        let h = hints(r"(?:foo|bar)[0-9]+/").unwrap();
        assert!(h.quick_pass("xx/www/foo123/yy"));
        assert!(h.quick_pass("xx/www/bar9/yy"));
        assert!(!h.quick_pass("xx/www/baz9/yy"));
        // 含包含关系（foo 与 foobar）时丢弃 any 集合，只保留共同必需字面量。
        let h = hints(r"(?:foo|foobar)[0-9]+\/static\/").unwrap();
        assert!(h.any.is_empty());
        assert!(h.all.iter().any(|s| s == "foo"));
        assert!(h.all.iter().any(|s| s == "/static/"));
        assert!(h.quick_pass("xx/foobar7/static/"));
        // 没有任何剩余门控且长度下界不足 ⇒ 整个 hints 为 None（不做无益门控）。
        assert!(hints(r"(?:ab|abc)[0-9]+/").is_none());
        // 含短成员的 any 集合不得因长度过滤而误加强：{ab, bcdef} 保留两个候选。
        let h = hints(r"(?:ab|bcdef)[0-9]+\/tail\/").unwrap();
        assert!(h.any.iter().any(|s| s == &vec!["ab".to_string(), "bcdef".to_string()]));
        assert!(h.quick_pass("xx/ab123/tail/"));
        assert!(h.quick_pass("xx/bcdef123/tail/"));
        assert!(!h.quick_pass("xx/bc123/tail/"));
    }

    #[test]
    fn optional_quantifier_drops_literal_requirement() {
        let h = hints(r"^abc(cd)?ef\/ghij$").unwrap();
        assert!(h.all.iter().any(|s| s == "abc"));
        assert!(h.all.iter().any(|s| s == "ef/ghij"));
        assert!(!h.all.iter().any(|s| s.contains("cd")));
        assert!(h.quick_pass("abcef/ghij"));
        assert!(!h.quick_pass("abcdef/ghi"));
        // `?` 必须是原子的可选：`https?` 不要求 s；`/x?y.js` 中 y 仍必需。
        let h = hints(r"xy?z\.js$").unwrap();
        assert!(h.quick_pass("a/xz.js"));
        assert!(h.quick_pass("a/xyz.js"));
    }

    #[test]
    fn suffix_anchor_only_when_end_anchored() {
        let h = hints(r"\/static\/app\.js$").unwrap();
        assert_eq!(h.suffix_any.as_deref(), Some(&["/static/app.js".to_string()][..]));
        let h = hints(r"static\/app\.js").unwrap();
        assert!(h.suffix_any.is_none());
        // 量词字面量 `d{4,6}$` ⇒ 必以 "abc/d" 结尾（≥4 个 d 的最后一个是 d）。
        let h = hints(r"^abc\/d{4,6}$").unwrap();
        let mut got = h.suffix_any.clone().unwrap();
        got.sort();
        // 串接前缀 `abc/` 不参与后缀（后缀由末尾量词决定）。
        assert_eq!(got, vec!["dddd", "ddddd", "dddddd"]);
        assert!(h.quick_pass("abc/dddd"));
        assert!(h.quick_pass("abc/dddddd"));
        assert!(!h.quick_pass("abc/ddd"));
        // `$` 前是字符类 ⇒ 无法定后缀，但仍保留长度/字面量门控。
        let h = hints(r"^abc\/[0-9]{3}$").unwrap();
        assert!(h.suffix_any.is_none());
        assert_eq!(h.min_len, 7);
        assert!(h.quick_pass("abc/123"));
        assert!(!h.quick_pass("abc/12"));
    }

    #[test]
    fn escaped_and_unicode_escapes_do_not_overconstrain() {
        // \x41 = 'A'，但实现把它当 AnyChar（弱化，安全）。
        let h = hints(r"a\x41b\/cdef").unwrap();
        assert!(h.quick_pass("aqb/cdef"));
        assert!(!h.quick_pass("aqb/cde"));
        // \d 为 AnyChar；\. 为字面量。
        let h = hints(r"^\d{3}\.example\.com\/[a-z]+$").unwrap();
        assert!(h.all.iter().any(|s| s == ".example.com/"));
        assert!(h.quick_pass("123.example.com/abc"));
        // 转义斜杠/冒号可与相邻字面量合并。
        let h = hints(r"^https:\/\/cdn\.example\.com\/[a-z]+\.js$").unwrap();
        assert!(h.all.iter().any(|s| s == "https://cdn.example.com/"));
    }

    #[test]
    fn unsupported_syntax_returns_none() {
        assert!(hints(r"(?i)foo\.js").is_none());
        assert!(hints(r"(?P<name>foo)bar\.js").is_none());
        assert!(hints(r"(?<name>foo)bar\.js").is_none());
        assert!(hints(r"(a)\1\.js").is_none());
        assert!(hints(r"[a-z0-9]+\.js").is_some());
        assert!(hints(r"a{2,1}b").is_none());
        assert!(hints(r"[unclosed").is_none());
        assert!(hints(r"foo(bar").is_none());
    }

    #[test]
    fn lookarounds_are_zero_width() {
        let h = hints(r"^https:\/\/[a-z]{8,}\.example\/[a-z](?=[a-z]*[0-9])[a-z0-9]{5,}\/end$").unwrap();
        assert!(!h.all.iter().any(|s| s == "https://"));
        assert!(h.all.iter().any(|s| s == ".example/"));
        assert!(h.all.iter().any(|s| s == "/end"));
        assert!(h.quick_pass("https://abcdefgh.example/aabcde1/end"));
        assert!(!h.quick_pass("https://abcdefgh.example/aabcde1/other"));
    }

    #[test]
    fn min_len_uses_bytes_and_quantifier_bounds() {
        let h = hints(r"^abc\/d{4,6}$").unwrap();
        assert_eq!(h.min_len, 8);
        assert!(h.quick_pass("abc/dddd"));
        assert!(!h.quick_pass("abc/ddd"));
    }

    #[test]
    fn empty_or_tiny_hints_are_skipped() {
        assert!(hints(r"^https?://").is_none());
        assert!(hints(r"^.{0,10}$").is_none());
    }

    #[test]
    fn suffix_regressions_from_differential_fuzz() {
        // 顶层 alternation：短候选 "bc" 不得被长度过滤丢弃（否则 any-of 被误加强）。
        let h = hints(r"(?:ab|bcdef)$").unwrap();
        assert!(h.quick_pass("ab"));
        assert!(h.quick_pass("bcdef"));
        assert!(!h.quick_pass("abcde"));
        // 串接：`b+` 后接 `a+b$` 的结尾是 "b"，不是 "bab"。
        let h = hints(r"^(?:(b+)(?:a+b))$").unwrap();
        assert!(h.quick_pass("baab"));
        let h = hints(r"^(?:(?:(?:b+(?:.b.b)))*(?:b+(?:(?:[ab]ab)|(?:bcab))))$").unwrap();
        assert!(h.quick_pass("baab"));
        // 两个 alternation 串接：结尾来自后半；"c" 是合法短后缀。
        let h = hints(r"(?:(?:[a-d]|(?:[^c])+)(?:(?:[a-d]c)|(?:bcda)))$").unwrap();
        assert!(h.quick_pass("adab.a.b/c/c.bc"));
    }
}
