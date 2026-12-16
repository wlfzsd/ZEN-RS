//! 过滤列表指令：`!#include` 递归展开、`!#if` / `!#else` / `!#endif` 条件块。
//!
//! Go 侧来源：
//! * `internal/filter/filter.go:100-105`（`includeMaxDepth = 20`、`maxRuleLength = 1<<20`）
//! * `internal/filter/filter.go:219-243`（逐行扫描、先处理 `!#include` 再交给规则解析器）
//! * `internal/filter/include.go:9-44`（相对/绝对 include 解析、跨域 include 拒绝）
//! * `internal/filter/directives.go:30-193`（条件块状态机与条件表达式）
//!
//! # 与 Go 的一致性
//!
//! Go 生产侧 `internal/filter/filter.go:244-257` 已逐行调用 `dirs.skip`（`filter.go:251`）：
//! `!#if` 条件块为假的分支整体跳过，分支内的规则与 `!#include` 都不生效
//! （接线提交 `78c0490` / issue #818；更早版本确曾把 `!#if` 当普通注释忽略）。
//! 本文件的 `skip` 语义与 Go 生产侧一致：`scan_stream` 先过指令状态机再进规则解析器。
//!
//! 对拍镜像锚点：`internal/networkrules/zz_directives_mirror_test.go`（逐行镜像
//! `directives.go` 的 skip 判定）；`zz_parity_harness_test.go` 用它装载，保证 Go 侧
//! 对拍装置与生产同一口径（2026-12-11 实测 `DIRECTIVES_SKIPPED=15955`）。

use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{HashSet, VecDeque};
use std::fmt;
use url::Url;

/// `!#include` 最大递归深度（Go: `internal/filter/filter.go:100`）。
pub const MAX_INCLUDE_DEPTH: usize = 20;

/// 单行最大字节数；超过则停止解析该流剩余行（Go: `internal/filter/filter.go:105`，
/// `bufio.Scanner` 的 `ErrTooLong` 分支 `filter.go:246-255`）。
///
/// 超长行是**确定性**错误：重下同一份列表还会在同一字节处截断，所以 Go 不允许它
/// 被误判成“流中断”（`Truncated`）。
pub const MAX_RULE_LENGTH: usize = 1 << 20;

/// 条件表达式括号/取反嵌套上限（Go: `internal/filter/directives.go:100`）。
pub const MAX_CONDITION_DEPTH: usize = 32;

static IGNORE_LINE_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^(?:!|\[|#[^#%@$\n])").expect("valid ignore regex"));

/// Zen 在 `!#if` 条件里声明自己支持的产品/平台标识。
///
/// 只有 `adguard` 为真（Go: `internal/filter/directives.go:9-30`）：
/// AdGuard 语法的规则 Zen 基本都能解析，而各平台专有规则依赖 Zen 没有的
/// `$redirect` / `$replace` / HTML 过滤能力，声明成那些平台反而会丢掉能跑的规则。
pub fn declared(id: &str) -> bool {
    id == "adguard"
}

/// 条件表达式解析错误。`offset` 是出错处的字节偏移（与 Go 的报错位置一致）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionError {
    pub message: &'static str,
    pub offset: usize,
}

impl fmt::Display for ConditionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "condition error at offset {}: {}", self.offset, self.message)
    }
}

impl std::error::Error for ConditionError {}

struct CondParser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> CondParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s: s.as_bytes(),
            i: 0,
            depth: 0,
        }
    }

    fn err(&self, message: &'static str) -> ConditionError {
        ConditionError {
            message,
            offset: self.i,
        }
    }

    fn parse_or(&mut self) -> Result<bool, ConditionError> {
        let mut v = self.parse_and()?;
        while self.consume(b"||") {
            let r = self.parse_and()?;
            v = v || r;
        }
        Ok(v)
    }

    fn parse_and(&mut self) -> Result<bool, ConditionError> {
        let mut v = self.parse_unary()?;
        while self.consume(b"&&") {
            let r = self.parse_unary()?;
            v = v && r;
        }
        Ok(v)
    }

    fn parse_unary(&mut self) -> Result<bool, ConditionError> {
        self.depth += 1;
        if self.depth > MAX_CONDITION_DEPTH {
            self.depth -= 1;
            return Err(self.err("nested too deep"));
        }
        let result = if self.consume(b"!") {
            Ok(!self.parse_unary()?)
        } else if self.consume(b"(") {
            let v = self.parse_or()?;
            if !self.consume(b")") {
                Err(self.err("missing )"))
            } else {
                Ok(v)
            }
        } else {
            self.skip_spaces();
            let start = self.i;
            while self.i < self.s.len() && is_ident_byte(self.s[self.i]) {
                self.i += 1;
            }
            if self.i == start {
                Err(self.err("expected identifier"))
            } else {
                let ident = std::str::from_utf8(&self.s[start..self.i]).unwrap_or("");
                Ok(declared(ident))
            }
        };
        self.depth -= 1;
        result
    }

    fn skip_spaces(&mut self) {
        while self.i < self.s.len() && (self.s[self.i] == b' ' || self.s[self.i] == b'\t') {
            self.i += 1;
        }
    }

    fn consume(&mut self, tok: &[u8]) -> bool {
        self.skip_spaces();
        if self.s[self.i..].starts_with(tok) {
            self.i += tok.len();
            true
        } else {
            false
        }
    }
}

fn is_ident_byte(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

/// 求值一条 `!#if` 后面的条件表达式。
///
/// 文法（Go: `internal/filter/directives.go:102-174`）：
///
/// ```text
/// or    = and { "||" and }
/// and   = unary { "&&" unary }
/// unary = "!" unary | "(" or ")" | identifier
/// ```
///
/// 只有 [`declared`] 认识的标识符为真，其它标识符一律为假；语法错误返回
/// [`ConditionError`]（调用方按“条件为假”处理，即 `!#else` 生效，与 Go 一致）。
pub fn eval_condition(expr: &str) -> Result<bool, ConditionError> {
    let mut p = CondParser::new(expr);
    let v = p.parse_or()?;
    p.skip_spaces();
    if p.i < p.s.len() {
        return Err(ConditionError {
            message: "unexpected trailing input",
            offset: p.i,
        });
    }
    Ok(v)
}

/// 判断行是否以指令名开头；指令名后面紧跟标识符字符时不算指令
/// （避免把 `!#iframe` 这种注释当成 `!#if`）。
fn strip_directive<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(name)?;
    match rest.as_bytes().first() {
        None => Some(rest),
        Some(&b) if is_ident_byte(b) => None,
        _ => Some(rest),
    }
}

/// 判断一行是否是“注释/列表头”，对应 Go `ignoreLineRegex`（`filter.go:68`）：
/// 以 `!`、`[` 开头，或以 `#` 开头且第二个字符不是 `#`/`%`/`@`/`$`。
///
/// 后一条是刻意排除：`##`（元素隐藏）、`#%#`（scriptlet/JS）、`#@#`、`#$#` 都是规则开头。
pub fn is_ignored_line(line: &str) -> bool {
    IGNORE_LINE_REGEX.is_match(line)
}

/// 单个列表流的 `!#if/!#else/!#endif` 状态机（Go: `internal/filter/directives.go:36-87`）。
///
/// 计数语义：`applied_blocks` 是“条件为真且父链全真”的已开块数；`skipped_blocks`
/// 是最外层为假块及其内部所有嵌套块的数量。当前行生效当且仅当 `skipped_blocks == 0`。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DirectiveState {
    applied_blocks: usize,
    skipped_blocks: usize,
}

impl DirectiveState {
    pub fn new() -> Self {
        Self::default()
    }

    /// 判断当前行是否必须跳过；指令行本身恒返回 `true`。
    ///
    /// 条件表达式写坏时返回错误，但该块按“假”处理（`!#else` 分支生效），
    /// 且错误在跳过的父块里也要上报 —— 与 Go `directives.go:47-60` 一致。
    pub fn skip_line(&mut self, line: &str) -> (bool, Option<ConditionError>) {
        if let Some(rest) = strip_directive(line, "!#if") {
            let mut cond_err = None;
            let v = match eval_condition(rest) {
                Ok(v) => v,
                Err(e) => {
                    cond_err = Some(e);
                    false
                }
            };
            if self.skipped_blocks > 0 || !v {
                self.skipped_blocks += 1;
            } else {
                self.applied_blocks += 1;
            }
            return (true, cond_err);
        }

        if let Some(_rest) = strip_directive(line, "!#else") {
            match self.skipped_blocks {
                1 => {
                    // 最内层块是被判假的那个：父链为真，else 分支生效。
                    self.skipped_blocks = 0;
                    self.applied_blocks += 1;
                }
                0 if self.applied_blocks > 0 => {
                    self.applied_blocks -= 1;
                    self.skipped_blocks = 1;
                }
                // 父块被跳过（else 也跳过）或没有打开的块：什么也不做。
                _ => {}
            }
            return (true, None);
        }

        if strip_directive(line, "!#endif").is_some() {
            if self.skipped_blocks > 0 {
                self.skipped_blocks -= 1;
            } else if self.applied_blocks > 0 {
                self.applied_blocks -= 1;
            }
            return (true, None);
        }

        (self.skipped_blocks > 0, None)
    }

    /// 尚未被 `!#endif` 关闭的块数（诊断用）。
    pub fn open_blocks(&self) -> usize {
        self.applied_blocks + self.skipped_blocks
    }
}

/// `!#include` 解析错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludeError {
    pub message: String,
}

impl fmt::Display for IncludeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for IncludeError {}

/// 解析 `!#include` 后面的目标（Go: `internal/filter/include.go:9-44`）。
///
/// * 空目标 → 错误；
/// * 绝对 URL 且与当前列表**跨域**（主机名或显式端口不同）→ 错误；
/// * 相对路径 → 以当前列表 URL 为基准解析。
///
/// 注意 Go 的 `sameHost` 只比 `URL.Host`（含端口、不含 scheme），所以同主机上
/// `https` 列表 include 一个 `http` 地址是允许的，这里保持一致。
pub fn resolve_include(base: Option<&Url>, after: &str) -> Result<String, IncludeError> {
    let target = after.trim();
    if target.is_empty() {
        return Err(IncludeError {
            message: "empty !#include".to_string(),
        });
    }
    // 只有带 scheme 的才是绝对 URL（Go `URL.IsAbs()` 只看 scheme）。相对地址
    // （`child.txt`、`/x.txt`、`//host/x`）交给 `base.join`，不能先 `Url::parse`。
    if let Ok(absolute) = Url::parse(target) {
        if !absolute.scheme().is_empty() {
            if let Some(base) = base {
                if !same_host(base, &absolute) {
                    return Err(IncludeError {
                        message: format!(
                            "forbidden cross-origin include {absolute:?} with base {base:?}"
                        ),
                    });
                }
            }
            return Ok(absolute.to_string());
        }
    }

    let base = base.ok_or_else(|| IncludeError {
        message: format!("{target:?} is relative but base url is empty"),
    })?;
    let resolved = base.join(target).map_err(|e| IncludeError {
        message: format!("resolve {target:?} with base {base:?}: {e}"),
    })?;
    Ok(resolved.to_string())
}

/// 比较两个 URL 的主机部分是否相同（大小写不敏感，显式端口参与比较）。
fn same_host(a: &Url, b: &Url) -> bool {
    fn host_key(u: &Url) -> String {
        match (u.host_str(), u.port()) {
            (Some(h), Some(p)) => format!("{}:{}", h.to_ascii_lowercase(), p),
            (Some(h), None) => h.to_ascii_lowercase(),
            (None, _) => String::new(),
        }
    }
    host_key(a) == host_key(b)
}

/// 一次 include 去重/深度判定的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncludeVisit {
    /// 首次访问，可以抓取。
    New,
    /// 已经抓过（同一列表被两处 include，或环形 include），跳过且不算失败。
    Duplicate,
    /// 超过 [`MAX_INCLUDE_DEPTH`]。
    TooDeep,
}

/// `!#include` 访问表：负责去重与深度限制（Go: `filter.go:165-206`）。
#[derive(Debug, Default, Clone)]
pub struct IncludePlan {
    visited: HashSet<String>,
}

impl IncludePlan {
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一次访问。深度检查先于去重（与 Go `filter.go:184-206` 的顺序一致）。
    pub fn visit(&mut self, url: &str, depth: usize) -> IncludeVisit {
        if depth > MAX_INCLUDE_DEPTH {
            return IncludeVisit::TooDeep;
        }
        if !self.visited.insert(url.to_string()) {
            return IncludeVisit::Duplicate;
        }
        IncludeVisit::New
    }

    pub fn visited_count(&self) -> usize {
        self.visited.len()
    }
}

/// 扫描结果里的一条 `!#include`。
#[derive(Debug, Clone)]
pub struct ScannedInclude {
    /// 指令后面的原始文本（trim 后）。
    pub raw: String,
    /// 解析后的绝对 URL；跨域/空目标/非法 URL 时是错误。
    pub resolved: Result<String, IncludeError>,
}

/// 单个列表流的扫描结果。
#[derive(Debug, Default, Clone)]
pub struct StreamScan {
    /// 需要交给规则解析器的行（已 trim、已剔除注释/指令/被跳过分支）。
    pub kept: Vec<RuleLine>,
    /// 需要递归抓取的 include 指令。
    pub includes: Vec<ScannedInclude>,
    /// `!#if` 条件表达式错误（该块按假处理）。
    pub condition_errors: Vec<ConditionError>,
    /// 出现超过 [`MAX_RULE_LENGTH`] 的行：剩余行已停止解析（Go `ErrTooLong` 语义）。
    pub oversized: bool,
    /// 流结束时仍未闭合的 `!#if` 块数（诊断用）。
    pub open_blocks: usize,
}

/// 待解析的一条规则行（带 1 基行号，报错日志要能定位到列表里的位置）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleLine {
    pub text: String,
    pub line_no: usize,
}

/// 扫描一份过滤列表文本：应用条件指令、收集 include、返回待解析规则行。
///
/// `base` 是当前列表自身的 URL，用于解析相对 `!#include`；同步解析（`add_list_text`）
/// 没有来源 URL，传 `None` 时相对 include 会记录为错误。
///
/// 处理顺序与 Go 的差异：Go 先把 `!#include` 当普通行处理、完全不看条件块
/// （`directives.go` 是死代码）；这里先过条件块再判断 include，否则被跳过分支里的
/// include 仍会被抓取，条件块等于形同虚设。
pub fn scan_stream(text: &str, base: Option<&Url>) -> StreamScan {
    let mut out = StreamScan::default();
    let mut state = DirectiveState::new();

    for (idx, raw_line) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        // Go 的 bufio.ScanLines 会丢掉行尾 `\r`；这里显式剥掉再 trim。
        let line = raw_line.trim();
        let raw_len = raw_line.trim_end_matches('\r').len();

        // 超长行：Go 用 bufio.Scanner 的 max token 判定，命中后整个流剩余行不再解析。
        if raw_len > MAX_RULE_LENGTH {
            out.oversized = true;
            break;
        }

        let (skip, cond_err) = state.skip_line(line);
        if let Some(err) = cond_err {
            out.condition_errors.push(err);
        }
        if skip {
            continue;
        }

        if let Some(after) = line.strip_prefix("!#include") {
            if let Some(err) = include_boundary_error(after) {
                out.includes.push(ScannedInclude {
                    raw: after.trim().to_string(),
                    resolved: Err(err),
                });
                continue;
            }
            out.includes.push(ScannedInclude {
                raw: after.trim().to_string(),
                resolved: resolve_include(base, after),
            });
            continue;
        }

        if line.is_empty() || is_ignored_line(line) {
            continue;
        }
        out.kept.push(RuleLine {
            text: line.to_string(),
            line_no,
        });
    }

    out.open_blocks = state.open_blocks();
    out
}

/// Go 的 `strings.CutPrefix(line, "!#include")` 不要求后面是空白，所以
/// `!#included` 也会被当成 include。这里保持同样（宽松）的识别，但把紧跟标识符
/// 字符的情况当语法错误报出来，避免把注释行误抓成 URL。
fn include_boundary_error(after: &str) -> Option<IncludeError> {
    if let Some(c) = after.chars().next() {
        if c.is_ascii_alphanumeric() || c == '_' {
            return Some(IncludeError {
                message: format!("malformed !#include directive: !#include{after}"),
            });
        }
    }
    None
}

/// 同步展开：给定根列表 URL 和一个同步抓取闭包，返回每条流的解析后行。
///
/// 用途：`directives_test` 的 include/深度/去重断言，以及调用方已经拿到字节、
/// 不想再走 [`crate::list_store::ListStore`] 的场景。引擎的异步路径复用
/// [`scan_stream`] + [`IncludePlan`]，两者共享同一套去重/深度语义。
#[derive(Debug, Clone)]
pub struct ExpandedStream {
    pub url: String,
    /// 该流里通过条件块过滤后、待解析的规则行。
    pub lines: Vec<RuleLine>,
    /// 该流里出现的 include 条数（含重复/失败）。
    pub include_count: usize,
}

/// 同步展开的统计与错误。
#[derive(Debug, Default, Clone)]
pub struct ExpansionReport {
    pub streams: usize,
    pub duplicates: usize,
    pub too_deep: Vec<String>,
    /// (出错时所在流 URL, 错误描述)
    pub errors: Vec<(String, String)>,
    pub condition_errors: usize,
    pub oversized_streams: usize,
}

/// 同步展开根列表及其 `!#include` 子列表。
///
/// `fetch` 返回字节或错误字符串（错误只影响该流，不影响其它流，与 Go 一致）。
pub fn expand_includes_sync<F>(
    root_url: &str,
    mut fetch: F,
) -> (Vec<ExpandedStream>, ExpansionReport)
where
    F: FnMut(&str) -> Result<Vec<u8>, String>,
{
    let mut plan = IncludePlan::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    queue.push_back((root_url.to_string(), 0));

    let mut streams = Vec::new();
    let mut report = ExpansionReport::default();

    while let Some((url, depth)) = queue.pop_front() {
        match plan.visit(&url, depth) {
            IncludeVisit::Duplicate => {
                report.duplicates += 1;
                continue;
            }
            IncludeVisit::TooDeep => {
                report.too_deep.push(url);
                continue;
            }
            IncludeVisit::New => {}
        }

        let bytes = match fetch(&url) {
            Ok(b) => b,
            Err(e) => {
                report.errors.push((url, e));
                continue;
            }
        };
        let decoded = String::from_utf8_lossy(&bytes).into_owned();
        // 去 BOM（docs/BUGS.md BUG-10）：`!#include` 子列表同样可能带 BOM。
        let text = zen_core::strip_bom(&decoded).to_string();
        let base = Url::parse(&url).ok();
        let scan = scan_stream(&text, base.as_ref());

        report.streams += 1;
        report.condition_errors += scan.condition_errors.len();
        if scan.oversized {
            report.oversized_streams += 1;
        }

        let include_count = scan.includes.len();
        for inc in &scan.includes {
            match &inc.resolved {
                Ok(target) => queue.push_back((target.clone(), depth + 1)),
                Err(e) => report
                    .errors
                    .push((url.clone(), format!("resolve include {:?}: {e}", inc.raw))),
            }
        }

        streams.push(ExpandedStream {
            url,
            lines: scan.kept,
            include_count,
        });
    }

    (streams, report)
}
