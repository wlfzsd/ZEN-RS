//! scriptlet（`##+js(...)` / `#%#//scriptlet(...)`）规则解析与内置实现。
//!
//! Go 侧来源：
//! * `internal/asset/scriptlet/addrule.go`：四种规则形态与 `trusted-` 前缀校验
//! * `internal/asset/scriptlet/parseargs.go`：AdGuard canonical 与 uBlock Origin 两套
//!   参数表解析（引号/逗号/反斜杠转义语义）
//! * `internal/asset/scriptlet/arglist.go`：参数 JSON 编码成规范形式（例外规则按它比对）
//! * `internal/asset/scriptlet/injector.go`：`bundle.js` + `(()=>{ try{scriptlet(...)}...})()`
//!
//! # 两套实现与覆盖边界
//!
//! **生产注入 = Go 的完整 bundle**：`injector.rs` 把 Go `internal/asset/scriptlet/bundle.js`
//! （68,779 B，sha256 与 Go 仓逐字节一致，见 `assets/scriptlets.js`）原样嵌入，按 Go
//! `scriptlet/injector.go:50-72` 生成 `bundle + (()=>{ try{scriptlet(...)}... })()`。
//! 所以运行时能执行的 scriptlet 就是 bundle 注册表里的
//! [`BUNDLE_SCRIPTLET_NAMES`]（26 个，含 4 个别名）；这是 Go 侧的全集，不需要在 Rust
//! 里逐条重写。未知名字由 `injector.rs` 安全跳过并按规则计数（见
//! `CosmeticInjector::unknown_scriptlet_rule_count`）。
//!
//! **纯 Rust 离线实现 = 10 个**：[`SUPPORTED_SCRIPTLETS`] 仅供单测/诊断的内联注入路径
//! （`CosmeticInjector::assets_for` / `js_for`）使用，其中 4 个名字
//! （`remove-class` / `remove-attr` / `noeval` / `no-window-open-if`）并不在 Go bundle
//! 注册表里。这些实现是“够用”的子集，不是 uBO bundle 的等价移植：
//! `abort-current-inline-script` 用 MutationObserver 删除匹配的内联脚本（uBO 是劫持属性
//! 访问在脚本执行前中止），行为近似但不等价，已在各自函数注释里标注。生产路径不使用它们。

use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashSet;
use std::fmt;
use std::hash::{Hash, Hasher};

/// 已实现的内置 scriptlet 名（uBO 文档名）。
pub const SUPPORTED_SCRIPTLETS: &[&str] = &[
    "abort-on-property-read",
    "abort-on-property-write",
    "abort-current-inline-script",
    "set-constant",
    "remove-class",
    "remove-attr",
    "nowebrtc",
    "noeval",
    "no-window-open-if",
    "no-fetch-if",
];

/// Go `internal/asset/scriptlet/bundle.js` 运行时注册表里的 scriptlet 名（含别名），共 26 个。
///
/// 提取方式（2026-12-09 实测）：bundle.js 末尾的
/// `const rc = new Map([["abort-current-inline-script", ...], ...])` 的字符串键。
/// 生产注入直接执行该 bundle，所以 **这 26 个名字就是 Go 侧运行时支持的全集**；
/// bundle 更新后本表必须同步——
/// [`tests::bundle_registry_matches_go_bundle`] 会从嵌入的 bundle 重新提取并逐项比对，
/// 漂移会直接测试失败。
pub const BUNDLE_SCRIPTLET_NAMES: &[&str] = &[
    "abort-current-inline-script",
    "abort-on-property-read",
    "abort-on-property-write",
    "abort-on-stack-trace",
    "aopr",
    "aopw",
    "aost",
    "json-prune",
    "json-prune-fetch-response",
    "json-prune-xhr-response",
    "no-fetch-if",
    "no-protected-audience",
    "no-topics",
    "no-xhr-if",
    "nowebrtc",
    "nowoif",
    "prevent-addEventListener",
    "prevent-fetch",
    "prevent-setInterval",
    "prevent-setTimeout",
    "prevent-window-open",
    "prevent-xhr",
    "sanitize-clipboard",
    "set-constant",
    "set-local-storage-item",
    "set-session-storage-item",
];

static BUNDLE_SCRIPTLET_SET: Lazy<HashSet<&'static str>> =
    Lazy::new(|| BUNDLE_SCRIPTLET_NAMES.iter().copied().collect());

/// 名字是否在 Go bundle 的运行时注册表里。
///
/// 判据是**精确匹配**（仅去首尾空白）：Go 把参数原样交给 bundle 的
/// `scriptlet(name, ...)`，bundle 用 `Map.has(name)` 精确查找——带 `trusted-` 前缀、
/// 带 `.js` 后缀或大小写不同的名字在 Go 侧同样是 no-op，这里同样判为不支持，
/// 由注入器安全跳过并计数。
pub fn is_bundle_scriptlet(name: &str) -> bool {
    BUNDLE_SCRIPTLET_SET.contains(name.trim())
}

/// scriptlet 规则/参数错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptletError {
    pub message: String,
}

impl ScriptletError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ScriptletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ScriptletError {}

// Go `addrule.go:15` 的 RuleRegex。
static SCRIPTLET_RULE_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:#@?%#//scriptlet)|(?:#@?#\+js)").expect("valid scriptlet rule regex")
});

// Go `addrule.go:17-20`，顺序保持：canonical 主/例外、uBO 主/例外。
static CANONICAL_PRIMARY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(.*)#%#//scriptlet\((.+)\)").expect("valid canonical primary regex")
});
static CANONICAL_EXCEPTION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(.*)#@%#//scriptlet\((.+)\)").expect("valid canonical exception regex")
});
static UBLOCK_PRIMARY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(.*)##\+js\((.+)\)").expect("valid ubo primary regex"));
static UBLOCK_EXCEPTION: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(.*)#@#\+js\((.+)\)").expect("valid ubo exception regex"));

/// 判断一行是否是 scriptlet 规则（对应 Go `scriptlet.RuleRegex`）。
pub fn is_scriptlet_rule(rule: &str) -> bool {
    SCRIPTLET_RULE_REGEX.is_match(rule)
}

/// 一条已解析的 scriptlet 规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedScriptlet {
    /// 逗号分隔的域名模式（可为空 = 全站）。
    pub hostname_patterns: String,
    /// 解码后的参数；`args[0]` 是 scriptlet 名（可能带 `trusted-` 前缀或 `.js` 后缀）。
    pub args: Vec<String>,
    pub exception: bool,
    /// 来自 uBlock Origin 语法（`##+js`）还是 AdGuard canonical 语法（`#%#//scriptlet`）。
    pub ubo: bool,
}

/// 解析 scriptlet 规则。
///
/// 返回 `None` 表示这不是 scriptlet 规则；`Some(Err)` 表示是 scriptlet 语法但解析失败
/// （参数引号不配对、参数表为空等），调用方应计入跳过。
pub fn parse_scriptlet_rule(rule: &str) -> Option<Result<ParsedScriptlet, ScriptletError>> {
    if !is_scriptlet_rule(rule) {
        return None;
    }

    let (hostname_patterns, body, exception, ubo) =
        if let Some(c) = CANONICAL_PRIMARY.captures(rule) {
            (
                c.get(1).map(|m| m.as_str()).unwrap_or("").to_string(),
                c.get(2).map(|m| m.as_str()).unwrap_or("").to_string(),
                false,
                false,
            )
        } else if let Some(c) = CANONICAL_EXCEPTION.captures(rule) {
            (
                c.get(1).map(|m| m.as_str()).unwrap_or("").to_string(),
                c.get(2).map(|m| m.as_str()).unwrap_or("").to_string(),
                true,
                false,
            )
        } else if let Some(c) = UBLOCK_PRIMARY.captures(rule) {
            (
                c.get(1).map(|m| m.as_str()).unwrap_or("").to_string(),
                c.get(2).map(|m| m.as_str()).unwrap_or("").to_string(),
                false,
                true,
            )
        } else if let Some(c) = UBLOCK_EXCEPTION.captures(rule) {
            (
                c.get(1).map(|m| m.as_str()).unwrap_or("").to_string(),
                c.get(2).map(|m| m.as_str()).unwrap_or("").to_string(),
                true,
                true,
            )
        } else {
            return Some(Err(ScriptletError::new(format!(
                "unsupported scriptlet syntax: {rule}"
            ))));
        };

    let args = if ubo {
        parse_ubo_arg_list(&body)
    } else {
        parse_canonical_arg_list(&body)
    };
    match args {
        Ok(args) => Some(Ok(ParsedScriptlet {
            hostname_patterns,
            args,
            exception,
            ubo,
        })),
        Err(e) => Some(Err(e)),
    }
}

/// 解析 AdGuard canonical 参数表：每个参数都必须用同一种引号包起来，逗号分隔。
///
/// 与 Go `parseargs.go:28-60` 一致：反斜杠只转义包裹引号，其余反斜杠原样保留
/// （正则参数 `'/\d+\.\d+/'` 依赖这一点）。
pub fn parse_canonical_arg_list(s: &str) -> Result<Vec<String>, ScriptletError> {
    let bytes = s.as_bytes();
    let mut args: Vec<String> = Vec::new();
    let mut quote: u8 = 0;
    let mut i = skip_whitespace(bytes, 0);

    while i < bytes.len() {
        if !args.is_empty() {
            if bytes[i] != b',' {
                return Err(ScriptletError::new(format!(
                    "expected comma at index {i}"
                )));
            }
            i = skip_whitespace(bytes, i + 1);
        }
        if i == bytes.len() || (bytes[i] != b'\'' && bytes[i] != b'"') {
            return Err(ScriptletError::new(format!(
                "expected quote at index {i}"
            )));
        }
        if quote == 0 {
            quote = bytes[i];
        } else if bytes[i] != quote {
            return Err(ScriptletError::new("inconsistent quote types"));
        }
        let closing = match find_unescaped(bytes, quote, i + 1) {
            Some(c) => c,
            None => {
                return Err(ScriptletError::new(format!(
                    "unclosed argument at index {i}"
                )))
            }
        };
        let decoded = unescape_byte(&s[i + 1..closing], quote);
        args.push(decoded);
        i = skip_whitespace(bytes, closing + 1);
    }

    if args.is_empty() {
        return Err(ScriptletError::new("empty argument list"));
    }
    Ok(args)
}

/// 解析 uBlock Origin 参数表：逗号分隔、可选的单/双/反引号包裹、`\,` 转义逗号。
///
/// 与 Go `parseargs.go:64-112` 一致，包括两个容易忽略的细节：
/// * 引号只有在其闭合引号后紧跟分隔符或行尾时才算“包裹引号”，否则是普通字符；
/// * `"a, "` 会解出末尾一个空参数，`"a,"` 不会。
pub fn parse_ubo_arg_list(s: &str) -> Result<Vec<String>, ScriptletError> {
    let bytes = s.as_bytes();
    let mut args: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        i = skip_whitespace(bytes, i);
        if i == bytes.len() {
            // Go: "a, " 解出 ["a", ""]；"a," 解出 ["a"]。
            if !args.is_empty() {
                args.push(String::new());
            }
            break;
        }
        let start = i;

        let c = bytes[i];
        if c == b'\'' || c == b'"' || c == b'`' {
            if let Some(closing) = find_unescaped(bytes, c, i + 1) {
                let next = skip_whitespace(bytes, closing + 1);
                if next == bytes.len() || bytes[next] == b',' {
                    args.push(unescape_byte(&s[i + 1..closing], c));
                    i = (next + 1).min(bytes.len());
                    continue;
                }
            }
        }

        let (end, next_i) = match find_unescaped(bytes, b',', start) {
            Some(end) => (end, end + 1),
            None => (bytes.len(), bytes.len()),
        };
        i = next_i;
        let mut end = end;
        while end > start && is_whitespace(bytes[end - 1]) {
            end -= 1;
        }
        args.push(unescape_byte(&s[start..end], b','));
    }

    if args.is_empty() {
        return Err(ScriptletError::new("empty argument list"));
    }
    Ok(args)
}

fn is_whitespace(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

fn skip_whitespace(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && is_whitespace(s[i]) {
        i += 1;
    }
    i
}

/// 找第一个未转义的 `c`；转义判定看它前面连续反斜杠的奇偶。
fn find_unescaped(s: &[u8], c: u8, from: usize) -> Option<usize> {
    let mut run = 0usize;
    for (i, &b) in s.iter().enumerate().skip(from) {
        if b == b'\\' {
            run += 1;
        } else if b == c {
            if run % 2 == 0 {
                return Some(i);
            }
            run = 0;
        } else {
            run = 0;
        }
    }
    None
}

/// 去掉转义包裹引号/逗号用的反斜杠，其它反斜杠原样保留（Go `parseargs.go:151-168`）。
fn unescape_byte(s: &str, c: u8) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut run = 0usize;
    for &b in bytes {
        if b == b'\\' {
            run += 1;
            out.push(b);
            continue;
        }
        if b == c && run % 2 == 1 {
            out.pop();
        }
        run = 0;
        out.push(b);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 把参数编码成规范形式（JSON 数组的 inner 部分）；例外规则按它比对。
pub fn encode_args(args: &[String]) -> Result<String, ScriptletError> {
    let mut encoded = Vec::with_capacity(args.len());
    for (i, arg) in args.iter().enumerate() {
        let mut s = serde_json::to_string(arg)
            .map_err(|e| ScriptletError::new(format!("marshal argument {i}: {e}")))?;
        // `</script>` 会提前终止注入的 `<script>`；JSON 允许 `\/`，浏览器也会解回 `/`。
        s = s.replace("</", "<\\/");
        encoded.push(s);
    }
    Ok(encoded.join(","))
}

/// 一条待注入的 scriptlet 调用。相等/哈希只按规范参数串（跨语法/引号风格可比）。
#[derive(Debug, Clone)]
pub struct ScriptletCall {
    pub args: Vec<String>,
    pub canonical: String,
}

impl PartialEq for ScriptletCall {
    fn eq(&self, other: &Self) -> bool {
        self.canonical == other.canonical
    }
}

impl Eq for ScriptletCall {}

impl Hash for ScriptletCall {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.canonical.hash(state);
    }
}

/// 规范名：去空白、去 `trusted-` 前缀、去 `.js` 后缀、转小写。
pub fn normalize_name(name: &str) -> String {
    let trimmed = name.trim();
    let without_trusted = trimmed.strip_prefix("trusted-").unwrap_or(trimmed);
    let without_suffix = without_trusted
        .strip_suffix(".js")
        .or_else(|| without_trusted.strip_suffix(".txt"))
        .unwrap_or(without_trusted);
    without_suffix.to_ascii_lowercase()
}

/// 名字（含 uBO 缩写别名）是否已实现；不带 `trusted-` 前缀才算。
pub fn is_supported(name: &str) -> bool {
    if name.trim().starts_with("trusted-") {
        return false;
    }
    let n = normalize_name(name);
    SUPPORTED_SCRIPTLETS.contains(&n.as_str())
}

/// 生成一条 scriptlet 调用的 JS（一个立即执行函数），未知/未实现的名字返回 `Err`。
pub fn generate_call_js(args: &[String]) -> Result<String, ScriptletError> {
    let name = args
        .first()
        .ok_or_else(|| ScriptletError::new("scriptlet argument list is empty"))?;
    if name.trim().starts_with("trusted-") {
        // 防御: trusted-* 允许执行过滤列表提供的任意代码，本 crate 不内置任何 trusted
        //       实现；未实现就静默不执行是安全的，注入侧会跳过并计数
        // | 依据: zen-desktop/internal/asset/scriptlet/addrule.go:25-26、60-62
        // | 移除: 内置实现里出现明确审计过的 trusted 脚本之后
        return Err(ScriptletError::new(format!(
            "trusted scriptlet is not implemented: {name}"
        )));
    }
    let normalized = normalize_name(name);
    let params = &args[1..];

    match normalized.as_str() {
        "abort-on-property-read" | "aopr" => gen_abort_on_property_read(params),
        "abort-on-property-write" | "aopw" => gen_abort_on_property_write(params),
        "abort-current-inline-script" | "acis" => gen_abort_current_inline_script(params),
        "set-constant" | "sc" => gen_set_constant(params),
        "remove-class" | "rc" => gen_remove_class(params),
        "remove-attr" | "ra" => gen_remove_attr(params),
        "nowebrtc" => Ok(NOWEBRTC.to_string()),
        "noeval" => Ok(NOEVAL.to_string()),
        "no-window-open-if" | "nowoif" => gen_no_window_open_if(params),
        "no-fetch-if" | "nofetch" => gen_no_fetch_if(params),
        other => Err(ScriptletError::new(format!(
            "scriptlet is not implemented: {other}"
        ))),
    }
}

/// 把若干 scriptlet 调用拼成注入用的 `<script>` 内容；返回 (js, 被跳过的名字)。
pub fn generate_injection_js(calls: &[ScriptletCall]) -> (String, Vec<String>) {
    let mut bodies = Vec::new();
    let mut skipped = Vec::new();
    for call in calls {
        match generate_call_js(&call.args) {
            Ok(js) => bodies.push(js),
            Err(_) => {
                if let Some(name) = call.args.first() {
                    skipped.push(name.clone());
                }
            }
        }
    }
    if bodies.is_empty() {
        return (String::new(), skipped);
    }
    let mut out = String::from("(function(){\"use strict\";\n");
    for body in bodies {
        out.push_str(&body);
        out.push('\n');
    }
    out.push_str("})();");
    (out, skipped)
}

// ---------------------------------------------------------------------------
// 参数编码辅助
// ---------------------------------------------------------------------------

/// JS 字符串字面量：JSON 编码后再把 `</` 转义，避免 `</script>` 提前闭合。
fn js_string(s: &str) -> String {
    let mut out = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    out = out.replace("</", "<\\/");
    out
}

fn need_params<'a>(
    params: &'a [String],
    n: usize,
    name: &str,
) -> Result<&'a [String], ScriptletError> {
    if params.len() < n {
        return Err(ScriptletError::new(format!(
            "{name} expects at least {n} argument(s), got {}",
            params.len()
        )));
    }
    Ok(params)
}

/// 生成“把参数当正则或子串”的 JS 片段，变量名由调用方指定。
///
/// uBO 约定 `/re/` 形式为正则（无 flags），其余按子串匹配。
fn pattern_snippet(var_prefix: &str, raw: &str) -> String {
    let p = format!("{var_prefix}P");
    let re = format!("{var_prefix}RE");
    let hit = format!("{var_prefix}HIT");
    let mut s = String::new();
    s.push_str(&format!("var {p}={};\n", js_string(raw)));
    s.push_str(&format!("var {re}=null;\n"));
    s.push_str(&format!(
        "try{{if(/^\\/.*\\/$/.test({p})){{{re}=new RegExp({p}.slice(1,-1),\"i\");}}}}catch(e){{}}\n"
    ));
    s.push_str(&format!(
        "var {hit}=function(s){{if({re}){{try{{return {re}.test(String(s||\"\"));}}catch(e){{return false;}}}}return String(s||\"\").indexOf({p})!==-1;}};\n"
    ));
    s
}

fn property_walk_js(path_js: &str) -> String {
    format!(
        "var __P__={path_js}.split(\".\"),__O__=window;\n\
         for(var __I__=0;__I__<__P__.length-1;__I__++){{try{{__O__=__O__[__P__[__I__]];}}catch(e){{__O__=null;break;}}}}\n\
         if(__O__===null||__O__===undefined){{return;}}\n\
         var __K__=__P__[__P__.length-1];\n"
    )
}

// ---------------------------------------------------------------------------
// 具体 scriptlet（模板用 __X__ 占位符替换，避免 format! 里大量转义大括号）
// ---------------------------------------------------------------------------

fn gen_abort_on_property_read(params: &[String]) -> Result<String, ScriptletError> {
    let params = need_params(params, 1, "abort-on-property-read")?;
    let name_js = js_string(&params[0]);
    let mut js = String::from("(function(){var __N__=");
    js.push_str(&name_js);
    js.push_str(";\n");
    js.push_str(&property_walk_js("__N__"));
    js.push_str(
        "try{Object.defineProperty(__O__,__K__,{configurable:true,get:function(){\
         throw new ReferenceError(\"aborted: \"+__N__);},set:function(){}});}catch(e){}\n})();",
    );
    Ok(js)
}

fn gen_abort_on_property_write(params: &[String]) -> Result<String, ScriptletError> {
    let params = need_params(params, 1, "abort-on-property-write")?;
    let name_js = js_string(&params[0]);
    let mut js = String::from("(function(){var __N__=");
    js.push_str(&name_js);
    js.push_str(";\n");
    js.push_str(&property_walk_js("__N__"));
    js.push_str(
        "try{Object.defineProperty(__O__,__K__,{configurable:true,get:function(){\
         return undefined;},set:function(){throw new ReferenceError(\"aborted write: \"+__N__);}});}catch(e){}\n})();",
    );
    Ok(js)
}

const ACIS_TEMPLATE: &str = r#"(function(){
__PATTERN__
function __KILL__(root){
  try{
    var ss=root.querySelectorAll?root.querySelectorAll("script:not([src])"):[];
    for(var i=0;i<ss.length;i++){
      if(__HIT__(ss[i].textContent||"")){
        ss[i].textContent="";
        if(ss[i].parentNode){ss[i].parentNode.removeChild(ss[i]);}
      }
    }
  }catch(e){}
}
__KILL__(document);
if(window.MutationObserver){
  try{
    var __MO__=new MutationObserver(function(muts){
      for(var i=0;i<muts.length;i++){
        var added=muts[i].addedNodes||[];
        for(var j=0;j<added.length;j++){
          var n=added[j];
          if(n.nodeName==="SCRIPT"&&!n.src){
            if(__HIT__(n.textContent||"")){
              n.textContent="";
              if(n.parentNode){n.parentNode.removeChild(n);}
            }
          }else if(n.querySelectorAll){__KILL__(n);}
        }
      }
    });
    __MO__.observe(document.documentElement||document,{childList:true,subtree:true});
  }catch(e){}
}
})();"#;

fn gen_abort_current_inline_script(params: &[String]) -> Result<String, ScriptletError> {
    let params = need_params(params, 2, "abort-current-inline-script")?;
    // params[0] 是 uBO 的“属性名”（用于更精确的中止）；本实现只按内联脚本内容匹配，
    // 保留该参数不影响参数表校验，近似行为见模块头注释。
    let snippet = pattern_snippet("__acis", &params[1]);
    let js = ACIS_TEMPLATE
        .replace("__PATTERN__", &snippet)
        .replace("__HIT__", "__acisHIT")
        .replace("__KILL__", "__acisKill")
        .replace("__MO__", "__acisMO");
    Ok(js)
}

fn gen_set_constant(params: &[String]) -> Result<String, ScriptletError> {
    let params = need_params(params, 2, "set-constant")?;
    let path_js = js_string(&params[0]);
    let value_js = js_value_expr(&params[1]);
    let mut js = String::from("(function(){var __N__=");
    js.push_str(&path_js);
    js.push_str(";\n");
    js.push_str(&property_walk_js("__N__"));
    js.push_str("var __V__=");
    js.push_str(&value_js);
    js.push_str(";\n");
    js.push_str(
        "try{Object.defineProperty(__O__,__K__,{configurable:true,get:function(){return __V__;},set:function(){}});}catch(e){}\n})();",
    );
    Ok(js)
}

/// uBO `set-constant` 的特殊值：true/false/null/undefined/noopFunc/emptyArr/emptyObj/数字/字符串。
fn js_value_expr(raw: &str) -> String {
    match raw {
        "true" => "true".to_string(),
        "false" => "false".to_string(),
        "null" => "null".to_string(),
        "undefined" => "undefined".to_string(),
        "noopFunc" => "(function(){})".to_string(),
        "emptyArr" => "[]".to_string(),
        "emptyObj" => "({})".to_string(),
        other => {
            if !other.is_empty() && other.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '-') {
                format!("Number({})", js_string(other))
            } else {
                js_string(other)
            }
        }
    }
}

const REMOVE_CLASS_TEMPLATE: &str = r#"(function(){
var __rcSel=__SELECTOR__;
var __rcCls=__CLASS_LIST__;
function __FIX__(root){
  try{
    var els=root.querySelectorAll?root.querySelectorAll(__rcSel):[];
    for(var i=0;i<els.length;i++){
      var el=els[i];
      if(__rcCls.length===0){
        el.removeAttribute("class");
      }else{
        for(var j=0;j<__rcCls.length;j++){el.classList&&el.classList.remove(__rcCls[j]);}
      }
    }
  }catch(e){}
}
__FIX__(document);
if(window.MutationObserver){
  try{
    var __MO__=new MutationObserver(function(muts){
      for(var i=0;i<muts.length;i++){
        var added=muts[i].addedNodes||[];
        for(var j=0;j<added.length;j++){if(added[j].nodeType===1){__FIX__(added[j]);}}
      }
    });
    __MO__.observe(document.documentElement||document,{childList:true,subtree:true,attributes:true,attributeFilter:["class"]});
  }catch(e){}
}
})();"#;

fn gen_remove_class(params: &[String]) -> Result<String, ScriptletError> {
    let params = need_params(params, 1, "remove-class")?;
    let classes: Vec<String> = params[1..].iter().map(|c| js_string(c)).collect();
    Ok(REMOVE_CLASS_TEMPLATE
        .replace("__SELECTOR__", &js_string(&params[0]))
        .replace("__CLASS_LIST__", &format!("[{}]", classes.join(",")))
        .replace("__FIX__", "__rcFix")
        .replace("__MO__", "__rcMO"))
}

const REMOVE_ATTR_TEMPLATE: &str = r#"(function(){
var __raSel=__SELECTOR__;
var __raAttrs=__ATTR_LIST__;
function __FIX__(root){
  try{
    var els=root.querySelectorAll?root.querySelectorAll(__raSel):[];
    for(var i=0;i<els.length;i++){
      for(var j=0;j<__raAttrs.length;j++){els[i].removeAttribute(__raAttrs[j]);}
    }
  }catch(e){}
}
__FIX__(document);
if(window.MutationObserver){
  try{
    var __MO__=new MutationObserver(function(muts){
      for(var i=0;i<muts.length;i++){
        var added=muts[i].addedNodes||[];
        for(var j=0;j<added.length;j++){if(added[j].nodeType===1){__FIX__(added[j]);}}
      }
    });
    __MO__.observe(document.documentElement||document,{childList:true,subtree:true,attributes:true});
  }catch(e){}
}
})();"#;

fn gen_remove_attr(params: &[String]) -> Result<String, ScriptletError> {
    let params = need_params(params, 2, "remove-attr")?;
    let attrs: Vec<String> = params[1..].iter().map(|a| js_string(a)).collect();
    Ok(REMOVE_ATTR_TEMPLATE
        .replace("__SELECTOR__", &js_string(&params[0]))
        .replace("__ATTR_LIST__", &format!("[{}]", attrs.join(",")))
        .replace("__FIX__", "__raFix")
        .replace("__MO__", "__raMO"))
}

const NOWEBRTC: &str = r#"(function(){
var __Bad__=function(){throw new Error("RTCPeerConnection is disabled");};
try{Object.defineProperty(window,"RTCPeerConnection",{configurable:true,get:function(){return __Bad__;},set:function(){}});}catch(e){}
try{Object.defineProperty(window,"webkitRTCPeerConnection",{configurable:true,get:function(){return __Bad__;},set:function(){}});}catch(e){}
})();"#;

const NOEVAL: &str = r#"(function(){
try{window.eval=function(){return undefined;};}catch(e){}
try{window.Function=function(){return function(){};};}catch(e){}
})();"#;

fn gen_no_window_open_if(params: &[String]) -> Result<String, ScriptletError> {
    let params = need_params(params, 1, "no-window-open-if")?;
    let pattern = params[0].as_str();
    let snippet = pattern_snippet("__nowo", pattern);
    let mut js = String::from("(function(){\n");
    js.push_str(&snippet);
    js.push_str(
        "var __orig__=window.open;\
         window.open=function(url){if(arguments.length===0){return null;}\
         if(__nowoHIT(url)){try{console.info(\"zen: window.open blocked\",url);}catch(e){}return null;}\
         return __orig__.apply(window,arguments);};\n})();",
    );
    Ok(js)
}

fn gen_no_fetch_if(params: &[String]) -> Result<String, ScriptletError> {
    let params = need_params(params, 1, "no-fetch-if")?;
    let pattern = params[0].as_str();
    let snippet = pattern_snippet("__nof", pattern);
    let mut js = String::from("(function(){\n");
    js.push_str(&snippet);
    js.push_str(
        "if(typeof window.fetch===\"function\"){var __orig__=window.fetch;\
         window.fetch=function(input,init){var u=(typeof input===\"string\")?input:(input&&input.url)||\"\";\
         if(__nofHIT(u)){return Promise.reject(new Error(\"zen: fetch blocked\"));}\
         return __orig__.apply(window,arguments);};}\n})();",
    );
    Ok(js)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 从嵌入的 Go bundle 重新提取注册表，与 [`BUNDLE_SCRIPTLET_NAMES`] 逐项比对。
    ///
    /// 这是防漂移门禁：只改 bundle 不改常量（或反之）时该测试必须失败。
    #[test]
    fn bundle_registry_matches_go_bundle() {
        const BUNDLE: &[u8] = include_bytes!("../assets/scriptlets.js");
        let text = std::str::from_utf8(BUNDLE).expect("scriptlet bundle 必须是 UTF-8");
        let start = text
            .find(r#"Yr("index")"#)
            .expect("找不到 bundle 注册表起点（bundle.js 结构变了？）");
        let tail = &text[start..];
        let end = tail
            .find("return function(e){if(rc.has(e))")
            .expect("找不到 bundle 注册表终点（bundle.js 结构变了？）");
        let segment = &tail[..end];
        // 正则文本：`\["([A-Za-z0-9\-]+)",` —— 匹配 `["名字",`（值可能是函数或别名）。
        // 注意名字有大小写混合（`prevent-setTimeout` / `prevent-addEventListener`），
        // 早期只写 `[a-z]` 的提取会漏掉这 3 个，导致"注册表 23 个"的错误结论。
        let re = Regex::new("\\[\"([A-Za-z0-9\\-]+)\",").expect("valid registry regex");
        let mut extracted: Vec<&str> = re
            .captures_iter(segment)
            .map(|caps| caps.get(1).expect("capture group 1").as_str())
            .collect();
        extracted.sort_unstable();
        extracted.dedup();

        let mut expected = BUNDLE_SCRIPTLET_NAMES.to_vec();
        expected.sort_unstable();
        assert_eq!(
            extracted, expected,
            "Go bundle 注册表与 BUNDLE_SCRIPTLET_NAMES 不一致（bundle 更新后需同步常量）"
        );
        assert_eq!(expected.len(), 26, "Go bundle 当前有 26 个注册名");
    }

    #[test]
    fn bundle_registry_uses_exact_match_like_go() {
        assert!(is_bundle_scriptlet("set-constant"));
        assert!(is_bundle_scriptlet("  aopr  "));
        assert!(is_bundle_scriptlet("prevent-setTimeout"));
        // Go bundle 精确匹配：trusted- 前缀 / .js 后缀 / 大小写不同都不是 bundle 名字。
        assert!(!is_bundle_scriptlet("trusted-set-constant"));
        assert!(!is_bundle_scriptlet("set-constant.js"));
        assert!(!is_bundle_scriptlet("Set-Constant"));
        // 纯 Rust 离线实现里 bundle 没有的 4 个名字。
        for name in ["remove-class", "remove-attr", "noeval", "no-window-open-if"] {
            assert!(!is_bundle_scriptlet(name), "{name} 不应在 Go bundle 注册表里");
        }
    }
}
