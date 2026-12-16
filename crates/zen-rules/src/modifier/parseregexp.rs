//! 修饰符公共工具：正则在修饰符值里的 `/…/` 解析。
//!
//! 对应 Go `rulemodifiers/parseregexp.go`。

use once_cell::sync::Lazy;
use regex::Regex;
use std::sync::Arc;

/// Go: `regexpRegexp = ^/(.+)/i?$`（parseregexp.go:10）。
static REGEXP_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^/(.+)/i?$").expect("静态正则必然可编译"));

/// 解析修饰符里内嵌的正则；输入不像正则时返回 `Ok(None)`。
///
/// Go: `parseRegexp`（parseregexp.go:15）。末尾 `i` 转成 RE2 的 `(?i)` 前缀，
/// 这是 Go 侧为兼容 JS 正则旗标做的显式转换（parseregexp.go:21-26），照搬。
pub fn parse_regexp(s: &str) -> Result<Option<Regex>, String> {
    let Some(caps) = REGEXP_RE.captures(s) else {
        return Ok(None);
    };

    let body = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let body = if s.ends_with('i') {
        format!("(?i){}", body)
    } else {
        body.to_string()
    };

    Regex::new(&body)
        .map(Some)
        .map_err(|e| format!("compile regexp: {}", e))
}

/// 与 [`parse_regexp`] 逐位等价，但编译体走 [`crate::regex_intern::compile_shared`] 共享。
///
/// 供 `$replace`/`$removeparam`/`$cookie`/`$header` 等修饰符使用：正文完全相同的正则
/// （跨规则重复出现，见 `regex_intern.rs` 模块文档的实测数据）只保留一份编译体。
/// 错误文本与 [`parse_regexp`] 逐字相同（`compile regexp: {e}`），解析失败时机不变。
/// `$domain=` 仍用 [`parse_regexp`]（其值结构 `DomainEntryKind::Regexp(Regex)` 是可序列化
/// 公开枚举，本轮不改公开类型）。
pub fn parse_regexp_shared(s: &str) -> Result<Option<Arc<Regex>>, String> {
    let Some(caps) = REGEXP_RE.captures(s) else {
        return Ok(None);
    };

    let body = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let body = if s.ends_with('i') {
        format!("(?i){}", body)
    } else {
        body.to_string()
    };

    crate::regex_intern::compile_shared(&body)
        .map(Some)
        .map_err(|e| format!("compile regexp: {}", e))
}

/// 解析规则正文里的正则（`/…/` 形态），供规则存储层使用。
pub fn compile_rule_regexp(body: &str) -> Result<Regex, String> {
    Regex::new(body).map_err(|e| format!("compile regexp rule: {}", e))
}
