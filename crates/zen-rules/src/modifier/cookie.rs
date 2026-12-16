//! `$cookie[=name]`，对应 Go `rulemodifiers/cookie.go`。
//!
//! - `$cookie`：请求时剥掉全部 `Cookie` 头；响应时给 `Set-Cookie` 补
//!   `Max-Age=0` + 过期 `Expires`（删除 cookie）；
//! - `$cookie=name`：只处理该名字的 cookie；
//! - `$cookie=/re/`：名字匹配正则；
//! - 属性 `maxage=<秒>`、`samesite=<值>` 控制响应侧重写（`maxage=0` 表示只删不改）。

use regex::Regex;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use zen_core::types::{ReqInfo, ResInfo};

use crate::error::RuleError;
use crate::modifier::parseregexp::parse_regexp_shared;

/// 匹配形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CookieKind {
    /// `$cookie`：匹配全部 cookie。
    #[default]
    Generic,
    Exact,
    Regexp,
}

/// `$cookie` 修饰符。
#[derive(Debug, Clone, Default)]
pub struct Cookie {
    kind: CookieKind,
    max_age: i64,
    same_site: String,
    name: String,
    /// 编译体共享（`regex_intern`）：同正文多规则共用一份 `Regex`。
    pattern: Option<Arc<Regex>>,
}

impl Cookie {
    /// Go: `CookieModifier.Parse`（cookie.go:40）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let Some(rest) = modifier.strip_prefix("cookie") else {
            return Err(RuleError::new(modifier, "invalid cookie modifier"));
        };
        if rest.is_empty() {
            return Ok(Self {
                kind: CookieKind::Generic,
                ..Self::default()
            });
        }
        if !rest.starts_with('=') {
            return Err(RuleError::new(modifier, "invalid cookie modifier syntax"));
        }

        let value = &rest[1..];
        if value.is_empty() {
            return Err(RuleError::new(modifier, "empty cookie name"));
        }

        let mut parts = value.split(';');
        let name_spec = parts.next().unwrap_or("").trim();
        let mut modifier_value = Self::default();

        for attr in parts {
            let attr = attr.trim();
            if attr.is_empty() {
                continue;
            }
            let (attr_name, attr_value) = match attr.split_once('=') {
                Some((n, v)) => (n.trim(), v.trim()),
                None => {
                    return Err(RuleError::new(
                        modifier,
                        format!("invalid cookie attribute {:?}", attr),
                    ))
                }
            };
            match attr_name.to_ascii_lowercase().as_str() {
                "maxage" => {
                    let seconds: i64 = attr_value.parse().map_err(|_| {
                        RuleError::new(modifier, format!("invalid maxage {:?}", attr_value))
                    })?;
                    if seconds < 0 {
                        return Err(RuleError::new(
                            modifier,
                            format!("invalid maxage {:?}", attr_value),
                        ));
                    }
                    modifier_value.max_age = seconds;
                }
                "samesite" => {
                    modifier_value.same_site = attr_value.to_string();
                }
                other => {
                    return Err(RuleError::new(
                        modifier,
                        format!("unknown cookie attribute {:?}", other),
                    ))
                }
            }
        }

        if name_spec.is_empty() {
            return Err(RuleError::new(modifier, "empty cookie name"));
        }

        if let Some(re) = parse_regexp_shared(name_spec).map_err(|e| RuleError::new(modifier, e))? {
            modifier_value.kind = CookieKind::Regexp;
            modifier_value.name = re.as_str().to_string();
            modifier_value.pattern = Some(re);
        } else {
            modifier_value.kind = CookieKind::Exact;
            modifier_value.name = name_spec.to_string();
        }

        Ok(modifier_value)
    }

    pub fn kind(&self) -> CookieKind {
        self.kind
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn max_age(&self) -> i64 {
        self.max_age
    }

    pub fn same_site(&self) -> &str {
        &self.same_site
    }

    /// 请求侧是否**有可能**改动（[`Self::modify_req`] 的零分配前置判定）：`max_age != 0` 恒不改
    /// 请求；请求没有 `Cookie` 头（或头值非 ASCII 合法串）时 `cookie_lines` 为空、恒无改动。
    /// 供请求候选集提前剔除无效规则；返回 true 只是"可能"，真正是否删到由 `modify_req` 判。
    pub fn may_modify_req(&self, req: &ReqInfo) -> bool {
        self.max_age == 0
            && req
                .headers
                .get_all("Cookie")
                .iter()
                .any(|v| v.to_str().is_ok())
    }

    /// Go: `CookieModifier.ModifyReq`（cookie.go:120）：按名过滤请求 `Cookie` 头。
    pub fn modify_req(&self, req: &mut ReqInfo) -> bool {
        if self.max_age != 0 {
            return false;
        }

        let cookie_lines: Vec<String> = req
            .headers
            .get_all("Cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
            .collect();
        if cookie_lines.is_empty() {
            return false;
        }

        let mut modified = false;
        let mut output: Vec<String> = Vec::with_capacity(cookie_lines.len());

        for line in cookie_lines {
            let parts: Vec<&str> = line.split(';').collect();
            let mut kept: Vec<&str> = Vec::with_capacity(parts.len());

            for part in &parts {
                let name = match part.split_once('=') {
                    Some((name, _)) => name.trim(),
                    None => part.trim(),
                };
                if self.matches_name(name) {
                    modified = true;
                    continue;
                }
                kept.push(part);
            }

            if kept.len() == parts.len() {
                output.push(line);
                continue;
            }
            if kept.is_empty() {
                continue;
            }
            let rebuilt: Vec<&str> = kept
                .iter()
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .collect();
            output.push(rebuilt.join("; "));
        }

        if !modified {
            return false;
        }

        req.headers.remove("Cookie");
        if !output.is_empty() {
            let joined = output.join("\n");
            if let Ok(value) = http::HeaderValue::from_str(&joined) {
                req.headers.insert("Cookie", value);
            }
        }
        true
    }

    /// Go: `CookieModifier.ModifyRes`（cookie.go:175）：重写命中的 `Set-Cookie`。
    pub fn modify_res(&self, res: &mut ResInfo) -> bool {
        let values: Vec<String> = res
            .headers
            .get_all("Set-Cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
            .collect();
        if values.is_empty() {
            return false;
        }

        let mut modified = false;
        let mut output: Vec<String> = Vec::with_capacity(values.len());

        for value in values {
            let Some(name) = set_cookie_name(&value) else {
                output.push(value);
                continue;
            };
            if !self.matches_name(&name) {
                output.push(value);
                continue;
            }
            output.push(self.rewrite_set_cookie(&value));
            modified = true;
        }

        if !modified {
            return false;
        }

        res.headers.remove("Set-Cookie");
        for line in output {
            if let Ok(value) = http::HeaderValue::from_str(&line) {
                res.headers.append("Set-Cookie", value);
            }
        }
        true
    }

    /// Go: `CookieModifier.Cancels`（cookie.go:230）。
    pub fn cancels(&self, other: &Cookie) -> bool {
        if self.kind == CookieKind::Generic {
            return true;
        }
        if self.kind == CookieKind::Exact {
            return other.kind == CookieKind::Exact && other.name == self.name;
        }
        other.kind == CookieKind::Regexp && other.name == self.name
    }

    fn matches_name(&self, name: &str) -> bool {
        match self.kind {
            CookieKind::Generic => true,
            CookieKind::Exact => name == self.name,
            CookieKind::Regexp => self
                .pattern
                .as_ref()
                .map(|re| re.is_match(name))
                .unwrap_or(false),
        }
    }

    /// Go: `CookieModifier.rewriteSetCookie`（cookie.go:205）。
    fn rewrite_set_cookie(&self, value: &str) -> String {
        let parts: Vec<&str> = value.split(';').collect();
        let mut kept: Vec<String> = Vec::new();

        for attr in parts.iter().skip(1) {
            let attr = attr.trim();
            if attr.is_empty() {
                continue;
            }
            let attr_name = match attr.split_once('=') {
                Some((name, _)) => name.trim().to_ascii_lowercase(),
                None => attr.to_ascii_lowercase(),
            };
            match attr_name.as_str() {
                // max-age/expires 会被重写（cookie.go:215-220）。
                "max-age" | "expires" => continue,
                "samesite" => {
                    if !self.same_site.is_empty() {
                        continue;
                    }
                    kept.push(attr.to_string());
                }
                _ => kept.push(attr.to_string()),
            }
        }

        match self.max_age {
            0 => {
                kept.push("Max-Age=0".to_string());
                kept.push("Expires=Thu, 01 Jan 1970 00:00:00 GMT".to_string());
            }
            seconds => {
                let expires = OffsetDateTime::now_utc() + Duration::seconds(seconds);
                kept.push(format!("Max-Age={}", seconds));
                kept.push(format!("Expires={}", format_http_date(expires)));
            }
        }

        if !self.same_site.is_empty() {
            kept.push(format!("SameSite={}", self.same_site));
        }

        let mut out = parts[0].trim().to_string();
        out.push_str("; ");
        out.push_str(&kept.join("; "));
        out
    }
}

/// 2026-12-17 响应路径优化（P1）：单条响应内多条纯 `$cookie` 规则的批量化改写。
///
/// 原路径每条规则调用 [`Cookie::modify_res`]：克隆全部 `Set-Cookie` 值、逐行取名字、
/// 逐条 `remove("Set-Cookie")` 后整表 append。实测命中 4 条 `$cookie` 规则时相对单条
/// 规则多耗约 17 µs/响应（约 5.8 µs/规则），主要来自重复克隆与整表重建。
///
/// 本批处理在首条纯 cookie 规则前对 `Set-Cookie` 做**一次**快照（只取 UTF-8 合法行，
/// 与 `Cookie::modify_res` 同口径），随后按规则顺序原地更新命中的字符串；**每条规则
/// 改写后立即按 `HeaderValue::from_str` 校验并丢弃非法行**（与旧实现每规则 remove+append
/// 的时序一致：后续规则看不到被丢弃的行，`applied`/`rule_sources` 也不计入已丢弃行）；
/// 全部规则结束后一次性回写。语义与逐条 `modify_res` 逐字节一致：
/// - 无任何规则命中 ⇒ 不触碰头（含非法 UTF-8 行原样保留，同原 `values.is_empty()` 早退）；
/// - 有规则命中 ⇒ 移除全部 `Set-Cookie` 后仅按原顺序回写仍合法的行（非法行随原实现丢弃）；
/// - 名字在 `capture` 时算一次；`rewrite_set_cookie` **不改首段 cookie 名**，
///   故后续规则复用缓存名等价于原实现每轮重新 `set_cookie_name`；
/// - 多条规则按原 `primary` 顺序串行作用于同一字符串，属性覆盖顺序不变；某条规则的
///   改写若非法，该行在该规则后即被移除，后续同名规则不再看到它（B1 回归：
///   `invalid_then_repair_samesite` / `invalid_then_reapply_still_invalid`）。
pub(crate) struct CookieBatch {
    /// 合法 UTF-8 的 Set-Cookie 行（顺序同 `headers.get_all("Set-Cookie")`）。
    values: Vec<String>,
    /// 与 `values` 等长：每行的 cookie 名（无 `=` 为 None，永不匹配）。
    names: Vec<Option<String>>,
    /// 是否有任一规则命中（原 `modified`）；为 false 时 flush 不做任何事。
    touched: bool,
}

impl CookieBatch {
    /// 对当前响应的 `Set-Cookie` 做一次快照（只在纯 cookie 规则前调用）。
    pub(crate) fn capture(res: &ResInfo) -> Self {
        let values: Vec<String> = res
            .headers
            .get_all("Set-Cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
            .collect();
        let names: Vec<Option<String>> = values.iter().map(|v| set_cookie_name(v)).collect();
        Self {
            values,
            names,
            touched: false,
        }
    }

    /// 应用一条纯 `Cookie` 动作；返回值＝原 `Cookie::modify_res` 的 `modified`
    /// （任一当时仍存活的合法 Set-Cookie 名字命中即 true，与字符串是否真的变化无关；
    /// 若改写结果不是合法 `HeaderValue`，该行在本规则后立即丢弃，与旧逐规则时序一致）。
    pub(crate) fn apply(&mut self, cookie: &Cookie) -> bool {
        let mut modified = false;
        let mut i = 0;
        while i < self.values.len() {
            let Some(name) = self.names[i].as_deref() else {
                i += 1;
                continue;
            };
            if !cookie.matches_name(name) {
                i += 1;
                continue;
            }
            let rewritten = cookie.rewrite_set_cookie(&self.values[i]);
            modified = true;
            if http::HeaderValue::from_str(&rewritten).is_ok() {
                self.values[i] = rewritten;
                i += 1;
            } else {
                // 2026-12-17 B1 修复：旧 `Cookie::modify_res` 在每条规则后整表重建、
                // 用 `HeaderValue::from_str` 过滤非法行；批处理必须同样在每条规则后
                // 立即丢弃，否则后续同名规则会看到并修复旧实现已丢弃的行。
                self.values.remove(i);
                self.names.remove(i);
            }
        }
        if modified {
            self.touched = true;
        }
        modified
    }

    /// 一次性回写（仅当有规则命中时；替换原逐规则 remove+append 整表重建）。
    pub(crate) fn flush(self, res: &mut ResInfo) {
        if !self.touched {
            return;
        }
        res.headers.remove("Set-Cookie");
        for line in self.values {
            if let Ok(value) = http::HeaderValue::from_str(&line) {
                res.headers.append("Set-Cookie", value);
            }
        }
    }
}

/// 取 `Set-Cookie` 的 cookie 名；没有 `=` 时返回 `None`。
fn set_cookie_name(value: &str) -> Option<String> {
    let before_semicolon = value.split(';').next().unwrap_or("");
    let (name, _) = before_semicolon.split_once('=')?;
    Some(name.trim().to_string())
}

/// 2026-12-16 `$cookie` 名字反查索引（只读 helper）：收集请求 `Cookie` 头里出现的全部 cookie 名。
///
/// 口径与 [`Cookie::modify_req`] 完全一致：只读 `to_str()` 合法的 `Cookie` 头行；每行按 `;`
/// 切段，名字取首个 `=` 之前（无 `=` 则整段）并 `trim()`；空名字不收集（精确名规则不会命中
/// 空名，`parse` 也不接受空名字）。返回借用切片，零分配；是否真正应用仍由完整
/// `prefilter`/`modify_req` 复核。
pub(crate) fn request_cookie_names<'a>(req: &'a ReqInfo, out: &mut Vec<&'a str>) {
    out.clear();
    for value in req.headers.get_all("Cookie").iter() {
        let Ok(line) = value.to_str() else {
            continue;
        };
        for part in line.split(';') {
            let name = match part.split_once('=') {
                Some((name, _)) => name.trim(),
                None => part.trim(),
            };
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
}

/// 2026-12-16 `$cookie` 名字反查索引（只读 helper）：收集响应全部 `Set-Cookie` 行里的 cookie 名。
///
/// 与 [`Cookie::modify_res`] 的 `set_cookie_name` 同口径：只读 `to_str()` 合法的行；取分号前
/// 首段、首个 `=` 之前的名字并 `trim()`；无 `=` 的行无名（`modify_res` 也不会改写它）。
pub(crate) fn response_cookie_names<'a>(res: &'a ResInfo, out: &mut Vec<&'a str>) {
    out.clear();
    for value in res.headers.get_all("Set-Cookie").iter() {
        let Ok(line) = value.to_str() else {
            continue;
        };
        let before_semicolon = line.split(';').next().unwrap_or("");
        if let Some((name, _)) = before_semicolon.split_once('=') {
            let name = name.trim();
            if !name.is_empty() {
                out.push(name);
            }
        }
    }
}

/// 生成 HTTP 日期格式（`Thu, 01 Jan 1970 00:00:00 GMT`）。
fn format_http_date(value: OffsetDateTime) -> String {
    let weekday = match value.weekday() {
        time::Weekday::Monday => "Mon",
        time::Weekday::Tuesday => "Tue",
        time::Weekday::Wednesday => "Wed",
        time::Weekday::Thursday => "Thu",
        time::Weekday::Friday => "Fri",
        time::Weekday::Saturday => "Sat",
        time::Weekday::Sunday => "Sun",
    };
    let month = match value.month() {
        time::Month::January => "Jan",
        time::Month::February => "Feb",
        time::Month::March => "Mar",
        time::Month::April => "Apr",
        time::Month::May => "May",
        time::Month::June => "Jun",
        time::Month::July => "Jul",
        time::Month::August => "Aug",
        time::Month::September => "Sep",
        time::Month::October => "Oct",
        time::Month::November => "Nov",
        time::Month::December => "Dec",
    };
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        weekday,
        value.day(),
        month,
        value.year(),
        value.hour(),
        value.minute(),
        value.second()
    )
}

#[cfg(test)]
mod cookie_name_extract_tests {
    use super::*;
    use http::HeaderValue;
    use zen_core::types::ReqInfo;

    fn request_names(lines: &[&str]) -> Vec<String> {
        let mut req = ReqInfo::new(http::Method::GET, "https://example.com/");
        for line in lines {
            req.headers
                .append("Cookie", HeaderValue::from_str(line).unwrap());
        }
        let mut out = Vec::new();
        request_cookie_names(&req, &mut out);
        out.into_iter().map(str::to_string).collect()
    }

    fn response_names(lines: &[&str]) -> Vec<String> {
        let mut res = ResInfo::new(200);
        for line in lines {
            res.headers
                .append("Set-Cookie", HeaderValue::from_str(line).unwrap());
        }
        let mut out = Vec::new();
        response_cookie_names(&res, &mut out);
        out.into_iter().map(str::to_string).collect()
    }

    #[test]
    fn request_names_follow_modify_req_parsing() {
        assert_eq!(
            request_names(&["a=1; b=2; c; =x; d = 3; e=4=5"]),
            vec!["a", "b", "c", "d", "e"]
        );
        assert_eq!(request_names(&["  a = 1 ;\tb=2"]), vec!["a", "b"]);
        assert_eq!(request_names(&[]), Vec::<String>::new());
        assert_eq!(request_names(&["; ;"]), Vec::<String>::new());
        // 多行 Cookie：两行都收集（modify_req 也是逐行 `get_all` 处理）。
        assert_eq!(request_names(&["a=1", "b=2; c=3"]), vec!["a", "b", "c"]);
    }

    #[test]
    fn response_names_follow_set_cookie_name() {
        let lines = [
            "sid=abc; Path=/; HttpOnly",
            "tracker=1; Domain=.example.com",
            "noeq",
            " lead =  x ; Secure",
            "empty=",
            "a=b=c; x=y",
            "=novalue",
        ];
        let mut res = ResInfo::new(200);
        for line in lines {
            res.headers
                .append("Set-Cookie", HeaderValue::from_str(line).unwrap());
        }
        let mut out = Vec::new();
        response_cookie_names(&res, &mut out);
        let expected: Vec<String> = lines
            .iter()
            .filter_map(|line| set_cookie_name(line))
            .filter(|name| !name.is_empty())
            .collect();
        assert_eq!(out, expected);
        assert_eq!(
            out,
            vec!["sid", "tracker", "lead", "empty", "a"],
            "名字口径应与 modify_res 的 set_cookie_name 同源"
        );
    }
}
