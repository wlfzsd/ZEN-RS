//! `$replace=`，对应 Go `rulemodifiers/replace.go`。
//!
//! 值形态 `/regexp/replacement/flags`，flags 支持 `i`/`s`/`m`（`g` 无意义、忽略）。
//! replacement 用 JS 风格的 `$&`、`$1`、`$$` 等引用，解析期转换成 Rust `regex` 的
//! `${n}` 模板（Go 侧转成 `text/template`/`Expand` 模板，见 replace.go:180+）。

use regex::Regex;
use std::sync::Arc;

use crate::error::RuleError;

/// 响应体替换上限：10 MiB（Go: `MAX_BODY`，replace.go:15）。
pub const MAX_BODY: usize = 10 << 20;

/// `$replace=` 修饰符。
#[derive(Debug, Clone, Default)]
pub struct Replace {
    value: String,
    cancel_all: bool,
    /// 编译体共享（`regex_intern`）：同正文多规则共用一份 `Regex`，`Arc` 只是引用计数。
    regexp: Option<Arc<Regex>>,
    template: String,
}

impl Replace {
    /// Go: `ReplaceModifier.Parse`（replace.go:25）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        if modifier == "replace" {
            return Ok(Self {
                value: String::new(),
                cancel_all: true,
                regexp: None,
                template: String::new(),
            });
        }

        let Some(value) = modifier.strip_prefix("replace=") else {
            return Err(RuleError::new(modifier, "invalid replace modifier"));
        };
        if value.is_empty() || !value.starts_with('/') {
            return Err(RuleError::new(
                modifier,
                "invalid replace value: must start with '/'",
            ));
        }

        let (pattern, replacement, flags) = split_replace_value(value)
            .map_err(|e| RuleError::new(modifier, e))?;

        let mut prefix = String::new();
        for flag in flags.chars() {
            let fragment = match flag {
                'g' => continue,
                'i' => "(?i)",
                's' => "(?s)",
                'm' => "(?m)",
                other => {
                    return Err(RuleError::new(
                        modifier,
                        format!("unknown replace flag {:?}", other),
                    ))
                }
            };
            if prefix.contains(fragment) {
                return Err(RuleError::new(
                    modifier,
                    format!("duplicated replace flag {:?}", flag),
                ));
            }
            prefix.push_str(fragment);
        }

        let regexp = crate::regex_intern::compile_shared(&format!("{}{}", prefix, pattern))
            .map_err(|e| RuleError::new(modifier, format!("compile replace regexp: {}", e)))?;
        let template = replace_template_to_rust(&replacement, regexp.captures_len() - 1)
            .map_err(|e| RuleError::new(modifier, e))?;

        Ok(Self {
            value: value.to_string(),
            cancel_all: false,
            regexp: Some(regexp),
            template,
        })
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn is_cancel_all(&self) -> bool {
        self.cancel_all
    }

    /// Go: `ReplaceModifier.ModifyReq`（replace.go:70）恒 false。
    pub fn modify_req(&self, _req: &mut zen_core::types::ReqInfo) -> bool {
        false
    }

    /// Go: `ReplaceModifier.ModifyRes`（replace.go:75）。
    pub fn modify_res(
        &self,
        req: Option<&zen_core::types::ReqInfo>,
        res: &mut zen_core::types::ResInfo,
    ) -> bool {
        let _ = req;
        if self.cancel_all {
            return false;
        }
        let Some(re) = &self.regexp else {
            return false;
        };

        let Some(media_type) = res.media_type() else {
            return false;
        };
        if !is_replaceable_response(&media_type) {
            return false;
        }
        if res.body.len() > MAX_BODY {
            return false;
        }

        let Ok(text) = std::str::from_utf8(&res.body) else {
            // 防御: 非 UTF-8 响应体跳过替换（Rust regex 只处理 str；Go 用字节正则）
            // | 依据: replace.go:88-95 | 移除: 改用 bytes::Regex。
            return false;
        };
        if !re.is_match(text) {
            return false;
        }

        let replaced = re
            .replace_all(text, self.template.as_str())
            .into_owned();
        // 体积失控保护：Go 在 BufferRewriteLimited 里同样放弃超大输出（replace.go:230+）。
        if replaced.len() > MAX_BODY || replaced.len() > res.body.len().saturating_mul(10) {
            return false;
        }

        res.body = replaced.into_bytes();
        true
    }

    /// Go: `ReplaceModifier.Cancels`（replace.go:120）。
    pub fn cancels(&self, other: &Replace) -> bool {
        if self.cancel_all {
            return true;
        }
        self.value == other.value
    }
}

/// Go: `splitReplaceValue`（replace.go:132）：按未转义 `/` 切出 `/regexp/replacement/flags`。
///
/// 值以 `/` 开头，因此完整切分结果首段必为空串：`["", regexp, replacement, flags]`。
/// 少于两段（即缺 replacement）报错，多于四段（多出斜杠）也报错。
fn split_replace_value(value: &str) -> Result<(String, String, String), String> {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;

    for ch in value.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            cur.push('\\');
            escaped = true;
            continue;
        }
        if ch == '/' {
            parts.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(ch);
    }
    parts.push(cur);

    if parts.len() < 3 {
        return Err("invalid replace value: must be /pattern/replacement/flags".to_string());
    }
    if parts.len() > 4 {
        return Err("invalid replace value: too many '/' separators".to_string());
    }

    let pattern = parts[1].clone();
    let replacement = parts[2].clone();
    let flags = parts.get(3).cloned().unwrap_or_default();
    if pattern.is_empty() {
        return Err("empty replace pattern".to_string());
    }
    Ok((pattern, replacement, flags))
}

/// 把 JS 风格 replacement 转成 Rust `regex` 模板（对应 Go `replaceReplacementToGoTemplate`）。
fn replace_template_to_rust(replacement: &str, group_count: usize) -> Result<String, String> {
    let chars: Vec<char> = replacement.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];

        if ch == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if next == '$' || next == '/' {
                out.push(next);
                i += 2;
            } else {
                out.push('\\');
                i += 1;
            }
            continue;
        }

        if ch != '$' {
            out.push(ch);
            i += 1;
            continue;
        }

        if i + 1 >= chars.len() {
            out.push_str("$$");
            i += 1;
            continue;
        }

        let next = chars[i + 1];
        match next {
            '$' => {
                out.push_str("$$");
                i += 2;
            }
            '&' => {
                out.push_str("${0}");
                i += 2;
            }
            '\'' | '`' => {
                return Err("unsupported replacement token".to_string());
            }
            '<' => {
                out.push_str("$$<");
                i += 2;
            }
            digit if digit.is_ascii_digit() => {
                let first = digit.to_digit(10).unwrap_or(0) as usize;
                if i + 2 < chars.len() && chars[i + 2].is_ascii_digit() {
                    let two = first * 10 + chars[i + 2].to_digit(10).unwrap_or(0) as usize;
                    if two <= group_count {
                        out.push_str(&format!("${{{}}}", two));
                        i += 3;
                        continue;
                    }
                }
                if first <= group_count {
                    out.push_str(&format!("${{{}}}", first));
                    i += 2;
                } else {
                    out.push_str("$$");
                    out.push(digit);
                    i += 2;
                }
            }
            _ => {
                out.push_str("$$");
                i += 1;
            }
        }
    }

    Ok(out)
}

/// Go: `isReplaceableResponse`（replace.go:150）：可替换的响应类型判定。
pub fn is_replaceable_response(media_type: &str) -> bool {
    if media_type.starts_with("text/") {
        return true;
    }
    const ALLOWED: &[&str] = &[
        "application/javascript",
        "application/x-javascript",
        "application/json",
        "application/xml",
        "application/xhtml+xml",
        "application/rss+xml",
        "application/atom+xml",
        "image/svg+xml",
        "application/vnd.apple.mpegurl",
        "application/x-mpegurl",
        "audio/mpegurl",
        "audio/x-mpegurl",
        "application/dash+xml",
        "application/manifest+json",
    ];
    ALLOWED.contains(&media_type)
        || media_type.ends_with("+json")
        || media_type.ends_with("+xml")
}
