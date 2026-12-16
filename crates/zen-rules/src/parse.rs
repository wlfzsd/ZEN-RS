//! 规则文本切分，对应 Go `internal/networkrules/parse.go` 的
//! `parseRuleParts` / `parseRegexpRuleParts` / `regexpPatternEnd` / `splitModifiers`。
//!
//! 关键语义（逐条对齐 Go）：
//! - `/…/` 形态优先：只要文本以 `/` 开头且能找到"未转义、且后面是串尾或 `$`"的 `/`，
//!   整段就是正则模式，后续 `$` 后面才是修饰符；否则退回"第一个 `$` 切分"。
//! - `splitModifiers` 只按**未转义**逗号切分；`\,` 还原成 `,`，`\\` 还原成 `\`，
//!   其它转义保留反斜杠（如 `\$` 仍是 `\$`）——这条"未知转义保留原样"的规则
//!   是语料里 `jsonprune=\$..[...]` 能工作的前提。
//! - 空字段保留：`""` → `[""]`，`","` → `["", ""]`，与 `strings.Split` 一致。

/// 把规则文本切成 `(pattern, modifiers)`。
///
/// Go: `parseRuleParts`（parse.go:88）。无 `$` 时 modifiers 为空 Vec（Go 返回 nil，
/// 调用方跳过 `ParseModifiers`，见 parse.go:56-59 / 74-78）。
pub fn parse_rule_parts(raw_rule: &str) -> (String, Vec<String>) {
    if let Some((pattern, modifiers)) = parse_regexp_rule_parts(raw_rule) {
        return (pattern, modifiers);
    }

    match raw_rule.find('$') {
        Some(idx) => (
            raw_rule[..idx].to_string(),
            split_modifiers(&raw_rule[idx + 1..]),
        ),
        None => (raw_rule.to_string(), Vec::new()),
    }
}

/// 在指定字节位置切分模式与修饰符（`idx` 必须指向一个 `$`）。
///
/// 只给 [`crate::Rule::parse`] 的"第一个 `$` 切法失败时换位置重试"用：
/// 真实语料存在 `?t=$(date^$all` 这类把 `$` 写在模式里的规则。
pub fn parse_rule_parts_at(raw_rule: &str, idx: usize) -> (String, Vec<String>) {
    if idx >= raw_rule.len() || !raw_rule.is_char_boundary(idx) {
        return (raw_rule.to_string(), Vec::new());
    }
    (
        raw_rule[..idx].to_string(),
        split_modifiers(&raw_rule[idx + 1..]),
    )
}

/// 识别 `/…/` 形态并切出修饰符；不像正则规则时返回 `None`。
///
/// Go: `parseRegexpRuleParts`（parse.go:102）。
fn parse_regexp_rule_parts(raw_rule: &str) -> Option<(String, Vec<String>)> {
    let bytes = raw_rule.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'/' {
        return None;
    }

    let end = regexp_pattern_end(raw_rule)?;
    let pattern = raw_rule[..=end].to_string();

    // Go: `if end+1 < len(rawRule) { modifiers = splitModifiers(rawRule[end+2:]) }`
    // `regexp_pattern_end` 只会在"下一个字符是 `$`"或"已到串尾"时返回，故
    // `end+2 <= len` 恒成立，不会越界。
    let modifiers = if end + 1 < bytes.len() {
        split_modifiers(&raw_rule[end + 2..])
    } else {
        Vec::new()
    };

    Some((pattern, modifiers))
}

/// 找 `/正则/` 的结束斜杠下标。
///
/// Go: `regexpPatternEnd`（parse.go:119）。`escaped` 取反逻辑逐字节照搬：
/// 连续反斜杠时只有紧邻的那个 '/' 被视为转义。
fn regexp_pattern_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut escaped = false;

    for i in 1..bytes.len() {
        match bytes[i] {
            b'\\' => escaped = !escaped,
            b'/' => {
                if escaped {
                    escaped = false;
                    continue;
                }
                if i + 1 == bytes.len() || bytes[i + 1] == b'$' {
                    return Some(i);
                }
            }
            _ => escaped = false,
        }
    }

    None
}

/// 按未转义逗号切分修饰符，空字段保留。
///
/// Go: `splitModifiers`（parse.go:142）。
///
/// **`/…/` 正则值里的逗号不算分隔符**：`$replace=/("ads": {…})[\s\S]*?,x/`、
/// `$removeparam=/^[a-z_]{1,20}=…$/` 这类值内部本来就有逗号，按逗号硬切会把值截断，
/// 表现为"未知修饰符 `{1,20}`"或整条规则解析失败。
/// 依据: 2026-12-09 `list_audit` 实测缓存语料，`$replace` / `$removeparam` / `$jsonprune`
/// 里带逗号的正则值造成成批失败（样本见 docs/BUGS.md BUG-18 之后的语料审计）。
/// 移除: 不需要——这是 uBO 的修饰符切分语义本身。
pub fn split_modifiers(s: &str) -> Vec<String> {
    let mut res: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    // 是否位于 `/…/` 正则值内部（只在 `=` 之后的第一个 `/` 进入，遇到下一个未转义 `/` 退出）。
    let mut in_regex = false;

    for ch in s.chars() {
        match ch {
            '\\' => {
                if escaped {
                    cur.push('\\');
                }
                escaped = !escaped;
            }
            '/' if !escaped && (in_regex || cur.ends_with('=')) => {
                in_regex = !in_regex;
                cur.push('/');
            }
            ',' => {
                if escaped {
                    // Go 语义：`\,` 吃掉转义反斜杠，只留逗号，且**不切分**。
                    cur.push(',');
                    escaped = false;
                } else if in_regex {
                    cur.push(',');
                } else {
                    res.push(std::mem::take(&mut cur));
                }
            }
            other => {
                if escaped {
                    cur.push('\\');
                    escaped = false;
                }
                cur.push(other);
            }
        }
    }

    if escaped {
        cur.push('\\');
    }
    res.push(cur);
    res
}

#[cfg(test)]
mod split_modifiers_tests {
    use super::split_modifiers;

    #[test]
    fn regex_value_with_comma_is_not_split() {
        // `$removeparam=/^[a-z_]{1,20}=…$/`：花括号里的逗号原来被当分隔符，
        // 切成 `removeparam=/^[a-z_]{1` + `20}=…$/`，两条都报未知修饰符。
        let parts = split_modifiers(r#"doc,removeparam=/^[a-z_]{1,20}=[a-z]{80,}$/,domain=a.com"#);
        assert_eq!(
            parts,
            vec![
                "doc".to_string(),
                r#"removeparam=/^[a-z_]{1,20}=[a-z]{80,}$/"#.to_string(),
                "domain=a.com".to_string(),
            ]
        );
    }

    #[test]
    fn replace_regex_with_comma_and_escaped_commas_is_kept_whole() {
        let raw = r#"replace=/("ads": {"breaks": \[)[\s\S]*?(\]\}\\, "prefix":)/$1$2/,domain=x.com"#;
        let parts = split_modifiers(raw);
        assert_eq!(parts.len(), 2, "实际切分: {parts:?}");
        // Go 的 `\,` 转义会吃掉一个反斜杠（`\\,` → `\,`），这里断言按 Go 语义写。
        assert_eq!(parts[0], r#"replace=/("ads": {"breaks": \[)[\s\S]*?(\]\}\, "prefix":)/$1$2/"#);
        assert_eq!(parts[1], "domain=x.com");
    }

    #[test]
    fn escaped_comma_outside_regex_still_splits_correctly() {
        let parts = split_modifiers(r"jsonprune=$..[adPlacements\, adSlots],domain=a.com");
        assert_eq!(parts.len(), 2, "实际切分: {parts:?}");
        // `\,` 按 Go 语义吃掉反斜杠：值里留下裸逗号，但**不切分**。
        assert_eq!(parts[0], r"jsonprune=$..[adPlacements, adSlots]");
    }
}

/// 规则存储层判定"这条 pattern 是不是 `/正文/` 形态"。
///
/// Go: `rulestore.go:35` 的 `len(pattern) > 1 && pattern[0] == '/' && pattern[len-1] == '/'`。
pub fn is_regexp_pattern(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    bytes.len() > 1 && bytes[0] == b'/' && bytes[bytes.len() - 1] == b'/'
}

/// 从 `/正文/` 里取正文（调用方保证 [`is_regexp_pattern`] 为真）。
pub fn regexp_pattern_body(pattern: &str) -> &str {
    &pattern[1..pattern.len() - 1]
}
