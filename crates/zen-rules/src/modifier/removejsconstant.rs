//! `$remove-js-constant=`，对应 Go `rulemodifiers/removejsconstant/`（`removejsconstant.go`
//! + `ast.go`）。
//!
//! 语义：从页面内联脚本 / JS 响应的**顶层 `var|let|const` 对象字面量**里删掉指定属性
//! 路径，例如 `$remove-js-constant=window.adPlacements`、`$remove-js-constant=ads.playerAds`。
//! 属性删空后整条声明一并删除（Go 侧 prune 掉空 `VarDecl`，ast.go:80-95）。
//!
//! 差异: Go 用 `tdewolff/parse/v2/js` 完整 AST；本移植用"对象字面量文本扫描 + 括号
//! 配平"实现同一语义的子集（不支持展开运算符/计算属性名/多声明符的复杂布局）。
//! | 依据: removejsconstant/ast.go:40-120 | 移除: 引入 JS 解析器后替换。

use once_cell::sync::Lazy;
use regex::Regex;
use zen_core::types::ResInfo;

use crate::error::RuleError;

/// `<script …>…</script>` 的文本段。
static SCRIPT_BLOCK: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?is)<script\b[^>]*>(.*?)</script\s*>").expect("静态正则必然可编译")
});

/// `$remove-js-constant=` 修饰符。
#[derive(Debug, Clone, Default)]
pub struct RemoveJsConstant {
    keys: Vec<Vec<String>>,
}

impl RemoveJsConstant {
    /// Go: `RemoveJSConstantModifier.Parse`（removejsconstant.go:20）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let Some(value) = modifier.strip_prefix("remove-js-constant=") else {
            return Err(RuleError::new(
                modifier,
                "invalid remove-js-constant modifier",
            ));
        };
        if value.is_empty() {
            return Err(RuleError::new(modifier, "empty remove-js-constant value"));
        }

        let mut keys: Vec<Vec<String>> = Vec::new();
        for raw in value.split('|') {
            if raw.is_empty() {
                return Err(RuleError::new(modifier, "empty key path"));
            }
            let path: Vec<String> = raw.split('.').map(|s| s.to_string()).collect();
            if path.iter().any(|s| s.is_empty()) {
                return Err(RuleError::new(
                    modifier,
                    format!("invalid key path {:?}", raw),
                ));
            }
            keys.push(path);
        }

        Ok(Self { keys })
    }

    pub fn keys(&self) -> &[Vec<String>] {
        &self.keys
    }

    /// Go: `RemoveJSConstantModifier.ModifyReq` 恒 false。
    pub fn modify_req(&self, _req: &mut zen_core::types::ReqInfo) -> bool {
        false
    }

    /// Go: `RemoveJSConstantModifier.ModifyRes`（removejsconstant.go:45）。
    pub fn modify_res(
        &self,
        req: Option<&zen_core::types::ReqInfo>,
        res: &mut ResInfo,
    ) -> bool {
        let _ = req;
        let Some(media_type) = res.media_type() else {
            return false;
        };

        match media_type.as_str() {
            "text/html" => {
                let Ok(text) = std::str::from_utf8(&res.body) else {
                    // 防御: 非 UTF-8 页面跳过 | 依据: removejsconstant.go:48-56
                    // | 移除: 改用字节级替换。
                    return false;
                };
                let replaced = SCRIPT_BLOCK
                    .replace_all(text, |caps: &regex::Captures<'_>| {
                        let whole = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                        let inner = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                        let stripped = self.strip_keys(inner);
                        if stripped == inner {
                            whole.to_string()
                        } else {
                            whole.replacen(inner, &stripped, 1)
                        }
                    })
                    .into_owned();
                if replaced == text {
                    return false;
                }
                res.body = replaced.into_bytes();
                true
            }
            "text/javascript" | "application/javascript" => {
                let Ok(text) = std::str::from_utf8(&res.body) else {
                    // 防御: 同上 | 依据: removejsconstant.go:57-65 | 移除: 改用字节级替换。
                    return false;
                };
                let stripped = self.strip_keys(text);
                if stripped == text {
                    return false;
                }
                res.body = stripped.into_bytes();
                true
            }
            _ => false,
        }
    }

    /// Go: `RemoveJSConstantModifier.Cancels`（removejsconstant.go:80）：keys 相等。
    pub fn cancels(&self, other: &RemoveJsConstant) -> bool {
        self.keys == other.keys
    }

    fn strip_keys(&self, source: &str) -> String {
        let mut out = source.to_string();
        for path in &self.keys {
            // 单段路径（`$remove-js-constant=dbg`）删除整个顶层绑定声明；
            // 多段路径（`window.ad`）只删对象里的属性链（Go ast.go:24-70）。
            out = strip_path(&out, path);
        }
        out
    }
}

/// 删除 `path[0]` 绑定对象里的 `path[1..]` 属性链。
fn strip_path(source: &str, path: &[String]) -> String {
    let binding = &path[0];

    // 手工查找 `<var|let|const> NAME = {`，避免把动态正则拼进热路径。
    let mut search = 0usize;
    while let Some(found) = find_binding(source, binding, search) {
        let brace_start = found.brace;
        let Some(brace_end) = matching_brace(source, brace_start) else {
            return source.to_string();
        };

        if path.len() == 1 {
            // 路径只有顶层绑定名：整条声明删除（Go 侧 prune 掉整个 VarDecl，
            // 见 Go removejsconstant/ast.go:24-70 对 path[0] 的判定）。
            let (start, end) = statement_span(source, found.decl_start, brace_end);
            let mut out = String::with_capacity(source.len());
            out.push_str(&source[..start]);
            out.push_str(&source[end..]);
            return out;
        }

        let body = &source[brace_start + 1..brace_end];
        let (new_body, changed) = remove_in_object(body, &path[1..]);
        if !changed {
            search = brace_end;
            continue;
        }

        if new_body.trim().is_empty() {
            // 对象已空：整条声明删除（Go 侧 prune 空 VarDecl）。
            let (start, end) = statement_span(source, found.decl_start, brace_end);
            let mut out = String::with_capacity(source.len());
            out.push_str(&source[..start]);
            out.push_str(&source[end..]);
            return out;
        }

        let mut out = String::with_capacity(source.len());
        out.push_str(&source[..brace_start + 1]);
        out.push_str(&new_body);
        out.push_str(&source[brace_end..]);
        return out;
    }

    source.to_string()
}

struct BindingLocation {
    /// `var` 关键字起始下标。
    decl_start: usize,
    /// 对象字面量 `{` 的下标。
    brace: usize,
}

/// 找 `<var|let|const> NAME = {`。
fn find_binding(source: &str, name: &str, from: usize) -> Option<BindingLocation> {
    let bytes = source.as_bytes();
    let name_bytes = name.as_bytes();
    let mut i = from;

    while i + name_bytes.len() <= bytes.len() {
        for keyword in ["var", "let", "const"] {
            let kb = keyword.as_bytes();
            if i + kb.len() > bytes.len() || &bytes[i..i + kb.len()] != kb {
                continue;
            }
            let after = i + kb.len();
            if after < bytes.len() && !is_ws(bytes[after]) {
                continue;
            }
            let mut j = after;
            while j < bytes.len() && is_ws(bytes[j]) {
                j += 1;
            }
            if j + name_bytes.len() > bytes.len() || &bytes[j..j + name_bytes.len()] != name_bytes {
                continue;
            }
            let mut k = j + name_bytes.len();
            if k < bytes.len() && !is_ws(bytes[k]) {
                continue;
            }
            while k < bytes.len() && is_ws(bytes[k]) {
                k += 1;
            }
            if k >= bytes.len() || bytes[k] != b'=' {
                continue;
            }
            k += 1;
            while k < bytes.len() && is_ws(bytes[k]) {
                k += 1;
            }
            if k < bytes.len() && bytes[k] == b'{' {
                return Some(BindingLocation {
                    decl_start: i,
                    brace: k,
                });
            }
        }
        i += 1;
    }

    None
}

/// 从 `{` 找配平的 `}`。
fn matching_brace(source: &str, brace_start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for i in brace_start..bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' => escaped = true,
                _ if b == q => quote = None,
                _ => {}
            }
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => quote = Some(b),
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }

    None
}

/// 在对象字面量内部删掉属性链；返回 (新文本, 是否改动)。
fn remove_in_object(body: &str, path: &[String]) -> (String, bool) {
    if path.is_empty() {
        return (body.to_string(), false);
    }
    let target = &path[0];
    let entries = object_entries(body);

    for entry in entries {
        if entry.key != *target {
            continue;
        }

        if path.len() == 1 {
            let mut out = String::with_capacity(body.len());
            out.push_str(&body[..entry.remove_start]);
            out.push_str(&body[entry.remove_end..]);
            return (out, true);
        }

        // 递归进入子对象
        let value = &body[entry.value_start..entry.value_end];
        let trimmed = value.trim_start();
        if !trimmed.starts_with('{') {
            return (body.to_string(), false);
        }
        let offset = value.len() - trimmed.len();
        let Some(close) = matching_brace(value, offset) else {
            return (body.to_string(), false);
        };

        let inner = &value[offset + 1..close];
        let (new_inner, changed) = remove_in_object(inner, &path[1..]);
        if !changed {
            return (body.to_string(), false);
        }

        let mut out = String::with_capacity(body.len());
        out.push_str(&body[..entry.value_start + offset + 1]);
        out.push_str(&new_inner);
        out.push_str(&body[entry.value_start + close..]);
        return (out, true);
    }

    (body.to_string(), false)
}

struct ObjectEntry {
    key: String,
    value_start: usize,
    value_end: usize,
    remove_start: usize,
    remove_end: usize,
}

/// 扫出对象字面量里深度 0 的 `key: value` 条目（只覆盖常见字面量形态）。
fn object_entries(body: &str) -> Vec<ObjectEntry> {
    let bytes = body.as_bytes();
    let mut entries: Vec<ObjectEntry> = Vec::new();
    let mut i = 0usize;
    let mut entry_start = 0usize;
    let mut seen_comma = false;

    while i < bytes.len() {
        while i < bytes.len() && is_ws(bytes[i]) {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'}' {
            break;
        }
        if bytes[i] == b',' {
            i += 1;
            seen_comma = true;
            entry_start = i;
            continue;
        }
        if !seen_comma && i == 0 {
            entry_start = 0;
        }

        // 读 key
        let key_start = i;
        let key;
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let quote = bytes[i];
            let mut j = i + 1;
            let mut buf = String::new();
            while j < bytes.len() && bytes[j] != quote {
                buf.push(bytes[j] as char);
                j += 1;
            }
            key = buf;
            i = j + 1;
        } else {
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'$')
            {
                j += 1;
            }
            key = body[key_start..j].to_string();
            i = j;
        }
        while i < bytes.len() && is_ws(bytes[i]) {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            // 不是普通属性（展开/方法简写等）：跳到下一个逗号。
            while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'}' {
                i += 1;
            }
            continue;
        }
        i += 1;
        while i < bytes.len() && is_ws(bytes[i]) {
            i += 1;
        }

        let value_start = i;
        let value_end = scan_value_end(body, i);
        i = value_end;

        let mut remove_start = entry_start;
        while remove_start < value_start && is_ws(bytes[remove_start]) {
            remove_start += 1;
        }
        let mut remove_end = value_end;
        while remove_end < bytes.len() && is_ws(bytes[remove_end]) {
            remove_end += 1;
        }
        if remove_end < bytes.len() && bytes[remove_end] == b',' {
            remove_end += 1;
            while remove_end < bytes.len() && is_ws(bytes[remove_end]) {
                remove_end += 1;
            }
            seen_comma = false;
            entry_start = remove_end;
        } else {
            // 最后一个条目：连同前一个逗号一起删（若存在）。
            let mut back = remove_start;
            while back > 0 && is_ws(bytes[back - 1]) {
                back -= 1;
            }
            if back > 0 && bytes[back - 1] == b',' {
                remove_start = back - 1;
            }
            seen_comma = false;
            entry_start = value_end;
        }

        entries.push(ObjectEntry {
            key,
            value_start,
            value_end,
            remove_start,
            remove_end,
        });
    }

    entries
}

/// 从 value 起点跳到值结束（配平括号、跳过字符串与行/块注释）。
fn scan_value_end(body: &str, start: usize) -> usize {
    let bytes = body.as_bytes();
    let mut i = start;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            match b {
                b'\\' => escaped = true,
                _ if b == q => quote = None,
                _ => {}
            }
            i += 1;
            continue;
        }

        match b {
            b'\'' | b'"' | b'`' => quote = Some(b),
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'{' | b'[' | b'(' => {
                depth += 1;
                i += 1;
                continue;
            }
            b'}' | b']' | b')' => {
                if depth == 0 {
                    return i;
                }
                depth -= 1;
                i += 1;
                continue;
            }
            b',' if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }

    bytes.len()
}

/// 声明语句的范围（含结尾分号）；找不到分号时退到行尾。
fn statement_span(source: &str, decl_start: usize, brace_end: usize) -> (usize, usize) {
    let bytes = source.as_bytes();
    let mut i = brace_end + 1;
    while i < bytes.len() && is_ws(bytes[i]) {
        i += 1;
    }
    let mut start = decl_start;
    // 吃掉前面的缩进，避免留下空行缩进
    while start > 0 && (bytes[start - 1] == b' ' || bytes[start - 1] == b'\t') {
        start -= 1;
    }
    if i < bytes.len() && bytes[i] == b';' {
        return (start, i + 1);
    }
    if i < bytes.len() && bytes[i] == b',' {
        // 多声明符：只删当前声明符到逗号
        return (start, i + 1);
    }
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    (start, i)
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}
