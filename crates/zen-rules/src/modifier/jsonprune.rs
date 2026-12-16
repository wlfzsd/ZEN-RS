//! `$jsonprune=`，对应 Go `rulemodifiers/jsonprune.go`（依赖 `github.com/ohler55/ajson`
//! 的 JSONPath 实现）。
//!
//! 支持的 JSONPath 子集（语料实际用到的形态，超出即解析失败 → 规则被拒并记日志）：
//! - `$`、`.name`、`['a','b']` 联合、`[*]` 通配、`[0]`/`[-1]` 下标；
//! - `..` 递归下降（`$..adSlots`、`$..['a','b']`）；
//! - 过滤表达式 `[?(has "$..x.y")]` 与 `[?(@.x == "v")]`（`has`/`==`/`!=`/裸路径真值）。
//!
//! 删除语义：对每个命中的节点做"从父容器摘除"，与 ajson 的 `node.Delete()` 一致；
//! 只有真的删掉了东西才回写响应体（Go: `touched`，jsonprune.go:43）。

use serde_json::Value;

use crate::error::RuleError;

/// JSONPath 的单步。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// `..`：当前节点及其所有后代。
    Descend,
    /// `.name`
    Child(String),
    /// `['a','b']`
    ChildAny(Vec<String>),
    /// `[*]`
    Wildcard,
    /// `[0]` / `[-1]`
    Index(i64),
    /// `[?(...)]`
    Filter(Filter),
}

/// 过滤表达式（只覆盖 `has` 与等值比较）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Filter {
    /// `has "<jsonpath>"`
    Exists(Box<Path>),
    /// `<jsonpath> == <字面量>`
    Eq(Box<Path>, Literal),
    /// `<jsonpath> != <字面量>`
    Ne(Box<Path>, Literal),
    /// 裸 `<jsonpath>`：存在且非 null/false/空串/空容器
    Truthy(Box<Path>),
}

/// 过滤表达式右侧的字面量。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Literal {
    Str(String),
    Num(String),
    Bool(bool),
    Null,
}

/// 解析后的 JSONPath。
#[derive(Debug, Clone, PartialEq, Eq)]
struct Path {
    steps: Vec<Step>,
}

impl Path {
    fn parse(text: &str) -> Result<Self, String> {
        let bytes = text.as_bytes();
        let mut i = 0usize;
        let mut steps: Vec<Step> = Vec::new();

        // 根标识符 `$` 或 `@` 可选；后接 `.`/`..`/`[...`。
        if i < bytes.len() && (bytes[i] == b'$' || bytes[i] == b'@') {
            i += 1;
        }

        while i < bytes.len() {
            match bytes[i] {
                b'.' => {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'.' {
                        steps.push(Step::Descend);
                        i += 2;
                        // `$..[...]` / `$..name`
                        continue;
                    }
                    i += 1;
                    let (name, next) = read_identifier(text, i)?;
                    steps.push(Step::Child(name));
                    i = next;
                }
                b'[' => {
                    let (step, next) = read_bracket(text, i)?;
                    steps.push(step);
                    i = next;
                }
                _ => {
                    // 允许 `$name` 这类省略点号的写法
                    let (name, next) = read_identifier(text, i)?;
                    steps.push(Step::Child(name));
                    i = next;
                }
            }
        }

        Ok(Self { steps })
    }

    fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
}

/// 读一个属性名，返回 (名字, 下一个下标)。
fn read_identifier(text: &str, start: usize) -> Result<(String, usize), String> {
    let bytes = text.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        match bytes[end] {
            b'.' | b'[' | b']' | b' ' | b'\t' | b'\n' | b'\r' => break,
            _ => end += 1,
        }
    }
    if end == start {
        return Err("empty property name in JSONPath".to_string());
    }
    Ok((text[start..end].to_string(), end))
}

/// 读 `[...]` 内容，返回 (步骤, 右括号之后的下标)。
fn read_bracket(text: &str, start: usize) -> Result<(Step, usize), String> {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    let mut quote: Option<u8> = None;
    let mut depth = 0i32;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'\'' | b'"' => match quote {
                Some(q) if q == b => quote = None,
                Some(_) => {}
                None => quote = Some(b),
            },
            b'(' => depth += 1,
            b')' => depth -= 1,
            b']' if quote.is_none() && depth == 0 => break,
            _ => {}
        }
        i += 1;
    }
    if i >= bytes.len() {
        return Err("unterminated '[' in JSONPath".to_string());
    }

    let inner = text[start + 1..i].trim();
    let next = i + 1;

    if inner == "*" {
        return Ok((Step::Wildcard, next));
    }
    if let Some(filter) = inner.strip_prefix("?(") {
        let Some(body) = filter.strip_suffix(')') else {
            return Err("unterminated filter in JSONPath".to_string());
        };
        return Ok((Step::Filter(parse_filter(body)?), next));
    }
    if inner.starts_with('\'') || inner.starts_with('"') {
        let names = parse_quoted_list(inner)?;
        return Ok((Step::ChildAny(names), next));
    }
    if let Ok(index) = inner.parse::<i64>() {
        return Ok((Step::Index(index), next));
    }

    Err(format!("unsupported JSONPath bracket {:?}", inner))
}

/// 解析 `'a','b'` 形态的联合键。
fn parse_quoted_list(inner: &str) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    let mut chars = inner.chars().peekable();

    loop {
        while matches!(chars.peek(), Some(c) if c.is_whitespace() || *c == ',') {
            chars.next();
        }
        let Some(&quote) = chars.peek() else { break };
        if quote != '\'' && quote != '"' {
            return Err("expected quoted name in JSONPath union".to_string());
        }
        chars.next();
        let mut name = String::new();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    name.push(next);
                }
                continue;
            }
            if ch == quote {
                closed = true;
                break;
            }
            name.push(ch);
        }
        if !closed {
            return Err("unterminated quoted name in JSONPath union".to_string());
        }
        names.push(name);
    }

    if names.is_empty() {
        return Err("empty JSONPath union".to_string());
    }
    Ok(names)
}

/// 解析过滤表达式。
fn parse_filter(body: &str) -> Result<Filter, String> {
    let body = body.trim();

    if let Some(rest) = strip_keyword(body, "has") {
        let target = unquote(rest.trim());
        return Ok(Filter::Exists(Box::new(Path::parse(&target)?)));
    }

    if let Some(idx) = find_operator(body, "==") {
        let left = body[..idx].trim();
        let right = body[idx + 2..].trim();
        return Ok(Filter::Eq(
            Box::new(Path::parse(left)?),
            parse_literal(right)?,
        ));
    }
    if let Some(idx) = find_operator(body, "!=") {
        let left = body[..idx].trim();
        let right = body[idx + 2..].trim();
        return Ok(Filter::Ne(
            Box::new(Path::parse(left)?),
            parse_literal(right)?,
        ));
    }

    Ok(Filter::Truthy(Box::new(Path::parse(body)?)))
}

/// 大小写不敏感地剥掉开头关键字（要求后面是空白）。
fn strip_keyword<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    let head = text.get(..keyword.len())?;
    if !head.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let rest = &text[keyword.len()..];
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    Some(rest)
}

/// 找比较符位置（跳过引号内的文本）。
fn find_operator(text: &str, op: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i + op.len() <= bytes.len() {
        let b = bytes[i];
        match b {
            b'\'' | b'"' => match quote {
                Some(q) if q == b => quote = None,
                Some(_) => {}
                None => quote = Some(b),
            },
            _ => {}
        }
        // `i` 是按字节前进的，可能落在多字节字符的续字节上；此时对 `text` 切片会 panic
        // （C-03 加固）。`op` 全是 ASCII，真匹配点必然落在字符边界，跳过非边界字节不丢匹配。
        if quote.is_none() && text.is_char_boundary(i) && text[i..].starts_with(op) {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// 去掉包裹的引号并还原 `\"` 转义。
fn unquote(text: &str) -> String {
    let bytes = text.as_bytes();
    if bytes.len() >= 2 {
        let first = bytes[0];
        if (first == b'\'' || first == b'"') && bytes[bytes.len() - 1] == first {
            let inner = &text[1..text.len() - 1];
            return inner.replace("\\\"", "\"").replace("\\'", "'");
        }
    }
    text.to_string()
}

fn parse_literal(text: &str) -> Result<Literal, String> {
    if text.is_empty() {
        return Err("empty literal in JSONPath filter".to_string());
    }
    if text.starts_with('"') || text.starts_with('\'') {
        return Ok(Literal::Str(unquote(text)));
    }
    if text.eq_ignore_ascii_case("true") {
        return Ok(Literal::Bool(true));
    }
    if text.eq_ignore_ascii_case("false") {
        return Ok(Literal::Bool(false));
    }
    if text.eq_ignore_ascii_case("null") {
        return Ok(Literal::Null);
    }
    if text.parse::<f64>().is_ok() {
        return Ok(Literal::Num(text.to_string()));
    }
    Err(format!("unsupported literal {:?} in JSONPath filter", text))
}

/// `$jsonprune=` 修饰符。
#[derive(Debug, Clone, Default)]
pub struct JsonPrune {
    commands: Vec<String>,
    paths: Vec<Path>,
}

impl JsonPrune {
    /// Go: `JsonPruneModifier.Parse`（jsonprune.go:20）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let Some(value) = modifier.strip_prefix("jsonprune=") else {
            return Err(RuleError::new(modifier, "invalid jsonprune modifier"));
        };
        let value = value.trim();
        if value.is_empty() {
            return Err(RuleError::new(modifier, "empty JsonPath"));
        }

        let mut paths = Vec::with_capacity(1);
        for command in value.split('|') {
            let command = command.trim();
            let path = Path::parse(command).map_err(|e| {
                RuleError::new(modifier, format!("parse JSONPath: {}", e))
            })?;
            if path.is_empty() {
                return Err(RuleError::new(modifier, "empty JsonPath"));
            }
            paths.push(path);
        }

        Ok(Self {
            commands: value.split('|').map(|s| s.trim().to_string()).collect(),
            paths,
        })
    }

    pub fn commands(&self) -> &[String] {
        &self.commands
    }

    /// Go: `JsonPruneModifier.ModifyRes`（jsonprune.go:34）：只处理
    /// `Content-Type: application/json`。
    pub fn modify_res(&self, req: Option<&zen_core::types::ReqInfo>, res: &mut zen_core::types::ResInfo) -> bool {
        let _ = req;
        if res.media_type().as_deref() != Some("application/json") {
            return false;
        }

        let Ok(mut root) = serde_json::from_slice::<Value>(&res.body) else {
            // 防御: 非法 JSON 原样放过（Go json.Unmarshal 失败同样返回无修改）
            // | 依据: jsonprune.go:36-39 | 移除: 语料确认所有 application/json 都可解析。
            return false;
        };

        let mut touched = false;
        for path in &self.paths {
            touched |= delete_path(&mut root, &path.steps);
        }
        if !touched {
            return false;
        }

        match serde_json::to_vec(&root) {
            Ok(body) => {
                res.body = body;
                true
            }
            // 防御: 序列化失败不回写（结构必然可序列化，仅防御性分支）
            // | 依据: jsonprune.go:46-49 | 移除: 无（此处不可达）。
            Err(_) => false,
        }
    }

    /// Go: `JsonPruneModifier.Cancels`（jsonprune.go:63）：命令序列相等。
    pub fn cancels(&self, other: &JsonPrune) -> bool {
        self.commands == other.commands
    }
}

/// 按路径删除，返回是否有节点被删。
fn delete_path(value: &mut Value, steps: &[Step]) -> bool {
    if steps.is_empty() {
        return false;
    }

    match &steps[0] {
        Step::Descend => {
            let rest = &steps[1..];
            let mut touched = delete_path(value, rest);
            match value {
                Value::Object(map) => {
                    for child in map.values_mut() {
                        touched |= delete_path(child, steps);
                    }
                }
                Value::Array(items) => {
                    for child in items.iter_mut() {
                        touched |= delete_path(child, steps);
                    }
                }
                _ => {}
            }
            touched
        }
        Step::Child(name) => {
            let rest = &steps[1..];
            match value {
                Value::Object(map) => {
                    if rest.is_empty() {
                        return map.remove(name).is_some();
                    }
                    match map.get_mut(name) {
                        Some(child) => delete_path(child, rest),
                        None => false,
                    }
                }
                _ => false,
            }
        }
        Step::ChildAny(names) => {
            let rest = &steps[1..];
            let mut touched = false;
            if let Value::Object(map) = value {
                for name in names {
                    if rest.is_empty() {
                        touched |= map.remove(name).is_some();
                    } else if let Some(child) = map.get_mut(name) {
                        touched |= delete_path(child, rest);
                    }
                }
            }
            touched
        }
        Step::Wildcard => {
            let rest = &steps[1..];
            match value {
                Value::Array(items) => {
                    if rest.is_empty() {
                        let touched = !items.is_empty();
                        items.clear();
                        return touched;
                    }
                    let mut touched = false;
                    for child in items.iter_mut() {
                        touched |= delete_path(child, rest);
                    }
                    touched
                }
                Value::Object(map) => {
                    if rest.is_empty() {
                        let touched = !map.is_empty();
                        map.clear();
                        return touched;
                    }
                    let mut touched = false;
                    for child in map.values_mut() {
                        touched |= delete_path(child, rest);
                    }
                    touched
                }
                _ => false,
            }
        }
        Step::Index(index) => {
            let rest = &steps[1..];
            let Value::Array(items) = value else {
                return false;
            };
            let idx = if *index < 0 {
                items.len() as i64 + *index
            } else {
                *index
            };
            if idx < 0 || idx as usize >= items.len() {
                return false;
            }
            let idx = idx as usize;
            if rest.is_empty() {
                items.remove(idx);
                return true;
            }
            delete_path(&mut items[idx], rest)
        }
        Step::Filter(filter) => {
            let rest = &steps[1..];
            let Value::Array(items) = value else {
                return false;
            };
            if rest.is_empty() {
                let before = items.len();
                items.retain(|item| !filter_matches(filter, item));
                return items.len() != before;
            }
            let mut touched = false;
            for item in items.iter_mut() {
                if filter_matches(filter, item) {
                    touched |= delete_path(item, rest);
                }
            }
            touched
        }
    }
}

/// 过滤表达式是否命中该节点。
fn filter_matches(filter: &Filter, node: &Value) -> bool {
    match filter {
        Filter::Exists(path) => path_exists(node, path),
        Filter::Truthy(path) => match eval_path(node, path).first() {
            Some(value) => match value {
                Value::Null => false,
                Value::Bool(b) => *b,
                Value::String(s) => !s.is_empty(),
                Value::Array(a) => !a.is_empty(),
                Value::Object(o) => !o.is_empty(),
                _ => true,
            },
            None => false,
        },
        Filter::Eq(path, literal) => eval_path(node, path)
            .first()
            .map(|value| literal_equals(literal, value))
            .unwrap_or(false),
        Filter::Ne(path, literal) => !eval_path(node, path)
            .first()
            .map(|value| literal_equals(literal, value))
            .unwrap_or(false),
    }
}

/// 路径是否存在（`has` 语义）。
fn path_exists(node: &Value, path: &Path) -> bool {
    !eval_path(node, path).is_empty()
}

/// 非破坏性求值：返回命中节点（克隆，代价可接受——只用于过滤判断）。
fn eval_path(root: &Value, path: &Path) -> Vec<Value> {
    let mut current: Vec<Value> = vec![root.clone()];
    for step in &path.steps {
        let mut next: Vec<Value> = Vec::new();
        for node in current {
            collect(&node, step, &mut next);
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    current
}

fn collect(node: &Value, step: &Step, out: &mut Vec<Value>) {
    match step {
        Step::Descend => {
            out.push(node.clone());
            match node {
                Value::Object(map) => {
                    for child in map.values() {
                        collect(child, step, out);
                    }
                }
                Value::Array(items) => {
                    for child in items {
                        collect(child, step, out);
                    }
                }
                _ => {}
            }
        }
        Step::Child(name) => {
            if let Value::Object(map) = node {
                if let Some(child) = map.get(name) {
                    out.push(child.clone());
                }
            }
        }
        Step::ChildAny(names) => {
            if let Value::Object(map) = node {
                for name in names {
                    if let Some(child) = map.get(name) {
                        out.push(child.clone());
                    }
                }
            }
        }
        Step::Wildcard => match node {
            Value::Array(items) => out.extend(items.iter().cloned()),
            Value::Object(map) => out.extend(map.values().cloned()),
            _ => {}
        },
        Step::Index(index) => {
            if let Value::Array(items) = node {
                let idx = if *index < 0 {
                    items.len() as i64 + *index
                } else {
                    *index
                };
                if idx >= 0 && (idx as usize) < items.len() {
                    out.push(items[idx as usize].clone());
                }
            }
        }
        Step::Filter(filter) => {
            if let Value::Array(items) = node {
                for item in items {
                    if filter_matches(filter, item) {
                        out.push(item.clone());
                    }
                }
            }
        }
    }
}

fn literal_equals(literal: &Literal, value: &Value) -> bool {
    match (literal, value) {
        (Literal::Str(s), Value::String(v)) => s == v,
        (Literal::Bool(b), Value::Bool(v)) => b == v,
        (Literal::Null, Value::Null) => true,
        (Literal::Num(text), Value::Number(n)) => {
            if let Ok(expected) = text.parse::<f64>() {
                n.as_f64().map(|actual| actual == expected).unwrap_or(false)
            } else {
                false
            }
        }
        _ => false,
    }
}
