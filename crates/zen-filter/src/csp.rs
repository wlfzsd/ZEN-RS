//! CSP（内容安全策略）改写：给注入的外部脚本/样式资源放行。
//!
//! Go 侧来源：
//! * `internal/csp/patch.go:31-192`：`PatchHeadersBatch`、`NewNonce`、按指令优先级挑
//!   `script-src-elem` / `script-src` / `default-src`（style 同理），`'unsafe-inline'`
//!   场景改为追加资源 URL 而不是 nonce。
//! * `internal/csp/meta.go:19-86`：同步改写 HTML `<meta http-equiv=content-security-policy>`
//!   的 `content` 值（页面内联策略同样会拦注入标签）。
//!
//! 与 Go 的差异：Go 用 `golang.org/x/net/html` tokenizer 流式改写；这里在已解码的
//! UTF-8 字符串上做只针对 `<meta>` 的定点扫描（跳过 `<script>`/`<style>`/注释区域），
//! 只在确实命中 CSP meta 时重建该标签，其余字节原样保留。解析失败不 panic：
//! 未命中即返回 `None`，调用方保持原 HTML 与响应头不变。

use base64::Engine as _;
use std::fmt::Write as _;
use zen_core::types::ResInfo;

/// CSP 指令类别：脚本或样式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CspKind {
    Script,
    Style,
}

/// 一次 CSP 放行操作：给某类资源分配 nonce，并在命中时追加资源 URL。
#[derive(Debug, Clone)]
pub struct CspPatch {
    pub nonce: String,
    pub kind: CspKind,
    pub resource_url: String,
}

const CSP_HEADER: &str = "Content-Security-Policy";
const CSP_REPORT_ONLY_HEADER: &str = "Content-Security-Policy-Report-Only";

/// 生成 CSP nonce。
///
/// 依据: Go `internal/csp/patch.go:50-58`——18 字节（144 bit）随机数 + 标准 base64。
/// 随机源失败时退化为"时间 + 计数器"派生值并继续注入：nonce 只需"每次响应不同"即可
/// 让策略放行本次注入；真正不可预测性依赖正常路径的 OS RNG。
pub fn new_nonce() -> String {
    let mut buf = [0u8; 18];
    if getrandom::getrandom(&mut buf).is_err() {
        // 防御: 无 OS 随机源（极端受限环境）时不能让整页注入失败；
        // | 依据: Go patch.go:56 `rand.Read` 错误被忽略，实务上同样不可失败；
        // | 移除: getrandom 在目标平台保证可用后。
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        buf[..8].copy_from_slice(&t.to_le_bytes());
        buf[8..16].copy_from_slice(&n.to_le_bytes());
        buf[16] = (t >> 32) as u8;
        buf[17] = (n >> 7) as u8;
    }
    base64::engine::general_purpose::STANDARD.encode(buf)
}

/// 批量改写 CSP 响应头（含 Report-Only）。返回是否发生改动。
///
/// 多条策略各自独立修改——浏览器对多条 CSP 取"最严格"的一版，只改一条会让注入仍被拦。
pub fn patch_headers(res: &mut ResInfo, ops: &[CspPatch]) -> bool {
    let mut any = false;
    for header in [CSP_HEADER, CSP_REPORT_ONLY_HEADER] {
        let values: Vec<String> = res
            .headers
            .get_all(header)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
            .collect();
        if values.is_empty() {
            continue;
        }
        let mut current = values;
        let mut changed = false;
        for op in ops {
            let (patched, ch) = patch_policies(&current, &op.nonce, op.kind, &op.resource_url);
            if ch {
                current = patched;
                changed = true;
            }
        }
        if !changed {
            continue;
        }
        res.headers.remove(header);
        for value in &current {
            if let Ok(v) = http::HeaderValue::from_str(value) {
                res.headers.append(header, v);
            }
        }
        any = true;
    }
    any
}

/// 改写 HTML 里的 CSP `<meta>`；无命中返回 `None`（调用方保持原样）。
pub fn patch_meta_html(html: &str, ops: &[CspPatch]) -> Option<String> {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity(html.len() + 128);
    let mut last = 0usize;
    let mut i = 0usize;
    let mut changed = false;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // 注释：整段跳过，避免把注释里的 <meta> 当真实标签。
        if bytes[i..].starts_with(b"<!--") {
            match find_sub(bytes, i + 4, b"-->") {
                Some(e) => i = e + 3,
                None => break,
            }
            continue;
        }
        // script/style：跳到闭合标签，避免改写脚本文本里的伪 <meta>。
        let element = if starts_tag(bytes, i, b"script") {
            Some("script")
        } else if starts_tag(bytes, i, b"style") {
            Some("style")
        } else {
            None
        };
        if let Some(name) = element {
            let close = format!("</{name}");
            match find_ascii_ci(bytes, i + 1, close.as_bytes()) {
                Some(p) => {
                    match bytes[p..].iter().position(|&b| b == b'>') {
                        Some(off) => i = p + off + 1,
                        None => break,
                    }
                    continue;
                }
                None => break,
            }
        }
        if !starts_tag(bytes, i, b"meta") {
            i += 1;
            continue;
        }
        let Some(end) = find_tag_end(bytes, i) else { break };
        let raw_tag = &html[i..=end];
        match patch_one_meta(raw_tag, ops) {
            Some(new_tag) => {
                out.push_str(&html[last..i]);
                out.push_str(&new_tag);
                last = end + 1;
                changed = true;
            }
            None => {}
        }
        i = end + 1;
    }

    if !changed {
        return None;
    }
    out.push_str(&html[last..]);
    Some(out)
}

/// 改写单个 `<meta ...>` 标签；不需要改时返回 `None`。
fn patch_one_meta(raw_tag: &str, ops: &[CspPatch]) -> Option<String> {
    // 去掉 "<meta" 与结尾 ">"（含可选 "/"）后的属性区。
    let body_start = "<meta".len();
    if raw_tag.len() <= body_start {
        return None;
    }
    let mut body = &raw_tag[body_start..raw_tag.len() - 1];
    let self_closing = body.trim_end().ends_with('/');
    if self_closing {
        body = body.trim_end();
        body = &body[..body.len() - 1];
    }
    let attrs = parse_attrs(body);
    let mut http_equiv: Option<&str> = None;
    let mut content: Option<String> = None;
    for (name, value) in &attrs {
        if name.eq_ignore_ascii_case("http-equiv") {
            http_equiv = Some(value);
        } else if name.eq_ignore_ascii_case("content") {
            content = Some(value.clone());
        }
    }
    if !http_equiv.is_some_and(|v| v.eq_ignore_ascii_case("content-security-policy")) {
        return None;
    }
    let mut value = content?;
    let mut changed = false;
    for op in ops {
        let (patched, ch) =
            patch_policies(std::slice::from_ref(&value), &op.nonce, op.kind, &op.resource_url);
        if ch {
            value = patched[0].clone();
            changed = true;
        }
    }
    if !changed {
        return None;
    }

    // 重建标签：属性值统一加双引号并转义；未命中 CSP 的标签字节不动。
    let mut out = String::from("<meta");
    for (name, old) in &attrs {
        let val = if name.eq_ignore_ascii_case("content") {
            &value
        } else {
            old
        };
        let _ = write!(out, " {}=\"{}\"", name, escape_attr(val));
    }
    if self_closing {
        out.push_str(" /");
    }
    out.push('>');
    Some(out)
}

fn escape_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// 极简属性解析：`name`、`name=value`、`name="value"`、`name='value'`。
fn parse_attrs(input: &str) -> Vec<(String, String)> {
    let bytes = input.as_bytes();
    let mut attrs = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !(bytes[i] as char).is_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        if name_start == i {
            break;
        }
        let name = &input[name_start..i];
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && (bytes[i] as char).is_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let vstart = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = input[vstart..i].to_string();
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let vstart = i;
                while i < bytes.len() && !(bytes[i] as char).is_whitespace() && bytes[i] != b'>'
                {
                    i += 1;
                }
                value = input[vstart..i].to_string();
            }
        }
        attrs.push((name.to_ascii_lowercase(), decode_attr(&value)));
    }
    attrs
}

/// 反转义常见 HTML 实体（属性值里 `&amp;` 是 CSP 里 `&` 的常见写法）。
fn decode_attr(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

fn starts_tag(bytes: &[u8], at: usize, name: &[u8]) -> bool {
    if at + 1 + name.len() > bytes.len() || bytes[at] != b'<' {
        return false;
    }
    if !bytes[at + 1..at + 1 + name.len()].eq_ignore_ascii_case(name) {
        return false;
    }
    match bytes.get(at + 1 + name.len()) {
        Some(&b) => b == b'>' || b == b'/' || (b as char).is_whitespace(),
        None => false,
    }
}

fn find_tag_end(bytes: &[u8], at: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    let mut i = at;
    while i < bytes.len() {
        match quote {
            Some(q) => {
                if bytes[i] == q {
                    quote = None;
                }
            }
            None => match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'>' => return Some(i),
                _ => {}
            },
        }
        i += 1;
    }
    None
}

fn find_sub(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if from >= haystack.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn find_ascii_ci(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if from >= haystack.len() || needle.len() > haystack.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|p| p + from)
}

/// 对一组策略行逐条改写（Go `patchPolicies` 的逐字移植）。
fn patch_policies(
    policies: &[String],
    nonce: &str,
    kind: CspKind,
    resource_url: &str,
) -> (Vec<String>, bool) {
    let token = format!("'nonce-{nonce}'");
    let mut out: Vec<String> = policies.to_vec();
    let mut changed = false;
    for line in out.iter_mut() {
        let raw_dirs: Vec<&str> = line.split(';').collect();
        let mut best: Option<(usize, String, String, i32)> = None;
        for (j, raw) in raw_dirs.iter().enumerate() {
            let d = raw.trim();
            if d.is_empty() {
                continue;
            }
            let (name, value) = cut_directive(d);
            let prio = directive_priority(kind, &name);
            if prio > best.as_ref().map(|b| b.3).unwrap_or(0) {
                best = Some((j, name, value, prio));
            }
        }
        let Some((idx, name, value, _)) = best else {
            continue;
        };
        let append = if safe_nonce(&value) {
            token.clone()
        } else {
            resource_url.to_string()
        };
        let new_value = append_token(&value, &append);
        // 与 Go `patchPolicies` 语义相同，但把每条指令 trim 后单空格拼接：
        // Go 保留原始空白会产出 `;  object-src`（两个空格），CSP 解析等价、可读性更差。
        let mut dirs: Vec<String> = raw_dirs.iter().map(|s| s.trim().to_string()).collect();
        dirs[idx] = format!("{name} {new_value}");
        *line = dirs.iter().filter(|d| !d.is_empty()).cloned().collect::<Vec<_>>().join("; ");
        changed = true;
    }
    if changed {
        for line in out.iter_mut() {
            *line = line.trim_matches(|c| c == ' ' || c == ';').to_string();
        }
    }
    (out, changed)
}

fn cut_directive(s: &str) -> (String, String) {
    match s.find(' ') {
        Some(idx) => (s[..idx].to_ascii_lowercase(), s[idx + 1..].trim().to_string()),
        None => (s.to_ascii_lowercase(), String::new()),
    }
}

fn safe_nonce(source_list: &str) -> bool {
    let mut has_unsafe_inline = false;
    for t in source_list.split_whitespace() {
        if is_nonce_or_hash_source(t) || t == "'strict-dynamic'" {
            return true;
        }
        if t == "'unsafe-inline'" {
            has_unsafe_inline = true;
        }
    }
    !has_unsafe_inline
}

fn is_nonce_or_hash_source(t: &str) -> bool {
    if t.len() < 3 || !t.starts_with('\'') || !t.ends_with('\'') {
        return false;
    }
    let inner = &t[1..t.len() - 1];
    inner.starts_with("nonce-")
        || inner.starts_with("sha256-")
        || inner.starts_with("sha384-")
        || inner.starts_with("sha512-")
}

fn append_token(source_list: &str, token: &str) -> String {
    let value = source_list.trim();
    if value.is_empty() || value == "'none'" {
        token.to_string()
    } else {
        format!("{value} {token}")
    }
}

fn directive_priority(kind: CspKind, name: &str) -> i32 {
    match kind {
        CspKind::Script => match name {
            "script-src-elem" => 3,
            "script-src" => 2,
            "default-src" => 1,
            _ => 0,
        },
        CspKind::Style => match name {
            "style-src-elem" => 3,
            "style-src" => 2,
            "default-src" => 1,
            _ => 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(kind: CspKind, url: &str) -> CspPatch {
        CspPatch {
            nonce: "abc".to_string(),
            kind,
            resource_url: url.to_string(),
        }
    }

    fn res_with(name: &str, value: &str) -> ResInfo {
        let mut res = ResInfo::new(200);
        res.set_header(name, value);
        res
    }

    #[test]
    fn header_gets_nonce_on_script_src() {
        let mut res = res_with(CSP_HEADER, "script-src 'self'; object-src 'none'");
        assert!(patch_headers(
            &mut res,
            &[op(CspKind::Script, "https://local.irbis.sh/scriptlets.js")]
        ));
        assert_eq!(
            res.header(CSP_HEADER),
            Some("script-src 'self' 'nonce-abc'; object-src 'none'")
        );
    }

    #[test]
    fn unsafe_inline_gets_url_not_nonce() {
        let mut res = res_with(CSP_HEADER, "script-src 'self' 'unsafe-inline'");
        patch_headers(&mut res, &[op(CspKind::Script, "https://cdn/x.js")]);
        let v = res.header(CSP_HEADER).unwrap();
        assert!(!v.contains("nonce-abc"));
        assert!(v.contains("https://cdn/x.js"));
    }

    #[test]
    fn style_uses_style_src_elem_first() {
        let mut res = res_with(
            CSP_HEADER,
            "style-src 'self'; style-src-elem 'none'; default-src 'self'",
        );
        patch_headers(&mut res, &[op(CspKind::Style, "https://cdn/x.css")]);
        assert_eq!(
            res.header(CSP_HEADER),
            Some("style-src 'self'; style-src-elem 'nonce-abc'; default-src 'self'")
        );
    }

    #[test]
    fn report_only_header_is_patched_too() {
        let mut res = res_with(CSP_REPORT_ONLY_HEADER, "default-src 'self'");
        patch_headers(&mut res, &[op(CspKind::Script, "https://cdn/x.js")]);
        assert_eq!(
            res.header(CSP_REPORT_ONLY_HEADER),
            Some("default-src 'self' 'nonce-abc'")
        );
    }

    #[test]
    fn no_csp_header_is_noop() {
        let mut res = ResInfo::new(200);
        assert!(!patch_headers(&mut res, &[op(CspKind::Script, "u")]));
        assert_eq!(res.header(CSP_HEADER), None);
    }

    #[test]
    fn meta_gets_nonce() {
        let html = r#"<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'self'"></head></html>"#;
        let out = patch_meta_html(html, &[op(CspKind::Script, "https://cdn/x.js")]).unwrap();
        assert!(out.contains("script-src &#39;self&#39;") || out.contains("script-src 'self'"));
        assert!(out.contains("'nonce-abc'"));
    }

    #[test]
    fn script_text_with_fake_meta_is_untouched() {
        let html = r#"<script>var x = "<meta http-equiv='content-security-policy' content='script-src *'>";</script>"#;
        assert!(patch_meta_html(html, &[op(CspKind::Script, "u")]).is_none());
    }

    #[test]
    fn nonce_is_base64_and_not_constant() {
        let a = new_nonce();
        let b = new_nonce();
        assert_ne!(a, b);
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(&a).unwrap().len(), 18);
    }
}
