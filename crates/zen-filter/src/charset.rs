//! 响应字符集解码/重编码（Go zen-plus `internal/httprewrite/rawbody.go:224-323` 对齐）。
//!
//! 背景：Go 版（`openRawBody` / `bodyCharsetCodec` / `newDecodedReader`）对非 UTF-8
//! 响应做三件事：按声明的 charset（或嗅探结果）把正文解成 UTF-8 交给改写器，写出时
//! 再按原字符集重编码（旧式编码保留原 `Content-Type`；UTF-16 与嗅探命中的编码转为
//! UTF-8 并把 charset 改标成 utf-8）。本模块实现同一套语义；编码表用 WHATWG Encoding
//! Standard 的纯 Rust 实现 `encoding_rs`（vendor 在 `third_party/encoding_rs-0.8.35`）。
//!
//! # 判定表（[`resolve_plan`]）
//!
//! | 响应头 `charset` | plan | 解码 | 写出字节 | 改写后 `Content-Type` |
//! |---|---|---|---|---|
//! | 可识别且为 UTF-8（`utf-8`/`utf8`/`unicode-1-1-utf-8` 等） | [`CharsetPlan::Keep`] | 严格 UTF-8 校验 | UTF-8 原样 | 保留原值 |
//! | 可识别且为 UTF-16（`utf-16`/`utf-16le`/`utf-16be`/`unicode`/`ucs-2`） | [`CharsetPlan::ToUtf8`] | UTF-16 → UTF-8（去 BOM） | UTF-8 | 改标 `...; charset=utf-8` |
//! | 可识别旧式编码（GBK/GB2312/GB18030、Big5、Shift_JIS、EUC-JP/KR、windows-125x、ISO-8859-x、KOI8-R 等） | [`CharsetPlan::Legacy`] | 原编码 → UTF-8 | 重编码回原字符集 | **原样保留** |
//! | 缺失 / 无法识别 | 先嗅探（BOM → 前 1024 字节 `<meta>`）：检出 UTF-16/旧式编码 → `ToUtf8`；检出 UTF-8 → `Keep`；检不出 → `Keep` | 见左 | 检出则 UTF-8，否则严格 UTF-8 | 改标 utf-8（`ToUtf8`）；`Keep` 沿用调用方既有规范化 |
//!
//! `ToUtf8.source` 只用于日志/错误文案，编码输出一律 UTF-8。
//!
//! # 与 Go 的安全边界差异（写进对齐报告，不静默）
//!
//! * **嗅探未检出编码**：Go 把原始字节直通并把头改标成 utf-8（若原字节其实是某种
//!   未知编码，浏览器会被误导）；本实现按**严格 UTF-8** 处理——合法 UTF-8 照常改写，
//!   非法 UTF-8 返回 [`RawBodyError::InvalidUtf8`]，调用方放弃改写且**不改头**。
//! * **旧式编码重编码遇不可表示字符**：例如页面是 GBK 而注入的脚本参数含 emoji/假名。
//!   `encoding_rs::Encoding::encode` 默认会写 HTML 数字字符引用（`&#128512;`），它在
//!   `<script>` 里不会被浏览器解码成字符、会静默损坏脚本；本实现检测 `had_unmappable`
//!   并返回 [`RawBodyError::EncodeFailed`]，调用方放弃改写、原样透传原始字节。
//! * 解码遇非法字节序列按 U+FFFD 替换（与 Go `x/text` 解码器一致），不报错。
//! * 旧式编码解码不做 BOM 嗅探（与 Go 声明 charset 时直接用对应 decoder 一致）；
//!   UTF-16 与嗅探路径按 WHATWG 规则识别并移除 BOM。

use encoding_rs::{Encoding, UTF_16BE, UTF_16LE, UTF_8};

use zen_core::types::ResInfo;

use crate::httprewrite::RawBodyError;

/// 嗅探窗口：与 Go `golang.org/x/net/html/charset.NewReader`（`DetermineEncoding`
/// 只取前 1024 字节做 BOM/`<meta>` 预扫描）一致。
const SNIFF_WINDOW_BYTES: usize = 1024;

/// 响应正文的字符集处理计划（由 [`resolve_plan`] 从响应头与（必要时）正文字节决定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CharsetPlan {
    /// 正文按 UTF-8 原样处理（声明 UTF-8；或缺失/未知且嗅探未检出其它编码）。
    Keep,
    /// 声明了可识别的旧式编码：解码为 UTF-8 供改写，写出时重编码回原字符集；
    /// 响应 `Content-Type` 原样保留。
    Legacy(&'static Encoding),
    /// UTF-16（声明或嗅探）或嗅探检出的旧式编码：解码为 UTF-8 写出，`Content-Type`
    /// 的 charset 改标为 utf-8（Go `bodyCharsetCodec` 的 `rewriteCharset="utf-8"` 分支）。
    ToUtf8 { source: &'static Encoding },
}

impl CharsetPlan {
    /// 改写后是否必须把 `Content-Type` 的 charset 改标成 utf-8。
    pub fn relabels_utf8(self) -> bool {
        matches!(self, CharsetPlan::ToUtf8 { .. })
    }

    /// 旧式编码：改写后重编码回原字符集，`Content-Type` 必须原样保留。
    pub fn preserves_legacy(self) -> bool {
        matches!(self, CharsetPlan::Legacy(_))
    }

    /// 触发转码的源编码（`Keep` 返回 `None`；日志/诊断用）。
    pub fn source(self) -> Option<&'static Encoding> {
        match self {
            CharsetPlan::Keep => None,
            CharsetPlan::Legacy(enc) => Some(enc),
            CharsetPlan::ToUtf8 { source } => Some(source),
        }
    }
}

/// 从响应头 +（嗅探所需的）解压后正文字节决定字符集处理计划。
///
/// 与 Go `bodyCharsetCodec`（`rawbody.go:298-314`）的分支一一对应：
/// 声明可识别且 UTF-8 → 不转码；UTF-16 → 转码并改标；旧式编码 → 转码但保留原头；
/// 未知标签 → 走 `charset.NewReader` 嗅探（并改标 utf-8）。
pub fn resolve_plan(content_type: Option<&str>, body: &[u8]) -> CharsetPlan {
    if let Some(label) = content_type.and_then(declared_charset) {
        if let Some(enc) = known_encoding(&label) {
            if enc == UTF_8 {
                return CharsetPlan::Keep;
            }
            if enc == UTF_16LE || enc == UTF_16BE {
                return CharsetPlan::ToUtf8 { source: enc };
            }
            return CharsetPlan::Legacy(enc);
        }
        // 无法识别的标签：Go `charset.Lookup` 返回 nil → 交给 `charset.NewReader` 嗅探，
        // 且 `rewriteCharset = "utf-8"`。
        return sniff_plan(body);
    }
    sniff_plan(body)
}

/// 缺失/未知 charset 时的嗅探：BOM 优先，其次正文前 1024 字节里的 `<meta>` 声明。
///
/// 检出 UTF-16/旧式编码 → `ToUtf8`（改写后统一 UTF-8 并改标）；检出 UTF-8 或检不出
/// → `Keep`（严格 UTF-8；非法 UTF-8 由调用方按解码失败处理，见模块头「安全边界差异」）。
fn sniff_plan(body: &[u8]) -> CharsetPlan {
    if let Some((enc, _bom_len)) = Encoding::for_bom(body) {
        if enc == UTF_8 {
            return CharsetPlan::Keep;
        }
        if enc == UTF_16LE || enc == UTF_16BE {
            return CharsetPlan::ToUtf8 { source: enc };
        }
        // 其它 BOM 不会出现（for_bom 只识别 UTF-8/UTF-16LE/UTF-16BE）。
        return CharsetPlan::Keep;
    }
    match sniff_meta(body) {
        Some(enc) if enc == UTF_8 => CharsetPlan::Keep,
        Some(enc) => CharsetPlan::ToUtf8 { source: enc },
        None => CharsetPlan::Keep,
    }
}

/// 把解压后的字节解码成 UTF-8 文本。
///
/// * `Keep`：严格 UTF-8 校验（非法即 [`RawBodyError::InvalidUtf8`]）；
/// * `Legacy` / `ToUtf8`：按编码解码，非法序列替换为 U+FFFD（与 Go `x/text` 一致）。
pub fn decode_to_utf8(plan: CharsetPlan, data: Vec<u8>) -> Result<String, RawBodyError> {
    match plan {
        CharsetPlan::Keep => String::from_utf8(data).map_err(|_| RawBodyError::InvalidUtf8),
        CharsetPlan::Legacy(enc) => {
            // 声明了旧式编码：不做 BOM 嗅探，直接用对应 decoder（Go 同）。
            let (cow, _had_errors) = enc.decode_without_bom_handling(&data);
            Ok(cow.into_owned())
        }
        CharsetPlan::ToUtf8 { source } => {
            // UTF-16 与嗅探路径：按 WHATWG 规则识别 BOM 并移除（`Encoding::decode`
            // 在输入以 UTF-8/UTF-16 BOM 开头时以 BOM 为准并剥掉 BOM）。
            let (cow, _used_encoding, _had_errors) = source.decode(&data);
            Ok(cow.into_owned())
        }
    }
}

/// 把改写后的 UTF-8 文本编码回响应需要的字节。
///
/// * `Keep` / `ToUtf8`：直接输出 UTF-8 字节；
/// * `Legacy`：重编码回原字符集；出现不可表示字符时返回 [`RawBodyError::EncodeFailed`]
///   （调用方必须放弃改写、原样透传原始字节——绝不发出被替换/带数字引用的内容）。
pub fn encode_from_utf8(plan: CharsetPlan, text: &str) -> Result<Vec<u8>, RawBodyError> {
    match plan {
        CharsetPlan::Keep | CharsetPlan::ToUtf8 { .. } => Ok(text.as_bytes().to_vec()),
        CharsetPlan::Legacy(enc) => {
            let (cow, _used_encoding, had_unmappable) = enc.encode(text);
            if had_unmappable {
                return Err(RawBodyError::EncodeFailed {
                    encoding: format!("charset {}", enc.name()),
                    detail: "rewritten text contains characters not representable in the original charset"
                        .to_string(),
                });
            }
            Ok(cow.into_owned())
        }
    }
}

/// 改写成功后应写回的 `Content-Type`（Go `rawBody.stampHeaders`：`rewriteCharset` 非空
/// 时写成 `mimeType; charset=utf-8`）。
///
/// * `ToUtf8` → `Some("<原 mime>; charset=utf-8")`（缺 `Content-Type` 时用 `text/html`）；
/// * `Legacy` / `Keep` → `None`（`Legacy` 必须保留原头；`Keep` 不强制改头，注入路径
///   沿用既有 `text/html; charset=utf-8` 规范化）。
pub fn relabeled_content_type(content_type: Option<&str>, plan: CharsetPlan) -> Option<String> {
    match plan {
        CharsetPlan::ToUtf8 { .. } => {
            let mime = content_type
                .and_then(|ct| ct.split(';').next())
                .map(str::trim)
                .filter(|mime| !mime.is_empty())
                .unwrap_or("text/html");
            Some(format!("{mime}; charset=utf-8"))
        }
        CharsetPlan::Legacy(_) | CharsetPlan::Keep => None,
    }
}

/// 从 `Content-Type` 里取 `charset` 参数（去引号/空白）。
///
/// 与 Go `mime.ParseMediaType` 的 `params["charset"]` 对齐：大小写不敏感、值去引号；
/// 缺失或空值返回 `None`（按「未声明」处理）。
pub fn declared_charset(content_type: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("charset") {
            let value = value.trim().trim_matches('"').trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// 便捷入口：从响应对象取 `Content-Type`。
pub fn resolve_plan_for_response(res: &ResInfo, body: &[u8]) -> CharsetPlan {
    resolve_plan(res.header("Content-Type"), body)
}

/// WHATWG 标签 → 编码；`REPLACEMENT` / `X_USER_DEFINED` 这类不可用于正文改写的
/// 伪编码按「无法识别」处理（走嗅探，与 Go `charset.Lookup` 返回 nil 对齐）。
fn known_encoding(label: &str) -> Option<&'static Encoding> {
    let enc = Encoding::for_label(label.as_bytes())?;
    if enc == encoding_rs::REPLACEMENT || enc == encoding_rs::X_USER_DEFINED {
        return None;
    }
    Some(enc)
}

// ---------------------------------------------------------------------------
// `<meta>` 预扫描（Go `charset.NewReader` → `DetermineEncoding` → `prescan`）
// ---------------------------------------------------------------------------

/// 在正文前 1024 字节里按 WHATWG prescan 的简化规则找 `<meta charset>` /
/// `<meta http-equiv="Content-Type" content="...; charset=...">`。
///
/// 简化点（与完整 WHATWG 预扫描的差异，均不影响主流页面）：
/// * 跳过 `<!-- ... -->` 注释与 `<script>/<style>/<title>/<textarea>` 等原始文本元素
///   的内容（避免把脚本里的 `"<meta charset=..."` 当声明）；
/// * 属性解析支持双引号/单引号/无引号三形态；`<meta>` 之后若窗口内没有 `>` 则停止。
/// * `<meta charset="utf-16*">` 按 WHATWG 视为 `utf-8`（`<meta>` 不能声明 UTF-16）。
fn sniff_meta(bytes: &[u8]) -> Option<&'static Encoding> {
    let window = &bytes[..bytes.len().min(SNIFF_WINDOW_BYTES)];
    let mut i = 0usize;
    while i < window.len() {
        if window[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &window[i..];
        if starts_with_ignore_ascii_case(rest, b"<!--") {
            match find_subslice(&window[i + 4..], b"-->") {
                Some(off) => {
                    i = i + 4 + off + 3;
                    continue;
                }
                None => return None,
            }
        }
        if starts_with_ignore_ascii_case(rest, b"<meta")
            && rest
                .get(5)
                .map_or(true, |b| b.is_ascii_whitespace() || *b == b'/' || *b == b'>')
        {
            let (label, next) = parse_meta_label(window, i + 5);
            if let Some(label) = label {
                if let Some(enc) = known_encoding(&label) {
                    // `<meta>` 里的 UTF-16 声明按 WHATWG 以 UTF-8 处理。
                    return Some(if enc == UTF_16LE || enc == UTF_16BE {
                        UTF_8
                    } else {
                        enc
                    });
                }
            }
            i = next;
            continue;
        }
        // 原始文本元素：跳过其内容直到闭合标签；窗口内找不到闭合标签就停止扫描
        // （后续字节属于脚本/样式文本，不应被当成 `<meta>`）。
        if let Some(name) = raw_text_element(rest) {
            let mut j = i + 1 + name.len();
            let mut close = None;
            while j + 1 < window.len() {
                if window[j] == b'<'
                    && window[j + 1] == b'/'
                    && starts_with_ignore_ascii_case(&window[j + 2..], name.as_bytes())
                    && window
                        .get(j + 2 + name.len())
                        .map_or(true, |b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
                {
                    close = Some(j);
                    break;
                }
                j += 1;
            }
            match close {
                Some(pos) => {
                    i = pos + 2 + name.len();
                    continue;
                }
                None => return None,
            }
        }
        match window[i..].iter().position(|&b| b == b'>') {
            Some(off) => {
                i += off + 1;
            }
            None => return None,
        }
    }
    None
}

/// `rest` 以 `<tage` 开头且是原始文本元素时返回元素名。
fn raw_text_element(rest: &[u8]) -> Option<&'static str> {
    const RAW_TEXT: &[&str] = &[
        "script",
        "style",
        "title",
        "textarea",
        "xmp",
        "iframe",
        "noembed",
        "noframes",
        "plaintext",
    ];
    for name in RAW_TEXT {
        let prefix = format!("<{name}");
        if starts_with_ignore_ascii_case(rest, prefix.as_bytes()) {
            let after = rest.get(prefix.len()).copied();
            if after.map_or(true, |b| b.is_ascii_whitespace() || b == b'>' || b == b'/') {
                return Some(name);
            }
        }
    }
    None
}

/// 解析 `<meta ...>` 的属性，返回 (charset 标签, 下一个扫描位置)。
fn parse_meta_label(window: &[u8], mut i: usize) -> (Option<String>, usize) {
    let mut charset: Option<String> = None;
    let mut http_equiv_content_type = false;
    let mut content: Option<String> = None;
    let len = window.len();
    loop {
        while i < len && (window[i].is_ascii_whitespace() || window[i] == b'/') {
            i += 1;
        }
        if i >= len {
            break;
        }
        if window[i] == b'>' {
            i += 1;
            break;
        }
        // 属性名
        let name_start = i;
        while i < len
            && !window[i].is_ascii_whitespace()
            && window[i] != b'='
            && window[i] != b'>'
            && window[i] != b'/'
        {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = String::from_utf8_lossy(&window[name_start..i]).to_ascii_lowercase();
        while i < len && window[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < len && window[i] == b'=' {
            i += 1;
            while i < len && window[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (window[i] == b'"' || window[i] == b'\'') {
                let quote = window[i];
                i += 1;
                let value_start = i;
                while i < len && window[i] != quote {
                    i += 1;
                }
                value = String::from_utf8_lossy(&window[value_start..i]).into_owned();
                if i < len {
                    i += 1;
                }
            } else {
                let value_start = i;
                while i < len && !window[i].is_ascii_whitespace() && window[i] != b'>' {
                    i += 1;
                }
                value = String::from_utf8_lossy(&window[value_start..i]).into_owned();
            }
        }
        match name.as_str() {
            "charset" if !value.trim().is_empty() => {
                charset = Some(value.trim().to_string());
            }
            "http-equiv" if value.trim().eq_ignore_ascii_case("content-type") => {
                http_equiv_content_type = true;
            }
            "content" => content = Some(value),
            _ => {}
        }
    }
    let label = charset.or_else(|| {
        if http_equiv_content_type {
            content.as_deref().and_then(charset_from_content_attr)
        } else {
            None
        }
    });
    (label, i)
}

/// 从 `<meta http-equiv="Content-Type" content="text/html; charset=gbk">` 的 content
/// 属性值里取 charset 标签。
fn charset_from_content_attr(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let pos = lower.find("charset")?;
    let rest = &content[pos + "charset".len()..];
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=')?;
    let rest = rest.trim_start();
    let value = if let Some(stripped) = rest.strip_prefix('"') {
        stripped.split('"').next().unwrap_or("")
    } else if let Some(stripped) = rest.strip_prefix('\'') {
        stripped.split('\'').next().unwrap_or("")
    } else {
        rest.split(|c: char| c == ';' || c.is_ascii_whitespace())
            .next()
            .unwrap_or("")
    };
    let value = value.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack[..needle.len()]
            .iter()
            .zip(needle.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let last = haystack.len() - needle.len();
    (0..=last).find(|&i| &haystack[i..i + needle.len()] == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_charset_parsing() {
        assert_eq!(
            declared_charset("text/html; charset=gbk").as_deref(),
            Some("gbk")
        );
        assert_eq!(
            declared_charset("text/html; charset=\"Shift_JIS\"").as_deref(),
            Some("Shift_JIS")
        );
        assert_eq!(
            declared_charset("text/html; charset=utf-8; boundary=x").as_deref(),
            Some("utf-8")
        );
        assert_eq!(declared_charset("text/html"), None);
        assert_eq!(declared_charset("text/html; charset="), None);
    }

    #[test]
    fn plan_resolution_table() {
        let html = b"<html></html>";
        assert_eq!(
            resolve_plan(Some("text/html; charset=utf-8"), html),
            CharsetPlan::Keep
        );
        assert_eq!(
            resolve_plan(Some("text/html; charset=utf8"), html),
            CharsetPlan::Keep
        );
        assert_eq!(resolve_plan(Some("text/html"), html), CharsetPlan::Keep);
        assert_eq!(
            resolve_plan(Some("text/html; charset=gbk"), html),
            CharsetPlan::Legacy(encoding_rs::GBK)
        );
        assert_eq!(
            resolve_plan(Some("text/html; charset=gb2312"), html),
            CharsetPlan::Legacy(encoding_rs::GBK)
        );
        assert_eq!(
            resolve_plan(Some("text/html; charset=shift_jis"), html),
            CharsetPlan::Legacy(encoding_rs::SHIFT_JIS)
        );
        assert_eq!(
            resolve_plan(Some("text/html; charset=windows-1251"), html),
            CharsetPlan::Legacy(encoding_rs::WINDOWS_1251)
        );
        assert_eq!(
            resolve_plan(Some("text/html; charset=utf-16"), html),
            CharsetPlan::ToUtf8 { source: UTF_16LE }
        );
        assert_eq!(
            resolve_plan(Some("text/html; charset=x-bogus"), html),
            CharsetPlan::Keep
        );
    }

    #[test]
    fn meta_sniff_extracts_charset() {
        let gbk =
            b"<html><head><meta charset=\"gbk\"><title>t</title></head><body>x</body></html>";
        assert_eq!(sniff_meta(gbk), Some(encoding_rs::GBK));
        let http_equiv = b"<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=Shift_JIS\"></head></html>";
        assert_eq!(sniff_meta(http_equiv), Some(encoding_rs::SHIFT_JIS));
        let no_meta = b"<html><head><title>x</title></head><body>y</body></html>";
        assert_eq!(sniff_meta(no_meta), None);
        // 注释/脚本里的 meta 声明不算
        let in_script = b"<html><head><script>var s='<meta charset=gbk>';</script></head></html>";
        assert_eq!(sniff_meta(in_script), None);
        let in_comment = b"<html><head><!-- <meta charset=gbk> --></head></html>";
        assert_eq!(sniff_meta(in_comment), None);
        // meta 里的 utf-16 按 WHATWG 视为 utf-8
        let meta_utf16 = b"<html><head><meta charset=\"utf-16\"></head></html>";
        assert_eq!(sniff_meta(meta_utf16), Some(UTF_8));
    }

    #[test]
    fn bom_sniff_plans() {
        let utf16le = [0xFF, 0xFE, b'<', 0, b'h', 0];
        assert_eq!(
            sniff_plan(&utf16le),
            CharsetPlan::ToUtf8 { source: UTF_16LE }
        );
        let utf16be = [0xFE, 0xFF, 0, b'<', 0, b'h'];
        assert_eq!(
            sniff_plan(&utf16be),
            CharsetPlan::ToUtf8 { source: UTF_16BE }
        );
        let utf8bom = [0xEF, 0xBB, 0xBF, b'<', b'h', b't', b'm', b'l', b'>'];
        assert_eq!(sniff_plan(&utf8bom), CharsetPlan::Keep);
    }
}
