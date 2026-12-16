//! 内容类型**位掩码**，对应上游 `internal/networkrules/contenttype/contenttype.go`
//! （e9f2455）。
//!
//! v3.3 语义对齐（条目 3，2026-12-11）：上游把内容类型从"OR 条件列表"改成了
//! `contenttype.Mask` 位掩码（contenttype.go:10-46），本模块与之一一对应：
//!
//! * 12 个类型位（Document … Other），顺序与上游 iota 顺序一致；
//! * **零掩码＝规则不限制类型** ⇒ 匹配一切，包括 `Unknown`（无类型位、只有零掩码
//!   能匹配的流量，如原生 App 请求）；
//! * 非零掩码 ⇒ 请求类型位与掩码有交集才命中；
//! * `$~type` 取反 ⇒ `included &^ excluded`；若把 included 全排掉（结果为零掩码），
//!   上游视为错误并丢弃整条规则（"零掩码会变成匹配一切，与预期相反"，
//!   rule.go:189-199），本移植在 `Rule::build` 里同样报错。
//!
//! 旧实现是一组 `ContentType` 结构体 + `Condition::ContentType` OR 列表；掩码化后
//! `$document` 才真正成为"只拦文档"的窄规则（旧实现里它只是文档门标志，不带
//! 类型限制），这也是 hosts 行必须先改成 `$all` 的原因（见条目 1）。

use http::HeaderMap;
use zen_core::types::{ReqInfo, RequestType, ResInfo};

/// Document 位（导航文档）。
pub const DOCUMENT: u16 = 1 << 0;
/// Subdocument 位（iframe/frame）。
pub const SUBDOCUMENT: u16 = 1 << 1;
/// Script 位。
pub const SCRIPT: u16 = 1 << 2;
/// Stylesheet 位。
pub const STYLESHEET: u16 = 1 << 3;
/// Image 位。
pub const IMAGE: u16 = 1 << 4;
/// Font 位。
pub const FONT: u16 = 1 << 5;
/// Media 位（audio/track/video）。
pub const MEDIA: u16 = 1 << 6;
/// Object 位（object/embed/flash）。
pub const OBJECT: u16 = 1 << 7;
/// XMLHttpRequest 位（fetch/XHR）。
pub const XMLHTTPREQUEST: u16 = 1 << 8;
/// WebSocket 位。
pub const WEBSOCKET: u16 = 1 << 9;
/// Ping 位。
pub const PING: u16 = 1 << 10;
/// Other 位（无法归类的已知流量，如未知 `Sec-Fetch-Dest`、未识别 MIME）。
pub const OTHER: u16 = 1 << 11;

/// 全部类型位（上游 `contenttype.All`，contenttype.go:39-40）。
pub const ALL: u16 = (1 << 12) - 1;

/// 未分类流量（上游 `contenttype.Unknown`，contenttype.go:32-34）：没有类型位，
/// 只有零掩码规则（`$all` / 无内容类型修饰符）能匹配它。
pub const UNKNOWN: u16 = 0;

/// 修饰符名 → 类型位（上游 `ParseModifier` / `modifierTypes`，contenttype.go:48-101）。
///
/// 额外保留 v3.2.3 的 `css`→stylesheet 别名（v3.2.3 `contenttype.go:32-35`；上游已删，
/// 但真实语料里有 `$css` 写法，删掉会让整条规则被丢弃）。
pub fn parse_modifier(name: &str) -> Option<u16> {
    Some(match name {
        "document" | "doc" => DOCUMENT,
        "xmlhttprequest" | "xhr" => XMLHTTPREQUEST,
        "font" => FONT,
        "subdocument" => SUBDOCUMENT,
        "image" => IMAGE,
        "object" => OBJECT,
        "script" => SCRIPT,
        "stylesheet" | "css" => STYLESHEET,
        "media" => MEDIA,
        "websocket" => WEBSOCKET,
        "ping" => PING,
        "other" => OTHER,
        _ => return None,
    })
}

/// 掩码是否命中某类型（上游 `Mask.Matches`，contenttype.go:42-46）：
/// **零掩码匹配一切，含 `Unknown`**。
pub fn mask_matches(mask: u16, ty: u16) -> bool {
    mask == 0 || mask & ty != 0
}

/// 请求分类（上游 `FromRequest`，contenttype.go:103-123）＋本移植的无头回退。
///
/// 上游顺序：`Ping-To/Ping-From` + `text/ping` ⇒ Ping；有 `Sec-Fetch-Dest` ⇒ 查表，
/// 未知值 ⇒ Other；无 `Sec-Fetch-Dest` 时 WebSocket 升级头 ⇒ WebSocket，否则 `Unknown`。
///
/// 防御: zen-net 不保证补 `Sec-Fetch-*` 头，照抄上游会让 `$script`/`$image` 等规则
/// 在真实流量上整类失效（上游把无头流量归 `Unknown`，只有零掩码匹配；而 zen-desktop
/// 实测该流量按 `Other` 命中），因此无头时回退到 [`ReqInfo::req_type`]。
/// | 依据: `crates/zen-rules/src/modifier/contenttype.rs:78` 旧实现 + `tests/block_diff_regressions.rs:50-65`
/// | 移除: 代理层确认所有请求都带 `Sec-Fetch-Dest` 后，删掉回退、与上游完全一致。
pub fn from_request(req: &ReqInfo) -> u16 {
    let strict = from_request_strict(req);
    if strict != UNKNOWN {
        return strict;
    }
    request_type_to_bit(req.req_type)
}

/// 上游 `FromRequest` 的严格形态：无 `Sec-Fetch-Dest` 且非 WebSocket ⇒ `Unknown`。
///
/// 响应侧（[`from_response`]）按上游口径用它：请求给不出类型时才看响应 MIME，
/// 不能先用 `req_type` 回退，否则响应侧永远走不到 MIME 分支。
fn from_request_strict(req: &ReqInfo) -> u16 {
    let has_ping = !req.header("Ping-To").unwrap_or("").is_empty()
        || !req.header("Ping-From").unwrap_or("").is_empty();
    if has_ping && header_mime(&req.headers).as_deref() == Some("text/ping") {
        return PING;
    }

    if let Some(dest) = req.header("Sec-Fetch-Dest") {
        return sec_fetch_dest(dest).unwrap_or(OTHER);
    }

    if header_contains(&req.headers, "Connection", "upgrade")
        && header_contains(&req.headers, "Upgrade", "websocket")
    {
        return WEBSOCKET;
    }
    UNKNOWN
}

/// `Sec-Fetch-Dest` → 类型位（上游 `secFetchDestMap`，contenttype.go:66-81）。
pub fn sec_fetch_dest(dest: &str) -> Option<u16> {
    Some(match dest.to_ascii_lowercase().as_str() {
        "document" => DOCUMENT,
        "empty" => XMLHTTPREQUEST,
        "font" => FONT,
        "frame" | "iframe" => SUBDOCUMENT,
        "image" => IMAGE,
        "object" => OBJECT,
        "script" => SCRIPT,
        "style" => STYLESHEET,
        "audio" | "track" | "video" => MEDIA,
        "websocket" => WEBSOCKET,
        _ => return None,
    })
}

/// 响应分类（上游 `FromResponse`，contenttype.go:125-144）：请求给不出类型时看响应 MIME。
///
/// 契约形态 `Rule::should_match_res(&ResInfo)` 没有请求对象 ⇒ 直接按 MIME 判。
pub fn from_response(req: Option<&ReqInfo>, res: &ResInfo) -> u16 {
    if let Some(req) = req {
        let t = from_request_strict(req);
        if t != UNKNOWN {
            return t;
        }
    }
    let Some(mime) = res.media_type() else {
        return UNKNOWN;
    };
    match_response_mime(&mime)
}

/// `Content-Type` MIME → 类型位（上游 `mimeTypeMap`，contenttype.go:82-93）。
/// 未识别 MIME ⇒ `Other`（上游 contenttype.go:143）；无 MIME ⇒ 调用方给 `Unknown`。
fn match_response_mime(mime: &str) -> u16 {
    let exact = match mime {
        "text/css" => STYLESHEET,
        "text/ping" => PING,
        "text/javascript" => SCRIPT,
        "application/javascript" => SCRIPT,
        "image" => IMAGE,
        "audio" => MEDIA,
        "video" => MEDIA,
        "font" => FONT,
        "application/x-shockwave-flash" => OBJECT,
        _ => 0,
    };
    if exact != 0 {
        return exact;
    }
    let top_level = mime.split('/').next().unwrap_or("");
    match top_level {
        "image" => IMAGE,
        "audio" | "video" => MEDIA,
        "font" => FONT,
        _ => OTHER,
    }
}

/// `ReqInfo.req_type`（代理层推断）→ 类型位；只用于无 Fetch Metadata 的回退。
fn request_type_to_bit(req_type: RequestType) -> u16 {
    match req_type {
        RequestType::Document => DOCUMENT,
        RequestType::Subdocument => SUBDOCUMENT,
        RequestType::Stylesheet => STYLESHEET,
        RequestType::Script => SCRIPT,
        RequestType::Image => IMAGE,
        RequestType::Font => FONT,
        RequestType::Object => OBJECT,
        RequestType::XmlHttpRequest => XMLHTTPREQUEST,
        RequestType::Ping => PING,
        RequestType::Media => MEDIA,
        RequestType::Websocket => WEBSOCKET,
        RequestType::Other => OTHER,
    }
}

/// 取 `Content-Type` 的媒体类型（去参数、转小写）。上游 `mimeType`（contenttype.go:157-161）。
fn header_mime(headers: &HeaderMap) -> Option<String> {
    let value = headers.get("Content-Type")?.to_str().ok()?;
    if value.is_empty() {
        return None;
    }
    let mime = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime.is_empty() {
        None
    } else {
        Some(mime)
    }
}

/// 头值是否含某 token（逗号分隔、忽略大小写）。上游 `headerContains`（contenttype.go:146-155）。
fn header_contains(headers: &HeaderMap, name: &str, value: &str) -> bool {
    for raw in headers.get_all(name).iter() {
        let Ok(text) = raw.to_str() else { continue };
        for part in text.split(',') {
            if part.trim().eq_ignore_ascii_case(value) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_mask_matches_everything_including_unknown() {
        assert!(mask_matches(0, UNKNOWN));
        assert!(mask_matches(0, IMAGE));
        assert!(!mask_matches(IMAGE, UNKNOWN));
        assert!(mask_matches(IMAGE, IMAGE));
        assert!(!mask_matches(IMAGE, SCRIPT));
    }

    #[test]
    fn modifier_names_follow_upstream_map() {
        for (name, bit) in [
            ("document", DOCUMENT),
            ("doc", DOCUMENT),
            ("xmlhttprequest", XMLHTTPREQUEST),
            ("xhr", XMLHTTPREQUEST),
            ("font", FONT),
            ("subdocument", SUBDOCUMENT),
            ("image", IMAGE),
            ("object", OBJECT),
            ("script", SCRIPT),
            ("stylesheet", STYLESHEET),
            ("css", STYLESHEET),
            ("media", MEDIA),
            ("websocket", WEBSOCKET),
            ("ping", PING),
            ("other", OTHER),
        ] {
            assert_eq!(parse_modifier(name), Some(bit), "{name}");
        }
        assert_eq!(parse_modifier("bogus"), None);
    }

    #[test]
    fn all_is_every_type_bit() {
        assert_eq!(ALL.count_ones(), 12);
    }
}
