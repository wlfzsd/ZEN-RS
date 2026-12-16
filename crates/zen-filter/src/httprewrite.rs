//! HTML 注入点与响应体解压/重编码。
//!
//! Go 侧来源：
//! * `internal/httprewrite/html.go:1-120`：`AppendHTMLHeadContents` /
//!   `PrependHTMLBodyContents`（用 `golang.org/x/net/html` tokenizer 找 `</head>` / `<body>`）
//! * `internal/httprewrite/rawbody.go:27-75`：`StreamRewrite`/`BufferRewrite`（解码后改写；
//!   `Content-Length`/`Content-Encoding`/`Content-Type` 的落点见 `rawbody.go:38-44,68-74`）
//! * `internal/httprewrite/rawbody.go:110-136`：`decompressReader` 按 `Content-Encoding`
//!   （gzip/deflate/br/zstd）解压；Go 的 `deflate` 只按裸 deflate（RFC 1951）解
//!   （`rawbody.go:121-122`），且**明确不解多层编码**（`rawbody.go:110-111` 注释）。
//!
//! # 与 Go 的差异
//!
//! * 不引入 HTML 解析器：按字节找 `</head` / `<html` / `<body` 的开标签（ASCII 大小写
//!   不敏感）。Go 用 tokenizer，能正确处理注释/脚本里的 `</head>` 文本；本实现会在
//!   `<script>var s="</head>"</script>` 这类内容里错误地把注入点提前。过滤器注入的是
//!   `display:none` 样式与 scriptlet，位置错误只影响样式生效范围，不产生 XSS；这里
//!   接受该近似，并在报告里注明。
//! * Go 找不到 `</head>` 时返回错误、正文原样返回；本 crate 按任务要求提供兜底链
//!   `</head>` → `<html>` 之后 → `<body>` 之后 → 文档最前，返回值带 `anchor` 说明命中哪一级。
//! * 压缩体：Go 只解一层编码且不重编码（`BufferRewrite` 直接删 `Content-Encoding`、
//!   把解码后的正文交给下游重新压缩，`rawbody.go:68-74`）。本实现按任务要求：
//!   解出**整条编码链**（右→左），改写后按**原链**（左→右）重编码并保留原
//!   `Content-Encoding` 头；这样客户端拿到的仍是自己能解的同一编码。
//!   同时补 `x-gzip` 别名与 `deflate` 的 zlib 包裹/裸流两形态（Go 只认裸流）。
//! * 字符集：对齐 Go zen-plus `internal/httprewrite/rawbody.go:224-323`
//!   （`openRawBody` / `bodyCharsetCodec` / `newDecodedReader`）——GBK/Shift_JIS/
//!   windows-125x/UTF-16 等非 UTF-8 响应按声明字符集（或嗅探结果）解码成 UTF-8 供改写，
//!   写出时旧式编码重编码回原字符集并保留原 `Content-Type`，UTF-16/嗅探命中编码转
//!   UTF-8 并改标 charset。实现见 [`crate::charset`]；与 Go 的安全边界差异（嗅探未检出
//!   按严格 UTF-8、不可表示字符拒绝改写）见该模块头。
//! * 解码失败（数据损坏/截断/超限）返回 `Err`，调用方（[`crate::injector::CosmeticInjector`]）
//!   原样透传原始字节——绝不把半截内容发给客户端（Go 侧错误向上返回后同样跳过改写，
//!   见 `rawbody.go:56-64`）。

use std::io::{Read, Write};
use std::sync::OnceLock;

use zen_core::types::ResInfo;

use crate::charset::CharsetPlan;

/// 解压后正文上限（防压缩炸弹：几 KB 的压缩体可以膨胀成 GB 级内存）。
///
/// 防御: 解压产物超过上限按解码失败处理、调用方原样透传，避免恶意压缩体撑爆内存
/// | 依据: Go `internal/httprewrite/rawbody.go:56-64` 读取/解码出错即向上返回并跳过改写
/// | 移除: 注入链路改为流式处理或另有独立内存配额之后
const MAX_DECODED_BODY_BYTES: usize = 64 * 1024 * 1024;

/// 允许的 `Content-Encoding` 层数上限（防构造上万个空编码层拖慢解析）。
///
/// 防御: 编码链由上游控制，层数超限按解码失败透传，防止深层嵌套拖慢解析
/// | 依据: Go `internal/httprewrite/rawbody.go:110-111` 明确只解单层编码（多层是本移植扩展）
/// | 移除: 实测出现合法站点使用超过 8 层 Content-Encoding 之后
const MAX_ENCODING_LAYERS: usize = 8;

/// 默认的 zstd 解码窗口上限（`window_log_max`，2^23 = 8 MiB），对齐 Go 原版 #882。
///
/// zstd 解码器自身默认允许 27（128 MiB）窗口；异常帧可声明大窗口放大解码内存。这里在
/// zstd 分支显式设上限；超限帧按解码失败返回 [`RawBodyError::DecodeFailed`]，调用方
/// （engine / injector）沿用现有 fail-open：原字节透传 / 跳过注入。
/// 可用 `ZEN_ZSTD_WINDOW_LOG_MAX` 覆盖：`0` = 不限（旧行为），`10..=27` 按值。
const DEFAULT_ZSTD_WINDOW_LOG_MAX: u32 = 23;

/// zstd 解码窗口指数可配置的上界（zstd 帧格式上限 2^27，也是 zstd 解码器默认上限）。
const MAX_ZSTD_WINDOW_LOG_MAX: u32 = 27;

/// zstd 解码器 `window_log_max` 参数的最小合法指数（zstd `ZSTD_WINDOWLOG_ABSOLUTEMIN`）。
///
/// zstd 对 `window_log_max` 的合法区间是 `[10, 31]`；小于 10 会让 `set_parameter`
/// 返回 out-of-bounds，因此与其它非法值一样回退默认值并告警，不把坏配置带进每次解码。
const MIN_ZSTD_WINDOW_LOG_MAX: u32 = 10;

/// 覆盖 zstd 解码窗口上限的环境变量名：`0` = 不限（旧行为），`10..=27` 按值，其他值非法。
const ZSTD_WINDOW_LOG_MAX_ENV: &str = "ZEN_ZSTD_WINDOW_LOG_MAX";

/// 单层 `Content-Encoding` 编码算法。
///
/// `deflate` 在真实站点上有两种互不兼容的形态：RFC 1950（zlib 包裹）与 RFC 1951
/// （裸 deflate）。解码时要探测，**重编码时必须按探测到的原形态输出**，否则浏览器解不开。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentCoding {
    /// `Content-Encoding: gzip`（含 `x-gzip` 别名）。
    Gzip,
    /// `Content-Encoding: deflate`，zlib 包裹形态（RFC 1950）。
    DeflateZlib,
    /// `Content-Encoding: deflate`，裸 deflate 形态（RFC 1951，部分服务器误发这种）。
    DeflateRaw,
    /// `Content-Encoding: br`（brotli）。
    Brotli,
    /// `Content-Encoding: zstd`。
    Zstd,
}

impl ContentCoding {
    /// 头里对应的编码名（写日志/错误信息用；`deflate` 两种形态同名）。
    pub fn name(self) -> &'static str {
        match self {
            ContentCoding::Gzip => "gzip",
            ContentCoding::DeflateZlib | ContentCoding::DeflateRaw => "deflate",
            ContentCoding::Brotli => "br",
            ContentCoding::Zstd => "zstd",
        }
    }
}

/// 解析 `Content-Encoding` 时的单层 token：`deflate` 的具体形态要到解码时才探测。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodingToken {
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

/// 解码后的响应体：UTF-8 正文 + 重编码所需的原编码链。
///
/// `codings` 顺序与 HTTP 语义一致（从左到右 = 原始应用顺序），
/// 例如 `Content-Encoding: gzip, br` → `[Gzip, Brotli]`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBody {
    /// 解码后的 UTF-8 文本（字符集检查已通过）。
    pub text: String,
    /// 原响应的编码链（左→右）；空表示 identity。
    pub codings: Vec<ContentCoding>,
    /// 字符集处理计划（解码来源 + 写出时要做的转码/改标），见 [`CharsetPlan`]。
    pub charset: CharsetPlan,
}

impl DecodedBody {
    /// 按原编码链（左→右）重编码改写后的正文，得到与原响应同编码的字节。
    ///
    /// 失败返回 `RawBodyError`，调用方必须放弃改写并原样透传原始 body。
    /// 2026-12-13（用户令：文档请求内存增量必须 < 4MB/3 次）：入参按值接收——identity 时
    /// 直接原样返回（不再为整页多分配一份 1.5MB 的 `to_vec`），压缩时以入参为新缓冲起点。
    /// 调用方（`injector.rs`）在此之后不再使用 `RewrittenBody.bytes`，字节语义与旧实现相同。
    pub fn encode(&self, payload: Vec<u8>) -> Result<Vec<u8>, RawBodyError> {
        encode_with_plan(&self.codings, self.charset, payload)
    }
}

/// 按显式「编码链 + 字符集计划」把改写后的 UTF-8 文本重编码成线上字节。
///
/// 顺序与 Go `rawBody` 一致：先字符集编码（旧式编码回原字符集；UTF-8/ToUtf8 原样），
/// 再按 `Content-Encoding` 链（左→右）压缩。`Keep` 时零额外拷贝（沿用旧行为）。
pub fn encode_with_plan(
    codings: &[ContentCoding],
    charset: CharsetPlan,
    payload: Vec<u8>,
) -> Result<Vec<u8>, RawBodyError> {
    let transcoded = if charset == CharsetPlan::Keep {
        payload
    } else {
        let text = String::from_utf8(payload).map_err(|_| RawBodyError::InvalidUtf8)?;
        crate::charset::encode_from_utf8(charset, &text)?
    };
    encode_with_codings(codings, transcoded)
}

/// 按显式编码链（左→右）重编码正文。
///
/// 2026-12-15 用户令：S-B6 F-B6.4——`FilterEngine::handle_response` 的正文级规则路径
/// 消费 `DecodedBody.text` 后仍需用原编码链重编码；抽成独立函数，避免为调用
/// `DecodedBody::encode` 而重建结构体或复制编码链。
pub fn encode_with_codings(
    codings: &[ContentCoding],
    payload: Vec<u8>,
) -> Result<Vec<u8>, RawBodyError> {
    let mut data = payload;
    for coding in codings {
        data = encode_coding(*coding, &data)?;
    }
    Ok(data)
}

/// 改写结果：新正文 + 命中的插入锚点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteResult {
    pub bytes: Vec<u8>,
    /// `head` / `html` / `body` / `prepend`。
    pub anchor: &'static str,
}

/// 响应体解码/重编码失败原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawBodyError {
    /// 有 `Content-Encoding` 且不是支持的编码（identity 除外）。
    UnsupportedEncoding(String),
    /// `Content-Encoding` 层数超过 `MAX_ENCODING_LAYERS`。
    TooManyEncodings { count: usize },
    /// `Content-Type` 的 charset 不受支持（旧版本对一切非 UTF-8 charset 返回该错误；
    /// 现由 [`crate::charset`] 转码/嗅探/严格 UTF-8 路径取代，保留变体以兼容外部匹配）。
    UnsupportedCharset(String),
    /// 正文不是合法 UTF-8。
    InvalidUtf8,
    /// 解压失败（数据损坏/截断/格式不符）。
    DecodeFailed { encoding: String, detail: String },
    /// 解压后超过 `MAX_DECODED_BODY_BYTES`（防压缩炸弹）。
    DecodedBodyTooLarge { encoding: String, limit: usize },
    /// 重编码失败（内存/参数问题，正常不应发生）。
    EncodeFailed { encoding: String, detail: String },
}

impl std::fmt::Display for RawBodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RawBodyError::UnsupportedEncoding(e) => {
                write!(f, "unsupported content-encoding {e:?}")
            }
            RawBodyError::TooManyEncodings { count } => write!(
                f,
                "too many content-encoding layers ({count} > {MAX_ENCODING_LAYERS})"
            ),
            RawBodyError::UnsupportedCharset(c) => write!(f, "unsupported charset {c:?}"),
            RawBodyError::InvalidUtf8 => f.write_str("body is not valid UTF-8"),
            RawBodyError::DecodeFailed { encoding, detail } => write!(
                f,
                "decode content-encoding {encoding:?} failed: {detail}"
            ),
            RawBodyError::DecodedBodyTooLarge { encoding, limit } => write!(
                f,
                "decoded content-encoding {encoding:?} body exceeds the {limit}-byte safety limit"
            ),
            RawBodyError::EncodeFailed { encoding, detail } => write!(
                f,
                "encode content-encoding {encoding:?} failed: {detail}"
            ),
        }
    }
}

impl std::error::Error for RawBodyError {}

/// 取可改写的 UTF-8 正文、原编码链与字符集计划。
///
/// 解码顺序与 HTTP 语义一致：`Content-Encoding: gzip, br` 表示先 gzip 后 br，
/// 所以解码从右到左（先 br 再 gzip）；返回值里的 `codings` 已转回从左到右的顺序，
/// 调用方改写后用 [`DecodedBody::encode`] 即可得到与原响应同编码的 body。
///
/// 字符集：解压后按 [`crate::charset::resolve_plan`] 决定（声明旧式编码 → 解码供改写，
/// 写出时重编码回原字符集；UTF-16/嗅探命中 → UTF-8 + 改标；其余严格 UTF-8）。
///
/// `Err` 表示应跳过注入并按原样转发——调用方**不得**修改响应体。
pub fn decode_body(res: &ResInfo) -> Result<DecodedBody, RawBodyError> {
    let tokens = parse_encoding_header(res.header("Content-Encoding"))?;

    let mut data = res.body.clone();
    let mut applied: Vec<ContentCoding> = Vec::with_capacity(tokens.len());
    for token in tokens.iter().rev() {
        let (decoded, coding) = match token {
            CodingToken::Gzip => (
                read_with_limit(flate2::read::MultiGzDecoder::new(data.as_slice()), "gzip")?,
                ContentCoding::Gzip,
            ),
            CodingToken::Deflate => decode_deflate(&data)?,
            CodingToken::Brotli => (
                read_with_limit(brotli::Decompressor::new(data.as_slice(), 4096), "br")?,
                ContentCoding::Brotli,
            ),
            CodingToken::Zstd => {
                let mut decoder =
                    zstd::stream::read::Decoder::new(data.as_slice()).map_err(|e| {
                        RawBodyError::DecodeFailed {
                            encoding: "zstd".to_string(),
                            detail: e.to_string(),
                        }
                    })?;
                // 对齐 Go 原版 #882：zstd 解码窗口上限默认 8 MiB；`=0` 时不设上限（旧行为）。
                // `Decoder::new` 不读输入，`window_log_max` 必须在首读前设置（zstd 要求初始
                // stage）；设置失败按解码失败处理（调用方 fail-open 原字节透传），不吞错。
                if let Some(log) = zstd_window_setting().limit {
                    decoder
                        .window_log_max(log)
                        .map_err(|e| RawBodyError::DecodeFailed {
                            encoding: "zstd".to_string(),
                            detail: format!("window_log_max({log}): {e}"),
                        })?;
                }
                (read_with_limit(decoder, "zstd")?, ContentCoding::Zstd)
            }
        };
        data = decoded;
        applied.push(coding);
    }
    // 解码是右→左，重编码要左→右。
    applied.reverse();

    // 字符集判定必须在解压之后（缺失/未知 charset 的 `<meta>` 嗅探要读解压后的正文；
    // Go `openRawBody` 同样先建解压 reader 再交给 `charset.NewReader` 嗅探）。
    let charset = crate::charset::resolve_plan_for_response(res, &data);
    let text = crate::charset::decode_to_utf8(charset, data)?;
    Ok(DecodedBody {
        text,
        codings: applied,
        charset,
    })
}

/// `ZEN_ZSTD_WINDOW_LOG_MAX` 的取值来源（首用自报与测试用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZstdWindowSource {
    /// 未设置或非法回退：使用默认 23（8 MiB）。
    Default,
    /// 显式配置的 `10..=27`，按值生效。
    Config,
    /// 显式配置 `0`：不设上限（旧行为）。
    Off,
}

impl ZstdWindowSource {
    fn as_str(self) -> &'static str {
        match self {
            ZstdWindowSource::Default => "default",
            ZstdWindowSource::Config => "config",
            ZstdWindowSource::Off => "off",
        }
    }
}

/// `ZEN_ZSTD_WINDOW_LOG_MAX` 的解析结果（来源 + 原始值，用于首用自报与单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ZstdWindowSetting {
    /// 生效的 `window_log_max`；`None` 表示不设上限（旧行为）。
    limit: Option<u32>,
    /// 取值来源：`default` / `config` / `off`。
    source: ZstdWindowSource,
    /// 环境变量原始值（未设置时 `None`）；非法时保留原文便于告警。
    raw: Option<String>,
    /// 原始值非法、已回退默认值（仅用于告警/测试）。
    invalid: bool,
}

impl ZstdWindowSetting {
    /// 生效值文案（日志/测试用）：`23 (8 MiB)` / `off (unlimited)`。
    fn effective_label(&self) -> String {
        match self.limit {
            Some(log) => {
                let bytes = 1u64 << log;
                if bytes >= 1 << 20 {
                    format!("{log} ({} MiB)", bytes >> 20)
                } else {
                    format!("{log} ({} KiB)", bytes >> 10)
                }
            }
            None => "off (unlimited)".to_string(),
        }
    }

    /// 首用自报（生效值 + 来源 + 被提升的配置值）。
    ///
    /// 本实现**不夹紧**配置值：合法值按值生效、非法值回退默认并告警，因此不存在被提升的
    /// 配置值，固定报告 `raised_config=none`。
    fn self_report(&self) -> String {
        format!(
            "zstd window_log_max: effective={} source={} raised_config=none raw={:?}",
            self.effective_label(),
            self.source.as_str(),
            self.raw.as_deref()
        )
    }
}

/// 解析 `ZEN_ZSTD_WINDOW_LOG_MAX`：未设置 → 默认 23；`0` → 不限（旧行为）；`10..=27` 按值；
/// 其他（含 `1..=9`、`28+`、非数字、空串）→ 默认 23 并标记非法（由首用处告警）。
fn parse_zstd_window_setting(raw: Option<&str>) -> ZstdWindowSetting {
    let default = |raw: Option<&str>, invalid: bool| ZstdWindowSetting {
        limit: Some(DEFAULT_ZSTD_WINDOW_LOG_MAX),
        source: ZstdWindowSource::Default,
        raw: raw.map(str::to_string),
        invalid,
    };
    let Some(raw) = raw else {
        return default(None, false);
    };
    match raw.parse::<u32>() {
        Ok(0) => ZstdWindowSetting {
            limit: None,
            source: ZstdWindowSource::Off,
            raw: Some(raw.to_string()),
            invalid: false,
        },
        Ok(log) if (MIN_ZSTD_WINDOW_LOG_MAX..=MAX_ZSTD_WINDOW_LOG_MAX).contains(&log) => {
            ZstdWindowSetting {
                limit: Some(log),
                source: ZstdWindowSource::Config,
                raw: Some(raw.to_string()),
                invalid: false,
            }
        }
        _ => default(Some(raw), true),
    }
}

/// 首次使用时解析环境变量并自报生效值；之后复用缓存（`OnceLock`）。
fn zstd_window_setting() -> &'static ZstdWindowSetting {
    static SETTING: OnceLock<ZstdWindowSetting> = OnceLock::new();
    SETTING.get_or_init(|| {
        let raw = std::env::var(ZSTD_WINDOW_LOG_MAX_ENV).ok();
        let setting = parse_zstd_window_setting(raw.as_deref());
        if setting.invalid {
            zen_core::zlog_warn!(
                "invalid {}={:?}: expected 0 (off/unlimited) or {}..={}; falling back to default {}",
                ZSTD_WINDOW_LOG_MAX_ENV,
                setting.raw.as_deref().unwrap_or(""),
                MIN_ZSTD_WINDOW_LOG_MAX,
                MAX_ZSTD_WINDOW_LOG_MAX,
                DEFAULT_ZSTD_WINDOW_LOG_MAX
            );
        }
        zen_core::zlog_info!("{}", setting.self_report());
        setting
    })
}

/// 把 `Content-Encoding` 头解析成 token 链（左→右）；空/identity 视为无编码。
///
/// `x-gzip` 是早期服务器常用的 gzip 别名（MDN Content-Encoding 文档列出的等价写法）；
/// Go 的 `rawbody.go:114-135` 只认 `gzip`，这里补齐别名。
fn parse_encoding_header(header: Option<&str>) -> Result<Vec<CodingToken>, RawBodyError> {
    let Some(raw) = header else {
        return Ok(Vec::new());
    };
    let mut tokens = Vec::new();
    for part in raw.split(',') {
        let token = part.trim().to_ascii_lowercase();
        if token.is_empty() || token == "identity" {
            continue;
        }
        if tokens.len() >= MAX_ENCODING_LAYERS {
            return Err(RawBodyError::TooManyEncodings {
                count: tokens.len() + 1,
            });
        }
        tokens.push(match token.as_str() {
            "gzip" | "x-gzip" => CodingToken::Gzip,
            "deflate" => CodingToken::Deflate,
            "br" => CodingToken::Brotli,
            "zstd" => CodingToken::Zstd,
            other => return Err(RawBodyError::UnsupportedEncoding(other.to_string())),
        });
    }
    Ok(tokens)
}

/// 从解压后的字节里读满最多 `MAX_DECODED_BODY_BYTES`，超限即报错。
fn read_with_limit<R: Read>(mut reader: R, encoding: &'static str) -> Result<Vec<u8>, RawBodyError> {
    let mut out = Vec::new();
    let mut limited = reader.by_ref().take(MAX_DECODED_BODY_BYTES as u64 + 1);
    limited
        .read_to_end(&mut out)
        .map_err(|e| RawBodyError::DecodeFailed {
            encoding: encoding.to_string(),
            detail: e.to_string(),
        })?;
    if out.len() > MAX_DECODED_BODY_BYTES {
        return Err(RawBodyError::DecodedBodyTooLarge {
            encoding: encoding.to_string(),
            limit: MAX_DECODED_BODY_BYTES,
        });
    }
    Ok(out)
}

/// 解 `deflate`：先按 zlib 包裹（RFC 1950）解，失败再按裸 deflate（RFC 1951）解。
///
/// 防御: 真实服务器两种形态都在用（RFC 9110 只规定 deflate 语义，历史实现不统一），
///       只按一种解会让另一类站点整页改写失败
/// | 依据: Go `rawbody.go:121-122` 只解裸 deflate（`flate.NewReader`），zlib 包裹形态
///         在 Go 侧同样解不开；本移植按任务要求补齐两种
/// | 移除: 若上游样本统计确认不再出现 zlib 包裹形态的 deflate 响应
fn decode_deflate(data: &[u8]) -> Result<(Vec<u8>, ContentCoding), RawBodyError> {
    let zlib_error = match read_with_limit(flate2::read::ZlibDecoder::new(data), "deflate") {
        Ok(decoded) => return Ok((decoded, ContentCoding::DeflateZlib)),
        // 超限是安全边界，不应再拿裸流重试（同一份数据只会再次超限）。
        Err(e @ RawBodyError::DecodedBodyTooLarge { .. }) => return Err(e),
        Err(e) => e,
    };
    match read_with_limit(flate2::read::DeflateDecoder::new(data), "deflate") {
        Ok(decoded) => Ok((decoded, ContentCoding::DeflateRaw)),
        Err(raw_error) => Err(RawBodyError::DecodeFailed {
            encoding: "deflate".to_string(),
            detail: format!("not zlib-wrapped ({zlib_error}); not raw deflate ({raw_error})"),
        }),
    }
}

/// 单层重编码（与解码时探测到的形态一一对应）。
fn encode_coding(coding: ContentCoding, payload: &[u8]) -> Result<Vec<u8>, RawBodyError> {
    match coding {
        ContentCoding::Gzip => {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(payload).map_err(|e| encode_error(coding, e))?;
            encoder.finish().map_err(|e| encode_error(coding, e))
        }
        ContentCoding::DeflateZlib => {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(payload).map_err(|e| encode_error(coding, e))?;
            encoder.finish().map_err(|e| encode_error(coding, e))
        }
        ContentCoding::DeflateRaw => {
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(payload).map_err(|e| encode_error(coding, e))?;
            encoder.finish().map_err(|e| encode_error(coding, e))
        }
        ContentCoding::Brotli => {
            // 质量 5 / 窗口 22（4 MiB）是 brotli 的常规网页压缩档位；改写后体积略增无妨。
            let mut encoder = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
            encoder.write_all(payload).map_err(|e| encode_error(coding, e))?;
            encoder.finish().map_err(|e| encode_error(coding, e))
        }
        ContentCoding::Zstd => {
            zstd::stream::encode_all(payload, 3).map_err(|e| encode_error(coding, e))
        }
    }
}

fn encode_error(coding: ContentCoding, e: std::io::Error) -> RawBodyError {
    RawBodyError::EncodeFailed {
        encoding: coding.name().to_string(),
        detail: e.to_string(),
    }
}

/// ASCII 大小写不敏感地在 `haystack` 中找 `needle` 的字节位置。
pub fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let end = haystack.len() - needle.len();
    let first = needle[0].to_ascii_lowercase();
    for i in 0..=end {
        if haystack[i].to_ascii_lowercase() != first {
            continue;
        }
        if haystack[i..i + needle.len()]
            .iter()
            .zip(needle.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Some(i);
        }
    }
    None
}

/// 从 `from` 开始找第一个 `>` 之后的偏移；找不到返回 `None`。
fn after_open_tag(haystack: &[u8], from: usize) -> Option<usize> {
    haystack[from..]
        .iter()
        .position(|&b| b == b'>')
        .map(|p| from + p + 1)
}

/// 在 `</head>` 前插入内容（元素隐藏 CSS / scriptlet 脚本）。
///
/// 兜底链（Go 只有第一级，找不到就报错）：
/// 1. `</head>` 前（正确位置，`anchor = "head"`）；
/// 2. `<html ...>` 开标签之后（`anchor = "html"`）；
/// 3. `<body ...>` 开标签之后（`anchor = "body"`，此时 `<style>` 在 body 里仍生效，
///    `<script>` 执行时机略晚于 head）；
/// 4. 文档最前（`anchor = "prepend"`，连 `<html>` 都没有的片段/纯文本）。
///
/// 为什么加兜底：过滤列表命中但页面 HTML 不规范（少 `</head>`、XHTML 自闭合写法）时，
/// Go 的做法是整页注入失败，用户看不到任何元素隐藏效果；宁可位置不完美也要让规则生效。
pub fn append_head_contents(html: &[u8], payload: &[u8]) -> RewriteResult {
    if let Some(pos) = find_ascii_case_insensitive(html, b"</head") {
        return insert_at(html, pos, payload, "head");
    }
    if let Some(start) = find_ascii_case_insensitive(html, b"<html") {
        if let Some(pos) = after_open_tag(html, start) {
            return insert_at(html, pos, payload, "html");
        }
    }
    if let Some(start) = find_ascii_case_insensitive(html, b"<body") {
        if let Some(pos) = after_open_tag(html, start) {
            return insert_at(html, pos, payload, "body");
        }
    }
    // 防御: 页面没有 </head>/<html>/<body> 时仍然注入，避免规则整体失效
    // | 依据: 任务要求提供兜底（Go httprewrite/html.go:39-57 此处直接返回错误）
    // | 移除: 引入 HTML tokenizer 且能确认调用方只处理完整文档之后
    let mut bytes = Vec::with_capacity(payload.len() + html.len());
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(html);
    RewriteResult {
        bytes,
        anchor: "prepend",
    }
}

/// 在 `<body ...>` 开标签后插入内容（Go: `PrependHTMLBodyContents`）。
pub fn prepend_body_contents(html: &[u8], payload: &[u8]) -> RewriteResult {
    if let Some(start) = find_ascii_case_insensitive(html, b"<body") {
        if let Some(pos) = after_open_tag(html, start) {
            return insert_at(html, pos, payload, "body");
        }
    }
    if let Some(start) = find_ascii_case_insensitive(html, b"<html") {
        if let Some(pos) = after_open_tag(html, start) {
            return insert_at(html, pos, payload, "html");
        }
    }
    // 防御: 无 <body>/<html> 的片段同样注入，理由同上
    // | 依据: Go httprewrite/html.go:59-100 的 PrependHTMLBodyContents 只处理 <body>
    // | 移除: 引入 HTML tokenizer 后
    let mut bytes = Vec::with_capacity(payload.len() + html.len());
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(html);
    RewriteResult {
        bytes,
        anchor: "prepend",
    }
}

fn insert_at(html: &[u8], pos: usize, payload: &[u8], anchor: &'static str) -> RewriteResult {
    let mut bytes = Vec::with_capacity(html.len() + payload.len());
    bytes.extend_from_slice(&html[..pos]);
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&html[pos..]);
    RewriteResult { bytes, anchor }
}

/// 2026-12-15 用户令：S-B6 F-B6.5b——正文被改写后同步更新缓存验证器。
///
/// 依据：`filter_extra_steps.md` R10（命中改写后 ETag/Cache-Control 仍为源站原值，
/// 强校验器与改写后正文不一致，缓存/条件请求可能拿到旧表示；lead m02004 裁决
/// 「ETag/Cache-Control 命中改写后同步更新」）。
///
/// 调用契约：仅在**正文确实被改写**之后调用；未命中/正文未变一律不调用，保证
/// no-hit 的 T4/T5（头值不变）与命中未改写端点（如 XHTML 无 token）零差异。
///
/// 规则：
/// * `ETag`：存在才更新——按改写后**最终线上正文**（`res.body`，压缩响应为重编码后的
///   字节）算 sha256 前 16 位十六进制，写成强校验器 `"<16hex>"`；原值以 `W/` 开头时
///   保持弱前缀 `W/"<16hex>"`；不存在不新增。
/// * `Cache-Control`：存在才更新——原值已含 `no-store` 时保持原值（本就不可缓存）；
///   否则强制重新验证：`no-cache`（原值含 `private` 时保留为 `no-cache, private`）；
///   不存在不新增。
/// * 其它验证器/新鲜度头（`Last-Modified`/`Expires`/`Age` 等）不在本期范围，见
///   S-B6 报告残余风险。
pub fn refresh_rewritten_validators(res: &mut ResInfo) {
    if let Some(old_etag) = res.header("ETag").map(ToOwned::to_owned) {
        let weak = old_etag.trim_start().starts_with("W/");
        let hash = crate::list_store::sha256_hex(&res.body);
        let short = &hash[..16];
        let new_etag = if weak {
            format!("W/\"{short}\"")
        } else {
            format!("\"{short}\"")
        };
        res.set_header("ETag", &new_etag);
    }
    if let Some(old_cc) = res.header("Cache-Control").map(ToOwned::to_owned) {
        let directives: Vec<String> = old_cc
            .split(',')
            .map(|part| {
                part.trim()
                    .split('=')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .filter(|d| !d.is_empty())
            .collect();
        if !directives.iter().any(|d| d == "no-store") {
            let new_cc = if directives.iter().any(|d| d == "private") {
                "no-cache, private"
            } else {
                "no-cache"
            };
            res.set_header("Cache-Control", new_cc);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zstd_window_setting_default_when_unset() {
        let s = parse_zstd_window_setting(None);
        assert_eq!(s.limit, Some(23));
        assert_eq!(s.source, ZstdWindowSource::Default);
        assert_eq!(s.raw, None);
        assert!(!s.invalid);
        assert_eq!(
            s.self_report(),
            "zstd window_log_max: effective=23 (8 MiB) source=default raised_config=none raw=None"
        );
    }

    #[test]
    fn zstd_window_setting_zero_means_off_legacy() {
        let s = parse_zstd_window_setting(Some("0"));
        assert_eq!(s.limit, None);
        assert_eq!(s.source, ZstdWindowSource::Off);
        assert!(!s.invalid);
        assert_eq!(s.raw.as_deref(), Some("0"));
        assert_eq!(
            s.self_report(),
            "zstd window_log_max: effective=off (unlimited) source=off raised_config=none raw=Some(\"0\")"
        );
    }

    #[test]
    fn zstd_window_setting_accepts_supported_range_by_value() {
        for (raw, expected) in [("10", 10u32), ("23", 23), ("24", 24), ("27", 27)] {
            let s = parse_zstd_window_setting(Some(raw));
            assert_eq!(s.limit, Some(expected), "raw={raw}");
            assert_eq!(s.source, ZstdWindowSource::Config, "raw={raw}");
            assert!(!s.invalid, "raw={raw}");
            assert_eq!(s.raw.as_deref(), Some(raw));
            let report = s.self_report();
            assert!(report.contains(&format!("effective={expected}")), "{report}");
            assert!(report.contains("source=config"), "{report}");
            assert!(report.contains("raised_config=none"), "{report}");
        }
    }

    #[test]
    fn zstd_window_setting_rejects_out_of_range_and_garbage() {
        // 1..=9 低于 zstd 解码器 window_log_max 的最小合法值 10；28 起超过帧格式上限 27。
        for raw in ["1", "9", "28", "31", "abc", "", "-1", "0x17", " 23 ", "23.0"] {
            let s = parse_zstd_window_setting(Some(raw));
            assert_eq!(s.limit, Some(23), "raw={raw:?}");
            assert_eq!(s.source, ZstdWindowSource::Default, "raw={raw:?}");
            assert!(s.invalid, "raw={raw:?}");
            assert_eq!(s.raw.as_deref(), Some(raw), "raw={raw:?}");
            let report = s.self_report();
            assert!(report.contains("source=default"), "{report}");
            assert!(report.contains("raised_config=none"), "{report}");
        }
    }
}
