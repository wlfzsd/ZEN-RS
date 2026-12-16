//! 与 HTTP 框架解耦的请求/响应视图。
//!
//! 设计动机：Go 侧 `networkrules` 直接接收 `*http.Request` / `*http.Response`，
//! 导致规则单测必须造完整的 HTTP 对象；Rust 侧改为只暴露规则真正需要的字段，
//! 代理层（hyper）负责把真实请求映射进来。这样"各种类型的规则"可以直接用
//! 纯数据构造用例，不需要起网络。

use http::{HeaderMap, HeaderValue, Method};
use url::Url;

/// 资源类型，对应 uBlock/Adblock 的 content-type 修饰符取值与
/// `Sec-Fetch-Dest` 头。Go 侧由 `httptap` 推断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestType {
    Document,
    Subdocument,
    Stylesheet,
    Script,
    Image,
    Font,
    Object,
    XmlHttpRequest,
    Ping,
    Media,
    Websocket,
    Other,
}

impl RequestType {
    /// 从 `Sec-Fetch-Dest` 推断；不认识的取值返回 `None`。
    pub fn from_sec_fetch_dest(dest: &str) -> Option<Self> {
        Some(match dest.to_ascii_lowercase().as_str() {
            "document" => RequestType::Document,
            "iframe" | "frame" => RequestType::Subdocument,
            "style" => RequestType::Stylesheet,
            "script" => RequestType::Script,
            "image" => RequestType::Image,
            "font" => RequestType::Font,
            "object" | "embed" => RequestType::Object,
            "empty" => RequestType::XmlHttpRequest,
            "audio" | "video" | "track" => RequestType::Media,
            "websocket" => RequestType::Websocket,
            _ => return None,
        })
    }

    /// 从 `Accept` 头猜测资源类型（`Sec-Fetch-Dest` 缺失时的回退路径，
    /// 与 Go 侧 `internal/proxy/httptap.go` 的判定顺序保持一致）。
    pub fn from_accept(accept: &str) -> Self {
        let a = accept.to_ascii_lowercase();
        if a.contains("text/html") || a.contains("application/xhtml") {
            RequestType::Document
        } else if a.contains("text/css") {
            RequestType::Stylesheet
        } else if a.contains("image/") {
            RequestType::Image
        } else if a.contains("font/") || a.contains("application/font") {
            RequestType::Font
        } else if a.contains("video/") || a.contains("audio/") {
            RequestType::Media
        } else {
            RequestType::Other
        }
    }

    /// 是否为文档级（导航）请求：只有文档级请求才会命中 `$document` 规则、
    /// 才会注入元素隐藏样式。对应 Go 侧 `rule.Rule.ShouldMatchReq` 的
    /// `Sec-Fetch-User: ?1` + `Sec-Fetch-Dest: document` 判定。
    pub fn is_document_like(self) -> bool {
        matches!(self, RequestType::Document | RequestType::Subdocument)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RequestType::Document => "document",
            RequestType::Subdocument => "subdocument",
            RequestType::Stylesheet => "stylesheet",
            RequestType::Script => "script",
            RequestType::Image => "image",
            RequestType::Font => "font",
            RequestType::Object => "object",
            RequestType::XmlHttpRequest => "xmlhttprequest",
            RequestType::Ping => "ping",
            RequestType::Media => "media",
            RequestType::Websocket => "websocket",
            RequestType::Other => "other",
        }
    }
}

/// 发起请求的客户端进程信息。Go 侧由 `internal/process` 通过连接五元组反查 PID。
/// 移植版在无法反查时返回 `unknown`，并在 GUI 请求日志中如实标注。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

impl ClientInfo {
    pub fn unknown() -> Self {
        Self {
            pid: 0,
            name: "unknown".to_string(),
            path: String::new(),
        }
    }

    pub fn is_known(&self) -> bool {
        self.pid != 0 && self.name != "unknown"
    }
}

/// 请求视图。规则匹配与请求改写都作用在它上面。
#[derive(Debug, Clone)]
pub struct ReqInfo {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub req_type: RequestType,
    pub client: ClientInfo,
    /// 是否 HTTPS 解密后的请求（MITM）。用于 `$strict1p/$strict3p` 与
    /// 注入资源的来源判定。
    pub intercepted: bool,
    /// 代理入口标记：`http` 表示明文代理请求，`https` 表示 CONNECT 隧道内。
    pub scheme: Scheme,
    pub referer: Option<String>,
    /// 本次请求命中的规则来源（列表名＋原文；详情面板「规则」区用）。
    ///
    /// 2026-12-13（用户令）：详情卡不再显示进程可执行路径，改为显示「触发的规则」。
    /// 由 `zen-rules` 在判定尾段写入（`crates/zen-rules/src/networkrules.rs` 的
    /// `finish_modify_req`），未命中时为空；GUI 据此逐行显示 `[列表名] 规则`。
    pub rule_sources: Vec<RuleSource>,
    /// 协议层扩展（2026-12-15 用户令：S-B1.1 原样转发）：整包随请求带到出站 h1 编码器，
    /// 让 hyper 的 `HeaderCaseMap`（入站原始头名大小写）等私有扩展在重建出站请求时继续生效。
    /// 只读快照语义：`build_req_info` 从 `Parts.extensions` 克隆；不参与规则匹配。
    pub extensions: http::Extensions,
    /// 入站原始请求目标（2026-12-15 用户令：S-B4a 请求目标保真）：h1 为请求行原字节
    /// （`OPTIONS *` 时为 `*`），h2 为 `:path` 原值。出站请求行/`:path` 在过滤器未改写 URL
    /// 时优先回放它，避免 `Url` 归一化改写 `.`/`..`、反斜杠、原始 UTF-8 百分号编码。
    pub raw_target: Option<String>,
    /// 入站 Host 原值（2026-12-15 用户令：S-B4b Host 原值/`:authority`/显式端口）：h1 取
    /// `Host` 头原字节（含大小写/显式端口/与 URL 不一致的值）；h2 取 `:authority` 原值。
    /// 出站 h1 的 Host 行优先回放它；缺失时才按 URL 的 host:port 合成。
    pub original_host: Option<http::HeaderValue>,
    /// 入站 authority 原串（h1 为 `Host` 头文本，h2 为 `:authority` 原文）：供 h2 出站
    /// `:authority` 回放（Go http2 Transport 用 `req.Host` 作 `:authority`）；不可构成合法
    /// URI 时回退 URL authority（拨号目标始终用 URL/CONNECT 主机，不随它变）。
    pub original_authority: Option<String>,
}

/// 代理入口类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl ReqInfo {
    /// 构造一个最小请求（测试用）。
    pub fn new(method: Method, url: &str) -> Self {
        Self::new_with_url(method, Url::parse(url).expect("valid url"))
    }

    /// 用**已解析**的 URL 构造最小请求。
    ///
    /// 为什么单独留这个入口：生产链路（`server.rs` 的 `build_req_info`）解析请求目标时
    /// 已经拿到 `Url`（用于路由/改写/日志），再走 `ReqInfo::new(.., url.as_str())` 会把同一
    /// URL 二次解析；这里直接接收解析结果。`new` 的签名与错误语义保持不变。
    pub fn new_with_url(method: Method, parsed: Url) -> Self {
        let scheme = if parsed.scheme() == "https" {
            Scheme::Https
        } else {
            Scheme::Http
        };
        Self {
            method,
            url: parsed,
            headers: HeaderMap::new(),
            req_type: RequestType::Other,
            client: ClientInfo::unknown(),
            intercepted: false,
            scheme,
            referer: None,
            rule_sources: Vec::new(),
            extensions: http::Extensions::new(),
            raw_target: None,
            original_host: None,
            original_authority: None,
        }
    }

    /// 便捷构造 GET 请求。
    pub fn get(url: &str) -> Self {
        Self::new(Method::GET, url)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn set_header(&mut self, name: &str, value: &str) {
        if let (Ok(n), Ok(v)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            self.headers.insert(n, v);
        }
    }

    /// 渲染成"去掉端口"的 URL，对应 Go 的 `renderURLWithoutPort`。
    ///
    /// 为什么去端口：规则里的模式不可能写出未知端口，但用户访问的 URL 带端口
    /// （如 `http://example.com:8080/a`）。Go 侧 `networkrules.renderURLWithoutPort`
    /// 保留 scheme/host/path/query、丢弃端口，这里保持一致。
    pub fn url_without_port(&self) -> String {
        let scheme = self.url.scheme();
        let host = self.url.host_str().unwrap_or("");
        let path = self.url.path();
        match self.url.query() {
            Some(q) => format!("{}://{}{}?{}", scheme, host, path, q),
            None => format!("{}://{}{}", scheme, host, path),
        }
    }

    /// 完整 URL 字符串（含端口），对应 Go 的 `req.URL.String()`。
    pub fn full_url(&self) -> String {
        self.url.to_string()
    }

    /// 主机名（不含端口）。
    pub fn host(&self) -> &str {
        self.url.host_str().unwrap_or("")
    }

    /// 请求来源（Referer 或 Origin）的主机名。
    pub fn referer_host(&self) -> Option<String> {
        if let Some(r) = &self.referer {
            if let Ok(u) = Url::parse(r) {
                return u.host_str().map(|s| s.to_ascii_lowercase());
            }
        }
        if let Some(h) = self.header("Referer") {
            if let Ok(u) = Url::parse(h) {
                return u.host_str().map(|s| s.to_ascii_lowercase());
            }
        }
        if let Some(o) = self.header("Origin") {
            if let Ok(u) = Url::parse(o) {
                return u.host_str().map(|s| s.to_ascii_lowercase());
            }
        }
        None
    }

    pub fn method_str(&self) -> &str {
        self.method.as_str()
    }
}

/// 响应视图。响应阶段规则（`$removeheader`、`$jsonprune`、`$csp` 等）作用在它上面。
#[derive(Debug, Clone)]
pub struct ResInfo {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    /// 本次响应命中的规则来源（列表名＋原文）；由 `zen-rules` 的
    /// `finish_modify_res` 写入，详情面板据此显示 `[列表名] 规则`。
    pub rule_sources: Vec<RuleSource>,
}

impl ResInfo {
    pub fn new(status: u16) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            body: Vec::new(),
            rule_sources: Vec::new(),
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn set_header(&mut self, name: &str, value: &str) {
        if let (Ok(n), Ok(v)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            self.headers.insert(n, v);
        }
    }

    pub fn remove_header(&mut self, name: &str) -> bool {
        if let Ok(n) = http::header::HeaderName::from_bytes(name.as_bytes()) {
            return self.headers.remove(n).is_some();
        }
        false
    }

    /// 解析后的媒体类型（小写），例如 `text/html`。
    pub fn media_type(&self) -> Option<String> {
        let ct = self.header("Content-Type")?;
        let base = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if base.is_empty() {
            None
        } else {
            Some(base)
        }
    }

    pub fn is_html(&self) -> bool {
        matches!(self.media_type().as_deref(), Some("text/html") | Some("application/xhtml+xml"))
    }
}

/// 一次规则命中的动作类别，供 GUI 请求日志展示（对应 Go 侧
/// `filterActionObserver.OnFilterBlock/OnFilterRedirect/OnFilterModify`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FilterAction {
    Block,
    Redirect,
    Modify,
}

impl FilterAction {
    pub fn as_str(self) -> &'static str {
        match self {
            FilterAction::Block => "block",
            FilterAction::Redirect => "redirect",
            FilterAction::Modify => "modify",
        }
    }
}

/// 一条命中规则的**来源列表名＋规则原文**对。
///
/// 2026-12-13（用户令）：请求详情卡不再显示进程可执行路径，改为显示「触发的规则」：
/// 每条一行 `[列表名] 规则内容`。来源信息由 `zen-rules` 在命中路径写入
/// [`ReqInfo::rule_sources`] / [`ResInfo::rule_sources`]，再随 `RequestLogEntry` 进 GUI。
///
/// `list_name` 为空串＝拿不到来源（历史记录、测试替身、无来源规则），GUI 显示「未知列表」；
/// 用户手写规则在装载时用的列表名是 `My rules`（`crates/zen-net/src/app.rs`），GUI 显示「本地规则」。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuleSource {
    /// 来源订阅列表名；跨列表去重合并后的规则用 ` / ` 连接多个名字（为空＝未知来源）。
    pub list_name: String,
    /// 命中的规则原文（与 [`RequestLogEntry::rules`] 同源、同序）。
    pub rule: String,
}

/// 一条请求日志记录（GUI 用）。`rules` 存原始规则文本，最多保留前若干条。
///
/// `client_pid` / `client_path` 是 2026-12-11 新增（请求详情面板显示「进程名 / PID / 路径」）：
/// 由 zen-net 在连接建立时反查并随请求带下来；拿不到时保持 `None`（GUI 显示固定文案，不空白）。
/// 两个字段带 serde 属性，与 Go `RequestLog`（Wails 以 JSON 传给前端）的字段口径一致；
/// 本结构在 Rust 侧由 GUI 进程内直接读取，序列化时省略空值。
///
/// `rule_sources` 是 2026-12-13 新增（用户令）：详情卡改为逐行显示 `[列表名] 规则`，
/// `rules` 保留纯文本规则以兼容其它消费方（文件日志、统计）。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RequestLogEntry {
    pub action: FilterAction,
    pub method: String,
    pub url: String,
    pub referer: String,
    pub rules: Vec<String>,
    pub client_name: String,
    /// 发起请求的进程 PID；`None`＝没认出来（系统进程/权限不足/非 Windows）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_pid: Option<u32>,
    /// 发起请求的进程可执行文件完整路径；`None`＝未取到（可能与 `client_pid` 独立）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_path: Option<String>,
    /// 命中规则的来源列表名＋原文对（GUI 详情面板用；空＝不可知来源）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_sources: Vec<RuleSource>,
    pub timestamp_ms: u64,
}

#[cfg(test)]
mod dup_ops_url_reuse_tests {
    use super::*;

    /// `new_with_url` 与 `new` 必须产出完全等价的 `ReqInfo`（H1：避免二次 `Url::parse`）。
    #[test]
    fn new_with_url_is_equivalent_to_new() {
        // 边界语料（Lead 16:57 批准要求）：空 path、默认/显式端口、IPv6 无端口、仅 user、
        // 多值 query、`@` 在 path、非 ASCII path、http 空 path。
        for raw in [
            "https://example.com/a?x=1",
            "http://user:pw@Example.COM:8080/P?q=1#frag",
            "https://[::1]:8443/x",
            "http://example.com/",
            "https://example.com",
            "https://example.com?x=1",
            "https://[::1]/x?y=2",
            "https://example.com:443/a?b=1",
            "http://example.com:80/a?b=1",
            "https://example.com:8443/a?b=1",
            "http://user@example.com/a?x=1",
            "https://example.com/a?b=1&c=2&d=3",
            "https://example.com/a@b?x=1",
            "https://example.com/%E4%B8%AD%E6%96%87?q=1",
            "https://example.com/中文?q=1",
            "http://example.com",
            "https://example.com/path?",
        ] {
            let parsed = Url::parse(raw).expect("valid url");
            let a = ReqInfo::new(Method::GET, raw);
            let b = ReqInfo::new_with_url(Method::GET, parsed);
            assert_eq!(a.url, b.url, "url={raw}");
            assert_eq!(a.full_url(), b.full_url(), "url={raw}");
            assert_eq!(a.scheme, b.scheme, "url={raw}");
            assert_eq!(a.method, b.method, "url={raw}");
            assert_eq!(a.url_without_port(), b.url_without_port(), "url={raw}");
        }
        // 非法 URL：`new` 的既有 panic 语义不变（仍走 `Url::parse` 的 expect）。
        assert!(std::panic::catch_unwind(|| ReqInfo::new(Method::GET, "not a url")).is_err());
    }
}
