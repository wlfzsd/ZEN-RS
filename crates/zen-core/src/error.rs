//! 统一错误类型。
//!
//! Go 侧大量使用 `fmt.Errorf("...: %w", err)` 包装，这里用 [`ZenError`] 的
//! `context` 字段保留同样的可读链式信息，同时保持 `Result` 简洁。

use std::fmt;

/// 错误类别。用于上层决定是重试、降级还是中断。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// 配置读取/解析/写入失败。
    Config,
    /// 规则解析失败（该条规则应被跳过，不影响其它规则）。
    RuleParse,
    /// 过滤列表获取失败。
    Fetch,
    /// 网络/代理层失败。
    Network,
    /// TLS/证书失败。
    Tls,
    /// 输入或参数非法。
    Invalid,
    /// 系统集成（注册表/信任库）失败。
    System,
    /// 未实现/未覆盖的功能路径。
    Unsupported,
    /// IO 失败。
    Io,
}

impl ErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorKind::Config => "config",
            ErrorKind::RuleParse => "rule-parse",
            ErrorKind::Fetch => "fetch",
            ErrorKind::Network => "network",
            ErrorKind::Tls => "tls",
            ErrorKind::Invalid => "invalid",
            ErrorKind::System => "system",
            ErrorKind::Unsupported => "unsupported",
            ErrorKind::Io => "io",
        }
    }
}

/// 应用统一错误。
#[derive(Debug)]
pub struct ZenError {
    pub kind: ErrorKind,
    pub context: String,
    pub source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl ZenError {
    pub fn new(kind: ErrorKind, context: impl Into<String>) -> Self {
        Self {
            kind,
            context: context.into(),
            source: None,
        }
    }

    pub fn with_source(
        kind: ErrorKind,
        context: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            kind,
            context: context.into(),
            source: Some(Box::new(source)),
        }
    }

    /// 追加一层上下文，等价于 Go 的 `fmt.Errorf("x: %w", err)`。
    pub fn wrap(self, context: impl AsRef<str>) -> Self {
        Self {
            kind: self.kind,
            context: format!("{}: {}", context.as_ref(), self.context),
            source: self.source,
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for ZenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.kind.as_str(), self.context)?;
        if let Some(src) = &self.source {
            write!(f, ": {}", src)?;
        }
        Ok(())
    }
}

impl std::error::Error for ZenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|b| b.as_ref() as &(dyn std::error::Error + 'static))
    }
}

pub type Result<T> = std::result::Result<T, ZenError>;

impl From<std::io::Error> for ZenError {
    fn from(e: std::io::Error) -> Self {
        ZenError::with_source(ErrorKind::Io, "io", e)
    }
}

impl From<serde_json::Error> for ZenError {
    fn from(e: serde_json::Error) -> Self {
        ZenError::with_source(ErrorKind::Config, "json", e)
    }
}

impl From<url::ParseError> for ZenError {
    fn from(e: url::ParseError) -> Self {
        ZenError::with_source(ErrorKind::Invalid, "url", e)
    }
}

impl From<std::num::ParseIntError> for ZenError {
    fn from(e: std::num::ParseIntError) -> Self {
        ZenError::with_source(ErrorKind::Invalid, "int", e)
    }
}

/// 便捷构造宏：`zerr!(Kind, "msg {}", arg)`。
#[macro_export]
macro_rules! zerr {
    ($kind:expr, $($arg:tt)*) => {
        $crate::error::ZenError::new($kind, format!($($arg)*))
    };
}
