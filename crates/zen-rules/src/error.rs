//! 规则解析错误，对应 Go 侧 `fmt.Errorf("parse modifiers: %v", err)` 的错误链。
//!
//! Go 用 `fmt.Errorf` 逐层包装，调用方只做日志/跳过该条规则；Rust 侧保留
//! 「原始规则文本 + 原因」两段，既能让上层把出错规则打出来，也能让测试断言原因。

use std::fmt;

/// 单条规则解析失败。`raw` 是**完整**规则原文（不是修饰符片段），便于日志定位。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError {
    /// 完整规则文本。
    pub raw: String,
    /// 失败原因（来自某个修饰符或规则存储层）。
    pub message: String,
}

impl RuleError {
    pub fn new(raw: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            raw: raw.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule {:?}: {}", self.raw, self.message)
    }
}

impl std::error::Error for RuleError {}
