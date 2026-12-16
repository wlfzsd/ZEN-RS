//! `$scramblejs=`，对应 Go `rulemodifiers/scramblejs.go`。
//!
//! 语义：把页面/脚本里出现的指定 JS 标识符替换成随机标识符（反指纹）。
//! Go 用 `golang.org/x/net/html` tokenizer 只改 `<script>` 标签的文本节点；本移植
//! 用等价的正则切分 `<script …>…</script>`，不解析其它 HTML 结构。
//!
//! 差异: 未移植完整 HTML tokenizer（Go 用 x/net/html）| 依据: scramblejs.go:80-120
//! | 移除: 引入 html5ever 之类的解析器后替换。

use once_cell::sync::Lazy;
use regex::Regex;
use zen_core::types::ResInfo;

use crate::error::RuleError;

/// `<script …>…</script>` 的文本段（`(?is)` 让 `.` 跨行、忽略大小写）。
static SCRIPT_BLOCK: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?is)<script\b[^>]*>(.*?)</script\s*>").expect("静态正则必然可编译")
});

/// `$scramblejs=` 修饰符。
#[derive(Debug, Clone, Default)]
pub struct ScrambleJs {
    keys: Vec<String>,
    patterns: Vec<Regex>,
}

impl ScrambleJs {
    /// Go: `ScrambleJsModifier.Parse`（scramblejs.go:20）。
    pub fn parse(modifier: &str) -> Result<Self, RuleError> {
        let Some(value) = modifier.strip_prefix("scramblejs=") else {
            return Err(RuleError::new(modifier, "invalid scramblejs modifier"));
        };
        if value.is_empty() {
            return Err(RuleError::new(modifier, "empty scramblejs value"));
        }

        let mut keys: Vec<String> = Vec::new();
        let mut patterns: Vec<Regex> = Vec::new();
        for key in value.split('|') {
            if key.is_empty() {
                return Err(RuleError::new(modifier, "empty keys are not allowed"));
            }
            patterns.push(Regex::new(&regex::escape(key)).map_err(|e| {
                RuleError::new(modifier, format!("compile scramblejs key: {}", e))
            })?);
            keys.push(key.to_string());
        }

        Ok(Self { keys, patterns })
    }

    pub fn keys(&self) -> &[String] {
        &self.keys
    }

    /// Go: `ScrambleJsModifier.ModifyReq`（scramblejs.go:55）恒 false。
    pub fn modify_req(&self, _req: &mut zen_core::types::ReqInfo) -> bool {
        false
    }

    /// Go: `ScrambleJsModifier.ModifyRes`（scramblejs.go:60）。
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
                    // 防御: 非 UTF-8 页面跳过（Go 的 tokenizer 能处理字节流）
                    // | 依据: scramblejs.go:80 | 移除: 改用字节级替换。
                    return false;
                };
                let replaced = SCRIPT_BLOCK
                    .replace_all(text, |caps: &regex::Captures<'_>| {
                        let whole = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                        let inner = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                        let scrambled = self.replace_keys(inner);
                        if scrambled == inner {
                            whole.to_string()
                        } else {
                            whole.replacen(inner, &scrambled, 1)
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
                    // 防御: 同上 | 依据: scramblejs.go:88 | 移除: 改用字节级替换。
                    return false;
                };
                let scrambled = self.replace_keys(text);
                if scrambled == text {
                    return false;
                }
                res.body = scrambled.into_bytes();
                true
            }
            _ => false,
        }
    }

    /// Go: `ScrambleJsModifier.Cancels`（scramblejs.go:105）：keys 序列相等。
    pub fn cancels(&self, other: &ScrambleJs) -> bool {
        self.keys == other.keys
    }

    fn replace_keys(&self, source: &str) -> String {
        let mut out = source.to_string();
        for pattern in &self.patterns {
            let mut replaced = String::with_capacity(out.len());
            let mut last = 0usize;
            for m in pattern.find_iter(&out) {
                replaced.push_str(&out[last..m.start()]);
                replaced.push_str(&random_ident(10));
                last = m.end();
            }
            replaced.push_str(&out[last..]);
            out = replaced;
        }
        out
    }
}

/// Go: `genRandomIdent`（scramblejs.go:130）：首字符字母，其余字母数字。
fn random_ident(length: usize) -> String {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15)
        ^ ((std::process::id() as u64) << 32)
        ^ RANDOM_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    let mut out = String::with_capacity(length.max(1));
    for i in 0..length.max(1) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let idx = (seed as usize) % if i == 0 { LETTERS.len() } else { ALNUM.len() };
        out.push(if i == 0 {
            LETTERS[idx] as char
        } else {
            ALNUM[idx] as char
        });
    }
    out
}

static RANDOM_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x1234_5678);
