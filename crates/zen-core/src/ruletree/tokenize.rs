//! Token 定义与分词，对应 Go 侧 `ruletree/tokenize.go` 与 `ruletree/byteset`。

/// 一个模式 token。
pub type Token = u16;

/// `*`：匹配任意字符序列。
pub const TOKEN_WILDCARD: Token = 2 << 7;
/// `||`：匹配域名及其子域起点。
pub const TOKEN_DOMAIN_BOUNDARY: Token = (2 << 7) + 1;
/// `^`：匹配任意非字母数字 `_-.%` 字符，或串尾。
pub const TOKEN_SEPARATOR: Token = (2 << 7) + 2;
/// `|`：匹配地址开头或结尾。
pub const TOKEN_ANCHOR: Token = (2 << 7) + 3;

/// 256 位 bitmap，对应 Go 的 `byteset.Set`。
#[derive(Clone, Copy, Default)]
pub struct ByteSet([u64; 4]);

impl ByteSet {
    pub const fn new() -> Self {
        Self([0; 4])
    }

    pub const fn with(chars: &[u8]) -> Self {
        let mut set = Self([0; 4]);
        let mut i = 0;
        while i < chars.len() {
            let b = chars[i] as usize;
            set.0[b / 64] |= 1u64 << (b % 64);
            i += 1;
        }
        set
    }

    pub const fn has(&self, b: u8) -> bool {
        self.0[(b as usize) / 64] & (1u64 << ((b as usize) % 64)) != 0
    }

    pub fn add(&mut self, b: u8) {
        self.0[(b as usize) / 64] |= 1u64 << ((b as usize) % 64);
    }
}

/// `^` 的匹配字符集：`~:/?#[]@!$&'()*+,;=`
pub const SEPARATORS: ByteSet = ByteSet::with(b"~:/?#[]@!$&'()*+,;=");
/// 遍历起点标记：`-._~:/?#[]@!$&'()*+,;%=`
pub const TRAVERSAL_MARKERS: ByteSet = ByteSet::with(b"-._~:/?#[]@!$&'()*+,;%=");

pub fn is_separator(b: u8) -> bool {
    SEPARATORS.has(b)
}

pub fn is_traversal_marker(b: u8) -> bool {
    TRAVERSAL_MARKERS.has(b)
}

/// 把模式字符串切成 token 序列（连续 `*` 合并为一个通配 token）。
pub fn tokenize(s: &str) -> Vec<Token> {
    let bytes = s.as_bytes();
    let mut tokens: Vec<Token> = Vec::with_capacity(bytes.len());
    tokenize_into(s, &mut tokens);
    tokens
}

/// A2-full（2026-12-17）：与 [`tokenize`] 相同，但写进调用方复用缓冲区（省每条规则一次堆分配）。
pub fn tokenize_into(s: &str, tokens: &mut Vec<Token>) {
    tokens.clear();
    let bytes = s.as_bytes();
    tokens.reserve(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'*' => {
                if tokens.last() != Some(&TOKEN_WILDCARD) {
                    tokens.push(TOKEN_WILDCARD);
                }
            }
            b'|' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                    tokens.push(TOKEN_DOMAIN_BOUNDARY);
                    i += 1;
                } else {
                    tokens.push(TOKEN_ANCHOR);
                }
            }
            b'^' => tokens.push(TOKEN_SEPARATOR),
            b => tokens.push(b as Token),
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_specials() {
        assert_eq!(tokenize("a*b"), vec![b'a' as Token, TOKEN_WILDCARD, b'b' as Token]);
        assert_eq!(tokenize("a**b"), vec![b'a' as Token, TOKEN_WILDCARD, b'b' as Token]);
        assert_eq!(tokenize("||x"), vec![TOKEN_DOMAIN_BOUNDARY, b'x' as Token]);
        assert_eq!(tokenize("|x|"), vec![TOKEN_ANCHOR, b'x' as Token, TOKEN_ANCHOR]);
        assert_eq!(tokenize("x^"), vec![b'x' as Token, TOKEN_SEPARATOR]);
    }

    #[test]
    fn separator_set() {
        assert!(is_separator(b'/'));
        assert!(is_separator(b':'));
        assert!(!is_separator(b'a'));
        assert!(!is_separator(b'.'));
        assert!(!is_separator(b'-'));
        assert!(!is_separator(b'%'));
    }

    #[test]
    fn byteset_basics() {
        let s = ByteSet::with(b"ab");
        assert!(s.has(b'a'));
        assert!(s.has(b'b'));
        assert!(!s.has(b'c'));
        assert!(!s.has(0));
        assert!(!s.has(255));
    }
}
