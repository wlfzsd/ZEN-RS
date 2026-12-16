//! 前缀的 1 字节打包编码，对应 Go 侧 `ruletree/compact.go`。
//!
//! 为什么不再用 `Box<[u16]>`：树里 prefix 是最大的一块堆占用（2026-12-10 实测
//! 2,039 万 token ≈ 40.8 MB），而 token 的实际值域几乎全在 ASCII 内。Go 用同一套编码把
//! 每个 token 压到 1 字节，只有 0xFA-0xFF 这 6 个字面字节需要 2 字节转义。
//!
//! # 编码表（与 Go `compact.go` 一致）
//!
//! | token | 打包字节 | 说明 |
//! |---|---|---|
//! | `0..=0xF9` | 原样 1 字节 | ASCII / UTF-8 主字节 |
//! | `TOKEN_WILDCARD`(256) | `0xFA` | `*` |
//! | `TOKEN_SEPARATOR`(258) | `0xFB` | `^` |
//! | `TOKEN_ANCHOR`(259) | `0xFC` | `|` |
//! | `TOKEN_DOMAIN_BOUNDARY`(257) | `0xFD` | `||`（只出现在模式首位，不入树） |
//! | `0xFA..=0xFF` 字面字节 | `0xFE` + 原字节 | 转义对 |
//!
//! 前提：`pack` 只接受 `tokenize()` 产出的 token（值 ≤ 259），`0xFA..=0xFF` 只会是字面字节。
//! 反解见 [`token_at`]。
//!
//! # 为什么编码必须"按 token 对齐"地算公共前缀
//!
//! 直接对打包字节做逐字节公共前缀会在转义对中间切开：`[0x10, 0xFE, 0xFA]` 与
//! `[0x10, 0xFE, 0xFB]` 的字节公共前缀是 2，但 `0xFE` 只是转义引导字节，切在这里会得到
//! 一个非法前缀。所以 [`common_prefix_len`] 遇 `0xFE` 必须整对比较。

use super::tokenize::{
    Token, TOKEN_ANCHOR, TOKEN_DOMAIN_BOUNDARY, TOKEN_SEPARATOR, TOKEN_WILDCARD,
};

/// `*` 的打包字节。
pub const PACK_WILDCARD: u8 = 0xFA;
/// `^` 的打包字节。
pub const PACK_SEPARATOR: u8 = 0xFB;
/// `|` 的打包字节。
pub const PACK_ANCHOR: u8 = 0xFC;
/// `||` 的打包字节。
pub const PACK_DOMAIN: u8 = 0xFD;
/// 转义引导字节：其后一个字节是 0xFA..=0xFF 的字面量。
pub const PACK_ESCAPE: u8 = 0xFE;
/// 可直接原样存放的最大字面字节。
pub const PACK_MAX_LITERAL: u8 = 0xF9;

/// 把 token 序列打包成 1 字节编码（分配一次）。
pub fn pack(tokens: &[Token]) -> Box<[u8]> {
    let mut out = Vec::with_capacity(tokens.len());
    pack_into(tokens, &mut out);
    out.into_boxed_slice()
}

/// A2-full（2026-12-17）：与 [`pack`] 相同，但写进调用方复用缓冲区（省每条规则一次堆分配）。
pub fn pack_into(tokens: &[Token], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(tokens.len());
    for &t in tokens {
        match t {
            x if x == TOKEN_WILDCARD => out.push(PACK_WILDCARD),
            x if x == TOKEN_SEPARATOR => out.push(PACK_SEPARATOR),
            x if x == TOKEN_ANCHOR => out.push(PACK_ANCHOR),
            x if x == TOKEN_DOMAIN_BOUNDARY => out.push(PACK_DOMAIN),
            x if x <= PACK_MAX_LITERAL as Token => out.push(x as u8),
            // 0xFA..=0xFF 的字面字节：转义对。
            x => {
                out.push(PACK_ESCAPE);
                out.push(x as u8);
            }
        }
    }
}

/// 读 `off` 处的 token（调用方保证 `off` 落在 token 起点且不越界）。
#[inline]
pub fn token_at(packed: &[u8], off: usize) -> Token {
    match packed[off] {
        PACK_WILDCARD => TOKEN_WILDCARD,
        PACK_SEPARATOR => TOKEN_SEPARATOR,
        PACK_ANCHOR => TOKEN_ANCHOR,
        PACK_DOMAIN => TOKEN_DOMAIN_BOUNDARY,
        PACK_ESCAPE => packed[off + 1] as Token,
        b => b as Token,
    }
}

/// `off` 处 token 占的字节数（1 或 2）。
#[inline]
pub fn token_width(packed: &[u8], off: usize) -> usize {
    if packed[off] == PACK_ESCAPE {
        2
    } else {
        1
    }
}

/// 打包序列里的逻辑 token 个数（诊断用）。
pub fn token_count(packed: &[u8]) -> usize {
    let mut n = 0usize;
    let mut i = 0usize;
    while i < packed.len() {
        i += token_width(packed, i);
        n += 1;
    }
    n
}

/// 两个打包序列的公共前缀长度（**字节数，且一定落在 token 边界上**）。
pub fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let max = a.len().min(b.len());
    let mut i = 0usize;
    while i < max {
        if a[i] != b[i] {
            return i;
        }
        if a[i] == PACK_ESCAPE {
            // 转义引导字节相同后必须再比第二个字节；一侧在此截止则不能切在引导字节后。
            if i + 1 >= max || a[i + 1] != b[i + 1] {
                return i;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unpack(packed: &[u8]) -> Vec<Token> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < packed.len() {
            out.push(token_at(packed, i));
            i += token_width(packed, i);
        }
        out
    }

    #[test]
    fn pack_unpack_roundtrip_all_token_values() {
        let mut tokens: Vec<Token> = (0..=255u16).collect();
        tokens.extend([
            TOKEN_WILDCARD,
            TOKEN_DOMAIN_BOUNDARY,
            TOKEN_SEPARATOR,
            TOKEN_ANCHOR,
        ]);
        let packed = pack(&tokens);
        // 0xFA..=0xFF 这 6 个要 2 字节，其余 1 字节。
        assert_eq!(packed.len(), 256 + 4 + 6, "打包长度不符: {}", packed.len());
        assert_eq!(unpack(&packed), tokens);
        assert_eq!(token_count(&packed), tokens.len());
    }

    #[test]
    fn high_literal_bytes_use_escape_pair() {
        assert_eq!(&*pack(&[0xFA]), &[PACK_ESCAPE, 0xFA]);
        assert_eq!(&*pack(&[0xFF]), &[PACK_ESCAPE, 0xFF]);
        // 特殊 token 与同值的字面字节必须可区分：256(*)/0xFA 字面。
        assert_eq!(&*pack(&[TOKEN_WILDCARD]), &[PACK_WILDCARD]);
        assert_ne!(&*pack(&[0xFA]), &*pack(&[TOKEN_WILDCARD]));
    }

    #[test]
    fn common_prefix_never_splits_escape_pair() {
        let a = pack(&[0x10, 0xFA]);
        let b = pack(&[0x10, 0xFB]);
        assert_eq!(common_prefix_len(&a, &b), 1, "公共前缀必须切在 token 边界");
        let c = pack(&[0x10, 0xFA, 0x41]);
        assert_eq!(common_prefix_len(&a, &c), a.len());
        // 完全不相交
        assert_eq!(common_prefix_len(&pack(&[0x41]), &pack(&[0x42])), 0);
        // 空串
        assert_eq!(common_prefix_len(&pack(&[]), &a), 0);
    }

    #[test]
    fn token_at_covers_every_special() {
        let packed = pack(&[
            TOKEN_WILDCARD,
            TOKEN_DOMAIN_BOUNDARY,
            TOKEN_SEPARATOR,
            TOKEN_ANCHOR,
            0xFA,
        ]);
        let mut i = 0usize;
        let mut got = Vec::new();
        while i < packed.len() {
            got.push(token_at(&packed, i));
            i += token_width(&packed, i);
        }
        assert_eq!(
            got,
            vec![
                TOKEN_WILDCARD,
                TOKEN_DOMAIN_BOUNDARY,
                TOKEN_SEPARATOR,
                TOKEN_ANCHOR,
                0xFA
            ]
        );
    }
}
