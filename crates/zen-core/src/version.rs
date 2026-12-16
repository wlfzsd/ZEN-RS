//! 版本号解析与比较（供配置迁移与更新检查共用一份实现，避免两套漂移）。
//!
//! 语义对齐 Go `golang.org/x/mod/semver.ParseTolerant`（`selfupdate.go:208` 与
//! `migrations.go:431` 都用它）：容忍 `v`/`V` 前缀、首尾空白、1-3 段数字、`-pre`/`+build` 后缀。

/// 宽松解析版本为 `(major, minor, patch)`。
pub fn parse_version_tolerant(raw: &str) -> Option<(u64, u64, u64)> {
    let s = raw.trim();
    let s = s
.strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .unwrap_or(s);
    let s = s.split(['-', '+']).next().unwrap_or(s);
    let mut parts = s.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// `candidate` 是否严格新于 `baseline`。任一侧无法解析返回 `None`（调用方不猜）。
pub fn is_newer(candidate: &str, baseline: &str) -> Option<bool> {
    let candidate = parse_version_tolerant(candidate)?;
    let baseline = parse_version_tolerant(baseline)?;
    Some(candidate > baseline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolerant_parsing() {
        assert_eq!(parse_version_tolerant("v0.25.1"), Some((0, 25, 1)));
        assert_eq!(parse_version_tolerant(" 0.3.0 "), Some((0, 3, 0)));
        assert_eq!(parse_version_tolerant("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_version_tolerant("1"), Some((1, 0, 0)));
        assert_eq!(parse_version_tolerant("0.25.0-beta.1"), Some((0, 25, 0)));
        assert_eq!(parse_version_tolerant(""), None);
        assert_eq!(parse_version_tolerant("development"), None);
        assert_eq!(parse_version_tolerant("1.2.3.4"), None);
    }

    #[test]
    fn newer_comparisons() {
        assert_eq!(is_newer("v0.26.0", "v0.25.1"), Some(true));
        assert_eq!(is_newer("v0.25.2", "v0.25.1"), Some(true));
        assert_eq!(is_newer("v0.25.1", "v0.25.1"), Some(false));
        assert_eq!(is_newer("v0.25.0", "v0.25.1"), Some(false));
        assert_eq!(is_newer("garbage", "v0.25.1"), None);
    }
}
