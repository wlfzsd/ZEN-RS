//! CONNECT 目标解析与"忽略主机"匹配（SA3）。
//!
//! 对应 Go 侧 `internal/proxy/proxy.go:306-310`（`net.SplitHostPort(connReq.Host)`）与
//! `:520-532`（`shouldMITM`）。Go 版还维护一个运行期透明列表（TLS 握手失败的 host 不再 MITM），
//! 这里保留在 `server.rs` 的 `ProxyCtx` 里；本文件的规则只回答两件事：
//! 1) `CONNECT host:port` 拆成 `(host, port)`，端口缺省 443；
//! 2) 配置里的 `proxy.ignoredHosts` 是否命中该 host（命中则纯隧道、不解密）。

use std::net::IpAddr;

use zen_core::error::{ErrorKind, Result, ZenError};

/// CONNECT 未写端口时的默认端口（`https` 默认端口）。
pub const DEFAULT_CONNECT_PORT: u16 = 443;

/// 把 `CONNECT` 请求行的 authority 拆成 `(host, port)`。
///
/// 支持的形态：
/// - `example.com:443`、`example.com`（缺省 443）
/// - `127.0.0.1:8080`、`127.0.0.1`
/// - `[::1]:443`、`[::1]`、裸 IPv6 `::1`（缺省 443，host 不带方括号）
pub fn parse_connect_target(authority: &str) -> Result<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err(ZenError::new(ErrorKind::Invalid, "CONNECT 目标为空"));
    }

    // IPv6 字面量的方括号形态：[addr] 或 [addr]:port
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| {
            ZenError::new(
                ErrorKind::Invalid,
                format!("CONNECT 目标 IPv6 缺少 ']': {authority}"),
            )
        })?;
        let host = &rest[..end];
        if host.is_empty() {
            return Err(ZenError::new(ErrorKind::Invalid, "CONNECT 目标 host 为空"));
        }
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            DEFAULT_CONNECT_PORT
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(p, authority)?
        } else {
            return Err(ZenError::new(
                ErrorKind::Invalid,
                format!("CONNECT 目标 ']' 之后只能是 ':port': {authority}"),
            ));
        };
        return finish_target(host, port, authority);
    }

    // host:port —— 只在冒号唯一且右侧全是数字时按端口解析；
    // 含多个冒号的裸 IPv6 走"无端口"分支。
    match trimmed.rfind(':') {
        Some(idx) if !trimmed[..idx].contains(':') => {
            let host = &trimmed[..idx];
            let port_text = &trimmed[idx + 1..];
            if host.is_empty() {
                return Err(ZenError::new(ErrorKind::Invalid, "CONNECT 目标 host 为空"));
            }
            if port_text.is_empty() {
                return Err(ZenError::new(
                    ErrorKind::Invalid,
                    format!("CONNECT 目标端口为空: {authority}"),
                ));
            }
            let port = parse_port(port_text, authority)?;
            finish_target(host, port, authority)
        }
        _ => finish_target(trimmed, DEFAULT_CONNECT_PORT, authority),
    }
}

/// 校验 host 字面量并返回 `(host, port)`。
///
/// CONNECT 的 authority 有两个来源：hyper 解析出的 URI authority，以及（缺 URI 时）
/// 客户端自己写的 `Host` 头。后者只保证不含 CR/LF，可以是任意可见字节——直接拿去
/// dial 或塞进日志会带来请求走私与日志注入。这里按「host 只允许主机名字符」收口：
/// 字母/数字/`-`/`.`/`_`/`~`/`%`（IDN 百分号编码）以及 IPv6 的 `:`。
fn finish_target(host: &str, port: u16, authority: &str) -> Result<(String, u16)> {
    if host.is_empty() {
        return Err(ZenError::new(ErrorKind::Invalid, "CONNECT 目标 host 为空"));
    }
    if host.len() > 253 {
        return Err(ZenError::new(
            ErrorKind::Invalid,
            format!("CONNECT 目标 host 过长（{} 字节）: {authority}", host.len()),
        ));
    }
    if let Some(bad) = host
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '%' | ':')))
    {
        return Err(ZenError::new(
            ErrorKind::Invalid,
            format!("CONNECT 目标 host 含非法字符 {bad:?}: {authority}"),
        ));
    }
    Ok((host.to_string(), port))
}

fn parse_port(text: &str, authority: &str) -> Result<u16> {
    match text.parse::<u16>() {
        Ok(0) => Err(ZenError::new(
            ErrorKind::Invalid,
            format!("CONNECT 目标端口不能为 0: {authority}"),
        )),
        Ok(p) => Ok(p),
        Err(_) => Err(ZenError::new(
            ErrorKind::Invalid,
            format!("CONNECT 目标端口非法: {authority}"),
        )),
    }
}

/// `proxy.ignoredHosts` 匹配：命中表示该 host 走纯隧道（不 MITM）。
///
/// 规则（与 Go 侧 `sysproxy` 的 bypass 列表语义对齐，见 `internal/config/default-config.json`
/// 的 `ignoredHosts` 默认项）：
/// - 忽略大小写、忽略 host 末尾的点、比较前去掉 IPv6 方括号；
/// - `*.example.com` / `.example.com`：匹配 `example.com` 本身与它的所有子域；
/// - `example.com`：同样匹配本身与所有子域（Windows 代理例外列表的常见语义）；
/// - IPv6 字面量（带不带方括号都行）按字符串精确比较；
/// - `*` 匹配任何 host。
pub fn is_ignored_host(host: &str, ignored: &[String]) -> bool {
    let host = normalize_host(host);
    if host.is_empty() {
        return false;
    }
    for raw in ignored {
        let pattern = normalize_pattern(raw);
        if pattern.is_empty() {
            continue;
        }
        if pattern == "*" {
            return true;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if host == suffix || host.ends_with(&format!(".{suffix}")) {
                return true;
            }
            continue;
        }
        if let Some(suffix) = pattern.strip_prefix('.') {
            if host == suffix || host.ends_with(&format!(".{suffix}")) {
                return true;
            }
            continue;
        }
        if host == pattern || host.ends_with(&format!(".{pattern}")) {
            return true;
        }
    }
    false
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let trimmed = trimmed.strip_prefix('[').unwrap_or(trimmed);
    let trimmed = trimmed.strip_suffix(']').unwrap_or(trimmed);
    trimmed
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn normalize_pattern(pattern: &str) -> String {
    let trimmed = pattern.trim();
    let trimmed = trimmed.strip_prefix('[').unwrap_or(trimmed);
    let trimmed = trimmed.strip_suffix(']').unwrap_or(trimmed);
    trimmed
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// 判断 host 是否 IP 字面量（Go 侧对 IP 目标一律不 MITM，见 `proxy.go:324`）。
pub fn is_ip_literal(host: &str) -> bool {
    let stripped = host.trim();
    let stripped = stripped.strip_prefix('[').unwrap_or(stripped);
    let stripped = stripped.strip_suffix(']').unwrap_or(stripped);
    stripped.parse::<IpAddr>().is_ok()
}

/// 连接用 host（去掉 IPv6 的方括号）。
pub fn host_for_dial(host: &str) -> &str {
    let trimmed = host.trim();
    let trimmed = trimmed.strip_prefix('[').unwrap_or(trimmed);
    trimmed.strip_suffix(']').unwrap_or(trimmed)
}

/// 把 `(host, port)` 渲染成 HTTP authority（IPv6 加方括号）。
pub fn format_authority(host: &str, port: u16, default_port: u16) -> String {
    let host = host_for_dial(host);
    let is_v6 = host.parse::<std::net::Ipv6Addr>().is_ok();
    let rendered = if is_v6 {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        rendered
    } else {
        format!("{rendered}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_host_and_port_variants() {
        assert_eq!(
            parse_connect_target("example.com:443").unwrap(),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            parse_connect_target("example.com").unwrap(),
            ("example.com".to_string(), DEFAULT_CONNECT_PORT)
        );
        assert_eq!(
            parse_connect_target("127.0.0.1:8080").unwrap(),
            ("127.0.0.1".to_string(), 8080)
        );
        assert_eq!(
            parse_connect_target("[::1]:8443").unwrap(),
            ("::1".to_string(), 8443)
        );
        assert_eq!(
            parse_connect_target("[::1]").unwrap(),
            ("::1".to_string(), DEFAULT_CONNECT_PORT)
        );
        assert_eq!(
            parse_connect_target("::1").unwrap(),
            ("::1".to_string(), DEFAULT_CONNECT_PORT)
        );
        assert!(parse_connect_target("").is_err());
        assert!(parse_connect_target("example.com:0").is_err());
        assert!(parse_connect_target("example.com:abc").is_err());
        assert!(parse_connect_target("[::1]extra").is_err());
    }

    #[test]
    fn ignored_host_matching() {
        let ignored = vec![
            "*.example.com".to_string(),
            "localhost".to_string(),
            "[::1]".to_string(),
            " 127.0.0.1 ".to_string(),
        ];
        assert!(is_ignored_host("sub.example.com", &ignored));
        assert!(is_ignored_host("EXAMPLE.COM.", &ignored));
        assert!(is_ignored_host("localhost", &ignored));
        assert!(is_ignored_host("app.localhost", &ignored));
        assert!(is_ignored_host("::1", &ignored));
        assert!(is_ignored_host("127.0.0.1", &ignored));
        assert!(!is_ignored_host("badexample.com", &ignored));
        assert!(!is_ignored_host("example.org", &ignored));
    }

    #[test]
    fn ip_literal_detection() {
        assert!(is_ip_literal("127.0.0.1"));
        assert!(is_ip_literal("[::1]"));
        assert!(!is_ip_literal("example.com"));
    }

    /// N-21：authority 可能来自客户端自写的 `Host` 头，必须按主机名字符集收口，
    /// 否则会把 `user@host`、`host/path`、空格/控制字符当成 host 去 dial 或写日志。
    #[test]
    fn rejects_non_host_characters() {
        for bad in [
            "user@example.com:443",
            "example.com/path:443",
            "example.com path:443",
            "example.com\t:443",
            "exa\"mple.com:443",
            "example.com;x=1:443",
            "例子.com:443", // 非 ASCII 必须走 IDN 百分号编码，不能直接当 host
            "a<b>:443",
        ] {
            assert!(
                parse_connect_target(bad).is_err(),
                "应拒绝非法 host: {bad:?}"
            );
        }
        // 合法形态仍要通过：IPv6、IDN 百分号编码、下划线、host 末尾点。
        assert!(parse_connect_target("[2001:db8::1]:443").is_ok());
        assert!(parse_connect_target("xn--fiqs8s.com:443").is_ok());
        assert!(parse_connect_target("a_b.example.com:443").is_ok());
        assert!(parse_connect_target("example.com.:443").is_ok());
        // 超长 host 拒绝（>253 字节）。
        let long = format!("{}.com:443", "a".repeat(252));
        assert!(parse_connect_target(&long).is_err());
    }

    #[test]
    fn authority_rendering() {
        assert_eq!(format_authority("example.com", 443, 443), "example.com");
        assert_eq!(format_authority("example.com", 8443, 443), "example.com:8443");
        assert_eq!(format_authority("::1", 443, 443), "[::1]");
        assert_eq!(format_authority("[::1]", 9000, 443), "[::1]:9000");
    }
}
