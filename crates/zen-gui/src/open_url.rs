//! 用系统默认浏览器打开 URL（设置页的「更新日志 / 发布页」入口）。
//!
//! 2026-12-09 起：只做一件事——`cmd /c start "" <url>`。
//! 失败（协议不支持 / 进程启动失败 / cmd 非零退出）一律返回 `Err`，
//! 由调用方（`app.rs` 的 `Action::OpenUrl`）落日志并给红色 toast，**禁止静默**。
//! 注意：`cmd.exe` 是控制台程序，GUI 进程直接 spawn 会弹出一个黑色控制台窗口
//! （2026-12-09 用户实报"界面和 cmd 黑窗同位置同大小"）；这里在 Windows 上必须带
//! `CREATE_NO_WINDOW`，否则点"更新日志/发布页"时黑窗会盖住界面。

use crate::i18n::Lang;

/// 本项目的发布页（ZEN-RS GitHub Releases）。
///
/// 仓库为 `wlfzsd/ZEN-RS`；上游 Zen 的发布页（`zen_core::update::CHANGELOG_URL`）另有一套，
/// 不要混用。
pub const CHANGELOG_URL: &str = "https://github.com/wlfzsd/ZEN-RS/releases";

/// 只允许 http/https：避免 `start` 把 `file://`、`javascript:` 之类的串交给别的程序。
pub fn is_supported_url(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

/// 构造 `cmd /c start` 的参数。
///
/// `start` 会把第一个引号参数当窗口标题，所以先传空串占位，再传 URL。
/// 返回 `(program, args)` 便于单测校验 argv 形状（单测不真的启动浏览器）。
pub fn start_command(url: &str, lang: Lang) -> Result<(&'static str, Vec<String>), String> {
    let trimmed = url.trim();
    if !is_supported_url(trimmed) {
        return Err(crate::trf!(
            lang,
            "拒绝打开非 http(s) URL：{}",
            "Refusing to open a non-http(s) URL: {}",
            trimmed
        ));
    }
    Ok((
        "cmd",
        vec![
            "/c".to_string(),
            "start".to_string(),
            String::new(),
            trimmed.to_string(),
        ],
    ))
}

/// 打开 URL；错误文案直接给调用方落日志与界面提示。
pub fn open_url(url: &str, lang: Lang) -> Result<(), String> {
    let (program, args) = start_command(url, lang)?;
    let mut command = std::process::Command::new(program);
    command.args(&args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // 依据：crates/zen-gui/src/main.rs:34-40（GUI 子系统进程没有控制台，spawn 控制台程序
        // 默认会新建黑窗）；与 crates/zen-net/src/cert/ca.rs:490-511 的 icacls 处理一致。
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = command
        .output()
        .map_err(|e| {
            crate::trf!(
                lang,
                "启动 cmd /c start 失败（{}）：{}",
                "Failed to launch cmd /c start ({}): {}",
                url,
                e
            )
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        // trf! 占位符只支持 `{}`（Display），这里先把退出码按旧文案的 Debug 形态转成字符串。
        let code = format!("{:?}", output.status.code());
        return Err(if detail.is_empty() {
            crate::trf!(lang, "cmd /c start 退出码 {}", "cmd /c start exited with code {}", code)
        } else {
            crate::trf!(
                lang,
                "cmd /c start 退出码 {}：{}",
                "cmd /c start exited with code {}: {}",
                code,
                detail
            )
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_http_urls() {
        for bad in [
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
            "ftp://example.com/x",
            "",
            "   ",
        ] {
            assert!(!is_supported_url(bad), "应拒绝 {bad:?}");
            assert!(start_command(bad, Lang::ZhCn).is_err(), "应拒绝 {bad:?}");
        }
        assert!(is_supported_url("https://github.com/wlfzsd/ZEN-RS/releases"));
        assert!(is_supported_url("HTTP://example.com"));
    }

    #[test]
    fn start_command_uses_cmd_slash_c_start_with_empty_title() {
        let (program, args) = start_command(CHANGELOG_URL, Lang::ZhCn).expect("发布页 URL 合法");
        assert_eq!(program, "cmd");
        assert_eq!(args, vec!["/c", "start", "", CHANGELOG_URL]);
        assert_eq!(CHANGELOG_URL, "https://github.com/wlfzsd/ZEN-RS/releases");
        // 单测只校验 argv，不真的打开浏览器（打开浏览器属于用户可见副作用）。
        assert_eq!(start_command(&format!(" {CHANGELOG_URL} "), Lang::ZhCn).unwrap().1[3], CHANGELOG_URL);
    }

    #[test]
    fn open_url_reports_unsupported_scheme_without_spawning() {
        let err = open_url("file:///C:/Windows/win.ini", Lang::ZhCn).expect_err("非法协议必须报错");
        assert!(err.contains("拒绝打开非 http(s) URL"), "{err}");
    }

    #[test]
    fn open_url_errors_follow_ui_language() {
        // en-US / 10 语种回退：英文错误原文，不含中文
        for lang in [Lang::EnUs, Lang::DeDe, Lang::JaJp, Lang::HuHu] {
            let err = open_url("file:///C:/Windows/win.ini", lang).expect_err("非法协议必须报错");
            assert!(err.contains("Refusing to open a non-http(s) URL"), "{lang:?}: {err}");
            assert!(
                !err.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
                "{lang:?} 错误含中文：{err}"
            );
        }
        // zh-TW 未命中官方词表 → 回退简体中文；zh-CN 旧行为不变
        for lang in [Lang::ZhCn, Lang::ZhTw] {
            let err = start_command("javascript:alert(1)", lang).expect_err("非法协议必须报错");
            assert!(err.contains("拒绝打开非 http(s) URL"), "{lang:?}: {err}");
        }
    }
}
