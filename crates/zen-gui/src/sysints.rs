//! 系统集成桥：开机自启、CA 证书安装/卸载。
//!
//! 真实实现都在 zen-net（`docs/INTERFACES.md:118-162` 的 autostart/cert 段）。
//! 开机自启读写见 `crates/zen-net/src/autostart.rs:28-39`；未开 `real-backend` 时
//! 这些调用统一返回 `ErrorKind::Unsupported`，
//! 由界面把错误原文显示出来——**不静默成功**，也不假装已实现。

use crate::i18n::Lang;

/// 开机自启开关。
pub fn set_autostart(enable: bool, lang: Lang) -> zen_core::Result<()> {
    #[cfg(feature = "real-backend")]
    {
        let _ = lang;
        zen_net::autostart::set_autostart(enable)
    }
    #[cfg(not(feature = "real-backend"))]
    {
        let _ = enable;
        Err(unimplemented(
            lang,
            "开机自启",
            "Autostart",
            "zen_net::autostart::set_autostart",
        ))
    }
}

/// 查询开机自启是否已启用（只读注册表，不修改）。
pub fn autostart_enabled(lang: Lang) -> zen_core::Result<bool> {
    #[cfg(feature = "real-backend")]
    {
        let _ = lang;
        zen_net::autostart::autostart_enabled()
    }
    #[cfg(not(feature = "real-backend"))]
    {
        Err(unimplemented(
            lang,
            "查询开机自启状态",
            "Querying autostart state",
            "zen_net::autostart::autostart_enabled",
        ))
    }
}

/// 安装 CA 到当前用户的根证书存储（`certutil -addstore -user Root`）。
///
/// `pem` 由 `Backend::ca_pem()` 提供；内部转成 DER 后交给 zen-net。
pub fn install_ca(pem: &str, lang: Lang) -> zen_core::Result<()> {
    #[cfg(feature = "real-backend")]
    {
        let der = pem_to_der(pem, lang)?;
        zen_net::cert::install_ca_windows(&der)
    }
    #[cfg(not(feature = "real-backend"))]
    {
        let _ = pem;
        Err(unimplemented(
            lang,
            "证书安装",
            "Certificate installation",
            "zen_net::cert::install_ca_windows",
        ))
    }
}

/// 从当前用户根证书存储卸载 CA。
pub fn uninstall_ca(lang: Lang) -> zen_core::Result<()> {
    #[cfg(feature = "real-backend")]
    {
        let _ = lang;
        zen_net::cert::uninstall_ca_windows()
    }
    #[cfg(not(feature = "real-backend"))]
    {
        Err(unimplemented(
            lang,
            "证书卸载",
            "Certificate uninstallation",
            "zen_net::cert::uninstall_ca_windows",
        ))
    }
}

/// 查询**当前 CA 的 SHA-1 指纹**是否在用户根证书库中（只读）。
///
/// 界面状态以它为准；配置里的 `certmanager.caInstalled` 只作缓存/日志，不能单独决定 UI。
pub fn ca_installed(lang: Lang) -> zen_core::Result<bool> {
    #[cfg(feature = "real-backend")]
    {
        let _ = lang;
        zen_net::cert::ca_installed()
    }
    #[cfg(not(feature = "real-backend"))]
    {
        Err(unimplemented(
            lang,
            "查询证书安装状态",
            "Querying certificate installation state",
            "zen_net::cert::ca_installed",
        ))
    }
}

fn unimplemented(lang: Lang, feature_zh: &str, feature_en: &str, api: &str) -> zen_core::ZenError {
    let zh = format!("{feature_zh}未实现：等待 {api} 接线（需 --features real-backend）");
    let en = format!(
        "{feature_en} is not implemented: waiting for {api} to be wired (requires --features real-backend)"
    );
    // 与 i18n::tr 同口径：zh-CN 中文；en-US 与其余 10 语种英文；zh-TW 回退简体中文。
    let msg = match lang {
        Lang::ZhCn | Lang::ZhTw => zh,
        _ => en,
    };
    zen_core::ZenError::new(zen_core::ErrorKind::Unsupported, msg)
}

/// 把 PEM 证书体解成 DER。
#[cfg(feature = "real-backend")]
fn pem_to_der(pem: &str, lang: Lang) -> zen_core::Result<Vec<u8>> {
    use base64::prelude::*;
    let body: String = pem
        .lines()
        .filter(|line| !line.trim_start().starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    let cleaned: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(zen_core::ZenError::new(
            zen_core::ErrorKind::Tls,
            crate::i18n::tr(
                lang,
                "CA PEM 内容为空，无法安装证书",
                "CA PEM content is empty; cannot install the certificate",
            ),
        ));
    }
    BASE64_STANDARD.decode(cleaned).map_err(|e| {
        zen_core::ZenError::with_source(
            zen_core::ErrorKind::Tls,
            crate::i18n::tr(
                lang,
                "CA PEM base64 解码失败",
                "Failed to decode CA PEM base64",
            ),
            e,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // 只在 Mock 构建下成立：真实后端会真的写系统注册表，测试绝不能跑这条路径。
    #[test]
    #[cfg(not(feature = "real-backend"))]
    fn mock_build_reports_unimplemented_instead_of_success() {
        // 默认构建（无 real-backend）必须返回明确错误，不能返回 Ok(()) 假装成功
        let err = set_autostart(true, Lang::ZhCn).expect_err("默认构建不应假装成功");
        assert_eq!(err.kind(), zen_core::ErrorKind::Unsupported);
        assert!(format!("{err}").contains("未实现"), "{err}");

        let err = install_ca("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", Lang::ZhCn)
            .expect_err("默认构建不应假装成功");
        assert_eq!(err.kind(), zen_core::ErrorKind::Unsupported);
        assert!(format!("{err}").contains("证书安装"), "{err}");

        let err = uninstall_ca(Lang::ZhCn).expect_err("默认构建不应假装成功");
        assert_eq!(err.kind(), zen_core::ErrorKind::Unsupported);

        // 状态查询同样不许假装成"未安装"：必须返回 Unsupported 让界面显示读取失败。
        let err = ca_installed(Lang::ZhCn).expect_err("默认构建不应假装成未安装");
        assert_eq!(err.kind(), zen_core::ErrorKind::Unsupported);

        // 只读查询同样不许假装成"已关闭"：必须返回 Unsupported 让界面提示。
        let err = autostart_enabled(Lang::ZhCn).expect_err("默认构建不应假装成功");
        assert_eq!(err.kind(), zen_core::ErrorKind::Unsupported);
    }

    #[test]
    #[cfg(not(feature = "real-backend"))]
    fn unimplemented_errors_are_localized_for_non_chinese_ui() {
        for lang in [Lang::EnUs, Lang::DeDe, Lang::JaJp, Lang::HuHu] {
            let err = set_autostart(true, lang).expect_err("默认构建不应假装成功");
            let text = format!("{err}");
            assert!(text.contains("not implemented"), "{lang:?}: {text}");
            assert!(
                !text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
                "{lang:?} 错误含中文：{text}"
            );
            let err = ca_installed(lang).expect_err("默认构建不应假装成功");
            let text = format!("{err}");
            assert!(text.contains("not implemented"), "{lang:?}: {text}");
            assert!(
                !text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
                "{lang:?} 错误含中文：{text}"
            );
        }
        // zh-CN / zh-TW 保持中文（zh-TW 未命中官方词表回退简体）
        for lang in [Lang::ZhCn, Lang::ZhTw] {
            let err = set_autostart(true, lang).expect_err("默认构建不应假装成功");
            let text = format!("{err}");
            assert!(text.contains("未实现"), "{lang:?}: {text}");
        }
    }

    // real-backend 构建下真实读一次注册表：只读不改，验证接线可用。
    // 不断言具体值（取决于机器当前是否启用了自启动），只断言"查询本身不报错"。
    #[test]
    #[cfg(feature = "real-backend")]
    fn real_registry_query_is_wired() {
        match autostart_enabled(Lang::ZhCn) {
            Ok(_) => {}
            Err(err) => panic!("读取开机自启状态失败：{err}"),
        }
    }
}
