//! 极简多语言：中/英两套文案切换。
//!
//! 为什么不做完整 i18n 框架：需求只要求"语言（当前只做 zh-CN/en-US 字符串切换的占位，
//! 允许只影响少量文案，其余保持中文）"。这里用 `t(lang, 中文, English)` 直接内联，
//! 不引入任何依赖，也不复制 Go 侧 `frontend/src/i18n/locales/*.json`（那是 8 语言全量包，
//! 与"占位"要求不匹配）。
//!
//! 覆盖面（如实声明，报告里也列）：标签页名、启动/停止按钮、状态页字段名、设置页分节标题。
//! 其余页面文案固定中文。

/// 界面语言。默认中文（与 Go 侧默认 locale 一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    ZhCn,
    EnUs,
}

impl Default for Lang {
    fn default() -> Self {
        Lang::ZhCn
    }
}

impl Lang {
    /// 从配置里的 locale 字符串解析；认不出的语言一律回落中文。
    pub fn from_locale(locale: &str) -> Self {
        if locale.to_ascii_lowercase().starts_with("en") {
            Lang::EnUs
        } else {
            Lang::ZhCn
        }
    }

    /// 写回配置用的 locale 字符串（与 Go 侧 `zh-CN`/`en-US` 一致）。
    pub fn locale(self) -> &'static str {
        match self {
            Lang::ZhCn => "zh-CN",
            Lang::EnUs => "en-US",
        }
    }

    /// 下拉框里显示的名字（语言名总是用该语言自身书写）。
    pub fn display_name(self) -> &'static str {
        match self {
            Lang::ZhCn => "中文（简体）",
            Lang::EnUs => "English (US)",
        }
    }

    pub fn all() -> [Lang; 2] {
        [Lang::ZhCn, Lang::EnUs]
    }
}

/// 取一条文案：按当前语言在中/英字符串之间选择。
pub fn t(lang: Lang, zh: &'static str, en: &'static str) -> &'static str {
    match lang {
        Lang::ZhCn => zh,
        Lang::EnUs => en,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_roundtrip_and_fallback() {
        assert_eq!(Lang::from_locale("zh-CN"), Lang::ZhCn);
        assert_eq!(Lang::from_locale("en-US"), Lang::EnUs);
        assert_eq!(Lang::from_locale("en-GB"), Lang::EnUs);
        // 未支持的语言回落中文（不是崩，也不是空白）
        assert_eq!(Lang::from_locale("ja-JP"), Lang::ZhCn);
        assert_eq!(Lang::from_locale(""), Lang::ZhCn);
        assert_eq!(Lang::ZhCn.locale(), "zh-CN");
        assert_eq!(Lang::EnUs.locale(), "en-US");
    }

    #[test]
    fn translators_switch_text() {
        assert_eq!(t(Lang::ZhCn, "状态", "Status"), "状态");
        assert_eq!(t(Lang::EnUs, "状态", "Status"), "Status");
        // 两种语言都得有非空文案
        for lang in Lang::all() {
            assert!(!t(lang, "启动", "Start").is_empty());
        }
    }
}