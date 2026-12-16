//! 2026-12-09 A 项单测：`filter.regexFallback` 开关 + 兜底表为空时的行为。
//!
//! 覆盖 lead 验收单第 ③ 项：
//! - 开关关闭 → 这 20 条（前瞻/后顾/反向引用）恢复"编译失败即丢弃"，不生效；
//! - 兜底表为空（全是不需要兜底的普通规则）→ 行为与改前一致，且不产生兜底命中。
//!
//! 全局开关是进程级的，所以两条断言写在同一个 `#[test]` 里顺序执行，避免并行互踩。

use zen_rules::regex_fallback;
use zen_rules::Rule;

/// 真实配置里被丢弃的 20 条之一（AdGuard Base L36980，含前瞻）。
const LOOKAHEAD_RULE: &str = r"/thaihubx.tv\/(?!.*(animated)).*\.gif/$domain=thaihubx.tv";
/// 同一批里的反向引用规则（AdGuard Base L44160 的简化形态，语义等价）。
const BACKREF_RULE: &str =
    r"/^https:\/\/(?:loader|as)\.example\.com\/([a-z0-9]{4})\1\.js$/$script,third-party";
/// 不需要兜底的普通主机规则。
const PLAIN_RULE: &str = "||adnxs.com^";

#[test]
fn switch_on_off_and_empty_fallback_table() {
    // ① 开关开（默认）：前瞻规则能编译，命中走兜底并计数。
    regex_fallback::set_override(Some(true));
    let rule = Rule::parse(LOOKAHEAD_RULE, None).expect("开启兜底时前瞻正则应能编译");
    assert!(rule.is_regex_fallback(), "该规则应标记为 regex_fallback");
    assert!(rule.matches_url("http://thaihubx.tv/assets/banner.gif"));
    assert!(!rule.matches_url("http://thaihubx.tv/assets/logo.png"));
    let hits_before = regex_fallback::hits();
    assert!(rule.matches_url("http://thaihubx.tv/a/b.gif"));
    assert_eq!(
        regex_fallback::hits(),
        hits_before + 1,
        "兜底命中必须计数（对应 filter=regex_fallback 日志）"
    );
    let backref = Rule::parse(BACKREF_RULE, None).expect("开启兜底时反向引用规则应能编译");
    assert!(backref.matches_url("https://loader.example.com/ab12ab12.js"));

    // ② 开关关：同一条规则恢复"编译失败即整条丢弃"，错误原文与改前一致。
    regex_fallback::set_override(Some(false));
    let err = Rule::parse(LOOKAHEAD_RULE, None).expect_err("关闭兜底后前瞻规则应编译失败");
    assert!(
        format!("{err}").contains("compile regexp rule"),
        "错误原文应保留：{err}"
    );
    let err2 = Rule::parse(BACKREF_RULE, None).expect_err("关闭兜底后反向引用规则应编译失败");
    assert!(format!("{err2}").contains("compile regexp rule"), "{err2}");

    // ③ 兜底表为空：普通规则照旧解析/匹配，且不产生任何兜底命中（行为同改前）。
    let hits_before_plain = regex_fallback::hits();
    let plain = Rule::parse(PLAIN_RULE, None).expect("普通主机规则应能解析");
    assert!(!plain.is_regex_fallback(), "普通规则不得标记为兜底");
    assert!(plain.matches_url("http://adnxs.com/"));
    assert!(!plain.matches_url("http://example.com/"));
    assert_eq!(
        regex_fallback::hits(),
        hits_before_plain,
        "普通规则不得产生 regex_fallback 命中"
    );

    // 恢复跟随配置，避免影响同进程内其他用例。
    regex_fallback::set_override(None);
}
