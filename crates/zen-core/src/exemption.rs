//! 元素隐藏例外位，对应 Go `internal/exemption/exemption.go`。
//!
//! `$elemhide` / `$generichide` / `$specifichide` / `$jsinject` 出现在 `@@` 例外规则上时，
//! 命中的不是"网络层放行"，而是"**页面注入按类闭嘴**"：
//!
//! | 标志 | 抑制内容 | Go 字段 |
//! |---|---|---|
//! | `elemhide` | 全部元素隐藏（cosmetic CSS / 扩展 CSS / css-rule） | `Exemption.Elemhide` |
//! | `generichide` | 通用 cosmetic 规则（不带域名的 `##` 规则） | `Exemption.Generichide` |
//! | `specifichide` | 特定 cosmetic 规则（带域名的 `##` 规则） | `Exemption.Specifichide` |
//! | `jsinject` | scriptlet / jsrule 注入 | `Exemption.Jsinject` |
//!
//! `$document` 例外隐含 `elemhide + jsinject`（AdGuard KB：`@@||example.org^$document`
//! 无其它修饰符时是 `$elemhide,content,jsinject,urlblock,extension` 的别名）。
//!
//! # 为什么放在 zen-core
//!
//! 生产者是 `zen-rules`（例外规则命中），消费者是 `zen-filter`（注入器），
//! 而 `zen-filter` 默认不依赖 `zen-rules`（见 `crates/zen-filter/Cargo.toml` 的
//! `real-rules` feature）。放这里让两侧都能引用同一个类型，不引入新的依赖边。
//!
//! # 豁免位随资产 URL 传输
//!
//! Go `internal/exemption/exemption.go:27-65` 定义了 `QueryKey="ex"` 与
//! `QueryValue` / `FromQueryValue`，但 Go 树内**从未接线**（全仓 grep 只有定义处）。
//! 本移植把 CSS/JS 改为外部资产端点后真正用上这条通道：注入时把 `?ex=gh` 等写进资产
//! URL，端点据此过滤 cosmetic/scriptlet——否则 `$generichide` / `$specifichide`
//! 已注入的 CSS 资产仍会带出被豁免的规则。

/// 文档请求的 `Sec-Fetch-Dest` 取值（Go `exemption.IsDocumentDest`）。
///
/// 例外修饰符只对文档请求生效：只有页面文档本身才需要决定"要不要注入"，
/// XHR / image / script 等子资源请求没有注入阶段。
pub const DOCUMENT_DESTS: [&str; 3] = ["document", "iframe", "frame"];

/// 该 `Sec-Fetch-Dest` 头值是否属于文档请求（Go: `IsDocumentDest`）。
///
/// 与 Go 一致做**精确**比较（浏览器发出的 `Sec-Fetch-Dest` 就是小写枚举值）；
/// 缺头由调用方决定（`None` 视为非文档请求，与 Go 收到空串等价）。
pub fn is_document_dest(dest: &str) -> bool {
    DOCUMENT_DESTS.contains(&dest)
}

/// 一次请求命中的元素隐藏例外位（Go `exemption.Exemption`，`Copy + Default`）。
///
/// 所有位为 `false`（[`Exemption::NONE`]）表示"无豁免"，注入行为与未实现该语义前
/// **逐字节一致**。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Exemption {
    /// `$elemhide`：完全不做元素隐藏注入。
    pub elemhide: bool,
    /// `$generichide`：不注入通用（不带域名）cosmetic 规则。
    pub generichide: bool,
    /// `$specifichide`：不注入特定（带域名）cosmetic 规则。
    pub specifichide: bool,
    /// `$jsinject`：不注入 scriptlet / jsrule。
    pub jsinject: bool,
}

impl Exemption {
    /// 零豁免（默认值，显式命名便于调用点表达意图）。
    pub const NONE: Self = Self {
        elemhide: false,
        generichide: false,
        specifichide: false,
        jsinject: false,
    };

    /// 是否没有任何豁免位。
    pub fn is_empty(&self) -> bool {
        !(self.elemhide || self.generichide || self.specifichide || self.jsinject)
    }

    /// 并入另一个豁免（多条例外规则命中时取并集，Go `ActiveExceptions` 语义）。
    pub fn union(self, other: Self) -> Self {
        Self {
            elemhide: self.elemhide || other.elemhide,
            generichide: self.generichide || other.generichide,
            specifichide: self.specifichide || other.specifichide,
            jsinject: self.jsinject || other.jsinject,
        }
    }

    /// 并入 `$document` 隐含的两位（`elemhide + jsinject`）。
    pub fn with_document(mut self) -> Self {
        self.elemhide = true;
        self.jsinject = true;
        self
    }

    /// 是否允许元素隐藏 CSS 注入（`$elemhide` 为真时全部抑制）。
    pub fn allows_cosmetic(&self) -> bool {
        !self.elemhide
    }

    /// 是否允许**通用** cosmetic 规则（不带域名）注入。
    ///
    /// "通用 vs 特定"沿用项目现有分类：`HostMatcher` 的 `generic` 列表
    /// （`hostname_patterns` 为空）即通用规则，见 `crates/zen-filter/src/hostmatch.rs`。
    pub fn allows_generic_cosmetic(&self) -> bool {
        !self.elemhide && !self.generichide
    }

    /// 是否允许**特定** cosmetic 规则（带域名）注入。
    pub fn allows_specific_cosmetic(&self) -> bool {
        !self.elemhide && !self.specifichide
    }

    /// 是否允许 scriptlet / jsrule 注入（`$jsinject` 为真时全部抑制）。
    pub fn allows_jsinject(&self) -> bool {
        !self.jsinject
    }

    /// 资产 URL 查询参数名（Go `exemption.QueryKey`）。
    pub const QUERY_KEY: &'static str = "ex";

    /// 编码成资产 URL 的 `ex` 参数值（Go `QueryValue`，空豁免返回空串）。
    ///
    /// 顺序固定 `eh.gh.sh.ji`，与 Go 逐字一致。
    pub fn query_value(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if self.elemhide {
            parts.push("eh");
        }
        if self.generichide {
            parts.push("gh");
        }
        if self.specifichide {
            parts.push("sh");
        }
        if self.jsinject {
            parts.push("ji");
        }
        parts.join(".")
    }

    /// 从 `ex` 参数值解码（Go `FromQueryValue`，未知 token 忽略）。
    pub fn from_query_value(value: &str) -> Self {
        let mut out = Self::NONE;
        if value.is_empty() {
            return out;
        }
        for token in value.split('.') {
            match token {
                "eh" => out.elemhide = true,
                "gh" => out.generichide = true,
                "sh" => out.specifichide = true,
                "ji" => out.jsinject = true,
                _ => {}
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_dest_matches_go_semantics() {
        // Go exemption.go: `IsDocumentDest` 只认 document/iframe/frame。
        for dest in ["document", "iframe", "frame"] {
            assert!(is_document_dest(dest), "{dest} 应算文档请求");
        }
        for dest in ["", "image", "script", "Document", "document ", "empty"] {
            assert!(!is_document_dest(dest), "{dest:?} 不应算文档请求");
        }
    }

    #[test]
    fn union_and_document_implication() {
        let mut e = Exemption::default();
        assert!(e.is_empty());
        e = e.union(Exemption {
            generichide: true,
            ..Exemption::default()
        });
        assert!(!e.is_empty());
        assert!(e.allows_cosmetic());
        assert!(!e.allows_generic_cosmetic());
        assert!(e.allows_specific_cosmetic());

        // `$document` ⇒ elemhide + jsinject（不额外打开 generichide/specifichide）。
        let doc = Exemption::NONE.with_document();
        assert!(doc.elemhide && doc.jsinject);
        assert!(!doc.allows_cosmetic());
        assert!(!doc.allows_generic_cosmetic());
        assert!(!doc.allows_specific_cosmetic());
        assert!(!doc.allows_jsinject());
    }

    #[test]
    fn query_value_round_trip_matches_go_encoding() {
        let ex = Exemption {
            elemhide: false,
            generichide: true,
            specifichide: false,
            jsinject: true,
        };
        assert_eq!(ex.query_value(), "gh.ji");
        assert_eq!(Exemption::from_query_value("gh.ji"), ex);
        assert_eq!(Exemption::NONE.query_value(), "");
        assert_eq!(Exemption::from_query_value(""), Exemption::NONE);
        assert_eq!(
            Exemption::from_query_value("eh.gh.sh.ji").query_value(),
            "eh.gh.sh.ji"
        );
        // 未知 token 忽略（向前兼容）。
        assert_eq!(Exemption::from_query_value("gh.zz"), ex_with_generic());
    }

    fn ex_with_generic() -> Exemption {
        Exemption {
            generichide: true,
            ..Exemption::NONE
        }
    }
}
