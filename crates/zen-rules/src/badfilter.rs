//! `$badfilter`，对应 Go `internal/networkrules/badfilter.go`。
//!
//! 语义（照搬 Go 的两级模型）：
//! 1. **整条禁用**：`$badfilter` 规则去掉 `badfilter` 修饰符后，文本与某条已装载规则
//!    完全相同 → 那条规则被整体禁用（含 hosts 派生规则与例外规则）；
//! 2. **域级部分禁用**：`$badfilter` 自带 `$domain=a.com|b.com` 且**没有取反域**时，
//!    与它"去掉 domain 后文本相同"的规则在 a.com/b.com 及其子域上不生效。
//!
//! 装载顺序无关：`$badfilter` 规则在解析期只收集、不建树，`apply_badfilters()`
//! 在 Compact 时统一结算（Go 的 `AddBadfilter`/`applyBadfilters` 同构）。

use std::collections::{HashMap, HashSet};

use crate::modifier::{Condition, Domain};
use crate::rule::Rule;

/// 一条 `$badfilter` 规则的结算信息。
#[derive(Debug, Clone)]
pub struct BadfilterEntry {
    /// 规则原文（诊断用）。
    pub raw: String,
    /// 去掉 `badfilter` 后的完整文本（整条禁用的匹配键）。
    pub full_text: String,
    /// 去掉 `badfilter` 与 `domain` 后的文本（域级部分禁用的匹配键）。
    pub normalized_text: String,
    /// 域级部分禁用的范围（无取反 `$domain=` 时才存在）。
    pub domains: Option<Domain>,
}

/// `$badfilter` 注册表：解析期收集，`apply_badfilters` 期结算。
#[derive(Debug, Clone, Default)]
pub struct BadfilterRegistry {
    entries: Vec<BadfilterEntry>,
    full_texts: HashSet<String>,
    partial: HashMap<String, Vec<Domain>>,
}

impl BadfilterRegistry {
    /// 从一条 `$badfilter` 规则收集信息（Go `addBadfilter`）。
    pub fn add(&mut self, rule: &Rule) {
        let full_text = rule.text_without_badfilter();
        let normalized_text = rule.text_without_domain();

        let mut domains: Option<Domain> = None;
        for condition in rule.conditions_and() {
            if let Condition::Domain(domain) = condition {
                if !domain.is_inverted() && !domain.entries().is_empty() {
                    domains = Some(domain.clone());
                }
            }
        }

        if let Some(domain) = &domains {
            self.partial
                .entry(normalized_text.clone())
                .or_default()
                .push(domain.clone());
        }
        self.full_texts.insert(full_text.clone());
        self.entries.push(BadfilterEntry {
            raw: rule.raw().to_string(),
            full_text,
            normalized_text,
            domains,
        });
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn entries(&self) -> &[BadfilterEntry] {
        &self.entries
    }

    /// 该规则是否被整条禁用。
    pub fn fully_disables(&self, rule: &Rule) -> bool {
        self.full_texts.contains(&rule.text_without_badfilter())
    }

    /// 该规则被域级部分禁用的域集合（空表示没有）。
    pub fn partial_domains(&self, rule: &Rule) -> Vec<Domain> {
        self.partial
            .get(&rule.text_without_domain())
            .cloned()
            .unwrap_or_default()
    }
}
