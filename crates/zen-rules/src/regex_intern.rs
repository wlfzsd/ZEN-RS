//! 装载期正则编译体共享（interning）。
//!
//! 背景｜2026-12-16 残差定位（`arch_shared_probe` 实测）：corpus-app11 的 867,619 条规则里
//! 修饰符内嵌正则的编译产物合计约 **15.3 MB**（`$replace` 9.73MB、`$removeparam` 4.53MB、
//! `$cookie` 1.14MB、`$header` 1.37MB），其中大量规则按**完全相同的正则正文**重复编译
//! （例：`$replace=/(^.{1,150}...)/,script` 同一正文 20 条规则各编译一份 ≈168KB，重复浪费
//! ~3.2MB；`$replace=/"enabled": true.../i` 多后缀同正文 ≥20 条）。`regex::Regex` 的
//! `clone()` 本身只是内部 `Arc` 计数（`regex 1.13.2` `Regex{meta: meta::Regex{imp: Arc<..>}}`），
//! 因此只要让"同正文"落回同一个 `Regex` 实例，就能零语义变化地省掉重复编译体。
//!
//! 设计：
//! - 全局表 `正文 -> Weak<Regex>`：规则持有 `Arc<Regex>`；同一正文第一次编译后登记弱引用，
//!   之后命中直接 `upgrade()` 复用（`Arc::clone`）。
//! - 弱引用保证**不泄漏**：引擎整体 drop 后强引用清零，表项自动失效；下一次插入/查表时
//!   惰性清理死项，并在表规模超过 [`PRUNE_THRESHOLD`] 时全表清理一次（死项键文本也被释放）。
//! - 编译在锁外进行（装载并行段会并发调用）：命中锁内查表；未命中则释放锁、编译、再加锁
//!   登记（若期间别的线程已登记同正文，直接复用对方的 `Arc`，本次编译结果丢弃）。
//! - 只做**相等性**复用：编译选项/正文逐字节相同才共享；`Regex` 的匹配是纯函数，
//!   多个规则共享同一个实例不改变任何判定结果。
//!
//! 语义边界：`Regex::new` 失败时的错误文本与调用方原先直接 `Regex::new` 时逐字相同
//! （调用方仍按原格式包 `RuleError`），因此解析错误报告时机与内容不变。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use regex::Regex;

/// intern 表清理阈值：条目数超过它时清理已失效（强引用为 0）的表项。
///
/// 为何需要：规则列表更新会重建引擎，旧引擎的正则失效后弱引用仍占着键文本；
/// 一次清理把死项连同 `Box<str>` 一起释放。阈值取 2048：远大于单引擎常见唯一正文数
/// （corpus-app11 约 600–700），清理不频繁；同时保证死项占用的上限有界（≤ 阈值 × 平均键长）。
const PRUNE_THRESHOLD: usize = 2048;

/// 全局 intern 表：`编译正文 -> 弱引用`。
///
/// 用 `OnceLock<Mutex<..>>` 而不是 `Lazy`：初始化不依赖额外依赖，且首次使用才建表
/// （对不含修饰符正则的装载零成本）。
fn table() -> &'static Mutex<HashMap<Box<str>, Weak<Regex>>> {
    static TABLE: OnceLock<Mutex<HashMap<Box<str>, Weak<Regex>>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 锁中毒也继续用：表只是缓存（值可重新编译），毒化不影响正确性。
fn lock_table() -> std::sync::MutexGuard<'static, HashMap<Box<str>, Weak<Regex>>> {
    table().lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 编译正文并复用已有编译体：正文相同则共享同一个 `Regex`（`Arc`）。
///
/// 返回 `Err(regex::Error)`：调用方按原格式（如 `format!("compile regexp: {}", e)`）包装，
/// 与直接 `Regex::new` 的错误文本逐字一致。
pub fn compile_shared(body: &str) -> Result<Arc<Regex>, regex::Error> {
    // 1) 快路径：已有存活实例 → 复用（一次锁 + 一次弱引用升级，无编译）。
    {
        let map = lock_table();
        if let Some(weak) = map.get(body) {
            if let Some(existing) = weak.upgrade() {
                return Ok(existing);
            }
        }
    }
    // 2) 慢路径：锁外编译（避免并行装载时序列化编译），编译失败保持与直接 `Regex::new` 相同错误。
    let compiled = Arc::new(Regex::new(body)?);
    // 3) 登记：若期间别的线程已登记同正文，复用对方的实例，丢弃本次编译结果。
    let mut map = lock_table();
    if let Some(existing) = map.get(body).and_then(Weak::upgrade) {
        return Ok(existing);
    }
    if map.len() >= PRUNE_THRESHOLD {
        map.retain(|_, weak| weak.strong_count() > 0);
    }
    map.insert(Box::from(body), Arc::downgrade(&compiled));
    Ok(compiled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_body_shares_compiled_instance() {
        let a = compile_shared("arch-intern-test-a+").expect("可编译");
        let b = compile_shared("arch-intern-test-a+").expect("可编译");
        assert!(Arc::ptr_eq(&a, &b), "同正文必须复用同一个 Regex 实例");
        assert_eq!(a.as_str(), b.as_str());
    }

    #[test]
    fn different_bodies_do_not_share() {
        let a = compile_shared("arch-intern-test-b1").expect("可编译");
        let b = compile_shared("arch-intern-test-b2").expect("可编译");
        assert!(!Arc::ptr_eq(&a, &b), "不同正文不能共享");
    }

    #[test]
    fn dead_entries_are_reusable_and_do_not_leak() {
        // 用一个只在本测试出现的正文：编译 → 记弱引用 → 释放全部强引用 → 再编译出新的实例。
        let body = "arch-intern-test-dead-entry-xyz";
        let weak = {
            let first = compile_shared(body).expect("可编译");
            let weak = Arc::downgrade(&first);
            drop(first);
            weak
        };
        assert!(weak.upgrade().is_none(), "强引用释放后弱引用必须失效");
        // 再编译后 weak 仍失效、新实例可用（表中死项被覆盖/清理，语义不变）。
        let second = compile_shared(body).expect("可编译");
        assert!(second.is_match("arch-intern-test-dead-entry-xyz"));
        assert!(weak.upgrade().is_none(), "旧实例不能被复活");
    }

    #[test]
    fn error_text_matches_direct_compile() {
        let body = "arch-intern-test-unclosed((";
        let direct = Regex::new(body).err().expect("该正文必然编译失败");
        let shared = compile_shared(body).err().expect("该正文必然编译失败");
        assert_eq!(direct.to_string(), shared.to_string());
    }
}
