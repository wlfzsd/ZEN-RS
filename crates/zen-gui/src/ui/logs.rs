//! 日志页：运行日志（`zen_core::log::recent(500)`）+ 请求日志（`stats.recent(200)`）。
//!
//! "清屏"只清**界面显示**：`zen_core::log` 不提供清空 API（内存环形缓冲还要给其它读者用），
//! 所以这里记一个"清屏时的最后一行"作标记，只显示它之后的行；标记被环形缓冲挤出后
//! 自然退化为显示全部（不会出现"清完屏还看得见旧日志"的错位）。
//! 请求日志的清空调用 `Stats::clear_log()`（`crates/zen-core/src/stats.rs:113-115`），
//! 计数器不清零（与 Go 侧一致：清空列表不等于重置统计）。

use super::{format_age_ms, note, now_ms, short_text, Action, AppView, Message};
use crate::i18n::{tr, Lang};

/// 日志页本地状态。
#[derive(Default)]
pub struct LogsPage {
    /// 清屏标记：最近一次清屏时看到的最后一行日志。
    pub log_marker: Option<String>,
    pub message: Option<Message>,
}

impl LogsPage {
    pub fn new() -> Self {
        Self::default()
    }

    /// 清屏：把当前最后一行记为标记。
    pub fn clear(&mut self, lines: &[String], lang: Lang) {
        self.log_marker = lines.last().cloned();
        self.message = Some(Message::ok(tr(
            lang,
            "已清空运行日志的界面显示（文件日志不受影响）",
            "Cleared the runtime log display (the log file is unaffected)",
        )));
    }

    /// 需要显示的日志行。
    pub fn visible<'a>(&self, lines: &'a [String]) -> Vec<&'a String> {
        logs_after_marker(lines, self.log_marker.as_deref())
    }
}

/// 纯函数版：返回 `marker` 之后的行；标记不在缓冲里（已被挤出）时返回全部。
pub fn logs_after_marker<'a>(lines: &'a [String], marker: Option<&str>) -> Vec<&'a String> {
    match marker {
        None => lines.iter().collect(),
        Some(marker) => match lines.iter().position(|line| line == marker) {
            Some(idx) => lines.iter().skip(idx + 1).collect(),
            // 标记已不在环形缓冲里（被挤掉）：退化为显示全部，避免整页空白误导用户
            None => lines.iter().collect(),
        },
    }
}

pub(crate) fn action_label(
    action: zen_core::types::FilterAction,
    pal: &crate::theme::Palette,
    lang: Lang,
) -> (&'static str, egui::Color32) {
    use zen_core::types::FilterAction as A;
    match action {
        A::Block => (tr(lang, "拦截", "Blocked"), pal.danger),
        A::Modify => (tr(lang, "改写", "Modified"), pal.link),
        A::Redirect => (tr(lang, "重定向", "Redirected"), pal.warning),
    }
}

/// 渲染日志页。
///
/// 清空请求日志走 `Action::ClearRequestLog`（后台动作统一由 `app.rs` 执行），
/// 页面本身不直接改后端状态——与其它页保持同一种做法。
pub fn show(ui: &mut egui::Ui, view: &AppView, page: &mut LogsPage, ops: &mut Vec<Action>) {
    let pal = crate::theme::palette_of(ui);
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(tr(view.lang, "运行日志", "Runtime log"))
                .color(crate::theme::palette_of(ui).muted),
        );
        ui.label(
            egui::RichText::new(crate::trf!(view.lang, "最近 {} 行", "Last {} lines", view.log_lines.len()))
                .weak()
                .small(),
        );
        if ui.button(tr(view.lang, "清屏", "Clear")).clicked() {
            page.clear(&view.log_lines, view.lang);
        }
    });

    let log_height = (ui.available_height() * 0.38).max(120.0);
    super::scroll::area(
        ui,
        "runtime_log_scroll",
        super::scroll::Opts {
            max_height: Some(log_height),
            stick_to_bottom: true,
        },
        |ui| {
            let visible = page.visible(&view.log_lines);
            if visible.is_empty() {
                ui.label(egui::RichText::new(tr(
                    view.lang,
                    "暂无运行日志。",
                    "No runtime log entries yet.",
                ))
                .weak());
            } else {
                for line in visible {
                    // 日志行必须换行：`[WARN] filter rule parse failed: ...` 单行常超 450px，
                    // 不换行会把右侧（规则原文/样本）整段切掉，等于看不到失败原因。
                    // 依据: 2026-12-09 tabs 实测截图 `tab-4-*.png` 标注的 suspect 项。
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(line)
                                .monospace()
                                .size(11.0),
                        )
                        .wrap(),
                    );
                }
            }
            // 底部留白 48px：运行日志滚到底时最后一行仍在启动/停止浮层上方。
            ui.add_space(48.0);
        });

    ui.add_space(4.0);
    ui.separator();

    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(tr(view.lang, "请求日志", "Request log"))
                .color(crate::theme::palette_of(ui).muted),
        );
        ui.label(
            egui::RichText::new(crate::trf!(view.lang, "最近 {} 条 / 共 {} 条（仅记录命中的请求）", "Showing {} of {} entries (only matched requests are recorded)", view.requests.len(), view.snap.requests_total))
            .weak()
            .small(),
        );
        if ui.button(tr(view.lang, "清空请求日志", "Clear request log")).clicked() {
            ops.push(Action::ClearRequestLog);
            page.message = Some(Message::ok(tr(
                view.lang,
                "已清空请求日志（统计计数不清零）",
                "Request log cleared (statistics counters are kept)",
            )));
        }
    });

    if let Some(msg) = &page.message {
        note(ui, msg);
    }

    super::scroll::area(
        ui,
        "request_log_scroll",
        super::scroll::Opts {
            stick_to_bottom: true,
            ..Default::default()
        },
        |ui| {
            if view.requests.is_empty() {
                ui.label(
                    egui::RichText::new(tr(
                        view.lang,
                        "暂无请求记录。启动代理并浏览网页后，命中规则的请求会出现在这里。",
                        "No requests recorded yet. Start the proxy and browse the web; requests matching a rule will appear here.",
                    ))
                    .weak(),
                );
                return;
            }
            let now = now_ms();
            egui::Grid::new("request_log_grid")
                .num_columns(6)
                .spacing([8.0, 3.0])
                .striped(true)
                .show(ui, |ui| {
                    for header in [
                        tr(view.lang, "动作", "Action"),
                        tr(view.lang, "方法", "Method"),
                        tr(view.lang, "网址", "URL"),
                        tr(view.lang, "规则", "Rules"),
                        tr(view.lang, "客户端", "Client"),
                        tr(view.lang, "时间", "Time"),
                    ] {
                        ui.label(egui::RichText::new(header).color(crate::theme::palette_of(ui).muted).small());
                    }
                    ui.end_row();

                    for entry in view.requests.iter().rev() {
                        let (label, color) = action_label(entry.action, &pal, view.lang);
                        ui.label(egui::RichText::new(label).color(color).small());
                        ui.label(egui::RichText::new(&entry.method).monospace().small());
                        let url_short = short_text(&entry.url, 42);
                        ui.label(egui::RichText::new(url_short).monospace().small())
                            .on_hover_text(&entry.url);
                        let rules_joined = entry.rules.join(" , ");
                        let rules_short = short_text(&rules_joined, 28);
                        ui.label(egui::RichText::new(rules_short).monospace().small())
                            .on_hover_text(if rules_joined.is_empty() {
                                tr(view.lang, "（无命中规则）", "(no matching rule)").to_string()
                            } else {
                                rules_joined.clone()
                            });
                        let client = if entry.client_name.is_empty() {
                            "unknown".to_string()
                        } else {
                            entry.client_name.clone()
                        };
                        ui.label(egui::RichText::new(client).small());
                        ui.label(
                            egui::RichText::new(format_age_ms(entry.timestamp_ms, now, view.lang))
                                .weak()
                                .small(),
                        );
                        ui.end_row();
                    }
                });
            // 底部留白 48px：请求日志滚到底时最后一行仍在启动/停止浮层上方。
            ui.add_space(48.0);
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn marker_filters_lines_after_clear() {
        let all = lines(&["a", "b", "c"]);
        assert_eq!(logs_after_marker(&all, None).len(), 3);
        let after = logs_after_marker(&all, Some("b"));
        assert_eq!(after, vec!["c"]);
        // 标记是最后一行 → 清空
        assert!(logs_after_marker(&all, Some("c")).is_empty());
    }

    #[test]
    fn marker_gone_from_ring_shows_all_instead_of_blank() {
        let all = lines(&["x", "y"]);
        // 标记已被环形缓冲挤掉 → 显示全部（不能整页空白）
        assert_eq!(logs_after_marker(&all, Some("已消失的行")).len(), 2);
    }

    #[test]
    fn clear_uses_last_line_as_marker() {
        let all = lines(&["a", "b"]);
        let mut page = LogsPage::new();
        page.clear(&all, Lang::ZhCn);
        assert_eq!(page.log_marker.as_deref(), Some("b"));
        assert!(page.visible(&all).is_empty());
        // 清屏后新增一行 → 只显示新增
        let more = lines(&["a", "b", "c"]);
        assert_eq!(page.visible(&more), vec!["c"]);
    }

    #[test]
    fn clear_on_empty_buffer_is_safe() {
        let mut page = LogsPage::new();
        page.clear(&[], Lang::ZhCn);
        assert_eq!(page.log_marker, None);
        assert!(page.visible(&[]).is_empty());
    }

    #[test]
    fn action_labels_cover_all_variants() {
        use zen_core::types::FilterAction as A;
        let pal = crate::theme::Palette::dark();
        for action in [A::Block, A::Modify, A::Redirect] {
        let (label, _) = action_label(action, &pal, Lang::ZhCn);
            assert!(!label.is_empty(), "{action:?}");
        }
        assert_eq!(action_label(A::Block, &pal, Lang::ZhCn).0, "拦截");
        assert_eq!(action_label(A::Block, &pal, Lang::EnUs).0, "Blocked");
        // 动作标签是移植新增文案，官方 162 key 无对应项 ⇒ 非中文语种回退英文（不猜译）
        assert_eq!(action_label(A::Modify, &pal, Lang::DeDe).0, "Modified");
        assert_eq!(action_label(A::Redirect, &pal, Lang::JaJp).0, "Redirected");
        for lang in [Lang::EnUs, Lang::DeDe, Lang::JaJp, Lang::RuRu, Lang::FrFr, Lang::ZhTw] {
            let (label, _) = action_label(A::Block, &pal, lang);
            assert!(!label.is_empty(), "{lang:?}");
        }
    }
}
